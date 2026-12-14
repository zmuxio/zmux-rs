//! Peer-reported delivery and the receive path's local ACK timing observations.

use std::collections::{BTreeMap, HashMap, LinkedList};
use std::time::{Duration, Instant};

use crate::proto::frame::{Frame, MAX_PIPE_QUALITY_SIZE, PipeQuality, PipeQualityEntry};
use crate::proto::memory::{Ledger, Reservation};
use crate::proto::varint;

use super::output::Records;
use super::pipes::Attachment;
use super::{
    AckDelivery, CarrierConnId, CarrierLoss, CarrierLossUnit, CarrierSource, DeliveryLoad,
    OutState, SessionCore, State,
};

const BATCH_GAP: Duration = Duration::from_secs(1);
const DEFAULT_QUEUE_WINDOW: Duration = Duration::from_secs(30);
const DEFAULT_REPORT_AGE: Duration = Duration::from_secs(60);

/// The origin of a directional quality observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QualitySource {
    /// Measured by the local protocol.
    Local,
    /// Reported by the peer.
    Peer,
}

/// A quality observation and its original validity interval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualityObservation<T> {
    /// Origin of the value.
    pub source: QualitySource,
    /// Monotonic time of the observation (end of the interval, for delivery).
    pub at: Instant,
    /// Exclusive expiration of the sample, when representable by the clock.
    pub valid_until: Option<Instant>,
    /// The observed value.
    pub value: T,
}

/// Delivery on the receive direction as reported by the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerDelivery {
    /// Start of the reconstructed interval.
    pub start: Instant,
    /// Delivered zmux bytes.
    pub bytes: u64,
    /// Delivered bytes per second over the interval.
    pub bytes_per_second: u64,
}

/// Physical loss as reported by the peer, scoped to a carrier and batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPhysicalLoss {
    /// The existing physical carrier binding.
    pub connection: CarrierConnId,
    /// The batch containing the observation (shared by attachments of that carrier).
    pub batch_sequence: u64,
    /// Physical units sent.
    pub sent: u64,
    /// Physical units lost.
    pub lost: u64,
}

impl PeerPhysicalLoss {
    /// Fraction lost, unavailable when the peer reported zero sent units.
    #[must_use]
    pub fn rate(&self) -> Option<f64> {
        (self.sent != 0).then(|| crate::util::f64_of(self.lost) / crate::util::f64_of(self.sent))
    }
}

/// Relative delay on an ordered inbound lane and its estimated downlink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveQueueDelay {
    /// Receiving lane on the attachment.
    pub lane: u64,
    /// Increase in relative one-way delay above the current window minimum.
    pub delay: Duration,
    /// Absolute estimate when protocol SRTT was available at the window minimum.
    pub downlink: Option<Duration>,
    pub(crate) generation: u64,
}

/// Quality projected for an attachment's receive direction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReceiveQuality {
    /// Latest locally measured protocol SRTT of the path.
    pub rtt: Option<QualityObservation<Duration>>,
    /// Queue delay by inbound lane.
    pub queue_delay: Vec<QualityObservation<ReceiveQueueDelay>>,
    /// Latest timed delivery observation.
    pub delivery: Option<QualityObservation<PeerDelivery>>,
    /// Load for the same interval, as classified by the peer.
    pub load: Option<QualityObservation<DeliveryLoad>>,
    /// Timed physical evidence on the carrier binding.
    pub physical_loss: Option<QualityObservation<PeerPhysicalLoss>>,
    /// Cumulative accepted delivered bytes, including untimed observations.
    pub accepted_delivered: u128,
    /// The sequence of the last accepted report for this attachment.
    pub last_accepted_batch_sequence: u64,
    pub(crate) timing_generations: Vec<(u64, u64)>,
    pub(crate) connection: Option<CarrierConnId>,
}

/// Session receive-quality counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerQualityStats {
    /// Discarded without processing: entries whose cumulative delivered
    /// bytes exceeded the permitted bound, and reports the sender may not
    /// send where they arrived (a second one in a record, one in the first
    /// record of an attachment or lane, one in early data).
    pub discards: u64,
}

/// The ACK Time and the report of one received record, applied once the
/// record is complete.
#[derive(Debug, Clone, Default)]
pub(crate) struct RecordQuality {
    ack_time: Option<u64>,
    report: Option<(u64, Vec<PipeQualityEntry>)>,
}

impl RecordQuality {
    pub(crate) fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.report.as_ref().map_or(0, |(_, entries)| {
                entries.capacity() * size_of::<PipeQualityEntry>()
            })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.ack_time.is_none() && self.report.is_none()
    }

    pub(super) fn has_report(&self) -> bool {
        self.report.is_some()
    }

    pub(super) fn note(&mut self, frame: &Frame<'_>) {
        match frame {
            Frame::PipeAck(ack) => self.ack_time = ack.ack_time(),
            // At most one report per record counts.
            Frame::PipeQuality(report) if self.report.is_none() => {
                self.report = Some((report.sequence(), report.entries().collect()));
            }
            _ => {}
        }
    }
}

impl SessionCore {
    pub(super) fn discard_misplaced_peer_quality(&mut self) {
        let stats = &mut self.peer_quality.get_or_insert_default().stats;
        stats.discards = stats.discards.saturating_add(1);
    }
}

#[derive(Debug, Default)]
pub(super) struct PeerQuality {
    sent: BTreeMap<u64, PendingDelivery>,
    loss_source: Option<(CarrierSource, CarrierLossUnit)>,
    last_loss: HashMap<CarrierConnId, Instant>,
    received: BTreeMap<u64, Received>,
    sequence: u64,
    last_report: Option<Instant>,
    pub(super) stats: PeerQualityStats,
}

impl PeerQuality {
    pub(super) fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.sent.len() * size_of::<(u64, PendingDelivery)>()
            + self.last_loss.capacity() * size_of::<(CarrierConnId, Instant)>()
            + self.received.len() * size_of::<(u64, Received)>()
            + self
                .received
                .values()
                .flat_map(|entry| entry.lanes.values())
                .map(|lane| size_of::<(u64, Timeline)>() + lane.minima.len() * TIMING_COST)
                .sum::<usize>()
    }
}

/// Candidate entries for a record the batch writes anyway, committed at the
/// end of the first such record whose room takes at least one entry, after
/// its other frames and framing have been laid out.
pub(super) struct OfferedBatch {
    pub(super) sequence: u64,
    pub(super) entries: Vec<PipeQualityEntry>,
    at: Instant,
    physical: Vec<(u64, CarrierConnId, CarrierLoss)>,
}

impl OfferedBatch {
    /// How many leading entries fit in `room` bytes.
    pub(super) fn fitting(&self, room: usize) -> usize {
        let mut n = self.entries.len();
        let mut len = PipeQuality::new(self.sequence, &self.entries).encoded_len();
        while n > 0 && len > room {
            let before = varint::len(n as u64);
            n -= 1;
            len -= self.entries[n].encoded_len() + before - varint::len(n as u64);
        }
        n
    }
}

#[derive(Debug)]
struct PendingDelivery {
    sample: AckDelivery,
    loss: Option<(CarrierConnId, CarrierLoss)>,
}

impl PendingDelivery {
    fn merge(&mut self, next: &Self) -> bool {
        let previous = &mut self.sample;
        let sample = next.sample;
        if previous.end != sample.start
            || sample.end.duration_since(previous.start) > BATCH_GAP
            || previous.delivered > varint::MAX - sample.delivered
            || previous.load != DeliveryLoad::Backlogged && sample.load != DeliveryLoad::Backlogged
        {
            return false;
        }
        previous.end = sample.end;
        previous.delivered += sample.delivered;
        previous.load = DeliveryLoad::peer(previous.load.wire().min(sample.load.wire()));
        self.loss = self.loss.take().and_then(|(binding, mut loss)| {
            let (next_binding, next_loss) = next.loss.as_ref()?;
            if binding != *next_binding
                || loss.connection != next_loss.connection
                || loss.generation != next_loss.generation
                || loss.source != next_loss.source
                || loss.unit != next_loss.unit
                || loss.at != next_loss.since
            {
                return None;
            }
            loss.sent += next_loss.sent;
            loss.lost += next_loss.lost;
            loss.at = next_loss.at;
            (loss.sent <= varint::MAX).then_some((binding, loss))
        });
        true
    }
}

#[derive(Debug, Default)]
struct Received {
    accepted: u128,
    sequence: u64,
    sample: Option<PeerSample>,
    lanes: BTreeMap<u64, Timeline>,
}

#[derive(Debug)]
struct PeerSample {
    delivery: QualityObservation<PeerDelivery>,
    load: DeliveryLoad,
    loss: Option<PeerPhysicalLoss>,
}

#[derive(Debug, Default)]
struct Timeline {
    // The newest observation is the implicit tail. Keep only strictly
    // smaller predecessors. Each node owns its grant, including both links.
    #[expect(
        clippy::linkedlist,
        reason = "a deque retains capacity after expiry and requires funding both arrays during growth"
    )]
    minima: LinkedList<(Timing, Option<Reservation>)>,
    omitted: Option<Instant>,
    generation: u64,
    previous: Option<Instant>,
    newest: Option<Timing>,
}

#[derive(Debug, Clone, Copy)]
struct Timing {
    at: Instant,
    peer_stamp: u64,
    offset: i128,
    rtt: Option<Duration>,
}

const TIMING_COST: usize = size_of::<(Timing, Option<Reservation>, [usize; 2])>();

impl Timeline {
    fn expire(&mut self, now: Instant, window: Duration) {
        while self
            .minima
            .front()
            .is_some_and(|(x, _)| now.saturating_duration_since(x.at) >= window)
        {
            self.minima.pop_front();
        }
    }

    fn push(&mut self, sample: Timing, window: Duration, ledger: Option<&std::sync::Arc<Ledger>>) {
        if let Some(last) = self.newest {
            if sample.peer_stamp == last.peer_stamp {
                return;
            }
            let gap = sample.at.saturating_duration_since(last.at);
            let base = BATCH_GAP.max(sample.rtt.unwrap_or_default().saturating_mul(4));
            let gap_ns = gap.as_nanos();
            let allowance = base.as_nanos() + gap_ns.div_ceil(2_000_000) * 1000;
            if sample.peer_stamp < last.peer_stamp
                || u128::from(sample.peer_stamp - last.peer_stamp) * 1000 > gap_ns + allowance
            {
                self.minima.clear();
                self.omitted = None;
                self.previous = None;
                self.generation += 1;
            } else {
                self.previous = Some(last.at);
                self.expire(sample.at, window);
                while self
                    .minima
                    .back()
                    .is_some_and(|(x, _)| x.offset >= sample.offset)
                {
                    self.minima.pop_back();
                }
                if gap < window && last.offset < sample.offset {
                    let grant = ledger.and_then(|d| d.reserve_observation(TIMING_COST as u64));
                    if ledger.is_some() && grant.is_none() {
                        // ACK processing continues. A suffix cannot authorize
                        // an estimate while a missing minimum is still in scope.
                        self.minima.clear();
                        self.omitted = Some(last.at);
                    } else {
                        self.minima.push_back((last, grant));
                    }
                }
            }
        }
        self.newest = Some(sample);
    }

    fn projection(
        &self,
        lane: u64,
        now: Instant,
        window: Duration,
    ) -> Option<QualityObservation<ReceiveQueueDelay>> {
        let newest = self.newest?;
        let previous = self
            .previous
            .filter(|&at| now.duration_since(at) < window)?;
        if self
            .omitted
            .is_some_and(|at| now.saturating_duration_since(at) < window)
        {
            return None;
        }
        let minimum = self
            .minima
            .iter()
            .find(|(x, _)| now.duration_since(x.at) < window)
            .map_or(newest, |(x, _)| *x);
        let nanos = u128::try_from(newest.offset - minimum.offset).ok()?;
        let delay = Duration::new(
            u64::try_from(nanos / 1_000_000_000).ok()?,
            u32::try_from(nanos % 1_000_000_000).expect("nanoseconds within one second"),
        );
        Some(QualityObservation {
            source: QualitySource::Local,
            at: newest.at,
            valid_until: previous.min(minimum.at).checked_add(window),
            value: ReceiveQueueDelay {
                lane,
                delay,
                downlink: minimum.rtt.map(|srtt| (srtt / 2).saturating_add(delay)),
                generation: self.generation,
            },
        })
    }
}

impl DeliveryLoad {
    const fn wire(self) -> u64 {
        match self {
            Self::Unknown => 0,
            Self::ApplicationLimited => 1,
            Self::CreditLimited => 2,
            Self::LocallyLimited => 3,
            Self::Backlogged => 4,
        }
    }

    const fn peer(value: u64) -> Self {
        match value {
            1 => Self::ApplicationLimited,
            2 => Self::CreditLimited,
            3 => Self::LocallyLimited,
            4 => Self::Backlogged,
            _ => Self::Unknown,
        }
    }
}

impl SessionCore {
    /// Whether the records of a batch on `pipe` may carry a report: not the
    /// handshake, a Join first batch, the first attachment record or early
    /// data, and only on a non-held outbound direction that may carry control
    /// (an ACTIVE one, or the session's control pipe when none is).
    pub(super) fn can_offer_peer_quality(&self, pipe: u64, regular_batch: bool) -> bool {
        regular_batch
            && self.features.peer_quality
            && self.att(pipe).is_some_and(|attachment| {
                !attachment.held()
                    && attachment.out().is_some_and(|out| {
                        out.records() != 0
                            && (out.state() == OutState::Active || self.is_control_pipe(pipe))
                    })
            })
    }

    fn queue_delay_window(&self) -> Duration {
        if self.config.queue_delay_window.is_zero() {
            DEFAULT_QUEUE_WINDOW
        } else {
            self.config.queue_delay_window
        }
    }

    fn measured_receive_rtt(&self, id: u64) -> Option<(Instant, Duration)> {
        let attachment = self.att(id)?;
        let shared = attachment.physical_connection();
        let out = attachment
            .out()
            .filter(|out| out.est().sampled)
            .or_else(|| {
                let connection = shared?;
                self.atts
                    .iter()
                    .filter(|other| other.physical_connection() == Some(connection))
                    .filter_map(Attachment::out)
                    .filter(|out| out.est().sampled)
                    .max_by_key(|out| out.est().last_sample)
            })?;
        Some((out.est().last_sample?, out.est().srtt))
    }

    fn receive_protocol_rtt(&self, id: u64, now: Instant) -> Option<QualityObservation<Duration>> {
        let (at, rtt) = self.measured_receive_rtt(id)?;
        let age = self
            .config
            .rtt_evidence_validity
            .unwrap_or(super::estimator::RTT_EVIDENCE_WINDOW);
        (now.saturating_duration_since(at) < age).then(|| QualityObservation {
            source: QualitySource::Local,
            at,
            valid_until: at.checked_add(age),
            value: rtt,
        })
    }

    pub(super) fn timing_deadline(&self) -> Option<Instant> {
        let window = self.queue_delay_window();
        self.peer_quality
            .as_ref()?
            .received
            .values()
            .flat_map(|r| r.lanes.values())
            .filter_map(|lane| lane.minima.front()?.0.at.checked_add(window))
            .min()
    }

    pub(super) fn expire_timing(&mut self, now: Instant) {
        let window = self.queue_delay_window();
        if let Some(state) = self.peer_quality.as_mut() {
            for lane in state
                .received
                .values_mut()
                .flat_map(|r| r.lanes.values_mut())
            {
                lane.expire(now, window);
            }
        }
    }

    pub(super) fn clear_timing(&mut self) {
        if let Some(state) = self.peer_quality.as_mut() {
            for received in state.received.values_mut() {
                received.lanes.clear();
            }
        }
    }

    pub(super) fn finish_peer_quality(&mut self, record: RecordQuality, now: Instant) {
        let id = self.rx;
        let Some(inp) = self.att(id).and_then(Attachment::inp) else {
            return;
        };
        let lane = inp.lane_number(self.rx_lane);
        let rtt = self.measured_receive_rtt(id).map(|(_, rtt)| rtt);
        let window = self.queue_delay_window();
        if let Some(peer_stamp) = record.ack_time
            && self.state < State::Closing
        {
            let ledger = self.write_domain().cloned();
            let offset = i128::try_from(now.saturating_duration_since(self.clock_epoch).as_nanos())
                .expect("Duration fits i128")
                - i128::from(peer_stamp) * 1000;
            self.peer_quality
                .get_or_insert_default()
                .received
                .entry(id)
                .or_default()
                .lanes
                .entry(lane)
                .or_default()
                .push(
                    Timing {
                        at: now,
                        peer_stamp,
                        offset,
                        rtt,
                    },
                    window,
                    ledger.as_ref(),
                );
        }
        let Some((sequence, entries)) = record.report else {
            return;
        };
        // The report path's ACK Time-based estimate, from this record's PIPE_ACK
        // or earlier ones on the lane, else half its measured SRTT.
        let downlink = self
            .peer_quality
            .as_deref()
            .and_then(|state| state.received.get(&id)?.lanes.get(&lane))
            .and_then(|timeline| timeline.projection(lane, now, window)?.value.downlink)
            .or(rtt.map(|rtt| rtt / 2));
        let max_age = self
            .config
            .peer_quality_max_age
            .unwrap_or(DEFAULT_REPORT_AGE);
        for entry in entries {
            let Some(attachment) = self.att(entry.pipe_id).filter(|a| !a.unattached()) else {
                continue;
            };
            let Some(inp) = attachment.inp() else {
                continue;
            };
            let loss = entry.loss.and_then(|(sent, lost)| {
                Some(PeerPhysicalLoss {
                    connection: attachment.physical_connection()?.clone(),
                    batch_sequence: sequence,
                    sent,
                    lost,
                })
            });
            if entry.loss.is_some_and(|(sent, lost)| lost > sent) {
                continue;
            }
            let limit = u128::from(inp.bytes_received())
                + u128::from(self.config.initial_connection_receive_window);
            let state = self.peer_quality.get_or_insert_default();
            let received = state.received.entry(entry.pipe_id).or_default();
            if sequence <= received.sequence {
                continue;
            }
            let accepted = received.accepted + u128::from(entry.delivered);
            if accepted > limit {
                state.stats.discards += 1;
                continue;
            }
            received.accepted = accepted;
            received.sequence = sequence;
            received.sample = downlink.and_then(|downlink| {
                let delay = Duration::from_micros(entry.report_delay).saturating_add(downlink);
                if delay >= max_age {
                    return None;
                }
                let at = now.checked_sub(delay)?;
                let start = at.checked_sub(Duration::from_micros(entry.interval))?;
                let bytes_per_second = u64::try_from(
                    u128::from(entry.delivered) * 1_000_000 / u128::from(entry.interval),
                )
                .unwrap_or(u64::MAX);
                Some(PeerSample {
                    delivery: QualityObservation {
                        source: QualitySource::Peer,
                        at,
                        valid_until: at.checked_add(max_age),
                        value: PeerDelivery {
                            start,
                            bytes: entry.delivered,
                            bytes_per_second,
                        },
                    },
                    load: DeliveryLoad::peer(entry.load),
                    loss,
                })
            });
        }
    }

    pub(super) fn receive_quality(&self, attachment: &Attachment, now: Instant) -> ReceiveQuality {
        let id = attachment.id();
        let mut view = ReceiveQuality {
            rtt: self.receive_protocol_rtt(id, now),
            connection: attachment.physical_connection().cloned(),
            ..Default::default()
        };
        let Some(state) = self.peer_quality.as_deref() else {
            return view;
        };
        if let Some(received) = state.received.get(&id) {
            view.accepted_delivered = received.accepted;
            view.last_accepted_batch_sequence = received.sequence;
            for (&lane, timing) in &received.lanes {
                view.timing_generations.push((lane, timing.generation));
                if let Some(sample) = timing.projection(lane, now, self.queue_delay_window()) {
                    view.queue_delay.push(sample);
                }
            }
            if let Some(sample) = received
                .sample
                .as_ref()
                .filter(|s| current(&s.delivery, now))
            {
                view.delivery = Some(sample.delivery.clone());
                view.load = Some(QualityObservation {
                    source: QualitySource::Peer,
                    at: sample.delivery.at,
                    valid_until: sample.delivery.valid_until,
                    value: sample.load,
                });
            }
        }
        if let Some(connection) = attachment.physical_connection() {
            view.physical_loss = self
                .atts
                .iter()
                .filter(|other| {
                    other.physical_connection() == Some(connection) && other.inp().is_some()
                })
                .filter_map(|other| state.received.get(&other.id()))
                .filter_map(|received| {
                    let sample = received
                        .sample
                        .as_ref()
                        .filter(|s| current(&s.delivery, now))?;
                    let loss = sample
                        .loss
                        .as_ref()
                        .filter(|loss| &loss.connection == connection)?;
                    Some(QualityObservation {
                        source: QualitySource::Peer,
                        at: sample.delivery.at,
                        valid_until: sample.delivery.valid_until,
                        value: loss.clone(),
                    })
                })
                .max_by_key(|loss| loss.value.batch_sequence);
        }
        view
    }

    pub(in crate::proto::session) fn peer_quality_retired(&mut self, id: u64) {
        if let Some(state) = self.peer_quality.as_deref_mut() {
            state.received.remove(&id);
            state.sent.remove(&id);
            state.last_loss.retain(|connection, _| {
                self.atts
                    .iter()
                    .any(|a| a.physical_connection() == Some(connection))
            });
        }
    }

    pub(super) fn observe_delivery(&mut self, id: u64) {
        if !self.features.peer_quality {
            return;
        }
        let Some(attachment) = self.att(id) else {
            return;
        };
        let Some(sample) = attachment.out().and_then(|out| out.est().ack_delivery) else {
            return;
        };
        let interval = micros(sample.end.duration_since(sample.start));
        if !(1..=1_000_000).contains(&interval)
            || sample.delivered > varint::MAX
            || sample.delivered == 0 && sample.load == DeliveryLoad::ApplicationLimited
        {
            return;
        }
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        let loss = attachment.compatible_loss(sample);
        #[cfg(not(all(any(feature = "tokio", feature = "blocking"), not(loom))))]
        let loss = None;
        let next = PendingDelivery { sample, loss };
        let state = self.peer_quality.get_or_insert_default();
        if !state
            .sent
            .get_mut(&id)
            .is_some_and(|pending| pending.merge(&next))
        {
            state.sent.insert(id, next);
        }
    }

    /// Offers the pending observations to the records of the batch, when
    /// the batch spacing allows a report. Nothing is scheduled: a batch
    /// that writes no record drops the offer.
    pub(super) fn offer_peer_quality(&mut self, records: &mut Records<'_>, now: Instant) {
        if !records.allow_peer_quality
            || records.offered_quality.is_some()
            || records.committed_quality.is_some()
            || !(State::Active..=State::Draining).contains(&self.state)
        {
            return;
        }
        let Some(state) = self.peer_quality.as_deref() else {
            return;
        };
        if state.sequence == varint::MAX
            || state.sent.is_empty()
            || state
                .last_report
                .is_some_and(|last| now.duration_since(last) < BATCH_GAP)
        {
            return;
        }
        let limit = records.max_record().min(MAX_PIPE_QUALITY_SIZE);
        let sequence = state.sequence + 1;
        let mut used =
            varint::len(crate::proto::frame::FrameType::PIPE_QUALITY.0) + varint::len(sequence);
        let mut entries = Vec::new();
        let mut sources: Vec<(u64, CarrierConnId, CarrierLoss)> = Vec::new();
        let mut loss_source = state.loss_source;
        for (&pipe_id, pending) in &state.sent {
            let sample = pending.sample;
            let interval = micros(sample.end.duration_since(sample.start));
            let report_delay = micros(now.duration_since(sample.end));
            if report_delay > varint::MAX {
                continue;
            }
            let physical = pending.loss.as_ref().filter(|(binding, loss)| {
                loss_source.is_none_or(|source| source == (loss.source, loss.unit))
                    && state
                        .last_loss
                        .get(binding)
                        .is_none_or(|&end| end <= loss.since)
                    && sources
                        .iter()
                        .all(|(_, other, captured)| other != binding || captured.at <= loss.since)
            });
            let entry = PipeQualityEntry {
                pipe_id,
                interval,
                report_delay,
                delivered: sample.delivered,
                load: sample.load.wire(),
                loss: physical.map(|(_, loss)| (loss.sent, loss.lost)),
            };
            let len = entry.encoded_len();
            if used + len + varint::len(entries.len() as u64 + 1) <= limit {
                entries.push(entry);
                used += len;
                if let Some((binding, loss)) = physical {
                    loss_source = Some((loss.source, loss.unit));
                    sources.push((pipe_id, binding.clone(), loss.clone()));
                }
            }
        }
        if entries.is_empty() {
            return;
        }
        records.offered_quality = Some(OfferedBatch {
            sequence,
            entries,
            at: now,
            physical: sources,
        });
    }

    pub(super) fn peer_quality_committed(&mut self, batch: Option<OfferedBatch>) {
        let Some(batch) = batch else { return };
        let state = self
            .peer_quality
            .as_deref_mut()
            .expect("offered a quality report");
        for entry in &batch.entries {
            state.sent.remove(&entry.pipe_id);
        }
        let last = batch.entries.last().expect("nonempty batch").pipe_id;
        for (_, binding, loss) in batch
            .physical
            .into_iter()
            .take_while(|(id, _, _)| *id <= last)
        {
            state.loss_source = Some((loss.source, loss.unit));
            state.last_loss.insert(binding, loss.at);
        }
        state.sequence = batch.sequence;
        state.last_report = Some(batch.at);
    }
}

fn current<T>(sample: &QualityObservation<T>, now: Instant) -> bool {
    sample.valid_until.is_none_or(|until| now < until)
}

fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

#[cfg(all(test, any(feature = "tokio", feature = "blocking"), not(loom)))]
mod tests;
