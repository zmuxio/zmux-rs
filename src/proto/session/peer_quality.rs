//! Peer-reported delivery and the receive path's local ACK timing observations.

use std::collections::{BTreeMap, HashMap, LinkedList};
use std::time::{Duration, Instant};

use crate::proto::frame::{
    Frame, MAX_PIPE_QUALITY_SIZE, PipeQuality, PipeQualityEntry, PipeQualityLoss,
};
use crate::proto::memory::{Ledger, Reservation};
use crate::proto::varint;

use super::output::Records;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
use super::pipes::CarrierCounters;
use super::pipes::{Attachment, Attachments};
use super::reading::{EvidenceKind, Reading, after, flow_life};
use super::snapshot::{PipeLinks, limit_reading};
use super::{
    AckDelivery, CarrierConnId, CounterSample, DeliveryLoad, Loss, OutState, SendLimit,
    SessionCore, State,
};

const BATCH_GAP: Duration = Duration::from_secs(1);
const DEFAULT_QUEUE_WINDOW: Duration = Duration::from_secs(30);
const DEFAULT_REPORT_AGE: Duration = Duration::from_secs(60);

/// What a report says of one interval, placed on the local clock.
#[derive(Debug, Clone, Copy)]
struct Reported<T> {
    /// The interval as the peer gave it, and its end here.
    interval: Duration,
    at: Instant,
    /// When the report arrived.
    received_at: Instant,
    value: T,
}

impl<T> Reported<T> {
    /// Reports are at least `BATCH_GAP` apart: until the one that covers the
    /// next interval can be here, this is the latest. It stays evidence for
    /// `window` after its interval.
    fn reading<U>(&self, value: U, window: Duration, now: Instant) -> Reading<U> {
        let life = BATCH_GAP.saturating_add(flow_life(self.interval));
        let until = after(self.received_at, life);
        Reading::new(value, self.at, until, self.interval, now)
            .proving_until(after(self.at, window))
    }
}

/// Delivery on the receive direction.
#[derive(Debug, Clone, Copy)]
struct Delivery {
    /// Delivered zmux bytes.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the report's contract is tested on it")
    )]
    bytes: u64,
    bytes_per_second: u64,
    load: DeliveryLoad,
}

/// What a physical carrier's counters gained between two of the peer's samples.
#[derive(Debug, Clone, Copy)]
struct CarrierGain {
    /// The pipe the report named it by.
    pipe: u64,
    sent: u64,
    lost: u64,
}

/// Relative delay on an ordered inbound lane and its estimated downlink.
#[derive(Debug, Clone, Copy)]
struct QueueDelay {
    at: Instant,
    valid_until: Instant,
    /// Increase in relative one-way delay above the current window minimum.
    delay: Duration,
    /// Absolute estimate when protocol SRTT was available at the window minimum.
    downlink: Option<Duration>,
    /// Delays of another one are not comparable.
    generation: u64,
}

/// What only the peer, or only its clock, can tell of an inbound pipe.
#[derive(Debug, Default)]
pub(super) struct PeerReadings {
    pub(super) extra_delay: Reading<Duration>,
    pub(super) loss: Reading<Loss>,
    pub(super) limit: Reading<SendLimit>,
    pub(super) throughput: Reading<u64>,
}

/// Session receive-quality counters.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct PeerQualityStats {
    /// Discarded without processing: entries whose cumulative delivered
    /// bytes exceeded the permitted bound, and reports the sender may not
    /// send where they arrived (a second one in a record, one in the first
    /// record of an attachment or lane, one in early data).
    pub(super) discards: u64,
}

/// The ACK Time and the report of one received record, applied once the
/// record is complete.
#[derive(Debug, Clone, Default)]
pub(crate) struct RecordQuality {
    ack_time: Option<u64>,
    report: Option<Box<Report>>,
}

/// The contents of a received report.
#[derive(Debug, Clone)]
struct Report {
    sequence: u64,
    entries: Vec<PipeQualityEntry>,
    losses: Vec<PipeQualityLoss>,
}

impl RecordQuality {
    pub(crate) fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.report.as_ref().map_or(0, |report| {
                size_of::<Report>()
                    + report.entries.capacity() * size_of::<PipeQualityEntry>()
                    + report.losses.capacity() * size_of::<PipeQualityLoss>()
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
                self.report = Some(Box::new(Report {
                    sequence: report.sequence(),
                    entries: report.entries().collect(),
                    losses: report.losses().collect(),
                }));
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
    /// The spans of each pipe's delivery windows not yet reported.
    pub(super) sent: BTreeMap<u64, Unreported>,
    /// What the physical carriers this session sends on lost since its last
    /// report of each, by their sampled identity.
    unreported_losses: HashMap<CarrierConnId, UnreportedLoss>,
    received: BTreeMap<u64, Received>,
    /// The peer's loss reports, one for each physical carrier they arrived for.
    received_losses: Vec<ReceivedLoss>,
    /// The offer the last batch had no room for, for its buffers: while
    /// nothing fits, every batch makes one.
    spare: Option<Box<OfferedBatch>>,
    sequence: u64,
    /// Losses take the room of the next report before deliveries: changes
    /// after a report that left out an entry.
    losses_first: bool,
    last_report: Option<Instant>,
    pub(super) stats: PeerQualityStats,
}

impl PeerQuality {
    /// Entries and reports discarded without processing.
    pub(super) fn discards(&self) -> u64 {
        self.stats.discards
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.sent.len() * size_of::<(u64, Unreported)>()
            + self.unreported_losses.capacity() * size_of::<(CarrierConnId, UnreportedLoss)>()
            + self.received.len() * size_of::<(u64, Received)>()
            + self.received_losses.capacity() * size_of::<ReceivedLoss>()
            + self.spare.as_deref().map_or(0, OfferedBatch::heap_bytes)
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
#[derive(Debug)]
pub(super) struct OfferedBatch {
    pub(super) sequence: u64,
    pub(super) entries: Vec<PipeQualityEntry>,
    pub(super) losses: Vec<PipeQualityLoss>,
    at: Instant,
    losses_first: bool,
    /// An entry did not fit.
    incomplete: bool,
}

impl OfferedBatch {
    const fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.entries.capacity() * size_of::<PipeQualityEntry>()
            + self.losses.capacity() * size_of::<PipeQualityLoss>()
    }

    /// Keeps the entries that fit in `room` bytes together, those of the
    /// preferred table first. `false`, with nothing changed, when none does.
    pub(super) fn fit(&mut self, room: usize) -> bool {
        // The type, the sequence and the counts of two empty tables.
        let header = PipeQuality::new(self.sequence, &[], &[]).encoded_len();
        let Some(mut left) = room.min(MAX_PIPE_QUALITY_SIZE).checked_sub(header) else {
            return false;
        };
        let shortest = self
            .entries
            .iter()
            .map(PipeQualityEntry::encoded_len)
            .chain(self.losses.iter().map(PipeQualityLoss::encoded_len))
            .min();
        if shortest.is_none_or(|len| len > left) {
            return false;
        }
        let offered = self.entries.len() + self.losses.len();
        if self.losses_first {
            fill(&mut self.losses, &mut left, PipeQualityLoss::encoded_len);
        }
        fill(&mut self.entries, &mut left, PipeQualityEntry::encoded_len);
        if !self.losses_first {
            fill(&mut self.losses, &mut left, PipeQualityLoss::encoded_len);
        }
        self.incomplete = self.entries.len() + self.losses.len() < offered;
        true
    }
}

/// Keeps the entries of a table that fit in the `left` bytes, with what they
/// add to its count.
fn fill<T>(table: &mut Vec<T>, left: &mut usize, encoded_len: impl Fn(&T) -> usize) {
    let mut kept = 0;
    table.retain(|entry| {
        let len = encoded_len(entry) + varint::len(kept + 1) - varint::len(kept);
        if len > *left {
            return false;
        }
        *left -= len;
        kept += 1;
        true
    });
}

/// The spans of one pipe that no report carried yet. A window chained to the
/// pending span extends it, the intervals and bytes added and the weakest
/// load taken, while the span stays within `BATCH_GAP`;
/// otherwise the pending span is complete and waits as the ready one. A
/// report carries one span of a pipe and reports are at least 1 s apart, so
/// a span completed while the ready one waits replaces it: reports are the
/// latest samples, not an account of every byte.
#[derive(Debug, Default)]
pub(super) struct Unreported {
    pending: Option<AckDelivery>,
    ready: Option<AckDelivery>,
}

impl Unreported {
    /// Adds a delivery window to the next report.
    pub(super) fn add(&mut self, next: AckDelivery, chained: bool) {
        if let Some(span) = &mut self.pending {
            if chained && span.extend(next) {
                return;
            }
            self.ready = self.pending.take();
        }
        self.pending = Some(next);
    }

    /// The span the next report carries: the ready one first.
    pub(super) fn report(&self) -> Option<AckDelivery> {
        self.ready.or(self.pending)
    }

    /// A report carried it.
    pub(super) fn reported(&mut self) {
        if self.ready.take().is_none() {
            self.pending = None;
        }
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.ready.is_none() && self.pending.is_none()
    }

    /// Where the pending span ends.
    #[cfg(all(
        test,
        zmux_dev_checkout,
        any(feature = "tokio", feature = "blocking"),
        not(loom)
    ))]
    pub(super) fn pending_end(&self) -> Option<Instant> {
        self.pending.map(|span| span.end)
    }
}

impl AckDelivery {
    /// Extends this span with the window `next` chained to it, when the
    /// result stays within one entry.
    fn extend(&mut self, next: Self) -> bool {
        let interval = self.interval + next.interval;
        if interval > BATCH_GAP || self.delivered > varint::MAX - next.delivered {
            return false;
        }
        self.end = next.end;
        self.interval = interval;
        self.delivered += next.delivered;
        self.bytes_per_second =
            u64::try_from(u128::from(self.delivered) * 1_000_000_000 / interval.as_nanos().max(1))
                .unwrap_or(u64::MAX);
        self.load = DeliveryLoad::peer(self.load.wire().min(next.load.wire()));
        true
    }
}

#[derive(Debug, Default)]
struct Received {
    accepted: u128,
    sequence: u64,
    delivery: Option<Reported<Delivery>>,
    lanes: BTreeMap<u64, Timeline>,
}

/// The physical carrier a pipe receives on, as far as it is known: without an
/// identity nothing tells which pipes share it, and the pipe is a scope of its
/// own.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LossScope {
    Carrier(CarrierConnId),
    Pipe(u64),
}

impl LossScope {
    fn of(attachment: &Attachment) -> Self {
        attachment.physical_connection().map_or_else(
            || Self::Pipe(attachment.id()),
            |id| Self::Carrier(id.clone()),
        )
    }

    fn covers(&self, attachment: &Attachment) -> bool {
        match (self, attachment.physical_connection()) {
            (Self::Carrier(own), Some(carrier)) => own == carrier,
            (Self::Pipe(own), None) => *own == attachment.id(),
            _ => false,
        }
    }
}

/// The loss reports of one physical carrier, whichever of its pipes named it:
/// their sequence is apart from that of any delivery entry.
#[derive(Debug)]
struct ReceivedLoss {
    scope: LossScope,
    sequence: u64,
    latest: Option<Reported<CarrierGain>>,
}

/// The loss of one physical carrier that no report carried yet.
#[derive(Debug, Default)]
struct UnreportedLoss {
    /// The sample the last report ended at, or the first one since the
    /// carrier was attached.
    from: Option<CounterSample>,
    /// What the counters gained from there to a later sample.
    due: Option<LossSpan>,
}

#[derive(Debug)]
struct LossSpan {
    to: CounterSample,
    /// Microseconds between the two samples.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    interval: u64,
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    sent: u64,
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    lost: u64,
}

impl UnreportedLoss {
    /// Counts up to `next`, the carrier's latest sample. Only a sample that
    /// does not compare with the start moves it.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn extend(&mut self, next: CounterSample) {
        self.due = None;
        let Some(from) = &self.from else {
            self.from = Some(next);
            return;
        };
        // A QUIC loss retraction with no new sends preserves sampled_at.
        // Compare counters even then, so it corrects the next baseline.
        let Some(interval) = next.sampled_at.checked_duration_since(from.sampled_at) else {
            return;
        };
        let same_counters = from.source == next.source && from.generation == next.generation;
        let gained = from
            .counts
            .zip(next.counts)
            .filter(|(from, to)| same_counters && from.unit == to.unit)
            .and_then(|(from, to)| {
                Some((
                    to.sent.checked_sub(from.sent)?,
                    to.lost.checked_sub(from.lost)?,
                ))
            })
            .filter(|(sent, _)| *sent <= varint::MAX);
        let Some((sent, lost)) = gained else {
            self.from = Some(next);
            return;
        };
        let interval = micros(interval);
        // Packets sent before the start can be declared lost after it. Until
        // the sent count covers them, the start stays.
        if interval > 0 && sent > 0 && lost <= sent {
            self.due = Some(LossSpan {
                to: next,
                interval,
                sent,
                lost,
            });
        }
    }

    /// A report carried it.
    fn reported(&mut self) {
        if let Some(span) = self.due.take() {
            self.from = Some(span.to);
        }
    }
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
    rtt: Option<Duration>,
}

impl Timing {
    // Compare intervals on each clock, independent of either clock's origin.
    fn delay_since(self, prior: Self) -> Duration {
        self.at
            .saturating_duration_since(prior.at)
            .saturating_sub(Duration::from_micros(self.peer_stamp - prior.peer_stamp))
    }
}

const TIMING_COST: usize = size_of::<(Timing, Option<Reservation>, [usize; 2])>();

impl Timeline {
    /// Delays from now on are not comparable with the former ones.
    fn restart(&mut self) {
        self.minima.clear();
        self.omitted = None;
        self.previous = None;
        self.newest = None;
        self.generation += 1;
    }

    fn expire(&mut self, now: Instant, window: Duration) {
        while self
            .minima
            .front()
            .is_some_and(|(x, _)| now.saturating_duration_since(x.at) >= window)
        {
            self.minima.pop_front();
        }
    }

    /// Takes a timed acknowledgement. Whether it compares with the last one.
    fn push(
        &mut self,
        sample: Timing,
        window: Duration,
        ledger: Option<&std::sync::Arc<Ledger>>,
    ) -> bool {
        let mut compares = false;
        if let Some(last) = self.newest {
            if sample.peer_stamp == last.peer_stamp {
                return false;
            }
            let gap = sample.at.saturating_duration_since(last.at);
            let base = BATCH_GAP.max(sample.rtt.unwrap_or_default().saturating_mul(4));
            let gap_ns = gap.as_nanos();
            let allowance = base.as_nanos() + gap_ns.div_ceil(2_000_000) * 1000;
            if sample.peer_stamp < last.peer_stamp
                || u128::from(sample.peer_stamp - last.peer_stamp) * 1000 > gap_ns + allowance
            {
                self.restart();
            } else {
                compares = true;
                self.previous = Some(last.at);
                self.expire(sample.at, window);
                while self
                    .minima
                    .back()
                    .is_some_and(|(x, _)| sample.delay_since(*x).is_zero())
                {
                    self.minima.pop_back();
                }
                if gap < window && !sample.delay_since(last).is_zero() {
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
        compares
    }

    fn projection(&self, now: Instant, window: Duration) -> Option<QueueDelay> {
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
        let delay = newest.delay_since(minimum);
        Some(QueueDelay {
            at: newest.at,
            valid_until: after(previous.min(minimum.at), window),
            delay,
            downlink: minimum.rtt.map(|srtt| (srtt / 2).saturating_add(delay)),
            generation: self.generation,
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
                            && (out.state() == OutState::Active && !out.awaiting_proof()
                                || self.is_control_pipe(pipe))
                    })
            })
    }

    fn queue_delay_window(&self) -> Duration {
        if self.config.scheduling.queue_delay_window.is_zero() {
            DEFAULT_QUEUE_WINDOW
        } else {
            self.config.scheduling.queue_delay_window
        }
    }

    fn measured_receive_rtt(&self, id: u64) -> Option<Duration> {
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
        Some(out.est().srtt)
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
        let rtt = self.measured_receive_rtt(id);
        let window = self.queue_delay_window();
        if let Some(peer_stamp) = record.ack_time
            && self.state < State::Closing
        {
            let ledger = self.write_domain().cloned();
            let compares = self
                .peer_quality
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
                        rtt,
                    },
                    window,
                    ledger.as_ref(),
                );
            if compares {
                self.quality_measured(id, now);
            }
        }
        let Some(report) = record.report else {
            return;
        };
        // The report path's ACK Time-based estimate, from this record's PIPE_ACK
        // or earlier ones on the lane, else half its measured SRTT.
        let downlink = self
            .peer_quality
            .as_deref()
            .and_then(|state| state.received.get(&id)?.lanes.get(&lane))
            .and_then(|timeline| timeline.projection(now, window)?.downlink)
            .or(rtt.map(|rtt| rtt / 2));
        let max_age = self
            .config
            .scheduling
            .peer_quality_max_age
            .unwrap_or(DEFAULT_REPORT_AGE);
        // Delivery and loss have intervals of their own: either can be out of
        // reach without the other.
        let placed = |delay, interval| place(now, downlink?, delay, interval, max_age);
        let sequence = report.sequence;
        for entry in report.entries {
            let Some(inp) = self
                .reported_attachment(entry.pipe_id)
                .and_then(Attachment::inp)
            else {
                continue;
            };
            let limit = u128::from(inp.bytes_received())
                + u128::from(self.config.windows.initial_connection_receive_window);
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
            received.delivery = placed(entry.report_delay, entry.interval).map(|at| {
                let bytes_per_second = u64::try_from(
                    u128::from(entry.delivered) * 1_000_000 / u128::from(entry.interval),
                )
                .unwrap_or(u64::MAX);
                Reported {
                    interval: Duration::from_micros(entry.interval),
                    at,
                    received_at: now,
                    value: Delivery {
                        bytes: entry.delivered,
                        bytes_per_second,
                        load: DeliveryLoad::peer(entry.load),
                    },
                }
            });
            if received.delivery.is_some() {
                self.quality_measured(entry.pipe_id, now);
            }
        }
        for loss in report.losses {
            let Some(attachment) = self.reported_attachment(loss.pipe_id) else {
                continue;
            };
            if loss.lost > loss.sent {
                continue;
            }
            let scope = LossScope::of(attachment);
            let received = self
                .peer_quality
                .get_or_insert_default()
                .received_loss(scope);
            if sequence <= received.sequence {
                continue;
            }
            received.sequence = sequence;
            if let Some(at) = placed(loss.delay, loss.interval) {
                received.latest = Some(Reported {
                    interval: Duration::from_micros(loss.interval),
                    at,
                    received_at: now,
                    value: CarrierGain {
                        pipe: loss.pipe_id,
                        sent: loss.sent,
                        lost: loss.lost,
                    },
                });
                self.quality_measured(loss.pipe_id, now);
            }
        }
    }

    /// The current inbound attachment a report entry names.
    fn reported_attachment(&self, id: u64) -> Option<&Attachment> {
        self.atts
            .get(id)
            .filter(|attachment| !attachment.unattached() && attachment.inp().is_some())
    }

    pub(super) fn peer_readings(
        &self,
        attachment: &Attachment,
        now: Instant,
        links: &PipeLinks<'_>,
    ) -> PeerReadings {
        let mut view = PeerReadings::default();
        let Some(state) = self.peer_quality.as_deref() else {
            return view;
        };
        if let Some(received) = state.received.get(&attachment.id()) {
            let window = self.queue_delay_window();
            let newest = received
                .lanes
                .iter()
                .filter_map(|(&lane, timing)| Some((lane, timing.projection(now, window)?)))
                .max_by_key(|(_, sample)| sample.at);
            if let Some((lane, x)) = newest {
                view.extra_delay = Reading::new(x.delay, x.at, x.valid_until, Duration::ZERO, now);
                let kind = EvidenceKind::ExtraDelay;
                view.extra_delay
                    .bind(links.receive, kind, x.generation, lane);
            }
            if let Some(d) = &received.delivery {
                view.throughput = d
                    .reading(d.value.bytes_per_second, links.window, now)
                    .rate();
                view.limit = limit_reading(&view.throughput, d.value.load);
                let version = received.sequence;
                view.throughput
                    .bind(links.receive, EvidenceKind::PeerThroughput, version, 0);
                view.limit
                    .bind(links.receive, EvidenceKind::Limit, version, 0);
            }
        }
        let loss = state
            .received_losses
            .iter()
            .find(|loss| loss.scope.covers(attachment))
            .and_then(|loss| loss.latest.as_ref())
            .filter(|loss| loss.value.sent != 0);
        if let Some(loss) = loss {
            let CarrierGain { pipe, sent, lost } = loss.value;
            let value = Loss {
                sent,
                lost,
                unit: None,
                carrier_id: attachment.carrier_id().cloned(),
            };
            view.loss = loss.reading(value, links.window, now);
            view.loss.bind(links.receive, EvidenceKind::Loss, 0, pipe);
        }
        view
    }

    /// Whether the delay of `lane` is still counted from where it was in
    /// `generation`.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(super) fn lane_timing_stands(&self, pipe: u64, lane: u64, generation: u64) -> bool {
        self.peer_quality
            .as_deref()
            .and_then(|state| state.received.get(&pipe)?.lanes.get(&lane))
            .is_some_and(|timing| timing.generation == generation)
    }

    /// Pipe `id`, so far of an unknown carrier, turned out to be on
    /// `connection`: what was reported for it alone counts for that carrier,
    /// whose later report stays.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(super) fn peer_quality_identified(&mut self, id: u64, connection: &CarrierConnId) {
        let Some(state) = self.peer_quality.as_deref_mut() else {
            return;
        };
        let own = LossScope::Pipe(id);
        let Some(at) = state.received_losses.iter().position(|l| l.scope == own) else {
            return;
        };
        let own = state.received_losses.swap_remove(at);
        let carrier = state.received_loss(LossScope::Carrier(connection.clone()));
        if own.sequence > carrier.sequence {
            carrier.sequence = own.sequence;
            if own.latest.is_some() {
                carrier.latest = own.latest;
            }
        }
    }

    /// Pipe `id` continues on another path.
    pub(super) fn peer_quality_path_changed(&mut self, id: u64) {
        let (Some(state), Some(attachment)) = (self.peer_quality.as_deref_mut(), self.atts.get(id))
        else {
            return;
        };
        if let Some(received) = state.received.get_mut(&id) {
            received.delivery = None;
            received.lanes.values_mut().for_each(Timeline::restart);
        }
        for loss in &mut state.received_losses {
            if loss.scope.covers(attachment) {
                loss.latest = None;
            }
        }
        // The next report starts at the carrier's latest sample.
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        if let Some(counters) = self.atts.get_mut(id).and_then(Attachment::counters_mut) {
            if let Some(loss) = state.unreported_losses.get_mut(&counters.carrier) {
                *loss = UnreportedLoss::default();
            }
            counters.examined = None;
        }
    }

    pub(in crate::proto::session) fn peer_quality_retired(&mut self, id: u64) {
        if let Some(state) = self.peer_quality.as_deref_mut() {
            state.received.remove(&id);
            state.sent.remove(&id);
            state
                .received_losses
                .retain(|loss| self.atts.iter().any(|a| loss.scope.covers(a)));
            state.unreported_losses.retain(|carrier, _| {
                self.atts
                    .iter()
                    .any(|attachment| sampled_carrier(attachment) == Some(carrier))
            });
        }
    }

    /// Adds the delivery window `sample` of pipe `id` to its next report;
    /// `chained`: it starts where the pipe's previous window ended.
    pub(super) fn observe_delivery(&mut self, id: u64, sample: AckDelivery, chained: bool) {
        let interval = micros(sample.interval);
        if interval == 0
            || sample.delivered > varint::MAX
            || sample.delivered == 0 && sample.load == DeliveryLoad::ApplicationLimited
        {
            return;
        }
        self.peer_quality
            .get_or_insert_default()
            .sent
            .entry(id)
            .or_default()
            .add(sample, chained);
    }

    /// Gives pipe `id` the counter samples of its physical carrier, for its
    /// loss and, if the pipe sends, for the loss in this session's reports.
    /// The loss counts from the sample present now, else from the first one to
    /// complete.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn set_pipe_counters(
        &mut self,
        id: super::PipeId,
        cache: &std::sync::Arc<crate::driver::carrier_stats::Cache>,
    ) {
        let now = self.now;
        let (Some(attachment), Some(carrier)) = (self.att_mut(id.0), cache.identity()) else {
            return;
        };
        attachment.set_counters(CarrierCounters {
            cache: std::sync::Arc::downgrade(cache),
            carrier,
            examined: None,
            noticed: 0,
            sample_due: now,
            turn: None,
            turned: None,
            open: false,
        });
        self.request_sample(id.0, now);
    }

    /// The peer acknowledged new bytes of pipe `id`: keeps the counters of its
    /// carrier sampled for the next report. Between requests this compares
    /// one time.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[inline]
    pub(super) fn sample_carrier(&mut self, id: u64, now: Instant) {
        if self.features.peer_quality
            && self
                .att(id)
                .and_then(Attachment::counters)
                .is_some_and(|counters| now >= counters.sample_due)
        {
            self.request_sample(id, now);
        }
    }

    #[cfg(not(all(any(feature = "tokio", feature = "blocking"), not(loom))))]
    #[expect(clippy::unused_self, reason = "only a driver has carriers to sample")]
    pub(super) const fn sample_carrier(&self, _id: u64, _now: Instant) {}

    /// Takes note of the latest sample and asks for a newer one. The cache
    /// bounds how often it queries the carrier and does so in the background,
    /// so the session does not wait.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn request_sample(&mut self, id: u64, now: Instant) {
        let reports = self.config.scheduling.peer_quality;
        let Some(attachment) = self.atts.get_mut(id) else {
            return;
        };
        let sends = attachment.out().is_some();
        let Some(counters) = attachment.counters_mut() else {
            return;
        };
        let cache = if reports && sends {
            let state = self.peer_quality.get_or_insert_default();
            counters.examine(&mut state.unreported_losses)
        } else {
            counters.cache.upgrade()
        };
        let Some(cache) = cache else {
            counters.sample_due = now + BATCH_GAP;
            return;
        };
        let publications = cache.publications();
        let news = std::mem::replace(&mut counters.noticed, publications) != publications;
        counters.sample_due = now + cache.refresh();
        if news && sends && cache.has_loss() {
            self.loss_measured(super::PipeId(id), now);
        }
    }

    /// A traffic frame passed on pipe `id`: its carrier is sampled while there
    /// is traffic, and once more when it has stopped. Whoever reads statistics
    /// starts nothing.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(super) fn sample_with_traffic(&mut self, id: u64, now: Instant) {
        let due = match self.atts.get_mut(id).and_then(Attachment::counters_mut) {
            Some(counters) if counters.turn.is_none() => counters.sample_due,
            _ => return,
        };
        if now >= due {
            self.request_sample(id, now);
        }
        if let Some(counters) = self.atts.get_mut(id).and_then(Attachment::counters_mut) {
            let due = counters.sample_due;
            counters.turn = Some(due);
            self.sampling = Some(self.sampling.map_or(due, |at| at.min(due)));
        }
    }

    /// When a pipe with traffic samples its carrier next.
    pub(super) fn sampling_deadline(&self) -> Option<Instant> {
        self.sampling.filter(|_| self.state < State::Closing)
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(super) fn sampling_timeout(&mut self, now: Instant) {
        if self.sampling_deadline().is_none_or(|at| now < at) {
            return;
        }
        let mut next = None::<Instant>;
        for i in 0..self.atts.len() {
            let a = self.atts.at(i);
            let (id, traffic) = (a.id(), a.traffic_at());
            let under_way = a.out().is_some_and(|o| o.in_flight() != 0);
            let Some(turn) = a.counters().and_then(|counters| counters.turn) else {
                continue;
            };
            if now >= turn {
                self.request_sample(id, now);
                let counters = self.atts.at_mut(i).counters_mut().expect("sampled");
                let carried = traffic.is_some_and(|at| counters.turned.is_none_or(|was| at >= was));
                let was_open = std::mem::replace(&mut counters.open, under_way);
                counters.turned = Some(now);
                counters.turn = (carried || under_way || was_open).then_some(counters.sample_due);
            }
            let turn = self
                .atts
                .at(i)
                .counters()
                .and_then(|counters| counters.turn);
            next = next.into_iter().chain(turn).min();
        }
        self.sampling = next;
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
        let Some(state) = self.peer_quality.as_deref_mut() else {
            return;
        };
        if state.sequence == varint::MAX
            || state
                .last_report
                .is_some_and(|last| now.duration_since(last) < BATCH_GAP)
        {
            return;
        }
        let (mut entries, mut losses) = state
            .spare
            .as_deref_mut()
            .map(|spare| {
                (
                    std::mem::take(&mut spare.entries),
                    std::mem::take(&mut spare.losses),
                )
            })
            .unwrap_or_default();
        state.due_deliveries(now, &mut entries);
        due_losses(&mut self.atts, &mut state.unreported_losses, &mut losses);
        if entries.is_empty() && losses.is_empty() {
            return;
        }
        let offer = OfferedBatch {
            sequence: state.sequence + 1,
            entries,
            losses,
            at: now,
            losses_first: state.losses_first,
            incomplete: false,
        };
        records.offered_quality = Some(match state.spare.take() {
            Some(mut spare) => {
                *spare = offer;
                spare
            }
            None => Box::new(offer),
        });
    }

    /// Takes back an offer that no record of the batch had room for.
    pub(super) fn peer_quality_unwritten(&mut self, offer: Option<Box<OfferedBatch>>) {
        if offer.is_some()
            && let Some(state) = self.peer_quality.as_deref_mut()
        {
            state.spare = offer;
        }
    }

    pub(super) fn peer_quality_committed(&mut self, batch: Option<Box<OfferedBatch>>) {
        let Some(batch) = batch else { return };
        let state = self
            .peer_quality
            .as_deref_mut()
            .expect("offered a quality report");
        for entry in &batch.entries {
            if let Some(unreported) = state.sent.get_mut(&entry.pipe_id) {
                unreported.reported();
            }
        }
        for loss in &batch.losses {
            if let Some(unreported) = self
                .atts
                .get(loss.pipe_id)
                .and_then(sampled_carrier)
                .and_then(|carrier| state.unreported_losses.get_mut(carrier))
            {
                unreported.reported();
            }
        }
        state.losses_first ^= batch.incomplete;
        state.sequence = batch.sequence;
        state.last_report = Some(batch.at);
    }
}

impl PeerQuality {
    /// The loss record of `scope`, new when nothing was reported for it yet.
    fn received_loss(&mut self, scope: LossScope) -> &mut ReceivedLoss {
        let losses = &mut self.received_losses;
        let at = losses
            .iter()
            .position(|loss| loss.scope == scope)
            .unwrap_or_else(|| {
                losses.push(ReceivedLoss {
                    scope,
                    sequence: 0,
                    latest: None,
                });
                losses.len() - 1
            });
        &mut losses[at]
    }

    /// Makes `entries` the delivery entries due at `now`, in the order of
    /// their pipes.
    fn due_deliveries(&self, now: Instant, entries: &mut Vec<PipeQualityEntry>) {
        entries.clear();
        entries.extend(self.sent.iter().filter_map(|(&pipe_id, unreported)| {
            let sample = unreported.report()?;
            let report_delay = micros(now.duration_since(sample.end));
            (report_delay <= varint::MAX).then(|| PipeQualityEntry {
                pipe_id,
                interval: micros(sample.interval),
                report_delay,
                delivered: sample.delivered,
                load: sample.load.wire(),
            })
        }));
    }
}

/// The carrier whose counters `attachment` reports.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
fn sampled_carrier(attachment: &Attachment) -> Option<&CarrierConnId> {
    attachment.counters().map(|counters| &counters.carrier)
}

#[cfg(not(all(any(feature = "tokio", feature = "blocking"), not(loom))))]
const fn sampled_carrier(_: &Attachment) -> Option<&CarrierConnId> {
    None
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl CarrierCounters {
    /// Counts the carrier's loss up to its latest sample, unless that was
    /// done. Returns its cache while the carrier has one.
    fn examine(
        &mut self,
        losses: &mut HashMap<CarrierConnId, UnreportedLoss>,
    ) -> Option<std::sync::Arc<crate::driver::carrier_stats::Cache>> {
        let cache = self.cache.upgrade()?;
        let publications = cache.publications();
        if self.examined != Some(publications) {
            self.examined = Some(publications);
            if let Some(sample) = cache.counters() {
                losses
                    .entry(self.carrier.clone())
                    .or_default()
                    .extend(sample);
            }
        }
        Some(cache)
    }
}

/// Makes `losses` the loss entries due at `now`: one for each carrier, under the lowest pipe
/// on it that a report can name, in the order of those pipes.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
fn due_losses(
    atts: &mut Attachments,
    unreported: &mut HashMap<CarrierConnId, UnreportedLoss>,
    losses: &mut Vec<PipeQualityLoss>,
) {
    let sending = atts.iter_mut().filter(|a| a.out().is_some());
    for counters in sending.filter_map(Attachment::counters_mut) {
        counters.examine(unreported);
    }
    losses.clear();
    losses.extend(unreported.iter().filter_map(|(carrier, loss)| {
        let span = loss.due.as_ref()?;
        let pipe = atts
            .iter()
            .find(|a| a.out().is_some() && sampled_carrier(a) == Some(carrier) && a.reportable())?;
        let pipe_id = pipe.id();
        // Counter timestamps belong to the sampler, even when a session
        // using this connection runs on a different monotonic clock.
        let cache = pipe.counters()?.cache.upgrade()?;
        let delay = micros(cache.age(span.to.sampled_at));
        (delay <= varint::MAX).then_some(PipeQualityLoss {
            pipe_id,
            interval: span.interval,
            delay,
            sent: span.sent,
            lost: span.lost,
        })
    }));
    losses.sort_unstable_by_key(|loss| loss.pipe_id);
}

#[cfg(not(all(any(feature = "tokio", feature = "blocking"), not(loom))))]
const fn due_losses(
    _: &mut Attachments,
    _: &mut HashMap<CarrierConnId, UnreportedLoss>,
    _: &mut Vec<PipeQualityLoss>,
) {
}

/// Places an interval that ended `delay` before a record was sent on the local
/// clock: its end, unless it ended `max_age` ago or longer. Both
/// lengths are in microseconds.
fn place(
    now: Instant,
    downlink: Duration,
    delay: u64,
    interval: u64,
    max_age: Duration,
) -> Option<Instant> {
    let age = Duration::from_micros(delay).saturating_add(downlink);
    if age >= max_age {
        return None;
    }
    let end = now.checked_sub(age)?;
    end.checked_sub(Duration::from_micros(interval))?;
    Some(end)
}

fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

#[cfg(all(test, any(feature = "tokio", feature = "blocking"), not(loom)))]
mod tests;
