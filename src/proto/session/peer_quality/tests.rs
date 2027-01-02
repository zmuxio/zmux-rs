use std::collections::VecDeque;
use std::sync::Arc;

use super::*;
use crate::driver::carrier_stats::TestCarrier;
use crate::proto::frame::{Padding, PipeAck, PipeAckEntry, QxTransportParameters};
use crate::proto::params::TransportParameters;
use crate::proto::record::Framing;
use crate::proto::session::pipes::{InPipe, InState};
use crate::proto::session::{CarrierSource, Config, OutPipe, PipeId, Role, TransmitBuf};

fn deliver_at(
    core: &mut SessionCore,
    at: impl Into<crate::proto::session::LaneId>,
    frames: &[Frame<'_>],
    now: Instant,
) {
    let mut out = TransmitBuf::default();
    out.begin_record(65_535);
    for frame in frames {
        out.push_frame(frame).unwrap();
    }
    assert!(out.end_record());
    let mut bytes = Vec::new();
    out.copy_to_vec(&mut bytes);
    core.receive(at, &bytes, now);
    assert!(core.error().is_none(), "{:?}", core.error());
}

fn deliver(core: &mut SessionCore, pipe: u64, frames: &[Frame<'_>], now: Instant) {
    deliver_at(core, PipeId(pipe), frames, now);
}

/// What one record an endpoint wrote carried.
#[derive(Debug, Clone, Default)]
struct Written {
    ack: bool,
    quality: bool,
    stream: bool,
    #[cfg(zmux_dev_checkout)]
    report_pipes: Vec<u64>,
}

/// A responder (`local`) and an initiator (`peer`), both declaring peer
/// quality, joined by an in-memory pipe 0 with a fixed one-way delay and
/// driven by a fake clock.
struct Download {
    local: SessionCore,
    peer: SessionCore,
    zero: Instant,
    now: Instant,
    /// Bytes on the wire: arrival time, whether the local endpoint sent them.
    wire: VecDeque<(Instant, bool, Vec<u8>)>,
    local_records: Vec<Written>,
    peer_records: Vec<Written>,
}

const ONE_WAY: Duration = Duration::from_millis(10);

impl Download {
    fn new() -> Self {
        let zero = Instant::now();
        let mut config = Config {
            scheduling: crate::SchedulingConfig {
                peer_quality: true,
                ..Default::default()
            },
            multipath: crate::MultipathConfig {
                steady_attachments: 4,
                pipe_auth: crate::proto::session::PipeAuth {
                    psk: Some(crate::JoinSecret::new(*b"0123456789abcdef0123456789abcdef")),
                    ..Default::default()
                },
                ..Default::default()
            },
            timeouts: crate::TimeoutsConfig {
                max_idle_timeout: Some(Duration::from_secs(10 * 60)),
                ..Default::default()
            },

            ..Config::default()
        };
        // The fixed liveness schedule: the first idle probe 15 s after the
        // pipe is quiet, outside the cases' windows.
        config.scheduling.liveness.probe_jitter = 0.0;
        let mut local = SessionCore::new(config.clone(), Role::Server, None, zero).unwrap();
        let mut peer = SessionCore::new(config, Role::Client, None, zero).unwrap();
        local.attach_pipe(PipeId(0), Framing::ByteStream, zero);
        peer.attach_pipe(PipeId(0), Framing::ByteStream, zero);
        let mut pair = Self {
            local,
            peer,
            zero,
            now: zero,
            wire: VecDeque::new(),
            local_records: Vec::new(),
            peer_records: Vec::new(),
        };
        pair.advance(100_000);
        for core in [&pair.local, &pair.peer] {
            assert!(core.is_multipath());
            assert!(core.features.peer_quality && core.features.ack_time);
        }
        pair
    }

    /// Delivers the bytes due by now and writes what both endpoints have,
    /// noting the records.
    fn pump(&mut self) {
        let mut out = TransmitBuf::default();
        loop {
            let mut moved = false;
            while self.wire.front().is_some_and(|(at, _, _)| *at <= self.now) {
                let (_, from_local, bytes) = self.wire.pop_front().unwrap();
                let to = if from_local {
                    &mut self.peer
                } else {
                    &mut self.local
                };
                to.receive(PipeId(0), &bytes, self.now);
                moved = true;
            }
            for from_local in [true, false] {
                let (from, written) = if from_local {
                    (&mut self.local, &mut self.local_records)
                } else {
                    (&mut self.peer, &mut self.peer_records)
                };
                while from.wants_write(PipeId(0)) {
                    from.poll_transmit(PipeId(0), self.now, &mut out);
                    if out.is_empty() {
                        break;
                    }
                    let mut bytes = Vec::new();
                    out.copy_to_vec(&mut bytes);
                    let gates = crate::proto::Gates {
                        ack_time: from.features.ack_time,
                        ..crate::proto::Gates::ALL
                    };
                    let mut reader = crate::proto::RecordReader::new(65_535);
                    let mut input = bytes.as_slice();
                    let mut record = Written::default();
                    while let Some(event) = reader.read(&mut input, &gates).unwrap() {
                        match event {
                            crate::proto::record::Event::Frame(frame) => match frame {
                                Frame::PipeAck(_) => record.ack = true,
                                Frame::PipeQuality(_) => record.quality = true,
                                Frame::Stream(_) => record.stream = true,
                                _ => {}
                            },
                            crate::proto::record::Event::RecordEnd { .. } => {
                                written.push(std::mem::take(&mut record));
                            }
                        }
                    }
                    from.pipe_written(PipeId(0), bytes.len() as u64, self.now);
                    self.wire.push_back((self.now + ONE_WAY, from_local, bytes));
                    moved = true;
                }
            }
            while self.local.poll_event().is_some() {}
            while self.peer.poll_event().is_some() {}
            if !moved {
                break;
            }
        }
        assert!(self.local.error().is_none(), "{:?}", self.local.error());
        assert!(self.peer.error().is_none(), "{:?}", self.peer.error());
    }

    /// Runs both endpoints and the wire up to `us` after the start.
    fn advance(&mut self, us: u64) {
        let until = self.zero + Duration::from_micros(us);
        loop {
            self.local.handle_timeout(self.now);
            self.peer.handle_timeout(self.now);
            self.pump();
            let Some(next) = [
                self.local.poll_timeout(),
                self.peer.poll_timeout(),
                self.wire.front().map(|(at, _, _)| *at),
            ]
            .into_iter()
            .flatten()
            .filter(|&at| at > self.now && at <= until)
            .min() else {
                break;
            };
            self.now = next;
        }
        self.now = until;
        self.local.handle_timeout(until);
        self.peer.handle_timeout(until);
        self.pump();
    }

    /// The local application writes `chunk` bytes every `every_us` until
    /// `until_us`; the peer's application sends nothing.
    fn download(&mut self, chunk: usize, every_us: u64, until_us: u64) {
        let key = self.local.open(crate::proto::frame::Dir::Uni).unwrap();
        let chunk = vec![7; chunk];
        let mut at = micros(self.now.duration_since(self.zero));
        while at < until_us {
            self.advance(at);
            assert_eq!(self.local.write(key, &chunk).unwrap(), chunk.len());
            self.pump();
            at += every_us;
        }
    }

    fn count(records: &[Written], what: impl Fn(&Written) -> bool) -> usize {
        records.iter().filter(|r| what(r)).count()
    }
}

#[test]
fn download_reports_ride_the_data_records_end_to_end() {
    let mut pair = Download::new();
    // The pipe stays busy: a window spans no idle gap, so a trickle that
    // leaves the pipe idle between its writes gives no delivery evidence.
    pair.download(1000, 5_000, 3_000_000);
    pair.advance(3_100_000);
    let records = &pair.local_records;
    let reports = Download::count(records, |r| r.quality);
    assert!(reports >= 2, "{records:?}");
    assert!(
        records.iter().any(|r| r.quality && r.stream && !r.ack),
        "{records:?}"
    );
    assert!(
        records
            .iter()
            .rev()
            .find(|r| r.quality)
            .is_some_and(|r| r.stream && !r.ack),
        "{records:?}"
    );
    let received = &pair.peer.peer_quality.as_ref().unwrap().received[&0];
    assert!(received.delivery.expect("peer delivery").value.bytes > 0);
    assert_eq!(received.sequence, reports as u64);
}

/// Bulk data that fills its records leaves room for the report that is due, unless a shaper
/// plans the records.
#[test]
fn full_records_leave_room_for_a_report() {
    use crate::shaping::{Caps, Factory, ShapedPipe, Shaper};

    /// Plans every record and asks for nothing.
    struct Planning;

    impl Shaper for Planning {
        fn capabilities(&self) -> Caps {
            Caps::PLAN
        }
    }

    let install = |core: &mut SessionCore, shaped: bool| {
        let factory: Arc<dyn Factory> =
            Arc::new(move |_: &ShapedPipe| shaped.then(|| Box::new(Planning) as Box<dyn Shaper>));
        core.set_shaper(Some(factory)).unwrap();
    };
    full_record(|_| {}, true);
    full_record(|core| install(core, false), true);
    full_record(|core| install(core, true), false);
    full_record(
        |core| {
            install(core, true);
            core.set_shaper(None).unwrap();
        },
        true,
    );
}

fn full_record(shape: impl Fn(&mut SessionCore), reports: bool) {
    let mut pair = Download::new();
    shape(&mut pair.local);
    let key = pair.local.open(crate::proto::frame::Dir::Uni).unwrap();
    let interval = Duration::from_millis(50);
    let sample = AckDelivery {
        start: pair.now.checked_sub(interval).unwrap(),
        end: pair.now,
        interval,
        // An entry longer than what the largest frame header leaves over.
        delivered: 1 << 40,
        bytes_per_second: 1 << 44,
        load: DeliveryLoad::Backlogged,
        valid_for: DEFAULT_REPORT_AGE,
    };
    pair.local.observe_delivery(0, sample, false);
    // A pipe without a known rate takes less than a record at a time.
    let est = pair.local.out_mut(0).unwrap().est_mut();
    est.serve(1 << 30, pair.now);
    pair.local.views_changed();
    pair.local.write(key, &vec![7; 400_000]).unwrap();
    pair.local_records.clear();
    pair.pump();
    let records = &pair.local_records;
    assert!(records.len() > 1, "{records:?}");
    assert!(records[0].stream, "{records:?}");
    assert_eq!(records[0].quality, reports, "{records:?}");
}

#[test]
fn idle_endpoints_send_no_ack_or_report_for_five_seconds() {
    let mut pair = Download::new();
    pair.download(1000, 100_000, 1_000_000);
    pair.advance(2_000_000);
    pair.local_records.clear();
    pair.peer_records.clear();
    pair.advance(7_000_000);
    for records in [&pair.local_records, &pair.peer_records] {
        assert_eq!(
            Download::count(records, |r| r.ack || r.quality),
            0,
            "{records:?}"
        );
    }
}

fn quality_core(
    config: Config,
    timed: bool,
    receive_window: Option<u64>,
) -> (SessionCore, Instant) {
    let now = Instant::now();
    let mut core = SessionCore::new(config, Role::Server, None, now).unwrap();
    if let Some(window) = receive_window {
        // Exercise delivery bounds below the minimum bootstrap budget.
        Arc::make_mut(&mut core.config)
            .windows
            .initial_connection_receive_window = window;
    }
    core.attach_pipe(PipeId(0), Framing::ByteStream, now);
    // The carrier took the local parameters; the rig counts records after it.
    core.params_written = true;
    let peer = TransportParameters {
        zmux_family: true,
        zmux_pipe_ack: true,
        zmux_peer_quality: true,
        zmux_ack_time: timed,
        ..TransportParameters::default()
    };
    let mut block = vec![0; peer.encoded_len(None)];
    peer.encode(None, &mut block).unwrap();
    deliver(
        &mut core,
        0,
        &[Frame::TransportParameters(
            QxTransportParameters::from_block(&block),
        )],
        now,
    );
    (core, now)
}

fn quality_config() -> Config {
    let mut config = Config {
        scheduling: crate::SchedulingConfig {
            peer_quality: true,
            ..Default::default()
        },
        timeouts: crate::TimeoutsConfig {
            max_idle_timeout: None,
            ..Default::default()
        },
        ..Config::default()
    };
    config.test_hooks().no_first_ping = true;
    config
}

fn attach_inbound(core: &mut SessionCore, pipe: u64, now: Instant) {
    attach_unidentified(core, pipe, now);
    core.set_pipe_connection(PipeId(pipe), &CarrierConnId::new(&Arc::new(())));
}

/// Attaches an inbound pipe whose carrier has no known identity.
fn attach_unidentified(core: &mut SessionCore, pipe: u64, now: Instant) {
    core.atts
        .insert(Attachment::accepted(pipe, 0, pipe).with_inp(InPipe::new(
            Framing::ByteStream,
            65_535,
            InState::Open,
            now,
        )));
}

/// Gives `pipe`, attached when it is new, an outbound direction.
fn attach_outbound(core: &mut SessionCore, pipe: u64, now: Instant) {
    if core.att(pipe).is_none() {
        attach_inbound(core, pipe, now);
    }
    core.att_mut(pipe).unwrap().attach_out(|| {
        OutPipe::new(
            Framing::ByteStream,
            OutState::Active,
            Duration::from_millis(100),
            now,
        )
    });
}

fn quality_core_with_attachment() -> (SessionCore, Instant) {
    let (mut core, now) = quality_core(quality_config(), false, None);
    attach_inbound(&mut core, 3, now);
    (core, now)
}

#[cfg(zmux_dev_checkout)]
include!("tests/contracts.rs");

/// A second `PIPE_QUALITY` in a record is ignored, counted as discarded, and
/// does not close the session or hide the first one.
#[test]
fn a_second_report_in_a_record_is_discarded() {
    let (mut core, now) = quality_core_with_attachment();
    let entries = [PipeQualityEntry {
        pipe_id: 3,
        interval: 250_000,
        report_delay: 50_000,
        delivered: 30_000,
        load: 4,
    }];
    let entry = [PipeAckEntry {
        pipe_id: 0,
        lane: 0,
        position: 0,
        ack_delay: 0,
    }];
    let frames = [
        Frame::PipeAck(PipeAck::new(&entry)),
        Frame::PipeQuality(PipeQuality::new(1, &entries, &[])),
        Frame::PipeQuality(PipeQuality::new(2, &entries, &[])),
    ];
    deliver(&mut core, 0, &frames, now);
    assert!(core.error().is_none());
    assert_eq!(core.diagnostics().quality_reports_discarded, 1);
}

fn report_frames<'a>(entries: &'a [PipeQualityEntry], ack: &'a [PipeAckEntry]) -> [Frame<'a>; 2] {
    [
        Frame::PipeAck(PipeAck::new(ack)),
        Frame::PipeQuality(PipeQuality::new(1, entries, &[])),
    ]
}

const REPORT: [PipeQualityEntry; 1] = [PipeQualityEntry {
    pipe_id: 3,
    interval: 250_000,
    report_delay: 50_000,
    delivered: 30_000,
    load: 4,
}];

const ACK: [PipeAckEntry; 1] = [PipeAckEntry {
    pipe_id: 0,
    lane: 0,
    position: 0,
    ack_delay: 0,
}];

/// A `PIPE_QUALITY` in the first record of an attachment is ignored and
/// counted as discarded; one in a later record of it is taken.
#[test]
fn a_report_in_an_attachments_first_record_is_discarded() {
    let (mut core, now) = quality_core_with_attachment();
    deliver(&mut core, 3, &report_frames(&REPORT, &ACK), now);
    assert!(core.error().is_none());
    assert_eq!(core.diagnostics().quality_reports_discarded, 1);
    deliver(&mut core, 3, &report_frames(&REPORT, &ACK), now);
    assert_eq!(core.diagnostics().quality_reports_discarded, 1);
}

#[test]
fn a_report_in_a_nonzero_lanes_first_record_is_discarded() {
    let mut pair = Download::new();
    let lane = PipeId(0).lane(1);
    assert_eq!(
        pair.local.accept_lane(lane, Framing::ByteStream, pair.now),
        crate::proto::session::LaneAccept::Accepted,
    );
    let open = crate::proto::frame::PipeLane {
        lane_key: pair.local.lane_key().unwrap(),
        pipe_id: lane.pipe.0,
        lane: lane.lane.0,
    };
    assert_eq!(pair.local.diagnostics().quality_reports_discarded, 0);
    deliver_at(
        &mut pair.local,
        lane,
        &[
            Frame::PipeLane(open),
            Frame::PipeQuality(PipeQuality::new(1, &REPORT, &[])),
        ],
        pair.now,
    );
    assert_eq!(pair.local.diagnostics().quality_reports_discarded, 1);
}

/// A `PIPE_QUALITY` alone in a record of carrier early data (0-RTT) is
/// ignored without closing the session.
#[test]
fn a_report_in_early_data_is_discarded() {
    let (mut core, now) = quality_core_with_attachment();
    core.set_carrier_early_data(true);
    deliver(
        &mut core,
        0,
        &[Frame::PipeQuality(PipeQuality::new(1, &REPORT, &[]))],
        now,
    );
    assert!(core.error().is_none());
    assert_eq!(core.diagnostics().quality_reports_discarded, 1);
}

/// In early data the report is dropped and its record's other permitted
/// frames still apply; once the carrier's handshake completes a report is
/// taken.
#[test]
fn early_data_drops_only_the_report() {
    let (mut core, now) = quality_core_with_attachment();
    core.set_carrier_early_data(true);
    let frames = [
        Frame::PipeQuality(PipeQuality::new(1, &REPORT, &[])),
        Frame::Padding(Padding { len: 3 }),
    ];
    deliver(&mut core, 0, &frames, now);
    assert!(core.error().is_none());
    assert_eq!(core.diagnostics().quality_reports_discarded, 1);
    core.set_carrier_early_data(false);
    deliver(&mut core, 0, &report_frames(&REPORT, &ACK), now);
    assert_eq!(core.diagnostics().quality_reports_discarded, 1);
}

#[test]
fn timing_prepaid_until_expiry_reset_retirement_or_close() {
    let budget = crate::MemoryBudget::new(Some(1 << 30));
    let mut config = quality_config();
    config.memory_budget = Some(budget.clone());
    let window = Duration::from_micros(100);
    config.scheduling.queue_delay_window = window;
    let (mut core, zero) = quality_core(config, true, None);
    let at = |us| zero + Duration::from_micros(us);
    let push = |core: &mut SessionCore, us, stamp| {
        deliver(
            core,
            0,
            &[Frame::PipeAck(PipeAck::new(&ACK).with_ack_time(stamp))],
            at(us),
        );
    };
    let base = budget.snapshot().live_unique_backing;
    push(&mut core, 10, 10);
    push(&mut core, 20, 19);
    push(&mut core, 30, 28);
    assert_eq!(
        budget.snapshot().live_unique_backing,
        base + 2 * TIMING_COST as u64
    );
    assert_eq!(core.timing_deadline(), Some(at(110)));
    core.handle_timeout(at(110));
    assert_eq!(
        budget.snapshot().live_unique_backing,
        base + TIMING_COST as u64
    );
    core.handle_timeout(at(120));
    assert_eq!(budget.snapshot().live_unique_backing, base);
    assert_eq!(core.timing_deadline(), None);

    push(&mut core, 125, 120);
    assert!(budget.used() > 0 && core.timing_deadline().is_some());
    push(&mut core, 130, 1);
    assert_eq!(budget.snapshot().live_unique_backing, base);
    push(&mut core, 140, 10);
    assert!(core.timing_deadline().is_some());
    core.peer_quality_retired(0);
    assert_eq!(budget.snapshot().live_unique_backing, base);
    push(&mut core, 150, 20);
    push(&mut core, 160, 29);
    assert!(core.timing_deadline().is_some());
    core.closed_now();
    assert_eq!(core.timing_deadline(), None);
    assert!(budget.snapshot().live_unique_backing <= base);
}

#[test]
fn denied_minimum_does_not_stop_ack_or_publish_a_partial_window() {
    let budget = crate::MemoryBudget::new(Some(1 << 30));
    let mut config = quality_config();
    config.memory_budget = Some(budget.clone());
    config.scheduling.queue_delay_window = Duration::from_micros(100);
    let (mut core, zero) = quality_core(config, true, None);
    let at = |us| zero + Duration::from_micros(us);
    let push = |core: &mut SessionCore, us, stamp| {
        deliver(
            core,
            0,
            &[Frame::PipeAck(PipeAck::new(&ACK).with_ack_time(stamp))],
            at(us),
        );
    };
    push(&mut core, 10, 10);
    let base = budget.used();
    budget.set_limit(Some(base + TIMING_COST as u64));
    push(&mut core, 20, 19);
    assert_eq!(budget.used(), base);
    assert!(!budget.snapshot().pressure);
    budget.set_limit(Some(1 << 30));
    push(&mut core, 30, 28);
    let q = &core.peer_quality.as_ref().unwrap().received[&0].lanes[&0];
    assert_eq!(q.previous, Some(at(20)));
    let window = core.queue_delay_window();
    assert!(q.projection(at(109), window).is_none());
    assert_eq!(
        q.projection(at(110), window).unwrap().delay,
        Duration::from_micros(1)
    );
}

/// Another path's delays are compared among themselves only.
#[test]
fn a_changed_path_restarts_the_ack_timing() {
    let (mut core, zero) = quality_core(quality_config(), true, None);
    let at = |ms| zero + Duration::from_millis(ms);
    let push = |core: &mut SessionCore, ms: u64, stamp_ms: u64| {
        let ack = PipeAck::new(&ACK).with_ack_time(stamp_ms * 1000);
        deliver(core, 0, &[Frame::PipeAck(ack)], at(ms));
    };
    let delay = |core: &SessionCore, ms| {
        let lane = &core.peer_quality.as_ref().unwrap().received[&0].lanes[&0];
        let sample = lane.projection(at(ms), core.queue_delay_window());
        (sample.map(|s| s.delay), lane.generation)
    };
    push(&mut core, 10, 10);
    push(&mut core, 30, 20);
    let (known, generation) = delay(&core, 30);
    assert_eq!(known, Some(Duration::from_millis(10)));
    core.path_migrated(PipeId(0), at(30));
    assert_eq!(delay(&core, 30), (None, generation + 1));
    // The new path takes 80 ms longer, which is no queue.
    push(&mut core, 120, 30);
    assert_eq!(delay(&core, 120), (None, generation + 1));
    push(&mut core, 130, 40);
    assert_eq!(delay(&core, 130), (Some(Duration::ZERO), generation + 1));
}

/// A session that sends on pipes 3 and 5, for the loss in its reports.
struct Sender {
    core: SessionCore,
    zero: Instant,
    now: Instant,
}

impl Sender {
    fn new() -> Self {
        let (mut core, zero) = quality_core(quality_config(), false, None);
        for pipe in [3, 5] {
            attach_outbound(&mut core, pipe, zero);
        }
        Self {
            core,
            zero,
            now: zero,
        }
    }

    /// A multipath session that sends on pipes 0 and 2.
    fn multipath() -> Self {
        let (mut core, _) = super::super::sched::tests::two_pipes(
            crate::proto::session::Scheduler::SpreadEta,
            None,
            0,
        );
        core.features.peer_quality = true;
        Arc::make_mut(&mut core.config).scheduling.peer_quality = true;
        let zero = core.now;
        Self {
            core,
            zero,
            now: zero,
        }
    }

    /// When acknowledged bytes of `pipe` ask for the next sample.
    fn sample_due(&self, pipe: u64) -> Instant {
        self.core.att(pipe).unwrap().counters().unwrap().sample_due
    }

    fn at(&mut self, ms: u64) -> Instant {
        self.now = self.zero + Duration::from_millis(ms);
        self.core.handle_timeout(self.now);
        self.now
    }

    /// Commits the report due now, in a record with `room` for it.
    fn write(&mut self, room: usize) -> Option<(Vec<PipeQualityEntry>, Vec<PipeQualityLoss>)> {
        let mut output = TransmitBuf::default();
        let mut records = Records::new(&mut output, 65_535);
        records.allow_peer_quality = true;
        self.core.offer_peer_quality(&mut records, self.now);
        let mut batch = records.offered_quality.take()?;
        if !batch.fit(room) {
            self.core.peer_quality_unwritten(Some(batch));
            return None;
        }
        let frame = PipeQuality::new(batch.sequence, &batch.entries, &batch.losses);
        assert!(frame.encoded_len() <= room);
        let written = (batch.entries.clone(), batch.losses.clone());
        self.core.peer_quality_committed(Some(batch));
        Some(written)
    }

    /// The losses of the report due now as (pipe, interval, delay, sent,
    /// lost), both times in milliseconds.
    fn losses(&mut self) -> Vec<(u64, u64, u64, u64, u64)> {
        let (_, losses) = self.write(usize::MAX).unwrap_or_default();
        losses
            .into_iter()
            .map(|l| (l.pipe_id, l.interval / 1000, l.delay / 1000, l.sent, l.lost))
            .collect()
    }

    /// A delivery window of `pipe` ended now.
    fn deliver(&mut self, pipe: u64) {
        let interval = Duration::from_millis(100);
        let sample = AckDelivery {
            start: self.now.checked_sub(interval).unwrap(),
            end: self.now,
            interval,
            delivered: 1200,
            bytes_per_second: 12_000,
            load: DeliveryLoad::Backlogged,
            valid_for: DEFAULT_REPORT_AGE,
        };
        self.core.observe_delivery(pipe, sample, false);
    }

    fn retire(&mut self, pipe: u64) {
        let at = self.core.att_index(pipe).unwrap();
        self.core.atts.remove(at);
        self.core.peer_quality_retired(pipe);
    }

    /// How many carriers have their loss counted.
    fn carriers(&self) -> usize {
        self.core
            .peer_quality
            .as_ref()
            .unwrap()
            .unreported_losses
            .len()
    }
}

#[test]
fn loss_report_delay_uses_the_sampler_clock() {
    let mut s = Sender::new();
    let carrier = TestCarrier::new(CarrierSource::Quinn);
    let native = s.zero;
    s.zero += Duration::from_secs(6 * 3600);
    carrier.publish(0, 0, native);
    s.at(0);
    s.core.set_pipe_counters(PipeId(3), carrier.cache());
    carrier.publish(100, 4, native + BATCH_GAP);
    carrier
        .cache()
        .set_now(native + Duration::from_millis(1250));
    s.at(1250);
    assert_eq!(s.losses(), [(3, 1000, 250, 100, 4)]);
}

#[test]
fn idle_quic_loss_correction_updates_the_committed_baseline() {
    let mut s = Sender::new();
    let carrier = TestCarrier::new(CarrierSource::Quinn);
    carrier.publish(0, 0, s.at(1000));
    s.core.set_pipe_counters(PipeId(3), carrier.cache());
    carrier.publish(100, 10, s.at(2000));
    assert_eq!(s.losses(), [(3, 1000, 0, 100, 10)]);
    carrier.publish(100, 6, s.at(3000));
    assert_eq!(s.losses(), []);
    carrier.publish(200, 11, s.at(4000));
    assert_eq!(s.losses(), [(3, 2000, 0, 100, 5)]);
}

/// The baseline lives as long as a pipe uses the carrier; a carrier attached
/// again starts at its sample of that moment.
#[test]
fn a_loss_baseline_ends_with_the_last_pipe_on_its_carrier() {
    let mut s = Sender::new();
    let carrier = TestCarrier::new(CarrierSource::Quinn);
    carrier.publish(0, 0, s.at(1000));
    for pipe in [3, 5] {
        s.core.set_pipe_counters(PipeId(pipe), carrier.cache());
    }
    carrier.publish(100, 1, s.at(2000));
    assert_eq!(s.losses(), [(3, 1000, 0, 100, 1)]);
    s.retire(3);
    assert_eq!(s.carriers(), 1);
    carrier.publish(150, 2, s.at(3000));
    assert_eq!(s.losses(), [(5, 1000, 0, 50, 1)]);
    s.retire(5);
    assert_eq!(s.carriers(), 0);

    carrier.publish(200, 2, s.at(4000));
    attach_outbound(&mut s.core, 7, s.now);
    s.core.set_pipe_counters(PipeId(7), carrier.cache());
    carrier.publish(250, 5, s.at(5000));
    assert_eq!(s.losses(), [(7, 1000, 0, 50, 3)]);
}

/// Samples of different counter sources are not compared: only the baseline
/// of the carrier whose source changed moves.
#[test]
fn a_changed_counter_source_moves_only_its_baseline() {
    let mut s = Sender::new();
    let changed = TestCarrier::new(CarrierSource::Quinn);
    let kept = TestCarrier::new(CarrierSource::LinuxTcpInfo);
    let now = s.at(1000);
    for (pipe, carrier) in [(3, &changed), (5, &kept)] {
        carrier.publish(0, 0, now);
        s.core.set_pipe_counters(PipeId(pipe), carrier.cache());
    }
    let id = changed.cache().identity().unwrap();
    let state = s.core.peer_quality.as_deref_mut().unwrap();
    let loss = state.unreported_losses.get_mut(&id).unwrap();
    loss.from.as_mut().unwrap().source = CarrierSource::LinuxTcpInfo;

    let now = s.at(2000);
    changed.publish(100, 1, now);
    kept.publish(100, 2, now);
    assert_eq!(s.losses(), [(5, 1000, 0, 100, 2)]);
    changed.publish(150, 4, s.at(3000));
    assert_eq!(s.losses(), [(3, 1000, 0, 50, 3)]);
}

/// Sessions sharing a connection report its loss independently, and a sample
/// dated after the session's clock has no negative delay.
#[test]
fn sessions_on_one_connection_report_its_loss_independently() {
    let (mut a, mut b) = (Sender::new(), Sender::new());
    b.zero = a.zero;
    let carrier = TestCarrier::new(CarrierSource::Quinn);
    carrier.publish(0, 0, a.at(1000));
    for s in [&mut a, &mut b] {
        s.core.set_pipe_counters(PipeId(3), carrier.cache());
    }
    carrier.publish(100, 4, a.at(2000));
    b.at(1900);
    assert_eq!(a.losses(), [(3, 1000, 0, 100, 4)]);
    assert_eq!(b.losses(), [(3, 1000, 0, 100, 4)]);
}

/// Newly acknowledged bytes ask for a sample without waiting for it and
/// without a delivery window, at most once a second and only while reports
/// are in use.
#[test]
fn acknowledged_bytes_request_a_sample_in_the_background() {
    use std::sync::mpsc;

    const LIMIT: Duration = Duration::from_secs(30);
    let mut s = Sender::multipath();
    let (asked, queries) = mpsc::channel();
    let (answer, answers) = mpsc::channel();
    let answers = std::sync::Mutex::new(answers);
    let carrier = TestCarrier::with_query(CarrierSource::Quinn, move || {
        asked.send(()).ok()?;
        answers.lock().unwrap().recv_timeout(LIMIT).ok()
    });
    let cache = carrier.cache();
    let counts = |sent, lost| crate::CarrierCounters::new(crate::LossUnit::QuicPackets, sent, lost);
    let completed = |at: Instant| {
        let limit = Instant::now() + LIMIT;
        while cache
            .counters()
            .is_none_or(|sample| sample.sampled_at != at)
        {
            assert!(Instant::now() < limit, "the sample did not complete");
            std::thread::yield_now();
        }
    };
    let acknowledge = |s: &mut Sender| {
        let out = s.core.out_mut(0).unwrap();
        out.batch_sent(0, 1200, 1, Some(1200), 0);
        let sent = out.sent();
        s.core.process_ack(0, 0, sent, Duration::ZERO, None, s.now);
        sent
    };

    let first = s.at(1000);
    cache.set_now(first);
    s.core.set_pipe_counters(PipeId(0), cache);
    queries.recv_timeout(LIMIT).expect("sampled when attached");
    answer.send(counts(0, 0)).unwrap();
    completed(first);
    s.at(1500);
    let position = acknowledge(&mut s);
    assert_eq!(s.sample_due(0), first + BATCH_GAP);
    let second = s.at(2000);
    cache.set_now(second);
    s.core
        .process_ack(0, 0, position, Duration::ZERO, None, second);
    assert_eq!(s.sample_due(0), second, "no new bytes acknowledged");
    acknowledge(&mut s);
    acknowledge(&mut s);
    queries.recv_timeout(LIMIT).expect("sampled when due");
    assert_eq!(s.losses(), [], "the query is still in flight");
    answer.send(counts(50, 5)).unwrap();
    completed(second);
    cache.set_now(s.at(3000));
    let (entries, losses) = s.write(usize::MAX).expect("a loss is due");
    assert_eq!(entries, []);
    assert_eq!(losses[0].delay, 1_000_000);
    assert_eq!((losses[0].sent, losses[0].lost), (50, 5));

    s.core.features.peer_quality = false;
    s.at(5000);
    acknowledge(&mut s);
    // That asked for nothing: a later read starts the next query.
    let read = s.at(5500);
    cache.set_now(read);
    let _ = cache.refresh();
    queries.recv_timeout(LIMIT).expect("sampled for the reader");
    answer.send(counts(60, 5)).unwrap();
    completed(read);
}

/// The acknowledgements of a session with a single pipe ask too.
#[test]
fn a_single_pipe_session_samples_its_carrier() {
    let mut s = Sender::new();
    let carrier = TestCarrier::new(CarrierSource::Quinn);
    carrier.publish(0, 0, s.at(1000));
    s.core.set_pipe_counters(PipeId(0), carrier.cache());
    assert_eq!(s.sample_due(0), s.now + BATCH_GAP);
    let now = s.at(2500);
    let ping = crate::proto::frame::QxPing {
        response: false,
        sequence: 1,
    };
    deliver(&mut s.core, 0, &[Frame::QxPing(ping)], now);
    let mut out = TransmitBuf::default();
    s.core.poll_transmit(PipeId(0), now, &mut out);
    s.core.pipe_written(PipeId(0), out.stream_len(), now);
    let position = s.core.out_mut(0).unwrap().sent();
    let entry = [PipeAckEntry { position, ..ACK[0] }];
    deliver(&mut s.core, 0, &[Frame::PipeAck(PipeAck::new(&entry))], now);
    assert_eq!(s.sample_due(0), now + BATCH_GAP);
}

/// With room for one entry the tables take turns, and what was left out is
/// carried by a later report.
#[test]
fn deliveries_and_losses_share_the_room_of_a_report() {
    let mut s = Sender::new();
    let carrier = TestCarrier::new(CarrierSource::Quinn);
    carrier.publish(0, 0, s.at(1000));
    s.core.set_pipe_counters(PipeId(3), carrier.cache());
    for turn in 1..=4 {
        carrier.publish(turn * 100, turn, s.at(1000 + turn * 1000));
        s.deliver(3);
        assert!(s.write(8).is_none(), "nothing fits");
        let (entries, losses) = s.write(20).expect("one entry fits");
        if turn % 2 == 1 {
            assert_eq!((entries.len(), losses.len()), (1, 0), "report {turn}");
        } else {
            assert_eq!((entries.len(), losses.len()), (0, 1), "report {turn}");
            assert_eq!((losses[0].interval, losses[0].sent), (2_000_000, 200));
        }
    }
}

/// A batch without the room makes its offer in the buffers of the one before.
#[test]
fn an_offer_without_room_reuses_its_buffers() {
    let mut s = Sender::new();
    let carrier = TestCarrier::new(CarrierSource::Quinn);
    carrier.publish(0, 0, s.at(1000));
    s.core.set_pipe_counters(PipeId(3), carrier.cache());
    carrier.publish(100, 1, s.at(2000));
    s.deliver(3);
    let mut buffers = Vec::new();
    for _ in 0..3 {
        assert!(s.write(8).is_none(), "nothing fits");
        let spare = s.core.peer_quality.as_ref().unwrap().spare.as_ref();
        let spare = spare.expect("the offer is kept");
        buffers.push((spare.entries.as_ptr(), spare.losses.as_ptr()));
    }
    assert_eq!(buffers[0], buffers[1]);
    assert_eq!(buffers[0], buffers[2]);
    let (entries, losses) = s.write(usize::MAX).expect("a report is due");
    assert_eq!((entries.len(), losses.len()), (1, 1));
    assert!(s.core.peer_quality.as_ref().unwrap().spare.is_none());
}

/// A pipe the peer may not have names no carrier.
#[test]
fn a_joining_pipe_does_not_name_its_carrier() {
    let mut s = Sender::new();
    let carrier = TestCarrier::new(CarrierSource::Quinn);
    carrier.publish(0, 0, s.at(1000));
    attach_inbound(&mut s.core, 2, s.now);
    s.core.att_mut(2).unwrap().attach_out(|| {
        OutPipe::new(
            Framing::ByteStream,
            OutState::Joining,
            Duration::from_millis(100),
            s.now,
        )
    });
    for pipe in [2, 3] {
        s.core.set_pipe_counters(PipeId(pipe), carrier.cache());
    }
    carrier.publish(80, 4, s.at(2000));
    assert_eq!(s.losses(), [(3, 1000, 0, 80, 4)]);
}

/// The losses of one carrier are ordered by a sequence of their own, whichever
/// pipe names them.
#[test]
fn losses_are_ordered_by_their_carrier() {
    let (mut core, now) = quality_core(quality_config(), false, None);
    let connection = CarrierConnId::new(&Arc::new(()));
    for pipe in [3, 5] {
        attach_inbound(&mut core, pipe, now);
        core.set_pipe_connection(PipeId(pipe), &connection);
    }
    let est = core.out_mut(0).unwrap().est_mut();
    est.rtt_sample(Duration::from_millis(100), Duration::ZERO, false, now);
    let accepted = |core: &SessionCore, pipe| {
        let state = core.peer_quality.as_deref().unwrap();
        state.received.get(&pipe).map_or(0, |r| r.sequence)
    };
    for (sequence, pipe_id, sent, seen) in [
        (2, 5, 20, 20),
        (1, 3, 10, 20),
        (2, 3, 11, 20),
        (3, 3, 30, 30),
    ] {
        let loss = PipeQualityLoss {
            pipe_id,
            interval: 1_000_000,
            delay: 0,
            sent,
            lost: 0,
        };
        let report =
            Frame::PipeQuality(PipeQuality::new(sequence, &[], std::slice::from_ref(&loss)));
        deliver(
            &mut core,
            0,
            &[Frame::PipeAck(PipeAck::new(&ACK)), report],
            now,
        );
        for pipe in [3, 5] {
            assert_eq!(seen_loss(&core, pipe).unwrap().0, seen);
        }
    }
    assert_eq!(accepted(&core, 3), 0);
    deliver(&mut core, 0, &report_frames(&REPORT, &ACK), now);
    assert_eq!(accepted(&core, 3), 1);
}

/// Delivers one loss entry of `sent` units for `pipe`.
fn report_loss(core: &mut SessionCore, sequence: u64, pipe: u64, sent: u64, now: Instant) {
    let loss = [PipeQualityLoss {
        pipe_id: pipe,
        interval: 1_000_000,
        delay: 0,
        sent,
        lost: 0,
    }];
    let report = Frame::PipeQuality(PipeQuality::new(sequence, &[], &loss));
    deliver(core, 0, &[Frame::PipeAck(PipeAck::new(&ACK)), report], now);
}

/// The units sent and the carrier of the loss seen on `pipe`.
fn seen_loss(core: &SessionCore, pipe: u64) -> Option<(u64, Option<CarrierConnId>)> {
    let stats = core.pipe_stats(PipeId(pipe)).unwrap();
    let loss = stats.receive.unwrap().loss.get()?;
    Some((loss.sent, loss.carrier_id))
}

/// Pipes of unknown carriers keep their losses and sequences apart, and leave
/// nothing behind.
#[test]
fn a_pipe_without_carrier_identity_has_its_loss_to_itself() {
    let (mut core, now) = quality_core(quality_config(), false, None);
    for pipe in [3, 5] {
        attach_unidentified(&mut core, pipe, now);
    }
    let est = core.out_mut(0).unwrap().est_mut();
    est.rtt_sample(Duration::from_millis(100), Duration::ZERO, false, now);
    report_loss(&mut core, 5, 3, 50, now);
    report_loss(&mut core, 2, 5, 20, now);
    report_loss(&mut core, 4, 3, 40, now);
    assert_eq!(seen_loss(&core, 3), Some((50, None)));
    assert_eq!(seen_loss(&core, 5), Some((20, None)));
    core.atts.remove(core.att_index(5).unwrap());
    core.peer_quality_retired(5);
    assert_eq!(seen_loss(&core, 3), Some((50, None)));
    let state = core.peer_quality.as_ref().unwrap();
    assert_eq!(state.received_losses.len(), 1);
}

/// What was reported for a pipe alone goes over to its carrier once that is
/// known, and never replaces a later report of the carrier.
#[test]
fn a_carrier_identified_later_takes_over_the_loss_of_its_pipe() {
    let (mut core, now) = quality_core(quality_config(), false, None);
    for pipe in [3, 5, 7] {
        attach_unidentified(&mut core, pipe, now);
    }
    let est = core.out_mut(0).unwrap().est_mut();
    est.rtt_sample(Duration::from_millis(100), Duration::ZERO, false, now);
    report_loss(&mut core, 2, 3, 20, now);
    report_loss(&mut core, 4, 5, 40, now);
    report_loss(&mut core, 3, 7, 30, now);
    let carrier = CarrierConnId::new(&Arc::new(()));
    for (pipe, sent) in [(3, 20), (5, 40), (7, 40)] {
        core.set_pipe_connection(PipeId(pipe), &carrier);
        assert_eq!(seen_loss(&core, pipe), Some((sent, Some(carrier.clone()))));
        assert_eq!(seen_loss(&core, 3), seen_loss(&core, pipe));
    }
    report_loss(&mut core, 4, 3, 41, now);
    assert_eq!(seen_loss(&core, 3), Some((40, Some(carrier))));
    let state = core.peer_quality.as_ref().unwrap();
    assert_eq!(state.received_losses.len(), 1);
}
