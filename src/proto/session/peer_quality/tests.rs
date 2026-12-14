use std::collections::VecDeque;
use std::sync::Arc;

use super::*;
use crate::proto::frame::{PipeAck, PipeAckEntry, QxTransportParameters};
use crate::proto::params::TransportParameters;
use crate::proto::record::Framing;
use crate::proto::session::pipes::{InPipe, InState};
use crate::proto::session::{Config, PipeId, Role, TransmitBuf};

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
            peer_quality: true,
            session_policy: crate::SessionPolicy::with_steady_attachments(4),
            pipe_auth: crate::proto::session::PipeAuth::psk(*b"0123456789abcdef0123456789abcdef"),
            max_idle_timeout: Some(Duration::from_secs(600)),
            ..Config::default()
        };
        // The fixed liveness schedule: the first idle probe 15 s after the
        // pipe is quiet, outside the cases' windows.
        config.liveness.probe_jitter = 0.0;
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
    pair.download(1000, 100_000, 3_000_000);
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
    let quality = pair
        .peer
        .pipe_info(PipeId(0))
        .unwrap()
        .receive_quality
        .unwrap();
    let delivery = quality.delivery.expect("peer delivery");
    assert_eq!(delivery.source, QualitySource::Peer);
    assert!(delivery.value.bytes > 0);
    assert_eq!(quality.last_accepted_batch_sequence, reports as u64);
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
        Arc::make_mut(&mut core.config).initial_connection_receive_window = window;
    }
    core.attach_pipe(PipeId(0), Framing::ByteStream, now);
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
        peer_quality: true,
        max_idle_timeout: None,
        ..Config::default()
    };
    config.test_hooks().no_first_ping = true;
    config
}

fn attach_inbound(core: &mut SessionCore, pipe: u64, now: Instant) {
    let mut attachment = Attachment::accepted(pipe, 0, pipe).with_inp(InPipe::new(
        Framing::ByteStream,
        65_535,
        InState::Open,
        now,
    ));
    attachment.set_physical_connection(CarrierConnId::new(&Arc::new(())));
    core.atts.insert(attachment);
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
        loss: None,
    }];
    let entry = [PipeAckEntry {
        pipe_id: 0,
        lane: 0,
        position: 0,
        ack_delay: 0,
    }];
    let frames = [
        Frame::PipeAck(PipeAck::new(&entry)),
        Frame::PipeQuality(PipeQuality::new(1, &entries)),
        Frame::PipeQuality(PipeQuality::new(2, &entries)),
    ];
    deliver(&mut core, 0, &frames, now);
    assert!(core.error().is_none());
    assert_eq!(core.stats().peer_quality.discards, 1);
}

fn report_frames<'a>(entries: &'a [PipeQualityEntry], ack: &'a [PipeAckEntry]) -> [Frame<'a>; 2] {
    [
        Frame::PipeAck(PipeAck::new(ack)),
        Frame::PipeQuality(PipeQuality::new(1, entries)),
    ]
}

const REPORT: [PipeQualityEntry; 1] = [PipeQualityEntry {
    pipe_id: 3,
    interval: 250_000,
    report_delay: 50_000,
    delivered: 30_000,
    load: 4,
    loss: None,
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
    assert_eq!(core.stats().peer_quality.discards, 1);
    deliver(&mut core, 3, &report_frames(&REPORT, &ACK), now);
    assert_eq!(core.stats().peer_quality.discards, 1);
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
    assert_eq!(pair.local.stats().peer_quality.discards, 0);
    deliver_at(
        &mut pair.local,
        lane,
        &[
            Frame::PipeLane(open),
            Frame::PipeQuality(PipeQuality::new(1, &REPORT)),
        ],
        pair.now,
    );
    assert_eq!(pair.local.stats().peer_quality.discards, 1);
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
        &[Frame::PipeQuality(PipeQuality::new(1, &REPORT))],
        now,
    );
    assert!(core.error().is_none());
    assert_eq!(core.stats().peer_quality.discards, 1);
}

/// In early data the report is dropped and its record's other permitted
/// frames still apply; once the carrier's handshake completes a report is
/// taken.
#[test]
fn early_data_drops_only_the_report() {
    let (mut core, now) = quality_core_with_attachment();
    core.set_carrier_early_data(true);
    let frames = [
        Frame::PipeQuality(PipeQuality::new(1, &REPORT)),
        Frame::Padding(crate::proto::frame::Padding { len: 3 }),
    ];
    deliver(&mut core, 0, &frames, now);
    assert!(core.error().is_none());
    assert_eq!(core.stats().peer_quality.discards, 1);
    core.set_carrier_early_data(false);
    deliver(&mut core, 0, &report_frames(&REPORT, &ACK), now);
    assert_eq!(core.stats().peer_quality.discards, 1);
}

#[test]
fn timing_prepaid_until_expiry_reset_retirement_or_close() {
    let budget = crate::MemoryBudget::new(Some(1 << 30));
    let mut config = quality_config();
    config.memory_budget = Some(budget.clone());
    let window = Duration::from_micros(100);
    config.queue_delay_window = window;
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
    config.queue_delay_window = Duration::from_micros(100);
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
    budget.set_limit(Some(base + TIMING_COST as u64)).unwrap();
    push(&mut core, 20, 19);
    assert_eq!(budget.used(), base);
    assert!(!budget.snapshot().pressure);
    budget.set_limit(Some(1 << 30)).unwrap();
    push(&mut core, 30, 28);
    let q = &core.peer_quality.as_ref().unwrap().received[&0].lanes[&0];
    assert_eq!(q.previous, Some(at(20)));
    let window = core.queue_delay_window();
    assert!(q.projection(0, at(109), window).is_none());
    assert_eq!(
        q.projection(0, at(110), window).unwrap().value.delay,
        Duration::from_micros(1)
    );
}
