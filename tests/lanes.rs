//! Lanes
//! between two sans-IO cores, with the pitfalls that are cheap to check
//! deterministically: the unsent
//! count of a pipe is the sum of its lanes', a stream direction never
//! moves to another lane before its frames there are acknowledged without
//! multipath, only `PIPE_LANE` goes on a lane until it is confirmed and
//! a lane refused costs its pipe nothing, and a lane reserves no
//! record buffer. The traces of the `core.lanes` and
//! `multipath.lanes` groups cover the wire rules; the cumulative
//! acknowledgement point that every whole-pipe consumer uses is
//! checked where it is computed (`pipes/lanes.rs`).

#![allow(
    clippy::cast_possible_truncation,
    reason = "test and bench values are small and bounded; checked conversions would only add noise"
)]
#![allow(
    clippy::items_after_statements,
    reason = "test-local consts and helper fns sit next to their only use"
)]

use std::time::{Duration, Instant};

#[path = "common/budgets.rs"]
mod budgets;

use zmux::__private::frame::Dir;
use zmux::__private::record::Framing;
use zmux::__private::session::{
    Config, CoreEvent, LaneAccept, LaneId, PipeEnd, PipeId, Role, SessionCore, State, StreamKey,
    Transmit, TransmitBuf,
};

const P0: PipeId = PipeId::new(0);

/// Two cores on pipe 0, each opening lanes toward the other as its core
/// asks; the "driver" here hands every lane to the other side at once and
/// delivers the lanes' bytes in an order of its own (`reverse`: the
/// highest lane first, so that lanes overtake each other).
struct LanePair {
    a: SessionCore,
    b: SessionCore,
    now: Instant,
    out: TransmitBuf,
    wire: Vec<u8>,
    /// The lanes each side opened toward the other.
    lanes_a: Vec<u64>,
    lanes_b: Vec<u64>,
    reverse: bool,
    /// The encoded length of the first record on each of A's extra lanes.
    first_a: std::collections::HashMap<u64, usize>,
    /// Refuse every lane the sides open (an intermediary that splits the
    /// connection).
    refuse: bool,
    /// Holds A's lane 0 batches instead of delivering them (a carrier that
    /// delays one stream of the connection), in order.
    hold_a0: Option<Vec<Vec<u8>>>,
    /// The largest record (its Size) either side wrote on any lane.
    widest: usize,
    /// When each side (A, B) shut lane 0 down: its `CONNECTION_CLOSE`.
    shut: [Option<Instant>; 2],
}

impl LanePair {
    fn new(a: Config, b: Config) -> Self {
        let now = Instant::now();
        let mut a = SessionCore::new(a, Role::Client, None, now).unwrap();
        let mut b = SessionCore::new(b, Role::Server, None, now).unwrap();
        for s in [&mut a, &mut b] {
            s.attach_pipe(P0, Framing::ByteStream, now);
            s.set_pipe_low_water(P0, true);
            s.set_pipe_lanes(P0, true);
        }
        let mut p = Self {
            a,
            b,
            now,
            out: TransmitBuf::default(),
            wire: Vec::new(),
            lanes_a: Vec::new(),
            lanes_b: Vec::new(),
            reverse: true,
            first_a: std::collections::HashMap::new(),
            refuse: false,
            hold_a0: None,
            widest: 0,
            shut: [None; 2],
        };
        p.run(Duration::from_millis(100));
        assert!(p.a.is_established() && p.b.is_established());
        p
    }

    /// Hands the lanes each side asked for to it and to the other side.
    fn events(&mut self) {
        for side in [true, false] {
            let (from, to, lanes) = if side {
                (&mut self.a, &mut self.b, &mut self.lanes_a)
            } else {
                (&mut self.b, &mut self.a, &mut self.lanes_b)
            };
            while let Some(e) = from.poll_event() {
                if let CoreEvent::OpenLane(l) = e {
                    if self.refuse {
                        from.write_failed(l, std::io::ErrorKind::BrokenPipe, self.now);
                        continue;
                    }
                    assert!(from.lane_opened(l, Framing::ByteStream, self.now));
                    assert_eq!(
                        to.accept_lane(l, Framing::ByteStream, self.now),
                        LaneAccept::Accepted
                    );
                    lanes.push(l.lane.get());
                }
            }
        }
    }

    /// Moves what one side has for each of its lanes to the other side.
    fn send(&mut self, a_to_b: bool) -> usize {
        let (from, to, lanes) = if a_to_b {
            (&mut self.a, &mut self.b, &self.lanes_a)
        } else {
            (&mut self.b, &mut self.a, &self.lanes_b)
        };
        let first_a = &mut self.first_a;
        let shut = &mut self.shut[usize::from(!a_to_b)];
        let mut order: Vec<u64> = std::iter::once(0).chain(lanes.iter().copied()).collect();
        if self.reverse {
            order.reverse();
        }
        let mut moved = 0;
        for lane in order {
            let at: LaneId = P0.lane(lane);
            while from.wants_write(at) {
                let t = from.poll_transmit(at, self.now, &mut self.out);
                if lane == 0 && t == Transmit::Shutdown {
                    shut.get_or_insert(self.now);
                }
                if self.out.is_empty() {
                    if t == Transmit::Shutdown {
                        from.write_shutdown_complete(at, self.now);
                    }
                    break;
                }
                self.wire.clear();
                self.out.copy_to_vec(&mut self.wire);
                from.pipe_written(at, self.out.stream_len(), self.now);
                let mut at_byte = 0;
                while let Some((size, n)) = zmux::__private::varint::decode(&self.wire[at_byte..]) {
                    self.widest = self.widest.max(size as usize);
                    if at_byte == 0 && a_to_b && lane != 0 {
                        first_a.entry(lane).or_insert(n + size as usize);
                    }
                    at_byte += n + size as usize;
                }
                if a_to_b
                    && lane == 0
                    && let Some(held) = self.hold_a0.as_mut()
                {
                    held.push(self.wire.clone());
                    moved += self.wire.len();
                    continue;
                }
                let used = to.receive_in_place(at, &self.wire, self.now);
                assert_eq!(used, self.wire.len(), "a batch is whole records");
                if t == Transmit::Shutdown {
                    from.write_shutdown_complete(at, self.now);
                }
                moved += self.wire.len();
            }
        }
        moved
    }

    /// Runs both sides for `d`, a millisecond at a time.
    fn run(&mut self, d: Duration) {
        let end = self.now + d;
        while self.now < end {
            for _ in 0..64 {
                self.events();
                let moved = self.send(true) + self.send(false);
                self.events();
                if moved == 0 {
                    break;
                }
            }
            self.now += Duration::from_millis(1);
            self.a.handle_timeout(self.now);
            self.b.handle_timeout(self.now);
        }
    }

    /// Reads everything readable on `key` of `s`.
    fn read_all(s: &mut SessionCore, key: StreamKey, into: &mut Vec<u8>) -> bool {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match s.read(key, &mut buf) {
                Ok(Some((n, fin))) => {
                    into.extend_from_slice(&buf[..n]);
                    if fin {
                        return true;
                    }
                }
                Ok(None) => return false,
                Err(e) => panic!("read: {e:?}"),
            }
        }
    }
}

fn pattern(stream: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i * 31 + stream * 7 + i / 977) as u8)
        .collect()
}

/// Bulk streams of a session without multipath spread over lanes, which
/// the "driver" delivers out of order across lanes: every stream arrives
/// whole and in order (a frame of a stream direction that overtook an
/// earlier one would be a `PROTOCOL_VIOLATION`), and
/// the writer opened lanes for them.
#[test]
fn bulk_streams_spread_over_lanes_and_keep_their_order_without_multipath() {
    let mut p = LanePair::new(Config::default(), Config::default());
    const STREAMS: usize = 4;
    const LEN: usize = 192 * 1024;
    let keys: Vec<StreamKey> = (0..STREAMS).map(|_| p.a.open(Dir::Uni).unwrap()).collect();
    let data: Vec<Vec<u8>> = (0..STREAMS).map(|i| pattern(i, LEN)).collect();
    let mut written = [0usize; STREAMS];
    let mut got: Vec<Vec<u8>> = vec![Vec::new(); STREAMS];
    let mut peers: [Option<StreamKey>; STREAMS] = [None; STREAMS];
    let mut done = 0;
    for _ in 0..20_000 {
        for i in 0..STREAMS {
            if written[i] < LEN {
                let end = (written[i] + 8192).min(LEN);
                if let Ok(n) = p.a.write(keys[i], &data[i][written[i]..end]) {
                    written[i] += n;
                    if written[i] == LEN {
                        p.a.finish(keys[i]).unwrap();
                    }
                }
            }
        }
        p.run(Duration::from_millis(1));
        while let Ok(Some(k)) = p.b.accept(Dir::Uni) {
            let id = p.b.peek_stream_id(k).unwrap();
            peers[(id >> 2) as usize] = Some(k);
        }
        for i in 0..STREAMS {
            if let Some(k) = peers[i]
                && got[i].len() < LEN
                && LanePair::read_all(&mut p.b, k, &mut got[i])
            {
                done += 1;
            }
        }
        if done == STREAMS {
            break;
        }
    }
    assert_eq!(p.a.state(), State::Active, "{:?}", p.a.error());
    assert_eq!(p.b.state(), State::Active, "{:?}", p.b.error());
    for i in 0..STREAMS {
        assert!(got[i] == data[i], "stream {i} arrived whole and in order");
    }
    let info = p.a.pipe_lanes(P0).unwrap();
    assert!(info.send.len() > 1, "lanes opened: {info:?}");
    assert_eq!(info.refused, 0);
    let receive = p.b.pipe_lanes(P0).unwrap().receive;
    assert_eq!(receive.len(), info.send.len());
}

/// The pipe's carrier record limit holds on every lane, as on lane 0: records of at most
/// 8192 bytes everywhere, and the data still arrives.
#[test]
fn every_lane_keeps_the_pipe_s_record_limit() {
    const CAP: usize = 8192;
    let mut p = LanePair::new(Config::default(), Config::default());
    p.a.set_pipe_max_record(P0, CAP).unwrap();
    p.b.set_pipe_max_record(P0, CAP).unwrap();
    const STREAMS: usize = 4;
    const LEN: usize = 192 * 1024;
    let keys: Vec<StreamKey> = (0..STREAMS).map(|_| p.a.open(Dir::Uni).unwrap()).collect();
    let data: Vec<Vec<u8>> = (0..STREAMS).map(|i| pattern(i, LEN)).collect();
    let mut written = [0usize; STREAMS];
    let mut got: Vec<Vec<u8>> = vec![Vec::new(); STREAMS];
    let mut peers: [Option<StreamKey>; STREAMS] = [None; STREAMS];
    let mut done = 0;
    for _ in 0..20_000 {
        for i in 0..STREAMS {
            if written[i] < LEN {
                let end = (written[i] + 8192).min(LEN);
                if let Ok(n) = p.a.write(keys[i], &data[i][written[i]..end]) {
                    written[i] += n;
                    if written[i] == LEN {
                        p.a.finish(keys[i]).unwrap();
                    }
                }
            }
        }
        p.run(Duration::from_millis(1));
        while let Ok(Some(k)) = p.b.accept(Dir::Uni) {
            let id = p.b.peek_stream_id(k).unwrap();
            peers[(id >> 2) as usize] = Some(k);
        }
        for i in 0..STREAMS {
            if let Some(k) = peers[i]
                && got[i].len() < LEN
                && LanePair::read_all(&mut p.b, k, &mut got[i])
            {
                done += 1;
            }
        }
        if done == STREAMS {
            break;
        }
    }
    for i in 0..STREAMS {
        assert!(got[i] == data[i], "stream {i} arrived whole and in order");
    }
    assert!(p.a.pipe_lanes(P0).unwrap().send.len() > 1, "lanes opened");
    assert!(p.widest <= CAP, "a record of {} bytes", p.widest);
    assert!(p.widest > CAP / 2, "records were filled: {}", p.widest);
    assert!(p.a.state() < State::Closing, "{:?}", p.a.error());
}

/// A stream's data written on lane 0 in the very batch whose scheduling
/// asked for the pipe's first lane stays bound to lane 0: the stream moves
/// to the new lane only once a `PIPE_ACK` covers that batch, however long
/// the carrier holds lane 0 back while the new lane runs ahead.
#[test]
fn data_of_the_batch_that_opens_the_first_lane_stays_on_lane_zero() {
    let mut p = LanePair::new(Config::default(), Config::default());
    p.reverse = false;
    let key = p.a.open(Dir::Uni).unwrap();
    const LEN: usize = 256 * 1024;
    let data = pattern(0, LEN);
    // The first batch carries the stream's data on lane 0 and asks for
    // lane 1 on the way; the carrier holds that lane 0 batch back.
    let mut written = p.a.write(key, &data[..16 * 1024]).unwrap();
    p.hold_a0 = Some(Vec::new());
    // Nothing more of the stream until lane 1 is confirmed, so that no
    // later lane 0 batch binds the stream there.
    p.run(Duration::from_millis(100));
    let mut got = Vec::new();
    let mut peer = None;
    for _ in 0..2_000 {
        if written < LEN
            && let Ok(n) = p.a.write(key, &data[written..(written + 8192).min(LEN)])
        {
            written += n;
            if written == LEN {
                p.a.finish(key).unwrap();
            }
        }
        p.run(Duration::from_millis(1));
        if written == LEN || p.b.state() != State::Active {
            break;
        }
    }
    assert!(!p.lanes_a.is_empty(), "lane 1 opened");
    // Lane 0 catches up now.
    let held = p.hold_a0.take().unwrap();
    assert!(!held.is_empty(), "lane 0 was held");
    for w in held {
        let used = p.b.receive_in_place(P0.lane(0), &w, p.now);
        assert_eq!(used, w.len());
    }
    for _ in 0..2_000 {
        p.run(Duration::from_millis(1));
        if peer.is_none() {
            peer = p.b.accept(Dir::Uni).ok().flatten();
        }
        if let Some(k) = peer
            && LanePair::read_all(&mut p.b, k, &mut got)
        {
            break;
        }
    }
    assert_eq!(p.b.state(), State::Active, "{:?}", p.b.error());
    assert_eq!(p.a.state(), State::Active, "{:?}", p.a.error());
    assert!(got == data, "the stream arrived whole and in order");
    assert!(p.a.pipe_lanes(P0).unwrap().send.len() > 1);
}

/// A lane that ends before it is confirmed is refused: the pipe goes on,
/// its data stays on lane 0, and no further lane is opened.
#[test]
fn a_refused_lane_costs_the_pipe_nothing() {
    let mut p = LanePair::new(Config::default(), Config::default());
    p.refuse = true;
    let k = p.a.open(Dir::Uni).unwrap();
    let data = pattern(0, 256 * 1024);
    let mut at = 0;
    let mut got = Vec::new();
    let mut peer = None;
    for _ in 0..10_000 {
        if at < data.len() {
            let end = (at + 8192).min(data.len());
            if let Ok(n) = p.a.write(k, &data[at..end]) {
                at += n;
                if at == data.len() {
                    p.a.finish(k).unwrap();
                }
            }
        }
        p.run(Duration::from_millis(1));
        if peer.is_none() {
            peer = p.b.accept(Dir::Uni).unwrap();
        }
        if let Some(pk) = peer
            && LanePair::read_all(&mut p.b, pk, &mut got)
        {
            break;
        }
    }
    assert!(got == data, "the data arrived on lane 0");
    assert_eq!(p.a.state(), State::Active);
    let info = p.a.pipe_lanes(P0).unwrap();
    assert_eq!(info.refused, 1, "one lane asked for and refused");
    assert_eq!(info.send.len(), 1, "and no further one");
}

/// The unsent bytes of a pipe with lanes are the sum of its lanes'
/// (counting a lane's bytes as the adapter reports them, not by record).
#[test]
fn the_unsent_count_of_a_pipe_is_the_sum_of_its_lanes() {
    let mut p = LanePair::new(Config::default(), Config::default());
    let k = p.a.open(Dir::Uni).unwrap();
    for _ in 0..200 {
        let _ = p.a.write(k, &[7u8; 8192]);
        p.run(Duration::from_millis(1));
        if p.lanes_a.len() == 1 && p.a.pipe_lanes(P0).unwrap().send.len() == 2 {
            break;
        }
    }
    assert_eq!(p.lanes_a.len(), 1, "a lane opened");
    let now = p.now;
    // No count reported: absent, and so is the queue delay.
    let info = p.a.pipe_stats(P0).unwrap();
    assert_eq!(
        (
            info.send.as_ref().unwrap().bytes_queued.get(),
            info.send.as_ref().unwrap().queue_delay.get()
        ),
        (None, None)
    );
    p.a.set_pipe_unsent(P0, 3000, now);
    p.a.set_pipe_unsent(P0.lane(1), 4000, now);
    assert_eq!(
        p.a.pipe_stats(P0)
            .unwrap()
            .send
            .as_ref()
            .unwrap()
            .bytes_queued
            .get(),
        Some(7000)
    );
    p.a.set_pipe_unsent(P0.lane(1), 0, now);
    assert_eq!(
        p.a.pipe_stats(P0)
            .unwrap()
            .send
            .as_ref()
            .unwrap()
            .bytes_queued
            .get(),
        Some(3000)
    );
}

/// A lane holds no record buffer of its own until a record spans reads:
/// a peer that opens many lanes costs little memory each.
#[test]
fn lanes_reserve_no_record_buffer() {
    let mut p = LanePair::new(Config::default(), Config::default());
    let before = p.b.memory_usage();
    let now = p.now;
    for n in 1..=64 {
        assert_eq!(
            p.b.accept_lane(P0.lane(n), Framing::ByteStream, now),
            LaneAccept::Accepted
        );
    }
    let per_lane = (p.b.memory_usage() - before) / 64;
    assert!(per_lane < 1024, "{per_lane} bytes per lane");
    // A lane number used twice, or 0, or beyond Max Lanes, is the peer's
    // protocol violation.
    assert_eq!(
        p.b.accept_lane(P0.lane(3), Framing::ByteStream, now),
        LaneAccept::Violation
    );
    assert!(p.b.state() >= State::Closing);
}

/// In a multipath session whose tier has a single usable pipe, the copy
/// of a redundant (urgent) chunk goes on the pipe's copy lane, paired with
/// lane 0; both copies arrive, the
/// stream reads once.
#[test]
fn urgent_data_of_a_single_pipe_tier_is_copied_on_the_copy_lane() {
    let multipath = || {
        let mut c = Config::default();
        c.multipath.steady_attachments = 2;
        c.multipath.pipe_auth = zmux::PipeAuth {
            psk: Some(zmux::JoinSecret::new(*b"lanes-psk-------0123456789abcdef")),
            end_to_end: true,
            ..Default::default()
        };
        c
    };
    let mut p = LanePair::new(multipath(), multipath());
    assert!(p.a.is_multipath());
    let k = p.a.open(Dir::Uni).unwrap();
    p.a.set_priority(k, zmux::Priority::new(0, false).unwrap())
        .unwrap();
    let mut peer = None;
    let mut got = Vec::new();
    let mut sent = Vec::new();
    for round in 0..200u32 {
        let msg = pattern(round as usize, 512);
        p.a.write(k, &msg).unwrap();
        sent.extend_from_slice(&msg);
        p.run(Duration::from_millis(5));
        if peer.is_none() {
            peer = p.b.accept(Dir::Uni).unwrap();
        }
        if let Some(pk) = peer {
            LanePair::read_all(&mut p.b, pk, &mut got);
        }
    }
    assert!(got == sent, "every message once, in order");
    assert!(p.a.diagnostics().bytes_redundant > 0, "copies went out");
    let info = p.a.pipe_lanes(P0).unwrap();
    assert!(info.send.len() >= 2, "a copy lane opened: {info:?}");
    assert!(
        info.send
            .iter()
            .any(|l| l.lane.get() > 0 && l.bytes_acked.get() > Some(23)),
        "the copies went on a lane: {info:?}"
    );
}

/// A shaper that delays every record of its pipe and pads it to 400
/// bytes.
struct DelayAll;

impl zmux::shaping::Shaper for DelayAll {
    fn capabilities(&self) -> zmux::shaping::Caps {
        zmux::shaping::Caps::PLAN
    }

    fn sample_record(&mut self, view: &zmux::shaping::RecordView) -> zmux::shaping::RecordPlan {
        let mut plan = zmux::shaping::RecordPlan::default();
        let _ = view;
        plan.delay = Duration::from_millis(5);
        plan.pad_to = 400;
        plan
    }

    fn on_event(&mut self, _: &zmux::shaping::Event, _: &mut zmux::shaping::Effects) {}
}

/// The first record of a lane, `PIPE_LANE`, is a
/// record of its pipe: it is planned by the pipe's shaper and waits for
/// the delay of the pipe's planned record like every other record: it
/// carries the plan's PADDING.
#[test]
fn a_lane_first_record_is_shaped_and_held_with_its_pipe() {
    let mut p = LanePair::new(Config::default(), Config::default());
    const STREAMS: usize = 4;
    const LEN: usize = 128 * 1024;
    let keys: Vec<StreamKey> = (0..STREAMS).map(|_| p.a.open(Dir::Uni).unwrap()).collect();
    let data: Vec<Vec<u8>> = (0..STREAMS).map(|i| pattern(i, LEN)).collect();
    let mut written = [0usize; STREAMS];

    // Attach the first lane without polling its writer. This makes its opener
    // the first shaping plan and isolates its delay from any ACK deadline.
    written[0] = p.a.write(keys[0], &data[0][..16 * 1024]).unwrap();
    assert!(p.send(true) > 0);
    p.events();
    let first_lane = P0.lane(*p.lanes_a.first().expect("the first lane opened"));

    // Allow the requested padding on every lane from the shared ledger.
    p.a.set_shaper_budgeted(
        Some(std::sync::Arc::new(|_: &zmux::shaping::ShapedPipe| {
            Some(Box::new(DelayAll) as Box<dyn zmux::shaping::Shaper>)
        })),
        budgets::window(10, 50_000, 4096, Duration::from_millis(5)),
    )
    .unwrap();
    assert!(p.a.wants_write(first_lane));
    assert_eq!(
        p.a.poll_transmit(first_lane, p.now, &mut p.out),
        Transmit::Idle
    );
    assert!(p.out.is_empty());
    p.now += Duration::from_millis(4);
    p.a.handle_timeout(p.now);
    assert!(!p.a.wants_write(first_lane));
    p.now += Duration::from_millis(1);
    p.a.handle_timeout(p.now);
    assert!(p.a.wants_write(first_lane));
    p.send(true);

    let mut got: Vec<Vec<u8>> = vec![Vec::new(); STREAMS];
    let mut peers: [Option<StreamKey>; STREAMS] = [None; STREAMS];
    let mut done = 0;
    for _ in 0..40_000 {
        for i in 0..STREAMS {
            if written[i] < LEN {
                let end = (written[i] + 8192).min(LEN);
                if let Ok(n) = p.a.write(keys[i], &data[i][written[i]..end]) {
                    written[i] += n;
                    if written[i] == LEN {
                        p.a.finish(keys[i]).unwrap();
                    }
                }
            }
        }
        p.run(Duration::from_millis(1));
        while let Ok(Some(k)) = p.b.accept(Dir::Uni) {
            let id = p.b.peek_stream_id(k).unwrap();
            peers[(id >> 2) as usize] = Some(k);
        }
        for i in 0..STREAMS {
            if let Some(k) = peers[i]
                && got[i].len() < LEN
                && LanePair::read_all(&mut p.b, k, &mut got[i])
            {
                done += 1;
            }
        }
        if done == STREAMS {
            break;
        }
    }
    for i in 0..STREAMS {
        assert!(got[i] == data[i], "stream {i} arrived whole and in order");
    }
    assert!(
        p.lanes_a.len() >= 2,
        "the streams opened two additional lanes"
    );
    for lane in &p.lanes_a {
        assert_eq!(p.first_a[lane], 400, "lane {lane}'s padded first record");
    }
}

/// Both ends of a pipe with lanes close at once while their data on the
/// lanes is unacknowledged: each keeps acknowledging what arrives during
/// its close wait, timer driven, so both write `CONNECTION_CLOSE` within
/// the acknowledgement delay, not at the end of the close's bound.
#[test]
fn a_simultaneous_close_with_lanes_ends_both_waits_at_once() {
    let mut cfg = Config::default();
    cfg.test_hooks().linger_timeout = Some(Duration::from_secs(10));
    let mut p = LanePair::new(cfg.clone(), cfg);
    p.reverse = false;
    const LEN: usize = 192 * 1024;
    let mut keys = Vec::new();
    for (i, s) in [&mut p.a, &mut p.b].into_iter().enumerate() {
        for j in 0..4 {
            let k = s.open(Dir::Uni).unwrap();
            let data = pattern(i * 4 + j, LEN);
            let n = s.write(k, &data).unwrap();
            assert!(n > 0);
            s.finish(k).ok();
            keys.push(k);
        }
    }
    // Lanes open and carry data; then both close with data in flight.
    p.run(Duration::from_millis(2));
    assert!(p.a.pipe_lanes(P0).unwrap().send.len() > 1);
    assert!(p.b.pipe_lanes(P0).unwrap().send.len() > 1);
    let start = p.now;
    p.a.close(zmux::VarInt::from_u32(1), b"", start);
    p.b.close(zmux::VarInt::from_u32(2), b"", start);
    // Time moves from timer to timer only: an acknowledgement that no
    // timer asks for never goes.
    while p.shut.iter().any(Option::is_none) && p.now - start < Duration::from_secs(5) {
        for _ in 0..64 {
            p.events();
            let moved = p.send(true) + p.send(false);
            p.events();
            if moved == 0 {
                break;
            }
        }
        let Some(t) = [p.a.poll_timeout(), p.b.poll_timeout()]
            .into_iter()
            .flatten()
            .min()
        else {
            break;
        };
        p.now = t.max(p.now);
        p.a.handle_timeout(p.now);
        p.b.handle_timeout(p.now);
    }
    for (side, at) in p.shut.iter().enumerate() {
        let at = at.unwrap_or_else(|| panic!("side {side} never wrote its close"));
        assert!(
            at - start < Duration::from_millis(200),
            "side {side} waited {:?}",
            at - start
        );
    }
}

/// Once every inbound lane of the pipe has ended no `PIPE_ACK` can arrive,
/// so a close waiting for its lanes' data to be acknowledged stops waiting
/// at once and writes `CONNECTION_CLOSE`: the clock does not move after
/// the close.
#[test]
fn the_last_inbound_end_during_the_close_wait_ends_its_wait() {
    let mut cfg = Config::default();
    cfg.test_hooks().linger_timeout = Some(Duration::from_secs(10));
    let mut p = LanePair::new(cfg.clone(), cfg);
    p.reverse = false;
    const LEN: usize = 192 * 1024;
    for j in 0..4 {
        let k = p.a.open(Dir::Uni).unwrap();
        assert!(p.a.write(k, &pattern(j, LEN)).unwrap() > 0);
        p.a.finish(k).ok();
    }
    p.run(Duration::from_millis(2));
    assert!(p.a.pipe_lanes(P0).unwrap().send.len() > 1);
    // More data on the lanes, which B receives but never acknowledges.
    for j in 4..8 {
        let k = p.a.open(Dir::Uni).unwrap();
        assert!(p.a.write(k, &pattern(j, LEN)).unwrap() > 0);
        p.a.finish(k).ok();
    }
    let pump = |p: &mut LanePair| {
        for _ in 0..64 {
            p.events();
            if p.send(true) == 0 {
                break;
            }
        }
    };
    pump(&mut p);
    let now = p.now;
    p.a.close(zmux::VarInt::from_u32(1), b"", now);
    pump(&mut p);
    assert!(p.shut[0].is_none(), "the close waits for the lanes' data");
    p.a.pipe_ended(P0.lane(0), PipeEnd::Eof, now);
    pump(&mut p);
    assert_eq!(
        p.shut[0],
        Some(now),
        "CONNECTION_CLOSE was not written with every inbound lane ended"
    );
}

/// Writes `streams` directions of `len` bytes each at once, in the same
/// round, then runs both sides until every one arrived; records the first
/// data lane each direction was bound to. Returns those lanes.
fn spread_run(p: &mut LanePair, streams: usize, len: usize) -> Vec<Option<u64>> {
    let keys: Vec<StreamKey> = (0..streams).map(|_| p.a.open(Dir::Uni).unwrap()).collect();
    let base = keys
        .iter()
        .map(|&k| p.a.stream_id(k).unwrap())
        .min()
        .unwrap();
    let data: Vec<Vec<u8>> = (0..streams).map(|i| pattern(i, len)).collect();
    let mut written = vec![0usize; streams];
    let mut got: Vec<Vec<u8>> = vec![Vec::new(); streams];
    let mut peers: Vec<Option<StreamKey>> = vec![None; streams];
    let mut first: Vec<Option<u64>> = vec![None; streams];
    let mut done = 0;
    for _ in 0..200_000 {
        for i in 0..streams {
            while written[i] < len {
                let end = (written[i] + 16 * 1024).min(len);
                match p.a.write(keys[i], &data[i][written[i]..end]) {
                    Ok(n) if n > 0 => {
                        written[i] += n;
                        if written[i] == len {
                            p.a.finish(keys[i]).unwrap();
                        }
                    }
                    _ => break,
                }
            }
        }
        // One round of every lane, then the bindings it made.
        for _ in 0..64 {
            p.events();
            // The bindings A's batches made, before B acknowledges them.
            let mut moved = p.send(true);
            for (lane, key) in p.a.lane_bindings(P0) {
                if let Some(i) = keys.iter().position(|&k| k == key)
                    && lane != 0
                {
                    first[i].get_or_insert(lane);
                }
            }
            moved += p.send(false);
            if moved == 0 {
                break;
            }
        }
        p.now += Duration::from_millis(1);
        p.a.handle_timeout(p.now);
        p.b.handle_timeout(p.now);
        while let Ok(Some(k)) = p.b.accept(Dir::Uni) {
            let id = p.b.peek_stream_id(k).unwrap();
            peers[((id - base) >> 2) as usize] = Some(k);
        }
        for i in 0..streams {
            if let Some(k) = peers[i]
                && got[i].len() < len
                && LanePair::read_all(&mut p.b, k, &mut got[i])
            {
                done += 1;
            }
        }
        if done == streams {
            break;
        }
    }
    assert_eq!(p.a.state(), State::Active, "{:?}", p.a.error());
    assert_eq!(p.b.state(), State::Active, "{:?}", p.b.error());
    for i in 0..streams {
        assert!(got[i] == data[i], "stream {i} arrived whole and in order");
    }
    first
}

fn three_lane_config() -> Config {
    let mut c = Config::default();
    // Lane 0 and three data lanes.
    c.multipath.max_lanes = 4u64.try_into().unwrap();
    c
}

/// Lane placement: directions that start together spread
/// over the data lanes, a direction of the batch being built counting as
/// bound to its lane. Six directions at once on three open data lanes: two
/// on each.
#[test]
fn directions_starting_together_spread_over_the_open_lanes() {
    let mut p = LanePair::new(three_lane_config(), three_lane_config());
    // Three data lanes opened first, then idle again.
    spread_run(&mut p, 6, 256 * 1024);
    p.run(Duration::from_millis(200));
    assert_eq!(p.a.pipe_lanes(P0).unwrap().send.len(), 4);
    assert_eq!(p.a.lane_bindings(P0), []);
    let first = spread_run(&mut p, 6, 64 * 1024);
    let mut per_lane = std::collections::BTreeMap::new();
    for lane in first {
        *per_lane
            .entry(lane.expect("bound to a data lane"))
            .or_insert(0) += 1;
    }
    assert_eq!(per_lane.len(), 3, "every data lane used: {per_lane:?}");
    let (min, max) = (
        per_lane.values().min().unwrap(),
        per_lane.values().max().unwrap(),
    );
    assert!(max - min <= 1, "spread evenly: {per_lane:?}");
}

/// Lane placement: directions that wrote on lane 0
/// before any data lane was confirmed leave it once one is: six bulk
/// directions started on a pipe with no lane yet open all three data
/// lanes, arrive whole, and leave no binding behind.
#[test]
fn bulk_directions_leave_lane_zero_for_the_data_lanes() {
    let mut p = LanePair::new(three_lane_config(), three_lane_config());
    let first = spread_run(&mut p, 6, 1024 * 1024);
    assert_eq!(p.a.pipe_lanes(P0).unwrap().send.len(), 4);
    assert!(
        first.iter().all(Option::is_some),
        "every direction reached a data lane: {first:?}"
    );
    p.run(Duration::from_millis(200));
    assert_eq!(p.a.lane_bindings(P0), []);
}

/// A closing session opens no lane, its graceful flush included: data
/// written before the close goes on the lanes the pipe already has.
#[test]
fn a_graceful_close_flush_opens_no_lane() {
    let mut p = LanePair::new(Config::default(), Config::default());
    p.reverse = false;
    assert_eq!(p.lanes_a, Vec::<u64>::new());
    let key = p.a.open(Dir::Uni).unwrap();
    let data = pattern(0, 64 * 1024);
    assert!(p.a.write(key, &data).unwrap() > 0);
    p.a.finish(key).ok();
    p.a.close(zmux::VarInt::from_u32(1), b"", p.now);
    p.run(Duration::from_millis(200));
    assert_eq!(p.lanes_a, Vec::<u64>::new(), "lanes opened");
}

/// The control lane stays fast while four batches arrive on a slow lane.
#[test]
fn slow_lane_delivers_every_batch_before_close() {
    let mut cfg = Config::default();
    cfg.multipath.max_lanes = 2u64.try_into().unwrap();
    let mut p = LanePair::new(cfg.clone(), cfg);
    let key = p.a.open(Dir::Uni).unwrap();
    let data = pattern(7, 20 * 1024);
    assert_eq!(p.a.write(key, &data[..16384]).unwrap(), 16384);
    p.run(Duration::from_millis(200));
    let peer = p.b.accept(Dir::Uni).unwrap().unwrap();
    let mut got = Vec::new();
    assert!(!LanePair::read_all(&mut p.b, peer, &mut got));
    assert_eq!(p.lanes_a, [1]);
    let lane = P0.lane(1);
    let mut batches = Vec::new();
    for chunk in data[16384..].chunks(1024) {
        assert_eq!(p.a.write(key, chunk).unwrap(), chunk.len());
        p.a.poll_transmit(lane, p.now, &mut p.out);
        assert!(!p.out.is_empty());
        let mut wire = Vec::new();
        p.out.copy_to_vec(&mut wire);
        p.a.pipe_written(lane, p.out.stream_len(), p.now);
        batches.push(wire);
    }
    p.a.close(zmux::VarInt::from_u32(16), b"", p.now);
    for (delay, wire) in [600, 1500, 1500, 1500].into_iter().zip(batches) {
        p.run(Duration::from_millis(delay));
        assert_eq!(p.shut[0], None);
        assert_eq!(p.b.receive_in_place(lane, &wire, p.now), wire.len());
        assert!(!LanePair::read_all(&mut p.b, peer, &mut got));
    }
    p.run(Duration::from_millis(100));
    assert!(p.shut[0].is_some());
    assert_eq!(got, data);
}

#[test]
fn cut_lane_zero_handoff() {
    let mut cfg = three_lane_config();
    cfg.test_hooks().linger_timeout = Some(Duration::from_secs(2));
    let mut pair = LanePair::new(cfg.clone(), cfg);
    spread_run(&mut pair, 6, 256 * 1024);
    pair.run(Duration::from_millis(200));
    let what = "Rust lanes step=close pipe=0 outbound block";
    assert_eq!(pair.a.pipe_lanes(P0).unwrap().send.len(), 4, "{what}");
    pair.a.abort(zmux::VarInt::from_u32(42), b"", pair.now);
    let due = pair.now + Duration::from_secs(1);
    pair.a
        .handle_timeout(due.checked_sub(Duration::from_nanos(1)).unwrap());
    assert_eq!(pair.a.state(), State::Closing, "{what}");
    assert!(!pair.a.close_handed_off(), "{what}");
    pair.a.handle_timeout(due);
    assert_eq!(pair.a.state(), State::Closed, "{what}");
    assert!(pair.a.poll_timeout().is_none(), "{what}");
}

#[test]
fn reset_uses_the_bound_lane_before_the_data_ack() {
    let mut pair = LanePair::new(three_lane_config(), three_lane_config());
    spread_run(&mut pair, 3, 64 * 1024);
    pair.run(Duration::from_millis(200));
    let key = pair.a.open(Dir::Uni).unwrap();
    pair.a.write(key, &[7; 512]).unwrap();
    let id = P0.lane(1);
    assert_eq!(
        pair.a.poll_transmit(id, pair.now, &mut pair.out),
        Transmit::Data
    );
    pair.a.pipe_written(id, pair.out.stream_len(), pair.now);
    assert_eq!(pair.a.lane_bindings(P0), [(1, key)]);
    pair.a.reset(key, zmux::VarInt::from_u32(1)).unwrap();
    assert!(pair.a.wants_write(id));
    assert_eq!(
        pair.a.poll_transmit(id, pair.now, &mut pair.out),
        Transmit::Data
    );
    assert!(!pair.out.is_empty());
}
