//! Exactly-once delivery of multipath sessions under pipe churn, sans IO:
//! two cores joined by modelled TCP carriers that fail, stall, delay,
//! reorder and deliver late, while both ends open, write, read, finish,
//! reset and stop streams, switch policies and change pipe tiers in random
//! order.
//!
//! Properties: every byte read is the byte written at that offset (nothing
//! duplicated, reordered or invented), a FIN only after everything, a reset
//! only after its reliable prefix; no panic; sessions end only for the
//! reasons multipath allows; the retained data stays within the retransmit
//! budget's 16 MiB cap; and when both sessions survive, a healed network
//! delivers and acknowledges everything and retires every dead attachment.
//!
//! The tests at the end reproduce bugs the fuzzer found (all fixed).
//!
//! `PROPTEST_CASES` sets the case count (default 128, about 5 s
//! unoptimized). A long session runs best optimized, several processes in
//! parallel (each draws its own seed), for example:
//!
//! ```text
//! PROPTEST_CASES=10000 cargo test --release --test mp_fuzz exactly_once -- --nocapture
//! ```
//!
//! `MP_FUZZ_STATS=1` prints one line of coverage counters per case.
//!
//! `MP_FUZZ_CASES=from..to` runs the cases of these numbers instead
//! (`numbered_cases`): a number is always the same case, so that shards
//! cover a range and a failure is run again by its number.
//!
//! A failing case is printed before it is shrunk, a case may take
//! [`CASE_TIME`] and shrinking [`SHRINK_TIME`].

#![allow(
    clippy::cast_possible_truncation,
    reason = "test and bench values are small and bounded; checked conversions would only add noise"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "short conventional names in scenario code"
)]

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

#[path = "common/basics.rs"]
mod basics;
#[path = "common/mp_net.rs"]
mod mp_net;

use basics::small_windows;
use mp_net::{A, B, Joined, MpNet, Observe};
use proptest::prelude::*;
use proptest::strategy::ValueTree as _;
use proptest::test_runner::{FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use zmux::__private::frame::{Dir, Frame, Frames, Gates};
use zmux::__private::session::{
    Config, CoreEvent, FrameInfo, InboundState, OutboundState, Pick, PickAnswer, PipeAuth, PipeId,
    PipeOptions, PipeSnapshot, Scheduler, SessionCore, SessionError, State, StreamError, StreamKey,
};
use zmux::__private::varint;
use zmux::Chunk;
use zmux::{TransportErrorCode, VarInt};

const MIB: u64 = 1 << 20;
/// The longest a case may run (milliseconds are usual): one that hangs
/// fails and is printed.
const CASE_TIME: Duration = Duration::from_secs(120);
/// The longest the shrinking of a failing case goes on.
const SHRINK_TIME: Duration = Duration::from_secs(60);
/// The retransmit budget's cap.
const RETAINED_CAP: u64 = 16 * MIB;

fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// The byte at `offset` of one direction of a stream: different at every
/// offset, so data delivered at the wrong offset is caught whatever the
/// distance (a pattern repeating every 256 bytes would miss 16 KiB shifts).
fn byte_at(tag: usize, half: usize, offset: u64) -> u8 {
    let word = mix(((tag as u64) << 1 | half as u64) << 40 ^ (offset >> 3));
    (word >> ((offset & 7) * 8)) as u8
}

fn pattern(tag: usize, half: usize, from: u64, len: usize) -> Vec<u8> {
    (from..from + len as u64)
        .map(|i| byte_at(tag, half, i))
        .collect()
}

/// Admits every frame the cores send.
const ALL_FRAMES: Gates = Gates::ALL;

/// A batch is whole records whose frames decode. `Err(true)` when what
/// breaks the framing is a STREAM frame with only a FIN, written outside a
/// record (`fin_only_frame_at_the_end_of_a_batch_stays_in_a_record` in
/// `tests/framing_regressions.rs`).
fn check_batch(batch: &[u8]) -> Result<(), bool> {
    let mut rest = batch;
    while !rest.is_empty() {
        let stray_fin = matches!(
            Frame::decode(rest, &ALL_FRAMES),
            Ok((Frame::Stream(s), _)) if s.fin && s.data.is_empty()
        );
        let body = varint::decode(rest)
            .and_then(|(size, n)| Some((rest.get(n..n + usize::try_from(size).ok()?)?, n)));
        let Some((body, n)) = body else {
            return Err(stray_fin);
        };
        if Frames::new(body, ALL_FRAMES).any(|f| f.is_err()) {
            return Err(stray_fin);
        }
        rest = &rest[n + body.len()..];
    }
    Ok(())
}

// ---- streams --------------------------------------------------------------------

/// The sending part of one direction of a stream, as the harness knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sending {
    Open,
    Finished,
    /// Reset with this code; the reader must get this reliable prefix.
    Reset {
        code: u64,
        reliable: u64,
    },
    /// The writer saw the reader's `STOP_SENDING`.
    Stopped,
}

/// One direction of a stream.
#[derive(Debug)]
struct Half {
    /// Bytes the writer's core took.
    sent: u64,
    /// The reliable boundary set by the writer.
    boundary: Option<u64>,
    sending: Sending,
    /// Bytes the reader got.
    read: u64,
    fin_read: bool,
    reset_read: bool,
    /// The reader stopped with this code (`STOP_SENDING` or release).
    stopped: Option<u64>,
}

impl Half {
    fn new() -> Self {
        Self {
            sent: 0,
            boundary: None,
            sending: Sending::Open,
            read: 0,
            fin_read: false,
            reset_read: false,
            stopped: None,
        }
    }

    fn wait_readable(&self) -> bool {
        self.stopped.is_none() && !self.fin_read && !self.reset_read
    }
}

#[derive(Debug)]
struct Stream {
    opener: usize,
    bidi: bool,
    /// Each end's handle, until it releases the stream.
    keys: [Option<StreamKey>; 2],
    /// The opener's handle, kept after a release to learn the identifier.
    opener_key: StreamKey,
    id: Option<u64>,
    /// `[opener to acceptor, acceptor to opener]`.
    halves: [Half; 2],
}

impl Stream {
    fn writer(&self, half: usize) -> usize {
        if half == 0 {
            self.opener
        } else {
            1 - self.opener
        }
    }

    fn has(&self, half: usize) -> bool {
        half == 0 || self.bidi
    }
}

fn reset_code(tag: usize) -> u64 {
    0x100 + tag as u64
}

fn stop_code(tag: usize) -> u64 {
    0x10_000 + tag as u64
}

// ---- policies ---------------------------------------------------------------------

/// A custom policy: a stable hash of the stream and chunk picks a pipe, and
/// one value in `n + 1` is out of range (the core falls back to affinity).
/// Now and then it waits, but never on two calls in a row: a wait holds only
/// until the next input, and a direction whose request does not change (its
/// data all written, nothing else in flight) would be asked the same thing
/// on every keep-alive timer and wait for ever.
#[derive(Debug, Default)]
struct HashPick {
    calls: zmux::__private::atomic::AtomicU64,
}

impl Pick for HashPick {
    fn pick(&self, reqs: &[FrameInfo], pipes: &[PipeSnapshot], out: &mut [PickAnswer]) {
        let call = self
            .calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        for (frame, answer) in reqs.iter().zip(out) {
            let h = mix(frame.stream.unwrap_or(u64::MAX) ^ frame.len << 32);
            // Sticky for a few chunks, or until invalidated; now and then
            // a wait.
            *answer = match h % 7 {
                0 if call.is_multiple_of(2) => PickAnswer::Wait,
                k => PickAnswer::Pipe {
                    index: (h >> 8) as usize % (pipes.len() + 1),
                    bytes: k.saturating_sub(1) * 16 * 1024,
                },
            };
        }
    }
}

fn policy() -> impl Strategy<Value = Scheduler> {
    prop_oneof![
        Just(Scheduler::Affinity),
        Just(Scheduler::SpreadEta),
        Just(Scheduler::SpreadRateWeighted),
        Just(Scheduler::SpreadRoundRobin),
        Just(Scheduler::SessionAffinity),
        Just(Scheduler::Custom(Arc::new(HashPick::default()))),
    ]
}

/// Session errors a multipath session may end with when its pipes fail.
fn allowed(e: &SessionError) -> bool {
    match e {
        SessionError::PipesLost { .. }
        | SessionError::ResumeTimeout { .. }
        | SessionError::IdleTimeout { .. } => true,
        SessionError::TransportClosed { code, .. } => [
            TransportErrorCode::NO_VIABLE_PATH,
            TransportErrorCode::ZMUX_RESUME_TIMEOUT,
            TransportErrorCode::ZMUX_IDLE_TIMEOUT,
        ]
        .contains(code),
        _ => false,
    }
}

// ---- the network ------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Setup {
    resume: bool,
    policies: [Scheduler; 2],
    /// Small stream and session windows: credit pressure, opportunistic
    /// copies.
    tight_windows: bool,
    suspect_floor: Duration,
    probation: Option<Duration>,
    spread_chunk: usize,
    max_pipes: u32,
    dead_timeout: Option<Duration>,
    /// The bootstrap carrier's capacity and abort behaviour.
    cap: usize,
    rst: bool,
    /// The cores' random values (GREASE, nonces): a case replays exactly.
    seed: u64,
}

impl Setup {
    fn config(&self, side: usize) -> Config {
        let mut c = Config::default();
        c.multipath.steady_attachments = self.max_pipes;
        c.multipath.pipe_auth = PipeAuth {
            psk: Some(zmux::JoinSecret::new(*b"0123456789abcdef0123456789abcdef")),
            end_to_end: true,
            ..Default::default()
        };
        c.scheduling.scheduler = self.policies[side].clone();
        c.timeouts.max_idle_timeout = Some(Duration::from_secs(60));
        c.scheduling.liveness.suspect_floor = self.suspect_floor;
        c.scheduling.probation = match self.probation {
            None => Some(zmux::Cap::Auto),
            Some(p) if p.is_zero() => None,
            Some(p) => Some(zmux::Cap::Fixed(p)),
        };
        c.scheduling.spread_chunk = self.spread_chunk;
        c.scheduling.liveness.dead_timeout = self
            .dead_timeout
            .map_or(zmux::DeadTimeout::Auto, zmux::DeadTimeout::After);
        if self.resume {
            c.multipath.resume_timeout = Some(Duration::from_secs(30));
        }
        if self.tight_windows {
            c = small_windows(c);
        }
        if side == B {
            c.test_hooks().locator = b"server".to_vec();
        }
        let seed = mix(self.seed ^ side as u64);
        let hooks = c.test_hooks();
        // A GREASE transport parameter (ID 31 N + 27) of 0 to 16 bytes.
        hooks.grease_tp = Some((
            31 * (seed % 1024) + 27,
            seed.to_le_bytes()
                .iter()
                .cycle()
                .take((seed >> 32) as usize % 17)
                .copied()
                .collect(),
        ));
        let nonce = (u128::from(mix(seed)) << 64 | u128::from(mix(!seed))).to_le_bytes();
        hooks.session_nonce = Some(nonce);
        // The first preamble's GREASE TLV (type 0x1f N + 0x21, 0 to 8
        // bytes); unpinned, every call draws another one.
        hooks.grease_tlv = Some((
            zmux::__private::payload::grease_tlv_type(seed % 1024).unwrap_or(0x21),
            seed.to_be_bytes()[..(seed >> 10) as usize % 9].to_vec(),
        ));
        c
    }
}

/// What happened in a case, for coverage reports (`MP_FUZZ_STATS`).
#[derive(Debug, Default)]
struct Coverage {
    suspended: u64,
    resumed: u64,
    late_bytes: u64,
}

/// Every batch an end writes is well formed ([`check_batch`]).
#[derive(Default)]
struct Wellformed;

fn check_wellformed(end: usize, batch: &[u8]) {
    if let Err(lone_fin) = check_batch(batch) {
        panic!("end {end}: malformed batch (lone FIN outside a record: {lone_fin}) {batch:02x?}");
    }
}

impl Observe for Wellformed {
    fn a_batch(&mut self, bytes: &[u8]) {
        check_wellformed(A, bytes);
    }

    fn b_batch(&mut self, bytes: &[u8]) {
        check_wellformed(B, bytes);
    }
}

/// What a case knows besides the network.
struct Fuzz {
    /// When the case began ([`CASE_TIME`]).
    began: Instant,
    /// Send buffer and session window cap per end.
    limits: [(u64, u64); 2],
    streams: Vec<Stream>,
    cov: Coverage,
    /// The largest statistics seen per end (counters only grow), in the order
    /// of the report from `dup` on.
    peak: [[u64; 8]; 2],
    max_pipes: usize,
    /// Pipes each end removed gracefully (the retirement bug of
    /// `abandon_after_a_failed_drain_is_sent`).
    drained: [Vec<PipeId>; 2],
}

type Net = MpNet<Wellformed, Fuzz>;

/// The network of `setup`, its sessions established on pipe 0.
fn net(setup: &Setup) -> Net {
    let configs = [setup.config(A), setup.config(B)];
    let limits = configs.each_ref().map(|c| {
        // An automatic cap grows within the memory budget.
        let window = match c.windows.max_connection_receive_window {
            zmux::Cap::Fixed(w) => w,
            zmux::Cap::Auto => c
                .memory_budget
                .as_ref()
                .map_or(zmux::DEFAULT_MEMORY_BUDGET, |budget| {
                    budget.limit().unwrap_or(u64::MAX)
                }),
        };
        (c.windows.send_buffer, window)
    });
    let [ca, cb] = configs;
    let fuzz = Fuzz {
        began: Instant::now(),
        limits,
        streams: Vec::new(),
        cov: Coverage::default(),
        peak: Default::default(),
        max_pipes: setup.max_pipes as usize,
        drained: [Vec::new(), Vec::new()],
    };
    let mut n = Net::new(ca, cb, fuzz);
    let l = n.links.get_mut(&0).expect("pipe 0");
    l.cap = setup.cap;
    l.rst = setup.rst;
    for _ in 0..4 {
        n.tick(usize::MAX);
    }
    assert!(n.ends[A].is_multipath() && n.ends[B].is_multipath());
    n
}

impl Net {
    // ---- the network -----------------------------------------------------------

    /// A round of the network ([`MpNet::step`]); then the events are
    /// checked and the stream identifiers learnt.
    fn tick(&mut self, limit: usize) {
        assert!(
            self.s.began.elapsed() < CASE_TIME,
            "the case runs for more than {CASE_TIME:?}"
        );
        self.step(limit);
        self.check_events();
        self.refresh_ids();
    }

    /// Time passes ([`MpNet::advance`]); then the events are checked.
    fn wait(&mut self, ms: u64) {
        self.advance(ms);
        self.check_events();
    }

    /// Takes both ends' events: a session ends only for a reason multipath
    /// allows.
    fn check_events(&mut self) {
        self.handle_events();
        for side in [A, B] {
            for e in self.events[side].drain(..) {
                match e {
                    CoreEvent::Closed(e) => {
                        assert!(allowed(&e), "end {side} closed: {e:?}");
                    }
                    CoreEvent::Suspended => self.s.cov.suspended += 1,
                    CoreEvent::Resumed => self.s.cov.resumed += 1,
                    _ => {}
                }
            }
        }
    }

    /// The network runs for `ms`: 10 ms ticks, each flow delivering at most
    /// `per_tick` bytes per tick, both ends reading.
    fn run(&mut self, ms: u64, per_tick: usize) {
        for _ in 0..ms.div_ceil(10) {
            self.tick(per_tick);
            self.read_all(A);
            self.read_all(B);
            self.wait(10);
        }
    }

    /// A joins a pipe over a carrier of capacity `cap` (`rst`: an abortive
    /// close resets it); `force` ignores the pipe-credit guard.
    fn join_pipe(&mut self, opts: &PipeOptions, cap: usize, rst: bool, force: bool) -> bool {
        // Joins beyond max_pipes + H are refused: keep them rare.
        let local = self.ends[A]
            .pipes()
            .iter()
            .filter(|i| i.joined_locally && i.pipe != PipeId::new(0))
            .count();
        if !force && local + 1 >= self.s.max_pipes {
            return false;
        }
        let Some(id) = self.add_pipe(opts) else {
            return false;
        };
        let l = self.links.get_mut(&id).expect("link");
        l.cap = cap;
        l.rst = rst;
        self.check_events();
        true
    }

    fn link_at(&self, sel: u8) -> Option<u64> {
        let ids: Vec<u64> = self.links.keys().copied().collect();
        ids.get(sel as usize % ids.len().max(1)).copied()
    }

    // ---- streams ---------------------------------------------------------------

    /// Learns the identifiers the openers' cores assigned.
    fn refresh_ids(&mut self) {
        for s in &mut self.s.streams {
            if s.id.is_none() {
                s.id = self.ends[s.opener].peek_stream_id(s.opener_key);
            }
        }
    }

    fn open(&mut self, side: usize, bidi: bool, len: usize, commit: bool) {
        let dir = if bidi { Dir::Bidi } else { Dir::Uni };
        let Ok(k) = self.ends[side].open(dir) else {
            return;
        };
        let tag = self.s.streams.len();
        self.s.streams.push(Stream {
            opener: side,
            bidi,
            keys: [None, None],
            opener_key: k,
            id: None,
            halves: [Half::new(), Half::new()],
        });
        self.s.streams[tag].keys[side] = Some(k);
        if commit {
            let _ = self.ends[side].stream_id(k);
        }
        self.write_half(tag, 0, len, false);
    }

    /// `(tag, half)` pairs matching `f`, in a stable order.
    fn halves(&self, f: impl Fn(&Stream, usize) -> bool) -> Vec<(usize, usize)> {
        let f = &f;
        self.s
            .streams
            .iter()
            .enumerate()
            .flat_map(|(t, s)| {
                (0..2)
                    .filter(move |&h| s.has(h) && f(s, h))
                    .map(move |h| (t, h))
            })
            .collect()
    }

    /// Halves end `side` can still write to.
    fn sendable(&self, side: usize, also_finished: bool) -> Vec<(usize, usize)> {
        self.halves(|s, h| {
            let st = s.halves[h].sending;
            s.writer(h) == side
                && s.keys[side].is_some()
                && (st == Sending::Open || (also_finished && st == Sending::Finished))
        })
    }

    /// Halves end `side` can still read from.
    fn receivable(&self, side: usize) -> Vec<(usize, usize)> {
        self.halves(|s, h| {
            s.writer(h) != side && s.keys[side].is_some() && s.halves[h].wait_readable()
        })
    }

    /// The writer of a half saw `STOP_SENDING`.
    fn saw_stop(&mut self, tag: usize, h: usize, code: VarInt) {
        let half = &mut self.s.streams[tag].halves[h];
        assert_eq!(
            half.stopped,
            Some(code.into_inner()),
            "stream {tag}/{h}: STOP_SENDING the reader did not send"
        );
        half.sending = Sending::Stopped;
    }

    fn write_half(&mut self, tag: usize, h: usize, len: usize, chunk: bool) {
        let s = &self.s.streams[tag];
        let w = s.writer(h);
        let Some(key) = s.keys[w] else {
            return;
        };
        let data = pattern(tag, h, s.halves[h].sent, len);
        let r = if chunk {
            self.ends[w].write_chunk(key, Chunk::from(data))
        } else {
            self.ends[w].write(key, &data)
        };
        match r {
            Ok(n) => self.s.streams[tag].halves[h].sent += n as u64,
            Err(StreamError::Stopped(code)) => self.saw_stop(tag, h, code),
            Err(StreamError::SessionLost(_)) => {}
            Err(e) => panic!("write on stream {tag}/{h}: {e:?}"),
        }
    }

    fn finish(&mut self, tag: usize, h: usize) {
        let s = &self.s.streams[tag];
        let w = s.writer(h);
        let key = s.keys[w].expect("writer handle");
        match self.ends[w].finish(key) {
            Ok(()) => self.s.streams[tag].halves[h].sending = Sending::Finished,
            Err(StreamError::Stopped(code)) => self.saw_stop(tag, h, code),
            Err(StreamError::SessionLost(_)) => {}
            Err(e) => panic!("finish on stream {tag}/{h}: {e:?}"),
        }
    }

    fn reset(&mut self, tag: usize, h: usize, boundary: bool) {
        let s = &self.s.streams[tag];
        let w = s.writer(h);
        let key = s.keys[w].expect("writer handle");
        if lost(&self.ends[w]) {
            return;
        }
        if boundary && self.ends[w].set_reliable_boundary(key).is_ok() {
            let half = &mut self.s.streams[tag].halves[h];
            half.boundary = Some(half.sent);
        }
        let code = reset_code(tag);
        // A stream its opener resets before it took an identifier, with no
        // reliable data, never reaches the peer: the opener's receiving
        // part ends cleanly, empty.
        let unopened = w == self.s.streams[tag].opener
            && self.ends[w].peek_stream_id(key).is_none()
            && self.s.streams[tag].halves[h]
                .boundary
                .is_none_or(|b| b == 0);
        if self.ends[w]
            .reset(key, VarInt::from_u32(code as u32))
            .is_ok()
        {
            let s = &mut self.s.streams[tag];
            let half = &mut s.halves[h];
            half.sending = Sending::Reset {
                code,
                reliable: half.boundary.unwrap_or(0),
            };
            if unopened && s.has(1 - h) {
                let back = &mut s.halves[1 - h];
                assert_eq!(
                    back.sent, 0,
                    "stream {tag}: the peer wrote to an unseen stream"
                );
                back.sending = Sending::Finished;
            }
        }
    }

    fn stop(&mut self, tag: usize, h: usize) {
        let s = &self.s.streams[tag];
        let r = 1 - s.writer(h);
        let key = s.keys[r].expect("reader handle");
        let code = stop_code(tag);
        match self.ends[r].stop(key, VarInt::from_u32(code as u32)) {
            // During the read drain after the peer's close the stop fails
            // with the session's error, but still discards the part.
            Ok(()) | Err(StreamError::SessionLost(_)) => {
                self.s.streams[tag].halves[h].stopped = Some(code);
            }
            Err(e) => panic!("stop on stream {tag}/{h}: {e:?}"),
        }
    }

    /// End `side` drops its handle: an unfinished sending part is reset and
    /// an unread receiving part stopped, both with code 0.
    fn release(&mut self, side: usize, tag: usize) {
        self.refresh_ids();
        let Some(key) = self.s.streams[tag].keys[side].take() else {
            return;
        };
        let lost = lost(&self.ends[side]);
        self.ends[side].release(key);
        let s = &mut self.s.streams[tag];
        for h in 0..2 {
            if !s.has(h) {
                continue;
            }
            let writer = s.writer(h);
            let half = &mut s.halves[h];
            if writer == side {
                if half.sending == Sending::Open && !lost {
                    half.sending = Sending::Reset {
                        code: zmux::ApplicationErrorCode::ZMUX_CANCELLED.0,
                        reliable: half.boundary.unwrap_or(0),
                    };
                }
            } else if half.wait_readable() {
                half.stopped = Some(0);
            }
        }
    }

    fn accept_all(&mut self, side: usize) {
        for dir in [Dir::Bidi, Dir::Uni] {
            while let Ok(Some(k)) = self.ends[side].accept(dir) {
                let id = self.ends[side]
                    .peek_stream_id(k)
                    .expect("an accepted stream has an identifier");
                self.refresh_ids();
                let tag = self
                    .s
                    .streams
                    .iter()
                    .position(|s| s.opener != side && s.id == Some(id))
                    .unwrap_or_else(|| panic!("end {side} accepted unknown stream {id}"));
                let s = &mut self.s.streams[tag];
                assert_eq!(s.bidi, dir == Dir::Bidi, "stream {tag}: wrong type");
                assert!(s.keys[side].is_none(), "stream {tag} accepted twice");
                s.keys[side] = Some(k);
            }
        }
    }

    /// Reads up to `max` bytes of one half, checking each byte.
    fn read_half(&mut self, tag: usize, h: usize, max: usize) {
        let s = &self.s.streams[tag];
        let r = 1 - s.writer(h);
        let Some(key) = s.keys[r] else {
            return;
        };
        let mut buf = vec![0u8; max.clamp(1, 64 * 1024)];
        let mut left = max;
        while left > 0 && self.s.streams[tag].halves[h].wait_readable() {
            let want = left.min(buf.len());
            match self.ends[r].read(key, &mut buf[..want]) {
                Ok(Some((n, fin))) => {
                    let half = &mut self.s.streams[tag].halves[h];
                    assert!(
                        half.read + n as u64 <= half.sent,
                        "stream {tag}/{h}: read {} bytes, {} written",
                        half.read + n as u64,
                        half.sent
                    );
                    for (i, &b) in buf[..n].iter().enumerate() {
                        let off = half.read + i as u64;
                        assert_eq!(
                            b,
                            byte_at(tag, h, off),
                            "stream {tag}/{h}: wrong byte at offset {off}"
                        );
                    }
                    half.read += n as u64;
                    left -= n;
                    if fin {
                        assert_eq!(half.sending, Sending::Finished, "stream {tag}/{h}: FIN");
                        assert_eq!(half.read, half.sent, "stream {tag}/{h}: early FIN");
                        half.fin_read = true;
                    }
                    if n == 0 {
                        break;
                    }
                }
                Ok(None) | Err(StreamError::SessionLost(_)) => break,
                Err(StreamError::Reset {
                    code,
                    reliable_size,
                }) => {
                    // A lost session reports the reset even when the data
                    // below its Reliable Size never arrived
                    // (`reset_after_session_loss_claims_unread_reliable_data`).
                    let lost = lost(&self.ends[r]);
                    let half = &mut self.s.streams[tag].halves[h];
                    let Sending::Reset {
                        code: sent_code,
                        reliable,
                    } = half.sending
                    else {
                        panic!("stream {tag}/{h}: reset {code} the writer did not send");
                    };
                    assert_eq!(code.into_inner(), sent_code, "stream {tag}/{h}: reset code");
                    assert_eq!(reliable_size, reliable, "stream {tag}/{h}: reliable size");
                    assert!(
                        half.read >= reliable || lost,
                        "stream {tag}/{h}: reliable prefix lost"
                    );
                    half.reset_read = true;
                }
                Err(e) => panic!("read on stream {tag}/{h}: {e:?}"),
            }
        }
    }

    fn read_all(&mut self, side: usize) {
        self.accept_all(side);
        for (t, h) in self.receivable(side) {
            self.read_half(t, h, usize::MAX);
        }
    }

    // ---- checks ----------------------------------------------------------------

    /// Holds after every operation.
    fn check(&mut self) {
        for side in [A, B] {
            let s = &self.ends[side];
            if let Some(e) = s.error() {
                assert!(allowed(e), "end {side} closed: {e:?}");
            }
            let st = s.stats();
            let (send_buffer, window) = self.s.limits[side];
            assert!(st.send.bytes_retained <= RETAINED_CAP, "end {side}: {st:?}");
            assert!(st.send.bytes_unsent <= send_buffer, "end {side}: {st:?}");
            assert!(st.receive.bytes_unread <= window, "end {side}: {st:?}");
            let held = s.held_bytes();
            assert!(
                held <= st.send.bytes_unsent + st.receive.bytes_unread + 2 * RETAINED_CAP,
                "end {side}: held {held}, {st:?}"
            );
            let p = &mut self.s.peak[side];
            let d = s.diagnostics();
            let seen = [
                d.bytes_duplicate,
                d.bytes_reinjected,
                d.bytes_opportunistic,
                d.reinjections,
                st.pipes.failed,
                d.slowdown_penalties,
                d.scheduler_fallbacks,
                st.send.bytes_retained,
            ];
            for (most, now) in p.iter_mut().zip(seen) {
                *most = (*most).max(now);
            }
        }
        // The bytes a receiving part
        // counts are distinct offsets, so duplicates over several pipes
        // (reinjection, redundancy, opportunistic copies) never make them
        // exceed what was written, and a complete half counts each byte
        // once.
        for (tag, s) in self.s.streams.iter().enumerate() {
            for h in (0..2).filter(|&h| s.has(h)) {
                let reader = 1 - s.writer(h);
                let Some(st) = s.keys[reader].and_then(|k| self.ends[reader].stream_stats(k))
                else {
                    continue;
                };
                let half = &s.halves[h];
                let received = st.receive.unwrap().bytes_received;
                assert!(
                    received <= half.sent,
                    "stream {tag}/{h}: {} bytes received of {} written",
                    received,
                    half.sent
                );
                if half.fin_read {
                    assert_eq!(received, half.sent, "stream {tag}/{h}");
                }
            }
        }
    }

    /// Whether every stream is complete and everything acknowledged.
    fn complete(&self) -> bool {
        let streams = self.s.streams.iter().enumerate().all(|(tag, s)| {
            (0..2)
                .filter(|&h| s.has(h))
                .all(|h| self.half_complete(tag, h).is_ok())
        });
        streams
            && self.ends.iter().all(|s| {
                let st = s.stats();
                let flight = s.diagnostics().memory.flight_bytes;
                // An ACK on the faster pipe can cover all payload before
                // the preamble. Its gap still pins the acknowledged prefix.
                flight == 0
                    && st.send.bytes_retained == 0
                    && st.send.bytes_unsent == 0
                    && st.receive.bytes_unread == 0
            })
    }

    #[allow(
        clippy::match_same_arms,
        reason = "the stopped half is listed first as its own case"
    )]
    fn half_complete(&self, tag: usize, h: usize) -> Result<(), String> {
        let s = &self.s.streams[tag];
        let half = &s.halves[h];
        if half.stopped.is_some() {
            return Ok(());
        }
        let reader = 1 - s.writer(h);
        match half.sending {
            Sending::Stopped => Ok(()),
            Sending::Open | Sending::Finished if half.read != half.sent => Err(format!(
                "stream {tag}/{h}: {} of {} bytes read",
                half.read, half.sent
            )),
            Sending::Finished if !half.fin_read => Err(format!("stream {tag}/{h}: no FIN")),
            Sending::Reset { reliable, .. } if half.read < reliable => Err(format!(
                "stream {tag}/{h}: {} of {reliable} reliable bytes read",
                half.read
            )),
            Sending::Reset { .. } if !half.reset_read && s.keys[reader].is_some() => {
                Err(format!("stream {tag}/{h}: reset not seen"))
            }
            _ => Ok(()),
        }
    }

    /// A pipe pair both ends use.
    fn live_pair(&self) -> bool {
        let usable = |st: Option<OutboundState>| {
            matches!(
                st,
                Some(OutboundState::Active | OutboundState::Joining | OutboundState::Suspect)
            )
        };
        self.links.iter().any(|(&id, l)| {
            l.healthy()
                && self.ends.iter().all(|s| {
                    s.pipe_stats(PipeId::new(id)).is_some_and(|i| {
                        usable(i.send.as_ref().map(|s| s.state))
                            && i.receive.as_ref().map(|r| r.state) == Some(InboundState::Open)
                    })
                })
        })
    }

    /// Heals the network and runs it until everything is delivered and
    /// acknowledged (or the sessions end): stalls end, and a fresh pipe
    /// joins while no healthy pipe pair is left.
    fn settle(&mut self) {
        for l in self.links.values_mut() {
            for f in &mut l.flows {
                f.stalled = false;
            }
        }
        let deadline = self.now + Duration::from_secs(90);
        let mut last_add = None;
        while self.alive() && self.now < deadline {
            self.heal(&mut last_add);
            self.tick(usize::MAX);
            self.read_all(A);
            self.read_all(B);
            self.check();
            if self.complete() {
                return;
            }
            self.wait(10);
        }
    }

    /// Joins a fresh pipe while no healthy pipe pair is left, at most once
    /// a second.
    fn heal(&mut self, last_add: &mut Option<Instant>) {
        if !self.live_pair() && last_add.is_none_or(|t| self.now >= t + Duration::from_secs(1)) {
            *last_add = Some(self.now);
            self.join_pipe(&PipeOptions::default(), 256 * 1024, true, true);
        }
    }

    /// Lets acknowledgements, `PIPE_ABANDON` exchanges and retirement finish
    /// on a healed network: afterwards no attachment may be left with no
    /// live direction. Unilateral retirement waits max(2 s, 3 x PTO) after
    /// the acknowledgement, and PTO follows the
    /// RTT samples, which a stalled carrier stretches to seconds: past 30 s
    /// the wait goes on while such an attachment is left, up to 5 minutes.
    fn linger(&mut self) {
        let mut last_add = None;
        for i in 0..15_000 {
            if !self.alive() {
                return;
            }
            if i >= 1_500 && [A, B].iter().all(|&side| self.dead(side).is_empty()) {
                break;
            }
            self.heal(&mut last_add);
            self.tick(usize::MAX);
            self.read_all(A);
            self.read_all(B);
            self.wait(20);
        }
        if !self.alive() {
            return;
        }
        for side in [A, B] {
            let dead = self.dead(side);
            assert!(
                dead.is_empty(),
                "end {side} ({:?}): attachments not retired after 5 minutes: {dead:?}",
                self.ends[side].state()
            );
        }
    }

    /// The attachments of end `side` with no live direction, but those it
    /// drained itself (`abandon_after_a_failed_drain_is_sent`).
    fn dead(&self, side: usize) -> Vec<(PipeId, Option<InboundState>, Option<OutboundState>)> {
        self.ends[side]
            .pipes()
            .into_iter()
            .filter(|i| {
                !matches!(
                    i.send.as_ref().map(|s| s.state),
                    Some(
                        OutboundState::Active
                            | OutboundState::Joining
                            | OutboundState::Suspect
                            | OutboundState::Draining
                    )
                ) && i.receive.as_ref().map(|r| r.state) != Some(InboundState::Open)
                    && i.receive.as_ref().map(|r| r.state) != Some(InboundState::Joining)
            })
            .filter(|i| !self.s.drained[side].contains(&i.pipe))
            .map(|i| {
                (
                    i.pipe,
                    i.receive.as_ref().map(|r| r.state),
                    i.send.as_ref().map(|s| s.state),
                )
            })
            .collect()
    }

    fn report(&self, label: &str) {
        if std::env::var_os("MP_FUZZ_STATS").is_none() {
            return;
        }
        let [a, b] = &self.s.peak;
        let bytes: u64 = self
            .s
            .streams
            .iter()
            .flat_map(|s| s.halves.iter().map(|h| h.sent))
            .sum();
        eprintln!(
            "MPFUZZ {label} streams={} bytes={bytes} dup={} reinj={} opp={} episodes={} fail={} penal={} fallback={} retained_max={} susp={} resumed={} joins={} refused={} late={}",
            self.s.streams.len(),
            a[0] + b[0],
            a[1] + b[1],
            a[2] + b[2],
            a[3] + b[3],
            a[4] + b[4],
            a[5] + b[5],
            a[6] + b[6],
            a[7].max(b[7]),
            self.s.cov.suspended,
            self.s.cov.resumed,
            self.links.values().filter(|l| l.attached()).count() - 1,
            self.links
                .values()
                .filter(|l| l.joined == Joined::Refused)
                .count(),
            self.s.cov.late_bytes,
        );
    }
}

/// The session ended: commands are no-ops.
fn lost(s: &SessionCore) -> bool {
    s.state() >= State::Closing
}

// ---- operations -----------------------------------------------------------------

#[derive(Debug, Clone)]
enum Break {
    /// The carrier is reset: both ends read an error, writes fail.
    Rst,
    /// One direction fails: its reader reads an error, its writer's
    /// writes fail.
    Error(usize),
    /// A middlebox ends one direction: its reader reads the end of stream,
    /// and what the writer sends from now on is lost.
    Eof(usize),
}

#[derive(Debug, Clone)]
enum TierChange {
    SendPriority(Option<u64>),
    ReceivePriority(u64),
    SendStandby(Option<bool>),
    ReceiveStandby(bool),
    Weight(u64),
    Probation(Option<Duration>),
    /// Revalidation of the pipe.
    Revalidate,
    /// Another network under the pipe, or under every pipe.
    Network(bool),
}

#[derive(Debug, Clone)]
enum Op {
    Open {
        side: usize,
        bidi: bool,
        len: usize,
        commit: bool,
    },
    Write {
        side: usize,
        sel: u8,
        len: usize,
        chunk: bool,
    },
    Finish {
        side: usize,
        sel: u8,
    },
    Reset {
        side: usize,
        sel: u8,
        boundary: bool,
    },
    Stop {
        side: usize,
        sel: u8,
    },
    Release {
        side: usize,
        sel: u8,
    },
    Read {
        side: usize,
        sel: u8,
        max: usize,
    },
    ReadAll(usize),
    /// One round: writes, then at most `limit` bytes per flow.
    Step(usize),
    Advance(u64),
    /// The network runs: `ms` in 10 ms ticks of at most `per_tick` bytes.
    Run {
        ms: u64,
        per_tick: usize,
    },
    Add {
        opts: Box<PipeOptions>,
        cap: usize,
        rst: bool,
    },
    Remove {
        side: usize,
        sel: u8,
        graceful: bool,
    },
    Break {
        sel: u8,
        how: Break,
    },
    /// 0: A to B, 1: B to A, 2: both.
    Stall {
        sel: u8,
        which: u8,
    },
    Unstall(u8),
    Delay {
        sel: u8,
        which: u8,
        ms: u64,
    },
    SetPolicy {
        side: usize,
        policy: Scheduler,
    },
    StreamPolicy {
        side: usize,
        sel: u8,
        policy: Option<Scheduler>,
    },
    Tier {
        side: usize,
        sel: u8,
        change: TierChange,
    },
}

fn side() -> impl Strategy<Value = usize> {
    prop_oneof![3 => Just(A), 2 => Just(B)]
}

fn data_len() -> impl Strategy<Value = usize> {
    prop_oneof![
        4 => 0usize..2_000,
        4 => 2_000usize..40_000,
        1 => 40_000usize..300_000,
    ]
}

fn pipe_options() -> impl Strategy<Value = PipeOptions> {
    (
        prop_oneof![3 => Just(0u64), 1 => Just(1u64)],
        prop_oneof![3 => Just(None), 1 => (0u64..4).prop_map(Some)],
        prop_oneof![3 => Just(0u64), 1 => 1u64..4],
        prop_oneof![4 => Just(None), 1 => any::<bool>().prop_map(Some)],
        prop_oneof![4 => Just(1u64), 1 => Just(0u64), 1 => 2u64..6, 1 => Just(u64::MAX)],
        prop_oneof![
            2 => Just(None),
            1 => Just(Some(Duration::ZERO)),
            1 => Just(Some(Duration::from_millis(300))),
        ],
        prop_oneof![3 => Just(None), 1 => Just(Some(Duration::from_millis(50)))],
        prop_oneof![3 => Just(None), 1 => Just(Some(Duration::from_secs(1)))],
    )
        .prop_map(
            |(fate, send, recv, standby, weight, probation, floor, dead)| {
                let mut o = PipeOptions::default();
                o.fate_group = fate;
                o.send_priority = change(send);
                o.receive_priority = zmux::Change::Set(recv);
                o.send_standby = change(standby);
                o.receive_standby = zmux::Change::Set(standby.unwrap_or(false));
                o.weight = zmux::Change::Set(weight);
                o.probation = self::probation(probation);
                live(&mut o).suspect_floor = inherit(floor);
                live(&mut o).dead_timeout = inherit(dead.map(zmux::DeadTimeout::After));
                o
            },
        )
}

fn cap() -> impl Strategy<Value = usize> {
    prop_oneof![Just(16 * 1024), Just(64 * 1024), Just(1 << 20)]
}

fn tier_change() -> impl Strategy<Value = TierChange> {
    prop_oneof![
        prop_oneof![
            Just(None),
            (0u64..4).prop_map(Some),
            Just(Some((1 << 62) - 1))
        ]
        .prop_map(TierChange::SendPriority),
        prop_oneof![0u64..4, Just((1u64 << 62) - 1)].prop_map(TierChange::ReceivePriority),
        prop_oneof![Just(None), any::<bool>().prop_map(Some)].prop_map(TierChange::SendStandby),
        any::<bool>().prop_map(TierChange::ReceiveStandby),
        prop_oneof![0u64..4, Just(u64::MAX)].prop_map(TierChange::Weight),
        prop_oneof![
            Just(None),
            Just(Some(Duration::ZERO)),
            Just(Some(Duration::from_millis(200)))
        ]
        .prop_map(TierChange::Probation),
        Just(TierChange::Revalidate),
        any::<bool>().prop_map(TierChange::Network),
    ]
}

fn op() -> impl Strategy<Value = Op> {
    let sel = any::<u8>;
    prop_oneof![
        6 => (side(), any::<bool>(), data_len(), any::<bool>())
            .prop_map(|(side, b, len, commit)| Op::Open { side, bidi: b, len, commit }),
        8 => (side(), sel(), data_len(), any::<bool>())
            .prop_map(|(side, sel, len, chunk)| Op::Write { side, sel, len, chunk }),
        3 => (side(), sel()).prop_map(|(side, sel)| Op::Finish { side, sel }),
        1 => (side(), sel(), any::<bool>())
            .prop_map(|(side, sel, boundary)| Op::Reset { side, sel, boundary }),
        1 => (side(), sel()).prop_map(|(side, sel)| Op::Stop { side, sel }),
        1 => (side(), sel()).prop_map(|(side, sel)| Op::Release { side, sel }),
        5 => (side(), sel(), 1usize..100_000)
            .prop_map(|(side, sel, max)| Op::Read { side, sel, max }),
        2 => side().prop_map(Op::ReadAll),
        8 => prop_oneof![1usize..4_000, 4_000usize..70_000, Just(usize::MAX)].prop_map(Op::Step),
        6 => prop_oneof![4 => 1u64..30, 3 => 30u64..400, 1 => 400u64..3_000].prop_map(Op::Advance),
        4 => (1u64..600, prop_oneof![1usize..8_000, 8_000usize..200_000])
            .prop_map(|(ms, per_tick)| Op::Run { ms, per_tick }),
        3 => (pipe_options(), cap(), any::<bool>())
            .prop_map(|(opts, cap, rst)| Op::Add { opts:Box::new(opts), cap, rst }),
        1 => (side(), sel(), any::<bool>())
            .prop_map(|(side, sel, graceful)| Op::Remove { side, sel, graceful }),
        2 => (sel(), prop_oneof![
                Just(Break::Rst),
                (0usize..2).prop_map(Break::Error),
                (0usize..2).prop_map(Break::Eof),
            ])
            .prop_map(|(sel, how)| Op::Break { sel, how }),
        2 => (sel(), 0u8..3).prop_map(|(sel, which)| Op::Stall { sel, which }),
        2 => sel().prop_map(Op::Unstall),
        2 => (sel(), 0u8..3, prop_oneof![Just(0u64), 1u64..20, 20u64..300])
            .prop_map(|(sel, which, ms)| Op::Delay { sel, which, ms }),
        1 => (side(), policy()).prop_map(|(side, policy)| Op::SetPolicy { side, policy }),
        1 => (side(), sel(), prop::option::of(policy()))
            .prop_map(|(side, sel, policy)| Op::StreamPolicy { side, sel, policy }),
        2 => (side(), sel(), tier_change())
            .prop_map(|(side, sel, change)| Op::Tier { side, sel, change }),
    ]
}

fn setup() -> impl Strategy<Value = Setup> {
    (
        any::<bool>(),
        policy(),
        policy(),
        prop_oneof![2 => Just(false), 1 => Just(true)],
        prop_oneof![
            Just(Duration::from_millis(250)),
            Just(Duration::from_millis(50))
        ],
        prop_oneof![
            Just(None),
            Just(Some(Duration::ZERO)),
            Just(Some(Duration::from_millis(200)))
        ],
        prop_oneof![Just(16 * 1024), Just(4 * 1024)],
        prop_oneof![Just(2u32), Just(4u32), Just(8u32)],
        prop_oneof![3 => Just(None), 1 => Just(Some(Duration::from_secs(1)))],
        cap(),
        any::<bool>(),
        any::<u64>(),
    )
        .prop_map(
            |(resume, pa, pb, tight, floor, probation, chunk, max_pipes, dead, cap, rst, seed)| {
                Setup {
                    resume,
                    policies: [pa, pb],
                    tight_windows: tight,
                    suspect_floor: floor,
                    probation,
                    spread_chunk: chunk,
                    max_pipes,
                    dead_timeout: dead,
                    cap,
                    rst,
                    seed,
                }
            },
        )
}

impl Net {
    fn apply(&mut self, op: &Op) {
        match *op {
            Op::Open {
                side,
                bidi,
                len,
                commit,
            } => self.open(side, bidi, len, commit),
            Op::Write {
                side,
                sel,
                len,
                chunk,
            } => {
                self.accept_all(side);
                if let Some(&(t, h)) = pick(&self.sendable(side, false), sel) {
                    self.write_half(t, h, len, chunk);
                }
            }
            Op::Finish { side, sel } => {
                self.accept_all(side);
                if let Some(&(t, h)) = pick(&self.sendable(side, false), sel) {
                    self.finish(t, h);
                }
            }
            Op::Reset {
                side,
                sel,
                boundary,
            } => {
                self.accept_all(side);
                if let Some(&(t, h)) = pick(&self.sendable(side, true), sel) {
                    self.reset(t, h, boundary);
                }
            }
            Op::Stop { side, sel } => {
                self.accept_all(side);
                if let Some(&(t, h)) = pick(&self.receivable(side), sel) {
                    self.stop(t, h);
                }
            }
            Op::Release { side, sel } => {
                self.accept_all(side);
                let held: Vec<usize> = (0..self.s.streams.len())
                    .filter(|&t| self.s.streams[t].keys[side].is_some())
                    .collect();
                if let Some(&t) = pick(&held, sel) {
                    self.release(side, t);
                }
            }
            Op::Read { side, sel, max } => {
                self.accept_all(side);
                if let Some(&(t, h)) = pick(&self.receivable(side), sel) {
                    self.read_half(t, h, max);
                }
            }
            Op::ReadAll(side) => self.read_all(side),
            Op::Step(limit) => self.tick(limit),
            Op::Advance(ms) => self.wait(ms),
            Op::Run { ms, per_tick } => self.run(ms, per_tick),
            Op::Add { ref opts, cap, rst } => {
                self.join_pipe(opts, cap, rst, false);
            }
            Op::Remove {
                side,
                sel,
                graceful,
            } => {
                if let Some(id) = self.link_at(sel) {
                    let pipe = PipeId::new(id);
                    if self.ends[side]
                        .remove_pipe(pipe, graceful, self.now)
                        .is_ok()
                        && graceful
                    {
                        self.s.drained[side].push(pipe);
                    }
                    self.check_events();
                }
            }
            Op::Break { sel, ref how } => {
                if let Some(id) = self.link_at(sel) {
                    let l = self.links.get_mut(&id).expect("link");
                    match *how {
                        Break::Rst => {
                            for f in &mut l.flows {
                                f.reset = true;
                                f.write_err = true;
                            }
                        }
                        Break::Error(w) => {
                            l.flows[w].reset = true;
                            l.flows[w].write_err = true;
                        }
                        Break::Eof(w) => {
                            l.flows[w].fin = true;
                            l.flows[w].blackhole = true;
                        }
                    }
                }
            }
            Op::Stall { sel, which } => {
                if let Some(id) = self.link_at(sel) {
                    let l = self.links.get_mut(&id).expect("link");
                    for (w, f) in l.flows.iter_mut().enumerate() {
                        if which == 2 || usize::from(which) == w {
                            f.stalled = true;
                        }
                    }
                }
            }
            Op::Unstall(sel) => {
                if let Some(id) = self.link_at(sel) {
                    let l = self.links.get_mut(&id).expect("link");
                    for f in &mut l.flows {
                        if std::mem::take(&mut f.stalled) {
                            self.s.cov.late_bytes += f.queued as u64;
                        }
                    }
                }
            }
            Op::Delay { sel, which, ms } => {
                if let Some(id) = self.link_at(sel) {
                    let l = self.links.get_mut(&id).expect("link");
                    for (w, f) in l.flows.iter_mut().enumerate() {
                        if which == 2 || usize::from(which) == w {
                            f.delay = Duration::from_millis(ms);
                        }
                    }
                }
            }
            Op::SetPolicy { side, ref policy } => {
                self.ends[side].set_scheduler(zmux::Direction::Send, policy.clone());
            }
            Op::StreamPolicy {
                side,
                sel,
                ref policy,
            } => {
                if let Some(&(t, _)) = pick(&self.sendable(side, false), sel)
                    && let Some(key) = self.s.streams[t].keys[side]
                {
                    self.ends[side]
                        .set_stream_scheduler(key, policy.clone())
                        .unwrap();
                }
            }
            Op::Tier {
                side,
                sel,
                ref change,
            } => {
                if let Some(id) = self.link_at(sel) {
                    let pipe = PipeId::new(id);
                    let now = self.now;
                    let s = &mut self.ends[side];
                    let _ = match *change {
                        TierChange::SendPriority(p) => s.update_pipe(
                            pipe,
                            &zmux::PipeUpdate {
                                send_priority: p.map_or(zmux::Change::Clear, zmux::Change::Set),
                                ..Default::default()
                            },
                        ),
                        TierChange::ReceivePriority(p) => s.update_pipe(
                            pipe,
                            &zmux::PipeUpdate {
                                receive_priority: zmux::Change::Set(p),
                                ..Default::default()
                            },
                        ),
                        TierChange::SendStandby(v) => s.update_pipe(
                            pipe,
                            &zmux::PipeUpdate {
                                send_standby: v.map_or(zmux::Change::Clear, zmux::Change::Set),
                                ..Default::default()
                            },
                        ),
                        TierChange::ReceiveStandby(v) => s.update_pipe(
                            pipe,
                            &zmux::PipeUpdate {
                                receive_standby: zmux::Change::Set(v),
                                ..Default::default()
                            },
                        ),
                        TierChange::Weight(w) => s.update_pipe(
                            pipe,
                            &zmux::PipeUpdate {
                                weight: zmux::Change::Set(w),
                                ..Default::default()
                            },
                        ),
                        TierChange::Probation(p) => s.update_pipe(
                            pipe,
                            &zmux::PipeUpdate {
                                probation: match probation(p) {
                                    zmux::Change::Set(v) => zmux::Change::Set(v),
                                    _ => zmux::Change::Clear,
                                },
                                ..Default::default()
                            },
                        ),
                        TierChange::Revalidate => s.revalidate_pipe(pipe, now),
                        TierChange::Network(all) => {
                            s.network_changed((!all).then_some(pipe), now);
                            Ok(())
                        }
                    };
                    self.check_events();
                }
            }
        }
    }
}

/// `PipeOptions` from field values (the struct is non-exhaustive).
macro_rules! po {
    ($($field:ident: $value:expr),* $(,)?) => {{
        let mut o = PipeOptions::default();
        $(po_set!(o, $field, $value);)*
        o
    }};
}

/// One field of [`po!`]: the generated cases name a pipe's probation base
/// (`None` the session's, zero off) and its liveness overrides (`None` the
/// session's) as plain options.
macro_rules! po_set {
    ($o:ident, probation, $v:expr) => {
        $o.probation = probation($v)
    };
    ($o:ident, suspect_floor, $v:expr) => {
        live(&mut $o).suspect_floor = inherit($v)
    };
    ($o:ident, dead_timeout, $v:expr) => {
        live(&mut $o).dead_timeout = inherit($v.map(zmux::DeadTimeout::After))
    };
    ($o:ident, send_priority, $v:expr) => {
        $o.send_priority = change($v)
    };
    ($o:ident, send_standby, $v:expr) => {
        $o.send_standby = change($v)
    };
    ($o:ident, fate_group, $v:expr) => {
        $o.fate_group = $v
    };
    ($o:ident, $field:ident, $v:expr) => {
        $o.$field = zmux::Change::Set($v)
    };
}

/// A generated probation base: `None` the session's, zero off.
fn probation(p: Option<Duration>) -> zmux::Change<Option<zmux::Cap<Duration>>> {
    match p {
        None => zmux::Change::Keep,
        Some(d) if d.is_zero() => zmux::Change::Set(None),
        Some(d) => zmux::Change::Set(Some(zmux::Cap::Fixed(d))),
    }
}

/// A generated own setting: `None` the default.
fn change<T>(v: Option<T>) -> zmux::Change<T> {
    v.map_or(zmux::Change::Keep, zmux::Change::Set)
}

/// The pipe's own liveness settings, to change one field.
fn live(o: &mut PipeOptions) -> &mut zmux::PipeLiveness {
    if !matches!(o.liveness, zmux::Change::Set(_)) {
        o.liveness = zmux::Change::Set(zmux::PipeLiveness::default());
    }
    match &mut o.liveness {
        zmux::Change::Set(l) => l,
        _ => unreachable!(),
    }
}

/// A generated override: `None` the session's.
fn inherit<T>(v: Option<T>) -> zmux::Inherit<T> {
    v.map_or(zmux::Inherit::Session, zmux::Inherit::Set)
}

fn pick<T>(v: &[T], sel: u8) -> Option<&T> {
    v.get(sel as usize % v.len().max(1))
}

/// Runs a case: the operations, then (when both sessions survive) healing
/// and the completeness checks.
fn run_case(setup: &Setup, ops: &[Op]) {
    let mut n = net(setup);
    for op in ops {
        n.apply(op);
        n.check();
    }
    if n.alive() {
        n.settle();
    }
    if n.alive() {
        for (tag, s) in n.s.streams.iter().enumerate() {
            for h in (0..2).filter(|&h| s.has(h)) {
                if let Err(e) = n.half_complete(tag, h) {
                    panic!(
                        "{e} after settling; A {:?} B {:?}\nA pipes {:#?}\nB pipes {:#?}",
                        n.ends[A].stats(),
                        n.ends[B].stats(),
                        n.ends[A].pipes(),
                        n.ends[B].pipes()
                    );
                }
            }
        }
        for side in [A, B] {
            let st = n.ends[side].stats();
            assert!(
                n.ends[side].diagnostics().memory.flight_bytes == 0
                    && st.send.bytes_retained == 0
                    && st.send.bytes_unsent == 0
                    && st.receive.bytes_unread == 0,
                "end {side}: data left after settling: {st:?}"
            );
            assert_eq!(n.ends[side].held_bytes(), 0, "end {side}: held bytes");
        }
        n.linger();
        n.report("complete");
    } else {
        n.report("ended");
    }
}

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(128)
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: cases(),
        max_shrink_iters: 20_000,
        max_shrink_time: SHRINK_TIME.as_millis() as u32,
        // Seeds go to tests/mp_fuzz.proptest-regressions (an integration
        // test has no lib.rs beside it for the default to find).
        failure_persistence: Some(Box::new(FileFailurePersistence::WithSource("proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    /// Random traffic, faults and settings: every byte read is the byte
    /// written there, budgets hold, and a healed network completes every
    /// stream.
    #[test]
    fn exactly_once_under_churn((setup, ops) in case()) {
        static SHOWN: Once = Once::new();
        if let Err(failure) = try_case(&setup, &ops) {
            SHOWN.call_once(|| eprintln!("shrinking {}", listing(&setup, &ops)));
            resume_unwind(failure);
        }
    }
}

/// A setup and its operations.
fn case() -> impl Strategy<Value = (Setup, Vec<Op>)> {
    (setup(), prop::collection::vec(op(), 1..120))
}

/// The case of a number, always the same.
fn numbered(number: u32) -> (Setup, Vec<Op>) {
    let mut seed = [7; 32];
    seed[..4].copy_from_slice(&number.to_le_bytes());
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
    let mut runner = TestRunner::new_with_rng(ProptestConfig::default(), rng);
    let tree = case().new_tree(&mut runner).expect("no case is filtered");
    tree.current()
}

fn try_case(setup: &Setup, ops: &[Op]) -> std::thread::Result<()> {
    catch_unwind(AssertUnwindSafe(|| run_case(setup, ops)))
}

fn listing(setup: &Setup, ops: &[Op]) -> String {
    use std::fmt::Write as _;
    let mut out = format!("{setup:?}\n");
    for op in ops {
        let _ = writeln!(out, "  {op:?}");
    }
    out
}

/// Drops operations while the case still fails, for [`SHRINK_TIME`] at most.
fn shrink(setup: &Setup, mut ops: Vec<Op>) -> Vec<Op> {
    let end = Instant::now() + SHRINK_TIME;
    let mut step = ops.len() / 2;
    while step > 0 {
        let mut at = 0;
        while at < ops.len() && Instant::now() < end {
            let mut fewer = ops.clone();
            fewer.drain(at..(at + step).min(ops.len()));
            if try_case(setup, &fewer).is_err() {
                ops = fewer;
            } else {
                at += step;
            }
        }
        step /= 2;
    }
    ops
}

/// The cases of `MP_FUZZ_CASES`, or those which found a bug:
///
/// - 3853: `data_of_a_returned_pipe_is_sent_again`;
/// - 8657: `graceful_removal_of_a_joining_pipe_fails_it`.
#[test]
fn numbered_cases() {
    let numbers = match std::env::var("MP_FUZZ_CASES") {
        Ok(range) => {
            let (from, to) = range.split_once("..").expect("from..to");
            (from.parse().expect("a number")..to.parse().expect("a number")).collect()
        }
        Err(_) => vec![3853, 8657],
    };
    for number in numbers {
        let (setup, ops) = numbered(number);
        if let Err(failure) = try_case(&setup, &ops) {
            eprintln!("case {number} failed, shrinking {}", listing(&setup, &ops));
            let ops = shrink(&setup, ops);
            eprintln!("case {number} shrunk to {}", listing(&setup, &ops));
            resume_unwind(failure);
        }
    }
}

/// A direction at its stream credit limit whose first bytes (preamble
/// included) wait for reinjection stays scheduled: the peer gives no credit
/// before they arrive, so dropping it from the queue as credit-blocked
/// stalled it for good. Found by `exactly_once_under_churn` (minimized).
#[test]
fn lost_data_at_the_credit_limit_stays_scheduled() {
    let setup = Setup {
        resume: true,
        policies: [Scheduler::Affinity, Scheduler::Affinity],
        tight_windows: true,
        suspect_floor: Duration::from_millis(250),
        probation: None,
        spread_chunk: 16 * 1024,
        max_pipes: 2,
        dead_timeout: None,
        cap: 16 * 1024,
        rst: false,
        seed: 0,
    };
    let open = |len| Op::Open {
        side: A,
        bidi: false,
        len,
        commit: false,
    };
    let read = Op::Read {
        side: A,
        sel: 0,
        max: 1,
    };
    let ops = [
        Op::Break {
            sel: 0,
            how: Break::Error(1),
        },
        open(40000),
        open(1),
        Op::Run { ms: 1, per_tick: 1 },
        Op::Write {
            side: A,
            sel: 43,
            len: 16383,
            chunk: false,
        },
        read.clone(),
        read,
    ];
    run_case(&setup, &ops);
}

/// A reset whose Reliable Size the last fresh byte reaches is queued with
/// that byte although reinjected data of the stream is still owed: the lost
/// path never queues it, so it was never written and the reader never saw
/// the reset. Found by `exactly_once_under_churn` (minimized).
#[test]
fn reset_after_reliable_data_with_data_lost_is_sent() {
    let setup = Setup {
        resume: true,
        policies: [Scheduler::Affinity, Scheduler::Affinity],
        tight_windows: false,
        suspect_floor: Duration::from_millis(250),
        probation: None,
        spread_chunk: 4096,
        max_pipes: 2,
        dead_timeout: None,
        cap: 16 * 1024,
        rst: false,
        seed: 0,
    };
    let open = |side, len| Op::Open {
        side,
        bidi: false,
        len,
        commit: false,
    };
    let stop = Op::Stop { side: A, sel: 0 };
    let ops = [
        open(B, 27299),
        open(B, 0),
        Op::Stall { sel: 0, which: 0 },
        Op::Delay {
            sel: 0,
            which: 0,
            ms: 0,
        },
        open(A, 4088),
        Op::Run {
            ms: 71,
            per_tick: 2046,
        },
        stop.clone(),
        Op::Remove {
            side: A,
            sel: 0,
            graceful: false,
        },
        Op::Write {
            side: A,
            sel: 0,
            len: 1,
            chunk: false,
        },
        open(A, 0),
        open(A, 0),
        stop,
        open(A, 0),
        Op::Reset {
            side: A,
            sel: 72,
            boundary: true,
        },
    ];
    run_case(&setup, &ops);
}

/// A stream reset while its preamble waits for reinjection (the pipe that
/// carried it stopped answering) keeps the preamble as its Reliable Size: the
/// lost preamble is still owed after the reset is written, so the stream
/// stays scheduled and the preamble goes again. Found by
/// `exactly_once_under_churn` (minimized; it hid behind the idle timeout
/// before keep-alive was on by default).
#[test]
fn preamble_lost_before_a_reset_is_sent_again() {
    let setup = Setup {
        resume: true,
        policies: [Scheduler::Affinity, Scheduler::Affinity],
        tight_windows: false,
        suspect_floor: Duration::from_millis(250),
        probation: None,
        spread_chunk: 16 * 1024,
        max_pipes: 2,
        dead_timeout: None,
        cap: 16 * 1024,
        rst: false,
        seed: 0,
    };
    let open = |commit| Op::Open {
        side: A,
        bidi: false,
        len: 0,
        commit,
    };
    let ops = [
        open(false),
        open(true),
        Op::Finish { side: B, sel: 0 },
        open(false),
        Op::Step(14),
        Op::Advance(2000),
        Op::Reset {
            side: A,
            sel: 10,
            boundary: false,
        },
    ];
    run_case(&setup, &ops);
}

/// BUG (`mpath.rs` `remove_pipe` and `fail_attachment`, `output.rs`
/// `write_abandon`): a graceful removal of a writable pipe queues its
/// `PIPE_ABANDON(NO_ERROR)` as the pipe's own last frame (`abandon_on_self`).
/// When the pipe fails before its next batch (an abrupt removal, a carrier
/// error), `fail_attachment` keeps that pending frame (the code is already
/// set) and `abandon_on_self` stays set, so `write_abandon` never puts it on
/// another pipe and the failed pipe writes nothing more. The frame is never
/// sent, so it is never acknowledged, and the attachment is never retired
/// at the remover (unilateral retirement also waits for that
/// acknowledgement): its state and a slot of the
/// unretired-attachment cap leak for the session's life. The peer retires
/// it on its own after 2 s. `abandon_on_self` must be cleared when the
/// attachment fails.
#[test]
fn abandon_after_a_failed_drain_is_sent() {
    for carrier_error in [false, true] {
        let setup = Setup {
            resume: false,
            policies: [Scheduler::Affinity, Scheduler::Affinity],
            tight_windows: false,
            suspect_floor: Duration::from_millis(250),
            probation: None,
            spread_chunk: 16 * 1024,
            max_pipes: 4,
            dead_timeout: None,
            cap: 64 * 1024,
            rst: false,
            seed: 0,
        };
        let mut n = net(&setup);
        assert!(n.join_pipe(&PipeOptions::default(), 64 * 1024, false, true));
        n.run(2_000, usize::MAX);
        let pipe = PipeId::new(2);
        n.ends[A].remove_pipe(pipe, true, n.now).unwrap();
        if carrier_error {
            for f in &mut n.links.get_mut(&pipe.get()).unwrap().flows {
                f.reset = true;
                f.write_err = true;
            }
        } else {
            n.ends[A].remove_pipe(pipe, false, n.now).unwrap();
        }
        n.check_events();
        n.run(10_000, usize::MAX);
        assert!(n.alive());
        assert!(
            n.ends[A].pipe_stats(pipe).is_none(),
            "carrier error {carrier_error}: {:?}",
            n.ends[A].pipe_stats(pipe)
        );
    }
}

/// A custom policy whose every answer is out of range.
#[derive(Debug)]
struct OutOfRange;

impl Pick for OutOfRange {
    fn pick(&self, _: &[FrameInfo], _: &[PipeSnapshot], out: &mut [PickAnswer]) {
        for answer in out {
            *answer = PickAnswer::Pipe {
                index: usize::MAX,
                bytes: 0,
            };
        }
    }
}

/// BUG (`sched.rs` `custom_ok`, `SessionStats::scheduler_fallbacks`): a custom
/// policy's out-of-range answer falls back to `affinity`, but nothing ever
/// increments `scheduler_fallbacks` ("custom scheduler
/// answers that fell back"); `custom_ok` takes `&self` and cannot count.
#[test]
fn custom_policy_fallbacks_are_counted() {
    let custom = Scheduler::Custom(Arc::new(OutOfRange));
    let setup = Setup {
        resume: false,
        policies: [custom.clone(), custom],
        tight_windows: false,
        suspect_floor: Duration::from_millis(250),
        probation: None,
        spread_chunk: 16 * 1024,
        max_pipes: 4,
        dead_timeout: None,
        cap: 64 * 1024,
        rst: false,
        seed: 0,
    };
    let mut n = net(&setup);
    assert!(n.join_pipe(&PipeOptions::default(), 64 * 1024, false, true));
    n.run(1_500, usize::MAX);
    n.open(A, true, 100_000, false);
    n.run(500, usize::MAX);
    assert_eq!(
        n.s.streams[0].halves[0].read, 100_000,
        "the fallback carries the data"
    );
    assert!(
        n.ends[A].diagnostics().scheduler_fallbacks > 0,
        "{:?}",
        n.ends[A].stats()
    );
}

/// BUG (`opp.rs` `session_blocking` and `stream_blocking`, `output.rs`
/// `write_copy`): opportunistic reinjection picks the oldest unacknowledged
/// STREAM frame from the pipe logs without checking whether the stream's
/// sending part was reset; after `RESET_STREAM` (or above the Reliable Size
/// of `RESET_STREAM_AT`) the send buffer no longer holds those bytes, and
/// `write_copy` fills the frame with zeros when `copy_kept` fails
/// (`dst.fill(0)`). The peer receives zeros as stream data and, when the
/// `RESET_STREAM` is still in flight on a slow pipe, delivers them to the
/// application: here end A reads 3294 zero bytes of a stream end B reset
/// (B's statistics: `bytes_opportunistic` 28435, `bytes_reinjected` 0). The
/// copy must skip reset data exactly as `reinject_frame` does (only ranges
/// below the Reliable Size), and `write_copy` must never send bytes it does
/// not hold. Found by `exactly_once_under_churn` (minimized; the network is
/// deterministic, the case replays the same way every run).
#[test]
fn opportunistic_copy_of_a_reset_stream() {
    let setup = Setup {
        resume: false,
        policies: [Scheduler::Affinity, Scheduler::Affinity],
        tight_windows: true,
        suspect_floor: Duration::from_millis(250),
        probation: Some(Duration::from_nanos(0)),
        spread_chunk: 16384,
        max_pipes: 8,
        dead_timeout: None,
        cap: 65536,
        rst: false,
        seed: 1,
    };
    let ops = vec![
        Op::Add {
            opts: Box::new(
                po! { fate_group: 0, send_priority: None, receive_priority: 0, send_standby: None, weight: 1, probation: None, suspect_floor: None, dead_timeout: None, },
            ),
            cap: 16384,
            rst: false,
        },
        Op::Open {
            side: 1,
            bidi: true,
            len: 62234,
            commit: true,
        },
        Op::Open {
            side: 1,
            bidi: true,
            len: 8755,
            commit: false,
        },
        Op::Stall { sel: 100, which: 1 },
        Op::Open {
            side: 1,
            bidi: true,
            len: 3294,
            commit: false,
        },
        Op::Add {
            opts: Box::new(
                po! { fate_group: 0, send_priority: None, receive_priority: 0, send_standby: None, weight: 1, probation: Some( Duration::from_millis(300), ), suspect_floor: Some( Duration::from_millis(50), ), dead_timeout: None, },
            ),
            cap: 16384,
            rst: false,
        },
        Op::Add {
            opts: Box::new(
                po! { fate_group: 0, send_priority: None, receive_priority: 0, send_standby: Some( true, ), receive_standby: true, weight: 1, probation: None, suspect_floor: None, dead_timeout: None, },
            ),
            cap: 16384,
            rst: true,
        },
        Op::Step(usize::MAX),
        Op::Step(41644),
        Op::Advance(918),
        Op::Reset {
            side: 1,
            sel: 149,
            boundary: false,
        },
        Op::Add {
            opts: Box::new(
                po! { fate_group: 0, send_priority: None, receive_priority: 0, send_standby: None, weight: 1, probation: Some( Duration::from_millis(300), ), suspect_floor: None, dead_timeout: None, },
            ),
            cap: 1_048_576,
            rst: true,
        },
        Op::Write {
            side: 1,
            sel: 229,
            len: 268_770,
            chunk: true,
        },
        Op::Step(638),
        Op::Step(66061),
        Op::Open {
            side: 0,
            bidi: true,
            len: 611,
            commit: false,
        },
        Op::Advance(205),
        Op::Open {
            side: 0,
            bidi: true,
            len: 35886,
            commit: false,
        },
        Op::Run {
            ms: 248,
            per_tick: 2805,
        },
    ];
    // Every byte read is checked against what was written: zeros of a
    // reset stream would fail there.
    let mut n = net(&setup);
    for op in &ops {
        n.apply(op);
        n.check();
    }
}

/// The reader's session ended before the data below a `RESET_STREAM_AT`'s
/// Reliable Size arrived: `read` reports `Reset { reliable_size: 2 }`
/// although none of those bytes was read.
fn reset_then_session_loss() -> (Net, usize) {
    let setup = Setup {
        resume: false,
        policies: [Scheduler::Affinity, Scheduler::SpreadRoundRobin],
        tight_windows: false,
        suspect_floor: Duration::from_millis(250),
        probation: Some(Duration::ZERO),
        spread_chunk: 16 * 1024,
        max_pipes: 2,
        dead_timeout: None,
        cap: 16 * 1024,
        rst: false,
        seed: 0,
    };
    // Found by `exactly_once_under_churn` (minimized).
    let ops = [
        Op::Write {
            side: B,
            sel: 0,
            len: 0,
            chunk: false,
        },
        Op::Add {
            opts: Box::default(),
            cap: 16 * 1024,
            rst: false,
        },
        Op::Run {
            ms: 11,
            per_tick: 31,
        },
        Op::Open {
            side: B,
            bidi: false,
            len: 1,
            commit: false,
        },
        Op::Step(1),
        Op::Write {
            side: B,
            sel: 0,
            len: 1,
            chunk: false,
        },
        Op::Stall { sel: 31, which: 1 },
        Op::Step(16),
        Op::Reset {
            side: B,
            sel: 0,
            boundary: true,
        },
        Op::Break {
            sel: 67,
            how: Break::Rst,
        },
        Op::Run {
            ms: 11,
            per_tick: 32,
        },
        Op::Remove {
            side: A,
            sel: 6,
            graceful: false,
        },
    ];
    let mut n = net(&setup);
    for op in &ops {
        n.apply(op);
    }
    (n, 0)
}

/// MINOR BUG (`api.rs` `readable`): after the session ended, a stream that
/// received `RESET_STREAM_AT` reports `StreamError::Reset { reliable_size }`
/// even when the data below the Reliable Size never arrived (`read_offset <
/// reliable`), because the reset branch also fires on `lost.is_some()`.
/// `reliable_size` is documented as the application bytes delivered before
/// the reset took effect, and the stream state machine reports the
/// reset only "after reliable data read"; the read should report the
/// session error (`SessionLost`) instead.
#[test]
fn reset_after_session_loss_claims_unread_reliable_data() {
    let (mut n, tag) = reset_then_session_loss();
    assert!(lost(&n.ends[A]), "the reader's session ended");
    n.accept_all(A);
    let key = n.s.streams[tag].keys[A].expect("accepted");
    let mut buf = [0u8; 16];
    match n.ends[A].read(key, &mut buf) {
        Err(StreamError::Reset { reliable_size, .. }) => assert!(
            n.s.streams[tag].halves[0].read >= reliable_size,
            "Reset claims {reliable_size} reliable bytes, {} read",
            n.s.streams[tag].halves[0].read
        ),
        other => assert!(
            matches!(other, Err(StreamError::SessionLost(_))),
            "{other:?}"
        ),
    }
}

/// Session credit is charged once per stream offset, whichever pipe carries
/// it and however often it is sent again. Found by
/// `exactly_once_under_churn` (minimized).
#[test]
fn session_credit_after_a_pipe_is_replaced() {
    let setup = Setup {
        resume: true,
        policies: [Scheduler::Affinity, Scheduler::Affinity],
        tight_windows: true,
        suspect_floor: Duration::from_millis(250),
        probation: None,
        spread_chunk: 16 * 1024,
        max_pipes: 2,
        dead_timeout: None,
        cap: 16 * 1024,
        rst: false,
        seed: 0,
    };
    let open = |len, commit| Op::Open {
        side: A,
        bidi: false,
        len,
        commit,
    };
    let remove = |sel| Op::Remove {
        side: A,
        sel,
        graceful: false,
    };
    let ops = [
        remove(0),
        open(8298, false),
        Op::Write {
            side: A,
            sel: 0,
            len: 0,
            chunk: false,
        },
        Op::Add {
            opts: Box::new(po!(probation: Some(Duration::ZERO))),
            cap: 16 * 1024,
            rst: false,
        },
        Op::Run {
            ms: 41,
            per_tick: 4188,
        },
        remove(61),
        open(8187, true),
        open(16327, false),
        open(16356, false),
        open(16356, false),
    ];
    run_case(&setup, &ops);
}

/// Both directions of a pipe the peer never attached fail after stalls
/// stretched the RTT samples: unilateral retirement then waits 3 x PTO,
/// about 30 s, past the acknowledgement. Found by `exactly_once_under_churn`
/// (minimized).
#[test]
fn unilateral_retirement_after_stretched_rtt() {
    let setup = Setup {
        resume: false,
        policies: [Scheduler::Affinity, Scheduler::Affinity],
        tight_windows: true,
        suspect_floor: Duration::from_millis(250),
        probation: None,
        spread_chunk: 16 * 1024,
        max_pipes: 4,
        dead_timeout: None,
        cap: 64 * 1024,
        rst: false,
        seed: 0,
    };
    let ops = [
        Op::Stall { sel: 0, which: 0 },
        Op::Advance(288),
        Op::Stall { sel: 0, which: 1 },
        Op::Advance(308),
        Op::Advance(282),
        Op::Add {
            opts: Box::default(),
            cap: 16 * 1024,
            rst: false,
        },
        Op::Break {
            sel: 19,
            how: Break::Error(1),
        },
        Op::Advance(80),
        Op::Break {
            sel: 49,
            how: Break::Error(1),
        },
        Op::Run {
            ms: 511,
            per_tick: 1,
        },
        Op::Run {
            ms: 591,
            per_tick: 1,
        },
        Op::Advance(2612),
        Op::Advance(370),
        Op::Advance(314),
    ];
    run_case(&setup, &ops);
}

/// BUG (`ack.rs` `process_ack`, `opp.rs` `penalize`): the start and end of
/// the opportunistic-reinjection penalty change which pipes are usable, but
/// only the pick generation moved; the standby takeover
/// was re-evaluated at the end of the next batch, so an empty
/// batch left a `PIPE_STATUS` owed and write interest behind. Found by
/// `exactly_once_under_churn` (minimized).
#[test]
fn takeover_follows_the_reinjection_penalty() {
    let setup = Setup {
        resume: true,
        policies: [
            Scheduler::Custom(Arc::new(HashPick::default())),
            Scheduler::Affinity,
        ],
        tight_windows: true,
        suspect_floor: Duration::from_millis(250),
        probation: None,
        spread_chunk: 16 * 1024,
        max_pipes: 4,
        dead_timeout: None,
        cap: 16 * 1024,
        rst: false,
        seed: 0,
    };
    let open = |len| Op::Open {
        side: A,
        bidi: false,
        len,
        commit: false,
    };
    let ops = [
        Op::Add {
            opts: Box::new(po!(probation: Some(Duration::ZERO))),
            cap: 16 * 1024,
            rst: false,
        },
        Op::Remove {
            side: A,
            sel: 8,
            graceful: false,
        },
        Op::Add {
            opts: Box::new(po!(send_standby: Some(true), receive_standby: true)),
            cap: 16 * 1024,
            rst: false,
        },
        Op::Run {
            ms: 31,
            per_tick: 67,
        },
        open(42867),
        Op::Step(16402),
        Op::Step(29),
        Op::Step(23),
        Op::Advance(250),
        Op::Step(23),
        open(1),
        Op::Step(20),
        Op::Read {
            side: A,
            sel: 0,
            max: 1,
        },
    ];
    run_case(&setup, &ops);
}

/// A graceful removal of the bootstrap pipe while the added pipe's link is
/// delayed must not end the session for want of a viable path: `STOP_SENDING`
/// afterwards found it lost with `NO_VIABLE_PATH`. Found by
/// `exactly_once_under_churn` (minimized).
#[test]
fn graceful_removal_during_a_delayed_join_keeps_the_session() {
    let setup = Setup {
        resume: false,
        policies: [Scheduler::Affinity, Scheduler::Affinity],
        tight_windows: false,
        suspect_floor: Duration::from_millis(250),
        probation: None,
        spread_chunk: 16 * 1024,
        max_pipes: 2,
        dead_timeout: None,
        cap: 16 * 1024,
        rst: false,
        seed: 0,
    };
    let ops = [
        Op::Add {
            opts: Box::default(),
            cap: 16 * 1024,
            rst: false,
        },
        Op::Delay {
            sel: 151,
            which: 0,
            ms: 21,
        },
        Op::Remove {
            side: A,
            sel: 30,
            graceful: true,
        },
        Op::Open {
            side: B,
            bidi: false,
            len: 0,
            commit: true,
        },
        Op::Run {
            ms: 31,
            per_tick: 21,
        },
        Op::Stop { side: A, sel: 0 },
    ];
    run_case(&setup, &ops);
}

/// A pipe back from an outage serves while its log still lists what was
/// given to another pipe meanwhile. When that one failed, the log counted
/// as carrying the data, which nothing sent again. Found by
/// `numbered_cases` (3853, minimized).
#[test]
fn data_of_a_returned_pipe_is_sent_again() {
    let setup = Setup {
        resume: false,
        policies: [Scheduler::SpreadRoundRobin, Scheduler::SpreadRateWeighted],
        tight_windows: false,
        suspect_floor: Duration::from_millis(50),
        probation: Some(Duration::from_millis(200)),
        spread_chunk: 4096,
        max_pipes: 8,
        dead_timeout: Some(Duration::from_secs(1)),
        cap: 1 << 20,
        rst: false,
        seed: 16_472_304_000_804_402_795,
    };
    let add = |opts, cap, rst| Op::Add {
        opts: Box::new(opts),
        cap,
        rst,
    };
    let ops = [
        Op::Write {
            side: A,
            sel: 9,
            len: 22_072,
            chunk: true,
        },
        Op::Delay {
            sel: 11,
            which: 1,
            ms: 177,
        },
        Op::Run {
            ms: 233,
            per_tick: 4975,
        },
        add(
            po!(send_priority: Some(3), receive_priority: 0, receive_standby: false, weight: u64::MAX, suspect_floor: Some(Duration::from_millis(50)), fate_group: 1),
            16_384,
            false,
        ),
        Op::Step(17_291),
        Op::Open {
            side: B,
            bidi: false,
            len: 30_535,
            commit: false,
        },
        Op::Open {
            side: B,
            bidi: true,
            len: 16_478,
            commit: true,
        },
        add(
            po!(receive_priority: 0, send_standby: Some(true), receive_standby: true, weight: 1, suspect_floor: None),
            65_536,
            false,
        ),
        Op::Break {
            sel: 244,
            how: Break::Eof(0),
        },
        Op::Step(2591),
        add(
            po!(receive_priority: 0, send_standby: Some(true), receive_standby: true, weight: 0, dead_timeout: Some(Duration::from_secs(1))),
            16_384,
            true,
        ),
        Op::Run {
            ms: 47,
            per_tick: 1416,
        },
        Op::Delay {
            sel: 160,
            which: 2,
            ms: 4,
        },
        Op::Remove {
            side: A,
            sel: 66,
            graceful: false,
        },
        Op::Step(usize::MAX),
        Op::Advance(978),
    ];
    run_case(&setup, &ops);
}

/// A pipe removed gracefully while it joins fails: draining, the Reply
/// opened it again with the drain's deadline left behind, which was due for
/// ever. Found by `numbered_cases` (8657, minimized).
#[test]
fn graceful_removal_of_a_joining_pipe_fails_it() {
    let setup = Setup {
        resume: true,
        policies: [Scheduler::SpreadEta, Scheduler::Affinity],
        tight_windows: true,
        suspect_floor: Duration::from_millis(250),
        probation: None,
        spread_chunk: 16_384,
        max_pipes: 4,
        dead_timeout: None,
        cap: 1 << 20,
        rst: true,
        seed: 10_830_983_106_772_251_108,
    };
    let add = |opts, cap, rst| Op::Add {
        opts: Box::new(opts),
        cap,
        rst,
    };
    let ops = [
        add(
            po!(receive_priority: 1, receive_standby: false, weight: 1, suspect_floor: None),
            16_384,
            false,
        ),
        Op::Stall { sel: 137, which: 1 },
        Op::Run {
            ms: 567,
            per_tick: 111_789,
        },
        Op::Break {
            sel: 153,
            how: Break::Eof(1),
        },
        add(
            po!(receive_priority: 1, receive_standby: false, weight: 1, suspect_floor: None, probation: Some(Duration::from_millis(300))),
            1 << 20,
            false,
        ),
        add(
            po!(receive_priority: 0, receive_standby: false, weight: u64::MAX, suspect_floor: None),
            1 << 20,
            true,
        ),
        Op::Remove {
            side: A,
            sel: 141,
            graceful: true,
        },
        Op::Remove {
            side: A,
            sel: 150,
            graceful: true,
        },
        Op::Break {
            sel: 151,
            how: Break::Eof(1),
        },
        Op::Remove {
            side: A,
            sel: 28,
            graceful: false,
        },
        Op::Open {
            side: A,
            bidi: false,
            len: 5594,
            commit: false,
        },
        Op::Unstall(253),
        Op::Open {
            side: B,
            bidi: false,
            len: 17_254,
            commit: true,
        },
        Op::Run {
            ms: 110,
            per_tick: 4302,
        },
    ];
    run_case(&setup, &ops);
}
