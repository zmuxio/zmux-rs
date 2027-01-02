//! Behaviour of the sans-IO core that the traces do not cover: two cores
//! connected in memory.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;
use zmux::__private::atomic::AtomicU64;

use bytes::Bytes;
use zmux::__private::frame::Dir;
use zmux::__private::session::{Config, CoreEvent, Preamble, SessionCore, State};
use zmux::Limiter;
use zmux::VarInt;

#[path = "common/core_pair.rs"]
mod core_pair;

use core_pair::{CorePair as Pair, P0};

#[test]
fn memory_pressure_honours_reserved_streams() {
    let mut cfg = Config::default();
    cfg.max_incoming_streams = 4;
    let budget = zmux::MemoryBudget::new(Some(24 << 20));
    cfg.memory_budget = Some(budget.clone());
    let mut p = Pair::with_events(Config::default(), cfg);
    budget.set_limit(Some(budget.used()));
    for _ in 0..4 {
        let k = p.a.open(Dir::Bidi).unwrap();
        p.a.write(k, b"request").unwrap();
    }
    p.pump();
    assert!(p.b.memory_pressure());
    for _ in 0..4 {
        assert!(p.b.accept(Dir::Bidi).unwrap().is_some());
    }
    budget.set_limit(None);
    p.b.handle_timeout(p.now);
    assert!(!p.b.memory_pressure());
}

#[test]
fn keep_alive_counts_sent_records_as_activity() {
    let mut cfg = Config::default();
    cfg.timeouts.max_idle_timeout = Some(Duration::from_secs(10));
    cfg.scheduling.liveness.keep_alive_period = Some(Duration::from_secs(4));
    cfg.max_incoming_uni_streams = zmux::UniCredit::Limit(4);
    let mut p = Pair::with_events(cfg.clone(), cfg);
    // A only sends: its own records postpone its keep-alive as they
    // restart its idle timer.
    let start = p.now;
    let k = p.a.open(Dir::Uni).unwrap();
    for i in 1..=6 {
        p.now = start + Duration::from_secs(3 * i);
        p.a.handle_timeout(p.now);
        p.b.handle_timeout(p.now);
        p.a.write(k, b"tick").unwrap();
        p.pump();
    }
    assert_eq!(p.a.state(), State::Active);
    assert_eq!(p.b.state(), State::Active);
    assert_eq!(
        p.a.diagnostics().records_sent,
        p.b.diagnostics().records_received
    );
}

/// The default keep-alive is 15 s; None turns it off.
#[test]
fn keep_alive_default_and_off() {
    let default = Config::default().scheduling.liveness.keep_alive_period;
    assert_eq!(default, Some(Duration::from_secs(15)));
    for (period, pings) in [(default, true), (None, false)] {
        let mut cfg = Config::default();
        cfg.timeouts.max_idle_timeout = Some(Duration::from_secs(60));
        cfg.scheduling.liveness.probe_jitter = 0.0;
        let mut b = cfg.clone();
        b.scheduling.liveness.keep_alive_period = None;
        cfg.scheduling.liveness.keep_alive_period = period;
        let mut p = Pair::with_events(cfg, b);
        let step = |p: &mut Pair, s| {
            p.now += Duration::from_secs(s);
            p.a.handle_timeout(p.now);
            p.b.handle_timeout(p.now);
            p.pump();
        };
        for _ in 0..10 {
            step(&mut p, 1);
        }
        let before = p.a.diagnostics().records_sent;
        for _ in 0..8 {
            step(&mut p, 1);
        }
        assert_eq!(p.a.diagnostics().records_sent > before, pings, "{period:?}");
    }
}

/// Keep-alive sends at most one `QX_PING` after each activity: with its
/// answers lost, no further request follows each period; the answer that
/// arrives (activity) arms the next one.
#[test]
fn keep_alive_pings_once_per_activity() {
    let mut cfg = Config::default();
    cfg.timeouts.max_idle_timeout = Some(Duration::from_secs(60));
    cfg.scheduling.liveness.keep_alive_period = Some(Duration::from_secs(4));
    cfg.scheduling.liveness.probe_jitter = 0.0;
    let mut b = cfg.clone();
    b.scheduling.liveness.keep_alive_period = None;
    let mut p = Pair::with_events(cfg, b);
    let sent = |p: &Pair| p.a.diagnostics().records_sent;
    let t0 = p.now;
    p.now += Duration::from_secs(1);
    p.a.handle_timeout(p.now);
    p.b.handle_timeout(p.now);
    p.pump();
    let start = (t0, sent(&p));
    for i in 2..=20 {
        p.now = start.0 + Duration::from_secs(i);
        p.a.handle_timeout(p.now);
        p.b.handle_timeout(p.now);
        // A's records reach B; B's answers are lost.
        p.send(true);
        p.drain_events();
    }
    assert_eq!(sent(&p) - start.1, 1, "one QX_PING in 20 s");
    // B's answer arrives at 20 s (activity): one request follows a period
    // later, at 24 s, and no other while its answer is lost too.
    p.send(false);
    let mut at = Vec::new();
    for i in 21..=32 {
        p.now = start.0 + Duration::from_secs(i);
        p.a.handle_timeout(p.now);
        p.b.handle_timeout(p.now);
        p.send(true);
        p.drain_events();
        at.push(sent(&p));
    }
    // at[2] is 23 s, at[3] 24 s.
    assert_eq!(at[3] - at[2], 1, "{at:?}");
    assert_eq!(at[11] - at[3], 0, "{at:?}");
}

#[test]
fn idle_sessions_time_out_without_keep_alive() {
    let mut cfg = Config::default();
    cfg.timeouts.max_idle_timeout = Some(Duration::from_secs(5));
    cfg.scheduling.liveness.keep_alive_period = None;
    let mut p = Pair::with_events(cfg.clone(), cfg);
    p.now += Duration::from_secs(6);
    p.a.handle_timeout(p.now);
    assert_eq!(p.a.state(), State::Closing);
    assert!(matches!(
        p.a.error(),
        Some(zmux::SessionError::IdleTimeout { remote: false })
    ));
}

/// A budget of bytes that never refills (a limiter).
struct Budget(AtomicU64);

impl Limiter for Budget {
    fn poll_acquire(
        &self,
        _: &mut Context<'_>,
        min: u64,
        max: u64,
    ) -> Poll<Result<u64, zmux::LimitError>> {
        match self.try_acquire(min, max) {
            0 => Poll::Ready(Err(zmux::LimitError::new("budget exhausted"))),
            n => Poll::Ready(Ok(n)),
        }
    }

    fn try_acquire(&self, min: u64, max: u64) -> u64 {
        let left = self.0.load(Ordering::Relaxed);
        if left < min {
            return 0;
        }
        let n = left.min(max);
        self.0.fetch_sub(n, Ordering::Relaxed);
        n
    }

    fn refund(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }
}

/// Received datagrams waiting for the receive limiter, the ones the driver
/// took to police included, count in the session's datagram bytes with
/// the queued ones: the oldest waiting ones
/// make room, and the session never holds more than 1 MiB of them.
#[test]
fn datagrams_waiting_for_the_limiter_stay_within_the_session_bytes() {
    const LIMIT: u64 = 1024 * 1024;
    let fit = LIMIT / (1000 + SessionCore::DATAGRAM_COSTS.1 as u64);
    let mut a_cfg = Config::default();
    a_cfg.enable_datagrams = true;
    let mut b_cfg = Config::default();
    b_cfg.enable_datagrams = true;
    b_cfg.datagram.limiter.receive = Some(Arc::new(Budget(AtomicU64::new(u64::MAX))));
    let mut p = Pair::with_events(a_cfg, b_cfg);
    let send = |p: &mut Pair, n: usize| {
        for _ in 0..n {
            for _ in 0..50 {
                p.a.try_send_datagram(
                    Bytes::from(vec![9u8; 1000]),
                    zmux::DatagramSendOptions::default(),
                    true,
                    p.now,
                )
                .unwrap();
            }
            p.pump();
            assert!(p.b.held_bytes() <= LIMIT, "{} held", p.b.held_bytes());
        }
    };
    // 600 KB arrive and the driver takes them to the limiter.
    send(&mut p, 12);
    let mut staged = Vec::new();
    p.b.take_received_datagrams(&mut staged);
    assert_eq!(staged.len(), 600);
    // 600 KB more evict the oldest tickets, even during limiter work.
    send(&mut p, 12);
    assert!(p.b.held_bytes() <= LIMIT);
    assert_eq!(p.b.held_bytes(), fit * 1000);
    for d in &mut staged {
        d.set_granted(Some(d.payload_len() as u64));
    }
    assert_eq!(p.b.admit_datagrams(&mut staged), (1200 - fit) * 1000);
    let mut rest = Vec::new();
    p.b.take_received_datagrams(&mut rest);
    for d in &mut rest {
        d.set_granted(Some(d.payload_len() as u64));
    }
    assert_eq!(p.b.admit_datagrams(&mut rest), 0);
    assert!(p.b.held_bytes() <= LIMIT);
    let mut n = 0;
    while p.b.recv_datagram(p.now).unwrap().is_some() {
        n += 1;
    }
    // An eviction while the limiter held a ticket cannot be undone.
    assert_eq!(n, fit);
    assert_eq!(p.b.stats().datagrams.dropped_receiving, 1200 - fit);
    assert_eq!(p.b.held_bytes(), 0);
}

#[test]
fn application_bytes_count_payload_once_and_never_what_was_discarded() {
    let send_budget = Arc::new(Budget(AtomicU64::new(1000)));
    let receive_budget = Arc::new(Budget(AtomicU64::new(600)));
    let mut a_cfg = Config::default();
    a_cfg.enable_datagrams = true;
    a_cfg.datagram.limiter.send = Some(send_budget.clone());
    let mut b_cfg = Config::default();
    b_cfg.enable_datagrams = true;
    b_cfg.datagram.limiter.receive = Some(receive_budget.clone());
    let mut p = Pair::with_events(a_cfg, b_cfg);

    // A preamble, then data the reader stops reading midway.
    let s1 =
        p.a.open_with(Dir::Bidi, &Preamble::new().with_info(&b"open info"[..]))
            .unwrap();
    assert_eq!(p.a.write(s1, &[1; 5000]).unwrap(), 5000);
    p.a.finish(s1).unwrap();
    // Written, then lost to a reset: still written.
    let s2 = p.a.open(Dir::Bidi).unwrap();
    assert_eq!(p.a.write(s2, &[2; 3000]).unwrap(), 3000);
    p.pump();
    p.a.reset(s2, VarInt::from_u32(7)).unwrap();
    // Datagrams: the third exceeds the send budget, the second the receive
    // budget.
    // The core never calls a limiter: the caller takes the send
    // allowance before and gives back what is not queued, and polices
    // received datagrams the core holds.
    // The host's pattern with a Permit: a datagram is sent only with its
    // whole allowance, which stays taken once it is queued and goes back
    // with the permit otherwise.
    for _ in 0..3 {
        let permit = zmux::Permit::try_acquire(&*send_budget, 400, 400);
        let queued = p.a.try_send_datagram(
            Bytes::from_static(&[3; 400]),
            zmux::DatagramSendOptions::default(),
            permit.is_some(),
            p.now,
        );
        if let Some(mut permit) = permit {
            queued.unwrap();
            permit.consume(400);
        } else {
            assert_eq!(
                queued,
                Err(zmux::DatagramError::Dropped(zmux::DatagramDrop::Limiter))
            );
        }
    }
    // Two taken; the third refused, nothing taken.
    assert_eq!(send_budget.0.load(Ordering::Relaxed), 200);
    p.pump();
    let mut held = Vec::new();
    p.b.take_received_datagrams(&mut held);
    assert_eq!(held.len(), 2, "held for the limiter");
    assert_eq!(
        p.b.recv_datagram(p.now).unwrap(),
        None,
        "not queued before it"
    );
    for d in &mut held {
        d.set_granted(zmux::__private::limit::police(
            &*receive_budget,
            d.payload_len() as u64,
        ));
    }
    assert_eq!(p.b.admit_datagrams(&mut held), 0);
    assert!(held.is_empty() && !p.b.has_received_datagrams());
    // One admitted; the other refused, nothing taken.
    assert_eq!(receive_budget.0.load(Ordering::Relaxed), 200);

    let r1 = p.b.accept(Dir::Bidi).unwrap().expect("stream");
    let meter = p.b.stream_meter(r1).unwrap();
    let mut buf = [0u8; 2000];
    assert_eq!(p.b.read(r1, &mut buf).unwrap(), Some((2000, false)));
    p.b.stop(r1, VarInt::from_u32(0)).unwrap();
    assert_eq!(
        p.b.recv_datagram(p.now).unwrap().map(|d| d.len()),
        Some(400)
    );
    assert_eq!(p.b.recv_datagram(p.now).unwrap(), None);
    p.pump();

    assert_eq!(meter.bytes_read(), 2000, "the discarded rest is not read");
    assert_eq!(
        p.b.stream_stats(r1).map(|s| s.receive.unwrap().bytes_read),
        Some(2000)
    );
    let a = p.a.meter().get();
    assert_eq!((a.bytes_written, a.datagram_bytes_sent), (8000, 800));
    let b = p.b.meter().get();
    assert_eq!((b.bytes_read, b.datagram_bytes_received), (2000, 400));
    assert_eq!(p.a.diagnostics().datagrams.send_drops.limiter, 1);
    assert_eq!(p.b.diagnostics().datagrams.dropped_by_receive_limiter, 1);
    let st = p.a.stream_stats(s1).unwrap();
    let send = st.send.unwrap();
    assert_eq!((send.bytes_written, send.bytes_sent), (5000, 5000));
}

#[test]
fn send_capacity_is_credit_left_minus_unsent_and_session_credit_wakes_it() {
    let mut b_cfg = Config::default();
    b_cfg.windows.initial_connection_receive_window = 20_000;
    b_cfg.windows.max_connection_receive_window = zmux::Cap::Fixed(20_000);
    let mut p = Pair::with_events(Config::default(), b_cfg);
    let s = p.a.open(Dir::Bidi).unwrap();
    // The session's credit is the smaller.
    assert_eq!(p.a.send_capacity(s).unwrap().capacity, 20_000);
    assert_eq!(p.a.write(s, &[0; 15_000]).unwrap(), 15_000);
    let c = p.a.send_capacity(s).unwrap();
    assert_eq!((c.capacity, c.unsent), (5000, 15_000));
    assert_eq!(p.a.write(s, &[0; 15_000]).unwrap(), 15_000);
    assert_eq!(p.a.send_capacity(s).unwrap().capacity, 0);
    p.a.wait_send_capacity(s, 1);
    p.events_a.clear();
    // The peer's MAX_DATA as the data arrives.
    p.pump();
    assert!(
        p.events_a
            .iter()
            .any(|e| matches!(e, CoreEvent::StreamWritable(k) if *k == s)),
        "MAX_DATA wakes a part waiting for capacity"
    );
    assert!(p.a.send_capacity(s).unwrap().capacity > 0);
    p.a.reset(s, VarInt::from_u32(1)).unwrap();
    assert!(p.a.send_capacity(s).is_err(), "a part that ended has none");
}

/// Write readiness is the room a write takes, not credit: a full send
/// buffer with credit left is not ready (and registers for the drain),
/// the drain makes it ready with what a write then takes, and room with no
/// credit is ready, as the write takes it too.
#[test]
fn write_room_is_what_a_write_takes_not_credit() {
    let mut b_cfg = Config::default();
    b_cfg.windows.initial_stream_receive_window = 64 * 1024;
    b_cfg.windows.max_stream_receive_window = zmux::Cap::Fixed(64 * 1024);
    let mut p = Pair::with_events(Config::default(), b_cfg);
    let s = p.a.open(Dir::Bidi).unwrap();
    p.a.set_send_buffer(s, 16 * 1024).unwrap();
    let big = vec![7u8; 128 * 1024];
    let room = p.a.poll_write_room(s).unwrap();
    assert!(room > 0 && room < 64 * 1024, "{room}");
    assert_eq!(
        p.a.write(s, &big).unwrap() as u64,
        room,
        "takes what it said"
    );
    // Full buffer, credit left: not ready, and the write agrees.
    assert!(p.a.send_capacity(s).unwrap().capacity > 0);
    p.events_a.clear();
    assert_eq!(p.a.poll_write_room(s).unwrap(), 0);
    assert_eq!(p.a.write(s, b"x").unwrap(), 0);
    p.pump();
    assert!(
        p.events_a
            .iter()
            .any(|e| matches!(e, CoreEvent::StreamWritable(k) if *k == s)),
        "the drain wakes the room wait"
    );
    // Use up the credit (nothing is read, so none comes back).
    while p.a.send_capacity(s).unwrap().capacity > 0 {
        let room = p.a.poll_write_room(s).unwrap();
        assert!(room > 0, "drained");
        assert_eq!(p.a.write(s, &big).unwrap() as u64, room);
        p.pump();
    }
    // No credit, but room: ready, and the write takes it.
    let room = p.a.poll_write_room(s).unwrap();
    assert!(room > 0, "room without credit");
    assert_eq!(p.a.write(s, &big).unwrap() as u64, room);
    p.a.reset(s, VarInt::from_u32(1)).unwrap();
    assert!(p.a.poll_write_room(s).is_err(), "an ended part reports why");
}

/// A capacity wait is ready with any capacity once
/// the part holds nothing unsent. Sending changes no credit, and 3 KiB
/// read of a 16 KiB window earns no `MAX_STREAM_DATA` (the W/4 rule), so
/// the drain of the send buffer itself must wake the wait.
#[test]
fn send_capacity_wait_wakes_when_the_unsent_bytes_drain() {
    let mut b_cfg = Config::default();
    b_cfg.windows.initial_stream_receive_window = 16 * 1024;
    b_cfg.windows.max_stream_receive_window = zmux::Cap::Fixed(16 * 1024);
    let mut p = Pair::with_events(Config::default(), b_cfg);
    let s = p.a.open(Dir::Bidi).unwrap();
    assert_eq!(p.a.write(s, &[7; 3 * 1024]).unwrap(), 3 * 1024);
    let c = p.a.send_capacity(s).unwrap();
    assert_eq!((c.capacity, c.unsent), (13 * 1024, 3 * 1024));
    // Not ready for a full window: 0 < capacity < min with bytes unsent.
    p.a.wait_send_capacity(s, 16 * 1024);
    p.events_a.clear();
    p.pump();
    let c = p.a.send_capacity(s).unwrap();
    assert!(c.capacity > 12 * 1024 && c.capacity < 16 * 1024, "{c:?}");
    assert_eq!(c.unsent, 0);
    assert!(
        p.events_a
            .iter()
            .any(|e| matches!(e, CoreEvent::StreamWritable(k) if *k == s)),
        "the drained send buffer wakes the capacity wait"
    );
}

/// A capacity wait is woken only once it is over,
/// not on every change of credit. Credit that leaves the capacity below
/// `min` while bytes are unsent wakes nothing; a wait for less is woken by
/// the same credit; the drain of the unsent bytes ends the larger wait.
#[test]
fn send_capacity_wait_is_woken_only_once_its_minimum_is_reached() {
    let mut b_cfg = Config::default();
    b_cfg.windows.initial_stream_receive_window = 16 * 1024;
    b_cfg.windows.max_stream_receive_window = zmux::Cap::Fixed(16 * 1024);
    let mut p = Pair::with_events(Config::default(), b_cfg);
    let s = p.a.open(Dir::Bidi).unwrap();
    let small = p.a.open(Dir::Bidi).unwrap();
    for k in [s, small] {
        assert_eq!(p.a.write(k, &[7; 16 * 1024]).unwrap(), 16 * 1024);
    }
    p.pump();
    for k in [s, small] {
        assert_eq!(p.a.write(k, &[7; 2 * 1024]).unwrap(), 2 * 1024);
        assert_eq!(p.a.send_capacity(k).unwrap().capacity, 0);
    }
    p.a.wait_send_capacity(s, 16 * 1024);
    p.a.wait_send_capacity(small, 4 * 1024);
    // The reader takes half of each window: MAX_STREAM_DATA (and MAX_DATA)
    // come back, delivered before `a` sends anything.
    let mut buf = [0u8; 8 * 1024];
    for _ in [s, small] {
        let r = p.b.accept(Dir::Bidi).unwrap().expect("stream");
        assert_eq!(p.b.read(r, &mut buf).unwrap(), Some((8 * 1024, false)));
    }
    let mut wire = Vec::new();
    while p.b.wants_write(P0) {
        p.b.poll_transmit(P0, p.now, &mut p.out);
        if p.out.is_empty() {
            break;
        }
        wire.clear();
        p.out.copy_to_vec(&mut wire);
        p.a.receive(P0, &wire, p.now);
    }
    let c = p.a.send_capacity(s).unwrap();
    assert!(c.capacity == 6 * 1024 && c.unsent >= 2 * 1024, "{c:?}");
    let woken = |events: &mut Vec<CoreEvent>, a: &mut SessionCore, k| {
        events.clear();
        while let Some(e) = a.poll_event() {
            events.push(e);
        }
        events
            .iter()
            .any(|e| matches!(e, CoreEvent::StreamWritable(w) if *w == k))
    };
    let mut events = Vec::new();
    assert!(
        woken(&mut events, &mut p.a, small),
        "credit that reaches min wakes"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, CoreEvent::StreamWritable(w) if *w == s)),
        "credit below min with bytes unsent wakes nothing"
    );
    // Once the unsent bytes are out (after the pacing timer), any capacity
    // ends the wait.
    p.events_a.clear();
    if let Some(t) = p.a.poll_timeout() {
        p.now = p.now.max(t);
        p.a.handle_timeout(p.now);
    }
    p.pump();
    let c = p.a.send_capacity(s).unwrap();
    assert!(c.capacity > 0 && c.unsent == 0, "{c:?}");
    assert!(
        p.events_a
            .iter()
            .any(|e| matches!(e, CoreEvent::StreamWritable(w) if *w == s)),
        "the drain ends the wait"
    );
}

/// A request whose response is later than its
/// timeout, max(1 s, 3 x SRTT), stops being outstanding, and its late
/// response matches nothing; a ping still waiting asks again, so it is
/// answered.
#[test]
fn a_ping_whose_response_is_late_asks_again() {
    let mut p = Pair::with_events(Config::default(), Config::default());
    let ticket = p.a.ping().unwrap();
    // The request leaves A and stays on the wire for 1.5 s.
    let mut wire = Vec::new();
    while p.a.wants_write(P0) {
        p.a.poll_transmit(P0, p.now, &mut p.out);
        if p.out.is_empty() {
            break;
        }
        p.out.copy_to_vec(&mut wire);
    }
    assert_ne!(wire, b"");
    p.now += Duration::from_millis(1500);
    p.a.handle_timeout(p.now);
    p.b.handle_timeout(p.now);
    p.b.receive(P0, &wire, p.now);
    p.pump();
    assert!(
        p.a.ping_rtt(ticket).is_some(),
        "the ping is answered by a new request"
    );
}

#[test]
fn a_multipath_ack_can_measure_zero_rtt() {
    use zmux::__private::session::{PipeAuth, RttSource};

    let mut cfg = Config::default();
    cfg.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new([0; 32])),
        end_to_end: true,
        ..Default::default()
    };
    cfg.multipath.steady_attachments = 2;
    let p = Pair::new(cfg.clone(), cfg);
    assert!(p.a.is_multipath());
    let info = p.a.pipe_stats(P0).unwrap();
    let source = p.a.pipe_diagnostics(P0).unwrap().rtt_source;
    assert_eq!(source, Some(RttSource::Acks));
    assert_eq!(info.rtt.latest.get(), Some(Duration::ZERO));
    assert_eq!(info.rtt.smoothed.get(), Some(Duration::ZERO));
    assert_eq!(info.rtt.base.get(), Some(Duration::ZERO));
}

/// Datagram statistics: a single-pipe
/// session reports pipe 0 like any pipe; its RTT comes from `QX_PING` with a
/// plain QMux peer, which gives no acknowledgements and so no rates or
/// acknowledged positions; `ping` measures a fresh RTT; the largest
/// datagram is the peer's limit.
#[test]
fn single_pipe_sessions_report_pipe_zero() {
    use zmux::__private::params::TransportParameters;
    use zmux::__private::session::{OutboundState, RttSource};
    let p = Pair::with_events(Config::default(), Config::default());
    let pipes = p.a.pipes();
    assert_eq!(pipes.len(), 1);
    let i = &pipes[0];
    assert_eq!(i.pipe, P0);
    assert_eq!(
        i.send.as_ref().map(|s| s.state),
        Some(OutboundState::Active)
    );
    assert!(i.send.as_ref().unwrap().accepts_new_data);
    let details = p.a.pipe_diagnostics(P0).unwrap();
    assert!(!details.tier_saturated);
    assert_eq!(
        (
            i.send.as_ref().unwrap().priority,
            i.send.as_ref().unwrap().standby,
            i.send.as_ref().unwrap().weight
        ),
        (0, false, 1)
    );
    assert_eq!(
        (details.bytes_reinjected, details.bytes_opportunistic),
        (0, 0)
    );
    assert!(details.rtt_source.is_some() && i.rtt.smoothed.get().is_some());
    assert!(i.send.as_ref().unwrap().bytes_acked.get().is_some());

    // A plain QMux peer: no zmux parameter, the default record size.
    let mut a = Config::default();
    a.enable_datagrams = true;
    let mut qmux = Config::default();
    qmux.test_hooks().transport_parameters = Some(TransportParameters {
        initial_max_data: Some(1 << 20),
        initial_max_stream_data_bidi_local: Some(1 << 18),
        initial_max_stream_data_bidi_remote: Some(1 << 18),
        initial_max_stream_data_uni: Some(1 << 18),
        initial_max_streams_bidi: Some(16),
        initial_max_streams_uni: Some(16),
        max_datagram_frame_size: Some(65535),
        ..TransportParameters::default()
    });
    let mut p = Pair::with_events(a, qmux);
    assert_eq!(p.a.max_datagram_payload(), Some(16381));
    let i = p.a.pipes().remove(0);
    assert_eq!(
        p.a.pipe_diagnostics(P0).unwrap().rtt_source,
        Some(RttSource::Pings),
        "the first record's QX_PING"
    );
    assert_eq!(i.rtt.smoothed.get(), Some(Duration::ZERO));
    assert_eq!(i.rtt.latest.get(), Some(Duration::ZERO));
    assert_eq!(i.rtt.base.get(), Some(Duration::ZERO));
    assert_eq!(
        (
            i.send.as_ref().unwrap().capacity.get(),
            i.send.as_ref().unwrap().bytes_acked.get(),
            i.send.as_ref().unwrap().bytes_in_flight.get()
        ),
        (None, None, None)
    );
    let ticket = p.a.ping().unwrap();
    assert_eq!(p.a.ping_rtt(ticket), None);
    // A second call joins the outstanding request.
    assert_eq!(p.a.ping().unwrap(), ticket);
    // The request goes out now, its response arrives 20 ms later.
    let mut wire = Vec::new();
    p.a.poll_transmit(P0, p.now, &mut p.out);
    p.out.copy_to_vec(&mut wire);
    p.b.receive(P0, &wire, p.now);
    wire.clear();
    p.b.poll_transmit(P0, p.now, &mut p.out);
    p.out.copy_to_vec(&mut wire);
    p.now += Duration::from_millis(20);
    p.a.receive(P0, &wire, p.now);
    assert_eq!(p.a.ping_rtt(ticket), Some(Duration::from_millis(20)));
    // The pipe reports that sample and its age on the session clock.
    let i = p.a.pipes().remove(0);
    assert_eq!(i.rtt.latest.get(), Some(Duration::from_millis(20)));
    assert_eq!(i.rtt.latest.at(), Some(p.now));
    assert_eq!(i.member, p.a.member_for_pipe(P0));
}

/// The settings that are not values: no handshake timeout leaves an
/// unanswered session establishing; no idle timeout with keep-alive off
/// keeps a quiet session open; a set idle timeout below the 1 ms unit of
/// its transport parameter is not valid, since 0 there means none, and so
/// is a keep-alive period below 1 s.
#[test]
fn no_timeout_and_off_settings() {
    use std::time::Instant;
    use zmux::__private::session::Role;
    let far = Duration::from_secs(1 << 30);
    for (timeout, establishing) in [
        (Config::default().timeouts.handshake_timeout, false),
        (None, true),
    ] {
        let mut c = Config::default();
        c.timeouts.handshake_timeout = timeout;
        let t0 = Instant::now();
        let mut s = SessionCore::new(c, Role::Client, None, t0).unwrap();
        s.handle_timeout(t0 + far);
        assert_eq!(
            s.state() == State::Establishing,
            establishing,
            "{timeout:?}"
        );
    }
    let mut cfg = Config::default();
    cfg.timeouts.max_idle_timeout = None;
    cfg.scheduling.liveness.keep_alive_period = None;
    cfg.memory_budget = Some(zmux::MemoryBudget::new(None));
    let mut p = Pair::with_events(cfg.clone(), cfg);
    p.pump();
    p.now += far;
    p.a.handle_timeout(p.now);
    p.b.handle_timeout(p.now);
    p.pump();
    assert_eq!((p.a.state(), p.b.state()), (State::Active, State::Active));
    for (d, ok) in [(0, false), (999, false), (1000, true)] {
        let mut c = Config::default();
        c.timeouts.max_idle_timeout = Some(Duration::from_micros(d));
        let r = SessionCore::new(c, Role::Client, None, Instant::now());
        assert_eq!(r.is_ok(), ok, "{d} us");
    }
    // A keep-alive period is at least 1 s; zero has no meaning.
    for (ms, ok) in [(0, false), (999, false), (1000, true)] {
        let mut c = Config::default();
        c.scheduling.liveness.keep_alive_period = Some(Duration::from_millis(ms));
        let r = SessionCore::new(c, Role::Client, None, Instant::now());
        assert_eq!(r.is_ok(), ok, "{ms} ms");
    }
}

fn datagram_pair() -> Pair {
    let mut c = Config::default();
    c.enable_datagrams = true;
    Pair::new(c.clone(), c)
}

/// Sends `len` bytes from A and returns what B received.
fn datagram_through(p: &mut Pair, len: usize) -> Option<usize> {
    p.a.try_send_datagram(
        Bytes::from(vec![7; len]),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    p.pump();
    p.b.recv_datagram(p.now).unwrap().map(|d| d.len())
}

#[test]
fn the_largest_datagram_reported_is_exactly_the_largest_delivered() {
    let mut p = datagram_pair();
    let max = p.a.max_datagram_payload().unwrap();
    assert_eq!(datagram_through(&mut p, max), Some(max));
    assert!(matches!(
        p.a.try_send_datagram(Bytes::from(vec![0; max + 1]), zmux::DatagramSendOptions::default(), true, p.now),
        Err(zmux::__private::session::DatagramError::TooLarge { max: m }) if m == max
    ));
    // A carrier whose records are smaller than the peer's bound (a TLS
    // record) bounds the datagrams with them.
    p.a.set_pipe_max_record(P0, 8192).unwrap();
    let capped = p.a.max_datagram_payload().unwrap();
    assert!(capped < max && capped < 8192, "{capped}");
    assert_eq!(datagram_through(&mut p, capped), Some(capped));
    assert!(
        p.a.try_send_datagram(
            Bytes::from(vec![0; capped + 1]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now
        )
        .is_err()
    );
    assert_eq!(p.a.stats().datagrams.dropped_sending, 0);
}

#[test]
fn a_datagram_no_carrier_takes_any_more_is_dropped_without_holding_the_queue() {
    let mut p = datagram_pair();
    let max = p.a.max_datagram_payload().unwrap();
    p.a.try_send_datagram(
        Bytes::from(vec![1; max]),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    // The carrier's records shrink before its turn.
    p.a.set_pipe_max_record(P0, 8192).unwrap();
    assert_eq!(datagram_through(&mut p, 10), Some(10));
    assert_eq!(p.b.recv_datagram(p.now).unwrap(), None);
    assert_eq!(p.a.stats().datagrams.dropped_sending, 1);
    assert_eq!(datagram_through(&mut p, 20), Some(20));
}

/// A stop that arrives after the opening frame and every byte written left does not fail a
/// flush: the next write reports it. A stop before the bytes left fails the flush.
#[test]
fn a_flush_fails_only_on_a_stop_before_its_bytes_left() {
    let mut p = Pair::new(Config::default(), Config::default());
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"request").unwrap();
    p.a.flush(k).unwrap();
    p.pump();
    assert_eq!(p.a.flushed(k), Ok(true));
    let r = p.b.accept(Dir::Bidi).unwrap().expect("stream");
    p.b.stop(r, VarInt::from_u32(7)).unwrap();
    p.pump();
    assert_eq!(p.a.flush(k), Ok(()));
    assert_eq!(p.a.flushed(k), Ok(true));
    assert!(p.a.write(k, b"more").is_err());

    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"first").unwrap();
    p.pump();
    let r = p.b.accept(Dir::Bidi).unwrap().expect("stream");
    p.a.write(k, b"not yet sent").unwrap();
    p.b.stop(r, VarInt::from_u32(7)).unwrap();
    p.send(false);
    assert!(p.a.flush(k).and_then(|()| p.a.flushed(k)).is_err());
}

/// Two waiters on one stream with different thresholds: the later, larger
/// registration does not raise the smaller one's threshold, so the smaller
/// wait is still notified when its minimum is reached.
#[test]
fn a_larger_capacity_wait_does_not_hide_a_smaller_one() {
    let mut b_cfg = Config::default();
    b_cfg.windows.initial_stream_receive_window = 16 * 1024;
    b_cfg.windows.max_stream_receive_window = zmux::Cap::Fixed(16 * 1024);
    let mut p = Pair::with_events(Config::default(), b_cfg);
    let s = p.a.open(Dir::Bidi).unwrap();
    assert_eq!(p.a.write(s, &[7; 16 * 1024]).unwrap(), 16 * 1024);
    p.pump();
    assert_eq!(p.a.send_capacity(s).unwrap().capacity, 0);
    p.a.wait_send_capacity(s, 4 * 1024);
    p.a.wait_send_capacity(s, 64 * 1024);
    let mut buf = [0u8; 8 * 1024];
    let r = p.b.accept(Dir::Bidi).unwrap().expect("stream");
    assert_eq!(p.b.read(r, &mut buf).unwrap(), Some((8 * 1024, false)));
    let mut wire = Vec::new();
    while p.b.wants_write(P0) {
        p.b.poll_transmit(P0, p.now, &mut p.out);
        if p.out.is_empty() {
            break;
        }
        wire.clear();
        p.out.copy_to_vec(&mut wire);
        p.a.receive(P0, &wire, p.now);
    }
    assert!(p.a.send_capacity(s).unwrap().capacity >= 4 * 1024);
    let mut woken = false;
    while let Some(e) = p.a.poll_event() {
        woken |= matches!(e, CoreEvent::StreamWritable(w) if w == s);
    }
    assert!(woken, "the smaller wait was hidden by the larger one");
}

/// A stream reset before anything was sent never reaches the peer, so
/// nothing will ever arrive on its receiving part: that part ends cleanly
/// at once instead of waiting forever.
#[test]
fn an_unopened_stream_reset_ends_its_receiving_part() {
    let mut p = Pair::new(Config::default(), Config::default());
    let s = p.a.open(Dir::Bidi).unwrap();
    assert_eq!(p.a.readable_len(s).unwrap(), None, "waits before the reset");
    p.a.reset(s, VarInt::from_u32(1)).unwrap();
    assert_eq!(p.a.readable_len(s).unwrap(), Some(0));
    assert_eq!(p.a.read(s, &mut [0; 8]).unwrap(), Some((0, true)));
    p.pump();
    assert_eq!(
        p.b.accept(Dir::Bidi).unwrap(),
        None,
        "the peer never sees it"
    );
}

#[test]
fn prompt_ack_samples_a_short_write_before_the_batch_ends() {
    use zmux::__private::session::Transmit;

    let ms = Duration::from_millis(1);
    let mut cfg = Config::default();
    cfg.enable_datagrams = true;
    cfg.windows.max_send_record = 8192;
    let mut p = Pair::new(cfg.clone(), cfg);
    // Settle the handshake ping response before starting a new burst.
    p.now += 25 * ms;
    p.b.handle_timeout(p.now);
    p.pump();
    let initial = p.a.pipe_stats(P0).unwrap();
    assert_eq!(
        zmux::__private::test_hooks::delivery_rate(&p.a, P0),
        Some(1_000_000)
    );
    let sent = p.now + 50 * ms;
    for _ in 0..2 {
        p.a.try_send_datagram(
            Bytes::from_static(&[7; 8000]),
            zmux::DatagramSendOptions::default(),
            true,
            sent,
        )
        .unwrap();
    }
    assert_eq!(p.a.poll_transmit(P0, sent, &mut p.out), Transmit::Data);
    let mut data = Vec::new();
    p.out.copy_to_vec(&mut data);
    let n = p.out.stream_len();
    p.a.transmit_progress(P0.into(), &mut p.out, n, true, sent);
    p.a.pipe_written(P0, n, sent);
    let (body, width) = zmux::__private::varint::decode(&data).unwrap();
    let first = width + usize::try_from(body).unwrap();
    assert!(data.len() >= first + 8000);
    assert_eq!(
        p.b.receive_in_place(P0, &data[..first], sent + 2 * ms),
        first
    );
    let mut prompt = Vec::new();
    assert_eq!(
        p.b.poll_transmit(P0, sent + 2 * ms, &mut p.out),
        Transmit::Data
    );
    p.out.copy_to_vec(&mut prompt);
    let m = p.out.stream_len();
    p.b.transmit_progress(P0.into(), &mut p.out, m, true, sent + 2 * ms);
    p.b.pipe_written(P0, m, sent + 2 * ms);
    assert_eq!(
        p.b.receive_in_place(P0, &data[first..], sent + 3 * ms),
        data.len() - first
    );
    assert_eq!(
        p.a.receive_in_place(P0, &prompt, sent + 4 * ms),
        prompt.len()
    );
    let partial = p.a.pipe_stats(P0).unwrap();
    assert_eq!(
        partial.send.as_ref().unwrap().bytes_in_flight.get(),
        Some(n - first as u64)
    );
    let expected = (partial.send.as_ref().unwrap().bytes_acked.get().unwrap()
        - initial.send.as_ref().unwrap().bytes_acked.get().unwrap())
        * 250;
    assert_eq!(
        zmux::__private::test_hooks::delivery_rate(&p.a, P0),
        Some(expected)
    );
    p.b.handle_timeout(sent + 28 * ms);
    p.now = sent + 30 * ms;
    assert!(p.send(false) > 0);
    let complete = p.a.pipe_stats(P0).unwrap();
    assert_eq!(
        complete.send.as_ref().unwrap().bytes_in_flight.get(),
        Some(0)
    );
    assert_eq!(
        zmux::__private::test_hooks::delivery_rate(&p.a, P0),
        Some(expected)
    );
}

#[test]
fn reverse_control_traffic_does_not_block_a_reply() {
    // The upload keeps generating PIPE_ACK and credit updates. Only its
    // return path needs pacing. No time passes between write opportunities.
    let mut server = Config::default();
    server.scheduling.spread_chunk = 256;
    let mut p = Pair::attached(Config::default(), server);
    p.b.set_pipe_low_water(P0, false);
    p.pump();
    let stream = p.a.open(Dir::Bidi).unwrap();
    let mut buf = vec![0; 65536];
    assert_eq!(p.a.write(stream, &buf).unwrap(), buf.len());
    p.pump();
    let peer = p.b.accept(Dir::Bidi).unwrap().unwrap();
    for _ in 0..128 {
        assert_eq!(p.b.read(peer, &mut buf).unwrap(), Some((buf.len(), false)));
        assert_eq!(p.a.write(stream, &buf).unwrap(), buf.len());
        p.pump();
    }
    assert_eq!(p.b.write(peer, &[1; 64]).unwrap(), 64);
    p.pump();
    assert_eq!(p.a.read(stream, &mut buf).unwrap(), Some((64, false)));
}

#[test]
fn a_blocked_report_crossing_new_credit_is_not_a_duplicate() {
    for stream in [false, true] {
        let mut cfg = Config::default();
        if stream {
            cfg.windows.initial_stream_receive_window = 4096;
            cfg.windows.max_stream_receive_window = zmux::Cap::Fixed(4096);
        } else {
            cfg.windows.initial_connection_receive_window = 4096;
            cfg.windows.max_connection_receive_window = zmux::Cap::Fixed(4096);
        }
        let mut p = Pair::new(Config::default(), cfg);
        let s = p.a.open(Dir::Bidi).unwrap();
        let mut data = [1; 4096];
        // Account for the opening preamble before filling the window.
        assert_eq!(p.a.write(s, b"x").unwrap(), 1);
        p.pump();
        let left = usize::try_from(p.a.send_capacity(s).unwrap().capacity).unwrap();
        assert_eq!(p.a.write(s, &data[..left]).unwrap(), left);
        p.send(true);
        let peer = p.b.accept(Dir::Bidi).unwrap().unwrap();
        assert_eq!(p.b.read(peer, &mut data).unwrap(), Some((left + 1, false)));

        // Send the update, but keep it in transit until the peer reports
        // being blocked at the previous limit.
        p.b.poll_transmit(P0, p.now, &mut p.out);
        assert!(!p.out.is_empty());
        let n = p.out.stream_len();
        p.b.transmit_progress(P0.into(), &mut p.out, n, true, p.now);
        p.b.pipe_written(P0, n, p.now);
        let budget = p.b.diagnostics().no_effect_budget;
        assert_eq!(p.a.write(s, b"x").unwrap(), 1);
        assert!(p.send(true) > 0);
        assert_eq!(p.b.diagnostics().no_effect_budget, budget);

        // Only a repeat of the same report costs a token.
        p.b.receive(P0, &p.wire, p.now);
        assert_eq!(p.b.diagnostics().no_effect_budget, budget - 1);
    }
}

#[test]
fn ended_handles_return_stream_credit() {
    for dir in [Dir::Bidi, Dir::Uni] {
        let mut cfg = Config::default();
        cfg.max_incoming_streams = 1;
        cfg.max_incoming_uni_streams = zmux::UniCredit::Limit(1);
        let mut p = Pair::new(Config::default(), cfg);
        let mut held = Vec::new();
        for n in 1..=12 {
            let a = p.a.open(dir).unwrap();
            p.a.write(a, &[1; 12][..n]).unwrap();
            p.a.finish(a).unwrap();
            p.pump();
            let b = p.b.accept(dir).unwrap().unwrap();
            if dir == Dir::Bidi {
                p.b.finish(b).unwrap();
                p.pump();
                assert_eq!(p.a.read(a, &mut [0]).unwrap(), Some((0, true)));
            }
            p.pump();
            assert!(p.a.open(dir).is_err());
            assert_eq!(p.b.read(b, &mut [0; 12]).unwrap(), Some((n, true)));
            p.pump();
            assert_eq!(p.b.stats().streams.active, 0);
            held.push((a, b));
        }
        for (n, (a, b)) in held.into_iter().enumerate() {
            assert_eq!(p.a.stream_id(a), p.b.stream_id(b));
            assert_eq!(
                p.a.stream_stats(a).unwrap().send.unwrap().bytes_written,
                n as u64 + 1
            );
            assert_eq!(
                p.b.stream_stats(b).unwrap().receive.unwrap().bytes_read,
                n as u64 + 1
            );
            assert_eq!(p.b.read(b, &mut [0]).unwrap(), Some((0, true)));
            assert!(p.a.finish(a).is_err());
            p.a.set_stream_scheduler(a, None).unwrap();
            p.a.set_redundant(a, Some(true)).unwrap();
            p.a.set_send_buffer(a, 1 << 20).unwrap();
            p.b.set_receive_window(b, 1 << 17, 0).unwrap();
            assert_eq!(p.a.stream_redundant(a), Ok(Some(true)));
            assert_eq!(p.a.stream_send_buffer(a), Some(1 << 20));
            assert_eq!(p.b.receive_window(b), Some((1 << 17, 0)));
            assert_eq!(p.b.set_redundant(b, None).is_ok(), dir == Dir::Bidi);
            p.a.release(a);
            p.b.release(b);
            assert!(p.b.stream_stats(b).is_none());
        }
    }
}

#[test]
fn ended_handles_keep_reset_and_stop_errors() {
    let mut cfg = Config::default();
    cfg.max_incoming_streams = 1;
    let mut p = Pair::new(Config::default(), cfg);
    let code = VarInt::from_u32(17);
    let a = p.a.open(Dir::Bidi).unwrap();
    p.a.write(a, b"request").unwrap();
    p.pump();
    let b = p.b.accept(Dir::Bidi).unwrap().unwrap();
    p.b.stop(b, code).unwrap();
    p.b.reset(b, code).unwrap();
    p.pump();
    let reset = p.a.read(a, &mut [0]).unwrap_err();
    p.pump();
    let stopped = p.a.finish(a).unwrap_err();
    assert_eq!(p.a.stats().streams.active, 0);
    assert_eq!(p.b.stats().streams.active, 0);
    let next = p.a.open(Dir::Bidi).unwrap();
    p.a.write(next, b"new").unwrap();
    p.pump();
    let incoming = p.b.accept(Dir::Bidi).unwrap().unwrap();
    assert_ne!(a, next);
    assert_ne!(b, incoming);
    assert_eq!(p.a.received_reset(a), Ok(Some((code, 0))));
    assert_eq!(p.a.read(a, &mut [0]), Err(reset));
    assert_eq!(p.a.write(a, b"late"), Err(stopped));
    p.b.reset(b, code).unwrap();
    p.b.stop(b, code).unwrap();
    assert!(p.b.read(b, &mut [0]).is_err());
    p.b.release(incoming);
    p.pump();
    assert_eq!(p.b.stats().streams.active, 0);
    assert!(p.a.open(Dir::Bidi).is_ok());
}
