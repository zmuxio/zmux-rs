//! Multipath sessions end to end, sans IO: two cores joined by in-memory
//! pipes. Data spread over pipes, pipes that fail with data in flight,
//! joins, removals and suspension: every stream is delivered exactly once,
//! in order, and nothing panics.

#![allow(
    clippy::cast_possible_truncation,
    reason = "test and bench values are small and bounded; checked conversions would only add noise"
)]

use std::collections::BTreeMap;
use std::time::Duration;

#[path = "common/mp_net.rs"]
mod mp_net;

use mp_net::{A, B, MpNet};
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;
use zmux::__private::frame::{Dir, Frame, Padding, Priority, Stream};
use zmux::__private::record::RecordBuilder;
use zmux::__private::session::{
    Config, CoreEvent, DirectionState, OutboundState, PipeAuth, PipeEnd, PipeHalf, PipeId,
    PipeOptions, QualityBand, Scheduler, State, StreamKey,
};

/// The streams A wrote, with their data, and what B read of them.
#[derive(Default)]
struct Book {
    /// Data A wrote per stream, and what B read.
    sent: BTreeMap<u64, Vec<u8>>,
    recv: BTreeMap<u64, Vec<u8>>,
    fin: BTreeMap<u64, bool>,
    received_fin: BTreeMap<u64, bool>,
    a_streams: Vec<(StreamKey, u64)>,
    b_streams: BTreeMap<u64, StreamKey>,
}

type Net = MpNet<(), Book>;

fn config(policy: Scheduler, resume: bool) -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"0123456789abcdef0123456789abcdef")),
        end_to_end: true,
        ..Default::default()
    };
    c.scheduling.scheduler = policy;
    c.timeouts.max_idle_timeout = Some(Duration::from_secs(60));
    if resume {
        c.multipath.resume_timeout = Some(Duration::from_secs(30));
    }
    c
}

/// A multipath pair on pipe 0, established.
fn net(policy: Scheduler, resume: bool) -> Net {
    net_with_b(policy, resume, |_| {})
}

/// [`net`] with B's configuration changed by `f`.
fn net_with_b(policy: Scheduler, resume: bool, f: impl FnOnce(&mut Config)) -> Net {
    let mut b_cfg = config(policy.clone(), resume);
    b_cfg.test_hooks().locator = b"server".to_vec();
    f(&mut b_cfg);
    let mut n = Net::new(config(policy, resume), b_cfg, Book::default());
    n.pump(10);
    assert!(n.ends[A].is_multipath() && n.ends[B].is_multipath());
    n
}

impl Net {
    fn pump(&mut self, rounds: usize) {
        for _ in 0..rounds {
            self.step(usize::MAX);
            self.read_b();
        }
        for e in &mut self.events {
            e.clear();
        }
    }

    fn open_and_write(&mut self, len: usize, fin: bool) {
        let Ok(k) = self.ends[A].open(Dir::Bidi) else {
            return;
        };
        let tag = self.s.a_streams.len() as u64;
        if tag % 2 == 1 {
            // Urgent: its chunks go redundantly on two pipes.
            let urgent = Priority::new(1, false).expect("valid");
            self.ends[A].set_priority(k, urgent).unwrap();
        }
        let data: Vec<u8> = (0..len).map(|i| (tag as usize * 31 + i) as u8).collect();
        let n = self.ends[A].write(k, &data).unwrap();
        self.s.a_streams.push((k, tag));
        self.s.sent.insert(tag, data[..n].to_vec());
        if fin && n == len {
            self.ends[A].finish(k).unwrap();
            self.s.fin.insert(tag, true);
        }
    }

    fn write_more(&mut self, which: usize, len: usize) {
        let Some(&(k, tag)) = self.s.a_streams.get(which) else {
            return;
        };
        if self.s.fin.get(&tag).copied().unwrap_or(false) {
            return;
        }
        let at = self.s.sent[&tag].len();
        let data: Vec<u8> = (at..at + len)
            .map(|i| (tag as usize * 31 + i) as u8)
            .collect();
        if let Ok(n) = self.ends[A].write(k, &data) {
            self.s
                .sent
                .get_mut(&tag)
                .unwrap()
                .extend_from_slice(&data[..n]);
        }
    }

    /// B accepts and reads everything available; the stream index tells
    /// the tag (streams open in order).
    fn read_b(&mut self) {
        while let Ok(Some(k)) = self.ends[B].accept(Dir::Bidi) {
            let id = self.ends[B].peek_stream_id(k).unwrap();
            // The tag of the stream A opened with this identifier.
            let tag = self
                .s
                .a_streams
                .iter()
                .find(|(ak, _)| self.ends[A].peek_stream_id(*ak) == Some(id))
                .map_or(u64::MAX - id, |(_, t)| *t);
            self.s.b_streams.insert(tag, k);
        }
        let keys: Vec<(u64, StreamKey)> = self.s.b_streams.iter().map(|(a, b)| (*a, *b)).collect();
        for (tag, k) in keys {
            let mut buf = [0u8; 8192];
            while let Ok(Some((n, fin))) = self.ends[B].read(k, &mut buf) {
                self.s
                    .recv
                    .entry(tag)
                    .or_default()
                    .extend_from_slice(&buf[..n]);
                if fin {
                    self.s.received_fin.insert(tag, true);
                }
                if fin || n == 0 {
                    break;
                }
            }
        }
    }

    fn check_prefix(&self) {
        for (tag, got) in &self.s.recv {
            let sent = &self.s.sent[tag];
            assert!(
                got.len() <= sent.len(),
                "stream {tag}: {} read, {} sent",
                got.len(),
                sent.len()
            );
            if let Some(i) = got.iter().zip(sent).position(|(a, b)| a != b) {
                panic!(
                    "stream {tag}: wrong byte at {i} of {} (got {}, sent {})",
                    got.len(),
                    got[i],
                    sent[i]
                );
            }
        }
    }

    /// The application byte counters are exact
    /// whatever pipes failed, were reinjected or carried redundant copies:
    /// each stream's written bytes at A, and read bytes at B, are what the
    /// application handed over and got; a stream's sent bytes count every
    /// copy.
    fn check_application_bytes(&mut self) {
        let mut total = 0;
        for &(k, tag) in &self.s.a_streams {
            let sent = self.s.sent[&tag].len() as u64;
            total += sent;
            let m = self.ends[A].stream_meter(k).expect("A holds its streams");
            assert_eq!(m.bytes_written(), sent, "stream {tag}");
            let st = self.ends[A].stream_stats(k).unwrap();
            assert!(
                st.send.as_ref().unwrap().bytes_sent >= sent,
                "stream {tag}: {st:?}"
            );
            if let Some(&bk) = self.s.b_streams.get(&tag) {
                let m = self.ends[B].stream_meter(bk).expect("B holds its streams");
                assert_eq!(m.bytes_read(), sent, "stream {tag}");
            }
        }
        assert_eq!(self.ends[A].meter().bytes_written(), total);
        assert_eq!(self.ends[B].meter().bytes_read(), total);
    }

    fn settle(&mut self) {
        for _ in 0..400 {
            self.pump(4);
            self.advance(20);
        }
        self.read_b();
    }
}

#[test]
fn spread_over_two_pipes_and_survive_a_failure() {
    let mut n = net(Scheduler::SpreadEta, false);
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(10);
    for _ in 0..4 {
        n.open_and_write(100_000, true);
    }
    // Deliver some, then kill pipe 0 with data in flight.
    for _ in 0..5 {
        n.step(3000);
        n.advance(1);
    }
    n.fail(0);
    let _ = id;
    n.settle();
    n.check_prefix();
    n.check_application_bytes();
    for (tag, sent) in &n.s.sent {
        assert_eq!(
            n.s.recv.get(tag).map_or(0, Vec::len),
            sent.len(),
            "stream {tag}"
        );
    }
    assert!(
        n.ends[A].state() < State::Closing,
        "{:?}",
        n.ends[A].error()
    );
}

/// Every pipe at the carrier record floor (8192 bytes), with a 255-byte Locator: the
/// session establishes, a pipe joins, acknowledgements and data move, and no frame is left
/// unwritable for its size. (The epoch exchange needs Sealed or Bound pipes; the driver
/// test `a_sealed_join_keeps_the_carrier_record_limit` runs over them.)
#[test]
fn every_pipe_at_the_record_floor_moves_data() {
    const FLOOR: usize = 8192;
    let mut b_cfg = config(Scheduler::SpreadEta, false);
    b_cfg.test_hooks().locator = vec![b'L'; 255];
    let mut n = Net::new(config(Scheduler::SpreadEta, false), b_cfg, Book::default());
    for e in &mut n.ends {
        e.set_pipe_max_record(PipeId::new(0), FLOOR).unwrap();
    }
    n.pump(10);
    assert!(n.ends[A].is_multipath() && n.ends[B].is_multipath());
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    n.ends[A]
        .set_pipe_max_record(PipeId::new(id), FLOOR)
        .unwrap();
    n.pump(10);
    n.ends[B]
        .set_pipe_max_record(PipeId::new(id), FLOOR)
        .unwrap();
    for _ in 0..4 {
        n.open_and_write(100_000, true);
    }
    n.settle();
    n.check_prefix();
    n.check_application_bytes();
    for (tag, sent) in &n.s.sent {
        assert_eq!(
            n.s.recv.get(tag).map_or(0, Vec::len),
            sent.len(),
            "stream {tag}"
        );
    }
    for e in &n.ends {
        assert!(e.diagnostics().records_sent > 0);
    }
    assert!(
        n.ends[A].state() < State::Closing,
        "{:?}",
        n.ends[A].error()
    );
}

/// A request lost with its
/// pipe stops being outstanding; a ping still waiting asks again on the
/// pipes left, so it is answered.
#[test]
fn a_ping_lost_with_its_pipe_asks_again() {
    let mut n = net(Scheduler::SpreadEta, false);
    n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(10);
    n.advance(5);
    n.pump(10);
    let ticket = n.ends[A].ping().unwrap();
    // Nothing is delivered: the request is in flight on one pipe.
    for l in n.links.values_mut() {
        l.stall(true);
    }
    n.step(usize::MAX);
    let carrying: Vec<u64> = n
        .links
        .iter()
        .filter(|(_, l)| l.flows[A].queued > 0)
        .map(|(&id, _)| id)
        .collect();
    assert_eq!(carrying.len(), 1, "one pipe carries the request");
    n.fail(carrying[0]);
    for l in n.links.values_mut() {
        l.stall(false);
    }
    for _ in 0..20 {
        n.pump(1);
        n.advance(1);
        if n.ends[A].ping_rtt(ticket).is_some() {
            break;
        }
    }
    assert!(
        n.ends[A].ping_rtt(ticket).is_some(),
        "the ping is answered on the pipe left"
    );
    assert!(
        n.ends[A].state() < State::Closing,
        "{:?}",
        n.ends[A].error()
    );
}

/// A keep-alive period set while the session runs counts from the last
/// activity, not from the call.
#[test]
fn a_new_keep_alive_counts_from_the_last_activity() {
    let mut n = net(Scheduler::SpreadEta, false);
    let mut l = n.ends[A].config().scheduling.liveness;
    l.keep_alive_period = None;
    l.probe_interval = None;
    l.probe_jitter = 0.0;
    n.ends[A].set_liveness(&l).unwrap();
    n.pump(2);
    let activity = n.now;
    n.advance(600);
    l.keep_alive_period = Some(Duration::from_secs(1));
    n.ends[A].set_liveness(&l).unwrap();
    assert!(n.ends[A].poll_timeout().unwrap() <= activity + Duration::from_secs(1));
}

/// A pipe already suspect keeps the dead timeout it turned suspect under.
#[test]
fn a_suspect_pipe_keeps_its_dead_timeout() {
    let mut n = net(Scheduler::SpreadEta, false);
    let mut l = n.ends[A].config().scheduling.liveness;
    l.dead_timeout = zmux::DeadTimeout::After(Duration::from_secs(50));
    n.ends[A].set_liveness(&l).unwrap();
    n.open_and_write(200_000, true);
    n.step(4000);
    n.links.get_mut(&0).unwrap().stall(true);
    n.links.get_mut(&0).unwrap().cap = 64 * 1024;
    let suspect = |n: &Net| {
        n.ends[A].pipe_state(PipeId::new(0), PipeHalf::Outbound)
            == Some(DirectionState::Outbound(OutboundState::Suspect))
    };
    for _ in 0..2000 {
        if suspect(&n) {
            break;
        }
        n.pump(1);
        n.advance(10);
    }
    assert!(suspect(&n));
    l.dead_timeout = zmux::DeadTimeout::After(Duration::from_secs(1));
    n.ends[A].set_liveness(&l).unwrap();
    for _ in 0..500 {
        n.pump(1);
        n.advance(10);
    }
    assert!(suspect(&n), "five seconds under the old 50 s");
}

#[test]
fn silently_stalled_pipe_fails_over() {
    let mut n = net(Scheduler::SpreadEta, false);
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(10);
    n.advance(5);
    n.pump(10);
    for _ in 0..3 {
        n.open_and_write(200_000, true);
    }
    for _ in 0..5 {
        n.step(4000);
        n.read_b();
        n.advance(1);
    }
    // Silently stalled: bytes are taken, never delivered, and the writers
    // see the carrier full past 64 KiB.
    let l = n.links.get_mut(&id).unwrap();
    l.stall(true);
    l.cap = 64 * 1024;
    for _ in 0..2000 {
        n.pump(1);
        n.advance(10);
        if n.s
            .sent
            .iter()
            .all(|(t, s)| n.s.recv.get(t).map_or(0, Vec::len) == s.len())
        {
            break;
        }
    }
    n.check_prefix();
    for (tag, sent) in &n.s.sent {
        assert_eq!(
            n.s.recv.get(tag).map_or(0, Vec::len),
            sent.len(),
            "stream {tag}; a {:?} b {:?}; a pipes {:?}; b pipes {:?}",
            n.ends[A].error(),
            n.ends[B].error(),
            n.ends[A].pipes(),
            n.ends[B].pipes()
        );
    }
}

/// A quality band is judged where acknowledgements
/// update a pipe's estimates. Who starts to read the events is told of the
/// measurements there are; acknowledgements held back for 40 ms move the
/// smoothed RTT out of a ±2 ms band, which the pipe's statistics then show.
#[test]
fn acknowledgements_drive_quality_events() {
    let mut n = net(Scheduler::SpreadEta, false);
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(10);
    n.advance(5);
    n.pump(10);
    n.ends[A]
        .set_quality_band(Some(QualityBand {
            min_interval: None,
            ..QualityBand::new(Some(Duration::from_millis(2)), None)
        }))
        .unwrap();
    let quality = |n: &Net| {
        n.events[A]
            .iter()
            .filter_map(|e| match e {
                CoreEvent::PipeQualityChanged { pipe } => Some(pipe.get()),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    n.ends[A].observe_quality(true);
    n.handle_events();
    let mut first = quality(&n);
    first.sort_unstable();
    assert_eq!(first, [0, id], "what is measured is told once");
    n.open_and_write(50_000, false);
    n.pump(10);
    for l in n.links.values_mut() {
        l.stall(true);
    }
    // All of it leaves before the time passes.
    n.write_more(0, 20_000);
    n.step(usize::MAX);
    n.advance(40);
    for l in n.links.values_mut() {
        l.stall(false);
    }
    for _ in 0..10 {
        n.step(usize::MAX);
        n.read_b();
        n.advance(5);
    }
    let seen = quality(&n);
    assert!(!seen.is_empty(), "{:?}", n.ends[A].pipes());
    for pipe in seen {
        assert!(pipe == 0 || pipe == id);
        let rtt = n.ends[A].pipe_stats(PipeId::new(pipe)).unwrap().rtt;
        assert!(
            rtt.smoothed.get() > Some(Duration::from_millis(2)),
            "{rtt:?}"
        );
    }
}

/// Carrier liveness and zmux's timers: a
/// carrier's own verdict, reported by the adapter as a read error, an
/// unexpected end or a write error, fails the pipe at once, while another
/// pipe is ACTIVE, without waiting for `T_suspect` or `T_fail`: no time
/// passes between the report and the failure.
#[test]
fn a_carrier_verdict_fails_the_pipe_at_once() {
    let reports: [fn(&mut Net, u64); 3] = [
        |n, id| {
            n.ends[A].pipe_ended(
                PipeId::new(id),
                PipeEnd::Error(std::io::ErrorKind::ConnectionReset.into()),
                n.now,
            );
        },
        |n, id| n.ends[A].pipe_ended(PipeId::new(id), PipeEnd::Eof, n.now),
        |n, id| n.ends[A].write_failed(PipeId::new(id), std::io::ErrorKind::BrokenPipe, n.now),
    ];
    for (i, report) in reports.into_iter().enumerate() {
        let mut n = net(Scheduler::SpreadEta, false);
        let id = n.add_pipe(&PipeOptions::default()).unwrap();
        n.pump(10);
        n.advance(5);
        n.pump(10);
        assert_eq!(
            n.ends[A].pipe_state(PipeId::new(id), PipeHalf::Outbound),
            Some(DirectionState::Outbound(OutboundState::Active))
        );
        report(&mut n, id);
        assert_eq!(
            n.ends[A].pipe_state(PipeId::new(id), PipeHalf::Outbound),
            Some(DirectionState::Outbound(OutboundState::Failed)),
            "report {i}"
        );
        assert!(n.ends[A].state() < State::Closing, "report {i}");
    }
}

/// Secret sources: E names a secret source the
/// endpoint can provide. Without the bootstrap exporter it is not offered,
/// so a session secret is never derived from the public nonces alone:
/// with E as the only source, multipath stays off; with the exporter on
/// both ends it is used.
#[test]
fn the_exporter_flag_needs_an_exporter() {
    for exporter in [false, true] {
        let mut a = config(Scheduler::SpreadEta, false);
        a.multipath.pipe_auth = PipeAuth {
            exporter: true,
            ..Default::default()
        };
        let mut b = a.clone();
        b.test_hooks().locator = b"server".to_vec();
        let mut n = Net::new(a, b, Book::default());
        if exporter {
            for end in &mut n.ends {
                end.announce_bootstrap_exporter();
                end.set_bootstrap_exporter_value(vec![7; 32]);
            }
        }
        for _ in 0..10 {
            n.step(usize::MAX);
        }
        for side in [A, B] {
            // The parameters the peer sent, E as it offered it.
            assert!(n.ends[side].is_established(), "side {side}");
            let peer = n.ends[1 - side].local_parameters();
            let flags = peer.zmux_multipath.as_ref().unwrap().secret_flags;
            assert_eq!(flags & 0x01 != 0, exporter, "side {side}: E");
            assert_eq!(n.ends[side].is_multipath(), exporter, "side {side}");
        }
    }
}

#[test]
fn affinity_and_graceful_removal() {
    let mut n = net(Scheduler::Affinity, false);
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(10);
    n.open_and_write(50_000, false);
    n.pump(5);
    n.ends[A].remove_pipe(PipeId::new(id), true, n.now).unwrap();
    n.write_more(0, 50_000);
    n.settle();
    n.check_prefix();
    assert_eq!(n.s.recv[&0].len(), 100_000);
    assert!(n.ends[A].state() < State::Closing);
}

/// A pipe removed abruptly fails: its carrier is aborted, and the core
/// asks for no graceful shutdown of it besides (a shutdown written first,
/// by a write-through before the driver applied the abort, was a clean end
/// at the peer).
#[test]
fn an_aborted_pipe_is_never_shut_down_gracefully() {
    let mut n = net(Scheduler::SpreadEta, false);
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(10);
    n.open_and_write(50_000, false);
    n.pump(2);
    n.ends[A]
        .remove_pipe(PipeId::new(id), false, n.now)
        .unwrap();
    assert!(
        !n.ends[A].wants_write(PipeId::new(id)),
        "nothing more to write"
    );
    n.handle_events();
    assert!(n.events[A].iter().any(|e| matches!(
        e,
        CoreEvent::ClosePipe { pipe, half: PipeHalf::Outbound, abort: true } if pipe.get() == id
    )));
    n.write_more(0, 50_000);
    n.settle();
    n.check_prefix();
    assert_eq!(n.s.recv[&0].len(), 100_000);
}

#[test]
fn resume_after_losing_every_pipe() {
    let mut n = net(Scheduler::SpreadEta, true);
    n.open_and_write(20_000, false);
    n.step(5000);
    n.fail(0);
    assert_eq!(n.ends[A].state(), State::Suspended);
    n.write_more(0, 10_000);
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    let _ = id;
    n.settle();
    // Deliver the pending pressure eviction after the selected
    // suspended session has resumed, precisely before the next data write.
    assert!(n.ends[A].suspended_since().is_none());
    n.ends[A].close_suspended(n.now);
    n.write_more(0, 1);
    n.settle();
    n.check_prefix();
    assert_eq!(n.s.recv[&0].len(), 30_001);
    assert!(
        n.ends[A].state() < State::Closing,
        "{:?}",
        n.ends[A].error()
    );
    assert!(
        n.ends[B].state() < State::Closing,
        "{:?}",
        n.ends[B].error()
    );
}

/// After the session lost every pipe and resumed on a join, the interval
/// without an inbound pipe is closed: acknowledgements of what the new pipe
/// carries give it delivery samples again (they were all dropped as
/// "not heard" before).
#[test]
fn a_resumed_session_samples_its_new_pipe() {
    let mut n = net(Scheduler::SpreadEta, true);
    n.open_and_write(20_000, false);
    n.step(5000);
    n.fail(0);
    assert_eq!(n.ends[A].state(), State::Suspended);
    assert!(n.ends[A].debug_deaf());
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    n.settle();
    n.write_more(0, 200_000);
    n.settle();
    assert!(n.ends[A].pipe_stats(PipeId::new(id)).is_some());
    assert!(
        !n.ends[A].debug_deaf(),
        "the interval without an inbound pipe stayed open after the resume"
    );
}

// A round trip takes nonzero logical time, so ACKs give RTT samples even
// when data and control become ready together.
fn exchange_with_one_ms_steps(n: &mut Net) {
    for _ in 0..100 {
        n.pump(4);
        n.advance(1);
    }
}

// The same with data written all along: a delivery window spans a whole
// round trip and the peer's ACK delay, which a short burst does not.
fn exchange_with_traffic(n: &mut Net) {
    for _ in 0..100 {
        n.write_more(0, 4_000);
        n.pump(4);
        n.advance(1);
    }
}

#[test]
fn scheduler_views_follow_acks_after_reconnect() {
    let mut n = net(Scheduler::SessionAffinity, true);
    let second = n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(10);
    assert!(n.links[&second].attached());

    n.open_and_write(20_000, false);
    n.step(5000);
    n.fail(0);
    n.fail(second);
    assert_eq!(n.ends[A].state(), State::Suspended);
    assert_eq!(n.ends[B].state(), State::Suspended);
    n.write_more(0, 10_000);

    let replacement = n.add_pipe(&PipeOptions::default()).unwrap();
    for flow in &mut n.links.get_mut(&replacement).unwrap().flows {
        flow.delay = Duration::from_millis(1);
    }
    exchange_with_traffic(&mut n);
    exchange_with_one_ms_steps(&mut n);

    let replacement = PipeId::new(replacement);
    assert!(matches!(n.ends[A].pipe_attached(replacement), Some(Ok(()))));
    let stats = n.ends[A].pipe_stats(replacement).unwrap();
    assert_eq!(stats.rtt.base.get(), Some(Duration::from_millis(2)));
    assert!(stats.send.unwrap().throughput.at().is_some());
    assert_eq!(n.ends[A].state(), State::Active);
    assert_eq!(n.ends[B].state(), State::Active);
    assert_eq!(n.s.recv[&0], n.s.sent[&0]);
}

#[test]
fn scheduler_views_follow_acks_after_inbound_join_handoff() {
    let mut n = net(Scheduler::SessionAffinity, false);
    let uplink = n
        .add_pipe_directed(false, true, &PipeOptions::default())
        .unwrap();
    n.links.get_mut(&uplink).unwrap().flows[A].delay = Duration::from_millis(20);
    let downlink = n
        .add_pipe_directed(true, false, &PipeOptions::default())
        .unwrap();
    n.links.get_mut(&downlink).unwrap().flows[B].delay = Duration::from_millis(20);
    exchange_with_one_ms_steps(&mut n);

    for id in [uplink, downlink] {
        for end in &n.ends {
            assert!(matches!(end.pipe_attached(PipeId::new(id)), Some(Ok(()))));
        }
    }
    // The post-handoff traffic gets a better sample on the same carrier.
    n.links.get_mut(&uplink).unwrap().flows[A].delay = Duration::from_millis(1);
    n.links.get_mut(&downlink).unwrap().flows[B].delay = Duration::from_millis(1);
    let uplink = PipeId::new(uplink);
    let before = n.ends[A].pipe_stats(uplink).unwrap();
    assert_eq!(before.rtt.base.get(), Some(Duration::from_millis(20)));
    n.fail(0);
    n.open_and_write(100_000, false);
    exchange_with_traffic(&mut n);
    exchange_with_one_ms_steps(&mut n);

    assert_eq!(n.s.recv[&0], n.s.sent[&0]);
    let stats = n.ends[A].pipe_stats(uplink).unwrap();
    assert!(
        stats.send.as_ref().unwrap().bytes_sent - before.send.as_ref().unwrap().bytes_sent
            >= 100_000
    );
    assert_eq!(stats.rtt.base.get(), Some(Duration::from_millis(2)));
    assert!(stats.send.unwrap().throughput.at().is_some());
}

#[derive(Debug, Clone)]
enum Op {
    Open(u16),
    Write(u8, u16),
    Step(u16),
    Advance(u8),
    Fail(u8),
    Add,
    Remove(u8, bool),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (1u16..20_000).prop_map(Op::Open),
        (any::<u8>(), 1u16..20_000).prop_map(|(s, l)| Op::Write(s, l)),
        (1u16..6000).prop_map(Op::Step),
        (1u8..200).prop_map(Op::Advance),
        any::<u8>().prop_map(Op::Fail),
        Just(Op::Add),
        (any::<u8>(), any::<bool>()).prop_map(|(p, g)| Op::Remove(p, g)),
    ]
}

fn policy() -> impl Strategy<Value = Scheduler> {
    prop_oneof![
        Just(Scheduler::Affinity),
        Just(Scheduler::SpreadEta),
        Just(Scheduler::SpreadRateWeighted),
        Just(Scheduler::SessionAffinity),
    ]
}

static COMPLETED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 96,
        // Seeds go to tests/mp_core.proptest-regressions.
        failure_persistence: Some(Box::new(FileFailurePersistence::WithSource("proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    /// Random pipe failures, joins and removals: no panic, and every byte a
    /// stream delivers is the byte that was sent at that offset; with a
    /// pipe left, every stream completes (exactly once, in order).
    #[test]
    fn exactly_once_under_pipe_churn(
        resume in any::<bool>(),
        policy in policy(),
        ops in prop::collection::vec(op(), 1..60),
    ) {
        run_churn(policy, resume, ops);
    }
}

/// Applies `ops` to a fresh pair, heals it with a new pipe and checks that
/// every stream completed exactly once, in order.
fn run_churn(policy: Scheduler, resume: bool, ops: Vec<Op>) {
    let mut n = net(policy, resume);
    for op in ops {
        n.apply(&op);
        n.check_prefix();
    }
    // Heal: a fresh pipe, then run to completion.
    if n.ends[A].state() < State::Closing && n.ends[B].state() < State::Closing {
        let _ = n.add_pipe(&PipeOptions::default());
        n.settle();
        n.check_prefix();
        if n.ends[A].state() < State::Closing && n.ends[B].state() < State::Closing {
            COMPLETED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if std::env::var("MP_STATS").is_ok() {
                eprintln!(
                    "completed: {} streams, {} bytes, reinjected {}",
                    n.s.sent.len(),
                    n.s.sent.values().map(Vec::len).sum::<usize>(),
                    n.ends[A].diagnostics().bytes_reinjected
                );
            }
            for (tag, sent) in &n.s.sent {
                let got = n.s.recv.get(tag).map_or(0, Vec::len);
                assert_eq!(got, sent.len(), "stream {tag} incomplete");
            }
            n.check_application_bytes();
        }
    }
}

impl Net {
    fn apply(&mut self, op: &Op) {
        match *op {
            Op::Open(len) => self.open_and_write(len as usize, false),
            Op::Write(s, len) => {
                let i = s as usize % self.s.a_streams.len().max(1);
                self.write_more(i, len as usize);
            }
            Op::Step(limit) => {
                self.step(limit as usize);
                self.read_b();
            }
            Op::Advance(ms) => self.advance(u64::from(ms)),
            Op::Fail(p) => {
                let ids: Vec<u64> = self
                    .links
                    .iter()
                    .filter(|(_, l)| l.alive())
                    .map(|(k, _)| *k)
                    .collect();
                if let Some(&id) = ids.get(p as usize % ids.len().max(1)) {
                    self.fail(id);
                }
            }
            Op::Add => {
                let _ = self.add_pipe(&PipeOptions::default());
            }
            Op::Remove(p, g) => {
                let ids: Vec<u64> = self.links.keys().copied().collect();
                if let Some(&id) = ids.get(p as usize % ids.len().max(1)) {
                    let _ = self.ends[A].remove_pipe(PipeId::new(id), g, self.now);
                }
            }
        }
    }
}

/// A churn under session affinity with resume (found by
/// `exactly_once_under_pipe_churn`): a record of `PIPE_ACK` alone,
/// acknowledged late with the next acknowledgement, gave a delivery-rate
/// sample of a few hundred bytes a second, and the limiter then held the
/// active pipe past the end of the run.
#[test]
fn session_affinity_churn_with_removals_completes() {
    use Op::*;
    let ops = vec![
        Open(7518),
        Fail(189),
        Add,
        Add,
        Fail(245),
        Add,
        Step(4452),
        Write(80, 18608),
        Add,
        Open(14161),
        Add,
        Step(5414),
        Advance(5),
        Write(194, 14420),
        Add,
        Fail(159),
        Step(2459),
        Fail(144),
        Add,
        Write(214, 13776),
        Step(5427),
        Open(10797),
        Write(52, 13957),
        Add,
        Add,
        Add,
        Fail(244),
        Advance(133),
        Remove(161, false),
        Fail(12),
        Remove(228, false),
        Advance(73),
        Step(3465),
        Step(4498),
        Remove(135, true),
        Fail(221),
        Write(91, 1385),
    ];
    run_churn(Scheduler::SessionAffinity, true, ops);
}

/// A pipe asked for writes of the copies queued for it although it drained
/// (found by `exactly_once_under_pipe_churn`).
#[test]
fn a_draining_pipe_asks_for_no_copies() {
    use Op::{Add, Advance, Open, Remove, Step};
    let ops = vec![
        Add,
        Step(102),
        Step(50),
        Open(1),
        Step(16),
        Advance(27),
        Remove(55, true),
    ];
    run_churn(Scheduler::Affinity, false, ops);
}

/// A stream that never completed after a churn of joins and failures
/// (found by `exactly_once_under_pipe_churn`).
#[test]
fn churn_with_failures_completes() {
    let mut n = net(Scheduler::Affinity, false);
    let ops = [
        Op::Add,
        Op::Add,
        Op::Open(1),
        Op::Add,
        Op::Remove(128, false),
        Op::Open(1),
        Op::Add,
        Op::Open(4980),
        Op::Fail(237),
        Op::Step(5070),
        Op::Add,
        Op::Add,
        Op::Fail(235),
        Op::Fail(194),
        Op::Add,
        Op::Add,
        Op::Fail(100),
        Op::Fail(111),
    ];
    for op in ops {
        match op {
            Op::Open(len) => n.open_and_write(len as usize, false),
            Op::Step(limit) => {
                n.step(limit as usize);
                n.read_b();
            }
            Op::Fail(p) => {
                let ids: Vec<u64> = n
                    .links
                    .iter()
                    .filter(|(_, l)| l.alive())
                    .map(|(k, _)| *k)
                    .collect();
                if let Some(&id) = ids.get(p as usize % ids.len().max(1)) {
                    n.fail(id);
                }
            }
            Op::Add => {
                let _ = n.add_pipe(&PipeOptions::default());
            }
            Op::Remove(p, g) => {
                let ids: Vec<u64> = n.links.keys().copied().collect();
                if let Some(&id) = ids.get(p as usize % ids.len().max(1)) {
                    let _ = n.ends[A].remove_pipe(PipeId::new(id), g, n.now);
                }
            }
            _ => unreachable!(),
        }
    }
    let _ = n.add_pipe(&PipeOptions::default());
    n.settle();
    n.check_prefix();
    if std::env::var("MP_DEBUG").is_ok() {
        eprintln!("a {:?} {:#?}", n.ends[A].state(), n.ends[A].pipes());
        eprintln!("b {:?} {:#?}", n.ends[B].state(), n.ends[B].pipes());
        eprintln!("a stats {:?}", n.ends[A].stats());
    }
    if n.ends[A].state() < State::Closing && n.ends[B].state() < State::Closing {
        for (tag, sent) in &n.s.sent {
            let got = n.s.recv.get(tag).map_or(0, Vec::len);
            assert_eq!(got, sent.len(), "stream {tag} incomplete");
        }
    }
}

/// Drives A's pipes in steps of `step_us` microseconds for `rounds`
/// rounds, with `urgent` more bytes of the urgent stream every round, and
/// delivers what they wrote at the end of each round when `deliver`: the
/// in-memory carriers report neither unsent bytes nor a low-water mark, so
/// the carrier queue limiter paces them and holds them back between quanta.
/// Every write the driver is asked for must
/// write something; the STREAM frames written are returned (stream
/// identifier, length).
fn paced_writes(
    n: &mut Net,
    rounds: usize,
    step_us: u64,
    urgent: usize,
    deliver: bool,
) -> Vec<(u64, usize)> {
    use zmux::__private::frame::{Frame, Gates};
    use zmux::__private::record::{Event, RecordReader};
    let ids: Vec<u64> = n.links.keys().copied().collect();
    let mut readers: BTreeMap<u64, RecordReader> = ids
        .iter()
        .map(|&id| (id, RecordReader::new(1 << 20)))
        .collect();
    let mut frames = Vec::new();
    for round in 0..rounds {
        if urgent > 0 {
            // Its chunks are copied to the second pipe.
            n.write_more(1, urgent);
        }
        for &id in &ids {
            for _ in 0..64 {
                if !n.ends[A].wants_write(PipeId::new(id)) {
                    break;
                }
                n.ends[A].poll_transmit(PipeId::new(id), n.now, &mut n.out);
                let mut v = Vec::new();
                n.out.copy_to_vec(&mut v);
                assert!(
                    !v.is_empty(),
                    "pipe {id} asked for a write and wrote nothing (round {round})"
                );
                let written = v.len() as u64;
                n.ends[A].pipe_written(PipeId::new(id), written, n.now);
                let mut input = &v[..];
                let r = readers.get_mut(&id).unwrap();
                while let Ok(Some(ev)) = r.read(&mut input, &Gates::ALL) {
                    if let Event::Frame(Frame::Stream(f)) = ev {
                        frames.push((f.stream_id, f.data.len()));
                    }
                }
                if deliver {
                    n.feed(id, B, &v);
                }
            }
        }
        if deliver {
            // B reads, then writes its acknowledgements and credit, which
            // reach A at once.
            n.read_b();
            for &id in &ids {
                for _ in 0..64 {
                    if !n.ends[B].wants_write(PipeId::new(id)) {
                        break;
                    }
                    n.ends[B].poll_transmit(PipeId::new(id), n.now, &mut n.out);
                    let mut v = Vec::new();
                    n.out.copy_to_vec(&mut v);
                    if v.is_empty() {
                        break;
                    }
                    n.ends[A].receive(PipeId::new(id), &v, n.now);
                }
            }
        }
        n.now += Duration::from_micros(step_us);
        n.ends[A].handle_timeout(n.now);
    }
    frames
}

/// A pipe the limiter holds back takes no stream data, no redundant copy
/// and no opportunistic copy, so the driver is not asked to write to it
/// until the limiter lets it go: asked anyway, it would write nothing, and
/// the blocking driver's writer threads would wake each other in a loop.
#[test]
fn held_pipes_are_not_asked_to_write() {
    let mut n = net(Scheduler::SpreadEta, false);
    n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(20);
    n.open_and_write(64 << 20, false);
    n.open_and_write(1024, false);
    paced_writes(&mut n, 4000, 20, 1024, true);
}

/// The limiter lets a held pipe go with whole chunks, not with the few
/// bytes the bucket refilled since its last batch, and never cuts a frame
/// at its room: paced bulk data goes out in STREAM frames that fill the
/// 4 KiB batches of a pipe without a known rate, without the fragments that would then wait for the stream's next turn.
#[test]
fn paced_pipes_send_whole_chunks() {
    let mut n = net(Scheduler::SpreadEta, false);
    n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(20);
    n.open_and_write(8 << 20, false);
    let frames = paced_writes(&mut n, 400, 10, 0, false);
    let bulk = n.ends[A].peek_stream_id(n.s.a_streams[0].0).unwrap();
    let sizes: Vec<usize> = frames
        .iter()
        .filter(|&&(id, _)| id == bulk)
        .map(|&(_, len)| len)
        .collect();
    assert!(sizes.len() > 4, "{} bulk frames", sizes.len());
    assert!(
        sizes.iter().all(|&len| len >= 4000),
        "bulk STREAM frames cut short: {sizes:?}"
    );
}

/// A peer that fragments on purpose (fragmentation the
/// receiver must accept): one byte at every other offset of each stream's window,
/// in 1-byte STREAM frames alternating between two pipes, in records of
/// those frames alone and with each frame in its own record padded to
/// 64 KiB. The session stays open, the received data costs at most 2.5 x
/// the session's flow-control consumption plus 4 KiB per stream, and
/// filling the holes delivers every stream complete.
#[test]
fn deliberate_fragmentation_is_bounded_by_the_span() {
    for padded in [false, true] {
        const WINDOW: u64 = 4096;
        const STREAMS: u64 = 4;
        let mut n = net_with_b(Scheduler::SpreadEta, false, |c| {
            // A quarter window must fund all four bidi slots before
            // the first batch of deliberately out-of-order frames.
            c.windows.initial_stream_receive_window = 4 * 512 * STREAMS;
            c.windows.initial_connection_receive_window = WINDOW * STREAMS;
        });
        let p1 = n.add_pipe(&PipeOptions::default()).expect("second pipe");
        n.pump(10);
        assert!(n.links[&p1].attached(), "the second pipe joined");
        let pipes = [0, p1];
        let mut buf = vec![0u8; 65535];
        let mut records: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
        // Frames go out in records, alternating between the pipes.
        let mut send = |n: &mut Net, k: &mut usize, f: Option<Frame<'_>>| {
            if let Some(f) = f {
                let i = *k % 2;
                *k += 1;
                let mut b = RecordBuilder::new(&mut buf, 65531).unwrap();
                b.push(&f).unwrap();
                if padded {
                    let pad = b.remaining();
                    b.push(&Frame::Padding(Padding { len: pad })).unwrap();
                }
                let len = b.finish().unwrap();
                records[i].extend_from_slice(&buf[..len]);
                if !padded && records[i].len() < 60_000 {
                    return;
                }
            }
            for (i, r) in records.iter_mut().enumerate() {
                let r = std::mem::take(r);
                n.ends[B].receive(PipeId::new(pipes[i]), &r, n.now);
            }
        };
        // Offset 0 holds an empty stream preamble:
        // the application data starts at 1.
        let byte = |id: u64, off: u64| if off == 0 { 0 } else { (id * 7 + off) as u8 };
        let mut k = 0;
        for s in 0..STREAMS {
            let id = 4 * s;
            for off in (1..WINDOW).step_by(2) {
                let d = [byte(id, off)];
                send(
                    &mut n,
                    &mut k,
                    Some(Frame::Stream(Stream::new(id, off, &d, false))),
                );
            }
        }
        send(&mut n, &mut k, None);
        assert!(
            n.ends[B].error().is_none(),
            "padded {padded}: {:?}",
            n.ends[B].error()
        );
        let consumed = STREAMS * (WINDOW - 1);
        let mem = n.ends[B].received_data_memory() as u64;
        assert!(
            mem <= consumed * 5 / 2 + 4096 * STREAMS,
            "padded {padded}: {mem} B for {consumed} B of flow control"
        );
        // The holes, then a FIN: every stream complete.
        for s in 0..STREAMS {
            let id = 4 * s;
            for off in (0..WINDOW).step_by(2) {
                let d = [byte(id, off)];
                send(
                    &mut n,
                    &mut k,
                    Some(Frame::Stream(Stream::new(id, off, &d, false))),
                );
            }
            let fin = Frame::Stream(Stream::new(id, WINDOW, &[], true));
            send(&mut n, &mut k, Some(fin));
        }
        send(&mut n, &mut k, None);
        assert!(
            n.ends[B].error().is_none(),
            "padded {padded}: {:?}",
            n.ends[B].error()
        );
        let mut done = 0;
        while let Ok(Some(key)) = n.ends[B].accept(Dir::Bidi) {
            let id = n.ends[B].peek_stream_id(key).unwrap();
            let mut got = Vec::new();
            let mut chunk = [0u8; 8192];
            while let Ok(Some((len, fin))) = n.ends[B].read(key, &mut chunk) {
                got.extend_from_slice(&chunk[..len]);
                if fin {
                    break;
                }
            }
            let want: Vec<u8> = (1..WINDOW).map(|off| byte(id, off)).collect();
            assert_eq!(got, want, "stream {id}");
            done += 1;
        }
        assert_eq!(done, STREAMS);
    }
}

/// The bootstrap pair is no join: its end counts no failed join.
#[test]
fn the_end_of_the_bootstrap_pair_is_no_failed_join() {
    let mut n = net(Scheduler::default(), false);
    assert_eq!(n.ends[A].diagnostics().joins.failures_in_a_row, 0);
    n.ends[A].pipe_ended(
        PipeId::new(0),
        PipeEnd::Error(std::io::ErrorKind::ConnectionReset.into()),
        n.now,
    );
    assert_eq!(n.ends[A].diagnostics().joins.failures_in_a_row, 0);
}

/// At the cap of unretired attachments, joins held back are judged one by one: for
/// want of an outbound pipe, a held outbound join takes the slot of the
/// failed attachment, although an inbound join held before it keeps waiting.
/// `join_ready` asks for a displaceable attachment only once the cap is reached.
#[test]
fn held_joins_are_judged_one_by_one_at_the_cap() {
    let mut a_cfg = config(Scheduler::SpreadEta, true);
    a_cfg.multipath.steady_attachments = 1;
    a_cfg.multipath.join_headroom = 1;
    let mut b_cfg = config(Scheduler::SpreadEta, true);
    b_cfg.test_hooks().locator = b"server".to_vec();
    let mut n = Net::new(a_cfg, b_cfg, Book::default());
    n.pump(10);
    assert!(n.ends[A].join_ready(n.now), "below the cap");
    let inbound = n
        .add_pipe_directed(true, false, &PipeOptions::default())
        .unwrap();
    n.pump(10);
    assert!(!n.ends[A].join_deferred(PipeId::new(inbound)));
    // The bootstrap pair and the inbound pipe: the cap of 2 is reached.
    assert!(!n.ends[A].join_ready(n.now), "at the cap, not suspended");
    let held_in = n
        .add_pipe_directed(true, false, &PipeOptions::default())
        .unwrap();
    let held_out = n
        .add_pipe_directed(false, true, &PipeOptions::default())
        .unwrap();
    assert!(n.ends[A].join_deferred(PipeId::new(held_in)));
    assert!(n.ends[A].join_deferred(PipeId::new(held_out)));
    // The bootstrap pair fails: no outbound pipe is left.
    n.fail(0);
    n.advance(1);
    assert!(
        n.ends[A].join_deferred(PipeId::new(held_in)),
        "brings no missing direction"
    );
    assert!(
        !n.ends[A].join_deferred(PipeId::new(held_out)),
        "displaced the failed pair"
    );
}

/// `PIPE_ABANDON` frames A wrote, by Pipe ID.
struct Abandons {
    reader: zmux::__private::record::RecordReader,
    sent: Vec<u64>,
}

impl Default for Abandons {
    fn default() -> Self {
        Self {
            reader: zmux::__private::record::RecordReader::new(1 << 20),
            sent: Vec::new(),
        }
    }
}

impl mp_net::Observe for Abandons {
    fn a_batch(&mut self, mut input: &[u8]) {
        use zmux::__private::frame::Gates;
        use zmux::__private::record::Event as Rec;
        while let Ok(Some(ev)) = self.reader.read(&mut input, &Gates::ALL) {
            if let Rec::Frame(Frame::PipeAbandon(f)) = ev {
                self.sent.push(f.pipe_id);
            }
        }
    }
}

/// A at the cap of 2 attachments on the bootstrap pair and an outbound-only
/// pipe 1, then the bootstrap pair fails: A is SUSPENDED for want of an
/// inbound pipe and owes `PIPE_ABANDON(0)`, which it may write only on pipe 1.
/// `hold` keeps pipe 1 from taking it (queued); otherwise pipe 1 takes it and
/// loses it in flight (sent, awaiting acknowledgement). An inbound join then
/// displaces the failed pair, or, with `displace`
/// false, finds room under a cap of 3. Returns the `PIPE_ABANDON(0)` frames A
/// wrote in all.
fn abandons_written(hold: bool, displace: bool, alternate: bool) -> usize {
    let mut a_cfg = config(Scheduler::SpreadEta, true);
    a_cfg.multipath.steady_attachments = 1;
    a_cfg.multipath.join_headroom = if displace { 1 } else { 2 };
    let mut b_cfg = config(Scheduler::SpreadEta, true);
    b_cfg.test_hooks().locator = b"server".to_vec();
    let mut n = MpNet::<Abandons, Book>::new(a_cfg, b_cfg, Book::default());
    for _ in 0..10 {
        n.step(usize::MAX);
    }
    let out = n
        .add_pipe_directed(false, true, &PipeOptions::default())
        .unwrap();
    for _ in 0..10 {
        n.step(usize::MAX);
    }
    assert!(n.links[&out].attached());
    if hold {
        n.links.get_mut(&out).unwrap().flows[A].takes = false;
    } else {
        n.links.get_mut(&out).unwrap().flows[A].blackhole = true;
    }
    n.fail(0);
    assert_eq!(n.ends[A].state(), State::Suspended);
    n.step(usize::MAX);
    assert_eq!(
        n.links[&out].sent.iter().filter(|&&p| p == 0).count(),
        usize::from(!hold),
        "PIPE_ABANDON(0) written before the displacement"
    );
    let inbound = n
        .add_pipe_directed(true, alternate, &PipeOptions::default())
        .unwrap();
    assert!(!n.ends[A].join_deferred(PipeId::new(inbound)));
    // The pair goes once the peer uses the pipe that replaces it.
    for _ in 0..10 {
        n.step(usize::MAX);
    }
    assert!(n.links[&inbound].attached());
    assert_eq!(
        n.ends[A].pipes().iter().any(|p| p.pipe == PipeId::new(0)),
        !displace,
        "the failed pair displaced"
    );
    let l = n.links.get_mut(&out).unwrap();
    l.flows[A].takes = true;
    l.flows[A].blackhole = false;
    // Long past every retransmission timeout.
    for _ in 0..100 {
        n.step(usize::MAX);
        n.advance(100);
    }
    assert!(n.links[&inbound].attached());
    if !hold {
        assert_eq!(n.links[&out].sent.iter().filter(|&&p| p == 0).count(), 1);
    }
    n.links
        .values()
        .map(|l| l.sent.iter().filter(|&&p| p == 0).count())
        .sum()
}

/// Displacing an attachment drops the `PIPE_ABANDON` it still has queued: it
/// is never sent. Without the displacement it is.
#[test]
fn displacement_drops_a_queued_abandon() {
    assert_eq!(abandons_written(true, false, false), 1, "sent without it");
    assert_eq!(abandons_written(true, true, false), 0);
}

/// Displacing an attachment drops the `PIPE_ABANDON` it sent and awaits the
/// acknowledgement of. Without displacement it can be repeated only
/// when the new attachment offers another outbound direction.
#[test]
fn displacement_drops_a_retained_abandon() {
    assert_eq!(abandons_written(false, false, false), 1);
    assert_eq!(abandons_written(false, false, true), 2);
    assert_eq!(abandons_written(false, true, true), 1);
}

/// A join removed abruptly after its Hello was written stays failed: the
/// Reply that arrives later confirms nothing (found by
/// `exactly_once_under_pipe_churn`, where the revived attachment was ACTIVE
/// with no carrier, held a place under the attachment cap and kept the
/// healing join deferred).
#[test]
fn a_reply_after_an_abrupt_removal_revives_nothing() {
    let mut n = net(Scheduler::Affinity, false);
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    // The Hello goes out; nothing arrives yet.
    n.links.get_mut(&id).unwrap().stall(true);
    n.step(usize::MAX);
    assert!(n.links[&id].flows[A].queued > 0, "the Hello is in flight");
    n.ends[A]
        .remove_pipe(PipeId::new(id), false, n.now)
        .unwrap();
    // The Hello reaches B before the PIPE_ABANDON does, and B accepts it.
    n.links.get_mut(&0).unwrap().flows[A].stalled = true;
    n.links.get_mut(&id).unwrap().stall(false);
    n.pump(4);
    assert_eq!(
        n.ends[A].pipe_state(PipeId::new(id), PipeHalf::Outbound),
        Some(DirectionState::Outbound(OutboundState::Failed))
    );
    n.links.get_mut(&0).unwrap().flows[A].stalled = false;
    // The session goes on, and a new pipe joins.
    let healed = n.add_pipe(&PipeOptions::default()).unwrap();
    n.open_and_write(10_000, true);
    n.settle();
    assert_eq!(
        n.ends[A].pipe_state(PipeId::new(healed), PipeHalf::Outbound),
        Some(DirectionState::Outbound(OutboundState::Active))
    );
    assert_eq!(n.s.recv[&0].len(), 10_000);
    assert!(n.alive());
}

/// The peer of a multipath session closes on the first `CONNECTION_CLOSE`
/// it reads and discards what arrives afterwards: an application close waits
/// until a `PIPE_ACK` covers what every pipe carried, so data still in
/// flight on a slower pipe is read in full.
#[test]
fn an_application_close_waits_for_data_in_flight_on_every_pipe() {
    let mut n = net(Scheduler::SpreadEta, false);
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(10);
    assert!(n.links[&id].attached());
    n.links.get_mut(&0).unwrap().flows[A].delay = Duration::from_millis(5);
    n.links.get_mut(&id).unwrap().flows[A].delay = Duration::from_millis(80);
    for _ in 0..2 {
        n.open_and_write(128 << 10, true);
    }
    // The data leaves on both pipes, then the close follows at once.
    n.step(usize::MAX);
    let now = n.now;
    n.ends[A].close(zmux::VarInt::from_u32(0x10), b"", now);
    for _ in 0..200 {
        n.step(usize::MAX);
        n.read_b();
        n.advance(5);
    }
    n.read_b();
    n.check_prefix();
    for (tag, sent) in &n.s.sent {
        assert_eq!(
            n.s.recv.get(tag).map_or(0, Vec::len),
            sent.len(),
            "stream {tag}"
        );
    }
    assert_eq!(n.ends[B].state(), State::Closed, "{:?}", n.ends[B].error());
}

/// A pipe that fails while an application close waits for its
/// acknowledgements is waited for no longer: the close goes on the pipe
/// left at once, not at the end of the wait.
#[test]
fn a_pipe_failing_during_the_close_wait_ends_its_wait() {
    let mut a_cfg = config(Scheduler::SpreadEta, false);
    a_cfg.test_hooks().linger_timeout = Some(Duration::from_secs(10));
    let mut b_cfg = config(Scheduler::SpreadEta, false);
    b_cfg.test_hooks().locator = b"server".to_vec();
    let mut n = Net::new(a_cfg, b_cfg, Book::default());
    n.pump(10);
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(10);
    assert!(n.links[&id].attached());
    n.links.get_mut(&id).unwrap().flows[A].stalled = true;
    for _ in 0..2 {
        n.open_and_write(64 << 10, true);
    }
    n.step(usize::MAX);
    let now = n.now;
    n.ends[A].close(zmux::VarInt::from_u32(0x10), b"", now);
    for _ in 0..20 {
        n.step(usize::MAX);
        n.advance(5);
    }
    assert!(
        n.ends[B].state() < State::Closing,
        "the close did not wait for the stalled pipe"
    );
    n.fail(id);
    for _ in 0..20 {
        n.step(usize::MAX);
        n.read_b();
        n.advance(5);
    }
    assert_eq!(n.ends[B].state(), State::Closed, "{:?}", n.ends[B].error());
    // What the failed pipe carried was reinjected on the pipe left and
    // covered before the close went.
    n.read_b();
    n.check_prefix();
    for (tag, sent) in &n.s.sent {
        assert_eq!(
            n.s.recv.get(tag).map_or(0, Vec::len),
            sent.len(),
            "stream {tag}"
        );
    }
}

/// A peer can hit its hand-off limit before writing its close. Its EOF
/// reaches the other end before that end processes timers at the same instant.
#[test]
fn losing_the_last_pipe_during_abort_ends_the_session_without_linger() {
    let mut n = net(Scheduler::SpreadEta, false);
    n.advance(100);
    n.pump(10);
    n.open_and_write(32, true);
    n.step(0);
    assert!(n.links[&0].flows[A].queued > 0);

    n.ends[A].abort(zmux::VarInt::ZERO, b"", n.now);
    n.step(0);
    assert!(
        !n.links[&0].flows[A].writer_closed,
        "still awaiting coverage"
    );
    n.ends[B].abort(zmux::VarInt::ZERO, b"", n.now);
    let now = n.now + Duration::from_secs(60);
    n.ends[B].handle_timeout(now);
    assert_eq!(n.ends[B].state(), State::Closed);

    n.ends[A].pipe_ended(PipeId::new(0), PipeEnd::Eof, now);
    assert_eq!(n.ends[A].state(), State::Closed);
}

/// The peer sends nothing after its close, whether a FIN follows later
/// or the carrier has no visible half-close.
#[test]
fn a_failed_reply_to_a_peer_close_ends_the_session_without_linger() {
    check_failed_reply(false);
}

#[test]
fn a_failed_reply_before_peer_fin_ends_the_session_without_linger() {
    check_failed_reply(true);
}

fn check_failed_reply(half_close: bool) {
    use zmux::__private::session::{Transmit, TransmitBuf};

    let mut n = net(Scheduler::SpreadEta, false);
    n.advance(100);
    n.pump(10);
    let pipe = PipeId::new(0);
    n.links.get_mut(&0).unwrap().flows[B].hold_shutdown = true;
    n.ends[B].abort(zmux::VarInt::ZERO, b"", n.now);
    n.step(usize::MAX);
    assert_eq!(n.ends[A].state(), State::Closing);
    let mut reply = TransmitBuf::default();
    assert_eq!(
        n.ends[A].poll_transmit(pipe, n.now, &mut reply),
        Transmit::Shutdown
    );
    assert!(reply.stream_len() > 0);
    assert!(!n.ends[A].close_handed_off());

    n.ends[A].write_failed(pipe, std::io::ErrorKind::BrokenPipe, n.now);
    assert_eq!(n.ends[A].state(), State::Closed);
    if half_close {
        n.links.get_mut(&0).unwrap().flows[B].hold_shutdown = false;
        n.step(usize::MAX);
        assert!(n.links[&0].flows[B].writer_closed);
        assert_eq!(n.ends[A].state(), State::Closed);
    }
}

/// Both ends close at once with data of their own unacknowledged: each
/// keeps acknowledging what it receives during its close wait, so both
/// waits end after about one round trip, not at the linger timeout.
#[test]
fn a_simultaneous_close_ends_both_waits_within_a_round_trip() {
    let mut a_cfg = config(Scheduler::SpreadEta, false);
    a_cfg.test_hooks().linger_timeout = Some(Duration::from_secs(10));
    let mut b_cfg = config(Scheduler::SpreadEta, false);
    b_cfg.test_hooks().locator = b"server".to_vec();
    b_cfg.test_hooks().linger_timeout = Some(Duration::from_secs(10));
    let mut n = Net::new(a_cfg, b_cfg, Book::default());
    n.pump(10);
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(10);
    assert!(n.links[&id].attached());
    for l in n.links.values_mut() {
        for f in &mut l.flows {
            f.delay = Duration::from_millis(20);
        }
    }
    n.open_and_write(64 << 10, true);
    let k = n.ends[B].open(Dir::Bidi).unwrap();
    let data = vec![7u8; 64 << 10];
    let w = n.ends[B].write(k, &data).unwrap();
    assert!(w > 0);
    n.ends[B].finish(k).unwrap();
    // The data leaves on both ends, then both close at once.
    n.step(usize::MAX);
    let start = n.now;
    n.ends[A].close(zmux::VarInt::from_u32(0x10), b"", start);
    n.ends[B].close(zmux::VarInt::from_u32(0x11), b"", start);
    while n.now - start < Duration::from_secs(2)
        && (n.ends[A].state() != State::Closed || n.ends[B].state() != State::Closed)
    {
        n.step(usize::MAX);
        n.advance(5);
    }
    let took = n.now - start;
    assert_eq!(n.ends[A].state(), State::Closed, "{:?}", n.ends[A].error());
    assert_eq!(n.ends[B].state(), State::Closed, "{:?}", n.ends[B].error());
    assert!(took < Duration::from_millis(500), "took {took:?}");
}

/// A pipe that only stalls during the close wait (no carrier error) is
/// detected by the timers that keep running in the wait: what it
/// carried is reinjected and the close completes before the linger bound.
#[test]
fn a_pipe_stalling_during_the_close_wait_fails_and_is_reinjected() {
    let mut a_cfg = config(Scheduler::SpreadEta, false);
    a_cfg.test_hooks().linger_timeout = Some(Duration::from_secs(30));
    a_cfg.test_hooks().close_handoff_limit = Some(Duration::from_secs(30));
    stalled_close(a_cfg);
}

#[test]
fn close_waits_for_suspicion_and_ack_of_the_new_copy() {
    let mut cfg = config(Scheduler::SpreadEta, false);
    cfg.scheduling.liveness.suspect_floor = Duration::from_secs(3);
    let elapsed = stalled_close(cfg);
    assert!(
        (Duration::from_secs(3)..Duration::from_secs(5)).contains(&elapsed),
        "{elapsed:?}"
    );
}

fn stalled_close(a_cfg: Config) -> Duration {
    let mut b_cfg = config(Scheduler::SpreadEta, false);
    b_cfg.test_hooks().locator = b"server".to_vec();
    let mut n = Net::new(a_cfg, b_cfg, Book::default());
    n.pump(10);
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(10);
    assert!(n.links[&id].attached());
    n.links.get_mut(&id).unwrap().flows[A].blackhole = true;
    for _ in 0..2 {
        n.open_and_write(64 << 10, true);
    }
    n.step(usize::MAX);
    let start = n.now;
    n.ends[A].close(zmux::VarInt::from_u32(0x10), b"", start);
    while n.ends[B].state() != State::Closed && n.now - start < Duration::from_secs(25) {
        n.step(usize::MAX);
        n.read_b();
        n.advance(20);
    }
    assert_eq!(n.ends[B].state(), State::Closed, "{:?}", n.ends[B].error());
    n.read_b();
    n.check_prefix();
    for (tag, sent) in &n.s.sent {
        assert_eq!(
            n.s.recv.get(tag).map_or(0, Vec::len),
            sent.len(),
            "stream {tag}"
        );
    }
    assert!(
        n.now - start < Duration::from_secs(20),
        "{:?}",
        n.now - start
    );
    n.now - start
}

/// The close wait can outlast the one-second hand-off limit. On a warm
/// pipe, make suspicion itself take longer than that limit. Once a repair
/// is acknowledged, the original copy no longer delays the close.
#[test]
fn the_close_wait_may_outlast_the_hand_off_limit() {
    let mut a_cfg = config(Scheduler::SpreadEta, false);
    a_cfg.scheduling.liveness.suspect_floor = Duration::from_millis(1200);
    a_cfg.test_hooks().linger_timeout = Some(Duration::from_secs(2));
    let mut b_cfg = config(Scheduler::SpreadEta, false);
    b_cfg.test_hooks().locator = b"server".to_vec();
    let mut n = Net::new(a_cfg, b_cfg, Book::default());
    n.pump(10);
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    n.pump(10);
    assert!(n.links[&id].attached());
    // Drive the warm-up through acknowledgement before cutting a pipe.
    for _ in 0..2 {
        n.open_and_write(64 << 10, true);
    }
    for _ in 0..100 {
        n.pump(1);
        n.advance(10);
        if delivered(&n) {
            break;
        }
    }
    assert!(delivered(&n));
    // Give the silent pipe the only copy of the tail. With both writers
    // ready, redundant copies can already be covered before detection.
    let cap = std::mem::take(&mut n.links.get_mut(&0).unwrap().cap);
    n.step(usize::MAX);
    n.links.get_mut(&id).unwrap().flows[A].blackhole = true;
    for _ in 0..2 {
        n.open_and_write(64 << 10, true);
    }
    n.step(usize::MAX);
    n.links.get_mut(&0).unwrap().cap = cap;
    n.read_b();
    assert!(!delivered(&n));
    let start = n.now;
    n.ends[A].close(zmux::VarInt::from_u32(0x10), b"", start);
    while n.ends[B].state() != State::Closed && n.now - start < Duration::from_secs(4) {
        n.step(usize::MAX);
        n.read_b();
        n.advance(20);
    }
    let took = n.now - start;
    assert!(took > Duration::from_secs(1), "{took:?}");
    assert_eq!(n.ends[B].state(), State::Closed, "{:?}", n.ends[B].error());
    assert!(
        matches!(
            n.ends[B].error(),
            Some(zmux::SessionError::ApplicationClosed { remote: true, .. })
        ),
        "{:?}",
        n.ends[B].error()
    );
    n.read_b();
    n.check_prefix();
    for (tag, sent) in &n.s.sent {
        assert_eq!(
            n.s.recv.get(tag).map_or(0, Vec::len),
            sent.len(),
            "stream {tag}"
        );
    }
}

// ---- dead timeout off (stall-based failure) ----------------------------

/// What a silent stall of a second pipe for `ms` did on A: whether it turned
/// suspect, its outbound state at the end and whether every stream was
/// delivered (over pipe 0). `f` sets A's configuration and `fb` B's, `opts` are
/// the pipe's options, `carrier` whether its carrier reports its own
/// failure at both ends.
fn stall_case(
    f: impl Fn(&mut Config),
    fb: impl Fn(&mut Config),
    opts: &PipeOptions,
    carrier: bool,
    ms: u64,
) -> (Net, u64, bool, Option<OutboundState>) {
    let mut a_cfg = config(Scheduler::SpreadEta, false);
    f(&mut a_cfg);
    let mut b_cfg = config(Scheduler::SpreadEta, false);
    b_cfg.test_hooks().locator = b"server".to_vec();
    fb(&mut b_cfg);
    let mut n = Net::new(a_cfg, b_cfg, Book::default());
    n.pump(10);
    let id = n.add_pipe(opts).unwrap();
    n.pump(10);
    n.advance(5);
    n.pump(10);
    if carrier {
        for side in [A, B] {
            assert!(n.ends[side].set_pipe_reports_failure(PipeId::new(id), true));
        }
    }
    for _ in 0..3 {
        n.open_and_write(200_000, true);
    }
    for _ in 0..5 {
        n.step(4000);
        n.read_b();
        n.advance(1);
    }
    let l = n.links.get_mut(&id).unwrap();
    l.stall(true);
    l.cap = 64 * 1024;
    let state = |n: &Net| match n.ends[A].pipe_state(PipeId::new(id), PipeHalf::Outbound) {
        Some(DirectionState::Outbound(s)) => Some(s),
        _ => None,
    };
    let mut suspect = false;
    for _ in 0..ms / 10 {
        n.pump(1);
        n.advance(10);
        suspect |= state(&n) == Some(OutboundState::Suspect);
    }
    let s = state(&n);
    (n, id, suspect, s)
}

fn delivered(n: &Net) -> bool {
    n.s.sent
        .iter()
        .all(|(t, s)| n.s.recv.get(t).map_or(0, Vec::len) == s.len())
}

fn failed(s: Option<OutboundState>) -> bool {
    s.is_none_or(OutboundState::is_terminal)
}

fn pipe_dead(d: zmux::DeadTimeout) -> PipeOptions {
    PipeOptions::default().with_liveness(zmux::PipeLiveness {
        dead_timeout: zmux::Inherit::Set(d),
        ..zmux::PipeLiveness::default()
    })
}

/// The default still fails a dead pipe.
#[test]
fn a_stalled_pipe_fails_by_default() {
    let (n, _, suspect, s) = stall_case(|_| {}, |_| {}, &PipeOptions::default(), false, 60_000);
    assert!(suspect && failed(s), "{s:?}");
    assert!(delivered(&n));
}

/// Off at the session: the stalled pipe turns suspect, traffic moves to
/// pipe 0, and it never fails; once its path delivers again it recovers.
#[test]
fn dead_timeout_off_never_fails_a_stalled_pipe() {
    let off = |c: &mut Config| c.scheduling.liveness.dead_timeout = zmux::DeadTimeout::Off;
    let (mut n, id, suspect, s) = stall_case(off, off, &PipeOptions::default(), false, 120_000);
    assert!(suspect, "it still turns suspect");
    assert_eq!(s, Some(OutboundState::Suspect));
    assert!(delivered(&n), "traffic moved away from it");
    assert!(n.ends[A].error().is_none() && n.ends[B].error().is_none());
    n.links.get_mut(&id).unwrap().stall(false);
    for _ in 0..2000 {
        n.pump(1);
        n.advance(10);
    }
    assert_eq!(
        n.ends[A].pipe_state(PipeId::new(id), PipeHalf::Outbound),
        Some(DirectionState::Outbound(OutboundState::Active)),
        "it recovers"
    );
}

/// A carrier that reports its own failure has stall-based failure off by
/// default; the pipe's own dead timeout overrides that.
#[test]
fn a_carrier_reporting_failure_turns_it_off_unless_the_pipe_says() {
    let (n, _, suspect, s) = stall_case(|_| {}, |_| {}, &PipeOptions::default(), true, 120_000);
    assert!(suspect && s == Some(OutboundState::Suspect), "{s:?}");
    assert!(delivered(&n));
    let fixed = pipe_dead(zmux::DeadTimeout::After(Duration::from_secs(2)));
    let (_, _, _, s) = stall_case(|_| {}, |_| {}, &fixed, true, 60_000);
    assert!(failed(s), "own After: {s:?}");
    let (_, _, _, s) = stall_case(
        |_| {},
        |_| {},
        &pipe_dead(zmux::DeadTimeout::Auto),
        true,
        60_000,
    );
    assert!(failed(s), "own Auto: {s:?}");
    // And a pipe's own Off beats the session's fixed value (B, which
    // follows its own session, has it off).
    let off = |c: &mut Config| c.scheduling.liveness.dead_timeout = zmux::DeadTimeout::Off;
    let short = |c: &mut Config| {
        c.scheduling.liveness.dead_timeout = zmux::DeadTimeout::After(Duration::from_secs(1));
    };
    let (_, _, _, s) = stall_case(
        short,
        off,
        &pipe_dead(zmux::DeadTimeout::Off),
        false,
        60_000,
    );
    assert_eq!(s, Some(OutboundState::Suspect));
}

/// A huge dead timeout is safe: deadlines beyond the clock never come. It
/// bounds only the last usable pipe; beside another ACTIVE one, `T_fail`
/// still applies.
#[test]
fn a_huge_dead_timeout_is_safe() {
    let huge = |c: &mut Config| {
        c.scheduling.liveness.dead_timeout = zmux::DeadTimeout::After(Duration::MAX);
    };
    let opts = pipe_dead(zmux::DeadTimeout::After(Duration::MAX));
    let (n, _, suspect, s) = stall_case(huge, huge, &opts, false, 60_000);
    assert!(suspect && failed(s), "{s:?}");
    assert!(delivered(&n));
    assert!(n.ends[A].error().is_none());
}

#[test]
fn a_dead_timeout_below_one_second_is_invalid() {
    let mut l = zmux::Liveness {
        dead_timeout: zmux::DeadTimeout::After(Duration::from_millis(999)),
        ..zmux::Liveness::default()
    };
    assert!(l.validate().is_err());
    l.dead_timeout = zmux::DeadTimeout::Off;
    assert!(l.validate().is_ok());
    let p = zmux::PipeLiveness {
        dead_timeout: zmux::Inherit::Set(zmux::DeadTimeout::After(Duration::from_millis(1))),
        ..zmux::PipeLiveness::default()
    };
    assert!(p.validate().is_err());
}

/// A credited byte remains in the bounded writer queue across several ACKs. The same
/// trace through the local pacer has a measurable rate but cannot prove capacity.
#[test]
fn ack_capacity_requires_continuous_unrestricted_demand() {
    for unpaced in [true, false] {
        let mut a = config(Scheduler::Affinity, false);
        a.windows.max_send_record = 8192;
        a.test_hooks().unpaced = unpaced;
        let mut b = config(Scheduler::Affinity, false);
        b.windows.initial_stream_receive_window = 4 * 1024 * 1024;
        b.windows.initial_connection_receive_window = 8 * 1024 * 1024;
        b.test_hooks().locator = b"server".to_vec();
        let mut n = Net::new(a, b, Book::default());
        n.pump(10);
        n.links.get_mut(&0).unwrap().cap = 4096;
        n.open_and_write(3 * 1024 * 1024, false);
        let mut measured = false;
        let mut backlogged = false;
        for _ in 0..32 {
            n.advance(12);
            n.step(usize::MAX);
            let send = n.ends[A].pipes().remove(0).send.unwrap();
            if let Some(rate) = send.throughput.get() {
                measured = true;
                assert!(!send.throughput.interval().is_zero());
                if send.limit.get() == Some(zmux::SendLimit::None) {
                    assert!(rate > 0);
                    backlogged = true;
                }
            }
        }
        assert!(measured);
        assert_eq!(backlogged, unpaced);
    }
}

#[test]
fn retained_excludes_preamble_while_flight_includes_it_until_ack() {
    for payload in [b"".as_slice(), b"data"] {
        let mut n = net(Scheduler::Affinity, false);
        let preamble = zmux::Preamble::new().with_info("destination");
        let key = n.ends[A].open_with(Dir::Bidi, &preamble).unwrap();
        assert_eq!(n.ends[A].write(key, payload).unwrap(), payload.len());
        n.ends[A].finish(key).unwrap();
        assert_eq!(
            n.ends[A]
                .stream_stats(key)
                .unwrap()
                .send
                .unwrap()
                .bytes_retained,
            0
        );

        // Both ends transmit before delivery, so the ACK cannot arrive yet.
        n.step(usize::MAX);
        let bytes = payload.len() as u64;
        let stats = n.ends[A].stream_stats(key).unwrap();
        let send = stats.send.unwrap();
        assert_eq!((send.bytes_sent, send.bytes_retained), (bytes, bytes));
        assert_eq!(n.ends[A].stats().send.bytes_retained, bytes);
        let session = n.ends[A].diagnostics();
        assert!(session.memory.preamble_in_flight > 0);
        assert_eq!(
            session.memory.flight_bytes,
            bytes + session.memory.preamble_in_flight
        );

        n.advance(100);
        n.step(usize::MAX);
        assert_eq!(
            n.ends[A]
                .stream_stats(key)
                .unwrap()
                .send
                .unwrap()
                .bytes_retained,
            0
        );
        assert_eq!(n.ends[A].stats().send.bytes_retained, 0);
        let session = n.ends[A].diagnostics();
        assert_eq!(session.memory.preamble_in_flight, 0);
        assert_eq!(session.memory.flight_bytes, 0);
    }
}

#[test]
fn embedded_shared_budget() {
    const LIMIT: u64 = 24 << 20;
    let budget = zmux::MemoryBudget::new(Some(LIMIT));
    let mut a = config(Scheduler::SpreadRoundRobin, true);
    a.memory_budget = Some(budget.clone());
    a.max_incoming_streams = 8;
    a.max_incoming_uni_streams = zmux::UniCredit::Limit(0);
    a.windows.initial_stream_receive_window = 32 << 10;
    a.windows.initial_connection_receive_window = 256 << 10;
    a.windows.max_connection_receive_window = zmux::Cap::Fixed(8 << 20);
    a.windows.max_stream_receive_window = zmux::Cap::Fixed(4 << 20);
    a.windows.send_buffer = 1 << 20;
    let mut b = a.clone();
    b.test_hooks().locator = b"server".to_vec();
    let mut n = Net::new(a, b, Book::default());
    for _ in 0..10 {
        n.step(usize::MAX);
    }
    let second = n.add_pipe(&PipeOptions::default()).unwrap();
    for _ in 0..20 {
        n.step(usize::MAX);
        n.advance(1);
    }
    let first = n.ends[A].open(Dir::Bidi).unwrap();
    n.ends[A].stream_id(first).unwrap();
    for _ in 0..10 {
        n.step(usize::MAX);
    }
    let other = n.ends[B].accept(Dir::Bidi).unwrap().unwrap();
    let keys = [first, other];
    let mut read = [0; 2];
    let mut sent = [0; 2];
    let mut buf = [0; 16384];
    for round in 0..128 {
        for side in [A, B] {
            let len = n.ends[side]
                .write(keys[side], &[side as u8; 16384])
                .unwrap();
            sent[side] += len;
        }
        if round == 0 {
            let used = budget.used();
            budget.set_limit(Some(used - 1));
            assert_eq!(budget.limit(), Some(used - 1));
            assert!(budget.pressure());
            let extra = n.ends[A].open(Dir::Bidi);
            assert!(extra.is_err());
            // What a session holds for writes is not shared.
            while n.ends[A].poll_write_room(first).unwrap() != 0 {
                let len = n.ends[A].write(first, &[A as u8; 1024]).unwrap();
                assert_ne!(len, 0);
                sent[A] += len;
            }
            assert_eq!(budget.used(), used);
            assert_eq!(n.ends[A].poll_write_room(first), Ok(0));
            assert_eq!(n.ends[A].write(first, b"x"), Ok(0));
            let buffered = n.ends[A].stats().send.bytes_unsent;
            n.step(usize::MAX);
            assert!(n.ends[A].stats().send.bytes_unsent < buffered);
            assert!(n.ends[A].stats().send.bytes_retained > 0);
            budget.set_limit(Some(LIMIT));
        }
        if round == 64 {
            n.fail(0);
            n.fail(second);
            assert_eq!(n.ends[A].state(), State::Suspended);
            n.add_pipe(&PipeOptions::default()).unwrap();
        }
        for _ in 0..4 {
            n.step(usize::MAX);
            n.advance(1);
            for side in [A, B] {
                while let Some((len, _)) = n.ends[side].read(keys[side], &mut buf).unwrap() {
                    assert!(len > 0);
                    assert!(buf[..len].iter().all(|&b| b == (1 - side) as u8));
                    read[1 - side] += len;
                }
            }
            assert!(budget.used() <= LIMIT);
        }
    }
    assert_eq!(read, sent);
    assert!(read.iter().all(|&bytes| bytes > 1 << 20));
    println!("embedded sent={sent:?} used={}", budget.used());
    drop(n);
    assert_eq!(budget.used(), 0);
}

#[test]
fn peer_close_distinguishes_lost_output_from_successful_reinjection() {
    use zmux::{DrainOutcome, VarInt};
    for _ in 0..200 {
        for size in [0, 32] {
            for recover in [false, true] {
                let mut n = net(Scheduler::SpreadEta, false);
                let second = n.add_pipe(&PipeOptions::default()).unwrap();
                n.pump(10);
                n.links.get_mut(&0).unwrap().flows[A].stalled = true;
                n.links.get_mut(&second).unwrap().flows[A].stalled = true;
                let k = n.ends[A].open(Dir::Uni).unwrap();
                if size != 0 {
                    n.ends[A].write(k, &[1; 32]).unwrap();
                }
                n.ends[A].finish(k).unwrap();
                n.step(usize::MAX);
                let lost = if n.links[&0].flows[A].queued > 0 {
                    0
                } else {
                    second
                };
                assert!(n.links[&lost].flows[A].queued > 0);
                let live = second - lost;
                n.ends[A].close(VarInt::ZERO, b"", n.now);
                n.fail(lost);
                assert_eq!(n.ends[A].drain_outcome(), DrainOutcome::Pending);
                let flow = &mut n.links.get_mut(&live).unwrap().flows[A];
                flow.stalled = false;
                if !recover {
                    flow.takes = false;
                    n.ends[B].close(VarInt::ZERO, b"", n.now);
                }
                for _ in 0..20 {
                    n.step(usize::MAX);
                    n.advance(5);
                }
                assert_eq!(
                    n.ends[A].drain_outcome(),
                    if recover {
                        DrainOutcome::HandedOff
                    } else {
                        DrainOutcome::Incomplete
                    }
                );
            }
        }
    }
}

#[test]
fn retained_on_recovery_slow() {
    check_recovery(256, false);
}

#[test]
fn retained_on_recovery_pause() {
    check_recovery(32 << 10, false);
}

#[test]
fn retained_on_recovery_exclusion() {
    check_recovery(32 << 10, true);
}

fn check_recovery(limit: usize, exclude: bool) {
    let mut n = net(Scheduler::Affinity, false);
    let pipe = PipeId::new(0);
    n.open_and_write(256 << 10, true);
    for _ in 0..12 {
        n.step(0);
        n.advance(10);
    }
    if exclude {
        for send in [true, false] {
            n.ends[A].set_pipe_topology_exclusion(
                pipe,
                zmux::DirectionExclusion {
                    send,
                    receive: false,
                },
                n.now,
            );
        }
    } else if limit > 640 {
        n.advance(500);
    }
    let mut suspect = false;
    for _ in 0..2400 {
        suspect |= n.ends[A].pipe_state(pipe, PipeHalf::Outbound)
            == Some(DirectionState::Outbound(OutboundState::Suspect));
        n.step(limit.min(8192));
        n.read_b();
        n.advance(10);
    }
    // However slow, the carrier takes bytes: only the pause is a stall.
    assert_eq!(suspect, !exclude && limit > 640);
    assert_eq!(n.s.recv, n.s.sent);
    assert_eq!(n.s.received_fin, n.s.fin);
    assert_eq!(n.ends[A].stats().send.bytes_retained, 0);
    assert_eq!(n.ends[A].diagnostics().bytes_reinjected, 0);
}

#[test]
fn cut_path_timers() {
    let tick = Duration::from_nanos(1);
    let sec = Duration::from_secs;
    for mode in ["last", "spare", "remove", "silence"] {
        let what = format!("Rust multi step={mode} pipe=0 outbound one-way");
        let mut n = net(Scheduler::Affinity, false);
        let mut l = n.ends[A].config().scheduling.liveness;
        l.suspect_floor = sec(if mode == "remove" { 10 } else { 1 });
        l.dead_timeout = zmux::DeadTimeout::After(sec(20));
        l.probe_interval = None;
        l.keep_alive_period = None;
        n.ends[A].set_liveness(&l).unwrap();
        let start = n.now;
        let at = |n: &mut Net, delay: Duration| {
            n.now = start + delay;
            n.ends[A].handle_timeout(n.now);
        };
        if mode == "silence" {
            let id = n
                .add_pipe_directed(true, false, &PipeOptions::default())
                .unwrap();
            n.pump(10);
            n.add_pipe_directed(false, true, &PipeOptions::default())
                .unwrap();
            n.pump(10);
            n.fail(0);
            let what = format!("Rust multi step=silence pipe={id} inbound one-way");
            at(&mut n, sec(20).checked_sub(tick).unwrap());
            assert!(n.ends[A].error().is_none(), "{what}");
            at(&mut n, sec(20));
            assert!(
                matches!(
                    n.ends[A].error(),
                    Some(zmux::SessionError::PipesLost { .. })
                ),
                "{what} {:?}",
                n.ends[A].error()
            );
            continue;
        }
        let state = |n: &Net| match n.ends[A].pipe_state(PipeId::new(0), PipeHalf::Outbound) {
            Some(DirectionState::Outbound(s)) => Some(s),
            _ => None,
        };
        if mode == "remove" {
            n.add_pipe(&PipeOptions::default()).unwrap();
            n.pump(10);
            n.ends[A].remove_pipe(PipeId::new(0), true, n.now).unwrap();
            at(&mut n, sec(10).checked_sub(tick).unwrap());
            assert_eq!(state(&n), Some(OutboundState::Draining), "{what}");
            at(&mut n, sec(10));
            assert!(failed(state(&n)), "{what}");
            continue;
        }
        n.links.get_mut(&0).unwrap().flows[A].blackhole = true;
        n.open_and_write(100, true);
        n.pump(2);
        if mode == "spare" {
            n.add_pipe(&PipeOptions::default()).unwrap();
            n.pump(10);
        }
        at(&mut n, sec(1).checked_sub(tick).unwrap());
        assert_eq!(state(&n), Some(OutboundState::Active), "{what}");
        assert!(n.s.recv.is_empty(), "{what}");
        at(&mut n, sec(1));
        assert_eq!(state(&n), Some(OutboundState::Suspect), "{what}");
        let end = if mode == "spare" {
            n.pump(10);
            assert_eq!(n.s.recv, n.s.sent, "{what}");
            assert_eq!(n.s.received_fin, n.s.fin, "{what}");
            // T_fail from when the spare was seen to deliver.
            sec(3)
        } else {
            sec(20)
        };
        at(&mut n, end.checked_sub(tick).unwrap());
        assert_eq!(state(&n), Some(OutboundState::Suspect), "{what}");
        at(&mut n, end);
        assert!(failed(state(&n)), "{what} {:?}", state(&n));
        assert_eq!(n.ends[A].error().is_none(), mode == "spare", "{what}");
    }
}
