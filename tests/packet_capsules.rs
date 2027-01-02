//! A packet stream's bounded capsule path: the per-stream budget shared by
//! queued datagrams and capsules, the core's capsule queue under a zero
//! window (a peer that does not read), drop-oldest, expiry, termination,
//! blocking writes in the same queue, the counter scopes and the single
//! budget authority. Deterministic: paused runtime clock, an injected
//! session clock, and sync points instead of sleeps.

#![allow(
    clippy::cast_possible_truncation,
    reason = "test values are small and bounded"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "short conventional names in scenario code"
)]

#[path = "common/clock.rs"]
#[allow(dead_code, reason = "shared helper")]
mod clock;
mod common;

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use common::{connect, duplex, eventually, paused, watchdog};
use zmux::PacketError;
use zmux::helpers::{PacketOptions, PacketStream, SendPolicy, Sent};
use zmux::{
    Cap, ClockDomain, Config, DatagramConfig, DatagramDeadline, DatagramSendOptions,
    MonotonicClock, Session, StreamError, VarInt,
};

const WINDOW: u64 = 64 * 1024;
const P: usize = 1000;

fn config(datagrams: bool) -> Config {
    let mut c = Config::default();
    c.enable_datagrams = datagrams;
    c.windows.initial_stream_receive_window = WINDOW;
    c.windows.max_stream_receive_window = Cap::Fixed(WINDOW);
    c
}

fn budget(mut c: Config, bytes: usize) -> Config {
    c.datagram.stream_receive_bytes = Some(bytes);
    c
}

fn options(policy: SendPolicy, max: usize) -> PacketOptions {
    let mut o = PacketOptions::with_policy(policy);
    o.max_packet = max;
    o
}

/// A packet whose payload starts with its sequence number.
fn pkt(seq: u32, len: usize) -> Bytes {
    let mut v = vec![0xab; len];
    v[..4].copy_from_slice(&seq.to_be_bytes());
    Bytes::from(v)
}

fn seq(p: &Bytes) -> u32 {
    u32::from_be_bytes(p[..4].try_into().unwrap())
}

/// The DATAGRAM capsule of `payload` with Context ID 0.
fn capsule(payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0x00];
    let mut b = [0; 8];
    let n = zmux::__private::varint::encode(1 + payload.len() as u64, &mut b).unwrap();
    v.extend_from_slice(&b[..n]);
    v.push(0);
    v.extend_from_slice(payload);
    v
}

struct Rig {
    a: Session,
    b: Session,
    p: PacketStream,
    q: PacketStream,
    _gate: std::sync::Arc<common::Ctl>,
}

/// A packet stream whose peer has not read: its stream window is used up
/// by one capsule the far end has received and not read, so nothing more
/// leaves until `q` reads.
async fn zero_window(ca: Config, cb: Config, opts: PacketOptions) -> Rig {
    let ((x, gate), (y, _)) = duplex(1 << 20);
    let (a, b) = connect(x, y, ca, cb).await;
    let (mut send, recv) = a.open_bi(None).await.unwrap();
    send.pin_id().unwrap();
    let (far_send, far_recv) = watchdog(10, "accept", b.accept_bi()).await.unwrap();
    let credit = watchdog(10, "credit", send.wait_send_capacity(1))
        .await
        .unwrap();
    // A capsule of 65530 bytes has a six-byte header.
    let fill = capsule(&vec![0; usize::try_from(credit).unwrap() - 6]);
    watchdog(10, "fill", send.write_all(&fill)).await.unwrap();
    eventually(10, "peer credit used", || {
        far_recv.stats().receive.unwrap().bytes_received == credit
    })
    .await;
    let p = PacketStream::wrap(send, recv, opts);
    let q = PacketStream::wrap(far_send, far_recv, PacketOptions::default());
    Rig {
        a,
        b,
        p,
        q,
        _gate: gate,
    }
}

/// Reads the fill, which reopens the window, then `n` packets.
async fn reopen(q: &mut PacketStream, n: usize) -> Vec<u32> {
    let fill = watchdog(10, "fill", q.receive_packet())
        .await
        .unwrap()
        .unwrap();
    assert!(fill.payload.len() > 60_000, "{}", fill.payload.len());
    receive(q, n).await
}

/// Receives `n` packets, in order of arrival.
async fn receive(q: &mut PacketStream, n: usize) -> Vec<u32> {
    let mut got = Vec::new();
    for _ in 0..n {
        let p = watchdog(10, "packet", q.receive_packet())
            .await
            .unwrap()
            .unwrap();
        got.push(seq(&p.payload));
    }
    got
}

/// Z3-T1, Z3-T2, Z3-T11 (and Z3-T6 without datagrams): try writes never
/// wait on a zero window; the stream's charge stays within its budget, the
/// oldest queued capsules make room, and what arrives is in order, without
/// duplicates, the packets less those evicted.
async fn bounded_zero_window(datagrams: bool, policy: SendPolicy) {
    const BUDGET: usize = 8 * P;
    // A committed capsule keeps its entry until it is sent.
    let entries = 8 * zmux::__private::session::SessionCore::DATAGRAM_COSTS.0;
    let c = budget(config(datagrams), BUDGET + entries);
    let mut r = zero_window(c.clone(), c, options(policy, P)).await;
    // q reads nothing yet: the first capsule is committed (nothing is
    // unsent), the rest wait in the queue.
    for i in 0..30u32 {
        let sent =
            r.p.try_send_packet(0, pkt(i, P), DatagramSendOptions::default())
                .unwrap();
        let s = r.p.stats();
        assert!(
            s.pending_capsule_bytes as usize <= BUDGET + P,
            "charge within the budget and one packet"
        );
        if i == 0 {
            assert_eq!(sent, Sent::Capsule);
        } else {
            assert_eq!(sent, Sent::CapsuleQueued, "packet {i}");
        }
    }
    let s = r.p.stats();
    // Held: the committed first packet and the 7 newest queued ones.
    assert_eq!(s.dropped_overflow, 22);
    assert_eq!(s.queued_capsules, 29);
    assert_eq!(s.pending_capsule_bytes as usize, BUDGET);
    assert_eq!(s.sent_capsules, 1);
    let d = r.a.diagnostics();
    assert_eq!(d.capsules.drops.queue_overflow, 22);
    assert_eq!(
        d.datagrams.send_drops.queue_overflow, 0,
        "capsule drops are not datagram drops"
    );
    assert_eq!(d.capsules.sent, 1);
    let got = reopen(&mut r.q, 8).await;
    let mut want = vec![0];
    want.extend(23..30);
    assert_eq!(got, want);
    let s = r.p.stats();
    assert_eq!(s.sent_capsules, 8);
    assert_eq!(s.pending_capsule_bytes, 0);
    let d = r.a.diagnostics().capsules;
    assert_eq!((d.sent, d.bytes_sent), (8, 8 * P as u64));
    r.p.close().await.unwrap();
    assert_eq!(watchdog(10, "end", r.q.receive_packet()).await, Ok(None));
}

#[test]
fn z3_t1_t2_try_writes_on_a_zero_window_stay_bounded_and_ordered() {
    paused(bounded_zero_window(true, SendPolicy::StreamOnly));
}

#[test]
fn z3_t6_a_peer_without_datagrams_gets_the_same_bounded_path() {
    paused(bounded_zero_window(false, SendPolicy::PreferDatagram));
}

#[test]
fn z3_t4_a_packet_larger_than_the_budget_is_taken_alone() {
    paused(async {
        let c = budget(config(true), 4 * P);
        let mut r = zero_window(c.clone(), c, options(SendPolicy::StreamOnly, 9 * P)).await;
        let big = |i| pkt(i, 9 * P);
        assert_eq!(
            r.p.try_send_packet(0, big(0), DatagramSendOptions::default()),
            Ok(Sent::Capsule)
        );
        assert_eq!(
            r.p.try_send_packet(0, big(1), DatagramSendOptions::default()),
            Ok(Sent::CapsuleQueued)
        );
        assert_eq!(
            r.p.try_send_packet(0, big(2), DatagramSendOptions::default()),
            Ok(Sent::CapsuleQueued)
        );
        assert_eq!(r.p.stats().dropped_overflow, 1, "only evictable entries go");
        assert_eq!(reopen(&mut r.q, 2).await, [0, 2]);
    });
}

#[test]
fn z3_t5_a_capsule_above_the_buffer_limit_commits_once_and_stages_in_order() {
    paused(async {
        let ((x, _), (y, _)) = duplex(1 << 20);
        let (a, b) = connect(x, y, Config::default(), Config::default()).await;
        let (send, recv) = a.open_bi(None).await.unwrap();
        send.pin_id().unwrap();
        send.set_send_buffer(1024).unwrap();
        let (fs, fr) = watchdog(10, "accept", b.accept_bi()).await.unwrap();
        let bound = send.send_buffer() as u64;
        let mut p = PacketStream::wrap(send, recv, options(SendPolicy::StreamOnly, 65535));
        let mut q = PacketStream::wrap(fs, fr, PacketOptions::default());
        assert_eq!(
            p.try_send_packet(0, pkt(0, 65535), DatagramSendOptions::default()),
            Ok(Sent::Capsule)
        );
        assert!(a.stats().send.bytes_unsent <= bound);
        let got = watchdog(10, "packet", q.receive_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((seq(&got.payload), got.payload.len()), (0, 65535));
        assert_eq!(
            p.send_packet(0, pkt(1, 65535), DatagramSendOptions::default())
                .await,
            Ok(Sent::Capsule)
        );
        assert_eq!(receive(&mut q, 1).await, [1]);
    });
}

#[test]
fn z3_t7_a_queued_capsule_expires_at_its_deadline() {
    paused(async {
        let (clock, domain) = clock::ManualClock::domain(Duration::ZERO);
        let mut c = config(true);
        c.runtime.clock_domain = domain;
        // The session's own timers follow the injected clock, which moves
        // with the paused runtime clock, and jumps where the test says.
        let ticker = {
            let clock = clock.clone();
            tokio::spawn(async move {
                loop {
                    clock.advance(Duration::from_millis(1));
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
        };
        let mut r = zero_window(c, config(true), options(SendPolicy::StreamOnly, P)).await;
        let soon = DatagramSendOptions {
            deadline: Some(DatagramDeadline::After(Duration::from_secs(1))),
            ..DatagramSendOptions::default()
        };
        assert_eq!(
            r.p.try_send_packet(0, pkt(0, P), DatagramSendOptions::default()),
            Ok(Sent::Capsule)
        );
        assert_eq!(
            r.p.try_send_packet(0, pkt(1, P), soon),
            Ok(Sent::CapsuleQueued)
        );
        assert_eq!(
            r.p.try_send_packet(0, pkt(2, P), DatagramSendOptions::default()),
            Ok(Sent::CapsuleQueued)
        );
        clock.advance(Duration::from_secs(2));
        assert_eq!(reopen(&mut r.q, 2).await, [0, 2]);
        let s = r.p.stats();
        assert_eq!((s.dropped_deadline, s.sent_capsules), (1, 2));
        assert_eq!(r.a.diagnostics().capsules.drops.deadline, 1);
        ticker.abort();
    });
}

#[test]
fn z3_t8_a_reset_drops_the_queue_as_a_closed_flow() {
    paused(async {
        let mut r = zero_window(
            config(true),
            config(true),
            options(SendPolicy::StreamOnly, P),
        )
        .await;
        for i in 0..5 {
            r.p.try_send_packet(0, pkt(i, P), DatagramSendOptions::default())
                .unwrap();
        }
        r.p.reset(VarInt::from_u32(7)).unwrap();
        let s = r.p.stats();
        assert_eq!((s.dropped_closed, s.pending_capsule_bytes), (4, 0));
        assert_eq!(r.a.diagnostics().capsules.drops.flow_closed, 4);
        assert!(matches!(
            r.p.try_send_packet(0, pkt(9, P), DatagramSendOptions::default()),
            Err(PacketError::Closed)
        ));
    });
}

#[test]
fn z3_t8_a_session_close_fails_a_blocking_write_and_drops_the_queue() {
    paused(async {
        let mut r = zero_window(
            config(true),
            config(true),
            options(SendPolicy::StreamOnly, P),
        )
        .await;
        for i in 0..3 {
            r.p.try_send_packet(0, pkt(i, P), DatagramSendOptions::default())
                .unwrap();
        }
        let a = r.a.clone();
        let ended = {
            let mut send = pin!(r.p.send_packet(0, pkt(3, P), DatagramSendOptions::default()));
            assert!(poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx).is_pending())).await);
            a.abort(VarInt::from_u32(1), b"");
            watchdog(10, "blocking write", send).await
        };
        assert!(
            matches!(ended, Err(PacketError::Stream(StreamError::SessionLost(_)))),
            "{ended:?}"
        );
        let s = r.p.stats();
        assert_eq!((s.dropped_closed, s.pending_capsule_bytes), (2, 0));
        drop(r.b);
    });
}

#[test]
fn z3_t9_a_blocking_write_keeps_its_place_among_try_writes() {
    paused(async {
        let mut r = zero_window(
            config(true),
            config(true),
            options(SendPolicy::StreamOnly, P),
        )
        .await;
        for i in 0..4 {
            r.p.try_send_packet(0, pkt(i, P), DatagramSendOptions::default())
                .unwrap();
        }
        let mut q = r.q;
        let reader = tokio::spawn(async move { reopen(&mut q, 7).await });
        assert_eq!(
            r.p.send_packet(0, pkt(4, P), DatagramSendOptions::default())
                .await,
            Ok(Sent::Capsule)
        );
        for i in 5..7 {
            r.p.try_send_packet(0, pkt(i, P), DatagramSendOptions::default())
                .unwrap();
        }
        assert_eq!(
            watchdog(10, "reader", reader).await.unwrap(),
            [0, 1, 2, 3, 4, 5, 6]
        );
        assert_eq!(r.p.stats().dropped_overflow, 0);
    });
}

#[test]
fn z3_t10_a_blocking_write_cancelled_before_its_commit_is_never_sent() {
    paused(async {
        let mut r = zero_window(
            config(true),
            config(true),
            options(SendPolicy::StreamOnly, P),
        )
        .await;
        r.p.try_send_packet(0, pkt(0, P), DatagramSendOptions::default())
            .unwrap();
        r.p.try_send_packet(0, pkt(1, P), DatagramSendOptions::default())
            .unwrap();
        {
            let mut send = pin!(r.p.send_packet(0, pkt(2, P), DatagramSendOptions::default()));
            assert!(poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx).is_pending())).await);
        }
        r.p.try_send_packet(0, pkt(3, P), DatagramSendOptions::default())
            .unwrap();
        assert_eq!(reopen(&mut r.q, 3).await, [0, 1, 3]);
        assert_eq!(r.p.stats().sent_capsules, 3);
    });
}

#[test]
fn z3_t3_datagrams_and_capsules_share_the_stream_budget() {
    paused(async {
        const BUDGET: usize = 3 * 65535;
        let c = budget(config(true), BUDGET);
        let ((x, gate), (y, _)) = duplex(1 << 20);
        let (a, b) = connect(x, y, c.clone(), c).await;
        let (send, recv) = a.open_bi(None).await.unwrap();
        send.pin_id().unwrap();
        let (fs, fr) = watchdog(10, "accept", b.accept_bi()).await.unwrap();
        let mut p = PacketStream::wrap(send, recv, options(SendPolicy::PreferDatagram, 65535));
        let mut q = PacketStream::wrap(fs, fr, PacketOptions::default());
        // Nothing leaves: datagrams and capsules wait in the sender.
        gate.stall(true);
        let mut forms = Vec::new();
        for i in 0..20u32 {
            // Small packets are datagrams; the largest is above the
            // structural datagram limit, a capsule.
            let len = if i % 2 == 0 { 30_000 } else { 65535 };
            forms.push(
                p.try_send_packet(0, pkt(i, len), DatagramSendOptions::default())
                    .unwrap(),
            );
            let s = p.stats();
            assert!(s.pending_capsule_bytes as usize <= BUDGET + 65535);
        }
        assert!(forms.iter().step_by(2).all(|f| *f == Sent::Datagram));
        assert!(
            forms
                .iter()
                .skip(1)
                .step_by(2)
                .all(|f| *f != Sent::Datagram)
        );
        let s = p.stats();
        let d = a.diagnostics();
        assert!(s.dropped_overflow > 0);
        assert_eq!(
            s.dropped_overflow,
            d.datagrams.send_drops.queue_overflow + d.capsules.drops.queue_overflow,
            "each eviction once per scope"
        );
        let reader = tokio::spawn(async move {
            let (mut capsules, mut datagrams) = (Vec::new(), Vec::new());
            while let Some(got) = watchdog(10, "recv", q.receive_packet()).await.unwrap() {
                if got.payload.len() == 65535 {
                    capsules.push(seq(&got.payload));
                } else {
                    datagrams.push(seq(&got.payload));
                }
            }
            (capsules, datagrams)
        });
        gate.stall(false);
        eventually(10, "queue drained", || p.stats().pending_capsule_bytes == 0).await;
        p.close().await.unwrap();
        let (capsules, datagrams) = watchdog(10, "reader", reader).await.unwrap();
        // The first capsule was committed, never evicted; the evicted ones
        // are the oldest: what remains of each form is in order.
        assert_eq!(capsules.first(), Some(&1));
        assert!(capsules.windows(2).all(|w| w[0] < w[1]));
        assert!(datagrams.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(capsules.last(), Some(&19), "the newest stays");
    });
}

#[test]
fn z3_t12_the_stream_budget_is_the_single_authority() {
    // The default per-stream budget is 512 KiB, without a count.
    let d = DatagramConfig::default();
    assert_eq!(d.stream_receive_bytes, Some(512 * 1024));
    assert_eq!(zmux::DEFAULT_DATAGRAM_STREAM_BYTES, 512 * 1024);
    assert_eq!(Config::default().datagram.stream_queue, None);
    let mut c = Config::default();
    c.datagram.stream_receive_bytes = Some(0);
    c.validate().unwrap();
    c.datagram.stream_receive_bytes = None;
    c.validate().unwrap();

    paused(async {
        let mut c = config(true);
        let entry = P + zmux::__private::session::SessionCore::DATAGRAM_COSTS.0;
        c.datagram.stream_receive_bytes = Some(2 * entry);
        let mut r = zero_window(c.clone(), c, options(SendPolicy::StreamOnly, P)).await;
        for i in 0..5 {
            r.p.try_send_packet(0, pkt(i, P), DatagramSendOptions::default())
                .unwrap();
        }
        let s = r.p.stats();
        assert_eq!(
            (s.pending_capsule_bytes as usize, s.dropped_overflow),
            (2 * P, 3)
        );
    });
}

/// The stream entry bound counts a committed capsule not yet sent as one
/// entry beside the queued ones.
#[test]
fn a_committed_unsent_capsule_takes_a_stream_entry() {
    paused(async {
        let mut c = config(true);
        c.datagram.stream_queue = std::num::NonZeroUsize::new(3);
        let mut r = zero_window(c.clone(), c, options(SendPolicy::StreamOnly, P)).await;
        assert_eq!(
            r.p.try_send_packet(0, pkt(0, P), DatagramSendOptions::default()),
            Ok(Sent::Capsule)
        );
        for i in 1..6 {
            assert_eq!(
                r.p.try_send_packet(0, pkt(i, P), DatagramSendOptions::default()),
                Ok(Sent::CapsuleQueued)
            );
        }
        assert_eq!(r.p.stats().dropped_overflow, 3);
        assert_eq!(reopen(&mut r.q, 3).await, [0, 4, 5]);
    });
}

/// Under `PreferDatagram` a packet above only the carrier's
/// record limit cannot be sent as a datagram, so it goes as a capsule.
#[test]
fn z3_t13_prefer_datagram_above_only_the_record_limit_is_a_capsule() {
    paused(async {
        let ((x, _), (y, _)) = duplex(1 << 20);
        let x = x.with_max_record(8192).unwrap();
        let y = y.with_max_record(8192).unwrap();
        let (a, b) = connect(x, y, config(true), config(true)).await;
        let (send, recv) = a.open_bi(None).await.unwrap();
        send.pin_id().unwrap();
        let _far = watchdog(10, "accept", b.accept_bi()).await.unwrap();
        let mut p = PacketStream::wrap(send, recv, PacketOptions::default());
        assert_eq!(
            p.try_send_packet(0, pkt(0, 12_000), DatagramSendOptions::default()),
            Ok(Sent::Capsule)
        );
        assert_eq!(
            p.send_packet(0, pkt(1, 12_000), DatagramSendOptions::default())
                .await,
            Ok(Sent::Capsule)
        );
        let s = p.stats();
        assert_eq!((s.dropped_too_large, s.sent_capsules), (0, 2));
        assert_eq!(
            p.try_send_packet(0, pkt(2, 4000), DatagramSendOptions::default()),
            Ok(Sent::Datagram)
        );
    });
}
