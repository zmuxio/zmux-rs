//! Splice completion progress: the
//! observer on `SpliceOptions::progress`, on the static byte splice, the
//! static packet relay and the controlled relay. Cumulative, monotonic per
//! direction, one final notification per direction equal to the result,
//! issued before the splice returns; a panicking observer is detached.
//! Synchronized by reads and explicit gates, not by time.

#![allow(
    clippy::cast_possible_truncation,
    reason = "test values are small and bounded"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "short conventional names in scenario code"
)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use bytes::Bytes;
use common::{connect, duplex, eventually, multi_thread, paused, watchdog};
use tokio::task::JoinHandle;
use zmux::helpers::{
    ControlledSpliceOptions, PacketStream, SpliceAbort, SpliceEnd, SpliceEvent, SpliceEventSink,
    SpliceOptions, SpliceProgress, SpliceProgressSink, SpliceResult, SpliceRoute, splice,
    splice_packets,
};
use zmux::{
    Config, Listener, ListenerConfig, PipeAuth, PipeHint, PipeId, PipeOptions, RecvStream,
    SendStream, Session, VarInt,
};

type Leg = (SendStream, RecvStream);

fn config(datagrams: bool) -> Config {
    let mut c = Config::default();
    c.enable_datagrams = datagrams;
    c
}

/// A–R and R–B; R relays one stream.
struct Hop {
    a: Session,
    b: Session,
    ra: Session,
    rb: Session,
}

impl Hop {
    async fn new(next_hop_datagrams: bool) -> Self {
        let ((x, _), (y, _)) = duplex(1 << 20);
        let (a, ra) = connect(x, y, config(true), config(true)).await;
        let ((x, _), (y, _)) = duplex(1 << 20);
        let (rb, b) = connect(x, y, config(next_hop_datagrams), config(next_hop_datagrams)).await;
        Self { a, b, ra, rb }
    }

    /// A's leg, R's inbound and outbound legs and B's leg, all open.
    async fn legs(&self) -> (Leg, Leg, Leg, Leg) {
        let a = self.a.open_bi(None).await.unwrap();
        a.0.pin_id().unwrap();
        let ra = watchdog(10, "R accepts", self.ra.accept_bi())
            .await
            .unwrap();
        let rb = self.rb.open_bi(None).await.unwrap();
        rb.0.pin_id().unwrap();
        let b = watchdog(10, "B accepts", self.b.accept_bi()).await.unwrap();
        (a, ra, rb, b)
    }
}

/// Records every notification.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<SpliceProgress>>>);

impl Log {
    fn sink(&self) -> SpliceProgressSink {
        let log = self.0.clone();
        SpliceProgressSink::new(move |p| log.lock().unwrap().push(p))
    }

    fn of(&self, route: SpliceRoute) -> Vec<SpliceProgress> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .copied()
            .filter(|p| p.route == route)
            .collect()
    }

    /// The direction's notifications are monotonic, nonfinal ones carry an
    /// increment, and exactly the last is final, with the result's values.
    fn check(&self, route: SpliceRoute, result: &zmux::helpers::SpliceDirection) {
        let seen = self.of(route);
        let (last, rest) = seen.split_last().expect("a final notification");
        assert!(last.is_final, "{route:?}: {seen:?}");
        assert_eq!(
            (last.bytes, last.datagram_bytes),
            (result.bytes, result.datagram_bytes),
            "{route:?}: the final notification is the result"
        );
        let mut prev = (0, 0);
        for p in rest {
            assert!(!p.is_final, "{route:?}: one final notification");
            assert!(p.bytes >= prev.0 && p.datagram_bytes >= prev.1, "monotonic");
            assert!((p.bytes, p.datagram_bytes) != prev, "a nonzero increment");
            prev = (p.bytes, p.datagram_bytes);
        }
    }
}

async fn read_exact(r: &mut RecvStream, n: usize) -> Vec<u8> {
    let mut buf = vec![0; n];
    watchdog(10, "read", r.read_exact(&mut buf)).await.unwrap();
    buf
}

fn options(f: impl FnOnce(&mut SpliceOptions)) -> SpliceOptions {
    let mut o = SpliceOptions::default();
    f(&mut o);
    o
}

fn spawn_splice(ra: Leg, rb: Leg, opts: SpliceOptions) -> JoinHandle<SpliceResult> {
    tokio::spawn(async move { splice(ra, rb, opts).await.unwrap() })
}

/// P-CHUNK, P-ZERO-IMPACT: chunks of 4 bytes written 4, 4, 3 complete as
/// 4, 8, 11, and the final notification carries 11; the observer changes
/// no copy counter and selects no tracking.
#[test]
fn p_chunk_progress_follows_each_accepted_chunk() {
    paused(async {
        let hop = Hop::new(true).await;
        let ((mut a, _ar), ra, rb, (mut bw, mut b)) = hop.legs().await;
        let log = Log::default();
        let opts = options(|o| {
            o.chunk = 4;
            o.progress = Some(log.sink());
        });
        let relay = spawn_splice(ra, rb, opts);
        for (i, piece) in [&b"aaaa"[..], b"bbbb", b"ccc"].iter().enumerate() {
            a.write_all(piece).await.unwrap();
            assert_eq!(read_exact(&mut b, piece.len()).await, *piece);
            eventually(10, "progress", || log.of(SpliceRoute::AtoB).len() > i).await;
        }
        a.finish().unwrap();
        bw.finish().unwrap();
        let r = watchdog(10, "splice", relay).await.unwrap();
        let bytes: Vec<u64> = log.of(SpliceRoute::AtoB).iter().map(|p| p.bytes).collect();
        assert_eq!(bytes, [4, 8, 11, 11]);
        log.check(SpliceRoute::AtoB, &r.a_to_b);
        // No increment that way: the final notification alone.
        assert_eq!(log.of(SpliceRoute::BtoA).len(), 1);
        log.check(SpliceRoute::BtoA, &r.b_to_a);
        assert_eq!(
            (r.a_to_b.payload_copy_bytes, r.a_to_b.mirror_copy_bytes),
            (0, 0)
        );
        assert!(r.a_to_b.handoffs.is_none(), "no handoff tracking");
    });
}

/// P-FINAL-ONCE, P-CANCEL-ACCEPTED: every end issues one final
/// notification per direction, equal to the result, increment or not.
#[test]
fn p_final_once_for_every_end() {
    for end in ["finish", "reset", "stop", "abort", "lost"] {
        paused(async {
            let hop = Hop::new(true).await;
            let ((mut a, mut ar), ra, rb, (mut bw, mut b)) = hop.legs().await;
            let log = Log::default();
            let abort = SpliceAbort::new();
            let opts = options(|o| {
                o.progress = Some(log.sink());
                o.abort = Some(abort.clone());
            });
            let relay = spawn_splice(ra, rb, opts);
            a.write_all(b"hello").await.unwrap();
            assert_eq!(read_exact(&mut b, 5).await, b"hello");
            match end {
                "finish" => {
                    a.finish().unwrap();
                    bw.finish().unwrap();
                }
                "reset" => {
                    a.reset(VarInt::from_u32(3)).unwrap();
                    bw.reset(VarInt::from_u32(4)).unwrap();
                }
                "stop" => {
                    b.stop(VarInt::from_u32(5)).unwrap();
                    ar.stop(VarInt::from_u32(6)).unwrap();
                }
                "abort" => abort.abort(VarInt::from_u32(7)),
                _ => hop.a.abort(VarInt::from_u32(1), b""),
            }
            let r = watchdog(10, end, relay).await.unwrap();
            assert_eq!(r.a_to_b.bytes, 5, "{end}: accepted bytes stay complete");
            log.check(SpliceRoute::AtoB, &r.a_to_b);
            log.check(SpliceRoute::BtoA, &r.b_to_a);
        });
    }
}

/// P-PANIC: an observer that panics is detached from that direction (no
/// later call, not even the final one); the splice and its result go on.
#[test]
fn p_panic_detaches_the_observer() {
    paused(async {
        let hop = Hop::new(true).await;
        let ((mut a, _ar), ra, rb, (mut bw, mut b)) = hop.legs().await;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = calls.clone();
        let sink = SpliceProgressSink::new(move |p: SpliceProgress| {
            seen.lock().unwrap().push(p);
            assert!(p.route != SpliceRoute::AtoB, "the A to B observer fails");
        });
        let relay = spawn_splice(
            ra,
            rb,
            options(|o| {
                o.progress = Some(sink);
            }),
        );
        a.write_all(b"one").await.unwrap();
        read_exact(&mut b, 3).await;
        a.write_all(b"two").await.unwrap();
        read_exact(&mut b, 3).await;
        a.finish().unwrap();
        bw.finish().unwrap();
        let r = watchdog(10, "splice", relay).await.unwrap();
        assert_eq!((r.a_to_b.bytes, r.a_to_b.end), (6, SpliceEnd::Finished));
        let calls = calls.lock().unwrap();
        assert_eq!(
            calls
                .iter()
                .filter(|p| p.route == SpliceRoute::AtoB)
                .count(),
            1
        );
        assert!(
            calls
                .iter()
                .any(|p| p.route == SpliceRoute::BtoA && p.is_final)
        );
    });
}

/// P-RETURN, P-BLOCK-SESSION: the splice does not return before a final
/// call returned; while the observer blocks, another stream of the same
/// sessions still moves (no engine lock is held).
#[test]
fn p_return_waits_for_the_observer_and_holds_no_session_lock() {
    multi_thread(async {
        let hop = Hop::new(true).await;
        let ((mut a, _ar), ra, rb, (mut bw, mut b)) = hop.legs().await;
        let (entered_tx, entered) = mpsc::channel::<()>();
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let entered_tx = Mutex::new(entered_tx);
        let sink = SpliceProgressSink::new(move |p: SpliceProgress| {
            if p.is_final && p.route == SpliceRoute::AtoB {
                entered_tx.lock().unwrap().send(()).unwrap();
                // Hands the worker's queued tasks to the others while blocked.
                tokio::task::block_in_place(|| released.lock().unwrap().recv().unwrap());
            }
        });
        let relay = spawn_splice(
            ra,
            rb,
            options(|o| {
                o.progress = Some(sink);
            }),
        );
        a.write_all(b"x").await.unwrap();
        read_exact(&mut b, 1).await;
        a.finish().unwrap();
        bw.finish().unwrap();
        tokio::task::spawn_blocking(move || entered.recv().unwrap())
            .await
            .unwrap();
        // The observer is blocked: the same sessions still carry a stream.
        let (mut s, mut r) = hop.a.open_bi(None).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        let (mut fs, mut fr) = watchdog(10, "R accepts", hop.ra.accept_bi()).await.unwrap();
        assert_eq!(read_exact(&mut fr, 4).await, b"ping");
        fs.write_all(b"pong").await.unwrap();
        assert_eq!(read_exact(&mut r, 4).await, b"pong");
        assert!(
            !relay.is_finished(),
            "returned before the final call returned"
        );
        release.send(()).unwrap();
        let r = watchdog(10, "splice", relay).await.unwrap();
        assert_eq!(r.a_to_b.bytes, 1);
    });
}

/// P-CAPSULE-FALLBACK, P-RUST-NODOUBLE, P-DROP: datagrams carried as
/// capsules towards a hop without datagrams count their payload in
/// `datagram_bytes` once each capsule is written, and not in `bytes`;
/// the wire offsets still cover the capsule bytes. One above the packet
/// bound is dropped and counted nowhere.
#[test]
fn p_capsule_fallback_counts_payload_once_as_datagrams() {
    multi_thread(async {
        let hop = Hop::new(false).await;
        let ((a, ar), ra, rb, (bw, br)) = hop.legs().await;
        let log = Log::default();
        let opts = options(|o| {
            o.progress = Some(log.sink());
            o.max_packet_payload = 2000;
        });
        let relay = tokio::spawn(async move { splice_packets(ra, rb, opts).await.unwrap() });
        let mut p = PacketStream::wrap(a, ar, zmux::helpers::PacketOptions::default());
        let mut q = PacketStream::wrap(bw, br, zmux::helpers::PacketOptions::default());
        p.send_packet(
            0,
            Bytes::from(vec![9; 3000]),
            zmux::DatagramSendOptions::default(),
        )
        .await
        .unwrap();
        for i in 0..3u8 {
            p.send_packet(
                0,
                Bytes::from(vec![i; 1000]),
                zmux::DatagramSendOptions::default(),
            )
            .await
            .unwrap();
        }
        for i in 0..3u8 {
            let got = watchdog(10, "packet", q.receive_packet())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got.payload, Bytes::from(vec![i; 1000]));
        }
        p.close().await.unwrap();
        assert_eq!(watchdog(10, "end", q.receive_packet()).await, Ok(None));
        q.close().await.unwrap();
        assert_eq!(watchdog(10, "end", p.receive_packet()).await, Ok(None));
        let r = watchdog(10, "relay", relay).await.unwrap();
        let ab = &r.a_to_b;
        assert_eq!(
            (
                ab.bytes,
                ab.datagram_bytes,
                ab.datagrams_as_capsules,
                ab.drops.dropped_too_large
            ),
            (0, 3000, 3, 1)
        );
        // Each capsule: Type, two-byte Length, Context ID, payload.
        assert_eq!(ab.accepted_bytes, 3 * 1004);
        let dg: Vec<u64> = log
            .of(SpliceRoute::AtoB)
            .iter()
            .map(|p| p.datagram_bytes)
            .collect();
        assert_eq!(dg, [1000, 2000, 3000, 3000]);
        log.check(SpliceRoute::AtoB, ab);
    });
}

/// P-CUT-CAPSULE: a DATAGRAM capsule forwarded in packet mode whose source
/// is reset inside it counts in neither field.
#[test]
fn p_cut_capsule_counts_nowhere() {
    multi_thread(async {
        let hop = Hop::new(true).await;
        let ((mut a, _ar), ra, rb, (_bw, mut br)) = hop.legs().await;
        let log = Log::default();
        let opts = options(|o| {
            o.progress = Some(log.sink());
        });
        let relay = tokio::spawn(async move { splice_packets(ra, rb, opts).await.unwrap() });
        // One whole DATAGRAM capsule of 3 bytes, then the head of a second
        // of 100 bytes.
        a.write_all(&[0, 4, 0, 1, 2, 3]).await.unwrap();
        a.write_all(&[0, 0x40, 101, 0, 7, 7, 7]).await.unwrap();
        let mut whole = [0; 6];
        watchdog(10, "B reads", br.read_exact(&mut whole))
            .await
            .unwrap();
        a.reset(VarInt::from_u32(9)).unwrap();
        let mut rest = Vec::new();
        while let Ok(Some(c)) = watchdog(10, "B drains", br.read_chunk(1024)).await {
            rest.extend_from_slice(&c);
        }
        hop.b.abort(VarInt::from_u32(1), b"");
        let r = watchdog(10, "relay", relay).await.unwrap();
        assert_eq!((r.a_to_b.bytes, r.a_to_b.datagram_bytes), (0, 3));
        log.check(SpliceRoute::AtoB, &r.a_to_b);
    });
}

/// P-PACKETS-OPAQUE: an unknown capsule's Value counts in `bytes`, its
/// header nowhere.
#[test]
fn p_packets_opaque_counts_the_value_only() {
    multi_thread(async {
        let hop = Hop::new(true).await;
        let ((mut a, _ar), ra, rb, (mut bw, mut br)) = hop.legs().await;
        let log = Log::default();
        let opts = options(|o| {
            o.progress = Some(log.sink());
        });
        let relay = tokio::spawn(async move { splice_packets(ra, rb, opts).await.unwrap() });
        let raw = [0x17, 0x03, 1, 2, 3, 0x17, 0x01, 4];
        a.write_all(&raw).await.unwrap();
        a.finish().unwrap();
        assert_eq!(read_exact(&mut br, raw.len()).await, raw);
        bw.finish().unwrap();
        let r = watchdog(10, "relay", relay).await.unwrap();
        assert_eq!((r.a_to_b.bytes, r.a_to_b.datagram_bytes), (4, 0));
        log.check(SpliceRoute::AtoB, &r.a_to_b);
    });
}

/// P-ORDER, P-EVENT-DETACH: in the controlled relay a direction that ends
/// otherwise than by a FIN issues its final progress before
/// `DirectionFinished`; an event observer that panics is detached from
/// that direction only.
#[test]
fn p_order_and_event_detach_in_the_controlled_relay() {
    paused(async {
        let hop = Hop::new(true).await;
        let ((mut a, _ar), ra, rb, (_bw, mut b)) = hop.legs().await;
        let order = Arc::new(Mutex::new(Vec::new()));
        let events_ab = Arc::new(AtomicUsize::new(0));
        let mut opts = ControlledSpliceOptions::default();
        let o = order.clone();
        opts.forwarding.progress = Some(SpliceProgressSink::new(move |p: SpliceProgress| {
            if p.is_final {
                o.lock().unwrap().push(format!("final {:?}", p.route));
            }
        }));
        let (o, n) = (order.clone(), events_ab.clone());
        opts.events = Some(SpliceEventSink::new(move |route, event| {
            if let SpliceEvent::DirectionFinished { .. } = event {
                o.lock().unwrap().push(format!("finished {route:?}"));
            }
            if route == SpliceRoute::AtoB {
                n.fetch_add(1, Ordering::SeqCst);
                panic!("the A to B event observer fails");
            }
        }));
        let (control, run) = zmux::helpers::start_splice(ra, rb, opts).unwrap();
        let relay = tokio::spawn(run);
        control
            .a_to_b
            .replace_hooks(zmux::helpers::SpliceHooks::default())
            .await
            .unwrap();
        a.write_all(b"abc").await.unwrap();
        read_exact(&mut b, 3).await;
        control.abort(VarInt::from_u32(2));
        let r = watchdog(10, "relay", relay).await.unwrap();
        assert_eq!(r.a_to_b.bytes, 3);
        assert_eq!(
            events_ab.load(Ordering::SeqCst),
            1,
            "detached after its panic"
        );
        let order = order.lock().unwrap();
        let i = |s: &str| order.iter().position(|e| e == s);
        assert!(
            i("final AtoB").is_some() && i("final BtoA").is_some(),
            "{order:?}"
        );
        assert!(
            i("finished AtoB").is_none(),
            "the A to B observer was detached"
        );
        assert!(i("final BtoA") < i("finished BtoA"), "{order:?}");
    });
}

/// A copy reinjected below the target's acceptance never re-enters the
/// count: a relayed transfer whose outbound multipath session loses a pipe
/// with data on it completes each byte once.
#[test]
fn a_reinjected_copy_counts_once() {
    const LEN: usize = 4 << 20;
    const PREFIX: [u8; 1024] = [7; 1024];
    paused(async {
        let mut mp = Config::default();
        mp.multipath.steady_attachments = 4;
        mp.multipath.pipe_auth = PipeAuth {
            psk: Some(zmux::JoinSecret::new(*b"progress-psk----0123456789abcdef")),
            end_to_end: true,
            ..Default::default()
        };
        let listener = Listener::new(mp.clone(), ListenerConfig::default()).unwrap();
        let ((x, cut), (y, primary_acks)) = duplex(1 << 16);
        let l = listener.clone();
        tokio::spawn(async move { l.handle_pipe(y, PipeHint::default()).await });
        let rb = Session::start(x, zmux::Role::Client, mp).await.unwrap();
        let primary = rb.pipe(PipeId::new(0)).unwrap();
        let b = watchdog(10, "accept", listener.accept()).await.unwrap();
        let ((x, _), (y, backup_acks)) = duplex(1 << 16);
        let l = listener.clone();
        tokio::spawn(async move { l.handle_pipe(y, PipeHint::default()).await });
        let backup = rb
            .test_begin_join(x, &PipeOptions::default().with_send_standby(true))
            .unwrap();
        watchdog(10, "backup attached", backup.wait_attached())
            .await
            .unwrap();

        let ((x, _), (y, _)) = duplex(1 << 20);
        let (a, ra) = connect(x, y, config(false), config(false)).await;
        let (mut aw, _ar) = a.open_bi(None).await.unwrap();
        aw.pin_id().unwrap();
        let inbound = watchdog(10, "R accepts", ra.accept_bi()).await.unwrap();
        let outbound = rb.open_bi(None).await.unwrap();
        outbound.0.pin_id().unwrap();
        let (mut bw, mut br) = watchdog(10, "B accepts", b.accept_bi()).await.unwrap();
        let log = Log::default();
        let relay = spawn_splice(
            inbound,
            outbound,
            options(|o| {
                o.progress = Some(log.sink());
            }),
        );

        // Send the prefix on pipe 0 and withhold its ACK on both pipes so
        // the sender still has the delivered DATA to reinject after the cut.
        primary_acks.stall(true);
        backup_acks.stall(true);
        aw.write_all(&PREFIX).await.unwrap();
        assert_eq!(read_exact(&mut br, PREFIX.len()).await, PREFIX);
        let before_cut = rb.stats();
        assert!(before_cut.send.bytes_retained >= PREFIX.len() as u64);
        assert_eq!(rb.diagnostics().bytes_reinjected, 0);
        cut.fail();
        assert!(
            watchdog(10, "primary failed", primary.closed())
                .await
                .is_err()
        );

        // The backup sends the retained prefix before new DATA. Keep its
        // return path stalled until B has observed the replay.
        aw.write_all(&[5]).await.unwrap();
        assert_eq!(read_exact(&mut br, 1).await, [5]);
        assert_eq!(b.diagnostics().bytes_duplicate, PREFIX.len() as u64);
        assert!(
            rb.diagnostics().bytes_reinjected >= PREFIX.len() as u64,
            "the outbound session reinjected the prefix"
        );
        backup_acks.stall(false);

        let writer = tokio::spawn(async move {
            aw.write_all(&vec![5; LEN - PREFIX.len() - 1])
                .await
                .unwrap();
            aw.finish().unwrap();
            aw
        });
        let mut got = PREFIX.len() + 1;
        while let Some(c) = watchdog(30, "B reads", br.read_chunk(1 << 16))
            .await
            .unwrap()
        {
            assert!(c.iter().all(|&byte| byte == 5));
            got += c.len();
        }
        assert_eq!(got, LEN);
        let _aw = watchdog(10, "writer", writer).await.unwrap();
        bw.finish().unwrap();
        let r = watchdog(10, "relay", relay).await.unwrap();
        assert_eq!(r.a_to_b.bytes, LEN as u64);
        log.check(SpliceRoute::AtoB, &r.a_to_b);
    });
}

/// P-ORDER (FIN), P-FINAL-BEFORE-RETURN on the controlled relay: calls of a
/// direction are delivered one at a time in issue order with monotonic
/// totals; a direction ended by FIN issues its final notification at the
/// end of the relay, after its `DirectionFinished`; both finals, equal to
/// the result, are delivered before the controlled future returns.
#[test]
fn p_order_fin_and_final_before_return_in_the_controlled_relay() {
    paused(async {
        let hop = Hop::new(true).await;
        let ((mut a, mut ar), ra, rb, (mut bw, mut b)) = hop.legs().await;
        let order = Arc::new(Mutex::new(Vec::new()));
        let log = Log::default();
        let inside = Arc::new(AtomicUsize::new(0));
        let mut opts = ControlledSpliceOptions::default();
        let (o, l, n) = (order.clone(), log.0.clone(), inside.clone());
        opts.forwarding.progress = Some(SpliceProgressSink::new(move |p: SpliceProgress| {
            assert_eq!(n.fetch_add(1, Ordering::SeqCst), 0, "one call at a time");
            if p.is_final {
                o.lock().unwrap().push(format!("final {:?}", p.route));
            }
            l.lock().unwrap().push(p);
            n.fetch_sub(1, Ordering::SeqCst);
        }));
        let o = order.clone();
        opts.events = Some(SpliceEventSink::new(move |route, event| {
            if let SpliceEvent::DirectionFinished { .. } = event {
                o.lock().unwrap().push(format!("finished {route:?}"));
            }
        }));
        let (_control, run) = zmux::helpers::start_splice(ra, rb, opts).unwrap();
        let relay = tokio::spawn(run);
        for piece in [&b"one"[..], b"two", b"three"] {
            a.write_all(piece).await.unwrap();
            assert_eq!(read_exact(&mut b, piece.len()).await, piece);
        }
        bw.write_all(b"back").await.unwrap();
        assert_eq!(read_exact(&mut ar, 4).await, b"back");
        a.finish().unwrap();
        bw.finish().unwrap();
        let r = watchdog(10, "relay", relay).await.unwrap();
        assert_eq!(inside.load(Ordering::SeqCst), 0, "every call returned");
        assert_eq!((r.a_to_b.bytes, r.b_to_a.bytes), (11, 4));
        log.check(SpliceRoute::AtoB, &r.a_to_b);
        log.check(SpliceRoute::BtoA, &r.b_to_a);
        let a_to_b: Vec<u64> = log.of(SpliceRoute::AtoB).iter().map(|p| p.bytes).collect();
        assert_eq!(a_to_b, [3, 6, 11, 11], "issue order, no coalescing");
        let order = order.lock().unwrap();
        let i = |s: &str| order.iter().position(|e| e == s).expect(s);
        for route in ["AtoB", "BtoA"] {
            assert!(
                i(&format!("finished {route}")) < i(&format!("final {route}")),
                "{order:?}"
            );
        }
    });
}
