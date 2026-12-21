//! The datagram queue knobs:
//! each bounds its queue as configured, the oldest making
//! room; zero is the default for the per-stream bounds and not a
//! configuration for the others.

#![allow(
    clippy::many_single_char_names,
    reason = "short conventional names in scenario code"
)]

use std::time::{Duration, Instant};

use bytes::Bytes;
use zmux::__private::frame::Dir;
use zmux::__private::session::{Config, Role, SessionCore};

#[path = "common/core_pair.rs"]
mod core_pair;

use core_pair::CorePair as Pair;

fn config(f: impl FnOnce(&mut Config)) -> Config {
    let mut c = Config::default();
    c.enable_datagrams = true;
    f(&mut c);
    c
}

fn pair(a: Config, b: Config) -> Pair {
    let mut p = Pair::attached(a, b);
    p.pump();
    assert!(p.a.is_established() && p.b.is_established());
    p
}

fn received(core: &mut SessionCore, now: Instant) -> Vec<Bytes> {
    std::iter::from_fn(|| core.recv_datagram(now).unwrap()).collect()
}

#[test]
fn a_datagram_from_opaque_bytes_uses_a_funded_private_root() {
    let mut p = pair(config(|_| {}), config(|_| {}));
    // The view cannot prove its backing capacity. Keeping it would pin
    // the entire allocation while charging only the visible prefix.
    let storage = Bytes::from(vec![42; 128 * 1024]);
    let body = storage.slice(..16 * 1024);
    let original = body.as_ptr();
    p.a.try_send_datagram(body, zmux::DatagramSendOptions::default(), true, p.now)
        .unwrap();
    assert!(storage.is_unique());
    assert_eq!(p.a.stats().memory.datagram_backing, 16 * 1024);
    p.a.poll_transmit(core_pair::P0, p.now, &mut p.out);
    let payload = p.out.chunks().find(|b| b.len() == 16 * 1024).unwrap();
    assert_ne!(payload.as_ptr(), original);
    assert!(payload.iter().all(|&b| b == 42));
}

#[test]
fn the_send_queue_keeps_the_newest() {
    let mut p = pair(config(|c| c.datagram.send_queue = 2), config(|_| {}));
    for i in 0..3u8 {
        p.a.try_send_datagram(
            Bytes::from(vec![i]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
    }
    assert!(p.a.datagram_queue_full());
    p.pump();
    assert_eq!(
        received(&mut p.b, p.now),
        [Bytes::from(vec![1]), Bytes::from(vec![2])]
    );
    assert_eq!(p.a.stats().datagrams_dropped_send, 1);
}

#[test]
fn the_receive_queue_keeps_the_newest() {
    let mut p = pair(config(|_| {}), config(|c| c.datagram.receive_queue = 2));
    for i in 0..3u8 {
        p.a.try_send_datagram(
            Bytes::from(vec![i]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
    }
    p.pump();
    assert_eq!(
        received(&mut p.b, p.now),
        [Bytes::from(vec![1]), Bytes::from(vec![2])]
    );
    assert_eq!(p.b.stats().datagrams_dropped_recv, 1);
}

#[test]
fn the_stream_queue_keeps_the_newest() {
    let mut p = pair(
        config(|_| {}),
        config(|c| c.datagram.stream_queue = Some(2)),
    );
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"x").unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().expect("opened");
    for i in 0..3u8 {
        p.a.try_send_stream_datagram(
            k,
            0,
            Bytes::from(vec![i]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
    }
    p.pump();
    let got: Vec<_> = std::iter::from_fn(|| p.b.recv_stream_datagram(s, p.now).unwrap()).collect();
    assert_eq!(got, [(0, Bytes::from(vec![1])), (0, Bytes::from(vec![2]))]);
    assert_eq!(p.b.stats().datagrams_dropped_recv, 1);
}

/// `Some(0)` is the default bound of 32 entries; `None` sets no per-stream
/// bound, on either side.
#[test]
fn the_stream_queue_default_and_unbounded() {
    for (bound, kept) in [(Some(0), 32), (None, 40)] {
        let set = |c: &mut Config| c.datagram.stream_queue = bound;
        let mut p = pair(config(set), config(set));
        let k = p.a.open(Dir::Bidi).unwrap();
        p.a.write(k, b"x").unwrap();
        p.pump();
        let s = p.b.accept(Dir::Bidi).unwrap().expect("opened");
        for i in 0..40u8 {
            p.a.try_send_stream_datagram(
                k,
                0,
                Bytes::from(vec![i]),
                zmux::DatagramSendOptions::default(),
                true,
                p.now,
            )
            .unwrap();
        }
        p.pump();
        let got = std::iter::from_fn(|| p.b.recv_stream_datagram(s, p.now).unwrap()).count();
        assert_eq!(got, kept, "{bound:?}");
    }
}

/// `Some(0)` stream bytes is the default 512 KiB, on either side.
#[test]
fn the_stream_bytes_zero_is_the_default() {
    let set = |c: &mut Config| {
        c.datagram.stream_queue = None;
        c.datagram.send_queue = 1000;
        c.datagram.stream_receive_bytes = Some(0);
    };
    let mut p = pair(config(set), config(set));
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"x").unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().expect("opened");
    for i in 0..600u16 {
        p.a.try_send_stream_datagram(
            k,
            0,
            Bytes::from(vec![i.to_le_bytes()[0]; 1000]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
    }
    p.pump();
    let got = std::iter::from_fn(|| p.b.recv_stream_datagram(s, p.now).unwrap()).count();
    // 524 datagrams of 1000 bytes fit 512 KiB; 525 do not.
    assert_eq!(got, 524);
}

#[test]
fn the_receive_bytes_bound_the_session_queue() {
    let mut p = pair(config(|_| {}), config(|c| c.datagram.receive_bytes = 100));
    for i in 0..3u8 {
        p.a.try_send_datagram(
            Bytes::from(vec![i; 60]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
    }
    p.pump();
    assert_eq!(received(&mut p.b, p.now), [Bytes::from(vec![2; 60])]);
    assert_eq!(p.b.stats().datagrams_dropped_recv, 2);
}

/// `n` datagrams of `len` bytes from A to a stream B opened and never reads;
/// returns what B's stream then holds and B's session drops.
fn to_an_unread_stream(b: Config, n: u8, len: usize) -> (Vec<(u64, Bytes)>, u64) {
    let mut p = pair(config(|_| {}), b);
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"x").unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().expect("opened");
    for i in 0..n {
        p.a.try_send_stream_datagram(
            k,
            0,
            Bytes::from(vec![i; len]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
    }
    p.pump();
    // Mix both queue types within the same session budget.
    let whole = p.b.config().datagram.receive_bytes.min(1000);
    p.a.try_send_datagram(
        Bytes::from(vec![0xee; whole]),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    p.pump();
    assert_eq!(received(&mut p.b, p.now), [Bytes::from(vec![0xee; whole])]);
    let got = std::iter::from_fn(|| p.b.recv_stream_datagram(s, p.now).unwrap()).collect();
    (got, p.b.stats().datagrams_dropped_recv)
}

/// A stream's datagram queue is bounded by its own bytes as well as
/// its count, the oldest making room, each drop counted; unlimited bytes
/// leave the count and session limit in force.
#[test]
fn the_stream_bytes_bound_each_stream_queue() {
    let kib4 = 4 * 1024;
    let (got, dropped) = to_an_unread_stream(
        config(|c| {
            c.datagram.stream_receive_bytes = Some(16 * 1024);
            c.datagram.receive_bytes = 64 * 1024;
        }),
        10,
        kib4,
    );
    let want: Vec<_> = (6..10u8).map(|i| (0, Bytes::from(vec![i; kib4]))).collect();
    assert_eq!(got, want);
    assert_eq!(dropped, 6);

    let (got, dropped) = to_an_unread_stream(
        config(|c| {
            c.datagram.stream_receive_bytes = None;
            c.datagram.receive_bytes = 64 * 1024;
        }),
        10,
        kib4,
    );
    assert_eq!(got.len(), 10);
    assert_eq!(dropped, 0);

    // A datagram larger than the bound alone is kept alone.
    let (got, dropped) = to_an_unread_stream(
        config(|c| c.datagram.stream_receive_bytes = Some(1000)),
        2,
        1500,
    );
    assert_eq!(got, [(0, Bytes::from(vec![1; 1500]))]);
    assert_eq!(dropped, 1);

    // The defaults keep 32 datagrams of 9000 bytes.
    let (got, dropped) = to_an_unread_stream(config(|_| {}), 32, 9000);
    assert_eq!(got.len(), 32);
    assert_eq!(dropped, 0);
}

#[test]
fn zero_is_not_a_queue_size() {
    let sets: [fn(&mut Config); 3] = [
        |c| c.datagram.send_queue = 0,
        |c| c.datagram.receive_queue = 0,
        |c| c.datagram.receive_bytes = 0,
    ];
    for set in sets {
        let r = SessionCore::new(config(set), Role::Client, None, Instant::now());
        assert!(r.is_err());
    }
}

/// Releasing the receiving handle of a stream drops what its datagram queue
/// holds, counted, and later datagrams for the stream are dropped on arrival
/// (the sending part may still be held) and not counted as received by the
/// stream.
#[test]
fn releasing_the_receiving_part_drops_the_streams_datagrams() {
    let mut p = pair(config(|_| {}), config(|_| {}));
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"x").unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().expect("opened");
    for i in 0..2u8 {
        p.a.try_send_stream_datagram(
            k,
            0,
            Bytes::from(vec![i]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
    }
    p.pump();
    assert_eq!(p.b.stream_stats(s).unwrap().datagrams_received, 2);
    assert_eq!(p.b.stats().datagrams_dropped_recv, 0);
    p.b.release_recv(s);
    // The two queued ones went with the handle.
    assert_eq!(p.b.recv_stream_datagram(s, p.now).unwrap(), None);
    assert_eq!(p.b.stats().datagrams_dropped_recv, 2);
    // A later one is dropped on arrival.
    p.a.try_send_stream_datagram(
        k,
        0,
        Bytes::from_static(b"late"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    p.pump();
    assert_eq!(p.b.recv_stream_datagram(s, p.now).unwrap(), None);
    assert_eq!(p.b.stats().datagrams_dropped_recv, 3);
    let st = p.b.stream_stats(s).unwrap();
    assert_eq!(st.datagrams_dropped_recv, 3);
    assert_eq!(st.datagrams_received, 2, "the late one is not counted");
}

/// A stream queue read late drops by sojourn (CoDel), counted, and keeps
/// the datagram that arrived last.
#[test]
fn a_stream_queue_read_late_drops_by_sojourn() {
    let mut p = pair(
        config(|_| {}),
        config(|c| {
            c.datagram.stream_queue = Some(1000);
            c.datagram.stream_receive_bytes = None;
        }),
    );
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"x").unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().expect("opened");
    for i in 0..100u8 {
        p.a.try_send_stream_datagram(
            k,
            0,
            Bytes::from(vec![i]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
        p.pump();
        p.now += Duration::from_millis(1);
    }
    p.now += Duration::from_millis(200);
    let mut got = Vec::new();
    while let Some((_, d)) = p.b.recv_stream_datagram(s, p.now).unwrap() {
        got.push(d[0]);
        p.now += Duration::from_millis(10);
    }
    let dropped = p.b.stats().datagrams_dropped_recv;
    assert!(
        !got.is_empty() && got.len() < 100,
        "delivered {}",
        got.len()
    );
    assert_eq!(dropped, 100 - got.len() as u64);
    assert_eq!(got.last(), Some(&99), "the last one is kept");
}

#[test]
fn ended_handles_keep_queued_datagrams() {
    let mut p = pair(config(|_| {}), config(|c| c.max_incoming_streams = 1));
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"a").unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().unwrap();
    p.a.try_send_stream_datagram(
        k,
        0,
        Bytes::from_static(b"old"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    p.pump();
    p.a.finish(k).unwrap();
    p.b.finish(s).unwrap();
    p.pump();
    assert_eq!(p.b.read(s, &mut [0]).unwrap(), Some((1, true)));
    p.pump();
    let next = p.a.open(Dir::Bidi).unwrap();
    p.a.write(next, b"b").unwrap();
    p.pump();
    let new = p.b.accept(Dir::Bidi).unwrap().unwrap();
    assert_eq!(p.b.recv_stream_datagram(new, p.now).unwrap(), None);
    assert_eq!(
        p.b.recv_stream_datagram(s, p.now).unwrap(),
        Some((0, Bytes::from_static(b"old")))
    );
    assert_eq!(p.b.stream_stats(s).unwrap().datagram_bytes_received, 3);
    p.b.release(s);
    assert!(p.b.stream_stats(s).is_none());
}
