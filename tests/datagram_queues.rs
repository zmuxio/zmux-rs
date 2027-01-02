//! The datagram queue knobs:
//! each bounds its queue as configured, the oldest making
//! room. Bytes bound the queues, each entry costing its descriptor beside
//! its payload, and counts only when configured.

#![allow(
    clippy::many_single_char_names,
    reason = "short conventional names in scenario code"
)]

use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zmux::__private::frame::Dir;
use zmux::__private::session::{Config, Role, SessionCore};

#[path = "common/core_pair.rs"]
mod core_pair;

use core_pair::CorePair as Pair;

const SEND_COST: usize = SessionCore::DATAGRAM_COSTS.0;
const RECEIVE_COST: usize = SessionCore::DATAGRAM_COSTS.1;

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
    assert_eq!(p.a.diagnostics().memory.datagram_backing, 16 * 1024);
    p.a.poll_transmit(core_pair::P0, p.now, &mut p.out);
    let payload = p.out.chunks().find(|b| b.len() == 16 * 1024).unwrap();
    assert_ne!(payload.as_ptr(), original);
    assert!(payload.iter().all(|&b| b == 42));
}

#[test]
fn the_send_queue_keeps_the_newest() {
    let mut p = pair(
        config(|c| c.datagram.send_queue = NonZeroUsize::new(2)),
        config(|_| {}),
    );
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
    assert_eq!(p.a.stats().datagrams.dropped_sending, 1);
}

#[test]
fn the_receive_queue_keeps_the_newest() {
    let mut p = pair(
        config(|_| {}),
        config(|c| c.datagram.receive_queue = NonZeroUsize::new(2)),
    );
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
    assert_eq!(p.b.stats().datagrams.dropped_receiving, 1);
}

#[test]
fn the_stream_queue_keeps_the_newest() {
    let mut p = pair(
        config(|_| {}),
        config(|c| c.datagram.stream_queue = NonZeroUsize::new(2)),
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
    assert_eq!(p.b.stats().datagrams.dropped_receiving, 1);
}

/// The defaults set no count: a burst of small datagrams gets through whole,
/// for a stream and for the session.
#[test]
fn a_burst_of_small_datagrams_fits_the_defaults() {
    let mut p = pair(config(|_| {}), config(|_| {}));
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"x").unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().expect("opened");
    let options = zmux::DatagramSendOptions::default();
    for i in 0..128u8 {
        let data = Bytes::from(vec![i; 500]);
        p.a.try_send_datagram(data.clone(), options, true, p.now)
            .unwrap();
        p.a.try_send_stream_datagram(k, 0, data, options, true, p.now)
            .unwrap();
    }
    assert!(!p.a.datagram_queue_full());
    p.pump();
    let want: Vec<_> = (0..128u8).map(|i| Bytes::from(vec![i; 500])).collect();
    assert_eq!(received(&mut p.b, p.now), want);
    let got: Vec<_> = std::iter::from_fn(|| p.b.recv_stream_datagram(s, p.now).unwrap())
        .map(|(_, data)| data)
        .collect();
    assert_eq!(got, want);
    assert_eq!(p.a.stats().datagrams.dropped_sending, 0);
    assert_eq!(p.b.stats().datagrams.dropped_receiving, 0);
}

/// Empty datagrams pay for their descriptors, on either side.
#[test]
fn empty_datagrams_are_bounded_by_the_bytes() {
    for sending in [true, false] {
        let mut p = pair(
            config(|c| {
                if sending {
                    c.datagram.send_bytes = NonZeroUsize::new(10 * SEND_COST).unwrap();
                }
            }),
            config(|c| {
                if !sending {
                    c.datagram.receive_bytes = 10 * RECEIVE_COST;
                }
            }),
        );
        for _ in 0..25 {
            let options = zmux::DatagramSendOptions::default();
            p.a.try_send_datagram(Bytes::new(), options, true, p.now)
                .unwrap();
        }
        p.pump();
        assert_eq!(received(&mut p.b, p.now).len(), 10);
        let dropped = if sending {
            p.a.stats().datagrams.dropped_sending
        } else {
            p.b.stats().datagrams.dropped_receiving
        };
        assert_eq!(dropped, 15);
    }
}

/// `Some(0)` stream bytes is the default 512 KiB, on either side.
#[test]
fn the_stream_bytes_zero_is_the_default() {
    let set = |c: &mut Config| {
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
    let entry = 1000 + SEND_COST.max(RECEIVE_COST);
    assert_eq!(got, 512 * 1024 / entry);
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
    assert_eq!(p.b.stats().datagrams.dropped_receiving, 2);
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
    (got, p.b.stats().datagrams.dropped_receiving)
}

/// A stream's datagram queue is bounded by its own bytes, the oldest making
/// room, each drop counted; unlimited bytes leave the session limit in force.
#[test]
fn the_stream_bytes_bound_each_stream_queue() {
    let kib4 = 4 * 1024;
    let (got, dropped) = to_an_unread_stream(
        config(|c| {
            c.datagram.stream_receive_bytes = Some(16 * 1024 + 4 * RECEIVE_COST);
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

    // The defaults keep them all.
    let (got, dropped) = to_an_unread_stream(config(|_| {}), 32, 9000);
    assert_eq!(got.len(), 32);
    assert_eq!(dropped, 0);
}

#[test]
fn zero_is_not_a_queue_size() {
    let zero = config(|c| c.datagram.receive_bytes = 0);
    assert!(SessionCore::new(zero, Role::Client, None, Instant::now()).is_err());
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
    assert_eq!(
        p.b.stream_stats(s)
            .unwrap()
            .receive
            .unwrap()
            .datagrams_received,
        2
    );
    assert_eq!(p.b.stats().datagrams.dropped_receiving, 0);
    p.b.release_recv(s);
    // The two queued ones went with the handle.
    assert_eq!(p.b.recv_stream_datagram(s, p.now).unwrap(), None);
    assert_eq!(p.b.stats().datagrams.dropped_receiving, 2);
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
    assert_eq!(p.b.stats().datagrams.dropped_receiving, 3);
    let st = p.b.stream_stats(s).unwrap();
    let receive = st.receive.unwrap();
    assert_eq!(receive.datagrams_dropped, 3);
    assert_eq!(receive.datagrams_received, 2, "the late one is not counted");
}

/// A stream queue read late drops by sojourn (CoDel), counted, and keeps
/// the datagram that arrived last.
#[test]
fn a_stream_queue_read_late_drops_by_sojourn() {
    let mut p = pair(
        config(|_| {}),
        config(|c| {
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
    let dropped = p.b.stats().datagrams.dropped_receiving;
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
    assert_eq!(
        p.b.stream_stats(s)
            .unwrap()
            .receive
            .unwrap()
            .datagram_bytes_read,
        3
    );
    p.b.release(s);
    assert!(p.b.stream_stats(s).is_none());
}

/// Every datagram taken ends as sent or dropped, for one reason, and every
/// one received as read or dropped.
#[test]
fn every_datagram_is_accounted_for_once() {
    let mut p = pair(
        config(|c| c.datagram.send_queue = NonZeroUsize::new(4)),
        config(|c| c.datagram.receive_queue = NonZeroUsize::new(3)),
    );
    let late = zmux::DatagramSendOptions {
        deadline: Some(zmux::DatagramDeadline::At(p.now + Duration::from_millis(1))),
        ..Default::default()
    };
    let mut offered = 0;
    let mut offer = |p: &mut Pair, options| {
        let data = Bytes::from(vec![0; 10]);
        p.a.try_send_datagram(data, options, true, p.now).unwrap();
        offered += 1;
    };
    // Two make room for newer ones, and those that stay wait past the deadline.
    for _ in 0..6 {
        offer(&mut p, late);
    }
    p.now += Duration::from_millis(2);
    p.pump();
    for _ in 0..4 {
        offer(&mut p, zmux::DatagramSendOptions::default());
    }
    p.pump();

    let sender = p.a.stats().datagrams;
    let drops = p.a.diagnostics().datagrams.send_drops;
    assert_eq!((drops.queue_overflow, drops.deadline), (2, 4));
    assert_eq!(sender.dropped_sending, drops.total());
    assert_eq!(sender.sent + sender.dropped_sending, offered);

    let read = received(&mut p.b, p.now).len() as u64;
    let receiver = p.b.stats().datagrams;
    let drops = p.b.diagnostics().datagrams.receive_drops;
    assert_eq!(receiver.dropped_receiving, drops.total());
    assert_eq!(read + receiver.dropped_receiving, sender.sent);
    assert_eq!(receiver.bytes_read, 10 * read);
}
