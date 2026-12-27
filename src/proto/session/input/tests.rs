//! Receive-path regressions that need frames no compliant sender writes in
//! that order: they call the frame handlers of a multipath session
//! directly.

use std::time::{Duration, Instant};

use super::super::stream::{RecvPart, make_id};
use bytes::Bytes;

use super::super::{Backing, Config, PipeAuth, PipeId, Role, SessionCore, StreamKey, TransmitBuf};
use crate::proto::frame::{Dir, Stream};
use crate::proto::payload::WirePreamble;
use crate::proto::record::Framing;

/// The frame type handed to the handlers (only error details use it).
const TY: u64 = 0x08;

fn exhaust_budget(core: &mut SessionCore) {
    let domain = core.write_domain().unwrap();
    domain.set_limit(Some(domain.snapshot().used));
    core.tick(core.now);
}

fn config() -> Config {
    Config {
        multipath: crate::MultipathConfig {
            steady_attachments: 4,
            pipe_auth: PipeAuth {
                psk: Some(crate::JoinSecret::new(*b"0123456789abcdef0123456789abcdef")),
                ..Default::default()
            },
            ..Default::default()
        },
        timeouts: crate::TimeoutsConfig {
            max_idle_timeout: Some(Duration::from_secs(600)),
            ..Default::default()
        },
        max_incoming_uni_streams: crate::proto::session::UniCredit::Limit(4),
        ..Config::default()
    }
}

/// A multipath pair on pipe 0, established.
fn pair() -> (SessionCore, SessionCore, Instant) {
    pair_framed(Framing::ByteStream)
}

fn pair_framed(framing: Framing) -> (SessionCore, SessionCore, Instant) {
    pair_with_config(config(), framing, Instant::now())
}

fn pair_with_config(
    config: Config,
    framing: Framing,
    now: Instant,
) -> (SessionCore, SessionCore, Instant) {
    let mut a = SessionCore::new(config.clone(), Role::Client, None, now).unwrap();
    let mut b = SessionCore::new(config, Role::Server, None, now).unwrap();
    a.attach_pipe(PipeId(0), framing, now);
    b.attach_pipe(PipeId(0), framing, now);
    pump(&mut a, &mut b, now);
    assert!(a.is_multipath() && b.is_multipath());
    assert!(b.features.preamble);
    (a, b, now)
}

fn pump(a: &mut SessionCore, b: &mut SessionCore, now: Instant) {
    let mut out = TransmitBuf::default();
    let mut wire = Vec::new();
    loop {
        let mut progress = false;
        for dir in [true, false] {
            let (from, to) = if dir {
                (&mut *a, &mut *b)
            } else {
                (&mut *b, &mut *a)
            };
            while from.wants_write(PipeId(0)) {
                from.poll_transmit(PipeId(0), now, &mut out);
                if out.is_empty() {
                    break;
                }
                from.pipe_written(PipeId(0), out.stream_len(), now);
                wire.clear();
                out.copy_to_vec(&mut wire);
                if out.is_records() {
                    let mut offset = 0;
                    for &len in out.message_lens() {
                        let message = crate::proto::ReceivedRecord::copy_from_slice(
                            &wire[offset..offset + len],
                        );
                        to.receive_message(PipeId(0), message, now);
                        offset += len;
                    }
                } else {
                    to.receive(PipeId(0), &wire, now);
                }
                progress = true;
            }
        }
        while a.poll_event().is_some() {}
        while b.poll_event().is_some() {}
        if !progress {
            return;
        }
    }
}

/// A's first unidirectional stream, as B sees it.
const UNI: u64 = make_id(0, Dir::Uni, true);

fn stream(offset: u64, data: &[u8]) -> Stream<'_> {
    Stream {
        stream_id: UNI,
        offset,
        data,
        fin: false,
        explicit_offset: true,
        explicit_len: true,
    }
}

fn preamble() -> Vec<u8> {
    let p = WirePreamble {
        open_info: Some(b"open information"),
        ..WirePreamble::default()
    };
    let mut buf = vec![0; p.encoded_len(None)];
    let n = p.encode(None, &mut buf).unwrap();
    buf.truncate(n);
    buf
}

fn key(s: &SessionCore, id: u64) -> StreamKey {
    s.streams.key_of(id).expect("stream known")
}

/// A BLOCKED received after a credit update cannot qualify the old
/// limit for a sample, or count as a block at the next limit.
#[test]
fn credit_loop_uses_only_matching_blocks_known_at_send_time() {
    for (early, stale) in [(true, false), (false, false), (true, true)] {
        let (mut sender, mut recv, now) = pair();
        let send = sender.open(Dir::Uni).unwrap();
        sender.write(send, b"x").unwrap();
        pump(&mut sender, &mut recv, now);
        let key = key(&recv, UNI);
        let stream = recv.streams.recv(key).unwrap().limit;
        let session = recv.streams.recv_flow().limit_sent;
        let blocked = |core: &mut SessionCore| {
            let gap = u64::from(stale);
            core.on_stream_data_blocked(UNI, stream - gap, TY).unwrap();
            core.streams.data_blocked_received(session - gap);
        };
        if early {
            blocked(&mut recv);
        }
        recv.streams.recv_mut(key).unwrap().limit = stream + 1;
        recv.streams.autotune_sent_stream(key, stream, now);
        recv.streams.max_data_written(session + 1, now);
        if !early {
            blocked(&mut recv);
        }
        let delay = Duration::from_millis(5);
        let used = recv.streams.recv_flow().used;
        recv.streams.count_received(session + 1 - used);
        let samples = recv
            .streams
            .autotune_data(key, stream + 1, now + delay, (None, None), None);
        assert_eq!(samples, [(early && !stale).then_some(delay); 2]);
    }
}

#[test]
fn gap_fill_contributes_pipe_rtt_without_advancing_the_rate_interval() {
    let (_, mut recv, now) = pair();
    let ms = Duration::from_millis;
    // Model the RTT observed on each arrival using the test pipe.
    recv.set_pipe_carrier_rtt(PipeId(0), Some(ms(10)));
    recv.on_stream(stream(100, &[1; 100]), TY, now, None)
        .unwrap();
    let key = key(&recv, UNI);
    let check = |core: &SessionCore, rtt| {
        let stream = &core.streams.recv(key).unwrap().tuner;
        let session = &core.streams.recv_flow().tuner;
        for t in [stream, session] {
            assert_eq!(t.rtt_seen(), Some(rtt));
            assert_eq!(t.rate(), None);
            assert_eq!(t.loop_rtt(), None);
        }
    };
    check(&recv, ms(10));
    // The slower arrival is below the high-water mark. Enough time has
    // passed for an erroneous rate update to produce a zero sample.
    recv.set_pipe_carrier_rtt(PipeId(0), Some(ms(60)));
    recv.on_stream(stream(50, &[2; 50]), TY, now + ms(55), None)
        .unwrap();
    check(&recv, ms(60));
    recv.set_pipe_carrier_rtt(PipeId(0), Some(ms(100)));
    recv.on_stream(stream(50, &[2; 50]), TY, now + ms(120), None)
        .unwrap();
    check(&recv, ms(60));
}

#[test]
fn owned_message_keeps_the_carrier_allocation_until_the_last_view() {
    let (_, mut recv, now) = pair_framed(Framing::Records);
    let mut payload = preamble();
    let expected = [42; 5000];
    payload.extend_from_slice(&expected);
    let frame = crate::proto::frame::Frame::Stream(stream(0, &payload));
    let mut record = vec![0; frame.encoded_len()];
    frame.encode(&mut record).unwrap();
    let allocation = record[record.len() - expected.len()..].as_ptr();
    recv.receive_message(
        PipeId(0),
        crate::proto::ReceivedRecord::from_vec(record),
        now,
    );
    let (chunk, _) = recv
        .read_chunk(key(&recv, UNI), expected.len())
        .unwrap()
        .unwrap();
    assert_eq!(chunk.as_ptr(), allocation);
    drop(recv);
    assert_eq!(chunk.as_ref(), expected);
}

#[test]
fn nested_record_keeps_the_outer_receive_backing() {
    let (_, mut outer, now) = pair();
    let (_, mut inner, _) = pair();
    let expected = [42; 5000];
    let mut inner_payload = preamble();
    inner_payload.extend_from_slice(&expected);
    let mut outer_payload = preamble();
    append_stream_record(&mut outer_payload, &inner_payload);
    let mut wire = Vec::new();
    append_stream_record(&mut wire, &outer_payload);
    let mut buffer = crate::adapter::ChunkBuffer::with_capacity(wire.capacity() * 2);
    buffer.extend_from_slice(&wire);
    let wire = buffer.publish();
    let backing = wire.backing;
    let original = wire.slice(wire.len() - expected.len()..);

    assert!(backing.size > wire.len());
    assert_eq!(outer.receive_shared(PipeId(0), &wire, now), wire.len());
    let (record, _) = outer
        .read_segment(key(&outer, UNI), usize::MAX)
        .unwrap()
        .unwrap();
    inner.receive_segment(PipeId(0).into(), &record, now);
    let (data, _) = inner
        .read_segment(key(&inner, UNI), usize::MAX)
        .unwrap()
        .unwrap();
    assert_eq!(data.backing, backing);
    assert_eq!(data.bytes.as_ptr(), original.as_ptr());
    drop((wire, record, outer, inner));
    assert_eq!(data.bytes.as_ref(), expected);
}

fn append_stream_record(wire: &mut Vec<u8>, data: &[u8]) {
    let frame = crate::proto::frame::Frame::Stream(stream(0, data));
    let len = frame.encoded_len();
    let at = wire.len();
    let size = crate::proto::record::size_len(len as u64);
    wire.resize(at + size + len, 0);
    crate::proto::record::encode_size(len as u64, &mut wire[at..]).unwrap();
    frame.encode(&mut wire[at + size..]).unwrap();
}

#[test]
fn a_shared_receive_root_is_charged_once_and_released_when_sparse() {
    const LEN: usize = 5000;
    let (_, mut recv, now) = pair_framed(Framing::Records);
    let mut payload = preamble();
    payload.resize(payload.len() + LEN, 42);
    let frame = |stream_id| {
        crate::proto::frame::Frame::Stream(Stream {
            stream_id,
            ..stream(0, &payload)
        })
    };
    let next = make_id(1, Dir::Uni, true);
    let first_len = frame(UNI).encoded_len();
    let mut record = vec![0; first_len + frame(next).encoded_len()];
    frame(UNI).encode(&mut record[..first_len]).unwrap();
    frame(next).encode(&mut record[first_len..]).unwrap();
    let capacity = record.capacity();
    recv.receive_message(
        PipeId(0),
        crate::proto::ReceivedRecord::from_vec(record),
        now,
    );
    assert_eq!(recv.receive_root_capacity(), capacity);

    // At its budget the receive memory gives up a sparse root.
    exhaust_budget(&mut recv);
    let mut sink = [0; LEN];
    assert_eq!(
        recv.read(key(&recv, UNI), &mut sink).unwrap().unwrap().0,
        LEN
    );
    // Compaction gives the remaining view an exact-sized root.
    assert_eq!(recv.receive_root_capacity(), LEN);
    assert_eq!(
        recv.read(key(&recv, next), &mut sink).unwrap().unwrap().0,
        LEN
    );
    assert_eq!(sink, [42; LEN]);
}

/// Bytes of a frame that arrived before the preamble and overlap it leave
/// the buffers when the preamble is parsed:
/// the session's and the stream's buffered counts both drop to 0, and the
/// session credit released covers every byte consumed, the overlap
/// included.
#[test]
fn preamble_overlap_leaves_the_buffers() {
    let (_a, mut b, now) = pair();
    let released = b.streams.recv_flow().released;
    let pre = preamble();
    let p = pre.len();
    let mut data = pre[3..].to_vec();
    data.extend_from_slice(&[7; 100]);
    b.on_stream(stream(3, &data), TY, now, None).unwrap();
    assert_eq!(b.streams.recv_flow().buffered, (p - 3 + 100) as u64);
    b.on_stream(stream(0, &pre), TY, now, None).unwrap();
    let k = key(&b, UNI);
    let mut sink = [0u8; 256];
    let (n, _) = b.read(k, &mut sink).unwrap().expect("data");
    assert_eq!(n, 100);
    assert_eq!(&sink[..n], &[7; 100]);
    assert_eq!(
        b.streams.recv_flow().buffered,
        0,
        "preamble bytes still counted"
    );
    assert_eq!(b.stream_stats(k).unwrap().recv_buffered, 0);
    assert_eq!(
        b.streams.recv_flow().released - released,
        (p + 100) as u64,
        "credit of consumed bytes not released"
    );
}

/// Ranges beyond a gap merge as data arrives: a
/// frame adjacent to a range extends it and one that fills a gap joins two,
/// so the bookkeeping follows the gaps, not the frames, and inserts cost
/// O(log n). Nothing is charged: the list of chargeable frames is closed, and a sender spreading
/// small frames over pipes of different delays legitimately leaves many small gaps.
#[test]
fn ranges_beyond_a_gap_merge() {
    let (_a, mut b, now) = pair();
    // Adjacent frames extend one range.
    for off in 2000..2200 {
        b.on_stream(stream(off, &[1]), TY, now, None).unwrap();
    }
    // A frame that fills the gap between two ranges joins them.
    b.on_stream(stream(1000, &[1; 500]), TY, now, None).unwrap();
    b.on_stream(stream(1500, &[1; 500]), TY, now, None).unwrap();
    let r = b.streams.get(key(&b, UNI)).unwrap().recv.as_ref().unwrap();
    assert_eq!(r.buf.gaps(&b.receive), 1);
    assert_eq!(r.held() - r.buf.len() as u64, 1200);
    let tokens = b.budget.tokens();
    // Small ranges at alternating offsets: held, never charged.
    for i in 0..10_000u64 {
        b.on_stream(stream(150_000 + 2 * i, &[3]), TY, now, None)
            .unwrap();
    }
    assert_eq!(b.budget.tokens(), tokens);
    // Filling the gaps joins them all.
    for i in 0..10_000u64 {
        b.on_stream(stream(150_001 + 2 * i, &[3]), TY, now, None)
            .unwrap();
    }
    let r = b.streams.get(key(&b, UNI)).unwrap().recv.as_ref().unwrap();
    assert_eq!(r.buf.gaps(&b.receive), 2);
}

/// Bytes beyond a gap release session credit when they arrive; the gap
/// releases nothing before its own bytes arrive.
#[test]
fn gap_bytes_release_no_credit_before_they_arrive() {
    let (_a, mut b, now) = pair();
    let released = b.streams.recv_flow().released;
    b.on_stream(stream(100_000, &[5; 1000]), TY, now, None)
        .unwrap();
    assert_eq!(b.streams.recv_flow().released - released, 1000);
    b.on_stream(stream(50_000, &[5; 1000]), TY, now, None)
        .unwrap();
    assert_eq!(b.streams.recv_flow().released - released, 2000);
}

/// `bytes_received` counts distinct application bytes and never
/// decreases, also when a reset drops held data.
#[test]
fn bytes_received_is_distinct_and_monotonic() {
    let (_a, mut b, now) = pair();
    let pre = preamble();
    let p = pre.len() as u64;
    b.on_stream(stream(p + 100, &[1; 100]), TY, now, None)
        .unwrap();
    let k = key(&b, UNI);
    let got = |b: &SessionCore| b.stream_stats(k).unwrap().bytes_received;
    assert_eq!(got(&b), 0, "no application bytes before the preamble");
    b.on_stream(stream(0, &pre), TY, now, None).unwrap();
    assert_eq!(got(&b), 100);
    b.on_stream(stream(p + 150, &[1; 100]), TY, now, None)
        .unwrap();
    assert_eq!(got(&b), 150, "duplicates count once");
    // RESET_STREAM_AT below the held data drops it unread.
    b.on_reset(UNI, 9, p + 400, Some(p + 50), TY, now).unwrap();
    assert_eq!(got(&b), 150);
}

/// A receiving buffer that empties gives up a large capacity.
#[test]
fn drained_receive_buffers_release_their_capacity() {
    let (_a, mut b, now) = pair();
    let pre = preamble();
    let mut data = pre.clone();
    let size = 128 * 1024;
    data.extend_from_slice(&vec![4; size]);
    b.on_stream(stream(0, &data), TY, now, None).unwrap();
    let k = key(&b, UNI);
    let mut sink = vec![0u8; size];
    let (n, _) = b.read(k, &mut sink).unwrap().expect("data");
    assert_eq!(n, size);
    assert_eq!(b.receive_root_capacity(), 0);
}

/// A local stream's receiving part leaves the buffer cap's `n_local`
/// when it is terminal, before the stream is discarded.
#[allow(
    clippy::many_single_char_names,
    reason = "a and b the two sessions, s and k a stream"
)]
#[test]
fn local_receiving_parts_leave_the_cap_when_terminal() {
    let (mut a, mut b, now) = pair();
    let s = a.open(Dir::Bidi).unwrap();
    assert_eq!(
        a.streams.local_recv_window(),
        a.streams.recv(s).unwrap().window
    );
    a.write(s, b"request").unwrap();
    pump(&mut a, &mut b, now);
    let r = b.accept(Dir::Bidi).unwrap().expect("stream");
    b.write(r, b"response").unwrap();
    b.finish(r).unwrap();
    pump(&mut a, &mut b, now);
    let mut sink = [0u8; 64];
    let mut fin = false;
    while !fin {
        let (_, f) = a.read(s, &mut sink).unwrap().expect("data");
        fin = f;
    }
    // The sending part is still open: the stream is not discarded.
    assert!(a.streams.get(s).is_some());
    assert_eq!(a.streams.local_recv_window(), 0);
}

/// Received data references the read buffers it arrived in within the
/// session's bound: pieces that are the only
/// data of buffers the reads moved on from are copied out, so that the
/// retired buffers kept alive stay within twice the bytes referenced; a
/// reader that leaves a rest of each buffer of a bulk transfer keeps every
/// piece referenced.
#[allow(
    clippy::many_single_char_names,
    reason = "a and b the two sessions, s and k a stream"
)]
#[test]
fn retired_read_buffers_stay_within_twice_the_referenced_bytes() {
    let (mut a, mut b, now) = pair();
    let s = a.open(Dir::Uni).unwrap();
    let mut out = TransmitBuf::default();
    let mut next = 1000;
    let mut now = now;
    // What A writes arrives in one fresh read buffer of 128 KiB.
    let mut deliver = |a: &mut SessionCore, b: &mut SessionCore, data: &[u8]| {
        now += Duration::from_millis(10);
        a.handle_timeout(now);
        a.write(s, data).unwrap();
        let mut wire = Vec::new();
        while a.wants_write(PipeId(0)) {
            a.poll_transmit(PipeId(0), now, &mut out);
            if out.is_empty() {
                break;
            }
            a.pipe_written(PipeId(0), out.stream_len(), now);
            out.copy_to_vec(&mut wire);
        }
        next += 1;
        let backing = Backing {
            id: next,
            size: 128 * 1024,
        };
        let used = b.receive_buffer(PipeId(0), &Bytes::from(wire), backing, now);
        assert!(used > 0);
        while b.poll_event().is_some() {}
        // B's acknowledgements and credit.
        let mut back = Vec::new();
        while b.wants_write(PipeId(0)) {
            b.poll_transmit(PipeId(0), now, &mut out);
            if out.is_empty() {
                break;
            }
            b.pipe_written(PipeId(0), out.stream_len(), now);
            out.copy_to_vec(&mut back);
        }
        a.receive(PipeId(0), &back, now);
    };
    // Small pieces, one per buffer, unread.
    for round in 0..20 {
        deliver(&mut a, &mut b, &[1; 5000]);
        if round == 0 {
            // The stream exists; the receive memory is at its budget from now.
            exhaust_budget(&mut b);
        }
        let (retired, referenced) = b.recv_bound();
        assert!(
            retired <= 2 * referenced,
            "{retired} bytes of retired buffers for {referenced} referenced"
        );
    }
    let k = key(&b, UNI);
    let mut sink = vec![0u8; 1 << 20];
    while b.read(k, &mut sink).unwrap().is_some_and(|(n, _)| n > 0) {}
    // Bulk: 100 KiB per buffer, the reader leaves 10 KiB each time.
    let held =
        |b: &SessionCore| usize::try_from(b.streams.recv(k).map_or(0, RecvPart::held)).unwrap();
    let bulk = vec![2; 100 * 1024];
    for _ in 0..20 {
        deliver(&mut a, &mut b, &bulk);
        let n = held(&b).saturating_sub(10 * 1024);
        if n > 0 {
            b.read(k, &mut sink[..n]).unwrap().expect("data");
        }
        let unread = held(&b);
        assert_eq!(b.recv_bound().1, unread, "every unread byte referenced");
    }
}

/// A FIN-only frame needs no credit: in a
/// multipath session, a stream whose data used up its stream credit sends
/// its FIN at once when it is finished.
#[test]
fn fin_only_frames_go_without_credit() {
    let now = Instant::now();
    let mut small = config();
    small.windows.initial_stream_receive_window = 4096;
    small.windows.max_stream_receive_window = super::super::Cap::Fixed(4096);
    let mut a = SessionCore::new(config(), Role::Client, None, now).unwrap();
    let mut b = SessionCore::new(small, Role::Server, None, now).unwrap();
    a.attach_pipe(PipeId(0), Framing::ByteStream, now);
    b.attach_pipe(PipeId(0), Framing::ByteStream, now);
    pump(&mut a, &mut b, now);
    assert!(a.is_multipath());
    let s = a.open(Dir::Uni).unwrap();
    let mut now = now;
    // Exactly the stream's credit, in small writes.
    for _ in 0..1000 {
        let send = a.streams.send(s).unwrap();
        let left = send.max_data - send.offset - send.buf.len();
        if left == 0 && send.buf.is_empty() {
            break;
        }
        a.write(s, &vec![6; left.min(100) as usize]).unwrap();
        now += Duration::from_millis(5);
        a.handle_timeout(now);
        pump(&mut a, &mut b, now);
    }
    let send = a.streams.send(s).unwrap();
    assert!(
        send.offset == send.max_data && send.buf.is_empty(),
        "credit used up"
    );
    a.finish(s).unwrap();
    pump(&mut a, &mut b, now);
    let r = b.streams.recv(key(&b, UNI)).unwrap();
    assert_eq!(r.final_size, Some(r.received), "the FIN arrived");
}

/// A FIN-only frame needs no session credit: in a
/// multipath session whose credit is used up while another stream waits
/// for more, a finished stream's FIN still goes.
#[test]
fn fin_only_frames_go_without_session_credit() {
    let now = Instant::now();
    let mut small = config();
    small.windows.initial_connection_receive_window = 16 * 1024;
    small.windows.max_connection_receive_window = super::super::Cap::Fixed(16 * 1024);
    let mut a = SessionCore::new(config(), Role::Client, None, now).unwrap();
    let mut b = SessionCore::new(small, Role::Server, None, now).unwrap();
    a.attach_pipe(PipeId(0), Framing::ByteStream, now);
    b.attach_pipe(PipeId(0), Framing::ByteStream, now);
    pump(&mut a, &mut b, now);
    assert!(a.is_multipath());
    let mut out = TransmitBuf::default();
    let mut wire = Vec::new();
    // A's output reaches B; B's (its MAX_DATA) never reaches A.
    let mut deliver = |a: &mut SessionCore, b: &mut SessionCore| {
        while a.wants_write(PipeId(0)) {
            a.poll_transmit(PipeId(0), now, &mut out);
            if out.is_empty() {
                break;
            }
            a.pipe_written(PipeId(0), out.stream_len(), now);
            wire.clear();
            out.copy_to_vec(&mut wire);
            b.receive(PipeId(0), &wire, now);
        }
        while b.poll_event().is_some() {}
    };
    let s1 = a.open(Dir::Uni).unwrap();
    let s2 = a.open(Dir::Uni).unwrap();
    // Both open (their preambles sent).
    a.write(s1, &[1; 10]).unwrap();
    a.write(s2, &[2; 10]).unwrap();
    deliver(&mut a, &mut b);
    // s1 takes exactly the rest of the session credit.
    for _ in 0..1000 {
        let f = a.streams.send_flow();
        let left = f.max.saturating_sub(f.used + f.buffered);
        if left == 0 {
            break;
        }
        a.write(s1, &vec![1; left.min(16 * 1024) as usize]).unwrap();
        deliver(&mut a, &mut b);
    }
    let f = a.streams.send_flow();
    assert_eq!((f.used, f.buffered), (f.max, 0), "credit used up");
    // s2 waits for credit; s1 ends.
    a.write(s2, &[2; 1000]).unwrap();
    a.finish(s1).unwrap();
    deliver(&mut a, &mut b);
    assert!(a.streams.session_stalled());
    let r = b.streams.recv(key(&b, UNI)).unwrap();
    assert_eq!(r.final_size, Some(r.received), "s1's FIN arrived");
}

#[test]
fn pressure_at_input_entry_preserves_the_current_root_until_idle() {
    let (mut sender, mut receiver, now) = pair();
    let stream = sender.open(Dir::Uni).unwrap();
    sender.write(stream, b"abc").unwrap();
    let mut batch = TransmitBuf::default();
    sender.poll_transmit(PipeId(0), now, &mut batch);
    let mut wire = Vec::new();
    batch.copy_to_vec(&mut wire);
    let ledger = receiver.write_domain().unwrap().clone();
    ledger.set_limit(Some(ledger.snapshot().used));
    let root = Backing::new(wire.capacity());
    receiver.receive_buffer(PipeId(0), &Bytes::from(wire), root, now);
    assert_eq!(receiver.recv_bound(), (0, 3));
    let key = key(&receiver, UNI);
    receiver.read(key, &mut [0; 3]).unwrap();
    ledger.set_limit(None);
    receiver.tick(now);
    receiver.release_idle();
    assert_eq!(receiver.recv_refs.current.capacity(), 0);
}

/// Without memory pressure, and below the receive window, sparse retired
/// read buffers stay as they arrived: nothing is copied out of them.
#[test]
fn sparse_retired_buffers_are_not_compacted_without_pressure() {
    let (mut a, mut b, now) = pair();
    let s = a.open(Dir::Uni).unwrap();
    let mut out = TransmitBuf::default();
    let mut now = now;
    for next in 0..20 {
        now += Duration::from_millis(10);
        a.handle_timeout(now);
        a.write(s, &[1; 500]).unwrap();
        let mut wire = Vec::new();
        while a.wants_write(PipeId(0)) {
            a.poll_transmit(PipeId(0), now, &mut out);
            if out.is_empty() {
                break;
            }
            a.pipe_written(PipeId(0), out.stream_len(), now);
            out.copy_to_vec(&mut wire);
        }
        let backing = Backing {
            id: 5000 + next,
            size: 128 * 1024,
        };
        assert!(b.receive_buffer(PipeId(0), &Bytes::from(wire), backing, now) > 0);
        while b.poll_event().is_some() {}
    }
    let (retired, referenced) = b.recv_bound();
    assert!(
        retired > 2 * referenced,
        "{retired} bytes of retired buffers for {referenced} referenced stay put"
    );
    exhaust_budget(&mut b);
    let k = key(&b, UNI);
    let mut sink = [0u8; 1];
    b.read(k, &mut sink).unwrap();
    let (retired, referenced) = b.recv_bound();
    assert!(
        retired <= 2 * referenced,
        "pressure compacts: {retired} for {referenced}"
    );
}

/// The bound on retired read buffers is checked again when data is
/// consumed, not only when the reads move on: buffers shared by two streams,
/// one of which is read to its end
/// while nothing more arrives, are not kept alive by the other's halves
/// beyond twice the bytes still referenced.
#[test]
fn consumption_rechecks_the_read_buffer_bound() {
    let (mut a, mut b, now) = pair();
    let s1 = a.open(Dir::Uni).unwrap();
    let s2 = a.open(Dir::Uni).unwrap();
    let mut out = TransmitBuf::default();
    let (ones, twos) = (vec![1; 50 * 1024], vec![2; 50 * 1024]);
    let mut now = now;
    // 50 KiB of each stream arrive in one fresh read buffer of 128 KiB.
    for next in 0..8 {
        now += Duration::from_millis(10);
        a.handle_timeout(now);
        a.write(s1, &ones).unwrap();
        a.write(s2, &twos).unwrap();
        let mut wire = Vec::new();
        while a.wants_write(PipeId(0)) {
            a.poll_transmit(PipeId(0), now, &mut out);
            if out.is_empty() {
                break;
            }
            a.pipe_written(PipeId(0), out.stream_len(), now);
            out.copy_to_vec(&mut wire);
        }
        let backing = Backing {
            id: 2000 + next,
            size: 128 * 1024,
        };
        b.receive_buffer(PipeId(0), &Bytes::from(wire), backing, now);
        while b.poll_event().is_some() {}
        let mut back = Vec::new();
        while b.wants_write(PipeId(0)) {
            b.poll_transmit(PipeId(0), now, &mut out);
            if out.is_empty() {
                break;
            }
            b.pipe_written(PipeId(0), out.stream_len(), now);
            out.copy_to_vec(&mut back);
        }
        a.receive(PipeId(0), &back, now);
        if next == 0 {
            exhaust_budget(&mut b);
        }
    }
    // The first stream is read to its end; nothing more arrives.
    let k1 = key(&b, UNI);
    let mut sink = vec![0u8; 1 << 20];
    while b.read(k1, &mut sink).unwrap().is_some_and(|(n, _)| n > 0) {}
    let (retired, referenced) = b.recv_bound();
    assert!(
        retired <= 2 * referenced,
        "{retired} bytes of retired buffers for {referenced} referenced"
    );
}

#[test]
fn memory_pressure_ranking_counts_distinct_send_roots() {
    let (mut core, _, _) = pair();
    let key = core.open(Dir::Bidi).unwrap();
    let before = core.memory_usage();
    let data = crate::Chunk::from(vec![0; 1 << 20]);
    assert_eq!(core.write_chunk(key, data.slice(..1)), Ok(1));
    let held = core.memory_usage();
    assert!(held >= before + (1 << 20));
    assert_eq!(core.write_chunk(key, data.slice(1..2)), Ok(1));
    assert!(core.memory_usage() < held + (1 << 20));
}

#[test]
fn memory_loan_handoff_reuses_the_source_grant_until_last_view() {
    let (mut a, mut b, now) = pair();
    let key = a.open(Dir::Bidi).unwrap();
    a.write(key, &[1; 4096]).unwrap();
    pump(&mut a, &mut b, now);
    let peer = b.accept(Dir::Bidi).unwrap().unwrap();
    let (mut loan, _) = b.read_chunk(peer, 4096).unwrap().unwrap();
    let domain = b.write_domain().unwrap().clone();
    let used = domain.snapshot().used;
    assert!(loan.reserve(&domain, None));
    assert_eq!(domain.snapshot().used, used);
    drop(b);
    assert_eq!(
        domain.snapshot().used,
        crate::proto::receive::MAX_CLASS as u64
    );
    drop(loan);
    assert_eq!(domain.snapshot().used, 0);
}

#[test]
fn memory_demand_counts_only_bytes_of_a_blocked_writer() {
    let (mut core, _, _) = pair();
    let key = core.open(Dir::Bidi).unwrap();
    core.set_send_buffer(key, 16384).unwrap();
    let bytes = vec![0; 32768];
    assert_eq!(core.write(key, &bytes), Ok(16384));
    let demand = |core: &SessionCore| {
        let s = core.streams.send(key).unwrap();
        s.demand() - s.preamble_left as u64
    };
    assert_eq!(demand(&core), 16384);
    assert_eq!(core.write(key, &bytes[16384..]), Ok(0));
    assert_eq!(demand(&core), 32768);
    core.set_send_buffer(key, 32768).unwrap();
    assert_eq!(core.write(key, &bytes[16384..]), Ok(16384));
    assert_eq!(demand(&core), 32768);
}

#[cfg(all(feature = "tokio", not(loom)))]
#[test]
fn memory_capsules_share_the_session_packet_count() {
    let mut cfg = config();
    cfg.enable_datagrams = true;
    cfg.datagram.send_queue = 2;
    cfg.datagram.send_bytes = std::num::NonZeroUsize::new(256).unwrap();
    let mut core = SessionCore::new(cfg, Role::Client, None, Instant::now()).unwrap();
    let key = core.open(Dir::Bidi).unwrap();
    let data = Bytes::from_static(&[1; 128]);
    let enqueue = |core: &mut SessionCore, blocking| {
        core.queue_capsule(
            key,
            0,
            &data,
            None,
            (
                128,
                blocking,
                &mut crate::proto::memory::WritePlan::default(),
            ),
        )
    };
    enqueue(&mut core, true).unwrap();
    enqueue(&mut core, false).unwrap();
    assert!(!core.make_packet_room(None, 129, false));
    assert_eq!(
        core.dgram().held_send_bytes(),
        256,
        "refusal must not evict"
    );
    assert_eq!(core.dgram().stats.capsules_dropped_send.queue_overflow, 0);
    enqueue(&mut core, true).unwrap();
    assert_eq!(core.dgram().held_send_bytes(), 256);
    assert_eq!(core.dgram().held_send_items(), 2);
    enqueue(&mut core, false).unwrap();
    assert_eq!(core.dgram().held_send_bytes(), 384);
    assert!(!core.make_packet_room(None, 1, false));
    enqueue(&mut core, false).unwrap();
    assert_eq!(core.dgram().held_send_bytes(), 384);
    assert_eq!(core.dgram().stats.capsules_dropped_send.queue_overflow, 2);
    core.reset(key, crate::proto::VarInt::from_u32(0)).unwrap();
    assert_eq!(core.dgram().held_send_items(), 0);
}

#[test]
fn a_grant_evicted_during_limiter_work_is_refunded() {
    let now = Instant::now();
    let mut cfg = config();
    cfg.datagram.receive_bytes = 10;
    let mut c = SessionCore::new(cfg, Role::Server, None, now).unwrap();
    let d = c.dgram_mut();
    let order = d.index.push(super::Queue::Session, 10);
    d.unoffered.insert(order);
    d.held.insert(
        order,
        super::super::HeldDatagram {
            at: now,
            sequence: None,
            stream: None,
            data: crate::Chunk::from_static(&[1; 10]),
        },
    );
    let mut staged = Vec::new();
    c.take_received_datagrams(&mut staged);
    staged[0].set_granted(Some(10));
    assert!(c.datagram_arrived(None, None, crate::Chunk::from_static(&[2; 5])));
    assert_eq!(c.admit_datagrams(&mut staged), 10);
    assert_eq!(c.datagram_stats().receive_drops.queue_overflow, 1);
    assert_eq!(c.recv_datagram(now).unwrap().unwrap(), &[2; 5][..]);
    assert_eq!(c.dgram().index.total, 0);
}

#[test]
fn receive_total_bounds_all_unread_streams() {
    let mut cfg = config();
    cfg.enable_datagrams = true;
    let mut c = SessionCore::new(cfg, Role::Server, None, Instant::now()).unwrap();
    let mut keys = Vec::new();
    for _ in 0..120 {
        let key = c
            .streams
            .insert(super::stream::Stream::new(Dir::Bidi, true));
        keys.push(key);
        for context in 0..32 {
            c.queue_stream_datagram(key, context, crate::Chunk::from(vec![0; 16384]), None);
            assert!(c.dgram().index.total <= 1 << 20);
        }
    }
    assert_eq!(c.dgram().index.total, 1 << 20);
    assert_eq!(
        c.datagram_stats().receive_drops.queue_overflow,
        120 * 32 - 64
    );
    assert!(!c.datagram_arrived(None, None, crate::Chunk::from(vec![0; (1 << 20) + 1])));
    assert_eq!(c.dgram().index.total, 1 << 20);
    for key in keys {
        c.clear_stream_datagrams(key);
    }
    assert_eq!(c.dgram().index.total, 0);
}

#[test]
fn receive_total_breaks_ties_by_arrival_then_oldest_head() {
    let mut cfg = config();
    cfg.datagram.receive_bytes = 10;
    let mut c = SessionCore::new(cfg, Role::Server, None, Instant::now()).unwrap();
    let key = c
        .streams
        .insert(super::stream::Stream::new(Dir::Bidi, true));
    assert!(c.queue_stream_datagram(key, 0, crate::Chunk::from(vec![0; 3]), None));
    assert!(c.queue_stream_datagram(key, 1, crate::Chunk::from(vec![1; 2]), None));
    assert!(c.datagram_arrived(None, None, crate::Chunk::from(vec![2; 5])));
    assert!(c.hold_datagram(4, 0, None, crate::Chunk::from(vec![3; 1])));
    assert_eq!(c.dgram().index.total, 8);
    assert!(c.queue_stream_datagram(key, 2, crate::Chunk::from(vec![4; 3]), None));
    assert_eq!(c.dgram().index.total, 9);
    assert_eq!(c.recv_stream_datagram(key, c.now).unwrap().unwrap().0, 2);
    assert_eq!(c.datagram_stats().receive_drops.queue_overflow, 2);
}

#[test]
fn pipe_snapshot_keeps_epoch_and_distinguishes_missing_lane_positions() {
    let (mut a, _, now) = pair();
    let period = a.config.security.epoch_policy.period.unwrap();
    let initial = a.pipe_info(PipeId(0)).unwrap();
    assert_eq!(initial.epoch, Some(0));
    assert_eq!(initial.replace_by, now.checked_add(period * 2));
    assert!(
        initial.lanes.is_empty(),
        "unexpected lanes: {:?}",
        initial.lanes
    );
    assert!(a.pipe_info(PipeId(99)).is_none());

    let outbound = a.out_mut(0).unwrap();
    let sent_lane = outbound.request_lane();
    assert!(outbound.lane_attached(sent_lane, Framing::ByteStream));
    let inbound_lane = (1 << 40) + 7;
    a.inp_mut(0)
        .unwrap()
        .add_lane(inbound_lane, Framing::ByteStream, 65535, now, None)
        .unwrap();
    let snapshot = a.pipe_info(PipeId(0)).unwrap();
    let sent = &snapshot.lanes[1];
    assert_eq!(sent.lane.0, sent_lane);
    assert_eq!(
        (
            sent.position_sent,
            sent.position_acked,
            sent.position_received
        ),
        (Some(0), Some(0), None)
    );
    let received = &snapshot.lanes[2];
    assert_eq!(received.lane.0, inbound_lane);
    assert_eq!(
        (
            received.position_sent,
            received.position_acked,
            received.position_received
        ),
        (None, None, Some(0))
    );

    let outbound = a.out_mut(0).unwrap();
    let amount = 1 << 40;
    outbound.batch_sent(sent_lane, amount, amount, None, 0);
    let no_ack = super::super::lanes::lane_infos(Some(outbound), None, false);
    assert_eq!(no_ack[1].position_acked, None);
    let later = a.pipe_info(PipeId(0)).unwrap();
    assert_eq!(later.lanes[1].position_sent, Some(amount));
    assert_eq!(later.bytes_sent - snapshot.bytes_sent, amount);
    assert_eq!(later.records_sent - snapshot.records_sent, amount);
}

#[test]
fn idle_timer_uses_the_configured_duration_and_never_fires_on_clock_overflow() {
    let now = Instant::now();
    let mut peer = config();
    peer.timeouts.max_idle_timeout = None;
    for idle in [Duration::from_micros(1001), Duration::MAX] {
        let mut local = config();
        local.timeouts.max_idle_timeout = Some(idle);
        let mut a = SessionCore::new(local, Role::Client, None, now).unwrap();
        let mut b = SessionCore::new(peer.clone(), Role::Server, None, now).unwrap();
        a.attach_pipe(PipeId(0), Framing::ByteStream, now);
        b.attach_pipe(PipeId(0), Framing::ByteStream, now);
        pump(&mut a, &mut b, now);
        assert_eq!(a.idle_timeout(), Some(idle));
        assert_eq!(a.idle_deadline, now.checked_add(idle));
        a.tick(now + Duration::from_secs(1));
        if now.checked_add(idle).is_none() {
            assert!(a.error().is_none());
        }
    }
}

#[test]
fn session_errors_keep_close_data_and_concrete_pipe_sources() {
    use crate::{DetailKey, PipeFailure, SessionError, proto::TransportErrorCode as Code};
    use std::error::Error as _;

    let (_, mut b, now) = pair();
    b.on_connection_close(
        crate::proto::frame::ConnectionClose {
            application: false,
            error_code: Code::PROTOCOL_VIOLATION.0,
            frame_type: 1 << 40,
            reason: b"broken\nlimit=1099511627776 offset=1",
        },
        now,
    );
    assert_eq!(
        b.error(),
        Some(&SessionError::TransportClosed {
            code: Code::PROTOCOL_VIOLATION,
            frame_type: 1 << 40,
            reason: Bytes::from_static(b"broken"),
            details: vec![(DetailKey::Limit, 1 << 40), (DetailKey::Offset, 1)],
            remote: true,
        })
    );

    let (_, mut b, now) = pair();
    b.on_connection_close(
        crate::proto::frame::ConnectionClose {
            application: false,
            error_code: Code::ZMUX_RESUME_FAILED.0,
            frame_type: 0,
            reason: b"resume mismatch",
        },
        now,
    );
    assert_eq!(
        b.error(),
        Some(&SessionError::ResumeFailed {
            reason: Bytes::from_static(b"resume mismatch"),
            remote: true,
        })
    );
    let last = PipeFailure::JoinRefused;
    for end in [
        SessionError::ResumeTimeout {
            last: Some(last.clone()),
        },
        SessionError::PipesLost {
            last: Some(last.clone()),
        },
    ] {
        assert_eq!(
            end.source()
                .and_then(|source| source.downcast_ref::<PipeFailure>()),
            Some(&last)
        );
    }
    assert!(SessionError::PipesLost { last: None }.source().is_none());
}

#[test]
fn stream_reset_and_stop_preserve_their_codes_and_reliable_size() {
    use crate::{StreamError, VarInt};
    let (mut a, mut b, now) = pair();
    let mut data = preamble();
    let base = data.len() as u64;
    data.extend_from_slice(b"abc");
    b.on_stream(stream(0, &data), TY, now, None).unwrap();
    b.on_reset(UNI, 42, base + 3, Some(base + 2), TY, now)
        .unwrap();
    let recv = key(&b, UNI);
    let mut buf = [0; 3];
    assert_eq!(b.read(recv, &mut buf).unwrap().unwrap().0, 2);
    assert_eq!(
        b.read(recv, &mut buf),
        Err(StreamError::Reset {
            code: VarInt::from_u32(42),
            reliable_size: 2
        })
    );

    let send = a.open(Dir::Uni).unwrap();
    a.write(send, b"open").unwrap();
    pump(&mut a, &mut b, now);
    let id = a.stream_id(send).unwrap();
    a.on_stop_sending(
        crate::proto::frame::StopSending {
            stream_id: id,
            error_code: 43,
        },
        TY,
        now,
    )
    .unwrap();
    assert_eq!(
        a.write(send, b"x"),
        Err(StreamError::Stopped(VarInt::from_u32(43)))
    );
}

#[test]
fn a_shared_listener_advertises_more_streams_before_the_peer_blocks() {
    use super::super::{BIDI, UNI, config::STAGED_UNI_STREAMS};
    use crate::proto::memory::Ledger;

    let now = Instant::now();
    let ledger = Ledger::new(Some(crate::DEFAULT_MEMORY_BUDGET));
    let config = Config::default();
    let mut sender = SessionCore::new(config.clone(), Role::Client, None, now).unwrap();
    let mut receiver = SessionCore::new_in(
        config.into(),
        Role::Server,
        None,
        now,
        Some(ledger),
        0,
        None,
    )
    .unwrap();
    sender.attach_pipe(PipeId(0), Framing::ByteStream, now);
    receiver.attach_pipe(PipeId(0), Framing::ByteStream, now);
    pump(&mut sender, &mut receiver, now);
    let initial = sender.streams.local_dir(BIDI).peer_max;
    let (staged, target) = STAGED_UNI_STREAMS;
    assert!(initial > 4);
    assert_eq!(sender.streams.local_dir(UNI).peer_max, staged);

    for i in 1..=initial.div_ceil(2) {
        let key = sender.open(Dir::Bidi).unwrap();
        assert_eq!(sender.write(key, b"x").unwrap(), 1);
        pump(&mut sender, &mut receiver, now);
        if i < initial.div_ceil(2) {
            assert_eq!(sender.streams.local_dir(BIDI).peer_max, initial);
        }
    }
    assert!(sender.streams.local_dir(BIDI).peer_max > initial);
    assert_eq!(receiver.streams.remote_dir(BIDI).blocked_seen, None);
    assert_eq!(receiver.accept(Dir::Uni).unwrap(), None);
    pump(&mut sender, &mut receiver, now);
    assert_eq!(sender.streams.local_dir(UNI).peer_max, target);
}

#[test]
fn stop_and_reset_keep_advertised_max_data_backed() {
    use crate::VarInt;

    for stop_first in [false, true] {
        let (_sender, mut recv, now) = pair();
        let pre = preamble();
        let start = pre.len() as u64;
        recv.on_stream(stream(0, &pre), TY, now, None).unwrap();
        let key = key(&recv, UNI);
        recv.on_stream(stream(start + 32, &[1; 8]), TY, now, None)
            .unwrap();
        if stop_first {
            recv.stop(key, VarInt::from_u32(43)).unwrap();
        }
        recv.on_reset(UNI, 42, start + 64, Some(start + 36), TY, now)
            .unwrap();
        if !stop_first {
            recv.stop(key, VarInt::from_u32(43)).unwrap();
        }
        assert!(recv.streams.recv_flow().has_protected_history());

        let limit = recv.streams.recv_flow().limit_sent;
        assert_eq!(recv.reserve_receive_credit(0), limit);
        let wanted = limit + 128;
        let granted = recv.reserve_receive_credit(wanted);
        assert_eq!(granted, wanted);
        recv.streams.max_data_written(granted, now);

        recv.on_reset(UNI, 42, start + 64, Some(start + 16), TY, now)
            .unwrap();
        assert!(!recv.streams.recv_flow().has_protected_history());
        assert_eq!(recv.reserve_receive_credit(0), granted);
        recv.on_stream(stream(start, &[2; 40]), TY, now, None)
            .unwrap();
        assert_eq!(
            recv.streams.recv_flow().unsettled(granted),
            granted - start - 64
        );
    }
}

#[test]
fn fragmented_receive_heap_stays_within_promised_positions() {
    use super::super::{memory::MIN_INITIAL, recv_store::ReceiveStore};
    use proptest::{
        collection::vec,
        prelude::*,
        test_runner::{Config as PropConfig, RngSeed, TestRunner},
    };

    let mut runner = TestRunner::new(PropConfig {
        cases: 96,
        rng_seed: RngSeed::Fixed(0x7A22_C190),
        failure_persistence: None,
        ..PropConfig::default()
    });
    // Every case fixes the connection's receive promise P. The two
    // fragment phases straddle a STOP and a reliable RESET in either order.
    let fragment = (0..MIN_INITIAL, 1usize..128, any::<u8>());
    let fragments = vec(fragment, 64..192);
    let now = Instant::now();
    runner
        .run(
            &(fragments.clone(), fragments, 0..MIN_INITIAL, any::<bool>()),
            |(before, after, cut, stop_first)| {
                let config = Config {
                    windows: crate::WindowsConfig {
                        initial_connection_receive_window: MIN_INITIAL,
                        ..Default::default()
                    },
                    ..config()
                };
                let (_sender, mut recv, _) = pair_with_config(config, Framing::ByteStream, now);
                let pre = preamble();
                let base = pre.len() as u64;
                let reliable = base + cut % (MIN_INITIAL - base);
                recv.on_stream(stream(0, &pre), TY, now, None).unwrap();
                let key = key(&recv, UNI);
                let limit = recv.streams.recv_flow().limit_sent;
                prop_assert_eq!(limit, MIN_INITIAL);
                let check = |recv: &SessionCore| {
                    let queue = recv.streams.recv(key).map_or(0, RecvPart::memory);
                    let heap_bytes = recv.receive.heap_bytes() + queue;
                    prop_assert!(
                        heap_bytes as u64 <= ReceiveStore::cost(limit),
                        "receive heap {heap_bytes} bytes exceeds the {limit}-position promise"
                    );
                    Ok(())
                };
                let deliver = |recv: &mut SessionCore, (offset, len, byte): (u64, usize, u8)| {
                    let offset = base + offset % (limit - base);
                    let len = len.min(usize::try_from(limit - offset).unwrap());
                    recv.on_stream(stream(offset, &[byte; 128][..len]), TY, now, None)
                        .unwrap();
                    check(recv)
                };
                // Force holes and overlap, so even a shrunk counterexample
                // exercises arrivals before and beyond the contiguous prefix.
                for offset in (1..64).step_by(2) {
                    deliver(&mut recv, (offset, 1, 0x71))?;
                }
                deliver(&mut recv, (8, 24, 0x25))?;
                for fragment in before {
                    deliver(&mut recv, fragment)?;
                }
                if stop_first {
                    recv.stop(key, crate::VarInt::from_u32(43)).unwrap();
                } else {
                    recv.on_reset(UNI, 42, limit, Some(reliable), TY, now)
                        .unwrap();
                }
                check(&recv)?;
                for fragment in after {
                    deliver(&mut recv, fragment)?;
                }
                if stop_first {
                    recv.on_reset(UNI, 42, limit, Some(reliable), TY, now)
                        .unwrap();
                } else {
                    recv.stop(key, crate::VarInt::from_u32(43)).unwrap();
                }
                check(&recv)?;
                recv.on_reset(UNI, 42, limit, Some(base), TY, now).unwrap();
                check(&recv)
            },
        )
        .unwrap();
}

#[test]
fn resume_grace_uses_the_configured_duration_before_the_peer_cap() {
    let now = Instant::now();
    let mut local = config();
    local.multipath.resume_timeout = Some(Duration::from_micros(1001));
    let mut peer = config();
    peer.locator = b"server".to_vec();
    peer.multipath.resume_timeout = Some(Duration::MAX);
    let mut a = SessionCore::new(local, Role::Client, None, now).unwrap();
    let mut b = SessionCore::new(peer, Role::Server, None, now).unwrap();
    a.attach_pipe(PipeId(0), Framing::ByteStream, now);
    b.attach_pipe(PipeId(0), Framing::ByteStream, now);
    pump(&mut a, &mut b, now);
    assert!(a.features.resume && b.features.resume);
    a.suspend(now);
    b.suspend(now);
    assert_eq!(
        a.mp.as_ref().unwrap().suspension().deadline(),
        now.checked_add(Duration::from_micros(1001))
    );
    assert_eq!(
        b.mp.as_ref().unwrap().suspension().deadline(),
        now.checked_add(Duration::from_millis(2))
    );
}

#[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
#[test]
fn a_reset_before_the_commit_consumes_what_is_left_of_a_pinned_range() {
    for (first, second) in [(None, 0), (None, 2), (Some(5), 2)] {
        let (_, mut b, now) = pair();
        let mut data = preamble();
        let base = data.len() as u64;
        data.extend_from_slice(b"hello");
        b.on_stream(stream(0, &data), TY, now, None).unwrap();
        let recv = key(&b, UNI);
        let reset = |b: &mut SessionCore, reliable: u64| {
            b.on_reset(UNI, 42, base + 5, Some(base + reliable), TY, now)
                .unwrap();
        };
        if let Some(reliable) = first {
            reset(&mut b, reliable);
        }
        let plan = b.prepare_chunk_or_copy(recv, 5).unwrap().unwrap();
        assert_eq!(plan.len, 5);

        // The target accepted all five bytes before the source was cut.
        reset(&mut b, second);
        assert!(!b.commit_pinned(recv, plan.offset, plan.len));
        assert_eq!(b.stream_stats(recv).unwrap().bytes_read, second);
        // Nothing is offered a second time: the reset follows at once.
        assert!(matches!(
            b.prepare_chunk_or_copy(recv, 5),
            Err(crate::StreamError::Reset { code, .. }) if code == crate::VarInt::from_u32(42)
        ));
    }
}

#[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
#[test]
fn refused_splice_read_preserves_reliable_offset_and_credit() {
    let (mut sender, mut receiver, now) = pair();
    let open = sender.open(Dir::Bidi).unwrap();
    sender.write(open, b"unread").unwrap();
    pump(&mut sender, &mut receiver, now);
    let key = receiver.accept(Dir::Bidi).unwrap().unwrap();
    assert!(receiver.test_read_loan_slots(0));
    let before = receiver.stream_stats(key).unwrap();
    let held = receiver.receive_root_capacity();
    let refused = receiver.read_splice_chunk(
        key,
        6,
        |_| panic!("destination root check ran with no receive loan"),
        |_| false,
    );
    assert!(matches!(refused, Err(crate::StreamError::BorrowLimit)));
    let after = receiver.stream_stats(key).unwrap();
    assert_eq!(after.bytes_read, before.bytes_read);
    assert_eq!(after.recv_buffered, before.recv_buffered);
    assert_eq!(receiver.receive_root_capacity(), held);
    let (_, _, chunk) = receiver
        .read_splice_chunk(key, 6, |_| unreachable!(), |size| size == 6)
        .unwrap()
        .unwrap();
    assert!(chunk.copied);
    assert_eq!(&*chunk.data, b"unread");
    assert_eq!(receiver.stream_stats(key).unwrap().bytes_read, 6);
}

#[test]
fn z19_refill_prediction_requires_two_replenished_handoffs() {
    let start = Instant::now();
    let mut r = super::stream::Refill::new(start, 0);
    r.handoff(500_000);
    r.accept(500_000);
    r.limited(start + Duration::from_millis(4), 0.008);
    assert_eq!(r.prediction, 0);
    r.handoff(1_000_000);
    r.accept(500_000);
    r.limited(start + Duration::from_millis(8), 0.008);
    assert_eq!(r.prediction, 1_000_000);
    r.limited(start + Duration::from_millis(8), 0.0);
    assert_eq!(r.prediction, 0);
}

#[test]
fn z19_zero_room_one_byte_per_advertised_stream() {
    let mut cfg = config();
    cfg.max_incoming_uni_streams = Config::default().max_incoming_uni_streams;
    let (_, mut recv, now) = pair_with_config(cfg, Framing::ByteStream, Instant::now());
    let bids = recv.streams.remote_dir(0).limit_sent;
    let unis = recv.streams.remote_dir(1).limit_sent;
    assert_eq!((bids, unis), (128, 16));
    exhaust_budget(&mut recv);
    let ledger = recv.write_domain().unwrap().clone();
    let before = ledger.snapshot().used;
    let mut payload = preamble();
    payload.push(42);
    let ids = (0..bids)
        .map(|i| make_id(i, Dir::Bidi, true))
        .chain((0..unis).map(|i| make_id(i, Dir::Uni, true)));
    for id in ids.clone() {
        let mut frame = stream(0, &payload);
        frame.stream_id = id;
        recv.on_stream(frame, TY, now, None).unwrap();
    }
    assert_eq!(recv.stats().recv_buffered, bids + unis);
    let roots = recv.receive_root_capacity();
    assert!(roots <= crate::proto::receive::MIN_CLASS);
    for id in ids {
        let k = key(&recv, id);
        let mut byte = [0];
        assert_eq!(recv.read(k, &mut byte).unwrap().unwrap().0, 1);
        assert_eq!(byte, [42]);
    }
    assert_eq!(ledger.snapshot().used, before);
    eprintln!("zero-room one-byte streams={bids}+{unis} roots={roots} commitment={before}");
}

#[test]
fn z19_zero_room_alternating_full_credit() {
    let mut cfg = config();
    cfg.max_incoming_uni_streams = Config::default().max_incoming_uni_streams;
    let span = cfg.windows.initial_stream_receive_window;
    let (_, mut recv, now) = pair_with_config(cfg, Framing::ByteStream, Instant::now());
    let limit = recv.streams.recv_flow().limit_sent;
    assert_eq!((limit, span), (1 << 20, 1 << 18));
    exhaust_budget(&mut recv);
    let ledger = recv.write_domain().unwrap().clone();
    let before = ledger.snapshot().used;
    let header = preamble();
    let start = header.len() as u64;
    let streams = limit / span;
    let deliver = |recv: &mut SessionCore, i, offset, data: &[u8]| {
        let mut frame = stream(offset, data);
        frame.stream_id = make_id(i, Dir::Bidi, true);
        recv.on_stream(frame, TY, now, None).unwrap();
    };
    for i in 0..streams {
        deliver(&mut recv, i, 0, &header);
        for j in (start + 1..span).step_by(2) {
            deliver(&mut recv, i, j, b"x");
        }
    }
    let heap = |recv: &SessionCore| {
        let parts = (0..streams)
            .map(|i| {
                recv.streams
                    .recv(key(recv, make_id(i, Dir::Bidi, true)))
                    .unwrap()
                    .memory()
            })
            .sum::<usize>();
        parts + recv.receive.heap_bytes() + recv.receive_root_capacity()
    };
    let sparse = heap(&recv);
    let n = usize::try_from(span - start).unwrap();
    let mut bytes = vec![b'y'; n];
    for i in 0..streams {
        deliver(&mut recv, i, start, &bytes);
    }
    let filled = heap(&recv);
    let reserve = super::super::recv_store::ReceiveStore::cost(limit);
    assert!(sparse.max(filled) as u64 <= reserve);
    assert_eq!(recv.stats().recv_buffered, streams * n as u64);
    for i in 0..streams {
        let k = key(&recv, make_id(i, Dir::Bidi, true));
        assert_eq!(recv.read(k, &mut bytes).unwrap().unwrap().0, n);
        for (j, b) in bytes.iter().enumerate() {
            assert_eq!(*b, if j % 2 == 0 { b'y' } else { b'x' });
        }
    }
    assert_eq!(ledger.snapshot().used, before);
    eprintln!(
        "zero-room alternating full_credit={limit} streams={streams} sparse={sparse} filled={filled} commitment={before}"
    );
}

#[test]
fn z19_projection_preserves_one_root_across_sessions() {
    let budget = crate::MemoryBudget::new(Some(24 << 20));
    let mut cfg = config();
    cfg.memory_budget = Some(budget.clone());
    let (mut a, mut b, _) = pair_with_config(cfg, Framing::ByteStream, Instant::now());
    let root = crate::Chunk::from(vec![0; 65536]);
    let x = a.open(Dir::Bidi).unwrap();
    let y = b.open(Dir::Bidi).unwrap();
    let before = budget.used();
    assert_eq!(a.write_chunk(x, root.slice(..3)), Ok(3));
    let once = budget.used();
    assert!(once - before >= 65536);
    assert_eq!(b.write_chunk(y, root.slice(..3)), Ok(3));
    let cut = budget.snapshot();
    assert!(cut.committed - once < 65536);
    assert_eq!(cut.send_buffered, 6);
    assert_eq!(
        cut.committed,
        a.stats().memory.committed + b.stats().memory.committed
    );
    assert_eq!(
        cut.committed,
        cut.live_unique_backing
            + cut.unfulfilled_credit_reserve
            + cut.metadata_reserve
            + cut.unspent_progress_workspace
    );
}

#[test]
fn z19_receive_longest_queue_and_empty_packet_funding() {
    let mut cfg = config();
    cfg.enable_datagrams = true;
    cfg.datagram.receive_bytes = 10;
    let mut c = SessionCore::new(cfg, Role::Server, None, Instant::now()).unwrap();
    let a = c
        .streams
        .insert(super::stream::Stream::new(Dir::Bidi, true));
    let b = c
        .streams
        .insert(super::stream::Stream::new(Dir::Bidi, true));
    for (key, context, n) in [(a, 1, 4), (b, 2, 6), (a, 3, 4)] {
        assert!(c.queue_stream_datagram(key, context, crate::Chunk::from(vec![0; n]), None));
    }
    assert_eq!(c.dgram().index.total, 10);
    assert_eq!(c.recv_stream_datagram(a, c.now).unwrap().unwrap().0, 3);
    assert_eq!(c.recv_stream_datagram(b, c.now).unwrap().unwrap().0, 2);
    let ledger = c.write_domain().unwrap().clone();
    let before = ledger.snapshot().used;
    assert!(c.queue_stream_datagram(a, 4, crate::Chunk::new(), None));
    assert!(ledger.snapshot().used >= before + SessionCore::RECV_METADATA as u64);
    assert_eq!(c.dgram().index.entries, 1);
    let budget = crate::MemoryBudget(ledger.clone());
    let capacity = c.stats().memory.receive_descriptor_capacity;
    assert!(capacity > 0);
    assert_eq!(budget.snapshot().receive_descriptor_capacity, capacity);
    budget.set_limit(Some(budget.used()));
    let losses = c.stats().datagrams_dropped_recv;
    assert!(!c.queue_stream_datagram(b, 5, crate::Chunk::new(), None));
    assert_eq!(c.stats().datagrams_dropped_resource, 1);
    assert_eq!(c.stats().datagrams_dropped_recv, losses + 1);
    assert_eq!(c.dgram().index.entries, 1);
    c.clear_stream_datagrams(a);
    assert_eq!(ledger.snapshot().used, before);
    drop(c);
    assert_eq!(budget.snapshot().receive_descriptor_capacity, 0);
}

#[test]
fn z19_materialized_credit_follows_roots_pages_and_loans() {
    let budget = crate::MemoryBudget::new(Some(24 << 20));
    let mut cfg = config();
    cfg.memory_budget = Some(budget.clone());
    let (sender, mut recv, now) = pair_with_config(cfg, Framing::ByteStream, Instant::now());
    drop(sender);
    let header = preamble();
    recv.on_stream(stream(0, &header), TY, now, None).unwrap();
    let start = header.len() as u64;
    let k = key(&recv, UNI);
    exhaust_budget(&mut recv);
    let initial = recv.stats().memory;
    let check = |recv: &SessionCore, materialized: u64| {
        let m = recv.stats().memory;
        let b = budget.snapshot();
        assert_eq!(b.generation, m.generation);
        assert_eq!(b.committed, initial.committed);
        assert_eq!(m.committed, b.committed);
        let parts = [
            m.live_unique_backing,
            m.unfulfilled_credit_reserve,
            m.metadata_reserve,
            m.unspent_progress_workspace,
        ];
        assert_eq!(
            parts,
            [
                b.live_unique_backing,
                b.unfulfilled_credit_reserve,
                b.metadata_reserve,
                b.unspent_progress_workspace
            ]
        );
        assert_eq!(parts.iter().sum::<u64>(), m.committed);
        assert_eq!(
            initial.unfulfilled_credit_reserve - m.unfulfilled_credit_reserve,
            materialized
        );
        assert_eq!(
            m.live_unique_backing - initial.live_unique_backing,
            materialized + m.workspace_in_use - initial.workspace_in_use
        );
    };
    check(&recv, 0);
    for i in [3, 1, 1] {
        recv.on_stream(stream(start + i, b"X"), TY, now, None)
            .unwrap();
        check(&recv, 256);
    }
    for i in (5..128).step_by(2) {
        recv.on_stream(stream(start + i, b"X"), TY, now, None)
            .unwrap();
    }
    let pages = recv.streams.recv(k).unwrap().buf.page_bytes() as u64;
    assert!(pages > 64);
    assert_eq!(recv.receive_root_capacity(), 0);
    check(&recv, pages);
    recv.on_stream(stream(start, &[b'-'; 128]), TY, now, None)
        .unwrap();
    let held = recv.receive_root_capacity() as u64;
    check(&recv, held);
    let (loan, _) = recv.read_chunk(k, 1).unwrap().unwrap();
    assert_eq!(loan.as_ref(), b"-");
    let root = loan.backing_capacity() as u64;
    assert_eq!(recv.stats().memory.loaned, root);
    check(&recv, held - root);
    drop(loan);
    check(&recv, recv.receive_root_capacity() as u64);
    let mut tail = [0; 127];
    assert_eq!(recv.read(k, &mut tail).unwrap().unwrap().0, 127);
    assert_eq!(tail[0], b'X');
    check(&recv, 0);
    eprintln!(
        "Z19 credit={} shared=256 sparse={pages} filled={held} loan={root} drained=0 committed={}",
        initial.unfulfilled_credit_reserve, initial.committed
    );
    drop(recv);
    assert_eq!(budget.snapshot().unfulfilled_credit_reserve, 0);
}

#[test]
fn draining_bulk_does_not_count_as_a_new_small_exchange() {
    let mut cfg = config();
    cfg.test_hooks.unpaced = true;
    let (mut a, mut b, now) = pair_with_config(cfg, Framing::ByteStream, Instant::now());
    let s = a.open(Dir::Bidi).unwrap();
    a.write(s, b"x").unwrap();
    pump(&mut a, &mut b, now);
    let later = now + Duration::from_millis(2);
    let data = vec![0; 96 * 1024];
    assert_eq!(a.write(s, &data).unwrap(), data.len());
    pump(&mut a, &mut b, later);
    assert!(a.streams.send(s).unwrap().buf.is_empty());
    assert_eq!(a.exchange_at, Some(now));
    a.write(s, b"x").unwrap();
    pump(&mut a, &mut b, later);
    assert_eq!(a.exchange_at, Some(later));
}

/// The automatic probe interval follows the effective idle timeout. An
/// epoch change repeats at most 15 s apart under it; fixed and disabled
/// probes ignore the timeout.
#[test]
fn automatic_probes_follow_the_idle_timeout() {
    use crate::proto::session::Cap;

    let secs = |s| Some(Duration::from_secs(s));
    let mut c = config();
    c.scheduling.liveness = crate::Liveness::default();
    for (own, peer, idle, want) in [
        (secs(30), secs(30), secs(30), 15),
        (secs(480), secs(480), secs(480), 240),
        (secs(480), secs(30), secs(30), 15),
        (secs(480), None, secs(480), 240),
        (None, secs(60), secs(60), 30),
        (None, None, None, 15),
        (secs(1), secs(1), secs(1), 1),
    ] {
        c.timeouts.max_idle_timeout = own;
        let (mut a, _, _) = pair_with_config(c.clone(), Framing::ByteStream, Instant::now());
        a.peer_tp.as_mut().unwrap().max_idle_timeout = peer;
        assert_eq!(a.idle_timeout(), idle);
        assert_eq!(a.probe_interval(), secs(want), "{own:?} {peer:?}");
        assert_eq!(a.pipe_probe_interval(0), Duration::from_secs(want.min(15)));
        for (set, probe, epoch) in [
            (Some(Cap::Fixed(Duration::from_secs(60))), secs(60), 60),
            (None, None, 15),
        ] {
            let mut live = a.config().scheduling.liveness;
            live.probe_interval = set;
            a.set_liveness(&live).unwrap();
            assert_eq!(a.probe_interval(), probe);
            assert_eq!(a.pipe_probe_interval(0), Duration::from_secs(epoch));
        }
    }
    // Before the peer's parameters are known, the own timeout counts.
    c.timeouts.max_idle_timeout = secs(480);
    let a = SessionCore::new(c, Role::Client, None, Instant::now()).unwrap();
    assert_eq!(a.idle_timeout(), secs(480));
}
