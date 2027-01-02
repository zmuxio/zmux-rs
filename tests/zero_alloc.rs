//! The wire layer allocates nothing per frame: encoding into caller buffers,
//! zero-copy decoding, and record parsing with a warmed-up reader are
//! measured with a counting global allocator. The same allocator tracks the
//! live heap bytes of each thread: a whole session lifecycle (core pair, and
//! the tokio driver over in-memory carriers) gives back every byte it took.

// A global allocator can only be implemented with unsafe code: the trait and
// the System calls it forwards to are unsafe. Nothing else here uses it.
#![allow(unsafe_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    reason = "test and bench values are small and bounded; checked conversions would only add noise"
)]
#![allow(
    clippy::many_single_char_names,
    clippy::similar_names,
    reason = "short conventional names in scenario code"
)]
#![allow(
    clippy::large_stack_arrays,
    reason = "scenario code: buffers and futures stay on the stack on purpose, long scripted scenarios read top to bottom"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use zmux::__private::frame::Frames;
use zmux::__private::frame::Gates;
use zmux::__private::frame::{
    Frame, MaxStreamData, PipeAck, PipeAckEntry, PipeLane, Priority, PriorityUpdate, Stream,
    StreamHeader,
};
use zmux::__private::keys;
use zmux::__private::record::{Event, RecordBuilder, RecordReader};

struct Counting;

/// The tests of this program one at a time: process-wide pools (small
/// transmit storages, read buffers) pass memory between threads, so a test
/// running beside another would count what it takes from or gives to them
/// in its thread's live bytes and allocations. No timed trim runs either:
/// once it has emptied the read buffers, the next one returned starts its
/// thread again. It goes back on before the next test's turn.
fn serial() -> (impl Drop, std::sync::MutexGuard<'static, ()>) {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let turn = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    (zmux::__private::test_hooks::manual_receive_trim(), turn)
}

thread_local! {
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
    /// Bytes allocated minus bytes freed on this thread.
    static LIVE: Cell<i64> = const { Cell::new(0) };
}

fn count() {
    // `try_with` because the allocator also runs while threads shut down.
    let _ = ALLOCATIONS.try_with(|c| c.set(c.get() + 1));
}

fn live(delta: i64) {
    let _ = LIVE.try_with(|c| c.set(c.get() + delta));
}

// SAFETY: every method forwards to the system allocator with the caller's
// arguments unchanged, so the GlobalAlloc contract is the System's.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        live(layout.size() as i64);
        // SAFETY: forwarded unchanged (see the impl).
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count();
        live(layout.size() as i64);
        // SAFETY: forwarded unchanged (see the impl).
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count();
        live(new_size as i64 - layout.size() as i64);
        // SAFETY: forwarded unchanged (see the impl).
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        live(-(layout.size() as i64));
        // SAFETY: forwarded unchanged (see the impl).
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Runs `f` and returns its result with the change of this thread's live
/// heap bytes: what it allocated and did not free.
fn live_bytes<R>(f: impl FnOnce() -> R) -> (R, i64) {
    let before = LIVE.with(Cell::get);
    let r = std::hint::black_box(f());
    (r, LIVE.with(Cell::get) - before)
}

/// Runs `f` and returns its result with the number of allocations it made
/// on this thread.
fn allocations<R>(f: impl FnOnce() -> R) -> (R, u64) {
    let before = ALLOCATIONS.with(Cell::get);
    let r = std::hint::black_box(f());
    (r, ALLOCATIONS.with(Cell::get) - before)
}

/// The default windows without growth. The logs of what is in flight take
/// more pages as a window grows, which is no allocation per frame.
fn fixed_windows() -> zmux::Config {
    let mut config = zmux::Config::default();
    let w = &mut config.windows;
    w.max_connection_receive_window = zmux::Cap::Fixed(w.initial_connection_receive_window);
    w.max_stream_receive_window = zmux::Cap::Fixed(w.initial_stream_receive_window);
    config
}

const ACK_ENTRIES: [PipeAckEntry; 3] = [
    PipeAckEntry {
        pipe_id: 0,
        lane: 0,
        position: 1_048_576,
        ack_delay: 1500,
    },
    PipeAckEntry {
        pipe_id: 2,
        lane: 1,
        position: 65_600,
        ack_delay: 250,
    },
    PipeAckEntry {
        pipe_id: 5,
        lane: 0,
        position: 7,
        ack_delay: 1,
    },
];

fn sample_frames(payload: &[u8]) -> Vec<Frame<'_>> {
    vec![
        Frame::Stream(Stream::new(4, 1 << 20, payload, false)),
        Frame::Stream(Stream::new(8, 0, &payload[..1024], true)),
        Frame::MaxStreamData(MaxStreamData {
            stream_id: 4,
            maximum: 4 << 20,
        }),
        Frame::PipeAck(PipeAck::new(&ACK_ENTRIES).with_ack_time(1 << 40)),
        Frame::PipeLane(PipeLane {
            lane_key: [0x7a; 16],
            pipe_id: 2,
            lane: 1,
        }),
        Frame::PriorityUpdate(PriorityUpdate {
            stream_id: 4,
            sequence: 2,
            priority: Priority::new(0, true).unwrap(),
        }),
    ]
}

#[test]
fn encoding_does_not_allocate() {
    let _serial = serial();
    let payload = vec![0x5a; 16 * 1024];
    let frames = sample_frames(&payload);
    let mut buf = vec![0u8; 64 * 1024];
    let (written, n) = allocations(|| {
        let mut total = 0;
        for _ in 0..100 {
            for f in &frames {
                total += f.encode(&mut buf).unwrap();
            }
            let header = StreamHeader {
                stream_id: 4,
                offset: 1 << 30,
                len: 16_384,
                fin: false,
                explicit_offset: true,
                explicit_len: true,
            };
            total += header.encode(&mut buf).unwrap();
        }
        total
    });
    assert!(written > 0);
    assert_eq!(n, 0, "encoding allocated {n} times");
}

#[test]
fn decoding_does_not_allocate() {
    let _serial = serial();
    let payload = vec![0x5a; 16 * 1024];
    let mut encoded = Vec::new();
    for f in sample_frames(&payload) {
        let mut buf = vec![0u8; f.encoded_len()];
        f.encode(&mut buf).unwrap();
        encoded.push(buf);
    }
    let (frames, n) = allocations(|| {
        let mut count = 0;
        for _ in 0..100 {
            for bytes in &encoded {
                let (frame, len) = Frame::decode(bytes, &Gates::ALL).unwrap();
                assert_eq!(len, bytes.len());
                if let Frame::PipeAck(ack) = frame {
                    count += ack.entries().count();
                }
                count += 1;
            }
        }
        count
    });
    assert!(frames > 0);
    assert_eq!(n, 0, "decoding allocated {n} times");
}

/// A 256 KiB batch of records: 16 KiB STREAM frames and control frames.
fn batch() -> Vec<u8> {
    let payload = vec![0x42u8; 16 * 1024];
    let mut out = vec![0u8; 300 * 1024];
    let mut at = 0;
    let mut offset = 0;
    while at < 256 * 1024 {
        let mut record = RecordBuilder::new(&mut out[at..], 65_535).unwrap();
        record
            .push(&Frame::MaxStreamData(MaxStreamData {
                stream_id: 0,
                maximum: offset + (1 << 22),
            }))
            .unwrap();
        record
            .push(&Frame::Stream(Stream::new(0, offset, &payload, false)))
            .unwrap();
        at += record.finish().unwrap();
        offset += payload.len() as u64;
    }
    out.truncate(at);
    out
}

fn tally(event: &Event<'_>, data: &mut u64, records: &mut u64) {
    match event {
        Event::Frame(Frame::Stream(s)) => *data += s.data.len() as u64,
        Event::RecordEnd { .. } => *records += 1,
        Event::Frame(_) => {}
    }
}

/// Feeds the batch in reads of `read_size` bytes with `read`, which copies
/// records that span reads into the reader's buffer.
fn parse(reader: &mut RecordReader, bytes: &[u8], read_size: usize) -> (u64, u64) {
    let (mut data, mut records) = (0u64, 0u64);
    for chunk in bytes.chunks(read_size) {
        let mut input = chunk;
        while let Some(event) = reader.read(&mut input, &Gates::ALL).unwrap() {
            tally(&event, &mut data, &mut records);
        }
    }
    (data, records)
}

/// Feeds the batch like a driver with a 128 KiB read buffer: complete
/// records are decoded in place and the incomplete tail is moved to the
/// front before the next read.
fn parse_in_place(
    reader: &mut RecordReader,
    bytes: &[u8],
    read_size: usize,
    buf: &mut [u8],
) -> (u64, u64) {
    let (mut data, mut records) = (0u64, 0u64);
    let (mut filled, mut src) = (0, bytes);
    loop {
        let n = read_size.min(src.len()).min(buf.len() - filled);
        buf[filled..filled + n].copy_from_slice(&src[..n]);
        src = &src[n..];
        filled += n;
        let mut input = &buf[..filled];
        while let Some(event) = reader.read_complete(&mut input, &Gates::ALL).unwrap() {
            tally(&event, &mut data, &mut records);
        }
        let left = input.len();
        buf.copy_within(filled - left..filled, 0);
        filled = left;
        if n == 0 {
            return (data, records);
        }
    }
}

#[test]
fn record_parsing_does_not_allocate() {
    let _serial = serial();
    let bytes = batch();
    // Reads of 1000 bytes split frames and headers everywhere; 64 KiB
    // reads are what a driver's read buffer delivers.
    for read_size in [1000, 7, 64 * 1024, bytes.len()] {
        let mut reader = RecordReader::new(65_535);
        // Warm up: the reader's buffer for split control frames reaches its
        // steady-state capacity.
        parse(&mut reader, &bytes, read_size);
        let ((data, records), n) = allocations(|| parse(&mut reader, &bytes, read_size));
        assert!(records > 10 && data > 200 * 1024);
        assert_eq!(
            n, 0,
            "record parsing in reads of {read_size} allocated {n} times"
        );
        let mut buf = vec![0u8; 128 * 1024];
        let mut reader = RecordReader::new(65_535);
        let ((data, records), n) =
            allocations(|| parse_in_place(&mut reader, &bytes, read_size, &mut buf));
        assert!(records > 10 && data > 200 * 1024);
        assert_eq!(
            n, 0,
            "in-place parsing in reads of {read_size} allocated {n} times"
        );
    }
    // Iterating over a complete record body.
    let (size, width) = zmux::__private::varint::decode(&bytes).unwrap();
    let body = &bytes[width..width + size as usize];
    let (frames, n) = allocations(|| Frames::new(body, Gates::ALL).map(Result::unwrap).count());
    assert_eq!(frames, 2);
    assert_eq!(n, 0);
}

#[test]
fn the_counter_sees_allocations() {
    let _serial = serial();
    let (v, n) = allocations(|| vec![1u8; 100]);
    assert_eq!(v.len(), 100);
    assert!(n >= 1);
}

#[test]
fn key_schedule_does_not_allocate() {
    let _serial = serial();
    // The session secret is held in a Secret (one allocation per session,
    // cleared when dropped); the rest of the schedule allocates nothing.
    let secret = keys::session_secret(&[1; 16], &[2; 16], &[3; 32], &[]);
    let (ok, n) = allocations(|| {
        let binding = keys::session_binding(&[1; 16], &[2; 16]);
        let mut expanded = [0u8; 32];
        keys::hkdf_expand(&secret, b"label", &mut expanded);
        secret[..] != [0; 32]
            && binding != [0; 32]
            && expanded[..] != secret[..]
            && keys::lane_key_eq(&[7; 16], &[7; 16])
            && !keys::lane_key_eq(&[7; 16], &[8; 16])
    });
    assert!(ok);
    assert_eq!(n, 0);
}

#[path = "common/core_pair.rs"]
mod core_pair;
#[path = "common/join.rs"]
mod join;

// ---- the session core ---------------------------------------------------------

mod core_bulk {
    use std::time::{Duration, Instant};

    use zmux::__private::frame::Dir;
    use zmux::__private::record::Framing;
    use zmux::__private::session::{Config, PipeId, Role, SessionCore, StreamKey};
    use zmux::Chunk;

    const P0: PipeId = PipeId::new(0);

    /// `memory_usage` feeds the memory budgets: it counts what an idle
    /// session really holds (its inline state and heap), not more.
    #[test]
    fn memory_usage_matches_the_heap_of_an_idle_session() {
        let _serial = crate::serial();
        let now = Instant::now();
        let mut s = Box::new(SessionCore::new(Config::default(), Role::Client, None, now).unwrap());
        s.attach_pipe(P0, Framing::ByteStream, now);
        let counted = s.memory_usage() as i64;
        // Measure what the session owns even when it was the first to
        // initialize the process-wide built-in shaping tables.
        let ((), delta) = crate::live_bytes(|| drop(s));
        let held = -delta;
        assert!(
            (counted - held).abs() <= held / 20,
            "memory_usage {counted} B, heap {held} B"
        );
    }

    #[test]
    fn memory_usage_tracks_shaping_budget_capacity() {
        use std::sync::Arc;
        use zmux::shaping::{Budget, ShapedPipe, Shaper};

        let _serial = crate::serial();
        let now = Instant::now();
        let mut s = SessionCore::new(Config::default(), Role::Client, None, now).unwrap();
        let factory = Arc::new(|_: &ShapedPipe| -> Option<Box<dyn Shaper>> { None });
        s.set_shaper_budgeted(Some(factory.clone()), Budget::lightweight())
            .unwrap();
        let before = s.memory_usage() as i64;

        let ((), heap_growth) = crate::live_bytes(|| {
            let mut budget = Budget::lightweight();
            budget.accounts.reserve_exact(16);
            budget.charges.reserve_exact(16);
            budget.charges[0].chains.reserve_exact(16);
            budget.charges[0].chains[0].reserve_exact(16);
            s.set_shaper_budgeted(Some(factory), budget).unwrap();
        });
        assert!(heap_growth > 0);
        assert_eq!(s.memory_usage() as i64 - before, heap_growth);
    }

    type Pair = crate::core_pair::CorePair;

    /// A pair whose B takes four unidirectional streams at once.
    fn pair() -> Pair {
        let mut b = super::fixed_windows();
        b.max_incoming_uni_streams = zmux::UniCredit::Limit(4);
        Pair::new(Config::default(), b)
    }

    /// Moves `total` bytes on one stream; `chunk` writes either copy
    /// slices or reference a shared buffer.
    fn transfer(
        p: &mut Pair,
        send: StreamKey,
        recv: &mut Option<StreamKey>,
        total: usize,
        shared: Option<&Chunk>,
    ) -> (usize, u64) {
        let data = [7u8; 16 * 1024];
        let mut sink = [0u8; 16 * 1024];
        let mut written = 0;
        let mut read = 0;
        let records_before = p.a.diagnostics().records_sent;
        while read < total {
            while written < total {
                let n = match shared {
                    Some(b) => {
                        p.a.write_chunk(send, b.slice(..(total - written).min(b.len())))
                            .unwrap()
                    }
                    None => {
                        p.a.write(send, &data[..(total - written).min(data.len())])
                            .unwrap()
                    }
                };
                if n == 0 {
                    break;
                }
                written += n;
            }
            p.pump();
            let key = *recv.get_or_insert_with(|| p.b.accept(Dir::Uni).unwrap().expect("stream"));
            while let Some((n, _)) = p.b.read(key, &mut sink).unwrap() {
                if n == 0 {
                    break;
                }
                read += n;
            }
            p.pump();
        }
        (read, p.a.diagnostics().records_sent - records_before)
    }

    /// Requests and responses on new bidirectional streams, both ends;
    /// returns the allocations of the `rounds` requests.
    fn request_on_new_stream(p: &mut Pair, rounds: usize) -> u64 {
        let msg = [3u8; 64];
        let mut buf = [0u8; 256];
        let mut total = 0;
        for _ in 0..rounds {
            let ((), n) = super::allocations(|| {
                let s = p.a.open(Dir::Bidi).unwrap();
                assert_eq!(p.a.write(s, &msg).unwrap(), 64);
                p.a.finish(s).unwrap();
                p.pump();
                let r = p.b.accept(Dir::Bidi).unwrap().expect("stream");
                let (n, _) = p.b.read(r, &mut buf).unwrap().expect("data");
                assert_eq!(n, 64);
                assert_eq!(p.b.write(r, &buf[..n]).unwrap(), 64);
                p.b.finish(r).unwrap();
                while p
                    .b
                    .read(r, &mut buf)
                    .unwrap()
                    .is_some_and(|(n, fin)| n > 0 && !fin)
                {}
                p.b.release(r);
                p.pump();
                let (n, _) = p.a.read(s, &mut buf).unwrap().expect("data");
                assert_eq!(n, 64);
                while p
                    .a
                    .read(s, &mut buf)
                    .unwrap()
                    .is_some_and(|(n, fin)| n > 0 && !fin)
                {}
                p.a.release(s);
                p.pump();
            });
            total += n;
        }
        total
    }

    #[test]
    fn a_request_on_a_new_stream_does_not_allocate() {
        let _serial = crate::serial();
        let mut p = pair();
        // Warm up: the stream table and the spare buffers reach their size.
        request_on_new_stream(&mut p, 1000);
        let (n, grew) = super::live_bytes(|| request_on_new_stream(&mut p, 1000));
        assert!(n <= 10, "{n} allocations for 1000 requests on new streams");
        // Nothing accumulates: 1000 streams later the heap is where it was.
        assert!(grew <= 0, "{grew} live bytes more after 1000 requests");
    }

    #[test]
    fn bulk_transfer_does_not_allocate_per_frame() {
        let _serial = crate::serial();
        let mut p = pair();
        let send = p.a.open(Dir::Uni).unwrap();
        let mut recv = None;
        // Warm up: windows and buffers reach their steady size.
        transfer(&mut p, send, &mut recv, 64 << 20, None);
        let ((read, records), n) =
            super::allocations(|| transfer(&mut p, send, &mut recv, 256 << 20, None));
        assert_eq!(read, 256 << 20);
        assert!(records > 10_000, "{records} records");
        // Copied writes go into recycled chunks: at most a chunk (and its
        // shared header) when the transfer starts or ends at a new
        // high-water mark, never per frame.
        assert!(n <= 4, "{n} allocations for {records} records");
    }

    #[test]
    fn owned_records_reuse_the_payload_and_shared_header() {
        let _serial = crate::serial();
        let mut p = Pair::framed(Config::default(), Config::default(), Framing::Records);
        p.pump();
        let send = p.a.open(Dir::Uni).unwrap();
        let mut recv = None;
        // Drain each write before starting the next. A growing number of
        // simultaneously pinned records would measure pool growth as well.
        let mut round = || {
            let mut records = 0;
            for _ in 0..1024 {
                let (read, sent) = transfer(&mut p, send, &mut recv, 16 << 10, None);
                // The carrier has consumed the entire batch. Like the
                // driver, release its views before the next copied write.
                p.out.clear();
                assert_eq!(read, 16 << 10);
                records += sent;
            }
            records
        };
        round();
        let (records, n) = super::allocations(round);
        assert!(records >= 1024);
        assert_eq!(n, 0, "{n} allocations for {records} records");
    }

    #[test]
    fn zero_copy_transfer_does_not_allocate_per_frame() {
        let _serial = crate::serial();
        let mut p = pair();
        let send = p.a.open(Dir::Uni).unwrap();
        let chunk = Chunk::from(vec![9u8; 256 * 1024]);
        // A clone makes the buffer shared, so slicing it allocates nothing.
        let shared = chunk.clone();
        let mut recv = None;
        transfer(&mut p, send, &mut recv, 64 << 20, Some(&shared));
        let ((read, records), n) =
            super::allocations(|| transfer(&mut p, send, &mut recv, 256 << 20, Some(&shared)));
        assert_eq!(read, 256 << 20);
        assert!(records > 10_000, "{records} records");
        assert_eq!(n, 0, "{n} allocations for {records} records");
        // Every reference the stream took is gone once the data is
        // delivered: the application's buffer is never kept for reuse.
        drop(shared);
        assert!(chunk.is_unique(), "the stream still references the buffer");
    }

    /// Moves `total` bytes in 1 MiB steps with the clock running, so that
    /// pipe acknowledgement takes RTT and
    /// delivery-rate samples on both sides.
    fn ticking_transfer(
        p: &mut Pair,
        send: StreamKey,
        recv: &mut Option<StreamKey>,
        total: usize,
        shared: &Chunk,
    ) {
        let mut read = 0;
        while read < total {
            read += transfer(p, send, recv, 1 << 20, Some(shared)).0;
            p.now += Duration::from_micros(250);
            p.a.handle_timeout(p.now);
            p.b.handle_timeout(p.now);
            p.pump();
        }
    }

    #[test]
    fn acknowledged_transfer_does_not_allocate_per_acknowledgement() {
        let _serial = crate::serial();
        let mut p = pair();
        assert!(p.a.features().pipe_ack && p.b.features().pipe_ack);
        let send = p.a.open(Dir::Uni).unwrap();
        let shared = Chunk::from(vec![9u8; 256 * 1024]);
        let mut recv = None;
        ticking_transfer(&mut p, send, &mut recv, 64 << 20, &shared);
        let ((), n) =
            super::allocations(|| ticking_transfer(&mut p, send, &mut recv, 256 << 20, &shared));
        let base = p.a.pipe_stats(P0).unwrap().rtt.base;
        assert!(base.at().is_some(), "no RTT sample from PIPE_ACK");
        assert_eq!(n, 0, "{n} allocations with acknowledgements flowing");
    }
}

// ---- the multipath core ----------------------------------------------------------

/// The per-chunk and per-acknowledgement paths of a multipath session
/// with credit updates and timers running.
mod core_multipath {
    use std::time::{Duration, Instant};

    use super::join::{Joined, join_at_once};
    use zmux::__private::frame::Dir;
    use zmux::__private::listener::{ListenerConfig, ListenerCore};
    use zmux::__private::record::Framing;
    use zmux::__private::session::{
        Config, PipeAuth, PipeId, PipeOptions, Role, Scheduler, SessionCore, StreamKey, TransmitBuf,
    };

    const BS: Framing = Framing::ByteStream;
    const MIB: usize = 1 << 20;
    const IDLE_RECEIVE_LIMIT: usize = 8 * MIB;
    /// What a pipe without a current rate is given at a time. It arrives in
    /// pieces that are copied: each can take a block and its shared handle.
    const SMALL_BATCH: usize = 4096;

    #[derive(Clone, Copy)]
    enum Load {
        Clocked,
        Saturated,
    }

    impl Load {
        /// Bytes made available by the application each millisecond.
        /// The clocked producer offers small bursts that the receiver can
        /// read on the same turn, within its usual receive credit.
        const fn offered(self) -> usize {
            match self {
                Self::Clocked => 128 * 1024,
                Self::Saturated => usize::MAX,
            }
        }
    }

    fn check_idle_receive_pool() {
        let idle = zmux::__private::test_hooks::read_pool_idle_bytes();
        assert!(idle <= IDLE_RECEIVE_LIMIT, "{idle} idle receive bytes");
    }

    struct Pair {
        a: SessionCore,
        b: SessionCore,
        pipes: Vec<PipeId>,
        out: TransmitBuf,
        wire: Vec<u8>,
        now: Instant,
        /// The batches of the sender of at most [`SMALL_BATCH`] so far.
        small: u64,
    }

    fn config(policy: &Scheduler) -> Config {
        let mut c = Config::default();
        c.multipath.steady_attachments = 4;
        c.multipath.pipe_auth = PipeAuth {
            psk: Some(zmux::JoinSecret::new(*b"0123456789abcdef0123456789abcdef")),
            end_to_end: true,
            ..Default::default()
        };
        c.scheduling.scheduler = policy.clone();
        c.timeouts.max_idle_timeout = Some(Duration::from_secs(600));
        c.max_incoming_uni_streams = zmux::UniCredit::Limit(4);
        // A round takes 1 ms at any window, so tuning would rightly keep
        // growing them. The gate is for the frames of settled windows.
        let window = c.windows.initial_connection_receive_window;
        c.windows.initial_stream_receive_window = window;
        c.windows.max_stream_receive_window = zmux::Cap::Fixed(window);
        c.windows.max_connection_receive_window = zmux::Cap::Fixed(window);
        c
    }

    impl Pair {
        /// A multipath pair on pipe 0, then pipe 1 joined through
        /// B's listener.
        fn new(policy: &Scheduler) -> Self {
            let now = Instant::now();
            let mut b_cfg = config(policy);
            b_cfg.test_hooks().locator = b"server".to_vec();
            let mut a = SessionCore::new(config(policy), Role::Client, None, now).unwrap();
            let mut b = SessionCore::new(b_cfg, Role::Server, None, now).unwrap();
            a.attach_pipe(PipeId::new(0), BS, now);
            b.attach_pipe(PipeId::new(0), BS, now);
            let mut p = Self {
                a,
                b,
                pipes: vec![PipeId::new(0)],
                out: TransmitBuf::default(),
                wire: Vec::with_capacity(512 * 1024),
                now,
                small: 0,
            };
            p.pump();
            assert!(p.a.is_multipath() && p.b.is_multipath());
            let id =
                p.a.add_pipe(
                    Some(BS),
                    Some(BS),
                    &PipeOptions::default(),
                    zmux::__private::seal::RecordMode::Trusted,
                    None,
                    now,
                )
                .unwrap();
            // The handshake runs through B's listener.
            let mut listener = ListenerCore::new(ListenerConfig::default());
            let joined = join_at_once(&mut listener, &mut p.a, &mut p.b, id, now);
            assert_eq!(joined, Joined::Attached(id));
            p.pipes.push(id);
            // The pump hands everything over at once, as a carrier with a
            // low-water mark does, which the carrier queue limiter does
            // not pace: the scheduler's own work
            // per chunk and acknowledgement is measured.
            for &q in &p.pipes {
                p.a.set_pipe_low_water(q, true);
                p.b.set_pipe_low_water(q, true);
            }
            for _ in 0..50 {
                p.pump();
                p.tick(Duration::from_millis(2));
            }
            p
        }

        /// Moves everything both sides have to send on every pipe. Each batch
        /// takes its time, so that the pipes show a rate.
        fn pump(&mut self) {
            loop {
                let mut progress = false;
                for i in 0..self.pipes.len() {
                    let pipe = self.pipes[i];
                    for dir in [true, false] {
                        let (from, to) = if dir {
                            (&mut self.a, &mut self.b)
                        } else {
                            (&mut self.b, &mut self.a)
                        };
                        while from.wants_write(pipe) {
                            from.poll_transmit(pipe, self.now, &mut self.out);
                            if self.out.is_empty() {
                                break;
                            }
                            self.wire.clear();
                            self.out.copy_to_vec(&mut self.wire);
                            self.small += u64::from(dir && self.wire.len() <= SMALL_BATCH);
                            self.now += Duration::from_micros(10);
                            let used = to.receive_in_place(pipe, &self.wire, self.now);
                            assert_eq!(used, self.wire.len());
                            let len = self.out.stream_len();
                            from.transmit_progress(pipe.into(), &mut self.out, len, true, self.now);
                            from.pipe_written(pipe, len, self.now);
                            progress = true;
                        }
                    }
                }
                while self.a.poll_event().is_some() {}
                while self.b.poll_event().is_some() {}
                if !progress {
                    return;
                }
            }
        }

        /// Time passes: acknowledgement delays, pings and probation run.
        fn tick(&mut self, by: Duration) {
            self.now += by;
            self.a.handle_timeout(self.now);
            self.b.handle_timeout(self.now);
        }
    }

    /// Moves `total` bytes on one stream, with a millisecond between rounds.
    fn transfer(
        p: &mut Pair,
        send: StreamKey,
        recv: &mut Option<StreamKey>,
        total: usize,
        load: Load,
    ) -> usize {
        let data = [7u8; 16 * 1024];
        let mut sink = [0u8; 64 * 1024];
        let (mut written, mut read) = (0usize, 0);
        while read < total {
            let offered = written.saturating_add(load.offered()).min(total);
            while written < offered {
                let n =
                    p.a.write(send, &data[..(offered - written).min(data.len())])
                        .unwrap();
                if n == 0 {
                    break;
                }
                written += n;
            }
            p.pump();
            let key = *recv.get_or_insert_with(|| p.b.accept(Dir::Uni).unwrap().expect("stream"));
            while let Some((n, _)) = p.b.read(key, &mut sink).unwrap() {
                if n == 0 {
                    break;
                }
                read += n;
            }
            p.pump();
            p.tick(Duration::from_millis(1));
            match load {
                Load::Clocked => assert_eq!(read, written, "clocked burst must drain in one turn"),
                Load::Saturated => check_idle_receive_pool(),
            }
        }
        read
    }

    fn bulk_over_two_pipes(policy: &Scheduler, load: Load) {
        let mut p = Pair::new(policy);
        let send = p.a.open(Dir::Uni).unwrap();
        let mut recv = None;
        assert_eq!(transfer(&mut p, send, &mut recv, 64 * MIB, load), 64 * MIB);
        let before: Vec<u64> = p
            .pipes
            .iter()
            .map(|&q| p.a.pipe_stats(q).unwrap().send.as_ref().unwrap().bytes_sent)
            .collect();
        let (read, n) = super::allocations(|| transfer(&mut p, send, &mut recv, 128 * MIB, load));
        assert_eq!(read, 128 * MIB);
        let sent: Vec<u64> = p
            .pipes
            .iter()
            .zip(&before)
            .map(|(&q, b)| p.a.pipe_stats(q).unwrap().send.as_ref().unwrap().bytes_sent - b)
            .collect();
        // The round robin alternates; `spread-eta` picks the pipe with the
        // earliest arrival, which here (no delay) may stay one. By the rate, a
        // pipe that was never measured gets nothing while another has room.
        if matches!(policy, Scheduler::SpreadRoundRobin) {
            assert!(
                sent.iter().all(|&s| s > MIB as u64),
                "{policy:?}: not spread: {sent:?}"
            );
        }
        let small = p.small;
        let (read, steady) =
            super::allocations(|| transfer(&mut p, send, &mut recv, 128 * MIB, load));
        assert_eq!(read, 128 * MIB);
        assert!(
            p.a.pipe_stats(PipeId::new(0))
                .unwrap()
                .rtt
                .base
                .at()
                .is_some(),
            "no PIPE_ACK RTT sample"
        );

        match load {
            Load::Clocked => {
                eprintln!("{policy:?}: {n}/{steady} clocked allocations");
                assert!(n <= 6, "{policy:?}: {n} allocations for 128 MiB");
                assert!(
                    steady <= 4,
                    "{policy:?}: {steady} allocations for the next 128 MiB"
                );
            }
            Load::Saturated => {
                assert_eq!(p.b.stats().receive.bytes_unread, 0);
                let small = p.small - small;
                eprintln!("{policy:?}: {n}/{steady} allocations, {small} small batches");
                assert!(
                    steady <= 4 + 2 * small,
                    "{policy:?}: {steady} allocations for the next saturated 128 MiB"
                );
                drop(p);
                check_idle_receive_pool();
            }
        }
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "run the same multipath pressure workload as the release gate"
    )]
    fn saturated_multipath_releases_receive_backing_within_the_idle_limit() {
        let _serial = crate::serial();
        assert_eq!(
            zmux::__private::test_hooks::receive_allocator().0,
            IDLE_RECEIVE_LIMIT
        );
        for policy in [
            Scheduler::SpreadRoundRobin,
            Scheduler::SpreadRateWeighted,
            Scheduler::SpreadEta,
        ] {
            bulk_over_two_pipes(&policy, Load::Saturated);
        }
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "debug builds recount the multipath ledger, which allocates: run with --release"
    )]
    fn spread_eta_does_not_allocate_per_chunk_or_ack() {
        let _serial = crate::serial();
        bulk_over_two_pipes(&Scheduler::SpreadEta, Load::Clocked);
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "debug builds recount the multipath ledger, which allocates: run with --release"
    )]
    fn round_robin_does_not_allocate_per_chunk_or_ack() {
        let _serial = crate::serial();
        bulk_over_two_pipes(&Scheduler::SpreadRoundRobin, Load::Clocked);
        bulk_over_two_pipes(&Scheduler::SpreadRateWeighted, Load::Clocked);
    }
}

// ---- the tokio driver ------------------------------------------------------------

mod driver {
    use std::time::Duration;

    use zmux::{Config, PipeIo, Session, VarInt};

    /// A runtime, two sessions over an in-memory carrier, streams ended
    /// every way, close: everything dropped at the end, the runtime too.
    fn lifecycle() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(async {
            // Ahead of the system clock, the paused clock is told apart from
            // it at once, so short waits stay tokio's: the driver's timer
            // thread would otherwise serve the waits of a lifecycle that
            // starts within 100 us of the system clock and free their
            // entries on its own thread, which this thread would count as
            // left behind.
            tokio::time::advance(Duration::from_secs(1)).await;
            let (a, b) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(Session::start(
                PipeIo::new(b),
                zmux::Role::Server,
                Config::default(),
            ));
            let client = Session::start(PipeIo::new(a), zmux::Role::Client, Config::default())
                .await
                .unwrap();
            let server = server.await.unwrap().unwrap();
            let s = server.clone();
            let echo = tokio::spawn(async move {
                while let Ok((mut send, mut recv)) = s.accept_bi().await {
                    let data = recv.read_to_end(1 << 20).await.unwrap_or_default();
                    let _ = send.write_all(&data).await;
                    let _ = send.finish();
                }
            });
            for i in 0..20u8 {
                let (mut send, mut recv) = client.open_bi(None).await.unwrap();
                send.write_all(&vec![i; 10_000]).await.unwrap();
                match i % 3 {
                    0 => {
                        send.finish().unwrap();
                        assert_eq!(recv.read_to_end(1 << 20).await.unwrap().len(), 10_000);
                    }
                    1 => {
                        send.reset(VarInt::from_u32(1)).unwrap();
                    }
                    _ => {
                        // Dropped without finish, a read cancelled.
                        let mut b = [0u8; 4];
                        let _ = tokio::time::timeout(Duration::ZERO, recv.read(&mut b)).await;
                    }
                }
            }
            let _ = client.close(VarInt::ZERO, b"").await;
            let _ = tokio::join!(client.closed(), server.closed());
            echo.await.unwrap();
        });
        drop(rt);
    }

    /// Moves `mib` MiB from A to B through a splicing relay (A–R and R–B
    /// outer sessions) or directly, over a nested session whose pipe is the
    /// stream or on the stream itself; returns the allocations of the
    /// transfer on this thread (the whole runtime).
    ///
    /// The clock is paused (it moves only when every task waits): a pipe
    /// whose reads paused for a burst's gap gives its read buffers back,
    /// and the next read takes fresh ones, an allocation per pause, not per
    /// frame. On a loaded host the thread stalls past that gap at random;
    /// on the paused clock the count does not depend on the host.
    fn relayed(mib: usize, relay: bool, nested: bool) -> u64 {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(async {
            async fn pair() -> (Session, Session) {
                let (a, b) = tokio::io::duplex(256 * 1024);
                let server = tokio::spawn(Session::start(
                    PipeIo::new(b),
                    zmux::Role::Server,
                    crate::fixed_windows(),
                ));
                let client =
                    Session::start(PipeIo::new(a), zmux::Role::Client, crate::fixed_windows())
                        .await
                        .unwrap();
                (client, server.await.unwrap().unwrap())
            }
            let (a, ra) = pair().await;
            let (rb, b) = if relay {
                pair().await
            } else {
                (a.clone(), ra.clone())
            };
            let splice = relay.then(|| {
                tokio::spawn(async move {
                    let (s_in, r_in) = ra.accept_bi().await.unwrap();
                    let (s_out, r_out) = rb.open_bi(Some(&r_in.preamble())).await.unwrap();
                    zmux::helpers::splice(
                        (s_in, r_in),
                        (s_out, r_out),
                        zmux::helpers::SpliceOptions::default(),
                    )
                    .await
                    .unwrap()
                })
            });
            let (src, dst) = if nested {
                let accept = tokio::spawn(async move {
                    let (s, r) = b.accept_bi().await.unwrap();
                    Session::start(
                        zmux::stream_pipe(s, r),
                        zmux::Role::Server,
                        crate::fixed_windows(),
                    )
                    .await
                    .unwrap()
                });
                let pipe = a.open_pipe_stream(&zmux::Preamble::new()).await.unwrap();
                let x = Session::start(pipe, zmux::Role::Client, crate::fixed_windows())
                    .await
                    .unwrap();
                (x, accept.await.unwrap())
            } else {
                (a, b)
            };
            let (mut send, _r) = src.open_bi(None).await.unwrap();
            let chunk = vec![5u8; 64 * 1024];
            send.write_all(&chunk).await.unwrap();
            let (_s, mut recv) = dst.accept_bi().await.unwrap();
            let mut got = 0;
            let mut buf = vec![0u8; 64 * 1024];
            let before = super::ALLOCATIONS.with(std::cell::Cell::get);
            let writer = tokio::spawn(async move {
                for _ in 0..mib * 16 {
                    send.write_all(&chunk).await.unwrap();
                }
                send
            });
            while got < mib * 1024 * 1024 {
                got += recv.read(&mut buf).await.unwrap().unwrap();
            }
            let after = super::ALLOCATIONS.with(std::cell::Cell::get);
            drop(writer.await.unwrap());
            if let Some(s) = splice {
                s.abort();
                let _ = s.await;
            }
            after - before
        })
    }

    /// The relay helper and the stream carriers hand data over as shared
    /// chunks without allocating per frame: 32 MiB more (2048 more records
    /// of 16 KiB, 512 more chunks of 64 KiB) cost no more than a few
    /// high-water growths of the session's queues, and the lease of each
    /// chunk the relay reads. Read buffers the reader
    /// moved on from are copied out into pooled blocks when the bound on
    /// retired buffers asks for it, which allocates nothing once the pool
    /// holds them.
    ///
    /// A run of each shape first warms the process-wide pools (receive
    /// blocks, send chunks), so neither count depends on what the tests
    /// before this one left in them.
    #[test]
    fn relaying_and_nesting_allocate_nothing_per_frame() {
        let _serial = crate::serial();
        for (relay, nested) in [(false, false), (true, false), (false, true), (true, true)] {
            relayed(8, relay, nested);
            let small = relayed(8, relay, nested);
            let large = relayed(40, relay, nested);
            // A chunk read is a lease counted against the session's budget,
            // and a lease owns its bytes in one small allocation: the relay
            // takes 512 more chunks of 64 KiB, each of them a few of those.
            let leases = if relay { 8 * 512 } else { 0 };
            assert!(
                large <= small + 16 + leases,
                "relay {relay}, nested {nested}: {small} allocations for 8 MiB, {large} for 40 MiB"
            );
        }
    }

    #[test]
    fn a_driver_lifecycle_gives_back_every_byte() {
        let _serial = crate::serial();
        // Warm up: the runtime's and the process's lazily created state.
        lifecycle();
        lifecycle();
        // The last stream view may outlive its reader. In that order
        // return_streaming cannot reclaim the shared tail. In the opposite
        // order it caches the whole root and the BytesMut shared header.
        // Take both samples with the same empty receive cache.
        let _trim = zmux::__private::test_hooks::manual_receive_trim();
        let ((), grew) = super::live_bytes(|| {
            lifecycle();
            zmux::__private::test_hooks::reclaim_read_buffers();
        });
        assert_eq!(grew, 0, "{grew} live bytes left after a driver lifecycle");
    }
}

// ---- Sealed records -----------------------------------------------------------

mod sealed_records {
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use tokio::io::AsyncWrite;
    use zmux::__private::seal::{Opener, Sealer, aes_256_gcm, chacha20_poly1305};

    use super::{allocations, serial};

    const KEY: [u8; 32] = [0x33; 32];
    const RECORD: usize = 16 * 1024;

    fn pair(c: &'static zmux::__private::seal::Cipher) -> (Sealer, Opener) {
        (Sealer::new(c, KEY.to_vec()), Opener::new(c, KEY.to_vec()))
    }

    /// Records sealed and opened in place allocate nothing.
    #[test]
    fn in_place_records_do_not_allocate() {
        let _serial = serial();
        for c in [aes_256_gcm(), chacha20_poly1305()] {
            let (mut s, mut o) = pair(c);
            let mut record = vec![7; RECORD + 16];
            let mut unit = Vec::with_capacity(RECORD + 16);
            // The first record of a key expands it.
            s.seal_in_place(&mut record).unwrap();
            o.open_in_place(&mut record).unwrap();
            let ((), n) = allocations(|| {
                for _ in 0..64 {
                    s.seal_in_place(&mut record).unwrap();
                    assert_eq!(o.open_in_place(&mut record).unwrap().len(), RECORD);
                    unit.clear();
                    s.seal_into(&record[..1024], &mut unit).unwrap();
                    o.open_in_place(&mut unit).unwrap();
                }
            });
            assert_eq!(n, 0);
        }
    }

    /// One record written and read back through the tokio driver's Sealed
    /// halves, polled on this thread.
    fn tokio_round(
        r: &mut zmux::__private::test_hooks::SealedReadHalf,
        w: &mut Pin<Box<dyn AsyncWrite + Send>>,
        data: &[u8],
    ) {
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Ok(n)) = w.as_mut().poll_write(&mut cx, data) else {
            panic!("the record was not taken")
        };
        assert_eq!(n, data.len());
        let Poll::Ready(Ok(Some(record))) = r.poll_record(&mut cx) else {
            panic!("the record was not read")
        };
        assert_eq!(record.as_ref(), data);
    }

    /// In the steady state the tokio driver's Sealed records allocate
    /// nothing, on either side.
    #[test]
    fn tokio_sealed_records_do_not_allocate() {
        let _serial = serial();
        let (s, o) = pair(aes_256_gcm());
        let (near, far) = tokio::io::duplex(4 * RECORD);
        let (mut r, _) =
            zmux::__private::test_hooks::tokio_sealed_halves(far, pair(aes_256_gcm()).0, o);
        let (_, mut w) =
            zmux::__private::test_hooks::tokio_sealed_halves(near, s, pair(aes_256_gcm()).1);
        let data = vec![9; RECORD];
        // Warm-up: the first unit's buffer and the pipe's.
        for _ in 0..4 {
            tokio_round(&mut r, &mut w, &data);
        }
        let ((), n) = allocations(|| {
            for _ in 0..64 {
                tokio_round(&mut r, &mut w, &data);
            }
        });
        assert_eq!(n, 0);
    }

    #[cfg(feature = "blocking")]
    mod blocking {
        use super::{RECORD, allocations, chacha20_poly1305, pair, serial};
        use std::collections::VecDeque;
        use std::io::{Read, Write};
        use std::sync::{Arc, Mutex};
        /// An in-memory byte pipe of fixed capacity.
        #[derive(Clone)]
        struct Ring(Arc<Mutex<VecDeque<u8>>>);

        impl Read for Ring {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().read(buf)
            }
        }

        impl Write for Ring {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let mut q = self.0.lock().unwrap();
                assert!(q.len() + buf.len() <= q.capacity(), "the ring is full");
                q.extend(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        /// In the steady state the std driver's Sealed records allocate
        /// nothing, on either side.
        #[test]
        fn blocking_sealed_records_do_not_allocate() {
            let _serial = serial();
            let (s, o) = pair(chacha20_poly1305());
            let ring = Ring(Arc::new(Mutex::new(VecDeque::with_capacity(4 * RECORD))));
            let (mut r, mut w) =
                zmux::__private::test_hooks::blocking_sealed_halves(ring.clone(), ring, s, o);
            let data = vec![9; RECORD];
            for _ in 0..4 {
                w.write_all(&data).unwrap();
                assert_eq!(r.read_record().unwrap().unwrap().as_ref(), data);
            }
            let ((), n) = allocations(|| {
                for _ in 0..64 {
                    w.write_all(&data).unwrap();
                    assert_eq!(r.read_record().unwrap().unwrap().as_ref(), data);
                }
            });
            assert_eq!(n, 0);
        }
    }
}
// ---- non-blocking writes, readiness and channel routing -----------------------

mod steady_state {
    use std::task::{Context, Poll, Waker};

    use bytes::Bytes;
    use zmux::__private::record::Framing;
    use zmux::__private::seal::{
        Opener, SealedRead, SealedReader, SealedWriter, Sealer, aes_256_gcm,
    };
    use zmux::{Config, PipeIo, Session};

    use super::{allocations, serial};

    /// `try_write` and a ready `poll_writable` (its wait slot) allocate
    /// nothing per call once the stream's buffers reached their size.
    #[test]
    fn try_write_and_readiness_do_not_allocate_per_call() {
        let _serial = serial();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (a, b) = tokio::io::duplex(256 * 1024);
            let server = tokio::spawn(Session::start(
                PipeIo::new(b),
                zmux::Role::Server,
                Config::default(),
            ));
            let client = Session::start(PipeIo::new(a), zmux::Role::Client, Config::default())
                .await
                .unwrap();
            let server = server.await.unwrap().unwrap();
            let (mut send, _r) = client.open_bi(None).await.unwrap();
            send.write_all(b"x").await.unwrap();
            let (_s, mut recv) = server.accept_bi().await.unwrap();
            let mut one = [0u8; 1];
            recv.read_exact(&mut one).await.unwrap();
            let data = [5u8; 1024];
            let mut sink = vec![0u8; 64 * 1024];
            let mut total = 0;
            for round in 0..48 {
                let (written, n) = allocations(|| {
                    let mut cx = Context::from_waker(Waker::noop());
                    let mut written = 0;
                    for _ in 0..16 {
                        if !matches!(send.poll_writable(&mut cx), Poll::Ready(Ok(_))) {
                            break;
                        }
                        written += send.try_write(&data).unwrap();
                    }
                    written
                });
                // Warm-up rounds first: the stream's chunks reach their size.
                if round >= 16 {
                    total += n;
                }
                recv.read_exact(&mut sink[..written]).await.unwrap();
            }
            assert!(total <= 2, "{total} allocations for 512 writes");
            drop((send, recv, client, server));
        });
    }

    /// Snapshots taken over and over in the memory of one allocate nothing.
    #[test]
    fn a_reused_snapshot_does_not_allocate() {
        let _serial = serial();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (a, b) = tokio::io::duplex(256 * 1024);
            let (client, server) = tokio::join!(
                Session::start(PipeIo::new(a), zmux::Role::Client, Config::default()),
                Session::start(PipeIo::new(b), zmux::Role::Server, Config::default()),
            );
            let (client, server) = (client.unwrap(), server.unwrap());
            let mut snapshot = client.snapshot();
            let ((), n) = allocations(|| {
                for _ in 0..1000 {
                    client.snapshot_into(&mut snapshot);
                }
            });
            assert_eq!((snapshot.pipes.len(), n), (1, 0));
            drop((client, server));
        });
    }

    /// A channel datagram routed to its pipe is a slice of the datagram:
    /// nothing is allocated per datagram.
    #[test]
    fn channel_routing_does_not_allocate() {
        let _serial = serial();
        let demux = zmux::adapter::ChannelDemux::new();
        let seen = std::sync::Arc::new(zmux::__private::atomic::AtomicU64::new(0));
        let s = seen.clone();
        let _reg = demux.register(
            5,
            zmux::adapter::ChannelReceiver::new(move |f: Bytes| {
                s.fetch_add(f.len() as u64, std::sync::atomic::Ordering::Relaxed);
            }),
        );
        let mut d = vec![5u8];
        d.extend_from_slice(&[1u8; 1200]);
        let datagram = Bytes::from(d);
        // The first clone of a vector's Bytes makes it shared (one
        // allocation, the buffer's, not the routing's).
        assert!(demux.deliver(datagram.clone()));
        let (routed, n) = allocations(|| (0..1000).all(|_| demux.deliver(datagram.clone())));
        assert!(routed);
        assert_eq!(n, 0);
        assert_eq!(seen.load(std::sync::atomic::Ordering::Relaxed), 1001 * 1200);
    }

    /// The Sealed record codec on a message carrier, sealed and opened
    /// through its own buffers, allocates nothing in the steady state.
    #[test]
    fn sealed_reader_and_writer_on_messages_do_not_allocate() {
        let _serial = serial();
        let key = [0x44u8; 32];
        let mut w = SealedWriter::new(Framing::Records, Sealer::new(aes_256_gcm(), key.to_vec()));
        let mut r = SealedReader::new(
            Framing::Records,
            Opener::new(aes_256_gcm(), key.to_vec()),
            Vec::new(),
            None,
        );
        let plain = vec![3u8; 8 * 1024];
        let round = |w: &mut SealedWriter, r: &mut SealedReader| {
            w.seal(&plain).unwrap();
            let unit = w.pending().clone();
            let space = r.space();
            space[..unit.len()].copy_from_slice(&unit);
            r.filled(unit.len()).unwrap();
            w.wrote(unit.len()).unwrap();
            drop(unit);
            let SealedRead::Record(record) = r.read().unwrap() else {
                panic!("record not available");
            };
            assert_eq!(record.as_ref(), plain);
        };
        for _ in 0..4 {
            round(&mut w, &mut r);
        }
        let ((), n) = allocations(|| {
            for _ in 0..64 {
                round(&mut w, &mut r);
            }
        });
        assert_eq!(n, 0);
    }
}
