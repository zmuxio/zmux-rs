//! Shared fixed-rate, fixed-delay pipes for the multipath benchmarks.
use super::{MEASURE_CPU, STEP};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[path = "../../tests/common/join.rs"]
mod join;

use join::{Joined, join_at_once};
use zmux::__private::frame::{Dir, Frame, Gates};
use zmux::__private::listener::{ListenerConfig, ListenerCore};
use zmux::__private::record::{Event as R, Framing, RecordReader};
use zmux::__private::session::{
    Config, PipeAuth, PipeId, PipeOptions, PipeWrite, Role, Scheduler, SessionCore, StreamKey,
    TransmitBuf,
};
use zmux::adapter::ChunkBuffer;

const BS: Framing = Framing::ByteStream;

fn cpu(enabled: bool) -> Duration {
    if enabled {
        thread_cpu()
    } else {
        Duration::ZERO
    }
}

/// The CPU time of the calling thread.
#[cfg(unix)]
fn thread_cpu() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid timespec for the call to write.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

#[cfg(windows)]
fn thread_cpu() -> Duration {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadTimes};
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: all four outputs are distinct, live FILETIMEs. The pseudo
    // handle names the calling thread and needs no close.
    let ok = unsafe {
        GetThreadTimes(
            GetCurrentThread(),
            &raw mut created,
            &raw mut exited,
            &raw mut kernel,
            &raw mut user,
        )
    };
    assert_ne!(ok, 0);
    let ticks = |t: FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
    Duration::from_nanos((ticks(kernel) + ticks(user)) * 100)
}

/// Other platforms use elapsed time.
#[cfg(not(any(unix, windows)))]
fn thread_cpu() -> Duration {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed()
}

/// The carrier's low-water mark: the sender writes while less is unsent.
const LOWAT: usize = 32 * 1024;

/// One direction of a pipe: a FIFO of `rate` bytes per step and a delay.
struct Line {
    rate: usize,
    delay: u32,
    queue: VecDeque<u8>,
    flight: VecDeque<(u64, Vec<u8>)>,
}

impl Line {
    fn new(mbit: usize, delay_steps: u32) -> Self {
        Self {
            rate: mbit * 1_000_000 / 8 / (1_000_000 / STEP.as_micros() as usize),
            delay: delay_steps,
            queue: VecDeque::new(),
            flight: VecDeque::new(),
        }
    }

    /// Moves a step's worth of bytes onto the wire; returns what arrives.
    fn step(&mut self, step: u64) -> Vec<u8> {
        let n = self.queue.len().min(self.rate);
        if n > 0 {
            let bytes: Vec<u8> = self.queue.drain(..n).collect();
            self.flight.push_back((step + u64::from(self.delay), bytes));
        }
        let mut out = Vec::new();
        while self.flight.front().is_some_and(|f| f.0 <= step) {
            out.extend(self.flight.pop_front().unwrap().1);
        }
        out
    }
}

struct Pipe {
    id: u64,
    fwd: Line,
    rev: Line,
    b_attached: bool,
    reader: RecordReader,
    rev_reader: RecordReader,
    /// The receiver's read buffer and its identity.
    rbuf: ChunkBuffer,
}

/// The receiver's read buffer (the driver's `READ_BUFFER`).
const READ_BUFFER: usize = 128 * 1024;

#[derive(Default)]
pub(super) struct Cost {
    pub(super) accepted: u64,
    pub(super) send: Duration,
    pub(super) ack: Duration,
    pub(super) timers: Duration,
    pub(super) chunks: u64,
    pub(super) acks: u64,
    pub(super) data: u64,
    pub(super) recv: Duration,
    pub(super) app_read: Duration,
    pub(super) read_bytes: u64,
}

pub(super) struct Net {
    pub(super) limit: u64,
    pub(super) a: SessionCore,
    pub(super) b: SessionCore,
    start: Instant,
    pub(super) step: u64,
    pipes: Vec<Pipe>,
    listener: ListenerCore,
    out: TransmitBuf,
    keys: Vec<StreamKey>,
    b_keys: Vec<StreamKey>,
    pub(super) chunk: Vec<u8>,
    pub(super) cost: Cost,
    /// Received data copied instead of referenced.
    copy: bool,
}

fn config(policy: &Scheduler, streams: usize, fixed: bool) -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 8;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"0123456789abcdef0123456789abcdef")),
        end_to_end: true,
        ..Default::default()
    };
    c.scheduling.scheduler = policy.clone();
    c.timeouts.max_idle_timeout = Some(Duration::from_secs(600));
    if streams > 1 {
        c.max_incoming_streams = 1 << 16;
    }
    if fixed {
        c.windows.initial_connection_receive_window = 32 << 20;
        c.windows.initial_stream_receive_window = 32 << 20;
        c.windows.max_stream_receive_window = zmux::Cap::Fixed(32 << 20);
        c.windows.max_connection_receive_window = zmux::Cap::Fixed(32 << 20);
    }
    c
}

impl Net {
    pub(super) fn new(
        policy: &Scheduler,
        specs: &[(usize, u32)],
        streams: usize,
        fixed: bool,
        configure: impl FnOnce(&mut Config, &mut Config),
    ) -> Self {
        let start = Instant::now();
        let mut a_cfg = config(policy, streams, fixed);
        let mut b_cfg = config(policy, streams, fixed);
        configure(&mut a_cfg, &mut b_cfg);
        b_cfg.test_hooks().locator = b"server".to_vec();
        let mut a = SessionCore::new(a_cfg, Role::Client, None, start).unwrap();
        let mut b = SessionCore::new(b_cfg, Role::Server, None, start).unwrap();
        a.attach_pipe(PipeId::new(0), BS, start);
        b.attach_pipe(PipeId::new(0), BS, start);
        a.set_pipe_low_water(PipeId::new(0), true);
        b.set_pipe_low_water(PipeId::new(0), true);
        let pipe = |id, (mbit, delay): (usize, u32), b_attached| Pipe {
            id,
            fwd: Line::new(mbit, delay),
            rev: Line::new(mbit, delay),
            b_attached,
            reader: RecordReader::new(1 << 20),
            rev_reader: RecordReader::new(1 << 20),
            rbuf: ChunkBuffer::default(),
        };
        let mut n = Self {
            a,
            b,
            start,
            step: 0,
            pipes: vec![pipe(0, specs[0], true)],
            listener: ListenerCore::new(ListenerConfig::default()),
            out: TransmitBuf::default(),
            keys: Vec::new(),
            b_keys: Vec::new(),
            chunk: vec![0x5a; 64 * 1024],
            cost: Cost::default(),
            limit: 0,
            copy: std::env::var("MPSCHED_RECV").is_ok_and(|v| v == "copy"),
        };
        n.run(500_000 / STEP.as_micros() as u64);
        assert!(n.a.is_multipath(), "multipath negotiated");
        for &spec in &specs[1..] {
            let id =
                n.a.add_pipe(
                    Some(BS),
                    Some(BS),
                    &PipeOptions::default(),
                    zmux::__private::seal::RecordMode::Trusted,
                    None,
                    n.now(),
                )
                .unwrap();
            let now = n.now();
            let joined = join_at_once(&mut n.listener, &mut n.a, &mut n.b, id, now);
            assert_eq!(joined, Joined::Attached(id));
            n.a.set_pipe_low_water(id, true);
            n.pipes.push(pipe(id.get(), spec, true));
        }
        n.run(2_000_000 / STEP.as_micros() as u64);
        for _ in 0..streams {
            n.keys.push(n.a.open(Dir::Bidi).unwrap());
        }
        n.cost = Cost::default();
        n.limit = u64::MAX;
        n
    }

    fn now(&self) -> Instant {
        self.start + STEP * self.step as u32
    }

    pub(super) fn run(&mut self, steps: u64) {
        for _ in 0..steps {
            self.one_step();
        }
    }

    pub(super) fn one_step(&mut self) {
        let now = self.now();
        for &k in &self.keys {
            while self.cost.accepted < self.limit {
                let size = self
                    .chunk
                    .len()
                    .min((self.limit - self.cost.accepted) as usize);
                let n = self.a.write(k, &self.chunk[..size]).unwrap();
                self.cost.accepted += n as u64;
                if n == 0 {
                    break;
                }
            }
        }
        // Offer both pipes a turn before advancing the clock. A single
        // turn per tick would throttle RR to one chunk per pipe per tick.
        loop {
            let mut progress = false;
            for i in 0..self.pipes.len() {
                let id = PipeId::new(self.pipes[i].id);
                // A's writes, timed.
                let unsent = self.pipes[i].fwd.queue.len();
                self.a.set_pipe_unsent(id, unsent as u64, now);
                if unsent >= LOWAT.max(self.pipes[i].fwd.rate) {
                    self.a
                        .pipe_write(id, PipeWrite::returned(now, now, 0, 0, true), now);
                    continue;
                }
                self.a
                    .pipe_write(id, PipeWrite::returned(now, now, 0, 0, false), now);
                let t = cpu(MEASURE_CPU);
                let wants = self.a.wants_write(id);
                if wants {
                    self.a.poll_transmit(id, now, &mut self.out);
                }
                self.cost.send += cpu(MEASURE_CPU).checked_sub(t).unwrap();
                if !wants || self.out.is_empty() {
                    continue;
                }
                let mut v = Vec::new();
                self.out.copy_to_vec(&mut v);
                self.a.pipe_written(id, v.len() as u64, now);
                let p = &mut self.pipes[i];
                let mut input = &v[..];
                while let Ok(Some(ev)) = p.reader.read(&mut input, &Gates::ALL) {
                    if let R::Frame(Frame::Stream(f)) = ev {
                        self.cost.chunks += 1;
                        self.cost.data += f.data.len() as u64;
                    }
                }
                p.fwd.queue.extend(v);
                progress = true;
            }
            if !progress {
                break;
            }
        }
        for i in 0..self.pipes.len() {
            let id = PipeId::new(self.pipes[i].id);
            // B's writes (acknowledgements and credit).
            if self.pipes[i].b_attached {
                for _ in 0..16 {
                    if !self.b.wants_write(id) {
                        break;
                    }
                    self.b.poll_transmit(id, now, &mut self.out);
                    if self.out.is_empty() {
                        break;
                    }
                    let mut v = Vec::new();
                    self.out.copy_to_vec(&mut v);
                    self.b.pipe_written(id, v.len() as u64, now);
                    self.pipes[i].rev.queue.extend(v);
                }
            }
            let fwd = self.pipes[i].fwd.step(self.step);
            if !fwd.is_empty() {
                self.feed_b(i, &fwd, now);
            }
            let rev = self.pipes[i].rev.step(self.step);
            if !rev.is_empty() {
                let p = &mut self.pipes[i];
                let mut input = &rev[..];
                while let Ok(Some(ev)) = p.rev_reader.read(&mut input, &Gates::ALL) {
                    if let R::Frame(Frame::PipeAck(_)) = ev {
                        self.cost.acks += 1;
                    }
                }
                let t = cpu(MEASURE_CPU);
                self.a.receive(id, &rev, now);
                self.cost.ack += cpu(MEASURE_CPU).checked_sub(t).unwrap();
            }
        }
        self.read_b();
        self.step += 1;
        let now = self.now();
        let t = cpu(MEASURE_CPU);
        self.a.handle_timeout(now);
        self.cost.timers += cpu(MEASURE_CPU).checked_sub(t).unwrap();
        self.b.handle_timeout(now);
        while self.a.poll_event().is_some() {}
    }

    fn feed_b(&mut self, i: usize, bytes: &[u8], now: Instant) {
        let p = &mut self.pipes[i];
        if p.b_attached {
            let t = cpu(MEASURE_CPU);
            if self.copy {
                self.b.receive(PipeId::new(p.id), bytes, now);
            } else {
                // Reads of at most 64 KiB into the pipe's read buffer, a
                // fresh one when it has no room; an incomplete record stays
                // for the next read.
                for part in bytes.chunks(64 * 1024) {
                    if p.rbuf.remaining_capacity() < part.len() {
                        let mut fresh = ChunkBuffer::with_capacity(READ_BUFFER);
                        fresh.extend_from_slice(p.rbuf.as_ref());
                        p.rbuf = fresh;
                    }
                    p.rbuf.extend_from_slice(part);
                    let data = p.rbuf.publish();
                    let used = self.b.receive_shared(PipeId::new(p.id), &data, now);
                    let remaining = &data[used..];
                    if p.rbuf.remaining_capacity() < remaining.len() {
                        p.rbuf = ChunkBuffer::with_capacity(READ_BUFFER);
                    }
                    p.rbuf.extend_from_slice(remaining);
                }
            }
            self.cost.recv += cpu(MEASURE_CPU).checked_sub(t).unwrap();
        }
    }

    fn read_b(&mut self) {
        while let Ok(Some(k)) = self.b.accept(Dir::Bidi) {
            self.b_keys.push(k);
        }
        let mut buf = vec![0u8; 64 * 1024];
        let t = cpu(MEASURE_CPU);
        for &k in &self.b_keys {
            while let Ok(Some((n, _))) = self.b.read(k, &mut buf) {
                if n == 0 {
                    break;
                }
                self.cost.read_bytes += n as u64;
            }
        }
        self.cost.app_read += cpu(MEASURE_CPU).checked_sub(t).unwrap();
        while self.b.poll_event().is_some() {}
    }
}
