//! Idle live heap measured by requested layout size, independent of the
//! allocator's size classes. The first valid measurement for each platform and
//! method is a fixed anchor. Improvements leave that
//! anchor intact. A full Linux run requires a matching calibration.
//! Diagnostic subsets report their absolute bounds separately.
//!
//! Release builds only (futures are larger in debug builds): CI runs
//! `cargo test --release --all-features --test footprint`. N sessions after a
//! warm-up, both ends in this process, the carrier's user-space state
//! included (in-memory pipes' buffers, or TCP sockets on loopback), no idle
//! timeout or keep-alive, after the idle pipes gave their buffers back, as
//! the floor of the heap over a window ([`settled`]). The public two-pipe
//! gate steps a manual clock and takes one cut after the barrier.

// A global allocator can only be implemented with unsafe code.
#![allow(unsafe_code)]
#![allow(
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    reason = "test and bench values are small and bounded; checked conversions would only add noise"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "short conventional names in scenario code"
)]

#[path = "common/clock.rs"]
mod clock;
#[path = "common/core_pair.rs"]
mod core_pair;
use zmux::{ClockDomain, MonotonicClock};

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use zmux::__private::atomic::AtomicI64;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use zmux::__private::frame::Dir;
use zmux::__private::record::Framing;
use zmux::__private::session::{self as core, PipeId, Role};
use zmux::__private::varint;
use zmux::sched::Scheduler;
use zmux::{
    Config, Listener, ListenerConfig, OutboundState, PipeAuth, PipeHint, PipeIo, PipeOptions,
    Session,
};

struct Counting;

static LIVE: AtomicI64 = AtomicI64::new(0);
static SIZES: [AtomicI64; 16384] = [const { AtomicI64::new(0) }; 16384];
fn charge(size: usize, change: i64) {
    LIVE.fetch_add(change * size as i64, Relaxed);
    if let Some(count) = SIZES.get(size) {
        count.fetch_add(change, Relaxed);
    }
}

// SAFETY: forwards to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        charge(l.size(), 1);
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc(l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        charge(l.size(), 1);
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        charge(l.size(), -1);
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        charge(l.size(), -1);
        charge(n, 1);
        // SAFETY: forwarded unchanged.
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// The live heap, without the buffers of the process-wide read pool (a
/// shared pool is not any session's footprint).
fn live() -> i64 {
    LIVE.load(Relaxed) - zmux::__private::test_hooks::read_pool_idle_bytes() as i64
}

/// The public gates use exact batch totals. The two internal diagnostics
/// retain their original per-end regression checks as well.
struct Row {
    name: &'static str,
    bound: Option<u64>,
    per_end: Option<u64>,
    calibration: Calibration,
}

/// Five independent all-feature release runs of 0a324c79 with this harness,
/// System allocator, Tokio current-thread driver with paused time for
/// public rows, equal warm-up and the populations and barriers below.
/// Sample zero is the immutable batch anchor, including fractional means.
/// The allowance is the observed range in bytes for the entire batch.
/// Diagnostic runs using different runtimes or carriers are uncalibrated.
struct Calibration {
    count: usize,
    totals: [u64; 5],
    allowance: u64,
}

impl Calibration {
    fn reference(&self, count: usize) -> Option<(u64, u64)> {
        static MATCHES: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
            cfg!(all(
                target_os = "linux",
                target_arch = "x86_64",
                target_env = "gnu",
                target_pointer_width = "64",
                feature = "blocking",
                feature = "seal-chacha"
            )) && include_str!("../Cargo.lock").contains("name = \"tokio\"\nversion = \"1.54.2\"")
                && std::process::Command::new("timeout")
                    .args(["-k", "1s", "10s", "rustc", "-V"])
                    .output()
                    .is_ok_and(|v| {
                        v.status.success() && v.stdout == b"rustc 1.100.0 (0ef1bc386 2026-11-09)\n"
                    })
        });
        assert_eq!(count, self.count);
        if [
            "FOOTPRINT_SESSIONS_ONLY",
            "FOOTPRINT_PUBLIC_ONLY",
            "FOOTPRINT_MP_ONLY",
        ]
        .iter()
        .any(|key| std::env::var_os(key).is_some())
        {
            return None;
        }
        // The relative baseline holds only for the calibrated toolchain and
        // dependency set; elsewhere the absolute bound alone applies.
        if !*MATCHES {
            return None;
        }
        assert_eq!(
            self.allowance,
            self.totals.iter().max().unwrap() - self.totals.iter().min().unwrap()
        );
        Some((self.totals[0], self.allowance))
    }
}

impl Row {
    fn check(&self, bytes: i64, count: usize) {
        let total = u64::try_from(bytes).expect("positive live heap increment");
        let n = count as u64;
        let reference = self.calibration.reference(count);
        let anchor = reference.map(|(first, _)| first);
        let spread = reference.map_or(0, |(_, range)| range);
        println!(
            "FOOTPRINT {} total={total} B N={n} mean={} B anchor={anchor:?} spread={spread} B bound={:?}",
            self.name,
            total as f64 / n as f64,
            self.bound
        );
        if let Some(limit) = self.bound {
            assert!(
                total <= limit * n,
                "{} exceeds its absolute bound",
                self.name
            );
        }
        if let Some(per_end) = self.per_end {
            assert!(
                total <= per_end * n + spread,
                "{} exceeds its per-end baseline",
                self.name
            );
        }
        if let Some(first) = anchor {
            assert!(
                total <= first + spread,
                "{} exceeds its regression anchor and spread",
                self.name
            );
        }
    }
}

/// Anchors for 64-bit Apple and Linux targets. Each standard mutex on Apple
/// platforms owns a 64-byte heap allocation and a pointer to it; on Linux
/// it is a word in its structure.
const fn anchor(apple: u64, linux_arm64: u64, linux_x86_64: u64) -> Option<u64> {
    if cfg!(target_vendor = "apple") {
        Some(apple)
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Some(linux_arm64)
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some(linux_x86_64)
    } else {
        None
    }
}

/// One single-pipe end. The close-ack deadline shares the close frame;
/// an independent lane-zero position is needed only after a lane opens.
/// Datagram scheduler state is allocated separately when negotiated.
/// The Linux x86-64 measurement includes the live receive-credit grants,
/// send backing domain and ACK delivery evidence. Receive arenas and the
/// write registry are allocated only when used. `benches/z19.rs` tracks per-session
/// totals separately from the shared budget (96 B on Linux x86-64).
/// Private budgets keep public scheduling and reporting state lazy.
const CORE: Row = Row {
    name: "idle core per session",
    bound: None,
    per_end: anchor(4432, 4120, 4296),
    calibration: Calibration {
        count: 1_000,
        totals: [4_295_821, 4_295_933, 4_295_764, 4_296_287, 4_296_039],
        allowance: 523,
    },
};

/// An idle stream, per end (both ends: bound 1.5 KiB).
const STREAM: Row = Row {
    name: "idle stream per end",
    bound: Some(768),
    per_end: anchor(701, 701, 671),
    calibration: Calibration {
        count: 19_998,
        totals: [12_977_361, 12_977_358, 12_977_366, 12_977_362, 12_977_360],
        allowance: 8,
    },
};

/// An idle session, both ends, over an in-memory pipe (its buffers
/// counted), N = 200 after a warm-up.
/// The x86-64 Linux anchor includes the established carrier, credit
/// state and shaping-byte history from the bootstrap. The mutexes of a
/// pair take 1152 bytes more on Apple platforms (see `anchor`).
const PAIR_MEMORY: Row = Row {
    name: "idle session pair, in-memory pipe",
    bound: Some(if cfg!(target_vendor = "apple") {
        17_408 + 1_152
    } else {
        17_408
    }),
    per_end: None,
    calibration: Calibration {
        count: 200,
        totals: [3_399_600; 5],
        allowance: 0,
    },
};

/// The same over loopback TCP (the sockets' user-space state counted).
/// The first record of a pipe is acknowledged at once,
/// so the paced state of a carrier without a low-water mark exists
/// from the first round trip rather than after the acknowledgement delay.
const PAIR_TCP: Row = Row {
    name: "idle session pair, loopback TCP",
    bound: Some(17_408),
    per_end: None,
    calibration: Calibration {
        count: 200,
        totals: [3_273_952; 5],
        allowance: 0,
    },
};

/// An idle multipath session, both ends, two pipe pairs (the second
/// standby) over loopback TCP, 200 pairs after releasing 200 pairs, measured
/// after stepping a shared clock through the busy period. The specification
/// allows 48 KiB. The x86-64 Linux anchor includes the current Join and
/// per-direction delivery evidence, with empty incremental scheduling
/// tables allocated only when needed.
const MULTIPATH: Row = Row {
    name: "idle multipath session pair, two pipes",
    bound: Some(49_152),
    per_end: None,
    calibration: Calibration {
        count: MP_PAIRS,
        totals: [9_136_565, 9_141_648, 9_146_590, 9_178_164, 9_172_784],
        allowance: 41_599,
    },
};

/// One configuration for every session, as an application with many
/// sessions shares it.
fn config() -> Arc<Config> {
    static C: std::sync::LazyLock<Arc<Config>> = std::sync::LazyLock::new(|| {
        let mut c = Config::default();
        c.timeouts.max_idle_timeout = None;
        c.scheduling.liveness.keep_alive_period = None;
        // Keep the usual eight-byte parameter ID and the mean payload
        // length (uniform from 0 to 16) identical across both populations.
        c.test_hooks().grease_tp = Some((31 * (1 << 31) + 27, vec![0; 8]));
        Arc::new(c)
    });
    C.clone()
}

fn mp_clock() -> &'static (clock::ManualClock, ClockDomain) {
    static CLOCK: std::sync::LazyLock<(clock::ManualClock, ClockDomain)> =
        std::sync::LazyLock::new(|| clock::ManualClock::domain(Duration::ZERO));
    &CLOCK
}

fn mp_config() -> Arc<Config> {
    static C: std::sync::LazyLock<Arc<Config>> = std::sync::LazyLock::new(|| {
        let mut c = Config::default();
        c.timeouts.max_idle_timeout = None;
        c.scheduling.liveness.keep_alive_period = None;
        c.runtime.clock_domain = mp_clock().1.clone();
        c.multipath.steady_attachments = 8;
        c.multipath.pipe_auth = PipeAuth {
            psk: Some(zmux::JoinSecret::new(*b"footprint-psk---0123456789abcdef")),
            end_to_end: true,
            ..Default::default()
        };
        c.scheduling.probation = None;
        // As the measurement the bound was set from (`scale` in
        // benches/session.rs).
        c.scheduling.scheduler = Scheduler::Affinity;
        Arc::new(c)
    });
    C.clone()
}

fn core_rows() -> (i64, i64, usize) {
    let n = 1000;
    let config = Arc::new(Config::default());
    let now = Instant::now();
    let before = live();
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let mut s = core::SessionCore::new(config.clone(), Role::Client, None, now).unwrap();
        s.attach_pipe(PipeId::new(0), Framing::ByteStream, now);
        v.push(s);
    }
    let core = live() - before;
    drop(v);

    let mut config = Config::default();
    config.max_incoming_streams = 20_000;
    let mut p = core_pair::CorePair::new(config.clone(), config);
    let (mut opened, mut accepted) = (Vec::with_capacity(10_000), Vec::with_capacity(10_000));
    let before = live();
    // As `idle-core` in benches/session.rs: 10 000 attempts.
    for _ in 0..10_000 {
        match p.a.open(Dir::Bidi) {
            Ok(k) => {
                p.a.stream_id(k).unwrap();
                opened.push(k);
            }
            Err(_) => {
                p.pump();
            }
        }
        if opened.len() % 200 == 0 {
            p.pump();
            while let Ok(Some(k)) = p.b.accept(Dir::Bidi) {
                accepted.push(k);
            }
        }
    }
    p.pump();
    while let Ok(Some(k)) = p.b.accept(Dir::Bidi) {
        accepted.push(k);
    }
    (core, live() - before, opened.len() + accepted.len())
}

/// Keep both public halves at each end. As in the core row, the
/// application's storage for the handles is allocated before the sample.
async fn stream_population<const N: usize>() -> i64 {
    let mut cfg = Config::default();
    cfg.max_incoming_streams = 20_000;
    cfg.timeouts.max_idle_timeout = None;
    cfg.scheduling.liveness.keep_alive_period = None;
    let cfg = Arc::new(cfg);
    let (a, b) = tokio::io::duplex(1 << 20);
    let (client, server) = tokio::join!(
        Session::start(PipeIo::new(a), Role::Client, cfg.clone()),
        Session::start(PipeIo::new(b), Role::Server, cfg)
    );
    let (client, server) = (client.unwrap(), server.unwrap());
    let mut handles = Vec::with_capacity(N);
    let idle = Duration::from_millis(1500);
    tokio::join!(client.wait_quiescent(), server.wait_quiescent());
    let before = settled(idle).await;
    for _ in 0..N {
        let (mut send, recv) = client.open_bi(None).await.unwrap();
        AsyncWriteExt::flush(&mut send).await.unwrap();
        let peer = server.accept_bi().await.unwrap();
        let observers = (send.handle(), peer.0.handle());
        handles.push((send, recv, peer, observers));
    }
    tokio::join!(client.wait_quiescent(), server.wait_quiescent());
    let bytes = settled(idle).await - before;
    assert_eq!(client.stats().streams.active, N as u64);
    assert_eq!(server.stats().streams.active, N as u64);
    drop(handles);
    bytes
}

async fn public_streams() {
    const N: usize = 10_000;
    stream_population::<N>().await;
    quiesce().await;
    let bytes = stream_population::<N>().await;
    quiesce().await;
    Row {
        name: "idle public stream, both ends",
        bound: Some(1536),
        per_end: None,
        calibration: Calibration {
            count: 10_000,
            totals: [13_917_862, 13_917_868, 13_917_861, 13_917_863, 13_917_865],
            allowance: 7,
        },
    }
    .check(bytes, N);
}

/// Reads one complete byte-stream record, leaving its size prefix intact.
async fn wire_record(wire: &mut DuplexStream) -> Vec<u8> {
    let mut prefix = [0; 8];
    prefix[0] = wire.read_u8().await.unwrap();
    let width = varint::width(prefix[0]);
    wire.read_exact(&mut prefix[1..width]).await.unwrap();
    let (len, _) = varint::decode(&prefix[..width]).unwrap();
    let mut record = prefix[..width].to_vec();
    record.resize(width + usize::try_from(len).unwrap(), 0);
    wire.read_exact(&mut record[width..]).await.unwrap();
    record
}

/// Drive each handshake over two detached duplex carriers so the relay
/// controls when each first record and acknowledgement reaches its peer.
fn bootstrap_idle_memory(crossed: bool) -> usize {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async {
        let mut c = (*config()).clone();
        // Fix the bootstrap bytes and omit the optional RTT probe so only
        // parameters and their acknowledgements go through the relay.
        c.test_hooks().grease_tp = Some((27, vec![0]));
        c.test_hooks().no_first_ping = true;
        let c = Arc::new(c);
        let (a, mut client_wire) = tokio::io::duplex(4096);
        let (b, mut server_wire) = tokio::io::duplex(4096);
        let client = tokio::spawn(Session::start(PipeIo::new(a), Role::Client, c.clone()));
        let client_tp = wire_record(&mut client_wire).await;
        if !crossed {
            server_wire.write_all(&client_tp).await.unwrap();
        }
        let server = tokio::spawn(Session::start(PipeIo::new(b), Role::Server, c));
        let server_tp = wire_record(&mut server_wire).await;
        if crossed {
            server_wire.write_all(&client_tp).await.unwrap();
        }
        client_wire.write_all(&server_tp).await.unwrap();
        let client_ack = wire_record(&mut client_wire).await;
        if crossed {
            // Both ACKs must be on the wire before delivering either one.
            let server_ack = wire_record(&mut server_wire).await;
            client_wire.write_all(&server_ack).await.unwrap();
        }
        server_wire.write_all(&client_ack).await.unwrap();

        let client = client.await.unwrap().unwrap();
        let server = server.await.unwrap().unwrap();
        assert!(client.info().pipe_ack_in_use && server.info().pipe_ack_in_use);
        // The paused runtime advances through the driver's idle release
        // before waking this task.
        tokio::time::sleep(Duration::from_secs(2)).await;
        client.debug_tables().memory_usage + server.debug_tables().memory_usage
    })
}

async fn tcp_pair(
    l: &tokio::net::TcpListener,
    connect: impl Future<Output = std::io::Result<tokio::net::TcpStream>>,
) -> std::io::Result<(PipeIo, PipeIo)> {
    // A failed connect leaves no peer for accept. Propagate either error
    // immediately, even while the measurement keeps the clock paused.
    let (a, (b, _)) = tokio::try_join!(connect, l.accept())?;
    Ok((PipeIo::from_tcp(a), PipeIo::from_tcp(b)))
}

// Keep the release measurement alone with the process-wide counting allocator.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn failed_connect_does_not_wait_for_accept() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let failed = std::future::ready(Err(std::io::ErrorKind::AddrInUse.into()));
    let result = tokio::time::timeout(Duration::from_secs(1), tcp_pair(&listener, failed))
        .await
        .expect("an unsuccessful connect leaves no peer to accept");
    assert!(matches!(result, Err(e) if e.kind() == std::io::ErrorKind::AddrInUse));
}

/// Idle single-pipe session pairs over in-memory pipes or loopback TCP.
async fn pairs(n: usize, tcp: Option<&tokio::net::TcpListener>) -> Vec<(Session, Session)> {
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let (a, b) = if let Some(l) = tcp {
            let connect = tokio::net::TcpStream::connect(l.local_addr().unwrap());
            tcp_pair(l, connect).await.expect("loopback TCP pair")
        } else {
            let (a, b) = tokio::io::duplex(1 << 20);
            (PipeIo::new(a), PipeIo::new(b))
        };
        let (client, server) = tokio::join!(
            Session::start(a, Role::Client, config()),
            Session::start(b, Role::Server, config())
        );
        v.push((client.unwrap(), server.unwrap()));
    }
    for (a, b) in &v {
        tokio::join!(a.wait_quiescent(), b.wait_quiescent());
    }
    assert_eq!(
        zmux::__private::test_hooks::resources().session_tasks,
        2 * n
    );
    v
}

/// Keep the paused reactor running until both ends of every connection
/// have finished the handshake. Otherwise a TCP wake can lose a race
/// with the runtime jumping ahead to a handshake deadline.
fn keep_time_paused() -> tokio::task::JoinHandle<()> {
    tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    })
}

async fn pair_population(n: usize, tcp: Option<&tokio::net::TcpListener>) -> i64 {
    let pump = keep_time_paused();
    let v = pairs(n, tcp).await;
    pump.abort();
    let _ = pump.await;
    let heap = settled(Duration::from_millis(1500)).await;
    drop(v);
    quiesce().await;
    heap
}

async fn per_pair(row: &Row, tcp: Option<&tokio::net::TcpListener>) {
    let n = row.calibration.count;
    assert!(n >= 200);
    pair_population(n, tcp).await;
    let before = settled(Duration::from_millis(1500)).await;
    let after = pair_population(n, tcp).await;
    row.check(after - before, n);
}

/// Advance through the idle release deadline and take the heap floor
/// over [`WINDOW`] to exclude transient workspaces from the single-pipe cuts.
async fn settled(at_least: Duration) -> i64 {
    tokio::time::sleep(at_least).await;
    let end = tokio::time::Instant::now() + WINDOW;
    let mut least = live();
    while tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(10)).await;
        least = least.min(live());
    }
    least
}

/// The window [`settled`] takes the floor over: twice the driver's idle
/// release time.
const WINDOW: Duration = Duration::from_secs(2);

/// Waits until every session of the process is gone (closing sessions
/// free their state over their linger time) and the heap is still.
async fn quiesce() {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while {
        let resources = zmux::__private::test_hooks::resources();
        resources.sessions != 0 || resources.session_tasks != 0 || resources.pipes != 0
    } {
        assert!(
            tokio::time::Instant::now() < deadline,
            "session drivers did not end"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut last = live();
    loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "heap did not settle"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        let now = live();
        if now == last {
            return;
        }
        last = now;
    }
}

/// Public multipath session pairs with the bootstrap pipe and a
/// standby pipe pair joined through a listener.
async fn mp_pairs(
    listener: &Listener,
    n: usize,
    tcp: Option<std::net::SocketAddr>,
) -> Vec<(Session, Session)> {
    let connect = async || {
        if let Some(addr) = tcp {
            PipeIo::from_tcp(tokio::net::TcpStream::connect(addr).await.unwrap())
        } else {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let l = listener.clone();
            tokio::spawn(async move {
                l.handle_pipe(PipeIo::new(b), PipeHint::default())
                    .await
                    .unwrap();
            });
            PipeIo::new(a)
        }
    };
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let client = Session::start(connect().await, Role::Client, mp_config())
            .await
            .unwrap();
        let server = listener.accept().await.unwrap();
        let c = connect().await;
        let mut opts = PipeOptions::default();
        opts.send_standby = zmux::Change::Set(true);
        opts.receive_standby = zmux::Change::Set(true);
        let pipe = client.add_pipe(c, opts).await.unwrap();
        assert!(
            client
                .snapshot()
                .capacity
                .members
                .iter()
                .any(|m| m.complete && m.pipes.contains(&pipe.id()))
        );
        assert_eq!(
            pipe.stats().send.map(|send| send.state),
            Some(OutboundState::Active)
        );
        v.push((client, server));
    }
    v
}

const MP_PAIRS: usize = 200;

async fn active_mp(tcp: bool) -> i64 {
    const N: usize = MP_PAIRS;
    let mut cfg = ListenerConfig::default();
    cfg.memory_budget = Some(zmux::MemoryBudget::new(None));
    let listener = Listener::new(mp_config(), cfg).unwrap();
    let socket = if tcp {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        tokio::spawn(listener.clone().serve(tcp));
        Some(addr)
    } else {
        None
    };
    assert_eq!(zmux::__private::test_hooks::resources().sessions, 0);
    // Keep the paused runtime from skipping past ACK or suspect deadlines.
    let pump = keep_time_paused();
    let sizes: Vec<_> = SIZES.iter().map(|s| s.load(Relaxed)).collect();
    let before = live();
    let v = mp_pairs(&listener, N, socket).await;
    let mut last = 0;
    for step in 1..=180 {
        mp_clock().0.advance(Duration::from_millis(100));
        tokio::time::advance(Duration::from_millis(100)).await;
        // Let the reactor cycle through the whole fleet between ticks.
        // The Active/Open checks below reject a missed ACK or timeout.
        for _ in 0..(N / 4) {
            tokio::task::yield_now().await;
        }
        if step % 50 == 0 {
            let bytes = (live() - before) / N as i64;
            println!("step={step} heap={bytes} delta={}", bytes - last);
            last = bytes;
        }
    }
    for (a, b) in &v {
        tokio::join!(a.wait_quiescent(), b.wait_quiescent());
    }
    let mut active = 0;
    let mut core = [0; 2];
    let mut layout = [[0; 26]; 2];
    let mut workspace = 0;
    for (a, b) in &v {
        for (i, s) in [a, b].into_iter().enumerate() {
            let stats = s.snapshot().pipes;
            assert_eq!(stats.len(), 2);
            for p in stats {
                assert_eq!(
                    p.send.as_ref().map(|s| s.state),
                    Some(OutboundState::Active)
                );
                assert_eq!(
                    p.receive.as_ref().map(|r| r.state),
                    Some(zmux::InboundState::Open)
                );
                active += 1;
            }
            let sizes = zmux::__private::test_hooks::idle_layout(s);
            if i == 0 {
                assert_eq!(sizes[2], 0, "a completed add_pipe kept join control");
                assert_eq!(sizes[3], 1, "one live member binding");
            }
            assert_eq!(sizes[25], 0, "outstanding capacity work");
            for (sum, bytes) in layout[i].iter_mut().zip(sizes) {
                *sum += bytes;
            }
            core[i] += s.debug_tables().memory_usage;
            workspace += s.diagnostics().memory.workspace_in_use;
        }
    }
    assert_eq!(active, 4 * N);
    assert_eq!(workspace, 0);
    let measured = live() - before;
    println!(
        "Z19 active MP tcp={tcp} active={active} workspace={workspace} total={measured} core={:?}",
        core.map(|n| n / N)
    );
    for (i, sizes) in layout.into_iter().enumerate() {
        println!(
            "end={i} core/mp/control/members/binding_bytes/attachments, twice [inline/heap/est/batches/limiter/out_mp], shared/task/timer/pipe/read/write/control/transactions {:?}",
            sizes.map(|n| n as f64 / N as f64)
        );
    }
    for (size, (n, old)) in SIZES.iter().zip(sizes).enumerate() {
        let count = (n.load(Relaxed) - old) as f64 / N as f64;
        if count.abs() * size as f64 > 18.0 {
            println!(
                "layout {size} count={count:.2} sum={:.1}",
                count * size as f64
            );
        }
    }
    assert_eq!(
        zmux::__private::test_hooks::resources().session_tasks,
        2 * N
    );
    pump.abort();
    listener.close();
    drop((v, listener));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while zmux::__private::test_hooks::resources().sessions != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "multipath sessions did not end"
        );
        mp_clock().0.advance(Duration::from_millis(100));
        tokio::time::advance(Duration::from_millis(100)).await;
    }
    quiesce().await;
    measured
}

fn measure_mp(tcp: bool) -> i64 {
    tokio::runtime::Builder::new_current_thread()
        .start_paused(true)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            active_mp(tcp).await;
            active_mp(tcp).await
        })
}

#[test]
#[cfg_attr(debug_assertions, ignore = "release builds only")]
fn idle_footprint_stays_within_its_bounds_and_baselines() {
    if std::env::var_os("FOOTPRINT_MP_ONLY").is_some() {
        return MULTIPATH.check(
            measure_mp(std::env::var_os("FOOTPRINT_DUPLEX").is_none()),
            MP_PAIRS,
        );
    }
    let sessions_only = std::env::var_os("FOOTPRINT_SESSIONS_ONLY").is_some();
    if std::env::var_os("FOOTPRINT_PUBLIC_ONLY").is_some() {
        return tokio::runtime::Builder::new_current_thread()
            .start_paused(true)
            .enable_time()
            .build()
            .unwrap()
            .block_on(public_streams());
    }
    if !sessions_only {
        let sequential = bootstrap_idle_memory(false);
        let crossed = bootstrap_idle_memory(true);
        println!("BOOTSTRAP idle core bytes sequential={sequential} crossed={crossed}");
        assert_eq!(sequential, crossed);
        let sizes = zmux::__private::test_hooks::attachment_footprint(|| LIVE.load(Relaxed));
        println!(
            "ATTACHMENT bytes idle={} worker={} split_adopt={}",
            sizes[0], sizes[1], sizes[2]
        );
        core_rows();
        let (core, streams, ends) = core_rows();
        CORE.check(core, 1000);
        STREAM.check(streams, ends);
    }
    tokio::runtime::Builder::new_current_thread()
        .start_paused(true)
        .enable_time()
        .build()
        .unwrap()
        .block_on(public_streams());
    // Reproduce the in-memory rows without sockets or wall-clock waits.
    let paused = std::env::var_os("FOOTPRINT_PAUSED").is_some();
    let rt = tokio::runtime::Builder::new_current_thread()
        .start_paused(true)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        if !sessions_only {
            per_pair(&PAIR_MEMORY, None).await;
        }
        if !paused {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            per_pair(&PAIR_TCP, Some(&l)).await;
        }
    });
    drop(rt);
    if !paused {
        MULTIPATH.check(measure_mp(true), MP_PAIRS);
    }
}
