//! Run both sides of a frozen-tree comparison (baseline and candidate trees).
//! Each row runs in its own process, including both cores, the simulated
//! carriers, their flight queues and the application in the heap peak.
//! `cargo bench --locked --features test-hooks --bench z19 -- h7-20`
//! audits the shared budget at stop. Use `h7-21` for independent drain and
//! destruction. `Z19_GREASE_LEN` selects a reproducible parameter length
//! from 0 through 16 (the default is the midpoint).
#![allow(unsafe_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    reason = "bounded benchmark counters and clock samples"
)]

#[path = "common/mpsched.rs"]
mod network;
#[cfg(all(windows, feature = "tokio"))]
#[path = "common/windows_cpu.rs"]
mod windows_cpu;
use network::Net;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;
use zmux::__private::session::Scheduler;

// H-7 shares one finite host budget across both ends.
const H7_BUDGET: u64 = 1 << 30;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);
const STEP: Duration = Duration::from_micros(250);
const MEASURE_CPU: bool = option_env!("Z19_HEAP_ONLY").is_none();
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static GLOBAL: Counting = Counting;
struct Counting;

// SAFETY: all allocations and frees go to System with unchanged layouts.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            ALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(layout.size(), Relaxed);
            PEAK.fetch_max(
                LIVE.fetch_add(layout.size(), Relaxed) + layout.size(),
                Relaxed,
            );
        }
        ptr
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(p, layout) }
    }
}

fn main() {
    let Some(row) = std::env::args().nth(1) else {
        return;
    };
    #[cfg(feature = "tokio")]
    if row == "s1" {
        return s1();
    }
    let audit = match row.as_str() {
        "h7-20" => Some(80_000),
        "h7-21" => Some(84_000),
        _ => None,
    };
    let (policy, rate, d1, d2) = match row.as_str() {
        "rr-fast" => (Scheduler::SpreadRoundRobin, 1000, 4, 16),
        "rr-70-110" => (Scheduler::SpreadRoundRobin, 1000, 140, 220),
        "s5-fixed" | "s5-auto" => (Scheduler::SpreadEta, 1000, 20, 220),
        "h3" => (Scheduler::SpreadEta, 1000, 200, 400),
        "h7" | "h7-20" | "h7-21" => (Scheduler::SpreadEta, 10000, 200, 200),
        "h8" => (Scheduler::SpreadEta, 10000, 1, 1),
        _ => panic!("unknown scenario {row}"),
    };
    let mut host = None;
    let mut peak_commit = 0;
    let mut tight = 0;
    let mut net = Net::new(
        &policy,
        &[(rate, d1), (rate, d2)],
        1,
        row == "s5-fixed",
        |a, b| {
            if row == "h7" || audit.is_some() {
                // Keep the transport parameter and first preamble sizes
                // reproducible without changing the production defaults.
                let len =
                    std::env::var("Z19_GREASE_LEN").map_or(8, |n| n.parse::<usize>().unwrap());
                assert!(len <= 16);
                for config in [&mut *a, &mut *b] {
                    let hooks = config.test_hooks();
                    hooks.grease_tp = Some((31 * (1 << 31) + 27, vec![0; len]));
                    hooks.grease_tlv = Some((0x21, vec![0; len / 2]));
                    hooks.probe_seed = Some(0);
                }
                let budget = zmux::MemoryBudget::new(Some(H7_BUDGET));
                host = Some(budget.clone());
                a.memory_budget = Some(budget.clone());
                b.memory_budget = Some(budget);
            }
        },
    );
    let rr = matches!(policy, Scheduler::SpreadRoundRobin);
    if rr {
        net.limit = 10000 * 65536;
    } else if audit.is_none() {
        net.chunk.resize(32 << 20, 0x5a);
    }
    let mut unsent = 0;
    let mut retained = 0;
    let mut start_read = 0;
    let mut first_read = None;
    let mut steps = 0;
    // One finite transfer for RR. ETA uses a continuously waiting writer,
    // three seconds of warmup and two measured seconds on the model clock.
    let mut stop = 0;
    while steps < audit.unwrap_or(if rr { 400_000 } else { 20_000 }) {
        net.one_step();
        steps += 1;
        if let Some(host) = &host {
            let m = host.snapshot();
            let used = m.committed;
            assert!(!m.overflow && used <= H7_BUDGET);
            assert_eq!(
                used,
                m.live_unique_backing
                    + m.unfulfilled_credit_reserve
                    + m.metadata_reserve
                    + m.unspent_progress_workspace
            );
            peak_commit = peak_commit.max(used);
            tight += u32::from(H7_BUDGET - used < 65536);
        }
        let st = net.a.stats();
        unsent = unsent.max(st.send_buffered);
        retained = retained.max(st.retained);
        if net.cost.read_bytes > 0 {
            first_read.get_or_insert(steps);
        }
        if !rr && steps == 12000 {
            start_read = net.cost.read_bytes;
        }
        if steps == 80_000 && audit.is_some() {
            stop = net.cost.read_bytes;
            net.limit = net.cost.accepted;
        }
        if audit.is_none() && net.cost.read_bytes == net.limit {
            break;
        }
    }
    if let Some(cut) = audit {
        // Independent runs so destruction can be measured at either cut
        // without counting the simulated links, listener or transmit buffer.
        let budget = host.unwrap();
        let m = budget.snapshot();
        let core = net.a.memory_usage() + net.b.memory_usage();
        let idle = net.a.idle_send_storage() + net.b.idle_send_storage();
        let estimate = core - idle;
        assert!(idle as u64 <= m.idle_cache);
        let goodput = (stop - start_read) as f64 * 8.0 / 17e6;
        if cut > 80_000 {
            assert_eq!(net.cost.read_bytes, net.limit);
            assert_eq!(m.flight_bytes, 0);
        }
        #[cfg(feature = "test-hooks")]
        {
            let [active, warm, slot] = budget.write_registry_storage();
            let mut live = warm * slot;
            println!("registry active={active} warm={warm} slot_B={slot}");
            for c in [&net.a, &net.b] {
                let storage = c.storage_breakdown();
                let plan = c.storage_plan();
                println!("  {storage:?} {plan:?}");
                assert_eq!(
                    storage.iter().map(|(_, n)| n).sum::<usize>(),
                    c.memory_usage()
                );
                for (name, n) in storage {
                    if matches!(
                        name,
                        "log"
                            | "delivery"
                            | "activity"
                            | "marks"
                            | "carry"
                            | "pending"
                            | "payload"
                            | "segments"
                    ) {
                        live += n as u64;
                    }
                }
                for (name, n) in plan {
                    if name != "write_metadata" {
                        live += n;
                    }
                }
            }
            println!("classified_live_B={live}");
            assert_eq!(live, m.live_unique_backing);
        }
        let before = LIVE.load(Relaxed);
        drop((net.a, net.b));
        let freed = before - LIVE.load(Relaxed);
        let after = budget.used();
        assert_eq!(after, 0);
        println!(
            "{row} goodput_Mbps={goodput:.3} peak_commit_B={peak_commit} tight_steps={tight}/{steps} core_B={core} idle_send_B={idle} estimate_B={estimate} drop_heap_B={freed} after_drop_B={after} ledger={m:?}"
        );
        assert_eq!(m.sequence, 0);
        assert!(goodput >= 19_000.0);
        return;
    }
    if rr {
        assert_eq!(net.cost.read_bytes, net.limit);
    }
    let peak = PEAK.load(Relaxed);
    print!(
        "{row} delivered={} peak_heap_B={peak} peak_buffered_B={unsent} peak_retained_B={retained}",
        net.cost.read_bytes
    );
    if let Some(host) = &host {
        let m = host.snapshot();
        print!(
            " budget_B={H7_BUDGET} peak_commit_B={peak_commit} reserve_B={} flight_B={} free_B={} tight_steps={tight}/{steps} transitions={}",
            m.unfulfilled_credit_reserve,
            m.flight_bytes,
            H7_BUDGET - m.committed,
            m.sequence
        );
    }
    if MEASURE_CPU {
        let c = &net.cost;
        let goodput =
            (c.read_bytes - start_read) as f64 * 0.032 / if rr { f64::from(steps) } else { 8000.0 };
        let cpu = c.send + c.ack + c.timers + c.recv + c.app_read;
        print!(
            " goodput_Mbps={goodput:.3} first_read_us={} core_cpu_ms={:.2}",
            first_read.unwrap_or_default() * 250,
            cpu.as_secs_f64() * 1000.0
        );
    }
    println!();
}

/// Count the whole process from first write to EOF, excluding
/// connection setup and application buffers. One op is one 64 KiB write.
#[cfg(feature = "tokio")]
#[tokio::main(flavor = "current_thread")]
async fn s1() {
    use tokio::net::{TcpListener, TcpStream};
    use zmux::{Config, Listener, ListenerConfig, PipeAuth, PipeIo, PipeOptions, Session};
    const OPS: usize = 10_000;
    const SIZE: usize = 64 << 10;
    let mut cfg = Config::default();
    cfg.multipath.steady_attachments = 2;
    cfg.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"0123456789abcdef0123456789abcdef")),
        end_to_end: true,
        ..Default::default()
    };
    cfg.scheduling.scheduler = Scheduler::SpreadRoundRobin;
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let listener = Listener::new(cfg.clone(), ListenerConfig::default()).unwrap();
    let serving = tokio::spawn(listener.clone().serve(tcp));
    let connect = async || PipeIo::from_tcp(TcpStream::connect(addr).await.unwrap());
    let client = Session::start(connect().await, zmux::Role::Client, cfg)
        .await
        .unwrap();
    let server = listener.accept().await.unwrap();
    let pipe = client
        .add_pipe(connect().await, PipeOptions::default())
        .await
        .unwrap();
    pipe.wait_joined().await.unwrap();
    let mut send = client.open_uni(None).await.unwrap();
    let data = vec![0x5a; SIZE];
    let mut buf = vec![0; SIZE];
    #[cfg(windows)]
    let cpu_start = windows_cpu::cpu_secs();
    let start = std::time::Instant::now();
    PEAK.store(LIVE.load(Relaxed), Relaxed);
    ALLOCS.store(0, Relaxed);
    BYTES.store(0, Relaxed);
    let ((), received) = tokio::join!(
        async {
            for _ in 0..OPS {
                send.write_all(&data).await.unwrap();
            }
            send.finish().unwrap();
        },
        async {
            let mut recv = server.accept_uni().await.unwrap();
            let mut total = 0;
            while let Some(n) = recv.read(&mut buf).await.unwrap() {
                total += n;
            }
            total
        }
    );
    let elapsed = start.elapsed();
    #[cfg(windows)]
    let cpu = cpu_start.zip(windows_cpu::cpu_secs());
    assert_eq!(received, OPS * SIZE);
    print!(
        "s1 ops={OPS} peak_heap_B={} allocs/op={:.3} B/op={:.1} MB/s={:.1}",
        PEAK.load(Relaxed),
        ALLOCS.load(Relaxed) as f64 / OPS as f64,
        BYTES.load(Relaxed) as f64 / OPS as f64,
        received as f64 / 1e6 / elapsed.as_secs_f64()
    );
    #[cfg(windows)]
    if let Some((before, after)) = cpu {
        print!(
            " cpu_ns_per_B={:.3} cpu_wall={:.3}",
            (after - before) * 1e9 / received as f64,
            (after - before) / elapsed.as_secs_f64()
        );
    }
    println!();
    serving.abort();
}
