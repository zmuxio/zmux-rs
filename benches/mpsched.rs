//! The CPU cost of the multipath scheduler with many streams, sans IO: two
//! cores joined by in-memory pipes of fixed rate and delay, the sender
//! keeping every stream's send buffer full. Reports the sender's time per
//! STREAM frame it writes (the chunk decisions, with everything else
//! `wants_write` and `poll_transmit` do) and per `PIPE_ACK` it processes,
//! and the receiver's time per MB of stream data: its reads of the pipes
//! into read buffers of 128 KiB that received data references, as the
//! driver's, and apart the application's reads (`MPSCHED_RECV=copy`: received
//! data copied, `SessionCore::receive`).
//!
//! Run: `cargo bench --bench mpsched [-- <policy>...]` with `eta`,
//! `affinity`, `session-affinity`; `MPSCHED_STREAMS` (default 1000),
//! `MPSCHED_STEPS` (1 ms steps, default 3000) and `MPSCHED_PIPES` (2 or 4,
//! default both). Costs are the thread's CPU time, so that a busy machine
//! does not count in them.

// Reading the thread CPU clock is a libc call.
#![allow(unsafe_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    reason = "test and bench values are small and bounded; checked conversions would only add noise"
)]

use std::collections::BTreeMap;
use std::time::Duration;
use zmux::__private::session::Scheduler;

#[path = "common/mpsched.rs"]
mod network;
use network::Net;

const STEP: Duration = Duration::from_millis(1);
const MEASURE_CPU: bool = true;

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with("--"))
        .collect();
    let env = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u64>().ok());
    let streams = env("MPSCHED_STREAMS").unwrap_or(1000) as usize;
    let steps = env("MPSCHED_STEPS").unwrap_or(3000);
    let policies = [
        ("eta", Scheduler::SpreadEta),
        ("affinity", Scheduler::Affinity),
        ("session-affinity", Scheduler::SessionAffinity),
    ];
    let specs: BTreeMap<usize, Vec<(usize, u32)>> = BTreeMap::from([
        (2, vec![(400, 5), (200, 20)]),
        (4, vec![(400, 5), (200, 20), (100, 10), (100, 40)]),
    ]);
    for (name, policy) in &policies {
        if !args.is_empty() && !args.iter().any(|a| a == name) {
            continue;
        }
        for (pipes, spec) in &specs {
            if env("MPSCHED_PIPES").is_some_and(|p| p as usize != *pipes) {
                continue;
            }
            let mut n = Net::new(policy, spec, streams, false, |_, _| {});
            n.run(steps);
            let c = &n.cost;
            println!(
                "MPSCHED policy={name} pipes={pipes} streams={streams} chunks={} acks={} \
                 data_MB={:.0} send_ns_per_chunk={:.0} ack_ns_per_pipe_ack={:.0} \
                 timers_ms={:.1} cpu_ms={:.0} recv_us_per_MB={:.1} read_us_per_MB={:.1}",
                c.chunks,
                c.acks,
                c.data as f64 / 1e6,
                c.send.as_nanos() as f64 / c.chunks.max(1) as f64,
                c.ack.as_nanos() as f64 / c.acks.max(1) as f64,
                c.timers.as_secs_f64() * 1e3,
                (c.send + c.ack + c.timers).as_secs_f64() * 1e3,
                c.recv.as_secs_f64() * 1e12 / c.read_bytes.max(1) as f64,
                c.app_read.as_secs_f64() * 1e12 / c.read_bytes.max(1) as f64,
            );
        }
    }
}
