mod choice;
mod half_outage;
mod outage;
mod play;
mod sim;

use std::time::Duration;

use self::play::{Flow, PipeChange, Setting, body, play, then};
use self::sim::{Allowance, KIB, MIB, Outage, Rate, Sim, Wrong, drain, drops, ms, payload, steady};
use crate::proto::frame::{Dir, Priority};
use crate::proto::session::pipes::OutState;
use crate::proto::session::{
    CoreEvent, DirectionHealth, PipeFailure, PipeHealthChange, PipeHealthReason, PipeHealthState,
    Scheduler,
};
use crate::util::f64_of;

const FAST: f64 = 8_388_608.0;
const SPREAD: [Scheduler; 2] = [Scheduler::SpreadEta, Scheduler::SpreadRoundRobin];

fn kib(n: u32) -> f64 {
    f64::from(n) * 1024.0
}

/// Changes every 100 ms, evenly within `spread` around `base`.
fn noisy(seed: u64, base: f64, spread: f64) -> Rate {
    Box::new(move |t| {
        let step = u64::try_from(t.as_millis() / 100).unwrap();
        let mut h = (step + seed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        h ^= h >> 31;
        h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h ^= h >> 29;
        let part = f64::from(u32::try_from(h % 1000).unwrap()) / 1000.0;
        base * (1.0 - spread + 2.0 * spread * part)
    })
}

/// Bulk directions leave a slow pipe: 16 MiB take 2 s on the fast one.
#[test]
fn bulk_directions_leave_a_slow_pipe() {
    let mut wrong = Wrong::default();
    // The time to measure the slow pipe and to drain it.
    for (rate, wait) in [(64, 2000), (128, 2000), (256, 1000), (1024, 250)] {
        for (slow_first, delay, n) in [
            (true, 5, 1),
            (true, 5, 2),
            (true, 5, 16),
            (true, 25, 1),
            (true, 25, 2),
            (true, 25, 16),
            (false, 5, 2),
            (false, 5, 16),
        ] {
            let mut rates = vec![steady(kib(rate)), steady(FAST)];
            if !slow_first {
                rates.swap(0, 1);
            }
            let mut x = Sim::new(ms(delay), &Scheduler::Affinity, rates);
            let (took, moves) = x.many(n, 16 * MIB / n);
            let most = ms(2400 + if n == 1 && slow_first { wait } else { 0 });
            wrong.unless(took <= most && moves <= 2 * n, || {
                format!(
                    "{rate} KiB/s, first {slow_first}, {delay} ms, {n}: {took:?}, {moves} moves"
                )
            });
        }
    }
    wrong.check();
}

/// A bulk direction leaves a pipe that got slow at once: what is in flight
/// there goes out once more on the fast one, and no byte three times.
#[test]
fn what_a_slowed_pipe_holds_goes_out_once_more() {
    let mut wrong = Wrong::default();
    for (after, delay, n, most, leaves, copies) in [
        (kib(64), 5, 1, 2500, true, 512),
        (kib(64), 25, 2, 2100, true, 1536),
        // Too similar for copies.
        (kib(5 << 10), 5, 1, 2500, false, 0),
    ] {
        let rates = vec![drops(ms(300), FAST, after), steady(FAST)];
        let mut x = Sim::new(ms(delay), &Scheduler::Affinity, rates);
        x.places = true;
        let (took, _) = x.many(n, 16 * MIB / n);
        let stats = x.end[0].diagnostics();
        assert!(x.most_sent() <= 2);
        wrong.unless(
            took <= ms(most)
                && (stats.bytes_opportunistic > 0) == leaves
                && stats.bytes_reinjected <= copies << 10,
            || {
                format!(
                    "{after} {delay} ms, {n}: {took:?}, {} copied",
                    stats.bytes_reinjected
                )
            },
        );
    }
    wrong.check();
}

/// Two slow pipes full of data hold up the few acknowledgements the receiver
/// waits for. It must not fail a pipe on which the data still arrives.
#[test]
fn the_receiver_keeps_slow_pipes() {
    let rates = vec![steady(kib(64)), steady(kib(64))];
    let mut x = Sim::new(ms(50), &Scheduler::Affinity, rates);
    x.many(3, 8 * MIB / 3);
    for core in &x.end {
        assert_eq!(core.stats().pipes.failed, 0);
    }
}

/// Similar pipes share the streams, and noise does not make them wander.
#[test]
fn similar_pipes_share_the_streams() {
    type Case = (&'static str, fn(u64) -> Vec<Rate>, u64, usize);
    let mut wrong = Wrong::default();
    // The pipes by seed, the seeds, and the moves of each stream.
    let cases: [Case; 3] = [
        ("equal", |_| vec![steady(FAST), steady(FAST)], 1, 4),
        ("close", |_| vec![steady(FAST), steady(kib(7 << 10))], 1, 4),
        // The service really changes every 100 ms. A direction need not follow
        // more than every other change, of some 12 in this time. How
        // often it does depends on the noise, so that only the mean counts.
        (
            "noisy",
            |seed| vec![noisy(1 + seed, FAST, 0.6), noisy(99 + 7 * seed, FAST, 0.6)],
            4,
            9,
        ),
    ];
    for (name, rates, seeds, each) in cases {
        for delay in [5, 25] {
            for n in [1, 4, 16] {
                let most = if n == 1 { 2400 } else { 1700 };
                let mut sum = 0;
                for seed in 0..seeds {
                    let mut x = Sim::new(ms(delay), &Scheduler::Affinity, rates(seed));
                    let (took, moves) = x.many(n, 16 * MIB / n);
                    sum += moves;
                    wrong.unless(took <= ms(most), || {
                        format!("{name} {seed}, {delay} ms, {n}: {took:?}")
                    });
                }
                let runs = usize::try_from(seeds).unwrap();
                wrong.unless(sum <= each * n * runs, || {
                    format!("{name}, {delay} ms, {n}: {sum} moves in {runs} runs")
                });
            }
        }
    }
    wrong.check();
}

/// A slow pipe is not a dead one.
#[test]
fn a_slow_pipe_is_not_suspect() {
    type Pair = (&'static str, fn() -> Vec<Rate>, Run, u64);
    type Run = fn(&mut Sim);
    fn bulk<const KIBS: usize>(x: &mut Sim) {
        x.send(KIBS * KIB, Duration::from_secs(200));
    }
    fn isolated(x: &mut Sim) {
        for _ in 0..12 {
            x.send(16 * KIB, Duration::from_secs(30));
            for _ in 0..8 {
                x.send(100, Duration::from_secs(10));
                x.run(ms(50));
            }
        }
    }
    let mut wrong = Wrong::default();
    let slow = || steady(kib(64));
    let drop = |to| drops(ms(200), FAST, kib(to));
    let later = |from, to| drops(ms(2000), from, kib(to));
    // Name, delay, rates, traffic, most suspicions.
    let single: Vec<(&str, u64, Rate, Run, u64)> = vec![
        ("64K", 5, slow(), bulk::<256>, 0),
        ("64K, no delay", 0, slow(), bulk::<256>, 0),
        ("64K, far", 100, slow(), bulk::<256>, 0),
        ("16K", 5, steady(kib(16)), bulk::<256>, 0),
        ("20K", 5, steady(kib(20)), bulk::<256>, 0),
        // No evidence tells the first block from a dead pipe.
        ("4K", 5, steady(kib(4)), bulk::<64>, 1),
        ("64K, isolated", 5, slow(), isolated, 0),
        ("64K, isolated, no delay", 0, slow(), isolated, 0),
        // A drop below what the shown pace allows looks like a failure, and
        // the first slow gap like an outage.
        // Falls of 128 to 512 times are beyond what networks commonly do. They
        // may look like a failure a few times, but the pipe never fails.
        ("drop to 256K", 5, drop(256), bulk::<4096>, 0),
        ("drop to 64K", 5, drop(64), bulk::<3072>, 4),
        ("drop to 16K", 5, drop(16), bulk::<2048>, 4),
        ("64K to 16K", 5, later(kib(64), 16), bulk::<256>, 0),
        // Two late deliveries show what one record takes now.
        ("isolated drop", 5, later(FAST, 32), isolated, 2),
    ];
    for (name, delay, rate, run, most) in single {
        let mut x = Sim::new(ms(delay), &Scheduler::Affinity, vec![rate]);
        run(&mut x);
        wrong.unless(x.suspicions() <= most, || {
            format!("{name}: {}", x.suspicions())
        });
        wrong.unless(!x.lost_pipes(), || format!("{name}: failed"));
    }
    let pairs: [Pair; 6] = [
        (
            "64K, 64K",
            || vec![steady(kib(64)), steady(kib(64))],
            bulk::<512>,
            0,
        ),
        (
            "64K, 16K",
            || vec![steady(kib(64)), steady(kib(16))],
            bulk::<512>,
            0,
        ),
        (
            "64K, fast",
            || vec![steady(kib(64)), steady(FAST)],
            bulk::<16384>,
            0,
        ),
        (
            "128K, fast",
            || vec![steady(kib(128)), steady(FAST)],
            bulk::<16384>,
            0,
        ),
        (
            "256K, fast",
            || vec![steady(kib(256)), steady(FAST)],
            bulk::<16384>,
            0,
        ),
        (
            "drop to 64K, fast",
            || vec![drops(ms(300), FAST, kib(64)), steady(FAST)],
            bulk::<16384>,
            4,
        ),
    ];
    for (name, rates, run, most) in pairs {
        for policy in SPREAD.into_iter().chain([Scheduler::Affinity]) {
            let mut x = Sim::new(ms(5), &policy, rates());
            run(&mut x);
            let n = x.suspicions();
            wrong.unless(n <= most, || format!("{name}, {policy:?}: {n}"));
            wrong.unless(!x.lost_pipes(), || format!("{name}, {policy:?}: failed"));
        }
    }
    wrong.check();
}

/// Small messages between larger ones measure the pauses of the sender and
/// the delay of the acknowledgements, not the pipe, however short its round
/// trip is.
#[test]
fn small_messages_do_not_slow_a_pipe() {
    let mut wrong = Wrong::default();
    // The delay in microseconds, and the size of the larger messages.
    for (delay, size) in [(0, 16 << 10), (0, 40_000), (50, 33_000), (150, 33_000)] {
        let delay = Duration::from_micros(delay);
        let mut x = Sim::new(delay, &Scheduler::Affinity, vec![steady(kib(64))]);
        for i in 0..12 {
            for (n, most) in std::iter::once((size, 700)).chain([(100, 50); 8]) {
                let from = x.now;
                x.send(n, Duration::from_secs(60));
                let took = x.now - from;
                wrong.unless(took <= ms(most), || {
                    format!("{delay:?}, {size}, round {i}: {n} bytes took {took:?}")
                });
                if n == 100 {
                    x.run(ms(50));
                }
            }
            let rate = x.end[0].out_ref(0).unwrap().est().rate();
            wrong.unless(rate >= 32 << 10, || {
                format!("{delay:?}, {size}, round {i}: {rate} B/s")
            });
        }
    }
    wrong.check();
}

/// A relay that lets a burst pass and then slows down looks like a failure
/// at the end of the burst, and at most twice.
#[test]
fn a_traffic_allowance_is_not_suspect_for_long() {
    let mut wrong = Wrong::default();
    for burst in [64, 256, 1024] {
        let mut x = Sim::new(ms(5), &Scheduler::Affinity, vec![steady(FAST)]);
        x.pipes[0].allowance = Some(Allowance {
            rate: kib(64),
            burst: kib(burst),
            tokens: kib(burst),
            at: x.now,
        });
        x.send((burst as usize + 512) * KIB, Duration::from_secs(60));
        for _ in 0..5 {
            x.run(Duration::from_secs(2));
            x.send(200 * KIB, Duration::from_secs(30));
        }
        wrong.unless(x.suspicions() <= 2, || {
            format!("{burst} KiB: {}", x.suspicions())
        });
    }
    wrong.check();
}

/// How long a dead pipe takes to be found follows from what it has shown.
#[test]
fn a_dead_pipe_is_found() {
    type Case = (&'static str, &'static [f64], usize, u64);
    const QUICK: f64 = 12.5e6;
    const SLOW: f64 = 65_536.0;
    const MID: f64 = 262_144.0;
    let mut wrong = Wrong::default();
    // Bytes delivered before, and the most time to the suspicion.
    let cases: [Case; 9] = [
        ("fast, known", &[QUICK], MIB, 260),
        ("fast, unknown", &[QUICK], 100, 2100),
        ("mid, known", &[MID], 256 * KIB, 5000),
        ("two mid, known", &[MID, MID], MIB, 2500),
        ("slow, known", &[SLOW], 64 * KIB, 6000),
        ("slow, unknown", &[SLOW], 100, 2100),
        ("two, known", &[QUICK, 2.5e6], 4 * MIB, 400),
        // The failure waits 2 s from the last arrival at least, which comes up
        // to a round trip after the break. The suspicion before it and the
        // timer that finds it add the rest.
        ("two, unknown", &[QUICK, 2.5e6], 100, 2200),
        ("two slow, known", &[SLOW, SLOW], 256 * KIB, 12_000),
    ];
    for (name, rates, first, most) in cases {
        for policy in SPREAD.into_iter().chain([Scheduler::Affinity]) {
            if rates.len() == 1 && !matches!(policy, Scheduler::Affinity) {
                continue;
            }
            for busy in [false, true] {
                let rates = rates.iter().map(|&r| steady(r)).collect();
                let mut x = Sim::new(ms(5), &policy, rates);
                x.send(first, Duration::from_secs(60));
                x.run(ms(300));
                let (size, before) = match busy {
                    false => (16 * KIB, ms(0)),
                    true if first > 100 => (32 * MIB, ms(1000)),
                    true => (32 * MIB, ms(0)),
                };
                let (suspect, _) = x.kill(size, before);
                wrong.unless(suspect <= ms(most), || {
                    format!("{name}, {policy:?}, busy {busy}: {suspect:?}")
                });
            }
        }
    }
    wrong.check();
}

/// A pipe that carried nothing for a while is no slower for it: once dead,
/// it is found as fast as one that never paused.
#[test]
fn an_outage_does_not_hide_a_dead_pipe() {
    let mut wrong = Wrong::default();
    for stall in [0, 300, 1000, 5000] {
        for n in [1300, 4000] {
            let mut x = Sim::new(ms(5), &Scheduler::Affinity, vec![steady(FAST)]);
            x.send(MIB, Duration::from_secs(60));
            let from = x.now - x.start() + ms(500);
            let to = from + ms(stall);
            x.outages.push(Outage { pipe: 0, from, to });
            x.run(ms(500));
            x.send(n, Duration::from_secs(60));
            x.run(Duration::from_secs(3));
            let (suspect, failed) = x.kill(200 * KIB, ms(8));
            // Two round trips of 85 ms with what the peer may hold back, and
            // of a record of 16 KiB where the least that the pipe has proven
            // are the 1300 bytes in a round trip of 10 ms.
            wrong.unless(
                suspect <= ms(2 * (85 + 126)) && failed <= Duration::from_secs(16),
                || format!("{stall} ms, {n} bytes: {suspect:?}, {failed:?}"),
            );
        }
    }
    wrong.check();
}

/// A pipe that stalled reports that fault once. Removed later, or while it
/// still stalls, it ends as planned, even when the drain takes too long.
#[test]
fn a_pipe_removed_after_a_stall_ends_as_planned() {
    for (when, dies) in [
        (OutState::Active, false),
        (OutState::Active, true),
        (OutState::Suspect, false),
        (OutState::Suspect, true),
    ] {
        let rates = vec![steady(FAST), steady(FAST)];
        let mut x = Sim::new(ms(5), &Scheduler::Affinity, rates);
        x.send(64 * KIB, Duration::from_secs(60));
        let key = x.stream.unwrap();
        let bound = x.end[0].streams.send(key).and_then(|s| s.mp().bound);
        let k = x.pipes.iter().position(|p| Some(p.id.0) == bound).unwrap();
        let (id, from) = (x.pipes[k].id, x.now - x.start());
        let to = from + ms(500);
        x.outages.push(Outage { pipe: k, from, to });
        x.health.clear();
        x.end[0].write(key, &payload(64 * KIB)).unwrap();
        // The other pipe shows that it does not share the stall.
        let other = x.pipes[1 - k].id.0;
        let there = x.until(Duration::from_secs(10), |x| {
            x.read();
            let serves = x.end[0]
                .att(other)
                .is_some_and(crate::proto::session::SessionCore::delivers);
            (x.suspicions() != 0 && x.state(k) == when && serves, None)
        });
        assert!(there, "the pipe does not stall and become {when:?}");
        x.pipes[k].dead = dies;
        let now = x.now;
        x.end[0].remove_pipe(id, true, now).unwrap();
        let ended = |c: &&PipeHealthChange| c.pipe == id && c.after.state == PipeHealthState::Ended;
        x.until(Duration::from_secs(60), |x| {
            x.read();
            (x.health.iter().any(|c| ended(&c)), None)
        });
        let last = x.health.iter().find(ended).expect("the pipe ends");
        let faults = x.health.iter().filter(|c| {
            let fault = |d: DirectionHealth| {
                matches!(
                    d.state,
                    PipeHealthState::Unavailable | PipeHealthState::Ended
                ) && d.reason.is_fault()
            };
            c.pipe == id && fault(c.after) && !fault(c.before)
        });
        assert_eq!(
            (last.after.reason, faults.count()),
            (PipeHealthReason::PlannedDrain, 1),
            "{when:?}, dies {dies}"
        );
    }
}

/// A pipe that loses its carrier while it drains ends as planned, whatever
/// the error: no fault, but the failure still names it.
#[test]
fn a_carrier_error_while_draining_is_no_fault() {
    use std::io::ErrorKind;
    for kind in [ErrorKind::ConnectionReset, ErrorKind::UnexpectedEof] {
        let rates = vec![steady(FAST), steady(FAST)];
        let mut x = Sim::new(ms(5), &Scheduler::Affinity, rates);
        x.send(64 * KIB, Duration::from_secs(60));
        let (id, now) = (x.pipes[0].id, x.now);
        let core = &mut x.end[0];
        while core.poll_event().is_some() {}
        core.remove_pipe(id, true, now).unwrap();
        core.write_failed(id, std::io::Error::from(kind), now);
        let changes: Vec<_> = std::iter::from_fn(|| core.poll_event())
            .filter_map(|event| match event {
                CoreEvent::PipeHealthChanged(change) => Some(change),
                _ => None,
            })
            .collect();
        assert!(changes.iter().all(|c| !c.reason.is_fault()), "{changes:?}");
        let last = changes.last().expect("the pipe ends");
        assert_eq!(last.after.state, PipeHealthState::Ended);
        assert_eq!(last.reason, PipeHealthReason::PlannedDrain);
        assert!(matches!(&last.failure, Some(PipeFailure::Carrier(e)) if e.kind() == kind));
    }
}

/// Traffic that a transfer over fresh pipes does not show: earlier traffic,
/// many small streams, the end of a stream, a drop to a fraction.
#[test]
fn directions_end_in_time_whatever_the_traffic() {
    struct Scenario {
        name: &'static str,
        delay: u64,
        rates: Vec<Rate>,
        changes: Vec<PipeChange>,
        flows: Vec<Flow>,
        /// For the last flow, to its end, in ms.
        most: u64,
        /// The largest record the ends send, if not the default.
        record: Option<usize>,
    }
    let fast = || steady(FAST);
    let mib = |n: f64| n * 1024.0 * 1024.0;
    let slows = |to: f64| drops(ms(300), FAST, to);
    let small = |n: usize| Flow {
        n,
        size: 48 * MIB / n,
        ..Flow::default()
    };
    let ends = |size| Flow {
        fin: true,
        ..body(size)
    };
    let four = |size| Flow {
        n: 4,
        size,
        ..Flow::default()
    };
    let later = || vec![four(4 * MIB), then(1200, body(16 * MIB))];
    let tier = |at, pipe, tier| {
        let standby = false;
        (ms(at), pipe, Setting::Priority { tier, standby })
    };
    let three = || vec![slows(kib(64)), drops(ms(500), mib(6.0), mib(1.5)), fast()];
    let new = |name, delay, rates, flows, most| Scenario {
        name,
        delay,
        rates,
        changes: Vec::new(),
        flows,
        most,
        record: None,
    };
    let mut scenarios = vec![
        // Copies for a pipe that may not carry them kept the timers busy.
        new("three pipes", 5, three(), vec![body(8 * MIB)], 6000),
        // Gaps of an idle or barely used pipe are not its pace.
        new(
            "window ramp 8+1",
            50,
            vec![fast(), steady(mib(1.0))],
            later(),
            2600,
        ),
        new(
            "window ramp 8+2",
            10,
            vec![fast(), steady(mib(2.0))],
            later(),
            2400,
        ),
        new(
            "window ramp 20+8",
            25,
            vec![steady(mib(20.0)), fast()],
            later(),
            1200,
        ),
        // Small streams leave a slow pipe as well.
        new(
            "16 streams",
            25,
            vec![slows(kib(64)), fast()],
            vec![small(16)],
            6500,
        ),
        new(
            "200 streams",
            25,
            vec![slows(kib(64)), fast()],
            vec![small(200)],
            6500,
        ),
        new(
            "200 streams, 256K",
            25,
            vec![slows(kib(256)), fast()],
            vec![small(200)],
            6500,
        ),
        // A pipe that never carried a load gets a try, and one that turns
        // out slow is left again.
        new("unknown third pipe", 5, three(), vec![body(24 * MIB)], 4200),
        new(
            "unknown fast pipe",
            5,
            vec![steady(mib(2.0)), fast()],
            vec![body(24 * MIB)],
            3700,
        ),
        new(
            "unknown slow pipe",
            5,
            vec![fast(), steady(kib(64))],
            vec![body(24 * MIB)],
            3400,
        ),
        // A pause is no reason to measure the base RTT again, which holds
        // the pipe to a fraction of its rate and looks like a drop.
        new(
            "burst after a pause",
            10,
            vec![steady(mib(48.0)), steady(mib(4.0))],
            vec![four(8 * MIB), then(1500, body(16 * MIB))],
            600,
        ),
        // What a short slow phase made of the faster pipe does not keep the
        // streams off it for good.
        new(
            "past slow phase",
            5,
            vec![
                Box::new(|t| {
                    if t >= ms(1000) && t < ms(1300) {
                        65536.0
                    } else {
                        FAST
                    }
                }),
                steady(mib(4.0)),
            ],
            vec![
                body(16 * MIB),
                Flow {
                    at: ms(15_000),
                    ..body(32 * MIB)
                },
            ],
            6000,
        ),
        // Small records hide the drop longer: every one that arrives counts as
        // progress. The move must still come before what was under way at the
        // drop has gone: a window of 2 RTT at 8 MiB/s is 819 KiB, or 6.4 s at
        // 128 KiB/s. With 0.3 s before the drop, 0.5 s for all of it on the
        // fast pipe and two RTT that makes 7.3 s; staying takes over 13 s.
        new(
            "end of 4M, small records",
            25,
            vec![slows(kib(128)), fast()],
            vec![ends(4 * MIB)],
            7300,
        ),
    ];
    // The FIN leaves the slow pipe with the data.
    for (name, size, most) in [("end", 2560 * KIB, 1200), ("end of 4M", 4 * MIB, 1300)] {
        let rates = vec![slows(kib(128)), fast()];
        scenarios.push(Scenario {
            record: Some(65535),
            ..new(name, 25, rates, vec![ends(size)], most)
        });
    }
    let mut changed = |changes, scenario: Scenario| {
        scenarios.push(Scenario {
            changes,
            ..scenario
        });
    };
    let standby = Setting::Priority {
        tier: 0,
        standby: true,
    };
    // What the slow pipe holds by then takes the rest of the time. Its
    // acknowledgements come every 62.5 ms, and the first that shows the drop
    // starts the copies.
    changed(
        vec![(ms(640), 1, standby)],
        new(
            "standby",
            25,
            vec![slows(kib(256)), fast()],
            vec![body(4 * MIB)],
            10_400,
        ),
    );
    // The preferred tier cannot send this within the overflow delay. The pause
    // may end the reading of its rate, which then takes the longest wait for a
    // tier of 1 s before the 24 MiB need 1.5 s on the other.
    changed(
        vec![tier(0, 0, 3)],
        new(
            "slow first tier",
            10,
            vec![steady(mib(16.0)), steady(kib(256))],
            vec![body(8 * MIB), then(300, body(24 * MIB))],
            3500,
        ),
    );
    // Copies for a less-preferred tier do not wait for its turn.
    changed(
        vec![tier(0, 1, 3)],
        new(
            "drop of the first tier",
            25,
            vec![slows(kib(256)), fast()],
            vec![ends(4 * MIB)],
            1500,
        ),
    );
    changed(
        vec![(ms(320), 0, Setting::Drain)],
        new(
            "drain",
            25,
            vec![slows(kib(128)), steady(mib(4.0))],
            vec![ends(4 * MIB)],
            2500,
        ),
    );
    // The loss of the slow pipe finds copies queued for a target that a
    // change of the settings then takes away.
    changed(
        vec![tier(2000, 1, 3)],
        new(
            "loss of a queued copy",
            10,
            vec![
                steady(mib(1.243_154)),
                drops(ms(100), mib(2.075_411), mib(0.022_155)),
                steady(mib(0.075_797)),
            ],
            vec![
                Flow {
                    messages: Some((ms(20), 100)),
                    ..body(200)
                },
                Flow {
                    n: 64,
                    size: 128 * KIB,
                    fin: true,
                    ..Flow::default()
                },
            ],
            9000,
        ),
    );
    let mut wrong = Wrong::default();
    for c in scenarios {
        let mut x = Sim::configured(ms(c.delay), &Scheduler::Affinity, c.rates, |cfg| {
            if let Some(record) = c.record {
                cfg.windows.max_send_record = record;
            }
        });
        let took = play(&mut x, Duration::from_secs(120), &c.changes, &c.flows);
        let end = *took.last().unwrap();
        wrong.unless(end.is_some_and(|end| end <= ms(c.most)), || {
            format!("{}: {end:?}", c.name)
        });
    }
    wrong.check();
}

/// A long transfer goes back to the preferred tier once that has room again,
/// also when its own pipe moves to a lower tier. It leaves a pipe that becomes
/// standby at once.
#[test]
fn a_transfer_returns_to_the_first_tier() {
    let mib = |n: u32| f64::from(n) * 1_048_576.0;
    let slow_phase = move |at: Duration| {
        if at >= ms(1000) && at < ms(4000) {
            mib(1) * 1.2
        } else {
            mib(24)
        }
    };
    let tier = |at, pipe, tier, standby| (ms(at), pipe, Setting::Priority { tier, standby });
    let mut wrong = Wrong::default();
    // The bytes on the pipe that carries little: of one stream, and of eight,
    // whose backlog overflows more.
    for (name, rates, changes, pipe, most) in [
        (
            "slow phase",
            [Box::new(slow_phase) as Rate, steady(mib(12))],
            vec![tier(0, 1, 3, false)],
            1,
            [72, 140],
        ),
        (
            "lower priority",
            [steady(mib(12)), steady(mib(24))],
            vec![tier(0, 1, 3, false), tier(1000, 0, 5, false)],
            0,
            // Back within the first quarter of the transfer.
            [64, 120],
        ),
        (
            "standby",
            [steady(mib(12)), steady(mib(12))],
            vec![tier(0, 1, 3, false), tier(1000, 0, 0, true)],
            0,
            [14, 14],
        ),
    ] {
        let rates = rates.map(std::rc::Rc::new);
        for (n, most) in [1, 8].into_iter().zip(most) {
            let rates = rates.iter().cloned();
            let rates = rates.map(|rate| Box::new(move |at| rate(at)) as Rate);
            let mut x = Sim::new(ms(10), &Scheduler::Affinity, rates.collect());
            x.reroute([ms(10), ms(30)]);
            let flow = Flow {
                n,
                ..body(256 * MIB / n)
            };
            let took = play(&mut x, Duration::from_secs(60), &changes, &[flow])[0];
            let sent = x.end[0].out_ref(x.pipes[pipe].id.0).unwrap().sent();
            wrong.unless(took.is_some() && sent <= most * MIB as u64, || {
                format!("{name}, {n}: {took:?}, {} MiB", sent / MIB as u64)
            });
        }
    }
    wrong.check();
}

/// Trials of an equal pipe hold up the urgent data that uses both pipes, yet
/// without them a direction would stay on a pipe much slower than the other.
#[test]
fn trials_leave_urgent_data_its_time() {
    const MBIT: f64 = 1e6 / 8.0;
    const TOOK: u64 = 35;
    const ECHO: usize = 32;
    let mut wrong = Wrong::default();
    // The most that 95 % of the echoes may take, and the least for the bulk
    // direction, which starts on the second pipe.
    for (second, most, least) in [(100.0, Some(ms(23)), 95.0), (20.0, None, 90.0)] {
        let rates = vec![steady(100.0 * MBIT), steady(second * MBIT)];
        let mut x = Sim::new(ms(10), &Scheduler::Affinity, rates);
        let bulk = x.stream.take().unwrap();
        let echo = x.end[0].open(Dir::Bidi).unwrap();
        x.end[0].set_redundant(echo, Some(true)).unwrap();
        let urgent = Priority::new(0, false).unwrap();
        x.end[0].set_priority(echo, urgent).unwrap();
        x.end[0].bind(bulk, x.pipes[1].id.0);
        let data = payload(MIB);
        let (mut wake, mut sent, mut echoes) = (x.now, Vec::new(), Vec::new());
        let (mut peers, mut back, mut read) = (Vec::new(), 0, 0);
        let (mut bound, mut moves) = (Some(x.pipes[1].id.0), 0);
        x.until(Duration::from_secs(TOOK), |x| {
            if x.now >= wake {
                assert_eq!(x.end[0].write(echo, &data[..ECHO]).unwrap(), ECHO);
                sent.push(x.now);
                wake = x.now + ms(50);
            }
            while x.end[0].write(bulk, &data).unwrap() > 0 {}
            while let Some(peer) = x.end[1].accept(Dir::Bidi).unwrap() {
                let id = x.end[1].stream_id(peer).unwrap();
                let answers = x.end[0].streams.key_of(id) == Some(echo);
                if answers {
                    x.end[1].set_redundant(peer, Some(true)).unwrap();
                    x.end[1].set_priority(peer, urgent).unwrap();
                }
                peers.push((peer, answers));
            }
            for &(peer, answers) in &peers {
                let n = drain(&mut x.end[1], peer).0;
                if answers {
                    assert_eq!(x.end[1].write(peer, &data[..n]).unwrap(), n);
                } else {
                    read += n;
                }
            }
            back += drain(&mut x.end[0], echo).0;
            while echoes.len() < back / ECHO {
                echoes.push(x.now - sent[echoes.len()]);
            }
            let to = x.end[0].streams.send(bulk).and_then(|s| s.mp().bound);
            moves += usize::from(to != bound);
            bound = to;
            (false, Some(wake))
        });
        assert!(echoes.len() >= 600, "{} echoes", echoes.len());
        echoes.sort_unstable();
        let late = echoes[echoes.len() * 95 / 100];
        let rate = f64_of(read as u64) / f64_of(TOOK) / MBIT;
        wrong.unless(
            most.is_none_or(|most| late <= most) && moves <= 10 && rate >= least,
            || format!("{second} Mbit/s: {late:?}, {moves} moves, {rate:.1} Mbit/s"),
        );
    }
    wrong.check();
}

/// A pipe is not stalled before its own round trip is over, however soon
/// another pipe reports, nor before a report on another pipe can be back.
#[test]
fn a_far_pipe_has_its_own_round_trip() {
    for rate in [100e3, 12.5e6] {
        let rates = vec![steady(12.5e6), steady(rate)];
        let mut x = Sim::new(ms(25), &Scheduler::SpreadRoundRobin, rates);
        x.reroute([ms(25), ms(575)]);
        let mut before = 0;
        for i in 0..20 {
            if i == 4 {
                // The distance is known by now.
                before = x.suspicions();
            }
            x.send(64 * KIB, Duration::from_secs(30));
            x.run(ms(700));
        }
        assert_eq!(x.suspicions(), before, "{rate}");
    }
}

/// On a network that became slower for good, every record of a sender that
/// pauses takes longer than the old service allows. Two of them show the new.
#[test]
fn a_paused_sender_learns_a_slower_service() {
    for (size, after) in [(4, 8), (16, 32)] {
        for pipes in [1, 2] {
            for (gap, small) in [(300, false), (2000, false), (0, true)] {
                let slow = std::rc::Rc::new(std::cell::Cell::new(false));
                let rates = (0..pipes).map(|_| {
                    let slow = slow.clone();
                    let rate = move |_| if slow.get() { kib(after) } else { 1.25e6 };
                    Box::new(rate) as Rate
                });
                let mut x = Sim::new(ms(1), &Scheduler::Affinity, rates.collect());
                x.send(4 * MIB, Duration::from_secs(60));
                x.run(ms(1000));
                slow.set(true);
                let before = x.suspicions();
                for _ in 0..80 {
                    x.send(size * KIB, Duration::from_secs(60));
                    for _ in 0..if small { 8 } else { 0 } {
                        x.send(100, Duration::from_secs(10));
                        x.run(ms(50));
                    }
                    x.run(ms(gap));
                }
                let n = x.suspicions() - before;
                // Before the two of each pipe, one may have been busy when the
                // rate fell.
                assert!(n <= 3 * pipes, "{size} KiB, {pipes}, {gap}, {small}: {n}");
                assert!(!x.lost_pipes());
            }
        }
    }
}

/// An outage says nothing about the service, which still judges the next stall.
/// A dead pipe on a path that had shown nothing is found after 2 s at least. The
/// round trips after an outage vary more, which alone takes a little longer.
#[test]
fn an_outage_keeps_the_service_shown() {
    for outages in [0, 1, 2] {
        let mut x = Sim::new(ms(25), &Scheduler::Affinity, vec![steady(1.25e6)]);
        let proven = |x: &Sim| {
            let o = x.end[0].out_ref(x.pipes[0].id.get()).unwrap();
            o.est().proven_low(x.now)
        };
        x.send(4 * MIB, Duration::from_secs(60));
        for _ in 0..outages {
            x.run(ms(1000));
            let (from, before, low) = (x.now - x.start(), x.suspicions(), proven(&x));
            let to = from + ms(4000);
            x.outages.push(Outage { pipe: 0, from, to });
            x.send(16 * KIB, Duration::from_secs(60));
            assert!(x.suspicions() > before, "the outage went unnoticed");
            assert!(proven(&x) >= low / 2.0, "{} of {low}", proven(&x));
            x.send(64 * KIB, Duration::from_secs(60));
        }
        x.run(ms(1000));
        let found = x.kill(64 * KIB, ms(3)).0;
        assert!(found < ms(1000), "{outages}: {found:?}");
    }
}

/// The first delivery after an outage is measured from the write before it. Its
/// interval holds the outage, so it must not lower the proven service.
#[test]
fn an_interval_over_an_outage_proves_nothing() {
    for size in [2 * KIB, 4 * KIB, 64 * KIB] {
        let mut x = Sim::new(ms(25), &Scheduler::Affinity, vec![steady(1.25e6)]);
        x.send(4 * MIB, Duration::from_secs(60));
        x.run(ms(1000));
        let proven = |x: &Sim| {
            let o = x.end[0].out_ref(x.pipes[0].id.get()).unwrap();
            o.est().proven_low(x.now)
        };
        let (from, before) = (x.now - x.start(), proven(&x));
        let to = from + ms(4000);
        x.outages.push(Outage { pipe: 0, from, to });
        x.send(16 * KIB, Duration::from_secs(60));
        // Queued until the outage is acknowledged.
        let key = x.stream.unwrap();
        assert_eq!(x.end[0].write(key, &payload(size)).unwrap(), size);
        x.written += size;
        let mut least = proven(&x);
        x.until(ms(1000), |x| {
            x.read();
            least = least.min(proven(x));
            (false, None)
        });
        assert_eq!(x.received, x.written);
        // A few records in one round trip show less than a full pipe, but not
        // that little.
        assert!(least >= before / 4.0, "{size}: {least} of {before}");
    }
}

/// One acknowledgement may cover a late record and the `PIPE_PING` sent since.
/// It is still a late delivery: two show a slower path, one may be an outage.
#[test]
fn a_late_delivery_counts_with_its_ping() {
    for (first, size) in [(64 * KIB, 4), (4 * MIB, 16)] {
        let start = |slow: &std::rc::Rc<std::cell::Cell<bool>>| {
            let slow = slow.clone();
            let rate = move |_| if slow.get() { kib(2 * size) } else { 1.25e6 };
            let mut x = Sim::new(ms(1), &Scheduler::Affinity, vec![Box::new(rate)]);
            x.send(first, Duration::from_secs(60));
            x.run(ms(1000));
            x.joint = Some(0);
            x
        };
        let size = size as usize * KIB;
        let slow = std::rc::Rc::new(std::cell::Cell::new(false));
        let mut x = start(&slow);
        slow.set(true);
        let before = x.suspicions();
        for _ in 0..80 {
            x.send(size, Duration::from_secs(60));
            x.run(ms(300));
        }
        let n = x.suspicions() - before;
        assert!(n <= 2 && x.joint > Some(0), "{size}: {n}, {:?}", x.joint);

        slow.set(false);
        let mut x = start(&slow);
        let proven = |x: &Sim| {
            let o = x.end[0].out_ref(x.pipes[0].id.get()).unwrap();
            o.est().proven_low(x.now)
        };
        let (from, before) = (x.now - x.start(), proven(&x));
        let to = from + ms(4000);
        x.outages.push(Outage { pipe: 0, from, to });
        x.send(size, Duration::from_secs(60));
        let got = proven(&x);
        assert!(
            got >= before / 2.0 && x.joint > Some(0),
            "{size}: {got} after an outage, {before} before, {:?}",
            x.joint
        );
    }
}

/// A small delivery after an idle time leaves the rate a transfer showed: a
/// dead pipe is found as soon as without it, and a slow one is not suspected.
#[test]
fn a_small_delivery_keeps_the_service_shown() {
    const MINUTE: Duration = Duration::from_secs(60);
    for (rate, bulk) in [(kib(16), 64 * KIB), (kib(256), MIB), (kib(8192), MIB)] {
        let found = |small: usize| {
            let mut x = Sim::new(ms(5), &Scheduler::Affinity, vec![steady(rate)]);
            x.send(bulk, MINUTE);
            for i in 0..2 {
                x.run(MINUTE * (1 + 4 * i));
                if small > 0 {
                    x.send(small, MINUTE);
                    x.run(ms(500));
                }
                if i == 0 {
                    let before = x.suspicions();
                    x.send(64 * KIB, MINUTE);
                    assert_eq!(x.suspicions(), before, "{rate}, {small} bytes");
                }
            }
            x.kill(64 * KIB, ms(3)).0
        };
        let alone = found(0);
        for small in [1, 100, 1000] {
            let got = found(small);
            assert!(got <= alone * 5 / 4, "{rate}, {small}: {got:?}, {alone:?}");
        }
    }
}

/// A direction that spreads and has used up its credit does not wait for the
/// few bytes it gave a pipe that then got slow.
#[test]
fn a_spreading_direction_leaves_a_slow_pipe() {
    let mut wrong = Wrong::default();
    // What the credit leaves over differs with the start.
    let starts = |delay| (0..40).map(move |i| (delay, i));
    for policy in SPREAD.into_iter().chain([Scheduler::SpreadRateWeighted]) {
        for to in [16, 128] {
            for (delay, i) in starts(1).chain(starts(25)) {
                let rates = vec![
                    drops(ms(100), 1.6 * kib(1024), kib(to)),
                    steady(kib(47 << 10)),
                ];
                let mut x = Sim::new(ms(delay), &policy, rates);
                let flow = Flow {
                    at: ms(300) + Duration::from_micros(1700) * i,
                    ..body(4 * MIB + 1237 * i as usize)
                };
                let end = play(&mut x, Duration::from_secs(60), &[], &[flow])[0];
                wrong.unless(end.is_some_and(|end| end <= ms(620)), || {
                    format!("{policy:?}, {to} KiB/s, {delay} ms, start {i}: {end:?}")
                });
            }
        }
    }
    wrong.check();
}

/// A small generator with a seed: what a run does follows from it alone.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }

    /// From 0 to below 1.
    fn part(&mut self) -> f64 {
        f64::from(u32::try_from(self.next() >> 32).unwrap()) / 4_294_967_296.0
    }
}

/// Every byte and the end of every stream arrive, no timer spins and no copy
/// shares the pipe of its original, whatever the pipes and the traffic do.
/// The settings may leave only a slow pipe to use, so that a run without them
/// must end within a time the rates allow.
#[test]
fn any_traffic_over_any_pipes_ends() {
    let mut wrong = Wrong::default();
    for seed in 0..160 {
        let mut r = Draw(seed);
        let n = r.pick(&[2, 2, 3, 4]);
        let base = r.pick(&[1, 5, 10, 25, 50, 100, 200]);
        let (mut rates, mut far) = (Vec::new(), Vec::new());
        for i in 0..n {
            // 128 KiB/s to 64 MiB/s.
            let mut from = (r.part() * 9.0 - 3.0).exp2() * kib(1024);
            let mut to = from;
            if r.below(4) == 0 {
                to = (from * (-r.part() * 7.0).exp2()).max(kib(16));
            }
            if i == n - 1 {
                from = from.max(kib(2048));
                to = from;
            }
            rates.push(drops(ms(r.pick(&[100, 300, 600, 1500])), from, to));
            far.push(ms((base * r.pick(&[1, 1, 2, 3])).min(200)));
        }
        let fin = r.below(3) != 0;
        let messages = |every, count| Some((ms(every), count));
        let mut flows = match r.below(5) {
            0 => vec![Flow {
                n: 4,
                size: 256 * KIB,
                fin,
                ..Flow::default()
            }],
            1 => vec![Flow {
                messages: messages(50, 20),
                ..body(r.pick(&[100, 1300, 4000]))
            }],
            2 => vec![Flow {
                n: r.pick(&[1, 10]),
                size: r.pick(&[4000, 200_000]),
                fin,
                ..Flow::default()
            }],
            _ => Vec::new(),
        };
        let after = flows.len().checked_sub(1);
        let streams = r.pick(&[1, 2, 4, 16, 64, 200]);
        flows.push(Flow {
            at: ms(r.pick(&[10, 300, 1200, 12_000])),
            after,
            n: streams,
            size: 4 * MIB / streams,
            fin,
            ..Flow::default()
        });
        flows.push(Flow {
            after,
            messages: messages(20, 30),
            fin,
            ..body(200)
        });
        let (mut changes, mut limit) = (Vec::new(), 60);
        if r.below(4) == 0 {
            let setting = Setting::Priority {
                tier: r.pick(&[0, 3]),
                standby: r.below(2) == 0,
            };
            changes.push((ms(r.pick(&[100, 400, 900])), r.below(n), setting));
            limit = 1000;
        }
        let policy = match seed % 8 {
            2 => Scheduler::SpreadEta,
            4 => Scheduler::SpreadRoundRobin,
            7 => Scheduler::SpreadRateWeighted,
            _ => Scheduler::Affinity,
        };
        let mut x = Sim::new(ms(base), &policy, rates);
        x.reroute(far);
        if r.below(3) == 0 {
            let from = ms(r.pick(&[50, 200, 500, 1200]));
            x.outages.push(Outage {
                pipe: r.below(n),
                from,
                to: from + ms(r.pick(&[100, 800, 2000])),
            });
        }
        let took = play(&mut x, Duration::from_secs(limit), &changes, &flows);
        wrong.unless(took.iter().all(Option::is_some), || {
            format!("seed {seed}: {took:?}")
        });
    }
    wrong.check();
}
