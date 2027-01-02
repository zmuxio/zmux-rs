//! Record shaping on two cores connected in memory.

#![allow(
    clippy::cast_possible_truncation,
    reason = "test and bench values are small and bounded; checked conversions would only add noise"
)]
#![allow(
    clippy::large_stack_arrays,
    reason = "scenario code: buffers and futures stay on the stack on purpose, long scripted scenarios read top to bottom"
)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use zmux::__private::frame::Dir;
use zmux::__private::session::{Config, Preamble};
use zmux::shaping::{
    AccountKind, Balance, Budget, Caps, Effects, Event, EventKind, Factory, Gate, Injection,
    InjectionAmount, Limits, Placement, RecordPlan, RecordView, RuntimeReason, Shaper, Window,
    varint_len,
};

#[path = "common/budgets.rs"]
mod budgets;
#[path = "common/core_pair.rs"]
mod core_pair;

use budgets::{COVER, consumed, reading};
use core_pair::{CorePair as Pair, P0};

type PlanFn = Box<dyn Fn(&RecordView, &mut RecordPlan) + Send>;

type EventFn = Box<dyn FnMut(&Event, &mut Effects) + Send>;

/// The wire length of a record of `frames` bytes on the byte stream of these tests.
fn wire(frames: usize) -> usize {
    frames + varint_len(frames as u64)
}

/// A shaper made of closures.
struct Fns {
    caps: Caps,
    plan: PlanFn,
    event: EventFn,
}

impl Shaper for Fns {
    fn capabilities(&self) -> Caps {
        self.caps
    }

    fn sample_record(&mut self, v: &RecordView) -> RecordPlan {
        let mut plan = RecordPlan::default();
        (self.plan)(v, &mut plan);
        plan
    }

    fn on_event(&mut self, e: &Event, r: &mut Effects) {
        (self.event)(e, r);
    }
}

fn plan_factory(f: impl Fn(&mut RecordPlan) + Send + Sync + Clone + 'static) -> Arc<dyn Factory> {
    Arc::new(move |_: &zmux::shaping::ShapedPipe| {
        let f = f.clone();
        Some(Box::new(Fns {
            caps: Caps::PLAN,
            plan: Box::new(move |_, p| f(p)),
            event: Box::new(|_, _| {}),
        }) as Box<dyn Shaper>)
    })
}

fn event_factory(
    f: impl Fn(&Event, &mut Effects) + Send + Sync + Clone + 'static,
) -> Arc<dyn Factory> {
    Arc::new(move |_: &zmux::shaping::ShapedPipe| {
        let f = f.clone();
        Some(Box::new(Fns {
            caps: Caps::NONE,
            plan: Box::new(|_, _| {}),
            event: Box::new(move |e, r| f(e, r)),
        }) as Box<dyn Shaper>)
    })
}

/// The frames lengths of the records in `wire`, and their trailing zero
/// bytes.
fn records(mut wire: &[u8], out: &mut Vec<(usize, usize)>) {
    while !wire.is_empty() {
        let len = 1 << (wire[0] >> 6);
        let mut v = u64::from(wire[0] & 0x3f);
        for b in &wire[1..len] {
            v = v << 8 | u64::from(*b);
        }
        let body = &wire[len..len + v as usize];
        let zeros = body.iter().rev().take_while(|&&b| b == 0).count();
        out.push((v as usize, zeros));
        wire = &wire[len + v as usize..];
    }
}

/// Sends `n` bytes on a new stream from A and checks that B reads them;
/// returns A's records.
fn transfer(p: &mut Pair, n: usize, recs: &mut Vec<(usize, usize)>) {
    let data = vec![7u8; n];
    let k = p.a.open(Dir::Bidi).unwrap();
    let mut off = 0;
    let mut got = Vec::new();
    let mut accepted = None;
    for _ in 0..10_000 {
        if off < n {
            off += p.a.write(k, &data[off..]).unwrap_or(0);
            if off == n {
                p.a.finish(k).unwrap();
            }
        }
        let moved = p.send_with(true, |w| records(w, recs)) + p.send(false);
        p.drain_events();
        if accepted.is_none() {
            accepted = p.b.accept(Dir::Bidi).unwrap();
        }
        if let Some(r) = accepted {
            let mut buf = [0u8; 4096];
            while let Ok(Some((m, _))) = p.b.read(r, &mut buf) {
                if m == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..m]);
            }
        }
        if got.len() == n && off == n && moved == 0 {
            return;
        }
        if moved == 0 {
            p.now += Duration::from_millis(1);
            p.a.handle_timeout(p.now);
            p.b.handle_timeout(p.now);
        }
    }
    panic!("transfer: {} of {n} bytes", got.len());
}

fn request_cover(e: &Event, effects: &mut Effects, len: usize, repeat: bool) {
    match e.kind {
        EventKind::Start => effects.wake = Some(Some(e.now + 1_000)),
        EventKind::Timer => {
            effects.inject = Some(Some(Injection::new(
                e.now + 1,
                e.now,
                InjectionAmount::Len(len),
                Placement::default(),
            )));
            if repeat {
                effects.wake = Some(Some(e.now + 1_000));
            }
        }
        _ => {}
    }
}

fn fund_cover(p: &mut Pair) {
    let mut limits = p.a.shaping_limits();
    budgets::local_cover(&mut limits, Balance::new(1_000_000_000, 1_000_000_000));
    p.a.set_shaping_limits(limits).unwrap();
}

/// Sets the local window `local-window` and the delay bound, which [`install`] gives the
/// budget as well.
fn limit_window(limits: &mut Limits, seconds: u32, ppm: u32, floor: u64, delay: Duration) {
    budgets::local_window(limits, seconds, ppm, floor);
    limits.max_added_delay = Some(delay);
}

/// A budget with the local limits' window and cover balance, so that they bound as much
/// as the local ones: with a cover balance and no window, the window is 10 s, 50000 ppm,
/// 30000 B; with neither, the built-in budget.
fn mirrored_budget(local: &Limits) -> Budget {
    let kind = |name: &str| {
        local
            .accounts
            .iter()
            .find(|a| &*a.name == name)
            .map(|a| a.kind)
    };
    let cover = match kind("local-cover") {
        Some(AccountKind::Balance(b)) => Some(b),
        _ => None,
    };
    let window = match kind("local-window") {
        Some(AccountKind::Window(w)) => Some(w),
        _ => None,
    };
    if cover.is_none() && window.is_none() {
        return Budget::lightweight();
    }
    let w = window.unwrap_or(Window::new(10, 50_000, 30_000));
    let window = (
        w.window_seconds,
        w.extra_bytes_ppm,
        w.floor_bytes,
        local.max_added_delay.unwrap_or(Duration::from_micros(2000)),
    );
    match cover {
        Some(cover) => budgets::window_with_cover(window, cover),
        None => budgets::window(window.0, window.1, window.2, window.3),
    }
}

fn install(p: &mut Pair, factory: Option<Arc<dyn Factory>>) {
    let budget = mirrored_budget(&p.a.shaping_limits());
    p.a.set_shaper_budgeted(factory, budget).unwrap();
}

/// What cover drew from its balance: proved, or in flight.
fn cover_drawn(stats: &zmux::shaping::Stats) -> u64 {
    let cover = reading(stats, "cover");
    cover.consumed_bytes + cover.reserved_bytes
}

/// Repeated injections every millisecond for one second of session time.
fn inject_for_a_second(p: &mut Pair) -> (usize, zmux::shaping::Stats) {
    install(p, Some(event_factory(|e, r| request_cover(e, r, 20, true))));
    let mut recs = Vec::new();
    for _ in 0..1000 {
        p.now += Duration::from_millis(1);
        p.a.handle_timeout(p.now);
        p.b.handle_timeout(p.now);
        p.send_with(true, |w| records(w, &mut recs));
        p.send(false);
        p.drain_events();
    }
    install(p, None);
    let pad = recs.iter().filter(|&&(n, z)| n == 20 && z == 20).count();
    (pad, p.a.shaping_stats())
}

#[test]
fn injection_toward_a_zmux_peer() {
    let mut p = Pair::new(Config::default(), Config::default());
    fund_cover(&mut p);
    let (pad, st) = inject_for_a_second(&mut p);
    assert!(
        st.injection_accepted_requests > 16
            && pad as u64 == st.injection_accepted_requests
            && st.injection_rejected_requests == 0,
        "{st:?}, {pad}"
    );
    assert_eq!(p.b.state(), zmux::__private::session::State::Active);
}

#[test]
fn injection_toward_a_plain_qmux_peer() {
    let mut qmux = Config::default();
    qmux.test_hooks().transport_parameters = Some(zmux::__private::params::TransportParameters {
        initial_max_data: Some(1 << 20),
        initial_max_stream_data_bidi_local: Some(1 << 18),
        initial_max_stream_data_bidi_remote: Some(1 << 18),
        initial_max_stream_data_uni: Some(1 << 18),
        initial_max_streams_bidi: Some(16),
        initial_max_streams_uni: Some(16),
        ..Default::default()
    });
    let mut p = Pair::new(Config::default(), qmux);
    assert!(p.a.is_plain_qmux_peer());
    fund_cover(&mut p);
    let (pad, st) = inject_for_a_second(&mut p);
    // PADDING-only records and QX_PING requests share 16 per second.
    assert!(
        pad <= 16 && pad as u64 == st.injection_accepted_requests,
        "{st:?}, {pad}"
    );
    assert!(pad > 0 && st.injection_rejected_requests > 0, "{st:?}");
    assert_eq!(p.b.state(), zmux::__private::session::State::Active);
}

#[test]
fn injection_bounds() {
    let mut cfg = Config::default();
    let mut limits = Limits::default();
    // The account covers five records of 21 bytes on the wire.
    let funds = 5 * wire(20) as u64;
    budgets::local_cover(&mut limits, Balance::new(funds, funds));
    cfg.shaping.limits = Some(Box::new(limits));
    let mut p = Pair::new(cfg, Config::default());
    let (pad, st) = inject_for_a_second(&mut p);
    assert_eq!((pad, st.injection_accepted_requests), (5, 5));
    assert_eq!(consumed(&st, "cover"), funds, "{st:?}");
    assert_eq!(reading(&st, "cover").left, Some(0), "{st:?}");
    assert_eq!(
        st.local_account("local-cover").map(|a| a.consumed_bytes),
        Some(funds),
        "{st:?}"
    );
    assert!(st.injection_rejected_requests > 0);
}

#[test]
fn gate_rate() {
    let mut p = Pair::new(Config::default(), Config::default());
    install(
        &mut p,
        Some(event_factory(|e, r| {
            if e.kind == EventKind::Start {
                r.gate = Some(Gate::new(0, 100_000, 10_000));
            }
        })),
    );
    let t0 = p.now;
    transfer(&mut p, 50_000, &mut Vec::new());
    assert!(p.now - t0 >= Duration::from_millis(300), "{:?}", p.now - t0);
}

#[test]
fn wake_replace_and_unknown_pipe() {
    let mut p = Pair::new(Config::default(), Config::default());
    let got = Arc::new(Mutex::new(Vec::new()));
    let g = got.clone();
    install(
        &mut p,
        Some(event_factory(move |e, r| {
            match e.kind {
                EventKind::Start => r.wake = Some(Some(e.now + 10_000)),
                EventKind::Timer => r.wake = Some(None),
                _ => {}
            }
            g.lock().unwrap().push(e.kind);
        })),
    );
    p.now += Duration::from_millis(10);
    p.a.handle_timeout(p.now);
    assert!(!p.a.set_pipe_shaper(zmux::PipeId::new(99), None));
    assert!(p.a.set_pipe_shaper(P0, None));
    assert_eq!(
        *got.lock().unwrap(),
        [EventKind::Start, EventKind::Timer, EventKind::Replaced]
    );
}

#[test]
fn fault_stops_shaping_of_the_pipe() {
    let mut p = Pair::new(Config::default(), Config::default());
    install(&mut p, Some(plan_factory(|_| panic!("plan"))));
    transfer(&mut p, 1000, &mut Vec::new());
    assert_eq!(p.a.shaping_stats().faults, 1);
}

#[test]
fn delayed_baseline_releases_when_its_wait_expires() {
    let mut p = Pair::new(Config::default(), Config::default());
    install(
        &mut p,
        Some(plan_factory(|p| {
            p.delay = Duration::from_millis(2);
            p.flush = true;
        })),
    );
    let t0 = p.now;
    transfer(&mut p, 3000, &mut Vec::new());
    assert!(p.now - t0 >= Duration::from_millis(2));
    assert!(p.a.shaping_stats().stall_spent >= Duration::from_millis(2));
}

/// A planned delay holds the whole record and everything else on the pipe:
/// with every record of A delayed 5 ms, the control frames A
/// owes while it receives a transfer (credit, acknowledgements) never go
/// in a record of their own ahead of the delay. Every batch of A is one
/// record, each at least the delay after the one before; the shaping
/// deadline is the delayed record's time exactly; and the transfer still
/// completes, the delayed records woken by the shaping timer alone.
#[test]
fn a_delay_holds_control_frames_too() {
    const DELAY: Duration = Duration::from_millis(2);
    let mut p = Pair::new(Config::default(), Config::default());
    p.pump();
    install(&mut p, Some(plan_factory(|plan| plan.delay = DELAY)));
    let n = 4 << 20;
    let data = vec![7u8; n];
    let k = p.b.open(Dir::Bidi).unwrap();
    let (mut off, mut got) = (0, 0);
    let mut accepted = None;
    let mut sent: Vec<(std::time::Instant, usize)> = Vec::new();
    for _ in 0..200_000 {
        if off < n {
            off += p.b.write(k, &data[off..]).unwrap_or(0);
            if off == n {
                p.b.finish(k).unwrap();
            }
        }
        p.send(false);
        let now = p.now;
        while p.a.wants_write(P0) {
            let mut recs = Vec::new();
            if p.send_with(true, |w| records(w, &mut recs)) == 0 {
                break;
            }
            sent.push((now, recs.len()));
        }
        p.drain_events();
        if accepted.is_none() {
            accepted = p.a.accept(Dir::Bidi).unwrap();
        }
        if let Some(r) = accepted {
            let mut buf = [0u8; 65536];
            while let Ok(Some((m, _))) = p.a.read(r, &mut buf) {
                if m == 0 {
                    break;
                }
                got += m;
            }
        }
        if got == n {
            break;
        }
        // The shaping deadline, when it is the next one, is exact.
        if let Some(t) = p.a.poll_timeout()
            && t > p.now
            && t - p.now < Duration::from_millis(1)
        {
            p.now = t;
        } else {
            p.now += Duration::from_micros(250);
        }
        p.a.handle_timeout(p.now);
        p.b.handle_timeout(p.now);
    }
    assert_eq!(got, n, "transfer incomplete");
    assert!(sent.len() > 3, "A sent {sent:?}");
    for w in sent.windows(2) {
        assert_eq!(
            w[1].1, 1,
            "a batch of A held more than one record: {sent:?}"
        );
        assert!(
            w[1].0 - w[0].0 >= DELAY,
            "records {:?} apart",
            w[1].0 - w[0].0
        );
    }
}

/// `pad_to` and `pad_multiple` are met exactly, and `pad` is added in full
/// on top: the last frame keeps its Length field, so the
/// PADDING after it never falls short of or past the target.
#[test]
fn padding_targets_are_exact() {
    for (pad_to, multiple, pad) in [(300, 0, 0), (300, 0, 7), (301, 64, 3)] {
        let mut p = deterministic_pair();
        install(
            &mut p,
            Some(plan_factory(move |plan| {
                plan.pad_to = pad_to;
                plan.pad_multiple = multiple;
                plan.pad = pad;
            })),
        );
        let stream = p.a.open(Dir::Bidi).unwrap();
        assert_eq!(p.a.write(stream, &[7; 80]).unwrap(), 80);
        let mut recs = Vec::new();
        p.send_with(true, |wire| records(wire, &mut recs));
        assert_eq!(recs.len(), 1);
        let expected = if multiple == 0 {
            pad_to
        } else {
            pad_to.div_ceil(multiple) * multiple
        };
        assert_eq!(wire(recs[0].0), expected + pad);
    }
}

/// A gate that a plan applies in the middle of a batch bounds the
/// rest of that batch: the stream data after it is its burst (and the
/// frame that crosses it), not whatever the batch would have taken
/// without a gate.
#[test]
fn a_gate_applied_by_a_plan_bounds_its_batch() {
    const BURST: u64 = 10_000;
    let mut p = Pair::new(Config::default(), Config::default());
    p.pump();
    install(
        &mut p,
        Some(plan_factory(move |plan| {
            plan.effects.gate = Some(Gate::new(0, 100_000, BURST));
        })),
    );
    let k = p.a.open(Dir::Bidi).unwrap();
    let data = vec![7u8; 200_000];
    let wrote = p.a.write(k, &data).unwrap();
    assert!(wrote > 100_000);
    // Everything A sends at this instant: three records before the gate,
    // then the burst.
    let moved = p.send(true);
    assert!(
        (moved as u64) < 3 * 1000 + BURST + 2000,
        "{moved} bytes at once under a burst of {BURST}"
    );
}

struct FirstDelay {
    delay: Duration,
    all: bool,
}

impl Shaper for FirstDelay {
    fn capabilities(&self) -> Caps {
        Caps::PLAN
    }

    fn sample_record(&mut self, v: &RecordView) -> RecordPlan {
        let mut plan = RecordPlan::default();
        if v.seq == 0 || self.all {
            plan.delay = self.delay;
        }
        plan
    }
}

/// A shaping delay of the first record of the bootstrap pipe, installed
/// from the session's creation on both ends (`ShapingConfig::shaper`), holds
/// `QX_TRANSPORT_PARAMETERS`, which still lead the pipe once it ends (design
/// 18.9: the delay is the whole record's earliest send time, the first
/// record included): both sessions establish and carry a stream, and
/// nothing is written before the delay.
#[test]
fn a_delayed_first_record_keeps_the_parameters_first() {
    const DELAY: Duration = Duration::from_millis(2);
    for all in [false, true] {
        let factory = || -> Arc<dyn Factory> {
            Arc::new(move |_: &zmux::shaping::ShapedPipe| {
                Some(Box::new(FirstDelay { delay: DELAY, all }) as Box<dyn Shaper>)
            })
        };
        let (mut ca, mut cb) = (Config::default(), Config::default());
        ca.shaping.shaper = Some(factory());
        cb.shaping.shaper = Some(factory());
        let mut p = Pair::attached(ca, cb);
        let start = p.now;
        let mut first = None;
        for _ in 0..10_000 {
            let n = p.send(true) + p.send(false);
            if n > 0 && first.is_none() {
                first = Some(p.now);
            }
            p.drain_events();
            assert!(
                p.a.error().is_none() && p.b.error().is_none(),
                "all={all}: closed {:?} {:?}",
                p.a.error(),
                p.b.error()
            );
            if p.a.is_established() && p.b.is_established() {
                break;
            }
            if n == 0 {
                let t = [p.a.poll_timeout(), p.b.poll_timeout()]
                    .into_iter()
                    .flatten()
                    .min()
                    .expect("a deadline");
                p.now = t.max(p.now + Duration::from_micros(100));
                p.a.handle_timeout(p.now);
                p.b.handle_timeout(p.now);
            }
        }
        assert!(
            p.a.is_established() && p.b.is_established(),
            "all={all}: not established"
        );
        assert!(
            first.is_some_and(|t| t - start >= DELAY),
            "all={all}: first bytes at {:?}",
            first.map(|t| t - start)
        );
        let mut recs = Vec::new();
        transfer(&mut p, 10_000, &mut recs);
    }
}

/// The cover account and ongoing shaping ledger enforce different limits.
#[test]
fn an_account_refuses_injections_and_never_padding() {
    let mut cfg = Config::default();
    let mut limits = Limits::default();
    budgets::local_cover(&mut limits, Balance::new(1, 1));
    cfg.shaping.limits = Some(Box::new(limits));
    let mut p = Pair::new(cfg, Config::default());
    let dropped = Arc::new(Mutex::new(0));
    let d = dropped.clone();
    install(
        &mut p,
        Some(Arc::new(move |_: &zmux::shaping::ShapedPipe| {
            let d = d.clone();
            Some(Box::new(Fns {
                caps: Caps::PLAN,
                plan: Box::new(|_, p| p.pad_to = 8000),
                event: Box::new(move |e, r| {
                    request_cover(e, r, 500, false);
                    if e.kind == EventKind::InjectionRejected {
                        *d.lock().unwrap() += 1;
                    }
                }),
            }) as Box<dyn Shaper>)
        })),
    );
    let mut recs = Vec::new();
    transfer(&mut p, 3000, &mut recs);
    for _ in 0..20 {
        p.now += Duration::from_millis(1);
        p.a.handle_timeout(p.now);
        p.b.handle_timeout(p.now);
        p.send(true);
        p.send(false);
        p.drain_events();
    }
    let st = p.a.shaping_stats();
    assert_eq!(
        (
            st.injection_accepted_requests,
            st.injection_rejected_requests
        ),
        (0, 1),
        "{st:?}"
    );
    assert_eq!(*dropped.lock().unwrap(), 1);
    assert_eq!(cover_drawn(&st), 0, "{st:?}");
    assert!(consumed(&st, "ongoing") > 0, "{st:?}");
    let m = p.a.shaping_meters();
    let cover = m.account(COVER);
    assert_eq!(cover.left, 1, "{m:?}");
    assert!(m.earned_bytes > 0 && cover.consumed == 0, "{m:?}");
}

/// `earned_bytes` leaves padding and injections out and grows with the data alone.
#[test]
fn padding_earns_nothing() {
    let run = |pad: usize| {
        let mut p = Pair::new(Config::default(), Config::default());
        install(&mut p, Some(plan_factory(move |x| x.pad_to = pad)));
        transfer(&mut p, 20_000, &mut Vec::new());
        (p.a.shaping_meters(), p.a.shaping_stats())
    };
    let ((plain, base), (padded, shaped)) = (run(0), run(4000));
    assert_eq!((cover_drawn(&shaped), cover_drawn(&base)), (0, 0));
    assert!(consumed(&shaped, "ongoing") > 0 && consumed(&base, "ongoing") == 0);
    assert!(padded.earned_bytes.abs_diff(plain.earned_bytes) * 10 < plain.earned_bytes);
}

/// A profile budget with an explicit zero ceiling never funds cover.
#[test]
fn a_budget_of_zeros_allows_no_injection() {
    use zmux::shaping::ShapingBudget;
    let mut cfg = Config::default();
    cfg.shaping.budget = Some(ShapingBudget::new(|| budgets::with_cover(0, 0, 0, 0)));
    cfg.shaping.shaper = Some(event_factory(|e, r| request_cover(e, r, 20, false)));
    let mut p = Pair::new(cfg, Config::default());
    for _ in 0..50 {
        p.now += Duration::from_millis(1);
        p.a.handle_timeout(p.now);
        p.b.handle_timeout(p.now);
        p.send(true);
        p.send(false);
        p.drain_events();
    }
    let st = p.a.shaping_stats();
    assert_eq!(st.injection_accepted_requests, 0, "{st:?}");
    assert!(st.injection_rejected_requests > 0, "{st:?}");
}

/// A new shaper without a budget leaves the account unset; the spending stays.
#[test]
fn a_shaper_without_a_budget_unsets_the_account() {
    let mut p = Pair::new(Config::default(), Config::default());
    p.a.set_shaper_budgeted(
        Some(event_factory(|_, _| {})),
        budgets::with_cover(7, 7, 0, 0),
    )
    .unwrap();
    assert_eq!(p.a.shaping_meters().account(COVER).left, 7);
    install(&mut p, None);
    assert_eq!(p.a.shaping_meters().account(COVER).left, 0);
    // The account is frozen, with its balance.
    let cover = reading(&p.a.shaping_stats(), "cover");
    assert_eq!((cover.balance, cover.left), (Some(7), Some(0)), "{cover:?}");
}

#[test]
fn shaping_limits_are_validated() {
    use zmux::__private::session::{Role, SessionCore};
    let now = std::time::Instant::now();
    for (initial, ok) in [(0, true), (1 << 53, true), ((1 << 53) + 1, false)] {
        let mut cfg = Config::default();
        let mut limits = Limits::default();
        budgets::local_cover(&mut limits, Balance::new(initial, initial));
        cfg.shaping.limits = Some(Box::new(limits.clone()));
        assert_eq!(limits.validate().is_ok(), ok, "{initial}");
        let r = SessionCore::new(cfg, Role::Client, None, now);
        assert_eq!(r.is_ok(), ok, "{initial}");
    }
}

/// A sub-minimum `MaxLen` is clamped and still permits protocol output.
#[test]
fn a_record_split_below_the_minimum_is_clamped() {
    let mut p = Pair::new(Config::default(), Config::default());
    install(&mut p, Some(plan_factory(|p| p.max_len = 10)));
    transfer(&mut p, 3000, &mut Vec::new());
    assert!(p.a.shaping_stats().clamped > 0);
}

/// Padding targets beyond a record (a shaper of the application's own may
/// ask for any) are bounded by the record and counted as clamped, so that
/// the padding arithmetic cannot overflow.
#[test]
fn padding_targets_beyond_a_record_are_clamped() {
    let mut p = Pair::new(Config::default(), Config::default());
    install(
        &mut p,
        Some(plan_factory(|p| {
            p.pad_to = usize::MAX;
            p.pad_multiple = usize::MAX;
            p.pad = usize::MAX;
        })),
    );
    transfer(&mut p, 3000, &mut Vec::new());
    assert!(p.a.shaping_stats().clamped > 0);
}

/// A preamble above the open gate's tokens goes whole, and what follows pays for it.
#[test]
fn a_preamble_overdraws_the_open_gate() {
    let mut p = Pair::new(Config::default(), Config::default());
    install(
        &mut p,
        Some(event_factory(|e, r| {
            if e.kind == EventKind::Start {
                r.gate = Some(Gate::new(0, 1_000_000, 100));
            }
        })),
    );
    let k =
        p.a.open_with(Dir::Bidi, &Preamble::new().with_info(vec![1u8; 300]))
            .unwrap();
    p.a.write(k, &[7; 10]).unwrap();
    let mut recs = Vec::new();
    p.send_with(true, |w| records(w, &mut recs));
    assert!(recs.iter().any(|r| r.0 > 300), "{recs:?}");
    p.drain_events();
    let r = p.b.accept(Dir::Bidi).unwrap().expect("opened");
    let mut buf = [0u8; 64];
    let read = |p: &mut Pair, buf: &mut [u8]| match p.b.read(r, buf) {
        Ok(Some((n, _))) => n,
        _ => 0,
    };
    assert_eq!(read(&mut p, &mut buf), 0);
    // In debt: what follows waits for the bucket's recovery.
    p.a.write(k, &[7; 10]).unwrap();
    let t0 = p.now;
    let mut got = 0;
    while got == 0 && p.now - t0 < Duration::from_secs(2) {
        p.now += Duration::from_millis(10);
        p.a.handle_timeout(p.now);
        p.b.handle_timeout(p.now);
        p.send(true);
        p.send(false);
        p.drain_events();
        got = read(&mut p, &mut buf);
    }
    assert_eq!(got, 20);
    assert!(p.a.shaping_stats().max_added_delay <= Duration::from_micros(2000));
}

fn deterministic_pair() -> Pair {
    let mut config = Config::default();
    config.test_hooks().grease_tlv = Some((0x21, Vec::new()));
    Pair::new(config.clone(), config)
}

#[test]
fn merged_cover_charges_the_size_growth_and_confirms_only_the_accepted_prefix() {
    use zmux::__private::session::{CoreEvent, Transmit};
    use zmux::shaping::RuntimeReason;

    let mut p = deterministic_pair();
    fund_cover(&mut p);
    let earned_before = p.a.shaping_meters().earned_bytes;
    install(
        &mut p,
        Some(event_factory(|e, effects| {
            request_cover(e, effects, 10, false);
        })),
    );
    let stream = p.a.open(Dir::Bidi).unwrap();
    assert_eq!(p.a.write(stream, &[7; 57]).unwrap(), 57);
    let at = p.now + Duration::from_millis(1);
    p.a.handle_timeout(at);
    assert_eq!(p.a.poll_transmit(P0, at, &mut p.out), Transmit::Data);

    let mut wire = Vec::new();
    p.out.copy_to_vec(&mut wire);
    let (len, size_field) = zmux::__private::varint::decode(&wire).unwrap();
    assert_eq!((len, size_field), (73, 2));
    assert_eq!(&wire[wire.len() - 10..], &[0; 10]);
    let stats = p.a.shaping_stats();
    assert_eq!(stats.injection_accepted_bytes, 10);
    assert_eq!(stats.injection_sent_bytes, 0);
    // The cover and the Size field's growth are reserved until the carrier proves them.
    assert_eq!(reading(&stats, "cover").reserved_bytes, 11, "{stats:?}");
    assert_eq!(consumed(&stats, "cover"), 0, "{stats:?}");
    assert_eq!(p.a.shaping_meters().earned_bytes, earned_before);

    install(&mut p, None);
    let written = p.out.stream_len() - 6;
    p.a.transmit_progress(P0.into(), &mut p.out, written, true, at);
    p.a.transmit_progress(P0.into(), &mut p.out, written, true, at);
    let stats = p.a.shaping_stats();
    assert_eq!(stats.injection_accepted_bytes, 10);
    assert_eq!(stats.injection_sent_bytes, 4);
    // The proved prefix is spent: the Size field's growth and four bytes of the cover. The
    // shaper went with its budget, so the account is frozen and the unproved rest is void
    // instead of returning.
    let cover = reading(&stats, "cover");
    assert_eq!(
        (cover.consumed_bytes, cover.reserved_bytes, cover.void_bytes),
        (5, 0, 6),
        "{cover:?}"
    );
    assert_eq!(
        (cover.balance, cover.left),
        (Some(1_000_000_000 - 11), Some(0)),
        "{cover:?}"
    );
    assert_eq!(p.a.shaping_meters().earned_bytes, earned_before);

    let results: Vec<_> = std::iter::from_fn(|| p.a.poll_event())
        .filter_map(|e| match e {
            CoreEvent::Shaping(e) => Some((e.kind, e.len, e.reason)),
            _ => None,
        })
        .collect();
    assert_eq!(
        results,
        [
            (EventKind::InjectionAccepted, 10, None),
            (
                EventKind::InjectionCarrierCompleted,
                4,
                Some(RuntimeReason::PartialProgress)
            ),
        ],
    );
}

#[test]
fn hard_limits_preserve_baseline_layout_and_bound_record_delay() {
    use zmux::__private::session::Transmit;

    let run = |shaped: bool| {
        let mut p = deterministic_pair();
        let delay = Duration::from_micros(20);
        if shaped {
            let mut limits = p.a.shaping_limits();
            limit_window(&mut limits, 10, 0, 0, delay);
            p.a.set_shaping_limits(limits).unwrap();
            install(
                &mut p,
                Some(plan_factory(|plan| {
                    plan.max_len = 64;
                    plan.flush = true;
                    plan.pad = 100;
                    plan.delay = Duration::from_secs(4);
                })),
            );
        }
        let stream = p.a.open(Dir::Bidi).unwrap();
        assert_eq!(p.a.write(stream, &[7; 600]).unwrap(), 600);
        if shaped {
            assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Idle);
            assert_eq!(p.a.poll_timeout(), Some(p.now + delay));
            p.now += delay;
            p.a.handle_timeout(p.now);
        }
        assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Data);
        assert_eq!(cover_drawn(&p.a.shaping_stats()), 0);
        assert_eq!(
            p.a.shaping_stats().max_added_delay,
            if shaped { delay } else { Duration::ZERO }
        );
        let mut wire = Vec::new();
        p.out.copy_to_vec(&mut wire);
        wire
    };
    assert_eq!(run(false), run(true));
}

#[test]
fn outbound_control_is_opt_in_and_observed_once() {
    for include_control in [false, true] {
        let mut p = Pair::new(Config::default(), Config::default());
        let stream = p.a.open(Dir::Bidi).unwrap();
        assert_eq!(p.a.write(stream, b"open").unwrap(), 4);
        p.pump();

        let event = Arc::new(Mutex::new(Vec::new()));
        let log = event.clone();
        let caps = if include_control {
            Caps::OUTBOUND | Caps::INCLUDE_CONTROL
        } else {
            Caps::OUTBOUND
        };
        assert!(p.a.set_pipe_shaper(
            P0,
            Some(Box::new(Fns {
                caps,
                plan: Box::new(|_, _| {}),
                event: Box::new(move |e, _| {
                    if e.kind == EventKind::Outbound {
                        log.lock().unwrap().push((e.data, e.control));
                    }
                }),
            }))
        ));
        p.a.finish(stream).unwrap();
        p.pump();
        let expected = if include_control {
            &[(false, true)][..]
        } else {
            &[]
        };
        assert_eq!(&*event.lock().unwrap(), expected);
    }
}

#[test]
fn a_cover_reserved_before_a_lengthless_datagram_reduces_later_padding_room() {
    use bytes::Bytes;

    let mut config = Config::default();
    config.enable_datagrams = true;
    config.test_hooks().no_first_ping = true;
    let mut peer = config.clone();
    let mut tp = Pair::attached(config.clone(), peer.clone())
        .b
        .local_parameters();
    tp.max_datagram_frame_size = Some(63);
    peer.test_hooks().transport_parameters = Some(tp);
    let mut p = Pair::new(config, peer);

    let mut limits = p.a.shaping_limits();
    budgets::local_cover(&mut limits, Balance::new(100, 100));
    limit_window(&mut limits, 10, 0, 10, Duration::ZERO);
    p.a.set_shaping_limits(limits).unwrap();
    install(
        &mut p,
        Some(Arc::new(|_: &zmux::shaping::ShapedPipe| {
            Some(Box::new(Fns {
                caps: Caps::PLAN,
                plan: Box::new(|view, plan| {
                    if view.seq != 0 {
                        plan.pad = 100;
                    }
                }),
                event: Box::new(|e, effects| request_cover(e, effects, 2, false)),
            }) as Box<dyn Shaper>)
        })),
    );

    // Only the widest sequence fills the peer's limit up to the length field.
    p.a.seed_datagram_sequence(1 << 30);
    let mut payload = [7; 53];
    payload[52] = 0;
    let payload = Bytes::copy_from_slice(&payload);
    p.a.try_send_datagram(
        payload.clone(),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    let stream = p.a.open(Dir::Bidi).unwrap();
    assert_eq!(p.a.write(stream, &[7; 500]).unwrap(), 500);
    p.now += Duration::from_millis(1);
    p.a.handle_timeout(p.now);
    p.pump();

    let stats = p.a.shaping_stats();
    assert_eq!(stats.injection_accepted_bytes, 2);
    assert_eq!(stats.injection_sent_bytes, 2);
    assert_eq!(consumed(&stats, "cover"), 3, "{stats:?}");
    assert_eq!(consumed(&stats, "ongoing"), 10, "{stats:?}");
    assert_eq!(p.b.recv_datagram(p.now).unwrap(), Some(payload));
}

#[test]
fn unknown_terminal_cover_progress_expires_in_its_dispatch_window() {
    use zmux::shaping::CostPrecision;
    let mut p = deterministic_pair();
    p.a.set_shaper_budgeted(
        Some(event_factory(|event, effects| {
            request_cover(event, effects, 7, false);
        })),
        budgets::window_with_cover((3, 0, 8, Duration::ZERO), Balance::new(16, 16)),
    )
    .unwrap();
    let at = p.now + Duration::from_millis(1);
    p.a.handle_timeout(at);
    p.a.poll_transmit(P0, at, &mut p.out);
    assert_eq!(p.out.stream_len(), 8);
    p.a.transmit_progress(P0.into(), &mut p.out, 4, false, at);
    p.a.transmit_progress(P0.into(), &mut p.out, 4, false, at);
    p.a.transmit_progress_unknown(P0.into(), &mut p.out, 4, at);
    let stats = p.a.shaping_stats();
    let window = reading(&stats, "ongoing");
    assert_eq!(stats.precision, CostPrecision::Unavailable);
    // The unresolved bytes stay in the window, apart from the proved ones.
    assert_eq!(
        (
            window.window_bytes,
            window.consumed_bytes,
            window.reserved_bytes,
            window.unresolved_bytes
        ),
        (Some(8), 4, 0, 4),
        "{window:?}"
    );
    let cover = reading(&stats, "cover");
    assert_eq!(
        (
            cover.consumed_bytes,
            cover.reserved_bytes,
            cover.unresolved_bytes
        ),
        (4, 0, 4),
        "{cover:?}"
    );
    assert_eq!(
        (stats.injection_accepted_bytes, stats.injection_sent_bytes),
        (7, 3)
    );
    p.a.handle_timeout(p.now + Duration::from_secs(4));
    let stats = p.a.shaping_stats();
    let window = reading(&stats, "ongoing");
    assert_eq!(stats.precision, CostPrecision::Exact);
    assert_eq!(
        (
            window.window_bytes,
            window.reserved_bytes,
            window.consumed_bytes
        ),
        (Some(0), 0, 4),
        "{window:?}"
    );
}

#[test]
fn timer_cover_reuses_the_idle_floor_only_after_its_window_scrolls() {
    let mut pair = deterministic_pair();
    let factory = event_factory(|event, effects| match (event.kind, event.now) {
        (EventKind::Start, _) => effects.wake = Some(Some(event.now + 1_000_000)),
        (EventKind::Timer, now) => {
            effects.inject = Some(Some(Injection::new(
                now,
                now,
                InjectionAmount::Len(7),
                Placement::default(),
            )));
            effects.wake = match now {
                1_000_000 => Some(Some(2_000_000)),
                2_000_000 => Some(Some(5_000_000)),
                _ => None,
            };
        }
        _ => {}
    });
    pair.a
        .set_shaper_budgeted(
            Some(factory),
            budgets::window_with_cover(
                (3, 0, 8, Duration::ZERO),
                Balance::new(16, 0).with_per_sec(8),
            ),
        )
        .unwrap();
    let start = pair.now;
    // This half receives no activity during the run, including while idle.
    for (seconds, measured, sent, lifetime) in [(1, 8, 7, 8), (2, 8, 7, 8), (5, 8, 14, 16)] {
        pair.now = start + Duration::from_secs(seconds);
        pair.a.handle_timeout(pair.now);
        pair.send(true);
        let stats = pair.a.shaping_stats();
        assert_eq!(reading(&stats, "ongoing").window_bytes, Some(measured));
        assert_eq!(stats.injection_sent_bytes, sent);
        assert_eq!(consumed(&stats, "ongoing"), lifetime);
        assert_eq!(consumed(&stats, "cover"), lifetime);
    }
}

#[test]
fn g4_unwritable_carrier_does_not_spend_the_gate_delay() {
    use zmux::__private::session::PipeWrite;
    let mut p = deterministic_pair();
    p.a.pipe_write(P0, PipeWrite::returned(p.now, p.now, 0, true), p.now);
    install(
        &mut p,
        Some(event_factory(|event, effects| {
            if event.kind == EventKind::Start {
                effects.gate = Some(Gate::new(event.now + 2000, 0, 0));
            }
        })),
    );
    let stream = p.a.open(Dir::Bidi).unwrap();
    p.a.write(stream, b"queued while the carrier is blocked")
        .unwrap();
    p.now += Duration::from_millis(2);
    p.a.handle_timeout(p.now);
    install(&mut p, None);
    let stats = p.a.shaping_stats();
    assert_eq!(stats.stall_spent, Duration::ZERO);
    assert_eq!(stats.max_added_delay, Duration::ZERO);
}

#[test]
fn g4_a_pure_pipe_ack_proves_baseline_without_earning_cover() {
    use zmux::__private::frame::{Frame, Gates};
    use zmux::__private::record::{Event as RecordEvent, RecordReader};

    let mut p = deterministic_pair();
    let mut limits = p.b.shaping_limits();
    budgets::local_cover(&mut limits, Balance::new(100, 0).with_per_mb(1_000_000));
    p.b.set_shaping_limits(limits).unwrap();
    let outbound = Arc::new(Mutex::new(Vec::new()));
    let events = outbound.clone();
    let factory = Arc::new(move |_: &zmux::shaping::ShapedPipe| {
        let events = events.clone();
        Some(Box::new(Fns {
            caps: Caps::OUTBOUND | Caps::INCLUDE_CONTROL,
            plan: Box::new(|_, _| {}),
            event: Box::new(move |event, _| {
                if event.kind == EventKind::Outbound {
                    events.lock().unwrap().push(event.clone());
                }
            }),
        }) as Box<dyn Shaper>)
    });
    p.b.set_shaper_budgeted(Some(factory), budgets::with_cover(100, 0, 1_000_000, 0))
        .unwrap();
    let before = p.b.shaping_meters();
    let baseline = p.b.shaping_stats().baseline_bytes;
    let stream = p.a.open(Dir::Bidi).unwrap();
    p.a.write(stream, &[7; 4096]).unwrap();
    assert!(p.send(true) > 0);
    p.now += Duration::from_millis(100);
    p.b.handle_timeout(p.now);
    let mut acks = 0;
    assert!(
        p.send_with(false, |wire| {
            let mut reader = RecordReader::new(65_535);
            let mut input = wire;
            while let Some(event) = reader.read(&mut input, &Gates::ALL).unwrap() {
                if let RecordEvent::Frame(frame) = event {
                    assert!(matches!(frame, Frame::PipeAck(_)));
                    acks += 1;
                }
            }
        }) > 0
    );
    assert!(acks > 0);
    let after = p.b.shaping_meters();
    assert_eq!(after.earned_bytes, before.earned_bytes);
    assert_eq!(after.account(COVER).left, before.account(COVER).left);
    assert!(p.b.shaping_stats().baseline_bytes > baseline);
    assert!(outbound.lock().unwrap().is_empty());
}

/// A shaper that asks for `len` bytes of cover when a stream gets its identifier.
fn stream_open_cover(len: usize) -> Arc<dyn Factory> {
    Arc::new(move |_: &zmux::shaping::ShapedPipe| {
        Some(Box::new(Fns {
            caps: Caps::STREAMS,
            plan: Box::new(|_, _| {}),
            event: Box::new(move |e, r| {
                if e.kind == EventKind::StreamOpen {
                    r.inject = Some(Some(Injection::new(
                        e.stream.unwrap() + 1,
                        e.now,
                        InjectionAmount::Len(len),
                        Placement::MergeStreamFirstFrame,
                    )));
                }
            }),
        }) as Box<dyn Shaper>)
    })
}

/// `StreamOpen` drives cover with no timer: it is merged into the record of
/// the stream's first frame, is charged like timer cover, and is refused with
/// zero charge when the account cannot pay.
#[test]
fn stream_open_injects_without_a_timer() {
    use zmux::__private::session::Transmit;

    let mut p = deterministic_pair();
    fund_cover(&mut p);
    install(&mut p, Some(stream_open_cover(10)));
    let stream = p.a.open(Dir::Bidi).unwrap();
    assert_eq!(p.a.write(stream, &[7; 57]).unwrap(), 57);
    let at = p.now;
    assert_eq!(p.a.poll_transmit(P0, at, &mut p.out), Transmit::Data);
    // The cover is merged into the record that carries the first frame.
    let mut wire = Vec::new();
    p.out.copy_to_vec(&mut wire);
    let mut recs = Vec::new();
    records(&wire, &mut recs);
    assert_eq!(recs, [(73, 10)]);
    let st = p.a.shaping_stats();
    assert_eq!(
        (
            st.injection_accepted_requests,
            st.injection_accepted_bytes,
            cover_drawn(&st)
        ),
        (1, 10, 11),
        "{st:?}"
    );

    let mut p = deterministic_pair();
    let mut limits = p.a.shaping_limits();
    budgets::local_cover(&mut limits, Balance::new(1, 1));
    p.a.set_shaping_limits(limits).unwrap();
    install(&mut p, Some(stream_open_cover(10)));
    let stream = p.a.open(Dir::Bidi).unwrap();
    assert_eq!(p.a.write(stream, &[7; 57]).unwrap(), 57);
    let at = p.now;
    assert_eq!(p.a.poll_transmit(P0, at, &mut p.out), Transmit::Data);
    let st = p.a.shaping_stats();
    assert_eq!(
        (
            st.injection_accepted_requests,
            st.injection_rejected_requests,
            cover_drawn(&st)
        ),
        (0, 1, 0),
        "{st:?}"
    );
    assert_eq!(p.a.shaping_meters().account(COVER).left, 1);
}

/// A `StreamOpen` request the first frame's record cannot take (here the
/// overhead allowance leaves it no room) is rejected at once with zero
/// charge, and no cover record follows.
#[test]
fn stream_open_cover_that_does_not_fit_is_rejected() {
    use zmux::__private::session::Transmit;

    let mut p = deterministic_pair();
    let mut limits = p.a.shaping_limits();
    budgets::local_cover(&mut limits, Balance::new(1_000_000, 1_000_000));
    limit_window(&mut limits, 10, 1, 1, Duration::from_micros(2000));
    p.a.set_shaping_limits(limits).unwrap();
    install(&mut p, Some(stream_open_cover(10)));
    let left = p.a.shaping_meters().account(COVER).left;
    let stream = p.a.open(Dir::Bidi).unwrap();
    assert_eq!(p.a.write(stream, &[7; 57]).unwrap(), 57);
    let at = p.now;
    let mut recs = Vec::new();
    for _ in 0..4 {
        p.out.clear();
        if p.a.poll_transmit(P0, at, &mut p.out) != Transmit::Data {
            break;
        }
        let mut wire = Vec::new();
        p.out.copy_to_vec(&mut wire);
        records(&wire, &mut recs);
        let written = p.out.stream_len();
        p.a.transmit_progress(P0.into(), &mut p.out, written, true, at);
    }
    assert_eq!(recs, [(63, 0)]);
    let st = p.a.shaping_stats();
    assert_eq!(
        (
            st.injection_accepted_requests,
            st.injection_rejected_requests,
            cover_drawn(&st)
        ),
        (0, 1, 0),
        "{st:?}"
    );
    assert_eq!(st.injection_rejected_overhead_limit, 1, "{st:?}");
    assert_eq!(p.a.shaping_meters().account(COVER).left, left);
}

/// Delivers B's queued frames to A, then sends what A has at the same
/// instant and returns A's records.
fn exchange(p: &mut Pair) -> Vec<(usize, usize)> {
    p.send(false);
    p.drain_events();
    let mut recs = Vec::new();
    p.send_with(true, |w| records(w, &mut recs));
    p.drain_events();
    recs
}

/// A peer-opened bidirectional stream: the cover is merged into the record
/// carrying our first frame on it, with no timer.
#[test]
fn stream_open_cover_of_a_peer_bidi_stream_rides_our_first_frame() {
    let mut p = deterministic_pair();
    fund_cover(&mut p);
    install(&mut p, Some(stream_open_cover(10)));
    let b = p.b.open(Dir::Bidi).unwrap();
    assert_eq!(p.b.write(b, b"hi").unwrap(), 2);
    let before = exchange(&mut p);
    assert!(
        before.iter().all(|&(_, z)| z == 0),
        "cover before our frame: {before:?}"
    );
    let st = p.a.shaping_stats();
    assert_eq!(
        (
            st.injection_accepted_requests,
            st.injection_rejected_requests
        ),
        (0, 0),
        "{st:?}"
    );
    let a = p.a.accept(Dir::Bidi).unwrap().expect("peer stream");
    assert_eq!(p.a.write(a, b"reply").unwrap(), 5);
    let recs = exchange(&mut p);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0].1, 10, "{recs:?}");
    assert!(recs[0].0 > 10, "{recs:?}");
    let st = p.a.shaping_stats();
    assert_eq!(
        (
            st.injection_accepted_requests,
            st.injection_accepted_bytes,
            st.injection_rejected_requests
        ),
        (1, 10, 0),
        "{st:?}"
    );
}

/// A peer-opened unidirectional stream creates no cover intent: nothing is
/// rejected or charged.
#[test]
fn stream_open_of_a_peer_uni_stream_creates_no_intent() {
    let mut p = deterministic_pair();
    fund_cover(&mut p);
    install(&mut p, Some(stream_open_cover(10)));
    let left = p.a.shaping_meters().account(COVER).left;
    let b = p.b.open(Dir::Uni).unwrap();
    assert_eq!(p.b.write(b, b"hi").unwrap(), 2);
    let recs = exchange(&mut p);
    assert!(recs.iter().all(|&(_, z)| z == 0), "{recs:?}");
    assert!(p.a.accept(Dir::Uni).unwrap().is_some());
    let st = p.a.shaping_stats();
    assert_eq!(
        (
            st.injection_accepted_requests,
            st.injection_rejected_requests,
            cover_drawn(&st)
        ),
        (0, 0, 0),
        "{st:?}"
    );
    assert_eq!(p.a.shaping_meters().account(COVER).left, left);
}

#[test]
fn stream_open_cover_rejects_peer_bidi_closed_before_write() {
    use zmux::__private::frame::{Frame, Gates};
    use zmux::__private::record::{Event as RecordEvent, RecordReader};

    let mut p = deterministic_pair().keep_events();
    fund_cover(&mut p);
    install(&mut p, Some(stream_open_cover(10)));
    let b = p.b.open(Dir::Bidi).unwrap();
    assert_eq!(p.b.write(b, b"hi").unwrap(), 2);
    exchange(&mut p);
    let a = p.a.accept(Dir::Bidi).unwrap().expect("peer stream");
    p.a.release(a);
    assert!(
        p.send_with(true, |mut input| {
            let mut reader = RecordReader::new(65_535);
            while let Some(event) = reader.read(&mut input, &Gates::ALL).unwrap() {
                if let RecordEvent::Frame(frame) = event {
                    assert!(!matches!(frame, Frame::Padding(_)), "{frame:?}");
                }
            }
        }) > 0
    );
    p.pump();
    p.drain_events();
    let st = p.a.shaping_stats();
    assert_eq!(
        (
            st.injection_rejected_requests,
            st.injection_accepted_requests,
            cover_drawn(&st)
        ),
        (1, 0, 0)
    );
    let rejected: Vec<_> = p
        .events_a
        .iter()
        .filter_map(|e| match e {
            zmux::__private::session::CoreEvent::Shaping(e)
                if e.kind == EventKind::InjectionRejected =>
            {
                Some((e.reason, e.wire_cost))
            }
            _ => None,
        })
        .collect();
    assert_eq!(rejected, [(Some(RuntimeReason::ClippedRoom), 0)]);
}

#[test]
fn stream_open_cover_replacement_rejects_first() {
    use zmux::__private::session::CoreEvent;

    let mut p = deterministic_pair().keep_events();
    fund_cover(&mut p);
    install(&mut p, Some(stream_open_cover(10)));
    for _ in 0..2 {
        let b = p.b.open(Dir::Bidi).unwrap();
        assert_eq!(p.b.write(b, b"hi").unwrap(), 2);
        let recs = exchange(&mut p);
        assert!(recs.iter().all(|&(_, pad)| pad == 0), "{recs:?}");
    }
    let st = p.a.shaping_stats();
    assert_eq!(
        (
            st.injection_rejected_requests,
            st.injection_accepted_requests,
            cover_drawn(&st)
        ),
        (1, 0, 0)
    );
    assert_eq!(st.injection_rejected_clipped_room, 1);
    for expected_pad in [0, 10] {
        let a = p.a.accept(Dir::Bidi).unwrap().expect("peer stream");
        assert_eq!(p.a.write(a, b"reply").unwrap(), 5);
        let recs = exchange(&mut p);
        assert_eq!(
            recs.iter().map(|&(_, pad)| pad).sum::<usize>(),
            expected_pad
        );
    }
    let st = p.a.shaping_stats();
    assert_eq!(
        (
            st.injection_rejected_requests,
            st.injection_accepted_requests
        ),
        (1, 1)
    );
    let outcomes: Vec<_> = p
        .events_a
        .iter()
        .filter_map(|e| match e {
            CoreEvent::Shaping(e)
                if matches!(
                    e.kind,
                    EventKind::InjectionRejected | EventKind::InjectionAccepted
                ) =>
            {
                Some((e.kind, e.request_id, e.reason))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        outcomes,
        [
            (
                EventKind::InjectionRejected,
                2,
                Some(RuntimeReason::ClippedRoom)
            ),
            (EventKind::InjectionAccepted, 6, None),
        ]
    );
}

#[test]
fn stream_open_cover_rejects_reset_before_reliable_prefix_is_sent() {
    for local in [false, true] {
        let mut p = deterministic_pair();
        fund_cover(&mut p);
        install(&mut p, Some(stream_open_cover(10)));
        let a = if local {
            let a = p.a.open(Dir::Bidi).unwrap();
            p.a.stream_id(a).unwrap();
            a
        } else {
            let b = p.b.open(Dir::Bidi).unwrap();
            assert_eq!(p.b.write(b, b"hi").unwrap(), 2);
            exchange(&mut p);
            p.a.accept(Dir::Bidi).unwrap().expect("peer stream")
        };
        assert_eq!(p.a.write(a, b"prefix").unwrap(), 6);
        p.a.set_reliable_boundary(a).unwrap();
        p.a.reset(a, 0u8.into()).unwrap();

        let st = p.a.shaping_stats();
        assert_eq!(
            (
                st.injection_rejected_requests,
                st.injection_accepted_requests,
                cover_drawn(&st)
            ),
            (1, 0, 0)
        );
        p.pump();
        let st = p.a.shaping_stats();
        assert_eq!(
            (st.injection_rejected_requests, st.injection_sent_bytes),
            (1, 0)
        );
    }
}

#[test]
fn merge_next_survives_stream_end() {
    let mut p = deterministic_pair();
    fund_cover(&mut p);
    let factory: Arc<dyn Factory> = Arc::new(|_: &zmux::shaping::ShapedPipe| {
        Some(Box::new(Fns {
            caps: Caps::STREAMS,
            plan: Box::new(|_, _| {}),
            event: Box::new(|event, effects| {
                if event.kind == EventKind::StreamOpen && event.peer_uni {
                    effects.inject = Some(Some(Injection::new(
                        1,
                        event.now,
                        InjectionAmount::Len(10),
                        Placement::MergeNext,
                    )));
                }
            }),
        }) as Box<dyn Shaper>)
    });
    install(&mut p, Some(factory));

    let b = p.b.open(Dir::Uni).unwrap();
    p.b.write(b, b"hi").unwrap();
    p.b.finish(b).unwrap();
    assert!(p.send(false) > 0);
    let a = p.a.accept(Dir::Uni).unwrap().expect("peer stream");
    let ended = p.a.peek_stream_id(a).unwrap();
    let mut bytes = [0; 2];
    assert_eq!(p.a.read(a, &mut bytes).unwrap(), Some((2, true)));
    p.a.release(a);
    assert!(p.a.stream_key(ended).is_none());
    let stats = p.a.shaping_stats();
    assert_eq!(
        (
            stats.injection_accepted_requests,
            stats.injection_rejected_requests
        ),
        (0, 0)
    );

    let other = p.a.open(Dir::Bidi).unwrap();
    p.a.write(other, b"data").unwrap();
    let mut sent = Vec::new();
    assert!(p.send_with(true, |data| records(data, &mut sent)) > 0);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].1, 10);
    let stats = p.a.shaping_stats();
    assert_eq!(
        (
            stats.injection_accepted_requests,
            stats.injection_rejected_requests
        ),
        (1, 0)
    );
}

#[test]
fn a_waiting_target_uses_only_proved_output_and_feedback_waits_for_next_turn() {
    use zmux::__private::session::Transmit;
    use zmux::shaping::ObservationWindow;

    let mut p = deterministic_pair();
    fund_cover(&mut p);
    let feedback = Arc::new(Mutex::new(Vec::new()));
    let events = feedback.clone();
    install(
        &mut p,
        Some(event_factory(move |event, effects| match event.kind {
            EventKind::Start => {
                effects.inject = Some(Some(Injection::new(
                    1,
                    event.now + 20,
                    InjectionAmount::To {
                        bytes: 10,
                        window: ObservationWindow::default(),
                    },
                    Placement::MergeNext,
                )));
            }
            EventKind::InjectionRejected => {
                events.lock().unwrap().push((event.reason, event.now));
                effects.inject = Some(Some(Injection::new(
                    2,
                    event.now,
                    InjectionAmount::Len(7),
                    Placement::Standalone,
                )));
            }
            _ => {}
        })),
    );

    let stream = p.a.open(Dir::Bidi).unwrap();
    p.a.write(stream, &[7; 40]).unwrap();
    assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Data);
    let volume = p.out.stream_len();
    assert_eq!(p.a.shaping_meters().wire_out, 0);
    assert_eq!(p.a.shaping_stats().injection_target_met_requests, 0);
    p.a.transmit_progress(P0.into(), &mut p.out, volume, true, p.now);
    assert_eq!(p.a.shaping_meters().wire_out, volume);
    p.a.transmit_progress(P0.into(), &mut p.out, volume, true, p.now);
    assert_eq!(p.a.shaping_meters().wire_out, volume);

    p.now += Duration::from_micros(20);
    p.a.handle_timeout(p.now);
    assert_eq!(p.a.shaping_stats().injection_target_met_requests, 1);
    assert_eq!(p.a.shaping_stats().injection_rejected_requests, 0);
    assert_eq!(cover_drawn(&p.a.shaping_stats()), 0);
    assert!(feedback.lock().unwrap().is_empty());
    assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Data);
    assert_eq!(feedback.lock().unwrap().len(), 1);
    assert_eq!(
        feedback.lock().unwrap()[0].0,
        Some(RuntimeReason::TargetMet)
    );
    assert_eq!(p.a.shaping_stats().injection_accepted_bytes, 7);
}

#[test]
fn record_plan_cover_uses_the_same_open_record() {
    let mut p = deterministic_pair();
    fund_cover(&mut p);
    install(
        &mut p,
        Some(plan_factory(|plan| {
            plan.effects.inject = Some(Some(Injection::new(
                1,
                0,
                InjectionAmount::Len(10),
                Placement::MergeNext,
            )));
        })),
    );
    let stream = p.a.open(Dir::Bidi).unwrap();
    p.a.write(stream, &[7; 57]).unwrap();
    let mut sent = Vec::new();
    assert!(p.send_with(true, |data| records(data, &mut sent)) > 0);
    assert_eq!(sent, [(73, 10)]);
    assert_eq!(p.a.shaping_stats().injection_sent_bytes, 10);
}

#[test]
fn cover_only_write_does_not_plan_an_ordinary_record() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut p = deterministic_pair();
    fund_cover(&mut p);
    let calls = Arc::new(AtomicUsize::new(0));
    let plans = Arc::clone(&calls);
    let factory: Arc<dyn Factory> = Arc::new(move |_: &zmux::shaping::ShapedPipe| {
        let plans = Arc::clone(&plans);
        Some(Box::new(Fns {
            caps: Caps::PLAN | Caps::OUTBOUND,
            plan: Box::new(move |_, _| {
                plans.fetch_add(1, Ordering::Relaxed);
            }),
            event: Box::new(|event, effects| {
                assert_ne!(event.kind, EventKind::Outbound);
                if event.kind == EventKind::Start {
                    effects.inject = Some(Some(Injection::new(
                        1,
                        event.now,
                        InjectionAmount::Len(7),
                        Placement::Standalone,
                    )));
                }
            }),
        }) as Box<dyn Shaper>)
    });
    install(&mut p, Some(factory));
    let mut sent = Vec::new();
    assert!(p.send_with(true, |data| records(data, &mut sent)) > 0);
    assert_eq!(sent, [(7, 7)]);
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert_eq!(p.a.shaping_stats().faults, 0);
}

#[test]
fn control_progress_counts_wire_out_independently_of_subscription() {
    for include_control in [false, true] {
        let mut p = deterministic_pair();
        let reported = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::clone(&reported);
        install(
            &mut p,
            Some(Arc::new(move |_: &zmux::shaping::ShapedPipe| {
                let events = Arc::clone(&events);
                let caps = if include_control {
                    Caps::OUTBOUND | Caps::INCLUDE_CONTROL
                } else {
                    Caps::OUTBOUND
                };
                Some(Box::new(Fns {
                    caps,
                    plan: Box::new(|_, _| {}),
                    event: Box::new(move |event, _| {
                        if event.kind == EventKind::Outbound {
                            events
                                .lock()
                                .unwrap()
                                .push((event.data, event.control, event.len));
                        }
                    }),
                }) as Box<dyn Shaper>)
            })),
        );
        let peer = p.b.open(Dir::Bidi).unwrap();
        p.b.write(peer, b"hi").unwrap();
        exchange(&mut p);
        let stream = p.a.accept(Dir::Bidi).unwrap().unwrap();
        let before = p.a.shaping_meters().wire_out;

        p.a.finish(stream).unwrap();
        let bytes = p.send(true);
        assert!(bytes > 0);
        assert_eq!(p.a.shaping_meters().wire_out, before + bytes as u64);
        let events = reported.lock().unwrap();
        if include_control {
            assert_eq!(*events, [(false, true, bytes)]);
        } else {
            assert!(events.is_empty());
        }
    }
}

#[test]
fn a_laid_out_cover_reservation_survives_baseline_expiry() {
    use zmux::__private::session::Transmit;

    let mut p = deterministic_pair();
    fund_cover(&mut p);
    let mut limits = p.a.shaping_limits();
    limit_window(&mut limits, 10, 50_000, 0, Duration::from_micros(50));
    p.a.set_shaping_limits(limits).unwrap();
    p.now += Duration::from_secs(11);
    p.a.handle_timeout(p.now);
    let baseline = p.a.open(Dir::Bidi).unwrap();
    p.a.write(baseline, &[0x61; 100]).unwrap();
    assert!(p.send(true) >= 100);

    p.now += Duration::from_micros(9_999_999);
    p.a.handle_timeout(p.now);
    install(
        &mut p,
        Some(event_factory(|event, effects| {
            if event.kind == EventKind::Start {
                effects.inject = Some(Some(Injection::new(
                    1,
                    event.now,
                    InjectionAmount::Len(4),
                    Placement::Standalone,
                )));
            }
        })),
    );
    let window = |pair: &Pair| reading(&pair.a.shaping_stats(), "ongoing");
    assert_eq!(window(&p).reserved_bytes, 0);
    assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Data);
    let wire_len = p.out.stream_len();
    assert!(wire_len >= 5);
    assert_eq!(window(&p).reserved_bytes, 5);

    p.now += Duration::from_micros(2);
    p.a.handle_timeout(p.now);
    assert_eq!(window(&p).baseline_bytes, Some(0));
    assert_eq!(window(&p).reserved_bytes, 5);
    p.a.transmit_progress(P0.into(), &mut p.out, wire_len, true, p.now);
    assert_eq!(window(&p).reserved_bytes, 0);
    assert_eq!(window(&p).window_bytes, Some(5));

    p.now += Duration::from_secs(10);
    p.a.handle_timeout(p.now);
    assert_eq!(window(&p).window_bytes, Some(0));
    assert_eq!(window(&p).consumed_bytes, 5);
}

#[test]
fn ordinary_record_group_is_reserved_before_any_optional_boundary() {
    use zmux::__private::session::Transmit;
    use zmux::shaping::{AccountId, Transfer};

    struct Cuts {
        second_unlimited: bool,
        flush: bool,
        grant_at: Option<u64>,
        burst: AccountId,
        published: Arc<Mutex<Vec<usize>>>,
    }

    impl Shaper for Cuts {
        fn capabilities(&self) -> Caps {
            Caps::PLAN
        }
        fn sample_record(&mut self, view: &RecordView) -> RecordPlan {
            let mut p = RecordPlan::default();
            if view.seq == 0 || !self.second_unlimited {
                p.max_len = 100;
            }
            p.flush = self.flush;
            if view.seq == 0 {
                p.effects.inject = Some(Some(Injection::new(
                    1,
                    view.now + 10_000,
                    InjectionAmount::Len(1),
                    Placement::Standalone,
                )));
            }
            if self.grant_at == Some(view.seq) {
                // Released for the window's length, as a grant was.
                p.effects.transfers.push(Transfer::Release {
                    account: self.burst,
                    len: 4,
                    for_us: 10_000_000,
                });
            }
            p
        }
        fn finish_records(&mut self, accepted: usize) {
            self.published.lock().unwrap().push(accepted);
        }
    }

    for (floor, grant_at, unlimited, flush, overhead, n, lengths, cost, refused) in [
        (2, None, false, false, 0, 3, &[207][..], 0, 2),
        (4, None, false, false, 0, 3, &[69, 69, 69], 4, 0),
        (2, None, true, false, 0, 3, &[69, 138], 2, 0),
        (14, None, false, true, 5, 3, &[69, 69, 69], 14, 0),
        (9, None, false, true, 5, 3, &[207], 0, 2),
        (0, None, false, true, 0, 1, &[98], 0, 0),
        (0, Some(0), false, false, 0, 3, &[69, 69, 69], 4, 0),
        (0, Some(1), false, false, 0, 3, &[207], 0, 2),
        (4, Some(1), false, false, 0, 3, &[69, 69, 69], 4, 0),
    ] {
        let mut p = deterministic_pair();
        let mut streams = Vec::new();
        for _ in 0..n {
            let k = p.a.open(Dir::Bidi).unwrap();
            p.a.write(k, &[1]).unwrap();
            streams.push(k);
        }
        p.pump();
        p.a.set_pipe_write_overhead(P0, overhead);
        let published = Arc::new(Mutex::new(Vec::new()));
        let log = published.clone();
        let (budget, burst) = budgets::with_burst(
            budgets::window_with_cover((10, 0, floor, Duration::ZERO), Balance::new(10, 10)),
            Balance::new(4, 4),
        );
        p.a.set_shaper_budgeted(
            Some(Arc::new(move |_: &zmux::shaping::ShapedPipe| {
                Some(Box::new(Cuts {
                    second_unlimited: unlimited,
                    flush,
                    published: log.clone(),
                    grant_at,
                    burst,
                }) as Box<dyn Shaper>)
            })),
            budget,
        )
        .unwrap();
        for k in streams {
            p.a.write(k, &vec![7; if n == 1 { 93 } else { 64 }])
                .unwrap();
        }
        assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Data);
        let mut wire = Vec::new();
        p.out.copy_to_vec(&mut wire);
        let mut recs = Vec::new();
        records(&wire, &mut recs);
        assert_eq!(recs.iter().map(|r| r.0).collect::<Vec<_>>(), lengths);
        assert_eq!(*published.lock().unwrap(), [lengths.len()]);
        assert_eq!(
            p.out.write_boundaries().len(),
            if flush { lengths.len() - 1 } else { 0 }
        );
        let stats = p.a.shaping_stats();
        assert_eq!(
            (
                stats.record_splits,
                stats.record_split_rejected_overhead_limit
            ),
            ((lengths.len() - 1) as u64, refused)
        );
        assert_eq!(stats.injection_accepted_requests, 0);
        let grant_used = if grant_at == Some(0) { cost } else { 0 };
        assert_eq!(reading(&stats, "ongoing").reserved_bytes, cost - grant_used);
        assert_eq!(reading(&stats, "burst").reserved_bytes, grant_used);
        let end = p.out.stream_len();
        p.a.transmit_progress(P0.into(), &mut p.out, end, true, p.now);
        let settled = p.a.shaping_stats();
        // What the burst paid stays out of the window.
        assert_eq!(consumed(&settled, "ongoing"), cost - grant_used);
        let burst = reading(&settled, "burst");
        assert_eq!(burst.consumed_bytes, grant_used, "{burst:?}");
        assert_eq!(
            burst.released_bytes,
            if grant_at.is_some() && cost > 0 { 4 } else { 0 },
            "{burst:?}"
        );
    }
}

#[test]
fn flush_between_protocol_records_needs_a_continuation_in_the_same_write() {
    use zmux::__private::session::Transmit;

    struct EndFirst(bool);
    impl Shaper for EndFirst {
        fn capabilities(&self) -> Caps {
            Caps::PLAN
        }
        fn sample_record(&mut self, v: &RecordView) -> RecordPlan {
            let mut p = RecordPlan::default();
            p.flush = v.seq == 0;
            if v.seq == 1 && self.0 {
                p.delay = Duration::from_millis(1);
            }
            p
        }
    }
    for (delay, floor, split, refused) in [
        (false, 7, 1, 0),
        (false, 6, 0, 1),
        (true, 7, 0, 0),
        (true, 6, 0, 0),
    ] {
        let mut cfg = Config::default();
        cfg.windows.max_send_record = 8192;
        let mut pair = Pair::new(cfg.clone(), cfg);
        pair.a.set_pipe_write_overhead(P0, 7);
        let mut limits = pair.a.shaping_limits();
        limit_window(&mut limits, 10, 0, floor, Duration::from_millis(2));
        pair.a.set_shaping_limits(limits).unwrap();
        install(
            &mut pair,
            Some(Arc::new(move |_: &zmux::shaping::ShapedPipe| {
                Some(Box::new(EndFirst(delay)) as Box<dyn Shaper>)
            })),
        );
        let k = pair.a.open(Dir::Bidi).unwrap();
        pair.a.write(k, &vec![9; 9000]).unwrap();
        assert_eq!(
            pair.a.poll_transmit(P0, pair.now, &mut pair.out),
            Transmit::Data
        );
        assert_eq!(pair.out.write_boundaries().len(), split);
        let end = pair.out.stream_len();
        pair.a
            .transmit_progress(P0.into(), &mut pair.out, end, true, pair.now);
        pair.a.pipe_written(P0, end, pair.now);
        if delay {
            pair.now += Duration::from_millis(1);
            pair.a.handle_timeout(pair.now);
            assert_eq!(
                pair.a.poll_transmit(P0, pair.now, &mut pair.out),
                Transmit::Data
            );
            let end = pair.out.stream_len();
            pair.a
                .transmit_progress(P0.into(), &mut pair.out, end, true, pair.now);
        }
        let stats = pair.a.shaping_stats();
        assert_eq!(
            (
                stats.record_splits,
                stats.record_split_rejected_overhead_limit
            ),
            (split as u64, refused)
        );
        assert_eq!(consumed(&stats, "ongoing"), split as u64 * 7);
    }
}

#[test]
fn selected_stream_suffix_waits_with_its_original_plan_and_header_receipt() {
    use zmux::__private::session::Transmit;
    struct Cut(Arc<Mutex<Vec<(u64, bool)>>>);
    impl Shaper for Cut {
        fn capabilities(&self) -> Caps {
            Caps::PLAN
        }
        fn sample_record(&mut self, v: &RecordView) -> RecordPlan {
            self.0.lock().unwrap().push((v.seq, v.write_start));
            let mut plan = RecordPlan::default();
            if v.seq == 0 {
                plan.max_len = 100;
            }
            if v.seq == 1 {
                plan.delay = Duration::from_millis(1);
            }
            plan
        }
    }
    for abort in [false, true] {
        let mut p = deterministic_pair();
        let k = p.a.open(Dir::Bidi).unwrap();
        p.a.write(k, b"x").unwrap();
        p.pump();
        p.a.set_pipe_write_overhead(P0, 7);
        let mut limits = p.a.shaping_limits();
        limit_window(&mut limits, 10, 0, 100, Duration::from_millis(2));
        p.a.set_shaping_limits(limits).unwrap();
        let views = Arc::new(Mutex::new(Vec::new()));
        let log = views.clone();
        install(
            &mut p,
            Some(Arc::new(move |_: &zmux::shaping::ShapedPipe| {
                Some(Box::new(Cut(log.clone())) as Box<dyn Shaper>)
            })),
        );
        let data = vec![7; 6000];
        p.a.write(k, &data).unwrap();
        p.a.finish(k).unwrap();
        assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Data);
        let first = p.out.stream_len();
        assert_eq!(first, 93); // 100 including the carrier envelope.
        let mut wire = Vec::new();
        p.out.copy_to_vec(&mut wire);
        p.a.transmit_progress(P0.into(), &mut p.out, first, true, p.now);
        p.a.pipe_written(P0, first, p.now);
        assert!(!p.a.wants_write(P0));
        assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Idle);
        if abort {
            assert!(reading(&p.a.shaping_stats(), "ongoing").reserved_bytes > 0);
            p.a.abort(zmux::VarInt::ZERO, b"close", p.now);
            assert_eq!(reading(&p.a.shaping_stats(), "ongoing").reserved_bytes, 0);
            assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Shutdown);
            assert_eq!(*views.lock().unwrap(), [(0, true), (1, false)]);
            continue;
        }
        p.now += Duration::from_millis(1);
        p.a.handle_timeout(p.now);
        assert!(p.a.wants_write(P0));
        assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Data);
        p.out.copy_to_vec(&mut wire);
        let end = p.out.stream_len();
        // The continuation Size and STREAM header are both absent from the baseline.
        p.a.transmit_progress(P0.into(), &mut p.out, 5, false, p.now);
        assert_eq!(consumed(&p.a.shaping_stats(), "ongoing"), 5);
        p.a.transmit_progress(P0.into(), &mut p.out, end, true, p.now);
        assert_eq!(
            consumed(&p.a.shaping_stats(), "ongoing"),
            wire.len() as u64 - (6000 + 5 + 2) + 7
        );
        assert_eq!(*views.lock().unwrap(), [(0, true), (1, false)]);
        assert_eq!(p.b.receive_in_place(P0, &wire, p.now), wire.len());
        let peer = p.b.accept(Dir::Bidi).unwrap().unwrap();
        let mut got = vec![0; 6001];
        let mut off = 0;
        while off < got.len() {
            off += p.b.read(peer, &mut got[off..]).unwrap().unwrap().0;
        }
        assert_eq!(&got[1..], data);
    }
}

#[test]
fn frozen_cover_commits_at_delivery() {
    use zmux::__private::session::Transmit;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Finish {
        Deliver,
        Replace,
        Cancel,
        Disable,
        Close,
        ExpiredLen,
        ExpiredTarget,
        Unknown,
    }
    use Finish::{Cancel, Close, Deliver, Disable, ExpiredLen, ExpiredTarget, Replace, Unknown};

    for place in [Placement::MergeNext, Placement::Standalone] {
        for finish in [
            Deliver,
            Replace,
            Cancel,
            Disable,
            Close,
            ExpiredLen,
            ExpiredTarget,
            Unknown,
        ] {
            let mut p = deterministic_pair();
            let stream = p.a.open(Dir::Bidi).unwrap();
            p.a.write(stream, b"x").unwrap();
            p.pump();
            let expiry = matches!(finish, ExpiredLen | ExpiredTarget);
            let mut limits = p.a.shaping_limits();
            budgets::local_cover(&mut limits, Balance::new(11, 11));
            if expiry {
                limit_window(&mut limits, 1, 1_000_000, 0, Duration::from_secs(2));
            } else {
                limit_window(&mut limits, 10, 0, 100, Duration::from_millis(2));
            }
            p.a.set_shaping_limits(limits.clone()).unwrap();
            install(
                &mut p,
                Some(Arc::new(move |_: &zmux::shaping::ShapedPipe| {
                    Some(Box::new(Fns {
                        caps: Caps::PLAN,
                        plan: Box::new(move |v, plan| match v.seq {
                            0 => plan.max_len = 100,
                            1 => {
                                if finish == Cancel {
                                    plan.effects.wake = Some(Some(v.now + 500));
                                }
                                plan.delay = if expiry {
                                    Duration::from_secs(2)
                                } else {
                                    Duration::from_millis(1)
                                };
                                plan.effects.inject = Some(Some(Injection::new(
                                    7,
                                    v.now,
                                    if matches!(finish, ExpiredTarget | Unknown) {
                                        InjectionAmount::To {
                                            bytes: 1_000_000,
                                            window: zmux::shaping::ObservationWindow::default(),
                                        }
                                    } else {
                                        InjectionAmount::Len(10)
                                    },
                                    place,
                                )));
                            }
                            _ => {}
                        }),
                        event: Box::new(move |e, effects| {
                            if e.kind == EventKind::Timer && finish == Cancel {
                                effects.inject = Some(None);
                            }
                        }),
                    }) as Box<dyn Shaper>)
                })),
            );
            p.a.write(stream, &[7; 148]).unwrap();
            p.a.finish(stream).unwrap();
            assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Data);
            let end = p.out.stream_len();
            let mut wire = Vec::new();
            p.out.copy_to_vec(&mut wire);
            if finish == Unknown {
                p.a.transmit_progress_unknown(P0.into(), &mut p.out, end, p.now);
            } else {
                p.a.transmit_progress(P0.into(), &mut p.out, end, true, p.now);
            }
            p.a.pipe_written(P0, end, p.now);
            let stats = p.a.shaping_stats();
            assert_eq!(
                (stats.injection_accepted_bytes, consumed(&stats, "cover")),
                (0, 0),
                "{place:?}"
            );
            assert!(reading(&stats, "ongoing").reserved_bytes >= 10);
            if finish == Close {
                p.a.abort(zmux::VarInt::ZERO, b"close", p.now);
                let closed = p.a.shaping_stats();
                assert_eq!(reading(&closed, "ongoing").reserved_bytes, 0);
                assert_eq!(cover_drawn(&closed), 0, "{closed:?}");
                assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Shutdown);
                continue;
            }
            if finish == Replace {
                install(&mut p, None);
            } else {
                if finish == Disable {
                    limits.no_injection = true;
                    p.a.set_shaping_limits(limits).unwrap();
                }
                if finish == Cancel {
                    p.now += Duration::from_micros(500);
                    p.a.handle_timeout(p.now);
                    let after = p.a.shaping_stats();
                    assert_eq!(after.injection_rejected_clipped_room, 1);
                    assert_eq!(
                        reading(&stats, "ongoing").reserved_bytes
                            - reading(&after, "ongoing").reserved_bytes,
                        11
                    );
                    assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Idle);
                }
                p.now += if expiry {
                    Duration::from_secs(2)
                } else {
                    Duration::from_millis(1)
                };
                p.a.handle_timeout(p.now);
            }
            assert_eq!(p.a.poll_transmit(P0, p.now, &mut p.out), Transmit::Data);
            p.out.copy_to_vec(&mut wire);
            let mut recs = Vec::new();
            records(&wire, &mut recs);
            // An unknown carrier result does not stop the direction from admitting: the
            // target pays from its reservation.
            let pad = if matches!(finish, Deliver | ExpiredTarget | Unknown) {
                10
            } else {
                0
            };
            assert_eq!(
                recs.iter().map(|r| r.1).sum::<usize>(),
                pad,
                "{finish:?} {place:?}"
            );
            assert_eq!(
                recs.len(),
                2 + usize::from(pad > 0 && place == Placement::Standalone)
            );
            let stats = p.a.shaping_stats();
            assert_eq!(stats.injection_accepted_bytes, pad as u64);
            assert_eq!(stats.injection_sent_bytes, 0);
            assert_eq!(
                cover_drawn(&stats),
                if pad > 0 { 11 } else { 0 },
                "{stats:?}"
            );
            assert_eq!(
                stats.injection_rejected_disabled,
                u64::from(finish == Disable)
            );
            if expiry {
                assert_eq!(reading(&stats, "ongoing").balance, Some(0));
            }
            assert_eq!(
                stats.injection_rejected_overhead_limit,
                u64::from(finish == ExpiredLen)
            );
            let end = p.out.stream_len();
            if pad > 0 {
                p.a.transmit_progress(P0.into(), &mut p.out, end - 3, false, p.now);
                assert_eq!(p.a.shaping_stats().injection_sent_bytes, 7);
            }
            p.a.transmit_progress(P0.into(), &mut p.out, end, true, p.now);
            p.a.transmit_progress(P0.into(), &mut p.out, end, true, p.now);
            assert_eq!(p.a.shaping_stats().injection_sent_bytes, pad as u64);
            assert_eq!(p.b.receive_in_place(P0, &wire, p.now), wire.len());
            let peer = p.b.accept(Dir::Bidi).unwrap().unwrap();
            let mut got = [0; 149];
            let mut off = 0;
            while off < got.len() {
                off += p.b.read(peer, &mut got[off..]).unwrap().unwrap().0;
            }
            assert_eq!(&got[1..], &[7; 148]);
        }
    }
}

/// A budget whose window admits nothing, with a pipe balance `head` that the charge `head`
/// pays from first.
fn head_budget(balance: Balance) -> Budget {
    budgets::with_head(budgets::window(10, 0, 0, Duration::ZERO), balance)
}

/// Every record asks 300 bytes of padding, charged to `head` when `head`.
fn head_pads(head: bool) -> Arc<dyn Factory> {
    let charge = head_budget(Balance::new(0, 0)).charge("head");
    plan_factory(move |plan| {
        plan.pad = 300;
        if head {
            plan.charge = charge;
        }
    })
}

/// The readings of the pipe's `head` and the pipe's clipped bytes.
fn head_of(p: &Pair) -> (zmux::shaping::AccountStats, u64) {
    let pipe = p.a.pipe_shaping_stats(P0).unwrap();
    (
        budgets::reading_of(&pipe.accounts, "head"),
        pipe.bytes_clipped,
    )
}

/// On the real record layout the pipe's balance `head` pays the padding and the
/// growth of the Size field together, clipped to its balance, and nothing
/// of it reaches the window.
#[test]
fn a_pipe_balance_pays_clipped_padding_and_size_growth() {
    let write = |p: &mut Pair| {
        let k = p.a.open(Dir::Bidi).unwrap();
        p.a.write(k, &[7; 10]).unwrap();
        let mut lengths = Vec::new();
        p.send_with(true, |batch| records(batch, &mut lengths));
        lengths
    };
    // A plan under the default charge leaves the account alone. The pairs are deterministic:
    // a GREASE parameter of random length would vary the ordinary record.
    let mut plain = deterministic_pair();
    let balance = Balance::new(140, 140);
    plain
        .a
        .set_shaper_budgeted(Some(head_pads(false)), head_budget(balance))
        .unwrap();
    let (natural, plain_pad) = write(&mut plain)[0];
    assert_eq!(plain_pad, 0);
    let (head, _) = head_of(&plain);
    assert_eq!(
        (head.left, head.consumed_bytes, head.short_bytes),
        (Some(140), 0, 0),
        "{head:?}"
    );

    let mut p = deterministic_pair();
    p.a.set_shaper_budgeted(Some(head_pads(true)), head_budget(balance))
        .unwrap();
    let before = p.a.shaping_stats().baseline_bytes;
    let (frames, pad) = write(&mut p)[0];
    assert_eq!(frames - pad, natural, "the same ordinary record");
    // The Size field grows by a byte, which the balance pays with the
    // padding.
    assert!(frames - pad < 64 && frames >= 64, "{frames} {pad}");
    assert_eq!(pad, 139);
    let (head, clipped) = head_of(&p);
    assert_eq!(head.left, Some(0), "{head:?}");
    assert_eq!(head.credited_bytes, 140);
    assert_eq!(head.consumed_bytes, 140);
    assert_eq!(head.reserved_bytes, 0);
    assert!(clipped > 0, "{head:?}");
    let st = p.a.shaping_stats();
    let session = reading(&st, "head");
    assert_eq!(
        (
            session.credited_bytes,
            session.consumed_bytes,
            session.reserved_bytes
        ),
        (140, 140, 0),
        "{st:?}"
    );
    assert_eq!(st.clipped_bytes, clipped, "{st:?}");
    assert_eq!(reading(&st, "ongoing").window_bytes, Some(0), "{st:?}");
    // The bytes `head` paid are outside the baseline as well.
    assert_eq!(st.baseline_bytes - before, wire(frames - pad) as u64);
}

/// A policy first enabled on a live attachment initializes its balance;
/// later configurations clamp it and never grant `initial` again.
#[test]
fn a_pipe_balance_initializes_a_live_attachment_once() {
    let mut p = Pair::new(Config::default(), Config::default());
    p.pump();
    assert_eq!(head_of(&p).0, zmux::shaping::AccountStats::default());
    let set = |p: &mut Pair, balance| {
        p.a.set_shaper_budgeted(Some(head_pads(false)), head_budget(balance))
            .unwrap();
        let (head, _) = head_of(p);
        (head.left, head.credited_bytes, head.void_bytes)
    };
    assert_eq!(set(&mut p, Balance::new(100, 60)), (Some(60), 60, 0));
    assert_eq!(set(&mut p, Balance::new(40, 40)), (Some(40), 60, 20));
    assert_eq!(set(&mut p, Balance::new(100, 100)), (Some(40), 60, 20));
    // A budget without the account freezes it.
    p.a.set_shaper_budgeted(Some(head_pads(false)), Budget::lightweight())
        .unwrap();
    let (frozen, _) = head_of(&p);
    assert_eq!(
        (frozen.left, frozen.balance),
        (Some(0), Some(40)),
        "{frozen:?}"
    );
    assert_eq!(set(&mut p, Balance::new(100, 100)), (Some(40), 60, 20));
}

/// What the opening account paid on carrier early data stays spent when
/// the carrier rejects that data: the bytes sent again draw on what is
/// left, without a second `initial`.
#[test]
fn rejected_early_data_does_not_restore_a_pipe_balance() {
    let mut a_cfg = Config::default();
    a_cfg.security.early_data = zmux::EarlyData::default().with_carrier_early_data(true);
    let remembered = zmux::__private::params::TransportParameters {
        initial_max_data: Some(1 << 20),
        initial_max_streams_bidi: Some(8),
        initial_max_stream_data_bidi_remote: Some(1 << 16),
        ..Default::default()
    };
    let mut b_cfg = Config::default();
    b_cfg.test_hooks().transport_parameters = Some(remembered.clone());
    let mut p = Pair::attached(a_cfg, b_cfg);
    assert!(p.a.assume_remembered(&remembered));
    let budget = head_budget(Balance::new(100, 100));
    let head = budget.charge("head");
    p.a.set_shaper_budgeted(
        Some(plan_factory(move |plan| {
            plan.pad = 20;
            plan.charge = head;
        })),
        budget,
    )
    .unwrap();
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"early").unwrap();
    // The carrier takes the early records and then drops them.
    while p.a.wants_write(P0) {
        p.a.poll_transmit(P0, p.now, &mut p.out);
        if p.out.is_empty() {
            break;
        }
        let len = p.out.stream_len();
        p.a.transmit_progress(P0.into(), &mut p.out, len, true, p.now);
        p.a.pipe_written(P0, len, p.now);
    }
    let (early, _) = head_of(&p);
    assert!(early.consumed_bytes > 0, "{early:?}");
    assert_eq!(early.left, Some(100 - early.consumed_bytes));

    p.a.carrier_early_data_settled(false, p.now);
    assert_eq!(head_of(&p).0, early);
    p.pump();
    let (sent, _) = head_of(&p);
    assert_eq!(sent.credited_bytes, 100);
    assert!(sent.consumed_bytes > early.consumed_bytes, "{sent:?}");
    assert_eq!(sent.left, Some(100 - sent.consumed_bytes));
}
