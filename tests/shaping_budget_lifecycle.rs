//! The cover account belongs to the session, not to a pipe: a join, losing
//! a pipe, suspension and resumption, and re-installing the shaper with a
//! larger initial grant never re-grant the budget, and two different
//! shaping machines draw on one balance.

use std::sync::Arc;
use std::time::Duration;

#[path = "common/budgets.rs"]
mod budgets;
#[path = "common/mp_net.rs"]
mod mp_net;

use mp_net::{A, B, MpNet};
use zmux::__private::session::{Config, PipeAuth, PipeOptions, State};
use zmux::shaping::{
    Balance, Budget, Caps, Effects, Event, EventKind, Factory, Injection, InjectionAmount,
    Placement, ShapedPipe, Shaper,
};

type Net = MpNet<(), ()>;

const INITIAL: u64 = 100_000;
const PER_SEC: u64 = 1_000;
const SECOND_US: u64 = 1_000_000;

/// Requests `pad` bytes of cover once a second.
struct Cover {
    pad: usize,
    id: u64,
}

impl Shaper for Cover {
    fn capabilities(&self) -> Caps {
        Caps::NONE
    }

    fn on_event(&mut self, e: &Event, r: &mut Effects) {
        match e.kind {
            EventKind::Start | EventKind::InjectionAccepted | EventKind::InjectionRejected => {
                r.wake = Some(Some(e.now + SECOND_US));
            }
            EventKind::Timer => {
                self.id += 1;
                r.inject = Some(Some(Injection::new(
                    self.id,
                    e.now,
                    InjectionAmount::Len(self.pad),
                    Placement::default(),
                )));
            }
            _ => {}
        }
    }
}

/// The bootstrap pipe and every later one run different machines.
fn factory() -> Arc<dyn Factory> {
    Arc::new(|p: &ShapedPipe| {
        let pad = if p.id.get() == 0 { 19 } else { 37 };
        Some(Box::new(Cover { pad, id: 0 }) as Box<dyn Shaper>)
    })
}

fn budget(initial: u64) -> Budget {
    budgets::window_with_cover(
        (10, 50_000, 30_000, Duration::from_micros(2000)),
        Balance::new(1 << 40, initial).with_per_sec(PER_SEC),
    )
}

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"0123456789abcdef0123456789abcdef")),
        end_to_end: true,
        ..Default::default()
    };
    c.timeouts.max_idle_timeout = None;
    c.multipath.resume_timeout = Some(Duration::from_secs(60));
    let mut limits = zmux::shaping::Limits::default();
    budgets::local_cover(
        &mut limits,
        Balance::new(1 << 40, 1 << 40).with_per_sec(1 << 40),
    );
    c.shaping.limits = Some(Box::new(limits));
    c
}

fn seconds(n: &mut Net, s: u64) {
    for _ in 0..s * 100 {
        n.advance(10);
        n.step(usize::MAX);
    }
}

#[test]
fn the_cover_budget_is_continuous_across_the_pipe_lifecycle() {
    let mut b = config();
    b.test_hooks().locator = b"server".to_vec();
    let mut n = Net::new(config(), b, ());
    // Cover is spent when the carrier proves it.
    n.prove_writes = true;
    for _ in 0..10 {
        n.step(usize::MAX);
    }
    assert!(n.ends[A].is_multipath() && n.ends[B].is_multipath());
    let origin = n.now;
    n.ends[A]
        .set_shaper_budgeted(Some(factory()), budget(INITIAL))
        .unwrap();
    let mut spent = 0;
    let mut check = |n: &Net, step: &str, spends: bool| {
        let cover = budgets::reading(&n.ends[A].shaping_stats(), "cover");
        let earned = n.now.duration_since(origin).as_secs() * PER_SEC;
        let left = cover.left.expect("a balance");
        // Bytes in flight are reserved until the carrier proves them; nothing is void
        // under a ceiling this high.
        assert_eq!(cover.credited_bytes, INITIAL + earned, "{step}: {cover:?}");
        assert_eq!(
            left + cover.reserved_bytes + cover.consumed_bytes + cover.unresolved_bytes,
            INITIAL + earned,
            "{step}: {cover:?}"
        );
        assert!(
            !spends || cover.consumed_bytes > spent,
            "{step}: nothing drawn, {cover:?}"
        );
        spent = cover.consumed_bytes;
        // What a shaper reads of the session's account is the same balance.
        let m = n.ends[A].shaping_meters().account(budgets::COVER);
        assert_eq!(
            (m.left, m.consumed),
            (left, cover.consumed_bytes),
            "{step}: {m:?} {cover:?}"
        );
    };
    check(&n, "installed", false);
    seconds(&mut n, 3);
    check(&n, "bootstrap cover", true);
    let joined = n.add_pipe(&PipeOptions::default()).unwrap();
    for _ in 0..10 {
        n.step(usize::MAX);
    }
    assert!(n.links[&joined].attached());
    check(&n, "join", false);
    seconds(&mut n, 3);
    check(&n, "cover over both machines", true);
    n.fail(0);
    check(&n, "bootstrap pipe closed", false);
    seconds(&mut n, 3);
    check(&n, "cover on the joined pipe", true);
    n.fail(joined);
    assert_eq!(n.ends[A].state(), State::Suspended);
    seconds(&mut n, 3);
    check(&n, "suspended", false);
    let resumed = n.add_pipe(&PipeOptions::default()).unwrap();
    for _ in 0..10 {
        n.step(usize::MAX);
    }
    assert!(n.links[&resumed].attached());
    assert!(n.ends[A].suspended_since().is_none(), "not resumed");
    check(&n, "resumed", false);
    seconds(&mut n, 3);
    check(&n, "cover after resume", true);
    let before = budgets::reading(&n.ends[A].shaping_stats(), "cover")
        .left
        .unwrap();
    n.ends[A]
        .set_shaper_budgeted(Some(factory()), budget(4 * INITIAL))
        .unwrap();
    let after = budgets::reading(&n.ends[A].shaping_stats(), "cover")
        .left
        .unwrap();
    assert!(
        after <= before,
        "re-installing re-granted: {before} -> {after}"
    );
    check(&n, "shaper re-installed", false);
}
