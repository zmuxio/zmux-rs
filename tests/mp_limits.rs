//! The attachment limit changed while a session runs, sans IO: two cores
//! joined by in-memory pipes.

use std::time::{Duration, Instant};

#[path = "common/mp_net.rs"]
mod mp_net;

use mp_net::{A, B, MpNet};
use zmux::__private::session::{
    Config, CoreEvent, PipeAuth, PipeId, PipeOptions, PipeUpdate, SessionCore, State,
};

type Net = MpNet<(), ()>;

fn config(steady: u32, headroom: u32) -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = steady;
    c.multipath.join_headroom = headroom;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"0123456789abcdef0123456789abcdef")),
        end_to_end: true,
        ..Default::default()
    };
    c.timeouts.max_idle_timeout = None;
    c.multipath.resume_timeout = Some(Duration::from_secs(60));
    c
}

fn net(steady: u32, headroom: u32) -> Net {
    let mut b = config(steady, headroom);
    b.test_hooks().locator = b"server".to_vec();
    let mut n = Net::new(config(steady, headroom), b, ());
    n.settle();
    n
}

fn set_limit(core: &mut SessionCore, steady: u32, headroom: u32, now: Instant) {
    let mut policy = core.session_policy();
    policy.revision += 1;
    policy.limits.steady_attachments = steady;
    policy.limits.join_headroom = headroom;
    core.set_session_policy(policy, now).unwrap();
}

impl Net {
    fn settle(&mut self) {
        for _ in 0..10 {
            self.step(usize::MAX);
        }
    }

    fn limit(&mut self, end: usize, steady: u32, headroom: u32) {
        set_limit(&mut self.ends[end], steady, headroom, self.now);
    }

    fn join(&mut self) -> u64 {
        let id = self.add_pipe(&PipeOptions::default()).unwrap();
        self.settle();
        id
    }

    fn remove(&mut self, id: u64) {
        self.ends[A]
            .remove_pipe(PipeId::new(id), true, self.now)
            .unwrap();
    }

    fn deferred(&self, id: u64) -> bool {
        self.ends[A].join_deferred(PipeId::new(id))
    }

    fn count(&self, end: usize) -> usize {
        self.ends[end].pipes().len()
    }

    /// Joins until both ends hold `n` attachments.
    fn grow(&mut self, n: usize) {
        while self.count(A) < n {
            let id = self.join();
            assert!(!self.deferred(id), "deferred below the limit");
            self.advance(5);
        }
        assert_eq!([self.count(A), self.count(B)], [n, n]);
    }

    fn retry(&self) -> Option<Duration> {
        self.ends[A].peer_join_retry().map(|at| at - self.now)
    }

    /// The next join is refused by the peer and changes no attachment.
    fn refused(&mut self) {
        let before = self.count(B);
        let refusals = self.ends[A].diagnostics().joins.refused;
        self.join();
        for _ in 0..50 {
            self.advance(5);
            self.settle();
        }
        assert_eq!(self.ends[A].diagnostics().joins.refused, refusals + 1);
        assert_eq!([self.count(A), self.count(B)], [before, before]);
        assert!(self.retry().is_some());
    }

    fn run(&mut self, d: Duration) {
        let end = self.now + d;
        while self.now < end {
            self.advance(5);
            self.step(usize::MAX);
        }
    }
}

/// A raised limit starts the join that waited and lets the session grow past
/// what it opened with; the acceptor keeps its own limit.
#[test]
fn a_raised_limit_takes_effect() {
    let mut n = net(9, 0);
    n.grow(9);
    let waiting = n.join();
    assert!(n.deferred(waiting));
    n.limit(B, 32, 8);
    n.limit(A, 32, 8);
    assert!(!n.deferred(waiting), "the raise starts the waiting join");
    n.settle();
    n.grow(40);
    assert_eq!(n.ends[A].local_carrier_limit(), 80);
    let held = n.join();
    assert!(n.deferred(held));
    n.remove(held);
    n.limit(A, 41, 8);
    n.refused();
    assert_eq!(n.links.values().filter(|l| l.attached()).count(), 40);
}

/// Whichever end raises first, the session grows once both did. A joiner
/// refused before that waits its backoff out, which no policy shortens.
#[test]
fn either_end_raises_first() {
    for joiner_first in [false, true] {
        let mut n = net(3, 0);
        n.grow(3);
        if joiner_first {
            n.limit(A, 6, 0);
            n.refused();
            let left = n.retry().unwrap();
            n.limit(B, 6, 0);
            n.limit(A, 7, 0);
            assert_eq!(n.retry(), Some(left));
            assert!(!n.ends[A].join_ready(n.now));
            n.events[A].clear();
            n.run(left + Duration::from_millis(5));
            assert_eq!(n.retry(), None);
            assert!(
                n.events[A]
                    .iter()
                    .any(|e| matches!(e, CoreEvent::CapacityChanged)),
                "the end of the wait is announced"
            );
        } else {
            n.limit(B, 6, 0);
            let waiting = n.join();
            assert!(n.deferred(waiting), "the joiner keeps its own limit");
            n.limit(A, 6, 0);
            n.settle();
        }
        n.grow(6);
    }
}

/// A lowered limit closes nothing and lets nothing in until enough left.
#[test]
fn a_lowered_limit_closes_nothing() {
    let mut n = net(17, 0);
    n.grow(16);
    n.limit(B, 4, 0);
    n.run(Duration::from_secs(1));
    assert_eq!([n.count(A), n.count(B)], [16, 16]);
    assert_eq!(n.ends[B].local_carrier_limit(), 32);
    n.refused();
    n.limit(A, 4, 0);
    n.run(Duration::from_secs(2));
    assert_eq!([n.count(A), n.count(B)], [16, 16]);
    assert_eq!(n.ends[A].join_room(n.now), 0);
    let drain = |n: &mut Net, count: usize| {
        let ids: Vec<u64> = n.links.keys().copied().collect();
        let live = ids.into_iter().filter(|id| n.links[id].healthy());
        for id in live.take(count).collect::<Vec<_>>() {
            n.remove(id);
        }
        n.run(Duration::from_secs(20));
    };
    drain(&mut n, 12);
    assert_eq!([n.count(A), n.count(B)], [4, 4]);
    let held = n.join();
    assert!(n.deferred(held));
    n.remove(held);
    assert_eq!(n.ends[B].local_carrier_limit(), 8);
    drain(&mut n, 1);
    n.grow(4);
    n.limit(B, 20, 0);
    n.limit(A, 20, 0);
    n.grow(20);
}

/// Joins refused together are one refusal to the backoff: it doubles only
/// for a join started after the last wait began.
#[test]
fn joins_refused_together_back_off_once() {
    let mut n = net(3, 0);
    n.grow(3);
    n.limit(A, 9, 0);
    for wait in [1, 2, 4] {
        let refusals = n.ends[A].diagnostics().joins.refused;
        for _ in 0..4 {
            n.add_pipe(&PipeOptions::default()).unwrap();
        }
        let begun = n.now;
        n.settle();
        assert_eq!(n.ends[A].diagnostics().joins.refused, refusals + 4);
        assert_eq!(n.retry(), Some(Duration::from_secs(wait)));
        assert_eq!(n.now, begun);
        n.run(Duration::from_secs(wait));
        assert_eq!(n.count(B), 3);
    }
    // Accepted ones end the row.
    n.limit(B, 5, 0);
    n.grow(5);
    n.add_pipe(&PipeOptions::default()).unwrap();
    n.settle();
    assert_eq!(n.retry(), Some(Duration::from_secs(1)));
    assert_eq!(n.ends[A].state(), State::Active);
}

/// Of the joins that wait, those that bring a missing direction take the
/// slots first, those of lost attachments and free ones; one held as a
/// standby brings none. Once they are gone the slots are anyone's.
#[test]
fn a_slot_restores_a_direction_first() {
    for outbound in [false, true] {
        for free in [false, true] {
            let case = format!("outbound={outbound}, free={free}");
            let mut n = net(3, 0);
            let add = |n: &mut Net, out: bool, both: bool| {
                let options = PipeOptions::default().with_hold(both);
                n.add_pipe_directed(!out || both, out || both, &options)
                    .unwrap()
            };
            let lost = add(&mut n, outbound, false);
            n.settle();
            add(&mut n, !outbound, false);
            n.settle();
            n.remove(0);
            n.run(Duration::from_secs(20));
            assert_eq!([n.count(A), n.count(B)], [2, 2], "{case}");
            // At one below what is attached, the slot opens with the raise.
            n.limit(A, if free { 1 } else { 2 }, 0);
            let other = add(&mut n, !outbound, false);
            let standby = add(&mut n, outbound, true);
            let needed = add(&mut n, outbound, false);
            assert!([other, standby, needed].iter().all(|&id| n.deferred(id)));
            n.fail(lost);
            if free {
                assert!([other, standby, needed].iter().all(|&id| n.deferred(id)));
                n.limit(A, 2, 0);
            }
            assert!(n.deferred(other) && n.deferred(standby), "{case}");
            assert!(!n.deferred(needed), "{case}");
            n.fail(needed);
            n.handle_events();
            assert!(!n.deferred(other), "{case}: the slot stayed reserved");
        }
    }
}

/// A waiting join that brings a missing direction keeps the slots from
/// others only until it is held as a standby or gone.
#[test]
fn a_join_keeps_slots_only_while_it_can_use_them() {
    for hold in [false, true] {
        let mut n = net(2, 0);
        n.add_pipe_directed(true, false, &PipeOptions::default())
            .unwrap();
        n.settle();
        // The peer's limit is full: a refusal starts the wait.
        n.limit(A, 3, 0);
        n.add_pipe(&PipeOptions::default()).unwrap();
        n.settle();
        let wait = n.retry().unwrap();
        let other = n
            .add_pipe_directed(true, false, &PipeOptions::default())
            .unwrap();
        let needed = n
            .add_pipe_directed(false, true, &PipeOptions::default())
            .unwrap();
        n.limit(A, 1, 0);
        n.fail(0);
        n.run(wait);
        assert!(n.deferred(other) && n.deferred(needed));
        if hold {
            let update = PipeUpdate {
                hold: zmux::Change::Set(true),
                ..Default::default()
            };
            n.ends[A].update_pipe(PipeId::new(needed), &update).unwrap();
        } else {
            n.fail(needed);
        }
        n.limit(A, 2, 0);
        assert!(!n.deferred(other), "hold={hold}");
    }
}
