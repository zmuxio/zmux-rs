//! Receive-window auto-tuning for one stream or the session.
use super::filter::{IntervalRate, RATE_INTERVAL_FLOOR, nanos};
use crate::util::{f64_of, u64_sat};
use std::time::{Duration, Instant};
mod delivery;
use delivery::Delivery;
#[cfg(test)]
mod path_tests;

pub(super) fn regular_delta(w: u64) -> u64 {
    w.div_ceil(4).min(w.div_ceil(16).max(256 * 1024))
}

pub(super) fn horizon(rtt: Option<Duration>, budget: Duration) -> Duration {
    budget.max(rtt.unwrap_or_default().saturating_mul(4))
}

#[derive(Debug, Default)]
pub(super) struct Tuner {
    rate: IntervalRate,
    seen: [Option<Duration>; 4],
    path: u64,
    last: Option<Instant>,
    delivery: Delivery,
}

#[derive(Debug, Default)]
pub(super) struct LazyTuner(Option<Box<Tuner>>);

impl LazyTuner {
    pub(super) fn pressure(&mut self) {
        if let Some(t) = &mut self.0 {
            t.delivery.reset();
        }
    }
    pub(super) fn refresh(&mut self, path: u64) {
        if let Some(t) = &mut self.0
            && t.path != path
        {
            t.path = path;
            t.rate = IntervalRate::default();
            t.seen.fill(None);
            t.delivery.reset();
        }
    }
    pub(super) fn current_class(&self, path: u64) -> Option<Duration> {
        self.0.as_ref().filter(|t| t.path == path)?.rtt_seen()
    }
    #[cfg(test)]
    pub(super) fn rtt_seen(&self) -> Option<Duration> {
        self.0.as_ref()?.rtt_seen()
    }
    #[cfg(test)]
    pub(super) fn rate(&self) -> Option<u64> {
        self.0.as_ref()?.rate.get()
    }
    #[cfg(test)]
    pub(super) fn blocked(&self) -> bool {
        self.0.as_ref().is_some_and(|t| t.delivery.blocked())
    }
    pub(super) fn validating(&self) -> bool {
        self.0.as_ref().is_some_and(|t| t.delivery.validating())
    }

    #[cfg(test)]
    pub(super) fn idle(&self) -> bool {
        self.0.as_ref().is_some_and(|t| t.delivery.idle())
    }

    #[cfg(test)]
    pub(super) fn prepare_trial(&mut self, w: u64, now: Instant) {
        let d = &mut self.0.get_or_insert_with(Box::default).delivery;
        d.data(now, 1, 1, w);
        for i in 1..=2 {
            d.out_of_credit(i * w);
            d.data(now + Duration::from_millis(i * 100), 1 + i * w, w, w);
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_none()
    }
    pub(super) fn install(&mut self, t: Box<Tuner>) {
        self.0.get_or_insert(t);
    }
    pub(super) fn take(&mut self) -> Option<Box<Tuner>> {
        let mut t = self.0.take()?;
        *t = Tuner::default();
        Some(t)
    }
    pub(super) fn memory(&self) -> usize {
        self.0.as_deref().map_or(0, size_of_val)
    }

    pub(super) fn on_data(&mut self, sample: Arrival, off: u64, w: u64, base: Option<Duration>) {
        if let Some(t) = &mut self.0 {
            t.on_data(sample, off, w, base);
        }
    }
    pub(super) fn out_of_credit(&mut self, limit: u64) {
        if let Some(t) = &mut self.0 {
            t.delivery.out_of_credit(limit);
        }
    }
    pub(super) fn sent(&mut self, old: u64, limit: u64, exhausted: bool) {
        if let Some(t) = &mut self.0 {
            t.delivery.sent(old, limit, exhausted);
        }
    }
    pub(super) fn grew(&mut self, from: u64, w: u64, trial: bool) {
        if let Some(t) = &mut self.0 {
            t.delivery.grew(from, w, trial);
        }
    }
    pub(super) fn revert(&mut self, released: u64, w: u64) -> u64 {
        self.0
            .as_mut()
            .map_or(w, |t| t.delivery.revert(released, w))
    }
    pub(super) fn ready(&self, span: Duration) -> bool {
        self.0.as_ref().is_some_and(|t| t.delivery.ready(span))
    }
    pub(super) fn proposal(&self, span: Duration, w: u64, cap: u64) -> Option<(u64, bool)> {
        self.0.as_ref()?.proposal(span, w, cap)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Arrival {
    pub now: Instant,
    pub bytes: u64,
    pub advances: bool,
    pub pipe_rtt: Option<Duration>,
}

impl Tuner {
    fn rtt_seen(&self) -> Option<Duration> {
        self.seen.iter().copied().max().flatten()
    }

    fn on_data(&mut self, sample: Arrival, off: u64, w: u64, base: Option<Duration>) {
        let Arrival {
            now,
            bytes,
            advances,
            pipe_rtt,
        } = sample;
        if bytes == 0 || self.last.is_some_and(|t| now < t) {
            return;
        }
        let interval = base.unwrap_or_default().max(RATE_INTERVAL_FLOOR);
        if self
            .last
            .is_some_and(|t| now - t >= interval.saturating_mul(4))
        {
            self.rate = IntervalRate::default();
            self.seen.fill(None);
        }
        self.last = Some(now);
        let slot = &mut self.seen[self.rate.slot()];
        *slot = (*slot).max(pipe_rtt);
        if !advances {
            return;
        }
        self.delivery.data(now, off, bytes, w);
        if self.rate.update(now, off, self.rtt_seen().or(base)) {
            self.seen[self.rate.slot()] = None;
        }
    }
    fn proposal(&self, span: Duration, w: u64, cap: u64) -> Option<(u64, bool)> {
        let ceiling = w.saturating_mul(2).min(cap);
        if ceiling <= w {
            return None;
        }
        let target = self.rate.maximum() * nanos(span) / 1e9;
        if target >= f64_of(ceiling) {
            return Some((ceiling, false));
        }
        if self.delivery.ready(span) {
            return Some((ceiling, true));
        }
        let goal = u64_sat(target);
        (goal > w).then_some((goal, false))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Config, Role, SessionCore};
    use super::*;

    const B: Duration = Duration::from_micros(100);
    const MS: Duration = Duration::from_millis(1);

    fn arrival(now: Instant, bytes: u64) -> Arrival {
        Arrival {
            now,
            bytes,
            advances: true,
            pipe_rtt: None,
        }
    }

    #[test]
    fn stale_minimum_recovers_in_forty_round_trips() {
        let base = Some(Duration::from_micros(600));
        for (millis, bdp) in [
            (200, 5_000_000),
            (400, 10_000_000),
            (600, 75_000_000),
            (5000, 62_500_000),
            (5000, 6_250_000_000),
            (1, 100_000_000),
            (100, 5_000_000_000),
        ] {
            let mut t = Tuner::default();
            let mut w = 1 << 20;
            let mut off = w;
            let mut now = Instant::now();
            t.on_data(arrival(now, w), off, w, base);
            for _ in 0..40 {
                if w >= bdp {
                    break;
                }
                w = t.delivery.revert(off, w);
                if let Some((next, trial)) = t.proposal(horizon(base, B), w, u64::MAX) {
                    t.delivery.grew(w, next, trial);
                    w = next;
                }
                t.delivery.sent(off, off + w, true);
                now += Duration::from_millis(millis);
                t.on_data(arrival(now, 1), off + 1, w, base);
                off += w;
                t.on_data(arrival(now, w - 1), off, w, base);
            }
            assert!(w >= bdp, "{millis} ms: {w} < {bdp}");
        }
    }

    #[test]
    fn stalled_sender_keeps_window() {
        let mut t = Tuner::default();
        let start = Instant::now();
        let base = Some(10 * MS);
        let w = 8 << 20;
        t.on_data(arrival(start, 1), 1, w, base);
        let mut now = start + 100 * MS;
        t.on_data(arrival(now, (10 << 20) - 1), 10 << 20, w, base);
        for off in [10 << 20, 20 << 20] {
            t.delivery.out_of_credit(off);
            now += Duration::from_secs(30);
            t.on_data(arrival(now, 10 << 20), off + (10 << 20), w, base);
        }
        assert_eq!(t.proposal(horizon(base, B), w, u64::MAX), None);
    }

    #[test]
    fn out_of_order_data_and_gaps() {
        let mut t = Tuner::default();
        let start = Instant::now();
        let mut off = 0;
        for (ms, end) in [(0, 1024), (150, 65536), (300, 32768), (450, 98304)] {
            let mut sample = arrival(start + ms * MS, 1);
            sample.advances = end > off;
            off = off.max(end);
            t.on_data(sample, off, 1024, Some(100 * MS));
            assert!(t.rate.maximum() <= 1e6);
        }
        let mut t = Tuner::default();
        t.on_data(arrival(start, 16), 40, 64, None);
        t.delivery.out_of_credit(40);
        let mut gap = arrival(start + 3 * MS, 8);
        gap.advances = false;
        t.on_data(gap, 40, 64, None);
        t.on_data(arrival(start + 3 * MS, 0), 40, 64, None);
        assert_eq!(t.rate.slot(), 0);
        t.on_data(arrival(start + 3 * MS, 1), 41, 64, None);
        assert_eq!(t.rate.slot(), 1);
        t.on_data(arrival(start + 3 * MS, 55), 96, 64, None);
        assert!(t.delivery.blocked());
    }

    #[test]
    fn rate_target_and_cap() {
        let start = Instant::now();
        let mut t = Tuner::default();
        let base = Some(10 * MS);
        t.on_data(arrival(start, 1), 1, 1000, base);
        t.on_data(arrival(start + 10 * MS, 1_000_000), 1_000_001, 1000, base);
        assert_eq!(
            t.proposal(horizon(base, B), 2_000_000, u64::MAX),
            Some((4_000_000, false))
        );
        assert_eq!(
            t.proposal(horizon(None, B), 6000, 11000),
            Some((10000, false))
        );
        assert_eq!(
            t.proposal(horizon(Some(B / 10), B), 6000, 9000),
            Some((9000, false))
        );
    }

    #[test]
    fn delayed_growth_measures_only_beyond_the_first_new_limit() {
        let mut cfg = Config::default();
        cfg.hooks.allow_connection_window_increase =
            Some(super::super::WindowIncrease::new(|_| true));
        let start = Instant::now();
        let mut s = SessionCore::new(cfg, Role::Client, None, start).unwrap();
        let w = s.streams.recv_flow().window;
        s.streams.session_tuner().prepare_trial(w, start);
        s.grow_session_window(2 * w, Some(super::super::credit::TrialOwner::Session));
        let (token, _) = s.take_window_increase().unwrap();
        s.tick(start + 500 * MS);
        s.answer_window_increase(token, true);
        let now = s.now;
        let t = s.streams.session_tuner();
        assert!(t.validating());
        t.on_data(arrival(now + 40 * MS, w), w, 2 * w, None);
        t.sent(w, 3 * w, false);
        t.on_data(arrival(now + 50 * MS, 2 * w), 3 * w, 2 * w, None);
        t.on_data(arrival(now + 100 * MS, 1), 3 * w + 1, 2 * w, None);
        t.on_data(arrival(now + 200 * MS, 2 * w), 5 * w + 1, 2 * w, None);
        assert!(!t.validating());
        assert_eq!(u64_sat(t.0.as_ref().unwrap().delivery.last()), 20 * w);
    }

    #[test]
    fn interrupted_trial_reverts_even_after_pressure_clears_between_ticks() {
        let budget = crate::MemoryBudget::new(None);
        let cfg = Config {
            memory_budget: Some(budget.clone()),
            ..Config::default()
        };
        let start = Instant::now();
        let mut s = SessionCore::new(cfg, Role::Client, None, start).unwrap();
        let w = s.streams.recv_flow().window;
        s.streams.session_tuner().prepare_trial(w, start);
        s.grow_session_window(2 * w, Some(super::super::credit::TrialOwner::Session));
        assert!(s.streams.recv_flow().tuner.validating());
        budget.set_limit(Some(budget.used()));
        budget.set_limit(None);
        s.tick(start + MS);
        assert!(!s.streams.recv_flow().tuner.validating());
        assert_eq!(s.session_credit_value(s.now), 2 * w);
        s.streams.count_received(w);
        s.credit_received(0, 0, w);
        assert_eq!(s.session_credit_value(s.now), 2 * w);
        assert_eq!(s.window_growth(), 0);
    }

    #[test]
    fn independent_minimum_and_reported_zero() {
        let now = Instant::now();
        let mut s = SessionCore::new(Config::default(), Role::Client, None, now).unwrap();
        assert_eq!(s.session_rtt_min(), None);
        s.independent_sample(now, 5 * MS);
        assert_eq!(s.autotune_rtt(None), Some(5 * MS));
        s.set_carrier_rtt(Some(Duration::ZERO));
        assert_eq!(s.autotune_rtt(None), Some(Duration::ZERO));
    }
}
