//! Receive-window auto-tuning state: a scope's arrival rate and its
//! credit-loop samples.

use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use super::filter::IntervalRate;
use crate::util::{f64_of, u64_sat};

/// The single threshold used for both credit and loop trials.
pub(super) fn regular_delta(w: u64) -> u64 {
    w.div_ceil(4).min(w.div_ceil(16).max(256 * 1024))
}
/// K of auto-tuning: windows target K x `RTT_min` of the arrival rate.
const K: u32 = 4;

/// An update sent at `sent_at` that raised the limit from `old_limit`;
/// `blocked` records what was known at send time. Later arrivals can
/// include bytes already queued ahead of the new credit.
#[derive(Debug, Clone, Copy)]
struct Loop {
    old_limit: u64,
    sent_at: Instant,
    blocked: bool,
    exhausted: bool,
    slot: usize,
}

/// Receive-window auto-tuning of one scope (a stream's receiving part, or
/// the session):
/// the window is the arrival rate (the
/// largest of the last 4 intervals of max(RTT, 1 ms)) times max(K x
/// `RTT_min`, B), and never shrinks.
#[derive(Debug, Default)]
pub(super) struct Tuner {
    /// The arrival rate over intervals of max(RTT, 1 ms).
    rate: IntervalRate,
    /// Multipath: per interval, the largest `pipe_min_rtt` (us) of the pipes
    /// the scope's data arrived on, biased by one to preserve zero.
    seen: [Option<NonZeroU32>; 4],
    generation: u64,
    // A newer crossing invalidates outstanding host approvals even on
    // the same clock tick. Count interval advances independently of wrap.
    evidence: u64,
    interval: u64,
    /// Per interval, the smallest blocked credit-loop sample in rounded-up
    /// microseconds, biased by one so an observed zero fits in the slot.
    loops: [Option<NonZeroU32>; 4],
    /// Updates whose credit-loop sample is pending.
    pending: VecDeque<Loop>,
    space: Option<crate::proto::memory::Reservation>,
    fresh: Option<(usize, Duration)>,
    // Count and oldest exhaustion watermark per interval. Only crossings
    // turn a sent limit into evidence.
    exhausted: [(u64, u64); 4],
    high: u64,
    last: Option<Instant>,
    window: u64,
    measure: Option<(Instant, u64)>,
    reference: Option<u64>,
    best: u64,
    trial: Option<u64>,
    proposed: bool,
    suppressed: bool,
    base: Option<Duration>,
}

/// Auto-tuning state allocated on the first data or credit update.
#[derive(Debug, Default)]
pub(super) struct LazyTuner(Option<Box<Tuner>>);

impl LazyTuner {
    pub(super) fn pressure(&mut self) {
        if let Some(t) = &mut self.0 {
            // Exhaustion evidence never crosses a pressure episode.
            t.invalidate();
            t.pending = VecDeque::new();
            t.space = None;
        }
    }

    pub(super) fn evidence(&self) -> (u64, u64) {
        self.0
            .as_deref()
            .map_or((0, 0), |t| (t.evidence, t.interval))
    }

    pub(super) fn class_generation(&mut self, generation: u64) {
        let t = self.0.get_or_insert_with(Box::default);
        if t.generation != generation {
            t.generation = generation;
            t.seen.fill(None);
            t.loops.fill(None);
            t.invalidate();
            t.reference = None;
            t.trial = None;
            t.measure = None;
        }
    }
    pub(super) fn current_class(&self, generation: u64) -> Option<Duration> {
        self.0
            .as_deref()
            .filter(|t| t.generation == generation)?
            .rtt_seen()
    }
    #[cfg(test)]
    pub(super) fn loop_rtt(&self) -> Option<Duration> {
        self.0.as_ref()?.loop_rtt()
    }
    pub(super) fn observe_pipe(&mut self, rtt: Duration, now: Instant) {
        let t = self.0.get_or_insert_with(Box::default);
        if t.last.is_none_or(|last| last <= now) {
            t.last = Some(now);
            t.observe_pipe(rtt);
        }
    }

    #[cfg(test)]
    pub(super) fn rate(&self) -> Option<u64> {
        self.0.as_ref()?.rate()
    }

    /// Whether the stream has none yet.
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    /// Takes `t` (a cleared tuner of a discarded stream) when it has none.
    pub(super) fn install(&mut self, t: Box<Tuner>) {
        self.0.get_or_insert(t);
    }

    /// The tuner, cleared, for reuse by another stream.
    pub(super) fn take(&mut self) -> Option<Box<Tuner>> {
        let mut t = self.0.take()?;
        *t = Tuner::default();
        Some(t)
    }

    #[cfg(test)]
    pub(super) fn rtt_seen(&self) -> Option<Duration> {
        self.0.as_ref()?.rtt_seen()
    }

    pub(super) fn window(&mut self, w: u64, limit: u64, now: Instant) {
        if let Some(t) = self.0.as_deref_mut() {
            t.window(w, limit, now);
        }
    }

    pub(super) fn on_data(
        &mut self,
        off: u64,
        now: Instant,
        interval_rtt: Option<Duration>,
        pipe_rtt: Option<Duration>,
    ) -> Option<Duration> {
        self.0
            .get_or_insert_with(Box::default)
            .on_data(off, now, interval_rtt, pipe_rtt)
    }

    pub(super) fn proposal(
        &mut self,
        rtt: Option<Duration>,
        b: Duration,
        w: u64,
        paused: bool,
    ) -> Option<u64> {
        self.0.as_deref_mut()?.proposal(rtt, b, w, paused)
    }

    pub(super) fn sent(
        &mut self,
        old_limit: u64,
        highest: u64,
        blocked_seen: Option<u64>,
        now: Instant,
        domain: Option<&std::sync::Arc<crate::proto::memory::Ledger>>,
    ) {
        let t = self.0.get_or_insert_with(Box::default);
        if t.pending.len() == t.pending.capacity()
            && let Some(domain) = domain
            && !domain.grow_observations::<Loop>(&mut t.space, t.pending.capacity(), |n| {
                t.pending.reserve_exact(n);
            })
        {
            // A missing newer crossing must not renew earlier evidence.
            t.invalidate();
            return;
        }
        t.sent(old_limit, highest, blocked_seen, now);
    }

    #[cfg(feature = "test-hooks")]
    pub(super) fn pending_bytes(&self) -> usize {
        self.0
            .as_ref()
            .map_or(0, |t| t.pending.capacity() * size_of::<Loop>())
    }

    /// Heap bytes held.
    pub(super) fn memory(&self) -> usize {
        self.0.as_ref().map_or(0, |t| {
            size_of::<Tuner>() + t.pending.capacity() * size_of::<Loop>()
        })
    }
}

impl Tuner {
    /// The arrival rate R in bytes per second, `None` before the first
    /// interval ended.
    pub(super) fn rate(&self) -> Option<u64> {
        self.rate.get()
    }

    /// Multipath `RTT_max`: the largest `pipe_min_rtt` over the current and the
    /// last 3 intervals; `None` before data arrived on a pipe with an RTT.
    pub(super) fn rtt_seen(&self) -> Option<Duration> {
        let sample = self.seen.iter().flatten().max()?;
        Some(Duration::from_micros(u64::from(sample.get() - 1)))
    }

    /// The smallest blocked credit-loop sample of the current and the last
    /// 3 intervals; `None` without one.
    pub(super) fn loop_rtt(&self) -> Option<Duration> {
        let sample = self.loops.iter().flatten().min()?;
        Some(Duration::from_micros(u64::from(sample.get() - 1)))
    }

    /// A pipe delivered new bytes in the current rate interval.
    fn observe_pipe(&mut self, r: Duration) {
        let us = u32::try_from(r.as_micros().max(u128::from(!r.is_zero()))).unwrap_or(u32::MAX);
        let observed = NonZeroU32::MIN.saturating_add(us);
        let slot = &mut self.seen[self.rate.slot()];
        *slot = (*slot).max(Some(observed));
    }

    fn invalidate(&mut self) {
        self.evidence = self.evidence.wrapping_add(1);
        self.pending.clear();
        self.fresh = None;
        self.exhausted = [(0, 0); 4];
        self.proposed = false;
    }

    pub(super) fn window(&mut self, w: u64, limit: u64, now: Instant) {
        if self.window == w {
            return;
        }
        if self.window != 0 {
            if self.proposed && w > self.window {
                self.trial = self.reference;
            }
            self.reference = None;
            self.measure = Some((now, limit.max(self.high)));
            self.invalidate();
        }
        self.window = w;
    }

    fn delivered(&mut self, off: u64, now: Instant) {
        self.high = off;
        let (start, base) = *self.measure.get_or_insert((now, off));
        let bytes = off.saturating_sub(base);
        if self.window == 0 || bytes < self.window {
            return;
        }
        let span = now.saturating_duration_since(start);
        self.measure = Some((now, off));
        if span.is_zero() {
            return;
        }
        let rate = u64_sat(f64_of(bytes) / span.as_secs_f64());
        if let Some(before) = self.trial.take() {
            let threshold = before.max(self.best);
            self.best = threshold.max(rate);
            self.suppressed = rate <= threshold;
            if self.suppressed {
                self.invalidate();
            }
        } else if self.suppressed && rate > self.best {
            self.suppressed = false;
            self.best = rate;
        }
        self.reference = Some(rate);
    }

    pub(super) fn proposal(
        &mut self,
        rtt: Option<Duration>,
        b: Duration,
        w: u64,
        paused: bool,
    ) -> Option<u64> {
        self.proposed = false;
        if paused {
            self.invalidate();
            return None;
        }
        if self.base != rtt {
            if self.base.is_some() {
                self.invalidate();
                self.best = 0;
                self.trial = None;
                self.suppressed = false;
            }
            self.base = rtt;
        }
        let observation = self.fresh.take();
        let base = self.target(rtt, b)?;
        let mut goal = base;
        if let Some((_, delay)) = observation
            && let Some(min) = self.loop_rtt()
            && self.reference.is_some()
            && self.trial.is_none()
            && !self.suppressed
        {
            let l = delay.min(min);
            if l > rtt.unwrap_or_default() {
                let threshold = w - regular_delta(w);
                let rate = f64_of(self.rate()?);
                if rate * l.as_secs_f64() >= f64_of(threshold) {
                    goal = goal.max(u64_sat(rate * l.as_secs_f64() * f64_of(u64::from(K))));
                } else {
                    let count: u64 = self.exhausted.iter().map(|e| e.0).sum();
                    let first = self.exhausted.iter().filter(|e| e.0 > 0).map(|e| e.1).min();
                    if count >= 2
                        && first.is_some_and(|off| self.high.saturating_sub(off) >= threshold)
                    {
                        goal = goal.max(w.saturating_add(regular_delta(w)));
                    }
                }
            }
        }
        self.proposed = goal.min(w.saturating_mul(2)) > base.max(w);
        Some(goal)
    }

    /// New data up to offset `off` arrived at `now` (on a pipe whose
    /// `pipe_min_rtt` is `pipe_rtt`, multipath). `interval_rtt` is the RTT of
    /// the scope, which sets the rate interval. Returns a credit-loop
    /// sample when the first byte beyond a limit the peer was blocked at
    /// arrived.
    pub(super) fn on_data(
        &mut self,
        off: u64,
        now: Instant,
        interval_rtt: Option<Duration>,
        pipe_rtt: Option<Duration>,
    ) -> Option<Duration> {
        if self.last.is_some_and(|t| now < t) {
            return None;
        }
        if self.pending.is_empty()
            && self.last.is_some_and(|t| {
                now.duration_since(t)
                    >= interval_rtt
                        .unwrap_or_default()
                        .max(Duration::from_millis(1))
                        .saturating_mul(4)
            })
        {
            self.invalidate();
            self.loops = [None; 4];
            self.seen = [None; 4];
            self.rate = IntervalRate::default();
            self.measure = None;
        }
        self.last = Some(now);
        self.delivered(off, now);
        if let Some(r) = pipe_rtt {
            self.observe_pipe(r);
        }
        let mut sample = None;
        while let Some(p) = self.pending.front() {
            if off <= p.old_limit {
                break;
            }
            self.evidence = self.evidence.wrapping_add(1);
            self.fresh = None;
            if p.blocked
                && let Some(elapsed) = now.checked_duration_since(p.sent_at)
            {
                sample = Some(elapsed);
                self.fresh = Some((self.rate.slot(), elapsed));
                if p.exhausted {
                    let e = &mut self.exhausted[p.slot];
                    if e.0 == 0 {
                        e.1 = p.old_limit;
                    }
                    e.0 += 1;
                }
                let us = u32::try_from(elapsed.as_nanos().div_ceil(1000)).unwrap_or(u32::MAX);
                let observed = NonZeroU32::MIN.saturating_add(us);
                let slot = &mut self.loops[self.rate.slot()];
                *slot = Some(slot.map_or(observed, |old| old.min(observed)));
            }
            self.pending.pop_front();
        }
        if self.rate.update(now, off, interval_rtt) {
            self.interval = self.interval.wrapping_add(1);
            // The oldest slot is reused.
            self.seen[self.rate.slot()] = None;
            let slot = self.rate.slot();
            self.loops[slot] = None;
            self.exhausted[slot] = (0, 0);
            if self.fresh.is_some_and(|f| f.0 == slot) {
                self.fresh = None;
            }
            while self.pending.front().is_some_and(|p| p.slot == slot) {
                self.pending.pop_front();
            }
        }
        sample
    }

    /// The window growth of auto-tuning: the target for `rtt` (the scope's
    /// `RTT_min`, `None` before a sample) and the latency budget `b`.
    pub(super) fn target(&self, rtt: Option<Duration>, b: Duration) -> Option<u64> {
        let rate = self.rate()?;
        let span = rtt.map_or(b, |r| r.saturating_mul(K).max(b));
        Some(u64_sat(f64_of(rate) * span.as_secs_f64()))
    }

    /// An update raised the advertised limit from `old_limit`.
    pub(super) fn sent(
        &mut self,
        old_limit: u64,
        highest: u64,
        blocked_seen: Option<u64>,
        now: Instant,
    ) {
        self.pending.push_back(Loop {
            old_limit,
            sent_at: now,
            slot: self.rate.slot(),
            exhausted: highest == old_limit,
            blocked: highest == old_limit || blocked_seen == Some(old_limit),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const B: Duration = Duration::from_micros(100);

    #[test]
    fn pending_crossings_are_paid_at_capacity_and_reset_on_reuse() {
        let budget = crate::MemoryBudget::new(None);
        let ledger = budget.0.session();
        let mut tuner = LazyTuner::default();
        let now = Instant::now();
        for old in 1..=4 {
            tuner.sent(old, old, None, now, Some(&ledger));
        }
        let first = 4 * size_of::<Loop>() as u64;
        assert_eq!(budget.used(), first);
        // The replacement must fit alongside the original.
        budget.set_limit(Some(2 * first)).unwrap();
        tuner.sent(5, 5, None, now, Some(&ledger));
        assert!(tuner.0.as_ref().unwrap().pending.is_empty());
        assert_eq!(budget.used(), first);
        budget.set_limit(None).unwrap();
        for old in 6..=10 {
            tuner.sent(old, old, None, now, Some(&ledger));
        }
        assert_eq!(budget.used(), 2 * first);
        let spare = tuner.take().unwrap();
        assert_eq!(budget.used(), 0);
        assert_eq!(spare.pending.capacity(), 0);
    }

    #[test]
    fn a_single_arrival_needs_no_heap_and_still_starts_the_interval() {
        use super::super::{Config, Dir, Role, SessionCore};

        let now = Instant::now();
        let mut core = SessionCore::new(Config::default(), Role::Client, None, now).unwrap();
        let key = core.open(Dir::Bidi).unwrap();
        core.autotune_data(key, 1, now);
        assert_eq!(core.streams.recv(key).unwrap().tuner.memory(), 0);
        core.autotune_data(key, 1001, now + Duration::from_millis(2));
        assert_eq!(core.streams.recv(key).unwrap().tuner.rate(), Some(500_000));
    }

    #[test]
    fn rate_times_k_rtt_or_budget() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut t = Tuner::default();
        assert_eq!(
            t.target(Some(ms(10)), B),
            None,
            "no rate before an interval"
        );
        t.on_data(0, t0, Some(ms(10)), None);
        // 1 MB in 10 ms: 100 MB/s.
        t.on_data(1_000_000, t0 + ms(10), Some(ms(10)), None);
        assert_eq!(t.rate(), Some(100_000_000));
        // W = R x 4 x RTT_min = 4 MB; without an RTT, R x B = 10 kB.
        assert_eq!(t.target(Some(ms(10)), B), Some(4_000_000));
        assert_eq!(t.target(None, B), Some(10_000));
        // Below B / 4 the budget wins.
        assert_eq!(t.target(Some(Duration::from_micros(10)), B), Some(10_000));
        // The maximum of the last 4 intervals: a slow interval does not
        // lower it.
        t.on_data(1_100_000, t0 + ms(20), Some(ms(10)), None);
        assert_eq!(t.rate(), Some(100_000_000));
    }

    /// The carrier still reports the old 0.6 ms minimum. Advance offsets by
    /// one window per RTT in a single tick, without allocating the payload.
    #[test]
    fn stale_minimum_rtt_gives_way_to_the_blocked_loop() {
        for ms in [200, 400] {
            check_recovery(Duration::from_millis(ms), 25_000 * ms);
        }
        check_recovery(Duration::from_millis(600), 75_000_000); // 1 Gbit/s
        check_recovery(Duration::from_secs(5), 62_500_000); // 100 Mbit/s
        check_recovery(Duration::from_secs(5), 6_250_000_000); // 10 Gbit/s
        check_recovery(Duration::from_millis(1), 100_000_000); // 800 Gbit/s
        check_recovery(Duration::from_millis(100), 5_000_000_000); // 400 Gbit/s
    }

    fn check_recovery(rtt: Duration, bdp: u64) {
        let stale = Duration::from_micros(600);
        let mut t = Tuner::default();
        let mut now = Instant::now();
        let mut window: u64 = 1 << 20;
        let mut off = window;
        let scope_rtt = Some(stale);
        t.window(window, 0, now);
        t.on_data(off, now, scope_rtt, None);
        for _ in 0..20 {
            if window >= bdp {
                break;
            }
            t.window(window, off, now);
            t.sent(off, off, None, now);
            now += rtt;
            off += window;
            t.on_data(off, now, scope_rtt, None);
            window = window.max(
                t.proposal(scope_rtt, B, window, false)
                    .unwrap_or(0)
                    .min(window * 2),
            );
        }
        assert!(window >= bdp, "window {window} below the path BDP {bdp}");
    }

    #[test]
    fn unblocked_window_target_is_independent_of_frame_boundaries() {
        let start = Instant::now();
        let us = Duration::from_micros;
        let base = Some(us(4));
        for split in [false, true] {
            let mut t = Tuner::default();
            t.on_data(0, start, base, None);
            // 5 GB/s. The update leaves with 500 kB of old credit unused.
            let sent = start + us(1000);
            t.on_data(5_000_000, sent, base, None);
            t.sent(5_500_000, 5_000_000, None, sent);
            let arrival = sent + B;
            if split {
                assert_eq!(t.on_data(5_500_000, arrival, base, None), None);
            }
            assert_eq!(t.on_data(5_500_001, arrival, base, None), None);
            assert_eq!(t.loop_rtt(), None);
            assert_eq!(t.target(base.max(t.loop_rtt()), B), Some(500_000));
        }
    }

    #[test]
    fn same_tick_credit_loop_is_observed_until_its_rate_slot_expires() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut t = Tuner::default();
        let base = Some(Duration::from_micros(50));
        assert_eq!(t.loop_rtt(), None);
        t.sent(10, 10, None, t0);
        assert_eq!(t.on_data(11, t0, None, None), Some(Duration::ZERO));
        assert_eq!(t.loop_rtt(), Some(Duration::ZERO));
        t.sent(20, 20, None, t0);
        assert_eq!(t.on_data(21, t0 + ms(2), None, None), Some(ms(2)));
        assert_eq!(t.loop_rtt(), Some(Duration::ZERO));
        assert_eq!(base.max(t.loop_rtt()), base);
        for i in 3..5 {
            t.on_data(20 + i, t0 + ms(i), None, None);
            assert_eq!(t.loop_rtt(), Some(Duration::ZERO));
        }
        t.on_data(25, t0 + ms(5), None, None);
        assert_eq!(t.loop_rtt(), None);
        t.sent(30, 30, None, t0 + ms(5));
        assert_eq!(t.on_data(31, t0 + ms(7), None, None), Some(ms(2)));
        assert_eq!(base.max(t.loop_rtt()), Some(ms(2)));

        t.sent(40, 40, None, t0 + ms(7));
        assert_eq!(t.on_data(41, t0 + ms(7), None, None), Some(Duration::ZERO));
        assert_eq!(t.loop_rtt(), Some(Duration::ZERO));
    }

    #[test]
    fn sub_microsecond_credit_loop_remains_positive() {
        let t0 = Instant::now();
        let sample = Duration::from_nanos(500);
        let mut t = Tuner::default();
        t.sent(10, 10, None, t0);
        assert_eq!(t.on_data(11, t0 + sample, None, None), Some(sample));
        assert_eq!(t.loop_rtt(), Some(Duration::from_micros(1)));
    }

    #[test]
    fn autotune_distinguishes_same_tick_credit_from_an_unknown_rtt() {
        use super::super::{Config, Dir, Role, SessionCore};

        let t0 = Instant::now();
        let mut core = SessionCore::new(Config::default(), Role::Client, None, t0).unwrap();
        let key = core.open(Dir::Bidi).unwrap();
        assert_eq!(core.autotune_rtt(Some(key)), None);
        let tuner = &mut core.streams.recv_mut(key).unwrap().tuner;
        tuner.sent(10, 10, None, t0, None);
        tuner.on_data(11, t0, None, None);
        assert_eq!(core.autotune_rtt(Some(key)), None);
    }

    #[test]
    fn backwards_credit_loop_does_not_pollute_the_single_pipe_minimum() {
        use super::super::{Config, Dir, Role, SessionCore};

        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut core = SessionCore::new(Config::default(), Role::Client, None, t0).unwrap();
        let key = core.open(Dir::Bidi).unwrap();
        let tuner = &mut core.streams.recv_mut(key).unwrap().tuner;
        tuner.sent(10, 10, None, t0 + ms(1), None);
        core.autotune_data(key, 10, t0);
        core.autotune_data(key, 11, t0);
        core.autotune_data(key, 12, t0 + ms(2));
        assert_eq!(core.session_rtt_min(), None);

        let tuner = &mut core.streams.recv_mut(key).unwrap().tuner;
        tuner.sent(20, 20, None, t0 + ms(2), None);
        core.autotune_data(key, 20, t0 + ms(1));
        assert_eq!(core.session_rtt_min(), None);
        core.autotune_data(key, 21, t0 + ms(4));
        assert_eq!(core.session_rtt_min(), Some(ms(2)));
        let tuner = &mut core.streams.recv_mut(key).unwrap().tuner;
        tuner.sent(30, 30, None, t0 + ms(6), None);
        core.autotune_data(key, 31, t0 + ms(5));
        assert_eq!(core.session_rtt_min(), Some(ms(2)));
        assert_eq!(core.autotune_rtt(Some(key)), None);
    }

    #[test]
    fn multipath_rtt_is_the_largest_seen_in_four_intervals() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut t = Tuner::default();
        assert_eq!(t.rtt_seen(), None);
        t.on_data(0, t0, None, Some(Duration::ZERO));
        assert_eq!(t.rtt_seen(), Some(Duration::ZERO));
        t.on_data(10, t0 + ms(1), None, Some(ms(50)));
        assert_eq!(t.rtt_seen(), Some(ms(50)));
        for i in 2..7 {
            t.on_data(10 * i, t0 + ms(i * 60), None, Some(ms(5)));
        }
        assert_eq!(t.rtt_seen(), Some(ms(5)), "the 50 ms pipe aged out");
    }

    #[test]
    fn repeated_exhaustion_needs_a_full_window_and_a_service_gain() {
        let mut t = Tuner::default();
        let mut now = Instant::now();
        let ms = Duration::from_millis;
        t.window(1000, 0, now);
        t.on_data(0, now, None, None);
        now += ms(20);
        t.on_data(1000, now, None, None);
        for high in [1000, 1500] {
            t.sent(high, high, None, now + ms(9));
            now += ms(10);
            t.on_data(high + 500, now, None, None);
            let goal = t.proposal(None, B, 1000, false).unwrap();
            if high == 1000 {
                assert!(goal < 1000);
            } else {
                assert_eq!(goal, 1250);
            }
        }
        assert!(t.fresh.is_none());
        t.window(1250, 2000, now);
        for high in [2000, 3250, 4500] {
            t.sent(high, high, None, now);
            now += ms(25);
            t.on_data(high + 1250, now, None, None);
            assert!(t.proposal(None, B, 1250, false).unwrap() <= 1250);
        }
        assert!(t.suppressed);
    }
}
