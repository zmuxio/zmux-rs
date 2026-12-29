//! Slot service measured from first dispatch to the corresponding response
//! or cumulative acknowledgement. Retries give no timing sample.

use std::time::Instant;
use zmux::__private::session::{MIN_RTT_WINDOW, RATE_ROUNDS, RATE_WINDOW};

#[derive(Default, Clone, Copy)]
struct Sample {
    at: Option<Instant>,
    bytes: usize,
    elapsed: u128,
    spread: u128,
}

impl Sample {
    fn fresh(self, now: Instant) -> bool {
        self.at
            .is_some_and(|at| now.saturating_duration_since(at) <= RATE_WINDOW)
    }

    fn faster(self, other: Self) -> bool {
        self.bytes as u128 * other.elapsed >= other.bytes as u128 * self.elapsed
    }
}

#[derive(Default)]
pub(super) struct Sizing {
    history: [Sample; RATE_ROUNDS + 1],
    round: usize,
    round_end: Option<Instant>,
    base: Option<(Instant, u128)>,
    reduction: Option<(usize, u128, Option<Instant>)>,
    target: Option<usize>,
    pub(super) largest_write: usize,
}

impl Sizing {
    pub(super) fn size(&self, limit: usize, now: Instant) -> usize {
        self.target
            .filter(|_| self.history[self.round].fresh(now))
            .unwrap_or(limit)
    }

    pub(super) fn delivered(
        &mut self,
        n: usize,
        slots: usize,
        limit: usize,
        sent: Instant,
        now: Instant,
    ) {
        let elapsed = now.saturating_duration_since(sent).as_nanos();
        if n == 0 || elapsed == 0 {
            return;
        }
        let (at, base) = self.base.get_or_insert((now, elapsed));
        if elapsed <= *base || now.saturating_duration_since(*at) > MIN_RTT_WINDOW {
            *at = now;
            *base = elapsed;
        }
        if n != self.size(limit, now) {
            return;
        }
        let cold = !self.history[self.round].fresh(now);
        if cold {
            self.reduction = None;
        }
        if self.round_end.is_none_or(|end| sent >= end) {
            self.round_end = Some(now);
            self.round = (self.round + 1) % self.history.len();
            self.history[self.round] = Sample::default();
        }
        let mut peak = Sample {
            at: Some(now),
            bytes: n,
            elapsed,
            spread: self.history[self.round].spread,
        };
        if peak.faster(self.history[self.round]) {
            self.history[self.round] = peak;
        }
        let (mut fast, mut slow, mut spread) = (elapsed, elapsed, 0);
        for &s in &self.history {
            if !s.fresh(now) {
                continue;
            }
            if s.faster(peak) {
                peak = s;
            }
            spread = spread.max(s.spread);
            if s.bytes == n {
                fast = fast.min(s.elapsed);
                slow = slow.max(s.elapsed);
            }
        }
        // After the old flight drains the intercept of t = d + n/r
        // separates a longer route from a drop in serialization rate.
        if let Some((before, turnaround, changed)) = &mut self.reduction
            && *before > n
            && sent >= *changed.get_or_insert(now)
        {
            let d = fast.saturating_sub(
                turnaround.saturating_sub(fast) * n as u128 / (*before - n) as u128,
            );
            if self.base.is_none_or(|(_, base)| d > base) {
                self.base = Some((now, d));
            }
            self.reduction = None;
        }
        if slow > elapsed {
            self.history[self.round].spread = slow - elapsed;
            spread = spread.max(slow - elapsed);
        }
        let delay = self.base.map_or(elapsed, |(_, base)| base) + spread;
        let (gain, divisor, floor) = if slots == 1 {
            (10, 1, (self.largest_write.min(64 << 10) * 2).max(32 << 10))
        } else {
            (slots, slots - 1, self.largest_write.div_ceil(slots))
        };
        let predicted = (peak.bytes as u128 * delay)
            .saturating_mul(gain as u128)
            .div_ceil(peak.elapsed * divisor as u128);
        let mut target = usize::try_from(predicted)
            .unwrap_or(limit)
            .max(floor)
            .min(limit);
        if slots > 1 && target > n && spread == 0 {
            target = target.max(n.saturating_mul(2)).min(limit);
        }
        if target != n
            && let Some((_, _, changed)) = &mut self.reduction
        {
            *changed = None;
        }
        if target < n && self.reduction.is_none() && !cold {
            self.reduction = Some((n, slow, None));
        }
        self.target = Some(target);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange::ExchangeOptions;
    use std::time::Duration;

    #[derive(Clone, Copy)]
    struct Flight {
        sent: Instant,
        ack: Instant,
        n: usize,
        retry: bool,
    }

    struct Link {
        sizing: Sizing,
        slots: Vec<Flight>,
        now: Instant,
        busy_until: Instant,
        last: Instant,
        down: bool,
        limit: usize,
        seed: u32,
        fixed: bool,
    }

    impl Link {
        fn new(k: usize, floor: usize, ms: u64, down: bool, seed: u32) -> Self {
            let limit = ExchangeOptions::new().up_piece_size();
            let mut sizing = Sizing {
                largest_write: floor / 2,
                ..Sizing::default()
            };
            let sent = Instant::now();
            let now = sent + Duration::from_millis(ms);
            sizing.delivered(1, k, limit, sent, now);
            Self {
                sizing,
                slots: vec![
                    Flight {
                        sent,
                        ack: sent,
                        n: 0,
                        retry: false
                    };
                    k
                ],
                now,
                busy_until: now,
                last: now,
                down,
                limit,
                seed,
                fixed: false,
            }
        }

        fn send(&mut self, ms: u64, mb: u64, varied: bool) -> usize {
            let k = self.slots.len();
            let slot = self.slots.iter_mut().min_by_key(|s| s.ack).unwrap();
            if slot.n > 0 {
                self.now = slot.ack;
                if !self.fixed && !slot.retry {
                    self.sizing
                        .delivered(slot.n, k, self.limit, slot.sent, self.now);
                }
            }
            let n = self.sizing.size(self.limit, self.now);
            self.seed = self
                .seed
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            let mut delay = ms * 1_000_000;
            if varied {
                delay += 3 * delay * u64::from(self.seed >> 16) / 65536;
            }
            let serial = Duration::from_nanos(n as u64 * 8000 / mb);
            self.busy_until = self.busy_until.max(self.now) + serial;
            let retry = varied && self.seed.is_multiple_of(100);
            let d = Duration::from_nanos(delay);
            let mut ack = self.busy_until + d;
            if retry {
                ack += d + serial;
            }
            if self.down {
                ack = ack.max(self.last);
            }
            self.last = ack;
            *slot = Flight {
                sent: self.now,
                ack,
                n,
                retry,
            };
            n
        }

        fn run(&mut self, count: usize, ms: u64, mb: u64, varied: bool) {
            for _ in 0..count {
                self.send(ms, mb, varied);
            }
        }

        fn measure(&mut self, ms: u64, mb: u64, varied: bool) -> (u128, usize, Duration) {
            self.send(ms, mb, varied);
            let start = self.now;
            let mut ahead = self.sizing.largest_write;
            let mut wait = Duration::ZERO;
            let mut total = 0;
            for _ in 0..512 {
                let busy = self.busy_until;
                let n = self.send(ms, mb, varied);
                total += n;
                if wait.is_zero() && ahead < n {
                    wait =
                        busy.max(self.now) - start + Duration::from_nanos(ahead as u64 * 8000 / mb);
                }
                ahead = ahead.saturating_sub(n);
            }
            (
                total as u128 * 8_000_000_000 / (self.now - start).as_nanos(),
                total / 512,
                wait,
            )
        }

        fn ceiling(&self, ms: u64, mb: u64) -> u128 {
            let bits = self.limit as u128 * 8000;
            let ns = u128::from(ms) * 1_000_000 + bits / u128::from(mb);
            (self.slots.len() as u128 * bits * 1_000_000 / ns).min(u128::from(mb) * 1_000_000)
        }
    }

    #[test]
    fn slot_rate_and_priority() {
        for floor in [32768, 131_072] {
            for ms in [1, 20, 100, 300] {
                for mb in [10, 100, 1000] {
                    for k in [1, 2, 4] {
                        for down in [false, true] {
                            let mut l = Link::new(k, floor, ms, down, 1);
                            l.run(256, ms, 10, false);
                            l.run(64 * k, ms, mb, false);
                            let (rate, n, wait) = l.measure(ms, mb, false);
                            let bdp = usize::try_from(ms * mb * 125).unwrap();
                            let bound = if k == 1 {
                                floor.max(9 * bdp)
                            } else {
                                (floor / 2 / k).max(bdp.div_ceil(k - 1))
                            }
                            .min(l.limit);
                            assert!(
                                rate * 10 >= 9 * l.ceiling(ms, mb) && n <= bound + 1,
                                "{floor} {ms} {mb} {k} {down} {rate} {n} {bound}"
                            );
                            // In steady state each dispatch advances one slot phase.
                            let mut worst = wait;
                            let mut sum = wait;
                            for _ in 1..k {
                                let other = l.measure(ms, mb, false).2;
                                worst = worst.max(other);
                                sum += other;
                            }
                            let cycle = (k * (k * bound).saturating_sub(bdp)).max(bdp + bound);
                            assert!(
                                sum <= Duration::from_nanos(
                                    (cycle + k * (floor / 2 + k)) as u64 * 8000 / mb
                                ),
                                "{floor} {ms} {mb} {k} {down} {sum:?}"
                            );
                            let gap = (k * bound)
                                .saturating_sub(bdp)
                                .max((bdp + 2 * bound).saturating_sub(k * bound));
                            assert!(
                                !wait.is_zero()
                                    && worst
                                        <= Duration::from_nanos(
                                            (gap + floor / 2 + k) as u64 * 8000 / mb
                                        ),
                                "{floor} {ms} {mb} {k} {down} {worst:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn changing_paths_and_retries() {
        for k in [1, 2, 4] {
            for down in [true, false] {
                for seed in [1, 42, 1234] {
                    for [old_ms, old_mb, ms, mb] in [
                        [20, 1000, 200, 1000],
                        [200, 1000, 20, 1000],
                        [20, 1000, 20, 10],
                        [20, 10, 20, 1000],
                        [20, 10, 200, 10],
                        [200, 10, 20, 10],
                        [20, 100, 200, 100],
                        [200, 100, 20, 100],
                    ] {
                        let mut l = Link::new(k, 32768, old_ms, down, seed);
                        l.run(40 * k, old_ms, old_mb, false);
                        l.run((RATE_ROUNDS + 2) * k, ms, mb, false);
                        if old_mb > mb {
                            assert!(
                                l.sizing.size(l.limit, l.now) * k
                                    <= usize::try_from(10 * ms * mb * 125).unwrap()
                            );
                        }
                        l.run((30 - RATE_ROUNDS) * k, ms, mb, false);
                        let (rate, _, _) = l.measure(ms, mb, false);
                        assert!(
                            rate * 10 >= 9 * l.ceiling(ms, mb),
                            "{k} {down} {old_ms} {old_mb} {ms} {mb} {rate}"
                        );
                        let mut reference = Link::new(k, 32768, ms, down, l.seed);
                        reference.fixed = true;
                        l.run(32 * k, ms, mb, true);
                        reference.run(32 * k, ms, mb, true);
                        let actual = l.measure(ms, mb, true).0;
                        let full = reference.measure(ms, mb, true).0;
                        assert!(
                            actual * 10 >= 9 * full,
                            "{seed} {k} {down} {ms} {mb} {actual} {full}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn restart_after_idle_and_small_writes() {
        for k in [1, 2, 4] {
            for down in [false, true] {
                let mut l = Link::new(k, 32768, 20, down, 42);
                l.run(40 * k, 20, 10, false);
                l.now = l.busy_until + MIN_RTT_WINDOW + Duration::from_secs(1);
                l.slots.iter_mut().for_each(|s| s.n = 0);
                assert_eq!(l.sizing.size(l.limit, l.now), l.limit);
                for _ in 0..64 {
                    let sent = l.now;
                    l.now += Duration::from_millis(1);
                    l.sizing.delivered(1, k, l.limit, sent, l.now);
                }
                assert_eq!(l.sizing.size(l.limit, l.now), l.limit);
                l.run(32 * k, 1, 1000, false);
                assert!(l.measure(1, 1000, false).0 * 10 >= 9 * l.ceiling(1, 1000));
            }
        }
    }
}
