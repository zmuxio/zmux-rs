//! Measure full pieces at a fixed size, briefly varying size to separate
//! fixed delay from service time. Retries supply no timing information.

use std::time::Instant;
use zmux::__private::session::RATE_WINDOW;

const WINDOW: usize = 5;

#[derive(Default, Clone, Copy)]
struct Sample {
    elapsed: i64,
    backlog: i64,
}

#[derive(Default)]
struct Samples {
    data: [Sample; WINDOW],
    len: usize,
}

impl Samples {
    fn push(&mut self, x: Sample) {
        if self.len == WINDOW {
            self.data.rotate_left(1);
        } else {
            self.len += 1;
        }
        self.data[self.len - 1] = x;
    }

    fn values(&self) -> &[Sample] {
        &self.data[..self.len]
    }

    fn band(&self) -> (i64, i64, i64) {
        let mut times = self.data.map(|x| x.elapsed);
        times[..self.len].sort_unstable();
        (times[0], times[self.len / 2], times[self.len - 1])
    }

    // Allow one median absolute deviation from the fitted service time.
    fn matches(&self, base: i64, serial: i64) -> bool {
        let mut gaps: [i64; 3] = std::array::from_fn(|i| {
            let x = self.data[i];
            x.elapsed - base.max(x.backlog)
        });
        gaps.sort_unstable();
        let [a, b, c] = gaps;
        serial.abs_diff(b) <= b.abs_diff(a).min(c.abs_diff(b))
    }
}

struct Trial {
    short: usize,
    long: usize,
    small: Samples,
}

#[derive(Default)]
pub(super) struct Sizing {
    writes: [usize; 8],
    write: usize,
    slots: usize,
    target: usize,
    full: Option<Instant>,
    last: Option<Instant>,
    start: Option<Instant>,
    drained: Option<Instant>,
    base: i64,
    cost: f64, // Nanoseconds per byte.
    reference: i64,
    shift: usize,
    quiet: usize,
    recent: Samples,
    trial: Option<Trial>,
}

fn nanos(now: Instant, sent: Instant) -> i64 {
    i64::try_from(now.saturating_duration_since(sent).as_nanos()).unwrap_or(i64::MAX)
}

#[expect(
    clippy::cast_precision_loss,
    reason = "Timing fits use fractional nanoseconds per byte"
)]
fn number(n: i64) -> f64 {
    n as f64
}

fn count(n: usize) -> f64 {
    number(i64::try_from(n).unwrap_or(i64::MAX))
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "Truncate fractional nanoseconds after fitting"
)]
fn whole(n: f64) -> i64 {
    n as i64
}

impl Trial {
    fn fit(&self, large: &Samples, single: bool) -> (i64, f64) {
        let mut slopes = [0.; WINDOW * WINDOW];
        let mut len = 0;
        let (fast, median, _) = self.small.band();
        for u in self.small.values().iter().filter(|x| x.backlog < fast) {
            for v in large.values() {
                let slope = number(v.elapsed - u.elapsed) / count(self.long - self.short);
                let delay = number(u.elapsed) - slope * count(self.short);
                // Queued pieces reveal only the completion gap.
                slopes[len] = if delay <= number(u.backlog.max(v.backlog)) {
                    number(v.elapsed - v.backlog) / count(self.long)
                } else {
                    slope
                };
                len += 1;
            }
        }
        slopes[..len].sort_unstable_by(f64::total_cmp);
        let cost = slopes[len / 2];
        let t = if single { median } else { fast };
        let base = whole((number(t) - cost * count(self.short)).round());
        if self
            .small
            .values()
            .iter()
            .any(|x| x.elapsed == t && x.backlog < base)
        {
            (base, cost)
        } else {
            (0, cost)
        }
    }
}

impl Sizing {
    // Upper quartile of nonempty writes, including a partially filled window.
    pub(super) fn offered(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        self.writes.rotate_left(1);
        self.writes[self.writes.len() - 1] = n;
        let mut sorted = self.writes;
        sorted.sort_unstable();
        let used = sorted.len() - sorted.partition_point(|&v| v == 0);
        self.write = sorted[sorted.len() - 1 - used / 4];
    }

    fn cold(&self, at: Instant) -> bool {
        self.full
            .is_none_or(|t| at.saturating_duration_since(t) > RATE_WINDOW)
    }

    pub(super) fn size(&self, limit: usize, now: Instant) -> usize {
        if self.cold(now) { limit } else { self.target }
    }

    fn floor(&self) -> usize {
        if self.slots == 1 {
            (2 * self.write.min(64 << 10)).max(32 << 10)
        } else {
            self.write.max(1).div_ceil(self.slots)
        }
    }

    fn bulk(&self, limit: usize) -> usize {
        if self.cost <= 0. {
            return limit;
        }
        let bdp = number(self.base) / self.cost;
        // Leave at most a tenth of a single slot idle. Parallel slots share the delay.
        let n = if self.slots == 1 {
            9. * bdp
        } else {
            bdp / count(self.slots - 1)
        };
        usize::try_from(whole(n.ceil()))
            .unwrap_or(limit)
            .max(self.floor())
            .min(limit)
    }

    pub(super) fn partial(&mut self, sent: Instant, now: Instant) {
        let t = nanos(now, sent);
        if t > 0 && self.start.is_none_or(|start| sent >= start) {
            self.last = Some(now);
            if self.base == 0 || t < self.base {
                self.base = t;
            }
        }
    }

    fn reset(&mut self, target: usize, now: Instant) {
        self.target = target;
        self.start = Some(now);
        self.drained = None;
        self.recent.len = 0;
        self.reference = 0;
        self.shift = 0;
        self.trial = None;
    }

    pub(super) fn delivered(
        &mut self,
        n: usize,
        slots: usize,
        limit: usize,
        sent: Instant,
        now: Instant,
    ) {
        let elapsed = nanos(now, sent);
        if elapsed == 0 || n == 0 {
            return;
        }
        let cold = self.cold(sent);
        if cold && n != limit {
            self.partial(sent, now);
            return;
        }
        let x = Sample {
            elapsed,
            backlog: self.last.map_or(0, |at| nanos(at, sent)),
        };
        self.last = Some(now);
        self.full = Some(now);
        if self.start.is_some_and(|start| sent < start) {
            self.older(x, limit, now);
        } else if cold || slots != self.slots {
            self.slots = slots;
            self.quiet = 0;
            if cold {
                self.cost = if self.base > 0 && elapsed > self.base {
                    number(elapsed - self.base) / count(n)
                } else {
                    0.
                };
            }
            self.reset(self.bulk(limit), now);
            if self.cost == 0. {
                self.begin(limit, now);
            }
        } else if self.trial.is_some() {
            self.measure(n, x, limit, now);
        } else if n == self.target {
            self.observe(x, limit, sent, now);
        }
    }

    fn older(&mut self, x: Sample, limit: usize, now: Instant) {
        if let Some(trial) = &mut self.trial {
            // Bound the short flight while older requests return.
            if self.target == trial.short && x.backlog < x.elapsed {
                self.recent.push(x);
                if self.recent.len == WINDOW {
                    self.target = limit;
                    trial.long = limit;
                }
            }
        } else if self.drained.is_some() {
            self.drained = Some(now);
            self.reference = 0;
            self.recent.len = 0;
        }
    }

    fn observe(&mut self, x: Sample, limit: usize, sent: Instant, now: Instant) {
        let t = x.elapsed;
        let serial = whole(self.cost * count(self.target));
        if self.base == 0
            && self.cost > 0.
            && self.reference == 0
            && self.quiet == 0
            && t - serial > x.backlog
        {
            self.base = t - serial;
            self.reset(self.bulk(limit), now);
            return;
        }
        if t == x.backlog {
            return;
        } // Same cumulative acknowledgement.
        if self.slots > 1 && sent < *self.drained.get_or_insert(now) {
            if t < self.base && self.quiet == 0 {
                self.shift += 1;
                if self.shift >= 2 {
                    self.begin(limit, now);
                }
            }
            return;
        }
        self.recent.push(x);
        let [.., prev, last, _] = self.recent.values() else {
            return;
        };
        let (lo, mid, hi) = self.recent.band();
        if self.reference == 0 {
            self.reference = mid;
            if self.quiet == 0 && self.cost > 0. && !self.recent.matches(self.base, serial) {
                self.begin(limit, now);
                return;
            }
        }
        let r = self.reference;
        if self.quiet > 0 {
            self.recheck(t, lo, mid, hi, limit, now);
        } else if (last.elapsed != r && t != r) || t.max(prev.elapsed) < r {
            self.begin(limit, now);
        } else if hi > r
            && t <= r
            && self
                .recent
                .values()
                .iter()
                .any(|u| u.elapsed != self.base.max(u.backlog).saturating_add(serial))
        {
            self.hold(limit, now);
        } else {
            let next = self.bulk(limit);
            if next != self.target {
                self.reset(next, now);
            }
        }
    }

    fn wait_count(&self) -> usize {
        self.slots.max(WINDOW).saturating_mul(24)
    }

    fn hold(&mut self, limit: usize, now: Instant) {
        self.quiet = self.wait_count();
        self.reset(limit, now);
    }

    // Retry after sustained drift or when timing spread costs at most one write.
    fn recheck(&mut self, t: i64, lo: i64, mid: i64, hi: i64, limit: usize, now: Instant) {
        if t / 2 > self.reference || t < self.reference / 2 {
            self.shift += 1;
        } else {
            self.shift = 0;
        }
        let throughput = count(self.slots) * count(self.target) / number(mid);
        if number(hi - lo) * throughput > count(self.write) {
            self.quiet = self.wait_count();
        } else {
            self.quiet -= 1;
        }
        if self.quiet == 0 || self.shift >= 2 * WINDOW {
            self.quiet = 0;
            self.cost = 0.;
            self.reference = 0;
            self.begin(limit, now);
        }
    }

    fn begin(&mut self, limit: usize, now: Instant) {
        if limit < 2 {
            return;
        }
        let mut long = self.target;
        let mut short = if self.slots > 1 && self.reference > 0 && self.write > self.slots {
            long.min(self.floor())
        } else {
            self.floor().max(long / 2)
        };
        if short > long / 2 && long <= limit / 2 {
            short = short.min(long);
            long *= 2;
        }
        short = short.min(long / 2);
        self.reset(short, now);
        self.trial = Some(Trial {
            short,
            long,
            small: Samples::default(),
        });
    }

    #[expect(
        clippy::float_cmp,
        reason = "Identical fits distinguish stable service from timing noise"
    )]
    fn measure(&mut self, n: usize, x: Sample, limit: usize, now: Instant) {
        let Some(trial) = &mut self.trial else { return };
        if n == trial.short {
            if trial.small.len == 0 {
                self.recent.len = 0;
            }
            trial.small.push(x);
            if self.slots > 1 || trial.small.len >= 3 {
                self.target = trial.long;
            }
            return;
        }
        if n != trial.long {
            return;
        }
        if trial.small.len == 0 {
            self.target = trial.short;
            return;
        }
        self.recent.push(x);
        if self.recent.len < 3 {
            return;
        }
        let (base, cost) = trial.fit(&self.recent, self.slots == 1);
        if cost <= 0. {
            self.hold(limit, now);
            return;
        }
        let unchanged = base != 0 && base == self.base && cost == self.cost;
        let similar = cost != self.cost && (cost - self.cost).abs() < cost.min(self.cost);
        self.base = base;
        self.cost = cost;
        if unchanged || similar {
            self.hold(limit, now);
        } else {
            self.reset(self.bulk(limit), now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange::ExchangeOptions;
    use std::time::Duration;
    use zmux::__private::session::RATE_ROUNDS;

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
        noise: Option<Instant>,
        reordered: usize,
    }

    impl Link {
        fn new(k: usize, floor: usize, ms: u64, down: bool, seed: u32) -> Self {
            let limit = ExchangeOptions::new().up_piece_size();
            let mut sizing = Sizing::default();
            sizing.offered(floor / 2);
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
                noise: None,
                reordered: 0,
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
            let mut serial = n as u64 * 8000 / mb;
            let wire = self.busy_until.max(self.now);
            if let Some(epoch) = self.noise {
                let rtt = delay;
                let jitter =
                    i64::try_from(delay).unwrap() * 20 * (i64::from(self.seed >> 16) - 32768)
                        / (100 * 32768);
                delay = delay.checked_add_signed(jitter).unwrap();
                if (self.seed & 65535) * 100 < 5 * 65536 {
                    delay *= 2 + u64::from(self.seed & 3);
                }
                if self.seed & 0x1c == 0 {
                    delay += rtt;
                }
                serial = service(u64::try_from((wire - epoch).as_nanos()).unwrap(), serial);
            }
            let serial = Duration::from_nanos(serial);
            self.busy_until = wire + serial;
            let retry = varied && self.seed.is_multiple_of(100);
            let d = Duration::from_nanos(delay);
            let mut ack = self.busy_until + d;
            if retry {
                ack += d + serial;
            }
            self.reordered += usize::from(ack < self.last);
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
            let mut ahead = self.sizing.write;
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
                let target = l.sizing.target;
                assert!(target < l.limit);
                l.now = l.sizing.full.unwrap() + Duration::from_secs(10);
                l.sizing
                    .partial(l.now.checked_sub(Duration::from_millis(1)).unwrap(), l.now);
                assert_eq!(l.sizing.size(l.limit, l.now), target);
                l.now += Duration::from_nanos(1);
                l.slots.iter_mut().for_each(|s| s.n = 0);
                assert_eq!(l.sizing.size(l.limit, l.now), l.limit);
                for _ in 0..64 {
                    let sent = l.now;
                    l.now += Duration::from_millis(1);
                    l.sizing.partial(sent, l.now);
                }
                assert_eq!(l.sizing.size(l.limit, l.now), l.limit);
                assert_eq!(l.sizing.base, 1_000_000);
                l.run(32 * k, 1, 1000, false);
                assert!(l.measure(1, 1000, false).0 * 10 >= 9 * l.ceiling(1, 1000));
            }
        }
    }

    #[test]
    fn small_writes_only_bound_delay() {
        let mut sizing = Sizing::default();
        let mut now = Instant::now();
        for _ in 0..128 {
            sizing.offered(1);
            let sent = now;
            now += Duration::from_millis(100);
            sizing.partial(sent, now);
            assert_eq!(sizing.size(65536, now), 65536);
        }
        assert_eq!(sizing.base, 100_000_000);
        assert!(sizing.full.is_none());
    }

    #[test]
    fn slots_and_write_sizes_can_shrink_and_grow() {
        for down in [false, true] {
            let mut l = Link::new(4, 32768, 100, down, 42);
            for (k, want) in [(4, 416_667), (1, l.limit), (4, 416_667)] {
                l.now = l.last;
                l.slots = vec![
                    Flight {
                        sent: l.now,
                        ack: l.now,
                        n: 0,
                        retry: false
                    };
                    k
                ];
                l.run(k + 16, 100, 100, false);
                assert_eq!(l.sizing.target, want);
            }
            for n in [256 << 10, 16 << 10, 256 << 10] {
                for _ in 0..8 {
                    l.sizing.offered(n);
                }
                l.run(32, 1, 1, false);
                assert_eq!(l.sizing.target, n / 4);
            }
            for _ in 0..8 {
                l.sizing.offered(16 << 10);
                l.sizing.offered(256 << 10);
                assert_eq!(l.sizing.write, 256 << 10);
            }
        }
    }

    // Competing traffic changes its share once per virtual second.
    fn service(mut at: u64, mut work: u64) -> u64 {
        let start = at;
        while work > 0 {
            let second = u32::try_from(at / 1_000_000_000).unwrap();
            let x = (second + 42).wrapping_mul(2_654_435_761);
            let share = 65536 + u64::from((x ^ (x >> 16)).wrapping_mul(2_246_822_519) >> 16);
            let left = 1_000_000_000 - at % 1_000_000_000;
            let done = left * share / 131_072;
            if done >= work {
                return at - start + (work * 131_072).div_ceil(share);
            }
            work -= done;
            at += left;
        }
        at - start
    }

    #[test]
    fn noisy_link_then_quiet() {
        // 20% jitter, 5% long tail, extra delayed replies and competition.
        for (down, k, wire_ns, reordered) in [
            (false, 1, 74_288_588_443, 0),
            (false, 4, 22_639_683_865, 324),
            (true, 4, 28_142_805_331, 513),
            (false, 16, 20_851_474_102, 326),
            (true, 16, 20_881_804_875, 723),
        ] {
            let mut l = Link::new(k, 32768, 20, down, 42);
            l.noise = Some(l.now);
            l.run(512, 20, 1000, false);
            let start = l.busy_until;
            l.noise = Some(start);
            l.reordered = 0;
            for _ in 0..2048 {
                assert_eq!(l.send(20, 1000, false), l.limit);
                assert!(l.sizing.trial.is_none());
            }
            assert_eq!(l.busy_until - start, Duration::from_nanos(wire_ns));
            assert_eq!(l.reordered, reordered);
            l.noise = None;
            l.run(256, 20, 100, false);
            if k == 4 {
                assert_eq!(l.sizing.target, 83_334);
            }
        }
    }

    #[test]
    fn reference_paths() {
        // After k + 16 dispatches, record target, then mean bytes and bps over 512 pieces.
        let paths = [
            (20, 10, false),
            (100, 100, false),
            (20, 1000, true),
            (1, 10, false),
        ];
        for (down, k, expected) in [
            (
                false,
                1,
                [
                    (225_000, 225_000, 9_000_000),
                    (999_918, 999_918, 44_442_419),
                    (999_918, 999_918, 136_630_051),
                    (32_768, 32_768, 9_632_547),
                ],
            ),
            (
                false,
                4,
                [
                    (8_334, 8_334, 10_000_000),
                    (416_667, 416_667, 100_000_000),
                    (999_918, 999_918, 525_997_291),
                    (999_918, 7_985, 5_065_353),
                ],
            ),
            (
                false,
                16,
                [
                    (1_667, 1_667, 10_000_000),
                    (999_918, 95_865, 83_407_766),
                    (999_918, 932_626, 991_046_602),
                    (999_918, 995_035, 10_049_309),
                ],
            ),
            (
                true,
                1,
                [
                    (225_000, 225_000, 9_000_000),
                    (999_918, 999_918, 44_442_419),
                    (999_918, 999_918, 136_630_051),
                    (32_768, 32_768, 9_632_547),
                ],
            ),
            (
                true,
                4,
                [
                    (8_334, 8_334, 10_000_000),
                    (416_667, 416_667, 100_000_000),
                    (999_918, 996_012, 463_014_932),
                    (999_918, 7_985, 5_065_353),
                ],
            ),
            (
                true,
                16,
                [
                    (1_667, 1_667, 10_000_000),
                    (999_918, 95_865, 83_407_766),
                    (1_024, 990_163, 1_012_806_218),
                    (999_918, 995_035, 10_049_309),
                ],
            ),
        ] {
            let mut l = Link::new(k, 32768, 20, down, 42);
            for ((ms, mb, varied), want) in paths.into_iter().zip(expected) {
                l.run(k + 16, ms, mb, varied);
                let target = l.sizing.size(l.limit, l.now);
                let (rate, mean, _) = l.measure(ms, mb, varied);
                assert_eq!(
                    (target, mean, rate),
                    want,
                    "down={down} k={k} ms={ms} mb={mb}"
                );
            }
            if k == 4 {
                assert_eq!(l.measure(1, 10, false).0, 10_000_000);
            }
        }
    }
}
