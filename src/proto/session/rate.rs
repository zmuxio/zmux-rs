//! The delivery rate of an outbound pipe: a maximum over the last rounds of
//! its path, and what the deliveries behind it have proven.

use std::time::{Duration, Instant};

use super::estimator::RATE_WINDOW;
use super::service::PACKET;
use crate::util::{f64_of, saturating_deadline, u64_sat};

/// How many round trips of the path a sample counts for.
pub const RATE_ROUNDS: usize = 10;
/// `R_p` before the first sample, in bytes per second.
pub(super) const INITIAL_RATE: f64 = 1e6;
/// Growth by less is no growth: two services within it are the same one.
pub(super) const FULL_GROWTH: f64 = 1.25;

/// The time `n` bytes take at `rate`.
pub(super) fn time_at(n: u64, rate: f64) -> Duration {
    Duration::try_from_secs_f64(f64_of(n) / rate.max(1.0)).unwrap_or(Duration::MAX)
}

/// The bytes that `rate` serves in `time`.
pub(super) fn served(rate: f64, time: Duration) -> u64 {
    u64_sat(rate * time.as_secs_f64())
}

/// The bytes per second of `n` bytes in `time`.
pub(super) fn per_second(n: u64, time: Duration) -> f64 {
    f64_of(n) / time.max(Duration::from_nanos(1)).as_secs_f64()
}

/// How long a reading stands for the path: as long as it has held so far,
/// and at least until its own size could be confirmed again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Validity {
    pub(super) changed: Instant,
    pub(super) at: Instant,
    pub(super) expires: Instant,
}

impl Validity {
    /// A reading first taken at `now`, due again within `term`.
    pub(super) fn new(now: Instant, term: Duration) -> Self {
        Self {
            changed: now,
            at: now,
            expires: saturating_deadline(now, term),
        }
    }

    pub(super) fn holds(&self, now: Instant) -> bool {
        now < self.expires
    }

    /// How long the value has held.
    pub(super) fn stable(&self) -> Duration {
        self.at.saturating_duration_since(self.changed)
    }

    pub(super) fn renew(&mut self, now: Instant, term: Duration) {
        self.at = now;
        let until = saturating_deadline(now, term.max(self.stable()));
        self.expires = self.expires.max(until);
    }

    /// Takes a reading that the path has shown since `since`.
    pub(super) fn adopt(&mut self, now: Instant, since: Instant, term: Duration) {
        if self.changed != since {
            self.changed = since;
            self.expires = now;
        }
        self.renew(now, term);
    }

    /// [`Self::adopt`] for a reading that may be the first.
    pub(super) fn adopt_in(slot: &mut Option<Self>, now: Instant, since: Instant, term: Duration) {
        slot.get_or_insert(Self {
            changed: since,
            at: now,
            expires: now,
        })
        .adopt(now, since, term);
    }
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    rate: f64,
    turn: u64,
}

/// A delivery that bounds the service from below.
#[derive(Debug, Clone, Copy)]
struct Lower {
    rate: f64,
    bytes: u64,
    valid: Validity,
}

/// What deliveries have shown about a path, in bytes per second. Only a
/// bottleneck sample makes it known. A delivery alone sets `low`, and `high`
/// is infinite while nothing bounds the path from above.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct ServiceReading {
    pub(super) known: bool,
    pub(super) rate: f64,
    pub(super) low: f64,
    pub(super) high: f64,
    /// The bytes behind the reading.
    pub(super) bytes: u64,
    /// When it was last confirmed, how long it stands and since when it has
    /// been so.
    pub(super) valid: Option<Validity>,
    /// When the first byte of the last slowdown left.
    pub(super) lowered: Option<Instant>,
}

impl ServiceReading {
    pub(super) const UNKNOWN: Self = Self {
        known: false,
        rate: 0.0,
        low: 0.0,
        high: f64::INFINITY,
        bytes: 0,
        valid: None,
        lowered: None,
    };
}

/// `R_p` of an outbound pipe.
///
/// The window ages by turns, each a round trip without the pipe's own queue.
/// A slower path stretches the real round trips by the queue that the old
/// rate builds, and ten of those would keep the old rate for seconds. Only
/// bottleneck samples move the turns on.
#[derive(Debug, Clone)]
pub(super) struct Rate {
    /// Per turn its largest sample, which alone can be the maximum.
    samples: Vec<Sample>,
    /// Their maximum, kept when the last of them expires.
    peak: Option<f64>,
    /// The limiter's bound `R_lo`, and when a probe set it.
    limit: Option<(f64, Instant)>,
    turn: u64,
    /// The time spent within the turn.
    spent: Duration,
    last: Option<Instant>,
    /// A bottleneck sample gave the rate.
    measured: bool,
    /// How long the service has held.
    slope: Option<Validity>,
    bytes: u64,
    lower: Option<Lower>,
    lowered: Option<Instant>,
}

impl Rate {
    /// One maximum per turn of the window and the present one. A geometric
    /// resize can overlap the previous allocation.
    pub(super) const COST: usize = 3 * (RATE_ROUNDS + 2) * size_of::<Sample>();

    pub(super) fn new() -> Self {
        Self {
            samples: Vec::new(),
            peak: None,
            limit: None,
            turn: 0,
            spent: Duration::ZERO,
            last: None,
            measured: false,
            slope: None,
            bytes: 0,
            lower: None,
            lowered: None,
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.samples.capacity() * size_of::<Sample>()
    }

    pub(super) fn release_idle(&mut self) {
        self.samples.shrink_to_fit();
    }

    /// `R_p`: the initial rate before any sample, never above the limiter's
    /// bound.
    pub(super) fn value(&self) -> f64 {
        let peak = self.peak.unwrap_or(INITIAL_RATE);
        self.limit.map_or(peak, |(limit, _)| peak.min(limit))
    }

    /// `R_p` once a sample gave it.
    pub(super) fn proven(&self) -> Option<f64> {
        self.peak.map(|_| self.value())
    }

    pub(super) fn measured(&self) -> Option<&Validity> {
        self.slope.as_ref().filter(|_| self.measured)
    }

    pub(super) fn fresh(&self, now: Instant) -> bool {
        self.measured().is_some_and(|v| v.holds(now))
    }

    /// How long the service has held.
    pub(super) fn stable(&self) -> Duration {
        self.slope.as_ref().map_or(Duration::ZERO, Validity::stable)
    }

    pub(super) fn limit(&self) -> Option<f64> {
        self.limit.map(|(limit, _)| limit)
    }

    /// Bounds the rate by what a probe at `now` showed.
    pub(super) fn set_limit(&mut self, limit: f64, now: Instant) {
        self.limit = Some((limit, now));
    }

    /// The path recovered: the bound follows it, as old as it was.
    pub(super) fn raise_limit(&mut self, to: f64) {
        if let Some((limit, _)) = &mut self.limit {
            *limit = limit.max(to);
        }
    }

    /// Ends a bound that the samples no longer exceed, or that no probe set
    /// again for `life`.
    pub(super) fn lapse_limit(&mut self, now: Instant, life: Duration) {
        if let Some((limit, at)) = self.limit
            && (self.peak.is_none_or(|peak| peak <= limit)
                || now.saturating_duration_since(at) >= life)
        {
            self.limit = None;
        }
    }

    /// The next sample decides.
    pub(super) fn forget_samples(&mut self) {
        self.samples.clear();
    }

    /// The range of the best samples of the turns in the window.
    fn span(&self) -> (f64, f64) {
        let high = self.value();
        let low = self.samples.iter().fold(high, |low, s| low.min(s.rate));
        (low, high)
    }

    /// Counts the time that bottleneck samples were in flight, and no other:
    /// a pause or a flow short of data must not push good readings out. A
    /// longer gap within one flight is an interruption of the path, and is one
    /// turn.
    fn age(&mut self, sent: Instant, now: Instant, turn: Duration) {
        let mut d = now.saturating_duration_since(self.last.map_or(sent, |last| last.max(sent)));
        if self.last.is_some_and(|last| sent < last) {
            d = d.min(turn);
        }
        self.spent += d;
        self.last = Some(now);
        if !turn.is_zero() && self.spent >= turn {
            let (total, turn) = (self.spent.as_nanos(), turn.as_nanos());
            self.turn = self
                .turn
                .saturating_add(u64::try_from(total / turn).unwrap_or(u64::MAX));
            self.spent = Duration::from_nanos(u64::try_from(total % turn).unwrap_or(u64::MAX));
        }
    }

    fn expire(&mut self) {
        let turn = self.turn;
        self.samples
            .retain(|s| s.turn.saturating_add(RATE_ROUNDS as u64) >= turn);
        if let Some(peak) = self.samples.iter().map(|s| s.rate).reduce(f64::max) {
            self.peak = Some(peak);
        }
    }

    /// Drops the samples above `high`, which a busy path did not reach. The
    /// wider the error of the measurement, the more of them stand.
    pub(super) fn refute(&mut self, high: f64) {
        self.samples.retain(|s| s.rate <= high);
    }

    /// Takes a sample of `n` bytes, the newest of them `sent` then. `turn` is
    /// the round trip the window ages by, `term` how soon a next delivery can
    /// confirm one of `n` bytes at the rate. Whether it is a bottleneck sample.
    pub(super) fn sample(
        &mut self,
        rate: f64,
        n: u64,
        (sent, now): (Instant, Instant),
        bottleneck: bool,
        turn: Duration,
        term: Duration,
    ) -> bool {
        if !bottleneck && rate <= self.value() {
            return false;
        }
        if bottleneck {
            self.age(sent, now, turn);
        }
        self.expire();
        if bottleneck {
            self.confirm(rate, n, (sent, now), term);
        }
        match self.samples.last_mut() {
            Some(last) if last.turn == self.turn => last.rate = last.rate.max(rate),
            _ => self.samples.push(Sample {
                rate,
                turn: self.turn,
            }),
        }
        self.expire();
        bottleneck
    }

    /// Notes for the readers whether a bottleneck sample is the service seen
    /// before. The growth that ends a start tells two services apart.
    fn confirm(&mut self, rate: f64, n: u64, (sent, now): (Instant, Instant), term: Duration) {
        let mut since = now;
        let (low, high) = self.span();
        if let Some(slope) = self.slope.filter(|_| self.measured) {
            if rate * FULL_GROWTH >= low && rate <= high * FULL_GROWTH {
                since = slope.changed;
            } else if rate < low {
                self.lowered = Some(sent);
            }
        }
        self.measured = true;
        self.bytes = n;
        Validity::adopt_in(&mut self.slope, now, since, term);
    }

    /// The path carried `n` bytes at `rate`. A faster delivery replaces the
    /// bound at once, an equal one confirms it. `error` is how far off their
    /// time may be.
    pub(super) fn delivered(
        &mut self,
        rate: f64,
        n: u64,
        now: Instant,
        error: Duration,
        term: Duration,
    ) {
        if rate <= 0.0 {
            return;
        }
        let Some(lower) = &mut self.lower else {
            self.lower = Some(Lower {
                rate,
                bytes: n,
                valid: Validity::new(now, term),
            });
            return;
        };
        let (before, time) = (time_at(n, lower.rate), time_at(n, rate));
        if !lower.valid.holds(now) || rate >= lower.rate {
            let same = rate <= lower.rate || before <= time.saturating_add(error);
            let since = if same { lower.valid.changed } else { now };
            (lower.rate, lower.bytes) = (rate, n);
            lower.valid.adopt(now, since, term);
        } else if before > error && time <= before.saturating_add(error) {
            lower.valid.renew(now, term);
        }
    }

    /// Only a data acknowledgement can disprove a stale maximum: `rate` is
    /// what it showed over `delay`.
    pub(super) fn reject(&mut self, rate: f64, delay: Duration) {
        // A range of a few bytes shows its own size, not the pace of the
        // pipe: it counts as at least 16 KiB per delay.
        let least = per_second(16_384, delay);
        self.peak = Some(self.value().min(rate.max(least)));
        self.samples.clear();
        self.measured = false;
    }

    pub(super) fn service(&self, now: Instant) -> ServiceReading {
        let lower = self.lower.filter(|l| l.valid.holds(now));
        let mut r = ServiceReading {
            lowered: self.lowered,
            ..ServiceReading::UNKNOWN
        };
        if let Some(slope) = self.measured().filter(|v| v.holds(now)) {
            (r.low, r.high) = self.span();
            (r.known, r.rate, r.bytes) = (true, r.high, self.bytes);
            r.valid = Some(*slope);
            if let Some(lower) = lower {
                r.low = r.low.max(lower.rate).min(r.high);
            }
        } else if let Some(lower) = lower {
            (r.low, r.bytes, r.valid) = (lower.rate, lower.bytes, Some(lower.valid));
        }
        r
    }

    /// Whether a pause has outlived the window.
    pub(super) fn outlived(&self, now: Instant) -> bool {
        self.measured()
            .is_some_and(|v| now.saturating_duration_since(v.at) >= RATE_WINDOW)
    }

    /// Fixes the rate as a service measured for long enough.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(super) fn serve(&mut self, rate: f64, now: Instant, term: Duration) {
        self.samples.clear();
        self.peak = Some(rate);
        self.limit = None;
        self.measured = true;
        self.bytes = 0;
        if self.lower.is_some_and(|l| l.rate > rate) {
            self.lower = None;
        }
        Validity::adopt_in(&mut self.slope, now, now, term);
    }
}

impl ServiceReading {
    /// When it was last confirmed, and until when it counts.
    pub(super) fn at(&self) -> Option<Instant> {
        self.valid.map(|v| v.at)
    }

    pub(super) fn expires(&self) -> Option<Instant> {
        self.valid.map(|v| v.expires)
    }

    /// When the service that is known became what it is.
    pub(super) fn changed(&self) -> Option<Instant> {
        self.valid.filter(|_| self.known).map(|v| v.changed)
    }

    /// The service as far as it is proven: what the application limited
    /// counts, an initial estimate does not.
    pub(super) fn sure(&self) -> f64 {
        if self.known { self.rate } else { self.low }
    }

    /// The least rate shown, where idle time or a packet alone explains no
    /// other.
    pub(super) fn proven(&self) -> Option<f64> {
        (self.low > 0.0 && (self.known || self.bytes > PACKET)).then_some(self.low)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    /// A bottleneck sample of 100 KB whose bytes were in flight since the one
    /// before it, on a path of 10 ms.
    fn sample(r: &mut Rate, rate: f64, now: Instant) {
        r.delivered(rate, 100_000, now, Duration::ZERO, 100 * MS);
        let sent = r.last.unwrap_or(now);
        r.sample(rate, 100_000, (sent, now), true, 10 * MS, 100 * MS);
    }

    /// The window ages with the round trips that bottleneck samples spent in
    /// flight, and no other time.
    #[test]
    fn the_window_keeps_each_turns_largest_for_10_turns() {
        let t0 = Instant::now();
        let mut r = Rate::new();
        assert_eq!((r.value(), r.proven()), (INITIAL_RATE, None));
        sample(&mut r, 4e6, t0);
        sample(&mut r, 3e6, t0 + MS);
        assert_eq!((r.samples.len(), r.value()), (1, 4e6));
        // A flow short of data: no time passes, and only more counts.
        let later = t0 + 500 * MS;
        assert!(!r.sample(2e6, 100_000, (t0, later), false, 10 * MS, 100 * MS));
        assert_eq!(r.value(), 4e6);
        for i in 1..=10 {
            sample(&mut r, 2e6, t0 + 10 * MS * i);
            assert_eq!(r.value(), 4e6, "{i}");
            assert!(r.heap_bytes() <= Rate::COST);
        }
        sample(&mut r, 2e6, t0 + 110 * MS);
        assert_eq!(r.value(), 2e6);
        // The bound goes no further back than the samples.
        r.set_limit(1e6, t0);
        assert_eq!(r.value(), 1e6);
        r.lapse_limit(t0 + RATE_WINDOW, RATE_WINDOW);
        assert_eq!(r.value(), 2e6);
    }

    /// A busy path that did not reach an older reading disproves it.
    #[test]
    fn a_busy_path_disproves_an_older_maximum() {
        let t0 = Instant::now();
        let mut r = Rate::new();
        sample(&mut r, 4e6, t0);
        sample(&mut r, 2e6, t0 + 10 * MS);
        r.refute(3e6);
        sample(&mut r, 2e6, t0 + 12 * MS);
        assert_eq!(r.value(), 2e6);
    }

    /// A rate is known while it is confirmed, and for as long as it has held.
    /// A delivery alone only bounds the service.
    #[test]
    fn a_rate_holds_as_long_as_it_has_stood() {
        let t0 = Instant::now();
        let mut r = Rate::new();
        r.delivered(2e6, 100_000, t0, Duration::ZERO, 100 * MS);
        let bound = r.service(t0);
        assert_eq!((bound.known, bound.low), (false, 2e6));
        assert!(bound.high.is_infinite());
        assert_eq!(r.service(t0 + 100 * MS), ServiceReading::UNKNOWN);
        for i in 0..=100 {
            sample(&mut r, 3e6, t0 + 10 * MS * i);
        }
        let now = t0 + 1000 * MS;
        assert!(r.service(now + 999 * MS).known);
        assert!(!r.service(now + 1000 * MS).known);
        // Another service starts over.
        sample(&mut r, 9e6, now + MS);
        assert_eq!(r.stable(), Duration::ZERO);
        // What a small delivery shows is no service.
        let small = ServiceReading {
            low: 1e6,
            bytes: PACKET,
            ..ServiceReading::UNKNOWN
        };
        assert_eq!(small.proven(), None);
        // A disproved maximum is no measured rate.
        r.reject(1e6, 100 * MS);
        assert!(!r.service(now + MS).known && r.value().total_cmp(&1e6).is_eq());
    }
}
