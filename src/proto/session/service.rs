//! The service that judges a stall of an outbound pipe.
//!
//! Evidence of the service expires during a stall and nothing renews it. So a
//! stall is judged by what the pipe had shown when it was first looked at.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::rate::{ServiceReading, time_at};

/// What travels in one packet anywhere: so few bytes take no time of their
/// own beyond the round trip the RTT estimate covers.
pub(super) const PACKET: u64 = 1200;

/// What a pipe has shown about how long its bytes take.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct Shown {
    /// In bytes per second, 0 for none.
    rate: f64,
    /// The pipe serves at most `rate`, and has proven no less.
    at_most: bool,
}

impl Shown {
    /// The least of `reading`, or else the most: nothing can be due sooner.
    pub(super) fn new(reading: &ServiceReading) -> Self {
        if reading.low <= 0.0 && reading.high.is_finite() {
            Self {
                rate: reading.high,
                at_most: true,
            }
        } else {
            Self {
                rate: reading.low,
                at_most: false,
            }
        }
    }

    /// How long `n` bytes take, 0 without a rate.
    pub(super) fn time(self, n: u64) -> Duration {
        if self.rate > 0.0 && n > 0 {
            time_at(n, self.rate)
        } else {
            Duration::ZERO
        }
    }

    /// How long the acknowledgement of `n` bytes may take with `under_way`
    /// bytes not acknowledged. Until the pipe has proven a rate, that of more
    /// than a packet may wait for all of them: for each packet as long as the
    /// PTO allows one, and in all as long as the `initial` estimate.
    pub(super) fn confirmation(
        self,
        pto: Duration,
        initial: Duration,
        n: u64,
        under_way: u64,
    ) -> Duration {
        let time = pto.saturating_add(self.time(n));
        if n > PACKET && (self.at_most || self.rate <= 0.0) {
            let wait = pto.as_nanos() * u128::from(n.max(under_way)) / u128::from(PACKET);
            let wait = u64::try_from(wait).map_or(Duration::MAX, Duration::from_nanos);
            time.max(wait.min(initial))
        } else {
            time
        }
    }

    /// Whether the time of `n` bytes is known at all: a packet's is.
    pub(super) fn covers(self, n: u64) -> bool {
        n <= PACKET || self.rate > 0.0
    }
}

/// What judges the stall that began at a time. Whoever reads the pipe first
/// during the stall sets it. The lock is for the type alone: the state of a
/// pipe is never read by two threads at once.
#[derive(Debug, Default)]
pub(crate) struct StallTerm(Mutex<Option<(Instant, Shown)>>);

impl StallTerm {
    /// What was shown when the stall from `start` was first judged, `shown` if
    /// that is now.
    pub(super) fn of(&self, start: Instant, shown: impl FnOnce() -> Shown) -> Shown {
        let mut term = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match *term {
            Some((at, kept)) if at == start => kept,
            _ => term.insert((start, shown())).1,
        }
    }

    pub(super) fn clear(&mut self) {
        *self.0.get_mut().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// What a pipe had shown when the host reported another network. It judges the
/// bytes sent before that, and nothing else.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LeftBehind {
    /// The end of the last of them.
    pub(super) end: u64,
    pub(super) pto: Duration,
    /// How long the round trip took their acknowledgement.
    pub(super) round: Duration,
    pub(super) shown: Shown,
}

/// How often, and for how long in all, data waited for its acknowledgement
/// beyond the time at which that was due.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Stalls {
    pub(super) count: u64,
    pub(super) time: Duration,
    settled: Option<Instant>,
    /// When the wait that was counted last began.
    counted: Option<Instant>,
}

impl Stalls {
    /// With the time until `now`, when the acknowledgement of the data waiting
    /// since `from` was `due`. Doing it again adds nothing.
    pub(super) fn settle(&mut self, wait: Option<(Instant, Instant)>, now: Instant) {
        if let Some((from, due)) = wait.filter(|&(_, due)| due < now) {
            if self.counted != Some(from) {
                self.counted = Some(from);
                self.count += 1;
            }
            let since = self.settled.map_or(due, |at| at.max(due));
            self.time = self
                .time
                .saturating_add(now.saturating_duration_since(since));
        }
        self.settled = self.settled.max(Some(now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn reading(low: f64, high: f64) -> ServiceReading {
        ServiceReading {
            low,
            high,
            ..ServiceReading::UNKNOWN
        }
    }

    #[test]
    fn a_stall_is_judged_by_the_least_shown_or_else_the_most() {
        let (pto, initial) = (MS * 50, MS * 900);
        let none = f64::INFINITY;
        for (low, high, n, under_way, time, allowed) in [
            (64_000.0, none, 0, 0, 0, 50),
            (64_000.0, none, 8000, 8000, 125, 175),
            // However many bytes: the rate is proven.
            (64_000.0, none, 128_000, 128_000, 2000, 2050),
            (0.0, none, PACKET, 100 * PACKET, 0, 50),
            // Just over a packet waits little longer than one.
            (0.0, none, 1224, 1224, 0, 51),
            (0.0, none, 1224, 2 * PACKET, 0, 100),
            (0.0, none, 1224, 100 * PACKET, 0, 900),
            (0.0, 64_000.0, 16_000, 24_000, 250, 900),
            (0.0, 64_000.0, 64_000, 64_000, 1000, 1050),
        ] {
            let shown = Shown::new(&reading(low, high));
            assert_eq!(shown.time(n), MS * time, "{low} {high} {n}");
            let confirmation = shown.confirmation(pto, initial, n, under_way);
            assert_eq!(confirmation, MS * allowed, "{low} {high} {n}");
            assert_eq!(shown.covers(n), n <= PACKET || low > 0.0 || high < none);
        }
    }

    #[test]
    fn a_stall_keeps_what_judged_it_first() {
        let (mut term, start) = (StallTerm::default(), Instant::now());
        let shown = |low| Shown::new(&reading(low, f64::INFINITY));
        assert_eq!(term.of(start, || shown(1e6)), shown(1e6));
        assert_eq!(term.of(start, || shown(1e3)), shown(1e6));
        assert_eq!(term.of(start + MS, || shown(1e3)), shown(1e3));
        term.clear();
        assert_eq!(term.of(start + MS, || shown(1e6)), shown(1e6));
    }

    #[test]
    fn a_stall_adds_its_time_once() {
        let t = Instant::now();
        let mut stalls = Stalls::default();
        let mut settle = |wait: Option<(u32, u32)>, now: u32| {
            stalls.settle(
                wait.map(|(from, due)| (t + MS * from, t + MS * due)),
                t + MS * now,
            );
            (stalls.count, stalls.time)
        };
        assert_eq!(settle(Some((0, 50)), 50), (0, Duration::ZERO));
        assert_eq!(settle(Some((0, 50)), 80), (1, MS * 30));
        assert_eq!(settle(Some((0, 50)), 80), (1, MS * 30));
        assert_eq!(settle(Some((0, 50)), 90), (1, MS * 40));
        // Nothing counts while the time is not known.
        assert_eq!(settle(None, 200), (1, MS * 40));
        assert_eq!(settle(Some((0, 50)), 210), (1, MS * 50));
        assert_eq!(settle(Some((300, 350)), 360), (2, MS * 60));
    }
}
