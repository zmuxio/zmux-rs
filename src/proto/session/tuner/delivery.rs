//! Delivery measured over full windows, independently of arrival-rate intervals.

use super::nanos;
use crate::util::f64_of;
use std::time::{Duration, Instant};

const CHANGED_WINDOWS: u8 = 16;
const STEADY_WINDOWS: u8 = 64;
const CHANGED_PAUSE: Duration = Duration::from_secs(1);
const STEADY_PAUSE: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct Pause {
    since: Instant,
    best: f64,
    windows: u8,
}

#[derive(Debug, Default)]
pub(super) struct Delivery {
    window: u64,
    // The first advertised limit carrying the larger window.
    cut: u64,
    settling: bool,
    start: Option<Instant>,
    bytes: u64,
    blocked: bool,
    limited: u8,
    rates: [f64; 8],
    next: usize,
    // A stream may request a trial while the session's own trials are paused.
    pause: Option<Pause>,
    validating: bool,
    // A trial keeps its original window through extensions and interruptions.
    from: Option<u64>,
    floor: Option<u64>,
}

impl Delivery {
    fn best(&self) -> f64 {
        self.rates.iter().copied().fold(0., f64::max)
    }
    pub(super) fn last(&self) -> f64 {
        self.rates[(self.next + 7) % 8]
    }

    pub(super) fn data(&mut self, now: Instant, off: u64, n: u64, window: u64) {
        let cut = self.cut;
        if self.settling || window == 0 || off <= cut {
            return;
        }
        if self.window != window {
            self.window = window;
            self.start = None;
            self.limited = 0;
        }
        let Some(start) = self.start else {
            // The opening arrival took no measured time.
            self.start = Some(now);
            self.bytes = 0;
            self.blocked = false;
            return;
        };
        self.bytes += n.min(off - cut);
        if self.bytes < window || now <= start {
            return;
        }
        let rate = f64_of(self.bytes) * 1e9 / nanos(now - start);
        self.limited = if self.blocked {
            (self.limited + 1).min(2)
        } else {
            0
        };
        self.start = Some(now);
        self.bytes = 0;
        self.blocked = false;
        let before = self.best();
        self.rates[self.next] = rate;
        self.next = (self.next + 1) % 8;
        let best = self.best();
        if self.validating {
            self.validating = false;
            let from = self.from.expect("trial has an original window");
            let gain = (f64_of(window.saturating_sub(from)) / f64_of(from)).min(1.) / 8.;
            if rate < before * (1. + gain) {
                self.pause = Some(Pause {
                    since: now,
                    best,
                    windows: 0,
                });
            } else {
                self.from = None;
                self.limited *= 2;
            }
        } else if let Some(pause) = &mut self.pause {
            pause.windows = (pause.windows + 1).min(STEADY_WINDOWS);
            let elapsed = now - pause.since;
            let changed = best < pause.best * 3. / 4. || best > pause.best * 5. / 4.;
            if (changed && pause.windows >= CHANGED_WINDOWS && elapsed >= CHANGED_PAUSE)
                || (pause.windows >= STEADY_WINDOWS && elapsed >= STEADY_PAUSE)
            {
                self.pause = None;
            }
        }
    }

    pub(super) fn ready(&self, horizon: Duration) -> bool {
        let last = self.last();
        self.limited == 2
            && self.from.is_none()
            && self.pause.is_none()
            && f64_of(self.window) * 1e9 > last * nanos(horizon) * 17. / 16.
            && 2. * last > self.best()
    }

    pub(super) fn out_of_credit(&mut self, limit: u64) {
        if !self.settling && limit >= self.cut {
            self.blocked = true;
        }
    }
    pub(super) fn sent(&mut self, old: u64, limit: u64, exhausted: bool) {
        if exhausted {
            self.out_of_credit(old);
        }
        if self.settling {
            self.cut = limit;
            self.settling = false;
        }
    }
    pub(super) fn grew(&mut self, from: u64, window: u64, trial: bool) {
        self.floor = None;
        if trial {
            self.from.get_or_insert(from);
        } else {
            self.from = None;
        }
        self.validating = trial;
        self.window = window;
        self.settling = true;
        self.start = None;
        self.limited = 0;
    }
    /// Hold cumulative credit fixed while releases absorb the trial increase.
    pub(super) fn revert(&mut self, released: u64, window: u64) -> u64 {
        let Some(from) = self.from else {
            return window;
        };
        if self.validating() {
            return window;
        }
        let floor = *self.floor.get_or_insert(released + window);
        let w = window.min(from.max(floor.saturating_sub(released)));
        if w <= from {
            self.from = None;
            self.floor = None;
        }
        w
    }

    pub(super) fn reset(&mut self) {
        *self = Self {
            cut: self.cut,
            settling: self.settling,
            from: self.from,
            floor: self.floor,
            ..Self::default()
        };
    }
    pub(super) fn validating(&self) -> bool {
        self.validating
    }
    #[cfg(test)]
    pub(super) fn idle(&self) -> bool {
        !self.settling && self.from.is_none() && self.pause.is_none()
    }
    #[cfg(test)]
    pub(super) fn blocked(&self) -> bool {
        self.blocked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: u64 = 8 << 20;
    const MS: Duration = Duration::from_millis(1);

    struct Sim {
        d: Delivery,
        at: Instant,
        off: u64,
    }
    impl Sim {
        fn window(&mut self, w: u64, rate: u64, blocked: bool) {
            if self.d.start.is_none() || self.d.window != w {
                self.off += 1;
                self.d.data(self.at, self.off, 1, w);
            }
            if blocked {
                self.d.out_of_credit(self.off);
            }
            let ns = w.div_ceil(rate);
            self.at += Duration::from_nanos(ns);
            self.off += ns * rate;
            self.d.data(self.at, self.off, ns * rate, w);
        }
        fn double(&mut self, w: u64) {
            self.d.grew(w, 2 * w, true);
            self.d.sent(self.off, self.off + 2 * w, false);
            self.off += 2 * w;
        }
    }

    #[test]
    fn trial_outcome_and_pause() {
        let mut x = Sim {
            d: Delivery::default(),
            at: Instant::now(),
            off: 0,
        };
        x.window(W, 4, false);
        x.window(W, 4, true);
        assert!(!x.d.ready(MS));
        x.window(W, 4, true);
        assert!(x.d.ready(MS));
        x.double(W);
        x.window(2 * W, 6, true);
        assert_eq!(x.d.revert(0, 2 * W), 2 * W);
        assert!(x.d.ready(MS));
        x.window(2 * W, 5, true);
        x.double(2 * W);
        x.window(4 * W, 6, true);
        assert!(!x.d.ready(MS));
        assert_eq!(x.d.revert(0, 4 * W), 4 * W);
        assert_eq!(x.d.revert(W, 4 * W), 3 * W);
        assert_eq!(x.d.revert(2 * W, 3 * W), 2 * W);
        assert_eq!(x.d.revert(2 * W, 4 * W), 4 * W);
        let start = x.at;
        let mut count = 0;
        while x.at - start < STEADY_PAUSE {
            assert!(!x.d.ready(MS));
            x.window(2 * W, 5, true);
            count += 1;
        }
        assert!(count >= 64 && x.d.ready(MS));
        x.double(2 * W);
        x.window(4 * W, 5, true);
        assert_eq!(x.d.revert(0, 4 * W), 4 * W);
        assert_eq!(x.d.revert(W, 4 * W), 3 * W);
        assert_eq!(x.d.revert(2 * W, 3 * W), 2 * W);
        x.at += CHANGED_PAUSE;
        for _ in 0..16 {
            assert!(!x.d.ready(MS));
            x.window(2 * W, 1, true);
        }
        assert!(x.d.ready(MS));
        assert!(!x.d.ready(Duration::from_secs(1)));
        x.double(2 * W);
        x.window(4 * W, 2, true);
        assert!(x.d.ready(MS));
        x.double(4 * W);
        x.d.reset();
        assert_eq!(x.d.revert(0, 8 * W), 8 * W);
        assert_eq!(x.d.revert(4 * W, 8 * W), 4 * W);
        assert!(x.d.last().abs() < f64::EPSILON);
    }

    #[test]
    fn successful_stream_trial_preserves_session_pause() {
        let mut x = Sim {
            d: Delivery::default(),
            at: Instant::now(),
            off: 0,
        };
        x.window(W, 8, true);
        x.double(W);
        x.window(2 * W, 8, true);
        assert_eq!(x.d.revert(0, 2 * W), 2 * W);
        // Extend the interrupted trial. The required gain tops out at 1/8.
        x.double(2 * W);
        x.window(4 * W, 9, true);
        assert!(x.d.from.is_none());
        assert!(x.d.pause.is_some());
        assert!(!x.d.ready(Duration::ZERO));
    }

    #[test]
    fn slow_reader_fill_burst_is_excluded() {
        let w = 1 << 20;
        let mut d = Delivery::default();
        let at = Instant::now();
        d.data(at, 1, 1, w);
        for i in 1..=2 {
            d.out_of_credit(i * w);
            d.data(at + 100 * MS * u32::try_from(i).unwrap(), i * w + 1, w, w);
        }
        d.grew(w, 2 * w, true);
        d.sent(2 * w, 4 * w, true);
        d.data(at + 201 * MS, 4 * w, 2 * w - 1, 2 * w);
        assert!(d.start.is_none());
        d.data(at + 300 * MS, 4 * w + 1, 1, 2 * w);
        d.data(at + 500 * MS, 6 * w + 1, 2 * w, 2 * w);
        assert_eq!(d.revert(0, 2 * w), 2 * w);
        assert_eq!(d.revert(w, 2 * w), w);
        assert!(d.pause.is_some());
    }

    #[test]
    fn readiness_and_gain_boundaries() {
        let mut x = Sim {
            d: Delivery::default(),
            at: Instant::now(),
            off: 0,
        };
        x.window(17000, 2, true);
        x.window(17000, 1, true);
        assert!(!x.d.ready(Duration::ZERO));
        for _ in 0..7 {
            x.window(17000, 1, true);
        }
        assert!(!x.d.ready(Duration::from_micros(16)));
        assert!(x.d.ready(Duration::from_nanos(15999)));
        x.double(17000);
        x.off += 1;
        x.d.data(x.at, x.off, 1, 34000);
        x.d.data(
            x.at + Duration::from_micros(32),
            x.off + 36000,
            36000,
            34000,
        );
        assert_eq!(x.d.revert(0, 34000), 34000);
    }
}
