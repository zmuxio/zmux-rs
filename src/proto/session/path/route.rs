//! The service of an outbound pipe as routing sees it.
//!
//! A reading bounds the rate of a pipe from both sides. Deliveries prove the
//! lower bound, and only a pipe that was the bottleneck long enough, or kept
//! its bytes waiting, shows an upper one. Every choice between pipes takes
//! its rates from here, so this is the one place that knows where they come
//! from.

use std::time::{Duration, Instant};

use crate::proto::session::SessionCore;
use crate::proto::session::pipes::OutPipe;
use crate::proto::session::rate::{FULL_GROWTH, ServiceReading, Validity, per_second, time_at};
pub(super) use crate::proto::session::service::PACKET;
use crate::util::{f64_of, saturating_deadline};

/// The first window of a pipe that has shown nothing: what the carriers
/// below start with.
pub(super) const INITIAL_FLIGHT: u64 = 14_600;
/// The shortest round trip that means anything.
const GRANULARITY: Duration = Duration::from_millis(1);

impl ServiceReading {
    /// Takes `high`, which `bytes` showed `at` and which counts until `expires`,
    /// as the upper bound if it is less.
    fn bound(&mut self, high: f64, bytes: u64, at: Instant, expires: Instant) {
        if high >= self.high {
            return;
        }
        // Two readings of one service differ by less than another service.
        self.low = if self.low > high * FULL_GROWTH {
            0.0
        } else {
            self.low.min(high)
        };
        (self.high, self.bytes) = (high, bytes);
        self.valid = Some(Validity {
            changed: self.valid.map_or(at, |v| v.changed),
            at,
            expires,
        });
    }

    /// Takes what `o` delivered while it had more to serve as the upper bound,
    /// if that was more than `over` bytes.
    pub(in crate::proto::session) fn bound_busy(&mut self, o: &OutPipe, over: u64, now: Instant) {
        if self.known {
            return;
        }
        let Some(error) = allowance(o) else {
            return;
        };
        let ceiling = o.evidence().and_then(|e| e.ceiling(error));
        if let Some((high, busy)) = ceiling.filter(|(_, busy)| busy.bytes > over) {
            let life = o.est().confirmation_at(busy.bytes, high, busy.at);
            let expires = saturating_deadline(busy.at, life.saturating_add(error));
            if now < expires {
                self.bound(high, busy.bytes, busy.at, expires);
            }
        }
    }

    /// The midpoint of the bounds in time per byte. Control frames alone
    /// prove next to nothing, so the interval starts no lower than `start`,
    /// the rate of a first window. It is 0 for a pipe that proved neither more
    /// nor less than that.
    fn middle(&self, start: f64) -> f64 {
        if !self.known && self.low <= start && self.high >= start {
            return 0.0;
        }
        2.0 / (1.0 / self.low.max(start.min(self.high)) + 1.0 / self.high)
    }
}

/// What a pipe delivered while it had more to serve all the time. Nothing it
/// lacked can have slowed it, so it serves no faster.
#[derive(Debug, Clone, Copy)]
struct Busy {
    from: Instant,
    at: Instant,
    bytes: u64,
}

/// A pipe that lost service to a trial, with the bounds it had before.
#[derive(Debug, Clone, Copy)]
pub(super) struct Sharing {
    pub(super) pipe: u64,
    pub(super) low: f64,
    pub(super) high: f64,
}

/// What routing remembers of a pipe beside its estimates: allocated with the
/// first delivery of more than a packet.
#[derive(Debug, Clone, Copy, Default)]
pub(in crate::proto::session) struct Evidence {
    busy: Option<Busy>,
    /// When a trial of the pipe ended last, and the begin of the first of a
    /// row that showed no gain.
    pub(super) tried: Option<Instant>,
    pub(super) unproven: Option<Instant>,
    /// The least service of the source that the last trial compared it with.
    pub(super) against: f64,
    /// How long the last trial sent copies and waited for them, within a tier.
    pub(super) occupied: Duration,
    pub(super) sharing: Option<Sharing>,
    /// Measurement copies not acknowledged yet.
    pub(in crate::proto::session) trial_flight: u64,
}

/// An advance of a pipe's acknowledged position.
#[derive(Debug, Clone, Copy)]
pub(in crate::proto::session) struct Advance {
    pub(in crate::proto::session) bytes: u64,
    /// When the advance before it arrived, and it did.
    pub(in crate::proto::session) previous: Instant,
    pub(in crate::proto::session) arrived: Instant,
    /// When the newest write it reaches can have been on the pipe.
    pub(in crate::proto::session) start: Instant,
}

impl Evidence {
    /// Takes an advance while the pipe had data under way, `None` if the times
    /// of its writes are not known.
    pub(in crate::proto::session) fn advanced(&mut self, advance: Option<Advance>) {
        let Some(a) = advance else {
            self.busy = None;
            return;
        };
        let span = match self.busy {
            Some(busy) if busy.at == a.previous && a.start <= a.previous => busy,
            _ => Busy {
                from: a.previous.max(a.start),
                at: a.arrived,
                bytes: 0,
            },
        };
        self.busy = Some(Busy {
            at: a.arrived,
            bytes: span.bytes + a.bytes,
            ..span
        });
    }

    /// The pipe runs on a path about which nothing is known.
    pub(in crate::proto::session) fn restart(&mut self) {
        *self = Self {
            trial_flight: self.trial_flight,
            ..Self::default()
        };
    }

    /// What trials showed of the pipe is void.
    pub(super) fn forget_trials(&mut self) {
        *self = Self {
            busy: self.busy,
            trial_flight: self.trial_flight,
            ..Self::default()
        };
    }

    /// What the busy span shows at most.
    fn ceiling(&self, error: Duration) -> Option<(f64, Busy)> {
        let busy = self.busy?;
        let time = busy
            .at
            .saturating_duration_since(busy.from)
            .checked_sub(error)
            .filter(|time| !time.is_zero())?;
        Some((per_second(busy.bytes, time), busy))
    }
}

/// A first window per round trip: what orders pipes none of which is
/// measured.
pub(super) fn start_rate(o: &OutPipe) -> f64 {
    f64_of(INITIAL_FLIGHT) / o.path_rtt().max(GRANULARITY).as_secs_f64()
}

/// The time between two trials that cost `cost` each, when what they find
/// has held for `held`: it balances that cost against the mean delay of
/// finding a change.
fn trial_interval(cost: Duration, held: Duration) -> Duration {
    let mean = (2.0 * cost.as_secs_f64() * held.as_secs_f64()).sqrt();
    cost.max(Duration::try_from_secs_f64(mean).unwrap_or(Duration::MAX))
}

impl SessionCore {
    /// The service of `o`: what it has shown, narrowed by what is overdue
    /// now, with a rate if the pipe proved more than a first window.
    pub(super) fn route_service(&self, o: &OutPipe) -> ServiceReading {
        let (now, est) = (self.now, o.est());
        let mut r = est.service(now);
        r.bound_busy(o, 0, now);
        if let Some((from, after)) = self.silence(o) {
            let busy = now.saturating_duration_since(from).saturating_sub(after);
            if !busy.is_zero() {
                let bytes = o.next_ack_bytes();
                let never = saturating_deadline(now, Duration::MAX);
                r.bound(per_second(bytes, busy), bytes, now, never);
            }
        }
        r.rate = r.middle(start_rate(o));
        r
    }

    /// From when `o` serves the bytes its next acknowledgement needs, the
    /// last one or the arrival of its oldest outstanding write, and how long
    /// a receipt may stay unreported.
    fn silence(&self, o: &OutPipe) -> Option<(Instant, Duration)> {
        if o.next_ack_bytes() == 0 {
            return None;
        }
        let oldest = o.oldest_unacked_eliciting()?;
        let from = oldest
            .checked_add(o.est().transit(oldest)?)?
            .max(o.arrived_at())
            .max(self.mp().detect_from());
        Some((
            from,
            o.est().reported_within().saturating_add(allowance(o)?),
        ))
    }

    /// When `o` will have proved a service no higher than `rate` should it
    /// acknowledge nothing until then.
    pub(super) fn overdue_at(&self, o: &OutPipe, rate: f64) -> Option<Instant> {
        let (from, after) = self.silence(o)?;
        if rate <= 0.0 {
            return None;
        }
        let served = time_at(o.next_ack_bytes(), rate);
        from.checked_add(after)?
            .checked_add(served)?
            .checked_add(Duration::from_nanos(1))
    }

    /// The service that `o` showed at most since `from`, if it was busy from a
    /// moment after that on.
    pub(super) fn busy_since(o: &OutPipe, from: Instant) -> Option<f64> {
        let (high, busy) = o.evidence()?.ceiling(allowance(o)?)?;
        (busy.from >= from).then_some(high)
    }

    /// When a pipe may be tried again after a trial that did not move the
    /// direction. Within a tier the copies also take the time of the pipe
    /// from urgent data.
    pub(super) fn retry_at(&self, o: &OutPipe) -> Option<Instant> {
        let evidence = o.evidence()?;
        let tried = evidence.tried?;
        let unproven = evidence.unproven;
        let held = unproven.map_or(Duration::ZERO, |at| tried.saturating_duration_since(at));
        let held = held.max(o.est().service_held());
        let cost = o.est().confirmation_at(0, 1.0, self.now);
        tried.checked_add(trial_interval(cost.max(evidence.occupied), held))
    }
}

/// The error of an arrival, a whole round trip before one shows it.
fn allowance(o: &OutPipe) -> Option<Duration> {
    o.est().arrival_error().or(o.est().min_rtt())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn a_rate_orders_pipes_by_the_middle_of_its_bounds() {
        let r = |known, low, high| ServiceReading {
            known,
            low,
            high,
            ..ServiceReading::UNKNOWN
        };
        for (reading, want) in [
            // Neither more nor less than a first window is proven.
            (r(false, 0.0, f64::INFINITY), 0.0),
            (r(false, 50.0, 200.0), 0.0),
            (r(false, 200.0, f64::INFINITY), 400.0),
            // Slower than a first window.
            (r(false, 0.0, 50.0), 50.0),
            (r(true, 50.0, 150.0), 120.0),
            (r(true, 300.0, 600.0), 400.0),
        ] {
            assert!((reading.middle(100.0) - want).abs() < 1e-9, "{reading:?}");
        }
        let t = Instant::now();
        let mut c = r(true, 300.0, 600.0);
        c.bound(700.0, 1, t, t + MS);
        assert_eq!((c.low, c.high, c.valid), (300.0, 600.0, None));
        c.bound(290.0, 1, t, t + MS);
        assert_eq!((c.low, c.high), (290.0, 290.0), "the same service");
        c.bound(200.0, 1, t, t + MS);
        assert_eq!((c.low, c.high), (0.0, 200.0), "another one");
        assert_eq!((c.at(), c.expires()), (Some(t), Some(t + MS)));
    }

    #[test]
    fn a_busy_pipe_serves_no_faster() {
        let t = Instant::now();
        let advance = |bytes, previous: u32, arrived: u32, start: u32| {
            Some(Advance {
                bytes,
                previous: t + MS * previous,
                arrived: t + MS * arrived,
                start: t + MS * start,
            })
        };
        let ceiling = |e: &Evidence| e.ceiling(MS).map(|(high, _)| high);
        let mut e = Evidence::default();
        // Writes that arrive from 10 on.
        e.advanced(advance(1000, 0, 21, 11));
        let first = ceiling(&e).unwrap();
        assert!((first - 1000.0 / 0.009).abs() < 1.0, "{first}");
        e.advanced(advance(1000, 21, 32, 12));
        let both = ceiling(&e).unwrap();
        assert!((both - 2000.0 / 0.020).abs() < 1.0, "{both}");
        // The pipe had nothing to do for a while.
        e.advanced(advance(1000, 32, 61, 60));
        assert_eq!(ceiling(&e), None, "no longer than the error");
        e.advanced(None);
        assert_eq!(ceiling(&e), None);
    }

    #[test]
    fn trials_get_rarer_the_longer_nothing_changes() {
        assert_eq!(trial_interval(MS * 10, Duration::ZERO), MS * 10);
        assert_eq!(trial_interval(MS * 20, MS * 1000), MS * 200);
    }
}
