//! What a pipe measures for its statistics alone: the round trip of its path
//! without queueing, and how fast records arrive on it.

use std::time::{Duration, Instant};

use super::reading::{Reading, after, flow_life};

/// How long the least round trip stands.
const LEAST_RTT_LIFE: Duration = Duration::from_secs(90);

/// Keeps the round trip of a pipe without queueing. The first round trip and a
/// smaller one always count. A larger one can replace it only after its
/// lifetime, and only if the pipe was empty before: what waits behind other
/// data shows the queue, not the path. Under a load that never lets the pipe
/// run empty it therefore expires and has no successor.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct LeastRtt {
    least: Option<(Instant, Duration)>,
    /// The smallest unqueued one of late.
    next: Option<(Instant, Duration)>,
}

impl LeastRtt {
    pub(crate) fn observe(&mut self, rtt: Duration, now: Instant, unqueued: bool) {
        let young = |x: &Option<(Instant, Duration)>, life| {
            x.is_some_and(|(at, _)| now.saturating_duration_since(at) < life)
        };
        if !young(&self.least, LEAST_RTT_LIFE) && young(&self.next, LEAST_RTT_LIFE) {
            self.least = self.next.take();
        }
        if self.least.is_none_or(|(_, least)| rtt <= least)
            || unqueued && !young(&self.least, LEAST_RTT_LIFE)
        {
            self.least = Some((now, rtt));
            self.next = None;
        } else if unqueued
            && (self.next.is_none_or(|(_, next)| rtt <= next)
                || !young(&self.next, LEAST_RTT_LIFE / 2))
        {
            self.next = Some((now, rtt));
        }
    }

    pub(crate) fn reading(&self, now: Instant) -> Reading<Duration> {
        let life =
            |(at, rtt)| Reading::new(rtt, at, after(at, LEAST_RTT_LIFE), Duration::ZERO, now);
        let least = self.least.map(life).unwrap_or_default();
        match self.next {
            Some(next) if least.get().is_none() => life(next),
            _ => least,
        }
    }
}

/// Measures how fast records arrive on a pipe. The first record opens a window;
/// the first one at least the target of a delivery window later closes it and
/// opens the next. A longer pause than that starts over: it is no transfer.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ArrivalWindow {
    /// The start of the open window and the last record in it.
    open: Option<(Instant, Instant)>,
    bytes: u64,
    /// The last closed window: its end, its length and what it took.
    closed: Option<(Instant, Duration, u64)>,
}

impl ArrivalWindow {
    /// A record of `n` bytes arrived. Whether it closed a window.
    pub(crate) fn advance(&mut self, n: u64, now: Instant) -> bool {
        let target = super::delivery::WINDOW_TARGET;
        let Some((start, _)) = self
            .open
            .filter(|&(_, last)| now.saturating_duration_since(last) <= target)
        else {
            self.open = Some((now, now));
            self.bytes = 0;
            return false;
        };
        self.open = Some((start, now));
        self.bytes += n;
        let interval = now.saturating_duration_since(start);
        if interval < target {
            return false;
        }
        self.closed = Some((now, interval, self.bytes));
        self.open = Some((now, now));
        self.bytes = 0;
        true
    }

    pub(crate) fn reading(&self, now: Instant) -> Reading<u64> {
        let Some((at, interval, bytes)) = self.closed else {
            return Reading::default();
        };
        let rate = crate::util::u64_sat(crate::util::f64_of(bytes) / interval.as_secs_f64());
        Reading::new(rate, at, after(at, flow_life(interval)), interval, now).rate()
    }
}

/// Whether the last traffic passed a round trip before `sent`.
pub(crate) fn quiet_before(traffic: Option<Instant>, sent: Instant, rtt: Duration) -> bool {
    traffic.is_none_or(|at| after(at, rtt) <= sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn a_queue_never_replaces_the_least_round_trip() {
        let t = Instant::now();
        let mut l = LeastRtt::default();
        l.observe(40 * MS, t, false);
        assert_eq!(l.reading(t).get(), Some(40 * MS));
        l.observe(20 * MS, t + MS, false);
        // Larger ones behind other data change nothing, however late.
        let late = t + MS + LEAST_RTT_LIFE;
        l.observe(300 * MS, late, false);
        let r = l.reading(late);
        assert_eq!((r.get(), r.last()), (None, Some(20 * MS)));
        // An unqueued one is the path as it is now.
        l.observe(30 * MS, late, true);
        assert_eq!(l.reading(late).get(), Some(30 * MS));
    }

    #[test]
    fn the_successor_is_ready_when_the_least_expires() {
        let t = Instant::now();
        let mut l = LeastRtt::default();
        l.observe(20 * MS, t, true);
        let near = t + LEAST_RTT_LIFE.saturating_sub(MS);
        l.observe(25 * MS, near, true);
        assert_eq!(l.reading(near).get(), Some(20 * MS));
        assert_eq!(l.reading(near + 2 * MS).get(), Some(25 * MS));
    }

    #[test]
    fn arrival_takes_windows_of_a_second_and_drops_pauses() {
        let t = Instant::now();
        let mut w = ArrivalWindow::default();
        let mut now = t;
        for _ in 0..10 {
            assert!(!w.advance(1000, now));
            now += 100 * MS;
        }
        // The first record opened the window: its bytes came before it.
        assert!(w.advance(1000, now));
        let r = w.reading(now);
        assert_eq!(r.get(), Some(10_000));
        assert_eq!((r.at(), r.interval()), (Some(now), 1000 * MS));
        assert_eq!(r.valid_until(), Some(now + 2000 * MS));
        assert_eq!(r.to_string(), "10KB/s");
        // A pause is no transfer.
        now += 5000 * MS;
        assert!(!w.advance(1000, now));
        assert_eq!(w.reading(now).get(), None);
        now += 1000 * MS;
        assert!(w.advance(500, now));
        assert_eq!(w.reading(now).get(), Some(500));
    }
}
