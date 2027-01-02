//! Per-second rate limits of frames.

use std::time::{Duration, Instant};

/// One second in nanoseconds.
const SECOND: u64 = 1_000_000_000;

/// A probe request, by the limits it counts against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Probe {
    /// A `QX_PING` request.
    Session,
    /// A `PIPE_PING`.
    Pipe,
    /// The first `PIPE_PING` of a joined pipe, on its own allowance, so that
    /// a new pipe does not wait behind the probes of the ones it replaces.
    Joined,
}

/// The probe requests of a multipath session: in any one-second interval at
/// most 16, of which 8 `PIPE_PING` frames and 4 more that are each the first
/// one of a joined pipe.
///
/// A sliding window, not a token bucket: a bucket of `N` tokens refilled at
/// `N` per second lets almost `2N` frames into one second. The window keeps
/// the send times of the last 16 inline, as their ages in nanoseconds before
/// the latest one (saturated far above a second).
#[derive(Debug, Clone)]
pub(crate) struct ProbeLimit {
    /// When the latest one was sent (`None`: none yet).
    latest: Option<Instant>,
    /// The age of each of the last send times at `latest`.
    ages: [u32; Self::ALL],
    kinds: [Probe; Self::ALL],
}

impl Default for ProbeLimit {
    fn default() -> Self {
        Self {
            latest: None,
            ages: [u32::MAX; Self::ALL],
            kinds: [Probe::Session; Self::ALL],
        }
    }
}

/// Nanoseconds of `d`, saturated at `u64::MAX`.
fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

impl ProbeLimit {
    const ALL: usize = 16;

    /// The ages that count against the allowance of `kind`, and its size.
    /// `Session` has none but the common one, which covers every kind.
    fn allowance(&self, kind: Probe) -> ([u32; Self::ALL], usize) {
        let size = match kind {
            Probe::Session => return (self.ages, Self::ALL),
            Probe::Pipe => 8,
            Probe::Joined => 4,
        };
        let mut ages = self.ages;
        for (age, &sent) in ages.iter_mut().zip(&self.kinds) {
            if sent != kind {
                *age = u32::MAX;
            }
        }
        (ages, size)
    }

    /// How many of `kind` may be sent at `now`.
    pub(crate) fn available(&self, kind: Probe, now: Instant) -> usize {
        let Some(latest) = self.latest else {
            return self.allowance(kind).1;
        };
        // A send time t frees its slot once now - t >= 1 s, with
        // t = latest - age.
        let (ahead, behind) = (
            nanos(now.saturating_duration_since(latest)),
            nanos(latest.saturating_duration_since(now)),
        );
        let free = |kind| {
            let (ages, size) = self.allowance(kind);
            let taken = ages
                .iter()
                .filter(|&&a| (u64::from(a) + ahead) < SECOND.saturating_add(behind))
                .count();
            size.saturating_sub(taken)
        };
        free(kind).min(free(Probe::Session))
    }

    /// When `count` of `kind` may be sent; `None`: never that many at once.
    pub(crate) fn slots_at(&self, kind: Probe, now: Instant, count: usize) -> Option<Instant> {
        if self.available(kind, now) >= count {
            return Some(now);
        }
        let at = |kind| {
            let (mut ages, size) = self.allowance(kind);
            let (_, age, _) = ages.select_nth_unstable(size.checked_sub(count)?);
            (self.latest? + Duration::from_secs(1))
                .checked_sub(Duration::from_nanos(u64::from(*age)))
        };
        Some(at(kind)?.max(at(Probe::Session)?).max(now))
    }

    /// Records one of `kind` sent at `now`, in place of the oldest.
    pub(crate) fn record(&mut self, kind: Probe, now: Instant) {
        let age = match self.latest {
            Some(latest) if now < latest => nanos(latest - now),
            latest => {
                let d = latest.map_or(u64::MAX, |l| nanos(now - l));
                for a in &mut self.ages {
                    *a = u32::try_from(u64::from(*a).saturating_add(d)).unwrap_or(u32::MAX);
                }
                self.latest = Some(now);
                0
            }
        };
        if let Some((oldest, sent)) = self
            .ages
            .iter_mut()
            .zip(&mut self.kinds)
            .max_by_key(|e| *e.0)
        {
            *oldest = u32::try_from(age).unwrap_or(u32::MAX);
            *sent = kind;
        }
    }
}

/// At most `N` frames in any one-second interval, as a token bucket of
/// `N / 2` tokens refilled at `N / 2` per second (the generic cell rate
/// algorithm: one instant of state, no history): a burst of `N / 2`, then
/// one frame every `2 / N` seconds, so that a burst and the refill within
/// any second stay within `N`. Half the sliding window's sustained rate,
/// for a fraction of its size; the probes it limits are rare.
#[derive(Debug, Clone, Default)]
pub(crate) struct TokenBucket<const N: usize> {
    /// When the bucket is full again (the theoretical arrival time of the
    /// next frame); `None` or a past instant: full.
    full_at: Option<Instant>,
}

impl<const N: usize> TokenBucket<N> {
    /// The bucket's size.
    const BURST: usize = N / 2;
    /// The time one token takes to come back.
    const REFILL: Duration = Duration::from_nanos(SECOND / (N as u64 / 2));

    /// Frames that may be sent at `now`.
    pub(crate) fn available(&self, now: Instant) -> usize {
        let owed = self
            .full_at
            .map_or(Duration::ZERO, |t| t.saturating_duration_since(now));
        Self::BURST.saturating_sub(owed.as_nanos().div_ceil(Self::REFILL.as_nanos()) as usize)
    }

    /// When the requested number of tokens is available.
    pub(crate) fn slots_at(&self, now: Instant, count: usize) -> Option<Instant> {
        if count > Self::BURST {
            return None;
        }
        if self.available(now) >= count {
            return Some(now);
        }
        self.full_at?
            .checked_sub(Self::REFILL * u32::try_from(Self::BURST - count).ok()?)
    }

    /// Records a frame sent at `now`.
    pub(crate) fn record(&mut self, now: Instant) {
        let from = self.full_at.map_or(now, |t| t.max(now));
        self.full_at = Some(from + Self::REFILL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The window of the `QX_PING` and `PIPE_PING` sender limit: 16 frames at
    /// once, then each slot frees exactly one second after the frame that
    /// took it, so no one-second interval holds more than 16.
    #[test]
    fn sixteen_in_any_second() {
        let t0 = Instant::now();
        let ms = |m: u64| t0 + Duration::from_millis(m);
        let mut r = ProbeLimit::default();
        assert_eq!(r.available(Probe::Session, t0), 16);
        // 10 at 0 ms, 6 at 300 ms.
        for _ in 0..10 {
            r.record(Probe::Session, t0);
        }
        assert_eq!(r.available(Probe::Session, ms(300)), 6);
        for _ in 0..6 {
            r.record(Probe::Session, ms(300));
        }
        assert_eq!(r.available(Probe::Session, ms(300)), 0);
        assert_eq!(r.slots_at(Probe::Session, ms(500), 1), Some(ms(1000)));
        assert_eq!(r.available(Probe::Session, ms(999)), 0);
        assert_eq!(r.available(Probe::Session, ms(1000)), 10);
        // One more at 1000 ms: the slots of 0 ms stay free beside it.
        r.record(Probe::Session, ms(1000));
        assert_eq!(r.available(Probe::Session, ms(1000)), 9);
        assert_eq!(r.available(Probe::Session, ms(1299)), 9);
        assert_eq!(r.available(Probe::Session, ms(1300)), 15);
        assert_eq!(r.available(Probe::Session, ms(2000)), 16);
        // An earlier time than the latest frame counts from that time.
        assert_eq!(r.available(Probe::Session, ms(999)), 0);
        // Sending whenever a slot is free: 16 per second, never more than
        // 16 within one second.
        let mut r = ProbeLimit::default();
        let mut sent = Vec::new();
        let mut t = t0;
        while t < t0 + Duration::from_secs(5) {
            while r.available(Probe::Session, t) > 0 {
                r.record(Probe::Session, t);
                sent.push(t);
            }
            t = r.slots_at(Probe::Session, t, 1).unwrap();
        }
        for (i, &s) in sent.iter().enumerate() {
            let within = sent[i..]
                .iter()
                .take_while(|&&u| u < s + Duration::from_secs(1))
                .count();
            assert!(within <= 16, "{within} frames within a second of {i}");
        }
        assert!(sent.len() >= 16 * 5, "{} frames in 5 s", sent.len());
    }

    /// Each kind keeps to its allowance, and all of them to 16 a second.
    #[test]
    fn probes_have_allowances_of_their_own() {
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(1);
        let mut r = ProbeLimit::default();
        for (kind, size) in [(Probe::Pipe, 8), (Probe::Joined, 4), (Probe::Session, 4)] {
            for left in (0..size).rev() {
                r.record(kind, t0);
                if kind != Probe::Session {
                    assert_eq!(r.available(kind, t0), left);
                }
            }
            assert_eq!(r.slots_at(kind, t0, size + 16), None);
        }
        for kind in [Probe::Pipe, Probe::Joined, Probe::Session] {
            assert_eq!(r.available(kind, t0), 0);
            assert_eq!(r.slots_at(kind, t0, 1), Some(later));
        }
        // Requests alone leave the pipes what remains of the 16.
        let mut r = ProbeLimit::default();
        for _ in 0..14 {
            r.record(Probe::Session, t0);
        }
        assert_eq!(r.available(Probe::Pipe, t0), 2);
        assert_eq!(r.available(Probe::Joined, t0), 2);
        assert_eq!(r.slots_at(Probe::Joined, t0, 3), Some(later));
        assert_eq!(r.slots_at(Probe::Joined, t0, 5), None);
    }

    /// The bucket for the same limit: 8 at once, then one every 125 ms;
    /// sending whenever it lets, no one-second interval holds more than 16.
    #[test]
    fn bucket_keeps_sixteen_in_any_second() {
        let t0 = Instant::now();
        let ms = |m: u64| t0 + Duration::from_millis(m);
        let mut b = TokenBucket::<16>::default();
        assert_eq!(b.available(t0), 8);
        for _ in 0..8 {
            b.record(t0);
        }
        assert_eq!(b.available(t0), 0);
        assert_eq!(b.slots_at(t0, 1), Some(ms(125)));
        assert_eq!(b.available(ms(124)), 0);
        assert_eq!(b.available(ms(125)), 1);
        assert_eq!(b.available(ms(1000)), 8);
        let mut b = TokenBucket::<16>::default();
        let mut sent = Vec::new();
        let mut t = t0;
        while t < t0 + Duration::from_secs(5) {
            while b.available(t) > 0 {
                b.record(t);
                sent.push(t);
            }
            t = b.slots_at(t, 1).unwrap();
        }
        for (i, &s) in sent.iter().enumerate() {
            let within = sent[i..]
                .iter()
                .take_while(|&&u| u <= s + Duration::from_secs(1))
                .count();
            assert!(within <= 16, "{within} frames within a second of {i}");
        }
        assert!(sent.len() >= 8 * 5, "{} frames in 5 s", sent.len());
    }
}
