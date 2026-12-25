//! The service pace of an outbound pipe: how long its bytes take, read from
//! the gaps between the advances of its cumulative acknowledgement point.
//!
//! The delivery rate ranks pipes by what they can carry at best. A stall is
//! judged by what a pipe has shown to take for as many bytes, which a rate
//! over a burst or a whole round trip hides.

use std::time::Duration;

use crate::util::f64_of;

/// What travels in one packet anywhere: so few bytes take no time of their
/// own beyond the round trip the RTT estimate covers.
const PACKET: u64 = 1200;

/// A number of bytes, not 0, and the time a pipe took to move them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Gap {
    bytes: u64,
    time: Duration,
}

impl Gap {
    /// The time `n` bytes take at this pace, down to a whole nanosecond.
    fn scale(self, n: u64) -> Duration {
        let time = self.time.as_nanos() * u128::from(n) / u128::from(self.bytes);
        Duration::from_nanos(u64::try_from(time).unwrap_or(u64::MAX))
    }

    /// Whether it took less time for each byte than `other`.
    fn quicker(self, other: Self) -> bool {
        self.time.as_nanos() * u128::from(other.bytes)
            < other.time.as_nanos() * u128::from(self.bytes)
    }

    fn join(self, other: Self) -> Self {
        Self {
            bytes: self.bytes.saturating_add(other.bytes),
            time: self.time.saturating_add(other.time),
        }
    }
}

/// The pace at which a pipe moves its bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Service {
    /// `None`: nothing shown yet.
    pace: Option<Gap>,
    /// The gaps since the pace was last compared, none of them slow.
    run: Option<Gap>,
    /// The last gap, if the pace does not explain it.
    slow: Option<Gap>,
}

impl Service {
    /// A pipe that showed `bytes` in `time` (tests).
    #[cfg(any(
        test,
        all(
            feature = "test-hooks",
            any(feature = "tokio", feature = "blocking"),
            not(loom)
        )
    ))]
    pub(crate) fn shown(bytes: u64, time: Duration) -> Self {
        Self {
            pace: Some(Gap { bytes, time }),
            ..Self::default()
        }
    }

    /// Takes one gap of `n` bytes, which kept the pipe busy for between
    /// `least` and `most`; `jitter` is how long the peer may hold an
    /// acknowledgement back.
    ///
    /// One slow gap may be an outage: only a second one in a row slows the
    /// pace, to the quicker of the two. The pace gets quicker when at least
    /// as many bytes, over one gap or more, surely took less time.
    pub(crate) fn observe(&mut self, n: u64, least: Duration, most: Duration, jitter: Duration) {
        if n <= PACKET {
            return;
        }
        let gap = Gap {
            bytes: n,
            time: least,
        };
        let Some(pace) = self.pace else {
            self.pace = Some(gap);
            return;
        };
        if least > pace.scale(n).saturating_add(jitter) {
            self.run = None;
            match self.slow.take() {
                None => self.slow = Some(gap),
                Some(slow) => self.pace = Some(if slow.quicker(gap) { slow } else { gap }),
            }
            return;
        }
        self.slow = None;
        let busy = Gap {
            bytes: n,
            time: most,
        };
        let run = self.run.map_or(busy, |run| run.join(busy));
        self.run = Some(run).filter(|run| run.bytes < pace.bytes);
        if self.run.is_none() && run.quicker(pace) {
            self.pace = Some(run);
        }
    }

    /// The time `n` bytes take at the pace, none while there is none.
    pub(crate) fn proven(&self, n: u64) -> Duration {
        self.pace.map_or(Duration::ZERO, |pace| pace.scale(n))
    }

    /// The time `n` bytes may take: more than twice the bytes of the pace
    /// may take as long as `unproven`.
    pub(crate) fn transmit(&self, n: u64, unproven: Duration) -> Duration {
        let shown = self.pace.map_or(0, |pace| pace.bytes.saturating_mul(2));
        let proven = self.proven(n);
        if n > shown.max(PACKET) {
            proven.max(unproven)
        } else {
            proven
        }
    }

    /// The pace in bytes per second, unless it is unknown or took no time.
    pub(crate) fn rate(&self) -> Option<f64> {
        self.pace
            .filter(|pace| !pace.time.is_zero())
            .map(|pace| f64_of(pace.bytes) / pace.time.as_secs_f64())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn the_pace_follows_the_gaps() {
        // A gap whose bytes were all there from its start took what it took;
        // of one with other times it is known only that it took between the
        // two.
        let g = |n: u64, ms: u32| (n, MS * ms, MS * ms);
        let first = g(16_000, 250);
        let pace = |bytes: u64, ms: u32| {
            Some(Gap {
                bytes,
                time: MS * ms,
            })
        };
        for (name, gaps, want) in [
            ("packet", vec![g(PACKET, 100)], None),
            ("first", vec![first], pace(16_000, 250)),
            ("larger", vec![first, g(32_000, 10)], pace(32_000, 10)),
            (
                "within jitter",
                vec![first, g(8000, 134), g(8000, 134)],
                pace(16_000, 250),
            ),
            ("one slow", vec![first, g(8000, 136)], pace(16_000, 250)),
            (
                "two slow",
                vec![first, g(8000, 900), g(8000, 136)],
                pace(8000, 136),
            ),
            (
                "two slow, the first one quicker",
                vec![first, g(8000, 136), g(8000, 900)],
                pace(8000, 136),
            ),
            (
                "two slow, not in a row",
                vec![first, g(8000, 900), g(8000, 125), g(8000, 136)],
                pace(16_000, 250),
            ),
            (
                "slow perhaps",
                vec![
                    first,
                    (8000, Duration::ZERO, MS * 900),
                    (8000, Duration::ZERO, MS * 900),
                ],
                pace(16_000, 250),
            ),
            (
                "as many bytes faster",
                vec![first, g(16_000, 1)],
                pace(16_000, 1),
            ),
            (
                "faster perhaps",
                vec![first, (16_000, MS, MS * 250)],
                pace(16_000, 250),
            ),
            (
                "fewer bytes faster",
                vec![first, g(8000, 1)],
                pace(16_000, 250),
            ),
            (
                "as many over two gaps",
                vec![first, g(8000, 1), g(8000, 1)],
                pace(16_000, 2),
            ),
            (
                "as many over two gaps, no faster",
                vec![first, g(8000, 126), g(8000, 126)],
                pace(16_000, 250),
            ),
        ] {
            let mut v = Service::default();
            for (n, least, most) in gaps {
                v.observe(n, least, most, MS * 10);
            }
            assert_eq!(v.pace, want, "{name}");
        }
    }

    #[test]
    fn bytes_beyond_the_shown_ones_may_take_the_initial_time() {
        let v = Service::shown(16_000, MS * 250);
        assert_eq!(v.rate(), Some(64_000.0));
        let us = Duration::from_micros;
        for (n, proven, transmit) in [
            (0, us(0), us(0)),
            (8000, MS * 125, MS * 125),
            (32_000, MS * 500, MS * 500),
            (32_001, Duration::from_nanos(500_015_625), MS * 900),
            (80_000, MS * 1250, MS * 1250),
        ] {
            assert_eq!(v.proven(n), proven, "{n}");
            assert_eq!(v.transmit(n, MS * 900), transmit, "{n}");
        }
        let v = Service::default();
        assert_eq!(v.rate(), None);
        assert_eq!(v.transmit(PACKET, MS * 900), Duration::ZERO);
        assert_eq!(v.transmit(PACKET + 1, MS * 900), MS * 900);
        // A pace that took no time bounds no rate.
        let mut v = Service::default();
        v.observe(8000, Duration::ZERO, MS, MS);
        assert_eq!((v.rate(), v.proven(8000)), (None, Duration::ZERO));
    }
}
