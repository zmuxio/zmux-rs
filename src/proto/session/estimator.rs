//! A pipe's estimates: the RTT and delivery-rate
//! estimator, the sample state of the write batches in flight, and the
//! samples an acknowledgement gives.
use crate::util::Reclaim;

use std::cell::Cell;
use std::collections::VecDeque;
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

/// One write call handed to the carrier: its
/// send time and the delivery-rate state at that moment.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about the pipe, not one mode an enum would encode"
)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Batch {
    /// Position of the batch's first byte: bytes before it that no batch
    /// records (those sent before the sample state was kept, such as the
    /// preamble ahead of the peer's parameters) give no RTT sample.
    pub(crate) start: u64,
    /// Position after the batch.
    pub(crate) end: u64,
    pub(crate) time: Instant,
    /// The positions of the bytes that went at `time`, within the batch:
    /// all of them unless later batches joined it or it took over an
    /// earlier entry's start. Byte `pos - 1` outside them has no known
    /// send time and gives no RTT sample.
    pub(crate) timed: (u64, u64),
    /// The batch holds an ack-eliciting frame.
    pub(crate) eliciting: bool,
    /// The last record itself elicits an ACK. Earlier records have
    /// separate boundaries so that a padding-only tail cannot sample twice.
    pub(crate) last_elicits: bool,
    /// Its acknowledgement is waited for by failure detection: false for
    /// what was sent before multipath was in use (failure detection starts
    /// with the multipath session's data).
    pub(crate) watched: bool,
    pub(crate) delivered: u64,
    pub(crate) delivered_time: Instant,
    pub(crate) first_sent_time: Instant,
    /// The pipe's bottleneck epoch at sending: a sample is not
    /// application-limited when the pipe refused bytes while data waited
    /// between the send and the acknowledgement.
    pub(crate) bottleneck_epoch: u64,
    /// Sent before the acknowledged position passed the last
    /// application-limited moment (BBR's `app_limited` mark).
    pub(crate) in_bubble: bool,
    /// What keeps the bytes it acknowledges from proving a backlog; the
    /// limits of batches absorbed into it are kept.
    pub(crate) limits: super::delivery::Limits,
    /// It carries stream data, absorbed batches' included.
    pub(crate) stream: bool,
    /// Its timing is that of several batches the sample state could not
    /// keep apart: what a window covers is hidden.
    pub(crate) coarse: bool,
    /// `unsent_ahead`: `Q_p` when the batch was
    /// handed over, without the batch itself: the bytes of the write calls
    /// in progress on the pipe's lanes plus the carrier's unsent count.
    pub(crate) unsent_ahead: u64,
    /// The lane of the pipe it went on; its
    /// positions are the pipe's send order.
    pub(crate) lane: u32,
    /// Scheduler ETA inputs and return-flight allowance at the actual handoff.
    pub(super) confirmation: Option<Confirmation>,
}

#[derive(Debug, Clone, Copy)]
pub(in crate::proto::session) struct Confirmation {
    pub(super) eta: super::sched::Eta,
    pub(super) return_flight: Duration,
}

impl Confirmation {
    pub(in crate::proto::session) fn after(self, len: u64) -> Duration {
        Duration::try_from_secs_f64(self.eta.of(len))
            .unwrap_or(Duration::MAX)
            .saturating_add(self.return_flight)
    }
}

/// RFC 9002 initial smoothed RTT.
pub(crate) const INITIAL_RTT: Duration = Duration::from_millis(333);
/// The PTO before the first RTT sample (RFC 9002 Section 6.2.2): of
/// [`INITIAL_RTT`] and half of it as its variation.
pub(crate) fn initial_pto(peer_max_ack_delay: Duration) -> Duration {
    pto(INITIAL_RTT, INITIAL_RTT / 2, peer_max_ack_delay)
}

fn pto(srtt: Duration, rttvar: Duration, peer_max_ack_delay: Duration) -> Duration {
    srtt + (rttvar * 4).max(Duration::from_millis(1)) + peer_max_ack_delay
}

/// The initial delivery rate, 1 MB/s.
pub(crate) const INITIAL_RATE: u64 = 1_000_000;
/// Maximum age of a delivery sample.
pub const RATE_WINDOW: Duration = Duration::from_secs(10);
/// Number of completed rounds retained alongside the current round.
pub const RATE_ROUNDS: usize = 10;
/// The first bottleneck samples come from a window that still grows: a rate
/// is known once it has been measured for this many smoothed RTTs.
const SETTLE_ROUNDS: u32 = 4;
pub(super) const RTT_EVIDENCE_WINDOW: Duration = Duration::from_secs(30);

/// Scripted path estimates of the outbound-stall replay fixtures: they
/// pin SRTT and RTTVAR across samples and replace the ETA inputs.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Debug, Clone, Copy)]
pub(super) struct ReplayEstimates {
    pub(super) srtt: Duration,
    pub(super) rttvar: Duration,
    pub(super) eta: Duration,
    pub(super) deviation: Duration,
}

/// Overrides exist only on paths driven by a replay fixture.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Debug, Clone, Default)]
pub(crate) struct FixtureEstimates {
    pub(super) replay: Option<ReplayEstimates>,
    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fixture_rtt_validity: Option<Duration>,
    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fixture_baseline_rtt: Option<(Instant, Duration, Duration)>,
}

impl Estimator {
    #[cfg(any(test, feature = "test-hooks"))]
    pub(super) fn replay(&self) -> Option<ReplayEstimates> {
        self.fixture.as_ref()?.replay
    }
}

/// RTT and delivery-rate estimates of an outbound pipe.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about the pipe, not one mode an enum would encode"
)]
#[derive(Debug, Clone)]
pub(crate) struct Estimator {
    pub(crate) srtt: Duration,
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fixture: Option<Box<FixtureEstimates>>,
    pub(crate) rttvar: Duration,
    pub(crate) latest: Option<Duration>,
    /// `min_rtt`: the minimum over the last 300 s, kept while no sample was
    /// taken in that window; also the `pipe_min_rtt` of auto-tuning and of
    /// the low-water mark without a carrier minimum.
    pub(crate) min_rtt: super::filter::MinFilter,
    /// Whether an RTT sample was taken (else the initial values apply).
    pub(crate) sampled: bool,
    pub(crate) last_sample: Option<Instant>,
    /// Delivery rate `R_p` in bytes per second: `peak`, or the carrier queue
    /// limiter's rate bound below it.
    pub(crate) rate: u64,
    /// The maximum of the delivery-rate samples in the window.
    pub(crate) peak: u64,
    /// The limiter's rate bound `R_lo`.
    rate_lo: Option<NonZeroU64>,
    pub(crate) rate_sampled: bool,
    /// Since when samples taken while the pipe was the bottleneck give the
    /// rate, the first of them since the window was empty: the rate is
    /// measured, not only a lower bound. A penalty and a rejected maximum
    /// end it, for no such sample gave the rate they leave.
    pub(crate) measured: Option<Instant>,
    /// A penalty measured the pipe slow: like
    /// a bottleneck sample, it ends the placement rate.
    pub(crate) penalized: bool,
    /// The round trip from which the placement rate counts no more, once it
    /// has counted for more than `R_p`: four of the pipe's round trips
    /// later. Set where a spreading policy places data, which reads the
    /// estimates only.
    pub(crate) placed_until: Cell<Option<NonZeroU64>>,
    pub(super) delivery_version: u64,
    pub(super) delivered: Option<super::delivery::Latest>,
    /// The delivery window, allocated with the first one opened and given
    /// back by an idle pipe. Only a multipath session and one that reports
    /// pipe quality open any.
    pub(super) window: Option<Box<super::delivery::Window>>,
    /// The delivery-rate window: per round trip its largest sample, when
    /// taken, its round and value; `R_p` is their maximum.
    pub(in crate::proto::session) rate_window: VecDeque<(Instant, u64, u64)>,
    pub(crate) round: u64,
    pub(crate) round_end: u64,
    pub(crate) delivered_time: Instant,
    pub(crate) first_sent_time: Instant,
}

impl Estimator {
    // One maximum per round plus the new observation before expiry.
    // A geometric resize can overlap the previous allocation.
    pub(super) const RATE_COST: usize = 3 * (RATE_ROUNDS + 2) * size_of::<(Instant, u64, u64)>();

    pub(super) fn rate_bytes(&self) -> usize {
        self.rate_window.capacity() * size_of::<(Instant, u64, u64)>()
    }

    /// The latest delivery sample.
    pub(super) fn ack_delivery(&self) -> Option<super::AckDelivery> {
        self.delivered.map(super::delivery::Latest::sample)
    }

    /// Whether the delivery window examines an advance at `now` that ends no
    /// round trip.
    pub(super) fn window_due(&self, now: Instant) -> bool {
        self.window.as_ref().is_none_or(|w| w.due(now))
    }

    pub(super) fn discard_window(&mut self) {
        if let Some(w) = &mut self.window {
            w.discard();
        }
    }

    pub(crate) fn release_idle(&mut self) {
        self.rate_window.shrink_to_fit();
    }

    pub(crate) fn new(initial_rtt: Duration, now: Instant) -> Self {
        Self {
            srtt: initial_rtt,
            #[cfg(any(test, feature = "test-hooks"))]
            fixture: None,
            rttvar: initial_rtt / 2,
            latest: None,
            min_rtt: super::filter::MinFilter::default(),
            sampled: false,
            last_sample: None,
            rate: INITIAL_RATE,
            peak: INITIAL_RATE,
            rate_lo: None,
            rate_sampled: false,
            measured: None,
            penalized: false,
            placed_until: Cell::new(None),
            rate_window: VecDeque::new(),
            delivered: None,
            delivery_version: 0,
            window: None,
            round: 0,
            round_end: 0,
            delivered_time: now,
            first_sent_time: now,
        }
    }

    /// An RTT sample (RFC 9002 Section 5.3) with the peer's ACK Delay,
    /// already capped; returns the adjusted RTT. A `quiet` sample (taken
    /// while a multipath session is quiet)
    /// enters `min_rtt` only while it has no value.
    pub(crate) fn rtt_sample(
        &mut self,
        latest: Duration,
        ack_delay: Duration,
        quiet: bool,
        now: Instant,
    ) -> Duration {
        self.latest = Some(latest);
        self.last_sample = Some(now);
        #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
        if let Some(fixture) = &mut self.fixture {
            fixture.fixture_rtt_validity = None;
        }
        if !quiet || self.min_rtt.get().is_none() {
            self.min_rtt
                .sample(now, latest, super::filter::MIN_RTT_WINDOW);
        }
        let min_rtt = self.min_rtt.get().unwrap_or(latest);
        let adjusted = if latest >= min_rtt.saturating_add(ack_delay) {
            latest.saturating_sub(ack_delay)
        } else {
            latest
        };
        let prev = self.sampled.then_some((self.srtt, self.rttvar));
        (self.srtt, self.rttvar) =
            super::filter::smooth_rtt(prev.map(|p| p.0), prev.map(|p| p.1), adjusted, latest);
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(replay) = self.replay() {
            self.srtt = replay.srtt;
            self.rttvar = replay.rttvar;
        }
        self.sampled = true;
        adjusted
    }

    pub(crate) fn inflated(&self) -> bool {
        self.min_rtt
            .get()
            .is_some_and(|m| !m.is_zero() && self.srtt.saturating_sub(m) >= m.saturating_mul(4))
    }

    /// A probe or an idle bubble cannot renew a stale peak. Only a
    /// qualifying data ACK can disprove it. This is never a limiter sample.
    /// `data` has the delay of that ACK, and the part of it that data
    /// queued ahead does not explain.
    pub(crate) fn reject_inflated(
        &mut self,
        rate: u64,
        data: Option<(Duration, Duration)>,
    ) -> bool {
        if !self.inflated() {
            return false;
        }
        let minimum = self.min_rtt.get().expect("positive measured minimum");
        if let Some((delay, unexplained)) = data
            && unexplained.saturating_sub(minimum) >= minimum.saturating_mul(4)
        {
            self.rate_window.clear();
            // A range of a few bytes shows its own size, not the pace of
            // the pipe: it counts as at least 16 KiB per delay.
            let least = crate::util::u64_sat(16_384.0 / delay.as_secs_f64());
            self.peak = self.rate.min(rate.max(least));
            self.measured = None;
            self.bound();
        }
        true
    }

    /// A delivery-rate sample in bytes per second.
    pub(crate) fn rate_sample(&mut self, rate: u64, app_limited: bool, now: Instant) {
        if app_limited && rate <= self.rate {
            return;
        }
        self.drop_expired(now);
        if !app_limited && (self.measured.is_none() || self.rate_window.is_empty()) {
            self.measured = Some(now);
        }
        // One entry per round trip, its largest sample and when it was
        // taken: a smaller sample of the round
        // can never be the maximum.
        match self.rate_window.back_mut() {
            Some((t, rd, r)) if *rd == self.round => {
                if rate > *r {
                    (*t, *r) = (now, rate);
                }
            }
            _ => self.rate_window.push_back((now, self.round, rate)),
        }
        self.rate_sampled = true;
        self.refresh_peak();
    }

    /// Whether the rate is known at `now`: measured for long enough, and
    /// with a recent sample, for nothing measures an unused pipe again.
    pub(crate) fn rate_known(&self, now: Instant) -> bool {
        self.measured
            .is_some_and(|at| now.saturating_duration_since(at) >= self.srtt * SETTLE_ROUNDS)
            && self
                .rate_window
                .iter()
                .any(|&(t, ..)| now.saturating_duration_since(t) < RATE_WINDOW)
    }

    /// Sets the limiter's rate bound `R_lo` (`None` drops it).
    pub(crate) fn set_rate_lo(&mut self, lo: Option<u64>) {
        self.rate_lo = lo.and_then(|lo| NonZeroU64::new(lo.max(1)));
        self.bound();
    }

    /// The limiter's rate bound `R_lo`, at least 1.
    pub(crate) fn rate_lo(&self) -> Option<u64> {
        self.rate_lo.map(NonZeroU64::get)
    }

    /// `R_p`: the windowed maximum within the rate bound.
    fn bound(&mut self) {
        self.rate = self.rate_lo().map_or(self.peak, |lo| lo.min(self.peak));
    }

    /// Drops the samples older than 10 rounds or 10 s, as time and the
    /// rounds pass, not only when a new sample comes: the maximum is then
    /// that of the samples left. An empty window keeps the last value of
    /// `R_p`, so idle periods never lower it, and a sample that left the
    /// window never comes back when the rate bound is dropped.
    pub(crate) fn expire_rates(&mut self, now: Instant) {
        self.drop_expired(now);
        if self.rate_sampled {
            self.refresh_peak();
        }
    }

    fn drop_expired(&mut self, now: Instant) {
        let round = self.round;
        while self.rate_window.front().is_some_and(|&(t, rd, _)| {
            rd + (RATE_ROUNDS as u64) < round || now.saturating_duration_since(t) > RATE_WINDOW
        }) {
            self.rate_window.pop_front();
            self.rate_window.reclaim();
        }
    }

    fn refresh_peak(&mut self) {
        // An empty window keeps the maximum it had: the filter's value,
        // not the limiter's bound on it. At most 11 entries (one a round).
        if let Some(r) = self.rate_window.iter().map(|&(_, _, r)| r).max() {
            self.peak = r;
        }
        self.bound();
    }

    /// Opportunistic-reinjection penalty.
    pub(crate) fn penalize(&mut self) {
        self.penalized = true;
        self.measured = None;
        self.rate_window.clear();
        self.peak = (self.rate / 2).max(1);
        self.bound();
    }

    /// Return flight and delay allowance frozen at STREAM handoff.
    pub(super) fn confirmation_return(&self, peer_mad: Duration) -> Duration {
        let half_rtt = self.srtt / 2;
        let deviation = self.rttvar;
        #[cfg(any(test, feature = "test-hooks"))]
        let deviation = self.replay().map_or(deviation, |replay| replay.deviation);
        half_rtt
            .saturating_add(deviation.min(half_rtt))
            .saturating_add(peer_mad)
    }

    /// The PTO (RFC 9002 Section 6.2.1).
    pub(crate) fn pto(&self, peer_max_ack_delay: Duration) -> Duration {
        pto(self.srtt, self.rttvar, peer_max_ack_delay)
    }
}

/// An RTT sample.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RttSample {
    /// The estimator had no earlier protocol RTT sample.
    pub(super) first: bool,
    /// `latest_rtt`: from handing the batch to the carrier to the
    /// acknowledgement.
    pub(crate) latest: Duration,
    /// `latest_rtt` minus the capped ACK Delay, when that stays at or above
    /// `min_rtt`.
    pub(crate) adjusted: Duration,
    /// The bytes queued ahead of the batch when it was handed on
    /// (`unsent_ahead`: write calls in progress and the carrier's unsent
    /// count).
    pub(crate) unsent_ahead: u64,
    /// When the sampled byte was handed to the carrier.
    pub(crate) sent_at: Instant,
    /// With `zmux_ack_time` in use: the sampled byte's one-way delay plus
    /// the unknown offset of the peer's clock from ours, in nanoseconds
    /// (ACK Time - ACK Delay - the send time).
    pub(crate) fwd: Option<i64>,
}

/// What one advance of an outbound pipe's acknowledged position measured: the
/// samples the estimators took, which are
/// also the inputs of the carrier queue limiter.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AckSample {
    /// How far before the acknowledgement's arrival the peer received the
    /// acknowledged bytes: the entry's ACK Delay, at most the peer's
    /// maximum.
    pub(super) held: Duration,
    /// The peer's maximum ACK delay.
    pub(super) peer_mad: Duration,
    /// The peer's receipt of the acknowledged bytes on its own clock, in
    /// microseconds, when the acknowledgement carries ACK Time.
    pub(super) peer: Option<u64>,
    /// The RTT sample, when the advance gave one.
    pub(crate) rtt: Option<RttSample>,
    /// The delivery-rate sample in bytes per second, and whether it is
    /// application-limited.
    pub(crate) rate: Option<(u64, bool)>,
    /// A round trip ended.
    pub(crate) round_end: bool,
    /// `min_rtt` changed.
    pub(crate) min_moved: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The delivery-rate window vector shared across implementations: (round, time in ms, sample in MB/s, `R_p`
    /// after it), every sample a bottleneck sample.
    #[test]
    fn the_rate_window_keeps_each_rounds_largest_for_10_rounds_or_10_s() {
        let t0 = Instant::now();
        let mut est = Estimator::new(INITIAL_RTT, t0);
        let steps: [(u64, u64, u64, u64); 8] = [
            (0, 0, 100, 100),
            (0, 10, 150, 150),
            (1, 100, 80, 150),
            (11, 1100, 50, 80),
            (12, 1200, 60, 60),
            (12, 1250, 55, 60),
            (12, 11_300, 10, 10),
            (13, 11_400, 20, 20),
        ];
        for (i, (round, ms, mb, want)) in steps.into_iter().enumerate() {
            est.round = round;
            est.rate_sample(mb * 1_000_000, false, t0 + Duration::from_millis(ms));
            assert_eq!(est.rate, want * 1_000_000, "step {i}");
            assert!(est.rate_window.len() <= 11, "step {i}");
            assert!(est.rate_bytes() <= Estimator::RATE_COST);
        }
    }

    /// A smaller sample of a round is never kept: when the round's largest
    /// leaves the window by time, nothing of the round is left (and an
    /// empty window keeps the last `R_p`).
    #[test]
    fn a_round_keeps_only_its_largest_sample() {
        let t0 = Instant::now();
        let mut est = Estimator::new(INITIAL_RTT, t0);
        est.round = 5;
        est.rate_sample(60, false, t0);
        est.rate_sample(55, false, t0 + Duration::from_millis(100));
        assert_eq!(est.rate_window.len(), 1);
        est.expire_rates(t0 + Duration::from_millis(10_050));
        assert!(est.rate_window.is_empty());
        assert_eq!(est.rate, 60);
    }

    /// A sample that left the window is gone for good: once the old
    /// maximum of a pipe that slowed down ages out, `R_p` is the maximum of
    /// the samples left, and dropping the limiter's rate bound then does
    /// not bring the old maximum back.
    #[test]
    fn aged_samples_leave_the_maximum_without_new_ones() {
        let t0 = Instant::now();
        let mut est = Estimator::new(INITIAL_RTT, t0);
        est.rate_sample(12_500_000, false, t0);
        // A later round's (the window keeps one sample a round).
        est.round = 1;
        est.rate_sample(2_500_000, false, t0 + Duration::from_secs(2));
        est.set_rate_lo(Some(2_500_000));
        assert_eq!(est.rate, 2_500_000);
        // Acknowledgements of application-limited data only, past 10 s.
        est.expire_rates(t0 + Duration::from_secs(11));
        assert_eq!(est.peak, 2_500_000);
        est.set_rate_lo(None);
        assert_eq!(est.rate, 2_500_000);
        // Then the window empties: the last R_p is kept.
        est.expire_rates(t0 + Duration::from_secs(13));
        assert_eq!(est.rate, 2_500_000);
    }

    /// A rate is known once measured for four smoothed RTTs, while a sample
    /// is recent; an emptied window, a penalty and a rejected maximum start
    /// over.
    #[test]
    fn a_rate_is_known_while_settled_and_recent() {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut est = Estimator::new(INITIAL_RTT, t0);
        est.rtt_sample(ms(10), Duration::ZERO, false, t0);
        // A sample that shows a lower bound only measures nothing.
        est.rate_sample(2_000_000, true, t0);
        assert_eq!(est.measured, None);
        est.rate_sample(3_000_000, false, t0 + ms(5));
        assert!(!est.rate_known(t0 + ms(44)));
        assert!(est.rate_known(t0 + ms(45)));
        // Later samples do not start over, but keep the rate known.
        est.round = 1;
        est.rate_sample(1_000_000, false, t0 + ms(9000));
        assert_eq!(est.measured, Some(t0 + ms(5)));
        assert!(est.rate_known(t0 + ms(18_999)));
        assert!(!est.rate_known(t0 + ms(19_000)));
        // The window is empty: this sample is the first again.
        est.rate_sample(1_000_000, false, t0 + ms(20_000));
        assert_eq!(est.measured, Some(t0 + ms(20_000)));
        let settled = t0 + ms(20_040);
        assert!(est.rate_known(settled));
        let mut penalized = est.clone();
        penalized.penalize();
        assert_eq!((penalized.measured, penalized.rate), (None, 500_000));
        // The delay stays inflated: what is left is no measured rate.
        est.srtt = ms(50);
        assert!(est.reject_inflated(1000, Some((ms(60), ms(60)))));
        assert_eq!(est.measured, None);
        assert!(!est.rate_known(settled));
    }

    /// Quiet samples: a sample taken while the session is quiet enters
    /// `min_rtt` only while it has none; `smoothed_rtt` takes it.
    #[test]
    fn quiet_samples_keep_out_of_min_rtt() {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut est = Estimator::new(INITIAL_RTT, t0);
        est.rtt_sample(ms(40), Duration::ZERO, true, t0);
        assert_eq!(est.min_rtt.get(), Some(ms(40)));
        est.rtt_sample(ms(20), Duration::ZERO, true, t0 + ms(10));
        assert_eq!(est.min_rtt.get(), Some(ms(40)));
        assert!(est.srtt < ms(40), "{:?}", est.srtt);
        est.rtt_sample(ms(30), Duration::ZERO, false, t0 + ms(20));
        assert_eq!(est.min_rtt.get(), Some(ms(30)));
    }
}
