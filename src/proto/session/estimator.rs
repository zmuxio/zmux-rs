//! The sample state of the write batches in flight on a pipe, and the samples
//! that an acknowledgement gives.
use std::time::{Duration, Instant};

use super::path_state::DeliveryPoint;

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
    /// The bytes unacknowledged on the pipe ahead of it, and what the service
    /// needed for those of a burst.
    pub(super) backlog: u64,
    pub(super) ahead: Duration,
    /// It went into an empty pipe.
    pub(super) drained: bool,
    /// The last completed delivery when it was sent.
    pub(super) origin: Option<DeliveryPoint>,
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

pub(super) fn pto(srtt: Duration, rttvar: Duration, peer_max_ack_delay: Duration) -> Duration {
    srtt + (rttvar * 4).max(Duration::from_millis(1)) + peer_max_ack_delay
}

/// How long a delivery sample counts where nothing else tells.
pub const RATE_WINDOW: Duration = Duration::from_secs(10);
/// How long a round trip says something about the present path. The readings
/// and the peer's quality use this one value, until the queue limiter
/// supplies its own.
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
    /// The round trip without a queue that gives `eta` one way.
    pub(super) base: Duration,
}

/// Overrides exist only on paths driven by a replay fixture.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Debug, Clone, Default)]
pub(crate) struct FixtureEstimates {
    pub(super) replay: Option<ReplayEstimates>,
    /// The least rate shown, in bytes per second.
    pub(super) proven: Option<f64>,
    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fixture_rtt_validity: Option<Duration>,
    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fixture_baseline_rtt: Option<(Instant, Duration, Duration)>,
}

impl super::path_state::PathState {
    #[cfg(any(test, feature = "test-hooks"))]
    pub(super) fn replay(&self) -> Option<ReplayEstimates> {
        self.fixture.as_ref()?.replay
    }
}

/// The report that advanced a pipe's position.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Receipt {
    /// The entry's ACK Delay, and the peer's `zmux_max_ack_delay`.
    pub(crate) delay: Duration,
    pub(crate) peer_mad: Duration,
    /// The peer's receipt of the acknowledged bytes on its own clock, in
    /// microseconds, when the acknowledgement carries ACK Time.
    pub(crate) peer: Option<u64>,
}

impl Receipt {
    pub(crate) fn new(delay: Duration, peer_mad: Duration, ack_time: Option<u64>) -> Self {
        let waited = u64::try_from(delay.as_micros()).unwrap_or(u64::MAX);
        Self {
            delay,
            peer_mad,
            peer: ack_time.and_then(|t| t.checked_sub(waited)),
        }
    }

    /// What the peer waited, at most its maximum.
    pub(super) fn held(&self) -> Duration {
        self.delay.min(self.peer_mad)
    }

    /// The ACK Delay is one the peer may have.
    pub(super) fn timely(&self) -> bool {
        self.delay <= self.peer_mad
    }
}

/// An RTT sample.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RttSample {
    /// `latest_rtt`: from handing the batch to the carrier to the
    /// acknowledgement.
    pub(crate) latest: Duration,
    /// `latest_rtt` minus the capped ACK Delay, when that stays at or above
    /// `min_rtt`.
    pub(crate) adjusted: Duration,
    /// The bytes of this end ahead of the sampled write, and in it.
    pub(super) own: u64,
    /// The bytes of the sampled write and of the burst ahead of it.
    pub(super) queued: u64,
    /// When the sampled byte was handed to the carrier.
    pub(crate) sent_at: Instant,
    /// Nothing else was under way or queued when the batch went, and the
    /// acknowledgement ends at its end.
    pub(crate) alone: bool,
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
    /// The bottleneck delivery-rate sample in bytes per second.
    pub(super) bottleneck: Option<f64>,
    /// A round trip ended.
    pub(crate) round_end: bool,
    /// `min_rtt` changed.
    pub(crate) min_moved: bool,
    /// The advance covers an ack-eliciting record.
    pub(super) progress: bool,
    /// When the newest write with such a record it covers was sent.
    pub(super) arrived: Option<Instant>,
}
