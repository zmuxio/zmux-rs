//! The scheduler's types: the
//! policies, the custom policy's interface and the per-direction state the
//! scheduler keeps. Lower layers (streams, configuration) name them without
//! depending on the scheduler itself.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use super::pipes::OutboundState;
use super::{PipeId, StreamKey};

/// A scheduling policy.
#[derive(Clone, Default)]
#[non_exhaustive]
pub enum Scheduler {
    /// Each stream direction is bound to one pipe (the session default).
    #[default]
    Affinity,
    /// Every chunk to the pipe with the earliest estimated arrival, with
    /// ECF/BLEST admission of slower pipes (the default spreading policy).
    SpreadEta,
    /// Every chunk to the next pipe of a smooth weighted round-robin by the
    /// pipes' weights.
    SpreadRoundRobin,
    /// The same round-robin by weight times measured delivery rate.
    SpreadRateWeighted,
    /// One active pipe per direction; the others carry no data.
    SessionAffinity,
    /// An application policy.
    Custom(Arc<dyn Pick>),
}

impl fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Affinity => "Affinity",
            Self::SpreadEta => "SpreadEta",
            Self::SpreadRoundRobin => "SpreadRoundRobin",
            Self::SpreadRateWeighted => "SpreadRateWeighted",
            Self::SessionAffinity => "SessionAffinity",
            Self::Custom(_) => "Custom",
        })
    }
}

impl PartialEq for Scheduler {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Custom(a), Self::Custom(b)) => Arc::ptr_eq(a, b),
            _ => std::mem::discriminant(self) == std::mem::discriminant(other),
        }
    }
}

/// An application scheduling policy. It never runs under a zmux lock: the
/// core hands the driver a value-only view of the stream directions waiting
/// for a decision ([`SessionCore::take_pick`](super::SessionCore::take_pick)), the driver calls the
/// policy outside every lock and gives the answers back
/// ([`SessionCore::answer_pick`](super::SessionCore::answer_pick)), which are applied if the view's
/// generation is still current; otherwise, and for an invalid answer or a panic, the chunk
/// takes the `affinity` choice and the miss is counted.
///
/// The session driver calls [`Pick::pick`] synchronously. Blocking in this
/// callback stalls the session. A blocking zmux call made from the driver
/// thread or task fails immediately.
///
/// A pipe answer is sticky: the direction keeps using the pipe for its
/// chunks until the answer's bytes are used (0: until it is invalidated, by
/// a change of the pipe set, a pipe's state or eligibility, or a pipe's
/// ability to carry data). A positive grant smaller than the remaining
/// stream preamble is invalid. A [`PickAnswer::Wait`] holds only until the
/// core's next input; the direction is then asked again.
///
/// The built-in policies choose only among the eligible pipes of tier
/// gating; a custom policy sees every pipe that
/// may carry new data, with the gate's view in [`PipeSnapshot::accepts_new_data`],
/// and may override the gate.
///
/// # Example
///
/// Urgent streams on the lowest-delay pipe whatever its tier, everything
/// else on the eligible pipe with the most room, 256 KiB at a time:
///
/// ```
/// use std::sync::Arc;
/// use zmux::{Config, sched::{FrameInfo, Pick, PickAnswer, PipeSnapshot, Scheduler}};
///
/// struct UrgentFirst;
///
/// impl Pick for UrgentFirst {
///     fn pick(&self, reqs: &[FrameInfo], pipes: &[PipeSnapshot], out: &mut [PickAnswer]) {
///         let usable = || pipes.iter().enumerate().filter(|(_, p)| p.writable);
///         for (frame, answer) in reqs.iter().zip(out) {
///             let choice = if frame.urgency <= 2 {
///                 usable().min_by_key(|(_, p)| p.rtt)
///             } else {
///                 usable()
///                     .filter(|(_, p)| p.accepts_new_data)
///                     .min_by_key(|(_, p)| p.bytes_ahead)
///             };
///             if let Some((index, _)) = choice {
///                 *answer = PickAnswer::Pipe { index, bytes: 256 * 1024 };
///             }
///         }
///     }
/// }
///
/// let mut config = Config::default();
/// config.scheduling.scheduler = Scheduler::Custom(Arc::new(UrgentFirst));
/// ```
pub trait Pick: Send + Sync + 'static {
    /// One answer per request, in `out` (preset to [`PickAnswer::Wait`]).
    /// An index out of range falls back to `affinity`.
    fn pick(&self, reqs: &[FrameInfo], pipes: &[PipeSnapshot], out: &mut [PickAnswer]);
}

/// A policy's answer for one stream direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PickAnswer {
    /// The pipe at `index` of the snapshots, for `bytes` of the direction's
    /// data (0: until the answer is invalidated).
    Pipe {
        /// Index into the pipe snapshots.
        index: usize,
        /// The bytes the answer covers; 0 for "until invalidated".
        bytes: u64,
    },
    /// Hold the direction until the core's next input.
    #[default]
    Wait,
}

/// The custom scheduling decisions for the driver to make outside the
/// lock: fill it with
/// [`SessionCore::take_pick`](super::SessionCore::take_pick), call [`PickRequest::run`] with no
/// zmux lock held, then hand it to [`SessionCore::answer_pick`](super::SessionCore::answer_pick).
/// Reuse one request: its buffers are kept.
#[derive(Default)]
pub struct PickRequest {
    /// The generation the view belongs to.
    pub generation: u64,
    /// The stream directions waiting for a decision.
    pub frames: Vec<FrameInfo>,
    /// The pipes that may carry new stream data.
    pub pipes: Vec<PipeSnapshot>,
    /// The answers, one per frame.
    pub answers: Vec<PickAnswer>,
    /// The policy to ask.
    pub policy: Option<Arc<dyn Pick>>,
    /// The stream directions of `frames`.
    pub(super) keys: Vec<StreamKey>,
    /// The policy panicked: every answer is a miss.
    pub(super) panicked: bool,
}

impl fmt::Debug for PickRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PickRequest")
            .field("generation", &self.generation)
            .field("frames", &self.frames)
            .field("pipes", &self.pipes)
            .field("answers", &self.answers)
            .finish_non_exhaustive()
    }
}

impl PickRequest {
    /// Asks the policy, catching a panic (which makes every answer a
    /// miss). Call it with no zmux lock held.
    pub fn run(&mut self) {
        self.answers.clear();
        self.answers.resize(self.frames.len(), PickAnswer::Wait);
        let Some(policy) = &self.policy else {
            self.panicked = true;
            return;
        };
        let (frames, pipes, answers) = (&self.frames, &self.pipes, &mut self.answers);
        self.panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            policy.pick(frames, pipes, answers);
        }))
        .is_err();
    }
}

/// The answer a stream direction holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Picked {
    /// Sticky: `left` bytes (`None`: until invalidated).
    Pipe {
        pipe: u64,
        generation: u64,
        left: Option<u64>,
    },
    /// Until the next input.
    Wait { generation: u64, epoch: u64 },
    /// Bytes left of the one chunk assigned by affinity after a miss.
    Affinity { left: u64 },
}

/// A stream direction waiting for a custom decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FrameInfo {
    /// The stream.
    pub stream: Option<u64>,
    /// Its urgency (0 most urgent).
    pub urgency: u8,
    /// Bytes of stream data ready to place.
    pub len: u64,
    /// The pipe the stream's previous chunk went to.
    pub last_pipe: Option<PipeId>,
    /// The most-preferred usable tier; the
    /// eligible pipes are marked in the snapshots.
    pub eligible_tier: Option<u64>,
}

/// A pipe as a custom scheduler sees it. Names and meanings are those of
/// [`PipeStats`](super::PipeStats). A new pipe has no measurements yet: a scheduler that never
/// picks such a pipe never learns what it can do.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each reports an independent condition"
)]
pub struct PipeSnapshot {
    /// The pipe.
    pub pipe: PipeId,
    /// [`PipeSend::state`](super::PipeSend::state).
    pub state: OutboundState,
    /// [`PipeRtt::smoothed`](super::PipeRtt::smoothed).
    pub rtt: Option<Duration>,
    /// [`PipeRtt::variation`](super::PipeRtt::variation).
    pub rtt_variation: Option<Duration>,
    /// [`PipeSend::capacity`](super::PipeSend::capacity).
    pub capacity: Option<u64>,
    /// [`PipeSend::bytes_in_flight`](super::PipeSend::bytes_in_flight).
    pub bytes_in_flight: u64,
    /// What already waits on this pipe in front of newly placed data: bytes
    /// being written and bytes queued in the carrier.
    pub bytes_ahead: u64,
    /// Lower is preferred.
    pub priority: u64,
    /// Share among pipes of equal `priority`.
    pub weight: u64,
    /// The built-in schedulers choose only among pipes where this is true.
    pub accepts_new_data: bool,
    /// The carrier takes bytes at this moment.
    pub writable: bool,
    /// The pipe is kept in reserve.
    pub standby: bool,
    /// The pipe must prove itself before it is used normally.
    pub on_probation: bool,
    /// All pipes of this priority are full.
    pub tier_saturated: bool,
    /// A shaper is active on the pipe.
    pub shaping_active: bool,
    /// The weight the shaper set.
    pub shaping_weight: Option<u32>,
}
