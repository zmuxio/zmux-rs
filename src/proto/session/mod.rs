//! The sans-IO session core.
//!
//! A [`SessionCore`] is a state machine without I/O and without a clock: every
//! input carries `now`, and every output is pulled by the driver.
//!
//! | Input | Method |
//! |---|---|
//! | bytes read from a pipe (a lane of it) | [`SessionCore::receive`], [`SessionCore::receive_in_place`], [`SessionCore::receive_message`] |
//! | pipe events | [`SessionCore::attach_pipe`], [`SessionCore::pipe_ended`], [`SessionCore::pipe_write`] |
//! | lanes | [`SessionCore::set_pipe_lanes`], [`SessionCore::lane_opened`], [`SessionCore::accept_lane`] |
//! | application commands | the stream, datagram and session methods |
//! | timers | [`SessionCore::handle_timeout`] |
//!
//! | Output | Method |
//! |---|---|
//! | bytes for a pipe or a lane of it (late binding) | [`SessionCore::poll_transmit`], [`SessionCore::wants_write`] |
//! | events (lanes to open: [`CoreEvent::OpenLane`]) | [`SessionCore::poll_event`] |
//! | the next deadline | [`SessionCore::poll_timeout`] |
//!
//! After any input or command the driver drains [`SessionCore::poll_event`],
//! calls [`SessionCore::poll_transmit`] for every writable pipe that
//! [`SessionCore::wants_write`] and writes each batch completely, and re-arms
//! its timer to [`SessionCore::poll_timeout`].
//!
//! Pipes are attachments with up to one inbound and one outbound pipe each. Outside multipath there
//! is exactly one, the bootstrap pair (pipe 0); in a multipath session pipes join and leave,
//! and every input and output names its pipe. A pipe whose carrier is a
//! stream of a multi-stream connection may have lanes, further streams of
//! that connection: the I/O calls then name the
//! lane ([`LaneId`]; a [`PipeId`] is the pipe's lane 0), and everything
//! else sees one pipe.

// Compile fixture overrides out together with their storage.
macro_rules! configured {
    ($normal:expr, $fixture:expr) => {{
        #[cfg(feature = "test-hooks")]
        {
            $fixture
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            $normal
        }
    }};
}

pub(crate) mod accounting;
mod active;
mod api;
mod app_event;
mod capacity;
mod channel;
mod chunk;
mod clock;
mod codel;
mod config;
mod credit;
mod credit_hold;
mod datagram;
mod receive_queue;
use receive_queue::Queue;
mod datagram_feedback;
mod deadline;
mod delivery;
mod early;
mod error;
mod estimator;
pub(crate) use estimator::INITIAL_RTT;
mod event;
mod filter;
pub use estimator::{RATE_ROUNDS, RATE_WINDOW};
pub use filter::MIN_RTT_WINDOW;
mod health;
mod input;
mod lanes;
mod limiter;
mod memory;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
mod offer;
mod opening;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) use memory::JoinWork;
#[cfg(all(test, feature = "tokio", not(loom)))]
pub(crate) use memory::minimum_listener_admission;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) use offer::Offer;
pub use shape_accounts::CarrierPayment;
mod output;
mod pacing;
mod packet_send;
mod path;
pub use hold::HoldSource;
use path::{ack, binding, epoch, hold, join, ledger, mpath, opp, redundancy, resume, sched, tier};
pub use tier::PipeUpdate;
mod accounts;
pub(crate) mod peer_quality;
mod pipe_ack;
mod pipes;
pub(crate) fn storage_pressure(active: bool) {
    pipes::page_pressure(active);
    stream::storage_pressure(active);
    transmit::storage_pressure(active);
}
mod policy;
mod preamble;
mod quality;
mod ranges;
mod reasm;
mod recv_buf;
mod recv_store;
mod rtt;
mod service;
mod shape;
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub mod shape_accounts;
#[cfg(not(feature = "test-hooks"))]
#[allow(
    unreachable_pub,
    reason = "public to the host-contract runner with test-hooks"
)]
mod shape_accounts;
mod shape_gate;
pub mod shaping;
mod share;
#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) mod splice_handoff;
mod stream;
mod streams;
mod tp;
mod transmit;
mod tuner;

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::proto::frame::{Dir, Priority};
use crate::proto::ident::Classifier;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
use crate::proto::memory::Reservation;
use crate::proto::memory::{Funds, Ledger as MemoryLedger, OfferShare};
use crate::proto::meter::{Count, Meter};
pub use crate::proto::params::Role;
use crate::proto::params::{Features, TransportParameters};
use crate::proto::record::Framing;
use crate::proto::{ApplicationErrorCode, Error, TransportErrorCode, VarInt};

pub use crate::proto::seal::RecordMode;
pub use accounting::{
    AccountingPolicy, CarrierHalfSource, CarrierHalfSources, HalfTotals, PipeAccounting,
};
#[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
pub use api::SpliceReceiveState;
pub use api::{SendCapacity, SendOutcomeKind};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) use api::{WriteInput, WriteLease};
pub use app_event::{
    CandidateOutcome, CandidateResult, CarrierKind, GoAway, SessionEvent, SessionId, Support,
    TraceRecord, Tracer,
};
pub use capacity::{
    CandidateId, CapacityLimits, CapacitySnapshot, Directions, MemberId, MemberSnapshot,
    PathPreference, SessionPolicy, SessionPolicyError,
};
pub use channel::{NativeDatagram, NativeDatagramOutcome, NativeDatagramResult};
pub use chunk::{Chunk, ChunkBuffer, ChunkOwner, WeakChunk};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) use clock::ClockWait;
pub use clock::{ClockDomain, MonotonicClock};
#[cfg(all(feature = "blocking", not(loom)))]
pub(crate) use config::RedialCompletion;
#[cfg(feature = "test-hooks")]
pub use config::TestHooks;
pub use config::{
    AllowRecordMode, AuthorizeJoin, JoinAuthorization, JoinFirstBatch, RecordPolicy,
    RecordPolicyInput,
};
pub use config::{
    Cap, Change, Config, DEFAULT_DATAGRAM_SEND_BYTES, DEFAULT_DATAGRAM_STREAM_BYTES,
    DEFAULT_DATAGRAM_STREAM_QUEUE, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_JOIN_TIMEOUT,
    DEFAULT_KEEP_ALIVE_PERIOD, DEFAULT_LATENCY_BUDGET, DEFAULT_MAX_BACKOFF,
    DEFAULT_MAX_IDLE_TIMEOUT, DEFAULT_MEMORY_BUDGET, DEFAULT_MIN_BACKOFF, DEFAULT_OVERFLOW_DELAY,
    DEFAULT_PROBE_JITTER, DEFAULT_STANDBY_PROBE, DEFAULT_SUSPECT_FLOOR, DatagramConfig,
    DeadTimeout, EarlyData, HooksConfig, Inherit, JoinSecret, Liveness, LogFn, LogLevel, Logger,
    MAX_STREAM_CREDIT, MultipathConfig, PipeAuth, Redial, RedialAttempt, RedialCause,
    RedialOutcome, RedialResult, Redundancy, RuntimeConfig, STREAM_WINDOW_FLOOR, SchedulingConfig,
    SecurityConfig, ShapingConfig, TimeoutsConfig, UniCredit, WindowIncrease, WindowsConfig,
};
pub(crate) use config::{Period, STAGED_UNI_STREAMS};
pub(crate) use datagram::PacketRepresentation;
pub use datagram::{
    DatagramCarrier, DatagramCopyPolicy, DatagramDeadline, DatagramDispatchStats, DatagramDrop,
    DatagramDrops, DatagramPath, DatagramReplicaDegradation, DatagramSendOptions, DatagramStats,
    SendPolicy,
};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) use datagram::{PacketSettings, ResolvedDatagramOptions};
#[cfg(all(
    feature = "test-hooks",
    any(feature = "tokio", feature = "blocking"),
    not(loom)
))]
pub(crate) use datagram::{datagram_replica_credit, datagram_send_state};
#[cfg(all(
    feature = "test-hooks",
    any(feature = "tokio", feature = "blocking"),
    not(loom)
))]
pub(crate) use datagram_feedback::deliver_datagram_ack;
pub use datagram_feedback::{
    DatagramArrivals, DatagramEvidenceSource, DatagramFeedback, DatagramLossSample,
    DatagramLossSourceExpired,
};
pub use early::EarlyDataState;
pub use epoch::{
    DEFAULT_EPOCH_JOINS, DEFAULT_EPOCH_PERIOD, EPOCH_RETENTION, EpochPolicy, MAX_JOIN_TIMEOUT,
};
pub use error::PacketError;
pub(crate) use error::io_cause;
pub use error::{
    CarrierError, DatagramError, InvalidConfig, JoinMissing, OpenError, PipeError, PipeFailure,
    SessionError, StreamError,
};
pub use event::CoreEvent;
pub use health::{
    CarrierFailureEvent, CarrierFailureReport, DirectionEvidence, DirectionExclusion,
    DirectionHealth, PipeHealth, PipeHealthChange, PipeHealthReason, PipeHealthState,
    PipeProofKind, StabilityPolicy,
};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) use join::ReplyVerifier;
pub use join::{
    ClaimedHello, ConfirmedJoin, JOIN_READ_BOUND, JoinFinished, JoinRecords, JoinStep, OpenedHello,
    PeerCarrier, PeerJoin,
};
pub use lanes::LaneAccept;
pub(crate) use mpath::CapacityObserver;
pub use mpath::{
    AckDelivery, CarrierConnId, CarrierCounts, CarrierLoss, CarrierLossUnit, CarrierSample,
    CarrierSource, DeliveryLoad, LaneStats, Multipath, PipeDirection, PipeFinal, PipeLiveness,
    PipeOptions, PipeStats, PipeWrite, RttSource,
};
#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) use packet_send::{CapsuleOutcome, PacketSendCounts, PacketSendError, PacketSent};
pub use peer_quality::{
    PeerDelivery, PeerPhysicalLoss, PeerQualityStats, QualityObservation, QualitySource,
    ReceiveQuality, ReceiveQueueDelay,
};
pub use pipes::{DirectionState, InboundState, OutboundState, PipeHalf, PrioritySource};
pub use policy::{FrameInfo, Pick, PickAnswer, PickRequest, PipeSnapshot, Scheduler};
pub use preamble::Preamble;
pub use quality::{CapacityFloor, QualityBand};
pub(crate) use recv_buf::Backing;
pub(crate) use recv_buf::Segment;
pub(crate) use rtt::WRITE_CALL_MIN;
pub use stream::StreamKey;
pub(crate) use transmit::DEFAULT_BATCH;
pub use transmit::{Piece, PieceCursor, TransmitBuf};

use pipes::{Attachment, Attachments, InPipe, InState, OutPipe, OutState};
use streams::Streams;

/// Absolute end of the attachment handshake, with the error its winner reports.
#[derive(Debug, Clone, Copy)]
pub(crate) enum JoinDeadline {
    Protocol(Instant),
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    Caller(Instant),
}

impl JoinDeadline {
    pub(crate) fn at(self) -> Instant {
        match self {
            Self::Protocol(t) => t,
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            Self::Caller(t) => t,
        }
    }

    pub(crate) fn cause(self) -> PipeFailure {
        match self {
            Self::Protocol(_) => PipeFailure::JoinTimedOut,
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            Self::Caller(_) => PipeFailure::CallerDeadline,
        }
    }
}

/// Identifies a pipe attachment. Pipe 0 is the
/// bootstrap pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PipeId(pub(crate) u64);

impl std::fmt::Display for PipeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl PipeId {
    /// A join ended before a pipe ID was allocated. This value lies outside
    /// the wire varint range and is never assigned to an attachment.
    pub const UNASSIGNED: Self = Self(crate::proto::varint::MAX + 1);

    /// Allocates from this endpoint's parity. A counter past the wire range
    /// remains exhausted for the lifetime of the session.
    fn allocate(next: &mut u64) -> Result<Self, PipeError> {
        let id = Self(*next);
        if id >= Self::UNASSIGNED {
            return Err(PipeError::IdExhausted);
        }
        *next += 2;
        Ok(id)
    }

    /// The pipe with ID `id` (pipe 0 is the bootstrap pair).
    #[inline]
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// The ID's value.
    #[inline]
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Lane `lane` of the pipe's directions.
    #[inline]
    #[must_use]
    pub const fn lane(self, lane: u64) -> LaneId {
        LaneId {
            pipe: self,
            lane: Lane(lane),
        }
    }
}

/// The number of a lane of a pipe direction:
/// lane 0 is the carrier the pipe started on; lanes 1, 2, ... are further
/// streams of the same carrier connection, each a record stream of its own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lane(pub(crate) u64);

impl Lane {
    /// Lane 0: the pipe's own carrier.
    pub const ZERO: Self = Self(0);

    /// Lane `n` of a pipe.
    #[inline]
    #[must_use]
    pub const fn new(n: u64) -> Self {
        Self(n)
    }

    /// The lane's number.
    #[inline]
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A lane of a pipe: what each carrier stream the driver reads or writes
/// is. A pipe without lanes is its lane 0, which a [`PipeId`] converts to,
/// so the driver of a carrier without lanes names pipes alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaneId {
    /// The pipe.
    pub pipe: PipeId,
    /// The lane of it.
    pub lane: Lane,
}

impl From<PipeId> for LaneId {
    #[inline]
    fn from(pipe: PipeId) -> Self {
        pipe.lane(0)
    }
}

/// The application protocol of the `application_protocols` exchange: the
/// accepting side's most preferred name that both listed (RFC 7301 order,
/// as the `qmux` crate selects it), as its place in `ours`.
fn select_protocol(ours: &[String], theirs: &[Vec<u8>], server: bool) -> Option<usize> {
    if server {
        ours.iter()
            .position(|o| theirs.iter().any(|t| t == o.as_bytes()))
    } else {
        theirs
            .iter()
            .find_map(|t| ours.iter().position(|o| o.as_bytes() == t))
    }
}

/// How an inbound pipe ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipeEnd {
    /// End of stream (TCP FIN, TLS `close_notify`, end of a body).
    Eof,
    /// A carrier error or reset.
    Error(CarrierError),
}

impl PipeEnd {
    /// The pipe failure an unexpected end of this kind is.
    pub(crate) fn failure(self) -> PipeFailure {
        PipeFailure::Carrier(match self {
            Self::Eof => std::io::ErrorKind::UnexpectedEof.into(),
            Self::Error(error) => error,
        })
    }
}

/// What the driver does after writing a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transmit {
    /// The batch holds bytes; write them and poll again when writable.
    Data,
    /// Nothing to send now.
    Idle,
    /// Write the batch, then shut down the write side gracefully. Nothing
    /// more will be sent on this lane. Call
    /// [`SessionCore::write_shutdown_complete`] once the carrier shuts down.
    Shutdown,
}

/// Session states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// Own parameters sent, the peer's not processed yet.
    Establishing,
    /// Normal operation.
    Active,
    /// GOAWAY sent or received.
    Draining,
    /// Resume in use and no live pipe in a direction.
    Suspended,
    /// Closing: writes shut down, reading each pipe until the peer ends it,
    /// its `CONNECTION_CLOSE` was read on it, or the linger timeout.
    Closing,
    /// All done; close the carriers.
    Closed,
}

/// Final local disposition of reliable output. This is independent of
/// the close code and does not acknowledge delivery to the application.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DrainOutcome {
    /// The session has not settled its output yet.
    #[default]
    Pending,
    /// All reliable output reached the local carriers.
    HandedOff,
    /// A forced close abandoned stream work.
    Incomplete,
    /// Carrier handoff could not be confirmed.
    Unknown,
}

/// Session statistics: transport bytes and other counts, a snapshot taken under
/// the core lock. `bytes_sent` and
/// `bytes_received` count every byte of the records passed to or received
/// from the carriers (Size fields, frames of every kind, copies and
/// acknowledgements), and nothing a carrier adds. The application bytes
/// are the session's [`Meter`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionStats {
    /// Effective local carrier quota, including the resolved automatic limit.
    pub local_carrier_limit: usize,
    /// Local drain result.
    pub drain_outcome: DrainOutcome,
    /// Memory commitment and payload at the same session cut.
    pub memory: crate::SessionMemory,
    /// Cover requests committed.
    pub injection_accepted_requests: u64,
    /// Optional record boundaries admitted by shaping.
    pub record_splits: u64,
    /// Optional boundaries refused by the ongoing overhead allowance.
    pub record_split_rejected_overhead_limit: u64,
    /// Cover requests refused for one of the five counted reasons.
    pub injection_rejected_requests: u64,
    /// Volume targets met by proved output without a cover submission.
    pub injection_target_met_requests: u64,
    /// Cover requests refused because cover was disabled.
    pub injection_rejected_disabled: u64,
    /// Cover requests refused because of the rate limit.
    pub injection_rejected_rate_limit: u64,
    /// Cover requests refused because the available room was insufficient.
    pub injection_rejected_clipped_room: u64,
    /// Cover requests refused because their charge had too little credit.
    pub injection_rejected_insufficient_credit: u64,
    /// Cover requests refused because of the overhead limit.
    pub injection_rejected_overhead_limit: u64,
    /// The carrier kind a carrier mode chose, the
    /// latest after a switch; `None` for a session not dialed in a mode.
    pub carrier: Option<CarrierKind>,
    /// The tries of the mode's candidates, in order (the latest 64).
    pub carrier_candidates: Vec<CandidateResult>,
    /// Bytes passed to the carrier.
    pub bytes_sent: u64,
    /// Bytes received from the carrier.
    pub bytes_received: u64,
    /// Records sent.
    pub records_sent: u64,
    /// Records received.
    pub records_received: u64,
    /// Peer receive-quality report reception counters.
    pub peer_quality: PeerQualityStats,
    /// Payload bytes the application wrote to the session's streams: the
    /// session [`Meter`]'s counter, not a second count.
    pub bytes_written: u64,
    /// Payload bytes returned to the application from the session's
    /// streams (the [`Meter`]'s).
    pub bytes_read: u64,
    /// Payload bytes of session and stream datagrams handed to a carrier
    /// (the [`Meter`]'s).
    pub datagram_bytes_sent: u64,
    /// Payload bytes of session and stream datagrams returned to the
    /// application (the [`Meter`]'s).
    pub datagram_bytes_received: u64,
    /// Streams opened locally.
    pub streams_opened_local: u64,
    /// Streams opened by the peer.
    pub streams_opened_remote: u64,
    /// Streams currently held.
    pub streams_active: u64,
    /// Datagrams sent.
    pub datagrams_sent: u64,
    /// Datagrams received.
    pub datagrams_received: u64,
    /// Outgoing original datagrams dropped locally, excluding the application limiter.
    pub datagrams_dropped_send: u64,
    /// Received datagrams dropped from full queues or for closed streams.
    pub datagrams_dropped_recv: u64,
    /// Send attempts rejected for insufficient physical funding.
    pub packet_resource_refusals: u64,
    /// Subset of receive losses denied backing or descriptor capacity.
    pub datagrams_dropped_resource: u64,
    /// Datagrams dropped by a datagram limiter, sent or received.
    pub datagrams_dropped_limit: u64,
    /// Requested extra datagram copies not dispatched for the shared copy
    /// budget or the `datagram_send_bytes` bound, one per copy (a copy
    /// never requested, before the OPEN fence, is not counted).
    pub datagram_copy_budget_dropped: u64,
    /// Requested extra copies not delivered for want of a usable path: no
    /// eligible pipe, its size, its deadline or writability, or a carrier
    /// that refused, cancelled or let expire a dispatched copy; one per copy.
    pub datagram_copy_path_dropped: u64,
    /// Requested extra copies not dispatched because the required
    /// independence (fate evidence) could not be shown; one per copy.
    pub datagram_copy_independence_dropped: u64,
    /// The datagrams of `datagrams_sent` that went on a carrier's datagram
    /// channel rather than in a record.
    pub datagrams_sent_channel: u64,
    /// The datagrams of `datagrams_received` that arrived on a carrier's
    /// datagram channel.
    pub datagrams_received_channel: u64,
    /// Current no-effect budget in tokens.
    pub no_effect_budget: u64,
    /// Smoothed RTT, when sampled: pipe 0's outside multipath (its
    /// acknowledgements, the carrier's estimate, or `QX_PING` samples), the primary pipe's in a multipath
    /// session.
    pub smoothed_rtt: Option<Duration>,
    /// Minimum RTT, when sampled (outside multipath, the minimum auto-tuning
    /// uses).
    pub min_rtt: Option<Duration>,
    /// The latest RTT sample.
    pub latest_rtt: Option<Duration>,
    /// RTT variation, when the source measures one.
    pub mean_deviation: Option<Duration>,
    /// Stream bytes sent again after a pipe failed or became suspect, or
    /// opportunistically.
    pub bytes_reinjected: u64,
    /// Stream bytes sent again opportunistically, and the penalties that
    /// came with it.
    pub bytes_opportunistic: u64,
    /// Stream bytes sent as redundant copies.
    pub bytes_redundant: u64,
    /// Pipes penalized for slowing down.
    pub penalties: u64,
    /// Stream bytes received that had been received already (multipath).
    pub bytes_duplicate_received: u64,
    /// Reinjection episodes (a pipe's information reinjected).
    pub reinjections: u64,
    /// Opens that waited for stream credit.
    pub stream_credit_waits: u64,
    /// Written stream bytes not yet sent.
    pub send_buffered: u64,
    /// Received stream bytes not yet read.
    pub recv_buffered: u64,
    /// Sent stream bytes not yet acknowledged (multipath), each counted
    /// once: what the retransmit budget bounds.
    pub retained: u64,
    /// Outbound pipes that are ACTIVE.
    pub pipes_active: u64,
    /// Attachments added (joined either way), the bootstrap pair included.
    pub pipes_added: u64,
    /// Attachments that failed.
    pub pipe_failures: u64,
    /// Hellos that did not verify.
    pub join_auth_failures: u64,
    /// Log lines not delivered to a subscription because the session's
    /// queue of 256 lines was full ([`Config::events`]);
    /// 0 for a logger called directly.
    pub log_lines_dropped: u64,
    /// Peer joins held while join pending, per offer.
    pub join_pending: u64,
    /// Frames of a first batch or of return frames dropped in error.
    pub join_batch_dropped: u64,
    /// Gauge: own consecutive failed joins, reset by a Proven join.
    pub join_failures: u64,
    /// Joins closed as replays or too late.
    pub join_replays: u64,
    /// Our joins refused by a decision in the Reply, or abandoned with
    /// `ZMUX_PIPE_RESOURCE_LIMIT`.
    pub join_refusals: u64,
    /// Times the session entered SUSPENDED.
    pub suspensions: u64,
    /// Frames that arrived on a held attachment although a held direction
    /// does not carry them: sent before the hold took effect at the peer;
    /// processed normally, diagnostic only.
    pub held_arrivals: u64,
    /// Custom scheduler answers that fell back to `affinity` (stale,
    /// invalid, or a panic).
    pub scheduler_fallbacks: u64,
    /// Custom scheduler answers applied.
    pub scheduler_answers: u64,
    /// 1 when [`EarlyData::hold_first_flight`] was released by the handshake
    /// timeout rather than [`SessionCore::release_first_flight`].
    pub first_flight_timeouts: u64,
    /// Time spent suspended.
    pub suspended_time: Duration,
}

/// Cumulative core counters. Gauges, driver-owned fields and derived
/// statistics are projected into a snapshot only when requested.
#[derive(Debug, Default)]
struct SessionCounters {
    bytes_sent: u64,
    bytes_received: u64,
    records_sent: u64,
    records_received: u64,
    streams_opened_local: u64,
    streams_opened_remote: u64,
    bytes_duplicate_received: u64,
    stream_credit_waits: u64,
    pipes_added: u64,
    join_auth_failures: u64,
    first_flight_timeouts: u64,
}

#[derive(Debug, Default)]
struct DatagramCounters {
    sent: u64,
    received: u64,
    dropped_recv: u64,
    dropped_resource: u64,
    resource_refusals: u64,
    byte_wait: bool,
    dropped_limit: u64,
    sent_channel: u64,
    received_channel: u64,
}

#[derive(Debug, Default)]
struct MultipathCounters {
    bytes_reinjected: u64,
    bytes_opportunistic: u64,
    bytes_redundant: u64,
    penalties: u64,
    reinjections: u64,
    pipe_failures: u64,
    join_pending: u64,
    join_batch_dropped: u64,
    join_failures: u64,
    join_replays: u64,
    join_refusals: u64,
    suspensions: u64,
    suspended_time: Duration,
    held_arrivals: u64,
}

/// A stream's runtime settings, the ones its sending and receiving parts
/// read back: what a part the stream does not
/// have reads as is the field's default.
#[derive(Debug, Clone)]
pub struct StreamSettings {
    /// The local scheduling priority of the sending part.
    pub priority: Priority,
    /// The sending part's own scheduling policy; `None`: the session's.
    pub scheduler: Option<Scheduler>,
    /// The sending part's redundancy; `None`: the session's.
    pub redundant: Option<bool>,
    /// The bound of the sending part's written-but-unsent bytes in force.
    pub send_buffer: u64,
    /// The receiving part's initial window and the cap of its auto-tuning,
    /// as set (the cap 0: automatic), never the window auto-tuning reached.
    pub receive_window: (u64, u64),
    /// The priority asked of the peer for its sending part; `None`: none.
    pub peer_priority: Option<Priority>,
}

impl Default for StreamSettings {
    fn default() -> Self {
        Self {
            priority: Priority::LOCAL_DEFAULT,
            scheduler: None,
            redundant: None,
            send_buffer: 0,
            receive_window: (0, 0),
            peer_priority: None,
        }
    }
}

/// The handles share these two lazy slots. The stream retains only a
/// weak reference, so an unobserved terminal stream needs no snapshot.
#[derive(Default, Debug)]
pub(crate) struct StreamView {
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) meter: std::sync::OnceLock<Arc<Meter>>,
    pub(crate) last: std::sync::OnceLock<Box<StreamFinal>>,
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl StreamView {
    pub(crate) fn final_meter(&self) -> Arc<Meter> {
        let m = Meter::new();
        if let Some(last) = self.last.get() {
            let s = &last.stats;
            m.add(Count::Written, s.bytes_written);
            m.add(Count::Read, s.bytes_read);
            m.add(Count::DatagramSent, s.datagram_bytes_sent);
            m.add(Count::DatagramReceived, s.datagram_bytes_received);
        }
        Arc::new(m)
    }
}

/// What a stream held when the session discarded it, for the handles that
/// outlive it: its statistics and its settings.
#[derive(Debug, Clone, Default)]
pub struct StreamFinal {
    /// The statistics ([`SessionCore::stream_stats`]).
    pub stats: StreamStats,
    /// The settings ([`SessionCore::stream_settings`]).
    pub settings: StreamSettings,
}

/// Stream statistics, in payload bytes (the preamble
/// excluded): the application bytes as the stream's
/// [`Meter`] counts them, and the transport counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamStats {
    /// Bytes the application wrote (accepted by its write calls).
    pub bytes_written: u64,
    /// Bytes put into STREAM frames, each copy (reinjection, redundancy,
    /// opportunistic) again.
    pub bytes_sent: u64,
    /// Distinct bytes acknowledged: passed to the carrier on a single
    /// pipe, covered by `PIPE_ACK` in a multipath session.
    pub bytes_acknowledged: u64,
    /// Distinct application bytes received, read or not; never
    /// decreases. None count before a peer stream's preamble, and once
    /// the application stopped reading, every byte below the highest
    /// offset received counts.
    pub bytes_received: u64,
    /// Bytes returned to the application; bytes discarded unread never
    /// count.
    pub bytes_read: u64,
    /// The stream's datagrams handed to a carrier.
    pub datagrams_sent: u64,
    /// The stream's datagrams received (queued for the application).
    pub datagrams_received: u64,
    /// The stream's datagrams dropped from its full queue.
    pub datagrams_dropped_recv: u64,
    /// Datagrams whose local receive lifetime expired while queued.
    pub datagrams_expired_recv: u64,
    /// Payload bytes of the stream's datagrams handed to a carrier.
    pub datagram_bytes_sent: u64,
    /// Payload bytes of the stream's datagrams returned to the
    /// application.
    pub datagram_bytes_received: u64,
    /// Distinct payload bytes awaiting acknowledgement, excluding the preamble.
    pub retained: u64,
    /// Acknowledged payload pinned by an earlier gap.
    pub pinned: u64,
    /// Unsent application bytes.
    pub send_buffered: u64,
    /// Received bytes not yet read.
    pub recv_buffered: u64,
    /// The current (auto-tuned) receive window.
    pub recv_window: u64,
    /// The pipe the sending direction is bound to (`affinity`).
    pub pipe: Option<PipeId>,
}

/// `QX_PING` state.
#[derive(Debug, Default)]
struct PingState {
    /// Next request sequence number.
    next_seq: u64,
    /// Outstanding request: sequence and send time.
    outstanding: Option<(u64, Instant)>,
    /// A request to send (sequence assigned at emission).
    request_pending: bool,
    /// Largest request sequence received.
    peer_request: Option<u64>,
    /// Response to send.
    response_pending: Option<u64>,
    /// Largest response sequence received (NE-8).
    peer_response: Option<u64>,
    /// Largest request sent.
    largest_sent: Option<u64>,
    /// Requests answered with an RTT sample, the latest sample and the
    /// variation of the samples (RFC 6298 smoothing).
    answered: u64,
    latest: Option<Duration>,
    /// When `latest` was measured.
    latest_at: Option<Instant>,
    rttvar: Option<Duration>,
    /// The largest ticket a [`SessionCore::ping`] handed out: while it is not
    /// answered, a request that stops being outstanding without its
    /// response is sent again, so that the caller's wait ends.
    wanted: u64,
}

/// GOAWAY state.
#[derive(Debug, Default)]
struct GoAwayState {
    /// Shutdown requested with this application code.
    shutdown: Option<u64>,
    /// The reason phrase of the final `CONNECTION_CLOSE`.
    reason: Bytes,
    /// Streams with unfinished directions or stream controls to send.
    /// Only populated during a local drain, independently of the handles.
    draining: BTreeSet<StreamKey>,
    /// GOAWAY frame to send: watermarks and code.
    pending: Option<(u64, u64, u64)>,
    /// Watermarks last sent.
    sent: Option<(u64, u64)>,
    /// Sequence of the fence request; phase 2 follows its response.
    fence: Option<u64>,
    /// The fence request still has to be sent.
    fence_pending: bool,
    /// Phase 2 done (or skipped).
    final_sent: bool,
    /// The fence completed: phase 2 follows at this time, one SRTT later
    /// in a multipath session or with lanes toward this endpoint.
    phase_two_at: Option<Instant>,
    /// GOAWAY lost with a pipe: the current watermarks again.
    resend: Option<(u64, u64)>,
}

/// The GOAWAY state of a session that never had one.
static NO_GOAWAY: GoAwayState = GoAwayState {
    shutdown: None,
    reason: Bytes::new(),
    draining: BTreeSet::new(),
    pending: None,
    sent: None,
    fence: None,
    fence_pending: false,
    final_sent: false,
    phase_two_at: None,
    resend: None,
};

/// Work performed by the Tokio driver and its core.
#[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
#[derive(Debug, Clone, Copy, Default)]
pub struct DriverWork {
    /// Session task polls, including stale wakes.
    pub polls: u64,
    /// Batch builds entered after claiming write work.
    pub batch_rents: u64,
    /// Carrier callbacks that sampled unsent bytes.
    pub unsent_queries: u64,
    /// Scheduler tier gates constructed.
    pub gate_builds: u64,
    /// Rebuilds of the shared path views used for topology and control routing.
    pub empty_path_scans: u64,
    /// Receive-only legs whose silence dependency reached its deadline.
    pub dependency_deadline_fires: u64,
    /// Stream reservation payload accepted by retaining the supplied root.
    pub adopted_bytes: u64,
    /// Stream reservation payload accepted by filling a private allocation.
    pub copied_bytes: u64,
}

// Test state lives outside every production allocation. The per-session
// ledger is stable even if the core moves. ReceiveCredit unregisters it
// before that address can be reused.
#[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
mod probes {
    use super::{DriverWork, MemoryLedger, SessionCore};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{LazyLock, Mutex, PoisonError};

    #[derive(Default)]
    struct Probe {
        work: Option<DriverWork>,
        splice: Option<(u64, u64)>,
        quiesce: bool,
        revision: Option<tokio::sync::watch::Sender<()>>,
    }

    static ACTIVE: AtomicBool = AtomicBool::new(false);
    static PROBES: LazyLock<Mutex<HashMap<usize, Probe>>> = LazyLock::new(Mutex::default);

    fn probe<T>(domain: &MemoryLedger, create: bool, f: impl FnOnce(&mut Probe) -> T) -> Option<T> {
        if !create && !ACTIVE.load(Ordering::Acquire) {
            return None;
        }
        let id = std::ptr::from_ref(domain).addr();
        let mut map = PROBES.lock().unwrap_or_else(PoisonError::into_inner);
        let p = if create {
            ACTIVE.store(true, Ordering::Release);
            map.entry(id).or_default()
        } else {
            map.get_mut(&id)?
        };
        let result = f(p);
        if p.work.is_none() && p.splice.is_none() && p.revision.is_none() && !p.quiesce {
            map.remove(&id);
            if map.is_empty() {
                *map = HashMap::new();
                ACTIVE.store(false, Ordering::Release);
            }
        }
        Some(result)
    }

    pub(super) fn forget(domain: &MemoryLedger) {
        drop(probe(domain, false, std::mem::take));
    }

    impl SessionCore {
        pub(crate) fn revisions(&self) -> tokio::sync::watch::Receiver<()> {
            probe(self.write_domain().unwrap(), true, |p| {
                p.revision.get_or_insert_default().subscribe()
            })
            .unwrap()
        }

        pub(crate) fn notify_revision(&self) {
            if let Some(Some(tx)) =
                probe(self.write_domain().unwrap(), false, |p| p.revision.clone())
            {
                let _ = tx.send(());
            }
        }

        pub(crate) fn work(&self) -> DriverWork {
            probe(self.write_domain().unwrap(), true, |p| {
                *p.work.get_or_insert_default()
            })
            .unwrap()
        }

        pub(crate) fn count_work(&self, count: impl FnOnce(DriverWork) -> DriverWork) {
            if let Some(domain) = self.write_domain() {
                probe(domain, false, |p| p.work = p.work.map(count));
            }
        }

        pub(in crate::proto::session) fn splice_probe(
            &self,
            f: impl FnOnce(&mut (u64, u64)),
        ) -> (u64, u64) {
            probe(self.write_domain().unwrap(), true, |p| {
                let counters = p.splice.get_or_insert_default();
                f(counters);
                *counters
            })
            .unwrap()
        }

        pub(crate) fn quiescing(&self, request: Option<bool>) -> bool {
            probe(self.write_domain().unwrap(), request == Some(true), |p| {
                if let Some(set) = request {
                    p.quiesce = set;
                }
                p.quiesce
            })
            .unwrap_or(false)
        }
    }
}

impl SessionCore {
    fn goaway(&self) -> &GoAwayState {
        self.goaway.as_deref().unwrap_or(&NO_GOAWAY)
    }

    fn goaway_mut(&mut self) -> &mut GoAwayState {
        self.goaway.get_or_insert_with(Box::default)
    }

    /// A GOAWAY was sent or is about to be.
    fn goaway_announced(&self) -> bool {
        let g = self.goaway();
        g.sent.is_some() || g.pending.is_some()
    }
}

/// Datagram state.
#[derive(Debug, Default)]
pub(super) struct DatagramState {
    /// Outgoing datagrams.
    send: datagram::SendDatagrams,
    /// Received session datagrams and when each was queued.
    recv: VecDeque<(Chunk, Instant, u64)>,
    /// The session queue's delay bound ([`DatagramConfig::queue_delay`]).
    recv_codel: codel::Codel,
    index: receive_queue::Index,
    /// Bytes held in every stream's queue together, each bounded by its own
    /// limits: for the memory accounting only.
    stream_bytes: usize,
    stream_expiry: BTreeSet<(Instant, StreamKey)>,
    /// Backing bytes of every stream's queued capsules, for the memory
    /// accounting only.
    capsule_bytes: usize,
    capsules: datagram::QueueCharge,
    /// The streams with queued capsules.
    capsule_streams: Vec<StreamKey>,
    /// Received datagrams held for the receive limiter, which the driver
    /// asks outside the lock.
    held: std::collections::BTreeMap<u64, HeldDatagram>,
    unoffered: BTreeSet<u64>,
    /// Received datagrams of unopened streams.
    waiting: datagram::WaitingDatagrams,
    /// [`SessionCore::channel_generation`].
    channel_gen: u64,
    native_plans: Option<Box<channel::NativePlans>>,
    /// The last [`SessionCore::datagram_path`] reported
    /// ([`CoreEvent::DatagramPathChanged`]).
    path: DatagramPath,
    next_sequence: u64,
    window: Option<datagram::ReceiveWindow>,
    feedback: Option<Box<datagram_feedback::Feedback>>,
    copies: Option<Box<datagram::PendingCopies>>,
    stats: DatagramStats,
    counters: DatagramCounters,
}

/// All decisions for one admitted datagram, including its pinned Flow.
/// The send queue protects the slot until commit or cancellation.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) struct PacketGrant {
    may_evict: bool,
    pub(crate) bound: Option<Chunk>,
    flow: Option<(u64, u64)>,
    len: usize,
    options: ResolvedDatagramOptions,
    payment: Option<Reservation>,
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl PacketGrant {
    pub(crate) const DESCRIPTOR: u64 = (size_of::<OutDatagram>()
        + size_of::<crate::proto::memory::PacketView>()
        + 2 * size_of::<usize>()) as u64;

    fn copy_cost(len: usize) -> u64 {
        (len as u64)
            .saturating_add(Self::DESCRIPTOR)
            .saturating_add(MemoryLedger::ROOT_COST)
    }

    fn release_pending(&self, paid: &Reservation, cancel: bool) {
        paid.domain().usage(|u| {
            if self.bound.is_some() {
                u.continuing -= Self::DESCRIPTOR;
                if cancel {
                    u.metadata -= Self::DESCRIPTOR;
                }
                return;
            }
            u.packet_roots -= self.len as u64;
            u.continuing -= Self::copy_cost(self.len);
            if cancel {
                u.metadata -= Self::DESCRIPTOR + MemoryLedger::ROOT_COST;
            }
        });
    }

    pub(crate) fn adopt(&mut self, data: &mut Chunk) -> bool {
        let Some(payment) = &mut self.payment else {
            return true;
        };
        if self.bound.is_none() && !data.adopt(payment, self.len) {
            return false;
        }
        if let Some(view) = &self.bound {
            *data = view.clone().submit(data);
        }
        let mut paid = self.payment.take().expect("funded packet");
        self.release_pending(&paid, false);
        self.bound = None;
        let descriptor = paid.split_off(Self::DESCRIPTOR);
        let root = data.write.as_ref().expect("admitted packet root");
        data.bytes = root.packet_view(
            std::mem::take(&mut data.bytes),
            data.backing.size,
            descriptor,
        );
        true
    }
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl Drop for PacketGrant {
    fn drop(&mut self) {
        if let Some(payment) = &self.payment {
            self.release_pending(payment, true);
        }
    }
}

/// A datagram in the send queue.
#[derive(Debug)]
struct OutDatagram {
    /// The flow prefix: stream ID and context, `None` for the session.
    flow: Option<(u64, u64)>,
    data: Chunk,
    /// When it was queued ([`DatagramConfig::queue_delay`]).
    at: Instant,
    deadline: Option<Instant>,
    require_native: bool,
    copy_policy: DatagramCopyPolicy,
    urgent: Option<bool>,
    independent_fate: bool,
    tag: u64,
    shape_held: Duration,
    #[cfg(all(feature = "tokio", not(loom)))]
    handoff: Option<splice_handoff::HandoffSpan>,
}

#[cfg(all(feature = "tokio", not(loom)))]
#[derive(Default)]
pub(crate) struct SpliceChunk {
    pub(crate) data: Chunk,
    pub(crate) copied: bool,
}

#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) enum SpliceDatagram {
    Data {
        context: u64,
        data: Chunk,
        remaining: Option<Duration>,
        copied: bool,
    },
    TooLarge,
}

/// A received datagram held for a peer stream not opened yet.
#[derive(Debug)]
struct WaitingDatagram {
    at: Instant,
    order: u64,
    sequence: Option<u64>,
    stream_id: u64,
    context: u64,
    data: Chunk,
    /// It arrived on a carrier's datagram channel.
    channel: bool,
}

const MAX_LINGER: Duration = Duration::from_secs(2);

/// How long an endpoint reads on once its `CONNECTION_CLOSE` is out, at the
/// smoothed RTT `rtt`.
pub(crate) fn linger_after(rtt: Duration) -> Duration {
    (rtt * 3).clamp(Duration::from_millis(250), MAX_LINGER)
}

/// How long an application close waits for the carriers to take
/// `CONNECTION_CLOSE` before the session ends locally.
///
/// Public only for the crates of this workspace (the secure carrier writes
/// its refusals within it); not part of the API.
#[doc(hidden)]
pub const CLOSE_HANDOFF_LIMIT: Duration = Duration::from_secs(1);

impl DatagramState {
    fn release_waiting_slot(&mut self, old: &WaitingDatagram) {
        self.index
            .remove(Queue::Unopened(old.stream_id), old.order, old.data.len());
        datagram::occupy_window(&mut self.window, old.sequence, false);
    }

    /// Heap bytes held: the state, its queues and the datagrams queued.
    fn heap_bytes(&self) -> usize {
        use std::mem::size_of;
        size_of::<Self>()
            + self.send.heap_bytes()
            + self
                .native_plans
                .as_deref()
                .map_or(0, channel::NativePlans::heap_bytes)
            + self
                .copies
                .as_deref()
                .map_or(0, datagram::PendingCopies::heap_bytes)
            + self.recv.capacity() * size_of::<(Chunk, Instant, u64)>()
            + self.held.len() * size_of::<HeldDatagram>()
            + self.waiting.heap_bytes()
            + self.index.total
            + self.capsule_bytes
            + self.capsule_streams.capacity() * size_of::<StreamKey>()
            + self.stream_expiry.len() * 2 * size_of::<(Instant, StreamKey)>()
            + self
                .window
                .as_ref()
                .map_or(0, datagram::ReceiveWindow::heap_bytes)
    }
}

/// The datagram state of a session that never had one.
static NO_DGRAM: DatagramState = DatagramState {
    send: datagram::SendDatagrams::new(),
    recv: VecDeque::new(),
    recv_codel: codel::Codel::new(),
    index: receive_queue::Index::new(),
    stream_bytes: 0,
    stream_expiry: BTreeSet::new(),
    capsule_bytes: 0,
    capsules: datagram::QueueCharge::EMPTY,
    capsule_streams: Vec::new(),
    held: std::collections::BTreeMap::new(),
    unoffered: BTreeSet::new(),
    waiting: datagram::WaitingDatagrams::new(),
    channel_gen: 0,
    native_plans: None,
    path: DatagramPath {
        max_payload: None,
        native: false,
        path_payload: None,
        native_payload: None,
        native_room: None,
    },
    next_sequence: 0,
    window: None,
    feedback: None,
    copies: None,
    stats: DatagramStats::EMPTY,
    counters: DatagramCounters {
        sent: 0,
        received: 0,
        dropped_recv: 0,
        dropped_resource: 0,
        resource_refusals: 0,
        byte_wait: false,
        dropped_limit: 0,
        sent_channel: 0,
        received_channel: 0,
    },
};

impl SessionCore {
    fn dgram(&self) -> &DatagramState {
        self.dgram.as_deref().unwrap_or(&NO_DGRAM)
    }

    fn dgram_mut(&mut self) -> &mut DatagramState {
        if self.dgram.is_none() {
            let mut d = Box::<DatagramState>::default();
            d.send.ledger = self.write_domain().cloned();
            d.index.ledger.clone_from(&d.send.ledger);
            self.dgram = Some(d);
        }
        self.dgram.as_deref_mut().unwrap()
    }
}

/// A received datagram held for the receive limiter
/// ([`DatagramConfig::limiter`]): the core never calls a limiter, which is
/// application code. The driver takes the held
/// datagrams with [`SessionCore::take_received_datagrams`] after the input
/// that carried them, asks the limiter for each outside the lock, records
/// its grant with [`ReceivedDatagram::set_granted`], and gives them back
/// with [`SessionCore::admit_datagrams`].
#[derive(Debug)]
pub struct ReceivedDatagram {
    order: u64,
    len: usize,
    granted: Option<u64>,
}

#[derive(Debug)]
struct HeldDatagram {
    at: Instant,
    sequence: Option<u64>,
    /// The stream and context, `None` for the session.
    stream: Option<(StreamKey, u64)>,
    data: Chunk,
}

impl ReceivedDatagram {
    /// The payload bytes, what the limiter is asked for.
    #[must_use]
    pub fn payload_len(&self) -> usize {
        self.len
    }

    /// Records the limiter's grant (`try_acquire(n, n)`); a datagram
    /// without one (`None`, the default) is dropped and counted
    /// (`datagrams_dropped_limit`). A grant whose datagram the queue then
    /// refuses is returned by `admit_datagrams`, to be refunded.
    pub fn set_granted(&mut self, granted: Option<u64>) {
        self.granted = granted;
    }
}

/// The no-effect budget, in thousandths of a token.
#[derive(Debug)]
struct NoEffectBudget {
    milli: i64,
    last: Option<Instant>,
}

const BUDGET_CAPACITY: i64 = 4096 * 1000;
/// 32 tokens per second is 32 thousandths per millisecond.
const BUDGET_REFILL_PER_MS: i64 = 32;

impl NoEffectBudget {
    fn new() -> Self {
        Self {
            milli: BUDGET_CAPACITY,
            last: None,
        }
    }

    fn refill(&mut self, now: Instant) {
        if let Some(last) = self.last {
            let ms = now.saturating_duration_since(last).as_millis();
            let ms = i64::try_from(ms).unwrap_or(i64::MAX / BUDGET_REFILL_PER_MS);
            if ms > 0 {
                self.milli = (self.milli + ms * BUDGET_REFILL_PER_MS).min(BUDGET_CAPACITY);
                self.last = Some(last + Duration::from_millis(ms.cast_unsigned()));
            }
        } else {
            self.last = Some(now);
        }
    }

    /// Charges one frame; `false` when the budget is exhausted.
    pub(super) fn charge(&mut self) -> bool {
        self.milli -= 1000;
        self.milli >= 0
    }

    fn tokens(&self) -> u64 {
        (self.milli.max(0) / 1000).cast_unsigned()
    }
}

/// The streams whose received data references the driver's read buffers,
/// and the buffer each inbound lane reads into.
#[derive(Debug, Default)]
struct RecvRefs {
    /// The read buffer each lane received its last bytes in, and its size:
    /// the driver still reads into it, so it is alive anyway. A lane's
    /// buffers before its current one are retired: the driver never reads
    /// into them again.
    current: Vec<(LaneId, Backing)>,
    /// Scratch of the bound: each buffer referenced, its size and the
    /// bytes referenced in it.
    tally: std::cell::RefCell<Vec<(u64, usize, usize)>>,
    /// Since the bound was last checked: at most this many bytes of
    /// retired buffers are referenced (each retirement adds its buffer),
    /// and at least this many bytes are referenced in all (each byte that
    /// arrives referenced adds one, each consumed or dropped takes one off,
    /// referenced or not). The bound is checked again only once these
    /// could break it.
    retired_at_most: usize,
    referenced_at_least: usize,
}

// Use the bitmap allocator's growth factor across representations. The
// reserve must still cover out-of-order data after it is promoted and
// retained as immutable spans, including moves of both maps.
const fn receive_capacity(live: usize) -> usize {
    live.saturating_add(live / 8)
}

impl RecvRefs {
    fn retired_bound(live: usize) -> usize {
        receive_capacity(live)
    }

    fn heap_bytes(&self) -> usize {
        self.current.capacity() * size_of::<(LaneId, Backing)>()
            + self.tally.borrow().capacity() * size_of::<(u64, usize, usize)>()
    }

    /// `n` more bytes of received data reference read buffers.
    fn referenced(&mut self, n: usize) {
        self.referenced_at_least = self.referenced_at_least.saturating_add(n);
    }

    /// `n` bytes of received data were consumed or dropped; whether the
    /// bound may be broken now (it is checked again).
    fn consumed(&mut self, n: u64) -> bool {
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        self.referenced_at_least = self.referenced_at_least.saturating_sub(n);
        self.retired_at_most > Self::retired_bound(self.referenced_at_least)
    }
}

/// What a close must still put on the wire.
#[derive(Debug, Clone)]
enum CloseFrame {
    /// `CONNECTION_CLOSE` type 0x1c.
    Transport {
        code: u64,
        frame_type: u64,
        reason: Bytes,
    },
    /// `CONNECTION_CLOSE` type 0x1d.
    Application { code: u64, reason: Bytes },
}

#[derive(Debug)]
struct CloseFlush {
    code: VarInt,
    reason: Bytes,
    caller_deadline: Option<Instant>,
}

#[derive(Debug)]
struct ClosingFrame {
    frame: CloseFrame,
    wait: Option<ProgressWait>,
    reads: Option<ProgressWait>,
}

/// Only the inactivity deadline moves when another lane advances or
/// the application consumes more of the peer's buffered data.
#[derive(Debug)]
struct ProgressWait {
    deadline: Instant,
    limit: Instant,
}

impl ProgressWait {
    fn new(now: Instant, idle: Option<Duration>, caller: Option<Instant>) -> Self {
        let total = idle
            .unwrap_or(DEFAULT_MAX_IDLE_TIMEOUT)
            .clamp(MAX_LINGER, DEFAULT_MAX_IDLE_TIMEOUT);
        let limit = now + total;
        let mut wait = Self {
            deadline: limit,
            limit: caller.map_or(limit, |at| at.min(limit)),
        };
        wait.advance(now);
        wait
    }

    fn advance(&mut self, now: Instant) {
        if now < self.deadline {
            self.deadline = (now + MAX_LINGER).min(self.limit);
        }
    }
}

/// The sans-IO state machine of one session.
///
/// The session never performs I/O and never reads a clock: the driver
/// feeds it the bytes each pipe delivers ([`SessionCore::receive`]), asks it
/// for the bytes to write when a pipe can take them
/// ([`SessionCore::poll_transmit`], which is where the scheduler decides),
/// fires its timers ([`SessionCore::poll_timeout`], [`SessionCore::handle_timeout`])
/// and drains its events ([`SessionCore::poll_event`]). The drivers of this
/// crate do that for tokio and for threads; other runtimes and language
/// bindings drive it the same way.
///
/// # Example
///
/// Two endpoints over one in-memory pipe, driven by hand:
///
/// ```
/// use std::time::Instant;
/// use zmux::__private::frame::Dir;
/// use zmux::__private::record::Framing;
/// use zmux::__private::session::{Config, PipeId, Role, SessionCore, TransmitBuf};
///
/// /// Moves what `from` has to write on pipe 0 to `to`.
/// fn pump(from: &mut SessionCore, to: &mut SessionCore, buf: &mut TransmitBuf, now: Instant) {
///     while from.wants_write(PipeId::new(0)) {
///         from.poll_transmit(PipeId::new(0), now, buf);
///         let mut bytes = Vec::new();
///         buf.copy_to_vec(&mut bytes);
///         if bytes.is_empty() {
///             break;
///         }
///         to.receive(PipeId::new(0), &bytes, now);
///     }
/// }
///
/// let now = Instant::now();
/// let mut client = SessionCore::new(Config::default(), Role::Client, None, now)?;
/// let mut server = SessionCore::new(Config::default(), Role::Server, None, now)?;
/// client.attach_pipe(PipeId::new(0), Framing::ByteStream, now);
/// server.attach_pipe(PipeId::new(0), Framing::ByteStream, now);
///
/// // Streams may be opened and written before establishment: the data
/// // goes out with the handshake.
/// let stream = client.open(Dir::Bidi)?;
/// client.write(stream, b"hello")?;
/// client.finish(stream)?;
///
/// let mut buf = TransmitBuf::default();
/// for _ in 0..4 {
///     pump(&mut client, &mut server, &mut buf, now);
///     pump(&mut server, &mut client, &mut buf, now);
/// }
/// let peer = server.accept(Dir::Bidi)?.expect("the client's stream");
/// let mut data = [0u8; 16];
/// let (n, fin) = server.read(peer, &mut data)?.expect("data");
/// assert_eq!(&data[..n], b"hello");
/// assert!(fin);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent session flags, not one mode an enum would encode"
)]
#[derive(Debug)]
pub struct SessionCore {
    /// Shared by the sessions of a listener; `set_scheduler` copies it.
    config: Arc<Config>,
    auth_generation: u64,
    /// The transport role of pipe 0 (`None` on a symmetric carrier).
    transport_role: Option<Role>,
    /// The local role: the transport role (or a placeholder) until
    /// establishment, then the negotiated one.
    role: Role,
    state: State,
    /// The values of the transport parameters this endpoint sends, which
    /// [`SessionCore::local_parameters`] builds again from the configuration.
    /// The session's own part of the local transport parameters, the rest
    /// being the shared configuration's ([`SessionCore::local_tp`]).
    local: tp::LocalTp,
    grease: (u64, Vec<u8>),
    /// The values of the peer's transport parameters, once processed.
    peer_tp: Option<tp::TpValues>,
    /// Early data under the zmux floor, until the peer's parameters are
    /// processed.
    early: Option<Box<early::EarlyState>>,
    features: Features,
    /// Attachments in pipe ID order: pipe 0 alone outside multipath.
    atts: Attachments,
    /// Multipath state, once multipath is in use.
    mp: Option<Box<mpath::Mp>>,
    /// Pipe acknowledgement state, while it is in use.
    pipe_ack: Option<pipe_ack::PipeAckState>,
    /// The epoch of the session's clock as `PIPE_ACK` ACK Time carries it,
    /// and as the forward delay samples read the send times.
    clock_epoch: Instant,
    /// The inbound pipe whose records are being processed.
    rx: u64,
    /// The index of the lane of `rx` whose records are being processed
    /// (0: lane 0).
    rx_lane: usize,
    /// The datagram being processed arrived on a carrier's datagram
    /// channel.
    rx_channel: bool,
    recv_refs: RecvRefs,
    receive: recv_store::ReceiveStore,
    /// The budget's release epoch when a writer or an opener last found
    /// it short; both retry after the next release.
    memory_blocked_at: Option<u64>,
    memory_writers: Vec<(StreamKey, u64, Funds)>,
    /// A bidirectional open found no receive funding.
    memory_opener: bool,
    receive_credit: Option<memory::ReceiveCredit>,
    read_loans: std::sync::OnceLock<Arc<recv_buf::ReadLoans>>,
    /// The outbound pipe whose batch is being built.
    tx: u64,
    /// The lane of `tx` the batch is for, and whether `tx` has lanes.
    tx_lane: u64,
    tx_lanes: bool,
    /// New stream bytes in the current batch.
    batch_stream_bytes: u64,
    /// Streams awaiting stream credit that may go on any pipe
    /// (`credit_hold.rs`).
    credit_held: u32,
    /// The last input or output of latency-sensitive frames, anything but
    /// acknowledgements and credit.
    exchange_at: Option<Instant>,
    /// While a batch takes stream data: the bytes of stream data,
    /// reinjection and copies the carrier queue limiter still lets it take;
    /// `None` when the pipe is not paced.
    pace_left: Option<u64>,
    pacing_timers: Option<Box<deadline::Deadlines<u64>>>,
    lane_open_timers: Option<Box<deadline::Deadlines<LaneId>>>,

    /// Present once the host announced an exporter on the bootstrap carrier:
    /// its value, passed by the host, which goes when the peer's parameters
    /// are processed, or at the close.
    exporter: Option<Box<Option<Vec<u8>>>>,
    /// The record mode of a first pipe on the secure carrier; `None` is Unmanaged.
    first_pipe_mode: Option<RecordMode>,
    /// The host declared pipe 0 end to end.
    declared: bool,
    /// The length of the instance identifier at the start of the local Locators.
    locator_instance: usize,
    ping: PingState,
    /// Boxed with the first GOAWAY step: a session that never shuts down
    /// gracefully holds none.
    goaway: Option<Box<GoAwayState>>,
    /// Boxed with the first datagram: a session without any holds none.
    dgram: Option<Box<DatagramState>>,
    /// Quality bands and the capacity floor, boxed
    /// once the application sets one: a session without holds none.
    quality: Option<Box<quality::Quality>>,
    peer_quality: Option<Box<peer_quality::PeerQuality>>,
    budget: NoEffectBudget,
    events: VecDeque<CoreEvent>,
    /// Boxed: an open session has neither.
    error: Option<Box<SessionError>>,
    close: Option<Box<ClosingFrame>>,
    /// Whether the GREASE TLV was used in a preamble already.
    grease_tlv_used: bool,
    srtt: Option<Duration>,
    /// The carrier's RTT estimate, from the driver.
    carrier_rtt: Option<Duration>,
    /// The minimum RTT of independent ping and acknowledgement samples.
    independent_min: Option<(Instant, Duration)>,
    tuning_path: u64,
    pressure_sequence: u64,
    /// `allow_connection_window_increase` proposals.
    window_increase: Option<Box<credit::IncreaseState>>,
    /// The rate bytes are handed to the carrier (single pipe).
    send_rate: filter::IntervalRate,
    /// The limit of probe requests (at most
    /// 16 `QX_PING` requests and `PIPE_PING` frames in any one second).
    requests: pipes::TokenBucket<16>,
    /// When auto-tuning last asked for a `QX_PING` sample.
    last_rtt_probe: Option<Instant>,
    /// The latest time an input carried; commands without a clock (stream
    /// operations) act at this time.
    now: Instant,
    handshake_deadline: Option<Instant>,
    /// Pipe 0's record with the local parameters was written completely.
    params_written: bool,
    /// The selected application protocol, one past its place in
    /// `config.runtime.protocols`, until establishment reports it.
    negotiated_protocol: Option<std::num::NonZeroU16>,
    /// Pipe 0 writes nothing yet ([`EarlyData::hold_first_flight`]) until
    /// the release or this time; `Some(None)`: no timeout. Boxed: rarely
    /// used, and every session holds the field.
    first_held: Option<Box<Option<Instant>>>,
    /// The responder's bootstrap pipe waits for the host's activation hook
    /// after its transport parameters ([`active`]).
    boot_hold: Option<active::BootHold>,
    idle_deadline: Option<Instant>,
    keep_alive_deadline: Option<Instant>,
    /// The last activity (`restart_idle`), which the keep-alive wait counts
    /// from.
    last_activity: Instant,
    /// A keep-alive was sent for that activity: at most one is.
    keep_alive_sent: bool,
    /// The generator of the keep-alive waits' draws.
    keep_alive_rng: u64,
    linger_deadline: Option<Instant>,
    /// Lane 0 lost its writer; give its reader time to deliver the peer's close.
    write_failure: Option<PipeFailure>,
    /// When an application close stops waiting for the carriers to take
    /// `CONNECTION_CLOSE` ([`SessionCore::close_handed_off`]).
    handoff_deadline: Option<Instant>,
    /// The hand-off limit passed: a close no longer waits for the
    /// carriers ([`SessionCore::close_returned`]).
    handoff_expired: bool,
    drain_outcome: DrainOutcome,
    // The final stream was discarded without a fresh clock sample.
    untimed_shutdown_close: bool,
    /// A graceful close sends what the streams wrote before its
    /// `CONNECTION_CLOSE`: its code and reason while it does.
    close_flush: Option<Box<CloseFlush>>,
    /// An abort was called: a close returns at once.
    close_aborted: bool,
    stats: SessionCounters,
    /// The linger deadline was extended once because the close was not
    /// written yet.
    linger_extended: bool,
    /// The peer's `CONNECTION_CLOSE` was processed: what arrived before it
    /// stays readable while the session is closing.
    peer_close_processed: bool,
    /// `Established` was emitted (it stays true through the close).
    established: bool,
    /// When the input that established the session was applied.
    established_at: Option<Instant>,
    /// Streams awaiting acceptance, a read or both during the read drain.
    peer_close_unread: usize,
    /// The linger was restarted when the carriers took `CONNECTION_CLOSE`.
    pub(in crate::proto::session) linger_from_delivery: bool,
    /// The application byte counters.
    meter: Arc<Meter>,
    /// The stream layer: the streams, their flow control and scheduling
    /// queues (`streams/`).
    streams: Streams,
    /// Shaping, once a shaper is set (`shape.rs`).
    shape: Option<Box<shape::Shaping>>,
    /// Stream events for the shapers while a batch holds their state.
    shape_pending: Option<Vec<(shaping::EventKind, u64, bool)>>,
    /// What Joins counted of their handshake plans.
    join_shaping: JoinShaping,
    /// Time 0 of the session clock shapers see.
    started: Instant,
    /// The budget in force for the sending direction; `None`: shaping is disabled.
    shape_budget: Option<shape_accounts::Storage<shaping::Budget>>,
    /// The accounts of the sending direction until the shaping state exists, which then
    /// owns them.
    shape_accounts: shape_accounts::Accounts,
}

const BIDI: usize = 0;
const UNI: usize = 1;

const fn di(dir: Dir) -> usize {
    match dir {
        Dir::Bidi => BIDI,
        Dir::Uni => UNI,
    }
}

const fn dir_of_index(i: usize) -> Dir {
    if i == BIDI { Dir::Bidi } else { Dir::Uni }
}

use crate::util::{f64_of, random_u64};

/// A Lane Key chosen uniformly at random.
pub(crate) fn random_key() -> [u8; 16] {
    let mut k = [0u8; 16];
    if getrandom::fill(&mut k).is_err() {
        k[..8].copy_from_slice(&random_u64().to_le_bytes());
        k[8..].copy_from_slice(&random_u64().to_le_bytes());
    }
    k
}

impl SessionCore {
    /// A session before any pipe is attached. `role` is the session-creation
    /// role: [`Role::Client`] and
    /// [`Role::Server`] are transport roles; [`Role::Auto`]
    /// sends `zmux_role` auto. `transport_role` is who dialled pipe 0 when
    /// the carrier tells (it overrides the transport role implied by
    /// `role`); a symmetric carrier passes `None`, and the roles are then
    /// resolved from `zmux_role` alone.
    pub fn new(
        config: impl Into<Arc<Config>>,
        role: Role,
        transport_role: Option<Role>,
        now: Instant,
    ) -> Result<Self, InvalidConfig> {
        Self::new_in(config.into(), role, transport_role, now, None, 0, None).map_err(|error| {
            match error {
                crate::ConnectError::InvalidConfig(error) => error,
                crate::ConnectError::MemoryBudget => InvalidConfig::new(
                    "memory_budget",
                    "cannot reserve initial receive credit and carrier working space",
                ),
                _ => unreachable!("core bootstrap performs no carrier I/O"),
            }
        })
    }

    /// [`SessionCore::new`] with the listener's `ledger` and the memory the
    /// bootstrap carrier holds; with `offer`, for parameters sent before the
    /// carrier is known to start the session.
    pub(crate) fn new_in(
        mut config: Arc<Config>,
        role: Role,
        transport_role: Option<Role>,
        now: Instant,
        ledger: Option<Arc<MemoryLedger>>,
        carrier_memory: u64,
        offer: Option<&mut OfferShare>,
    ) -> Result<Self, crate::ConnectError> {
        Self::prepare(&mut config)?;
        let opening = opening::Opening::new(&config, role, ledger, carrier_memory, offer)?;
        Self::open_with_credit(config, opening, (role, transport_role), now)
    }

    /// A server session whose parameters the peer was already sent: `offer`
    /// hands over what backs them, unless `config` changes them. It stays to
    /// end the carrier with when this fails.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn resume_offer(
        mut config: Arc<Config>,
        offer: &mut Offer,
        now: Instant,
    ) -> Result<Self, crate::ConnectError> {
        Self::prepare(&mut config)?;
        let opening = offer.opening(&config)?;
        Self::open_with_credit(config, opening, (Role::Server, Some(Role::Server)), now)
    }

    /// Brings `config` to the form a session runs with and validates it.
    fn prepare(config: &mut Arc<Config>) -> Result<(), InvalidConfig> {
        if config.initial_capacity.is_some() {
            Arc::make_mut(config).initial_capacity = None;
        }
        config.validate()
    }

    fn open_with_credit(
        config: Arc<Config>,
        opening: opening::Opening,
        (role, transport_role): (Role, Option<Role>),
        now: Instant,
    ) -> Result<Self, crate::ConnectError> {
        let keep_alive_rng = configured!(None::<u64>, config.test_hooks.probe_seed)
            .map_or_else(random_u64, |s| s ^ 0x6b65_6570_616c_6976);
        let opening::Opening {
            ledger,
            local,
            grease,
            credit: mut receive_credit,
            requested: requested_streams,
        } = opening;
        receive_credit.set_descriptor_capacity(Self::descriptor_capacity(&config));
        let staged = config.max_incoming_uni_streams == UniCredit::Staged;
        let stream_limits = receive_credit.initial_stream_limits();
        let window = receive_credit.positions();
        let transport_role = transport_role.or(match role {
            Role::Client => Some(Role::Client),
            Role::Server => Some(Role::Server),
            Role::Auto => None,
        });
        let mut streams = Streams::new(
            config.windows.send_buffer,
            stream_limits,
            requested_streams,
            staged && stream_limits[UNI] < STAGED_UNI_STREAMS.1,
            window,
        );
        let mut receive = recv_store::ReceiveStore::default();
        receive.owner = Some(ledger.clone());
        streams.set_write_domain(Some(ledger));
        let ping_start = configured!(None::<u64>, config.test_hooks.ping_seq_start).unwrap_or(0);
        let srtt = configured!(None::<Duration>, config.test_hooks.rtt);
        let hold = config.security.early_data.hold_first_flight;
        if hold && role != Role::Client {
            return Err(InvalidConfig::new(
                "security.early_data.hold_first_flight",
                "hold_first_flight requires the initiating endpoint",
            )
            .into());
        }
        let start_timeout = now.checked_add(config.handshake_wait());
        let shape_accounts = shape_accounts::Accounts::builtin(config.shaping.limits.as_deref());
        let mut session = Self {
            auth_generation: 0,
            early: None,
            // With the first flight held it runs from the release.
            handshake_deadline: start_timeout.filter(|_| !hold),
            params_written: false,
            negotiated_protocol: None,
            first_held: hold.then(|| Box::new(start_timeout)),
            boot_hold: None,
            config,
            transport_role,
            role: transport_role.unwrap_or(Role::Client),
            state: State::Establishing,
            local,
            grease,
            peer_tp: None,
            features: Features::default(),
            atts: Attachments::default(),
            mp: None,
            pipe_ack: None,
            clock_epoch: now,
            rx: 0,
            rx_lane: 0,
            rx_channel: false,
            recv_refs: RecvRefs::default(),
            receive,
            receive_credit: Some(receive_credit),
            memory_blocked_at: None,
            memory_writers: Vec::new(),
            memory_opener: false,
            read_loans: std::sync::OnceLock::new(),
            tx: 0,
            tx_lane: 0,
            tx_lanes: false,
            batch_stream_bytes: 0,
            credit_held: 0,
            exchange_at: None,
            pace_left: None,
            pacing_timers: None,
            lane_open_timers: None,

            exporter: None,
            first_pipe_mode: None,
            declared: false,
            locator_instance: 0,
            ping: PingState {
                next_seq: ping_start,
                ..PingState::default()
            },
            goaway: None,
            dgram: None,
            quality: None,
            peer_quality: None,
            budget: NoEffectBudget::new(),
            events: VecDeque::new(),
            error: None,
            close: None,
            grease_tlv_used: false,
            srtt,
            carrier_rtt: None,
            independent_min: None,
            tuning_path: 0,
            pressure_sequence: 0,
            window_increase: None,
            send_rate: filter::IntervalRate::default(),
            requests: pipes::TokenBucket::default(),
            last_rtt_probe: None,
            now,
            idle_deadline: None,
            keep_alive_deadline: None,
            last_activity: now,
            keep_alive_sent: false,
            keep_alive_rng,
            linger_deadline: None,
            write_failure: None,
            handoff_deadline: None,
            handoff_expired: false,
            drain_outcome: DrainOutcome::Pending,
            untimed_shutdown_close: false,
            close_flush: None,
            close_aborted: false,
            stats: SessionCounters::default(),
            linger_extended: false,
            peer_close_processed: false,
            established: false,
            established_at: None,
            peer_close_unread: 0,
            linger_from_delivery: false,
            meter: Arc::new(Meter::new()),
            streams,
            shape: None,
            shape_pending: None,
            join_shaping: JoinShaping::default(),
            started: now,
            shape_budget: Some(shape_accounts::Storage::Shared(&shape_accounts::BUILTIN)),
            shape_accounts,
        };
        if let Some(budget) = session.config.ask_shaping_budget(role)? {
            match session.config.shaping.shaper.clone() {
                Some(factory) => session.set_shaper_budgeted(Some(factory), budget)?,
                None => session.install_budget(budget)?,
            }
        }
        session.settle_receive();
        Ok(session)
    }

    /// Moves the session clock forward (inputs may carry the same time).
    /// A driver also calls it before a statistics snapshot, so that the
    /// durations since an event are current.
    pub(crate) fn tick(&mut self, now: Instant) {
        self.refresh_pressure();
        self.retry_held();
        if now > self.now {
            self.advance_shaping_waits(now);
            self.now = now;
        }
    }

    /// The session state.
    pub fn state(&self) -> State {
        self.state
    }

    /// The local role: the transport role until establishment, then the
    /// negotiated one.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The features in use (empty before establishment).
    pub fn features(&self) -> Features {
        if self.established {
            self.features
        } else {
            Features::default()
        }
    }

    /// The local transport parameter values in use: the shared
    /// configuration's, with the session's own.
    fn local_tp(&self) -> tp::TpValues {
        tp::TpValues::local(&self.config, &self.local)
    }

    /// The transport parameters this endpoint sends (or sent), built from
    /// the configuration and the session's nonces, Lane Key and locator.
    pub fn local_parameters(&self) -> TransportParameters {
        let l = &self.local;
        let nonce = l
            .multipath
            .as_ref()
            .map(|m| m.session_nonce)
            .unwrap_or_default();
        let mut tp = self
            .config
            .transport_parameters(l.role_nonce, nonce, l.lane_key);
        tp.zmux_multipath.clone_from(&l.multipath);
        if let Some(credit) = &mut tp.initial_max_data {
            *credit = l.receive_data;
        }
        if let Some(credit) = &mut tp.initial_max_streams_bidi {
            *credit = l.receive_streams[BIDI];
        }
        if let Some(credit) = &mut tp.initial_max_streams_uni {
            *credit = l.receive_streams[UNI];
        }
        if self.config.replay_parameters().is_none() {
            tp.zmux_carrier_datagrams |=
                l.carrier_datagrams && tp.max_datagram_frame_size.is_some();
            tp.zmux_carrier_datagram_padding = tp.zmux_carrier_datagrams;
        }
        tp
    }

    /// The `zmux_role` nonces, this endpoint's
    /// first, when both endpoints sent `auto`.
    pub fn role_nonces(&self) -> Option<(u64, u64)> {
        Some((
            self.local_tp().role_nonce?,
            self.peer_tp.as_ref()?.role_nonce?,
        ))
    }

    /// Whether the peer is a plain QMux peer.
    pub fn is_plain_qmux_peer(&self) -> bool {
        self.peer_tp.as_ref().is_some_and(|t| t.plain_qmux)
    }

    /// DATAGRAM support: (announced locally, announced by the peer), the
    /// peer's once its parameters were processed.
    pub fn datagram_support(&self) -> (bool, bool) {
        let peer = self
            .peer_tp
            .as_ref()
            .is_some_and(|t| t.max_datagram_frame_size() > 0);
        (self.config.enable_datagrams, peer)
    }

    /// `RESET_STREAM_AT` support: (local, the peer's once its parameters
    /// were processed).
    pub fn reset_stream_at_support(&self) -> (bool, bool) {
        (
            self.local_tp().reset_stream_at,
            self.peer_accepts_reset_stream_at(),
        )
    }

    /// Whether the peer accepts `RESET_STREAM_AT` (its `reset_stream_at`
    /// transport parameter), once its parameters were processed.
    pub fn peer_accepts_reset_stream_at(&self) -> bool {
        self.peer_tp.as_ref().is_some_and(|t| t.reset_stream_at)
    }

    /// The session's configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The error that ended the session, once it is closing.
    pub fn error(&self) -> Option<&SessionError> {
        self.error.as_deref()
    }

    /// Whether pipe 0's record with the local parameters was written, or
    /// pipe 0 has no outbound half to write it on.
    fn params_out(&self) -> bool {
        self.params_written || self.out_ref(0).is_none()
    }

    /// Whether the peer's parameters were processed. Streams and control
    /// frames go out from then on, behind the local parameters, also while
    /// the carrier still owes completion of their write.
    pub(super) fn peer_ready(&self) -> bool {
        self.peer_tp.is_some()
    }

    /// Whether the session was established at some point (its
    /// [`CoreEvent::Established`] was emitted), closed since or not.
    pub fn was_established(&self) -> bool {
        self.established
    }

    /// When the input that established the session was applied: the
    /// session time an establishment deadline is judged against.
    pub fn established_at(&self) -> Option<Instant> {
        self.established_at
    }

    /// Whether the session is established and not closing (SUSPENDED
    /// included).
    pub fn is_established(&self) -> bool {
        matches!(
            self.state,
            State::Active | State::Draining | State::Suspended
        )
    }

    /// The smoothed RTT, when sampled (`QX_PING`) or configured.
    pub fn rtt(&self) -> Option<Duration> {
        self.srtt
    }

    /// The variation of the `QX_PING` samples.
    pub(super) fn ping_rttvar(&self) -> Option<Duration> {
        self.ping.rttvar
    }

    /// The latest `QX_PING` sample.
    pub(super) fn ping_latest(&self) -> Option<Duration> {
        self.ping.latest
    }

    /// When the latest `QX_PING` sample was measured.
    pub(super) fn ping_latest_at(&self) -> Option<Instant> {
        self.ping.latest_at
    }

    /// The initial smoothed RTT of a pipe: a test hook, or 333 ms.
    #[cfg_attr(
        not(feature = "test-hooks"),
        expect(
            clippy::unused_self,
            reason = "only the test hooks read the session here"
        )
    )]
    fn initial_rtt(&self, pipe: u64) -> Duration {
        configured!(
            {
                let _ = pipe;
                INITIAL_RTT
            },
            {
                let h = &self.config.test_hooks;
                h.pipe_rtt
                    .iter()
                    .find(|(p, _)| *p == pipe)
                    .map(|(_, d)| *d)
                    .or(h.rtt)
                    .unwrap_or(INITIAL_RTT)
            }
        )
    }

    fn refresh_pressure(&mut self) -> bool {
        let sequence = self.write_domain().map_or(0, |d| d.pressure_sequence());
        if self.pressure_sequence != sequence {
            self.pressure_sequence = sequence;
            self.cancel_growth();
            self.streams.reset_trials();
        }
        let pressure = sequence & 1 != 0;
        if self.streams.memory_pressure() == pressure {
            return false;
        }
        self.set_memory_pressure(pressure);
        true
    }

    /// Apply the budget's pressure state without withdrawing advertised credit.
    fn set_memory_pressure(&mut self, on: bool) {
        if !self.streams.set_memory_pressure(on) {
            return;
        }
        if on {
            let floor = self.streams.recv_flow().initial_window;
            self.streams.set_session_window(floor);
            self.settle_receive();
            self.release_idle();
        } else {
            // Held bytes are released at once below the cap.
            self.credit_consumed(0);
        }
    }

    /// Whether memory pressure is set.
    pub fn memory_pressure(&self) -> bool {
        self.write_domain().is_some_and(|d| d.pressure())
    }

    /// A snapshot of a stream's statistics; `None` once
    /// the core no longer holds the stream.
    pub fn stream_stats(&self, key: StreamKey) -> Option<StreamStats> {
        if let Some(e) = self.streams.ended(key) {
            return Some(e.stats());
        }

        let s = self.streams.get(key)?;
        let mp = self.retains();
        let d = s.datagram_counts();
        let mut st = StreamStats {
            datagrams_sent: d.sent,
            datagrams_received: d.received,
            datagrams_dropped_recv: d.dropped_recv,
            datagrams_expired_recv: d.expired_recv,
            datagram_bytes_sent: d.bytes_sent,
            datagram_bytes_received: d.bytes_received,
            ..StreamStats::default()
        };
        if let Some(send) = &s.send {
            let first = send.offset.saturating_sub(send.base);
            st.bytes_written = send.written;
            st.bytes_sent = first + send.mp().resent;
            st.bytes_acknowledged = if mp {
                let m = send.mp();
                let floor = m.buf_floor.max(send.base);
                floor - send.base + m.acked.covered(floor, u64::MAX)
            } else {
                first
            };
            st.send_buffered = send.buf.len();
            st.retained = send.unacked_payload();
            if mp {
                let m = send.mp();
                st.pinned = m.acked.covered(m.buf_floor, m.buf_floor + send.buf.kept());
            }
            st.pipe = send.mp().bound.map(PipeId);
        }
        if let Some(r) = &s.recv {
            // Application bytes: none before a peer stream's preamble.
            st.bytes_received = match r.preamble_size() {
                Some(base) => r.arrived_from(base),
                None if self.features.preamble && !s.local => 0,
                None => r.arrived_from(0),
            };
            st.bytes_read = r.app_read;
            st.recv_buffered = r.buf.len() as u64;
            st.recv_window = r.window;
        }
        Some(st)
    }

    /// The session's application byte counters: a
    /// handle any thread may read without the session.
    pub fn meter(&self) -> &Arc<Meter> {
        &self.meter
    }

    /// The application byte counters of a stream,
    /// created on the first call; `None` once the core no longer holds the
    /// stream. The meter counts from the stream's start whenever it is
    /// first asked for, and keeps counting until the stream is discarded.
    pub fn stream_meter(&mut self, key: StreamKey) -> Option<Arc<Meter>> {
        if let Some(e) = self.streams.ended_mut(key) {
            let s = e.stats();
            return Some(
                e.meter
                    .get_or_insert_with(|| {
                        let m = Meter::new();
                        m.add(Count::Written, s.bytes_written);
                        m.add(Count::Read, s.bytes_read);
                        m.add(Count::DatagramSent, s.datagram_bytes_sent);
                        m.add(Count::DatagramReceived, s.datagram_bytes_received);
                        Arc::new(m)
                    })
                    .clone(),
            );
        }

        let s = self.streams.get_mut(key)?;
        let m = s.meter.get_or_insert_with(|| {
            let m = Meter::new();
            let written = s.send.as_ref().map_or(0, |x| x.written);
            let read = s.recv.as_ref().map_or(0, |r| r.app_read);
            let d = s.datagrams.as_ref().map(|d| d.counts).unwrap_or_default();
            m.add(Count::Written, written);
            m.add(Count::Read, read);
            m.add(Count::DatagramSent, d.bytes_sent);
            m.add(Count::DatagramReceived, d.bytes_received);
            Arc::new(m)
        });
        Some(m.clone())
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn observe_stream(&mut self, key: StreamKey, view: &Arc<StreamView>) {
        if let Some(e) = self.streams.ended_mut(key) {
            e.view = Some(Arc::downgrade(view));
            return;
        }

        if let Some(s) = self.streams.get_mut(key) {
            s.final_snapshot = Some(Arc::downgrade(view));
        }
    }

    /// Receive storage held for the application, including reassembly
    /// bookkeeping and the full capacity of every shared carrier root once.
    #[doc(hidden)]
    pub fn received_data_memory(&self) -> usize {
        self.streams
            .keys()
            .filter_map(|k| self.streams.get(k)?.recv.as_ref())
            .map(stream::RecvPart::memory)
            .sum::<usize>()
            + self.receive.heap_bytes()
            + self.receive_root_capacity()
    }

    // ---- pipes ---------------------------------------------------------

    /// Attaches the bootstrap carrier (pipe 0, both directions). Its
    /// outbound side starts with `QX_TRANSPORT_PARAMETERS` on the first
    /// `poll_transmit`.
    pub fn attach_pipe(&mut self, pipe: PipeId, framing: Framing, now: Instant) {
        if pipe != PipeId(0) {
            return;
        }
        self.attach_bootstrap(Some(framing), Some(framing), now);
    }

    /// Attaches the halves of the bootstrap pair that a carrier provides:
    /// both for a bidirectional carrier, one at a time for a split
    /// bootstrap whose two carriers a pairing token joined.
    pub fn attach_bootstrap(
        &mut self,
        inbound: Option<Framing>,
        outbound: Option<Framing>,
        now: Instant,
    ) {
        self.tick(now);
        let max = self.local_tp().max_record_size();
        let rtt = self.initial_rtt(0);
        let detection = self.detection(0, None);
        if self.atts.first().is_none_or(|a| a.id() != 0) {
            let joiner = self.transport_role != Some(Role::Server);
            // Room for this one alone: a single-pipe session has no other.
            self.atts.insert(Attachment::bootstrap(joiner));
            self.views_changed();
            self.stats.pipes_added += 1;
        }
        let mp = self.per_pipe();
        let a = self.atts.at_mut(0);
        if let Some(framing) = inbound {
            a.attach_inp(|| {
                InPipe::new(framing, max, InState::Open, now)
                    .with_classifier(Classifier::bootstrap(max))
            });
        }
        if let Some(framing) = outbound {
            a.attach_out(|| {
                let o = OutPipe::new(framing, OutState::Active, rtt, now);
                let o = if mp { o.with_mp(detection, now) } else { o };
                o.with_parameters_first()
            });
        }
    }

    /// Index of an attachment.
    #[inline]
    pub(crate) fn att_index(&self, id: u64) -> Option<usize> {
        self.atts.index_of(id)
    }

    #[inline]
    pub(crate) fn att(&self, id: u64) -> Option<&Attachment> {
        self.atts.get(id)
    }

    #[inline]
    pub(crate) fn att_mut(&mut self, id: u64) -> Option<&mut Attachment> {
        self.atts.get_mut(id)
    }

    #[inline]
    pub(crate) fn inp_mut(&mut self, id: u64) -> Option<&mut InPipe> {
        self.att_mut(id).and_then(Attachment::inp_mut)
    }

    #[inline]
    pub(crate) fn out_mut(&mut self, id: u64) -> Option<&mut OutPipe> {
        self.att_mut(id).and_then(Attachment::out_mut)
    }

    #[inline]
    pub(crate) fn out_ref(&self, id: u64) -> Option<&OutPipe> {
        self.att(id).and_then(Attachment::out)
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn set_pipe_connection(&mut self, id: PipeId, connection: &CarrierConnId) {
        if (self.config.offers_multipath() || self.config.scheduling.peer_quality)
            && let Some(attachment) = self.att_mut(id.0)
        {
            let known = attachment.physical_connection();
            let identified = known.is_none();
            let replaced = known.is_some_and(|old| old != connection);
            attachment.set_physical_connection(connection.clone());
            if identified {
                self.peer_quality_identified(id.0, connection);
            }
            if replaced {
                if let Some(attachment) = self.att_mut(id.0) {
                    attachment.set_replica_domain(None);
                }
                self.reset_datagram_outbound((
                    id.0,
                    crate::proto::frame::DatagramChannelKind::Record,
                ));
                self.reset_datagram_outbound((
                    id.0,
                    crate::proto::frame::DatagramChannelKind::Native,
                ));
            }
        }
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn pipe_ledger(&self, id: PipeId) -> Option<&Arc<accounting::Ledger>> {
        if !self.config.runtime.accounting.enabled {
            return None;
        }
        self.att(id.0)?.accounting()
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn set_pipe_ledger(&mut self, id: PipeId, ledger: Arc<accounting::Ledger>) {
        if let Some(att) = self.att_mut(id.0) {
            att.set_accounting(ledger);
        }
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn switch_pipe_accounting(
        &mut self,
        id: PipeId,
        sources: CarrierHalfSources,
    ) -> Result<(), std::io::ErrorKind> {
        let connection = sources.send.connection.clone();
        if let Some(ledger) = self.pipe_ledger(id) {
            ledger
                .switch(sources)
                .map_err(|_| std::io::ErrorKind::PermissionDenied)?;
        }
        if let Some(connection) = connection {
            self.set_pipe_connection(id, &connection);
        }
        Ok(())
    }

    /// The inbound side of a pipe ended, or of one of its lanes. Complete
    /// records already received were processed; an end inside a record is
    /// a pipe failure. A pipe with lanes ends gracefully once every lane
    /// did at a record boundary; a lane that ends before its second record is no event of it.
    pub fn pipe_ended(&mut self, at: impl Into<LaneId>, end: PipeEnd, now: Instant) {
        let at = at.into();
        self.tick(now);
        self.pick_input();
        let pipe = at.pipe.0;
        if let Some(ledger) = self.att(pipe).and_then(|a| a.accounting()) {
            ledger.finish_read(at.lane.0);
        }
        let Some(p) = self.inp_mut(pipe) else {
            return;
        };
        if p.state() == InState::Ended {
            return;
        }
        let Some(li) = p.lane_index(at.lane.0) else {
            return;
        };
        if li > 0 {
            self.inbound_lane_ended(pipe, li, end, now);
        } else {
            let clean = end == PipeEnd::Eof && p.at_clean_end();
            if clean && p.lane_count() > 1 && !p.zero_ended_cleanly() {
                // The other lanes are still open: the pipe ends with them.
                return;
            }
            self.inbound_ended(pipe, end, clean, now);
        }
        self.recv_lane_gone(pipe);
    }

    /// The single pipe's inbound side ended ([`Self::inbound_ended`]).
    pub(super) fn single_inbound_ended(
        &mut self,
        pipe: u64,
        end: PipeEnd,
        clean: bool,
        now: Instant,
    ) {
        let Some(p) = self.inp_mut(pipe) else {
            return;
        };
        if p.state() == InState::Ended {
            return;
        }
        p.end();
        match self.state {
            State::Closed => {}
            State::Closing => {
                if matches!(end, PipeEnd::Error(_))
                    && let Some(o) = self.out_mut(pipe)
                {
                    o.carrier_closed();
                    if o.reliable_pending() && !self.close_waiting() {
                        self.settle_drain(DrainOutcome::Unknown);
                    }
                    self.views_changed();
                }
                // No acknowledgement can arrive any more.
                self.recheck_close_wait();
                self.maybe_closed(now);
            }
            _ if self.write_failure.is_some() => self.finish_write_failure_linger(),
            _ if clean && self.is_established() && !self.acknowledged() => {
                // The peer's idle close; with
                // acknowledgement a graceful end without CONNECTION_CLOSE is
                // a carrier failure, below.
                self.set_error(SessionError::IdleTimeout { remote: true });
                self.enter_closing(None, now);
                self.maybe_closed(now);
            }
            _ => {
                // A carrier failure, or an end inside a record: close without frames.
                self.set_error(SessionError::PipesLost {
                    last: Some(end.failure()),
                });
                self.closed_now();
            }
        }
    }

    /// A write to the pipe failed with `error`, or to one of its lanes: the carrier is gone. A lane that is not confirmed is
    /// refused instead, and its pipe goes on.
    pub fn write_failed(
        &mut self,
        at: impl Into<LaneId>,
        error: impl Into<CarrierError>,
        now: Instant,
    ) {
        let at = at.into();
        self.tick(now);
        if self.state == State::Closing
            && !self.close_waiting()
            && self
                .out_ref(at.pipe.0)
                .is_some_and(OutPipe::reliable_pending)
        {
            self.settle_drain(DrainOutcome::Unknown);
        }
        if let Some(ledger) = self.att(at.pipe.0).and_then(|a| a.accounting()) {
            ledger.write_imprecise();
        }
        if at.lane.0 != 0 {
            self.outbound_lane_failed(at.pipe.0, at.lane.0, error.into(), now);
            return;
        }
        self.outbound_failed(at, PipeFailure::Carrier(error.into()), now);
    }

    /// Reports completion of the sending half's carrier shutdown.
    pub fn write_shutdown_complete(&mut self, at: impl Into<LaneId>, now: Instant) {
        let at = at.into();
        self.tick(now);
        let Some(out) = self.out_mut(at.pipe.0) else {
            return;
        };
        let was_pending = out.graceful_shutdown_pending();
        if at.lane.0 == 0 {
            out.shutdown_complete();
        } else if let Some(lanes) = out.lanes_mut() {
            lanes.lane_closed(at.lane.0);
        }
        if was_pending && !out.graceful_shutdown_pending() {
            self.pipe_event(at.pipe.0, PipeHalf::Outbound);
            self.try_retire(now);
        }
        if at.lane.0 == 0 {
            self.cancel_pipe_lane_open(at.pipe.0);
        } else {
            self.cancel_lane_open(at);
        }
        if self.state == State::Closing {
            self.settle_pipe(at.pipe.0, now);
            self.maybe_closed(now);
        }
    }

    // ---- events and timers ---------------------------------------------

    /// Frees unused event and batch queue storage once the session has
    /// been idle for a second. Active queues keep their storage.
    pub(crate) fn release_idle(&mut self) {
        if self.events.is_empty() {
            self.events = VecDeque::new();
        }
        self.reclaim_receive_space(true);
        if let Some(domain) = self.write_domain() {
            domain.release_idle_index();
        }
        if self.shape_pending.is_none() {
            self.accounts_mut().release_idle();
        }
        self.streams.release_idle_write_roots();
        for o in self.atts.outs_mut() {
            o.release_idle();
        }
    }

    /// The next event. A driver takes every event after each command and
    /// timeout, until this returns `None`: stream readiness is coalesced
    /// (one `StreamReadable` or `StreamWritable` per stream until it is
    /// taken here), so an event left queued holds back the next one of its
    /// stream.
    pub fn poll_event(&mut self) -> Option<CoreEvent> {
        self.wake_memory_waiters();
        if self
            .dgram
            .as_ref()
            .is_some_and(|d| !d.capsule_streams.is_empty())
        {
            self.close_all_capsules();
        }
        self.flush_cover_reports();
        let e = self.events.pop_front()?;
        match &e {
            CoreEvent::StreamReadable(k) => {
                if let Some(s) = self.streams.get_mut(*k) {
                    s.notified_readable = false;
                }
            }
            CoreEvent::StreamWritable(k) => {
                let k = *k;
                if let Some(s) = self.streams.get_mut(k) {
                    s.notified_writable = false;
                }
                // Room, sent bytes or the stream's end: the capsule queue
                // moves first, so a woken writer sees its outcome.
                self.dispatch_capsules(k);
            }
            _ => {}
        }
        Some(e)
    }

    /// The earliest deadline at which [`SessionCore::handle_timeout`] must run.
    pub fn poll_timeout(&self) -> Option<Instant> {
        if self.state == State::Closed {
            return None;
        }
        if self.write_failure.is_some() {
            return self.linger_deadline;
        }
        let ping = self
            .ping
            .outstanding
            .and_then(|(_, at)| at.checked_add(self.ping_timeout()))
            .or_else(|| {
                // An owed request waits for the rate limit.
                self.ping
                    .request_pending
                    .then(|| self.requests.slots_at(self.now, 1))
                    .flatten()
                    .filter(|&t| t > self.now)
            });
        let mp = self.path_deadline();
        [
            self.handshake_deadline,
            self.first_held.as_deref().copied().flatten(),
            self.idle_deadline,
            self.keep_alive_deadline,
            self.linger_deadline,
            self.close
                .as_ref()
                .and_then(|c| c.wait.as_ref().or(c.reads.as_ref()))
                .map(|w| w.deadline),
            self.handoff_deadline,
            self.flush_deadline(),
            self.lanes_deadline(),
            ping,
            mp,
            self.goaway().phase_two_at,
            self.pacing_deadline(),
            self.quality_deadline(),
            self.timing_deadline(),
            self.shape_deadline(),
            self.native_shape_deadline(),
            self.waiting_deadline(),
            self.dgram().stream_expiry.first().map(|(at, _)| *at),
            self.datagram_send_deadline(),
            self.datagram_feedback_deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Local send work (pacing, shaping, delayed ACKs) needs no carrier poll.
    /// Check all input deadlines: a late wake can cover several timers.
    #[cfg(all(any(feature = "blocking", feature = "tokio"), not(loom)))]
    pub(crate) fn input_timeout_due(&self, now: Instant) -> bool {
        [
            self.handshake_deadline,
            self.idle_deadline,
            self.keep_alive_deadline,
            self.linger_deadline,
            self.close
                .as_ref()
                .and_then(|c| c.wait.as_ref().or(c.reads.as_ref()))
                .map(|w| w.deadline),
            self.lanes_deadline(),
            self.waiting_deadline(),
            self.ping
                .outstanding
                .and_then(|(_, at)| at.checked_add(self.ping_timeout())),
        ]
        .into_iter()
        .flatten()
        .any(|at| at <= now)
            || self.mp_input_due(now)
    }

    /// Fires every timer due at `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.fire_timers(now);
        self.shape_owner_turn();
        self.native_shape_timeout();
        // Last: the quality reports read the estimates and pipe views as
        // the other timers left them.
        self.expire_timing(now);
        self.quality_timeout(now);
        self.health_timeouts();
    }

    fn fire_timers(&mut self, now: Instant) {
        // Bytes that waited for unwritable pipes since the last input.
        self.refresh_waiting();
        self.tick(now);
        self.pick_input();
        if self.write_failure.is_some() {
            // The read side can still deliver a close. Its linger bounds this wait.
            if self.linger_deadline.is_some_and(|deadline| now >= deadline) {
                self.finish_write_failure_linger();
            }
            return;
        }
        self.pacing_timeout(now);
        if self.state == State::Closed {
            return;
        }
        self.expire_waiting(now);
        self.expire_stream_datagrams(now);
        self.expire_send_datagrams();
        self.expire_datagram_feedback();
        if self
            .close
            .as_ref()
            .and_then(|c| c.wait.as_ref())
            .is_some_and(|w| now >= w.deadline)
        {
            // The next stall transition queues a repair and restarts the
            // inactivity interval. Never suspend the absolute deadline.
            if self.close_recovery_pending(now)
                && let Some(wait) = self.close.as_mut().and_then(|c| c.wait.as_mut())
                && now < wait.limit
            {
                wait.deadline = wait.limit;
            } else {
                self.end_close_wait();
            }
        }
        let untimed_shutdown_close = std::mem::take(&mut self.untimed_shutdown_close);
        let stale_linger = untimed_shutdown_close
            && self.linger_deadline.is_some_and(|d| now >= d)
            && self.atts.outs().any(OutPipe::unwritten);
        if self.flush_deadline().is_some_and(|d| now >= d)
            && self.handoff_deadline.is_some_and(|d| now < d)
        {
            self.check_close_flush(now);
        }
        if self.handoff_deadline.is_some_and(|d| now >= d) {
            self.handoff_deadline = None;
            self.handoff_expired = true;
            self.settle_drain(if self.close_flush.is_some() {
                DrainOutcome::Incomplete
            } else {
                DrainOutcome::Unknown
            });
            if let Some(f) = self.close_flush.take() {
                // The flush took the whole bound: what is left is
                // discarded, and CONNECTION_CLOSE goes out in the background
                // within one more limit, as an abort's.
                self.close_with(f.code, &f.reason, now);
                self.handoff_deadline = Some(now + self.handoff_limit());
                return;
            }
            // A command without a clock can start both timers in the past.
            // Release the hand-off waiter, then give the unwritten close its
            // one linger period before tearing down the carriers.
            if !stale_linger && !self.close_handed_off() {
                self.expire_handoff(now);
                return;
            }
        }
        if self
            .close
            .as_ref()
            .and_then(|c| c.reads.as_ref())
            .is_some_and(|w| now >= w.deadline)
        {
            self.closed_now();
            return;
        }
        if self.linger_deadline.is_some_and(|d| now >= d) {
            // The linger runs from the delivery of CONNECTION_CLOSE: while
            // a carrier is still taking it, the hand-off limit bounds the
            // wait, and the delivery starts the linger
            // ([`Self::pipe_written`]).
            if let Some(h) = self.handoff_deadline.filter(|_| !self.close_handed_off()) {
                self.linger_deadline = Some(h);
                return;
            }
            // The deadline may come from a stale clock (a command without a
            // time ended the session): give the close one linger period
            // from now to be written.
            let unwritten = self.atts.outs().any(OutPipe::unwritten);
            if unwritten && !self.linger_extended {
                self.linger_extended = true;
                self.linger_deadline = Some(now + self.linger_timeout());
                return;
            }
            self.linger_deadline = None;
            if self.peer_close_unread > 0 {
                // The read drain keeps only the application data. Any open
                // carrier halves still end at the physical linger deadline.
                self.start_read_wait(now);
                for a in &self.atts {
                    let pipe = PipeId(a.id());
                    if a.inp().is_some_and(InPipe::close_unreported) {
                        self.events.push_back(CoreEvent::ClosePipe {
                            pipe,
                            half: PipeHalf::Inbound,
                            abort: true,
                        });
                    }
                    if a.out().is_some_and(OutPipe::close_unreported) {
                        self.events.push_back(CoreEvent::ClosePipe {
                            pipe,
                            half: PipeHalf::Outbound,
                            abort: true,
                        });
                    }
                }
                return;
            }
            self.closed_now();
            return;
        }
        if self.goaway().phase_two_at.is_some_and(|t| now >= t) {
            self.goaway_mut().phase_two_at = None;
            self.goaway_phase_two(now);
        }
        if self
            .first_held
            .as_deref()
            .copied()
            .flatten()
            .is_some_and(|d| now >= d)
            && self.release_first_flight(now)
        {
            self.stats.first_flight_timeouts += 1;
        }
        if self.handshake_deadline.is_some_and(|d| now >= d) {
            self.handshake_deadline = None;
            if self.state == State::Establishing {
                self.set_error(SessionError::HandshakeTimeout);
                self.closed_now();
                return;
            }
        }
        if self.idle_deadline.is_some_and(|d| now >= d) {
            self.idle_deadline = None;
            if self.is_established() {
                self.set_error(SessionError::IdleTimeout { remote: false });
                // Toward a plain QMux peer: shut down without frames; in a
                // session with acknowledgement CONNECTION_CLOSE
                // (ZMUX_IDLE_TIMEOUT) on every live outbound pipe.
                let frame = self.acknowledged().then(|| CloseFrame::Transport {
                    code: TransportErrorCode::ZMUX_IDLE_TIMEOUT.0,
                    frame_type: 0,
                    reason: Bytes::new(),
                });
                self.enter_closing(frame, now);
                return;
            }
        }
        if let Some((_, at)) = self.ping.outstanding
            && at
                .checked_add(self.ping_timeout())
                .is_some_and(|t| now >= t)
        {
            // The request stops being outstanding.
            self.ping_lost();
            if self.goaway().fence.is_some() {
                self.goaway_mut().fence = None;
                self.goaway_mut().fence_pending = true;
                self.ping.request_pending = true;
            }
        }
        if self.keep_alive_deadline.is_some_and(|d| now >= d) {
            if self.is_established() && self.ping.outstanding.is_none() {
                // At most one QX_PING after each activity: the next activity, such as its answer,
                // restarts the timer; an unanswered one lets the idle timeout run.
                self.keep_alive_deadline = None;
                self.keep_alive_sent = true;
                self.ping.request_pending = true;
            } else {
                // A request is outstanding already: it probes in place of
                // this one.
                self.keep_alive_deadline = self.keep_alive_wait().and_then(|p| now.checked_add(p));
            }
        }
        self.lanes_timeouts(now);
        self.path_timeout(now);
    }

    /// The outstanding request stopped being outstanding without its
    /// response (its timeout, or the loss of its pipe): a late response
    /// matches nothing, so an application ping still waiting asks again,
    /// as a GOAWAY fence does.
    pub(super) fn ping_lost(&mut self) {
        self.ping.outstanding = None;
        if self.ping.wanted > self.ping.answered {
            self.ping.request_pending = true;
        }
    }

    fn ping_timeout(&self) -> Duration {
        (self.rtt_or_default() * 3).max(Duration::from_secs(1))
    }

    fn linger_timeout(&self) -> Duration {
        #[cfg(feature = "test-hooks")]
        if let Some(t) = self.config.test_hooks.linger_timeout {
            return t;
        }
        linger_after(self.rtt_or_default())
    }

    fn push_event(&mut self, e: CoreEvent) {
        // The one release point of per-pipe state of the subsystems.
        if let CoreEvent::PipeRetired { pipe, .. } = e {
            self.quality_retired(pipe.0);
            self.shape_retired(pipe.0);
            self.retire_datagram_feedback(pipe);
        }
        if matches!(
            e,
            CoreEvent::PipeState { .. }
                | CoreEvent::PipeRetired { .. }
                | CoreEvent::PipePriorityChanged { .. }
        ) {
            // A custom decision made before no longer applies.
            self.advance_pick_generation();
        }
        if matches!(
            e,
            CoreEvent::PipeState { .. }
                | CoreEvent::PipeRetired { .. }
                | CoreEvent::PipeHold { .. }
        ) && let Some(mp) = self.mp.as_deref_mut()
        {
            // A delivery window must not span the change.
            mp.topology += 1;
        }
        let pipes = matches!(
            e,
            CoreEvent::PipeState { .. } | CoreEvent::PipeRetired { .. }
        );
        self.events.push_back(e);
        if pipes {
            // Another pipe may carry the datagrams now.
            self.note_datagram_path();
        }
    }

    fn notify_readable(&mut self, key: StreamKey) {
        if let Some(s) = self.streams.get_mut(key)
            && !s.notified_readable
        {
            s.notified_readable = true;
            self.events.push_back(CoreEvent::StreamReadable(key));
        }
    }

    fn notify_writable(&mut self, key: StreamKey) {
        // Whatever changed the part may change its fair-share standing.
        self.sync_holder(key);
        self.streams.notify_writable(key, &mut self.events);
    }

    // ---- closing -------------------------------------------------------

    /// The first failure wins. A successful local close can still receive
    /// a peer failure before the session reaches CLOSED.
    fn set_error(&mut self, e: SessionError) {
        if self.state == State::Closed {
            return;
        }
        if let Some(current) = self.error.as_deref_mut() {
            if current.clean_shutdown() && e.is_remote() && !e.clean_shutdown() {
                *current = e;
            }
        } else {
            self.error = Some(Box::new(e.clone()));
            self.sync_all_pipe_health();
            self.events.push_back(CoreEvent::Closed(e));
        }
    }

    /// Closes the session because of a violation the local endpoint found.
    /// Closes the session with a transport `INTERNAL_ERROR`: after a panic
    /// under its lock in a driver, or when it cannot go on. It does nothing
    /// once the session is closing.
    pub fn fail_internal(&mut self, reason: &'static str, now: Instant) {
        self.protocol_error(
            Error::new(TransportErrorCode::INTERNAL_ERROR, 0, reason),
            now,
        );
    }

    /// Counts an open that waited for stream credit
    /// ([`SessionStats::stream_credit_waits`]); the driver calls it once per open.
    pub fn count_credit_wait(&mut self) {
        self.stats.stream_credit_waits += 1;
    }

    /// Closes a session the listener does not take: `CONNECTION_REFUSED`,
    /// after the session's own parameters, so that the peer reads why. It
    /// abandons pending offers if the peer has already closed.
    pub fn refuse(&mut self, reason: &'static str, now: Instant) {
        self.refuse_with_reason(Bytes::from_static(reason.as_bytes()), now);
    }

    /// Refuses a bootstrap with the listener's opaque reason bytes.
    pub fn refuse_with_reason(&mut self, mut reason: Bytes, now: Instant) {
        if self.state >= State::Closing {
            self.cancel_accepts();
            return;
        }
        reason.truncate(clip_reason(&reason).len());
        let code = TransportErrorCode::CONNECTION_REFUSED;
        self.set_error(SessionError::TransportClosed {
            code,
            frame_type: 0,
            reason: reason.clone(),
            details: Vec::new(),
            remote: false,
        });
        self.enter_closing(
            Some(CloseFrame::Transport {
                code: code.0,
                frame_type: 0,
                reason,
            }),
            now,
        );
    }

    /// The handshake ends at `at` instead of the configured time from the
    /// session's creation; `None` is no bound.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn set_handshake_deadline(&mut self, at: Option<Instant>) {
        if self.state < State::Closing {
            self.handshake_deadline = at;
        }
    }

    /// Ends a session that never started, on the carrier it presented its
    /// parameters on: its own `CONNECTION_CLOSE`, encoded with the carrier's
    /// shaping plan as any close. Does nothing once the session is closing.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn close_unstarted(&mut self, close: &crate::proto::setup::Close, now: Instant) {
        use crate::proto::setup::Close;
        if self.state >= State::Closing {
            return;
        }
        let frame = match close {
            Close::Application(code, reason) => CloseFrame::Application {
                code: code.into_inner(),
                reason: Bytes::copy_from_slice(clip_reason(reason)),
            },
            Close::Transport(code, reason) => CloseFrame::Transport {
                code: code.0,
                frame_type: 0,
                reason: Bytes::copy_from_slice(clip_reason(reason)),
            },
        };
        self.set_error(match &frame {
            CloseFrame::Application { code, reason } => SessionError::ApplicationClosed {
                code: VarInt::from_u64(*code).unwrap_or(VarInt::ZERO),
                reason: reason.clone(),
                remote: false,
            },
            CloseFrame::Transport { code, reason, .. } => SessionError::TransportClosed {
                code: TransportErrorCode(*code),
                frame_type: 0,
                reason: reason.clone(),
                details: Vec::new(),
                remote: false,
            },
        });
        self.enter_closing(Some(frame), now);
    }

    fn protocol_error(&mut self, e: Error, now: Instant) {
        if self.state >= State::Closing {
            return;
        }
        self.set_error(if e.code() == TransportErrorCode::ZMUX_RESUME_FAILED {
            SessionError::ResumeFailed {
                reason: Bytes::from_static(e.reason().as_bytes()),
                remote: false,
            }
        } else {
            SessionError::TransportClosed {
                code: e.code(),
                frame_type: e.frame_type(),
                reason: Bytes::from_static(e.reason().as_bytes()),
                details: e.details().collect(),
                remote: false,
            }
        });
        // The reason with its diagnostic line.
        let reason = if e.details().next().is_none() {
            Bytes::from_static(e.reason().as_bytes())
        } else {
            Bytes::from(e.reason_phrase())
        };
        self.enter_closing(
            Some(CloseFrame::Transport {
                code: e.code().0,
                frame_type: e.frame_type(),
                reason,
            }),
            now,
        );
    }

    /// Enters CLOSING: the close frame (if any) is sent, then the write side
    /// is shut down, then the endpoint lingers.
    fn enter_closing(&mut self, frame: Option<CloseFrame>, now: Instant) {
        if self.state >= State::Closing {
            return;
        }
        let caller = self.close_flush.take().and_then(|f| f.caller_deadline);
        self.state = State::Closing;
        if !self.peer_close_processed {
            self.discard_offers();
        }
        self.clear_timing();
        self.sync_all_pipe_health();
        self.write_failure = None;
        self.wipe_exporter();
        self.close = frame.map(|frame| {
            Box::new(ClosingFrame {
                frame,
                wait: None,
                reads: None,
            })
        });
        self.handshake_deadline = None;
        self.idle_deadline = None;
        self.keep_alive_deadline = None;
        self.ping.outstanding = None;
        self.linger_deadline = Some(now + self.linger_timeout());
        self.lane_open_timers = None;
        if self.close.is_some() && self.handoff_deadline.is_none() {
            self.handoff_deadline = Some(now + self.handoff_limit());
        }
        self.start_close_wait(now, caller);
        if !self.atts.outs().any(OutPipe::is_live) {
            self.start_read_wait(now);
        }
        // Deferred joins never went: their carriers are closed now.
        while let Some(i) = self.atts.iter().position(Attachment::deferred) {
            self.drop_deferred(i);
        }
        if !self.close_waiting() {
            // A close that waits keeps its pipes usable for the transport
            // work of the wait ([`Self::end_close_wait`] shuts them down).
            self.shut_down_outs();
        }
        if let Some(mp) = &mut self.mp {
            mp.closing(now);
        }
        if let Some(goaway) = &mut self.goaway {
            goaway.draining.clear();
        }
        self.wake_all_streams();
        self.maybe_closed(now);
    }

    /// CLOSING ends when the write side is shut down and the inbound side
    /// ended (or at the linger deadline).
    fn maybe_closed(&mut self, now: Instant) {
        if self.state != State::Closing {
            return;
        }
        // Protocol rule: a single pipe's inbound side ends with its
        // outbound one; a multipath pipe's are apart.
        let single = !self.is_multipath();
        // A pipe held for activation is not waited for: its carrier
        // closes once the hook returns.
        let done = self
            .atts
            .iter()
            .filter(|a| !self.holds_active(a.id()))
            .all(|a| {
                let out_closed = a.out().is_some_and(OutPipe::out_closed);
                let in_done =
                    a.inp().is_none_or(|p| p.state() == InState::Ended) || (single && out_closed);
                let out_done = a.out().is_none_or(|out| {
                    out.write_done() && (self.close.is_none() || out.close_handed_off())
                });
                in_done && out_done
            });
        if !done {
            return;
        }
        if self.peer_close_unread > 0 {
            self.start_read_wait(now);
            return;
        }
        self.closed_now();
    }

    /// The peer's `CONNECTION_CLOSE` was read on inbound pipe `pipe`: the
    /// peer sends nothing after it there ([`Self::settle_pipe`]).
    pub(super) fn peer_close_read(&mut self, pipe: u64, now: Instant) {
        if let Some(p) = self.inp_mut(pipe) {
            p.mark_peer_close();
        }
        self.settle_pipe(pipe, now);
    }

    /// Closing: the pipe's linger ends once the peer's `CONNECTION_CLOSE`
    /// was read on it and ours was handed to its carrier (or it cannot
    /// carry one): its input ends, and the driver closes the carrier,
    /// without waiting for the peer's end of input, which a carrier
    /// without a half-close never shows. The other pipes keep their own
    /// linger, and the session ends when all are done
    /// ([`Self::maybe_closed`]). Called again whenever either happens.
    pub(super) fn settle_pipe(&mut self, pipe: u64, now: Instant) {
        if self.state != State::Closing {
            return;
        }
        let Some(a) = self.att(pipe) else {
            return;
        };
        if !a
            .inp()
            .is_some_and(|p| p.peer_close_read() && p.state() != InState::Ended)
            || !a.out().is_none_or(OutPipe::close_handed_off)
        {
            return;
        }
        let report = self.inp_mut(pipe).is_some_and(InPipe::end_gracefully);
        if report {
            self.push_event(CoreEvent::ClosePipe {
                pipe: PipeId(pipe),
                half: PipeHalf::Inbound,
                abort: false,
            });
        }
        self.recv_lane_gone(pipe);
        self.maybe_closed(now);
    }

    fn start_read_wait(&mut self, now: Instant) {
        if self.peer_close_unread > 0 {
            let idle = self.idle_timeout();
            if let Some(close) = &mut self.close {
                close
                    .reads
                    .get_or_insert_with(|| ProgressWait::new(now, idle, None));
            }
        }
    }

    /// Count each queued offer or unread stream once. No more streams
    /// or data arrive after the peer's close.
    pub(super) fn peer_close_received(&mut self) {
        if self.close_flush.is_some() {
            self.discard_offers();
        }
        self.peer_close_processed = true;
        self.peer_close_unread = self
            .streams
            .keys()
            .filter_map(|k| self.streams.get(k))
            .filter(|s| {
                let held = s.holds_unread();
                s.drain_wait.set(held);
                held
            })
            .count();
    }

    fn discard_offers(&mut self) {
        for d in 0..2 {
            while let Some(key) = self.streams.accept(d) {
                self.clear_stream_datagrams(key);
                self.retire_stream(key);
            }
        }
    }

    /// Closing locally abandons queued offers. Streams already handed
    /// to the application keep their own unread bytes and ends.
    fn cancel_accepts(&mut self) {
        if self.draining_peer_close() {
            self.discard_offers();
        }
    }

    /// Recheck only the stream whose offer or receiving part changed.
    fn update_read_drain(&mut self, key: StreamKey) {
        if let Some(s) = self.streams.get(key)
            && !s.holds_unread()
            && s.drain_wait.take()
        {
            self.complete_read();
        }
    }

    /// Called only by the owner of a read hold, after clearing its flag.
    fn complete_read(&mut self) {
        self.peer_close_unread -= 1;
        if self.peer_close_unread == 0 {
            if self.linger_deadline.is_none() {
                self.closed_now();
            } else {
                self.maybe_closed(self.now);
            }
        }
    }

    /// Whether the session is closing for the peer's `CONNECTION_CLOSE`, while
    /// what arrived before it stays readable.
    pub(crate) fn draining_peer_close(&self) -> bool {
        self.state == State::Closing && self.peer_close_processed
    }

    fn finish_write_failure_linger(&mut self) {
        if let Some(cause) = self.write_failure.take() {
            self.set_error(SessionError::PipesLost { last: Some(cause) });
            self.closed_now();
        }
    }

    /// CLOSED: release everything.
    fn closed_now(&mut self) {
        if self.state == State::Closed {
            return;
        }
        if self.error.is_none() {
            self.set_error(SessionError::PipesLost { last: None });
        }
        if self.drain_outcome == DrainOutcome::Pending {
            self.begin_output_drain();
        }
        self.settle_drain(DrainOutcome::Unknown);
        self.state = State::Closed;
        self.peer_close_unread = 0;
        self.discard_offers();
        self.clear_timing();
        let keys: Vec<_> = self.streams.keys().collect();
        for key in keys {
            if let Some(stream) = self.streams.get_mut(key) {
                stream.drain_wait.set(false);
                if let Some(recv) = stream.recv.as_mut() {
                    let held = recv.drop_all(&mut self.receive);
                    if held > 0 {
                        self.credit_consumed(held);
                    }
                }
            }
            if let Some(send) = self.streams.send_mut(key) {
                let unsent = send.buf.len();
                let retained = send.flight();
                send.buf = stream::SendBuf::default();
                // Retire flight history without losing settings observed
                // through live handles or the eventual final snapshot.
                if let Some(mp) = send.mp.as_deref_mut() {
                    if mp.scheduler.is_some() || mp.redundant.is_some() {
                        let scheduler = mp.scheduler.take();
                        let redundant = mp.redundant;
                        *mp = stream::SendMp::default();
                        mp.scheduler = scheduler;
                        mp.redundant = redundant;
                    } else {
                        send.mp = None;
                    }
                }
                self.drop_unsent(key, unsent);
                self.flight_change(retained, (0, 0));
            }
        }
        self.sync_all_pipe_health();
        self.write_failure = None;
        self.pacing_timers = None;
        self.lane_open_timers = None;
        self.events.push_back(CoreEvent::Released);
        self.wipe_exporter();
        self.handshake_deadline = None;
        self.idle_deadline = None;
        self.keep_alive_deadline = None;
        self.linger_deadline = None;
        self.ping.outstanding = None;
        for o in self.atts.outs_mut() {
            o.session_closed();
        }
        self.views_changed();
        if let Some(mp) = &mut self.mp {
            mp.closing(self.now);
        }
        self.wake_all_streams();
    }

    fn wake_all_streams(&mut self) {
        let keys: Vec<StreamKey> = self.streams.keys().collect();
        for k in keys {
            self.notify_readable(k);
            self.notify_writable(k);
        }
        for d in 0..2 {
            if self.streams.take_waiting(d) {
                self.events
                    .push_back(CoreEvent::StreamsAvailable(dir_of_index(d)));
            }
        }
    }

    /// Abandons a session that is not established yet, as its handshake
    /// timeout does: it is closed without
    /// `CONNECTION_CLOSE`, its carrier closed. Nothing happens to an
    /// established session.
    pub fn abandon(&mut self, now: Instant) {
        self.tick(now);
        if self.state == State::Establishing {
            self.set_error(SessionError::HandshakeTimeout);
            self.closed_now();
        }
    }

    /// The handshake of the bootstrap carrier failed before it completed:
    /// the session,
    /// which never processed the peer's input, is closed without
    /// `CONNECTION_CLOSE` with [`SessionError::HandshakeFailed`]. Nothing
    /// happens to an established session.
    pub fn carrier_handshake_failed(&mut self, error: impl Into<CarrierError>, now: Instant) {
        self.tick(now);
        if self.state == State::Establishing {
            self.set_error(SessionError::HandshakeFailed(error.into()));
            self.closed_now();
        }
    }

    /// The blocking and asynchronous drivers share a single caller budget
    /// across flushing, waiting for coverage and handing off the close.
    #[cfg(all(any(feature = "blocking", feature = "tokio"), not(loom)))]
    pub(crate) fn close_bounded(&mut self, code: VarInt, reason: &[u8], now: Instant) {
        let limit = self.handoff_limit();
        let deadline = now.max(self.now) + limit.saturating_sub(limit / 10);
        self.begin_flush(code, reason, now, Some(deadline));
    }

    /// Closes the session gracefully with an application `CONNECTION_CLOSE`:
    /// the stream data written and not yet sent goes out first, as far as
    /// flow control and the carriers allow within the hand-off limit (data
    /// waiting for the peer's credit waits for it), then `CONNECTION_CLOSE`. The
    /// hand-off limit bounds the flush and the hand-off. A separate
    /// wait for earlier records can precede hand-off across lanes or pipes.
    /// What has not left by the limit is discarded and the
    /// close goes on in the background as an abort's
    /// ([`SessionCore::close_returned`]). The first close or abort decides
    /// what is sent; a later call sends nothing more.
    pub fn close(&mut self, code: VarInt, reason: &[u8], now: Instant) {
        self.begin_flush(code, reason, now, None);
    }

    fn begin_flush(
        &mut self,
        code: VarInt,
        reason: &[u8],
        now: Instant,
        caller_deadline: Option<Instant>,
    ) {
        self.tick(now);
        self.cancel_accepts();
        if self.close_flush.is_some() {
            return;
        }
        if self.state >= State::Closing {
            // Closing already: bound the wait if no hand-off limit has been set.
            if self.state == State::Closing
                && self.handoff_deadline.is_none()
                && !self.handoff_expired
            {
                self.handoff_deadline = Some(now.max(self.now) + self.handoff_limit());
            }
            return;
        }
        self.handoff_deadline = Some(now.max(self.now) + self.handoff_limit());
        self.close_flush = Some(Box::new(CloseFlush {
            code,
            reason: Bytes::copy_from_slice(clip_reason(reason)),
            caller_deadline,
        }));
        self.check_close_flush(now);
    }

    /// Ends the session at once with an application `CONNECTION_CLOSE`: data
    /// not yet sent is discarded, and `CONNECTION_CLOSE` is handed to the
    /// carriers in the background, bounded by the hand-off limit (1 s), then
    /// their write sides are shut and their input drained until the peer
    /// ends it or the linger timeout passes. An abort during a graceful
    /// close's flush ends the flush: the close's `CONNECTION_CLOSE` goes out
    /// at once. A session already closing keeps its close.
    pub fn abort(&mut self, code: VarInt, reason: &[u8], now: Instant) {
        self.tick(now);
        self.cancel_accepts();
        // A close returns at once after an abort that came first or ended its
        // flush; one already handing over CONNECTION_CLOSE keeps its wait.
        if self.state < State::Closing {
            self.close_aborted = true;
        }
        if let Some(f) = self.close_flush.take() {
            self.close_with(f.code, &f.reason, now);
            return;
        }
        if self.state <= State::Closing && self.handoff_deadline.is_none() && !self.handoff_expired
        {
            self.handoff_deadline = Some(now.max(self.now) + self.handoff_limit());
        }
        self.close_with(code, reason, now);
    }

    /// The session is closing: the write side of every live pipe is shut
    /// down after `CONNECTION_CLOSE`.
    pub(super) fn shut_down_outs(&mut self) {
        // No further reinjection is possible once the write sides shut down.
        self.begin_output_drain();
        self.cancel_held_writes();
        for o in self.atts.outs_mut() {
            o.shut_down();
        }
        self.views_changed();
    }

    /// Reserve the end of the caller's budget for hand-off. If every
    /// writer is busy, the next transmit poll checks the cutoff before
    /// taking any more data. The hand-off timer still bounds the caller.
    fn flush_deadline(&self) -> Option<Instant> {
        let at = self.close_flush.as_ref()?.caller_deadline?;
        self.atts
            .outs()
            .any(|out| out.is_live() && !out.reliable_pending())
            .then_some(at)
    }

    /// Ends the flush of a graceful close once every stream has sent what
    /// it was given ([`Self::close_flushed`]); the hand-off limit ends it
    /// otherwise.
    pub(super) fn check_close_flush(&mut self, now: Instant) {
        if let Some(f) = self.close_flush.as_ref()
            && (f.caller_deadline.is_some_and(|d| now >= d) || self.close_flushed())
        {
            let (code, reason) = (f.code, f.reason.clone());
            self.close_with(code, &reason, now);
        }
    }

    /// Whether every stream has sent what it was given: its buffer and
    /// FIN, or its `RESET_STREAM` once reset, or no outbound pipe can carry
    /// anything. Data that waits for the peer's credit (flow control, a
    /// stream ID) holds the flush, which the hand-off limit bounds: a peer
    /// that reads gets it ahead of `CONNECTION_CLOSE`.
    pub(super) fn close_flushed(&self) -> bool {
        if !self.atts.outs().any(OutPipe::is_live) {
            return true;
        }
        !self.stream_output_pending(false)
    }

    // A close may flush an open sender, but a successful drain requires a
    // finish. Explicitly reset bytes outside the reliable prefix are waived.
    fn stream_output_pending(&self, final_check: bool) -> bool {
        self.streams.keys().any(|key| {
            self.streams
                .send(key)
                .is_some_and(|send| match send.cold().reset {
                    Some(reset) => {
                        let reliable = reset.reliable_app.is_some() || reset.keep_preamble;
                        (!final_check || reliable)
                            && (!reset.written || send.mp().reset_lost || send.has_pending())
                    }
                    None => send.has_pending() || (final_check && !send.fin_sent),
                })
        })
    }

    fn begin_output_drain(&mut self) {
        let unfinished = self.stream_output_pending(true);
        if unfinished || self.reliable_records_held() {
            self.settle_drain(DrainOutcome::Incomplete);
        } else {
            self.check_output_handoff();
            if self.close_aborted {
                self.settle_drain(DrainOutcome::Unknown);
            }
        }
    }

    fn check_output_handoff(&mut self) {
        if self.drain_outcome == DrainOutcome::Pending
            && !self.close_waiting()
            && !self.atts.outs().any(OutPipe::reliable_pending)
        {
            self.settle_drain(DrainOutcome::HandedOff);
        }
    }

    // Only terminal transitions and the existing batch completion path
    // resolve this result. Later linger events cannot revise it.
    fn settle_drain(&mut self, result: DrainOutcome) {
        if self.drain_outcome == DrainOutcome::Pending {
            self.drain_outcome = result;
        }
    }

    /// The retained local drain verdict.
    pub fn drain_outcome(&self) -> DrainOutcome {
        self.drain_outcome
    }

    /// The application `CONNECTION_CLOSE` of a close or of a completed shutdown.
    fn close_with(&mut self, code: VarInt, reason: &[u8], now: Instant) {
        if self.state >= State::Closing {
            return;
        }
        let reason = Bytes::copy_from_slice(clip_reason(reason));
        self.set_error(SessionError::ApplicationClosed {
            code,
            reason: reason.clone(),
            remote: false,
        });
        self.enter_closing(
            Some(CloseFrame::Application {
                code: code.into_inner(),
                reason,
            }),
            now,
        );
    }

    /// The close on lane zero covers every lane. Cancel both halves of
    /// each blocked carrier, leaving successful writes a full linger.
    fn expire_handoff(&mut self, now: Instant) {
        let mut accepted = false;
        for a in self.atts.iter_mut() {
            let pipe = PipeId(a.id());
            let Some(out) = a.out_mut() else { continue };
            if out.close_accepted() {
                accepted = true;
            } else if !out.close_handed_off() {
                out.write_failed();
                self.events.push_back(CoreEvent::ClosePipe {
                    pipe,
                    half: PipeHalf::Outbound,
                    abort: true,
                });
                if a.inp_mut().and_then(InPipe::fail) == Some(true) {
                    self.events.push_back(CoreEvent::ClosePipe {
                        pipe,
                        half: PipeHalf::Inbound,
                        abort: true,
                    });
                }
            }
        }
        self.linger_from_delivery = true;
        self.linger_deadline = accepted.then(|| now + self.linger_timeout());
        self.start_read_wait(now);
        if accepted {
            self.maybe_closed(now);
        } else if self.peer_close_unread == 0 {
            self.closed_now();
        }
    }

    /// The hand-off limit of an application close.
    #[cfg_attr(
        not(feature = "test-hooks"),
        expect(
            clippy::unused_self,
            reason = "only the test hooks read the session here"
        )
    )]
    fn handoff_limit(&self) -> Duration {
        configured!(None::<Duration>, self.config.test_hooks.close_handoff_limit)
            .unwrap_or(CLOSE_HANDOFF_LIMIT)
    }

    /// Whether a close no longer waits for the carriers: `CONNECTION_CLOSE` was taken whole by the
    /// carrier of every outbound pipe that wrote it and is not closed, and no live pipe
    /// that can still carry it lacks it; also once CLOSED, and for a close
    /// without `CONNECTION_CLOSE`. False before the session is closing. The
    /// driver tells the bytes the carriers took
    /// ([`SessionCore::pipe_written`]).
    pub fn close_handed_off(&self) -> bool {
        match self.state {
            State::Closed => true,
            State::Closing => {
                self.drain_outcome != DrainOutcome::Pending
                    && (self.close.is_none() || self.atts.outs().all(OutPipe::close_handed_off))
            }
            _ => false,
        }
    }

    /// Whether a close or abort no longer holds its caller: `CONNECTION_CLOSE`
    /// was handed to every carrier that can take it, the hand-off limit
    /// passed, an abort was called, or the session is CLOSED. The
    /// half-close and the drain then go on in the background until the
    /// session is CLOSED.
    pub fn close_returned(&self) -> bool {
        self.state == State::Closed
            || self.close_aborted
            || self.handoff_expired
            || self.close_flush.is_none() && self.close_handed_off()
    }

    /// The session error as seen by stream operations.
    fn lost(&self) -> Option<SessionError> {
        if self.state >= State::Closing {
            Some(
                self.error
                    .as_deref()
                    .cloned()
                    .unwrap_or(SessionError::PipesLost { last: None }),
            )
        } else {
            None
        }
    }

    // ---- establishment -------------------------------------------------

    /// Processes the peer's transport parameters.
    fn on_peer_parameters(&mut self, tp: &TransportParameters, now: Instant) -> Result<(), Error> {
        // The parameters this endpoint sends (or sent) offer E only with
        // the bootstrap exporter.
        self.offer_exporter_only_with_one();
        let local = self.local_parameters();
        let role =
            crate::proto::params::resolve_role(local.zmux_role, tp.zmux_role, self.transport_role)?;
        self.role = role;
        // The secret source and its errors are settled before any feature
        // is enabled.
        self.check_secret_flags(&local, tp)?;
        self.features = Features::negotiate(&local, tp);
        self.early_outcome(tp)?;
        self.keep_to_remember(tp);
        let protocol = match (&self.config.runtime.protocols, &tp.application_protocols) {
            (Some(ours), Some(theirs)) => select_protocol(ours, theirs, self.role == Role::Server),
            _ => None,
        };
        // Send-side limits come from the peer's parameters.
        self.streams.peer_limits(
            tp.initial_max_data.unwrap_or(0),
            [
                tp.initial_max_streams_bidi.unwrap_or(0),
                tp.initial_max_streams_uni.unwrap_or(0),
            ],
        );
        self.peer_tp = Some(tp::TpValues::of(tp));
        self.pipe_ack_setup();
        if self.features.multipath {
            self.mp_setup(&local, tp, now);
        }
        self.drop_unselected_secret();
        // A list the parameters record can hold is far shorter than this.
        self.negotiated_protocol = protocol
            .and_then(|at| u16::try_from(at + 1).ok())
            .and_then(std::num::NonZeroU16::new);
        // Streams opened before establishment may send now.
        for d in 0..2 {
            let ld = self.streams.local_dir(d);
            if ld.reserved < ld.peer_max {
                self.events
                    .push_back(CoreEvent::StreamsAvailable(dir_of_index(d)));
            }
        }
        let pending: Vec<StreamKey> = self.streams.keys().collect();
        for k in pending {
            self.after_establish(k);
        }
        // The peer's credit is known: waiting parts may send.
        self.wake_capacity_waiters();
        self.settle_establishment(now);
        Ok(())
    }

    /// Establishes the session once the local parameters were written
    /// completely and the peer's processed, whichever came last: the one
    /// place where the exchange ends. The session's timers start here and a
    /// shutdown requested meanwhile begins.
    pub(super) fn settle_establishment(&mut self, now: Instant) {
        if self.state != State::Establishing || !self.peer_ready() || !self.params_out() {
            return;
        }
        self.handshake_deadline = None;
        self.state = if self.streams.goaway_received() {
            State::Draining
        } else {
            State::Active
        };
        if let Some(idle) = self.idle_timeout() {
            self.idle_deadline = now.checked_add(idle);
        }
        self.last_activity = now;
        self.keep_alive_deadline = self.keep_alive_wait().and_then(|p| now.checked_add(p));
        self.established = true;
        self.established_at = Some(now);
        let protocol = self.negotiated_protocol.take().and_then(|at| {
            let names = self.config.runtime.protocols.as_ref()?;
            Some(names.get(usize::from(at.get()) - 1)?.as_str().into())
        });
        self.push_event(CoreEvent::Established {
            role: self.role,
            features: self.features,
            protocol,
        });
        self.sync_pipe_health(0);
        self.note_datagram_path();
        // A shutdown requested before establishment starts now.
        if let Some(code) = self.goaway().shutdown {
            self.start_drain(code);
            self.check_shutdown_done(Some(now));
        }
    }

    /// The effective idle timeout: the smaller of the two ends', this end's
    /// own before the peer's is known; `None` when neither end has one.
    pub fn idle_timeout(&self) -> Option<Duration> {
        let peer = self.peer_tp.as_ref().and_then(|tp| tp.max_idle_timeout);
        [self.local_tp().max_idle_timeout, peer]
            .into_iter()
            .flatten()
            .min()
    }

    /// Activity: a record completely received or passed to the carrier
    /// restarts the idle timer, and the keep-alive timer counts the same
    /// activity.
    fn restart_idle(&mut self, now: Instant) {
        // Not while suspended: the grace timer replaces the idle timer.
        if !matches!(self.state, State::Active | State::Draining) {
            return;
        }
        if let Some(t) = self.idle_timeout() {
            self.idle_deadline = now.checked_add(t);
        }
        self.last_activity = now;
        self.keep_alive_sent = false;
        if let Some(wait) = self.keep_alive_wait() {
            self.keep_alive_deadline = now.checked_add(wait);
        }
    }

    /// The next keep-alive wait, drawn when the timer restarts: the period k, capped at half the
    /// effective idle timeout, reduced by a uniform fraction of up to the probe jitter
    /// j, from \[k (1 - j), k\]; `None` with keep-alive off.
    fn keep_alive_wait(&mut self) -> Option<Duration> {
        let mut k = self.config.keep_alive()?;
        if let Some(idle) = self.idle_timeout() {
            k = k.min(idle / 2);
        }
        let j = self.config.scheduling.liveness.probe_jitter;
        if j <= 0.0 {
            return Some(k);
        }
        let u = f64_of(pipes::splitmix(&mut self.keep_alive_rng) >> 11) / f64_of(1u64 << 53);
        Some(Duration::try_from_secs_f64(k.as_secs_f64() * (1.0 - j * u)).unwrap_or(k))
    }

    // ---- shutdown --------------------------------------------------------

    /// Graceful close: the two-phase GOAWAY when it is in use, then an
    /// application `CONNECTION_CLOSE` once the streams have drained.
    pub fn shutdown(&mut self, code: VarInt, reason: &[u8], now: Instant) {
        self.tick(now);
        if self.state >= State::Closing || self.goaway().shutdown.is_some() {
            return;
        }
        let code = code.into_inner();
        self.goaway_mut().shutdown = Some(code);
        self.goaway_mut().reason = Bytes::copy_from_slice(clip_reason(reason));
        if self.is_established() {
            self.start_drain(code);
        }
        self.check_shutdown_done(Some(now));
    }

    /// Enters DRAINING for a shutdown; with GOAWAY in use, phase 1: the
    /// limits currently granted, then the fence.
    fn start_drain(&mut self, code: u64) {
        self.goaway_mut().draining = self
            .streams
            .keys()
            .filter(|&key| {
                self.streams
                    .get(key)
                    .is_some_and(stream::Stream::shutdown_pending)
            })
            .collect();
        if self.state == State::Suspended {
            // Draining after resumption.
            self.drain_after_suspension();
        } else {
            self.state = State::Draining;
        }
        if self.features.goaway {
            let bidi = self.streams.remote_dir(BIDI).limit_sent;
            let uni = self.streams.remote_dir(UNI).limit_sent;
            self.goaway_mut().pending = Some((bidi, uni, code));
            self.goaway_mut().fence_pending = true;
            self.ping.request_pending = true;
        }
    }

    /// After a shutdown, closes once the stream directions and their
    /// queued frames have drained. Finished handles can outlive the drain.
    fn check_shutdown_done(&mut self, now: Option<Instant>) {
        let Some(code) = self.goaway().shutdown else {
            return;
        };
        if self.state >= State::Closing {
            return;
        }
        let drained = if self.state == State::Establishing {
            // Early data may still be rejected and sent again.
            self.streams.len() == 0
        } else {
            self.goaway().draining.is_empty() && (self.goaway().final_sent || !self.features.goaway)
        };
        if drained {
            let reason = std::mem::take(&mut self.goaway_mut().reason);
            self.untimed_shutdown_close = now.is_none();
            let now = now.unwrap_or(self.now);
            self.handoff_deadline = Some(now.max(self.now) + self.handoff_limit());
            self.close_with(VarInt::from_u64(code).unwrap_or(VarInt::ZERO), &reason, now);
        }
    }

    /// Phase 2 of GOAWAY, after the fence completed.
    fn goaway_phase_two(&mut self, now: Instant) {
        let Some(code) = self.goaway().shutdown else {
            return;
        };
        self.goaway_mut().fence = None;
        let (b1, u1) = self.goaway().sent.unwrap_or((
            self.streams.remote_dir(BIDI).limit_sent,
            self.streams.remote_dir(UNI).limit_sent,
        ));
        let b2 = self.streams.remote_dir(BIDI).offered.min(b1);
        let u2 = self.streams.remote_dir(UNI).offered.min(u1);
        self.goaway_mut().final_sent = true;
        #[cfg(feature = "test-hooks")]
        if let Some(f) = &self.config.test_hooks.goaway_final {
            f.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if b2 < b1 || u2 < u1 {
            self.goaway_mut().pending = Some((b2, u2, code));
            self.streams.set_goaway_watermark(BIDI, b2);
            self.streams.set_goaway_watermark(UNI, u2);
            self.reject_above_watermarks(now);
        }
        self.check_shutdown_done(Some(now));
    }

    /// Rejects every peer stream at or above the GOAWAY watermark that was
    /// not offered.
    fn reject_above_watermarks(&mut self, now: Instant) {
        let keys: Vec<StreamKey> = self.streams.keys().collect();
        for k in keys {
            let Some(s) = self.streams.get(k) else {
                continue;
            };
            if s.local || s.offer != stream::Offer::Pending {
                continue;
            }
            let Some(id) = s.id else { continue };
            let d = di(s.dir);
            if self
                .streams
                .remote_dir(d)
                .goaway_sent
                .is_some_and(|w| stream::index(id) >= w)
            {
                self.stack_reject(k, now);
            }
        }
    }

    /// Terminates a peer stream with `ZMUX_REJECTED` on both parts; it is
    /// never offered and needs no release.
    fn stack_reject(&mut self, key: StreamKey, now: Instant) {
        let code = ApplicationErrorCode::ZMUX_REJECTED.0;
        if let Some(s) = self.streams.get_mut(key) {
            s.offer = stream::Offer::Rejected;
            s.released = true;
        }
        self.local_stop(key, code);
        self.local_reset(key, code);
        self.try_discard(key);
        let _ = now;
    }
}

pub(crate) use crate::proto::record::RECORD_FLOOR;

/// The one check of a pipe's record limit (the plaintext of a record, a transform's
/// overhead already taken off): at least [`RECORD_FLOOR`].
pub(crate) fn check_record_limit(limit: usize) -> Result<(), InvalidConfig> {
    if !crate::proto::record::supports_record_floor(limit) {
        return Err(InvalidConfig::new(
            "PipeIo::with_max_record",
            "the record limit, its transform overhead taken off, is below 8192",
        ));
    }
    Ok(())
}

/// Checks a value for `PipeIo::with_max_record` without a carrier at hand: 0 (the
/// carrier's default) or at least 8192, the carrier record floor. There is no upper bound;
/// the peer's `max_record_size` and the implementation's own limit reduce it. Call it
/// first where a failed `with_max_record` must not cost the caller its carrier, which the
/// method consumes.
///
/// # Errors
///
/// [`InvalidConfig`] for a value from 1 to 8191.
pub const fn check_max_record(max: usize) -> Result<(), InvalidConfig> {
    if max != 0 && !crate::proto::record::supports_record_floor(max) {
        return Err(InvalidConfig::new(
            "PipeIo::with_max_record",
            "below 8192 (0 is the carrier's default)",
        ));
    }
    Ok(())
}

/// Converts an application code into a [`VarInt`], saturating (codes from
/// the wire are always in range).
fn varint(v: u64) -> VarInt {
    VarInt::from_u64(v).unwrap_or(VarInt::MAX)
}

/// Transport error helper.
fn violation(code: TransportErrorCode, frame_type: u64, reason: &'static str) -> Error {
    Error::new(code, frame_type, reason)
}

/// A Reason Phrase of at most 1024 bytes, cut before
/// a UTF-8 continuation byte so that text is not split inside a character.
pub(crate) fn clip_reason(reason: &[u8]) -> &[u8] {
    const MAX: usize = 1024;
    if reason.len() <= MAX {
        return reason;
    }
    let mut end = MAX;
    while end > MAX - 3 && reason[end] & 0xc0 == 0x80 {
        end -= 1;
    }
    &reason[..end]
}

/// What Joins counted of their handshake plans.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct JoinShaping {
    unplanned: u64,
    faults: u64,
}

/// Takes `n` off a byte counter that holds at least `n` (checked in debug
/// builds; saturating in release): the one way the datagram counters drop.
pub(super) fn debit(counter: &mut usize, n: usize) {
    debug_assert!(*counter >= n, "byte counter below what it releases");
    *counter = counter.saturating_sub(n);
}

#[cfg(test)]
mod record_limit_tests {
    use super::{RECORD_FLOOR, check_max_record, check_record_limit};

    #[test]
    fn the_floor_is_checked_in_one_place() {
        assert!(check_record_limit(RECORD_FLOOR - 1).is_err());
        assert!(check_record_limit(RECORD_FLOOR).is_ok());
        assert!(check_max_record(0).is_ok());
        assert!(check_max_record(1).is_err());
        assert!(check_max_record(RECORD_FLOOR - 1).is_err());
        assert!(check_max_record(RECORD_FLOOR).is_ok());
    }
}
