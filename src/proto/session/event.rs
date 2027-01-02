//! Events the core reports to its driver.

use crate::proto::frame::Dir;
use crate::proto::params::{Features, Role};

use super::pipes::{DirectionState, OutboundState, PipeHalf};
use super::stats::SettingSource;
use super::stream::StreamKey;
use super::{LaneId, PipeFailure, PipeId, SessionError};

/// An event for the driver or the application.
///
/// Stream events are edge-triggered and coalesced per stream: a stream has
/// at most one pending event of each kind.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoreEvent {
    /// The deferred pre-shared key derived the join keys: joins may go.
    JoinKeysReady,
    /// The Session Locators the session accepts changed with an epoch: a listener updates
    /// its table from [`super::SessionCore::accepted_locators`].
    LocatorsChanged,
    /// The session committed this epoch: its secret is known, and joins of it are
    /// accepted.
    EpochCommitted(u64),
    /// New joins of this end use this epoch from now.
    EpochInUse(u64),
    /// This epoch, its keys and its Locators were deleted.
    EpochDeleted(u64),
    /// The peer's parameters were processed; roles and features are fixed.
    /// The handshake timeout keeps running until pipe 0's carrier took the
    /// record with the local parameters: the session may still end with
    /// [`SessionError::HandshakeTimeout`](SessionError::HandshakeTimeout).
    Established {
        /// The local role.
        role: Role,
        /// The features in use.
        features: Features,
        /// The application protocol negotiated with `protocols`, when both endpoints offered one.
        protocol: Option<Box<str>>,
    },
    /// A peer stream of this type can be accepted.
    StreamOpened(Dir),
    /// A session window increase waits for
    /// `allow_connection_window_increase`: take it with
    /// [`super::SessionCore::take_window_increase`], run the predicate outside
    /// every lock and answer with [`super::SessionCore::answer_window_increase`].
    WindowIncrease,
    /// A stream has data, an end, or an error to read.
    StreamReadable(StreamKey),
    /// A stream accepts more data, or its sending part ended.
    StreamWritable(StreamKey),
    /// A stream received a datagram (datagram flows).
    StreamDatagram(StreamKey),
    /// Opening a stream of this type may succeed now.
    StreamsAvailable(Dir),
    /// A session datagram was received.
    DatagramReceived,
    /// The datagram send queue has room again.
    DatagramsUnblocked,
    /// Datagrams were queued that may go on a pipe's datagram channel, or a
    /// channel's pipe changed: the driver polls the channels
    /// ([`super::SessionCore::poll_channel`]).
    ChannelDatagrams,
    /// Observable cover acceptance, rejection or carrier completion.
    Shaping(Box<super::shaping::Event>),
    /// [`super::SessionCore::datagram_path`] changed: the carrier's
    /// datagram size changed, another pipe carries the datagrams, or they
    /// moved between the carrier's datagrams and records.
    DatagramPathChanged {
        /// Updated original-copy payload capacities.
        path: super::DatagramPath,
    },
    /// Received datagrams were dropped from full queues since the last
    /// event of this kind.
    DatagramsDropped {
        /// Number of datagrams dropped.
        count: u64,
    },
    /// The peer lowered a GOAWAY watermark.
    GoAway {
        /// Bidirectional watermark.
        max_bidi: u64,
        /// Unidirectional watermark.
        max_uni: u64,
        /// The peer's application error code.
        code: u64,
    },
    /// An observed member reached its byte rotation threshold.
    MemberRotationDue,
    /// What covers a direction, which attachment a join may replace, or the
    /// network under a pipe changed without a change of a pipe's state, or
    /// the session started to close.
    CapacityChanged,
    /// A pipe direction changed state.
    PipeState {
        /// The attachment.
        pipe: PipeId,
        /// The direction and its new state.
        state: DirectionState,
        /// An outbound direction's state in its previous `PipeState`
        /// event, `None` in its first (the pipe was added) and for an
        /// inbound direction. Equal to the new state when only something
        /// else of the pipe changed. Events are queued in order, so every
        /// transition is seen even when several happen between two drains.
        previous: Option<OutboundState>,
    },
    /// A directional health transition committed by the protocol owner.
    PipeHealthChanged(Box<super::PipeHealthChange>),
    /// The first record arrived on a pipe's inbound direction.
    PipeReceiving {
        /// The attachment.
        pipe: PipeId,
    },
    /// The peer attached one of our joins
    /// ([`super::SessionCore::pipe_attached`]).
    PipeAttached {
        /// The attachment.
        pipe: PipeId,
    },
    /// The attachment was retired and its state freed: it has no state any more.
    PipeRetired {
        /// The attachment.
        pipe: PipeId,
        /// Why one of our joins ended before it was confirmed (a refused
        /// join among them): the outcome its handles keep
        /// ([`super::SessionCore::pipe_joined`] no longer knows the pipe).
        join_failure: Option<PipeFailure>,
        /// The pipe's own end was a failure (its outbound direction FAILED),
        /// not a close: how the pipe counts in the retirement summary when
        /// the application had not read its terminal state.
        failed: bool,
    },
    /// The effective priority, standby flag or weight of a pipe's outbound
    /// direction changed.
    PipePriorityChanged {
        /// The attachment.
        pipe: PipeId,
        /// The effective priority (lower preferred).
        send_priority: u64,
        /// The effective standby flag.
        standby: bool,
        /// The weight.
        weight: u64,
        /// Where the priority comes from.
        source: SettingSource,
    },
    /// The effective hold of an attachment or its source set changed.
    PipeHold {
        /// The attachment.
        pipe: PipeId,
        /// Whether it is held.
        held: bool,
        /// Who holds it.
        held_by: crate::proto::session::HoldSource,
    },
    /// The local hold of an attachment settled
    /// ([`SessionCore::hold_settled`](crate::proto::session::SessionCore::hold_settled)).
    PipeHoldSettled {
        /// The attachment.
        pipe: PipeId,
        /// Who holds it.
        held_by: crate::proto::session::HoldSource,
    },
    /// A tier of the local outbound direction entered or left saturation; at
    /// most one event per tier per second,
    /// the latest state winning.
    TierSaturation {
        /// The tier's priority.
        priority: u64,
        /// Saturated now.
        saturated: bool,
    },
    /// A pipe has new measurements. It means only: read the pipe's statistics
    /// again. The first measurement is reported too, and a new subscriber is
    /// told once about every pipe that already has some. Unread events merge
    /// into one per pipe. There is at most one per pipe per second unless its
    /// quality band says otherwise.
    PipeQualityChanged {
        /// The pipe.
        pipe: PipeId,
    },
    /// The answer to a [`super::SessionCore::ping_pipe`] arrived.
    PipePingAnswered {
        /// The pipe.
        pipe: PipeId,
    },
    /// The outbound capacity, the sum of the delivery rates of the usable
    /// non-standby outbound pipes, fell below the floor
    /// ([`super::SessionCore::set_capacity_floor`]).
    CapacityBelow {
        /// The capacity in bytes per second.
        rate: u64,
    },
    /// The outbound capacity rose to the floor times its ratio again.
    CapacityRestored {
        /// The capacity in bytes per second.
        rate: u64,
    },
    /// A Hello did not verify.
    JoinAuthFailed {
        /// The error class, `auth`.
        reason: &'static str,
    },
    /// Close a pipe's carrier half, every lane of it: after a failure
    /// (`abort`), or at the end of a drain or linger. An outbound pipe that
    /// drains gracefully is shut down through [`super::Transmit::Shutdown`]
    /// instead.
    ClosePipe {
        /// The attachment.
        pipe: PipeId,
        /// Which of its pipes.
        half: PipeHalf,
        /// Abortively (the pipe failed).
        abort: bool,
    },
    /// Open a lane of an outbound pipe: a new
    /// stream of the carrier connection of the pipe's lane 0, attached
    /// with [`super::SessionCore::lane_opened`] once the carrier's stream
    /// credit allows; a stream that cannot be opened is reported with
    /// [`super::SessionCore::write_failed`].
    OpenLane(LaneId),
    /// Reset an outbound lane that was not confirmed in time: it is refused, which is no failure of
    /// its pipe.
    ResetLane(LaneId),
    /// The session entered SUSPENDED.
    Suspended,
    /// The session left SUSPENDED.
    Resumed,
    /// A `QX_PING` request was answered with this RTT sample
    /// ([`super::SessionCore::ping_rtt`]).
    PingAnswered {
        /// The round-trip time measured.
        rtt: std::time::Duration,
    },
    /// The session ended. Carriers are closed once `poll_transmit` reports
    /// it and the session is [`super::State::Closed`].
    Closed(SessionError),
    /// The session reached [`super::State::Closed`] and released its state:
    /// the last event, emitted once.
    Released,
}
