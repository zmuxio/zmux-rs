//! What a snapshot of a session, a stream or a pipe reports.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::reading::{Bytes, Reading, tenths};
use super::{
    CarrierConnId, CarrierKind, CarrierSource, DatagramDispatchStats, DatagramDrops,
    DatagramReplicaDegradation, DrainOutcome, HoldSource, InboundState, Lane, MemberId,
    OutboundState, PipeFailure, PipeHealth, PipeId, RecordMode, shaping,
};
use crate::SessionMemory;
use crate::util::f64_of;

/// A snapshot of a session. Counts start at 0 and only grow. Fields marked
/// "now" are current amounts and go up and down. Less common counts are in
/// [`SessionDiagnostics`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct SessionStats {
    /// When the snapshot was taken.
    pub at: Instant,
    /// When the session ended. `None` before. From then on every snapshot has
    /// the final values, and `at` is the same moment.
    pub ended_at: Option<Instant>,
    /// The kind of carrier the session was dialed with, the latest after a
    /// switch. `None` if the application supplied the carrier itself.
    pub carrier: Option<CarrierKind>,
    /// Whether all stream data was handed over locally when the session ended.
    pub drain_outcome: DrainOutcome,
    /// Written stream data that the end of the session discarded before any
    /// carrier took it. 0 while the session is open.
    pub unsent_bytes: u64,
    /// Times the session lost all its pipes and waited for a new one.
    pub suspensions: u64,
    /// The time spent waiting so, a current wait included.
    pub suspended_time: Duration,
    /// The sending side.
    pub send: SessionSend,
    /// The receiving side.
    pub receive: SessionReceive,
    /// Streams.
    pub streams: SessionStreams,
    /// Datagrams.
    pub datagrams: SessionDatagrams,
    /// Pipes.
    pub pipes: SessionPipes,
}

/// Writes what is waiting in one line for people to read. The format can change.
impl fmt::Display for SessionStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = &self.send;
        write!(
            f,
            "session unsent={} stream-blocked={} session-blocked={} limit-blocked={} \
             window-left={} unread={} pipes={}",
            Bytes(s.bytes_unsent),
            Bytes(s.bytes_blocked_by_stream_windows),
            Bytes(s.bytes_blocked_by_session_window),
            Bytes(s.bytes_blocked_by_stream_limit),
            Bytes(s.window_remaining),
            Bytes(self.receive.bytes_unread),
            self.pipes.active,
        )
    }
}

/// The sending side of a session. `bytes_unsent` splits into parts that do not
/// overlap: the three `bytes_blocked_by_` amounts, which wait for the peer, and the
/// rest, which the peer allows and which waits for a pipe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionSend {
    /// Stream data the application has written and zmux has not sent yet (now).
    /// 0 means that no stream data is waiting.
    pub bytes_unsent: u64,
    /// The part of `bytes_unsent` that waits for the peer to open the window of
    /// its own stream (now). A window opens as the peer's application reads
    /// that stream. [`StreamSend::window_remaining`] shows which streams wait.
    pub bytes_blocked_by_stream_windows: u64,
    /// The part that the window of its stream allows, but the window shared by
    /// all streams does not (now).
    pub bytes_blocked_by_session_window: u64,
    /// The part that belongs to streams not open yet because the peer allows no
    /// more streams at present (now).
    pub bytes_blocked_by_stream_limit: u64,
    /// How much more stream data the peer accepts over all streams before it
    /// must open the session window again (now).
    pub window_remaining: u64,
    /// Sent stream data kept until the peer confirms it, so that another pipe
    /// can send it again (now). It is 0 in a session without multipath, which
    /// keeps none.
    pub bytes_retained: u64,
    /// Stream data accepted from the application.
    pub bytes_written: u64,
    /// Everything passed to carriers: data, framing, control and copies.
    pub bytes_sent: u64,
}

/// The receiving side of a session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionReceive {
    /// Stream data received and not yet read by the application (now).
    pub bytes_unread: u64,
    /// How much unread stream data this endpoint is prepared to hold over all
    /// streams (now). zmux adjusts it.
    pub window: u64,
    /// Stream data returned to the application.
    pub bytes_read: u64,
    /// Everything received from carriers.
    pub bytes_received: u64,
}

/// The streams of a session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionStreams {
    /// Streams the session holds (now).
    pub active: u64,
    /// Streams opened by this endpoint.
    pub opened_locally: u64,
    /// Streams opened by the peer.
    pub opened_by_peer: u64,
    /// Opens that had to wait because the peer allowed no more streams.
    pub open_waits: u64,
}

/// The datagrams of a session. Bytes are application payload. Each datagram
/// counts once, however many copies were sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionDatagrams {
    /// Datagrams handed to a carrier. A loss inside the carrier is not visible
    /// here: a QUIC library may discard a DATAGRAM frame it accepted.
    pub sent: u64,
    /// Datagrams received and queued for the application.
    pub received: u64,
    /// Payload handed to a carrier.
    pub bytes_sent: u64,
    /// Payload returned to the application.
    pub bytes_read: u64,
    /// Datagrams dropped before they were sent, those whose sending call
    /// returned [`DatagramError::Dropped`](super::DatagramError::Dropped)
    /// included.
    pub dropped_sending: u64,
    /// Datagrams received and dropped before the application took them.
    pub dropped_receiving: u64,
}

/// The pipes of a session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionPipes {
    /// Pipes in use for sending (now).
    pub active: u64,
    /// Pipes added by either end, the first one included.
    pub added: u64,
    /// Pipes that failed.
    pub failed: u64,
}

/// A snapshot of one stream. Amounts are application payload. It keeps its
/// final values after the stream has ended.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct StreamStats {
    /// When the snapshot was taken.
    pub at: Instant,
    /// The sending direction. `None` on a stream that only receives.
    pub send: Option<StreamSend>,
    /// The receiving direction. `None` on a stream that only sends.
    pub receive: Option<StreamReceive>,
}

/// The sending direction of a stream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamSend {
    /// Data written and not sent yet (now).
    pub bytes_unsent: u64,
    /// How much more the peer accepts on this stream before it must open the
    /// stream's window again (now). If it is less than `bytes_unsent`, the
    /// difference waits for the peer's application to read. Before the stream
    /// is open it is the window the peer gives new streams.
    pub window_remaining: u64,
    /// Sent data kept until the peer confirms it (now). It is 0 in a session
    /// without multipath.
    pub bytes_retained: u64,
    /// Data accepted from the application.
    pub bytes_written: u64,
    /// Data sent, every copy counted.
    pub bytes_sent: u64,
    /// Data the peer has confirmed, each byte once. Without multipath, data
    /// passed to the carrier.
    pub bytes_acked: u64,
    /// Datagrams of this stream handed to a carrier.
    pub datagrams_sent: u64,
    /// Their payload.
    pub datagram_bytes_sent: u64,
    /// The pipe the stream keeps to. `None` if the scheduler does not tie the
    /// stream to one.
    pub pipe: Option<PipeId>,
}

/// The receiving direction of a stream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamReceive {
    /// Data received and not yet read by the application (now).
    pub bytes_unread: u64,
    /// How much unread data this endpoint is prepared to hold for the stream
    /// (now). zmux adjusts it.
    pub window: u64,
    /// Data returned to the application.
    pub bytes_read: u64,
    /// Data received, each byte once, read or not.
    pub bytes_received: u64,
    /// Datagrams of this stream queued for the application.
    pub datagrams_received: u64,
    /// Datagram payload returned to the application.
    pub datagram_bytes_read: u64,
    /// Datagrams of this stream dropped before the application took them.
    pub datagrams_dropped: u64,
}

/// A snapshot of one pipe: one connection that carries the session. Counts
/// start at 0 and only grow. For an average rate, take two snapshots with the
/// same `generation` and divide the difference of a count by the difference of
/// `at`.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct PipeStats {
    /// When the snapshot was taken.
    pub at: Instant,
    /// The pipe.
    pub pipe: PipeId,
    /// The member the pipe belongs to. `None` if it belongs to none.
    pub member: Option<MemberId>,
    /// The name given in [`PipeOptions`](super::PipeOptions).
    pub label: Option<Arc<str>>,
    /// The kind of its carrier. `None` if the carrier names none.
    pub carrier: Option<CarrierKind>,
    /// The carrier's variant, if it names one.
    pub variant: Option<Arc<str>>,
    /// Who protects the data on the pipe.
    pub record_mode: Option<RecordMode>,
    /// Grows by one when the connection under the pipe is replaced, when a
    /// QUIC connection moves to another network, and at every
    /// `network_changed`. Do not compare counts or readings across it.
    pub generation: u64,
    /// When the pipe was added.
    pub started_at: Instant,
    /// When the pipe was removed or the session ended. `None` before. From then
    /// on every snapshot has the final values, and `at` is the same moment. A
    /// failed pipe is removed once the peer knows, which can be after
    /// `Pipe::closed`.
    pub ended_at: Option<Instant>,
    /// When stream or datagram traffic last passed in either direction. `None`
    /// before the first. Probes and acknowledgements do not count.
    pub last_traffic_at: Option<Instant>,
    /// This endpoint added the pipe, not the peer.
    pub joined_locally: bool,
    /// The peer has confirmed the pipe. It stays true from then on.
    pub peer_attached: bool,
    /// Which ends put the pipe on hold. Empty when it is not on hold.
    pub held_by: HoldSource,
    /// zmux is checking whether the pipe still works.
    pub revalidating: bool,
    /// Why the pipe failed. `None` if it did not.
    pub failure: Option<PipeFailure>,
    /// Round-trip times.
    pub rtt: PipeRtt,
    /// The sending direction. `None` on a pipe that only receives.
    pub send: Option<PipeSend>,
    /// The receiving direction. `None` on a pipe that only sends.
    pub receive: Option<PipeReceive>,
    /// What zmux concludes about both directions from all this.
    pub health: PipeHealth,
}

/// Writes the pipe in one line for people to read. The format can change.
impl fmt::Display for PipeStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pipe {} ", self.pipe.0)?;
        match self.carrier {
            Some(kind) => write!(f, "{kind}")?,
            None => f.write_str("-")?,
        }
        match (&self.send, &self.receive) {
            (None, None) => {}
            (None, Some(receive)) => write!(f, " receive-only {}", receive.state)?,
            (Some(send), None) => write!(f, " send-only {}", send.state)?,
            (Some(send), Some(receive)) => {
                write!(f, " {}", send.state)?;
                if receive.state == InboundState::Ended {
                    f.write_str(" receive=ended")?;
                }
            }
        }
        let send = self.send.as_ref();
        for (on, name) in [
            (self.held_by.any(), " held"),
            (send.is_some_and(|s| s.standby), " standby"),
            (send.is_some_and(|s| s.on_probation), " probation"),
            (self.revalidating, " revalidating"),
            (send.is_some_and(|s| s.rate_limited), " limited"),
        ] {
            if on {
                f.write_str(name)?;
            }
        }
        if let Some(send) = send {
            write!(
                f,
                " rtt={} base={} cap={} tx={}",
                self.rtt.smoothed, self.rtt.base, send.capacity, send.throughput
            )?;
        }
        if let Some(receive) = &self.receive {
            write!(f, " rx={}", receive.throughput)?;
        }
        match (send, &self.receive) {
            (Some(send), _) => write!(
                f,
                " loss={} inflight={} queue={}",
                send.loss, send.bytes_in_flight, send.queue_delay
            ),
            (None, Some(receive)) => write!(f, " loss={}", receive.loss),
            (None, None) => Ok(()),
        }
    }
}

/// The round-trip time of a pipe: to the peer and back. It has no values on a
/// pipe that only receives. A session with several pipes also measures the idle
/// ones from time to time, so that they can be compared by the current value of
/// `smoothed`. If that has none, use [`Reading::last`] with [`Reading::at`], or
/// call `Pipe::ping` to measure now.
#[derive(Debug, Clone, Default, PartialEq)]
#[non_exhaustive]
pub struct PipeRtt {
    /// The usual round trip at present, averaged over recent ones. It contains
    /// only round trips since `generation` last changed.
    pub smoothed: Reading<Duration>,
    /// The most recent single round trip. To see whether anything was measured
    /// after some moment, compare it with [`Reading::at`].
    pub latest: Reading<Duration>,
    /// The round trip of the present path without queueing. `smoothed` well
    /// above it means that data waits somewhere on the way. It has no value if a
    /// pipe has been too busy for too long to tell the path from the queue.
    pub base: Reading<Duration>,
    /// How much round trips differ from `smoothed`.
    pub variation: Reading<Duration>,
}

/// The sending direction of a pipe.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each reports an independent condition"
)]
pub struct PipeSend {
    /// Where the direction is in its life.
    pub state: OutboundState,
    /// Both ends have set the direction up and it has not ended.
    pub ready: bool,
    /// Data already given to the pipe can still get through. It stays true
    /// while a closing pipe finishes what it holds and while zmux only suspects
    /// that the pipe has failed. [`DirectionHealth::can_carry`](super::DirectionHealth::can_carry)
    /// is stricter.
    pub live: bool,
    /// zmux may choose the pipe for more stream data. It is false, for example,
    /// while the pipe is closing, on hold, or in reserve with a better pipe in
    /// use.
    pub accepts_new_data: bool,
    /// The carrier takes bytes at this moment.
    pub writable: bool,
    /// zmux itself is holding data back at this moment, to keep to a rate or to
    /// keep queues short. Short holds are normal.
    pub rate_limited: bool,
    /// The pipe is kept in reserve.
    pub standby: bool,
    /// The pipe is new or has recovered and must prove itself before it is used
    /// normally.
    pub on_probation: bool,
    /// Lower is preferred.
    pub priority: u64,
    /// Share among pipes of equal `priority`.
    pub weight: u64,
    /// The connection the pipe sends on. Pipes with the same one share it.
    /// `None` if it is not known.
    pub carrier_id: Option<CarrierConnId>,
    /// How many bytes per second the pipe can carry. It can only be measured
    /// while there is enough data to fill the pipe, and has no value otherwise.
    pub capacity: Reading<u64>,
    /// How many bytes per second reached the peer lately. It is low when little
    /// was sent, whatever the pipe could carry: `limit` tells.
    pub throughput: Reading<u64>,
    /// What held sending back while `throughput` was measured.
    /// [`SendLimit::NoData`] means that the application had less to send than
    /// the pipe could carry, so that `throughput` says nothing about
    /// `capacity`. Any other value means that data was waiting. It has no value
    /// if it cannot be told.
    pub limit: Reading<SendLimit>,
    /// How long newly sent data waits in the local carrier before it leaves:
    /// `bytes_queued` at the rate of `capacity`, and 0 if nothing is queued.
    pub queue_delay: Reading<Duration>,
    /// What the connection under the pipe lost lately.
    pub loss: Reading<Loss>,
    /// Bytes the carrier has taken and not sent yet. It has no value if the
    /// carrier does not report it for every lane.
    pub bytes_queued: Reading<u64>,
    /// Bytes sent that the peer has not acknowledged. On an idle pipe a few
    /// bytes can stay that need no acknowledgement. It describes the moment of
    /// the snapshot only, and has no value if the peer does not acknowledge.
    pub bytes_in_flight: Reading<u64>,
    /// Bytes the peer has acknowledged. It describes the moment of the snapshot
    /// only, and has no value if the peer does not acknowledge.
    pub bytes_acked: Reading<u64>,
    /// When `bytes_acked` last grew. `None` before the first acknowledgement.
    pub last_ack_at: Option<Instant>,
    /// Everything sent on the pipe: data, framing, control and copies.
    pub bytes_sent: u64,
    /// Datagram payload sent on this pipe, every copy counted. The sum over
    /// pipes can exceed [`SessionDatagrams::bytes_sent`].
    pub datagram_bytes_sent: u64,
}

/// The receiving direction of a pipe. `loss`, `peer_limit` and
/// `peer_throughput` are known only to the sender. They have no value unless
/// both ends turn on peer quality reports in the scheduling configuration.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct PipeReceive {
    /// Where the direction is in its life.
    pub state: InboundState,
    /// Both ends have set the direction up and it has not ended.
    pub ready: bool,
    /// Data already on its way can still arrive. It stays true while a closing
    /// pipe finishes what it holds.
    pub live: bool,
    /// This endpoint asked the peer to keep the pipe in reserve. The peer
    /// decides.
    pub standby_requested: bool,
    /// The connection the pipe receives on. `None` if it is not known.
    pub carrier_id: Option<CarrierConnId>,
    /// How many bytes per second arrived lately, measured here over about one
    /// second of continuous arrival. It is low when the peer sent little,
    /// whatever the pipe could carry.
    pub throughput: Reading<u64>,
    /// How much longer data now takes to arrive than at the fastest in the
    /// recent past. It rises when a queue builds up on the way here.
    pub extra_delay: Reading<Duration>,
    /// What the peer's connection lost lately, as the peer reported it.
    pub loss: Reading<Loss>,
    /// What held the peer's sending back, as the peer reported it.
    pub peer_limit: Reading<SendLimit>,
    /// How many bytes per second the peer says got through to here, over the
    /// interval of `peer_limit`.
    pub peer_throughput: Reading<u64>,
    /// Everything received on the pipe.
    pub bytes_received: u64,
    /// Datagram payload that arrived on this pipe, every copy counted, whether
    /// or not the application got it.
    pub datagram_bytes_received: u64,
    /// When the last record arrived. `None` before the first.
    pub last_received_at: Option<Instant>,
}

/// What one network connection sent and lost over the interval of its reading.
/// It belongs to the connection, not to the pipe: pipes that share a connection
/// report the same loss with the same `carrier_id`, so count it once. Do not
/// add up readings: they can overlap or leave gaps. For the loss over a longer
/// time compare the counters of two [`CarrierSample`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Loss {
    /// Units sent, never 0.
    pub sent: u64,
    /// Units lost or sent again.
    pub lost: u64,
    /// What is counted. `None` if the peer did not say. Rates in different
    /// units are not directly comparable.
    pub unit: Option<LossUnit>,
    /// The connection. `None` if it is not known.
    pub carrier_id: Option<CarrierConnId>,
}

impl Loss {
    /// `lost` as a fraction of `sent`: 0.01 is one percent.
    #[must_use]
    pub fn rate(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        f64_of(self.lost) / f64_of(self.sent)
    }
}

impl fmt::Display for Loss {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let percent = self.rate() * 100.0;
        if percent > 0.0 && percent < 0.05 {
            return f.write_str("<0.1%");
        }
        write!(f, "{}%", tenths(percent))
    }
}

/// What a carrier counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LossUnit {
    /// TCP data segments; lost are those sent again.
    TcpSegments,
    /// TCP packets; lost are those sent again.
    TcpPackets,
    /// QUIC packets; lost are those declared lost.
    QuicPackets,
}

impl fmt::Display for LossUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TcpSegments => "tcp segments",
            Self::TcpPackets => "tcp packets",
            Self::QuicPackets => "quic packets",
        })
    }
}

/// What held a sender back during a measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SendLimit {
    /// Its application had no more data to send.
    NoData,
    /// It waited for the receiver to open a window.
    Window,
    /// A limit of its own: a configured rate, or how much it lets be on the way
    /// to the peer at once. It had data to send all the time. A busy pipe shows
    /// this for long, so whoever looks for a slow path takes it like
    /// [`SendLimit::None`], unless a configured rate explains the speed. Where
    /// that limit leaves a queue standing all the same, the connection is the
    /// limit and this is [`SendLimit::None`].
    Local,
    /// None of these: it had data to send all the time.
    None,
}

impl fmt::Display for SendLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoData => "no data",
            Self::Window => "window",
            Self::Local => "local",
            Self::None => "none",
        })
    }
}

/// The lanes of a pipe, in order of their numbers. A lane is one ordered
/// connection or stream inside a pipe. Every pipe has lane 0 in each direction
/// it has, and most have no other. Lanes that were refused or have closed are
/// not listed. Round-trip time, rate and loss belong to the whole pipe and are
/// in [`PipeStats`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct PipeLanes {
    /// When the snapshot was taken.
    pub at: Instant,
    /// When the pipe was removed or the session ended. `None` before.
    pub ended_at: Option<Instant>,
    /// The lanes this endpoint sends on.
    pub send: Vec<SendLane>,
    /// The lanes this endpoint receives on.
    pub receive: Vec<ReceiveLane>,
    /// Lanes of this endpoint the peer refused so far.
    pub refused: u64,
}

/// A lane this endpoint sends on.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct SendLane {
    /// Its number.
    pub lane: Lane,
    /// Where it is in its life.
    pub state: LaneState,
    /// It takes bytes at this moment. A lane that stays not writable while data
    /// waits is stuck.
    pub writable: bool,
    /// Bytes sent on it.
    pub bytes_sent: u64,
    /// Bytes the peer has acknowledged on it. It describes the moment of the
    /// snapshot only, and has no value if the peer does not acknowledge.
    pub bytes_acked: Reading<u64>,
    /// Bytes the carrier has taken on it and not sent yet. It has no value if
    /// the carrier does not report it.
    pub bytes_queued: Reading<u64>,
    /// Streams with data on it that the peer has not acknowledged. It has no
    /// value if zmux does not track it, which it does only on pipes with more
    /// than one lane.
    pub streams_unacked: Reading<u64>,
}

/// A lane this endpoint receives on.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ReceiveLane {
    /// Its number.
    pub lane: Lane,
    /// Where it is in its life.
    pub state: LaneState,
    /// Bytes received on it.
    pub bytes_received: u64,
}

/// Where a lane is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LaneState {
    /// Not confirmed yet.
    Opening,
    /// In use.
    Open,
    /// Finishing what it holds.
    Closing,
}

impl fmt::Display for LaneState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Opening => "opening",
            Self::Open => "open",
            Self::Closing => "closing",
        })
    }
}

/// The history and the settings behind a [`PipeStats`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct PipeDiagnostics {
    /// When the snapshot was taken.
    pub at: Instant,
    /// The pipe.
    pub pipe: PipeId,
    /// When the pipe was removed or the session ended. `None` before.
    pub ended_at: Option<Instant>,
    /// Equal for pipes expected to fail together, 0 if not known.
    pub fate_group: u64,
    /// The key epoch the pipe was added in. `None` if it is not known.
    pub epoch: Option<u64>,
    /// When the key policy wants the pipe replaced. `None` for never.
    pub replace_by: Option<Instant>,
    /// The new pipe that took the place of this one and so ended it, as when no
    /// more pipes were allowed. `None` if none did, also when the pipe was
    /// closed or failed for good before a new one came.
    pub replaced_by: Option<PipeId>,
    /// When the probation ends. `None` outside probation or if it has no set
    /// end.
    pub probation_until: Option<Instant>,
    /// A hold set by this endpoint has taken full effect (`Pipe::wait_held`).
    pub hold_settled: bool,
    /// Who chose the sending priority in force.
    pub priority_source: SettingSource,
    /// Who chose the sending standby setting in force.
    pub standby_source: SettingSource,
    /// What the peer last asked for. `None` if it never did.
    pub peer_request: Option<PeerRequest>,
    /// The priority this endpoint asked the peer to use.
    pub priority_requested: u64,
    /// The number of the latest request of this endpoint.
    pub request_seq: u64,
    /// All pipes of this priority are full, so the next priority is used as
    /// well.
    pub tier_saturated: bool,
    /// Where the round-trip times come from. `None` before the first.
    pub rtt_source: Option<RttSource>,
    /// An estimate of the time to the peer without the way back. It is worked
    /// out from the round trips of all pipes, not measured.
    pub one_way_delay: Reading<Duration>,
    /// When the peer's acknowledgement of the oldest unacknowledged data is due
    /// at the latest, going by the round trips and the service seen so far. A
    /// time that has passed means that the pipe is late. `None` if no data
    /// waits or the pipe sends no more, if the service is not known yet, or in
    /// a session without multipath.
    pub ack_due_at: Option<Instant>,
    /// When the pipe fails if nothing gets through until then. Progress moves it
    /// back. With a working alternative a pipe that turned suspect fails
    /// earlier. `None` if no data waits, if the dead timeout is off, or in a
    /// session without multipath.
    pub fails_at: Option<Instant>,
    /// Times data waited past `ack_due_at` for its acknowledgement, the present
    /// one included. This endpoint sees only what it sent itself: the peer
    /// counts the other direction. A wait without an `ack_due_at` does not
    /// count.
    pub stall_count: u64,
    /// How long those waits lasted beyond `ack_due_at` in all, on the clock of
    /// the session. Each lasts until the acknowledgement makes progress or
    /// nothing waits any more, or until the pipe ends. In a present one the time
    /// since `ack_due_at` is included.
    pub stall_time: Duration,
    /// When the pipe last stopped responding and turned suspect. It stays set
    /// after the pipe has recovered. `None` if it never did.
    pub last_suspect_at: Option<Instant>,
    /// Times sending stopped making progress.
    pub suspect_count: u64,
    /// Probes sent.
    pub pings_sent: u64,
    /// Probes answered.
    pub pings_answered: u64,
    /// Records sent.
    pub records_sent: u64,
    /// Records received.
    pub records_received: u64,
    /// Stream data of this pipe sent again on other pipes.
    pub bytes_reinjected: u64,
    /// Extra copies sent early on this pipe to avoid waiting for a slower one.
    pub bytes_opportunistic: u64,
    /// Second copies sent on this pipe on purpose.
    pub bytes_redundant: u64,
    /// Stream data received here that had arrived before.
    pub bytes_duplicate: u64,
    /// Bytes sent and not acknowledged when the pipe failed. It has no value if
    /// it did not fail or the peer does not acknowledge. Other pipes send the
    /// stream data again.
    pub bytes_unacked_at_failure: Reading<u64>,
    /// The same as a number of records, worked out from the average record
    /// size. It has no value when `bytes_unacked_at_failure` has none.
    pub records_lost: Reading<u64>,
    /// What the peer reported about datagrams sent inside zmux records. `None`
    /// without reports.
    pub datagrams_in_records: Option<DatagramFeedback>,
    /// The same for datagrams sent as datagrams of the carrier. `None` without
    /// reports.
    pub datagrams_native: Option<DatagramFeedback>,
}

/// Who chose a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SettingSource {
    /// Nobody: it is the default.
    Default,
    /// This endpoint.
    Local,
    /// The peer asked for it.
    Peer,
}

impl fmt::Display for SettingSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Default => "default",
            Self::Local => "local",
            Self::Peer => "peer",
        })
    }
}

/// How round-trip times are measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RttSource {
    /// From the peer's acknowledgements.
    Acks,
    /// From answered pings.
    Pings,
}

impl fmt::Display for RttSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Acks => "acks",
            Self::Pings => "pings",
        })
    }
}

/// How the peer asked this endpoint to use a pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerRequest {
    /// The priority it asked for.
    pub priority: u64,
    /// Whether it asked to keep the pipe in reserve.
    pub standby: bool,
}

/// What the peer reported about datagrams sent on a pipe.
#[derive(Debug, Clone, Default, PartialEq)]
#[non_exhaustive]
pub struct DatagramFeedback {
    /// Datagrams being followed (now).
    pub tracking: u64,
    /// Of these, those without a report yet (now).
    pub awaiting: u64,
    /// Of these, those reported as arrived (now).
    pub arrived: u64,
    /// Of these, those without a report in time. They may have arrived (now).
    pub expired: u64,
    /// Lack of memory or a full report left some datagrams of the last 10 s
    /// without a record. The counts then miss both arrivals and losses.
    pub incomplete: bool,
    /// Round trips measured.
    pub samples: u64,
    /// The time until the report came back.
    pub round_trip: Reading<Duration>,
    /// How much these times differ.
    pub variation: Reading<Duration>,
}

/// A look at the operating system's or the QUIC library's own counters of one
/// connection. It is read from time to time and can be older than the snapshot
/// it is in. The loss between two samples is the difference of `lost` in
/// `counters` divided by that of `sent`. If `carrier_id` or `restarts` changed
/// in between, the counters began anew: start again from the later sample. If
/// `lost` went down, which QUIC corrections can cause, take the difference as 0.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct CarrierSample {
    /// When the counters were read.
    pub at: Instant,
    /// The connection.
    pub carrier_id: CarrierConnId,
    /// Who keeps the counters.
    pub source: CarrierSource,
    /// Times the counters started over or could not be read. Do not compare
    /// counters across it.
    pub restarts: u64,
    /// The counters as of `at`. It has no value if this source has none.
    pub counters: Reading<CarrierCounters>,
    /// The smallest round trip the operating system has seen on this
    /// connection. It goes only as far as the connection does: with a proxy in
    /// between it is shorter than [`PipeRtt::base`].
    pub min_rtt: Reading<Duration>,
}

/// The totals of one connection since it was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CarrierCounters {
    /// What is counted.
    pub unit: LossUnit,
    /// Units sent.
    pub sent: u64,
    /// Units lost or sent again. For QUIC it goes down when a packet thought
    /// lost arrives after all.
    pub lost: u64,
}

impl CarrierCounters {
    /// The counters a carrier reports.
    #[must_use]
    pub const fn new(unit: LossUnit, sent: u64, lost: u64) -> Self {
        Self { unit, sent, lost }
    }
}

impl fmt::Display for CarrierCounters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} of {} {} lost", self.lost, self.sent, self.unit)
    }
}

/// Details of a session for finding out why it behaves as it does. Counts start
/// at 0 and only grow. Fields marked "now" are current amounts.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct SessionDiagnostics {
    /// When the snapshot was taken.
    pub at: Instant,
    /// When the session ended. `None` before.
    pub ended_at: Option<Instant>,
    /// Records passed to carriers.
    pub records_sent: u64,
    /// Records received from carriers.
    pub records_received: u64,
    /// Times the data of a pipe was sent again on others.
    pub reinjections: u64,
    /// Stream data sent again, `bytes_opportunistic` included.
    pub bytes_reinjected: u64,
    /// Stream data sent again early to avoid waiting for a slower pipe.
    pub bytes_opportunistic: u64,
    /// Stream data sent twice on purpose.
    pub bytes_redundant: u64,
    /// Stream data received that had arrived before.
    pub bytes_duplicate: u64,
    /// Times a pipe was avoided for slowing others down.
    pub slowdown_penalties: u64,
    /// Frames that arrived on a pipe on hold.
    pub frames_on_held_pipes: u64,
    /// Datagrams in detail.
    pub datagrams: DatagramDetails,
    /// Packets sent inside packet streams.
    pub capsules: CapsuleDetails,
    /// Attempts to add pipes.
    pub joins: JoinDetails,
    /// Memory held for the session (now).
    pub memory: SessionMemory,
    /// Answers of a custom scheduler that were applied.
    pub scheduler_answers: u64,
    /// Answers of a custom scheduler that were replaced by the default choice.
    pub scheduler_fallbacks: u64,
    /// Quality reports of the peer that did not add up.
    pub quality_reports_discarded: u64,
    /// Frames without effect still tolerated from the peer (now).
    pub no_effect_budget: u64,
    /// 1 if held early data was released by a timeout.
    pub first_flight_timeouts: u64,
    /// Log lines lost because the logger was too slow.
    pub log_lines_dropped: u64,
}

/// The datagrams of a session in detail.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DatagramDetails {
    /// Of the datagrams sent, those sent as datagrams of the carrier.
    pub sent_natively: u64,
    /// Of the datagrams received, those that arrived so.
    pub received_natively: u64,
    /// Datagrams dropped before they were sent, by reason.
    pub send_drops: DatagramDrops,
    /// Datagrams dropped after they arrived, by reason.
    pub receive_drops: DatagramDrops,
    /// Datagrams received and refused by the limiter.
    pub dropped_by_receive_limiter: u64,
    /// Datagrams received and dropped for lack of memory.
    pub dropped_for_memory: u64,
    /// Datagrams and capsules not accepted for sending for lack of memory. One
    /// that waits for memory is not counted.
    pub refused_for_memory: u64,
    /// Datagrams received again and discarded.
    pub duplicates: u64,
    /// Datagrams that came too late to tell whether they were new, and were
    /// discarded.
    pub too_old: u64,
    /// Extra copies sent for reliability.
    pub copies_sent: u64,
    /// Payload of these copies.
    pub copy_bytes_sent: u64,
    /// Copies asked for and not sent because the copy budget was used up.
    pub copies_skipped_for_budget: u64,
    /// Copies not sent because no pipe could take them.
    pub copies_skipped_for_path: u64,
    /// Copies not sent because no pipe was independent enough of the first.
    pub copies_skipped_for_independence: u64,
    /// Copies not sent, by detailed reason.
    pub copies_skipped: DatagramReplicaDegradation,
    /// Datagrams sent inside zmux records, by outcome.
    pub in_records: DatagramDispatchStats,
    /// Datagrams sent as datagrams of the carrier, by outcome.
    pub native: DatagramDispatchStats,
}

/// The packets that packet streams sent inside their stream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CapsuleDetails {
    /// Packets sent.
    pub sent: u64,
    /// Their payload.
    pub bytes_sent: u64,
    /// Packets dropped before they were sent, by reason.
    pub drops: DatagramDrops,
}

/// Attempts to add pipes to a session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct JoinDetails {
    /// Own attempts that failed since the last success (now).
    pub failures_in_a_row: u64,
    /// Own attempts the peer refused.
    pub refused: u64,
    /// Attempts of the peer held until the keys were known.
    pub waited_for_keys: u64,
    /// Attempts of the peer that failed authentication.
    pub not_authentic: u64,
    /// Attempts of the peer refused as repeated or too late.
    pub replayed: u64,
    /// Frames dropped from the start of an attempt.
    pub frames_dropped: u64,
}

/// What traffic shaping did on a pipe.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct PipeShapingStats {
    /// When the snapshot was taken.
    pub at: Instant,
    /// When the pipe was removed or the session ended. `None` before.
    pub ended_at: Option<Instant>,
    /// Requests to send cover traffic, by outcome.
    pub injections: shaping::InjectionStats,
    /// Records split for shaping.
    pub record_splits: u64,
    /// Splits refused by the overhead limit.
    pub record_splits_rejected: u64,
    /// The accounts of the budget in force, by name.
    pub accounts: Vec<shaping::AccountStats>,
    /// The accounts of the local limits, by name.
    pub local_accounts: Vec<shaping::AccountStats>,
    /// Padding asked for and not paid.
    pub bytes_clipped: u64,
}
