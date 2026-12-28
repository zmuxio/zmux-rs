//! Multipath: pipe identifiers and the replay window, joining, removal,
//! failure detection and retirement. Acknowledgements and reinjection are
//! in `ack.rs`, scheduling in `sched.rs`, resume in `resume.rs`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::proto::session::config::Change;
use crate::proto::session::{JoinDeadline, PipeError};

use crate::proto::keys;
use crate::proto::params::{Locator, Role, TransportParameters};
use crate::proto::record::Framing;
use crate::proto::seal::{Group, RecordMode, SessionCrypto, Suite, session_crypto};
use crate::proto::session::config::MAX_ONE_WAY_PROBE;
use crate::proto::session::epoch::Epochs;
use crate::proto::session::estimator::initial_pto;
use crate::proto::session::join::{JoinKeys, LocalJoin};
use crate::proto::session::pipes::{
    Attachment, DirectionState, InPipe, InState, InboundState, OutLanes, OutPipe, OutState,
    OutboundState, PipeHalf, PrioritySource, WriteStall,
};
use crate::proto::session::{
    Cap, CloseFrame, CoreEvent, Inherit, InvalidConfig, LaneId, Liveness, Period, PipeEnd,
    PipeFailure, PipeHealthReason, PipeId, SessionCore, SessionError, State, StreamKey,
};
use crate::proto::{Error, TransportErrorCode as T, VarInt};

/// The busy window: a session that sent or received a traffic frame within
/// it, or was established within it, probes its backup pipes every
/// `standby_probe`.
pub(in crate::proto::session) const BUSY_WINDOW: Duration = Duration::from_secs(15);
/// The acknowledgement redundancy interval.
pub(in crate::proto::session) const ACK_COPY_INTERVAL: Duration = Duration::from_millis(50);

/// One write call on an outbound pipe, as the driver reports it with
/// [`SessionCore::pipe_write`]: whatever the
/// driver's style, the core learns of a pipe's write progress from these
/// reports only. A driver that writes with blocking calls reports each call
/// when it starts and when it returns; one that writes when its carrier is
/// writable reports its calls when they return, refused when the carrier
/// took less than it was offered (it is not writable then).
///
/// ```
/// use std::time::Instant;
/// use zmux::__private::session::PipeWrite;
///
/// let start = Instant::now();
/// // A blocking call of 16 KiB: in progress, then returned.
/// let call = PipeWrite::started(start, 16 * 1024);
/// assert_eq!(call.end, None);
/// let done = PipeWrite::returned(start, Instant::now(), 16 * 1024, false);
/// assert!(!done.refused);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PipeWrite {
    /// When the call started.
    pub start: Instant,
    /// When it returned; `None` while it is in progress.
    pub end: Option<Instant>,
    /// The bytes the carrier took; while the call is in progress, the bytes
    /// it was handed.
    pub bytes: u64,
    /// The carrier refused bytes: it takes more only once it drains.
    pub refused: bool,
}

impl PipeWrite {
    /// A call handed `bytes` at `start` and has not returned.
    #[must_use]
    pub fn started(start: Instant, bytes: u64) -> Self {
        Self {
            start,
            end: None,
            bytes,
            refused: false,
        }
    }

    /// A call that ran from `start` to `end`: the carrier took `bytes`,
    /// and `refused` the rest.
    #[must_use]
    pub fn returned(start: Instant, end: Instant, bytes: u64, refused: bool) -> Self {
        Self {
            start,
            end: Some(end),
            bytes,
            refused,
        }
    }
}

/// Whether multipath is in use, and why not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Multipath {
    /// This endpoint did not offer it (a steady attachment limit of 1 and no resume), or the
    /// session is not established yet.
    #[default]
    Off,
    /// In use: pipes can be added and resumption works when configured.
    InUse,
    /// The peer did not offer it (a plain QMux peer, or a zmux peer
    /// configured without multipath).
    PeerDeclined,
    /// Both endpoints offered it, but no secret source of `pipe_auth`
    /// matched (for example one offers only a PSK and the other only the
    /// TLS exporter).
    JoinSecurityUnavailable,
}

/// Process-local identity of a carrier connection.
#[derive(Clone)]
pub struct CarrierConnId {
    key: u64,
    // Transport identities retain the allocation, without retaining its value.
    owner: Option<std::sync::Weak<dyn std::any::Any + Send + Sync>>,
}

impl CarrierConnId {
    /// Identifies the connection shared by an adapter's streams.
    #[must_use]
    pub fn new<T: std::any::Any + Send + Sync>(owner: &Arc<T>) -> Self {
        Self {
            key: Arc::as_ptr(owner).cast::<()>() as usize as u64,
            owner: Some(Arc::downgrade(owner) as _),
        }
    }

    /// Opaque process-local numeric value for a published sample.
    #[must_use]
    pub const fn get(&self) -> u64 {
        self.key
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn sampled() -> Self {
        use crate::atomic::AtomicU64;
        use std::sync::atomic::Ordering;
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self::from_sampled(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) const fn from_sampled(key: u64) -> Self {
        Self { key, owner: None }
    }

    pub(crate) fn is_live(&self) -> bool {
        self.owner
            .as_ref()
            .is_some_and(|owner| owner.strong_count() != 0)
    }

    pub(crate) const fn is_verified(&self) -> bool {
        self.owner.is_some()
    }
}

impl PartialEq for CarrierConnId {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.owner.is_some() == other.owner.is_some()
    }
}

impl Eq for CarrierConnId {}

impl std::hash::Hash for CarrierConnId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key.hash(state);
        self.owner.is_some().hash(state);
    }
}

impl std::fmt::Debug for CarrierConnId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("CarrierConnId").field(&self.key).finish()
    }
}

/// The provider of a carrier connection's statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CarrierSource {
    /// No provider is known.
    Unknown,
    /// Linux `TCP_INFO`.
    LinuxTcpInfo,
    /// Darwin `TCP_CONNECTION_INFO`.
    DarwinTcpConnectionInfo,
    /// Windows `SIO_TCP_INFO`. The pair is unavailable in this release.
    WindowsSioTcpInfo,
    /// Quinn connection statistics.
    Quinn,
}

impl CarrierSource {
    /// The provider name used in statistics.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::LinuxTcpInfo => "linux_tcp_info",
            Self::DarwinTcpConnectionInfo => "darwin_tcp_connection_info",
            Self::WindowsSioTcpInfo => "windows_sio_tcp_info",
            Self::Quinn => "quinn",
        }
    }
}

/// The paired counts from one observation of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierCounts {
    /// TCP data segments and total retransmitted segments.
    TcpSegments {
        /// Data segments sent.
        data_segs_out: u64,
        /// Total retransmitted segments.
        total_retrans: u64,
    },
    /// TCP packets sent and retransmitted.
    TcpPackets {
        /// Packets transmitted.
        packets_sent: u64,
        /// Packets retransmitted.
        packets_retransmitted: u64,
    },
    /// QUIC packets sent and declared lost.
    Quic {
        /// Packets sent.
        packets_sent: u64,
        /// Packets declared lost by the provider.
        packets_lost: u64,
    },
}

impl CarrierCounts {
    /// The counted unit, the units sent and the units lost.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) const fn pair(self) -> (CarrierLossUnit, u64, u64) {
        match self {
            Self::TcpSegments {
                data_segs_out,
                total_retrans,
            } => (CarrierLossUnit::TcpSegments, data_segs_out, total_retrans),
            Self::TcpPackets {
                packets_sent,
                packets_retransmitted,
            } => (
                CarrierLossUnit::TcpPackets,
                packets_sent,
                packets_retransmitted,
            ),
            Self::Quic {
                packets_sent,
                packets_lost,
            } => (CarrierLossUnit::QuicPackets, packets_sent, packets_lost),
        }
    }
}

/// What the sender can establish about limits during an entire delivery window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryLoad {
    /// Stream data was sent on this pipe throughout the window, and no batch
    /// the window acknowledges was held back by an application-limited
    /// moment, peer credit, local shaping or a scheduling share the pipe
    /// does not hold.
    Backlogged,
    /// A batch the window acknowledges was sent in an application-limited
    /// moment and nothing waits now.
    ApplicationLimited,
    /// Peer receive credit constrained the window.
    CreditLimited,
    /// Shaping or another local limit constrained the window.
    LocallyLimited,
    /// At least one of credit, shaping, backlog or scheduling share was unproven.
    Unknown,
}

/// An outbound delivery window: the bytes the peer acknowledged between two
/// acknowledgements at least one round trip and the peer's maximum ACK delay
/// apart and at most 1 s, never across an idle gap or a stall of the pipe.
/// Only backlogged windows supply capacity samples.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckDelivery {
    /// Where the window starts on the local monotonic clock: the peer's
    /// receipt of the bytes of the first acknowledgement, its ACK Delay
    /// removed.
    pub start: Instant,
    /// Where it ends on the local clock, the same way.
    pub end: Instant,
    /// The window's duration, on the peer's clock when both acknowledgements
    /// carry ACK Time, else `end - start`.
    pub interval: Duration,
    /// Bytes the cumulative acknowledged position advanced over the window.
    pub delivered: u64,
    /// `delivered` over `interval`, in bytes per second.
    pub bytes_per_second: u64,
    /// Load classification of the whole window for capacity scoring.
    pub load: DeliveryLoad,
    /// Maximum age from the original observation.
    pub valid_for: Duration,
}

pub(crate) trait CapacityObserver: Send + Sync {
    fn capacity_sample(&self, sample: AckDelivery);
}

impl AckDelivery {
    pub(crate) fn current(self, now: Instant, health: &crate::PipeHealth) -> bool {
        now.saturating_duration_since(self.end) < self.valid_for
            && health.send_evidence.is_some_and(|e| self.start >= e.since)
    }
}

/// Unit of a carrier loss interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierLossUnit {
    /// TCP data segments, with retransmitted segments.
    TcpSegments,
    /// TCP packets, with retransmitted packets.
    TcpPackets,
    /// QUIC packets, with packets declared lost.
    QuicPackets,
}

/// A paired interval from one physical connection's counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierLoss {
    pub(crate) version: u64,
    /// Physical connection to which all counts belong.
    pub connection: CarrierConnId,
    /// Counter epoch.
    pub generation: u64,
    /// Counter provider.
    pub source: CarrierSource,
    /// Counted unit.
    pub unit: CarrierLossUnit,
    /// Start of the observed interval.
    pub since: Instant,
    /// End of the observed interval.
    pub at: Instant,
    /// Units sent during this interval.
    pub sent: u64,
    /// Units retransmitted or declared lost during this interval.
    pub lost: u64,
}

/// One observation of a carrier connection, shared by its pipes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierSample {
    /// Process-local identity of the carrier connection.
    pub carrier_id: CarrierConnId,
    /// Counter epoch within the connection, starting at zero.
    pub generation: u64,
    /// The direction measured by the counters, from this endpoint.
    pub direction: PipeDirection,
    /// The underlying provider, even when the pair is unavailable.
    pub source: CarrierSource,
    /// Monotonic time of the observation. A cached read keeps this time.
    pub sampled_at: Instant,
    /// The pair, when the carrier supplies it.
    pub counts: Option<CarrierCounts>,
}

/// The halves of a pipe from the local endpoint's view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PipeDirection {
    /// The local endpoint reads (for example an HTTP GET response body).
    In,
    /// The local endpoint writes (for example an HTTP POST request body).
    Out,
    /// Both (a bidirectional carrier), the default.
    #[default]
    Bidi,
}

/// A pipe's own liveness settings: the four of [`Liveness`] that apply to
/// one pipe, each following the session's while it is
/// [`Inherit::Session`] (the default). Held by [`PipeOptions::liveness`],
/// by a pool's options, and replaced by [`PipeUpdate::liveness`](crate::PipeUpdate::liveness).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PipeLiveness {
    /// The floor of `T_suspect` (at least 50 ms).
    pub suspect_floor: Inherit<Duration>,
    /// How long the pipe may stay suspect before it fails
    /// ([`DeadTimeout`](crate::DeadTimeout)). [`Inherit::Session`] follows
    /// the carrier ([`DeadTimeout::Off`](crate::DeadTimeout::Off) when it
    /// reports its own failure), else the session; an own value overrides
    /// both.
    pub dead_timeout: Inherit<crate::DeadTimeout>,
    /// The idle-probe interval of the outbound pipe (`Set(None)`: no idle
    /// probes; a period is at least 1 s). An attachment without an outbound
    /// direction at the peer uses at most 15 s.
    pub probe_interval: Inherit<Option<Duration>>,
    /// The idle-probe jitter of the outbound pipe (at least 0, below 1).
    pub probe_jitter: Inherit<f64>,
}

impl PipeLiveness {
    /// Whether the settings are valid: each own value in the range of the
    /// session's field of the same name.
    pub fn validate(&self) -> Result<(), InvalidConfig> {
        let base = Liveness::default();
        Liveness {
            suspect_floor: self.suspect_floor.or(base.suspect_floor),
            dead_timeout: self.dead_timeout.or(base.dead_timeout),
            probe_interval: match self.probe_interval {
                Inherit::Session => base.probe_interval,
                Inherit::Set(own) => own.map(Cap::Fixed),
            },
            probe_jitter: self.probe_jitter.or(base.probe_jitter),
            ..base
        }
        .validate()
        .map_err(|e| {
            e.at(match e.field() {
                "scheduling.liveness.suspect_floor" => "liveness.suspect_floor",
                "scheduling.liveness.dead_timeout" => "liveness.dead_timeout",
                "scheduling.liveness.probe_interval" => "liveness.probe_interval",
                "scheduling.liveness.probe_jitter" => "liveness.probe_jitter",
                _ => "liveness",
            })
        })
    }

    /// The probe interval override in the form the pipes keep.
    pub(crate) fn period(&self) -> Option<Period> {
        self.probe_interval.own().map(Period::of)
    }
}

/// The options of a pipe, fixed when it is added (`direction`,
/// `record_mode`, `key_group`, `label`, `fate_group`)
/// or its runtime settings at the start, which [`PipeUpdate`](crate::PipeUpdate)
/// changes later. The runtime settings are the fields of `PipeUpdate`, of
/// the same types: here [`Change::Keep`] and [`Change::Clear`] both mean
/// the default.
///
/// ```
/// use zmux::{Change, PipeOptions};
///
/// // A relay pipe as the fallback: used only while the preferred pipes are
/// // saturated or have failed, and the peer is asked to do the same.
/// let relay = PipeOptions::new()
///     .with_send_priority(10)
///     .with_receive_priority(10)
///     .with_label("relay");
/// assert_eq!(relay.send_priority, Change::Set(10));
/// assert_eq!(relay.weight, Change::Keep);
/// ```
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct PipeOptions {
    /// For direct `add_pipe`, return after verifying Reply. By default the
    /// caller waits for confirmation. Use `Pipe::wait_attached` to observe it
    /// separately when opting in. Capacity transactions always await confirmation.
    pub return_on_reply: bool,
    /// Local failure domain for replicas.
    pub replica_domain: Option<std::num::NonZeroU64>,
    /// Local read order and corresponding peer request.
    pub local_receive_preference: Option<crate::PathPreference>,
    /// The halves of the attachment; both by default.
    pub direction: PipeDirection,
    /// The carrier's record mode; [`Inherit::Session`] (the default) asks
    /// `SecurityConfig::record_policy`, and Sealed
    /// without one.
    pub record_mode: Inherit<RecordMode>,
    /// The key-exchange group of the join's key share, 1 or 2;
    /// [`Inherit::Session`] (the default) is the session's preference,
    /// Group 1 when usable. A Group the session cannot use fails the join.
    pub key_group: Inherit<u64>,
    /// The tier of the local outbound direction, lower preferred; by
    /// default none of its own: the peer's latest request, else 0.
    pub send_priority: Change<u64>,
    /// The tier requested for the peer's outbound direction (default 0),
    /// sent in the Hello.
    pub receive_priority: Change<u64>,
    /// The local outbound direction takes data only on failover; by
    /// default none of its own: the peer's latest request, else available.
    pub send_standby: Change<bool>,
    /// Asks the peer to use its outbound direction only on failover
    /// (default false), sent in the Hello.
    pub receive_standby: Change<bool>,
    /// The outbound direction's share for `spread-round-robin` and factor
    /// for `spread-rate-weighted` (default 1; 0 excludes the pipe).
    pub weight: Change<u64>,
    /// The base of the pipe's probation: the session's `probation` by
    /// default; `Set(None)` turns it off for this pipe; a fixed base is
    /// above zero.
    pub probation: Change<Option<Cap<Duration>>>,
    /// The pipe's own liveness settings, as a whole; by default it follows
    /// the session's.
    pub liveness: Change<PipeLiveness>,
    /// The pipe's own quality band; by default the session's
    /// ([`QualityBand`](crate::QualityBand)); `Set(None)` turns its reports
    /// off whatever the session's band is.
    pub quality_band: Change<Option<crate::QualityBand>>,
    /// The application's name for the pipe, reported by its statistics
    /// (local, never sent).
    pub label: Option<Arc<str>>,
    /// The fate group: pipes expected to fail together share one; 0 (the
    /// default) is independent.
    pub fate_group: u64,
    /// Joins the attachment held: its Hello carries
    /// Status 2 and no first batch, and it carries only keep-alive frames
    /// until released ([`SessionCore::update_pipe`]).
    pub hold: bool,
}

impl PipeOptions {
    pub(super) fn check_preference(
        pref: crate::PathPreference,
        tier: Change<u64>,
        standby: Change<bool>,
    ) -> Result<(), PipeError> {
        if !matches!(tier, Change::Keep) && own(tier).unwrap_or_default() != pref.tier
            || !matches!(standby, Change::Keep) && own(standby).unwrap_or_default() != pref.standby
        {
            return Err(PipeError::InvalidArgument);
        }
        Ok(())
    }
    /// The defaults: bidirectional, tier 0 both ways, available, weight 1,
    /// everything else following the session.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The halves of the attachment.
    #[must_use]
    pub fn with_direction(mut self, direction: PipeDirection) -> Self {
        self.direction = direction;
        self
    }

    /// The carrier's record mode.
    #[must_use]
    pub fn with_record_mode(mut self, mode: RecordMode) -> Self {
        self.record_mode = Inherit::Set(mode);
        self
    }

    /// The key-exchange group of the join.
    #[must_use]
    pub fn with_key_group(mut self, group: u64) -> Self {
        self.key_group = Inherit::Set(group);
        self
    }

    /// The tier of this endpoint's outbound direction.
    #[must_use]
    pub fn with_send_priority(mut self, priority: u64) -> Self {
        self.send_priority = Change::Set(priority);
        self
    }

    /// The tier requested of the peer for its outbound direction.
    #[must_use]
    pub fn with_receive_priority(mut self, priority: u64) -> Self {
        self.receive_priority = Change::Set(priority);
        self
    }

    /// Joins the attachment held ([`PipeOptions::hold`]).
    #[must_use]
    pub fn with_hold(mut self, hold: bool) -> Self {
        self.hold = hold;
        self
    }

    /// Standby for this endpoint's outbound direction.
    #[must_use]
    pub fn with_send_standby(mut self, standby: bool) -> Self {
        self.send_standby = Change::Set(standby);
        self
    }

    /// Standby requested of the peer for its outbound direction.
    #[must_use]
    pub fn with_receive_standby(mut self, standby: bool) -> Self {
        self.receive_standby = Change::Set(standby);
        self
    }

    /// Gauge: the outbound direction's weight.
    #[must_use]
    pub fn with_weight(mut self, weight: u64) -> Self {
        self.weight = Change::Set(weight);
        self
    }

    /// The pipe's own probation base; `None` turns probation off for it.
    #[must_use]
    pub fn with_probation(mut self, probation: Option<Cap<Duration>>) -> Self {
        self.probation = Change::Set(probation);
        self
    }

    /// The application's name for the pipe.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<Arc<str>>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// The fate group: a pipe that replaces a failed one on the same path
    /// reuses its group.
    #[must_use]
    pub fn with_fate_group(mut self, group: u64) -> Self {
        self.fate_group = group;
        self
    }

    /// The pipe's own liveness settings.
    #[must_use]
    pub fn with_liveness(mut self, liveness: PipeLiveness) -> Self {
        self.liveness = Change::Set(liveness);
        self
    }

    /// The pipe's own quality band; `None` turns its reports off whatever
    /// the session's band is.
    #[must_use]
    pub fn with_quality_band(mut self, band: Option<crate::QualityBand>) -> Self {
        self.quality_band = Change::Set(band);
        self
    }

    /// Whether the options are valid: the liveness settings in their
    /// ranges, a fixed probation base above zero and a record mode a pipe can be joined in
    /// ([`PipeError::InvalidOptions`] otherwise, which adding a pipe with
    /// them also returns).
    pub fn validate(&self) -> Result<(), PipeError> {
        if self.replica_domain.is_some() && self.direction == PipeDirection::In
            || self.local_receive_preference.is_some() && self.direction == PipeDirection::Out
        {
            return Err(PipeError::InvalidArgument);
        }
        if let Some(pref) = self.local_receive_preference {
            Self::check_preference(pref, self.receive_priority, self.receive_standby)?;
        }
        self.own_liveness()
            .validate()
            .map_err(PipeError::InvalidOptions)?;
        if let Inherit::Set(Some(b)) = self.own_quality_band() {
            b.validate().map_err(PipeError::InvalidOptions)?;
        }
        let e = |f, r| Err(PipeError::InvalidOptions(InvalidConfig::new(f, r)));
        if matches!(self.probation, Change::Set(Some(Cap::Fixed(d))) if d.is_zero()) {
            return e("probation", "a base of zero: turn probation off with None");
        }
        if self.record_mode == Inherit::Set(RecordMode::Unmanaged) {
            return e(
                "record_mode",
                "Unmanaged is reported only; no pipe is joined in it",
            );
        }
        Ok(())
    }
}

impl Default for PipeOptions {
    fn default() -> Self {
        Self {
            return_on_reply: false,
            replica_domain: None,
            local_receive_preference: None,
            direction: PipeDirection::Bidi,
            record_mode: Inherit::Session,
            key_group: Inherit::Session,
            send_priority: Change::Keep,
            receive_priority: Change::Keep,
            send_standby: Change::Keep,
            receive_standby: Change::Keep,
            weight: Change::Keep,
            probation: Change::Keep,
            liveness: Change::Keep,
            quality_band: Change::Keep,
            label: None,
            fate_group: 0,
            hold: false,
        }
    }
}

/// The value of a [`Change`] in a [`PipeOptions`]: `Keep` and `Clear` are
/// the default.
fn own<T>(c: Change<T>) -> Option<T> {
    match c {
        Change::Set(v) => Some(v),
        Change::Keep | Change::Clear => None,
    }
}

/// A [`Change`] for [`PipeOptions`] reporting `v`: `Keep` for the default.
fn reported<T: PartialEq>(v: T, default: &T) -> Change<T> {
    if v == *default {
        Change::Keep
    } else {
        Change::Set(v)
    }
}

impl PipeOptions {
    /// The own send tier; `None` follows the peer.
    pub(crate) fn own_send_priority(&self) -> Option<u64> {
        own(self.send_priority)
    }

    /// The own send standby; `None` follows the peer.
    pub(crate) fn own_send_standby(&self) -> Option<bool> {
        own(self.send_standby)
    }

    /// The tier requested of the peer.
    pub(crate) fn receive_priority_value(&self) -> u64 {
        if let Some(pref) = self.local_receive_preference {
            return pref.tier;
        }
        own(self.receive_priority).unwrap_or(0)
    }

    /// The standby requested of the peer.
    pub(crate) fn receive_standby_value(&self) -> bool {
        if let Some(pref) = self.local_receive_preference {
            return pref.standby;
        }
        own(self.receive_standby).unwrap_or(false)
    }

    /// The weight.
    pub(crate) fn weight_value(&self) -> u64 {
        own(self.weight).unwrap_or(1)
    }

    /// The probation base, or the session's.
    pub(crate) fn own_probation(&self) -> Inherit<Option<Cap<Duration>>> {
        own(self.probation).map_or(Inherit::Session, Inherit::Set)
    }

    /// The pipe's own liveness settings (the default follows the session).
    pub(crate) fn own_liveness(&self) -> PipeLiveness {
        own(self.liveness).unwrap_or_default()
    }

    /// The pipe's quality band setting (`Set(None)`: off).
    pub(crate) fn own_quality_band(&self) -> Inherit<Option<crate::QualityBand>> {
        own(self.quality_band).map_or(Inherit::Session, Inherit::Set)
    }

    /// Records the tier settings in force, as [`PipeOptions`] reports them.
    pub(crate) fn report_tier(
        &mut self,
        (sp, ss, rp, rs, w, pr): crate::proto::session::pipes::TierSettings,
    ) {
        self.send_priority = sp.map_or(Change::Keep, Change::Set);
        self.send_standby = ss.map_or(Change::Keep, Change::Set);
        self.receive_priority = reported(rp, &0);
        self.receive_standby = reported(rs, &false);
        self.weight = reported(w, &1);
        self.probation = pr.own().map_or(Change::Keep, Change::Set);
    }

    /// Records the pipe's own quality band setting.
    pub(crate) fn report_quality_band(&mut self, band: Inherit<Option<crate::QualityBand>>) {
        self.quality_band = match band {
            Inherit::Session => Change::Keep,
            Inherit::Set(b) => Change::Set(b),
        };
    }

    /// Records the pipe's own liveness settings.
    pub(crate) fn report_liveness(&mut self, liveness: PipeLiveness) {
        self.liveness = reported(liveness, &PipeLiveness::default());
    }
}

/// What a retired pipe held: the snapshot that outlives it for the handles
/// that kept the slot ([`SessionCore::pipe_final`]).
#[derive(Debug, Clone)]
pub struct PipeFinal {
    /// The options the pipe held ([`SessionCore::pipe_options`]).
    pub options: PipeOptions,
    /// What [`SessionCore::pipe_closed`] answered as the pipe was retired:
    /// the same end for every wait that starts later.
    pub closed: Result<(), PipeError>,
}

/// A pipe's quality and settings: a snapshot taken
/// under the core lock. Estimates change as samples arrive; the other
/// fields are exact counts or settings.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
#[allow(
    clippy::struct_excessive_bools,
    reason = "public statistics: each bool reports an independent pipe condition"
)]
pub struct PipeStats {
    /// The readings of the budget's accounts for this pipe: its own pipe
    /// instances in full, and what its units paid from direction accounts.
    pub accounts: Vec<crate::shaping::AccountStats>,
    /// The same readings of the local accounts.
    pub local_accounts: Vec<crate::shaping::AccountStats>,
    /// Accompanying padding asked less the padding admitted, over this pipe's
    /// units whose charge could not pay all of it.
    pub clipped_bytes: u64,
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
    /// The committed directional health of the attachment.
    pub health: super::PipeHealth,
    /// In-service and retired-lane totals when accounting is enabled.
    pub accounting: Option<crate::PipeAccounting>,
    /// The pipe ID.
    pub pipe: PipeId,
    /// The member owning the pipe; `None` before the attachment is indexed.
    pub member: Option<crate::MemberId>,
    /// Whether the local endpoint joined it.
    pub local: bool,
    /// Whether the peer attached it: pipe 0 and the peer's joins always; a
    /// local join once a `PIPE_ACK` covered a byte of its outbound pipe or,
    /// inbound-only, once a record arrived on it.
    pub peer_attached: bool,
    /// The fate group.
    pub fate_group: u64,
    /// The inbound pipe's state, if the attachment has one.
    pub inbound: Option<InboundState>,
    /// The outbound pipe's state, if the attachment has one.
    pub outbound: Option<OutboundState>,
    /// Gauge: how long the attachment has existed.
    pub attached_for: Duration,
    /// The session epoch the attachment joined in (0 for pipe 0).
    pub epoch: Option<u64>,
    /// When the epoch policy wants the carrier replaced by a new join, make before break:
    /// twice the epoch period after it joined.
    /// A controller can use this when planning rotation.
    pub replace_by: Option<Instant>,
    /// How often the outbound pipe became suspect.
    pub suspect_count: u64,
    /// Whether the attachment failed (0 or 1).
    pub failure_count: u64,
    /// Why it failed, once it did.
    pub failure: Option<PipeFailure>,
    /// Its record mode.
    pub record_mode: Option<RecordMode>,
    /// The label the application gave it ([`PipeOptions::label`]).
    pub label: Option<Arc<str>>,
    /// Its carrier's kind ([`SessionCore::set_pipe_carrier`]).
    pub carrier: Option<crate::proto::session::CarrierKind>,
    /// Its carrier's variant ([`SessionCore::set_pipe_variant`]).
    pub variant: Option<Arc<str>>,
    /// The effective priority of the outbound direction (lower preferred).
    pub send_priority: u64,
    /// Where it comes from.
    pub send_priority_source: PrioritySource,
    /// The effective standby flag of the outbound direction.
    pub standby: bool,
    /// Where it comes from.
    pub standby_source: PrioritySource,
    /// Whether the attachment is held: it carries
    /// only keep-alive frames in both directions.
    pub held: bool,
    /// Who holds it.
    pub held_by: crate::proto::session::HoldSource,
    /// Whether this end's hold settled (`Pipe::wait_held`); `false` without
    /// a local hold.
    pub hold_settled: bool,
    /// The priority requested of the peer for its outbound direction.
    pub receive_priority: u64,
    /// Whether the peer is asked to use its direction only on failover.
    pub receive_standby: bool,
    /// The sequence number of the last request sent.
    pub request_seq: u64,
    /// The peer's latest request for the outbound direction.
    pub peer_request: Option<PipeRequest>,
    /// Gauge: the outbound direction's weight.
    pub weight: u64,
    /// The end of the outbound pipe's probation;
    /// `None` outside probation, or for a configured base so large that it
    /// never ends.
    pub probation_until: Option<Instant>,
    /// In probation.
    pub in_probation: bool,
    /// Awaiting revalidation.
    pub revalidating: bool,
    /// Eligible under tier gating now.
    pub eligible: bool,
    /// Where `smoothed_rtt` and `rttvar` come from;
    /// `None` before the first sample.
    pub rtt_source: Option<RttSource>,
    /// Local outbound protocol RTT (sample time, smoothed RTT and validity).
    pub protocol_rtt: Option<(Instant, Duration, Duration)>,
    /// Same-source minimum RTT (sample time, minimum and validity).
    pub protocol_min_rtt: Option<(Instant, Duration, Duration)>,
    /// Most recent local outbound delivery window in the current service generation.
    pub ack_delivery: Option<AckDelivery>,
    /// Quality projected on the local receive direction.
    pub receive_quality: Option<crate::ReceiveQuality>,
    #[cfg_attr(not(any(feature = "tokio", feature = "blocking")), allow(dead_code))]
    pub(crate) delivery_version: u64,
    /// Smoothed RTT of the outbound pipe (estimate); `None` before the
    /// first sample, not the 333 ms default.
    pub smoothed_rtt: Option<Duration>,
    /// The most recent RTT sample of this pipe, from the source
    /// `rtt_source` names; `None` before the first.
    pub latest_rtt: Option<Duration>,
    /// The age of `latest_rtt` on the session clock; `None` when
    /// `latest_rtt` is.
    pub since_last_rtt: Option<Duration>,
    /// Minimum RTT (estimate): the carrier's minimum when it reports one,
    /// otherwise the 300 s minimum of the samples; `None` before the
    /// first.
    pub min_rtt: Option<Duration>,
    /// RTT variation (estimate), when the source measures one.
    pub rttvar: Option<Duration>,
    /// The one-way delay (estimate); needs
    /// acknowledgements.
    pub one_way_delay: Option<Duration>,
    /// Delivery rate `R_p` in bytes per second (estimate); needs
    /// acknowledgements (absent with a plain QMux peer).
    pub delivery_rate: Option<u64>,
    /// Bytes handed to the outbound carrier that it still holds unsent:
    /// the adapter's unsent count, summed over the lanes; `None` where the
    /// adapter reports none. It is the carrier's part of `Q_p` only: the
    /// bytes of write calls in progress are not reported separately.
    pub queued_bytes: Option<u64>,
    /// `queued_bytes` / `R_p` (estimate); `None` when either is.
    pub queue_delay: Option<Duration>,
    /// The outbound pipe's carrier takes bytes now.
    pub writable: bool,
    /// The outbound pipe's tier is saturated.
    pub saturated: bool,
    /// Bytes sent and not acknowledged; needs acknowledgements.
    pub bytes_in_flight: Option<u64>,
    /// Bytes sent (the outbound position).
    pub bytes_sent: u64,
    /// Bytes received (the inbound position).
    pub bytes_received: u64,
    /// Bytes acknowledged (the acknowledged outbound position); needs
    /// acknowledgements.
    pub bytes_acked: Option<u64>,
    /// Records sent and received.
    pub records_sent: u64,
    /// Records received.
    pub records_received: u64,
    /// Stream bytes re-sent elsewhere after this pipe failed or became
    /// suspect.
    pub bytes_reinjected: u64,
    /// The outbound bytes the pipe had sent and that were not acknowledged
    /// when it failed (`bytes_sent` - `bytes_acked` then, over all lanes):
    /// carrier bytes with their framing, which reinjection sends again
    /// elsewhere, unlike `bytes_reinjected`, the stream payload sent again;
    /// 0 before a failure; needs acknowledgements. zmux loses no record on
    /// a live pipe.
    pub bytes_lost: Option<u64>,
    /// An estimate of `bytes_lost` in records: `bytes_lost` x
    /// `records_sent` / `bytes_sent`, rounded up.
    pub records_lost: Option<u64>,
    /// The cached statistics of an identified outbound connection, once available.
    pub carrier_sample: Option<CarrierSample>,
    /// Latest usable native loss interval, shared by the connection's pipes.
    pub carrier_loss: Option<CarrierLoss>,
    /// Duplicate stream bytes received on the inbound pipe.
    pub bytes_duplicate_received: u64,
    /// Opportunistic copies sent on the outbound pipe.
    pub bytes_opportunistic: u64,
    /// Redundant copies sent on the outbound pipe.
    pub bytes_redundant: u64,
    /// `PIPE_PING` frames sent, and answered by an acknowledgement.
    pub pings_sent: u64,
    /// `PIPE_PING` frames answered.
    pub pings_answered: u64,
    /// Gauge: time since the outbound pipe's acknowledged position last advanced.
    pub since_last_ack: Option<Duration>,
    /// Gauge: time since the inbound pipe last completed a record.
    pub since_last_receive: Option<Duration>,
    /// Gauge: time since a record carrying a traffic frame (STREAM, `RESET_STREAM`,
    /// `RESET_STREAM_AT`, `STOP_SENDING` or DATAGRAM) was last sent or
    /// received on the pipe, or since it was attached when none was;
    /// probes, acknowledgements, other control frames and padding do not
    /// count. `None` while neither direction is live.
    pub since_last_traffic: Option<Duration>,
    /// Gauges: the lanes of the outbound and of the inbound direction, lane 0
    /// included.
    pub lanes_out: u64,
    /// See `lanes_out`.
    pub lanes_in: u64,
    /// Lanes of the outbound direction refused.
    pub lanes_refused: u64,
    /// The positions of each lane, for a pipe with lanes (empty without:
    /// lane 0 is then the pipe, `bytes_sent`, `bytes_acked` and
    /// `bytes_received`).
    pub lanes: Vec<LaneStats>,
}

/// The positions of one lane of a pipe, in each
/// direction that has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LaneStats {
    /// The lane.
    pub lane: crate::proto::session::Lane,
    /// Bytes written on the outbound lane, its first record included.
    pub position_sent: Option<u64>,
    /// The position the peer acknowledged on it, if acknowledgements are in use.
    pub position_acked: Option<u64>,
    /// The position of the inbound lane.
    pub position_received: Option<u64>,
}

/// Where a pipe's RTT estimates come from: the first
/// available of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RttSource {
    /// `PIPE_ACK` samples: multipath sessions, and single-pipe sessions
    /// between zmux endpoints (pipe acknowledgement).
    Ack,
    /// The carrier's own estimate (`TCP_INFO`), for adapters that report
    /// it.
    Kernel,
    /// `QX_PING` requests and responses, with the early credit-loop RTT
    /// samples: every session, plain QMux peers included.
    Ping,
}

/// A `PIPE_STATUS` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PipeRequest {
    /// The requested priority.
    pub priority: u64,
    /// Standby requested.
    pub standby: bool,
}

/// A pipe's RTT estimates as [`PipeStats`] reports them.
#[derive(Debug, Clone, Copy, Default)]
pub(in crate::proto::session) struct RttView {
    pub(in crate::proto::session) source: Option<RttSource>,
    pub(in crate::proto::session) srtt: Option<Duration>,
    pub(in crate::proto::session) rttvar: Option<Duration>,
    pub(in crate::proto::session) min: Option<Duration>,
    pub(in crate::proto::session) latest: Option<Duration>,
    /// When `latest` was taken, on the session clock.
    pub(in crate::proto::session) latest_at: Option<Instant>,
}

/// A local join not sent yet ([`OutState::Deferred`]).
#[derive(Debug)]
pub(crate) struct Deferred {
    id: u64,
}

/// An attachment's identifier and its directions' states.
type PipeStates = (u64, Option<OutboundState>, Option<InboundState>);

/// Session-wide multipath state: the identifiers, keys and joins of this
/// module, and the parts the other modules of the path layer keep, each
/// behind its own operations.
#[derive(Debug)]
pub(crate) struct Mp {
    /// Proved output since Join observation began, until a shaper takes it over.
    pub(in crate::proto::session) join_wire:
        Option<std::collections::BTreeMap<u64, crate::proto::session::shape::JoinWire>>,
    pub(in crate::proto::session) counters: super::MultipathCounters,
    #[cfg(all(feature = "blocking", not(loom)))]
    redial_attempts: u64,
    pub(in crate::proto::session) replica_burst: u64,
    pub(in crate::proto::session) replica_budget: Option<Box<super::redundancy::ReplicaBudget>>,
    /// Why the last pipe that failed did (`SessionError::PipesLost` and
    /// `ResumeTimeout` report it).
    pub(in crate::proto::session) last_failure: Option<PipeFailure>,
    /// How often an outbound pipe became suspect, a DRAINING one included
    /// (whose public state stays DRAINING): for tests.
    pub(in crate::proto::session) suspects: u64,
    pub(in crate::proto::session) health_seq: u64,
    /// The pipe states a pass of the multipath timers started with
    /// ([`SessionCore::mp_timeout`]), kept for its next pass.
    pass_states: Option<Box<[PipeStates]>>,
    pub(in crate::proto::session) keys: JoinKeys,
    pub(in crate::proto::session) epochs: Epochs,
    pub(in crate::proto::session) peer_locator: Locator,
    /// The peer's Suites and Groups as received.
    peer_crypto: SessionCrypto,
    /// The handshakes of local joins, until Proven or failed.
    pub(in crate::proto::session) local_joins: Vec<LocalJoin>,
    resume: bool,
    /// The peer's `zmux_max_ack_delay` (bounds our RTT adjustment).
    peer_mad: Duration,
    /// The local role's parity bit.
    parity: u64,
    /// Our next pipe ID.
    next_id: u64,
    /// The replay window over the peer's pipe IDs.
    replay: ReplayWindow,
    pub(super) join_control: Option<Box<JoinControl>>,
    /// Our joins refused with `ZMUX_PIPE_RESOURCE_LIMIT` in a row, and until
    /// when the next join waits.
    refusals: u32,
    join_backoff: Option<Instant>,
    /// Our joins not sent yet, oldest first, and whether they are being
    /// released.
    deferred: Vec<Deferred>,
    releasing: bool,
    seq: u64,
    pings: crate::proto::session::pipes::RateLimiter<8>,
    pub(in crate::proto::session) ping_recheck: Option<Instant>,
    /// Retained, unacknowledged stream bytes.
    retained: u64,
    pub(in crate::proto::session) preamble_in_flight: u64,
    /// The running aggregates of the scheduled stream directions, brought
    /// up to date on read (`SessionCore::ledger`).
    ledger: std::cell::RefCell<crate::proto::session::ledger::Ledger>,
    /// When detection by acknowledgement resumed (an inbound pipe exists
    /// again), and whether one is live.
    detect_from: Instant,
    inbound_live: bool,
    /// The last interval without a live inbound pipe (start, end once one
    /// is live again): bytes sent in it give no samples.
    no_inbound: Option<(Instant, Option<Instant>)>,
    /// The session is busy until this time: the last traffic frame, or
    /// establishment, plus the busy window.
    busy_until: Instant,
    /// `PIPE_ACK` generation (`ack.rs`).
    acks: crate::proto::session::ack::AckState,
    /// What the batch being written logs (`output.rs`).
    batch: crate::proto::session::output::BatchLog,
    /// Custom-policy decisions (`sched.rs`).
    picks: crate::proto::session::sched::Picks,
    /// The chunk of the session's round-robin being filled: its pipe and
    /// bytes so far (`sched.rs`).
    pub(in crate::proto::session) rr_fill: (u64, u64),
    /// The judgements of the `affinity` bindings (`binding.rs`).
    bindings: crate::proto::session::binding::Bindings,
    /// The pipe views, tier waits and probation histories (`tier.rs`).
    tiers: crate::proto::session::tier::Tiers,
    /// The opportunistic copies outstanding (`opp.rs`).
    repairs: crate::proto::session::opp::Repairs,
    /// The SUSPENDED state (`resume.rs`).
    suspension: crate::proto::session::resume::Suspension,
    /// Counts the changes of the session's pipes (state, hold, attachment)
    /// that a delivery window must not span.
    pub(in crate::proto::session) topology: u64,
}

/// Rare Join and provenance state, shared across attachments.
#[derive(Debug, Default)]
pub(super) struct JoinControl {
    pub(super) pending: super::join::PendingPeers,
    pub(super) peer_sources: std::collections::HashMap<u64, super::CarrierHalfSources>,
    physical_failures: super::health::PhysicalFailures,
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    rotation: std::collections::HashMap<crate::MemberId, MemberRotation>,
    pub(super) receive: std::collections::HashMap<PipeId, crate::PathPreference>,
    pub(super) receive_changed: bool,
    /// Only accessible during the core commit that applies the report.
    applying_failure: Option<Arc<super::CarrierFailureEvent>>,
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[derive(Debug, Default)]
struct MemberRotation {
    send_limit: Option<u64>,
    receive_limit: Option<u64>,
    sent: u64,
    received: u64,
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl MemberRotation {
    fn due(&self) -> bool {
        self.send_limit.is_some_and(|limit| self.sent >= limit)
            || self
                .receive_limit
                .is_some_and(|limit| self.received >= limit)
    }
}

impl JoinControl {
    pub(super) fn idle(&self) -> bool {
        let idle = self.pending.is_empty()
            && self.peer_sources.is_empty()
            && self.physical_failures.0.is_empty();
        let idle = idle && self.receive.is_empty() && !self.receive_changed;
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        let idle = idle && self.rotation.is_empty();
        idle
    }
}

/// The replay window over the pipe IDs of the peer's parity, counted in
/// pipe numbers of that parity (ID >> 1): h, the highest verified join,
/// and the bits set within [h - W, h + W]. For a responder peer without a
/// verified join the window is its first W IDs.
#[derive(Debug)]
pub(crate) struct ReplayWindow {
    high: Option<u64>,
    width: u64,
    /// The bits from pipe number `64 x base` on, one word per 64 numbers,
    /// covering the window (2W + 1 bits at most, allocated once).
    base: u64,
    bits: Vec<u64>,
}

impl ReplayWindow {
    /// `bootstrap`: the peer is the initiator, whose attachment 0 (the
    /// bootstrap pair) sets h = 0 and its bit.
    pub(crate) fn new(width: u64, bootstrap: bool) -> Self {
        let width = width.max(1);
        let mut w = Self {
            high: None,
            width,
            base: 0,
            // Grown as the window fills (`set`): the configured width is
            // no allocation up front.
            bits: Vec::new(),
        };
        if bootstrap {
            w.raise(0);
            w.set(0);
        }
        w
    }

    /// The lowest pipe number in the window; below it IDs are stale.
    pub(crate) fn low(&self) -> u64 {
        self.high.map_or(0, |h| h.saturating_sub(self.width))
    }

    /// The highest pipe number in the window.
    fn top(&self) -> u64 {
        self.high
            .map_or(self.width - 1, |h| h.saturating_add(self.width))
    }

    /// Within the window.
    pub(crate) fn within(&self, n: u64) -> bool {
        (self.low()..=self.top()).contains(&n)
    }

    /// The word and bit of a pipe number at or above the base.
    fn place(&self, n: u64) -> (usize, u64) {
        (crate::util::usize_sat(n / 64 - self.base), 1 << (n % 64))
    }

    /// Without attachment state, an ID whose bit is set or that is stale
    /// is retired.
    pub(crate) fn retired(&self, n: u64) -> bool {
        if n < self.low() {
            return true;
        }
        let (i, bit) = self.place(n);
        self.bits.get(i).is_some_and(|w| w & bit != 0)
    }

    /// Sets a bit (a no-op outside the window: a stale ID is retired
    /// anyway).
    pub(crate) fn set(&mut self, n: u64) {
        if !self.within(n) {
            return;
        }
        let (i, bit) = self.place(n);
        if self.bits.len() <= i {
            self.bits.resize(i + 1, 0);
        }
        self.bits[i] |= bit;
    }

    /// A verified join raises h; bits below the window are dropped.
    pub(crate) fn raise(&mut self, n: u64) {
        if self.high.is_some_and(|h| h >= n) {
            return;
        }
        self.high = Some(n);
        let base = self.low() / 64;
        let gone = usize::try_from(base - self.base).unwrap_or(usize::MAX);
        self.bits.drain(..gone.min(self.bits.len()));
        self.base = base;
    }
}

impl Mp {
    /// Ends the handshake of a local join (proven, declined, failed or
    /// dropped): nothing of it is needed after, a rejoin being a new join
    /// with its own. With none left the list's storage goes too.
    pub(in crate::proto::session) fn end_local_join(&mut self, id: u64) {
        self.local_joins.retain(|j| j.id != id);
        if self.local_joins.is_empty() {
            self.local_joins = Vec::new();
        }
    }

    /// A deferred join went or was dropped; with none left the list's
    /// storage goes too.
    fn end_deferred(&mut self, id: u64) {
        self.deferred.retain(|d| d.id != id);
        if self.deferred.is_empty() {
            self.deferred = Vec::new();
        }
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fn control_bytes(&self) -> usize {
        self.join_control.as_deref().map_or(0, size_of_val)
    }

    /// Heap bytes the multipath state holds besides the attachments.
    pub(crate) fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.batch.heap_bytes()
            + self.acks.heap_bytes()
            + self.ledger.borrow().amounts_heap_bytes()
            + self.bindings.heap_bytes()
            + self.repairs.heap_bytes()
            + self
                .replica_budget
                .as_ref()
                .map_or(0, |b| size_of_val(&**b))
    }

    /// The session is closing: no more pipe-layer state changes matter.
    pub(crate) fn closing(&mut self, _now: Instant) {
        self.acks.closing();
        self.suspension.closing();
    }

    pub(crate) fn is_local(&self, id: u64) -> bool {
        id & 1 == self.parity
    }

    /// Resume is in use.
    #[inline]
    pub(crate) fn resume(&self) -> bool {
        self.resume
    }

    /// Since when missing acknowledgements tell something about a pipe.
    #[inline]
    pub(crate) fn detect_from(&self) -> Instant {
        self.detect_from
    }

    /// The peer's `zmux_max_ack_delay`.
    #[inline]
    pub(crate) fn peer_mad(&self) -> Duration {
        self.peer_mad
    }

    // ---- retained stream data --------------------------

    /// Retained, unacknowledged stream bytes.
    #[inline]
    pub(crate) fn retained(&self) -> u64 {
        self.retained
    }

    pub(in crate::proto::session) fn change_flight(
        &mut self,
        before: (u64, u64),
        after: (u64, u64),
    ) {
        self.retained = self.retained - before.0 + after.0;
        self.preamble_in_flight =
            self.preamble_in_flight - (before.0 - before.1) + (after.0 - after.1);
    }

    // ---- the PIPE_PING limit --------------------------------------------------------

    /// `PIPE_PING` frames the limit lets go at `now`.
    #[inline]
    pub(crate) fn ping_slots(&self, now: Instant) -> usize {
        self.pings.available(now)
    }

    /// The `PIPE_PING` limit, for the replay fixtures' scripted controls.
    #[cfg(all(
        feature = "test-hooks",
        any(feature = "tokio", feature = "blocking"),
        not(loom)
    ))]
    pub(crate) fn fixture_pings(&mut self) -> &mut crate::proto::session::pipes::RateLimiter<8> {
        &mut self.pings
    }

    /// A `PIPE_PING` was written at `now`.
    pub(crate) fn ping_sent(&mut self, now: Instant) {
        self.pings.record(now);
    }

    // ---- inbound pipes and acknowledgement detection --------------------------------

    /// The last interval without a live inbound pipe: its start, and its
    /// end once one is live again.
    #[inline]
    pub(crate) fn no_inbound(&self) -> Option<(Instant, Option<Instant>)> {
        self.no_inbound
    }

    /// An inbound pipe is live (`true`) or none is: detection by
    /// acknowledgement resumes, with `t_ref` reset, or the interval without
    /// one starts.
    fn inbound(&mut self, live: bool, now: Instant) {
        if live && !self.inbound_live {
            self.detect_from = now;
            if let Some((_, end)) = &mut self.no_inbound {
                *end = Some(now);
            }
        } else if !live && self.inbound_live {
            self.no_inbound = Some((now, None));
        }
        self.inbound_live = live;
    }

    /// The session resumed: an inbound pipe is live again (the interval
    /// without one ends, through the one writer of the inbound state), and
    /// detection by acknowledgement starts over.
    pub(crate) fn resumed(&mut self, now: Instant) {
        self.inbound(true, now);
        self.detect_from = now;
    }

    // ---- the parts of the other modules --------------------------------------------

    /// The running aggregates of the scheduled stream directions.
    #[inline]
    pub(crate) fn ledger(&self) -> &std::cell::RefCell<crate::proto::session::ledger::Ledger> {
        &self.ledger
    }

    #[inline]
    pub(crate) fn acks(&self) -> &crate::proto::session::ack::AckState {
        &self.acks
    }

    #[inline]
    pub(crate) fn acks_mut(&mut self) -> &mut crate::proto::session::ack::AckState {
        &mut self.acks
    }

    #[inline]
    pub(crate) fn batch(&self) -> &crate::proto::session::output::BatchLog {
        &self.batch
    }

    #[inline]
    pub(crate) fn batch_mut(&mut self) -> &mut crate::proto::session::output::BatchLog {
        &mut self.batch
    }

    #[inline]
    pub(crate) fn picks(&self) -> &crate::proto::session::sched::Picks {
        &self.picks
    }

    #[inline]
    pub(crate) fn picks_mut(&mut self) -> &mut crate::proto::session::sched::Picks {
        &mut self.picks
    }

    #[inline]
    pub(crate) fn bindings(&self) -> &crate::proto::session::binding::Bindings {
        &self.bindings
    }

    #[inline]
    pub(crate) fn bindings_mut(&mut self) -> &mut crate::proto::session::binding::Bindings {
        &mut self.bindings
    }

    #[inline]
    pub(crate) fn tiers(&self) -> &crate::proto::session::tier::Tiers {
        &self.tiers
    }

    #[inline]
    pub(crate) fn tiers_mut(&mut self) -> &mut crate::proto::session::tier::Tiers {
        &mut self.tiers
    }

    /// What accounting a batch changes.
    pub(super) fn batch_parts(
        &mut self,
    ) -> (
        &mut crate::proto::session::output::BatchLog,
        &mut super::binding::Bindings,
        &mut super::opp::Repairs,
    ) {
        (&mut self.batch, &mut self.bindings, &mut self.repairs)
    }

    #[inline]
    pub(crate) fn repairs(&self) -> &crate::proto::session::opp::Repairs {
        &self.repairs
    }

    #[inline]
    pub(crate) fn repairs_mut(&mut self) -> &mut crate::proto::session::opp::Repairs {
        &mut self.repairs
    }

    #[inline]
    pub(crate) fn suspension(&self) -> &crate::proto::session::resume::Suspension {
        &self.suspension
    }

    #[inline]
    pub(crate) fn suspension_mut(&mut self) -> &mut crate::proto::session::resume::Suspension {
        &mut self.suspension
    }
}

fn sequenced_datagram_replica_burst(local_cap: u64, peer_cap: u64) -> u64 {
    use crate::proto::frame::DatagramPrefix;
    use crate::proto::params::ZMUX_MAX_RECORD_SIZE;
    use crate::proto::payload::Flow;

    let frame = if local_cap == 0 {
        ZMUX_MAX_RECORD_SIZE
    } else {
        local_cap
    };
    let frame = if peer_cap == 0 {
        frame
    } else {
        frame.min(peer_cap)
    };
    let prefix = DatagramPrefix::Sequenced {
        sequence: 0,
        flow: Flow::Session,
    };
    frame.saturating_sub(1 + prefix.encoded_len() as u64)
}

impl SessionCore {
    // ---- setup ------------------------------------------------------------------

    /// Checks both endpoints' Secret Flags when both sent `zmux_multipath`
    /// in the family, before any feature is enabled:
    /// flags that differ, or no common source on a first pipe that is a
    /// secure carrier, are a `TRANSPORT_PARAMETER_ERROR`; no common source
    /// on another carrier leaves multipath out of use.
    pub(in crate::proto::session) fn check_secret_flags(
        &self,
        local: &TransportParameters,
        peer: &TransportParameters,
    ) -> Result<(), Error> {
        if !local.zmux_family || !peer.zmux_family {
            return Ok(());
        }
        let (Some(l), Some(p)) = (&local.zmux_multipath, &peer.zmux_multipath) else {
            return Ok(());
        };
        match keys::select_secret_source(l.secret_flags, p.secret_flags) {
            keys::SecretFlags::Selected(_) => Ok(()),
            keys::SecretFlags::NoSource if self.first_pipe_mode.is_none() => Ok(()),
            keys::SecretFlags::NoSource | keys::SecretFlags::Differ => Err(Error::new(
                T::TRANSPORT_PARAMETER_ERROR,
                0,
                "Secret Flags that do not select one source",
            )),
        }
    }

    /// Multipath is in use: derive the keys and limits.
    pub(in crate::proto::session) fn mp_setup(
        &mut self,
        local: &TransportParameters,
        peer: &TransportParameters,
        now: Instant,
    ) {
        debug_assert!(self.features.multipath);
        let (Some(l), Some(p)) = (&local.zmux_multipath, &peer.zmux_multipath) else {
            return;
        };
        // Settled before the features ([`Self::check_secret_flags`]).
        let keys::SecretFlags::Selected(source) =
            keys::select_secret_source(l.secret_flags, p.secret_flags)
        else {
            return;
        };
        let initiator = self.role == Role::Client;
        let (i_nonce, r_nonce) = if initiator {
            (l.session_nonce, p.session_nonce)
        } else {
            (p.session_nonce, l.session_nonce)
        };
        // Passed by the host before the bytes with these parameters: the
        // carrier's handshake completed.
        let value = self.exporter.as_deref_mut().and_then(Option::take);
        let exporter = if source.exporter {
            let Some(v) = value else {
                self.protocol_error(
                    Error::new(
                        T::INTERNAL_ERROR,
                        0,
                        "exporter: the carrier's handshake gave none",
                    ),
                    now,
                );
                return;
            };
            v
        } else {
            if let Some(mut v) = value {
                v.fill(0);
            }
            Vec::new()
        };
        // Each end's own set as locally configured, the peer's as received: a change on
        // the path makes every join fail.
        let own = self.config.security.session_crypto.clone();
        let theirs = peer.zmux_session_crypto.clone().unwrap_or(SessionCrypto {
            suites: Vec::new(),
            groups: Vec::new(),
        });
        let usable: Vec<&'static Suite> = SessionCrypto::usable(&own.suites, &theirs.suites)
            .into_iter()
            .filter_map(Suite::from_value)
            .collect();
        let groups: Vec<&'static Group> = SessionCrypto::usable(&own.groups, &theirs.groups)
            .into_iter()
            .filter_map(Group::from_value)
            .collect();
        let encoded = if initiator {
            session_crypto(&own, &theirs)
        } else {
            session_crypto(&theirs, &own)
        };
        let Ok(encoded) = encoded else {
            self.protocol_error(
                Error::new(T::TRANSPORT_PARAMETER_ERROR, 0, "zmux_session_crypto"),
                now,
            );
            return;
        };
        let mut keys = JoinKeys::Pending {
            i_nonce,
            r_nonce,
            exporter,
            psk: source.psk,
            session_crypto: encoded,
            usable,
            groups,
        };
        keys.advance(
            self.config.multipath.pipe_auth.psk.as_deref(),
            self.end_to_end_known(),
        );
        let resume = self.features.resume;
        let local_grace = local.zmux_resume.map(Duration::from_millis);
        let local_grace = if self.config.replay_parameters().is_some() {
            local_grace
        } else {
            self.config.multipath.resume_timeout
        };
        let grace = [local_grace, peer.zmux_resume.map(Duration::from_millis)]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or_default();
        let local_mad = Duration::from_millis(self.local_tp().max_ack_delay());
        let threshold = self.local_tp().ack_threshold();
        let mp = Mp {
            join_wire: None,
            counters: super::MultipathCounters::default(),
            #[cfg(all(feature = "blocking", not(loom)))]
            redial_attempts: 0,
            replica_burst: sequenced_datagram_replica_burst(
                self.local_tp().max_datagram_frame_size(),
                self.peer_tp
                    .as_ref()
                    .map_or(0, super::tp::TpValues::max_datagram_frame_size),
            ),
            replica_budget: None,
            pass_states: None,
            last_failure: None,
            suspects: 0,
            health_seq: 0,
            keys,
            epochs: Epochs::new(
                self.local_locator(),
                p.locator.clone(),
                self.locator_instance,
                now,
            ),
            peer_crypto: theirs,
            local_joins: Vec::new(),
            peer_locator: p.locator.clone(),
            resume,
            peer_mad: Duration::from_millis(
                peer.zmux_max_ack_delay
                    .unwrap_or(crate::proto::params::DEFAULT_MAX_ACK_DELAY_MS),
            ),
            parity: u64::from(!initiator),
            next_id: if initiator { 2 } else { 1 },
            // The bootstrap pair is the initiator's attachment 0.
            replay: ReplayWindow::new(self.replay_width(), !initiator),
            join_control: None,
            refusals: 0,
            join_backoff: None,
            deferred: Vec::new(),
            releasing: false,
            seq: 1,
            pings: crate::proto::session::pipes::RateLimiter::default(),
            ping_recheck: None,
            retained: 0,
            preamble_in_flight: 0,
            ledger: std::cell::RefCell::default(),
            detect_from: now,
            inbound_live: true,
            no_inbound: None,
            acks: crate::proto::session::ack::AckState::new(local_mad, threshold),
            batch: crate::proto::session::output::BatchLog::default(),
            picks: crate::proto::session::sched::Picks::default(),
            rr_fill: (0, 0),
            bindings: crate::proto::session::binding::Bindings::default(),
            tiers: crate::proto::session::tier::Tiers::default(),
            repairs: crate::proto::session::opp::Repairs::default(),
            suspension: crate::proto::session::resume::Suspension::new(grace),
            topology: 0,
            busy_until: now + BUSY_WINDOW,
        };
        self.mp = Some(Box::new(mp));
        // Every stream counts in the ledger from now on.
        self.streams.track();
        let detection = self.detection(0, self.att(0).and_then(Attachment::options));
        if let Some(a) = self.atts.first_mut()
            && a.id() == 0
        {
            a.start_multipath(initiator, detection, now);
        }
        // Positions count the bootstrap records sent so far; they were sent
        // before multipath was in use, so they elicit no stall (detection
        // starts at establishment).
    }

    pub(in crate::proto::session) fn mp(&self) -> &Mp {
        self.mp.as_deref().expect("multipath in use")
    }

    pub(in crate::proto::session) fn mp_mut(&mut self) -> &mut Mp {
        self.mp.as_deref_mut().expect("multipath in use")
    }

    #[cfg(all(feature = "blocking", not(loom)))]
    pub(crate) fn next_redial_attempt(&mut self) -> u64 {
        let counter = &mut self.mp_mut().redial_attempts;
        *counter = counter.checked_add(1).expect("redial ID exhausted");
        *counter
    }

    /// Sets the locator of the multipath parameter this endpoint sends
    /// in place of the configured one: a listener gives each of its
    /// sessions its own. Only before the parameters were sent; `Err`
    /// for a locator above 255 bytes.
    pub fn set_locator(&mut self, locator: &[u8]) -> Result<(), InvalidConfig> {
        let l = Locator::new(locator).ok_or(InvalidConfig::new("locator", "above 255 bytes"))?;
        if let Some(mp) = self.local.multipath.as_mut()
            && self.state == State::Establishing
        {
            mp.locator = l;
        }
        Ok(())
    }

    /// Whether multipath is in use.
    pub fn is_multipath(&self) -> bool {
        self.mp.is_some()
    }

    /// Whether multipath is in use, and why not.
    pub fn multipath(&self) -> Multipath {
        let Some(peer) = &self.peer_tp else {
            return Multipath::Off;
        };
        if self.local_tp().multipath.is_none() {
            Multipath::Off
        } else if peer.multipath.is_none() {
            Multipath::PeerDeclined
        } else if self.mp.is_some() {
            Multipath::InUse
        } else {
            Multipath::JoinSecurityUnavailable
        }
    }

    /// Announces an exporter on the bootstrap carrier(s) for `PipeAuth::exporter`: of the innermost
    /// end-to-end handshake of pipe 0, today the TLS 1.3 handshake that carries it and terminates
    /// at the peer (its TLS connection, or the QUIC connection whose stream it is). Call before the
    /// parameters are sent: a session without one does not offer E (a stream of a multiplexed
    /// session never has one). The value follows with [`Self::set_bootstrap_exporter_value`].
    pub fn announce_bootstrap_exporter(&mut self) {
        self.exporter.get_or_insert_default();
    }

    /// The value of `EXPORTER-zmux-session` of the announced exporter
    /// ([`CarrierExporter::session_value`](crate::proto::exporter::CarrierExporter::session_value)).
    /// The host reads it outside any lock around the core, since the
    /// carrier's exporter is the host's code, once its reader has the
    /// carrier's first bytes, which carry the peer's parameters so that the
    /// carrier's handshake completed, and passes it before those bytes. A
    /// negotiation that selects E without a value is an internal error.
    pub fn set_bootstrap_exporter_value(&mut self, value: Vec<u8>) {
        *self.exporter.get_or_insert_default().as_mut() = Some(value);
    }

    /// Overwrites what is held of the exporter: the session is closing.
    pub(in crate::proto::session) fn wipe_exporter(&mut self) {
        if let Some(v) = self.exporter.as_deref_mut().and_then(Option::take).as_mut() {
            v.fill(0);
        }
        if let Some(mp) = self.mp.as_deref_mut() {
            mp.keys.wipe();
        }
    }

    /// E names a secret source this endpoint can provide: without the
    /// bootstrap exporter it is not offered, so that no session secret is
    /// ever derived from the public nonces alone. With no other source
    /// left, multipath is not in use.
    pub(in crate::proto::session) fn offer_exporter_only_with_one(&mut self) {
        if self.exporter.is_none()
            && let Some(mp) = self.local.multipath.as_mut()
        {
            mp.secret_flags &= !keys::secret_flags::EXPORTER;
        }
    }

    /// The Session Locator the peer must put in a Hello to reach this
    /// session (empty when it accepts no joins).
    pub fn local_locator(&self) -> &[u8] {
        self.local
            .multipath
            .as_ref()
            .map_or(&[], |m| m.locator.as_bytes())
    }

    /// Whether this endpoint can join the session: multipath is in use and
    /// the peer announced a Session Locator.
    pub fn can_rejoin(&self) -> bool {
        self.mp
            .as_deref()
            .is_some_and(|m| !m.peer_locator.as_bytes().is_empty())
    }

    // ---- pipe IDs -------------------------------------------------------------------

    fn replay_width(&self) -> u64 {
        self.config.initial_capacity().replay_width()
    }

    /// Whether an ID names a retired attachment: our own parity, taken and
    /// without state; the peer's, without attachment state and with its
    /// bit set or stale in the replay window.
    pub(in crate::proto::session) fn is_retired(&self, id: u64) -> bool {
        if self.att(id).is_some_and(|a| !a.unattached()) {
            return false;
        }
        let mp = self.mp();
        if mp.is_local(id) {
            self.local_id_taken(id)
        } else {
            mp.replay.retired(id >> 1) || self.att(id).is_some()
        }
    }

    /// Whether an authenticated peer Join claimed this identifier.
    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fn fixture_peer_join_claimed(&self, id: PipeId) -> bool {
        self.mp.is_some() && (self.att(id.0).is_some() || self.is_retired(id.0))
    }

    /// Whether a pipe ID of the local parity was taken by a local join;
    /// the bootstrap pair is the initiator's attachment 0. A frame naming
    /// one that was not is a `PROTOCOL_VIOLATION`.
    pub(in crate::proto::session) fn local_id_taken(&self, id: u64) -> bool {
        let mp = self.mp();
        // A deferred join's ID is not taken until its Hello
        // goes: the peer cannot know it.
        (id < mp.next_id || (id == 0 && mp.parity == 0))
            && !self.att(id).is_some_and(Attachment::deferred)
    }

    /// Records a peer-parity ID as used: its bit is set, and a verified
    /// join raises h. When the window slides, used IDs that fall below it
    /// lose their pending `PIPE_ABANDON`.
    pub(in crate::proto::session) fn use_peer_id(&mut self, id: u64, verified_join: bool) {
        let mp = self.mp_mut();
        if verified_join {
            mp.replay.raise(id >> 1);
        }
        mp.replay.set(id >> 1);
        let low = mp.replay.low();
        self.atts.forget_unattached_below(low);
        self.views_changed();
    }

    /// The effective cap of unretired attachments per joiner.
    pub(in crate::proto::session) fn cap(&self) -> usize {
        self.config.multipath.limits().envelope()
    }

    fn join_cap(&self, local: bool) -> usize {
        let cap = self.cap();
        if local {
            cap
        } else {
            configured!(None::<usize>, self.config.test_hooks.pipe_cap)
                .map_or(cap, |test| test.min(cap))
        }
    }

    /// Unretired attachments joined by the peer (or by us).
    pub(in crate::proto::session) fn unretired(&self, local: bool) -> usize {
        self.atts
            .iter()
            .filter(|a| a.joiner_local() == local && !a.unattached() && !a.deferred())
            .count()
    }

    /// Makes room for a join under the cap of unretired attachments.
    /// Outside suspension there is room only below the cap. While
    /// SUSPENDED, a join that provides a direction the endpoint lacks
    /// displaces one attachment of the same joiner: the oldest failed one
    /// whose own `PIPE_ABANDON` was acknowledged, else the oldest failed one
    /// whose own `PIPE_ABANDON` was not (dropping it), else the live one with
    /// the oldest last progress, failed without `PIPE_ABANDON`; each is
    /// retired locally at once. Its `PIPE_ABANDON` goes with its state: one
    /// still queued is never written, and one in flight is not sent again
    /// when lost (its loss finds no attachment).
    pub(in crate::proto::session) fn room_predicted(
        &self,
        local: bool,
        inbound: bool,
        outbound: bool,
    ) -> bool {
        let cap = self.join_cap(local);
        if self.unretired(local) < cap {
            return true;
        }
        self.state == State::Suspended
            && (inbound && !self.atts.any_in_serving() || outbound && !self.atts.any_out_serving())
            && self.displaceable(local)
    }

    /// Makes room at the check that holds (Confirmed, or a local join).
    pub(in crate::proto::session) fn room_for_join(
        &mut self,
        local: bool,
        inbound: bool,
        outbound: bool,
        now: Instant,
    ) -> bool {
        let cap = self.join_cap(local);
        if self.unretired(local) < cap {
            return true;
        }
        if self.state != State::Suspended {
            return false;
        }
        // `inbound`/`outbound` are the directions the join gives us.
        let lacks_in = !self.atts.any_in_serving();
        let lacks_out = !self.atts.any_out_serving();
        if !(inbound && lacks_in || outbound && lacks_out) {
            return false;
        }
        let pick = self
            .atts
            .iter()
            .enumerate()
            .filter(|(_, a)| a.displaceable(local))
            .min_by_key(|(_, a)| {
                displacement_rank(a.failed(), a.abandon_acked(), a.seq(), a.last_progress())
            })
            .map(|(i, _)| i);
        let Some(i) = pick else {
            return false;
        };
        if self.atts.at(i).failed() {
            self.retire_at_index(i, now);
        } else {
            let id = self.atts.at(i).id();
            self.fail_attachment(id, PipeFailure::Aborted, now);
            let Some(i) = self.att_index(id) else {
                return true;
            };
            // Retired at once: no PIPE_ABANDON.
            self.atts.at_mut(i).drop_abandon();
            self.retire_at_index(i, now);
        }
        self.unretired(local) < cap
    }

    // ---- joining (joiner side) --------------------------------------------------

    /// The framing of a pipe's carrier, before the pipe read or wrote a record.
    pub fn set_pipe_framing(
        &mut self,
        id: PipeId,
        inbound: Option<Framing>,
        outbound: Option<Framing>,
        now: Instant,
    ) {
        let max = self.local_tp().max_record_size();
        if let (Some(f), Some(p)) = (inbound, self.inp_mut(id.0)) {
            p.set_framing(f, max, now);
        }
        if let (Some(f), Some(p)) = (outbound, self.out_mut(id.0)) {
            p.set_framing(f);
        }
    }

    /// Adds a pipe that the local endpoint joins: `inbound`/`outbound` name the carrier's
    /// directions, `mode` its record mode, and `binding` the carrier's Binding exactly when
    /// Bound. Each call takes a fresh pipe ID. While the endpoint is at its cap of
    /// unretired attachments of its own, or after a refusal until the join backoff has
    /// elapsed, the join is deferred ([`SessionCore::join_deferred`]);
    /// [`SessionCore::join_hello`] writes its Hello once allowed.
    pub fn add_pipe(
        &mut self,
        inbound: Option<Framing>,
        outbound: Option<Framing>,
        opts: &PipeOptions,
        mode: RecordMode,
        binding: Option<&[u8]>,
        now: Instant,
    ) -> Result<PipeId, PipeError> {
        let deadline = self
            .join_clock(now)
            .checked_add(self.config.join_wait())
            .map(JoinDeadline::Protocol);
        self.add_pipe_with_deadline((inbound, outbound), opts, mode, binding, deadline)
    }

    /// The join deadline and failure checks use the core's monotonic clock.
    pub(crate) fn join_clock(&mut self, now: Instant) -> Instant {
        self.tick(now);
        self.now
    }

    pub(crate) fn add_pipe_with_deadline(
        &mut self,
        (inbound, outbound): (Option<Framing>, Option<Framing>),
        opts: &PipeOptions,
        mode: RecordMode,
        binding: Option<&[u8]>,
        deadline: Option<JoinDeadline>,
    ) -> Result<PipeId, PipeError> {
        opts.validate()?;
        let now = self.now;
        if let Some(e) = self.lost() {
            return Err(PipeError::SessionLost(e));
        }
        if self.state == State::Establishing {
            return Err(PipeError::NotEstablished);
        }
        if self.mp.is_none() {
            return Err(PipeError::NotNegotiated);
        }
        if self.join_pending() {
            return Err(self.join_pending_error());
        }
        if self.mp().peer_locator.as_bytes().is_empty() {
            // The peer accepts no joins.
            return Err(PipeError::NotNegotiated);
        }
        if inbound.is_none() && outbound.is_none() {
            return Err(PipeError::UnknownPipe);
        }
        if (mode == RecordMode::Bound) != binding.is_some() {
            return Err(PipeError::InvalidArgument);
        }
        let work = self.reserve_join_work()?;
        let funding = self.reserve_work(Attachment::CONTROL as u64)?;
        let id = PipeId::allocate(&mut self.mp_mut().next_id)?.get();
        let seq = self.next_att_seq();
        let mut att = Attachment::new(id, true, opts.fate_group, seq);
        att.fund(funding);
        att.set_attach_by(deadline);
        // The directions of the carrier are the pipe's direction, fixed.
        att.set_options(&PipeOptions {
            direction: match (inbound.is_some(), outbound.is_some()) {
                (true, false) => PipeDirection::In,
                (false, true) => PipeDirection::Out,
                _ => PipeDirection::Bidi,
            },
            ..opts.clone()
        });
        let max = self.local_tp().max_record_size();
        let detection = self.detection(id, Some(opts));
        let rtt = self.initial_rtt(id);
        if let Some(framing) = inbound {
            att = att.with_inp(InPipe::new(framing, max, InState::Deferred, now));
        }
        if let Some(framing) = outbound {
            att = att.with_out(
                OutPipe::new(framing, OutState::Deferred, rtt, now).with_mp(detection, now),
            );
        }
        let pos = self.insert_attachment(att);
        self.init_tier(pos, opts);
        let band = opts.own_quality_band();
        if band != Inherit::Session {
            // Validated with the options.
            self.apply_pipe_quality_band(PipeId(id), band);
        }
        self.stats.pipes_added += 1;
        if let Some(a) = self.att_mut(id) {
            a.set_mode(mode);
        }
        let mp = self.mp_mut();
        mp.deferred.push(Deferred { id });
        let binding = binding.map(<[u8]>::to_vec).unwrap_or_default();
        mp.local_joins.push(LocalJoin::new(
            id,
            mode,
            binding,
            opts.key_group.own(),
            work,
        ));
        for half in [PipeHalf::Inbound, PipeHalf::Outbound] {
            self.pipe_event(id, half);
        }
        self.release_deferred_joins(now);
        Ok(PipeId(id))
    }

    /// Whether a join made now would go at once rather than be deferred: no
    /// refusal backoff runs and the cap of unretired attachments has room
    /// (while suspended, a join that brings a missing direction makes room).
    /// Helpers that dial carriers ask this first, so that a carrier is never
    /// held idle.
    pub fn join_ready(&self, now: Instant) -> bool {
        let Some(mp) = self.mp.as_deref() else {
            return false;
        };
        self.state < State::Closing
            && !mp.keys.pending()
            && mp.deferred.is_empty()
            && mp.join_backoff.is_none_or(|t| now >= t)
            && (self.unretired(true) < self.cap()
                || self.state == State::Suspended && self.displaceable(true))
    }

    /// Sets the peer's Join refusal backoff, as a refusal would.
    #[cfg(all(test, feature = "tokio", zmux_dev_checkout))]
    pub(crate) fn set_join_backoff(&mut self, until: Instant) {
        if let Some(mp) = self.mp.as_deref_mut() {
            mp.join_backoff = Some(until);
        }
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(in crate::proto::session) fn peer_join_retry(&self) -> Option<Instant> {
        self.mp.as_ref()?.join_backoff.filter(|&at| at > self.now)
    }

    /// Whether an attachment of the given joiner could be displaced to make room.
    fn displaceable(&self, local: bool) -> bool {
        self.atts.iter().any(|a| a.displaceable(local))
    }

    /// Local Join capacity under the maintenance target and unretired cap.
    /// During suspension one attachment may instead use reclamation.
    pub fn join_room(&self, now: Instant) -> usize {
        if !self.join_ready(now) {
            return 0;
        }
        let protocol_room = self.cap().saturating_sub(self.unretired(true));
        let available = self.steady_room();
        if self.state == State::Suspended && self.displaceable(true) {
            available.min(protocol_room.max(1))
        } else {
            available.min(protocol_room)
        }
    }

    /// Free steady slots: the steady attachments the policy keeps, less the
    /// live local joins. A failed attachment frees its slot, though it still
    /// counts against the cap until it retires.
    fn steady_room(&self) -> usize {
        let live = self.atts.iter().filter(|a| a.holds_steady_slot()).count();
        (self.config.multipath.steady_attachments as usize).saturating_sub(live)
    }

    /// Local Join capacity of a repair, a batch that supplies a missing
    /// direction: the unretired cap alone, whatever the steady target.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn repair_join_room(&self, now: Instant) -> usize {
        if !self.join_ready(now) {
            return 0;
        }
        let room = self.cap().saturating_sub(self.unretired(true));
        if self.state == State::Suspended && self.displaceable(true) {
            room.max(1)
        } else {
            room
        }
    }

    /// The local attachments a replacement batch draining `drain` may add
    /// now: the one rule for replacement capacity, which admission and the
    /// controller both ask. A replacement first takes the free steady slots,
    /// then the slots its drained local attachments will return (a member the
    /// peer joined returns none); `join_headroom` bounds only what coexists
    /// beyond the steady target, through the unretired cap. `reserved` is
    /// what the driver holds for batches in progress.
    ///
    /// The two counts differ on purpose: the steady room leaves out failed
    /// attachments, while the cap still counts them until they retire, as
    /// the peer's cap does.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn replacement_join_room(
        &self,
        now: Instant,
        drain: &[crate::MemberId],
        reserved: usize,
    ) -> usize {
        let steady = self.steady_room().saturating_sub(reserved) + self.drained_joins(drain);
        self.repair_join_room(now)
            .saturating_sub(reserved)
            .min(steady)
    }

    /// The attachments of the `drain` members that still hold a steady slot:
    /// only those return one when the members retire (a failed one already
    /// left the steady count). Unknown members count nothing.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn drained_joins(&self, drain: &[crate::MemberId]) -> usize {
        self.atts
            .iter()
            .filter(|a| {
                a.holds_steady_slot()
                    && self
                        .member_for_pipe(PipeId(a.id()))
                        .is_some_and(|member| drain.contains(&member))
            })
            .count()
    }

    /// Whether a new attachment is currently wanted.
    pub fn join_wanted(&self, now: Instant) -> bool {
        self.join_room(now) != 0
    }

    /// Whether a local join waits to be sent (the cap of unretired
    /// attachments or the refusal backoff); it is sent, with this ID, once
    /// allowed.
    pub fn join_deferred(&self, pipe: PipeId) -> bool {
        self.att(pipe.0).is_some_and(Attachment::deferred)
    }

    /// Sends the deferred joins that are allowed now, oldest first.
    pub(in crate::proto::session) fn release_deferred_joins(&mut self, now: Instant) {
        if self.state >= State::Closing || self.mp().releasing {
            return;
        }
        // Making room may retire attachments, which comes back here.
        self.mp_mut().releasing = true;
        self.release_deferred(now);
        self.mp_mut().releasing = false;
    }

    /// Releases the deferred joins the cap now admits, each judged on its own: one that
    /// brings a missing direction may go while one held before it keeps waiting.
    fn release_deferred(&mut self, now: Instant) {
        let mut k = 0;
        while let Some(&Deferred { id, .. }) = self.mp().deferred.get(k) {
            if self.mp().join_backoff.is_some_and(|t| now < t) {
                return;
            }
            self.mp_mut().join_backoff = None;
            let (inbound, outbound) = self
                .att(id)
                .map_or((false, false), |a| (a.inp().is_some(), a.out().is_some()));
            if !self.room_for_join(true, inbound, outbound, now) {
                k += 1;
                continue;
            }
            self.mp_mut().end_deferred(id);
            if let Some(o) = self.out_mut(id) {
                o.release_join();
            }
            if let Some(p) = self.inp_mut(id) {
                p.release_join();
            }
            if let Some(o) = self.out_mut(id) {
                o.start_join(now);
            }
            if let Some(i) = self.inp_mut(id) {
                i.restart(now);
            }
            for half in [PipeHalf::Inbound, PipeHalf::Outbound] {
                self.pipe_event(id, half);
            }
        }
    }

    /// Drops a deferred join: the peer never learned its ID, so nothing is
    /// abandoned; its carrier halves are closed.
    pub(in crate::proto::session) fn drop_deferred(&mut self, i: usize) {
        self.keep_final_pipe(i);
        self.cancel_pipe_lane_open(self.atts.at(i).id());
        let a = self.atts.remove(i);
        self.views_changed();
        let id = a.id();
        self.set_pacing_deadline(id, None);
        self.recv_lane_gone(id);
        self.peer_quality_retired(id);
        let mp = self.mp_mut();
        mp.end_deferred(id);
        mp.end_local_join(id);
        for (half, present) in [
            (PipeHalf::Inbound, a.inp().is_some()),
            (PipeHalf::Outbound, a.out().is_some()),
        ] {
            if present {
                self.push_event(CoreEvent::ClosePipe {
                    pipe: PipeId(id),
                    half,
                    abort: true,
                });
            }
        }
        if a.inp().is_some() || a.out().is_some() {
            self.push_event(CoreEvent::PipeRetired {
                pipe: PipeId(id),
                join_failure: a.join_failure(),
                failed: a.failed(),
            });
        }
    }

    /// Supplies the deferred pre-shared key ([`crate::PipeAuth#structfield.deferred_psk`]),
    /// of at least 16 bytes; only once. After establishment it derives the
    /// join keys and releases the peer's held joins; before, it is kept for
    /// the negotiation, and dropped (overwritten) when that does not select
    /// the key. Fails with [`PipeError::InvalidArgument`] without a deferred
    /// key configured or for a short key, [`PipeError::JoinSecretSet`] when
    /// already given, [`PipeError::NotNegotiated`] when the negotiation did
    /// not select it, and with the session's end.
    pub fn set_join_secret(&mut self, psk: &[u8]) -> Result<(), PipeError> {
        if !self.config.multipath.pipe_auth.deferred_psk || psk.len() < 16 {
            return Err(PipeError::InvalidArgument);
        }
        if let Some(e) = self.lost() {
            return Err(PipeError::SessionLost(e));
        }
        if self.peer_tp.is_some() && !self.join_pending() {
            return Err(
                if self.mp.is_some() && self.config.multipath.pipe_auth.psk.is_some() {
                    PipeError::JoinSecretSet
                } else {
                    PipeError::NotNegotiated
                },
            );
        }
        if self.config.multipath.pipe_auth.psk.is_some() {
            return Err(PipeError::JoinSecretSet);
        }
        Arc::make_mut(&mut self.config).multipath.pipe_auth.psk =
            Some(crate::proto::session::config::JoinSecret::new(psk.to_vec()));
        self.advance_join_keys();
        Ok(())
    }

    /// States that the host has proven pipe 0 end to end: an Unmanaged first pipe has no
    /// join keys until then, so that it neither starts nor accepts a join. It is local
    /// and sends nothing; on a secure first pipe it does nothing. Nothing here can catch
    /// a false declaration.
    pub fn declare_end_to_end(&mut self) {
        self.declared = true;
        self.advance_join_keys();
    }

    /// Whether pipe 0 counts as proven end to end.
    pub(in crate::proto::session) fn end_to_end_known(&self) -> bool {
        self.declared
            || self.config.multipath.pipe_auth.end_to_end
            || self.first_pipe_mode.is_some()
    }

    fn advance_join_keys(&mut self) {
        let declared = self.end_to_end_known();
        let config = self.config.clone();
        if let Some(mp) = self.mp.as_deref_mut()
            && mp.keys.pending()
        {
            mp.keys
                .advance(config.multipath.pipe_auth.psk.as_deref(), declared);
            if !mp.keys.pending() {
                self.push_event(CoreEvent::JoinKeysReady);
            }
        }
    }

    /// The first pipe is on the secure carrier with this record mode: the secret comes from
    /// its exporter alone. Before the parameters are sent.
    pub fn set_secure_first_pipe(&mut self, mode: RecordMode) {
        self.first_pipe_mode = Some(mode);
        self.announce_bootstrap_exporter();
        if let Some(mp) = self.local.multipath.as_mut() {
            mp.secret_flags = keys::secret_flags::EXPORTER;
        }
    }

    /// The peer's Join Suites and Groups as received, once multipath is in use.
    pub fn peer_session_crypto(&self) -> Option<&SessionCrypto> {
        self.mp.as_deref().map(|m| &m.peer_crypto)
    }

    /// The session's protection, that of its weakest pipe.
    pub fn weakest_record_mode(&self) -> RecordMode {
        let Some(first) = self.first_pipe_mode else {
            return RecordMode::Unmanaged;
        };
        self.atts
            .iter()
            .filter(|a| !a.unattached() && !a.joining_local() && !a.failed())
            .filter_map(Attachment::mode)
            .fold(first, Ord::max)
    }

    /// The record mode of a pipe.
    pub fn pipe_record_mode(&self, pipe: PipeId) -> Option<RecordMode> {
        if pipe.0 == 0 {
            return Some(self.first_pipe_mode.unwrap_or(RecordMode::Unmanaged));
        }
        self.att(pipe.0)?.mode()
    }

    /// Join pending: a deferred key not given yet, or an Unmanaged first pipe not declared
    /// end to end. Joins wait ([`Self::set_join_secret`], [`Self::declare_end_to_end`]).
    pub fn join_pending(&self) -> bool {
        self.mp.as_deref().is_some_and(|m| m.keys.pending())
    }

    /// The join-pending error: what the keys still wait for.
    pub(in crate::proto::session) fn join_pending_error(&self) -> PipeError {
        let psk = self.config.multipath.pipe_auth.deferred_psk
            && self.config.multipath.pipe_auth.psk.is_none();
        let declared = self.end_to_end_known();
        PipeError::JoinPending(match (declared, psk) {
            (false, true) => super::error::JoinMissing::Both,
            (true, true) => super::error::JoinMissing::DeferredPsk,
            _ => super::error::JoinMissing::EndToEnd,
        })
    }

    /// A key given before establishment that the negotiation did not select
    /// is dropped: a later [`Self::set_join_secret`] fails as not negotiated.
    pub(in crate::proto::session) fn drop_unselected_secret(&mut self) {
        if self.config.multipath.pipe_auth.deferred_psk
            && self.config.multipath.pipe_auth.psk.is_some()
            && !self.mp.as_deref().is_some_and(|m| m.keys.uses_psk())
        {
            Arc::make_mut(&mut self.config).multipath.pipe_auth.psk = None;
        }
    }

    /// The 32-byte value that identifies this session, the same at both ends,
    /// for an application's authentication transcript. It is public, not a
    /// secret. `None` before establishment and without multipath, whose
    /// parameter carries the nonces.
    pub fn session_binding(&self) -> Option<[u8; 32]> {
        if !self.established {
            return None;
        }
        let (local, peer) = self.session_nonces()?;
        Some(if self.role == Role::Client {
            keys::session_binding(&local, &peer)
        } else {
            keys::session_binding(&peer, &local)
        })
    }

    /// Replaces the session's liveness settings as a whole: an invalid
    /// `liveness` changes nothing. The keep-alive wait is rearmed at once
    /// (capped at half the effective idle timeout); probe intervals and the
    /// suspicion floor apply to the waits in progress, and every pipe
    /// follows except for its own settings ([`PipeOptions::liveness`]).
    /// Nothing is sent.
    pub fn set_liveness(&mut self, liveness: &Liveness) -> Result<(), InvalidConfig> {
        liveness.validate()?;
        Arc::make_mut(&mut self.config).scheduling.liveness = *liveness;
        if self.is_established() {
            // From the last activity, as the wait always counts; a keep-alive
            // already sent for that activity is not sent again.
            self.keep_alive_deadline = if self.keep_alive_sent {
                None
            } else {
                self.keep_alive_wait()
                    .and_then(|p| self.last_activity.checked_add(p))
            };
        }
        let c = self.config.scheduling.liveness;
        for a in self.atts.iter_mut() {
            let own = a.own_liveness();
            let dead = dead_timeout_of(&c, own.dead_timeout, a.carrier_reports_failure());
            if let Some(o) = a.out_mut() {
                o.set_detection_limits(own.suspect_floor.or(c.suspect_floor), dead);
            }
        }
        Ok(())
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn set_bootstrap_carrier_defaults(&mut self, fate_group: u64, live: PipeLiveness) {
        if let Some(bootstrap) = self.att_mut(0) {
            bootstrap.set_fate_group(fate_group);
        }
        // A pool validates the policy before issuing a lease.
        if let Some(i) = self.att_index(0) {
            self.apply_pipe_liveness(i, &live);
        }
    }

    pub(super) fn apply_pipe_liveness(&mut self, i: usize, liveness: &PipeLiveness) {
        let c = self.config.scheduling.liveness;
        let a = self.atts.at_mut(i);
        a.options_mut().report_liveness(*liveness);
        let dead = dead_timeout_of(&c, liveness.dead_timeout, a.carrier_reports_failure());
        if let Some(o) = a.out_mut() {
            o.set_detection_limits(liveness.suspect_floor.or(c.suspect_floor), dead);
            o.set_probe(liveness.period(), liveness.probe_jitter.own());
        }
    }

    pub(in crate::proto::session) fn next_att_seq(&mut self) -> u64 {
        let mp = self.mp_mut();
        mp.seq = mp
            .seq
            .checked_add(1)
            .expect("attachment sequence exhausted");
        mp.seq
    }

    #[cfg(all(any(feature = "blocking", feature = "tokio"), not(loom)))]
    pub(crate) fn set_member_rotation(
        &mut self,
        members: &[(crate::MemberId, Option<u64>, Option<u64>)],
    ) {
        let Some(mp) = &mut self.mp else { return };
        if members.is_empty() && mp.join_control.is_none() {
            return;
        }
        let rotation = &mut mp.join_control.get_or_insert_default().rotation;
        rotation.retain(|id, _| members.iter().any(|&(member, _, _)| member == *id));
        for &(id, send_limit, receive_limit) in members {
            let entry = rotation.entry(id).or_default();
            entry.send_limit = send_limit;
            entry.receive_limit = receive_limit;
        }
    }

    #[cfg(all(any(feature = "blocking", feature = "tokio"), not(loom)))]
    pub(crate) fn member_rotation_due(&self, id: crate::MemberId) -> bool {
        self.mp
            .as_ref()
            .and_then(|mp| mp.join_control.as_ref())
            .and_then(|control| control.rotation.get(&id))
            .is_some_and(MemberRotation::due)
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(in crate::proto::session) fn member_bytes(&mut self, pipe: PipeId, send: bool, n: u64) {
        if self
            .mp
            .as_ref()
            .and_then(|mp| mp.join_control.as_ref())
            .is_none_or(|control| control.rotation.is_empty())
        {
            return;
        }
        let Some(id) = self.member_for_pipe(pipe) else {
            return;
        };
        let Some(entry) = self
            .mp_mut()
            .join_control
            .as_mut()
            .and_then(|control| control.rotation.get_mut(&id))
        else {
            return;
        };
        let was_due = entry.due();
        if send {
            entry.sent = entry.sent.saturating_add(n);
        } else {
            entry.received = entry.received.saturating_add(n);
        }
        if !was_due && entry.due() {
            self.push_event(CoreEvent::MemberRotationDue);
        }
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn allocate_member(&mut self) -> super::MemberId {
        super::MemberId(self.next_att_seq() + 1)
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn assign_member(
        &mut self,
        pipe: PipeId,
        id: super::MemberId,
        candidate: Option<super::CandidateId>,
        expected: super::Directions,
        attachments: usize,
    ) {
        if self.mp.is_some() {
            let exclusion = candidate
                .as_ref()
                .map_or_else(super::DirectionExclusion::default, |candidate| {
                    self.session_policy().exclusion(candidate)
                });
            let Some(attachment) = self.att_mut(pipe.0) else {
                return;
            };
            attachment.bind_member(super::capacity::MemberBinding {
                id,
                candidate,
                expected,
                attachments,
                kept: false,
            });
            self.set_pipe_topology_exclusion(pipe, exclusion, self.now);
        }
    }

    /// One of our joins was confirmed: the refusal backoff resets, and a
    /// request for the peer's direction changed while JOINING goes out with its
    /// latest value.
    pub(in crate::proto::session) fn join_confirmed(&mut self, id: u64) {
        let mp = self.mp_mut();
        let before = std::mem::take(&mut mp.refusals);
        mp.join_backoff = None;
        if let Some(a) = self.att_mut(id) {
            a.join_confirmed(before);
        }
        self.hold_joined(id);
    }

    /// The Reply said decision 1: the attachment is retired at once without any
    /// `PIPE_ABANDON` and the join backoff begins.
    pub(in crate::proto::session) fn join_declined(&mut self, id: u64, now: Instant) {
        self.join_refused(now);
        self.fail_attachment(id, PipeFailure::JoinRefused, now);
        // A verified Reply: no failed join.
        self.mp_mut().counters.join_failures = 0;
        if let Some(i) = self.att_index(id) {
            self.atts.at_mut(i).drop_abandon();
            self.retire_at_index(i, now);
        }
        self.after_pipe_change(now);
    }

    /// One of our joins was refused: the next waits 1 s, doubled per
    /// consecutive refusal, at most 60 s.
    fn join_refused(&mut self, now: Instant) {
        self.mp_mut().counters.join_refusals += 1;
        let mp = self.mp_mut();
        mp.refusals = mp.refusals.saturating_add(1);
        let wait = Duration::from_secs(1)
            .saturating_mul(1 << (mp.refusals - 1).min(6))
            .min(Duration::from_secs(60));
        mp.join_backoff = Some(now + wait);
    }

    /// Inserts `att` in identifier order; returns its index. The list grows
    /// by one: attachments come rarely and are bounded by the attachment envelope, and a
    /// quiet session holds no room for more.
    pub(in crate::proto::session) fn insert_attachment(&mut self, att: Attachment) -> usize {
        let pos = self.atts.insert(att);
        if let Some(mp) = &mut self.mp {
            mp.tiers_mut().inbound_generation += 1;
            mp.topology += 1;
        }
        self.views_changed();
        pos
    }

    /// A peer-parity ID used without attachment state, with our
    /// `PIPE_ABANDON` for it pending.
    pub(in crate::proto::session) fn add_unattached(
        &mut self,
        id: u64,
        code: u64,
        received: Option<u64>,
    ) {
        let seq = self.next_att_seq();
        self.insert_attachment(Attachment::unattached_id(id, seq, code, received));
    }

    // ---- removal --------------------------------------------------------------------

    /// Applies a carrier-reported physical failure to its session attachments.
    /// Returns true for a new round and false for a replay.
    ///
    /// # Errors
    ///
    /// Returns an error if the reported identity does not match the named
    /// attachment or the session ended.
    pub fn report_carrier_failure(
        &mut self,
        pipe: PipeId,
        report: super::CarrierFailureReport,
        now: Instant,
    ) -> Result<bool, PipeError> {
        self.tick(now);
        if let Some(error) = self.error() {
            return Err(PipeError::SessionLost(error.clone()));
        }
        if self.mp.is_none() {
            return Err(PipeError::NotNegotiated);
        }
        let att = self
            .att(pipe.0)
            .filter(|a| !a.unattached())
            .ok_or(PipeError::UnknownPipe)?;
        if !report.connection.is_verified() || att.physical_connection() != Some(&report.connection)
        {
            return Err(PipeError::InvalidArgument);
        }
        let now = self.now;
        let retry_at = report
            .retry_after
            .map(|delay| crate::util::saturating_deadline(now, delay));
        let seen = &mut self
            .mp_mut()
            .join_control
            .get_or_insert_default()
            .physical_failures
            .0;
        seen.retain(|conn, _| conn == &report.connection || conn.is_live());
        if seen
            .get(&report.connection)
            .is_some_and(|round| *round >= report.round)
        {
            return Ok(false);
        }
        seen.insert(report.connection.clone(), report.round);
        let affected: Vec<_> = self
            .atts
            .iter()
            .filter(|a| {
                !a.failed()
                    && !a.unattached()
                    && a.physical_connection() == Some(&report.connection)
            })
            .map(Attachment::id)
            .collect();
        let error = report.error.clone();
        let control = self.mp_mut().join_control.as_mut().expect("recorded round");
        control.applying_failure = Some(Arc::new(super::CarrierFailureEvent {
            report,
            at: now,
            retry_at,
        }));
        for id in affected {
            self.fail_attachment(id, PipeFailure::Carrier(error.clone()), now);
        }
        self.after_pipe_change(now);
        self.mp_mut()
            .join_control
            .as_mut()
            .expect("recorded round")
            .applying_failure = None;
        Ok(true)
    }

    pub(in crate::proto::session) fn applying_carrier_failure(
        &self,
    ) -> Option<&Arc<super::CarrierFailureEvent>> {
        self.mp
            .as_ref()?
            .join_control
            .as_ref()?
            .applying_failure
            .as_ref()
    }

    /// Removes a pipe: gracefully (drain, `PIPE_ABANDON(NO_ERROR)`) or
    /// abruptly (failure, reinjection, `PIPE_ABANDON(ZMUX_PIPE_FAILED)`).
    pub fn remove_pipe(
        &mut self,
        pipe: PipeId,
        graceful: bool,
        now: Instant,
    ) -> Result<(), PipeError> {
        if graceful {
            return self.drain_attachments(&[pipe], now, |_| Ok(()));
        }
        self.tick(now);
        if self.mp.is_none() {
            return Err(PipeError::NotNegotiated);
        }
        let Some(a) = self.att(pipe.0) else {
            return Err(PipeError::UnknownPipe);
        };
        if a.failed() || a.unattached() {
            return Ok(());
        }
        self.fail_attachment(pipe.0, PipeFailure::Aborted, now);
        self.after_pipe_change(now);
        Ok(())
    }

    /// Starts graceful drain for an entire batch while preserving coverage.
    ///
    /// After validation, calls `before_drain` with the pipes that will start
    /// draining, so the caller can reserve any resources required for retirement.
    ///
    /// # Errors
    ///
    /// Returns an error if multipath is unavailable, a pipe is unknown or
    /// repeated, the batch would leave a required direction uncovered, or
    /// `before_drain` declines the batch.
    pub fn drain_attachments<E: From<PipeError>>(
        &mut self,
        pipes: &[PipeId],
        now: Instant,
        before_drain: impl FnOnce(&[PipeId]) -> Result<(), E>,
    ) -> Result<(), E> {
        self.tick(now);
        if let Some(error) = self.error() {
            return Err(PipeError::SessionLost(error.clone()).into());
        }
        if self.mp.is_none() {
            return Err(PipeError::NotNegotiated.into());
        }
        for (i, pipe) in pipes.iter().enumerate() {
            if pipes[..i].contains(pipe) {
                return Err(PipeError::InvalidArgument.into());
            }
            if self.att(pipe.0).is_none_or(Attachment::unattached) {
                return Err(PipeError::UnknownPipe.into());
            }
        }
        if pipes.is_empty() {
            return Ok(());
        }
        if self.service_directions(pipes) != (true, true) {
            return Err(PipeError::NoDirectionCoverage.into());
        }
        let active = pipes
            .iter()
            .copied()
            .filter(|pipe| {
                self.att(pipe.0)
                    .is_some_and(|attachment| !attachment.failed() && !attachment.draining())
            })
            .collect::<Vec<_>>();
        before_drain(&active)?;
        for pipe in active {
            self.start_attachment_drain(pipe, now);
        }
        self.after_pipe_change(now);
        Ok(())
    }

    /// A generation change revokes the peer Joins previously authorized.
    /// Bootstrap admission has its own authority.
    pub(in crate::proto::session) fn revoke_peer_attachments(
        &mut self,
        auth_changed: bool,
        now: Instant,
    ) {
        let policy = self.session_policy();
        let sources = self.mp.as_ref().and_then(|mp| mp.join_control.as_ref());
        let pipes: Vec<_> = self
            .atts
            .iter()
            .filter(|a| {
                a.id() != 0
                    && !a.joiner_local()
                    && !a.unattached()
                    && !a.failed()
                    && (auth_changed
                        || !policy.permits_join_sources(
                            sources.and_then(|control| control.peer_sources.get(&a.id())),
                            (a.inp().is_some(), a.out().is_some()),
                        ))
            })
            .map(|a| PipeId(a.id()))
            .collect();
        if !pipes.is_empty() {
            for pipe in pipes {
                self.start_attachment_drain(pipe, now);
            }
            self.after_pipe_change(now);
        }
    }

    fn start_attachment_drain(&mut self, pipe: PipeId, now: Instant) {
        let Some(i) = self.att_index(pipe.0) else {
            return;
        };
        let attachment = self.atts.at(i);
        if attachment.failed() || attachment.draining() {
            return;
        }
        if attachment.deferred() {
            self.drop_deferred(i);
            return;
        }
        self.drain_attachment(pipe.0, now);
        // As the last frame of the drained pipe itself when possible.
        self.atts.at_mut(i).abandon_gracefully();
        self.pipe_event(pipe.0, PipeHalf::Inbound);
    }

    /// Removes `pipe` abruptly for a local resource limit or a carrier loop
    /// found after it was attached: it fails with
    /// `PIPE_ABANDON(ZMUX_PIPE_RESOURCE_LIMIT)`, which makes the joiner back
    /// off, and affects no other attachment of its fate group.
    pub fn abandon_pipe_for_limit(&mut self, pipe: PipeId, now: Instant) {
        self.tick(now);
        let Some(a) = self.att_mut(pipe.0) else {
            return;
        };
        if a.failed() || a.unattached() {
            return;
        }
        a.abandon(T::ZMUX_PIPE_RESOURCE_LIMIT.0);
        self.fail_attachment(pipe.0, PipeFailure::Aborted, now);
        self.after_pipe_change(now);
    }

    /// Starts draining an attachment's outbound pipe.
    fn drain_attachment(&mut self, id: u64, now: Instant) {
        if !self.out_mut(id).is_some_and(|o| o.start_drain(now)) {
            return;
        }
        self.unsettle(id);
        self.leave_soon();
        self.pipe_event(id, PipeHalf::Outbound);
    }

    /// Fails an attachment: reinjection, carriers closed,
    /// `PIPE_ABANDON(ZMUX_PIPE_FAILED)` unless one was sent.
    pub(in crate::proto::session) fn fail_attachment(
        &mut self,
        id: u64,
        cause: PipeFailure,
        now: Instant,
    ) {
        let Some(i) = self.att_index(id) else {
            return;
        };
        self.cancel_pipe_lane_open(id);
        if let Some(mp) = &mut self.mp {
            mp.tiers_mut().inbound_generation += 1;
        }
        if self.atts.at(i).deferred() {
            let pending = self.atts.at_mut(i);
            pending.fail();
            pending.set_failure(cause);
            self.drop_deferred(i);
            return;
        }
        // Decided before the failure sets a failure code.
        let draining = self.atts.at(i).outside_fate();
        if self.atts.at(i).joining_local() {
            self.mp_mut().counters.join_failures += 1;
            // The handshake ends with the attachment: a Reply still in flight
            // can no longer confirm it, and so revive a failed attachment.
            self.mp_mut().end_local_join(id);
        }
        if !self.atts.at_mut(i).fail() {
            return;
        }
        self.atts.at_mut(i).set_failure(cause.clone());
        if self.atts.at(i).out().is_some() {
            self.push_event(CoreEvent::PipeSendEnded {
                pipe: PipeId(id),
                failure: Some(cause.clone()),
            });
        }
        self.mp_mut().last_failure = Some(cause);
        self.mp_mut().counters.pipe_failures += 1;
        self.probation_failed(i, now);
        let a = self.atts.at_mut(i);
        let (local, group) = a.fate();
        a.abandon(T::ZMUX_PIPE_FAILED.0);
        if a.out().is_some_and(|o| o.state() != OutState::Failed) {
            self.reinject(id, now, false);
            let report = self.atts.at_mut(i).out_mut().expect("present").fail();
            self.set_pacing_deadline(id, None);
            if self.shape.is_some() || self.mp().join_wire.is_some() {
                self.shape_pipe_failed(id);
            }
            self.unsettle(id);
            self.pipe_event(id, PipeHalf::Outbound);
            if report {
                self.push_event(CoreEvent::ClosePipe {
                    pipe: PipeId(id),
                    half: PipeHalf::Outbound,
                    abort: true,
                });
            }
        }
        if let Some(report) = self.atts.at_mut(i).inp_mut().and_then(InPipe::fail) {
            self.mp_mut().acks_mut().owe_now();
            self.pipe_event(id, PipeHalf::Inbound);
            if report {
                self.push_event(CoreEvent::ClosePipe {
                    pipe: PipeId(id),
                    half: PipeHalf::Inbound,
                    abort: true,
                });
            }
        }
        // The fate group, unless the attachment was being removed
        // gracefully or abandoned for a resource limit.
        if group != 0 && !draining {
            let others: Vec<u64> = self
                .atts
                .iter()
                .filter(|a| a.id() != id && a.fate() == (local, group))
                .map(Attachment::id)
                .collect();
            for o in others {
                let Some(out) = self.out_ref(o) else {
                    continue;
                };
                if out.state() != OutState::Active {
                    continue;
                }
                if out.oldest_unacked_watched().is_some() {
                    self.suspect(o, now);
                } else if let Some(out) = self.out_mut(o) {
                    out.want_ping(now);
                }
            }
        }
        // The failure may complete the conditions of retirement.
        self.try_retire(now);
    }

    /// An outbound pipe becomes suspect.
    pub(in crate::proto::session) fn suspect(&mut self, id: u64, now: Instant) {
        self.suspect_for(id, PipeHealthReason::AckStall, now);
    }

    fn suspect_for(&mut self, id: u64, reason: PipeHealthReason, now: Instant) {
        if !self.out_mut(id).is_some_and(|o| o.suspect(now)) {
            return;
        }
        if let Some(health) = self.att_mut(id).and_then(Attachment::health_mut) {
            health.fault = Some(reason);
        }
        self.mp_mut().suspects += 1;
        self.unsettle(id);
        self.probation_suspect(id, now);
        let primary = self.mp().acks().primary() == Some(id);
        self.pipe_event(id, PipeHalf::Outbound);
        self.reinject(id, now, true);
        self.check_standby_takeover();
        if primary {
            // A copy of the snapshot goes out at once.
            self.mp_mut().acks_mut().copy_now(now);
        }
    }

    /// Either the cumulative ACK or the end of a write hold can arrive last.
    pub(in crate::proto::session) fn try_recover_pipe(&mut self, id: u64, now: Instant) {
        if !self.out_mut(id).is_some_and(OutPipe::try_recover) {
            return;
        }
        if let Some(health) = self.att_mut(id).and_then(Attachment::health_mut) {
            health.fault = None;
        }
        self.restore_retained(id);
        // A pipe back from SUSPECT is in probation, and may end a suspension.
        self.probation_recovered(id, now);
        if self.state == State::Suspended {
            self.check_resume(now);
        }
        self.pipe_event(id, PipeHalf::Outbound);
        self.check_standby_takeover();
    }

    /// Hands the options and the end of the attachment at `i`, about to be
    /// removed, to the handles that outlive it ([`Self::pipe_final`]);
    /// nothing is read when no handle holds the slot. The end is what
    /// [`Self::pipe_closed`] answers now: a half still open when the
    /// retirement is unilateral counts as closed by it.
    fn keep_final_pipe(&self, i: usize) {
        let a = self.atts.at(i);
        let id = PipeId(a.id());
        if let Some(slot) = a.final_pipe_wanted()
            && let Some(options) = self.pipe_options(id)
        {
            let closed = self.pipe_closed(id).unwrap_or(Ok(()));
            let _ = slot.set(PipeFinal { options, closed });
        }
    }

    /// Retires attachments whose exchange is complete.
    pub(in crate::proto::session) fn try_retire(&mut self, now: Instant) {
        let mut i = 0;
        while i < self.atts.len() {
            let a = self.atts.at(i);
            if a.id() == 0 && self.mp.is_none() {
                i += 1;
                continue;
            }
            let ends_done = a.ends_done();
            let own = a.own_abandon_done();
            if own && a.unattached() {
                // Only a bit in the replay window remains.
                self.cancel_pipe_lane_open(a.id());
                let id = self.atts.remove(i).id();
                self.set_pacing_deadline(id, None);
                self.views_changed();
                self.recv_lane_gone(id);
                continue;
            }
            let unilateral = a.retire_at().is_some_and(|t| now >= t);
            if own && unilateral && a.abandon_received().is_none() && !a.graceful_shutdown_pending()
            {
                // The peer never answered: close whatever is still open and
                // retire anyway.
                self.retire_at_index(i, now);
                continue;
            }
            if own && ends_done && a.abandon_received().is_some() {
                self.retire_at_index(i, now);
                continue;
            }
            i += 1;
        }
        if self.mp.as_deref().is_some_and(|m| !m.deferred.is_empty()) {
            self.release_deferred_joins(now);
        }
    }

    fn retire_at_index(&mut self, i: usize, now: Instant) {
        // Retired information must have been reinjected or acknowledged
        // before it is retired: a unilateral retirement of a pipe still
        // draining reinjects what it holds.
        let a = self.atts.at(i);
        if a.out().is_some_and(|o| o.state().is_live()) {
            let id = a.id();
            self.reinject(id, now, false);
        }
        self.keep_final_pipe(i);
        self.cancel_pipe_lane_open(self.atts.at(i).id());
        let a = self.atts.remove(i);
        self.views_changed();
        let id = a.id();
        self.set_pacing_deadline(id, None);
        self.mp_mut().topology += 1;
        if let Some(control) = &mut self.mp_mut().join_control {
            control.peer_sources.remove(&id);
            {
                control.receive_changed |= control.receive.remove(&PipeId(id)).is_some();
            }
            if control.idle() {
                self.mp_mut().join_control = None;
            }
        }
        self.recv_lane_gone(id);
        self.peer_quality_retired(id);
        let peer = !a.joiner_local();
        if let Some(o) = a.out().filter(|o| o.close_unreported()) {
            self.push_event(CoreEvent::ClosePipe {
                pipe: PipeId(id),
                half: PipeHalf::Outbound,
                abort: o.state() != OutState::Closed,
            });
        }
        if a.inp().is_some_and(InPipe::close_unreported) {
            self.push_event(CoreEvent::ClosePipe {
                pipe: PipeId(id),
                half: PipeHalf::Inbound,
                abort: false,
            });
        }
        if a.inp().is_some() || a.out().is_some() {
            self.push_event(CoreEvent::PipeRetired {
                pipe: PipeId(id),
                join_failure: a.join_failure(),
                failed: a.failed(),
            });
        }
        if !peer && a.joined() && !a.limit_abandoned() {
            // An attachment the peer had attached is gone: a join waiting
            // after a refusal may go now.
            self.mp_mut().join_backoff = None;
        }

        let _ = now;
    }

    // ---- received pipe frames ---------------------------------------------------

    /// `PIPE_ABANDON`.
    pub(in crate::proto::session) fn on_pipe_abandon(
        &mut self,
        id: u64,
        code: u64,
        now: Instant,
    ) -> Result<(), Error> {
        let ty = 0x23b3_5b74;
        if self.mp().is_local(id) && !self.local_id_taken(id) {
            return Err(
                Error::protocol_violation(ty, "PIPE_ABANDON for an untaken local pipe ID")
                    .detail(crate::proto::DetailKey::Pipe, id),
            );
        }
        let Some(i) = self
            .att_index(id)
            .filter(|&i| !self.atts.at(i).unattached())
        else {
            // No attachment state: a peer ID within the replay window whose
            // bit is not set is marked used and answered; anything else is
            // ignored, and the peer retires unilaterally.
            let mp = self.mp();
            let n = id >> 1;
            if !mp.is_local(id) && mp.replay.within(n) && !mp.replay.retired(n) {
                self.use_peer_id(id, false);
                let answer = if code == 0 { 0 } else { T::ZMUX_PIPE_FAILED.0 };
                self.add_unattached(id, answer, Some(code));
            }
            return Ok(());
        };
        let a = self.atts.at_mut(i);
        if !a.abandon_arrived(code) {
            // A copy: answered once already.
            return Ok(());
        }
        // A refusal or an abandonment for a resource limit of one of our
        // attachments starts the join backoff.
        let refused =
            a.joiner_local() && code == T::ZMUX_PIPE_RESOURCE_LIMIT.0 && !a.own_limit_abandon();
        let joined = a.joined();
        let before = a.refusals_at_join();
        // The failure may retire the attachment at once.
        if code == 0 {
            self.drain_attachment(id, now);
            if let Some(a) = self.att_mut(id) {
                a.abandon(0);
            }
        } else {
            self.fail_attachment(
                id,
                PipeFailure::Abandoned(VarInt::from_u64(code).unwrap_or(VarInt::MAX)),
                now,
            );
            if let Some(a) = self.att_mut(id) {
                a.abandon(T::ZMUX_PIPE_FAILED.0);
            }
        }
        if refused {
            if joined {
                // Its join did not count as a success: the refusals before
                // it continue.
                let mp = self.mp_mut();
                mp.refusals = mp.refusals.max(before);
            }
            self.join_refused(now);
        }
        self.exchange_progress(id, now);
        self.after_pipe_change(now);
        Ok(())
    }

    // ---- pipe ends -------------------------------------------------------------

    /// An inbound pipe ended in a multipath session. `clean`: a graceful
    /// end at a record boundary.
    pub(in crate::proto::session) fn mp_inbound_ended(
        &mut self,
        id: u64,
        end: PipeEnd,
        clean: bool,
        now: Instant,
    ) {
        // During the close wait an unexpected end fails the pipe as before:
        // what it carried is reinjected.
        let closing = self.state >= State::Closing && !self.close_waiting();
        // Expected after the peer's PIPE_ABANDON, and during a graceful
        // removal this endpoint started: the peer may shut its side down
        // once it has our PIPE_ABANDON, before its own reaches us over
        // another pipe.
        let expected = clean && (closing || self.att(id).is_some_and(Attachment::end_expected));
        if closing || expected {
            if let Some(p) = self.inp_mut(id) {
                // Its carrier ended: nothing to close.
                p.end_gracefully();
            }
            if closing {
                self.maybe_closed(now);
            } else {
                self.mp_mut().acks_mut().owe_now();
                // The peer's outbound ended: nothing is left to stop.
                self.check_hold_settled(id);
                self.pipe_event(id, PipeHalf::Inbound);
                self.try_retire(now);
                self.after_pipe_change(now);
            }
            return;
        }
        // An unexpected end: the attachment fails (a pipe pair as a unit).
        if let Some(p) = self.inp_mut(id) {
            p.carrier_ended();
        }
        self.fail_attachment(id, end.failure(), now);
        self.after_pipe_change(now);
    }

    /// A write to an outbound pipe failed (multipath): the attachment fails.
    pub(in crate::proto::session) fn mp_outbound_failed(
        &mut self,
        id: u64,
        cause: PipeFailure,
        now: Instant,
    ) {
        if let Some(o) = self.out_mut(id) {
            o.abort_reported();
        }
        self.fail_attachment(id, cause, now);
        self.after_pipe_change(now);
    }

    /// The exchange of `PIPE_ABANDON` frames progressed for an attachment:
    /// start the inbound linger, close a drained pipe, retire.
    pub(in crate::proto::session) fn exchange_progress(&mut self, id: u64, now: Instant) {
        let linger = self.linger_timeout();
        let Some(a) = self.att_mut(id) else {
            return;
        };
        if a.exchange_complete()
            && let Some(p) = a.inp_mut()
        {
            p.start_linger(now + linger);
        }
        self.check_drained(id, now);
        self.try_retire(now);
    }

    /// A DRAINING pipe whose exchange is complete and whose stream data is
    /// acknowledged closes.
    pub(in crate::proto::session) fn check_drained(&mut self, id: u64, now: Instant) {
        let Some(a) = self.att(id) else {
            return;
        };
        let Some(o) = a.out() else {
            return;
        };
        if o.state() != OutState::Draining || !a.exchange_complete() || o.stream_unacked() {
            return;
        }
        // Control information still unacknowledged goes elsewhere; the log
        // stays, so that a late acknowledgement still counts (our own
        // PIPE_ABANDON may be on this pipe).
        self.reinject(id, now, false);
        self.out_mut(id).expect("present").close_drained();
        self.push_event(CoreEvent::PipeSendEnded {
            pipe: PipeId(id),
            failure: None,
        });
        self.cancel_pipe_lane_open(id);
        self.set_pacing_deadline(id, None);
        self.pipe_event(id, PipeHalf::Outbound);
        self.try_retire(now);
        // It may have been the last outbound pipe.
        self.after_pipe_change(now);
    }

    /// After pipes changed: the last pipe in a direction, suspension
    /// and resumption.
    pub(in crate::proto::session) fn after_pipe_change(&mut self, now: Instant) {
        // Recheck after both halves have changed. A failure can end the
        // ACK wait and leave no carrier to report another read or write.
        if self.state == State::Closing {
            self.recheck_close_wait();
            self.maybe_closed(now);
            return;
        }
        self.epoch_progress(now);
        if self.state == State::Closed || self.mp.is_none() {
            return;
        }
        self.check_standby_takeover();
        // Serving: live and not held.
        let live_out = self.atts.any_out_live();
        let serving_out = self.atts.any_out_serving();
        let serving_in = self.atts.any_in_serving();
        // Acknowledgement detection resumes with an inbound pipe, with t_ref
        // reset.
        let live_in = self.atts.any_in_live();
        self.mp_mut().inbound(live_in, now);
        if serving_out && serving_in {
            if self.state == State::Suspended {
                self.check_resume(now);
            }
            return;
        }
        if self.mp().resume && self.established {
            self.suspend(now);
            return;
        }
        // Without resume, or before establishment, the session ends.
        let last = self.mp().last_failure.clone();
        self.set_error(SessionError::PipesLost { last });
        if live_out && self.established {
            self.enter_closing(
                Some(CloseFrame::Transport {
                    code: T::NO_VIABLE_PATH.0,
                    frame_type: 0,
                    reason: bytes::Bytes::new(),
                }),
                now,
            );
        } else {
            self.closed_now();
        }
    }

    // ---- states and events -----------------------------------------------------

    /// Reports a pipe's current state.
    pub(in crate::proto::session) fn pipe_event(&mut self, id: u64, half: PipeHalf) {
        self.sync_pipe_health(id);
        let Some(a) = self.att(id) else {
            return;
        };
        let Some(state) = Self::direction_state(a, half) else {
            return;
        };
        let previous = match state {
            DirectionState::Outbound(now) => self.out_mut(id).and_then(|o| o.reported.replace(now)),
            DirectionState::Inbound(_) => None,
        };
        self.push_event(CoreEvent::PipeState {
            pipe: PipeId(id),
            state,
            previous,
        });
    }

    fn direction_state(a: &Attachment, half: PipeHalf) -> Option<DirectionState> {
        match half {
            PipeHalf::Inbound => a.inp().map(|p| DirectionState::Inbound(p.state().public())),
            PipeHalf::Outbound => a.out().map(|o| DirectionState::Outbound(o.public_state())),
        }
    }

    /// The state of one direction of a pipe; `None` for a direction the
    /// attachment does not have, or an attachment that is retired
    /// ([`Self::pipe_retired`]) or never seen.
    pub fn pipe_state(&self, pipe: PipeId, half: PipeHalf) -> Option<DirectionState> {
        self.att(pipe.0)
            .filter(|a| !a.unattached())
            .and_then(|a| Self::direction_state(a, half))
    }

    /// How often an outbound pipe became suspect, a DRAINING one included.
    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(crate) fn suspects(&self) -> u64 {
        self.mp.as_deref().map_or(0, |m| m.suspects)
    }

    /// Whether the attachment `pipe` was retired and its state freed.
    pub fn pipe_retired(&self, pipe: PipeId) -> bool {
        self.att(pipe.0).is_none_or(Attachment::unattached)
            && self.mp.is_some()
            && self.is_retired(pipe.0)
    }

    fn listed(a: &Attachment) -> bool {
        !a.unattached() && a.join_failure().is_none()
    }

    /// The attachments and their pipes, with their quality.
    pub fn pipes(&self) -> Vec<PipeStats> {
        self.pipes_at(self.now)
    }

    pub(crate) fn pipes_at(&self, now: Instant) -> Vec<PipeStats> {
        let gate = self.path_gate();
        self.atts
            .iter()
            .filter(|a| Self::listed(a))
            .map(|a| self.info_of(a, gate, now))
            .collect()
    }

    /// The IDs of the attachments [`SessionCore::pipes`] reports, in order.
    pub fn pipe_ids(&self) -> Vec<PipeId> {
        self.atts
            .iter()
            .filter(|a| Self::listed(a))
            .map(|a| PipeId(a.id()))
            .collect()
    }

    /// The slot that receives a pipe's options and its end as they are when
    /// the session retires it, created on the first call; `None` for a pipe
    /// not known. A handle that outlives the pipe reads them there
    /// ([`Self::pipe_options`] and [`Self::pipe_closed`] no longer know it).
    pub fn pipe_final(&mut self, pipe: PipeId) -> Option<Arc<std::sync::OnceLock<PipeFinal>>> {
        let a = self.att_mut(pipe.0).filter(|a| !a.unattached())?;
        Some(a.final_pipe())
    }

    /// Why the attachment failed, once it did.
    pub fn pipe_failure(&self, pipe: PipeId) -> Option<PipeFailure> {
        self.att(pipe.0)?.failure()
    }

    /// Whether the attachment is known and not retired.
    pub fn has_pipe(&self, pipe: PipeId) -> bool {
        self.att(pipe.0).is_some_and(|a| !a.unattached())
    }

    /// Whether the join of `pipe` completed: `Ok` once it was confirmed
    /// (the outbound pipe ACTIVE, or an inbound-only pipe open), the error
    /// once it failed, the attachment is gone or the session ended; `None`
    /// while it is pending.
    pub fn pipe_joined(&self, pipe: PipeId) -> Option<Result<(), PipeError>> {
        if let Some(e) = self.lost() {
            return Some(Err(PipeError::SessionLost(e)));
        }
        let Some(a) = self.att(pipe.0).filter(|a| !a.unattached()) else {
            return Some(Err(PipeError::UnknownPipe));
        };
        if a.failed() {
            return Some(Err(PipeError::Failed(
                a.failure().unwrap_or(PipeFailure::Aborted),
            )));
        }
        if pipe.0 == 0 {
            // The bootstrap pair joins with establishment.
            return self.is_established().then_some(Ok(()));
        }
        match (a.out(), a.inp()) {
            (Some(o), _) if o.confirmed() => Some(Ok(())),
            (Some(o), _) => {
                (!o.live_or_held()).then(|| Err(PipeError::Failed(PipeFailure::Aborted)))
            }
            (None, Some(i)) => {
                (!matches!(i.state(), InState::Joining | InState::Deferred)).then_some(Ok(()))
            }
            (None, None) => Some(Err(PipeError::UnknownPipe)),
        }
    }

    /// Whether the peer attached `pipe`: `Ok` for pipe 0 once established,
    /// for a pipe the peer joined, and for one of our joins once confirmed
    /// and acknowledged (any lane of the outbound pipe) or, inbound only,
    /// once a record arrived; the error of [`Self::pipe_joined`], or
    /// [`PipeError::Failed`] when its direction ended or is being removed
    /// first; `None` while it is pending.
    pub fn pipe_attached(&self, pipe: PipeId) -> Option<Result<(), PipeError>> {
        if let Err(e) = self.pipe_joined(pipe)? {
            return Some(Err(e));
        }
        let a = self.att(pipe.0)?;
        if a.peer_attached() {
            return Some(Ok(()));
        }
        // A pipe being removed (draining) is never attached any more.
        let live = match a.out() {
            Some(o) => o.is_live() && o.public_state() != OutboundState::Draining,
            None => a.inp().is_some_and(|i| i.state() != InState::Ended),
        };
        (!live).then(|| {
            Err(PipeError::Failed(
                a.failure().unwrap_or(PipeFailure::Aborted),
            ))
        })
    }

    pub(crate) fn expire_join(&mut self, id: u64, now: Instant) -> Option<PipeFailure> {
        let now = self.join_clock(now);
        let deadline = self.att(id)?.attach_by()?;
        if now < deadline.at() {
            return None;
        }
        let cause = deadline.cause();
        self.fail_attachment(id, cause.clone(), now);
        self.after_pipe_change(now);
        Some(cause)
    }

    /// Whether the pipe ended: `Ok` once none of its halves is live any
    /// more (closed or ended) or the session no longer knows it,
    /// the failure's [`PipeError`] when it failed,
    /// [`PipeError::SessionLost`] when the
    /// session ended while a half was live; `None` while a half is live.
    /// A pipe the core no longer holds reads as `Ok` here: its end is in
    /// the snapshot [`Self::pipe_final`] hands to a handle.
    pub fn pipe_closed(&self, pipe: PipeId) -> Option<Result<(), PipeError>> {
        let Some(a) = self.att(pipe.0).filter(|a| !a.unattached()) else {
            return Some(Ok(()));
        };
        if a.failed() {
            return Some(Err(PipeError::Failed(
                a.failure().unwrap_or(PipeFailure::Aborted),
            )));
        }
        let out_live = a.out().is_some_and(|o| {
            !matches!(o.state(), OutState::Failed | OutState::Closed)
                || o.graceful_shutdown_pending()
        });
        let in_live = a.inp().is_some_and(|i| i.state() != InState::Ended);
        if !out_live && !in_live {
            return Some(Ok(()));
        }
        self.lost().map(|e| Err(PipeError::SessionLost(e)))
    }

    /// Whether removing `pipe` leaves a direction without a pipe while
    /// streams are open: the case an application is warned of.
    pub fn removal_strands_streams(&self, pipe: PipeId) -> bool {
        if self.streams.len() == 0 {
            return false;
        }
        let pipes = self.pipes();
        let others = pipes.iter().filter(|p| p.pipe != pipe);
        let (mut out, mut inb) = (false, false);
        for p in others {
            out |= matches!(
                p.outbound,
                Some(OutboundState::Active | OutboundState::Joining | OutboundState::Suspect)
            );
            inb |= p.inbound == Some(InboundState::Open);
        }
        !out || !inb
    }

    /// Marks the first pipe as on the secure carrier with `mode`, keeping
    /// the configured Secret Flags, for tests of the parameter checks
    /// ([`Self::set_secure_first_pipe`] also selects the exporter).
    #[cfg(feature = "test-hooks")]
    pub fn debug_secure_first_pipe(&mut self, mode: RecordMode) {
        self.first_pipe_mode = Some(mode);
    }

    /// Whether an interval without a live inbound pipe is open (its
    /// acknowledgements give no samples), for tests.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn debug_deaf(&self) -> bool {
        self.mp
            .as_deref()
            .and_then(Mp::no_inbound)
            .is_some_and(|(_, end)| end.is_none())
    }

    /// One attachment's quality, `None` when unknown.
    pub fn pipe_info(&self, pipe: PipeId) -> Option<PipeStats> {
        let a = self.att(pipe.0).filter(|a| !a.unattached())?;
        Some(self.info_of(a, self.path_gate(), self.now))
    }

    /// The RTT estimates of an attachment's outbound pipe and their source:
    /// source, smoothed RTT, variation, minimum and
    /// latest sample, all `None` before the first sample.
    pub(in crate::proto::session) fn rtt_of(&self, o: Option<&OutPipe>) -> RttView {
        let none = RttView::default();
        if self.mp.is_some() {
            let Some(o) = o else {
                return none;
            };
            let min = o.min_rtt();
            let est = o.est();
            return if est.sampled {
                RttView {
                    source: Some(RttSource::Ack),
                    srtt: Some(est.srtt),
                    rttvar: Some(est.rttvar),
                    min,
                    latest: est.latest,
                    latest_at: est.last_sample,
                }
            } else if let Some(r) = o.carrier_rtt() {
                RttView {
                    source: Some(RttSource::Kernel),
                    srtt: Some(r),
                    min,
                    ..none
                }
            } else {
                none
            };
        }
        // A single pipe: its acknowledgements, the carrier, or the
        // session's QX_PING and credit-loop samples.
        let min = self.session_rtt_min();
        if let Some(est) = o
            .map(OutPipe::est)
            .filter(|e| self.pipe_ack.is_some() && e.sampled)
        {
            RttView {
                source: Some(RttSource::Ack),
                srtt: Some(est.srtt),
                rttvar: Some(est.rttvar),
                min,
                latest: est.latest,
                latest_at: est.last_sample,
            }
        } else if let Some(r) = self.carrier_rtt {
            RttView {
                source: Some(RttSource::Kernel),
                srtt: Some(r),
                min,
                ..none
            }
        } else if let Some(r) = self.srtt.or(self.loop_min.get()) {
            RttView {
                source: Some(RttSource::Ping),
                srtt: Some(r),
                rttvar: self.ping_rttvar(),
                min,
                latest: self.ping_latest(),
                latest_at: self.ping_latest_at(),
            }
        } else {
            none
        }
    }

    fn info_of(
        &self,
        a: &Attachment,
        gate: Option<crate::proto::session::tier::Gate>,
        now: Instant,
    ) -> PipeStats {
        let o = a.out();
        let i = a.inp();
        let q = o.and_then(OutPipe::quality).unwrap_or_default();
        let single = self.mp.is_none();
        // Rates, positions acknowledged and one-way delays need
        // acknowledgements.
        let acked = o.filter(|_| !single || self.pipe_ack.is_some());
        let rtt = self.rtt_of(o);
        let since = |t: Instant| now.saturating_duration_since(t);
        let tier = a.tier();
        let (send_priority, send_priority_source) = tier.send_priority();
        let created = [q.joined_at, i.map(InPipe::opened_at)]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(now);
        let health = self.pipe_health(PipeId(a.id())).unwrap_or_default();
        let cover = self.pipe_injection_counts(a.id());
        let (record_splits, record_split_rejected_overhead_limit) =
            self.record_split_counts(Some(a.id()));
        let (accounts, local_accounts, clipped_bytes) = self.shape_account_stats(a.id());
        PipeStats {
            accounts,
            local_accounts,
            clipped_bytes,
            record_splits,
            record_split_rejected_overhead_limit,
            injection_accepted_requests: cover.accepted,
            injection_rejected_requests: cover.rejected(),
            injection_target_met_requests: cover.target_met,
            injection_rejected_disabled: cover.disabled,
            injection_rejected_rate_limit: cover.rate_limit,
            injection_rejected_clipped_room: cover.clipped_room,
            injection_rejected_insufficient_credit: cover.insufficient_credit,
            injection_rejected_overhead_limit: cover.overhead_limit,
            accounting: a.accounting().map(|ledger| ledger.snapshot()),
            record_mode: self.pipe_record_mode(PipeId(a.id())),
            pipe: PipeId(a.id()),
            member: self.member_for_pipe(PipeId(a.id())),
            local: a.joiner_local(),
            peer_attached: a.peer_attached(),
            fate_group: a.fate_group(),
            inbound: i.map(|p| p.state().public()),
            outbound: o.map(OutPipe::public_state),
            attached_for: since(created),
            epoch: self.pipe_epoch(a.id()),
            replace_by: self.pipe_replace_by(a.id()),
            suspect_count: q.suspect_count,
            failure_count: u64::from(a.failed()),
            failure: a.failure(),
            label: a.label().cloned(),
            carrier: a.carrier(),
            variant: a.variant().cloned(),
            send_priority,
            send_priority_source,
            standby: a.standby(),
            standby_source: tier.standby().1,
            held: tier.held(),
            held_by: crate::proto::session::HoldSource::of(tier.hold_sources()),
            hold_settled: tier.hold_sources().0 && a.hold_settle().settled,
            receive_priority: tier.receive_priority(),
            receive_standby: tier.receive_standby(),
            request_seq: tier.seq(),
            peer_request: tier
                .peer_request()
                .map(|(standby, priority)| PipeRequest { priority, standby }),
            weight: tier.weight(),
            probation_until: self.probation_end(a),
            in_probation: q.in_probation,
            revalidating: q.revalidating,
            // A single pipe carries everything while the session lives.
            eligible: if single {
                o.is_some_and(OutPipe::is_live)
            } else {
                gate.is_some_and(|g| g.admits(a))
            },
            receive_quality: i.map(|_| self.receive_quality(a, now)),
            rtt_source: rtt.source,
            protocol_rtt: acked.and_then(|o| {
                let est = o.est();
                let at = est.last_sample?;
                let validity = self
                    .config
                    .scheduling
                    .rtt_evidence_validity
                    .unwrap_or(super::estimator::RTT_EVIDENCE_WINDOW);
                #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
                let validity = est
                    .fixture
                    .as_ref()
                    .and_then(|f| f.fixture_rtt_validity)
                    .unwrap_or(validity);
                (now.saturating_duration_since(at) < validity
                    && health.send_evidence.is_some_and(|e| at >= e.since))
                .then_some((at, est.srtt, validity))
            }),
            protocol_min_rtt: acked.and_then(|o| {
                let estimated = || {
                    let (at, value) = o.est().min_rtt.observation()?;
                    let validity = self
                        .config
                        .scheduling
                        .min_rtt_evidence_validity
                        .unwrap_or(super::filter::LOOP_SPAN);
                    Some((at, value, validity))
                };
                #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
                let sample = o
                    .est()
                    .fixture
                    .as_ref()
                    .and_then(|f| f.fixture_baseline_rtt)
                    .or_else(estimated);
                #[cfg(not(all(feature = "test-hooks", feature = "tokio", not(loom))))]
                let sample = estimated();
                let (at, value, validity) = sample?;
                (now.saturating_duration_since(at) < validity
                    && health.send_evidence.is_some_and(|e| at >= e.since))
                .then_some((at, value, validity))
            }),
            ack_delivery: acked
                .and_then(|o| o.est().ack_delivery())
                .filter(|sample| sample.current(now, &health)),
            health,
            delivery_version: acked.map_or(0, |o| o.est().delivery_version),
            smoothed_rtt: rtt.srtt,
            latest_rtt: rtt.latest,
            since_last_rtt: rtt.latest.and(rtt.latest_at).map(since),
            min_rtt: rtt.min,
            rttvar: rtt.rttvar,
            one_way_delay: acked.filter(|o| o.est().sampled).map(|o| self.owd(o)),
            delivery_rate: acked.map(|o| o.est().rate),
            queued_bytes: o.and_then(OutPipe::reported_unsent),
            queue_delay: acked.and_then(OutPipe::queue_delay),
            writable: o.is_some_and(OutPipe::stream_open),
            saturated: !single && o.is_some() && self.tier_saturated(a),
            bytes_in_flight: acked.map(OutPipe::in_flight),
            bytes_sent: o.map_or(0, OutPipe::bytes_written),
            bytes_received: i.map_or(0, InPipe::bytes_received),
            bytes_acked: acked.map(OutPipe::acked),
            records_sent: o.map_or(0, OutPipe::records),
            records_received: i.map_or(0, InPipe::records),
            bytes_reinjected: q.bytes_reinjected,
            bytes_lost: acked.map(OutPipe::lost),
            records_lost: acked.map(|o| {
                let (lost, sent) = (u128::from(o.lost()), u128::from(o.bytes_written()));
                if sent == 0 {
                    0
                } else {
                    u64::try_from((lost * u128::from(o.records())).div_ceil(sent))
                        .unwrap_or(u64::MAX)
                }
            }),
            carrier_sample: None,
            carrier_loss: None,
            bytes_duplicate_received: i.map_or(0, InPipe::dup_bytes),
            bytes_opportunistic: q.bytes_opportunistic,
            bytes_redundant: q.bytes_redundant,
            pings_sent: q.pings_sent,
            pings_answered: q.pings_answered,
            since_last_ack: acked.map(|o| since(o.last_advance())),
            since_last_receive: i
                .filter(|p| p.records() > 0)
                .map(|p| since(p.last_record())),
            since_last_traffic: (o.is_some_and(OutPipe::is_live) || i.is_some_and(InPipe::is_live))
                .then(|| since(a.traffic_at().unwrap_or(created).max(created))),
            lanes_out: o.map_or(0, OutPipe::lane_count),
            lanes_in: i.map_or(0, InPipe::lane_count),
            lanes_refused: o.and_then(OutPipe::lanes).map_or(0, OutLanes::refused),
            lanes: crate::proto::session::lanes::lane_infos(o, i, acked.is_some()),
        }
    }

    /// A write call's progress on an outbound pipe: the one report of both
    /// driver styles, from which the pipe's write-stall clock runs and the
    /// bottleneck that marks its rate samples comes. The scheduler uses only
    /// pipes whose carrier did not refuse bytes; a pipe whose call runs
    /// longer than its size takes at its rate, or whose carrier refuses
    /// bytes while bytes wait for it, is suspected.
    pub fn pipe_write(&mut self, at: impl Into<LaneId>, write: PipeWrite, now: Instant) {
        let at = at.into();
        let pipe = at.pipe;
        if at.lane.0 != 0 {
            self.lane_write(pipe.0, at.lane.0, &write, now);
            return;
        }
        self.tick(now);
        if self.mp.is_none() {
            // Outside multipath only rate samples depend on it, and only
            // with pipe acknowledgement: no scan of the scheduled streams
            // otherwise.
            let has_data = self.pipe_ack.is_some() && self.data_waiting();
            if let Some(o) = self.out_mut(pipe.0) {
                o.write_progress(&write, has_data, false, now);
            }
            return;
        }
        let has_data = self.has_ready_stream_data();
        let waits = write.refused && write.end.is_some() && self.bytes_wait_for(pipe.0);
        if let Some(o) = self.out_mut(pipe.0) {
            o.write_progress(&write, has_data, waits, now);
            if o.state() == OutState::Suspect && o.open() {
                self.try_recover_pipe(pipe.0, now);
            }
        }
    }

    /// Declares whether the pipe's carrier has a low-water mark
    /// (`TCP_NOTSENT_LOWAT`, [`SessionCore::notsent_lowat`]), an optional carrier
    /// capability: the carrier queue limiter does not pace it. When it stops
    /// taking bytes it may still hold up to the mark plus the last write, which
    /// the driver reports as U ([`SessionCore::pipe_write`]); carriers that
    /// report their unsent bytes ([`SessionCore::set_pipe_unsent`]) are judged by
    /// that count instead. Drivers declare it before the pipe's first write.
    pub fn set_pipe_low_water(&mut self, pipe: PipeId, on: bool) {
        let now = self.now;
        if let Some(o) = self.out_mut(pipe.0)
            && o.set_low_water(on)
        {
            o.unpace(now);
            self.set_pacing_deadline(pipe.0, None);
            self.quality_sample(pipe.0, now);
        }
    }

    /// The carrier's unsent bytes (for example `tcpi_notsent_bytes`), when
    /// the adapter can report them: reporting them
    /// declares the capability, and the carrier queue limiter no longer
    /// paces the pipe.
    pub fn set_pipe_unsent(&mut self, at: impl Into<LaneId>, bytes: u64, now: Instant) {
        let at = at.into();
        let pipe = at.pipe.0;
        self.tick(now);
        if let Some(o) = self.out_mut(pipe)
            && o.set_lane_unsent(at.lane.0, bytes, now)
        {
            o.unpace(now);
            self.set_pacing_deadline(pipe, None);
            self.quality_sample(pipe, now);
        }
        if self.out_ref(pipe).is_some_and(OutPipe::gated) {
            // A lower count may lift the bound before its re-check.
            self.backlog_room(pipe, now);
        }
    }

    /// The carrier of lane `at` took `bytes` of the batch being written
    /// there (the driver tells the bytes of its write calls, at the latest
    /// before it takes the lane's next batch): what is left of the batch
    /// stays in `Q_p`, the bytes of the write calls in progress, until the
    /// carrier took it all. `now` is when the carrier took them: the linger
    /// of a close runs from the delivery of `CONNECTION_CLOSE`.
    pub fn pipe_written(&mut self, at: impl Into<LaneId>, bytes: u64, now: Instant) {
        self.tick(now);
        let at = at.into();
        if let Some(o) = self.out_mut(at.pipe.0) {
            o.written(at.lane.0, bytes);
        }
        // Pipe 0's first batch carries the local parameters: once the
        // carrier took it whole, the local half of the handshake is done.
        if at.pipe.0 == 0
            && at.lane.0 == 0
            && !self.params_written
            && self.out_ref(0).is_some_and(OutPipe::parameters_written)
        {
            // Only a local completion races the absolute deadline. Input
            // already available to the driver precedes the timer verdict.
            if self.state == State::Establishing
                && self.handshake_deadline.is_some_and(|d| now >= d)
            {
                self.set_error(SessionError::HandshakeTimeout);
                self.closed_now();
                return;
            }
            self.params_written = true;
            self.settle_establishment(now);
        }
        if self.state == State::Closing {
            self.check_output_handoff();
        }
        self.settle_pipe(at.pipe.0, now);
        // The linger runs from the delivery of CONNECTION_CLOSE to the
        // carriers, not from its queueing.
        if self.state == State::Closing && self.close_handed_off() {
            if !self.linger_from_delivery {
                self.linger_from_delivery = true;
                self.start_read_wait(self.now);
                self.linger_deadline = Some(self.now + self.linger_timeout());
            }
            // The peer may already have ended its input while the final
            // write was pending. Its EOF alone cannot retire this carrier.
            self.maybe_closed(now);
        }
    }

    // ---- failure detection ----------------------------------------------------------

    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fn fixture_stall_evidence(
        &mut self,
        id: PipeId,
        cost: Duration,
        waiting: bool,
        now: Instant,
    ) -> Result<(), &'static str> {
        self.tick(now);
        if !self
            .pipe_health(id)
            .is_some_and(|health| health.peer_attached && health.send.settled)
        {
            return Err("relative stall fixture requires a settled outbound pipe");
        }
        let peer_mad = self
            .mp
            .as_deref()
            .ok_or("multipath was not negotiated")?
            .peer_mad();
        self.out_mut(id.get())
            .ok_or("fixture pipe has no writer")?
            .fixture_stall_evidence(now, cost, peer_mad, waiting);
        Ok(())
    }

    /// `T_suspect` of an outbound pipe's own costs. Other consumers of the
    /// threshold (idle copies and ACK routing) share it.
    pub(in crate::proto::session) fn absolute_stall_limit(&self, o: &OutPipe) -> Duration {
        let cost = o.stall_cost(self.mp().peer_mad);
        o.detection().0.max(cost.saturating_mul(2))
    }

    /// When a write stall of pipe `id` makes it suspect, if it has one: the
    /// bytes the carrier was handed may take their time.
    fn write_stall_due(&self, id: u64, o: &OutPipe) -> Option<Instant> {
        let stall = self.write_stall(id, o)?;
        let cost = o.write_cost(stall.bytes, self.mp().peer_mad);
        let limit = self.absolute_stall_limit(o).max(cost.saturating_mul(2));
        stall.from.checked_add(limit)
    }

    /// `T_fail` of an outbound pipe under the suspect floor `floor`.
    fn stall_fail_limit(&self, o: &OutPipe, floor: Duration) -> Duration {
        let cost = o.stall_cost(self.mp().peer_mad);
        Duration::from_secs(2)
            .max(floor)
            .max(cost.saturating_mul(8))
    }

    /// When a pipe that entered DRAINING at `since` fails.
    fn drain_due(&self, o: &OutPipe, since: Instant) -> Option<Instant> {
        since.checked_add(self.stall_fail_limit(o, o.detection().0))
    }

    fn ack_stall_from(&self, out: &OutPipe, inbound_live: bool) -> Option<Instant> {
        inbound_live
            .then(|| out.ack_stall_from(self.mp().detect_from))
            .flatten()
    }

    /// Current delivery proof shared by stall detection and prefix repair.
    /// Tier and writer admission for a particular range are checked by the scheduler.
    pub(super) fn delivery_reference(
        &self,
        a: &Attachment,
        inbound_live: bool,
        now: Instant,
    ) -> Option<(Instant, Duration)> {
        let o = a.out()?;
        let health = self.pipe_health(PipeId(a.id()))?;
        if !inbound_live
            || !health.peer_attached
            || !health.send.settled
            || !o.confirmed()
            || !o.usable(false)
            || !self.class().is_some_and(|class| class.usable(a))
        {
            return None;
        }
        let cost = o.proven_cost(self.mp().peer_mad);
        let proof = o.delivery_proof_at(now, cost)?;
        if self
            .ack_stall_from(o, inbound_live)
            .is_some_and(|at| now.saturating_duration_since(at) >= cost)
            || self
                .write_stall_due(a.id(), o)
                .is_some_and(|due| due <= now)
        {
            return None;
        }
        Some((proof, cost))
    }

    pub(super) fn suspect_deadline(
        &self,
        id: u64,
        o: &OutPipe,
        inbound_live: bool,
        now: Instant,
    ) -> Option<(Instant, PipeHealthReason)> {
        let absolute = self.absolute_stall_limit(o);
        let write = self
            .write_stall_due(id, o)
            .map(|due| (due, PipeHealthReason::WriteStall));
        let ack = self
            .ack_stall_from(o, inbound_live)
            .and_then(|at| {
                let floor = o.detection().0;
                let limit = if o.state() == OutState::Active
                    && o.confirmed()
                    && absolute > floor
                    && self.atts.len() > 1
                {
                    // Only a cheaper pipe: a pipe being withdrawn cannot
                    // withdraw another by its stale proof.
                    let own = (o.proven_cost(self.mp().peer_mad), id);
                    let reference = self
                        .atts
                        .iter()
                        .filter(|a| a.id() != id)
                        .filter_map(|a| {
                            let (proof, cost) = self.delivery_reference(a, inbound_live, now)?;
                            (proof > at).then_some((cost, a.id()))
                        })
                        .filter(|&reference| reference < own)
                        .min();
                    // However fast the reference is, the pipe's bytes take
                    // their time.
                    reference.map_or(absolute, |(cost, _)| {
                        let own = o.proven_time().saturating_mul(2);
                        absolute.min(cost.saturating_mul(3).max(own).max(floor))
                    })
                } else {
                    absolute
                };
                at.checked_add(limit)
            })
            .map(|due| (due, PipeHealthReason::AckStall));
        match (ack, write) {
            (Some(a), Some(w)) if w.0 < a.0 => Some(w),
            (a, w) => a.or(w),
        }
    }

    /// The write stall of pipe `id`, if it has one.
    fn write_stall(&self, id: u64, o: &OutPipe) -> Option<WriteStall> {
        o.write_stall(|| self.bytes_wait_for(id).then_some(self.now))
    }

    /// Whether bytes wait for an unwritable pipe: stream data within its flow-control limits is
    /// bound to it, or the endpoint has stream data within its limits or reinjection (whose bytes
    /// were charged to session credit when first sent) to send and it is the only live outbound
    /// pipe that may carry them: the only one neither suspect nor penalized, standby pipes and
    /// lower tiers included. Another such pipe counts whether or not its carrier takes bytes at the
    /// moment: two pipes that a bulk sender keeps full do not wait for each other, and a pipe whose
    /// path went dark is found by its ack stall; a suspect or penalized pipe is never waited for on
    /// account of that data. Data the pipe's own rate limiter holds back does not wait for its
    /// carrier.
    pub(in crate::proto::session) fn bytes_wait_for(&self, id: u64) -> bool {
        if self.out_ref(id).is_some_and(OutPipe::limiter_held) {
            return false;
        }
        if self.data_bound_to(id) {
            return true;
        }
        if !self.out_ref(id).is_some_and(OutPipe::may_carry) {
            return false;
        }
        let others = self
            .atts
            .iter()
            .any(|a| a.id() != id && a.out().is_some_and(OutPipe::may_carry));
        if others {
            return false;
        }
        self.has_ready_stream_data() || self.ledger().is_some_and(|l| l.any_lost())
    }

    /// Whether stream data that can be sent is bound to pipe `id`
    /// (`affinity`).
    fn data_bound_to(&self, id: u64) -> bool {
        if self.streams.send_flow().used >= self.streams.send_flow().max {
            return false;
        }
        self.streams.queue().keys().any(|k| {
            self.streams.send(k).is_some_and(|s| {
                s.mp().bound == Some(id)
                    && (!s.buf.is_empty() || s.preamble_left > 0)
                    && s.offset < s.max_data
            })
        })
    }

    /// Records since when bytes wait for unwritable pipes (called before
    /// the clock moves).
    pub(in crate::proto::session) fn refresh_waiting(&mut self) {
        if self.mp.is_none() {
            return;
        }
        let now = self.now;
        for i in 0..self.atts.len() {
            let a = self.atts.at(i);
            let id = a.id();
            if a.out().is_some_and(OutPipe::refusing_unclocked)
                && self.bytes_wait_for(id)
                && let Some(o) = self.atts.at_mut(i).out_mut()
            {
                o.refused_since(now);
            }
        }
    }

    /// When a suspect pipe fails, if it still stalls: by the ack or the
    /// write stall that started first (ack stalls only while an inbound pipe
    /// is live), under the detection settings held on entry to SUSPECT.
    ///
    /// The peer's acknowledgements wait behind the data it sends: while that
    /// arrives, a late one is no failure. With another ACTIVE pipe to take
    /// over, that postpones the failure up to the limit of the last pipe.
    pub(super) fn failure_due(&self, id: u64, o: &OutPipe, inbound_live: bool) -> Option<Instant> {
        let ack = self.ack_stall_from(o, inbound_live);
        let write = self.write_stall(id, o).map(|stall| stall.from);
        let (from, quiet) = match (ack, write) {
            (Some(ack), write) if write.is_none_or(|write| ack <= write) => {
                (ack, o.data_at().map_or(ack, |at| at.max(ack)))
            }
            (_, write) => (write?, write?),
        };
        let (floor, setting) = o.held_detection();
        let fail = self.stall_fail_limit(o, floor);
        let dead = match setting {
            crate::DeadTimeout::Off => return None,
            crate::DeadTimeout::After(timeout) => {
                let cost = o.stall_cost(self.mp().peer_mad);
                timeout.max(floor).max(cost.saturating_mul(2))
            }
            crate::DeadTimeout::Auto if self.mp().resume => fail,
            crate::DeadTimeout::Auto => {
                let idle = self
                    .idle_timeout()
                    .unwrap_or(crate::proto::session::DEFAULT_MAX_IDLE_TIMEOUT);
                fail.max(idle / 2)
            }
        };
        if self.other_active(id) {
            let last = from.checked_add(dead.max(fail));
            quiet.checked_add(fail).into_iter().chain(last).min()
        } else {
            quiet.checked_add(dead)
        }
    }

    /// Whether another outbound pipe than `id` is ACTIVE.
    fn other_active(&self, id: u64) -> bool {
        self.atts.iter().any(|a| {
            a.id() != id
                && a.out()
                    .is_some_and(|o| o.state() == OutState::Active && !o.out_closed())
        })
    }

    /// The pipe timers already drive suspicion and reinjection. Leave them
    /// running only for retained data that has somewhere else to go.
    pub(in crate::proto::session) fn close_recovery_pending(&self, now: Instant) -> bool {
        if self.mp.is_none() || !self.atts.any_in_live() {
            return false;
        }
        self.atts.iter().any(|a| {
            a.out().is_some_and(|o| {
                o.is_live()
                    && matches!(o.state(), OutState::Active | OutState::Draining)
                    && !o.suspect_mark()
                    && o.stream_pending()
                    && self.suspect_deadline(a.id(), o, true, now).is_some()
            }) && self
                .atts
                .iter()
                .any(|other| other.id() != a.id() && self.repair_destination(other.id()))
        })
    }

    /// The deadline at which a pipe's state changes next, and the change.
    fn pipe_deadline(&self, a: &Attachment, inbound_live: bool, now: Instant) -> Option<Instant> {
        let mut next: Option<Instant> = None;
        // A deadline beyond the clock's range never comes.
        let mut at = |t: Option<Instant>| {
            if let Some(t) = t {
                next = Some(next.map_or(t, |n: Instant| n.min(t)));
            }
        };
        if let Some(o) = a.out().filter(|o| o.is_live()) {
            match o.state() {
                OutState::Active | OutState::Draining if !o.suspect_mark() => {
                    at(self
                        .suspect_deadline(a.id(), o, inbound_live, now)
                        .map(|(due, _)| due));
                }
                OutState::Suspect if o.confirmed() => {
                    at(self.failure_due(a.id(), o, inbound_live));
                }
                _ => {}
            }
            if let Some(since) = o.drain_since() {
                at(self.drain_due(o, since));
            }
            // Probes of idle pipes; an owed PIPE_PING waits only for the
            // rate limit (writing it is the transmit path's business).
            if let Some(since) = o.ping_wanted() {
                let slots = self.mp().ping_slots(now).min(self.requests.available(now));
                if slots < self.atts.len() && self.ping_contender(a, self.shape.as_deref()) {
                    let rank = self.ping_rank(a.id(), since, self.shape.as_deref());
                    if rank > slots {
                        at(self
                            .mp()
                            .pings
                            .slots_at(now, rank)
                            .zip(self.requests.slots_at(now, rank))
                            .map(|(a, b)| a.max(b)));
                    }
                }
            } else if o.state() != OutState::Draining {
                at(self.probe_due(a, o, now));
            }
            // Probation: its end changes the tier gate, and its probes.
            // The end of the reinjection hold lets reinjected data go.
            at(o.reinject_hold_after(now));
            // A due end or probe fires at once: nothing else ends a
            // probation.
            at(self.probation_deadline(a, now));
        }
        if let Some(p) = a.inp() {
            at(p.linger_until().filter(|_| p.is_live()));
            if let Some(limit) = self.silence_limit(a) {
                at(p.last_progress().checked_add(limit));
            }
        }
        at(a.attach_by().map(JoinDeadline::at));
        if !a.graceful_shutdown_pending() {
            at(a.retire_at());
        }
        next
    }

    /// The detection settings of the outbound pipe `id`: its options',
    /// else the session's, and the seed of its idle-probe draws (the test
    /// hook's mixed with the ID, else random).
    pub(in crate::proto::session) fn detection(
        &self,
        id: u64,
        opts: Option<&PipeOptions>,
    ) -> crate::proto::session::pipes::Detection {
        let c = &self.config;
        let own = opts.map(PipeOptions::own_liveness).unwrap_or_default();
        crate::proto::session::pipes::Detection {
            suspect_floor: own.suspect_floor.or(c.scheduling.liveness.suspect_floor),
            dead_timeout: dead_timeout_of(
                &c.scheduling.liveness,
                own.dead_timeout,
                self.att(id)
                    .is_some_and(Attachment::carrier_reports_failure),
            ),
            probe_interval: own.period(),
            probe_jitter: own.probe_jitter.own(),
            probe_seed: configured!(None::<u64>, c.test_hooks.probe_seed)
                .map_or_else(crate::proto::session::random_u64, |s| {
                    s ^ id.wrapping_mul(0x9e37_79b9_7f4a_7c15)
                }),
        }
    }

    /// When the outbound pipe `o` of `a` is due for a `PIPE_PING`, measured
    /// from its last ack-eliciting byte or from when it became ACTIVE;
    /// `None` when it is never probed for idleness.
    ///
    /// The wait is `probe_wait`'s. While the session
    /// is busy, a standby pipe and a pipe of a less-preferred tier than the
    /// most-preferred usable one are probed every `standby_probe`, a fixed
    /// period, when that is shorter. A deadline beyond the clock's range
    /// never comes.
    fn probe_due(&self, a: &Attachment, o: &OutPipe, now: Instant) -> Option<Instant> {
        let last = o.last_eliciting();
        let idle = self.probe_wait(a, o);
        if a.held() {
            // A held direction is probed every `standby_probe`, busy or not,
            // even with standby probing off.
            let held = self.held_probe();
            return last.checked_add(idle.map_or(held, |i| i.min(held)));
        }
        if let Some(backup) = self.config.standby_probe()
            && idle.is_none_or(|i| backup < i)
            && now < self.mp().busy_until
            && self.is_backup(a)
        {
            return last.checked_add(backup);
        }
        last.checked_add(idle?)
    }

    /// The session's probe interval of idle pipe pairs in effect; `None`
    /// when off. Automatic, the probes of an idle session are as far apart
    /// as its keep-alive may be, so that two ends which agreed on a long
    /// idle timeout are left alone that long.
    pub(crate) fn probe_interval(&self) -> Option<Duration> {
        self.config
            .scheduling
            .liveness
            .probe_interval
            .map(|k| match k {
                Cap::Fixed(k) => k,
                Cap::Auto => self.idle_timeout().map_or(MAX_ONE_WAY_PROBE, |idle| {
                    (idle / 2).max(Duration::from_secs(1))
                }),
            })
    }

    /// The current idle-probe wait of the outbound pipe `o` of `a`; `None` when it is not probed
    /// for idleness. k is the pipe's interval, else the session's (zero: none); an attachment
    /// without an outbound direction at the peer uses at most the 15 s constant, and is always
    /// probed. The deadline is measured to the carrier: `k_eff` = max(1 s, k - `H_p`), `H_p` the longest
    /// shaping delay of one record as bounded when the wait starts. With the jitter j and the
    /// wait's draw u the wait is `k_eff` (1 - j u), and `k_eff` u for the first wait of a bootstrap
    /// pipe (no `PIPE_PING` sent on it by either end) when j > 0; a joined pipe carried the joiner's
    /// `PIPE_PING`, so both of its ends draw as usual.
    #[allow(
        clippy::many_single_char_names,
        reason = "names follow the probe-wait formula: k interval, j jitter, u draw, h hold, f factor"
    )]
    fn probe_wait(&self, a: &Attachment, o: &OutPipe) -> Option<Duration> {
        let (interval, jitter, u, usual) = o.probe_settings();
        // The pipe's interval, else the session's; off: no idle probes.
        let k = interval.map_or_else(|| self.probe_interval(), Period::duration);
        let k = if a.inp().is_none() {
            k.map_or(MAX_ONE_WAY_PROBE, |k| k.min(MAX_ONE_WAY_PROBE))
        } else {
            k?
        };
        // Every interval is at least 1 s (Config::validate, PipeOptions).
        let h = o.probe_hold(|| self.hold_bound(a.id()));
        let k = k.saturating_sub(h).max(Duration::from_secs(1));
        let j = jitter.unwrap_or(self.config.scheduling.liveness.probe_jitter);
        if j <= 0.0 {
            return Some(k);
        }
        let f = if usual { 1.0 - j * u } else { u };
        Some(Duration::try_from_secs_f64(k.as_secs_f64() * f).unwrap_or(k))
    }

    /// `H_p` of pipe `pipe`: the longest time one record that carries no
    /// urgent frame may be held between being built and being handed to
    /// the carrier, as bounded now (when a probe wait starts): the shaping
    /// limits' bound on one delay and on the rest of the total; zero
    /// unless the pipe is shaped with plans.
    fn hold_bound(&self, pipe: u64) -> Duration {
        self.shape
            .as_deref()
            .map_or(Duration::ZERO, |s| s.probe_hold(pipe))
    }

    /// Whether the session is quiet: no traffic frame sent or received
    /// within the busy window.
    pub(in crate::proto::session) fn is_quiet(&self, now: Instant) -> bool {
        self.mp.as_deref().is_some_and(|mp| now >= mp.busy_until)
    }

    /// A standby pipe, or a pipe of a less-preferred tier than the
    /// most-preferred tier with a usable pipe.
    fn is_backup(&self, a: &Attachment) -> bool {
        a.standby()
            || self
                .views()
                .tiers()
                .first()
                .is_some_and(|t| a.send_tier() > t.priority)
    }

    /// A traffic frame (STREAM, `RESET_STREAM`, `RESET_STREAM_AT`,
    /// `STOP_SENDING` or DATAGRAM) was sent or received on pipe `id`: the
    /// pipe's traffic clock restarts, and the session is busy for the
    /// busy window. A quiet session that becomes busy probes at once
    /// each backup pipe without an ack-eliciting byte for
    /// `standby_probe`.
    pub(in crate::proto::session) fn note_traffic(&mut self, id: u64, now: Instant) {
        if let Some(a) = self.att_mut(id) {
            a.note_traffic(now);
        }
        let Some(mp) = self.mp.as_deref_mut() else {
            return;
        };
        let quiet = now >= mp.busy_until;
        mp.busy_until = now + BUSY_WINDOW;
        if !quiet {
            return;
        }
        let Some(backup) = self.config.standby_probe() else {
            return;
        };
        for i in 0..self.atts.len() {
            let a = self.atts.at(i);
            let due = a.out().is_some_and(|o| {
                o.is_live()
                    && o.state() != OutState::Draining
                    && o.ping_wanted().is_none()
                    && o.last_eliciting()
                        .checked_add(backup)
                        .is_some_and(|t| now >= t)
            });
            if due
                && self.is_backup(a)
                && let Some(o) = self.atts.at_mut(i).out_mut()
            {
                o.probe(now);
            }
        }
    }

    /// The inbound silence limit `L_in` of an attachment's inbound pipe, when
    /// the rule applies.
    fn silence_limit(&self, a: &Attachment) -> Option<Duration> {
        let p = a.inp()?;
        if p.state() != InState::Open || a.out().is_some() {
            return None;
        }
        let n_in =
            u32::try_from(self.atts.iter().filter(|x| x.in_live()).count()).unwrap_or(u32::MAX);

        let srtt_max = self
            .atts
            .outs()
            .filter(|o| o.is_live())
            .map(|o| o.est().srtt)
            .max()
            .unwrap_or(crate::proto::session::pipes::INITIAL_RTT);
        let slack = Duration::from_secs(2)
            .max(srtt_max * 2)
            .max(p.gap().saturating_sub(MAX_ONE_WAY_PROBE));
        let l_in = MAX_ONE_WAY_PROBE + Duration::from_millis(125) * n_in + slack;
        if n_in <= 1 {
            // The last live inbound pipe gets the last-usable-pipe patience.
            let pto = self
                .atts
                .outs()
                .filter(|o| o.is_live())
                .map(|o| o.est().pto(self.mp().peer_mad))
                .max()
                .unwrap_or_else(|| initial_pto(self.mp().peer_mad));
            let t_suspect = self.config.scheduling.liveness.suspect_floor.max(pto * 2);
            let t_fail = Duration::from_secs(2).max(pto * 8);
            let dead = self
                .idle_timeout()
                .map_or(crate::proto::session::DEFAULT_MAX_IDLE_TIMEOUT / 2, |t| {
                    t / 2
                });
            let own = a.own_liveness().dead_timeout;
            let stall = match dead_timeout_of(
                &self.config.scheduling.liveness,
                own,
                a.carrier_reports_failure(),
            ) {
                // The last live inbound pipe's patience is unlimited.
                crate::DeadTimeout::Off => return None,
                crate::DeadTimeout::After(dt) => t_suspect.max(dt),
                crate::DeadTimeout::Auto if self.mp().resume => t_fail,
                crate::DeadTimeout::Auto => t_fail.max(dead),
            };
            return Some(l_in.max(stall));
        }
        Some(l_in)
    }

    /// Current inbound-silence deadline, isolated from other path timers.
    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fn fixture_silence_deadline(&self, pipe: PipeId) -> Option<Instant> {
        let a = self.att(pipe.0)?;
        a.inp()?.last_progress().checked_add(self.silence_limit(a)?)
    }

    #[cfg(all(any(feature = "blocking", feature = "tokio"), not(loom)))]
    pub(in crate::proto::session) fn mp_input_due(&self, now: Instant) -> bool {
        let Some(mp) = self.mp.as_deref() else {
            return false;
        };
        let inbound_live = self.atts.any_in_live();
        [
            mp.suspension().deadline(),
            self.close_wait_deadline(),
            self.epoch_deadline(),
        ]
        .into_iter()
        .flatten()
        .any(|at| at <= now)
            || self.atts.iter().any(|a| {
                self.pipe_deadline(a, inbound_live, self.now)
                    .is_some_and(|at| at <= now)
            })
    }

    /// The next multipath deadline.
    pub(in crate::proto::session) fn mp_deadline(&self) -> Option<Instant> {
        let mp = self.mp.as_deref()?;
        if self.state >= State::Closing {
            // The close wait keeps acknowledging, reinjecting and detecting
            // failed pipes; nothing else of the multipath layer runs.
            let mut next = self
                .close_wait_deadline()
                .into_iter()
                .chain(mp.ping_recheck)
                .min();
            if self.close_waiting() {
                let (inbound_live, now) = (self.atts.any_in_live(), self.now);
                for a in &self.atts {
                    if let Some(t) = self.pipe_deadline(a, inbound_live, now) {
                        next = Some(next.map_or(t, |n| n.min(t)));
                    }
                }
            }
            return next;
        }
        let now = self.now;
        let inbound_live = self.atts.any_in_live();
        let mut next = [
            mp.ping_recheck,
            mp.acks().copy_due().filter(|&t| t > now),
            mp.suspension().deadline(),
            mp.join_backoff.filter(|_| !mp.deferred.is_empty()),
            self.ack_timer(),
            self.opp_deadline(),
            self.look_deadline(),
            self.tier_deadline(),
            self.epoch_deadline(),
        ]
        .into_iter()
        .flatten()
        .min();
        for a in &self.atts {
            if let Some(t) = a
                .health()
                .and_then(|h| h.deadline(self.config.multipath.stability.hold_for))
            {
                next = Some(next.map_or(t, |n| n.min(t)));
            }
            if let Some(t) = self.pipe_deadline(a, inbound_live, now) {
                next = Some(next.map_or(t, |n| n.min(t)));
            }
        }
        next
    }

    /// Fires the multipath timers due at `now`. A change of state can
    /// make other limits due at once (a suspicion and a failure that fall
    /// due together, a failure that makes another pipe the last of its
    /// direction): the pass repeats until it changes no pipe's state.
    pub(in crate::proto::session) fn mp_timeout(&mut self, now: Instant) {
        self.mp_mut().ping_recheck = None;
        if self.state >= State::Closing {
            if self.close_waiting() {
                // Failure detection and probes go on during the close wait:
                // a pipe that stalls fails, and what it carried is
                // reinjected.
                self.check_pipe_cut(now);
            }
            return;
        }
        if self.resume_timeout_fired(now) {
            return;
        }
        self.epoch_progress(now);
        self.probation_timers(now);
        self.health_timeouts();
        self.look_timeout(now);
        loop {
            const EMPTY: PipeStates = (0, None, None);
            let count = self.atts.len();
            let mut small = [EMPTY; 8];
            let mut large = None;
            let before = if count <= small.len() {
                &mut small[..count]
            } else {
                let storage = self
                    .mp_mut()
                    .pass_states
                    .take()
                    .filter(|storage| storage.len() >= count)
                    .unwrap_or_else(|| vec![EMPTY; count].into_boxed_slice());
                &mut large.insert(storage)[..count]
            };
            for (previous, attachment) in before.iter_mut().zip(self.atts.iter()) {
                *previous = Self::pipe_states(attachment);
            }
            self.check_pipe_cut(now);
            self.probation_timers(now);
            self.refresh_tiers();
            self.try_retire(now);
            self.release_deferred_joins(now);
            let unchanged = self
                .atts
                .iter()
                .map(Self::pipe_states)
                .eq(before.iter().copied());
            let Some(mp) = self.mp.as_mut() else {
                return;
            };
            mp.pass_states = large;
            if self.state >= State::Closing || unchanged {
                return;
            }
        }
    }

    /// Handle non-ACTIVE paths first, then process ACTIVE paths in cost
    /// order. A path withdrawn at this cut cannot be used by a slower path.
    fn check_pipe_cut(&mut self, now: Instant) {
        let mad = self.mp().peer_mad;
        let order = |a: &Attachment| {
            let cost = a
                .out()
                .filter(|o| o.state() == OutState::Active)
                .map_or(Duration::ZERO, |o| o.proven_cost(mad));
            (cost, a.id())
        };
        let mut inline = [(Duration::ZERO, 0); 8];
        let count = self.atts.len();
        let mut overflow;
        let paths = if count <= inline.len() {
            for (slot, a) in inline.iter_mut().zip(&self.atts) {
                *slot = order(a);
            }
            &mut inline[..count]
        } else {
            overflow = self.atts.iter().map(order).collect::<Vec<_>>();
            &mut overflow[..]
        };
        paths.sort_unstable();
        let closing = self.state >= State::Closing;
        for &(_, id) in paths.iter() {
            if (self.state >= State::Closing && !closing)
                || self.state == State::Closed
                || (closing && !self.close_waiting())
            {
                break;
            }
            self.check_pipe(id, now);
        }
    }

    /// An attachment's identifier and pipe states.
    fn pipe_states(a: &Attachment) -> PipeStates {
        (
            a.id(),
            a.out().map(OutPipe::public_state),
            a.inp().map(|p| p.state().public()),
        )
    }

    /// Applies the time-driven transitions of one attachment.
    fn check_pipe(&mut self, id: u64, now: Instant) {
        if self.expire_join(id, now).is_some() {
            return;
        }
        let inbound_live = self.atts.any_in_live();
        let Some(a) = self.att(id) else {
            return;
        };
        // Outbound.
        if let Some(o) = a.out().filter(|o| o.is_live()) {
            match o.state() {
                OutState::Active | OutState::Draining if !o.suspect_mark() => {
                    if let Some((due, reason)) = self.suspect_deadline(id, o, inbound_live, now)
                        && now >= due
                    {
                        self.suspect_for(id, reason, now);
                    }
                }
                OutState::Suspect
                    if o.confirmed()
                        && self
                            .failure_due(id, o, inbound_live)
                            .is_some_and(|due| now >= due) =>
                {
                    self.fail_attachment(id, PipeFailure::Stalled, now);
                    self.after_pipe_change(now);
                    return;
                }
                _ => {}
            }
            let Some(o) = self.out_ref(id) else {
                return;
            };
            if let Some(since) = o.drain_since()
                && o.state() == OutState::Draining
                && self.drain_due(o, since).is_some_and(|due| now >= due)
            {
                // The drain did not complete in time.
                self.fail_attachment(id, PipeFailure::Stalled, now);
                self.after_pipe_change(now);
                return;
            }
            // Idle-pipe probes.
            let a = self.att(id).expect("present");
            let o = a.out().expect("present");
            if o.state() != OutState::Draining
                && o.ping_wanted().is_none()
                && self.probe_due(a, o, now).is_some_and(|due| now >= due)
            {
                self.out_mut(id).expect("present").probe(now);
            }
        }
        // Inbound.
        let Some(a) = self.att(id) else {
            return;
        };
        if let Some(p) = a.inp() {
            if p.is_live() && p.linger_until().is_some_and(|t| now >= t) {
                // Linger after the exchange ends the pipe gracefully.
                let report = self.inp_mut(id).expect("present").end_gracefully();
                self.pipe_event(id, PipeHalf::Inbound);
                if report {
                    self.push_event(CoreEvent::ClosePipe {
                        pipe: PipeId(id),
                        half: PipeHalf::Inbound,
                        abort: false,
                    });
                }
                self.try_retire(now);
                self.after_pipe_change(now);
                return;
            }
            if let Some(limit) = self.silence_limit(a)
                && p.last_progress()
                    .checked_add(limit)
                    .is_some_and(|t| now >= t)
            {
                #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
                self.count_work(|mut work| {
                    work.dependency_deadline_fires += 1;
                    work
                });
                self.fail_attachment(id, PipeFailure::Stalled, now);
                self.after_pipe_change(now);
            }
        }
    }

    /// Whether stream data is ready to send and not placed on a pipe
    /// (the bottleneck signal).
    pub(in crate::proto::session) fn has_ready_stream_data(&self) -> bool {
        self.streams.data_waiting()
    }
}

/// A credit frame owed again on a second pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CreditCopy {
    /// `MAX_DATA`.
    Session,
    /// `MAX_STREAMS` of a direction index.
    Streams(usize),
    /// `MAX_STREAM_DATA` of a stream.
    Stream(StreamKey),
}

/// The order in which attachments are displaced at the cap, lowest first: failed ones
/// whose own `PIPE_ABANDON` was acknowledged, then failed ones whose own `PIPE_ABANDON` was
/// not, each oldest first; only then live ones, the oldest last progress first.
fn displacement_rank(
    failed: bool,
    abandon_acked: bool,
    seq: u64,
    last_progress: Option<Instant>,
) -> (u8, Option<Instant>, u64) {
    match (failed, abandon_acked) {
        (true, true) => (0, None, seq),
        (true, false) => (1, None, seq),
        (false, _) => (2, last_progress, seq),
    }
}

/// The dead timeout in force for a pipe: its own setting, else off on a
/// carrier that reports its own failure, else the session's.
pub(in crate::proto::session) fn dead_timeout_of(
    session: &Liveness,
    own: Inherit<crate::DeadTimeout>,
    reports_failure: bool,
) -> crate::DeadTimeout {
    match own {
        Inherit::Set(d) => d,
        Inherit::Session if reports_failure => crate::DeadTimeout::Off,
        Inherit::Session => session.dead_timeout,
    }
}

#[cfg(test)]
mod tests {
    use super::displacement_rank;
    use std::time::{Duration, Instant};

    #[cfg(any(feature = "tokio", feature = "blocking"))]
    mod probe_progress {
        use super::Duration;
        use crate::proto::session::sched::tests::two_pipes;
        use crate::proto::session::{PipeId, PipeWrite, Scheduler, SessionCore, TransmitBuf};

        fn waiters(spent: usize) -> SessionCore {
            let (mut core, _) = two_pipes(Scheduler::Affinity, None, 0);
            let now = core.now + Duration::from_secs(2);
            core.tick(now);
            for _ in 0..spent {
                core.mp_mut().ping_sent(now);
                core.requests.record(now);
            }
            core.out_mut(2).unwrap().want_ping(now);
            core.tick(now + Duration::from_millis(1));
            let later = core.now;
            core.out_mut(0).unwrap().want_ping(later);
            core
        }

        fn transmit_probe(core: &mut SessionCore, id: u64) {
            let sent = core.out_ref(id).unwrap().pings_sent();
            let mut batch = TransmitBuf::default();
            core.poll_transmit(PipeId(id), core.now, &mut batch);
            assert!(!batch.is_empty());
            assert_eq!(core.out_ref(id).unwrap().pings_sent(), sent + 1);
            core.pipe_written(PipeId(id), batch.len() as u64, core.now);
        }

        #[test]
        fn two_free_slots_allow_reverse_poll_order() {
            let mut core = waiters(6);
            assert!(core.wants_write(PipeId(0)));
            transmit_probe(&mut core, 0);
            assert!(core.wants_write(PipeId(2)));
            transmit_probe(&mut core, 2);
        }

        #[test]
        fn an_unused_slot_does_not_hide_the_next_rate_limit_deadline() {
            let mut core = waiters(7);
            let due = core.now + Duration::from_millis(999);
            let a = core.att(0).unwrap();
            assert_eq!(core.pipe_deadline(a, true, core.now), Some(due));
            core.tick(due);
            transmit_probe(&mut core, 0);
        }

        #[test]
        fn a_pending_or_refusing_write_releases_the_last_probe_slot() {
            for refused in [false, true] {
                let mut core = waiters(7);
                let now = core.now;
                assert!(!core.wants_write(PipeId(0)));
                let write = if refused {
                    PipeWrite::returned(now, now, 0, true)
                } else {
                    PipeWrite::started(now, 128)
                };
                core.pipe_write(PipeId(2), write, now);
                assert!(core.wants_write_any());
                assert!(core.wants_write(PipeId(0)));
                transmit_probe(&mut core, 0);
                assert!(!core.wants_write_any());
            }
        }

        #[test]
        fn pending_probes_on_blocked_carriers_do_not_wake_idle_writers() {
            let mut core = waiters(6);
            let now = core.now;
            for id in [0, 2] {
                core.pipe_write(PipeId(id), PipeWrite::returned(now, now, 0, true), now);
            }
            assert!(!core.wants_write_any());
            core.pipe_write(PipeId(0), PipeWrite::returned(now, now, 0, false), now);
            assert!(core.wants_write_any());
            transmit_probe(&mut core, 0);
            assert!(!core.wants_write_any());
        }

        #[test]
        fn a_planned_delay_releases_the_last_probe_slot() {
            use crate::shaping::{Budget, Caps, RecordPlan, RecordView, ShapedPipe, Shaper};
            struct Plan(Duration);
            impl Shaper for Plan {
                fn capabilities(&self) -> Caps {
                    Caps::PLAN
                }
                fn sample_record(&mut self, _: &RecordView) -> RecordPlan {
                    RecordPlan {
                        delay: self.0,
                        ..Default::default()
                    }
                }
            }
            let mut core = waiters(7);
            core.set_shaper_budgeted(
                Some(std::sync::Arc::new(|pipe: &ShapedPipe| {
                    Some(Box::new(Plan(if pipe.id == PipeId(2) {
                        Duration::from_millis(1)
                    } else {
                        Duration::ZERO
                    })) as Box<dyn Shaper>)
                })),
                Budget::lightweight(),
            )
            .unwrap();
            assert!(!core.wants_write(PipeId(0)));
            let mut batch = TransmitBuf::default();
            core.poll_transmit(PipeId(2), core.now, &mut batch);
            assert!(batch.is_empty());
            assert!(core.shape_delayed(2));
            assert_eq!(core.poll_timeout(), Some(core.now));
            core.handle_timeout(core.now);
            assert!(core.poll_timeout().is_none_or(|due| due > core.now));
            assert!(core.wants_write(PipeId(0)));
            transmit_probe(&mut core, 0);
            assert!(!core.wants_write_any());
        }
    }

    #[test]
    fn multipath_replica_burst_requires_the_sequenced_family() {
        use crate::proto::keys::secret_flags;
        use crate::proto::params::{
            Features, Locator, MultipathParameter, TransportParameters, ZMUX_MAX_RECORD_SIZE,
        };

        let local = TransportParameters {
            zmux_family: true,
            zmux_multipath: Some(MultipathParameter {
                secret_flags: secret_flags::PSK,
                session_nonce: [0; 16],
                locator: Locator::default(),
            }),
            ..Default::default()
        };
        let mut peer = local.clone();
        peer.zmux_family = false;
        assert!(!Features::negotiate(&local, &peer).multipath);
        peer.zmux_family = true;
        let features = Features::negotiate(&local, &peer);
        assert!(features.multipath && features.same_family);
        assert_eq!(
            super::sequenced_datagram_replica_burst(0, 0),
            ZMUX_MAX_RECORD_SIZE - 3
        );
        assert_eq!(super::sequenced_datagram_replica_burst(0, 40), 37);
    }

    #[test]
    fn neither_endpoint_can_allocate_the_unassigned_pipe_id() {
        use crate::{PipeError, PipeId, VarInt};

        assert_eq!(PipeId::UNASSIGNED.get(), 1 << 62);
        for last in [VarInt::MAX.into_inner() - 1, VarInt::MAX.into_inner()] {
            let mut next = last;
            assert_eq!(PipeId::allocate(&mut next).unwrap().get(), last);
            for _ in 0..2 {
                assert!(matches!(
                    PipeId::allocate(&mut next),
                    Err(PipeError::IdExhausted)
                ));
            }
        }
    }

    #[test]
    fn displacement_takes_acknowledged_failures_then_unacknowledged_then_live() {
        let t = Instant::now();
        let later = t + Duration::from_secs(1);
        // (failed, acked, seq, last progress), in the order they are displaced.
        let order = [
            (true, true, 5, Some(later)),
            (true, true, 7, Some(t)),
            (true, false, 1, Some(t)),
            (true, false, 2, None),
            (false, false, 0, Some(t)),
            (false, true, 0, Some(later)),
        ];
        let mut shuffled = order;
        shuffled.reverse();
        shuffled.sort_by_key(|&(f, a, s, p)| displacement_rank(f, a, s, p));
        assert_eq!(shuffled, order);
    }
}
