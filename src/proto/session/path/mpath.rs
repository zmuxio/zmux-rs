//! Multipath: pipe identifiers and the replay window, joining, removal,
//! failure detection and retirement. Acknowledgements and reinjection are
//! in `ack.rs`, scheduling in `sched.rs`, resume in `resume.rs`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::proto::session::config::Change;
use crate::proto::session::{Directions, JoinDeadline, PipeError};

use crate::proto::keys;
use crate::proto::params::{Locator, Role, TransportParameters};
use crate::proto::record::Framing;
use crate::proto::seal::{Group, RecordMode, SessionCrypto, Suite, session_crypto};
use crate::proto::session::config::MAX_ONE_WAY_PROBE;
use crate::proto::session::epoch::Epochs;
use crate::proto::session::join::{JoinKeys, LocalJoin};
use crate::proto::session::path::outage::KeepAlive;
use crate::proto::session::pipes::{
    Attachment, DirectionState, InPipe, InState, InboundState, OutLanes, OutPipe, OutState,
    OutboundState, PipeHalf, ProbeLimit, WriteStall,
};
use crate::proto::session::reading::Reading;
use crate::proto::session::service::Stalls;
use crate::proto::session::{
    Cap, CarrierCounters, CloseFrame, CoreEvent, Inherit, InvalidConfig, LaneId, Liveness, Period,
    PipeDiagnostics, PipeEnd, PipeFailure, PipeHealthReason, PipeId, PipeLanes, PipeShapingStats,
    PipeStats, SessionCore, SessionError, State, StreamKey,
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
    owner: Option<ConnectionOwner>,
}

#[derive(Clone)]
enum ConnectionOwner {
    Weak(std::sync::Weak<dyn std::any::Any + Send + Sync>),
    // Only the terminal evidence, never the transport or its streams.
    #[cfg(all(feature = "tokio", not(loom)))]
    Shared(Arc<dyn std::any::Any + Send + Sync>),
}

#[cfg(all(feature = "tokio", not(loom)))]
#[derive(Default)]
struct Terminal {
    error: std::sync::OnceLock<super::error::ConnectionError>,
    changed: tokio::sync::Notify,
}

#[cfg(all(feature = "tokio", not(loom)))]
impl Terminal {
    fn publish(&self, error: super::error::ConnectionError) {
        if self.error.set(error).is_ok() {
            self.changed.notify_waiters();
        }
    }
}

#[cfg(all(feature = "tokio", not(loom)))]
impl CarrierConnId {
    /// Allocates one identity for a multiplexed transport with one terminal
    /// failure. A replacement connection must allocate a new identity.
    #[must_use]
    pub fn multiplexed() -> Self {
        let state = Arc::<Terminal>::default();
        Self {
            key: Arc::as_ptr(&state) as usize as u64,
            owner: Some(ConnectionOwner::Shared(state)),
        }
    }

    fn terminal(&self) -> Option<&Terminal> {
        let ConnectionOwner::Shared(owner) = self.owner.as_ref()? else {
            return None;
        };
        owner.downcast_ref()
    }

    /// Publishes a terminal control or transport failure to every attached
    /// pipe. Stream resets and graceful drains must not call this.
    pub fn connection_failed(&self, error: impl Into<super::CarrierError>) {
        if let Some(state) = self.terminal() {
            state.publish(super::error::ConnectionError::new(error.into()));
        }
    }

    /// Joins a typed terminal stream error with the connection's control
    /// failure. The stream error can arrive before the control driver wakes.
    #[must_use]
    pub fn failure_report(
        &self,
        error: Option<&super::CarrierError>,
    ) -> Option<super::CarrierFailureReport> {
        let state = self.terminal()?;
        if state.error.get().is_none() {
            state.publish(error?.connection_error()?.clone());
        }
        let error = state.error.get()?;
        let mut report = super::CarrierFailureReport::new(
            self.clone(),
            std::num::NonZeroU64::MIN,
            error.cause.clone(),
        );
        report.retry_after = error.retry_after;
        Some(report)
    }

    pub(crate) fn failure_wait(
        &self,
    ) -> Option<impl Future<Output = super::CarrierFailureReport> + Send + use<>> {
        self.terminal()?;
        let id = self.clone();
        Some(async move {
            let state = id.terminal().expect("multiplexed connection");
            let notified = state.changed.notified();
            if state.error.get().is_none() {
                notified.await;
            }
            id.failure_report(None).expect("terminal failure published")
        })
    }
}

impl CarrierConnId {
    /// Identifies the connection shared by an adapter's streams.
    #[must_use]
    pub fn new<T: std::any::Any + Send + Sync>(owner: &Arc<T>) -> Self {
        Self {
            key: Arc::as_ptr(owner).cast::<()>() as usize as u64,
            owner: Some(ConnectionOwner::Weak(Arc::downgrade(owner) as _)),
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
        match &self.owner {
            Some(ConnectionOwner::Weak(owner)) => owner.strong_count() != 0,
            #[cfg(all(feature = "tokio", not(loom)))]
            Some(ConnectionOwner::Shared(_)) => true,
            None => false,
        }
    }

    /// Deduplication tables never keep their own keys live.
    pub(crate) fn into_weak(self) -> Self {
        #[cfg(all(feature = "tokio", not(loom)))]
        if let Some(ConnectionOwner::Shared(state)) = &self.owner {
            return Self {
                key: self.key,
                owner: Some(ConnectionOwner::Weak(Arc::downgrade(state))),
            };
        }
        self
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

/// What the sender can establish about limits during an entire delivery window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeliveryLoad {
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
/// A backlogged window shows what the path can carry, any other what was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AckDelivery {
    /// Where the window starts on the local monotonic clock: the peer's
    /// receipt of the bytes of the first acknowledgement, its ACK Delay
    /// removed.
    pub(crate) start: Instant,
    /// Where it ends on the local clock, the same way.
    pub(crate) end: Instant,
    /// The window's duration, on the peer's clock when both acknowledgements
    /// carry ACK Time, else `end - start`.
    pub(crate) interval: Duration,
    /// Bytes the cumulative acknowledged position advanced over the window.
    pub(crate) delivered: u64,
    /// `delivered` over `interval`, in bytes per second.
    pub(crate) bytes_per_second: u64,
    /// Load classification of the whole window for capacity scoring.
    pub(crate) load: DeliveryLoad,
    /// Maximum age from the original observation.
    pub(crate) valid_for: Duration,
}

pub(crate) trait CapacityObserver: Send + Sync {
    /// What the path of a pipe can carry, each measurement once.
    fn capacity_sample(&self, capacity: &Reading<u64>);
}

impl AckDelivery {
    /// It was measured in the service that began at `since` and is recent.
    pub(crate) fn current(self, now: Instant, since: Option<Instant>) -> bool {
        now.saturating_duration_since(self.end) < self.valid_for
            && since.is_some_and(|since| self.start >= since)
    }
}

/// A paired interval from one physical connection's counters.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CarrierLoss {
    /// Another one once the former interval was withdrawn.
    pub(crate) version: u64,
    /// Start of the observed interval, and its end.
    pub(crate) since: Instant,
    pub(crate) at: Instant,
    /// What was counted in it.
    pub(crate) counts: CarrierCounters,
}

/// Where a carrier's connection goes at present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarrierRoute {
    /// The local address, if the carrier knows it.
    pub local: Option<std::net::SocketAddr>,
    /// The peer's address.
    pub remote: std::net::SocketAddr,
    /// The connection's own smoothed round-trip time.
    pub rtt: Duration,
}

/// One observation of the counters of a carrier connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CounterSample {
    /// Counter epoch within the connection, starting at zero.
    pub(crate) generation: u64,
    /// The underlying provider, even when the pair is unavailable.
    pub(crate) source: CarrierSource,
    /// Monotonic time of the observation. A cached read keeps this time.
    pub(crate) sampled_at: Instant,
    /// The pair, when the carrier supplies it.
    pub(crate) counts: Option<CarrierCounters>,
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
    /// ([`QualityBand`](crate::QualityBand)).
    pub quality_band: Change<crate::QualityBand>,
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

    /// The pipe's own quality band, which wins over the session's.
    #[must_use]
    pub fn with_quality_band(mut self, band: crate::QualityBand) -> Self {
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
        if let Inherit::Set(b) = self.own_quality_band() {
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

    /// The pipe's quality band setting.
    pub(crate) fn own_quality_band(&self) -> Inherit<crate::QualityBand> {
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
    pub(crate) fn report_quality_band(&mut self, band: Inherit<crate::QualityBand>) {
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
    #[cfg_attr(
        any(loom, not(any(feature = "tokio", feature = "blocking"))),
        expect(dead_code, reason = "only a driver has handles that outlive a pipe")
    )]
    pub(crate) last: Box<PipeLast>,
}

/// What the snapshots of a retired pipe show from then on.
#[derive(Debug, Clone)]
#[cfg_attr(
    any(loom, not(any(feature = "tokio", feature = "blocking"))),
    expect(dead_code, reason = "only a driver has handles that outlive a pipe")
)]
pub(crate) struct PipeLast {
    pub(crate) stats: PipeStats,
    pub(crate) lanes: PipeLanes,
    pub(crate) diagnostics: PipeDiagnostics,
    pub(crate) shaping: PipeShapingStats,
}

/// A local join not sent yet ([`OutState::Deferred`]).
#[derive(Debug)]
pub(crate) struct Deferred {
    id: u64,
    /// The controller restores a missing direction with it.
    recovery: bool,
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
    pub(in crate::proto::session) queued_copies: super::redundancy::CopyStore,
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
    /// When a record on any inbound pipe is the next to show that the
    /// silence of an inbound-only one is its own.
    pub(super) inbound_proof: Option<Instant>,
    pub(super) relief: Option<Box<super::relief::Relief>>,
    pub(in crate::proto::session) keep_alive: KeepAlive,
    /// Our joins refused with `ZMUX_PIPE_RESOURCE_LIMIT` in a row, and until
    /// when the next join waits.
    pub(super) join_backoff: JoinBackoff,
    /// Our joins not sent yet, oldest first, and whether they are being
    /// released.
    deferred: Vec<Deferred>,
    releasing: bool,
    seq: u64,
    probes: ProbeLimit,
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
/// pipe numbers of that parity (ID >> 1): h, the highest verified join, the
/// floor below which every ID is stale, and the bits set from there up to
/// h + W. W follows the attachment limit in force, so callers pass it. The
/// floor only rises, with h: a wider window later admits no ID again that
/// was stale once, and a narrower one forgets none.
#[derive(Debug, Default)]
pub(crate) struct ReplayWindow {
    high: u64,
    floor: u64,
    /// The bits from pipe number `64 x (floor / 64)` on, one word per 64
    /// numbers. Grown as the window fills.
    bits: Vec<u64>,
}

impl ReplayWindow {
    /// `bootstrap`: the peer is the initiator, whose attachment 0 is the
    /// bootstrap pair.
    pub(crate) fn new(bootstrap: bool) -> Self {
        let mut w = Self::default();
        if bootstrap {
            w.bits.push(1);
        }
        w
    }

    /// The lowest pipe number in the window; below it IDs are stale.
    pub(crate) fn low(&self) -> u64 {
        self.floor
    }

    /// Whether `n` lies within a window of `width` around h.
    pub(crate) fn within(&self, n: u64, width: u64) -> bool {
        (self.floor..=self.high.saturating_add(width)).contains(&n)
    }

    /// The word and bit of a pipe number at or above the floor.
    fn place(&self, n: u64) -> (usize, u64) {
        (
            crate::util::usize_sat(n / 64 - self.floor / 64),
            1 << (n % 64),
        )
    }

    /// Without attachment state, an ID whose bit is set or that is stale
    /// is retired.
    pub(crate) fn retired(&self, n: u64) -> bool {
        if n < self.floor {
            return true;
        }
        let (i, bit) = self.place(n);
        self.bits.get(i).is_some_and(|w| w & bit != 0)
    }

    /// Sets a bit (a no-op outside the window: a stale ID is retired
    /// anyway).
    pub(crate) fn set(&mut self, n: u64, width: u64) {
        if !self.within(n, width) {
            return;
        }
        let (i, bit) = self.place(n);
        if self.bits.len() <= i {
            self.bits.resize(i + 1, 0);
        }
        self.bits[i] |= bit;
    }

    /// A verified join raises h and, `width` behind it, the floor; bits
    /// below the floor are dropped.
    pub(crate) fn raise(&mut self, n: u64, width: u64) {
        if self.high >= n {
            return;
        }
        self.high = n;
        let floor = self.floor.max(n.saturating_sub(width));
        let gone = crate::util::usize_sat(floor / 64 - self.floor / 64);
        self.bits.drain(..gone.min(self.bits.len()));
        self.floor = floor;
    }
}

/// The wait after the peer refused joins of ours for its limits.
#[derive(Debug, Default)]
pub(in crate::proto::session) struct JoinBackoff {
    until: Option<Instant>,
    /// Counts the waits. A join allowed to start before the latest one began
    /// is refused for the same reason and lengthens nothing.
    round: u32,
    /// The waits in a row, which double.
    steps: u32,
    /// The joins started since the latest wait began that the peer accepted
    /// and did not abandon for its limits: with one the next wait is the
    /// first of a new row.
    kept: u32,
    /// No join of ours succeeded since the latest refusal.
    pub(super) refused: bool,
}

impl JoinBackoff {
    fn running(&self, now: Instant) -> bool {
        self.until.is_some_and(|at| now < at)
    }

    /// A join of `round` was refused; `counted`: it was accepted before.
    /// Returns whether a wait began.
    fn refused(&mut self, round: u32, counted: bool, now: Instant) -> bool {
        self.refused = true;
        if round != self.round {
            return false;
        }
        if self.kept > u32::from(counted) {
            self.steps = 0;
        }
        self.kept = 0;
        self.round = self.round.wrapping_add(1);
        self.steps = self.steps.saturating_add(1);
        let wait = Duration::from_secs(1)
            .saturating_mul(1 << (self.steps - 1).min(6))
            .min(Duration::from_secs(60));
        self.until = Some(now + wait);
        true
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
            + self.queued_copies.heap_bytes()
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

    /// The limits of probe requests.
    pub(in crate::proto::session) fn probes(&self) -> &ProbeLimit {
        &self.probes
    }

    /// The limits of probe requests, to record one.
    pub(in crate::proto::session) fn probes_mut(&mut self) -> &mut ProbeLimit {
        &mut self.probes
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
            queued_copies: super::redundancy::CopyStore::default(),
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
            replay: ReplayWindow::new(!initiator),
            join_control: None,
            join_backoff: JoinBackoff::default(),
            inbound_proof: None,
            relief: None,
            keep_alive: KeepAlive::Idle,
            deferred: Vec::new(),
            releasing: false,
            seq: 1,
            probes: ProbeLimit::default(),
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

    /// W of the peer's replay window, from the attachment limit in force.
    fn replay_width(&self) -> u64 {
        (2 * self.cap() as u64).max(64)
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
        let width = self.replay_width();
        let mp = self.mp_mut();
        if verified_join {
            mp.replay.raise(id >> 1, width);
        }
        mp.replay.set(id >> 1, width);
        let low = mp.replay.low();
        self.atts.forget_unattached_below(low);
        self.views_changed();
    }

    /// The effective cap of unretired attachments per joiner.
    pub(in crate::proto::session) fn cap(&self) -> usize {
        self.config.multipath.limits().attachment_limit()
    }

    pub(super) fn join_cap(&self, local: bool) -> usize {
        let cap = self.cap();
        if local {
            cap
        } else {
            configured!(None::<usize>, self.config.test_hooks.pipe_cap)
                .map_or(cap, |test| test.min(cap))
        }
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
        self.add_pipe_with_deadline((inbound, outbound), opts, mode, binding, deadline, false)
    }

    /// The join deadline and failure checks use the core's monotonic clock.
    pub(crate) fn join_clock(&mut self, now: Instant) -> Instant {
        self.tick(now);
        self.now
    }

    /// `recovery`: the controller restores a missing direction with the pipe.
    pub(crate) fn add_pipe_with_deadline(
        &mut self,
        (inbound, outbound): (Option<Framing>, Option<Framing>),
        opts: &PipeOptions,
        mode: RecordMode,
        binding: Option<&[u8]>,
        deadline: Option<JoinDeadline>,
        recovery: bool,
    ) -> Result<PipeId, PipeError> {
        opts.validate()?;
        let now = self.now;
        let deadline = deadline.map(|deadline| deadline.within_join(now));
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
        mp.deferred.push(Deferred { id, recovery });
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
    /// refusal backoff runs, and the cap of unretired attachments has room or
    /// the join can replace an attachment that stalled or failed.
    /// Helpers that dial carriers ask this first, so that a carrier is never
    /// held idle.
    pub fn join_ready(&self, now: Instant) -> bool {
        let Some(mp) = self.mp.as_deref() else {
            return false;
        };
        self.state < State::Closing
            && !mp.keys.pending()
            && mp.deferred.is_empty()
            && !mp.join_backoff.running(now)
            && self.reclaimable_slots(Directions::BOTH) > 0
    }

    /// Sets the peer's Join refusal backoff, as a refusal would.
    #[cfg(all(test, feature = "tokio", zmux_dev_checkout))]
    pub(crate) fn set_join_backoff(&mut self, until: Instant) {
        if let Some(mp) = self.mp.as_deref_mut() {
            mp.join_backoff.until = Some(until);
        }
    }

    /// When the wait after the peer refused joins ends, while it runs.
    pub fn peer_join_retry(&self) -> Option<Instant> {
        let backoff = &self.mp.as_ref()?.join_backoff;
        backoff.until.filter(|&at| at > self.now)
    }

    /// Local Join capacity under the maintenance target and unretired cap.
    /// Without a free slot, joins may replace stalled or failed attachments.
    pub fn join_room(&self, now: Instant) -> usize {
        if !self.join_ready(now) {
            return 0;
        }
        let room = match usize::try_from(self.local_slots()) {
            Ok(free) if free > 0 => free,
            _ => self.reclaimable_slots(Directions::BOTH),
        };
        self.steady_room().min(room)
    }

    /// Free steady slots: the steady attachments the policy keeps, less the
    /// live local joins. A failed attachment frees its slot, though it still
    /// counts against the cap until it retires.
    fn steady_room(&self) -> usize {
        self.steady_target().saturating_sub(self.steady_used())
    }

    pub(super) fn steady_target(&self) -> usize {
        self.config.multipath.steady_attachments as usize
    }

    pub(super) fn steady_used(&self) -> usize {
        self.atts.iter().filter(|a| a.holds_steady_slot()).count()
    }

    /// Local Join capacity of a repair, a batch that supplies a missing
    /// direction: the unretired cap alone, whatever the steady target.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn repair_join_room(&self, now: Instant) -> usize {
        if !self.join_ready(now) {
            return 0;
        }
        self.reclaimable_slots(Directions::BOTH)
    }

    /// The local attachments a replacement batch draining `drain` may add
    /// now: the one rule for replacement capacity, which admission and the
    /// controller both ask. A replacement first takes the free steady slots,
    /// then the slots its drained local attachments will return (a member the
    /// peer joined returns none); `join_headroom` bounds only what coexists
    /// beyond the steady target, through the unretired cap. Within that room,
    /// joins may also replace stalled or failed attachments one for one.
    /// `reserved` is what the driver holds for batches in progress.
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
        if !self.join_ready(now) {
            return 0;
        }
        let free = usize::try_from(self.local_slots())
            .unwrap_or(0)
            .saturating_sub(reserved);
        if free > steady {
            steady
        } else {
            self.reclaimable_slots(Directions::BOTH)
                .saturating_sub(reserved)
        }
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
        // A released join reports its state, which may come back here.
        self.mp_mut().releasing = true;
        self.release_deferred(now);
        self.mp_mut().releasing = false;
    }

    /// Releases the deferred joins the cap now admits, each judged on its own: one that
    /// brings a missing direction may go while one held before it keeps waiting.
    fn release_deferred(&mut self, now: Instant) {
        let mut k = 0;
        while let Some(&Deferred { id, recovery }) = self.mp().deferred.get(k) {
            if self.mp().join_backoff.running(now) {
                return;
            }
            if !self.admit_join(id, recovery) {
                k += 1;
                continue;
            }
            self.mp_mut().end_deferred(id);
            let round = self.mp().join_backoff.round;
            if let Some(a) = self.att_mut(id) {
                a.join_started(round);
            }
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
        expected: Directions,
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

    /// One of our joins was confirmed: unless the peer abandons it for its
    /// limits it ends the row of refusals, though not a wait already running. A
    /// request for the peer's direction changed while JOINING goes out with its
    /// latest value.
    pub(in crate::proto::session) fn join_confirmed(&mut self, id: u64) {
        let backoff = &mut self.mp_mut().join_backoff;
        backoff.refused = false;
        let round = backoff.round;
        if self.att_mut(id).is_some_and(|a| a.join_confirmed(round)) {
            self.mp_mut().join_backoff.kept += 1;
        }
        self.hold_joined(id);
    }

    /// The Reply said decision 1: the attachment is retired at once without any
    /// `PIPE_ABANDON` and the join backoff begins.
    pub(in crate::proto::session) fn join_declined(&mut self, id: u64, now: Instant) {
        self.join_refused(id, now);
        self.fail_attachment(id, PipeFailure::JoinRefused, now);
        // A verified Reply: no failed join.
        self.mp_mut().counters.join_failures = 0;
        if let Some(i) = self.att_index(id) {
            self.atts.at_mut(i).drop_abandon();
            self.retire_at_index(i, now);
        }
        self.after_pipe_change(now);
    }

    /// The peer refused or abandoned our join `id` for its limits: the next
    /// waits 1 s, doubled for each further round of refusals, at most 60 s.
    fn join_refused(&mut self, id: u64, now: Instant) {
        self.mp_mut().counters.join_refusals += 1;
        let Some(a) = self.att(id) else {
            return;
        };
        let (round, counted) = (a.join_round(), a.join_kept());
        if self.mp_mut().join_backoff.refused(round, counted, now) {
            self.push_event(CoreEvent::CapacityChanged);
        }
    }

    /// The wait after refusals ends: its time has come, or a slot of ours at
    /// the peer is free again.
    fn end_join_backoff(&mut self) {
        if self.mp_mut().join_backoff.until.take().is_some() {
            self.push_event(CoreEvent::CapacityChanged);
        }
    }

    /// Inserts `att` in identifier order; returns its index. The list grows
    /// by one: attachments come rarely and are bounded by the attachment limit, and a
    /// quiet session holds no room for more.
    pub(in crate::proto::session) fn insert_attachment(&mut self, att: Attachment) -> usize {
        let pos = self.atts.insert(att);
        if let Some(mp) = &mut self.mp {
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
        seen.retain(|(conn, _)| conn == &report.connection || conn.is_live());
        if !seen.insert((report.connection.clone().into_weak(), report.round)) {
            return Ok(false);
        }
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
            self.release_deferred_joins(now);
            return;
        }
        if attachment.joining_local() {
            // Nothing to drain: a Reply still in flight would open it again.
            self.fail_attachment(pipe.0, PipeFailure::Aborted, now);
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
        if self.atts.at(i).deferred() {
            let pending = self.atts.at_mut(i);
            pending.fail();
            pending.set_failure(cause);
            self.drop_deferred(i);
            // The slot it waited for is anyone's now.
            self.release_deferred_joins(now);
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
        self.settle_stalls();
        if !self.atts.at_mut(i).fail() {
            return;
        }
        self.atts.at_mut(i).set_failure(cause.clone());
        self.mp_mut().last_failure = Some(cause);
        self.mp_mut().counters.pipe_failures += 1;
        self.probation_failed(i, now);
        let a = self.atts.at_mut(i);
        let (local, group) = a.fate();
        a.abandon(T::ZMUX_PIPE_FAILED.0);
        if a.out().is_some_and(|o| o.state() != OutState::Failed) {
            self.reinject(id, now, false);
            let out = self.atts.at_mut(i).out_mut().expect("present");
            if let Some(lanes) = out.lanes() {
                for key in lanes.bound_keys() {
                    self.streams.touch(key);
                }
            }
            let report = out.fail();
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
        if self.att(id).is_some_and(|a| a.replaces().is_some()) {
            // The peer never used it: the attachment it was to replace
            // keeps the slot.
            self.discard(id, now);
        }
        // The failure may complete the conditions of retirement.
        self.try_retire(now);
    }

    /// An outbound pipe becomes suspect.
    pub(in crate::proto::session) fn suspect(&mut self, id: u64, now: Instant) {
        self.suspect_for(id, PipeHealthReason::AckStall, now);
    }

    fn suspect_for(&mut self, id: u64, reason: PipeHealthReason, now: Instant) {
        let inbound_live = self.atts.any_in_live();
        let Some(o) = self.out_ref(id) else {
            return;
        };
        let start = self
            .ack_stall_from(o, inbound_live)
            .into_iter()
            .chain(self.write_stall(id, o).map(|stall| stall.from))
            .min()
            .unwrap_or(now);
        if !self.out_mut(id).is_some_and(|o| o.suspect(start, now)) {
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
        self.probe_siblings(now);
    }

    /// Either the cumulative ACK or the end of a write hold can arrive last.
    pub(in crate::proto::session) fn try_recover_pipe(&mut self, id: u64, now: Instant) {
        let Some(paused) = self.att(id).and_then(|a| {
            let o = a.out().filter(|o| o.recoverable())?;
            Some(self.input_paused(a, o, now))
        }) else {
            return;
        };
        self.out_mut(id).expect("present").recover(paused, now);
        if let Some(health) = self.att_mut(id).and_then(Attachment::health_mut) {
            health.fault = None;
        }
        self.ask_input(id, now);
        // A pipe back from SUSPECT is in probation, and may end a suspension.
        self.probation_recovered(id, now);
        self.pipe_event(id, PipeHalf::Outbound);
        if !self.out_ref(id).is_some_and(OutPipe::returning) {
            self.restore_retained(id);
        }
        self.check_standby_takeover();
        self.check_resume(now);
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
            let last = self.last_reads(a);
            let _ = slot.set(PipeFinal {
                options,
                closed,
                last,
            });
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

    pub(super) fn retire_at_index(&mut self, i: usize, now: Instant) {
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
        if !peer && a.joined() && a.peer_attached() && !a.limit_abandoned() {
            // An attachment the peer had attached is gone: a join waiting
            // after a refusal may go now.
            self.end_join_backoff();
        }
        self.review_service(now);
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
            if !mp.is_local(id) && mp.replay.within(n, self.replay_width()) && !mp.replay.retired(n)
            {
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
        if refused {
            // The failure may retire the attachment at once.
            self.join_refused(id, now);
        }
        // A join not confirmed yet has nothing to drain.
        if code == 0 && !self.atts.at(i).joining_local() {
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
        self.settle_stalls();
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

    /// The carrier of `pipe` had failed with `error` before this endpoint
    /// closed it: the cause of an end that only the peer's notice told.
    #[cfg(any(feature = "blocking", feature = "tokio"))]
    pub(crate) fn carrier_had_failed(&mut self, pipe: PipeId, error: super::CarrierError) {
        if let Some(a) = self.att_mut(pipe.0) {
            a.replace_notice(PipeFailure::Carrier(error));
        }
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
        self.settle_stall(id);
        self.out_mut(id).expect("present").close_drained();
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
        self.views_changed();
        self.sync_pipe_health(id);
        self.report_direction(id, half);
        self.review_service(self.now);
    }

    fn report_direction(&mut self, id: u64, half: PipeHalf) {
        let Some(state) = self.att(id).and_then(|a| Self::direction_state(a, half)) else {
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

    /// The attachments [`SessionCore::pipes`] reports, in order.
    pub(in crate::proto::session) fn listed_pipes(&self) -> impl Iterator<Item = &Attachment> {
        self.atts.iter().filter(|a| Self::listed(a))
    }

    /// The IDs of the attachments [`SessionCore::pipes`] reports, in order.
    pub fn pipe_ids(&self) -> Vec<PipeId> {
        self.listed_pipes().map(|a| PipeId(a.id())).collect()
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
        let (mut out, mut inb) = (false, false);
        for a in self.listed_pipes().filter(|a| a.id() != pipe.0) {
            out |= matches!(
                a.out().map(OutPipe::public_state),
                Some(OutboundState::Active | OutboundState::Joining | OutboundState::Suspect)
            );
            inb |= a.inp().is_some_and(|i| i.state() == InState::Open);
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

    /// The smoothed round trip of an attachment's outbound pipe, `None` before
    /// the first sample: of its acknowledgements, else of its carrier and, for
    /// a single pipe, of the session's `QX_PING`.
    pub(in crate::proto::session) fn rtt_of(&self, o: Option<&OutPipe>) -> Option<Duration> {
        if self.mp.is_some() {
            let o = o?;
            return if o.est().sampled {
                Some(o.path_rtt())
            } else {
                o.carrier_rtt()
            };
        }
        o.map(OutPipe::est)
            .filter(|e| self.pipe_ack.is_some() && e.sampled)
            .map(|e| e.srtt)
            .or_else(|| self.carrier_rtt())
            .or(self.srtt)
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
        let waits = write.refused && write.end.is_some() && self.zero_waiting(pipe.0);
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
            self.refresh_carrier_bound(pipe.0, now);
        }
    }

    /// Reports a lane's unsent bytes. `None` withdraws its count immediately.
    /// Only complete coverage can bound the pipe by its backlog.
    pub fn set_pipe_unsent(
        &mut self,
        at: impl Into<LaneId>,
        bytes: impl Into<Option<u64>>,
        now: Instant,
    ) {
        let at = at.into();
        let pipe = at.pipe.0;
        self.tick(now);
        if let Some(o) = self.out_mut(pipe)
            && o.set_lane_unsent(at.lane.0, bytes.into(), now)
        {
            self.refresh_carrier_bound(pipe, now);
        } else if self.out_ref(pipe).is_some_and(OutPipe::gated) {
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
            .is_some_and(|health| health.send.settled)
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
        let cost = o.stall_cost(self.mp().peer_mad, self.now);
        o.detection().0.max(cost.saturating_mul(2))
    }

    /// When a write stall of pipe `id` makes it suspect, if it has one: the
    /// bytes the carrier was handed may take their time.
    fn write_stall_due(&self, id: u64, o: &OutPipe) -> Option<Instant> {
        let stall = self.write_stall(id, o)?;
        let cost = o.write_cost(stall.bytes, stall.from, self.mp().peer_mad, self.now);
        let limit = self.absolute_stall_limit(o).max(cost.saturating_mul(2));
        stall.from.checked_add(limit)
    }

    /// `T_fail` of an outbound pipe under the suspect floor `floor`.
    pub(super) fn stall_fail_limit(&self, o: &OutPipe, floor: Duration) -> Duration {
        Self::fail_limit(o.stall_cost(self.mp().peer_mad, self.now), floor)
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
            || !health.send.settled
            || !o.confirmed()
            || !o.usable(false)
            || !self.class().is_some_and(|class| class.usable(a))
        {
            return None;
        }
        let cost = o.proven_cost(self.mp().peer_mad, now);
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
                    let own = (o.proven_cost(self.mp().peer_mad, now), id);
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
                    reference.map_or(absolute, |(cost, _)| {
                        let own = o.own_time(self.mp().peer_mad, now);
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
        o.write_stall(|| self.zero_waiting(id).then_some(self.now))
    }

    fn zero_waiting(&self, id: u64) -> bool {
        self.bytes_wait_for(id)
            || self.is_control_pipe(id) && (self.control_pending() || self.mp_control_pending())
            || self
                .out_ref(id)
                .is_some_and(|o| o.answers_ping() || o.reply_pending())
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
        let Some(o) = self.out_ref(id) else {
            return false;
        };
        if o.limiter_held() {
            return false;
        }
        if self.copies_queued(id, 0) || self.data_bound_to(id) {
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
        if o.lanes().is_some() {
            return self.lane_has_work(o, 0);
        }
        self.has_ready_stream_data() || self.ledger().is_some_and(|l| l.any_lost())
    }

    fn lane_has_work(&self, o: &OutPipe, n: u64) -> bool {
        let credit = self.streams.send_flow().room() > 0;
        self.streams.queue().keys().any(|key| {
            self.lane_for(o, key) == n
                && self.streams.send(key).is_some_and(|s| {
                    s.has_lost()
                        || self.fin_only(key)
                        || (credit
                            && s.offset < s.max_data
                            && (!s.buf.is_empty() || s.preamble_left > 0))
                })
        })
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
                    && self.out_ref(id).is_some_and(|o| self.lane_for(o, k) == 0)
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
            let Some(o) = a.out().filter(|o| o.is_live()) else {
                continue;
            };
            let end = o.lanes().map_or(1, OutLanes::next_number);
            if !o.is_writable() {
                let waiting = self.zero_waiting(id);
                self.atts
                    .at_mut(i)
                    .out_mut()
                    .unwrap()
                    .refresh_refusal(waiting, now);
            }
            for n in 1..end {
                let o = self.atts.at(i).out().unwrap();
                if !o
                    .lanes()
                    .and_then(|l| l.get(n))
                    .is_some_and(|l| l.attached() && !l.is_writable())
                {
                    continue;
                }
                let waiting =
                    !o.limiter_held() && (self.copies_queued(id, n) || self.lane_has_work(o, n));
                self.atts
                    .at_mut(i)
                    .out_mut()
                    .unwrap()
                    .lanes_mut()
                    .unwrap()
                    .refresh_refusal(n, waiting, now);
            }
        }
    }

    /// When a suspect pipe fails, if it still stalls: by the ack or the
    /// write stall that started first (ack stalls only while an inbound pipe
    /// is live), under the detection settings held on entry to SUSPECT.
    ///
    /// A carrier that still delivers input has not been quiet for a failure
    /// interval: the peer's acknowledgements wait behind the data it sends.
    /// Once another pipe is known to deliver, the pipe has `T_fail` more to
    /// recover, or half as long again as the outage of both lasted, but no
    /// longer than without the other.
    ///
    /// A timer that runs late finds the pipe suspect only then: the probe this
    /// asks for still has the time of an answer, unless the settings leave none
    /// between the suspicion and the failure.
    pub(super) fn failure_due(
        &self,
        a: &Attachment,
        o: &OutPipe,
        inbound_live: bool,
    ) -> Option<Instant> {
        let ack = self.ack_stall_from(o, inbound_live);
        let write = self.write_stall(a.id(), o).map(|stall| stall.from);
        let from = ack.into_iter().chain(write).min()?;
        let quiet = a.input_at().map_or(from, |at| at.max(from));
        let (floor, setting) = o.held_detection();
        let cost = o.stall_cost(self.mp().peer_mad, self.now);
        let dead = self.dead_limit(cost, floor, setting)?;
        let suspicion = floor.max(cost.saturating_mul(2));
        let wait = cost.min(dead.saturating_sub(suspicion));
        let answer = o.suspected_at().and_then(|at| at.checked_add(wait));
        let Some((alternative, start)) = o.alternative().zip(o.stall_start()) else {
            return quiet
                .checked_add(dead)
                .map(|due| answer.map_or(due, |at| due.max(at)));
        };
        let fail = Self::fail_limit(cost, floor);
        let shared = alternative.saturating_duration_since(start);
        let recovery = alternative
            .checked_add(fail.max(shared.saturating_add(shared / 2)))
            .into_iter()
            .chain(start.checked_add(dead.max(fail)))
            .min();
        let silent = quiet.checked_add(fail).max(recovery);
        let due = silent.into_iter().chain(o.relieved()).min()?;
        Some(answer.map_or(due, |at| due.max(at)))
    }

    /// Since when the oldest bytes of a pipe wait for their acknowledgement, and
    /// when that is due at the latest. `None` while nothing waits or the service
    /// is not known.
    fn overdue_from(&self, a: &Attachment, o: &OutPipe) -> Option<(Instant, Instant)> {
        let excluded = a.health().is_some_and(|health| health.exclusion.send);
        if excluded || !o.state().is_live() || self.state == State::Closed {
            return None;
        }
        let from = self.ack_stall_from(o, self.atts.any_in_live())?;
        if !o.est().sampled || !o.service_known(self.now) {
            return None;
        }
        let due = from.checked_add(o.stall_cost(self.mp().peer_mad, self.now))?;
        Some((from, due))
    }

    /// The stalls of a pipe, the present one until `now` included.
    pub(in crate::proto::session) fn stalls(
        &self,
        a: &Attachment,
        o: &OutPipe,
        now: Instant,
    ) -> Stalls {
        let mut stalls = o.stalls();
        if self.mp.is_some() {
            stalls.settle(self.overdue_from(a, o), now);
        }
        stalls
    }

    /// Counts the waits of every pipe until now. Every change that ends or moves
    /// the time at which an acknowledgement is due calls it first.
    pub(in crate::proto::session) fn settle_stalls(&mut self) {
        if self.mp.is_none() {
            return;
        }
        for i in 0..self.atts.len() {
            self.settle_stall_at(i);
        }
    }

    /// [`Self::settle_stalls`] of pipe `id` alone.
    pub(in crate::proto::session) fn settle_stall(&mut self, id: u64) {
        if let Some(i) = self.att_index(id).filter(|_| self.mp.is_some()) {
            self.settle_stall_at(i);
        }
    }

    fn settle_stall_at(&mut self, i: usize) {
        let a = self.atts.at(i);
        let Some(stalls) = a.out().map(|o| self.stalls(a, o, self.now)) else {
            return;
        };
        if let Some(o) = self.atts.at_mut(i).out_mut() {
            o.set_stalls(stalls);
        }
    }

    /// When the acknowledgement of the oldest bytes of a pipe is due, and when
    /// the pipe fails if nothing gets through until then.
    pub(in crate::proto::session) fn stall_clocks(
        &self,
        a: &Attachment,
        o: &OutPipe,
    ) -> (Option<Instant>, Option<Instant>) {
        let inbound_live = self.atts.any_in_live();
        let cost = o.stall_cost(self.mp().peer_mad, self.now);
        let from = self.ack_stall_from(o, inbound_live);
        let due = self.overdue_from(a, o).map(|(_, due)| due);
        let fails = match o.state() {
            OutState::Suspect => self.failure_due(a, o, inbound_live),
            OutState::Active => {
                // Progress on the way in counts as well, once the pipe is
                // suspect.
                let (floor, setting) = o.detection();
                let dead = self.dead_limit(cost, floor, setting);
                let write = self.write_stall(a.id(), o).map(|stall| stall.from);
                from.into_iter().chain(write).min().and_then(|from| {
                    let quiet = a.input_at().map_or(from, |at| at.max(from));
                    quiet.checked_add(dead?)
                })
            }
            _ => None,
        };
        (due, fails)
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
                    at(self.failure_due(a, o, inbound_live));
                    at(self.replace_due(a));
                }
                _ => {}
            }
            if let Some(since) = o.drain_since() {
                at(self.drain_due(o, since));
            }
            // Probes of idle pipes; an owed PIPE_PING waits only for the
            // rate limit (writing it is the transmit path's business).
            if let Some(since) = o.ping_wanted() {
                if self.ping_contender(a, self.shape.as_deref()) {
                    let due = self.ping_at(a.id(), o, since, now, self.shape.as_deref());
                    at(due.filter(|&due| due > now));
                }
            } else if o.state() != OutState::Draining {
                at(self.probe_due(a, o, now));
            }
            // Probation: its end changes the tier gate, and its probes.
            // The end of the reinjection hold lets reinjected data go.
            if o.placement_wait().get() {
                let due = self.progress_by(o).filter(|&t| {
                    t > now
                        && o.limiter_held()
                        && o.stream_writable()
                        && o.takes_new_data()
                        && !self.streams.queue().is_empty()
                });
                o.placement_wait().set(due.is_some());
                at(due);
            }
            at(o.reinject_hold_after(now));
            // A due end or probe fires at once: nothing else ends a
            // probation.
            if self.state < State::Closing {
                at(self.probation_deadline(a, now));
            }
        }
        if let Some(p) = a.inp() {
            at(p.linger_until().filter(|_| p.is_live()));
            at(self.silence_due(a));
        }
        at(a.attach_by().map(JoinDeadline::at));
        if self.state < State::Closing && !a.graceful_shutdown_pending() {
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
    pub(in crate::proto::session) fn note_traffic(
        &mut self,
        id: u64,
        half: PipeHalf,
        now: Instant,
    ) {
        if let Some(a) = self.att_mut(id) {
            a.note_traffic(half, now);
        }
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        self.sample_with_traffic(id, now);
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

    /// Current inbound-silence deadline, isolated from other path timers.
    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fn fixture_silence_deadline(&self, pipe: PipeId) -> Option<Instant> {
        self.silence_due(self.att(pipe.0)?)
    }

    #[cfg(all(any(feature = "blocking", feature = "tokio"), not(loom)))]
    pub(in crate::proto::session) fn mp_input_due(&self, now: Instant) -> bool {
        let Some(mp) = self.mp.as_deref() else {
            return false;
        };
        if self.state >= State::Closing && !self.close_waiting() {
            return false;
        }
        let inbound_live = self.atts.any_in_live();
        [
            mp.suspension()
                .deadline()
                .filter(|_| self.state < State::Closing),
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
            mp.join_backoff.until,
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
        if self.mp().join_backoff.until.is_some_and(|at| at <= now) {
            self.end_join_backoff();
        }
        self.epoch_progress(now);
        self.probation_timers(now);
        self.health_timeouts();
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
            if self.state >= State::Closing {
                return;
            }
            if unchanged {
                // Pipe changes can request an immediate binding review.
                self.look_timeout(now);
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
                .map_or(Duration::ZERO, |o| o.proven_cost(mad, now));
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
                            .failure_due(a, o, inbound_live)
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
            if self
                .att(id)
                .and_then(|a| self.replace_due(a))
                .is_some_and(|due| now >= due)
            {
                self.announce_replaceable(id, now);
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
                self.settle_stalls();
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
            if self.silence_due(a).is_some_and(|due| now >= due) {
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
    use std::time::Duration;

    #[cfg(any(feature = "tokio", feature = "blocking"))]
    mod probe_progress {
        use super::Duration;
        use crate::proto::session::sched::tests::two_pipes;
        use crate::proto::session::{PipeId, PipeWrite, Scheduler, SessionCore, TransmitBuf};

        #[cfg(feature = "tokio")]
        #[test]
        fn terminal_errors_on_either_lane_half_fail_all_shared_pipes() {
            use crate::proto::session::{CoreEvent, PipeEnd};
            for write in [false, true] {
                let (mut core, _) = two_pipes(Scheduler::Affinity, None, 0);
                let id = crate::CarrierConnId::multiplexed();
                for pipe in [0, 2] {
                    core.set_pipe_connection(PipeId(pipe), &id);
                }
                let delay = Duration::from_secs(7);
                let error = crate::CarrierError::connection(
                    crate::control::CarrierRetryAfter::new(delay).into(),
                );
                let lane = PipeId(2).lane(1);
                if write {
                    core.write_failed(lane, error, core.now);
                } else {
                    core.pipe_ended(lane, PipeEnd::Error(error), core.now);
                }
                let mut pipes = std::collections::BTreeSet::new();
                while let Some(event) = core.poll_event() {
                    if let CoreEvent::PipeHealthChanged(change) = event
                        && let Some(fault) = change.physical_failure
                    {
                        assert_eq!(fault.report.connection, id);
                        assert_eq!(fault.report.round.get(), 1);
                        assert_eq!(fault.retry_at, Some(fault.at + delay));
                        pipes.insert(change.pipe.0);
                    }
                }
                assert_eq!(pipes, [0, 2].into());
            }
        }

        #[test]
        fn physical_failures_accept_distinct_rounds_in_any_order() {
            let (mut core, _) = two_pipes(Scheduler::Affinity, None, 0);
            let owner = std::sync::Arc::new(());
            let id = crate::CarrierConnId::new(&owner);
            core.set_pipe_connection(PipeId(2), &id);
            for (round, fresh) in [(2, true), (1, true), (1, false), (2, false)] {
                let report = crate::adapter::CarrierFailureReport::new(
                    id.clone(),
                    std::num::NonZeroU64::new(round).unwrap(),
                    std::io::ErrorKind::ConnectionReset,
                );
                assert_eq!(
                    core.report_carrier_failure(PipeId(2), report, core.now)
                        .unwrap(),
                    fresh
                );
            }
        }

        #[test]
        fn close_wait_does_not_schedule_probation() {
            let (mut core, _) = two_pipes(Scheduler::Affinity, None, 1024);
            let now = core.now;
            core.poll_transmit(PipeId(0), now, &mut TransmitBuf::default());
            std::sync::Arc::make_mut(&mut core.config)
                .scheduling
                .probation = Some(crate::proto::session::Cap::Fixed(Duration::from_millis(5)));
            core.start_probation(2, now);
            let end = core.probation_end(core.att(2).unwrap()).unwrap();
            core.close(crate::VarInt::from_u32(0), b"", now);
            assert!(core.close_waiting());
            core.handle_timeout(end);
            core.assert_future_timeout(end);
        }

        #[test]
        fn peer_abandon_cancels_unilateral_retirement() {
            let (mut core, _) = two_pipes(Scheduler::Affinity, None, 0);
            let now = core.now;
            let delay = Duration::from_millis(10);
            let a = core.att_mut(2).unwrap();
            a.abandon(0);
            a.abandon_acknowledged(delay, now);
            assert_eq!(a.retire_at(), Some(now + delay));
            a.abandon_arrived(0);
            core.handle_timeout(now + delay);
            core.assert_future_timeout(now + delay);
        }

        #[test]
        fn long_gap_is_capped_only_once_another_inbound_pipe_proves_it() {
            use crate::proto::record::Framing;
            use crate::proto::session::pipes::{Attachment, InPipe, InState};
            let (mut core, _) = two_pipes(Scheduler::Affinity, None, 0);
            let mut p = InPipe::new(Framing::ByteStream, 1 << 20, InState::Open, core.now);
            for seconds in [0, 24, 25] {
                p.mp_record(
                    0,
                    1,
                    65536,
                    Duration::ZERO,
                    core.now + Duration::from_secs(seconds),
                );
            }
            let last = core.now + Duration::from_secs(25);
            core.atts.insert(Attachment::new(4, true, 0, 0).with_inp(p));
            let due = |core: &SessionCore| core.silence_due(core.att(4).unwrap()).unwrap() - last;
            assert!(due(&core) >= Duration::from_secs(24));
            let interval = core.inbound_interval();
            core.att_mut(4).unwrap().set_isolated(Some(last + interval));
            assert_eq!(due(&core), Duration::from_secs(20));
            core.att_mut(4).unwrap().set_isolated(None);
            assert!(due(&core) >= Duration::from_secs(24));
        }

        fn waiters(spent: usize) -> SessionCore {
            use crate::proto::session::pipes::Probe;
            let (mut core, _) = two_pipes(Scheduler::Affinity, None, 0);
            let now = core.now + Duration::from_secs(2);
            core.tick(now);
            for _ in 0..spent {
                core.mp_mut().probes_mut().record(Probe::Pipe, now);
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
}
