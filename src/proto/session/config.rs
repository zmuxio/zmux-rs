//! Session configuration and the transport parameters it
//! produces.

use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use super::policy::Scheduler;
use super::{CapacityLimits, SessionPolicy, Tracer};
use crate::proto::decision::{self, Decision};
use crate::proto::keys::secret_flags;
use crate::proto::limit::DatagramLimiter;
use crate::proto::params::{
    Grease, LanesParameter, Locator, MultipathParameter, RoleParameter, TransportParameters,
    ZMUX_MAX_RECORD_SIZE, grease_id,
};

/// Join credentials: the secret sources this endpoint offers for pipe joins. There is no default:
/// a configuration that offers multipath without them is refused
/// ([`crate::ConnectError::InvalidConfig`]) before any bytes go out. A
/// bootstrap on a secure carrier supplies its own secret source.
/// With a PSK or exporter, declare the bootstrap end to end after
/// verifying the peer, using [`Self::end_to_end`] or
/// `Security::declare_end_to_end`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PipeAuth {
    /// Bind joins to the bootstrap carrier exporter.
    pub exporter: bool,
    /// Static join key, mutually exclusive with deferred PSK.
    pub psk: Option<JoinSecret>,
    /// Request a key supplied later through `set_join_secret`.
    pub deferred_psk: bool,
    /// The application has verified the first pipe end to end.
    pub end_to_end: bool,
}

/// A pre-shared key: its bytes are overwritten when it is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct JoinSecret(Vec<u8>);

impl fmt::Debug for JoinSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JoinSecret(..)")
    }
}

impl JoinSecret {
    /// Owns a key and wipes it on drop.
    pub fn new(key: impl Into<Vec<u8>>) -> Self {
        Self(key.into())
    }
}

impl std::ops::Deref for JoinSecret {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for JoinSecret {
    fn drop(&mut self) {
        crate::util::wipe(&mut self.0);
    }
}

impl PipeAuth {
    /// Whether these credentials name a secret source: a pre-shared key
    /// (static or deferred) or the exporter. [`Self::end_to_end`] is
    /// no source.
    #[cfg(all(not(loom), any(feature = "tokio", feature = "blocking")))]
    pub(crate) fn has_source(&self) -> bool {
        self.exporter || self.psk.is_some() || self.deferred_psk
    }

    /// The static pre-shared key, for a test's scripted peer.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    #[must_use]
    pub fn psk_bytes(&self) -> &[u8] {
        self.psk.as_deref().unwrap_or_default()
    }

    /// The Secret Flags these credentials select.
    #[must_use]
    pub fn flags(&self) -> u8 {
        let mut f = 0;
        if self.exporter {
            f |= secret_flags::EXPORTER;
        }
        if self.psk.is_some() || self.deferred_psk {
            f |= secret_flags::PSK;
        }
        f
    }
}

impl fmt::Debug for PipeAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipeAuth")
            .field("exporter", &self.exporter)
            .field("psk", &self.psk.as_ref().map(|_| ".."))
            .field("deferred_psk", &self.deferred_psk)
            .field("end_to_end", &self.end_to_end)
            .finish()
    }
}

/// The level of a [`Logger`] message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum LogLevel {
    /// Detail for debugging.
    Debug,
    /// Information.
    Info,
    /// Something the application should look at.
    Warn,
    /// A failure zmux contained.
    Error,
}

/// The logger of a session or listener ([`HooksConfig::logger`]): a callback
/// taking a level and a message, so that zmux depends on no logging crate.
/// It is called on the thread that logs, a runtime worker included, after
/// every lock is released, and must not block: a host whose logging waits
/// (a language binding) subscribes with [`Config::events`] instead.
#[derive(Clone)]
pub struct Logger(pub Arc<LogFn>);

/// The callable behind a [`Logger`].
pub type LogFn = dyn Fn(LogLevel, &str) + Send + Sync;

impl Logger {
    /// A logger from a closure.
    pub fn new(f: impl Fn(LogLevel, &str) + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    /// Logs `message` at `level`; a panic of the callback is contained.
    #[cfg(all(not(loom), any(feature = "tokio", feature = "blocking")))]
    pub(crate) fn log(&self, level: LogLevel, message: &str) {
        let f = &self.0;
        decision::host(|| f(level, message));
    }
}

impl fmt::Debug for Logger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Logger(..)")
    }
}

/// What a [`RecordPolicy`] and an [`AllowRecordMode`] know of a carrier.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct RecordPolicyInput {
    /// It has an exporter.
    pub has_exporter: bool,
    /// It declares the Bound contract.
    pub secure: bool,
    /// The host's name of the path.
    pub label: Option<Arc<str>>,
    /// It is the session's first pipe.
    pub is_first_pipe: bool,
}

/// Chooses each carrier's record mode at the joiner: [`SecurityConfig::record_policy`].
/// A choice of [`RecordMode::Unmanaged`](crate::RecordMode::Unmanaged), which
/// no pipe is joined in, fails the join with the configuration error. It is
/// asked in the call that adds the pipe and must not block: a host whose
/// choice needs I/O makes it before and sets
/// [`PipeOptions::record_mode`](crate::PipeOptions) instead.
#[derive(Clone)]
pub struct RecordPolicy(Arc<RecordPolicyFn>);

type RecordPolicyFn = dyn Fn(&RecordPolicyInput) -> crate::proto::seal::RecordMode + Send + Sync;

impl RecordPolicy {
    /// The policy `f`.
    pub fn new(
        f: impl Fn(&RecordPolicyInput) -> crate::proto::seal::RecordMode + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(f))
    }

    /// Asks the policy.
    #[must_use]
    pub fn choose(&self, input: &RecordPolicyInput) -> crate::proto::seal::RecordMode {
        self.0(input)
    }
}

/// The acceptor's check of a Hello's mode, with the session's host value:
/// [`SecurityConfig::allow_record_mode`]. Asked outside every lock while the join
/// is read; a later answer is bounded by the join's deadline, and one that
/// misses it, or panics, refuses the join.
#[derive(Clone)]
pub struct AllowRecordMode(Arc<AllowRecordModeFn>);

type AllowRecordModeFn = dyn Fn(
        &RecordPolicyInput,
        crate::proto::seal::RecordMode,
        Option<&crate::proto::admission::AdmittedValue>,
    ) -> Decision<bool>
    + Send
    + Sync;

impl AllowRecordMode {
    /// The check `f`: given the carrier, the mode its Hello asks for and
    /// the host value the session's admission attached, if any.
    pub fn new(
        f: impl Fn(
            &RecordPolicyInput,
            crate::proto::seal::RecordMode,
            Option<&crate::proto::admission::AdmittedValue>,
        ) -> bool
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self(Arc::new(move |i, m, a| Decision::Now(f(i, m, a))))
    }

    /// The check `f`, answering when its future completes; it is given its
    /// own copies of the inputs.
    pub fn new_async<F>(
        f: impl Fn(
            RecordPolicyInput,
            crate::proto::seal::RecordMode,
            Option<crate::proto::admission::AdmittedValue>,
        ) -> F
        + Send
        + Sync
        + 'static,
    ) -> Self
    where
        F: Future<Output = bool> + Send + 'static,
    {
        Self(Arc::new(move |i, m, a| {
            Decision::later(f(i.clone(), m, a.cloned()))
        }))
    }

    /// Asks the check; a panic of the call is `None`.
    #[must_use]
    pub fn allows(
        &self,
        input: &RecordPolicyInput,
        mode: crate::proto::seal::RecordMode,
        admitted: Option<&crate::proto::admission::AdmittedValue>,
    ) -> Decision<Option<bool>> {
        decision::call(|| self.0(input, mode, admitted))
    }
}

/// The authenticated Join Hello and the local carrier's admission evidence.
/// The direction is relative to the acceptor.
#[derive(Clone, Debug)]
pub struct JoinAuthorization {
    /// The local session receiving the Join.
    pub session: super::SessionId,
    /// The authorization generation captured when the Hello verified.
    pub auth_generation: u64,
    /// The epoch whose keys authenticated the Hello.
    pub join_epoch: u64,
    /// The local admission's authenticated principal of the bootstrap carrier.
    pub principal: Option<crate::AdmittedValue>,
    /// The locally verified sources of the carrier's halves.
    pub sources: crate::adapter::CarrierHalfSources,
    /// Attachment proposed for admission.
    pub pipe_id: super::PipeId,
    /// Halves supplied by this attachment.
    pub direction: super::PipeDirection,
    /// Protection selected for its records.
    pub record_mode: crate::RecordMode,
    /// Transport family when known.
    pub carrier_kind: Option<crate::CarrierKind>,
    /// Value retained by carrier admission.
    pub admitted: Option<crate::proto::admission::AdmittedValue>,
    /// Structure of the authenticated Hello's first batch.
    pub first_batch: JoinFirstBatch,
}

/// Summary of the authenticated first batch. Flow control and stream state are
/// checked separately before application delivery.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct JoinFirstBatch {
    /// Encoded size in bytes, excluding the Hello envelope.
    pub encoded_bytes: usize,
    /// Number of structurally valid STREAM frames without FIN.
    pub stream_frames: usize,
    /// Payload bytes in those STREAM frames.
    pub stream_bytes: usize,
    /// The batch included an invalid frame or a frame other than STREAM without FIN.
    pub malformed: bool,
}

/// An acceptor's further check of an authenticated join, called outside the session lock.
#[derive(Clone)]
pub struct AuthorizeJoin(
    Arc<dyn Fn(JoinAuthorization) -> Decision<bool> + Send + Sync>,
    pub(crate) Option<Arc<dyn std::any::Any + Send + Sync>>,
);

impl AuthorizeJoin {
    /// The check `f`, given the authenticated join and carrier evidence.
    pub fn new(f: impl Fn(JoinAuthorization) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(move |p| Decision::Now(f(p))), None)
    }

    /// The check `f`, answering when its future completes.
    pub fn new_async<F>(f: impl Fn(JoinAuthorization) -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = bool> + Send + 'static,
    {
        Self(Arc::new(move |p| Decision::later(f(p))), None)
    }

    /// Asks the check; a panic of the call is `None`.
    #[must_use]
    pub fn allows(&self, request: JoinAuthorization) -> Decision<Option<bool>> {
        decision::call(|| self.0(request))
    }
}

impl fmt::Debug for RecordPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecordPolicy(..)")
    }
}

impl fmt::Debug for AllowRecordMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AllowRecordMode(..)")
    }
}

impl fmt::Debug for AuthorizeJoin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizeJoin(..)")
    }
}

/// The liveness settings of a session: the one place of the settings that
/// judge whether the session and its pipes are alive ([`SchedulingConfig::liveness`],
/// replaced while the session runs by `Tuning::set_liveness`). A pipe's
/// own settings are a [`PipeLiveness`](crate::PipeLiveness).
///
/// ```
/// use std::time::Duration;
/// use zmux::{Config, DeadTimeout, Liveness};
///
/// let mut config = Config::default();
/// config.scheduling.liveness = Liveness {
///     keep_alive_period: None,
///     dead_timeout: DeadTimeout::After(Duration::from_secs(5)),
///     ..Liveness::default()
/// };
/// assert!(config.scheduling.liveness.validate().is_ok());
/// ```
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Liveness {
    /// Send `QX_PING` after this much silence (default
    /// [`DEFAULT_KEEP_ALIVE_PERIOD`], 15 s; `None` turns keep-alive off;
    /// at least 1 s when on). The period in effect is capped at half the
    /// effective idle timeout, and each wait is drawn from \[k (1 - j), k\]
    /// with j the [`probe_jitter`](Self::probe_jitter). On, an idle session
    /// stays open while the peer answers and closes within the idle timeout
    /// once its carrier dies; off, the idle timeout ends any session without
    /// application activity.
    pub keep_alive_period: Option<Duration>,
    /// The floor of `T_suspect` for every pipe (default 250 ms, at least
    /// 50 ms).
    pub suspect_floor: Duration,
    /// How long a suspect pipe stays suspect before it fails
    /// ([`DeadTimeout`]; default [`DeadTimeout::Auto`]). A pipe whose
    /// carrier reports its own failure has it off unless its own
    /// [`PipeLiveness::dead_timeout`](crate::PipeLiveness::dead_timeout) is set.
    pub dead_timeout: DeadTimeout,
    /// How often standby pipes and pipes of a less-preferred tier get a
    /// `PIPE_PING` while the session is busy, a traffic frame having been
    /// sent or received within the last 15 s (default
    /// [`DEFAULT_STANDBY_PROBE`], 1 s; `None` turns these faster probes
    /// off, leaving such pipes at the probe interval; at least 1 s when on).
    /// A quiet session probes them at the probe interval, and once more
    /// when traffic resumes.
    pub standby_probe: Option<Duration>,
    /// How long an outbound pipe of a pipe pair stays without an
    /// ack-eliciting byte handed to its carrier before it gets a `PIPE_PING`
    /// (`None` turns these idle probes off; a fixed value is at least 1 s).
    /// The default, `Some(Cap::Auto)`, is half the effective idle timeout
    /// ([`SessionInfo::idle_timeout`](crate::SessionInfo::idle_timeout)),
    /// at least 1 s, and 15 s without one: 15 s with the default timeout,
    /// and rarer once both ends agree on a longer one. A longer interval
    /// only delays the detection of a pipe pair that dies while idle, and
    /// an epoch change repeats at most 15 s apart. Off turns off only
    /// these probes: the `PIPE_PING` that goes with the answer to the peer's,
    /// the standby probes and the probes of attachments without an outbound
    /// direction at the peer stay, and a pipe pair with them off at both
    /// ends is not judged while the session is quiet. Without these probes
    /// the peer keeps a pipe on which only this end still gets through, for
    /// as long as this end does nothing but acknowledge on the others. The
    /// deadline is
    /// measured to the carrier: records that shaping may hold for up to
    /// `max_added_delay` are built that much earlier (but not more often than
    /// every second). Pipes whose attachment has no outbound direction at
    /// the peer are always probed, at most every 15 s.
    pub probe_interval: Option<Cap<Duration>>,
    /// The probe jitter j (default [`DEFAULT_PROBE_JITTER`], 0.25; at least
    /// 0 and below 1): each wait for an idle probe is drawn once, when it
    /// starts, uniformly from \[k (1 - j), k\] for the probe interval k,
    /// and the first wait of the bootstrap pipe from \[0, k\]; it also
    /// spreads the keep-alive waits. Zero gives the fixed schedule of
    /// tests; the standby probes are never jittered.
    pub probe_jitter: f64,
}

impl Default for Liveness {
    fn default() -> Self {
        Self {
            keep_alive_period: Some(DEFAULT_KEEP_ALIVE_PERIOD),
            suspect_floor: DEFAULT_SUSPECT_FLOOR,
            dead_timeout: DeadTimeout::Auto,
            standby_probe: Some(DEFAULT_STANDBY_PROBE),
            probe_interval: Some(Cap::Auto),
            probe_jitter: DEFAULT_PROBE_JITTER,
        }
    }
}

impl Liveness {
    /// Whether the settings are valid: each within the range its field
    /// states.
    pub fn validate(&self) -> Result<(), crate::InvalidConfig> {
        let e = crate::InvalidConfig::new;
        if self.suspect_floor < Duration::from_millis(50) {
            return Err(e("scheduling.liveness.suspect_floor", "set at least 50 ms")
                .with_duration(self.suspect_floor));
        }
        self.dead_timeout.validate()?;
        if !(0.0..1.0).contains(&self.probe_jitter) {
            return Err(e(
                "scheduling.liveness.probe_jitter",
                "set a fraction in [0, 1)",
            )
            .with_float(self.probe_jitter));
        }
        for (name, value) in [
            (
                "scheduling.liveness.keep_alive_period",
                self.keep_alive_period,
            ),
            ("scheduling.liveness.standby_probe", self.standby_probe),
            (
                "scheduling.liveness.probe_interval",
                match self.probe_interval {
                    Some(Cap::Fixed(d)) => Some(d),
                    Some(Cap::Auto) | None => None,
                },
            ),
        ] {
            if let Some(d) = value
                && d < Duration::from_secs(1)
            {
                return Err(e(name, "set at least 1 s or disable with None").with_duration(d));
            }
        }
        Ok(())
    }
}

/// How long a suspect pipe stays suspect before it fails
/// ([`Liveness::dead_timeout`], [`PipeLiveness::dead_timeout`](crate::PipeLiveness::dead_timeout)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DeadTimeout {
    /// Derived: the longer of `T_fail` (at least 2 s) and half the idle
    /// timeout. Once another pipe is known to deliver, a stalled one has
    /// `T_fail`, or half as long again as the outage they shared, but no
    /// more than this. Input keeps a stalled pipe this long too, and from
    /// then on until the peer knows that another one delivers.
    #[default]
    Auto,
    /// Effective `max(T_suspect`, this); at least 1 s, any larger value is
    /// safe (deadlines beyond the clock's range never come).
    After(Duration),
    /// Stall-based failure off: a stalled pipe still turns suspect, is
    /// avoided by the scheduler, has its data reinjected and is probed, and
    /// recovers when acknowledgements resume, but only its carrier's error
    /// or end, its drain deadline, its removal (and the inbound silence of
    /// a receive-only pipe that is not the last live inbound one) fail it.
    Off,
}

impl DeadTimeout {
    /// Whether the setting is valid: [`DeadTimeout::After`] at least 1 s.
    pub fn validate(self) -> Result<(), crate::InvalidConfig> {
        if let Self::After(d) = self
            && d < Duration::from_secs(1)
        {
            return Err(crate::InvalidConfig::new(
                "scheduling.liveness.dead_timeout",
                "set at least 1 s or use DeadTimeout::Off",
            )
            .with_duration(d));
        }
        Ok(())
    }
}

/// A pipe or pool setting that follows the session's
/// ([`Inherit::Session`], the default) or is its own
/// ([`Inherit::Set`]). `T` may itself be an `Option`, `Set(None)` turning
/// the feature off for that pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Inherit<T> {
    /// Follow the session's setting, now and after it changes.
    #[default]
    Session,
    /// This value.
    Set(T),
}

impl<T> Inherit<T> {
    /// The own value; `None` when it follows the session's.
    pub fn own(self) -> Option<T> {
        match self {
            Self::Session => None,
            Self::Set(v) => Some(v),
        }
    }

    /// The value in effect: the own one, else `session`.
    pub fn or(self, session: T) -> T {
        match self {
            Self::Session => session,
            Self::Set(v) => v,
        }
    }
}

/// One field of a [`PipeUpdate`](crate::PipeUpdate): keep the setting
/// ([`Change::Keep`], the default), clear it back to its default
/// ([`Change::Clear`]), or set it ([`Change::Set`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Change<T> {
    /// Leave the setting as it is.
    Keep,
    /// Return the setting to its default, as the field says.
    Clear,
    /// This value.
    Set(T),
}

#[expect(
    clippy::derivable_impls,
    reason = "spelled out to show that T needs no Default"
)]
impl<T> Default for Change<T> {
    fn default() -> Self {
        Self::Keep
    }
}

impl<T> Change<T> {
    pub(super) fn apply(self, replace: impl FnOnce(Option<T>)) {
        match self {
            Self::Keep => {}
            Self::Set(value) => replace(Some(value)),
            Self::Clear => replace(None),
        }
    }

    /// Whether the field changes anything.
    pub fn is_keep(&self) -> bool {
        matches!(self, Self::Keep)
    }
}

/// A per-pipe probe interval: a period, or off; `None` of an override
/// follows the session's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Period {
    /// Run with this period.
    Every(Duration),
    /// Turned off.
    Off,
}

impl Period {
    /// The period; `None` when off.
    #[must_use]
    pub(crate) const fn duration(self) -> Option<Duration> {
        match self {
            Self::Every(d) => Some(d),
            Self::Off => None,
        }
    }

    /// The period of an own setting, `None` being off.
    pub(crate) fn of(d: Option<Duration>) -> Self {
        d.map_or(Self::Off, Self::Every)
    }
}

/// The largest stream count credit the encoding allows, 2^60 (RFC 9000
/// Section 4.6): the value that grants the peer as many streams as the
/// protocol can count, which is in effect no limit. It is the top of the
/// range of [`Config::max_incoming_streams`] and
/// [`UniCredit::Limit`], and of `Tuning::raise_incoming_streams`; it is a
/// value of that range, not a setting (those options have no unlimited
/// setting, and 0 keeps meaning none).
pub const MAX_STREAM_CREDIT: u64 = crate::proto::frame::MAX_COUNT;

/// The default of [`DatagramConfig::send_bytes`]: 1 MiB.
pub const DEFAULT_DATAGRAM_SEND_BYTES: NonZeroUsize =
    NonZeroUsize::new(1024 * 1024).expect("nonzero");

/// The default byte bound of a stream's datagram queues
/// ([`super::DatagramConfig::stream_receive_bytes`]): 512 KiB.
pub const DEFAULT_DATAGRAM_STREAM_BYTES: usize = 512 * 1024;

/// The default handshake timeout ([`TimeoutsConfig::handshake_timeout`]).
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The default join deadline ([`TimeoutsConfig::join_timeout`]).
pub const DEFAULT_JOIN_TIMEOUT: Duration = Duration::from_secs(10);

/// The default shortest wait between redials: of the
/// `redial` hook and of a pipe pool.
pub const DEFAULT_MIN_BACKOFF: Duration = Duration::from_secs(1);

/// The default longest wait between redials, which also bounds a policy's
/// dial delay.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(60);

/// The longest probe interval of an attachment without an outbound
/// direction at the peer, the automatic interval without an idle timeout
/// and the longest automatic repeat of an epoch change.
pub(super) const MAX_ONE_WAY_PROBE: Duration = Duration::from_secs(15);

/// The default keep-alive period ([`Liveness::keep_alive_period`]).
pub const DEFAULT_KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(15);

/// The default standby probe interval
/// ([`Liveness::standby_probe`]).
pub const DEFAULT_STANDBY_PROBE: Duration = Duration::from_secs(1);

/// The default idle timeout ([`TimeoutsConfig::max_idle_timeout`]).
pub const DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// The default probe jitter j ([`Liveness::probe_jitter`]).
pub const DEFAULT_PROBE_JITTER: f64 = 0.25;

/// The default floor of `T_suspect` ([`Liveness::suspect_floor`]).
pub const DEFAULT_SUSPECT_FLOOR: Duration = Duration::from_millis(250);

/// The default overflow delay D of tier gating.
pub const DEFAULT_OVERFLOW_DELAY: Duration = Duration::from_secs(1);

/// The default latency budget: the queueing the carrier queue limiter allows.
pub const DEFAULT_LATENCY_BUDGET: Duration = Duration::from_micros(100);

/// The floor of the automatic stream window cap: K x the BDP of the
/// 1 Gbit/s x 100 ms design point (4 x 12.5 MB) rounded up to a power of
/// two.
pub const STREAM_WINDOW_FLOOR: u64 = 64 * 1024 * 1024;

/// The default memory budget of a session without a listener, the same as a listener's.
pub const DEFAULT_MEMORY_BUDGET: u64 = 1 << 30;

/// A bound or setting of the configuration that is computed unless a
/// value is given: the window caps and the send buffer maximum (bytes),
/// the replay window (pipe IDs), the probe interval and the probation base
/// (durations). [`Cap::Auto`] is the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Cap<T = u64> {
    /// The default: the value the field derives (a memory cap: a floor,
    /// and above it as far as the measured rate and RTT ask and the memory
    /// budget allows).
    #[default]
    Auto,
    /// A fixed value.
    Fixed(T),
}

/// The unidirectional streams the peer may open
/// ([`Config::max_incoming_uni_streams`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum UniCredit {
    /// Staged credit (the default): `initial_max_streams_uni` is 16. The
    /// first accept raises the target to 256. Each session grants as
    /// many slots as its memory budget backs and retries a short grant
    /// when memory is returned.
    #[default]
    Staged,
    /// This many concurrently (0: none; at most [`MAX_STREAM_CREDIT`]).
    /// A finite budget funds that concurrency in batches.
    Limit(u64),
}

impl UniCredit {
    pub(super) fn initial(self) -> u64 {
        match self {
            Self::Staged => STAGED_UNI_STREAMS.0,
            Self::Limit(n) => n,
        }
    }
}

/// The `initial_max_streams_uni` of an unset `max_incoming_uni_streams`,
/// and the limit the first accept raises it to.
pub(crate) const STAGED_UNI_STREAMS: (u64, u64) = (16, 256);
pub(super) const DEFAULT_INITIAL_STREAM_RECEIVE_WINDOW: u64 = 256 * 1024;

/// The predicate of `allow_connection_window_increase`:
/// it is shown the proposed increase of the session receive window and
/// answers whether to allow it. It runs outside every zmux lock on the
/// session's hook context, never on a
/// driver thread; a panic counts as a refusal. Until a later answer comes the
/// window does not grow. A newer proposal replaces one still being answered,
/// whose future is then dropped, as it is when the session ends.
#[derive(Clone)]
pub struct WindowIncrease(Arc<dyn Fn(u64) -> Decision<bool> + Send + Sync>);

impl WindowIncrease {
    /// The predicate `f`.
    pub fn new(f: impl Fn(u64) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(move |d| Decision::Now(f(d))))
    }

    /// The predicate `f`, answering when its future completes.
    pub fn new_async<F>(f: impl Fn(u64) -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = bool> + Send + 'static,
    {
        Self(Arc::new(move |d| Decision::later(f(d))))
    }

    /// Asks the predicate; a panic of the call is `None`.
    #[must_use]
    pub fn allows(&self, increase: u64) -> Decision<Option<bool>> {
        decision::call(|| self.0(increase))
    }
}

impl fmt::Debug for WindowIncrease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WindowIncrease(..)")
    }
}

/// Which stream directions of a multipath session send copies of their
/// chunks on a second pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Redundancy {
    /// Directions of urgency 0 to 2 (the default).
    #[default]
    Urgent,
    /// None, unless a stream turns it on.
    Off,
}

/// The default of [`Config::max_preamble`].
pub const DEFAULT_MAX_PREAMBLE: u64 = 4096;

/// The most [`Config::max_preamble`] may be: what fits one record on every
/// carrier.
pub const MAX_PREAMBLE: u64 = crate::proto::params::MAX_PREAMBLE_FIELD;

/// Session configuration. The fields map to the configuration knobs.
///
/// # Example
///
/// A multipath session that spreads every stream over its pipes, with
/// resumption after all pipes are lost:
///
/// ```
/// use std::time::Duration;
/// use zmux::{Config, PipeAuth, sched::Scheduler};
///
/// let mut config = Config::default();
/// config.multipath.steady_attachments = 8;
/// config.multipath.resume_timeout = Some(Duration::from_secs(60));
/// config.multipath.pipe_auth = PipeAuth{psk:Some(zmux::JoinSecret::new(b"a pre-shared key, 16 bytes or more".to_vec())),..Default::default()};
/// config.scheduling.scheduler = Scheduler::SpreadEta;
/// // Let the preferred tier queue up to 200 ms before a fallback tier
/// // takes the excess.
/// config.scheduling.overflow_delay = Duration::from_millis(200);
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Config {
    /// Memory budget of a standalone session (default [`DEFAULT_MEMORY_BUDGET`],
    /// 1 GiB per session when omitted). Clone a handle to share commitments,
    /// or use `Some(MemoryBudget::new(None))` for unlimited. Accepted sessions share the
    /// listener's budget. Leave this unset on templates and selected inbound
    /// configurations. Admission reserves receive credit before sending
    /// transport parameters. It reduces the initial connection credit to
    /// what fits and refuses the session if it cannot reserve 16 KiB (or the
    /// configured initial window when smaller) of connection credit and carrier working space.
    pub memory_budget: Option<crate::MemoryBudget>,
    /// Concurrent bidirectional streams the peer may open (default 256),
    /// up to [`MAX_STREAM_CREDIT`]. An application that never accepts peer
    /// streams sets 0. A finite budget funds this concurrency in batches
    /// as the peer needs it.
    pub max_incoming_streams: u64,
    /// Concurrent unidirectional streams the peer may open. The default,
    /// [`UniCredit::Staged`], funds more slots on the first accept call.
    /// [`UniCredit::Limit`] sets the target from establishment.
    pub max_incoming_uni_streams: UniCredit,
    /// The largest preamble (open information and TLVs, encoded) of a
    /// stream: 1 to [`MAX_PREAMBLE`], default [`DEFAULT_MAX_PREAMBLE`]. The
    /// peer learns it in the handshake, lowered to a smaller initial stream
    /// receive window. The streams this endpoint opens carry at most this
    /// and what the peer accepts; a shaper holds the largest at once, so a
    /// larger value needs a shaper of a higher rate.
    pub max_preamble: u64,
    /// Announce datagram support (default false).
    pub enable_datagrams: bool,
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) accounting_tickets: Option<crate::driver::accounting::AccountingTicketSink>,
    /// The subscriptions ([`Config::events`]): the sessions queue their
    /// trace records for each.
    pub(crate) subscriptions: Vec<crate::proto::host_events::Sender>,
    /// The Session Locator this endpoint announces: set by a listener that
    /// routes joins to the session (and, for the sans-IO core's tests, by
    /// `TestHooks::locator`); empty accepts no joins.
    pub(crate) locator: Vec<u8>,
    #[cfg(feature = "test-hooks")]
    pub(crate) test_hooks: TestHooks,
    /// Datagram settings.
    pub datagram: DatagramConfig,
    /// Hooks settings.
    pub hooks: HooksConfig,
    /// Multipath settings.
    pub multipath: MultipathConfig,
    /// Runtime settings.
    pub runtime: RuntimeConfig,
    /// Scheduling settings.
    pub scheduling: SchedulingConfig,
    /// Security settings.
    pub security: SecurityConfig,
    /// Shaping settings.
    pub shaping: ShapingConfig,
    /// Timeouts settings.
    pub timeouts: TimeoutsConfig,
    /// Windows settings.
    pub windows: WindowsConfig,
}

/// Carrier 0-RTT under remembered parameters from a plain QMux peer.
/// Store the parameters with the carrier's resumption context and pass
/// them back only for the same context. Early STREAM data may be replayed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EarlyData {
    /// Carrier early data (TLS 1.3 early data, QUIC 0-RTT) is allowed, so
    /// early streams may be replayed.
    pub carrier_early_data: bool,
    /// The bootstrap pipe's first carrier write waits for
    #[cfg_attr(
        feature = "tokio",
        doc = " [`Session`](crate::Session)`::release_first_flight`,"
    )]
    #[cfg_attr(not(feature = "tokio"), doc = " `Session``::release_first_flight`,")]
    /// or until [`TimeoutsConfig::handshake_timeout`] has passed since the session
    /// started
    /// ([`SessionDiagnostics::first_flight_timeouts`](super::SessionDiagnostics::first_flight_timeouts)); the
    /// handshake timeout runs from the release. Streams written before the release leave in the
    /// same write as the transport parameters when carrier 0-RTT is authorized.
    /// Available to the initiating endpoint.
    pub hold_first_flight: bool,
}

impl EarlyData {
    /// With carrier early data allowed (or not); see the type's
    /// documentation for replay.
    #[must_use]
    pub const fn with_carrier_early_data(mut self, on: bool) -> Self {
        self.carrier_early_data = on;
        self
    }

    /// With the first flight held (or not); see
    /// [`Self::hold_first_flight`].
    #[must_use]
    pub const fn with_hold_first_flight(mut self, on: bool) -> Self {
        self.hold_first_flight = on;
        self
    }
}

/// The `redial` hook of a session: a dial
/// function built for the driver that runs the session. Clones share the
/// function.
#[derive(Clone)]
pub struct Redial {
    #[cfg(all(feature = "blocking", not(loom)))]
    dial: RedialFn,
    finished: Option<Arc<dyn Fn(RedialResult) + Send + Sync>>,
}

/// The reason a session calls its redial hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedialCause {
    /// Restore lost coverage.
    Recovery,
    /// Replace a degraded attachment.
    QualityReplacement,
    /// Replace the existing attachments after an epoch change.
    ReplacePipes,
}

/// Session-local identity and reason of a redial hook invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedialAttempt {
    /// Session-local attempt identifier.
    pub id: u64,
    /// Requested carrier direction.
    pub direction: super::PipeDirection,
    /// Reason for starting the attempt.
    pub cause: RedialCause,
}

/// Terminal result of one invocation. Success means the join was confirmed.
#[derive(Clone, Debug)]
pub struct RedialResult {
    /// Opening attempt being reported.
    pub attempt: RedialAttempt,
    /// Attachments produced by the attempt.
    pub pipe_ids: Vec<super::PipeId>,
    /// Final disposition of the attempt.
    pub outcome: RedialOutcome,
}

#[derive(Clone, Debug)]
/// Result of one carrier opening attempt.
pub enum RedialOutcome {
    /// The replacement was attached.
    Attached,
    /// The attempt failed with the given cause.
    Failed(super::PipeError),
    /// The attempt was cancelled with the given cause.
    Cancelled(super::PipeError),
}

/// Sole holder of a redial's completion. The callback belongs to the attempt
/// until the carrier handoff transfers it to the pending attachment.
#[cfg(all(feature = "blocking", not(loom)))]
pub(crate) struct RedialCompletion {
    request: RedialAttempt,
    finished: Option<Arc<dyn Fn(RedialResult) + Send + Sync>>,
    pipe_ids: Vec<super::PipeId>,
}

#[cfg(all(feature = "blocking", not(loom)))]
impl RedialCompletion {
    pub(crate) fn panicked() -> std::io::Error {
        std::io::Error::other("redial dial callback panicked")
    }

    pub(crate) fn request(&self) -> crate::DialRequest {
        let mut request = crate::DialRequest::new(self.request.direction);
        request.redial = Some(self.request);
        request
    }

    pub(crate) fn set_pipe(&mut self, pipe: super::PipeId) {
        self.pipe_ids.push(pipe);
    }

    pub(crate) fn complete(mut self, result: Result<(), super::PipeError>) {
        let outcome = match result {
            Ok(()) => RedialOutcome::Attached,
            Err(
                error @ (super::PipeError::CallerCancelled(_) | super::PipeError::SessionLost(_)),
            ) => RedialOutcome::Cancelled(error),
            Err(error) => RedialOutcome::Failed(error),
        };
        self.notify(outcome);
    }

    fn notify(&mut self, outcome: RedialOutcome) {
        if let Some(finished) = self.finished.take() {
            let result = RedialResult {
                attempt: self.request,
                pipe_ids: std::mem::take(&mut self.pipe_ids),
                outcome,
            };
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| finished(result)));
        }
    }
}

#[cfg(all(feature = "blocking", not(loom)))]
impl Drop for RedialCompletion {
    fn drop(&mut self) {
        self.notify(RedialOutcome::Cancelled(super::PipeError::CallerCancelled(
            None,
        )));
    }
}

#[cfg(all(feature = "blocking", not(loom)))]
#[derive(Clone)]
enum RedialFn {
    #[cfg(all(feature = "blocking", not(loom)))]
    Blocking(crate::blocking::Dial),
}

impl Redial {
    /// The std driver's hook: a blocking dial function, run on a thread of
    /// the session.
    #[cfg(all(feature = "blocking", not(loom)))]
    pub fn blocking<F>(f: F) -> Self
    where
        F: Fn(crate::DialRequest) -> std::io::Result<crate::blocking::PipeIo>
            + Send
            + Sync
            + 'static,
    {
        Self {
            dial: RedialFn::Blocking(crate::blocking::Dial::new(f)),
            finished: None,
        }
    }

    /// Invoked once for every attempt that calls this hook's dial function.
    #[must_use]
    pub fn with_finished(
        mut self,
        finished: impl Fn(RedialResult) + Send + Sync + 'static,
    ) -> Self {
        self.finished = Some(Arc::new(finished));
        self
    }

    #[cfg(all(feature = "blocking", not(loom)))]
    pub(crate) fn completion(&self, attempt: RedialAttempt) -> RedialCompletion {
        RedialCompletion {
            request: attempt,
            finished: self.finished.clone(),
            pipe_ids: Vec::new(),
        }
    }

    /// The std driver's dial function, if built for it.
    #[cfg(all(feature = "blocking", not(loom)))]
    pub(crate) fn as_blocking(&self) -> Option<&crate::blocking::Dial> {
        #[allow(
            unreachable_patterns,
            clippy::match_wildcard_for_single_variants,
            reason = "the other variant exists only when both drivers are built"
        )]
        match &self.dial {
            RedialFn::Blocking(d) => Some(d),
            _ => None,
        }
    }
}

impl fmt::Debug for Redial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Redial(..)")
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            memory_budget: None,
            max_incoming_streams: 256,
            max_incoming_uni_streams: UniCredit::Staged,
            max_preamble: DEFAULT_MAX_PREAMBLE,
            enable_datagrams: false,
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            accounting_tickets: None,
            subscriptions: Vec::new(),
            locator: Vec::new(),
            #[cfg(feature = "test-hooks")]
            test_hooks: TestHooks::default(),
            datagram: DatagramConfig::default(),
            hooks: HooksConfig::default(),
            multipath: MultipathConfig::default(),
            runtime: RuntimeConfig::default(),
            scheduling: SchedulingConfig::default(),
            security: SecurityConfig::default(),
            shaping: ShapingConfig::default(),
            timeouts: TimeoutsConfig::default(),
            windows: WindowsConfig::default(),
        }
    }
}

/// Deterministic values for the conformance trace runner. Only reachable with the `test-hooks`
/// feature.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
#[allow(clippy::struct_excessive_bools, reason = "independent test switches")]
#[cfg(feature = "test-hooks")]
pub struct TestHooks {
    /// Send exactly these transport parameters (plus the GREASE one).
    pub transport_parameters: Option<TransportParameters>,
    /// The GREASE transport parameter.
    pub grease_tp: Option<(u64, Vec<u8>)>,
    /// The GREASE TLV of the first preamble; no other preamble carries one.
    pub grease_tlv: Option<(u64, Vec<u8>)>,
    /// The `zmux_role` nonce.
    pub role_nonce: Option<u64>,
    /// The first `QX_PING` request sequence number.
    pub ping_seq_start: Option<u64>,
    /// The initial smoothed RTT.
    pub rtt: Option<Duration>,
    /// The `zmux_multipath` Session Nonce.
    pub session_nonce: Option<[u8; 16]>,
    /// The `zmux_max_lanes` Lane Key instead of a random one.
    pub lane_key: Option<[u8; 16]>,
    /// The initial smoothed RTT of particular pipes.
    pub pipe_rtt: Vec<(u64, Duration)>,
    /// The Session Locator a core announces without a listener, so that
    /// joins can be routed to it in tests of the sans-IO core.
    pub locator: Vec<u8>,
    /// The Locator of epoch e announced as this prefix followed by e in decimal ASCII.
    pub epoch_locator_prefix: Option<Vec<u8>>,
    /// The cap of unretired attachments of the peer, instead of the attachment limit.
    pub pipe_cap: Option<usize>,
    /// No `QX_PING` request in the first record (the traces predate that
    /// optional sample).
    pub no_first_ping: bool,
    /// The carrier queue limiter paces no carrier: the traces' in-memory
    /// carriers take bytes as the trace says.
    pub unpaced: bool,
    /// Leave all batches to the Tokio driver task so a test can stage
    /// multiple ready writes in one application poll.
    pub disable_write_through: bool,
    /// The seed of the idle-probe and keep-alive waits' draws instead of
    /// a random one (each pipe's draws follow from it and the pipe ID).
    pub probe_seed: Option<u64>,
    /// Ablations for the scheduler's unit tests, each turning one rule
    /// off: `spread-eta`'s ECF backlog with all ready data of the level for
    /// every direction, not the round robin's share.
    pub no_ecf_share: bool,
    /// `spread-eta`'s BLEST checks all of F against the stream's credit,
    /// not F / n.
    pub no_blest_share: bool,
    /// How long an application close waits for the carriers to take
    /// `CONNECTION_CLOSE` instead of 1 s.
    pub close_handoff_limit: Option<Duration>,
    /// The linger timeout instead of three RTTs within 250 ms to 2 s.
    pub linger_timeout: Option<Duration>,
    /// Set once a shutdown's GOAWAY phase 2 is done (its final GOAWAY
    /// sent, or none needed).
    pub goaway_final: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl Config {
    /// Enables accounting and publishes each attachment's ticket to the given
    /// collection at handoff. The caller owns the collection's lifetime.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[must_use]
    pub fn with_accounting_tickets(mut self, tickets: &crate::AccountingTickets) -> Self {
        self.runtime.accounting.enabled = true;
        self.accounting_tickets = Some(tickets.sink());
        self
    }

    /// Subscribes to what this configuration's logger and tracer are told:
    /// queued for the host to read from the returned
    /// [`HostEvents`](crate::HostEvents) when it wants, on its own thread,
    /// each trace record with its session's [`SessionId`](crate::SessionId).
    /// Every session of the configuration (and of its clones made after)
    /// writes to it. The sessions' log lines (beside [`HooksConfig::logger`],
    /// which keeps being called directly) and trace records are queued for
    /// the subscription directly, beside [`HooksConfig::tracer`], which keeps
    /// being called (from a queue of its own, each consumer having one queue
    /// and one count of what it dropped). A second call makes a second subscription that also reads
    /// every event. The subscription ends when it is closed
    /// ([`HostEvents::close`](crate::HostEvents::close)) or when the
    /// configuration, its clones and their sessions are gone.
    ///
    /// Each session's trace records have a backlog of
    /// [`HooksConfig::tracer_backlog`] events: an event that finds it full is dropped and counted in a
    /// [`TraceRecord::Dropped`](crate::TraceRecord::Dropped) of that session,
    /// which stands before the next event accepted or before its end; the
    /// session's `Established`, those counts and its `Closed` are never
    /// dropped. A session's log lines have a backlog of as many lines: a
    /// line that finds it full is dropped and counted in the session's
    /// `log_lines_dropped` statistic, never in a trace `Dropped`.
    pub fn events(&mut self) -> crate::proto::host_events::HostEvents {
        use crate::proto::host_events::HostEvents;
        let (events, tx) = HostEvents::channel(1);
        self.subscriptions.push(tx);
        events
    }

    /// A configuration for multipath: the
    /// recommended steady attachment limit of 8 and the Join
    /// credentials, which multipath needs; the rest default.
    ///
    /// ```
    /// use zmux::{Config, PipeAuth};
    ///
    /// let config = Config::multipath(PipeAuth{psk:Some(zmux::JoinSecret::new(*b"a pre-shared key of 32 bytes....")),..Default::default()});
    /// assert_eq!(config.multipath.steady_attachments, 8);
    /// ```
    #[must_use]
    pub fn multipath(pipe_auth: PipeAuth) -> Self {
        Self {
            multipath: MultipathConfig {
                steady_attachments: 8,
                pipe_auth,
                ..Default::default()
            },
            ..Self::default()
        }
    }

    /// The locator this endpoint announces: the listener's, else the test
    /// hook's.
    pub(crate) fn own_locator(&self) -> &[u8] {
        #[cfg(feature = "test-hooks")]
        if self.locator.is_empty() {
            return &self.test_hooks.locator;
        }
        &self.locator
    }

    #[cfg_attr(
        not(feature = "test-hooks"),
        expect(
            clippy::unused_self,
            reason = "only the test hooks read the session here"
        )
    )]
    pub(super) fn replay_parameters(&self) -> Option<&TransportParameters> {
        configured!(None, self.test_hooks.transport_parameters.as_ref())
    }

    /// The trace-runner hooks.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn test_hooks(&mut self) -> &mut TestHooks {
        &mut self.test_hooks
    }

    /// The Maximum Preamble Size this endpoint announces: the configured
    /// one, or its smallest initial stream window when that is smaller.
    pub(super) fn preamble_limit(&self) -> u64 {
        self.windows
            .initial_stream_receive_window
            .min(self.max_preamble)
    }

    /// A stream's own cap of auto-tuning: a fixed cap, or none (the
    /// automatic cap is the memory allowance, applied as the window grows).
    pub(crate) fn stream_window_cap(&self) -> u64 {
        match self.windows.max_stream_receive_window {
            Cap::Fixed(v) => v,
            Cap::Auto => crate::proto::varint::MAX,
        }
    }

    /// Whether a session started with this configuration offers multipath. A
    /// running one keeps what it offered.
    pub(crate) fn offers_multipath(&self) -> bool {
        self.multipath.steady_attachments > 1 || self.multipath.resume_timeout.is_some()
    }

    /// Requested transport parameters before memory admission, with zero
    /// nonces and keys. Admission can reduce the initial connection window
    /// and advertise a first batch of the requested stream concurrency.
    #[must_use]
    pub fn initial_parameters(&self) -> TransportParameters {
        self.transport_parameters(None, [0; 16], [0; 16])
    }

    /// The transport parameters this endpoint sends,
    /// with `zmux_role` auto when `role_nonce` is given.
    pub(crate) fn transport_parameters(
        &self,
        role_nonce: Option<u64>,
        session_nonce: [u8; 16],
        lane_key: [u8; 16],
    ) -> TransportParameters {
        if let Some(tp) = self.replay_parameters() {
            return tp.clone();
        }
        let idle = self.idle_millis();
        let window = self.windows.initial_stream_receive_window;
        let mp = self.offers_multipath();
        let resume = self.multipath.resume_timeout.map(Self::wire_millis);
        TransportParameters {
            zmux_multipath: mp.then(|| MultipathParameter {
                secret_flags: self.multipath.pipe_auth.flags(),
                session_nonce,
                locator: Locator::new(self.own_locator()).unwrap_or_default(),
            }),
            zmux_session_crypto: mp.then(|| self.security.session_crypto.clone()),
            zmux_resume: resume.filter(|_| mp),
            max_idle_timeout: (idle > 0).then_some(idle),
            initial_max_data: Some(self.windows.initial_connection_receive_window),
            initial_max_stream_data_bidi_local: Some(window),
            initial_max_stream_data_bidi_remote: Some(window),
            initial_max_stream_data_uni: Some(window),
            initial_max_streams_bidi: Some(self.max_incoming_streams),
            initial_max_streams_uni: Some(self.max_incoming_uni_streams.initial()),
            reset_stream_at: true,
            max_datagram_frame_size: self.enable_datagrams.then_some(ZMUX_MAX_RECORD_SIZE),
            max_record_size: Some(ZMUX_MAX_RECORD_SIZE),
            zmux_role: role_nonce.map(|nonce| RoleParameter::Auto { nonce }),
            zmux_goaway: true,
            zmux_preamble: Some(self.preamble_limit()),
            zmux_priority: true,
            zmux_pipe_ack: true,
            zmux_peer_quality: self.scheduling.peer_quality,
            zmux_ack_time: true,
            zmux_max_lanes: Some(LanesParameter {
                max_lanes: self.multipath.max_lanes,
                lane_key,
            }),
            zmux_family: true,
            // A pipe that a multipath session joins may have a datagram
            // channel; a single-pipe session announces it only when its
            // bootstrap carrier has one ([`super::SessionCore::set_pipe_channel`]).
            zmux_carrier_datagrams: self.enable_datagrams && mp,
            zmux_carrier_datagram_padding: self.enable_datagrams && mp,
            application_protocols: self
                .runtime
                .protocols
                .as_ref()
                .map(|p| p.iter().map(|n| n.as_bytes().to_vec()).collect()),
            ..TransportParameters::default()
        }
    }

    /// The GREASE parameter: the hook's, or a random one.
    #[cfg_attr(
        not(feature = "test-hooks"),
        expect(
            clippy::unused_self,
            reason = "only the test hooks read the session here"
        )
    )]
    pub(crate) fn grease_parameter(&self, random: u64) -> (u64, Vec<u8>) {
        #[cfg(feature = "test-hooks")]
        if let Some(g) = &self.test_hooks.grease_tp {
            return g.clone();
        }
        let n = random & 0xffff_ffff;
        let id = grease_id(n).unwrap_or(27);
        let len = ((random >> 32) % 17) as usize;
        let value = (0..len).map(|i| random.to_le_bytes()[i % 8]).collect();
        (id, value)
    }

    /// Resolves this session's shaping budget and local limits before a secure Establish
    /// writes.
    ///
    /// The budget source is sampled once. Use this same configuration for
    /// the resulting session so its receipt checks use the sampled budget.
    ///
    /// # Errors
    ///
    /// The local limits or sampled policy are invalid, or the budget source panicked.
    pub fn prepare_establish_shaping(
        &mut self,
        role: crate::Role,
    ) -> Result<(super::shaping::Budget, super::shaping::Limits), crate::InvalidConfig> {
        let limits = self.shaping.limits.as_deref().cloned().unwrap_or_default();
        limits.validate()?;
        let Some(budget) = self.ask_shaping_budget(role)? else {
            return Ok((super::shaping::Budget::lightweight(), limits));
        };
        budget.validate_under(&limits)?;
        let sampled = budget.clone();
        self.shaping.budget = Some(super::shaping::ShapingBudget::new(move || sampled.clone()));
        Ok((budget, limits))
    }

    /// One session's budget for an end of `role`: [`ShapingConfig::budget`]
    /// when set, else with a shaper its budget for the direction `role` sends.
    /// `None`: the built-in one, which every session starts with.
    pub(crate) fn ask_shaping_budget(
        &self,
        role: crate::Role,
    ) -> Result<Option<super::shaping::Budget>, crate::InvalidConfig> {
        if let Some(budget) = &self.shaping.budget {
            return budget.ask().map(Some);
        }
        let Some(shaper) = &self.shaping.shaper else {
            return Ok(None);
        };
        let budget = shaper.direction_budget(role).map(|b| b.ask()).transpose()?;
        Ok(Some(budget.unwrap_or_default()))
    }

    /// The join deadline ([`TimeoutsConfig::join_timeout`]).
    pub(crate) fn join_wait(&self) -> Duration {
        self.timeouts.join_timeout
    }

    /// This configuration as one for the incoming sessions of a listener on
    /// `clock`, whose own limits bound their setup.
    #[cfg(all(not(loom), any(feature = "tokio", feature = "blocking")))]
    pub(crate) fn inbound(
        mut self,
        clock: &crate::ClockDomain,
    ) -> Result<Self, crate::InvalidConfig> {
        self.check_inbound()?;
        if self.runtime.clock_domain == crate::ClockDomain::default() {
            self.runtime.clock_domain = clock.clone();
        }
        if self.runtime.clock_domain != *clock {
            return Err(crate::InvalidConfig::new(
                "runtime.clock_domain",
                "use the listener clock or the default domain",
            ));
        }
        Ok(self)
    }

    /// [`Self::validate`] for incoming sessions.
    #[cfg(all(not(loom), any(feature = "tokio", feature = "blocking")))]
    pub(crate) fn check_inbound(&self) -> Result<(), crate::InvalidConfig> {
        if self.memory_budget.is_some() {
            return Err(crate::InvalidConfig::new(
                "memory_budget",
                "incoming sessions share the listener budget, set ListenerConfig.memory_budget and leave Config.memory_budget unset",
            ));
        }
        if self.timeouts.handshake_timeout != Some(DEFAULT_HANDSHAKE_TIMEOUT) {
            return Err(crate::InvalidConfig::new(
                "timeouts.handshake_timeout",
                "for outgoing sessions: ListenerLimits::handshake_timeout bounds incoming ones",
            ));
        }
        self.validate()
    }

    /// The handshake timeout in effect: [`TimeoutsConfig::handshake_timeout`];
    /// `Duration::MAX`, a deadline that never comes, for no timeout.
    #[must_use]
    pub fn handshake_wait(&self) -> Duration {
        self.timeouts.handshake_timeout.unwrap_or(Duration::MAX)
    }

    /// The `max_idle_timeout` this endpoint announces, in milliseconds
    /// (0: none).
    pub(crate) fn idle_millis(&self) -> u64 {
        self.timeouts.max_idle_timeout.map_or(0, Self::wire_millis)
    }

    fn wire_millis(duration: Duration) -> u64 {
        duration
            .as_nanos()
            .div_ceil(1_000_000)
            .min((1u128 << 62) - 1) as u64
    }

    /// The keep-alive period in effect; `None` when off.
    pub(crate) fn keep_alive(&self) -> Option<Duration> {
        self.scheduling.liveness.keep_alive_period
    }

    /// The standby probe interval in effect; `None` when off.
    pub(crate) fn standby_probe(&self) -> Option<Duration> {
        self.scheduling.liveness.standby_probe
    }

    /// The per-stream datagram byte bound in effect
    /// ([`super::DatagramConfig::stream_receive_bytes`], `Some(0)` the
    /// default): `None` without one.
    pub(crate) fn stream_bytes_bound(&self) -> Option<usize> {
        match self.datagram.stream_receive_bytes {
            Some(0) => Some(DEFAULT_DATAGRAM_STREAM_BYTES),
            bound => bound,
        }
    }

    /// Checks the configuration as creating a session does: the error a
    /// connect, accept or listener with it would fail with, naming the
    /// field (`InvalidConfig::field`).
    /// Checks that need the first pipe (its secret source) are left to
    /// the session.
    pub fn validate(&self) -> Result<(), crate::InvalidConfig> {
        if self.own_locator().len() > Locator::MAX_LEN {
            return Err(crate::InvalidConfig::new("locator", "above 255 bytes"));
        }
        self.security.epoch_policy.validate()?;
        if self.datagram.copy_budget_percent > 100 {
            return Err(crate::InvalidConfig::new(
                "datagram.copy_budget_percent",
                "set a percentage in 0..=100",
            )
            .with_value(u64::from(self.datagram.copy_budget_percent)));
        }
        if let Some(width) = self.datagram.dedup_window.filter(|&width| width < 64) {
            return Err(crate::InvalidConfig::new(
                "datagram.dedup_window",
                "set a width of at least 64, or none to follow the traffic",
            )
            .with_value(width as u64));
        }
        let fixed = |c: Cap| match c {
            Cap::Auto => u64::MAX,
            Cap::Fixed(v) => v,
        };
        if self.windows.initial_stream_receive_window == 0 {
            return Err(crate::InvalidConfig::new(
                "windows.initial_stream_receive_window",
                "0 is invalid, set a positive value",
            )
            .with_value(self.windows.initial_stream_receive_window));
        }
        if self.windows.initial_stream_receive_window
            > fixed(self.windows.max_stream_receive_window)
        {
            return Err(crate::InvalidConfig::new(
                "windows.initial_stream_receive_window",
                "reduce to at most windows.max_stream_receive_window",
            )
            .with_value(self.windows.initial_stream_receive_window));
        }
        if self.windows.initial_connection_receive_window == 0 {
            return Err(crate::InvalidConfig::new(
                "windows.initial_connection_receive_window",
                "0 is invalid, set a positive value",
            )
            .with_value(self.windows.initial_connection_receive_window));
        }
        if self.windows.initial_connection_receive_window
            > fixed(self.windows.max_connection_receive_window)
        {
            return Err(crate::InvalidConfig::new(
                "windows.initial_connection_receive_window",
                "reduce to at most windows.max_connection_receive_window",
            )
            .with_value(self.windows.initial_connection_receive_window));
        }
        if self.max_incoming_streams > MAX_STREAM_CREDIT {
            return Err(crate::InvalidConfig::new(
                "max_incoming_streams",
                "set a stream count in 0..=2^60",
            )
            .with_value(self.max_incoming_streams));
        }
        if let UniCredit::Limit(n) = self.max_incoming_uni_streams
            && n > MAX_STREAM_CREDIT
        {
            return Err(crate::InvalidConfig::new(
                "max_incoming_uni_streams",
                "set a stream count in 0..=2^60",
            )
            .with_value(n));
        }
        // Values sent as variable-length integers.
        let varint_max = crate::proto::varint::MAX;
        let too_large = "reduce to at most 2^62 - 1";
        for (field, cap) in [
            (
                "windows.max_stream_receive_window",
                self.windows.max_stream_receive_window,
            ),
            (
                "windows.max_connection_receive_window",
                self.windows.max_connection_receive_window,
            ),
        ] {
            if let Cap::Fixed(v) = cap
                && v > varint_max
            {
                return Err(crate::InvalidConfig::new(field, too_large).with_value(v));
            }
        }
        for (field, v) in [
            (
                "windows.initial_stream_receive_window",
                self.windows.initial_stream_receive_window,
            ),
            (
                "windows.initial_connection_receive_window",
                self.windows.initial_connection_receive_window,
            ),
        ] {
            if v > varint_max {
                return Err(crate::InvalidConfig::new(field, too_large).with_value(v));
            }
        }
        if !(1..=MAX_PREAMBLE).contains(&self.max_preamble) {
            return Err(
                crate::InvalidConfig::new("max_preamble", "set 1 to 8160 bytes")
                    .with_value(self.max_preamble),
            );
        }
        if !crate::proto::record::supports_record_floor(self.windows.max_send_record) {
            return Err(crate::InvalidConfig::new(
                "windows.max_send_record",
                "set at least 8192 bytes",
            )
            .with_value(self.windows.max_send_record as u64));
        }
        if self.windows.send_buffer == 0 {
            return Err(crate::InvalidConfig::new(
                "windows.send_buffer",
                "0 is invalid, set a positive value",
            ));
        }
        for (field, zero) in [
            ("datagram.receive_bytes", self.datagram.receive_bytes == 0),
            (
                "datagram.queue_delay",
                self.datagram.queue_delay == Some(Duration::ZERO),
            ),
        ] {
            if zero {
                return Err(crate::InvalidConfig::new(
                    field,
                    "0 is invalid, set a positive value",
                ));
            }
        }
        self.multipath.limits().validate()?;
        if self.multipath.max_lanes.get() > varint_max {
            return Err(
                crate::InvalidConfig::new("multipath.max_lanes", "above 2^62 - 1")
                    .with_value(self.multipath.max_lanes.get()),
            );
        }
        for (field, duration) in [
            ("timeouts.max_idle_timeout", self.timeouts.max_idle_timeout),
            ("multipath.resume_timeout", self.multipath.resume_timeout),
        ] {
            if let Some(duration) = duration
                && duration < Duration::from_millis(1)
            {
                return Err(crate::InvalidConfig::new(
                    field,
                    "set at least 1 ms or disable with None",
                )
                .with_duration(duration));
            }
        }
        self.scheduling.liveness.validate()?;
        if self.multipath.join_early_hello == Some(0) {
            return Err(crate::InvalidConfig::new(
                "multipath.join_early_hello",
                "zero: turn the first batch off with None",
            ));
        }
        if matches!(self.scheduling.probation, Some(Cap::Fixed(d)) if d.is_zero()) {
            return Err(crate::InvalidConfig::new(
                "scheduling.probation",
                "a base of zero: turn probation off with None",
            ));
        }
        if let Some(limits) = self.shaping.limits.as_deref() {
            limits.validate()?;
        }
        if !(1..=2_147_483_647).contains(&self.scheduling.spread_chunk) {
            return Err(crate::InvalidConfig::new(
                "scheduling.spread_chunk",
                "set a chunk size in 1..=2_147_483_647",
            )
            .with_value(self.scheduling.spread_chunk as u64));
        }
        let a = &self.multipath.pipe_auth;
        if let Some(key) = a.psk.as_ref()
            && key.len() < 16
        {
            return Err(crate::InvalidConfig::new(
                "multipath.pipe_auth.psk",
                "supply at least 16 bytes",
            )
            .with_value(key.len() as u64));
        }
        if self.security.session_crypto.check_local().is_err() {
            return Err(crate::InvalidConfig::new(
                "security.session_crypto",
                "must hold Suite 1 and Group 2 and only values of this build, ascending, once each",
            ));
        }
        if a.deferred_psk && a.psk.is_some() {
            return Err(crate::InvalidConfig::new(
                "multipath.pipe_auth.deferred_psk",
                "clear the static key before enabling deferred authentication",
            ));
        }
        if self
            .runtime
            .protocols
            .as_ref()
            .is_some_and(|p| p.is_empty() || p.iter().any(String::is_empty))
        {
            return Err(crate::InvalidConfig::new(
                "runtime.protocols",
                "supply a nonempty list of nonempty protocol names or use None",
            ));
        }
        if self.timeouts.join_timeout.is_zero()
            || self.timeouts.join_timeout > super::MAX_JOIN_TIMEOUT
        {
            return Err(crate::InvalidConfig::new(
                "timeouts.join_timeout",
                "set a positive duration no greater than 60 s",
            )
            .with_duration(self.timeouts.join_timeout));
        }
        self.multipath.redial_backoff.validate().map_err(|e| {
            e.at(match e.field() {
                "Backoff::min" => "multipath.redial_backoff.min",
                "Backoff::jitter" => "multipath.redial_backoff.jitter",
                "Backoff::jitter_up" => "multipath.redial_backoff.jitter_up",
                _ => "multipath.redial_backoff",
            })
        })?;
        Ok(())
    }

    /// The secret source check, made once the first pipe is known: with
    /// multipath or resume requires a source in `pipe_auth` or a first pipe
    /// on the secure carrier. An Establish supplies its own exporter.
    #[cfg(all(not(loom), any(feature = "tokio", feature = "blocking")))]
    pub(crate) fn check_source(&self, secure_first_pipe: bool) -> Result<(), crate::InvalidConfig> {
        if !secure_first_pipe && self.offers_multipath() && !self.multipath.pipe_auth.has_source() {
            return Err(crate::InvalidConfig::new(
                "multipath.pipe_auth",
                "multipath needs a secret source: a PSK, a deferred PSK, the exporter, or a secure first pipe",
            ));
        }
        Ok(())
    }
}

/// Borrowed GREASE parameter for encoding.
pub(crate) fn grease_ref(g: &(u64, Vec<u8>)) -> Grease<'_> {
    Grease {
        id: g.0,
        value: &g.1,
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, Duration};

    #[test]
    fn wire_timeouts_round_up_and_saturate() {
        let mut c = Config::default();
        c.multipath.pipe_auth.psk = Some(super::JoinSecret(vec![42; 32]));
        let max = (1u64 << 62) - 1;
        for (duration, expected) in [
            (Duration::from_nanos(1), None),
            (Duration::from_millis(1), Some(1)),
            (Duration::from_micros(1001), Some(2)),
            (Duration::from_millis(max), Some(max)),
            (
                Duration::from_millis(max) + Duration::from_nanos(1),
                Some(max),
            ),
            (Duration::MAX, Some(max)),
        ] {
            c.timeouts.max_idle_timeout = Some(duration);
            c.multipath.resume_timeout = None;
            assert_eq!(
                c.validate().is_ok(),
                expected.is_some(),
                "idle {duration:?}"
            );
            if let Some(ms) = expected {
                assert_eq!(c.idle_millis(), ms);
            }
            c.timeouts.max_idle_timeout = None;
            c.multipath.resume_timeout = Some(duration);
            assert_eq!(
                c.validate().is_ok(),
                expected.is_some(),
                "resume {duration:?}"
            );
            if let Some(ms) = expected {
                assert_eq!(
                    c.transport_parameters(None, [0; 16], [0; 16]).zmux_resume,
                    Some(ms)
                );
            }
        }
    }

    #[test]
    fn spread_chunk_uses_positive_signed_32_bit_range() {
        for (spread_chunk, valid) in [
            (0, false),
            (1, true),
            (2_147_483_647, true),
            (2_147_483_648, false),
        ] {
            let c = Config {
                scheduling: crate::SchedulingConfig {
                    spread_chunk,
                    ..Default::default()
                },
                ..Config::default()
            };
            if valid {
                assert_eq!(c.validate(), Ok(()));
            } else {
                let error = c.validate().unwrap_err();
                assert_eq!(error.field(), "scheduling.spread_chunk");
                assert!(error.to_string().contains(&format!(
                    "scheduling.spread_chunk={}",
                    c.scheduling.spread_chunk
                )));
            }
        }
    }

    /// A Locator its length field cannot hold is an error, not an empty one.
    #[test]
    fn a_locator_above_255_bytes_is_an_error() {
        let mut c = Config {
            locator: vec![1; 255],
            ..Config::default()
        };
        assert_eq!(c.validate(), Ok(()));
        c.locator = vec![1; 256];
        assert_eq!(
            c.validate(),
            Err(crate::InvalidConfig::new("locator", "above 255 bytes"))
        );
    }
}

/// Datagram settings for a session.
#[derive(Debug, Clone)]
pub struct DatagramConfig {
    /// `datagram_limiter`: limiters that police the
    /// datagrams of each direction; unset (the default) nothing is called.
    /// The core never calls them: the driver asks them outside every lock
    /// and passes the verdicts ([`super::SessionCore::try_send_datagram`],
    /// [`super::ReceivedDatagram`]).
    pub limiter: DatagramLimiter,
    /// The target queueing delay of every datagram queue: the send queue,
    /// the session receive queue and each stream's (default `Some(20 ms)`;
    /// `None` turns the bound off, leaving the byte bounds;
    /// `Some(Duration::ZERO)` is a configuration error). Once the
    /// datagrams leaving a queue have waited longer than it for 100 ms,
    /// CoDel (RFC 8289) drops some of them as they leave, more the longer
    /// the standing delay lasts, each counted as dropped; a datagram alone
    /// in its queue is never dropped for its delay. A forwarder sets it
    /// near the delay its traffic tolerates (20 to 50 ms for interactive
    /// traffic).
    pub queue_delay: Option<Duration>,
    /// Bytes held across stream, session, unopened and receive-limiter queues
    /// (default 1 MiB, at least 1). Every datagram is charged its payload and
    /// a fixed cost for its descriptor, so this also bounds empty ones. The
    /// largest queue sheds its oldest packet first.
    pub receive_bytes: usize,
    /// Received session datagrams (flow 0) waiting for the application
    /// (default `None`, as many as [`receive_bytes`](Self::receive_bytes)
    /// holds); the oldest make room.
    pub receive_queue: Option<NonZeroUsize>,
    /// Bytes the session holds for sending datagrams (default
    /// [`DEFAULT_DATAGRAM_SEND_BYTES`], 1 MiB): the session queue, every
    /// stream's send queue, queued and committed unsent capsules, copies and native
    /// submissions whose carrier outcome is not settled yet, one bound for
    /// originals and copies together. Every entry is charged its payload and
    /// a fixed cost for its descriptor. Waiting copies give way to originals
    /// first. A session datagram cannot evict
    /// protected entries and leaves all queues intact on refusal. Packet
    /// streams evict the oldest eligible entries and then admit even if
    /// protected entries prevent fitting. Copies never evict originals.
    /// A single oversized datagram may be held alone.
    pub send_bytes: NonZeroUsize,
    /// A bound on the number of entries that
    /// [`send_bytes`](Self::send_bytes) covers (default `None`). At
    /// capacity, waiting copies and then the oldest queued original make
    /// room. If every slot awaits a carrier outcome, new datagrams are dropped.
    pub send_queue: Option<NonZeroUsize>,
    /// Datagram entries held per stream and direction (default `None`).
    /// Receiving, the stream's queued datagrams; sending, its queued and
    /// natively submitted datagrams and its queued capsules together. The
    /// stream's oldest evictable entries make room.
    pub stream_queue: Option<NonZeroUsize>,
    /// Number of same-family receive sequences to remember. `None`, the
    /// default, covers the arrivals of the last seconds, so that a copy on a
    /// slower pipe is still recognized. Otherwise the width stays fixed, at
    /// least 64. The memory budget funds either, and a refusal keeps the
    /// narrower window.
    pub dedup_window: Option<usize>,
    /// Maximum bytes held for one stream in each direction, charged as
    /// [`send_bytes`](Self::send_bytes) is
    /// (default [`DEFAULT_DATAGRAM_STREAM_BYTES`],
    /// 512 KiB; `Some(0)` is the default; `None` for no per-stream bound,
    /// unlimited). Receiving, the
    /// stream's queued datagrams; sending, its queued and natively
    /// submitted datagrams, its queued capsules and its committed capsule
    /// bytes not yet sent. The oldest evictable entries make room; an
    /// entry larger than the bound is taken alone.
    pub stream_receive_bytes: Option<usize>,
    /// Local lifetime of datagrams in a stream's receive queue.
    /// `None` leaves expiry to the queue's delay policy.
    pub receive_lifetime: Option<Duration>,
    /// Maximum datagrams held while waiting for a peer to open their streams.
    pub hold_packets: Option<usize>,
    /// Holding lifetime. The default uses one smoothed RTT.
    pub hold_time: Option<Duration>,
    /// Maximum total sends of a logical datagram (default `None`: as many as
    /// [`Duplicate`](super::DatagramCopyPolicy::Duplicate) requests, one per
    /// eligible pipe).
    pub copy_limit: Option<std::num::NonZeroU8>,
    /// Shared outgoing allowance of Adaptive datagram copies and urgent STREAM
    /// replicas, as a percentage of original bytes. Requested duplicates are
    /// outside it.
    pub copy_budget_percent: u8,
    /// Permits standby paths to carry replicas.
    pub replica_standby: bool,
    /// Defaults for datagrams sent in this direction.
    pub defaults: super::DatagramSendOptions,
}
impl Default for DatagramConfig {
    fn default() -> Self {
        Self {
            limiter: DatagramLimiter::default(),
            queue_delay: Some(super::codel::DEFAULT_DATAGRAM_QUEUE_DELAY),
            receive_bytes: 1024 * 1024,
            receive_queue: None,
            send_bytes: DEFAULT_DATAGRAM_SEND_BYTES,
            send_queue: None,
            stream_queue: None,
            dedup_window: None,
            stream_receive_bytes: Some(DEFAULT_DATAGRAM_STREAM_BYTES),
            receive_lifetime: None,
            hold_packets: None,
            hold_time: None,
            copy_limit: None,
            copy_budget_percent: 20,
            replica_standby: false,
            defaults: super::DatagramSendOptions {
                deadline: None,
                carrier: None,
                copies: None,
                urgent: None,
                independent_fate: None,
            },
        }
    }
}
/// Hooks settings for a session.
#[derive(Debug, Clone)]
pub struct HooksConfig {
    /// How many trace events, and how many log lines, each session keeps
    /// unread for each consumer: a subscription ([`Config::events`]) or the
    /// [`tracer`](Self::tracer). Default
    /// [`DEFAULT_TRACER_BACKLOG`](crate::DEFAULT_TRACER_BACKLOG), 256. An
    /// event that finds the backlog full is dropped and counted.
    pub tracer_backlog: NonZeroUsize,
    /// `allow_connection_window_increase`: when set,
    /// the session receive window grows only by increases the predicate
    /// approves. At most one proposal is open, the newest; the
    /// driver runs the predicate outside every lock.
    pub allow_connection_window_increase: Option<WindowIncrease>,
    /// `before_active_timeout` (default
    /// [`DEFAULT_BEFORE_ACTIVE_TIMEOUT`](crate::DEFAULT_BEFORE_ACTIVE_TIMEOUT), 10 s;
    /// `None` is unbounded): after it the hook's
    /// [`ActiveCancel`](crate::ActiveCancel) fires; the engine still waits
    /// for its return. It applies only while the hook runs.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub before_active_timeout: Option<Duration>,
    /// `before_active` (default none): the host's activation hook, called
    /// once per accepted pipe (Join acceptor, bootstrap responder) after
    /// attachment and before the first active record, while the engine does
    /// no I/O on that carrier. Unset: no hold and unchanged output. The std
    /// driver offers it to Join acceptors only: its reader threads block in
    /// the carrier and cannot stop at the bootstrap activation point.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub before_active: Option<crate::BeforeActive>,
    /// `inbound_join` (default none): one report per inbound Join that
    /// passed host authorization, success after the release, or why it
    /// ended.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub inbound_join: Option<crate::InboundJoinHook>,
    /// The logger: called with a level and a message, outside every lock;
    /// it must not block. Unset (the default), nothing is logged. zmux logs
    /// only what the application would otherwise not see: the removal of
    /// the last pipe of a direction while streams are open,
    /// [`SessionEvent::ResumeUnattended`](crate::SessionEvent::ResumeUnattended),
    /// and failures of host callbacks that zmux contains.
    pub logger: Option<Logger>,
    /// `tracer`: observes the session's events, called
    /// in order outside every lock on the session's hook context. `None` (the default) costs
    /// nothing.
    pub tracer: Option<Arc<dyn Tracer>>,
}
impl Default for HooksConfig {
    fn default() -> Self {
        Self {
            tracer_backlog: crate::proto::host_events::DEFAULT_TRACER_BACKLOG,
            allow_connection_window_increase: None,
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            before_active_timeout: Some(crate::DEFAULT_BEFORE_ACTIVE_TIMEOUT),
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            before_active: None,
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            inbound_join: None,
            logger: None,
            tracer: None,
        }
    }
}
// Startup keeps the capacity and policy inputs flat. Each field is listed
// once for construction, readback and replacement. Revocation is an action
// on an existing authorization generation, never a stored setting.
/// Multipath settings for a session.
#[derive(Debug, Clone)]
pub struct MultipathConfig {
    /// The first batch of a Hello, in bytes (default 8 KiB; `None` turns it
    /// off; a set value is at least 1): larger ones outgrow the first
    /// congestion window and delay both the Hello and the Reply. The batch is cut to what
    /// the Hello's handshake message floor of 8192 bytes leaves after its Locator and key
    /// share. A first batch has no forward secrecy: a host whose data needs it turns it off.
    pub join_early_hello: Option<usize>,
    /// The lanes accepted on each inbound pipe, lane 0 included, a
    /// limit that applies to every session, single-pipe
    /// ones included (default [`DEFAULT_MAX_LANES`](crate::DEFAULT_MAX_LANES), 258; any value, and 1 accepts no lanes): the `zmux_max_lanes` this
    /// endpoint sends. Outbound lanes follow the peer's value and the carrier.
    pub max_lanes: std::num::NonZeroU64,
    /// The backoff between two dials of the
    /// `redial` hook (default
    /// [`Backoff::default`](crate::Backoff): from [`DEFAULT_MIN_BACKOFF`],
    /// 1 s, doubling after each failure up to [`DEFAULT_MAX_BACKOFF`],
    /// 60 s, with [`DEFAULT_BACKOFF_JITTER`](crate::DEFAULT_BACKOFF_JITTER)),
    /// measured from the start of the previous attempt.
    pub redial_backoff: crate::Backoff,
    /// The redial hook: dials a carrier that replaces the session's pipe
    /// once the session suspends or lacks a direction, for a session that
    /// runs on one pipe at a time. A dialling session runs it
    /// (`Session::start`); a session a listener
    /// accepted never dials, and its peer redials. It runs with
    /// `redial_backoff`; a refused
    /// join adds its own backoff, and a dial waits for the longer of the
    /// two. A multipath session that keeps several pipes uses pipe pools
    /// instead. The hook is built for the
    /// driver that runs the session (`Redial::new` for the tokio driver,
    /// `Redial::blocking` for the std driver); a driver ignores a hook
    /// built for the other one.
    pub redial: Option<Redial>,
    /// Resume grace period; `None` (the default) disables resume. A set
    /// period is at least 1 ms: `Some(Duration::ZERO)` is a configuration
    /// error, and a fraction of a millisecond is rounded up to the
    /// millisecond the transport parameter carries. The wire value saturates at
    /// 2^62 - 1. Resume needs a secret
    /// source, and a session that accepts needs a listener; a dialling
    /// session should have a redial source
    /// (`redial` or a pipe pool). A session controller or an explicit capacity
    /// change can also open a replacement carrier. Without an active recovery
    /// source, the session reports [`crate::SessionEvent::ResumeUnattended`].
    pub resume_timeout: Option<Duration>,
    /// Join credentials (required for multipath).
    pub pipe_auth: PipeAuth,
    /// Initial steady attachments ([`CapacityLimits::steady_attachments`]). To
    /// add pipes later, start with at least two.
    pub steady_attachments: u32,
    /// Initial join headroom.
    pub join_headroom: u32,
    /// Initial local carriers ([`CapacityLimits::local_carriers`]).
    pub local_carriers: Option<NonZeroUsize>,
    /// Initial pending peer joins ([`CapacityLimits::pending_peer_joins`]).
    pub pending_peer_joins: Option<NonZeroUsize>,
    /// Initial recovery burst.
    pub recovery_burst: NonZeroUsize,
    /// Initial revision.
    pub revision: u64,
    /// Initial authorize join.
    pub authorize_join: Option<AuthorizeJoin>,
    /// Initial join source routes.
    pub join_source_routes: Option<Arc<std::collections::BTreeSet<Arc<str>>>>,
    /// Initial candidate exclusions.
    pub candidate_exclusions:
        Option<Arc<std::collections::BTreeMap<super::CandidateId, super::DirectionExclusion>>>,
    /// Initial stability.
    pub stability: super::StabilityPolicy,
}

// One list for both projecting and installing the runtime policy. The
// revocation command belongs exclusively to an update.
macro_rules! multipath_config {
    (limits [$($limit:ident),*], policy [$($field:ident),*]) => {
        impl MultipathConfig {
            pub(crate) fn limits(&self) -> CapacityLimits {
                CapacityLimits { $( $limit: self.$limit, )* }
            }
            pub(crate) fn policy(&self) -> SessionPolicy {
                SessionPolicy {
                    limits: self.limits(),
                    revoke_join_authorization: false,
                    $( $field: self.$field.clone(), )*
                }
            }
            pub(crate) fn install(&mut self, policy: SessionPolicy) {
                $( self.$limit = policy.limits.$limit; )*
                $( self.$field = policy.$field; )*
            }
        }
        impl Default for MultipathConfig {
            fn default() -> Self {
                let policy = SessionPolicy::default();
                Self {
                    join_early_hello: Some(8 << 10),
                    max_lanes: crate::proto::params::DEFAULT_MAX_LANES,
                    redial_backoff: crate::Backoff::default(),
                    redial: None,
                    resume_timeout: None,
                    pipe_auth: PipeAuth::default(),
                    $( $limit: policy.limits.$limit, )*
                    $( $field: policy.$field, )*
                }
            }
        }
    };
}
multipath_config!(
    limits [steady_attachments, join_headroom, local_carriers, pending_peer_joins, recovery_burst],
    policy [revision, authorize_join, join_source_routes, candidate_exclusions, stability]
);

/// Runtime settings for a session.
#[derive(Debug, Clone, Default)]
pub struct RuntimeConfig {
    /// Opt-in attribution of protocol records.
    pub accounting: super::AccountingPolicy,
    /// Monotonic clock domain shared with an optional controller and its cache.
    pub clock_domain: super::ClockDomain,
    /// `protocols`: application protocols to
    /// offer, in preference order, with the `qmux` crate's
    /// `application_protocols` transport parameter, for carriers without
    /// TLS. The protocol both offered (the
    /// accepting side's preference first) is the session's `protocol()`.
    /// `None` (the default) sends nothing; interoperability only, not part
    /// of zmux.
    pub protocols: Option<Vec<String>>,
}

/// Scheduling settings for a session.
#[derive(Debug, Clone)]
pub struct SchedulingConfig {
    /// The liveness settings of the session and the defaults of its pipes
    /// (default [`Liveness::default`]): keep-alive, the suspicion floor, the
    /// dead timeout and the probes.
    pub liveness: Liveness,
    /// The overflow delay D of tier gating: a
    /// tier is saturated when the data offered to it and queued on its
    /// pipes would take longer than this to drain at its aggregate rate,
    /// or data has waited for it longer; only the excess goes to the next
    /// tier. Default 1 s.
    pub overflow_delay: Duration,
    /// Maximum age of peer-reported delivery and loss evidence, defaulting to 60 seconds.
    pub peer_quality_max_age: Option<Duration>,
    /// Advertise support for peer-reported receive quality: the peer's
    /// delivery windows and the loss its carrier counters show, each reported
    /// without waiting for the other. While the peer acknowledges data this
    /// endpoint samples the counters of its own carriers for its reports, at
    /// most once a second and in the background, whether or not the host reads
    /// statistics.
    pub peer_quality: bool,
    /// The base of the probation of pipes that join or return from
    /// suspicion, a parameter of `scheduler` (default `Some(Cap::Auto)`: 4 x
    /// smoothed RTT for the first join of a path without history and max(1
    /// s, 4 x smoothed RTT) otherwise; `None` turns probation off; a fixed
    /// base is above zero).
    pub probation: Option<Cap<Duration>>,
    /// Sliding receive queue-delay window. Zero selects the 30-second default.
    pub queue_delay_window: Duration,
    /// The local receive scheduling preference (default `affinity`).
    pub receive_scheduler: Scheduler,
    /// The `redundancy` parameter of `scheduler` (default
    /// [`Redundancy::Urgent`]): which stream directions have copies of
    /// their chunks sent on a second pipe of the tier; a stream's `set_redundant` overrides it.
    pub redundancy: Redundancy,
    /// The session's default send scheduling policy (default `affinity`).
    pub scheduler: Scheduler,
    /// The `spread-eta` chunk size (default 16 KiB), from 1 to 2^31 - 1 bytes.
    pub spread_chunk: usize,
}
impl Default for SchedulingConfig {
    fn default() -> Self {
        Self {
            liveness: Liveness::default(),
            overflow_delay: DEFAULT_OVERFLOW_DELAY,
            peer_quality_max_age: None,
            peer_quality: false,
            probation: Some(Cap::Auto),
            queue_delay_window: Duration::ZERO,
            receive_scheduler: Scheduler::Affinity,
            redundancy: Redundancy::Urgent,
            scheduler: Scheduler::Affinity,
            spread_chunk: 16 * 1024,
        }
    }
}
/// Security settings for a session.
#[derive(Debug, Clone)]
pub struct SecurityConfig {
    /// The acceptor's check of a Hello's mode; unset passes only Sealed.
    pub allow_record_mode: Option<AllowRecordMode>,
    /// `early_data` (default off): stream data before the peer's
    /// parameters arrive; see [`EarlyData`].
    pub early_data: EarlyData,
    /// When the session starts an epoch exchange on its own:
    /// every hour, every 2^16 joins, once after the first Sealed or Bound pipe of a session
    /// whose secret is a TLS exporter's or a pre-shared key's, and once after a
    /// suspension, by default.
    pub epoch_policy: crate::proto::session::EpochPolicy,
    /// Chooses the record mode of each carrier this endpoint joins; unset is always
    /// Sealed. [`PipeOptions::record_mode`](crate::PipeOptions::record_mode) wins over it.
    pub record_policy: Option<RecordPolicy>,
    /// This endpoint's sets of Join Suites and Groups, as `zmux_session_crypto` declares
    /// them and the join keys and epoch secrets take them: every Suite and Group of this
    /// build by default. Each set is ascending, without duplicates, and holds Suite 1 and
    /// Group 2 respectively and only values of this build. An endpoint that requires
    /// post-quantum joins leaves Group 1 out.
    pub session_crypto: crate::proto::seal::SessionCrypto,
}
impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            allow_record_mode: None,
            early_data: EarlyData::default(),
            epoch_policy: crate::proto::session::EpochPolicy::default(),
            record_policy: None,
            session_crypto: crate::proto::seal::SessionCrypto::local(),
        }
    }
}
/// Shaping settings for a session.
#[derive(Debug, Clone, Default)]
pub struct ShapingConfig {
    /// Gives the shaping configuration's budget, called once when the session is created
    /// (default: none: the `shaper`'s budget for the direction the session's role
    /// sends, a client up and a server down, if it has one). It is in force
    /// without a `shaper` too, and cannot widen `shaping_limits`.
    pub budget: Option<super::shaping::ShapingBudget>,
    /// Plans the messages of a Join; unset: none. The kind in its view is the carrier's.
    pub handshake_shaper: Option<super::shaping::HandshakeShaper>,
    /// Local caps on the direction's shaping policy.
    pub limits: Option<Box<super::shaping::Limits>>,
    /// The shaper factory installed when the session is created (default:
    /// none), as if by `set_shaper`: every pipe of the session, the
    /// bootstrap pipe of an accepted session and joined pipes included, is
    /// shaped from its first record. `set_shaper` replaces it.
    pub shaper: Option<Arc<dyn super::shaping::Factory>>,
}

/// Timeouts settings for a session.
#[derive(Debug, Clone)]
pub struct TimeoutsConfig {
    /// Abandon establishment after this long (default
    /// [`DEFAULT_HANDSHAKE_TIMEOUT`], 10 s; `None` is no timeout). It
    /// bounds establishment only: the peer's parameters processed and pipe
    /// 0's record with the local ones written, which may come after
    /// [`CoreEvent::Established`](super::CoreEvent::Established).
    pub handshake_timeout: Option<Duration>,
    /// The join deadline (default [`DEFAULT_JOIN_TIMEOUT`], 10 s; a
    /// positive duration of at most [`MAX_JOIN_TIMEOUT`](super::MAX_JOIN_TIMEOUT),
    /// 60 s, which session epochs rely on; there is no setting without a timeout): every
    /// join, lane confirmation and held peer join ends by it, and
    #[cfg_attr(
        feature = "tokio",
        doc = " [`Session`](crate::Session)`::add_pipe` waits at most this"
    )]
    #[cfg_attr(
        not(feature = "tokio"),
        doc = " `Session``::add_pipe` waits at most this"
    )]
    /// long. It does not depend on `handshake_timeout`.
    pub join_timeout: Duration,
    /// `max_idle_timeout` (default [`DEFAULT_MAX_IDLE_TIMEOUT`], 30 s; `None`
    /// is no local limit and announces none). A set duration is at least
    /// 1 ms and rounds up to the next whole millisecond for the transport
    /// parameter. The wire value saturates at 2^62 - 1.
    pub max_idle_timeout: Option<Duration>,
}
impl Default for TimeoutsConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            join_timeout: DEFAULT_JOIN_TIMEOUT,
            max_idle_timeout: Some(DEFAULT_MAX_IDLE_TIMEOUT),
        }
    }
}
/// Windows settings for a session.
#[derive(Debug, Clone)]
pub struct WindowsConfig {
    /// Initial session receive window (default 1 MiB, at least 1).
    pub initial_connection_receive_window: u64,
    /// Initial stream receive window (default 256 KiB, at least 1).
    pub initial_stream_receive_window: u64,
    /// The queueing below the session that the sender's limiter allows
    /// (default 100 us). It also bounds the span of a write call.
    pub latency_budget: Duration,
    /// Cap of the auto-tuned session window. The default [`Cap::Auto`]
    /// grows within the space the session can reserve for receive credit.
    pub max_connection_receive_window: Cap,
    /// The largest Frames field of the records this endpoint sends, before
    /// the peer's `max_record_size` caps it (default 16382, one TLS record; at least
    /// 8192, the carrier record floor, and no upper bound: a cap that the peer's limit
    /// reduces).
    pub max_send_record: usize,
    /// Cap of auto-tuned stream windows (default [`Cap::Auto`]: at least
    /// [`STREAM_WINDOW_FLOOR`], 64 MiB, K x the BDP of the 1 Gbit/s x
    /// 100 ms design point, and beyond it as far as auto-tuning asks and
    /// the memory budget allows).
    pub max_stream_receive_window: Cap,
    /// Unsent stream bytes shared fairly across directions (default 4 MiB).
    /// Each direction has a 64 KiB floor subject to its own limit and backing.
    pub send_buffer: u64,
}
impl Default for WindowsConfig {
    fn default() -> Self {
        Self {
            initial_connection_receive_window: 1024 * 1024,
            initial_stream_receive_window: DEFAULT_INITIAL_STREAM_RECEIVE_WINDOW,
            latency_budget: DEFAULT_LATENCY_BUDGET,
            max_connection_receive_window: Cap::Auto,
            max_send_record: crate::util::usize_sat(crate::proto::params::DEFAULT_MAX_RECORD_SIZE),
            max_stream_receive_window: Cap::Auto,
            send_buffer: 4 * 1024 * 1024,
        }
    }
}
