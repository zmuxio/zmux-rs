//! Session configuration and the transport parameters it
//! produces.

use std::fmt;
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
/// ([`crate::ConnectError::InvalidConfig`]).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PipeAuth {
    pub(crate) exporter: bool,
    pub(crate) psk: Option<JoinSecret>,
    pub(crate) deferred_psk: bool,
    pub(crate) end_to_end: bool,
}

/// A pre-shared key: its bytes are overwritten when it is dropped.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct JoinSecret(Vec<u8>);

impl JoinSecret {
    pub(crate) fn new(key: Vec<u8>) -> Self {
        Self(key)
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
    /// No credentials (the default): multipath cannot be offered.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Derives the join secret from the exporter of the innermost
    /// end-to-end handshake of the bootstrap carriers (E); today its
    /// source is TLS 1.3 that this process terminates (a TLS connection,
    /// or the QUIC connection under the carrier). The driver reads the
    /// value from the bootstrap carrier's exporter; a carrier without one
    /// is [`crate::ConnectError::InvalidConfig`].
    #[must_use]
    pub fn exporter() -> Self {
        Self {
            exporter: true,
            ..Self::default()
        }
    }

    /// A pre-shared key of at least 16 bytes (P): static, or derived per
    /// session by the application from its own authenticated exchange.
    pub fn psk(key: impl Into<Vec<u8>>) -> Self {
        Self {
            psk: Some(JoinSecret::new(key.into())),
            ..Self::default()
        }
    }

    /// A pre-shared key given later with
    /// [`SessionCore::set_join_secret`](super::SessionCore::set_join_secret),
    /// for example once the application authenticated the peer. It offers P like a static key.
    /// Until the key is given, local joins fail with
    /// [`PipeError::JoinPending`](super::PipeError::JoinPending)
    /// and the peer's are held for at most the handshake timeout. Excludes
    /// a static key.
    #[must_use]
    pub fn deferred_psk() -> Self {
        Self {
            deferred_psk: true,
            ..Self::default()
        }
    }

    /// Adds a deferred pre-shared key to these credentials
    /// ([`Self::deferred_psk`]).
    #[must_use]
    pub fn with_deferred_psk(mut self) -> Self {
        self.deferred_psk = true;
        self
    }

    /// Whether these credentials name a secret source: a pre-shared key
    /// (static or deferred) or the exporter. [`Self::with_end_to_end`] is
    /// no source.
    #[cfg(all(not(loom), any(feature = "tokio", feature = "blocking")))]
    pub(crate) fn has_source(&self) -> bool {
        self.exporter || self.psk.is_some() || self.deferred_psk
    }

    /// Declares in advance what
    /// [`SessionCore::declare_end_to_end`](super::SessionCore::declare_end_to_end) declares:
    /// the host proved pipe 0 end to end. Without it, a session whose first pipe is
    /// not on the secure carrier has no join keys. It is no secret source: it only
    /// releases the join keys of one. On a secure first pipe it is accepted and has
    /// no effect, so one configuration serves both kinds of first pipe.
    #[must_use]
    pub fn with_end_to_end(mut self) -> Self {
        self.end_to_end = true;
        self
    }

    /// Adds a pre-shared key to these credentials.
    #[must_use]
    pub fn with_psk(mut self, key: impl Into<Vec<u8>>) -> Self {
        self.psk = Some(JoinSecret::new(key.into()));
        self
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

/// The logger of a session or listener ([`Config::logger`]): a callback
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

/// Chooses each carrier's record mode at the joiner: [`Config::record_policy`].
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
/// [`Config::allow_record_mode`]. Asked outside every lock while the join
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
    pub sources: crate::CarrierHalfSources,
    pub pipe_id: super::PipeId,
    pub direction: super::PipeDirection,
    pub record_mode: crate::RecordMode,
    pub carrier_kind: Option<crate::CarrierKind>,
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
pub struct AuthorizeJoin(Arc<dyn Fn(JoinAuthorization) -> Decision<bool> + Send + Sync>);

impl AuthorizeJoin {
    /// The check `f`, given the authenticated join and carrier evidence.
    pub fn new(f: impl Fn(JoinAuthorization) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(move |p| Decision::Now(f(p))))
    }

    /// The check `f`, answering when its future completes.
    pub fn new_async<F>(f: impl Fn(JoinAuthorization) -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = bool> + Send + 'static,
    {
        Self(Arc::new(move |p| Decision::later(f(p))))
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
/// judge whether the session and its pipes are alive ([`Config::liveness`],
/// replaced while the session runs by `Session::set_liveness`). A pipe's
/// own settings are a [`PipeLiveness`](crate::PipeLiveness).
///
/// ```
/// use std::time::Duration;
/// use zmux::{Config, DeadTimeout, Liveness};
///
/// let mut config = Config::default();
/// config.liveness = Liveness {
///     keep_alive_period: None,
///     dead_timeout: DeadTimeout::After(Duration::from_secs(5)),
///     ..Liveness::default()
/// };
/// assert!(config.liveness.validate().is_ok());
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
    /// (default [`DEFAULT_PROBE_INTERVAL`], 15 s; `None` turns these idle
    /// probes off; at least 1 s when on). A longer interval only delays the
    /// detection of a pipe pair that dies while idle. Off turns off only
    /// these probes: the `PIPE_PING` that goes with the answer to the peer's,
    /// the standby probes and the probes of attachments without an outbound
    /// direction at the peer stay, and a pipe pair with them off at both
    /// ends is not judged while the session is quiet. The deadline is
    /// measured to the carrier: records that shaping may hold for up to
    /// `max_added_delay` are built that much earlier (but not more often than
    /// every second). Pipes whose attachment has no outbound direction at
    /// the peer are always probed, at most every 15 s.
    pub probe_interval: Option<Duration>,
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
            probe_interval: Some(DEFAULT_PROBE_INTERVAL),
            probe_jitter: DEFAULT_PROBE_JITTER,
        }
    }
}

impl Liveness {
    /// Whether the settings are valid: each within the range its field
    /// states.
    pub fn validate(&self) -> Result<(), crate::InvalidConfig> {
        let e = crate::InvalidConfig::new;
        let below = |d: Option<Duration>| d.is_some_and(|d| d < Duration::from_secs(1));
        if self.suspect_floor < Duration::from_millis(50) {
            return Err(e("liveness.suspect_floor", "below 50 ms"));
        }
        self.dead_timeout.validate()?;
        if !(0.0..1.0).contains(&self.probe_jitter) {
            return Err(e("liveness.probe_jitter", "outside [0, 1)"));
        }
        if below(self.keep_alive_period) {
            return Err(e("liveness.keep_alive_period", "below 1 s"));
        }
        if below(self.standby_probe) {
            return Err(e("liveness.standby_probe", "below 1 s"));
        }
        if below(self.probe_interval) {
            return Err(e("liveness.probe_interval", "below 1 s"));
        }
        Ok(())
    }
}

/// How long a suspect pipe stays suspect before it fails
/// ([`Liveness::dead_timeout`], [`PipeLiveness::dead_timeout`](crate::PipeLiveness::dead_timeout)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DeadTimeout {
    /// Derived: effective `max(T_suspect`, `T_fail`) with resume and
    /// `max(T_fail`, half the idle timeout) without.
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
        if matches!(self, Self::After(d) if d < Duration::from_secs(1)) {
            return Err(crate::InvalidConfig::new(
                "liveness.dead_timeout",
                "below 1 s",
            ));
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Change<T> {
    /// Leave the setting as it is.
    #[default]
    Keep,
    /// Return the setting to its default, as the field says.
    Clear,
    /// This value.
    Set(T),
}

impl<T> Change<T> {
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
/// [`UniCredit::Limit`], and of `Session::raise_incoming_streams`; it is a
/// value of that range, not a setting (those options have no unlimited
/// setting, and 0 keeps meaning none).
pub const MAX_STREAM_CREDIT: u64 = crate::proto::frame::MAX_COUNT;

/// The default of [`Config::datagram_send_bytes`]: 1 MiB.
pub const DEFAULT_DATAGRAM_SEND_BYTES: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(1024 * 1024).expect("nonzero");

/// The default payload bytes of a stream's received datagram queue
/// ([`super::DatagramConfig::stream_receive_bytes`]): 512 KiB.
pub const DEFAULT_DATAGRAM_STREAM_BYTES: usize = 512 * 1024;

/// The default datagram entries per stream and direction
/// ([`Config::datagram_stream_queue`]): 32.
pub const DEFAULT_DATAGRAM_STREAM_QUEUE: usize = 32;

/// The default handshake timeout ([`Config::handshake_timeout`]).
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The default join deadline ([`Config::join_timeout`]).
pub const DEFAULT_JOIN_TIMEOUT: Duration = Duration::from_secs(10);

/// The default shortest wait between redials: of the
/// [`redial`](Config#structfield.redial) hook and of a pipe pool.
pub const DEFAULT_MIN_BACKOFF: Duration = Duration::from_secs(1);

/// The default longest wait between redials, which also bounds a policy's
/// dial delay.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(60);

/// The default probe interval of idle pipe pairs
/// ([`Liveness::probe_interval`]).
pub const DEFAULT_PROBE_INTERVAL: Duration = Duration::from_secs(15);

/// The default keep-alive period ([`Liveness::keep_alive_period`]).
pub const DEFAULT_KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(15);

/// The default standby probe interval
/// ([`Liveness::standby_probe`]).
pub const DEFAULT_STANDBY_PROBE: Duration = Duration::from_secs(1);

/// The default idle timeout ([`Config::max_idle_timeout`]).
pub const DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// The default probe jitter j ([`Liveness::probe_jitter`]).
pub const DEFAULT_PROBE_JITTER: f64 = 0.25;

/// The default floor of `T_suspect` ([`Liveness::suspect_floor`]).
pub const DEFAULT_SUSPECT_FLOOR: Duration = Duration::from_millis(250);

/// The default overflow delay D of tier gating.
pub const DEFAULT_OVERFLOW_DELAY: Duration = Duration::from_secs(1);

/// The default latency budget B of receive-window auto-tuning.
pub const DEFAULT_LATENCY_BUDGET: Duration = Duration::from_micros(100);

/// The floor of the automatic stream window cap: K x the BDP of the
/// 1 Gbit/s x 100 ms design point (4 x 12.5 MB) rounded up to a power of
/// two.
pub const STREAM_WINDOW_FLOOR: u64 = 64 * 1024 * 1024;

/// The default memory budget of a session without a listener, the same as a listener's.
pub const DEFAULT_MEMORY_BUDGET: u64 = 1 << 30;

/// A bound or setting of the configuration that is computed unless a
/// value is given: the window caps and the send buffer maximum (bytes),
/// the replay window (pipe IDs), the dead timeout and the probation base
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
    /// first accept raises the target to 256. A shared listener grants as
    /// many slots as its memory budget backs and retries a short grant
    /// when memory is returned.
    #[default]
    Staged,
    /// This many concurrently (0: none; at most [`MAX_STREAM_CREDIT`]).
    /// A finite shared listener may grant that concurrency in batches.
    Limit(u64),
}

/// The `initial_max_streams_uni` of an unset `max_incoming_uni_streams`,
/// and the limit the first accept raises it to.
pub(crate) const STAGED_UNI_STREAMS: (u64, u64) = (16, 256);
pub(super) const DEFAULT_INITIAL_STREAM_RECEIVE_WINDOW: u64 = 256 * 1024;

/// The predicate of `allow_connection_window_increase`:
/// it is shown the proposed increase of the session receive window and
/// answers whether to allow it. It runs outside every zmux lock on the
/// session's hook context, never on a
/// driver thread; a panic counts as a refusal. A later answer holds the
/// proposal (no other is made meanwhile) and the session's tracer behind it
/// until it completes or the session ends.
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
/// config.session_policy.limits.steady_attachments = 8;
/// config.resume_timeout = Some(Duration::from_secs(60));
/// config.pipe_auth = PipeAuth::psk(b"a pre-shared key, 16 bytes or more".to_vec());
/// config.scheduler = Scheduler::SpreadEta;
/// // Let the preferred tier queue up to 200 ms before a fallback tier
/// // takes the excess.
/// config.overflow_delay = Duration::from_millis(200);
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Config {
    /// Abandon establishment after this long (default
    /// [`DEFAULT_HANDSHAKE_TIMEOUT`], 10 s; `None` is no timeout). It
    /// bounds establishment only: the peer's parameters processed and pipe
    /// 0's record with the local ones written, which may come after
    /// [`CoreEvent::Established`](super::CoreEvent::Established).
    pub handshake_timeout: Option<Duration>,
    /// The join deadline (default [`DEFAULT_JOIN_TIMEOUT`], 10 s; a
    /// positive duration of at most [`MAX_JOIN_DEADLINE`](super::MAX_JOIN_DEADLINE),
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
    /// The liveness settings of the session and the defaults of its pipes
    /// (default [`Liveness::default`]): keep-alive, the suspicion floor, the
    /// dead timeout and the probes.
    pub liveness: Liveness,
    /// Lifetime of current protocol RTT evidence, defaulting to 30 seconds.
    pub rtt_evidence_validity: Option<Duration>,
    /// Advertise support for peer-reported receive quality.
    pub peer_quality: bool,
    /// Sliding receive queue-delay window. Zero selects the 30-second default.
    pub queue_delay_window: Duration,
    /// Maximum age of peer-reported delivery evidence, defaulting to 60 seconds.
    pub peer_quality_max_age: Option<Duration>,
    /// Lifetime of minimum protocol RTT evidence, defaulting to 300 seconds.
    pub min_rtt_evidence_validity: Option<Duration>,
    /// Initial stream receive window (default 256 KiB).
    pub initial_stream_receive_window: u64,
    /// Cap of auto-tuned stream windows (default [`Cap::Auto`]: at least
    /// [`STREAM_WINDOW_FLOOR`], 64 MiB, K x the BDP of the 1 Gbit/s x
    /// 100 ms design point, and beyond it as far as auto-tuning asks and
    /// the memory budget allows).
    pub max_stream_receive_window: Cap,
    /// The latency budget B of auto-tuning, a parameter of
    /// `max_stream_receive_window` (default 100 us): each window is the
    /// arrival rate times max(4 x `RTT_min`, B).
    pub latency_budget: Duration,
    /// Initial session receive window (default 1 MiB, minimum 16 KiB).
    pub initial_connection_receive_window: u64,
    /// Cap of the auto-tuned session window. The default [`Cap::Auto`]
    /// grows within the space the session can reserve for receive credit.
    pub max_connection_receive_window: Cap,
    /// Memory budget of a standalone session (default [`DEFAULT_MEMORY_BUDGET`],
    /// 1 GiB, and `None` for unlimited). Accepted sessions share the
    /// listener's budget. Admission reserves receive credit before sending
    /// transport parameters. It reduces the initial connection credit to
    /// what fits and refuses the session if it cannot reserve 16 KiB of
    /// connection credit and carrier working space.
    pub memory_budget: Option<u64>,
    /// Concurrent bidirectional streams the peer may open (default 256),
    /// up to [`MAX_STREAM_CREDIT`]. An application that never accepts peer
    /// streams sets 0. A listener with a finite shared budget may grant
    /// this concurrency in batches as the peer needs it.
    pub max_incoming_streams: u64,
    /// Concurrent unidirectional streams the peer may open. The default,
    /// [`UniCredit::Staged`], funds more slots on the first accept call.
    /// [`UniCredit::Limit`] sets the target from establishment.
    pub max_incoming_uni_streams: UniCredit,
    /// Announce datagram support (default false).
    pub enable_datagrams: bool,
    /// Shared limit for queued originals and submitted native originals
    /// awaiting a carrier outcome (default 64, at least 1). At capacity,
    /// the oldest queued original makes room. If every slot awaits an
    /// outcome, new datagrams are dropped. Copies have their own queue
    /// with the same bound.
    pub datagram_send_queue: usize,
    /// Payload bytes the session holds for sending datagrams (default
    /// [`DEFAULT_DATAGRAM_SEND_BYTES`], 1 MiB): the session queue, every
    /// stream's send queue, extra copies waiting for dispatch and native
    /// submissions whose carrier outcome is not settled yet, one bound for
    /// originals and copies together. An original that does not fit drops
    /// the oldest queued originals; a copy that does not fit is not made
    /// (counted as a copy degraded by budget). A single datagram larger
    /// than the bound is kept alone. It has no unlimited setting: it is a
    /// memory bound.
    pub datagram_send_bytes: std::num::NonZeroUsize,
    /// Additional datagram limits and defaults. An unset value uses [`super::DatagramConfig::default`].
    pub datagram: Option<Arc<super::DatagramConfig>>,
    /// Received session datagrams (flow 0) waiting for the application
    /// (default 128, at least 1); the oldest make room.
    pub datagram_receive_queue: usize,
    /// Datagram entries held per stream and direction (default `Some(32)`;
    /// `Some(0)` is the default; `None` sets no per-stream entry bound).
    /// Receiving, the stream's queued datagrams; sending, its queued and
    /// natively submitted datagrams and its queued capsules together. The
    /// stream's oldest evictable entries make room. Without this bound,
    /// sending is still bound by the session's send limits
    /// (`datagram_send_queue`, `datagram_send_bytes`), while received stream
    /// datagrams never count against `datagram_receive_bytes`: with
    /// [`DatagramConfig::stream_receive_bytes`](super::DatagramConfig::stream_receive_bytes)
    /// also `None`, only the queueing delay and the receive lifetime drop
    /// from a stream's receive queue.
    pub datagram_stream_queue: Option<usize>,
    /// Payload bytes of the received session datagrams and of those held
    /// for streams not opened yet, together (default 1 MiB, at least 1);
    /// stream queues are bounded by their own limits and do not count.
    pub datagram_receive_bytes: usize,
    /// The target queueing delay of every datagram queue: the send queue,
    /// the session receive queue and each stream's (default `Some(20 ms)`;
    /// `None` turns the bound off, leaving the count and byte bounds;
    /// `Some(Duration::ZERO)` is a configuration error). Once the
    /// datagrams leaving a queue have waited longer than it for 100 ms,
    /// CoDel (RFC 8289) drops some of them as they leave, more the longer
    /// the standing delay lasts, each counted as dropped; a datagram alone
    /// in its queue is never dropped for its delay. A forwarder sets it
    /// near the delay its traffic tolerates (20 to 50 ms for interactive
    /// traffic).
    pub datagram_queue_delay: Option<Duration>,
    /// Written-but-unreleased bytes per session before writes wait
    /// (default 4 MiB): unsent on a single pipe, unacknowledged in a
    /// multipath session. Shared fairly between stream directions, each of
    /// which can always hold 64 KiB.
    pub send_buffer: u64,
    /// Maximum buffered and retained stream bytes in the session. The
    /// [`Cap::Auto`] default relies on live backing reservations from the
    /// session memory domain.
    /// A fixed value below `send_buffer` is a configuration error.
    pub send_buffer_max: Cap,
    /// The largest Frames field of the records this endpoint sends, before
    /// the peer's `max_record_size` caps it (default 16382, one TLS record; at least
    /// 8192, the carrier record floor, and no upper bound: a cap that the peer's limit
    /// reduces).
    pub max_send_record: usize,
    /// Initial local capacity and Join authorization. Runtime changes go
    /// through the session's policy commit.
    pub session_policy: SessionPolicy,
    /// Monotonic clock domain shared with an optional controller and its cache.
    pub clock_domain: super::ClockDomain,
    /// Captured when a session first updates its local capacity policy.
    pub(crate) initial_capacity: Option<Box<CapacityLimits>>,
    /// This endpoint's sets of Join Suites and Groups, as `zmux_session_crypto` declares
    /// them and the join keys and epoch secrets take them: every Suite and Group of this
    /// build by default. Each set is ascending, without duplicates, and holds Suite 1 and
    /// Group 2 respectively and only values of this build. An endpoint that requires
    /// post-quantum joins leaves Group 1 out.
    pub session_crypto: crate::proto::seal::SessionCrypto,
    /// When the session starts an epoch exchange on its own:
    /// every hour, every 2^16 joins, once after the first Sealed or Bound pipe of a session
    /// whose secret is a TLS exporter's or a pre-shared key's, and once after a
    /// suspension, by default.
    pub epoch_policy: crate::proto::session::EpochPolicy,
    /// The first batch of a Hello, in bytes (default 8 KiB; `None` turns it
    /// off; a set value is at least 1): larger ones outgrow the first
    /// congestion window and delay both the Hello and the Reply. The batch is cut to what
    /// the Hello's handshake message floor of 8192 bytes leaves after its Locator and key
    /// share. A first batch has no forward secrecy: a host whose data needs it turns it off.
    pub join_early_hello: Option<usize>,
    /// Chooses the record mode of each carrier this endpoint joins; unset is always
    /// Sealed. [`PipeOptions::record_mode`](crate::PipeOptions::record_mode) wins over it.
    pub record_policy: Option<RecordPolicy>,
    /// Plans the messages of a Join; unset: none. The kind in its view is the carrier's.
    pub handshake_shaper: Option<super::shaping::HandshakeShaper>,
    /// The acceptor's check of a Hello's mode; unset passes only Sealed.
    pub allow_record_mode: Option<AllowRecordMode>,
    /// The lanes accepted on each inbound pipe, lane 0 included, a
    /// limit that applies to every session, single-pipe
    /// ones included (default [`DEFAULT_MAX_LANES`](crate::DEFAULT_MAX_LANES), 258; any value, and 1 accepts no lanes): the `zmux_max_lanes` this
    /// endpoint sends. Outbound lanes follow the peer's value and the carrier.
    pub max_lanes: std::num::NonZeroU64,
    /// Resume grace period; `None` (the default) disables resume. A set
    /// period is at least 1 ms: `Some(Duration::ZERO)` is a configuration
    /// error, and a fraction of a millisecond is rounded up to the
    /// millisecond the transport parameter carries. The wire value saturates at
    /// 2^62 - 1. Resume needs a secret
    /// source, and a session that accepts needs a listener; a dialling
    /// session should have a redial source
    /// ([`redial`](Config#structfield.redial) or a pipe pool).
    pub resume_timeout: Option<Duration>,
    /// The backoff between two dials of the
    /// [`redial`](Config#structfield.redial) hook (default
    /// [`Backoff::default`](crate::Backoff): from [`DEFAULT_MIN_BACKOFF`],
    /// 1 s, doubling after each failure up to [`DEFAULT_MAX_BACKOFF`],
    /// 60 s, with [`DEFAULT_BACKOFF_JITTER`](crate::DEFAULT_BACKOFF_JITTER)),
    /// measured from the start of the previous attempt.
    pub redial_backoff: crate::Backoff,
    /// The redial hook: dials a carrier that replaces the session's pipe
    /// once the session suspends or lacks a direction, for a session that
    /// runs on one pipe at a time. A dialling session runs it
    /// (`Session::connect` and `Session::peer`); a session a listener
    /// accepted never dials, and its peer redials. It runs with
    /// [`redial_backoff`](Config#structfield.redial_backoff); a refused
    /// join adds its own backoff, and a dial waits for the longer of the
    /// two. A multipath session that keeps several pipes uses pipe pools
    /// instead. The hook is built for the
    /// driver that runs the session (`Redial::new` for the tokio driver,
    /// `Redial::blocking` for the std driver); a driver ignores a hook
    /// built for the other one.
    pub redial: Option<Redial>,
    /// The logger: called with a level and a message, outside every lock;
    /// it must not block. Unset (the default), nothing is logged. zmux logs
    /// only what the application would otherwise not see: the removal of
    /// the last pipe of a direction while streams are open,
    /// [`SessionEvent::ResumeUnattended`](crate::SessionEvent::ResumeUnattended),
    /// and failures of host callbacks that zmux contains.
    pub logger: Option<Logger>,
    /// The session's default send scheduling policy (default `affinity`).
    pub scheduler: Scheduler,
    /// The local receive scheduling preference (default `affinity`).
    pub receive_scheduler: Scheduler,
    /// Local caps on the direction's shaping policy.
    pub shaping_limits: Option<Box<super::shaping::Limits>>,
    /// Gives the shaping configuration's budget, called once when the session is created
    /// (default: none: the `shaper`'s budget for the direction the session's role
    /// sends, a client up and a server down, if it has one). It cannot widen
    /// `shaping_limits`.
    pub shaping_budget: Option<super::shaping::ShapingBudget>,
    /// The shaper factory installed when the session is created (default:
    /// none), as if by `set_shaper`: every pipe of the session, the
    /// bootstrap pipe of an accepted session and joined pipes included, is
    /// shaped from its first record. `set_shaper` replaces it.
    pub shaper: Option<Arc<dyn super::shaping::Factory>>,
    /// The `spread-eta` chunk size (default 16 KiB), from 1 to 2^31 - 1 bytes.
    pub spread_chunk: usize,
    /// The base of the probation of pipes that join or return from
    /// suspicion, a parameter of `scheduler` (default `Some(Cap::Auto)`: 4 x
    /// smoothed RTT for the first join of a path without history and max(1
    /// s, 4 x smoothed RTT) otherwise; `None` turns probation off; a fixed
    /// base is above zero).
    pub probation: Option<Cap<Duration>>,
    /// Opt-in attribution of protocol records.
    pub accounting: super::AccountingPolicy,
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) accounting_tickets: Option<crate::driver::accounting::AccountingTicketSink>,
    /// The overflow delay D of tier gating: a
    /// tier is saturated when the data offered to it and queued on its
    /// pipes would take longer than this to drain at its aggregate rate,
    /// or data has waited for it longer; only the excess goes to the next
    /// tier. Default 1 s.
    pub overflow_delay: Duration,
    /// The `redundancy` parameter of `scheduler` (default
    /// [`Redundancy::Urgent`]): which stream directions have copies of
    /// their chunks sent on a second pipe of the tier; a stream's `set_redundant` overrides it.
    pub redundancy: Redundancy,
    /// `allow_connection_window_increase`: when set,
    /// the session receive window grows only by increases the predicate
    /// approves. The core keeps at most one proposal outstanding; the
    /// driver runs the predicate outside every lock.
    pub allow_connection_window_increase: Option<WindowIncrease>,
    /// `datagram_limiter`: limiters that police the
    /// datagrams of each direction; unset (the default) nothing is called.
    /// The core never calls them: the driver asks them outside every lock
    /// and passes the verdicts ([`super::SessionCore::send_datagram`],
    /// [`super::ReceivedDatagram`]).
    pub datagram_limiter: DatagramLimiter,
    /// Join credentials (required for multipath).
    pub pipe_auth: PipeAuth,
    /// `protocols`: application protocols to
    /// offer, in preference order, with the `qmux` crate's
    /// `application_protocols` transport parameter, for carriers without
    /// TLS. The protocol both offered (the
    /// accepting side's preference first) is the session's `protocol()`.
    /// `None` (the default) sends nothing; interoperability only, not part
    /// of zmux.
    pub protocols: Option<Vec<String>>,
    /// `tracer`: observes the session's events, called
    /// in order outside every lock on the session's hook context. `None` (the default) costs
    /// nothing.
    pub tracer: Option<Arc<dyn Tracer>>,
    /// The subscriptions ([`Config::events`]): the sessions queue their
    /// trace records for each.
    pub(crate) subscriptions: Vec<crate::proto::host_events::Sender>,
    /// `early_data` (default off): stream data before the peer's
    /// parameters arrive; see [`EarlyData`].
    pub early_data: EarlyData,
    /// `before_active` (default none): the host's activation hook, called
    /// once per accepted pipe (Join acceptor, bootstrap responder) after
    /// attachment and before the first active record, while the engine does
    /// no I/O on that carrier. Unset: no hold and unchanged output. The std
    /// driver offers it to Join acceptors only: its reader threads block in
    /// the carrier and cannot stop at the bootstrap activation point.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub before_active: Option<crate::BeforeActive>,
    /// `before_active_timeout` (default
    /// [`DEFAULT_BEFORE_ACTIVE_TIMEOUT`](crate::DEFAULT_BEFORE_ACTIVE_TIMEOUT), 10 s;
    /// `None` is unbounded): after it the hook's
    /// [`ActiveCancel`](crate::ActiveCancel) fires; the engine still waits
    /// for its return. It applies only while the hook runs.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub before_active_timeout: Option<Duration>,
    /// `inbound_join` (default none): one report per inbound Join that
    /// passed host authorization, success after the release, or why it
    /// ended.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub inbound_join: Option<crate::InboundJoinHook>,
    /// The Session Locator this endpoint announces: set by a listener that
    /// routes joins to the session (and, for the sans-IO core's tests, by
    /// `TestHooks::locator`); empty accepts no joins.
    pub(crate) locator: Vec<u8>,
    pub(crate) hooks: TestHooks,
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
    /// or until [`Config::handshake_timeout`] has passed since the session
    /// started
    /// ([`SessionStats::first_flight_timeouts`](super::SessionStats::first_flight_timeouts)); the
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

/// The [`redial`](Config#structfield.redial) hook of a session: a dial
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
    Recovery,
    QualityReplacement,
    ReplacePipes,
}

/// Session-local identity and reason of a redial hook invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedialAttempt {
    pub id: u64,
    pub direction: super::PipeDirection,
    pub cause: RedialCause,
}

/// Terminal result of one invocation. Success means the join was confirmed.
#[derive(Clone, Debug)]
pub struct RedialResult {
    pub attempt: RedialAttempt,
    pub pipe_ids: Vec<super::PipeId>,
    pub outcome: RedialOutcome,
}

#[derive(Clone, Debug)]
pub enum RedialOutcome {
    Attached,
    Failed(super::PipeError),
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

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl Config {
    /// With the activation hook ([`Self::before_active`]).
    #[must_use]
    pub fn with_before_active(mut self, hook: crate::BeforeActive) -> Self {
        self.before_active = Some(hook);
        self
    }

    /// With the bound of the activation hook ([`Self::before_active_timeout`]);
    /// `None` is unbounded.
    #[must_use]
    pub const fn with_before_active_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.before_active_timeout = timeout;
        self
    }

    /// With the inbound Join report ([`Self::inbound_join`]).
    #[must_use]
    pub fn with_inbound_join(mut self, hook: crate::InboundJoinHook) -> Self {
        self.inbound_join = Some(hook);
        self
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            join_timeout: DEFAULT_JOIN_TIMEOUT,
            max_idle_timeout: Some(DEFAULT_MAX_IDLE_TIMEOUT),
            liveness: Liveness::default(),
            rtt_evidence_validity: None,
            peer_quality: false,
            queue_delay_window: Duration::ZERO,
            peer_quality_max_age: None,
            min_rtt_evidence_validity: None,
            initial_stream_receive_window: DEFAULT_INITIAL_STREAM_RECEIVE_WINDOW,
            max_stream_receive_window: Cap::Auto,
            latency_budget: DEFAULT_LATENCY_BUDGET,
            initial_connection_receive_window: 1024 * 1024,
            max_connection_receive_window: Cap::Auto,
            memory_budget: Some(DEFAULT_MEMORY_BUDGET),
            max_incoming_streams: 256,
            max_incoming_uni_streams: UniCredit::Staged,
            enable_datagrams: false,
            datagram_send_queue: 64,
            datagram_send_bytes: DEFAULT_DATAGRAM_SEND_BYTES,
            datagram: None,
            datagram_receive_queue: 128,
            datagram_stream_queue: Some(DEFAULT_DATAGRAM_STREAM_QUEUE),
            datagram_receive_bytes: 1024 * 1024,
            datagram_queue_delay: Some(super::codel::DEFAULT_DATAGRAM_QUEUE_DELAY),
            send_buffer: 4 * 1024 * 1024,
            send_buffer_max: Cap::Auto,
            max_send_record: crate::util::usize_sat(crate::proto::params::DEFAULT_MAX_RECORD_SIZE),
            session_policy: SessionPolicy::default(),
            clock_domain: super::ClockDomain::default(),
            initial_capacity: None,
            session_crypto: crate::proto::seal::SessionCrypto::local(),
            epoch_policy: crate::proto::session::EpochPolicy::default(),
            join_early_hello: Some(8 << 10),
            record_policy: None,
            handshake_shaper: None,
            allow_record_mode: None,
            max_lanes: crate::proto::params::DEFAULT_MAX_LANES,
            resume_timeout: None,
            redial_backoff: crate::Backoff::default(),
            redial: None,
            logger: None,
            scheduler: Scheduler::Affinity,
            receive_scheduler: Scheduler::Affinity,
            shaping_limits: None,
            shaping_budget: None,
            shaper: None,
            spread_chunk: 16 * 1024,
            probation: Some(Cap::Auto),
            accounting: super::AccountingPolicy::default(),
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            accounting_tickets: None,
            overflow_delay: DEFAULT_OVERFLOW_DELAY,
            redundancy: Redundancy::Urgent,
            allow_connection_window_increase: None,
            datagram_limiter: DatagramLimiter::default(),
            pipe_auth: PipeAuth::default(),
            protocols: None,
            tracer: None,
            subscriptions: Vec::new(),
            early_data: EarlyData::default(),
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            before_active: None,
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            before_active_timeout: Some(crate::DEFAULT_BEFORE_ACTIVE_TIMEOUT),
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            inbound_join: None,
            locator: Vec::new(),
            hooks: TestHooks::default(),
        }
    }
}

/// Deterministic values for the conformance trace runner. Only reachable with the `test-hooks`
/// feature.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
#[allow(clippy::struct_excessive_bools, reason = "independent test switches")]
#[cfg_attr(not(feature = "test-hooks"), allow(unreachable_pub))]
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
    /// The cap of unretired attachments of the peer, instead of the initial protocol envelope.
    pub pipe_cap: Option<usize>,
    /// No `QX_PING` request in the first record (the traces predate that
    /// optional sample).
    pub no_first_ping: bool,
    /// The carrier queue limiter paces no carrier: the traces' in-memory
    /// carriers take bytes as the trace says.
    pub unpaced: bool,
    /// Leave all batches to the Tokio driver task so a test can stage
    /// multiple ready writes in one application poll.
    #[cfg(feature = "test-hooks")]
    pub disable_write_through: bool,
    /// The seed of the idle-probe and keep-alive waits' draws instead of
    /// a random one (each pipe's draws follow from it and the pipe ID).
    pub probe_seed: Option<u64>,
    /// Ablations for the scheduler's unit tests, each turning one rule
    /// off. The spreading policies place data at `R_p` alone, without the
    /// placement rate.
    pub no_placement_rate: bool,
    /// `spread-eta`'s ECF backlog with all ready data of the level for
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
        self.accounting.enabled = true;
        self.accounting_tickets = Some(tickets.sink());
        self
    }

    /// Subscribes to what this configuration's logger and tracer are told:
    /// queued for the host to read from the returned
    /// [`HostEvents`](crate::HostEvents) when it wants, on its own thread,
    /// each trace record with its session's [`SessionId`](crate::SessionId).
    /// Every session of the configuration (and of its clones made after)
    /// writes to it. The sessions' log lines (beside [`Config::logger`],
    /// which keeps being called directly) and trace records are queued for
    /// the subscription directly, beside [`Config::tracer`], which keeps
    /// being called (from a queue of its own, each consumer having one queue
    /// and one count of what it dropped). A second call makes a second subscription that also reads
    /// every event. The subscription ends when it is closed
    /// ([`HostEvents::close`](crate::HostEvents::close)) or when the
    /// configuration, its clones and their sessions are gone.
    ///
    /// Each session's trace records have a backlog of 256 events, fixed: an
    /// event that finds it full is dropped and counted in a
    /// [`TraceRecord::Dropped`](crate::TraceRecord::Dropped) of that session,
    /// which stands before the next event accepted or before its end; the
    /// session's `Established`, those counts and its `Closed` are never
    /// dropped. A session's log lines have a backlog of 256 lines, fixed: a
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
    /// let config = Config::multipath(PipeAuth::psk(*b"a pre-shared key of 32 bytes...."));
    /// assert_eq!(config.session_policy.limits.steady_attachments, 8);
    /// ```
    #[must_use]
    pub fn multipath(pipe_auth: PipeAuth) -> Self {
        Self {
            session_policy: SessionPolicy::with_steady_attachments(8),
            pipe_auth,
            ..Self::default()
        }
    }

    /// The locator this endpoint announces: the listener's, else the test
    /// hook's.
    pub(crate) fn own_locator(&self) -> &[u8] {
        if self.locator.is_empty() {
            &self.hooks.locator
        } else {
            &self.locator
        }
    }

    /// The trace-runner hooks.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn test_hooks(&mut self) -> &mut TestHooks {
        &mut self.hooks
    }

    /// The Maximum Preamble Size this endpoint announces: 4096, or its
    /// smallest initial stream window when that is smaller.
    pub(super) fn preamble_limit(&self) -> u64 {
        self.initial_stream_receive_window.clamp(1, 4096)
    }

    /// A stream's own cap of auto-tuning: a fixed cap, or none (the
    /// automatic cap is the memory allowance, applied as the window grows).
    pub(crate) fn stream_window_cap(&self) -> u64 {
        match self.max_stream_receive_window {
            Cap::Fixed(v) => v,
            Cap::Auto => crate::proto::varint::MAX,
        }
    }

    /// Whether this endpoint offers multipath.
    pub(crate) fn offers_multipath(&self) -> bool {
        self.initial_capacity().steady_attachments > 1 || self.resume_timeout.is_some()
    }

    pub(super) fn initial_capacity(&self) -> CapacityLimits {
        self.initial_capacity
            .as_deref()
            .copied()
            .unwrap_or(self.session_policy.limits)
    }

    /// The initial transport parameters a session of this configuration
    /// sends, nonces and keys aside (zero).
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
        if let Some(tp) = &self.hooks.transport_parameters {
            return tp.clone();
        }
        let idle = self.idle_millis();
        let window = self.initial_stream_receive_window;
        let mp = self.offers_multipath();
        let resume = self.resume_timeout.map(Self::wire_millis);
        TransportParameters {
            zmux_multipath: mp.then(|| MultipathParameter {
                secret_flags: self.pipe_auth.flags(),
                session_nonce,
                locator: Locator::new(self.own_locator()).unwrap_or_default(),
            }),
            zmux_session_crypto: mp.then(|| self.session_crypto.clone()),
            zmux_resume: resume.filter(|_| mp),
            max_idle_timeout: (idle > 0).then_some(idle),
            initial_max_data: Some(self.initial_connection_receive_window),
            initial_max_stream_data_bidi_local: Some(window),
            initial_max_stream_data_bidi_remote: Some(window),
            initial_max_stream_data_uni: Some(window),
            initial_max_streams_bidi: Some(self.max_incoming_streams),
            initial_max_streams_uni: Some(match self.max_incoming_uni_streams {
                UniCredit::Limit(n) => n,
                UniCredit::Staged => STAGED_UNI_STREAMS.0,
            }),
            reset_stream_at: true,
            max_datagram_frame_size: self.enable_datagrams.then_some(ZMUX_MAX_RECORD_SIZE),
            max_record_size: Some(ZMUX_MAX_RECORD_SIZE),
            zmux_role: role_nonce.map(|nonce| RoleParameter::Auto { nonce }),
            zmux_goaway: true,
            zmux_preamble: Some(self.preamble_limit()),
            zmux_priority: true,
            zmux_pipe_ack: true,
            zmux_peer_quality: self.peer_quality,
            zmux_ack_time: true,
            zmux_max_lanes: Some(LanesParameter {
                max_lanes: self.max_lanes,
                lane_key,
            }),
            zmux_datagram_family: true,
            // A pipe that a multipath session joins may have a datagram
            // channel; a single-pipe session announces it only when its
            // bootstrap carrier has one ([`super::SessionCore::set_pipe_channel`]).
            zmux_carrier_datagrams: self.enable_datagrams && mp,
            zmux_carrier_datagram_padding: self.enable_datagrams && mp,
            application_protocols: self
                .protocols
                .as_ref()
                .map(|p| p.iter().map(|n| n.as_bytes().to_vec()).collect()),
            ..TransportParameters::default()
        }
    }

    /// The GREASE parameter: the hook's, or a random one.
    pub(crate) fn grease_parameter(&self, random: u64) -> (u64, Vec<u8>) {
        if let Some(g) = &self.hooks.grease_tp {
            return g.clone();
        }
        let n = random & 0xffff_ffff;
        let id = grease_id(n).unwrap_or(27);
        let len = ((random >> 32) % 17) as usize;
        let value = (0..len).map(|i| random.to_le_bytes()[i % 8]).collect();
        (id, value)
    }

    /// Resolves this session's shaping limits before a secure Establish writes.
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
    ) -> Result<super::shaping::Limits, crate::InvalidConfig> {
        let limits = self.shaping_limits.as_deref().copied().unwrap_or_default();
        limits.validate()?;
        if self.shaper.is_none() {
            return Ok(limits);
        }
        let budget = self.ask_shaping_budget(role)?;
        budget.validate_under(&limits)?;
        self.shaping_budget = Some(super::shaping::ShapingBudget::new(move || budget));
        Ok(limits.under(&budget))
    }

    /// One session's budget for an end of `role`: [`Config::shaping_budget`]
    /// when set, else the shaper's budget for the direction `role` sends.
    pub(crate) fn ask_shaping_budget(
        &self,
        role: crate::Role,
    ) -> Result<super::shaping::Budget, crate::InvalidConfig> {
        if let Some(budget) = &self.shaping_budget {
            return budget.ask();
        }
        Ok(self
            .shaper
            .as_ref()
            .and_then(|f| f.direction_budget(role))
            .map(|b| b.ask())
            .transpose()?
            .unwrap_or_default())
    }

    /// The join deadline ([`Config::join_timeout`]).
    pub(crate) fn join_wait(&self) -> Duration {
        self.join_timeout
    }

    /// The handshake timeout in effect: [`Config::handshake_timeout`];
    /// `Duration::MAX`, a deadline that never comes, for no timeout.
    #[must_use]
    pub fn handshake_wait(&self) -> Duration {
        self.handshake_timeout.unwrap_or(Duration::MAX)
    }

    /// The `max_idle_timeout` this endpoint announces, in milliseconds
    /// (0: none).
    pub(crate) fn idle_millis(&self) -> u64 {
        self.max_idle_timeout.map_or(0, Self::wire_millis)
    }

    fn wire_millis(duration: Duration) -> u64 {
        duration
            .as_nanos()
            .div_ceil(1_000_000)
            .min((1u128 << 62) - 1) as u64
    }

    /// The keep-alive period in effect; `None` when off.
    pub(crate) fn keep_alive(&self) -> Option<Duration> {
        self.liveness.keep_alive_period
    }

    /// The memory budget in effect; `None` when unlimited.
    pub(crate) fn memory_budget(&self) -> Option<u64> {
        self.memory_budget
    }

    /// The standby probe interval in effect; `None` when off.
    pub(crate) fn standby_probe(&self) -> Option<Duration> {
        self.liveness.standby_probe
    }

    /// The probe interval of idle pipe pairs in effect.
    pub(crate) fn probe_interval(&self) -> Option<Duration> {
        self.liveness.probe_interval
    }
    /// Effective datagram limits and defaults.
    #[must_use]
    pub fn datagram_config(&self) -> &super::DatagramConfig {
        self.datagram
            .as_deref()
            .unwrap_or(&super::datagram::DEFAULT_DATAGRAM_CONFIG)
    }

    /// The per-stream datagram entry bound in effect: `None` without one.
    pub(crate) fn stream_queue_bound(&self) -> Option<usize> {
        match self.datagram_stream_queue {
            Some(0) => Some(DEFAULT_DATAGRAM_STREAM_QUEUE),
            bound => bound,
        }
    }

    /// The per-stream datagram byte bound in effect
    /// ([`super::DatagramConfig::stream_receive_bytes`], `Some(0)` the
    /// default): `None` without one.
    pub(crate) fn stream_bytes_bound(&self) -> Option<usize> {
        match self.datagram_config().stream_receive_bytes {
            Some(0) => Some(DEFAULT_DATAGRAM_STREAM_BYTES),
            bound => bound,
        }
    }

    /// Customizes the datagram limits and defaults.
    pub fn datagram_config_mut(&mut self) -> &mut super::DatagramConfig {
        Arc::make_mut(
            self.datagram
                .get_or_insert_with(|| Arc::new(super::DatagramConfig::default())),
        )
    }

    /// Checks the configuration as creating a session does: the error a
    /// connect, accept or listener with it would fail with, naming the
    /// field ([`InvalidConfig::field`](crate::InvalidConfig::field)).
    /// Checks that need the first pipe (its secret source) are left to
    /// the session.
    pub fn validate(&self) -> Result<(), crate::InvalidConfig> {
        crate::util::checked_clock_deadline(
            self.clock_domain.now(),
            self.session_policy.stability.hold_for,
            "stability.hold_for",
        )?;
        if let Some(lifetime) = self.datagram_config().receive_lifetime {
            crate::util::checked_clock_deadline(
                self.clock_domain.now(),
                lifetime,
                "receive_lifetime",
            )?;
        }
        if self.own_locator().len() > Locator::MAX_LEN {
            return Err(crate::InvalidConfig::new("locator", "above 255 bytes"));
        }
        self.epoch_policy.validate()?;
        if self.datagram_config().replica_percent > 100 {
            return Err(crate::InvalidConfig::new("replica_percent", "above 100"));
        }
        if !(64..=16_384).contains(&self.datagram_config().dedup_window) {
            return Err(crate::InvalidConfig::new(
                "datagram_dedup_window",
                "outside 64..=16384",
            ));
        }
        let fixed = |c: Cap| match c {
            Cap::Auto => u64::MAX,
            Cap::Fixed(v) => v,
        };
        if self.initial_stream_receive_window > fixed(self.max_stream_receive_window) {
            return Err(crate::InvalidConfig::new(
                "initial_stream_receive_window",
                "above max_stream_receive_window",
            ));
        }
        if self.initial_connection_receive_window < super::memory::MIN_INITIAL {
            return Err(crate::InvalidConfig::new(
                "initial_connection_receive_window",
                "below 16 KiB",
            ));
        }
        if self.initial_connection_receive_window > fixed(self.max_connection_receive_window) {
            return Err(crate::InvalidConfig::new(
                "initial_connection_receive_window",
                "above max_connection_receive_window",
            ));
        }
        if self.max_incoming_streams > MAX_STREAM_CREDIT {
            return Err(crate::InvalidConfig::new(
                "max_incoming_streams",
                "above MAX_STREAM_CREDIT (2^60)",
            ));
        }
        if matches!(self.max_incoming_uni_streams, UniCredit::Limit(n) if n > MAX_STREAM_CREDIT) {
            return Err(crate::InvalidConfig::new(
                "max_incoming_uni_streams",
                "above MAX_STREAM_CREDIT (2^60)",
            ));
        }
        // Values sent as variable-length integers.
        let varint_max = crate::proto::varint::MAX;
        let too_large = "too large to encode (above 2^62 - 1)";
        for (field, cap) in [
            ("max_stream_receive_window", self.max_stream_receive_window),
            (
                "max_connection_receive_window",
                self.max_connection_receive_window,
            ),
        ] {
            if matches!(cap, Cap::Fixed(v) if v > varint_max) {
                return Err(crate::InvalidConfig::new(field, too_large));
            }
        }
        for (field, v) in [
            (
                "initial_stream_receive_window",
                self.initial_stream_receive_window,
            ),
            (
                "initial_connection_receive_window",
                self.initial_connection_receive_window,
            ),
        ] {
            if v > varint_max {
                return Err(crate::InvalidConfig::new(field, too_large));
            }
        }
        if !crate::proto::record::supports_record_floor(self.max_send_record) {
            return Err(crate::InvalidConfig::new("max_send_record", "below 8192"));
        }
        if self.send_buffer == 0 {
            return Err(crate::InvalidConfig::new("send_buffer", "zero"));
        }
        for (field, zero) in [
            ("datagram_send_queue", self.datagram_send_queue == 0),
            ("datagram_receive_queue", self.datagram_receive_queue == 0),
            ("datagram_receive_bytes", self.datagram_receive_bytes == 0),
            (
                "datagram_queue_delay",
                self.datagram_queue_delay == Some(Duration::ZERO),
            ),
        ] {
            if zero {
                return Err(crate::InvalidConfig::new(field, "zero"));
            }
        }
        self.session_policy.limits.validate()?;
        if self.max_lanes.get() > varint_max {
            return Err(crate::InvalidConfig::new("max_lanes", "above 2^62 - 1"));
        }
        if self
            .max_idle_timeout
            .is_some_and(|d| d < Duration::from_millis(1))
        {
            return Err(crate::InvalidConfig::new("max_idle_timeout", "below 1 ms"));
        }
        self.liveness.validate()?;
        if self.join_early_hello == Some(0) {
            return Err(crate::InvalidConfig::new(
                "join_early_hello",
                "zero: turn the first batch off with None",
            ));
        }
        if matches!(self.probation, Some(Cap::Fixed(d)) if d.is_zero()) {
            return Err(crate::InvalidConfig::new(
                "probation",
                "a base of zero: turn probation off with None",
            ));
        }
        if let Some(limits) = self.shaping_limits.as_deref() {
            limits.validate()?;
        }
        if !(1..=2_147_483_647).contains(&self.spread_chunk) {
            return Err(crate::InvalidConfig::new(
                "spread_chunk",
                "outside 1..=2_147_483_647",
            ));
        }
        let a = &self.pipe_auth;
        if a.psk.as_ref().is_some_and(|k| k.len() < 16) {
            return Err(crate::InvalidConfig::new(
                "pipe_auth",
                "a pre-shared key must hold at least 16 bytes",
            ));
        }
        if self.session_crypto.check_local().is_err() {
            return Err(crate::InvalidConfig::new(
                "session_crypto",
                "must hold Suite 1 and Group 2 and only values of this build, ascending, once each",
            ));
        }
        if a.deferred_psk && a.psk.is_some() {
            return Err(crate::InvalidConfig::new(
                "pipe_auth",
                "a deferred pre-shared key cannot be combined with a static one",
            ));
        }
        if self
            .resume_timeout
            .is_some_and(|t| t < Duration::from_millis(1))
        {
            return Err(crate::InvalidConfig::new("resume_timeout", "below 1 ms"));
        }
        if self
            .protocols
            .as_ref()
            .is_some_and(|p| p.is_empty() || p.iter().any(String::is_empty))
        {
            return Err(crate::InvalidConfig::new(
                "protocols",
                "must hold at least one non-empty name",
            ));
        }
        if self.join_timeout.is_zero() {
            return Err(crate::InvalidConfig::new("join_timeout", "zero"));
        }
        if self.join_timeout > super::MAX_JOIN_DEADLINE {
            return Err(crate::InvalidConfig::new(
                "join_timeout",
                "above the maximum join deadline of 60 s",
            ));
        }
        if let (Cap::Fixed(max), b) = (self.send_buffer_max, self.send_buffer)
            && max < b
        {
            return Err(crate::InvalidConfig::new(
                "send_buffer_max",
                "below send_buffer",
            ));
        }
        self.redial_backoff
            .validate()
            .map_err(|e| crate::InvalidConfig::new("redial_backoff", e.reason()))?;
        Ok(())
    }

    /// The secret source check, made once the first pipe is known: with
    /// multipath or resume requires a source in `pipe_auth` or a first pipe
    /// on the secure carrier. An Establish supplies its own exporter.
    #[cfg(all(not(loom), any(feature = "tokio", feature = "blocking")))]
    pub(crate) fn check_source(&self, secure_first_pipe: bool) -> Result<(), crate::InvalidConfig> {
        if !secure_first_pipe && self.offers_multipath() && !self.pipe_auth.has_source() {
            return Err(crate::InvalidConfig::new(
                "pipe_auth",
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
        c.pipe_auth.psk = Some(super::JoinSecret(vec![42; 32]));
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
            c.max_idle_timeout = Some(duration);
            c.resume_timeout = None;
            assert_eq!(
                c.validate().is_ok(),
                expected.is_some(),
                "idle {duration:?}"
            );
            if let Some(ms) = expected {
                assert_eq!(c.idle_millis(), ms);
            }
            c.max_idle_timeout = None;
            c.resume_timeout = Some(duration);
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
                spread_chunk,
                ..Config::default()
            };
            if valid {
                assert_eq!(c.validate(), Ok(()));
            } else {
                assert_eq!(c.validate().unwrap_err().field(), "spread_chunk");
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
