//! A sans-IO listener: it classifies new carriers by their first bytes, cuts Join
//! Hellos, pairs split carriers, and bounds the carriers that are not authenticated
//! yet. It never touches session state: the driver looks up the session by locator and
//! offers the Hello to it ([`crate::proto::session::SessionCore::open_hello`]).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::time::{Duration, Instant};

use crate::proto::decision::Decision;
use crate::proto::frame::{LANE_KEY_LEN, PipeLane};
use crate::proto::ident::{Classifier, FirstRecord, Verdict};
use crate::proto::oob::PAIRING_TOKEN_LEN;
use crate::proto::params::ZMUX_MAX_RECORD_SIZE;
use crate::proto::record::Framing;
use crate::proto::seal::Error as SealError;
use crate::proto::seal::join::JoinHello;
use crate::proto::varint;

/// A pressure transition on a shared [`crate::MemoryBudget`].
/// A finite budget enters pressure on exhaustion and leaves below 75%.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PressureEvent {
    /// Number of this transition, starting at one.
    pub sequence: u64,
    /// The sum of the charges at this transition.
    pub used: u64,
    /// The live budget, or unlimited.
    pub limit: Option<u64>,
    /// True on entry and false on recovery.
    pub pressure: bool,
}

/// The default bound on a carrier's first record
/// ([`ListenerLimits::first_record_timeout`]); also the bound of a lane's
/// first record on an endpoint without a listener.
pub const DEFAULT_FIRST_RECORD_TIMEOUT: Duration = Duration::from_secs(2);

/// The bounds of a listener that `set_limits` changes while it runs (the
/// tokio and std listeners' `set_limits`, [`ListenerCore::set_limits`]);
/// [`ListenerConfig::limits`] gives the initial values.
///
/// A carrier takes its timeouts once, when it arrives; a change applies to
/// the carriers after it.
///
/// The rest of [`ListenerConfig`] is fixed for the listener's life: the
/// instance id and the hooks. The bounds of a session itself are its
/// [`crate::Config`]: [`ListenerConfig::session_config`], called for every
/// new session, answers the configuration current at the time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ListenerLimits {
    /// The listener's bound on carriers before they belong to a session
    /// (default [`DEFAULT_MAX_PENDING`]; `None` is unlimited): a carrier
    /// holds one of these slots with its source slot, from the moment it
    /// is taken, through its outer handshake, admission, inbound
    /// transform, a split half's wait for its pair, classification,
    /// verification and a new session's transport parameters, and through
    /// a stall, until it enters a session or is closed. A new carrier that
    /// finds every slot taken closes the oldest stalled carrier to take
    /// its slot, or is closed at once (counted as refused) when none is
    /// stalled. Stalled carriers hold at most half of the slots (rounded
    /// down, so that with one slot no carrier stalls: a Stall then closes
    /// it at once, as `stall_overflow`). The memory budget does not cover
    /// the first bytes a carrier buffers here: a small budget goes with a
    /// lower bound.
    pub max_pending: Option<usize>,
    /// Carriers before a session per source (default 8; a source counted
    /// by its prefix, [`ListenerLimits::source_prefix_v4`] and
    /// [`ListenerLimits::source_prefix_v6`]), held as
    /// [`ListenerLimits::max_pending`] says. A source stalls at most one
    /// fewer, so that it always keeps a slot for a new attempt. At least 2,
    /// since a split bootstrap holds two slots and an exchange carrier's
    /// further requests compete with the request that created it.
    pub max_pending_per_source: usize,
    /// Suspended sessions held at once (default 1024).
    pub max_suspended: usize,
    /// Bounds each handshake of a carrier (default 10 s; `None` is no
    /// bound): its outer handshake, admission response and a handshake an
    /// inbound transform runs, from its arrival; a split half's wait for
    /// its partner; and the new session's exchange of transport parameters,
    /// from the end of the carrier's last handshake. Incoming sessions take
    /// it from here: the `TimeoutsConfig::handshake_timeout`
    /// of the listener and of the configurations its hooks select is for
    /// outgoing sessions and must stay at its default.
    pub handshake_timeout: Option<Duration>,
    /// The first record or Hello must arrive within this (default 2 s).
    pub first_record_timeout: Duration,
    /// Bounds a Join that names a session whose parameters went out before
    /// it was published, from the lookup of its Locator to its end (default
    /// [`DEFAULT_JOIN_TIMEOUT`](crate::DEFAULT_JOIN_TIMEOUT), positive, at
    /// most [`MAX_JOIN_TIMEOUT`](crate::MAX_JOIN_TIMEOUT)). A Join to a
    /// published session has that session's
    /// `TimeoutsConfig::join_timeout`.
    pub pending_join_timeout: Duration,
    /// Physical bytes a session may add to its receive-position grant above
    /// the amount admitted at bootstrap. Zero uses a quarter of the current
    /// listener budget (unlimited if the listener budget is unlimited).
    /// A negative value removes the per-session cap. Changes apply to new
    /// grants, and the listener's shared budget still applies. Optional
    /// growth must leave room for replacing one record of unread data.
    /// Pressure pauses growth without revoking advertised credit.
    pub session_receive_growth_limit: i64,
    /// The prefix an IPv4 source is counted by: its first this many bits
    /// (`None`: [`DEFAULT_SOURCE_PREFIX_V4`], the address on its own; 0 to
    /// 32, 0 counting every IPv4 client as one source; another value is
    /// the configuration error). An IPv4-mapped IPv6 address counts as
    /// IPv4, and ports are ignored. This one aggregation serves everything
    /// the listener keeps per source, and nothing else: the per-source
    /// bound, the count of a source's stalled carriers, the stall duration
    /// and so the limit on failed join verifications, which hold source
    /// slots. A shorter prefix groups more clients into one share, which
    /// tightens the bound against one network and also lets its clients
    /// crowd each other out; the defaults suit public listeners.
    ///
    /// A change applies to carriers that arrive after it: a carrier's
    /// source is aggregated once, on arrival, and keeps that key until it
    /// leaves. Read back, an unset prefix is its default.
    pub source_prefix_v4: Option<u8>,
    /// The prefix an IPv6 source is counted by: its first this many bits
    /// (`None`: [`DEFAULT_SOURCE_PREFIX_V6`]; 0 to 128, another value
    /// being the configuration error), as
    /// [`ListenerLimits::source_prefix_v4`] says.
    pub source_prefix_v6: Option<u8>,
}

/// The default of [`ListenerLimits::source_prefix_v4`].
pub const DEFAULT_SOURCE_PREFIX_V4: u8 = 32;

/// The default of [`ListenerLimits::source_prefix_v6`].
pub const DEFAULT_SOURCE_PREFIX_V6: u8 = 64;

impl Default for ListenerLimits {
    fn default() -> Self {
        Self {
            max_pending: Some(DEFAULT_MAX_PENDING),
            max_pending_per_source: 8,
            max_suspended: 1024,
            handshake_timeout: Some(crate::proto::session::DEFAULT_HANDSHAKE_TIMEOUT),
            first_record_timeout: DEFAULT_FIRST_RECORD_TIMEOUT,
            pending_join_timeout: crate::proto::session::DEFAULT_JOIN_TIMEOUT,
            session_receive_growth_limit: 0,
            source_prefix_v4: None,
            source_prefix_v6: None,
        }
    }
}

impl ListenerLimits {
    /// Checks the limits as creating a listener does.
    pub fn validate(&self) -> Result<(), crate::InvalidConfig> {
        let e = crate::InvalidConfig::new;
        if self.max_pending == Some(0) {
            return Err(e("ListenerLimits::max_pending", "must be at least 1"));
        }
        if self.max_pending_per_source < 2 {
            return Err(e(
                "ListenerLimits::max_pending_per_source",
                "at least 2: a split bootstrap holds two slots",
            ));
        }
        if self.pending_join_timeout.is_zero()
            || self.pending_join_timeout > crate::proto::session::MAX_JOIN_TIMEOUT
        {
            return Err(e(
                "ListenerLimits::pending_join_timeout",
                "zero or above MAX_JOIN_TIMEOUT",
            ));
        }
        if self.source_prefix_v4.is_some_and(|p| p > 32) {
            return Err(e("ListenerLimits::source_prefix_v4", "outside 0..=32"));
        }
        if self.source_prefix_v6.is_some_and(|p| p > 128) {
            return Err(e("ListenerLimits::source_prefix_v6", "outside 0..=128"));
        }
        Ok(())
    }

    /// The limits with every unset source prefix at its default.
    fn resolved(mut self) -> Self {
        self.source_prefix_v4
            .get_or_insert(DEFAULT_SOURCE_PREFIX_V4);
        self.source_prefix_v6
            .get_or_insert(DEFAULT_SOURCE_PREFIX_V6);
        self
    }

    /// The key the listener counts `addr` under, the one aggregation of
    /// every per-source limit ([`ListenerLimits::source_prefix_v4`]): its
    /// prefix, an IPv4-mapped IPv6 address (a dual-stack socket's IPv4
    /// client) as its IPv4 address. The key [`ListenerCore::enter`] takes.
    #[cfg(any(test, all(any(feature = "tokio", feature = "blocking"), not(loom))))]
    pub(crate) fn source_key(&self, addr: std::net::IpAddr) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        match addr.to_canonical() {
            std::net::IpAddr::V4(a) => {
                let bits = self
                    .source_prefix_v4
                    .unwrap_or(DEFAULT_SOURCE_PREFIX_V4)
                    .min(32);
                let mask = u32::MAX.checked_shl(32 - u32::from(bits));
                (4u8, u32::from(a) & mask.unwrap_or(0)).hash(&mut h);
            }
            std::net::IpAddr::V6(a) => {
                let bits = self
                    .source_prefix_v6
                    .unwrap_or(DEFAULT_SOURCE_PREFIX_V6)
                    .min(128);
                let mask = u128::MAX.checked_shl(128 - u32::from(bits));
                (6u8, u128::from(a) & mask.unwrap_or(0)).hash(&mut h);
            }
        }
        h.finish()
    }
}

/// Listener limits.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ListenerConfig {
    /// The bounds the listener's `set_limits` changes while it runs: their
    /// initial values, the listener holding the live ones from then on.
    pub limits: ListenerLimits,
    /// The listener's own `max_record_size` (default 65535).
    pub max_record_size: u64,
    /// Whether carriers may start new sessions.
    pub accept_sessions: bool,
    /// Established sessions queued for `accept` (default
    /// [`DEFAULT_MAX_UNACCEPTED`]; `None` is unlimited). A full queue
    /// refuses a new session after its transport parameters with
    /// `CONNECTION_REFUSED`. Concurrent bootstraps can publish in any order.
    pub max_unaccepted: Option<usize>,
    /// Shared memory commitments. If omitted, the listener gets a private 1 GiB budget.
    /// Parameters sent before a carrier is known to start a session never
    /// hold more of a limited budget than they leave free. Where they do
    /// not fit, they are sent once the session is known.
    pub memory_budget: Option<crate::MemoryBudget>,
    /// Bytes at the start of every session locator, for load-balancer
    /// stickiness; random bytes fill the rest of the 16-byte locator. At
    /// most [`MAX_INSTANCE_ID_LEN`] bytes (empty by default).
    pub instance_id: Vec<u8>,
    /// The intermediaries whose report of a carrier's client address the
    /// listener's adapters take as the carrier's source: the PROXY
    /// protocol on TCP connections, a forwarding header field on HTTP
    /// carriers (none by default).
    pub trusted_proxies: super::trusted::TrustedProxies,
    /// The admission of every new carrier, at every entry of the listener
    /// (its byte-stream, HTTP, WebSocket, WebTransport and QUIC adapters,
    #[cfg_attr(
        feature = "tokio",
        doc = " and [`crate::Listener::handle_pipe`] for joins and resumptions as"
    )]
    #[cfg_attr(
        not(feature = "tokio"),
        doc = " and `Listener::handle_pipe` for joins and resumptions as"
    )]
    /// for new sessions): read its prefix, decide, act on the decision
    /// (none by default: every carrier is accepted).
    pub admission: Option<super::admission::Admission>,
    /// The byte-stream target of [`crate::AdmissionVerdict::Takeover`] for
    /// every carrier, including an accepted HTTP request body and its
    /// response writer. Without a target the listener stalls the carrier.
    /// [`crate::AdmissionVerdict::Fallback`] selects this target on a byte
    /// carrier and the adapter's normal HTTP handler on a request.
    /// The target receives the original prefix in a [`crate::Takeover`]
    /// and owns it until its callback returns or explicitly detaches.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub fallback: Option<crate::driver::admission::Fallback>,
    /// The inbound transform every carrier passes through after its
    /// admission and before its first record is read (none by default):
    /// [`crate::InboundTransform`].
    #[cfg(all(feature = "tokio", not(loom)))]
    pub inbound_transform: Option<crate::driver::transform::InboundTransform>,
    /// Decides the response to an unauthenticated carrier: an unknown Locator, a failed
    /// Hello, an Establish a transform refused. Unset is
    /// [`RejectAction::default_for`]: an Establish refused before
    /// authentication is stalled, a Join closed. No verdict sends anything.
    /// Use the same action for every refusal cause at a given entry and stage.
    pub on_reject: Option<OnReject>,
    /// Called after installation of each admitted bootstrap pipe or Join.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub on_pipe_attached: Option<OnPipeAttached>,
    /// Chooses the [`Config`](crate::Config) whose transport parameters a
    /// carrier is sent before the listener knows what it becomes; unset, or
    /// with no answer, the listener's.
    pub offer_config: Option<OfferConfigFn>,
    /// Chooses the [`Config`](crate::Config) of each new session (not of a
    /// join); unset, the offered one, else the listener's. It can refuse the
    /// session with a [`RefusalError`].
    pub session_config: Option<SessionConfigFn>,
    /// Told of every new session that never reaches `accept`.
    pub on_abandon: Option<AbandonFn>,
    /// The listener's logger (unset: nothing is logged): failures of its
    /// host callbacks that it contains. Its sessions log through their own
    /// `HooksConfig::logger`.
    pub logger: Option<crate::proto::session::Logger>,
}

/// What [`ListenerConfig::on_reject`] knows of a refused carrier.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RejectInfo {
    /// The Profile, 2 for a Join; `None` when the first bytes named none.
    pub profile: Option<u64>,
    /// The record mode the carrier asked for, when it named one.
    pub record_mode: Option<crate::proto::seal::RecordMode>,
    /// The reason: a secure-carrier error class, or `unknown_locator`.
    pub reason: &'static str,
    /// The refusal error, including its original cause when available.
    pub error: RejectError,
    /// The carrier's source.
    pub source: Option<std::net::SocketAddr>,
}

impl RejectInfo {
    /// Projects a transform's refusal into the host policy.
    #[must_use]
    pub fn from_error(error: RejectError, source: Option<std::net::SocketAddr>) -> Self {
        Self {
            profile: error.profile,
            record_mode: error.record_mode,
            reason: error.reason,
            error,
            source,
        }
    }

    /// A refusal for `reason`.
    #[must_use]
    pub fn new(
        profile: Option<u64>,
        record_mode: Option<crate::proto::seal::RecordMode>,
        reason: &'static str,
        source: Option<std::net::SocketAddr>,
    ) -> Self {
        Self {
            profile,
            record_mode,
            reason,
            error: RejectError::new(profile, record_mode, reason),
            source,
        }
    }
}

/// The error of a transform that refused a carrier before authentication: it goes to
/// [`ListenerConfig::on_reject`], inside an `io::Error`, and nothing is ever sent for it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RejectError {
    /// The Profile, when the first bytes named one.
    pub profile: Option<u64>,
    /// The record mode, when they named one.
    pub record_mode: Option<crate::proto::seal::RecordMode>,
    /// The reason: `profile_disabled`, `unknown_handle`, `auth`,
    /// `binding_unavailable`, `record_mode`, `early_data`, `gate_error`, or another error
    /// class of the secure carrier. Every reason gets the same response: no byte, and the
    /// reject policy's way of ending.
    pub reason: &'static str,
    /// The underlying error, such as a gate's ([`std::error::Error::source`]).
    pub err: Option<std::sync::Arc<dyn std::error::Error + Send + Sync>>,
    establish: bool,
}

impl RejectError {
    /// A refusal for `reason`.
    #[must_use]
    pub fn new(
        profile: Option<u64>,
        record_mode: Option<crate::proto::seal::RecordMode>,
        reason: &'static str,
    ) -> Self {
        Self {
            profile,
            record_mode,
            reason,
            err: None,
            establish: false,
        }
    }

    /// A refusal during Establish, including before the Profile is known.
    #[must_use]
    pub fn establish(
        profile: Option<u64>,
        record_mode: Option<crate::proto::seal::RecordMode>,
        reason: &'static str,
    ) -> Self {
        Self {
            establish: true,
            ..Self::new(profile, record_mode, reason)
        }
    }

    /// With the underlying error.
    #[must_use]
    pub fn with_source(mut self, err: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.err = Some(std::sync::Arc::new(err));
        self
    }
}

impl std::fmt::Display for RejectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "carrier refused: {}", self.reason)
    }
}

impl std::error::Error for RejectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.err
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// A [`RejectError`] with the refused carrier handed back, inside an `io::Error`: the
/// listener keeps the carrier open while it stalls it ([`RejectAction::Stall`]), since a
/// carrier the transform dropped is closed at once. `P` is the driver's carrier type.
pub struct Refused<P> {
    /// The refusal.
    pub error: RejectError,
    carrier: std::sync::Mutex<Option<P>>,
}

impl<P: Send + 'static> Refused<P> {
    /// The refusal of `carrier`, as an `io::Error`.
    pub fn error(error: RejectError, carrier: P) -> std::io::Error {
        std::io::Error::other(Self {
            error,
            carrier: std::sync::Mutex::new(Some(carrier)),
        })
    }

    /// The carrier, once.
    pub fn take_carrier(&self) -> Option<P> {
        self.carrier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

impl<P> std::fmt::Debug for Refused<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Refused")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl<P> std::fmt::Display for Refused<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl<P> std::error::Error for Refused<P> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.error)
    }
}

/// The answer of [`ListenerConfig::on_reject`]. Without one, an Establish
/// refused before authentication is stalled, and a Join and every other
/// refusal closed ([`RejectAction::default_for`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RejectAction {
    /// Close the carrier.
    Close,
    /// Keep the carrier without a byte, holding its source slot: a Join
    /// until the join timeout, an Establish until the handshake timeout
    /// and never beyond the listener's maximum stall duration. A source
    /// that holds its maximum of stalled carriers has it closed at once
    /// (`stall_overflow`).
    Stall,
}

impl RejectAction {
    /// The answer without [`ListenerConfig::on_reject`]: `Stall` for an
    /// Establish, `Close` for a Join or an unclassified carrier.
    #[must_use]
    pub fn default_for(info: &RejectInfo) -> Self {
        if info.error.establish || info.profile.is_some_and(|profile| profile != 2) {
            Self::Stall
        } else {
            Self::Close
        }
    }
}

/// The function of [`ListenerConfig::on_reject`]: asked outside every lock;
/// a later answer is bounded by the carrier's handshake deadline, and one
/// that misses it, or panics, closes the carrier.
// Called by the drivers' listeners only.
#[cfg_attr(
    any(loom, not(any(feature = "tokio", feature = "blocking"))),
    allow(dead_code)
)]
#[derive(Clone)]
pub struct OnReject(pub(crate) std::sync::Arc<OnRejectFn>);

/// The callable behind an [`OnReject`].
pub type OnRejectFn = dyn Fn(&RejectInfo) -> Decision<RejectAction> + Send + Sync;

impl OnReject {
    /// The policy calling `f`.
    pub fn new(f: impl Fn(&RejectInfo) -> RejectAction + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(move |i| Decision::Now(f(i))))
    }

    /// The policy calling `f`, answering when its future completes; it is
    /// given its own copy of the input.
    pub fn new_async<F>(f: impl Fn(RejectInfo) -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = RejectAction> + Send + 'static,
    {
        Self(std::sync::Arc::new(move |i| Decision::later(f(i.clone()))))
    }

    /// What the policy chooses for `info`; `None` when it panicked (the
    /// carrier is then closed), logged to `logger`.
    #[cfg(all(not(loom), any(feature = "tokio", feature = "blocking")))]
    pub(crate) fn ask(&self, info: &RejectInfo) -> Decision<Option<RejectAction>> {
        crate::proto::decision::call(|| self.0(info))
    }
}

impl std::fmt::Debug for OnReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnReject(..)")
    }
}

/// Who a carrier is to the hooks of its setup.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct CarrierIdentity {
    /// The outer carrier, as the admission saw it. An inbound transform
    /// changes nothing here. While the outer handshake runs (parameters in
    /// TLS 1.3 half-RTT data), it holds the source, the peer, the server
    /// name and the application protocol only.
    pub info: crate::proto::admission::CarrierInfo,
    /// The value of the admission that accepted the carrier.
    pub entry: Option<crate::proto::admission::AdmittedValue>,
    /// The peer the carrier itself authenticated, such as the value a
    /// secure carrier's gate committed; otherwise `entry`.
    pub admitted: Option<crate::proto::admission::AdmittedValue>,
}

/// What a secure carrier's handshake knows of its client when its answer
/// takes the parameters along.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecureLayer {
    /// The Handle of the client's pre-shared key.
    pub handle: Vec<u8>,
    /// The Profile.
    pub profile: u64,
    /// The record mode.
    pub record_mode: crate::proto::seal::RecordMode,
    /// The identifier of the server's static public key in use.
    pub server_key_id: [u8; 32],
}

impl SecureLayer {
    /// The handshake with these terms.
    #[must_use]
    pub const fn new(
        handle: Vec<u8>,
        profile: u64,
        record_mode: crate::proto::seal::RecordMode,
        server_key_id: [u8; 32],
    ) -> Self {
        Self {
            handle,
            profile,
            record_mode,
            server_key_id,
        }
    }
}

/// What [`ListenerConfig::offer_config`] is asked for.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OfferRequest {
    /// The carrier. No client is authenticated yet: `admitted` is `entry`.
    pub carrier: CarrierIdentity,
    /// The secure handshake whose answer takes the parameters along; `None`
    /// when they are a record of their own.
    pub layer: Option<SecureLayer>,
}

/// The host's refusal of a new session, by [`ListenerConfig::session_config`]
/// or by the gate of a secure carrier. An application close always reaches
/// the peer, behind the listener's parameters. The other variants reach a
/// peer that was sent the parameters; without them the carrier closes
/// without a byte.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefusalError {
    /// An application close with the host's own code and reason.
    Application {
        /// The code sent to the peer.
        code: crate::VarInt,
        /// The reason sent to the peer, clipped at a UTF-8 boundary to 1024
        /// bytes.
        reason: String,
    },
    /// The host does not take the session: `CONNECTION_REFUSED`. The text
    /// stays local.
    Refused(String),
    /// The host could not decide, because its own code failed:
    /// `INTERNAL_ERROR`, as after a panic. The text stays local.
    Failed(String),
}

impl RefusalError {
    /// A refusal with an application close of `code` and `reason`.
    pub fn application(code: crate::VarInt, reason: impl Into<String>) -> Self {
        Self::Application {
            code,
            reason: reason.into(),
        }
    }

    /// A refusal without a code of its own.
    pub fn refused(why: impl Into<String>) -> Self {
        Self::Refused(why.into())
    }

    /// A failure of the host itself.
    pub fn failed(why: impl Into<String>) -> Self {
        Self::Failed(why.into())
    }
}

impl std::fmt::Display for RefusalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Application { code, reason } => {
                write!(f, "session refused (code {code}): {reason}")
            }
            Self::Refused(why) => write!(f, "session refused: {why}"),
            Self::Failed(why) => write!(f, "host failure: {why}"),
        }
    }
}

impl std::error::Error for RefusalError {}

/// What an [`OfferConfigFn`] or a [`SessionConfigFn`] answers: a
/// configuration, `None` for the one in force without it, or why there is
/// no session.
pub type ConfigAnswer = Result<Option<crate::Config>, RefusalError>;

/// The function of [`ListenerConfig::offer_config`].
///
/// It runs when the parameters are sent: once for a bidirectional carrier,
/// whatever the carrier becomes, and not at all while the listener refuses
/// new sessions. It is called outside every lock, must return promptly and
/// has no side effect to undo, since most carriers it is asked for may
/// become no session. `None` selects the listener's configuration. The peer
/// may act on the parameters it was sent: the session's final configuration
/// can only raise the stream limits and the connection window. An invalid
/// configuration, an error of any kind or a panic closes the carrier without
/// a byte, counted as rejected.
#[cfg_attr(
    any(loom, not(any(feature = "tokio", feature = "blocking"))),
    allow(dead_code)
)]
#[derive(Clone)]
pub struct OfferConfigFn(std::sync::Arc<OfferConfigDyn>);

/// The callable behind an [`OfferConfigFn`].
pub type OfferConfigDyn =
    dyn Fn(&OfferRequest) -> Result<Option<ValuedConfig>, RefusalError> + Send + Sync;

/// A configuration and the host's own value for it
/// ([`SessionRequest::offer_value`]).
pub type ValuedConfig = (
    crate::Config,
    Option<crate::proto::admission::AdmittedValue>,
);

impl OfferConfigFn {
    /// Wraps `f`.
    pub fn new(f: impl Fn(&OfferRequest) -> ConfigAnswer + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(move |r| Ok(f(r)?.map(|c| (c, None)))))
    }

    /// Wraps `f`, which gives a value of its own along with each
    /// configuration: [`ListenerConfig::session_config`] finds it in
    /// [`SessionRequest::offer_value`].
    pub fn with_value(
        f: impl Fn(
            &OfferRequest,
        ) -> Result<
            Option<(crate::Config, crate::proto::admission::AdmittedValue)>,
            RefusalError,
        > + Send
        + Sync
        + 'static,
    ) -> Self {
        Self(std::sync::Arc::new(move |r| {
            Ok(f(r)?.map(|(c, value)| (c, Some(value))))
        }))
    }

    /// The answer, a failure when it panicked.
    #[cfg(all(not(loom), any(feature = "tokio", feature = "blocking")))]
    pub(crate) fn ask(&self, request: &OfferRequest) -> Result<Option<ValuedConfig>, RefusalError> {
        crate::proto::decision::host(|| self.0(request))
            .unwrap_or_else(|| Err(RefusalError::failed("offer_config panicked")))
    }
}

impl std::fmt::Debug for OfferConfigFn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OfferConfigFn(..)")
    }
}

/// What [`ListenerConfig::session_config`] is asked for.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SessionRequest {
    /// The carrier of the new session.
    pub carrier: CarrierIdentity,
    /// A copy of the configuration whose parameters the peer was sent
    /// already; `None` when none were.
    pub offered: Option<crate::Config>,
    /// The value the host gave along with the offered configuration
    /// ([`OfferConfigFn::with_value`]).
    pub offer_value: Option<crate::proto::admission::AdmittedValue>,
}

/// The function of [`ListenerConfig::session_config`].
///
/// It runs once for every carrier that starts a new session, outside every
/// lock: once its first record is the peer's parameters, or once its secure
/// handshake authenticated the client. A join or a lane never asks it. It
/// returns the session's configuration, such as an exporter where TLS ends
/// here and a deferred key where it ends at an intermediary, or per-session
/// shaping limits; `Ok(None)` selects the offered configuration, else the
/// listener's. Joins to the session verify with its own configuration.
/// Settings of the listener as a whole stay the listener's: its memory
/// budget, its clock (unset or the same one here), and every bound of the
/// setup ([`ListenerLimits`]).
///
/// A [`RefusalError`], a configuration invalid for a server session or one
/// that changes parameters the peer was sent (`CONNECTION_REFUSED`) and a
/// panic (`INTERNAL_ERROR`) refuse the session, counted as rejected: behind
/// parameters already sent with that close, otherwise without a byte. A later
/// answer that misses the handshake deadline ends the setup as timed out.
#[cfg_attr(
    any(loom, not(any(feature = "tokio", feature = "blocking"))),
    allow(dead_code)
)]
#[derive(Clone)]
pub struct SessionConfigFn(std::sync::Arc<SessionConfigDyn>);

/// The callable behind a [`SessionConfigFn`].
pub type SessionConfigDyn = dyn Fn(&SessionRequest) -> Decision<ConfigAnswer> + Send + Sync;

impl SessionConfigFn {
    /// Wraps `f`, answering at once.
    ///
    /// ```
    /// use zmux::{ListenerConfig, RefusalError, SessionConfigFn, VarInt};
    ///
    /// let mut listener = ListenerConfig::default();
    /// listener.session_config = Some(SessionConfigFn::new(|request| {
    ///     match request.carrier.info.server_name.as_deref() {
    ///         Some("full.example") => Err(RefusalError::application(VarInt::from_u32(42), "full")),
    ///         Some(_) => Ok(None),
    ///         None => Err(RefusalError::refused("no server name")),
    ///     }
    /// }));
    /// ```
    pub fn new(f: impl Fn(&SessionRequest) -> ConfigAnswer + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(move |r| Decision::Now(f(r))))
    }

    /// Wraps `f`, answering when its future completes; it is given its own
    /// copy of the request.
    pub fn new_async<F>(f: impl Fn(SessionRequest) -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = ConfigAnswer> + Send + 'static,
    {
        Self(std::sync::Arc::new(move |r| Decision::later(f(r.clone()))))
    }

    /// Asks the function; the answer is `None` when it panicked.
    #[cfg(all(not(loom), any(feature = "tokio", feature = "blocking")))]
    pub(crate) fn ask(&self, request: &SessionRequest) -> Decision<Option<ConfigAnswer>> {
        crate::proto::decision::call(|| self.0(request))
    }
}

impl std::fmt::Debug for SessionConfigFn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionConfigFn(..)")
    }
}

/// The function of [`ListenerConfig::on_abandon`].
///
/// It runs once for each new session (one [`ListenerConfig::session_config`]
/// is asked about) that does not reach `accept`, a session still in the
/// accept queue when the listener closes included, with the reason. A host
/// that holds state for the session releases it here. It is called outside
/// every lock; a panic is contained and logged.
#[cfg_attr(
    any(loom, not(any(feature = "tokio", feature = "blocking"))),
    allow(dead_code)
)]
#[derive(Clone)]
pub struct AbandonFn(std::sync::Arc<AbandonDyn>);

/// The callable behind an [`AbandonFn`].
pub type AbandonDyn = dyn Fn(&CarrierIdentity, &HandleError) + Send + Sync;

impl AbandonFn {
    /// Wraps `f`.
    pub fn new(f: impl Fn(&CarrierIdentity, &HandleError) + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(f))
    }

    /// Calls the function; false when it panicked.
    #[cfg(all(not(loom), any(feature = "tokio", feature = "blocking")))]
    pub(crate) fn tell(&self, carrier: &CarrierIdentity, why: &HandleError) -> bool {
        crate::proto::decision::host(|| self.0(carrier, why)).is_some()
    }
}

impl std::fmt::Debug for AbandonFn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AbandonFn(..)")
    }
}

/// Listener callback after a bootstrap or Join attachment is installed.
#[derive(Clone)]
#[cfg(all(feature = "tokio", not(loom)))]
pub struct OnPipeAttached(std::sync::Arc<dyn Fn(crate::Session, crate::Pipe) + Send + Sync>);

#[cfg(all(feature = "tokio", not(loom)))]
impl OnPipeAttached {
    /// Runs the callback outside listener and session synchronization.
    pub fn new(callback: impl Fn(crate::Session, crate::Pipe) + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(callback))
    }

    pub(crate) fn call(&self, session: crate::Session, pipe: crate::Pipe) {
        let Self(notify) = self;
        notify(session, pipe);
    }
}

#[cfg(all(feature = "tokio", not(loom)))]
impl std::fmt::Debug for OnPipeAttached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnPipeAttached(..)")
    }
}

/// The longest Hello a listener holds on a byte stream: its limit, independent of
/// `max_record_size`.
pub const MAX_HELLO: usize = 2 + 8 + 1 + 1 + 255 + 64 + 2 + 65_535;

/// The default of [`ListenerLimits::max_pending`].
pub const DEFAULT_MAX_PENDING: usize = 1024;

/// The default of [`ListenerConfig::max_unaccepted`].
pub const DEFAULT_MAX_UNACCEPTED: usize = 1024;

/// The longest [`ListenerConfig::instance_id`], so that at least 8 random
/// bytes remain in the 16-byte session locator.
pub const MAX_INSTANCE_ID_LEN: usize = 8;

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            limits: ListenerLimits::default(),
            max_record_size: 65535,
            accept_sessions: true,
            max_unaccepted: Some(DEFAULT_MAX_UNACCEPTED),
            memory_budget: None,
            instance_id: Vec::new(),
            trusted_proxies: super::trusted::TrustedProxies::new(),
            admission: None,
            #[cfg(all(feature = "tokio", not(loom)))]
            fallback: None,
            #[cfg(all(feature = "tokio", not(loom)))]
            inbound_transform: None,
            on_reject: None,
            #[cfg(all(feature = "tokio", not(loom)))]
            on_pipe_attached: None,
            offer_config: None,
            session_config: None,
            on_abandon: None,
            logger: None,
        }
    }
}

/// A carrier the listener tracks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CarrierId(pub u64);

/// The source slot and listener slot one carrier holds
/// ([`ListenerCore::enter`]) until [`ListenerCore::release`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Slot(pub u64);

/// The result of [`ListenerCore::enter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entered {
    /// The carrier holds `slot`; `evicted` is the stalled carrier whose
    /// slot it took, to be closed now (its slot is already free).
    Taken {
        /// The new carrier's slot.
        slot: Slot,
        /// The stalled carrier to close.
        evicted: Option<Slot>,
    },
    /// The source holds its share: close the carrier at once (refused).
    SourceFull,
    /// Every slot of the listener is taken and none is stalled: close
    /// the carrier at once (refused).
    Full,
}

/// What a carrier turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classified {
    /// More bytes are needed.
    NeedMore,
    /// Close the carrier without writing anything.
    Reject,
    /// A new session: create it and feed it `first`, the bytes so far.
    NewSession {
        /// The bytes received so far.
        first: Vec<u8>,
    },
    /// A lane: route it by `lane_key` over the sessions (comparing in
    /// constant time), check that the pipe's lane 0 is on the stream's
    /// connection, and offer it to the session
    /// ([`crate::proto::session::SessionCore::accept_lane`]); once it is
    /// accepted, feed `bytes`, the stream's bytes so far, to that lane.
    Lane {
        /// The Lane Key it carries.
        lane_key: [u8; LANE_KEY_LEN],
        /// The pipe it names.
        pipe: u64,
        /// Its lane number.
        lane: u64,
        /// The stream's bytes so far.
        bytes: Vec<u8>,
    },
    /// A Join whose Hello does not parse: an unauthenticated rejection, given the
    /// listener's reject policy (closed or stalled, nothing written) like an unknown
    /// Locator. The carrier stays pending until [`ListenerCore::done`].
    BadHello {
        /// The class of the parse failure.
        reason: &'static str,
    },
    /// A Join: find the session whose locator is `locator` and offer it `hello`
    /// ([`JoinHello::parse`]).
    Join {
        /// The Session Locator.
        locator: Vec<u8>,
        /// The whole Hello.
        hello: Vec<u8>,
    },
}

/// The result of pairing a split-bootstrap carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paired {
    /// The first carrier with this token: wait for the other.
    Waiting,
    /// Both carriers are here.
    Complete(CarrierId),
    /// A third carrier with the token, or the same direction twice: close.
    Reject,
}

#[derive(Debug)]
struct Pending {
    id: CarrierId,
    /// The slot it gives back when it leaves the listener, if the core
    /// holds it for the carrier ([`ListenerCore::open`]).
    slot: Option<Slot>,
    framing: Framing,
    classifier: Classifier,
    buf: Vec<u8>,
    /// The first record or Hello arrived.
    first: bool,
}

/// A held slot: its source, and its place among the stalls while stalled.
#[derive(Debug)]
struct SlotState {
    source: u64,
    stall: Option<u64>,
}

/// Admission of future bootstrap carriers. Shutdown permanently seals the gate.
#[derive(Debug, Default)]
enum BootstrapGate {
    #[default]
    Open,
    Drained(bytes::Bytes),
    Shutdown(bytes::Bytes),
}

/// Only a waiting half is eligible to pair. The token remains leased after
/// withdrawal, expiry or pairing until all resources of that generation exit.
#[derive(Debug)]
struct PairEntry {
    owner: CarrierId,
    waiting: Option<(bool, Instant)>,
}

/// A sans-IO listener.
#[derive(Debug)]
pub struct ListenerCore {
    config: ListenerConfig,
    next: u64,
    /// Pending carriers, oldest first.
    pending: VecDeque<Pending>,
    /// Split-bootstrap pairing: token -> (carrier, inbound half?, opened).
    pairs: HashMap<[u8; PAIRING_TOKEN_LEN], PairEntry>,
    pair_expiry: BTreeMap<(Instant, CarrierId), [u8; PAIRING_TOKEN_LEN]>,
    /// The slots held ([`ListenerCore::enter`]).
    slots: HashMap<Slot, SlotState>,
    /// Slots held per source.
    by_source: HashMap<u64, usize>,
    /// Stalled slots per source ([`ListenerCore::stall`]).
    stalled_by: HashMap<u64, usize>,
    /// The stalled slots by the order their stall began, oldest first.
    stalls: BTreeMap<u64, Slot>,
    /// The order of the next stall.
    stall_seq: u64,
    /// The next slot.
    next_slot: u64,
    /// Whether new bootstrap carriers are being accepted.
    bootstrap: BootstrapGate,
}

impl ListenerConfig {
    /// Subscribes to listener logs and budget transitions with the same
    /// queue semantics as [`crate::Config::events`].
    pub fn events(
        &mut self,
        capacity: usize,
    ) -> Result<crate::proto::host_events::HostEvents, crate::ReserveError> {
        use crate::proto::host_events::{HostEvent, HostEvents};
        let (events, tx) = HostEvents::channel(capacity);
        let log = tx.clone();
        let budget = self.memory_budget.clone().unwrap_or_default();
        let bytes = capacity
            .max(1)
            .checked_mul(size_of::<HostEvent>())
            .ok_or(crate::ReserveError::Impossible)?;
        let subscription = budget.subscribe(
            std::sync::Arc::new(move |p| tx.push(HostEvent::MemoryPressure(p))),
            bytes as u64,
        )?;
        self.memory_budget = Some(budget);
        let before = self.logger.take();
        self.logger = Some(crate::proto::session::Logger::new(move |level, message| {
            if let Some(b) = &before {
                b.0(level, message);
            }
            log.push(HostEvent::Log {
                session: None,
                level,
                message: message.to_owned(),
            });
        }));
        events.set_subscription(subscription);
        Ok(events)
    }

    /// `max_record_size` as a length, saturating where `usize` is narrower.
    fn max_record_size_usize(&self) -> usize {
        usize::try_from(self.max_record_size).unwrap_or(usize::MAX)
    }

    /// Checks the limits as creating a listener does: the error
    /// `Listener::new` would fail with, naming the field.
    pub fn validate(&self) -> Result<(), crate::InvalidConfig> {
        let e = crate::InvalidConfig::new;
        if self.instance_id.len() > MAX_INSTANCE_ID_LEN {
            return Err(e(
                "ListenerConfig::instance_id",
                "longer than MAX_INSTANCE_ID_LEN",
            ));
        }
        if self.max_record_size > ZMUX_MAX_RECORD_SIZE {
            return Err(e(
                "ListenerConfig::max_record_size",
                "above ZMUX_MAX_RECORD_SIZE",
            ));
        }
        self.limits.validate()?;
        if let Some(a) = &self.admission {
            a.validate()?;
        }
        Ok(())
    }
}

/// A source key from an opaque name.
#[must_use]
pub fn source_name(name: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    name.hash(&mut h);
    h.finish()
}

impl ListenerCore {
    /// A listener with these limits.
    #[must_use]
    pub fn new(mut config: ListenerConfig) -> Self {
        config.limits = config.limits.resolved();
        Self {
            config,
            next: 1,
            pending: VecDeque::new(),
            pairs: HashMap::new(),
            pair_expiry: BTreeMap::new(),
            slots: HashMap::new(),
            by_source: HashMap::new(),
            stalled_by: HashMap::new(),
            stalls: BTreeMap::new(),
            stall_seq: 0,
            next_slot: 1,
            bootstrap: BootstrapGate::Open,
        }
    }

    /// Refuses subsequently classified new sessions with this reason.
    pub fn drain(&mut self, reason: &[u8]) {
        if !self.shutting_down() {
            self.bootstrap = BootstrapGate::Drained(bytes::Bytes::copy_from_slice(reason));
        }
    }

    /// Reopens bootstrap admission unless graceful shutdown has started.
    pub fn undrain(&mut self) {
        if !self.shutting_down() {
            self.bootstrap = BootstrapGate::Open;
        }
    }

    /// Permanently refuses new sessions from graceful shutdown onward.
    pub fn begin_shutdown(&mut self, reason: &[u8]) {
        if !self.shutting_down() {
            self.bootstrap = BootstrapGate::Shutdown(bytes::Bytes::copy_from_slice(reason));
        }
    }

    /// Whether graceful shutdown has started.
    pub fn shutting_down(&self) -> bool {
        matches!(self.bootstrap, BootstrapGate::Shutdown(_))
    }

    /// Snapshots the decision for one classified bootstrap, including a paired split.
    pub fn bootstrap_refusal(&self) -> Option<bytes::Bytes> {
        match &self.bootstrap {
            BootstrapGate::Open => None,
            BootstrapGate::Drained(reason) | BootstrapGate::Shutdown(reason) => {
                Some(reason.clone())
            }
        }
    }

    #[cfg(any(feature = "blocking", feature = "tokio"))]
    pub(crate) fn shutdown_reason(&self) -> Option<bytes::Bytes> {
        match &self.bootstrap {
            BootstrapGate::Shutdown(reason) => Some(reason.clone()),
            _ => None,
        }
    }

    #[cfg(any(feature = "blocking", feature = "tokio"))]
    pub(crate) fn check_publication(
        &self,
        closed: bool,
        queued: usize,
    ) -> Result<(), Option<bytes::Bytes>> {
        if closed || self.shutting_down() {
            Err(self.shutdown_reason())
        } else if self.accept_queue_full(queued) {
            Err(Some("accept queue full".into()))
        } else {
            Ok(())
        }
    }

    /// Whether another established session fits in the listener's Accept queue.
    #[cfg(any(feature = "blocking", feature = "tokio"))]
    pub(crate) fn accept_queue_full(&self, queued: usize) -> bool {
        self.config
            .max_unaccepted
            .is_some_and(|limit| queued >= limit)
    }

    /// Whether the reservation is still held, including after a capacity eviction.
    pub fn holds_slot(&self, slot: Slot) -> bool {
        self.slots.contains_key(&slot)
    }

    /// The limits.
    #[must_use]
    pub fn config(&self) -> &ListenerConfig {
        &self.config
    }

    /// Replaces the limits in the configuration; invalid ones change
    /// nothing. The pending bounds apply to new carriers and the next
    /// decisions on held ones, closing none. `first_record_timeout` applies
    /// to carriers opened after it.
    /// `max_suspended` is the driver's to enforce.
    pub fn set_limits(&mut self, limits: ListenerLimits) -> Result<(), crate::InvalidConfig> {
        limits.validate()?;
        self.config.limits = limits.resolved();
        Ok(())
    }

    /// Carriers pending.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// A new stream that the peer opened on a connection that carries lane
    /// 0 of an open inbound pipe of the endpoint, within the streams such
    /// pipes let wait for their first record unlimited (which the caller
    /// counts): its first record may begin a lane, which takes no slot;
    /// one that turns out a join or a new session takes a slot then
    /// ([`ListenerCore::enter`]).
    pub fn open_stream(&mut self, framing: Framing) -> CarrierId {
        self.push(None, framing, true)
    }

    /// A carrier to classify, holding `slot` ([`ListenerCore::enter`]):
    /// given here, the slot is released when the carrier leaves the
    /// listener ([`ListenerCore::done`], an eviction);
    /// without one, its holder releases it.
    pub fn open(&mut self, slot: Option<Slot>, framing: Framing) -> CarrierId {
        self.push(slot, framing, false)
    }

    fn push(&mut self, slot: Option<Slot>, framing: Framing, stream: bool) -> CarrierId {
        let id = CarrierId(self.next);
        self.next += 1;
        let classifier = Classifier::new(
            self.config.max_record_size,
            self.config.accept_sessions,
            true,
        );
        self.pending.push_back(Pending {
            id,
            slot,
            framing,
            classifier: if stream {
                classifier.with_lanes()
            } else {
                classifier
            },
            buf: Vec::new(),
            first: false,
        });
        id
    }

    /// A source slot and a listener slot for a new carrier from `source`,
    /// taken before anything else is done with it and held until
    /// [`ListenerCore::release`]. With every listener slot taken, the
    /// oldest stalled carrier gives its slot up ([`Entered::Taken`]'s
    /// `evicted`, to be closed now), or the carrier is refused
    /// ([`Entered::Full`]) when none is stalled.
    pub fn enter(&mut self, source: u64) -> Entered {
        if self.held_by(source) >= self.config.limits.max_pending_per_source {
            return Entered::SourceFull;
        }
        let mut evicted = None;
        if self
            .config
            .limits
            .max_pending
            .is_some_and(|max| self.slot_count() >= max)
        {
            let Some((_, &oldest)) = self.stalls.first_key_value() else {
                return Entered::Full;
            };
            self.release(oldest);
            evicted = Some(oldest);
        }
        let slot = Slot(self.next_slot);
        self.next_slot += 1;
        self.slots.insert(
            slot,
            SlotState {
                source,
                stall: None,
            },
        );
        *self.by_source.entry(source).or_default() += 1;
        Entered::Taken { slot, evicted }
    }

    fn held_by(&self, source: u64) -> usize {
        self.by_source.get(&source).copied().unwrap_or(0)
    }

    /// Gives `slot` back, ending its stall. A slot released already, or
    /// evicted, is ignored.
    pub fn release(&mut self, slot: Slot) {
        self.unstall(slot);
        if let Some(s) = self.slots.remove(&slot) {
            decrement(&mut self.by_source, s.source);
        }
    }

    /// Moves `slot` to `source`, the client a trusted intermediary
    /// reported: `false` when that source holds its share, or the slot is
    /// stalled and that source holds its share of stalls
    /// ([`ListenerCore::stall`]), and the slot stays where it was.
    pub fn move_slot(&mut self, slot: Slot, source: u64) -> bool {
        let Some((from, stalled)) = self.slots.get(&slot).map(|s| (s.source, s.stall.is_some()))
        else {
            return false;
        };
        if from == source {
            return true;
        }
        if self.held_by(source) >= self.config.limits.max_pending_per_source
            || stalled
                && self.stalled_by.get(&source).copied().unwrap_or(0) + 1
                    >= self.config.limits.max_pending_per_source
        {
            return false;
        }
        decrement(&mut self.by_source, from);
        *self.by_source.entry(source).or_default() += 1;
        if let Some(s) = self.slots.get_mut(&slot) {
            s.source = source;
            if s.stall.is_some() {
                decrement(&mut self.stalled_by, from);
                *self.stalled_by.entry(source).or_default() += 1;
            }
        }
        true
    }

    /// The carrier holding `slot` starts to stall: `false` when its source
    /// already has `max_pending_per_source - 1` stalled carriers (so that
    /// it always keeps a slot for a new attempt), the listener's stalled
    /// carriers hold half of `max_pending` (rounded down), or the slot is
    /// not held; the carrier is then closed at once (`stall_overflow`).
    /// Until [`ListenerCore::unstall`] or [`ListenerCore::release`]; a new
    /// carrier may evict it meanwhile ([`ListenerCore::enter`]).
    pub fn stall(&mut self, slot: Slot) -> bool {
        let Some(s) = self.slots.get(&slot) else {
            return false;
        };
        if s.stall.is_some() {
            return true;
        }
        let source = s.source;
        let per = self.stalled_by.get(&source).copied().unwrap_or(0);
        if per + 1 >= self.config.limits.max_pending_per_source
            || self
                .config
                .limits
                .max_pending
                .is_some_and(|max| self.stalls.len() >= max / 2)
        {
            return false;
        }
        let seq = self.stall_seq;
        self.stall_seq += 1;
        self.stalls.insert(seq, slot);
        *self.stalled_by.entry(source).or_default() += 1;
        if let Some(s) = self.slots.get_mut(&slot) {
            s.stall = Some(seq);
        }
        true
    }

    /// The stall of `slot` ended: `true` when the slot is still held,
    /// `false` when it was evicted or released meanwhile.
    pub fn unstall(&mut self, slot: Slot) -> bool {
        let Some(s) = self.slots.get_mut(&slot) else {
            return false;
        };
        if let Some(seq) = s.stall.take() {
            let source = s.source;
            self.stalls.remove(&seq);
            decrement(&mut self.stalled_by, source);
        }
        true
    }

    pub(crate) fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// The slots held now: the listener's, and `source`'s.
    #[must_use]
    pub fn held(&self, source: u64) -> (usize, usize) {
        (self.slot_count(), self.held_by(source))
    }

    /// The carriers stalled now: the listener's, and `source`'s.
    #[must_use]
    pub fn stalled(&self, source: u64) -> (usize, usize) {
        (
            self.stalls.len(),
            self.stalled_by.get(&source).copied().unwrap_or(0),
        )
    }

    fn find(&mut self, id: CarrierId) -> Option<usize> {
        self.pending.iter().position(|p| p.id == id)
    }

    /// Bytes from a byte-stream carrier.
    pub fn data(&mut self, id: CarrierId, bytes: &[u8], now: Instant) -> Classified {
        let _ = now;
        let max_hold = self
            .config
            .max_record_size_usize()
            .saturating_add(8)
            .max(MAX_HELLO);
        let Some(i) = self.find(id) else {
            return Classified::Reject;
        };
        let p = &mut self.pending[i];
        let start = p.buf.len();
        p.buf.extend_from_slice(bytes);
        let verdict = if p.classifier.verdict() == Verdict::NeedMore {
            p.classifier.push(&p.buf[start..])
        } else {
            p.classifier.verdict()
        };
        match verdict {
            Verdict::NeedMore => {
                if p.buf.len() > max_hold {
                    self.done(id);
                    return Classified::Reject;
                }
                Classified::NeedMore
            }
            Verdict::Reject { .. } => {
                self.done(id);
                Classified::Reject
            }
            Verdict::Accept(FirstRecord::Session) => {
                let first = std::mem::take(&mut self.pending[i].buf);
                self.done(id);
                Classified::NewSession { first }
            }
            Verdict::Accept(FirstRecord::Lane) => {
                let c = lane_record(&mut p.buf);
                if c != Classified::NeedMore {
                    self.done(id);
                }
                c
            }
            Verdict::Accept(FirstRecord::Join) => match JoinHello::parse(p.framing, &p.buf) {
                Err(SealError::Incomplete { .. }) if p.buf.len() <= MAX_HELLO => {
                    Classified::NeedMore
                }
                Ok(h) => {
                    let locator = h.locator().to_vec();
                    p.first = true;
                    Classified::Join {
                        locator,
                        hello: std::mem::take(&mut p.buf),
                    }
                }
                Err(_) => Classified::BadHello {
                    reason: "malformed",
                },
            },
        }
    }

    /// One message from a message-framed carrier.
    pub fn message(&mut self, id: CarrierId, message: &[u8], now: Instant) -> Classified {
        let _ = now;
        let Some(i) = self.find(id) else {
            return Classified::Reject;
        };
        let p = &mut self.pending[i];
        if p.first {
            // Later messages before the join is decided.
            if p.buf.len() + message.len() > self.config.max_record_size_usize().saturating_mul(2) {
                self.done(id);
                return Classified::Reject;
            }
            p.buf.extend_from_slice(message);
            return Classified::NeedMore;
        }
        match p.classifier.message(message) {
            Verdict::Accept(FirstRecord::Session) => {
                let first = message.to_vec();
                self.done(id);
                Classified::NewSession { first }
            }
            Verdict::Accept(FirstRecord::Lane) => {
                self.done(id);
                lane_message(message)
            }
            Verdict::Accept(FirstRecord::Join) => match JoinHello::parse(p.framing, message) {
                Ok(h) => {
                    let locator = h.locator().to_vec();
                    p.first = true;
                    Classified::Join {
                        locator,
                        hello: message.to_vec(),
                    }
                }
                Err(_) => Classified::BadHello {
                    reason: "malformed",
                },
            },
            _ => {
                self.done(id);
                Classified::Reject
            }
        }
    }

    /// The carrier left the listener (attached, rejected or closed); a
    /// slot it was opened with is released. Returns whether it was pending.
    pub fn done(&mut self, id: CarrierId) -> bool {
        self.find(id).and_then(|i| self.remove(i)).is_some()
    }

    fn remove(&mut self, i: usize) -> Option<CarrierId> {
        let p = self.pending.remove(i)?;
        if let Some(slot) = p.slot {
            self.release(slot);
        }
        Some(p.id)
    }

    /// The bytes held for a carrier that waits for its session.
    #[must_use]
    pub fn held_bytes(&self, id: CarrierId) -> &[u8] {
        self.pending
            .iter()
            .find(|p| p.id == id)
            .map_or(&[], |p| &p.buf)
    }

    /// The framing of a pending carrier.
    #[must_use]
    pub fn framing(&self, id: CarrierId) -> Option<Framing> {
        self.pending.iter().find(|p| p.id == id).map(|p| p.framing)
    }

    /// What an inbound transform made of the carrier's framing, before its first record.
    pub fn set_framing(&mut self, id: CarrierId, framing: Framing) {
        if let Some(i) = self.find(id) {
            self.pending[i].framing = framing;
        }
    }

    /// Pairs a split-bootstrap carrier by its token; `inbound` is the half the carrier gives the
    /// local endpoint. A completed pair reserves its token until the owner calls
    /// [`Self::unpair`] with the first carrier ID after attachment cleanup.
    pub fn pair(
        &mut self,
        token: [u8; PAIRING_TOKEN_LEN],
        id: CarrierId,
        inbound: bool,
        now: Instant,
    ) -> Paired {
        self.expire_pairs(now);
        match self.pairs.entry(token) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                self.pair_expiry.insert((now, id), token);
                slot.insert(PairEntry {
                    owner: id,
                    waiting: Some((inbound, now)),
                });
                Paired::Waiting
            }
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                let entry = slot.get_mut();
                if let Some((direction, since)) = entry.waiting
                    && direction != inbound
                {
                    self.pair_expiry.remove(&(since, entry.owner));
                    entry.waiting = None;
                    Paired::Complete(entry.owner)
                } else {
                    Paired::Reject
                }
            }
        }
    }

    fn expire_pairs(&mut self, now: Instant) {
        let Some(limit) = self.config.limits.handshake_timeout else {
            return;
        };
        while let Some((&(opened, _), _)) = self.pair_expiry.first_key_value() {
            if now.saturating_duration_since(opened) < limit {
                break;
            }
            let ((_, id), token) = self
                .pair_expiry
                .pop_first()
                .expect("observed first deadline");
            if let Some(entry) = self.pairs.get_mut(&token)
                && entry.owner == id
                && entry.waiting.is_some_and(|(_, since)| since == opened)
            {
                entry.waiting = None;
            }
        }
    }

    /// Removes matching eligibility while retaining the token for the old attachment.
    pub fn withdraw_pair(&mut self, token: &[u8; PAIRING_TOKEN_LEN], id: CarrierId) {
        if let Some(entry) = self.pairs.get_mut(token)
            && entry.owner == id
            && let Some((_, since)) = entry.waiting.take()
        {
            self.pair_expiry.remove(&(since, id));
        }
    }

    /// Releases the token of this generation after attachment cleanup.
    pub fn unpair(&mut self, token: &[u8; PAIRING_TOKEN_LEN], id: CarrierId) {
        self.withdraw_pair(token, id);
        if self.pairs.get(token).is_some_and(|v| v.owner == id) {
            self.pairs.remove(token);
        }
    }
}

/// Takes one from `source`'s count, forgetting it at 0.
fn decrement(counts: &mut HashMap<u64, usize>, source: u64) {
    if let Some(n) = counts.get_mut(&source) {
        *n -= 1;
        if *n == 0 {
            counts.remove(&source);
        }
    }
}

/// The `PIPE_LANE` that begins the first record held in `buf` (byte-stream
/// framing), once it decodes: the lane, with the bytes (taken), or a
/// rejection when the record holds no valid `PIPE_LANE` first.
fn lane_record(buf: &mut Vec<u8>) -> Classified {
    let Some((size, width)) = varint::decode(buf) else {
        return Classified::NeedMore;
    };
    let body = &buf[width..];
    let have = body.len().min(usize::try_from(size).unwrap_or(usize::MAX));
    match PipeLane::decode(&body[..have]) {
        Ok((f, _)) => Classified::Lane {
            lane_key: f.lane_key,
            pipe: f.pipe_id,
            lane: f.lane,
            bytes: std::mem::take(buf),
        },
        Err(_) if (have as u64) < size => Classified::NeedMore,
        Err(_) => Classified::Reject,
    }
}

/// The `PIPE_LANE` that begins the first message of a message-framed
/// stream.
fn lane_message(message: &[u8]) -> Classified {
    match PipeLane::decode(message) {
        Ok((f, _)) => Classified::Lane {
            lane_key: f.lane_key,
            pipe: f.pipe_id,
            lane: f.lane,
            bytes: message.to_vec(),
        },
        Err(_) => Classified::Reject,
    }
}

/// The first record of a new stream of a connection that already carries a
/// pipe of the endpoint, checked for a lane without a listener: an
/// endpoint whose adapter hands such streams to its sessions directly
/// classifies them the same way. It decides within the first record; only
/// a lane is accepted.
#[derive(Debug, Clone)]
pub struct LaneProbe {
    classifier: Classifier,
    framing: Framing,
    buf: Vec<u8>,
}

impl LaneProbe {
    /// A probe for a stream with `framing`; `max_record_size` is the
    /// receiver's own limit.
    #[must_use]
    pub const fn new(max_record_size: u64, framing: Framing) -> Self {
        Self {
            classifier: Classifier::new(max_record_size, false, false).with_lanes(),
            framing,
            buf: Vec::new(),
        }
    }

    /// Bytes of a byte-stream carrier: [`Classified::NeedMore`],
    /// [`Classified::Reject`] or [`Classified::Lane`].
    pub fn data(&mut self, bytes: &[u8]) -> Classified {
        if self.framing == Framing::Records {
            return self.message(bytes);
        }
        let start = self.buf.len();
        self.buf.extend_from_slice(bytes);
        let verdict = match self.classifier.verdict() {
            Verdict::NeedMore => self.classifier.push(&self.buf[start..]),
            v => v,
        };
        match verdict {
            Verdict::NeedMore => Classified::NeedMore,
            Verdict::Accept(FirstRecord::Lane) => lane_record(&mut self.buf),
            _ => Classified::Reject,
        }
    }

    /// The first message of a message-framed carrier.
    pub fn message(&mut self, message: &[u8]) -> Classified {
        match self.classifier.message(message) {
            Verdict::Accept(FirstRecord::Lane) => lane_message(message),
            _ => Classified::Reject,
        }
    }
}

/// What the listener's admission ([`crate::ListenerConfig::admission`])
/// decided ([`ListenerStats::admission`]): counts since the listener was
/// made, each carrier that took a source slot counted once its outcome is
/// known, all 0 without an admission.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AdmissionStats {
    /// Decided with [`crate::AdmissionVerdict::Accept`]; each then counts once more as a
    /// pipe input in the other fields of [`ListenerStats`].
    pub accepted: u64,
    /// Fallback handoffs to a host, including those routed there after a peek timeout.
    pub fallback: u64,
    /// Carriers handed to the byte-stream target by [`crate::AdmissionVerdict::Takeover`],
    /// counted when the host callback begins. Without a target the stall outcome counts.
    pub takeover: u64,
    /// Stalls that began, including targetless fallback and takeover, and
    /// targetless HTTP fallbacks answered not found.
    pub stalled: u64,
    /// Decided with [`crate::AdmissionVerdict::Close`] or a verdict that is
    /// one where it was taken (an `Accept` beyond the prefix, a misplaced
    /// `More` or `Defer`), a decision that panicked, a carrier the
    /// listener's close interrupted, a message-framed carrier without a
    /// first message to decide on, an oversized first message on an ordinary
    /// carrier, or a deferred decision whose carrier ended first.
    pub closed: u64,
    /// An admission stall the listener could not carry out: its source already stalled
    /// `max_pending_per_source - 1` carriers
    /// ([`ListenerLimits::max_pending_per_source`]), the listener's stalls held half of
    /// [`ListenerLimits::max_pending`], or the listener closed meanwhile. Closed at once.
    pub stall_overflow: u64,
    /// After an upgrade deferred the decision, the first message was longer
    /// than [`crate::Admission::with_max_message`]: closed without a decision.
    pub too_large: u64,
    /// Admission that ended when its peek deadline elapsed.
    pub peek_timed_out: u64,
    /// The outer handshake (TLS, an HTTP upgrade, QUIC) failed or timed
    /// out, or writing an accepted takeover response head failed.
    /// Not counted in
    /// [`ListenerStats::setup_failures`].
    pub handshake_failed: u64,
}

/// What happened to the pipe inputs handed to a listener
#[cfg_attr(
    feature = "tokio",
    doc = " ([`crate::Listener::stats`]): counts since it was made."
)]
#[cfg_attr(
    not(feature = "tokio"),
    doc = " (`Listener::stats`): counts since it was made."
)]
///
/// The unit is the pipe input: a carrier, a lane, or the two carriers of a
/// split pipe once paired (a half never paired is an input of its own).
/// Every input whose outcome is known is counted once, in one of
/// `sessions`, `joins`, `rejected`, `refused` and `timed_out`;
/// `setup_failures` counts connections that never became an input (those
/// that ran out of time count in `timed_out`), and
/// `admission` what the listener's admission decided on carriers before
/// they became inputs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ListenerStats {
    #[cfg_attr(
        feature = "tokio",
        doc = " Sessions started: bootstraps offered to [`crate::Listener::accept`], a"
    )]
    #[cfg_attr(
        not(feature = "tokio"),
        doc = " Sessions started: bootstraps offered to `Listener::accept`, a"
    )]
    /// split bootstrap once. A later rejection leaves this count intact.
    pub sessions: u64,
    /// Joins accepted into existing sessions, and lanes accepted into
    /// their pipes.
    pub joins: u64,
    /// Connections never made a pipe input: a failed TLS handshake (also the
    /// one a join sent in early data waits for), or a failed HTTP or WebSocket
    /// upgrade
    #[cfg_attr(
        feature = "tokio",
        doc = " ([`ListenerAdapter::count_setup_failure`](crate::adapter::ListenerAdapter::count_setup_failure)). With an admission, a carrier's"
    )]
    #[cfg_attr(
        not(feature = "tokio"),
        doc = " (`ListenerAdapter::count_setup_failure`). With an admission, a carrier's"
    )]
    /// failed outer handshake counts in [`AdmissionStats::handshake_failed`]
    /// instead.
    pub setup_failures: u64,
    /// Inputs closed without a distinguishable reason: unknown,
    /// unauthenticated or replayed joins, lanes that name no pipe, or not
    /// zmux at all ([`HandleError::Rejected`]); and new carriers closed at once
    /// because every slot of [`ListenerLimits::max_pending`] was taken and none
    /// was stalled. An admission's decisions count in [`ListenerStats::admission`]
    /// only, and a stalled carrier closed to make room is not counted again.
    pub rejected: u64,
    /// Inputs refused at a limit: of the listener, its memory budget
    /// included, with an admission or without, of its source (a
    /// carrier refused its source slot, before any handshake), of the
    /// session (a join closed with `ZMUX_PIPE_RESOURCE_LIMIT`), new sessions
    #[cfg_attr(
        feature = "tokio",
        doc = " during [`crate::Listener::shutdown`], or anything after [`crate::Listener::close`]"
    )]
    #[cfg_attr(
        not(feature = "tokio"),
        doc = " during `Listener::shutdown`, or anything after `Listener::close`"
    )]
    /// ([`HandleError::Refused`]); and carriers given up after their outer
    /// handshake, such as by dropping the future that handles them.
    pub refused: u64,
    /// Carriers whose setup outlasted a bound of the listener: the outer
    /// handshake (TLS, an HTTP upgrade, QUIC; with an admission in
    /// [`AdmissionStats::handshake_failed`] instead), the carrier's or the
    /// session's handshake, the first record, a join, or the other half of a
    /// split carrier ([`HandleError::TimedOut`]).
    pub timed_out: u64,
    /// The most slots of [`ListenerLimits::max_pending`] held simultaneously
    /// over this listener's lifetime, including slots held by stalled carriers.
    pub peak_pending: u64,
    /// What the listener's admission decided.
    pub admission: AdmissionStats,
}

/// A shared failure from the host's fallback.
#[derive(Debug, Clone)]
pub struct FallbackError(pub std::sync::Arc<std::io::Error>);

impl PartialEq for FallbackError {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for FallbackError {}

/// Why a carrier was not used.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandleError {
    /// A selected session configuration conflicts with the listener.
    InvalidConfig(crate::InvalidConfig),
    /// The fallback failed. Its host error is available through `Error::source`.
    Fallback(FallbackError),
    /// Closed without a distinguishable reason: unknown, unauthenticated
    /// or replayed, a lane that names no pipe, or not zmux at all.
    Rejected,
    /// The host refused the new session, or its own code failed while it was
    /// set up. Counted as rejected.
    HostRefused(Box<RefusalError>),
    /// At a limit: of the listener for this source, of the session (a
    /// join closed with `ZMUX_PIPE_RESOURCE_LIMIT`), or the listener closed.
    Refused,
    /// A bound of the listener passed: for the carrier's or the session's
    /// handshake, the first record, a join, or the other half of a split
    /// carrier.
    TimedOut,
    /// The carrier's setup did not complete: the handshake that a join
    /// sent in carrier early data waits for failed. Counted
    /// as a setup failure ([`ListenerStats::setup_failures`]) only.
    SetupFailed,
    /// The listener closed or stalled the carrier under its admission policy. Counted in
    /// [`ListenerStats::admission`] only.
    NotAdmitted,
}

impl std::fmt::Display for HandleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidConfig(error) => return error.fmt(f),
            Self::Fallback(error) => return std::fmt::Display::fmt(&error.0, f),
            Self::HostRefused(refusal) => return refusal.fmt(f),
            Self::Rejected => "carrier rejected",
            Self::Refused => "carrier refused",
            Self::SetupFailed => "carrier setup failed",
            Self::TimedOut => "carrier timed out",
            Self::NotAdmitted => "carrier not admitted",
        })
    }
}

impl std::error::Error for HandleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidConfig(e) => Some(e),
            Self::Fallback(e) => Some(e.0.as_ref()),
            Self::HostRefused(refusal) => Some(refusal.as_ref()),
            _ => None,
        }
    }
}

/// A 16-byte session locator: `prefix`, then random bytes.
#[cfg(all(not(loom), any(feature = "tokio", feature = "blocking")))]
pub(crate) fn random_locator(prefix: &[u8]) -> Vec<u8> {
    let mut l = vec![0u8; 16];
    l[..prefix.len()].copy_from_slice(prefix);
    crate::util::fill_random_or_fallback(&mut l[prefix.len()..]);
    l
}

#[cfg(test)]
mod tests {
    use super::*;

    fn taken(e: Entered) -> (Slot, Option<Slot>) {
        match e {
            Entered::Taken { slot, evicted } => (slot, evicted),
            other => panic!("not taken: {other:?}"),
        }
    }

    #[test]
    fn orphan_pair_expiry_is_consumed() {
        let config = ListenerConfig::default();
        let limit = config.limits.handshake_timeout.unwrap();
        let mut core = ListenerCore::new(config);
        let now = Instant::now();
        core.pair_expiry
            .insert((now, CarrierId(9)), [0; PAIRING_TOKEN_LEN]);
        core.expire_pairs(now + limit);
        assert!(core.pair_expiry.is_empty());
    }

    #[test]
    fn expiry_index_contains_only_eligible_split_halves() {
        for active in [0, 1, 128] {
            let config = ListenerConfig::default();
            let limit = config.limits.handshake_timeout.unwrap();
            let mut core = ListenerCore::new(config);
            let now = Instant::now();
            for i in 0..active {
                let token = [i; PAIRING_TOKEN_LEN];
                let owner = CarrierId(u64::from(i) * 2);
                assert_eq!(core.pair(token, owner, true, now), Paired::Waiting);
                assert_eq!(
                    core.pair(token, CarrierId(owner.0 + 1), false, now),
                    Paired::Complete(owner)
                );
            }
            let token = [255; PAIRING_TOKEN_LEN];
            let owner = CarrierId(1000);
            assert_eq!(core.pair(token, owner, true, now), Paired::Waiting);
            assert_eq!(core.pair_expiry.len(), 1);
            core.expire_pairs(now + limit);
            assert!(core.pair_expiry.is_empty());
            assert_eq!(core.pairs.len(), usize::from(active) + 1);
            assert_eq!(
                core.pair(token, CarrierId(1001), false, now + limit),
                Paired::Reject
            );
            core.unpair(&token, owner);
            assert_eq!(
                core.pair(token, CarrierId(1001), false, now + limit),
                Paired::Waiting
            );
        }
    }

    #[test]
    fn an_oversized_record_limit_is_rejected() {
        let mut c = ListenerConfig::default();
        assert!(c.validate().is_ok());
        c.max_record_size = ZMUX_MAX_RECORD_SIZE + 1;
        assert!(c.validate().is_err());
        c.max_record_size = u64::MAX;
        assert!(c.validate().is_err());
    }

    #[test]
    fn per_source_limit() {
        let mut l = ListenerCore::new(ListenerConfig::default());
        let a = source_name("a");
        for _ in 0..8 {
            let (slot, _) = taken(l.enter(a));
            l.open(Some(slot), Framing::ByteStream);
        }
        assert_eq!(l.enter(a), Entered::SourceFull);
        let (slot, _) = taken(l.enter(source_name("b")));
        l.open(Some(slot), Framing::ByteStream);
        assert_eq!(l.held(a), (9, 8));
    }

    /// `set_limits` validates, round-trips, bounds the next decision without
    /// closing held carriers.
    #[test]
    fn set_limits_applies_to_what_comes_next() {
        let mut l = ListenerCore::new(ListenerConfig::default());
        let a = source_name("a");
        let (slot, _) = taken(l.enter(a));
        l.open(Some(slot), Framing::ByteStream);
        let mut lim = l.config().limits;
        assert_eq!(lim, ListenerLimits::default().resolved());
        lim.max_pending_per_source = 1;
        assert!(l.set_limits(lim).is_err());
        assert_eq!(l.config().limits, ListenerLimits::default().resolved());
        lim.max_pending_per_source = 2;
        lim.max_pending = None;
        lim.first_record_timeout = Duration::MAX;
        l.set_limits(lim).unwrap();
        assert_eq!(l.config().limits, lim);
        let (slot, _) = taken(l.enter(a));
        l.open(Some(slot), Framing::ByteStream);
        assert_eq!(l.enter(a), Entered::SourceFull);
    }

    #[test]
    fn slots_are_held_until_released() {
        let mut l = ListenerCore::new({
            let mut c = ListenerConfig::default();
            c.limits.max_pending_per_source = 2;
            c
        });
        let (a, b) = (source_name("a"), source_name("b"));
        let (s1, _) = taken(l.enter(a));
        let (s2, _) = taken(l.enter(a));
        assert_eq!(l.enter(a), Entered::SourceFull);
        // A slot its holder keeps does not end with the classification.
        let id = l.open(None, Framing::ByteStream);
        l.done(id);
        assert_eq!(l.held(a), (2, 2));
        l.release(s1);
        l.release(s1);
        assert_eq!(l.held(a), (1, 1));
        // Moved to another source, it frees its share of the first.
        assert!(l.move_slot(s2, b));
        assert_eq!(l.held(a), (1, 0));
        taken(l.enter(a));
        taken(l.enter(a));
        assert!(!l.move_slot(s2, a), "a holds its share");
    }

    /// A stalled slot moves only to a source with room for one more stall.
    #[test]
    fn a_stalled_slot_moves_within_the_stall_share() {
        let mut l = ListenerCore::new({
            let mut c = ListenerConfig::default();
            c.limits.max_pending = None;
            c.limits.max_pending_per_source = 3;
            c
        });
        let (a, b) = (source_name("a"), source_name("b"));
        let (b1, _) = taken(l.enter(b));
        let (b2, _) = taken(l.enter(b));
        assert!(l.stall(b1) && l.stall(b2));
        let (a1, _) = taken(l.enter(a));
        let (a2, _) = taken(l.enter(a));
        assert!(l.stall(a1));
        // b holds two stalls, its share: a third would be one too many.
        assert!(!l.move_slot(a1, b));
        assert_eq!(l.stalled(b), (3, 2));
        assert_eq!(l.stalled(a), (3, 1));
        // A slot that does not stall still moves.
        assert!(l.move_slot(a2, b));
        l.release(b1);
        assert!(l.move_slot(a1, b));
        assert_eq!(l.stalled(b), (2, 2));
    }

    /// The listener's bound: a stall holds at most half of it; a new carrier with every
    /// slot taken evicts the oldest stall, and is refused when none is stalled.
    #[test]
    fn the_global_bound_evicts_the_oldest_stall() {
        let mut l = ListenerCore::new({
            let mut c = ListenerConfig::default();
            c.limits.max_pending = Some(4);
            c
        });
        let slots: Vec<_> = (0..4).map(|n| taken(l.enter(n)).0).collect();
        assert_eq!(l.enter(9), Entered::Full);
        assert!(l.stall(slots[1]) && l.stall(slots[0]));
        assert!(!l.stall(slots[2]), "stalls hold at most half");
        assert_eq!(l.stalled(0), (2, 1));
        let (_, evicted) = taken(l.enter(9));
        assert_eq!(evicted, Some(slots[1]), "the stall that began first");
        assert!(!l.unstall(slots[1]), "evicted: its slot is gone");
        assert_eq!(l.stalled(0), (1, 1));
        let (_, evicted) = taken(l.enter(9));
        assert_eq!(evicted, Some(slots[0]));
        assert_eq!(l.enter(9), Entered::Full);
        assert_eq!(l.held(9), (4, 2));
    }

    /// With one slot, half of it rounded down is none: no carrier stalls,
    /// so a carrier holding the slot is never one to evict, and a new one
    /// finds the listener full.
    #[test]
    fn one_slot_stalls_nothing() {
        let mut l = ListenerCore::new({
            let mut c = ListenerConfig::default();
            c.limits.max_pending = Some(1);
            c
        });
        let (slot, _) = taken(l.enter(0));
        assert!(!l.stall(slot), "half of one slot, rounded down, is none");
        assert_eq!(l.enter(1), Entered::Full);
        l.release(slot);
        let (_, evicted) = taken(l.enter(1));
        assert_eq!(evicted, None);
    }

    /// A source stalls at most `max_pending_per_source - 1` carriers; unlimited, the
    /// listener never refuses for its own bound.
    #[test]
    fn a_source_keeps_a_slot_and_unlimited_never_fills() {
        let mut l = ListenerCore::new({
            let mut c = ListenerConfig::default();
            c.limits.max_pending = None;
            c.limits.max_pending_per_source = 3;
            c
        });
        let a: Vec<_> = (0..3).map(|_| taken(l.enter(1)).0).collect();
        assert!(l.stall(a[0]) && l.stall(a[1]));
        assert!(!l.stall(a[2]));
        assert!(l.unstall(a[0]));
        assert!(l.stall(a[2]));
        for n in 0..10_000 {
            taken(l.enter(100 + n));
        }
    }

    #[test]
    fn source_keys() {
        let c = ListenerLimits::default();
        let ip = |s: &str| c.source_key(s.parse().unwrap());
        assert_eq!(ip("2001:db8:1:2::1"), ip("2001:db8:1:2:ffff::9"));
        assert_ne!(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1"));
        assert_eq!(ip("::ffff:192.0.2.1"), ip("192.0.2.1"));
        assert_ne!(ip("::ffff:192.0.2.1"), ip("::ffff:192.0.2.2"));
        // Shorter prefixes: one /24, one /56.
        let mut c = ListenerLimits {
            source_prefix_v4: Some(24),
            source_prefix_v6: Some(56),
            ..ListenerLimits::default()
        };
        let ip = |s: &str| c.source_key(s.parse().unwrap());
        assert_eq!(ip("192.0.2.1"), ip("192.0.2.200"));
        assert_eq!(ip("::ffff:192.0.2.1"), ip("192.0.2.9"));
        assert_ne!(ip("192.0.2.1"), ip("192.0.3.1"));
        assert_eq!(ip("2001:db8:0:a1::1"), ip("2001:db8:0:a2::1"));
        assert_ne!(ip("2001:db8:0:a1::1"), ip("2001:db8:0:1a1::1"));
        // The extremes: one address, every address of a family.
        c.source_prefix_v4 = Some(0);
        c.source_prefix_v6 = Some(128);
        let ip = |s: &str| c.source_key(s.parse().unwrap());
        assert_eq!(ip("1.0.0.0"), ip("255.255.0.1"));
        assert_eq!(ip("::ffff:10.0.0.1"), ip("192.0.2.1"));
        assert_ne!(ip("2001:db8::1"), ip("2001:db8::2"));
        // Families never share.
        assert_ne!(ip("0.0.0.0"), ip("::"));
    }

    #[test]
    fn source_prefixes_are_checked() {
        let with = |v4: Option<u8>, v6: Option<u8>| {
            ListenerLimits {
                source_prefix_v4: v4,
                source_prefix_v6: v6,
                ..ListenerLimits::default()
            }
            .validate()
        };
        for (v4, v6) in [(None, None), (Some(0), Some(0)), (Some(32), Some(128))] {
            assert!(with(v4, v6).is_ok(), "{v4:?} {v6:?}");
        }
        for (v4, v6) in [(Some(33), None), (None, Some(129))] {
            assert!(with(v4, v6).is_err(), "{v4:?} {v6:?}");
        }
    }

    /// A prefix changed while slots are held: new arrivals are counted
    /// under the new prefix, and every held slot releases, stalls and
    /// unstalls under the key it took on arrival. Invalid prefixes change
    /// nothing, and the limits read back carry the defaults.
    #[test]
    fn source_prefixes_hot() {
        let limits = ListenerLimits {
            max_pending_per_source: 3,
            ..ListenerLimits::default()
        };
        let mut l = ListenerCore::new(ListenerConfig {
            limits,
            ..ListenerConfig::default()
        });
        assert_eq!(l.config().limits.source_prefix_v4, Some(32));
        assert_eq!(l.config().limits.source_prefix_v6, Some(64));
        let addr = |s: &str| -> std::net::IpAddr { s.parse().unwrap() };
        let (a, b, mapped) = (
            addr("192.0.2.1"),
            addr("192.0.2.2"),
            addr("::ffff:192.0.2.3"),
        );
        let key = |l: &ListenerCore, ip| l.config().limits.source_key(ip);
        let taken = |e: Entered| match e {
            Entered::Taken {
                slot,
                evicted: None,
            } => slot,
            _ => panic!("not taken"),
        };
        // Per address: each its own source.
        let old_a = key(&l, a);
        let s1 = taken(l.enter(old_a));
        let s2 = taken(l.enter(old_a));
        assert!(l.stall(s2));
        assert_eq!(l.held_by(key(&l, b)), 0);
        // One /24 from now on: the three addresses share a key, the held
        // slots stay under theirs.
        l.set_limits(ListenerLimits {
            source_prefix_v4: Some(24),
            ..limits
        })
        .unwrap();
        let new = key(&l, a);
        assert_ne!(new, old_a);
        assert_eq!(new, key(&l, b));
        assert_eq!(new, key(&l, mapped));
        assert_eq!(l.held_by(new), 0);
        let s3 = taken(l.enter(key(&l, b)));
        let s4 = taken(l.enter(key(&l, mapped)));
        let s5 = taken(l.enter(key(&l, a)));
        assert!(matches!(l.enter(key(&l, b)), Entered::SourceFull));
        assert_eq!((l.held_by(old_a), l.held_by(new)), (2, 3));
        assert_eq!(l.stalled_by.get(&old_a), Some(&1));
        // Old slots, the stalled one too, release under the old key, new
        // ones under the new.
        l.release(s1);
        l.release(s2);
        assert_eq!((l.held_by(old_a), l.held_by(new)), (0, 3));
        for s in [s3, s4, s5] {
            l.release(s);
        }
        assert_eq!(l.held_by(new), 0);
        assert!(l.stalled_by.is_empty() && l.by_source.is_empty());
        // 0 is one source for the whole family.
        l.set_limits(ListenerLimits {
            source_prefix_v4: Some(0),
            ..limits
        })
        .unwrap();
        assert_eq!(
            key(&l, addr("10.0.0.1")),
            key(&l, addr("::ffff:203.0.113.9"))
        );
        // Out of range: rejected, nothing changed.
        let before = l.config().limits;
        for bad in [
            ListenerLimits {
                source_prefix_v4: Some(33),
                max_pending_per_source: 5,
                ..limits
            },
            ListenerLimits {
                source_prefix_v6: Some(129),
                max_pending_per_source: 5,
                ..limits
            },
        ] {
            assert!(l.set_limits(bad).is_err());
            assert_eq!(l.config().limits, before);
        }
        // Unset again: the defaults read back.
        l.set_limits(limits).unwrap();
        assert_eq!(l.config().limits.source_prefix_v4, Some(32));
        assert_eq!(l.config().limits.source_prefix_v6, Some(64));
    }

    #[test]
    fn garbage_is_rejected() {
        let mut l = ListenerCore::new(ListenerConfig::default());
        let now = Instant::now();
        let id = l.open(None, Framing::ByteStream);
        assert_eq!(l.data(id, b"GET / HTTP/1.1\r\n", now), Classified::Reject);
    }
}
