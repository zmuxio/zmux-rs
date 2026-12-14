//! zmux: multiplexed streams and datagrams over one or many reliable byte pipes.
//!
//! zmux is a session protocol that is wire-compatible with QMux
//! (draft-ietf-quic-qmux-02): QUIC version 1 frames carried in size-prefixed
//! records over reliable byte pipes such as TCP or TLS connections. With a
//! plain QMux peer a session is a plain single-pipe QMux session. Between two
//! zmux endpoints, transport parameters negotiate multipath (many
//! unidirectional pipes with per-frame spreading, failover and reinjection),
//! resumption after all pipes are lost, and the base extensions (roles,
//! GOAWAY, stream preambles, priorities and sequenced datagrams).
//!
//! The crate is built around a sans-IO core:
//!
//! - the sans-IO core (the hidden `proto` module): the wire layer and the
//!   session state machine, without I/O or clock, which the drivers, the
//!   carrier crates and the bindings build on;
#![cfg_attr(
    feature = "tokio",
    doc = " - the crate root (feature `tokio`, on by default): [`Session`],"
)]
#![cfg_attr(
    not(feature = "tokio"),
    doc = " - the crate root (feature `tokio`, on by default): `Session`,"
)]
#![cfg_attr(
    feature = "tokio",
    doc = "   [`SendStream`] and [`RecvStream`] over a [`PipeIo`], one tokio task per"
)]
#![cfg_attr(
    not(feature = "tokio"),
    doc = "   `SendStream` and `RecvStream` over a `PipeIo`, one tokio task per"
)]
//!   session;
//! - `blocking` (feature `blocking`): the same API for threads.
//!
//! Every delivery guarantee, exactly-once in-order stream data across pipes
//! and resumptions included, ends at the peer's zmux endpoint: a completed
//! write, a finished stream or a closed session says nothing about whether
//! the peer's application read, processed or stored the data. Applications
//! that need that acknowledge at their own level, as over TCP.
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let tcp = tokio::net::TcpStream::connect("127.0.0.1:4433").await?;
//! let session = zmux::Session::connect(zmux::PipeIo::from_tcp(tcp), zmux::Config::default()).await?;
//! let (mut send, mut recv) = session.open_bi().await?;
//! send.write_all(b"hello").await?;
//! send.finish()?;
//! let reply = recv.read_to_end(1 << 20).await?;
//! # let _ = reply;
//! # Ok(())
//! # }
//! ```
//!
//! # Choosing a carrier
//!
#![cfg_attr(
    feature = "tokio",
    doc = " A session runs over any reliable, ordered byte pipe ([`PipeIo`]). The"
)]
#![cfg_attr(
    not(feature = "tokio"),
    doc = " A session runs over any reliable, ordered byte pipe (`PipeIo`). The"
)]
//! carrier crates turn common transports into pipes, each with `dial`
#![cfg_attr(
    feature = "tokio",
    doc = " (a [`PipeIo`]), `connect` (a [`Session`]) and `serve` (into a"
)]
#![cfg_attr(
    not(feature = "tokio"),
    doc = " (a `PipeIo`), `connect` (a `Session`) and `serve` (into a"
)]
#![cfg_attr(feature = "tokio", doc = " [`Listener`]):")]
#![cfg_attr(not(feature = "tokio"), doc = " `Listener`):")]
//!
//! | Carrier | Crate | Passes HTTP proxies and CDNs | Lanes | Exporter (`PipeAuth::exporter`) |
//! |---|---|---|---|---|
#![cfg_attr(
    feature = "tokio",
    doc = " | TCP | this crate ([`PipeIo::from_tcp`], [`Listener::serve`]) | no | no | no |"
)]
#![cfg_attr(
    not(feature = "tokio"),
    doc = " | TCP | this crate (`PipeIo::from_tcp`, `Listener::serve`) | no | no | no |"
)]
//! | TLS over TCP | `zmux-rustls` | no | no | yes |
//! | QUIC | `zmux-quinn` | no | yes (QUIC streams) | yes |
//! | WebSocket (`ws`, `wss`) | `zmux-websocket` | yes | no | no |
//! | HTTP/1.1, HTTP/2 | `zmux-http` | yes | HTTP/2 only, off by default | no |
//! | HTTP/3 | `zmux-h3` | yes | yes (further requests) | yes |
//! | WebTransport | `zmux-webtransport` | yes | yes | yes |
//!
//! Lanes are further streams of the same connection that carry a pipe's
//! records, so that a loss on one stalls only its own records: they help
//! over QUIC, where streams are independent, and not over a single TCP
//! byte stream. Where the carrier has no TLS exporter, authenticate
//! multipath joins with a pre-shared key ([`PipeAuth::psk`]). The
//! TLS-based carriers take the application's own rustls configuration;
//! the HTTP and WebSocket crates also run over any connection the
//! application set up itself (for example `zmux_http::serve_with` with a
//! TLS handshake as the setup step).
//!
//! # Multipath and resumption
//!
//! Both ends opt in with [`Config::multipath`] and a [`PipeAuth`]. The
#![cfg_attr(
    feature = "tokio",
    doc = " server takes every carrier through one [`Listener`], which starts new"
)]
#![cfg_attr(
    not(feature = "tokio"),
    doc = " server takes every carrier through one `Listener`, which starts new"
)]
#![cfg_attr(
    feature = "tokio",
    doc = " sessions ([`Listener::accept`]) and routes joins to existing ones; the"
)]
#![cfg_attr(
    not(feature = "tokio"),
    doc = " sessions (`Listener::accept`) and routes joins to existing ones; the"
)]
//! client makes explicit capacity changes or uses a session controller to maintain a
//! target of carrier members.
//! The session spreads frames over its pipes and fails over and reinjects
//! when one is lost; with `resume_timeout` set ([`Config`]) it also
//! survives losing all of them, resuming on the next pipe that joins in
//! time. [`SessionEvent`]s
#![cfg_attr(
    feature = "tokio",
    doc = " ([`Session::next_event`](Session#method.next_event)) report pipes joining, failing"
)]
#![cfg_attr(
    not(feature = "tokio"),
    doc = " (`Session::next_event`) report pipes joining, failing"
)]
#![cfg_attr(
    feature = "tokio",
    doc = " ([`PipeFailure`]) and changing quality; [`Session::pipe_stats`](Session#method.pipe_stats) and"
)]
#![cfg_attr(
    not(feature = "tokio"),
    doc = " ([`PipeFailure`]) and changing quality; `Session::pipe_stats` and"
)]
#![cfg_attr(feature = "tokio", doc = " [`Listener::stats`] give the counters.")]
#![cfg_attr(not(feature = "tokio"), doc = " `Listener::stats` give the counters.")]
//!
//! # Relays and nesting
//!
//! A relay accepts a stream, reads its [`Preamble`] (routing metadata in
//! application TLVs), opens the next hop's stream with it and forwards the
#![cfg_attr(
    feature = "tokio",
    doc = " two into each other with [`helpers::splice`], which forwards data only"
)]
#![cfg_attr(
    not(feature = "tokio"),
    doc = " two into each other with `helpers::splice`, which forwards data only"
)]
//! as the next hop's flow control allows and forwards resets with their
//! Reliable Size. A session can also run inside another one: a stream
#![cfg_attr(
    feature = "tokio",
    doc = " opened with [`Session::open_pipe_stream`](Session#method.open_pipe_stream) is a pipe of a"
)]
#![cfg_attr(
    not(feature = "tokio"),
    doc = " opened with `Session::open_pipe_stream` is a pipe of a"
)]
//! nested session (on the accepting side, a stream whose preamble
//! [`is a pipe carrier`](Preamble::is_pipe_carrier) becomes one with
#![cfg_attr(feature = "tokio", doc = " [`PipeIo::from_stream`]), for")]
#![cfg_attr(not(feature = "tokio"), doc = " `PipeIo::from_stream`), for")]
//! example an end-to-end session through relays that see only its
//! records.

// Unsafe code is denied (Cargo.toml) and forbidden in the sans-IO core
// (`proto`). The exceptions: the TCP carriers' socket queries and low-water
// mark (`driver/tcp.rs`), and `util::wipe`'s volatile writes, which the core
// calls to clear key material.
// Loom builds leave the drivers out (src/driver/loom.rs): their helpers go
// unused there.
#![cfg_attr(loom, allow(dead_code, unused_imports))]
#![warn(missing_debug_implementations)]
mod backoff;
pub mod carrier;
#[cfg(all(test, zmux_dev_checkout))]
#[rustfmt::skip]
mod contract_selection;
mod driver;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::handle::JoinError;
mod error;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub mod helpers;
mod lock_scope;
// The sans-IO core and the wire codecs: what the drivers, the carrier
// adapters, the secure carrier crates and the language bindings build on.
// No stable API: applications use the items the crate root re-exports.
#[doc(hidden)]
pub mod proto;
#[cfg(all(feature = "tokio", not(loom)))]
mod redirect;
pub(crate) mod util;

pub use backoff::{Backoff, DEFAULT_BACKOFF_JITTER};
pub use driver::{DialRequest, PipeDirection, StreamId};
pub use error::{ConnectError, ReadExactError, ReadToEndError};
#[cfg(all(feature = "tokio", not(loom)))]
pub use proto::admission::PrefixRejection;
pub use proto::admission::{
    Admission, AdmissionDecision, AdmissionStage, AdmissionVerdict, AdmittedValue,
    CarrierCredential, CarrierInfo, Decide, MAX_ADMISSION_MESSAGE, PEEK_TIMEOUT_DRAWN,
    STALL_MAX_DRAWN,
};
pub use proto::error::{ApplicationErrorCode, TransportErrorCode};
pub use proto::exporter::{CarrierExporter, ExportError, ExportFuture, ExportRequest, TlsState};
pub use proto::frame::{DatagramChannelKind, Dir, Priority};
pub use proto::host_events::{HostEvent, HostEvents};
pub use proto::ident::{alpn_protocols, default_alpn, next_protos};
pub use proto::limit::{DatagramLimiter, LimitError, Limiter, Permit};
#[cfg(all(feature = "tokio", not(loom)))]
pub use proto::listener::OnPipeAttached;
pub use proto::listener::{
    DEFAULT_FIRST_RECORD_TIMEOUT, DEFAULT_SOURCE_PREFIX_V4, DEFAULT_SOURCE_PREFIX_V6, HandleError,
    ListenerConfig, ListenerLimits, MAX_INSTANCE_ID_LEN, OnReject, PressureEvent, RejectAction,
    RejectError, RejectInfo,
};
pub use proto::listener::{SessionCarrier, SessionConfigAnswer, SessionConfigFn};
pub use proto::memory::{Attribution, MemoryBudget, MemorySnapshot, ReserveError, SessionMemory};
pub use proto::meter::{AppBytes, Meter};
pub use proto::params::{DEFAULT_MAX_LANES, DEFAULT_MAX_RECORD_SIZE};
pub use proto::params::{Role, TransportParameters};
#[cfg(all(feature = "tokio", not(loom)))]
pub use proto::prefix_auth::PrefixAuthVerifier;
pub use proto::prefix_auth::{
    InvalidPrefixAuth, MemoryPrefixStore, PREFIX_AUTH_BINDING_LEN, PREFIX_AUTH_EXPORTER_LABEL,
    PREFIX_AUTH_HEADER, PREFIX_TOKEN_LEN, PrefixAuth, PrefixBinding, PrefixClaim, PrefixDeadline,
    PrefixGeneration, PrefixSchedule, PrefixStore, PrefixStoreFuture, PrefixTicket, PrefixWindow,
};
pub use proto::replay::{InvalidReplayConfig, ReplayFilter, ReplayVerdict};
pub use proto::seal::SessionCrypto;
pub use proto::session::PacketError;
pub use proto::session::shaping;
pub use proto::session::{
    AccountingPolicy, AckDelivery, CandidateOutcome, CandidateResult, Cap, CapacityFloor,
    CarrierConnId, CarrierCounts, CarrierFailureEvent, CarrierFailureReport, CarrierHalfSource,
    CarrierHalfSources, CarrierKind, CarrierLoss, CarrierLossUnit, CarrierSample, CarrierSource,
    Change, Config, DEFAULT_DATAGRAM_SEND_BYTES, DEFAULT_DATAGRAM_STREAM_BYTES,
    DEFAULT_DATAGRAM_STREAM_QUEUE, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_JOIN_TIMEOUT,
    DEFAULT_KEEP_ALIVE_PERIOD, DEFAULT_LATENCY_BUDGET, DEFAULT_MAX_BACKOFF,
    DEFAULT_MAX_IDLE_TIMEOUT, DEFAULT_MEMORY_BUDGET, DEFAULT_MIN_BACKOFF, DEFAULT_OVERFLOW_DELAY,
    DEFAULT_PROBE_INTERVAL, DEFAULT_PROBE_JITTER, DEFAULT_STANDBY_PROBE, DEFAULT_SUSPECT_FLOOR,
    DatagramArrivals, DatagramCarrier, DatagramConfig, DatagramCopyPolicy, DatagramDeadline,
    DatagramDispatchStats, DatagramDrop, DatagramDrops, DatagramError, DatagramEvidenceSource,
    DatagramFeedback, DatagramLossSample, DatagramLossSourceExpired, DatagramPath,
    DatagramReplicaDegradation, DatagramSendOptions, DatagramStats, DeadTimeout, DeliveryLoad,
    DirectionEvidence, DirectionExclusion, DirectionHealth, DirectionState, EarlyData,
    EarlyDataState, EpochPolicy, GoAway, HalfTotals, HoldSource, InboundState, Inherit,
    JoinMissing, LaneStats, Liveness, LogLevel, Logger, MAX_STREAM_CREDIT, Multipath, OpenError,
    OutboundState, PipeAccounting, PipeAuth, PipeError, PipeFailure, PipeHalf, PipeHealth,
    PipeHealthChange, PipeHealthReason, PipeHealthState, PipeId, PipeLiveness, PipeOptions,
    PipeProofKind, PipeStats, PipeUpdate, Preamble, PrioritySource, QualityBand, Redial,
    RedialAttempt, RedialCause, RedialOutcome, RedialResult, Redundancy, RttSource,
    STREAM_WINDOW_FLOOR, SessionError, SessionEvent, SessionId, SessionStats, StabilityPolicy,
    State as SessionState, StreamError, StreamStats, Support, TraceRecord, Tracer, UniCredit,
    WindowIncrease,
};
pub use proto::session::{
    AllowRecordMode, AuthorizeJoin, CandidateId, CapacityLimits, CapacitySnapshot, ClockDomain,
    Directions, JoinAuthorization, JoinFirstBatch, MemberId, MemberSnapshot, MonotonicClock,
    PathPreference, RecordMode, RecordPolicy, RecordPolicyInput, SessionPolicy, SessionPolicyError,
};
pub use proto::session::{Chunk, ChunkBuffer, ChunkOwner, WeakChunk};
pub use proto::session::{InvalidConfig, check_max_record};
pub use proto::session::{
    PeerDelivery, PeerPhysicalLoss, PeerQualityStats, QualityObservation, QualitySource,
    ReceiveQuality, ReceiveQueueDelay,
};
pub use proto::{Decision, LaterFuture};

/// The QMux version this crate speaks, the only one: what
#[cfg_attr(
    feature = "tokio",
    doc = " [`Session::qmux_version`](Session#method.qmux_version) reports."
)]
#[cfg_attr(not(feature = "tokio"), doc = " `Session::qmux_version` reports.")]
pub const QMUX_VERSION: &str = proto::draft::CURRENT.name;
pub use proto::trusted::{InvalidNet, IpNet, TrustedProxies};
pub use proto::varint::VarIntBoundsExceeded;
pub use proto::{DetailKey, VarInt};

// The drivers are left out of loom builds, which check their
// synchronization units only (src/driver/loom.rs).
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::accounting::{AccountingTicket, AccountingTickets};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::activation::{
    ActivationError, ActiveCancel, ActivePoint, BeforeActive, DEFAULT_BEFORE_ACTIVE_TIMEOUT,
    InboundJoin, InboundJoinHook,
};
#[cfg(all(feature = "tokio", not(loom)))]
pub use driver::admission::{
    Fallback, MessageReader, MessageWriter, Messages, Prefixed, Takeover, TakeoverReturned,
    TakeoverStream,
};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::cache::{
    CacheOutcome, CarrierCache, CarrierCacheConfig, CarrierCacheError, CarrierCacheKey,
    CarrierCacheStats, CarrierMeasurement, CarrierMeasurementSource, CarrierObservation,
    CarrierReportSource, CarrierRetryAfter, CarrierScore, Cooldown, CooldownEvent,
    DEFAULT_CARRIER_CACHE_ENTRIES, DEFAULT_CARRIER_CACHE_IMPORT_BYTES,
    DEFAULT_CARRIER_CACHE_IMPORT_ENTRIES, RetryMetrics,
};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::capacity_change::{
    AttachmentSpec, Attempt, AttemptCause, AttemptId, AttemptReason, AttemptResult,
    AttemptSnapshot, ChangeError, ChangeRequest, ChangeResult, MemberSpec, OpenRequest, OpenStage,
    RetryAdmission,
};
#[cfg(all(feature = "tokio", not(loom)))]
pub use driver::capacity_change::{CapacityChange, CarrierOpener, ChangeAdmission, OpenedCarriers};
#[cfg(all(feature = "tokio", not(loom)))]
/// Configuration for the session controller.
pub type ControllerOptions = driver::controller::ControllerOptions<driver::tokio::Tokio>;
#[cfg(all(feature = "tokio", not(loom)))]
/// Controls sessions and candidate admission in one host domain.
pub type SessionController = driver::controller::SessionController<driver::tokio::Tokio>;
#[cfg(all(feature = "tokio", not(loom)))]
/// The current generation of control over a session.
pub type SessionControl = driver::controller::SessionControl<driver::tokio::Tokio>;
#[cfg(all(feature = "tokio", not(loom)))]
/// An asynchronous carrier candidate.
pub type Candidate = driver::choice::Candidate<driver::tokio::Tokio>;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::choice::{BootstrapError, HttpTarget};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::controller::{
    AffinityCause, AffinitySwitches, CandidateAvoidance, CandidateEligibility,
    CandidateQualification, ChoicePolicy, ControllerBlock, ControllerError, ControllerLimits,
    ControllerSnapshot, EligibilityUpdate, GroupTarget, MemberQuota, QualityMeasurement,
    QualityReference, QuotaAffinity, QuotaAffinityView, QuotaDeficit, QuotaRoles, ReplaceIntent,
    ReplacementOutcome, ReplacementReason, ReplacementState, ReturnHold, RotationPolicy,
    SessionTarget, TargetCandidate,
};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::handle::{
    DatagramReservation, PreparedRead, StreamDatagram, WriteOptions, WriteReservation, Written,
};
#[cfg(all(feature = "tokio", not(loom)))]
pub use driver::listen::{
    AdmissionStats, AdmissionVariants, Listener, ListenerStats, PipeHint, VariantStats,
};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::retry::CooldownReason;
#[cfg(all(feature = "tokio", not(loom)))]
pub use driver::tokio::{
    Dial, Pipe, PipeIo, RecvStream, SendStream, Session, StreamHandle, TryRead,
};
#[cfg(all(feature = "tokio", not(loom)))]
pub use driver::transform::{InboundTransform, PipeStream};

/// The scheduler of stream data over a session's pipes: the built-in
/// policies and the interface of a custom one ([`sched::Pick`]), set with
/// [`Config::scheduler`](Config#structfield.scheduler) or
/// `Session::set_scheduler`.
pub mod sched {
    pub use crate::proto::session::{
        FrameInfo, Pick, PickAnswer, PickRequest, PipeSnapshot, Scheduler,
    };
}

/// What only the authors of carrier adapters and of their own accept loops
/// use: the adapter views of a listener and a session
/// ([`Listener::adapter`], `Session::adapter`), carrier admission at an
/// entrance, the identity, lanes and datagram channel of a multi-stream
/// carrier connection, and the memory charge of a connection held for a
/// listener's sessions. Applications that only use carriers need none of
/// it. The [`PipeIo`] methods for carrier authors are `from_chunk_halves`,
/// `with_carrier_conn`, `with_lane_opener`, `with_lanes`,
/// `with_connection_memory`, `with_tcp_socket`, `with_unsent`,
/// `with_low_water`, `with_partial_reads`, `with_exporter`, `with_abort`,
/// `with_datagram_channel` and `with_protocol`.
#[cfg(all(feature = "tokio", not(loom)))]
pub mod adapter {
    pub use crate::Chunk;
    pub use crate::proto::frame::channel::Prefix as DatagramChannelPrefix;

    pub use crate::driver::admission::{AdmitIo, ConnectionValue, proxied_source};
    pub use crate::driver::channel::{
        ChannelDemux, ChannelReceiver, ChannelRegistration, DatagramChannel,
    };
    #[doc(hidden)]
    pub use crate::driver::lanes::{CarrierConnId, Lane, handle_lane};
    pub use crate::driver::listen::{
        Admit, Admitted, Entry, JoinPrefix, ListenerAdapter, MemoryCharge, Presenter, ResponseHead,
        SetupCancellation, SetupGuard,
    };
    #[doc(hidden)]
    pub use crate::driver::listen::{RequestFallback, TrackRequestFallback};
    #[doc(hidden)]
    pub use crate::driver::setup_read::{ReadProbe, SetupRead};
    pub use crate::driver::tokio::{
        ChunkBuf, ChunkWrite, DRAIN_LIMIT, SessionAdapter, spawn_drain, within,
    };
    pub use crate::driver::{empty_message, handshake_deadline, message_too_large, wait_deadline};
    pub use crate::proto::exporter::{CarrierExporter, RESERVED_EXPORTER_PREFIX};
    pub use crate::proto::ident::{FirstBytes, MAX_FIRST_BYTES, classify_first_bytes};
    pub use crate::proto::oob::{PAIR_HEADER, PAIRING_TOKEN_LEN};
    pub use crate::proto::record::Framing;
    pub use crate::proto::trusted::{forwarded_early_data, visit_fields};
    // Primitives zmux's own adapters share; hidden and outside the stable
    // API: they may change or go in any release.
    #[doc(hidden)]
    pub async fn while_open<T>(stop: impl Future, work: impl Future<Output = T>) -> Option<T> {
        crate::driver::setup::while_open(stop, work).await
    }

    #[doc(hidden)]
    pub async fn host_future<F: Future>(call: impl FnOnce() -> F) -> Option<F::Output> {
        crate::proto::decision::host_future(call).await
    }

    #[doc(hidden)]
    pub use crate::util::{HmacSha256, random_u64};

    /// The default bound of an adapter's dial, from its connect to the
    /// carrier being ready (the HTTP response head, the WebSocket upgrade,
    /// the TLS handshake): the one default the adapters share.
    pub const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    /// Following the redirects of an HTTP carrier's request: the rules the
    /// HTTP and WebSocket adapters share.
    pub mod redirect {
        pub use crate::redirect::{
            DEFAULT_MAX_REDIRECTS, RedirectError, check, is_redirect, same_origin,
        };
    }
}

/// Resource accounting for leak tests (feature `test-hooks`; never enable
/// it in production builds).
#[cfg(all(
    feature = "test-hooks",
    any(feature = "tokio", feature = "blocking"),
    not(loom)
))]
#[doc(hidden)]
pub mod test_hooks {
    pub use crate::driver::resources::{Resources, Tables, resources, take_write_call_bytes};

    #[cfg(feature = "tokio")]
    pub use crate::driver::controller::{DomainView as ControllerDomainView, PermitProbe};

    #[cfg(feature = "tokio")]
    pub use crate::driver::events::HealthObserver;

    #[cfg(feature = "tokio")]
    pub use crate::driver::tokio::{
        driver_work, hold_join_feedback, hold_member_rtt, idle_layout, inbound_silence_deadline,
        peer_join_claimed, prove_replacement_stability, publish_session_baseline_rtt,
        stale_session_wake, transport_failure, update_session_rtt,
    };

    #[cfg(feature = "tokio")]
    pub use crate::driver::capacity_change::controller_attempt;
    #[cfg(feature = "tokio")]
    pub use crate::driver::tokio::JoinFeedbackHold;

    /// Seeds a pending recovery cadence for the scripted candidate.
    #[cfg(feature = "tokio")]
    pub fn advance_recovery(cache: &crate::CarrierCache, key: &str, kind: crate::CarrierKind) {
        cache.fixture_advance_recovery(key, kind);
    }

    /// Candidate order used for opening a connection.
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn controller_ranking(controller: &crate::SessionController) -> Vec<crate::CandidateId> {
        controller.fixture_ranking()
    }
    #[cfg(feature = "tokio")]
    pub use crate::proto::session::DriverWork;

    /// The stagger between starts within a controller's directional race.
    #[cfg(feature = "tokio")]
    pub const CONTROLLER_RACE_STAGGER: std::time::Duration =
        crate::driver::controller::CONTROLLER_STAGGER;

    /// A new owner entry in the controller's domain queue that takes
    /// permits like the controller's own work.
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn controller_permits(controller: &crate::SessionController) -> PermitProbe {
        controller.fixture_permits()
    }

    /// The controller domain's resolved limits, queue length and charged permits.
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn controller_domain(controller: &crate::SessionController) -> ControllerDomainView {
        controller.fixture_domain()
    }

    #[cfg(feature = "tokio")]
    pub use crate::driver::controller::FixtureHold;

    /// Holds the controller's next takeover after its provisional domain
    /// admission and before its commit; the call blocks its thread there
    /// until the returned hold is released.
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn hold_takeover(controller: &crate::SessionController) -> std::sync::Arc<FixtureHold> {
        controller.fixture_hold_takeover()
    }

    /// Holds (`true`) or releases every grant of the controller's domain.
    #[cfg(feature = "tokio")]
    pub fn hold_controller_grants(controller: &crate::SessionController, held: bool) {
        controller.fixture_hold_grants(held);
    }

    /// The session owner's current controller binding: generation and target revision.
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn controller_binding(session: &crate::Session) -> Option<(u64, u64)> {
        session.fixture_controller_binding()
    }

    /// Recovery demands pinning one cache key.
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn recovery_demands(
        cache: &crate::CarrierCache,
        key: &str,
        kind: crate::CarrierKind,
        variant: &str,
    ) -> usize {
        cache.fixture_recovery_demands(key, kind, variant)
    }

    /// Subscribes to completed session owner turns, including dropped datagrams.
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn session_revisions(session: &crate::Session) -> tokio::sync::watch::Receiver<()> {
        session.revisions()
    }

    /// Sets the borrow slot limit before the first read lease on a fixture session.
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn limit_read_leases(session: &crate::Session, slots: usize) -> bool {
        session.test_read_loan_slots(slots)
    }

    /// Schedules an owned receive root with a controlled expiry for splice fixtures.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub fn splice_receive_datagram(
        session: &crate::Session,
        stream: u64,
        context: u64,
        data: crate::Chunk,
        expires: Option<std::time::Instant>,
    ) -> bool {
        session.fixture_splice_receive_datagram(stream, context, data, expires)
    }

    /// Observes the receive queue, its root capacity, expiry, and the roots
    /// a splice took, for splice fixtures.
    #[cfg(all(feature = "tokio", not(loom)))]
    #[must_use]
    pub fn splice_receive_state(
        session: &crate::Session,
        stream: u64,
    ) -> Option<crate::proto::session::SpliceReceiveState> {
        session.fixture_splice_receive_state(stream)
    }

    /// Subscribes to committed listener counts.
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn listener_revisions(listener: &crate::Listener) -> tokio::sync::watch::Receiver<()> {
        listener.revisions()
    }

    /// Reads the queued packet count and next sequence at a fixture barrier.
    #[must_use]
    pub fn datagram_send_state(core: &crate::proto::session::SessionCore) -> (usize, u64) {
        crate::proto::session::datagram_send_state(core)
    }

    /// Accounts original bytes for a fixture with an existing replica budget.
    pub fn datagram_replica_credit(core: &mut crate::proto::session::SessionCore, bytes: u64) {
        crate::proto::session::datagram_replica_credit(core, bytes);
    }

    /// Reads the copy budget's admission window at the core's current time:
    /// the original and charged extra payload bytes that count, and the room
    /// for the next extra.
    #[must_use]
    pub fn datagram_replica_balance(core: &crate::proto::session::SessionCore) -> (u64, u64, u64) {
        core.replica_balance()
    }

    /// Feeds a peer `DATAGRAM_ACK` to the core's datagram timing owner at
    /// `now`, as its receipt in a record does.
    pub fn deliver_datagram_ack(
        core: &mut crate::proto::session::SessionCore,
        ack: crate::proto::frame::DatagramAck<'_>,
        now: std::time::Instant,
    ) {
        crate::proto::session::deliver_datagram_ack(core, ack, now);
    }

    /// Injects accepted path samples into the production estimators.
    pub fn sample_scheduler_path(
        core: &mut crate::proto::session::SessionCore,
        pipe: crate::PipeId,
        rtt: Option<std::time::Duration>,
        rate: Option<u64>,
    ) {
        core.sample_fixture_path(pipe, rtt, rate);
    }

    /// Reads the scheduler's effective weights for the fixture's active tier.
    #[must_use]
    pub fn scheduler_rate_weights(
        core: &crate::proto::session::SessionCore,
        key: crate::proto::session::StreamKey,
    ) -> Vec<(crate::PipeId, f64)> {
        core.fixture_rate_weights(key)
    }

    /// Outbound-stall replay probes on a detached core: the scripted path
    /// estimates, probe requests, ACK positions and the readings a replay
    /// asserts, each applied through the owner that handles the real input.
    pub mod replay {
        use std::time::{Duration, Instant};

        use crate::PipeId;
        use crate::proto::session::{SessionCore, StreamKey};

        /// Pins the pipe's SRTT and RTTVAR, its ETA and the deviation of its
        /// confirmation allowance (`None` keeps the previous one, else RTTVAR).
        pub fn set_estimates(
            core: &mut SessionCore,
            pipe: PipeId,
            (srtt, rttvar, eta): (Duration, Duration, Duration),
            deviation: Option<Duration>,
        ) {
            core.fixture_replay_estimates(pipe, srtt, rttvar, eta, deviation);
        }

        /// Owes a `PIPE_PING` on the pipe from `now`.
        pub fn want_ping(core: &mut SessionCore, pipe: PipeId, now: Instant) {
            core.fixture_want_ping(pipe, now);
        }

        /// Withdraws an owed probation probe; one that suspicion asked
        /// for stays (the replay suppresses periodic probes).
        pub fn drop_probation_ping(core: &mut SessionCore, pipe: PipeId) {
            core.fixture_drop_probation_ping(pipe);
        }

        /// Runs `hand_off` outside the `PIPE_PING` limits: a scripted
        /// control record neither waits for nor spends the probe slots.
        pub fn outside_ping_limits<T>(
            core: &mut SessionCore,
            hand_off: impl FnOnce(&mut SessionCore) -> T,
        ) -> T {
            core.fixture_outside_ping_limits(hand_off)
        }

        /// The outbound position handed to the carrier.
        #[must_use]
        pub fn sent(core: &SessionCore, pipe: PipeId) -> Option<u64> {
            core.fixture_sent(pipe)
        }

        /// Applies a lane-0 `PIPE_ACK` of `pos` that arrived on `pipe`.
        pub fn ack(core: &mut SessionCore, pipe: PipeId, pos: u64, now: Instant) {
            core.fixture_ack(pipe, pos, now);
        }

        /// The latest copy of a stream's data: its pipe, the stream range and
        /// the pipe position at its end.
        #[must_use]
        pub fn last_copy(core: &SessionCore, key: StreamKey) -> Option<(PipeId, u64, u64, u64)> {
            core.fixture_last_copy(key)
        }

        /// Whether the pipe holds current delivery evidence at `now`.
        #[must_use]
        pub fn delivery_fresh(core: &SessionCore, pipe: PipeId, now: Instant) -> bool {
            core.fixture_delivery_fresh(pipe, now)
        }

        /// The peer's maximum ACK delay as the stall detector applies it.
        #[must_use]
        pub fn peer_max_ack_delay(core: &SessionCore) -> Duration {
            core.fixture_peer_max_ack_delay()
        }

        /// The encoded preamble ahead of a stream's application bytes.
        #[must_use]
        pub fn preamble_len(core: &SessionCore, key: StreamKey) -> usize {
            core.fixture_preamble_len(key)
        }

        /// Moves the session clock to `now` without running its deadlines.
        pub fn tick(core: &mut SessionCore, now: Instant) {
            core.fixture_tick(now);
        }
    }

    /// Uses the supplied sample for a synchronous retry observation.
    #[cfg(feature = "tokio")]
    pub fn with_backoff_jitter<T>(sample: f64, observe: impl FnOnce() -> T) -> (T, u64) {
        crate::backoff::with_fixture_sample(sample, observe)
    }

    /// Builds one cache observation from a committed carrier failure.
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn carrier_failure_observation(
        at: std::time::Instant,
        report: crate::CarrierFailureReport,
    ) -> crate::CarrierObservation {
        let retry_at = report.retry_after.and_then(|delay| at.checked_add(delay));
        crate::CarrierObservation {
            at: Some(at),
            physical_failure: Some(std::sync::Arc::new(crate::CarrierFailureEvent {
                report,
                at,
                retry_at,
            })),
            ..crate::CarrierObservation::default()
        }
    }

    #[cfg(feature = "tokio")]
    pub use crate::driver::accounting::probe::AccountingProbe;

    #[cfg(feature = "tokio")]
    pub use crate::driver::carrier_stats::probe::CarrierSampleProbe;

    /// Reads the same reliable setup cut from a directly driven core.
    #[must_use]
    pub fn core_reliable_setup_end(
        core: &crate::proto::session::SessionCore,
        pipes: &[crate::PipeId],
    ) -> Option<Vec<u64>> {
        core.reliable_setup_end(pipes)
    }

    /// The carrier contract every adapter's carriers keep, as a suite an
    /// adapter runs on pairs of its carriers (tokio driver).
    #[cfg(feature = "tokio")]
    pub use crate::driver::conformance::{
        pattern_byte as carrier_conformance_byte, run as carrier_conformance,
    };

    /// A byte-stream carrier's halves as Sealed records (tokio driver).
    #[cfg(feature = "tokio")]
    pub use crate::driver::sealed::{
        SealedReadHalf, SealedWriteHalf, sealed_halves as tokio_sealed_halves,
    };

    /// A byte-stream carrier's halves as Sealed records (std driver).
    #[cfg(feature = "blocking")]
    pub use crate::driver::blocking::sealed_halves as blocking_sealed_halves;

    /// The packet stream's capsule decoder run over a byte string, for the fuzz
    /// targets.
    #[cfg(feature = "tokio")]
    pub use crate::proto::capsule::{CapsuleRun, decode_run as decode_capsules};

    /// Incremental live heap of an idle attachment, worker registration and split adoption.
    #[cfg(feature = "tokio")]
    pub fn attachment_footprint(sample: impl Fn() -> i64) -> [i64; 3] {
        crate::driver::attachment_footprint(sample)
    }

    #[cfg(feature = "tokio")]
    pub use crate::driver::tokio::{
        abort_all_pipes, expire_blocked_datagram, fire_session_timers, fixture_pipe_writability,
        inject_stall_evidence, measure_session_polls, record_ack_delivery, reliable_setup_end,
        seed_datagram_sequence, tap_datagram_channel,
    };

    /// Pipe observations without triggering a carrier refresh.
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn pipe_signals(session: &crate::Session) -> Vec<crate::PipeStats> {
        session.pipe_signals()
    }

    /// Backing capacity in the process-wide idle receive pool.
    #[must_use]
    pub fn read_pool_idle_bytes() -> usize {
        crate::proto::receive::idle_bytes()
    }

    /// The process-wide receive allocator: the idle backing it retains at
    /// most, the read block of an idle byte-stream reader, and its size
    /// classes in ascending order.
    #[must_use]
    pub fn receive_allocator() -> (usize, usize, Vec<usize>) {
        let (idle_limit, classes) = crate::proto::receive::allocator();
        (idle_limit, crate::driver::IDLE_READ, classes)
    }

    /// Sets a fixture core's read-lease budget (loaned root bytes and live
    /// lease slots) before its first lease.
    #[must_use]
    pub fn limit_core_read_leases(
        core: &mut crate::proto::session::SessionCore,
        bytes: usize,
        slots: usize,
    ) -> bool {
        core.test_read_loan_limits(bytes, slots)
    }

    /// A core's read-lease limits and what its live leases hold: (root
    /// bytes, slots) each.
    #[must_use]
    pub fn core_read_leases(
        core: &crate::proto::session::SessionCore,
    ) -> ((usize, usize), (usize, usize)) {
        core.read_loan_state()
    }

    /// How often an outbound pipe of `session` became suspect, a DRAINING
    /// one included, whose public state stays DRAINING and so reports no
    /// `PipeSuspect` (tokio driver).
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn suspects(session: &crate::Session) -> u64 {
        session.suspects()
    }

    /// The Lane Keys in the process's lane routing table (tokio driver).
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn lane_keys() -> Vec<[u8; 16]> {
        crate::driver::lanes::registered()
    }
}

/// The std driver: the API of the crate root without `async`. Streams
/// implement `std::io::Read` and `Write`.
///
/// The handles are the crate root's with the std driver: the same types,
/// errors and non-waiting methods; the calls that wait block the calling
/// thread instead of returning a future. Where a tokio future is bounded by
/// its caller (`tokio::time::timeout`, or dropping it), a blocking wait
/// `x()` has a bounded form `x_timeout(d)` (`closed_timeout`,
/// `accept_bi_timeout`, `joined_timeout`, ...), and a stream's
/// `set_read_timeout`/`set_write_timeout` bound each of its calls that
/// waits, as a `TcpStream`'s do.
///
/// A blocking call that may wait returns its operation's error inside a
/// [`blocking::WaitError`]: [`WaitError::Failed`](blocking::WaitError::Failed)
/// with the error the tokio driver's future returns,
/// [`WaitError::TimedOut`](blocking::WaitError::TimedOut) when its bound
/// expired, and [`WaitError::OnDriverThread`](blocking::WaitError::OnDriverThread)
/// when it was made on a thread that drives sessions: inside a tokio
/// runtime (`spawn_blocking` included), or on a session's own threads, for
/// example inside a carrier's `Read` or `Write` or an abort closure. A
/// refused call fails at once and changes nothing. Calls that never wait,
/// and waits with a zero timeout, work on any thread.
///
/// # Scale
///
/// The std driver runs on threads: two for each pipe of a session (one
/// reads its carrier, one writes it), one more for a session whose
/// configuration has a tracer or an `allow_connection_window_increase`
/// hook, and one thread of the process for the timers of every session.
/// A session therefore costs at least two threads, and a multipath session
/// two for each of its pipes. It is for programs with a few sessions (a
/// client, a tool, a relay of a handful of peers); a server with thousands
/// of sessions uses the tokio driver, where a session is a task.
///
/// What only the tokio driver has, and why:
///
/// | | tokio | std | why not in the std driver |
/// |---|---|---|---|
/// | sessions, streams, datagrams, pipes, events, tracer, close and abort | yes | yes | |
/// | `resolve_duplicate` | yes | yes | |
/// | carrier early data (`PipeIo::with_early_data`, QUIC 0-RTT) | yes | no | only the QUIC and TLS adapters, all async, produce it |
/// | `Listener`: sessions, joins, resumption, `adapter().count_setup_failure()` | yes | yes | |
/// | `Listener`: split carriers, lanes, admission (`Fallback`, `Takeover`), memory budget | yes | no | they serve the HTTP and QUIC adapters, all async |
/// | `SessionController`, `CarrierCache` | yes | yes | shares candidate choices and retry admission across sessions |
/// | streams as pipes (`open_pipe_stream`, `PipeIo::from_stream`) | yes | no | a nested session's pipe threads would block on the outer stream, which a thread that drives sessions may not do |
/// | lanes, `handle_lane` | yes | no | only multi-stream carriers (QUIC, HTTP/2 and 3) have lanes, all async |
/// | `helpers::splice` | yes | no | relays streams using async I/O |
/// | adapter crates (TLS, QUIC, WebSocket, HTTP) | yes | no | they build on tokio-based libraries |
///
/// ```no_run
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// use zmux::blocking::{PipeIo, Session};
///
/// let tcp = std::net::TcpStream::connect("127.0.0.1:4433")?;
/// let session = Session::connect(PipeIo::from_tcp(tcp), zmux::Config::default())?;
/// let (mut send, mut recv) = session.open_bi()?;
/// send.write_all(b"hello")?;
/// send.finish()?;
/// let reply = recv.read_to_end(1 << 20)?;
/// # let _ = reply;
/// # Ok(())
/// # }
/// ```
#[cfg(all(feature = "blocking", not(loom)))]
pub mod blocking {
    pub use crate::driver::blocking::{
        Candidate, CapacityChange, CarrierOpener, ChangeAdmission, ControllerOptions, Dial,
        HandshakeWait, OpenedCarriers, Pipe, PipeIo, RecordRead, RecvStream, SendStream, Session,
        SessionControl, SessionController, WaitError, Watchdog,
    };
    pub use crate::driver::blocking_listen::{InboundTransform, Listener, PipeHint, Presenter};
    pub use crate::proto::listener::{HandleError, ListenerStats};

    /// What only the authors of their own accept loops and carriers use,
    /// as `zmux::adapter` has it for the tokio driver.
    pub mod adapter {
        pub use crate::driver::blocking::SessionAdapter;
        pub use crate::driver::blocking_listen::ListenerAdapter;
        pub use crate::driver::empty_message;
    }

    /// The helpers of the std driver, as `zmux::helpers` has them for the
    /// tokio one.
    pub mod helpers {
        pub use crate::driver::blocking::{DuplicateOptions, Resolved, resolve_duplicate};
        pub use crate::helpers::{DuplicateError, DuplicateRule};
    }
}

/// The README's examples, compiled as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

#[cfg(all(test, any(feature = "tokio", feature = "blocking"), not(loom)))]
#[path = "../tests/common/clock.rs"]
mod test_clock;
