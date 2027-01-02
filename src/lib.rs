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
//! Use [`Session`], [`SendStream`] and [`RecvStream`] with the default
//! Tokio driver, or `zmux::blocking` for the thread-based driver.
//!
//! Every delivery guarantee, exactly-once in-order stream data across pipes
//! and resumptions included, ends at the peer's zmux endpoint: a completed
//! write, a finished stream or a closed session says nothing about whether
//! the peer's application read, processed or stored the data. Applications
//! that need that acknowledge at their own level, as over TCP.
//!
//! ```no_run
//! # #[cfg(feature = "tokio")]
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let pipe = zmux::tcp::dial("127.0.0.1:4433", Default::default()).await?;
//! let session = zmux::Session::start(pipe, zmux::Role::Client, zmux::Config::default()).await?;
//! let (mut send, mut recv) = session.open_bi(None).await?;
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
//! A session runs over any reliable, ordered byte pipe ([`PipeIo`]). The
//! carrier crates acquire pipes with `dial`. Pass the pipe, role and
//! configuration to [`Session::start`](Session#method.start). Servers can use `serve` to hand
//! incoming carriers to a [`Listener`].
//!
//! | Carrier | Crate | Passes HTTP proxies and CDNs | Lanes | TLS exporter |
//! |---|---|---|---|---|
//! | TCP | this crate ([`PipeIo::from_tcp`], [`Listener::serve`]) | no | no | no |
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
//! multipath joins with a pre-shared key (`config.multipath.pipe_auth.psk`). The
//! TLS-based carriers take the application's own rustls configuration.
//! The HTTP and WebSocket crates also run over any connection the
//! application set up itself (for example `zmux_http::serve_with` with a
//! TLS handshake as the setup step).
//!
//! # Multipath and resumption
//!
//! Configure [`PipeAuth`] on both ends in `config.multipath.pipe_auth`. The
//! server takes every carrier through one [`Listener`], which starts new
//! sessions ([`Listener::accept`]) and routes joins to existing ones; the
//! client makes explicit capacity changes or uses a session controller to maintain a
//! target of carrier members.
//! The session spreads frames over its pipes and fails over and reinjects
//! when one is lost; with `config.multipath.resume_timeout` set it also
//! survives losing all of them, resuming on the next pipe that joins in
//! time. [`SessionEvent`]s
//! ([`Session::next_event`](Session#method.next_event)) report pipes joining, failing
//! ([`PipeFailure`], with the carrier's own error as its source) and changing quality.
//!
//! # Watching a session
//!
//! [`Session::snapshot`](Session#method.snapshot) returns the state of the session, its members,
//! its pipes and the connections under them, all of one moment. It takes one
//! short lock and starts no measurement. What is measured is a [`Reading`]: it
//! has a value only while the value is current, and says when it was taken.
//! To follow a session, take the change signal before the snapshot:
//!
//! ```no_run
//! # #[cfg(feature = "tokio")]
//! # async fn follow(session: &zmux::Session) {
//! let mut now = session.snapshot();
//! while now.session.ended_at.is_none() {
//!     let changed = session.membership().changed();
//!     session.snapshot_into(&mut now);
//!     for pipe in &now.pipes {
//!         println!("{:?}: round trip {}, {:?}", pipe.pipe, pipe.rtt.smoothed, pipe.health.send.state);
//!     }
//!     changed.await;
//! }
//! # }
//! ```
//!
//! The signal tells of members, pipes and limits, not of new measurements: read
//! those as often as they are shown, or wait for
//! [`SessionEvent::PipeQualityChanged`]. `stats` and `diagnostics` of a
//! session, a pipe or a stream give one part; [`Listener::stats`] those of a
//! listener.
//!
//! # Relays and nesting
//!
//! A relay accepts a stream, reads its [`Preamble`] (routing metadata in
//! application TLVs), opens the next hop's stream with it and forwards the
//! two into each other with [`helpers::splice`], which forwards data only
//! as the next hop's flow control allows and forwards resets with their
//! Reliable Size. A session can also run inside another one: a stream
//! opened with [`Session::open_pipe_stream`](Session#method.open_pipe_stream) is a pipe of a
//! nested session (on the accepting side, a stream whose preamble
//! [`is a pipe carrier`](Preamble::is_pipe_carrier) becomes one with
//! [`stream_pipe`]), for
//! example an end-to-end session through relays that see only its
//! records.

#![cfg_attr(not(feature = "tokio"), allow(rustdoc::broken_intra_doc_links))]
// Unsafe code is denied (Cargo.toml) and forbidden in the sans-IO core
// (`proto`). The exceptions: the TCP carriers' socket queries and low-water
// mark (`driver/tcp.rs`), and `util::wipe`'s volatile writes, which the core
// calls to clear key material.
// Loom builds leave the drivers out (src/driver/loom.rs): their helpers go
// unused there.
#![cfg_attr(loom, allow(dead_code, unused_imports))]
#![warn(missing_debug_implementations)]
mod atomic;
mod backoff;
pub mod carrier;
#[cfg(all(test, zmux_dev_checkout, any(feature = "tokio", feature = "blocking"), not(loom)))]
#[rustfmt::skip]
mod contract_selection;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
mod dial;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use dial::TcpSetup;
mod driver;

mod error;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub mod helpers;
mod lock_scope;
// Only the selected cross-crate interfaces in __private are reachable outside zmux.
#[doc(hidden)]
mod proto;
#[cfg(all(feature = "tokio", not(loom)))]
mod redirect;
pub(crate) mod util;

#[cfg(all(test, feature = "blocking", not(loom)))]
#[path = "../tests/common/clock.rs"]
mod test_clock;

/// Implementation details shared by adapters, bindings and conformance tools.
/// No stability guarantees. Items here can change or disappear in any release.
#[doc(hidden)]
pub mod __private;

pub use backoff::{Backoff, DEFAULT_BACKOFF_JITTER};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::DialRequest;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::handle::JoinError;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::snapshot::SessionSnapshot;
pub use driver::{PipeDirection, StreamId};
pub use error::{ConnectError, ReadExactError, ReadToEndError};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use proto::admission::PrefixRejection;
pub use proto::admission::{
    Admission, AdmissionDecision, AdmissionStage, AdmissionVerdict, AdmittedValue,
    CarrierCredential, CarrierInfo, Decide, MAX_ADMISSION_MESSAGE, PEEK_TIMEOUT_DRAWN,
    STALL_MAX_DRAWN,
};
pub use proto::error::{ApplicationErrorCode, TransportErrorCode};
pub use proto::exporter::{ExportError, TlsState};
pub use proto::frame::{DatagramChannelKind, Dir, Priority};
pub use proto::host_events::{DEFAULT_TRACER_BACKLOG, HostEvent, HostEvents};
pub use proto::ident::{alpn_protocols, default_alpn, next_protos};
pub use proto::limit::{DatagramLimiter, LimitError, Limiter, Permit};
#[cfg(all(feature = "tokio", not(loom)))]
pub use proto::listener::OnPipeAttached;
pub use proto::listener::{
    AbandonFn, CarrierIdentity, ConfigAnswer, OfferConfigFn, OfferRequest, RefusalError,
    SecureLayer, SessionConfigFn, SessionRequest,
};
pub use proto::listener::{
    AdmissionStats, DEFAULT_FIRST_RECORD_TIMEOUT, DEFAULT_SOURCE_PREFIX_V4,
    DEFAULT_SOURCE_PREFIX_V6, HandleError, ListenerConfig, ListenerLimits, ListenerStats,
    MAX_INSTANCE_ID_LEN, OnReject, PressureEvent, RejectAction, RejectError, RejectInfo,
};
pub use proto::memory::{Attribution, MemoryBudget, MemorySnapshot, ReserveError, SessionMemory};
pub use proto::meter::{AppBytes, Meter};
pub use proto::params::{DEFAULT_MAX_LANES, DEFAULT_MAX_RECORD_SIZE};
pub use proto::params::{Role, TransportParameters};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use proto::prefix_auth::PrefixAuthVerifier;
pub use proto::prefix_auth::{
    InvalidPrefixAuth, MemoryPrefixStore, PREFIX_AUTH_BINDING_LEN, PREFIX_AUTH_EXPORTER_LABEL,
    PREFIX_AUTH_HEADER, PREFIX_TOKEN_LEN, PrefixAuth, PrefixBinding, PrefixClaim, PrefixDeadline,
    PrefixGeneration, PrefixSchedule, PrefixStore, PrefixStoreFuture, PrefixTicket, PrefixWindow,
};
pub use proto::replay::{InvalidReplayConfig, ReplayFilter, ReplayVerdict};
pub use proto::seal::SessionCrypto;
pub use proto::session::Chunk;
pub use proto::session::InvalidConfig;
pub use proto::session::PacketError;
pub use proto::session::shaping;
pub use proto::session::{
    AccountingPolicy, CandidateOutcome, CandidateResult, Cap, CapacityFloor, CapsuleDetails,
    CarrierConnId, CarrierCounters, CarrierError, CarrierFailureEvent, CarrierKind, CarrierRoute,
    CarrierSample, CarrierSource, Change, Config, DEFAULT_DATAGRAM_SEND_BYTES,
    DEFAULT_DATAGRAM_STREAM_BYTES, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_JOIN_TIMEOUT,
    DEFAULT_KEEP_ALIVE_PERIOD, DEFAULT_LATENCY_BUDGET, DEFAULT_MAX_BACKOFF,
    DEFAULT_MAX_IDLE_TIMEOUT, DEFAULT_MAX_PREAMBLE, DEFAULT_MEMORY_BUDGET, DEFAULT_MIN_BACKOFF,
    DEFAULT_OVERFLOW_DELAY, DEFAULT_PROBE_JITTER, DEFAULT_STANDBY_PROBE, DEFAULT_SUSPECT_FLOOR,
    DatagramCarrier, DatagramConfig, DatagramCopyPolicy, DatagramDeadline, DatagramDetails,
    DatagramDispatchStats, DatagramDrop, DatagramDrops, DatagramError, DatagramFeedback,
    DatagramLossSample, DatagramLossSourceExpired, DatagramPath, DatagramReplicaDegradation,
    DatagramSendOptions, DeadTimeout, DirectionExclusion, DirectionHealth, DirectionState,
    DrainError, DrainOutcome, EarlyData, EarlyDataState, EpochPolicy, GoAway, HalfTotals,
    HoldSource, HooksConfig, InboundState, Inherit, JoinDetails, JoinMissing, JoinSecret,
    LaneState, Liveness, LogLevel, Logger, Loss, LossUnit, MAX_JOIN_TIMEOUT, MAX_PREAMBLE,
    MAX_STREAM_CREDIT, Multipath, MultipathConfig, OpenError, OutboundState, PeerRequest,
    PipeAccounting, PipeAuth, PipeDiagnostics, PipeError, PipeFailure, PipeHalf, PipeHealth,
    PipeHealthChange, PipeHealthReason, PipeHealthState, PipeId, PipeLanes, PipeLiveness,
    PipeOptions, PipeProofKind, PipeReceive, PipeRtt, PipeSend, PipeShapingStats, PipeStats,
    PipeUpdate, Preamble, QualityBand, QualityReference, Reading, ReceiveLane, Redial,
    RedialAttempt, RedialCause, RedialOutcome, RedialResult, Redundancy, RttSource, RuntimeConfig,
    STREAM_WINDOW_FLOOR, SchedulingConfig, SecurityConfig, SendLane, SendLimit, SessionDatagrams,
    SessionDiagnostics, SessionError, SessionEvent, SessionId, SessionPipes, SessionReceive,
    SessionSend, SessionStats, SessionStreams, SettingSource, ShapingConfig, StabilityPolicy,
    State as SessionState, StreamError, StreamReceive, StreamSend, StreamStats, Support,
    TimeoutsConfig, TraceRecord, Tracer, UniCredit, WindowIncrease, WindowsConfig,
};
pub use proto::session::{
    AllowRecordMode, AuthorizeJoin, CandidateId, CapacityLimits, CapacitySnapshot, ClockDomain,
    Directions, JoinAuthorization, JoinFirstBatch, MemberId, MemberSnapshot, MonotonicClock,
    PathPreference, RecordMode, RecordPolicy, RecordPolicyInput, SessionPolicy, SessionPolicyError,
};
pub use proto::{Decision, LaterFuture};

/// The QMux version reported by `SessionInfo::qmux_version`.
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
pub use driver::admission::{Fallback, Messages, Takeover, TakeoverReturned, TakeoverStream};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::capacity_change::{
    AttachmentSpec, Attempt, AttemptCause, AttemptId, AttemptReason, AttemptResult,
    AttemptSnapshot, ChangeError, ChangeRequest, ChangeResult, MemberSpec, OpenRequest, OpenStage,
    RetryAdmission,
};
#[cfg(all(feature = "tokio", not(loom)))]
pub use driver::capacity_change::{CapacityChange, CarrierOpener, ChangeAdmission, OpenedCarriers};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::choice::{BootstrapError, CarrierWait, HttpTarget};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::handle::{
    DatagramReservation, PreparedRead, StreamDatagram, WriteOptions, WriteReservation, Written,
};
#[cfg(all(feature = "tokio", not(loom)))]
pub use driver::listen::{Listener, PipeHint};
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use driver::setup::{AdmissionVariants, VariantStats};
#[cfg(all(feature = "tokio", not(loom)))]
/// Borrowed Membership operations.
pub type Membership<'a> = driver::handle::Membership<'a, driver::tokio::Tokio>;
#[cfg(all(feature = "tokio", not(loom)))]
/// Borrowed Tuning operations.
pub type Tuning<'a> = driver::handle::Tuning<'a, driver::tokio::Tokio>;
#[cfg(all(feature = "tokio", not(loom)))]
/// Borrowed Observation operations.
pub type Observation<'a> = driver::handle::Observation<'a, driver::tokio::Tokio>;
#[cfg(all(feature = "tokio", not(loom)))]
/// Borrowed Shaping operations.
pub type Shaping<'a> = driver::handle::Shaping<'a, driver::tokio::Tokio>;
#[cfg(all(feature = "tokio", not(loom)))]
/// Borrowed Security operations.
pub type Security<'a> = driver::handle::Security<'a, driver::tokio::Tokio>;
#[cfg(all(feature = "tokio", not(loom)))]
pub use driver::tokio::{
    Dial, Pipe, PipeIo, RecvStream, SendStream, Session, StreamHandle, TryRead, present_pipe,
    stream_pipe, tcp,
};
#[cfg(all(feature = "tokio", not(loom)))]
pub use driver::transform::InboundTransform;

/// The scheduler of stream data over a session's pipes: the built-in
/// policies and the interface of a custom one ([`sched::Pick`]), set with
/// `SchedulingConfig::scheduler` or
/// `Tuning::set_scheduler`.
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
pub mod adapter {
    pub use crate::proto::exporter::{CarrierExporter, ExportFuture, ExportRequest};
    pub use crate::proto::session::{
        CarrierFailureReport, CarrierHalfSource, CarrierHalfSources, ChunkBuffer, ChunkOwner,
        WeakChunk, check_max_record,
    };
    #[cfg(all(feature = "tokio", not(loom)))]
    pub use tokio_adapter::*;
    #[cfg(all(feature = "tokio", not(loom)))]
    mod tokio_adapter {
        pub use crate::driver::admission::{MessageReader, MessageWriter, Prefixed};
        pub use crate::driver::transform::PipeStream;

        #[cfg(feature = "tokio")]
        /// Borrowed `PipeAdapter` operations.
        pub type PipeAdapter<'a> =
            crate::driver::handle::PipeAdapter<'a, crate::driver::tokio::Tokio>;

        pub use crate::proto::frame::channel::Prefix as DatagramChannelPrefix;

        pub use crate::driver::account::MemoryCharge;
        pub use crate::driver::admission::{AdmitIo, ConnectionValue, proxied_source};
        pub use crate::driver::channel::{
            ChannelDemux, ChannelReceiver, ChannelRegistration, DatagramChannel,
        };
        pub use crate::driver::connection_memory::ConnectionMemory;
        pub use crate::driver::lanes::{Lane, handle_lane};
        pub use crate::driver::listen::{
            Admit, Admitted, Entry, JoinPrefix, ListenerAdapter, ResponseHead, SetupGuard,
        };
        pub use crate::driver::tokio::{
            ChunkBuf, ChunkWrite, DRAIN_LIMIT, SessionAdapter, spawn_drain, within,
        };
        pub use crate::driver::{empty_message, message_too_large};
        /// Label prefix reserved for the session's exporter requests.
        pub const RESERVED_EXPORTER_PREFIX: &str = crate::proto::exporter::RESERVED_EXPORTER_PREFIX;
        pub use crate::proto::ident::{FirstBytes, MAX_FIRST_BYTES, classify_first_bytes};
        pub use crate::proto::oob::{PAIR_HEADER, PAIRING_TOKEN_LEN};
        pub use crate::proto::record::Framing;
        pub use crate::proto::trusted::{forwarded_early_data, visit_fields};
        /// The default bound of an adapter's dial, from its connect to the
        /// carrier being ready (the HTTP response head, the WebSocket upgrade,
        /// the TLS handshake): the one default the adapters share.
        pub const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

        /// Following the redirects of an HTTP carrier's request: the rules the
        /// HTTP and WebSocket adapters share.
        pub mod redirect {
            pub use crate::redirect::{
                DEFAULT_MAX_REDIRECTS, Origin, RedirectError, check, connect_error, is_redirect,
                same_origin,
            };
        }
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
/// `accept_bi_timeout`, `wait_joined_timeout`, ...), and a stream's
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
/// | carrier early data (`PipeIo::with_early_data`, QUIC 0-RTT) | yes | no | only the QUIC and HTTP adapters, all async, produce it |
/// | `Listener`: sessions, joins, resumption, `adapter().count_setup_failure()` | yes | yes | |
/// | `Listener`: admission, `Fallback`, `Takeover` | yes | yes | |
/// | `Listener`: split carriers, lanes | yes | no | they serve the HTTP and QUIC adapters, all async |
/// | `SessionController`, `CarrierCache` | yes | yes | shares candidate choices and retry admission across sessions |
/// | streams as pipes (`open_pipe_stream`, `crate::stream_pipe`) | yes | no | a nested session's pipe threads would block on the outer stream, which a thread that drives sessions may not do |
/// | lanes, `handle_lane` | yes | no | only multi-stream carriers (QUIC, HTTP/2 and 3) have lanes, all async |
/// | `helpers::splice` | yes | no | relays streams using async I/O |
/// | TLS and WebSocket carriers (`zmux_rustls::blocking`, `zmux_websocket::blocking`) | yes | yes | |
/// | QUIC and HTTP carriers (`zmux-quinn`, `zmux-http`, `zmux-h3`, `zmux-webtransport`) | yes | no | their libraries need a tokio runtime |
///
/// ```no_run
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// use zmux::blocking::{PipeIo, Session};
///
/// let tcp = std::net::TcpStream::connect("127.0.0.1:4433")?;
/// let session = Session::start(PipeIo::from_tcp(tcp), zmux::Role::Client, zmux::Config::default())?;
/// let (mut send, mut recv) = session.open_bi(None)?;
/// send.write_all(b"hello")?;
/// send.finish()?;
/// let reply = recv.read_to_end(1 << 20)?;
/// # let _ = reply;
/// # Ok(())
/// # }
/// ```
#[cfg(all(feature = "blocking", not(loom)))]
pub mod blocking {
    /// Borrowed Security operations.
    pub type Security<'a> = crate::driver::handle::Security<'a, crate::driver::blocking::Blocking>;

    /// Borrowed Shaping operations.
    pub type Shaping<'a> = crate::driver::handle::Shaping<'a, crate::driver::blocking::Blocking>;

    /// Borrowed Observation operations.
    pub type Observation<'a> =
        crate::driver::handle::Observation<'a, crate::driver::blocking::Blocking>;

    /// Borrowed Tuning operations.
    pub type Tuning<'a> = crate::driver::handle::Tuning<'a, crate::driver::blocking::Blocking>;

    /// Borrowed Membership operations.
    pub type Membership<'a> =
        crate::driver::handle::Membership<'a, crate::driver::blocking::Blocking>;

    pub use crate::driver::blocking::{
        CapacityChange, CarrierBinding, CarrierOpener, ChangeAdmission, ChangeWait, Dial,
        OpenedCarriers, Pipe, PipeHalves, PipeIo, RecvStream, SendStream, Session, WaitError,
        present_pipe, tcp,
    };
    pub use crate::driver::blocking_listen::{
        Fallback, InboundTransform, Listener, ListenerHooks, Takeover,
    };
    /// Synchronous controller specializations.
    pub mod control {
        pub use crate::driver::blocking::{
            Candidate, ControllerOptions, SessionControl, SessionController,
        };
    }

    /// What only the authors of their own accept loops and carriers use,
    /// as `zmux::adapter` has it for the tokio driver.
    pub mod adapter {
        pub use crate::driver::blocking::SessionAdapter;
        /// Borrowed `PipeAdapter` operations.
        pub type PipeAdapter<'a> =
            crate::driver::handle::PipeAdapter<'a, crate::driver::blocking::Blocking>;

        pub use crate::driver::account::MemoryCharge;
        pub use crate::driver::blocking::{HandshakeWait, RecordRead, Watchdog};
        pub use crate::driver::blocking_listen::PipeHint;
        pub use crate::driver::blocking_listen::{Entry, ListenerAdapter};
        pub use crate::driver::setup::Admit;
        pub use crate::driver::{empty_message, message_too_large};
    }

    /// The helpers of the std driver, as `zmux::helpers` has them for the
    /// tokio one.
    pub mod helpers {
        pub use crate::driver::blocking::{DuplicateOptions, Resolved, resolve_duplicate};
        pub use crate::helpers::{DuplicateError, DuplicateRule};
    }
}

/// Direction of the session scheduling policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Outbound traffic.
    Send,
    /// Inbound traffic.
    Receive,
}

/// Resources a datagram reservation may wait for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatagramWait {
    /// Wait for ordinary queue room. Never replace a queued packet.
    QueueAndMemory,
    /// Apply immediate queue admission and wait only for physical funding.
    MemoryOnly,
}

/// Inputs for a TCP carrier opening.
#[derive(Clone, Default)]
pub struct DialOptions {
    /// Runs before each TCP connect attempt.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub socket_setup: Option<TcpSetup>,
    /// Prefix credential for this opening.
    pub credential: Option<std::sync::Arc<dyn CarrierCredential>>,
}
impl std::fmt::Debug for DialOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DialOptions").finish_non_exhaustive()
    }
}

/// A consistent view of the session's negotiated capabilities.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[derive(Clone, Debug)]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent negotiated facts and lifecycle flags are read together"
)]
pub struct SessionInfo {
    /// Whether the session currently awaits replacement carriers.
    pub suspended: bool,
    /// Session clock domain.
    pub clock_domain: ClockDomain,
    /// Latest round-trip estimate.
    pub rtt: Option<std::time::Duration>,
    /// The effective idle timeout: the smaller of the two ends'
    /// `max_idle_timeout`, this end's own before the peer's is known;
    /// `None` when neither end has one.
    pub idle_timeout: Option<std::time::Duration>,
    /// The keep-alive period in force: the configured one, but at most half
    /// of [`idle_timeout`](Self::idle_timeout); `None` when off.
    pub keep_alive_period: Option<std::time::Duration>,
    /// GOAWAY watermarks received from the peer.
    pub goaway: Option<GoAway>,
    /// Session is established.
    pub is_established: bool,
    /// Whether the peer negotiated plain QMux.
    pub is_plain_qmux_peer: bool,
    /// Negotiated QMux version.
    pub qmux_version: &'static str,
    /// Session weakest record mode.
    pub weakest_record_mode: RecordMode,

    /// Process-local identity.
    pub id: SessionId,
    /// Endpoint role.
    pub role: Role,
    /// Current session state.
    pub state: SessionState,
    /// Application protocol.
    pub protocol: Option<String>,
    /// Multipath negotiation.
    pub multipath: Multipath,
    /// Waiting for application authentication.
    pub join_pending: bool,
    /// Per-pipe acknowledgements in use.
    pub pipe_ack_in_use: bool,
    /// Resumption in use.
    pub resume_in_use: bool,
    /// Datagram support at each endpoint.
    pub datagram_support: Support,
    /// Reliable reset support at each endpoint.
    pub reset_stream_at_support: Support,
    /// Early data outcome.
    pub early_data: EarlyDataState,
    /// Bootstrap transport security.
    pub tls: Option<TlsState>,
}
/// Automatic carrier selection and session maintenance.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub mod control {
    use crate::driver;
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub use driver::cache::{
        CacheOutcome, CarrierCache, CarrierCacheConfig, CarrierCacheError, CarrierCacheKey,
        CarrierCacheStats, CarrierMeasurement, CarrierMeasurementSource, CarrierObservation,
        CarrierReportSource, CarrierRetryAfter, CarrierScore, Cooldown, CooldownEvent,
        DEFAULT_CARRIER_CACHE_ENTRIES, DEFAULT_CARRIER_CACHE_IMPORT_BYTES,
        DEFAULT_CARRIER_CACHE_IMPORT_ENTRIES, DEFAULT_COOLDOWN_BACKLOG, RetryMetrics,
    };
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
    pub use driver::controller::{
        AffinityCause, AffinitySwitches, CandidateAvoidance, CandidateEligibility,
        CandidateQualification, ChoicePolicy, ControllerBlock, ControllerError, ControllerLimits,
        ControllerSnapshot, EligibilityUpdate, GroupTarget, MemberClaim, MemberQuota,
        QuotaAffinity, QuotaAffinityView, QuotaDeficit, QuotaRoles, ReplaceIntent,
        ReplacementOutcome, ReplacementReason, ReplacementState, ReturnHold, RotationPolicy,
        SessionTarget, StaleReference, TargetCandidate,
    };
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub use driver::retry::{CooldownReason, ShortDropPolicy};
}

/// Examples from the README.
#[cfg(all(doctest, feature = "tokio"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
