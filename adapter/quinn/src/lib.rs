//! QUIC connections as zmux carriers over quinn: zmux
//! sessions whose pipes and lanes are streams of QUIC connections, and whose
//! datagrams may go as QUIC datagrams of the connection, the pipes'
//! datagram channel. A carrier made with [`Carrier::new`] owns its
//! connection, and closes it once the last carrier handle and pipe are
//! gone. [`Carrier::borrow`] lets the host manage the connection's lifetime.
//! The raw [`Connection`] exposes its statistics and path
//! ([`Carrier::connection`]).
//!
//! One step from an endpoint to a session, and from an endpoint to the
//! sessions it accepts: [`connect`] and [`serve`]. With the `rustls-ring`
#![cfg_attr(
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"),
    doc = " (default) or `rustls-aws-lc-rs` feature, [`client_config`] and"
)]
#![cfg_attr(
    not(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")),
    doc = " (default) or `rustls-aws-lc-rs` feature, `client_config` and"
)]
#![cfg_attr(
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"),
    doc = " [`server_config`] make quinn configurations from rustls ones with the"
)]
#![cfg_attr(
    not(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")),
    doc = " `server_config` make quinn configurations from rustls ones with the"
)]
//! transport parameters the carrier needs ([`Options::transport_config`]);
//! without them, configure the endpoint with [`Options::transport_config`]
//! yourself. The ALPN identifiers are the rustls configurations' own: none
//! is added (zmux's are [`zmux::alpn_protocols`]).
//!
//! [`serve`] admits every connection by the listener's admission
//! ([`zmux::ListenerConfig::admission`]) when it has one: the decision is
//! taken on the first bytes of the connection's first bidirectional
//! stream, and the connection's streams reach the listener only once it
//! accepted. A client presents its [`CarrierCredential`] there
//! ([`Options::with_credential`], used by [`dial`] and [`connect`]), or
//! sends those bytes itself with [`Carrier::open_pipe`].
//!
//! A [`Carrier`] takes a whole established connection: a pipe is one
//! bidirectional stream of it ([`Carrier::open_pipe`],
//! [`Carrier::accept_pipe`]), and the pipe's lanes are further
//! unidirectional streams, which zmux
//! opens itself as it needs them. The carrier runs the connection's accept
//! loop: every stream the peer opens is a carrier, handed to the
//! [`Listener`] given, or else a lane to [`zmux::adapter::handle_lane`] and a
//! pipe to [`Carrier::accept_pipe`]; zmux routes lanes by their Lane Key
//! and checks that they are on the connection of their pipe, whose identity
//! is the carrier. The connection's streams therefore belong to zmux.
//!
//! What the connection gives zmux:
//!
//! - its QUIC datagrams, as the datagram channel of its stream pipes
//!   ([`DatagramChannel`](zmux::adapter::DatagramChannel)): a session with datagrams enabled
//!   sends each datagram that fits one there rather than in a record when
//!   the peer negotiated it, so that a lost packet loses that datagram
//!   instead of delaying the stream data and datagrams after it. Each QUIC
//!   datagram starts with the pipe's QUIC stream ID; one receive loop per
//!   connection routes them to its pipes, which may belong to several
//!   sessions ([`ConnectionDatagrams`]). The transport configuration of
//!   [`Options::transport_config`] enables QUIC datagrams; the datagrams of
//!   a connection that carries pipes belong to zmux;
//! - its TLS 1.3 exporter (RFC 9001 Section 4), shared by its streams: the
//!   session secret of a bootstrap pipe with [`zmux::PipeAuth#structfield.exporter`], and
//!   the binding of Bound joins. A
//!   connection whose handshake had not completed when the carrier was made
//!   (0-RTT) has none. The exporter does not keep the connection: once it
//!   is gone it gives no value ([`zmux::ExportError::Unavailable`]);
//! - flow control sized for its lanes: the peer may open [`LaneWindows::lanes`] lanes at once, and the
//!   connection's receive window grows with what the pipes read up to that
//!   many stream windows and a pipe's own, so that a lane blocked by a loss
//!   does not hold the others back at the connection level. The window is
//!   charged to the memory budget for as long as the carrier lives, every
//!   increase before it takes effect: the listener's
//!   ([`Carrier::with_listener`]), or else the session's own
//!   ([`PipeIo::with_connection_memory`]). The stream window has one
//!   source, [`LaneWindows::stream_window`]: build the endpoint's transport
//!   configuration with [`Options::transport_config`]. Opening a lane waits
//!   for the peer's stream credit, which zmux counts as the pipe's one lane
//!   not yet confirmed.
//!
//! A stream's sending part that zmux drops without ending it gracefully
//! (a failed pipe or lane) is reset, and a receiving part dropped before
//! its end is stopped, with `ZMUX_CARRIER_FAILED`, so that the peer sees a
//! failure rather than a graceful end. Streams report no unsent count to
//! zmux (quinn exposes none): the carrier queue limiter paces them.
//!
//! ```no_run
//! # #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
//! # async fn example(tls: rustls::ClientConfig) -> Result<(), Box<dyn std::error::Error>> {
//! use zmux::{Config, PipeAuth};
//! use zmux_quinn::Options;
//!
//! let opts = Options::default();
//! let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
//! endpoint.set_default_client_config(zmux_quinn::client_config(tls, &opts)?);
//! let mut config = Config::default();
//! config.multipath.pipe_auth = PipeAuth { exporter: true, ..Default::default() };
//! let addr = ("example.com", 443);
//! let (session, _) = zmux_quinn::connect(&endpoint, addr, "example.com", &opts, config).await?;
//! # drop(session);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError, Weak};

mod early_data;
pub use early_data::{ClientHandshake, ServerHandshake};
mod window;

/// Enables 0-RTT provenance for prefix admission on a host's QUIC endpoint.
/// Apply before accepting connections. Tracks streams actually carrying
/// 0-RTT bytes, including streams first accepted after the handshake.
pub fn track_server_early_data(config: &mut quinn::ServerConfig) {
    config.crypto = early_data::track(config.crypto.clone());
}

pub mod parts;
use std::task::{Context, Poll};

use bytes::Bytes;
#[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
use quinn::rustls;
use quinn::{Connection, Endpoint, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use window::{ReceiveWindow, WindowCharge};
use zmux::ApplicationErrorCode;
use zmux::CarrierConnId;
use zmux::adapter::Entry;
use zmux::adapter::{ChannelDemux, MemoryCharge};
use zmux::{
    CarrierCredential, CarrierInfo, ConnectError, Listener, PipeHint, PipeIo, Session, Takeover,
};

/// How a QUIC connection's flow control is sized for lanes: the base of
/// the options of every carrier over quinn (this crate's, and those of
/// HTTP/3 and WebTransport carriers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LaneWindows {
    /// The stream receive window (by default a sixteenth of
    /// [`zmux::DEFAULT_MEMORY_BUDGET`], so that four lanes together may take
    /// what a session's window may grow by): the endpoint's
    /// transport configuration takes it from the carrier options'
    /// `transport_config`, its one source. It allocates nothing by itself:
    /// what a connection buffers is bounded by its receive window.
    pub stream_window: u64,
    /// The receive window a connection starts with. By default 1 250 000
    /// bytes for each lane and for a pipe, at most
    /// [`LaneWindows::max_receive_window`].
    pub initial_receive_window: Option<u64>,
    /// Lanes the peer may open, or have blocked, on the connection at
    /// once (default 4): zmux opens more lanes on a pipe only as the
    /// peer's stream credit allows. The connection's receive window grows
    /// up to `lanes + 1` stream windows. A listener's budget is charged
    /// with what it is from the moment the carrier is made, before any join
    /// on it is authenticated.
    pub lanes: u32,
    /// The largest UDP payload path MTU discovery may reach (1452 bytes by
    /// default, what an Ethernet path carries over IPv6). Raise it where
    /// the path takes larger packets and the peer's endpoint accepts them
    /// (quinn: [`EndpointConfig::max_udp_payload_size`](quinn::EndpointConfig::max_udp_payload_size)).
    pub max_udp_payload: u16,
    established_receive_window: Option<u64>,
}

impl Default for LaneWindows {
    fn default() -> Self {
        Self {
            stream_window: zmux::DEFAULT_MEMORY_BUDGET / 4 / 4,
            initial_receive_window: None,
            lanes: 4,
            max_udp_payload: 1452,
            established_receive_window: None,
        }
    }
}

impl LaneWindows {
    /// The defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// With this stream receive window.
    #[must_use]
    pub fn with_stream_window(mut self, bytes: u64) -> Self {
        self.stream_window = bytes;
        self
    }

    /// With this receive window at the start of a connection
    /// ([`LaneWindows::initial_receive_window`]).
    #[must_use]
    pub fn with_initial_receive_window(mut self, bytes: u64) -> Self {
        self.initial_receive_window = Some(bytes);
        self
    }

    /// With this many lanes.
    #[must_use]
    pub fn with_lanes(mut self, lanes: u32) -> Self {
        self.lanes = lanes;
        self
    }

    /// With path MTU discovery up to this UDP payload
    /// ([`LaneWindows::max_udp_payload`]).
    #[must_use]
    pub fn with_max_udp_payload(mut self, bytes: u16) -> Self {
        self.max_udp_payload = bytes;
        self
    }

    /// Supplies the actual connection receive window of a host-established
    /// QUIC connection. The value must match the host's transport configuration.
    #[must_use]
    pub fn with_established_receive_window(mut self, bytes: u64) -> Self {
        self.established_receive_window = Some(bytes);
        self
    }

    /// Returns the window to charge when taking over a host connection.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the window is missing or exceeds a QUIC varint.
    pub fn established_receive_window(&self) -> io::Result<u64> {
        self.established_receive_window
            .filter(|&bytes| bytes <= VarInt::MAX.into_inner())
            .ok_or_else(|| {
                zmux::InvalidConfig::new(
                    "established_receive_window",
                    "an established QUIC connection requires its actual receive window",
                )
                .into()
            })
    }

    /// The receive window a connection starts with, and is charged for
    /// while it is idle.
    #[must_use]
    pub fn receive_window(&self) -> u64 {
        self.initial_receive_window
            .unwrap_or_else(|| INITIAL_STREAM_SHARE.saturating_mul(u64::from(self.lanes) + 1))
            .min(self.max_receive_window())
    }

    /// The most a connection's receive window grows to: a stream window for
    /// each lane and one for a pipe.
    #[must_use]
    pub fn max_receive_window(&self) -> u64 {
        self.stream_window
            .saturating_mul(u64::from(self.lanes) + 1)
            .min(VarInt::MAX.into_inner())
    }

    /// quinn's transport configuration with these windows (the stream and
    /// connection receive windows) and QUIC datagrams, the datagram channel
    /// of the connection's pipes: received
    /// ones are buffered up to [`DATAGRAM_RECEIVE_BUFFER`], and those waiting
    /// to be sent up to [`DATAGRAM_SEND_BUFFER`], a short queue, so that the
    /// sessions' datagram queues drop their oldest datagrams rather than
    /// the connection holding them for long; the rest quinn's defaults. A
    /// carrier's options add their stream limits to it.
    #[must_use]
    pub fn transport_config(&self) -> quinn::TransportConfig {
        let mut t = quinn::TransportConfig::default();
        let mut discovery = quinn::MtuDiscoveryConfig::default();
        discovery.upper_bound(self.max_udp_payload);
        t.mtu_discovery_config(Some(discovery))
            .stream_receive_window(VarInt::from_u64(self.stream_window).unwrap_or(VarInt::MAX))
            .receive_window(VarInt::from_u64(self.receive_window()).unwrap_or(VarInt::MAX))
            .datagram_receive_buffer_size(Some(DATAGRAM_RECEIVE_BUFFER))
            .datagram_send_buffer_size(DATAGRAM_SEND_BUFFER);
        t
    }
}

/// What a stream window's worth of a connection's receive window is at its
/// start.
const INITIAL_STREAM_SHARE: u64 = 1_250_000;

/// The bytes of received QUIC datagrams a connection holds until they are
/// taken ([`LaneWindows::transport_config`]); the oldest make room.
pub const DATAGRAM_RECEIVE_BUFFER: usize = 1_250_000;

/// The bytes of QUIC datagrams a connection holds waiting to be sent
/// ([`LaneWindows::transport_config`]): about 50 full-size datagrams. A
/// pipe's channel task waits while they fill it.
pub const DATAGRAM_SEND_BUFFER: usize = 64 * 1024;

/// How the carrier sizes the connection's flow control for lanes, and
/// what a client sends first.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Options {
    /// The windows; [`LaneWindows::lanes`] is the lanes the peer may open
    /// at once (QUIC `MAX_STREAMS` for unidirectional streams).
    pub windows: LaneWindows,
    /// QUIC 0-RTT (off by default; [`Options::with_zero_rtt`]).
    pub zero_rtt: Option<ParameterMemory>,
    /// Client: the credential presented to a server's admission
    /// (none by default; [`Options::with_credential`]).
    pub credential: Option<Arc<dyn CarrierCredential>>,
    /// Client: the bound on a dial, from the QUIC connect to the first
    /// stream opened and its prefix written (default
    /// [`zmux::adapter::DIAL_TIMEOUT`], 10 s); one not done within it fails
    /// with `TimedOut`.
    pub timeout: std::time::Duration,
    /// Server with [`Options::with_zero_rtt`]: the 0-RTT data it accepts is
    /// bound to a plain QMux resumption context (off by default;
    /// [`Options::with_plain_qmux_resumption`]).
    pub plain_qmux_resumption: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            windows: LaneWindows::default(),
            zero_rtt: None,
            credential: None,
            timeout: zmux::adapter::DIAL_TIMEOUT,
            plain_qmux_resumption: false,
        }
    }
}

/// Transport parameters from plain QMux peers, indexed by server name.
/// Share this memory with connections using the same plain QMux TLS
/// resumption context. A resuming connection can send its first records in
/// 0-RTT under those parameters.
/// (quinn keeps no data of the application with its tickets: this stands
/// for it, and relies on the server obligation described at
#[cfg_attr(
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"),
    doc = " [`server_config`].)"
)]
#[cfg_attr(
    not(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")),
    doc = " `server_config`.)"
)]
///
/// The memory lives in this process only, as long as a clone of it does;
/// nothing expires by time (a server that changed its parameters rejects
/// 0-RTT, which costs one round trip, and the new parameters replace the
/// old ones). [`ParameterMemory::new`] keeps every name;
/// [`ParameterMemory::with_capacity`] bounds the number of names for a
/// client that reaches many servers, forgetting the name set longest ago.
#[derive(Debug, Clone, Default)]
pub struct ParameterMemory {
    inner: Arc<Mutex<Memory>>,
}

#[derive(Debug, Default)]
struct Memory {
    /// The parameters by name, with the sequence number of their setting.
    by_name: HashMap<String, (u64, zmux::__private::params::TransportParameters)>,
    next: u64,
    /// The most names kept (`None`: no bound).
    capacity: Option<usize>,
}

impl ParameterMemory {
    /// An empty memory that keeps every name.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty memory that keeps at most `names` names (at least one),
    /// forgetting the one set longest ago to make room.
    #[must_use]
    pub fn with_capacity(names: usize) -> Self {
        let m = Self::default();
        m.lock().capacity = Some(names.max(1));
        m
    }

    /// The parameters kept for `server_name`.
    #[must_use]
    pub fn get(&self, server_name: &str) -> Option<zmux::__private::params::TransportParameters> {
        self.lock()
            .by_name
            .get(server_name)
            .map(|(_, tp)| tp.clone())
    }

    /// Keeps `tp` for `server_name`.
    pub fn set(&self, server_name: &str, tp: zmux::__private::params::TransportParameters) {
        let mut m = self.lock();
        let seq = m.next;
        m.next += 1;
        if m.by_name
            .insert(server_name.to_owned(), (seq, tp))
            .is_none()
            && let Some(cap) = m.capacity
            && m.by_name.len() > cap
            && let Some(oldest) = m
                .by_name
                .iter()
                .min_by_key(|(_, (s, _))| *s)
                .map(|(k, _)| k.clone())
        {
            m.by_name.remove(&oldest);
        }
    }

    /// Forgets what is kept for `server_name`.
    pub fn forget(&self, server_name: &str) {
        self.lock().by_name.remove(server_name);
    }

    /// Forgets every name.
    pub fn clear(&self) {
        self.lock().by_name.clear();
    }

    /// The number of names kept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().by_name.len()
    }

    /// Whether no name is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Memory> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What became of the 0-RTT data of a session [`connect`]
/// established, for diagnostics and metrics. Cheap to clone; read it at any
/// time: the outcome is known once the server answered the handshake.
#[derive(Clone, Default)]
pub struct ZeroRtt {
    retry: Option<Arc<Retry>>,
}

impl ZeroRtt {
    /// Whether the session's first records were sent as 0-RTT data (the
    /// options and configuration allowed it, the memory held the server's
    /// parameters, the TLS session was resumed, and the handshake had not
    /// completed when the session's first stream was opened).
    #[must_use]
    pub fn sent(&self) -> bool {
        self.retry.is_some()
    }

    /// Whether the server accepted the 0-RTT data: `None` when none was
    /// sent, or while the handshake has not completed.
    #[must_use]
    pub fn accepted(&self) -> Option<bool> {
        self.retry.as_ref().and_then(|r| r.lock().accepted)
    }

    /// Whether the server rejected the 0-RTT data and the session wrote
    /// everything again on a 1-RTT stream (no stream failed: the round
    /// trip 0-RTT would have saved was spent).
    #[must_use]
    pub fn rewritten(&self) -> bool {
        self.retry.as_ref().is_some_and(|r| r.lock().switched)
    }
}

impl std::fmt::Debug for ZeroRtt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZeroRtt")
            .field("sent", &self.sent())
            .field("accepted", &self.accepted())
            .field("rewritten", &self.rewritten())
            .finish()
    }
}

impl Options {
    /// The defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// With this bound on a dial ([`Options::timeout`]).
    #[must_use]
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// With these windows.
    #[must_use]
    pub fn with_windows(mut self, windows: LaneWindows) -> Self {
        self.windows = windows;
        self
    }

    /// With QUIC 0-RTT, the servers' parameters kept in `memory`. A
    /// client sends its first records as 0-RTT data when the session's
    /// configuration allows carrier early data
    /// ([`zmux::EarlyData::carrier_early_data`]) and it resumes a TLS
    /// session with a server whose parameters `memory` holds: such data may
    #[cfg_attr(
        any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"),
        doc = " be replayed by an attacker. A server ([`client_config`],"
    )]
    #[cfg_attr(
        not(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")),
        doc = " be replayed by an attacker. A server (`client_config`,"
    )]
    #[cfg_attr(
        any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"),
        doc = " [`server_config`] and [`serve`] with these options) accepts 0-RTT"
    )]
    #[cfg_attr(
        not(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")),
        doc = " `server_config` and [`serve`] with these options) accepts 0-RTT"
    )]
    /// data only when its listener's configuration allows carrier early
    /// data, and the streams opened in it are replayable until the
    /// handshake completes ([`zmux::RecvStream::is_replayable`]); without
    /// that, 0-RTT data is processed only once the handshake completed,
    /// when it can no longer be a replay. The exporter of a bootstrap pipe
    /// sent in 0-RTT is read when the peer's parameters arrive, after the
    /// handshake completed.
    #[must_use]
    pub fn with_zero_rtt(mut self, memory: ParameterMemory) -> Self {
        self.zero_rtt = Some(memory);
        self
    }

    /// Server with [`Options::with_zero_rtt`]: every ticket this server
    /// issues, and so all the 0-RTT data it accepts, belongs to a plain
    /// QMux resumption context: the endpoint serves plain QMux clients
    /// alone under its ticket keys. This is the carrier's evidence that lets
    /// a plain QMux client open streams in 0-RTT;
    /// without it the context is unknown and 0-RTT data carries no
    /// application frame, closing the session with `PROTOCOL_VIOLATION`.
    #[must_use]
    pub fn with_plain_qmux_resumption(mut self) -> Self {
        self.plain_qmux_resumption = true;
        self
    }

    /// Client: with `credential`, whose prefix ([`CarrierCredential::prefix`],
    /// given the connection's [`Handshake::carrier_info`]) [`dial`] and
    /// [`connect`] write first on the connection's first stream, as 1-RTT
    /// data once the handshake completed: the carrier of a server that
    /// admits connections ([`serve`]). Such a connection sends no
    /// 0-RTT data.
    #[must_use]
    pub fn with_credential(mut self, credential: Arc<dyn CarrierCredential>) -> Self {
        self.credential = Some(credential);
        self
    }

    /// quinn's transport configuration for these options: the windows
    /// ([`LaneWindows::transport_config`]) and the lanes the peer may open;
    /// the rest quinn's defaults. Build the endpoint's client and server
    /// configurations with it, so that the window has one source. The send
    /// window stays quinn's (8 stream windows): quinn reports no unsent
    /// count, so zmux's carrier queue limiter paces the pipe, and a send
    /// window below its in-flight cap would cap the pipe's rate on paths
    /// that change.
    #[must_use]
    pub fn transport_config(&self) -> quinn::TransportConfig {
        let mut t = self.windows.transport_config();
        t.max_concurrent_uni_streams(VarInt::from_u32(self.windows.lanes));
        t
    }
}

/// A quinn client configuration from a rustls one, with its ALPN
/// identifiers as they are, early data enabled with
/// [`Options::with_zero_rtt`], and the transport configuration of
/// `options` ([`Options::transport_config`]). The connection's handshake
/// data is [`ClientHandshake`], with the TLS metadata in `inner`.
///
/// # Errors
///
/// [`NoInitialCipherSuite`](quinn::crypto::rustls::NoInitialCipherSuite)
/// when `tls` offers no cipher suite QUIC can use for its Initial packets.
#[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
pub fn client_config(
    mut tls: rustls::ClientConfig,
    options: &Options,
) -> Result<quinn::ClientConfig, quinn::crypto::rustls::NoInitialCipherSuite> {
    if options.zero_rtt.is_some() {
        tls.enable_early_data = true;
    }
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut c = quinn::ClientConfig::new(early_data::track_client(Arc::new(crypto)));
    c.transport_config(Arc::new(options.transport_config()));
    Ok(c)
}

/// A quinn server configuration from a rustls one, with its ALPN
/// identifiers as they are and the transport configuration of `options`
/// ([`Options::transport_config`]). Early data is accepted with
/// [`Options::with_zero_rtt`] and refused in the handshake otherwise
/// (`max_early_data_size` 0), as [`serve`] with an admission wants.
///
/// A server that accepts 0-RTT ([`Options::with_zero_rtt`]) has an
/// obligation: clients remember its parameters by its verified server
/// name ([`ParameterMemory`]), not per ticket, so it must keep the
/// mandatory parameters (flow-control limits, `max_record_size` and the
/// others a client may assume) stable across every ticket it issued under
/// that name, and servers sharing the name must share those values. A
/// server that lowers one of them, or cannot tell whether a ticket
/// predates such a change, must reject 0-RTT for those tickets (for all
/// older tickets when it binds no version to them, for example by
/// rotating its ticket keys); it never accepts early data under limits it
/// no longer honours. Raising a value needs nothing.
///
/// # Errors
///
/// [`NoInitialCipherSuite`](quinn::crypto::rustls::NoInitialCipherSuite)
/// when `tls` offers no cipher suite QUIC can use for its Initial packets.
#[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
pub fn server_config(
    mut tls: rustls::ServerConfig,
    options: &Options,
) -> Result<quinn::ServerConfig, quinn::crypto::rustls::NoInitialCipherSuite> {
    // QUIC allows only 0 or the maximum (RFC 9001 Section 4.6.1).
    tls.max_early_data_size = if options.zero_rtt.is_some() {
        u32::MAX
    } else {
        0
    };
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut c = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    track_server_early_data(&mut c);
    c.transport_config(Arc::new(options.transport_config()));
    Ok(c)
}

/// A carrier over a new connection of `endpoint` (its default client
/// configuration) to `addr`, verified for `server_name`: a stream of the
/// connection, which carries the pipe's lanes and stays open while the
/// pipe is used, starting with the prefix of [`Options::credential`]. For
/// [`zmux::control::SessionController`] and `session.membership().begin_change(...)`; to reach the
/// connection itself, make it and its carrier ([`Carrier::new`])
/// instead.
///
/// # Errors
///
/// `InvalidInput` when the endpoint refuses the connection's parameters,
/// `Other` when the QUIC handshake or the stream fails, the carrier
/// credential's error when its prefix cannot be made, and `TimedOut` past
/// [`Options::timeout`].
pub async fn dial(
    endpoint: &Endpoint,
    addr: impl tokio::net::ToSocketAddrs,
    server_name: &str,
    options: &Options,
) -> io::Result<PipeIo> {
    acquire(endpoint, addr, server_name, options, None)
        .await
        .map(|(pipe, _)| pipe)
}

/// The first pipe of an established connection, the credential's prefix
/// first.
async fn first_pipe(conn: Connection, options: &Options) -> io::Result<PipeIo> {
    let prefix = match &options.credential {
        Some(c) => Some(c.prefix(&Handshake::of(&conn).carrier_info(&conn))?),
        None => None,
    };
    let carrier = Carrier::start_own(conn, options);
    carrier
        .open_pipe(prefix.as_deref().unwrap_or_default())
        .await
}

/// [`connect`], also returning what became of its 0-RTT data.
///
/// # Errors
///
/// [`ConnectError::Io`] when the connection or its first stream fails (as
/// [`dial`]), and the errors of [`Session::start`].
pub async fn connect(
    endpoint: &Endpoint,
    addr: impl tokio::net::ToSocketAddrs,
    server_name: &str,
    options: &Options,
    config: impl Into<Arc<zmux::Config>>,
) -> Result<(Session, ZeroRtt), ConnectError> {
    let config: Arc<zmux::Config> = config.into();
    let io_err = |e: io::Error| ConnectError::Io(Arc::new(e));
    // A credential goes in 1-RTT data: no 0-RTT.
    let memory = options
        .zero_rtt
        .clone()
        .filter(|_| config.security.early_data.carrier_early_data && options.credential.is_none());
    let (pipe, report) = acquire(endpoint, addr, server_name, options, memory.as_ref())
        .await
        .map_err(io_err)?;
    let session = establish(pipe, config, memory, server_name).await?;
    Ok((session, report))
}

// Resolution, connection attempts and opening the first stream share a
// deadline. Once a connection can carry application data it owns the
// attempt, including credential errors and early data rejection.
async fn acquire(
    endpoint: &Endpoint,
    addr: impl tokio::net::ToSocketAddrs,
    server_name: &str,
    options: &Options,
    memory: Option<&ParameterMemory>,
) -> io::Result<(PipeIo, ZeroRtt)> {
    zmux::adapter::within(options.timeout, async {
        let ipv4_only = endpoint.local_addr()?.is_ipv4();
        let (conn, early) = zmux::__private::connect_host(
            addr,
            |addr| !ipv4_only || addr.is_ipv4(),
            |address| async move {
                let mut connecting = endpoint
                    .connect(address, server_name)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                if let Some(remembered) = memory
                    .and_then(|m| m.get(server_name))
                    .filter(zmux::TransportParameters::is_plain_qmux)
                {
                    match connecting.into_0rtt() {
                        Ok((conn, accepted)) => return Ok((conn, Some((accepted, remembered)))),
                        Err(c) => connecting = c,
                    }
                }
                connecting
                    .await
                    .map(|conn| (conn, None))
                    .map_err(io::Error::other)
            },
        )
        .await?;
        let Some((accepted, remembered)) = early else {
            return Ok((first_pipe(conn, options).await?, ZeroRtt::default()));
        };
        let carrier = Carrier::start_own(conn, options);
        let (send, recv) = carrier
            .inner
            .conn
            .open_bi()
            .await
            .map_err(io::Error::other)?;
        if !recv.is_0rtt() {
            // The handshake completed before the stream was opened: the stream
            // is a 1-RTT one and nothing goes as 0-RTT data. Rewriting after a
            // rejection would start the session a second time on another stream.
            let pipe = carrier.inner.pipe(
                Send::new(QuinnSend::new(send)),
                Recv::new(QuinnRecv::new(recv)),
            );

            return Ok((pipe, ZeroRtt::default()));
        }
        let retry = Arc::new(Retry::default());
        let (mut send, mut recv) = (
            Send::new(QuinnSend::new(send)),
            Recv::new(QuinnRecv::new(recv)),
        );
        send.get_mut().retry = Some(retry.clone());
        recv.get_mut().retry = Some(retry.clone());
        let report = ZeroRtt {
            retry: Some(retry.clone()),
        };
        let decided = retry.clone();
        let channel = carrier
            .inner
            .datagrams
            .channel(send.get_ref().stream.id().into());
        let rekeyed = channel.clone();
        let conn = carrier.inner.conn.clone();
        let settled = async move {
            let ok = accepted.await;
            // After a rejection the pipe goes on on a 1-RTT stream,
            // from the session's first record written again.
            // Publish the rejection before opening a stream that can reuse
            // the old ID. The old sender must never finish that stream.
            decided.decide(ok, None);
            if !ok && let Ok(streams) = conn.open_bi().await {
                decided.decide(false, Some(streams));
            }
            ok
        };
        let pipe = carrier
            .inner
            .pipe_with(send, recv, channel)
            .with_early_data(remembered, settled)
            .with_early_restart(move || {
                // The 1-RTT stream's datagrams start with its ID.
                if let Some(id) = retry.switch()? {
                    rekeyed.rekey(id);
                }
                Ok(None)
            });

        Ok((pipe, report))
    })
    .await
}

/// The session over `pipe`, its server's parameters kept in `memory` once
/// it has them ([`remember`]).
async fn establish(
    pipe: PipeIo,
    config: Arc<zmux::Config>,
    memory: Option<ParameterMemory>,
    server_name: &str,
) -> Result<Session, ConnectError> {
    let deadline = config
        .runtime
        .clock_domain
        .now()
        .checked_add(config.handshake_wait());
    let session = Session::start(pipe, zmux::Role::Client, config).await?;
    remember(&session, memory, server_name, deadline);
    Ok(session)
}

/// Keeps the server's parameters once the session has them (at once when
/// it is established; after the server's parameters arrived for one that
/// returned with early data).
fn remember(
    session: &Session,
    memory: Option<ParameterMemory>,
    server_name: &str,
    deadline: Option<std::time::Instant>,
) {
    let Some(memory) = memory else {
        return;
    };
    if let Some(tp) = session.adapter().parameters_to_remember() {
        memory.set(server_name, tp);
        return;
    }
    let clock = session.info().clock_domain;
    let (session, name) = (session.clone(), server_name.to_owned());
    tokio::spawn(async move {
        // Bounded by the handshake timeout; ends with the session.
        if let Some(Ok(())) =
            zmux::__private::while_open(clock.sleep_until(deadline), session.established()).await
            && let Some(tp) = session.adapter().parameters_to_remember()
        {
            memory.set(&name, tp);
        }
    });
}

/// Serves the connections `endpoint` accepts until `listener` is closed or
/// the endpoint is: each takes its slot ([`ListenerAdapter::enter`](zmux::adapter::ListenerAdapter::enter), the
/// peer's address) before its handshake, which runs as a setup of
/// [`zmux::adapter::ListenerAdapter::serve_connections`]. Without an admission
/// ([`zmux::ListenerConfig::admission`]), each connection is then a
/// [`Carrier`] of `listener` ([`Carrier::with_listener`]) for as
/// long as it is open, so that its streams start sessions
/// ([`Listener::accept`]) and join them.
///
/// With an admission, the arrival of a connection's first bidirectional
/// stream and the reading of its prefix, the first [`zmux::Admission::peek`]
/// bytes of that stream, together take at most the admission's peek
/// timeout from the end of the handshake ([`Entry::admit_first`]); a
/// connection that opens no bidirectional stream in time is closed and
/// counts as timed out. The decision's metadata ([`CarrierInfo`]) is the
/// source and the peer and, with quinn's rustls crypto layer, the
/// negotiated ALPN identifier, the client's server name and the
/// connection's TLS exporter. Then:
///
/// - `Accept(k)`: the connection becomes a [`Carrier`] of `listener`;
///   its first stream is its first pipe, the prefix after `k` bytes in
///   front, and only from then on do its other streams, bidirectional and
///   unidirectional, opened before or after, reach the listener, each
///   with a slot of its own;
/// - `Fallback`: the first stream goes to the listener's fallback
///   ([`zmux::ListenerConfig::fallback`]) as a [`Takeover`], every byte
///   read replayed: its two halves joined as one stream
///   ([`Takeover::into_stream`]), and the connection
///   ([`takeover_connection`]); the connection is closed once the
///   fallback completed. Without a fallback, as `Stall`;
/// - `Stall`: what arrives on the first stream is read and discarded for
///   a stall's duration, then the connection is closed;
/// - `Close`: the connection is closed at once.
///
/// Nothing is written on a connection's streams before it is accepted.
/// With an admission, no stream is read or decided on before the handshake
/// completed, those sent in 0-RTT included: a replayed first flight cannot
/// complete one. Without one, a connection whose sessions allow carrier early
/// data is served from the client's first flight on, whose source address can
/// be forged. A host that serves early data should validate addresses first
/// ([`quinn::Incoming::retry`]) while connections arrive at an unusual rate.
pub async fn serve(listener: Listener, endpoint: Endpoint, options: Options) {
    let admitted = listener.adapter().admission().is_some();
    // 0-RTT data is taken before the handshake completes only when the
    // sessions allow carrier early data; otherwise it is processed once
    // the handshake completed.
    let zero_rtt = !admitted
        && options.zero_rtt.is_some()
        && listener.config().security.early_data.carrier_early_data;
    let l = listener.clone();
    let endpoint = &endpoint;
    let options = Arc::new(options);
    let window = options.windows.receive_window();
    l.adapter().serve_connections(
        move || async move { endpoint.accept().await.map(Ok) },
        move |incoming: quinn::Incoming, guard| {
            let mut entry = guard.enter(incoming.remote_address(), None);
            let clock = listener.adapter().clock_domain().clone();
            let charge = entry
                .as_mut()
                .and_then(|entry| entry.reserve_memory(window).ok());
            async move {
                // Refused without a slot or without memory: dropped,
                // the incoming connection is refused.
                let mut entry = entry.ok_or(())?;
                let charge = charge.ok_or(())?;
                let connecting = incoming.accept().map_err(drop)?;
                let conn = if zero_rtt {
                    match connecting.into_0rtt() {
                        Ok((conn, mut done)) => {
                            // Keep the original setup budget until the handshake finishes,
                            // even when the first stream can already send parameters.
                            tokio::select! {
                                biased;
                                accepted = &mut done => {
                                    if !accepted && conn.close_reason().is_some() {
                                        return Err(());
                                    }
                                }
                                first = conn.accept_bi() => {
                                    let first = first.map_err(drop)?;
                                    let (tx, rx) = tokio::sync::watch::channel(None);
                                    let watched = conn.clone();
                                    let deadline = entry.setup_deadline();
                                    tokio::spawn(async move {
                                        if let Some(accepted) = zmux::__private::while_open(clock.sleep_until(deadline), done).await
                                            && (accepted || watched.close_reason().is_none())
                                        {
                                            tx.send_replace(Some(clock.now()));
                                        }
                                    });
                                    return Ok((conn, Some((rx, first)), entry, charge));
                                }
                            }
                            conn
                        }
                        Err(connecting) => connecting.await.map_err(drop)?,
                    }
                } else {
                    connecting.await.map_err(drop)?
                };
                entry.handshake_complete();
                Ok::<_, ()>((conn, None, entry, charge))
            }
        },
        move |listener, (conn, handshake, entry, charge): (Connection, _, Entry, _)| {
            let options = options.clone();
            async move {
                let mut service =
                    start_service(conn, handshake, entry, listener, &options, (window, charge), true);
                let _ = service.wait().await;
            }
        },
    )
    .await;
}

/// Serves one QUIC connection whose handshake has completed, as [`serve`]
/// serves each it accepts: the connection takes its slot (the
/// peer's address), passes the listener's admission on its first
/// bidirectional stream and its inbound transform, and its streams then
/// start sessions and join them. It never holds the caller beyond the
/// connection: it resolves when the connection closes (spawn it), and
/// dropping the future stops handing streams to the listener, with the
/// connection and its sessions going on. The connection is the host's:
/// zmux does not close it when its last pipe ends.
///
/// A connection the listener refuses at a limit (it gets
/// no slot, or no memory is left) is closed and counted
/// ([`ListenerStats`](zmux::ListenerStats)), and the call succeeds: the
/// connection ended.
///
/// # Errors
///
/// `NotConnected` when the listener is closed; the connection is closed
/// then. `InvalidInput` if the actual receive window is missing or invalid.
/// A ticket-protected listener also requires [`track_server_early_data`].
pub async fn serve_connection(
    listener: &Listener,
    conn: Connection,
    options: &Options,
) -> io::Result<()> {
    if let Some(mut service) = adopt_connection(listener, conn, options)? {
        service.wait().await?;
    }
    Ok(())
}

/// Starts serving a host's established QUIC connection. The returned control
/// owns new pipe admission; attached pipes own the lifetime of their lanes.
///
/// The connection stays the host's: zmux does not close it when its last
/// pipe ends, the host closes it (a connection the listener refuses at a
/// limit is closed here, as the refusal). A connection zmux accepts itself
/// ([`serve`]) is closed once its last pipe is gone.
///
/// Returns `Ok(None)` if the listener refused the connection at its limit.
///
/// # Errors
///
/// Returns `NotConnected` if the listener is closed or `InvalidInput` if the
/// actual receive window is missing or invalid, or ticket admission lacks
/// 0-RTT provenance tracking.
pub fn adopt_connection(
    listener: &Listener,
    conn: Connection,
    options: &Options,
) -> io::Result<Option<ConnService>> {
    let window = options.windows.established_receive_window()?;
    let handshake = Handshake::of(&conn);
    if let Err(error) = handshake.require_ticket_provenance(listener) {
        conn.close(VarInt::from_u32(0), b"");
        return Err(error);
    }
    let Some(mut entry) = listener.adapter().enter(conn.remote_address(), None) else {
        conn.close(VarInt::from_u32(0), b"");
        return if listener.adapter().is_closed() {
            Err(io::ErrorKind::NotConnected.into())
        } else {
            Ok(None)
        };
    };
    entry.handshake_complete();
    let Ok(charge) = entry.reserve_memory(window) else {
        drop(entry);
        conn.close(VarInt::from_u32(0), b"");
        return Ok(None);
    };
    Ok(Some(start_service(
        conn,
        None,
        entry,
        listener.clone(),
        options,
        (window, charge),
        false,
    )))
}

pub use parts::ConnectionService as ConnService;

type Completion = tokio::sync::watch::Receiver<Option<std::time::Instant>>;
type EarlyStream = (Completion, (quinn::SendStream, quinn::RecvStream));

fn gated(io: PipeIo, mut completion: Completion) -> PipeIo {
    io.with_handshake_gate(async move {
        let time = completion
            .wait_for(Option::is_some)
            .await
            .map_err(io::Error::other)?;
        Ok(time.expect("completed handshake"))
    })
}

/// Serves `conn` for `listener`. `owned` is whether zmux accepted or dialed
/// the connection itself and so closes it once its last pipe is gone; a
/// connection a host handed over stays the host's to close.
fn start_service(
    conn: Connection,
    early: Option<EarlyStream>,
    entry: Entry,
    listener: Listener,
    options: &Options,
    (window, charge): (u64, MemoryCharge),
    owned: bool,
) -> ConnService {
    let options = options.clone();
    let window = ReceiveWindow::new(
        &conn,
        &options.windows,
        window,
        WindowCharge::Listener(charge),
    );
    ConnService::start(move |delivery| async move {
        let closing = conn.clone();
        let metadata = Handshake::of(&conn);
        let provenance = metadata.require_ticket_provenance(&listener);
        Box::pin(delivery.admit(
            listener,
            entry,
            move |first| async move {
                provenance?;
                let (handshake, (send, recv)) = match early {
                    Some((completion, pair)) => (Some(completion), pair),
                    None => (None, conn.accept_bi().await.map_err(io::Error::other)?),
                };
                let stream_id = u64::from(recv.id());
                let info = metadata.server_carrier_info_before(
                    &conn,
                    Some(stream_id),
                    zmux::PREFIX_TOKEN_LEN as u64,
                );
                let carrier_conn = conn.clone();
                let returned = conn.clone();
                let io = first
                    .prepare(QuinnSend::new(send), QuinnRecv::new(recv), move || {
                        let carrier = Carrier::make(
                            &carrier_conn,
                            &options.windows,
                            window,
                            handshake.map(|h| (h, options.plain_qmux_resumption)),
                            None,
                        );
                        if !owned {
                            carrier.inner.close.leave_to_host();
                        }
                        (QuinnStreams(carrier_conn), carrier.inner)
                    })
                    .with_connection(Arc::new(conn))
                    .with_on_return(move || {
                        if owned {
                            returned.close(VarInt::from_u32(0), b"");
                        }
                    });
                Ok((info, io))
            },
            move || {
                if owned {
                    closing.close(VarInt::from_u32(0), b"");
                }
            },
        ))
        .await;
    })
}

#[cfg(test)]
use zmux::{ClockDomain, MonotonicClock};

#[cfg(test)]
#[path = "../../../tests/common/clock.rs"]
mod test_clock;

/// The QUIC connection of a stream the listener's fallback took over
/// ([`zmux::ListenerConfig::fallback`]) from [`serve`] or
/// [`serve_connection`]: its first bidirectional stream, as
/// [`Takeover::into_stream`] gives it. The connection is closed once the
/// fallback's future completed, unless the host detached the takeover
/// ([`Takeover::detach`]): it is then the host's to close (it is closed
/// as well once every handle of it and every stream of it is dropped).
#[must_use]
pub fn takeover_connection(takeover: &Takeover) -> Option<Connection> {
    takeover.connection()?.downcast_ref::<Connection>().cloned()
}

/// A QUIC connection whose streams carry zmux pipes and lanes (see the
/// crate documentation). Cheap to clone; receivers run while the connection
/// is open and a clone or pipe is alive. [`Carrier::borrow`] leaves close
/// authority with the host.
///
/// A pipe holds the connection until its session is done with it: every
/// pipe's inbound side ended (the peer read the zmux `CONNECTION_CLOSE` and
/// ended its stream) or its linger timeout passed, so a QUIC close, which
/// discards what the peer has not acknowledged, never cuts off the zmux
/// close or the data before it: after a graceful end it holds it on until the peer
/// acknowledged the pipe's stream, for at most
/// [`DRAIN_LIMIT`](zmux::adapter::DRAIN_LIMIT) (the pipe's drain,
/// [`PipeIo::with_drain`]). The connection is then closed with the
/// application error code of the `CONNECTION_CLOSE` that ended the last
/// session on it (sent or received), so that what sees only QUIC sees that
/// code; 0 after any other end, and for a connection that never carried a
/// session. zmux tells the code of every pipe it is done with, 0 for a pipe
/// removed while its session goes on or one that never carried a session;
/// on a connection several sessions share, the last of them decides.
#[derive(Clone)]
#[must_use = "the accept loop stops once the carrier and its pipes are gone"]
pub struct Carrier {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Carrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Carrier")
            .field("connection", &self.inner.conn.stable_id())
            .finish()
    }
}

struct Inner {
    physical: Arc<parts::Physical>,
    conn: Connection,
    /// The connection's receive window, charged to its listener or to the
    /// sessions its pipes carry.
    window: Arc<ReceiveWindow>,
    /// The connection's ALPN identifier, where the crypto layer reports it.
    alpn: Option<String>,
    /// The server name the client sent, where the crypto layer reports it.
    server_name: Option<String>,
    /// Streams of pipes the peer opened, without a listener (made pipes
    /// when taken, so that the queue holds no reference to this state).
    accepted: parts::AcceptQueue<(Send, Recv)>,
    /// A server connection taken in 0-RTT: timestamp once its handshake
    /// completed; pipes opened before carry replayable data.
    handshake: Option<Completion>,
    /// Its 0-RTT data is bound to a plain QMux resumption context
    /// ([`Options::with_plain_qmux_resumption`]).
    plain_qmux_early: bool,
    /// The connection's QUIC datagrams, the channels of its pipes.
    datagrams: Arc<ConnectionDatagrams>,
    first: parts::FirstPrefix,
    close: parts::ConnectionClose,
    /// The borrowed lane receiver stops when the last carrier or pipe drops.
    _stop_borrowed_lanes: Option<tokio::sync::oneshot::Sender<()>>,
}

static BORROWED: LazyLock<Mutex<HashMap<usize, BorrowedBinding>>> = LazyLock::new(Mutex::default);

struct BorrowedBinding {
    carrier: Weak<Inner>,
    windows: LaneWindows,
    released: tokio::sync::watch::Receiver<()>,
}

/// Holds the binding's slot until both receive loops relinquish their queues.
struct BorrowedReceiver {
    id: usize,
    _released: tokio::sync::watch::Sender<()>,
}

impl Drop for BorrowedReceiver {
    fn drop(&mut self) {
        BORROWED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

impl Drop for Inner {
    /// No carrier and no pipe holds the connection any more: it closes with
    /// the last session's code (a no-op on one already closed).
    fn drop(&mut self) {
        self.close.close(|code| {
            self.conn
                .close(VarInt::from_u64(code).unwrap_or(VarInt::from_u32(0)), b"");
        });
    }
}

impl zmux::carrier::PoolConnection for Carrier {
    fn is_closed(&self) -> bool {
        self.inner.conn.close_reason().is_some()
    }

    async fn unavailable(&self) {
        tokio::select! {
            _ = self.inner.conn.closed() => {}
            () = self.inner.first.failed() => {}
        }
    }
}

impl Carrier {
    /// The carrier of `conn`, an established connection, without a
    /// listener; its accept loop starts here (inside a tokio runtime). The
    /// peer's pipes go to [`Carrier::accept_pipe`], and the
    /// connection's receive window is charged to the session its pipes
    /// carry. Make one carrier per connection: its lanes are recognised by
    /// it.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the actual receive window is missing or invalid.
    pub fn new(conn: Connection, options: &Options) -> io::Result<Self> {
        let window = options.windows.established_receive_window()?;
        let window = ReceiveWindow::new(&conn, &options.windows, window, WindowCharge::Sessions);
        Ok(Self::start(conn, None, options, window))
    }

    /// Binds zmux to an established client-side connection managed by the host.
    /// Open zmux pipes with [`Self::open_pipe`] or [`Self::open_pipe`].
    /// Reserve incoming unidirectional streams and QUIC datagrams for this
    /// binding. Use the same entry point for all bindings of the connection.
    /// Incoming bidirectional streams and connection shutdown remain with
    /// the host, and the connection's receive window stays as the host
    /// configured it. Live bindings on the same connection share one lane
    /// receiver, datagram router and carrier identity. A new binding may
    /// wait for the previous receiver to stop. Clones of its
    /// [`Self::datagrams`] keep that receiver's binding alive.
    ///
    /// # Errors
    /// Returns `NotConnected` if the connection has ended or `InvalidInput`
    /// if the actual receive window is missing or invalid or a live binding
    /// uses different lane windows.
    pub async fn borrow(conn: &Connection, options: &Options) -> io::Result<Self> {
        let window = options.windows.established_receive_window()?;
        let key = conn.stable_id();
        loop {
            // The registration must outlive the mutex guard during setup.
            let receiver;
            let mut released = {
                if conn.close_reason().is_some() {
                    return Err(io::ErrorKind::NotConnected.into());
                }
                let mut bindings = BORROWED.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(binding) = bindings.get(&key) {
                    if let Some(inner) = binding.carrier.upgrade() {
                        // Drop the lock first: this could be the last reference.
                        let same_windows = binding.windows == options.windows;
                        drop(bindings);
                        if !same_windows {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "QUIC connection binding uses different lane windows",
                            ));
                        }
                        return Ok(Self { inner });
                    }
                    binding.released.clone()
                } else {
                    let (released, watch) = tokio::sync::watch::channel(());
                    receiver = Arc::new(BorrowedReceiver {
                        id: key,
                        _released: released,
                    });
                    let (stop, stopped) = tokio::sync::oneshot::channel();
                    let carrier = Self::make(
                        conn,
                        &options.windows,
                        ReceiveWindow::fixed(conn, window, WindowCharge::Sessions),
                        None,
                        Some((stop, receiver.clone())),
                    );
                    let weak = Arc::downgrade(&carrier.inner);
                    bindings.insert(
                        key,
                        BorrowedBinding {
                            carrier: weak.clone(),
                            windows: options.windows,
                            released: watch,
                        },
                    );
                    drop(bindings);
                    let streams = QuinnStreams(conn.clone());
                    tokio::spawn(async move {
                        parts::accept_lanes(&streams, &weak, None, &PipeHint::default, async {
                            let _ = stopped.await;
                        })
                        .await;
                        drop(receiver);
                    });
                    return Ok(carrier);
                }
            };
            tokio::select! {
                _ = released.changed() => {}
                _ = conn.closed() => return Err(io::ErrorKind::NotConnected.into()),
            }
        }
    }

    /// The carrier of `conn` for `listener`: every stream the peer opens
    /// goes to [`Listener::handle_pipe`], and the connection's receive
    /// window is charged to the listener's budget while the carrier lives.
    ///
    /// # Errors
    ///
    /// The actual receive window is missing or invalid, or the listener's
    /// budget cannot cover it.
    pub fn with_listener(
        conn: Connection,
        listener: &Listener,
        options: &Options,
    ) -> io::Result<Self> {
        let window = options.windows.established_receive_window()?;
        let charge = listener.adapter().reserve_memory(window)?;
        let window = ReceiveWindow::new(
            &conn,
            &options.windows,
            window,
            WindowCharge::Listener(charge),
        );
        Ok(Self::start(conn, Some(listener.clone()), options, window))
    }

    /// The carrier of a connection dialed with `options`' transport
    /// configuration.
    fn start_own(conn: Connection, options: &Options) -> Self {
        let window = ReceiveWindow::new(
            &conn,
            &options.windows,
            options.windows.receive_window(),
            WindowCharge::Sessions,
        );
        Self::start(conn, None, options, window)
    }

    /// The independently owned carrier with its receivers started.
    fn start(
        conn: Connection,
        listener: Option<Listener>,
        options: &Options,
        window: Arc<ReceiveWindow>,
    ) -> Self {
        let carrier = Self::make(&conn, &options.windows, window, None, None);
        parts::start_receivers(QuinnStreams(conn), &carrier.inner, listener);
        carrier
    }

    /// Prepares a carrier before its streams or close authority are assigned.
    fn make(
        conn: &Connection,
        windows: &LaneWindows,
        window: Arc<ReceiveWindow>,
        handshake: Option<(Completion, bool)>,
        borrowed: Option<(tokio::sync::oneshot::Sender<()>, Arc<BorrowedReceiver>)>,
    ) -> Self {
        conn.set_max_concurrent_uni_streams(VarInt::from_u32(windows.lanes));
        let (stop_borrowed_lanes, receiver) = borrowed.unzip();
        let accepted = parts::AcceptQueue::default();
        if receiver.is_some() {
            // This binding leaves peer-opened bidirectional streams to the host.
            accepted.close();
        }
        let inner = Arc::new(Inner {
            conn: conn.clone(),
            physical: parts::Physical::of(conn),
            window,
            alpn: alpn(conn),
            server_name: Handshake::of(conn).server_name,
            accepted,
            plain_qmux_early: handshake.as_ref().is_some_and(|h| h.1),
            handshake: handshake.map(|h| h.0),
            datagrams: ConnectionDatagrams::with_receiver(
                conn.clone(),
                windows.max_udp_payload,
                receiver,
            ),
            first: parts::FirstPrefix::default(),
            close: parts::ConnectionClose::default(),
            _stop_borrowed_lanes: stop_borrowed_lanes,
        });
        Self { inner }
    }

    /// The QUIC connection, for its statistics and path.
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.inner.conn
    }

    /// The connection's QUIC datagrams as the datagram channels of its
    /// pipes: [`ConnectionDatagrams::dropped`] counts those that named no
    /// pipe.
    #[must_use]
    pub fn datagrams(&self) -> &Arc<ConnectionDatagrams> {
        &self.inner.datagrams
    }

    /// [`Carrier::open_pipe`] with `prefix` written first on the
    /// stream, before any zmux record: the bytes a server's admission reads
    /// ([`serve`]), such as a [`CarrierCredential::prefix`] for the
    /// connection's [`Handshake::carrier_info`]. Written as 1-RTT data on
    /// an established connection.
    ///
    /// # Errors
    ///
    /// `Other` when the stream cannot be opened or the prefix written.
    pub async fn open_pipe(&self, prefix: &[u8]) -> io::Result<PipeIo> {
        let first = self.inner.first.begin().await?;
        let (send, recv) = self.inner.conn.open_bi().await.map_err(io::Error::other)?;
        let mut send = Send::new(QuinnSend::new(send));
        let result = if prefix.is_empty() {
            Ok(())
        } else {
            send.get_mut()
                .stream
                .write_all(prefix)
                .await
                .map_err(io::Error::other)
        };
        first.finish(result)?;
        Ok(self.inner.pipe(send, Recv::new(QuinnRecv::new(recv))))
    }

    /// The next pipe the peer opened, on a carrier without a listener (for
    /// [`Session::start`]); `None` once the connection is closed.
    /// With a listener, the listener takes them. Pipes nobody takes wait,
    /// as many as the connection lets the peer open bidirectional streams
    /// (QUIC `MAX_STREAMS)`: an endpoint that never accepts pipes sets that
    /// to zero in its transport configuration.
    pub async fn accept_pipe(&self) -> Option<PipeIo> {
        let (send, recv) = self.inner.accepted.pop().await?;
        Some(self.inner.pipe(send, recv))
    }
}

impl Inner {
    fn id(&self) -> CarrierConnId {
        self.physical.id()
    }

    /// A pipe carrier on a bidirectional stream, with the connection's
    /// identity, lane opener and exporter. Its streams and lanes keep this
    /// state (and so the accept loop) alive.
    fn pipe(self: &Arc<Self>, send: Send, recv: Recv) -> PipeIo {
        let channel = self.datagrams.channel(send.get_ref().stream.id().into());
        self.pipe_with(send, recv, channel)
    }

    /// [`Inner::pipe`] with its datagram channel.
    fn pipe_with(self: &Arc<Self>, send: Send, recv: Recv, channel: Arc<QuicChannel>) -> PipeIo {
        // Holds the connection until the session is done with the pipe,
        // and gives the connection's close the session's code.
        let closer = self.clone();
        let opener = self.clone();
        // Does not keep the connection: gives no value once it is gone, nor
        // before a 0-RTT handshake completed (none once it failed).
        let exporter = Arc::downgrade(self);
        // The handshake notification task can lag a stream accepted in 1-RTT.
        let early_stream = recv.get_ref().stream.is_0rtt();
        let completed = self.handshake.clone().filter(|_| early_stream);
        let io = with_packet_counters(
            parts::pipe(send, recv, &self.window, self.clone()),
            self,
            |inner| &inner.conn,
        )
        .with_carrier_transport(zmux::CarrierKind::Quic, self.id())
        .with_datagram_channel(channel)
        .with_close_code(move |code| {
            closer.close.set_code(code.into_inner());
        });
        let state = zmux::TlsState::new(
            self.alpn.clone().map(String::into_bytes),
            self.server_name.clone(),
        );
        // Known from the ClientHello on, before a 0-RTT handshake completes:
        // a session configuration selects by them.
        let io = io.with_terminated_tls(move || Some(state.clone()));
        let io = match &self.alpn {
            Some(a) => io.with_protocol(a.clone()),
            None => io,
        };
        let io = match completed.clone() {
            Some(h) if h.borrow().is_some() => gated(io, h),
            // Opened in 0-RTT: replayable until the handshake completes.
            Some(h) => {
                let gate = h.clone();
                let io = io.with_early_data_in(move || {
                    let mut h = h.clone();
                    async move {
                        let _ = h.wait_for(Option::is_some).await;
                    }
                });
                let io = gated(io, gate);
                if self.plain_qmux_early {
                    io.with_plain_qmux_early_context()
                } else {
                    io
                }
            }
            None => io,
        };
        io.with_lane_opener(move || {
            let inner = opener.clone();
            async move {
                let send = inner.conn.open_uni().await.map_err(io::Error::other)?;
                Ok(parts::lane(QuinnSend::new(send), inner))
            }
        })
        .with_carrier_secure()
        .with_exporter(move |label, context, out| {
            completed.as_ref().is_none_or(|h| h.borrow().is_some())
                && exporter.upgrade().is_some_and(|inner| {
                    inner
                        .conn
                        .export_keying_material(out, label.as_bytes(), context)
                        .is_ok()
                })
        })
    }
}

/// What a connection's completed handshake negotiated, as far as the
/// crypto layer tells it (quinn's rustls one, with the `rustls-ring` or
/// `rustls-aws-lc-rs` feature); otherwise empty.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Handshake {
    /// The negotiated application protocol.
    pub alpn: Option<Vec<u8>>,
    /// The server name the client sent.
    pub server_name: Option<String>,
    early: Option<Arc<early_data::EarlyStreams>>,
}

impl Handshake {
    /// The handshake of `conn`.
    #[must_use]
    pub fn of(conn: &Connection) -> Self {
        let (data, early) = match conn.handshake_data() {
            Some(data) => match data.downcast::<ServerHandshake>() {
                Ok(tracked) => (tracked.inner, Some(tracked.early)),
                Err(data) => match data.downcast::<ClientHandshake>() {
                    Ok(tracked) => (tracked.inner, None),
                    Err(data) => (Some(data), None),
                },
            },
            None => (None, None),
        };
        #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
        if let Some(data) =
            data.and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        {
            return Self {
                alpn: data.protocol,
                server_name: data.server_name,
                early,
            };
        }
        #[cfg(not(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")))]
        let _ = data;
        Self {
            early,
            ..Self::default()
        }
    }

    /// What the handshake negotiated, for the carriers of a connection that
    /// runs `protocol`, the ALPN identifier reported where the crypto layer
    /// does not tell.
    #[must_use]
    pub fn tls_state(&self, protocol: &[u8]) -> zmux::TlsState {
        let alpn = self.alpn.clone().unwrap_or_else(|| protocol.to_vec());
        zmux::TlsState::new(Some(alpn), self.server_name.clone())
    }

    /// Validates a server connection's metadata for this listener.
    ///
    /// # Errors
    ///
    /// Ticket admission requires [`track_server_early_data`] on the endpoint.
    pub fn require_ticket_provenance(&self, listener: &Listener) -> io::Result<()> {
        if self.early.is_none()
            && listener
                .adapter()
                .admission()
                .is_some_and(zmux::Admission::requires_prefix_ticket)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "QUIC prefix ticket admission requires track_server_early_data on the server configuration",
            ));
        }
        Ok(())
    }

    /// Server-side metadata for a request stream. Use its QUIC stream ID when
    /// available. Without one, any observed 0-RTT request stream is ambiguous.
    /// Missing tracking is treated as early data. Set up host endpoints with
    /// [`track_server_early_data`].
    #[must_use]
    pub fn server_carrier_info(&self, conn: &Connection, stream: Option<u64>) -> CarrierInfo {
        self.server_carrier_info_before(conn, stream, u64::MAX)
    }

    fn server_carrier_info_before(
        &self,
        conn: &Connection,
        stream: Option<u64>,
        before: u64,
    ) -> CarrierInfo {
        let info = self.carrier_info(conn);
        match &self.early {
            Some(early) => {
                let early = early.clone();
                info.with_early_data_check(move || early.contains(stream, before))
            }
            None => info.with_early_data(),
        }
    }

    /// The admission metadata of a carrier of `conn` ([`CarrierInfo`]):
    /// the peer's address (also the source, which a listener sets), this
    /// handshake's ALPN identifier and server name, and the connection's
    /// TLS exporter.
    #[must_use]
    pub fn carrier_info(&self, conn: &Connection) -> CarrierInfo {
        let remote = conn.remote_address();
        let conn = conn.clone();
        CarrierInfo::new()
            .with_source(remote)
            .with_peer(remote)
            .with_alpn(self.alpn.as_deref())
            .with_server_name(self.server_name.as_deref())
            .with_prefix_binding(zmux::adapter::CarrierExporter::new(
                move |label, context, out| {
                    conn.export_keying_material(out, label.as_bytes(), context)
                        .is_ok()
                },
            ))
    }
}

/// The ALPN identifier the connection negotiated.
fn alpn(conn: &Connection) -> Option<String> {
    Handshake::of(conn)
        .alpn
        .map(|p| String::from_utf8_lossy(&p).into_owned())
}

/// A quinn connection's streams the peer opens (the shared QUIC receivers).
struct QuinnStreams(Connection);

impl parts::StreamConn for QuinnStreams {
    type Send = QuinnSend;
    type Recv = QuinnRecv;

    fn hints(&self, _: Option<&Listener>) -> impl Fn() -> PipeHint {
        let conn = self.0.clone();
        move || PipeHint::from_peer(conn.remote_address())
    }

    async fn accept_bi(&self) -> Option<(QuinnSend, QuinnRecv)> {
        let (send, recv) = self.0.accept_bi().await.ok()?;
        Some((QuinnSend::new(send), QuinnRecv::new(recv)))
    }

    async fn accept_uni(&self) -> Option<QuinnRecv> {
        self.0.accept_uni().await.ok().map(QuinnRecv::new)
    }
}

impl parts::CarrierState<QuinnSend, QuinnRecv> for Inner {
    fn pipe(self: &Arc<Self>, send: Send, recv: Recv) -> PipeIo {
        Inner::pipe(self, send, recv)
    }

    fn lane_reader(&self, recv: Recv) -> PipeIo {
        let early = recv.get_ref().stream.is_0rtt();
        let io = PipeIo::reader(recv).with_carrier_transport(self.kind(), self.id());
        match self.handshake.clone().filter(|_| early) {
            Some(h) => gated(io, h),
            None => io,
        }
    }

    fn window(&self) -> &Arc<ReceiveWindow> {
        &self.window
    }

    fn conn_id(&self) -> CarrierConnId {
        self.id()
    }

    fn close(&self) -> &parts::ConnectionClose {
        &self.close
    }

    fn kind(&self) -> zmux::CarrierKind {
        zmux::CarrierKind::Quic
    }

    fn accepted(&self) -> &parts::AcceptQueue<(Send, Recv)> {
        &self.accepted
    }
}

/// Installs on-demand packet counters from the Quinn connection, and lets the
/// accepting end follow a client that moves to another network. Quinn does not
/// show a client its own change of address: there the application calls
/// [`Session::network_changed`].
#[doc(hidden)]
#[must_use]
pub fn with_packet_counters<T: std::marker::Send + Sync + 'static>(
    io: PipeIo,
    owner: &Arc<T>,
    connection: fn(&T) -> &Connection,
) -> PipeIo {
    let key = connection(owner).stable_id();
    let identity = CarrierConnId::new(owner);
    let moves = connection(owner).side().is_server();
    let owner = Arc::downgrade(owner);
    let counted = owner.clone();
    let mut io = io.with_carrier_counters(zmux::CarrierSource::Quinn, move || {
        let owner = counted.upgrade()?;
        let path = connection(&owner).stats().path;
        Some(zmux::CarrierCounters::new(
            zmux::LossUnit::QuicPackets,
            path.sent_packets,
            path.lost_packets,
        ))
    });
    if moves {
        io = io.with_carrier_route(move || {
            let owner = owner.upgrade()?;
            let connection = connection(&owner);
            Some(zmux::CarrierRoute {
                local: None,
                remote: connection.remote_address(),
                rtt: connection.rtt(),
            })
        });
    }
    io.with_carrier_counter_identity::<Connection>(key, identity)
}

/// The QUIC datagrams of a connection as the datagram channels of its
/// stream pipes ([`parts::Datagrams`]): each starts with the pipe's QUIC
/// stream ID.
pub type ConnectionDatagrams = parts::Datagrams<QuinnDatagrams>;

/// The datagram channel of one pipe of a QUIC connection
/// ([`parts::Datagrams::channel`]).
pub type QuicChannel = parts::QuicChannel<QuinnDatagrams>;

impl parts::Datagrams<QuinnDatagrams> {
    /// The datagrams of `conn`, whose UDP payloads are at most
    /// `max_udp_payload` bytes ([`LaneWindows::max_udp_payload`]). Make one
    /// per connection: its receive loop takes every datagram of the
    /// connection.
    #[must_use]
    pub fn new(conn: Connection, max_udp_payload: u16) -> Arc<Self> {
        Self::with_receiver(conn, max_udp_payload, None)
    }

    fn with_receiver(
        conn: Connection,
        max_udp_payload: u16,
        receiver: Option<Arc<BorrowedReceiver>>,
    ) -> Arc<Self> {
        Self::with(QuinnDatagrams {
            conn,
            max_udp_payload,
            disabled: OnceLock::new(),
            receiver,
        })
    }
}

/// A quinn connection's QUIC datagrams ([`ConnectionDatagrams`]).
pub struct QuinnDatagrams {
    conn: Connection,
    max_udp_payload: u16,
    /// The connection's configuration disables QUIC datagrams (no receive
    /// buffer): quinn then sends none either.
    disabled: OnceLock<bool>,
    receiver: Option<Arc<BorrowedReceiver>>,
}

impl std::fmt::Debug for QuinnDatagrams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuinnDatagrams")
            .field("connection", &self.conn.stable_id())
            .finish_non_exhaustive()
    }
}

/// Larger than any QUIC datagram: the probe of whether the connection
/// disables them ([`QuinnDatagrams::max_datagram_size`]). Zeroes in a static,
/// so that the probe neither allocates nor takes stack.
static OVERSIZED_DATAGRAM: [u8; 1 << 16] = [0; 1 << 16];

impl parts::DatagramConn for QuinnDatagrams {
    fn datagram_limit(&self) -> Option<usize> {
        Some(parts::quic_datagram_limit(&self.conn, self.max_udp_payload))
    }

    fn max_datagram_size(&self) -> Option<usize> {
        let disabled = *self.disabled.get_or_init(|| {
            // Larger than any QUIC datagram: refused without being sent,
            // and refused first when the local configuration disables them.
            matches!(
                self.conn
                    .send_datagram(Bytes::from_static(&OVERSIZED_DATAGRAM)),
                Err(quinn::SendDatagramError::Disabled)
            )
        });
        if disabled {
            return None;
        }
        self.conn.max_datagram_size()
    }

    async fn send_datagram(&self, datagram: Bytes) -> io::Result<()> {
        self.conn
            .send_datagram_wait(datagram)
            .await
            .map_err(io::Error::other)
    }

    fn deliver(
        &self,
        demux: ChannelDemux,
    ) -> impl Future<Output = ()> + std::marker::Send + 'static {
        let conn = self.conn.clone();
        let receiver = self.receiver.clone();
        async move {
            while let Ok(d) = conn.read_datagram().await {
                demux.deliver(d);
            }
            drop(receiver);
        }
    }
}

/// `ZMUX_CARRIER_FAILED` as a QUIC application error code.
fn carrier_failed() -> VarInt {
    VarInt::from_u64(ApplicationErrorCode::ZMUX_CARRIER_FAILED.0).unwrap_or(VarInt::MAX)
}

/// A pipe's or lane's sending part ([`parts::QuicSend`]).
type Send = parts::QuicSend<QuinnSend>;
/// A pipe's receiving part ([`parts::QuicRecv`]).
type Recv = parts::QuicRecv<QuinnRecv>;

/// A quinn stream's sending part, which moves to the 1-RTT stream after a
/// 0-RTT rejection.
struct QuinnSend {
    stream: quinn::SendStream,
    /// The bootstrap stream of a 0-RTT connection: replaced if the server
    /// rejects 0-RTT.
    retry: Option<Arc<Retry>>,
}

impl QuinnSend {
    fn new(stream: quinn::SendStream) -> Self {
        Self {
            stream,
            retry: None,
        }
    }

    /// Moves to the 1-RTT stream once the pipe switched to it.
    fn follow(&mut self) {
        if let Some(r) = &self.retry
            && let Some(next) = r.take(|s| s.send.take())
        {
            self.stream = next;
            self.retry = None;
        }
    }
}

impl parts::SendPart for QuinnSend {
    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        self.follow();
        AsyncWrite::poll_write(Pin::new(&mut self.stream), cx, bytes)
    }

    /// One write of owned buffers (one lock of the connection), moving to
    /// the 1-RTT stream after a 0-RTT rejection.
    fn poll_send_bytes(
        &mut self,
        cx: &mut Context<'_>,
        chunks: &mut [Bytes],
    ) -> Poll<io::Result<usize>> {
        loop {
            self.follow();
            // Cancel safe: a write that is not ready took nothing, and
            // registered the waker.
            let polled = pin!(self.stream.write_chunks(chunks)).poll(cx);
            match polled {
                Poll::Ready(Ok(w)) => return Poll::Ready(Ok(w.bytes)),
                Poll::Ready(Err(e)) => match &self.retry {
                    Some(r) => match r.after_error(cx, true) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(After::Again) => {}
                        Poll::Ready(After::Swallow) => {
                            let n = chunks.iter_mut().map(|c| std::mem::take(c).len()).sum();
                            return Poll::Ready(Ok(n));
                        }
                        Poll::Ready(After::Fail) => return Poll::Ready(Err(e.into())),
                    },
                    None => return Poll::Ready(Err(e.into())),
                },
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.follow();
        AsyncWrite::poll_flush(Pin::new(&mut self.stream), cx)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(retry) = &self.retry {
            // Quinn checks the verdict inside write/reset, but finish does
            // not. Wait for the handoff decision and re-read the current half.
            let accepted = std::task::ready!(retry.poll_accepted(cx));
            self.follow();
            if !accepted && self.retry.is_some() {
                return Poll::Ready(Ok(()));
            }
        }
        AsyncWrite::poll_shutdown(Pin::new(&mut self.stream), cx)
    }

    fn reset(&mut self) {
        // A no-op on a rejected 0-RTT stream, whose ID quinn reuses.
        self.follow();
        let _ = self.stream.reset(carrier_failed());
    }

    fn stopped(&self) -> impl Future<Output = ()> + std::marker::Send + 'static {
        let stopped = self.stream.stopped();
        async move {
            let _ = stopped.await;
        }
    }
}

impl Drop for QuinnSend {
    fn drop(&mut self) {
        // A 1-RTT stream the pipe never moved to carries nothing: reset.
        if let Some(r) = self.retry.take() {
            r.drop_send();
        }
    }
}

/// A quinn stream's receiving part, which moves to the 1-RTT stream after
/// a 0-RTT rejection.
struct QuinnRecv {
    stream: quinn::RecvStream,
    retry: Option<Arc<Retry>>,
}

impl QuinnRecv {
    fn new(stream: quinn::RecvStream) -> Self {
        Self {
            stream,
            retry: None,
        }
    }
}

impl Drop for QuinnRecv {
    fn drop(&mut self) {
        if let Some(r) = self.retry.take() {
            r.drop_recv();
        }
    }
}

impl parts::RecvPart for QuinnRecv {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(r) = &self.retry
                && let Some(next) = r.take(|s| s.recv.take())
            {
                self.stream = next;
                self.retry = None;
            }
            match AsyncRead::poll_read(Pin::new(&mut self.stream), cx, buf) {
                Poll::Ready(Err(e)) => match &self.retry {
                    Some(r) => match r.after_error(cx, false) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(After::Again) => {}
                        Poll::Ready(After::Swallow | After::Fail) => return Poll::Ready(Err(e)),
                    },
                    None => return Poll::Ready(Err(e)),
                },
                other => return other,
            }
        }
    }

    fn stop(&mut self) {
        let _ = self.stream.stop(carrier_failed());
    }
}

/// The streams of a 0-RTT bootstrap pipe: when the server rejects 0-RTT,
/// nothing written reached it, and the pipe goes on on a new 1-RTT stream
/// (zmux writes everything again).
#[derive(Default)]
struct Retry {
    st: Mutex<RetryState>,
}

#[derive(Default)]
struct RetryState {
    /// Whether the server accepted 0-RTT, once known.
    accepted: Option<bool>,
    /// After a rejection: the session started writing again, so the pipe
    /// is on the 1-RTT stream from now on.
    switched: bool,
    send: Option<quinn::SendStream>,
    recv: Option<quinn::RecvStream>,
    /// The pipe's halves dropped: the 1-RTT stream's half of each is
    /// reset or stopped rather than kept (the report holds this state).
    send_dropped: bool,
    recv_dropped: bool,
    wakers: Vec<std::task::Waker>,
}

impl RetryState {
    fn watch(&mut self, cx: &Context<'_>) {
        if !self.wakers.iter().any(|w| w.will_wake(cx.waker())) {
            self.wakers.push(cx.waker().clone());
        }
    }
}

impl Retry {
    fn lock(&self) -> std::sync::MutexGuard<'_, RetryState> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The outcome, with the 1-RTT stream after a rejection.
    fn decide(&self, accepted: bool, streams: Option<(quinn::SendStream, quinn::RecvStream)>) {
        let wakers = {
            let mut st = self.lock();
            st.accepted = Some(accepted);
            if let Some((mut s, mut r)) = streams {
                // A half whose owner is gone fails at once, never kept for
                // as long as the report lives.
                if st.send_dropped {
                    let _ = s.reset(carrier_failed());
                } else {
                    st.send = Some(s);
                }
                if st.recv_dropped {
                    let _ = r.stop(carrier_failed());
                } else {
                    st.recv = Some(r);
                }
            }
            std::mem::take(&mut st.wakers)
        };
        for w in wakers {
            w.wake();
        }
    }

    /// The session writes again from its first record: from now on the
    /// pipe is the 1-RTT stream, or fails without one. Returns the 1-RTT
    /// stream's ID when this call switched to it.
    fn switch(&self) -> io::Result<Option<u64>> {
        let (wakers, id) = {
            let mut st = self.lock();
            if st.switched {
                return Ok(None);
            }
            let Some(id) = st.send.as_ref().map(|s| s.id().into()) else {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "no 1-RTT stream after the 0-RTT rejection",
                ));
            };
            if st.recv.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "no 1-RTT stream after the 0-RTT rejection",
                ));
            }
            st.switched = true;
            (std::mem::take(&mut st.wakers), id)
        };
        for w in wakers {
            w.wake();
        }
        Ok(Some(id))
    }

    /// The pipe's sending half is gone: its 1-RTT stream, if any, is reset.
    fn drop_send(&self) {
        let pending = {
            let mut st = self.lock();
            st.send_dropped = true;
            st.send.take()
        };
        if let Some(mut s) = pending {
            let _ = s.reset(carrier_failed());
        }
    }

    /// The pipe's receiving half is gone: its 1-RTT stream, if any, is
    /// stopped.
    fn drop_recv(&self) {
        let pending = {
            let mut st = self.lock();
            st.recv_dropped = true;
            st.recv.take()
        };
        if let Some(mut r) = pending {
            let _ = r.stop(carrier_failed());
        }
    }

    /// The 1-RTT half, once the pipe switched to it.
    fn take<T>(&self, f: impl FnOnce(&mut RetryState) -> Option<T>) -> Option<T> {
        let mut st = self.lock();
        if st.switched { f(&mut st) } else { None }
    }

    fn poll_accepted(&self, cx: &Context<'_>) -> Poll<bool> {
        let mut state = self.lock();
        if let Some(accepted) = state.accepted {
            Poll::Ready(accepted)
        } else {
            state.watch(cx);
            Poll::Pending
        }
    }

    /// After an error on the 0-RTT stream (`write`: of a write): what
    /// follows. `Again` once the pipe switched, `Swallow` for a write after
    /// a rejection and before the switch (what the session wrote then is
    /// written again from its start), `Fail` when the error stands;
    /// otherwise wait.
    fn after_error(&self, cx: &mut Context<'_>, write: bool) -> Poll<After> {
        let mut st = self.lock();
        match (st.accepted, st.switched) {
            (Some(true), _) => Poll::Ready(After::Fail),
            (Some(false), true) => Poll::Ready(if st.send.is_some() || st.recv.is_some() {
                After::Again
            } else {
                After::Fail
            }),
            (Some(false), false) if write => Poll::Ready(After::Swallow),
            _ => {
                // Polled again before the outcome: one waker per task.
                st.watch(cx);
                Poll::Pending
            }
        }
    }
}

/// What follows an error on a 0-RTT stream.
enum After {
    Again,
    Swallow,
    Fail,
}

/// A [`zmux::control::Candidate`] of [`zmux::CarrierKind::Quic`] for carrier modes,
/// where the client reaches the server directly: a new connection of
/// `endpoint` to `addr` ([`dial`]).
#[must_use]
pub fn candidate(
    endpoint: Endpoint,
    addr: impl tokio::net::ToSocketAddrs + Clone + std::marker::Send + Sync + 'static,
    server_name: &str,
    options: &Options,
) -> zmux::control::Candidate {
    let name: Arc<str> = server_name.into();
    let options = Arc::new(options.clone());
    zmux::control::Candidate::new(
        zmux::CarrierKind::Quic.name(),
        zmux::CarrierKind::Quic,
        zmux::CarrierOpener::single(move |request| {
            let mut options = options.clone();
            if options.credential.is_none() {
                Arc::make_mut(&mut options).credential = request.credential;
            }
            let (endpoint, name, options) = (endpoint.clone(), name.clone(), options.clone());
            let addr = addr.clone();
            async move { dial(&endpoint, addr, &name, &options).await }
        }),
    )
}

#[cfg(test)]
mod delivery_tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn early_uni_record_waits_for_the_connection_handshake() {
        let (clock, domain) = test_clock::ManualClock::domain(Duration::ZERO);
        let mut timers = clock.registrations();
        let mut config = zmux::Config::default();
        config.runtime.clock_domain = domain.clone();
        let limits = zmux::ListenerConfig::default();
        let record = limits.limits.first_record_timeout;
        let handshake = limits.limits.handshake_timeout.unwrap();
        let listener = Listener::new(config, limits).unwrap();
        let (send, recv) = tokio::sync::watch::channel(None);
        let (_peer, lane) = tokio::io::duplex(64);
        let io = gated(PipeIo::reader(lane), recv);
        let mut setup = pin!(listener.handle_pipe(io, PipeHint::default()));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(setup.as_mut().poll(&mut cx).is_pending());
        assert_eq!(timers.try_recv().unwrap(), domain.now() + handshake);
        clock.advance(record * 2);
        assert!(setup.as_mut().poll(&mut cx).is_pending());
        let completed = domain.now();
        send.send_replace(Some(completed));
        clock.advance(record / 2);
        assert!(setup.as_mut().poll(&mut cx).is_pending());
        assert_eq!(timers.try_recv().unwrap(), completed + record);
        clock.advance(record / 2);
        assert_eq!(setup.await, Err(zmux::HandleError::TimedOut));
    }

    #[tokio::test]
    async fn stopping_before_the_first_stream_releases_the_entry() {
        use tokio::sync::oneshot;

        tokio::time::timeout(Duration::from_secs(60), async {
            let mut limits = zmux::ListenerConfig::default();
            limits.limits.max_pending = Some(2);
            let listener = Listener::new(zmux::Config::default(), limits).unwrap();
            let peer = "127.0.0.1:0".parse().unwrap();
            let entry = listener.adapter().enter(peer, None).unwrap();
            let _other_entry = listener.adapter().enter(peer, None).unwrap();
            let (entered, pending) = oneshot::channel();
            let (close, closed) = oneshot::channel();
            let owner = listener.clone();
            let mut service = ConnService::start(|delivery| {
                delivery.admit::<QuinnStreams, Inner, _>(
                    owner,
                    entry,
                    |_| async {
                        entered.send(()).unwrap();
                        std::future::pending().await
                    },
                    || close.send(()).unwrap(),
                )
            });
            pending.await.unwrap();
            assert!(listener.adapter().enter(peer, None).is_none());
            service.stop_admission();
            service.admission_stopped().await;
            closed.await.unwrap();
            service.wait().await.unwrap();
            assert!(listener.adapter().enter(peer, None).is_some());
        })
        .await
        .expect("admission did not stop");
    }
}
