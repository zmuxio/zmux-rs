//! HTTP/3 request streams as zmux carriers over h3 and quinn: a pipe is one
//! HTTP/3 request, its request body the
//! client's outbound direction and its response body the client's inbound
//! direction (the server's the other way round). HTTP/3 reaches servers
//! through front ends, proxies and load balancers that forward HTTP/3
//! requests, where a plain QUIC carrier may not.
//!
//! The client ([`Carrier`]) reports the QUIC connection as the carrier
//! connection of its pipes and opens their lanes as further requests on it
//! (one lane per independently delivered carrier stream): the request streams of one
//! connection are delivered independently, so a loss on one lane does not
//! hold back the others. Lanes are opened by the client only: an HTTP/3
//! server cannot open request streams, so the server's outbound directions
//! stay on their pipes' own streams (lanes in both directions need
//! WebTransport). On the server ([`serve`], [`serve_connection`]) every
//! request of a connection is a carrier handed to a [`Listener`]
//! with the connection's identity, which tells a new session, a join and a
//! client lane apart by its first record.
//!
//! Nothing is answered on a request before its carrier is accepted
//! ([`serve_connection`]): by an admission (`ListenerConfig::admission`) on the
//! first bytes of its body, or else by the listener's first write or its
//! taking the carrier. Requests that carry no pipe go to
//! [`Options::fallback`]. A client writes the prefix of its credential,
//! such as a prefix authentication token, first on each request body
//! ([`Options::credential`]).
//!
//! What the carriers have:
//!
//! - no datagram channel: a session's datagrams ride zmux `DATAGRAM`
//!   records on the pipe's bodies. An ordinary POST request has no HTTP
//!   Datagram semantics, which the connection's SETTINGS
//!   (`SETTINGS_H3_DATAGRAM`) alone do not give it (RFC 9297 Section 2);
//! - the TLS 1.3 exporter of the QUIC connection (RFC 9001 Section 4), for
//!   [`zmux::PipeAuth#structfield.exporter`] and Bound joins (the carriers declare the
//!   secure carrier's Bound contract; the Binding names the connection, not
//!   the request stream); behind a front end that terminates TLS the two ends export
//!   different values, so such deployments use a PSK. The
//!   exporter does not keep the connection: once it is gone it gives no
//!   value ([`zmux::ExportError::Unavailable`]);
//! - a connection receive window sized for the lanes ([`Options`]),
//!   charged to the memory budget: the client's to the zmux session its
//!   pipes carry, the server's to the listener's while the connection is
//!   served;
//! - failure signalling: a sent body dropped without ending it is reset
//!   with `ZMUX_CARRIER_FAILED`; a dropped received body is cancelled by
//!   the transport with `STOP_SENDING(0)`. Either signals a failure; a request, its
//!   response or the connection that fails under a pipe is a failure of
//!   the pipe, and only the end of a body is its graceful end.
//!
//! The QUIC endpoints carry the HTTP/3 ALPN identifier `h3` ([`ALPN`]),
//! which names the HTTP layer; zmux's own identifiers do not apply.
#![cfg_attr(
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"),
    doc = " [`client_config`] and [`server_config`] set it and the transport"
)]
#![cfg_attr(
    not(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")),
    doc = " `client_config` and `server_config` set it and the transport"
)]
//! configuration ([`Options::transport_config`]).
//!
//! Each body write hands the HTTP/3 stream the session's buffers as they
//! are, as one DATA frame (payloads are not copied), and at most one
//! such write is in flight per body: a write returns once the
//! previous one was taken by the stream, which bounds what the carrier
//! holds to one write call.
//!
//! ```no_run
//! # async fn example(endpoint: quinn::Endpoint) -> Result<(), Box<dyn std::error::Error>> {
//! use zmux::{Config, PipeAuth};
//! use zmux_h3::Options;
//!
//! let uri: http::Uri = "https://example.com/zmux".parse()?;
//! let addr = "192.0.2.1:443";
//! let mut config = Config::default();
//! config.multipath.pipe_auth = PipeAuth{exporter:true,..Default::default()};
//! let pipe = zmux_h3::dial(&endpoint, addr, uri, &Options::default()).await?;
//! let session = zmux::Session::start(pipe, zmux::Role::Client, config).await?;
//! # drop(session);
//! # Ok(())
//! # }
//! ```
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use futures_util::future::{BoxFuture, FutureExt as _, Shared};
use h3::ConnectionState;
use h3::client::SendRequest;
#[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
use quinn::rustls;
use quinn::{Connection, Endpoint, VarInt};
use tokio::io::{AsyncRead, ReadBuf};
use zmux::ApplicationErrorCode;
use zmux::CarrierConnId;
use zmux::adapter::redirect::{self, RedirectError};
use zmux::adapter::{Admit, Entry};
use zmux::adapter::{ChunkBuf, ChunkWrite, MemoryCharge};
use zmux::{CarrierCredential, CarrierError, Listener, PipeHint, PipeIo};
pub use zmux_quinn::LaneWindows;
use zmux_quinn::parts::{ReceiveWindow, WindowCharge};

mod bounded;
pub use bounded::RecvStream;
use bounded::SendStream;

/// The HTTP/3 ALPN identifier, which the QUIC endpoints must carry.
pub const ALPN: &[u8] = b"h3";

type ClientSend = h3::client::RequestStream<SendStream<ChunkBuf>, ChunkBuf>;
type ClientRecv = h3::client::RequestStream<RecvStream, ChunkBuf>;
/// The sending half of a server's request stream: the response.
pub type ServerSend = h3::server::RequestStream<SendStream<ChunkBuf>, ChunkBuf>;
/// The receiving half of a server's request stream: the request body.
pub type ServerRecv = h3::server::RequestStream<RecvStream, ChunkBuf>;

/// The adapter's options: how the carriers size the connection's flow
/// control for lanes, and the fallback of requests.
#[derive(Clone)]
#[non_exhaustive]
pub struct Options {
    /// The windows; [`LaneWindows::lanes`] is the lanes that may be
    /// blocked at once. Lanes are requests, so the requests the peer may
    /// open at once (quinn's `max_concurrent_bidi_streams`) bound them too.
    pub windows: LaneWindows,
    /// Serves requests selected by `AdmissionVerdict::Fallback` and requests
    /// declined by the listener. Without a handler these requests receive 404.
    /// Explicit carrier takeovers go to [`zmux::ListenerConfig::fallback`].
    pub fallback: Option<Fallback>,
    /// Client: the credential whose prefix ([`CarrierCredential::prefix`], given
    /// the connection's [`zmux_quinn::Handshake::carrier_info`]) is written
    /// first on each request body that carries a pipe or a lane, for a
    /// server with an admission ([`zmux::ListenerConfig::admission`]; none
    /// by default).
    pub credential: Option<Arc<dyn CarrierCredential>>,
    /// Client: further fields of each request's head, a lane's included (none
    /// by default), such as those a gateway on the path asks for. Those that
    /// frame the message or belong to a connection fail the request with
    /// `InvalidInput`.
    pub headers: http::HeaderMap,
    /// Client: the TLS server name of the connections [`dial`] and
    /// [`candidate`] make, sent to the server and checked against its
    /// certificate (none by default: the host of the request's URI). The
    /// request names the URI's authority either way.
    pub server_name: Option<Arc<str>>,
    /// Client: the bound on a dial, from the QUIC connect to the request
    /// sent ([`dial`], the settings exchange of [`Carrier::new`]), and on a
    /// request's response head (default [`zmux::adapter::DIAL_TIMEOUT`],
    /// 10 s); one not done within it fails with `TimedOut`.
    pub timeout: std::time::Duration,
}

impl std::fmt::Debug for Options {
    /// Of the header fields only the names: a value may be a credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("windows", &self.windows)
            .field("fallback", &self.fallback)
            .field("credential", &self.credential)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .field("server_name", &self.server_name)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            windows: LaneWindows::default(),
            fallback: None,
            credential: None,
            headers: http::HeaderMap::new(),
            server_name: None,
            timeout: zmux::adapter::DIAL_TIMEOUT,
        }
    }
}

impl Options {
    /// The defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// With these windows.
    #[must_use]
    pub fn with_windows(mut self, windows: LaneWindows) -> Self {
        self.windows = windows;
        self
    }

    /// Serves the requests that carry no pipe with `fallback`.
    #[must_use]
    pub fn with_fallback(mut self, fallback: Fallback) -> Self {
        self.fallback = Some(fallback);
        self
    }

    /// With this bound on a dial ([`Options::timeout`]).
    #[must_use]
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Writes the prefix of `credential` first on each request body.
    #[must_use]
    pub fn with_credential(mut self, credential: Arc<dyn CarrierCredential>) -> Self {
        self.credential = Some(credential);
        self
    }

    /// With these further request fields ([`Options::headers`]).
    #[must_use]
    pub fn with_headers(mut self, headers: http::HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    /// Dials with the TLS server name `name` ([`Options::server_name`]).
    #[must_use]
    pub fn with_server_name(mut self, name: impl Into<Arc<str>>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    /// quinn's transport configuration for these options: the windows
    /// ([`LaneWindows::transport_config`]); the rest quinn's defaults.
    /// Build the endpoints' client and server configurations with it.
    #[must_use]
    pub fn transport_config(&self) -> quinn::TransportConfig {
        self.windows.transport_config()
    }
}

/// A quinn client configuration from a rustls one: the ALPN identifier
/// `h3` when it has none, and the transport configuration of `options`
/// ([`Options::transport_config`]).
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
    zmux::default_alpn(&mut tls.alpn_protocols, || vec![ALPN.to_vec()]);
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut c = quinn::ClientConfig::new(Arc::new(crypto));
    c.transport_config(Arc::new(options.transport_config()));
    Ok(c)
}

/// A quinn server configuration from a rustls one: the ALPN identifier
/// `h3` when it has none, and the transport configuration of `options`
/// ([`Options::transport_config`]). Early data is refused
/// (`max_early_data_size` 0): no request is taken from it.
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
    zmux::default_alpn(&mut tls.alpn_protocols, || vec![ALPN.to_vec()]);
    tls.max_early_data_size = 0;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut c = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    zmux_quinn::track_server_early_data(&mut c);
    c.transport_config(Arc::new(options.transport_config()));
    Ok(c)
}

/// `ZMUX_CARRIER_FAILED` as an HTTP/3 stream error code.
fn carrier_failed() -> h3::error::Code {
    h3::error::Code::from(ApplicationErrorCode::ZMUX_CARRIER_FAILED.0)
}

/// A carrier with the connection's identity and exporter, declared secure: QUIC protects
/// its records, and its Binding is the connection's, the same for each request stream of
/// it. The exporter reaches the connection through `owner`, the state that holds it, and
/// does not keep it: it gives no value once that state is gone.
fn with_connection<T: Send + Sync + 'static>(
    io: PipeIo,
    id: CarrierConnId,
    owner: &Arc<T>,
    conn: fn(&T) -> &Connection,
    handshake: &zmux_quinn::Handshake,
) -> PipeIo {
    let exporter = Arc::downgrade(owner);
    let tls = handshake.tls_state(b"h3");
    zmux_quinn::with_packet_counters(io, owner, conn)
        .with_carrier_transport(zmux::CarrierKind::Http3, id)
        .with_terminated_tls(move || Some(tls.clone()))
        .with_carrier_secure()
        .with_exporter(move |label, context, out| {
            exporter.upgrade().is_some_and(|owner| {
                conn(&owner)
                    .export_keying_material(out, label.as_bytes(), context)
                    .is_ok()
            })
        })
}

fn h3_error(e: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    let error = io::Error::new(io::ErrorKind::ConnectionReset, e);
    if matches!(
        error.get_ref().and_then(|e| e.downcast_ref()),
        Some(h3::error::StreamError::ConnectionError(_))
    ) {
        return CarrierError::connection(error).into();
    }
    error
}

// ---- client --------------------------------------------------------------

/// The client side of an HTTP/3 connection whose requests carry zmux pipes
/// and lanes (see the crate documentation). Cheap to clone. The HTTP/3
/// connection is driven while any clone, or any pipe or lane made from it,
/// is alive; once none is, its driver stops.
#[derive(Clone)]
#[must_use = "the connection is driven while the client and its pipes are alive"]
pub struct Carrier {
    inner: Arc<ClientInner>,
    request: Arc<ClientRequest>,
}

impl std::fmt::Debug for Carrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Carrier")
            .field("connection", &self.inner.conn.stable_id())
            .finish_non_exhaustive()
    }
}

struct ClientRequest {
    uri: http::Uri,
    timeout: std::time::Duration,
    credential: Option<Arc<dyn CarrierCredential>>,
    headers: http::HeaderMap,
}

static CLIENTS: LazyLock<Mutex<HashMap<usize, Weak<ClientInner>>>> = LazyLock::new(Mutex::default);

#[derive(PartialEq, Eq)]
struct HttpsOrigin {
    host: String,
    port: u16,
}

impl HttpsOrigin {
    fn from_uri(uri: &http::Uri) -> Option<Self> {
        let authority = uri.authority().filter(|a| !a.as_str().contains('@'))?;
        let host = authority.host();
        if uri.scheme_str() != Some("https") || host.is_empty() || host == "[]" {
            return None;
        }
        let suffix = &authority.as_str()[host.len()..];
        let port = if suffix.is_empty() {
            443
        } else {
            let digits = suffix.strip_prefix(':')?;
            if !digits.bytes().all(|digit| digit.is_ascii_digit()) {
                return None;
            }
            digits.parse().ok()?
        };
        (port != 0).then(|| Self {
            host: host.to_ascii_lowercase(),
            port,
        })
    }
}

#[derive(Debug)]
struct GoAway;

impl std::fmt::Display for GoAway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HTTP/3 peer refused new requests")
    }
}

impl std::error::Error for GoAway {}

fn open_error(error: h3::error::StreamError) -> io::Error {
    match error {
        h3::error::StreamError::RemoteClosing => h3_error(GoAway),
        h3::error::StreamError::Undefined(cause) if cause.is::<GoAway>() => h3_error(GoAway),
        other => h3_error(other),
    }
}

type Setup = Shared<BoxFuture<'static, Result<Arc<ClientDriver>, Arc<io::Error>>>>;

struct ClientInner {
    physical: Arc<zmux_quinn::parts::Physical>,
    conn: Connection,
    origin: HttpsOrigin,
    handshake: zmux_quinn::Handshake,
    /// The connection's receive window, charged to the sessions its pipes
    /// carry; the one it started with and its bounds tell bindings apart.
    window: Arc<ReceiveWindow>,
    windows: (u64, LaneWindows),
    driver: Setup,
    first: zmux_quinn::parts::FirstPrefix,
}

struct ClientDriver {
    draining: bounded::Draining,
    send: SendRequest<bounded::OpenStreams, ChunkBuf>,
    task: tokio::task::AbortHandle,
}

impl Drop for ClientDriver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Drop for ClientInner {
    fn drop(&mut self) {
        let mut clients = CLIENTS.lock().unwrap_or_else(PoisonError::into_inner);
        let key = self.conn.stable_id();
        if clients
            .get(&key)
            .is_some_and(|owner| std::ptr::eq(owner.as_ptr(), self))
        {
            clients.remove(&key);
        }
    }
}

/// Shared setup for adapters that created the QUIC connection themselves.
#[doc(hidden)]
pub mod __private {
    use super::{Carrier, Connection, Options, io};

    /// Transfer connection shutdown to the HTTP/3 driver.
    pub async fn own_connection(
        conn: Connection,
        uri: http::Uri,
        options: &Options,
    ) -> io::Result<Carrier> {
        Carrier::bind(conn, uri, options, options.windows.receive_window(), true).await
    }
}

impl zmux::carrier::PoolConnection for Carrier {
    fn is_closed(&self) -> bool {
        self.inner.conn.close_reason().is_some()
    }

    async fn unavailable(&self) {
        if let Ok(driver) = self.inner.driver() {
            tokio::select! {
                _ = driver.draining.clone() => {}
                _ = self.inner.conn.closed() => {}
                () = self.inner.first.failed() => {}
            }
        }
    }
}

impl Carrier {
    /// Binds a request URI to an established, host-owned QUIC connection.
    /// All live bindings of this connection share one HTTP/3 driver.
    /// Keep a binding while opening requests.
    /// The application authorizes the initial authority and owns QUIC close.
    ///
    /// # Errors
    /// `InvalidInput` for a URI outside the connection's HTTPS authority,
    /// a missing or invalid actual receive window, or different settings
    /// from an existing binding.
    /// `ConnectionReset` or `TimedOut` if HTTP/3 initialization fails.
    pub async fn new(conn: Connection, uri: http::Uri, options: &Options) -> io::Result<Self> {
        let window = options.windows.established_receive_window()?;
        Self::bind(conn, uri, options, window, false).await
    }

    async fn bind(
        conn: Connection,
        uri: http::Uri,
        options: &Options,
        window: u64,
        owns_close: bool,
    ) -> io::Result<Self> {
        let origin = HttpsOrigin::from_uri(&uri).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP/3 requires an HTTPS authority",
            )
        })?;
        let inner = ClientInner::bind(conn, origin, (window, options.windows), owns_close)?;
        zmux::adapter::within(options.timeout, async {
            inner
                .driver
                .clone()
                .await
                .map_err(|error| io::Error::new(error.kind(), error))
        })
        .await?;
        let request = Arc::new(ClientRequest {
            uri,
            timeout: options.timeout,
            credential: options.credential.clone(),
            headers: options.headers.clone(),
        });
        Ok(Self { inner, request })
    }

    /// The QUIC connection, for its own features (statistics, path,
    /// close).
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.inner.conn
    }

    /// Whether the peer's HTTP/3 SETTINGS and QUIC transport both allow
    /// sending HTTP Datagrams. The pipes do not use them: their datagrams
    /// ride records.
    #[must_use]
    pub fn http_datagrams(&self) -> bool {
        self.inner
            .driver()
            .is_ok_and(|driver| driver.send.settings().enable_datagram())
            && self.inner.conn.max_datagram_size().is_some()
    }

    /// A new pipe on a request of the connection: the bootstrap carrier of
    /// a session this endpoint starts, or a pipe it joins. Returns once the
    /// request was sent (its response is awaited by the pipe's reads).
    ///
    /// # Errors
    ///
    /// `InvalidInput` when `uri` makes no valid request, the carrier
    /// credential's error when its prefix cannot be made, and
    /// `ConnectionReset` when the request cannot be sent.
    pub async fn open_pipe(&self, request: &zmux::DialRequest) -> io::Result<PipeIo> {
        if request.split || request.direction != zmux::PipeDirection::Bidi {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "this carrier requires both halves",
            ));
        }
        let inner = &self.inner;
        let credential = request
            .resolve_credential(self.request.credential.as_ref())
            .cloned();
        let (send, recv) = self.request(credential.as_deref()).await?;
        let opener = self.clone();
        let (left, response) = tokio::sync::oneshot::channel();
        let mut reader = BodyReader::client(recv, inner.clone(), self.request.timeout);
        reader.left = Some(left);
        let (r, w) = paired(
            reader,
            BodyWriter::new(SendHalf::Client(send), Some(inner.clone() as Keep)),
        );
        let io = inner
            .window
            .charge(PipeIo::from_chunk_halves(r, w))
            .with_drain(drain(response, inner.clone()), zmux::adapter::DRAIN_LIMIT)
            .with_lane_opener(move || {
                let carrier = opener.clone();
                let credential = credential.clone();
                async move {
                    let (send, recv) = carrier.request(credential.as_deref()).await?;
                    // The response stays open, unread: stopping it would make
                    // the server drop the request before the lane is routed.
                    let mut lane =
                        BodyWriter::new(SendHalf::Client(send), Some(carrier.inner as Keep));
                    lane.response = Some(recv);
                    Ok(zmux::adapter::Lane::from_chunks(lane))
                }
            });
        Ok(with_connection(
            io,
            inner.id(),
            inner,
            |c| &c.conn,
            &inner.handshake,
        ))
    }
}

impl ClientInner {
    fn bind(
        conn: Connection,
        origin: HttpsOrigin,
        windows: (u64, LaneWindows),
        owns_close: bool,
    ) -> io::Result<Arc<Self>> {
        let key = conn.stable_id();
        let mut clients = CLIENTS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(inner) = clients.get(&key).and_then(Weak::upgrade) {
            drop(clients);
            if inner.origin != origin || inner.windows != windows {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "HTTP/3 connection binding differs",
                ));
            }
            return Ok(inner);
        }
        let handshake = zmux_quinn::Handshake::of(&conn);
        let physical = zmux_quinn::parts::Physical::of(&conn);
        let driver = Self::start_driver(conn.clone(), owns_close, physical.id())
            .map(|result| result.map(Arc::new).map_err(Arc::new))
            .boxed()
            .shared();
        let inner = Arc::new(Self {
            origin,
            handshake,
            window: ReceiveWindow::new(&conn, &windows.1, windows.0, WindowCharge::Sessions),
            windows,
            physical,
            driver,
            conn,
            first: zmux_quinn::parts::FirstPrefix::default(),
        });
        clients.insert(key, Arc::downgrade(&inner));
        drop(clients);

        Ok(inner)
    }

    async fn start_driver(
        conn: Connection,
        owns_close: bool,
        id: CarrierConnId,
    ) -> io::Result<ClientDriver> {
        let (stop, draining) = tokio::sync::oneshot::channel();
        let draining = draining.shared();
        let (mut driver, send) = h3::client::builder()
            .enable_datagram(true)
            .max_field_section_size(bounded::MAX_FIELD_SECTION)
            .build::<_, _, ChunkBuf>(bounded::Connection::client(
                conn,
                owns_close,
                draining.clone(),
            ))
            .await
            .map_err(h3_error)?;
        let task = tokio::spawn(async move {
            let mut stop = Some(stop);
            let error = poll_fn(|cx| {
                let result = driver.poll_close(cx);
                if driver.is_closing()
                    && let Some(stop) = stop.take()
                {
                    let _ = stop.send(());
                }
                result
            })
            .await;
            if !error.is_h3_no_error() {
                id.connection_failed(h3_error(error));
            }
        })
        .abort_handle();
        Ok(ClientDriver {
            draining,
            send,
            task,
        })
    }

    fn driver(&self) -> io::Result<&ClientDriver> {
        self.driver
            .peek()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .as_deref()
            .map_err(|error| io::Error::new(error.kind(), error.clone()))
    }

    fn id(&self) -> CarrierConnId {
        self.physical.id()
    }
}

impl Carrier {
    /// Opens the request body, writes its credential prefix, and returns its
    /// two halves. The HTTP/3 driver belongs to the connection.
    async fn request(
        &self,
        credential: Option<&dyn CarrierCredential>,
    ) -> io::Result<(ClientSend, ClientRecv)> {
        // Resolve the presentation before consuming an HTTP stream slot.
        let prefix = credential
            .map(|c| c.prefix(&self.inner.handshake.carrier_info(&self.inner.conn)))
            .transpose()?;
        let mut request = http::Request::post(self.request.uri.clone())
            .body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        zmux_http_head::add_headers(request.headers_mut(), &self.request.headers, &[])?;
        let prefix = prefix.filter(|p| !p.is_empty());
        let first = self.inner.first.begin().await?;
        let stream = self
            .inner
            .driver()?
            .send
            .clone()
            .send_request(request)
            .await
            .map_err(open_error)?;
        let (mut send, recv) = stream.split();
        if let Some(prefix) = prefix {
            let mut data = ChunkBuf::new();
            data.push(Bytes::from(prefix));
            first.finish(send.send_data(data).await.map_err(h3_error))?;
        } else {
            first.finish(Ok(()))?;
        }
        Ok((send, recv))
    }
}

/// A carrier over a new HTTP/3 connection of `endpoint` (its default
#[cfg_attr(
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"),
    doc = " client configuration, with the ALPN identifier `h3`: [`client_config`])"
)]
#[cfg_attr(
    not(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")),
    doc = " client configuration, with the ALPN identifier `h3`: `client_config`)"
)]
/// to `addr`, verified for [`Options::server_name`], by default the host of
/// `uri`: a request to `uri`. For
/// [`zmux::control::SessionController`] and [`zmux::Membership::begin_change`]; to open more pipes
/// on one connection, make a [`Carrier`] instead.
///
/// # Errors
///
/// `InvalidInput` when the endpoint refuses the connection's parameters (a
/// server name that is not valid among them), the QUIC handshake's
/// failure, and the errors of [`Carrier::new`] and
/// [`Carrier::open_pipe`].
pub async fn dial(
    endpoint: &Endpoint,
    addr: impl tokio::net::ToSocketAddrs,
    uri: http::Uri,
    options: &Options,
) -> io::Result<PipeIo> {
    dial_request(endpoint, addr, uri, options, zmux::DialRequest::bidi()).await
}

/// The TLS server name of `uri`'s host: an IPv6 address without the
/// brackets it has in a URI.
fn tls_name(uri: &http::Uri) -> &str {
    let host = uri.host().unwrap_or("localhost");
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

async fn dial_request(
    endpoint: &Endpoint,
    addr: impl tokio::net::ToSocketAddrs,
    uri: http::Uri,
    options: &Options,
    request: zmux::DialRequest,
) -> io::Result<PipeIo> {
    // Boxed: the handshake, settings exchange and request together are a
    // large future, made once per dial.
    zmux::adapter::within(
        options.timeout,
        Box::pin(async {
            let name = options
                .server_name
                .as_deref()
                .unwrap_or_else(|| tls_name(&uri));
            let ipv4_only = endpoint.local_addr()?.is_ipv4();
            let addresses: Vec<_> = tokio::net::lookup_host(addr).await?.collect();
            let open = || async {
                let conn = zmux::__private::connect_host(
                    &addresses[..],
                    |addr| !ipv4_only || addr.is_ipv4(),
                    |address| async move {
                        endpoint
                            .connect(address, name)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
                            .await
                            .map_err(io::Error::other)
                    },
                )
                .await?;
                __private::own_connection(conn, uri.clone(), options)
                    .await?
                    .open_pipe(&request)
                    .await
            };
            match open().await {
                Err(error) if matches!(error.get_ref(), Some(cause) if cause.is::<GoAway>()) => {
                    open().await
                }
                result => result,
            }
        }),
    )
    .await
}

// ---- server --------------------------------------------------------------

/// Serves the HTTP/3 connections `endpoint` accepts until `listener` is
/// closed or the endpoint is ([`serve_connection`] for each, in a task of
/// its own), their QUIC handshakes within the listener's limits
/// ([`zmux::adapter::ListenerAdapter::serve_connections`]). A connection that fails or sends no
/// request in time counts once, as [`zmux::adapter::SetupGuard`] says; its
/// requests enter the listener one by one.
pub async fn serve(listener: Listener, endpoint: Endpoint, options: Options) {
    let l = listener.clone();
    let endpoint = &endpoint;
    let window = options.windows.receive_window();
    l.adapter()
        .serve_connections(
            move || async move { endpoint.accept().await.map(Ok) },
            |incoming: quinn::Incoming, mut guard| {
                let charge = guard.reserve_memory(window);
                async move {
                    let charge = charge?;
                    let conn = incoming.await?;
                    guard.done();
                    Ok::<_, io::Error>((conn, charge))
                }
            },
            move |listener, (conn, charge): (Connection, _)| {
                let options = options.clone();
                async move {
                    let guard = listener.adapter().setup_guard();
                    let _ =
                        serve_reserved(&listener, conn, &options, guard, (window, charge)).await;
                }
            },
        )
        .await;
}

/// Serves one HTTP/3 connection (the ALPN identifier `h3`) until it ends:
/// every request is a carrier of the connection for
/// [`Listener::handle_pipe`], its body and its response's the two
/// directions. The connection's receive window is set for the lanes and
/// charged to the listener's budget meanwhile.
///
/// Each request takes its slot ([`ListenerAdapter::enter`](zmux::adapter::ListenerAdapter::enter); the source is
/// the client a trusted intermediary reports in a forwarding header
/// field, else the connection's peer); refused, it goes to
/// [`Options::fallback`] untouched.
/// Nothing is answered before the carrier is accepted:
///
/// - With the listener's admission ([`zmux::ListenerConfig::admission`]),
///   up to its `peek` bytes of the request
///   body are read first, within its peek timeout, and decided on with the
///   request's head (`&http::request::Parts` as the
///   [`zmux::CarrierInfo::with_request`] value) and the connection's
///   metadata ([`zmux_quinn::Handshake::carrier_info`]). `Accept(k)`
///   answers 200 and hands the carrier to the listener, the prefix after
///   `k` bytes in front; `Takeover`, with a
///   listener's fallback ([`zmux::ListenerConfig::fallback`]), answers 200
///   and hands the carrier to it as a [`zmux::Takeover`] (request body in,
///   every byte read replayed, response body out, each half closed on its
///   own; the halves keep the connection's state, so a detached one
///   outlives the request's task). Without a byte-stream target `Takeover`
///   stalls. `Fallback` hands the request to [`Options::fallback`] with
///   every byte read ([`FallbackRequest`]), or answers 404 without one;
///   `Stall` reads and discards the body for a
///   stall's duration (or until it ends) and then resets the request
///   without a response; `Close` resets it at once.
/// - Without, 200 is answered when the listener first writes on the
///   carrier or has taken it (a lane, which it never writes on); a
///   carrier the listener does not take, with nothing written, goes to
///   [`Options::fallback`] (the body bytes the listener read are not
///   given back), or is answered with 404.
///
/// The connection's handshake is complete before its requests are read:
/// no request is taken from early data.
///
/// Requests are served one by one: a request refused at a limit, one the
/// listener does not take and a closed listener are answered as that request
/// (an HTTP response or a reset of its stream) and never end the call. The
/// call reports only the end of the HTTP/3 connection.
///
/// # Errors
///
/// `ConnectionReset` when the HTTP/3 connection fails or ends with an
/// error; a request's failure ends only that request. A connection closed
/// normally (`H3_NO_ERROR`, or after a GOAWAY once its requests are done)
/// is `Ok`. An exhausted listener memory budget refuses the connection.
/// A missing or invalid actual receive window or missing QUIC early-data
/// provenance tracking with ticket admission returns `InvalidInput`.
pub async fn serve_connection(
    listener: &Listener,
    conn: Connection,
    options: &Options,
) -> io::Result<()> {
    let window = options.windows.established_receive_window()?;
    let mut guard = listener.adapter().setup_guard();
    let charge = guard.reserve_memory(window)?;
    serve_reserved(listener, conn, options, guard, (window, charge)).await
}

async fn serve_reserved(
    listener: &Listener,
    conn: Connection,
    options: &Options,
    guard: zmux::adapter::SetupGuard,
    (window, charge): (u64, MemoryCharge),
) -> io::Result<()> {
    let first_by = guard.deadline();
    // Held until the first request's head: from then on each request counts
    // for itself.
    let unused = Arc::new(Unused(Mutex::new(Some(guard))));
    let handshake = zmux_quinn::Handshake::of(&conn);
    if let Err(error) = handshake.require_ticket_provenance(listener) {
        conn.close(VarInt::from_u32(0), b"");
        return Err(error);
    }
    let shared = Arc::new(Served {
        listener: listener.clone(),
        physical: zmux_quinn::parts::Physical::of(&conn),
        handshake,
        conn: conn.clone(),
        fallback: options.fallback.clone(),
        window: ReceiveWindow::new(
            &conn,
            &options.windows,
            window,
            WindowCharge::Listener(charge),
        ),
        connection: Mutex::new(None),
    });
    let request_stop = bounded::RequestStop::default();
    let mut h3 = h3::server::builder()
        .enable_datagram(true)
        .max_field_section_size(bounded::MAX_FIELD_SECTION)
        .build::<_, ChunkBuf>(bounded::Connection::serving(
            conn.clone(),
            request_stop.clone(),
        ))
        .await
        .map_err(h3_error)?;
    // A request's head arrives within the handshake timeout, and so does
    // the connection's first one: a peer that opens streams and sends no
    // HEADERS holds neither tasks nor the connection beyond it.
    let clock = listener.adapter().clock_domain();
    {
        let (conn, unused, clock) = (conn.clone(), unused.clone(), clock.clone());
        tokio::spawn(async move {
            // Gone with the connection: no wait for a closed one.
            if zmux::__private::while_open(conn.closed(), clock.sleep_until(first_by))
                .await
                .is_none()
            {
                return;
            }
            if let Some(unused) = unused.take() {
                drop(unused);
                conn.close(VarInt::from_u32(0x0100), b"no request in time");
            }
        });
    }
    loop {
        let pending = match h3.accept().await {
            Ok(Some(pending)) => pending,
            Ok(None) => break,
            // The peer's (or this side's) normal close of the connection.
            Err(e) if e.is_h3_no_error() => break,
            Err(e) => {
                let error = CarrierError::from(h3_error(e));
                shared.id().connection_failed(error.clone());
                return Err(error.into());
            }
        };
        let (stopped, fallback_stop) = request_stop.take();
        let shared = shared.clone();
        let unused = unused.clone();
        let clock = clock.clone();
        let deadline = listener.adapter().handshake_deadline();
        tokio::spawn(async move {
            let Some(Ok((head, stream))) =
                zmux::__private::while_open(clock.sleep_until(deadline), pending.resolve_request())
                    .await
            else {
                return;
            };
            if let Some(connection) = unused.take() {
                connection.done();
            }
            let (mut send, mut recv) = stream.split();
            if zmux::adapter::forwarded_early_data(head.headers()) {
                // Forwarded from TLS early data: no carrier is taken from
                // it.
                shared.listener.adapter().count_setup_failure();
                let mut resp = http::Response::new(());
                *resp.status_mut() = http::StatusCode::TOO_EARLY;
                if send.send_response(resp).await.is_ok() {
                    let _ = send.finish().await;
                }
                // The answer is complete: the rest of the body is not wanted, which is
                // no error of the request (RFC 9114 Section 4.1).
                recv.stop_sending(h3::error::Code::H3_NO_ERROR);
                return;
            }
            let peer = shared.conn.remote_address();
            let source = shared.source(head.headers());
            let Some(entry) = shared.listener.adapter().enter(peer, Some(source)) else {
                // Not taken, nothing answered: to the fallback.
                shared
                    .fall_back(head, Bytes::new(), send, recv, fallback_stop)
                    .await;
                return;
            };
            if shared.listener.adapter().admission().is_some() {
                shared
                    .admit(entry, head, send, recv, stopped, fallback_stop)
                    .await;
            } else {
                shared
                    .serve_unadmitted(entry, head, send, recv, stopped, fallback_stop)
                    .await;
            }
        });
    }
    // The HTTP/3 connection (its control stream) lives on with the requests
    // still served: it goes with the last of them.
    *shared
        .connection
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(h3));
    Ok(())
}

/// The setup of a served connection that has not sent a request yet.
struct Unused(Mutex<Option<zmux::adapter::SetupGuard>>);

impl Unused {
    fn take(&self) -> Option<zmux::adapter::SetupGuard> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

/// What the requests of one served connection share.
struct Served {
    listener: Listener,
    physical: Arc<zmux_quinn::parts::Physical>,
    handshake: zmux_quinn::Handshake,
    conn: Connection,
    fallback: Option<Fallback>,
    /// The connection's receive window, in the listener's budget until the
    /// last of its requests ends (not only its accept loop).
    window: Arc<ReceiveWindow>,
    /// The HTTP/3 connection once it accepts no more requests.
    connection: Mutex<Option<Box<dyn std::any::Any + Send>>>,
}

impl Served {
    fn id(&self) -> CarrierConnId {
        self.physical.id()
    }

    /// The source of a request with `headers`: the client a trusted
    /// intermediary reports in its forwarding header field
    /// ([`zmux::TrustedProxies::source`]), else the connection's peer.
    fn source(&self, headers: &http::HeaderMap) -> SocketAddr {
        self.listener
            .adapter()
            .trusted_proxies()
            .source(self.conn.remote_address(), headers)
    }

    fn connected(self: &Arc<Self>, io: PipeIo) -> PipeIo {
        with_connection(io, self.id(), self, |s| &s.conn, &self.handshake)
    }

    async fn handle(self: &Arc<Self>, io: PipeIo, entry: Entry, stopped: bounded::Stopped) -> bool {
        let io = self.connected(io);
        self.listener
            .adapter()
            .setup_until(io, PipeHint::from_entry(entry), stopped)
            .await
            .is_some()
    }

    /// A request the listener does not get: to the fallback, or 404.
    async fn fall_back(
        &self,
        head: http::Request<()>,
        prefix: Bytes,
        mut send: ServerSend,
        recv: ServerRecv,
        fallback_stop: bounded::FallbackStop,
    ) {
        if let Some(f) = &self.fallback {
            let listener = self.listener.clone();
            fallback_stop.bind(async move { listener.adapter().closed().await });
            let peer = self.source(head.headers());
            f.serve(FallbackRequest {
                head,
                prefix,
                send,
                recv,
                peer,
            })
            .await;
        } else {
            let mut resp = http::Response::new(());
            *resp.status_mut() = http::StatusCode::NOT_FOUND;
            if send.send_response(resp).await.is_ok() {
                let _ = send.finish().await;
            }
        }
    }

    /// The admission of one request ([`serve_connection`]).
    async fn admit(
        self: &Arc<Self>,
        mut entry: Entry,
        head: http::Request<()>,
        mut send: ServerSend,
        recv: ServerRecv,
        mut stopped: bounded::Stopped,
        fallback_stop: bounded::FallbackStop,
    ) {
        let mut reader = BodyReader::server(recv, Some((self.window.clone(), self.clone())));
        let (parts, ()) = head.into_parts();
        let admit = {
            let info = self
                .handshake
                .server_carrier_info(&self.conn, Some(send.send_id().into_inner()))
                .with_request_head(Arc::new(parts.clone()), |p, each| {
                    zmux::adapter::visit_fields(&p.headers, each);
                });
            let Some(verdict) = zmux::__private::while_open(
                &mut stopped,
                entry.decide_request(info, Some(&mut reader)),
            )
            .await
            else {
                return;
            };
            verdict
        };
        if matches!(admit, Admit::Accept(_) | Admit::TakeOver(_)) {
            // Keep the response writer's state out of the setup and takeover futures.
            let write = Box::pin(zmux::__private::while_open(
                &mut stopped,
                send.send_response(http::Response::new(())),
            ));
            let written = if matches!(admit, Admit::TakeOver(_)) {
                entry
                    .takeover_head(async { matches!(write.await, Some(Ok(()))) })
                    .await
            } else {
                matches!(entry.setup_step(write).await, Some(Some(Ok(()))))
            };
            if !written {
                return;
            }
        }
        match admit {
            Admit::Accept(rest) => {
                let (r, w) = paired(
                    reader,
                    BodyWriter::new(SendHalf::Server(send), Some(self.clone())),
                );
                self.handle(
                    PipeIo::from_chunk_halves(r, w).with_prefix(rest),
                    entry,
                    stopped,
                )
                .await;
            }
            Admit::TakeOver(prefix) => {
                // A carrier decided on its body, to the listener's
                // fallback: answered as an accepted one. Its halves keep
                // the connection's state: a detached carrier outlives this
                // request's task.
                let (r, w) = paired(
                    reader,
                    BodyWriter::new(SendHalf::Server(send), Some(self.clone())),
                );
                // Cut when the fallback's future returns the carrier
                // without a detach, wherever the host keeps the halves: a
                // response not ended is reset, the request body stopped.
                let (r, w, cut) = (Cut::new(r), Cut::new(w), Cutter::default());
                let cut = cut.with(&r).with(&w);
                let io = PipeIo::from_chunk_halves(r, w);
                let io = self.connected(io);
                let io = zmux::adapter::AdmitIo::pipe(io).with_on_return(move || cut.run());
                entry.take_over(io, prefix).await;
            }
            Admit::Fallback(prefix) => {
                entry.complete_request_fallback(self.fallback.is_some());
                drop(entry);
                let (recv, unread) = reader.into_server();
                let mut replay = prefix;
                replay.extend_from_slice(&unread);
                self.fall_back(
                    http::Request::from_parts(parts, ()),
                    replay.into(),
                    send,
                    recv,
                    fallback_stop,
                )
                .await;
            }
            Admit::Stall => {
                let stall = entry.stall_request(Some(reader), move |_| async move {
                    send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                });
                zmux::__private::while_open(stopped, stall).await;
            }
            _ => send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED),
        }
    }

    /// A request without admission ([`serve_connection`]).
    async fn serve_unadmitted(
        self: &Arc<Self>,
        mut entry: Entry,
        head: http::Request<()>,
        send: ServerSend,
        recv: ServerRecv,
        stopped: bounded::Stopped,
        fallback_stop: bounded::FallbackStop,
    ) {
        // Without an admission, accepted at once.
        let _ = entry
            .decide_request(zmux::CarrierInfo::new(), None::<&mut tokio::io::Empty>)
            .await;
        let answer = Arc::new(Answer::new(send));
        let mut reader = BodyReader::server(recv, Some((self.window.clone(), self.clone())));
        reader.answer = Some(answer.clone());
        let (gone, released) = tokio::sync::oneshot::channel();
        let mut writer = BodyWriter::unanswered(answer.clone(), Some(self.clone()));
        writer.answer_owner = Some(gone);
        let (r, w) = paired(reader, writer);
        let io = answer.on_taken(PipeIo::from_chunk_halves(r, w), released);
        if !self.handle(io, entry, stopped).await {
            return;
        }
        if let Some((send, recv)) = answer.reclaim() {
            self.fall_back(head, Bytes::new(), send, recv, fallback_stop)
                .await;
        }
    }
}

/// A request [`serve_connection`] hands to [`Options::fallback`]: the
/// request head, the bytes of its body read before (`prefix`, to be
/// replayed in front of the rest of `recv`), its two halves, and the
/// client's address. No response was sent on `send`.
#[non_exhaustive]
pub struct FallbackRequest {
    /// The request head.
    pub head: http::Request<()>,
    /// The body bytes read before.
    pub prefix: Bytes,
    /// The response half.
    pub send: ServerSend,
    /// The rest of the request body.
    pub recv: ServerRecv,
    /// The client's address: the one a trusted intermediary reports in its
    /// forwarding header field ([`zmux::ListenerConfig::trusted_proxies`]),
    /// else the connection's peer.
    pub peer: SocketAddr,
}

impl std::fmt::Debug for FallbackRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FallbackRequest")
            .field("head", &self.head)
            .field("prefix", &self.prefix.len())
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

type FallbackFn = dyn Fn(FallbackRequest) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync;

/// The handler of the requests that carry no pipe ([`Options::fallback`]).
/// Cheap to clone.
#[derive(Clone)]
pub struct Fallback(Arc<FallbackFn>);

impl std::fmt::Debug for Fallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Fallback(..)")
    }
}

impl Fallback {
    /// The handler `f`.
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn(FallbackRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self(Arc::new(move |r| Box::pin(f(r))))
    }

    /// Serves `req`.
    pub async fn serve(&self, req: FallbackRequest) {
        let handler = &self.0;
        zmux::__private::host_future(|| handler(req)).await;
    }
}

/// The response of a request served without admission, sent at most once:
/// when the carrier's writer first writes, or when the listener has taken
/// the carrier. Until then the sending half waits here, and the receiving
/// half returns here when its reader is dropped, so that a carrier nobody
/// committed to can go to the fallback ([`Answer::reclaim`]).
struct Answer {
    send: tokio::sync::Mutex<Option<ResponseHalf>>,
    recv: Mutex<Option<ServerRecv>>,
    /// The writer started, the listener took the carrier, or it was
    /// reclaimed.
    committed: AtomicBool,
}

impl Answer {
    fn new(send: ServerSend) -> Self {
        Self {
            send: tokio::sync::Mutex::new(Some(ResponseHalf::Pending(Box::new(SendHalf::Server(
                send,
            ))))),
            recv: Mutex::new(None),
            committed: AtomicBool::new(false),
        }
    }

    /// The writer's release interrupts the response task even while its
    /// send is pending. Its worker belongs to the carrier from construction.
    fn on_taken(
        self: &Arc<Self>,
        mut io: PipeIo,
        released: tokio::sync::oneshot::Receiver<()>,
    ) -> PipeIo {
        let answer = self.clone();
        let worker = io.worker_guard();
        io.with_taken(move || {
            answer.committed.store(true, Ordering::Release);
            tokio::spawn(async move {
                let _worker = worker;
                zmux::__private::while_open(released, answer.taken()).await;
            });
        })
    }

    /// The listener took the carrier: write the head while holding the response
    /// slot. A failed or cancelled write consumes and resets the stream.
    async fn taken(&self) {
        let mut slot = self.send.lock().await;
        if let Some(half) = slot.take() {
            *slot = half.respond().await.ok().map(ResponseHalf::Sent);
        }
    }

    /// Gives the body writer the stream only after the head was written.
    async fn take(this: Arc<Self>) -> io::Result<Box<SendHalf>> {
        let half = this
            .send
            .lock()
            .await
            .take()
            .ok_or(io::ErrorKind::BrokenPipe)?;
        half.respond().await
    }

    /// Both halves, when nothing committed to the carrier.
    fn reclaim(&self) -> Option<(ServerSend, ServerRecv)> {
        if self.committed.swap(true, Ordering::AcqRel) {
            return None;
        }
        let send = self.send.try_lock().ok()?.take()?;
        let recv = self
            .recv
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        match *send.release() {
            SendHalf::Server(s) => Some((s, recv)),
            SendHalf::Client(_) => None,
        }
    }
}

/// The response stream's state travels with the unique sending half.
enum ResponseHalf {
    Pending(Box<SendHalf>),
    Sent(Box<SendHalf>),
}

impl ResponseHalf {
    async fn respond(self) -> io::Result<Box<SendHalf>> {
        match self {
            Self::Pending(mut half) => {
                half.respond().await.map_err(h3_error)?;
                Ok(half)
            }
            Self::Sent(half) => Ok(half),
        }
    }

    fn release(self) -> Box<SendHalf> {
        match self {
            Self::Pending(half) | Self::Sent(half) => half,
        }
    }
}

// ---- bodies -----------------------------------------------------------------

/// A half of a carrier that can be cut from outside, wherever it is held
/// ([`Cutter`]): the half inside is dropped (a body writer not ended
/// resets its stream, a body reader stops the peer's body) and the
/// wrapper's calls fail from then on. Dropping the wrapper drops the half
/// at once.
struct Cut<T>(Arc<Mutex<CutSlot<T>>>);

struct CutSlot<T> {
    half: Option<T>,
    /// The task a pending call waits in, woken by the cut.
    waker: Option<std::task::Waker>,
}

impl<T: Unpin> Cut<T> {
    fn new(half: T) -> Self {
        Self(Arc::new(Mutex::new(CutSlot {
            half: Some(half),
            waker: None,
        })))
    }

    fn poll_with<R>(
        &self,
        cx: &mut Context<'_>,
        f: impl FnOnce(Pin<&mut T>, &mut Context<'_>) -> Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(half) = slot.half.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the takeover was returned",
            )));
        };
        let r = f(Pin::new(half), cx);
        if r.is_pending() {
            match &slot.waker {
                Some(w) if w.will_wake(cx.waker()) => {}
                _ => slot.waker = Some(cx.waker().clone()),
            }
        }
        r
    }
}

/// Takes the half out of `slot` and drops it outside the lock, waking a
/// pending call.
fn cut_slot<T>(slot: &Mutex<CutSlot<T>>) {
    let (half, waker) = {
        let mut s = slot.lock().unwrap_or_else(PoisonError::into_inner);
        (s.half.take(), s.waker.take())
    };
    drop(half);
    if let Some(w) = waker {
        w.wake();
    }
}

impl<T> Drop for Cut<T> {
    fn drop(&mut self) {
        cut_slot(&self.0);
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Cut<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_with(cx, |h, cx| h.poll_read(cx, buf))
    }
}

impl<T: ChunkWrite + Unpin> ChunkWrite for Cut<T> {
    fn poll_write_chunks(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        chunks: &mut [zmux::Chunk],
    ) -> Poll<io::Result<usize>> {
        self.poll_with(cx, |h, cx| h.poll_write_chunks(cx, chunks))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_with(cx, ChunkWrite::poll_flush)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_with(cx, ChunkWrite::poll_shutdown)
    }
}

/// Cuts the halves it was given ([`Cut`]), once.
#[derive(Default)]
struct Cutter(Vec<Box<dyn FnOnce() + Send>>);

impl Cutter {
    fn with<T: Send + 'static>(mut self, half: &Cut<T>) -> Self {
        let slot = Arc::downgrade(&half.0);
        self.0.push(Box::new(move || {
            if let Some(slot) = slot.upgrade() {
                cut_slot(&slot);
            }
        }));
        self
    }

    fn run(self) {
        for cut in self.0 {
            cut();
        }
    }
}

/// A request or response body being sent.
enum SendHalf {
    Client(ClientSend),
    Server(ServerSend),
}

impl SendHalf {
    async fn send(&mut self, data: ChunkBuf) -> Result<(), h3::error::StreamError> {
        match self {
            Self::Client(s) => s.send_data(data).await,
            Self::Server(s) => s.send_data(data).await,
        }
    }

    async fn finish(&mut self) -> Result<(), h3::error::StreamError> {
        match self {
            Self::Client(s) => s.finish().await,
            Self::Server(s) => s.finish().await,
        }
    }

    async fn respond(&mut self) -> Result<(), h3::error::StreamError> {
        match self {
            Self::Client(_) => Ok(()),
            Self::Server(s) => s.send_response(http::Response::new(())).await,
        }
    }
}

/// What a write or the end of a body gives back: the half and the outcome.
type OpDone = io::Result<Box<SendHalf>>;

/// A write or the end of a body in progress, owning the half until done.
type Op = Pin<Box<dyn Future<Output = OpDone> + Send>>;

/// The sending half, idle or in a write (boxed: it moves in and out of
/// the write).
enum Sending {
    /// A server's half before its response ([`Answer`]).
    Unanswered(Arc<Answer>),
    /// The response being sent.
    Answering(Pin<Box<dyn Future<Output = io::Result<Box<SendHalf>>> + Send>>),
    Idle(Box<SendHalf>),
    Busy(Op),
    /// Lost to a panicking write.
    Gone,
    /// A write failed.
    Failed(CarrierError),
}

/// A body as the sending half of a carrier: each write takes the buffers
/// it is given as one DATA frame without copying them, at most one
/// write in flight, driven by the next call (the session flushes
/// after writing); `poll_shutdown` ends the body (FIN), and a body dropped
/// otherwise is reset with `ZMUX_CARRIER_FAILED`, also with a write in
/// flight, with or without a runtime.
struct BodyWriter {
    answer_owner: Option<tokio::sync::oneshot::Sender<()>>,
    sending: Sending,
    /// The end of the body is in flight.
    finishing: bool,
    finished: bool,
    /// Set once the body ended gracefully, for the reader of the same
    /// pipe (see `paired`).
    ended_gracefully: Arc<AtomicBool>,
    /// The client a pipe's body keeps alive, or the served connection of
    /// a request taken over.
    _keep: Option<Keep>,
    /// A lane's response, held unread while the lane lives.
    response: Option<ClientRecv>,
    /// The response head of a client's pipe: when the request is refused,
    /// a write that fails has the refusal as its error.
    head: Option<Arc<Head>>,
}

impl BodyWriter {
    fn new(half: SendHalf, keep: Option<Keep>) -> Self {
        Self {
            answer_owner: None,
            sending: Sending::Idle(Box::new(half)),
            finishing: false,
            finished: false,
            ended_gracefully: Arc::default(),
            _keep: keep,
            response: None,
            head: None,
        }
    }

    /// A server's half that sends its response before its first write.
    fn unanswered(answer: Arc<Answer>, keep: Option<Keep>) -> Self {
        Self {
            answer_owner: None,
            sending: Sending::Unanswered(answer),
            finishing: false,
            finished: false,
            ended_gracefully: Arc::default(),
            _keep: keep,
            response: None,
            head: None,
        }
    }

    /// Sends the response first, when it is still to be sent.
    fn poll_answer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.sending {
                Sending::Unanswered(a) => {
                    let a = a.clone();
                    a.committed.store(true, Ordering::Release);
                    self.sending = Sending::Answering(Box::pin(Answer::take(a)));
                }
                Sending::Answering(f) => {
                    let r = ready!(f.as_mut().poll(cx));
                    self.sending = match r {
                        Ok(half) => Sending::Idle(half),
                        Err(e) => {
                            self.sending = Sending::Gone;
                            return Poll::Ready(Err(e));
                        }
                    };
                }
                Sending::Gone => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                _ => return Poll::Ready(Ok(())),
            }
        }
    }

    /// Drives the write in flight to its end. A write that failed waits
    /// for the response head: a server may stop the request body before
    /// its refusal arrives.
    fn poll_op(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Sending::Busy(op) = &mut self.sending {
            let result = ready!(op.as_mut().poll(cx));
            self.sending = match result {
                Ok(half) => Sending::Idle(half),
                Err(error) => Sending::Failed(error.into()),
            };
        }
        match &self.sending {
            Sending::Gone => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Sending::Failed(error) => {
                let refused = match &self.head {
                    Some(head) => ready!(head.poll(HeadWaiter::Writer, cx)),
                    None => None,
                };
                Poll::Ready(Err(refused.unwrap_or_else(|| error.clone()).into()))
            }
            _ => Poll::Ready(Ok(())),
        }
    }

    /// Takes the buffers of `chunks` once the previous write is done, and
    /// sends each as one DATA frame.
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        chunks: &mut [zmux::Chunk],
    ) -> Poll<io::Result<usize>> {
        if chunks.iter().all(zmux::Chunk::is_empty) {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_answer(cx))?;
        ready!(self.poll_op(cx))?;
        let mut data = ChunkBuf::new();
        let n = data.take_from(chunks);
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        // Taken now; the next call drives it, and reports its error.
        self.start(cx, |mut half| async move {
            half.send(data).await.map_err(h3_error)?;
            Ok(half)
        })?;
        Poll::Ready(Ok(n))
    }

    /// Starts `op` on the idle half, and polls it once.
    fn start<F, Fut>(&mut self, cx: &mut Context<'_>, op: F) -> io::Result<()>
    where
        F: FnOnce(Box<SendHalf>) -> Fut,
        Fut: Future<Output = OpDone> + Send + 'static,
    {
        let Sending::Idle(half) = std::mem::replace(&mut self.sending, Sending::Gone) else {
            return Err(io::Error::other("body writer lost its stream"));
        };
        self.sending = Sending::Busy(Box::pin(op(half)));
        match self.poll_op(cx) {
            Poll::Ready(r) => r,
            Poll::Pending => Ok(()),
        }
    }
}

impl ChunkWrite for BodyWriter {
    fn poll_write_chunks(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        chunks: &mut [zmux::Chunk],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_send(cx, chunks)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Sending::Unanswered(_) = self.sending {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_answer(cx))?;
        self.poll_op(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.finished {
            return Poll::Ready(Ok(()));
        }
        // The end is taken once: a second one fails on the ended stream,
        // and the body would then be reset, discarding its last records.
        if !self.finishing {
            ready!(self.poll_answer(cx))?;
            ready!(self.poll_op(cx))?;
            self.finishing = true;
            self.start(cx, |mut half| async move {
                half.finish().await.map_err(h3_error)?;
                Ok(half)
            })?;
        }
        ready!(self.poll_op(cx))?;
        self.finished = true;
        self.ended_gracefully.store(true, Ordering::Release);
        Poll::Ready(Ok(()))
    }
}

/// The two bodies of one pipe: a graceful end of the sent body keeps the
/// reader from stopping the received one when it is dropped.
/// What a carrier's half keeps alive while it lives.
type Keep = Arc<dyn std::any::Any + Send + Sync>;

fn paired(mut r: BodyReader, mut w: BodyWriter) -> (BodyReader, BodyWriter) {
    w.head.clone_from(&r.head);
    r.peer_may_finish = w.ended_gracefully.clone();
    (r, w)
}

/// A body being received.
enum RecvHalf {
    Client(ClientRecv),
    Server(ServerRecv),
}

type Response = Pin<Box<dyn Future<Output = (ClientRecv, io::Result<()>)> + Send>>;

/// The wait for the response head of a client's pipe, which its reader and
/// a writer whose write failed both drive.
struct Head {
    state: Mutex<HeadState>,
    waiting: Arc<HeadWakers>,
}

struct HeadState {
    /// Until the head arrived, or the reader was dropped.
    response: Option<Response>,
    /// The body, until the reader takes it.
    recv: Option<ClientRecv>,
    /// Why there is no response to read.
    refused: Option<CarrierError>,
}

#[derive(Clone, Copy)]
enum HeadWaiter {
    Reader,
    Writer,
}

/// The tasks that wait for the head, all woken by it.
#[derive(Default)]
struct HeadWakers(Mutex<[Option<std::task::Waker>; 2]>);

impl std::task::Wake for HeadWakers {
    fn wake(self: Arc<Self>) {
        let wakers = std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
        for w in wakers.into_iter().flatten() {
            w.wake();
        }
    }
}

impl Head {
    fn new(response: Response) -> Self {
        Self {
            state: Mutex::new(HeadState {
                response: Some(response),
                recv: None,
                refused: None,
            }),
            waiting: Arc::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HeadState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for the head: why the request was refused, if it was.
    fn poll(&self, waiter: HeadWaiter, cx: &mut Context<'_>) -> Poll<Option<CarrierError>> {
        let mut state = self.lock();
        if let Some(response) = &mut state.response {
            self.waiting
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)[waiter as usize] =
                Some(cx.waker().clone());
            let waker = self.waiting.clone().into();
            let (recv, r) = ready!(response.as_mut().poll(&mut Context::from_waker(&waker)));
            state.response = None;
            state.recv = Some(recv);
            state.refused = r.err().map(CarrierError::from);
            let refused = state.refused.clone();
            drop(state);
            waker.wake();
            return Poll::Ready(refused);
        }
        Poll::Ready(state.refused.clone())
    }

    /// The reader leaves: gives back the wait it did not see the end of.
    fn leave(&self) -> Option<Response> {
        let (response, recv) = {
            let mut state = self.lock();
            (state.response.take(), state.recv.take())
        };
        drop(recv);
        std::task::Wake::wake(self.waiting.clone());
        response
    }
}

/// A body as the receiving half of a carrier. Dropping it cancels the
/// transport read, including a pending read held inside the HTTP decoder.
struct BodyReader {
    half: Option<RecvHalf>,
    /// The client's wait for the response head.
    head: Option<Arc<Head>>,
    held: Bytes,
    ended: bool,
    /// The pipe's request or response body this endpoint sends ended
    /// gracefully: the carrier closes cleanly, and the peer's body is not
    /// stopped, or its sender could fail before it reads what was sent.
    peer_may_finish: Arc<AtomicBool>,
    /// The connection's receive window, which the bytes read count for.
    window: Option<Arc<ReceiveWindow>>,
    /// The client a pipe's response keeps alive, or the served connection
    /// of a request taken over.
    _keep: Option<Keep>,
    /// A client's response not read to its end, for the pipe's drain.
    left: Option<tokio::sync::oneshot::Sender<Left>>,
    /// A server's request served without admission: the half returns to
    /// it on drop while nothing committed to the carrier.
    answer: Option<Arc<Answer>>,
}

impl BodyReader {
    fn client(mut recv: ClientRecv, keep: Arc<ClientInner>, limit: std::time::Duration) -> Self {
        let response: Response = Box::pin(async move {
            // Client dial I/O, before any listener or session owns this stream.
            let r = match tokio::time::timeout(limit, recv.recv_response()).await {
                Ok(Ok(resp)) if resp.status().is_success() => Ok(()),
                Ok(Ok(resp)) if redirect::is_redirect(resp.status().as_u16()) => {
                    let location = resp
                        .headers()
                        .get(http::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    Err(RedirectError::new(
                        resp.status().as_u16(),
                        location.to_owned(),
                        "not followed over this connection",
                    )
                    .into())
                }
                Ok(Ok(resp)) => Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("HTTP/3 status {}", resp.status()),
                )),
                Ok(Err(e)) => Err(h3_error(e)),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no HTTP/3 response head in time",
                )),
            };
            (recv, r)
        });
        Self {
            half: None,
            head: Some(Arc::new(Head::new(response))),
            held: Bytes::new(),
            ended: false,
            peer_may_finish: Arc::default(),
            window: Some(keep.window.clone()),
            _keep: Some(keep),
            left: None,
            answer: None,
        }
    }

    fn server(recv: ServerRecv, connection: Option<(Arc<ReceiveWindow>, Keep)>) -> Self {
        let (window, keep) = connection.unzip();
        Self {
            half: Some(RecvHalf::Server(recv)),
            head: None,
            held: Bytes::new(),
            ended: false,
            peer_may_finish: Arc::default(),
            window,
            _keep: keep,
            left: None,
            answer: None,
        }
    }

    /// A server's receiving half and the bytes read but not returned.
    fn into_server(mut self) -> (ServerRecv, Bytes) {
        self.ended = true;
        let held = std::mem::take(&mut self.held);
        match self.half.take() {
            Some(RecvHalf::Server(r)) => (r, held),
            _ => unreachable!("a server reader holds a server half"),
        }
    }
}

impl Drop for BodyReader {
    fn drop(&mut self) {
        if let Some(a) = self.answer.take()
            && !a.committed.load(Ordering::Acquire)
            && let Some(RecvHalf::Server(r)) = self.half.take()
        {
            *a.recv.lock().unwrap_or_else(PoisonError::into_inner) = Some(r);
            return;
        }
        let response = self.head.take().and_then(|head| head.leave());
        if self.ended {
            return;
        }
        if self.peer_may_finish.load(Ordering::Acquire)
            && let Some(left) = self.left.take()
        {
            let _ = left.send((response, self.half.take()));
        }
        // The HTTP decoder may return buffered data while its transport
        // read is still pending. Its outer Poll cannot tell us whether an
        // explicit stop is safe. Dropping the receive half cancels both
        // the buffered decoder and its pending transport read together.
    }
}

/// What a client's reader leaves of its response once its pipe's request
/// body ended gracefully: the wait for its head, or its body.
type Left = (Option<Response>, Option<RecvHalf>);

/// The drain of a client's pipe ([`PipeIo::with_drain`]): keeps the
/// connection after the pipe's request body ended gracefully, until the
/// response body ends (or fails), within the drain's limit: QUIC closes a
/// connection whose last handle is dropped, and discards the data still in
/// flight, so the request body's last records (a `CONNECTION_CLOSE`) would
/// be lost with it. The server ends the response once it read the request
/// body to its end, or its session ended on its own; what it still sends
/// is discarded.
async fn drain(left: tokio::sync::oneshot::Receiver<Left>, keep: Arc<ClientInner>) {
    let mut recv = match left.await {
        Ok((Some(response), _)) => match response.await {
            (recv, Ok(())) => recv,
            (_, Err(_)) => return,
        },
        Ok((None, Some(RecvHalf::Client(recv)))) => recv,
        _ => return,
    };
    while let Ok(Some(_)) = poll_fn(|cx| recv.poll_recv_data(cx)).await {}
    drop(keep);
}

impl AsyncRead for BodyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(head) = &this.head {
            let refused = ready!(head.poll(HeadWaiter::Reader, cx));
            this.half = head.lock().recv.take().map(RecvHalf::Client);
            this.head = None;
            if let Some(error) = refused {
                return Poll::Ready(Err(error.into()));
            }
        }
        while this.held.is_empty() {
            if this.ended {
                return Poll::Ready(Ok(()));
            }
            let polled = match this.half.as_mut() {
                Some(RecvHalf::Client(r)) => r
                    .poll_recv_data(cx)
                    .map(|p| p.map(|d| d.map(|mut d| d.copy_to_bytes(d.remaining())))),
                Some(RecvHalf::Server(r)) => r
                    .poll_recv_data(cx)
                    .map(|p| p.map(|d| d.map(|mut d| d.copy_to_bytes(d.remaining())))),
                None => return Poll::Ready(Ok(())),
            };
            let polled = ready!(polled);
            match polled.map_err(h3_error)? {
                Some(data) => this.held = data,
                None => this.ended = true,
            }
        }
        let n = this.held.len().min(buf.remaining());
        buf.put_slice(&this.held.split_to(n));
        if let Some(window) = &this.window {
            window.consumed(n);
        }
        Poll::Ready(Ok(()))
    }
}

/// A [`zmux::control::Candidate`] of [`zmux::CarrierKind::Http3`] for carrier
/// modes: a request to `uri` on a new HTTP/3 connection of `endpoint` to
/// `addr` ([`dial`]).
pub fn candidate(
    endpoint: Endpoint,
    addr: impl tokio::net::ToSocketAddrs + Clone + Send + Sync + 'static,
    uri: http::Uri,
    options: &Options,
) -> zmux::control::Candidate {
    let options = Arc::new(options.clone());
    zmux::control::Candidate::new(
        zmux::CarrierKind::Http3.name(),
        zmux::CarrierKind::Http3,
        zmux::CarrierOpener::single(move |request| {
            let (endpoint, uri, options) = (endpoint.clone(), uri.clone(), options.clone());
            let addr = addr.clone();
            async move {
                dial_request(
                    &endpoint,
                    addr,
                    uri,
                    &options,
                    zmux::DialRequest::from(&request),
                )
                .await
            }
        }),
    )
}

#[cfg(all(test, any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")))]
#[allow(
    deprecated,
    reason = "rustls deprecates its ring provider for lacking post-quantum groups; zmux tests use ring to avoid a C toolchain"
)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    #[test]
    fn only_connection_errors_on_requests_report_a_physical_failure() {
        use h3::error::{ConnectionError, StreamError};
        for (error, terminal) in [
            (StreamError::ConnectionError(ConnectionError::Timeout), true),
            (
                StreamError::RemoteTerminate {
                    code: h3::error::Code::H3_REQUEST_CANCELLED,
                },
                false,
            ),
            (StreamError::RemoteClosing, false),
        ] {
            let id = CarrierConnId::multiplexed();
            let error = CarrierError::from(h3_error(error));
            assert_eq!(id.failure_report(Some(&error)).is_some(), terminal);
        }
    }

    #[test]
    fn bindings_require_a_valid_https_origin() {
        let origin = |uri: &str| uri.parse().ok().as_ref().and_then(HttpsOrigin::from_uri);
        for uri in [
            "http://host/",
            "/relative",
            "https://:443/",
            "https://host:0/",
            "https://host:65536/",
            "https://host:port/",
            "https://host:+443/",
            "https://host:/",
            "https://user@host/",
        ] {
            assert!(origin(uri).is_none(), "{uri}");
        }
        let v6 = origin("https://[::1]/");
        assert!(v6.is_some() && v6 == origin("https://[::1]:443/"));
        assert!(origin("https://host/") != origin("https://other/"));
    }

    fn adopted_options() -> Options {
        let windows = LaneWindows::default();
        Options::new()
            .with_windows(windows.with_established_receive_window(windows.receive_window()))
    }

    #[tokio::test]
    async fn drop_reader_after_buffered_data_with_a_pending_transport_read() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let cert = zmux_testcert::self_signed(vec!["localhost".into()]).unwrap();
            let der = cert.cert.der().clone();
            let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let tls = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![der.clone()], key.into())
                .unwrap();
            let server = Endpoint::server(
                server_config(tls, &Options::default()).unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            )
            .unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(der).unwrap();
            let tls = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            client.set_default_client_config(client_config(tls, &Options::default()).unwrap());
            let (c, s) = tokio::join!(
                client
                    .connect(server.local_addr().unwrap(), "localhost")
                    .unwrap(),
                async { server.accept().await.unwrap().await },
            );
            let (c, s) = (c.unwrap(), s.unwrap());
            let client = Carrier::new(
                c.clone(),
                "https://localhost/".parse().unwrap(),
                &adopted_options(),
            )
            .await
            .unwrap();
            let mut server = h3::server::Connection::<_, ChunkBuf>::new(bounded::Connection::new(
                s.clone(),
                true,
            ))
            .await
            .unwrap();
            // Put an entire request header and DATA frame in one QUIC write.
            // Resolving the header buffers the DATA before the body's first poll.
            let (mut send, _recv) = c.open_bi().await.unwrap();
            // QPACK prefix, static :method POST, :scheme https, :path /,
            // and a literal :authority using its static name index.
            send.write_all(&[
                1, 16, 0, 0, 0xd4, 0xd7, 0xc1, 0x50, 9, b'l', b'o', b'c', b'a', b'l', b'h', b'o',
                b's', b't', 0, 3, b'a', b'b', b'c',
            ])
            .await
            .unwrap();
            let (_, request) = server
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let (response, recv) = request.split();
            let mut reader = BodyReader::server(recv, None);
            let mut byte = [0];
            reader.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte, [b'a']);
            // The HTTP decoder just returned buffered data despite a pending
            // transport read. Dropping used to call stop_sending and panic.
            drop(reader);
            assert_eq!(send.stopped().await.unwrap(), Some(0u32.into()));
            blocked_response_belongs_to_its_carrier(response).await;

            let mut request = client.inner.driver().unwrap().send.clone();
            let _request = request
                .send_request(http::Request::post("https://localhost/").body(()).unwrap())
                .await
                .unwrap();
            let (_, request) = server
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let (mut response, _recv) = request.split();
            response.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            let failed = Arc::new(Answer::new(response));
            failed.taken().await;
            assert!(Answer::take(failed).await.is_err());
            drop(client);
            c.close(0u32.into(), b"");
            s.close(0u32.into(), b"");
        })
        .await
        .unwrap();
    }

    // Hold the actual HTTP/3 response half away from the response task.
    // Carrier release must reap that task while the send gate is still shut.
    async fn blocked_response_belongs_to_its_carrier(response: ServerSend) {
        let answer = Arc::new(Answer::new(response));
        let send_gate = answer.send.lock().await;
        let (gone, released) = tokio::sync::oneshot::channel();
        let mut writer = BodyWriter::unanswered(answer.clone(), None);
        writer.answer_owner = Some(gone);
        let (near, far) = tokio::io::duplex(8192);
        let io = answer.on_taken(PipeIo::new(near), released);
        let listener =
            Listener::new(zmux::Config::default(), zmux::ListenerConfig::default()).unwrap();
        let (result, client) = tokio::join!(
            listener.handle_pipe(io, PipeHint::default()),
            zmux::Session::start(
                PipeIo::new(far),
                zmux::Role::Client,
                zmux::Config::default()
            ),
        );
        result.unwrap();
        let _client = client.unwrap();
        let server = listener.accept().await.unwrap();
        let pipe = server.pipe(zmux::PipeId::new(0)).unwrap();
        assert!(answer.committed.load(Ordering::Acquire));
        let _ = server.close(zmux::VarInt::ZERO, b"").await;
        server.closed().await;
        let mut closed = std::pin::pin!(pipe.closed());
        assert!(
            closed
                .as_mut()
                .poll(&mut Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        drop(writer);
        let _ = closed.await;
        assert_eq!(Arc::strong_count(&answer), 1);
        drop(send_gate);
    }

    fn test_endpoints(limit: u32, uni: u32) -> (Endpoint, Endpoint) {
        let cert = zmux_testcert::self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key.into())
            .unwrap();
        let mut config = server_config(tls, &Options::default()).unwrap();
        let mut transport = Options::default().transport_config();
        transport
            .max_concurrent_bidi_streams(limit.into())
            .max_concurrent_uni_streams(uni.into());
        config.transport_config(Arc::new(transport));
        let server = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der).unwrap();
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(client_config(tls, &Options::default()).unwrap());
        (client, server)
    }

    async fn test_quic(limit: u32, uni: u32) -> (Connection, Connection) {
        let (client, server) = test_endpoints(limit, uni);
        let (c, s) = tokio::join!(
            client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap(),
            async { server.accept().await.unwrap().await },
        );
        (c.unwrap(), s.unwrap())
    }

    #[tokio::test]
    async fn last_cancelled_binding_releases_pending_setup() {
        let (c, _s) = test_quic(1, 0).await;
        let key = c.stable_id();
        let opts = adopted_options();
        let bind = || {
            Box::pin(Carrier::new(
                c.clone(),
                "https://localhost/".parse().unwrap(),
                &opts,
            ))
        };
        let mut first = bind();
        let mut second = bind();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(first.as_mut().poll(&mut cx).is_pending());
        assert!(second.as_mut().poll(&mut cx).is_pending());
        drop(first);
        assert!(CLIENTS.lock().unwrap().contains_key(&key));
        drop(second);
        let retained = CLIENTS.lock().unwrap().contains_key(&key);
        assert!(!retained);
        assert!(c.close_reason().is_none());
    }

    async fn test_connection(limit: u32) -> (Carrier, Connection) {
        let (c, s) = test_quic(limit, 8).await;
        let client = Carrier::new(c, "https://localhost/".parse().unwrap(), &adopted_options())
            .await
            .unwrap();
        (client, s)
    }

    #[tokio::test]
    async fn one_shot_dial_replaces_a_connection_refused_before_open() {
        let (client, server) = test_endpoints(0, 8);
        let opts = Options::default();
        let address = server.local_addr().unwrap();
        let opened = dial(
            &client,
            address,
            "https://localhost/".parse().unwrap(),
            &opts,
        );
        let serve = async {
            let first = server.accept().await.unwrap().await.unwrap();
            let mut draining =
                h3::server::Connection::<_, ChunkBuf>::new(bounded::Connection::new(first, true))
                    .await
                    .unwrap();
            draining.shutdown(0).await.unwrap();
            let next = server.accept().await.unwrap().await.unwrap();
            next.set_max_concurrent_bi_streams(1u32.into());
            let mut active =
                h3::server::Connection::<_, ChunkBuf>::new(bounded::Connection::new(next, true))
                    .await
                    .unwrap();
            let (_, request) = active
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            (active, request)
        };
        let (pipe, _active) = tokio::join!(async { opened.await.unwrap() }, serve);
        drop(pipe);
    }

    #[tokio::test]
    async fn goaway_rejects_pending_opens_and_preserves_active_requests() {
        let (client, s) = test_connection(1).await;
        let mut server =
            h3::server::Connection::<_, ChunkBuf>::new(bounded::Connection::new(s, true))
                .await
                .unwrap();
        let (_send, mut recv) = client.request(None).await.unwrap();
        let (_, mut request) = server
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let mut waiting = std::pin::pin!(client.request(None));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        server.shutdown(0).await.unwrap();
        zmux::carrier::PoolConnection::unavailable(&client).await;
        assert!(!zmux::carrier::PoolConnection::is_closed(&client));
        assert!(matches!(
            waiting.as_mut().poll(&mut cx),
            Poll::Ready(Err(_))
        ));
        assert!(client.request(None).await.is_err());
        request
            .send_response(http::Response::new(()))
            .await
            .unwrap();
        assert!(recv.recv_response().await.unwrap().status().is_success());
    }

    /// The carrier contract (`zmux::__private::test_hooks::carrier_conformance`) on a
    /// client's pipes and the server's halves of their requests.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn request_pipes_keep_the_carrier_contract() {
        let (client, s) = test_connection(100).await;
        let (requests, incoming) = tokio::sync::mpsc::unbounded_channel();
        let incoming = Arc::new(tokio::sync::Mutex::new(incoming));
        let serving = tokio::spawn(async move {
            let mut server =
                h3::server::Connection::<_, ChunkBuf>::new(bounded::Connection::new(s, true))
                    .await
                    .unwrap();
            while let Ok(Some(resolver)) = server.accept().await {
                if requests.send(resolver).is_err() {
                    break;
                }
            }
        });
        zmux::__private::test_hooks::carrier_conformance("h3", || {
            let (client, incoming) = (client.clone(), incoming.clone());
            async move {
                let opened = client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap();
                let resolver = incoming.lock().await.recv().await.unwrap();
                let (_, request) = resolver.resolve_request().await.unwrap();
                let (mut send, recv) = request.split();
                send.send_response(http::Response::new(())).await.unwrap();
                let (reader, writer) = paired(
                    BodyReader::server(recv, None),
                    BodyWriter::new(SendHalf::Server(send), None),
                );
                (opened, PipeIo::from_chunk_halves(reader, writer), 0)
            }
        })
        .await;
        serving.abort();
    }
}
