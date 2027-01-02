//! WebSocket pipe carriers for zmux over tokio-tungstenite.
//!
//! A WebSocket carries zmux records with message framing
//! ([`PipeIo::records`]): every binary message is one record's
//! Frames field, without the Size, byte-compatible with other QMux
//! implementations over WebSocket. A message never splits a record and a
//! record never spans messages, so intermediaries that re-chunk the byte
//! stream (proxies, CDNs) cannot break the framing.
//!
//! - [`dial`] opens a WebSocket to a URL and returns a carrier
//!   or a carrier of it; [`serve`] accepts WebSocket upgrades on a TCP
//!   listener for a [`Listener`], and [`accept`] upgrades one
//!   connection inside the application's own server ([`Upgrade`]). With
//!   the `hyper` feature, `accept_request` upgrades one request a hyper
//!   server received (the HTTP/1.1 Upgrade, or HTTP/2's extended
//!   `CONNECT`), for endpoints that serve WebSocket next to other
//!   requests.
//! - The subprotocol (`Sec-WebSocket-Protocol`) is the ALPN identifier, as
//!   with TLS ([`Options`]): `qmux-02` or `qmux-02.<application>`, or an
//!   application's own identifier (such as `moq-transport-18`, whose
//!   specification then names the QMux version). A client offers its
//!   identifiers and their draft-01 aliases unless the request names its
//!   own, a server selects the first offered one it accepts, and the
//!   negotiated one is the session's protocol.
//! - An empty message is a record without frames, a no-op that the
//!   session counts in its pipe positions and does not charge; zmux never
//!   sends one.
//! - A server upgrades only a client that offers a subprotocol it
//!   accepts, or one that offers none where it is configured so
//!   ([`Options::with_no_subprotocol`]). Any other request, one that is not a
//!   valid upgrade, or one the listener's admission does not accept
//!   ([`zmux::ListenerConfig::admission`]), is refused
//!   before anything is written: [`serve`] hands it to the listener's
//!   fallback ([`zmux::ListenerConfig::fallback`]), with the bytes read replayed, or answers
//!   it with `404 Not Found` ([`not_found`]).
//! - An admission decides on the request head, so a client's credential
//!   travels in a request header field ([`Options::with_credential`],
//!   [`CarrierCredential::header`]): a prefix authentication token in
//!   `Zmux-Prefix-Auth`, bound to the TLS connection under it where the
//!   adapter holds that ([`dial_tls`], and [`accept`] with the
//!   connection's exporter).
//! - Closing the sending half sends a Close frame, the graceful end; a pipe
//!   that zmux fails over a plain TCP connection is aborted by shutting the
//!   socket down without a Close frame, so that the peer sees a failure. A
//!   connection that ends without a Close frame is a carrier error, never a
//!   clean end. Text messages are a protocol error of the carrier.
//!
//! - `wss://`: [`dial_tls`] with the application's
//!   `tokio_rustls::TlsConnector`, or [`dial_over`] on a TLS stream the
//!   application established. [`dial`] take `ws://`, and
//!   with the `wss` feature also `wss://`, through [`dial_tls`] with
#![cfg_attr(
    feature = "wss",
    doc = "  [`tls_connector`] of the Mozilla roots (webpki-roots) and the ring"
)]
#![cfg_attr(
    not(feature = "wss"),
    doc = "  `tls_connector` of the Mozilla roots (webpki-roots) and the ring"
)]
//!   provider; without the feature a `wss://` URL is refused as invalid input.
//!   Over TLS 1.3 a carrier of [`dial_tls`] or [`serve_tls`] has the
//!   connection's exporter and is declared secure, for Bound joins.
//! - A client follows a redirect of the upgrade to the same host only
//!   ([`Options::with_max_redirects`], [`RedirectError`]).
//!
#![cfg_attr(
    feature = "blocking",
    doc = "- [`blocking`] has the carriers of [`zmux::blocking`] sessions."
)]
#![cfg_attr(
    not(feature = "blocking"),
    doc = "- The feature `blocking` adds the carriers of `zmux::blocking` sessions."
)]
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let pipe = zmux_websocket::dial("ws://example.com/zmux", &Default::default()).await?;
//! let session = zmux::Session::start(pipe, zmux::Role::Client, zmux::Config::default()).await?;
//! # drop(session);
//! # Ok(())
//! # }
//! ```
//!
//! A server:
//!
//! ```no_run
//! # async fn example() -> std::io::Result<()> {
//! use zmux::{Config, Listener, ListenerConfig};
//!
//! let listener = Listener::new(Config::default(), ListenerConfig::default()).expect("valid listener configuration");
//! let tcp = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
//! tokio::spawn(zmux_websocket::serve(listener.clone(), tcp, Default::default()));
//! while let Some(session) = listener.accept().await {
//!     // ...
//! #   drop(session);
//! }
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

#[cfg(feature = "blocking")]
pub mod blocking;
#[cfg(feature = "hyper")]
mod hyper_upgrade;
#[cfg(feature = "hyper")]
pub use hyper_upgrade::{RequestUpgrade, UpgradeFlush, UpgradedCarrier, accept_request};
pub use zmux::adapter::redirect::{DEFAULT_MAX_REDIRECTS, Origin, RedirectError};

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{Sink, Stream, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
#[cfg(feature = "wss")]
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::{
    Request as ClientRequest, Response as ClientResponse,
};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::http::{self, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use zmux::adapter::ChunkWrite;
use zmux::adapter::Prefixed;
use zmux::adapter::{Admit, Entry, MemoryCharge};
use zmux::{CarrierCredential, CarrierInfo, Listener, PipeHint, PipeIo};
use zmux_rustls::{Input, TlsConnection, Underlay};

pub(crate) const PROTOCOL_HEADER: &str = "Sec-WebSocket-Protocol";

/// A pipe carrier from an established WebSocket, client or server:
/// message framing, the subprotocol `protocol` as the session's protocol.
/// Without an abort (see [`dial`] for plain TCP) a failed pipe ends with a
/// Close frame.
pub fn pipe<S>(ws: WebSocketStream<S>, protocol: Option<String>) -> PipeIo
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    pipe_with_reservation(ws, protocol, None, None)
}

fn pipe_with_reservation<S>(
    ws: WebSocketStream<S>,
    protocol: Option<String>,
    memory: Option<MemoryCharge>,
    input: Option<zmux_http_head::InputCheck>,
) -> PipeIo
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sink, stream) = ws.split();
    let memory = memory.map(Arc::new);
    let io = PipeIo::from_chunk_halves(
        Reader {
            input,
            stream,
            _memory: memory.clone(),
        },
        Writer {
            sink,
            started: (0, 0),
            _memory: memory,
        },
    )
    .records()
    .with_carrier(zmux::CarrierKind::WebSocket);
    match protocol {
        Some(p) => io.with_protocol(p),
        None => io,
    }
}

/// A carrier over a new WebSocket to `request` (a `ws://` URL, or a request
/// with headers of the host's): the subprotocols default to
/// [`zmux::alpn_protocols`], and the header field of
/// [`Options::with_credential`] is added (given no exporter: there is no TLS).
/// Over plain TCP, a pipe that zmux fails is aborted without a Close
/// frame. A `wss://` request goes over TLS as with [`dial_tls`], with the
#[cfg_attr(
    feature = "wss",
    doc = " default [`tls_connector`] (feature `wss`); without the feature it is"
)]
#[cfg_attr(
    not(feature = "wss"),
    doc = " default `tls_connector` (feature `wss`); without the feature it is"
)]
/// refused with [`io::ErrorKind::InvalidInput`]. Redirects of the upgrade
/// are followed as [`Options::with_max_redirects`] says.
///
/// # Errors
///
/// `InvalidInput` for a request that is not a valid client request, or a
/// credential header that cannot be sent (also a `wss://` request without
/// the feature `wss`); the connect's and TLS handshake's errors;
/// `ConnectionRefused` when the server answers without upgrading, after
/// the redirects followed; `Other` for a failed handshake.
pub async fn dial(
    request: impl IntoClientRequest + Unpin,
    options: &Options,
) -> io::Result<PipeIo> {
    let request = request.into_client_request().map_err(io::Error::other)?;
    bounded(options, dial_following(request, None, options)).await
}

/// A client dial within [`Options::timeout`].
async fn bounded<T>(options: &Options, dial: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    zmux::adapter::within(options.timeout, dial).await
}

/// What became of one upgrade request that did not upgrade.
enum Hop {
    /// A redirect: its status and `Location`.
    Redirect(u16, Option<String>),
    Failed(io::Error),
}

impl From<io::Error> for Hop {
    fn from(e: io::Error) -> Self {
        Hop::Failed(e)
    }
}

impl From<Hop> for io::Error {
    /// A redirect where none is followed.
    fn from(h: Hop) -> Self {
        match h {
            Hop::Failed(e) => e,
            Hop::Redirect(status, location) => RedirectError::new(
                status,
                location.unwrap_or_default(),
                "not followed over this connection",
            )
            .into(),
        }
    }
}

/// Dials `request` and follows its redirects, each over a new connection
/// that `hop` makes, with the credential presented anew.
async fn follow<F, Fut, T>(request: ClientRequest, options: &Options, hop: F) -> io::Result<T>
where
    F: Fn(ClientRequest) -> Fut,
    Fut: Future<Output = Result<T, Hop>>,
{
    let mut request = request;
    let mut redirected: Option<(u16, String)> = None;
    let mut hops = 0;
    loop {
        match hop(copy(&request)).await {
            Ok(io) => return Ok(io),
            Err(Hop::Failed(e)) => {
                return Err(match &redirected {
                    Some((status, location)) => {
                        zmux::adapter::redirect::connect_error(*status, location, e)
                    }
                    None => e,
                });
            }
            Err(Hop::Redirect(status, location)) => {
                let next = zmux::adapter::redirect::check(
                    &request.uri().to_string(),
                    "GET",
                    status,
                    location.as_deref(),
                )?;
                let next: http::Uri = next
                    .parse()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                if hops >= options.max_redirects {
                    return Err(RedirectError::new(
                        status,
                        location.unwrap_or_default(),
                        "too many redirects",
                    )
                    .into());
                }
                hops += 1;
                request = retarget(&request, next)?;
                redirected = Some((status, location.unwrap_or_default()));
            }
        }
    }
}

/// A copy of a request head.
fn copy(r: &ClientRequest) -> ClientRequest {
    let mut c = ClientRequest::new(());
    *c.method_mut() = r.method().clone();
    *c.uri_mut() = r.uri().clone();
    *c.version_mut() = r.version();
    *c.headers_mut() = r.headers().clone();
    c
}

/// `request` at `uri`: a new upgrade request there, with the header fields
/// of `request` that it does not set itself.
fn retarget(request: &ClientRequest, uri: http::Uri) -> io::Result<ClientRequest> {
    let mut next = uri.into_client_request().map_err(io::Error::other)?;
    for name in request.headers().keys() {
        if next.headers().contains_key(name) {
            continue;
        }
        for v in request.headers().get_all(name) {
            next.headers_mut().append(name.clone(), v.clone());
        }
    }
    Ok(next)
}

/// [`dial`] and [`dial_tls`]: a `ws://` URL over TCP, a `wss://` one over
/// TLS with `tls` (the default connector without), redirects followed.
async fn dial_following(
    request: ClientRequest,
    tls: Option<&tokio_rustls::TlsConnector>,
    options: &Options,
) -> io::Result<PipeIo> {
    let tls = tls.cloned();
    let shared = Arc::new(options.clone());
    follow(request, options, move |r| {
        let (tls, options) = (tls.clone(), shared.clone());
        async move { dial_once(r, tls.as_ref(), &options).await }
    })
    .await
}

/// Where `uri` is served: whether over TLS, its host and port.
fn endpoint(uri: &http::Uri) -> io::Result<(bool, String, u16)> {
    let secure = match uri.scheme_str() {
        Some("wss") => true,
        Some("ws") => false,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a ws:// or wss:// URL",
            ));
        }
    };
    let host = uri
        .host()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "URL without a host"))?;
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
    Ok((secure, host, port))
}

/// A `wss://` URL without a TLS configuration.
#[cfg(not(feature = "wss"))]
fn no_tls() -> Hop {
    Hop::Failed(io::Error::new(
        io::ErrorKind::InvalidInput,
        "a wss:// URL needs dial_tls or the wss feature",
    ))
}

/// One upgrade request to its URL's host and port.
async fn dial_once(
    request: ClientRequest,
    tls: Option<&tokio_rustls::TlsConnector>,
    options: &Options,
) -> Result<PipeIo, Hop> {
    let (secure, host, port) = endpoint(request.uri())?;
    if !secure {
        let tcp =
            zmux::__private::connect_tcp((host.as_str(), port), options.socket_setup.as_ref())
                .await?;
        let _ = tcp.set_nodelay(true);
        return upgrade_over(tcp, request, options, &CarrierInfo::new()).await;
    }
    #[cfg(feature = "wss")]
    let tls = &tls
        .cloned()
        .unwrap_or_else(|| tokio_rustls::TlsConnector::from(default_tls_config()));
    #[cfg(not(feature = "wss"))]
    let Some(tls) = tls else {
        return Err(no_tls());
    };
    let name = ServerName::try_from(host.clone())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let tcp =
        zmux::__private::connect_tcp((host.as_str(), port), options.socket_setup.as_ref()).await?;
    let _ = tcp.set_nodelay(true);
    let peer = tcp.peer_addr().ok();
    let conn = TlsConnection::client(tls.connect(name, tcp).await?, &host);
    let mut info = conn.info();
    if let Some(p) = peer {
        info = info.with_source(p).with_peer(p);
    }
    upgrade_over(conn, request, options, &info).await
}

/// A carrier over a new WebSocket on `io`, an established byte stream such
/// as a TLS stream: the client handshake for `request` (a `ws://` or
/// `wss://` URL, or a request with headers), the subprotocols and the
/// credential's header field as in [`dial`]. Supply the outer connection's
/// metadata in `info`: [`CarrierInfo::with_encrypted`] for bearer tickets,
/// or [`CarrierInfo::with_prefix_binding`] with the completed TLS 1.3
/// connection's exporter for bound tickets. A redirect is not followed:
/// the error carries it as a [`RedirectError`].
///
/// Over a `TcpStream`, a tokio-rustls stream over one or a
/// [`TlsConnection`], a pipe that zmux fails is aborted without a Close
/// frame; over a [`TlsConnection`] of TLS 1.3 the carrier also has the
/// connection's exporter and is declared secure, as with [`dial_tls`]. Give
/// a carrier over another stream these itself ([`PipeIo::with_tcp_socket`],
/// [`PipeIo::with_exporter`]).
///
/// ```no_run
/// # async fn example(tls: tokio_rustls::TlsConnector,
/// #     name: tokio_rustls::rustls::pki_types::ServerName<'static>) -> std::io::Result<()> {
/// let tcp = tokio::net::TcpStream::connect("example.com:443").await?;
/// let conn = zmux_rustls::TlsConnection::client(tls.connect(name, tcp).await?, "example.com");
/// let info = conn.info();
/// let pipe = zmux_websocket::dial_over(conn, "wss://example.com/zmux", &Default::default(), &info).await?;
/// # drop(pipe);
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// `InvalidInput` for a credential header that cannot be sent,
/// `ConnectionRefused` when the server answers without upgrading (with a
/// [`RedirectError`] when it redirects), `Other` for an invalid request or a failed handshake.
pub async fn dial_over<S>(
    io: S,
    request: impl IntoClientRequest + Unpin,
    options: &Options,
    info: &CarrierInfo,
) -> io::Result<PipeIo>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request = request.into_client_request().map_err(io::Error::other)?;
    bounded(options, async {
        Ok(upgrade_over(io, request, options, info).await?)
    })
    .await
}

/// The client handshake of `request` on `io`, a connection with metadata
/// `info`: the one path of every client carrier.
async fn upgrade_over<S>(
    io: S,
    request: ClientRequest,
    options: &Options,
    info: &CarrierInfo,
) -> Result<PipeIo, Hop>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request = offer(request, options, info)?;
    let underlay = Underlay::of(&io);
    let (ws, response) =
        tokio_tungstenite::client_async_with_config(request, Input(io), Some(ws_config()))
            .await
            .map_err(not_upgraded)?;
    Ok(underlay.apply(pipe(ws, negotiated(&response))))
}

/// What a failed client handshake is.
fn not_upgraded(e: tokio_tungstenite::tungstenite::Error) -> Hop {
    match e {
        // The server or an intermediary answered without upgrading.
        tokio_tungstenite::tungstenite::Error::Http(r) => {
            let status = r.status().as_u16();
            if zmux::adapter::redirect::is_redirect(status) {
                let location = r
                    .headers()
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                Hop::Redirect(status, location)
            } else {
                Hop::Failed(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("the server answered {}", r.status()),
                ))
            }
        }
        e => Hop::Failed(io::Error::other(e)),
    }
}

/// A carrier over a new WebSocket over TLS to a `wss://` `request`: TCP to
/// the URL's host and port (443 by default), TLS with `tls` for the host's
/// name (the application's client configuration chooses roots, ALPN and
/// early data, as with the other adapters), then the client handshake,
/// with the credential given the server's address, the negotiated ALPN
/// identifier, the host's name and the TLS exporter. Over TLS 1.3 the
/// carrier has the connection's exporter and is declared secure
/// ([`PipeIo::with_carrier_secure`]), for Bound joins and the session's
/// exporter. A pipe that zmux fails is aborted without a Close frame.
/// Redirects of the upgrade are followed as [`Options::with_max_redirects`]
/// says, each over a new connection with the credential presented anew.
///
/// # Errors
///
/// `InvalidInput` for a request that is not a valid client request, or a
/// credential header that cannot be sent; the connect's and TLS
/// handshake's errors; `ConnectionRefused` when the server answers
/// without upgrading, after the redirects followed; `Other` for a failed
/// handshake.
pub async fn dial_tls(
    request: impl IntoClientRequest + Unpin,
    tls: &tokio_rustls::TlsConnector,
    options: &Options,
) -> io::Result<PipeIo> {
    let request = request.into_client_request().map_err(io::Error::other)?;
    bounded(options, dial_following(request, Some(tls), options)).await
}

/// A TLS connector for `wss://` that trusts `roots`, with rustls's ring provider, its
/// safe default protocol versions and the ALPN identifier `http/1.1`, as [`serve_tls`]
/// expects; [`dial`] uses the one of the Mozilla roots.
///
/// # Panics
///
/// Only if rustls's ring provider lacks its safe default protocol
/// versions, which it does not.
#[cfg(feature = "wss")]
#[must_use]
pub fn tls_connector(roots: rustls::RootCertStore) -> tokio_rustls::TlsConnector {
    tokio_rustls::TlsConnector::from(tls_config(roots))
}

/// The configuration of [`tls_connector`].
#[cfg(feature = "wss")]
#[allow(
    deprecated,
    reason = "ring is the crate's TLS backend (no C toolchain); its provider lacks post-quantum groups, which rustls flags"
)]
fn tls_config(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("the ring provider supports the default protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// The [`tls_config`] of the Mozilla roots of webpki-roots, made once.
#[cfg(feature = "wss")]
fn default_tls_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            tls_config(rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
        })
        .clone()
}

/// The request with the offered subprotocols unless it names its own, and
/// the header field of [`Options::with_credential`] for a carrier with metadata
/// `info`.
fn offer(
    mut request: ClientRequest,
    options: &Options,
    info: &CarrierInfo,
) -> io::Result<ClientRequest> {
    let offer = options.offer();
    if !offer.is_empty() && !request.headers().contains_key(PROTOCOL_HEADER) {
        let offer = offer.join(", ");
        let value = HeaderValue::from_str(&offer).map_err(io::Error::other)?;
        request.headers_mut().insert(PROTOCOL_HEADER, value);
    }
    if let Some(c) = &options.credential {
        let (name, value) = c.header(info)?;
        let name = http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let value = HeaderValue::from_str(&value)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        request.headers_mut().insert(name, value);
    }
    Ok(request)
}

/// The subprotocol the server selected.
fn negotiated(response: &ClientResponse) -> Option<String> {
    response
        .headers()
        .get(PROTOCOL_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// What became of an upgrade request ([`accept`]).
#[derive(Debug)]
// Returned once per connection and taken apart at once.
#[allow(clippy::large_enum_variant)]
pub enum Upgrade<S> {
    /// Upgraded: the carrier, which passes the admission its head deferred
    /// (or goes on as accepted) with [`Upgraded::admit`].
    Upgraded(Upgraded),
    /// Not upgraded: the connection, every byte read from it replayed in
    /// front, for the application's HTTP handler (a request taken over as
    /// a request, not as a carrier); without one, answer it with
    /// [`not_found`].
    Refused(Prefixed<S>),
    /// Stalled or closed by the admission; nothing more to do.
    Ended,
}

/// An upgraded WebSocket carrier ([`Upgrade::Upgraded`]), its entry into
/// the listener with it.
#[derive(Debug)]
pub struct Upgraded {
    pipe: PipeIo,
    entry: Entry,
}

impl Upgraded {
    /// The carrier changed by `f` before its admission, for what the
    /// caller knows of the connection under it
    /// ([`PipeIo::with_tcp_socket`], a TLS binding).
    #[must_use]
    pub fn map_pipe(self, f: impl FnOnce(PipeIo) -> PipeIo) -> Self {
        Self {
            pipe: f(self.pipe),
            entry: self.entry,
        }
    }

    /// The carrier through the rest of its admission
    /// ([`Entry::admit_first`]): when the head deferred the decision
    /// ([`zmux::AdmissionVerdict::Defer`]), it is taken on the carrier's
    /// first message, within what remains of the peek timeout; a
    /// `Fallback` then hands the carrier, its first message replayed, to
    /// the listener's fallback ([`zmux::ListenerConfig::fallback`], a
    /// [`zmux::Takeover`]) and returns once that completed. The accepted
    /// carrier and its hint, for [`Listener::handle_pipe`]; `None` when it
    /// was not accepted.
    pub async fn admit(self) -> Option<(PipeIo, PipeHint)> {
        let Self { pipe, mut entry } = self;
        let first = std::future::ready(Ok(zmux::adapter::AdmitIo::pipe(pipe)));
        let io = entry.admit_first(CarrierInfo::new(), first).await?;
        Some((io, PipeHint::from_entry(entry)))
    }
}

/// Upgrades one accepted connection, any byte stream such as a TLS
/// stream, to a WebSocket carrier (messages of at most one record), or
/// refuses it. `entry` is the connection's entry into the listener
/// ([`ListenerAdapter::enter`](zmux::adapter::ListenerAdapter::enter), taken before its TLS handshake). Nothing is
/// written on the connection before the upgrade is decided.
///
/// The request head is read first, up to [`Options::max_request_head`]
/// bytes (bound the call: [`serve`] bounds it with the listener's
/// handshake timeout); with the TLS handshake before, it is the carrier's
/// outer handshake. It is upgraded when it is a WebSocket upgrade request
/// (`GET`, HTTP/1.1, `Connection: upgrade`, `Upgrade: websocket`, version
/// 13 and a key), the client offers a subprotocol that `options` accepts
/// (an identifier of it or its draft-01 alias; the first offered one is
/// selected), and the listener's admission
/// ([`zmux::ListenerConfig::admission`]) accepts it or defers its decision
/// to the carrier ([`Entry::decide_upgrade`]). The admission decides
/// on the request head, which the metadata carries
/// ([`CarrierInfo::request`], an `http::request::Parts`, and its header
/// fields, [`CarrierInfo::for_each_header`]; [`CarrierInfo::stage`] is the
/// head and [`CarrierInfo::upgrade`] is set), without a prefix
/// ([`zmux::Admission::prefix_auth`] takes its token from the request
/// header field), so that nothing is answered or read as a WebSocket
/// before the decision and a refused request is replayed as it came. A
/// decision deferred to the carrier ([`zmux::AdmissionVerdict::Defer`])
/// is taken on its first message by [`Upgraded::admit`], with the same
/// metadata. It also has what `info` gives
/// of the connection (over TLS its exporter, ALPN identifier and server
/// name: `zmux_rustls::carrier_info`). Every other request, a malformed
/// or oversized head included, is [`Upgrade::Refused`], the bytes read
/// replayed, as is one the admission decides on with `Fallback` on its
/// head (a request, taken over as one); `Stall`
/// reads and discards for a stall's duration and then closes, and `Close`
/// closes, without a response ([`Upgrade::Ended`]). When the entry's peer
/// is an intermediary the listener trusts to report its client in a
/// forwarding header field, the client it reports is the carrier's source
/// instead ([`zmux::TrustedProxies::source`], [`Entry::set_source`]). An
/// upgrade that an intermediary
/// forwarded from TLS early data (`Early-Data: 1`) is answered
/// `425 Too Early` before any admission and is [`Upgrade::Ended`]. A
/// refused or too-early request counts in the listener's statistics as a
/// failed handshake. Over TLS, give the carrier the TCP socket underneath
/// ([`PipeIo::with_tcp_socket`], [`Upgraded::map_pipe`]) so that a failed
/// pipe is aborted without a Close frame. The carrier has no exporter and
/// is not declared secure ([`PipeIo::with_carrier_secure`]): the stream is
/// the caller's, and [`serve_tls`] gives both.
///
/// ```no_run
/// # async fn example(listener: zmux::Listener, tcp: tokio::net::TcpListener,
/// #     tls: tokio_rustls::TlsAcceptor) -> std::io::Result<()> {
/// use zmux_websocket::Upgrade;
///
/// // wss://: the slot, TLS, then the upgrade.
/// let (conn, peer) = tcp.accept().await?;
/// let Some(entry) = listener.adapter().enter(peer, None) else {
///     return Ok(());
/// };
/// let conn = tls.accept(conn).await?;
/// // zmux_rustls::carrier_info(c) also gives the TLS exporter, for bound
/// // tokens.
/// let options = zmux_websocket::Options::default();
/// let upgraded = zmux_websocket::accept(conn, entry, |_| zmux::CarrierInfo::new(), &listener, &options);
/// match upgraded.await? {
///     Upgrade::Upgraded(carrier) => {
///         if let Some((pipe, hint)) = carrier.admit().await {
///             let _ = listener.handle_pipe(pipe, hint).await;
///         }
///     }
///     Upgrade::Refused(mut conn) => zmux_websocket::not_found(&mut conn).await?,
///     Upgrade::Ended => {}
/// }
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// A read or write error of `io` while the request head is read or the
/// response written.
pub async fn accept<S, I>(
    io: S,
    entry: Entry,
    info: I,
    listener: &Listener,
    options: &Options,
) -> io::Result<Upgrade<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    I: FnOnce(&S) -> CarrierInfo,
{
    let (upgrade, outcome) = accept_routed(io, entry, info, listener, options).await?;
    if let Some(outcome) = outcome {
        outcome.complete(true);
    }
    Ok(upgrade)
}

async fn accept_routed<S, I>(
    mut io: S,
    mut entry: Entry,
    info: I,
    listener: &Listener,
    options: &Options,
) -> io::Result<(Upgrade<S>, Option<zmux::__private::RequestFallback>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    I: FnOnce(&S) -> CarrierInfo,
{
    let Some(head) = entry
        .setup_step(read_head(&mut io, options.max_request_head))
        .await
    else {
        return Ok((Upgrade::Ended, None));
    };
    let (buf, head_len) = head?;
    // Not an upgrade this server takes: a failed upgrade (the entry
    // dropped counts it).
    let Some(head_len) = head_len else {
        return Ok((Upgrade::Refused(Prefixed::new(io, buf)), None));
    };
    let Some(upgrade) = parse_upgrade(&buf[..head_len], options) else {
        return Ok((Upgrade::Refused(Prefixed::new(io, buf)), None));
    };
    let fields = || &upgrade.parts.headers;
    if zmux::adapter::forwarded_early_data(fields()) {
        // Forwarded from TLS early data: no carrier is taken from it, and
        // the intermediary repeats it after its handshake.
        io.write_all(TOO_EARLY).await?;
        let _ = io.shutdown().await;
        return Ok((Upgrade::Ended, None));
    }
    // Behind a PROXY protocol header, the client it reported is the hop
    // whose forwarding header field counts.
    let source = listener
        .adapter()
        .trusted_proxies()
        .source(entry.source(), fields());
    if !entry.set_source(source) {
        return Ok((Upgrade::Ended, None));
    }
    let admit = {
        let Some(info) = entry.host(|| info(&io)) else {
            return Ok((Upgrade::Ended, None));
        };
        entry
            .decide_upgrade(info.with_request_head(Arc::new(upgrade.parts.clone()), header_fields))
            .await
    };
    match admit {
        Admit::Accept(_) | Admit::Defer | Admit::TakeOver(_) => {}
        Admit::Fallback(_) => {
            let fallback = entry.request_fallback();
            return Ok((Upgrade::Refused(Prefixed::new(io, buf)), fallback));
        }
        Admit::Stall => {
            entry
                .stall_request(Some(io), |io| async move {
                    if let Some(mut io) = io {
                        let _ = io.shutdown().await;
                    }
                })
                .await;
            return Ok((Upgrade::Ended, None));
        }
        _ => return Ok((Upgrade::Ended, None)),
    }
    let memory = entry.reserve_memory(WS_WORKSPACE)?;
    let response = upgrade.response();
    let Some(flushed) = entry
        .upgrade_step(async {
            io.write_all(response.as_bytes()).await?;
            io.flush().await
        })
        .await
    else {
        return Ok((Upgrade::Ended, None));
    };
    flushed?;
    let rest = buf[head_len..].to_vec();
    let ws = WebSocketStream::from_partially_read(Input(io), rest, Role::Server, Some(ws_config()))
        .await;
    Ok((
        Upgrade::Upgraded(Upgraded {
            pipe: pipe_with_reservation(ws, upgrade.protocol, Some(memory), None),
            entry,
        }),
        None,
    ))
}

/// Answers a refused request with `404 Not Found` and ends the
/// connection's write side: the answer of a server without an HTTP
/// handler for requests it does not upgrade.
///
/// # Errors
///
/// The write or shutdown error of `io`.
pub async fn not_found<S: AsyncWrite + Unpin + ?Sized>(io: &mut S) -> io::Result<()> {
    io.write_all(NOT_FOUND).await?;
    io.shutdown().await
}

const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const TOO_EARLY: &[u8] =
    b"HTTP/1.1 425 Too Early\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Reads until the end of the request head: the bytes read, and the
/// head's length once its end is among them within `limit` bytes (`None`
/// when the connection ended, or the limit passed, before it).
async fn read_head<S: AsyncRead + Unpin>(
    io: &mut S,
    limit: usize,
) -> io::Result<(Vec<u8>, Option<usize>)> {
    let mut buf = Vec::with_capacity(limit.min(1024));
    let mut chunk = [0u8; 1024];
    loop {
        let n = io
            .read(&mut chunk[..(limit - buf.len()).clamp(1, 1024)])
            .await?;
        if n == 0 {
            return Ok((buf, None));
        }
        let from = buf.len().saturating_sub(2);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = head_end(&buf, from) {
            return Ok((buf, Some(end)));
        }
        if buf.len() >= limit {
            return Ok((buf, None));
        }
    }
}

/// The end of a request head in `buf`, searched from `from`: the empty
/// line after its fields, ended by CRLF or by a bare LF as HTTP/1.1
/// parsers accept (`\n\n` or `\n\r\n`).
fn head_end(buf: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while let Some(p) = buf[i..].iter().position(|&b| b == b'\n') {
        let lf = i + p;
        match buf.get(lf + 1..) {
            Some([b'\n', ..]) => return Some(lf + 2),
            Some([b'\r', b'\n', ..]) => return Some(lf + 3),
            _ => i = lf + 1,
        }
    }
    None
}

/// A request head that upgrades.
struct UpgradeRequest {
    parts: http::request::Parts,
    protocol: Option<String>,
    accept_key: String,
}

impl UpgradeRequest {
    /// The answer that upgrades.
    fn response(&self) -> String {
        let selected = self
            .protocol
            .as_ref()
            .map(|p| format!("{PROTOCOL_HEADER}: {p}\r\n"))
            .unwrap_or_default();
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Accept: {}\r\n{selected}\r\n",
            self.accept_key
        )
    }
}

/// The upgrade of `head` (a complete request head), when it is a
/// WebSocket upgrade request offering a subprotocol `options` accepts.
#[allow(
    clippy::naive_bytecount,
    reason = "a single request head; not worth a counting dependency"
)]
fn parse_upgrade(head: &[u8], options: &Options) -> Option<UpgradeRequest> {
    // Every field ends with a LF, with or without CR.
    let lines = head.iter().filter(|&&b| b == b'\n').count();
    let mut headers = vec![httparse::EMPTY_HEADER; lines];
    let mut req = httparse::Request::new(&mut headers);
    if !matches!(req.parse(head), Ok(httparse::Status::Complete(_))) || req.version != Some(1) {
        return None;
    }
    let mut builder = http::Request::builder()
        .method(req.method?)
        .uri(req.path?)
        .version(http::Version::HTTP_11);
    for h in req.headers.iter() {
        builder = builder.header(h.name, h.value);
    }
    let (parts, ()) = builder.body(()).ok()?.into_parts();
    let headers = &parts.headers;
    if zmux_http_head::websocket(&parts.method, parts.version, headers, None)
        != zmux_http_head::WebSocket::Opening
    {
        return None;
    }
    let key = headers.get("sec-websocket-key")?;
    let offered = zmux_http_head::tokens(headers, PROTOCOL_HEADER)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let protocol = options.accept(&offered)?;
    Some(UpgradeRequest {
        accept_key: derive_accept_key(key.as_bytes()),
        protocol,
        parts,
    })
}

/// Serves WebSocket upgrades on a TCP listener until `listener` is
/// closed: each connection, in a task of its own and as a setup of
/// [`zmux::adapter::ListenerAdapter::serve_connections`] (within the listener's
/// `handshake_timeout`), has the PROXY protocol header
/// of an intermediary the listener trusts to send it read first
/// ([`zmux::adapter::proxied_source`]: the client it reports is the source, a
/// forwarding header field then applies on top), takes its slot
/// ([`ListenerAdapter::enter`](zmux::adapter::ListenerAdapter::enter)) and is upgraded by [`accept`], the listener's
/// admission deciding. An upgraded carrier goes to
/// [`Listener::handle_pipe`] (new sessions to [`Listener::accept`]), and
/// a refused request to the listener's byte-stream fallback
/// ([`zmux::ListenerConfig::fallback`]), given the connection with every
/// byte read replayed and the source, or else is answered with
/// [`not_found`]. [`serve_tls`] serves `wss://`.
pub async fn serve(listener: Listener, tcp: TcpListener, options: Options) {
    serve_over(
        listener,
        tcp,
        options,
        |conn| std::future::ready(Ok(conn)),
        |_| CarrierInfo::new(),
    )
    .await;
}

/// Serves WebSocket upgrades over TLS (`wss://`) on a TCP listener until
/// `listener` is closed, as [`serve`] does: the PROXY protocol header of a
/// trusted intermediary is read and the slot taken before the
/// handshake, the handshake and the upgrade run within the listener's
/// `handshake_timeout`, and the admission decides with the connection's
/// exporter, ALPN identifier and server name
/// (as `zmux_rustls::carrier_info` gives). Over TLS 1.3 a carrier has the
/// connection's exporter and is declared secure
/// ([`PipeIo::with_carrier_secure`]), for Bound joins and the session's
/// exporter. `tls` should offer the ALPN identifier `http/1.1`.
pub async fn serve_tls(
    listener: Listener,
    tcp: TcpListener,
    tls: tokio_rustls::TlsAcceptor,
    options: Options,
) {
    serve_over(
        listener,
        tcp,
        options,
        move |conn| {
            let accepted = tls.accept(conn);
            async move { accepted.await.map(TlsConnection::new) }
        },
        TlsConnection::info,
    )
    .await;
}

/// [`serve`] with `setup` (a TLS handshake) between the PROXY protocol
/// header and the upgrade, `info` the metadata of a set-up connection.
async fn serve_over<C, S, SF>(
    listener: Listener,
    tcp: TcpListener,
    options: Options,
    setup: S,
    info: fn(&C) -> CarrierInfo,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Fn(TcpStream) -> SF + Send + Sync + 'static,
    SF: Future<Output = io::Result<C>> + Send,
{
    let trusted = listener.adapter().trusted_proxies().clone();
    let shared = Arc::new((options, trusted, setup));
    let upgrade = {
        let listener = listener.clone();
        move |(mut conn, peer): (TcpStream, SocketAddr), guard: zmux::adapter::SetupGuard| {
            let (shared, listener) = (shared.clone(), listener.clone());
            async move {
                let (options, trusted, setup) = &*shared;
                let _ = conn.set_nodelay(true);
                let source = zmux::adapter::proxied_source(&mut conn, peer, trusted)
                    .await
                    .map_err(drop)?;
                let entry = guard.enter(peer, Some(source)).ok_or(())?;
                // A failed handshake or upgrade counts with the entry.
                let conn = setup(conn).await.map_err(drop)?;
                let underlay = Underlay::of(&conn);
                let (upgraded, outcome) = accept_routed(conn, entry, info, &listener, options)
                    .await
                    .map_err(drop)?;
                Ok::<_, ()>((upgraded, underlay, source, outcome))
            }
        }
    };
    let served = move |l: Listener,
                       (upgraded, underlay, source, outcome): (
        _,
        Underlay,
        _,
        Option<zmux::__private::RequestFallback>,
    )| async move {
        match upgraded {
            Upgrade::Upgraded(carrier) => {
                let carrier = carrier.map_pipe(|io| underlay.apply(io));
                if let Some((io, hint)) = carrier.admit().await {
                    let _ = l.handle_pipe(io, hint).await;
                }
            }
            Upgrade::Refused(conn) => {
                let adapter = l.adapter();
                if adapter.has_fallback() {
                    let (conn, prefix) = conn.into_parts();
                    let info = CarrierInfo::new().with_source(source);
                    // Made a pipe with the capabilities of the other
                    // paths: the TCP socket and the TLS binding.
                    let io = zmux::adapter::AdmitIo::stream(conn, move |c| {
                        underlay.apply(PipeIo::new(c))
                    });
                    adapter.take_over_request(info, io, prefix, outcome).await;
                } else {
                    if let Some(outcome) = outcome {
                        outcome.complete(false);
                    }
                    let mut conn = conn;
                    let _ = not_found(&mut conn).await;
                }
            }
            Upgrade::Ended => {}
        }
    };
    listener
        .adapter()
        .serve_connections(|| async { Some(tcp.accept().await) }, upgrade, served)
        .await;
}

/// The subprotocols of the carrier: the identifiers a client offers (with
/// their draft-01 aliases after them) and a server accepts.
///
/// ```
/// use zmux_websocket::Options;
///
/// // qmux-02.chat (and its alias qmux-01.chat) ...
/// let chat = Options::for_application("chat");
/// // ... or an application's own identifier, as a QMux-over-WebSocket
/// // application defines it.
/// let moq = Options::for_protocol("moq-transport-18");
/// # drop((chat, moq));
/// ```
#[derive(Debug, Clone)]
pub struct Options {
    socket_setup: Option<zmux::TcpSetup>,
    protocols: Vec<String>,
    no_subprotocol: bool,
    credential: Option<Arc<dyn CarrierCredential>>,
    max_request_head: usize,
    max_redirects: usize,
    timeout: std::time::Duration,
}

/// The default of [`Options::max_request_head`].
pub const DEFAULT_MAX_REQUEST_HEAD: usize = 16 << 10;

impl Default for Options {
    /// `qmux-02`, with its alias `qmux-01`; no admission.
    fn default() -> Self {
        Self::for_protocol(
            String::from_utf8_lossy(zmux::__private::ident::DEFAULT_ALPN).into_owned(),
        )
    }
}

impl Options {
    /// The defaults: `qmux-02`, with its alias `qmux-01`; no credential.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `qmux-02.<application>` (and its alias `qmux-01.<application>`).
    #[must_use]
    pub fn for_application(application: &str) -> Self {
        Self::for_protocol(format!(
            "{}.{application}",
            String::from_utf8_lossy(zmux::__private::ident::DEFAULT_ALPN)
        ))
    }

    /// An identifier used as it is, such as an application's own ALPN
    /// identifier; one that does not end in `-02` has no alias.
    pub fn for_protocol(id: impl Into<String>) -> Self {
        Self {
            protocols: vec![id.into()],
            no_subprotocol: false,
            socket_setup: None,
            credential: None,
            max_request_head: DEFAULT_MAX_REQUEST_HEAD,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            timeout: zmux::adapter::DIAL_TIMEOUT,
        }
    }

    /// Runs before each built-in TCP connection attempt, including redirects.
    #[must_use]
    pub fn with_socket_setup(mut self, setup: zmux::TcpSetup) -> Self {
        self.socket_setup = Some(setup);
        self
    }

    /// With this bound on a client's dial, from the TCP connect to the
    /// upgrade's response, redirects included (default
    /// [`zmux::adapter::DIAL_TIMEOUT`], 10 s); a dial not done within it
    /// fails with `TimedOut`.
    #[must_use]
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The bound on a client's dial.
    #[must_use]
    pub fn timeout(&self) -> std::time::Duration {
        self.timeout
    }

    /// With the credential a client presents in a request header field
    /// ([`CarrierCredential::header`]), such as a prefix authentication token.
    #[must_use]
    pub fn with_credential(mut self, credential: Arc<dyn CarrierCredential>) -> Self {
        self.credential = Some(credential);
        self
    }

    /// With this bound on a request head a server reads (default
    /// and 0: [`DEFAULT_MAX_REQUEST_HEAD`]): a longer one is refused.
    #[must_use]
    pub fn with_max_request_head(mut self, bytes: usize) -> Self {
        self.max_request_head = match bytes {
            0 => DEFAULT_MAX_REQUEST_HEAD,
            _ => bytes,
        };
        self
    }

    /// The bound on a request head a server reads.
    #[must_use]
    pub fn max_request_head(&self) -> usize {
        self.max_request_head
    }

    /// With this bound on the redirects of the upgrade a client follows
    /// (default [`DEFAULT_MAX_REDIRECTS`]; 0 follows none). A redirect is
    /// followed only to the same host: the same scheme and port, or `ws`
    /// to `wss` on any port; never `wss` to `ws`, another host, or a
    /// location with credentials. Each is a new connection with the
    /// credential presented anew. One not followed fails the dial with a
    /// [`RedirectError`].
    #[must_use]
    pub fn with_max_redirects(mut self, redirects: usize) -> Self {
        self.max_redirects = redirects;
        self
    }

    /// The bound on the redirects of the upgrade a client follows.
    #[must_use]
    pub fn max_redirects(&self) -> usize {
        self.max_redirects
    }

    /// With one more identifier, after the others in preference.
    #[must_use]
    pub fn with_protocol(mut self, id: impl Into<String>) -> Self {
        self.protocols.push(id.into());
        self
    }

    /// Without a subprotocol (default off): a server also upgrades a
    /// request that offers none, and a client offers none, its
    /// identifiers then serving only as a server's. Such a carrier has no
    /// application protocol identifier. A request that offers
    /// subprotocols, none of them accepted, is still refused.
    #[must_use]
    pub fn with_no_subprotocol(mut self, on: bool) -> Self {
        self.no_subprotocol = on;
        self
    }

    /// The offer: the identifiers, then their aliases; none
    /// ([`Options::with_no_subprotocol`]).
    fn offer(&self) -> Vec<String> {
        if self.no_subprotocol {
            return Vec::new();
        }
        let aliases = self
            .protocols
            .iter()
            .filter_map(|p| zmux::__private::ident::alpn_alias(p.as_bytes()))
            .map(|a| String::from_utf8_lossy(&a).into_owned());
        self.protocols.iter().cloned().chain(aliases).collect()
    }

    /// Whether a server upgrades a request offering `offered` (empty
    /// tokens ignored), and with which subprotocol: `Some(None)` for one
    /// that offers none, with [`Options::with_no_subprotocol`].
    #[allow(
        clippy::option_option,
        reason = "refusal, and acceptance with or without a subprotocol, are three distinct outcomes"
    )]
    pub(crate) fn accept(&self, offered: &[String]) -> Option<Option<String>> {
        if offered.iter().all(String::is_empty) {
            return self.no_subprotocol.then_some(None);
        }
        self.select(offered).map(Some)
    }

    /// The offered identifier selected: the first of
    /// these, in order, that the client offered as it is or as its alias;
    /// the identifier as it is when both were offered.
    pub(crate) fn select(&self, offered: &[String]) -> Option<String> {
        zmux::__private::ident::select_alpn(
            self.protocols.iter().map(String::as_bytes),
            offered.iter().map(String::as_bytes),
        )
        .and_then(|chosen| offered.iter().find(|o| o.as_bytes() == chosen))
        .cloned()
    }
}

/// The message limits: one byte more than the largest record's Frames
/// field, so that a peer cannot make the stack buffer much more than a
/// record before the carrier sees it, and a message above the session's
/// `max_record_size` reaches it as the record above the limit that it is
/// (`FRAME_ENCODING_ERROR`) rather than as a carrier failure. The session's
/// read buffer holds every message this lets through.
///
/// Writes are not buffered beyond the frame being written: every message
/// goes to the socket as it is sent, so that the socket's low-water mark,
/// not a library buffer the session cannot see, bounds what the carrier
/// holds unsent.
pub(crate) fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(WS_READ_BUFFER)
        .write_buffer_size(0)
        .max_write_buffer_size(WS_MAX_WRITE)
        .max_message_size(Some(WS_MESSAGE))
        .max_frame_size(Some(WS_MESSAGE))
}

const WS_MESSAGE: usize = {
    let size = zmux::__private::params::ZMUX_MAX_RECORD_SIZE + 1;
    assert!(size <= usize::MAX as u64);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the constant assertion checks the conversion"
    )]
    let size = size as usize;
    size
};
const WS_READ_BUFFER: usize = 2 * WS_MESSAGE;
/// One frame: the largest message and its header.
const WS_MAX_WRITE: usize = WS_MESSAGE + 14;
// Space for buffer growth and the frame being decoded, assembled or written.
const WS_WORKSPACE: u64 = (2 * WS_READ_BUFFER + 4 * WS_MESSAGE + 2 * WS_MAX_WRITE) as u64;

/// The receiving half: one binary message per read.
struct Reader<S> {
    input: Option<zmux_http_head::InputCheck>,
    stream: SplitStream<WebSocketStream<S>>,
    _memory: Option<Arc<MemoryCharge>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Reader<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let reader = &mut *self;
            let next = zmux_http_head::InputCheck::poll(reader.input.as_ref(), || {
                Pin::new(&mut reader.stream).poll_next(cx)
            });
            let msg = match ready!(next) {
                // The end of the stream without a Close frame is reported
                // as an error by tungstenite; a Close frame is the end.
                None | Some(Ok(Message::Close(_))) => return Poll::Ready(Ok(())),
                Some(Err(tokio_tungstenite::tungstenite::Error::Capacity(
                    tokio_tungstenite::tungstenite::error::CapacityError::MessageTooLong { .. },
                ))) => return Poll::Ready(Err(zmux::adapter::message_too_large())),
                Some(Err(e)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, e)));
                }
                Some(Ok(m)) => m,
            };
            match msg {
                // An empty message is an empty record, a no-op for the
                // session (a read of nothing would be the end).
                Message::Binary(b) if b.is_empty() => {
                    return Poll::Ready(Err(zmux::adapter::empty_message()));
                }
                Message::Binary(b) if b.len() <= buf.remaining() => {
                    buf.put_slice(&b);
                    return Poll::Ready(Ok(()));
                }
                // Not with zmux's session reader, whose buffer holds the
                // largest message `ws_config` lets through; a reader with
                // less room (an admission's bound, a stall) gets the error
                // that says so rather than a split record.
                Message::Binary(_) => {
                    return Poll::Ready(Err(zmux::adapter::message_too_large()));
                }
                Message::Text(_) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "a text message on a zmux carrier",
                    )));
                }
                // Pings are answered by the stack.
                _ => {}
            }
        }
    }
}

/// The sending half: one binary message per write, the session's buffer
/// as it is, flushed before the write returns.
struct Writer<S> {
    sink: SplitSink<WebSocketStream<S>, Message>,
    /// The messages handed to the sink and not yet flushed: their count and
    /// bytes.
    started: (usize, usize),
    _memory: Option<Arc<MemoryCharge>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Writer<S> {
    /// [`ChunkWrite::poll_write_message_batch`], `started` counting the
    /// messages already in the sink across `Pending`.
    fn write_batch(
        &mut self,
        cx: &mut Context<'_>,
        messages: &mut [zmux::Chunk],
    ) -> Poll<io::Result<usize>> {
        while let Some(msg) = messages.get(self.started.0) {
            // Answers to pings that wait for the carrier leave first: the
            // library's buffer has room for one whole frame.
            ready!(Pin::new(&mut self.sink).poll_flush(cx)).map_err(ws_error)?;
            // Shared with the sink; taken from `messages` once flushed.
            Pin::new(&mut self.sink)
                .start_send(Message::Binary(msg.clone().into_bytes()))
                .map_err(ws_error)?;
            self.started.0 += 1;
            self.started.1 += msg.len();
        }
        ready!(Pin::new(&mut self.sink).poll_flush(cx)).map_err(ws_error)?;
        let bytes = self.started.1;
        messages.fill(zmux::Chunk::new());
        Poll::Ready(Ok(bytes))
    }
}

fn ws_error(e: tokio_tungstenite::tungstenite::Error) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, e)
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> ChunkWrite for Writer<S> {
    /// `chunks` is one message.
    fn poll_write_chunks(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        chunks: &mut [zmux::Chunk],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_message_batch(cx, chunks)
    }

    fn has_submitted_write(&self) -> bool {
        self.started.0 != 0
    }

    fn takes_message_batches(&self) -> bool {
        true
    }

    /// The messages go into the sink's buffer, then one flush.
    fn poll_write_message_batch(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        messages: &mut [zmux::Chunk],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = this.write_batch(cx, messages);
        if r.is_ready() {
            // Done or failed: the next batch starts from its first message.
            this.started = (0, 0);
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sink).poll_flush(cx).map_err(ws_error)
    }

    /// Sends a Close frame: the graceful end.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sink).poll_close(cx).map_err(ws_error)
    }
}

/// A [`zmux::control::Candidate`] of [`zmux::CarrierKind::WebSocket`] for carrier
/// modes: a WebSocket to `url` (`ws://` or `wss://`, its target the
/// endpoint's) over a connection that `connect` makes, plain TCP or TLS,
/// with that connection's metadata, as [`dial_over`] takes them: the
/// credential is given the metadata of the connection it goes out on. Each
/// carrier starts at `url` and follows redirects as
/// [`Options::with_max_redirects`] says. `connect` is given the [`Origin`] to
/// connect to: that of `url`, or the `wss` one of the same host after a
/// redirect to it; one that makes no TLS connections fails an unexpected
/// secure origin with [`io::ErrorKind::Unsupported`].
///
/// ```no_run
/// # fn example(tls: tokio_rustls::TlsConnector,
/// #     name: tokio_rustls::rustls::pki_types::ServerName<'static>) {
/// let connect = move |_| {
///     let (tls, name) = (tls.clone(), name.clone());
///     async move {
///         let tcp = tokio::net::TcpStream::connect("192.0.2.1:443").await?;
///         let conn = tls.connect(name, tcp).await?;
///         let conn = zmux_rustls::TlsConnection::client(conn, "example.com");
///         let info = conn.info();
///         Ok((conn, info))
///     }
/// };
/// let candidate =
///     zmux_websocket::candidate(connect, "wss://example.com/zmux", &Default::default());
/// # drop(candidate);
/// # }
/// ```
pub fn candidate<C, F, S>(connect: C, url: &str, options: &Options) -> zmux::control::Candidate
where
    C: Fn(Origin) -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<(S, CarrierInfo)>> + Send + 'static,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let connect = Arc::new(connect);
    let target = Arc::new(zmux::HttpTarget::new(url));
    let options = Arc::new(options.clone());
    let named = target.clone();
    zmux::control::Candidate::new(
        zmux::CarrierKind::WebSocket.name(),
        zmux::CarrierKind::WebSocket,
        zmux::CarrierOpener::single(move |request| {
            let mut options = options.clone();
            if options.credential.is_none() {
                Arc::make_mut(&mut options).credential = request.credential;
            }
            let (connect, target, options) = (connect.clone(), target.clone(), options.clone());
            async move {
                let request = target
                    .base()
                    .into_client_request()
                    .map_err(io::Error::other)?;
                follow(request, &options, |r| {
                    let (connect, options) = (connect.clone(), options.clone());
                    async move {
                        let origin = Origin::of(&r.uri().to_string()).ok_or_else(|| {
                            let why = "not a ws:// or wss:// URL";
                            io::Error::new(io::ErrorKind::InvalidInput, why)
                        })?;
                        let (io, info) = connect(origin).await?;
                        upgrade_over(io, r, &options, &info).await
                    }
                })
                .await
            }
        }),
    )
    .with_target(named)
}

/// A [`zmux::control::Candidate`] of [`zmux::CarrierKind::WebSocket`] over TLS to a
/// `wss://` `url` ([`dial_tls`]). Each carrier starts at `url`.
#[must_use]
pub fn candidate_tls(
    url: &str,
    tls: tokio_rustls::TlsConnector,
    options: &Options,
) -> zmux::control::Candidate {
    let target = Arc::new(zmux::HttpTarget::new(url));
    let options = Arc::new(options.clone());
    let named = target.clone();
    zmux::control::Candidate::new(
        zmux::CarrierKind::WebSocket.name(),
        zmux::CarrierKind::WebSocket,
        zmux::CarrierOpener::single(move |request| {
            let mut options = options.clone();
            if options.credential.is_none() {
                Arc::make_mut(&mut options).credential = request.credential;
            }
            let (target, tls, options) = (target.clone(), tls.clone(), options.clone());
            async move {
                let request = target
                    .base()
                    .into_client_request()
                    .map_err(io::Error::other)?;
                dial_following(request, Some(&tls), &options).await
            }
        }),
    )
    .with_target(named)
}

/// Visits the header fields of a request head, for its admission.
pub(crate) fn header_fields(parts: &http::request::Parts, each: &mut dyn FnMut(&str, &[u8])) {
    zmux::adapter::visit_fields(&parts.headers, each);
}

#[cfg(test)]
#[allow(
    deprecated,
    reason = "rustls deprecates its ring provider for lacking post-quantum groups; zmux tests use ring to avoid a C toolchain"
)]
mod tests {
    use super::Options;

    /// The library holds no more than the frame being written: a write
    /// buffer the socket's low-water mark cannot see would let the carrier
    /// queue that much beyond it.
    #[test]
    fn the_library_buffers_no_more_than_one_frame() {
        let c = super::ws_config();
        assert_eq!(c.write_buffer_size, 0);
        assert!(c.max_write_buffer_size <= super::WS_MESSAGE + 14);
        assert!(c.max_write_buffer_size > super::WS_MESSAGE);
    }

    /// Pongs that wait for the carrier do not take the room of the next
    /// message.
    #[tokio::test]
    async fn a_message_behind_waiting_pongs_is_no_error() {
        use super::*;
        use futures_util::FutureExt as _;

        let (near, mut far) = tokio::io::duplex(64);
        let ws = WebSocketStream::from_raw_socket(near, Role::Server, Some(ws_config())).await;
        let (sink, stream) = ws.split();
        let mut reader = Reader {
            input: None,
            stream,
            _memory: None,
        };
        let mut writer = Writer {
            sink,
            started: (0, 0),
            _memory: None,
        };
        // Masked pings of 50 bytes, the mask zero.
        let mut ping = vec![0x89, 0x80 | 0x32, 0, 0, 0, 0];
        ping.extend([9; 50]);
        for _ in 0..3 {
            far.write_all(&ping).await.unwrap();
            assert!(reader.read(&mut [0; 8]).now_or_never().is_none());
        }
        let message = zmux::Chunk::from(vec![7; WS_MESSAGE - 1]);
        let mut messages = [message];
        let sending = async {
            std::future::poll_fn(|cx| {
                Pin::new(&mut writer).poll_write_message_batch(cx, &mut messages)
            })
            .await
            .unwrap()
        };
        let reading = async {
            let mut got = vec![0; 3 * 52 + 4 + WS_MESSAGE - 1];
            far.read_exact(&mut got).await.unwrap();
            assert_eq!(got.last(), Some(&7));
        };
        let (sent, ()) = tokio::join!(sending, reading);
        assert_eq!(sent, WS_MESSAGE - 1);
    }

    fn offer(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    /// The server's order of preference decides, and the identifier as it
    /// is wins over its alias.
    #[test]
    fn the_server_selects_in_its_own_order() {
        let o = Options::for_protocol("app-02").with_protocol("qmux-02");
        assert_eq!(
            o.select(&offer(&["qmux-02", "app-02"])).as_deref(),
            Some("app-02")
        );
        assert_eq!(
            o.select(&offer(&["qmux-02", "app-01"])).as_deref(),
            Some("app-01")
        );
        assert_eq!(
            o.select(&offer(&["app-01", "app-02"])).as_deref(),
            Some("app-02")
        );
        assert_eq!(o.select(&offer(&["qmux-01"])).as_deref(), Some("qmux-01"));
        assert_eq!(o.select(&offer(&["qmux-00", "other"])), None);
    }

    #[test]
    fn a_head_ends_with_crlf_or_bare_lf() {
        use super::head_end;
        assert_eq!(head_end(b"GET / HTTP/1.1\r\nA: b\r\n\r\nx", 0), Some(24));
        assert_eq!(head_end(b"GET / HTTP/1.1\nA: b\n\nx", 0), Some(21));
        assert_eq!(head_end(b"GET / HTTP/1.1\nA: b\n\r\nx", 0), Some(22));
        assert_eq!(head_end(b"GET / HTTP/1.1\r\nA: b\r\n", 0), None);
        let head = b"GET / HTTP/1.1\nHost: h\nConnection: Upgrade\nUpgrade: websocket\n\
            Sec-WebSocket-Version: 13\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\n\
            Sec-WebSocket-Protocol: qmux-02\n\n";
        let end = head_end(head, 0).unwrap();
        assert_eq!(end, head.len());
        assert!(super::parse_upgrade(&head[..end], &Options::new()).is_some());
    }

    #[test]
    fn no_subprotocol() {
        let o = Options::default();
        assert_eq!(o.accept(&[]), None);
        let o = o.with_no_subprotocol(true);
        assert_eq!(o.accept(&[]), Some(None));
        assert_eq!(o.accept(&offer(&[""])), Some(None));
        assert_eq!(o.accept(&offer(&["qmux-02"])), Some(Some("qmux-02".into())));
        assert_eq!(o.accept(&offer(&["other"])), None);
        assert_eq!(o.offer(), Vec::<String>::new());
    }
}
