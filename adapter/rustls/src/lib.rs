//! TLS 1.3 pipe carriers for zmux over tokio-rustls.
//!
//! One step from an address to a session, and from a TCP listener to the
//! sessions it accepts:
//!
//! - [`connect`] dials TCP, runs the TLS handshake and establishes a
//!   session; [`dial`] makes the carrier alone, for further pipes
//!   ([`Session::begin_change`], `SessionController`);
//! - [`serve`] accepts TCP connections, runs each handshake in a task of
//!   its own within the listener's `handshake_timeout`, and hands the
//!   carriers to a [`Listener`]. It reads each client hello first, so that
//!   the session the carrier would start is configured with the client's
//!   server name and the chosen ALPN identifier, and its parameters leave
//!   as TLS 1.3 half-RTT data with the server's handshake flight, one round
//!   trip earlier than after the handshake (see [`serve`]).
//!
//! The ALPN identifiers are the rustls configuration's, as configured:
//! neither end fills any in. [`zmux::alpn_protocols`] gives zmux's (a
//! client offers `qmux-02` then `qmux-01`, a server accepts both).
//!
//! [`serve`] applies the listener's admission
//! ([`zmux::ListenerConfig::admission`]): after the TLS handshake, the
//! reading of the prefix and the decision take at most the admission's
//! peek timeout; the connection's first bytes and its metadata
//! ([`carrier_info`]: the peer's address, the negotiated ALPN identifier,
//! the client's server name and the TLS exporter) decide whether it reaches
//! the listener, the listener's fallback connection handler
//! ([`zmux::ListenerConfig::fallback`]) with the bytes read replayed, or
//! neither. Nothing is written on the connection above TLS
//! before it is accepted, and the server refuses TLS early data. A client
//! presents a [`CarrierCredential`] to such a server ([`Options::with_carrier_credential`],
//! used by [`dial`] and [`connect`]), such as
//! [`zmux::PrefixAuth`] tokens.
//!
//! [`pipe`] turns an established tokio-rustls stream, client or server,
//! into a [`PipeIo`] with what the TLS connection can tell zmux:
//!
//! - its TLS 1.3 exporter (RFC 8446 Section 7.5) for both labels zmux uses
//!   (the bootstrap secret and the join binding): the session secret of a
//!   bootstrap carrier with [`zmux::PipeAuth::exporter`], and the binding of a
//!   Bound join, made or accepted on this carrier, so that a join
//!   token copied to another connection does not verify. A connection that
//!   negotiated TLS 1.2, or is still handshaking (early data), has none and
//!   its joins are not Bound. The exporter does not keep the
//!   connection: once the pipe has dropped its halves it gives no value
//!   ([`zmux::ExportError::Unavailable`]);
//! - its reads, which return one TLS record's plaintext each: zmux reads
//!   again before it decides that no input is pending
//!   ([`PipeIo::with_partial_reads`]);
//! - the negotiated ALPN identifier, as the session's protocol, and with
//!   it, on a server, the client's server name, as the handshake the
//!   session configuration sees ([`zmux::SessionCarrier::tls`]).
//!
//! [`over_tcp`] does the same for TLS over TCP, and adds the TCP socket
//! below it: its minimum RTT, unsent bytes and low-water mark are used as
//! for a plain TCP carrier, and a pipe that zmux fails is aborted by
//! shutting the socket down without TLS `close_notify`, so that the peer sees
//! a failure rather than a graceful end ([`PipeIo::with_tcp_socket`];
//! one duplicate of the socket serves both).
//!
//! [`TlsConnection`] holds a TLS connection that another layer owns (an
//! HTTP/1.1 or HTTP/2 connection, a WebSocket), and its [`TlsBinding`]
//! declares the carriers on it: secure with the connection's exporter
//! while [`is_bound`] holds, all carriers of the connection with the same
//! exporter.
//!
//! The adapter takes the configuration as it is otherwise: no crypto
//! provider, protocol version or buffer size is chosen here. Bytes rustls
//! buffers above the socket (up to its buffer limit, 64 KiB by default) are
//! not in the socket's unsent count.
//!
//! ```no_run
//! # async fn example(tls: std::sync::Arc<rustls::ClientConfig>) -> Result<(), Box<dyn std::error::Error>> {
//! use zmux::{Config, PipeAuth};
//!
//! let mut config = Config::default();
//! config.pipe_auth = PipeAuth::exporter();
//! let session = zmux_rustls::connect("example.com:443", "example.com", tls, &zmux_rustls::Options::new(), config).await?;
//! # drop(session);
//! # Ok(())
//! # }
//! ```
//!
//! A server:
//!
//! ```no_run
//! # async fn example(tls: std::sync::Arc<rustls::ServerConfig>) -> std::io::Result<()> {
//! use zmux::{Config, Listener, ListenerConfig, PipeAuth};
//!
//! let listener = Listener::new(Config::multipath(PipeAuth::exporter()), ListenerConfig::default()).expect("valid listener configuration");
//! let tcp = tokio::net::TcpListener::bind("0.0.0.0:443").await?;
//! tokio::spawn(zmux_rustls::serve(listener.clone(), tcp, tls));
//! while let Some(session) = listener.accept().await {
//!     // ...
//! #   drop(session);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! TLS 1.3 early data is not used as carrier early data: tokio-rustls
//! sends rejected early data again by itself, before zmux could wait for
//! the server's new parameters, so a client never offers it and a server
//! never accepts it. Early data under the zmux floor goes after the
//! handshake and needs none.
#![forbid(unsafe_code)]

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{self, ClientConfig, HandshakeKind, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use zmux::{CarrierCredential, CarrierInfo, ConnectError, Listener, PipeIo, Session};

mod connection;

pub use connection::{TcpReset, TlsBinding, TlsConnection, is_bound};

/// A pipe carrier from an established TLS stream over any transport: the
/// exporter (TLS 1.3, handshake complete), partial reads and the ALPN
/// identifier wired (see the crate documentation). A stream still
/// handshaking (early data) is neither secure nor has an exporter.
pub fn pipe<IO>(stream: impl Into<TlsStream<IO>>) -> PipeIo
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let stream = stream.into();
    let server_name = match &stream {
        TlsStream::Server(s) => s.get_ref().1.server_name().map(str::to_owned),
        TlsStream::Client(_) => None,
    };
    let facts = Facts {
        alpn: stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec),
        server_name,
        bound: is_bound(stream.get_ref().1),
        done: !stream.get_ref().1.is_handshaking(),
    };
    // Both halves share the connection, as a split would with a lock taken
    // per poll. The exporter does not keep it: once the halves are gone it
    // gives no value.
    let shared = Arc::new(Mutex::new(stream));
    let exporter = Arc::downgrade(&shared);
    facts.carrier(
        PipeIo::from_halves(Half(shared.clone()), Half(shared)),
        move |label, context, out| {
            exporter
                .upgrade()
                .is_some_and(|s| lock(&s).export(label, context, out))
        },
    )
}

/// What of a TLS connection its pipe carrier declares ([`pipe`]): the one
/// place that decides it, for a carrier and for the description of one a
/// presented session is made for before the handshake completes.
struct Facts {
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
    bound: bool,
    done: bool,
}

impl Facts {
    fn carrier(
        self,
        io: PipeIo,
        export: impl Fn(&str, &[u8], &mut [u8]) -> bool + Send + Sync + 'static,
    ) -> PipeIo {
        let state = zmux::TlsState::new(self.alpn.clone(), self.server_name);
        let mut io = io.with_partial_reads().with_carrier(zmux::CarrierKind::Raw);
        if self.done {
            io = io.with_terminated_tls(move || Some(state.clone()));
        }
        if self.bound {
            io = io.with_carrier_secure().with_exporter(export);
        }
        if let Some(alpn) = self.alpn {
            io = io.with_protocol(String::from_utf8_lossy(&alpn).into_owned());
        }
        io
    }
}

/// A pipe carrier from an established TLS stream over TCP: [`pipe`], plus
/// the TCP socket's capabilities and an abort that shuts the socket down
/// without TLS `close_notify`.
pub fn over_tcp(stream: impl Into<TlsStream<TcpStream>>) -> PipeIo {
    let stream = stream.into();
    let tcp = stream.get_ref().0;
    let _ = tcp.set_nodelay(true);
    let socket = tcp_socket(tcp);
    with_socket(pipe(stream), socket.as_ref())
}

#[cfg(unix)]
type Socket = std::os::fd::OwnedFd;
#[cfg(windows)]
type Socket = std::os::windows::io::OwnedSocket;
#[cfg(not(any(unix, windows)))]
type Socket = ();

/// A duplicate of `tcp`'s socket, for [`PipeIo::with_tcp_socket`].
fn tcp_socket(tcp: &TcpStream) -> Option<Socket> {
    #[cfg(unix)]
    let s = std::os::fd::AsFd::as_fd(tcp).try_clone_to_owned().ok();
    #[cfg(windows)]
    let s = std::os::windows::io::AsSocket::as_socket(tcp)
        .try_clone_to_owned()
        .ok();
    #[cfg(not(any(unix, windows)))]
    let s = {
        let _ = tcp;
        None
    };
    s
}

fn with_socket(io: PipeIo, socket: Option<&Socket>) -> PipeIo {
    #[cfg(any(unix, windows))]
    if let Some(s) = socket {
        return io.with_tcp_socket(s);
    }
    let _ = socket;
    io
}

/// What a client sends first on a connection: the per-connection options of
/// [`dial`] and [`connect`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Options {
    /// The credential presented to a server's admission (none by default;
    /// [`Options::with_carrier_credential`]).
    pub carrier_credential: Option<Arc<dyn CarrierCredential>>,
    /// The bound on a dial, from the TCP connect to the credential's prefix
    /// written (default [`zmux::adapter::DIAL_TIMEOUT`], 10 s); one not done
    /// within it fails with `TimedOut`.
    pub timeout: std::time::Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            carrier_credential: None,
            timeout: zmux::adapter::DIAL_TIMEOUT,
        }
    }
}

impl Options {
    /// The defaults: no credential.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// With `credential`, presented to a server that admits connections.
    #[must_use]
    pub fn with_carrier_credential(mut self, credential: Arc<dyn CarrierCredential>) -> Self {
        self.carrier_credential = Some(credential);
        self
    }
}

/// A TLS carrier over a new TCP connection to `addr`, verified for
/// `server_name`: for [`Session::connect`], or as a further pipe of a
/// session. With [`Options::carrier_credential`], its prefix ([`CarrierCredential::prefix`], given
/// the server's address, the negotiated ALPN identifier, `server_name`
/// and the TLS exporter) is written as the connection's first bytes after
/// the handshake: the carrier of a server that admits connections
/// ([`serve`] with an admission).
///
/// # Errors
///
/// `InvalidInput` for a `server_name` that is not a valid server name, the
/// TCP connect's and TLS handshake's errors, the carrier credential's
/// error when its prefix cannot be made, and a failed write of it.
pub async fn dial(
    addr: impl ToSocketAddrs,
    server_name: &str,
    tls: Arc<ClientConfig>,
    options: &Options,
) -> io::Result<PipeIo> {
    let dial = async {
        let mut stream = handshake(addr, server_name, tls).await?;
        if let Some(credential) = &options.carrier_credential {
            let prefix = credential.prefix(&client_carrier_info(&stream, server_name))?;
            stream.write_all(&prefix).await?;
        }
        Ok(over_tcp(stream))
    };
    zmux::adapter::within(options.timeout, dial).await
}

async fn handshake(
    addr: impl ToSocketAddrs,
    server_name: &str,
    tls: Arc<ClientConfig>,
) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let tcp = TcpStream::connect(addr).await?;
    TlsConnector::from(tls).connect(name, tcp).await
}

/// Establishes a session over a new TLS connection to `addr` ([`dial`],
/// then [`Session::connect`]).
///
/// # Errors
///
/// [`ConnectError::Io`] with an error of [`dial`], and the errors of
/// [`Session::connect`].
pub async fn connect(
    addr: impl ToSocketAddrs,
    server_name: &str,
    tls: Arc<ClientConfig>,
    options: &Options,
    config: impl Into<Arc<zmux::Config>>,
) -> Result<Session, ConnectError> {
    let io = dial(addr, server_name, tls, options)
        .await
        .map_err(|e| ConnectError::Io(Arc::new(e)))?;
    Session::connect(io, config).await
}

/// Serves TLS over a TCP listener until `listener` is closed: a connection
/// from an intermediary the listener trusts to send the PROXY protocol
/// ([`zmux::TrustedProxies::proxy_protocol`]) has its header read first
/// ([`zmux::adapter::proxied_source`]), and the client it reports is the carrier's
/// source; the connection takes its source slot, its handshake runs in a
/// task of its own within the listener's `handshake_timeout`, the
/// listener's admission ([`zmux::ListenerConfig::admission`]) decides
/// with its [`carrier_info`], and an accepted carrier goes to
/// [`Listener::handle_pipe`] (new sessions to [`Listener::accept`]).
///
/// The client hello is read first, so that the session the carrier would
/// start is configured ([`zmux::ListenerConfig::session_config`], which
/// sees the server name the client asked for and the application protocol
/// the server chooses) before the server answers. The server's zmux
/// parameters then leave as TLS 1.3 half-RTT data
/// (`send_half_rtt_data`, set on a copy of `tls` when it is not), with its
/// handshake flight, ahead of the client's Finished; with TLS 1.2, or when
/// the server asks for a client certificate, rustls holds them until the
/// handshake completes. A `HelloRetryRequest` or a pending session configuration
/// defers the parameters to the listener. A carrier that turns out to be a join
/// discards them, and a refused carrier drops the session they were for. Nothing is
/// written before the handshake completes, and the parameters wait for the
/// carrier's classification, when the carrier must reach the listener
/// before any zmux byte (an admission or an inbound transform is
/// configured), when the listener would refuse a new session, or when a
/// `before_active` hook holds them.
///
/// With an admission, `tls` is used with TLS early data refused
/// (`max_early_data_size` 0, no data sent before the handshake
/// completes), so that the first bytes are never early data.
pub async fn serve(listener: Listener, tcp: TcpListener, tls: Arc<ServerConfig>) {
    if listener.adapter().admission().is_some() {
        let acceptor = TlsAcceptor::from(without_early_data(tls));
        listener
            .serve_streams(
                || tcp.accept(),
                move |stream| acceptor.accept(stream),
                carrier_info,
                over_tcp,
            )
            .await;
        return;
    }
    let tls = with_half_rtt(tls);
    let l = listener.clone();
    listener
        .serve_connections(
            || {
                let next = tcp.accept();
                async move { Some(next.await) }
            },
            move |(mut conn, peer): (TcpStream, std::net::SocketAddr)| {
                let (l, tls) = (l.clone(), tls.clone());
                async move {
                    let adapter = l.adapter();
                    let Ok(source) =
                        zmux::adapter::proxied_source(&mut conn, peer, adapter.trusted_proxies())
                            .await
                    else {
                        adapter.count_setup_failure();
                        return Err(());
                    };
                    let mut entry = adapter.enter(peer, Some(source)).ok_or(())?;
                    // A failed handshake counts with the entry dropped.
                    let (stream, presenter) =
                        accept_presenting(conn, &entry, tls).await.map_err(drop)?;
                    entry.handshake_complete();
                    Ok((stream, presenter, entry))
                }
            },
            move |l, (stream, presenter, mut entry)| async move {
                let meta = carrier_info(&stream);
                let io = zmux::adapter::AdmitIo::stream(stream, move |s| {
                    let io = over_tcp(s);
                    match presenter {
                        Some(p) => io.with_presenter(p),
                        None => io,
                    }
                });
                if let Some(io) = entry.admit(meta, io).await {
                    let _ = l.handle_pipe(io, zmux::PipeHint::from_entry(entry)).await;
                }
            },
        )
        .await;
}

/// Presents parameters with the first handshake flight once rustls has
/// processed the `ClientHello` and selected the application protocol.
async fn accept_presenting(
    tcp: TcpStream,
    entry: &zmux::adapter::Entry,
    tls: Arc<ServerConfig>,
) -> io::Result<(ServerStream, Option<zmux::adapter::Presenter>)> {
    let socket = tcp_socket(&tcp);
    let start =
        tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp).await?;
    let waker = poll_fn(|cx| Poll::Ready(cx.waker().clone())).await;
    let mut presenter = None;
    let mut pending = None;
    let mut written = Ok(());
    let accept = start.into_stream_with(tls, |conn| {
        // ALPN is selected when rustls processes the second ClientHello.
        if conn.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest) {
            return;
        }
        let Some(p) = entry.presenter() else {
            return;
        };
        let facts = Facts {
            alpn: conn.alpn_protocol().map(<[u8]>::to_vec),
            server_name: conn.server_name().map(str::to_owned),
            bound: conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
            done: true,
        };
        let state = zmux::TlsState::new(facts.alpn.clone(), facts.server_name.clone());
        let mut configure = Box::pin(async move {
            let mut p = p.with_tls(state);
            let presenting = p.configure().await;
            (p, presenting)
        });
        // tokio-rustls exposes the connection writer only during this callback.
        // If configuration has to wait, finish it alongside the TLS handshake.
        let Poll::Ready((mut p, presenting)) =
            configure.as_mut().poll(&mut Context::from_waker(&waker))
        else {
            pending = Some(configure);
            return;
        };
        if presenting {
            let like = with_socket(
                facts.carrier(
                    PipeIo::from_halves(tokio::io::empty(), tokio::io::sink()),
                    |_, _, _| false,
                ),
                socket.as_ref(),
            );
            for unit in p.first_flight(&like) {
                if let Err(error) = io::Write::write_all(&mut conn.writer(), unit) {
                    written = Err(error);
                    return;
                }
            }
        }
        presenter = Some(p);
    });
    written?;
    tokio::try_join!(accept, async {
        if let Some(configure) = pending {
            presenter = Some(configure.await.0);
        }
        Ok(presenter)
    })
}

/// The server configuration that sends half-RTT data.
fn with_half_rtt(tls: Arc<ServerConfig>) -> Arc<ServerConfig> {
    if tls.send_half_rtt_data {
        return tls;
    }
    let mut c = (*tls).clone();
    c.send_half_rtt_data = true;
    Arc::new(c)
}

/// The server's TLS stream over TCP.
pub type ServerStream = tokio_rustls::server::TlsStream<TcpStream>;

/// The admission metadata of a server's TLS connection: the negotiated
/// ALPN identifier, the client's server name and the values of the TLS
/// exporter zmux reads ([`zmux::CarrierExporter::snapshot`]; the peer's
/// address is the caller's).
pub fn carrier_info<IO>(stream: &tokio_rustls::server::TlsStream<IO>) -> CarrierInfo {
    let conn = stream.get_ref().1;
    connection::tls_info(
        conn.alpn_protocol(),
        conn.server_name(),
        !conn.is_handshaking(),
        is_bound(conn),
        connection::snapshot_exporter(conn),
    )
}

/// The metadata of a client's TLS connection over TCP to `server_name`,
/// for its [`CarrierCredential`]: the server's address, the negotiated ALPN
/// identifier, the server name and the TLS exporter.
fn client_carrier_info(
    stream: &tokio_rustls::client::TlsStream<TcpStream>,
    server_name: &str,
) -> CarrierInfo {
    let (tcp, conn) = stream.get_ref();
    let info = connection::tls_info(
        conn.alpn_protocol(),
        Some(server_name),
        !conn.is_handshaking(),
        is_bound(conn),
        connection::snapshot_exporter(conn),
    );
    match tcp.peer_addr() {
        Ok(peer) => info.with_source(peer).with_peer(peer),
        Err(_) => info,
    }
}

/// The server configuration without TLS early data.
fn without_early_data(tls: Arc<ServerConfig>) -> Arc<ServerConfig> {
    if tls.max_early_data_size == 0 && !tls.send_half_rtt_data {
        return tls;
    }
    let mut c = (*tls).clone();
    c.max_early_data_size = 0;
    c.send_half_rtt_data = false;
    Arc::new(c)
}

/// A halve of a TLS stream that the pipe's reader, writer and exporter share.
struct Half<IO>(Arc<Mutex<TlsStream<IO>>>);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// TLS-Exporter(label, context, L) of a stream whose handshake completed.
trait Export {
    fn export(&self, label: &str, context: &[u8], out: &mut [u8]) -> bool;
}

impl<IO> Export for TlsStream<IO> {
    fn export(&self, label: &str, context: &[u8], out: &mut [u8]) -> bool {
        let common = self.get_ref().1;
        if common.is_handshaking() {
            return false;
        }
        let (label, context) = (label.as_bytes(), Some(context));
        match self {
            TlsStream::Client(s) => s.get_ref().1.export_keying_material(out, label, context),
            TlsStream::Server(s) => s.get_ref().1.export_keying_material(out, label, context),
        }
        .is_ok()
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for Half<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *lock(&self.0)).poll_read(cx, buf)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Half<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *lock(&self.0)).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *lock(&self.0)).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *lock(&self.0)).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *lock(&self.0)).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        lock(&self.0).is_write_vectored()
    }
}
