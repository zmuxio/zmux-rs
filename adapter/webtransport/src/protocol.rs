//! WebTransport over Quinn, with dedicated or host-dispatched HTTP/3.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::{Arc, Weak};

use bytes::{Buf as _, Bytes, BytesMut};
use futures_util::stream::{FuturesUnordered, StreamExt as _};
use http::{HeaderMap, StatusCode};
use quinn::{Connection, RecvStream, SendStream, VarInt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::{Instant, timeout_at};
use url::{Host, Url};

use crate::h3;
use crate::streams::{self, Streams};

const H3_NO_ERROR: VarInt = VarInt::from_u32(0x100);
const H3_STREAM_CREATION_ERROR: VarInt = VarInt::from_u32(0x103);
const H3_CLOSED_CRITICAL_STREAM: VarInt = VarInt::from_u32(0x104);
const H3_FRAME_UNEXPECTED: VarInt = VarInt::from_u32(0x105);
const H3_ID_ERROR: VarInt = VarInt::from_u32(0x108);
const H3_REQUEST_REJECTED: VarInt = VarInt::from_u32(0x10b);
const H3_SETTINGS_ERROR: VarInt = VarInt::from_u32(0x109);
const H3_REQUEST_CANCELLED: VarInt = VarInt::from_u32(0x10c);
const H3_MESSAGE_ERROR: VarInt = VarInt::from_u32(0x10e);
const WT_BUFFERED_STREAM_REJECTED: VarInt = VarInt::from_u32(0x3994_bd84);
pub(crate) const WT_SESSION_GONE: VarInt = VarInt::from_u32(0x170d_7b68);
const WT_REQUIREMENTS_NOT_MET: VarInt = VarInt::from_u32(0x212c_0d48);
const WT_CLOSE_SESSION: u64 = 0x2843;
const WT_DRAIN_SESSION: u64 = 0x78ae;
const CLOSE_REASON_LIMIT: usize = 1024;

/// The TLS application protocol for a WebTransport connection.
pub const ALPN: &str = "h3";

/// The URL and header fields for an Extended CONNECT.
#[derive(Clone)]
pub struct ConnectRequest {
    /// The HTTPS URL to connect to.
    pub url: Url,
    /// Additional request header fields.
    pub headers: HeaderMap,
}

impl std::fmt::Debug for ConnectRequest {
    /// Of the header fields only the names: a value may be a credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectRequest")
            .field("url", &self.url)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl ConnectRequest {
    /// Creates a CONNECT request without additional header fields.
    #[must_use]
    pub fn new(url: Url) -> Self {
        Self {
            url,
            headers: HeaderMap::new(),
        }
    }
}

impl From<Url> for ConnectRequest {
    fn from(url: Url) -> Self {
        Self::new(url)
    }
}

/// The final HTTP status of a refused WebTransport CONNECT.
#[derive(Clone, Debug)]
pub struct ConnectRejected {
    /// The final HTTP status.
    pub status: StatusCode,
}

impl std::fmt::Display for ConnectRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WebTransport CONNECT returned {}", self.status)
    }
}

impl std::error::Error for ConnectRejected {}

/// A WebTransport client using the endpoint and TLS policy provided by the caller.
#[derive(Clone)]
pub struct Client {
    endpoint: quinn::Endpoint,
    config: quinn::ClientConfig,
    server_name: Option<Arc<str>>,
}

impl Client {
    /// Uses the given endpoint and HTTP/3 QUIC client configuration.
    #[must_use]
    pub fn new(endpoint: quinn::Endpoint, config: quinn::ClientConfig) -> Self {
        Self {
            endpoint,
            config,
            server_name: None,
        }
    }

    /// Dials with the TLS server name `name`, sent to the server and checked
    /// against its certificate (by default the host of the request's URL).
    /// The URL gives the address and the request's authority either way.
    /// It holds for every connection of the client: [`Client::connect`],
    /// [`dial`](crate::dial) and [`candidate`](crate::candidate).
    #[must_use]
    pub fn with_server_name(mut self, name: impl Into<Arc<str>>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    /// Dials and establishes an owned WebTransport session.
    ///
    /// # Errors
    ///
    /// Returns an error on address resolution, QUIC or HTTP/3 failure, or a refused CONNECT.
    pub async fn connect(&self, request: impl Into<ConnectRequest>) -> io::Result<Session> {
        let request = request.into();
        let host = request
            .url
            .host()
            .ok_or_else(|| h3::invalid("missing host"))?;
        let port = request
            .url
            .port_or_known_default()
            .ok_or_else(|| h3::invalid("missing port"))?;
        let name = match host {
            Host::Domain(name) => name.to_owned(),
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => ip.to_string(),
        };
        let conn = self.connect_quic((name.as_str(), port), &name).await?;
        Session::connect(conn, request).await
    }

    async fn connect_quic(
        &self,
        addr: impl tokio::net::ToSocketAddrs,
        name: &str,
    ) -> io::Result<Connection> {
        let ipv4_only = self.endpoint.local_addr()?.is_ipv4();
        let server_name = self.server_name.as_deref().unwrap_or(name);
        zmux::__private::connect_host(
            addr,
            |addr| !ipv4_only || addr.is_ipv4(),
            |addr| async move {
                self.endpoint
                    .connect_with(self.config.clone(), addr, server_name)
                    .map_err(io::Error::other)?
                    .await
                    .map_err(io::Error::other)
            },
        )
        .await
    }
}

struct Dedicated(Connection);

impl Drop for Dedicated {
    fn drop(&mut self) {
        if self.0.close_reason().is_none() {
            self.0.close(H3_NO_ERROR, b"");
        }
    }
}

type Bidi = (SendStream, RecvStream);
type Parsed = io::Result<Option<(u64, Option<u64>)>>;
type PrefixFuture<T> = Pin<Box<dyn Future<Output = (T, Parsed)> + Send>>;

struct Incoming<T> {
    pending: FuturesUnordered<PrefixFuture<T>>,
    early: VecDeque<(T, u64)>,
}

impl<T> Default for Incoming<T> {
    fn default() -> Self {
        Self {
            pending: FuturesUnordered::new(),
            early: VecDeque::new(),
        }
    }
}

async fn prefix(conn: &Connection, recv: &mut RecvStream, wt: u64) -> Parsed {
    let Some(ty) = h3::read(recv).await? else {
        return Ok(None);
    };
    let id = if ty == wt {
        let id = h3::required(h3::read(recv).await?)?;
        if id % 4 != 0 {
            conn.close(H3_ID_ERROR, b"invalid WebTransport session ID");
            return Err(h3::invalid("invalid WebTransport session ID"));
        }
        Some(id)
    } else {
        None
    };
    Ok(Some((ty, id)))
}

impl Incoming<Bidi> {
    async fn next(&mut self, conn: &Connection) -> io::Result<(Bidi, u64, Option<u64>)> {
        loop {
            tokio::select! {
                stream = conn.accept_bi() => {
                    let mut stream = stream.map_err(io::Error::other)?;
                    let conn = conn.clone();
                    self.pending.push(Box::pin(async move {
                        let head = prefix(&conn, &mut stream.1, h3::WT_BIDI).await;
                        (stream, head)
                    }));
                }
                Some((mut stream, parsed)) = self.pending.next() => {
                    if let Ok(Some((ty, id))) = parsed {
                        return Ok((stream, ty, id));
                    }
                    reject_bidi(&mut stream, H3_REQUEST_CANCELLED);
                }
            }
        }
    }
}

fn reject_bidi(stream: &mut Bidi, code: VarInt) {
    let _ = stream.0.reset(code);
    let _ = stream.1.stop(code);
}

#[derive(Default)]
struct Uni {
    streams: Incoming<RecvStream>,
    qpack: [Option<RecvStream>; 2],
}

impl Uni {
    async fn next(&mut self, conn: &Connection) -> io::Result<(RecvStream, u64, Option<u64>)> {
        loop {
            tokio::select! {
                stream = conn.accept_uni() => {
                    let mut stream = stream.map_err(io::Error::other)?;
                    let conn = conn.clone();
                    self.streams.pending.push(Box::pin(async move {
                        let head = prefix(&conn, &mut stream, h3::WT_UNI).await;
                        (stream, head)
                    }));
                }
                Some((mut stream, parsed)) = self.streams.pending.next() => {
                    let Ok(Some((ty, id))) = parsed else {
                        let _ = stream.stop(H3_STREAM_CREATION_ERROR);
                        continue;
                    };
                    let index = match ty {
                        h3::QPACK_ENCODER => 0,
                        h3::QPACK_DECODER => 1,
                        h3::CONTROL | h3::WT_UNI => return Ok((stream, ty, id)),
                        _ => {
                            let _ = stream.stop(H3_STREAM_CREATION_ERROR);
                            continue;
                        }
                    };
                    if self.qpack[index].is_some() {
                        conn.close(H3_STREAM_CREATION_ERROR, b"duplicate QPACK stream");
                        return Err(h3::invalid("duplicate HTTP/3 QPACK stream"));
                    }
                    // Both dynamic table settings default to zero. Keep the peer's
                    // critical streams open even though no dynamic table is used.
                    self.qpack[index] = Some(stream);
                }
            }
        }
    }
}

struct H3 {
    // These ends are critical and stay open for the life of the connection.
    send: SendStream,
    recv: RecvStream,
    peer_wt: bool,
}

impl H3 {
    async fn negotiate(conn: &Connection, uni: &mut Uni, peer_server: bool) -> io::Result<Self> {
        if conn.max_datagram_size().is_none() {
            conn.close(WT_REQUIREMENTS_NOT_MET, b"missing QUIC DATAGRAM");
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "peer did not enable QUIC DATAGRAM",
            ));
        }
        let receive = async {
            loop {
                let (mut stream, ty, id) = uni.next(conn).await?;
                if ty == h3::CONTROL {
                    let result = h3::receive_settings(&mut stream, peer_server).await;
                    if let Err(error) = &result {
                        let code = if error.kind() == io::ErrorKind::Unsupported {
                            WT_REQUIREMENTS_NOT_MET
                        } else {
                            H3_SETTINGS_ERROR
                        };
                        conn.close(code, b"WebTransport SETTINGS");
                    }
                    return Ok((stream, result?));
                }
                if let Some(id) = id {
                    uni.streams.early.push_back((stream, id));
                }
            }
        };
        let (send, (recv, peer_wt)) =
            tokio::try_join!(h3::send_settings(conn, !peer_server), receive)?;
        Ok(Self {
            send,
            recv,
            peer_wt,
        })
    }

    async fn drive(&mut self, conn: &Connection, draining: &watch::Sender<bool>) -> io::Result<()> {
        let stopped = self.send.stopped();
        tokio::pin!(stopped);
        loop {
            let frame = tokio::select! {
                frame = h3::frame(&mut self.recv) => frame?,
                _ = &mut stopped => None,
            };
            let Some((ty, len)) = frame else {
                conn.close(H3_CLOSED_CRITICAL_STREAM, b"HTTP/3 control stream closed");
                return Err(h3::invalid("HTTP/3 control stream closed"));
            };
            match ty {
                h3::GOAWAY => {
                    h3::skip(&mut self.recv, len).await?;
                    draining.send_replace(true);
                }
                h3::SETTINGS | h3::DATA | h3::HEADERS | h3::WT_BIDI | 0x02 | 0x06 | 0x08 | 0x09 => {
                    conn.close(H3_FRAME_UNEXPECTED, b"unexpected control frame");
                    return Err(h3::invalid("unexpected HTTP/3 control frame"));
                }
                _ => h3::skip(&mut self.recv, len).await?,
            }
        }
    }
}

struct Setup {
    conn: Dedicated,
    h3: H3,
    bi: Incoming<Bidi>,
    uni: Uni,
}

impl Setup {
    async fn new(conn: Connection, peer_server: bool) -> io::Result<Self> {
        let conn = Dedicated(conn);
        let mut uni = Uni::default();
        let h3 = H3::negotiate(&conn.0, &mut uni, peer_server).await?;
        Ok(Self {
            conn,
            h3,
            bi: Incoming::default(),
            uni,
        })
    }

    fn start(self, connect: Bidi, request: ConnectRequest) -> Session {
        let Self { conn, h3, bi, uni } = self;
        Session::start(
            conn.0.clone(),
            Some((conn, h3)),
            SessionStreams::Dedicated {
                bi: Mutex::new(bi),
                uni: Mutex::new(uni),
            },
            connect,
            request,
        )
    }
}

/// Writes and flushes a final HTTP/3 response head on the supplied CONNECT.
pub trait ResponseCommit: Send {
    /// Returns success after the full response head has been flushed by the host.
    ///
    /// Leave the CONNECT send half open for capsules after a successful 2xx.
    /// Report any write or flush failure, including after a partial write. The
    /// adapter resets the CONNECT stream on failure or cancellation.
    fn commit<'a>(
        &'a mut self,
        send: &'a mut SendStream,
        status: StatusCode,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;
}

/// The host's routes for a WebTransport session, backed by bounded channels.
///
/// Route by the full CONNECT stream ID for streams and its Quarter Stream ID
/// for datagrams. Strip the stream association headers and the datagram's
/// HTTP/3 prefix before delivery. The host can buffer arrivals while the
/// response is pending, using the capacities it sets on the channels.
pub struct SessionIncoming {
    /// Peer-initiated bidirectional WebTransport streams.
    pub bi: mpsc::Receiver<(SendStream, RecvStream)>,
    /// Peer-initiated unidirectional WebTransport streams.
    pub uni: mpsc::Receiver<RecvStream>,
    /// WebTransport datagram payloads.
    pub datagrams: mpsc::Receiver<Bytes>,
}

/// An unanswered WebTransport CONNECT request.
pub struct Request {
    connect: PendingConnect,
    transport: RequestTransport,
    head: ConnectRequest,
}

enum RequestTransport {
    Dedicated(Box<Setup>),
    Host {
        conn: Connection,
        incoming: SessionIncoming,
        response: Box<dyn ResponseCommit>,
    },
}

// Quinn's SendStream finishes on drop. Reset an uncommitted CONNECT instead,
// including when the listener cancels the response future.
struct PendingConnect(Option<Bidi>);

impl PendingConnect {
    fn id(&self) -> u64 {
        h3::id(&self.0.as_ref().expect("pending CONNECT").0)
    }

    fn stream(&mut self) -> &mut Bidi {
        self.0.as_mut().expect("pending CONNECT")
    }

    fn take(&mut self) -> Bidi {
        self.0.take().expect("pending CONNECT")
    }
}

impl Drop for PendingConnect {
    fn drop(&mut self) {
        if let Some(stream) = &mut self.0 {
            reject_bidi(stream, H3_REQUEST_CANCELLED);
        }
    }
}

fn response_stopped(send: &SendStream) -> impl Future<Output = io::Error> + use<> {
    let stopped = send.stopped();
    async move {
        match stopped.await {
            Ok(Some(code)) => quinn::WriteError::Stopped(code).into(),
            Ok(None) => quinn::WriteError::ClosedStream.into(),
            Err(error) => error.into(),
        }
    }
}

// Observe either half without consuming capsule bytes. A normal request FIN
// leaves the response usable, and stopped() also wakes on connection loss.
fn connect_cancelled<'a>(
    send: &SendStream,
    recv: &'a mut RecvStream,
) -> impl Future<Output = io::Error> + use<'a> {
    let stopped = response_stopped(send);
    async move {
        tokio::select! {
            error = stopped => error,
            Ok(Some(code)) = recv.received_reset() => quinn::ReadError::Reset(code).into(),
        }
    }
}

impl Deref for Request {
    type Target = ConnectRequest;

    fn deref(&self) -> &ConnectRequest {
        &self.head
    }
}

impl Request {
    /// Accepts the first WebTransport request on an established, dedicated H3 connection.
    ///
    /// # Errors
    ///
    /// Returns an error if SETTINGS, the CONNECT head, or the connection fails.
    pub async fn accept(conn: Connection) -> io::Result<Self> {
        let mut setup = Setup::new(conn, false).await?;
        loop {
            let (mut stream, ty, id) = setup.bi.next(&setup.conn.0).await?;
            if let Some(id) = id {
                setup.bi.early.push_back((stream, id));
                continue;
            }
            let (url, headers, legacy) = match h3::read_request(&mut stream.1, ty).await {
                Ok(head) => head,
                Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                    reject_connect(&mut stream.0, StatusCode::NOT_IMPLEMENTED).await?;
                    return Err(error);
                }
                Err(error) => {
                    reject_bidi(&mut stream, H3_MESSAGE_ERROR);
                    return Err(error);
                }
            };
            if !setup.h3.peer_wt && !legacy {
                setup
                    .conn
                    .0
                    .close(WT_REQUIREMENTS_NOT_MET, b"missing WebTransport SETTINGS");
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "peer did not enable WebTransport",
                ));
            }
            if !valid_origin(&url, &headers) {
                reject_connect(&mut stream.0, StatusCode::FORBIDDEN).await?;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "invalid WebTransport Origin",
                ));
            }
            return Ok(Self {
                connect: PendingConnect(Some(stream)),
                transport: RequestTransport::Dedicated(Box::new(setup)),
                head: ConnectRequest { url, headers },
            });
        }
    }

    /// Takes an Extended CONNECT dispatched by the HTTP/3 host.
    ///
    /// The host owns the connection and handles SETTINGS, HTTP/3 control
    /// streams, request validation (including the WebTransport protocol and
    /// Origin), and dispatch. Supply the two halves of this connection's
    /// client-initiated CONNECT with its request head already consumed. The
    /// session receives only the traffic routed to it through `incoming`.
    ///
    /// # Errors
    ///
    /// Returns an error if the halves do not identify one client bidirectional
    /// stream.
    pub fn from_host(
        conn: &Connection,
        connect: (SendStream, RecvStream),
        head: ConnectRequest,
        incoming: SessionIncoming,
        response: impl ResponseCommit + 'static,
    ) -> io::Result<Self> {
        let mut connect = PendingConnect(Some(connect));
        let (send, recv) = connect.stream();
        if send.id() != recv.id() || !h3::id(send).is_multiple_of(4) {
            return Err(h3::invalid("invalid WebTransport CONNECT stream"));
        }
        Ok(Self {
            connect,
            transport: RequestTransport::Host {
                conn: conn.clone(),
                incoming,
                response: Box::new(response),
            },
            head,
        })
    }

    /// The associated QUIC connection.
    #[must_use]
    pub fn conn(&self) -> &Connection {
        match &self.transport {
            RequestTransport::Dedicated(setup) => &setup.conn.0,
            RequestTransport::Host { conn, .. } => conn,
        }
    }

    /// The full client bidirectional CONNECT stream ID.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.connect.id()
    }

    pub(crate) fn cancelled(&mut self) -> impl Future<Output = io::Error> + '_ {
        let (send, recv) = self.connect.stream();
        connect_cancelled(send, recv)
    }

    /// Commits the accepting response, then starts the WebTransport session.
    ///
    /// # Errors
    ///
    /// Returns the error if writing or flushing the response fails.
    pub async fn ok(mut self) -> io::Result<Session> {
        self.write_response(StatusCode::OK).await?;
        let connect = self.connect.take();
        Ok(match self.transport {
            RequestTransport::Dedicated(setup) => setup.start(connect, self.head),
            RequestTransport::Host { conn, incoming, .. } => Session::start(
                conn,
                None,
                SessionStreams::Host(incoming.into()),
                connect,
                self.head,
            ),
        })
    }

    /// Sends a final refusal and waits for its delivery or cancellation.
    ///
    /// # Errors
    ///
    /// Returns the error if the response is invalid or the QUIC stream fails.
    pub async fn reject(mut self, status: StatusCode) -> io::Result<()> {
        if status.is_success() || status.is_informational() {
            return Err(h3::invalid("a refusal requires a final non-2xx status"));
        }
        self.write_response(status).await?;
        finish_refusal(&mut self.connect.stream().0).await?;
        self.connect.take();
        Ok(())
    }

    async fn write_response(&mut self, status: StatusCode) -> io::Result<()> {
        let (send, recv) = self.connect.stream();
        let cancelled = connect_cancelled(send, recv);
        tokio::select! {
            biased;
            error = cancelled => Err(error),
            result = async {
                match &mut self.transport {
                    RequestTransport::Dedicated(_) => h3::write_response(send, status).await,
                    RequestTransport::Host { response, .. } => response.commit(send, status).await,
                }
            } => result,
        }
    }

    pub(crate) fn abort(self) {
        if matches!(self.transport, RequestTransport::Dedicated(_)) {
            self.conn().close(VarInt::from_u32(0), b"");
        }
    }
}

fn valid_origin(url: &Url, headers: &HeaderMap) -> bool {
    let mut origins = headers.get_all(http::header::ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return true;
    };
    if origins.next().is_some() {
        return false;
    }
    let Ok(value) = origin.to_str() else {
        return false;
    };
    let Some(authority) = value.strip_prefix("https://") else {
        return false;
    };
    authority.parse::<http::uri::Authority>().is_ok()
        && !authority.contains(['@', '/', '?', '#', '\\'])
        && Url::parse(value).is_ok_and(|origin| origin.origin() == url.origin())
}

async fn reject_connect(send: &mut SendStream, status: StatusCode) -> io::Result<()> {
    h3::write_response(send, status).await?;
    finish_refusal(send).await
}

async fn finish_refusal(send: &mut SendStream) -> io::Result<()> {
    send.finish().map_err(io::Error::other)?;
    match send.stopped().await {
        Ok(_)
        | Err(quinn::StoppedError::ConnectionLost(
            quinn::ConnectionError::ApplicationClosed(_)
            | quinn::ConnectionError::ConnectionClosed(_),
        )) => Ok(()),
        Err(error) => Err(io::Error::other(error)),
    }
}

/// Why an established WebTransport session ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEnd {
    /// The CONNECT body ended with a close capsule.
    Closed {
        /// The WebTransport application error code.
        code: u32,
        /// The UTF-8 reason phrase sent with the code.
        reason: String,
        /// Whether the close capsule came from the remote endpoint.
        remote: bool,
    },
    /// The peer ended CONNECT with application code zero and an empty reason.
    Finished,
    /// The CONNECT stream or H3 connection failed before a clean close.
    Failed(String),
}

/// One active WebTransport session over Quinn.
#[derive(Clone)]
pub struct Session(Arc<State>);

struct State {
    physical: Arc<zmux_quinn::parts::Physical>,
    conn: Connection,
    id: u64,
    request: ConnectRequest,
    incoming: SessionStreams,
    close: watch::Sender<Option<CloseRequest>>,
    end: watch::Receiver<Option<SessionEnd>>,
    drained: watch::Receiver<bool>,
    peer_draining: watch::Receiver<bool>,
    streams: Arc<Streams>,
}

enum SessionStreams {
    Dedicated {
        bi: Mutex<Incoming<Bidi>>,
        uni: Mutex<Uni>,
    },
    Host(HostStreams),
}

struct HostStreams {
    bi: HostChannel<Bidi>,
    uni: HostChannel<RecvStream>,
    datagrams: HostChannel<Bytes>,
}

impl From<SessionIncoming> for HostStreams {
    fn from(incoming: SessionIncoming) -> Self {
        Self {
            bi: HostChannel::new(incoming.bi),
            uni: HostChannel::new(incoming.uni),
            datagrams: HostChannel::new(incoming.datagrams),
        }
    }
}

impl HostStreams {
    fn close(&self) {
        self.bi
            .close(|mut stream| reject_bidi(&mut stream, WT_SESSION_GONE));
        self.uni.close(|mut stream| {
            let _ = stream.stop(WT_SESSION_GONE);
        });
        self.datagrams.close(drop);
    }
}

struct HostChannel<T> {
    reader: Mutex<()>,
    rx: std::sync::Mutex<Option<mpsc::Receiver<T>>>,
}

impl<T> HostChannel<T> {
    fn new(rx: mpsc::Receiver<T>) -> Self {
        Self {
            reader: Mutex::new(()),
            rx: std::sync::Mutex::new(Some(rx)),
        }
    }

    fn rx(&self) -> std::sync::MutexGuard<'_, Option<mpsc::Receiver<T>>> {
        self.rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn recv(&self) -> io::Result<T> {
        // Only one receive may register its waker with the channel. Closing
        // the route still works while that receive future is suspended.
        let _reader = self.reader.lock().await;
        std::future::poll_fn(|cx| match self.rx().as_mut() {
            Some(rx) => rx.poll_recv(cx),
            None => std::task::Poll::Ready(None),
        })
        .await
        .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    fn close(&self, mut discard: impl FnMut(T)) {
        let Some(mut rx) = self.rx().take() else {
            return;
        };
        rx.close();
        while let Ok(item) = rx.try_recv() {
            discard(item);
        }
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.0.id)
            .finish_non_exhaustive()
    }
}

impl Deref for Session {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.0.conn
    }
}

impl Session {
    /// Establishes one session on the dedicated H3 connection.
    ///
    /// # Errors
    ///
    /// Returns an error when SETTINGS, the connection, or CONNECT fails.
    /// An HTTP refusal includes a downcastable `ConnectRejected`, and a
    /// redirect, which is not followed, a `zmux::adapter::redirect::RedirectError`.
    pub async fn connect(conn: Connection, request: impl Into<ConnectRequest>) -> io::Result<Self> {
        let request = request.into();
        let setup = Setup::new(conn, true).await?;
        let mut stream = setup.conn.0.open_bi().await.map_err(io::Error::other)?;
        h3::write_request(&mut stream.0, &request.url, &request.headers).await?;
        let status = h3::read_response(&mut stream.1).await?;
        if !status.is_success() {
            return Err(io::Error::other(ConnectRejected { status }));
        }
        Ok(setup.start(stream, request))
    }

    fn start(
        conn: Connection,
        dedicated: Option<(Dedicated, H3)>,
        incoming: SessionStreams,
        connect: Bidi,
        request: ConnectRequest,
    ) -> Self {
        let id = h3::id(&connect.0);
        let (close, close_rx) = watch::channel(None);
        let (end_tx, end) = watch::channel(None);
        let (drained_tx, drained) = watch::channel(false);
        let (draining_tx, peer_draining) = watch::channel(false);
        let streams = Arc::new(Streams::default());
        let state = Arc::new(State {
            physical: zmux_quinn::parts::Physical::of(&conn),
            conn,
            id,
            request,
            incoming,
            close,
            end,
            drained,
            peer_draining,
            streams: streams.clone(),
        });
        tokio::spawn(drive_session(
            dedicated,
            connect,
            close_rx,
            Lifecycle {
                end: end_tx,
                drained: drained_tx,
                peer_draining: draining_tx,
                streams,
                state: Arc::downgrade(&state),
            },
        ));
        Self(state)
    }

    pub(crate) fn physical(&self) -> zmux::CarrierConnId {
        self.0.physical.id()
    }

    pub(crate) fn is_dedicated(&self) -> bool {
        matches!(self.0.incoming, SessionStreams::Dedicated { .. })
    }

    pub(crate) fn close_unclaimed(&self) {
        if self.is_dedicated() {
            self.0.conn.close(VarInt::from_u32(0), b"");
        } else {
            self.close(0, b"");
        }
    }

    /// The full client bidirectional CONNECT stream ID.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.0.id
    }

    /// The CONNECT request associated with the session.
    #[must_use]
    pub fn request(&self) -> &ConnectRequest {
        &self.0.request
    }

    /// Opens a bidirectional WebTransport stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the stream or its association header cannot be sent.
    pub async fn open_bi(&self) -> io::Result<(streams::SendStream, streams::RecvStream)> {
        self.while_open(async {
            let (send, recv) = self.0.conn.open_bi().await.map_err(io::Error::other)?;
            let send = associate(send, h3::WT_BIDI, self.id()).await?;
            Ok((self.0.streams.send(send)?, self.0.streams.recv(recv)?))
        })
        .await
    }

    /// Opens a unidirectional WebTransport stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the stream or its association header cannot be sent.
    pub async fn open_uni(&self) -> io::Result<streams::SendStream> {
        self.while_open(async {
            let send = self.0.conn.open_uni().await.map_err(io::Error::other)?;
            self.0
                .streams
                .send(associate(send, h3::WT_UNI, self.id()).await?)
        })
        .await
    }

    /// Accepts the next bidirectional stream associated with this session.
    ///
    /// # Errors
    ///
    /// Returns an error when the session or connection ends.
    pub async fn accept_bi(&self) -> io::Result<(streams::SendStream, streams::RecvStream)> {
        let (send, recv) = self.while_open(self.next_bi()).await?;
        Ok((self.0.streams.send(send)?, self.0.streams.recv(recv)?))
    }

    async fn next_bi(&self) -> io::Result<Bidi> {
        match &self.0.incoming {
            SessionStreams::Dedicated { bi, .. } => self.next_dedicated_bi(bi).await,
            SessionStreams::Host(incoming) => incoming.bi.recv().await,
        }
    }

    async fn next_dedicated_bi(&self, bi: &Mutex<Incoming<Bidi>>) -> io::Result<Bidi> {
        let mut incoming = bi.lock().await;
        loop {
            let (mut stream, id) = if let Some((stream, id)) = incoming.early.pop_front() {
                (stream, Some(id))
            } else {
                let (stream, _, id) = incoming.next(&self.0.conn).await?;
                (stream, id)
            };
            if id == Some(self.id()) {
                return Ok(stream);
            }
            reject_bidi(
                &mut stream,
                if id.is_some() {
                    WT_BUFFERED_STREAM_REJECTED
                } else {
                    H3_REQUEST_REJECTED
                },
            );
        }
    }

    /// Accepts the next unidirectional stream associated with this session.
    ///
    /// # Errors
    ///
    /// Returns an error when the session or connection ends.
    pub async fn accept_uni(&self) -> io::Result<streams::RecvStream> {
        let recv = self.while_open(self.next_uni()).await?;
        self.0.streams.recv(recv)
    }

    async fn next_uni(&self) -> io::Result<RecvStream> {
        match &self.0.incoming {
            SessionStreams::Dedicated { uni, .. } => self.next_dedicated_uni(uni).await,
            SessionStreams::Host(incoming) => incoming.uni.recv().await,
        }
    }

    async fn next_dedicated_uni(&self, uni: &Mutex<Uni>) -> io::Result<RecvStream> {
        let mut incoming = uni.lock().await;
        loop {
            let (mut stream, id) = if let Some((stream, id)) = incoming.streams.early.pop_front() {
                (stream, Some(id))
            } else {
                let (stream, ty, id) = incoming.next(&self.0.conn).await?;
                if ty == h3::CONTROL {
                    self.0
                        .conn
                        .close(H3_STREAM_CREATION_ERROR, b"duplicate control stream");
                    return Err(h3::invalid("duplicate HTTP/3 control stream"));
                }
                (stream, id)
            };
            if id == Some(self.id()) {
                return Ok(stream);
            }
            let _ = stream.stop(WT_BUFFERED_STREAM_REJECTED);
        }
    }

    /// Maximum current datagram payload size, after the HTTP/3 prefix.
    #[must_use]
    pub fn max_datagram_size(&self) -> usize {
        let mut header = [0; 8];
        let len = zmux::__private::varint::encode(self.id() / 4, &mut header).unwrap_or(0);
        self.0
            .conn
            .max_datagram_size()
            .unwrap_or(0)
            .saturating_sub(len)
    }

    /// Queues one RFC 9297 datagram, waiting for Quinn's send buffer.
    ///
    /// # Errors
    ///
    /// Returns an error when the payload cannot be queued or the session ends.
    pub async fn send_datagram_wait(&self, payload: Bytes) -> io::Result<()> {
        self.while_open(async {
            let mut header = [0; 8];
            let len = zmux::__private::varint::encode(self.id() / 4, &mut header)
                .map_err(io::Error::other)?;
            let mut data = BytesMut::with_capacity(len + payload.len());
            data.extend_from_slice(&header[..len]);
            data.extend_from_slice(&payload);
            self.0
                .conn
                .send_datagram_wait(data.freeze())
                .await
                .map_err(io::Error::other)
        })
        .await
    }

    /// Receives a datagram addressed to this session.
    ///
    /// # Errors
    ///
    /// Returns an error when the session or connection ends.
    pub async fn read_datagram(&self) -> io::Result<Bytes> {
        self.while_open(async {
            if let SessionStreams::Host(incoming) = &self.0.incoming {
                return incoming.datagrams.recv().await;
            }
            loop {
                let mut data = self
                    .0
                    .conn
                    .read_datagram()
                    .await
                    .map_err(io::Error::other)?;
                let Some((quarter, len)) = zmux::__private::varint::decode(&data) else {
                    continue;
                };
                if quarter == self.id() / 4 {
                    data.advance(len);
                    return Ok(data);
                }
            }
        })
        .await
    }

    /// Starts a graceful close. The first call supplies the application code and reason.
    pub fn close(&self, code: u32, reason: &[u8]) {
        let mut reason = String::from_utf8_lossy(reason).into_owned();
        let limit = (0..=CLOSE_REASON_LIMIT).rfind(|&at| reason.is_char_boundary(at));
        reason.truncate(limit.unwrap_or(0));
        self.0.close.send_if_modified(|close| {
            if close.is_some() {
                return false;
            }
            *close = Some((code, reason, Instant::now()));
            true
        });
    }

    /// Waits for the CLOSE exchange or a terminal connection failure.
    pub async fn closed(&self) -> SessionEnd {
        let _ = self.0.drained.clone().wait_for(|drained| *drained).await;
        self.0
            .end
            .borrow()
            .clone()
            .unwrap_or_else(|| SessionEnd::Failed("session owner stopped".into()))
    }

    /// Waits for the peer to request graceful drain.
    ///
    /// # Errors
    ///
    /// Returns an error if the session ends before the notification arrives.
    pub async fn draining(&self) -> io::Result<()> {
        let mut draining = self.0.peer_draining.clone();
        draining
            .wait_for(|value| *value)
            .await
            .map_err(|_| io::ErrorKind::NotConnected)?;
        Ok(())
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.0.conn.close_reason().is_some()
            || self.0.end.borrow().is_some()
            || self.0.end.has_changed().is_err()
    }

    // Observe the session owner's terminal event before the close exchange drains.
    pub(crate) fn ended(&self) -> impl Future<Output = ()> + use<> {
        let mut ended = self.0.end.clone();
        async move {
            let _ = ended.wait_for(Option::is_some).await;
        }
    }

    async fn while_open<T>(&self, work: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        let mut closing = self.0.close.subscribe();
        tokio::select! {
            biased;
            () = self.ended() => Err(io::ErrorKind::NotConnected.into()),
            _ = closing.wait_for(Option::is_some) => Err(io::ErrorKind::NotConnected.into()),
            result = work => result,
        }
    }
}

async fn associate(send: SendStream, ty: u64, id: u64) -> io::Result<SendStream> {
    // A cancelled opener resets its incomplete association header.
    struct Header(Option<SendStream>);
    impl Drop for Header {
        fn drop(&mut self) {
            if let Some(send) = &mut self.0 {
                let _ = send.reset(WT_BUFFERED_STREAM_REJECTED);
            }
        }
    }
    let mut guard = Header(Some(send));
    AsyncWriteExt::write_all(
        guard.0.as_mut().expect("uncommitted stream"),
        &h3::prefix(ty, id),
    )
    .await?;
    Ok(guard.0.take().expect("associated stream"))
}

type CloseRequest = (u32, String, Instant);

struct Lifecycle {
    end: watch::Sender<Option<SessionEnd>>,
    drained: watch::Sender<bool>,
    peer_draining: watch::Sender<bool>,
    streams: Arc<Streams>,
    state: Weak<State>,
}

async fn drive_session(
    mut dedicated: Option<(Dedicated, H3)>,
    (mut send, mut recv): Bidi,
    mut close: watch::Receiver<Option<CloseRequest>>,
    life: Lifecycle,
) {
    let mut capsules = Capsules::default();
    let control = async {
        match &mut dedicated {
            Some((conn, h3)) => h3.drive(&conn.0, &life.peer_draining).await,
            None => std::future::pending().await,
        }
    };
    let outcome = tokio::select! {
        biased;
        remote = capsules.receive(&mut recv, &life.peer_draining) => remote,
        error = response_stopped(&send) => Err(error),
        requested = close.wait_for(Option::is_some) => {
            let Ok(requested) = requested else {
                life.streams.abort();
                let _ = send.reset(WT_SESSION_GONE);
                let _ = recv.stop(WT_SESSION_GONE);
                return;
            };
            let (code, reason, started) = requested.clone().expect("requested close");
            capsules.close_started = Some(started);
            Ok(SessionEnd::Closed { code, reason, remote: false })
        }
        failed = control => failed.map(|()| SessionEnd::Finished).map_err(|error| {
            let cause = zmux::CarrierError::from(error);
            if let Some(state) = life.state.upgrade() {
                state.physical.id().connection_failed(cause.clone());
            }
            io::Error::from(cause)
        }),
    };
    // The adapter must release the connection even if the session clock has stopped.
    let deadline = capsules.close_started.unwrap_or_else(Instant::now) + zmux::adapter::DRAIN_LIMIT;
    if let Some(state) = life.state.upgrade()
        && let Some(reason) = state.conn.close_reason()
    {
        state
            .physical
            .id()
            .connection_failed(io::Error::from(reason));
    }
    life.streams.abort();
    let end = outcome.unwrap_or_else(|error| SessionEnd::Failed(error.to_string()));
    life.end.send_replace(Some(end.clone()));
    if let Some(state) = life.state.upgrade()
        && let SessionStreams::Host(incoming) = &state.incoming
    {
        incoming.close();
    }

    let code = if let SessionEnd::Closed {
        code,
        reason,
        remote: false,
    } = &end
    {
        let mut body = Vec::new();
        h3::put(&mut body, WT_CLOSE_SESSION);
        h3::put(&mut body, reason.len() as u64 + 4);
        body.extend_from_slice(&code.to_be_bytes());
        body.extend_from_slice(reason.as_bytes());
        let flushed = timeout_at(deadline, async {
            h3::write_frame(&mut send, h3::DATA, body).await?;
            send.finish().map_err(io::Error::other)?;
            send.stopped().await.map_err(io::Error::other)?;
            Ok::<(), io::Error>(())
        })
        .await;
        if !matches!(flushed, Ok(Ok(()))) {
            let _ = send.reset(WT_SESSION_GONE);
        }
        H3_NO_ERROR
    } else if matches!(end, SessionEnd::Failed(_)) {
        H3_MESSAGE_ERROR
    } else {
        H3_NO_ERROR
    };
    match end {
        SessionEnd::Finished | SessionEnd::Closed { remote: true, .. } => {
            if send.finish().is_ok() {
                let _ = timeout_at(deadline, send.stopped()).await;
            }
        }
        SessionEnd::Failed(_) => {
            let _ = send.reset(H3_MESSAGE_ERROR);
        }
        SessionEnd::Closed { remote: false, .. } => {}
    }
    let _ = recv.stop(if code == H3_MESSAGE_ERROR {
        code
    } else {
        WT_SESSION_GONE
    });
    if let Some((conn, _)) = dedicated
        && conn.0.close_reason().is_none()
    {
        conn.0.close(code, b"");
    }
    life.drained.send_replace(true);
}

// A capsule is a byte sequence in the CONNECT body. HTTP/3 DATA frames
// can end at any byte of its type, length or payload.
#[derive(Default)]
struct Capsules {
    remaining: u64,
    // The peer's FIN and our acknowledgement share the CLOSE deadline.
    close_started: Option<Instant>,
}

impl Capsules {
    async fn read(&mut self, recv: &mut RecvStream, buf: &mut [u8]) -> io::Result<usize> {
        while self.remaining == 0 {
            let Some((ty, len)) = h3::frame(recv).await? else {
                return Ok(0);
            };
            match ty {
                h3::DATA => self.remaining = len,
                h3::HEADERS | h3::SETTINGS | h3::GOAWAY | h3::WT_BIDI | 0x03 | 0x05 | 0x0d => {
                    return Err(h3::invalid(
                        "unexpected HTTP/3 frame on WebTransport CONNECT",
                    ));
                }
                _ => h3::skip(recv, len).await?,
            }
        }
        let count = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let read = AsyncReadExt::read(recv, &mut buf[..count]).await?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.remaining -= read as u64;
        Ok(read)
    }

    async fn exact(&mut self, recv: &mut RecvStream, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let read = self.read(recv, buf).await?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            buf = &mut buf[read..];
        }
        Ok(())
    }

    async fn varint(&mut self, recv: &mut RecvStream) -> io::Result<Option<u64>> {
        let mut buf = [0; 8];
        if self.read(recv, &mut buf[..1]).await? == 0 {
            return Ok(None);
        }
        let len = 1 << (buf[0] >> 6);
        self.exact(recv, &mut buf[1..len]).await?;
        Ok(zmux::__private::varint::decode(&buf[..len]).map(|(value, _)| value))
    }

    async fn receive(
        &mut self,
        recv: &mut RecvStream,
        draining: &watch::Sender<bool>,
    ) -> io::Result<SessionEnd> {
        while let Some(ty) = self.varint(recv).await? {
            let len = h3::required(self.varint(recv).await?)?;
            match ty {
                WT_CLOSE_SESSION => {
                    let len = usize::try_from(len)
                        .ok()
                        .filter(|len| (4..=4 + CLOSE_REASON_LIMIT).contains(len))
                        .ok_or_else(|| h3::invalid("invalid WebTransport CLOSE capsule length"))?;
                    let mut code = [0; 4];
                    self.exact(recv, &mut code).await?;
                    let mut reason = vec![0; len - 4];
                    self.exact(recv, &mut reason).await?;
                    // The CLOSE capsule is the last body payload; the peer follows it with FIN.
                    let mut extra = [0];
                    let started = Instant::now();
                    self.close_started = Some(started);
                    let deadline = started + zmux::adapter::DRAIN_LIMIT;
                    let read = timeout_at(deadline, self.read(recv, &mut extra))
                        .await
                        .map_err(|_| io::ErrorKind::TimedOut)??;
                    if read != 0 {
                        return Err(h3::invalid("payload after WebTransport CLOSE capsule"));
                    }
                    return Ok(SessionEnd::Closed {
                        code: u32::from_be_bytes(code),
                        reason: String::from_utf8(reason).map_err(h3::invalid)?,
                        remote: true,
                    });
                }
                WT_DRAIN_SESSION if len == 0 => {
                    draining.send_replace(true);
                }
                WT_DRAIN_SESSION => return Err(h3::invalid("invalid WebTransport DRAIN capsule")),
                _ => {
                    let mut buf = [0; 1024];
                    let mut left = len;
                    while left != 0 {
                        let count = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
                        self.exact(recv, &mut buf[..count]).await?;
                        left -= count as u64;
                    }
                }
            }
        }
        Ok(SessionEnd::Finished)
    }
}

// The HTTP/3 grease codepoints are skipped in WebTransport's application range.
pub(super) fn application_code(code: u32) -> VarInt {
    let code = u64::from(code);
    VarInt::try_from(0x52e4_a40f_a8db + code + code / 30).expect("WebTransport application error")
}

#[cfg(test)]
#[path = "protocol_tests.rs"]
mod tests;
