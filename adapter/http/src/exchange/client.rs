//! The client of the exchange carrier: one driver task per carrier owns its
//! state and its requests; the two halves zmux holds share only their
//! buffers with it.

use crate::client::{Redial, add_headers, path_of, plain, redial, request_head};

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use crate::util::{hex, random_u64};
use bytes::{Buf, Bytes, BytesMut};
use http::{Method, StatusCode, header};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;
use zmux::adapter::redirect::{self, Origin, RedirectError};
use zmux::{CarrierCredential, CarrierError, CarrierInfo, PipeIo};

use super::ExchangeOptions;
use super::wire::{self, BUSY, CarrierId, FIN, GONE, Key, Kind, Outgoing, REQ_FIN, RESPONSE_HEAD};
use crate::body::{PipeBody, collect};

/// An exchange carrier to `addr` (`host:port`, also the `Host` header)
/// over plain TCP connections ([`dial_exchange_split`] with one endpoint
/// for both directions).
///
/// Returns at once, without a round trip; must be called inside a tokio
/// runtime.
///
/// # Errors
///
/// `InvalidInput` on options without a PSK or [`ExchangeOptions::allow_insecure`].
pub fn dial_exchange(addr: &str, options: &ExchangeOptions) -> io::Result<PipeIo> {
    let e = ExchangeEndpoint::tcp(addr);
    dial_exchange_split(e.clone(), e, options)
}

/// An exchange carrier whose requests go over HTTP/1.1 connections that
/// `connect` makes, each with its metadata, with `authority` as their
/// `Host` header ([`dial_exchange_split`] with one
/// [`ExchangeEndpoint::new`] for both directions).
///
/// ```no_run
/// # async fn example(tls: tokio_rustls::TlsConnector,
/// #     name: tokio_rustls::rustls::pki_types::ServerName<'static>) -> Result<(), Box<dyn std::error::Error>> {
/// let options = zmux_http::ExchangeOptions::default().with_psk(*b"a shared secret");
/// let pipe = zmux_http::dial_exchange_with(
///     move |_| {
///         let (tls, name) = (tls.clone(), name.clone());
///         async move {
///             let tcp = tokio::net::TcpStream::connect("example.com:443").await?;
///             let conn = tls.connect(name, tcp).await?;
///             let conn = zmux_rustls::TlsConnection::client(conn, "example.com");
///             let info = conn.info();
///             Ok((conn, info))
///         }
///     },
///     "example.com",
///     &options,
/// )?;
/// let session = zmux::Session::start(pipe, zmux::Role::Client, zmux::Config::default()).await?;
/// # drop(session);
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// `InvalidInput` on options without a PSK or [`ExchangeOptions::allow_insecure`].
pub fn dial_exchange_with<C, F, IO>(
    connect: C,
    authority: &str,
    options: &ExchangeOptions,
) -> io::Result<PipeIo>
where
    C: Fn(Origin) -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<(IO, CarrierInfo)>> + Send + 'static,
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let e = ExchangeEndpoint::new(connect, authority);
    dial_exchange_split(e.clone(), e, options)
}

/// Where the requests of one direction go: how to connect and the `Host`
/// header. Cheap to clone.
#[derive(Clone)]
pub struct ExchangeEndpoint {
    connect: Option<Redial>,
    authority: String,
}

impl std::fmt::Debug for ExchangeEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeEndpoint")
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

impl ExchangeEndpoint {
    /// Connections that `connect` makes (TCP, TLS whose ALPN chose
    /// `http/1.1`, ...), each with its metadata, with `authority` as their
    /// `Host` header. [`ExchangeOptions::credential`] is given the metadata
    /// of the connection its header goes out on, as with
    /// [`crate::dial_http1_carrier_over`]. `connect` is given the [`Origin`]
    /// to connect to, as in [`crate::candidate`].
    pub fn new<C, F, IO>(connect: C, authority: &str) -> Self
    where
        C: Fn(Origin) -> F + Send + Sync + 'static,
        F: Future<Output = io::Result<(IO, CarrierInfo)>> + Send + 'static,
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self {
            connect: Some(redial(Arc::new(connect))),
            authority: authority.to_owned(),
        }
    }

    /// Plain TCP connections to `addr` (`host:port`, also the `Host`
    /// header). Both endpoints use [`ExchangeOptions::socket_setup`].
    #[must_use]
    pub fn tcp(addr: &str) -> Self {
        Self {
            connect: None,
            authority: addr.to_owned(),
        }
    }
}

/// An exchange carrier whose UP and CLOSE requests go to `up` and whose
/// DOWN requests go to `down`, which may differ in host, port, scheme and
/// path (`ExchangeOptions::down_path`) as long as all requests of the
/// carrier reach the same server. A few connections of each are kept open
/// for the next requests; a request whose connection fails is repeated on
/// another. A redirect of a request is followed within its endpoint's
/// host ([`ExchangeOptions::max_redirects`]; the scheme both endpoints'
/// URLs are checked in is [`ExchangeOptions::https`]).
///
/// The carrier is returned at once, without a round trip, so that zmux
/// writes its first record into the first UP request. It fails when a
/// request has had no result for [`ExchangeOptions::deadline`], or the
/// server answers GONE; zmux then sees a carrier failure. Must be called
/// inside a tokio runtime.
///
/// # Errors
///
/// `InvalidInput` on options without a PSK or [`ExchangeOptions::allow_insecure`].
pub fn dial_exchange_split(
    up: ExchangeEndpoint,
    down: ExchangeEndpoint,
    options: &ExchangeOptions,
) -> io::Result<PipeIo> {
    let driver = exchange_driver(up, down, options)?;
    let shared = driver.halves.clone();
    let abort = shared.clone();
    let backlog = shared.clone();
    let mut io = PipeIo::from_halves(
        Reader(shared.clone()),
        Writer(shared, options.up_piece_size()),
    )
    .with_abort(move || {
        abort.lock().aborted = true;
        abort.driver.notify_one();
    })
    .with_low_water()
    .with_unsent(move || Some(backlog.lock().unsent()))
    .with_carrier(zmux::CarrierKind::Exchange);
    let worker = io.worker_guard();
    tokio::spawn(async move {
        let _worker = worker;
        driver.run().await;
    });
    Ok(io)
}

fn exchange_driver(
    up: ExchangeEndpoint,
    down: ExchangeEndpoint,
    options: &ExchangeOptions,
) -> io::Result<Driver> {
    if options
        .credential
        .as_ref()
        .is_some_and(|c| c.prefix_ticket_header().is_some())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP exchange uses its request envelope and does not accept PrefixAuth credentials",
        ));
    }
    let psk = options.mac_psk()?;
    let mut cid: CarrierId = [0; 16];
    zmux::__private::seal::fill_random(&mut cid).map_err(io::Error::other)?;
    let o = options;
    let (alive, _) = watch::channel(());
    let alive = Arc::new(alive);
    let credential = o.credential.clone().map(|credential| {
        Arc::new(Creation {
            credential,
            created: AtomicBool::new(false),
        })
    });
    let http = |e: ExchangeEndpoint, most: usize| {
        Arc::new(Http {
            connect: e.connect.unwrap_or_else(|| {
                let addr: Arc<str> = e.authority.as_str().into();
                let setup = o.socket_setup.clone();
                redial(Arc::new(plain(addr, setup, o.https)))
            }),
            origin: Mutex::new(Origin::new(o.https, e.authority)),
            credential: credential.clone(),
            idle: Mutex::new(Vec::new()),
            most_idle: most.max(1),
            alive: alive.clone(),
        })
    };
    let up_http = http(up, o.up_requests + 1);
    let down_http = http(down, o.down_requests);
    let mut token = [0u8; 8];
    zmux::__private::seal::fill_random(&mut token).map_err(io::Error::other)?;
    let ctx = Arc::new(Ctx {
        key: Key::new(psk, &cid),
        cid,
        instance: o.instance.clone().unwrap_or_else(|| hex(&token)),
        options: o.clone(),
    });
    let shared = Arc::new(Halves::default());
    Ok(Driver {
        halves: shared,
        ctx,
        up_http,
        down_http,
        tasks: JoinSet::new(),
        up_next: 0,
        seal_at: None,
        up: BTreeMap::new(),
        up_fin_sent: false,
        up_limit: o.up_requests.max(1),
        ack: 0,
        got: BTreeMap::new(),
        down_fin: None,
        down: HashMap::new(),
        down_limit: o.down_requests.max(1),
    })
}

// ---- the halves ------------------------------------------------------------------------

/// What the driver and the two halves share.
#[derive(Default)]
struct Halves {
    state: Mutex<HalfState>,
    /// Wakes the driver.
    driver: Notify,
}

#[derive(Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent end-of-stream and liveness flags of the two halves"
)]
struct HalfState {
    /// Uplink bytes zmux wrote that no piece holds yet.
    up: BytesMut,
    up_since: Option<Instant>,
    sizing: super::sizing::Sizing,
    open_limit: usize,
    slots_full: bool,
    /// zmux shut the uplink down.
    up_closed: bool,
    writer: Option<Waker>,
    writer_gone: bool,
    /// Downlink pieces in order, for zmux.
    down: VecDeque<Bytes>,
    down_eof: bool,
    reader: Option<Waker>,
    reader_gone: bool,
    /// zmux failed the carrier.
    aborted: bool,
    /// The carrier failed.
    failed: bool,
    /// Why, when it is known: the error of the reads and writes.
    error: Option<CarrierError>,
}

impl HalfState {
    /// The bytes zmux wrote that no UP request carries yet: those no piece
    /// holds. The driver makes a piece, and starts its request, in the
    /// step that takes the bytes out, so the count is exact; a piece the
    /// transport holds is not counted.
    fn unsent(&self) -> u64 {
        self.up.len() as u64
    }

    /// The error of a write that is not taken.
    fn write_error(&self) -> io::Error {
        match &self.error {
            Some(error) if self.failed => error.clone().into(),
            _ => io::ErrorKind::BrokenPipe.into(),
        }
    }
}

impl Halves {
    fn lock(&self) -> MutexGuard<'_, HalfState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The downlink as zmux reads it.
struct Reader(Arc<Halves>);

impl AsyncRead for Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut st = self.0.lock();
        if st.down.is_empty() {
            if st.failed {
                return Poll::Ready(Err(st.error.clone().map_or_else(
                    || io::Error::new(io::ErrorKind::ConnectionReset, "exchange carrier failed"),
                    io::Error::from,
                )));
            }
            if st.down_eof {
                return Poll::Ready(Ok(()));
            }
            st.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let mut freed = false;
        while buf.remaining() > 0 {
            let Some(front) = st.down.front_mut() else {
                break;
            };
            let n = front.len().min(buf.remaining());
            buf.put_slice(&front[..n]);
            front.advance(n);
            if front.is_empty() {
                st.down.pop_front();
                freed = true;
            }
        }
        drop(st);
        if freed {
            // Room for another DOWN request.
            self.0.driver.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        let mut st = self.0.lock();
        st.reader_gone = true;
        st.down.clear();
        drop(st);
        self.0.driver.notify_one();
    }
}

/// The uplink as zmux writes it: bytes wait for a piece, at most one piece
/// size of them.
struct Writer(Arc<Halves>, usize);

impl AsyncWrite for Writer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut st = self.0.lock();
        if st.failed || st.up_closed || st.aborted {
            return Poll::Ready(Err(st.write_error()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if st.up.is_empty() {
            st.open_limit = st.sizing.size(self.1, Instant::now().into_std());
        }
        let room = st.open_limit - st.up.len();
        if room == 0 || st.slots_full {
            st.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        st.sizing.offered(buf.len());
        let n = room.min(buf.len());
        if st.up.is_empty() {
            st.up_since = Some(Instant::now());
        }
        st.up.extend_from_slice(&buf[..n]);
        drop(st);
        self.0.driver.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.0.lock();
        if st.failed {
            return Poll::Ready(Err(st.write_error()));
        }
        st.up_closed = true;
        drop(st);
        self.0.driver.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        let mut st = self.0.lock();
        st.writer_gone = true;
        drop(st);
        self.0.driver.notify_one();
    }
}

// ---- HTTP ------------------------------------------------------------------------------

/// The credential of the requests that create the carrier. UP and DOWN race
/// to: either may present it until a verified response proves the carrier
/// exists.
struct Creation {
    credential: Arc<dyn CarrierCredential>,
    created: AtomicBool,
}

type HeaderField = (header::HeaderName, header::HeaderValue);

impl Creation {
    /// The credential's header field on a connection with metadata `info`.
    fn header(&self, info: &CarrierInfo) -> io::Result<HeaderField> {
        let invalid = |e: http::Error| io::Error::new(io::ErrorKind::InvalidInput, e);
        let info = info.clone().with_stage(zmux::AdmissionStage::Head);
        let (name, value) = self.credential.header(&info)?;
        Ok((
            name.parse()
                .map_err(|e: header::InvalidHeaderName| invalid(e.into()))?,
            value
                .parse()
                .map_err(|e: header::InvalidHeaderValue| invalid(e.into()))?,
        ))
    }
}

/// A connection ready for a request, with the credential's header field for
/// it when it was made before the carrier was known to exist.
struct Connection {
    origin: Origin,
    sender: http1::SendRequest<PipeBody>,
    credential: Option<HeaderField>,
}

/// Why a request has no response.
enum SendError {
    /// The attempt failed: the request is repeated.
    Attempt,
    /// The carrier fails: a redirect it must not follow, a request
    /// that cannot be made, a credential that cannot be presented,
    /// or a response over the local limit.
    Carrier(io::Error),
}

impl From<RedirectError> for SendError {
    fn from(e: RedirectError) -> Self {
        Self::Carrier(e.into())
    }
}

impl From<io::Error> for SendError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::InvalidData {
            Self::Carrier(e)
        } else {
            Self::Attempt
        }
    }
}

/// The carrier's HTTP/1.1 connections: made on demand, kept open while
/// idle for the next requests.
struct Http {
    connect: Redial,
    /// Where requests start: the endpoint's origin, or the secure one of its
    /// host once a redirect led there and a request was answered.
    origin: Mutex<Origin>,
    credential: Option<Arc<Creation>>,
    idle: Mutex<Vec<Connection>>,
    most_idle: usize,
    /// Dropped with the carrier: its connections close.
    alive: Arc<watch::Sender<()>>,
}

impl Http {
    /// Sends one request and returns its whole response body (status 200
    /// only), at most `limit` bytes. A redirect is followed, the body sent
    /// again unchanged, as [`ExchangeOptions::max_redirects`] says; a
    /// refused one is an error that carries its [`RedirectError`].
    async fn send(
        &self,
        target: &str,
        body: [Bytes; 3],
        limit: usize,
        options: &ExchangeOptions,
    ) -> Result<Bytes, SendError> {
        let mut origin = self.origin().clone();
        let scheme = if origin.secure { "https" } else { "http" };
        let mut url = format!("{scheme}://{}{target}", origin.authority);
        let mut redirected: Option<(u16, String)> = None;
        let mut hops = 0;
        loop {
            let mut conn = self.connection(&origin, redirected.as_ref()).await?;
            let mut req =
                request_head(Method::POST, http::Version::HTTP_11, &origin, path_of(&url))
                    .header(header::CACHE_CONTROL, "no-store")
                    .header(header::CONTENT_TYPE, "application/octet-stream");
            if self.creating().is_some()
                && let Some((name, value)) = &conn.credential
            {
                req = req.header(name, value);
            }
            let mut req = req
                .body(PipeBody::fixed(body.clone()))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
                .map_err(SendError::Carrier)?;
            add_headers(&mut req, &options.headers, None).map_err(SendError::Carrier)?;
            let resp = conn
                .sender
                .send_request(req)
                .await
                .map_err(io::Error::other)?;
            let status = resp.status().as_u16();
            if redirect::is_redirect(status) {
                let location = resp
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                // The redirect's body is not the carrier's; its connection
                // is not kept.
                drop(resp);
                let refuse = |reason| {
                    RedirectError::new(status, location.clone().unwrap_or_default(), reason)
                };
                let next = redirect::check(&url, "POST", status, location.as_deref())?;
                if hops >= options.max_redirects {
                    return Err(refuse("too many redirects").into());
                }
                hops += 1;
                origin = Origin::of(&next).ok_or_else(|| refuse("invalid Location"))?;
                url = next;
                redirected = Some((status, location.unwrap_or_default()));
                continue;
            }
            if resp.status() != StatusCode::OK {
                return Err(
                    io::Error::other(format!("the server answered {}", resp.status())).into(),
                );
            }
            let body = collect(resp.into_body(), limit).await?.map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "response over the limit")
            })?;
            if redirected.is_some() && origin.secure {
                let mut start = self.origin();
                if !start.secure {
                    *start = origin;
                }
            }
            if !conn.sender.is_closed() {
                let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
                if idle.len() < self.most_idle {
                    idle.push(conn);
                }
            }
            return Ok(body);
        }
    }

    /// The credential while the carrier is not known to exist.
    fn creating(&self) -> Option<&Creation> {
        self.credential
            .as_deref()
            .filter(|c| !c.created.load(Ordering::Relaxed))
    }

    fn origin(&self) -> MutexGuard<'_, Origin> {
        self.origin.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// An idle connection to `origin`, which the redirect `redirected` led to
    /// if any, that is ready, or a new one.
    async fn connection(
        &self,
        origin: &Origin,
        redirected: Option<&(u16, String)>,
    ) -> Result<Connection, SendError> {
        loop {
            let conn = {
                let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
                let at = idle.iter().rposition(|c| c.origin == *origin);
                at.map(|at| idle.swap_remove(at))
            };
            let Some(mut conn) = conn else {
                break;
            };
            if !conn.sender.is_closed() && conn.sender.ready().await.is_ok() {
                return Ok(conn);
            }
        }
        let made = (self.connect)(origin.clone())
            .await
            .map_err(|e| match redirected {
                Some((status, location)) if e.kind() == io::ErrorKind::Unsupported => {
                    SendError::Carrier(redirect::connect_error(*status, location, e))
                }
                _ => e.into(),
            })?;
        let credential = self
            .creating()
            .map(|c| c.header(&made.info))
            .transpose()
            .map_err(SendError::Carrier)?;
        let (sender, conn) = http1::handshake::<_, PipeBody>(TokioIo::new(made.io))
            .await
            .map_err(io::Error::other)?;
        let mut alive = self.alive.subscribe();
        tokio::spawn(async move {
            tokio::select! {
                _ = conn => {}
                _ = alive.changed() => {}
            }
        });
        Ok(Connection {
            origin: origin.clone(),
            sender,
            credential,
        })
    }
}

// ---- the driver ------------------------------------------------------------------------

/// What every request of the carrier uses.
struct Ctx {
    cid: CarrierId,
    /// The carrier's `{instance}` token.
    instance: String,
    key: Key,
    options: ExchangeOptions,
}

/// The result of one attempt of a request.
enum Outcome {
    /// A verified response: its flags and data.
    Answer(u8, Bytes),
    /// No result: the attempt failed, or its response could not be
    /// verified.
    NoResult,
    /// A verified response that fails the carrier.
    Invalid,
    /// The carrier fails with this error.
    Failed(io::Error),
}

/// One attempt of a request, after `delay`.
#[allow(clippy::too_many_arguments)]
async fn attempt(
    http: Arc<Http>,
    ctx: Arc<Ctx>,
    kind: Kind,
    flags: u8,
    seq: u64,
    ack: u64,
    data: Bytes,
    delay: Duration,
) -> Outcome {
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    let o = &ctx.options;
    let nonce = random_u64().to_be_bytes();
    let out = Outgoing::new(
        &ctx.key,
        &ctx.cid,
        kind,
        flags,
        seq,
        ack,
        wire::unix_time(),
        nonce,
        &data,
    );
    let body = wire::encode_body(o.encoding, [out.header.clone(), data, out.data_mac.clone()]);
    let target = o.target(kind == Kind::Down, &ctx.instance, &hex(&nonce));
    let limit = wire::encoded_len(o.encoding, RESPONSE_HEAD + o.max_down_piece_size());
    // The server answers a CLOSE at once and nothing waits for it: against a server that is
    // gone it must not outlive the carrier by a whole request timeout.
    let bound = if kind == Kind::Close {
        o.request_timeout.min(o.backoff.max)
    } else {
        o.request_timeout
    };
    let sent = tokio::time::timeout(bound, http.send(&target, body, limit, o)).await;
    let body = match sent {
        Ok(Ok(body)) => body,
        Ok(Err(SendError::Carrier(e))) => return Outcome::Failed(e),
        Ok(Err(SendError::Attempt)) | Err(_) => return Outcome::NoResult,
    };
    let Some(resp) = wire::decode_body(o.encoding, body).and_then(wire::Response::parse) else {
        return Outcome::NoResult;
    };
    if !out.verifies(&ctx.key, &ctx.cid, kind, &resp) {
        return Outcome::NoResult;
    }
    if !resp.valid_for(kind) {
        return Outcome::Invalid;
    }
    if resp.flags & (BUSY | GONE) == 0
        && let Some(c) = &http.credential
    {
        c.created.store(true, Ordering::Relaxed);
    }
    Outcome::Answer(resp.flags, resp.data)
}

/// A request until it has its result.
struct Pending {
    /// When it was first sent, or last had a result (BUSY).
    since: Instant,
    attempts: u32,
    task: AbortHandle,
}

/// An UP request until it is processed.
struct UpPiece {
    partial: bool,
    data: Bytes,
    fin: bool,
    req: Pending,
}

/// How the carrier ended.
enum End {
    Complete,
    /// Failed; send CLOSE when the server may still hold state.
    Failed {
        close: bool,
    },
}

struct Driver {
    halves: Arc<Halves>,
    ctx: Arc<Ctx>,
    up_http: Arc<Http>,
    down_http: Arc<Http>,
    tasks: JoinSet<(Kind, u64, Outcome)>,
    /// The next uplink number.
    up_next: u64,
    seal_at: Option<Instant>,
    /// UP requests not yet processed.
    up: BTreeMap<u64, UpPiece>,
    up_fin_sent: bool,
    up_limit: usize,
    /// Down Ack: the lowest downlink number not received.
    ack: u64,
    /// Pieces received above `ack`.
    got: BTreeMap<u64, Bytes>,
    /// The lowest number of a piece with FIN.
    down_fin: Option<u64>,
    /// DOWN requests outstanding.
    down: HashMap<u64, Pending>,
    down_limit: usize,
}

impl Driver {
    async fn run(mut self) {
        let end = loop {
            if let Some(end) = self.pump() {
                break end;
            }
            let due = self.seal_at;
            tokio::select! {
                () = async { if let Some(at) = due { tokio::time::sleep_until(at).await; } }, if due.is_some() => {}
                () = self.halves.driver.notified() => {}
                Some(done) = self.tasks.join_next() => {
                    let end = match done {
                        Ok((kind, seq, outcome)) => self.result(kind, seq, outcome),
                        Err(e) if e.is_cancelled() => None,
                        Err(_) => Some(End::Failed { close: true }),
                    };
                    if let Some(end) = end {
                        break end;
                    }
                }
            }
        };
        self.tasks.shutdown().await;
        if let End::Complete = end {
            // Tells the server that the Down Ack passed the downlink FIN.
            self.send_close().await;
        }
        if let End::Failed { close } = end {
            let wakers = {
                let mut st = self.halves.lock();
                st.failed = true;
                st.up = BytesMut::new();
                (st.reader.take(), st.writer.take())
            };
            for w in [wakers.0, wakers.1].into_iter().flatten() {
                w.wake();
            }
            if close {
                // The server may still hold state: abort it there.
                self.send_close().await;
            }
        }
    }

    /// Sends one CLOSE with the current Down Ack; nothing waits for its
    /// result.
    async fn send_close(&self) {
        let (http, ctx, ack) = (self.up_http.clone(), self.ctx.clone(), self.ack);
        attempt(
            http,
            ctx,
            Kind::Close,
            0,
            0,
            ack,
            Bytes::new(),
            Duration::ZERO,
        )
        .await;
    }

    fn spawn(
        &mut self,
        kind: Kind,
        seq: u64,
        flags: u8,
        data: Bytes,
        delay: Duration,
    ) -> AbortHandle {
        let http = if kind == Kind::Down {
            &self.down_http
        } else {
            &self.up_http
        }
        .clone();
        let (ctx, ack) = (self.ctx.clone(), self.ack);
        self.tasks.spawn(async move {
            let outcome = attempt(http, ctx, kind, flags, seq, ack, data, delay).await;
            (kind, seq, outcome)
        })
    }

    fn backoff(&self, attempts: u32) -> Duration {
        self.ctx.options.backoff.delay(attempts)
    }

    /// Both halves are closed by zmux: nothing reads the downlink and
    /// nothing writes the uplink any more, so what is still outstanding
    /// (the uplink's last piece, with its FIN) is not worth a retry
    /// against a server that does not answer.
    fn released(&self) -> bool {
        let st = self.halves.lock();
        st.reader_gone && st.writer_gone
    }

    /// Starts the requests the state calls for; the end of the carrier
    /// when it has ended.
    fn pump(&mut self) -> Option<End> {
        let o = &self.ctx.options;
        let (piece, fin, reader_gone, room) = {
            let mut st = self.halves.lock();
            if st.aborted || (st.writer_gone && !st.up_closed) {
                return Some(End::Failed { close: true });
            }
            // A request that had no result and waits for its next attempt.
            if st.reader_gone
                && st.writer_gone
                && (self.up.values().any(|p| p.req.attempts > 0)
                    || self.down.values().any(|p| p.attempts > 0))
            {
                return Some(End::Failed { close: true });
            }
            let mut piece = None;
            let mut fin = false;
            self.seal_at = None;
            if !self.up_fin_sent && self.up.len() < self.up_limit {
                let due = st.up_since.and_then(|at| at.checked_add(o.coalesce));
                if st.up_closed
                    || !st.up.is_empty()
                        && (st.up.len() == st.open_limit || self.up_limit > 1 && self.up.is_empty())
                    || due.is_some_and(|at| at <= Instant::now())
                {
                    piece = Some((st.up.split().freeze(), st.open_limit));
                    st.up_since = None;
                    fin = st.up_closed;
                } else {
                    self.seal_at = due;
                }
            }
            // A full slot set stops the writer before the next piece.
            // Return credit directly on the response, without a polling tick.
            st.slots_full = self.up.len() + usize::from(piece.is_some()) >= self.up_limit;
            let writer = if st.slots_full {
                None
            } else {
                st.writer.take()
            };
            let room = st.reader_gone || st.down.len() < o.down_requests.max(1);
            let r = (piece, fin, st.reader_gone, room);
            drop(st);
            if let Some(w) = writer {
                w.wake();
            }
            r
        };
        if let Some((data, limit)) = piece {
            let n = self.up_next;
            self.up_next += 1;
            self.up_fin_sent = fin;
            let flags = if fin { REQ_FIN } else { 0 };
            let task = self.spawn(Kind::Up, n, flags, data.clone(), Duration::ZERO);
            self.up.insert(
                n,
                UpPiece {
                    partial: data.len() < limit,
                    data,
                    fin,
                    req: Pending {
                        since: Instant::now(),
                        attempts: 0,
                        task,
                    },
                },
            );
            // More may be waiting.
            self.halves.driver.notify_one();
        }
        let up_done = self.up_fin_sent && self.up.is_empty();
        let down_done = self.down_fin.is_some_and(|f| self.ack > f);
        if up_done && (down_done || reader_gone) {
            return Some(End::Complete);
        }
        // DOWN requests for consecutive numbers from the Down Ack on.
        if room && !down_done {
            let end = self.ack + self.down_limit as u64;
            for n in self.ack..end {
                if self.down_fin.is_some_and(|f| n > f) {
                    break;
                }
                if self.got.contains_key(&n) || self.down.contains_key(&n) {
                    continue;
                }
                let task = self.spawn(Kind::Down, n, 0, Bytes::new(), Duration::ZERO);
                self.down.insert(
                    n,
                    Pending {
                        since: Instant::now(),
                        attempts: 0,
                        task,
                    },
                );
            }
        }
        None
    }

    /// Takes the outcome of an attempt of request `seq` of `kind`.
    fn result(&mut self, kind: Kind, seq: u64, outcome: Outcome) -> Option<End> {
        let (flags, data) = match outcome {
            Outcome::Invalid => return Some(End::Failed { close: true }),
            Outcome::Failed(e) => {
                self.halves.lock().error = Some(e.into());
                return Some(End::Failed { close: true });
            }
            Outcome::NoResult => return self.repeat(kind, seq, false),
            Outcome::Answer(flags, data) => (flags, data),
        };
        match flags {
            GONE => return Some(End::Failed { close: false }),
            BUSY => return self.repeat(kind, seq, true),
            _ => {}
        }
        match kind {
            Kind::Close => {}
            Kind::Up => {
                if let Some(piece) = self.up.remove(&seq) {
                    let o = &self.ctx.options;
                    if piece.req.attempts == 0 {
                        let mut st = self.halves.lock();
                        let sent = piece.req.since.into_std();
                        let now = Instant::now().into_std();
                        if piece.partial {
                            st.sizing.partial(sent, now);
                        } else {
                            st.sizing.delivered(
                                piece.data.len(),
                                self.up_limit,
                                o.up_piece_size(),
                                sent,
                                now,
                            );
                        }
                    }
                    self.up_limit = (self.up_limit + 1).min(self.ctx.options.up_requests.max(1));
                    self.halves.driver.notify_one();
                }
            }
            Kind::Down => {
                self.down.remove(&seq);
                self.down_limit = (self.down_limit + 1).min(self.ctx.options.down_requests.max(1));
                return self.piece(seq, flags == FIN, data);
            }
        }
        None
    }

    /// Repeats request `seq` of `kind` after a backoff, or fails the
    /// carrier when it has had no result for the deadline.
    fn repeat(&mut self, kind: Kind, seq: u64, busy: bool) -> Option<End> {
        if kind == Kind::Close {
            return None;
        }
        if !busy && self.released() {
            // The first attempt without a result ends the carrier once zmux
            // closed both halves.
            return Some(End::Failed { close: true });
        }
        let now = Instant::now();
        let deadline = self.ctx.options.deadline;
        let (flags, data, attempts) = match kind {
            Kind::Close => return None,
            Kind::Up => {
                let p = self.up.get_mut(&seq)?;
                if busy {
                    p.req.since = now;
                } else if now - p.req.since >= deadline {
                    return Some(End::Failed { close: true });
                }
                p.req.attempts += 1;
                (
                    if p.fin { REQ_FIN } else { 0 },
                    p.data.clone(),
                    p.req.attempts,
                )
            }
            Kind::Down => {
                if seq < self.ack || self.down_fin.is_some_and(|f| seq > f) {
                    // Not needed any more.
                    self.down.remove(&seq);
                    self.halves.driver.notify_one();
                    return None;
                }
                let p = self.down.get_mut(&seq)?;
                if busy {
                    p.since = now;
                } else if now - p.since >= deadline {
                    return Some(End::Failed { close: true });
                }
                p.attempts += 1;
                (0, Bytes::new(), p.attempts)
            }
        };
        if busy {
            // Fewer requests outstanding while the server is busy.
            match kind {
                Kind::Up => self.up_limit = self.up_limit.saturating_sub(1).max(1),
                _ => self.down_limit = self.down_limit.saturating_sub(1).max(1),
            }
        }
        let delay = self.backoff(attempts);
        let task = self.spawn(kind, seq, flags, data, delay);
        match kind {
            Kind::Up => {
                if let Some(p) = self.up.get_mut(&seq) {
                    p.req.task = task;
                }
            }
            _ => {
                if let Some(p) = self.down.get_mut(&seq) {
                    p.task = task;
                }
            }
        }
        None
    }

    /// Downlink piece `n`.
    fn piece(&mut self, n: u64, fin: bool, data: Bytes) -> Option<End> {
        if n < self.ack || self.got.contains_key(&n) {
            // A piece it holds: ignored.
            return None;
        }
        if fin && self.down_fin.is_none_or(|f| n < f) {
            // Pieces above the end carry nothing.
            if self.got.range(n + 1..).any(|(_, d)| !d.is_empty()) {
                return Some(End::Failed { close: true });
            }
            self.down_fin = Some(n);
            let stale: Vec<u64> = self.down.keys().copied().filter(|&k| k > n).collect();
            for k in stale {
                if let Some(p) = self.down.remove(&k) {
                    p.task.abort();
                }
            }
            self.got.split_off(&(n + 1));
        }
        if let Some(f) = self.down_fin
            && n > f
        {
            return if data.is_empty() {
                None
            } else {
                Some(End::Failed { close: true })
            };
        }
        self.got.insert(n, data);
        let mut ready = Vec::new();
        while let Some(d) = self.got.remove(&self.ack) {
            if !d.is_empty() {
                ready.push(d);
            }
            self.ack += 1;
        }
        let eof = self.down_fin.is_some_and(|f| self.ack > f);
        if ready.is_empty() && !eof {
            return None;
        }
        let reader = {
            let mut st = self.halves.lock();
            if !st.reader_gone {
                st.down.extend(ready);
            }
            st.down_eof |= eof;
            st.reader.take()
        };
        if let Some(w) = reader {
            w.wake();
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;

    #[tokio::test]
    async fn exchange_setup_reaches_both_targets_and_redials() {
        let mut options = ExchangeOptions::new().with_psk(vec![7; 32]);
        options.socket_setup = Some(zmux::TcpSetup::new(|_, peer| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                peer.to_string(),
            ))
        }));
        let driver = exchange_driver(
            ExchangeEndpoint::tcp("127.0.0.1:1"),
            ExchangeEndpoint::tcp("127.0.0.1:2"),
            &options,
        )
        .unwrap();
        for http in [&driver.up_http, &driver.down_http, &driver.up_http] {
            let origin = http.origin.lock().unwrap().clone();
            let authority = origin.authority.clone();
            let Err(error) = (http.connect)(origin).await else {
                panic!("setup should fail")
            };
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert!(error.to_string().ends_with(&authority));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn uplink_coalesces_until_full_or_due() {
        use tokio::io::AsyncWriteExt;
        let o = ExchangeOptions::new().with_psk(vec![7; 32]);
        let mut d = exchange_driver(
            ExchangeEndpoint::tcp("localhost:1"),
            ExchangeEndpoint::tcp("localhost:1"),
            &o,
        )
        .unwrap();
        let mut w = Writer(d.halves.clone(), o.up_piece_size());
        w.write_all(&vec![1; 32768]).await.unwrap();
        d.pump();
        assert_eq!(d.up[&0].data.len(), 32768);
        assert!(d.up[&0].partial);
        w.write_all(&vec![2; o.up_piece_size()]).await.unwrap();
        d.pump();
        assert_eq!(d.up[&1].data.len(), o.up_piece_size());
        assert!(!d.up[&1].partial);
        d.up.remove(&0);
        d.pump();
        w.write_all(&[3; 3]).await.unwrap();
        d.pump();
        assert_eq!(d.up.len(), 1);
        tokio::time::advance(o.coalesce).await;
        d.pump();
        assert_eq!(d.up[&2].data.len(), 3);
        assert!(d.up[&2].partial);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut w).poll_write(&mut cx, &[4]).is_pending());
        assert_eq!(d.halves.lock().unsent(), 0);
        d.up.remove(&1);
        d.pump();
        assert!(matches!(
            Pin::new(&mut w).poll_write(&mut cx, &[4]),
            Poll::Ready(Ok(1))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn only_first_attempts_measure_uplink_capacity() {
        use tokio::io::AsyncWriteExt;
        let o = ExchangeOptions::new().with_psk(vec![7; 32]);
        let endpoint = || ExchangeEndpoint::tcp("localhost:1");
        let mut d = exchange_driver(endpoint(), endpoint(), &o).unwrap();
        let limit = o.up_piece_size();
        let mut w = Writer(d.halves.clone(), limit);
        let data = vec![1; limit];
        d.down_limit = 0;
        let answer = || Outcome::Answer(0, Bytes::new());
        for seq in 0..2 {
            w.write_all(&data).await.unwrap();
            d.pump();
            d.up[&seq].req.task.abort();
        }
        assert!(d.result(Kind::Up, 0, Outcome::NoResult).is_none());
        d.up[&0].req.task.abort();
        tokio::time::advance(Duration::from_millis(10)).await;
        assert!(d.result(Kind::Up, 0, answer()).is_none());
        assert_eq!(
            d.halves
                .lock()
                .sizing
                .size(limit, Instant::now().into_std()),
            limit
        );
        assert!(d.result(Kind::Up, 1, answer()).is_none());
        assert_eq!(
            d.halves
                .lock()
                .sizing
                .size(limit, Instant::now().into_std()),
            limit / 2
        );
    }

    /// The count follows the bytes zmux wrote that no piece took: it grows
    /// with each write, falls when the driver cuts a piece from them (the
    /// step of `Driver::pump`), and is empty after a failure.
    #[test]
    fn the_uplink_reports_the_bytes_no_piece_holds() {
        let halves = Arc::new(Halves::default());
        let mut w = Writer(halves.clone(), 64);
        let mut cx = Context::from_waker(Waker::noop());
        let count = || halves.lock().unsent();
        assert_eq!(count(), 0);
        assert!(matches!(
            Pin::new(&mut w).poll_write(&mut cx, &[1; 40]),
            Poll::Ready(Ok(40))
        ));
        assert_eq!(count(), 40);
        // The piece holds at most its size: the rest waits for the driver.
        assert!(matches!(
            Pin::new(&mut w).poll_write(&mut cx, &[2; 40]),
            Poll::Ready(Ok(24))
        ));
        assert_eq!(count(), 64);
        assert!(Pin::new(&mut w).poll_write(&mut cx, &[3; 1]).is_pending());
        assert_eq!(count(), 64);
        // The driver takes a piece: handed to the transport.
        let piece = halves.lock().up.split_to(64).freeze();
        assert_eq!(piece.len(), 64);
        assert_eq!(count(), 0);
        assert!(matches!(
            Pin::new(&mut w).poll_write(&mut cx, &[4; 10]),
            Poll::Ready(Ok(10))
        ));
        assert_eq!(count(), 10);
        halves.lock().up = BytesMut::new();
        assert_eq!(count(), 0);
    }
}
