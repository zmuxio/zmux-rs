//! The client: carriers over HTTP/1.1 connections and HTTP/2 connections.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http::{Method, Request, Response, StatusCode, Version};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use zmux::CarrierConnId;
use zmux::adapter::redirect::{self, Origin, RedirectError};
use zmux::adapter::within;
use zmux::control::Candidate;
use zmux::{
    CarrierError, CarrierInfo, CarrierKind, Dial, DialRequest, HttpTarget, PipeDirection, PipeIo,
};
use zmux_http_head::InputCheck;

use crate::Options;
use crate::body::{self, BodyReader, PipeBody};
use crate::classify::PairField;
use crate::input;
use crate::tls::BindingSlot;
use zmux_rustls::TlsBinding;

pub(crate) fn hyper_err(e: hyper::Error) -> io::Error {
    io::Error::other(e)
}

/// Adds the caller's `headers` to a carrier request that has its own.
pub(super) fn add_headers<B>(
    request: &mut Request<B>,
    headers: &http::HeaderMap,
    pair_field: Option<&PairField>,
) -> io::Result<()> {
    let reserved = pair_field.map(|field| field.name().as_str());
    zmux_http_head::add_headers(request.headers_mut(), headers, reserved.as_slice())
}

/// What one carrier request is: its direction and its pairing token.
#[derive(Debug, Clone)]
struct Head {
    direction: PipeDirection,
    pair: Option<String>,
}

impl Head {
    fn of(request: &DialRequest) -> Self {
        Self {
            direction: request.direction,
            pair: None,
        }
    }
}

/// The writer of a request body and its abort.
type BodyFeed = (body::BodyWriter, body::Abort);

/// A request under way, its body's writer (none for a `GET`), and the
/// future of its response head.
struct Sent<F> {
    head: Head,
    body: Option<BodyFeed>,
    resp: F,
}

pub(super) fn request_head(
    method: Method,
    version: Version,
    Origin {
        secure, authority, ..
    }: &Origin,
    path: &str,
) -> http::request::Builder {
    let request = Request::builder().method(method).version(version);
    if version == Version::HTTP_2 {
        let scheme = if *secure { "https" } else { "http" };
        request.uri(format!("{scheme}://{authority}{path}"))
    } else {
        request.uri(path).header(http::header::HOST, authority)
    }
}

impl Options {
    /// The origin of carrier requests to `authority`.
    fn origin(&self, authority: &str) -> Origin {
        Origin::new(self.https, authority)
    }

    /// The request of a carrier: a `GET` for a downlink, a `POST` whose
    /// body is fed by the returned writer otherwise, the prefix of
    /// [`Options::credential`] first on a body and its header form on a
    /// `GET`. Neither body has a
    /// `Content-Length`.
    ///
    /// `path` is the request target; `repeat`, the body of the request
    /// this one repeats at a redirect's URL, whose bytes it sends again
    /// after a fresh prefix ([`body::Abort::repeat`]).
    fn carrier_request(
        &self,
        origin: &Origin,
        path: &str,
        version: Version,
        head: &Head,
        repeat: Option<&body::Abort>,
        info: &CarrierInfo,
    ) -> io::Result<(Request<PipeBody>, Option<BodyFeed>)> {
        let get = head.direction == PipeDirection::In;
        let method = if get { Method::GET } else { Method::POST };
        let mut req = request_head(method, version, origin, path);
        if let Some(p) = &head.pair {
            self.pair_field.check_ticket_header(
                self.credential
                    .as_ref()
                    .and_then(|c| c.prefix_ticket_header()),
            )?;
            req = req.header(self.pair_field.name(), p.as_str());
        }
        let (body, writer) = if get {
            if let Some(c) = &self.credential {
                let (name, value) =
                    c.header(&info.clone().with_stage(zmux::AdmissionStage::Head))?;
                req = req.header(name, value);
            }
            (PipeBody::empty(), None)
        } else {
            let prefix = match &self.credential {
                Some(c) => Some(bytes::Bytes::from(c.prefix(info)?)),
                None => None,
            };
            if let Some(a) = repeat {
                let body = a
                    .repeat(prefix)
                    .ok_or_else(|| io::Error::other("the uplink is past the bound of a repeat"))?;
                (body, None)
            } else {
                let (writer, body, abort) = body::body();
                if let Some(p) = prefix {
                    writer.preload(p);
                }
                (body, Some((writer, abort)))
            }
        };
        let mut req = req
            .body(body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        add_headers(&mut req, &self.headers, Some(&self.pair_field))?;
        Ok((req, writer))
    }

    /// The URL of a carrier request to `authority` at `path`.
    pub(crate) fn url(&self, authority: &str, path: &str) -> String {
        let scheme = if self.https { "https" } else { "http" };
        format!("{scheme}://{authority}{path}")
    }

    fn for_request(&self, request: &DialRequest) -> std::borrow::Cow<'_, Self> {
        let selected = request.resolve_credential(self.credential.as_ref());
        if selected.is_none()
            || selected
                .zip(self.credential.as_ref())
                .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
        {
            return std::borrow::Cow::Borrowed(self);
        }
        let mut options = self.clone();
        options.credential = selected.cloned();
        std::borrow::Cow::Owned(options)
    }
}

/// The path and query of a URL.
pub(crate) fn path_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.find(['/', '?']).map_or("/", |i| &rest[i..])
}

/// A byte stream of any type.
pub(crate) trait IoStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> IoStream for T {}
pub(super) type BoxIo = Box<dyn IoStream>;
type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// A new connection of the caller's `connect`, its metadata as given with
/// it and its TLS binding.
pub(crate) struct Connected {
    pub(crate) io: BoxIo,
    pub(crate) info: CarrierInfo,
    binding: Option<TlsBinding>,
}

/// Makes a new connection to the carriers' endpoint, whatever its type: for
/// a request repeated at a redirect's URL, and for exchange requests.
pub(crate) type Redial = Arc<dyn Fn(Origin) -> BoxFuture<io::Result<Connected>> + Send + Sync>;

pub(crate) fn redial<C, F, IO>(connect: Arc<C>) -> Redial
where
    C: Fn(Origin) -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<(IO, CarrierInfo)>> + Send + 'static,
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    Arc::new(move |origin| {
        let f = connect(origin);
        Box::pin(async move {
            let (io, info) = f.await?;
            Ok(Connected {
                binding: TlsBinding::of(&io),
                io: Box::new(io),
                info,
            })
        })
    })
}

/// Sends a carrier's request again at a URL: its response.
type Resend = Arc<dyn Fn(String) -> BoxFuture<io::Result<ResponseFuture>> + Send + Sync>;

/// How a carrier request follows redirects, as [`redirect::check`]
/// allows, up to [`Options::max_redirects`]: the request is repeated whole, with a fresh
/// credential and every uplink byte written so far, up to
/// [`body::REPLAY_MAX`].
pub(crate) struct Follow {
    url: String,
    method: &'static str,
    max: usize,
    /// Every request goes out on one connection, so within its origin.
    one_connection: bool,
    body: Option<body::Abort>,
    resend: Resend,
}

impl Follow {
    fn new(
        options: &Options,
        authority: &str,
        head: &Head,
        body: Option<&BodyFeed>,
        one_connection: bool,
        resend: Resend,
    ) -> Self {
        Self {
            url: options.url(authority, &options.path),
            method: if head.direction == PipeDirection::In {
                "GET"
            } else {
                "POST"
            },
            max: options.max_redirects,
            one_connection,
            body: body.map(|(_, a)| a.clone()),
            resend,
        }
    }

    /// The first response that is not a redirect.
    async fn run(&self, mut resp: Response<Incoming>) -> io::Result<Response<Incoming>> {
        let mut url = self.url.clone();
        let mut hops = 0;
        loop {
            let status = resp.status().as_u16();
            if !redirect::is_redirect(status) {
                return Ok(resp);
            }
            let location = location(&resp);
            // The redirect's body is not the carrier's.
            drop(resp);
            let refuse =
                |reason| RedirectError::new(status, location.clone().unwrap_or_default(), reason);
            let next = redirect::check(&url, self.method, status, location.as_deref())?;
            if self.one_connection && !redirect::same_origin(&next, &url) {
                return Err(refuse("another origin over the carrier's connection").into());
            }
            if hops >= self.max {
                return Err(refuse("too many redirects").into());
            }
            if self.body.as_ref().is_some_and(|a| !a.replayable()) {
                return Err(refuse("the uplink is past the replay bound").into());
            }
            hops += 1;
            resp = (self.resend)(next.clone())
                .await
                .map_err(|e| {
                    redirect::connect_error(status, location.as_deref().unwrap_or_default(), e)
                })?
                .await
                .map_err(hyper_err)?;
            url = next;
        }
    }
}

/// The carrier of a request under way: a bidirectional one reads the
/// response body and writes the request body; an uplink writes the request
/// body, its response's end (or failure) ending the carrier; a downlink
/// reads the response body.
fn carrier<F>(timeout: Duration, sent: Sent<F>, follow: Option<Follow>) -> PipeIo
where
    F: Future<Output = Result<Response<Incoming>, hyper::Error>> + Send + 'static,
{
    if let (Some(_), Some((_, abort))) = (&follow, &sent.body) {
        abort.keep_replay();
    }
    let abort = sent.body.as_ref().map(|(_, a)| a.clone());
    let (mut reader, head) = ResponseReader::new(timeout, sent.resp, abort, follow);
    let mut pipe = match (sent.head.direction, sent.body) {
        (PipeDirection::In, _) | (_, None) => {
            PipeIo::reader(reader).with_carrier(CarrierKind::Split)
        }
        (PipeDirection::Bidi, Some((writer, abort))) => PipeIo::from_chunk_halves(reader, writer)
            .with_abort(move || abort.run())
            .with_carrier(CarrierKind::Streaming),
        (PipeDirection::Out, Some((writer, abort))) => {
            let mut io = PipeIo::chunk_writer(writer);
            let worker = io.worker_guard();
            let ended = abort.clone();
            let response = Reading::spawn(async move {
                let _worker = worker;
                match tokio::io::copy(&mut reader, &mut tokio::io::sink()).await {
                    Ok(_) => ended.run(),
                    Err(e) => ended.fail(e.into()),
                }
            });
            io.with_drain(response.finish(), timeout)
                .with_abort(move || abort.run())
                .with_carrier(CarrierKind::Split)
        }
    };
    let worker = pipe.worker_guard();
    tokio::spawn(async move {
        let _worker = worker;
        head.await;
    });
    pipe
}

/// The response body of a carrier as its inbound half. The server answers
/// once the carrier is accepted, so the response is awaited in a task of
/// its own, within the establishing limit, and the reads wait for it: a
/// response that fails, is not 200, or does not arrive in time is a read
/// error.
pub(crate) struct ResponseReader {
    state: ReaderState,
}

enum ReaderState {
    Waiting(
        tokio::sync::oneshot::Receiver<Result<Response<Incoming>, CarrierError>>,
        InputCheck,
    ),
    Body(BodyReader<Incoming>),
    Failed(CarrierError),
}

impl ResponseReader {
    /// With `request`, the request body of the same exchange learns the
    /// outcome: its writes fail as the response did
    /// ([`body::Abort::await_response`]). With `follow`, redirects are
    /// followed within this request.
    fn new<F>(
        timeout: Duration,
        resp: F,
        request: Option<body::Abort>,
        follow: Option<Follow>,
    ) -> (Self, impl Future<Output = ()> + Send)
    where
        F: Future<Output = Result<Response<Incoming>, hyper::Error>> + Send + 'static,
    {
        if let Some(a) = &request {
            a.await_response();
        }
        let (mut tx, rx) = tokio::sync::oneshot::channel();
        let head = async move {
            let response = within(timeout, async {
                let resp = resp.await.map_err(hyper_err)?;
                match &follow {
                    Some(f) => f.run(resp).await,
                    None => Ok(resp),
                }
            });
            let Some(response) = zmux::__private::while_open(tx.closed(), response).await else {
                return;
            };
            let r = response.and_then(answered).map_err(CarrierError::from);
            match (&r, request) {
                (Ok(_), Some(a)) => a.answered(),
                (Err(e), Some(a)) => a.fail(e.clone()),
                (_, None) => {}
            }
            let _ = tx.send(r);
        };
        let (head, check) = input::connection(head);
        (
            Self {
                state: ReaderState::Waiting(rx, check),
            },
            head,
        )
    }
}

/// The `Location` of a redirect, as text.
fn location(resp: &Response<Incoming>) -> Option<String> {
    resp.headers()
        .get(http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// `resp` if its status is 200; a redirect, which [`Follow`] did not
/// take, is a [`RedirectError`].
fn answered(resp: Response<Incoming>) -> io::Result<Response<Incoming>> {
    let status = resp.status().as_u16();
    if resp.status() == StatusCode::OK {
        Ok(resp)
    } else if redirect::is_redirect(status) {
        let location = location(&resp).unwrap_or_default();
        Err(RedirectError::new(status, location, "not followed over this connection").into())
    } else {
        Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("the server answered {}", resp.status()),
        ))
    }
}

impl AsyncRead for ResponseReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match &mut self.state {
                ReaderState::Body(b) => return Pin::new(b).poll_read(cx, buf),
                ReaderState::Failed(e) => return Poll::Ready(Err(e.clone().into())),
                ReaderState::Waiting(rx, check) => {
                    let head = InputCheck::poll(Some(check), || Pin::new(&mut *rx).poll(cx));
                    self.state = match std::task::ready!(head) {
                        Ok(Ok(resp)) => {
                            let (head, body) = resp.into_parts();
                            ReaderState::Body(BodyReader::new(body, &head.extensions))
                        }
                        Ok(Err(e)) => ReaderState::Failed(e),
                        Err(_) => ReaderState::Failed(
                            io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "the exchange ended without a response",
                            )
                            .into(),
                        ),
                    };
                }
            }
        }
    }
}

/// A fresh pairing token as its header value: 16 random bytes in
/// base64url without padding.
fn pairing_token() -> io::Result<String> {
    let mut token = [0u8; zmux::adapter::PAIRING_TOKEN_LEN];
    zmux::__private::seal::fill_random(&mut token).map_err(io::Error::other)?;
    let mut out = [0u8; 24];
    let n = zmux::__private::oob::encode(&token, &mut out)
        .map_err(|_| io::Error::other("pairing token encoding"))?;
    Ok(String::from_utf8_lossy(&out[..n]).into_owned())
}

/// The two heads of a split bootstrap, with one pairing token.
fn split_heads() -> io::Result<(Head, Head)> {
    let pair = Some(pairing_token()?);
    Ok((
        Head {
            direction: PipeDirection::Out,
            pair: pair.clone(),
        },
        Head {
            direction: PipeDirection::In,
            pair,
        },
    ))
}

// ---- HTTP/1.1 ------------------------------------------------------------------------

/// A bidirectional carrier over a new HTTP/1.1 connection to `addr`
/// (`host:port`, also the `Host` header): one request, its request and
/// response bodies streamed at the same time ([`dial_http1_over`] on a TCP
/// connection).
///
/// # Errors
///
/// The TCP connect's error, and those of [`dial_http1_carrier_over`].
pub async fn dial_http1(addr: &str, options: &Options) -> io::Result<PipeIo> {
    let a: Arc<str> = addr.into();
    let setup = options.socket_setup.clone();
    Http1Dial::new(plain(a, setup, options.https), addr, options)
        .open(Head::of(&DialRequest::bidi()), options)
        .await
}

/// Connects over TCP to `addr`, whose requests `https` says to be of a
/// secure origin; what a redirect upgrades to TLS it cannot connect to.
pub(crate) fn plain(
    addr: Arc<str>,
    setup: Option<zmux::TcpSetup>,
    https: bool,
) -> impl Fn(Origin) -> BoxFuture<io::Result<(TcpStream, CarrierInfo)>> + Send + Sync + 'static {
    move |origin| {
        if origin.secure && !https {
            return Box::pin(std::future::ready(Err(io::ErrorKind::Unsupported.into())));
        }
        Box::pin(tcp(addr.clone(), setup.clone()))
    }
}

/// A TCP connection to `addr` (`host:port`), with its metadata.
async fn tcp(
    addr: Arc<str>,
    setup: Option<zmux::TcpSetup>,
) -> io::Result<(TcpStream, CarrierInfo)> {
    let tcp = zmux::__private::connect_tcp(&*addr, setup.as_ref()).await?;
    let _ = tcp.set_nodelay(true);
    let mut info = CarrierInfo::new();
    if let Ok(peer) = tcp.peer_addr() {
        info = info.with_source(peer).with_peer(peer);
    }
    Ok((tcp, info))
}

/// A bidirectional carrier over an established connection, any byte
/// stream such as a TLS stream whose ALPN chose `http/1.1`: one HTTP/1.1
/// request with `authority` as its `Host` header ([`dial_http1_carrier_over`]
/// with [`DialRequest::bidi`]), `info` the connection's metadata as there.
///
/// ```no_run
/// # async fn example(tls: tokio_rustls::TlsConnector) -> std::io::Result<()> {
/// let tcp = tokio::net::TcpStream::connect("example.com:443").await?;
/// let name = tokio_rustls::rustls::pki_types::ServerName::try_from("example.com")
///     .map_err(std::io::Error::other)?;
/// // `client` keeps the server name in the carrier's metadata.
/// let conn = zmux_rustls::TlsConnection::client(tls.connect(name, tcp).await?, "example.com");
/// let options = zmux_http::Options::default().with_https(true);
/// let info = conn.info();
/// let pipe = zmux_http::dial_http1_over(conn, "example.com", &options, &info).await?;
/// # drop(pipe);
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// As [`dial_http1_carrier_over`].
pub async fn dial_http1_over<IO>(
    io: IO,
    authority: &str,
    options: &Options,
    info: &CarrierInfo,
) -> io::Result<PipeIo>
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    dial_http1_carrier_over(io, authority, options, &DialRequest::bidi(), info).await
}

/// A carrier of `request`'s direction over an established HTTP/1.1
/// connection, one request on it with `authority` as its `Host` header: a
/// bidirectional `POST`, an uplink `POST` (the local endpoint only writes;
/// the response's end ends the carrier), or a downlink `GET` (it only
/// reads). It returns
/// once the request is under way, before the response: the server answers
/// once the carrier is accepted, and the carrier's reads wait for the
/// response, which must arrive within [`Options::timeout`] (a read error
/// otherwise, and for a status other than 200, with a [`RedirectError`]
/// for a redirect, which is not followed). The connection's HTTP
/// handshake is bounded by the same limit.
///
/// `info` is the connection's metadata, which [`Options::credential`] is
/// given: [`zmux_rustls::TlsConnection::info`],
/// [`CarrierInfo::with_encrypted`] over another TLS stack (for bearer
/// tickets), or [`CarrierInfo::with_prefix_binding`] with the exporter of
/// its completed TLS 1.3 handshake (for bound tickets).
///
/// # Errors
///
/// `TimedOut` when the HTTP handshake exceeds [`Options::timeout`], `Other`
/// for an HTTP failure, and the carrier credential's error when its
/// prefix or header cannot be made. The response is checked by the
/// carrier's reads.
pub async fn dial_http1_carrier_over<IO>(
    io: IO,
    authority: &str,
    options: &Options,
    request: &DialRequest,
    info: &CarrierInfo,
) -> io::Result<PipeIo>
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    send_http1(
        (io, info),
        authority,
        &options.for_request(request),
        Head::of(request),
        None,
    )
    .await
}

async fn send_http1<IO>(
    (io, info): (IO, &CarrierInfo),
    authority: &str,
    options: &Options,
    head: Head,
    redial: Option<Redial>,
) -> io::Result<PipeIo>
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    // A bidirectional request to an https origin declares the TLS
    // connection it goes out on.
    let slot = (options.https && head.direction == PipeDirection::Bidi)
        .then(|| BindingSlot::new(TlsBinding::of(&io)));
    let origin = options.origin(authority);
    let (resp, body) =
        http1_request((io, info), &origin, options, &options.path, &head, None).await?;
    let follow = redial.map(|redial| {
        let abort = body.as_ref().map(|(_, a)| a.clone());
        let (o, h) = (options.clone(), head.clone());
        let slot = slot.clone();
        let resend: Resend = Arc::new(move |url| {
            let (redial, o, h, abort, slot) = (
                redial.clone(),
                o.clone(),
                h.clone(),
                abort.clone(),
                slot.clone(),
            );
            Box::pin(async move {
                let origin = Origin::of(&url).ok_or(io::ErrorKind::InvalidInput)?;
                let conn = redial(origin.clone()).await?;
                if let Some(slot) = &slot {
                    slot.set(conn.binding);
                }
                let on = (conn.io, &conn.info);
                let path = path_of(&url);
                let (resp, _) = http1_request(on, &origin, &o, path, &h, abort.as_ref()).await?;
                Ok(resp)
            })
        });
        Follow::new(options, authority, &head, body.as_ref(), false, resend)
    });
    let io = carrier(options.timeout, Sent { head, body, resp }, follow);
    Ok(match &slot {
        Some(slot) => slot.apply(io),
        None => io,
    })
}

/// One carrier request on a new HTTP/1.1 connection over `io`, a byte
/// stream with metadata `info`, closed once the request is done.
async fn http1_request<IO>(
    (io, info): (IO, &CarrierInfo),
    origin: &Origin,
    options: &Options,
    path: &str,
    head: &Head,
    repeat: Option<&body::Abort>,
) -> io::Result<(ResponseFuture, Option<BodyFeed>)>
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut sender, conn) = within(options.timeout, async {
        http1::handshake::<_, PipeBody>(TokioIo::new(zmux_rustls::Input(io)))
            .await
            .map_err(hyper_err)
    })
    .await?;
    let (driver, check) = input::connection(conn);
    tokio::spawn(driver);
    let (req, body) =
        options.carrier_request(origin, path, Version::HTTP_11, head, repeat, info)?;
    let resp = sender.send_request(req);
    // One request per connection: it closes once this one is done.
    drop(sender);
    Ok((checked_response(resp, Some(check)), body))
}

/// A split bootstrap over two HTTP/1.1 connections that `connect` makes (given
/// the [`Origin`] to connect to, as in [`candidate`]), each
/// with its metadata as [`dial_http1_carrier_over`] takes them (one pipe from
/// two one-way carriers): an uplink `POST` and a downlink `GET` with one
/// fresh pairing token in `Zmux-Pipe-Pair`, combined into pipe pair 0
/// ([`PipeIo::split_bootstrap`]). The pairing token is a bearer secret until
/// the session is established: the connections must be confidential to the
/// server or to an intermediary the deployment entrusts with the carriers'
/// contents (TLS).
///
/// # Errors
///
/// `Other` when the pairing token cannot be drawn, an error of
/// `connect`, and those of [`dial_http1_carrier_over`] for either
/// request.
pub async fn dial_http1_split_with<C, F, IO>(
    connect: C,
    authority: &str,
    options: &Options,
) -> io::Result<PipeIo>
where
    C: Fn(Origin) -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<(IO, CarrierInfo)>> + Send + 'static,
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    split_http1(Arc::new(connect), authority, options).await
}

struct SplitPair {
    up: PipeIo,
    down: PipeIo,
}

impl SplitPair {
    async fn open<F>(mut open: impl FnMut(Head) -> F) -> io::Result<Self>
    where
        F: Future<Output = io::Result<PipeIo>>,
    {
        let (up, down) = split_heads()?;
        let (up, down) = tokio::try_join!(open(up), open(down))?;
        Ok(Self { up, down })
    }

    fn bootstrap(self) -> PipeIo {
        PipeIo::split_bootstrap(self.up, self.down).with_carrier(CarrierKind::Split)
    }

    fn join_carrier(self) -> PipeIo {
        PipeIo::paired_join(self.up, self.down).with_carrier(CarrierKind::Split)
    }
}

struct Http1Dial<C> {
    connect: Arc<C>,
    again: Redial,
    authority: Arc<str>,
    options: Options,
}

impl<C, F, IO> Http1Dial<C>
where
    C: Fn(Origin) -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<(IO, CarrierInfo)>> + Send + 'static,
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    fn new(connect: C, authority: &str, options: &Options) -> Arc<Self> {
        let connect = Arc::new(connect);
        Arc::new(Self {
            again: redial(connect.clone()),
            connect,
            authority: authority.into(),
            options: options.clone(),
        })
    }

    async fn open(&self, head: Head, options: &Options) -> io::Result<PipeIo> {
        open_http1(&self.connect, &self.again, &self.authority, options, head).await
    }
}

async fn open_http1<C, F, IO>(
    connect: &Arc<C>,
    again: &Redial,
    authority: &str,
    options: &Options,
    head: Head,
) -> io::Result<PipeIo>
where
    C: Fn(Origin) -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<(IO, CarrierInfo)>> + Send + 'static,
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (io, info) = connect(options.origin(authority)).await?;
    send_http1((io, &info), authority, options, head, Some(again.clone())).await
}

async fn split_http1<C, F, IO>(
    connect: Arc<C>,
    authority: &str,
    options: &Options,
) -> io::Result<PipeIo>
where
    C: Fn(Origin) -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<(IO, CarrierInfo)>> + Send + 'static,
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let again = redial(connect.clone());
    SplitPair::open(|head| open_http1(&connect, &again, authority, options, head))
        .await
        .map(SplitPair::bootstrap)
}

/// [`dial_http1_split_with`] over plain TCP connections to `addr`.
///
/// # Errors
///
/// The TCP connects' errors, and those of [`dial_http1_split_with`].
pub async fn dial_http1_split(addr: &str, options: &Options) -> io::Result<PipeIo> {
    let a: Arc<str> = addr.into();
    let setup = options.socket_setup.clone();
    dial_http1_split_with(plain(a, setup, options.https), addr, options).await
}

/// A [`Dial`] for the session's helpers (pools, rejoins, joins of
/// split carriers): every carrier on a new HTTP/1.1 connection
/// that `connect` makes, with that connection's metadata, in the direction
/// each [`DialRequest`] asks for ([`dial_http1_carrier_over`]).
pub fn http1_dial<C, F, IO>(connect: C, authority: &str, options: &Options) -> Dial
where
    C: Fn(Origin) -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<(IO, CarrierInfo)>> + Send + 'static,
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let dial = Http1Dial::new(connect, authority, options);
    Dial::new(move |request: DialRequest| {
        let dial = dial.clone();
        async move {
            dial.open(Head::of(&request), &dial.options.for_request(&request))
                .await
        }
    })
}

// ---- HTTP/2 --------------------------------------------------------------------------

/// An HTTP/2 client connection whose requests carry pipes: every pipe it
/// opens reports the connection as its carrier connection, and a
/// bidirectional one opens lanes as further requests when
/// [`Options::lanes`] is on. Cheap to clone; the connection stays open
/// while a clone or one of its requests is alive.
#[derive(Clone)]
pub struct Http2Connection {
    inner: Arc<H2Inner>,
}

struct H2Inner {
    id: CarrierConnId,
    input: Option<InputCheck>,
    sender: http2::SendRequest<PipeBody>,
    authority: String,
    options: Options,
    info: CarrierInfo,
    /// The TLS connection beneath, for bidirectional requests to an https
    /// origin.
    binding: Option<TlsBinding>,
}

impl std::fmt::Debug for Http2Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http2Connection")
            .field("authority", &self.inner.authority)
            .finish_non_exhaustive()
    }
}

impl Http2Connection {
    /// An HTTP/2 connection (prior knowledge, no TLS) to `addr`
    /// (`host:port`, also the `:authority`).
    ///
    /// # Errors
    ///
    /// The TCP connect's error, and those of [`Http2Connection::handshake`].
    pub async fn dial(addr: &str, options: Options) -> io::Result<Self> {
        let (io, info) = tcp(addr.into(), options.socket_setup.clone()).await?;
        Self::handshake(io, addr, options, &info).await
    }

    /// HTTP/2 on an established connection, any byte stream such as a TLS
    /// stream whose ALPN chose `h2`, with `authority` as the
    /// `:authority` of its requests and `info` as its metadata, given to
    /// the credential of every request (see [`dial_http1_carrier_over`]).
    ///
    /// ```no_run
    /// # async fn example(tls: tokio_rustls::TlsConnector) -> Result<(), Box<dyn std::error::Error>> {
    /// let tcp = tokio::net::TcpStream::connect("example.com:443").await?;
    /// let name = tokio_rustls::rustls::pki_types::ServerName::try_from("example.com")?;
    /// // `client` keeps the server name in the carrier's metadata.
    /// let conn = zmux_rustls::TlsConnection::client(tls.connect(name, tcp).await?, "example.com");
    /// let options = zmux_http::Options::default().with_https(true);
    /// let info = conn.info();
    /// let h2 = zmux_http::Http2Connection::handshake(conn, "example.com", options, &info).await?;
    /// let pipe = h2.open_pipe(&zmux::DialRequest::bidi()).await?;
    /// let session = zmux::Session::start(pipe, zmux::Role::Client, zmux::Config::default()).await?;
    /// # drop(session);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// `TimedOut` when the HTTP/2 handshake exceeds [`Options::timeout`],
    /// `Other` when it fails.
    pub async fn handshake<IO>(
        io: IO,
        authority: &str,
        options: Options,
        info: &CarrierInfo,
    ) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let binding = TlsBinding::of(&io).filter(|_| options.https);
        let exec = input::Executor::default();
        let id = CarrierConnId::multiplexed();
        let io = input::Transport(zmux_rustls::Input(io), id.clone());
        let (sender, conn) = within(options.timeout, async {
            http2::handshake::<_, _, PipeBody>(exec.clone(), TokioIo::new(io))
                .await
                .map_err(hyper_err)
        })
        .await?;
        let control = id.clone();
        tokio::spawn(async move {
            if let Err(error) = conn.await {
                control.connection_failed(hyper_err(error));
            }
        });
        Ok(Self {
            inner: Arc::new(H2Inner {
                id,
                input: exec.input(),
                sender,
                authority: authority.to_owned(),
                options,
                info: info.clone(),
                binding,
            }),
        })
    }

    /// The connection's identity, as its pipes report it.
    #[must_use]
    pub fn conn_id(&self) -> CarrierConnId {
        self.inner.id.clone()
    }

    /// A carrier of `request`'s direction on a new request of the
    /// connection (see [`dial_http1_carrier_over`]), returned once the
    /// request is under way; its reads wait for the response, which must
    /// arrive within [`Options::timeout`]. A bidirectional one opens lanes
    /// with [`Options::lanes`].
    ///
    /// # Errors
    ///
    /// `TimedOut` when the connection cannot take the request within
    /// [`Options::timeout`], `Other` for an HTTP failure, and the carrier
    /// credential's error when its prefix or header cannot be made.
    pub async fn open_pipe(&self, request: &DialRequest) -> io::Result<PipeIo> {
        if request.split && request.direction != PipeDirection::Bidi {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "split requires both halves",
            ));
        }
        let options = self.inner.options.for_request(request);
        if request.split {
            self.open_split_at(&options).await.map(SplitPair::bootstrap)
        } else {
            self.open_at(Head::of(request), &options).await
        }
    }

    /// A split bootstrap on two new requests of the connection, an uplink
    /// `POST` and a downlink `GET` with one fresh pairing token (see
    /// [`dial_http1_split_with`]).
    ///
    /// # Errors
    ///
    /// `Other` when the pairing token cannot be drawn, and those of
    /// [`Http2Connection::open_pipe`] for either request.
    pub async fn open_split(&self) -> io::Result<PipeIo> {
        self.open_split_at(&self.inner.options)
            .await
            .map(SplitPair::bootstrap)
    }

    async fn open_split_at(&self, options: &Options) -> io::Result<SplitPair> {
        SplitPair::open(|head| self.open_at(head, options)).await
    }

    /// A carrier request at `options`' path; its redirects are followed on
    /// further requests of the connection.
    async fn open_at(&self, head: Head, options: &Options) -> io::Result<PipeIo> {
        let (resp, body) = within(
            options.timeout,
            self.inner.send(options, &head, &options.path, None),
        )
        .await?;
        let abort = body.as_ref().map(|(_, a)| a.clone());
        let (inner, h) = (self.inner.clone(), head.clone());
        let retry = Arc::new(options.clone());
        let resend: Resend = Arc::new(move |url| {
            let options = retry.clone();
            let (inner, h, abort) = (inner.clone(), h.clone(), abort.clone());
            Box::pin(async move {
                let (resp, _) = inner
                    .send(&options, &h, path_of(&url), abort.as_ref())
                    .await?;
                Ok(resp)
            })
        });
        let authority = &self.inner.authority;
        let follow = Follow::new(options, authority, &head, body.as_ref(), true, resend);
        let bidi = head.direction == PipeDirection::Bidi;
        let io = carrier(options.timeout, Sent { head, body, resp }, Some(follow));
        let io = match io.carrier() {
            Some(kind) => io.with_carrier_transport(kind, self.conn_id()),
            None => io,
        };
        let mut io = io;
        if bidi && options.lanes {
            let inner = self.inner.clone();
            let options = Arc::new(options.clone());
            io = io.with_lane_opener(move || {
                let inner = inner.clone();
                let options = options.clone();
                async move { inner.open_lane(&options).await }
            });
        }
        Ok(match &self.inner.binding {
            Some(b) if bidi => b.apply(io),
            _ => io,
        })
    }

    /// A [`Dial`] for the session's helpers: every carrier on a new
    /// request of this connection ([`Http2Connection::open_pipe`]).
    #[must_use]
    pub fn opener(&self) -> Dial {
        let conn = self.clone();
        Dial::new(move |request: DialRequest| {
            let conn = conn.clone();
            async move { conn.open_pipe(&request).await }
        })
    }
}

type ResponseFuture =
    Pin<Box<dyn Future<Output = Result<Response<Incoming>, hyper::Error>> + Send>>;

fn checked_response(
    response: impl Future<Output = Result<Response<Incoming>, hyper::Error>> + Send + 'static,
    check: Option<InputCheck>,
) -> ResponseFuture {
    Box::pin(async move {
        let mut response = std::pin::pin!(response);
        let mut response = std::future::poll_fn(|cx| {
            InputCheck::poll(check.as_ref(), || response.as_mut().poll(cx))
        })
        .await?;
        if let Some(check) = check {
            response.extensions_mut().insert(check);
        }
        Ok(response)
    })
}

impl H2Inner {
    /// Sends the request of `head` once the connection can take one; the
    /// future resolves to its response head.
    async fn send(
        &self,
        options: &Options,
        head: &Head,
        path: &str,
        repeat: Option<&body::Abort>,
    ) -> io::Result<(ResponseFuture, Option<BodyFeed>)> {
        let mut sender = self.sender.clone();
        sender.ready().await.map_err(hyper_err)?;
        let (req, body) = options.carrier_request(
            &options.origin(&self.authority),
            path,
            Version::HTTP_2,
            head,
            repeat,
            &self.info,
        )?;
        Ok((
            checked_response(sender.send_request(req), self.input.clone()),
            body,
        ))
    }

    /// A lane: a further request whose body is the lane, returned once the
    /// request is under way. Its response, the unused reverse half, is read
    /// to its end meanwhile; one that fails, is not 200 or does not arrive
    /// within [`Options::timeout`] fails the lane's writes.
    async fn open_lane(self: Arc<Self>, options: &Options) -> io::Result<zmux::adapter::Lane> {
        let head = Head {
            direction: PipeDirection::Bidi,
            pair: None,
        };
        let (resp, body) = within(
            self.options.timeout,
            self.send(options, &head, &options.path, None),
        )
        .await?;
        let Some((writer, abort)) = body else {
            return Err(io::Error::other("a lane request without a body"));
        };
        let mut lane = zmux::adapter::Lane::from_chunks(writer);
        let worker = lane.worker_guard();
        let timeout = self.options.timeout;
        let response = Reading::spawn(async move {
            let _worker = worker;
            let head = within(timeout, async { answered(resp.await.map_err(hyper_err)?) }).await;
            if let Ok(head) = head {
                let (head, body) = head.into_parts();
                let mut reader = BodyReader::new(body, &head.extensions);
                if tokio::io::copy(&mut reader, &mut tokio::io::sink())
                    .await
                    .is_ok()
                {
                    return;
                }
            }
            abort.run();
        });
        Ok(lane.with_drain(response.finish(), timeout))
    }
}

/// The reading of a response whose body carries no pipe bytes, read to its
/// end in a task of its own: stopped when this is dropped.
struct Reading(tokio::task::JoinHandle<()>);

impl Reading {
    fn spawn(f: impl Future<Output = ()> + Send + 'static) -> Self {
        Self(tokio::spawn(f))
    }

    /// Waits for the end of the reading (still stopped if dropped first).
    async fn finish(mut self) {
        let _ = (&mut self.0).await;
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// ---- candidates of carrier modes ---------------------------------------------------

/// Keeps the configured URL as the candidate identity.
fn targeted_candidate<F>(
    kind: CarrierKind,
    target: Arc<HttpTarget>,
    open: impl Fn(zmux::OpenRequest) -> F + Send + Sync + 'static,
) -> Candidate
where
    F: Future<Output = io::Result<PipeIo>> + Send + 'static,
{
    Candidate::new(kind.name(), kind, zmux::CarrierOpener::single(open)).with_target(target)
}

/// A [`Candidate`] of [`CarrierKind::Streaming`]: a bidirectional
/// `POST` over a new HTTP/1.1 connection that `connect` makes, with that
/// connection's metadata, as [`dial_http1_over`] takes them: the credential
/// is given the metadata of the connection it goes out on, a redirect's new
/// one among them. It passes intermediaries that forward both bodies at once.
///
/// `connect` is given the [`Origin`] to connect to: that of the configured
/// URL, or the `https` one of the same host after a redirect to it. One that
/// makes no TLS connections fails an unexpected secure origin with
/// [`io::ErrorKind::Unsupported`]. A carrier is declared secure
/// ([`Options::https`]) only when it started at an `https` URL.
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
/// let options = zmux_http::Options::default().with_https(true);
/// let candidate = zmux_http::candidate(connect, "example.com", &options);
/// # drop(candidate);
/// # }
/// ```
pub fn candidate<C, F, IO>(connect: C, authority: &str, options: &Options) -> Candidate
where
    C: Fn(Origin) -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<(IO, CarrierInfo)>> + Send + 'static,
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let dial = Http1Dial::new(connect, authority, options);
    let target = Arc::new(HttpTarget::new(options.url(authority, &options.path)));
    targeted_candidate(CarrierKind::Streaming, target, move |request| {
        let dial = dial.clone();
        async move {
            let options = dial.options.for_request(&DialRequest::from(&request));
            dial.open(Head::of(&DialRequest::bidi()), &options).await
        }
    })
}

/// A [`Candidate`] of [`CarrierKind::Split`]: a split bootstrap over
/// HTTP/1.1 connections that `connect` makes, each with its metadata
/// ([`dial_http1_split_with`]);
/// as a further pipe of a session it joins across a paired `POST` and `GET`
/// ([`candidate_split`]). Its
/// carriers must be confidential to the server or to a trusted
/// TLS-terminating intermediary.
pub fn candidate_split<C, F, IO>(connect: C, authority: &str, options: &Options) -> Candidate
where
    C: Fn(Origin) -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<(IO, CarrierInfo)>> + Send + 'static,
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let dial = Http1Dial::new(connect, authority, options);

    let target = Arc::new(HttpTarget::new(options.url(authority, &options.path)));
    targeted_candidate(CarrierKind::Split, target, move |request| {
        let dial = dial.clone();
        async move {
            let options = dial.options.for_request(&DialRequest::from(&request));
            SplitPair::open(|head| dial.open(head, &options))
                .await
                .map(|pair| match request.stage {
                    zmux::OpenStage::Bootstrap => pair.bootstrap(),
                    zmux::OpenStage::Join => pair.join_carrier(),
                })
        }
    })
}

/// A [`Candidate`] of [`CarrierKind::Exchange`]: an exchange carrier
/// whose requests go over HTTP/1.1 connections that `connect` makes, each
/// with its metadata ([`crate::dial_exchange_with`]). It passes intermediaries that buffer
/// whole bodies; it authenticates with the exchange's PSK, and
/// [`Options::credential`] is not presented on it.
pub fn candidate_exchange<C, F, IO>(
    connect: C,
    authority: &str,
    options: &crate::ExchangeOptions,
) -> Candidate
where
    C: Fn(Origin) -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<(IO, CarrierInfo)>> + Send + 'static,
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let endpoint = crate::ExchangeEndpoint::new(connect, authority);
    let options = options.clone();
    Candidate::new(
        CarrierKind::Exchange.name(),
        CarrierKind::Exchange,
        zmux::CarrierOpener::single(move |_request| {
            let r = crate::dial_exchange_split(endpoint.clone(), endpoint.clone(), &options);
            async move { r }
        }),
    )
}

impl Http2Connection {
    /// A [`Candidate`] of [`CarrierKind::Streaming`] on new requests
    /// of this connection ([`Http2Connection::open_pipe`]).
    #[must_use]
    pub fn candidate(&self) -> Candidate {
        let conn = self.clone();
        targeted_candidate(CarrierKind::Streaming, self.target(), move |request| {
            let conn = conn.clone();
            async move {
                let options = conn.inner.options.for_request(&DialRequest::from(&request));
                let head = Head::of(&DialRequest::bidi());
                conn.open_at(head, &options).await
            }
        })
    }

    /// A target at the URL of the connection's carriers.
    fn target(&self) -> Arc<HttpTarget> {
        let o = &self.inner.options;
        Arc::new(HttpTarget::new(o.url(&self.inner.authority, &o.path)))
    }

    /// A [`Candidate`] of [`CarrierKind::Split`] on new requests of
    /// this connection ([`Http2Connection::open_split`]; see
    /// [`candidate_split`]).
    #[must_use]
    pub fn candidate_split(&self) -> Candidate {
        let conn = self.clone();

        let target = self.target();
        targeted_candidate(CarrierKind::Split, target.clone(), move |request| {
            let conn = conn.clone();
            async move {
                let options = conn.inner.options.for_request(&DialRequest::from(&request));
                conn.open_split_at(&options)
                    .await
                    .map(|pair| match request.stage {
                        zmux::OpenStage::Bootstrap => pair.bootstrap(),
                        zmux::OpenStage::Join => pair.join_carrier(),
                    })
            }
        })
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn split_failure_cancels_the_other_open() {
    for blocked in [PipeDirection::Out, PipeDirection::In] {
        let guard = Arc::new(());
        let mut started = 0;
        let mut open = Box::pin(SplitPair::open(|head| {
            started += 1;
            let guard = guard.clone();
            async move {
                if head.direction == blocked {
                    std::future::pending::<()>().await;
                }
                drop(guard);
                Err(io::ErrorKind::ConnectionRefused.into())
            }
        }));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(open.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
        drop(open);
        assert_eq!(started, 2);
        assert_eq!(Arc::strong_count(&guard), 1);
    }
}
