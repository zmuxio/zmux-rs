//! A TLS connection that another layer (an HTTP server or client, a
//! WebSocket) owns while the carriers on it read its exporter.

use std::any::Any;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsStream;
use tokio_rustls::rustls::{CommonState, ConnectionCommon, ProtocolVersion, SideData};
use zmux::{CarrierInfo, PipeIo, TlsState};

/// Whether the carriers on a rustls connection meet the Bound contract
/// ([`PipeIo::with_carrier_secure`]): its handshake is complete and it
/// negotiated TLS 1.3. Every carrier this crate and the HTTP and WebSocket
/// adapters declare secure over TLS passes it.
#[must_use]
pub fn is_bound(conn: &CommonState) -> bool {
    !conn.is_handshaking() && conn.protocol_version() == Some(ProtocolVersion::TLSv1_3)
}

/// A tokio-rustls stream, client or server, as the shared connection holds it.
pub(super) trait Stream: AsyncRead + AsyncWrite + Send + Unpin {
    fn poll_input(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>>;
    fn common(&self) -> &CommonState;
    fn tcp(&self) -> Option<&tokio::net::TcpStream>;
    fn export(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> bool;
}

impl<IO: AsyncRead + AsyncWrite + Send + Unpin + 'static> Stream for TlsStream<IO> {
    fn poll_input(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            let polled = Pin::new(&mut *self).poll_read(cx, buf);
            if polled.is_ready() || self.common().is_handshaking() {
                return polled;
            }
            // Feed ciphertext to the same rustls connection. A partial
            // record stays in its decoder until a future read.
            match self {
                TlsStream::Server(stream) => {
                    let (io, conn) = stream.get_mut();
                    std::task::ready!(feed_tcp(io, conn))?;
                }
                TlsStream::Client(stream) => {
                    let (io, conn) = stream.get_mut();
                    std::task::ready!(feed_tcp(io, conn))?;
                }
            }
        }
    }

    fn common(&self) -> &CommonState {
        self.get_ref().1
    }

    fn tcp(&self) -> Option<&tokio::net::TcpStream> {
        (self.get_ref().0 as &dyn Any).downcast_ref()
    }

    fn export(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> bool {
        if self.common().is_handshaking() {
            return false;
        }
        match self {
            TlsStream::Client(s) => s
                .get_ref()
                .1
                .export_keying_material(out, label, Some(context)),
            TlsStream::Server(s) => s
                .get_ref()
                .1
                .export_keying_material(out, label, Some(context)),
        }
        .is_ok()
    }
}

fn feed_tcp<Data: SideData>(
    io: &dyn Any,
    conn: &mut ConnectionCommon<Data>,
) -> Poll<io::Result<()>> {
    let Some(mut input) = io
        .downcast_ref::<tokio::net::TcpStream>()
        .and_then(zmux::__private::timer_input)
    else {
        return Poll::Pending;
    };
    match conn.read_tls(&mut input) {
        Ok(0) => Poll::Pending,
        Ok(_) => {
            conn.process_new_packets()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Poll::Ready(Ok(()))
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
        Err(e) => Poll::Ready(Err(e)),
    }
}

/// `f` of the TCP connection that `io` is or has directly beneath its TLS.
fn with_tcp<R>(io: &dyn Any, f: impl FnOnce(&tokio::net::TcpStream) -> R) -> Option<R> {
    use tokio::net::TcpStream;
    if let Some(tls) = io.downcast_ref::<TlsConnection>() {
        return lock(&tls.stream).tcp().map(f);
    }
    io.downcast_ref::<TcpStream>()
        .or_else(|| {
            io.downcast_ref::<TlsStream<TcpStream>>()
                .map(|s| s.get_ref().0)
        })
        .or_else(|| {
            io.downcast_ref::<tokio_rustls::server::TlsStream<TcpStream>>()
                .map(|s| s.get_ref().0)
        })
        .or_else(|| {
            io.downcast_ref::<tokio_rustls::client::TlsStream<TcpStream>>()
                .map(|s| s.get_ref().0)
        })
        .map(f)
}

/// What a carrier takes from the connection beneath it, read before a layer
/// above (a WebSocket) consumes that connection: the TCP socket of a
/// `TcpStream`, or of a tokio-rustls stream or [`TlsConnection`] over one,
/// and the [`TlsBinding`] of a [`TlsConnection`]. Any other connection
/// gives neither.
#[derive(Debug)]
pub struct Underlay {
    socket: Option<crate::Socket>,
    binding: Option<TlsBinding>,
}

impl Underlay {
    /// What `io` gives its carrier.
    #[must_use]
    pub fn of(io: &dyn Any) -> Self {
        Self {
            socket: with_tcp(io, crate::tcp_socket).flatten(),
            binding: TlsBinding::of(io),
        }
    }

    /// `io` as a carrier on the connection: with its TCP socket
    /// ([`PipeIo::with_tcp_socket`]) and its binding ([`TlsBinding::apply`]).
    #[must_use]
    pub fn apply(&self, io: PipeIo) -> PipeIo {
        let io = crate::with_socket(io, self.socket.as_ref());
        match &self.binding {
            Some(binding) => binding.apply(io),
            None => io,
        }
    }
}

/// Observes failure of a shared TCP connection even while an upper
/// protocol applies read backpressure. A normal peer half-close is valid.
#[derive(Debug)]
pub struct TcpReset(tokio::net::TcpStream);

impl TcpReset {
    /// Observe plain TCP or TCP beneath a terminated TLS connection.
    /// There is one observation descriptor per connection, shared across requests.
    ///
    /// # Errors
    ///
    /// Returns the socket or reactor error if registering the observer fails.
    pub fn observe(io: &dyn Any) -> io::Result<Option<Self>> {
        with_tcp(io, Self::register).transpose()
    }

    fn register(tcp: &tokio::net::TcpStream) -> io::Result<Self> {
        #[cfg(unix)]
        let socket = std::os::fd::AsFd::as_fd(tcp).try_clone_to_owned()?.into();
        #[cfg(windows)]
        let socket = std::os::windows::io::AsSocket::as_socket(tcp)
            .try_clone_to_owned()?
            .into();
        let observer = tokio::net::TcpStream::from_std(socket)?;
        Ok(Self(observer))
    }

    /// Wait for a transport error without consuming DATA or clearing the socket error.
    ///
    /// On Windows, requires a Tokio runtime with the time driver enabled.
    pub async fn failed(&self) {
        self.wait_for_failure().await;
    }

    #[cfg(unix)]
    async fn wait_for_failure(&self) {
        let _ = self.0.ready(tokio::io::Interest::ERROR).await;
    }

    #[cfg(windows)]
    async fn wait_for_failure(&self) {
        use tokio::io::Interest;
        let interest = Interest::ERROR | Interest::WRITABLE;
        loop {
            match self.0.ready(interest).await {
                Ok(ready) if !ready.is_error() && !ready.is_write_closed() => {}
                _ => return,
            }
            // Mio reports an established connection abort as write-closed on
            // Windows. Writable readiness also matches a healthy TCP socket,
            // so sample the cached readiness without spinning or doing I/O.
            // HTTP only waits here before handoff, within the setup deadline.
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }
}

type Shared = Mutex<Box<dyn Stream>>;

fn lock(m: &Shared) -> std::sync::MutexGuard<'_, Box<dyn Stream>> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A TLS connection this process terminates, as a byte stream for the layer
/// above it (an HTTP connection, a WebSocket), whose carriers declare
/// themselves through its [`TlsBinding`]. Reads and writes take a lock per
/// poll, shared with the exporter.
///
/// The HTTP adapter recognises it as the connection it serves or sends
/// requests on, and the WebSocket adapter's hyper upgrades find its
/// binding in a request's extensions.
pub struct TlsConnection {
    stream: Arc<Shared>,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
}

impl std::fmt::Debug for TlsConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsConnection")
            .field("alpn", &self.alpn)
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

impl TlsConnection {
    /// The connection of an established tokio-rustls stream, client or
    /// server; a client's [`TlsConnection::client`] also reports the server
    /// name it dialled.
    pub fn new<IO>(stream: impl Into<TlsStream<IO>>) -> Self
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let stream = stream.into();
        let server_name = match &stream {
            TlsStream::Server(s) => s.get_ref().1.server_name().map(str::to_owned),
            TlsStream::Client(_) => None,
        };
        Self::of(stream, server_name)
    }

    /// The connection of an established client stream to `server_name`.
    pub fn client<IO>(stream: tokio_rustls::client::TlsStream<IO>, server_name: &str) -> Self
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self::of(stream.into(), Some(server_name.to_owned()))
    }

    fn of<IO>(stream: TlsStream<IO>, server_name: Option<String>) -> Self
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Self {
            stream: Arc::new(Mutex::new(Box::new(stream))),
            alpn,
            server_name,
        }
    }

    /// The metadata for an admission or a credential: its binding's
    /// ([`TlsBinding::info`]).
    #[must_use]
    pub fn info(&self) -> CarrierInfo {
        self.binding().info()
    }

    /// The binding the connection's carriers declare.
    #[must_use]
    pub fn binding(&self) -> TlsBinding {
        TlsBinding {
            stream: Arc::downgrade(&self.stream),
            state: TlsState::new(self.alpn.clone(), self.server_name.clone()),
        }
    }
}

impl AsyncRead for TlsConnection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        lock(&self.stream).poll_input(cx, buf)
    }
}

impl AsyncWrite for TlsConnection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut **lock(&self.stream)).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut **lock(&self.stream)).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut **lock(&self.stream)).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut **lock(&self.stream)).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        lock(&self.stream).is_write_vectored()
    }
}

/// What the carriers on one [`TlsConnection`] declare: the TLS terminated
/// here and, while [`is_bound`] holds, the Bound contract with the
/// connection's exporter, the same for every carrier on it (the streams of
/// an HTTP/2 connection share it). It does not keep the connection: once
/// that is gone it is neither bound nor gives exporter values.
#[derive(Clone)]
pub struct TlsBinding {
    stream: Weak<Shared>,
    state: TlsState,
}

impl std::fmt::Debug for TlsBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsBinding")
            .field("bound", &self.is_bound())
            .finish_non_exhaustive()
    }
}

impl TlsBinding {
    /// The binding of `io` when it is a [`TlsConnection`]; `None` for any
    /// other connection.
    #[must_use]
    pub fn of(io: &dyn Any) -> Option<Self> {
        io.downcast_ref::<TlsConnection>()
            .map(TlsConnection::binding)
    }

    /// Whether the connection meets the Bound contract now ([`is_bound`]):
    /// false while it is still handshaking (early data) and once it is gone.
    #[must_use]
    pub fn is_bound(&self) -> bool {
        self.stream
            .upgrade()
            .is_some_and(|s| is_bound(lock(&s).common()))
    }

    /// TLS-Exporter(label, context, L) of the connection while it is bound
    /// ([`TlsBinding::is_bound`]); `false` otherwise.
    pub fn export(&self, label: &str, context: &[u8], out: &mut [u8]) -> bool {
        self.stream.upgrade().is_some_and(|s| {
            let s = lock(&s);
            is_bound(s.common()) && s.export(label.as_bytes(), context, out)
        })
    }

    /// The handshake's results once it is complete; `None` before, and once
    /// the connection is gone.
    #[must_use]
    pub fn terminated_tls(&self) -> Option<TlsState> {
        let s = self.stream.upgrade()?;
        let done = !lock(&s).common().is_handshaking();
        done.then(|| self.state.clone())
    }

    /// The connection's metadata for an admission or a credential, the one
    /// source of it: the negotiated ALPN identifier, the server name, and
    /// the exporter while the connection is bound ([`Self::export`]).
    #[must_use]
    pub fn info(&self) -> CarrierInfo {
        let binding = self.clone();
        tls_info(
            self.state.alpn.as_deref(),
            self.state.server_name.as_deref(),
            self.terminated_tls().is_some(),
            self.is_bound(),
            zmux::adapter::CarrierExporter::new(move |label, context, out| {
                binding.export(label, context, out)
            }),
        )
    }

    /// `io` as a carrier on the connection: with the TLS terminated here
    /// once the handshake is complete, and, when the connection is bound
    /// now, declared secure with its exporter ([`TlsBinding::export`]).
    #[must_use]
    pub fn apply(&self, io: PipeIo) -> PipeIo {
        let Some(state) = self.terminated_tls() else {
            return io;
        };
        let io = io.with_terminated_tls(move || Some(state.clone()));
        if !self.is_bound() {
            return io;
        }
        let binding = self.clone();
        io.with_carrier_secure()
            .with_exporter(move |label, context, out| binding.export(label, context, out))
    }
}

/// A TLS connection's metadata: its ALPN identifier, its server name and
/// `exporter`; what [`TlsBinding::info`] and the metadata of a borrowed
/// stream ([`crate::carrier_info`]) are made of.
pub(crate) fn tls_info(
    alpn: Option<&[u8]>,
    server_name: Option<&str>,
    complete: bool,
    bound: bool,
    exporter: zmux::adapter::CarrierExporter,
) -> CarrierInfo {
    let mut info = CarrierInfo::new().with_server_name(server_name);
    info.alpn = alpn.map(Arc::from);
    if bound {
        info.with_prefix_binding(exporter)
    } else if complete {
        info.with_encrypted().with_exporter(exporter)
    } else {
        info.with_early_data()
    }
}

/// The exporter values zmux reads from `conn` now
/// ([`zmux::adapter::CarrierExporter::snapshot`]), for a stream borrowed only for the
/// call.
pub(crate) fn snapshot_exporter<D>(conn: &ConnectionCommon<D>) -> zmux::adapter::CarrierExporter {
    zmux::adapter::CarrierExporter::snapshot(|label, context, out| {
        conn.export_keying_material(out, label.as_bytes(), Some(context))
            .is_ok()
    })
}

/// Socket input below a framing decoder. A pending read can bypass stale
/// readiness only in the bounded input turn of the socket owner.
#[doc(hidden)]
pub struct Input<S>(pub S);

impl<S: AsyncRead + Unpin + 'static> AsyncRead for Input<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        use tokio::net::TcpStream;
        loop {
            let result = Pin::new(&mut self.0).poll_read(cx, buf);
            if result.is_ready() || !zmux::__private::checking_input() {
                return result;
            }
            // An HTTP host can hand us either half of tokio-rustls directly.
            let io = &mut self.0 as &mut dyn Any;
            if let Some(tcp) = io.downcast_ref::<TcpStream>() {
                return zmux::__private::timer_input(tcp)
                    .map_or(Poll::Pending, |i| i.poll_into(buf));
            }
            if let Some(tls) = io.downcast_mut::<TlsStream<TcpStream>>() {
                return tls.poll_input(cx, buf);
            }
            if let Some(tls) = io.downcast_mut::<tokio_rustls::server::TlsStream<TcpStream>>() {
                let (tcp, conn) = tls.get_mut();
                std::task::ready!(feed_tcp(tcp, conn))?;
            } else if let Some(tls) =
                io.downcast_mut::<tokio_rustls::client::TlsStream<TcpStream>>()
            {
                let (tcp, conn) = tls.get_mut();
                std::task::ready!(feed_tcp(tcp, conn))?;
            } else {
                return Poll::Pending;
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Input<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}
