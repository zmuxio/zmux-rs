//! WebSocket carriers of [`zmux::blocking`] sessions, with the same
//! [`Options`], subprotocols, redirects and answers as the crate's
//! asynchronous ones.
//!
//! [`dial`] and [`dial_tls`] open one, [`serve`] and [`serve_tls`] accept
//! them on a TCP listener, all on the caller's and the carriers' threads;
//! [`client`] and [`upgrade`] run the handshake on a carrier the application
//! made.
//!
//! ```no_run
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let pipe = zmux_websocket::blocking::dial("ws://example.com/zmux", &Default::default())?;
//! let session = zmux::blocking::Session::start(pipe, zmux::Role::Client, zmux::Config::default())?;
//! # drop(session);
//! # Ok(())
//! # }
//! ```

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::sync::Arc;
use std::time::Instant;

use futures_util::FutureExt;
use tokio_rustls::rustls::{ClientConfig, ServerConfig};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::CapacityError;
use tokio_tungstenite::tungstenite::handshake::HandshakeError;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::{self, Bytes, Error, Message, WebSocket};
use zmux::__private::{Layer, LayerCodec};
use zmux::blocking::adapter::{Admit, Entry, MemoryCharge, RecordRead, message_too_large};
use zmux::blocking::{CarrierBinding, Listener, PipeHalves, PipeIo};
use zmux::{CarrierInfo, CarrierKind};

use crate::{
    ClientRequest, Hop, NOT_FOUND, Options, TOO_EARLY, WS_WORKSPACE, endpoint, follow, head_end,
    header_fields, negotiated, not_upgraded, offer, parse_upgrade, ws_config, ws_error,
};

/// A carrier over a new WebSocket to `request`: [`crate::dial`] on the
/// calling thread.
///
/// # Errors
///
/// As for [`crate::dial`].
pub fn dial(request: impl IntoClientRequest, options: &Options) -> io::Result<PipeIo> {
    dial_following(request, None, options)
}

/// A carrier over a new WebSocket over TLS to a `wss://` `request`:
/// [`crate::dial_tls`] on the calling thread.
///
/// # Errors
///
/// As for [`crate::dial_tls`].
pub fn dial_tls(
    request: impl IntoClientRequest,
    tls: &Arc<ClientConfig>,
    options: &Options,
) -> io::Result<PipeIo> {
    dial_following(request, Some(tls), options)
}

fn dial_following(
    request: impl IntoClientRequest,
    tls: Option<&Arc<ClientConfig>>,
    options: &Options,
) -> io::Result<PipeIo> {
    let request = request.into_client_request().map_err(io::Error::other)?;
    let started = Instant::now();
    // Each hop runs to its end when it is called.
    follow(request, options, |request| {
        std::future::ready(dial_once(request, tls, options, started))
    })
    .now_or_never()
    .expect("no hop waits")
}

/// One upgrade request to its URL's host and port, within what is left of
/// [`Options::timeout`].
fn dial_once(
    request: ClientRequest,
    tls: Option<&Arc<ClientConfig>>,
    options: &Options,
    started: Instant,
) -> Result<PipeIo, Hop> {
    let (secure, host, port) = endpoint(request.uri())?;
    let tls = if secure {
        #[cfg(feature = "wss")]
        let tls = tls.cloned().unwrap_or_else(crate::default_tls_config);
        #[cfg(not(feature = "wss"))]
        let tls = tls.cloned().ok_or_else(crate::no_tls)?;
        Some(tls)
    } else {
        None
    };
    let left = || options.timeout.saturating_sub(started.elapsed());
    let tcp = zmux::__private::connect_blocking(
        (host.as_str(), port),
        options.socket_setup.as_ref(),
        left(),
    )?;
    let peer = tcp.peer_addr().ok();
    let mut pipe = PipeIo::from_tcp(tcp);
    let bound = pipe.watchdog(left())?;
    let over = || {
        let Some(tls) = tls else {
            return upgrade_over(pipe, request, options, &CarrierInfo::new());
        };
        let (pipe, mut info) = zmux_rustls::blocking::client(pipe, tls, &host)?;
        if let Some(peer) = peer {
            info = info.with_source(peer).with_peer(peer);
        }
        upgrade_over(pipe, request, options, &info)
    };
    let made = over();
    if bound.is_some_and(|bound| bound.fired()) {
        return Err(io::Error::from(io::ErrorKind::TimedOut).into());
    }
    made
}

/// The client handshake for `request` on `pipe`, a byte stream such as the
/// carrier of [`zmux_rustls::blocking::client`], whose exporter and security
/// the WebSocket's carrier has too; `info` is its metadata, for the
/// credential ([`crate::dial_over`]). Bound it with [`PipeIo::watchdog`].
///
/// # Errors
///
/// As for [`crate::dial_over`].
pub fn client(
    pipe: PipeIo,
    request: impl IntoClientRequest,
    options: &Options,
    info: &CarrierInfo,
) -> io::Result<PipeIo> {
    let request = request.into_client_request().map_err(io::Error::other)?;
    Ok(upgrade_over(pipe, request, options, info)?)
}

fn upgrade_over(
    pipe: PipeIo,
    request: ClientRequest,
    options: &Options,
    info: &CarrierInfo,
) -> Result<PipeIo, Hop> {
    let request = offer(request, options, info)?;
    let mut refused = None;
    let made = pipe.layered(|halves| {
        let ((reader, writer), closer, binding) = both(halves)?;
        let stream = Stream {
            handshake: Some((reader, writer)),
            ..Stream::default()
        };
        let (mut ws, response) = tungstenite::client::client_with_config(
            request,
            stream,
            Some(ws_config()),
        )
        .map_err(|e| {
            refused = Some(not_upgraded(match e {
                HandshakeError::Failure(e) => e,
                HandshakeError::Interrupted(_) => Error::Io(io::ErrorKind::WouldBlock.into()),
            }));
            io::Error::from(io::ErrorKind::ConnectionRefused)
        })?;
        let (reader, writer) = ws.get_mut().handshake.take().expect("lent above");
        Ok(carrier(
            ws,
            reader,
            writer,
            (closer, binding),
            negotiated(&response),
            None,
        ))
    });
    made.map_err(|e| refused.take().unwrap_or(Hop::Failed(e)))
}

/// Serves WebSocket upgrades on `tcp`, one thread per connection, until
/// `listener` closes: [`crate::serve`] for a blocking listener.
///
/// # Errors
///
/// As for [`Listener::serve`].
pub fn serve(listener: &Listener, tcp: &TcpListener, options: Options) -> io::Result<()> {
    listener.adapter().serve_with(tcp, move |entry, pipe| {
        upgrade(entry, pipe, CarrierInfo::new(), &options)
    })
}

/// [`serve`] over TLS (`wss://`): [`crate::serve_tls`] for a blocking
/// listener. TLS early data is refused.
///
/// # Errors
///
/// As for [`Listener::serve`].
pub fn serve_tls(
    listener: &Listener,
    tcp: &TcpListener,
    tls: Arc<ServerConfig>,
    options: Options,
) -> io::Result<()> {
    listener.adapter().serve_with(tcp, move |entry, pipe| {
        let (pipe, info) = zmux_rustls::blocking::server(pipe, tls.clone())?;
        entry.describe(info.clone());
        upgrade(entry, pipe, info, &options)
    })
}

/// Upgrades `pipe`, a byte stream in the hands of an accept loop's handshake
/// ([`ListenerAdapter::handle_with`](zmux::blocking::adapter::ListenerAdapter::handle_with)),
/// with the rules and answers of [`crate::accept`]: the WebSocket's carrier,
/// or `None` when the request was not upgraded; it then went to the
/// listener's fallback, or was answered with `404 Not Found` without one.
/// `info` is the metadata of the connection
/// ([`zmux_rustls::blocking::server`]).
///
/// # Errors
///
/// A read or write error of `pipe`, or the listener's memory budget has no
/// room for the carrier's buffers.
pub fn upgrade(
    entry: &mut Entry<'_>,
    mut pipe: PipeIo,
    info: CarrierInfo,
    options: &Options,
) -> io::Result<Option<PipeIo>> {
    let (head, end) = read_head(&mut pipe, options.max_request_head)?;
    let Some((end, request)) =
        end.and_then(|end| Some((end, parse_upgrade(&head[..end], options)?)))
    else {
        return refuse(entry, pipe, head);
    };
    let fields = &request.parts.headers;
    if zmux::adapter::forwarded_early_data(fields) {
        pipe.write_handshake(TOO_EARLY)?;
        pipe.shutdown_write();
        return Err(io::Error::other("an upgrade in TLS early data"));
    }
    if let Some(hop) = entry.source() {
        let source = entry.trusted_proxies().source(hop, fields);
        if !entry.set_source(source) {
            return Ok(None);
        }
    }
    let info = info.with_request_head(Arc::new(request.parts.clone()), header_fields);
    match entry.decide_upgrade(info) {
        Admit::Accept(_) | Admit::Defer | Admit::TakeOver(_) => {}
        Admit::Fallback(_) => return refuse(entry, pipe, head),
        Admit::Stall => {
            entry.stall(pipe);
            return Ok(None);
        }
        _ => return Ok(None),
    }
    let memory = entry.reserve_memory(WS_WORKSPACE)?;
    pipe.write_handshake(request.response().as_bytes())?;
    let rest = head[end..].to_vec();
    pipe.layered(|halves| {
        let ((reader, writer), closer, binding) = both(halves)?;
        let ws = WebSocket::from_partially_read(
            Stream::default(),
            rest,
            Role::Server,
            Some(ws_config()),
        );
        Ok(carrier(
            ws,
            reader,
            writer,
            (closer, binding),
            request.protocol,
            Some(memory),
        ))
    })
    .map(Some)
}

/// A request that is no carrier: the fallback's, or answered here.
fn refuse(entry: &mut Entry<'_>, pipe: PipeIo, head: Vec<u8>) -> io::Result<Option<PipeIo>> {
    if let Some(mut pipe) = entry.fall_back(pipe, head) {
        pipe.write_handshake(NOT_FOUND)?;
        pipe.shutdown_write();
    }
    Ok(None)
}

/// As the asynchronous adapter's `read_head`; what was read after the head
/// comes with it.
fn read_head(pipe: &mut PipeIo, limit: usize) -> io::Result<(Vec<u8>, Option<usize>)> {
    let mut head = Vec::new();
    loop {
        let from = head.len().saturating_sub(2);
        match pipe.read_handshake(&mut head) {
            Ok(0) => return Ok((head, None)),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        if let Some(end) = head_end(&head, from) {
            let within = (end <= limit).then_some(end);
            return Ok((head, within));
        }
        if head.len() >= limit {
            return Ok((head, None));
        }
    }
}

type Halves = (Box<dyn Read + Send>, Box<dyn Write + Send>);
type Closer = Option<Arc<dyn Fn(Shutdown) + Send + Sync>>;

fn both(halves: PipeHalves) -> io::Result<(Halves, Closer, CarrierBinding)> {
    let PipeHalves {
        reader: Some(reader),
        writer: Some(writer),
        closer,
        binding,
        ..
    } = halves
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a WebSocket needs a carrier with both halves",
        ));
    };
    Ok(((reader, writer), closer, binding))
}

/// The carrier of an established WebSocket above `reader` and `writer`.
fn carrier(
    ws: WebSocket<Stream>,
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    (closer, binding): (Closer, CarrierBinding),
    protocol: Option<String>,
    memory: Option<MemoryCharge>,
) -> PipeIo {
    let ws = Layer::new(
        Codec {
            ws,
            _memory: memory,
        },
        writer,
    );
    let reader = WsReader {
        ws: ws.clone(),
        lower: reader,
        input: vec![0; READ].into_boxed_slice(),
        message: Bytes::new(),
    };
    let pipe = PipeIo::records(reader, WsWriter(ws.clone()))
        .with_carrier(CarrierKind::WebSocket)
        .with_binding(binding);
    let pipe = ws.close_with(pipe, closer);
    match protocol {
        Some(protocol) => pipe.with_protocol(protocol),
        None => pipe,
    }
}

/// The input read at a time.
const READ: usize = 16 << 10;

/// The stream under the library's WebSocket: the carrier's halves while the
/// client handshake runs, then the input and output in memory, which the
/// carrier's threads move.
#[derive(Default)]
struct Stream {
    handshake: Option<Halves>,
    input: Vec<u8>,
    /// How much of `input` was read.
    taken: usize,
    output: Vec<u8>,
    /// The library reads: what it writes then is its answer.
    reading: bool,
    /// The newest answer, which goes out before `output`. A peer that pings
    /// without reading gets only its last ping answered (RFC 6455 Section
    /// 5.5.3).
    answer: Vec<u8>,
}

impl Read for Stream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if let Some((reader, _)) = &mut self.handshake {
            return reader.read(out);
        }
        let n = (&self.input[self.taken..]).read(out)?;
        if n == 0 && !out.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.taken += n;
        if self.taken == self.input.len() {
            self.input.clear();
            self.taken = 0;
        }
        Ok(n)
    }
}

impl Write for Stream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some((_, writer)) = &mut self.handshake {
            return writer.write(data);
        }
        // The library hands over a whole frame per write.
        if self.reading {
            self.answer.clear();
            return self.answer.write(data);
        }
        self.output.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.handshake {
            Some((_, writer)) => writer.flush(),
            None => Ok(()),
        }
    }
}

struct Codec {
    ws: WebSocket<Stream>,
    _memory: Option<MemoryCharge>,
}

impl LayerCodec for Codec {
    fn pending(&self) -> bool {
        let stream = self.ws.get_ref();
        !(stream.answer.is_empty() && stream.output.is_empty())
    }

    fn drain(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        let stream = self.ws.get_mut();
        out.append(&mut stream.answer);
        out.append(&mut stream.output);
        Ok(())
    }

    /// A Close frame, or the answer to the peer's.
    fn end(&mut self) {
        let _ = self.ws.close(None);
        let _ = self.ws.flush();
    }
}

/// The receiving half: one binary message per record.
struct WsReader {
    ws: Arc<Layer<Codec>>,
    lower: Box<dyn Read + Send>,
    input: Box<[u8]>,
    /// What is left of the message announced.
    message: Bytes,
}

impl WsReader {
    /// The next message of the input there is; none when it needs more.
    fn decode(&self) -> Result<Option<Message>, Error> {
        let ws = &mut self.ws.codec().ws;
        ws.get_mut().reading = true;
        let read = ws.read();
        ws.get_mut().reading = false;
        match read {
            Ok(message) => Ok(Some(message)),
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl RecordRead for WsReader {
    fn next_len(&mut self, _: &mut [u8; 16]) -> io::Result<Option<usize>> {
        loop {
            match self.decode() {
                Ok(Some(Message::Binary(message))) => {
                    self.message = message;
                    return Ok(Some(self.message.len()));
                }
                Ok(Some(Message::Close(_))) => return Ok(None),
                Ok(Some(Message::Text(_))) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "a text message on a zmux carrier",
                    ));
                }
                // The library answers a ping at the next turn.
                Ok(Some(_)) => {}
                Ok(None) => {
                    self.ws.answer();
                    let n = match self.lower.read(&mut self.input) {
                        // Without a Close frame it is no end.
                        Ok(0) => return Err(io::ErrorKind::ConnectionReset.into()),
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    };
                    let stream = &mut self.ws.codec().ws;
                    stream.get_mut().input.extend_from_slice(&self.input[..n]);
                }
                Err(Error::Capacity(CapacityError::MessageTooLong { .. })) => {
                    return Err(message_too_large());
                }
                Err(e) => return Err(ws_error(e)),
            }
        }
    }
}

impl Read for WsReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(self.message.len());
        out[..n].copy_from_slice(&self.message.split_to(n));
        Ok(n)
    }
}

/// The sending half: one binary message per write.
struct WsWriter(Arc<Layer<Codec>>);

impl Write for WsWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let message = Message::Binary(Bytes::copy_from_slice(data));
        self.0
            .write(|codec| codec.ws.send(message).map_err(ws_error))?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
