//! TLS carriers of [`zmux::blocking`] sessions, over the same rustls
//! configurations and with the same metadata as the crate's asynchronous
//! ones: the TLS 1.3 exporter for Bound joins, the ALPN identifier as the
//! session's protocol and the client's server name for the listener.
//!
//! [`dial`] and [`serve`] run everything on the caller's and the carriers'
//! threads; [`client`] and [`server`] run the handshake on a carrier the
//! application made. A server's parameters leave after the handshake, not
//! as half-RTT data.
//!
//! ```no_run
//! # fn example(tls: std::sync::Arc<rustls::ServerConfig>) -> std::io::Result<()> {
//! use zmux::blocking::{Listener, ListenerHooks};
//! use zmux::{Config, ListenerConfig};
//!
//! let listener = Listener::new(Config::default(), ListenerConfig::default(), ListenerHooks::default())
//!     .expect("valid listener configuration");
//! let tcp = std::net::TcpListener::bind("0.0.0.0:443")?;
//! let serving = listener.clone();
//! std::thread::spawn(move || zmux_rustls::blocking::serve(&serving, &tcp, tls));
//! while let Some(session) = listener.accept() {
//!     // ...
//! #   drop(session);
//! }
//! # Ok(())
//! # }
//! ```

use std::io::{self, BufRead, BufReader, IoSlice, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Instant;

use tokio::net::ToSocketAddrs;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{
    ClientConfig, ClientConnection, Connection, ServerConfig, ServerConnection,
};
use zmux::__private::{Layer, LayerCodec};
use zmux::CarrierInfo;
use zmux::blocking::{Listener, PipeHalves, PipeIo};

use crate::{Options, connection, is_bound, without_early_data};

/// The ciphertext read at a time.
const READ: usize = 16 << 10;

/// A TLS carrier over a new TCP connection to `addr`, verified for
/// `server_name`, with [`Options::credential`] presented as the connection's
/// first bytes: [`crate::dial`] on the calling thread. For
/// [`zmux::blocking::Session::start`], or as a further pipe of a session.
/// [`Options::timeout`] covers the lookup of a host name too, which runs on a
/// thread of its own: one that outlasts the timeout ends there by itself.
///
/// # Errors
///
/// As for [`crate::dial`].
pub fn dial(
    addr: impl ToSocketAddrs + Send,
    server_name: &str,
    tls: Arc<ClientConfig>,
    options: &Options,
) -> io::Result<PipeIo> {
    let started = Instant::now();
    let tcp =
        zmux::__private::connect_blocking(addr, options.socket_setup.as_ref(), options.timeout)?;
    let peer = tcp.peer_addr().ok();
    let mut pipe = PipeIo::from_tcp(tcp);
    let left = options.timeout.saturating_sub(started.elapsed());
    let bound = pipe.watchdog(left)?;
    let shaken = client(pipe, tls, server_name).and_then(|(mut pipe, mut info)| {
        if let Some(credential) = &options.credential {
            if let Some(peer) = peer {
                info = info.with_source(peer).with_peer(peer);
            }
            pipe.write_handshake(&credential.prefix(&info)?)?;
        }
        Ok(pipe)
    });
    if bound.is_some_and(|bound| bound.fired()) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    shaken
}

/// Serves TLS on `tcp`, one thread per carrier, until `listener` closes:
/// [`crate::serve`] for a blocking listener. The PROXY protocol header of a
/// trusted intermediary is read first and the carrier's slot taken before
/// the handshake, which ends within the listener's `handshake_timeout`; its
/// admission and inbound transform follow. TLS early data is refused.
///
/// # Errors
///
/// As for [`Listener::serve`].
pub fn serve(listener: &Listener, tcp: &TcpListener, tls: Arc<ServerConfig>) -> io::Result<()> {
    let tls = without_early_data(tls);
    listener.adapter().serve_with(tcp, move |entry, pipe| {
        let (pipe, info) = server(pipe, tls.clone())?;
        entry.describe(info);
        Ok(Some(pipe))
    })
}

/// The client handshake on `pipe`, verified for `server_name`: the carrier
/// above it, and its metadata for an admission credential. Bound it with
/// [`PipeIo::watchdog`].
///
/// # Errors
///
/// `InvalidInput` for a `server_name` that is not a valid server name, or
/// the handshake's error.
pub fn client(
    pipe: PipeIo,
    tls: Arc<ClientConfig>,
    server_name: &str,
) -> io::Result<(PipeIo, CarrierInfo)> {
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let conn = ClientConnection::new(tls, name).map_err(io::Error::other)?;
    handshake(pipe, conn.into(), Some(server_name))
}

/// The server handshake on `pipe`, TLS early data refused: the carrier above
/// it, and its metadata for the listener
/// ([`Entry::describe`](zmux::blocking::adapter::Entry::describe)). Bound it
/// with [`PipeIo::watchdog`] where no listener does.
///
/// # Errors
///
/// The handshake's error.
pub fn server(pipe: PipeIo, tls: Arc<ServerConfig>) -> io::Result<(PipeIo, CarrierInfo)> {
    let conn = ServerConnection::new(without_early_data(tls)).map_err(io::Error::other)?;
    handshake(pipe, conn.into(), None)
}

fn handshake(
    pipe: PipeIo,
    mut conn: Connection,
    dialled: Option<&str>,
) -> io::Result<(PipeIo, CarrierInfo)> {
    let mut info = CarrierInfo::new();
    let pipe = pipe.layered(|halves| {
        let PipeHalves {
            reader: Some(mut reader),
            writer: Some(mut writer),
            closer,
            ..
        } = halves
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS needs a carrier with both halves",
            ));
        };
        while conn.is_handshaking() {
            if let Err(error) = conn.complete_io(&mut Duplex(&mut *reader, &mut *writer)) {
                // The alert may follow other records.
                while conn.wants_write() && conn.write_tls(&mut writer).is_ok_and(|sent| sent > 0) {
                }
                let _ = writer.flush();
                return Err(error);
            }
        }
        let (server_name, exporter) = match &conn {
            Connection::Client(c) => (dialled, connection::snapshot_exporter(c)),
            Connection::Server(c) => (c.server_name(), connection::snapshot_exporter(c)),
        };
        let bound = is_bound(&conn);
        info = connection::tls_info(conn.alpn_protocol(), server_name, true, bound, exporter);
        let alpn = conn.alpn_protocol().map(<[u8]>::to_vec);
        let state = zmux::TlsState::new(alpn.clone(), server_name.map(str::to_owned));
        let tls = Layer::new(Tls(conn), writer);
        let mut pipe = PipeIo::from_halves(
            TlsReader {
                tls: tls.clone(),
                input: BufReader::with_capacity(READ, reader),
            },
            TlsWriter(tls.clone()),
        )
        .with_terminated_tls(state);
        pipe = tls.close_with(pipe, closer);
        // The exporter does not keep the connection: once the halves are
        // gone it gives no value.
        let exporter = Arc::downgrade(&tls);
        if bound {
            pipe = pipe
                .with_carrier_secure()
                .with_exporter(move |label, context, out| {
                    exporter.upgrade().is_some_and(|tls| {
                        tls.codec()
                            .0
                            .export_keying_material(out, label.as_bytes(), Some(context))
                            .is_ok()
                    })
                });
        }
        if let Some(alpn) = alpn {
            pipe = pipe.with_protocol(String::from_utf8_lossy(&alpn).into_owned());
        }
        Ok(pipe)
    })?;
    Ok((pipe, info))
}

/// The two halves as the one stream rustls's handshake runs on.
struct Duplex<'a>(&'a mut (dyn Read + Send), &'a mut (dyn Write + Send));

impl Read for Duplex<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.0.read(out)
    }
}

impl Write for Duplex<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.1.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.1.flush()
    }
}

/// An established connection that the halves share.
struct Tls(Connection);

impl LayerCodec for Tls {
    fn pending(&self) -> bool {
        self.0.wants_write()
    }

    fn drain(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        while self.0.wants_write() {
            self.0.write_tls(out)?;
        }
        Ok(())
    }

    fn end(&mut self) {
        self.0.send_close_notify();
    }
}

struct TlsReader {
    tls: Arc<Layer<Tls>>,
    /// Read without the connection's lock.
    input: BufReader<Box<dyn Read + Send>>,
}

impl Read for TlsReader {
    /// What is decrypted already, or else the next input. The end is the
    /// peer's `close_notify`; a connection that ends without one fails with
    /// `UnexpectedEof`.
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut failed = None;
            {
                let conn = &mut self.tls.codec().0;
                loop {
                    match conn.reader().read(out) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        done => return done,
                    }
                    let mut input = self.input.buffer();
                    if input.is_empty() {
                        break;
                    }
                    let taken = conn.read_tls(&mut input)?;
                    self.input.consume(taken);
                    if let Err(e) = conn.process_new_packets() {
                        failed = Some(io::Error::new(io::ErrorKind::InvalidData, e));
                        break;
                    }
                }
            }
            // The alert of a failure too.
            self.tls.answer();
            if let Some(e) = failed {
                return Err(e);
            }
            match self.input.fill_buf() {
                // The connection learns of the end.
                Ok([]) => {
                    let conn = &mut self.tls.codec().0;
                    conn.read_tls(&mut io::empty())?;
                    return conn.reader().read(out);
                }
                Err(e) if e.kind() != io::ErrorKind::Interrupted => return Err(e),
                _ => {}
            }
        }
    }
}

struct TlsWriter(Arc<Layer<Tls>>);

impl Write for TlsWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(|tls| tls.0.writer().write(data))
    }

    fn write_vectored(&mut self, data: &[IoSlice<'_>]) -> io::Result<usize> {
        self.0.write(|tls| tls.0.writer().write_vectored(data))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
