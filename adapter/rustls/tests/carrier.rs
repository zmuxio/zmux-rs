//! TLS carriers end to end over loopback TCP: one-step `connect` and
//! `serve` with zmux's ALPN identifiers configured, and none filled in
//! when none is configured, a Bound join made with the
//! adapter's exporter is accepted, a carrier without an exporter announces
//! no binding, a carrier that announces one is refused by an end that
//! cannot check it (which shows the binding was announced), a lost
//! connection is a failure, never a clean end, and the PROXY protocol
//! header of a trusted intermediary is read before the handshake.
#![allow(
    deprecated,
    reason = "rustls deprecates its ring provider for lacking post-quantum groups; zmux tests use ring to avoid a C toolchain"
)]

#[path = "../../test-support/tls.rs"]
mod tls;

#[path = "../../test-support/ticket.rs"]
mod ticket;

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};
use zmux::RecordMode;
use zmux::{
    Config, Listener, ListenerConfig, PipeAuth, PipeHint, PipeIo, PipeOptions, Session,
    SessionEvent,
};

struct Tls {
    connector: TlsConnector,
    acceptor: TlsAcceptor,
    tcp: TcpListener,
}

/// A client and a server configuration for "localhost", with `alpn`.
fn configs(alpn: &[&[u8]]) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let (client, server) = tls::configs("localhost", alpn.iter().map(|a| a.to_vec()).collect());
    (Arc::new(client), Arc::new(server))
}

/// A TCP proxy to `to` that forwards one connection until `cut` is
/// called, then drops both sockets.
async fn proxy(to: std::net::SocketAddr) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = front.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut a, _) = front.accept().await.unwrap();
        let mut b = TcpStream::connect(to).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
    });
    (addr, task)
}

impl Tls {
    async fn new() -> Self {
        let (client, server) = configs(&[b"zmux"]);
        Self {
            connector: TlsConnector::from(client),
            acceptor: TlsAcceptor::from(server),
            tcp: TcpListener::bind("127.0.0.1:0").await.unwrap(),
        }
    }

    /// A TLS connection over loopback TCP: both ends.
    async fn pair(&self) -> (client::TlsStream<TcpStream>, server::TlsStream<TcpStream>) {
        let addr = self.tcp.local_addr().unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let (c, s) = tokio::join!(
            async {
                let tcp = TcpStream::connect(addr).await.unwrap();
                self.connector.connect(name, tcp).await.unwrap()
            },
            async {
                let (tcp, _) = self.tcp.accept().await.unwrap();
                self.acceptor.accept(tcp).await.unwrap()
            }
        );
        (c, s)
    }
}

fn config(auth: PipeAuth) -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
        end_to_end: true,
        ..auth
    };
    c.security.allow_record_mode = Some(zmux::AllowRecordMode::new(|_, _, _| true));
    c
}

/// A client session and the server session a listener accepted for it,
/// over a TLS bootstrap carrier made by the adapter at both ends.
async fn sessions(tls: &Tls, auth: PipeAuth) -> (Session, Session, Listener) {
    let listener = Listener::new(config(auth.clone()), ListenerConfig::default())
        .expect("valid listener configuration");
    let (c, s) = tls.pair().await;
    let l = listener.clone();
    tokio::spawn(async move {
        l.handle_pipe(zmux_rustls::over_tcp(s), PipeHint::default())
            .await
    });
    let client = Session::start(zmux_rustls::over_tcp(c), zmux::Role::Client, config(auth))
        .await
        .unwrap();
    let server = listener.accept().await.unwrap();
    assert!(
        client.info().multipath == zmux::Multipath::InUse
            && server.info().multipath == zmux::Multipath::InUse
    );
    assert_eq!(client.info().protocol.as_deref(), Some("zmux"));
    (client, server, listener)
}

/// Joins a second pipe over a new TLS connection, the carriers made by
/// `client` and `server`; whether the join was accepted.
async fn join(
    tls: &Tls,
    session: &Session,
    listener: &Listener,
    client: impl FnOnce(client::TlsStream<TcpStream>) -> PipeIo,
    server: impl FnOnce(server::TlsStream<TcpStream>) -> PipeIo + Send + 'static,
) -> bool {
    let (c, s) = tls.pair().await;
    let l = listener.clone();
    let mut handled =
        tokio::spawn(async move { l.handle_pipe(server(s), PipeHint::default()).await });
    let pipe = session
        .test_begin_join(
            client(c),
            &PipeOptions::default().with_record_mode(RecordMode::Bound),
        )
        .unwrap();
    tokio::time::timeout(Duration::from_secs(60), async {
        tokio::select! {
            attached = pipe.wait_attached() => attached.is_ok(),
            handled = &mut handled => {
                handled.unwrap().is_ok() && pipe.wait_attached().await.is_ok()
            }
        }
    })
    .await
    .expect("the Join did not resolve")
}

/// Echoes a transfer over the session's pipes.
async fn transfer(client: &Session, server: &Session) {
    let server = server.clone();
    let echo = tokio::spawn(async move {
        let (mut send, mut recv) = server.accept_bi().await.unwrap();
        let data = recv.read_to_end(4 << 20).await.unwrap();
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
    });
    let (mut send, mut recv) = client.open_bi(None).await.unwrap();
    let data: Vec<u8> = (0..(1 << 20))
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let d = data.clone();
    let writer = tokio::spawn(async move {
        send.write_all(&d).await.unwrap();
        send.finish().unwrap();
        send
    });
    assert_eq!(recv.read_to_end(4 << 20).await.unwrap(), data);
    drop(writer.await.unwrap());
    echo.await.unwrap();
}

/// The failed join authentications the server reported.
fn auth_failures(server: &Session) -> usize {
    let mut failed = 0;
    while let Some(Some(e)) = futures_now(server.next_event()) {
        if let SessionEvent::JoinAuthFailed { .. } = e {
            failed += 1;
        }
    }
    failed
}

/// Polls `f` once.
fn futures_now<F: Future>(f: F) -> Option<F::Output> {
    let mut f = std::pin::pin!(f);
    match f
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    {
        std::task::Poll::Ready(v) => Some(v),
        std::task::Poll::Pending => None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bound_join_with_the_session_secret_from_the_exporter() {
    let tls = Tls::new().await;
    // The session secret comes from the bootstrap carrier's exporter alone.
    let (client, server, listener) = sessions(
        &tls,
        PipeAuth {
            exporter: true,
            ..Default::default()
        },
    )
    .await;
    assert!(
        join(
            &tls,
            &client,
            &listener,
            zmux_rustls::over_tcp,
            zmux_rustls::over_tcp
        )
        .await,
        "a Bound join over TLS"
    );
    transfer(&client, &server).await;
    assert_eq!(auth_failures(&server), 0);
    client.close(zmux::VarInt::ZERO, b"").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bound_needs_an_exporter_at_both_ends() {
    let tls = Tls::new().await;
    let auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"zmux-rustls-test-psk-0123456789a")),
        end_to_end: true,
        ..Default::default()
    };
    let (client, server, listener) = sessions(&tls, auth).await;
    // The joiner's carrier has no exporter (as behind a TLS-terminating intermediary):
    // Bound fails at once at the joiner, without a byte.
    let (c, _s) = tls.pair().await;
    assert!(matches!(
        client
            .test_begin_join(
                PipeIo::new(c),
                &PipeOptions::default().with_record_mode(RecordMode::Bound)
            )
            .unwrap_err(),
        zmux::PipeError::InvalidArgument
    ));
    // A joiner with an exporter binds its Hello: an acceptor whose carrier has none refuses
    // it as an authentication failure.
    assert!(
        !join(&tls, &client, &listener, zmux_rustls::over_tcp, PipeIo::new).await,
        "a bound join where the acceptor has no exporter"
    );
    assert_eq!(auth_failures(&server), 1);
    client.close(zmux::VarInt::ZERO, b"").await;
}

/// One step from an address to a session, and from a TCP listener to its
/// sessions: zmux's ALPN identifiers, configured on both ends, are
/// negotiated and reported by the sessions, and a stream goes both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_and_serve_with_zmux_alpn() {
    let alpn = zmux::alpn_protocols(&[]);
    let alpn: Vec<&[u8]> = alpn.iter().map(Vec::as_slice).collect();
    let (client_tls, server_tls) = configs(&alpn);
    let listener = Listener::new(Config::default(), ListenerConfig::default())
        .expect("valid listener configuration");
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let serving = tokio::spawn(zmux_rustls::serve(listener.clone(), tcp, server_tls));
    let client = async {
        let pipe = zmux_rustls::dial(addr, "localhost", client_tls, &zmux_rustls::Options::new())
            .await
            .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
        Session::start(pipe, zmux::Role::Client, Config::default()).await
    }
    .await
    .unwrap();
    let server = listener.accept().await.unwrap();
    assert_eq!(client.info().protocol.as_deref(), Some("qmux-02"));
    assert_eq!(server.info().protocol.as_deref(), Some("qmux-02"));
    transfer(&client, &server).await;
    client.close(zmux::VarInt::ZERO, b"").await;
    assert!(matches!(
        server.closing().await,
        zmux::SessionError::ApplicationClosed { remote: true, .. }
    ));
    listener.close();
    serving.await.unwrap();
}

/// A TLS connection that ends without `close_notify` (here a proxy that
/// drops both sockets) is a carrier failure: the session ends with
/// `PipesLost`, never with the peer's clean idle close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_connection_is_a_failure_not_a_clean_end() {
    let (client_tls, server_tls) = configs(&[]);
    let listener = Listener::new(Config::default(), ListenerConfig::default())
        .expect("valid listener configuration");
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    tokio::spawn(zmux_rustls::serve(listener.clone(), tcp, server_tls));
    let (front, proxy) = proxy(addr).await;
    let client = async {
        let pipe = zmux_rustls::dial(front, "localhost", client_tls, &zmux_rustls::Options::new())
            .await
            .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
        Session::start(pipe, zmux::Role::Client, Config::default()).await
    }
    .await
    .unwrap();
    let server = listener.accept().await.unwrap();
    transfer(&client, &server).await;
    proxy.abort();
    for s in [&client, &server] {
        let e = tokio::time::timeout(Duration::from_secs(10), s.closing())
            .await
            .expect("ended");
        assert!(
            matches!(
                e,
                zmux::SessionError::PipesLost {
                    last: Some(zmux::PipeFailure::Carrier(_))
                }
            ),
            "{e:?}"
        );
    }
    listener.close();
}

/// Without configured identifiers no ALPN is negotiated: neither end
/// fills any in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_alpn_is_filled_in() {
    let (client_tls, server_tls) = configs(&[]);
    let listener = Listener::new(Config::default(), ListenerConfig::default())
        .expect("valid listener configuration");
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    tokio::spawn(zmux_rustls::serve(listener.clone(), tcp, server_tls));
    let client = async {
        let pipe = zmux_rustls::dial(addr, "localhost", client_tls, &zmux_rustls::Options::new())
            .await
            .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
        Session::start(pipe, zmux::Role::Client, Config::default()).await
    }
    .await
    .unwrap();
    let server = listener.accept().await.unwrap();
    assert_eq!(client.info().protocol, None);
    assert_eq!(server.info().protocol, None);
    listener.close();
}

/// The bytes a client session sends first on a carrier.
async fn first_record() -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let (a, mut b) = tokio::io::duplex(64 * 1024);
    let client = tokio::spawn(Session::start(
        PipeIo::new(a),
        zmux::Role::Client,
        Config::default(),
    ));
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), b.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    client.abort();
    let _ = client.await;
    buf.truncate(n);
    assert!(n > 0);
    buf
}

/// An admitted server with bound prefix authentication tokens: a client
/// with a valid token reaches the listener and its session works. A
/// replayed token, the token of another carrier, a truncated token, random
/// bytes and a first record without a token each reach the fallback with
/// exactly the bytes sent, and nothing else is written; without a fallback
/// they are stalled: nothing is written, and the connection ends with an
/// orderly close once the stall has lasted its duration (a truncated token
/// not ended is closed at the peek timeout).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_by_bound_prefix_auth() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const LIMIT: Duration = Duration::from_secs(10);
    const STALL_MIN: Duration = Duration::from_millis(50);
    let (client_tls, server_tls) = configs(&[b"zmux"]);
    let (auth, verifier) = ticket::fixture(zmux::PrefixBinding::Bound);
    let admission = zmux::Admission::prefix_auth(verifier, zmux::PrefixRejection::Fallback)
        .with_peek_timeout(Duration::from_millis(300))
        .with_stall_interval(STALL_MIN, Duration::from_millis(100));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let fallback = zmux::Fallback::new(move |t: zmux::Takeover| {
        let tx = tx.clone();
        async move {
            let mut conn = t.into_stream().expect("the TLS stream");
            let mut got = Vec::new();
            let _ = conn.read_to_end(&mut got).await;
            let _ = tx.send(got);
            let _ = conn.write_all(b"fallback").await;
            let _ = conn.shutdown().await;
        }
    });
    let serve = async |fallback| {
        let mut limits = ListenerConfig::default();
        limits.admission = Some(admission.clone());
        limits.fallback = fallback;
        let listener =
            Listener::new(Config::default(), limits).expect("valid listener configuration");
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let task = tokio::spawn(zmux_rustls::serve(
            listener.clone(),
            tcp,
            server_tls.clone(),
        ));
        (addr, listener, task)
    };
    let dial = async |addr| {
        let tcp = TcpStream::connect(addr).await.unwrap();
        TlsConnector::from(client_tls.clone())
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap()
    };
    let token = |tls: &client::TlsStream<TcpStream>| {
        let b = tls
            .get_ref()
            .1
            .export_keying_material(
                [0u8; 32],
                zmux::PREFIX_AUTH_EXPORTER_LABEL.as_bytes(),
                Some(&[]),
            )
            .unwrap();
        let info = zmux::CarrierInfo::new().with_prefix_binding(
            zmux::adapter::CarrierExporter::new(move |_, _, out| {
                out.copy_from_slice(&b);
                true
            }),
        );
        auth.token(&info).unwrap().to_vec()
    };
    let (addr, listener, with_fallback) = serve(Some(fallback)).await;
    let (stalling, stalling_listener, without_fallback) = serve(None).await;

    let body = async {
        // A valid carrier.
        let mut tls = dial(addr).await;
        let tok = token(&tls);
        tls.write_all(&tok).await.unwrap();
        let client = Session::start(
            zmux_rustls::over_tcp(tls),
            zmux::Role::Client,
            Config::default(),
        )
        .await
        .unwrap();
        let server = listener.accept().await.unwrap();
        transfer(&client, &server).await;
        client
            .shutdown(zmux::VarInt::from_u32(0), b"")
            .await
            .unwrap();
        server.closing().await;

        // The dialer's credential: a bound token of its own connection.
        let client = async {
            let pipe = zmux_rustls::dial(
                addr,
                "localhost",
                client_tls.clone(),
                &zmux_rustls::Options::new().with_credential(Arc::new(auth.clone())),
            )
            .await
            .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
            Session::start(pipe, zmux::Role::Client, Config::default()).await
        }
        .await
        .unwrap();
        let server = listener.accept().await.unwrap();
        transfer(&client, &server).await;
        client
            .shutdown(zmux::VarInt::from_u32(0), b"")
            .await
            .unwrap();
        server.closing().await;

        let record = first_record().await;
        let mut random = vec![0u8; 64];
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut random)
            .unwrap();
        let mut other = dial(addr).await;
        let valid = token(&other);
        other.shutdown().await.unwrap();
        drop(other);
        // The other carrier ended without a byte.
        let got = rx.recv().await.unwrap();
        assert!(got.is_empty(), "fallback got {got:x?}");
        let cases: [(&str, &[u8]); 5] = [
            ("replayed", &tok),
            ("other carrier", &valid),
            ("truncated", &valid[..zmux::PREFIX_TOKEN_LEN / 2]),
            ("random", &random),
            ("record", &record),
        ];
        for (name, send) in cases {
            let mut tls = dial(addr).await;
            tls.write_all(send).await.unwrap();
            tls.shutdown().await.unwrap();
            let mut reply = Vec::new();
            let _ = tls.read_to_end(&mut reply).await;
            assert_eq!(reply, b"fallback", "{name}: reply");
            let got = rx.recv().await.unwrap();
            assert_eq!(got, send, "{name}: fallback bytes");
        }

        // The configured fallback without a target stalls every refusal.
        for (name, send) in cases {
            let mut tls = dial(stalling).await;
            tls.write_all(send).await.unwrap();
            let mut reply = Vec::new();
            let n = tls.read_to_end(&mut reply).await;
            assert!(
                matches!(n, Ok(0)),
                "{name}: stalled carrier answered {reply:x?}, {n:?}"
            );
        }
        let stats = stalling_listener.stats().admission;
        assert_eq!((stats.stalled, stats.peek_timed_out), (5, 0));
        assert_eq!(listener.stats().sessions, 2);
    };
    tokio::time::timeout(Duration::from_secs(20), body)
        .await
        .expect("admission test timed out");
    listener.close();
    stalling_listener.close();
    for task in [with_fallback, without_fallback] {
        tokio::time::timeout(LIMIT, task).await.unwrap().unwrap();
    }
}

/// Behind an intermediary the listener trusts to send the PROXY protocol,
/// `serve` reads its header before the TLS handshake, with or without an
/// admission:
/// the session works over the rest of the connection, and the admission
/// sees the client the header reports.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn behind_a_proxy_protocol_intermediary() {
    use tokio::io::AsyncWriteExt;
    const HEADER: &[u8] = b"PROXY TCP4 198.51.100.7 10.0.0.1 4000 443\r\n";
    tokio::time::timeout(Duration::from_secs(20), async {
        let (client_tls, server_tls) = configs(&[b"zmux"]);
        let proxies = zmux::TrustedProxies::new()
            .with_net("127.0.0.0/8".parse().unwrap())
            .with_proxy_protocol(true);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let tx = std::sync::Mutex::new(tx);
        let admission = zmux::Admission::new(0, move |info, _| {
            let _ = tx.lock().unwrap().send(info.source);
            zmux::AdmissionVerdict::accept(0)
        });
        let listener = |admission| {
            let mut limits = ListenerConfig::default();
            limits.trusted_proxies = proxies.clone();
            limits.admission = admission;
            Listener::new(Config::default(), limits).expect("valid listener configuration")
        };
        let listeners = [listener(None), listener(Some(admission))];
        let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admitted = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addrs = [plain.local_addr().unwrap(), admitted.local_addr().unwrap()];
        let serving = [
            tokio::spawn(zmux_rustls::serve(
                listeners[0].clone(),
                plain,
                server_tls.clone(),
            )),
            tokio::spawn(zmux_rustls::serve(
                listeners[1].clone(),
                admitted,
                server_tls,
            )),
        ];
        for (addr, listener) in addrs.into_iter().zip(&listeners) {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            tcp.write_all(HEADER).await.unwrap();
            let tls = TlsConnector::from(client_tls.clone())
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let client = Session::start(
                zmux_rustls::over_tcp(tls),
                zmux::Role::Client,
                Config::default(),
            )
            .await
            .unwrap();
            let server = listener.accept().await.unwrap();
            transfer(&client, &server).await;
            client.close(zmux::VarInt::ZERO, b"").await;
            server.closing().await;
        }
        let seen = rx.recv().await.unwrap().unwrap();
        assert_eq!(seen.to_string(), "198.51.100.7:4000");
        for listener in &listeners {
            listener.close();
        }
        for s in serving {
            s.await.unwrap();
        }
    })
    .await
    .unwrap();
}

/// The admission's More reads on through TLS, with the handshake's metadata
/// given to every decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn more_reads_on_through_tls() {
    use tokio::io::AsyncWriteExt;
    use zmux::{Admission, AdmissionVerdict};
    let (client_tls, server_tls) = configs(&[b"x"]);
    let more = Arc::new(tokio::sync::Notify::new());
    let observed = more.clone();
    let admission = Admission::new(2, move |info, p| {
        assert_eq!(info.alpn.as_deref(), Some(&b"x"[..]));
        if p.len() < 5 {
            more.notify_one();
            AdmissionVerdict::More { need: 5 }
        } else if p == b"token" {
            AdmissionVerdict::accept(5)
        } else {
            AdmissionVerdict::Close
        }
    })
    .with_max_peek(8);
    let mut limits = ListenerConfig::default();
    limits.admission = Some(admission);
    let listener = Listener::new(Config::default(), limits).expect("valid listener configuration");
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    tokio::spawn(zmux_rustls::serve(listener.clone(), tcp, server_tls));
    let name = ServerName::try_from("localhost").unwrap();
    let raw = TcpStream::connect(addr).await.unwrap();
    let mut tls = TlsConnector::from(client_tls)
        .connect(name, raw)
        .await
        .unwrap();
    tls.write_all(b"to").await.unwrap();
    tls.flush().await.unwrap();
    tokio::time::timeout(Duration::from_secs(60), observed.notified())
        .await
        .expect("the first prefix was not observed");
    tls.write_all(b"ken").await.unwrap();
    let client = tokio::time::timeout(
        Duration::from_secs(10),
        Session::start(
            zmux_rustls::over_tcp(tls),
            zmux::Role::Client,
            Config::default(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let server = tokio::time::timeout(Duration::from_secs(10), listener.accept())
        .await
        .unwrap()
        .unwrap();
    transfer(&client, &server).await;
    assert_eq!(listener.stats().admission.accepted, 1);
    listener.close();
}

#[path = "../../test-support/close_delivery.rs"]
mod close_delivery;
use close_delivery::{close_delivery, lingering};

/// Over TCP and over TLS, through the adapter's `connect` and `serve`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_is_delivered_with_its_code_over_tcp_and_tls() {
    for (code, reason, slow) in [
        (0x2a, &b"bye"[..], false),
        (0, &b""[..], false),
        (0x2a, &b"bye"[..], true),
    ] {
        // TCP.
        let listener = Listener::new(Config::default(), ListenerConfig::default())
            .expect("valid listener configuration");
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let l = listener.clone();
        let serving = tokio::spawn(async move {
            let (s, peer) = tcp.accept().await.unwrap();
            l.handle_pipe(PipeIo::from_tcp(s), PipeHint::from_peer(peer))
                .await
        });
        let client = Session::start(
            PipeIo::from_tcp(TcpStream::connect(addr).await.unwrap()),
            zmux::Role::Client,
            lingering(Config::default()),
        )
        .await
        .unwrap();
        let server = listener.accept().await.unwrap();
        close_delivery(&client, &server, code, reason, slow).await;
        let _ = serving.await;
        listener.close();

        // TLS.
        let alpn = zmux::alpn_protocols(&[]);
        let alpn: Vec<&[u8]> = alpn.iter().map(Vec::as_slice).collect();
        let (client_tls, server_tls) = configs(&alpn);
        let listener = Listener::new(Config::default(), ListenerConfig::default())
            .expect("valid listener configuration");
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let serving = tokio::spawn(zmux_rustls::serve(listener.clone(), tcp, server_tls));
        let client = async {
            let pipe =
                zmux_rustls::dial(addr, "localhost", client_tls, &zmux_rustls::Options::new())
                    .await
                    .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
            Session::start(pipe, zmux::Role::Client, lingering(Config::default())).await
        }
        .await
        .unwrap();
        let server = listener.accept().await.unwrap();
        close_delivery(&client, &server, code, reason, slow).await;
        listener.close();
        serving.await.unwrap();
    }
}

#[tokio::test]
async fn tcp_reset_is_observable_with_unread_bytes() {
    use tokio::io::AsyncWriteExt;

    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let reset = zmux_rustls::TcpReset::observe(&server).unwrap().unwrap();
        client.write_all(b"x").await.unwrap();
        let mut byte = [0];
        assert_eq!(server.peek(&mut byte).await.unwrap(), 1);
        assert_eq!(&byte, b"x");
        client.set_zero_linger().unwrap();
        drop(client);
        reset.failed().await;
        // Other requests on the connection can see the same failure.
        reset.failed().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_reset_observer_accepts_a_peer_write_half_close() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let reset = zmux_rustls::TcpReset::observe(&server).unwrap().unwrap();

        let exchange = async {
            client.write_all(b"x").await.unwrap();
            client.shutdown().await.unwrap();
            let mut body = Vec::new();
            server.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"x");
            server.write_all(b"y").await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'y');
        };
        tokio::select! {
            biased;
            () = reset.failed() => panic!("a peer FIN is not a reset"),
            () = exchange => {}
        }
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn tcp_reset_wait_does_not_wake_on_an_idle_socket() {
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake, Waker};

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let reset = zmux_rustls::TcpReset::observe(&server).unwrap().unwrap();

    let counter = Arc::new(WakeCount::default());
    let waker = Waker::from(counter.clone());
    let mut waiting = std::pin::pin!(reset.failed());
    assert!(
        waiting
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );

    // Let the reactor report ordinary readiness, then advance well past
    // the Windows sampling interval while the peer keeps the socket open.
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(counter.0.load(Ordering::Relaxed), 0);
    drop(client);
}

#[cfg(unix)]
#[tokio::test]
async fn timer_reads_tls_before_reactor_wake() {
    let tls = Tls::new().await;
    let (client, server) = tls.pair().await;
    server.get_ref().0.set_nodelay(true).unwrap();
    check_timer(zmux_rustls::over_tcp(client), server).await;
    let (client, server) = tls.pair().await;
    client.get_ref().0.set_nodelay(true).unwrap();
    check_timer(zmux_rustls::over_tcp(server), client).await;
    // HTTP and WebSocket hosts can supply either concrete tokio-rustls stream.
    let (client, server) = tls.pair().await;
    client.get_ref().0.set_nodelay(true).unwrap();
    check_timer(PipeIo::reader(zmux_rustls::Input(server)), client).await;
    let (client, server) = tls.pair().await;
    server.get_ref().0.set_nodelay(true).unwrap();
    check_timer(PipeIo::reader(zmux_rustls::Input(client)), server).await;
}

#[cfg(unix)]
async fn check_timer(mut pipe: PipeIo, mut server: impl tokio::io::AsyncWrite + Unpin) {
    use std::task::{Context, Poll, Waker};
    use tokio::io::AsyncWriteExt;
    let mut buf = Vec::new();
    let mut read = std::pin::pin!(pipe.read_handshake(&mut buf));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(read.as_mut().poll(&mut cx).is_pending());
    server.write_all(b"reply").await.unwrap();
    server.flush().await.unwrap();
    assert!(read.as_mut().poll(&mut cx).is_pending());
    // The reply reaches the socket after a loopback delay that a slow host can stretch: a timer read takes it
    // once it is there, with no reactor wake ever delivered (the waker is a no-op).
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match zmux::__private::with_timer_input(|| read.as_mut().poll(&mut cx)) {
            Poll::Ready(result) => {
                assert_eq!(result.unwrap(), 5);
                return;
            }
            Poll::Pending => assert!(
                std::time::Instant::now() < deadline,
                "the timer read never took the reply"
            ),
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
