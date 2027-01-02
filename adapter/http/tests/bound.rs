//! The Bound contract of carriers on TLS this process terminates: a
//! bidirectional carrier over HTTP/1.1 or HTTP/2 on a `TlsConnection` is
//! secure with the connection's exporter, shared by the streams of one
//! HTTP/2 connection; split halves, h2c and an http origin are not.
#![allow(
    deprecated,
    reason = "rustls deprecates its ring provider for lacking post-quantum groups; zmux tests use ring to avoid a C toolchain"
)]

mod support;

#[path = "../../test-support/ticket.rs"]
mod ticket;

use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use zmux::{Config, Listener, ListenerConfig, PipeAuth, PipeIo, PipeOptions, RecordMode, Session};
use zmux_http::{Http2Connection, Options};
use zmux_rustls::TlsConnection;

#[tokio::test]
async fn ticket_protected_endpoint_checks_exchange_and_pair_configuration() {
    use zmux_http::{Endpoint, ExchangeOptions, ExchangeServer, PairField};
    let (presenter, verifier) = ticket::fixture(zmux::PrefixBinding::Encrypted);
    let exchange_listener = Listener::new(Config::default(), ListenerConfig::default()).unwrap();
    let mut limits = ListenerConfig::default();
    limits.admission = Some(zmux::Admission::prefix_auth(
        verifier,
        zmux::PrefixRejection::Close,
    ));
    let protected = Listener::new(Config::default(), limits).unwrap();
    let authenticated = ExchangeServer::new(
        &exchange_listener,
        ExchangeOptions::default().with_psk(b"test PSK"),
    )
    .unwrap();
    assert!(Endpoint::new(protected, Options::default().with_exchange(authenticated)).is_ok());

    let (_, verifier) = ticket::fixture(zmux::PrefixBinding::Encrypted);
    let verifier = Arc::try_unwrap(verifier)
        .unwrap()
        .with_header("X-Ticket")
        .unwrap();
    let mut limits = ListenerConfig::default();
    limits.admission = Some(zmux::Admission::prefix_auth(
        Arc::new(verifier),
        zmux::PrefixRejection::Close,
    ));
    let protected = Listener::new(Config::default(), limits).unwrap();
    let error = Endpoint::new(
        protected,
        Options::default().with_pair_field(PairField::new("x-ticket").unwrap()),
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .contains("conflicts with the HTTP pairing field")
    );

    let options = ExchangeOptions::default()
        .with_psk(b"test PSK")
        .with_credential(Arc::new(presenter));
    let error = zmux_http::dial_exchange("localhost:1234", &options).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("does not accept PrefixAuth"));
}

/// TLS 1.3 configurations whose ALPN offers `h2` and `http/1.1`.
fn tls() -> (tokio_rustls::TlsConnector, tokio_rustls::TlsAcceptor) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cert = zmux_testcert::self_signed(vec!["localhost".into()]).unwrap();
    let der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (
        tokio_rustls::TlsConnector::from(Arc::new(client)),
        tokio_rustls::TlsAcceptor::from(Arc::new(server)),
    )
}

/// Bound joins only on a carrier declared secure.
fn config(pipe_auth: PipeAuth) -> Config {
    let mut c = Config::multipath(pipe_auth);
    c.security.allow_record_mode = Some(zmux::AllowRecordMode::new(|c, mode, _| {
        mode != RecordMode::Bound || c.secure
    }));
    c
}

/// A TLS server whose connections are `TlsConnections`, routed by `endpoint`.
async fn tls_server(
    endpoint: zmux_http::Endpoint,
    acceptor: tokio_rustls::TlsAcceptor,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        endpoint
            .serve_with(
                || tcp.accept(),
                move |conn, _| {
                    let accepted = acceptor.accept(conn);
                    async move { accepted.await.map(TlsConnection::new) }
                },
            )
            .await;
    });
    (addr, serving)
}

async fn tls_conn(
    connector: &tokio_rustls::TlsConnector,
    tcp: TcpStream,
    alpn: &[u8],
) -> TlsConnection {
    let mut c = (**connector.config()).clone();
    c.alpn_protocols = vec![alpn.to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(c));
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    TlsConnection::new(connector.connect(name, tcp).await.unwrap())
}

async fn h2_over(conn: TlsConnection, options: Options) -> std::io::Result<Http2Connection> {
    let info = conn.info();
    Http2Connection::handshake(conn, "localhost", options, &info).await
}

async fn http1_over(conn: TlsConnection, options: &Options) -> std::io::Result<PipeIo> {
    let info = conn.info();
    zmux_http::dial_http1_over(conn, "localhost", options, &info).await
}

async fn joined_bound(session: &Session, io: PipeIo) -> Result<(), String> {
    let pipe = session
        .test_begin_join(io, &PipeOptions::new().with_record_mode(RecordMode::Bound))
        .map_err(|e| e.to_string())?;
    tokio::time::timeout(Duration::from_secs(10), pipe.wait_joined())
        .await
        .map_err(|_| "join timed out".to_owned())?
        .map(drop)
        .map_err(|e| e.to_string())
}

/// Over HTTP/2 and HTTP/1.1 on TLS both ends terminate, a bidirectional
/// carrier bootstraps with the connection's exporter and a further one
/// joins Bound; the streams of one HTTP/2 connection share its Binding,
/// and its split halves have none.
#[test]
fn bound_over_tls() {
    support::run(2, 90, || async {
        let (connector, acceptor) = tls();
        let config = config(PipeAuth {
            exporter: true,
            end_to_end: true,
            ..Default::default()
        });
        let listener = Listener::new(config.clone(), ListenerConfig::default()).unwrap();
        let endpoint = zmux_http::Endpoint::new(listener.clone(), Options::default()).unwrap();
        let (addr, serving) = tls_server(endpoint, acceptor).await;
        let https = Options::default().with_https(true);

        // HTTP/2.
        let h2 = h2_over(
            tls_conn(&connector, TcpStream::connect(addr).await.unwrap(), b"h2").await,
            https.clone(),
        )
        .await
        .unwrap();
        let first = h2.open_pipe(&zmux::DialRequest::bidi()).await.unwrap();
        let binding = first.bound_exporter().expect("a bound HTTP/2 stream");
        let cs = Session::start(first, zmux::Role::Client, config.clone())
            .await
            .unwrap();
        let ss = listener.accept().await.unwrap();
        assert_eq!(
            cs.security()
                .export_keying_material("app", b"", 16)
                .unwrap(),
            ss.security()
                .export_keying_material("app", b"", 16)
                .unwrap()
        );
        let second = h2.open_pipe(&zmux::DialRequest::bidi()).await.unwrap();
        assert_eq!(
            second.bound_exporter(),
            Some(binding),
            "one Binding per connection"
        );
        joined_bound(&cs, second).await.unwrap();
        let split = h2.open_split().await.unwrap();
        assert!(
            split.bound_exporter().is_none(),
            "split halves are not Bound"
        );
        drop(split);

        // HTTP/1.1, each carrier on a connection of its own.
        let io = http1_over(
            tls_conn(
                &connector,
                TcpStream::connect(addr).await.unwrap(),
                b"http/1.1",
            )
            .await,
            &https,
        )
        .await
        .unwrap();
        assert!(io.bound_exporter().is_some(), "a bound HTTP/1.1 carrier");
        joined_bound(&cs, io).await.unwrap();

        // An http origin over the same TLS: not declared.
        let io = http1_over(
            tls_conn(
                &connector,
                TcpStream::connect(addr).await.unwrap(),
                b"http/1.1",
            )
            .await,
            &Options::default(),
        )
        .await
        .unwrap();
        assert!(io.bound_exporter().is_none(), "an http origin");
        drop(io);

        let _ = cs.close(zmux::VarInt::ZERO, b"").await;
        drop(ss);
        listener.close();
        serving.await.unwrap();
    });
}

/// Without TLS terminated here (h2c, as behind a front that ends TLS) the
/// server's carrier is not secure: a join that claims Bound fails.
#[test]
fn not_bound_over_h2c() {
    support::run(2, 90, || async {
        let config = config(PipeAuth {
            psk: Some(zmux::JoinSecret::new([7u8; 32])),
            ..Default::default()
        });
        let listener = Listener::new(config.clone(), ListenerConfig::default()).unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap().to_string();
        let serving = tokio::spawn(
            zmux_http::Endpoint::new(listener.clone(), Options::default())
                .unwrap()
                .serve(tcp),
        );
        let h2 = Http2Connection::dial(&addr, Options::default())
            .await
            .unwrap();
        let first = h2.open_pipe(&zmux::DialRequest::bidi()).await.unwrap();
        assert!(first.bound_exporter().is_none());
        let cs = Session::start(first, zmux::Role::Client, config)
            .await
            .unwrap();
        let ss = listener.accept().await.unwrap();
        for session in [&cs, &ss] {
            let sample = session.snapshot().carriers.remove(0);
            assert_eq!(sample.source, zmux::CarrierSource::Unknown);
            assert_eq!(sample.counters.at(), None);
        }
        // A client that claims the contract on its own.
        let claimed = h2
            .open_pipe(&zmux::DialRequest::bidi())
            .await
            .unwrap()
            .with_carrier_secure()
            .with_exporter(|_, _, out| {
                out.fill(7);
                true
            });
        assert!(joined_bound(&cs, claimed).await.is_err());
        let _ = cs.close(zmux::VarInt::ZERO, b"").await;
        drop(ss);
        listener.close();
        serving.await.unwrap();
    });
}

/// A WebSocket over an HTTP/2 stream (RFC 8441 extended `CONNECT`) on TLS
/// the server terminates declares the connection's Binding: a client that
/// declares the same joins Bound.
#[cfg(feature = "websocket")]
#[test]
fn bound_websocket_over_h2() {
    support::run(2, 90, || async {
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::protocol::Role;

        let (connector, acceptor) = tls();
        let config = config(PipeAuth {
            exporter: true,
            end_to_end: true,
            ..Default::default()
        });
        let listener = Listener::new(config.clone(), ListenerConfig::default()).unwrap();
        let endpoint = zmux_http::Endpoint::new(listener.clone(), Options::default())
            .unwrap()
            .with_websocket(zmux_websocket::Options::default());
        let (addr, serving) = tls_server(endpoint, acceptor).await;
        let https = Options::default().with_https(true);
        let h2 = h2_over(
            tls_conn(&connector, TcpStream::connect(addr).await.unwrap(), b"h2").await,
            https,
        )
        .await
        .unwrap();
        let cs = Session::start(
            h2.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
            zmux::Role::Client,
            config.clone(),
        )
        .await
        .unwrap();
        let ss = listener.accept().await.unwrap();

        // The WebSocket on a TLS connection of its own, declared by the client.
        let conn = tls_conn(&connector, TcpStream::connect(addr).await.unwrap(), b"h2").await;
        let binding = conn.binding();
        let (mut sender, driver) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(conn))
                .await
                .unwrap();
        tokio::spawn(driver);
        let mut req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!("https://localhost:{}/zmux", addr.port()))
            .header("sec-websocket-version", "13")
            .header("sec-websocket-protocol", "qmux-02")
            .body(zmux_http::PipeBody::empty())
            .unwrap();
        req.extensions_mut()
            .insert(hyper::ext::Protocol::from_static("websocket"));
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        let upgraded = hyper::upgrade::on(resp).await.unwrap();
        let ws = WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Client, None).await;
        let io = binding.apply(zmux_websocket::pipe(ws, Some("qmux-02".into())));
        assert!(io.bound_exporter().is_some());
        joined_bound(&cs, io).await.unwrap();

        let _ = cs.close(zmux::VarInt::ZERO, b"").await;
        drop(ss);
        listener.close();
        serving.await.unwrap();
    });
}

/// A credential bound to the TLS connection (prefix authentication with a
/// TLS binding) passes the HTTP server's admission over HTTP/2 and
/// HTTP/1.1: both ends read the connection's metadata from its one source,
/// `TlsBinding::info`.
#[test]
fn a_bound_prefix_token_passes_over_tls() {
    support::run(2, 90, || async {
        let (connector, acceptor) = tls();
        let (auth, verifier) = ticket::fixture(zmux::PrefixBinding::Bound);
        let mut limits = ListenerConfig::default();
        limits.admission = Some(zmux::Admission::prefix_auth(
            verifier,
            zmux::PrefixRejection::Fallback,
        ));
        let listener = Listener::new(Config::default(), limits).unwrap();
        let endpoint = zmux_http::Endpoint::new(listener.clone(), Options::default()).unwrap();
        let (addr, serving) = tls_server(endpoint, acceptor).await;
        let https = Options::default()
            .with_https(true)
            .with_credential(Arc::new(auth));
        let h2 = h2_over(
            tls_conn(&connector, TcpStream::connect(addr).await.unwrap(), b"h2").await,
            https.clone(),
        )
        .await
        .unwrap();
        let cs = Session::start(
            h2.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
            zmux::Role::Client,
            Config::default(),
        )
        .await
        .unwrap();
        let ss = tokio::time::timeout(Duration::from_secs(10), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let io = http1_over(
            tls_conn(
                &connector,
                TcpStream::connect(addr).await.unwrap(),
                b"http/1.1",
            )
            .await,
            &https,
        )
        .await
        .unwrap();
        let cs1 = Session::start(io, zmux::Role::Client, Config::default())
            .await
            .unwrap();
        assert_eq!(listener.stats().admission.accepted, 2);
        drop((cs, cs1, ss));
        listener.close();
        serving.await.unwrap();
    });
}

/// A connection of another TLS stack: nothing recognises its type.
struct OtherTls(TlsConnection);

impl tokio::io::AsyncRead for OtherTls {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for OtherTls {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Over another TLS stack a bearer ticket goes out on the caller's word
/// that the connection is encrypted, on a streaming, a split and an HTTP/2
/// carrier, and on none without it.
#[test]
fn a_bearer_ticket_passes_over_another_tls_stack() {
    support::run(2, 90, || async {
        let (connector, acceptor) = tls();
        let (auth, verifier) = ticket::fixture(zmux::PrefixBinding::Encrypted);
        let mut limits = ListenerConfig::default();
        limits.admission = Some(zmux::Admission::prefix_auth(
            verifier,
            zmux::PrefixRejection::Fallback,
        ));
        let listener = Listener::new(Config::default(), limits).unwrap();
        let endpoint = zmux_http::Endpoint::new(listener.clone(), Options::default()).unwrap();
        let (addr, serving) = tls_server(endpoint, acceptor).await;
        let options = Options::default()
            .with_https(true)
            .with_credential(Arc::new(auth));
        let conn = async |alpn: &[u8]| {
            OtherTls(tls_conn(&connector, TcpStream::connect(addr).await.unwrap(), alpn).await)
        };
        let split = async |info: zmux::CarrierInfo| {
            let connector = connector.clone();
            let connect = move |_| {
                let (connector, info) = (connector.clone(), info.clone());
                async move {
                    let tcp = TcpStream::connect(addr).await?;
                    Ok((OtherTls(tls_conn(&connector, tcp, b"http/1.1").await), info))
                }
            };
            zmux_http::dial_http1_split_with(connect, "localhost", &options).await
        };
        let streaming = async |info: &zmux::CarrierInfo| {
            zmux_http::dial_http1_over(conn(b"http/1.1").await, "localhost", &options, info).await
        };
        let h2 = async |info: &zmux::CarrierInfo| {
            Http2Connection::handshake(conn(b"h2").await, "localhost", options.clone(), info)
                .await
                .unwrap()
                .open_pipe(&zmux::DialRequest::bidi())
                .await
        };

        let cleartext = zmux::CarrierInfo::new();
        for refused in [
            streaming(&cleartext).await,
            split(cleartext.clone()).await,
            h2(&cleartext).await,
        ] {
            assert_eq!(
                refused.unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
        let encrypted = zmux::CarrierInfo::new().with_encrypted();
        for pipe in [
            streaming(&encrypted).await,
            split(encrypted.clone()).await,
            h2(&encrypted).await,
        ] {
            let pipe = pipe.unwrap();
            assert!(pipe.bound_exporter().is_none());
            let session = Session::start(pipe, zmux::Role::Client, Config::default())
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(10), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let _ = session.close(zmux::VarInt::ZERO, b"").await;
        }
        listener.close();
        serving.await.unwrap();
    });
}

#[cfg(unix)]
#[tokio::test]
async fn timer_reads_http_response_before_reactor_wake() {
    timer_response(b"http/1.1", false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn timer_reads_h2_response_before_reactor_wake() {
    timer_response(b"h2", false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn timer_reads_first_http_response_before_reactor_wake() {
    timer_response(b"http/1.1", true).await;
}

#[cfg(unix)]
#[tokio::test]
async fn timer_reads_first_h2_response_before_reactor_wake() {
    timer_response(b"h2", true).await;
}

/// Blocks the runtime on purpose: its reactor must not see the bytes before the
/// timer read does. A slow host can stretch the loopback delay.
#[cfg(unix)]
fn wait_for_input(socket: &std::net::TcpStream) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while socket.peek(&mut [0]).map_or(true, |n| n == 0) {
        assert!(
            std::time::Instant::now() < deadline,
            "the bytes never arrived"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(unix)]
async fn timer_response(alpn: &'static [u8], first: bool) {
    use std::task::{Context, Poll, Waker};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (connector, acceptor) = tls();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let socket = TcpStream::connect(addr).await.unwrap().into_std().unwrap();
    let observe = socket.try_clone().unwrap();
    let socket = TcpStream::from_std(socket).unwrap();
    let (client, mut peer) = tokio::join!(tls_conn(&connector, socket, alpn), async {
        let (socket, _) = tcp.accept().await.unwrap();
        socket.set_nodelay(true).unwrap();
        acceptor.accept(socket).await.unwrap()
    });
    let options = Options::default().with_https(true);
    let (mut pipe, opening, reply): (_, &[u8], &[u8]) = if alpn == b"h2" {
        let h2 = h2_over(client, options).await.unwrap();
        let pipe = h2.open_pipe(&zmux::DialRequest::bidi()).await.unwrap();
        let mut preface = [0; 24];
        peer.read_exact(&mut preface).await.unwrap();
        loop {
            let mut header = [0; 9];
            peer.read_exact(&mut header).await.unwrap();
            let len = u32::from_be_bytes([0, header[0], header[1], header[2]]);
            peer.read_exact(&mut vec![0; len as usize]).await.unwrap();
            if header[3] == 1 {
                break;
            }
        }
        // SETTINGS, indexed :status 200 and one DATA byte on stream 1.
        (
            pipe,
            b"\0\0\0\x04\0\0\0\0\0\0\0\x01\x01\x04\0\0\0\x01\x88\0\0\x01\0\0\0\0\0\x01a",
            b"\0\0\x05\0\0\0\0\0\x01reply",
        )
    } else {
        let pipe = http1_over(client, &options).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(peer.read_u8().await.unwrap());
        }
        (
            pipe,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n",
            b"5\r\nreply\r\n",
        )
    };
    let mut buf = Vec::new();
    if !first {
        peer.write_all(opening).await.unwrap();
        peer.flush().await.unwrap();
        assert_eq!(pipe.read_handshake(&mut buf).await.unwrap(), 1);
    }
    let mut read = std::pin::pin!(pipe.read_handshake(&mut buf));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(read.as_mut().poll(&mut cx).is_pending());
    peer.write_all(if first { opening } else { reply })
        .await
        .unwrap();
    peer.flush().await.unwrap();
    assert!(read.as_mut().poll(&mut cx).is_pending());
    wait_for_input(&observe);
    let result = zmux::__private::with_timer_input(|| read.as_mut().poll(&mut cx));
    assert_eq!(
        observe.peek(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    // Hyper forwards HTTP/2 response heads from a separate per-stream
    // task. The socket must be drained even if delivery needs that task.
    let n = match result {
        Poll::Pending if first && alpn == b"h2" => read.await.unwrap(),
        Poll::Ready(Ok(n)) => n,
        other => panic!("missing response: {other:?}"),
    };
    assert_eq!(n, if first { 1 } else { 5 });
}

/// Answers every request with a 308 to the same target at `https`, one
/// without the field `x-gateway: key` with a 401.
async fn upgrading_front(
    https: std::net::SocketAddr,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut conn, _) = tcp.accept().await.unwrap();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(b) = conn.read_u8().await else { return };
                    head.push(b);
                }
                let head = String::from_utf8(head).unwrap();
                let target = head.split(' ').nth(1).unwrap();
                let status = if head.contains("x-gateway: key\r\n") {
                    format!(
                        "308 Permanent Redirect\r\nLocation: https://localhost:{}{target}",
                        https.port()
                    )
                } else {
                    "401 Unauthorized".to_owned()
                };
                let r =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = conn.write_all(r.as_bytes()).await;
                let _ = conn.shutdown().await;
                let rest = tokio::io::copy(&mut conn, &mut tokio::io::sink()).await;
                drop(rest);
            });
        }
    });
    (addr, task)
}

/// A carrier configured with an `http` URL follows the server's redirect to
/// `https` on the same host: `connect` is asked for the secure origin, and
/// every request has the fields of `headers`. Without a `connect` that makes
/// TLS connections the redirect is refused and says so.
#[test]
fn an_http_url_is_upgraded_to_https() {
    support::run(2, 90, || async {
        let (connector, acceptor) = tls();
        let listener = Listener::new(Config::default(), ListenerConfig::default()).unwrap();
        let exchange_options = zmux_http::ExchangeOptions::default().with_psk(*b"a shared secret");
        let exchange = zmux_http::ExchangeServer::new(&listener, exchange_options.clone()).unwrap();
        let options = Options::default().with_exchange(exchange);
        let endpoint = zmux_http::Endpoint::new(listener.clone(), options).unwrap();
        let (https, serving) = tls_server(endpoint, acceptor).await;
        let (front, fronting) = upgrading_front(https).await;
        let headers = http::HeaderMap::from_iter([(
            http::HeaderName::from_static("x-gateway"),
            http::HeaderValue::from_static("key"),
        )]);
        let options = Options::default().with_headers(headers.clone());
        let exchange_options = exchange_options.with_headers(headers);
        let authority = format!("localhost:{}", front.port());

        for kind in ["streaming", "split", "exchange"] {
            let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
            let (connector, origins) = (connector.clone(), asked.clone());
            let connect = move |origin: zmux::adapter::redirect::Origin| {
                let connector = connector.clone();
                origins.lock().unwrap().push(origin.clone());
                async move {
                    let tcp = TcpStream::connect(("127.0.0.1", origin.port())).await?;
                    let io: Box<dyn Duplex> = if origin.secure {
                        Box::new(tls_conn(&connector, tcp, b"http/1.1").await)
                    } else {
                        Box::new(tcp)
                    };
                    Ok((io, zmux::CarrierInfo::new()))
                }
            };
            let candidate = match kind {
                "streaming" => zmux_http::candidate(connect, &authority, &options),
                "split" => zmux_http::candidate_split(connect, &authority, &options),
                _ => zmux_http::candidate_exchange(connect, &authority, &exchange_options),
            };
            let pipe = candidate
                .opener()
                .unwrap()
                .open(zmux::OpenRequest::bootstrap(
                    zmux::AttemptId(1),
                    std::time::Instant::now() + zmux::DEFAULT_HANDSHAKE_TIMEOUT,
                    None,
                ))
                .await
                .carriers
                .pop()
                .unwrap();
            let (client, server) = tokio::time::timeout(Duration::from_secs(20), async {
                tokio::join!(
                    Session::start(pipe, zmux::Role::Client, Config::default()),
                    listener.accept()
                )
            })
            .await
            .unwrap_or_else(|_| panic!("{kind}: in time"));
            let (client, server) = (client.unwrap(), server.unwrap());
            let (mut send, _recv) = client.open_bi(None).await.unwrap();
            send.write_all(b"hello").await.unwrap();
            send.finish().unwrap();
            let (_send, mut recv) = server.accept_bi().await.unwrap();
            assert_eq!(recv.read_to_end(16).await.unwrap(), b"hello", "{kind}");
            let _ = client.close(zmux::VarInt::ZERO, b"").await;
            let asked = asked.lock().unwrap();
            let secure = asked.iter().filter(|o| o.secure).count();
            assert!(!asked[0].secure && secure > 0, "{kind}: {asked:?}");
            assert!(
                asked.iter().all(|o| o.host() == "localhost"
                    && o.port() == if o.secure { https.port() } else { front.port() }),
                "{kind}: {asked:?}"
            );
        }

        let refusals = [
            zmux_http::dial_http1(&authority, &options).await.unwrap(),
            zmux_http::dial_exchange(&authority, &exchange_options).unwrap(),
        ];
        for mut io in refusals {
            let _ = io.write_handshake(b"x").await;
            let e = io.read_handshake(&mut Vec::new()).await.unwrap_err();
            let e = std::error::Error::source(&e)
                .and_then(|e| e.downcast_ref::<zmux::adapter::redirect::RedirectError>())
                .unwrap_or_else(|| panic!("not a redirect error: {e}"));
            assert_eq!(e.reason, "the carrier's connections carry no TLS");
        }
        fronting.abort();
        serving.abort();
    });
}

/// A connection of either scheme.
trait Duplex: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Duplex for T {}

/// A field the carrier sets itself, or one that frames the message, fails
/// the request and is named.
#[tokio::test]
async fn headers_that_conflict_with_the_carrier_are_refused() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap().to_string();
    for name in ["host", "content-length", "zmux-pipe-pair"] {
        let headers = http::HeaderMap::from_iter([(
            http::HeaderName::from_static(name),
            http::HeaderValue::from_static("1"),
        )]);
        let options = Options::default().with_headers(headers);
        let e = zmux_http::dial_http1(&addr, &options).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
        assert!(e.to_string().contains(name), "{e}");
    }
    let headers = http::HeaderMap::from_iter([(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain"),
    )]);
    let options = zmux_http::ExchangeOptions::default()
        .with_psk(*b"a shared secret")
        .with_headers(headers);
    let mut io = zmux_http::dial_exchange(&addr, &options).unwrap();
    let e = io.read_handshake(&mut Vec::new()).await.unwrap_err();
    assert!(e.to_string().contains("content-type"), "{e}");
}
