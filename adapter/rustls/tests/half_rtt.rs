//! The server's parameters as TLS 1.3 half-RTT data ([`zmux_rustls::serve`]):
//! they reach the client with the server's handshake flight, before the
//! client's Finished, so before the server's handshake completes; the
//! session configuration sees the client's server name and the chosen
//! application protocol; a carrier that joins discards them and the join
//! succeeds; a carrier refused at its classification drops the session
//! presented on it, and the listener goes on.
#![allow(
    deprecated,
    reason = "rustls deprecates its ring provider for lacking post-quantum groups; zmux tests use ring to avoid a C toolchain"
)]

#[path = "../../test-support/tls.rs"]
mod tls;

use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zmux::{Config, Listener, ListenerConfig, PipeAuth, PipeOptions, RecordMode};

/// A client and a server configuration for "localhost", with `alpn`.
fn configs(alpn: &[&[u8]]) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let (client, server) = tls::configs("localhost", alpn.iter().map(|a| a.to_vec()).collect());
    (Arc::new(client), Arc::new(server))
}

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
        exporter: true,
        end_to_end: true,
        ..Default::default()
    };
    c.security.allow_record_mode = Some(zmux::AllowRecordMode::new(|_, _, _| true));
    c
}

/// A listener served by `zmux_rustls::serve` on loopback, and its address.
async fn serving(
    listener: &Listener,
    tls: Arc<rustls::ServerConfig>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    (
        addr,
        tokio::spawn(zmux_rustls::serve(listener.clone(), tcp, tls)),
    )
}

/// Bounds a step that must end on its own; a watchdog, not a wait.
async fn bounded<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), f)
        .await
        .expect("watchdog")
}

/// A session over a new TLS connection to `addr` ([`zmux_rustls::connect`]).
async fn connect_to(
    addr: std::net::SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    options: &zmux_rustls::Options,
) -> Result<zmux::Session, zmux::ConnectError> {
    bounded(Box::pin(async {
        let pipe = zmux_rustls::dial(addr, "localhost", tls, options)
            .await
            .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
        zmux::Session::start(pipe, zmux::Role::Client, config()).await
    }))
    .await
}

/// A rustls client driven by hand: once its `ClientHello` is written, it
/// only reads, so it never sends its Finished and the server's handshake
/// cannot complete. The server's application data arrives all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parameters_arrive_before_the_server_completes() {
    let (client_tls, server_tls) = configs(&[b"zmux"]);
    let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
    let (addr, serve) = serving(&listener, server_tls).await;
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let mut conn =
        rustls::ClientConnection::new(client_tls, "localhost".try_into().unwrap()).unwrap();
    let mut hello = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut hello).unwrap();
    }
    tcp.write_all(&hello).await.unwrap();
    let mut plain = Vec::new();
    bounded(async {
        let mut buf = vec![0; 1 << 16];
        while plain.is_empty() {
            let n = tcp.read(&mut buf).await.unwrap();
            assert_ne!(n, 0, "the server ended before its parameters");
            conn.read_tls(&mut &buf[..n]).unwrap();
            conn.process_new_packets().unwrap();
            match conn.reader().read_to_end(&mut plain) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("{e}"),
            }
        }
    })
    .await;
    // The client's Finished is still with the client: nothing but its
    // `ClientHello` left it.
    assert!(conn.wants_write());
    // A QX_TRANSPORT_PARAMETERS record: a byte-stream record whose frame
    // type follows its length.
    assert!(plain.len() > 8, "{plain:?}");
    assert_eq!(listener.stats().sessions, 0);
    drop((tcp, conn));
    listener.close();
    serve.await.unwrap();
}

/// The offered configuration and the session configuration each see the
/// client's server name and the protocol the server chose, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_session_configuration_sees_sni_and_alpn() {
    let (client_tls, server_tls) = configs(&[b"other", b"zmux"]);
    let seen: Arc<Mutex<Vec<zmux::CarrierInfo>>> = Arc::default();
    let mut limits = ListenerConfig::default();
    let s = seen.clone();
    limits.offer_config = Some(zmux::OfferConfigFn::new(move |request| {
        assert!(request.layer.is_none());
        s.lock().unwrap().push(request.carrier.info.clone());
        Ok(None)
    }));
    let s = seen.clone();
    limits.session_config = Some(zmux::SessionConfigFn::new(move |request| {
        s.lock().unwrap().push(request.carrier.info.clone());
        Ok(None)
    }));
    let listener = Listener::new(config(), limits).unwrap();
    let (addr, serve) = serving(&listener, server_tls).await;
    let mut client_tls = (*client_tls).clone();
    client_tls.alpn_protocols = vec![b"zmux".to_vec()];
    let client = connect_to(addr, Arc::new(client_tls), &zmux_rustls::Options::new())
        .await
        .unwrap();
    let server = bounded(listener.accept()).await.unwrap();
    assert_eq!(server.info().protocol.as_deref(), Some("zmux"));
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        for tls in seen.iter() {
            assert_eq!(tls.alpn.as_deref(), Some(&b"zmux"[..]));
            assert_eq!(tls.server_name.as_deref(), Some("localhost"));
        }
    }
    let echo = tokio::spawn(async move {
        let (mut send, mut recv) = server.accept_bi().await.unwrap();
        let data = recv.read_to_end(1 << 16).await.unwrap();
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
        server
    });
    let (mut send, mut recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"half-rtt").await.unwrap();
    send.finish().unwrap();
    assert_eq!(
        bounded(recv.read_to_end(1 << 16)).await.unwrap(),
        b"half-rtt"
    );
    drop(bounded(echo).await.unwrap());
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    listener.close();
    serve.await.unwrap();
}

/// A join carrier gets the parameters a new session would have, like
/// every new carrier; the joiner discards them and its join is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_join_discards_the_parameters() {
    let (client_tls, server_tls) = configs(&[b"zmux"]);
    let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
    let (addr, serve) = serving(&listener, server_tls).await;
    let options = zmux_rustls::Options::new();
    let client = connect_to(addr, client_tls.clone(), &options)
        .await
        .unwrap();
    let server = bounded(listener.accept()).await.unwrap();
    let carrier = bounded(zmux_rustls::dial(addr, "localhost", client_tls, &options))
        .await
        .unwrap();
    let pipe = client
        .test_begin_join(
            carrier,
            &PipeOptions::default().with_record_mode(RecordMode::Bound),
        )
        .unwrap();
    bounded(pipe.wait_attached()).await.unwrap();
    assert_eq!(listener.stats().joins, 1);
    assert_eq!(listener.stats().sessions, 1);
    drop(server);
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    listener.close();
    serve.await.unwrap();
}

/// A carrier whose first bytes are no zmux carrier is refused after its
/// parameters left: the session presented on it is dropped, nothing
/// starts, and the next carrier starts a session as usual.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_carrier_drops_the_presented_session() {
    let (client_tls, server_tls) = configs(&[b"zmux"]);
    let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
    let (addr, serve) = serving(&listener, server_tls).await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = bounded(
        tokio_rustls::TlsConnector::from(client_tls.clone())
            .connect("localhost".try_into().unwrap(), tcp),
    )
    .await
    .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    tls.flush().await.unwrap();
    let mut read = Vec::new();
    // The parameters, then the end: the carrier is closed.
    let _ = bounded(tls.read_to_end(&mut read)).await;
    assert_ne!(read, b"");
    // The carrier's handler returns once this end is gone too.
    drop(tls);
    bounded(async {
        while listener.stats().rejected == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let stats = listener.stats();
    assert_eq!((stats.sessions, stats.rejected), (0, 1));
    let client = connect_to(addr, client_tls, &zmux_rustls::Options::new())
        .await
        .unwrap();
    let server = bounded(listener.accept()).await.unwrap();
    assert_eq!(listener.stats().sessions, 1);
    drop(server);
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    listener.close();
    serve.await.unwrap();
}

/// A drain keeps the early offer and refuses the session at classification.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_draining_listener_refuses_after_its_parameters() {
    let (client_tls, server_tls) = configs(&[b"zmux"]);
    let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
    let (addr, serve) = serving(&listener, server_tls).await;
    listener.drain(b"maintenance");
    let options = zmux_rustls::Options::new();
    let refused = connect_to(addr, client_tls.clone(), &options).await;
    let error = match refused {
        Ok(session) => bounded(session.closing()).await,
        Err(zmux::ConnectError::SessionLost(error)) => error,
        Err(error) => panic!("unexpected error {error:?}"),
    };
    assert!(
        matches!(error, zmux::SessionError::TransportClosed {code, reason, remote:true,..} if code == zmux::TransportErrorCode::CONNECTION_REFUSED && reason.as_ref() == b"maintenance")
    );
    assert_eq!(listener.stats().sessions, 0);
    listener.undrain();
    let client = connect_to(addr, client_tls, &options).await.unwrap();
    let server = bounded(listener.accept()).await.unwrap();
    drop(server);
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    listener.close();
    serve.await.unwrap();
}

/// A `HelloRetryRequest` leaves the offer to the completed carrier.
#[tokio::test]
async fn hello_retry_defers_the_parameters_until_the_actual_alpn_is_available() {
    use rustls::HandshakeKind;
    use rustls::crypto::ring::kx_group::SECP256R1;

    let (client_tls, server_tls) = name_configs(&["localhost"], &[SECP256R1]);
    let (seen, mut chosen) = tokio::sync::mpsc::unbounded_channel();
    let mut limits = ListenerConfig::default();
    limits.offer_config = Some(zmux::OfferConfigFn::new(move |request| {
        seen.send(request.carrier.info.clone()).unwrap();
        Ok(None)
    }));
    let listener = Listener::new(config(), limits).unwrap();
    let (addr, serve) = serving(&listener, server_tls).await;

    // The client initially sends an X25519 key share. Read through the retry
    // while withholding the second ClientHello from the server.
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let mut conn =
        rustls::ClientConnection::new(client_tls.clone(), "localhost".try_into().unwrap()).unwrap();
    let mut hello = Vec::new();
    conn.write_tls(&mut hello).unwrap();
    tcp.write_all(&hello).await.unwrap();
    bounded(async {
        let mut buf = vec![0; 1 << 16];
        while !conn.wants_write() {
            let n = tcp.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            conn.read_tls(&mut &buf[..n]).unwrap();
            conn.process_new_packets().unwrap();
        }
    })
    .await;
    assert_eq!(
        conn.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert!(conn.alpn_protocol().is_none());
    assert!(chosen.try_recv().is_err());
    drop(tcp);

    let tls = bounded(tokio_rustls::TlsConnector::from(client_tls).connect(
        "localhost".try_into().unwrap(),
        TcpStream::connect(addr).await.unwrap(),
    ))
    .await
    .unwrap();
    assert_eq!(
        tls.get_ref().1.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    let client = bounded(zmux::Session::start(
        zmux_rustls::over_tcp(tls),
        zmux::Role::Client,
        config(),
    ))
    .await
    .unwrap();
    let server = bounded(listener.accept()).await.unwrap();
    assert_eq!(server.info().protocol.as_deref(), Some("zmux"));
    let state = chosen.try_recv().unwrap();
    assert_eq!(state.alpn.as_deref(), Some(b"zmux".as_slice()));
    assert_eq!(state.server_name.as_deref(), Some("localhost"));
    assert!(chosen.try_recv().is_err());
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    listener.close();
    serve.await.unwrap();
}

/// Configurations for the given certificate names and server key exchange groups.
fn name_configs(
    names: &[&str],
    groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = groups.to_vec();
    let cert = zmux_testcert::self_signed(
        names
            .iter()
            .map(|n| (*n).to_owned())
            .collect::<Vec<String>>(),
    )
    .unwrap();
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    server.alpn_protocols = vec![b"zmux".to_vec()];
    (
        Arc::new(tls::client_for(der, vec![b"zmux".to_vec()])),
        Arc::new(server),
    )
}

/// An offered configuration that selects by server name: the half-RTT
/// parameters are the chosen configuration's (the second name's session offers no
/// multipath), and they still leave before the client's Finished.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_parameters_follow_the_configuration_chosen_by_sni() {
    let (client_tls, server_tls) = name_configs(
        &["a.test", "b.test"],
        rustls::crypto::ring::DEFAULT_KX_GROUPS,
    );
    let mut limits = ListenerConfig::default();
    limits.offer_config = Some(zmux::OfferConfigFn::new(|request| {
        let single = request.carrier.info.server_name.as_deref() == Some("b.test");
        Ok(single.then(|| {
            let mut single = config();
            single.multipath.steady_attachments = 1;
            single
        }))
    }));
    let listener = Listener::new(config(), limits).unwrap();
    let (addr, serve) = serving(&listener, server_tls).await;
    for (name, expected) in [
        ("a.test", zmux::Multipath::InUse),
        ("b.test", zmux::Multipath::PeerDeclined),
    ] {
        // The earliest point: before the client's Finished.
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let mut conn =
            rustls::ClientConnection::new(client_tls.clone(), name.try_into().unwrap()).unwrap();
        let mut hello = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut hello).unwrap();
        }
        tcp.write_all(&hello).await.unwrap();
        let mut plain = Vec::new();
        bounded(async {
            let mut buf = vec![0; 1 << 16];
            while plain.is_empty() {
                let n = tcp.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                conn.read_tls(&mut &buf[..n]).unwrap();
                conn.process_new_packets().unwrap();
                let _ = conn.reader().read_to_end(&mut plain);
            }
        })
        .await;
        assert!(conn.wants_write());
        drop((tcp, conn));
        // The parameters are the chosen configuration's.
        let client = bounded(Box::pin(async {
            let pipe =
                zmux_rustls::dial(addr, name, client_tls.clone(), &zmux_rustls::Options::new())
                    .await
                    .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
            zmux::Session::start(pipe, zmux::Role::Client, config()).await
        }))
        .await
        .unwrap();
        let server = bounded(listener.accept()).await.unwrap();
        assert_eq!(client.info().multipath, expected, "{name}");
        drop(server);
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
    }
    listener.close();
    serve.await.unwrap();
}
