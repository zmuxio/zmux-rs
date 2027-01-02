//! The blocking TLS carriers over loopback TCP, with each other and with the
//! asynchronous ones.

#![cfg(feature = "blocking")]

#[path = "../../test-support/ticket.rs"]
mod ticket;
#[path = "../../test-support/tls.rs"]
mod tls;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use zmux::blocking::{Listener, ListenerHooks, PipeIo, Session};
use zmux::{Admission, Config, ListenerConfig, PipeAuth, PipeOptions, PrefixBinding, Role};
use zmux_rustls::{Options, blocking};

const WATCHDOG: Duration = Duration::from_secs(30);

type Configs = (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>);

fn configs() -> Configs {
    let (client, server) = tls::configs("localhost", vec![b"qmux-02".to_vec()]);
    (Arc::new(client), Arc::new(server))
}

fn bound() -> Config {
    Config::multipath(PipeAuth {
        exporter: true,
        end_to_end: true,
        ..PipeAuth::default()
    })
}

fn serving(
    config: Config,
    limits: ListenerConfig,
    tls: Arc<rustls::ServerConfig>,
) -> (Listener, SocketAddr) {
    let listener = Listener::new(config, limits, ListenerHooks::default()).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap();
    let l = listener.clone();
    thread::spawn(move || blocking::serve(&l, &tcp, tls));
    (listener, addr)
}

fn accept(listener: &Listener) -> Session {
    listener.accept_timeout(WATCHDOG).unwrap().unwrap()
}

/// More than the socket and TLS buffers hold, both ways at once: neither
/// end's reader waits for its writer.
fn exchange(client: &Session, server: &Session) {
    let data = vec![7; 8 << 20];
    thread::scope(|scope| {
        for session in [client, server] {
            scope.spawn(|| {
                let mut send = session.open_uni(None).unwrap();
                send.write_all(&data).unwrap();
                send.finish().unwrap();
            });
            scope.spawn(|| {
                let mut recv = session.accept_uni().unwrap();
                assert!(recv.read_to_end(data.len()).unwrap() == data);
            });
        }
    });
}

#[test]
fn a_session_and_a_bound_join() {
    let (client_tls, server_tls) = configs();
    let (listener, addr) = serving(bound(), ListenerConfig::default(), server_tls);
    let target = addr.to_string();
    let dial = || {
        blocking::dial(
            target.as_str(),
            "localhost",
            client_tls.clone(),
            &Options::new(),
        )
        .unwrap()
    };
    let client = Session::start(dial(), Role::Client, bound()).unwrap();
    let server = accept(&listener);
    client.established_timeout(WATCHDOG).unwrap();
    assert_eq!(server.info().protocol.as_deref(), Some("qmux-02"));
    let state = server.info().tls.expect("the TLS handshake");
    assert_eq!(state.server_name.as_deref(), Some("localhost"));
    exchange(&client, &server);
    let pipe = client.add_pipe(dial(), PipeOptions::new()).unwrap();
    pipe.wait_joined().unwrap();
    client.close(zmux::VarInt::ZERO, b"").unwrap();
    server.closed().unwrap();
    listener.close();
}

#[test]
fn a_bound_ticket_is_admitted_over_its_own_connection() {
    let (client_tls, server_tls) = configs();
    let (auth, verifier) = ticket::fixture(PrefixBinding::Bound);
    let mut limits = ListenerConfig::default();
    limits.admission = Some(Admission::prefix_auth(
        verifier,
        zmux::PrefixRejection::Close,
    ));
    let (listener, addr) = serving(Config::default(), limits, server_tls);
    let options = Options::new().with_credential(Arc::new(auth));
    let pipe = blocking::dial(addr, "localhost", client_tls, &options).unwrap();
    let client = Session::start(pipe, Role::Client, Config::default()).unwrap();
    let server = accept(&listener);
    client.established_timeout(WATCHDOG).unwrap();
    assert!(server.security().bound_prefix_principal().is_some());
    assert_eq!(listener.stats().admission.accepted, 1);
    listener.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_asynchronous_client_on_a_blocking_server() {
    let (client_tls, server_tls) = configs();
    let (listener, addr) = serving(Config::default(), ListenerConfig::default(), server_tls);
    let pipe = zmux_rustls::dial(addr, "localhost", client_tls, &Options::new())
        .await
        .unwrap();
    let client = zmux::Session::start(pipe, Role::Client, Config::default())
        .await
        .unwrap();
    let l = listener.clone();
    let echo = thread::spawn(move || {
        let (mut send, mut recv) = accept(&l).accept_bi().unwrap();
        let data = recv.read_to_end(64).unwrap();
        send.write_all(&data).unwrap();
        send.finish().unwrap();
        // Kept until the peer has read it.
        let _ = send.stopped();
    });
    let (mut send, mut recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"over tls").await.unwrap();
    send.finish().unwrap();
    assert_eq!(recv.read_to_end(64).await.unwrap(), b"over tls");
    client.close(zmux::VarInt::ZERO, b"").await.unwrap();
    tokio::task::spawn_blocking(move || echo.join().unwrap())
        .await
        .unwrap();
    listener.close();
}

/// A connection cut without `close_notify` is a failure, never an end.
#[test]
fn an_end_without_close_notify_is_an_error() {
    let (client_tls, server_tls) = configs();
    for graceful in [true, false] {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp.local_addr().unwrap();
        let server_tls = server_tls.clone();
        let server = thread::spawn(move || {
            let (pipe, _) =
                blocking::server(PipeIo::from_tcp(tcp.accept().unwrap().0), server_tls).unwrap();
            let mut pipe = pipe;
            pipe.write_handshake(b"last words").unwrap();
            if graceful {
                pipe.shutdown_write();
            }
        });
        let pipe = blocking::dial(addr, "localhost", client_tls.clone(), &Options::new()).unwrap();
        let mut reader = pipe.into_halves().reader.unwrap();
        let mut got = Vec::new();
        let end = reader.read_to_end(&mut got);
        assert_eq!(got, b"last words");
        assert_eq!(end.is_ok(), graceful, "{end:?}");
        server.join().unwrap();
    }
}

/// The peer of a record that does not decrypt is told so.
#[test]
fn a_bad_record_is_answered_with_an_alert() {
    let (client_tls, server_tls) = configs();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut socket = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
    socket.set_read_timeout(Some(WATCHDOG)).unwrap();
    let server = thread::spawn(move || {
        // The record may arrive with the end of the handshake.
        let accepted = blocking::server(PipeIo::from_tcp(tcp.accept().unwrap().0), server_tls);
        let error = match accepted {
            Ok((pipe, _)) => {
                let mut reader = pipe.into_halves().reader.unwrap();
                reader.read(&mut [0; 16]).unwrap_err()
            }
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    });
    let name = "localhost".try_into().unwrap();
    let mut client = rustls::ClientConnection::new(client_tls, name).unwrap();
    while client.is_handshaking() {
        client.complete_io(&mut socket).unwrap();
    }
    let mut record = vec![23, 3, 3, 0, 32];
    record.extend([0; 32]);
    socket.write_all(&record).unwrap();
    let error = loop {
        assert_ne!(client.read_tls(&mut socket).unwrap(), 0, "no alert");
        if let Err(error) = client.process_new_packets() {
            break error;
        }
    };
    assert!(
        matches!(error, rustls::Error::AlertReceived(_)),
        "{error:?}"
    );
    server.join().unwrap();
}

#[test]
fn a_dial_ends_at_its_timeout() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut options = Options::new();
    options.timeout = Duration::from_millis(100);
    let addr = silent.local_addr().unwrap();
    let error = blocking::dial(addr, "localhost", configs().0, &options).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
}

#[test]
fn a_failed_handshake_is_counted() {
    let (_, server_tls) = configs();
    let (listener, addr) = serving(Config::default(), ListenerConfig::default(), server_tls);
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let _ = tcp.read_to_end(&mut Vec::new());
    while listener.stats().setup_failures == 0 {
        thread::sleep(Duration::from_millis(1));
    }
    listener.close();
}
