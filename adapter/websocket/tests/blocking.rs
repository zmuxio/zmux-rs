//! The blocking WebSocket carriers over loopback, with each other and with
//! the asynchronous ones.

#![cfg(feature = "blocking")]

#[path = "../../test-support/ticket.rs"]
mod ticket;
#[path = "../../test-support/tls.rs"]
mod tls;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use tokio_tungstenite::tungstenite::{self, Message, client::IntoClientRequest};
use zmux::blocking::{Fallback, Listener, ListenerHooks, PipeIo, Session};
use zmux::{
    Admission, AdmissionVerdict, CarrierInfo, Config, ListenerConfig, PipeAuth, PipeOptions,
    PrefixBinding, PrefixRejection, Role,
};
use zmux_websocket::{Options, blocking};

const WATCHDOG: Duration = Duration::from_secs(30);

fn serving(limits: ListenerConfig, hooks: ListenerHooks) -> (Listener, SocketAddr) {
    let listener = Listener::new(Config::default(), limits, hooks).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap();
    let l = listener.clone();
    thread::spawn(move || blocking::serve(&l, &tcp, Options::default()));
    (listener, addr)
}

fn admitting(admission: Admission) -> ListenerConfig {
    let mut limits = ListenerConfig::default();
    limits.admission = Some(admission);
    limits
}

fn accept(listener: &Listener) -> Session {
    listener.accept_timeout(WATCHDOG).unwrap().unwrap()
}

fn start(addr: SocketAddr, options: &Options) -> Session {
    let pipe = blocking::dial(format!("ws://{addr}/zmux"), options).unwrap();
    let client = Session::start(pipe, Role::Client, Config::default()).unwrap();
    client.established_timeout(WATCHDOG).unwrap();
    client
}

/// More than the socket buffers hold, both ways at once: neither end's
/// reader waits for its writer.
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
fn a_session_both_ways() {
    let (listener, addr) = serving(ListenerConfig::default(), ListenerHooks::default());
    let client = start(addr, &Options::default());
    let server = accept(&listener);
    assert_eq!(server.info().protocol.as_deref(), Some("qmux-02"));
    assert_eq!(client.info().protocol.as_deref(), Some("qmux-02"));
    exchange(&client, &server);
    client.close(zmux::VarInt::ZERO, b"").unwrap();
    server.closed().unwrap();
    listener.close();
}

/// The connection's exporter binds a further carrier, over TLS.
#[test]
fn a_bound_join_over_tls() {
    let config = || {
        Config::multipath(PipeAuth {
            exporter: true,
            end_to_end: true,
            ..PipeAuth::default()
        })
    };
    let (client_tls, server_tls) = tls::configs("localhost", vec![b"http/1.1".to_vec()]);
    let client_tls = Arc::new(client_tls);
    let listener = Listener::new(
        config(),
        ListenerConfig::default(),
        ListenerHooks::default(),
    )
    .unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("wss://localhost:{}/", tcp.local_addr().unwrap().port());
    let l = listener.clone();
    thread::spawn(move || blocking::serve_tls(&l, &tcp, Arc::new(server_tls), Options::default()));
    let dial = || blocking::dial_tls(&url, &client_tls, &Options::default()).unwrap();
    let client = Session::start(dial(), Role::Client, config()).unwrap();
    let server = accept(&listener);
    client.established_timeout(WATCHDOG).unwrap();
    assert_eq!(server.info().protocol.as_deref(), Some("qmux-02"));
    exchange(&client, &server);
    let pipe = client.add_pipe(dial(), PipeOptions::new()).unwrap();
    pipe.wait_joined().unwrap();
    assert_eq!(listener.stats().joins, 1);
    listener.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_asynchronous_client_on_a_blocking_server() {
    let (listener, addr) = serving(ListenerConfig::default(), ListenerHooks::default());
    let pipe = zmux_websocket::dial(format!("ws://{addr}/"), &Options::default())
        .await
        .unwrap();
    let client = zmux::Session::start(pipe, Role::Client, Config::default())
        .await
        .unwrap();
    let l = listener.clone();
    let echo = thread::spawn(move || {
        let server = accept(&l);
        let (mut send, mut recv) = server.accept_bi().unwrap();
        let data = recv.read_to_end(64).unwrap();
        send.write_all(&data).unwrap();
        send.finish().unwrap();
        server.closed().unwrap();
    });
    let (mut send, mut recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"over http").await.unwrap();
    send.finish().unwrap();
    assert_eq!(recv.read_to_end(64).await.unwrap(), b"over http");
    client.close(zmux::VarInt::ZERO, b"").await.unwrap();
    tokio::task::spawn_blocking(move || echo.join().unwrap())
        .await
        .unwrap();
    listener.close();
}

/// A ticket bound to the TLS connection is admitted; without one the
/// request is answered as any other.
#[test]
fn a_ticket_in_the_request_head_is_admitted() {
    let (client_tls, server_tls) = tls::configs("localhost", vec![b"http/1.1".to_vec()]);
    let client_tls = Arc::new(client_tls);
    let (auth, verifier) = ticket::fixture(PrefixBinding::Bound);
    let admission = Admission::prefix_auth(verifier, PrefixRejection::Fallback);
    let listener = Listener::new(
        Config::default(),
        admitting(admission),
        ListenerHooks::default(),
    )
    .unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("wss://localhost:{}/", tcp.local_addr().unwrap().port());
    let l = listener.clone();
    thread::spawn(move || blocking::serve_tls(&l, &tcp, Arc::new(server_tls), Options::default()));
    let error = blocking::dial_tls(&url, &client_tls, &Options::new()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    assert!(error.to_string().contains("404"), "{error}");
    let options = Options::new().with_credential(Arc::new(auth));
    let pipe = blocking::dial_tls(&url, &client_tls, &options).unwrap();
    let client = Session::start(pipe, Role::Client, Config::default()).unwrap();
    let server = accept(&listener);
    client.established_timeout(WATCHDOG).unwrap();
    assert!(server.security().bound_prefix_principal().is_some());
    let stats = listener.stats().admission;
    // Without a fallback the refusal is the server's own answer.
    assert_eq!((stats.accepted, stats.stalled), (1, 1));
    listener.close();
}

/// A decision on the head, and one deferred to the first message.
#[test]
fn admissions_of_the_head_and_of_the_carrier() {
    for defer in [false, true] {
        let admission = Admission::new(0, move |info: CarrierInfo, _: &[u8]| {
            let mut host = None;
            info.for_each_header(|name, value| {
                if name == "host" {
                    host = Some(value.to_vec());
                }
            });
            assert!(host.is_some());
            if defer && info.is_head() {
                AdmissionVerdict::Defer
            } else {
                AdmissionVerdict::accept(0)
            }
        });
        let (listener, addr) = serving(admitting(admission), ListenerHooks::default());
        let client = start(addr, &Options::default());
        let _server = accept(&listener);
        assert_eq!(listener.stats().admission.accepted, 1);
        drop(client);
        listener.close();
    }
}

#[test]
fn other_requests_go_to_the_fallback_or_get_an_answer() {
    let (send, taken) = mpsc::channel();
    let fallback = Fallback::new(move |takeover| {
        send.send(takeover.replayed().to_vec()).unwrap();
        let mut writer = takeover.into_pipe().into_halves().writer.unwrap();
        writer
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .unwrap();
    });
    for (hooks, status) in [
        (ListenerHooks::default().with_fallback(fallback), "204"),
        (ListenerHooks::default(), "404"),
    ] {
        let (listener, addr) = serving(ListenerConfig::default(), hooks);
        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(WATCHDOG)).unwrap();
        tcp.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        let mut answer = String::new();
        tcp.read_to_string(&mut answer).unwrap();
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}")),
            "{answer}"
        );
        listener.close();
    }
    let replayed = taken.recv_timeout(WATCHDOG).unwrap();
    assert_eq!(replayed, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
}

/// A redirect to the same host is followed, and bounded.
#[test]
fn a_redirect_is_followed() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap();
    thread::spawn(move || {
        for conn in tcp.incoming() {
            let mut conn = conn.unwrap();
            let _ = conn.read(&mut [0; 4096]).unwrap();
            conn.write_all(b"HTTP/1.1 307 Moved\r\nLocation: /again\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        }
    });
    let options = Options::default().with_max_redirects(2);
    let error = blocking::dial(format!("ws://{addr}/"), &options).unwrap_err();
    assert!(error.to_string().contains("too many redirects"), "{error}");
}

#[test]
fn a_dial_ends_at_its_timeout() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ws://{}/", silent.local_addr().unwrap());
    let options = Options::default().with_timeout(Duration::from_millis(100));
    let error = blocking::dial(url, &options).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
}

type Raw = tungstenite::WebSocket<TcpStream>;

/// A WebSocket whose server side is the fallback's pipe.
fn raw() -> (Listener, Raw, PipeIo) {
    let (send, pipes) = mpsc::channel();
    let fallback = Fallback::new(move |takeover| send.send(takeover.into_pipe()).unwrap());
    let admission = Admission::new(1, |info: CarrierInfo, _: &[u8]| {
        if info.is_head() {
            AdmissionVerdict::Defer
        } else {
            AdmissionVerdict::fallback()
        }
    });
    let hooks = ListenerHooks::default().with_fallback(fallback);
    let (listener, addr) = serving(admitting(admission), hooks);
    let mut request = format!("ws://{addr}/").into_client_request().unwrap();
    request
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", "qmux-02".parse().unwrap());
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(WATCHDOG)).unwrap();
    let (mut ws, _) = tungstenite::client(request, tcp).unwrap();
    ws.send(Message::binary(vec![1, 2, 3])).unwrap();
    let mut pipe = pipes.recv_timeout(WATCHDOG).unwrap();
    let mut first = Vec::new();
    pipe.read_handshake(&mut first).unwrap();
    assert_eq!(first, [1, 2, 3]);
    (listener, ws, pipe)
}

/// A peer that pings on and on while it takes no data gets one answer, to
/// its last ping, once it reads.
#[test]
fn pings_during_a_blocked_write_get_one_answer() {
    const PINGS: u32 = 5000;
    let (listener, mut ws, pipe) = raw();
    let halves = pipe.into_halves();
    let (mut reader, mut writer) = (halves.reader.unwrap(), halves.writer.unwrap());
    let written = Arc::new(AtomicU32::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let writing = {
        let (written, stop) = (written.clone(), stop.clone());
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                writer.write_all(&[7; 16 << 10]).unwrap();
                written.fetch_add(1, Ordering::Relaxed);
            }
            writer.write_all(b"end").unwrap();
            writer
        })
    };
    let mut seen = 0;
    while seen == 0 || written.load(Ordering::Relaxed) != seen {
        seen = written.load(Ordering::Relaxed);
        thread::sleep(Duration::from_millis(200));
    }
    for n in 1..=PINGS {
        ws.send(Message::Ping(n.to_be_bytes().to_vec().into()))
            .unwrap();
    }
    ws.send(Message::binary(b"read".to_vec())).unwrap();
    let mut got = [0; 4];
    reader.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"read");
    stop.store(true, Ordering::Relaxed);
    let mut answers = Vec::new();
    loop {
        match ws.read().unwrap() {
            Message::Pong(data) => answers.push(u32::from_be_bytes((&*data).try_into().unwrap())),
            Message::Binary(data) if *data == *b"end" => break,
            _ => {}
        }
    }
    assert_eq!(answers, [PINGS]);
    writing.join().unwrap();
    listener.close();
}

/// The buffers of a carrier count in the listener's memory budget.
#[test]
fn a_carrier_needs_room_in_the_memory_budget() {
    let mut limits = ListenerConfig::default();
    limits.memory_budget = Some(zmux::MemoryBudget::new(Some(64 << 10)));
    let (listener, addr) = serving(limits, ListenerHooks::default());
    let url = format!("ws://{addr}/zmux");
    blocking::dial(url, &Options::default()).unwrap_err();
    while listener.stats().refused == 0 {
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(listener.stats().setup_failures, 0);
    listener.close();
}

/// A carrier answers pings while it is otherwise idle, and its end is a
/// Close frame.
#[test]
fn an_idle_carrier_answers_pings_and_ends_with_a_close_frame() {
    let (listener, mut ws, mut pipe) = raw();
    let reading = thread::spawn(move || {
        let mut second = Vec::new();
        pipe.read_handshake(&mut second).unwrap();
        pipe.write_handshake(&second).unwrap();
        pipe.shutdown_write();
        // The peer's Close frame, which answers this one, is the end.
        assert_eq!(pipe.read_handshake(&mut second).unwrap(), 0);
    });
    ws.send(Message::Ping(vec![9].into())).unwrap();
    assert_eq!(ws.read().unwrap(), Message::Pong(vec![9].into()));
    ws.send(Message::binary(vec![4])).unwrap();
    assert_eq!(ws.read().unwrap(), Message::binary(vec![4]));
    assert!(matches!(ws.read().unwrap(), Message::Close(_)));
    let _ = ws.flush();
    reading.join().unwrap();
    listener.close();
}
