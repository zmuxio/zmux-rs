//! Establish and the listener of the std driver, together and against the tokio driver.

#![allow(
    clippy::many_single_char_names,
    reason = "l, c, a and b name the listener, client config and duplex ends throughout"
)]

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zmux::__private::listener::{OnReject, RejectAction};
use zmux::__private::seal::RecordMode;
use zmux::blocking::adapter::PipeHint;
use zmux::blocking::{self, InboundTransform, PipeIo};
use zmux::{AdmittedValue, Config, HandleError, ListenerConfig, PipeAuth, PipeOptions};
use zmux_seal::{
    Admission, BoxFuture, ClientConfig, Credential, Gate, HandlePsk, Peer, PinVerifier,
    ServerConfig, VerifyError, derive_handle_psk, establish, key_id,
};

const NODE: [u8; 32] = [0x11; 32];

/// Resolves its key; commits with the refusal, if there is one.
struct TestGate(Vec<u8>, Option<zmux::RefusalError>);

impl Gate for TestGate {
    fn resolve<'a>(
        &'a self,
        _: &'a [u8],
        _: Option<SocketAddr>,
    ) -> BoxFuture<'a, Result<zmux_seal::Resolution, VerifyError>> {
        Box::pin(async { Ok(self.0.clone().into()) })
    }
    fn credential<'a>(
        &'a self,
        _: &'a [u8],
        _: zmux_seal::Profile,
        _: &'a [u8],
        _: Option<SocketAddr>,
        _: zmux_seal::KeyId,
    ) -> BoxFuture<'a, Result<Option<Credential>, VerifyError>> {
        Box::pin(async { Ok(None) })
    }
    fn commit<'a>(
        &'a self,
        _: Admission<'a>,
        _: Option<SocketAddr>,
    ) -> BoxFuture<'a, Result<AdmittedValue, zmux::RefusalError>> {
        Box::pin(async {
            match &self.1 {
                Some(refusal) => Err(refusal.clone()),
                None => Ok(Arc::new("client 1") as AdmittedValue),
            }
        })
    }
}

fn keys() -> HandlePsk {
    derive_handle_psk(&[9; 32], b"tests", b"").unwrap()
}

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth::default();
    c
}

fn server(psk: Vec<u8>) -> ServerConfig {
    server_with_gate(TestGate(psk, None))
}

fn server_with_gate(gate: TestGate) -> ServerConfig {
    ServerConfig::new(
        Arc::new(gate),
        zmux_seal::StaticKey::from_scalar(NODE),
        zmux_seal::ServerOptions::default(),
    )
    .expect("valid server configuration")
}

fn client_config() -> ClientConfig {
    let node = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(NODE));
    let k = keys();
    ClientConfig {
        verifier: Some(Arc::new(PinVerifier::new(key_id(1, node.as_bytes())))),
        handle: k.handle,
        psk: k.psk,
        ..Default::default()
    }
}

/// A listener serving on a loopback port; the thread ends with it.
fn serving(
    transform: Option<InboundTransform>,
    limits: ListenerConfig,
) -> (blocking::Listener, SocketAddr, std::thread::JoinHandle<()>) {
    let hooks = transform.map_or_else(blocking::ListenerHooks::default, Into::into);
    let l = blocking::Listener::new(config(), limits, hooks).expect("valid listener configuration");
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap();
    let ll = l.clone();
    let t = std::thread::spawn(move || ll.serve(&tcp).unwrap());
    (l, addr, t)
}

fn echo(c: &blocking::Session, s: &blocking::Session, data: &[u8]) {
    let (mut w, mut r) = c.open_bi(None).unwrap();
    w.write_all(data).unwrap();
    w.finish().unwrap();
    let (mut sw, mut sr) = s.accept_bi().unwrap();
    let got = sr.read_to_end(1 << 20).unwrap();
    sw.write_all(&got).unwrap();
    sw.finish().unwrap();
    assert_eq!(r.read_to_end(1 << 20).unwrap(), data);
}

/// Establish, a session, and a Sealed Join, all on threads.
#[test]
fn establish_and_join_on_threads() {
    let (l, addr, t) = serving(
        Some(server(keys().psk.to_vec()).blocking_transform()),
        ListenerConfig::default(),
    );
    let (p, peer) = blocking_establish(addr).unwrap();
    assert_eq!(peer.record_mode, RecordMode::Sealed);
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = asked.clone();
    let mut with_hook = config();
    with_hook.shaping.handshake_shaper = Some(zmux::shaping::HandshakeShaper::new(move |v| {
        log.lock().unwrap().push(v.message);
        Some(zmux::shaping::UnitPlan::new(900, 0, 0).with_delay(Duration::from_millis(5)))
    }));
    let c = blocking::Session::start(p, zmux::Role::Client, with_hook).unwrap();
    let s = l
        .accept_timeout(Duration::from_secs(5))
        .ok()
        .flatten()
        .expect("a session");
    assert_eq!(c.info().weakest_record_mode, RecordMode::Sealed);
    assert_eq!(
        s.admitted().unwrap().downcast_ref::<&str>(),
        Some(&"client 1")
    );
    echo(&c, &s, b"on pipe 0");
    let pipe = c
        .test_begin_join(
            PipeIo::from_tcp(TcpStream::connect(addr).unwrap()),
            &PipeOptions::new().with_record_mode(RecordMode::Sealed),
        )
        .unwrap();
    pipe.wait_joined().unwrap();
    assert_eq!(*asked.lock().unwrap(), ["hello", "confirm"]);
    let stats = c.shaping().stats();
    let handshake = zmux::shaping::AccountStats::of(&stats.accounts, "handshake").unwrap();
    assert!(handshake.consumed_bytes > 500);
    // Joined here is before the acceptor read the confirmation.
    let begun = Instant::now();
    while s.pipe(pipe.id()).is_none() {
        assert!(begun.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(1));
    }
    c.pipe(zmux::PipeId::new(0)).unwrap().abort().unwrap();
    echo(&c, &s, &vec![7; 64 << 10]);
    let st = l.stats();
    assert_eq!((st.sessions, st.joins), (1, 1));
    let _ = c.close(zmux::VarInt::ZERO, b"");
    l.close();
    t.join().unwrap();
}

/// Without a transform, a plain session; a carrier silent past the first-record timeout,
/// and a refused Establish, end as the counters say, and the reject policy is asked.
#[test]
fn timeouts_and_refusals() {
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = asked.clone();
    let mut limits = ListenerConfig::default();
    limits.limits.first_record_timeout = Duration::from_secs(10);
    limits.on_reject = Some(OnReject::new(move |_| {
        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        RejectAction::Close
    }));
    let (l, addr, t) = serving(Some(server(vec![7; 32]).blocking_transform()), limits);
    // A wrong key: refused without an answer.
    let e = blocking_establish(addr).unwrap_err();
    assert_ne!(e.kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    // Counted once its handler returns, after the carrier closed.
    let end = Instant::now() + Duration::from_secs(5);
    while l.stats().rejected == 0 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(l.stats().rejected, 1);
    assert_eq!(l.stats().sessions, 0);
    l.close();
    t.join().unwrap();
    // A carrier that says nothing.
    let mut limits = ListenerConfig::default();
    limits.limits.first_record_timeout = Duration::from_millis(100);
    limits.limits.handshake_timeout = None;
    let l = blocking::Listener::new(config(), limits, blocking::ListenerHooks::default())
        .expect("valid listener configuration");
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
    let (accepted, _) = tcp.accept().unwrap();
    // No other bound could end it.
    assert_eq!(
        l.handle_pipe(PipeIo::from_tcp(accepted), PipeHint::default()),
        Err(HandleError::TimedOut)
    );
    assert_eq!(l.stats().timed_out, 1);
    drop(silent);
    // Closed: refused, and accept ends.
    l.close();
    assert!(l.accept().is_none());
    let tcp2 = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
    assert_eq!(
        l.handle_pipe(PipeIo::from_tcp(tcp2), PipeHint::default()),
        Err(HandleError::Refused)
    );
}

fn blocking_establish(addr: SocketAddr) -> std::io::Result<(PipeIo, Peer)> {
    let tcp = TcpStream::connect(addr)?;
    zmux_seal::blocking::establish(
        PipeIo::from_tcp(tcp),
        &client_config(),
        Some(Duration::from_secs(5)),
    )
}

/// A server that never answers: the client's bound ends the handshake.
#[test]
fn a_client_timeout_ends_the_handshake() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let conn = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
    let (_kept, _) = tcp.accept().unwrap();
    let mut cfg = client_config();
    // No other bound could end it.
    cfg.reply_timeout = None;
    let e = zmux_seal::blocking::establish(
        PipeIo::from_tcp(conn),
        &cfg,
        Some(Duration::from_millis(100)),
    )
    .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
}

/// A server that never answers, and no bound of the caller's: the reply timeout ends the
/// handshake with `NoReply`, the carrier shut down.
#[test]
fn the_reply_timeout_ends_a_silent_handshake() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let conn = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
    let (_kept, _) = tcp.accept().unwrap();
    let mut cfg = client_config();
    cfg.reply_timeout = Some(Duration::from_millis(150));
    let begun = Instant::now();
    let e = zmux_seal::blocking::establish(PipeIo::from_tcp(conn), &cfg, None).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    assert!(
        e.get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<zmux_seal::NoReply>),
        "{e}"
    );
    assert!(begun.elapsed() >= Duration::from_millis(140));
}

/// By default a blocking listener stalls a refused Establish: the client hears nothing and
/// its reply timeout ends the handshake, the carrier held until then.
#[test]
fn a_refused_establish_is_stalled_by_default() {
    let mut limits = ListenerConfig::default();
    limits.limits.handshake_timeout = Some(Duration::from_secs(5));
    let (l, addr, t) = serving(Some(server(vec![7; 32]).blocking_transform()), limits);
    let mut cfg = client_config();
    cfg.reply_timeout = Some(Duration::from_millis(400));
    let begun = Instant::now();
    let e = zmux_seal::blocking::establish(
        PipeIo::from_tcp(TcpStream::connect(addr).unwrap()),
        &cfg,
        None,
    )
    .unwrap_err();
    assert!(
        e.get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<zmux_seal::NoReply>),
        "{e}"
    );
    assert_eq!(
        e.kind(),
        std::io::ErrorKind::TimedOut,
        "stalled, not closed"
    );
    assert!(begun.elapsed() >= Duration::from_millis(390));
    l.close();
    t.join().unwrap();
}

/// The drivers agree on the wire: a blocking client on a tokio listener's Establish and a
/// tokio client on a blocking one's.
#[test]
fn drivers_interoperate() {
    // Tokio client, blocking server.
    let (l, addr, t) = serving(
        Some(server(keys().psk.to_vec()).blocking_transform()),
        ListenerConfig::default(),
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let c = rt.block_on(async {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (p, _) = establish(zmux::PipeIo::from_tcp(tcp), &client_config())
            .await
            .unwrap();
        zmux::Session::start(p, zmux::Role::Client, config())
            .await
            .unwrap()
    });
    let s = l
        .accept_timeout(Duration::from_secs(5))
        .ok()
        .flatten()
        .expect("a session");
    let (mut sw, mut sr) = {
        let (cw, cr) = rt.block_on(async {
            let (mut w, r) = c.open_bi(None).await.unwrap();
            w.write_all(b"hi").await.unwrap();
            w.finish().unwrap();
            (w, r)
        });
        std::mem::forget((cw, cr));
        s.accept_bi().unwrap()
    };
    assert_eq!(sr.read_to_end(16).unwrap(), b"hi");
    sw.finish().unwrap();
    let _ = rt.block_on(c.close(zmux::VarInt::ZERO, b""));
    l.close();
    t.join().unwrap();
    // Blocking client, tokio server.
    let mut lc = ListenerConfig::default();
    lc.inbound_transform = Some(server(keys().psk.to_vec()).transform());
    let tl = zmux::Listener::new(config(), lc).expect("valid listener configuration");
    let addr = rt.block_on(async {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = tcp.local_addr().unwrap();
        tokio::spawn(tl.clone().serve(tcp));
        a
    });
    let (p, _) = blocking_establish(addr).unwrap();
    let c = blocking::Session::start(p, zmux::Role::Client, config()).unwrap();
    let s = rt.block_on(tl.accept()).unwrap();
    assert_eq!(s.info().weakest_record_mode, RecordMode::Sealed);
    let _ = c.close(zmux::VarInt::ZERO, b"");
    tl.close();
    drop(s);
}

/// A shaper's wait ends with the handshake's timeout, with a closer to shut the carrier and
/// without one.
#[test]
fn a_shaper_wait_ends_with_the_timeout() {
    let shaper = zmux::shaping::HandshakeShaper::new(|_| {
        Some(zmux::shaping::UnitPlan::new(0, 0, 0).with_delay(Duration::from_secs(60)))
    });
    let mut cfg = client_config();
    cfg.shaper = Some(shaper.clone());
    let mut budget = zmux::shaping::Budget::lightweight();
    budget.max_added_delay = Duration::from_secs(60);
    cfg.shaping_budget = Some(budget);
    // The carrier has a closer: the watchdog shuts it during the wait.
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let carrier = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
    let began = Instant::now();
    let r = zmux_seal::blocking::establish(
        PipeIo::from_tcp(carrier),
        &cfg,
        Some(Duration::from_millis(100)),
    );
    assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert!(began.elapsed() < Duration::from_secs(10));
    // Without a closer: the wait is cut at the timeout, and the write that follows fails
    // (a pair of Unix sockets with one end dropped fails the write at once).
    #[cfg(unix)]
    {
        let (x, y) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(y);
        let x2 = x.try_clone().unwrap();
        let began = Instant::now();
        let r = zmux_seal::blocking::establish(
            PipeIo::from_halves(x, x2),
            &cfg,
            Some(Duration::from_millis(100)),
        );
        assert!(r.is_err());
        assert!(began.elapsed() < Duration::from_secs(10));
    }
}

/// One socket for both directions, read and written through clones, whose write side cannot
/// be shut alone: the closer ignores [`std::net::Shutdown::Write`].
#[cfg(unix)]
fn no_half_close(s: std::os::unix::net::UnixStream) -> PipeIo {
    let w = s.try_clone().unwrap();
    let c = s.try_clone().unwrap();
    PipeIo::from_halves(s, w).with_closer(move |how| {
        if how != std::net::Shutdown::Write {
            let _ = c.shutdown(how);
        }
    })
}

/// On a Sealed carrier without a half-close, the closing side's shutdown of its write side
/// leaves the carrier open: the peer, still reading and then finishing a stream, receives
/// the close code.
#[cfg(unix)]
#[test]
fn a_sealed_close_without_half_close_keeps_its_code() {
    let l = blocking::Listener::new(
        config(),
        ListenerConfig::default(),
        server(keys().psk.to_vec()).blocking_transform().into(),
    )
    .expect("valid listener configuration");
    let mut closing = Vec::new();
    for i in 0..200 {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        let ll = l.clone();
        let t = std::thread::spawn(move || ll.handle_pipe(no_half_close(b), PipeHint::default()));
        let (p, peer) = zmux_seal::blocking::establish(
            no_half_close(a),
            &client_config(),
            Some(Duration::from_secs(5)),
        )
        .unwrap();
        assert_eq!(peer.record_mode, RecordMode::Sealed);
        let c = blocking::Session::start(p, zmux::Role::Client, config()).unwrap();
        t.join().unwrap().unwrap();
        let s = l
            .accept_timeout(Duration::from_secs(5))
            .ok()
            .flatten()
            .expect("a session");
        let (mut w, mut r) = c.open_bi(None).unwrap();
        r.set_read_timeout(Some(Duration::from_secs(5)));
        w.write_all(b"request").unwrap();
        std::io::Write::flush(&mut w).unwrap();
        let (_sw, mut sr) = s.accept_bi().unwrap();
        sr.set_read_timeout(Some(Duration::from_secs(5)));
        let mut got = [0; 7];
        std::io::Read::read_exact(&mut sr, &mut got).unwrap();
        // The close's wait for the hand-off runs on: without a half-close neither side sees
        // the other end its carrier before the linger.
        closing.push(std::thread::spawn(move || {
            let _ = s.close(zmux::VarInt::from_u32(42), b"done");
        }));
        let e = r.read_to_end(1 << 10).unwrap_err();
        let _ = w.finish();
        match e {
            blocking::WaitError::Failed(zmux::ReadToEndError::Read(
                zmux::StreamError::SessionLost(zmux::SessionError::ApplicationClosed {
                    code,
                    remote,
                    ..
                }),
            )) => {
                assert_eq!(code, zmux::VarInt::from_u32(42));
                assert!(remote);
            }
            e => panic!("iteration {i}: {e:?}"),
        }
    }
    for t in closing {
        t.join().unwrap();
    }
    l.close();
}

/// A Gate that never resolves a Handle or, with a key, never commits.
struct StuckGate {
    key: Option<Vec<u8>>,
    committing: std::sync::mpsc::Sender<()>,
}

impl Gate for StuckGate {
    fn resolve<'a>(
        &'a self,
        _: &'a [u8],
        _: Option<SocketAddr>,
    ) -> BoxFuture<'a, Result<zmux_seal::Resolution, VerifyError>> {
        Box::pin(async {
            match &self.key {
                Some(key) => Ok(key.clone().into()),
                None => std::future::pending().await,
            }
        })
    }
    fn credential<'a>(
        &'a self,
        _: &'a [u8],
        _: zmux_seal::Profile,
        _: &'a [u8],
        _: Option<SocketAddr>,
        _: zmux_seal::KeyId,
    ) -> BoxFuture<'a, Result<Option<Credential>, VerifyError>> {
        Box::pin(async { Ok(None) })
    }
    fn commit<'a>(
        &'a self,
        _: Admission<'a>,
        _: Option<SocketAddr>,
    ) -> BoxFuture<'a, Result<AdmittedValue, zmux::RefusalError>> {
        let _ = self.committing.send(());
        Box::pin(std::future::pending())
    }
}

/// No timeout cuts a commit off; the listener's close ends its wait.
#[test]
fn a_stuck_commit_ends_with_the_listener() {
    let (committing, entered) = std::sync::mpsc::channel();
    let server = ServerConfig::new(
        Arc::new(StuckGate {
            key: Some(keys().psk.to_vec()),
            committing,
        }),
        zmux_seal::StaticKey::from_scalar(NODE),
        zmux_seal::ServerOptions::default(),
    )
    .unwrap();
    let l = blocking::Listener::new(
        config(),
        ListenerConfig::default(),
        server.blocking_transform().into(),
    )
    .expect("valid listener configuration");
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap();
    let client = std::thread::spawn(move || blocking_establish(addr));
    let (accepted, _) = tcp.accept().unwrap();
    let handler = {
        let l = l.clone();
        std::thread::spawn(move || l.handle_pipe(PipeIo::from_tcp(accepted), PipeHint::default()))
    };
    entered.recv_timeout(Duration::from_secs(30)).unwrap();
    l.close();
    assert!(handler.join().unwrap().is_err());
    let _ = client.join();
}

#[test]
fn a_host_future_past_the_handshake_timeout_is_dropped() {
    let server = ServerConfig::new(
        Arc::new(StuckGate {
            key: None,
            committing: std::sync::mpsc::channel().0,
        }),
        zmux_seal::StaticKey::from_scalar(NODE),
        zmux_seal::ServerOptions::default(),
    )
    .unwrap();
    let mut limits = ListenerConfig::default();
    limits.limits.handshake_timeout = Some(Duration::from_millis(200));
    let l = blocking::Listener::new(config(), limits, server.blocking_transform().into())
        .expect("valid listener configuration");
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap();
    let client = std::thread::spawn(move || blocking_establish(addr));
    let (accepted, _) = tcp.accept().unwrap();
    // The Gate's future reads nothing: only the deadline of the
    // handshake's waits drops it.
    let r = l.handle_pipe(PipeIo::from_tcp(accepted), PipeHint::default());
    assert_eq!(r, Err(HandleError::TimedOut));
    l.close();
    let _ = client.join();
}

/// A relay that passes the server's bytes at once and holds the client's
/// once the server answered (message 3 and after), until released.
struct HeldRelay {
    state: Arc<std::sync::Mutex<(bool, bool, Vec<u8>)>>,
    to_server: TcpStream,
}

impl HeldRelay {
    fn new(server: SocketAddr) -> (Self, SocketAddr) {
        use std::io::{Read, Write};
        let front = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = front.local_addr().unwrap();
        let state = Arc::new(std::sync::Mutex::new((false, false, Vec::new())));
        let back = TcpStream::connect(server).unwrap();
        let to_server = back.try_clone().unwrap();
        let (s, mut back_r, mut back_w) = (state.clone(), back.try_clone().unwrap(), back);
        std::thread::spawn(move || {
            let (client, _) = front.accept().unwrap();
            let (mut client_r, mut client_w) = (client.try_clone().unwrap(), client);
            let seen = s.clone();
            std::thread::spawn(move || {
                let mut buf = vec![0; 1 << 16];
                while let Ok(n) = back_r.read(&mut buf) {
                    if n == 0 {
                        return;
                    }
                    seen.lock().unwrap().0 = true;
                    if client_w.write_all(&buf[..n]).is_err() {
                        return;
                    }
                }
            });
            let mut buf = vec![0; 1 << 16];
            while let Ok(n) = client_r.read(&mut buf) {
                if n == 0 {
                    return;
                }
                let mut st = s.lock().unwrap();
                if st.0 && !st.1 {
                    st.2.extend_from_slice(&buf[..n]);
                } else if back_w.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
        });
        (Self { state, to_server }, addr)
    }

    fn release(&mut self) {
        use std::io::Write;
        let mut st = self.state.lock().unwrap();
        st.1 = true;
        let held = std::mem::take(&mut st.2);
        self.to_server.write_all(&held).unwrap();
    }
}

/// The std driver's listener puts the session's parameters in message 2 of Profile 1:
/// the client's session starts while its message 3 is held, and the offer hook saw
/// the Handle of message 1.
#[test]
fn message_2_carries_the_parameters_on_threads() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let s = seen.clone();
    let mut limits = ListenerConfig::default();
    limits.offer_config = Some(zmux::OfferConfigFn::new(move |request| {
        let handle = request.layer.as_ref().map(|layer| layer.handle.clone());
        s.lock().unwrap().push(handle);
        Ok(None)
    }));
    let (l, addr, t) = serving(
        Some(server(keys().psk.to_vec()).blocking_transform()),
        limits,
    );
    let (mut relay, front) = HeldRelay::new(addr);
    let tcp = TcpStream::connect(front).unwrap();
    let (p, _) = zmux_seal::blocking::establish(
        PipeIo::from_tcp(tcp),
        &client_config(),
        Some(Duration::from_secs(5)),
    )
    .unwrap();
    // Message 3 is held: the parameters came in message 2.
    let c = blocking::Session::start(p, zmux::Role::Client, config()).unwrap();
    assert_eq!(l.stats().sessions, 0);
    relay.release();
    let s = l.accept().unwrap();
    echo(&c, &s, b"first bytes");
    assert_eq!(*seen.lock().unwrap(), vec![Some(keys().handle)]);
    let _ = c.close(zmux::VarInt::ZERO, b"");
    l.close();
    t.join().unwrap();
}

/// The host's own code and reason need no parameters in message 2.
#[test]
fn an_application_refusal_of_the_commit_needs_no_offer_on_threads() {
    use zmux::{ConnectError, RefusalError, SessionError};
    let code = zmux::VarInt::from_u32(42);
    for (refusal, told) in [
        (RefusalError::application(code, "full"), true),
        (RefusalError::refused("over quota"), false),
    ] {
        let budget = zmux::MemoryBudget::new(Some(64 << 10));
        let mut limits = ListenerConfig::default();
        limits.memory_budget = Some(budget.clone());
        let gate = TestGate(keys().psk.to_vec(), Some(refusal));
        let (l, addr, t) = serving(Some(server_with_gate(gate).blocking_transform()), limits);
        let (p, _) = blocking_establish(addr).unwrap();
        let error = match blocking::Session::start(p, zmux::Role::Client, config()) {
            Ok(c) => c.closed().unwrap(),
            Err(blocking::WaitError::Failed(ConnectError::SessionLost(e))) => e,
            Err(e) => panic!("{e:?}"),
        };
        match error {
            SessionError::ApplicationClosed {
                code: got,
                reason,
                remote: true,
            } => assert_eq!((told, got, &reason[..]), (true, code, &b"full"[..])),
            error => assert!(!told, "{error:?}"),
        }
        assert_eq!(l.stats().rejected, 1);
        l.close();
        t.join().unwrap();
        assert_eq!(budget.used(), 0);
    }
}

/// A commit that does not take its client tells it why, behind the parameters of
/// message 2.
#[test]
fn a_refused_commit_closes_behind_the_parameters_on_threads() {
    use zmux::{RefusalError, SessionError, TransportErrorCode};
    let code = zmux::VarInt::from_u32(42);
    for (refusal, transport) in [
        (RefusalError::application(code, "full"), None),
        (
            RefusalError::refused("over quota"),
            Some(TransportErrorCode::CONNECTION_REFUSED),
        ),
        (
            RefusalError::failed("the store is gone"),
            Some(TransportErrorCode::INTERNAL_ERROR),
        ),
    ] {
        let gate = TestGate(keys().psk.to_vec(), Some(refusal));
        let (l, addr, t) = serving(
            Some(server_with_gate(gate).blocking_transform()),
            ListenerConfig::default(),
        );
        let (mut relay, front) = HeldRelay::new(addr);
        let (p, _) = zmux_seal::blocking::establish(
            PipeIo::from_tcp(TcpStream::connect(front).unwrap()),
            &client_config(),
            Some(Duration::from_secs(5)),
        )
        .unwrap();
        let c = blocking::Session::start(p, zmux::Role::Client, config()).unwrap();
        relay.release();
        match (c.closed().unwrap(), transport) {
            (
                SessionError::ApplicationClosed {
                    code: got,
                    reason,
                    remote: true,
                },
                None,
            ) => assert_eq!((got, &reason[..]), (code, &b"full"[..])),
            (
                SessionError::TransportClosed {
                    code, remote: true, ..
                },
                Some(want),
            ) => assert_eq!(code, want),
            other => panic!("unexpected close: {other:?}"),
        }
        assert_eq!(l.stats().rejected, 1);
        l.close();
        t.join().unwrap();
    }
}
