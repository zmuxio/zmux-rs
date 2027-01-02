//! A carrier handed to a listener has one owner and one outcome: whatever
//! ends its setup, it counts once and its host is told once, and a hook of
//! the host may call back into the listener.

#![cfg(all(feature = "tokio", feature = "blocking", feature = "test-hooks"))]

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::Duration;

use zmux::blocking as b;
use zmux::shaping::{Budget, Factory, ShapedPipe, ShapingBudget};
use zmux::{
    AbandonFn, Admission, AdmissionVerdict, CarrierInfo, ClockDomain, Config, ConnectError,
    HandleError, Listener, ListenerConfig, ListenerStats, Logger, MonotonicClock, OfferConfigFn,
    PipeHint, PipeIo, Session, SessionConfigFn, SessionError, TlsState, TransportErrorCode,
};

#[path = "common/clock.rs"]
mod clock;
use clock::ManualClock;

const LIMIT: Duration = Duration::from_secs(30);
const PAIR: &str = "AQIDBAUGBwgJCgsMDQ4PEA";

async fn in_time<T>(test: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, test).await.expect("in time")
}

/// Every carrier counted without a session or a join.
fn unused(s: &ListenerStats) -> u64 {
    let a = &s.admission;
    s.rejected
        + s.refused
        + s.timed_out
        + s.setup_failures
        + a.closed
        + a.handshake_failed
        + a.peek_timed_out
}

/// Limits whose `on_abandon` records the reasons.
fn recording() -> (ListenerConfig, Arc<Mutex<Vec<HandleError>>>) {
    let told = Arc::new(Mutex::new(Vec::new()));
    let mut limits = ListenerConfig::default();
    let t = told.clone();
    limits.on_abandon = Some(AbandonFn::new(move |_, why| {
        t.lock().unwrap().push(why.clone());
    }));
    (limits, told)
}

/// A carrier to `listener`, and what its handler returns.
fn carrier(listener: &Listener) -> (PipeIo, tokio::task::JoinHandle<Result<(), HandleError>>) {
    let (near, far) = tokio::io::duplex(1 << 16);
    let handled = tokio::spawn(listener.handle_pipe(PipeIo::new(far), PipeHint::default()));
    (PipeIo::new(near), handled)
}

/// The transport close code a client on `listener` is told.
async fn told(listener: &Listener) -> TransportErrorCode {
    let (pipe, handled) = carrier(listener);
    let error = match Session::start(pipe, zmux::Role::Client, Config::default()).await {
        Ok(session) => session.closing().await,
        Err(ConnectError::SessionLost(e)) => e,
        Err(e) => panic!("not told: {e:?}"),
    };
    assert!(handled.await.unwrap().is_err());
    match error {
        SessionError::TransportClosed {
            code, remote: true, ..
        } => code,
        e => panic!("not told: {e:?}"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hook {
    Offer,
    Select,
    Budget,
    Shaper,
    Log,
}

const HOOKS: [Hook; 5] = [
    Hook::Offer,
    Hook::Select,
    Hook::Budget,
    Hook::Shaper,
    Hook::Log,
];

/// A configuration whose `hook` runs `act`.
fn hooked(
    hook: Hook,
    act: impl Fn() + Send + Sync + 'static,
) -> (Config, ListenerConfig, Arc<Mutex<Vec<HandleError>>>) {
    let act: Arc<dyn Fn(Hook) + Send + Sync> = Arc::new(move |at| {
        if at == hook {
            act();
        }
    });
    let (mut limits, told) = recording();
    let a = act.clone();
    limits.offer_config = Some(OfferConfigFn::new(move |_| {
        a(Hook::Offer);
        Ok(None)
    }));
    let a = act.clone();
    limits.session_config = Some(SessionConfigFn::new(move |_| {
        a(Hook::Select);
        match hook {
            // Which is logged.
            Hook::Log => Err(zmux::RefusalError::refused("no such peer")),
            _ => Ok(None),
        }
    }));
    let a = act.clone();
    limits.logger = Some(Logger::new(move |_, _| a(Hook::Log)));
    let mut config = Config::default();
    let a = act.clone();
    config.shaping.budget = Some(ShapingBudget::new(move || {
        a(Hook::Budget);
        Budget::lightweight()
    }));
    let unshaped: Arc<dyn Factory> = Arc::new(move |_: &ShapedPipe| {
        act(Hook::Shaper);
        None
    });
    config.shaping.shaper = Some(unshaped);
    (config, limits, told)
}

/// Each hook of a setup may close the listener: the carrier ends, counted
/// once, and a session asked about is abandoned once.
#[tokio::test]
async fn every_hook_may_close_the_listener() {
    for hook in HOOKS {
        in_time(async {
            let slot: Arc<OnceLock<Listener>> = Arc::default();
            let s = slot.clone();
            let (config, limits, abandoned) = hooked(hook, move || {
                if let Some(listener) = s.get() {
                    listener.close();
                }
            });
            let listener = Listener::new(config, limits).unwrap();
            assert!(slot.set(listener.clone()).is_ok());
            let (pipe, handled) = carrier(&listener);
            let client = tokio::spawn(Session::start(pipe, zmux::Role::Client, Config::default()));
            let result = handled.await.unwrap();
            let stats = listener.stats();
            assert!(result.is_err(), "{hook:?}");
            assert_eq!((stats.sessions, unused(&stats)), (0, 1), "{hook:?}");
            let asked = !matches!(hook, Hook::Offer | Hook::Shaper);
            assert_eq!(
                abandoned.lock().unwrap().len(),
                usize::from(asked),
                "{hook:?}"
            );
            client.abort();
        })
        .await;
    }
}

/// A TCP carrier of a blocking listener.
fn tcp() -> (TcpStream, TcpStream) {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let near = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
    (near, tcp.accept().unwrap().0)
}

/// The blocking listener's hooks may too, and one that only takes its time
/// does not hold up another thread's close.
#[test]
fn every_blocking_hook_may_close_the_listener() {
    for hook in HOOKS {
        for inside in [true, false] {
            let slot: Arc<OnceLock<b::Listener>> = Arc::default();
            let s = slot.clone();
            let (entered, entry) = mpsc::channel();
            let (release, released) = mpsc::channel();
            let channel = Mutex::new((entered, released));
            let (config, limits, abandoned) = hooked(hook, move || {
                let Some(listener) = s.get() else { return };
                if inside {
                    listener.close();
                    return;
                }
                let channel = channel.lock().unwrap();
                channel.0.send(()).unwrap();
                let _: Result<(), _> = channel.1.recv();
            });
            let listener =
                b::Listener::new(config, limits, zmux::blocking::ListenerHooks::default()).unwrap();
            assert!(slot.set(listener.clone()).is_ok());
            let (near, far) = tcp();
            let (done, result) = mpsc::channel();
            let l = listener.clone();
            std::thread::spawn(move || {
                let r = l.handle_pipe(b::PipeIo::from_tcp(far), b::adapter::PipeHint::default());
                done.send(r).unwrap();
            });
            let client = std::thread::spawn(move || {
                let _ = b::Session::start(
                    b::PipeIo::from_tcp(near),
                    zmux::Role::Client,
                    Config::default(),
                );
            });
            if !inside {
                entry.recv_timeout(LIMIT).expect("asked");
                let (closed, close) = mpsc::channel();
                let l = listener.clone();
                std::thread::spawn(move || {
                    l.close();
                    closed.send(()).unwrap();
                });
                close
                    .recv_timeout(LIMIT)
                    .expect("the hook holds the close up");
                drop(release);
            }
            let result = result.recv_timeout(LIMIT).expect("the setup ends");
            let stats = listener.stats();
            assert!(result.is_err(), "{hook:?}");
            assert_eq!((stats.sessions, unused(&stats)), (0, 1), "{hook:?}");
            let asked = !matches!(hook, Hook::Offer | Hook::Shaper);
            let abandoned = abandoned.lock().unwrap().len();
            assert_eq!(abandoned, usize::from(asked), "{hook:?}");
            client.join().unwrap();
        }
    }
}

/// A host whose budget panics failed: the client is told so.
#[tokio::test]
async fn a_panicking_budget_is_an_internal_error() {
    in_time(async {
        let (config, limits, abandoned) = hooked(Hook::Budget, || panic!("the host's"));
        let listener = Listener::new(config, limits).unwrap();
        assert_eq!(told(&listener).await, TransportErrorCode::INTERNAL_ERROR);
        let failed = zmux::RefusalError::failed("the shaping budget panicked");
        assert_eq!(
            *abandoned.lock().unwrap(),
            [HandleError::HostRefused(Box::new(failed))]
        );
        assert_eq!(unused(&listener.stats()), 1);
    })
    .await;
}

#[tokio::test]
async fn an_authenticated_non_session_is_a_protocol_violation() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zmux::__private::frame::Frame;
    use zmux::__private::frame::Gates;
    use zmux::__private::record::{Event, RecordReader};

    in_time(async {
        let mut limits = ListenerConfig::default();
        limits.inbound_transform = Some(zmux::InboundTransform::new(|pipe, hint| {
            let setup = hint.setup().expect("a listener's carrier");
            async move {
                assert!(setup.begin_commit());
                let value: zmux::AdmittedValue = Arc::new("client 1");
                setup.authenticated(&value);
                Ok(pipe)
            }
        }));
        let listener = Listener::new(Config::default(), limits).unwrap();

        let (mut peer, far) = tokio::io::duplex(1 << 16);
        let handled = tokio::spawn(listener.handle_pipe(PipeIo::new(far), PipeHint::default()));
        // An authenticated client starts a session, nothing else.
        peer.write_all(b"\x05garbage").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut sent = Vec::new();
        peer.read_to_end(&mut sent).await.unwrap();
        assert_eq!(handled.await.unwrap(), Err(HandleError::Rejected));
        let mut reader = RecordReader::new(65_535);
        let mut bytes = &sent[..];
        let mut code = None;
        while let Some(event) = reader.read(&mut bytes, &Gates::NONE).unwrap() {
            if let Event::Frame(Frame::ConnectionClose(close)) = event {
                assert!(!close.application);
                code = Some(TransportErrorCode(close.error_code));
            }
        }
        assert_eq!(code, Some(TransportErrorCode::PROTOCOL_VIOLATION));
    })
    .await;
}

/// Two halves that found each other are one carrier.
#[tokio::test]
async fn a_failed_pair_counts_once() {
    in_time(async {
        let listener = Listener::new(Config::default(), ListenerConfig::default()).unwrap();
        let (writer, _peer) = tokio::io::duplex(4096);
        let hint = || PipeHint::default().with_pair_header(PAIR);
        let junk: &'static [u8] = b"\x05garbage-garbage-garbage";
        let results = tokio::join!(
            listener.handle_pipe(PipeIo::reader(junk), hint()),
            listener.handle_pipe(PipeIo::writer(writer), hint())
        );
        assert!(results.0.is_err());
        assert_eq!(results.0, results.1);
        assert_eq!(unused(&listener.stats()), 1);
    })
    .await;
}

/// A pair both of whose callers left is still one carrier; a half without a
/// partner is its own.
#[tokio::test]
async fn an_abandoned_pair_counts_once_and_a_lone_half_for_itself() {
    in_time(async {
        let (asked, asking) = tokio::sync::oneshot::channel();
        let (mut limits, abandoned) = recording();
        let asked = Mutex::new(Some(asked));
        limits.session_config = Some(SessionConfigFn::new_async(move |_| {
            let _ = asked.lock().unwrap().take().unwrap().send(());
            std::future::pending()
        }));
        let listener = Listener::new(Config::default(), limits).unwrap();
        let (near, far) = tokio::io::duplex(1 << 16);
        let (reader, writer) = tokio::io::split(far);
        let hint = || PipeHint::default().with_pair_header(PAIR);
        let halves = [
            tokio::spawn(listener.handle_pipe(PipeIo::reader(reader), hint())),
            tokio::spawn(listener.handle_pipe(PipeIo::writer(writer), hint())),
        ];
        let client = tokio::spawn(Session::start(
            PipeIo::new(near),
            zmux::Role::Client,
            Config::default(),
        ));
        asking.await.unwrap();
        for half in halves {
            half.abort();
            let _ = half.await;
        }
        while abandoned.lock().unwrap().is_empty() || unused(&listener.stats()) == 0 {
            tokio::task::yield_now().await;
        }
        client.abort();
        assert_eq!(*abandoned.lock().unwrap(), [HandleError::Refused]);
        assert_eq!(listener.stats().refused, 1);
        let lone = tokio::spawn(listener.handle_pipe(PipeIo::reader(tokio::io::empty()), hint()));
        tokio::task::yield_now().await;
        listener.close();
        assert_eq!(lone.await.unwrap(), Err(HandleError::Refused));
        assert_eq!(listener.stats().refused, 2);
        assert_eq!(unused(&listener.stats()), 2);
        assert_eq!(abandoned.lock().unwrap().len(), 1);
    })
    .await;
}

/// A handler given up in the middle counts its carrier, and the host hears
/// of the session it was asked about.
#[tokio::test]
async fn a_dropped_handler_counts_its_carrier() {
    in_time(async {
        let (asked, asking) = tokio::sync::oneshot::channel();
        let (mut limits, abandoned) = recording();
        let asked = Mutex::new(Some(asked));
        limits.session_config = Some(SessionConfigFn::new_async(move |_| {
            let _ = asked.lock().unwrap().take().unwrap().send(());
            std::future::pending()
        }));
        let listener = Listener::new(Config::default(), limits).unwrap();
        // Before its first record: no session was asked about.
        let (_peer, handled) = carrier(&listener);
        tokio::task::yield_now().await;
        handled.abort();
        assert!(handled.await.unwrap_err().is_cancelled());
        assert_eq!(listener.stats().refused, 1);
        assert_eq!(*abandoned.lock().unwrap(), []);
        let (pipe, handled) = carrier(&listener);
        let client = tokio::spawn(Session::start(pipe, zmux::Role::Client, Config::default()));
        asking.await.unwrap();
        handled.abort();
        assert!(handled.await.unwrap_err().is_cancelled());
        client.abort();
        assert_eq!(listener.stats().refused, 2);
        assert_eq!(unused(&listener.stats()), 2);
        assert_eq!(*abandoned.lock().unwrap(), [HandleError::Refused]);
    })
    .await;
}

/// A session still queued when the last handle of its listener goes is
/// abandoned, as by `close`.
#[tokio::test]
async fn a_queued_session_is_abandoned_with_its_listener() {
    in_time(async {
        let (limits, abandoned) = recording();
        let listener = Listener::new(Config::default(), limits).unwrap();
        let (pipe, handled) = carrier(&listener);
        let client = Session::start(pipe, zmux::Role::Client, Config::default())
            .await
            .unwrap();
        handled.await.unwrap().unwrap();
        assert_eq!(*abandoned.lock().unwrap(), []);
        drop(listener);
        client.closing().await;
        while abandoned.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
        assert_eq!(*abandoned.lock().unwrap(), [HandleError::Refused]);
    })
    .await;
}

#[test]
fn a_queued_blocking_session_is_abandoned_with_its_listener() {
    let (mut limits, _) = recording();
    let (tell, told) = mpsc::channel();
    limits.on_abandon = Some(AbandonFn::new(move |_, why| {
        tell.send(why.clone()).unwrap();
    }));
    let listener = b::Listener::new(
        Config::default(),
        limits,
        zmux::blocking::ListenerHooks::default(),
    )
    .unwrap();
    let (near, far) = tcp();
    let client = std::thread::spawn(move || {
        b::Session::start(
            b::PipeIo::from_tcp(near),
            zmux::Role::Client,
            Config::default(),
        )
        .unwrap()
    });
    let handled = listener.handle_pipe(b::PipeIo::from_tcp(far), b::adapter::PipeHint::default());
    handled.unwrap();
    let _client = client.join().unwrap();
    drop(listener);
    assert_eq!(told.recv_timeout(LIMIT).unwrap(), HandleError::Refused);
    // The hook goes with the listener.
    assert!(told.recv_timeout(LIMIT).is_err());
}

/// How long a setup reads on behind its close.
const LINGER: Duration = Duration::from_millis(999);

/// The rest of the parameters and the close behind them share one bound, and
/// the reads behind the close have their own from its last byte.
#[tokio::test]
async fn the_writes_of_a_close_and_its_linger_are_bounded_apart() {
    use tokio::io::AsyncReadExt;
    in_time(async {
        let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
        let mut timers = clock.registrations();
        let mut config = Config::default();
        config.runtime.clock_domain = domain.clone();
        let listener = Listener::new(config, ListenerConfig::default()).unwrap();
        // The peer reads nothing: the parameters do not fit.
        let (mut peer, far) = tokio::io::duplex(8);
        let handled = tokio::spawn(listener.handle_pipe(PipeIo::new(far), PipeHint::default()));
        let first = zmux::DEFAULT_FIRST_RECORD_TIMEOUT;
        let expected = domain.now() + first;
        while timers.recv().await.unwrap() != expected {}
        clock.advance(first);
        let bound = domain.now() + Duration::from_secs(1);
        while timers.recv().await.unwrap() != bound {}
        clock.advance(Duration::from_millis(900));
        // It reads now, and keeps its end open.
        let reader = tokio::spawn(async move {
            let mut read = Vec::new();
            while peer.read_buf(&mut read).await.unwrap() != 0 {}
            (peer, read)
        });
        let linger = domain.now() + LINGER;
        // The close may wait by itself, to the same end.
        let mut next = timers.recv().await.unwrap();
        while next == bound {
            next = timers.recv().await.unwrap();
        }
        assert_eq!(next, linger, "a linger of its own");
        // The write side has ended; the carrier is read on.
        let (_peer, read) = reader.await.unwrap();
        assert_ne!(read, [0; 0]);
        clock.advance(Duration::from_millis(998));
        tokio::task::yield_now().await;
        assert!(!handled.is_finished());
        clock.advance(Duration::from_millis(1));
        assert_eq!(handled.await.unwrap(), Err(HandleError::TimedOut));
    })
    .await;
}

/// A writer that takes nothing until it is let go.
struct Gated {
    writing: mpsc::Sender<()>,
    socket: TcpStream,
    open: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

impl std::io::Write for Gated {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let _ = self.writing.send(());
        let mut open = self.open.0.lock().unwrap();
        while !*open {
            open = self.open.1.wait(open).unwrap();
        }
        self.socket.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// So in a blocking listener, whose closing again moves neither bound.
#[test]
fn the_writes_of_a_blocking_close_and_its_linger_are_bounded_apart() {
    use std::io::Read;
    let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
    let mut timers = clock.registrations();
    let start = domain.now();
    let mut registered = |at: std::time::Instant| {
        let (since, mut seen) = (std::time::Instant::now(), Vec::new());
        while seen.last() != Some(&(at - start)) {
            match timers.try_recv() {
                Ok(timer) => seen.push(timer - start),
                Err(_) => std::thread::sleep(Duration::from_millis(1)),
            }
            assert!(since.elapsed() < LIMIT, "{:?} in {seen:?}", at - start);
        }
    };
    let mut config = Config::default();
    config.runtime.clock_domain = domain.clone();
    let listener = b::Listener::new(
        config,
        ListenerConfig::default(),
        zmux::blocking::ListenerHooks::default(),
    )
    .unwrap();
    let (mut near, far) = tcp();
    near.set_read_timeout(Some(LIMIT)).unwrap();
    let open = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let (cut, shut) = mpsc::channel();
    let now = domain.clone();
    let (writing, written) = mpsc::channel();
    let writer = Gated {
        writing,
        socket: far.try_clone().unwrap(),
        open: open.clone(),
    };
    let socket = far.try_clone().unwrap();
    let pipe = b::PipeIo::from_halves(far, writer).with_closer(move |how| {
        let _ = socket.shutdown(how);
        cut.send((how, now.now())).unwrap();
    });
    let l = listener.clone();
    let handled = std::thread::spawn(move || l.handle_pipe(pipe, b::adapter::PipeHint::default()));
    let first = zmux::DEFAULT_FIRST_RECORD_TIMEOUT;
    written.recv_timeout(LIMIT).expect("the parameters");
    registered(domain.now() + first);
    clock.advance(first);
    registered(domain.now() + Duration::from_secs(1));
    clock.advance(Duration::from_millis(900));
    let linger = domain.now() + LINGER;
    *open.0.lock().unwrap() = true;
    open.1.notify_all();
    registered(linger);
    // The peer has the close and the end of the writes, and keeps its end.
    let mut read = Vec::new();
    near.read_to_end(&mut read).unwrap();
    assert_ne!(read, [0; 0]);
    let (how, _) = shut.recv_timeout(LIMIT).unwrap();
    assert_eq!(how, std::net::Shutdown::Write);
    // Past the bound of the writes; closing again changes nothing.
    clock.advance(Duration::from_millis(500));
    listener.close();
    clock.advance(Duration::from_millis(499));
    let cut = std::iter::repeat_with(|| shut.recv_timeout(LIMIT).expect("cut at the end"))
        .find(|(how, _)| *how == std::net::Shutdown::Both);
    assert_eq!(cut.unwrap().1, linger, "cut within the linger");
    assert_eq!(handled.join().unwrap(), Err(HandleError::TimedOut));
}

/// A writer that takes nothing until its carrier is shut down.
struct Stuck {
    writing: mpsc::Sender<()>,
    shut: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

impl std::io::Write for Stuck {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        let _ = self.writing.send(());
        let mut shut = self.shut.0.lock().unwrap();
        while !*shut {
            shut = self.shut.1.wait(shut).unwrap();
        }
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A blocking listener closed while a new session's parameters are held up
/// refuses that session, as the tokio one does.
#[test]
fn a_close_during_the_session_handshake_is_a_refusal() {
    let (limits, abandoned) = recording();
    let listener = b::Listener::new(
        Config::default(),
        limits,
        zmux::blocking::ListenerHooks::default(),
    )
    .unwrap();
    let (near, far) = tcp();
    let client = std::thread::spawn(move || {
        let _ = b::Session::start(
            b::PipeIo::from_tcp(near),
            zmux::Role::Client,
            Config::default(),
        );
    });
    let (writing, written) = mpsc::channel();
    let shut = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let (socket, s) = (far.try_clone().unwrap(), shut.clone());
    let pipe = b::PipeIo::from_halves(far, Stuck { writing, shut }).with_closer(move |how| {
        let _ = socket.shutdown(how);
        if how != std::net::Shutdown::Read {
            *s.0.lock().unwrap() = true;
            s.1.notify_all();
        }
    });
    let (done, result) = mpsc::channel();
    let l = listener.clone();
    std::thread::spawn(move || done.send(l.handle_pipe(pipe, b::adapter::PipeHint::default())));
    written.recv_timeout(LIMIT).expect("the parameters");
    listener.wait_first_records(1);
    listener.close();
    let result = result.recv_timeout(LIMIT).expect("the setup ends");
    assert_eq!(result, Err(HandleError::Refused));
    assert_eq!(listener.stats().refused, 1);
    assert_eq!(*abandoned.lock().unwrap(), [HandleError::Refused]);
    client.join().unwrap();
}

type Seen = Arc<Mutex<Vec<(Option<Vec<u8>>, Option<String>)>>>;

fn names(info: &CarrierInfo) -> (Option<Vec<u8>>, Option<String>) {
    (
        info.alpn.as_deref().map(<[u8]>::to_vec),
        info.server_name.as_deref().map(str::to_owned),
    )
}

/// What the admission decided on is what the session is selected by; a
/// carrier that brings its TLS state shows it to both.
#[tokio::test]
async fn admission_and_selection_see_one_carrier() {
    in_time(async {
        let (decided, selected) = <(Seen, Seen)>::default();
        let mut limits = ListenerConfig::default();
        let d = decided.clone();
        limits.admission = Some(Admission::new(0, move |info: CarrierInfo, _: &[u8]| {
            d.lock().unwrap().push(names(&info));
            AdmissionVerdict::accept(0)
        }));
        let s = selected.clone();
        limits.session_config = Some(SessionConfigFn::new(move |request| {
            s.lock().unwrap().push(names(&request.carrier.info));
            Ok(None)
        }));
        let listener = Listener::new(Config::default(), limits).unwrap();
        let alpn = || Some(b"h3".to_vec());
        let tls = |name: Option<&str>| {
            let state = TlsState::new(alpn(), name.map(str::to_owned));
            move || Some(state.clone())
        };
        // Through an adapter, whose metadata knows the name.
        let mut entry = listener
            .adapter()
            .enter(([127, 0, 0, 1], 1).into(), None)
            .unwrap();
        let (near, far) = tokio::io::duplex(1 << 16);
        let info = CarrierInfo::new()
            .with_alpn(Some(b"h3"))
            .with_server_name(Some("one.example"));
        let far = PipeIo::new(far).with_terminated_tls(tls(None));
        let pipe = entry.admit(info, far).await.unwrap();
        let (handled, client) = tokio::join!(
            listener.handle_pipe(pipe, PipeHint::from_entry(entry)),
            Session::start(PipeIo::new(near), zmux::Role::Client, Config::default())
        );
        handled.unwrap();
        client.unwrap();
        // Straight to the listener.
        let (near, far) = tokio::io::duplex(1 << 16);
        let far = PipeIo::new(far).with_terminated_tls(tls(Some("two.example")));
        let (handled, client) = tokio::join!(
            listener.handle_pipe(far, PipeHint::default()),
            Session::start(PipeIo::new(near), zmux::Role::Client, Config::default())
        );
        handled.unwrap();
        client.unwrap();
        let expected = ["one.example", "two.example"].map(|name| (alpn(), Some(name.to_owned())));
        assert_eq!(*decided.lock().unwrap(), expected);
        assert_eq!(*selected.lock().unwrap(), expected);
    })
    .await;
}

/// An entry counts once wherever its adapter lets go of it.
#[tokio::test]
async fn an_entry_counts_once() {
    in_time(Box::pin(async {
        let peer: SocketAddr = ([127, 0, 0, 1], 1).into();
        let mut limits = ListenerConfig::default();
        limits.admission = Some(Admission::new(0, |_, _| AdmissionVerdict::accept(0)));
        let admitting = Listener::new(Config::default(), limits).unwrap();
        // Accepted, then given up.
        let mut entry = admitting.adapter().enter(peer, None).unwrap();
        let admitted = entry.admit(CarrierInfo::new(), PipeIo::new(tokio::io::duplex(1).0));
        assert!(admitted.await.is_some());
        drop(entry);
        let stats = admitting.stats();
        assert_eq!((stats.admission.accepted, stats.refused), (1, 1));
        assert_eq!(unused(&stats), 1);

        // Handed over without a word about its handshake.
        let seen = Arc::new(Mutex::new(None));
        let mut limits = ListenerConfig::default();
        let s = seen.clone();
        limits.session_config = Some(SessionConfigFn::new(move |request| {
            *s.lock().unwrap() = request.carrier.info.source;
            Ok(None)
        }));
        let listener = Listener::new(Config::default(), limits).unwrap();
        let mut entry = listener.adapter().enter(peer, None).unwrap();
        let source: SocketAddr = ([192, 0, 2, 1], 7).into();
        assert!(entry.set_source(source));
        let (near, far) = tokio::io::duplex(1 << 16);
        let (handled, client) = tokio::join!(
            listener.handle_pipe(PipeIo::new(far), PipeHint::from_entry(entry)),
            Session::start(PipeIo::new(near), zmux::Role::Client, Config::default())
        );
        handled.unwrap();
        client.unwrap();
        let stats = listener.stats();
        assert_eq!((stats.sessions, unused(&stats)), (1, 0));
        assert_eq!(*seen.lock().unwrap(), Some(source));

        // Another listener's is the one's that refused it.
        let entry = admitting.adapter().enter(peer, None).unwrap();
        let pipe = PipeIo::new(tokio::io::duplex(1).0);
        let handled = listener.handle_pipe(pipe, PipeHint::from_entry(entry));
        assert_eq!(handled.await, Err(HandleError::Refused));
        assert_eq!(listener.stats().refused, 1);
        assert_eq!(unused(&admitting.stats()), 1);
    }))
    .await;
}

/// A connection the listener's memory budget has no room for was refused at
/// a limit, before its outer handshake or after its admission.
#[tokio::test]
async fn a_connection_without_memory_is_refused_once() {
    let peer: SocketAddr = ([127, 0, 0, 1], 1).into();
    for admit in [false, true] {
        let mut limits = ListenerConfig::default();
        limits.memory_budget = Some(zmux::MemoryBudget::new(Some(1)));
        if admit {
            limits.admission = Some(Admission::new(0, |_, _| AdmissionVerdict::accept(0)));
        }
        let listener = Listener::new(Config::default(), limits).unwrap();
        let mut guard = listener.adapter().setup_guard();
        assert!(guard.reserve_memory(2).is_err());
        drop(guard);
        let mut entry = listener.adapter().enter(peer, None).unwrap();
        assert!(entry.reserve_memory(1).is_ok());
        assert!(entry.reserve_memory(2).is_err());
        drop(entry);
        let mut entry = listener.adapter().enter(peer, None).unwrap();
        entry.handshake_complete();
        if admit {
            let io = PipeIo::new(tokio::io::duplex(1).0);
            assert!(in_time(entry.admit(CarrierInfo::new(), io)).await.is_some());
        }
        assert!(entry.reserve_memory(2).is_err());
        entry.release();
        let stats = listener.stats();
        assert_eq!((stats.refused, unused(&stats)), (3, 3));
    }
}
