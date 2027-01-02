//! The error a carrier fails with stays reachable, with its type, from every
//! error, event and count that reports the failure, with both drivers.

#![cfg(all(feature = "tokio", feature = "blocking"))]

use std::error::Error as StdError;
use std::io::{self, Read, Write};
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use zmux::adapter::redirect::RedirectError;
use zmux::{
    CarrierError, ChangeError, Config, ConnectError, Listener, ListenerConfig, PipeAuth, PipeError,
    PipeFailure, PipeHint, PipeIo, PipeOptions, Role, Session, SessionError, SessionEvent,
};

const LOCATION: &str = "https://elsewhere.example/zmux";
const LIMIT: Duration = Duration::from_secs(30);

fn redirect() -> io::Error {
    RedirectError::new(307, LOCATION.to_owned(), "not followed").into()
}

/// The redirect in the chain of sources of `e`, or `e` itself.
fn cause<'a>(e: &'a (dyn StdError + 'static)) -> Option<&'a RedirectError> {
    std::iter::successors(Some(e), |&e| e.source()).find_map(|e| e.downcast_ref())
}

#[track_caller]
fn keeps(e: &(dyn StdError + 'static)) {
    let found = cause(e).unwrap_or_else(|| panic!("the cause is lost: {e:?}"));
    assert_eq!(found.location, LOCATION);
}

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"carrier-error-0123456789abcdefgh")),
        end_to_end: true,
        ..Default::default()
    };
    c
}

// ---- the type --------------------------------------------------------------------------

#[test]
fn a_carrier_error_shares_the_error_and_shows_only_its_kind() {
    let e = CarrierError::from(redirect());
    assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
    keeps(&e);
    assert!(e.source().unwrap().is::<RedirectError>());
    // The error held may quote the peer.
    let failure = PipeFailure::Carrier(e.clone());
    assert_eq!(format!("{failure:?}"), "Carrier(ConnectionRefused)");
    for shown in [
        format!("{e} {e:?}"),
        format!("{failure} {failure:?}"),
        SessionError::PipesLost {
            last: Some(failure.clone()),
        }
        .to_string(),
    ] {
        assert!(!shown.contains("elsewhere"), "{shown}");
    }
    // The kinds decide.
    let bare = CarrierError::from(io::ErrorKind::ConnectionRefused);
    assert_eq!(e, bare);
    assert_ne!(e, CarrierError::from(io::ErrorKind::BrokenPipe));
    assert!(bare.io_error().is_none() && bare.source().is_none());

    // Through `io::Error` and back: one error, not one inside another.
    let io = io::Error::from(e.clone());
    assert_eq!(io.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(io.to_string(), redirect().to_string());
    assert!(io.source().unwrap().is::<RedirectError>());
    let back = CarrierError::from(io);
    assert!(std::ptr::eq(
        e.io_error().unwrap(),
        back.io_error().unwrap()
    ));

    // An error of the operating system is its own source.
    let os = CarrierError::from(io::Error::from_raw_os_error(5));
    let source = os.source().unwrap().downcast_ref::<io::Error>().unwrap();
    assert_eq!(source.raw_os_error(), Some(5));
    assert_eq!(io::Error::from(os).raw_os_error(), Some(5));
    keeps(&CarrierError::from(Arc::new(io::Error::from(e))));
    // One wrapped twice is found all the same.
    keeps(&CarrierError::from(io::Error::other(Arc::new(redirect()))));
}

#[test]
fn every_error_leads_to_the_cause() {
    let failure = PipeFailure::Carrier(redirect().into());
    let last = || Some(failure.clone());
    let session = SessionError::PipesLost { last: last() };
    keeps(&failure);
    keeps(&session);
    keeps(&SessionError::ResumeTimeout { last: last() });
    keeps(&SessionError::HandshakeFailed(redirect().into()));
    keeps(&zmux::StreamError::SessionLost(session.clone()));
    keeps(&zmux::OpenError::SessionLost(session.clone()));
    keeps(&PipeError::Failed(failure.clone()));
    keeps(&PipeError::SessionLost(session.clone()));
    keeps(&PipeError::Io(Arc::new(redirect())));
    keeps(&ConnectError::SessionLost(session.clone()));
    keeps(&ConnectError::Io(Arc::new(redirect())));
    for io in [
        io::Error::from(session.clone()),
        zmux::StreamError::SessionLost(session.clone()).into(),
        zmux::OpenError::SessionLost(session.clone()).into(),
        ConnectError::Io(Arc::new(redirect())).into(),
    ] {
        keeps(&io);
        keeps(&CarrierError::from(io));
    }
}

// ---- tokio -----------------------------------------------------------------------------

#[derive(Default)]
struct Switch(Mutex<(Option<io::Error>, Option<Waker>)>);

impl Switch {
    fn fail(&self) {
        let waker = {
            let mut s = self.0.lock().unwrap();
            s.0 = Some(redirect());
            s.1.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn check(&self, cx: &Context<'_>) -> Option<io::Error> {
        let mut s = self.0.lock().unwrap();
        s.1 = Some(cx.waker().clone());
        s.0.take()
    }
}

/// Reads that fail once the switch is thrown.
struct FailingRead(DuplexStream, Arc<Switch>);

impl AsyncRead for FailingRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(e) = self.1.check(cx) {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

/// Writes that fail at once.
struct FailingWrite;

impl AsyncWrite for FailingWrite {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(redirect()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(redirect()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(redirect()))
    }
}

impl AsyncWrite for FailingRead {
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
}

/// A carrier whose reads fail on the switch, and its far end.
fn failing() -> (PipeIo, Arc<Switch>, PipeIo) {
    let (near, far) = tokio::io::duplex(256 * 1024);
    let switch = Arc::new(Switch::default());
    let io = PipeIo::new(FailingRead(near, switch.clone()));
    (io, switch, PipeIo::new(far))
}

async fn within<T>(what: &str, f: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, f).await.expect(what)
}

/// A session over a failing carrier, and its peer.
async fn pair(config: Config) -> (Session, Arc<Switch>, Session) {
    let (io, switch, far) = failing();
    let (client, server) = tokio::join!(
        Session::start(io, Role::Client, config.clone()),
        Session::start(far, Role::Server, config),
    );
    (client.unwrap(), switch, server.unwrap())
}

#[tokio::test]
async fn a_failed_start_keeps_the_cause() {
    let (io, switch, _far) = failing();
    switch.fail();
    let e = within("start", Session::start(io, Role::Client, Config::default()))
        .await
        .unwrap_err();
    keeps(&e);
    keeps(&io::Error::from(e));

    // The write fails, and nothing ever arrives.
    let (silent, _far) = tokio::io::duplex(1024);
    let io = PipeIo::from_halves(silent, FailingWrite);
    let e = within("start", Session::start(io, Role::Client, Config::default()))
        .await
        .unwrap_err();
    keeps(&e);
}

/// The error a carrier's own failed handshake leaves for its next read.
#[tokio::test]
async fn a_failed_carrier_handshake_keeps_the_cause() {
    let (io, switch, far) = failing();
    // The first bytes wait for a handshake that then has no exporter.
    let io = io
        .with_exporter(|_, _, _| false)
        .with_early_data_in(move || {
            let switch = switch.clone();
            async move { switch.fail() }
        });
    let (server, _client) = Box::pin(within("start", async {
        tokio::join!(
            Session::start(io, Role::Server, Config::default()),
            Session::start(far, Role::Client, Config::default()),
        )
    }))
    .await;
    let e = server.unwrap_err();
    assert!(
        matches!(
            e,
            ConnectError::SessionLost(SessionError::HandshakeFailed(_))
        ),
        "{e:?}"
    );
    keeps(&e);
}

#[tokio::test]
async fn the_loss_of_the_only_pipe_keeps_the_cause() {
    let (client, switch, _server) = pair(Config::default()).await;
    let (mut send, mut recv) = client.open_bi(None).await.unwrap();
    switch.fail();
    let e = within("closing", client.closing()).await;
    assert!(
        matches!(&e, SessionError::PipesLost { last: Some(PipeFailure::Carrier(e)) }
            if e.kind() == io::ErrorKind::ConnectionRefused),
        "{e:?}"
    );
    keeps(&e);
    keeps(&client.close_reason().unwrap());
    let e = within("read", recv.read(&mut [0; 8])).await.unwrap_err();
    keeps(&e);
    keeps(&io::Error::from(e));
    keeps(&within("write", send.write_all(b"late")).await.unwrap_err());
    keeps(&within("open", client.open_bi(None)).await.unwrap_err());
}

/// Every event of a session, as it happens.
struct Traced(tokio::sync::mpsc::UnboundedSender<SessionEvent>);

impl zmux::Tracer for Traced {
    fn trace(&self, _: zmux::SessionId, record: &zmux::TraceRecord) {
        if let zmux::TraceRecord::Event(event) = record {
            let _ = self.0.send(event.clone());
        }
    }
}

type Events = tokio::sync::mpsc::UnboundedReceiver<SessionEvent>;

/// The next failure of a pipe, once the change of its health named it too.
async fn traced_failure(events: &mut Events) -> PipeFailure {
    within("events", async {
        let (mut failed, mut health) = (None, None);
        loop {
            match events.recv().await.expect("the session is traced") {
                SessionEvent::PipeFailed { failure, .. } => failed = failure,
                SessionEvent::PipeHealthChanged(c) if c.failure.is_some() => health = c.failure,
                _ => {}
            }
            if let (Some(failed), Some(health)) = (&failed, &health) {
                keeps(health);
                return failed.clone();
            }
        }
    })
    .await
}

fn serve(listener: &Listener, io: PipeIo) {
    let l = listener.clone();
    tokio::spawn(async move {
        let _ = l
            .handle_pipe(io, PipeHint::from_peer(([127, 0, 0, 1], 0).into()))
            .await;
    });
}

/// A multipath session of a listener, its events, and its peer.
async fn multipath() -> (Listener, Session, Events, Session) {
    let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
    let (io, _switch, far) = failing();
    serve(&listener, far);
    let (events, traced) = tokio::sync::mpsc::unbounded_channel();
    let mut config = config();
    config.hooks.tracer = Some(Arc::new(Traced(events)));
    let client = Session::start(io, Role::Client, config).await.unwrap();
    let server = within("accept", listener.accept()).await.unwrap();
    (listener, client, traced, server)
}

#[tokio::test(start_paused = true)]
async fn idle_sessions_receive_the_same_control_failure() {
    let id = zmux::CarrierConnId::multiplexed();
    let mut sessions = Vec::new();
    for _ in 0..2 {
        let (listener, client, events, server) = multipath().await;
        let (io, _, far) = failing();
        serve(&listener, far);
        let pipe = client
            .add_pipe(io.with_carrier_conn(id.clone()), PipeOptions::new())
            .await
            .unwrap();
        sessions.push((listener, client, events, server, pipe));
    }
    let delay = Duration::from_secs(9);
    id.connection_failed(io::Error::from(zmux::control::CarrierRetryAfter::new(
        delay,
    )));
    id.connection_failed(io::ErrorKind::BrokenPipe);
    for (_, client, events, _, pipe) in &mut sessions {
        let change = within("control failure", async {
            loop {
                if let SessionEvent::PipeHealthChanged(change) = events.recv().await.unwrap()
                    && change.pipe == pipe.id()
                    && change.failure.is_some()
                {
                    break change;
                }
            }
        })
        .await;
        let fault = change.physical_failure.unwrap();
        assert_eq!(fault.report.connection, id);
        assert_eq!(fault.report.round.get(), 1);
        assert_eq!(fault.retry_at, Some(fault.at + delay));
        assert!(client.close_reason().is_none());
    }
}

#[tokio::test]
async fn a_failed_join_keeps_the_cause() {
    let (_listener, client, mut events, _server) = multipath().await;
    // Nobody answers the join: only the carrier's error ends it.
    let (io, switch, _far) = failing();
    switch.fail();
    let e = within("join", client.add_pipe(io, PipeOptions::new()))
        .await
        .map(|p| p.id())
        .unwrap_err();
    assert!(matches!(e, ChangeError::Attempt { .. }), "{e:?}");
    keeps(&e);
    keeps(&traced_failure(&mut events).await);
    assert!(client.close_reason().is_none());
}

#[tokio::test]
async fn the_loss_of_one_of_two_pipes_is_reported_with_the_cause() {
    let (listener, client, mut events, _server) = multipath().await;
    let (io, switch, far) = failing();
    serve(&listener, far);
    let _pipe = within("join", client.add_pipe(io, PipeOptions::new()))
        .await
        .unwrap();
    switch.fail();
    keeps(&traced_failure(&mut events).await);
    assert!(client.close_reason().is_none());
}

/// Lets the carrier fail without waking its session: the peer's notice of
/// the pipe's end comes first.
fn fail_unseen(switch: &Switch) {
    let mut s = switch.0.lock().unwrap();
    s.0 = Some(redirect());
    s.1 = None;
}

/// A pipe whose carrier failed reports that error also when the peer's notice
/// of the end is handled first, and one that only closed after the notice
/// reports the notice.
#[tokio::test(start_paused = true)]
async fn a_carrier_error_behind_the_notice_of_the_peer_is_the_cause() {
    for failed in [true, false] {
        let (listener, client, _events, server) = multipath().await;
        let (io, switch, far) = failing();
        serve(&listener, far);
        let pipe = within("join", client.add_pipe(io, PipeOptions::new()))
            .await
            .unwrap();
        let far = server.pipe(pipe.id()).unwrap();
        within("attached", far.wait_attached()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        if failed {
            fail_unseen(&switch);
        }
        far.abort().unwrap();
        for _ in 0..2 {
            let end = within("end", pipe.closed()).await.unwrap_err();
            if failed {
                keeps(&end);
            } else {
                assert!(
                    matches!(end, PipeError::Failed(PipeFailure::Abandoned(_))),
                    "{end:?}"
                );
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

// ---- blocking --------------------------------------------------------------------------

mod blocking {
    use super::*;
    use zmux::blocking::adapter::PipeHint;
    use zmux::blocking::{Listener, PipeIo, Session, WaitError};

    #[derive(Default)]
    struct State {
        bytes: Vec<u8>,
        failed: bool,
        ended: bool,
    }

    /// One direction of a carrier in memory.
    #[derive(Clone, Default)]
    struct Way(Arc<(Mutex<State>, Condvar)>);

    impl Way {
        fn change(&self, f: impl FnOnce(&mut State)) {
            f(&mut self.0.0.lock().unwrap());
            self.0.1.notify_all();
        }
    }

    impl Read for Way {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut s = self
                .0
                .1
                .wait_while(self.0.0.lock().unwrap(), |s| {
                    s.bytes.is_empty() && !s.failed && !s.ended
                })
                .unwrap();
            if s.failed {
                return Err(redirect());
            }
            let n = s.bytes.len().min(buf.len());
            buf[..n].copy_from_slice(&s.bytes[..n]);
            s.bytes.drain(..n);
            Ok(n)
        }
    }

    impl Write for Way {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.change(|s| s.bytes.extend_from_slice(buf));
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A carrier, the way its reads take, and its far end.
    fn failing() -> (PipeIo, Way, PipeIo) {
        let (down, up) = (Way::default(), Way::default());
        let end = |r: &Way, w: &Way| {
            let (a, b) = (r.clone(), w.clone());
            PipeIo::from_halves(r.clone(), w.clone()).with_closer(move |_| {
                a.change(|s| s.ended = true);
                b.change(|s| s.ended = true);
            })
        };
        (end(&down, &up), down.clone(), end(&up, &down))
    }

    /// Runs `f` on a thread, within the limit.
    fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || tx.send(f()));
        rx.recv_timeout(LIMIT).expect("finished in time")
    }

    fn pair(config: &Config) -> (Session, Way, Session) {
        let (io, way, far) = failing();
        let peer = config.clone();
        let server = std::thread::spawn(move || Session::start(far, Role::Server, peer).unwrap());
        let client = Session::start(io, Role::Client, config.clone()).unwrap();
        (client, way, server.join().unwrap())
    }

    #[test]
    fn a_failed_start_keeps_the_cause() {
        within(|| {
            let (io, way, _far) = failing();
            way.change(|s| s.failed = true);
            let e = Session::start(io, Role::Client, Config::default()).unwrap_err();
            keeps(&e);
            keeps(&io::Error::from(e));
        });
    }

    #[test]
    fn the_loss_of_the_only_pipe_keeps_the_cause() {
        within(|| {
            let (client, way, _server) = pair(&Config::default());
            let (_send, mut recv) = client.open_bi(None).unwrap();
            way.change(|s| s.failed = true);
            keeps(&client.closing().unwrap());
            keeps(&recv.read(&mut [0; 8]).unwrap_err());
            keeps(&client.open_bi(None).unwrap_err());
        });
    }

    #[test]
    fn a_failed_join_keeps_the_cause() {
        within(|| {
            let listener = Listener::new(
                config(),
                ListenerConfig::default(),
                zmux::blocking::ListenerHooks::default(),
            )
            .unwrap();
            let (io, _way, far) = failing();
            let l = listener.clone();
            std::thread::spawn(move || l.handle_pipe(far, PipeHint::default()));
            let client = Session::start(io, Role::Client, config()).unwrap();
            let _server = listener.accept().unwrap();
            let (io, way, _far) = failing();
            way.change(|s| s.failed = true);
            let e = client.add_pipe(io, PipeOptions::new()).unwrap_err();
            let WaitError::Failed(e) = e else {
                panic!("{e:?}")
            };
            keeps(&e);
            assert!(client.close_reason().is_none());
        });
    }
}
