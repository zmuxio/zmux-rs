//! The std driver and the carriers handed to it: each is released exactly once on every
//! failure path of `connect`, `accept`, `add_pipe` and a listener's new session; the close's
//! linger runs from the delivery of `CONNECTION_CLOSE` to a carrier whose writes block; and
//! the redial hook replaces a lost pipe. Every test runs under a watchdog.

#![allow(
    clippy::many_single_char_names,
    reason = "short conventional names in scenario code"
)]
#![allow(
    clippy::large_stack_arrays,
    reason = "scenario code: buffers and futures stay on the stack on purpose, long scripted scenarios read top to bottom"
)]

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use zmux::blocking::adapter::PipeHint;
use zmux::blocking::{Listener, PipeIo, Session, WaitError};
use zmux::{
    ClockDomain, Config, ConnectError, HandleError, ListenerConfig, MonotonicClock, PipeAuth,
    PipeError, PipeId, PipeOptions, SessionEvent, SessionState, VarInt,
};

#[path = "common/clock.rs"]
mod clock;
#[path = "common/patient.rs"]
mod patient;

const PSK: [u8; 32] = *b"blocking-carriers-0123456789abcd";

/// Runs `f` on a thread and fails when it does not finish within `secs`.
fn watchdog<T: Send + 'static>(secs: u64, what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(Duration::from_secs(secs)) {
        Ok(v) => v,
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("{what}: did not resolve within {secs} s"),
        Err(mpsc::RecvTimeoutError::Disconnected) => panic!("{what}: panicked"),
    }
}

fn tcp_pair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (b, _) = l.accept().unwrap();
    (a, b)
}

fn multipath() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(PSK)),
        end_to_end: true,
        ..Default::default()
    };
    c
}

// ---- a counted carrier ----------------------------------------------------------------

/// What happened to one carrier: its halves dropped and its closer's calls.
#[derive(Default)]
struct Counts {
    reader_dropped: AtomicUsize,
    writer_dropped: AtomicUsize,
    closer_dropped: AtomicUsize,
    /// The carrier is muted: reads wait for the closer and writes take [`Counts::slow`].
    muted: AtomicBool,
    /// Writes block until the closer runs.
    blocked: AtomicBool,
    /// A blocked write reached the carrier.
    writing: AtomicBool,
    shut: Mutex<bool>,
    shut_changed: Condvar,
    /// When the last write of a muted carrier completed.
    last_write: Mutex<Option<Instant>>,
}

impl Counts {
    /// Every part of the carrier went.
    fn released(&self) -> bool {
        self.reader_dropped.load(Ordering::SeqCst) == 1
            && self.writer_dropped.load(Ordering::SeqCst) == 1
            && self.closer_dropped.load(Ordering::SeqCst) == 1
    }

    fn wait_shut(&self) {
        let mut s = self.shut.lock().unwrap();
        while !*s {
            s = self.shut_changed.wait(s).unwrap();
        }
    }

    fn is_shut(&self) -> bool {
        *self.shut.lock().unwrap()
    }

    fn publish(&self, change: impl FnOnce()) {
        let _guard = self.shut.lock().unwrap();
        change();
        self.shut_changed.notify_all();
    }

    fn wait_for(&self, ready: impl Fn() -> bool) {
        let _guard = self
            .shut_changed
            .wait_timeout_while(self.shut.lock().unwrap(), Duration::from_secs(30), |_| {
                !ready()
            })
            .unwrap();
        assert!(ready(), "carrier event watchdog expired");
    }
}

/// Waits for carrier release and checks that nothing is released twice.
fn released(c: &Counts, what: &str) {
    c.wait_for(|| c.released());
    assert_eq!(
        (
            c.reader_dropped.load(Ordering::SeqCst),
            c.writer_dropped.load(Ordering::SeqCst),
            c.closer_dropped.load(Ordering::SeqCst),
        ),
        (1, 1, 1),
        "{what}: reader, writer and closer each released once"
    );
}

struct CountedRead(TcpStream, Arc<Counts>);

impl Read for CountedRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // A read already blocked on the socket when the carrier is muted must not deliver
        // what the peer does afterwards (its own close included): every return checks
        // for the mute, so the silence does not depend on when the reader re-entered.
        loop {
            if self.1.muted.load(Ordering::SeqCst) {
                // A peer that goes silent: nothing arrives until the carrier is shut down.
                self.1.wait_shut();
                return Ok(0);
            }
            // A shutdown does not end a read blocked in another thread on every platform
            // (not on Windows, for a peer that sends nothing): the read wakes up to look.
            match self.0.read(buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if self.1.is_shut() {
                        return Ok(0);
                    }
                }
                r => {
                    if self.1.muted.load(Ordering::SeqCst) {
                        continue;
                    }
                    return r;
                }
            }
        }
    }
}

impl Drop for CountedRead {
    fn drop(&mut self) {
        self.1.publish(|| {
            self.1.reader_dropped.fetch_add(1, Ordering::SeqCst);
        });
    }
}

/// How long each write of a muted carrier takes. `CONNECTION_CLOSE` is the second write
/// (a frame of 10 bytes goes first), and the wait for a carrier that does not take it is
/// bounded by two linger timeouts (250 ms at least each): both writes together stay well
/// within the first one, so a late scheduler does not end the wait before the delivery.
const SLOW: Duration = Duration::from_millis(100);

struct CountedWrite(TcpStream, Arc<Counts>);

impl Write for CountedWrite {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.1.blocked.load(Ordering::SeqCst) {
            self.1
                .publish(|| self.1.writing.store(true, Ordering::SeqCst));
            self.1.wait_shut();
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.1.muted.load(Ordering::SeqCst) {
            thread::sleep(SLOW);
            if self.1.is_shut() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            *self.1.last_write.lock().unwrap() = Some(Instant::now());
            // The bytes go nowhere: the peer is silent.
            return Ok(buf.len());
        }
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Drop for CountedWrite {
    fn drop(&mut self) {
        self.1.publish(|| {
            self.1.writer_dropped.fetch_add(1, Ordering::SeqCst);
        });
    }
}

struct Closer(TcpStream, Arc<Counts>);

impl Closer {
    fn shut(&self, how: Shutdown) {
        if how != Shutdown::Write {
            *self.1.shut.lock().unwrap() = true;
            self.1.shut_changed.notify_all();
        }
        let _ = self.0.shutdown(how);
    }
}

impl Drop for Closer {
    fn drop(&mut self) {
        self.1.publish(|| {
            self.1.closer_dropped.fetch_add(1, Ordering::SeqCst);
        });
    }
}

/// A carrier on `s` whose parts count their release.
fn counted(s: TcpStream) -> (PipeIo, Arc<Counts>) {
    let c = Arc::new(Counts::default());
    let closer = Closer(s.try_clone().unwrap(), c.clone());
    s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let io = PipeIo::from_halves(
        CountedRead(s.try_clone().unwrap(), c.clone()),
        CountedWrite(s, c.clone()),
    )
    .with_closer(move |how| closer.shut(how));
    (io, c)
}

// ---- release on the failure paths -----------------------------------------------------

/// `connect` and `accept`: an invalid configuration, a peer that is not zmux, a peer that
/// ends and a handshake timeout each release the carrier once.
#[test]
fn connect_and_accept_release_a_failed_carrier_once() {
    watchdog(30, "connect and accept", || {
        type Start = fn(PipeIo, Config) -> Result<Session, WaitError<ConnectError>>;
        let starts: [(&str, Start); 2] = [
            ("connect", |p, c| Session::start(p, zmux::Role::Client, c)),
            ("accept", |p, c| Session::start(p, zmux::Role::Server, c)),
        ];
        for (name, start) in starts {
            // An invalid configuration: refused before anything runs.
            let (a, _b) = tcp_pair();
            let (io, c) = counted(a);
            let mut bad = Config::default();
            bad.multipath.steady_attachments = 0;
            assert!(matches!(
                start(io, bad),
                Err(WaitError::Failed(ConnectError::InvalidConfig(_)))
            ));
            released(&c, &format!("{name}: invalid configuration"));
            // Not zmux.
            let (a, mut b) = tcp_pair();
            let (io, c) = counted(a);
            b.write_all(&[0xff; 64]).unwrap();
            assert!(start(io, Config::default()).is_err());
            released(&c, &format!("{name}: not zmux"));
            // The peer ends.
            let (a, b) = tcp_pair();
            let (io, c) = counted(a);
            drop(b);
            assert!(start(io, Config::default()).is_err());
            released(&c, &format!("{name}: the peer ended"));
            // A silent peer: the handshake timeout.
            let (a, _b) = tcp_pair();
            let (io, c) = counted(a);
            let mut quick = Config::default();
            quick.timeouts.handshake_timeout = Some(Duration::from_millis(100));
            assert!(start(io, quick).is_err());
            released(&c, &format!("{name}: handshake timeout"));
        }
    });
}

/// A blocking listener with `serve` on a loopback port, accepted sessions kept.
fn listening(config: Config) -> (Listener, std::net::SocketAddr) {
    let l = Listener::new(
        config,
        patient::patient(),
        zmux::blocking::ListenerHooks::default(),
    )
    .unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap();
    let ll = l.clone();
    thread::spawn(move || ll.serve(&tcp));
    (l, addr)
}

/// `add_pipe`: a session without multipath, a join refused by the peer and a join that
/// times out each release the carrier once.
#[test]
fn add_pipe_releases_a_failed_carrier_once() {
    watchdog(30, "add_pipe", || {
        // Without multipath: refused at once.
        let (a, b) = tcp_pair();
        let server = thread::spawn(move || {
            Session::start(PipeIo::from_tcp(b), zmux::Role::Server, Config::default())
        });
        let client =
            Session::start(PipeIo::from_tcp(a), zmux::Role::Client, Config::default()).unwrap();
        let _server = server.join().unwrap().unwrap();
        let (x, _y) = tcp_pair();
        let (io, c) = counted(x);
        assert!(matches!(
            client.add_pipe(io, PipeOptions::default()).err(),
            Some(WaitError::Failed(zmux::ChangeError::NotNegotiated))
        ));
        released(&c, "add_pipe without multipath");
        let _ = client.close(VarInt::ZERO, b"");
        // A multipath session on a listener.
        let mut quick = multipath();
        quick.timeouts.join_timeout = Duration::from_millis(300);
        let (l, addr) = listening(multipath());
        let client = Session::start(
            PipeIo::from_tcp(TcpStream::connect(addr).unwrap()),
            zmux::Role::Client,
            quick,
        )
        .unwrap();
        let _server = l
            .accept_timeout(Duration::from_secs(5))
            .ok()
            .flatten()
            .unwrap();
        // A join the listener closes: the carrier reaches a peer that is not zmux.
        let (x, mut y) = tcp_pair();
        let (io, c) = counted(x);
        let silent = thread::spawn(move || {
            let mut buf = [0; 256];
            let _ = y.read(&mut buf);
            drop(y);
        });
        assert!(client.add_pipe(io, PipeOptions::default()).is_err());
        released(&c, "add_pipe: the peer closed the join");
        silent.join().unwrap();
        // A join nobody answers: the join timeout.
        let (x, _y) = tcp_pair();
        let (io, c) = counted(x);
        assert!(matches!(
            client.add_pipe(io, PipeOptions::default()).err(),
            Some(WaitError::Failed(zmux::ChangeError::Attempt {
                reason: zmux::AttemptReason::Deadline,
                ..
            }))
        ));
        released(&c, "add_pipe: the join timed out");
        // No live pipe stays behind (a failed one awaits its retirement).
        let live: Vec<_> = client
            .pipes()
            .iter()
            .map(zmux::blocking::Pipe::stats)
            .filter(|p| p.send.as_ref().unwrap().state != zmux::OutboundState::Failed)
            .map(|p| p.pipe)
            .collect();
        assert_eq!(live, [PipeId::new(0)]);
        let _ = client.close(VarInt::ZERO, b"");
        l.close();
    });
}

/// Holds the flush of the listener's Join reply: the second, after the
/// parameters every new carrier gets first.
struct ReplyWriter {
    buffered: io::BufWriter<TcpStream>,
    flushes: usize,
    gate: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
}

impl Write for ReplyWriter {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.buffered.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        if self.flushes == 2
            && let Some((entered, release)) = self.gate.take()
        {
            entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(3)).unwrap();
        }
        self.buffered.flush()
    }
}

#[test]
fn authenticated_refusal_returns_before_reply_flush() {
    watchdog(10, "authenticated refusal", || {
        let mut config = multipath();
        config.multipath.steady_attachments = 2;
        config.multipath.join_headroom = 0;
        let (listener, addr) = listening(config);
        let dial = || PipeIo::from_tcp(TcpStream::connect(addr).unwrap());
        let config = multipath();
        let client = Session::start(dial(), zmux::Role::Client, config).unwrap();
        let _server = listener.accept().unwrap();
        let (local, peer) = tcp_pair();
        let joined = {
            let listener = listener.clone();
            thread::spawn(move || listener.handle_pipe(PipeIo::from_tcp(peer), PipeHint::default()))
        };
        client
            .add_pipe(PipeIo::from_tcp(local), PipeOptions::default())
            .unwrap();
        // Client-side Join completion can precede release of the listener's setup slot.
        joined.join().unwrap().unwrap();
        let mut limits = listener.limits();
        limits.max_pending = Some(1);
        listener.set_limits(limits).unwrap();
        let (near, far) = tcp_pair();
        let (entered, flushing) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let (result, setup) = mpsc::channel();
        let writer = ReplyWriter {
            buffered: io::BufWriter::new(far.try_clone().unwrap()),
            flushes: 0,
            gate: Some((entered, gate)),
        };
        let closer = far.try_clone().unwrap();
        let io = PipeIo::from_halves(far, writer).with_closer(move |how| {
            let _ = closer.shutdown(how);
        });
        let l = listener.clone();
        thread::spawn(move || {
            result.send(l.handle_pipe(io, PipeHint::default())).unwrap();
        });
        let refused = client
            .test_begin_join(PipeIo::from_tcp(near), &PipeOptions::default())
            .unwrap();
        flushing.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(
            setup.recv_timeout(Duration::from_secs(1)).unwrap(),
            Err(HandleError::Refused)
        );
        // An EOF carrier reaches first-record classification only with a slot.
        let probe = || {
            let entered = Arc::new(AtomicBool::new(false));
            let seen = entered.clone();
            let (local, peer) = tcp_pair();
            drop(peer);
            let io = PipeIo::from_tcp(local).with_exporter_async(move |_| {
                seen.store(true, Ordering::SeqCst);
                std::future::ready(Ok(vec![0; 32]))
            });
            let _ = listener.handle_pipe(io, PipeHint::default());
            entered.load(Ordering::SeqCst)
        };
        assert!(!probe());
        let mut limits = listener.limits();
        limits.max_pending = Some(2);
        listener.set_limits(limits).unwrap();
        let (local, _peer) = tcp_pair();
        let (started, waiting) = mpsc::channel();
        let second = PipeIo::from_tcp(local).with_exporter_async(move |_| {
            started.send(()).unwrap();
            std::future::pending()
        });
        let other = listener.clone();
        let held = thread::spawn(move || other.handle_pipe(second, PipeHint::default()));
        waiting.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(!probe());
        release.send(()).unwrap();
        assert!(matches!(
            refused.wait_joined(),
            Err(WaitError::Failed(PipeError::Failed(
                zmux::PipeFailure::JoinRefused
            )))
        ));
        let until = Instant::now() + Duration::from_secs(1);
        while !probe() {
            assert!(Instant::now() < until, "the refusal still holds the slot");
            thread::yield_now();
        }
        listener.close();
        assert_eq!(held.join().unwrap(), Err(HandleError::Refused));
    });
}

/// Retirement wakes the reader; releasing it can finish later.
#[test]
fn pipe_closed_waits_for_the_blocking_reader() {
    struct Reader {
        stream: TcpStream,
        ending: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }
    impl Read for Reader {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.stream.read(b)
        }
    }
    impl Drop for Reader {
        fn drop(&mut self) {
            let _ = self.ending.send(());
            let _ = self.release.recv_timeout(Duration::from_secs(5));
        }
    }
    watchdog(10, "pipe reader cleanup", || {
        let (listener, addr) = listening(multipath());
        let client = Session::start(
            PipeIo::from_tcp(TcpStream::connect(addr).unwrap()),
            zmux::Role::Client,
            multipath(),
        )
        .unwrap();
        let _server = listener.accept().unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        let (ending, at_drop) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let reader = Reader {
            stream: stream.try_clone().unwrap(),
            ending,
            release: gate,
        };
        let closer = stream.try_clone().unwrap();
        let io = PipeIo::from_halves(reader, stream).with_closer(move |how| {
            let _ = closer.shutdown(how);
        });
        let pipe = client.add_pipe(io, PipeOptions::default()).unwrap();
        pipe.abort().unwrap();
        at_drop.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(matches!(
            pipe.closed_timeout(Duration::ZERO),
            Err(WaitError::TimedOut)
        ));
        release.send(()).unwrap();
        assert!(matches!(
            pipe.closed_timeout(Duration::from_secs(3)),
            Err(WaitError::Failed(PipeError::Failed(
                zmux::PipeFailure::Aborted
            )))
        ));
        listener.close();
    });
}

/// A listener's new session: not zmux, a silent carrier, a carrier after `close`, and a
/// session whose handshake fails each release the carrier once.
#[test]
fn a_listener_releases_a_failed_carrier_once() {
    watchdog(30, "listener", || {
        let mut limits = ListenerConfig::default();
        limits.limits.first_record_timeout = Duration::from_secs(10);
        let patient = limits.limits;
        let l = Listener::new(
            Config::default(),
            limits,
            zmux::blocking::ListenerHooks::default(),
        )
        .unwrap();
        // Not zmux.
        let (a, mut b) = tcp_pair();
        b.write_all(&[0xff; 64]).unwrap();
        let (io, c) = counted(a);
        assert_eq!(
            l.handle_pipe(io, PipeHint::default()),
            Err(HandleError::Rejected)
        );
        released(&c, "listener: not zmux");
        // Silent past the first-record timeout.
        let mut brief = patient;
        brief.first_record_timeout = Duration::from_millis(100);
        l.set_limits(brief).unwrap();
        let (a, _b) = tcp_pair();
        let (io, c) = counted(a);
        assert_eq!(
            l.handle_pipe(io, PipeHint::default()),
            Err(HandleError::TimedOut)
        );
        released(&c, "listener: silent");
        l.set_limits(patient).unwrap();
        // A client whose session handshake stops after its first record.
        let (a, b) = tcp_pair();
        let (io, c) = counted(a);
        let client = thread::spawn(move || {
            let mut quick = Config::default();
            quick.timeouts.handshake_timeout = Some(Duration::from_millis(50));
            // The client gives up first and closes; the listener's session fails.
            let _ = Session::start(PipeIo::from_tcp(b), zmux::Role::Client, quick);
        });
        let r = l.handle_pipe(io, PipeHint::default());
        client.join().unwrap();
        if r.is_ok() {
            // Started, then failed: the session's threads release the carrier.
            let s = l.accept_timeout(Duration::from_secs(5)).ok().flatten();
            drop(s);
        }
        released(&c, "listener: the session's handshake failed");
        // After close.
        l.close();
        let (a, _b) = tcp_pair();
        let (io, c) = counted(a);
        assert_eq!(
            l.handle_pipe(io, PipeHint::default()),
            Err(HandleError::Refused)
        );
        released(&c, "listener: closed");
    });
}

/// A later `on_reject` is dropped when the listener closes, as on the tokio
/// listener: the handler ends with the close, not at the handshake timeout.
#[test]
fn a_later_reject_policy_ends_with_the_listener() {
    watchdog(30, "later reject", || {
        let mut limits = ListenerConfig::default();
        limits.limits.handshake_timeout = Some(Duration::from_secs(30));
        let (entered, pending) = mpsc::channel();
        let hold = Arc::new(());
        limits.on_reject = Some(zmux::OnReject::new_async({
            let hold = hold.clone();
            move |_| {
                let entered = entered.clone();
                let hold = hold.clone();
                async move {
                    entered.send(()).unwrap();
                    let decision = std::future::pending().await;
                    drop(hold);
                    decision
                }
            }
        }));
        let refuse = zmux::blocking::InboundTransform::new(|pipe, _| {
            let error = zmux::RejectError::new(Some(1), None, "auth");
            Err(zmux::__private::listener::Refused::error(error, pipe))
        });
        let l = Listener::new(Config::default(), limits, refuse.into()).unwrap();
        let (a, _b) = tcp_pair();
        let handler = {
            let l = l.clone();
            thread::spawn(move || l.handle_pipe(PipeIo::from_tcp(a), PipeHint::default()))
        };
        pending.recv().unwrap();
        assert_eq!(Arc::strong_count(&hold), 3);
        l.close();
        assert!(handler.join().unwrap().is_err());
        assert_eq!(Arc::strong_count(&hold), 2);
    });
}

// ---- the close's linger ---------------------------------------------------------------

/// A session on a counted carrier to a blocking peer.
fn counted_session() -> (Session, Session, Arc<Counts>) {
    counted_session_with(Config::default())
}

/// [`counted_session`] with the client's own configuration.
fn counted_session_with(client: Config) -> (Session, Session, Arc<Counts>) {
    let (a, b) = tcp_pair();
    let server = thread::spawn(move || {
        Session::start(PipeIo::from_tcp(b), zmux::Role::Server, Config::default())
    });
    let (io, counts) = counted(a);
    let client = Session::start(io, zmux::Role::Client, client).unwrap();
    (client, server.join().unwrap().unwrap(), counts)
}

fn wait_closed(s: &Session, secs: u64) -> Instant {
    let end = Instant::now() + Duration::from_secs(secs);
    while s.info().state != SessionState::Closed {
        assert!(Instant::now() < end, "the session did not end");
        thread::sleep(Duration::from_millis(1));
    }
    Instant::now()
}

/// The peer reading: `close` returns as soon as the carrier took `CONNECTION_CLOSE`. The
/// hand-off and linger timers last an hour, so a close that returns (within the watchdog)
/// waited for neither.
#[test]
fn close_returns_at_once_while_the_peer_reads() {
    watchdog(20, "close while the peer reads", || {
        let hour = Duration::from_secs(3600);
        let mut c = Config::default();
        c.test_hooks().close_handoff_limit = Some(hour);
        c.test_hooks().linger_timeout = Some(hour);
        let (client, server, counts) = counted_session_with(c);
        client.abort(VarInt::from_u32(7), b"bye");
        assert!(server.closing_timeout(Duration::from_secs(5)).is_ok());
        drop(client);
        released(&counts, "close while the peer reads");
    });
}

/// A coded close: what was written reaches the peer ahead of the code, the peer sees the
/// code and the reason, and `wait` returns once the peer ended its side, well before the
/// linger timeout; a later plain close changes nothing.
#[test]
fn a_coded_close_delivers_its_code_and_the_wait_confirms_it() {
    watchdog(20, "a coded close", || {
        let mut c = Config::default();
        c.test_hooks().linger_timeout = Some(Duration::from_secs(3600));
        let (client, server, _counts) = counted_session_with(c);
        let (mut w, _r) = client.open_bi(None).unwrap();
        w.write_all(&[5; 100_000]).unwrap();
        w.finish().unwrap();
        // Accepted before the close: a later accept fails with the session's error.
        let (_sw, mut r) = server.accept_bi_timeout(Duration::from_secs(5)).unwrap();
        let _ = client.close(VarInt::from_u32(0x2a), b"bye");
        let _ = client.close(VarInt::ZERO, b"");
        let got = r.read_to_end(200_000).unwrap();
        assert_eq!(got, [5; 100_000]);
        let e = server.closing_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            matches!(&e, zmux::SessionError::ApplicationClosed { code, reason, remote: true }
                if *code == VarInt::from_u32(0x2a) && reason.as_ref() == b"bye"),
            "{e:?}"
        );
        assert!(
            client.closed_timeout(Duration::from_secs(5)).is_ok(),
            "the wait confirmed the delivery"
        );
    });
}

/// The hand-off deadline releases a close whose carrier cannot write.
#[test]
fn close_is_bounded_while_writes_block() {
    watchdog(30, "close while writes block", || {
        let handoff = Duration::from_secs(2);
        let (clock, domain) = clock::ManualClock::domain(Duration::ZERO);
        let deadline = domain.now() + handoff;
        let mut config = Config::default();
        config.runtime.clock_domain = domain;
        config.test_hooks().close_handoff_limit = Some(handoff);
        config.test_hooks().linger_timeout = Some(Duration::from_secs(3));
        let (client, _server, counts) = counted_session_with(config);
        counts.blocked.store(true, Ordering::SeqCst);
        let closing = {
            let client = client.clone();
            thread::spawn(move || client.close(VarInt::ZERO, b""))
        };
        counts.wait_for(|| counts.writing.load(Ordering::SeqCst));
        client.closing().unwrap();
        let before = deadline.checked_sub(Duration::from_nanos(1)).unwrap();
        clock.advance(before.saturating_duration_since(clock.now()));
        assert_eq!(client.info().state, SessionState::Closing);
        assert!(!counts.is_shut());
        clock.advance(Duration::from_nanos(1));
        let _ = closing.join().unwrap();
        client.closed().unwrap();
        drop(client);
        released(&counts, "close while writes block");
    });
}

/// Writes that block: an abort queues `CONNECTION_CLOSE` behind a write the carrier never
/// completes; the hand-off limit (1 s) and the linger still end the session, closing the
/// carrier, which releases the stuck write.
#[test]
fn abort_ends_while_writes_block() {
    watchdog(20, "abort while writes block", || {
        let (client, _server, counts) = counted_session();
        counts.blocked.store(true, Ordering::SeqCst);
        // A write the carrier never completes, ahead of CONNECTION_CLOSE.
        let (mut w, _r) = client.open_bi(None).unwrap();
        let _ = w.write_all(&[1; 1000]);
        thread::sleep(Duration::from_millis(50));
        let begun = Instant::now();
        client.abort(VarInt::from_u32(3), b"gone");
        let ended = wait_closed(&client, 5);
        assert!(
            ended - begun < Duration::from_secs(3),
            "{:?}",
            ended - begun
        );
        drop(w);
        drop(client);
        released(&counts, "abort while writes block");
    });
}

/// Writes that block: the idle timeout's `CONNECTION_CLOSE` never reaches the carrier, and
/// the session still ends within the close bounds.
#[test]
fn idle_close_ends_while_writes_block() {
    watchdog(20, "idle close while writes block", || {
        let mut c = Config::default();
        c.timeouts.max_idle_timeout = Some(Duration::from_millis(300));
        c.scheduling.liveness.keep_alive_period = None;
        let (client, _server, counts) = counted_session_with(c);
        counts.blocked.store(true, Ordering::SeqCst);
        let (mut w, _r) = client.open_bi(None).unwrap();
        let _ = w.write_all(&[1; 1000]);
        let begun = Instant::now();
        let ended = wait_closed(&client, 8);
        assert!(
            ended - begun < Duration::from_secs(4),
            "{:?}",
            ended - begun
        );
        drop(w);
        drop(client);
        released(&counts, "idle close while writes block");
    });
}

/// A slow carrier delivers `CONNECTION_CLOSE` late, to a peer that stays silent: the linger
/// (250 ms at least) runs from that delivery, not from the call.
#[test]
fn the_linger_runs_from_the_delivery() {
    watchdog(20, "linger from delivery", || {
        let (client, _server, counts) = counted_session();
        counts.muted.store(true, Ordering::SeqCst);
        let begun = Instant::now();
        let _ = client.close(VarInt::ZERO, b"");
        let returned = Instant::now();
        let ended = wait_closed(&client, 5);
        let delivered = counts
            .last_write
            .lock()
            .unwrap()
            .expect("CONNECTION_CLOSE written");
        // `close` returned at the delivery, the slow write's time after the call.
        assert!(returned - begun >= SLOW.saturating_sub(Duration::from_millis(50)));
        assert!(returned >= delivered);
        assert!(
            ended - delivered >= Duration::from_millis(240),
            "the linger ended {:?} after the delivery",
            ended - delivered
        );
        // A guard against a hang only, above three linger periods and a second.
        assert!(ended - delivered < Duration::from_millis(2500));
        drop(client);
        released(&counts, "linger from delivery");
    });
}

// ---- the redial hook ------------------------------------------------------------------

/// A lost pipe of a dialling session with resume is replaced by the redial hook, without
/// `ResumeUnattended`; a session a listener accepted runs no hook.
#[test]
fn the_redial_hook_replaces_a_lost_pipe() {
    watchdog(30, "multipath.redial", || {
        let mut server = multipath();
        server.multipath.resume_timeout = Some(Duration::from_secs(10));
        // A hook of the accepting side is never run.
        let ran = Arc::new(AtomicUsize::new(0));
        let r = ran.clone();
        server.multipath.redial = Some(zmux::Redial::blocking(move |_| {
            r.fetch_add(1, Ordering::SeqCst);
            Err(io::ErrorKind::Unsupported.into())
        }));
        let (l, addr) = listening(server);
        let dials = Arc::new(AtomicUsize::new(0));
        let d = dials.clone();
        let mut client = multipath();
        client.multipath.resume_timeout = Some(Duration::from_secs(10));
        client.multipath.redial_backoff.min = Duration::from_millis(50);
        client.multipath.redial = Some(zmux::Redial::blocking(move |_| {
            d.fetch_add(1, Ordering::SeqCst);
            Ok(PipeIo::from_tcp(TcpStream::connect(addr)?))
        }));
        let c = Session::start(
            PipeIo::from_tcp(TcpStream::connect(addr).unwrap()),
            zmux::Role::Client,
            client,
        )
        .unwrap();
        let s = l
            .accept_timeout(Duration::from_secs(5))
            .ok()
            .flatten()
            .unwrap();
        c.pipe(PipeId::new(0)).unwrap().abort().unwrap();
        let mut seen = Vec::new();
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match c.next_event_timeout(left) {
                Ok(Some(e)) => {
                    let done = matches!(e, SessionEvent::SessionResumed);
                    seen.push(e);
                    if done {
                        break;
                    }
                }
                other => panic!("{other:?} after {seen:?}"),
            }
        }
        assert!(
            !seen
                .iter()
                .any(|e| matches!(e, SessionEvent::ResumeUnattended)),
            "{seen:?}"
        );
        assert!(dials.load(Ordering::SeqCst) >= 1);
        // The session works over the replacement.
        let (mut w, mut rd) = c.open_bi(None).unwrap();
        w.write_all(b"after the redial").unwrap();
        w.finish().unwrap();
        let (mut sw, mut sr) = s.accept_bi().unwrap();
        let got = sr.read_to_end(1 << 10).unwrap();
        sw.write_all(&got).unwrap();
        sw.finish().unwrap();
        assert_eq!(rd.read_to_end(1 << 10).unwrap(), b"after the redial");
        assert_eq!(ran.load(Ordering::SeqCst), 0);
        let _ = c.close(VarInt::ZERO, b"");
        l.close();
    });
}

/// `replace_pipes` advances the epoch and replaces every pipe, make before break, with one
/// dialled through the redial hook and joined in the new epoch; without the hook it is the
/// configuration error.
#[test]
fn replace_pipes_replaces_every_pipe() {
    watchdog(30, "replace_pipes", || {
        let manual = || {
            let mut c = multipath();
            c.security.epoch_policy = zmux::EpochPolicy::MANUAL;
            c.scheduling.liveness.probe_interval = Some(zmux::Cap::Fixed(Duration::from_secs(1)));
            c.scheduling.liveness.probe_jitter = 0.0;
            c.multipath.stability.hold_for = Duration::from_millis(20);
            c
        };
        let (l, addr) = listening(manual());
        let none = Session::start(
            PipeIo::from_tcp(TcpStream::connect(addr).unwrap()),
            zmux::Role::Client,
            manual(),
        )
        .unwrap();
        let rejected_peer = l.accept().unwrap();
        assert!(matches!(
            none.membership().replace_pipes_timeout(Duration::from_secs(5)),
            Err(WaitError::Failed(PipeError::InvalidOptions(e))) if e.field() == "multipath.redial"
        ));
        let _ = none.close(VarInt::ZERO, b"");
        drop(rejected_peer);
        let dials = Arc::new(AtomicUsize::new(0));
        let d = dials.clone();
        let mut client = manual();
        client.multipath.redial = Some(zmux::Redial::blocking(move |_| {
            d.fetch_add(1, Ordering::SeqCst);
            Ok(PipeIo::from_tcp(TcpStream::connect(addr)?))
        }));
        let c = Session::start(
            PipeIo::from_tcp(TcpStream::connect(addr).unwrap()),
            zmux::Role::Client,
            client,
        )
        .unwrap();
        let s = l
            .accept_timeout(Duration::from_secs(5))
            .ok()
            .flatten()
            .unwrap();
        assert_eq!(c.security().epoch(), Some(0));
        // The exchange runs over a pipe joined Sealed or Bound.
        c.add_pipe(
            PipeIo::from_tcp(TcpStream::connect(addr).unwrap()),
            PipeOptions::new(),
        )
        .unwrap();
        let before: Vec<_> = c.pipes().iter().map(zmux::blocking::Pipe::id).collect();
        c.membership()
            .replace_pipes_timeout(Duration::from_secs(20))
            .unwrap();
        assert_eq!(c.security().epoch(), Some(1));
        assert!(dials.load(Ordering::SeqCst) >= before.len());
        let live: Vec<_> = c
            .snapshot()
            .pipes
            .into_iter()
            .filter(|p| p.send.as_ref().map(|s| s.state) == Some(zmux::OutboundState::Active))
            .collect();
        assert_ne!(live, [] as [zmux::PipeStats; 0]);
        for p in &live {
            assert!(!before.contains(&p.pipe), "{p:?}");
            let epoch = c.pipe(p.pipe).unwrap().diagnostics().epoch;
            assert_eq!(epoch, Some(1), "{p:?}");
        }
        let (mut w, mut rd) = c.open_bi(None).unwrap();
        w.write_all(b"after the replacement").unwrap();
        w.finish().unwrap();
        let (mut sw, mut sr) = s.accept_bi().unwrap();
        let got = sr.read_to_end(1 << 10).unwrap();
        sw.write_all(&got).unwrap();
        sw.finish().unwrap();
        assert_eq!(rd.read_to_end(1 << 10).unwrap(), b"after the replacement");
        let _ = c.close(VarInt::ZERO, b"");
        l.close();
    });
}

// ---- dropped handles --------------------------------------------------------------

/// Runs `f` while no carrier can write, then opens the gate again.
fn gate_shut(gate: &Gate, f: impl FnOnce()) {
    gate.set(true);
    f();
    gate.set(false);
}

fn streams_active(s: &Session) -> u64 {
    s.stats().streams.active
}

/// Waits until neither session has an active stream, at most 3 s.
fn all_released(a: &Session, b: &Session, what: &str) {
    let end = Instant::now() + Duration::from_secs(3);
    while streams_active(a) + streams_active(b) > 0 {
        assert!(
            Instant::now() < end,
            "{what}: {} and {} streams still active",
            streams_active(a),
            streams_active(b)
        );
        thread::sleep(Duration::from_millis(2));
    }
}

/// Every carrier's writes, on both sides, wait while the gate is shut.
#[derive(Default)]
struct Gate {
    shut: Mutex<bool>,
    changed: Condvar,
}

impl Gate {
    fn set(&self, shut: bool) {
        *self.shut.lock().unwrap() = shut;
        self.changed.notify_all();
    }
}

#[derive(Clone)]
struct SharedSocket(Arc<TcpStream>);

impl Read for SharedSocket {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(b)
    }
}

impl Write for SharedSocket {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        (&*self.0).write(b)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

struct GatedWrite(SharedSocket, Arc<Gate>);

impl Write for GatedWrite {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut shut = self.1.shut.lock().unwrap();
        while *shut {
            shut = self.1.changed.wait(shut).unwrap();
        }
        drop(shut);
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// A carrier on `s` whose writes pass `gate`.
fn gated(s: TcpStream, gate: &Arc<Gate>) -> PipeIo {
    let socket = SharedSocket(Arc::new(s));
    let closer = PipeIo::tcp_closer(socket.0.clone());
    PipeIo::from_halves(socket.clone(), GatedWrite(socket, gate.clone())).with_closer(closer)
}

/// Dropped stream handles are released by the session, promptly and without blocking the
/// dropping thread, also after pipe 0 was replaced: the release is not tied to a pipe. The
/// drops run while no carrier can write, so a drop that returns waited for no write.
#[test]
fn dropped_streams_are_released_after_pipe_0_went() {
    watchdog(30, "dropped streams", || {
        let gate = Arc::new(Gate::default());
        let l = Listener::new(
            multipath(),
            patient::patient(),
            zmux::blocking::ListenerHooks::default(),
        )
        .unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp.local_addr().unwrap();
        {
            let (l, gate) = (l.clone(), gate.clone());
            thread::spawn(move || {
                while let Ok((s, peer)) = tcp.accept() {
                    let (l, io) = (l.clone(), gated(s, &gate));
                    thread::spawn(move || l.handle_pipe(io, PipeHint { source: Some(peer) }));
                }
            });
        }
        let dial = || gated(TcpStream::connect(addr).unwrap(), &gate);
        let c = Session::start(dial(), zmux::Role::Client, multipath()).unwrap();
        let s = l
            .accept_timeout(Duration::from_secs(5))
            .ok()
            .flatten()
            .unwrap();
        let p1 = c.add_pipe(dial(), PipeOptions::default()).unwrap();
        c.pipe(PipeId::new(0)).unwrap().abort().unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while s.pipe(PipeId::new(0)).is_some_and(|p| {
            let stats = p.stats();
            stats.ended_at.is_none() && stats.send.unwrap().state != zmux::OutboundState::Failed
        }) {
            assert!(Instant::now() < end, "pipe 0 still serves the server");
            thread::sleep(Duration::from_millis(2));
        }
        // Every kind of handle, each dropped unfinished, on both sides.
        for round in 0..3 {
            let (mut w, r) = c.open_bi(None).unwrap();
            w.write_all(b"unfinished").unwrap();
            let (sw, mut sr) = s.accept_bi().unwrap();
            let mut buf = [0; 10];
            sr.read_exact(&mut buf).unwrap();
            match round {
                0 => gate_shut(&gate, || drop((w, r, sw, sr))),
                1 => gate_shut(&gate, || drop((sr, sw, r, w))),
                _ => {
                    gate_shut(&gate, || drop((w, r)));
                    // The peer's handles end with the reset and the stop.
                    assert!(sr.read_to_end(1 << 10).is_err());
                    gate_shut(&gate, || drop((sw, sr)));
                }
            }
            all_released(&c, &s, &format!("round {round}"));
        }
        assert_eq!(p1.stats().ended_at, None);
        let _ = c.close(VarInt::ZERO, b"");
        l.close();
    });
}

#[test]
fn closing_listener_interrupts_pending_blocking_exporter() {
    watchdog(5, "blocking exporter cancellation", || {
        let mut limits = ListenerConfig::default();
        limits.limits.handshake_timeout = None;
        let listener = Listener::new(
            multipath(),
            limits,
            zmux::blocking::ListenerHooks::default(),
        )
        .unwrap();
        let (local, mut peer) = tcp_pair();
        let (entered, started) = mpsc::channel();
        let io = PipeIo::from_tcp(local).with_exporter_async(move |_| {
            entered.send(()).unwrap();
            std::future::pending()
        });
        let l = listener.clone();
        let handler = thread::spawn(move || l.handle_pipe(io, PipeHint::default()));
        started.recv_timeout(Duration::from_secs(2)).unwrap();
        listener.close();
        assert_eq!(handler.join().unwrap(), Err(HandleError::Refused));
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    });
}

#[test]
fn one_way_handoff_ends_only_the_unused_tcp_direction() {
    watchdog(8, "directional TCP handoff", || {
        let (listener, addr) = listening(multipath());
        let client = Session::start(
            PipeIo::from_tcp(TcpStream::connect(addr).unwrap()),
            zmux::Role::Client,
            multipath(),
        )
        .unwrap();
        let server = listener.accept().unwrap();
        let (near, far) = tcp_pair();
        let mut eof = near.try_clone().unwrap();
        let (done, handled) = mpsc::channel();
        let l = listener.clone();
        thread::spawn(move || {
            done.send(l.handle_pipe(PipeIo::from_tcp(far), PipeHint::default()))
                .unwrap();
        });
        let mut options = PipeOptions::new();
        options.direction = zmux::PipeDirection::Out;
        // Keep the probe's socket read side open when the client retires
        // its unused reader. EOF can now come only from the server's FIN.
        let closer = near.try_clone().unwrap();
        let observed =
            PipeIo::from_halves(near.try_clone().unwrap(), near).with_closer(move |how| {
                if how != Shutdown::Read {
                    let _ = closer.shutdown(how);
                }
            });
        let added = client.add_pipe(observed, options).unwrap();
        handled
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap();
        eof.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(eof.read(&mut [0]).unwrap(), 0);
        let mut reverse = PipeOptions::new();
        reverse.direction = zmux::PipeDirection::In;
        let _reverse = client
            .add_pipe(PipeIo::from_tcp(TcpStream::connect(addr).unwrap()), reverse)
            .unwrap();
        added.wait_attached().unwrap();
        client.pipe(PipeId::new(0)).unwrap().abort().unwrap();
        let payload = vec![83; 32768];
        let before = added.stats().send.as_ref().unwrap().bytes_sent;
        let mut send = client.open_uni(None).unwrap();
        send.write_all(&payload).unwrap();
        send.finish().unwrap();
        let mut recv = server.accept_uni().unwrap();
        assert_eq!(recv.read_to_end(payload.len()).unwrap(), payload);
        assert!(added.stats().send.as_ref().unwrap().bytes_sent - before >= payload.len() as u64);
        listener.close();
    });
}

#[test]
fn confirmed_blocking_join_returns_while_unused_half_drops() {
    struct Half {
        stream: TcpStream,
        gate: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
    }
    impl Read for Half {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.stream.read(b)
        }
    }
    impl Write for Half {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.stream.write(b)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.stream.flush()
        }
    }
    impl Drop for Half {
        fn drop(&mut self) {
            if let Some((entered, gate)) = self.gate.take() {
                let _ = entered.send(());
                let _ = gate.recv_timeout(Duration::from_secs(4));
            }
        }
    }
    watchdog(12, "one-way half cleanup", || {
        let (listener, addr) = listening(multipath());
        let client = Session::start(
            PipeIo::from_tcp(TcpStream::connect(addr).unwrap()),
            zmux::Role::Client,
            multipath(),
        )
        .unwrap();
        let _server = listener.accept().unwrap();
        for direction in [zmux::PipeDirection::Out, zmux::PipeDirection::In] {
            let (near, far) = tcp_pair();
            let (entered, dropping) = mpsc::channel();
            let (release, gate) = mpsc::channel();
            let mut latch = Some((entered, gate));
            let r = Half {
                stream: far.try_clone().unwrap(),
                gate: if direction == zmux::PipeDirection::In {
                    latch.take()
                } else {
                    None
                },
            };
            let w = Half {
                stream: far.try_clone().unwrap(),
                gate: latch,
            };
            let io = PipeIo::from_halves(r, w).with_closer(move |how| {
                let _ = far.shutdown(how);
            });
            let l = listener.clone();
            let (done, handled) = mpsc::channel();
            thread::spawn(move || done.send(l.handle_pipe(io, PipeHint::default())).unwrap());
            let mut options = PipeOptions::new();
            options.direction = direction;
            let _pipe = client
                .test_begin_join(PipeIo::from_tcp(near), &options)
                .unwrap();
            dropping.recv_timeout(Duration::from_secs(3)).unwrap();
            handled
                .recv_timeout(Duration::from_secs(1))
                .unwrap()
                .unwrap();
            release.send(()).unwrap();
        }
        listener.close();
    });
}

#[test]
fn replacement_carrier_receives_setup_interrupts() {
    struct Reading(SharedSocket, mpsc::Sender<()>);
    impl Read for Reading {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.1.send(()).unwrap();
            self.0.read(b)
        }
    }
    watchdog(30, "replacement closer", || {
        for stop in [true, false] {
            let (input, _peer) = tcp_pair();
            let (output, mut actual_peer) = tcp_pair();
            let (at_read, entered) = mpsc::channel();
            let output = SharedSocket(Arc::new(output));
            let closer = PipeIo::tcp_closer(output.0.clone());
            let replacement = Mutex::new(Some(
                PipeIo::from_halves(Reading(output.clone(), at_read), output).with_closer(closer),
            ));
            let transform = zmux::blocking::InboundTransform::new(move |_, _| {
                Ok(replacement.lock().unwrap().take().unwrap())
            });
            let mut limits = ListenerConfig::default();
            let timeout = Duration::from_secs(5);
            limits.limits.first_record_timeout = timeout;
            let (clock, domain) = clock::ManualClock::domain(Duration::ZERO);
            let mut config = multipath();
            config.runtime.clock_domain = domain;
            let listener = Listener::new(config, limits, transform.into()).unwrap();
            let l = listener.clone();
            let task =
                thread::spawn(move || l.handle_pipe(PipeIo::from_tcp(input), PipeHint::default()));
            entered.recv_timeout(Duration::from_secs(10)).unwrap();
            // The parameters went to the replacement. They are written beside
            // the read: an interrupt before them would end the carrier silent.
            actual_peer.read_exact(&mut [0]).unwrap();
            if stop {
                listener.close();
            } else {
                clock.advance(timeout);
            }
            // The carrier lingers on the stopped clock until the peer ends it.
            actual_peer.read_to_end(&mut Vec::new()).unwrap();
            drop(actual_peer);
            assert!(task.join().unwrap().is_err());
        }
    });
}

#[test]
fn listener_close_before_accept_uses_application_zero() {
    watchdog(5, "closing a queued session", || {
        let listener = Listener::new(
            Config::default(),
            patient::patient(),
            zmux::blocking::ListenerHooks::default(),
        )
        .unwrap();
        let (a, b) = tcp_pair();
        let client = thread::spawn(move || {
            Session::start(PipeIo::from_tcp(a), zmux::Role::Client, Config::default()).unwrap()
        });
        listener
            .handle_pipe(PipeIo::from_tcp(b), PipeHint::default())
            .unwrap();
        let client = client.join().unwrap();
        listener.close();
        assert!(matches!(
            client.closing().unwrap(),
            zmux::SessionError::ApplicationClosed {
                code: VarInt::ZERO,
                remote: true,
                ..
            }
        ));
    });
}

#[test]
fn close_during_bootstrap_transport_handoff() {
    struct Gate(TcpStream, Option<Listener>);
    impl Write for Gate {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if let Some(listener) = self.1.take() {
                listener.close();
            }
            self.0.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
    watchdog(5, "closing while the session writes its bootstrap", || {
        let listener = Listener::new(
            Config::default(),
            patient::patient(),
            zmux::blocking::ListenerHooks::default(),
        )
        .unwrap();
        let (a, b) = tcp_pair();
        let client = thread::spawn(move || {
            Session::start(PipeIo::from_tcp(a), zmux::Role::Client, Config::default())
        });
        let closer = b.try_clone().unwrap();
        let reader = b.try_clone().unwrap();
        let pipe =
            PipeIo::from_halves(reader, Gate(b, Some(listener.clone()))).with_closer(move |how| {
                let _ = closer.shutdown(how);
            });
        let _ = listener.handle_pipe(pipe, PipeHint::default());
        // The listener's first write is the parameters it presents before it
        // classifies the carrier; closed under it, no session exists yet: the
        // carrier ends with CONNECTION_CLOSE(NO_ERROR) after them.
        let closed_with = |e: &zmux::SessionError| {
            matches!(
                e,
                zmux::SessionError::TransportClosed {
                    code: zmux::TransportErrorCode::NO_ERROR,
                    remote: true,
                    ..
                }
            )
        };
        match client.join().unwrap() {
            Ok(session) => {
                let e = session.closing().unwrap();
                assert!(closed_with(&e), "{e:?}");
            }
            Err(WaitError::Failed(ConnectError::SessionLost(e))) if closed_with(&e) => {}
            Err(e) => panic!("peer did not see the close: {e:?}"),
        }
    });
}

/// The close of a listener reaches a carrier presenting its parameters before
/// it was classified, with input arriving after the close. Sync points fix the
/// order: the listener reads only after its close, bytes from the client side
/// arrive between the parameters and the close, and the client reads only once
/// the listener let the carrier go. A TCP socket shut for reading resets on
/// input arriving after (macOS), one closed with input unread resets (Linux),
/// and the reset discards the close at the client, which saw `ConnectionReset`.
#[test]
fn close_before_classification_reaches_the_client() {
    /// The listener's writes: the first closes the listener, then input
    /// reaches it before anything else goes out.
    struct Gate(
        SharedSocket,
        Option<(Listener, mpsc::Sender<()>, SharedSocket)>,
    );
    impl Write for Gate {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let Some((listener, closed, mut client)) = self.1.take() else {
                return self.0.write(bytes);
            };
            listener.close();
            let _ = closed.send(());
            let n = self.0.write(bytes)?;
            // On loopback the bytes are in the listener's receive buffer
            // once the write returns; the listener ignores them, closing.
            let _ = client.write_all(&[0; 16]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
    /// A reader whose first read waits for a signal.
    struct Held(SharedSocket, Option<mpsc::Receiver<()>>);
    impl Read for Held {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if let Some(go) = self.1.take() {
                let _ = go.recv();
            }
            self.0.read(out)
        }
    }
    fn pipe(reader: Held, writer: impl Write + Send + 'static) -> PipeIo {
        let Held(socket, _) = &reader;
        let closer = PipeIo::tcp_closer(socket.0.clone());
        PipeIo::from_halves(reader, writer).with_closer(closer)
    }
    watchdog(5, "closing before the carrier is classified", || {
        let listener = Listener::new(
            Config::default(),
            patient::patient(),
            zmux::blocking::ListenerHooks::default(),
        )
        .unwrap();
        let (a, b) = tcp_pair();
        let a = SharedSocket(Arc::new(a));
        let b = SharedSocket(Arc::new(b));
        let (handled, client_reads) = mpsc::channel();
        let (closed, listener_reads) = mpsc::channel();
        let injected = a.clone();
        let client_pipe = pipe(Held(a.clone(), Some(client_reads)), a);
        let client = thread::spawn(move || {
            Session::start(client_pipe, zmux::Role::Client, Config::default())
        });
        let server_pipe = pipe(
            Held(b.clone(), Some(listener_reads)),
            Gate(b, Some((listener.clone(), closed, injected))),
        );
        let r = listener.handle_pipe(server_pipe, PipeHint::default());
        let _ = handled.send(());
        assert!(matches!(r, Err(HandleError::Refused)), "{r:?}");
        let closed_with = |e: &zmux::SessionError| {
            matches!(
                e,
                zmux::SessionError::TransportClosed {
                    code: zmux::TransportErrorCode::NO_ERROR,
                    remote: true,
                    ..
                }
            )
        };
        match client.join().unwrap() {
            Ok(session) => {
                let e = session.closing().unwrap();
                assert!(closed_with(&e), "{e:?}");
            }
            Err(WaitError::Failed(ConnectError::SessionLost(e))) if closed_with(&e) => {}
            Err(e) => panic!("peer did not see the close: {e:?}"),
        }
    });
}

/// The close of a listener reaches a carrier classified as a new session
/// while its parameters are still being written: the write waits for the
/// classification ([`Listener::wait_first_records`]), then closes the
/// listener. The carrier still presents, so it ends with the close after the
/// parameters; it was shut down under the write instead, the close lost.
#[test]
fn close_after_classification_reaches_the_client() {
    struct Gate(TcpStream, Option<Listener>);
    impl Write for Gate {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if let Some(listener) = self.1.take() {
                listener.wait_first_records(1);
                listener.close();
            }
            self.0.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
    watchdog(5, "closing after the carrier is classified", || {
        let listener = Listener::new(
            Config::default(),
            patient::patient(),
            zmux::blocking::ListenerHooks::default(),
        )
        .unwrap();
        let (a, b) = tcp_pair();
        let client = thread::spawn(move || {
            Session::start(PipeIo::from_tcp(a), zmux::Role::Client, Config::default())
        });
        let closer = b.try_clone().unwrap();
        let reader = b.try_clone().unwrap();
        let pipe =
            PipeIo::from_halves(reader, Gate(b, Some(listener.clone()))).with_closer(move |how| {
                let _ = closer.shutdown(how);
            });
        let r = listener.handle_pipe(pipe, PipeHint::default());
        let closed_with = |e: &zmux::SessionError| {
            matches!(
                e,
                zmux::SessionError::TransportClosed {
                    code: zmux::TransportErrorCode::NO_ERROR,
                    remote: true,
                    ..
                }
            )
        };
        match client.join().unwrap() {
            Ok(session) => {
                let e = session.closing().unwrap();
                assert!(closed_with(&e), "{e:?}");
            }
            Err(WaitError::Failed(ConnectError::SessionLost(e))) if closed_with(&e) => {}
            Err(e) => panic!("peer did not see the close: {e:?}"),
        }
        assert!(matches!(r, Err(HandleError::Refused)), "{r:?}");
    });
}

#[test]
fn shutdown_codes_distinguish_queued_and_accepted_sessions() {
    watchdog(8, "closing queued and accepted sessions", || {
        let listener = Listener::new(
            Config::default(),
            patient::patient(),
            zmux::blocking::ListenerHooks::default(),
        )
        .unwrap();
        let mut clients = Vec::new();
        let mut accepted = Vec::new();
        for i in 0..2 {
            let (near, far) = tcp_pair();
            let l = listener.clone();
            let setup =
                thread::spawn(move || l.handle_pipe(PipeIo::from_tcp(far), PipeHint::default()));
            clients.push(
                Session::start(
                    PipeIo::from_tcp(near),
                    zmux::Role::Client,
                    Config::default(),
                )
                .unwrap(),
            );
            setup.join().unwrap().unwrap();
            if i == 0 {
                accepted.push(listener.accept().unwrap());
            }
        }
        listener
            .shutdown(VarInt::from_u32(79), b"maintenance")
            .unwrap();
        let error = |i: usize| clients[i].closing_timeout(Duration::from_secs(3)).unwrap();
        assert!(
            matches!(error(0), zmux::SessionError::ApplicationClosed {code, remote:true,..} if code == VarInt::from_u32(79))
        );
        assert!(
            matches!(error(1), zmux::SessionError::TransportClosed {code, reason, remote:true,..} if code == zmux::TransportErrorCode::CONNECTION_REFUSED && reason.as_ref() == b"maintenance")
        );
        assert_eq!(listener.stats().sessions, 2);
    });
}

/// Confirm traverses a real TCP carrier, but the first record cannot reach the
/// peer until after the caller's deadline. Keep a public handle across cleanup.
#[test]
fn caller_deadline_aborts_a_locally_installed_replacement() {
    struct RecordsGate {
        stream: SharedSocket,
        handshakes: u8,
        entered: Option<mpsc::Sender<()>>,
        release: mpsc::Receiver<()>,
    }
    impl Write for RecordsGate {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.handshakes > 0 {
                self.handshakes -= 1;
            } else if let Some(entered) = self.entered.take() {
                entered.send(()).unwrap();
                let _ = self.release.recv();
            }
            self.stream.write_all(bytes)?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.stream.flush()
        }
    }

    watchdog(10, "deadline after replacement Confirm", || {
        let mut cfg = multipath();
        cfg.security.epoch_policy = zmux::EpochPolicy::MANUAL;
        let (listener, addr) = listening(cfg.clone());
        let stream = SharedSocket(Arc::new(TcpStream::connect(addr).unwrap()));
        let closer = PipeIo::tcp_closer(stream.0.clone());
        let (notify, entered) = mpsc::channel();
        let (release, signal) = mpsc::channel();
        let io = PipeIo::from_halves(
            stream.clone(),
            RecordsGate {
                stream,
                handshakes: 2,
                entered: Some(notify),
                release: signal,
            },
        )
        .with_closer(closer);
        let carrier = Mutex::new(Some(io));
        cfg.multipath.redial = Some(zmux::Redial::blocking(move |_| {
            Ok(carrier.lock().unwrap().take().unwrap())
        }));
        let client = Session::start(
            PipeIo::from_tcp(TcpStream::connect(addr).unwrap()),
            zmux::Role::Client,
            cfg,
        )
        .unwrap();
        let _server = listener.accept().unwrap();
        let old = client
            .add_pipe(
                PipeIo::from_tcp(TcpStream::connect(addr).unwrap()),
                PipeOptions::new(),
            )
            .unwrap();
        let replacing = client.clone();
        let task = thread::spawn(move || {
            replacing
                .membership()
                .replace_pipes_timeout(Duration::from_secs(2))
        });
        entered.recv().unwrap();
        let pipe = client
            .pipes()
            .into_iter()
            .find(|p| p.id() != PipeId::new(0) && p.id() != old.id())
            .unwrap();
        pipe.wait_joined().unwrap();
        assert!(!pipe.stats().peer_attached);
        assert!(matches!(task.join().unwrap(), Err(WaitError::TimedOut)));
        assert!(matches!(
            pipe.wait_attached(),
            Err(WaitError::Failed(PipeError::Failed(
                zmux::PipeFailure::CallerDeadline
            )))
        ));
        assert!(client.pipes().iter().all(|live| live.id() != pipe.id()));
        release.send(()).unwrap();
        assert!(matches!(
            pipe.closed(),
            Err(WaitError::Failed(PipeError::Failed(
                zmux::PipeFailure::CallerDeadline
            )))
        ));
        assert!(matches!(
            pipe.wait_attached(),
            Err(WaitError::Failed(PipeError::Failed(
                zmux::PipeFailure::CallerDeadline
            )))
        ));
    });
}

#[test]
fn blocking_capacity_change_uses_the_shared_attempt_executor() {
    watchdog(10, "blocking capacity transaction", || {
        let (listener, addr) = listening(multipath());
        let connect = || PipeIo::from_tcp(TcpStream::connect(addr).unwrap());
        let client = Session::start(connect(), zmux::Role::Client, multipath()).unwrap();
        let peer = listener.accept().unwrap();
        let mut request =
            zmux::ChangeRequest::new(&client.snapshot().capacity, Duration::from_secs(4));
        request.add.push(zmux::MemberSpec {
            candidate: None,
            attachments: vec![zmux::AttachmentSpec::new(
                zmux::Directions::BOTH,
                PipeOptions::default(),
            )],
        });
        let change = client.membership().begin_change(request).unwrap();
        let attempt = change
            .start_member(
                0,
                zmux::blocking::CarrierOpener::blocking(move |_| {
                    Ok(vec![PipeIo::from_tcp(TcpStream::connect(addr)?)])
                }),
            )
            .unwrap();
        let result = attempt.wait_blocking().unwrap();
        assert_eq!(result.reason, zmux::AttemptReason::Confirmed);
        assert_eq!(attempt.snapshot().confirmed, result.pipes);
        let committed = change.commit().unwrap();
        assert_eq!(committed.capacity.reserved_attachments, 0);
        assert!(peer.pipe(result.pipes[0]).is_some());
        listener.close();
    });
}
