//! The std driver's listener presents the session a carrier would start:
//! its parameters leave before the carrier is classified, on a
//! writer thread beside the first read, so that neither a peer that writes
//! only once answered nor one that reads only once it wrote holds the other
//! side up; the thread is joined before the carrier goes on, and none is left
//! behind, a write blocked when the listener closes included.

#![cfg(all(feature = "blocking", feature = "test-hooks"))]

#[path = "common/clock.rs"]
mod clock;
#[path = "common/patient.rs"]
mod patient;

use zmux::{ClockDomain, MonotonicClock};

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use clock::ManualClock;
use zmux::blocking::adapter::PipeHint;
use zmux::blocking::{Listener, PipeIo, Session};
use zmux::{Config, ListenerConfig};

fn tcp_pair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (b, _) = l.accept().unwrap();
    (a, b)
}

/// Runs `f` on a thread and fails if it does not end in time: a watchdog,
/// not a wait.
fn bounded<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, result) = mpsc::channel();
    thread::spawn(move || {
        let _ = done.send(f());
    });
    result
        .recv_timeout(Duration::from_secs(30))
        .expect("watchdog")
}

/// `QX_TRANSPORT_PARAMETERS`, the first frame of the parameters record.
const PARAMETERS: [u8; 8] = [0xff, 0x51, 0x53, 0x30, 0x0d, 0x0a, 0x0d, 0x0a];

/// Reads one byte-stream record of `r`: its varint length, then its frames.
fn record(r: &mut impl Read) -> Vec<u8> {
    let mut first = [0; 1];
    r.read_exact(&mut first).unwrap();
    let width = 1usize << (first[0] >> 6);
    let mut rest = vec![0; width - 1];
    r.read_exact(&mut rest).unwrap();
    let mut len = u64::from(first[0] & 0x3f);
    for b in rest {
        len = (len << 8) | u64::from(b);
    }
    let mut body = vec![0; usize::try_from(len).unwrap()];
    r.read_exact(&mut body).unwrap();
    body
}

/// A peer that writes nothing before it has the parameters: it reads the
/// listener's first record first, then starts its session with it in front.
#[test]
fn the_parameters_leave_before_the_peer_writes() {
    bounded(|| {
        let listener = Listener::new(
            Config::default(),
            patient::patient(),
            zmux::blocking::ListenerHooks::default(),
        )
        .unwrap();
        let (mut ours, theirs) = tcp_pair();
        let l = listener.clone();
        let handled =
            thread::spawn(move || l.handle_pipe(PipeIo::from_tcp(theirs), PipeHint::default()));
        let first = record(&mut ours);
        assert_eq!(&first[..8], &PARAMETERS);
        // Its own session on the rest: the listener's record replayed first.
        let mut head = Vec::new();
        let n = u64::try_from(first.len()).unwrap();
        if n < 64 {
            head.push(u8::try_from(n).unwrap());
        } else {
            head.extend_from_slice(&(0x4000 | u16::try_from(n).unwrap()).to_be_bytes());
        }
        head.extend_from_slice(&first);
        let reader = io::Cursor::new(head).chain(ours.try_clone().unwrap());
        let closer = ours.try_clone().unwrap();
        let pipe = PipeIo::from_halves(reader, ours).with_closer(move |how| {
            let _ = closer.shutdown(how);
        });
        let client = Session::start(pipe, zmux::Role::Client, Config::default()).unwrap();
        handled.join().unwrap().unwrap();
        let server = listener.accept().unwrap();
        assert_eq!(listener.presenting_writers(), 0);
        drop(server);
        let _ = client.close(zmux::VarInt::ZERO, b"");
        listener.close();
    });
}

/// A peer that writes its parameters first and reads only after: the
/// listener reads them while its own go out.
#[test]
fn a_peer_that_writes_first_is_answered() {
    bounded(|| {
        let listener = Listener::new(
            Config::default(),
            patient::patient(),
            zmux::blocking::ListenerHooks::default(),
        )
        .unwrap();
        let (ours, theirs) = tcp_pair();
        let l = listener.clone();
        let handled =
            thread::spawn(move || l.handle_pipe(PipeIo::from_tcp(theirs), PipeHint::default()));
        let client = Session::start(
            PipeIo::from_tcp(ours),
            zmux::Role::Client,
            Config::default(),
        )
        .unwrap();
        handled.join().unwrap().unwrap();
        let server = listener.accept().unwrap();
        assert_eq!(listener.presenting_writers(), 0);
        drop(server);
        let _ = client.close(zmux::VarInt::ZERO, b"");
        listener.close();
    });
}

/// What the closer of [`Held`] carriers did.
#[derive(Default)]
struct Shut {
    read: bool,
    both: bool,
}

/// A carrier whose reads and writes block until its closer ends them: the
/// peer neither writes nor reads.
#[derive(Clone)]
struct Held(Arc<(Mutex<Shut>, Condvar)>, mpsc::SyncSender<()>);

impl Read for Held {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        let (m, c) = &*self.0;
        let g = c
            .wait_while(m.lock().unwrap(), |s| !s.read && !s.both)
            .unwrap();
        drop(g);
        Ok(0)
    }
}

impl Write for Held {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        let _ = self.1.try_send(());
        let (m, c) = &*self.0;
        let g = c.wait_while(m.lock().unwrap(), |s| !s.both).unwrap();
        drop(g);
        Err(io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The listener closes while the parameters' write blocks: the read ends,
/// the write gets the close bound, the carrier is closed at its end, and the
/// writer thread is joined: none is left.
#[test]
fn a_blocked_write_ends_with_the_close_bound() {
    let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
    let mut timers = clock.registrations();
    let mut config = Config::default();
    config.runtime.clock_domain = domain.clone();
    let listener = Listener::new(
        config,
        ListenerConfig::default(),
        zmux::blocking::ListenerHooks::default(),
    )
    .unwrap();
    let state = Arc::new((Mutex::new(Shut::default()), Condvar::new()));
    let (entered, writing) = mpsc::sync_channel(1);
    let held = Held(state.clone(), entered);
    let closed = state.clone();
    let pipe = PipeIo::from_halves(held.clone(), held).with_closer(move |how| {
        let (m, c) = &*closed;
        let mut s = m.lock().unwrap();
        match how {
            Shutdown::Read => s.read = true,
            _ => s.both = true,
        }
        c.notify_all();
    });
    let l = listener.clone();
    let handled = thread::spawn(move || l.handle_pipe(pipe, PipeHint::default()));
    writing
        .recv_timeout(Duration::from_secs(30))
        .expect("the parameters' write started");
    assert_eq!(listener.presenting_writers(), 1);
    let bound = domain.now() + Duration::from_secs(1);
    listener.close();
    // The close bound: armed on the session clock, then reached.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(30), async {
            while timers.recv().await.unwrap() != bound {}
        })
        .await
        .expect("the close bound armed");
    });
    assert!(!state.0.lock().unwrap().both);
    clock.advance(Duration::from_secs(1));
    let r = bounded(move || handled.join().unwrap());
    assert!(r.is_err());
    assert!(state.0.lock().unwrap().both);
    assert_eq!(listener.presenting_writers(), 0);
}

const JOIN_TIMEOUT: Duration = Duration::from_secs(60);

fn joining(domain: Option<&ClockDomain>) -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = zmux::PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"pending-locator-psk-0123456789ab")),
        end_to_end: true,
        ..Default::default()
    };
    c.timeouts.join_timeout = JOIN_TIMEOUT;
    if let Some(d) = domain {
        c.runtime.clock_domain = d.clone();
    }
    c
}

/// What a gated read is let do.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Opened {
    Closed,
    Through,
    End,
}

type GateState = Arc<(Mutex<Opened>, Condvar)>;

fn open(gate: &GateState, how: Opened) {
    *gate.0.lock().unwrap() = how;
    gate.1.notify_all();
}

/// The server's reads of pipe 0, held at a gate; its closer ends them.
struct GatedRead(TcpStream, GateState);

impl Read for GatedRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let how = *self
            .1
            .1
            .wait_while(self.1.0.lock().unwrap(), |o| *o == Opened::Closed)
            .unwrap();
        match how {
            Opened::End | Opened::Closed => Ok(0),
            Opened::Through => self.0.read(buf),
        }
    }
}

/// What the test hears of the join: that the listener holds it, and its end.
#[derive(Debug, PartialEq, Eq)]
enum Heard {
    Waiting,
    Joined(bool),
}

/// A std listener on `domain`, a client established on the parameters the
/// listener presented on pipe 0 while its read of pipe 0 is held, and a
/// join of the client: the gate, what is heard of the join, the client
/// and the listener.
fn held_join(
    domain: &ClockDomain,
) -> (
    GateState,
    mpsc::Receiver<Heard>,
    Session,
    Listener,
    thread::JoinHandle<()>,
) {
    let mut limits = patient::patient();
    limits.limits.pending_join_timeout = JOIN_TIMEOUT;
    let listener = Listener::new(
        joining(Some(domain)),
        limits,
        zmux::blocking::ListenerHooks::default(),
    )
    .unwrap();
    let gate: GateState = Arc::new((Mutex::new(Opened::Closed), Condvar::new()));
    let (client0, server0) = tcp_pair();
    let (reader, closer) = (server0.try_clone().unwrap(), server0.try_clone().unwrap());
    let g = gate.clone();
    let pipe =
        PipeIo::from_halves(GatedRead(reader, gate.clone()), server0).with_closer(move |how| {
            open(&g, Opened::End);
            let _ = closer.shutdown(how);
        });
    let l = listener.clone();
    let serving = thread::spawn(move || {
        let _ = l.handle_pipe(pipe, PipeHint::default());
    });
    // The client establishes on the presented parameters alone.
    let client =
        Session::start(PipeIo::from_tcp(client0), zmux::Role::Client, joining(None)).unwrap();
    let (client1, server1) = tcp_pair();
    let l = listener.clone();
    thread::spawn(move || {
        let _ = l.handle_pipe(PipeIo::from_tcp(server1), PipeHint::default());
    });
    let (heard, hear) = mpsc::channel();
    let c = client.clone();
    let joined = heard.clone();
    thread::spawn(move || {
        let r = c.add_pipe(PipeIo::from_tcp(client1), zmux::PipeOptions::default());
        let _ = joined.send(Heard::Joined(r.is_ok()));
    });
    let l = listener.clone();
    thread::spawn(move || {
        l.wait_joins_waiting(1);
        let _ = heard.send(Heard::Waiting);
    });
    (gate, hear, client, listener, serving)
}

/// (a) The join arrives before the session is confirmed, and then joins.
#[test]
fn a_join_before_registration_joins_once_registered() {
    bounded(|| {
        let (_clock, domain) = ManualClock::domain(Duration::from_secs(120));
        let (gate, hear, client, listener, _serving) = held_join(&domain);
        assert_eq!(hear.recv().unwrap(), Heard::Waiting);
        open(&gate, Opened::Through);
        let server = listener.accept().unwrap();
        assert_eq!(hear.recv().unwrap(), Heard::Joined(true));
        assert_eq!(listener.stats().joins, 1);
        drop(server);
        let _ = client.close(zmux::VarInt::ZERO, b"");
        listener.close();
    });
}

/// (b) The presentation is dropped (pipe 0 ends before its first record):
/// the waiting join is refused at once, the clock never advanced.
#[test]
fn a_join_for_a_dropped_presentation_is_refused_at_once() {
    bounded(|| {
        let (_clock, domain) = ManualClock::domain(Duration::from_secs(120));
        let (gate, hear, client, listener, serving) = held_join(&domain);
        assert_eq!(hear.recv().unwrap(), Heard::Waiting);
        open(&gate, Opened::End);
        serving.join().unwrap();
        assert_eq!(hear.recv().unwrap(), Heard::Joined(false));
        assert_eq!(listener.stats().joins, 0);
        drop(client);
        listener.close();
    });
}

/// (c) The session is never confirmed: the join fails at its timeout on the
/// listener's clock.
#[test]
fn a_join_for_a_session_never_confirmed_fails_at_its_timeout() {
    let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
    let mut timers = clock.registrations();
    let deadline = domain.now() + JOIN_TIMEOUT;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (gate, hear, client, listener, _serving) = held_join(&domain);
    assert_eq!(hear.recv().unwrap(), Heard::Waiting);
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(30), async {
            while timers.recv().await.unwrap() != deadline {}
        })
        .await
        .expect("the join's bound armed");
    });
    clock.advance(JOIN_TIMEOUT);
    let heard = hear
        .recv_timeout(Duration::from_secs(30))
        .expect("watchdog");
    assert_eq!(heard, Heard::Joined(false));
    assert_eq!(listener.stats().joins, 0);
    drop((gate, client));
    listener.close();
}
