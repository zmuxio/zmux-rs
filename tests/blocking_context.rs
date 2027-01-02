//! Blocking calls on threads that drive sessions fail at once:
//! inside a tokio runtime, and on the std driver's own threads (here a
//! carrier's `Read`, which runs on the session's reader thread). Calls that
//! never wait still work there, nothing deadlocks, and the session keeps
//! working afterwards.

use std::io::{self, Read};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zmux::blocking::{PipeIo, Session};
use zmux::{Config, StreamError};

type Hook = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

/// A carrier reader that runs a hook before its next read, on the
/// session's reader thread.
struct HookRead {
    inner: TcpStream,
    hook: Hook,
}

impl Read for HookRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let hook = self.hook.lock().unwrap().take();
        if let Some(f) = hook {
            f();
        }
        self.inner.read(buf)
    }
}

/// A session pair over TCP; the client's carrier runs `hook`.
fn pair(hook: Option<Hook>) -> (Session, Session) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (c, _) = l.accept().unwrap();
        Session::start(PipeIo::from_tcp(c), zmux::Role::Server, Config::default()).unwrap()
    });
    let c = TcpStream::connect(addr).unwrap();
    let pipe = match hook {
        Some(hook) => PipeIo::from_halves(
            HookRead {
                inner: c.try_clone().unwrap(),
                hook,
            },
            c,
        ),
        None => PipeIo::from_tcp(c),
    };
    let client = Session::start(pipe, zmux::Role::Client, Config::default()).unwrap();
    (client, server.join().unwrap())
}

/// The session still carries a stream both ways.
fn still_works(client: &Session, server: &Session) {
    let (mut send, mut recv) = client.open_bi(None).unwrap();
    send.write_all(b"ping").unwrap();
    send.finish().unwrap();
    let (mut s2, mut r2) = server.accept_bi().unwrap();
    assert_eq!(r2.read_to_end(16).unwrap(), b"ping");
    s2.write_all(b"pong").unwrap();
    s2.finish().unwrap();
    assert_eq!(recv.read_to_end(16).unwrap(), b"pong");
}

#[test]
fn blocking_calls_on_a_reader_thread_fail_at_once() {
    let hook: Hook = Arc::default();
    let (client, server) = pair(Some(hook.clone()));
    let (mut send, mut recv) = client.open_bi(None).unwrap();
    let (tx, rx) = mpsc::channel();
    let c = client.clone();
    *hook.lock().unwrap() = Some(Box::new(move || {
        let mut buf = [0u8; 16];
        let r = (
            c.open_bi(None).err(),
            c.accept_bi().err(),
            c.accept_uni().err(),
            c.receive_datagram().err(),
            recv.read(&mut buf).err(),
            send.write(b"x").err(),
            send.write_all(b"x").err(),
            send.stopped().err(),
            c.closing().err(),
            c.next_event().err(),
            c.shutdown(0u32.into(), b"").err(),
        );
        // What never waits works on any thread.
        let nonblocking = (
            // An event, or none in time: not refused.
            matches!(
                c.next_event_timeout(Duration::ZERO),
                Ok(_) | Err(zmux::blocking::WaitError::TimedOut)
            ),
            c.try_open_bi(None).is_ok(),
            c.test_begin_join(
                PipeIo::from_halves(io::empty(), io::sink()),
                &zmux::PipeOptions::default(),
            )
            .is_err(),
            {
                recv.set_read_timeout(Some(Duration::ZERO));
                recv.read(&mut buf) == Err(zmux::blocking::WaitError::TimedOut)
            },
        );
        tx.send((r, nonblocking)).unwrap();
    }));
    // The server's ping makes the client's reader thread read again.
    server.observation().ping().unwrap();
    let (r, nonblocking) = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the hook ran");
    assert_eq!(r.0, Some(zmux::blocking::WaitError::OnDriverThread));
    assert_eq!(r.1, Some(zmux::blocking::WaitError::OnDriverThread));
    assert_eq!(r.2, Some(zmux::blocking::WaitError::OnDriverThread));
    assert_eq!(r.3, Some(zmux::blocking::WaitError::OnDriverThread));
    assert_eq!(r.4, Some(zmux::blocking::WaitError::OnDriverThread));
    assert_eq!(r.5, Some(zmux::blocking::WaitError::OnDriverThread));
    assert_eq!(r.6, Some(zmux::blocking::WaitError::OnDriverThread));
    assert_eq!(r.7, Some(zmux::blocking::WaitError::OnDriverThread));
    assert_eq!(r.8, Some(zmux::blocking::WaitError::OnDriverThread));
    assert_eq!(r.9, Some(zmux::blocking::WaitError::OnDriverThread));
    assert_eq!(r.10, Some(zmux::blocking::WaitError::OnDriverThread));
    assert_eq!(nonblocking, (true, true, true, true));
    // The refused shutdown did nothing.
    assert!(client.close_reason().is_none());
    still_works(&client, &server);
    assert_eq!(
        io::Error::from(zmux::blocking::WaitError::<StreamError>::OnDriverThread).kind(),
        io::ErrorKind::Deadlock
    );
    let _ = client.close(zmux::VarInt::ZERO, b"");
    server.closing().unwrap();
}

#[test]
fn blocking_calls_inside_a_tokio_runtime_fail_at_once() {
    let (client, server) = pair(None);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    // A carrier for `connect`: a listener that never answers (a connect
    // refused before it could block would prove nothing).
    let spare = TcpListener::bind("127.0.0.1:0").unwrap();
    let spare_addr = spare.local_addr().unwrap();
    let c = client.clone();
    let check = move || {
        let (send, mut recv) = c.try_open_bi(None).unwrap();
        let mut buf = [0u8; 4];
        assert_eq!(
            c.open_uni(None).err(),
            Some(zmux::blocking::WaitError::OnDriverThread)
        );
        assert_eq!(
            c.accept_bi().err(),
            Some(zmux::blocking::WaitError::OnDriverThread)
        );
        assert_eq!(
            recv.read(&mut buf),
            Err(zmux::blocking::WaitError::OnDriverThread)
        );
        assert_eq!(
            send.write(b"x"),
            Err(zmux::blocking::WaitError::OnDriverThread)
        );
        assert_eq!(c.closing(), Err(zmux::blocking::WaitError::OnDriverThread));
        assert_eq!(
            c.shutdown(0u32.into(), b""),
            Err(zmux::blocking::WaitError::OnDriverThread)
        );
        let tcp = TcpStream::connect(spare_addr).unwrap();
        assert!(matches!(
            Session::start(PipeIo::from_tcp(tcp), zmux::Role::Client, Config::default()),
            Err(zmux::blocking::WaitError::OnDriverThread)
        ));
    };
    let c2 = check.clone();
    let c3 = client.clone();
    rt.block_on(async move {
        // A task, the runtime's own thread, and `spawn_blocking` (the
        // runtime context is entered there too).
        c2();
        tokio::spawn(async move { check() }).await.unwrap();
        tokio::task::spawn_blocking(move || {
            assert_eq!(c3.closing(), Err(zmux::blocking::WaitError::OnDriverThread));
        })
        .await
        .unwrap();
    });
    drop(rt);
    drop(spare);
    still_works(&client, &server);
    let _ = client.close(zmux::VarInt::ZERO, b"");
}

/// `wait_readable` waits until the next read would not wait: it fails only
/// with the read timeout, and every end of the receiving part is ready.
#[test]
fn wait_readable_is_ok_at_the_end_and_fails_only_by_its_timeout() {
    use zmux::blocking::WaitError;
    let (client, server) = pair(None);
    let (mut send, _r) = client.open_bi(None).unwrap();
    send.write_all(b"a").unwrap();
    let (_s, mut recv) = server.accept_bi().unwrap();
    recv.set_read_timeout(Some(Duration::from_secs(5)));
    recv.wait_readable().unwrap();
    let mut b = [0u8; 8];
    assert_eq!(recv.read(&mut b).unwrap(), Some(1));
    // Nothing to read: only the timeout ends the wait.
    recv.set_read_timeout(Some(Duration::from_millis(100)));
    assert!(matches!(recv.wait_readable(), Err(WaitError::TimedOut)));
    // The FIN: ready, and the read reports the end.
    send.finish().unwrap();
    recv.set_read_timeout(Some(Duration::from_secs(5)));
    recv.wait_readable().unwrap();
    assert_eq!(recv.read(&mut b).unwrap(), None);
    // A stop by this endpoint is an end too: ready, the read fails.
    let (mut send2, _r2) = client.open_bi(None).unwrap();
    send2.write_all(b"a").unwrap();
    let (_s2, mut recv2) = server.accept_bi().unwrap();
    recv2.stop(zmux::VarInt::from_u32(0)).unwrap();
    recv2.set_read_timeout(Some(Duration::from_secs(5)));
    recv2.wait_readable().unwrap();
    assert!(recv2.read(&mut b).is_err());
}
