//! Zmux calls a datagram limiter outside every lock
//! of the session, on both drivers. A limiter is application code: one
//! shared by a group of sessions takes a lock of its own and may call into
//! a session, so a call under the session's lock could deadlock against a
//! thread that holds the limiter's lock and calls the session.

#![allow(
    clippy::many_single_char_names,
    reason = "short conventional names in scenario code"
)]

use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bytes::Bytes;
use zmux::{Config, Limiter, PipeIo, Session};

/// The helper's request and reply channels.
type Calls = (mpsc::Sender<()>, mpsc::Receiver<()>);

/// A limiter that, holding a lock of its own, calls into the session it
/// limits from `try_acquire` and `release`. The call runs on a helper thread
/// the limiter waits for: called under the session's lock, the helper
/// cannot finish, and the limiter records that instead of deadlocking.
#[derive(Default)]
struct CallsSession {
    calls: Mutex<Option<Calls>>,
    under_lock: AtomicBool,
    used: AtomicUsize,
}

impl CallsSession {
    /// Starts the helper thread, which runs `call` for each request.
    fn attach(&self, call: impl Fn() + Send + 'static) -> JoinHandle<()> {
        let (req_tx, req_rx) = mpsc::channel();
        let (rep_tx, rep_rx) = mpsc::channel();
        *self.calls.lock().unwrap() = Some((req_tx, rep_rx));
        thread::spawn(move || {
            for () in req_rx {
                call();
                if rep_tx.send(()).is_err() {
                    return;
                }
            }
        })
    }

    /// Ends the helper thread (and the reference cycle through it).
    fn detach(&self) {
        self.calls.lock().unwrap().take();
    }

    fn touch(&self) {
        self.used.fetch_add(1, Ordering::Relaxed);
        let calls = self.calls.lock().unwrap();
        if let Some((req, rep)) = calls.as_ref() {
            req.send(()).unwrap();
            if rep.recv_timeout(Duration::from_secs(2)).is_err() {
                self.under_lock.store(true, Ordering::Relaxed);
            }
        }
    }

    fn check(&self, what: &str) {
        // One `try_acquire` for each of the two datagrams, which are queued.
        assert!(self.used.load(Ordering::Relaxed) >= 2, "{what}: not called");
        assert!(
            !self.under_lock.load(Ordering::Relaxed),
            "{what}: called under the session's lock"
        );
    }
}

impl Limiter for CallsSession {
    fn poll_acquire(
        &self,
        _: &mut Context<'_>,
        _: u64,
        max: u64,
    ) -> Poll<Result<u64, zmux::LimitError>> {
        Poll::Ready(Ok(max))
    }

    fn try_acquire(&self, _: u64, max: u64) -> u64 {
        self.touch();
        max
    }

    fn refund(&self, _: u64) {
        self.touch();
    }
}

/// Client and server configurations with datagrams: the client's send
/// limiter and the server's receive limiter.
fn configs(send: &Arc<CallsSession>, receive: &Arc<CallsSession>) -> (Config, Config) {
    let mut client = Config::default();
    client.enable_datagrams = true;
    client.datagram.limiter.send = Some(send.clone());
    let mut server = Config::default();
    server.enable_datagrams = true;
    server.datagram.limiter.receive = Some(receive.clone());
    (client, server)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn datagram_limiters_run_outside_the_session_lock() {
    let (send, receive) = (Arc::<CallsSession>::default(), Arc::default());
    let (c, s) = configs(&send, &receive);
    let (a, b) = tokio::io::duplex(256 * 1024);
    let server = tokio::spawn(Session::start(PipeIo::new(b), zmux::Role::Server, s));
    let client = Session::start(PipeIo::new(a), zmux::Role::Client, c)
        .await
        .unwrap();
    let server = server.await.unwrap().unwrap();
    let helpers = [
        send.attach({
            let c = client.clone();
            move || {
                let _ = c.stats();
            }
        }),
        receive.attach({
            let s = server.clone();
            move || {
                let _ = s.stats();
            }
        }),
    ];

    client
        .try_send_datagram(
            Bytes::from_static(b"one"),
            zmux::DatagramSendOptions::default(),
        )
        .unwrap();
    assert_eq!(server.receive_datagram().await.unwrap(), &b"one"[..]);
    let (mut tx, _rx) = client.open_bi(None).await.unwrap();
    tx.write_all(b"open").await.unwrap();
    tx.try_send_datagram(
        1,
        Bytes::from_static(b"two"),
        zmux::DatagramSendOptions::default(),
    )
    .unwrap();
    let (_stx, srx) = server.accept_bi().await.unwrap();
    let d = srx.receive_datagram().await.unwrap();
    assert_eq!((d.context, d.payload), (1, Bytes::from_static(b"two")));

    send.detach();
    receive.detach();
    for h in helpers {
        h.join().unwrap();
    }
    send.check("send limiter");
    receive.check("receive limiter");
}

#[test]
fn blocking_datagram_limiters_run_outside_the_session_lock() {
    use zmux::blocking::{PipeIo, Session};

    let (send, receive) = (Arc::<CallsSession>::default(), Arc::default());
    let (c, s) = configs(&send, &receive);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (b, _) = l.accept().unwrap();
    let server =
        thread::spawn(move || Session::start(PipeIo::from_tcp(b), zmux::Role::Server, s).unwrap());
    let client = Session::start(PipeIo::from_tcp(a), zmux::Role::Client, c).unwrap();
    let server = server.join().unwrap();
    let helpers = [
        send.attach({
            let c = client.clone();
            move || {
                let _ = c.stats();
            }
        }),
        receive.attach({
            let s = server.clone();
            move || {
                let _ = s.stats();
            }
        }),
    ];

    client
        .try_send_datagram(
            Bytes::from_static(b"one"),
            zmux::DatagramSendOptions::default(),
        )
        .unwrap();
    assert_eq!(server.receive_datagram().unwrap(), &b"one"[..]);
    let (mut tx, _rx) = client.open_bi(None).unwrap();
    tx.write_all(b"open").unwrap();
    tx.try_send_datagram(
        1,
        Bytes::from_static(b"two"),
        zmux::DatagramSendOptions::default(),
    )
    .unwrap();
    let (_stx, srx) = server.accept_bi().unwrap();
    let d = srx.receive_datagram().unwrap();
    assert_eq!((d.context, d.payload), (1, Bytes::from_static(b"two")));

    send.detach();
    receive.detach();
    for h in helpers {
        h.join().unwrap();
    }
    send.check("send limiter");
    receive.check("receive limiter");
}
