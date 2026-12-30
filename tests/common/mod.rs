//! Shared harness of the tokio driver's leak, liveness and simulation
//! tests: process-wide resource snapshots, runtimes that hold the
//! serializing lock, seeded randomness and in-memory carriers that count
//! themselves and can fail or stall.

#![allow(dead_code)]

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::Instant;
use zmux::__private::test_hooks::{Resources, resources};
use zmux::{Config, PipeIo, Session};

mod basics;

#[allow(unused_imports)]
pub(crate) use basics::{Rng, open_fds, seeds, serial, small_windows, soak};

// ---- harness -----------------------------------------------------------------------

/// Runs `f` on a fresh multi-thread runtime (real time), holding
/// [`serial`] until the runtime is gone: its own descriptors and threads
/// are part of no other test's baseline.
pub(crate) fn multi_thread<F: Future>(f: F) -> F::Output {
    run(
        tokio::runtime::Builder::new_multi_thread().worker_threads(4),
        f,
    )
}

/// As [`multi_thread`] on one thread: a task handles all that has arrived
/// before the others go on, whatever the load of the machine.
pub(crate) fn single_thread<F: Future>(f: F) -> F::Output {
    run(&mut tokio::runtime::Builder::new_current_thread(), f)
}

fn run<F: Future>(builder: &mut tokio::runtime::Builder, f: F) -> F::Output {
    let _g = serial();
    let before = fds_before_runtime();
    let rt = builder.enable_all().build().unwrap();
    let r = rt.block_on(f);
    drop(rt);
    runtime_gone(before);
    r
}

static WARM: std::sync::Once = std::sync::Once::new();

/// The descriptors open before a runtime is built. The first runtime of
/// the process opens descriptors it keeps for the next ones (the signal
/// driver's socket pair): a first one, built and dropped here once, opens
/// them.
pub(crate) fn fds_before_runtime() -> usize {
    WARM.call_once(|| {
        drop(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
        );
    });
    open_fds()
}

/// Waits until the descriptors of a runtime just dropped are closed. Its
/// driver (its epoll, eventfd and signal descriptors) goes with the last
/// handle of the runtime, which a waker of one of its tasks holds: a thread
/// in the middle of waking one keeps it past `drop`, for as long as the
/// scheduler holds that thread off. Every descriptor the runtime opened
/// closes then, unless something kept a handle of it for good, which fails
/// here, in the test that made the runtime.
pub(crate) fn runtime_gone(before: usize) {
    assert!(WARM.is_completed());
    let start = std::time::Instant::now();
    while open_fds() > before {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the runtime's descriptors outlived it: {before} before it, {} now",
            open_fds()
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Runs `f` on a fresh single-thread runtime whose clock is paused (it
/// advances when every task waits): deterministic, and timeouts take no
/// real time.
pub(crate) fn paused<F: Future>(f: F) -> F::Output {
    let _g = serial();
    let before = fds_before_runtime();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let r = rt.block_on(f);
    drop(rt);
    runtime_gone(before);
    r
}

/// Everything that must return to its baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub(crate) res: Resources,
    pub(crate) fds: usize,
    pub(crate) carriers: usize,
    /// Tasks alive on the current runtime.
    pub(crate) tasks: usize,
}

pub(crate) fn snapshot() -> Snapshot {
    Snapshot {
        res: resources(),
        fds: open_fds(),
        carriers: CARRIERS.load(Ordering::SeqCst),
        tasks: tokio::runtime::Handle::try_current().map_or(0, |h| h.metrics().num_alive_tasks()),
    }
}

/// Waits for resources to return to their baseline, bounded by the runtime's clock.
pub(crate) async fn settle(base: Snapshot, secs: u64, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        let now = snapshot();
        // A process-wide descriptor counted in the baseline can close during the test.
        if now.res == base.res
            && now.fds <= base.fds
            && now.carriers == base.carriers
            && now.tasks == base.tasks
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: resources not released\n  baseline {base:?}\n  now      {now:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Waits until `f` holds, at most `secs` seconds.
pub(crate) async fn eventually(secs: u64, what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(Instant::now() < deadline, "{what}: not within {secs} s");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Fails the test when `f` does not finish within `secs` seconds.
pub(crate) async fn watchdog<T>(secs: u64, what: &str, f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(secs), f)
        .await
        .unwrap_or_else(|_| panic!("{what}: did not resolve within {secs} s"))
}

// ---- carriers ------------------------------------------------------------------------

/// Test carriers alive.
pub(crate) static CARRIERS: AtomicUsize = AtomicUsize::new(0);

/// Controls of an in-memory carrier: fail it (reads and writes error) or
/// stall its writes.
#[derive(Default)]
pub(crate) struct Ctl {
    fail: AtomicBool,
    fail_read: AtomicBool,
    stall: AtomicBool,
    wakers: Mutex<Vec<Waker>>,
}

impl Ctl {
    pub(crate) fn park(&self, w: &Waker) {
        let mut ws = self.wakers.lock().unwrap();
        if !ws.iter().any(|x| x.will_wake(w)) {
            ws.push(w.clone());
        }
    }

    pub(crate) fn wake(&self) {
        for w in self.wakers.lock().unwrap().drain(..) {
            w.wake();
        }
    }

    pub(crate) fn fail(&self) {
        self.fail.store(true, Ordering::SeqCst);
        self.wake();
    }

    /// Reads fail; writes go on (or stay stalled).
    pub(crate) fn fail_reads(&self) {
        self.fail_read.store(true, Ordering::SeqCst);
        self.wake();
    }

    pub(crate) fn stall(&self, on: bool) {
        self.stall.store(on, Ordering::SeqCst);
        self.wake();
    }
}

/// An in-memory carrier that counts itself alive.
pub(crate) struct Carrier {
    io: DuplexStream,
    ctl: Arc<Ctl>,
}

impl Carrier {
    pub(crate) fn new(io: DuplexStream) -> (Self, Arc<Ctl>) {
        CARRIERS.fetch_add(1, Ordering::SeqCst);
        let ctl = Arc::new(Ctl::default());
        (
            Self {
                io,
                ctl: ctl.clone(),
            },
            ctl,
        )
    }

    #[allow(
        clippy::unused_self,
        reason = "called on a carrier handle by the tests"
    )]
    pub(crate) fn failed(&self) -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionReset, "carrier failed")
    }
}

impl Drop for Carrier {
    fn drop(&mut self) {
        CARRIERS.fetch_sub(1, Ordering::SeqCst);
    }
}

impl AsyncRead for Carrier {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.ctl.fail.load(Ordering::SeqCst) || self.ctl.fail_read.load(Ordering::SeqCst) {
            return Poll::Ready(Err(self.failed()));
        }
        let r = Pin::new(&mut self.io).poll_read(cx, buf);
        if r.is_pending() {
            self.ctl.park(cx.waker());
        }
        r
    }
}

impl AsyncWrite for Carrier {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.ctl.fail.load(Ordering::SeqCst) {
            return Poll::Ready(Err(self.failed()));
        }
        if self.ctl.stall.load(Ordering::SeqCst) {
            self.ctl.park(cx.waker());
            return Poll::Pending;
        }
        let r = Pin::new(&mut self.io).poll_write(cx, buf);
        if r.is_pending() {
            self.ctl.park(cx.waker());
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Two connected in-memory carriers and their controls.
pub(crate) fn duplex(cap: usize) -> ((PipeIo, Arc<Ctl>), (PipeIo, Arc<Ctl>)) {
    let (a, b) = tokio::io::duplex(cap);
    let (a, ca) = Carrier::new(a);
    let (b, cb) = Carrier::new(b);
    ((PipeIo::new(a), ca), (PipeIo::new(b), cb))
}

pub(crate) async fn tcp() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (a, b) = tokio::join!(TcpStream::connect(addr), l.accept());
    (a.unwrap(), b.unwrap().0)
}

pub(crate) async fn connect(
    a: PipeIo,
    b: PipeIo,
    client: Config,
    server: Config,
) -> (Session, Session) {
    let server = tokio::spawn(accept(b, server));
    let client = Session::start(a, zmux::Role::Client, client)
        .await
        .expect("connect");
    (client, server.await.unwrap().expect("accept"))
}

/// The accepting side of a session on `pipe`: `Session::start`, or a
/// listener of its own when `config` offers multipath (which
/// `Session::start` refuses: it cannot accept joins).
pub(crate) async fn accept(pipe: PipeIo, config: Config) -> Result<Session, zmux::ConnectError> {
    if config.multipath.steady_attachments == 1 && config.multipath.resume_timeout.is_none() {
        return Session::start(pipe, zmux::Role::Server, config).await;
    }
    let listener = zmux::Listener::new(config, zmux::ListenerConfig::default())
        .expect("valid listener configuration");
    let l = listener.clone();
    tokio::spawn(async move { l.handle_pipe(pipe, zmux::PipeHint::default()).await });
    listener
        .accept()
        .await
        .ok_or(zmux::ConnectError::InvalidConfig(zmux::InvalidConfig::new(
            "listener", "closed",
        )))
}

/// A session pair over TCP or in-memory carriers (with their controls).
pub(crate) async fn pair(
    tcp_carrier: bool,
    client: Config,
    server: Config,
) -> (Session, Session, Vec<Arc<Ctl>>) {
    if tcp_carrier {
        let (a, b) = tcp().await;
        let (c, s) = connect(PipeIo::from_tcp(a), PipeIo::from_tcp(b), client, server).await;
        (c, s, Vec::new())
    } else {
        let ((a, ca), (b, cb)) = duplex(64 * 1024);
        let (c, s) = connect(a, b, client, server).await;
        (c, s, vec![ca, cb])
    }
}

/// Copies `r` to `w` until the cut, an end or an error; dropping the halves
/// then ends the relayed connection.
/// A TCP relay whose cut signal drops both sockets, even during a write.
pub(crate) async fn relay(
    target: std::net::SocketAddr,
) -> (std::net::SocketAddr, oneshot::Sender<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (cut, interrupted) = oneshot::channel();
    tokio::spawn(async move {
        let forward = async {
            let (mut client, _) = l.accept().await?;
            let mut server = TcpStream::connect(target).await?;
            tokio::io::copy_bidirectional(&mut client, &mut server).await
        };
        tokio::select! {
            _ = interrupted => {}
            _ = forward => {}
        }
    });
    (addr, cut)
}
