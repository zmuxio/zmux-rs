//! Hooks whose answers the core needs run outside every lock:
//! a custom scheduling policy on the driver's task or thread, and
//! `allow_connection_window_increase` on the session's hook task or thread.

#![allow(
    clippy::similar_names,
    reason = "short conventional names in scenario code"
)]

#[path = "common/clock.rs"]
mod clock;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zmux::__private::atomic::AtomicU64;

use tokio::net::{TcpListener, TcpStream};
use zmux::__private::session::{FrameInfo, Pick, PickAnswer, PipeSnapshot, WindowIncrease};
use zmux::sched::Scheduler;
use zmux::{
    ClockDomain, Config, Listener, ListenerConfig, MonotonicClock, PipeAuth, PipeHint, PipeIo,
    PipeOptions, Session,
};

/// What a test policy does besides answering.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Plain,
    Panic,
    Sleep,
    Blocking,
}

/// The writable eligible pipe with the fewest unsent bytes.
struct LeastUnsent {
    mode: Mode,
    calls: AtomicU64,
    refused: AtomicBool,
    spare: SocketAddr,
}

impl Pick for LeastUnsent {
    fn pick(&self, reqs: &[FrameInfo], pipes: &[PipeSnapshot], out: &mut [PickAnswer]) {
        let n = self.calls.fetch_add(1, Ordering::Relaxed);
        match self.mode {
            Mode::Panic if n.is_multiple_of(2) => panic!("policy panics"),
            Mode::Sleep => std::thread::sleep(Duration::from_millis(1)),
            Mode::Blocking if n == 0 => {
                // A blocking zmux call on the driver's task fails at once.
                let tcp = std::net::TcpStream::connect(self.spare).unwrap();
                let r = zmux::blocking::Session::start(
                    zmux::blocking::PipeIo::from_tcp(tcp),
                    zmux::Role::Client,
                    Config::default(),
                );
                self.refused.store(
                    matches!(r, Err(zmux::blocking::WaitError::OnDriverThread)),
                    Ordering::SeqCst,
                );
            }
            _ => {}
        }
        let best = pipes
            .iter()
            .enumerate()
            .filter(|(_, p)| p.writable && p.eligible)
            .min_by_key(|(_, p)| p.unsent)
            .or_else(|| pipes.iter().enumerate().next())
            .map(|(i, _)| i);
        // One chunk per answer, so that the policy keeps being asked.
        for answer in out.iter_mut().take(reqs.len()) {
            if let Some(index) = best {
                *answer = PickAnswer::Pipe {
                    index,
                    bytes: 16 * 1024,
                };
            }
        }
    }
}

fn mp_config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"hooks-test-psk--0123456789abcdef")),
        end_to_end: true,
        ..Default::default()
    };
    c
}

/// The custom policy's view of the pipes changes only when a pipe's state, penalty,
/// probation or eligibility changes, and an answer given for an older view falls back
/// by design. A transfer that keeps the view still, whatever the host's speed:
/// receive windows larger than what [`custom_transfer`] sends never hold data back
/// (no opportunistic reinjection, so no penalty), a suspect floor longer than the test
/// never suspects a pipe a loaded host is slow to serve, and no probation ends after
/// the join.
const STILL_WINDOW: u64 = 32 << 20;

fn still_sender(mut c: Config) -> Config {
    c.scheduling.probation = None;
    c.scheduling.liveness.suspect_floor = Duration::from_secs(600);
    c
}

fn still_receiver(mut c: Config) -> Config {
    c.windows.initial_stream_receive_window = STILL_WINDOW;
    c.windows.initial_connection_receive_window = STILL_WINDOW;
    c
}

/// A listener whose sessions read every unidirectional stream to its end.
async fn sink() -> (SocketAddr, Listener) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let listener = Listener::new(still_receiver(mp_config()), ListenerConfig::default())
        .expect("valid listener configuration");
    let l = listener.clone();
    tokio::spawn(async move {
        while let Ok((c, peer)) = tcp.accept().await {
            let l = l.clone();
            tokio::spawn(async move {
                let _ = l
                    .handle_pipe(PipeIo::from_tcp(c), PipeHint::from_peer(peer))
                    .await;
            });
        }
    });
    let l = listener.clone();
    tokio::spawn(async move {
        while let Some(s) = l.accept().await {
            tokio::spawn(async move {
                while let Ok(mut r) = s.accept_uni().await {
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 256 * 1024];
                        while let Ok(Some(_)) = r.read(&mut buf).await {}
                    });
                }
            });
        }
    });
    (addr, listener)
}

/// Sends `len` bytes (below [`STILL_WINDOW`]) over two pipes, both attached
/// first, with a custom policy; the client's statistics and the policy
/// afterwards.
async fn custom_transfer(mode: Mode, len: usize) -> (zmux::SessionStats, Arc<LeastUnsent>) {
    assert!((len as u64) < STILL_WINDOW);
    let spare = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let policy = Arc::new(LeastUnsent {
        mode,
        calls: AtomicU64::new(0),
        refused: AtomicBool::new(false),
        spare: spare.local_addr().unwrap(),
    });
    let (addr, _listener) = sink().await;
    let mut config = still_sender(mp_config());
    config.scheduling.scheduler = Scheduler::Custom(policy.clone());
    let client = Session::start(
        PipeIo::from_tcp(TcpStream::connect(addr).await.unwrap()),
        zmux::Role::Client,
        config,
    )
    .await
    .unwrap();
    // The view the policy answers for is complete before the first chunk.
    client
        .add_pipe(
            PipeIo::from_tcp(TcpStream::connect(addr).await.unwrap()),
            PipeOptions::default(),
        )
        .await
        .unwrap();
    let mut send = client.open_uni(None).await.unwrap();
    let chunk = vec![7u8; 64 * 1024];
    let mut sent = 0;
    while sent < len {
        send.write_all(&chunk).await.unwrap();
        sent += chunk.len();
    }
    send.finish().unwrap();
    tokio::time::timeout(Duration::from_secs(30), send.stopped())
        .await
        .expect("the transfer completes")
        .unwrap();
    let stats = client.stats();
    assert!(
        client.close_reason().is_none(),
        "{:?}",
        client.close_reason()
    );
    client.close(zmux::VarInt::ZERO, b"").await;
    (stats, policy)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_policy_answers_are_applied() {
    let (stats, policy) = custom_transfer(Mode::Plain, 16 << 20).await;
    let answers = stats.scheduler_answers;
    let total = answers + stats.scheduler_fallbacks;
    assert!(answers > 0, "{stats:?}");
    // The view never changes during the transfer: every answer is applied.
    assert_eq!(
        stats.scheduler_fallbacks,
        0,
        "applied {answers} of {total} ({} calls, {} penalties)",
        policy.calls.load(Ordering::Relaxed),
        stats.penalties
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panicking_policy_falls_back() {
    let (stats, _) = custom_transfer(Mode::Panic, 4 << 20).await;
    assert!(stats.scheduler_fallbacks > 0, "{stats:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_policy_trips_no_timer() {
    let (stats, _) = custom_transfer(Mode::Sleep, 2 << 20).await;
    assert_eq!(stats.pipe_failures, 0, "{stats:?}");
    assert!(stats.scheduler_answers > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blocking_call_in_the_policy_fails_at_once() {
    let (_, policy) = custom_transfer(Mode::Blocking, 1 << 20).await;
    assert!(policy.refused.load(Ordering::SeqCst));
}

/// A predicate that counts its calls and answers by `mode`; it may call
/// into the session it belongs to (through `session`).
fn predicate(
    approve: bool,
    panic: bool,
    calls: Arc<AtomicU64>,
    session: Arc<Mutex<Option<Session>>>,
) -> WindowIncrease {
    WindowIncrease::new(move |delta| {
        assert!(delta > 0);
        calls.fetch_add(1, Ordering::SeqCst);
        let s = session.lock().unwrap().clone();
        if let Some(s) = s {
            // Runs outside every lock: no deadlock.
            let _ = s.stats();
            let _ = s.adapter().window_growth();
        }
        assert!(!panic, "predicate panics");
        approve
    })
}

/// Session window growth and predicate calls over a 32 MiB transfer.
async fn window_transfer(approve: bool, panic: bool) -> (u64, u64) {
    let calls = Arc::new(AtomicU64::new(0));
    // Cleared at the end: the session's own predicate holds a handle.
    let slot = Arc::new(Mutex::new(None));
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let mut config = Config::default();
    config.hooks.allow_connection_window_increase =
        Some(predicate(approve, panic, calls.clone(), slot.clone()));
    let rtt = Duration::from_millis(5);
    let (clock, domain) = clock::ManualClock::domain(Duration::ZERO);
    config.runtime.clock_domain = domain;
    // Keep the receive clock fixed between tuning samples. A paced sender can
    // reach its in-flight limit below the byte threshold for an immediate
    // PIPE_ACK, so this receiver must acknowledge without waiting for its clock.
    let mut params = config.initial_parameters();
    params.zmux_max_ack_delay = Some(0);
    config.test_hooks().transport_parameters = Some(params);
    config.test_hooks().rtt = Some(rtt);
    let receiver = tokio::spawn(async move {
        let (c, _) = tcp.accept().await.unwrap();
        Session::start(PipeIo::from_tcp(c), zmux::Role::Server, config)
            .await
            .unwrap()
    });
    let sender = Session::start(
        PipeIo::from_tcp(TcpStream::connect(addr).await.unwrap()),
        zmux::Role::Client,
        Config::default(),
    )
    .await
    .unwrap();
    let receiver = receiver.await.unwrap();
    *slot.lock().unwrap() = Some(receiver.clone());
    // Bidirectional: a unidirectional opener would wait for the credit
    // that the receiver's first accept grants.
    let (mut send, _r) = sender.open_bi(None).await.unwrap();
    // Deliver half the initial connection window in one RTT. The next
    // chunk closes the rate interval and triggers a credit update.
    let chunk = vec![1u8; 256 * 1024];
    send.write_all(&chunk).await.unwrap();
    send.write_all(&chunk).await.unwrap();
    let (_s, mut recv) = receiver.accept_bi().await.unwrap();
    let mut buf = vec![0u8; 1 << 20];
    recv.read_exact(&mut buf[..2 * chunk.len()]).await.unwrap();
    clock.advance(rtt);
    send.write_all(&chunk).await.unwrap();
    recv.read_exact(&mut buf[..chunk.len()]).await.unwrap();

    // A new MAX_DATA crossing can invalidate even a synchronous approval
    // before the hook task commits it. Stay below the initial limit and
    // keep the sample current until the driver has applied the increase.
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut revisions = zmux::__private::test_hooks::session_revisions(&receiver);
        while calls.load(Ordering::SeqCst) == 0
            || (approve && !panic && receiver.adapter().window_growth() == 0)
        {
            revisions.changed().await.unwrap();
        }
    })
    .await
    .expect("the hook runs and a fresh approval grows the window");

    let mut got = 3 * chunk.len();
    let writer = tokio::spawn(async move {
        for _ in 3..128 {
            send.write_all(&chunk).await.unwrap();
        }
        send.finish().unwrap();
    });
    while let Some(n) = recv.read(&mut buf).await.unwrap() {
        got += n;
    }
    assert_eq!(got, 32 << 20);
    writer.await.unwrap();
    let growth = receiver.adapter().window_growth();
    slot.lock().unwrap().take();
    sender.close(zmux::VarInt::ZERO, b"").await;
    receiver.closing().await;
    (growth, calls.load(Ordering::SeqCst))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_window_increases_grow_the_window() {
    let (growth, calls) = window_transfer(true, false).await;
    assert!(calls > 0);
    assert!(growth > 0, "growth {growth} after {calls} calls");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_window_increases_keep_the_window() {
    let (growth, calls) = window_transfer(false, false).await;
    assert!(calls > 0);
    assert_eq!(growth, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panicking_predicate_refuses() {
    let (growth, calls) = window_transfer(true, true).await;
    assert!(calls > 0);
    assert_eq!(growth, 0);
}

/// The tracer's records, sent to the test.
struct Traces(tokio::sync::mpsc::UnboundedSender<zmux::TraceRecord>);

impl zmux::Tracer for Traces {
    fn trace(&self, _: zmux::SessionId, record: &zmux::TraceRecord) {
        let _ = self.0.send(record.clone());
    }
}

/// A window answer that has not come does not hold the session's trace delivery back, and
/// fresh approvals still grow the window after the path changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_window_answer_does_not_hold_the_tracer_back() {
    use tokio::sync::{mpsc, oneshot};
    let (asked_tx, mut asked) = mpsc::unbounded_channel();
    let (answer_tx, answer_rx) = oneshot::channel::<bool>();
    let answer_rx = Arc::new(Mutex::new(Some(answer_rx)));
    let (trace_tx, mut traces) = mpsc::unbounded_channel();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let mut config = mp_config();
    config.hooks.tracer = Some(Arc::new(Traces(trace_tx)));
    config.hooks.allow_connection_window_increase = Some(WindowIncrease::new_async(move |_| {
        let _ = asked_tx.send(());
        let held = answer_rx.lock().unwrap().take();
        async move {
            match held {
                Some(held) => held.await.unwrap_or(false),
                // The join or elapsed RTTs can invalidate the held evidence.
                // Approve subsequent proposals against their fresh samples.
                None => true,
            }
        }
    }));
    config.test_hooks().rtt = Some(Duration::from_millis(5));
    let listener = Listener::new(mp_config(), ListenerConfig::default()).unwrap();
    let l = listener.clone();
    tokio::spawn(async move {
        let (c, peer) = tcp.accept().await.unwrap();
        let _ = l
            .handle_pipe(PipeIo::from_tcp(c), PipeHint::from_peer(peer))
            .await;
    });
    // The receiver dials (an endpoint that dials can add pipes).
    let receiver = Session::start(
        PipeIo::from_tcp(TcpStream::connect(addr).await.unwrap()),
        zmux::Role::Client,
        config,
    )
    .await
    .unwrap();
    let sender = listener.accept().await.unwrap();
    let (mut send, _r) = sender.open_bi(None).await.unwrap();
    // Data until the receiver's window wants to grow (a host that is fast or slow reaches that
    // after a different amount); the answer is held.
    let writer = tokio::spawn(async move {
        let chunk = vec![1u8; 256 * 1024];
        while send.write_all(&chunk).await.is_ok() {}
    });
    let (_s, mut recv) = receiver.accept_bi().await.unwrap();
    let drain = tokio::spawn(async move {
        let mut buf = vec![0u8; 1 << 20];
        while matches!(recv.read(&mut buf).await, Ok(Some(_))) {}
    });
    tokio::time::timeout(Duration::from_secs(60), asked.recv())
        .await
        .expect("the window grew")
        .unwrap();
    while traces.try_recv().is_ok() {}
    // A session event now, while the answer is pending: it reaches the tracer.
    let (carrier, _far) = tokio::io::duplex(1 << 16);
    let pipe = receiver
        .test_begin_join(PipeIo::new(carrier), &PipeOptions::default())
        .unwrap();
    let id = pipe.id();
    loop {
        let record = tokio::time::timeout(Duration::from_secs(10), traces.recv())
            .await
            .expect("traced while the answer is pending")
            .unwrap();
        assert!(
            !matches!(record, zmux::TraceRecord::Dropped(_)),
            "{record:?}"
        );
        if matches!(record, zmux::TraceRecord::Event(zmux::SessionEvent::PipeAdded { pipe, .. }) if pipe == id)
        {
            break;
        }
    }
    // The answer comes: the window grows.
    answer_tx.send(true).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while receiver.adapter().window_growth() == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the answer was not applied"
        );
        tokio::task::yield_now().await;
    }
    writer.abort();
    drain.abort();
    sender.close(zmux::VarInt::ZERO, b"").await;
    receiver.closing().await;
}

#[test]
fn blocking_driver_runs_hooks_outside_the_lock() {
    // A custom policy on a writer thread, and the predicate on the hook
    // thread: a blocking call fails at once in both, nothing deadlocks.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (addr, listener) = rt.block_on(sink());
    let spare = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let policy = Arc::new(LeastUnsent {
        mode: Mode::Blocking,
        calls: AtomicU64::new(0),
        refused: AtomicBool::new(false),
        spare: spare.local_addr().unwrap(),
    });
    let mut config = mp_config();
    config.scheduling.scheduler = Scheduler::Custom(policy.clone());
    let client = zmux::blocking::Session::start(
        zmux::blocking::PipeIo::from_tcp(std::net::TcpStream::connect(addr).unwrap()),
        zmux::Role::Client,
        config,
    )
    .unwrap();
    client
        .test_begin_join(
            zmux::blocking::PipeIo::from_tcp(std::net::TcpStream::connect(addr).unwrap()),
            &PipeOptions::default(),
        )
        .unwrap();
    let mut send = client.open_uni(None).unwrap();
    let chunk = vec![3u8; 64 * 1024];
    for _ in 0..64 {
        send.write_all(&chunk).unwrap();
    }
    send.finish().unwrap();
    send.stopped().unwrap();
    let stats = client.stats();
    assert!(stats.scheduler_answers > 0, "{stats:?}");
    assert!(policy.refused.load(Ordering::SeqCst));
    client.close(zmux::VarInt::ZERO, b"");
    drop(listener);

    // The predicate on the blocking receiver's hook thread.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let calls = Arc::new(AtomicU64::new(0));
    let blocked = Arc::new(AtomicBool::new(false));
    let slot: Arc<Mutex<Option<zmux::blocking::Session>>> = Arc::default();
    let mut config = Config::default();
    config.test_hooks().rtt = Some(Duration::from_millis(5));
    {
        let calls = calls.clone();
        let blocked = blocked.clone();
        let slot = slot.clone();
        config.hooks.allow_connection_window_increase = Some(WindowIncrease::new(move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            let s = slot.lock().unwrap().clone();
            if let Some(s) = s {
                blocked.store(
                    s.closing() == Err(zmux::blocking::WaitError::OnDriverThread),
                    Ordering::SeqCst,
                );
            }
            true
        }));
    }
    let receiver = std::thread::spawn(move || {
        let (c, _) = l.accept().unwrap();
        zmux::blocking::Session::start(
            zmux::blocking::PipeIo::from_tcp(c),
            zmux::Role::Server,
            config,
        )
        .unwrap()
    });
    let sender = zmux::blocking::Session::start(
        zmux::blocking::PipeIo::from_tcp(std::net::TcpStream::connect(addr).unwrap()),
        zmux::Role::Client,
        Config::default(),
    )
    .unwrap();
    let receiver = receiver.join().unwrap();
    *slot.lock().unwrap() = Some(receiver.clone());
    let (mut send, _r) = sender.open_bi(None).unwrap();
    // The window grows once the arrival rate is measured over an interval, which a host
    // that is fast or slow reaches after a different amount of data: the sender goes on
    // until the hook ran (at least 16 MiB, at most 1 GiB).
    let seen = calls.clone();
    let w = std::thread::spawn(move || {
        let chunk = vec![1u8; 256 * 1024];
        let mut sent = 0;
        while sent < 4096 && (sent < 64 || seen.load(Ordering::SeqCst) == 0) {
            send.write_all(&chunk).unwrap();
            sent += 1;
        }
        send.finish().unwrap();
        sent * chunk.len()
    });
    let (_s, mut recv) = receiver.accept_bi().unwrap();
    let got = recv.read_to_end(usize::MAX).unwrap();
    assert_eq!(got.len(), w.join().unwrap());
    assert!(calls.load(Ordering::SeqCst) > 0);
    assert!(receiver.adapter().window_growth() > 0);
    assert!(blocked.load(Ordering::SeqCst));
    slot.lock().unwrap().take();
    sender.close(zmux::VarInt::ZERO, b"");
    receiver.closing().unwrap();
    drop(rt);
}
