//! Multipath over real TCP with the tokio driver: a listener routes joins
//! to sessions, data spreads over the pipes, and a severed pipe fails over
//! without losing a byte.

#![allow(
    clippy::cast_possible_truncation,
    reason = "test and bench values are small and bounded; checked conversions would only add noise"
)]

mod common;

use std::time::Duration;

use common::relay;
use tokio::net::{TcpListener, TcpStream};
use zmux::sched::Scheduler;
use zmux::{Config, Listener, ListenerConfig, PipeAuth, PipeIo, PipeOptions, Session};

fn config(policy: Scheduler) -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"driver-test-psk-0123456789abcdef")),
        end_to_end: true,
        ..Default::default()
    };
    c.scheduling.scheduler = policy;
    c
}

async fn server(policy: Scheduler) -> (std::net::SocketAddr, Listener) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let listener = Listener::new(config(policy), ListenerConfig::default())
        .expect("valid listener configuration");
    let l = listener.clone();
    tokio::spawn(async move { l.serve(tcp).await });
    // Echo every stream of every session.
    let l = listener.clone();
    tokio::spawn(async move {
        while let Some(s) = l.accept().await {
            tokio::spawn(async move {
                while let Ok((mut send, mut recv)) = s.accept_bi().await {
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 64 * 1024];
                        while let Ok(Some(n)) = recv.read(&mut buf).await {
                            if send.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                        let _ = send.finish();
                    });
                }
            });
        }
    });
    (addr, listener)
}

async fn echo(session: &Session, len: usize) {
    let (mut send, mut recv) = session.open_bi(None).await.unwrap();
    let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    let writer = {
        let data = data.clone();
        tokio::spawn(async move {
            send.write_all(&data).await.unwrap();
            send.finish().unwrap();
            send
        })
    };
    let got = recv.read_to_end(len + 1).await.unwrap();
    let _ = writer.await;
    assert_eq!(got.len(), data.len());
    assert!(got == data, "echoed data differs");
}

/// Every pipe has a handle at both ends, pipe 0 and
/// the peer's joins included, all named by one `PipeId`; adding a pipe
/// never waits and `wait_joined` waits for the join or its failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_pipe_has_a_handle_and_joins_are_awaited() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let listener = Listener::new(config(Scheduler::Affinity), ListenerConfig::default())
        .expect("valid listener configuration");
    let l = listener.clone();
    let serving = tokio::spawn(async move { l.serve(tcp).await });
    let first = TcpStream::connect(addr).await.unwrap();
    let client = Session::start(
        PipeIo::from_tcp(first),
        zmux::Role::Client,
        config(Scheduler::Affinity),
    )
    .await
    .unwrap();
    let server = listener.accept().await.unwrap();
    assert_eq!(client.info().multipath, zmux::Multipath::InUse);
    let second = TcpStream::connect(addr).await.unwrap();
    let pipe = client
        .test_begin_join(
            PipeIo::from_tcp(second),
            &PipeOptions::new()
                .with_send_priority(5)
                .with_receive_priority(5)
                .with_label("second"),
        )
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), pipe.wait_joined())
        .await
        .expect("joined in time")
        .unwrap();
    let ids = |s: &Session| s.pipes().iter().map(zmux::Pipe::id).collect::<Vec<_>>();
    assert_eq!(ids(&client), [zmux::PipeId::new(0), pipe.id()]);
    let stats = pipe.stats();
    assert_eq!(stats.label.as_deref(), Some("second"));
    assert_eq!(
        (
            stats.send.as_ref().unwrap().priority,
            pipe.diagnostics().priority_requested
        ),
        (5, 5)
    );
    assert!(stats.joined_locally);
    let zero = client.pipe(zmux::PipeId::new(0)).unwrap().stats();
    assert!(zero.peer_attached);
    // The server holds handles of pipe 0 and of the pipe the client
    // joined, and can change them.
    common::eventually(10, "server sees the join", || ids(&server).len() == 2).await;
    let joined = server.pipe(pipe.id()).expect("the peer's pipe");
    joined
        .update(&zmux::PipeUpdate {
            send_priority: zmux::Change::Set(1),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(joined.stats().send.as_ref().unwrap().priority, 1);
    // The peer's join is attached from the start.
    assert!(joined.stats().peer_attached);
    assert!(server.pipe(zmux::PipeId::new(0)).is_some());
    // A join over a carrier that is gone fails, and says why; the session
    // goes on.
    let (dead, far) = tokio::io::duplex(1024);
    drop(far);
    let lost = client
        .test_begin_join(PipeIo::new(dead), &PipeOptions::new())
        .unwrap();
    let e = tokio::time::timeout(Duration::from_secs(10), lost.wait_joined())
        .await
        .expect("failed in time")
        .unwrap_err();
    // The peer's answer to the PIPE_ABANDON retires the attachment and its failure with it.
    assert!(
        matches!(
            e,
            zmux::PipeError::Failed(zmux::PipeFailure::Carrier(_)) | zmux::PipeError::UnknownPipe
        ),
        "{e:?}"
    );
    assert!(client.close_reason().is_none());
    // `closed` reports how a pipe ended: the failed join's failure (a retired one reads as
    // ended), a graceful removal at both ends, the session's end for pipe 0.
    assert!(matches!(
        lost.closed().await,
        Err(zmux::PipeError::Failed(zmux::PipeFailure::Carrier(_))) | Ok(())
    ));
    assert_eq!(pipe.session().id(), client.id());
    let held = pipe.options();
    assert_eq!(held.label.as_deref(), Some("second"));
    pipe.close().unwrap();
    tokio::time::timeout(Duration::from_secs(10), pipe.closed())
        .await
        .expect("closed in time")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), joined.closed())
        .await
        .expect("the peer's half closed in time")
        .unwrap();
    // A getter never fails: once the session retired the pipe, the options
    // are the ones it held last (a read, so the retirement is awaited).
    common::eventually(10, "the pipe retired", || pipe.stats().ended_at.is_some()).await;
    assert_eq!(pipe.options(), held);
    assert_eq!(pipe.options().label.as_deref(), Some("second"));
    assert_eq!(pipe.clone().options(), held);
    let zero = client.pipe(zmux::PipeId::new(0)).unwrap();
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    let e = tokio::time::timeout(Duration::from_secs(10), zero.closed())
        .await
        .expect("pipe 0 ended with the session")
        .unwrap_err();
    assert!(matches!(e, zmux::PipeError::SessionLost(_)), "{e:?}");
    listener.close();
    serving.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_pipes_spread() {
    let (addr, _l) = server(Scheduler::SpreadEta).await;
    let c = TcpStream::connect(addr).await.unwrap();
    let s = Session::start(
        PipeIo::from_tcp(c),
        zmux::Role::Client,
        config(Scheduler::SpreadEta),
    )
    .await
    .unwrap();
    assert_eq!(s.info().multipath, zmux::Multipath::InUse);
    let c2 = TcpStream::connect(addr).await.unwrap();
    let pipe = s
        .test_begin_join(PipeIo::from_tcp(c2), &PipeOptions::default())
        .unwrap();
    echo(&s, 4 << 20).await;
    let info = s.pipes();
    assert_eq!(info.len(), 2, "{info:?}");
    let p = pipe.stats();
    assert!(p.send.as_ref().unwrap().bytes_sent > 0, "{p:?}");
    let _ = s.close(zmux::VarInt::ZERO, b"").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn severed_pipe_fails_over() {
    let (addr, _l) = server(Scheduler::SpreadEta).await;
    let c = TcpStream::connect(addr).await.unwrap();
    let mut cfg = config(Scheduler::SpreadEta);
    cfg.scheduling.liveness.suspect_floor = Duration::from_millis(100);
    let s = Session::start(PipeIo::from_tcp(c), zmux::Role::Client, cfg)
        .await
        .unwrap();
    let (raddr, cut) = relay(addr).await;
    let c2 = TcpStream::connect(raddr).await.unwrap();
    s.test_begin_join(PipeIo::from_tcp(c2), &PipeOptions::default())
        .unwrap();
    let s2 = s.clone();
    let job = tokio::spawn(async move { echo(&s2, 8 << 20).await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    cut.send(()).expect("the relay is forwarding traffic");
    if std::env::var("MP_DEBUG").is_ok() {
        let s3 = s.clone();
        tokio::spawn(async move {
            for _ in 0..40 {
                tokio::time::sleep(Duration::from_millis(500)).await;
                eprintln!("{:?} {:?}", s3.info().state, s3.pipes());
                eprintln!("  stats {:?}", s3.stats());
            }
        });
    }
    tokio::time::timeout(Duration::from_secs(30), job)
        .await
        .expect("transfer finishes")
        .unwrap();
    let _ = s.close(zmux::VarInt::ZERO, b"").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocking_client_two_pipes() {
    let (addr, _l) = server(Scheduler::SpreadEta).await;
    // A plain thread: blocking calls inside the runtime, `spawn_blocking`
    // included, fail at once.
    let (done, finished) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let c = std::net::TcpStream::connect(addr).unwrap();
        let s = zmux::blocking::Session::start(
            zmux::blocking::PipeIo::from_tcp(c),
            zmux::Role::Client,
            config(Scheduler::SpreadEta),
        )
        .unwrap();
        assert_eq!(s.info().multipath, zmux::Multipath::InUse);
        let c2 = std::net::TcpStream::connect(addr).unwrap();
        s.test_begin_join(
            zmux::blocking::PipeIo::from_tcp(c2),
            &PipeOptions::default(),
        )
        .unwrap();
        let (mut send, mut recv) = s.open_bi(None).unwrap();
        let len = 2 << 20;
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let d2 = data.clone();
        let w = std::thread::spawn(move || {
            send.write_all(&d2).unwrap();
            send.finish().unwrap();
            send
        });
        let got = recv.read_to_end(len + 1).unwrap();
        let _ = w.join();
        assert_eq!(got, data);
        assert_eq!(s.pipes().len(), 2);
        let _ = s.close(zmux::VarInt::ZERO, b"");
        let _ = done.send(());
    });
    finished.await.expect("the blocking client finished");
}

/// An adapter's unsent count (`PipeIo::with_unsent`) is queried by the
/// driver and becomes the pipe's `queued_bytes`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_adapters_unsent_count_is_the_pipes_queued_bytes() {
    let (addr, _l) = server(Scheduler::SpreadEta).await;
    let c = TcpStream::connect(addr).await.unwrap();
    let s = Session::start(
        PipeIo::from_tcp(c),
        zmux::Role::Client,
        config(Scheduler::SpreadEta),
    )
    .await
    .unwrap();
    let c2 = TcpStream::connect(addr).await.unwrap();
    let io = PipeIo::from_tcp(c2).with_unsent(|| Some(4321));
    let pipe = s.test_begin_join(io, &PipeOptions::default()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), pipe.wait_joined())
        .await
        .expect("joined in time")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while pipe.stats().send.unwrap().bytes_queued.get() != Some(4321) {
            echo(&s, 1024).await;
        }
    })
    .await
    .expect("the count reported");
    let _ = s.close(zmux::VarInt::ZERO, b"").await;
}

/// A pipe's end cause is stable: after a local `abort` a wait that was
/// registered before it and one that starts after the session retired the
/// pipe report the same `Aborted`, in both orders.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_aborted_pipe_reports_the_same_end_to_every_wait() {
    use std::future::{Future, poll_fn};
    use std::pin::pin;
    use std::task::Poll;

    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let listener = Listener::new(config(Scheduler::Affinity), ListenerConfig::default())
        .expect("valid listener configuration");
    let l = listener.clone();
    let serving = tokio::spawn(async move { l.serve(tcp).await });
    let client = Session::start(
        PipeIo::from_tcp(TcpStream::connect(addr).await.unwrap()),
        zmux::Role::Client,
        config(Scheduler::Affinity),
    )
    .await
    .unwrap();
    let _server = listener.accept().await.unwrap();
    let is_aborted = |r: Result<(), zmux::PipeError>| {
        matches!(r, Err(zmux::PipeError::Failed(zmux::PipeFailure::Aborted)))
    };
    for registered_first in [true, false] {
        let second = TcpStream::connect(addr).await.unwrap();
        let pipe = client
            .test_begin_join(PipeIo::from_tcp(second), &PipeOptions::new())
            .unwrap();
        common::watchdog(10, "joined", pipe.wait_joined())
            .await
            .unwrap();
        let clone = pipe.clone();
        let mut early = pin!(clone.closed());
        if registered_first {
            // Polled once: the wait is registered, and still pending.
            let first = poll_fn(|cx| Poll::Ready(early.as_mut().poll(cx))).await;
            assert!(first.is_pending(), "a live pipe is not closed");
        }
        pipe.abort().unwrap();
        if registered_first {
            let got = common::watchdog(10, "the registered wait", early).await;
            assert!(is_aborted(got), "the registered wait");
        }
        // The core reclaims the pipe after the abort's exchange; a wait that
        // starts then reports the same end.
        common::eventually(10, "the pipe retired", || pipe.stats().ended_at.is_some()).await;
        let late = common::watchdog(10, "the late wait", pipe.closed()).await;
        assert!(
            is_aborted(late),
            "late wait, registered_first={registered_first}"
        );
        let again = common::watchdog(10, "a clone's wait", pipe.clone().closed()).await;
        assert!(is_aborted(again), "a clone's wait");
    }
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    listener.close();
    serving.await.unwrap();
}

/// In a multipath session the client writes 256 KiB on a stream and closes
/// with a code at once; the server reads all of it before the close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_application_close_delivers_the_tail_on_every_pipe() {
    const LEN: usize = 256 << 10;
    for run in 0..10 {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let listener = Listener::new(config(Scheduler::SpreadEta), ListenerConfig::default())
            .expect("valid listener configuration");
        let l = listener.clone();
        let serve = tokio::spawn(async move { l.serve(tcp).await });
        let l = listener.clone();
        let reader = tokio::spawn(async move {
            let s = l.accept().await.expect("a session");
            let mut recv = s.accept_uni().await.expect("a stream");
            recv.read_to_end(LEN + 1).await.map_or(0, |b| b.len())
        });
        let c = TcpStream::connect(addr).await.unwrap();
        let s = Session::start(
            PipeIo::from_tcp(c),
            zmux::Role::Client,
            config(Scheduler::SpreadEta),
        )
        .await
        .unwrap();
        let c2 = TcpStream::connect(addr).await.unwrap();
        let pipe = s
            .test_begin_join(PipeIo::from_tcp(c2), &PipeOptions::default())
            .unwrap();
        pipe.wait_joined().await.unwrap();
        let mut send = s.open_uni(None).await.unwrap();
        let data: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            s.close(zmux::VarInt::from_u32(0x10), b""),
        )
        .await
        .expect("the close completes");
        let n = tokio::time::timeout(Duration::from_secs(10), reader)
            .await
            .expect("the reader ends")
            .unwrap();
        assert_eq!(n, LEN, "run {run}");
        serve.abort();
    }
}
