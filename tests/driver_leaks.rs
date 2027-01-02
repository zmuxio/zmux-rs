//! The drivers' tasks and threads end with their sessions, however the
//! session ends (feature `test-hooks` counters). One test function: the
//! counters are process-wide.

use std::time::{Duration, Instant};

use zmux::__private::session::WindowIncrease;
use zmux::__private::test_hooks::resources;
use zmux::{Config, Listener, ListenerConfig, PipeAuth, PipeHint, PipeIo, Session};

/// A receiver config whose window growth goes through a predicate, with a
/// long auto-tuning RTT so that it wants to grow.
fn hooked() -> Config {
    let mut c = Config::default();
    c.hooks.allow_connection_window_increase = Some(WindowIncrease::new(|_| true));
    c.test_hooks().rtt = Some(Duration::from_millis(5));
    // A small window that a transfer outgrows, so that the first proposal
    // (which starts the hook task) comes early.
    c.windows.initial_connection_receive_window = 16 * 1024;
    c.windows.initial_stream_receive_window = 16 * 1024;
    c
}

fn settle(what: &str, want: usize, now: impl Fn() -> usize) {
    let start = Instant::now();
    while now() != want {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{what}: {} alive, want {want}",
            now()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn tasks_and_threads_end_with_their_sessions() {
    // The tokio driver: closed, dropped, and peer-ended sessions.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let base = resources().session_tasks;
    rt.block_on(async {
        for i in 0..20 {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                Session::start(PipeIo::new(b), zmux::Role::Server, Config::default()).await
            });
            let client = Session::start(PipeIo::new(a), zmux::Role::Client, Config::default())
                .await
                .unwrap();
            let server = server.await.unwrap().unwrap();
            let (mut send, _recv) = client.open_bi(None).await.unwrap();
            send.write_all(b"x").await.unwrap();
            match i % 3 {
                0 => drop(client.close(zmux::VarInt::ZERO, b"").await),
                1 => drop((client, send)),
                _ => server.abort(1u32.into(), b"bye"),
            }
        }
    });
    settle("session tasks", base, || resources().session_tasks);

    // Hook tasks (started by the first window proposal) and pipe
    // maintainers (stopped, dropped, or ended with their session).
    let hooks = resources().hooks;
    let maintainers = resources().maintainers;
    rt.block_on(async {
        for i in 0..4u32 {
            let (a, b) = tokio::io::duplex(1 << 20);
            let receiver = tokio::spawn(async move {
                Session::start(PipeIo::new(b), zmux::Role::Server, hooked()).await
            });
            let sender = Session::start(PipeIo::new(a), zmux::Role::Client, Config::default())
                .await
                .unwrap();
            let receiver = receiver.await.unwrap().unwrap();
            let (mut send, _r) = sender.open_bi(None).await.unwrap();
            tokio::spawn(async move {
                let chunk = vec![0u8; 256 * 1024];
                for _ in 0..128 {
                    if send.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
                let _ = send.finish();
            });
            let (s2, mut recv) = receiver.accept_bi().await.unwrap();
            let _ = recv.read_to_end(usize::MAX).await;
            assert!(resources().hooks > hooks, "a hook task runs");
            if i.is_multiple_of(2) {
                let _ = receiver.close(zmux::VarInt::ZERO, b"").await;
            } else {
                // The last handle gone closes the session.
                drop((receiver, recv, s2));
                sender.closing().await;
            }
        }
        let mut c = Config::default();
        c.multipath.steady_attachments = 4;
        c.multipath.pipe_auth = PipeAuth {
            psk: Some(zmux::JoinSecret::new(*b"leaks-test-psk--0123456789abcdef")),
            end_to_end: true,
            ..Default::default()
        };
        let listener = Listener::new(c.clone(), ListenerConfig::default())
            .expect("valid listener configuration");
        let carrier = {
            let listener = listener.clone();
            move || {
                let (a, b) = tokio::io::duplex(64 * 1024);
                let l = listener.clone();
                tokio::spawn(async move {
                    let _ = l
                        .handle_pipe(
                            PipeIo::new(b),
                            PipeHint::from_peer(([127, 0, 0, 1], 0).into()),
                        )
                        .await;
                });
                PipeIo::new(a)
            }
        };
        for i in 0..3 {
            let client = Session::start(carrier(), zmux::Role::Client, c.clone())
                .await
                .unwrap();
            let controller = zmux::control::SessionController::new(
                zmux::control::ControllerOptions::new(format!("leak-test-{i}"), Vec::new()),
            )
            .unwrap();
            let handle = controller
                .manage(&client, zmux::control::SessionTarget::default(), &[])
                .unwrap();
            let mut snapshots = handle.subscribe();
            snapshots.changed().await.unwrap();
            assert!(resources().maintainers > maintainers);
            match i {
                0 => controller.close(),
                1 => handle.release().unwrap(),
                _ => drop(client.close(zmux::VarInt::ZERO, b"").await),
            }
            handle.done().await;
            let _ = client.close(zmux::VarInt::ZERO, b"").await;
        }
        drop(listener);
    });
    settle("hook tasks", hooks, || resources().hooks);
    settle("maintainers", maintainers, || resources().maintainers);
    settle("session tasks", base, || resources().session_tasks);
    drop(rt);

    // The std driver: closed and dropped sessions; the reader and writer
    // threads all end (the timers run on one thread of the process, which
    // never ends and counts nowhere).
    let base = resources().threads;
    for i in 0..10u32 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (c, _) = l.accept().unwrap();
            zmux::blocking::Session::start(
                zmux::blocking::PipeIo::from_tcp(c),
                zmux::Role::Server,
                Config::default(),
            )
            .unwrap()
        });
        let c = std::net::TcpStream::connect(addr).unwrap();
        let client = zmux::blocking::Session::start(
            zmux::blocking::PipeIo::from_tcp(c),
            zmux::Role::Client,
            Config::default(),
        )
        .unwrap();
        let server = server.join().unwrap();
        // Reader and writer threads of both sessions (they count themselves
        // once running).
        let start = Instant::now();
        while resources().threads < base + 4 {
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(1));
        }
        if i.is_multiple_of(2) {
            let _ = client.close(zmux::VarInt::ZERO, b"");
            drop(server);
        } else {
            drop(client);
            server.closing().unwrap();
        }
    }
    settle("driver threads", base, || resources().threads);

    // The std driver's hook thread ends with its session.
    let base = resources().threads;
    let hooks = resources().hooks;
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let receiver = std::thread::spawn(move || {
        let (c, _) = l.accept().unwrap();
        zmux::blocking::Session::start(
            zmux::blocking::PipeIo::from_tcp(c),
            zmux::Role::Server,
            hooked(),
        )
        .unwrap()
    });
    let c = std::net::TcpStream::connect(addr).unwrap();
    let sender = zmux::blocking::Session::start(
        zmux::blocking::PipeIo::from_tcp(c),
        zmux::Role::Client,
        Config::default(),
    )
    .unwrap();
    let receiver = receiver.join().unwrap();
    let (mut send, _r) = sender.open_bi(None).unwrap();
    let w = std::thread::spawn(move || {
        let chunk = vec![0u8; 256 * 1024];
        for _ in 0..32 {
            send.write_all(&chunk).unwrap();
        }
        send.finish().unwrap();
    });
    let (_s, mut recv) = receiver.accept_bi().unwrap();
    recv.read_to_end(usize::MAX).unwrap();
    w.join().unwrap();
    assert!(resources().hooks > hooks, "a hook thread runs");
    let _ = sender.close(zmux::VarInt::ZERO, b"");
    receiver.closing().unwrap();
    drop((receiver, recv));
    settle("hook threads", hooks, || resources().hooks);
    settle("driver threads", base, || resources().threads);
}
