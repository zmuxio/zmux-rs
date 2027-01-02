//! The exchange carrier end to end: zmux sessions over it directly and
//! through a fault-injecting HTTP/1.0 proxy (each fault alone, then seeded
//! mixes), a wrong PSK, and every resource back at its baseline after
//! each.
//!
//! The resource counts are process-wide: the tests run one at a time.

#[path = "../../test-support/short_timers.rs"]
mod short_timers;

mod exchange_proxy;
mod support;

#[path = "../../test-support/resources.rs"]
mod resource_wait;
use resource_wait::wait_for_resources;

use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use exchange_proxy::{Faults, Proxy, Rng, Stats};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use zmux::__private::test_hooks::{Resources, resources};
use zmux::{Cap, Config, Listener, ListenerConfig, Session};
use zmux_http::{BodyEncoding, ExchangeOptions, ExchangeServer, Options};

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Runs the future on its own runtime, one test at a time.
fn run<F, Fut>(secs: u64, f: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    let _g = serial();
    support::run(4, secs, f);
}

/// Options with short timers, so that faults cost little time.
fn quick() -> ExchangeOptions {
    let mut o = ExchangeOptions::default().with_psk(*b"exchange test psk");
    o.hold = Duration::from_millis(400);
    o.idle_timeout = Duration::from_secs(2);
    // At least the deadline: a request the client repeats up to its
    // deadline is answered GONE rather than taken for a new carrier.
    o.gone_memory = Duration::from_secs(20);
    o.request_timeout = Duration::from_secs(2);
    o.deadline = Duration::from_secs(20);
    o.backoff.min = Duration::from_millis(5);
    o.backoff.max = Duration::from_millis(100);
    o.up_piece = Cap::Fixed(64 << 10);
    o.down_piece = Cap::Fixed(64 << 10);
    o
}

struct Server {
    addr: String,
    listener: Listener,
    exchange: ExchangeServer,
    serving: tokio::task::JoinHandle<()>,
    echo: tokio::task::JoinHandle<()>,
}

/// A listener served with the exchange server; every session it accepts
/// echoes its bidirectional streams.
async fn server(options: ExchangeOptions) -> Server {
    server_with(options, ListenerConfig::default()).await
}

async fn server_with(options: ExchangeOptions, limits: ListenerConfig) -> Server {
    server_with_config(options, limits, Config::default()).await
}

async fn server_with_config(
    options: ExchangeOptions,
    limits: ListenerConfig,
    config: Config,
) -> Server {
    let listener = Listener::new(config, limits).expect("valid listener configuration");
    let exchange = ExchangeServer::new(&listener, options).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap().to_string();
    let serving = tokio::spawn(
        zmux_http::Endpoint::new(
            listener.clone(),
            Options::default().with_exchange(exchange.clone()),
        )
        .unwrap()
        .serve(tcp),
    );
    let l = listener.clone();
    let echo = tokio::spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        while let Some(s) = l.accept().await {
            sessions.spawn(async move {
                let mut streams = tokio::task::JoinSet::new();
                while let Ok((mut send, mut recv)) = s.accept_bi().await {
                    streams.spawn(async move {
                        let mut buf = vec![0u8; 64 << 10];
                        while let Ok(Some(n)) = recv.read(&mut buf).await {
                            if send.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                        let _ = send.finish();
                    });
                }
                while streams.join_next().await.is_some() {}
            });
        }
        while sessions.join_next().await.is_some() {}
    });
    Server {
        addr,
        listener,
        exchange,
        serving,
        echo,
    }
}

/// Sends `len` bytes on a new stream and checks the echo by its hash.
async fn echo(session: &Session, len: usize, seed: u64) {
    let mut rng = Rng::new(seed);
    let data: Vec<u8> = (0..len).map(|_| rng.next().to_le_bytes()[0]).collect();
    let sent = Sha256::digest(&data);
    let (mut tx, mut rx) = session.open_bi(None).await.unwrap();
    let writer = tokio::spawn(async move {
        for c in data.chunks(100_000) {
            tx.write_all(c).await.unwrap();
        }
        tx.finish().unwrap();
        tx
    });
    let mut hash = Sha256::new();
    let mut got = 0;
    let mut buf = vec![0u8; 64 << 10];
    while let Some(n) = rx.read(&mut buf).await.unwrap() {
        hash.update(&buf[..n]);
        got += n;
    }
    drop(writer.await.unwrap());
    assert_eq!(got, len);
    assert_eq!(hash.finalize(), sent, "the echo differs");
}

/// What must come back to its baseline.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    res: Resources,
    tasks: usize,
}

fn snapshot() -> Snapshot {
    Snapshot {
        res: resources(),
        tasks: tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks(),
    }
}

/// Closes the listener and waits for its tasks.
async fn shut_down(srv: Server) {
    let Server {
        listener,
        serving,
        echo,
        ..
    } = srv;
    listener.close();
    serving.await.unwrap();
    echo.await.unwrap();
}

/// Closes both ends and waits until every resource is back at `base`.
/// `ready` is the snapshot with the server and `proxies` up and no client
/// yet: the client's exchange requests go on until each has its result
/// (an answer, or GONE once the server ended the carrier), so the path
/// stays up until the client is gone; torn down earlier, its last request
/// would be repeated until the client's deadline.
async fn finish(
    client: Session,
    srv: Server,
    proxies: Vec<Proxy>,
    base: Snapshot,
    ready: Snapshot,
) {
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    let _ = tokio::time::timeout(Duration::from_secs(15), client.closing()).await;
    drop(client);
    wait_for_resources(
        "carriers remained",
        || srv.exchange.carriers(),
        |count| *count == 0,
    )
    .await;
    wait_for_resources(
        &format!("client tasks remained above {ready:?}"),
        snapshot,
        |state| *state == ready,
    )
    .await;
    drop(proxies);
    shut_down(srv).await;
    wait_for_resources(
        &format!("resources remained above {base:?}"),
        snapshot,
        |state| *state == base,
    )
    .await;
}

/// A session over the carrier, with binary and base64 bodies:
/// a few MiB each way, several streams at once.
#[test]
fn sessions_over_the_carrier() {
    run(60, || async {
        for options in [
            ExchangeOptions::default().with_psk(*b"another secret"),
            ExchangeOptions::default()
                .with_psk(*b"a shared secret")
                .with_encoding(BodyEncoding::Base64)
                .with_path("/x/{instance}/y")
                .with_query("r"),
        ] {
            let base = snapshot();
            let mut server_options = options.clone();
            server_options.idle_timeout = Duration::from_secs(2);
            server_options.hold = Duration::from_millis(500);
            let mut config = Config::default();
            config.runtime.clock_domain = short_timers::domain();
            let srv = server_with_config(server_options, ListenerConfig::default(), config).await;
            let ready = snapshot();
            let client = async {
                let pipe = zmux_http::dial_exchange(&srv.addr, &options)
                    .map_err(|e| zmux::ConnectError::Io(std::sync::Arc::new(e)))?;
                Session::start(pipe, zmux::Role::Client, Config::default()).await
            }
            .await
            .unwrap();
            let streams: Vec<_> = (0..3)
                .map(|i| {
                    let c = client.clone();
                    tokio::spawn(async move { echo(&c, 3 << 20, i).await })
                })
                .collect();
            for s in streams {
                s.await.unwrap();
            }
            assert_eq!(srv.exchange.carriers(), 1);
            finish(client, srv, Vec::new(), base, ready).await;
        }
    });
}

/// UP and DOWN requests through different fronts, to different paths, of
/// the same server.
#[test]
fn split_up_and_down_targets() {
    run(60, || async {
        let base = snapshot();
        let o = quick()
            .with_path("/up/{instance}/{nonce}")
            .with_down_path("/down/{instance}");
        let srv = server(o.clone()).await;
        let up = Proxy::start(&srv.addr, Faults::default(), 1).await;
        let down = Proxy::start(&srv.addr, Faults::default(), 2).await;
        let ready = snapshot();
        let pipe = zmux_http::dial_exchange_split(
            zmux_http::ExchangeEndpoint::tcp(&up.addr),
            zmux_http::ExchangeEndpoint::tcp(&down.addr),
            &o,
        )
        .unwrap();
        let client = Session::start(pipe, zmux::Role::Client, Config::default())
            .await
            .unwrap();
        echo(&client, 2 << 20, 7).await;
        let (u, d) = (up.stats.clone(), down.stats.clone());
        assert!(Stats::get(&u.requests) > 0 && Stats::get(&d.requests) > 0);
        finish(client, srv, vec![up, down], base, ready).await;
    });
}

/// The hold of the DOWN requests where the proxy cuts them, and the time it
/// cuts them at.
/// One session through the proxy with `faults`; returns the proxy's counts.
async fn through_proxy(faults: Faults, cut: bool, seed: u64, len: usize) -> std::sync::Arc<Stats> {
    let base = snapshot();
    let o = quick().with_down_path(exchange_proxy::DOWN_PATH);
    let srv = server(o.clone()).await;
    let proxy = Proxy::start(&srv.addr, faults, seed).await;
    let ready = snapshot();
    let client = async {
        let pipe = zmux_http::dial_exchange(&proxy.addr, &o)
            .map_err(|e| zmux::ConnectError::Io(std::sync::Arc::new(e)))?;
        Session::start(pipe, zmux::Role::Client, Config::default()).await
    }
    .await
    .unwrap();
    echo(&client, len, seed).await;
    if cut {
        proxy.stats.cut_next_downlink().await;
    } else {
        proxy.stats.downlink_progress().await;
    }
    echo(&client, len / 4, seed + 1).await;
    let stats = proxy.stats.clone();
    finish(client, srv, vec![proxy], base, ready).await;
    stats
}

#[test]
fn an_overflowing_handshake_deadline_allows_an_http1_exchange() {
    run(10, || async {
        let mut limits = ListenerConfig::default();
        limits.limits.handshake_timeout = None;
        let options = quick();
        let srv = server_with(options.clone(), limits).await;
        let client = async {
            let pipe = zmux_http::dial_exchange(&srv.addr, &options)
                .map_err(|e| zmux::ConnectError::Io(std::sync::Arc::new(e)))?;
            Session::start(pipe, zmux::Role::Client, Config::default()).await
        }
        .await
        .unwrap();
        echo(&client, 1024, 7).await;
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
        srv.listener.close();
    });
}

/// A held DOWN request on a connection of its own (a proxy that opens one
/// per request) outlives the listener's handshake timeout: the setup
/// deadline bounds connections without a request in progress only, so an
/// idle session's held requests are answered, not cut.
#[test]
fn held_requests_outlive_the_setup_deadline() {
    run(60, || async {
        let mut o = quick();
        o.hold = Duration::from_millis(1500);
        o.idle_timeout = Duration::from_secs(5);
        o = o.with_down_path(exchange_proxy::DOWN_PATH);
        let mut limits = ListenerConfig::default();
        limits.limits.handshake_timeout = Some(Duration::from_millis(300));
        let srv = server_with(o.clone(), limits).await;
        let proxy = Proxy::start(&srv.addr, Faults::default(), 7).await;
        let client = async {
            let pipe = zmux_http::dial_exchange(&proxy.addr, &o)
                .map_err(|e| zmux::ConnectError::Io(std::sync::Arc::new(e)))?;
            Session::start(pipe, zmux::Role::Client, Config::default()).await
        }
        .await
        .unwrap();
        echo(&client, 10_000, 7).await;
        // Wait for DOWN responses after the first exchange. Some requests have no
        // data to deliver and must survive the per-connection setup deadline.
        for _ in 0..=o.down_requests {
            proxy.stats.downlink_progress().await;
        }
        echo(&client, 10_000, 8).await;
        assert_eq!(
            srv.listener.stats().setup_failures,
            0,
            "held requests were cut"
        );
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
    });
}

/// The count of a fault in the proxy's counts.
type Applied = fn(&Stats) -> u64;

/// Each fault alone, with a check that it happened.
#[test]
fn each_fault_alone() {
    run(120, || async {
        let p = 0.15;
        let cases: [(&str, Faults, Applied); 7] = [
            (
                "drop request",
                Faults {
                    drop_request: p,
                    ..Faults::default()
                },
                |s| Stats::get(&s.dropped_requests),
            ),
            (
                "drop response",
                Faults {
                    drop_response: p,
                    ..Faults::default()
                },
                |s| Stats::get(&s.dropped_responses),
            ),
            (
                "5xx",
                Faults {
                    error: p,
                    ..Faults::default()
                },
                |s| Stats::get(&s.errors),
            ),
            (
                "duplicate",
                Faults {
                    duplicate: p,
                    ..Faults::default()
                },
                |s| Stats::get(&s.duplicates),
            ),
            (
                "replay",
                Faults {
                    replay: p,
                    ..Faults::default()
                },
                |s| Stats::get(&s.replays),
            ),
            (
                "reorder",
                Faults {
                    reorder: true,
                    ..Faults::default()
                },
                |s| Stats::get(&s.reordered),
            ),
            // Cut one DOWN after it was written to the origin.
            ("cut", Faults::default(), |s| Stats::get(&s.cuts)),
        ];
        for (i, (name, faults, applied)) in cases.into_iter().enumerate() {
            let stats = through_proxy(faults, name == "cut", 100 + i as u64, 2 << 20).await;
            assert!(
                applied(&stats) > 0,
                "{name}: the fault never happened: {stats:?}"
            );
        }
    });
}

/// Every fault at once, seeded; `ZMUX_EXCHANGE_SEEDS` sets the number of
/// seeds (default 3).
#[test]
fn seeded_fault_mix() {
    let seeds: u64 = std::env::var("ZMUX_EXCHANGE_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    run(60 * seeds, move || async move {
        for seed in 0..seeds {
            let faults = Faults {
                drop_request: 0.05,
                drop_response: 0.05,
                error: 0.05,
                duplicate: 0.05,
                replay: 0.05,
                reorder: true,
            };
            let stats = through_proxy(faults, true, 1000 + seed, 1 << 20).await;
            assert!(Stats::get(&stats.requests) > 0, "seed {seed}");
        }
    });
}

/// A carrier without a PSK is refused at both ends.
#[test]
fn a_carrier_without_a_psk_is_refused() {
    let _g = serial();
    let listener = Listener::new(Config::default(), ListenerConfig::default())
        .expect("valid listener configuration");
    let e = zmux_http::ExchangeEndpoint::tcp("127.0.0.1:1");
    let o = ExchangeOptions::default();
    let kind = |r: std::io::Result<()>| r.unwrap_err().kind();
    assert_eq!(
        kind(ExchangeServer::new(&listener, o.clone()).map(drop)),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(
        kind(zmux_http::dial_exchange_split(e.clone(), e, &o).map(drop)),
        std::io::ErrorKind::InvalidInput
    );
}

/// Both ends that ask for it run a carrier without a PSK, here with a fixed
/// instance and the path as it is.
#[test]
fn a_carrier_without_a_psk_runs_when_both_ends_allow_it() {
    run(30, || async {
        let options = quick()
            .with_psk(Vec::new())
            .with_allow_insecure(true)
            .with_instance("node-1")
            .with_cache_bust(false);
        let srv = server(options.clone()).await;
        let pipe = zmux_http::dial_exchange(&srv.addr, &options).unwrap();
        let client = Session::start(pipe, zmux::Role::Client, Config::default())
            .await
            .unwrap();
        echo(&client, 64 << 10, 1).await;
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
        shut_down(srv).await;
    });
}

/// A client with another PSK gets no result: its requests go to the
/// fallback (404 without one) and the carrier fails at the deadline, with nothing left behind
/// on either side.
#[test]
fn wrong_psk_fails_the_carrier() {
    run(30, || async {
        let base = snapshot();
        let srv = server(quick().with_psk(*b"right")).await;
        let mut o = quick().with_psk(*b"wrong");
        o.deadline = Duration::from_millis(500);
        let r = async {
            let pipe = zmux_http::dial_exchange(&srv.addr, &o)
                .map_err(|e| zmux::ConnectError::Io(std::sync::Arc::new(e)))?;
            Session::start(pipe, zmux::Role::Client, Config::default()).await
        }
        .await;
        assert!(r.is_err(), "connected with a wrong PSK");
        assert_eq!(srv.exchange.carriers(), 0);
        shut_down(srv).await;
        wait_for_resources(
            &format!("resources remained above {base:?}"),
            snapshot,
            |state| *state == base,
        )
        .await;
    });
}

/// A graceful close of a client whose server is gone ends its carrier at
/// once: with both halves closed by zmux, the first attempt of the last UP
/// piece (with its FIN) that has no result ends the carrier, not the
/// deadline (here far away).
#[test]
fn a_close_without_a_server_ends_the_carrier() {
    run(60, || async {
        // The server runs on a runtime of its own, which ends with it.
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let srv = server_rt.spawn(server(quick())).await.unwrap();
        let base = snapshot();
        let mut o = quick();
        o.deadline = Duration::from_secs(300);
        o.request_timeout = Duration::from_secs(300);
        let client = async {
            let pipe = zmux_http::dial_exchange(&srv.addr, &o)
                .map_err(|e| zmux::ConnectError::Io(std::sync::Arc::new(e)))?;
            Session::start(pipe, zmux::Role::Client, Config::default()).await
        }
        .await
        .unwrap();
        echo(&client, 10_000, 1).await;
        drop(srv);
        tokio::task::spawn_blocking(move || drop(server_rt))
            .await
            .unwrap();
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
        let _ = tokio::time::timeout(Duration::from_secs(15), client.closing()).await;
        drop(client);
        // The server's runtime was joined. Check the remaining client tasks.
        wait_for_resources("the carrier outlived its session", snapshot, |state| {
            state.tasks == base.tasks && state.res.pipes == 0 && state.res.sessions == 0
        })
        .await;
    });
}

/// An UP piece over the server's limit is not authenticated: the carrier
/// fails at the client's deadline.
#[test]
fn oversized_piece_fails_at_the_deadline() {
    run(30, || async {
        let base = snapshot();
        let mut so = quick();
        so.max_up_piece = Cap::Fixed(16 << 10);
        let srv = server(so).await;
        let ready = snapshot();
        let mut o = quick();
        o.up_piece = Cap::Fixed(1 << 20);
        o.deadline = Duration::from_secs(1);
        let client = async {
            let pipe = zmux_http::dial_exchange(&srv.addr, &o)
                .map_err(|e| zmux::ConnectError::Io(std::sync::Arc::new(e)))?;
            Session::start(pipe, zmux::Role::Client, Config::default()).await
        }
        .await
        .unwrap();
        let (mut send, recv) = client.open_bi(None).await.unwrap();
        let _ = send.write_all(&vec![7u8; 1 << 20]).await;
        let e = tokio::time::timeout(Duration::from_secs(30), client.closing())
            .await
            .expect("the session ends with its only carrier");
        assert!(
            matches!(
                e,
                zmux::SessionError::PipesLost {
                    last: Some(zmux::PipeFailure::Carrier(ref e)),
                } if e.kind() == std::io::ErrorKind::ConnectionReset
            ),
            "{e:?}"
        );
        drop((send, recv));
        finish(client, srv, Vec::new(), base, ready).await;
    });
}

/// The serve loop hands every request it does not take to the fallback,
/// with the body bytes it read replayed: other paths, other methods and
/// exchange requests that are not authenticated alike.
#[test]
fn fallback_gets_requests_with_their_bodies() {
    use http_body::Body as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    run(30, || async {
        let listener = Listener::new(Config::default(), ListenerConfig::default())
            .expect("valid listener configuration");
        let exchange = ExchangeServer::new(&listener, quick()).unwrap();
        let fallback = zmux_http::Fallback::new(|req: zmux_http::FallbackRequest, _| async move {
            let line = format!("{} {} ", req.method(), req.uri().path());
            let mut body = req.into_body();
            let mut got = line.into_bytes();
            while let Some(Ok(f)) =
                std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await
            {
                if let Ok(d) = f.into_data() {
                    got.extend_from_slice(&d);
                }
            }
            http::Response::new(zmux_http::PipeBody::full(got))
        });
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let serving = tokio::spawn(
            zmux_http::Endpoint::new(
                listener.clone(),
                Options::default()
                    .with_exchange(exchange)
                    .with_fallback(fallback),
            )
            .unwrap()
            .serve(tcp),
        );
        for (req, want) in [
            (
                "POST /zmux/exchange?n=1 HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                "POST /zmux/exchange hello",
            ),
            (
                "GET /zmux/exchange HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
                "GET /zmux/exchange ",
            ),
            (
                "PUT /other HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
                "PUT /other abc",
            ),
        ] {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
            assert!(resp.ends_with(want), "{resp}");
        }
        listener.close();
        let _ = serving.await;
    });
}

/// An exchange request forwarded from TLS early data is answered 425 and
/// counted once as a setup failure, its connection not again.
#[test]
fn early_data_is_too_early_and_a_setup_failure() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    run(30, || async {
        let srv = server(quick()).await;
        let mut c = tokio::net::TcpStream::connect(&srv.addr).await.unwrap();
        c.write_all(
            b"POST /zmux/exchange HTTP/1.1\r\nHost: x\r\nEarly-Data: 1\r\n\
              Content-Length: 5\r\nConnection: close\r\n\r\nhello",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 425"), "{resp}");
        assert_eq!(srv.listener.stats().setup_failures, 1);
        shut_down(srv).await;
    });
}

/// A body that never ends fails at its watchdog, not later.
#[test]
#[should_panic(expected = "did not finish in time")]
fn a_stalled_body_fails_at_its_watchdog() {
    support::run(1, 1, std::future::pending::<()>);
}

/// A pipe built on an exchange carrier bounds its own queue and still
/// reports the backlog for path selection.
#[test]
fn an_exchange_pipe_reports_its_backlog() {
    run(60, || async {
        let base = snapshot();
        let options = quick();
        let srv = server(options.clone()).await;
        let ready = snapshot();
        let client = async {
            let pipe = zmux_http::dial_exchange(&srv.addr, &options)
                .map_err(|e| zmux::ConnectError::Io(std::sync::Arc::new(e)))?;
            Session::start(pipe, zmux::Role::Client, Config::default()).await
        }
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while !client
                .pipes()
                .iter()
                .any(|p| p.stats().send.unwrap().bytes_queued.at().is_some())
            {
                echo(&client, 4096, 7).await;
            }
        })
        .await
        .expect("the pipe reports a count");
        finish(client, srv, Vec::new(), base, ready).await;
    });
}
