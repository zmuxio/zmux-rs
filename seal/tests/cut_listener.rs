//! A partial Hello cannot trigger output, so the sink and blocked-write
//! partitions have the same observable state until the first deadline.
#[path = "../../tests/common/clock.rs"]
mod clock;
#[path = "../../tests/common/mod.rs"]
mod common;
#[path = "common/handshake.rs"]
mod handshake;

use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, duplex};
use zmux::{
    ClockDomain, Config, HandleError, Listener, ListenerConfig, MemoryBudget, MonotonicClock,
    PipeHint, PipeIo,
};
use zmux_seal::{ServerConfig, ServerOptions, StaticKey};

const LIMIT: Duration = Duration::from_secs(2);
fn listener(config: Config, budget: MemoryBudget) -> Listener {
    let server = ServerConfig::new(
        Arc::new(handshake::TestGate {
            commits: Arc::default(),
            psk: handshake::keys().psk.to_vec(),
            refusal: None,
        }),
        StaticKey::from_scalar(handshake::NODE),
        ServerOptions {
            accepted_profiles: vec![1],
            ..Default::default()
        },
    )
    .unwrap();
    let mut options = ListenerConfig::default();
    options.limits.max_pending = Some(1);
    options.limits.max_pending_per_source = 2;
    options.limits.first_record_timeout = LIMIT;
    options.limits.pending_join_timeout = LIMIT;
    options.limits.handshake_timeout = Some(LIMIT);
    options.inbound_transform = Some(server.transform());
    options.memory_budget = Some(budget);
    Listener::new(config, options).unwrap()
}

fn hello(data: &str, name: &str) -> Vec<u8> {
    let values: serde_json::Value = serde_json::from_str(data).unwrap();
    let entry = values
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap();
    let hex = entry["hello_stream"]
        .as_str()
        .or_else(|| entry["messages"][0]["wire_stream"].as_str())
        .unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn interrupted_hello() {
    common::paused(async {
        let base = common::snapshot();
        let budget = MemoryBudget::new(None);
        let (clock, domain) = clock::ManualClock::domain(Duration::ZERO);
        let mut config = Config::default();
        config.runtime.clock_domain = domain;
        let server = listener(config, budget.clone());
        let establish = hello(
            include_str!("../../testdata/spec/secure-carrier/vectors/handshake.json"),
            "profile1-sealed-empty",
        );
        let join = hello(
            include_str!("../../testdata/spec/secure-carrier/vectors/join.json"),
            "suite1-group1-sealed-i-phase0",
        );
        for (name, bytes) in [("Establish", establish), ("Join", join)] {
            for mode in ["eof", "reset", "silent"] {
                for n in 0..bytes.len() {
                    let what = format!("Rust {name} inbound step=1 {mode} byte={n}");
                    let (mut peer, local) = duplex(bytes.len());
                    peer.write_all(&bytes[..n]).await.unwrap();
                    let mut timers = clock.registrations();
                    let (pipe, ctl) = common::Carrier::new(local);
                    let task = tokio::spawn(
                        server
                            .clone()
                            .handle_pipe(PipeIo::new(pipe), PipeHint::default()),
                    );
                    assert_eq!(timers.recv().await.unwrap(), clock.now() + LIMIT, "{what}");
                    let tick = Duration::from_nanos(1);
                    clock.advance(LIMIT.checked_sub(tick).unwrap());
                    tokio::task::yield_now().await;
                    assert!(!task.is_finished(), "{what}");
                    match mode {
                        "eof" => drop(peer),
                        "reset" => ctl.fail(),
                        _ => clock.advance(tick),
                    }
                    tokio::task::yield_now().await;
                    // A carrier already passed through by the transform can
                    // still have a pending close handoff after expiry.
                    if mode == "silent" {
                        let handoff = Duration::from_secs(1);
                        while let Ok(at) = timers.try_recv() {
                            if at > clock.now() {
                                assert_eq!(at, clock.now() + handoff, "{what}");
                                clock.advance(handoff.checked_sub(tick).unwrap());
                                tokio::task::yield_now().await;
                                assert!(!task.is_finished(), "{what}");
                                clock.advance(tick);
                            }
                        }
                    }
                    let result = common::watchdog(5, &what, task).await.unwrap();
                    assert!(result.is_err(), "{what}");
                    assert_eq!(
                        result == Err(HandleError::TimedOut),
                        mode == "silent",
                        "{what} {result:?}"
                    );
                    assert_eq!(budget.used(), 0, "{what}");
                }
            }
        }
        assert_eq!(server.stats().refused, 0);
        server.close();
        drop(server);
        common::settle(base, 1, "Rust sealed listener").await;
    });
}

#[test]
fn lost_finish() {
    common::paused(async {
        let server = listener(Config::default(), MemoryBudget::new(None));
        let (pipe, relay, task) = handshake::relayed_handler(&server);
        let _client = handshake::bounded(zmux_seal::establish(pipe, &handshake::client(1)))
            .await
            .unwrap();
        handshake::bounded(relay.finish.notified()).await;
        assert_eq!(
            handshake::bounded(task).await.unwrap(),
            Err(HandleError::TimedOut),
            "Rust Establish inbound step=3 silent"
        );
        assert_eq!(server.stats().sessions, 0);
        relay.release();
        server.close();
    });
}

use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use zmux::__private::seal::RecordMode;
use zmux::{PipeError, PipeFailure, PipeOptions, Role, Session, VarInt};

#[derive(Debug, Clone, Copy)]
struct Cut {
    join: bool,
    step: usize,
    receiver: bool,
    mode: &'static str,
    position: usize,
}
impl Cut {
    fn prefix(self, b: &[u8]) -> (usize, usize) {
        // Profile 1 has a 16-byte handle. Suite 1 has a 32-byte nonce.
        // Reply and Finish in Establish, and Confirm, have just the length.
        let head = 2 + match (self.join, self.step) {
            (false, 0) => 2 + 16,
            (true, 0) => 4 + usize::from(b[3]) + 32,
            (true, 1) => 1 + 32,
            _ => 0,
        };
        let n = match self.position {
            0 | 1 => b.len() - self.position,
            pos => pos - 2,
        };
        (n, head)
    }
    fn silent(self) -> bool {
        matches!(self.mode, "sink" | "block" | "one-way")
    }
}
#[derive(Default)]
struct Delivery {
    hit: Option<(usize, usize, usize)>,
    pending: [usize; 2],
}
struct FlightIo {
    io: DuplexStream,
    next: usize,
    cut: Cut,
    link: Arc<Mutex<Delivery>>,
}
impl FlightIo {
    fn lost(&self, from: usize) -> bool {
        from == self.cut.step % 2 || !matches!(self.cut.mode, "half" | "one-way")
    }
}
impl AsyncWrite for FlightIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        let cut = self.cut;
        let from = self.next % 2;
        let target = self.next == cut.step;
        let link = self.link.clone();
        let mut delivery = link.lock().unwrap();
        let n = if target {
            let (n, head) = cut.prefix(b);
            delivery.hit = Some((n, b.len(), head));
            n
        } else if delivery.hit.is_some() && self.lost(from) {
            0
        } else {
            b.len()
        };
        // At the receive boundary the entire write enters the buffer.
        // At the send boundary only the accepted prefix enters it.
        let sent = if target && cut.receiver { b.len() } else { n };
        if sent > 0 {
            let m = std::task::ready!(Pin::new(&mut self.io).poll_write(cx, &b[..sent]))?;
            assert_eq!(m, sent);
            delivery.pending[from] += n;
        } else if target {
            // Wake the reader even when no prefix was forwarded.
            let _ = std::task::ready!(Pin::new(&mut self.io).poll_write(cx, &[0]))?;
        }
        self.next += 2;
        if delivery.hit.is_none() || !self.lost(from) {
            return Poll::Ready(Ok(b.len()));
        }
        match cut.mode {
            "block" => Poll::Pending,
            "sink" | "one-way" => Poll::Ready(Ok(b.len())),
            _ if target && (cut.receiver || n > 0) => Poll::Ready(Ok(sent)),
            _ => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
impl AsyncRead for FlightIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let from = 1 - self.next % 2;
        let link = self.link.clone();
        let mut delivery = link.lock().unwrap();
        if delivery.hit.is_some() && self.lost(from) && delivery.pending[from] == 0 {
            return match self.cut.mode {
                "reset" => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                "half" | "eof" => Poll::Ready(Ok(())),
                _ => Poll::Pending,
            };
        }
        let cap = buf.remaining().min(delivery.pending[from].max(1));
        let mut piece = ReadBuf::new(buf.initialize_unfilled_to(cap));
        std::task::ready!(Pin::new(&mut self.io).poll_read(cx, &mut piece))?;
        let n = piece.filled().len();
        delivery.pending[from] -= n;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

async fn flight(cut: Cut, what: &str) -> usize {
    let (clock, domain) = clock::ManualClock::domain(Duration::ZERO);
    let mut cfg = Config::default();
    cfg.runtime.clock_domain = domain;
    cfg.multipath.steady_attachments = 2;
    cfg.timeouts.join_timeout = LIMIT;
    let budget = MemoryBudget::new(None);
    let listener = listener(cfg.clone(), budget.clone());
    let pair = if cut.join {
        let (left, right) = duplex(1 << 16);
        let h = tokio::spawn(
            listener
                .clone()
                .handle_pipe(PipeIo::new(right), PipeHint::default()),
        );
        let (p, _) = zmux_seal::establish(PipeIo::new(left), &handshake::client(1))
            .await
            .unwrap();
        let client = Session::start(p, Role::Client, cfg).await.unwrap();
        let server = listener.accept().await.unwrap();
        client.established().await.unwrap();
        h.await.unwrap().unwrap();
        Some((client, server))
    } else {
        None
    };
    let (left, right) = duplex(1 << 16);
    let link = Arc::new(Mutex::new(Delivery::default()));
    let wrap = |io, next| {
        PipeIo::new(FlightIo {
            io,
            next,
            cut,
            link: link.clone(),
        })
    };
    let handled = tokio::spawn(
        listener
            .clone()
            .handle_pipe(wrap(right, 1), PipeHint::default()),
    );
    let left = wrap(left, 0);
    let source = pair.as_ref().map(|p| p.0.clone());
    let timer = clock.clone();
    let client = tokio::spawn(async move {
        if let Some(s) = source {
            let pipe = s
                .test_begin_join(
                    left,
                    &PipeOptions::new().with_record_mode(RecordMode::Sealed),
                )
                .unwrap();
            pipe.wait_attached()
                .await
                .map(|()| None)
                .map_err(|e| match e {
                    PipeError::Failed(PipeFailure::JoinTimedOut) => io::ErrorKind::TimedOut,
                    PipeError::Failed(PipeFailure::Carrier(e)) => e.kind(),
                    PipeError::Failed(PipeFailure::JoinFailed) => io::ErrorKind::UnexpectedEof,
                    other => panic!("unexpected Join failure {cut:?}: {other:?}"),
                })
        } else {
            let mut config = handshake::client(1);
            config.reply_timeout = None;
            let due = timer.now() + LIMIT;
            tokio::select! {
                result=zmux_seal::establish(left,&config)=>result.map(|p|Some(p.0)).map_err(|e|e.kind()),
                ()=timer.sleep_until(due)=>Err(io::ErrorKind::TimedOut),
            }
        }
    });
    // On the paused single-thread runtime this runs after all ready I/O.
    let settle = || tokio::time::sleep(Duration::from_millis(1));
    settle().await;
    let (n, len, head) = link.lock().unwrap().hit.expect(what);
    let tick = Duration::from_nanos(1);
    clock.advance(LIMIT.checked_sub(tick).unwrap());
    settle().await;
    if cut.silent() && n < len {
        assert!(!handled.is_finished(), "{what} byte={n}");
        if cut.step < 2 {
            assert!(!client.is_finished(), "{what} byte={n}");
        }
    }
    clock.advance(tick);
    settle().await;
    assert!(client.is_finished(), "{what} byte={n} client");
    let ce = client.await.unwrap();
    if n < len && cut.step < 2 {
        let Err(e) = &ce else { panic!("{what}") };
        if cut.silent() {
            assert!(
                *e == io::ErrorKind::TimedOut
                    || (cut.mode == "one-way" && *e == io::ErrorKind::UnexpectedEof),
                "{what} byte={n} {e}"
            );
        } else {
            assert!(
                matches!(
                    e,
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::TimedOut
                ),
                "{what} byte={n} {e:?}"
            );
        }
    }
    // Listener release can include the independent carrier shutdown.
    if !handled.is_finished() {
        clock.advance(Duration::from_secs(1));
        settle().await;
    }
    let se = handled.await.unwrap();
    if n < len && cut.silent() {
        // At the same tick, cancellation can reach the listener over
        // the live reverse half before its own deadline is dispatched.
        assert!(
            se == Err(HandleError::TimedOut)
                || (cut.mode == "one-way" && se == Err(HandleError::Rejected)),
            "{what} byte={n} {se:?}"
        );
    }
    if se.is_ok() {
        assert!(cut.join && n == len && cut.step > 0, "{what} byte={n}");
    }
    drop(ce);
    if let Some((left, right)) = pair {
        for s in [&left, &right] {
            assert!(s.close_reason().is_none(), "{what}");
            s.abort(VarInt::ZERO, b"");
        }
        settle().await;
        for _ in 0..3 {
            clock.advance(LIMIT);
            settle().await;
        }
        left.closed().await;
        right.closed().await;
    }
    listener.close();
    drop(listener);
    settle().await;
    assert_eq!(budget.used(), 0, "{what} byte={n}");
    head + 4
}

#[test]
fn sealed_driver() {
    common::paused(async {
        let mut cases = 0;
        for join in [false, true] {
            for step in 0..3 {
                for receiver in [false, true] {
                    for mode in ["eof", "reset", "half", "sink", "block", "one-way"] {
                        for position in 0.. {
                            let c = Cut {
                                join,
                                step,
                                receiver,
                                mode,
                                position,
                            };
                            let what = format!(
                                "Rust sealed pipe={} from={} {c:?}",
                                u8::from(join),
                                step % 2
                            );
                            let base = common::snapshot();
                            let count =
                                common::watchdog(5, &what, Box::pin(flight(c, &what))).await;
                            common::settle(base, 1, &what).await;
                            cases += 1;
                            if position + 1 == count {
                                break;
                            }
                        }
                    }
                }
            }
        }
        eprintln!("Rust sealed cuts={cases}");
    });
}
