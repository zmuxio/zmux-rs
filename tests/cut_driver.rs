//! Driver resources and pending calls across a partition or lost listener input.
#![cfg(feature = "tokio")]

#[path = "common/clock.rs"]
mod clock;
mod common;

use std::time::Duration;
use zmux::{
    ClockDomain, Config, DeadTimeout, HandleError, Listener, ListenerConfig, MonotonicClock,
    PipeHint, PipeIo, SessionError, VarInt,
};

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Event {
    pipe: usize,
    from: usize,
    read: bool,
}
#[derive(Default)]
struct Tape {
    active: bool,
    stop: Option<usize>,
    events: Vec<Event>,
}
impl Tape {
    fn stopped(&self) -> bool {
        self.active && self.stop == Some(self.events.len())
    }
}
type Trace = Arc<Mutex<Tape>>;
struct Link {
    io: common::Carrier,
    control: Arc<common::Ctl>,
    pipe: usize,
    side: usize,
    trace: Trace,
}

impl Link {
    fn pair(pipe: usize, trace: &Trace) -> [(PipeIo, Arc<common::Ctl>); 2] {
        let (left, right) = tokio::io::duplex(65536);
        let wrap = |stream, side| {
            let (io, control) = common::Carrier::new(stream);
            let link = Self {
                io,
                control: control.clone(),
                pipe,
                side,
                trace: trace.clone(),
            };
            (PipeIo::new(link), control)
        };
        [wrap(left, 0), wrap(right, 1)]
    }
    fn blocked(&self, cx: &Context<'_>) -> bool {
        if !self.trace.lock().unwrap().stopped() {
            return false;
        }
        self.control.park(cx.waker());
        true
    }
    fn record(&self, read: bool) {
        let mut t = self.trace.lock().unwrap();
        if t.active {
            t.events.push(Event {
                pipe: self.pipe,
                from: if read { 1 - self.side } else { self.side },
                read,
            });
        }
    }
}
impl AsyncRead for Link {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.blocked(cx) {
            return Poll::Pending;
        }
        let n = buf.filled().len();
        std::task::ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        if buf.filled().len() > n {
            self.record(true);
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Link {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.blocked(cx) {
            return Poll::Pending;
        }
        let n = std::task::ready!(Pin::new(&mut self.io).poll_write(cx, b))?;
        if n > 0 {
            self.record(false);
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

fn no_timers() -> Config {
    let mut cfg = common::small_windows(Config::default());
    cfg.timeouts.max_idle_timeout = None;
    cfg.timeouts.handshake_timeout = None;
    cfg.scheduling.liveness.keep_alive_period = None;
    cfg.scheduling.liveness.dead_timeout = DeadTimeout::Off;
    cfg.max_incoming_streams = 1;
    cfg.max_incoming_uni_streams = zmux::UniCredit::Limit(1);
    cfg.enable_datagrams = true;
    cfg.datagram.send_queue = 1;
    cfg.datagram.queue_delay = None;
    cfg
}

fn multipath_config(script: &str) -> Config {
    let mut cfg = no_timers();
    cfg.multipath.steady_attachments = 4;
    cfg.multipath.pipe_auth = zmux::PipeAuth {
        psk: Some(zmux::JoinSecret::new([7; 32])),
        end_to_end: true,
        ..Default::default()
    };
    cfg.multipath.resume_timeout = (script == "resume").then_some(Duration::from_secs(3));
    cfg.timeouts.join_timeout = Duration::from_secs(2);
    cfg.timeouts.handshake_timeout = Config::default().timeouts.handshake_timeout;
    cfg
}

async fn waiting_calls(script: &str, at: usize, reset: bool, trace: Trace) {
    let mut listener = None;
    let (client, server, mut controls) = if script == "disabled" {
        let cfg = no_timers();
        common::pair(false, cfg.clone(), cfg).await
    } else {
        let cfg = multipath_config(script);
        let l = Listener::new(cfg.clone(), ListenerConfig::default()).unwrap();
        let [(a, ca), (b, cb)] = Link::pair(0, &trace);
        tokio::spawn(l.clone().handle_pipe(b, PipeHint::default()));
        let client = zmux::Session::start(a, zmux::Role::Client, cfg)
            .await
            .unwrap();
        let server = l.accept().await.unwrap();
        listener = Some(l);
        (client, server, vec![ca, cb])
    };
    let (mut send, mut recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"live").await.unwrap();
    let (mut reply, mut incoming) = server.accept_bi().await.unwrap();
    incoming.read_exact(&mut [0; 4]).await.unwrap();
    let mut uni = client.open_uni(None).await.unwrap();
    uni.write_all(b"x").await.unwrap();
    let mut uni_input = server.accept_uni().await.unwrap();
    tokio::time::sleep(Duration::from_millis(1)).await;
    trace.lock().unwrap().active = true;
    let mut adding = None;
    let mut extra = None;
    let mp = matches!(script, "multi" | "resume");
    for step in 1..=at {
        match (step, listener.as_ref().filter(|_| mp)) {
            (1, Some(l)) => {
                if script == "resume" {
                    for ctl in &controls {
                        ctl.fail();
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                let [(a, ca), (b, cb)] = Link::pair(1, &trace);
                controls.extend([ca, cb]);
                tokio::spawn(l.clone().handle_pipe(b, PipeHint::default()));
                let joiner = client.clone();
                let task =
                    tokio::spawn(
                        async move { joiner.add_pipe(a, zmux::PipeOptions::default()).await },
                    );
                tokio::time::sleep(Duration::from_millis(1)).await;
                if trace.lock().unwrap().stopped() && !task.is_finished() {
                    adding = Some(task);
                    break;
                }
                extra = Some(task.await.unwrap().unwrap());
            }
            (4, Some(_)) => {
                if script == "multi" {
                    extra.as_ref().unwrap().close().unwrap();
                } else {
                    uni.write_all(b"u").await.unwrap();
                }
            }
            _ => match step - usize::from(mp) {
                1 => send.write_all(b"b").await.unwrap(),
                2 => incoming.read_exact(&mut [0; 1]).await.unwrap(),
                3 => uni.write_all(b"u").await.unwrap(),
                4 => uni_input.read_exact(&mut [0; 2]).await.unwrap(),
                5 => client
                    .try_send_datagram(
                        bytes::Bytes::from_static(b"x"),
                        zmux::DatagramSendOptions::default(),
                    )
                    .unwrap(),
                6 => assert_eq!(server.receive_datagram().await.unwrap().as_ref(), b"x"),
                _ => unreachable!(),
            },
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        if trace.lock().unwrap().stopped() {
            break;
        }
    }
    for ctl in &controls {
        ctl.stall(true);
    }
    reply.write_all(&vec![5; 32 << 10]).await.unwrap();
    let flush = tokio::spawn(async move { reply.flush().await });
    let reader = tokio::spawn(async move { recv.read(&mut [0; 1]).await });
    let writer = tokio::spawn(async move { send.write_all(&vec![7; 8 << 20]).await });
    let c = client.clone();
    let opener = tokio::spawn(async move { c.open_bi(None).await });
    let s = server.clone();
    let accept = tokio::spawn(async move { s.accept_uni().await });
    let s = server.clone();
    let events = tokio::spawn(async move { while s.next_event().await.is_some() {} });
    let c = client.clone();
    let open_uni = tokio::spawn(async move { c.open_uni(None).await });
    let s = server.clone();
    let accept_bi = tokio::spawn(async move { s.accept_bi().await });
    let c = client.clone();
    let wait = tokio::spawn(async move { c.closed().await });
    let c = client.clone();
    let receive = tokio::spawn(async move { c.receive_datagram().await });
    tokio::time::sleep(Duration::from_millis(1)).await;
    let _reservation = client
        .try_reserve_datagram(1, zmux::DatagramSendOptions::default())
        .unwrap();
    let c = client.clone();
    let transmit = tokio::spawn(async move {
        c.send_datagram_wait(
            bytes::Bytes::from_static(b"y"),
            zmux::DatagramSendOptions::default(),
        )
        .await
    });
    tokio::time::sleep(if script == "disabled" {
        Duration::from_secs(3600)
    } else {
        Duration::from_millis(1)
    })
    .await;
    for pending in [
        open_uni.is_finished(),
        accept_bi.is_finished(),
        wait.is_finished(),
        receive.is_finished(),
        transmit.is_finished(),
    ] {
        assert!(!pending);
    }
    assert!(client.close_reason().is_none() && server.close_reason().is_none());
    assert!(
        !flush.is_finished()
            && !reader.is_finished()
            && !writer.is_finished()
            && !opener.is_finished()
            && !accept.is_finished()
            && !events.is_finished()
    );
    // The Join timer is mandatory even when session timers are off.
    let joining = if listener.is_some() {
        let ((pipe, _), (far, _)) = common::duplex(4096);
        let joining = client
            .test_begin_join(pipe, &zmux::PipeOptions::default())
            .unwrap();
        let task = tokio::spawn(async move { joining.wait_attached().await });
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(!task.is_finished());
        Some((task, far))
    } else {
        None
    };
    if reset {
        trace.lock().unwrap().active = false;
        for ctl in &controls {
            ctl.fail();
        }
    } else {
        let mut closing = Vec::new();
        for (side, end) in [client.clone(), server.clone()].into_iter().enumerate() {
            if script == "abort"
                || (script == "peer" && side == 0)
                || (!matches!(script, "peer" | "together") && side == 1)
            {
                continue;
            }
            closing.push(tokio::spawn(async move {
                end.close(VarInt::from_u32(42), b"").await;
            }));
        }
        tokio::task::yield_now().await;
        for close in &closing {
            assert!(!close.is_finished());
        }
        // Interrupt the blocked flush before either runtime can observe
        // teardown of the opposite carrier.
        client.abort(VarInt::from_u32(42), b"");
        server.abort(VarInt::from_u32(42), b"");
        for close in closing {
            close.await.unwrap();
        }
    }
    let a = client.closed().await;
    let b = server.closed().await;
    if let Some((task, _far)) = joining {
        let failure = task.await.unwrap().unwrap_err();
        match failure {
            zmux::PipeError::SessionLost(reason) => assert_eq!(reason, a),
            zmux::PipeError::Failed(zmux::PipeFailure::JoinTimedOut) => assert!(reset),
            other => assert!(other.is_gone(), "{other:?}"),
        }
    }
    if let Some(task) = adding {
        assert!(task.await.unwrap().is_err());
    }
    assert_eq!(wait.await.unwrap(), a);
    assert_eq!(receive.await.unwrap(), Err(a.clone()));
    assert_eq!(
        transmit.await.unwrap(),
        Err(zmux::DatagramError::SessionLost(a.clone()))
    );
    assert_eq!(
        open_uni.await.unwrap().err(),
        Some(zmux::OpenError::SessionLost(a.clone()))
    );
    assert_eq!(accept_bi.await.unwrap().err(), Some(b.clone()));
    for end in [client, server] {
        let reason = end.closed().await;
        if reset {
            assert!(
                if script == "resume" {
                    matches!(reason, SessionError::ResumeTimeout { .. })
                } else {
                    matches!(reason, SessionError::PipesLost { .. })
                },
                "{reason:?}"
            );
        } else {
            assert!(
                matches!(
                    reason,
                    SessionError::ApplicationClosed { remote: false, .. }
                ),
                "{reason:?}"
            );
        }
        assert_eq!(end.stats().streams_active, 0);
    }
    assert_eq!(
        flush.await.unwrap(),
        Err(zmux::StreamError::SessionLost(b.clone()))
    );
    assert_eq!(
        reader.await.unwrap(),
        Err(zmux::StreamError::SessionLost(a.clone()))
    );
    assert_eq!(
        writer.await.unwrap(),
        Err(zmux::StreamError::SessionLost(a.clone()))
    );
    assert_eq!(
        opener.await.unwrap().err(),
        Some(zmux::OpenError::SessionLost(a))
    );
    assert_eq!(accept.await.unwrap().err(), Some(b));
    events.await.unwrap();
    if let Some(l) = listener {
        l.close();
    }
}

#[test]
fn waiting_at_cuts() {
    common::paused(async {
        for (script, steps) in [
            ("disabled", 0),
            ("traffic", 6),
            ("peer", 2),
            ("together", 2),
            ("abort", 2),
            ("multi", 4),
            ("resume", 4),
        ] {
            if steps != 0 {
                let trace = Trace::default();
                let base = common::snapshot();
                common::watchdog(
                    30,
                    script,
                    Box::pin(waiting_calls(script, steps, true, trace.clone())),
                )
                .await;
                common::settle(base, 1, script).await;
                let full = trace.lock().unwrap().events.clone();
                eprintln!("Rust driver {script} steps={}", full.len());
                for (i, event) in full.iter().enumerate() {
                    for reset in [true, false] {
                        let what = format!("Rust {script} step={} {event:?} reset={reset}", i + 1);
                        eprintln!("{what}");
                        let trace = Trace::default();
                        trace.lock().unwrap().stop = Some(i + 1);
                        let base = common::snapshot();
                        common::watchdog(
                            30,
                            &what,
                            Box::pin(waiting_calls(script, steps, reset, trace.clone())),
                        )
                        .await;
                        common::settle(base, 1, &what).await;
                        assert_eq!(trace.lock().unwrap().events, full[..=i], "{what}");
                    }
                }
            }
            for at in 0..=steps {
                for reset in [true, false] {
                    let what = format!("Rust {script} step={at} pipe=all both reset={reset}");
                    eprintln!("{what}");
                    let base = common::snapshot();
                    common::watchdog(
                        3605,
                        &what,
                        Box::pin(waiting_calls(script, at, reset, Trace::default())),
                    )
                    .await;
                    common::settle(base, 1, &what).await;
                }
            }
        }
    });
}

async fn lone_carrier(split: bool, reset: bool) {
    let (clock, domain) = clock::ManualClock::domain(Duration::ZERO);
    let mut timers = clock.registrations();
    let mut cfg = Config::default();
    cfg.runtime.clock_domain = domain.clone();
    let mut limits = ListenerConfig::default();
    limits.limits.first_record_timeout = Duration::from_secs(2);
    limits.limits.handshake_timeout = Some(Duration::from_secs(3));
    limits.limits.max_pending = Some(1);
    limits.limits.max_pending_per_source = 2;
    let listener = Listener::new(cfg, limits).unwrap();
    let duration = Duration::from_secs(if split { 3 } else { 2 });
    let due = domain.now() + duration;
    let (far, _near) = tokio::io::duplex(4096);
    let (pipe, ctl) = common::Carrier::new(far);
    let (io, hint) = if split {
        (
            PipeIo::reader(pipe),
            PipeHint::default().with_pair_header("AQIDBAUGBwgJCgsMDQ4PEA"),
        )
    } else {
        (PipeIo::new(pipe), PipeHint::default())
    };
    let task = tokio::spawn(listener.clone().handle_pipe(io, hint));
    assert_eq!(timers.recv().await.unwrap(), due);
    clock.advance(duration.checked_sub(Duration::from_nanos(1)).unwrap());
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    if reset {
        ctl.fail();
    } else {
        clock.advance(Duration::from_nanos(1));
    }
    if !reset && !split {
        let linger = Duration::from_millis(999);
        while timers.recv().await.unwrap() != due + linger {}
        clock.advance(linger.checked_sub(Duration::from_nanos(1)).unwrap());
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        clock.advance(Duration::from_nanos(1));
    }
    let err = task.await.unwrap().unwrap_err();
    if reset {
        assert_ne!(err, HandleError::TimedOut);
    } else {
        assert_eq!(err, HandleError::TimedOut);
    }
    assert_eq!(listener.stats().timed_out, u64::from(!reset));
    listener.close();
}

#[test]
fn listener_before_record_or_pair() {
    common::paused(async {
        for (split, reset) in [(false, false), (false, true), (true, false)] {
            let base = common::snapshot();
            let what = format!("Rust listener split={split} step=0 inbound reset={reset}");
            common::watchdog(5, &what, lone_carrier(split, reset)).await;
            common::settle(base, 1, &what).await;
        }
    });
}

// The join has a mandatory deadline. Keep it separate from the hour-long
// probe with optional timers disabled.
#[test]
fn cut_join_waiters() {
    common::paused(async {
        for reset in [true, false] {
            let what = format!("Rust Join step=hello pipe=all both reset={reset}");
            let base = common::snapshot();
            common::watchdog(
                6,
                &what,
                Box::pin(async {
                    let mut cfg = Config::default();
                    cfg.multipath.steady_attachments = 3;
                    cfg.multipath.pipe_auth = zmux::PipeAuth {
                        psk: Some(zmux::JoinSecret::new([7; 32])),
                        end_to_end: true,
                        ..Default::default()
                    };
                    cfg.timeouts.join_timeout = Duration::from_secs(2);
                    let (client, server, controls) = common::pair(false, cfg.clone(), cfg).await;
                    client.established().await.unwrap();
                    let ((pipe, _), (_far, _)) = common::duplex(4096);
                    let joining = client
                        .test_begin_join(pipe, &zmux::PipeOptions::default())
                        .unwrap();
                    let wait = tokio::spawn(async move { joining.wait_attached().await });
                    let c = client.clone();
                    let closed = tokio::spawn(async move { c.closed().await });
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    assert!(!closed.is_finished() && !wait.is_finished(), "{what}");
                    if reset {
                        controls[0].fail();
                    } else {
                        client.abort(VarInt::from_u32(42), b"");
                    }
                    let failure = wait.await.unwrap().unwrap_err();
                    let end = closed.await.unwrap();
                    assert!(
                        matches!(
                            failure,
                            zmux::PipeError::SessionLost(_)
                                | zmux::PipeError::Failed(_)
                                | zmux::PipeError::UnknownPipe
                        ),
                        "{what} {failure:?}"
                    );
                    if reset {
                        assert!(
                            matches!(end, SessionError::PipesLost { .. }),
                            "{what} {end:?}"
                        );
                    } else {
                        assert!(
                            matches!(end, SessionError::ApplicationClosed { remote: false, .. }),
                            "{what} {end:?}"
                        );
                    }
                    server.abort(VarInt::ZERO, b"");
                    server.closed().await;
                }),
            )
            .await;
            common::settle(base, 1, &what).await;
        }
    });
}
