//! A join that names the Locator of a session the listener presented but has
//! not registered yet:
//! the client has the parameters, and so the Locator,
//! while the server has not read the first record of pipe 0. The join waits
//! for the session's registration and then joins; it is refused at once when
//! the presentation is dropped, and fails at its timeout when the session is
//! never confirmed. The server's read of pipe 0 is held by a gate; the
//! listener's clock is a manual one, advanced only where a timeout is meant.

#[path = "common/clock.rs"]
mod clock;

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use clock::ManualClock;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zmux::{
    ClockDomain, Config, Listener, ListenerConfig, MonotonicClock, PipeAuth, PipeHint, PipeIo,
    PipeOptions, Session,
};

const WATCHDOG: Duration = Duration::from_secs(30);
const JOIN_TIMEOUT: Duration = Duration::from_secs(60);

fn config(domain: Option<&ClockDomain>) -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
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

/// What the gate lets through once opened: the carrier, or its end.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Opened {
    Closed,
    Through,
    End,
}

#[derive(Clone)]
struct Gate(Arc<Mutex<(Opened, Option<Waker>)>>);

impl Gate {
    fn new() -> Self {
        Self(Arc::new(Mutex::new((Opened::Closed, None))))
    }

    fn open(&self, how: Opened) {
        let waker = {
            let mut g = self.0.lock().unwrap();
            g.0 = how;
            g.1.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

/// The server's side of pipe 0: its reads wait at the gate, its writes go
/// through at once (the presented parameters leave).
struct Gated<T> {
    io: T,
    gate: Gate,
}

impl<T: AsyncRead + Unpin> AsyncRead for Gated<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        {
            let mut g = self.gate.0.lock().unwrap();
            match g.0 {
                Opened::Closed => {
                    g.1 = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Opened::End => return Poll::Ready(Ok(())),
                Opened::Through => {}
            }
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Gated<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// A listener, a client session whose pipe 0 the server has not read yet,
/// and a join of the client the listener holds: the gate of pipe 0, the
/// join's pipe and the listener.
async fn held_join(
    domain: &ClockDomain,
) -> (
    Gate,
    zmux::Pipe,
    Session,
    Listener,
    tokio::task::JoinHandle<()>,
) {
    let mut limits = ListenerConfig::default();
    // Pipe 0's own bounds do not end it first.
    limits.limits.first_record_timeout = Duration::from_secs(3600);
    limits.limits.handshake_timeout = Some(Duration::from_secs(3600));
    limits.limits.pending_join_timeout = JOIN_TIMEOUT;
    let listener = Listener::new(config(Some(domain)), limits).unwrap();
    let (client0, server0) = tokio::io::duplex(1 << 16);
    let gate = Gate::new();
    let l = listener.clone();
    let g = gate.clone();
    let serving = tokio::spawn(async move {
        let io = PipeIo::new(Gated {
            io: server0,
            gate: g,
        });
        let _ = l.handle_pipe(io, PipeHint::default()).await;
    });
    // The client establishes on the presented parameters alone.
    let client = Session::start(PipeIo::new(client0), zmux::Role::Client, config(None))
        .await
        .unwrap();
    let (client1, server1) = tokio::io::duplex(1 << 16);
    let l = listener.clone();
    tokio::spawn(async move {
        l.handle_pipe(PipeIo::new(server1), PipeHint::default())
            .await
    });
    let pipe = client
        .test_begin_join(PipeIo::new(client1), &PipeOptions::new())
        .unwrap();
    (gate, pipe, client, listener, serving)
}

/// Waits until the listener holds the join for the pending Locator; a join
/// refused instead fails the test with its refusal.
async fn join_waits(listener: &Listener, pipe: &zmux::Pipe) {
    tokio::select! {
        biased;
        () = listener.joins_waiting(1) => {}
        r = pipe.wait_joined() => panic!("the join ended before the session registered: {r:?}"),
    }
}

/// (a) The join arrives before the session is confirmed, and then joins.
#[tokio::test]
async fn a_join_before_registration_joins_once_registered() {
    tokio::time::timeout(WATCHDOG, async {
        let (_clock, domain) = ManualClock::domain(Duration::from_secs(120));
        let (gate, pipe, client, listener, _serving) = held_join(&domain).await;
        join_waits(&listener, &pipe).await;
        gate.open(Opened::Through);
        let server = listener.accept().await.unwrap();
        pipe.wait_joined().await.unwrap();
        assert_eq!(listener.stats().joins, 1);
        drop(server);
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
    })
    .await
    .expect("in time");
}

/// (b) The presentation is dropped (pipe 0 ends before its first record):
/// the waiting join is refused at once, the clock never advanced.
#[tokio::test]
async fn a_join_for_a_dropped_presentation_is_refused_at_once() {
    tokio::time::timeout(WATCHDOG, async {
        let (_clock, domain) = ManualClock::domain(Duration::from_secs(120));
        let (gate, pipe, client, listener, serving) = held_join(&domain).await;
        join_waits(&listener, &pipe).await;
        gate.open(Opened::End);
        serving.await.unwrap();
        assert!(pipe.wait_joined().await.is_err());
        assert_eq!(listener.stats().joins, 0);
        drop(client);
    })
    .await
    .expect("in time");
}

/// (c) The session is never confirmed: the join fails at its timeout on the
/// listener's clock.
#[tokio::test]
async fn a_join_for_a_session_never_confirmed_fails_at_its_timeout() {
    tokio::time::timeout(WATCHDOG, async {
        let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
        let mut timers = clock.registrations();
        let (gate, pipe, client, listener, _serving) = held_join(&domain).await;
        let deadline = domain.now() + JOIN_TIMEOUT;
        join_waits(&listener, &pipe).await;
        while timers.recv().await.unwrap() != deadline {}
        clock.advance(JOIN_TIMEOUT);
        assert!(pipe.wait_joined().await.is_err());
        assert_eq!(listener.stats().joins, 0);
        drop((gate, client));
    })
    .await
    .expect("in time");
}
