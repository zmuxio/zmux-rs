//! A session in an outage of its last pipe: a replacement is dialed once the
//! pipe is suspect, and the pipe stays until the replacement works. The clock
//! is paused.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::watch;
use zmux::control::{
    Candidate, ControllerOptions, SessionControl, SessionController, SessionTarget,
};
use zmux::{
    AttachmentSpec, CarrierKind, CarrierOpener, Config, Directions, Listener, ListenerConfig,
    OpenedCarriers, PipeAuth, PipeHint, PipeIo, PipeOptions, Session,
};

const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn config(full: bool) -> Config {
    let mut c = Config::default();
    if full {
        (c.multipath.steady_attachments, c.multipath.join_headroom) = (1, 0);
    }
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"last-pipe-psk-0123456789abcdefgh")),
        end_to_end: true,
        ..Default::default()
    };
    c.multipath.resume_timeout = Some(secs(30));
    c
}

/// A network that can stop carrying for a while: what is under way waits, and
/// the peer of a connection closed meanwhile never learns of it.
struct Net {
    listener: Listener,
    up: watch::Sender<bool>,
    state: Mutex<NetState>,
    dials: AtomicUsize,
}

#[derive(Default)]
struct NetState {
    wakers: Vec<Waker>,
    lost: Vec<DuplexStream>,
}

/// A client's connection over the network.
struct Wire {
    net: Arc<Net>,
    inner: Option<DuplexStream>,
}

impl Net {
    fn new(full: bool) -> Arc<Self> {
        let mut bounds = ListenerConfig::default();
        bounds.memory_budget = Some(zmux::MemoryBudget::new(None));
        Arc::new(Self {
            listener: Listener::new(config(full), bounds).unwrap(),
            up: watch::Sender::new(true),
            state: Mutex::default(),
            dials: AtomicUsize::new(0),
        })
    }

    fn cut(&self) {
        self.up.send_replace(false);
    }

    fn restore(&self) {
        self.up.send_replace(true);
        for waker in std::mem::take(&mut self.state.lock().unwrap().wakers) {
            waker.wake();
        }
    }

    fn connect(self: &Arc<Self>) -> PipeIo {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let listener = self.listener.clone();
        tokio::spawn(async move {
            let hint = PipeHint::from_peer(([127, 0, 0, 1], 0).into());
            let _ = listener.handle_pipe(PipeIo::new(far), hint).await;
        });
        PipeIo::new(Wire {
            net: self.clone(),
            inner: Some(near),
        })
    }

    /// A connection with the round trip that `rtt` gives.
    fn connect_over(self: &Arc<Self>, rtt: &watch::Sender<Duration>) -> PipeIo {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let (here, there) = tokio::io::duplex(64 * 1024);
        let ((up, down), (read, write)) = (tokio::io::split(far), tokio::io::split(here));
        tokio::spawn(carry(up, write, rtt.subscribe()));
        tokio::spawn(carry(read, down, rtt.subscribe()));
        let listener = self.listener.clone();
        tokio::spawn(async move {
            let hint = PipeHint::from_peer(([127, 0, 0, 1], 0).into());
            let _ = listener.handle_pipe(PipeIo::new(there), hint).await;
        });
        PipeIo::new(near)
    }

    async fn session(self: &Arc<Self>, full: bool) -> (Session, Session) {
        let client = Session::start(self.connect(), zmux::Role::Client, config(full))
            .await
            .unwrap();
        (client, self.listener.accept().await.unwrap())
    }

    fn opener(self: &Arc<Self>) -> CarrierOpener {
        let net = self.clone();
        CarrierOpener::new(move |_| {
            net.dials.fetch_add(1, Ordering::Relaxed);
            let net = net.clone();
            async move {
                let _ = net.up.subscribe().wait_for(|&up| up).await;
                OpenedCarriers::ready(vec![net.connect()])
            }
        })
    }
}

impl Wire {
    /// The connection, while the network carries.
    fn carried(&mut self, cx: &Context<'_>) -> Poll<Pin<&mut DuplexStream>> {
        let mut state = self.net.state.lock().unwrap();
        if !*self.net.up.borrow() {
            state.wakers.push(cx.waker().clone());
            return Poll::Pending;
        }
        drop(state);
        Poll::Ready(Pin::new(self.inner.as_mut().unwrap()))
    }
}

impl AsyncRead for Wire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        std::task::ready!(self.carried(cx)).poll_read(cx, buf)
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        std::task::ready!(self.carried(cx)).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.carried(cx)).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.carried(cx)).poll_shutdown(cx)
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        if !*self.net.up.borrow() {
            let inner = self.inner.take();
            self.net.state.lock().unwrap().lost.extend(inner);
        }
    }
}

fn candidate(opener: CarrierOpener, directions: Directions) -> Candidate {
    Candidate::new("repair", CarrierKind::Streaming, opener)
        .with_cache_key("repair")
        .with_layout(vec![AttachmentSpec::new(directions, PipeOptions::new())])
}

fn manage(session: &Session, candidate: Candidate) -> (SessionController, SessionControl) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let domain = format!("last-pipe-{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let controller = SessionController::new(ControllerOptions::new(domain, vec![candidate]));
    let controller = controller.unwrap();
    let control = controller
        .manage(session, SessionTarget::default(), &[])
        .unwrap();
    (controller, control)
}

/// Has each end write to a new stream, which stays open.
async fn send(ends: [&Session; 2]) -> Vec<(zmux::SendStream, zmux::RecvStream)> {
    let mut sent = Vec::new();
    for end in ends {
        let mut stream = end.open_bi(None).await.unwrap();
        stream.0.write_all(b"upload").await.unwrap();
        sent.push(stream);
    }
    sent
}

fn serves(session: &Session) -> bool {
    session.close_reason().is_none() && session.snapshot().capacity.covered == Directions::BOTH
}

/// After an outage of a few seconds a session goes on over the connection its
/// client dialed when the pipe turned suspect, and loses nothing. Both ends
/// keep the old pipe until then, and the server takes the replacement even
/// without a free slot.
#[tokio::test(start_paused = true)]
async fn an_outage_goes_on_over_the_new_pipe() {
    for outage in [3, 4, 5].map(secs) {
        for full in [false, true] {
            let net = Net::new(full);
            let (client, server) = net.session(full).await;
            let _control = manage(&client, candidate(net.opener(), Directions::BOTH));
            tokio::time::sleep(secs(3)).await;
            net.cut();
            let _sent = send([&client, &server]).await;
            tokio::time::sleep(secs(1)).await;
            for end in [&client, &server] {
                let covered = end.snapshot().capacity.covered;
                assert!(!covered.contains(Directions::SEND) && !end.info().suspended);
            }
            assert_eq!(net.dials.load(Ordering::Relaxed), 1);
            tokio::time::sleep(outage.saturating_sub(secs(1))).await;
            assert!(!client.info().suspended && !server.info().suspended);
            net.restore();
            tokio::time::sleep(ms(100)).await;
            assert_eq!(net.dials.load(Ordering::Relaxed), 1);
            for end in [&client, &server] {
                assert!(serves(end), "{outage:?}, full {full}");
                assert_eq!(end.stats().suspensions, 0);
                let (_send, mut receive) = end.accept_bi().await.unwrap();
                let mut got = [0; 6];
                receive.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"upload");
            }
        }
    }
}

/// An outage that hits every client of a server at once does not suspend them
/// together, more than it may hold suspended, and all go on once it ends.
#[tokio::test(start_paused = true)]
async fn a_common_outage_keeps_the_sessions_of_a_server() {
    const SESSIONS: usize = 2000;
    let net = Net::new(true);
    let mut ends = Vec::with_capacity(SESSIONS);
    for _ in 0..SESSIONS {
        let (client, server) = net.session(true).await;
        let control = manage(&client, candidate(net.opener(), Directions::BOTH));
        ends.push((client, server, control));
    }
    tokio::time::sleep(secs(3)).await;
    net.cut();
    let mut sent = Vec::new();
    for (client, server, _) in &ends {
        sent.push(send([client, server]).await);
    }
    tokio::time::sleep(secs(3)).await;
    net.restore();
    tokio::time::sleep(ms(100)).await;
    for (client, server, _) in &ends {
        for end in [client, server] {
            let accepted = tokio::time::timeout(ms(1), end.accept_bi()).await;
            let (_send, mut receive) = accepted.expect("not delivered").unwrap();
            receive.read_exact(&mut [0; 6]).await.unwrap();
        }
    }
    tokio::time::sleep(secs(10)).await;
    let mut suspensions = 0;
    for (client, server, _) in &ends {
        assert!(serves(client) && serves(server));
        suspensions += client.stats().suspensions + server.stats().suspensions;
    }
    // The old pipes return while the peers take their replacements.
    assert_eq!(suspensions, 0);
}

/// Carries what `from` gives to `to`, each part half of `rtt` after it came.
async fn carry(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    rtt: watch::Receiver<Duration>,
) {
    use tokio::time::Instant;
    let (queue, mut queued) = tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    let read = async move {
        let mut last = Instant::now();
        let mut part = vec![0; 16 * 1024];
        while let Ok(n @ 1..) = from.read(&mut part).await {
            last = last.max(Instant::now() + *rtt.borrow() / 2);
            let _ = queue.send((last, part[..n].to_vec()));
        }
    };
    let write = async move {
        while let Some((due, part)) = queued.recv().await {
            tokio::time::sleep_until(due).await;
            if to.write_all(&part).await.is_err() {
                return;
            }
        }
    };
    tokio::join!(read, write);
}

/// A write that the application's own call carries out is watched from then
/// on, whatever the session's timer was set for before.
#[tokio::test(start_paused = true)]
async fn a_write_after_a_pause_is_watched_at_once() {
    for earlier in 95..100_u8 {
        let rtt = watch::Sender::new(ms(10));
        let net = Net::new(false);
        let client = net.connect_over(&rtt);
        let client = Session::start(client, zmux::Role::Client, config(false));
        let client = client.await.unwrap();
        let server = net.listener.accept().await.unwrap();
        let (mut send, _receive) = client.open_bi(None).await.unwrap();
        for i in 0..earlier {
            send.write_all(&[i]).await.unwrap();
            tokio::time::sleep(ms(210)).await;
        }
        rtt.send_replace(secs(10));
        send.write_all(&[earlier]).await.unwrap();
        // The least time before a suspicion, and what the timers round up.
        tokio::time::sleep(zmux::DEFAULT_SUSPECT_FLOOR + ms(10)).await;
        let health = client.pipe(zmux::PipeId::new(0)).unwrap().stats().health;
        assert_eq!(
            health.send.reason,
            zmux::PipeHealthReason::AckStall,
            "after {earlier} writes"
        );
        drop(server);
    }
}

/// Answers that are late now and then replace no pipe and suspend nothing.
/// Each may cost a dial, for at first it looks like an outage.
#[tokio::test(start_paused = true)]
async fn late_answers_replace_no_pipe() {
    for late in [2400, 3600].map(ms) {
        for every in [1, 4, 20] {
            let rtt = watch::Sender::new(ms(10));
            let net = Net::new(false);
            let client = net.connect_over(&rtt);
            let mut one = config(false);
            one.multipath.steady_attachments = 1;
            let client = Session::start(client, zmux::Role::Client, one);
            let client = client.await.unwrap();
            let server = net.listener.accept().await.unwrap();
            let opener = {
                let (net, rtt) = (net.clone(), rtt.clone());
                CarrierOpener::new(move |_| {
                    let (net, rtt) = (net.clone(), rtt.clone());
                    async move {
                        // The connection's own handshake.
                        let handshake = *rtt.borrow();
                        tokio::time::sleep(handshake).await;
                        OpenedCarriers::ready(vec![net.connect_over(&rtt)])
                    }
                })
            };
            let _control = manage(&client, candidate(opener, Directions::BOTH));
            let (mut send, mut receive) = client.open_bi(None).await.unwrap();
            let echo = server.clone();
            tokio::spawn(async move {
                let (mut send, mut receive) = echo.accept_bi().await.unwrap();
                let mut byte = [0];
                while receive.read_exact(&mut byte).await.is_ok() {
                    send.write_all(&byte).await.unwrap();
                }
            });
            for i in 0..400_u16 {
                let slow = i >= 100 && i % every == 0;
                rtt.send_replace(if slow { late } else { ms(10) });
                let asked = [i.to_le_bytes()[0]];
                send.write_all(&asked).await.unwrap();
                let mut got = [0];
                receive.read_exact(&mut got).await.unwrap();
                assert_eq!(got, asked);
                tokio::time::sleep(ms(200)).await;
            }
            for end in [&client, &server] {
                assert_eq!(end.stats().suspensions, 0, "{late:?}, every {every}");
                let first = end.pipe(zmux::PipeId::new(0));
                assert!(
                    first.is_some_and(|p| p.stats().ended_at.is_none()),
                    "{late:?}, every {every}: the first pipe is gone"
                );
            }
        }
    }
}
