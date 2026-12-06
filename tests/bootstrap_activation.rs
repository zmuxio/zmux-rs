//! The bootstrap responder's activation point (design Z2, ZA-05, ZA-07,
//! ZA-10): after its transport-parameters record and the peer's, before any
//! other record. The responder's carrier logs every engine read and write;
//! the hook logs its mark. Paused clock.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use zmux::{
    ActivePoint, BeforeActive, Config, Listener, ListenerConfig, PipeHint, PipeIo, Session,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ev {
    Read,
    Write,
    Mark,
}

type Log = Arc<Mutex<Vec<Ev>>>;

/// The accepting carrier: every engine read and write that moves bytes.
struct Logged {
    io: DuplexStream,
    log: Log,
}

impl AsyncRead for Logged {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.io).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.log.lock().unwrap().push(Ev::Read);
        }
        r
    }
}

impl AsyncWrite for Logged {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write(cx, data);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            self.log.lock().unwrap().push(Ev::Write);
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

struct Call {
    point: ActivePoint,
    release: oneshot::Sender<Result<(), zmux::ActivationError>>,
}

struct Rig {
    client: Session,
    listener: Listener,
    calls: mpsc::UnboundedReceiver<Call>,
    log: Log,
}

fn config() -> Config {
    let mut c = Config::default();
    c.max_idle_timeout = None;
    c
}

async fn rig() -> Rig {
    let log = Log::default();
    let (calls_tx, calls) = mpsc::unbounded_channel();
    let hook_log = log.clone();
    let server_config = config().with_before_active(BeforeActive::new_async(move |point| {
        hook_log.lock().unwrap().push(Ev::Mark);
        let (release, gate) = oneshot::channel();
        calls_tx.send(Call { point, release }).unwrap();
        async move { gate.await.unwrap_or(Ok(())) }
    }));
    let listener = Listener::new(server_config, ListenerConfig::default()).unwrap();
    let (near, far) = tokio::io::duplex(256 * 1024);
    let far = PipeIo::new(Logged {
        io: far,
        log: log.clone(),
    });
    let l = listener.clone();
    tokio::spawn(async move {
        l.handle_pipe(far, PipeHint::from_peer(([127, 0, 0, 1], 0).into()))
            .await
    });
    let client = Session::connect(PipeIo::new(near), config()).await.unwrap();
    Rig {
        client,
        listener,
        calls,
        log,
    }
}

impl Rig {
    fn after_mark(&self, what: Ev) -> usize {
        let log = self.log.lock().unwrap();
        let mark = log.iter().position(|e| *e == Ev::Mark).expect("marked");
        log[mark + 1..].iter().filter(|e| **e == what).count()
    }

    fn before_mark(&self, what: Ev) -> usize {
        let log = self.log.lock().unwrap();
        let mark = log.iter().position(|e| *e == Ev::Mark).expect("marked");
        log[..mark].iter().filter(|e| **e == what).count()
    }
}

/// The next message. Host hooks run on blocking threads, which a paused
/// clock does not wait for: small steps keep it from jumping to a distant
/// timer meanwhile.
async fn next<T>(rx: &mut mpsc::UnboundedReceiver<T>) -> T {
    loop {
        if let Ok(v) = rx.try_recv() {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn za05_the_responder_holds_after_its_parameters() {
    tokio::time::timeout(Duration::from_mins(5), async {
        let mut rig = rig().await;
        let call = next(&mut rig.calls).await;
        assert!(call.point.bootstrap);
        assert_eq!(call.point.pipe.to_string(), "0");
        let server = rig.listener.accept().await.unwrap();
        // Established at the activation point.
        server.established().await.unwrap();
        // Only the parameters record went out; without shaping it is one write.
        assert_eq!(rig.before_mark(Ev::Write), 1);
        let (mut send, mut recv) = rig.client.open_bi().await.unwrap();
        send.write_all(b"held").await.unwrap();
        send.finish().unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(rig.after_mark(Ev::Write) + rig.after_mark(Ev::Read), 0);
        call.release.send(Ok(())).unwrap();
        let (mut back, mut got) = server.accept_bi().await.unwrap();
        assert_eq!(got.read_to_end(16).await.unwrap(), b"held");
        back.write_all(b"ok").await.unwrap();
        back.finish().unwrap();
        assert_eq!(recv.read_to_end(16).await.unwrap(), b"ok");
        assert!(rig.after_mark(Ev::Write) > 0);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn za07_an_activation_error_aborts_the_session_silently() {
    tokio::time::timeout(Duration::from_mins(5), async {
        let mut rig = rig().await;
        let call = next(&mut rig.calls).await;
        let server = rig.listener.accept().await.unwrap();
        call.release.send(Err("host write failed".into())).unwrap();
        let _ = server.closed().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(rig.after_mark(Ev::Write), 0);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn za10_a_session_closed_during_the_hook_writes_nothing_after_it() {
    tokio::time::timeout(Duration::from_mins(5), async {
        let mut rig = rig().await;
        let call = next(&mut rig.calls).await;
        let server = rig.listener.accept().await.unwrap();
        // The hook is still running: close and its wait return.
        server
            .close_with_error(zmux::VarInt::from_u32(7), b"DRAIN")
            .await;
        let _ = server.closed().await;
        assert!(call.point.cancel.is_cancelled());
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Nothing is written while the hook runs.
        assert_eq!(rig.after_mark(Ev::Write), 0);
        call.release.send(Ok(())).unwrap();
        // Released after the session ended: nothing more on the pipe.
        assert!(!matches!(
            rig.client.closed().await,
            zmux::SessionError::ApplicationClosed { remote: true, .. }
        ));
        assert_eq!(rig.after_mark(Ev::Write), 0);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn za10_a_close_pending_at_the_release_goes_out_after_it() {
    tokio::time::timeout(Duration::from_mins(5), async {
        let mut rig = rig().await;
        let call = next(&mut rig.calls).await;
        let server = rig.listener.accept().await.unwrap();
        let (mut send, _recv) = server.open_bi().await.unwrap();
        send.write_all(b"last").await.unwrap();
        send.finish().unwrap();
        // A graceful close waits for the stream, which the hold keeps back.
        let closing = server.clone();
        let close = tokio::spawn(async move {
            closing
                .close_with_error(zmux::VarInt::from_u32(7), b"DRAIN")
                .await;
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(rig.after_mark(Ev::Write), 0);
        assert!(!call.point.cancel.is_cancelled());
        call.release.send(Ok(())).unwrap();
        match rig.client.closed().await {
            zmux::SessionError::ApplicationClosed {
                code, remote: true, ..
            } => assert_eq!(code, zmux::VarInt::from_u32(7)),
            other => panic!("the client ended with {other:?}"),
        }
        close.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn za10_close_during_a_failing_hook_writes_nothing() {
    tokio::time::timeout(Duration::from_mins(5), async {
        let mut rig = rig().await;
        let call = next(&mut rig.calls).await;
        let server = rig.listener.accept().await.unwrap();
        server
            .close_with_error(zmux::VarInt::from_u32(7), b"DRAIN")
            .await;
        let _ = server.closed().await;
        call.release.send(Err("host write failed".into())).unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        // Failed: no CONNECTION_CLOSE, ever.
        assert_eq!(rig.after_mark(Ev::Write), 0);
        assert!(!matches!(
            rig.client.closed().await,
            zmux::SessionError::ApplicationClosed { remote: true, .. }
        ));
    })
    .await
    .unwrap();
}
