//! `Listener::handle_pipe` owns the carrier from the call: every failure
//! releases it inside the library, and closing the listener does not touch
//! sessions already handed over. Paused clock, no wall time.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use zmux::{
    Admission, AdmissionVerdict, Config, HandleError, InboundTransform, Listener, ListenerConfig,
    PipeHint, PipeIo, Session,
};

/// A carrier that counts its live instances.
struct Counted {
    io: DuplexStream,
    live: Arc<AtomicUsize>,
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// A counted carrier and its far end.
fn counted(live: &Arc<AtomicUsize>) -> (PipeIo, DuplexStream) {
    let (near, far) = tokio::io::duplex(64 * 1024);
    live.fetch_add(1, Ordering::SeqCst);
    let io = Counted {
        io: near,
        live: live.clone(),
    };
    (PipeIo::new(io), far)
}

fn hint() -> PipeHint {
    PipeHint::from_peer(([192, 0, 2, 1], 7000).into())
}

/// Lets library tasks that still hold the carrier finish, a close that waits
/// for the peer's end included.
async fn released(live: &AtomicUsize) {
    for _ in 0..1000 {
        if live.load(Ordering::SeqCst) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the carrier was not released");
}

async fn fails(config: ListenerConfig, sent: &[u8], closed: bool) -> HandleError {
    let listener = Listener::new(Config::default(), config).unwrap();
    let live = Arc::new(AtomicUsize::new(0));
    let (pipe, mut far) = counted(&live);
    far.write_all(sent).await.unwrap();
    if closed {
        listener.close();
    }
    let error = listener.handle_pipe(pipe, hint()).await.unwrap_err();
    released(&live).await;
    drop(far);
    error
}

#[tokio::test(start_paused = true)]
async fn handle_pipe_releases_the_carrier_on_every_failure() {
    tokio::time::timeout(Duration::from_secs(60), async {
        // Every slot taken: two carriers wait for a first record.
        let mut config = ListenerConfig::default();
        config.limits.max_pending = Some(2);
        let listener = Listener::new(Config::default(), config).unwrap();
        let held = Arc::new(AtomicUsize::new(0));
        let mut far_ends = Vec::new();
        for _ in 0..2 {
            let (pipe, far) = counted(&held);
            far_ends.push(far);
            let l = listener.clone();
            tokio::spawn(async move { l.handle_pipe(pipe, hint()).await });
        }
        tokio::task::yield_now().await;
        let live = Arc::new(AtomicUsize::new(0));
        let (pipe, _far) = counted(&live);
        let error = listener.handle_pipe(pipe, hint()).await.unwrap_err();
        assert!(matches!(error, HandleError::Refused), "{error:?}");
        released(&live).await;
        listener.close();
        released(&held).await;
        drop(far_ends);

        // The admission closes the carrier.
        let mut config = ListenerConfig::default();
        config.admission = Some(Admission::new(1, |_, _| AdmissionVerdict::Close));
        let error = fails(config, &[0x5a], false).await;
        assert!(matches!(error, HandleError::NotAdmitted), "{error:?}");

        // No first record before the timeout.
        let mut config = ListenerConfig::default();
        config.limits.first_record_timeout = Duration::from_secs(1);
        let error = fails(config, &[], false).await;
        assert!(matches!(error, HandleError::TimedOut), "{error:?}");

        // Not zmux at all.
        let error = fails(ListenerConfig::default(), &[0xff; 64], false).await;
        assert!(matches!(error, HandleError::Rejected), "{error:?}");

        // The listener is already closed.
        let error = fails(ListenerConfig::default(), &[], true).await;
        assert!(matches!(error, HandleError::Refused), "{error:?}");

        // The caller cancels the setup by dropping its future.
        let listener = Listener::new(Config::default(), ListenerConfig::default()).unwrap();
        let live = Arc::new(AtomicUsize::new(0));
        let (pipe, _far) = counted(&live);
        let mut setup = Box::pin(listener.handle_pipe(pipe, hint()));
        assert!(futures_poll_once(setup.as_mut()).await.is_none());
        drop(setup);
        released(&live).await;
    })
    .await
    .unwrap();
}

async fn futures_poll_once<F: Future + Unpin>(mut f: F) -> Option<F::Output> {
    std::future::poll_fn(|cx| {
        Poll::Ready(match Pin::new(&mut f).poll(cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        })
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn closing_the_listener_keeps_handed_over_streams() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let listener = Listener::new(Config::default(), ListenerConfig::default()).unwrap();
        let (near, far) = tokio::io::duplex(64 * 1024);
        let l = listener.clone();
        let handled = tokio::spawn(async move { l.handle_pipe(PipeIo::new(far), hint()).await });
        let client = Session::start(PipeIo::new(near), zmux::Role::Client, Config::default())
            .await
            .unwrap();
        let server = listener.accept().await.unwrap();
        handled.await.unwrap().unwrap();

        let (mut send, mut recv) = client.open_bi(None).await.unwrap();
        send.write_all(b"first half ").await.unwrap();
        let (mut back, mut got) = server.accept_bi().await.unwrap();

        listener.close();
        tokio::task::yield_now().await;

        send.write_all(b"second half").await.unwrap();
        send.finish().unwrap();
        assert_eq!(
            got.read_to_end(64).await.unwrap(),
            b"first half second half"
        );
        back.write_all(b"reply").await.unwrap();
        back.finish().unwrap();
        assert_eq!(recv.read_to_end(64).await.unwrap(), b"reply");

        // The closed listener takes no new carrier; the session is unaffected.
        let live = Arc::new(AtomicUsize::new(0));
        let (pipe, _far) = counted(&live);
        assert!(matches!(
            listener.handle_pipe(pipe, hint()).await,
            Err(HandleError::Refused)
        ));
        released(&live).await;
        let (mut send, _recv) = client.open_bi(None).await.unwrap();
        send.write_all(b"again").await.unwrap();
        send.finish().unwrap();
        let (_s, mut recv) = server.accept_bi().await.unwrap();
        assert_eq!(recv.read_to_end(16).await.unwrap(), b"again");
    })
    .await
    .unwrap();
}

/// The unknown-Suite row of `handle_pipe_releases_the_carrier_on_every_failure`:
/// a Join Hello naming a live session in a Suite outside that session's set is
/// rejected, and its carrier is released inside the library.
#[tokio::test(start_paused = true)]
async fn handle_pipe_releases_an_unknown_suite_join() {
    use tokio::io::AsyncReadExt;
    use zmux::{AllowRecordMode, PipeAuth, PipeOptions};
    tokio::time::timeout(Duration::from_secs(60), async {
        let config = || {
            let mut c = Config::multipath(PipeAuth {
                psk: Some(zmux::JoinSecret::new(*b"a pre-shared key of 32 bytes....")),
                end_to_end: true,
                ..Default::default()
            });
            c.security.allow_record_mode = Some(AllowRecordMode::new(|_, _, _| true));
            c
        };
        let mut narrow = config();
        narrow.security.session_crypto.suites = vec![1];
        let listener = Listener::new(narrow, ListenerConfig::default()).unwrap();
        let (a, b) = tokio::io::duplex(1 << 20);
        let l = listener.clone();
        tokio::spawn(async move { l.handle_pipe(PipeIo::new(b), hint()).await });
        let client = Session::start(PipeIo::new(a), zmux::Role::Client, config())
            .await
            .unwrap();
        let server = listener.accept().await.unwrap();
        client.established().await.unwrap();
        let (cnear, mut cfar) = tokio::io::duplex(1 << 16);
        let _join = client
            .test_begin_join(PipeIo::new(cnear).records(), &PipeOptions::new())
            .unwrap();
        let mut hello = vec![0u8; 1 << 16];
        let n = cfar.read(&mut hello).await.unwrap();
        hello.truncate(n);
        assert_eq!(&hello[..2], [2, 1], "a Join of Suite 1");
        hello[1] = 2;
        let live = Arc::new(AtomicUsize::new(0));
        let (near, mut far) = tokio::io::duplex(1 << 16);
        live.fetch_add(1, Ordering::SeqCst);
        let pipe = PipeIo::new(Counted {
            io: near,
            live: live.clone(),
        })
        .records();
        far.write_all(&hello).await.unwrap();
        let error = listener.handle_pipe(pipe, hint()).await.unwrap_err();
        assert!(matches!(error, HandleError::Rejected), "{error:?}");
        released(&live).await;
        drop(far);
        assert!(
            server.observation().ping().await.is_ok(),
            "the named session survives"
        );
    })
    .await
    .unwrap();
}

/// A source holds every slot, its two carriers at one step of the setup: a
/// carrier of another source ends the newer one there, refused, and the
/// older one goes on.
#[tokio::test(start_paused = true)]
async fn another_source_displaces_a_carrier_at_any_step() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Step {
        FirstRecord,
        Transform,
        Half,
        Admission,
    }
    tokio::time::timeout(Duration::from_secs(60), async {
        for step in [
            Step::FirstRecord,
            Step::Transform,
            Step::Half,
            Step::Admission,
        ] {
            let mut config = ListenerConfig::default();
            config.limits.max_pending = Some(2);
            if step == Step::Transform {
                config.inbound_transform =
                    Some(InboundTransform::new(|pipe, _: &PipeHint| async move {
                        let _held = pipe;
                        std::future::pending().await
                    }));
            }
            if step == Step::Admission {
                config.admission = Some(Admission::new(1, |_, _| AdmissionVerdict::Close));
            }
            let listener = Listener::new(Config::default(), config).unwrap();
            let live = Arc::new(AtomicUsize::new(0));
            let mut held = Vec::new();
            for token in ["AQIDBAUGBwgJCgsMDQ4PEA", "AgIDBAUGBwgJCgsMDQ4PEA"] {
                let (io, far) = tokio::io::duplex(64);
                live.fetch_add(1, Ordering::SeqCst);
                let io = Counted {
                    io,
                    live: live.clone(),
                };
                let (pipe, hint) = if step == Step::Half {
                    (PipeIo::reader(io), hint().with_pair_header(token))
                } else {
                    (PipeIo::new(io), hint())
                };
                let setup = tokio::spawn(listener.clone().handle_pipe(pipe, hint));
                tokio::task::yield_now().await;
                held.push((setup, far));
            }
            let other = ([198, 51, 100, 1], 7000).into();
            let entry = listener.adapter().enter(other, None);
            assert!(entry.is_some(), "{step:?}");
            let (newer, _far) = held.pop().unwrap();
            assert_eq!(newer.await.unwrap(), Err(HandleError::Refused), "{step:?}");
            // A sleep, so that the test's own timeout can pass.
            while live.load(Ordering::SeqCst) != 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert!(!held[0].0.is_finished(), "{step:?}");
            // Each source holds one now: the oldest carrier gives way.
            let (older, _far) = held.pop().unwrap();
            let third = ([203, 0, 113, 1], 7000).into();
            assert!(listener.adapter().enter(third, None).is_some());
            assert_eq!(older.await.unwrap(), Err(HandleError::Refused), "{step:?}");
            listener.close();
            released(&live).await;
        }
    })
    .await
    .unwrap();
}

/// A host's own accept loop learns during its outer handshake that the
/// carrier was displaced, and the entry is counted once, as refused.
#[tokio::test]
async fn a_displaced_entry_stops_its_outer_handshake() {
    let mut config = ListenerConfig::default();
    config.limits.max_pending = Some(2);
    let listener = Listener::new(Config::default(), config).unwrap();
    let enter = |host: u8| {
        let source = ([192, 0, 2, host], 7000).into();
        listener.adapter().enter(source, None)
    };
    let older = enter(1).unwrap();
    let newer = enter(1).unwrap();
    assert!(futures_poll_once(Box::pin(newer.stopped())).await.is_none());
    let _other = enter(2).unwrap();
    newer.stopped().await;
    assert!(futures_poll_once(Box::pin(older.stopped())).await.is_none());
    drop(newer);
    assert_eq!(listener.stats().refused, 1);
    assert_eq!(listener.stats().setup_failures, 0);
    listener.close();
    older.stopped().await;
}
