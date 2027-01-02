//! A deadline can poll an idle Hyper driver once with its owner's waker.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use atomic_waker::AtomicWaker;
use zmux_http_head::InputCheck;

/// Observe the socket before Hyper wakes the independent stream tasks.
/// Resetting one request never ends the underlying byte stream.
pub(crate) struct Transport<I>(pub I, pub zmux::CarrierConnId);

impl<I> Transport<I> {
    fn observe<T>(&self, result: Poll<std::io::Result<T>>) -> Poll<std::io::Result<T>> {
        result.map_err(|error| {
            let cause = zmux::CarrierError::from(error);
            self.1.connection_failed(cause.clone());
            cause.into()
        })
    }
}

impl<I: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Transport<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let room = buf.remaining();
        let result = Pin::new(&mut self.0).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && room != 0 && buf.remaining() == room {
            self.1.connection_failed(std::io::ErrorKind::UnexpectedEof);
        }
        self.observe(result)
    }
}

impl<I: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Transport<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.0).poll_write(cx, data);
        self.observe(result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.0).poll_flush(cx);
        self.observe(result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.0).poll_shutdown(cx);
        self.observe(result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.0).poll_write_vectored(cx, data);
        self.observe(result)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}

struct Driver<F> {
    task: Option<Pin<Box<F>>>,
    owner: Option<Waker>,
}

impl<F: Future> Driver<F> {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(task) = &mut self.task {
            std::task::ready!(task.as_mut().poll(cx));
            self.task = None;
        }
        Poll::Ready(())
    }
}

struct Slot<F> {
    driver: Mutex<Driver<F>>,
    waiter: AtomicWaker,
}

/// Never wait for a poll in progress. A weak check lets cancellation drop
/// the socket even while a response body still holds the check.
pub(crate) fn connection<F>(task: F) -> (impl Future<Output = ()> + Send, InputCheck)
where
    F: Future + Send + 'static,
{
    let slot = Arc::new(Slot {
        driver: Mutex::new(Driver {
            task: Some(Box::pin(task)),
            owner: None,
        }),
        waiter: AtomicWaker::new(),
    });
    let weak = Arc::downgrade(&slot);
    let check = InputCheck::new(move || {
        let Some(slot) = weak.upgrade() else {
            return false;
        };
        let Ok(mut driver) = slot.driver.try_lock() else {
            return false;
        };
        let owner = driver.owner.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(waker) = &owner {
                let _ = driver.poll(&mut Context::from_waker(waker));
            }
        }));
        if result.is_err() {
            driver.task = None;
        }
        drop(driver);
        if let Some(waker) = slot.waiter.take().or(owner) {
            waker.wake();
        }
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
        true
    });
    let driver = poll_fn(move |cx| {
        let mut driver = if let Ok(driver) = slot.driver.try_lock() {
            driver
        } else {
            // The task may have changed while the check held the driver.
            slot.waiter.register(cx.waker());
            let Ok(driver) = slot.driver.try_lock() else {
                return Poll::Pending;
            };
            let _ = slot.waiter.take();
            driver
        };
        match &mut driver.owner {
            Some(waker) => waker.clone_from(cx.waker()),
            none => *none = Some(cx.waker().clone()),
        }
        driver.poll(cx)
    });
    (driver, check)
}

/// Hyper submits the socket during the handshake. Subsequent tasks pump
/// independent streams and deliver response heads on the runtime.
#[derive(Clone, Default)]
pub(crate) struct Executor(Arc<OnceLock<InputCheck>>);

impl Executor {
    pub(crate) fn input(&self) -> Option<InputCheck> {
        self.0.get().cloned()
    }
}

impl<F: Future<Output = ()> + Send + 'static> hyper::rt::Executor<F> for Executor {
    fn execute(&self, task: F) {
        if self.0.get().is_some() {
            tokio::spawn(task);
        } else {
            let (driver, check) = connection(task);
            let _ = self.0.set(check);
            tokio::spawn(driver);
        }
    }
}

#[cfg(test)]
#[test]
fn timer_returns_the_driver_to_its_latest_waker() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Wake;

    struct Signal(AtomicBool);
    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    let (held, entered) = std::sync::mpsc::channel();
    let (resume, gate) = std::sync::mpsc::channel();
    let (driver, check) = connection(poll_fn(move |_| {
        if !zmux::__private::checking_input() {
            return Poll::Pending;
        }
        held.send(()).unwrap();
        gate.recv().unwrap();
        Poll::Ready(())
    }));
    let mut driver = std::pin::pin!(driver);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(driver.as_mut().poll(&mut cx).is_pending());
    let signal = Arc::new(Signal(AtomicBool::new(false)));
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let _ = zmux::__private::with_timer_input(|| {
                InputCheck::poll(Some(&check), || Poll::<()>::Pending)
            });
        });
        entered.recv().unwrap();
        assert!(driver.as_mut().poll(&mut cx).is_pending());
        resume.send(()).unwrap();
    });
    assert!(signal.0.load(Ordering::Acquire));
    assert!(driver.as_mut().poll(&mut cx).is_ready());
}

#[cfg(test)]
#[tokio::test]
async fn timer_polls_only_the_http2_socket() {
    use hyper::rt::Executor as _;
    use tokio::sync::oneshot;

    let exec = Executor::default();
    let (socket_tx, socket_rx) = oneshot::channel();
    let (checked, mut polled) = oneshot::channel();
    let mut checked = Some(checked);
    let mut socket_tx = Some(socket_tx);
    exec.execute(poll_fn(move |_| {
        if let Some(tx) = socket_tx.take() {
            tx.send(()).unwrap();
        }
        if zmux::__private::checking_input() {
            checked.take().unwrap().send(()).unwrap();
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }));
    let check = exec.input().unwrap();
    let (started, waiting) = oneshot::channel();
    let (send, ready) = oneshot::channel();
    let (done, mut stream) = oneshot::channel();
    exec.execute(async move {
        started.send(()).unwrap();
        ready.await.unwrap();
        done.send(zmux::__private::checking_input()).unwrap();
    });
    socket_rx.await.unwrap();
    waiting.await.unwrap();
    // Make a stream runnable without giving the runtime another turn.
    send.send(()).unwrap();
    let _ = zmux::__private::with_timer_input(|| {
        InputCheck::poll(Some(&check), || Poll::<()>::Pending)
    });
    polled.try_recv().unwrap();
    assert!(matches!(
        stream.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(!stream.await.unwrap());
}

#[tokio::test]
async fn transport_eof_reaches_every_http2_request_before_hyper() {
    use tokio::io::AsyncReadExt as _;
    let id = zmux::CarrierConnId::multiplexed();
    let other = id.clone();
    let (io, peer) = tokio::io::duplex(32);
    let mut socket = Transport(io, id.clone());
    assert!(id.failure_report(None).is_none());
    drop(peer);
    assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
    let failure = other.failure_report(None).unwrap();
    assert_eq!(failure.connection, id);
    assert_eq!(failure.round.get(), 1);
    assert_eq!(failure.error.kind(), std::io::ErrorKind::UnexpectedEof);
}
