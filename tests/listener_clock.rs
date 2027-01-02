//! Listener protocol deadlines are driven by the injected clock.

#[path = "common/clock.rs"]
mod clock;

use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use clock::ManualClock;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use zmux::{
    Admission, AdmissionVerdict, Config, Fallback, Listener, ListenerConfig, PipeHint, PipeIo,
    Takeover,
};
use zmux::{ClockDomain, MonotonicClock};

#[tokio::test]
async fn peek_timeout_replays_the_partial_prefix_to_fallback() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let wait = Duration::from_secs(65);
        let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
        let mut timers = clock.registrations();
        let deadline = domain.now() + wait;
        let (replayed, mut received) = tokio::sync::mpsc::unbounded_channel();
        let admission = Admission::new(4, |_, _| -> AdmissionVerdict {
            panic!("a partial prefix must not reach the decider")
        })
        .with_peek_timeout(wait)
        .with_fallback_on_peek_timeout(true);
        let mut limits = ListenerConfig::default();
        limits.admission = Some(admission);
        limits.fallback = Some(Fallback::new(move |takeover: Takeover| {
            let replayed = replayed.clone();
            async move {
                let mut stream = takeover.into_pipe().into_stream();
                let mut prefix = [0; 2];
                stream.read_exact(&mut prefix).await.unwrap();
                replayed.send(prefix).unwrap();
            }
        }));
        let mut config = Config::default();
        config.runtime.clock_domain = domain;
        let listener = Listener::new(config, limits).unwrap();
        let (mut peer, carrier) = duplex(64);
        peer.write_all(b"ab").await.unwrap();
        let mut setup = pin!(listener.handle_pipe(PipeIo::new(carrier), PipeHint::default()));
        assert!(poll_fn(|cx| Poll::Ready(setup.as_mut().poll(cx).is_pending())).await);
        assert_eq!(timers.recv().await.unwrap(), deadline);

        let tick = Duration::from_nanos(1);
        clock.advance(wait.checked_sub(tick).unwrap());
        assert!(poll_fn(|cx| Poll::Ready(setup.as_mut().poll(cx).is_pending())).await);
        assert!(timers.try_recv().is_err());
        assert!(received.try_recv().is_err());

        clock.advance(tick);
        assert_eq!(setup.await, Ok(()));
        assert_eq!(&received.recv().await.unwrap(), b"ab");
        assert_eq!(listener.stats().admission.fallback, 1);
    })
    .await
    .expect("peek timeout test watchdog");
}

/// Without a peek timeout a partial prefix waits as long as the carrier
/// stays open: no clock advance ends it.
#[tokio::test]
async fn without_a_peek_timeout_a_partial_prefix_waits() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
        let admission = Admission::new(4, |_, _| -> AdmissionVerdict {
            panic!("a partial prefix must not reach the decider")
        })
        .without_peek_timeout();
        let mut limits = ListenerConfig::default();
        limits.admission = Some(admission);
        let mut config = Config::default();
        config.runtime.clock_domain = domain;
        let listener = Listener::new(config, limits).unwrap();
        let (mut peer, carrier) = duplex(64);
        peer.write_all(b"ab").await.unwrap();
        let mut setup = pin!(listener.handle_pipe(PipeIo::new(carrier), PipeHint::default()));
        assert!(poll_fn(|cx| Poll::Ready(setup.as_mut().poll(cx).is_pending())).await);
        clock.advance(zmux::PEEK_TIMEOUT_DRAWN.1 * 10);
        for _ in 0..64 {
            tokio::task::yield_now().await;
            assert!(poll_fn(|cx| Poll::Ready(setup.as_mut().poll(cx).is_pending())).await);
        }
        assert_eq!(listener.stats().admission.peek_timed_out, 0);
    })
    .await
    .expect("peek timeout test watchdog");
}

#[cfg(unix)]
#[tokio::test]
async fn blocking_listener_interrupts_carrier_io_on_its_clock() {
    use std::os::unix::net::UnixStream;
    use zmux::blocking as b;

    let wait = Duration::from_secs(80);
    let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
    let mut timers = clock.registrations();
    let deadline = domain.now() + wait;
    let mut config = Config::default();
    config.runtime.clock_domain = domain;
    let mut limits = ListenerConfig::default();
    limits.limits.first_record_timeout = wait;
    let listener =
        b::Listener::new(config, limits, zmux::blocking::ListenerHooks::default()).unwrap();
    let (peer, carrier) = UnixStream::pair().unwrap();
    let reader = carrier.try_clone().unwrap();
    let interrupt = carrier.try_clone().unwrap();
    let pipe = b::PipeIo::from_halves(reader, carrier).with_closer(move |how| {
        let _ = interrupt.shutdown(how);
    });
    let (done, result) = tokio::sync::oneshot::channel();
    let accepting = listener.clone();
    let thread = std::thread::spawn(move || {
        let _ = done.send(accepting.handle_pipe(pipe, b::adapter::PipeHint::default()));
    });
    let handled = tokio::time::timeout(Duration::from_secs(30), async {
        while timers.recv().await.unwrap() != deadline {}
        clock.advance(wait);
        // Counted while the close behind the parameters waits for the
        // peer's end.
        while listener.stats().timed_out == 0 {
            tokio::task::yield_now().await;
        }
        drop(peer);
        result.await.unwrap()
    })
    .await;
    listener.close();
    thread.join().unwrap();
    assert_eq!(handled.unwrap(), Err(zmux::HandleError::TimedOut));
    assert_eq!(listener.stats().timed_out, 1);
}

fn pending<F: Future>(mut future: std::pin::Pin<&mut F>) {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(future.as_mut().poll(&mut cx).is_pending());
}

#[tokio::test]
async fn admission_transform_and_classification_share_one_record_deadline() {
    let (clock, domain) = ManualClock::domain(Duration::ZERO);
    let mut timers = clock.registrations();
    let mut config = Config::default();
    config.runtime.clock_domain = domain.clone();
    let mut limits = ListenerConfig::default();
    let wait = Duration::from_secs(4);
    limits.limits.first_record_timeout = wait;
    let accepted = clock.clone();
    limits.admission = Some(
        Admission::new(0, move |_, _| {
            accepted.advance(Duration::from_secs(1));
            AdmissionVerdict::accept(0)
        })
        .with_peek_timeout(wait),
    );
    let expected = domain.now() + Duration::from_secs(1) + wait;
    let transform = clock.clone();
    limits.inbound_transform = Some(zmux::InboundTransform::new(
        move |io: PipeIo, hint: &PipeHint| {
            assert_eq!(hint.transform_deadline(), Some(expected));
            transform.advance(Duration::from_secs(3));
            std::future::ready(Ok(io))
        },
    ));
    let listener = Listener::new(config, limits).unwrap();
    let (peer, carrier) = duplex(4096);
    let mut setup = pin!(listener.handle_pipe(PipeIo::new(carrier), PipeHint::default()));
    pending(setup.as_mut());
    assert_eq!(timers.try_recv().unwrap(), expected);
    clock.advance(Duration::from_secs(1));
    // The close behind the parameters waits for the peer's end.
    drop(peer);
    assert_eq!(setup.await, Err(zmux::HandleError::TimedOut));
}

#[tokio::test]
async fn plain_stream_dispatch_only_consumes_the_first_record_budget() {
    let (clock, domain) = ManualClock::domain(Duration::ZERO);
    let mut timers = clock.registrations();
    let mut limits = ListenerConfig::default();
    limits.limits.handshake_timeout = Some(Duration::from_secs(1));
    let wait = limits.limits.first_record_timeout;
    let expected = domain.now() + wait;
    let mut config = Config::default();
    config.runtime.clock_domain = domain;
    let listener = Listener::new(config, limits).unwrap();
    let (peer, carrier) = duplex(4096);
    let mut setup = pin!(listener.handle_pipe(PipeIo::new(carrier), PipeHint::default()));
    clock.advance(Duration::from_secs(1));
    pending(setup.as_mut());
    assert_eq!(timers.try_recv().unwrap(), expected);
    clock.advance(wait.checked_sub(Duration::from_secs(1)).unwrap());
    drop(peer);
    assert_eq!(setup.await, Err(zmux::HandleError::TimedOut));
}

#[tokio::test]
async fn exporter_timeout_cannot_fall_through_to_classification() {
    let (clock, domain) = ManualClock::domain(Duration::ZERO);
    let mut limits = ListenerConfig::default();
    limits.limits.first_record_timeout = Duration::from_secs(1);
    let mut config = Config::default();
    config.runtime.clock_domain = domain;
    let listener = Listener::new(config, limits).unwrap();
    let (_peer, carrier) = duplex(4096);
    let io = PipeIo::new(carrier).with_exporter_async(|_| std::future::pending());
    let mut setup = pin!(listener.handle_pipe(io, PipeHint::default()));
    pending(setup.as_mut());
    clock.advance(Duration::from_secs(1));
    assert_eq!(setup.await, Err(zmux::HandleError::TimedOut));
}

#[test]
fn blocking_transform_consumes_first_record_budget() {
    use zmux::blocking as b;
    let (clock, domain) = ManualClock::domain(Duration::ZERO);
    let mut config = Config::default();
    config.runtime.clock_domain = domain;
    let limits = ListenerConfig::default();
    let wait = limits.limits.first_record_timeout;
    let transform = b::InboundTransform::new(move |io, _| {
        clock.advance(wait);
        Ok(io)
    });
    let listener = b::Listener::new(config, limits, transform.into()).unwrap();
    let pipe = b::PipeIo::reader(std::io::empty()).with_closer(|_| {});
    assert_eq!(
        listener.handle_pipe(pipe, b::adapter::PipeHint::default()),
        Err(zmux::HandleError::TimedOut)
    );
}

#[tokio::test]
async fn quic_first_stream_peek_starts_at_handshake_completion() {
    let (clock, domain) = ManualClock::domain(Duration::ZERO);
    let mut timers = clock.registrations();
    let mut limits = ListenerConfig::default();
    limits.limits.handshake_timeout = Some(Duration::from_secs(10));
    limits.admission = Some(
        Admission::new(0, |_, _| AdmissionVerdict::Close).with_peek_timeout(Duration::from_secs(5)),
    );
    let mut config = Config::default();
    config.runtime.clock_domain = domain.clone();
    let listener = Listener::new(config, limits).unwrap();
    let mut entry = listener
        .adapter()
        .enter(([127, 0, 0, 1], 0).into(), None)
        .unwrap();
    clock.advance(Duration::from_secs(9));
    entry.handshake_complete();
    let end = domain.now() + Duration::from_secs(5);
    clock.advance(Duration::from_secs(2));
    let mut first = pin!(entry.admit_first_with_info(std::future::pending()));
    pending(first.as_mut());
    assert_eq!(timers.try_recv().unwrap(), end);
    clock.advance(Duration::from_secs(3));
    assert!(first.await.is_none());
    assert_eq!(listener.stats().admission.peek_timed_out, 1);
}

#[tokio::test]
async fn quic_without_peek_has_no_residual_setup_bound() {
    let (clock, domain) = ManualClock::domain(Duration::ZERO);
    let mut timers = clock.registrations();
    let mut limits = ListenerConfig::default();
    limits.admission =
        Some(Admission::new(0, |_, _| AdmissionVerdict::Close).without_peek_timeout());
    let mut config = Config::default();
    config.runtime.clock_domain = domain;
    let listener = Listener::new(config, limits).unwrap();
    let mut entry = listener
        .adapter()
        .enter(([127, 0, 0, 1], 0).into(), None)
        .unwrap();
    entry.handshake_complete();
    let mut first = pin!(entry.admit_first_with_info(std::future::pending()));
    pending(first.as_mut());
    clock.advance(Duration::from_secs(3600));
    pending(first.as_mut());
    assert!(timers.try_recv().is_err());
    listener.close();
    assert!(first.await.is_none());
    assert_eq!(listener.stats().admission.peek_timed_out, 0);
}

#[tokio::test(start_paused = true)]
async fn stalled_request_finish_is_bounded_with_a_frozen_listener_clock() {
    let (_clock, domain) = ManualClock::domain(Duration::ZERO);
    let mut limits = ListenerConfig::default();
    limits.admission = Some(Admission::new(0, |_, _| AdmissionVerdict::Stall));
    let mut config = Config::default();
    config.runtime.clock_domain = domain;
    let listener = Listener::new(config, limits).unwrap();
    let mut entry = listener
        .adapter()
        .enter(([127, 0, 0, 1], 0).into(), None)
        .unwrap();
    let cleanup = entry.stall_request(Some(tokio::io::empty()), |_| std::future::pending());
    let start = tokio::time::Instant::now();
    tokio::time::timeout(zmux::adapter::DRAIN_LIMIT * 2, cleanup)
        .await
        .unwrap();
    assert!(start.elapsed() >= zmux::adapter::DRAIN_LIMIT);
}

/// How an outer handshake of a test ends.
#[derive(Debug, Clone, Copy)]
enum Outer {
    /// Still running in its entry, or before it, at the deadline.
    Entered,
    Unentered,
    /// Failed within the time.
    Failed,
}

/// An outer handshake the accept loop runs counts as timed out when its
/// deadline cut it off, and as a failed setup when it failed; with an
/// admission, either counts there.
#[tokio::test]
async fn an_outer_handshake_past_its_deadline_is_a_timeout() {
    for (outer, admission, counted) in [
        (Outer::Entered, false, (1, 0, 0)),
        (Outer::Unentered, false, (1, 0, 0)),
        (Outer::Failed, false, (0, 1, 0)),
        (Outer::Entered, true, (0, 0, 1)),
        (Outer::Unentered, true, (0, 0, 1)),
        (Outer::Failed, true, (0, 0, 1)),
    ] {
        tokio::time::timeout(Duration::from_secs(30), async {
            let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
            let mut timers = clock.registrations();
            let mut config = Config::default();
            config.runtime.clock_domain = domain;
            let mut limits = ListenerConfig::default();
            if admission {
                limits.admission = Some(Admission::new(0, |_, _| AdmissionVerdict::accept(0)));
            }
            let listener = Listener::new(config, limits).unwrap();
            let wait = listener.adapter().handshake_timeout().unwrap();
            let mut pending = Some(());
            let host = listener.clone();
            let serving = tokio::spawn(async move {
                host.adapter()
                    .serve_connections(
                        move || {
                            let next = pending.take();
                            async move {
                                match next {
                                    Some(()) => Some(Ok(())),
                                    None => std::future::pending().await,
                                }
                            }
                        },
                        move |(), guard| async move {
                            let peer = ([127, 0, 0, 1], 1).into();
                            let held = match outer {
                                Outer::Unentered => Err(guard),
                                _ => Ok(guard.enter(peer, None).unwrap()),
                            };
                            if !matches!(outer, Outer::Failed) {
                                std::future::pending::<()>().await;
                            }
                            drop(held);
                            Err::<(), ()>(())
                        },
                        |_, ()| async {},
                    )
                    .await;
            });
            if !matches!(outer, Outer::Failed) {
                timers.recv().await.unwrap();
                clock.advance(wait);
            }
            let stats = loop {
                let stats = listener.stats();
                if stats.timed_out + stats.setup_failures + stats.admission.handshake_failed > 0 {
                    break stats;
                }
                tokio::task::yield_now().await;
            };
            assert_eq!(
                (
                    stats.timed_out,
                    stats.setup_failures,
                    stats.admission.handshake_failed
                ),
                counted,
                "{outer:?}, {admission}"
            );
            listener.close();
            serving.await.unwrap();
        })
        .await
        .expect("in time");
    }
}
