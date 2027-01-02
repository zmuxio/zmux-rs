//! A listener's backlog of sessions nobody accepted is bounded
//! (`ListenerConfig::max_unaccepted`), in both drivers; the blocking
//! listener's graceful shutdown starts closing all its sessions together;
//! a listener whose memory hook needs a runtime is refused
//! outside one.

use std::time::Duration;

use zmux::{Config, ListenerConfig};

#[cfg(feature = "blocking")]
#[path = "common/patient.rs"]
mod patient;

fn limits(max: usize) -> ListenerConfig {
    let mut l = ListenerConfig::default();
    l.max_unaccepted = Some(max);
    l
}

#[test]
fn default_accept_backlog_is_1024() {
    assert_eq!(ListenerConfig::default().max_unaccepted, Some(1024));
}

#[tokio::test(start_paused = true)]
async fn tokio_refuses_sessions_beyond_the_backlog() {
    tokio::time::timeout(Duration::from_secs(20), async {
        use std::future::Future;
        use std::pin::Pin;
        use std::task::{Context, Poll, ready};
        use tokio::io::{AsyncRead, ReadBuf};
        use tokio::sync::oneshot;
        use zmux::TransportErrorCode;
        use zmux::{HandleError, Listener, PipeHint, PipeIo, Session, SessionError};

        struct HeldRead<R> {
            reader: R,
            release: Option<oneshot::Receiver<()>>,
        }

        impl<R: AsyncRead + Unpin> AsyncRead for HeldRead<R> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                if let Some(release) = self.release.as_mut() {
                    let _ = ready!(Pin::new(release).poll(cx));
                    self.release = None;
                }
                Pin::new(&mut self.reader).poll_read(cx, buf)
            }
        }

        async fn publish(listener: &Listener) -> Session {
            let (client, server) = tokio::io::duplex(65536);
            let (client, setup) = tokio::join!(
                Session::start(PipeIo::new(client), zmux::Role::Client, Config::default()),
                listener.handle_pipe(PipeIo::new(server), PipeHint::default()),
            );
            setup.unwrap();
            client.unwrap()
        }

        let listener = Listener::new(Config::default(), limits(1)).unwrap();
        let (client, server) = tokio::io::duplex(65536);
        let (reader, writer) = tokio::io::split(server);
        let (release, gate) = oneshot::channel();
        let held = HeldRead {
            reader,
            release: Some(gate),
        };
        let first_setup =
            listener.handle_pipe(PipeIo::from_halves(held, writer), PipeHint::default());
        tokio::pin!(first_setup);
        // Presented parameters establish the client before the listener classifies it.
        let first = tokio::select! {
            result = Session::start(PipeIo::new(client), zmux::Role::Client, Config::default()) => result.unwrap(),
            result = &mut first_setup => panic!("setup finished before classification: {result:?}"),
        };
        assert_eq!(listener.stats().sessions, 0);

        // This connection publishes first and takes the one backlog place.
        let second = publish(&listener).await;
        release.send(()).unwrap();
        assert_eq!(first_setup.await, Err(HandleError::Refused));
        let error = first.closing().await;
        assert!(
            matches!(error, SessionError::TransportClosed { code, remote: true, .. }
                if code == TransportErrorCode::CONNECTION_REFUSED),
            "{error:?}"
        );
        assert_eq!(listener.stats().refused, 1);
        // Accepting frees the place.
        let _a = listener.accept().await.unwrap();
        let third = publish(&listener).await;
        let _b = listener.accept().await.unwrap();
        drop((second, third));
    })
    .await
    .unwrap();
}

#[test]
fn a_budget_hook_does_not_require_a_runtime() {
    let mut l = ListenerConfig::default();
    let budget = zmux::MemoryBudget::default();
    budget.on_pressure(Some(std::sync::Arc::new(|_| {})));
    l.memory_budget = Some(budget);
    assert!(zmux::Listener::new(Config::default(), l).is_ok());
}

#[cfg(feature = "blocking")]
mod blocking {
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::Instant;
    use zmux::VarInt;

    use zmux::blocking::adapter::PipeHint;
    use zmux::blocking::{Listener, PipeIo, Session};

    use super::*;

    fn serve(l: &Listener) -> std::net::SocketAddr {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp.local_addr().unwrap();
        let l = l.clone();
        thread::spawn(move || {
            while let Ok((s, peer)) = tcp.accept() {
                let l = l.clone();
                thread::spawn(move || {
                    let _ = l.handle_pipe(PipeIo::from_tcp(s), PipeHint { source: Some(peer) });
                });
            }
        });
        addr
    }

    fn dial(addr: std::net::SocketAddr) -> Session {
        Session::start(
            PipeIo::from_tcp(TcpStream::connect(addr).unwrap()),
            zmux::Role::Client,
            Config::default(),
        )
        .unwrap()
    }

    #[test]
    fn blocking_refuses_sessions_beyond_the_backlog() {
        let l = Listener::new(
            Config::default(),
            limits(1),
            zmux::blocking::ListenerHooks::default(),
        )
        .unwrap();
        let addr = serve(&l);
        let _first = dial(addr);
        let second = dial(addr);
        let _ = second.closing_timeout(Duration::from_secs(10));
        let until = Instant::now() + Duration::from_secs(10);
        while l.stats().refused == 0 {
            assert!(Instant::now() < until, "the second session was not refused");
            thread::yield_now();
        }
        assert!(l.accept_timeout(Duration::from_secs(5)).unwrap().is_some());
        let _third = dial(addr);
        assert!(l.accept_timeout(Duration::from_secs(5)).unwrap().is_some());
    }

    /// Every peer receives GOAWAY before any of the active streams can drain.
    #[test]
    fn blocking_shutdown_timeout_falls_back_to_close() {
        for _ in 0..200 {
            let l = Listener::new(
                Config::default(),
                patient::patient(),
                zmux::blocking::ListenerHooks::default(),
            )
            .unwrap();
            let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = tcp.local_addr().unwrap();
            let listener = l.clone();
            let handler = thread::spawn(move || {
                let (s, peer) = tcp.accept().unwrap();
                listener
                    .handle_pipe(PipeIo::from_tcp(s), PipeHint { source: Some(peer) })
                    .unwrap();
            });
            let client = dial(addr);
            handler.join().unwrap();
            let server = l.accept().unwrap();
            let mut send = server.open_uni(None).unwrap();
            std::io::Write::write_all(&mut send, b"x").unwrap();
            let _held = client.accept_uni().unwrap();
            assert!(matches!(
                l.shutdown_timeout(VarInt::ZERO, b"", Duration::ZERO),
                Err(zmux::blocking::WaitError::TimedOut)
            ));
            server.closed().unwrap();
            assert!(matches!(
                server.shutdown(VarInt::ZERO, b""),
                Err(zmux::blocking::WaitError::Failed(
                    zmux::SessionError::DrainIncomplete(_)
                ))
            ));
        }
    }

    #[test]
    fn blocking_shutdown_starts_every_session_before_waiting_for_drain() {
        let watchdog = Duration::from_secs(60);
        let l = Listener::new(
            Config::default(),
            patient::patient(),
            zmux::blocking::ListenerHooks::default(),
        )
        .unwrap();
        let addr = serve(&l);
        let mut clients = Vec::new();
        let mut held = Vec::new();
        for _ in 0..8 {
            let c = dial(addr);
            let server = l.accept_timeout(watchdog).unwrap().unwrap();
            let (mut s, r) = c.open_bi(None).unwrap();
            std::io::Write::write_all(&mut s, b"x").unwrap();
            let pair = server.accept_bi_timeout(watchdog).unwrap();
            held.push((s, r, server, pair));
            clients.push(c);
        }
        let (finished, result) = std::sync::mpsc::sync_channel(1);
        let shutdown = thread::spawn(move || {
            l.shutdown(VarInt::ZERO, b"bye").unwrap();
            finished.send(()).unwrap();
        });
        for client in &clients {
            loop {
                let event = client.next_event_timeout(watchdog).unwrap();
                let event = event.expect("the session ended before GOAWAY");
                if matches!(event, zmux::SessionEvent::GoAwayReceived(_)) {
                    break;
                }
            }
        }
        assert!(result.try_recv().is_err());
        drop(held);
        result
            .recv_timeout(watchdog)
            .expect("shutdown did not finish");
        shutdown.join().unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn full_queue_sends_parameters_before_connection_refused() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zmux::__private::frame::Gates;
    use zmux::__private::frame::{Frame, FrameType};
    use zmux::__private::record::{Event, RecordReader};
    use zmux::__private::varint;
    use zmux::TransportErrorCode;
    use zmux::{Listener, PipeHint, PipeIo, TransportParameters};

    let listener = Listener::new(Config::default(), limits(0)).unwrap();
    let (mut peer, accepted) = tokio::io::duplex(8192);
    let params = TransportParameters::default();
    let body = params.frame_len(None);
    let size = varint::len(body as u64);
    let mut record = vec![0; size + body];
    varint::encode(body as u64, &mut record).unwrap();
    params.encode_frame(None, &mut record[size..]).unwrap();

    let exchange = async {
        peer.write_all(&record).await.unwrap();
        let mut reader = RecordReader::new(65_535);
        let mut first = true;
        loop {
            let mut buf = [0; 1024];
            let len = peer.read(&mut buf).await.unwrap();
            assert!(len > 0, "the listener must send a refusal");
            let mut bytes = &buf[..len];
            while let Some(event) = reader.read(&mut bytes, &Gates::NONE).unwrap() {
                if let Event::Frame(frame) = event {
                    if first {
                        assert_eq!(frame.frame_type(), FrameType::QX_TRANSPORT_PARAMETERS);
                        first = false;
                    }
                    if let Frame::ConnectionClose(close) = frame {
                        assert_eq!(close.error_code, TransportErrorCode::CONNECTION_REFUSED.0);
                        return;
                    }
                }
            }
        }
    };
    let ((), status) = tokio::join!(
        exchange,
        listener.handle_pipe(PipeIo::new(accepted), PipeHint::default())
    );
    assert_eq!(status, Err(zmux::HandleError::Refused));
    assert_eq!(listener.stats().sessions, 0);
}
