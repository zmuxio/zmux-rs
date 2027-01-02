//! End-to-end tests of the drivers: two zmux sessions over in-memory and
//! TCP carriers.

#![allow(
    clippy::cast_possible_truncation,
    reason = "test and bench values are small and bounded; checked conversions would only add noise"
)]
#![allow(
    clippy::similar_names,
    reason = "short conventional names in scenario code"
)]
#![allow(
    clippy::items_after_statements,
    reason = "test-local consts and helper fns sit next to their only use"
)]

use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zmux::{Config, OpenError, PipeIo, Session, SessionError, StreamError, VarInt};

async fn pair_with(client: Config, server: Config) -> (Session, Session) {
    let (a, b) = tokio::io::duplex(256 * 1024);
    let server = tokio::spawn(Session::start(PipeIo::new(b), zmux::Role::Server, server));
    let client = Session::start(PipeIo::new(a), zmux::Role::Client, client)
        .await
        .expect("connect");
    let server = server.await.unwrap().expect("accept");
    (client, server)
}

async fn pair() -> (Session, Session) {
    pair_with(Config::default(), Config::default()).await
}

fn datagram_config() -> Config {
    let mut c = Config::default();
    c.enable_datagrams = true;
    c
}

#[tokio::test]
async fn echo_over_memory() {
    let (client, server) = pair().await;
    let echo = tokio::spawn(async move {
        let (mut send, mut recv) = server.accept_bi().await.unwrap();
        let data = recv.read_to_end(1 << 20).await.unwrap();
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
        send.stopped().await.unwrap();
        server
    });
    let (mut send, mut recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"hello zmux").await.unwrap();
    send.finish().unwrap();
    let reply = recv.read_to_end(1 << 20).await.unwrap();
    assert_eq!(reply, b"hello zmux");
    let _server = echo.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bulk_transfer_with_flow_control() {
    let mut small = Config::default();
    small.windows.initial_stream_receive_window = 16 * 1024;
    small.windows.initial_connection_receive_window = 64 * 1024;
    small.windows.max_stream_receive_window = zmux::Cap::Fixed(64 * 1024);
    small.windows.max_connection_receive_window = zmux::Cap::Fixed(128 * 1024);
    let (client, server) = pair_with(small.clone(), small).await;
    const LEN: usize = 8 * 1024 * 1024;
    let reader = tokio::spawn(async move {
        let mut recv = server.accept_uni().await.unwrap();
        let mut total = 0usize;
        let mut sum = 0u64;
        let mut buf = vec![0u8; 50_000];
        while let Some(n) = recv.read(&mut buf).await.unwrap() {
            for (i, b) in buf[..n].iter().enumerate() {
                assert_eq!(*b, ((total + i) % 251) as u8);
            }
            sum += buf[..n].iter().map(|&b| u64::from(b)).sum::<u64>();
            total += n;
        }
        (total, sum, server)
    });
    let mut send = client.open_uni(None).await.unwrap();
    let data: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
    let expected: u64 = data.iter().map(|&b| u64::from(b)).sum();
    for chunk in data.chunks(100_000) {
        send.write_all(chunk).await.unwrap();
    }
    send.finish().unwrap();
    let (total, sum, _server) = reader.await.unwrap();
    assert_eq!(total, LEN);
    assert_eq!(sum, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_concurrent_streams() {
    let (client, server) = pair().await;
    let srv = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..300 {
            let (mut send, mut recv) = server.accept_bi().await.unwrap();
            tasks.push(tokio::spawn(async move {
                let data = recv.read_to_end(1 << 20).await.unwrap();
                send.write_all(&data).await.unwrap();
                send.finish().unwrap();
                let _ = send.stopped().await;
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        server
    });
    let mut tasks = Vec::new();
    for i in 0..300u32 {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            let (mut send, mut recv) = client.open_bi(None).await.unwrap();
            let msg = format!("stream {i}").repeat(100);
            send.write_all(msg.as_bytes()).await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(1 << 20).await.unwrap(), msg.as_bytes());
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let _server = srv.await.unwrap();
}

#[tokio::test]
async fn reset_and_stop_reach_the_peer() {
    let (client, server) = pair().await;
    let (mut send, mut recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"x").await.unwrap();
    let (mut ssend, mut srecv) = server.accept_bi().await.unwrap();
    let mut b = [0u8; 1];
    srecv.read_exact(&mut b).await.unwrap();
    send.reset(VarInt::from_u32(7)).unwrap();
    // The preamble stays reliable on a local stream: the reset is a
    // RESET_STREAM_AT with no application bytes owed.
    assert_eq!(
        srecv.read(&mut b).await,
        Err(StreamError::Reset {
            code: VarInt::from_u32(7),
            reliable_size: 0,
        })
    );
    srecv.stop(VarInt::from_u32(9)).ok();
    ssend.write_all(b"y").await.unwrap();
    recv.stop(VarInt::from_u32(11)).unwrap();
    assert_eq!(ssend.stopped().await, Ok(Some(VarInt::from_u32(11))));
    let err = loop {
        match ssend.write(b"zzz").await {
            Ok(_) => tokio::task::yield_now().await,
            Err(e) => break e,
        }
    };
    assert_eq!(err, StreamError::Stopped(VarInt::from_u32(11)));
}

#[tokio::test]
async fn preamble_and_priority_reach_the_peer() {
    let (client, server) = pair().await;
    // Application TLVs in order, repeats included.
    let pre = zmux::Preamble::new()
        .with_info("route=/chat")
        .with_tlv(0x1000, b"dst")
        .with_tlv(0x1002, [7])
        .with_tlv(0x1000, b"dst2")
        .with_pipe_carrier();
    for ty in [0x0fff, 0x4000, 0x101d] {
        assert_eq!(
            client
                .open_bi(Some(&pre.clone().with_tlv(ty, b"")))
                .await
                .err(),
            Some(OpenError::InvalidArgument)
        );
    }
    // PIPE_CARRIER only on a bidirectional stream.
    assert_eq!(
        client.open_uni(Some(&pre)).await.err(),
        Some(OpenError::InvalidArgument)
    );
    // Beyond the peer's Maximum Preamble Size (4096 at most).
    assert_eq!(
        client
            .open_bi(Some(&zmux::Preamble::new().with_info(vec![b'x'; 5000])))
            .await
            .err(),
        Some(OpenError::PreambleTooLarge { max: 4096 })
    );
    let (mut send, _recv) = client.open_bi(Some(&pre)).await.unwrap();
    // Reading the identifier pins the stream; the preamble was given at
    // opening, so nothing can come too late.
    send.pin_id().unwrap();
    send.write_all(b"hi").await.unwrap();
    let (_s, mut r) = server.accept_bi().await.unwrap();
    let got = r.preamble();
    assert_eq!(got, pre);
    assert_eq!(got.info().map(|b| &b[..]), Some(&b"route=/chat"[..]));
    assert!(got.is_pipe_carrier());
    assert_eq!(
        got.tlvs().collect::<Vec<_>>(),
        [
            (0x1000, Bytes::from_static(b"dst")),
            (0x1002, Bytes::from_static(&[7])),
            (0x1000, Bytes::from_static(b"dst2")),
        ]
    );
    // A relay forwards the whole preamble, one TLV adjusted.
    let mut next = got.clone();
    next.replace_tlv(0x1002, [6]);
    let (mut fwd, _) = server.open_bi(Some(&next)).await.unwrap();
    fwd.write_all(b"x").await.unwrap();
    let (_s2, back) = client.accept_bi().await.unwrap();
    let back = back.preamble();
    assert_eq!(back.info(), got.info());
    assert_eq!(back.tlv(0x1002).as_deref(), Some(&[6][..]));
    assert_eq!(back.tlvs().count(), 3);
    let mut b = [0u8; 2];
    r.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"hi");
}

#[tokio::test]
async fn datagrams_both_ways() {
    let (client, server) = pair_with(datagram_config(), datagram_config()).await;
    // The datagram size limit: the peer's 65535-byte limits less the
    // frame type, the longest Sequence and Flow 0, beyond this endpoint's
    // 16 KiB records.
    assert_eq!(client.max_datagram_payload(), Some(65525));
    for len in [65525, 1500, 9000, 16380, 65525] {
        let packet = Bytes::from(vec![len as u8; len]);
        client
            .try_send_datagram(packet.clone(), zmux::DatagramSendOptions::default())
            .unwrap();
        assert_eq!(server.receive_datagram().await.unwrap(), packet);
    }
    client
        .try_send_datagram(
            Bytes::from_static(b"ping"),
            zmux::DatagramSendOptions::default(),
        )
        .unwrap();
    assert_eq!(
        server.receive_datagram().await.unwrap(),
        Bytes::from_static(b"ping")
    );
    server
        .try_send_datagram(
            Bytes::from_static(b"pong"),
            zmux::DatagramSendOptions::default(),
        )
        .unwrap();
    assert_eq!(
        client.receive_datagram().await.unwrap(),
        Bytes::from_static(b"pong")
    );
    // Stream datagrams.
    let (mut send, _recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"open").await.unwrap();
    // The peer accepting the stream confirms its Flow identifier.
    let (_ssend, srecv) = server.accept_bi().await.unwrap();
    assert!(send.id().is_some());
    assert_eq!(send.max_datagram_payload(5), Some(65524));
    send.try_send_datagram(
        5,
        Bytes::from_static(b"on-stream"),
        zmux::DatagramSendOptions::default(),
    )
    .unwrap();
    let d = srecv.receive_datagram().await.unwrap();
    assert_eq!(
        (d.context, d.payload),
        (5, Bytes::from_static(b"on-stream"))
    );
}

#[tokio::test]
async fn close_code_reaches_the_peer() {
    let (client, server) = pair().await;
    client.abort(VarInt::from_u32(42), b"bye");
    let e = server.closing().await;
    assert_eq!(
        e,
        SessionError::ApplicationClosed {
            code: VarInt::from_u32(42),
            reason: Bytes::from_static(b"bye"),
            remote: true
        }
    );
    assert!(matches!(
        client.closing().await,
        SessionError::ApplicationClosed { remote: false, .. }
    ));
    assert!(matches!(
        server.accept_bi().await,
        Err(SessionError::ApplicationClosed { .. })
    ));
}

#[tokio::test]
async fn graceful_shutdown_waits_for_streams() {
    let (client, server) = pair().await;
    let (mut send, mut recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"req").await.unwrap();
    send.finish().unwrap();
    let srv = tokio::spawn(async move {
        let (mut s, mut r) = server.accept_bi().await.unwrap();
        let req = r.read_to_end(100).await.unwrap();
        let shutdown = {
            let server = server.clone();
            tokio::spawn(async move { server.shutdown(VarInt::from_u32(0), b"done").await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        s.write_all(&req).await.unwrap();
        s.finish().unwrap();
        drop((s, r));
        shutdown.await.unwrap()
    });
    assert_eq!(recv.read_to_end(100).await.unwrap(), b"req");
    drop((send, recv));
    srv.await.unwrap().expect("graceful shutdown");
    assert!(matches!(
        client.closing().await,
        SessionError::ApplicationClosed { remote: true, .. }
    ));
}

#[tokio::test]
async fn shutdown_after_tcp_echo_drains_with_live_handles() {
    use tokio::net::{TcpListener, TcpStream};

    let watchdog = Duration::from_secs(10);
    tokio::time::timeout(watchdog, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client_socket, server_socket) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut config = Config::default();
        config.test_hooks().linger_timeout = Some(2 * watchdog);
        let (client, server) = tokio::join!(
            Session::start(
                PipeIo::from_tcp(client_socket.unwrap()),
                zmux::Role::Client,
                config.clone()
            ),
            Session::start(
                PipeIo::from_tcp(server_socket.unwrap().0),
                zmux::Role::Server,
                config
            ),
        );
        let (client, server) = (client.unwrap(), server.unwrap());
        let (mut send, mut recv) = client.open_bi(None).await.unwrap();
        send.write_all(b"echo before close").await.unwrap();
        send.finish().unwrap();
        let (mut reply, mut input) = server.accept_bi().await.unwrap();
        let mut echo = [0; 4];
        AsyncReadExt::read_exact(&mut input, &mut echo)
            .await
            .unwrap();
        reply.write_all(&echo).await.unwrap();
        reply.finish().unwrap();
        assert_eq!(recv.read_to_end(8).await.unwrap(), b"echo");
        send.stopped().await.unwrap();
        reply.stopped().await.unwrap();

        let read_drain = async {
            let expected = SessionError::ApplicationClosed {
                code: VarInt::ZERO,
                reason: Bytes::new(),
                remote: true,
            };
            assert_eq!(server.closing().await, expected);
            let mut closed = std::pin::pin!(server.closed());
            std::future::poll_fn(|cx| {
                assert!(
                    closed.as_mut().poll(cx).is_pending(),
                    "the unread request holds the read drain"
                );
                std::task::Poll::Ready(())
            })
            .await;
            assert_eq!(input.read_to_end(32).await.unwrap(), b" before close");
            assert_eq!(closed.await, expected);
        };
        let (shutdown, ()) = tokio::join!(client.shutdown(VarInt::ZERO, b""), read_drain);
        shutdown.unwrap();
        assert_eq!(
            client.closed().await,
            SessionError::ApplicationClosed {
                code: VarInt::ZERO,
                reason: Bytes::new(),
                remote: false,
            }
        );
        // FIN completion and reading EOF release the drain even with live handles.
        drop((send, recv, reply, input));
    })
    .await
    .expect("TCP shutdown and read drain complete");
}

#[tokio::test]
async fn ping_measures_rtt() {
    let (client, _server) = pair().await;
    // In-memory pipes report no carrier RTT: the first record carried a
    // QX_PING request already; another one measures again, and concurrent
    // calls join the outstanding request.
    let (a, b) = tokio::join!(client.observation().ping(), client.observation().ping());
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(client.info().rtt.is_some());
    assert!(a <= Duration::from_secs(1) && b <= Duration::from_secs(1));
    let _ = client.close(VarInt::ZERO, b"").await;
    assert!(client.observation().ping().await.is_err());
}

#[tokio::test]
async fn async_read_write_traits() {
    let (client, server) = pair().await;
    let srv = tokio::spawn(async move {
        let (mut s, mut r) = server.accept_bi().await.unwrap();
        let mut buf = Vec::new();
        AsyncReadExt::read_to_end(&mut r, &mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.shutdown().await.unwrap();
        server
    });
    let (mut s, mut r) = client.open_bi(None).await.unwrap();
    AsyncWriteExt::write_all(&mut s, b"through traits")
        .await
        .unwrap();
    AsyncWriteExt::shutdown(&mut s).await.unwrap();
    let mut buf = Vec::new();
    AsyncReadExt::read_to_end(&mut r, &mut buf).await.unwrap();
    assert_eq!(buf, b"through traits");
    let _server = srv.await.unwrap();
}

#[tokio::test]
async fn echo_over_tcp() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let session = Session::start(PipeIo::from_tcp(tcp), zmux::Role::Server, Config::default())
            .await
            .unwrap();
        let (mut s, mut r) = session.accept_bi().await.unwrap();
        let data = r.read_to_end(1 << 24).await.unwrap();
        s.write_all(&data).await.unwrap();
        s.finish().unwrap();
        s.stopped().await.unwrap();
        session
    });
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let client = Session::start(PipeIo::from_tcp(tcp), zmux::Role::Client, Config::default())
        .await
        .unwrap();
    let (mut s, mut r) = client.open_bi(None).await.unwrap();
    let data: Vec<u8> = (0..3_000_000u32).map(|i| i as u8).collect();
    s.write_chunk(zmux::Chunk::from(data.clone()))
        .await
        .unwrap();
    s.finish().unwrap();
    assert_eq!(r.read_to_end(1 << 24).await.unwrap(), data);
    let _session = srv.await.unwrap();
}

#[test]
fn blocking_echo_over_tcp() {
    use std::io::{Read, Write};
    use zmux::blocking;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let session = blocking::Session::start(
            blocking::PipeIo::from_tcp(tcp),
            zmux::Role::Server,
            Config::default(),
        )
        .unwrap();
        let (mut s, mut r) = session.accept_bi().unwrap();
        let mut data = Vec::new();
        Read::read_to_end(&mut r, &mut data).unwrap();
        Write::write_all(&mut s, &data).unwrap();
        s.finish().unwrap();
        s.stopped().unwrap();
        session
    });
    let tcp = std::net::TcpStream::connect(addr).unwrap();
    let client = blocking::Session::start(
        blocking::PipeIo::from_tcp(tcp),
        zmux::Role::Client,
        Config::default(),
    )
    .unwrap();
    let (mut s, mut r) = client.open_bi(None).unwrap();
    let data: Vec<u8> = (0..2_000_000u32).map(|i| (i * 7) as u8).collect();
    Write::write_all(&mut s, &data).unwrap();
    s.finish().unwrap();
    let mut back = Vec::new();
    Read::read_to_end(&mut r, &mut back).unwrap();
    assert_eq!(back, data);
    let session = srv.join().unwrap();
    client.abort(VarInt::from_u32(3), b"");
    assert!(matches!(
        session.closing(),
        Ok(SessionError::ApplicationClosed { remote: true, .. })
    ));
}

#[test]
fn blocking_read_timeout() {
    use zmux::blocking;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        blocking::Session::start(
            blocking::PipeIo::from_tcp(tcp),
            zmux::Role::Server,
            Config::default(),
        )
        .unwrap()
    });
    let tcp = std::net::TcpStream::connect(addr).unwrap();
    let client = blocking::Session::start(
        blocking::PipeIo::from_tcp(tcp),
        zmux::Role::Client,
        Config::default(),
    )
    .unwrap();
    let server = srv.join().unwrap();
    let (mut s, _r) = client.open_bi(None).unwrap();
    s.write_all(b"x").unwrap();
    let (_ss, mut sr) = server.accept_bi().unwrap();
    let mut b = [0u8; 4];
    assert_eq!(sr.read(&mut b).unwrap(), Some(1));
    sr.set_read_timeout(Some(Duration::from_millis(50)));
    assert_eq!(sr.read(&mut b), Err(blocking::WaitError::TimedOut));
}

/// Whether `f` completes on one more poll.
async fn ready_now<F: Future>(f: &mut std::pin::Pin<&mut F>) -> bool {
    std::future::poll_fn(|cx| std::task::Poll::Ready(f.as_mut().poll(cx).is_ready())).await
}

/// An opened stream is invisible to the peer until its first frame: after
/// a ping round trip (a sync point: whatever the opener sent before it has
/// reached the peer) the peer's accept is still pending, and it completes
/// once an empty flush or the first byte sends the opening frame.
#[tokio::test]
async fn an_opened_stream_stays_invisible_until_its_first_frame() {
    let (client, server) = pair().await;

    let (flushed, _r) = client.open_bi(None).await.unwrap();
    client.observation().ping().await.unwrap();
    let mut accept = std::pin::pin!(server.accept_bi());
    assert!(
        !ready_now(&mut accept).await,
        "an unwritten stream is visible"
    );
    flushed.flush().await.unwrap();
    client.observation().ping().await.unwrap();
    assert!(
        ready_now(&mut accept).await,
        "a flushed stream is invisible"
    );

    let (mut written, _r2) = client.open_bi(None).await.unwrap();
    client.observation().ping().await.unwrap();
    let mut accept = std::pin::pin!(server.accept_bi());
    assert!(
        !ready_now(&mut accept).await,
        "an unwritten stream is visible"
    );
    written.write_all(b"x").await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), accept)
        .await
        .expect("accept after a write")
        .unwrap();
}

#[tokio::test]
async fn chunked_io_and_received_reset() {
    let (client, server) = pair().await;
    let (mut send, _recv) = client.open_bi(None).await.unwrap();
    let id = send.pin_id().unwrap();
    let mut chunks = [
        zmux::Chunk::from_static(b"one "),
        zmux::Chunk::new(),
        zmux::Chunk::from(vec![7u8; 100_000]),
    ];
    let w = send.write_chunks(&mut chunks).await.unwrap();
    assert!(w.bytes > 0);
    let (_ssend, mut srecv) = server.accept_bi().await.unwrap();
    assert_eq!(srecv.pin_id().unwrap(), id);
    let mut got = 0;
    let mut bufs = vec![zmux::Chunk::new(); 4];
    while got < w.bytes {
        let n = srecv.read_chunks(&mut bufs).await.unwrap().unwrap();
        got += bufs[..n].iter().map(zmux::Chunk::len).sum::<usize>();
    }
    send.reset(VarInt::from_u32(3)).unwrap();
    assert_eq!(srecv.received_reset().await, Ok(Some(VarInt::from_u32(3))));
    // A finished stream reports no reset.
    let (mut send2, _r2) = client.open_bi(None).await.unwrap();
    send2.write_all(b"done").await.unwrap();
    send2.finish().unwrap();
    let (_s, mut r) = server.accept_bi().await.unwrap();
    assert_eq!(r.read_to_end(10).await.unwrap(), b"done");
    assert_eq!(r.received_reset().await, Ok(None));
}

/// A configuration that offers multipath without
/// join credentials, or a session accepted without a listener (which
/// cannot accept joins) that offers it, is refused at once instead of
/// running silently on one pipe.
#[tokio::test]
async fn multipath_configuration_errors_are_reported() {
    let mut no_auth = Config::default();
    no_auth.multipath.steady_attachments = 8;
    let (a, _b) = tokio::io::duplex(1024);
    assert!(matches!(
        Session::start(PipeIo::new(a), zmux::Role::Client, no_auth).await,
        Err(zmux::ConnectError::InvalidConfig(_))
    ));
    let (_a, b) = tokio::io::duplex(1024);
    let psk = zmux::PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"a pre-shared key of 32 bytes....")),
        ..Default::default()
    };
    assert!(matches!(
        Session::start(PipeIo::new(b), zmux::Role::Server, Config::multipath(psk)).await,
        Err(zmux::ConnectError::InvalidConfig(_))
    ));
}

/// Secret Flags state a choice and never negotiate it: flags
/// that differ close the session with `TRANSPORT_PARAMETER_ERROR`. (A side without a source
/// is the trace `multipath.negotiation.no_secret_source`.)
#[tokio::test]
async fn secret_flags_that_differ_close_the_session() {
    let (a, b) = tokio::io::duplex(256 * 1024);
    let psk = zmux::PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"a pre-shared key of 32 bytes....")),
        ..Default::default()
    };
    let listener = zmux::Listener::new(
        Config::multipath(zmux::PipeAuth {
            exporter: true,
            ..Default::default()
        }),
        zmux::ListenerConfig::default(),
    )
    .expect("valid listener configuration");
    let l = listener.clone();
    tokio::spawn(async move {
        l.handle_pipe(
            PipeIo::new(b).with_exporter(|_, _, out| {
                out.fill(1);
                true
            }),
            zmux::PipeHint::default(),
        )
        .await
    });
    let client = Session::start(PipeIo::new(a), zmux::Role::Client, Config::multipath(psk)).await;
    if let Ok(client) = client {
        let e = tokio::time::timeout(Duration::from_secs(5), client.closing())
            .await
            .expect("closed");
        assert!(
            matches!(
                e,
                SessionError::TransportClosed { code, .. }
                    if code == zmux::TransportErrorCode::TRANSPORT_PARAMETER_ERROR
            ),
            "{e:?}"
        );
    }
}

/// A graceful shutdown that is cancelled (here by a
/// timeout while a stream keeps it waiting) closes the session at once,
/// with its code and reason.
#[tokio::test]
async fn a_cancelled_shutdown_closes_at_once() {
    let (client, server) = pair().await;
    let (mut send, _recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"open").await.unwrap();
    let r = tokio::time::timeout(
        Duration::from_millis(50),
        client.shutdown(VarInt::from_u32(7), b"bye"),
    )
    .await;
    assert!(r.is_err(), "the open stream holds the shutdown");
    let e = tokio::time::timeout(Duration::from_secs(5), server.closing())
        .await
        .expect("closed at once");
    assert!(
        matches!(e, SessionError::ApplicationClosed { code, remote: true, .. } if code == VarInt::from_u32(7)),
        "{e:?}"
    );
}

/// The tracer is
/// told the session's start, its events in order, and its end last.
#[tokio::test]
async fn the_tracer_sees_events_in_order_and_the_end_last() {
    #[derive(Default)]
    struct Log(std::sync::Mutex<Vec<String>>);
    impl zmux::Tracer for Log {
        fn trace(&self, _: zmux::SessionId, record: &zmux::TraceRecord) {
            let name = match record {
                zmux::TraceRecord::Established => "established",
                zmux::TraceRecord::Event(zmux::SessionEvent::GoAwayReceived(_)) => "goaway",
                zmux::TraceRecord::Closed(_) => "closed",
                // Comes with a measurement, at any time.
                zmux::TraceRecord::Event(zmux::SessionEvent::PipeQualityChanged { .. }) => return,
                _ => "other",
            };
            self.0.lock().unwrap().push(name.into());
        }
    }
    let log = std::sync::Arc::new(Log::default());
    let mut config = Config::default();
    config.hooks.tracer = Some(log.clone());
    let (client, server) = pair_with(config, Config::default()).await;
    server.shutdown(VarInt::ZERO, b"").await.unwrap();
    client.closing().await;
    let done = || log.0.lock().unwrap().last().map(String::as_str) == Some("closed");
    for _ in 0..500 {
        if done() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(*log.0.lock().unwrap(), ["established", "goaway", "closed"]);
}

/// With `protocols` on both ends, the session's
/// protocol is the accepting side's most preferred one that both list.
#[tokio::test]
async fn protocols_negotiate_the_accepting_sides_preference() {
    let mut client = Config::default();
    client.runtime.protocols = Some(vec!["b".into(), "a".into()]);
    let mut server = Config::default();
    server.runtime.protocols = Some(vec!["c".into(), "a".into(), "b".into()]);
    let (client, server) = pair_with(client, server).await;
    assert_eq!(client.info().protocol.as_deref(), Some("a"));
    assert_eq!(server.info().protocol.as_deref(), Some("a"));
    let (c, s) = pair().await;
    assert_eq!((c.info().protocol, s.info().protocol), (None, None));
}

#[tokio::test]
async fn a_shaper_pads_the_records_of_a_session() {
    use std::sync::Arc;
    use zmux::shaping::{Caps, Factory, RecordPlan, RecordView, RuntimeReason, Shaper};
    struct Pad;
    impl Shaper for Pad {
        fn capabilities(&self) -> Caps {
            Caps::PLAN
        }
        fn sample_record(&mut self, _: &RecordView) -> RecordPlan {
            let mut plan = RecordPlan::default();
            plan.pad_to = 1000;
            plan
        }
    }
    struct F;
    impl Factory for F {
        fn shaper(&self, _: &zmux::shaping::ShapedPipe) -> Option<Box<dyn Shaper>> {
            Some(Box::new(Pad))
        }
    }
    let (client, server) = pair().await;
    client
        .shaping()
        .set_shaper(Some(Arc::new(F)), None)
        .unwrap();
    let (mut send, _recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"0123456789").await.unwrap();
    send.finish().unwrap();
    let (_s, mut recv) = server.accept_bi().await.unwrap();
    assert_eq!(recv.read_to_end(100).await.unwrap(), b"0123456789");
    // The peer has received the FIN. Wait for the local writer to report
    // completion before reading the ledger, including when the carrier woke
    // the peer before returning from its write.
    let _ = client.close(VarInt::ZERO, b"").await;
    let st = client.shaping().stats();
    // The built-in budget has no cover account.
    assert!(st.account("cover").is_none(), "{st:?}");
    let ongoing = st.account("ongoing").expect("the built-in window");
    assert_eq!(ongoing.consumed_bytes, 540, "{st:?}");
    assert_eq!(ongoing.balance, Some(540), "{st:?}");
    assert!(
        st.runtime_reasons[RuntimeReason::OverheadLimit as usize] > 0,
        "{st:?}"
    );
}

/// Delays the first record of each pipe it shapes, or every record.
fn first_delay(all: bool) -> std::sync::Arc<dyn zmux::shaping::Factory> {
    use zmux::shaping::{Caps, RecordPlan, RecordView, Shaper};
    struct D {
        all: bool,
    }
    impl Shaper for D {
        fn capabilities(&self) -> Caps {
            Caps::PLAN
        }
        fn sample_record(&mut self, v: &RecordView) -> RecordPlan {
            let mut plan = RecordPlan::default();
            if v.seq == 0 || self.all {
                plan.delay = Duration::from_millis(20);
            }
            plan
        }
    }
    std::sync::Arc::new(move |_: &zmux::shaping::ShapedPipe| {
        Some(Box::new(D { all }) as Box<dyn Shaper>)
    })
}

fn first_delay_config(all: bool) -> Config {
    let mut c = Config::default();
    c.shaping.shaper = Some(first_delay(all));
    c
}

/// A shaping delay of the first record of the bootstrap pipe, from the
/// session's creation (`ShapingConfig::shaper`), holds the transport parameters,
/// which still lead the pipe once it ends: both ends establish and echo.
#[tokio::test]
async fn a_delayed_first_record_keeps_the_parameters_first() {
    for all in [false, true] {
        let run = async {
            let (client, server) =
                pair_with(first_delay_config(all), first_delay_config(all)).await;
            let echo = tokio::spawn(async move {
                let (mut send, mut recv) = server.accept_bi().await.unwrap();
                let data = recv.read_to_end(1 << 20).await.unwrap();
                send.write_all(&data).await.unwrap();
                send.finish().unwrap();
                send.stopped().await.unwrap();
                server
            });
            let (mut send, mut recv) = client.open_bi(None).await.unwrap();
            send.write_all(b"hello").await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(1 << 20).await.unwrap(), b"hello");
            let _server = echo.await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .unwrap_or_else(|_| panic!("all={all}: timed out"));
    }
}

/// [`a_delayed_first_record_keeps_the_parameters_first`] on the blocking
/// driver.
#[test]
fn blocking_a_delayed_first_record_keeps_the_parameters_first() {
    use std::io::{Read, Write};
    use zmux::blocking;
    for all in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let session = blocking::Session::start(
                blocking::PipeIo::from_tcp(tcp),
                zmux::Role::Server,
                first_delay_config(all),
            )
            .unwrap();
            let (mut s, mut r) = session.accept_bi().unwrap();
            let mut data = Vec::new();
            Read::read_to_end(&mut r, &mut data).unwrap();
            Write::write_all(&mut s, &data).unwrap();
            s.finish().unwrap();
            s.stopped().unwrap();
            session
        });
        let tcp = std::net::TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let client = blocking::Session::start(
            blocking::PipeIo::from_tcp(tcp),
            zmux::Role::Client,
            first_delay_config(all),
        )
        .unwrap();
        let (mut s, mut r) = client.open_bi(None).unwrap();
        r.set_read_timeout(Some(Duration::from_secs(10)));
        Write::write_all(&mut s, b"hello").unwrap();
        s.finish().unwrap();
        let mut back = Vec::new();
        Read::read_to_end(&mut r, &mut back).unwrap();
        assert_eq!(back, b"hello", "all={all}");
        let _session = srv.join().unwrap();
        let _ = client.close(VarInt::ZERO, b"");
    }
}

/// The session's application byte counts are those of
/// its meter, streams and datagrams together.
#[tokio::test]
async fn session_stats_report_the_meter() {
    let (client, server) = pair_with(datagram_config(), datagram_config()).await;
    let (mut send, _recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"hello").await.unwrap();
    send.finish().unwrap();
    let (_s, mut r) = server.accept_bi().await.unwrap();
    assert_eq!(r.read_to_end(1 << 10).await.unwrap(), b"hello");
    client
        .try_send_datagram(
            Bytes::from_static(b"dgram"),
            zmux::DatagramSendOptions::default(),
        )
        .unwrap();
    assert_eq!(server.receive_datagram().await.unwrap(), &b"dgram"[..]);
    let (c, s) = (client.stats(), server.stats());
    assert_eq!((c.send.bytes_written, c.datagrams.bytes_sent), (5, 5));
    assert_eq!((s.receive.bytes_read, s.datagrams.bytes_read), (5, 5));
    let m = server.meter().get();
    assert_eq!(
        (
            s.send.bytes_written,
            s.receive.bytes_read,
            s.datagrams.bytes_sent,
            s.datagrams.bytes_read
        ),
        (
            m.bytes_written,
            m.bytes_read,
            m.datagram_bytes_sent,
            m.datagram_bytes_received
        )
    );
}

#[tokio::test(start_paused = true)]
async fn late_stream_meter_includes_prior_io_and_follows_both_parts() {
    let (client, server) = pair().await;
    let (mut send, recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"first").await.unwrap();
    let (_, mut peer) = server.accept_bi().await.unwrap();
    peer.read_exact(&mut [0; 5]).await.unwrap();
    let meter = recv.meter().clone();
    assert_eq!(meter.bytes_written(), 5);
    let handle = send.handle();
    assert!(std::sync::Arc::ptr_eq(&meter, handle.meter()));
    send.write_all(b"more").await.unwrap();
    send.finish().unwrap();
    assert_eq!(peer.read_to_end(4).await.unwrap(), b"more");
    drop((send, recv));
    assert_eq!(meter.bytes_written(), 9);
    assert_eq!(handle.stats().send.unwrap().bytes_written, 9);
}

/// A handle that outlives its stream (the sending part
/// of a rejected stream) keeps reading the final statistics.
#[tokio::test(start_paused = true)]
async fn stream_stats_stay_after_release() {
    let (client, server) = pair().await;
    let (mut send, _recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"abc").await.unwrap();
    send.finish().unwrap();
    let (keep, recv) = server.accept_bi().await.unwrap();
    while keep.stats().receive.unwrap().bytes_received < 3 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    recv.reject().unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while server.stats().streams.active != 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the session released the stream");
    let receive = keep.stats().receive.unwrap();
    assert_eq!((receive.bytes_received, receive.bytes_read), (3, 0));
}

/// A snapshot carries the time it was taken, not that of the session's
/// latest input.
#[tokio::test]
async fn pipe_stats_are_taken_at_the_current_time() {
    let (client, _server) = pair().await;
    let (mut send, _recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"x").await.unwrap();
    tokio::time::sleep(Duration::from_millis(1)).await;
    let wait = Duration::from_millis(200);
    tokio::time::sleep(wait).await;
    let st = client.snapshot().pipes.remove(0);
    let since = st.at - st.last_traffic_at.expect("a live pipe");
    assert!(since >= wait, "{since:?}");
    let one = client.pipes()[0].stats();
    assert!(one.at - one.last_traffic_at.unwrap() >= wait);
}

/// An open that waits for stream credit is counted once in
/// `stream_credit_waits`, however long it waits; an open with credit is not.
#[tokio::test]
async fn opens_waiting_for_stream_credit_are_counted() {
    let mut server = Config::default();
    // No bidirectional credit: every bidirectional open waits.
    server.max_incoming_streams = 0;
    let (client, _srv) = pair_with(Config::default(), server).await;
    client.open_uni(None).await.unwrap();
    assert_eq!(client.stats().streams.open_waits, 0);
    let waiting = {
        let c = client.clone();
        tokio::spawn(async move { c.open_bi(None).await.map(|_| ()) })
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        while client.stats().streams.open_waits == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the waiting open was not counted");
    // Woken again (another command), it is not counted twice.
    client.open_uni(None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(client.stats().streams.open_waits, 1);
    waiting.abort();
}

/// The negotiation results that are reported by
/// their own calls: establishment, QMux version, TLS state, DATAGRAM and
/// `RESET_STREAM_AT` support per side, pipe acknowledgement and resume.
#[tokio::test]
async fn negotiation_results_are_reported() {
    let (a, b) = tokio::io::duplex(256 * 1024);
    let tls = zmux::TlsState::new(Some(b"app".to_vec()), Some("example.test".into()));
    let reported = tls.clone();
    let server_io = PipeIo::new(b).with_terminated_tls(move || Some(reported.clone()));
    let server = tokio::spawn(Session::start(
        server_io,
        zmux::Role::Server,
        datagram_config(),
    ));
    let client = Session::start(PipeIo::new(a), zmux::Role::Client, Config::default())
        .await
        .expect("connect");
    let server = server.await.unwrap().expect("accept");
    server.established().await.unwrap();
    for s in [&client, &server] {
        assert!(s.info().is_established);
        assert_eq!(s.info().qmux_version, "draft-02");
        let sup = s.info().reset_stream_at_support;
        assert_eq!((sup.local, sup.peer), (true, true));
        // Pipe acknowledgement is on by default; resume needs multipath.
        assert!(s.info().pipe_ack_in_use);
        assert!(!s.info().resume_in_use);
        assert!(!s.info().is_plain_qmux_peer);
    }
    assert_eq!(server.info().tls, Some(tls));
    assert_eq!(client.info().tls, None);
    let sup = server.info().datagram_support;
    assert_eq!((sup.local, sup.peer), (true, false));
    let sup = client.info().datagram_support;
    assert_eq!((sup.local, sup.peer), (false, true));
}

/// A session without multipath has no epoch.
#[tokio::test]
async fn a_single_pipe_session_has_no_epoch() {
    let (client, server) = pair().await;
    client.established().await.unwrap();
    assert_eq!(client.security().epoch(), None);
    assert_eq!(server.security().epoch(), None);
}

#[tokio::test(start_paused = true)]
async fn z19_prefix_uses_the_entire_logical_remainder() {
    use zmux::{Attribution::Core, ReserveError};
    let (client, _server) = pair().await;
    let (send, _) = client.open_bi(None).await.unwrap();
    send.set_send_buffer(16_384).unwrap();
    let hold = send
        .try_reserve(16_384 - 6, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    let before = client.diagnostics().memory.reserved_uncommitted;
    for result in [
        send.try_reserve(10, 0, Core, &zmux::WriteOptions::default()),
        send.try_reserve_prefix(10, 7, 0, Core, &zmux::WriteOptions::default()),
    ] {
        assert!(matches!(result, Err(ReserveError::Exhausted)));
    }
    assert!(matches!(
        send.try_reserve_prefix(6, 7, 0, Core, &zmux::WriteOptions::default()),
        Err(ReserveError::Impossible)
    ));
    assert_eq!(client.diagnostics().memory.reserved_uncommitted, before);
    let grant = send
        .try_reserve_prefix(10, 1, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    assert_eq!(grant.len(), 6);
    assert_eq!(client.diagnostics().memory.reserved_uncommitted, before + 6);
    assert_eq!(client.stats().send.bytes_unsent, 0);
    assert!(matches!(
        send.try_reserve_prefix(1, 0, 0, Core, &zmux::WriteOptions::default()),
        Err(ReserveError::Impossible)
    ));
    drop(grant);
    let grant = send
        .try_reserve_prefix(usize::MAX, 6, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    assert_eq!(grant.commit_copy(b"0123456789"), 6);
    drop(hold);
    assert_eq!(client.diagnostics().memory.reserved_uncommitted, 0);
}

/// Limits `budget` to what is used and holds on `spare` what its session
/// may write even then: the next writes see the room of the budget alone,
/// until something of the session returns.
fn take_send_space(
    spare: &zmux::SendStream,
    budget: &zmux::MemoryBudget,
) -> zmux::WriteReservation {
    let options = zmux::WriteOptions::default();
    let reserve = |len| spare.try_reserve(len, 0, zmux::Attribution::Core, &options);
    // The first grants also return what the session keeps for reuse.
    while budget.limit() != Some(budget.used()) {
        budget.set_limit(Some(budget.used()));
        drop(reserve(1));
    }
    let largest = (0..20).rev().fold(0, |len, bit| {
        let next = len + (1 << bit);
        if reserve(next).is_ok() { next } else { len }
    });
    let grant = reserve(largest).unwrap();
    assert!(reserve(1).is_err());
    grant
}

#[tokio::test(start_paused = true)]
async fn z19_prefix_funds_compact_payload_overhead_and_each_piece() {
    use zmux::{Attribution::Asyncio, MemoryBudget, WriteOptions};
    let budget = MemoryBudget::new(None);
    let mut cfg = Config::default();
    cfg.memory_budget = Some(budget.clone());
    let (client, _server) = pair_with(cfg, Config::default()).await;
    let (spare, _) = client.open_bi(None).await.unwrap();
    let (send, _) = client.open_bi(None).await.unwrap();
    let options = WriteOptions { segments: 2 };
    // Measure the exact price of two compact pieces across a block boundary.
    let exact = send.try_reserve(1025, 51, Asyncio, &options).unwrap();
    let limit = budget.used();
    drop(exact);
    let _space = take_send_space(&spare, &budget);
    budget.set_limit(Some(limit));
    let before = budget.used();
    assert!(
        send.try_reserve_prefix(2048, 1026, 51, Asyncio, &options)
            .is_err()
    );
    assert_eq!(budget.used(), before);
    let mut grant = send
        .try_reserve_prefix(2048, 1, 51, Asyncio, &options)
        .unwrap();
    assert_eq!(grant.len(), 1025);
    assert_eq!(budget.used(), limit);
    assert_eq!(budget.snapshot().asyncio_committed, 1025 + 51);
    grant.mark_queued();
    let first = grant.split_to(1);
    drop(first);
    assert_eq!(budget.snapshot().asyncio_queued, 1024);
    assert_eq!(grant.commit_copy(&[42; 1024]), 1024);
    assert_eq!(budget.snapshot().asyncio_committed, 0);
}

#[tokio::test(start_paused = true)]
async fn z19_prefix_accounts_for_segment_directory_overlap() {
    use zmux::{Attribution::Core, MemoryBudget};
    let budget = MemoryBudget::new(None);
    let mut cfg = Config::default();
    cfg.memory_budget = Some(budget.clone());
    let (client, _server) = pair_with(cfg, Config::default()).await;
    let (spare, _) = client.open_bi(None).await.unwrap();
    let (send, _) = client.open_bi(None).await.unwrap();
    let base = budget.used();
    let _first = send
        .try_reserve(1, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    let first = budget.used();
    let _second = send
        .try_reserve(1, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    let piece = budget.used() - first;
    let directory = first - base - piece;
    let _third = send
        .try_reserve(1, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    let _fourth = send
        .try_reserve(1, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    let used = budget.used();
    let _space = take_send_space(&spare, &budget);
    // A doubled directory must fit alongside its predecessor. After the
    // swap the old directory's space can fund the payload and its root.
    budget.set_limit(Some(used + 2 * directory - 1));
    assert!(
        send.try_reserve_prefix(16_384, 1, 0, Core, &zmux::WriteOptions::default())
            .is_err()
    );
    assert_eq!(budget.used(), used);
    budget.set_limit(Some(used + 2 * directory));
    let grant = send
        .try_reserve_prefix(16_384, 1, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    assert_eq!(grant.len() as u64, directory - (piece - 1));
    assert_eq!(budget.used(), used + 2 * directory);
}

#[tokio::test(start_paused = true)]
async fn z19_prefix_prices_copy_when_a_short_view_would_pin_an_unfunded_root() {
    use zmux::{Attribution::Core, Chunk, MemoryBudget};
    let budget = MemoryBudget::new(None);
    let mut cfg = Config::default();
    cfg.memory_budget = Some(budget.clone());
    let (client, _server) = pair_with(cfg, Config::default()).await;
    let (spare, _) = client.open_bi(None).await.unwrap();
    let (send, _) = client.open_bi(None).await.unwrap();
    let exact = send
        .try_reserve(6, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    let limit = budget.used();
    drop(exact);
    let space = take_send_space(&spare, &budget);
    budget.set_limit(Some(limit));
    let view = Chunk::from(vec![7; 8192]).slice(..10);
    assert!(
        send.try_reserve_chunk_prefix(&view, 7, 0, Core, &zmux::WriteOptions::default())
            .is_err()
    );
    let grant = send
        .try_reserve_chunk_prefix(&view, 1, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    assert_eq!(grant.len(), 6);
    assert_eq!(budget.used(), limit);
    assert_eq!(grant.commit_chunk(view.slice(..6)), 6);
    drop(space);
    assert_eq!(budget.snapshot().reserved_uncommitted, 0);
}

#[tokio::test(start_paused = true)]
async fn z19_prefix_charges_an_immutable_root_once_even_for_a_short_view() {
    use zmux::{Attribution::Asyncio, Chunk, MemoryBudget};
    let budget = MemoryBudget::new(None);
    let mut cfg = Config::default();
    cfg.memory_budget = Some(budget.clone());
    let (client, _server) = pair_with(cfg, Config::default()).await;
    let (spare, _) = client.open_bi(None).await.unwrap();
    let (send, _) = client.open_bi(None).await.unwrap();
    send.set_send_buffer(16_384).unwrap();
    let _hold = send
        .try_reserve(
            16_384 - 12,
            0,
            zmux::Attribution::Core,
            &zmux::WriteOptions::default(),
        )
        .unwrap();
    let view = Chunk::from(vec![7; 8192]).slice(..10);
    let base = budget.used();
    let _space = take_send_space(&spare, &budget);
    assert!(
        send.try_reserve_chunk_prefix(&view, 1, 0, Asyncio, &zmux::WriteOptions::default())
            .is_err()
    );
    assert_eq!(budget.used(), base);
    budget.set_limit(None);
    let first = send
        .try_reserve_chunk_prefix(&view, 1, 0, Asyncio, &zmux::WriteOptions::default())
        .unwrap();
    assert_eq!(first.len(), 10);
    let used = budget.used();
    assert_eq!(budget.snapshot().asyncio_committed, 8192);
    budget.set_limit(Some(used));
    let second = send
        .try_reserve_chunk_prefix(&view, 1, 0, Asyncio, &zmux::WriteOptions::default())
        .unwrap();
    assert_eq!(second.len(), 2);
    assert_eq!(budget.used(), used);
    drop(first);
    assert_eq!(second.commit_chunk(view.slice(..2)), 2);
    assert_eq!(budget.snapshot().asyncio_queued, 0);
}

#[cfg(feature = "test-hooks")]
#[tokio::test(start_paused = true)]
async fn z19_writer_handoff_preserves_one_logical_charge_at_every_cut() {
    use std::sync::Barrier;
    use zmux::{Attribution, MemoryBudget, WriteOptions};
    let budget = MemoryBudget::new(None);
    let mut cfg = Config::default();
    cfg.memory_budget = Some(budget.clone());
    cfg.test_hooks().disable_write_through = true;
    let (client, _server) = pair_with(cfg, Config::default()).await;
    let (send, _) = client.open_bi(None).await.unwrap();
    const N: usize = 16_384;
    send.set_send_buffer(N as u64).unwrap();
    let mut grant = send
        .try_reserve_prefix(
            N * 2,
            1,
            0,
            Attribution::Asyncio,
            &WriteOptions { segments: N / 64 },
        )
        .unwrap();
    assert_eq!(grant.len(), N);
    let start = Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            for _ in 0..N {
                let cut = budget.snapshot();
                assert_eq!(
                    cut.reserved_uncommitted
                        + cut.asyncio_queued
                        + cut.asyncio_flushing
                        + cut.send_buffered,
                    N as u64
                );
            }
        });
        start.wait();
        grant.mark_queued();
        while !grant.is_empty() {
            let mut piece = grant.split_to(64);
            piece.begin_flush();
            assert_eq!(piece.commit_copy(&[7; 64]), 64);
        }
    });
    assert_eq!(budget.snapshot().send_buffered, N as u64);
    assert!(
        send.try_reserve_prefix(1, 1, 0, Attribution::Core, &WriteOptions::default())
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn z19_reservation_split_commit_and_refund() {
    use zmux::{Attribution, MemoryBudget, ReserveError};
    let budget = MemoryBudget::new(Some(24 << 20));
    let mut config = Config::default();
    config.memory_budget = Some(budget.clone());
    let (client, server) = pair_with(config, Config::default()).await;
    let (mut send, _) = client.open_bi(None).await.unwrap();
    send.set_send_buffer(16384).unwrap();
    let overhead = 128;
    let mut lease = send
        .try_reserve(
            16384,
            overhead,
            Attribution::Asyncio,
            &zmux::WriteOptions { segments: 3 },
        )
        .unwrap();
    assert_eq!(client.diagnostics().memory.reserved_uncommitted, 16384);
    assert_eq!(budget.snapshot().asyncio_queued, 0);
    lease.mark_queued();
    assert_eq!(client.diagnostics().memory.reserved_uncommitted, 0);
    assert_eq!(
        client.diagnostics().memory.asyncio_committed,
        16384 + overhead as u64
    );
    assert_eq!(budget.snapshot().asyncio_committed, 16384 + overhead as u64);
    assert_eq!(budget.snapshot().asyncio_queued, 16384);
    assert_eq!(client.stats().send.bytes_unsent, 0);
    assert!(matches!(
        send.try_reserve(1, 0, Attribution::Core, &zmux::WriteOptions::default()),
        Err(ReserveError::Exhausted)
    ));
    let mut prefix = lease.split_to(8);
    prefix.begin_flush();
    prefix.mark_queued();
    let queued = budget.snapshot();
    assert_eq!((queued.asyncio_queued, queued.asyncio_flushing), (16384, 0));
    prefix.begin_flush();
    let cut = budget.snapshot();
    assert_eq!(
        (
            cut.reserved_uncommitted,
            cut.asyncio_queued,
            cut.asyncio_flushing
        ),
        (0, 16376, 8)
    );
    assert_eq!(
        prefix.commit_vectored(&[std::io::IoSlice::new(b"ab"), std::io::IoSlice::new(b"c")]),
        3
    );
    assert_eq!(budget.snapshot().asyncio_queued, 16376);
    let last = lease.split_to(16);
    drop(lease);
    assert_eq!(budget.snapshot().asyncio_committed, 16 + overhead as u64);
    assert_eq!(client.diagnostics().memory.asyncio_queued, 16);
    drop(last);
    assert_eq!(budget.snapshot().asyncio_committed, 0);
    let options = zmux::WriteOptions::default();
    let core = send
        .reserve(4, 0, Attribution::Core, &options)
        .await
        .unwrap();
    assert_eq!(budget.snapshot().reserved_uncommitted, 4);
    assert_eq!(client.diagnostics().memory.reserved_uncommitted, 4);
    drop(core);
    assert_eq!(client.diagnostics().memory.reserved_uncommitted, 0);
    assert_eq!(send.write(b"d").await.unwrap(), 1);
    send.finish().unwrap();
    let (_, mut recv) = server.accept_bi().await.unwrap();
    assert_eq!(recv.read_to_end(4).await.unwrap(), b"abcd");
}

#[tokio::test(start_paused = true)]
async fn z19_close_races_write_commit() {
    use zmux::{Attribution, MemoryBudget};
    let budget = MemoryBudget::new(Some(24 << 20));
    let mut cfg = Config::default();
    cfg.memory_budget = Some(budget.clone());
    let (client, _peer) = pair_with(cfg, Config::default()).await;
    for close_first in [false, true] {
        let (mut send, _read) = client.open_bi(None).await.unwrap();
        let mut lease = send
            .try_reserve(
                64,
                128,
                Attribution::Asyncio,
                &zmux::WriteOptions { segments: 2 },
            )
            .unwrap();
        lease.mark_queued();
        let mut part = lease.split_to(8);
        part.begin_flush();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let commit = tokio::spawn(async move {
            rx.await.unwrap();
            part.commit_copy(b"12345678")
        });
        if close_first {
            send.reset(0u32.into()).unwrap();
        }
        tx.send(()).unwrap();
        assert_eq!(commit.await.unwrap(), if close_first { 0 } else { 8 });
        if !close_first {
            send.reset(0u32.into()).unwrap();
        }
        drop(lease);
        let m = budget.snapshot();
        assert_eq!(
            (
                m.asyncio_queued,
                m.asyncio_flushing,
                m.asyncio_committed,
                m.reserved_uncommitted
            ),
            (0, 0, 0, 0)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn z19_datagram_reservation() {
    let budget = zmux::MemoryBudget::new(Some(24 << 20));
    let mut cfg = datagram_config();
    cfg.memory_budget = Some(budget.clone());
    let (client, server) = pair_with(cfg, datagram_config()).await;
    let (send, _read) = client.open_bi(None).await.unwrap();
    send.pin_id().unwrap();
    let (_write, recv) = server.accept_bi().await.unwrap();
    let before = budget.snapshot().committed;
    let held = send
        .try_reserve_datagram(0, 512, zmux::DatagramSendOptions::default())
        .unwrap();
    budget.set_limit(Some(budget.used()));
    assert!(matches!(
        send.try_reserve_datagram(1, 3, zmux::DatagramSendOptions::default()),
        Err(zmux::PacketError::ResourceExhausted)
    ));
    let mut wait = Box::pin(client.send_datagram_wait(
        Bytes::from_static(b"abc"),
        zmux::DatagramSendOptions::default(),
    ));
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(Future::poll(wait.as_mut(), cx)))
            .await
            .is_pending()
    );
    drop(wait);
    assert_eq!(client.diagnostics().datagrams.refused_for_memory, 1);
    assert_eq!(client.stats().datagrams.dropped_sending, 0);
    drop(held);
    budget.set_limit(Some(24 << 20));
    let p = send
        .try_reserve_datagram(1, 3, zmux::DatagramSendOptions::default())
        .unwrap();
    assert!(budget.snapshot().committed >= before + 3);
    drop(p);
    assert_eq!(budget.snapshot().committed, before);
    let permit = send
        .reserve_datagram(
            5,
            3,
            zmux::DatagramSendOptions::default(),
            zmux::DatagramWait::MemoryOnly,
        )
        .await
        .unwrap();
    budget.set_limit(Some(budget.used()));
    permit.commit_copy(b"abc").unwrap();
    budget.set_limit(Some(24 << 20));
    let got = recv.receive_datagram().await.unwrap();
    assert_eq!(got.context, 5);
    assert_eq!(got.payload.as_ref(), b"abc");
    #[cfg(feature = "test-hooks")]
    tokio::join!(client.wait_quiescent(), server.wait_quiescent());
}

#[tokio::test(start_paused = true)]
async fn z19_datagram_authorizes_context_slot_and_token_once() {
    use std::sync::{Arc, atomic::Ordering::SeqCst};
    use std::task::{Context, Poll};
    use zmux::__private::atomic::AtomicU64;
    struct Tokens(AtomicU64);
    impl zmux::Limiter for Tokens {
        fn poll_acquire(
            &self,
            _: &mut Context<'_>,
            min: u64,
            max: u64,
        ) -> Poll<Result<u64, zmux::LimitError>> {
            Poll::Ready(Ok(self.try_acquire(min, max)))
        }
        fn try_acquire(&self, _: u64, n: u64) -> u64 {
            self.0.fetch_add(n, SeqCst);
            n
        }
        fn refund(&self, n: u64) {
            self.0.fetch_sub(n, SeqCst);
        }
    }
    let limiter = Arc::new(Tokens(AtomicU64::new(0)));
    let mut cfg = datagram_config();
    cfg.datagram.limiter.send = Some(limiter.clone());
    cfg.datagram.send_queue = std::num::NonZeroUsize::new(1);
    let (client, server) = pair_with(cfg, datagram_config()).await;
    let (send, _read) = client.open_bi(None).await.unwrap();
    send.pin_id().unwrap();
    let (_write, recv) = server.accept_bi().await.unwrap();
    let small = send.max_datagram_payload(63).unwrap();
    let wide = send.max_datagram_payload(64).unwrap();
    assert_eq!(small, wide + 1);
    assert!(
        matches!(send.try_reserve_datagram(64, small, zmux::DatagramSendOptions::default()), Err(zmux::PacketError::TooLarge {max}) if max == wide)
    );
    assert_eq!(limiter.0.load(SeqCst), 0);
    let held = send
        .try_reserve_datagram(63, small, zmux::DatagramSendOptions::default())
        .unwrap();
    assert_eq!(limiter.0.load(SeqCst), small as u64);
    assert!(matches!(
        send.try_reserve_datagram(0, 1, zmux::DatagramSendOptions::default()),
        Err(zmux::PacketError::QueueOverflow)
    ));
    assert_eq!(limiter.0.load(SeqCst), small as u64);
    drop(held);
    assert_eq!(limiter.0.load(SeqCst), 0);
    let permit = send
        .try_reserve_datagram(64, 2, zmux::DatagramSendOptions::default())
        .unwrap();
    permit.commit_bytes(Bytes::from_static(b"ok")).unwrap();
    assert_eq!(limiter.0.load(SeqCst), 2);
    let got = recv.receive_datagram().await.unwrap();
    assert_eq!((got.context, got.payload.as_ref()), (64, &b"ok"[..]));
}

#[tokio::test(start_paused = true)]
async fn z19_async_lease_waits_and_refunds_batch_once() {
    use zmux::Attribution;
    let (client, _peer) = pair().await;
    let (send, _read) = client.open_bi(None).await.unwrap();
    send.set_send_buffer(16384).unwrap();
    let overhead = 192;
    let hold = send
        .try_reserve(
            send.send_buffer(),
            0,
            Attribution::Core,
            &zmux::WriteOptions::default(),
        )
        .unwrap();
    let mut pending = Box::pin(send.reserve(
        64,
        overhead,
        Attribution::Asyncio,
        &zmux::WriteOptions { segments: 2 },
    ));
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(Future::poll(pending.as_mut(), cx)))
            .await
            .is_pending()
    );
    drop(hold);
    let mut permit = pending.await.unwrap();
    let first = permit.split_to(32);
    let last = permit.split_to(32);
    drop(first);
    assert_eq!(
        client.diagnostics().memory.asyncio_committed,
        32 + overhead as u64
    );
    drop(last);
    assert_eq!(client.diagnostics().memory.asyncio_committed, 0);
    drop(permit);
    assert_eq!(client.diagnostics().memory.asyncio_queued, 0);
}

#[tokio::test(start_paused = true)]
async fn z19_interleaved_prepaid_segments() {
    use zmux::{Attribution, WriteOptions};
    let budget = zmux::MemoryBudget::new(Some(24 << 20));
    let mut cfg = Config::default();
    cfg.memory_budget = Some(budget.clone());
    let (client, server) = pair_with(cfg, Config::default()).await;
    let (mut send, _) = client.open_bi(None).await.unwrap();
    let before = budget.snapshot().metadata_reserve;
    let options = WriteOptions { segments: 32 };
    let mut a = send
        .try_reserve(32, 0, Attribution::Core, &options)
        .unwrap();
    let mut b = send
        .reserve(32, 51, Attribution::Asyncio, &options)
        .await
        .unwrap();
    b.mark_queued();
    let cut = budget.snapshot();
    assert!(cut.metadata_reserve > before);
    assert_eq!(
        (
            cut.asyncio_committed,
            cut.asyncio_queued,
            cut.reserved_uncommitted
        ),
        (83, 32, 32)
    );
    budget.set_limit(Some(cut.committed));
    let parts: Vec<_> = (0..32).map(|_| (a.split_to(1), b.split_to(1))).collect();
    for (x, y) in parts.into_iter().rev() {
        assert_eq!(y.commit_copy(b"b"), 1);
        assert_eq!(x.commit_copy(b"a"), 1);
    }
    assert_eq!(budget.snapshot().asyncio_committed, 0);
    budget.set_limit(None);
    send.finish().unwrap();
    let (_, mut recv) = server.accept_bi().await.unwrap();
    assert_eq!(recv.read_to_end(64).await.unwrap(), b"ba".repeat(32));
}

#[tokio::test(start_paused = true)]
async fn z19_session_packet_options_before_copy() {
    let budget = zmux::MemoryBudget::new(Some(24 << 20));
    let mut cfg = datagram_config();
    cfg.memory_budget = Some(budget.clone());
    let (client, server) = pair_with(cfg, datagram_config()).await;
    let opts = zmux::DatagramSendOptions {
        urgent: Some(true),
        ..Default::default()
    };
    drop(
        client
            .try_reserve_datagram(1, zmux::DatagramSendOptions::default())
            .unwrap(),
    );
    drop(
        client
            .reserve_datagram(
                1,
                zmux::DatagramSendOptions::default(),
                zmux::DatagramWait::MemoryOnly,
            )
            .await
            .unwrap(),
    );
    drop(client.try_reserve_datagram(2, opts).unwrap());
    let held = client
        .reserve_datagram(3, opts, zmux::DatagramWait::MemoryOnly)
        .await
        .unwrap();
    budget.set_limit(Some(budget.used()));
    held.commit_copy(b"abc").unwrap();
    budget.set_limit(None);
    assert_eq!(&server.receive_datagram().await.unwrap()[..], b"abc");
}

#[tokio::test(start_paused = true)]
async fn z19_concurrent_writer_cancel_before_claim() {
    use zmux::Attribution::Core;
    let budget = zmux::MemoryBudget::new(Some(24 << 20));
    let mut cfg = Config::default();
    cfg.memory_budget = Some(budget.clone());
    let (client, _server) = pair_with(cfg, Config::default()).await;
    let (send, _) = client.open_bi(None).await.unwrap();
    let hold = send
        .try_reserve(65536, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    budget.set_limit(Some(budget.used()));
    let options = zmux::WriteOptions::default();
    let mut first = Box::pin(send.reserve(65536, 0, Core, &options));
    let options = zmux::WriteOptions::default();
    let mut next = std::pin::pin!(send.reserve(65536, 0, Core, &options));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert!(next.as_mut().poll(&mut cx).is_pending());
    drop(hold);
    assert!(
        send.try_reserve(65536, 0, Core, &zmux::WriteOptions::default())
            .is_err()
    );
    assert!(next.as_mut().poll(&mut cx).is_pending());
    drop(first);
    let std::task::Poll::Ready(Ok(grant)) = next.as_mut().poll(&mut cx) else {
        panic!("lost handoff")
    };
    assert_eq!(grant.len(), 65536);
    drop(grant);
    assert_eq!(budget.snapshot().reserved_uncommitted, 0);
}

#[tokio::test(start_paused = true)]
async fn z19_filled_grants_and_owned_bytes() {
    use zmux::Attribution::Core;
    let budget = zmux::MemoryBudget::new(Some(24 << 20));
    let mut cfg = datagram_config();
    cfg.memory_budget = Some(budget.clone());
    #[cfg(feature = "test-hooks")]
    {
        cfg.test_hooks().disable_write_through = true;
    }
    let (client, server) = pair_with(cfg, datagram_config()).await;
    let (mut send, _) = client.open_bi(None).await.unwrap();
    let handle = send.handle();
    let grant = send
        .try_reserve(3, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    assert_eq!(
        grant.commit_with(|b| {
            b[0] = 1;
            Err(5)
        }),
        Err(5)
    );
    assert_eq!(handle.stats().send.unwrap().bytes_written, 0);
    let before = budget.snapshot();
    let grant = client
        .try_reserve_datagram(3, zmux::DatagramSendOptions::default())
        .unwrap();
    let reserved = budget.snapshot();
    assert!(reserved.datagram_metadata > before.datagram_metadata);
    assert_eq!(reserved.datagram_backing - before.datagram_backing, 3);
    assert_eq!(reserved.net_releasable, before.net_releasable);
    let session = client.diagnostics().memory;
    assert_eq!(reserved.datagram_backing, session.datagram_backing);
    assert_eq!(reserved.net_releasable, session.net_releasable);
    assert_eq!(grant.commit_with(|_| Err(4)), Err(4));
    assert_eq!(
        budget.snapshot().datagram_metadata,
        before.datagram_metadata
    );
    for capped in [false, true] {
        let grant = send
            .try_reserve(3, 0, Core, &zmux::WriteOptions::default())
            .unwrap();
        let mut data = Vec::with_capacity(8192);
        data.extend_from_slice(b"abc");
        let before = budget.used();
        if capped {
            budget.set_limit(Some(before));
        }
        assert_eq!(grant.commit_bytes(Bytes::from(data)), 3);
        #[cfg(feature = "test-hooks")]
        assert_eq!(budget.used(), before + if capped { 0 } else { 8189 });
        budget.set_limit(None);
        let dg = client
            .try_reserve_datagram(2, zmux::DatagramSendOptions::default())
            .unwrap();
        let mut packet = Vec::with_capacity(8192);
        packet.extend_from_slice(b"ok");
        let before = budget.snapshot();
        if capped {
            budget.set_limit(Some(before.committed));
        }
        dg.commit_bytes(Bytes::from(packet)).unwrap();
        assert_eq!(
            budget.snapshot().datagram_backing,
            before.datagram_backing + if capped { 0 } else { 8190 }
        );
        budget.set_limit(None);
    }
    assert_eq!(
        send.try_reserve(3, 0, Core, &zmux::WriteOptions::default())
            .unwrap()
            .commit_with(|dst| {
                dst.copy_from_slice(b"xyz");
                Ok::<_, ()>(())
            }),
        Ok(3)
    );
    send.finish().unwrap();
    let (_, mut recv) = server.accept_bi().await.unwrap();
    assert_eq!(recv.read_to_end(9).await.unwrap(), b"abcabcxyz");
    for _ in 0..2 {
        assert_eq!(server.receive_datagram().await.unwrap(), b"ok"[..]);
    }
    drop(send);
    assert_eq!(handle.meter().bytes_written(), 9);
}

#[tokio::test(start_paused = true)]
async fn z19_writer_offer_follows_its_ticket() {
    let budget = zmux::MemoryBudget::new(Some(24 << 20));
    let mut cfg = Config::default();
    cfg.memory_budget = Some(budget.clone());
    let (client, _peer) = pair_with(cfg, Config::default()).await;
    let (spare, _) = client.open_bi(None).await.unwrap();
    let (send, _) = client.open_bi(None).await.unwrap();
    let (other, _) = client.open_bi(None).await.unwrap();
    let hold = other
        .try_reserve(
            65536,
            0,
            zmux::Attribution::Core,
            &zmux::WriteOptions::default(),
        )
        .unwrap();
    let _space = take_send_space(&spare, &budget);
    let mut a = Box::pin(send.write(b"a"));
    let mut b = Box::pin(send.write(b"b"));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(a.as_mut().poll(&mut cx).is_pending());
    assert!(b.as_mut().poll(&mut cx).is_pending());
    drop(hold);
    drop(a);
    assert!(matches!(
        b.as_mut().poll(&mut cx),
        std::task::Poll::Ready(Ok(1))
    ));
    drop(b);
    assert_eq!(send.handle().stats().send.unwrap().bytes_written, 1);
}

#[tokio::test(start_paused = true)]
async fn z19_reservation_cannot_wait_for_its_own_handoff() {
    let (client, _peer) = pair().await;
    let (send, _) = client.open_bi(None).await.unwrap();
    send.set_send_buffer(16384).unwrap();
    let options = zmux::WriteOptions::default();
    let mut f = std::pin::pin!(send.reserve(16385, 0, zmux::Attribution::Core, &options));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(matches!(
        f.as_mut().poll(&mut cx),
        std::task::Poll::Ready(Err(zmux::ReserveError::Impossible))
    ));
    assert_eq!(client.diagnostics().memory.reserved_uncommitted, 0);
    assert!(matches!(
        send.try_reserve(
            1,
            1,
            zmux::Attribution::Core,
            &zmux::WriteOptions::default()
        ),
        Err(zmux::ReserveError::Impossible)
    ));
}

#[tokio::test(start_paused = true)]
async fn z19_open_offer_is_exclusive_and_cancel_safe() {
    use std::task::{Context, Waker};
    let budget = zmux::MemoryBudget::new(Some(24 << 20));
    let mut cfg = Config::default();
    cfg.memory_budget = Some(budget.clone());
    let (client, _server) = pair_with(cfg, Config::default()).await;
    let fixed = budget.used();
    let (send, _recv) = client.open_bi(None).await.unwrap();
    let slot = usize::try_from(budget.used() - fixed).unwrap();
    let hold = send
        .try_reserve(
            slot,
            0,
            zmux::Attribution::Core,
            &zmux::WriteOptions::default(),
        )
        .unwrap();
    let limit = budget.used();
    budget.set_limit(Some(limit));
    let mut first = Box::pin(client.open_bi(None));
    let mut next = std::pin::pin!(client.open_bi(None));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert!(next.as_mut().poll(&mut cx).is_pending());
    drop(hold);
    // The first opener holds the released direction metadata.
    let mut late = std::pin::pin!(client.open_bi(None));
    assert!(late.as_mut().poll(&mut cx).is_pending());
    drop(first);
    assert!(matches!(
        next.as_mut().poll(&mut cx),
        std::task::Poll::Ready(Ok(_))
    ));
    assert!(budget.used() <= limit);
}

#[cfg(feature = "test-hooks")]
#[tokio::test(start_paused = true)]
async fn z19_owner_views_share_stream_and_datagram_payment() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zmux::adapter::ChunkOwner;
    use zmux::{Attribution::Core, Chunk};
    struct Foreign([u8; 6], Arc<AtomicUsize>);
    impl ChunkOwner for Foreign {
        fn as_bytes(&self) -> &[u8] {
            &self.0
        }
        fn capacity(&self) -> usize {
            8192
        }
    }
    impl Drop for Foreign {
        fn drop(&mut self) {
            self.1.fetch_add(1, Ordering::SeqCst);
        }
    }
    let budget = zmux::MemoryBudget::new(Some(24 << 20));
    let mut cfg = datagram_config();
    cfg.memory_budget = Some(budget.clone());
    cfg.test_hooks().disable_write_through = true;
    let (client, server) = pair_with(cfg, datagram_config()).await;
    let (mut send, _) = client.open_bi(None).await.unwrap();
    let dropped = Arc::new(AtomicUsize::new(0));
    let root = Chunk::from_owner(Foreign(*b"abcdef", dropped.clone()));
    assert_eq!(root.backing_capacity(), 8192);
    let first = send
        .try_reserve(3, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    let before = budget.used();
    assert_eq!(first.commit_chunk(root.slice(..3)), 3);
    assert_eq!(budget.used() - before, 8189);
    let second = send
        .try_reserve(3, 0, Core, &zmux::WriteOptions::default())
        .unwrap();
    let p = client
        .try_reserve_datagram(3, zmux::DatagramSendOptions::default())
        .unwrap();
    let q = client
        .try_reserve_datagram(3, zmux::DatagramSendOptions::default())
        .unwrap();
    budget.set_limit(Some(budget.used()));
    assert_eq!(second.commit_chunk(root.slice(3..)), 3);
    p.commit_chunk(root.slice(..3)).unwrap();
    q.commit_chunk(root.slice(3..)).unwrap();
    assert_eq!(budget.snapshot().datagram_backing, 8192);
    drop(root);
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    budget.set_limit(None);
    for packet in [false, true] {
        let data = Chunk::from_owner(Foreign(*b"abcdef", dropped.clone())).slice(..3);
        let drops = dropped.load(Ordering::SeqCst);
        if packet {
            let grant = client
                .try_reserve_datagram(3, zmux::DatagramSendOptions::default())
                .unwrap();
            budget.set_limit(Some(budget.used()));
            grant.commit_chunk(data).unwrap();
        } else {
            let grant = send
                .try_reserve(3, 0, Core, &zmux::WriteOptions::default())
                .unwrap();
            budget.set_limit(Some(budget.used()));
            assert_eq!(grant.commit_chunk(data), 3);
        }
        assert_eq!(dropped.load(Ordering::SeqCst), drops + 1);
        budget.set_limit(None);
    }
    send.finish().unwrap();
    let (_, mut recv) = server.accept_bi().await.unwrap();
    assert_eq!(recv.read_to_end(9).await.unwrap(), b"abcdefabc");
    for data in [b"abc", b"def", b"abc"] {
        assert_eq!(&server.receive_datagram().await.unwrap()[..], data);
    }
    assert_eq!(dropped.load(Ordering::SeqCst), 3);
    assert_eq!(budget.snapshot().datagram_backing, 0);
}

#[cfg(feature = "test-hooks")]
#[tokio::test(start_paused = true)]
async fn z19_one_payload_for_both_commit_paths() {
    use zmux::__private::test_hooks::driver_work;
    use zmux::Attribution::Asyncio;
    let budget = zmux::MemoryBudget::new(None);
    let mut cfg = Config::default();
    cfg.memory_budget = Some(budget.clone());
    cfg.test_hooks().disable_write_through = true;
    let (client, server) = pair_with(cfg, Config::default()).await;
    let (mut send, _read) = client.open_bi(None).await.unwrap();
    let _ = driver_work(&client);
    const N: usize = 16384;
    for copied in [false, true] {
        let before = budget.snapshot();
        let mut grant = send
            .try_reserve(N, 51, Asyncio, &zmux::WriteOptions::default())
            .unwrap();
        grant.mark_queued();
        let peak = budget.snapshot();
        let metadata = peak.metadata_reserve - before.metadata_reserve;
        assert_eq!(peak.committed - before.committed, N as u64 + 51 + metadata);
        assert_eq!(peak.asyncio_committed, N as u64 + 51);
        assert_eq!(peak.asyncio_queued, N as u64);
        budget.set_limit(Some(peak.committed));
        let bytes = Bytes::from(vec![9; N]);
        let alias = copied.then(|| bytes.clone());
        assert_eq!(grant.commit_bytes(bytes), N);
        let after = budget.snapshot();
        assert_eq!(after.committed + 51, peak.committed);
        assert_eq!(
            (
                after.asyncio_committed,
                after.asyncio_queued,
                after.asyncio_flushing
            ),
            (0, 0, 0)
        );
        let stats = driver_work(&client);
        assert_eq!(stats.adopted_bytes, N as u64);
        assert_eq!(stats.copied_bytes, if copied { N as u64 } else { 0 });
        eprintln!(
            "Z19 copied={copied} payload={N} overhead=51 metadata={metadata} peak_delta={}",
            peak.committed - before.committed
        );
        drop(alias);
        budget.set_limit(None);
    }
    send.finish().unwrap();
    let (_, mut recv) = server.accept_bi().await.unwrap();
    assert_eq!(recv.read_to_end(N * 2).await.unwrap(), vec![9; N * 2]);
}

#[cfg(feature = "test-hooks")]
#[tokio::test(start_paused = true)]
async fn z19_weak_owner_broadcast_refunds_after_last_view() {
    use zmux::adapter::{ChunkOwner, WeakChunk};
    use zmux::{Attribution::Core, Chunk};
    struct Message;
    impl ChunkOwner for Message {
        fn as_bytes(&self) -> &[u8] {
            b"multicast"
        }
        fn capacity(&self) -> usize {
            8192
        }
    }
    let budget = zmux::MemoryBudget::new(Some(24 << 20));
    let mut config = datagram_config();
    config.memory_budget = Some(budget.clone());
    config.test_hooks().disable_write_through = true;
    let (a, b) = pair_with(config, datagram_config()).await;
    // Match the final cut: settle the handshake's delayed PIPE_ACK
    // before measuring storage attributable to the views.
    tokio::time::sleep(Duration::from_millis(
        zmux::__private::params::DEFAULT_MAX_ACK_DELAY_MS,
    ))
    .await;
    tokio::join!(a.wait_quiescent(), b.wait_quiescent());
    let root = Chunk::from_owner(Message);
    let index: WeakChunk = root.downgrade();
    let mut writers = Vec::new();
    let before = budget.snapshot().live_unique_backing;
    let mut directories = 0;
    for _ in 0..16 {
        let (send, recv) = a.open_bi(None).await.unwrap();
        // The first reservation also prepays the native directory.
        // The second needs only a root and payload, so the difference
        // is exactly the directory converted to live on submission.
        let start = budget.used();
        let grant = send
            .try_reserve(9, 0, Core, &zmux::WriteOptions::default())
            .unwrap();
        let first = budget.used();
        let extra = send
            .try_reserve(9, 0, Core, &zmux::WriteOptions::default())
            .unwrap();
        let directory = (first - start) - (budget.used() - first);
        assert!(directory > 0);
        drop(extra);
        directories += directory;
        let view = index.upgrade().unwrap();
        assert_eq!(view.as_ptr(), root.as_ptr());
        assert_eq!(grant.commit_chunk(view), 9);
        assert_eq!(
            budget.snapshot().live_unique_backing,
            before + directories + 8192
        );
        writers.push((send, recv));
    }
    let last = root.slice(2..5).into_bytes();
    drop(root);
    for (send, _) in &mut writers {
        send.finish().unwrap();
    }
    for _ in 0..16 {
        let (_, mut recv) = b.accept_bi().await.unwrap();
        assert_eq!(recv.read_to_end(9).await.unwrap(), b"multicast");
    }
    assert_eq!(&index.upgrade().unwrap()[..], b"multicast");
    // Quiesce the peer's delayed PIPE_ACK before measuring the last root.
    tokio::time::sleep(Duration::from_millis(
        zmux::__private::params::DEFAULT_MAX_ACK_DELAY_MS,
    ))
    .await;
    tokio::join!(a.wait_quiescent(), b.wait_quiescent());
    assert_eq!(budget.snapshot().live_unique_backing, before + 8192);
    drop(last);
    assert!(index.upgrade().is_none());
    assert_eq!(budget.snapshot().live_unique_backing, before);
}

#[cfg(feature = "test-hooks")]
#[tokio::test(start_paused = true)]
async fn z19_unfunded_local_stream_is_rejected_before_publication() {
    let budget = zmux::MemoryBudget::new(None);
    let mut cfg = Config::default();
    cfg.memory_budget = Some(budget.clone());
    let (client, _server) = pair_with(cfg, Config::default()).await;
    let base = budget.used();
    let _first = client.open_uni(None).await.unwrap();
    let slot = budget.used() - base;
    let used = budget.used();
    budget.set_limit(Some(used + slot - 1));
    assert!(matches!(
        client.try_open_uni(None),
        Err(OpenError::MemoryBudget)
    ));
    assert_eq!(budget.used(), used);
    budget.set_limit(Some(used + slot));
    let _next = client.try_open_uni(None).unwrap();
    assert_eq!(budget.used(), used + slot);
}

#[cfg(feature = "test-hooks")]
#[tokio::test(start_paused = true)]
async fn z19_broadcast_admits_one_root_before_any_commit() {
    use zmux::adapter::ChunkOwner;
    use zmux::{Attribution::Asyncio, Chunk};
    const COUNT: usize = 1000;
    const MIB: usize = 1 << 20;
    struct Message(Vec<u8>);
    impl ChunkOwner for Message {
        fn as_bytes(&self) -> &[u8] {
            &self.0
        }
        fn capacity(&self) -> usize {
            self.0.capacity()
        }
    }
    let budget = zmux::MemoryBudget::new(None);
    let mut cfg = datagram_config();
    // A send-only endpoint. Measure physical prices independently of
    // the logical room allowed for all aliases.
    cfg.max_incoming_streams = 0;
    cfg.max_incoming_uni_streams = zmux::UniCredit::Limit(0);
    cfg.windows.initial_connection_receive_window = 16 * 1024;
    cfg.windows.send_buffer = (MIB * COUNT) as u64;
    cfg.memory_budget = Some(budget.clone());
    cfg.test_hooks().disable_write_through = true;
    let mut peer = datagram_config();
    peer.memory_budget = Some(zmux::MemoryBudget::new(None));
    peer.max_incoming_uni_streams = zmux::UniCredit::Limit(COUNT as u64);
    let (a, b) = pair_with(cfg, peer).await;
    let mut sends = Vec::with_capacity(COUNT);
    let mut readers = Vec::with_capacity(COUNT);
    let mut slot = None;
    for _ in 0..COUNT {
        let base = budget.snapshot().metadata_reserve;
        let mut send = a.open_uni(None).await.unwrap();
        let charge = budget.snapshot().metadata_reserve - base;
        assert_eq!(charge, *slot.get_or_insert(charge));
        AsyncWriteExt::flush(&mut send).await.unwrap();
        readers.push(b.accept_uni().await.unwrap());
        sends.push(send);
    }
    tokio::join!(a.wait_quiescent(), b.wait_quiescent());
    let before = budget.snapshot();
    let root = Chunk::from_owner(Message(vec![1; MIB]));
    let index = root.downgrade();
    let slots = slot.unwrap() * COUNT as u64;
    assert!(slots > 0 && before.metadata_reserve >= slots);
    let fixed = before.committed - slots;
    // Quote two views, then cancel them before measuring. The first
    // includes the shared root and its owner, the second only a directory.
    let first = sends[0]
        .try_reserve_chunk(&root, 0, Asyncio, &zmux::WriteOptions::default())
        .unwrap();
    let one = budget.used();
    let alias = sends[1]
        .try_reserve_chunk(&root, 0, Asyncio, &zmux::WriteOptions::default())
        .unwrap();
    let directory = budget.used() - one;
    let owner = one - before.committed - directory - MIB as u64;
    drop((alias, first));
    assert_eq!(budget.used(), before.committed);
    let limit = fixed + slots + MIB as u64 + owner + COUNT as u64 * directory;
    budget.set_limit(Some(limit));
    let independent = Chunk::from_owner(Message(vec![1; MIB]));
    let mut grants = Vec::new();
    for s in &sends {
        let mut grant = s
            .try_reserve_chunk(
                &index.upgrade().unwrap(),
                0,
                Asyncio,
                &zmux::WriteOptions::default(),
            )
            .unwrap();
        grant.mark_queued();
        grants.push(grant);
        if grants.len() == 1 {
            assert!(
                sends[1]
                    .try_reserve_chunk(&independent, 0, Asyncio, &zmux::WriteOptions::default())
                    .is_err()
            );
        }
    }
    let peak = budget.snapshot();
    assert_eq!(peak.committed, limit);
    let metadata = peak.metadata_reserve - before.metadata_reserve;
    println!(
        "broadcast fixed={} root={MIB} metadata={metadata} delta={} queued={}",
        before.committed,
        peak.committed - before.committed,
        peak.asyncio_queued
    );
    assert_eq!(peak.committed - before.committed, MIB as u64 + metadata);
    assert_eq!(peak.asyncio_queued, (MIB * COUNT) as u64);
    assert_eq!(peak.asyncio_committed, MIB as u64);
    budget.set_limit(Some(peak.committed));
    for grant in grants {
        assert_eq!(grant.commit_chunk(root.clone()), MIB);
        assert_eq!(budget.used(), peak.committed);
    }
    assert_eq!(budget.snapshot().asyncio_committed, 0);
    assert_eq!(budget.snapshot().asyncio_queued, 0);
    drop(root);
    drop(sends);
    assert!(index.upgrade().is_none());
}

#[cfg(feature = "test-hooks")]
#[tokio::test(start_paused = true)]
async fn z19_bound_packets_and_cancelled_reservations() {
    use zmux::{Attribution::Asyncio, Chunk};
    let budget = zmux::MemoryBudget::new(None);
    let mut cfg = datagram_config();
    cfg.memory_budget = Some(budget.clone());
    cfg.test_hooks().disable_write_through = true;
    let (client, server) = pair_with(cfg, datagram_config()).await;
    let (send, _) = client.open_bi(None).await.unwrap();
    let input = Chunk::from(vec![42; 8192]).slice(0..3);
    let grant = send
        .reserve_chunk(&input, 123, Asyncio, &zmux::WriteOptions::default())
        .await
        .unwrap();
    assert_eq!(budget.snapshot().asyncio_committed, 8192 + 123);
    drop(grant);
    assert_eq!(budget.snapshot().asyncio_committed, 0);
    let packet = client
        .reserve_datagram_chunk(
            &input,
            zmux::DatagramSendOptions::default(),
            zmux::DatagramWait::MemoryOnly,
        )
        .await
        .unwrap();
    let before = budget.used();
    budget.set_limit(Some(before + 1024));
    let other = client
        .try_reserve_datagram_chunk(&input, zmux::DatagramSendOptions::default())
        .unwrap();
    assert!(budget.used() - before < 1024);
    budget.set_limit(Some(budget.used()));
    packet.commit_chunk(input.clone()).unwrap();
    other.commit_chunk(input).unwrap();
    assert_eq!(budget.snapshot().datagram_backing, 8192);
    for _ in 0..2 {
        assert_eq!(&server.receive_datagram().await.unwrap()[..], &[42; 3]);
    }
    assert_eq!(budget.snapshot().datagram_backing, 0);
}

#[tokio::test(start_paused = true)]
async fn a_blocked_writer_gets_released_workspace() {
    released_workspace(false).await;
}

#[tokio::test(start_paused = true)]
async fn a_handle_observes_released_workspace() {
    released_workspace(true).await;
}

async fn released_workspace(by_handle: bool) {
    let budget = zmux::MemoryBudget::new(None);
    let mut config = Config::default();
    config.memory_budget = Some(budget.clone());
    let (a, b) = pair_with(config, Config::default()).await;
    let (spare, _) = a.open_bi(None).await.unwrap();
    let (send, _) = a.open_bi(None).await.unwrap();
    let mut feed = b.open_uni(None).await.unwrap();
    feed.write_all(&[1; 1]).await.unwrap();
    let mut recv = a.accept_uni().await.unwrap();
    let mut data = vec![0; 1 << 16];
    recv.read_exact(&mut data[..1]).await.unwrap();
    feed.write_all(&data).await.unwrap();
    recv.read_exact(&mut data).await.unwrap();
    assert_eq!(budget.snapshot().workspace_in_use, 0);
    let hold = send
        .reserve(
            1 << 17,
            0,
            zmux::Attribution::Core,
            &zmux::WriteOptions::default(),
        )
        .await
        .unwrap();
    let _space = take_send_space(&spare, &budget);
    budget.set_limit(Some(budget.used() + 100));
    let wait = async {
        if by_handle {
            assert!(send.handle().wait_writable().await.unwrap() > 0);
        } else {
            let options = zmux::WriteOptions::default();
            let grant = send.reserve(1 << 16, 0, zmux::Attribution::Core, &options);
            assert_eq!(grant.await.unwrap().len(), 1 << 16);
        }
    };
    let mut wait = std::pin::pin!(wait);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(wait.as_mut().poll(&mut cx).is_pending());
    drop(hold);
    assert_eq!(budget.snapshot().offered_bytes == 0, by_handle);
    assert!(wait.as_mut().poll(&mut cx).is_ready());
}

#[tokio::test(start_paused = true)]
async fn datagram_deadline_refunds_an_offer_before_the_next_poll() {
    use zmux::{DatagramDeadline, DatagramDrop, DatagramError, DatagramSendOptions, PacketError};
    let budget = zmux::MemoryBudget::new(None);
    let mut cfg = datagram_config();
    cfg.memory_budget = Some(budget.clone());
    let (client, _server) = pair_with(cfg, datagram_config()).await;
    let hold = client
        .try_reserve_datagram(1024, DatagramSendOptions::default())
        .unwrap();
    budget.set_limit(Some(budget.used()));
    let options = DatagramSendOptions {
        deadline: Some(DatagramDeadline::After(Duration::from_secs(1))),
        ..DatagramSendOptions::default()
    };
    let mut wait = Box::pin(client.reserve_datagram(64, options, zmux::DatagramWait::MemoryOnly));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(wait.as_mut().poll(&mut cx).is_pending());
    drop(hold);
    assert!(budget.snapshot().offered_bytes > 0);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(matches!(
        wait.await,
        Err(PacketError::Datagram(DatagramError::Dropped(
            DatagramDrop::Deadline
        )))
    ));
    assert_eq!(budget.snapshot().offered_bytes, 0);
}

#[tokio::test(start_paused = true)]
async fn packet_grants_replace_only_on_commit() {
    use zmux::DatagramWait::{MemoryOnly, QueueAndMemory};
    let mut cfg = datagram_config();
    cfg.datagram.send_queue = std::num::NonZeroUsize::new(1);
    let (client, server) = pair_with(cfg, datagram_config()).await;
    let (send, _rx) = client.open_bi(None).await.unwrap();
    send.pin_id().unwrap();
    let (_tx, recv) = server.accept_bi().await.unwrap();
    let old = Bytes::from_static(b"old");
    let chunk = zmux::Chunk::from(b"new".to_vec());
    // Nothing can dequeue on this runtime until the test yields.
    client
        .try_send_datagram(old.clone(), zmux::DatagramSendOptions::default())
        .unwrap();
    {
        let mut waiting = std::pin::pin!(send.reserve_datagram_chunk(
            3,
            &chunk,
            zmux::DatagramSendOptions::default(),
            QueueAndMemory,
        ));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        let mut sending = std::pin::pin!(
            client.send_datagram_wait(old.clone(), zmux::DatagramSendOptions::default())
        );
        assert!(sending.as_mut().poll(&mut cx).is_pending());
    }
    let grant = client
        .try_reserve_datagram(3, zmux::DatagramSendOptions::default())
        .unwrap();
    assert_eq!(grant.commit_with(|_| Err(())), Err(()));
    drop(
        send.reserve_datagram_chunk(3, &chunk, zmux::DatagramSendOptions::default(), MemoryOnly)
            .await
            .unwrap(),
    );
    assert_eq!(server.receive_datagram().await.unwrap(), old);
    client
        .try_send_datagram(old.clone(), zmux::DatagramSendOptions::default())
        .unwrap();
    send.try_reserve_datagram_chunk(3, &chunk, zmux::DatagramSendOptions::default())
        .unwrap()
        .commit_chunk(chunk)
        .unwrap();
    client
        .send_datagram_wait(
            Bytes::from_static(b"last"),
            zmux::DatagramSendOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        recv.receive_datagram().await.unwrap().payload.as_ref(),
        b"new"
    );
    assert_eq!(server.receive_datagram().await.unwrap().as_ref(), b"last");
}

#[tokio::test(start_paused = true)]
async fn a_commit_does_not_evict_for_another_pending_grant() {
    let mut cfg = datagram_config();
    cfg.datagram.send_queue = std::num::NonZeroUsize::new(2);
    let (client, server) = pair_with(cfg, datagram_config()).await;
    let options = zmux::DatagramSendOptions::default();
    client
        .try_send_datagram(Bytes::from_static(b"one"), options)
        .unwrap();
    client
        .try_send_datagram(Bytes::from_static(b"two"), options)
        .unwrap();
    let pending = client.try_reserve_datagram(3, options).unwrap();
    client
        .try_reserve_datagram(3, options)
        .unwrap()
        .commit_copy(b"new")
        .unwrap();
    drop(pending);
    assert_eq!(server.receive_datagram().await.unwrap().as_ref(), b"two");
    assert_eq!(server.receive_datagram().await.unwrap().as_ref(), b"new");
}

#[tokio::test]
async fn peer_close_after_the_reply_preserves_the_local_drain() {
    for _ in 0..200 {
        let (client, server) = pair().await;
        let (mut request, mut response) = client.open_bi(None).await.unwrap();
        request.write_all(b"request").await.unwrap();
        request.finish().unwrap();
        let (mut reply, mut input) = server.accept_bi().await.unwrap();
        assert_eq!(input.read_to_end(16).await.unwrap(), b"request");
        reply.write_all(b"reply").await.unwrap();
        reply.finish().unwrap();
        assert_eq!(response.read_to_end(16).await.unwrap(), b"reply");
        let _ = client.close(VarInt::ZERO, b"").await;
        server.closing().await;
        server.shutdown(VarInt::ZERO, b"").await.unwrap();
        server.closed().await;
        server.shutdown(VarInt::ZERO, b"").await.unwrap();
        client.shutdown(VarInt::ZERO, b"").await.unwrap();
        for end in [&client, &server] {
            assert_eq!(end.stats().drain_outcome, zmux::DrainOutcome::HandedOff);
        }
    }
}

#[tokio::test]
async fn simultaneous_shutdown_preserves_both_finishes() {
    for _ in 0..200 {
        let (client, server) = pair().await;
        let (mut request, mut response) = client.open_bi(None).await.unwrap();
        request.write_all(b"x").await.unwrap();
        request.finish().unwrap();
        let (mut reply, mut input) = server.accept_bi().await.unwrap();
        input.read_to_end(2).await.unwrap();
        reply.write_all(b"y").await.unwrap();
        reply.finish().unwrap();
        let (a, b) = tokio::join!(
            async {
                assert_eq!(response.read_to_end(2).await.unwrap(), b"y");
                client.shutdown(VarInt::ZERO, b"").await
            },
            server.shutdown(VarInt::ZERO, b"")
        );
        a.unwrap();
        b.unwrap();
    }
}

#[tokio::test]
async fn nonzero_peer_close_preserves_the_original_error() {
    for _ in 0..200 {
        let (client, server) = pair().await;
        let _ = client.close(VarInt::from_u32(42), b"bye").await;
        let cause = server.closed().await;
        assert!(
            matches!(&cause,SessionError::ApplicationClosed {code, remote:true,..} if *code==VarInt::from_u32(42))
        );
        assert_eq!(server.shutdown(VarInt::ZERO, b"").await, Err(cause));
        assert_eq!(server.stats().drain_outcome, zmux::DrainOutcome::HandedOff);
    }
}

#[tokio::test]
async fn peer_close_cannot_finish_an_open_sender() {
    for _ in 0..200 {
        let (client, server) = pair().await;
        let mut send = server.open_uni(None).await.unwrap();
        send.write_all(b"not finished").await.unwrap();
        let _ = client.close(VarInt::ZERO, b"").await;
        server.closed().await;
        assert!(matches!(
            server.shutdown(VarInt::ZERO, b"").await,
            Err(SessionError::DrainIncomplete(_))
        ));
        assert_eq!(server.stats().drain_outcome, zmux::DrainOutcome::Incomplete);
    }
}

#[tokio::test]
async fn peer_close_with_flow_control_blocked_output_keeps_the_drain_failure() {
    for _ in 0..200 {
        let mut config = Config::default();
        config.windows.initial_stream_receive_window = 64;
        config.windows.max_stream_receive_window = zmux::Cap::Fixed(64);
        let (client, server) = pair_with(config, Config::default()).await;
        let mut send = server.open_uni(None).await.unwrap();
        send.write_all(&[1; 4096]).await.unwrap();
        send.finish().unwrap();
        let _unread = client.accept_uni().await.unwrap();
        let _ = client.close(VarInt::ZERO, b"").await;
        server.closed().await;
        assert!(matches!(
            server.shutdown(VarInt::ZERO, b"").await,
            Err(SessionError::DrainIncomplete(_))
        ));
        assert_eq!(server.stats().drain_outcome, zmux::DrainOutcome::Incomplete);
    }
}

#[tokio::test]
async fn failed_drain_keeps_the_peer_failure_as_its_source() {
    for _ in 0..200 {
        let (client, server) = pair().await;
        let _open = server.open_uni(None).await.unwrap();
        let _ = client.close(VarInt::from_u32(8), b"rejected").await;
        let cause = server.closed().await;
        assert!(matches!(
            server.shutdown(VarInt::ZERO, b"").await,
            Err(SessionError::WithDrainIncomplete(source, _)) if *source == cause
        ));
    }
}

#[tokio::test]
async fn a_close_counts_what_it_discarded() {
    let mut config = Config::default();
    config.windows.initial_stream_receive_window = 64;
    config.windows.max_stream_receive_window = zmux::Cap::Fixed(64);
    let mut sender = Config::default();
    sender.test_hooks().close_handoff_limit = Some(Duration::from_millis(20));
    let (client, server) = pair_with(config, sender).await;
    let mut send = server.open_uni(None).await.unwrap();
    send.write_all(&[1; 4096]).await.unwrap();
    send.finish().unwrap();
    let _unread = client.accept_uni().await.unwrap();
    let lost = server.close(VarInt::ZERO, b"").await.unwrap_err();
    assert_eq!(lost.unsent_bytes, 4096 - 64);
    assert_eq!(server.stats().unsent_bytes, 4096 - 64);
    assert_eq!(server.close(VarInt::ZERO, b"").await, Err(lost));
}

#[tokio::test]
async fn a_close_that_discarded_nothing_succeeds() {
    let (client, server) = pair().await;
    let mut send = server.open_uni(None).await.unwrap();
    send.write_all(b"taken").await.unwrap();
    // The stream was not finished: only what was written is owed.
    server.close(VarInt::ZERO, b"").await.unwrap();
    assert_eq!(server.stats().unsent_bytes, 0);
    client.closed().await;
}

#[tokio::test]
async fn the_keep_alive_in_force_fits_the_idle_timeout() {
    let mut config = Config::default();
    config.scheduling.liveness.keep_alive_period = Some(Duration::from_secs(25));
    config.timeouts.max_idle_timeout = Some(Duration::from_secs(30));
    let (client, server) = pair_with(config, Config::default()).await;
    assert_eq!(
        client.info().keep_alive_period,
        Some(Duration::from_secs(15))
    );
    drop(server);
}
