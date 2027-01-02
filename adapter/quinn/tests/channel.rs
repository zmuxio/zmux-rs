//! Native datagram routing and capacity on real Quinn connections.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use zmux::adapter::{ChannelReceiver, DatagramChannel};
use zmux::{Config, Session};
use zmux_quinn::{Carrier, Options};

/// Every test has a hard deadline.
const DEADLINE: Duration = Duration::from_secs(60);

struct Quic {
    server: quinn::Endpoint,
    client: quinn::Endpoint,
}

impl Quic {
    /// Endpoints with the carrier's transport configuration; `client_dgrams`
    /// false: the client's connections take no QUIC datagrams.
    fn new(client_dgrams: bool) -> Self {
        let mut transport = Options::default().transport_config();
        if !client_dgrams {
            transport.datagram_receive_buffer_size(None);
        }
        let (server, client) = common::endpoints(
            zmux::next_protos(b""),
            Options::default().transport_config(),
            transport,
        );
        Self { server, client }
    }

    /// A connection to `addr` (the server's own, or a relay's): the
    /// client's end and the server's.
    async fn connect(&self, addr: SocketAddr) -> (quinn::Connection, quinn::Connection) {
        tokio::join!(
            async {
                self.client
                    .connect(addr, "localhost")
                    .unwrap()
                    .await
                    .unwrap()
            },
            async { self.server.accept().await.unwrap().await.unwrap() }
        )
    }
}

fn dgram_config() -> Config {
    let mut c = Config::default();
    c.enable_datagrams = true;
    c
}

/// A session over one QUIC connection: the client's and the server's.
async fn sessions(cc: quinn::Connection, sc: quinn::Connection) -> (Session, Session, Carrier) {
    let client = Carrier::new(cc, &common::adopted_options(Options::default())).unwrap();
    let server = Carrier::new(sc, &common::adopted_options(Options::default())).unwrap();
    let (client, accepted) = open_session(&client, &server).await;
    (client, accepted, server)
}

async fn open_session(client: &Carrier, server: &Carrier) -> (Session, Session) {
    let (client, accepted) = tokio::join!(
        async {
            Session::start(
                client.open_pipe(&[]).await.unwrap(),
                zmux::Role::Client,
                dgram_config(),
            )
            .await
        },
        async {
            Session::start(
                server.accept_pipe().await.unwrap(),
                zmux::Role::Server,
                dgram_config(),
            )
            .await
        },
    );
    (client.unwrap(), accepted.unwrap())
}

#[tokio::test]
async fn borrowed_connections_share_routing_and_leave_close_to_the_host() {
    tokio::time::timeout(DEADLINE, async {
        let quic = Quic::new(true);
        let (host, peer) = quic.connect(quic.server.local_addr().unwrap()).await;
        let options = common::adopted_options(Options::default());
        let server = Carrier::new(peer.clone(), &options).unwrap();
        let (first, second) = tokio::join!(
            Carrier::borrow(&host, &options),
            Carrier::borrow(&host, &options),
        );
        let (first, second) = (first.unwrap(), second.unwrap());
        assert!(std::sync::Arc::ptr_eq(
            first.datagrams(),
            second.datagrams()
        ));
        assert!(first.accept_pipe().await.is_none());
        let different = options
            .clone()
            .with_windows(options.windows.with_lanes(options.windows.lanes + 1));
        assert_eq!(
            Carrier::borrow(&host, &different).await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        let (client_a, peer_a) = open_session(&first, &server).await;
        let (client_b, peer_b) = open_session(&second, &server).await;
        drop((first, second));
        for (session, payload) in [
            (&peer_a, b"first".as_slice()),
            (&peer_b, b"second".as_slice()),
        ] {
            assert!(session.datagram_path().native_payload.is_some());
            session
                .try_send_datagram(
                    Bytes::from_static(payload),
                    zmux::DatagramSendOptions::default(),
                )
                .unwrap();
        }
        let (a, b) = tokio::join!(client_a.receive_datagram(), client_b.receive_datagram());
        assert_eq!(a.unwrap(), b"first".as_slice());
        assert_eq!(b.unwrap(), b"second".as_slice());

        let (mut send, _recv) = peer.open_bi().await.unwrap();
        send.write_all(b"host stream").await.unwrap();
        send.finish().unwrap();
        let (_send, mut recv) = host.accept_bi().await.unwrap();
        assert_eq!(recv.read_to_end(64).await.unwrap(), b"host stream");

        let _ = tokio::join!(
            client_a.close(zmux::VarInt::ZERO, b""),
            client_b.close(zmux::VarInt::ZERO, b"")
        );
        tokio::join!(peer_a.closed(), peer_b.closed());
        drop((client_a, client_b, peer_a, peer_b));
        // Borrow again after the old lane and datagram receivers have gone.
        let rebound = Carrier::borrow(&host, &options).await.unwrap();
        assert_eq!(rebound.connection().stable_id(), host.stable_id());
        drop(rebound);
        assert!(host.close_reason().is_none());
        host.close(23u32.into(), b"host close");
        assert_eq!(
            Carrier::borrow(&host, &options).await.unwrap_err().kind(),
            std::io::ErrorKind::NotConnected
        );
        assert!(matches!(
            peer.closed().await,
            quinn::ConnectionError::ApplicationClosed(close) if close.error_code.into_inner() == 23
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn native_datagram_capacity_routing_and_cancellation() {
    tokio::time::timeout(DEADLINE, async {
        let quic = Quic::new(true);
        let (cc, sc) = quic.connect(quic.server.local_addr().unwrap()).await;
        let client =
            Carrier::new(cc.clone(), &common::adopted_options(Options::default())).unwrap();
        let server =
            Carrier::new(sc.clone(), &common::adopted_options(Options::default())).unwrap();
        let outbound = client.datagrams().channel(64);
        let inbound = server.datagrams().channel(64);
        let (arrived, mut received) = tokio::sync::mpsc::unbounded_channel();
        let _registration = inbound.receive(ChannelReceiver::new(move |frame| {
            let _ = arrived.send(frame);
        }));

        let (hard, room) = outbound.datagram_capacity();
        assert_eq!(hard, Some(1452 - 38));
        assert!(room <= hard.unwrap());
        assert_eq!(Some(room), cc.max_datagram_size());
        let payload = vec![0xa5; room - 3];
        let frame = Bytes::from(zmux::__private::frame::channel::encode(Some(64), &payload));
        assert_eq!(frame.len(), room);
        assert!(outbound.send(Bytes::from(vec![0; room + 1])).await.is_err());
        outbound.send(frame.clone()).await.unwrap();
        let received = received.recv().await.unwrap();
        assert_eq!(&received[..], &frame[2..]);
        assert_eq!(cc.stats().frame_tx.datagram, 1);
        assert_eq!(sc.stats().frame_rx.datagram, 1);

        // This runtime has one thread. No background task can drain the
        // transport queue while we fill it and poll the waiting send.
        while cc.datagram_send_buffer_space() >= room {
            cc.send_datagram(frame.clone()).unwrap();
        }
        let space = cc.datagram_send_buffer_space();
        let mut sending = outbound.send(frame);
        assert!(
            Future::poll(
                sending.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            )
            .is_pending()
        );
        drop(sending);
        assert_eq!(cc.datagram_send_buffer_space(), space);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bound_pipe_datagrams_use_its_physical_quic_connection() {
    tokio::time::timeout(DEADLINE, async {
        let quic = Quic::new(true);
        let address = quic.server.local_addr().unwrap();
        let (initial, initial_peer) = quic.connect(address).await;
        let (bound, bound_peer) = quic.connect(address).await;
        let mut config = dgram_config();
        config.multipath.steady_attachments = 2;
        config.multipath.pipe_auth = zmux::PipeAuth {
            exporter: true,
            end_to_end: true,
            ..Default::default()
        };
        config.security.allow_record_mode = Some(zmux::AllowRecordMode::new(|_, _, _| true));
        let listener =
            zmux::Listener::new(config.clone(), zmux::ListenerConfig::default()).unwrap();
        let _initial_service = Carrier::with_listener(
            initial_peer,
            &listener,
            &common::adopted_options(Options::default()),
        )
        .unwrap();
        let _bound_service = Carrier::with_listener(
            bound_peer.clone(),
            &listener,
            &common::adopted_options(Options::default()),
        )
        .unwrap();
        let first = Carrier::new(
            initial.clone(),
            &common::adopted_options(Options::default()),
        )
        .unwrap();
        let next =
            Carrier::new(bound.clone(), &common::adopted_options(Options::default())).unwrap();
        let sender = Session::start(
            first.open_pipe(&[]).await.unwrap(),
            zmux::Role::Client,
            config,
        )
        .await
        .unwrap();
        let receiver = listener.accept().await.unwrap();

        let pipe = sender
            .add_pipe(
                next.open_pipe(&[]).await.unwrap(),
                zmux::PipeOptions::default().with_record_mode(zmux::RecordMode::Bound),
            )
            .await
            .unwrap();
        pipe.wait_attached().await.unwrap();
        assert_eq!(pipe.stats().record_mode, Some(zmux::RecordMode::Bound));
        assert_eq!(
            receiver.pipe(pipe.id()).unwrap().stats().record_mode,
            Some(zmux::RecordMode::Bound)
        );
        let bootstrap = sender.pipe(zmux::PipeId::new(0)).unwrap();
        bootstrap.close().unwrap();
        bootstrap.closed().await.unwrap();
        let data = Bytes::from_static(b"bound datagram");
        sender
            .try_send_datagram(data.clone(), zmux::DatagramSendOptions::default())
            .unwrap();
        assert_eq!(receiver.receive_datagram().await.unwrap(), data);
        assert_eq!(sender.diagnostics().datagrams.sent_natively, 1);
        assert_eq!(receiver.diagnostics().datagrams.received_natively, 1);
        assert_eq!(initial.stats().frame_tx.datagram, 0);
        assert_eq!(bound.stats().frame_tx.datagram, 1);
        assert_eq!(bound_peer.stats().frame_rx.datagram, 1);
        let _ = sender.close(zmux::VarInt::ZERO, b"").await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_datagrams_disabled_locally_fall_back_to_records() {
    tokio::time::timeout(DEADLINE, async {
        let quic = Quic::new(false);
        let (cc, sc) = quic.connect(quic.server.local_addr().unwrap()).await;
        let (cs, ss, _server) = sessions(cc, sc).await;
        for i in 0..20u8 {
            cs.try_send_datagram(
                Bytes::from(vec![i; 100]),
                zmux::DatagramSendOptions::default(),
            )
            .unwrap();
            ss.try_send_datagram(
                Bytes::from(vec![i; 100]),
                zmux::DatagramSendOptions::default(),
            )
            .unwrap();
            let (a, b) = tokio::join!(ss.receive_datagram(), cs.receive_datagram());
            assert_eq!(a.unwrap()[0], i);
            assert_eq!(b.unwrap()[0], i);
        }
        let (c, s) = (cs.stats(), ss.stats());
        // The client's datagrams take the server's QUIC datagrams; the
        // client's connection takes none, so the server's go in records.
        // quinn sends no QUIC datagrams where its own configuration takes
        // none: both directions go in records.
        for session in [&cs, &ss] {
            let details = session.diagnostics().datagrams;
            assert_eq!((details.sent_natively, details.received_natively), (0, 0));
        }
        assert!(c.datagrams.dropped_sending == 0 && s.datagrams.dropped_sending == 0);
        assert_eq!((c.datagrams.received, s.datagrams.received), (20, 20));
        let _ = cs.close(zmux::VarInt::ZERO, b"").await;
    })
    .await
    .expect("deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_sharing_a_connection_get_their_own_channel_datagrams() {
    tokio::time::timeout(DEADLINE, async {
        let quic = Quic::new(true);
        let (cc, sc) = quic.connect(quic.server.local_addr().unwrap()).await;
        let client = Carrier::new(cc, &common::adopted_options(Options::default())).unwrap();
        let server = Carrier::new(sc, &common::adopted_options(Options::default())).unwrap();
        let mut pairs = Vec::new();
        for _ in 0..3 {
            let accept = {
                let server = server.clone();
                tokio::spawn(async move {
                    Session::start(
                        server.accept_pipe().await.unwrap(),
                        zmux::Role::Server,
                        dgram_config(),
                    )
                    .await
                    .unwrap()
                })
            };
            let cs = Session::start(
                client.open_pipe(&[]).await.unwrap(),
                zmux::Role::Client,
                dgram_config(),
            )
            .await
            .unwrap();
            pairs.push((cs, accept.await.unwrap()));
        }
        for round in 0..10u8 {
            for (i, (cs, ss)) in pairs.iter().enumerate() {
                cs.try_send_datagram(
                    Bytes::from(vec![u8::try_from(i).unwrap(), round]),
                    zmux::DatagramSendOptions::default(),
                )
                .unwrap();
                ss.try_send_datagram(
                    Bytes::from(vec![u8::try_from(i).unwrap(), round, 1]),
                    zmux::DatagramSendOptions::default(),
                )
                .unwrap();
            }
            for (i, (cs, ss)) in pairs.iter().enumerate() {
                let d = ss.receive_datagram().await.unwrap();
                assert_eq!(&d[..], [u8::try_from(i).unwrap(), round]);
                let d = cs.receive_datagram().await.unwrap();
                assert_eq!(&d[..], [u8::try_from(i).unwrap(), round, 1]);
            }
        }
        for (cs, ss) in &pairs {
            assert_eq!(cs.diagnostics().datagrams.received_natively, 10);
            assert_eq!(ss.diagnostics().datagrams.received_natively, 10);
        }
        assert_eq!(client.datagrams().dropped(), 0);
        assert_eq!(server.datagrams().dropped(), 0);
        // Wait for the receiving pipe's attachment to release its channel
        // registration. Session::closed() can return while that task still
        // owns the registration.
        let (cs, ss) = pairs.remove(0);
        let retired_pipe = ss.pipe(zmux::PipeId::new(0)).unwrap();
        let _ = cs.close(zmux::VarInt::ZERO, b"").await;
        assert!(matches!(
            ss.closed().await,
            zmux::SessionError::ApplicationClosed { remote: true, .. }
        ));
        let _ = retired_pipe.closed().await;

        // QUIC stream 0 was the first session's bootstrap pipe. A datagram
        // naming it must now be dropped and counted by the connection.
        client
            .connection()
            .send_datagram_wait(Bytes::from(zmux::__private::frame::channel::encode(
                Some(0),
                &[0],
            )))
            .await
            .unwrap();
        while server.datagrams().dropped() == 0 {
            tokio::task::yield_now().await;
        }
        let (cs, ss) = &pairs[0];
        cs.try_send_datagram(
            Bytes::from_static(b"still"),
            zmux::DatagramSendOptions::default(),
        )
        .unwrap();
        assert_eq!(&ss.receive_datagram().await.unwrap()[..], b"still");
        assert_eq!(ss.diagnostics().datagrams.received_natively, 11);
        assert_eq!(server.datagrams().dropped(), 1);
    })
    .await
    .expect("deadline");
}

#[test]
fn stale_first_mtu_does_not_cap_later_datagrams() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zmux_quinn::parts::{DatagramConn, Datagrams};

    struct Path(AtomicUsize, Option<usize>);
    impl DatagramConn for Path {
        fn datagram_limit(&self) -> Option<usize> {
            self.1
        }
        fn max_datagram_size(&self) -> Option<usize> {
            Some(self.0.load(Ordering::Relaxed))
        }
        fn send_datagram(&self, _: Bytes) -> impl Future<Output = std::io::Result<()>> + Send {
            std::future::pending()
        }
        fn deliver(
            &self,
            _: zmux::adapter::ChannelDemux,
        ) -> impl Future<Output = ()> + Send + 'static {
            std::future::pending()
        }
    }
    for limit in [None, Some(1300)] {
        let paths = Datagrams::with(Path(AtomicUsize::new(1200), limit));
        let channel = paths.channel(0);
        let sibling = paths.channel(4);
        for (mtu, bound) in [
            (1200, 1300),
            (900, 1300),
            (0, 1300),
            (1350, 1350),
            (900, 1300),
        ] {
            paths.conn().0.store(mtu, Ordering::Relaxed);
            assert_eq!(channel.datagram_capacity(), (limit.map(|_| bound), mtu));
            assert_eq!(sibling.datagram_capacity(), (limit.map(|_| bound), mtu));
        }
    }
}

#[tokio::test]
async fn large_datagrams_reach_the_peer_in_records() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let quic = Quic::new(true);
        let (cc, sc) = quic.connect(quic.server.local_addr().unwrap()).await;
        let (client, server, _carrier) = sessions(cc, sc).await;
        for (tx, rx) in [(&client, &server), (&server, &client)] {
            let data = Bytes::from(vec![42; 4096]);
            tx.try_send_datagram(data.clone(), zmux::DatagramSendOptions::default())
                .unwrap();
            assert_eq!(rx.receive_datagram().await.unwrap(), data);
            assert_eq!(tx.diagnostics().datagrams.sent_natively, 0);
            assert_eq!(rx.diagnostics().datagrams.received_natively, 0);
            assert_eq!(tx.stats().datagrams.dropped_sending, 0);
        }
    })
    .await
    .expect("large datagram delivery");
}

#[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
#[tokio::test]
async fn peer_udp_and_frame_limits_bound_native_datagrams() {
    use std::sync::Arc;
    tokio::time::timeout(DEADLINE, async {
        let (client, server) = common::tls_configs("localhost", zmux::next_protos(b""));
        let opts = Options::default();
        let server = zmux_quinn::server_config(server, &opts).unwrap();
        let mut endpoint = quinn::EndpointConfig::default();
        endpoint.max_udp_payload_size(1250).unwrap();
        let server = quinn::Endpoint::new(
            endpoint,
            Some(server),
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let mut client = zmux_quinn::client_config(client, &opts).unwrap();
        let mut transport = opts.transport_config();
        transport.datagram_receive_buffer_size(Some(1000));
        client.transport_config(Arc::new(transport));
        let quic = Quic {
            server,
            client: common::client_endpoint(client),
        };
        let (cc, sc) = quic.connect(quic.server.local_addr().unwrap()).await;
        for (conn, expected) in [(&cc, 1250 - 38), (&sc, 1000 - 9)] {
            let channel = zmux_quinn::ConnectionDatagrams::new(conn.clone(), 1452).channel(0);
            let (hard, room) = channel.datagram_capacity();
            assert_eq!(hard, Some(expected));
            assert_eq!(Some(room), conn.max_datagram_size());
            assert!(room <= expected);
        }
        let (client, server, _carrier) = sessions(cc, sc).await;
        for (tx, rx) in [(&client, &server), (&server, &client)] {
            let data = Bytes::from(vec![7; 1300]);
            tx.try_send_datagram(data.clone(), zmux::DatagramSendOptions::default())
                .unwrap();
            assert_eq!(rx.receive_datagram().await.unwrap(), data);
            assert_eq!(tx.diagnostics().datagrams.sent_natively, 0);
        }
    })
    .await
    .expect("peer-limited delivery");
}
