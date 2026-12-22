//! The loss a sender's QUIC connection counts reaches the receiving endpoint.

#![cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]

mod common;

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use zmux::__private::atomic::AtomicU64;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller};
use zmux::{Chunk, Config, Listener, ListenerConfig, QualitySource, Session};
use zmux_quinn::{Carrier, Options};

/// Drops every eighth full-sized packet it sends.
#[derive(Debug)]
struct Lossy {
    socket: Arc<dyn AsyncUdpSocket>,
    full: AtomicU64,
}

impl AsyncUdpSocket for Lossy {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.socket.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.contents.len() >= 1200 && self.full.fetch_add(1, Ordering::Relaxed) % 8 == 7 {
            return Ok(());
        }
        self.socket.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.socket.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }
}

fn config() -> Config {
    let mut config = Config::default();
    config.scheduling.peer_quality = true;
    config
}

/// Bursts too far apart for a delivery window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_intermittent_download_reports_its_carriers_loss() {
    download_reports_loss(Duration::from_millis(50)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_continuous_download_reports_its_carriers_loss() {
    download_reports_loss(Duration::ZERO).await;
}

/// A server that only sends a download, with `pause` after each chunk, reports
/// the loss of its carrier to the client, although nobody reads the server's
/// statistics.
async fn download_reports_loss(pause: Duration) {
    let (server, client) = common::quic_configs(
        zmux::next_protos(b""),
        Options::default().transport_config(),
        Options::default().transport_config(),
    );
    let runtime = Arc::new(TokioRuntime);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let socket = Arc::new(Lossy {
        socket: runtime.wrap_udp_socket(socket).unwrap(),
        full: AtomicU64::new(0),
    });
    let server = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server),
        socket,
        runtime,
    )
    .unwrap();
    let client = common::client_endpoint(client);
    let (dialed, accepted) = tokio::join!(
        async { client.connect(addr, "localhost").unwrap().await.unwrap() },
        async { server.accept().await.unwrap().await.unwrap() }
    );
    let options = common::adopted_options(Options::default());
    let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
    let _accepted = Carrier::with_listener(accepted, &listener, &options).unwrap();
    let dialed = Carrier::new(dialed, &options).unwrap();
    let client = Session::start(
        dialed.open_pipe(&[]).await.unwrap(),
        zmux::Role::Client,
        config(),
    )
    .await
    .unwrap();

    let download = tokio::spawn(async move {
        let server = listener.accept().await.unwrap();
        let mut send = server.open_uni(None).await.unwrap();
        let chunk = Chunk::from(vec![7; 16 << 10]);
        while send.write_chunk(chunk.clone()).await.is_ok() {
            if !pause.is_zero() {
                tokio::time::sleep(pause).await;
            }
        }
    });
    let mut recv = client.accept_uni().await.unwrap();
    let mut buf = vec![0; 64 << 10];
    let observed = async {
        loop {
            assert_ne!(recv.read(&mut buf).await.unwrap(), Some(0));
            let loss = client
                .observation()
                .pipe_stats()
                .into_iter()
                .filter_map(|pipe| pipe.receive_quality?.physical_loss)
                .find(|loss| loss.value.lost != 0);
            if let Some(loss) = loss {
                break loss;
            }
        }
    };
    let loss = tokio::time::timeout(Duration::from_secs(30), observed)
        .await
        .expect("the client saw no peer loss");
    assert_eq!(loss.source, QualitySource::Peer);
    assert!(loss.value.rate().unwrap() <= 0.5, "{loss:?}");
    assert!(
        loss.value.interval >= Duration::from_millis(900),
        "{loss:?}"
    );
    assert!(loss.at <= Instant::now(), "{loss:?}");
    download.abort();
    client.close(zmux::VarInt::ZERO, b"").await;
}
