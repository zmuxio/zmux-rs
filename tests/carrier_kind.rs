//! The carrier kind: carried from `PipeIo::with_carrier` to the shaper
//! factory (`ShapedPipe::carrier`), pipe statistics and pipe events, on
//! both ends and for joined pipes; `ShapingConfig::shaper` shapes an accepted
//! session from its first record.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use zmux::control::Candidate;
use zmux::shaping::{Caps, Factory, ShapedPipe, Shaper};
use zmux::{
    CarrierKind, Config, Listener, ListenerConfig, PipeAuth, PipeHint, PipeId, PipeIo, PipeOptions,
    Session, SessionEvent,
};

/// Records every pipe it is asked for and counts the records it plans.
#[derive(Default)]
struct Recording {
    seen: Mutex<Vec<ShapedPipe>>,
    planned: Arc<Mutex<HashMap<u64, u64>>>,
}

struct Counting {
    pipe: u64,
    planned: Arc<Mutex<HashMap<u64, u64>>>,
}

impl Shaper for Counting {
    fn capabilities(&self) -> Caps {
        Caps::PLAN
    }

    fn finish_records(&mut self, accepted: usize) {
        *self.planned.lock().unwrap().entry(self.pipe).or_default() += accepted as u64;
    }
}

impl Factory for Recording {
    fn shaper(&self, pipe: &ShapedPipe) -> Option<Box<dyn Shaper>> {
        self.seen.lock().unwrap().push(pipe.clone());
        Some(Box::new(Counting {
            pipe: pipe.id.get(),
            planned: self.planned.clone(),
        }))
    }
}

impl Recording {
    #[allow(
        clippy::option_option,
        reason = "unseen, no carrier and a carrier are three different outcomes"
    )]
    fn kind_of(&self, id: PipeId) -> Option<Option<CarrierKind>> {
        let seen = self.seen.lock().unwrap();
        seen.iter().find(|p| p.id == id).map(|p| p.carrier)
    }

    fn planned(&self, id: PipeId) -> u64 {
        self.planned
            .lock()
            .unwrap()
            .get(&id.get())
            .copied()
            .unwrap_or(0)
    }
}

fn config(shaper: Option<Arc<Recording>>) -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"carrier-kind-psk-0123456789abcde")),
        end_to_end: true,
        ..Default::default()
    };
    c.shaping.shaper = shaper.map(|s| s as Arc<dyn Factory>);
    c
}

/// A TCP port of `listener` whose carriers it labels `kind`.
async fn port(listener: &Listener, kind: Option<CarrierKind>) -> std::net::SocketAddr {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let l = listener.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = tcp.accept().await {
            let io = PipeIo::from_tcp(c);
            let io = match kind {
                Some(k) => io.with_carrier(k),
                None => io,
            };
            let l = l.clone();
            tokio::spawn(async move { l.handle_pipe(io, PipeHint::default()).await });
        }
    });
    addr
}

async fn exchange(session: &Session) {
    let (mut send, mut recv) = session.open_bi(None).await.unwrap();
    send.write_all(b"ping").await.unwrap();
    send.finish().unwrap();
    let got = recv.read_to_end(64).await.unwrap();
    assert_eq!(got, b"ping");
}

fn echo(server: Session) {
    tokio::spawn(async move {
        while let Ok((mut send, mut recv)) = server.accept_bi().await {
            let got = recv.read_to_end(64).await.unwrap();
            send.write_all(&got).await.unwrap();
            send.finish().unwrap();
        }
    });
}

/// The listener's configured factory shapes an accepted session from its
/// first record, and both ends' factories see each pipe's own kind, a
/// joined pipe's included; statistics and events carry it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kinds_reach_the_factories_of_both_ends() {
    let server_shaper = Arc::new(Recording::default());
    let client_shaper = Arc::new(Recording::default());
    let listener = Listener::new(
        config(Some(server_shaper.clone())),
        ListenerConfig::default(),
    )
    .expect("valid listener configuration");
    let ws = port(&listener, Some(CarrierKind::WebSocket)).await;
    let quic = port(&listener, Some(CarrierKind::Quic)).await;

    let first = PipeIo::from_tcp(TcpStream::connect(ws).await.unwrap())
        .with_carrier(CarrierKind::WebSocket);
    assert_eq!(first.carrier(), Some(CarrierKind::WebSocket));
    let client = Session::start(
        first,
        zmux::Role::Client,
        config(Some(client_shaper.clone())),
    )
    .await
    .unwrap();
    let server = listener.accept().await.unwrap();
    let server_events = server.clone();
    echo(server.clone());
    exchange(&client).await;

    let zero = PipeId::new(0);
    // Every record the server sent on pipe 0 was planned by its shaper:
    // installed before the first one.
    let sent = server.pipe(zero).unwrap().diagnostics().records_sent;
    assert!(sent > 0);
    assert_eq!(server_shaper.planned(zero), sent);
    assert_eq!(
        server_shaper.kind_of(zero),
        Some(Some(CarrierKind::WebSocket))
    );
    assert_eq!(
        client_shaper.kind_of(zero),
        Some(Some(CarrierKind::WebSocket))
    );

    let joined = client
        .test_begin_join(
            PipeIo::from_tcp(TcpStream::connect(quic).await.unwrap())
                .with_carrier(CarrierKind::Quic),
            &PipeOptions::new(),
        )
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), joined.wait_joined())
        .await
        .expect("joined in time")
        .unwrap();
    let id = joined.id();
    assert_eq!(joined.stats().carrier, Some(CarrierKind::Quic));
    common::eventually(10, "server sees the join", || server.pipe(id).is_some()).await;
    let theirs = server.pipe(id).unwrap();
    assert_eq!(theirs.stats().carrier, Some(CarrierKind::Quic));
    assert_eq!(
        server.pipe(zero).unwrap().stats().carrier,
        Some(CarrierKind::WebSocket)
    );
    // Records go both ways on the joined pipe until both shapers saw it.
    common::eventually(10, "both ends shape the joined pipe", || {
        server_shaper.kind_of(id).is_some() && client_shaper.kind_of(id).is_some()
    })
    .await;
    assert_eq!(server_shaper.kind_of(id), Some(Some(CarrierKind::Quic)));
    assert_eq!(client_shaper.kind_of(id), Some(Some(CarrierKind::Quic)));

    // A pipe event names the pipe's kind. Read before the pipe ends: retiring it takes its
    // unread events out of the queue.
    let kind = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match server_events.next_event().await {
                Some(
                    SessionEvent::PipeAdded { pipe, carrier }
                    | SessionEvent::PipeJoined { pipe, carrier }
                    | SessionEvent::PipeClosed { pipe, carrier, .. },
                ) if pipe == id => {
                    break carrier;
                }
                Some(_) => {}
                None => panic!("no event of the joined pipe"),
            }
        }
    })
    .await
    .expect("an event in time");
    assert_eq!(kind, Some(CarrierKind::Quic));
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    listener.close();
}

/// A raw TCP carrier is of kind `raw`, on either end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_tcp_is_of_kind_raw() {
    let server_shaper = Arc::new(Recording::default());
    let client_shaper = Arc::new(Recording::default());
    let listener = Listener::new(
        config(Some(server_shaper.clone())),
        ListenerConfig::default(),
    )
    .expect("valid listener configuration");
    let addr = port(&listener, None).await;
    let client = Session::start(
        PipeIo::from_tcp(TcpStream::connect(addr).await.unwrap()),
        zmux::Role::Client,
        config(Some(client_shaper.clone())),
    )
    .await
    .unwrap();
    let server = listener.accept().await.unwrap();
    echo(server.clone());
    exchange(&client).await;
    let zero = PipeId::new(0);
    assert_eq!(
        server_shaper.kind_of(zero),
        Some(Some(CarrierKind::ByteStream))
    );
    assert_eq!(
        client_shaper.kind_of(zero),
        Some(Some(CarrierKind::ByteStream))
    );
    assert_eq!(
        server.pipe(zero).unwrap().stats().carrier,
        Some(CarrierKind::ByteStream)
    );
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    listener.close();
}

/// A mode candidate's carriers have its kind, whatever the dial set: a
/// pipe a mode upgrade adds is shaped as its new kind.
#[tokio::test]
async fn candidates_label_their_carriers() {
    let c = Candidate::new(
        "test",
        CarrierKind::Http3,
        zmux::CarrierOpener::single(|_| async {
            let (a, _b) = tokio::io::duplex(64);
            Ok(PipeIo::new(a).with_carrier(CarrierKind::Streaming))
        }),
    );
    assert_eq!(
        c.opener()
            .unwrap()
            .open(zmux::OpenRequest::bootstrap(
                zmux::AttemptId(1),
                std::time::Instant::now() + zmux::DEFAULT_HANDSHAKE_TIMEOUT,
                None
            ))
            .await
            .carriers
            .pop()
            .unwrap()
            .carrier(),
        Some(CarrierKind::Http3)
    );
}
