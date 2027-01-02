//! Opening sessions again after an outage, and many clients of one listener.

#![cfg(feature = "tokio")]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::{Instant, sleep, sleep_until, timeout};
use zmux::control::{
    Candidate, CarrierCache, CarrierCacheConfig, ControllerOptions, SessionController,
    SessionTarget,
};
use zmux::{CarrierKind, CarrierOpener, Config, Listener, ListenerConfig, PipeHint, PipeIo};

const S: Duration = Duration::from_secs(1);

fn multipath() -> Config {
    let mut config = Config::multipath(zmux::PipeAuth {
        psk: Some(zmux::JoinSecret::new([7; 32])),
        end_to_end: true,
        ..Default::default()
    });
    config.multipath.steady_attachments = 5;
    config
}

/// How the peer's outage looks to a dial.
#[derive(Clone, Copy)]
enum Outage {
    Refused(Duration),
    Silent,
}

/// A host with one candidate, whose peer is away until `back`.
/// Every host has a name of its own.
static HOSTS: AtomicUsize = AtomicUsize::new(0);

struct Host {
    controller: SessionController,
    cache: CarrierCache,
    dials: Arc<Mutex<Vec<Instant>>>,
}

impl Host {
    fn new(listener: &Listener, back: Instant, outage: Outage) -> Self {
        let dials: Arc<Mutex<Vec<Instant>>> = Arc::default();
        let (starts, listener) = (dials.clone(), listener.clone());
        let opener = CarrierOpener::single(move |request: zmux::OpenRequest| {
            starts.lock().unwrap().push(Instant::now());
            let listener = listener.clone();
            async move {
                if Instant::now() < back {
                    match outage {
                        Outage::Refused(after) => sleep(after).await,
                        Outage::Silent => sleep_until(request.deadline.into()).await,
                    }
                    return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
                }
                let (near, far) = tokio::io::duplex(1 << 16);
                tokio::spawn(async move {
                    let _ = listener
                        .handle_pipe(PipeIo::new(far), PipeHint::default())
                        .await;
                });
                Ok(PipeIo::new(near))
            }
        });
        let candidate = Candidate::new("peer", CarrierKind::Streaming, opener).with_cache_key("k");
        let cache = CarrierCache::new(CarrierCacheConfig::default()).unwrap();
        let name = format!("host-{}", HOSTS.fetch_add(1, Ordering::Relaxed));
        let mut options = ControllerOptions::new(name, vec![candidate]);
        options.cache = Some(cache.clone());
        Self {
            controller: SessionController::new(options).unwrap(),
            cache,
            dials,
        }
    }

    /// Opens a session again and again, `pause` after each failure.
    async fn open(&self, pause: Duration) -> Instant {
        loop {
            match self
                .controller
                .open(multipath(), SessionTarget::default())
                .await
            {
                Ok((session, control)) => {
                    session.established().await.unwrap();
                    drop((session, control));
                    return Instant::now();
                }
                Err(_) => sleep(pause).await,
            }
        }
    }

    fn dials(&self) -> Vec<Instant> {
        self.dials.lock().unwrap().clone()
    }
}

fn listener() -> Listener {
    Listener::new(multipath(), ListenerConfig::default()).unwrap()
}

/// However long the peer was away, a host that keeps asking has a session
/// within seconds of its return and does not dial it more than it should.
#[tokio::test(start_paused = true)]
async fn a_host_opens_a_session_soon_after_an_outage() {
    for outage in [60, 3600, 12 * 3600] {
        for changes in [false, true] {
            let listener = listener();
            let start = Instant::now();
            let back = start + outage * S;
            let host = Host::new(&listener, back, Outage::Refused(Duration::from_millis(50)));
            let cache = host.cache.clone();
            let network = tokio::spawn(async move {
                if changes {
                    loop {
                        sleep(S).await;
                        cache.network_changed();
                    }
                }
            });
            let open = host.open(Duration::from_millis(100)).await;
            network.abort();
            assert!(open - back < 5 * S, "{outage} s: {:?} late", open - back);
            let dials = host.dials();
            let gaps = dials.windows(2).map(|pair| pair[1] - pair[0]);
            if changes {
                // Each call lets one attempt start early.
                let most = 3 * (open - start).as_secs() + 3;
                assert!(dials.len() as u64 <= most, "{} dials", dials.len());
            } else {
                let least = gaps.min().unwrap();
                assert!(least >= S / 2, "{outage} s: dials {least:?} apart");
            }
        }
    }
}

/// Hosts that lost their peer at one moment do not dial it at one moment.
#[tokio::test(start_paused = true)]
async fn a_fleet_spreads_its_first_dials_after_an_outage() {
    for (pause, fails) in [
        (Duration::ZERO, Duration::from_millis(50)),
        (5 * S, Duration::from_millis(50)),
        (5 * S, 3 * S),
    ] {
        let listener = listener();
        let back = Instant::now() + 600 * S;
        let hosts: Vec<_> = (0..300)
            .map(|_| {
                let host = Host::new(&listener, back, Outage::Refused(fails));
                tokio::spawn(async move {
                    host.open(pause.max(Duration::from_millis(1))).await;
                    let dials = host.dials();
                    *dials.iter().find(|&&at| at >= back).unwrap()
                })
            })
            .collect();
        let mut first = Vec::new();
        for host in hosts {
            first.push(host.await.unwrap());
        }
        first.sort();
        // Without the few at either end.
        let spread = first[first.len() * 95 / 100] - first[first.len() / 20];
        assert!(
            spread >= S * 2 / 5,
            "pause {pause:?}, failing after {fails:?}: {spread:?}"
        );
    }
}

/// Dials that ended by their deadline do not hold the next open back.
#[tokio::test(start_paused = true)]
async fn an_open_after_timeouts_dials_within_a_second() {
    for attempt in [10, 30] {
        for outage in [60, 3600] {
            let listener = listener();
            let back = Instant::now() + outage * S;
            let host = Host::new(&listener, back, Outage::Silent);
            while Instant::now() < back {
                let open = host.controller.open(multipath(), SessionTarget::default());
                let _ = timeout(attempt * S, open).await;
            }
            for (idle, most) in [(Duration::ZERO, S), (600 * S, Duration::ZERO)] {
                sleep(idle).await;
                let (asked, before) = (Instant::now(), host.dials().len());
                host.open(Duration::from_millis(1)).await;
                let wait = host.dials()[before] - asked;
                assert!(wait <= most, "{attempt} s, {outage} s, {idle:?}: {wait:?}");
            }
        }
    }
}

fn from(host: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(host)), port)
}

/// A carrier that never sends, from `peer`.
fn silent(listener: &Listener, peer: SocketAddr) {
    let (near, far) = tokio::io::duplex(64);
    let listener = listener.clone();
    tokio::spawn(async move {
        let _ = listener
            .handle_pipe(PipeIo::new(far), PipeHint::from_peer(peer))
            .await;
        drop(near);
    });
}

/// The client's end of a carrier that `listener` serves.
fn served(listener: &Listener, peer: SocketAddr) -> PipeIo {
    let (near, far) = tokio::io::duplex(1 << 16);
    let listener = listener.clone();
    tokio::spawn(async move {
        let _ = listener
            .handle_pipe(PipeIo::new(far), PipeHint::from_peer(peer))
            .await;
    });
    PipeIo::new(near)
}

/// Silent carriers of ever new sources leave a client the time it needs.
#[tokio::test(start_paused = true)]
async fn clients_get_through_a_flood_of_sources() {
    let mut config = ListenerConfig::default();
    config.limits.max_pending = Some(16);
    let listener = Listener::new(multipath(), config).unwrap();
    let flood = listener.clone();
    // Sixteen arrive in 320 ms.
    let flood = tokio::spawn(async move {
        for n in 0..u32::MAX {
            let [_, a, b, c] = n.to_be_bytes();
            silent(&flood, from([10, a, b, c], 1));
            sleep(Duration::from_millis(20)).await;
        }
    });
    sleep(2 * S).await;
    for n in 0..50 {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        // The client's first record is 200 ms away.
        let (mut relay, server) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            sleep(Duration::from_millis(200)).await;
            let _ = tokio::io::copy_bidirectional(&mut far, &mut relay).await;
        });
        let accept = listener.clone();
        let accepted = tokio::spawn(async move {
            accept
                .handle_pipe(
                    PipeIo::new(server),
                    PipeHint::from_peer(from([192, 0, 2, n], 1)),
                )
                .await
        });
        let client = zmux::Session::start(PipeIo::new(near), zmux::Role::Client, multipath());
        let client = timeout(5 * S, client).await.unwrap().unwrap();
        timeout(5 * S, client.established()).await.unwrap().unwrap();
        accepted.await.unwrap().unwrap();
    }
    flood.abort();
}

/// Clients behind one address all get their session and further pipes while
/// one source keeps more silent carriers open than the listener has slots.
#[tokio::test(start_paused = true)]
async fn a_reconnect_storm_behind_one_address_succeeds() {
    // Their pipes fit in the half of the slots that is their share.
    const CLIENTS: u16 = 150;
    const PIPES: usize = 3;
    let mut config = multipath();
    config.multipath.authorize_join = Some(zmux::AuthorizeJoin::new_async(|_| async {
        sleep(Duration::from_millis(100)).await;
        true
    }));
    let admission = zmux::Admission::new(0, |_, _| zmux::AdmissionVerdict::accept(0));
    let mut limits = ListenerConfig::default();
    limits.admission = Some(admission);
    limits.max_unaccepted = None;
    limits.memory_budget = Some(zmux::MemoryBudget::new(None));
    let listener = Listener::new(config, limits).unwrap();
    for n in 0..2000 {
        silent(&listener, from([203, 0, 113, 1], n));
    }
    sleep(S).await;
    let accepting = listener.clone();
    let kept = tokio::spawn(async move {
        let mut sessions = Vec::new();
        while let Some(session) = accepting.accept().await {
            sessions.push(session);
        }
    });
    let clients: Vec<_> = (0..CLIENTS)
        .map(|n| {
            let listener = listener.clone();
            tokio::spawn(async move {
                let peer = from([198, 51, 100, 1], n);
                let first = served(&listener, peer);
                let client = zmux::Session::start(first, zmux::Role::Client, multipath())
                    .await
                    .unwrap();
                client.established().await.unwrap();
                let joins = (1..PIPES)
                    .map(|_| client.add_pipe(served(&listener, peer), zmux::PipeOptions::new()));
                futures_util::future::try_join_all(joins).await.unwrap();
                client
            })
        })
        .collect();
    let started = Instant::now();
    for client in clients {
        client.await.unwrap();
    }
    assert!(started.elapsed() < 10 * S, "{:?}", started.elapsed());
    sleep_until(started + 10 * S).await;
    kept.abort();
}

/// A Join beyond the authorizations in progress waits for its turn.
#[tokio::test(start_paused = true)]
async fn joins_wait_for_their_authorization() {
    let mut config = multipath();
    config.multipath.pending_peer_joins = Some(std::num::NonZeroUsize::MIN);
    let running = Arc::new(Mutex::new((0, 0)));
    let calls = running.clone();
    config.multipath.authorize_join = Some(zmux::AuthorizeJoin::new_async(move |_| {
        let calls = calls.clone();
        async move {
            {
                let mut calls = calls.lock().unwrap();
                calls.0 += 1;
                calls.1 = calls.1.max(calls.0);
            }
            sleep(S / 5).await;
            calls.lock().unwrap().0 -= 1;
            true
        }
    }));
    let listener = Listener::new(config, ListenerConfig::default()).unwrap();
    let peer = from([192, 0, 2, 1], 1);
    let first = served(&listener, peer);
    let client = zmux::Session::start(first, zmux::Role::Client, multipath())
        .await
        .unwrap();
    let _server = listener.accept().await.unwrap();
    client.established().await.unwrap();
    let started = Instant::now();
    let joins = (0..4).map(|_| client.add_pipe(served(&listener, peer), zmux::PipeOptions::new()));
    futures_util::future::try_join_all(joins).await.unwrap();
    assert_eq!(*running.lock().unwrap(), (0, 1));
    assert!(started.elapsed() >= S * 4 / 5);
}
