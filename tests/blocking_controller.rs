//! Native controller ownership without an asynchronous runtime.
#![cfg(feature = "blocking")]

use std::net::{TcpListener, TcpStream};
use std::sync::Mutex;
use std::time::Duration;
use zmux::blocking::control::{Candidate, ControllerOptions, SessionController};
use zmux::blocking::{Listener, PipeIo};
use zmux::control::{
    ControllerError, GroupTarget, MemberClaim, MemberQuota, SessionTarget, TargetCandidate,
};
use zmux::{CarrierKind, ClockDomain, Config, Directions, MonotonicClock, PipeAuth, PipeId};

#[path = "common/clock.rs"]
mod clock;

#[test]
fn native_controller_opens_transfers_and_releases() {
    let (clock, domain) = clock::ManualClock::domain(Duration::ZERO);
    let mut config = Config::default();
    config.multipath.steady_attachments = 4;
    config.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new([42; 32])),
        end_to_end: true,
        ..Default::default()
    };
    config.runtime.clock_domain = domain.clone();
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let outgoing = Mutex::new(Some(
        TcpStream::connect(socket.local_addr().unwrap()).unwrap(),
    ));
    let peer_io = socket.accept().unwrap().0;
    let listener = Listener::new(
        config.clone(),
        zmux::ListenerConfig::default(),
        zmux::blocking::ListenerHooks::default(),
    )
    .unwrap();
    let acceptor = listener.clone();
    let handler = std::thread::spawn(move || {
        acceptor.handle_pipe(
            PipeIo::from_tcp(peer_io),
            zmux::blocking::adapter::PipeHint::default(),
        )
    });
    let candidate = Candidate::new(
        "primary",
        CarrierKind::WebSocket,
        zmux::blocking::CarrierOpener::single(move |_| {
            std::future::ready({
                Ok(PipeIo::from_tcp(
                    outgoing.lock().unwrap().take().expect("one bootstrap"),
                ))
            })
        }),
    )
    .with_cache_key("uplink");
    let make_controller = |name: &str| {
        let mut opts = ControllerOptions::new(name, vec![candidate.clone()]);
        opts.clock_domain = domain.clone();
        SessionController::new(opts).unwrap()
    };
    let first = make_controller("native-first");
    let next = make_controller("native-next");
    let target = SessionTarget {
        credential: None,
        revision: 1,
        groups: vec![GroupTarget {
            max_replace_batch: None,
            id: "active".into(),
            quotas: vec![MemberQuota {
                affinity: None,
                primary_percent: 0,
                id: "both".into(),
                count: 1,
                directions: Directions::BOTH,
                candidates: vec![TargetCandidate {
                    id: "primary".into(),
                    send: None,
                    receive: None,
                }],
            }],
            rotation: zmux::control::RotationPolicy::default(),
        }],
        ..SessionTarget::default()
    };
    let (session, old) = first.open(config, target.clone()).unwrap();
    let old = old.unwrap();
    let peer = listener.accept().unwrap();
    handler.join().unwrap().unwrap();
    let first_pipe = MemberClaim::new("primary", [PipeId::new(0)]);
    let claims = std::slice::from_ref(&first_pipe);
    let successor = next.take_over(&old, target.clone(), claims).unwrap();
    assert_eq!(
        successor.snapshot().predecessor,
        Some(old.snapshot().generation)
    );
    assert!(matches!(old.release(), Err(ControllerError::StaleBinding)));
    old.done_blocking().unwrap();
    clock.advance(Duration::from_millis(1));
    successor.release().unwrap();
    successor.done_blocking().unwrap();
    let managed = next.manage(&session, target, &[]).unwrap();
    assert!(managed.snapshot().generation > successor.snapshot().generation);
    managed.claim(&first_pipe).unwrap();
    managed.claim(&first_pipe.clone().with_keep(true)).unwrap();
    let member = session.snapshot().capacity.members.pop().unwrap();
    assert!(member.kept);
    managed.unclaim(member.id).unwrap();
    let member = session.snapshot().capacity.members.pop().unwrap();
    assert!(member.candidate.is_none() && !member.kept);
    managed.claim(&first_pipe).unwrap();
    managed.release().unwrap();
    assert!(matches!(
        managed.claim(&first_pipe),
        Err(ControllerError::StaleBinding)
    ));
    first.close();
    next.close();
    first.done_blocking().unwrap();
    next.done_blocking().unwrap();
    session.abort(zmux::VarInt::ZERO, b"");
    peer.abort(zmux::VarInt::ZERO, b"");
    listener.close();
}

#[test]
fn native_open_timeout_frees_the_key_before_the_host_returns() {
    use std::sync::mpsc;
    let (clock, domain) = clock::ManualClock::domain(Duration::ZERO);
    let mut cache_options = zmux::control::CarrierCacheConfig::default();
    cache_options.clock_domain = domain.clone();
    let cache = zmux::control::CarrierCache::new(cache_options).unwrap();
    let (entered, started) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let released = Mutex::new(released);
    let kind = CarrierKind::WebSocket;
    let candidate = Candidate::new(
        "primary",
        kind,
        zmux::blocking::CarrierOpener::single(move |_| {
            std::future::ready({
                entered.send(()).unwrap();
                released.lock().unwrap().recv().unwrap();
                Err(std::io::Error::other("cancelled host returned"))
            })
        }),
    )
    .with_cache_key("uplink");
    let mut options = ControllerOptions::new("native-timeout", vec![candidate]);
    options.clock_domain = domain;
    options.cache = Some(cache.clone());
    options.limits.attempt_timeout = Duration::from_secs(3);
    let controller = SessionController::new(options).unwrap();
    let host = controller.clone();
    let opening =
        std::thread::spawn(move || host.open(Config::default(), SessionTarget::default()));
    started.recv().unwrap();
    clock.advance(Duration::from_secs(3));
    assert!(opening.join().unwrap().is_err());
    assert!(!cache.retry_metrics("uplink", kind, "").in_flight);
    release.send(()).unwrap();
    controller.close();
    controller.done_blocking().unwrap();
    // The attempt's own limit is no fault of the candidate.
    assert_eq!(cache.retry_admission("uplink", kind, ""), Ok(()));
}
