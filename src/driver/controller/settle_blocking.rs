//! A planned move of a blocking session asks for the evidence it waits for,
//! as in the sessions of the other driver.

use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::blocking::control::{Candidate, ControllerOptions, SessionController};
use crate::blocking::{CarrierOpener, Listener, PipeIo, Session};
use crate::control::{
    GroupTarget, MemberClaim, MemberQuota, QuotaAffinity, ReturnHold, RotationPolicy,
    SessionTarget, TargetCandidate,
};
use crate::{CarrierKind, Config, DeadTimeout, Directions, ListenerConfig, PipeAuth, PipeId, Role};

const WATCHDOG: Duration = Duration::from_secs(60);

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(crate::JoinSecret::new(*b"settle-block-psk-0123456789abcde")),
        end_to_end: true,
        ..Default::default()
    };
    // The proof alone settles a pipe.
    c.multipath.stability.hold_for = Duration::ZERO;
    c.timeouts.max_idle_timeout = None;
    let liveness = &mut c.scheduling.liveness;
    liveness.probe_interval = None;
    liveness.keep_alive_period = None;
    liveness.standby_probe = None;
    liveness.dead_timeout = DeadTimeout::Off;
    c
}

fn carrier(listener: &Listener) -> PipeIo {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let near = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
    let (far, _) = tcp.accept().unwrap();
    let listener = listener.clone();
    std::thread::spawn(move || {
        let _ = listener.handle_pipe(
            PipeIo::from_tcp(far),
            crate::blocking::adapter::PipeHint::default(),
        );
    });
    PipeIo::from_tcp(near).with_carrier(CarrierKind::Streaming)
}

fn target(revision: u64, ids: &[&str]) -> SessionTarget {
    let quota = MemberQuota {
        affinity: Some(QuotaAffinity {
            return_hold: Some(ReturnHold::After(Duration::ZERO)),
        }),
        primary_percent: 0,
        id: "q".into(),
        count: 1,
        directions: Directions::BOTH,
        candidates: ids
            .iter()
            .map(|&id| TargetCandidate {
                id: id.into(),
                send: None,
                receive: None,
            })
            .collect(),
    };
    SessionTarget {
        revision,
        groups: vec![GroupTarget {
            max_replace_batch: None,
            id: "g".into(),
            quotas: vec![quota],
            rotation: RotationPolicy::default(),
        }],
        ..SessionTarget::default()
    }
}

/// Waits until the only member that stays is a stable one of `candidate`.
fn wait_stable(session: &Session, candidate: &str) {
    let deadline = Instant::now() + WATCHDOG;
    loop {
        let members = session.membership().capacity().members;
        let mut staying = members.iter().filter(|m| !m.draining);
        if let (Some(m), None) = (staying.next(), staying.next())
            && m.candidate == Some(candidate.into())
            && m.stable == Directions::BOTH
        {
            return;
        }
        assert!(Instant::now() < deadline, "{members:?}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_return_asks_for_the_evidence_of_the_anchor() {
    let listener = Listener::new(
        config(),
        ListenerConfig::default(),
        crate::blocking::ListenerHooks::default(),
    )
    .unwrap();
    let session = Session::start(carrier(&listener), Role::Client, config()).unwrap();
    let peer = listener.accept().unwrap();
    let opens = Arc::new(AtomicUsize::new(0));
    let candidate = |id: &str| {
        let (listener, opens) = (listener.clone(), opens.clone());
        let opener = CarrierOpener::single(move |_| {
            opens.fetch_add(1, Ordering::Relaxed);
            std::future::ready(Ok(carrier(&listener)))
        });
        Candidate::new(id, CarrierKind::Streaming, opener).with_cache_key(id)
    };
    let options = ControllerOptions::new("settle-blocking", vec![candidate("x"), candidate("y")]);
    let controller = SessionController::new(options).unwrap();
    let first = PipeId(0);
    let claim = MemberClaim::new("y", [first]);
    let control = controller
        .manage(&session, target(1, &["y"]), &[claim])
        .unwrap();
    wait_stable(&session, "y");
    session.command(|state| {
        let at = state.now();
        state.core.restart_unproved(first, at);
    });
    let members = session.membership().capacity().members;
    assert_eq!(members[0].stable, Directions::NONE);

    control.set_target(target(2, &["x", "y"])).unwrap();
    wait_stable(&session, "x");
    assert_eq!(opens.load(Ordering::Relaxed), 1);
    controller.close();
    session.abort(crate::VarInt::ZERO, b"");
    peer.abort(crate::VarInt::ZERO, b"");
    listener.close();
}
