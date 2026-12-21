//! The opener sees why each attempt runs: bootstrap, target growth,
//! recovery of a missing direction, a replacement and a manual change each
//! reach the host with their own cause. The clock is paused and every wait is
//! on an observed opener call.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use zmux::control::{
    Candidate, ControllerOptions, GroupTarget, MemberQuota, ReplaceIntent, SessionController,
    SessionTarget, TargetCandidate,
};
use zmux::{
    AttachmentSpec, AttemptCause, CarrierKind, CarrierOpener, ChangeRequest, Config, Directions,
    Listener, ListenerConfig, MemberSpec, OpenStage, PipeAuth, PipeHint, PipeIo, PipeOptions,
    Session,
};

type Calls = Arc<Mutex<Vec<(AttemptCause, OpenStage)>>>;

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 6;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"attempt-cause-psk-0123456789abcd")),
        end_to_end: true,
        ..Default::default()
    };
    c.timeouts.max_idle_timeout = None;
    c.multipath.resume_timeout = Some(Duration::from_hours(1));
    c
}

fn carrier(listener: &Listener) -> PipeIo {
    let (near, far) = tokio::io::duplex(256 * 1024);
    let l = listener.clone();
    tokio::spawn(async move {
        let _ = l
            .handle_pipe(
                PipeIo::new(far),
                PipeHint::from_peer(([127, 0, 0, 1], 0).into()),
            )
            .await;
    });
    PipeIo::new(near).with_carrier(CarrierKind::Streaming)
}

fn opener(listener: &Listener, calls: &Calls) -> CarrierOpener {
    let (l, calls) = (listener.clone(), calls.clone());
    CarrierOpener::new(move |request| {
        calls.lock().unwrap().push((request.cause, request.stage));
        let carriers = request.layout.iter().map(|_| carrier(&l)).collect();
        std::future::ready(zmux::OpenedCarriers::ready(carriers))
    })
}

fn candidate(listener: &Listener, calls: &Calls) -> Candidate {
    Candidate::new("route", CarrierKind::Streaming, opener(listener, calls)).with_layout(vec![
        AttachmentSpec::new(Directions::BOTH, PipeOptions::new()),
    ])
}

fn target(count: usize, replace: Vec<ReplaceIntent>) -> SessionTarget {
    SessionTarget {
        credential: None,
        revision: 1,
        groups: vec![GroupTarget {
            max_replace_batch: None,
            id: "main".into(),
            quotas: vec![MemberQuota {
                affinity: None,
                primary_percent: 0,
                id: "member".into(),
                count,
                directions: Directions::BOTH,
                candidates: vec![TargetCandidate {
                    id: "route".into(),
                    send: None,
                    receive: None,
                }],
            }],
            rotation: zmux::control::RotationPolicy::default(),
        }],
        replace,
    }
}

async fn call(calls: &Calls, index: usize) -> (AttemptCause, OpenStage) {
    loop {
        if let Some(&call) = calls.lock().unwrap().get(index) {
            return call;
        }
        tokio::task::yield_now().await;
    }
}

async fn direct(listener: &Listener) -> (Session, Session) {
    let client = Session::start(carrier(listener), zmux::Role::Client, config())
        .await
        .unwrap();
    let server = listener.accept().await.unwrap();
    (client, server)
}

#[tokio::test(start_paused = true)]
async fn bootstrap_then_growth_then_recovery() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
        let calls = Calls::default();
        let controller = SessionController::new(ControllerOptions::new(
            "cause-bootstrap",
            vec![candidate(&listener, &calls)],
        ))
        .unwrap();
        let (session, control) = controller
            .open(config(), target(2, Vec::new()))
            .await
            .unwrap();
        let control = control.unwrap();
        let _server = listener.accept().await.unwrap();
        assert_eq!(
            call(&calls, 0).await,
            (AttemptCause::Initial, OpenStage::Bootstrap)
        );
        // The bootstrap member covers both directions; the second is growth.
        assert_eq!(
            call(&calls, 1).await,
            (AttemptCause::Target, OpenStage::Join)
        );
        let seen = loop {
            if session.observation().pipe_stats().len() >= 2 {
                break calls.lock().unwrap().len();
            }
            tokio::task::yield_now().await;
        };
        for pipe in session.observation().pipe_stats() {
            if let Some(handle) = session.pipe(pipe.pipe) {
                let _ = handle.abort();
            }
        }
        assert_eq!(
            call(&calls, seen).await,
            (AttemptCause::Recovery, OpenStage::Join)
        );
        control.release().unwrap();
        control.done().await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn replacement_is_a_replace_attempt() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
        let (session, _server) = direct(&listener).await;
        let calls = Calls::default();
        let controller = SessionController::new(ControllerOptions::new(
            "cause-replace",
            vec![candidate(&listener, &calls)],
        ))
        .unwrap();
        let base = session.membership().capacity().members[0].id;
        let control = controller
            .manage(
                &session,
                target(
                    1,
                    vec![ReplaceIntent {
                        avoid: Vec::new(),
                        id: "replace".into(),
                        members: vec![base],
                        min_epoch: 0,
                        observations: Vec::new(),
                    }],
                ),
                None,
            )
            .unwrap();
        assert_eq!(
            call(&calls, 0).await,
            (AttemptCause::Replace, OpenStage::Join)
        );
        control.release().unwrap();
        control.done().await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn manual_change_is_manual() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
        let (session, _server) = direct(&listener).await;
        let calls = Calls::default();
        let mut request = ChangeRequest::new(&session.membership().capacity(), Duration::ZERO);
        request.add.push(MemberSpec {
            candidate: None,
            attachments: vec![AttachmentSpec::new(Directions::BOTH, PipeOptions::new())],
        });
        let change = session.membership().begin_change(request).unwrap();
        let attempt = change.start_member(0, opener(&listener, &calls)).unwrap();
        assert_eq!(attempt.snapshot().cause, AttemptCause::Manual);
        assert_eq!(
            call(&calls, 0).await,
            (AttemptCause::Manual, OpenStage::Join)
        );
        attempt.wait().await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn half_drop_stale_retirement_replans_before_settle() {
    let hold = Duration::from_hours(1);
    #[cfg(zmux_dev_checkout)]
    assert_eq!(hold, stale_retirement_hold());
    let mut cfg = config();
    cfg.multipath.stability.hold_for = hold;
    let listener = Listener::new(cfg.clone(), ListenerConfig::default()).unwrap();
    let session = Session::start(carrier(&listener), zmux::Role::Client, cfg)
        .await
        .unwrap();
    let _server = listener.accept().await.unwrap();
    let calls = Calls::default();
    let mut request = ChangeRequest::new(&session.membership().capacity(), Duration::from_secs(30));
    request.add.push(MemberSpec {
        candidate: None,
        attachments: [Directions::SEND, Directions::RECEIVE]
            .into_iter()
            .map(|dirs| AttachmentSpec::new(dirs, PipeOptions::new()))
            .collect(),
    });
    let old = session.membership().begin_change(request).unwrap();
    let outcome = old
        .start_member(0, opener(&listener, &calls))
        .unwrap()
        .wait()
        .await;
    assert_eq!(outcome.reason, zmux::AttemptReason::Confirmed);
    old.commit().unwrap();
    let old = outcome.member.unwrap();
    session.pipe(outcome.pipes[0]).unwrap().abort().unwrap();
    assert!(
        session
            .membership()
            .capacity()
            .members
            .iter()
            .any(|member| member.id == old
                && !member.complete
                && member.covered == Directions::RECEIVE)
    );
    let controller = SessionController::new(ControllerOptions::new(
        "stale-retirement",
        vec![candidate(&listener, &calls)],
    ))
    .unwrap();
    let control = controller
        .manage(
            &session,
            target(
                1,
                vec![ReplaceIntent {
                    avoid: Vec::new(),
                    id: "retire-old".into(),
                    members: vec![old],
                    min_epoch: 0,
                    observations: Vec::new(),
                }],
            ),
            None,
        )
        .unwrap();
    let mut snapshots = control.subscribe();
    tokio::time::timeout(
        Duration::from_secs(5),
        snapshots.wait_for(|snapshot| {
            snapshot.blocked == Some(zmux::control::ControllerBlock::Stability)
        }),
    )
    .await
    .unwrap()
    .unwrap();
    session.pipe(outcome.pipes[1]).unwrap().abort().unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let capacity = session.membership().capacity();
            if session
                .membership()
                .capacity()
                .members
                .iter()
                .all(|member| member.id != old)
            {
                break;
            }
            session
                .membership()
                .capacity_changed(capacity.observed)
                .await;
        }
    })
    .await
    .unwrap();
    let now = tokio::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(5),
        snapshots.wait_for(|snapshot| {
            snapshot.blocked.is_none()
                && snapshot.deficits.is_empty()
                && snapshot.members.iter().all(|member| member.id != old)
                && snapshot
                    .members
                    .iter()
                    .any(|member| member.complete && member.candidate.is_some())
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(tokio::time::Instant::now(), now);
    control.release().unwrap();
    control.done().await;
}

#[cfg(zmux_dev_checkout)]
include!("attempt_cause/contract.rs");
