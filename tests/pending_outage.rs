//! A confirmed member, a replacement waiting for stability or a split
//! growth, that drops with every other carrier: the controller must redial
//! for recovery at once, not wait for a batch deadline. The clock is paused, so a wait for any
//! deadline would move it; the redial must come at the instant of the outage.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;
use zmux::control::{
    Candidate, ControllerBlock, ControllerOptions, GroupTarget, MemberClaim, MemberQuota,
    ReplaceIntent, SessionControl, SessionController, SessionTarget, TargetCandidate,
};
use zmux::{
    AttachmentSpec, AttemptCause, AttemptId, CarrierKind, CarrierOpener, Config, Directions,
    Listener, ListenerConfig, OpenRequest, PipeAuth, PipeHint, PipeId, PipeIo, PipeOptions,
    Session, SessionEvent,
};

fn config(hold: Duration) -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 6;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"pending-outage-psk-0123456789abc")),
        end_to_end: true,
        ..Default::default()
    };
    c.timeouts.max_idle_timeout = None;
    c.multipath.resume_timeout = Some(Duration::from_secs(3600));
    c.multipath.stability.hold_for = hold;
    c
}

fn hint() -> PipeHint {
    PipeHint::from_peer(([127, 0, 0, 1], 0).into())
}

fn carrier(listener: &Listener) -> PipeIo {
    let (near, far) = tokio::io::duplex(256 * 1024);
    let l = listener.clone();
    tokio::spawn(async move {
        let _ = l.handle_pipe(PipeIo::new(far), hint()).await;
    });
    PipeIo::new(near).with_carrier(CarrierKind::Streaming)
}

async fn direct(listener: &Listener, cfg: Config) -> (Session, Session) {
    let client = Session::start(carrier(listener), zmux::Role::Client, cfg)
        .await
        .unwrap();
    let server = listener.accept().await.unwrap();
    (client, server)
}

/// Opener causes by attempt, and the dial instants, of every candidate.
#[derive(Clone, Default)]
struct Dials {
    at: Arc<Mutex<Vec<Instant>>>,
    causes: Arc<Mutex<HashMap<AttemptId, AttemptCause>>>,
}

/// A candidate of `layout` whose opens are recorded in `dials`.
fn candidate(id: &str, listener: &Listener, layout: &[Directions], dials: &Dials) -> Candidate {
    let (l, d) = (listener.clone(), dials.clone());
    let count = layout.len();
    let open = CarrierOpener::new(move |request: OpenRequest| {
        d.at.lock().unwrap().push(Instant::now());
        d.causes
            .lock()
            .unwrap()
            .insert(request.attempt, request.cause);
        let carriers = (0..count).map(|_| carrier(&l)).collect();
        std::future::ready(zmux::OpenedCarriers::ready(carriers))
    });
    let l = listener.clone();
    Candidate::new(
        id,
        CarrierKind::Streaming,
        CarrierOpener::single(move |_| std::future::ready(Ok(carrier(&l)))),
    )
    .with_cache_key(id)
    .with_join_opener(
        layout
            .iter()
            .map(|&directions| AttachmentSpec::new(directions, PipeOptions::new()))
            .collect(),
        open,
    )
}

fn quota(id: &str, candidate: &str) -> MemberQuota {
    MemberQuota {
        affinity: None,
        primary_percent: 0,
        id: id.into(),
        count: 1,
        directions: Directions::BOTH,
        candidates: vec![TargetCandidate {
            id: candidate.into(),
            send: None,
            receive: None,
        }],
    }
}

fn target(quotas: Vec<MemberQuota>, replace: Vec<ReplaceIntent>) -> SessionTarget {
    SessionTarget {
        credential: None,
        revision: 1,
        groups: vec![GroupTarget {
            max_replace_batch: None,
            id: "main".into(),
            quotas,
            rotation: zmux::control::RotationPolicy::default(),
        }],
        replace,
    }
}

/// Aborts every pipe of `session` and returns the instant of the outage.
fn abort_all(session: &Session) -> Instant {
    let at = Instant::now();
    zmux::__private::test_hooks::abort_all_pipes(session);
    at
}

async fn redial_after(dials: &Dials, seen: usize) -> Instant {
    loop {
        if let Some(&at) = dials.at.lock().unwrap().get(seen) {
            return at;
        }
        tokio::task::yield_now().await;
    }
}

/// The controller events read so far, batches numbered by first appearance.
#[derive(Default)]
struct Events(HashMap<u64, usize>);

impl Events {
    async fn read(&mut self, session: &Session, dials: &Dials) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(Some(event)) = tokio::time::timeout(Duration::ZERO, session.next_event()).await
        {
            let mut batch = |id: u64| {
                let next = self.0.len() + 1;
                *self.0.entry(id).or_insert(next)
            };
            out.push(match event {
                SessionEvent::TargetChanged { .. } => "TargetChanged".to_owned(),
                SessionEvent::BatchReserved { batch: id, .. } => {
                    format!("BatchReserved #{}", batch(id))
                }
                SessionEvent::BatchRolledBack { batch: id, .. } => {
                    format!("BatchRolledBack #{}", batch(id))
                }
                SessionEvent::DrainCommitted { batch: id, .. } => {
                    format!("DrainCommitted #{}", batch(id))
                }
                SessionEvent::AttemptStarted {
                    batch: id, attempt, ..
                } => {
                    let cause = dials.causes.lock().unwrap()[&attempt];
                    format!("AttemptStarted #{} {cause:?}", batch(id))
                }
                SessionEvent::AttemptFinished {
                    batch: id, reason, ..
                } => {
                    format!("AttemptFinished #{} {reason:?}", batch(id))
                }
                _ => continue,
            });
        }
        out
    }
}

/// Waits for a converged controller and checks its counts.
async fn converged(
    session: &Session,
    control: &SessionControl,
    blocked: Option<ControllerBlock>,
    members: usize,
    local: usize,
) {
    let mut view = control.subscribe();
    let v = view
        .wait_for(|v| {
            let joined = session.snapshot().capacity.members;
            v.blocked == blocked
                && v.attempts.is_empty()
                && joined.len() == members
                && joined.iter().all(|m| m.complete)
        })
        .await
        .unwrap()
        .clone();
    let c = &v.capacity;
    assert_eq!(
        (
            c.local_attachments,
            c.reserved_attachments,
            c.pending_peer_joins
        ),
        (local, 0, 0),
        "{c:?}"
    );
    assert!(
        v.deficits.is_empty() || blocked.is_some(),
        "{:?}",
        v.deficits
    );
}

/// The cross-language lock 5 scenario: the bootstrap member "base" and a
/// confirmed Join of "c" (a growth with a split layout, or a replacement of
/// base waiting for stability) drop together. zmux-go
/// `pending_batch_outage_test.go` and zmux-java `LocksAuditTest` assert the same
/// observables.
async fn confirmed_batch_outage(growth: bool) {
    tokio::time::timeout(Duration::from_secs(30), async {
        let cfg = config(Duration::from_secs(3600));
        let listener = Listener::new(cfg.clone(), ListenerConfig::default()).unwrap();
        let (session, _peer) = direct(&listener, cfg).await;
        let dials = Dials::default();
        let base = session.snapshot().capacity.members[0].id;
        let layout: &[Directions] = if growth {
            &[Directions::SEND, Directions::RECEIVE]
        } else {
            &[Directions::BOTH]
        };
        let controller = SessionController::new(ControllerOptions::new(
            if growth {
                "pending-growth"
            } else {
                "pending-replacement"
            },
            vec![
                // base ranks behind c, so recovery redials c whatever evidence scores them.
                candidate("base", &listener, &[Directions::BOTH], &dials).with_tier(1),
                candidate("c", &listener, layout, &dials),
            ],
        ))
        .unwrap();
        let target = if growth {
            target(
                vec![quota("base", "base"), quota("member", "c")],
                Vec::new(),
            )
        } else {
            target(
                vec![quota("member", "c")],
                vec![ReplaceIntent {
                    avoid: Vec::new(),
                    id: "replace".into(),
                    members: vec![base],
                    min_epoch: 0,
                    observations: Vec::new(),
                }],
            )
        };
        let control = controller
            .manage(
                &session,
                target,
                &[MemberClaim::new("base", [PipeId::new(0)])],
            )
            .unwrap();
        let mut events = Events::default();
        let start = if growth {
            converged(&session, &control, None, 2, 3).await;
            "AttemptStarted #1 Target"
        } else {
            // Confirmed; the hour-long hold keeps it from settling.
            converged(&session, &control, Some(ControllerBlock::Stability), 2, 2).await;
            "AttemptStarted #1 Replace"
        };
        assert_eq!(
            events.read(&session, &dials).await,
            [
                "TargetChanged",
                "BatchReserved #1",
                start,
                "AttemptFinished #1 Confirmed"
            ]
        );
        let seen = dials.at.lock().unwrap().len();
        let outage = abort_all(&session);
        assert_eq!(redial_after(&dials, seen).await, outage);
        if growth {
            converged(&session, &control, None, 2, 3).await;
            assert_eq!(
                events.read(&session, &dials).await,
                [
                    "BatchReserved #2",
                    "AttemptStarted #2 Recovery",
                    "AttemptFinished #2 Confirmed",
                    "BatchReserved #3",
                    "AttemptStarted #3 Target",
                    "AttemptFinished #3 Confirmed",
                ]
            );
        } else {
            converged(&session, &control, None, 1, 1).await;
            assert_eq!(
                events.read(&session, &dials).await,
                [
                    "BatchRolledBack #1",
                    "BatchReserved #2",
                    "AttemptStarted #2 Recovery",
                    "AttemptFinished #2 Confirmed",
                ]
            );
        }
        // Recovery came from c, a growth refill from base.
        let candidates: Vec<_> = session
            .snapshot()
            .capacity
            .members
            .iter()
            .map(|m| m.candidate.clone().unwrap())
            .collect();
        let want: &[&str] = if growth { &["c", "base"] } else { &["c"] };
        assert_eq!(
            candidates,
            want.iter()
                .map(|&c| c.into())
                .collect::<Vec<zmux::CandidateId>>()
        );
        control.release().unwrap();
        control.done().await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_pending_replacement_that_drops_with_every_carrier_recovers_at_once() {
    confirmed_batch_outage(false).await;
}

#[tokio::test(start_paused = true)]
async fn a_split_growth_that_drops_with_every_carrier_recovers_at_once() {
    confirmed_batch_outage(true).await;
}
