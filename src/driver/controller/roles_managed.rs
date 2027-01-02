//! The quota primary ratio on a managed binding: the controller marks the
//! standby members' pipes standby in both directions (the outbound flag, and
//! the receive request the peer follows), reports the roles in its snapshot,
//! notifies one capacity change per application that flips a role and none
//! otherwise, and a target with a new percent rewrites the flags of the
//! existing members in place, without new members.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::control::{
    Candidate, ControllerError, ControllerOptions, ControllerSnapshot, GroupTarget, MemberQuota,
    RotationPolicy, SessionController, SessionTarget, TargetCandidate,
};
use crate::{
    AttachmentSpec, CarrierKind, CarrierOpener, Config, Directions, Listener, ListenerConfig,
    PipeAuth, PipeHint, PipeIo, PipeOptions, Session,
};

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 6;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(crate::JoinSecret::new(*b"quota-roles-psk-0123456789abcdef")),
        end_to_end: true,
        ..Default::default()
    };
    c.timeouts.max_idle_timeout = None;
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

fn candidate(listener: &Listener, opens: &Arc<AtomicUsize>) -> Candidate {
    let (joins, opens) = (listener.clone(), opens.clone());
    Candidate::new(
        "route",
        CarrierKind::Streaming,
        CarrierOpener::new(move |request| {
            opens.fetch_add(1, Ordering::Relaxed);
            let carriers = request.layout.iter().map(|_| carrier(&joins)).collect();
            std::future::ready(crate::OpenedCarriers::ready(carriers))
        }),
    )
    .with_layout(vec![AttachmentSpec::new(
        Directions::BOTH,
        PipeOptions::new(),
    )])
}

fn target(revision: u64, primary_percent: u8) -> SessionTarget {
    SessionTarget {
        credential: None,
        revision,
        groups: vec![GroupTarget {
            max_replace_batch: None,
            id: "g".into(),
            quotas: vec![MemberQuota {
                affinity: None,
                primary_percent,
                id: "q".into(),
                count: 3,
                directions: Directions::BOTH,
                candidates: vec![TargetCandidate {
                    id: "route".into(),
                    send: None,
                    receive: None,
                }],
            }],
            rotation: RotationPolicy::default(),
        }],
        replace: Vec::new(),
    }
}

/// Waits until the snapshot of `revision` reports `primaries` of three
/// members primary and both directions of the pipes agree with it: the
/// outbound flag, the local receive order, the receive request and the
/// peer's outbound flag that follows it.
async fn settle(
    (session, peer): (&Session, &Session),
    view: &mut tokio::sync::watch::Receiver<ControllerSnapshot>,
    (revision, percent): (u64, u8),
    primaries: usize,
) {
    loop {
        let snapshot = view.borrow_and_update().clone();
        let roles = snapshot.roles.first();
        let reported = if primaries == 3 {
            snapshot.roles.is_empty()
        } else {
            roles.is_some_and(|r| r.primary.len() == primaries && r.standby.len() == 3 - primaries)
        };
        let stats = session.snapshot().pipes;
        let standby = stats
            .iter()
            .filter(|p| p.send.as_ref().unwrap().standby)
            .count();
        if snapshot.revision == revision
            && session.snapshot().capacity.members.len() == 3
            && reported
            && stats.len() == 3
            && standby == 3 - primaries
            && stats.iter().all(|p| {
                p.receive.as_ref().unwrap().standby_requested == p.send.as_ref().unwrap().standby
                    && session
                        .pipe(p.pipe)
                        .unwrap()
                        .options()
                        .local_receive_preference
                        .is_some_and(|r| r.standby == p.send.as_ref().unwrap().standby)
            })
            && peer
                .snapshot()
                .pipes
                .iter()
                .filter(|p| p.send.as_ref().unwrap().standby)
                .count()
                == 3 - primaries
        {
            if let Some(roles) = roles {
                assert_eq!((roles.group.as_str(), roles.quota.as_str()), ("g", "q"));
                assert_eq!(roles.primary_percent, percent);
                assert!(roles.primary.is_sorted() && roles.standby.is_sorted());
            }
            return;
        }
        tokio::select! {
            _ = view.changed() => {}
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_percent_change_rewrites_the_standby_flags_in_place() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
        let opens = Arc::new(AtomicUsize::new(0));
        let controller = SessionController::new(ControllerOptions::new(
            "quota-roles-managed",
            vec![candidate(&listener, &opens)],
        ))
        .unwrap();
        let mut invalid = target(1, 101);
        invalid.groups[0].quotas[0].count = 1;
        assert!(matches!(
            controller.open(config(), invalid).await,
            Err(ControllerError::Invalid(_))
        ));
        let (session, control) = controller.open(config(), target(1, 67)).await.unwrap();
        let control = control.unwrap();
        let server = listener.accept().await.unwrap();
        let pair = (&session, &server);
        let mut view = control.subscribe();
        settle(pair, &mut view, (1, 67), 2).await;
        let notices = || control.0.role_notices.load(Ordering::Relaxed);
        // Members joined standby, so the first primaries were flips.
        let joined = notices();
        assert!(joined >= 1);
        // Re-applying unchanged roles notifies nothing.
        let observed = session.membership().capacity().observed;
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(notices(), joined);
        assert_eq!(session.membership().capacity().observed, observed);
        let started = opens.load(Ordering::Relaxed);
        assert!(matches!(
            control.set_target(target(2, 101)),
            Err(ControllerError::Invalid(_))
        ));
        control.set_target(target(2, 34)).unwrap();
        settle(pair, &mut view, (2, 34), 1).await;
        assert_eq!(notices(), joined + 1, "one flipping application");
        assert!(session.membership().capacity().observed > observed);
        control.set_target(target(3, 0)).unwrap();
        settle(pair, &mut view, (3, 0), 3).await;
        assert_eq!(notices(), joined + 2, "one flipping application");
        assert_eq!(opens.load(Ordering::Relaxed), started, "no new members");
    })
    .await
    .unwrap();
}
