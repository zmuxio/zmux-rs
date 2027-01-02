//! A short group whose starts are all gated does not hold back another short
//! group: the pass goes on to it at once instead of waiting for the gate.
//! The clock is paused and every wait is on an observed opener call.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use zmux::control::{
    CacheOutcome, Candidate, CarrierCache, CarrierObservation, ChoicePolicy, ControllerOptions,
    GroupTarget, MemberClaim, MemberQuota, QuotaAffinity, ReplaceIntent, SessionController,
    SessionTarget, TargetCandidate,
};
use zmux::{
    AttachmentSpec, CarrierKind, CarrierOpener, Config, Directions, Listener, ListenerConfig,
    PipeAuth, PipeHint, PipeId, PipeIo, PipeOptions, Session,
};

type Calls = Arc<Mutex<Vec<(&'static str, tokio::time::Instant)>>>;

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 6;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"group-rotation-psk-0123456789abc")),
        end_to_end: true,
        ..Default::default()
    };
    c.timeouts.max_idle_timeout = None;
    c.multipath.resume_timeout = Some(Duration::from_secs(3600));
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

fn opener(listener: &Listener, calls: &Calls, name: &'static str) -> CarrierOpener {
    let (l, calls) = (listener.clone(), calls.clone());
    CarrierOpener::new(move |request| {
        calls
            .lock()
            .unwrap()
            .push((name, tokio::time::Instant::now()));
        let carriers = request.layout.iter().map(|_| carrier(&l)).collect();
        std::future::ready(zmux::OpenedCarriers::ready(carriers))
    })
}

fn candidate(listener: &Listener, calls: &Calls, name: &'static str) -> Candidate {
    wide_candidate(listener, calls, name, 1)
}

/// A candidate whose member has `attachments` attachments.
fn wide_candidate(
    listener: &Listener,
    calls: &Calls,
    name: &'static str,
    attachments: usize,
) -> Candidate {
    Candidate::new(name, CarrierKind::Streaming, opener(listener, calls, name)).with_layout(
        vec![AttachmentSpec::new(Directions::BOTH, PipeOptions::new()); attachments],
    )
}

fn group(id: &str, candidate: &str, count: usize) -> GroupTarget {
    GroupTarget {
        max_replace_batch: None,
        id: id.into(),
        quotas: vec![MemberQuota {
            affinity: None,
            primary_percent: 0,
            id: "q".into(),
            count,
            directions: Directions::BOTH,
            candidates: vec![TargetCandidate {
                id: candidate.into(),
                send: None,
                receive: None,
            }],
        }],
        rotation: zmux::control::RotationPolicy::default(),
    }
}

async fn called(calls: &Calls, count: usize) -> Vec<(&'static str, tokio::time::Instant)> {
    loop {
        {
            let seen = calls.lock().unwrap();
            if seen.len() >= count {
                return seen.clone();
            }
        }
        // A paused clock advances only while everything waits.
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The first group in the rotation is cooling and short, the second is
/// short too: the pass starts the second at once, and goes on filling it
/// while the first cools; the first starts once its cooldown has passed.
#[tokio::test(start_paused = true)]
async fn a_gated_group_passes_to_the_next_short_group() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
        let client = Session::start(carrier(&listener), zmux::Role::Client, config())
            .await
            .unwrap();
        let _server = listener.accept().await.unwrap();
        let calls = Calls::default();
        let cache = CarrierCache::default();
        let source = cache.register_report_source("a", CarrierKind::Streaming, "");
        assert!(
            cache
                .report_from(
                    &source,
                    1,
                    CacheOutcome::Failed,
                    CarrierObservation::default()
                )
                .unwrap()
        );
        assert!(
            cache
                .score("a", CarrierKind::Streaming, "")
                .cooldown
                .is_some(),
            "a is not cooling"
        );
        let mut options = ControllerOptions::new(
            "group-rotation",
            vec![
                candidate(&listener, &calls, "a"),
                candidate(&listener, &calls, "b"),
            ],
        );
        options.cache = Some(cache);
        let controller = SessionController::new(options).unwrap();
        let start = tokio::time::Instant::now();
        // ga comes first in the rotation and is cooling; gb is short too.
        let control = controller
            .manage(
                &client,
                SessionTarget {
                    credential: None,
                    revision: 1,
                    groups: vec![group("ga", "a", 1), group("gb", "b", 2)],
                    replace: Vec::new(),
                },
                &[],
            )
            .unwrap();
        let seen = called(&calls, 3).await;
        let names: Vec<_> = seen.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names[..2],
            ["b", "b"],
            "the pass waited for the cooling group"
        );
        assert_eq!(seen[0].1, start, "gb started at once");
        assert_eq!(names[2], "a");
        assert!(seen[2].1 > start, "ga started before its cooldown passed");
        control.release().unwrap();
        control.done().await;
    })
    .await
    .unwrap();
}

/// A replacement needs the join room of its candidate's attachments. The
/// first group's candidate has more attachments than the session has room
/// for: the pass starts the second group's, which fits, instead of waiting on
/// the first, with or without affinity.
#[tokio::test(start_paused = true)]
async fn a_group_without_join_room_passes_to_the_next_short_group() {
    for affinity in [None, Some(QuotaAffinity::default())] {
        group_without_join_room(affinity).await;
    }
}

async fn group_without_join_room(affinity: Option<QuotaAffinity>) {
    tokio::time::timeout(Duration::from_secs(120), async {
        let mut cfg = config();
        cfg.multipath.steady_attachments = 2;
        let listener = Listener::new(cfg.clone(), ListenerConfig::default()).unwrap();
        let client = Session::start(carrier(&listener), zmux::Role::Client, cfg)
            .await
            .unwrap();
        let _server = listener.accept().await.unwrap();
        let calls = Calls::default();
        let controller = SessionController::new(ControllerOptions::new(
            "group-room",
            vec![
                wide_candidate(&listener, &calls, "a", 3),
                wide_candidate(&listener, &calls, "b", 1),
            ],
        ))
        .unwrap();
        let start = tokio::time::Instant::now();
        let base = client.snapshot().capacity.members[0].id;
        let mut groups = vec![group("ga", "a", 1), group("gb", "b", 1)];
        groups[0].quotas[0].affinity = affinity;
        let control = controller
            .manage(
                &client,
                SessionTarget {
                    credential: None,
                    revision: 1,
                    groups,
                    replace: vec![ReplaceIntent {
                        avoid: Vec::new(),
                        id: "replace".into(),
                        members: vec![base],
                        min_epoch: 0,
                        observations: Vec::new(),
                    }],
                },
                &[],
            )
            .unwrap();
        let seen = called(&calls, 1).await;
        assert_eq!(seen[0].0, "b", "the pass waited on the group without room");
        assert_eq!(seen[0].1, start);
        control.release().unwrap();
        control.done().await;
    })
    .await
    .unwrap();
}

/// Two held quotas both have a better candidate. The first group's has more
/// attachments than the session has room for: the second group's member moves,
/// whether each member upgrades for itself or an affine quota returns.
#[tokio::test(start_paused = true)]
async fn an_upgrade_without_join_room_passes_to_the_next_group() {
    for affinity in [None, Some(QuotaAffinity::default())] {
        upgrade_without_join_room(affinity).await;
    }
}

async fn upgrade_without_join_room(affinity: Option<QuotaAffinity>) {
    tokio::time::timeout(Duration::from_secs(120), async {
        let mut cfg = config();
        cfg.multipath.steady_attachments = 4;
        let listener = Listener::new(cfg.clone(), ListenerConfig::default()).unwrap();
        let client = Session::start(carrier(&listener), zmux::Role::Client, cfg)
            .await
            .unwrap();
        let _server = listener.accept().await.unwrap();
        let calls = Calls::default();
        let cache = CarrierCache::default();
        for better in ["a+", "b+"] {
            let source = cache.register_report_source(better, CarrierKind::Streaming, "");
            for sequence in 1..=30 {
                let usable = CacheOutcome::Usable;
                cache
                    .report_from(&source, sequence, usable, CarrierObservation::default())
                    .unwrap();
            }
        }
        let mut options = ControllerOptions::new(
            "upgrade-room",
            vec![
                wide_candidate(&listener, &calls, "a+", 8),
                wide_candidate(&listener, &calls, "b+", 1),
                candidate(&listener, &calls, "a").with_tier(1),
                candidate(&listener, &calls, "b").with_tier(1),
            ],
        );
        options.cache = Some(cache);
        options.choice = ChoicePolicy::D160;
        let controller = SessionController::new(options).unwrap();
        let target = |revision, better: bool| {
            let mut groups = vec![group("ga", "a", 1), group("gb", "b", 1)];
            for (group, candidate) in groups.iter_mut().zip(["a+", "b+"]) {
                let quota = &mut group.quotas[0];
                quota.affinity = affinity;
                if better {
                    quota.candidates.push(TargetCandidate {
                        id: candidate.into(),
                        send: None,
                        receive: None,
                    });
                }
            }
            SessionTarget {
                credential: None,
                revision,
                groups,
                replace: Vec::new(),
            }
        };
        let control = controller
            .manage(
                &client,
                target(1, false),
                &[MemberClaim::new("a", [PipeId::new(0)])],
            )
            .unwrap();
        control
            .subscribe()
            .wait_for(|s| s.deficits.is_empty() && client.snapshot().capacity.members.len() == 2)
            .await
            .unwrap();
        assert_eq!(called(&calls, 1).await[0].0, "b");
        control.set_target(target(2, true)).unwrap();
        let seen = called(&calls, 2).await;
        assert_eq!(seen[1].0, "b+", "the pass waited on the group without room");
        control.release().unwrap();
        control.done().await;
    })
    .await
    .unwrap();
}
