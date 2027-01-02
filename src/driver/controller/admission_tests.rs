//! Admission decisions at one cut of a virtual clock.

use super::owner_tests::{PausedTokioClock, session_with_policy};
use super::*;
use crate::control::{CacheOutcome, CarrierObservation};
use crate::driver::tokio::Tokio;
use crate::{CarrierKind, CarrierOpener};

fn candidate(id: &str) -> Candidate<Tokio> {
    Candidate::new(
        id,
        CarrierKind::Streaming,
        CarrierOpener::single(|_| async { std::future::pending().await }),
    )
    .with_cache_key(id)
}

fn quota(id: &str, count: usize, names: &[&str]) -> MemberQuota {
    MemberQuota {
        id: id.into(),
        count,
        directions: Directions::BOTH,
        candidates: names
            .iter()
            .map(|&id| TargetCandidate {
                id: id.into(),
                send: None,
                receive: None,
            })
            .collect(),
        affinity: None,
        primary_percent: 0,
    }
}

fn member(id: u64, name: &str) -> MemberSnapshot {
    MemberSnapshot {
        id: MemberId(id),
        candidate: Some(name.into()),
        expected: Directions::BOTH,
        pipes: vec![PipeId(id)],
        covered: Directions::BOTH,
        stable: Directions::BOTH,
        complete: true,
        draining: false,
        held: Vec::new(),
        kept: false,
    }
}

fn intent(id: u64, name: &str) -> ReplaceIntent {
    ReplaceIntent {
        id: id.to_string(),
        members: vec![MemberId(id)],
        min_epoch: id,
        observations: Vec::new(),
        avoid: vec![CandidateAvoidance {
            candidate: name.into(),
            until: None,
        }],
    }
}

#[tokio::test(start_paused = true)]
async fn crossed_replacements_leave_growth_and_recovery_independent() {
    let clock = ClockDomain::with_source(PausedTokioClock);
    let (session, _peer, _listener) = session_with_policy(
        crate::SessionPolicy::with_steady_attachments(6),
        clock.clone(),
    )
    .await;
    let mut options = ControllerOptions::new("crossed", vec![candidate("a"), candidate("b")]);
    options.clock_domain = clock.clone();
    let ctl = SessionController::new(options).unwrap();
    let handle = ctl.manage(&session, SessionTarget::default(), &[]).unwrap();
    let mut target = SessionTarget {
        groups: vec![GroupTarget {
            id: "g".into(),
            quotas: vec![quota("q", 2, &["a", "b"])],
            max_replace_batch: NonZeroUsize::new(2),
            rotation: RotationPolicy::default(),
        }],
        replace: vec![intent(1, "a"), intent(2, "b")],
        ..Default::default()
    };
    let plan = |target: &SessionTarget, need, members| {
        let observed = SessionObservation {
            capacity: session.shared().lock().capacity(),
            members,
            host_change: false,
        };
        Plan::new(
            &handle.0,
            &session,
            target,
            &observed,
            (clock.now(), need),
            (&Recovery::default(), None),
        )
    };
    let members = vec![member(1, "a"), member(2, "b")];
    let first = plan(&target, Directions::NONE, members.clone());
    assert_eq!(
        first.dial,
        Some((1, AttemptCause::Replace, Directions::BOTH))
    );
    assert_eq!(first.drain, [MemberId(1)]);
    assert_eq!(first.epoch, 1);
    let second = plan(
        &target,
        Directions::NONE,
        vec![member(3, "b"), member(2, "b")],
    );
    assert_eq!(
        second.dial,
        Some((0, AttemptCause::Replace, Directions::BOTH))
    );
    assert_eq!(second.drain, [MemberId(2)]);
    let recovery = plan(&target, Directions::RECEIVE, members.clone());
    assert_eq!(
        recovery.dial,
        Some((0, AttemptCause::Recovery, Directions::NONE))
    );
    assert_eq!(recovery.drain, []);
    target.groups[0].quotas = vec![
        quota("q", 1, &["a"]),
        quota("r", 1, &["b"]),
        quota("s", 9, &["a"]),
    ];
    let growth = plan(&target, Directions::NONE, members.clone());
    assert_eq!(
        growth.dial,
        Some((0, AttemptCause::Target, Directions::BOTH))
    );
    assert_eq!(growth.deficit[2].missing, 9);
    assert_eq!(growth.epoch, 0);
    assert_eq!(growth.drain, []);

    // Two intents can constrain the same retirement. The first member
    // cannot use either candidate, but the second can still use a.
    target.groups[0].quotas = vec![quota("q", 2, &["a", "b"])];
    let mut extra = intent(3, "b");
    extra.members = vec![MemberId(1)];
    target.replace.push(extra);
    target.validate(&ctl.0).unwrap();
    let other = plan(&target, Directions::NONE, members.clone());
    assert_eq!(
        other.dial,
        Some((0, AttemptCause::Replace, Directions::BOTH))
    );
    assert_eq!(other.drain, [MemberId(2)]);
    assert_eq!(other.epoch, 2);
    target.replace[2].avoid.clear();
    let both = plan(&target, Directions::NONE, members);
    assert_eq!(
        both.dial,
        Some((1, AttemptCause::Replace, Directions::BOTH))
    );
    assert_eq!(both.drain, [MemberId(1)]);
    assert_eq!(both.epoch, 3);
    handle.release().unwrap();
}

#[tokio::test(start_paused = true)]
async fn split_layout_does_not_block_smaller_layout_or_another_quota() {
    let clock = ClockDomain::with_source(PausedTokioClock);
    let (session, _peer, _listener) = session_with_policy(
        crate::SessionPolicy::with_steady_attachments(2),
        clock.clone(),
    )
    .await;
    let split = candidate("split").with_layout(
        [Directions::SEND, Directions::RECEIVE]
            .map(|dir| crate::AttachmentSpec::new(dir, crate::PipeOptions::new()))
            .into(),
    );
    let mut options = ControllerOptions::new(
        "split-scan",
        vec![split, candidate("single").with_standby(true)],
    );
    options.clock_domain = clock.clone();
    let ctl = SessionController::new(options).unwrap();
    let handle = ctl.manage(&session, SessionTarget::default(), &[]).unwrap();
    for quotas in [
        vec![quota("a", 1, &["split"]), quota("b", 1, &["single"])],
        vec![quota("a", 1, &["split", "single"])],
    ] {
        let target = SessionTarget {
            groups: vec![GroupTarget {
                id: "g".into(),
                quotas,
                max_replace_batch: None,
                rotation: RotationPolicy::default(),
            }],
            ..Default::default()
        };
        let observed = SessionObservation {
            capacity: session.shared().lock().capacity(),
            members: Vec::new(),
            host_change: false,
        };
        let plan = Plan::new(
            &handle.0,
            &session,
            &target,
            &observed,
            (clock.now(), Directions::NONE),
            (&Recovery::default(), None),
        );
        assert_eq!(plan.dial, Some((1, AttemptCause::Target, Directions::BOTH)));
    }
    handle.release().unwrap();
}

#[tokio::test(start_paused = true)]
async fn return_prefers_ready_then_earliest_hold() {
    let clock = ClockDomain::with_source(PausedTokioClock);
    let (session, _peer, _listener) = session_with_policy(
        crate::SessionPolicy::with_steady_attachments(3),
        clock.clone(),
    )
    .await;
    let mut options = ControllerOptions::new(
        "returns",
        vec![candidate("a"), candidate("b"), candidate("anchor")],
    );
    options.clock_domain = clock.clone();
    let controller = SessionController::new(options).unwrap();
    let ctl = &controller.0;
    let mut rule = quota("q", 1, &["a", "b", "anchor"]);
    rule.affinity = Some(QuotaAffinity::default());
    let probe = || ctl.return_target((&ctl.dial_after, &session), &rule, 2, clock.now());
    let fault = |i| {
        let c = ctl.candidate(i);
        ctl.cache.record(c.key(), &c, CacheOutcome::Failed, true);
        assert!(ctl.cache.reset_cooldown(c.key(), c.kind(), ""));
    };
    fault(1);
    let due = clock.now() + QuotaAffinity::DEFAULT_RETURN_HOLD;
    tokio::time::advance(Duration::from_secs(1)).await;
    fault(0);
    let pending = probe();
    assert_eq!(pending.candidate, Some(1));
    assert_eq!(pending.eligible_at, Some(due));
    assert!(pending.ready.is_none());
    tokio::time::advance(due - clock.now()).await;
    let ready = probe();
    assert_eq!(ready.candidate, Some(1));
    assert_eq!(ready.ready.unwrap().id, CandidateId::from("b"));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(probe().candidate, Some(0));
}

#[tokio::test(start_paused = true)]
async fn upgrade_uses_three_original_success_times_including_after_import() {
    let mut config = CarrierCacheConfig::default();
    let clock = ClockDomain::with_source(PausedTokioClock);
    config.clock_domain = clock.clone();
    config.half_life = Duration::from_secs(30);
    let config = config.with_wall_clock(|| std::time::SystemTime::UNIX_EPOCH);
    let cache = CarrierCache::new(config.clone()).unwrap();
    let kind = CarrierKind::Streaming;
    let check = |cache: &CarrierCache, expected| {
        let rank = cache.rank_at("a", kind, "", clock.now());
        assert_eq!(upgrade_score_passes(&rank, rank.reliability), expected);
        assert!(!upgrade_score_passes(&rank, rank.reliability + 0.01));
    };
    let start = clock.now();
    for _ in 0..3 {
        cache.record("a", &candidate("a"), CacheOutcome::Failed, true);
    }
    check(&cache, false);
    tokio::time::advance(Duration::from_secs(10)).await;
    for at in [clock.now(), start, clock.now()] {
        cache
            .report(
                "a",
                kind,
                "",
                CacheOutcome::Usable,
                CarrierObservation {
                    at: Some(at),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    check(&cache, true);
    let loaded = CarrierCache::new(config).unwrap();
    loaded.import(&cache.export().unwrap()).unwrap();
    check(&loaded, true);
    tokio::time::advance(Duration::from_secs(20)).await;
    for cache in [&cache, &loaded] {
        cache.record("a", &candidate("a"), CacheOutcome::Survived, false);
        check(cache, false);
        cache.record("a", &candidate("a"), CacheOutcome::Usable, false);
        check(cache, true);
        assert_eq!(cache.score("a", kind, "").attempts, 7);
    }
}

#[tokio::test(start_paused = true)]
async fn bootstrap_wakes_on_rekey_without_waiting_for_old_retry() {
    let clock = ClockDomain::with_source(PausedTokioClock);
    let mut options =
        ControllerOptions::new("bootstrap-keys", vec![candidate("a"), candidate("b")]);
    options.clock_domain = clock;
    options.choice = ChoicePolicy::D160;
    let ctl = SessionController::new(options).unwrap();
    let cache = &ctl.0.cache;
    for id in ["a", "b"] {
        cache.record(id, &candidate(id), CacheOutcome::Rejected, true);
    }
    cache.record("preferred", &candidate("b"), CacheOutcome::Usable, false);
    let mut open = std::pin::pin!(ctl.open(Config::default(), SessionTarget::default()));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(open.as_mut().poll(&mut cx).is_pending());
    ctl.rekey_candidates(
        [
            ("a".into(), "other".into()),
            ("b".into(), "preferred".into()),
        ]
        .into(),
    )
    .unwrap();
    assert!(open.as_mut().poll(&mut cx).is_pending());
    assert!(
        cache
            .retry_metrics("preferred", CarrierKind::Streaming, "")
            .in_flight
    );
    assert!(
        !cache
            .retry_metrics("other", CarrierKind::Streaming, "")
            .in_flight
    );
    ctl.close();
    assert!(matches!(
        open.as_mut().poll(&mut cx),
        std::task::Poll::Ready(Err(ControllerError::Closed))
    ));
}

#[tokio::test(start_paused = true)]
async fn bootstrap_reranks_while_waiting_for_domain_permits() {
    let clock = ClockDomain::with_source(PausedTokioClock);
    let mut options =
        ControllerOptions::new("bootstrap-permits", vec![candidate("a"), candidate("b")]);
    options.clock_domain = clock;
    options.limits.concurrent_openers = NonZeroUsize::MIN;
    options.choice = ChoicePolicy::D160;
    let ctl = SessionController::new(options).unwrap();
    let cache = &ctl.0.cache;
    let other = ctl.0.domain.owner();
    let permit = other
        .grant(
            Demand {
                opener: true,
                cleanup: 1,
            },
            false,
        )
        .unwrap();
    let mut open = std::pin::pin!(ctl.open(Config::default(), SessionTarget::default()));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(open.as_mut().poll(&mut cx).is_pending());
    cache.record("b", &candidate("b"), CacheOutcome::Usable, false);
    drop(permit);
    assert!(open.as_mut().poll(&mut cx).is_pending());
    assert!(
        cache
            .retry_metrics("b", CarrierKind::Streaming, "")
            .in_flight
    );
    assert!(
        !cache
            .retry_metrics("a", CarrierKind::Streaming, "")
            .in_flight
    );
    ctl.close();
    assert!(matches!(
        open.as_mut().poll(&mut cx),
        std::task::Poll::Ready(Err(ControllerError::Closed))
    ));
}

#[tokio::test(start_paused = true)]
async fn controllers_sharing_a_connection_count_each_round_once_across_sessions() {
    let clock = ClockDomain::with_source(PausedTokioClock);
    let mut config = CarrierCacheConfig::default();
    config.clock_domain = clock.clone();
    let cache = CarrierCache::new(config).unwrap();
    let controller = |domain| {
        let mut options = ControllerOptions::new(domain, vec![candidate("shared")]);
        options.clock_domain = clock.clone();
        options.cache = Some(cache.clone());
        SessionController::new(options).unwrap()
    };
    let a = controller("shared-round-a");
    let b = controller("shared-round-b");
    let connection = Arc::new(());
    let mut sessions = Vec::new();
    for (controller, round) in [(&a, 2), (&b, 1), (&a, 1), (&b, 2)] {
        let (session, peer, listener) = session_with_policy(
            crate::SessionPolicy::with_steady_attachments(2),
            clock.clone(),
        )
        .await;
        let control = controller
            .manage(
                &session,
                SessionTarget::default(),
                &[MemberClaim::new("shared", [PipeId(0)])],
            )
            .unwrap();
        session.command(|state| {
            let pipe = PipeId(0);
            let before = state.core.pipe_health(pipe).unwrap().send;
            let reason = crate::PipeHealthReason::CarrierError;
            let at = state.now();
            let report = crate::adapter::CarrierFailureReport::new(
                crate::CarrierConnId::new(&connection),
                std::num::NonZeroU64::new(round).unwrap(),
                std::io::ErrorKind::ConnectionReset,
            );
            let physical = Arc::new(crate::CarrierFailureEvent {
                report,
                at,
                retry_at: None,
            });
            for half in [crate::PipeHalf::Outbound, crate::PipeHalf::Inbound] {
                state
                    .pipe_end(pipe)
                    .report_health(&crate::PipeHealthChange {
                        seq: 1,
                        pipe,
                        half,
                        before,
                        after: crate::DirectionHealth {
                            reason,
                            state: crate::PipeHealthState::Ended,
                            can_carry: false,
                            settled: false,
                            ..before
                        },
                        reason,
                        at,
                        since_join: Duration::ZERO,
                        failure: None,
                        physical_failure: Some(physical.clone()),
                    });
            }
        });
        sessions.push((session, peer, listener, control));
    }
    assert_eq!(
        cache
            .retry_metrics("shared", CarrierKind::Streaming, "")
            .faults,
        2
    );
    assert_eq!(
        cache
            .score("shared", CarrierKind::Streaming, "")
            .short_drops,
        4.0
    );
    for (_, _, _, control) in &sessions {
        control.release().unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn replacing_an_avoided_cooling_anchor_is_adoption_not_failover() {
    let clock = ClockDomain::with_source(PausedTokioClock);
    let (session, _peer, _listener) = session_with_policy(
        crate::SessionPolicy::with_steady_attachments(3),
        clock.clone(),
    )
    .await;
    let mut options =
        ControllerOptions::new("avoided-anchor", vec![candidate("a"), candidate("b")]);
    options.clock_domain = clock.clone();
    let ctl = SessionController::new(options).unwrap();
    let handle = ctl.manage(&session, SessionTarget::default(), &[]).unwrap();
    let mut rule = quota("q", 1, &["a", "b"]);
    rule.affinity = Some(QuotaAffinity {
        return_hold: Some(ReturnHold::Never),
    });
    let mut target = SessionTarget {
        groups: vec![GroupTarget {
            id: "g".into(),
            quotas: vec![rule],
            max_replace_batch: None,
            rotation: RotationPolicy::default(),
        }],
        ..Default::default()
    };
    let plan = |target: &SessionTarget, members| {
        let observed = SessionObservation {
            capacity: session.shared().lock().capacity(),
            members,
            host_change: false,
        };
        Plan::new(
            &handle.0,
            &session,
            target,
            &observed,
            (clock.now(), Directions::NONE),
            (&Recovery::default(), None),
        )
    };
    let old = member(1, "a");
    let new = member(2, "b");
    assert_eq!(
        plan(&target, vec![old.clone()]).affinity[0].anchor,
        Some("a".into())
    );
    target.replace.push(intent(1, "a"));
    ctl.0
        .cache
        .record("a", &candidate("a"), CacheOutcome::Rejected, true);
    let replace = plan(&target, vec![old.clone()]);
    assert_eq!(
        replace.dial,
        Some((1, AttemptCause::Replace, Directions::BOTH))
    );
    assert!(replace.moves.is_none());
    let pending = plan(&target, vec![old, new.clone()]);
    assert_eq!(pending.affinity[0].anchor, Some("a".into()));
    assert_eq!(
        plan(&target, vec![new]).affinity[0].anchor,
        Some("b".into())
    );
    assert_eq!(
        lock(&handle.0.affinity)
            .switches
            .get(AffinityCause::Failover),
        0
    );
    assert_eq!(
        ctl.0
            .cache
            .retry_metrics("a", CarrierKind::Streaming, "")
            .faults,
        1
    );
    handle.release().unwrap();
}

#[tokio::test(start_paused = true)]
async fn replacement_batch_fits_the_local_carrier_budget() {
    let clock = ClockDomain::with_source(PausedTokioClock);
    let mut policy = crate::SessionPolicy::with_steady_attachments(6);
    policy.limits.local_carriers = NonZeroUsize::new(4);
    let (session, _peer, _listener) = session_with_policy(policy, clock).await;
    let capacity = session.membership().capacity();
    assert_eq!(capacity.local_carrier_limit - capacity.local_carriers, 3);
    let drain = [MemberId(2), MemberId(3)];
    assert_eq!(replacement_size(&session, &drain, 1), 2);
    assert_eq!(replacement_size(&session, &drain, 2), 1);
}
