use super::*;
use crate as zmux;
#[cfg(feature = "tokio")]
use crate::CarrierOpener;
use crate::MonotonicClock as _;
#[cfg(not(feature = "tokio"))]
use crate::blocking::CarrierOpener;
#[cfg(not(feature = "tokio"))]
use crate::blocking::control::Candidate;
#[cfg(feature = "tokio")]
use crate::control::Candidate;
use crate::driver::capacity_change::OpenerAdmission as _;

#[path = "../../../tests/common/cache_vectors.rs"]
pub(super) mod cache_vectors;

#[test]
fn durations_beyond_the_configured_clock_are_valid() {
    struct FixedClock(Instant);

    impl crate::MonotonicClock for FixedClock {
        fn now(&self) -> Instant {
            self.0
        }

        fn sleep_until(
            &self,
            _deadline: Instant,
        ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(std::future::pending())
        }
    }

    let origin = Instant::now();
    // Find the end of this platform's Instant range to whole seconds.
    let mut low = 0;
    let mut high = u64::MAX;
    while low + 1 < high {
        let middle = low.midpoint(high);
        if origin.checked_add(Duration::from_secs(middle)).is_some() {
            low = middle;
        } else {
            high = middle;
        }
    }
    let end = origin.checked_add(Duration::from_secs(low)).unwrap();
    let second = Duration::from_secs(1);
    let mut backoff = Backoff::new(second, Duration::from_secs(3));
    assert!(backoff.validate().is_ok());
    let mut config = CarrierCacheConfig {
        clock_domain: crate::ClockDomain::with_source(FixedClock(
            end.checked_sub(backoff.max).unwrap(),
        )),
        half_life: second,
        drop_window: second,
        health_reset: second,
        performance_window: second,
        backoff,
        ..CarrierCacheConfig::default()
    };
    assert!(CarrierCache::new(config.clone()).is_ok());
    backoff.jitter_up = 1.0;
    config.backoff = backoff;
    assert!(CarrierCache::new(config.clone()).is_ok());
    config.performance_window = Duration::from_secs(5);
    assert!(CarrierCache::new(config).is_ok());
}

#[test]
fn exposure_is_independent_of_observation_intervals() {
    let config = CarrierCacheConfig {
        half_life: Duration::from_secs(10),
        ..CarrierCacheConfig::default()
    };
    let cache = CarrierCache::new(config).unwrap();
    let clock = Clock {
        mono: Instant::now() + Duration::from_secs(10),
        wall: OffsetDateTime::UNIX_EPOCH,
    };
    let key = |name: &str| (name.to_owned(), CarrierKind::Quic, String::new());
    for (name, age, span) in [("whole", 0, 10), ("split", 5, 5), ("split", 0, 5)] {
        cache
            .update(
                &key(name),
                CacheOutcome::Lifetime,
                CarrierObservation {
                    at: clock.mono.checked_sub(Duration::from_secs(age)),
                    duration: Duration::from_secs(span),
                    ..CarrierObservation::default()
                },
                Write {
                    clock: Some(clock),
                    ..Write::new(true)
                },
            )
            .unwrap();
    }
    let history = cache.entries();
    let whole = history[&key("whole")].history.late_seconds;
    let split = history[&key("split")].history.late_seconds;
    assert!((whole - split).abs() < 1e-10);
}

fn retry_cache() -> (CarrierCacheConfig, cache_vectors::VectorClock, Candidate) {
    let wall = OffsetDateTime::UNIX_EPOCH;
    let clock = cache_vectors::VectorClock::new(wall);
    let mut config = CarrierCacheConfig::default().with_wall_clock(move || wall.into());
    config.clock_domain = crate::ClockDomain::with_source(clock.clone());
    config.backoff = Backoff::new(Duration::from_secs(60), Duration::from_secs(60));
    config.backoff.jitter = 0.0;
    let candidate = Candidate::new(
        "test",
        CarrierKind::Quic,
        CarrierOpener::single(|_| async { panic!("cache tests do not invoke the opener") }),
    );
    (config, clock, candidate)
}

#[test]
fn late_attempt_uses_the_remaining_key_demand() {
    let (mut config, _, candidate) = retry_cache();
    config.recovery_sample = || 1.0;
    let cache = CarrierCache::new(config).unwrap();
    let key = candidate_key("aliases", &candidate);
    cache.recovery_demand(&key, true);
    let permit = cache
        .begin("aliases", &candidate, StartKind::RECOVERY, None)
        .unwrap();
    let start = permit.start_handle();
    start.start().unwrap();
    cache.recovery_demand(&key, true);
    cache.recovery_demand(&key, false);
    assert!(
        permit
            .commit_cadence(
                crate::AttemptReason::DialFailed,
                true,
                cache.clock_domain().now(),
                Some(start.sample()),
                None
            )
            .is_ok()
    );
    drop(permit);
    assert!(matches!(
        cache.begin("aliases", &candidate, StartKind::RECOVERY, None),
        Err(RetryAdmission::RecoveryWait)
    ));
    cache.recovery_demand(&key, false);
    assert!(
        cache
            .begin("aliases", &candidate, StartKind::RECOVERY, None)
            .is_ok()
    );
}

#[test]
fn recovery_cadence_uses_one_sample_per_failure() {
    let (mut config, clock, candidate) = retry_cache();
    config.recovery_sample = || 1.0;
    let cache = CarrierCache::new(config).unwrap();
    cache.recovery_demand(&candidate_key("route", &candidate), true);
    let begin = || cache.begin("route", &candidate, StartKind::RECOVERY, None);
    cache.record("route", &candidate, CacheOutcome::Failed, true);
    // Half of the time since the first attempt, which the waits lengthen.
    for millis in [1000, 1000, 1000, 1500, 2250, 3375] {
        let permit = begin().unwrap();
        let start = permit.start_handle();
        start.start().unwrap();
        assert!(
            permit
                .commit_cadence(
                    crate::AttemptReason::DialFailed,
                    true,
                    cache.clock_domain().now(),
                    Some(start.sample()),
                    None
                )
                .is_ok()
        );
        drop(permit);
        clock.advance(
            Duration::from_millis(millis)
                .checked_sub(Duration::from_nanos(1))
                .unwrap(),
        );
        assert!(matches!(begin(), Err(RetryAdmission::RecoveryWait)));
        clock.advance(Duration::from_nanos(1));
    }
    let permit = begin().unwrap();
    let start = permit.start_handle();
    start.start().unwrap();
    assert!(matches!(begin(), Err(RetryAdmission::AlreadyInFlight)));
    permit.confirm();
    drop(permit);
    assert!(begin().is_ok());
    cache.recovery_demand(&candidate_key("route", &candidate), false);
}

/// Score cooling never moves the recovery cadence, and a snapshot does not
/// carry the cadence: an imported cache starts recovery from nothing.
#[test]
fn recovery_cadence_is_independent_of_cooling_and_not_exported() {
    let (mut config, clock, candidate) = retry_cache();
    config.recovery_sample = || 1.0;
    let cache = CarrierCache::new(config.clone()).unwrap();
    let key = candidate_key("route", &candidate);
    cache.recovery_demand(&key, true);
    for _ in 0..5 {
        let permit = cache
            .begin("route", &candidate, StartKind::RECOVERY, None)
            .unwrap();
        let start = permit.start_handle();
        start.start().unwrap();
        let at = cache.clock_domain().now();
        assert!(
            permit
                .commit_cadence(crate::AttemptReason::DialFailed, true, at, Some(1.0), None)
                .is_ok()
        );
        drop(permit);
        clock.advance(
            cache
                .retry_metrics("route", candidate.kind(), "")
                .recovery_sampled,
        );
    }
    let cadence = |cache: &CarrierCache| {
        let m = cache.retry_metrics("route", candidate.kind(), "");
        (m.recovery_nominal, m.recovery_sampled, m.recovery_retry_at)
    };
    let before = cadence(&cache);
    assert_eq!(before.0, Duration::from_millis(2250));
    let level = cache.score("route", candidate.kind(), "").cooldown_level;
    cache.record("route", &candidate, CacheOutcome::Failed, true);
    cache.record("route", &candidate, CacheOutcome::ShortDrop, true);
    assert!(cache.score("route", candidate.kind(), "").cooldown_level > level);
    assert_eq!(cadence(&cache), before, "score cooling moved recovery");
    clock.advance(Duration::from_secs(120));
    assert_eq!(cadence(&cache), before, "cooling expiry moved recovery");

    let loaded = CarrierCache::new(config).unwrap();
    loaded.import(&cache.export().unwrap()).unwrap();
    assert!(loaded.score("route", candidate.kind(), "").cooldown_level > 0);
    assert_eq!(cadence(&loaded), (Duration::ZERO, Duration::ZERO, None));
    cache.recovery_demand(&key, false);
    assert_eq!(cadence(&cache), (Duration::ZERO, Duration::ZERO, None));
}

/// A protocol RTT sample keeps its sample time and expiry: without an
/// estimator expiry it lasts the performance window, an estimator expiry
/// (shorter or longer) replaces the window, and it is reported and ranks
/// the carrier until exactly then; at its expiry it is absent.
#[test]
fn an_rtt_sample_carries_its_time_and_expiry() {
    let (config, clock, candidate) = retry_cache();
    let window = config.performance_window;
    let cache = CarrierCache::new(config).unwrap();
    let kind = candidate.kind();
    let report = |at, valid_for| {
        let observation = CarrierObservation {
            at: Some(at),
            rtt: Some(Duration::from_millis(50)),
            valid_for,
            ..CarrierObservation::default()
        };
        cache
            .report("rtt", kind, "", CacheOutcome::Performance, observation)
            .unwrap();
    };
    let expiry = |sampled: Instant, valid_for: Duration| {
        let rtt = cache.score("rtt", kind, "").rtt.unwrap();
        assert_eq!(rtt.value, 0.05);
        let now = cache.clock_domain().now();
        assert_eq!(rtt.age, now - sampled);
        assert_eq!(rtt.valid_for, valid_for);
        let last = (sampled + valid_for)
            .checked_sub(Duration::from_nanos(1))
            .unwrap();
        clock.advance(last.duration_since(now));
        let fresh = cache.score("rtt", kind, "");
        assert_eq!(
            fresh.rtt.unwrap().age,
            valid_for.checked_sub(Duration::from_nanos(1)).unwrap()
        );
        clock.advance(Duration::from_nanos(1));
        let stale = cache.score("rtt", kind, "");
        assert!(
            fresh.score > stale.score * 1.4,
            "{} vs {}",
            fresh.score,
            stale.score
        );
        assert!(
            stale.rtt.is_none(),
            "an expired sample is reported: {stale:?}"
        );
    };
    let sampled = cache.clock_domain().now();
    clock.advance(Duration::from_secs(1));
    report(sampled, Duration::ZERO);
    expiry(sampled, window);
    let sampled = cache.clock_domain().now();
    report(sampled, Duration::from_secs(10));
    expiry(sampled, Duration::from_secs(10));
    let sampled = cache.clock_domain().now();
    report(sampled, Duration::from_secs(300));
    expiry(sampled, Duration::from_secs(300));
}

#[test]
fn snapshot_keeps_the_level_without_delaying_recovery() {
    let (config, clock, candidate) = retry_cache();
    let reset = config.health_reset;
    let cache = CarrierCache::new(config.clone()).unwrap();
    let kind = candidate.kind();
    let fault =
        |cache: &CarrierCache| cache.record("route", &candidate, CacheOutcome::Failed, true);
    fault(&cache);
    fault(&cache);
    clock.advance(Duration::from_secs(5));
    let loaded = CarrierCache::new(config.clone()).unwrap();
    let snapshot = cache.export().unwrap();
    loaded.import(&snapshot).unwrap();
    assert_eq!(loaded.score("route", kind, "").cooldown_level, 2);
    assert!(matches!(
        loaded.begin("route", &candidate, StartKind::Ordinary, None),
        Err(RetryAdmission::Cooling)
    ));

    let mut without_level: serde_json::Value = serde_json::from_slice(&snapshot).unwrap();
    let cooling = without_level["entries"][0]["cooling"]
        .as_object_mut()
        .unwrap();
    cooling.remove("level");
    let defaulted = CarrierCache::new(config).unwrap();
    defaulted
        .import(&serde_json::to_vec(&without_level).unwrap())
        .unwrap();
    let saved_wait = defaulted.score("route", kind, "").cooldown.unwrap();
    assert_eq!(saved_wait.remaining, Duration::from_secs(55));
    assert_eq!(defaulted.score("route", kind, "").cooldown_level, 0);
    fault(&defaulted);
    assert_eq!(defaulted.score("route", kind, "").cooldown_level, 1);

    clock.advance(Duration::from_secs(55));
    let score = loaded.score("route", kind, "");
    assert!(score.cooldown.is_none());
    assert_eq!(score.cooldown_level, 2);
    let expired: serde_json::Value = serde_json::from_slice(&loaded.export().unwrap()).unwrap();
    assert_eq!(expired["entries"][0]["cooling"]["level"], 2);
    assert_eq!(expired["entries"][0]["cooling"]["remaining_ms"], 0);
    fault(&loaded);
    assert_eq!(loaded.score("route", kind, "").cooldown_level, 3);

    clock.advance(reset);
    loaded
        .report(
            "route",
            kind,
            "",
            CacheOutcome::Recovered,
            CarrierObservation {
                duration: reset,
                ..CarrierObservation::default()
            },
        )
        .unwrap();
    fault(&loaded);
    assert_eq!(loaded.score("route", kind, "").cooldown_level, 1);
}

#[test]
fn authenticated_refusal_defers_every_attempt_on_the_same_key() {
    let (config, clock, candidate) = retry_cache();
    let cache = CarrierCache::new(config).unwrap();
    cache.record("route", &candidate, CacheOutcome::Failed, true);
    clock.advance(Duration::from_secs(5));
    let permit = cache
        .begin("route", &candidate, StartKind::RECOVERY, None)
        .unwrap();
    assert!(permit.start_handle().start().is_ok());
    let refusal: std::io::Error = CarrierRetryAfter::new(Duration::from_secs(120)).into();
    permit.record_refusal(&std::io::Error::other(refusal));
    permit.record_refusal(&CarrierRetryAfter::new(Duration::from_secs(1)).into());
    drop(permit);
    // Ordinary cooldown, where it gates, comes before the peer retry.
    for (start, reason) in [
        (StartKind::Ordinary, RetryAdmission::Cooling),
        (StartKind::Open, RetryAdmission::PeerRetry),
        (StartKind::RECOVERY, RetryAdmission::PeerRetry),
    ] {
        assert_eq!(
            cache.begin("route", &candidate, start, None).err(),
            Some(reason)
        );
    }
    assert!(
        cache
            .begin("other", &candidate, StartKind::Ordinary, None)
            .is_ok()
    );
    clock.advance(Duration::from_secs(120) - Duration::from_nanos(1));
    assert!(matches!(
        cache.begin("route", &candidate, StartKind::RECOVERY, None),
        Err(RetryAdmission::PeerRetry)
    ));
    clock.advance(Duration::from_nanos(1));
    assert!(
        cache
            .begin("route", &candidate, StartKind::Ordinary, None)
            .unwrap()
            .start_handle()
            .start()
            .is_ok()
    );
}

/// The opener-entry fence checks gate 4 in the reservation's order: a
/// degradation that began after the reservation holds an ordinary start as
/// cooling, ahead of `DialAfter`; hard recovery only ranks
/// by it.
#[test]
fn degradation_is_rechecked_at_opener_start_before_later_gates() {
    use super::super::controller::DialSchedule;
    let (config, clock, candidate) = retry_cache();
    let cache = CarrierCache::new(config).unwrap();
    let id = crate::CandidateId::from("first");
    let schedule = DialSchedule::default();
    let gate = || schedule.gate(&id).with_degradation(crate::Directions::SEND);
    let ordinary = cache
        .begin("ordinary", &candidate, StartKind::Ordinary, Some(gate()))
        .unwrap();
    let recovery = cache
        .begin("recovery", &candidate, StartKind::RECOVERY, Some(gate()))
        .unwrap();
    let now = clock.now();
    schedule.degrade(&id, crate::Directions::SEND, now + Duration::from_secs(5));
    schedule.set(id.clone(), Some(now + Duration::from_secs(9)));
    assert_eq!(
        ordinary.start_handle().start(),
        Err(RetryAdmission::Cooling)
    );
    assert_eq!(
        recovery.start_handle().start(),
        Err(RetryAdmission::DialAfter)
    );
}

/// The session's Join refusal backoff is the last timed gate at opener
/// entry: after degradation, ahead of `DialAfter`.
#[test]
fn refusal_backoff_follows_the_keys_timed_gates_at_opener_start() {
    use super::super::controller::DialSchedule;
    let (config, clock, candidate) = retry_cache();
    let cache = CarrierCache::new(config).unwrap();
    let id = crate::CandidateId::from("first");
    let schedule = DialSchedule::default();
    let gate = || schedule.gate(&id).with_degradation(crate::Directions::SEND);
    let ordinary = cache
        .begin("ordinary", &candidate, StartKind::Ordinary, Some(gate()))
        .unwrap();
    let recovery = cache
        .begin("recovery", &candidate, StartKind::RECOVERY, Some(gate()))
        .unwrap();
    let now = clock.now();
    let refusal = Some(now + Duration::from_secs(7));
    schedule.degrade(&id, crate::Directions::SEND, now + Duration::from_secs(5));
    schedule.set(id.clone(), Some(now + Duration::from_secs(9)));
    assert_eq!(
        ordinary.start_handle().start_after(refusal, false),
        Err(RetryAdmission::Cooling)
    );
    assert_eq!(
        recovery.start_handle().start_after(refusal, false),
        Err(RetryAdmission::RefusalBackoff)
    );
}

#[test]
fn dial_after_is_candidate_scoped_and_rechecked_at_opener_start() {
    use super::super::controller::DialSchedule;
    let (config, clock, candidate) = retry_cache();
    let cache = CarrierCache::new(config).unwrap();
    let id = crate::CandidateId::from("first");
    let other = crate::CandidateId::from("second");
    let schedule = DialSchedule::default();
    let initial = clock.now();
    let key = "shared";
    cache.record(key, &candidate, CacheOutcome::Failed, true);
    clock.advance(Duration::from_secs(5));

    let reserved = cache
        .begin(
            key,
            &candidate,
            StartKind::RECOVERY,
            Some(schedule.gate(&id)),
        )
        .unwrap();
    let after = initial + Duration::from_secs(70);
    schedule.set(id.clone(), Some(after));
    assert_eq!(
        reserved.start_handle().start(),
        Err(RetryAdmission::DialAfter)
    );
    drop(reserved);

    // Another candidate in the same cache keeps its opportunity in this episode.
    let independent = cache
        .begin(
            key,
            &candidate,
            StartKind::RECOVERY,
            Some(schedule.gate(&other)),
        )
        .unwrap();
    drop(independent);
    clock.advance(Duration::from_secs(65) - Duration::from_nanos(1));
    assert!(matches!(
        cache.begin(
            key,
            &candidate,
            StartKind::RECOVERY,
            Some(schedule.gate(&id))
        ),
        Err(RetryAdmission::DialAfter)
    ));
    clock.advance(Duration::from_nanos(1));
    for _ in 0..2 {
        let admitted = cache
            .begin(
                key,
                &candidate,
                StartKind::RECOVERY,
                Some(schedule.gate(&id)),
            )
            .unwrap();

        assert_eq!(admitted.start_handle().start(), Ok(()));
        drop(admitted);
        clock.advance(Duration::from_nanos(1));
    }
    let metrics = cache.retry_metrics(key, candidate.kind(), "");
    assert_eq!(metrics.attempted_starts, 2);
    assert_eq!(
        metrics.suppressions[&crate::control::ControllerBlock::DialAfter],
        1
    );
}

#[test]
fn cooldown_events_publish_committed_waits_and_one_reset_per_sequence() {
    let (config, clock, candidate) = retry_cache();
    let reset = config.health_reset;
    let cache = CarrierCache::new(config).unwrap();
    let mut events = cache.subscribe_cooldown(DEFAULT_COOLDOWN_BACKLOG);
    let initial = clock.now();
    let kind = candidate.kind();
    let key = "route";
    let span = Duration::from_secs(60);
    let peer = Arc::new(());
    let physical = crate::adapter::CarrierFailureReport::new(
        crate::CarrierConnId::new(&peer),
        std::num::NonZeroU64::MIN,
        std::io::ErrorKind::ConnectionReset,
    );
    let observation = crate::__private::test_hooks::carrier_failure_observation(initial, physical);
    for _ in 0..2 {
        cache
            .report(key, kind, "", CacheOutcome::ShortDrop, observation.clone())
            .unwrap();
    }
    assert_eq!(
        events.try_recv().unwrap(),
        CooldownEvent::Started {
            key: CarrierCacheKey {
                key: key.into(),
                kind,
                variant: String::new()
            },
            episode: 1,
            level: 1,
            reason: CooldownReason::ShortDrop,
            started_at: initial,
            nominal_wait: span,
            sampled_wait: span,
            retry_at: initial + span,
        }
    );
    assert_eq!(cache.score(key, kind, "").cooldown_level, 1);
    assert!(events.try_recv().is_err());
    clock.advance(Duration::from_secs(5));
    let permit = cache
        .begin(key, &candidate, StartKind::RECOVERY, None)
        .unwrap();
    assert!(matches!(
        cache.begin(key, &candidate, StartKind::RECOVERY, None),
        Err(RetryAdmission::AlreadyInFlight)
    ));
    permit.start_handle().start().unwrap();
    drop(permit);
    assert!(events.try_recv().is_err());
    let metrics = cache.retry_metrics(key, kind, "");
    assert_eq!((metrics.faults, metrics.attempted_starts), (1, 1));
    assert_eq!(metrics.elapsed, Some(Duration::from_secs(5)));
    assert_eq!(metrics.remaining, Duration::from_secs(55));
    assert!(
        !metrics
            .suppressions
            .contains_key(&crate::control::ControllerBlock::InFlight)
    );
    let report = |duration| {
        cache
            .report(
                key,
                kind,
                "",
                CacheOutcome::Recovered,
                CarrierObservation {
                    duration,
                    ..CarrierObservation::default()
                },
            )
            .unwrap();
    };
    let before = reset.checked_sub(Duration::from_nanos(1)).unwrap();
    clock.advance(before.checked_sub(Duration::from_secs(5)).unwrap());
    report(before);
    assert!(events.try_recv().is_err());
    clock.advance(Duration::from_nanos(1));
    report(reset);
    assert_eq!(
        events.try_recv().unwrap(),
        CooldownEvent::Reset {
            key: CarrierCacheKey {
                key: key.into(),
                kind,
                variant: String::new()
            },
            episode: Some(1),
            reset_at: initial + reset,
        }
    );
    report(reset);
    assert!(events.try_recv().is_err());
    assert_eq!(cache.score(key, kind, "").cooldown_level, 0);
}

#[test]
fn a_snapshot_with_an_extra_version_field_imports() {
    let (config, _, candidate) = retry_cache();
    let original = CarrierCache::new(config.clone()).unwrap();
    original.record("route", &candidate, CacheOutcome::Failed, true);
    let mut snapshot: serde_json::Value =
        serde_json::from_slice(&original.export().unwrap()).unwrap();
    assert!(snapshot.get("version").is_none());
    snapshot["version"] = 2.into();

    let imported = CarrierCache::new(config).unwrap();
    imported
        .import(&serde_json::to_vec(&snapshot).unwrap())
        .unwrap();
    assert_eq!(
        imported.score("route", candidate.kind(), "").cooldown_level,
        original.score("route", candidate.kind(), "").cooldown_level
    );
    assert_eq!(imported.export().unwrap(), original.export().unwrap());
}

#[test]
fn a_positive_snapshot_level_requires_a_cooldown_anchor() {
    let (config, _, candidate) = retry_cache();
    let cache = CarrierCache::new(config.clone()).unwrap();
    cache.record("route", &candidate, CacheOutcome::Failed, true);
    let mut snapshot: serde_json::Value = serde_json::from_slice(&cache.export().unwrap()).unwrap();
    let cooling = &mut snapshot["entries"][0]["cooling"];
    cooling["at"] = "0001-01-01T00:00:00Z".into();
    cooling["age_ns"] = 0.into();
    let loaded = CarrierCache::new(config).unwrap();
    assert_eq!(
        loaded.import(&serde_json::to_vec(&snapshot).unwrap()),
        Err(CarrierCacheError::Value)
    );
    assert_eq!(
        loaded.score("route", candidate.kind(), "").cooldown_level,
        0
    );
}

#[test]
fn recovery_cadence_uses_terminal_time_and_current_demand() {
    let (config, clock, candidate) = retry_cache();
    let cache = CarrierCache::new(config).unwrap();
    let key = candidate_key("terminal", &candidate);
    let permit = cache
        .begin("terminal", &candidate, StartKind::RECOVERY, None)
        .unwrap();
    let start = permit.start_handle();
    start.start().unwrap();
    let at = cache.clock_domain().now();
    // A later owner can add demand while the attempt is still live.
    cache.recovery_demand(&key, true);
    assert!(
        permit
            .commit_cadence(crate::AttemptReason::DialFailed, true, at, None, None)
            .is_err()
    );
    assert!(
        permit
            .commit_cadence(crate::AttemptReason::DialFailed, true, at, Some(1.0), None)
            .is_ok()
    );
    clock.advance(Duration::from_millis(200));
    assert_eq!(
        cache
            .retry_metrics("terminal", candidate.kind(), "")
            .recovery_retry_at,
        Some(at + Duration::from_secs(1))
    );
    cache.recovery_demand(&key, false);
    assert_eq!(
        cache
            .retry_metrics("terminal", candidate.kind(), "")
            .recovery_retry_at,
        None
    );
}

#[test]
fn attributed_failure_after_verified_reply_cools_without_a_second_handshake() {
    let (config, _, candidate) = retry_cache();
    let cache = CarrierCache::new(config).unwrap();
    let permit = cache
        .begin("post-reply", &candidate, StartKind::Ordinary, None)
        .unwrap();
    let start = permit.start_handle();
    start.start().unwrap();
    let at = cache.clock_domain().now();
    start.replied(at);
    permit.settle(
        &crate::AttemptResult {
            id: crate::AttemptId(1),
            generation: Some(1),
            batch: 1,
            reason: crate::AttemptReason::ConfirmationFailed,
            error: Some(crate::PipeError::Io(Arc::new(std::io::Error::other(
                "lost before confirmation",
            )))),
            open_error: None,
            member: None,
            pipes: Vec::new(),
            tickets: Vec::new(),
        },
        at,
        None,
    );
    let score = cache.score("post-reply", candidate.kind(), "");
    assert_eq!(score.success_weight, 1.0);
    assert_eq!(score.attempts, 1);
    assert_eq!(score.cooldown_level, 1);
}

fn outage_failure(cache: &CarrierCache, name: &str, candidate: &Candidate, log: &OutageLog) {
    let permit = cache
        .begin(name, candidate, StartKind::RECOVERY, None)
        .unwrap();
    let start = permit.start_handle();
    start.start().unwrap();
    let at = cache.clock_domain().now();
    assert!(
        permit
            .commit_cadence(
                crate::AttemptReason::DialFailed,
                true,
                at,
                Some(start.sample()),
                Some(log)
            )
            .is_ok()
    );
    permit.settle(
        &crate::AttemptResult {
            id: crate::AttemptId(1),
            generation: Some(1),
            batch: 1,
            reason: crate::AttemptReason::DialFailed,
            error: None,
            open_error: None,
            member: None,
            pipes: Vec::new(),
            tickets: Vec::new(),
        },
        at,
        Some(log),
    );
}

fn outage_cache() -> (CarrierCache, cache_vectors::VectorClock, Candidate) {
    let (mut config, clock, candidate) = retry_cache();
    config.recovery_sample = || 1.0;
    let cache = CarrierCache::new(config).unwrap();
    for name in ["a", "b"] {
        cache.recovery_demand(&candidate_key(name, &candidate), true);
    }
    (cache, clock, candidate)
}

#[test]
fn outage_success_retracts_provisional_failures() {
    let (cache, _, candidate) = outage_cache();
    let mut events = cache.subscribe_cooldown(DEFAULT_COOLDOWN_BACKLOG);
    let log = OutageLog::new(cache.clone());
    log.observe(false);
    outage_failure(&cache, "a", &candidate, &log);
    outage_failure(&cache, "b", &candidate, &log);
    // History takes the failure; ordinary cooldown does not rise.
    let during = cache.score("b", candidate.kind(), "");
    assert_eq!((during.cooldown_level, during.attempts), (0, 1));
    assert!(during.cooldown.is_none());
    // One candidate reconnects: the other is immediately admissible.
    log.connected();
    for name in ["a", "b"] {
        let score = cache.score(name, candidate.kind(), "");
        assert_eq!(score.cooldown_level, 0, "{name}");
        assert_eq!(score.attempts, 0, "{name}");
        assert!(score.cooldown.is_none(), "{name}");
        let metrics = cache.retry_metrics(name, candidate.kind(), "");
        assert_eq!(metrics.recovery_retry_at, None, "{name}");
    }
    assert!(
        cache
            .begin("b", &candidate, StartKind::Ordinary, None)
            .is_ok()
    );
    let mut retracted = 0;
    while let Ok(event) = events.try_recv() {
        retracted += usize::from(matches!(event, CooldownEvent::Retracted { .. }));
    }
    assert_eq!(retracted, 0);
}

#[test]
fn failure_with_a_pipe_cools_normally() {
    let (cache, _, candidate) = outage_cache();
    let log = OutageLog::new(cache.clone());
    log.observe(true);
    outage_failure(&cache, "b", &candidate, &log);
    log.connected();
    assert_eq!(cache.score("b", candidate.kind(), "").cooldown_level, 1);
    assert!(matches!(
        cache.begin("b", &candidate, StartKind::Ordinary, None),
        Err(RetryAdmission::Cooling)
    ));
}

#[test]
fn outage_without_success_commits_deferred_rounds() {
    let (cache, _, candidate) = outage_cache();
    let log = OutageLog::new(cache.clone());
    log.observe(false);
    outage_failure(&cache, "b", &candidate, &log);
    assert_eq!(cache.score("b", candidate.kind(), "").cooldown_level, 0);
    drop(log);
    let score = cache.score("b", candidate.kind(), "");
    assert_eq!(score.cooldown_level, 1);
    assert!(score.cooldown.is_some());
}

#[test]
fn outage_retries_follow_recovery_cadence() {
    let (cache, clock, candidate) = outage_cache();
    let log = OutageLog::new(cache.clone());
    log.observe(false);
    for millis in [1000, 1000, 1000, 1500] {
        outage_failure(&cache, "a", &candidate, &log);
        assert!(cache.score("a", candidate.kind(), "").cooldown.is_none());
        assert!(matches!(
            cache.begin("a", &candidate, StartKind::RECOVERY, None),
            Err(RetryAdmission::RecoveryWait)
        ));
        clock.advance(Duration::from_millis(millis));
        drop(
            cache
                .begin("a", &candidate, StartKind::RECOVERY, None)
                .unwrap(),
        );
    }
}

#[test]
fn outage_onset_drop_is_retracted() {
    let (cache, _, candidate) = outage_cache();
    let log = OutageLog::new(cache.clone());
    let key = candidate_key("a", &candidate);
    log.with(true, |journal| {
        cache.report_journaled(
            &key,
            CacheOutcome::ShortDrop,
            CarrierObservation::default(),
            journal,
        );
    });
    assert_eq!(cache.score("a", candidate.kind(), "").cooldown_level, 1);
    log.observe(false);
    // The outage began: the onset round is withdrawn.
    assert_eq!(cache.score("a", candidate.kind(), "").cooldown_level, 0);
    log.observe(true);
    let score = cache.score("a", candidate.kind(), "");
    assert_eq!(score.cooldown_level, 0);
    assert_eq!(score.short_drops, 0.0);
}

#[test]
fn reset_cooldown_clears_level_and_cadence() {
    let (cache, _, candidate) = outage_cache();
    let log = OutageLog::new(cache.clone());
    log.observe(true);
    outage_failure(&cache, "b", &candidate, &log);
    let metrics = cache.retry_metrics("b", candidate.kind(), "");
    assert!(metrics.recovery_retry_at.is_some());
    assert_eq!(cache.score("b", candidate.kind(), "").cooldown_level, 1);
    assert!(cache.reset_cooldown("b", candidate.kind(), ""));
    let score = cache.score("b", candidate.kind(), "");
    assert_eq!((score.cooldown_level, score.attempts), (0, 1));
    assert!(score.cooldown.is_none());
    assert_eq!(
        cache
            .retry_metrics("b", candidate.kind(), "")
            .recovery_retry_at,
        None
    );
    assert!(
        cache
            .begin("b", &candidate, StartKind::Ordinary, None)
            .is_ok()
    );
    assert!(!cache.reset_cooldown("b", candidate.kind(), ""));
    assert_eq!(cache.reset_cooldowns(), 0);
}

/// A session that ends at its grace deadline waits at most half of what was
/// left when the wait was drawn, or the minimum; others keep the key's wait.
#[test]
fn a_session_near_its_grace_bounds_the_recovery_wait() {
    let seconds = Duration::from_secs;
    let began = crate::ClockDomain::default().now();
    let now = began + seconds(100);
    let mut recovery = RecoveryCadence::default();
    recovery.advance((began, began), RECOVERY_BACKOFF, 1.0);
    recovery.advance((now, now), RECOVERY_BACKOFF, 1.0);
    let retry = Some(now + seconds(50));
    assert_eq!(recovery.retry_at, retry);
    for (grace, want) in [
        (None, retry),
        (Some(now + seconds(30)), Some(now + seconds(15))),
        (Some(now + seconds(1)), Some(now + seconds(1))),
        (Some(now), retry),
        (Some(now + seconds(200)), retry),
    ] {
        assert_eq!(recovery.gate(grace), want, "{grace:?}");
    }
}

/// An attempt's own duration counts towards the distance of the next one.
#[test]
fn a_slow_attempt_shortens_the_wait_after_it() {
    let seconds = Duration::from_secs;
    let began = crate::ClockDomain::default().now();
    let mut recovery = RecoveryCadence::default();
    recovery.advance((began, began + seconds(10)), RECOVERY_BACKOFF, 1.0);
    assert_eq!(recovery.sampled, seconds(1));
    let started = began + seconds(90);
    recovery.advance((started, began + seconds(100)), RECOVERY_BACKOFF, 1.0);
    assert_eq!(recovery.sampled, seconds(40));
}

#[test]
fn outage_retraction_keeps_another_sessions_later_state() {
    let (cache, clock, candidate) = outage_cache();
    let log = OutageLog::new(cache.clone());
    log.observe(false);
    outage_failure(&cache, "b", &candidate, &log);
    clock.advance(Duration::from_secs(1));
    // Another session with a usable pipe fails the same key normally.
    let other = OutageLog::new(cache.clone());
    other.observe(true);
    outage_failure(&cache, "b", &candidate, &other);
    let later = cache.retry_metrics("b", candidate.kind(), "");
    assert_eq!(cache.score("b", candidate.kind(), "").cooldown_level, 1);
    log.connected();
    let score = cache.score("b", candidate.kind(), "");
    assert_eq!((score.cooldown_level, score.attempts), (1, 1));
    let metrics = cache.retry_metrics("b", candidate.kind(), "");
    assert_eq!(metrics.recovery_retry_at, later.recovery_retry_at);
    assert_eq!(metrics.recovery_nominal, later.recovery_nominal);
}

#[test]
fn reset_cooldown_during_an_outage_survives_the_retraction() {
    let (cache, _, candidate) = outage_cache();
    let log = OutageLog::new(cache.clone());
    log.observe(false);
    outage_failure(&cache, "b", &candidate, &log);
    assert!(cache.reset_cooldown("b", candidate.kind(), ""));
    log.connected();
    let score = cache.score("b", candidate.kind(), "");
    assert_eq!((score.cooldown_level, score.attempts), (0, 0));
    assert_eq!(
        cache
            .retry_metrics("b", candidate.kind(), "")
            .recovery_retry_at,
        None
    );
}

#[test]
fn an_outage_commits_at_most_one_round_per_key() {
    let (cache, clock, candidate) = outage_cache();
    let log = OutageLog::new(cache.clone());
    log.observe(false);
    for seconds in [1, 2, 4] {
        outage_failure(&cache, "b", &candidate, &log);
        clock.advance(Duration::from_secs(seconds));
    }
    drop(log);
    assert_eq!(cache.score("b", candidate.kind(), "").cooldown_level, 1);
}

#[test]
fn the_deferred_round_keeps_a_rejection() {
    let (cache, clock, candidate) = outage_cache();
    let log = OutageLog::new(cache.clone());
    let key = candidate_key("b", &candidate);
    log.observe(false);
    outage_failure(&cache, "b", &candidate, &log);
    clock.advance(Duration::from_secs(1));
    log.with(false, |journal| {
        cache.report_journaled(
            &key,
            CacheOutcome::Rejected,
            CarrierObservation::default(),
            journal,
        );
    });
    clock.advance(Duration::from_secs(2));
    outage_failure(&cache, "b", &candidate, &log);
    assert_eq!(cache.score("b", candidate.kind(), "").cooldown_level, 0);
    drop(log);
    let score = cache.score("b", candidate.kind(), "");
    assert_eq!(score.cooldown_level, 1);
    assert_eq!(
        score.cooldown.unwrap().reason,
        Some(CooldownReason::Rejected)
    );
}

#[test]
fn a_pipe_gain_outside_an_outage_makes_earlier_drops_final() {
    let (cache, _, candidate) = outage_cache();
    let log = OutageLog::new(cache.clone());
    let key = candidate_key("a", &candidate);
    log.with(true, |journal| {
        cache.report_journaled(
            &key,
            CacheOutcome::ShortDrop,
            CarrierObservation::default(),
            journal,
        );
    });
    // A member became stable: the drop is final.
    log.connected();
    log.observe(false);
    log.observe(true);
    let score = cache.score("a", candidate.kind(), "");
    assert_eq!(score.cooldown_level, 1);
    assert!(score.short_drops > 0.0);
}

#[test]
fn last_fault_survives_a_health_reset() {
    let (config, clock, candidate) = retry_cache();
    let reset = config.health_reset;
    let cache = CarrierCache::new(config).unwrap();
    let at = cache.clock_domain().now();
    cache.record("route", &candidate, CacheOutcome::Failed, true);
    clock.advance(reset + Duration::from_secs(120));
    let healthy = CarrierObservation {
        duration: reset,
        ..CarrierObservation::default()
    };
    cache
        .update(
            &candidate_key("route", &candidate),
            CacheOutcome::Recovered,
            healthy,
            Write::new(false),
        )
        .unwrap();
    assert_eq!(cache.score("route", candidate.kind(), "").cooldown_level, 0);
    // The wait completed before the reset, so its end started the hold.
    assert_eq!(
        cache.fault_since("route", &candidate),
        Some(at + Duration::from_secs(60))
    );
}

/// The key's entry counts a blocked start once per (demand
/// identity, opportunity, slot). Reporting again, rechecking the same
/// revision or a takeover keeping the target count nothing more; the key's
/// start, a new revision, another slot or a takeover changing the target
/// open a new opportunity.
#[test]
fn a_blocked_start_counts_once_per_opportunity_at_the_key() {
    use crate::driver::controller::domain::StartOpportunities;

    let (config, _, candidate) = retry_cache();
    let cache = CarrierCache::new(config).unwrap();
    let key = candidate_key("once", &candidate);
    let counted = || {
        cache
            .retry_metrics("once", CarrierKind::Quic, "")
            .suppressions
            .get(&crate::control::ControllerBlock::Capacity)
            .copied()
            .unwrap_or(0)
    };
    let report = |starts: &StartOpportunities, slot| {
        cache.suppress_start(
            "once",
            &candidate,
            &starts.opportunity(&key, slot),
            StartKind::Ordinary,
            crate::control::ControllerBlock::Capacity,
        );
    };
    let owner = StartOpportunities::default();
    owner.prepare(1);
    report(&owner, 0);
    report(&owner, 0);
    owner.prepare(1);
    report(&owner, 0);
    assert_eq!(counted(), 1, "one opportunity");
    report(&owner, 1);
    assert_eq!(counted(), 2, "another slot");
    cache.end_opportunity(&key, &owner);
    report(&owner, 0);
    assert_eq!(counted(), 3, "after the key's start");
    // A successor keeping the target inherits the opportunity.
    let kept = StartOpportunities::default();
    kept.inherit(&owner);
    report(&kept, 0);
    assert_eq!(counted(), 3, "takeover keeping the target");
    // What the predecessor ends afterwards is its own.
    cache.end_opportunity(&key, &owner);
    report(&kept, 0);
    assert_eq!(counted(), 3, "the predecessor's withdrawal");
    // A successor changing the target starts its own.
    let changed = StartOpportunities::default();
    changed.prepare(1);
    report(&changed, 0);
    assert_eq!(counted(), 4, "takeover changing the target");
    kept.prepare(2);
    report(&kept, 0);
    assert_eq!(counted(), 5, "a new revision");
}

/// A recovery start counts as suppressed only while its demand
/// holds the key and its scheduled retry arrived; waiting for that time
/// counts nothing.
#[test]
fn a_recovery_start_counts_only_once_its_retry_arrived() {
    use crate::driver::controller::domain::StartOpportunities;

    let (config, clock, candidate) = retry_cache();
    let cache = CarrierCache::new(config).unwrap();
    let key = candidate_key("recovery", &candidate);
    let counted = || {
        cache
            .retry_metrics("recovery", CarrierKind::Quic, "")
            .suppressions
            .get(&crate::control::ControllerBlock::Capacity)
            .copied()
            .unwrap_or(0)
    };
    let owner = StartOpportunities::default();
    owner.prepare(1);
    let report = |slot| {
        cache.suppress_start(
            "recovery",
            &candidate,
            &owner.opportunity(&key, slot),
            StartKind::RECOVERY,
            crate::control::ControllerBlock::Capacity,
        );
    };
    let now = cache.clock_domain().now();
    cache.entries().use_entry(&key).recovery.retry_at = Some(now + Duration::from_secs(5));
    // Not held by the demand: nothing counts.
    report(0);
    assert_eq!(counted(), 0, "a key the demand does not hold");
    cache.recovery_demand(&key, true);
    owner.hold_recovery(&key, true);
    report(1);
    assert_eq!(counted(), 0, "waiting for the scheduled retry");
    clock.advance(Duration::from_secs(5));
    report(2);
    assert_eq!(counted(), 1, "the retry arrived");
    owner.hold_recovery(&key, false);
    report(3);
    assert_eq!(counted(), 1, "the demand withdrew the key");
}

/// A recovery start is due at the later of its retry and its
/// race stagger; a start held only by its stagger counts nothing.
#[test]
fn a_recovery_start_counts_only_once_its_stagger_passed() {
    use crate::driver::controller::CONTROLLER_STAGGER;
    use crate::driver::controller::domain::StartOpportunities;

    let (config, clock, candidate) = retry_cache();
    let cache = CarrierCache::new(config).unwrap();
    let key = candidate_key("staggered", &candidate);
    let counted = || {
        cache
            .retry_metrics("staggered", CarrierKind::Quic, "")
            .suppressions
            .get(&crate::control::ControllerBlock::Capacity)
            .copied()
            .unwrap_or(0)
    };
    let owner = StartOpportunities::default();
    owner.prepare(1);
    cache.recovery_demand(&key, true);
    owner.hold_recovery(&key, true);
    let stagger = cache.clock_domain().now() + CONTROLLER_STAGGER;
    let report = |slot| {
        cache.suppress_start(
            "staggered",
            &candidate,
            &owner.opportunity(&key, slot),
            StartKind::Recovery {
                grace: None,
                stagger: Some(stagger),
            },
            crate::control::ControllerBlock::Capacity,
        );
    };
    report(0);
    assert_eq!(counted(), 0, "waiting for the race stagger");
    clock.advance(CONTROLLER_STAGGER);
    report(1);
    assert_eq!(counted(), 1, "the stagger passed");
}

/// Suppressions are reported in the controller's closed set of blocking
/// reasons, under the spec's names: an in-flight start is `in_flight`.
#[test]
fn suppressions_use_the_controller_reason_names() {
    let (config, _, candidate) = retry_cache();
    let cache = CarrierCache::new(config).unwrap();
    let held = cache
        .begin("named", &candidate, StartKind::Ordinary, None)
        .unwrap();
    held.start_handle()
        .suppress(crate::control::ControllerBlock::InFlight);
    drop(held);
    let names: Vec<_> = cache
        .retry_metrics("named", candidate.kind(), "")
        .suppressions
        .into_iter()
        .map(|(reason, count)| (reason.name(), count))
        .collect();
    assert_eq!(names, [("in_flight", 1)]);
}

#[test]
fn outage_retraction_after_survival() {
    let (cache, clock, candidate) = outage_cache();
    let log = OutageLog::new(cache.clone());
    let key = candidate_key("a", &candidate);
    let drop_member = || {
        log.with(true, |journal| {
            cache.report_journaled(
                &key,
                CacheOutcome::ShortDrop,
                CarrierObservation::default(),
                journal,
            );
        });
    };
    cache.report_journaled(
        &key,
        CacheOutcome::Failed,
        CarrierObservation::default(),
        None,
    );
    drop_member();
    clock.advance(Duration::from_secs(60));
    cache.report_journaled(
        &key,
        CacheOutcome::Survived,
        CarrierObservation::default(),
        None,
    );
    assert_eq!(cache.score("a", candidate.kind(), "").cooldown_level, 0);
    drop_member();
    log.observe(false);
    log.observe(true);
    assert_eq!(cache.score("a", candidate.kind(), "").cooldown_level, 0);
}

#[test]
fn quiet_reset_uses_sample_end_and_preserves_shared_gates() {
    let (mut config, clock, candidate) = retry_cache();
    config.backoff.min = Duration::from_secs(1);
    let reset = config.health_reset;
    let cache = CarrierCache::new(config).unwrap();
    let key = candidate_key("shared", &candidate);
    for _ in 0..2 {
        cache.recovery_demand(&key, true);
    }
    cache.record("shared", &candidate, CacheOutcome::Rejected, true);
    let peer = clock.now() + Duration::from_secs(3600);
    {
        let mut entries = cache.entries();
        let entry = entries.get_mut(&key).unwrap();
        entry.defer_until(peer);
        entry
            .recovery
            .advance((clock.now(), clock.now()), RECOVERY_BACKOFF, 0.5);
    }
    let metrics = || cache.retry_metrics("shared", candidate.kind(), "");
    let score = || cache.score("shared", candidate.kind(), "");
    let mut events = cache.subscribe_cooldown(DEFAULT_COOLDOWN_BACKLOG);
    clock.advance(Duration::from_secs(50));
    assert_eq!(metrics().remaining, Duration::from_secs(10));
    clock.advance(
        (reset + Duration::from_secs(10))
            .checked_sub(Duration::from_nanos(1))
            .unwrap(),
    );
    assert_eq!(score().cooldown_level, 1);
    clock.advance(Duration::from_nanos(1));
    assert_eq!(metrics().elapsed, None);
    assert_eq!(score().cooldown_level, 0);
    assert!(matches!(events.try_recv(), Ok(CooldownEvent::Reset { .. })));
    assert!(events.try_recv().is_err());
    assert_eq!(metrics().recovery_nominal, Duration::from_secs(1));
    for start in [StartKind::Ordinary, StartKind::RECOVERY] {
        assert_eq!(
            cache.next_candidate_retry("shared", &candidate, start, clock.now()),
            Some(peer)
        );
        cache.recovery_demand(&key, false);
    }
    cache.record("shared", &candidate, CacheOutcome::Failed, true);
    assert_eq!(metrics().remaining, Duration::from_secs(1));
    clock.advance(reset + Duration::from_secs(1));
    cache.record("shared", &candidate, CacheOutcome::Failed, true);
    assert_eq!(score().cooldown_level, 1);
}

#[test]
fn completed_and_cancelled_waits_survive_multiple_provisional_drops() {
    for completed in [false, true] {
        let (config, clock, candidate) = retry_cache();
        let cache = CarrierCache::new(config).unwrap();
        let key = candidate_key("a", &candidate);
        let start = clock.now();
        cache.record("a", &candidate, CacheOutcome::Failed, true);
        if completed {
            clock.advance(Duration::from_secs(60));
        }
        let expected = clock.now();
        assert!(cache.reset_cooldown("a", candidate.kind(), ""));
        assert_eq!(cache.fault_since("a", &candidate), Some(expected));
        let log = OutageLog::new(cache.clone());
        for _ in 0..2 {
            clock.advance(Duration::from_secs(1));
            log.with(true, |journal| {
                cache.report_journaled(
                    &key,
                    CacheOutcome::ShortDrop,
                    CarrierObservation::default(),
                    journal,
                );
            });
        }
        log.observe(false);
        log.observe(true);
        assert_eq!(
            cache.fault_since("a", &candidate),
            Some(expected),
            "{start:?}"
        );
    }
}

#[test]
fn snapshot_preserves_original_successes_and_idle_across_restart() {
    let (config, clock, candidate) = retry_cache();
    let start = clock.now();
    let cache = CarrierCache::new(config.clone()).unwrap();
    let kind = candidate.kind();
    clock.advance(Duration::from_secs(4));
    for delay in [3, 2, 0, 1] {
        cache
            .report(
                "a",
                kind,
                "",
                CacheOutcome::Usable,
                CarrierObservation {
                    at: Some(start + Duration::from_secs(delay)),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    cache.record("a", &candidate, CacheOutcome::Failed, true);
    clock.advance(Duration::from_secs(90));
    let bytes = cache.export().unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let row = &doc["entries"][0];
    assert_eq!(
        row["success_ages_ns"],
        serde_json::json!([91_000_000_000_i64, 92_000_000_000_i64, 93_000_000_000_i64])
    );
    assert_eq!(row["cooling"]["idle_ns"], 30_000_000_000_i64);
    let next = config
        .clone()
        .with_wall_clock(|| SystemTime::UNIX_EPOCH + Duration::from_secs(10));
    let loaded = CarrierCache::new(next).unwrap();
    loaded.import(&bytes).unwrap();
    assert_eq!(loaded.fault_since("a", &candidate), None);
    let after: serde_json::Value = serde_json::from_slice(&loaded.export().unwrap()).unwrap();
    assert_eq!(
        after["entries"][0]["cooling"]["idle_ns"],
        40_000_000_000_i64
    );
    assert_eq!(
        after["entries"][0]["success_ages_ns"][2],
        103_000_000_000_i64
    );
    clock.advance(
        config
            .health_reset
            .checked_sub(Duration::from_secs(40) + Duration::from_nanos(1))
            .unwrap(),
    );
    assert_eq!(loaded.score("a", kind, "").cooldown_level, 1);
    clock.advance(Duration::from_nanos(1));
    assert_eq!(loaded.score("a", kind, "").cooldown_level, 0);
}

#[test]
fn snapshot_rejects_invalid_ages_atomically() {
    let (config, clock, candidate) = retry_cache();
    let source = CarrierCache::new(config.clone()).unwrap();
    for name in ["a", "b"] {
        for _ in 0..3 {
            source.record(name, &candidate, CacheOutcome::Failed, true);
        }
    }
    clock.advance(Duration::from_nanos(2));
    let doc: serde_json::Value = serde_json::from_slice(&source.export().unwrap()).unwrap();
    let cache = CarrierCache::new(config).unwrap();
    for ages in [
        vec![-1],
        vec![1],
        vec![3, 2],
        vec![2, 2, 2, 2],
        vec![2, 2, 2],
        vec![],
    ] {
        let mut invalid = doc.clone();
        let row = &mut invalid["entries"][1];
        match ages.len() {
            0 => row["cooling"]["idle_ns"] = 1.into(),
            3 => row["history"]["attempts"] = 2.into(),
            _ => {}
        }
        row["success_ages_ns"] = serde_json::json!(ages);
        assert_eq!(
            cache.import(&serde_json::to_vec(&invalid).unwrap()),
            Err(CarrierCacheError::Value)
        );
        assert_eq!(cache.stats().entries, 0);
    }
}

#[test]
#[cfg(feature = "tokio")]
fn delayed_report_survives_reconnect_without_extending_backoff() {
    let (config, clock, candidate) = retry_cache();
    let cache = CarrierCache::new(config).unwrap();
    let record = |observation| {
        cache
            .report(
                "a",
                candidate.kind(),
                "",
                CacheOutcome::ShortDrop,
                observation,
            )
            .unwrap();
    };
    let start = clock.now();
    let peer_delay = Duration::from_secs(180);
    let first = crate::CarrierConnId::multiplexed();
    let weak = first.clone().into_weak();
    first.connection_failed(std::io::Error::from(CarrierRetryAfter::new(peer_delay)));
    let delayed = crate::__private::test_hooks::carrier_failure_observation(
        start,
        first.failure_report(None).unwrap(),
    );
    drop(first);
    record(delayed.clone());
    clock.advance(Duration::from_secs(5));
    let replacement = crate::CarrierConnId::multiplexed();
    replacement.connection_failed(std::io::ErrorKind::BrokenPipe);
    record(crate::__private::test_hooks::carrier_failure_observation(
        clock.now(),
        replacement.failure_report(None).unwrap(),
    ));
    let until = clock.now() + Duration::from_secs(60);
    clock.advance(Duration::from_secs(5));
    assert!(weak.is_live());
    record(delayed);
    assert!(!weak.is_live());
    assert_eq!(cache.retry_metrics("a", candidate.kind(), "").faults, 2);
    assert_eq!(cache.fault_since("a", &candidate), Some(until));
    assert_eq!(
        cache.entries()[&candidate_key("a", &candidate)].hard_retry,
        Some(start + peer_delay)
    );
}

#[test]
fn physical_rounds_deduplicate_across_lanes_and_eviction_in_any_order() {
    let (mut config, clock, candidate) = retry_cache();
    config.max_entries = NonZeroUsize::new(1);
    let cache = CarrierCache::new(config).unwrap();
    let connection = Arc::new(());
    let lanes = [OutageLog::new(cache.clone()), OutageLog::new(cache.clone())];
    let report = |lane: usize, round| {
        let report = crate::adapter::CarrierFailureReport::new(
            crate::CarrierConnId::new(&connection),
            std::num::NonZeroU64::new(round).unwrap(),
            std::io::ErrorKind::ConnectionReset,
        );
        let observation =
            crate::__private::test_hooks::carrier_failure_observation(clock.now(), report);
        lanes[lane].with(true, |journal| {
            cache.report_journaled(
                &candidate_key("a", &candidate),
                CacheOutcome::ShortDrop,
                observation,
                journal,
            );
        });
    };
    for (lane, round) in [(0, 2), (1, 1), (0, 1), (1, 2)] {
        report(lane, round);
    }
    assert_eq!(cache.retry_metrics("a", candidate.kind(), "").faults, 2);
    cache.record("b", &candidate, CacheOutcome::Usable, false);
    report(1, 1);
    assert_eq!(cache.retry_metrics("a", candidate.kind(), "").faults, 0);
    report(0, 3);
    assert_eq!(cache.retry_metrics("a", candidate.kind(), "").faults, 1);
}

#[test]
fn quantizer_and_shared_key_notifications_observe_commits() {
    let (config, clock, candidate) = retry_cache();
    let weak = Arc::new(std::sync::OnceLock::<std::sync::Weak<Inner>>::new());
    let check = weak.clone();
    let cache = CarrierCache::new(config.with_rtt_quantizer(move |rtt| {
        let inner = check.get().unwrap().upgrade().unwrap();
        assert!(inner.entries.try_lock().is_ok());
        rtt
    }))
    .unwrap();
    weak.set(Arc::downgrade(&cache.0)).unwrap();
    cache
        .report(
            "a",
            candidate.kind(),
            "",
            CacheOutcome::Performance,
            CarrierObservation::measured(None, Some(Duration::from_millis(10)), 0),
        )
        .unwrap();
    assert!(cache.score("a", candidate.kind(), "").rtt.is_some());
    assert!(cache.rank_at("a", candidate.kind(), "", clock.now()).score > 0.0);
    let mut watcher = cache.subscribe();
    let permit = cache
        .begin("a", &candidate, StartKind::Ordinary, None)
        .unwrap();
    assert!(watcher.has_changed().unwrap());
    watcher.borrow_and_update();
    drop(permit);
    assert!(watcher.has_changed().unwrap());
    watcher.borrow_and_update();
    cache.import(&cache.export().unwrap()).unwrap();
    assert!(!watcher.has_changed().unwrap());
}

#[test]
fn an_import_shortens_a_cooldown_beyond_the_longest() {
    let (mut config, clock, candidate) = retry_cache();
    config.backoff = Backoff::new(Duration::from_secs(30), Duration::from_secs(30 * 60));
    config.backoff.jitter = 0.2;
    let longest = config.longest_backoff().wait_upper();
    let source = CarrierCache::new(config.clone()).unwrap();
    source.record("a", &candidate, CacheOutcome::Failed, true);
    let mut snapshot: serde_json::Value =
        serde_json::from_slice(&source.export().unwrap()).unwrap();
    snapshot["entries"][0]["cooling"]["remaining_ms"] = (longest.as_secs() * 1000 + 1).into();
    let cache = CarrierCache::new(config).unwrap();
    cache
        .import(&serde_json::to_vec(&snapshot).unwrap())
        .unwrap();
    let left = || cache.score("a", candidate.kind(), "").cooldown;
    clock.advance(longest.checked_sub(Duration::from_millis(1)).unwrap());
    assert!(left().is_some());
    clock.advance(Duration::from_millis(1));
    assert!(left().is_none());
}

#[test]
fn imported_zero_remainder_is_bounded_by_nominal_and_positive_remainder_runs_first() {
    let (config, clock, candidate) = retry_cache();
    let cache = CarrierCache::new(config.clone()).unwrap();
    cache.record("a", &candidate, CacheOutcome::Failed, true);
    let active = cache.export().unwrap();
    clock.advance(Duration::from_secs(10 * 60));
    let mut older: serde_json::Value = serde_json::from_slice(&cache.export().unwrap()).unwrap();
    older["entries"][0]["cooling"]
        .as_object_mut()
        .unwrap()
        .remove("idle_ns");
    let past = CarrierCache::new(config.clone()).unwrap();
    past.import(&serde_json::to_vec(&older).unwrap()).unwrap();
    let advanced = CarrierCache::new(
        config.with_wall_clock(|| SystemTime::UNIX_EPOCH + Duration::from_secs(10 * 60)),
    )
    .unwrap();
    advanced.import(&active).unwrap();
    clock.advance(
        Duration::from_secs(60)
            .checked_sub(Duration::from_nanos(1))
            .unwrap(),
    );
    for loaded in [&past, &advanced] {
        assert_eq!(loaded.score("a", candidate.kind(), "").cooldown_level, 1);
    }
    clock.advance(Duration::from_nanos(1));
    for loaded in [&past, &advanced] {
        assert_eq!(loaded.score("a", candidate.kind(), "").cooldown_level, 0);
    }
}
