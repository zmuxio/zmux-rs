use super::*;
use crate as zmux;
use crate::Candidate;
use crate::MonotonicClock as _;
use crate::driver::capacity_change::OpenerLifetime;

#[path = "../../../tests/common/cache_vectors.rs"]
pub(super) mod cache_vectors;

#[test]
fn validates_durations_on_the_configured_clock() {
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
    assert_eq!(
        CarrierCache::new(config.clone()).unwrap_err().field(),
        "Backoff::max"
    );
    config.performance_window = Duration::from_secs(5);
    assert_eq!(
        CarrierCache::new(config).unwrap_err().field(),
        "CarrierCacheConfig::performance_window"
    );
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
    config.backoff = Backoff::new(Duration::from_mins(1), Duration::from_mins(1));
    config.backoff.jitter = 0.0;
    let candidate = Candidate::new(CarrierKind::Quic, || async {
        panic!("cache tests do not invoke the opener")
    });
    (config, clock, candidate)
}

#[test]
fn late_attempt_uses_the_remaining_key_demand() {
    let (mut config, _, candidate) = retry_cache();
    config.recovery_sample = || 1.0;
    let cache = CarrierCache::new(config).unwrap();
    let key = candidate_key("aliases", &candidate);
    cache.recovery_demand(&key, true);
    let permit = cache.begin("aliases", &candidate, true, None).unwrap();
    let start = permit.start_handle();
    let host = OpenerLifetime(&start);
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
    drop(host);
    assert!(matches!(
        cache.begin("aliases", &candidate, true, None),
        Err(RetryAdmission::RecoveryWait)
    ));
    cache.recovery_demand(&key, false);
    assert!(cache.begin("aliases", &candidate, true, None).is_ok());
}

#[test]
fn recovery_cadence_uses_one_sample_per_failure_and_waits_for_the_host() {
    let (mut config, clock, candidate) = retry_cache();
    config.recovery_sample = || 1.0;
    let cache = CarrierCache::new(config).unwrap();
    cache.recovery_demand(&candidate_key("route", &candidate), true);
    let begin = || cache.begin("route", &candidate, true, None);
    cache.record("route", &candidate, CacheOutcome::Failed, true);
    for seconds in [1, 2, 4, 8, 16, 32, 60, 60] {
        let permit = begin().unwrap();
        let start = permit.start_handle();
        let host = OpenerLifetime(&start);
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
        assert!(matches!(begin(), Err(RetryAdmission::AlreadyInFlight)));
        drop(host);
        clock.advance(
            Duration::from_secs(seconds)
                .checked_sub(Duration::from_nanos(1))
                .unwrap(),
        );
        assert!(matches!(begin(), Err(RetryAdmission::RecoveryWait)));
        clock.advance(Duration::from_nanos(1));
    }
    let permit = begin().unwrap();
    let start = permit.start_handle();
    let host = OpenerLifetime(&start);
    start.start().unwrap();
    drop(host);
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
    for _ in 0..3 {
        let permit = cache.begin("route", &candidate, true, None).unwrap();
        let start = permit.start_handle();
        let host = OpenerLifetime(&start);
        start.start().unwrap();
        let at = cache.clock_domain().now();
        assert!(
            permit
                .commit_cadence(crate::AttemptReason::DialFailed, true, at, Some(1.0), None)
                .is_ok()
        );
        drop(permit);
        drop(host);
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
    assert_eq!(before.0, Duration::from_secs(4));
    let level = cache.score("route", candidate.kind(), "").cooldown_level;
    cache.record("route", &candidate, CacheOutcome::Failed, true);
    cache.record("route", &candidate, CacheOutcome::ShortDrop, true);
    assert!(cache.score("route", candidate.kind(), "").cooldown_level > level);
    assert_eq!(cadence(&cache), before, "score cooling moved recovery");
    clock.advance(Duration::from_mins(2));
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
            rtt: Duration::from_millis(50),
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
        loaded.begin("route", &candidate, false, None),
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
    let permit = cache.begin("route", &candidate, true, None).unwrap();
    assert!(permit.start_handle().start().is_ok());
    drop(OpenerLifetime(&permit.start_handle()));
    let refusal: std::io::Error = CarrierRetryAfter::new(Duration::from_mins(2)).into();
    permit.record_refusal(&std::io::Error::other(refusal));
    permit.record_refusal(&CarrierRetryAfter::new(Duration::from_secs(1)).into());
    drop(permit);
    for early in [false, true] {
        assert!(matches!(
            cache.begin("route", &candidate, early, None),
            Err(RetryAdmission::RetryAfter)
        ));
    }
    assert!(cache.begin("other", &candidate, false, None).is_ok());
    clock.advance(Duration::from_mins(2) - Duration::from_nanos(1));
    assert!(matches!(
        cache.begin("route", &candidate, true, None),
        Err(RetryAdmission::RetryAfter)
    ));
    clock.advance(Duration::from_nanos(1));
    assert!(
        cache
            .begin("route", &candidate, false, None)
            .unwrap()
            .start_handle()
            .start()
            .is_ok()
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
        .begin(key, &candidate, true, Some(schedule.gate(&id)))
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
        .begin(key, &candidate, true, Some(schedule.gate(&other)))
        .unwrap();
    drop(independent);
    clock.advance(Duration::from_secs(65) - Duration::from_nanos(1));
    assert!(matches!(
        cache.begin(key, &candidate, true, Some(schedule.gate(&id))),
        Err(RetryAdmission::DialAfter)
    ));
    clock.advance(Duration::from_nanos(1));
    for _ in 0..2 {
        let admitted = cache
            .begin(key, &candidate, true, Some(schedule.gate(&id)))
            .unwrap();

        assert_eq!(admitted.start_handle().start(), Ok(()));
        drop(OpenerLifetime(&admitted.start_handle()));
        drop(admitted);
        clock.advance(Duration::from_nanos(1));
    }
    let metrics = cache.retry_metrics(key, candidate.kind(), "");
    assert_eq!(metrics.attempted_starts, 2);
    assert_eq!(metrics.suppressions[&RetryAdmission::DialAfter], 1);
}

#[test]
fn cooldown_events_publish_committed_waits_and_one_reset_per_sequence() {
    let (config, clock, candidate) = retry_cache();
    let reset = config.health_reset;
    let cache = CarrierCache::new(config).unwrap();
    let mut events = cache.subscribe_cooldown();
    let initial = clock.now();
    let kind = candidate.kind();
    let key = "route";
    let span = Duration::from_mins(1);
    let peer = Arc::new(());
    let physical = crate::CarrierFailureReport::new(
        crate::CarrierConnId::new(&peer),
        std::num::NonZeroU64::MIN,
        std::io::ErrorKind::ConnectionReset,
    );
    let observation = crate::test_hooks::carrier_failure_observation(initial, physical);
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
    let permit = cache.begin(key, &candidate, true, None).unwrap();
    assert!(matches!(
        cache.begin(key, &candidate, true, None),
        Err(RetryAdmission::AlreadyInFlight)
    ));
    permit.start_handle().start().unwrap();
    drop(OpenerLifetime(&permit.start_handle()));
    drop(permit);
    assert!(events.try_recv().is_err());
    let metrics = cache.retry_metrics(key, kind, "");
    assert_eq!((metrics.faults, metrics.attempted_starts), (1, 1));
    assert_eq!(metrics.elapsed, Some(Duration::from_secs(5)));
    assert_eq!(metrics.remaining, Duration::from_secs(55));
    assert!(
        !metrics
            .suppressions
            .contains_key(&RetryAdmission::AlreadyInFlight)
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
    let permit = cache.begin("terminal", &candidate, true, None).unwrap();
    let start = permit.start_handle();
    let host = OpenerLifetime(&start);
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
    drop(host);
}

#[test]
fn attributed_failure_after_verified_reply_cools_without_a_second_handshake() {
    let (config, _, candidate) = retry_cache();
    let cache = CarrierCache::new(config).unwrap();
    let permit = cache.begin("post-reply", &candidate, false, None).unwrap();
    let start = permit.start_handle();
    let host = OpenerLifetime(&start);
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
    drop(host);
}

fn outage_failure(cache: &CarrierCache, name: &str, candidate: &Candidate, log: &OutageLog) {
    let permit = cache.begin(name, candidate, true, None).unwrap();
    let start = permit.start_handle();
    let host = OpenerLifetime(&start);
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
    drop(host);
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
    let mut events = cache.subscribe_cooldown();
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
    assert!(cache.begin("b", &candidate, false, None).is_ok());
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
        cache.begin("b", &candidate, false, None),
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
    for seconds in [1, 2, 4, 8] {
        outage_failure(&cache, "a", &candidate, &log);
        assert!(cache.score("a", candidate.kind(), "").cooldown.is_none());
        assert!(matches!(
            cache.begin("a", &candidate, true, None),
            Err(RetryAdmission::RecoveryWait)
        ));
        clock.advance(Duration::from_secs(seconds));
        drop(cache.begin("a", &candidate, true, None).unwrap());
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
    assert!(cache.begin("b", &candidate, false, None).is_ok());
    assert!(!cache.reset_cooldown("b", candidate.kind(), ""));
    assert_eq!(cache.reset_cooldowns(), 0);
}

#[test]
fn recovery_wait_is_capped_at_the_session_cutoff() {
    let (cache, clock, candidate) = outage_cache();
    let log = OutageLog::new(cache.clone());
    for seconds in [1, 2, 4, 8, 16, 32] {
        outage_failure(&cache, "a", &candidate, &log);
        clock.advance(Duration::from_secs(seconds));
    }
    outage_failure(&cache, "a", &candidate, &log);
    let now = cache.clock_domain().now();
    let retry = cache
        .retry_metrics("a", candidate.kind(), "")
        .recovery_retry_at
        .unwrap();
    let cutoff = now + Duration::from_secs(5);
    assert!(cutoff < retry);
    assert_eq!(
        cache.next_candidate_retry("a", &candidate, true, Some(cutoff)),
        Some(cutoff)
    );
    clock.advance(Duration::from_secs(5));
    assert!(
        cache
            .candidate_admission("a", &candidate, true, Some(cutoff))
            .is_ok()
    );
    assert!(matches!(
        cache.candidate_admission("a", &candidate, true, None),
        Err(RetryAdmission::RecoveryWait)
    ));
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
fn recovery_gate_ignores_a_cutoff_that_had_passed() {
    let at = crate::ClockDomain::default().now();
    let recovery = RecoveryCadence {
        nominal: Duration::from_mins(1),
        sampled: Duration::from_mins(1),
        retry_at: Some(at + Duration::from_mins(1)),
    };
    let retry = recovery.retry_at;
    for (cutoff, want) in [
        (None, retry),
        (
            Some(at + Duration::from_secs(10)),
            Some(at + Duration::from_secs(10)),
        ),
        (Some(at), retry),
        (at.checked_sub(Duration::from_secs(1)), retry),
        (Some(at + Duration::from_mins(2)), retry),
    ] {
        assert_eq!(recovery_gate(&recovery, cutoff), want, "{cutoff:?}");
    }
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
    clock.advance(reset + Duration::from_mins(2));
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
    // The quota affinity return hold still counts from the fault.
    assert_eq!(cache.fault_since("route", &candidate), Some(at));
}
