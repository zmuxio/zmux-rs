//! Resident bound, LRU eviction and import limits (design Z1, E1–E15).

use super::*;
#[cfg(feature = "tokio")]
use crate::CarrierOpener;
#[cfg(not(feature = "tokio"))]
use crate::blocking::CarrierOpener;
#[cfg(not(feature = "tokio"))]
use crate::blocking::control::Candidate;
#[cfg(feature = "tokio")]
use crate::control::Candidate;

use super::vectors::cache_vectors;

const KIND: CarrierKind = CarrierKind::Quic;

fn config(max: usize) -> (CarrierCacheConfig, cache_vectors::VectorClock) {
    let wall = OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000);
    let clock = cache_vectors::VectorClock::new(wall);
    let mut config = CarrierCacheConfig::default().with_wall_clock(move || wall.into());
    config.clock_domain = crate::ClockDomain::with_source(clock.clone());
    config.backoff = Backoff::new(Duration::from_secs(60), Duration::from_secs(60));
    config.backoff.jitter = 0.0;
    config.recovery_sample = || 1.0;
    config.max_entries = NonZeroUsize::new(max);
    (config, clock)
}

fn new_cache(max: usize) -> (CarrierCache, cache_vectors::VectorClock) {
    let (config, clock) = config(max);
    (CarrierCache::new(config).unwrap(), clock)
}

fn candidate() -> Candidate {
    Candidate::new(
        "test",
        KIND,
        CarrierOpener::single(|_| async { panic!("cache tests do not invoke the opener") }),
    )
}

fn key(name: &str) -> Key {
    (name.to_owned(), KIND, String::new())
}

fn report(cache: &CarrierCache, name: &str, outcome: CacheOutcome) {
    cache
        .report(name, KIND, "", outcome, CarrierObservation::default())
        .unwrap();
}

fn resident(cache: &CarrierCache) -> Vec<String> {
    let mut names: Vec<_> = cache.entries().iter().map(|(k, _)| k.0.clone()).collect();
    names.sort();
    names
}

fn check(cache: &CarrierCache) {
    let table = cache.entries();
    table.check_invariant();
    let stats = CarrierCacheStats {
        entries: table.len(),
        pinned: table.len() - table.evictable(),
        evictions: table.evictions,
        import_truncated: table.import_truncated,
    };
    drop(table);
    assert_eq!(cache.stats(), stats);
}

fn evicted(events: &mut tokio::sync::broadcast::Receiver<CooldownEvent>) -> Vec<CooldownEvent> {
    let mut out = Vec::new();
    while let Ok(event) = events.try_recv() {
        if matches!(event, CooldownEvent::Evicted { .. }) {
            out.push(event);
        }
    }
    out
}

#[test]
fn e1_e14_n_plus_one_evicts_the_oldest_silently() {
    let (cache, _) = new_cache(3);
    let mut events = cache.subscribe_cooldown(DEFAULT_COOLDOWN_BACKLOG);
    for name in ["a", "b", "c", "d"] {
        report(&cache, name, CacheOutcome::Usable);
    }
    assert_eq!(resident(&cache), ["b", "c", "d"]);
    let stats = cache.stats();
    assert_eq!((stats.entries, stats.evictions, stats.pinned), (3, 1, 0));
    assert_eq!(evicted(&mut events), []);
    check(&cache);
}

#[test]
fn e2_score_is_a_use_and_never_creates() {
    let (cache, _) = new_cache(3);
    for name in ["a", "b", "c"] {
        report(&cache, name, CacheOutcome::Usable);
    }
    let _ = cache.score("a", KIND, "");
    let _ = cache.score("missing", KIND, "");
    assert_eq!(cache.stats().entries, 3);
    report(&cache, "d", CacheOutcome::Usable);
    assert_eq!(resident(&cache), ["a", "c", "d"]);
    check(&cache);
}

#[test]
fn e3_diagnostics_are_not_uses() {
    let (cache, _) = new_cache(3);
    for name in ["a", "b", "c"] {
        report(&cache, name, CacheOutcome::Usable);
    }
    let _ = cache.retry_metrics("a", KIND, "");
    let _ = cache.export().unwrap();
    let _ = cache.retry_admission("a", KIND, "");
    assert!(!cache.reset_cooldown("a", KIND, ""));
    report(&cache, "d", CacheOutcome::Usable);
    assert_eq!(resident(&cache), ["b", "c", "d"]);
    check(&cache);
}

#[test]
fn e4_e14_cooling_eviction_publishes_and_forgets() {
    let (cache, _) = new_cache(1);
    let mut events = cache.subscribe_cooldown(DEFAULT_COOLDOWN_BACKLOG);
    report(&cache, "a", CacheOutcome::Failed);
    let retry_at = cache.score("a", KIND, "").cooldown.unwrap().retry_at;
    report(&cache, "b", CacheOutcome::Usable);
    let events = evicted(&mut events);
    assert_eq!(events.len(), 1);
    let CooldownEvent::Evicted {
        key,
        level,
        retry_at: at,
        ..
    } = &events[0]
    else {
        unreachable!()
    };
    assert_eq!((key.key.as_str(), *level, *at), ("a", 1, Some(retry_at)));
    let score = cache.score("a", KIND, "");
    assert_eq!((score.attempts, score.cooldown_level), (0, 0));
    assert!(score.cooldown.is_none());
    assert_eq!(cache.retry_metrics("a", KIND, ""), RetryMetrics::default());
    assert!(cache.retry_admission("a", KIND, "").is_ok());
    check(&cache);
}

#[test]
fn e5a_in_flight_entry_is_pinned() {
    let (cache, _) = new_cache(3);
    let candidate = candidate();
    for name in ["a", "b", "c"] {
        report(&cache, name, CacheOutcome::Usable);
    }
    let permit = cache
        .begin("a", &candidate, StartKind::Ordinary, None)
        .unwrap();
    check(&cache);
    report(&cache, "d", CacheOutcome::Usable);
    assert_eq!(resident(&cache), ["a", "c", "d"]);
    drop(permit);
    check(&cache);
}

#[test]
fn e5b_all_pinned_is_soft_and_release_converges() {
    let (cache, _) = new_cache(3);
    let candidate = candidate();
    let permits: Vec<_> = ["a", "b", "c"]
        .into_iter()
        .map(|name| {
            report(&cache, name, CacheOutcome::Usable);
            cache
                .begin(name, &candidate, StartKind::Ordinary, None)
                .unwrap()
        })
        .collect();
    report(&cache, "d", CacheOutcome::Usable);
    let stats = cache.stats();
    assert_eq!((stats.entries, stats.pinned), (4, 3));
    check(&cache);
    let mut permits = permits.into_iter();
    let a = permits.next().unwrap();
    let start = a.start_handle();
    start.start().unwrap();
    drop(a);
    // The released key is the most recent use; the oldest unpinned goes.
    assert_eq!(resident(&cache), ["a", "b", "c"]);
    assert_eq!(cache.stats().evictions, 1);
    check(&cache);
    drop(permits);
    check(&cache);
}

#[test]
fn e5c_recovery_demand_pins_until_withdrawn() {
    let (cache, _) = new_cache(1);
    report(&cache, "a", CacheOutcome::Usable);
    cache.recovery_demand(&key("a"), true);
    report(&cache, "b", CacheOutcome::Usable);
    assert_eq!(resident(&cache), ["a", "b"]);
    check(&cache);
    cache.recovery_demand(&key("a"), false);
    // Withdrawal is a use of "a": "b" is now the oldest unpinned entry.
    assert_eq!(resident(&cache), ["a"]);
    check(&cache);
}

#[test]
fn e5d_healthy_member_pins() {
    let (cache, _) = new_cache(1);
    report(&cache, "a", CacheOutcome::Usable);
    let pin = HealthPin::new(&cache, &key("a"));
    report(&cache, "b", CacheOutcome::Usable);
    report(&cache, "c", CacheOutcome::Usable);
    assert_eq!(resident(&cache), ["a", "c"]);
    check(&cache);
    drop(pin);
    assert_eq!(resident(&cache), ["a"]);
    check(&cache);
}

fn journaled_drop(cache: &CarrierCache, log: &OutageLog, name: &str) {
    log.with(true, |journal| {
        cache.report_journaled(
            &key(name),
            CacheOutcome::ShortDrop,
            CarrierObservation::default(),
            journal,
        );
    });
}

#[test]
fn e6a_journal_commit_skips_a_recreated_key() {
    let (cache, _) = new_cache(1);
    let log = OutageLog::new(cache.clone());
    log.observe(false);
    journaled_drop(&cache, &log, "a");
    assert_eq!(cache.score("a", KIND, "").cooldown_level, 0);
    report(&cache, "b", CacheOutcome::Usable);
    report(&cache, "a", CacheOutcome::Usable);
    drop(log);
    let score = cache.score("a", KIND, "");
    assert_eq!(score.cooldown_level, 0);
    assert!(score.cooldown.is_none());
    check(&cache);
}

#[test]
fn e6b_journal_retract_skips_a_recreated_key() {
    let (cache, _) = new_cache(1);
    let log = OutageLog::new(cache.clone());
    journaled_drop(&cache, &log, "a");
    log.observe(false);
    report(&cache, "b", CacheOutcome::Usable);
    report(&cache, "a", CacheOutcome::ShortDrop);
    let before = cache.score("a", KIND, "");
    log.connected();
    let after = cache.score("a", KIND, "");
    assert_eq!(after.short_drops, before.short_drops);
    assert_eq!(after.cooldown_level, before.cooldown_level);
    assert!(after.short_drops > 0.0);
    check(&cache);
}

fn snapshot(rows: &[(&str, i64)]) -> Vec<u8> {
    let at = |seconds: i64| {
        (OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000)
            - time::Duration::seconds(seconds))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
    };
    let entries: Vec<_> = rows
        .iter()
        .map(|(name, age)| {
            serde_json::json!({
                "key": name, "kind": KIND.name(), "variant": "",
                "history": {"at": at(*age), "success": 1.0, "attempts": 1},
            })
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "exported_at": at(0),
        "entries": entries,
    }))
    .unwrap()
}

#[test]
fn e7a_import_keeps_the_newest_evidence_silently() {
    let (cache, _) = new_cache(2);
    let mut events = cache.subscribe_cooldown(DEFAULT_COOLDOWN_BACKLOG);
    cache
        .import(&snapshot(&[("t1", 30), ("t3", 10), ("t2", 20)]))
        .unwrap();
    assert_eq!(resident(&cache), ["t2", "t3"]);
    assert_eq!(cache.stats().import_truncated, 1);
    assert_eq!(cache.stats().evictions, 0);
    assert_eq!(evicted(&mut events), []);
    // Cold order follows evidence age.
    assert_eq!(cache.entries().order(), [key("t2"), key("t3")]);
    check(&cache);
}

#[test]
fn e7b_equal_evidence_orders_by_key() {
    let (cache, _) = new_cache(1);
    cache.import(&snapshot(&[("b", 10), ("a", 10)])).unwrap();
    assert_eq!(resident(&cache), ["b"]);
}

#[test]
fn e7c_import_never_evicts_local_entries() {
    let (cache, _) = new_cache(2);
    report(&cache, "a", CacheOutcome::Usable);
    cache.import(&snapshot(&[("x", 20), ("y", 10)])).unwrap();
    assert_eq!(resident(&cache), ["a", "y"]);
    assert_eq!(cache.stats().import_truncated, 1);
    // Imported rows are older than every local entry.
    assert_eq!(cache.entries().order(), [key("y"), key("a")]);
    check(&cache);
}

#[test]
fn e7d_merge_keeps_the_lru_position() {
    let (cache, _) = new_cache(3);
    for name in ["a", "b", "c"] {
        report(&cache, name, CacheOutcome::Usable);
    }
    cache.import(&snapshot(&[("a", 1)])).unwrap();
    report(&cache, "d", CacheOutcome::Usable);
    assert_eq!(resident(&cache), ["b", "c", "d"]);
    check(&cache);
}

#[test]
fn e8_none_is_unlimited_and_default_is_4096() {
    assert_eq!(
        CarrierCacheConfig::default().max_entries,
        Some(DEFAULT_CARRIER_CACHE_ENTRIES)
    );
    assert_eq!(DEFAULT_CARRIER_CACHE_ENTRIES.get(), 4096);
    let (mut config, _) = config(1);
    config.max_entries = None;
    let cache = CarrierCache::new(config).unwrap();
    for i in 0..5000 {
        report(&cache, &i.to_string(), CacheOutcome::Usable);
    }
    assert_eq!(cache.stats().entries, 5000);
    assert_eq!(cache.stats().evictions, 0);
}

#[test]
fn e10_an_empty_entry_is_removed_uncounted() {
    let (cache, _) = new_cache(10);
    report(&cache, "b", CacheOutcome::Usable);
    // An attempt that never started leaves an empty entry, removed uncounted.
    let permit = cache
        .begin("empty", &candidate(), StartKind::Ordinary, None)
        .unwrap();
    drop(permit);
    assert_eq!(resident(&cache), ["b"]);
    assert_eq!(cache.stats().evictions, 0);
    check(&cache);
}

#[test]
fn e13_internal_scoring_is_a_use_and_never_creates() {
    let (cache, _) = new_cache(3);
    for name in ["a", "b", "c"] {
        report(&cache, name, CacheOutcome::Usable);
    }
    let now = cache.clock_domain().now();
    let _ = cache.rank_at("a", KIND, "", now);
    let _ = cache.rank_at("missing", KIND, "", now);
    assert_eq!(cache.stats().entries, 3);
    report(&cache, "d", CacheOutcome::Usable);
    assert_eq!(resident(&cache), ["a", "c", "d"]);
}

#[test]
fn e15_import_resource_limits() {
    let rows: Vec<String> = (0..=DEFAULT_CARRIER_CACHE_IMPORT_ENTRIES)
        .map(|i| format!("k{i}"))
        .collect();
    let named: Vec<(&str, i64)> = rows.iter().map(|name| (name.as_str(), 1)).collect();
    let over = snapshot(&named);
    let exact = snapshot(&named[..DEFAULT_CARRIER_CACHE_IMPORT_ENTRIES]);
    let (cache, _) = new_cache(4096);
    assert_eq!(cache.import(&over), Err(CarrierCacheError::Limit));
    assert_eq!(cache.stats(), CarrierCacheStats::default());
    cache.import(&exact).unwrap();

    let (mut config, _) = config(4096);
    config.import_limit = None;
    CarrierCache::new(config).unwrap().import(&over).unwrap();

    let mut padded = snapshot(&[("a", 1)]);
    let pad = DEFAULT_CARRIER_CACHE_IMPORT_BYTES - padded.len();
    padded.splice(1..1, std::iter::repeat_n(b' ', pad));
    assert_eq!(padded.len(), DEFAULT_CARRIER_CACHE_IMPORT_BYTES);
    let (cache, _) = new_cache(4096);
    cache.import(&padded).unwrap();
    padded.insert(1, b' ');
    let (cache, _) = new_cache(4096);
    assert_eq!(cache.import(&padded), Err(CarrierCacheError::Limit));
    assert_eq!(cache.stats(), CarrierCacheStats::default());
}

#[test]
fn network_changed_lets_each_candidate_be_tried_once() {
    let (cache, clock) = new_cache(8);
    let wait = Duration::from_secs(60);
    report(&cache, "a", CacheOutcome::Failed);
    let later = cache.owner_clock().mono + wait;
    cache.entries().use_entry(&key("b")).defer_until(later);
    let retry_at = cache.score("a", KIND, "").cooldown.unwrap().retry_at;
    cache.network_changed();
    let score = cache.score("a", KIND, "");
    assert!(score.cooldown.is_none());
    assert_eq!(score.cooldown_level, 1);
    assert!(score.weight > 0.0);
    let candidate = candidate();
    let attempt = || {
        let permit = cache
            .begin("a", &candidate, StartKind::Ordinary, None)
            .unwrap();
        permit.start_handle().start().unwrap();
        permit
    };
    let failed = |permit: &AttemptPermit| {
        let start = permit.start_handle();
        start.handshake(CacheOutcome::Failed, None);
    };
    // One that the first call let start says nothing about the network after
    // the second, which does not end it: another try after the least wait.
    let permit = attempt();
    cache.network_changed();
    assert!(!permit.start_handle().progress().stopped);
    failed(&permit);
    assert!(cache.score("a", KIND, "").cooldown.is_none());
    drop(permit);
    assert!(matches!(
        cache.begin("a", &candidate, StartKind::Ordinary, None),
        Err(RetryAdmission::Cooling)
    ));
    clock.advance(cache.0.config.recovery_backoff.min);
    // One that precedes the wait's end leaves the wait as it was.
    let permit = attempt();
    failed(&permit);
    let score = cache.score("a", KIND, "");
    assert_eq!(score.cooldown.unwrap().retry_at, retry_at);
    assert_eq!(score.cooldown_level, 1);
    drop(permit);
    // The time the peer asked for still holds.
    assert!(matches!(
        cache.begin("b", &candidate, StartKind::Ordinary, None),
        Err(RetryAdmission::PeerRetry)
    ));
}

#[test]
fn an_explicit_backoff_and_a_short_drop_policy_combine() {
    let policy = ShortDropPolicy {
        drops: NonZeroUsize::new(2).unwrap(),
        wait: Duration::from_secs(300),
        ..ShortDropPolicy::default()
    };
    let (config, _) = config(8);
    let backoff = config.backoff;
    let config = config.with_short_drop_resilience(policy);
    assert_eq!(config.backoff, backoff);
    let cache = CarrierCache::new(config.clone()).unwrap();
    let left = |cache: &CarrierCache| {
        let cooldown = cache.score("a", KIND, "").cooldown;
        cooldown.map(|cooldown| cooldown.nominal_wait)
    };
    report(&cache, "a", CacheOutcome::ShortDrop);
    assert_eq!(left(&cache), Some(Duration::from_secs(60)));
    report(&cache, "a", CacheOutcome::ShortDrop);
    assert_eq!(left(&cache), Some(Duration::from_secs(300)));
    // What the cache wrote it reads back.
    let restored = CarrierCache::new(config).unwrap();
    restored.import(&cache.export().unwrap()).unwrap();
    assert_eq!(left(&restored), Some(Duration::from_secs(300)));
}
