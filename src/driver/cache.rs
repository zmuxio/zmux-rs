//! Shared scoring, retry admission and carrier history.

use crate::atomic::AtomicU64;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::num::NonZeroUsize;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{Backoff, CarrierKind, InvalidConfig};

use super::capacity_change::RetryAdmission;
use super::choice::Candidate;
use super::handle::Driver;
use super::retry::{
    CooldownReason, Cooling, DROP_WINDOW, DropRun, HEALTH_RESET, LocalCooldown, OpenPause,
    RECOVERY_BACKOFF, RecoveryCadence, ShortDropPolicy, millis,
};

/// Default resident entry bound of [`CarrierCacheConfig::max_entries`].
pub const DEFAULT_CARRIER_CACHE_ENTRIES: NonZeroUsize = NonZeroUsize::new(4096).unwrap();
/// Default byte bound of [`CarrierCacheConfig::import_byte_limit`] (16 MiB).
pub const DEFAULT_CARRIER_CACHE_IMPORT_BYTES: usize = 16 << 20;
/// A usual backlog for [`CarrierCache::subscribe_cooldown`].
pub const DEFAULT_COOLDOWN_BACKLOG: NonZeroUsize = NonZeroUsize::new(64).unwrap();
/// Default row bound of [`CarrierCacheConfig::import_limit`].
pub const DEFAULT_CARRIER_CACHE_IMPORT_ENTRIES: usize = 65_536;

pub(super) type Key = (String, CarrierKind, String);

/// How one observation is committed, beyond its outcome and sample.
struct Write<'a> {
    clock: Option<Clock>,
    start_cooling: bool,
    journal: Option<&'a mut OutageJournal>,
    /// The attempt the outcome is of.
    attempt: Option<&'a AttemptTicket>,
}

impl Write<'_> {
    const fn new(start_cooling: bool) -> Self {
        Self {
            clock: None,
            start_cooling,
            journal: None,
            attempt: None,
        }
    }
}

/// Settings shared by every user of a carrier cache.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CarrierCacheConfig {
    /// Clock domain shared by the owners of these observations.
    pub clock_domain: crate::ClockDomain,
    wall_clock: Option<WallClock>,
    /// Uniform fraction in [0, 1] for each recovery advance.
    pub recovery_sample: fn() -> f64,
    /// Half-life of the scoring history, 6 h by default.
    pub half_life: Duration,
    /// Initial observation window for early drops, 60 s by default.
    pub drop_window: Duration,
    /// Lifetime of performance evidence without an estimator expiry, 60 s by default.
    pub performance_window: Duration,
    /// Continuous health or fault-free time after a sampled wait that clears
    /// ordinary cooldown, 10 min by default.
    pub health_reset: Duration,
    /// Retry delay, doubling from 1 s to 6 h with up to 20% downward jitter by default.
    pub backoff: Backoff,
    /// Paces the attempts of a session that misses a needed direction, from
    /// 1 s to 60 s with a jitter of 0.5 by default. The first starts at
    /// once. Later ones keep apart by half of the time since then, within
    /// these bounds and less up to the jitter share: close together early in
    /// an outage and sparse in a long one. A session thus returns within half
    /// of the outage again, or within the maximum. Pipes that a peer accepts
    /// and drops within [`drop_window`](Self::drop_window) are replaced less
    /// and less often too, up to that window apart even where the maximum is
    /// less. The sessions that share a
    /// cache key share its attempts, one at a time. In a long outage `n`
    /// hosts dial a peer up to `4n / (3 * max)` times a second at the default
    /// jitter, fewer by the time an attempt takes.
    ///
    /// When the host opens a session, a candidate that failed is tried after
    /// a short pause instead of its cooldown: the minimum, less up to the
    /// jitter share, from the failure. After a recent failure or while the
    /// candidate cools, an open also waits for up to the jitter share of the
    /// minimum from its call, so that hosts that lost the same peer and open
    /// again at the same moments spread their attempts. A candidate that
    /// cools is held back behind the others for at most the maximum.
    pub recovery_backoff: Backoff,
    /// A longer wait for a carrier whose sessions keep ending early, off by
    /// default ([`Self::with_short_drop_resilience`]).
    pub short_drops: Option<ShortDropPolicy>,
    /// Optional positive multiplicative priors by carrier kind.
    pub kind_priors: HashMap<CarrierKind, f64>,
    /// Maximum number of rows accepted per imported snapshot; `None` is
    /// unlimited. Default [`DEFAULT_CARRIER_CACHE_IMPORT_ENTRIES`].
    pub import_limit: Option<usize>,
    /// Maximum imported snapshot size in bytes, checked before parsing;
    /// `None` is unlimited. Default [`DEFAULT_CARRIER_CACHE_IMPORT_BYTES`].
    pub import_byte_limit: Option<usize>,
    /// Maximum resident entries; least recently used entries without an
    /// in-flight attempt, recovery demand or healthy member are evicted.
    /// `None` is unlimited. Default [`DEFAULT_CARRIER_CACHE_ENTRIES`].
    pub max_entries: Option<NonZeroUsize>,
    quantize_rtt: Option<RttQuantizer>,
}

/// Maps a measured RTT before it enters the score.
#[derive(Clone)]
struct RttQuantizer(Arc<dyn Fn(Duration) -> Duration + Send + Sync>);

impl fmt::Debug for RttQuantizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RttQuantizer(..)")
    }
}

#[derive(Clone)]
struct WallClock(Arc<dyn Fn() -> SystemTime + Send + Sync>);

impl fmt::Debug for WallClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WallClock(..)")
    }
}

impl CarrierCacheConfig {
    /// Maps a carrier's RTT before it enters the score, for example into
    /// buckets so jitter does not flip the preferred carrier. Stored and
    /// exported evidence stays as measured. `map` must be pure; a result of
    /// zero keeps the measured RTT.
    #[must_use]
    pub fn with_rtt_quantizer(
        mut self,
        map: impl Fn(Duration) -> Duration + Send + Sync + 'static,
    ) -> Self {
        self.quantize_rtt = Some(RttQuantizer(Arc::new(map)));
        self
    }

    /// The RTT in seconds the score uses: the measured value, mapped by the
    /// quantizer when set. A zero mapping keeps the measure.
    fn score_rtt(&self, seconds: f64) -> f64 {
        let Some(RttQuantizer(map)) = &self.quantize_rtt else {
            return seconds;
        };
        let measured = Duration::try_from_secs_f64(seconds).unwrap_or(Duration::MAX);
        let mapped = map(measured).as_secs_f64();
        if mapped > 0.0 { mapped } else { seconds }
    }

    /// With `policy` for short drops. A backoff left at its default becomes
    /// 30 s to 30 min with ±20% jitter; one the host set, before or after,
    /// stays as it is.
    #[must_use]
    pub fn with_short_drop_resilience(mut self, policy: ShortDropPolicy) -> Self {
        if self.backoff == Self::default_backoff() {
            self.backoff = Self::short_drop_backoff();
        }
        self.short_drops = Some(policy);
        self
    }

    /// The backoff with the longest nominal wait a round may draw.
    fn longest_backoff(&self) -> Backoff {
        let mut longest = self.backoff;
        if let Some(policy) = self.short_drops {
            longest.max = longest.max.max(policy.wait);
        }
        longest
    }

    fn default_backoff() -> Backoff {
        Backoff::new(crate::DEFAULT_MIN_BACKOFF, Duration::from_secs(6 * 3600))
    }

    fn short_drop_backoff() -> Backoff {
        let mut backoff = Backoff::new(Duration::from_secs(30), Duration::from_secs(30 * 60));
        backoff.jitter_up = crate::DEFAULT_BACKOFF_JITTER;
        backoff
    }

    /// Supplies the wall source for cache creation, explicit reports and snapshots.
    /// Internal observations follow the resulting wall anchor using [`Self::clock_domain`].
    #[must_use]
    pub fn with_wall_clock(mut self, now: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        self.wall_clock = Some(WallClock(Arc::new(now)));
        self
    }
}

/// Authority to report observations for one cache key, kind and variant.
///
/// Each registration has its own sequence space. Clones share replay state.
#[derive(Debug, Clone)]
pub struct CarrierReportSource(Arc<ReportSource>);

#[derive(Debug)]
struct ReportSource {
    cache: std::sync::Weak<Inner>,
    key: Key,
    replay: Mutex<ReportWindow>,
}

#[derive(Debug, Default)]
struct ReportWindow {
    high: u64,
    seen: u64,
}

impl ReportWindow {
    fn claim(&mut self, sequence: u64) -> Result<bool, CarrierCacheError> {
        if sequence == 0 {
            return Err(CarrierCacheError::Value);
        }
        if sequence > self.high {
            let shift = sequence - self.high;
            self.seen = if shift < u64::from(u64::BITS) {
                self.seen << shift
            } else {
                0
            };
            self.high = sequence;
        }
        let offset = self.high - sequence;
        if offset >= u64::from(u64::BITS) {
            return Err(CarrierCacheError::StaleReport);
        }
        let mask = 1 << offset;
        let fresh = self.seen & mask == 0;
        self.seen |= mask;
        Ok(fresh)
    }
}

impl Default for CarrierCacheConfig {
    fn default() -> Self {
        Self {
            clock_domain: crate::ClockDomain::default(),
            wall_clock: None,
            recovery_sample: crate::backoff::random_fraction,
            half_life: Duration::from_secs(6 * 3600),
            drop_window: DROP_WINDOW,
            performance_window: Duration::from_secs(60),
            health_reset: HEALTH_RESET,
            backoff: Self::default_backoff(),
            recovery_backoff: RECOVERY_BACKOFF,
            short_drops: None,
            kind_priors: HashMap::new(),
            import_limit: Some(DEFAULT_CARRIER_CACHE_IMPORT_ENTRIES),
            import_byte_limit: Some(DEFAULT_CARRIER_CACHE_IMPORT_BYTES),
            max_entries: Some(DEFAULT_CARRIER_CACHE_ENTRIES),
            quantize_rtt: None,
        }
    }
}

/// The carrier score and evidence used by automatic selection.
#[derive(Debug, Clone, Copy)]
pub struct CarrierScore {
    /// The score including the carrier kind prior.
    pub score: f64,
    /// Smoothed handshake success times stability squared, before ranking factors.
    pub reliability: f64,
    /// All settled handshake attempts for this candidate.
    pub attempts: u64,
    /// Effective handshake sample weight.
    pub weight: f64,
    /// Effective weight of successful handshakes.
    pub success_weight: f64,
    /// Effective weight of completed initial survival windows.
    pub window_survived: f64,
    /// Effective weight of faults before the initial window ended.
    pub short_drops: f64,
    /// Effective weight of faults at or after the window boundary.
    pub post_window_faults: f64,
    /// Age of the scoring history, when history exists.
    pub age: Option<Duration>,
    /// Effective observed post-window exposure, in seconds.
    pub post_window_seconds: f64,
    /// Latest protocol RTT measurement, in seconds; `None` once expired.
    pub rtt: Option<CarrierMeasurement>,
    /// Latest ACK delivery rate measurement, in bytes per second; `None` once expired.
    pub rate: Option<CarrierMeasurement>,
    /// Committed cooldown rounds since the last reset, including after expiry.
    pub cooldown_level: u64,
    /// Current retry cooldown.
    pub cooldown: Option<Cooldown>,
}

/// The latest measurement for one cache field while it is valid; an expired one is absent.
#[derive(Debug, Clone, Copy)]
pub struct CarrierMeasurement {
    /// The measured value, in the units of its score field.
    pub value: f64,
    /// Elapsed time since the original sample.
    pub age: Duration,
    /// Effective lifetime: the estimator's expiry, else the performance window.
    pub valid_for: Duration,
    /// How this sample reached the cache, if known.
    pub source: Option<CarrierMeasurementSource>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
/// Where a cache measurement was observed.
pub enum CarrierMeasurementSource {
    /// Observed by the protocol on an attached member.
    #[default]
    Protocol,
    /// Reported through a registered host source.
    HostReport,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CarrierRank {
    pub(super) score: f64,
    pub(super) reliability: f64,
    pub(super) upgrade_ready: bool,
    pub(super) retry_at: Option<Instant>,
}

/// The active cooling decision for one candidate key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cooldown {
    /// Cause of the current decision, if observed locally.
    pub reason: Option<CooldownReason>,
    /// Monotonic local commit of this decision, if observed locally.
    pub started_at: Option<Instant>,
    /// Wait before jitter was applied.
    pub nominal_wait: Duration,
    /// Wait after the original draw, if observed locally.
    pub sampled_wait: Option<Duration>,
    /// Monotonic end of this decision's wait.
    pub retry_at: Instant,
    /// Time remaining to the scheduled retry.
    pub remaining: Duration,
}

/// Candidate identity shared by all users of a carrier cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierCacheKey {
    /// Opaque host key.
    pub key: String,
    /// Carrier transport.
    pub kind: CarrierKind,
    /// Carrier variant.
    pub variant: String,
}

impl From<&Key> for CarrierCacheKey {
    fn from((key, kind, variant): &Key) -> Self {
        Self {
            key: key.clone(),
            kind: *kind,
            variant: variant.clone(),
        }
    }
}

/// A committed change to the candidate's local cooldown.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CooldownEvent {
    /// A new fault episode committed its retry schedule.
    Started {
        /// Shared candidate key.
        key: CarrierCacheKey,
        /// Monotonically increasing local fault episode.
        episode: u64,
        /// Committed cooldown level.
        level: u64,
        /// Cause of the cooldown.
        reason: CooldownReason,
        /// Monotonic fault commit time.
        started_at: Instant,
        /// Wait before applying jitter.
        nominal_wait: Duration,
        /// Wait after the single jitter draw.
        sampled_wait: Duration,
        /// Ordinary local retry deadline.
        retry_at: Instant,
    },
    /// A round committed while its session had no usable pipe was withdrawn
    /// because the session reconnected.
    Retracted {
        /// Shared candidate key.
        key: CarrierCacheKey,
        /// The withdrawn local fault episode.
        episode: u64,
        /// Restored cooldown level.
        level: u64,
        /// Restored ordinary retry deadline, if still in the future.
        retry_at: Option<Instant>,
        /// Monotonic retraction commit time.
        retracted_at: Instant,
    },
    /// A cooling entry left the resident bound. The key
    /// now reads as never seen. Entries that were not cooling leave silently
    /// and are counted in [`CarrierCacheStats::evictions`].
    Evicted {
        /// Shared candidate key.
        key: CarrierCacheKey,
        /// Monotonic removal time.
        evicted_at: Instant,
        /// Cooldown level before removal.
        level: u64,
        /// Retry deadline before removal, if not yet reached.
        retry_at: Option<Instant>,
    },
    /// A host reset, continuous full-direction health or survival of a member
    /// that joined at or after the last fault cleared the cooldown.
    Reset {
        /// Shared candidate key.
        key: CarrierCacheKey,
        /// Most recent local fault episode, if observed on this cache.
        episode: Option<u64>,
        /// Monotonic reset commit time.
        reset_at: Instant,
    },
}

/// Process-local retry counters for a candidate key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetryMetrics {
    /// Actual opener invocations.
    pub attempted_starts: u64,
    /// Most recent nominal missing-direction retry interval.
    pub recovery_nominal: Duration,
    /// Interval drawn at the last recovery failure.
    pub recovery_sampled: Duration,
    /// Shared opportunity for a live missing direction.
    pub recovery_retry_at: Option<Instant>,
    /// Unique episodes that committed a local cooldown.
    pub faults: u64,
    /// Blocked start opportunities by reason.
    pub suppressions: BTreeMap<crate::control::ControllerBlock, u64>,
    /// Elapsed time since the current fault, when anchored.
    pub elapsed: Option<Duration>,
    /// Remaining ordinary local cooldown, excluding hard restrictions.
    pub remaining: Duration,
    /// Whether an attempt holds the key's in-flight token, whatever
    /// earlier gate [`CarrierCache::retry_admission`] reports.
    pub in_flight: bool,
}

impl RetryMetrics {
    fn suppress(&mut self, reason: crate::control::ControllerBlock) {
        let count = self.suppressions.entry(reason).or_default();
        *count = count.saturating_add(1);
    }
}

/// A completed dial attempt or observation from an attached member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CacheOutcome {
    /// Successful zmux handshake.
    Usable,
    /// Failed carrier opening or handshake.
    Failed,
    /// Definitive path rejection.
    Rejected,
    /// Completed the initial observation window. The observation time (now
    /// by default) is the end of the window, one `drop_window` after joining.
    Survived,
    /// First service failure inside the observation window.
    ShortDrop,
    /// First service failure after the observation window.
    LateDrop,
    /// New observed lifetime after the initial window.
    Lifetime,
    /// New protocol RTT or ACK delivery rate.
    Performance,
    /// Continuous healthy interval that may clear cooling.
    Recovered,
}

/// The timestamp and measurements accompanying a cache observation.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct CarrierObservation {
    /// Original sample time, or the current cache clock if absent.
    pub at: Option<Instant>,
    /// Newly observed lifetime or continuous recovery interval.
    pub duration: Duration,
    /// Protocol RTT, or `None` when no sample was measured.
    pub rtt: Option<Duration>,
    /// ACK delivery rate in bytes per second, zero when absent.
    pub rate: u64,
    /// Expiry from the estimator, replacing the performance window; zero when absent.
    pub valid_for: Duration,
    pub(crate) physical_failure: Option<Arc<crate::CarrierFailureEvent>>,
    pub(crate) source: CarrierMeasurementSource,
}

impl CarrierObservation {
    /// Creates an observation with the sample time, protocol RTT and delivery rate.
    #[must_use]
    pub fn measured(at: Option<Instant>, rtt: Option<Duration>, rate: u64) -> Self {
        Self {
            at,
            rtt,
            rate,
            ..Self::default()
        }
    }
}

/// An unsuccessful cache interchange or report.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum CarrierCacheError {
    /// Malformed JSON or a value of the wrong JSON type.
    Format,
    /// Invalid sample or snapshot value.
    Value,
    /// The source belongs to a different carrier cache.
    UnknownSource,
    /// The sequence predates the source's replay window.
    StaleReport,
    /// The imported snapshot exceeds a configured byte or row bound.
    Limit,
}

/// Resident bound counters of one cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CarrierCacheStats {
    /// Resident entries.
    pub entries: usize,
    /// Resident entries that cannot be evicted now.
    pub pinned: usize,
    /// Entries removed by the resident bound.
    pub evictions: u64,
    /// Imported rows skipped because they would be evicted at once.
    pub import_truncated: u64,
}

impl fmt::Display for CarrierCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Format => "malformed carrier cache",
            Self::Value => "invalid carrier cache value",
            Self::UnknownSource => "unknown carrier report source",
            Self::StaleReport => "carrier report fell outside the replay window",
            Self::Limit => "carrier cache import exceeds a configured limit",
        })
    }
}

impl std::error::Error for CarrierCacheError {}

#[derive(Debug, Clone, Copy)]
struct Clock {
    mono: Instant,
    wall: OffsetDateTime,
}

impl Clock {
    fn now(config: &CarrierCacheConfig) -> Self {
        Self {
            mono: config.clock_domain.now(),
            wall: config
                .wall_clock
                .as_ref()
                .map_or_else(SystemTime::now, |WallClock(now)| now())
                .into(),
        }
    }

    fn age(self, earlier: OffsetDateTime) -> Duration {
        Duration::try_from(self.wall - earlier).unwrap_or_default()
    }
}

fn zero_time() -> OffsetDateTime {
    time::Date::MIN
        .midnight()
        .assume_utc()
        .replace_year(1)
        .expect("year one")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct Point {
    #[serde(with = "time::serde::rfc3339")]
    at: OffsetDateTime,
    age_ns: i64,
    #[serde(skip)]
    observed: Option<(Instant, Duration)>,
}

impl Default for Point {
    fn default() -> Self {
        Self {
            at: zero_time(),
            age_ns: 0,
            observed: None,
        }
    }
}

impl Point {
    fn new(clock: Clock, at: Instant) -> Self {
        let age = clock.mono.saturating_duration_since(at);
        Self {
            at: clock
                .wall
                .saturating_sub(time::Duration::try_from(age).unwrap_or(time::Duration::MAX)),
            age_ns: 0,
            observed: Some((at, Duration::ZERO)),
        }
    }

    fn age(&self, now: Instant) -> Duration {
        self.known_age(now).unwrap_or_default()
    }

    fn known_age(&self, now: Instant) -> Option<Duration> {
        self.observed
            .map(|(at, age)| age.saturating_add(now.saturating_duration_since(at)))
    }

    fn export(&mut self, now: Instant) {
        self.age_ns = i64::try_from(self.age(now).as_nanos()).unwrap_or(i64::MAX);
    }

    fn import(&mut self, now: Instant, elapsed: Duration) {
        if self.at != zero_time() {
            let age = Duration::from_nanos(self.age_ns.unsigned_abs()).saturating_add(elapsed);
            self.observed = Some((now, age.min(Duration::from_nanos(i64::MAX.unsigned_abs()))));
        }
    }

    fn valid(&self) -> bool {
        self.age_ns >= 0 && (self.at != zero_time() || self.age_ns == 0)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct History {
    #[serde(flatten)]
    point: Point,
    attempts: u64,
    success: f64,
    failure: f64,
    survived: f64,
    short_drop: f64,
    late_drop: f64,
    late_seconds: f64,
}

impl History {
    fn decay(&mut self, factor: f64) {
        self.success *= factor;
        self.failure *= factor;
        self.survived *= factor;
        self.short_drop *= factor;
        self.late_drop *= factor;
        self.late_seconds *= factor;
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Performance {
    #[serde(flatten)]
    point: Point,
    value: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    valid_for_ns: Option<i64>,
    #[serde(skip)]
    source: Option<CarrierMeasurementSource>,
}

impl Performance {
    fn valid_for(&self, window: Duration) -> Duration {
        self.valid_for_ns
            .filter(|&v| v > 0)
            .map_or(window, |valid| Duration::from_nanos(valid.unsigned_abs()))
    }

    fn fresh(&self, now: Instant, window: Duration) -> bool {
        self.point
            .known_age(now)
            .is_some_and(|age| age < self.valid_for(window))
    }

    fn measurement(&self, now: Instant, window: Duration) -> Option<CarrierMeasurement> {
        self.fresh(now, window).then_some(())?;
        Some(CarrierMeasurement {
            value: self.value,
            age: self.point.known_age(now)?,
            valid_for: self.valid_for(window),
            source: self.source,
        })
    }

    fn update(
        &mut self,
        point: &Point,
        value: f64,
        valid_for: Duration,
        source: CarrierMeasurementSource,
    ) {
        if point.at > self.point.at {
            self.point = point.clone();
            self.value = value;
            self.source = Some(source);
            self.valid_for_ns = (!valid_for.is_zero())
                .then(|| i64::try_from(valid_for.as_nanos()).unwrap_or(i64::MAX));
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Entry {
    history: History,
    /// Youngest first, relative to `success_anchor` in memory and export time on disk.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    success_ages_ns: Vec<i64>,
    #[serde(skip)]
    success_anchor: Option<Instant>,
    cooling: Cooling<Point>,
    #[serde(rename = "rtt_seconds")]
    rtt: Performance,
    #[serde(rename = "rate_bytes_per_second")]
    rate: Performance,
    #[serde(skip)]
    pins: Pins,
    /// Resident identity, assigned on insertion and never reused.
    #[serde(skip)]
    id: u64,
    #[serde(skip)]
    recovery: RecoveryCadence,
    #[serde(skip)]
    hard_retry: Option<Instant>,
    #[serde(skip)]
    metrics: RetryMetrics,
    /// Most recent committed local fault, kept across health resets and
    /// restored when its round is retracted; process-local.
    #[serde(skip)]
    last_fault: Option<Instant>,
    #[serde(skip)]
    drops: Option<DropRun>,
    #[serde(skip)]
    pause: Option<OpenPause>,
    /// How long the last attempts that succeeded took, newest first.
    #[serde(skip)]
    took: [Duration; 2],
    #[serde(skip)]
    change: NetworkChange,
    /// The start opportunity each demand identity and slot last counted:
    /// the one place of the once-per-opportunity rule.
    #[serde(skip)]
    counted: Vec<CountedStart>,
}

/// What [`CarrierCache::network_changed`] granted a key.
#[derive(Debug, Clone, Copy, Default)]
struct NetworkChange {
    /// An attempt may start without waiting for the earlier ones,
    due: bool,
    /// but not before this: the least distance from the last one granted.
    from: Option<Instant>,
}

/// What a start is for, which says what may hold it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StartKind {
    /// The host opens a session: the open itself orders the candidates by
    /// their cooldown and paces them ([`CarrierCache::open_times`]).
    Open,
    /// Growth, rotation or an upgrade: cooldown holds it.
    Ordinary,
    /// A missing direction: the recovery cadence holds it, bounded by the
    /// session's `grace`. Its count also waits for the race `stagger`.
    Recovery {
        grace: Option<Instant>,
        stagger: Option<Instant>,
    },
}

impl StartKind {
    /// A recovery start of a session without a known grace deadline.
    #[cfg(test)]
    pub(super) const RECOVERY: Self = Self::Recovery {
        grace: None,
        stagger: None,
    };

    /// The time gate on `entry` besides its cooldown: the recovery wait, and
    /// for every start the distance that a network change leaves.
    fn time_gate(self, entry: &Entry) -> Option<Instant> {
        let change = entry.change.from.filter(|_| entry.change.due);
        match self {
            Self::Recovery { grace, .. } => entry.recovery.gate(grace).max(change),
            Self::Open | Self::Ordinary => change,
        }
    }
}

/// How a host's open regards a key.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct OpenTimes {
    /// The end of the pause after the last failure.
    pub(super) ready: Option<Instant>,
    /// The end of its cooldown, when it cools.
    pub(super) until: Option<Instant>,
    /// When the cooldown stops to hold it back behind others.
    pub(super) held: Option<Instant>,
    /// Whether the cooldown is a refusal's.
    refused: bool,
}

impl OpenTimes {
    /// What the pause or the cooldown counts as.
    pub(super) const fn reason(&self) -> crate::control::ControllerBlock {
        if self.refused {
            crate::control::ControllerBlock::RefusalBackoff
        } else {
            crate::control::ControllerBlock::Cooling
        }
    }
}

/// A blocked start counted on a key: its demand identity and slot, and the
/// epoch of the opportunity it was counted in.
#[derive(Debug, Clone, Default)]
struct CountedStart {
    identity: std::sync::Weak<()>,
    slot: u64,
    epoch: u64,
}

impl Entry {
    /// Counts a blocked start once per (demand identity, opportunity, slot);
    /// a start without an opportunity always counts. Records of ended
    /// demand identities go.
    ///
    /// A recovery start counts only while its demand holds the key and it
    /// is due: its initial opportunity or scheduled retry and its race
    /// stagger both arrived. Waiting for that time is no suppression.
    fn suppress_start(
        &mut self,
        opportunity: Option<&super::controller::domain::StartOpportunity>,
        start: StartKind,
        now: Instant,
        reason: crate::control::ControllerBlock,
    ) {
        if let StartKind::Recovery { stagger, .. } = start
            && (opportunity.is_some_and(|o| !o.recovery_held)
                || start
                    .time_gate(self)
                    .max(stagger)
                    .is_some_and(|due| now < due))
        {
            return;
        }
        if let Some(o) = opportunity {
            self.counted.retain(|c| c.identity.strong_count() > 0);
            match self
                .counted
                .iter_mut()
                .find(|c| c.slot == o.slot && c.identity.ptr_eq(&o.identity))
            {
                Some(c) if c.epoch == o.epoch => return,
                Some(c) => c.epoch = o.epoch,
                None => self.counted.push(CountedStart {
                    identity: o.identity.clone(),
                    slot: o.slot,
                    epoch: o.epoch,
                }),
            }
        }
        self.metrics.suppress(reason);
    }

    /// The demand's opportunity on this key ended: its next blocked start
    /// counts again.
    fn end_opportunity(&mut self, identity: &std::sync::Weak<()>) {
        self.counted.retain(|c| !c.identity.ptr_eq(identity));
    }

    fn has_snapshot_data(&self) -> bool {
        [
            &self.history.point,
            &self.cooling.point,
            &self.rtt.point,
            &self.rate.point,
        ]
        .iter()
        .any(|point| point.at != zero_time())
    }

    fn success_elapsed(&self, now: Instant) -> Duration {
        self.success_anchor
            .map_or(Duration::ZERO, |at| now.saturating_duration_since(at))
    }

    fn advance_successes(&mut self, now: Instant, elapsed: Duration, half_life: Duration) {
        self.success_ages_ns.retain_mut(|ns| {
            let age = Duration::from_nanos(ns.unsigned_abs()).saturating_add(elapsed);
            *ns = nanos(age);
            age < half_life
        });
        self.success_anchor = Some(now);
    }

    fn record_success(&mut self, now: Instant, age: Duration, half_life: Duration) {
        if age >= half_life {
            return;
        }
        self.advance_successes(now, self.success_elapsed(now), half_life);
        let ns = nanos(age);
        let i = self.success_ages_ns.partition_point(|&other| other < ns);
        if i < UPGRADE_SUCCESSES {
            self.success_ages_ns.truncate(UPGRADE_SUCCESSES - 1);
            self.success_ages_ns.insert(i, ns);
        }
    }

    fn upgrade_ready(&self, now: Instant, half_life: Duration) -> bool {
        self.success_ages_ns
            .get(UPGRADE_SUCCESSES - 1)
            .is_some_and(|ns| {
                Duration::from_nanos(ns.unsigned_abs()).saturating_add(self.success_elapsed(now))
                    < half_life
            })
    }

    fn export(mut self, now: Instant, half_life: Duration) -> Self {
        self.advance_successes(now, self.success_elapsed(now), half_life);
        self.cooling.idle_ns = if self.cooling.committed() {
            nanos(self.cooling.idle(now))
        } else {
            0
        };
        for point in self.points() {
            point.export(now);
        }
        self.cooling.remaining_ms = self.cooling.active(now).map_or(0, |end| millis(end - now));
        self
    }

    fn points(&mut self) -> impl Iterator<Item = &mut Point> {
        [
            &mut self.history.point,
            &mut self.cooling.point,
            &mut self.rtt.point,
            &mut self.rate.point,
        ]
        .into_iter()
        .chain(&mut self.cooling.short)
    }

    fn validate(&mut self) -> bool {
        let h = &self.history;
        [
            h.success,
            h.failure,
            h.survived,
            h.short_drop,
            h.late_drop,
            h.late_seconds,
            self.rtt.value,
            self.rate.value,
        ]
        .into_iter()
        .all(|v| v.is_finite() && v >= 0.0)
            && self.success_ages_ns.len() <= UPGRADE_SUCCESSES
            && self.success_ages_ns.len() as u64 <= h.attempts
            && self.success_ages_ns.is_sorted()
            && self
                .success_ages_ns
                .first()
                .is_none_or(|&age| h.point.at != zero_time() && age >= h.point.age_ns)
            && (0..=self.cooling.point.age_ns).contains(&self.cooling.idle_ns)
            && (self.cooling.idle_ns == 0 || self.cooling.remaining_ms == 0)
            && self.cooling.nominal_ms >= 0
            && self.cooling.remaining_ms >= 0
            && self.cooling.level >= 0
            && (self.cooling.level == 0 || self.cooling.point.at != zero_time())
            && self.rtt.valid_for_ns.is_none_or(|v| v >= 0)
            && self.rate.valid_for_ns.is_none_or(|v| v >= 0)
            && self.points().all(|point| point.valid())
    }

    fn merge(
        &mut self,
        mut entry: Self,
        now: Clock,
        elapsed: Duration,
        config: &CarrierCacheConfig,
    ) -> bool {
        let mut changed = false;
        for point in entry.points() {
            point.import(now.mono, elapsed);
        }
        if entry.history.point.at > self.history.point.at {
            changed = true;
            self.history = entry.history;
            self.success_ages_ns = entry.success_ages_ns;
            self.advance_successes(now.mono, elapsed, config.half_life);
        }
        if entry.cooling.point.at > self.cooling.point.at {
            changed = true;
            let c = &mut entry.cooling;
            // A wait longer than this cache's own longest is shortened to it.
            let longest = config.longest_backoff();
            c.nominal_ms = c.nominal_ms.min(millis(longest.max));
            c.remaining_ms = c.remaining_ms.min(millis(longest.wait_upper()));
            let remaining = Duration::from_millis(c.remaining_ms.unsigned_abs());
            if remaining > elapsed {
                c.until = Some(crate::util::saturating_deadline(
                    now.mono,
                    remaining.saturating_sub(elapsed),
                ));
            } else if c.committed() || !remaining.is_zero() {
                let mut idle = elapsed
                    .saturating_sub(remaining)
                    .saturating_add(Duration::from_nanos(c.idle_ns.unsigned_abs()));
                if remaining.is_zero() {
                    let upper = config.backoff.sampled_wait(c.nominal(), 1.0);
                    idle = idle.max(c.point.age(now.mono).saturating_sub(upper));
                }
                // Retain elapsed time even on clocks that cannot represent the past instant.
                c.until = now.mono.checked_sub(idle);
                c.idle_ns = if c.until.is_some() { 0 } else { nanos(idle) };
                c.until.get_or_insert(now.mono);
            }
            self.cooling = entry.cooling;
        }
        if entry.rtt.point.at > self.rtt.point.at {
            changed = true;
            self.rtt = entry.rtt;
        }
        if entry.rate.point.at > self.rate.point.at {
            changed = true;
            self.rate = entry.rate;
        }
        changed
    }

    /// The newest raw evidence time, which orders imported rows.
    fn newest(&self) -> OffsetDateTime {
        [
            self.history.point.at,
            self.cooling.point.at,
            self.rtt.point.at,
            self.rate.point.at,
        ]
        .into_iter()
        .max()
        .unwrap_or_else(zero_time)
    }

    fn retry_at(&self, now: Instant) -> Option<Instant> {
        self.cooling
            .active(now)
            .max(self.hard_retry.filter(|&retry_at| retry_at > now))
    }

    /// How long ago the last failure or drop was committed, here or on the
    /// cache that exported it.
    fn fault_age(&self, now: Instant) -> Option<Duration> {
        let local = self.last_fault.map(|at| now.saturating_duration_since(at));
        let cooled = self.cooling.point.known_age(now);
        local.into_iter().chain(cooled).min()
    }

    /// Whether the attempt's failure leaves the cooldown as it is. An
    /// attempt that preceded the end of the wait raises nothing: the
    /// candidate waits until that end as it would have without the attempt.
    /// An outdated one does not even end what `network_changed` granted.
    fn failed_within_cooldown(&mut self, attempt: Option<&AttemptTicket>, now: Instant) -> bool {
        let Some(attempt) = attempt else {
            return false;
        };
        let progress = attempt.progress();
        if progress.outdated {
            return true;
        }
        let end = self
            .cooling
            .end()
            .filter(|&end| progress.early && now < end);
        if end.is_some() {
            self.cooling.until = end;
            self.cooling.cut = None;
            self.last_fault = Some(now);
            attempt.end_early();
        }
        end.is_some()
    }

    /// Draws the pause for a failed attempt, or for a failure without one.
    fn pause_after(
        &mut self,
        attempt: Option<&AttemptTicket>,
        config: &CarrierCacheConfig,
        now: Instant,
    ) {
        if attempt.is_none_or(AttemptTicket::takes_pause) {
            self.pause_opens(config, now);
        }
    }

    /// How long an attempt may take to succeed: three times what one took,
    /// which is the first timeout of RFC 6298. Of the last two the shorter
    /// one counts, since one that the network's return ended took longer
    /// than it needs. Zero while none has succeeded.
    fn usual(&self) -> Duration {
        let [last, before] = self.took;
        let took = if before.is_zero() {
            last
        } else {
            last.min(before)
        };
        took.saturating_mul(3)
    }

    /// Whether other attempts keep a start from the key; `own` is the
    /// start's own reservation. An overdue attempt holds up nobody who has
    /// no session or no pipe.
    fn busy(
        &self,
        start: StartKind,
        own: Option<&Arc<AttemptTicket>>,
    ) -> Result<(), RetryAdmission> {
        let attempts = self.pins.attempts();
        let busy = if start == StartKind::Ordinary {
            !attempts.is_empty()
        } else {
            self.pins.flying().is_some()
        };
        let last =
            own.is_some_and(|own| attempts.last().is_some_and(|last| Arc::ptr_eq(last, own)));
        if self.pins.awaits_fault() || busy && !last {
            return Err(RetryAdmission::AlreadyInFlight);
        }
        Ok(())
    }

    /// Draws the pause of later opens after a failure or a lost pipe.
    fn pause_opens(&mut self, config: &CarrierCacheConfig, now: Instant) {
        self.pause = Some(OpenPause::draw(now, config.recovery_backoff));
    }

    /// Paces the key after a pipe the peer had accepted was lost at `now`,
    /// within the observation window; whether that drew a wait.
    fn pace_drop(&mut self, config: &CarrierCacheConfig, now: Instant, lived: Duration) -> bool {
        let backoff = config.recovery_backoff;
        let lost = DropRun::lost(&mut self.drops, now, lived, config.drop_window, backoff);
        if let Some((nominal, wait)) = lost
            && self.recovery.retry_at <= now.checked_add(wait)
        {
            self.recovery.wait(now, nominal, wait, backoff.min);
            return true;
        }
        false
    }

    /// Ends the key's recovery wait after an attempt that took `took`
    /// succeeded: the peer accepts again, so every session that waits may
    /// try. The wait after an accepted pipe was lost stays, for it does not
    /// depend on whether the peer accepts.
    fn confirm_recovery(&mut self, now: Instant, took: Duration) -> bool {
        self.took = [took, self.took[0]];
        let paced = self
            .drops
            .is_some_and(|run| run.until > now && self.recovery.retry_at == Some(run.until));
        let ends = !paced && self.recovery != RecoveryCadence::default();
        if ends {
            self.recovery = RecoveryCadence::default();
        }
        ends
    }

    fn defer_until(&mut self, retry_at: Instant) {
        self.hard_retry = self.hard_retry.max(Some(retry_at));
    }
}

/// A fixed-size copy of the inputs needed outside the cache lock.
struct Scoring {
    history: History,
    rtt: Option<CarrierMeasurement>,
    rate: Option<CarrierMeasurement>,
    cooldown_level: u64,
    cooldown: Option<Cooldown>,
    upgrade_ready: bool,
    retry_at: Option<Instant>,
}

impl Entry {
    fn scoring(&self, config: &CarrierCacheConfig, now: Instant) -> Scoring {
        Scoring {
            history: self.history.clone(),
            rtt: self.rtt.measurement(now, config.performance_window),
            rate: self.rate.measurement(now, config.performance_window),
            upgrade_ready: self.upgrade_ready(now, config.half_life),
            retry_at: self.retry_at(now),
            cooldown_level: self.cooling.level.unsigned_abs(),
            cooldown: self.cooling.active(now).map(|retry_at| Cooldown {
                reason: self.cooling.local.map(|local| local.reason),
                started_at: self.cooling.local.map(|local| local.at),
                nominal_wait: self.cooling.nominal(),
                sampled_wait: self.cooling.local.map(|local| local.sampled_wait),
                retry_at,
                remaining: retry_at - now,
            }),
        }
    }
}

impl Scoring {
    fn scored_history(
        &self,
        config: &CarrierCacheConfig,
        now: Instant,
        prior: f64,
    ) -> (f64, f64, History) {
        let mut h = self.history.clone();
        let age = h.point.age(now);
        h.decay(decay(age, config.half_life));
        let weight = h.success + h.failure;
        let success = (1.0 + h.success) / (2.0 + weight);
        let survival = (1.0 + h.survived) / (2.0 + h.survived + h.short_drop);
        let window = config.drop_window.as_secs_f64();
        let stability = survival / (1.0 + h.late_drop * window / (window + h.late_seconds));
        let rtt = if let Some(rtt) = self.rtt {
            (0.1 / config
                .score_rtt(rtt.value)
                .max(Duration::from_nanos(1).as_secs_f64()))
            .clamp(0.5, 2.0)
        } else {
            1.0
        };
        let rate = if let Some(rate) = self.rate {
            (rate.value / 1_250_000.0).clamp(0.5, 2.0)
        } else {
            1.0
        };
        let reliability = success * stability * stability;
        (reliability * (rate * rtt).sqrt() * prior, reliability, h)
    }

    fn rank(&self, config: &CarrierCacheConfig, now: Instant, prior: f64) -> CarrierRank {
        let (score, reliability, _) = self.scored_history(config, now, prior);
        CarrierRank {
            score,
            reliability,
            upgrade_ready: self.upgrade_ready,
            retry_at: self.retry_at,
        }
    }

    fn score(&self, config: &CarrierCacheConfig, now: Instant, prior: f64) -> CarrierScore {
        let (score, reliability, h) = self.scored_history(config, now, prior);
        CarrierScore {
            score,
            reliability,
            attempts: h.attempts,
            weight: h.success + h.failure,
            success_weight: h.success,
            window_survived: h.survived,
            short_drops: h.short_drop,
            post_window_faults: h.late_drop,
            age: h.point.known_age(now),
            post_window_seconds: h.late_seconds,
            rtt: self.rtt,
            rate: self.rate,
            cooldown_level: self.cooldown_level,
            cooldown: self.cooldown,
        }
    }
}

const UPGRADE_SUCCESSES: usize = 3;

fn nanos(duration: Duration) -> i64 {
    i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)
}

fn decay(age: Duration, half_life: Duration) -> f64 {
    (-age.as_secs_f64() / half_life.as_secs_f64()).exp2()
}

#[derive(Debug, Serialize, Deserialize)]
struct Snapshot {
    #[serde(default = "zero_time", with = "time::serde::rfc3339")]
    exported_at: OffsetDateTime,
    #[serde(default)]
    entries: Vec<Row>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Row {
    key: String,
    kind: String,
    #[serde(default)]
    variant: String,
    #[serde(flatten)]
    entry: Entry,
}

#[derive(Debug)]
struct Inner {
    anchor: Clock,
    config: CarrierCacheConfig,
    entries: Mutex<Table>,
    episodes: AtomicU64,
    /// The recovery waits drawn.
    rounds: AtomicU64,
    /// The last [`CarrierCache::network_changed`], written under the entries lock.
    network: Mutex<Option<Instant>>,
    changed: tokio::sync::watch::Sender<u64>,
    /// One channel for each subscriber, with the backlog it chose.
    cooldown_events: Mutex<Vec<tokio::sync::broadcast::Sender<CooldownEvent>>>,
}

impl Inner {
    fn publish(&self, event: impl FnOnce() -> CooldownEvent) {
        let mut subscribers = self
            .cooldown_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        subscribers.retain(|sender| sender.receiver_count() != 0);
        if subscribers.is_empty() {
            return;
        }
        let event = event();
        for sender in subscribers.iter() {
            let _ = sender.send(event.clone());
        }
    }

    /// Bound eviction, run at the end of every locked operation.
    fn evict(&self, table: &mut Table, now: Instant) {
        let Some(max) = self.config.max_entries else {
            return;
        };
        while table.len() > max.get() {
            let Some(key) = table.coldest().cloned() else {
                break;
            };
            self.remove(table, &key, Removal::Evict, now);
        }
    }

    fn remove(&self, table: &mut Table, key: &Key, why: Removal, now: Instant) {
        let Some(entry) = table.remove(key, why) else {
            return;
        };
        if entry.has_snapshot_data() || entry.hard_retry.is_some() {
            self.changed.send_modify(|seq| *seq = seq.wrapping_add(1));
        }
        let retry_at = entry.retry_at(now);
        if why == Removal::Evict && (entry.cooling.level > 0 || retry_at.is_some()) {
            self.publish(|| CooldownEvent::Evicted {
                key: key.into(),
                evicted_at: now,
                level: entry.cooling.level.unsigned_abs(),
                retry_at,
            });
        }
    }
}

/// The locked entry table. Dropping it applies the resident bound, so every
/// operation evicts within the same critical section.
struct Entries<'a> {
    inner: &'a Inner,
    now: Instant,
    table: MutexGuard<'a, Table>,
}

impl Deref for Entries<'_> {
    type Target = Table;

    fn deref(&self) -> &Table {
        &self.table
    }
}

impl DerefMut for Entries<'_> {
    fn deref_mut(&mut self) -> &mut Table {
        &mut self.table
    }
}

impl Drop for Entries<'_> {
    fn drop(&mut self) {
        self.inner.evict(&mut self.table, self.now);
    }
}

/// A healthy member's hold on its key, released on drop.
pub(super) struct HealthPin {
    cache: CarrierCache,
    key: Key,
}

impl HealthPin {
    pub(super) fn new(cache: &CarrierCache, key: &Key) -> Self {
        cache.entries().add_healthy(key);
        Self {
            cache: cache.clone(),
            key: key.clone(),
        }
    }

    pub(super) fn holds(&self, cache: &CarrierCache, key: &Key) -> bool {
        self.cache.shares_history(cache) && &self.key == key
    }
}

impl Drop for HealthPin {
    fn drop(&mut self) {
        self.cache.entries().drop_healthy(&self.key);
    }
}

/// Shared carrier scores and cooldowns.
#[derive(Debug, Clone)]
pub struct CarrierCache(Arc<Inner>);

impl Default for CarrierCache {
    fn default() -> Self {
        Self::from_config(CarrierCacheConfig::default())
    }
}

impl CarrierCache {
    pub(super) fn performance_window(&self) -> Duration {
        self.0.config.performance_window
    }

    pub(super) fn shares_history(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Creates an empty cache with shared scoring and backoff settings.
    ///
    /// # Errors
    ///
    /// Returns an invalid configuration error for zero durations, invalid backoff bounds, or invalid scoring settings.
    pub fn new(config: CarrierCacheConfig) -> Result<Self, InvalidConfig> {
        config.backoff.validate()?;
        config.recovery_backoff.validate()?;
        for (field, duration) in [
            ("CarrierCacheConfig::half_life", config.half_life),
            ("CarrierCacheConfig::drop_window", config.drop_window),
            (
                "CarrierCacheConfig::performance_window",
                config.performance_window,
            ),
            ("CarrierCacheConfig::health_reset", config.health_reset),
            ("Backoff::max", config.backoff.wait_upper()),
        ] {
            if duration.is_zero() {
                return Err(InvalidConfig::new(field, "zero duration"));
            }
        }
        if config
            .kind_priors
            .values()
            .any(|&prior| !prior.is_finite() || prior <= 0.0)
        {
            return Err(InvalidConfig::new(
                "CarrierCacheConfig",
                "invalid weight or prior",
            ));
        }
        Ok(Self::from_config(config))
    }

    fn from_config(config: CarrierCacheConfig) -> Self {
        Self(Arc::new(Inner {
            anchor: Clock::now(&config),
            config,
            entries: Mutex::new(Table::default()),
            episodes: AtomicU64::new(0),
            rounds: AtomicU64::new(0),
            network: Mutex::new(None),
            changed: tokio::sync::watch::Sender::new(0),
            cooldown_events: Mutex::default(),
        }))
    }

    /// The last [`Self::network_changed`], if a wait drawn at `drawn` began before
    /// it: restoring that wait must not restore what the call ended.
    fn changed_since(&self, drawn: Option<Instant>) -> Option<Instant> {
        let changed = *self
            .0
            .network
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        changed.filter(|&at| drawn.is_none_or(|drawn| drawn <= at))
    }

    /// Notes which draw of the cache the entry's recovery wait is, and the
    /// time that an attempt on the key usually takes.
    fn drew(&self, entry: &mut Entry) {
        let round = self.0.rounds.fetch_add(1, Ordering::Relaxed) + 1;
        let usual = entry.usual();
        entry.recovery.drawn(round, usual);
    }

    /// The least time between two attempts of a key, from the first one's
    /// start at `began`.
    fn least_distance(&self, began: Instant) -> Option<Instant> {
        let backoff = self.0.config.recovery_backoff;
        began.checked_add(backoff.wait(backoff.min))
    }

    fn owner_clock(&self) -> Clock {
        self.clock_at(self.clock_domain().now())
    }

    fn clock_at(&self, mono: Instant) -> Clock {
        let anchor = self.0.anchor;
        let elapsed = time::Duration::try_from(mono.saturating_duration_since(anchor.mono))
            .unwrap_or(time::Duration::MAX);
        Clock {
            mono,
            wall: anchor.wall.saturating_add(elapsed),
        }
    }

    fn entries(&self) -> Entries<'_> {
        self.entries_at(self.clock_domain().now())
    }

    fn entries_at(&self, now: Instant) -> Entries<'_> {
        Entries {
            now,
            inner: &self.0,
            table: self
                .0
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        }
    }

    /// Checks the pin invariant and returns the pinned keys.
    #[cfg(all(test, feature = "tokio"))]
    pub(in crate::driver) fn checked_pins(&self) -> Vec<Key> {
        let table = self.entries();
        table.check_invariant();
        table.pinned_keys()
    }

    /// Resident bound counters.
    #[must_use]
    pub fn stats(&self) -> CarrierCacheStats {
        let table = self.entries();
        CarrierCacheStats {
            entries: table.len(),
            pinned: table.len() - table.evictable(),
            evictions: table.evictions,
            import_truncated: table.import_truncated,
        }
    }

    pub(super) fn health_deadline(
        &self,
        key: &Key,
        since: Instant,
        now: Instant,
    ) -> Option<(Instant, Duration)> {
        let hold = self.0.config.health_reset;
        let entries = self.entries_at(now);
        let entry = entries.get(key)?;
        if entry.cooling.level == 0 {
            return None;
        }
        let age = entry
            .fault_age(now)?
            .min(now.saturating_duration_since(since));
        Some((now.checked_add(hold.saturating_sub(age))?, hold))
    }

    /// Clock domain of observations entering this cache.
    #[must_use]
    pub fn clock_domain(&self) -> &crate::ClockDomain {
        &self.0.config.clock_domain
    }

    pub(super) fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.0.changed.subscribe()
    }

    /// A drop of `key` is charged later ([`Self::fault_charged`]).
    #[cfg(feature = "tokio")]
    pub(super) fn await_fault(&self, key: &Key) {
        self.entries().await_fault(key);
    }

    #[cfg(feature = "tokio")]
    pub(super) fn fault_charged(&self, key: &Key) {
        self.entries().fault_charged(key);
        self.notify();
    }

    fn notify(&self) {
        self.0.changed.send_modify(|seq| *seq = seq.wrapping_add(1));
    }

    pub(crate) fn drop_window(&self) -> Duration {
        self.0.config.drop_window
    }

    /// Subscribes to future cooldown commits, in commit order. At least
    /// `backlog` of them wait for the receiver
    /// ([`DEFAULT_COOLDOWN_BACKLOG`] is a usual choice); one that falls
    /// further behind loses the oldest and receives a lag error.
    #[must_use]
    pub fn subscribe_cooldown(
        &self,
        backlog: NonZeroUsize,
    ) -> tokio::sync::broadcast::Receiver<CooldownEvent> {
        let (sender, receiver) = tokio::sync::broadcast::channel(backlog.get());
        self.0
            .cooldown_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(sender);
        receiver
    }

    /// Returns a point-in-time view of retry counters and the local wait.
    #[must_use]
    pub fn retry_metrics(&self, key: &str, kind: CarrierKind, variant: &str) -> RetryMetrics {
        let now = self.clock_domain().now();
        let key = (key.to_owned(), kind, variant.to_owned());
        let mut entries = self.entries_at(now);
        let Some(entry) = entries.get_mut(&key) else {
            return RetryMetrics::default();
        };
        self.reset_if_due(&key, entry, now);
        let mut metrics = entry.metrics.clone();
        metrics.recovery_nominal = entry.recovery.nominal;
        metrics.recovery_sampled = entry.recovery.sampled;
        metrics.recovery_retry_at = entry.recovery.retry_at;
        if entry.cooling.committed() {
            metrics.elapsed = entry.cooling.point.known_age(now);
        }
        metrics.remaining = entry
            .cooling
            .active(now)
            .map_or(Duration::ZERO, |at| at - now);
        metrics.in_flight = !entry.pins.attempts().is_empty();
        metrics
    }

    /// Seeds an existing recovery cadence at the current fixture cut.
    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(crate) fn fixture_advance_recovery(&self, key: &str, kind: CarrierKind) {
        let now = self.clock_domain().now();
        let mut entries = self.entries_at(now);
        let entry = entries.use_entry(&(key.into(), kind, String::new()));
        entry
            .recovery
            .advance((now, now), self.0.config.recovery_backoff, 0.5);
        self.drew(entry);
        drop(entries);
        self.notify();
    }

    /// The waits a key's recovery sequence drew since its last reset.
    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(crate) fn fixture_recovery_advances(&self, key: &str, kind: CarrierKind) -> u64 {
        self.entries()
            .get(&(key.to_owned(), kind, String::new()))
            .map_or(0, |entry| entry.recovery.advances)
    }

    /// Recovery demands currently pinning one key (feature `test-hooks`).
    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(crate) fn fixture_recovery_demands(
        &self,
        key: &str,
        kind: CarrierKind,
        variant: &str,
    ) -> usize {
        self.entries()
            .get(&(key.to_owned(), kind, variant.to_owned()))
            .map_or(0, |entry| entry.pins.demand())
    }

    /// Reports a blocked start of `candidate` in `opportunity`: counted once
    /// per (key, demand identity, opportunity, slot).
    pub(super) fn suppress_start<D: Driver>(
        &self,
        key: &str,
        candidate: &Candidate<D>,
        opportunity: &super::controller::domain::StartOpportunity,
        start: StartKind,
        reason: crate::control::ControllerBlock,
    ) {
        let now = self.clock_domain().now();
        self.entries_at(now)
            .use_entry(&candidate_key(key, candidate))
            .suppress_start(Some(opportunity), start, now, reason);
    }

    /// Returns the current score and backing evidence.
    #[must_use]
    pub fn score(&self, key: &str, kind: CarrierKind, variant: &str) -> CarrierScore {
        self.query_at(
            key,
            kind,
            variant,
            self.clock_domain().now(),
            Scoring::score,
        )
    }

    pub(super) fn rank_at(
        &self,
        key: &str,
        kind: CarrierKind,
        variant: &str,
        now: Instant,
    ) -> CarrierRank {
        self.query_at(key, kind, variant, now, Scoring::rank)
    }

    fn query_at<T>(
        &self,
        key: &str,
        kind: CarrierKind,
        variant: &str,
        now: Instant,
        query: impl FnOnce(&Scoring, &CarrierCacheConfig, Instant, f64) -> T,
    ) -> T {
        let config = &self.0.config;
        let prior = config.kind_priors.get(&kind).copied().unwrap_or(1.0);
        let key = (key.to_owned(), kind, variant.to_owned());
        let scoring = {
            let mut entries = self.entries_at(now);
            match entries.touch(&key) {
                Some(entry) => {
                    self.reset_if_due(&key, entry, now);
                    entry.scoring(config, now)
                }
                None => Entry::default().scoring(config, now),
            }
        };
        query(&scoring, config, now, prior)
    }

    /// Registers a host source scoped to the given cache key, carrier kind and variant.
    #[must_use]
    pub fn register_report_source(
        &self,
        key: impl Into<String>,
        kind: CarrierKind,
        variant: impl Into<String>,
    ) -> CarrierReportSource {
        CarrierReportSource(Arc::new(ReportSource {
            cache: Arc::downgrade(&self.0),
            key: (key.into(), kind, variant.into()),
            replay: Mutex::default(),
        }))
    }

    /// Applies a typed host observation once in its source's sequence space.
    ///
    /// Returns whether the observation was new.
    ///
    /// # Errors
    ///
    /// Rejects foreign sources, invalid samples and sequences outside the replay window.
    pub fn report_from(
        &self,
        source: &CarrierReportSource,
        sequence: u64,
        outcome: CacheOutcome,
        mut observation: CarrierObservation,
    ) -> Result<bool, CarrierCacheError> {
        let source = &source.0;
        if !std::ptr::eq(source.cache.as_ptr(), Arc::as_ptr(&self.0)) {
            return Err(CarrierCacheError::UnknownSource);
        }
        let now = Clock::now(&self.0.config);
        if observation.at.is_some_and(|at| at > now.mono) {
            return Err(CarrierCacheError::Value);
        }
        let mut replay = source.replay.lock().unwrap_or_else(PoisonError::into_inner);
        if !replay.claim(sequence)? {
            return Ok(false);
        }
        observation.source = CarrierMeasurementSource::HostReport;
        self.update(
            &source.key,
            outcome,
            observation,
            Write {
                clock: Some(now),
                ..Write::new(true)
            },
        )?;
        Ok(true)
    }

    /// Records one completed attempt or later observation.
    ///
    /// # Errors
    ///
    /// Returns [`CarrierCacheError::Value`] when the sample is from the future.
    pub(super) fn report(
        &self,
        key: &str,
        kind: CarrierKind,
        variant: &str,
        outcome: CacheOutcome,
        observation: CarrierObservation,
    ) -> Result<(), CarrierCacheError> {
        self.update(
            &(key.to_owned(), kind, variant.to_owned()),
            outcome,
            observation,
            Write::new(true),
        )
    }

    /// Records a member observation into a session's outage journal.
    pub(super) fn report_journaled(
        &self,
        key: &Key,
        outcome: CacheOutcome,
        observation: CarrierObservation,
        journal: Option<&mut OutageJournal>,
    ) {
        let _ = self.update(
            key,
            outcome,
            observation,
            Write {
                journal,
                ..Write::new(true)
            },
        );
    }

    #[cfg(test)]
    pub(super) fn record<D: Driver>(
        &self,
        key: &str,
        candidate: &Candidate<D>,
        outcome: CacheOutcome,
        start_cooling: bool,
    ) {
        let _ = self.update(
            &candidate_key(key, candidate),
            outcome,
            CarrierObservation::default(),
            Write::new(start_cooling),
        );
    }

    fn cool_journaled(
        &self,
        key: &Key,
        entry: &mut Entry,
        reason: CooldownReason,
        now: Clock,
        journal: Option<&mut OutageJournal>,
    ) {
        match journal {
            Some(journal) => {
                self.reset_if_due(key, entry, now.mono);
                if !journal.defers(key, entry.id, reason) {
                    journal.before_cool(key, entry);
                    self.cool(key, entry, reason, now);
                    journal.after_cool(key, entry, reason);
                }
            }
            None => self.cool(key, entry, reason, now),
        }
    }

    /// An attempt on the key failed.
    fn attempt_failed(
        &self,
        key: &Key,
        entry: &mut Entry,
        reason: CooldownReason,
        now: Clock,
        (attempt, journal): (Option<&AttemptTicket>, Option<&mut OutageJournal>),
    ) {
        entry.pause_after(attempt, &self.0.config, now.mono);
        if reason == CooldownReason::Rejected || !entry.failed_within_cooldown(attempt, now.mono) {
            self.cool_journaled(key, entry, reason, now, journal);
        }
    }

    fn cool(&self, key: &Key, entry: &mut Entry, reason: CooldownReason, now: Clock) {
        self.reset_if_due(key, entry, now.mono);
        let at = now.mono;
        let config = &self.0.config;
        let sampled_wait = entry.cooling.escalate(
            config.backoff,
            at,
            Point::new(now, at),
            reason,
            config.short_drops,
            |point| point.age(at),
        );
        // All episode commits hold the entries lock.
        let episode = self
            .0
            .episodes
            .load(Ordering::Relaxed)
            .checked_add(1)
            .expect("carrier cache episode IDs exhausted");
        self.0.episodes.store(episode, Ordering::Relaxed);
        entry.cooling.local = Some(LocalCooldown {
            episode,
            reason,
            at,
            sampled_wait,
        });
        entry.last_fault = Some(at);
        entry.metrics.faults = entry.metrics.faults.saturating_add(1);
        self.0.publish(|| CooldownEvent::Started {
            key: key.into(),
            episode,
            level: entry.cooling.level.unsigned_abs(),
            reason,
            started_at: at,
            nominal_wait: entry.cooling.nominal(),
            sampled_wait,
            retry_at: entry.cooling.until.unwrap_or(at),
        });
    }

    fn update(
        &self,
        key: &Key,
        outcome: CacheOutcome,
        observation: CarrierObservation,
        write: Write<'_>,
    ) -> Result<(), CarrierCacheError> {
        let Write {
            clock,
            start_cooling,
            mut journal,
            attempt,
        } = write;
        let config = &self.0.config;
        let now = clock.unwrap_or_else(|| self.owner_clock());
        let mut entries = self.entries_at(now.mono);
        let at = observation.at.unwrap_or(now.mono);
        if at > now.mono {
            return Err(CarrierCacheError::Value);
        }
        let start_cooling = start_cooling
            && observation
                .physical_failure
                .as_ref()
                .is_none_or(|event| entries.first_failure(key, &event.report));
        let entry = entries.use_entry(key);
        if let Some(retry) = observation
            .physical_failure
            .and_then(|event| event.retry_at)
        {
            entry.defer_until(retry);
        }
        let age = now.mono - at;
        let weight = decay(age, config.half_life);
        if let Some(journal) = journal.as_deref_mut()
            && matches!(
                outcome,
                CacheOutcome::Failed
                    | CacheOutcome::Rejected
                    | CacheOutcome::ShortDrop
                    | CacheOutcome::LateDrop
            )
        {
            journal.history(key, entry.id, outcome, weight, now.mono, config.half_life);
        }
        let h = &mut entry.history;
        if !matches!(outcome, CacheOutcome::Performance | CacheOutcome::Recovered) {
            h.decay(decay(h.point.age(now.mono), config.half_life));
            h.point = Point::new(now, now.mono);
        }
        match outcome {
            CacheOutcome::Usable => {
                h.attempts = h.attempts.saturating_add(1);
                h.success += weight;
                entry.record_success(now.mono, age, config.half_life);
                entry.pause = None;
                if let Some(attempt) = attempt {
                    attempt.succeeded();
                }
            }
            CacheOutcome::Failed | CacheOutcome::Rejected => {
                h.attempts = h.attempts.saturating_add(1);
                h.failure += weight;
                if start_cooling {
                    let reason = if outcome == CacheOutcome::Rejected {
                        CooldownReason::Rejected
                    } else {
                        CooldownReason::Attempt
                    };
                    self.attempt_failed(key, entry, reason, now, (attempt, journal.as_deref_mut()));
                }
            }
            CacheOutcome::Survived => {
                h.survived += weight;
                entry.drops = None;
                // A takeover preserves the original window even across caches.
                let window = if observation.duration.is_zero()
                    || observation.source == CarrierMeasurementSource::HostReport
                {
                    config.drop_window
                } else {
                    observation.duration
                };
                if entry
                    .fault_age(now.mono)
                    .is_some_and(|fault| fault >= age.saturating_add(window))
                {
                    self.reset_cooling(key, entry, now);
                }
            }
            CacheOutcome::ShortDrop | CacheOutcome::LateDrop => {
                if outcome == CacheOutcome::ShortDrop {
                    h.short_drop += weight;
                } else {
                    h.late_drop += weight;
                }
                if start_cooling {
                    entry.pause_opens(config, now.mono);
                    let reason = if outcome == CacheOutcome::ShortDrop {
                        CooldownReason::ShortDrop
                    } else {
                        CooldownReason::LateDrop
                    };
                    self.cool_journaled(key, entry, reason, now, journal);
                    // A confirmed pipe of this process, not a host's report.
                    if outcome == CacheOutcome::ShortDrop
                        && observation.source == CarrierMeasurementSource::Protocol
                        && entry.pace_drop(config, now.mono, observation.duration)
                    {
                        self.drew(entry);
                    }
                }
            }
            CacheOutcome::Lifetime => {
                let lambda = std::f64::consts::LN_2 / config.half_life.as_secs_f64();
                let seconds = observation.duration.as_secs_f64();
                h.late_seconds += weight * -(-lambda * seconds).exp_m1() / lambda;
            }
            CacheOutcome::Performance => {
                let point = Point::new(now, at);
                if let Some(rtt) = observation.rtt {
                    entry.rtt.update(
                        &point,
                        rtt.as_secs_f64(),
                        observation.valid_for,
                        observation.source,
                    );
                }
                if observation.rate > 0 {
                    entry.rate.update(
                        &point,
                        crate::util::f64_of(observation.rate),
                        observation.valid_for,
                        observation.source,
                    );
                }
            }
            CacheOutcome::Recovered => {
                if observation.duration >= config.health_reset
                    && entry
                        .fault_age(now.mono)
                        .is_some_and(|fault| fault >= age.saturating_add(observation.duration))
                {
                    self.reset_cooling(key, entry, now);
                }
            }
        }
        drop(entries);
        self.notify();
        Ok(())
    }

    pub(super) fn candidate_admission<D: Driver>(
        &self,
        key: &str,
        candidate: &Candidate<D>,
        start: StartKind,
        host: HostGates,
    ) -> Result<bool, RetryAdmission> {
        let now = self.clock_domain().now();
        let entries = self.entries_at(now);
        entries.get(&candidate_key(key, candidate)).map_or_else(
            || host.check().map(|()| false),
            |entry| Self::admission(entry, now, start, host),
        )
    }

    /// The times of a key for an open that began at `asked`, as of `now`.
    /// The pause counts from the failure, so an open later than that dials
    /// at once, but for the stagger: hosts that open at the same moments,
    /// each on a timer that began when they lost the peer, would otherwise
    /// dial at the same moments for ever. Once the cooldown has ended and the
    /// failure is older than the longest recovery wait there is none. Either
    /// part is at most `most`, which leaves the open time to dial.
    pub(super) fn open_times<D: Driver>(
        &self,
        key: &str,
        candidate: &Candidate<D>,
        (asked, most, now): (Instant, Duration, Instant),
    ) -> OpenTimes {
        let entries = self.entries_at(now);
        let Some(entry) = entries.get(&candidate_key(key, candidate)) else {
            return OpenTimes::default();
        };
        let recent = self.0.config.recovery_backoff.max;
        let until = entry.cooling.active(now);
        let change = StartKind::Open.time_gate(entry);
        let ready = entry.pause.map(|pause| {
            let ready = pause.from + pause.wait.min(most);
            let late = entry
                .cooling
                .until
                .max(pause.from.checked_add(recent))
                .is_some_and(|end| asked >= end);
            if late {
                ready
            } else {
                ready.max(asked + pause.stagger.min(most))
            }
        });
        let age = entry.fault_age(now).unwrap_or_default();
        OpenTimes {
            ready: ready.max(change),
            until,
            held: until
                .map(|end| end.min(now + recent.saturating_sub(age)))
                .filter(|&end| end > now),
            refused: entry
                .cooling
                .local
                .is_some_and(|local| local.reason == CooldownReason::Rejected),
        }
    }

    /// Whether the key is ordinarily cooling now, for ranking.
    pub(super) fn cooling<D: Driver>(&self, key: &str, candidate: &Candidate<D>) -> bool {
        let now = self.clock_domain().now();
        self.entries_at(now)
            .get(&candidate_key(key, candidate))
            .is_some_and(|entry| entry.cooling.active(now).is_some())
    }

    /// Whether the recovery of another session waits for the key too, for a
    /// session whose recovery does.
    pub(super) fn contended<D: Driver>(&self, key: &str, candidate: &Candidate<D>) -> bool {
        let entries = self.entries();
        let entry = entries.get(&candidate_key(key, candidate));
        entry.is_some_and(|entry| entry.pins.demand() > 1)
    }

    /// The end of the wait that holds a recovery start at `now`.
    pub(super) fn recovery_due<D: Driver>(
        &self,
        key: &str,
        candidate: &Candidate<D>,
        now: Instant,
        start: StartKind,
    ) -> Option<Instant> {
        self.entries()
            .get(&candidate_key(key, candidate))
            .filter(|_| matches!(start, StartKind::Recovery { .. }))
            .and_then(|entry| start.time_gate(entry))
            .filter(|&due| now < due)
    }

    /// The later of the candidate's most recent committed local fault and
    /// its ordinary retry time. The fault time survives a health reset.
    pub(super) fn fault_since<D: Driver>(
        &self,
        key: &str,
        candidate: &Candidate<D>,
    ) -> Option<Instant> {
        let entries = self.entries();
        let entry = entries.get(&candidate_key(key, candidate))?;
        let fault = entry.last_fault?;
        Some(entry.cooling.until.map_or(fault, |end| fault.max(end)))
    }

    /// The latest of the key's own gates on `start` that still hold it.
    pub(super) fn next_candidate_retry<D: Driver>(
        &self,
        key: &str,
        candidate: &Candidate<D>,
        start: StartKind,
        now: Instant,
    ) -> Option<Instant> {
        let entries = self.entries_at(now);
        let entry = entries.get(&candidate_key(key, candidate))?;
        match start {
            StartKind::Ordinary => entry.retry_at(now).max(start.time_gate(entry)),
            StartKind::Open | StartKind::Recovery { .. } => {
                start.time_gate(entry).max(entry.hard_retry)
            }
        }
        .filter(|&due| due > now)
    }

    fn reset_if_due(&self, key: &Key, entry: &mut Entry, now: Instant) {
        if entry.cooling.expired(now, self.0.config.health_reset) {
            // An idle expiry supplies no newer evidence for snapshot merging.
            let point = entry.cooling.point.clone();
            self.reset_cooling(key, entry, self.clock_at(now));
            entry.cooling.point = point;
            self.notify();
        }
    }

    fn reset_cooling(&self, key: &Key, entry: &mut Entry, now: Clock) -> bool {
        if !entry.cooling.committed() {
            return false;
        }
        let previous = std::mem::take(&mut entry.cooling);
        entry.cooling.point = Point::new(now, now.mono);
        entry.cooling.short = previous.short;
        entry.cooling.until = previous.until.filter(|&end| end <= now.mono);
        self.0.publish(|| CooldownEvent::Reset {
            key: key.into(),
            episode: previous.local.map(|local| local.episode),
            reset_at: now.mono,
        });
        true
    }

    fn clear_cooldown(&self, key: &Key, entry: &mut Entry, now: Clock) -> bool {
        let mut cleared = self.reset_cooling(key, entry, now);
        if !entry.cooling.short.is_empty() {
            entry.cooling.short.clear();
            entry.cooling.point = Point::new(now, now.mono);
            cleared = true;
        }
        if entry.recovery != RecoveryCadence::default() {
            entry.recovery = RecoveryCadence::default();
            cleared = true;
        }
        entry.pause = None;
        entry.drops.take().is_some() || cleared
    }

    /// Clears one key's ordinary cooldown (level, backoff, retry time and
    /// short-drop marks) and recovery cadence at once.
    /// Scoring history, peer retry deadlines and an in-flight attempt are
    /// kept. After a network change [`CarrierCache::network_changed`] is enough.
    /// Returns whether any state was cleared.
    #[must_use = "reports whether any state was cleared"]
    pub fn reset_cooldown(&self, key: &str, kind: CarrierKind, variant: &str) -> bool {
        let now = self.owner_clock();
        let mut entries = self.entries_at(now.mono);
        let key = (key.to_owned(), kind, variant.to_owned());
        let cleared = entries
            .get_mut(&key)
            .is_some_and(|entry| self.clear_cooldown(&key, entry, now));
        drop(entries);
        if cleared {
            self.notify();
        }
        cleared
    }

    /// Applies [`Self::reset_cooldown`] to every key and returns how many had
    /// state to clear.
    #[must_use = "reports how many keys were cleared"]
    pub fn reset_cooldowns(&self) -> usize {
        let now = self.owner_clock();
        let mut entries = self.entries_at(now.mono);
        let mut cleared = 0;
        for (key, entry) in entries.iter_mut() {
            cleared += usize::from(self.clear_cooldown(key, entry, now));
        }
        drop(entries);
        if cleared != 0 {
            self.notify();
        }
        cleared
    }

    /// Lets every candidate be tried once at once. Call it whenever the
    /// network changed or the system woke from sleep. An attempt in progress
    /// says nothing about the new network: it ends and its candidate is
    /// tried again. One that an earlier call let start goes on, and another
    /// starts beside it once [`CarrierCacheConfig::recovery_backoff`]'s least
    /// wait has passed, so that frequent calls neither keep an attempt from
    /// its end nor dial without pause. A candidate whose attempt fails then
    /// waits as long as it would have without the call: the attempt does not
    /// lengthen the wait it came before. A time the peer asked to wait until
    /// still holds.
    pub fn network_changed(&self) {
        let now = self.clock_domain().now();
        let mut entries = self.entries_at(now);
        *self
            .0
            .network
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(now);
        let mut ended = Vec::new();
        for (_, entry) in entries.iter_mut() {
            entry.cooling.end_early(now);
            entry.recovery.end_early(now);
            entry.pause = None;
            if let Some(run) = &mut entry.drops {
                run.until = run.until.min(now);
            }
            entry.change.due = true;
            let attempts = entry.pins.attempts().iter();
            ended.extend(attempts.filter(|attempt| attempt.outdate()).cloned());
        }
        for attempt in ended {
            attempt.stop(&mut entries);
        }
        drop(entries);
        self.notify();
    }

    /// Reads retry admission for a candidate's cache key.
    ///
    /// Admission is checked again when a dial reserves its token. Session and
    /// host admission constraints are evaluated by the caller of the cache.
    ///
    /// # Errors
    ///
    /// Returns the current cache-level reason if an attempt is suppressed.
    pub fn retry_admission(
        &self,
        key: &str,
        kind: CarrierKind,
        variant: &str,
    ) -> Result<(), RetryAdmission> {
        let now = self.clock_domain().now();
        self.entries_at(now)
            .get(&(key.to_owned(), kind, variant.to_owned()))
            .map_or(Ok(()), |entry| {
                Self::admission(entry, now, StartKind::Ordinary, HostGates::default()).map(|_| ())
            })
    }

    /// The key's hard gates in their fixed order: the recovery time gate,
    /// ordinary cooldown where it gates and the host's direction
    /// degradation, the peer retry, the Join refusal backoff, the host's
    /// `DialAfter`, then the
    /// in-flight token. The first that fails is the reason. Returns whether
    /// the key is ordinarily cooling.
    fn admission(
        entry: &Entry,
        now: Instant,
        start: StartKind,
        host: HostGates,
    ) -> Result<bool, RetryAdmission> {
        let cooling = Self::key_gates(entry, now, start, host)?;
        entry.busy(start, None)?;
        Ok(cooling)
    }

    /// The timed gates of [`Self::admission`], without the in-flight token.
    fn key_gates(
        entry: &Entry,
        now: Instant,
        start: StartKind,
        host: HostGates,
    ) -> Result<bool, RetryAdmission> {
        if start.time_gate(entry).is_some_and(|due| now < due) {
            return Err(if matches!(start, StartKind::Recovery { .. }) {
                RetryAdmission::RecoveryWait
            } else {
                RetryAdmission::Cooling
            });
        }
        let cooling = entry.cooling.active(now).is_some();
        let held = cooling && start == StartKind::Ordinary;
        let refused = entry
            .cooling
            .local
            .is_some_and(|local| local.reason == CooldownReason::Rejected);
        if held && !refused || host.degraded.is_some() {
            return Err(RetryAdmission::Cooling);
        }
        if entry.hard_retry.is_some_and(|retry_at| retry_at > now) {
            return Err(RetryAdmission::PeerRetry);
        }
        if held {
            return Err(RetryAdmission::RefusalBackoff);
        }
        host.check()?;
        Ok(cooling)
    }

    pub(super) fn recovery_demand(&self, key: &Key, add: bool) {
        let mut entries = self.entries();
        if add {
            entries.add_demand(key);
        } else {
            entries.touch(key);
            if entries.drop_demand(key)
                && let Some(entry) = entries.get_mut(key)
                && entry.recovery != RecoveryCadence::default()
            {
                entry.recovery = RecoveryCadence::default();
                self.notify();
            }
        }
    }

    /// Ends the opportunity of `starts` on `key`, whose recovery demand was
    /// withdrawn: a later one is new.
    pub(super) fn end_opportunity(
        &self,
        key: &Key,
        starts: &super::controller::domain::StartOpportunities,
    ) {
        let identity = starts.identity();
        if let Some(entry) = self.entries().get_mut(key) {
            entry.end_opportunity(&identity);
        }
    }

    pub(super) fn begin<D: Driver>(
        &self,
        key: &str,
        candidate: &Candidate<D>,
        start: StartKind,
        dial: Option<super::controller::DialGate>,
    ) -> Result<AttemptPermit, RetryAdmission> {
        let key = candidate_key(key, candidate);
        let now = self.clock_domain().now();
        let mut entries = self.entries_at(now);
        let entry = entries.use_entry(&key);
        Self::admission(entry, now, start, HostGates::of(dial.as_ref(), start, now))?;
        // A key has at most two attempts: the one that waits the longest,
        // which a slow peer may still answer, and a fresh one. A third takes
        // the place of the second, or of the first if only that one is
        // overdue, so that one of them always has the time it needs.
        let replaced = match entry.pins.attempts() {
            [first, second] => {
                let first_goes = !second.progress().overdue && first.progress().overdue;
                Some(if first_goes { first } else { second }.clone())
            }
            _ => None,
        };
        if let Some(replaced) = replaced {
            replaced.stop(&mut entries);
        }
        let layout = candidate.layout.len();
        let ticket = Arc::new(AttemptTicket::new(key.clone(), start, layout, now));
        entries.begin_attempt(&key, ticket.clone());
        drop(entries);
        self.notify();
        Ok(AttemptPermit::new(self, ticket, dial))
    }

    /// Exports the carrier cache snapshot. Redirect hints are process-local.
    ///
    /// # Errors
    ///
    /// Returns an encoding error if the snapshot cannot be represented in JSON.
    pub fn export(&self) -> Result<Vec<u8>, CarrierCacheError> {
        let now = Clock::now(&self.0.config);
        let mut entries: Vec<_> = self
            .entries_at(now.mono)
            .iter_mut()
            .map(|(key, entry)| {
                self.reset_if_due(key, entry, now.mono);
                (key, entry)
            })
            .filter(|(_, entry)| entry.has_snapshot_data())
            .map(|((key, kind, variant), entry)| Row {
                key: key.clone(),
                kind: kind.name().into(),
                variant: variant.clone(),
                entry: entry.clone().export(now.mono, self.0.config.half_life),
            })
            .collect();
        entries.sort_unstable_by(|a, b| {
            (&a.key, &a.kind, &a.variant).cmp(&(&b.key, &b.kind, &b.variant))
        });
        serde_json::to_vec(&Snapshot {
            exported_at: now.wall,
            entries,
        })
        .map_err(|_| CarrierCacheError::Format)
    }

    /// Atomically validates and merges a carrier cache snapshot. Replay of an equal
    /// timestamp preserves the local observation and cooling deadline.
    ///
    /// Merging into a resident entry keeps its recency. New rows join the
    /// least recently used end ordered by their newest evidence, so an import
    /// never evicts a resident entry; rows beyond the resident bound are
    /// skipped and counted in [`CarrierCacheStats::import_truncated`].
    ///
    /// # Errors
    ///
    /// Returns an error for malformed format, an invalid value, or a document
    /// beyond the byte or row bound. All entries are validated before any
    /// are merged.
    pub fn import(&self, bytes: &[u8]) -> Result<(), CarrierCacheError> {
        let config = &self.0.config;
        if config
            .import_byte_limit
            .is_some_and(|limit| bytes.len() > limit)
        {
            return Err(CarrierCacheError::Limit);
        }
        let snapshot: Snapshot =
            serde_json::from_slice(bytes).map_err(|_| CarrierCacheError::Format)?;
        if config
            .import_limit
            .is_some_and(|limit| snapshot.entries.len() > limit)
        {
            return Err(CarrierCacheError::Limit);
        }
        if snapshot.exported_at == zero_time() {
            return Err(CarrierCacheError::Value);
        }
        let mut keys = HashSet::new();
        let mut validated = Vec::with_capacity(snapshot.entries.len());
        for row in snapshot.entries {
            let kind = CarrierKind::from_name(&row.kind).ok_or(CarrierCacheError::Value)?;
            let key = (row.key, kind, row.variant);
            let mut entry = row.entry;
            if !entry.validate() || !keys.insert(key.clone()) {
                return Err(CarrierCacheError::Value);
            }
            validated.push((key, entry));
        }
        let now = Clock::now(config);
        let elapsed = now.age(snapshot.exported_at);
        let mut entries = self.entries_at(now.mono);
        let mut fresh = Vec::new();
        let mut changed = false;
        for (key, entry) in validated {
            match entries.get_mut(&key) {
                Some(local) => {
                    changed |= local.merge(entry, now, elapsed, config);
                    self.reset_if_due(&key, local, now.mono);
                }
                None => fresh.push((key, entry)),
            }
        }
        fresh.sort_by(|(a_key, a), (b_key, b)| {
            a.newest()
                .cmp(&b.newest())
                .then_with(|| export_order(a_key).cmp(&export_order(b_key)))
        });
        let room = config
            .max_entries
            .map_or(usize::MAX, |max| max.get().saturating_sub(entries.len()));
        let skip = fresh.len().saturating_sub(room);
        entries.import_truncated = entries
            .import_truncated
            .saturating_add(u64::try_from(skip).unwrap_or(u64::MAX));
        // Insert from the newest down, each at the cold end.
        for (key, row) in fresh.into_iter().skip(skip).rev() {
            let mut entry = Entry::default();
            changed = true;
            entry.merge(row, now, elapsed, config);
            self.reset_if_due(&key, &mut entry, now.mono);
            entries.insert_cold(key, entry);
        }
        drop(entries);
        if changed {
            self.notify();
        }
        Ok(())
    }
}

/// Export key order: UTF-8 bytes of key, kind name and variant.
fn export_order((key, kind, variant): &Key) -> (&str, &str, &str) {
    (key, kind.name(), variant)
}

pub(super) fn candidate_key<D: Driver>(key: &str, candidate: &Candidate<D>) -> Key {
    (
        key.to_owned(),
        candidate.kind(),
        candidate.variant().map_or("", |v| v.as_ref()).to_owned(),
    )
}

/// A carrier opener's authenticated refusal with a retry deadline for its candidate.
/// Convert to `std::io::Error` and return it from the opener.
#[derive(Debug, Clone, Copy)]
pub struct CarrierRetryAfter {
    delay: Duration,
}

impl CarrierRetryAfter {
    /// Creates a refusal with a delay measured from the observed completion.
    #[must_use]
    pub const fn new(delay: Duration) -> Self {
        Self { delay }
    }

    pub(crate) fn find(mut source: &(dyn std::error::Error + 'static)) -> Option<Duration> {
        loop {
            if let Some(retry) = source.downcast_ref::<Self>() {
                return Some(retry.delay);
            }
            source = if let Some(io) = source.downcast_ref::<std::io::Error>()
                && let Some(inner) = io.get_ref()
            {
                inner
            } else {
                source.source()?
            };
        }
    }
}

impl fmt::Display for CarrierRetryAfter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the carrier requires a later retry")
    }
}

impl std::error::Error for CarrierRetryAfter {}

impl From<CarrierRetryAfter> for std::io::Error {
    fn from(error: CarrierRetryAfter) -> Self {
        Self::new(std::io::ErrorKind::ConnectionRefused, error)
    }
}

/// The gates on one start outside the key, as of one instant: the end of
/// a direction degradation that holds an ordinary start and the session's
/// Join refusal backoff (both gate 4), and the `DialAfter` time that holds
/// it now (gate 5).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct HostGates {
    pub(super) degraded: Option<Instant>,
    pub(super) refusal: Option<Instant>,
    pub(super) dial_after: Option<Instant>,
}

impl HostGates {
    pub(super) fn of(
        dial: Option<&super::controller::DialGate>,
        start: StartKind,
        now: Instant,
    ) -> Self {
        dial.map_or_else(Self::default, |gate| Self {
            degraded: gate.degraded(start, now),
            refusal: None,
            dial_after: gate.blocked(now),
        })
    }

    /// The gates without a cache entry: degradation, refusal backoff, then
    /// `DialAfter`.
    fn check(self) -> Result<(), RetryAdmission> {
        if self.degraded.is_some() {
            return Err(RetryAdmission::Cooling);
        }
        if self.refusal.is_some() {
            return Err(RetryAdmission::RefusalBackoff);
        }
        if self.dial_after.is_some() {
            return Err(RetryAdmission::DialAfter);
        }
        Ok(())
    }
}

mod attempt;
mod outage;
mod table;
use attempt::AttemptTicket;
pub(super) use attempt::{AttemptPermit, AttemptStart};
pub(super) use outage::{OutageJournal, OutageLog};
use table::{Pins, Removal, Table};

#[cfg(test)]
mod eviction;
#[cfg(test)]
mod vectors;

#[cfg(test)]
mod quantize_tests {
    use super::*;

    fn score(map: Option<fn(Duration) -> Duration>, rtt: Duration) -> CarrierScore {
        let mut config = CarrierCacheConfig::default();
        if let Some(map) = map {
            config = config.with_rtt_quantizer(map);
        }
        let cache = CarrierCache::new(config).unwrap();
        let source = cache.register_report_source("key", CarrierKind::Streaming, "");
        let observation = CarrierObservation {
            rtt: Some(rtt),
            valid_for: Duration::from_secs(60),
            ..CarrierObservation::default()
        };
        assert!(
            cache
                .report_from(&source, 1, CacheOutcome::Performance, observation)
                .unwrap()
        );
        cache.score("key", CarrierKind::Streaming, "")
    }

    #[test]
    fn zero_rtt_is_cache_evidence() {
        let score = score(None, Duration::ZERO);
        assert!(
            score
                .rtt
                .is_some_and(|sample| sample.value.abs() < f64::EPSILON)
        );
        assert!(score.score.is_finite());
    }

    fn bucket(rtt: Duration) -> Duration {
        Duration::from_millis(u64::try_from((rtt.as_millis() + 5) / 10 * 10).unwrap())
    }

    /// The score sees the bucketed RTT; the evidence stays as measured, and
    /// a mapping to zero keeps the measure.
    #[test]
    fn the_score_quantizes_rtt_and_the_evidence_does_not() {
        let (a, b) = (Duration::from_millis(61), Duration::from_millis(59));
        assert_eq!(
            score(Some(bucket), a).score.to_bits(),
            score(Some(bucket), b).score.to_bits()
        );
        assert_ne!(
            score(None, a).score.to_bits(),
            score(None, b).score.to_bits()
        );
        let kept = score(Some(bucket), a).rtt.unwrap().value;
        assert!((kept - a.as_secs_f64()).abs() < 1e-9, "{kept}");
        let zero = |_| Duration::ZERO;
        assert_eq!(
            score(Some(zero), a).score.to_bits(),
            score(None, a).score.to_bits()
        );
    }
}
