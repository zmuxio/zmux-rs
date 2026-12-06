//! Shared scoring, retry admission and carrier history.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::num::NonZeroUsize;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::util::checked_clock_deadline;
use crate::{Backoff, CarrierKind, InvalidConfig};

use super::capacity_change::{OpenerAdmission, RetryAdmission};
use super::choice::Candidate;
use super::handle::Driver;
use super::retry::{
    CooldownReason, Cooling, DROP_WINDOW, HEALTH_RESET, LocalCooldown, RecoveryCadence, millis,
};

/// Default resident entry bound of [`CarrierCacheConfig::max_entries`].
pub const DEFAULT_CARRIER_CACHE_ENTRIES: NonZeroUsize = NonZeroUsize::new(4096).unwrap();
/// Default byte bound of [`CarrierCacheConfig::import_byte_limit`] (16 MiB).
pub const DEFAULT_CARRIER_CACHE_IMPORT_BYTES: usize = 16 << 20;
/// Default row bound of [`CarrierCacheConfig::import_limit`].
pub const DEFAULT_CARRIER_CACHE_IMPORT_ENTRIES: usize = 65_536;

pub(super) type Key = (String, CarrierKind, String);

/// How one observation is committed, beyond its outcome and sample.
struct Write<'a> {
    target: Option<&'a crate::HttpTarget>,
    clock: Option<Clock>,
    start_cooling: bool,
    journal: Option<&'a mut OutageJournal>,
}

impl Write<'_> {
    const fn new(start_cooling: bool) -> Self {
        Self {
            target: None,
            clock: None,
            start_cooling,
            journal: None,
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
    /// Half-life of the scoring history.
    pub half_life: Duration,
    /// A failure before this age counts as an early drop.
    pub drop_window: Duration,
    /// Lifetime of performance evidence that carries no estimator expiry.
    pub performance_window: Duration,
    /// Required continuous healthy time to reset backoff.
    pub health_reset: Duration,
    /// Retry settings, shared by all users of the cache.
    pub backoff: Backoff,
    short_drop_resilient: bool,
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
    /// Maximum age of history kept without fresh evidence or active cooling.
    pub max_age: Option<Duration>,
    /// Evict history below this effective weight when no other evidence remains.
    pub min_weight: f64,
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
        let mapped = map(Duration::from_secs_f64(seconds.max(0.0))).as_secs_f64();
        if mapped > 0.0 { mapped } else { seconds }
    }

    /// Selects the deployment profile for repeated short drops.
    ///
    /// Its backoff and ten-minute floor are resolved together.
    #[must_use]
    pub fn with_short_drop_resilience(mut self) -> Self {
        self.backoff = Self::short_drop_backoff();
        self.short_drop_resilient = true;
        self
    }

    fn short_drop_backoff() -> Backoff {
        let mut backoff = Backoff::new(Duration::from_secs(30), Duration::from_mins(30));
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
            half_life: Duration::from_hours(6),
            drop_window: DROP_WINDOW,
            performance_window: Duration::from_mins(1),
            health_reset: HEALTH_RESET,
            backoff: Backoff::new(Duration::from_mins(1), Duration::from_hours(6)),
            short_drop_resilient: false,
            kind_priors: HashMap::new(),
            import_limit: Some(DEFAULT_CARRIER_CACHE_IMPORT_ENTRIES),
            import_byte_limit: Some(DEFAULT_CARRIER_CACHE_IMPORT_BYTES),
            max_entries: Some(DEFAULT_CARRIER_CACHE_ENTRIES),
            max_age: None,
            min_weight: 0.0,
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
    /// Committed cooldown rounds since the last health reset, including after expiry.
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
    pub(super) attempts: u64,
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
    /// A cooling entry left the resident bound or age/weight pruning. The key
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
    /// Continuous health cleared the cooldown sequence.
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
    pub suppressions: BTreeMap<crate::ControllerBlock, u64>,
    /// Elapsed time since the current fault, when anchored.
    pub elapsed: Option<Duration>,
    /// Remaining ordinary local cooldown, excluding hard restrictions.
    pub remaining: Duration,
    /// Whether an attempt holds the key's in-flight token, whatever
    /// earlier gate [`CarrierCache::retry_admission`] reports.
    pub in_flight: bool,
}

impl RetryMetrics {
    fn suppress(&mut self, reason: crate::ControllerBlock) {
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
    /// Completed the initial observation window.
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
    /// Protocol RTT, zero when absent.
    pub rtt: Duration,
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
    pub fn measured(at: Option<Instant>, rtt: Duration, rate: u64) -> Self {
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
    /// Entries removed by the resident bound or age/weight pruning.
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
        self.value > 0.0 && self.point.age(now) < self.valid_for(window)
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
        if value > 0.0 && point.at > self.point.at {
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
    cooling: Cooling<Point>,
    #[serde(rename = "rtt_seconds")]
    rtt: Performance,
    #[serde(rename = "rate_bytes_per_second")]
    rate: Performance,
    #[serde(skip)]
    url: Option<String>,
    #[serde(skip)]
    pins: Pins,
    /// Resident identity, assigned on insertion and never reused.
    #[serde(skip)]
    id: u64,
    #[serde(skip)]
    recovery: RecoveryCadence,
    #[serde(skip)]
    physical_failures: HashMap<crate::CarrierConnId, std::num::NonZeroU64>,
    #[serde(skip)]
    hard_retry: Option<Instant>,
    #[serde(skip)]
    metrics: RetryMetrics,
    /// Most recent committed local fault, kept across health resets and
    /// restored when its round is retracted; process-local.
    #[serde(skip)]
    last_fault: Option<Instant>,
    #[serde(skip)]
    prior_fault: Option<Instant>,
    /// The start opportunity each demand identity and slot last counted:
    /// the one place of the once-per-opportunity rule.
    #[serde(skip)]
    counted: Vec<CountedStart>,
}

/// What a blocked start is, for its count: a recovery start counts only
/// once it is due, at the later of its scheduled retry (capped by the dial
/// gate's `cutoff`) and its race `stagger`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StartKind {
    Ordinary,
    Recovery {
        cutoff: Option<Instant>,
        stagger: Option<Instant>,
    },
}

impl StartKind {
    pub(super) const fn of(
        recovery: bool,
        cutoff: Option<Instant>,
        stagger: Option<Instant>,
    ) -> Self {
        if recovery {
            Self::Recovery { cutoff, stagger }
        } else {
            Self::Ordinary
        }
    }
}

/// A blocked start counted on a key: its demand identity and slot, and the
/// opportunity (epoch, start count) it was counted in.
#[derive(Debug, Clone, Default)]
struct CountedStart {
    identity: std::sync::Weak<()>,
    slot: u64,
    mark: (u64, u64),
}

impl Entry {
    /// Counts a blocked start once per (demand identity, opportunity, slot);
    /// a start without an opportunity always counts. Records of ended
    /// demand identities go.
    ///
    /// A recovery start counts only while its demand holds the key and it
    /// is due: its initial opportunity or scheduled retry (capped by the
    /// dial gate's cutoff) and its race stagger both arrived. Waiting for
    /// that time is no suppression.
    fn suppress_start(
        &mut self,
        opportunity: Option<&super::controller::domain::StartOpportunity>,
        start: StartKind,
        now: Instant,
        reason: crate::ControllerBlock,
    ) {
        if let StartKind::Recovery { cutoff, stagger } = start
            && (opportunity.is_some_and(|o| !o.recovery_held)
                || recovery_gate(&self.recovery, cutoff)
                    .max(stagger)
                    .is_some_and(|due| now < due))
        {
            return;
        }
        if let Some(o) = opportunity {
            self.counted.retain(|c| c.identity.strong_count() > 0);
            let mark = (o.epoch, o.started);
            match self
                .counted
                .iter_mut()
                .find(|c| c.slot == o.slot && c.identity.ptr_eq(&o.identity))
            {
                Some(c) if c.mark == mark => return,
                Some(c) => c.mark = mark,
                None => self.counted.push(CountedStart {
                    identity: o.identity.clone(),
                    slot: o.slot,
                    mark,
                }),
            }
        }
        self.metrics.suppress(reason);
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

    fn export(mut self, now: Instant) -> Self {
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

    fn validate(&mut self, backoff: Backoff) -> bool {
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
            && (0..=millis(backoff.max)).contains(&self.cooling.nominal_ms)
            && (0..=millis(backoff.wait_upper())).contains(&self.cooling.remaining_ms)
            && self.cooling.level >= 0
            && (self.cooling.level == 0 || self.cooling.point.at != zero_time())
            && self.cooling.short.len() <= 3
            && self.rtt.valid_for_ns.is_none_or(|v| v >= 0)
            && self.rate.valid_for_ns.is_none_or(|v| v >= 0)
            && self.points().all(|point| point.valid())
    }

    fn merge(&mut self, mut entry: Self, now: Clock, elapsed: Duration) {
        for point in entry.points() {
            point.import(now.mono, elapsed);
        }
        if entry.history.point.at > self.history.point.at {
            self.history = entry.history;
        }
        if entry.cooling.point.at > self.cooling.point.at {
            let left = Duration::from_millis(entry.cooling.remaining_ms.unsigned_abs());
            entry.cooling.until = now.mono.checked_add(left.saturating_sub(elapsed));
            self.cooling = entry.cooling;
        }
        if entry.rtt.point.at > self.rtt.point.at {
            self.rtt = entry.rtt;
        }
        if entry.rate.point.at > self.rate.point.at {
            self.rate = entry.rate;
        }
    }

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
        let rtt = if self.rtt.fresh(now, config.performance_window) {
            (0.1 / config.score_rtt(self.rtt.value)).clamp(0.5, 2.0)
        } else {
            1.0
        };
        let rate = if self.rate.fresh(now, config.performance_window) {
            (self.rate.value / 1_250_000.0).clamp(0.5, 2.0)
        } else {
            1.0
        };
        let reliability = success * stability * stability;
        (reliability * (rate * rtt).sqrt() * prior, reliability, h)
    }

    fn rank(&self, config: &CarrierCacheConfig, now: Instant, prior: f64) -> CarrierRank {
        let (score, reliability, h) = self.scored_history(config, now, prior);
        CarrierRank {
            score,
            reliability,
            attempts: h.attempts,
            retry_at: self.retry_at(now),
        }
    }

    fn score(&self, config: &CarrierCacheConfig, now: Instant, prior: f64) -> CarrierScore {
        let (score, reliability, h) = self.scored_history(config, now, prior);
        let cooldown_level = self.cooling.level.unsigned_abs();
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
            rtt: self.rtt.measurement(now, config.performance_window),
            rate: self.rate.measurement(now, config.performance_window),
            cooldown_level,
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

    /// Optional age/weight pruning. Besides pinned entries it also keeps
    /// cooling and hard-retry entries.
    fn keep(&self, config: &CarrierCacheConfig, now: Instant) -> bool {
        if self.pins.pinned() || self.retry_at(now).is_some() {
            return true;
        }
        let age = [
            &self.history.point,
            &self.cooling.point,
            &self.rtt.point,
            &self.rate.point,
        ]
        .into_iter()
        .filter(|point| point.observed.is_some())
        .map(|point| point.age(now))
        .min();
        let history_weight = self.history.success
            + self.history.failure
            + self.history.survived
            + self.history.short_drop
            + self.history.late_drop;
        config
            .max_age
            .is_none_or(|max| age.is_some_and(|age| age < max))
            && (history_weight * decay(self.history.point.age(now), config.half_life)
                >= config.min_weight
                || self.rtt.fresh(now, config.performance_window)
                || self.rate.fresh(now, config.performance_window))
    }

    fn retry_at(&self, now: Instant) -> Option<Instant> {
        self.cooling
            .active(now)
            .max(self.hard_retry.filter(|&retry_at| retry_at > now))
    }

    fn defer_until(&mut self, retry_at: Instant) {
        self.hard_retry = self.hard_retry.max(Some(retry_at));
    }

    fn physical_failure(&mut self, event: &crate::CarrierFailureEvent) -> bool {
        let report = &event.report;
        self.physical_failures
            .retain(|id, _| id == &report.connection || id.is_live());
        if self
            .physical_failures
            .get(&report.connection)
            .is_some_and(|&round| round >= report.round)
        {
            return false;
        }
        self.physical_failures
            .insert(report.connection.clone(), report.round);
        if let Some(retry_at) = event.retry_at {
            self.defer_until(retry_at);
        }
        true
    }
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
    changed: tokio::sync::watch::Sender<u64>,
    cooldown_events: tokio::sync::broadcast::Sender<CooldownEvent>,
}

impl Inner {
    /// Bound eviction, run at the end of every locked operation.
    fn evict(&self, table: &mut Table) {
        let Some(max) = self.config.max_entries else {
            return;
        };
        let mut now = None;
        while table.len() > max.get() {
            let Some(key) = table.coldest().cloned() else {
                break;
            };
            let now = *now.get_or_insert_with(|| self.config.clock_domain.now());
            self.remove(table, &key, Removal::Evict, now);
        }
    }

    /// Optional age/weight pruning through the same removal path.
    fn prune(&self, table: &mut Table, now: Instant) {
        let config = &self.config;
        if config.max_age.is_none() && config.min_weight == 0.0 {
            return;
        }
        let doomed: Vec<Key> = table
            .iter()
            .filter(|(_, entry)| !entry.keep(config, now))
            .map(|(key, _)| key.clone())
            .collect();
        for key in doomed {
            self.remove(table, &key, Removal::Evict, now);
        }
    }

    fn remove(&self, table: &mut Table, key: &Key, why: Removal, now: Instant) {
        let Some(entry) = table.remove(key, why) else {
            return;
        };
        let retry_at = entry.retry_at(now);
        if why == Removal::Evict
            && (entry.cooling.level > 0 || retry_at.is_some())
            && self.cooldown_events.receiver_count() != 0
        {
            let _ = self.cooldown_events.send(CooldownEvent::Evicted {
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
        self.inner.evict(&mut self.table);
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

/// Shared carrier scores, cooldowns and in-process redirect hints.
#[derive(Debug, Clone)]
pub struct CarrierCache(Arc<Inner>);

impl Default for CarrierCache {
    fn default() -> Self {
        Self::from_config(CarrierCacheConfig::default())
    }
}

impl CarrierCache {
    pub(super) fn shares_history(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Creates an empty cache with shared scoring and backoff settings.
    ///
    /// # Errors
    ///
    /// Returns an invalid configuration error for zero durations, waits that
    /// exceed the configured clock, invalid backoff bounds, or invalid scoring settings.
    pub fn new(config: CarrierCacheConfig) -> Result<Self, InvalidConfig> {
        config.backoff.validate()?;
        if config.short_drop_resilient && config.backoff != CarrierCacheConfig::short_drop_backoff()
        {
            return Err(InvalidConfig::new(
                "CarrierCacheConfig::backoff",
                "cannot override the short-drop-resilient profile",
            ));
        }
        let now = config.clock_domain.now();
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
            checked_clock_deadline(now, duration, field)?;
        }
        if let Some(max_age) = config.max_age {
            checked_clock_deadline(now, max_age, "CarrierCacheConfig::max_age")?;
        }
        if !config.min_weight.is_finite()
            || config.min_weight < 0.0
            || config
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
            changed: tokio::sync::watch::Sender::new(0),
            cooldown_events: tokio::sync::broadcast::channel(256).0,
        }))
    }

    fn owner_clock(&self) -> Clock {
        let anchor = self.0.anchor;
        let mono = self.clock_domain().now();
        let elapsed = time::Duration::try_from(mono.saturating_duration_since(anchor.mono))
            .unwrap_or(time::Duration::MAX);
        Clock {
            mono,
            wall: anchor.wall.saturating_add(elapsed),
        }
    }

    fn entries(&self) -> Entries<'_> {
        Entries {
            inner: &self.0,
            table: self
                .0
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        }
    }

    /// Checks the pin invariant and returns the pinned keys.
    #[cfg(test)]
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
        let entries = self.entries();
        let cooling = &entries.get(key)?.cooling;
        if cooling.level == 0 {
            return None;
        }
        let age = cooling
            .point
            .known_age(now)?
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

    fn notify(&self) {
        self.0.changed.send_modify(|seq| *seq = seq.wrapping_add(1));
    }

    pub(crate) fn drop_window(&self) -> Duration {
        self.0.config.drop_window
    }

    /// Subscribes to future cooldown commits, in commit order.
    ///
    /// A receiver that falls behind the bounded history receives a lag error.
    #[must_use]
    pub fn subscribe_cooldown(&self) -> tokio::sync::broadcast::Receiver<CooldownEvent> {
        self.0.cooldown_events.subscribe()
    }

    /// Returns a point-in-time view of retry counters and the local wait.
    #[must_use]
    pub fn retry_metrics(&self, key: &str, kind: CarrierKind, variant: &str) -> RetryMetrics {
        self.query_at(
            key,
            kind,
            variant,
            self.clock_domain().now(),
            false,
            |entry, _, now, _| {
                let mut metrics = entry.metrics.clone();
                metrics.recovery_nominal = entry.recovery.nominal;
                metrics.recovery_sampled = entry.recovery.sampled;
                metrics.recovery_retry_at = entry.recovery.retry_at;
                if !entry.cooling.nominal().is_zero() || entry.cooling.level > 0 {
                    metrics.elapsed = entry.cooling.point.known_age(now);
                }
                metrics.remaining = entry
                    .cooling
                    .active(now)
                    .map_or(Duration::ZERO, |at| at - now);
                metrics.in_flight = entry.pins.in_flight().is_some();
                metrics
            },
        )
    }

    /// Seeds an existing recovery cadence at the current fixture cut.
    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(crate) fn fixture_advance_recovery(&self, key: &str, kind: CarrierKind) {
        let now = self.clock_domain().now();
        self.entries()
            .use_entry(&(key.into(), kind, String::new()))
            .recovery
            .advance(now, 0.5);
        self.notify();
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
        reason: crate::ControllerBlock,
    ) {
        let now = self.clock_domain().now();
        self.entries()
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
            true,
            Entry::score,
        )
    }

    pub(super) fn rank_at(
        &self,
        key: &str,
        kind: CarrierKind,
        variant: &str,
        now: Instant,
    ) -> CarrierRank {
        self.query_at(key, kind, variant, now, true, Entry::rank)
    }

    fn query_at<T>(
        &self,
        key: &str,
        kind: CarrierKind,
        variant: &str,
        now: Instant,
        uses: bool,
        query: impl FnOnce(&Entry, &CarrierCacheConfig, Instant, f64) -> T,
    ) -> T {
        let config = &self.0.config;
        let prior = config.kind_priors.get(&kind).copied().unwrap_or(1.0);
        let mut entries = self.entries();
        let key = (key.to_owned(), kind, variant.to_owned());
        // Scoring is a use of an existing entry but never creates one.
        if uses {
            entries.touch(&key);
        }
        let entry = entries.get(&key).filter(|entry| entry.keep(config, now));
        match entry {
            Some(entry) => query(entry, config, now, prior),
            None => query(&Entry::default(), config, now, prior),
        }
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
            Write {
                target: candidate.target().map(AsRef::as_ref),
                ..Write::new(start_cooling)
            },
        );
    }

    fn cool_journaled(
        &self,
        key: &Key,
        entry: &mut Entry,
        reason: CooldownReason,
        now: Clock,
        at: Instant,
        journal: Option<&mut OutageJournal>,
    ) {
        match journal {
            Some(journal) => {
                if !journal.defers(key, entry.id, reason) {
                    journal.before_cool(key, entry);
                    self.cool(key, entry, reason, now, at);
                    journal.after_cool(key, entry, reason);
                }
            }
            None => self.cool(key, entry, reason, now, at),
        }
    }

    fn cool(&self, key: &Key, entry: &mut Entry, reason: CooldownReason, now: Clock, at: Instant) {
        let config = &self.0.config;
        let sampled_wait = entry.cooling.escalate(
            config.backoff,
            at,
            Point::new(now, at),
            reason,
            config
                .short_drop_resilient
                .then_some(Duration::from_mins(10)),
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
        entry.prior_fault = entry.last_fault.replace(at);
        entry.metrics.faults = entry.metrics.faults.saturating_add(1);
        if self.0.cooldown_events.receiver_count() != 0 {
            let _ = self.0.cooldown_events.send(CooldownEvent::Started {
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
    }

    fn update(
        &self,
        key: &Key,
        outcome: CacheOutcome,
        observation: CarrierObservation,
        write: Write<'_>,
    ) -> Result<(), CarrierCacheError> {
        let Write {
            target,
            clock,
            start_cooling,
            mut journal,
        } = write;
        let redirected = target.and_then(|target| match outcome {
            CacheOutcome::Usable => {
                let url = target.url();
                (url != target.base()).then_some(url)
            }
            CacheOutcome::Failed | CacheOutcome::Rejected => {
                target.reset();
                None
            }
            _ => None,
        });
        let config = &self.0.config;
        let now = clock.unwrap_or_else(|| self.owner_clock());
        let mut entries = self.entries();
        let at = observation.at.unwrap_or(now.mono);
        if at > now.mono {
            return Err(CarrierCacheError::Value);
        }
        self.0.prune(&mut entries, now.mono);
        let entry = entries.use_entry(key);
        let start_cooling = start_cooling
            && observation
                .physical_failure
                .is_none_or(|failure| entry.physical_failure(&failure));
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
        let mut cool = |entry: &mut Entry, reason| {
            if start_cooling {
                self.cool_journaled(key, entry, reason, now, at, journal.as_deref_mut());
            }
        };
        match outcome {
            CacheOutcome::Usable => {
                h.attempts = h.attempts.saturating_add(1);
                h.success += weight;
                if target.is_some() {
                    entry.url = redirected;
                }
            }
            CacheOutcome::Failed | CacheOutcome::Rejected => {
                h.attempts = h.attempts.saturating_add(1);
                h.failure += weight;
                cool(
                    entry,
                    if outcome == CacheOutcome::Rejected {
                        CooldownReason::Rejected
                    } else {
                        CooldownReason::Attempt
                    },
                );
                entry.url = None;
            }
            CacheOutcome::Survived => h.survived += weight,
            CacheOutcome::ShortDrop | CacheOutcome::LateDrop => {
                if outcome == CacheOutcome::ShortDrop {
                    h.short_drop += weight;
                } else {
                    h.late_drop += weight;
                }
                cool(
                    entry,
                    if outcome == CacheOutcome::ShortDrop {
                        CooldownReason::ShortDrop
                    } else {
                        CooldownReason::LateDrop
                    },
                );
            }
            CacheOutcome::Lifetime => {
                let lambda = std::f64::consts::LN_2 / config.half_life.as_secs_f64();
                let seconds = observation.duration.as_secs_f64();
                h.late_seconds += weight * -(-lambda * seconds).exp_m1() / lambda;
            }
            CacheOutcome::Performance => {
                let point = Point::new(now, at);
                entry.rtt.update(
                    &point,
                    observation.rtt.as_secs_f64(),
                    observation.valid_for,
                    observation.source,
                );
                entry.rate.update(
                    &point,
                    crate::util::f64_of(observation.rate),
                    observation.valid_for,
                    observation.source,
                );
            }
            CacheOutcome::Recovered => {
                if observation.duration >= config.health_reset
                    && entry.cooling.point.age(now.mono) >= age.saturating_add(observation.duration)
                {
                    self.reset_cooling(key, entry, now);
                }
            }
        }
        drop(entries);
        self.notify();
        Ok(())
    }

    pub(crate) fn prime<D: Driver>(&self, key: &str, candidate: &Candidate<D>) {
        let Some(target) = candidate.target() else {
            return;
        };
        let url = self
            .entries()
            .get(&candidate_key(key, candidate))
            .and_then(|entry| entry.url.clone());
        if let Some(url) = url {
            target.redirected(&url);
        }
    }

    /// `cutoff` is the session's latest useful recovery start, which caps the
    /// shared cadence wait.
    pub(super) fn candidate_admission<D: Driver>(
        &self,
        key: &str,
        candidate: &Candidate<D>,
        recover_direction: bool,
        cutoff: Option<Instant>,
        host: HostGates,
    ) -> Result<bool, RetryAdmission> {
        let entries = self.entries();
        let now = self.clock_domain().now();
        entries.get(&candidate_key(key, candidate)).map_or_else(
            || host.check().map(|()| false),
            |entry| Self::admission(entry, now, recover_direction, cutoff, host),
        )
    }

    /// Whether the key is ordinarily cooling now, for ranking.
    pub(super) fn cooling<D: Driver>(&self, key: &str, candidate: &Candidate<D>) -> bool {
        let now = self.clock_domain().now();
        self.entries()
            .get(&candidate_key(key, candidate))
            .is_some_and(|entry| entry.cooling.active(now).is_some())
    }

    pub(super) fn recovery_due<D: Driver>(
        &self,
        key: &str,
        candidate: &Candidate<D>,
        now: Instant,
        cutoff: Option<Instant>,
    ) -> bool {
        self.entries()
            .get(&candidate_key(key, candidate))
            .and_then(|entry| recovery_gate(&entry.recovery, cutoff))
            .is_none_or(|at| now >= at)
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
        entry.last_fault.max(entry.cooling.until)
    }

    pub(super) fn next_candidate_retry<D: Driver>(
        &self,
        key: &str,
        candidate: &Candidate<D>,
        recovery: bool,
        cutoff: Option<Instant>,
    ) -> Option<Instant> {
        let now = self.clock_domain().now();
        let entries = self.entries();
        let entry = entries.get(&candidate_key(key, candidate))?;
        if recovery {
            recovery_gate(&entry.recovery, cutoff)
                .max(entry.hard_retry)
                .filter(|&due| due > now)
        } else {
            entry.retry_at(now)
        }
    }

    fn reset_cooling(&self, key: &Key, entry: &mut Entry, now: Clock) -> bool {
        let previous = std::mem::take(&mut entry.cooling);
        entry.cooling.point = Point::new(now, now.mono);
        let committed = previous.level != 0 || !previous.nominal().is_zero();
        if committed && self.0.cooldown_events.receiver_count() != 0 {
            let _ = self.0.cooldown_events.send(CooldownEvent::Reset {
                key: key.into(),
                episode: previous.local.map(|local| local.episode),
                reset_at: now.mono,
            });
        }
        committed
    }

    fn clear_cooldown(&self, key: &Key, entry: &mut Entry, now: Clock) -> bool {
        let mut cleared = false;
        if entry.cooling.level != 0 || !entry.cooling.nominal().is_zero() {
            cleared = self.reset_cooling(key, entry, now);
        }
        if entry.recovery != RecoveryCadence::default() {
            entry.recovery = RecoveryCadence::default();
            cleared = true;
        }
        cleared
    }

    /// Clears one key's ordinary cooldown (level, backoff, retry time and
    /// short-drop marks) and recovery cadence at once, as a health reset does.
    /// Scoring history, peer retry deadlines and an in-flight attempt are
    /// kept. Hosts call it when the network changes. Returns whether any state
    /// was cleared.
    #[must_use = "reports whether any state was cleared"]
    pub fn reset_cooldown(&self, key: &str, kind: CarrierKind, variant: &str) -> bool {
        let now = self.owner_clock();
        let mut entries = self.entries();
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
        let mut entries = self.entries();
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
        self.entries()
            .get(&(key.to_owned(), kind, variant.to_owned()))
            .map_or(Ok(()), |entry| {
                Self::admission(entry, now, false, None, HostGates::default()).map(|_| ())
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
        recover_direction: bool,
        cutoff: Option<Instant>,
        host: HostGates,
    ) -> Result<bool, RetryAdmission> {
        let cooling = Self::key_gates(entry, now, recover_direction, cutoff, host)?;
        if entry.pins.in_flight().is_some() {
            return Err(RetryAdmission::AlreadyInFlight);
        }
        Ok(cooling)
    }

    /// The timed gates of [`Self::admission`], without the in-flight token.
    fn key_gates(
        entry: &Entry,
        now: Instant,
        recovery: bool,
        cutoff: Option<Instant>,
        host: HostGates,
    ) -> Result<bool, RetryAdmission> {
        let cooling = Self::time_admission(entry, now, recovery, cutoff)?;
        if host.degraded.is_some() {
            return Err(RetryAdmission::Cooling);
        }
        if entry.hard_retry.is_some_and(|retry_at| retry_at > now) {
            return Err(RetryAdmission::PeerRetry);
        }
        host.check()?;
        Ok(cooling)
    }

    fn time_admission(
        entry: &Entry,
        now: Instant,
        recovery: bool,
        cutoff: Option<Instant>,
    ) -> Result<bool, RetryAdmission> {
        if recovery && recovery_gate(&entry.recovery, cutoff).is_some_and(|due| now < due) {
            return Err(RetryAdmission::RecoveryWait);
        }
        let cooling = entry.cooling.active(now).is_some();
        if cooling && !recovery {
            return Err(RetryAdmission::Cooling);
        }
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
            {
                entry.recovery = RecoveryCadence::default();
            }
        }
    }

    pub(super) fn begin<D: Driver>(
        &self,
        key: &str,
        candidate: &Candidate<D>,
        recover_direction: bool,
        dial: Option<super::controller::DialGate>,
    ) -> Result<AttemptPermit, RetryAdmission> {
        let key = candidate_key(key, candidate);
        let mut entries = self.entries();
        let now = self.clock_domain().now();
        let entry = entries.use_entry(&key);
        Self::admission(
            entry,
            now,
            recover_direction,
            dial.as_ref()
                .and_then(super::controller::DialGate::recovery_cutoff),
            HostGates::of(dial.as_ref(), recover_direction, now),
        )?;
        let ticket = Arc::new(AttemptTicket {
            key: key.clone(),
            started: AtomicBool::new(false),
            logical_done: AtomicBool::new(false),
            host_returned: AtomicBool::new(false),
            handshake_recorded: AtomicBool::new(false),
            replies: Mutex::new((candidate.layout.len(), None)),
            recovery: recover_direction,
        });
        entries.set_in_flight(&key, Some(ticket.clone()));
        drop(entries);
        Ok(AttemptPermit(AttemptStart {
            cache: self.clone(),
            ticket,
            target: candidate.target().cloned(),
            dial,
            opportunity: None,
        }))
    }

    /// Exports the carrier cache snapshot. Redirect hints are process-local.
    ///
    /// # Errors
    ///
    /// Returns an encoding error if the snapshot cannot be represented in JSON.
    pub fn export(&self) -> Result<Vec<u8>, CarrierCacheError> {
        let now = Clock::now(&self.0.config);
        let mut entries: Vec<_> = self
            .entries()
            .iter()
            .filter(|(_, entry)| entry.has_snapshot_data() && entry.keep(&self.0.config, now.mono))
            .map(|((key, kind, variant), entry)| Row {
                key: key.clone(),
                kind: kind.name().into(),
                variant: variant.clone(),
                entry: entry.clone().export(now.mono),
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
            if !entry.validate(config.backoff) || !keys.insert(key.clone()) {
                return Err(CarrierCacheError::Value);
            }
            validated.push((key, entry));
        }
        let now = Clock::now(config);
        let elapsed = now.age(snapshot.exported_at);
        let mut entries = self.entries();
        let mut fresh = Vec::new();
        for (key, entry) in validated {
            match entries.get_mut(&key) {
                Some(local) => local.merge(entry, now, elapsed),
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
            entry.merge(row, now, elapsed);
            entries.insert_cold(key, entry);
        }
        self.0.prune(&mut entries, now.mono);
        drop(entries);
        self.notify();
        Ok(())
    }
}

/// Export key order: UTF-8 bytes of key, kind name and variant.
fn export_order((key, kind, variant): &Key) -> (&str, &str, &str) {
    (key, kind.name(), variant)
}

/// The recovery time gate capped at the session's cutoff.
/// The cap applies only to a wait drawn before the cutoff, so the session
/// gets one start at the cutoff and later failures keep the cadence.
fn recovery_gate(recovery: &RecoveryCadence, cutoff: Option<Instant>) -> Option<Instant> {
    let retry = recovery.retry_at?;
    let drawn = retry.checked_sub(recovery.sampled);
    Some(match cutoff {
        Some(cutoff) if cutoff < retry && drawn.is_some_and(|at| at < cutoff) => cutoff,
        _ => retry,
    })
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

    fn find(mut source: &(dyn std::error::Error + 'static)) -> Option<Duration> {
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

fn retry_deadline(now: Instant, delay: Duration) -> Instant {
    if let Some(at) = now.checked_add(delay) {
        return at;
    }
    // An unrepresentable peer deadline blocks until the end of the clock.
    let mut lower = Duration::ZERO;
    let mut upper = delay;
    while upper.saturating_sub(lower) > Duration::from_nanos(1) {
        let midpoint = lower + upper.saturating_sub(lower) / 2;
        if now.checked_add(midpoint).is_some() {
            lower = midpoint;
        } else {
            upper = midpoint;
        }
    }
    now + lower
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

#[derive(Debug)]
struct AttemptTicket {
    handshake_recorded: AtomicBool,
    replies: Mutex<(usize, Option<Instant>)>,
    key: Key,
    recovery: bool,
    logical_done: AtomicBool,
    host_returned: AtomicBool,
    started: AtomicBool,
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
        recovery: bool,
        now: Instant,
    ) -> Self {
        dial.map_or_else(Self::default, |gate| Self {
            degraded: gate.degraded(recovery, now),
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

#[derive(Clone)]
pub(super) struct AttemptStart {
    target: Option<Arc<crate::HttpTarget>>,
    cache: CarrierCache,
    ticket: Arc<AttemptTicket>,
    dial: Option<super::controller::DialGate>,
    /// The demand owner's opportunities on this key, which the start ends.
    opportunity: Option<super::controller::domain::StartOpportunities>,
}

impl AttemptStart {
    pub(super) fn handshake(&self, outcome: CacheOutcome, at: Option<Instant>) {
        self.handshake_journaled(outcome, at, None);
    }

    fn handshake_journaled(
        &self,
        outcome: CacheOutcome,
        at: Option<Instant>,
        journal: Option<&mut OutageJournal>,
    ) {
        if !self.ticket.handshake_recorded.swap(true, Ordering::Relaxed) {
            let _ = self.cache.update(
                &self.ticket.key,
                outcome,
                CarrierObservation {
                    at,
                    ..CarrierObservation::default()
                },
                Write {
                    target: self.target.as_deref(),
                    journal,
                    ..Write::new(true)
                },
            );
        }
    }

    pub(super) fn start(&self) -> Result<(), RetryAdmission> {
        self.start_after(None, false)
    }

    /// Opener entry: the key's gates in their fixed order, with the
    /// session's Join refusal backoff (`refusal`) after the peer retry and
    /// the attempt's deadline (`expired`) after them all.
    pub(super) fn start_after(
        &self,
        refusal: Option<Instant>,
        expired: bool,
    ) -> Result<(), RetryAdmission> {
        let mut entries = self.cache.entries();
        let now = self.cache.clock_domain().now();
        let Some(entry) = entries.touch(&self.ticket.key) else {
            return Err(RetryAdmission::Stale);
        };
        let mut result = self.check_start(entry, now, refusal);
        if result.is_ok() && expired {
            result = Err(RetryAdmission::Deadline);
        }
        if let Err(reason) = result {
            entry.suppress_start(
                self.current_opportunity().as_ref(),
                self.start_kind(),
                now,
                crate::ControllerBlock::from_admission(reason),
            );
            return Err(reason);
        }
        if let Some(opportunities) = &self.opportunity {
            opportunities.started(&self.ticket.key);
        }
        self.ticket.started.store(true, Ordering::Relaxed);
        entry.metrics.attempted_starts = entry.metrics.attempted_starts.saturating_add(1);
        Ok(())
    }

    fn check_start(
        &self,
        entry: &mut Entry,
        now: Instant,
        refusal: Option<Instant>,
    ) -> Result<(), RetryAdmission> {
        if self.ticket.started.load(Ordering::Relaxed)
            || entry
                .pins
                .in_flight()
                .is_none_or(|held| !Arc::ptr_eq(held, &self.ticket))
        {
            return Err(RetryAdmission::Stale);
        }
        // This attempt holds the key's in-flight token itself.
        CarrierCache::key_gates(
            entry,
            now,
            self.ticket.recovery,
            self.dial
                .as_ref()
                .and_then(super::controller::DialGate::recovery_cutoff),
            HostGates {
                refusal: refusal.filter(|&until| now < until),
                ..HostGates::of(self.dial.as_ref(), self.ticket.recovery, now)
            },
        )
        .map(|_| ())
    }

    fn current_opportunity(&self) -> Option<super::controller::domain::StartOpportunity> {
        self.opportunity
            .as_ref()
            .map(|starts| starts.opportunity(&self.ticket.key, 0))
    }

    /// For a recovery start, the dial gate's recovery cutoff and stagger.
    fn start_kind(&self) -> StartKind {
        self.dial
            .as_ref()
            .map_or(StartKind::of(self.ticket.recovery, None, None), |gate| {
                gate.start_kind(self.ticket.recovery)
            })
    }

    pub(super) fn suppress(&self, reason: crate::ControllerBlock) {
        let opportunity = self.current_opportunity();
        let now = self.cache.clock_domain().now();
        self.cache
            .entries()
            .use_entry(&self.ticket.key)
            .suppress_start(opportunity.as_ref(), self.start_kind(), now, reason);
    }

    pub(super) fn sample(&self) -> f64 {
        (self.cache.0.config.recovery_sample)()
    }

    pub(super) fn record_refusal(&self, error: &std::io::Error) {
        self.record_refusal_at(error, self.cache.clock_domain().now());
    }

    fn record_refusal_at(&self, error: &std::io::Error, at: Instant) {
        let Some(delay) = CarrierRetryAfter::find(error) else {
            return;
        };
        let mut entries = self.cache.entries();
        if let Some(entry) = entries.get_mut(&self.ticket.key)
            && entry
                .pins
                .in_flight()
                .is_some_and(|held| Arc::ptr_eq(held, &self.ticket))
        {
            entry.defer_until(retry_deadline(at, delay));
        }
        drop(entries);
        self.cache.notify();
    }
}

impl OpenerAdmission for AttemptStart {
    fn start(&self, refusal: Option<Instant>, expired: bool) -> Result<(), RetryAdmission> {
        self.start_after(refusal, expired)
    }
    fn suppress(&self, reason: crate::ControllerBlock) {
        self.suppress(reason);
    }
    fn host_returned(&self) {
        self.finish(false);
    }
    fn replied(&self, at: Instant) {
        let mut replies = self
            .ticket
            .replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if replies.0 == 0 {
            return;
        }
        replies.0 -= 1;
        replies.1 = Some(replies.1.map_or(at, |prior| prior.max(at)));
        if replies.0 == 0 {
            self.handshake(CacheOutcome::Usable, replies.1);
        }
    }
}

pub(crate) struct AttemptPermit(AttemptStart);

impl AttemptPermit {
    pub(super) fn with_opportunity(
        mut self,
        opportunity: super::controller::domain::StartOpportunities,
    ) -> Self {
        self.0.opportunity = Some(opportunity);
        self
    }

    pub(super) fn start_handle(&self) -> AttemptStart {
        self.0.clone()
    }

    pub(super) fn confirm(&self) {
        let start = &self.0;
        if let Some(entry) = start.cache.entries().touch(&start.ticket.key) {
            entry.recovery = RecoveryCadence::default();
        }
    }

    /// Linearizes the demand check with its cadence update while the session
    /// still owns the attempt. Sampling happens only after releasing both owners.
    pub(super) fn commit_cadence(
        &self,
        reason: crate::AttemptReason,
        failed: bool,
        at: Instant,
        sample: Option<f64>,
        outage: Option<&OutageLog>,
    ) -> Result<(), AttemptStart> {
        let start = &self.0;
        if !start.ticket.started.load(Ordering::Relaxed) {
            return Ok(());
        }
        // Lock order: the outage journal before the cache entries.
        let commit = |journal: Option<&mut OutageJournal>| {
            let mut entries = start.cache.entries();
            let Some(entry) = entries.touch(&start.ticket.key) else {
                return Ok(());
            };
            if reason == crate::AttemptReason::Confirmed {
                entry.recovery = RecoveryCadence::default();
            } else if failed && start.ticket.recovery && entry.pins.demand() != 0 {
                let Some(sample) = sample else {
                    return Err(start.clone());
                };
                let before = entry.recovery;
                entry.recovery.advance(at, sample);
                if let Some(journal) = journal {
                    journal.recovery(&start.ticket.key, entry.id, before, entry.recovery);
                }
            }
            Ok(())
        };
        match outage {
            Some(outage) => outage.with(false, commit),
            None => commit(None),
        }
    }

    #[cfg(test)]
    pub(super) fn record_refusal(&self, error: &std::io::Error) {
        self.0.record_refusal(error);
    }

    pub(super) fn settle(
        self,
        result: &crate::AttemptResult,
        at: Instant,
        outage: Option<&OutageLog>,
    ) {
        match outage {
            Some(outage) => {
                outage.with(false, |journal| self.settle_journaled(result, at, journal));
            }
            None => self.settle_journaled(result, at, None),
        }
    }

    fn settle_journaled(
        &self,
        result: &crate::AttemptResult,
        at: Instant,
        journal: Option<&mut OutageJournal>,
    ) {
        let start = &self.0;
        if !start.ticket.started.load(Ordering::Relaxed) {
            return;
        }
        if let Some(error) = &result.open_error {
            start.record_refusal_at(error, at);
        }
        if result.candidate_failed() {
            let now = start.cache.owner_clock();
            if start.ticket.handshake_recorded.load(Ordering::Relaxed) {
                let mut entries = start.cache.entries();
                if let Some(entry) = entries.touch(&start.ticket.key) {
                    start.cache.cool_journaled(
                        &start.ticket.key,
                        entry,
                        CooldownReason::Attempt,
                        now,
                        at,
                        journal,
                    );
                }
            } else {
                start.handshake_journaled(CacheOutcome::Failed, Some(at), journal);
            }
            start.cache.notify();
        }
    }
}

impl Drop for AttemptPermit {
    fn drop(&mut self) {
        self.0.finish(true);
    }
}

impl AttemptStart {
    fn finish(&self, logical: bool) {
        let mut entries = self.cache.entries();
        let ticket = &self.ticket;
        let Some(entry) = entries.touch(&ticket.key) else {
            return;
        };
        if entry
            .pins
            .in_flight()
            .is_none_or(|held| !Arc::ptr_eq(held, ticket))
        {
            return;
        }
        if logical {
            ticket.logical_done.store(true, Ordering::Relaxed);
        } else {
            ticket.host_returned.store(true, Ordering::Relaxed);
        }
        if !ticket.logical_done.load(Ordering::Relaxed)
            || ticket.started.load(Ordering::Relaxed)
                && !ticket.host_returned.load(Ordering::Relaxed)
        {
            return;
        }
        entries.set_in_flight(&ticket.key, None);
        let entry = &entries[&ticket.key];
        if !entry.pins.pinned()
            && !entry.has_snapshot_data()
            && entry.hard_retry.is_none()
            && entry.metrics == RetryMetrics::default()
        {
            entries.remove(&ticket.key, Removal::Empty);
        }
        drop(entries);
        self.cache.notify();
    }
}

mod outage;
mod table;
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
            rtt,
            valid_for: Duration::from_mins(1),
            ..CarrierObservation::default()
        };
        assert!(
            cache
                .report_from(&source, 1, CacheOutcome::Performance, observation)
                .unwrap()
        );
        cache.score("key", CarrierKind::Streaming, "")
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
