//! Declarative convergence over the session's member and capacity owner.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use tokio::sync::watch;

mod affinity;
mod claims;
pub(super) mod domain;
mod eligibility;
mod evidence;
mod roles;
#[cfg(all(test, feature = "blocking"))]
mod settle_blocking;
#[cfg(all(test, feature = "tokio"))]
mod settle_managed;
pub use affinity::{AffinityCause, AffinitySwitches, QuotaAffinity, QuotaAffinityView, ReturnHold};
pub use claims::MemberClaim;
use claims::apply_claims;
use domain::{Demand, Domain, Owner};
#[cfg(all(feature = "test-hooks", feature = "tokio"))]
pub use domain::{DomainView, PermitProbe};
pub use eligibility::{CandidateEligibility, CandidateQualification, EligibilityUpdate};
pub use evidence::{QualityMeasurement, QualityReference};
pub use roles::QuotaRoles;

use super::capacity_change::{
    Attempt, AttemptCause, AttemptReason, CapacityChangeFor, ChangeAdmissionFor, ChangeError,
    ChangeRequest, MemberSpec, RecoveryAdmission,
};
use super::choice::{
    BootstrapError, Candidate, ChoiceSource, FeedbackSource, MemberFaults, score_order,
};
use super::handle::{Driver, Session, State};
use super::handle::{WeakSession, capacity_changed};
use crate::control::{CarrierCache, CarrierCacheConfig};
use crate::{
    CandidateId, CapacitySnapshot, ClockDomain, Config, Directions, InvalidConfig, MemberId,
    MemberSnapshot, Multipath, PathPreference, PipeId, RetryAdmission,
};

/// Candidate permitted to satisfy a quota.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetCandidate {
    /// Registered candidate.
    pub id: CandidateId,
    /// Optional outbound preference.
    pub send: Option<PathPreference>,
    /// Optional inbound preference: the local read order, and its standby
    /// flag and tier sent to the peer as the receive request (`PIPE_STATUS`).
    pub receive: Option<PathPreference>,
}

/// Number and kind of complete members required by one group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberQuota {
    /// Identifier unique inside the group.
    pub id: String,
    /// Number of complete members. Zero explicitly requests none.
    pub count: usize,
    /// Directions each matching member must serve.
    pub directions: Directions,
    /// Registered candidates eligible to fill this quota.
    pub candidates: Vec<TargetCandidate>,
    /// Keep the quota on one carrier candidate at a time. `None` is off.
    ///
    /// Starts waiting behind the anchor's open attempt count as in-flight
    /// suppressions once per attempt; a count raised mid-attempt is counted
    /// at the next attempt.
    pub affinity: Option<QuotaAffinity>,
    /// Keeps `max(1, floor(n * primary_percent / 100))` of the `n` complete
    /// members matched to the quota as primaries and marks every direction
    /// of the others standby: the outbound one locally, the inbound one by
    /// the receive request to the peer. Draining members keep their flags
    /// and are not counted. It decides how many members carry traffic, not
    /// how traffic is split among them (that is the weight). Zero is off:
    /// every member keeps its candidate's preferences. Values above 100 make
    /// the target invalid. A changed value rewrites the standby flags of the
    /// existing members in place.
    pub primary_percent: u8,
}

/// Replacement thresholds for members of a group.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RotationPolicy {
    /// Replace when this member age is reached.
    pub max_age: Option<Duration>,
    /// Replace after handing this many bytes to the carrier.
    pub send_bytes: Option<u64>,
    /// Replace after receiving this many bytes.
    pub receive_bytes: Option<u64>,
}

/// A named pool with quotas and a replacement batch cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupTarget {
    /// Maximum logical members per replacement batch. An unset cap selects one.
    pub max_replace_batch: Option<NonZeroUsize>,
    /// Unique group identity for the session.
    pub id: String,
    /// Required members.
    pub quotas: Vec<MemberQuota>,
    /// Optional replacement thresholds.
    pub rotation: RotationPolicy,
}

/// Explicit make-before-break replacement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplaceIntent {
    /// Stable identity across target revisions.
    pub id: String,
    /// Members to replace.
    pub members: Vec<MemberId>,
    /// Minimum epoch of replacement Joins.
    pub min_epoch: u64,
    /// Observations relied on by a quality-driven replacement.
    pub observations: Vec<QualityReference>,
    /// Candidates the replacement may not use while their exclusions are active.
    pub avoid: Vec<CandidateAvoidance>,
}

/// Temporarily excludes a candidate from replacement starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateAvoidance {
    /// Registered candidate to exclude.
    pub candidate: CandidateId,
    /// Exclusion ends at this instant. None lasts while the intent is pending.
    pub until: Option<Instant>,
}

/// One version of a session's desired membership.
#[derive(Clone, Default)]
pub struct SessionTarget {
    /// Strictly increasing revision. Equal revisions are idempotent for identical content.
    pub revision: u64,
    /// Desired membership.
    pub groups: Vec<GroupTarget>,
    /// Explicit retirement and replacement requests.
    pub replace: Vec<ReplaceIntent>,
    /// Default credential for this operation, excluded from logs and cache keys.
    pub credential: Option<Arc<dyn crate::CarrierCredential>>,
}
impl fmt::Debug for SessionTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionTarget")
            .field("revision", &self.revision)
            .field("groups", &self.groups)
            .field("replace", &self.replace)
            .finish_non_exhaustive()
    }
}
impl PartialEq for SessionTarget {
    fn eq(&self, other: &Self) -> bool {
        self.revision == other.revision
            && self.groups == other.groups
            && self.replace == other.replace
            && match (&self.credential, &other.credential) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }
}
impl Eq for SessionTarget {}

impl SessionTarget {
    fn requires_members(&self) -> bool {
        !self.groups.is_empty() || !self.replace.is_empty()
    }

    fn renews_replacement(&self, next: &Self) -> bool {
        self.groups == next.groups
            && !self.replace.is_empty()
            && self.replace.len() == next.replace.len()
            && self.replace.iter().zip(&next.replace).all(|(old, new)| {
                old.id == new.id
                    && old.members == new.members
                    && old.min_epoch == new.min_epoch
                    && old.avoid == new.avoid
            })
    }

    fn validate<D: Driver>(&self, controller: &Controller<D>) -> Result<(), ControllerError> {
        let mut group_ids = HashSet::new();
        for group in &self.groups {
            if group.id.is_empty()
                || !group_ids.insert(&group.id)
                || group.rotation.max_age.is_some_and(|d| d.is_zero())
                || group.rotation.send_bytes == Some(0)
                || group.rotation.receive_bytes == Some(0)
            {
                return Err(ControllerError::Invalid("invalid group"));
            }
            let mut quota_ids = HashSet::new();
            for quota in &group.quotas {
                if quota.id.is_empty()
                    || !quota_ids.insert(&quota.id)
                    || quota.directions == Directions::NONE
                    || (quota.count != 0 && quota.candidates.is_empty())
                    || quota.primary_percent > 100
                {
                    return Err(ControllerError::Invalid("invalid quota"));
                }
                let mut candidate_ids = HashSet::new();
                for path in &quota.candidates {
                    let Some(&index) = controller.by_id.get(&path.id) else {
                        return Err(ControllerError::Invalid("unknown candidate"));
                    };
                    if !candidate_ids.insert(&path.id)
                        || !controller
                            .member_spec(index)
                            .expected()
                            .contains(quota.directions)
                    {
                        return Err(ControllerError::Invalid("invalid quota candidate layout"));
                    }
                }
            }
        }
        let mut intents = HashSet::new();
        let mut members = HashSet::new();
        for intent in &self.replace {
            if intent
                .observations
                .iter()
                .any(|input| !intent.members.contains(&input.member))
                || intent.id.is_empty()
                || intent.members.is_empty()
                || intent
                    .avoid
                    .iter()
                    .any(|a| !controller.by_id.contains_key(&a.candidate))
                || !intents.insert(&intent.id)
                || intent.members.iter().any(|id| !members.insert(id))
            {
                return Err(ControllerError::Invalid("invalid replacement"));
            }
        }
        Ok(())
    }
}

/// Policy for ranking eligible carriers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ChoicePolicy {
    /// Rank by configured priority and registration order.
    #[default]
    Static,
    /// Use the shared decayed score within a tier.
    D160,
}

/// Bounds actual controller work shared by all sessions in a domain.
///
/// The defaults allow 64 pending owners, 4 concurrent carrier openers
/// and 8 attachment reservations for cleanup.
#[derive(Debug, Clone)]
pub struct ControllerLimits {
    /// Number of openers that may be running together.
    pub concurrent_openers: NonZeroUsize,
    /// Maximum number of pending owners, including standalone opens.
    pub pending_owners: NonZeroUsize,
    /// Maximum number of attachments reserved for controller cleanup.
    pub cleanup_attachments: NonZeroUsize,
    /// Maximum duration of a pending attempt and its reservation.
    pub attempt_timeout: Duration,
}

impl Default for ControllerLimits {
    fn default() -> Self {
        Self {
            concurrent_openers: NonZeroUsize::new(4).unwrap(),
            pending_owners: NonZeroUsize::new(64).unwrap(),
            cleanup_attachments: NonZeroUsize::new(8).unwrap(),
            attempt_timeout: Duration::from_secs(10),
        }
    }
}

/// Domain, candidates and sharing configuration of a controller.
#[derive(Debug, Clone)]
pub struct ControllerOptions<D: Driver> {
    /// Process-local name of the isolated controller.
    pub domain: String,
    /// Candidates in deterministic registration order.
    pub candidates: Vec<Candidate<D>>,
    /// Candidate ranking policy.
    pub choice: ChoicePolicy,
    /// Minimum ratio of candidate to incumbent reliability for an automatic upgrade.
    pub upgrade_ratio: f64,
    /// Domain and attempt bounds.
    pub limits: ControllerLimits,
    /// Session and cache time domain.
    pub clock_domain: ClockDomain,
    /// Optional preconfigured shared cache.
    pub cache: Option<CarrierCache>,
    /// Earliest host start by candidate, in the controller clock domain.
    pub dial_after: BTreeMap<CandidateId, Instant>,
}

impl<D: Driver> ControllerOptions<D> {
    /// Defaults for a new isolated controller domain.
    #[must_use]
    pub fn new(domain: impl Into<String>, candidates: Vec<Candidate<D>>) -> Self {
        Self {
            domain: domain.into(),
            candidates,
            choice: ChoicePolicy::default(),
            upgrade_ratio: 1.25,
            limits: ControllerLimits::default(),
            clock_domain: ClockDomain::default(),
            cache: None,
            dial_after: BTreeMap::new(),
        }
    }
}

/// A controller operation failed before it could take effect.
#[derive(Debug)]
#[non_exhaustive]
pub enum ControllerError {
    /// Invalid registration, bounds or target.
    Invalid(&'static str),
    /// Session transport configuration is invalid.
    Config(InvalidConfig),
    /// Bootstrap candidates failed.
    Bootstrap(BootstrapError),
    /// Bootstrap could not start before the host's earliest candidate time.
    DialAfter(Instant),
    /// This process already has a controller for that domain.
    DomainInUse,
    /// The domain cannot accept another pending owner.
    QueueFull,
    /// Session, controller and cache must use the same clock domain.
    ClockDomainMismatch,
    /// Multipath capability is required for a maintained target.
    NotNegotiated,
    /// The session already has a controller binding.
    AlreadyManaged,
    /// The expected handle is no longer the current binding.
    StaleBinding,
    /// A relied-on quality observation is no longer valid.
    StaleDecision,
    /// The current target is newer or has different content.
    Conflict {
        /// Installed revision.
        revision: u64,
    },
    /// The controller or session has closed.
    Closed,
    /// An eligibility update of an older generation, or not after the
    /// last sequence of its generation.
    EligibilityOrder,
    /// A rekey or a claim names a candidate this controller does not have.
    NoEligibleCandidate,
    /// A claimed pipe is unknown or gone.
    Pipe(crate::PipeError),
    /// An unfinished capacity change occupies a claimed member
    /// ([`ChangeError::Capacity`]).
    Change(ChangeError),
}

impl fmt::Display for ControllerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session controller: {self:?}")
    }
}

impl std::error::Error for ControllerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(error) => Some(error),
            Self::Bootstrap(error) => Some(error),
            Self::Pipe(error) => Some(error),
            Self::Change(error) => Some(error),
            _ => None,
        }
    }
}

/// Why the current target cannot advance: one closed set with stable names
/// ([`ControllerBlock::name`]), the same in every binding. Suppression
/// counts and affinity blockers report the same set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ControllerBlock {
    /// `blocked_capacity`: the host or protocol has no room for another
    /// attachment.
    Capacity,
    /// `blocked_execution`: the domain has no free opener slot.
    Execution,
    /// `blocked_cleanup`: the domain has too few attachment cleanup permits.
    Cleanup,
    /// `queue_full`: the domain cannot accept another pending owner.
    QueueFull,
    /// `no_join_capacity`: no complete replacement fits the available Join
    /// headroom.
    NoJoinCapacity,
    /// `unauthorized`: authorization or the current directional topology
    /// excludes the requested directions.
    Unauthorized,
    /// `no_eligible_candidate`: no registered candidate can supply the
    /// required member.
    NoEligibleCandidate,
    /// `candidate_avoided`: every remaining candidate is avoided by a
    /// replace intent.
    CandidateAvoided,
    /// `cooling`: the candidate's ordinary cooldown is running; the next
    /// retry is known.
    Cooling,
    /// `recovery_wait`: the candidate waits for its recovery retry time; the
    /// next retry is known.
    RecoveryWait,
    /// `peer_retry`: an authenticated peer retry delay for the key is
    /// running; the next retry is known.
    PeerRetry,
    /// `refusal_backoff`: the peer's protocol Join refusal backoff is
    /// running; the next retry is known.
    RefusalBackoff,
    /// `dial_after`: the host requires a later start for the candidate.
    DialAfter,
    /// `in_flight`: further starts wait for the attempt in flight on the
    /// same key.
    InFlight,
    /// `confirmation`: a started member waits for confirmation.
    Confirmation,
    /// `stability`: a replacement waits for its new member to become stable.
    Stability,
    /// `coverage`: a proposed retirement would remove required coverage.
    Coverage,
    /// `epoch`: a change waits for the session's epoch to advance.
    Epoch,
    /// `stale_target`: a newer target revision superseded the work.
    StaleTarget,
    /// `stale_decision`: a quality-driven replacement needs fresh
    /// observations.
    StaleDecision,
    /// `deadline`: no time remains for an attempt.
    Deadline,
    /// `owner_closed`: the binding stopped or the controller no longer
    /// accepts work.
    OwnerClosed,
}

impl ControllerBlock {
    /// The reason's stable name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Capacity => "blocked_capacity",
            Self::Execution => "blocked_execution",
            Self::Cleanup => "blocked_cleanup",
            Self::QueueFull => "queue_full",
            Self::NoJoinCapacity => "no_join_capacity",
            Self::Unauthorized => "unauthorized",
            Self::NoEligibleCandidate => "no_eligible_candidate",
            Self::CandidateAvoided => "candidate_avoided",
            Self::Cooling => "cooling",
            Self::RecoveryWait => "recovery_wait",
            Self::PeerRetry => "peer_retry",
            Self::RefusalBackoff => "refusal_backoff",
            Self::DialAfter => "dial_after",
            Self::InFlight => "in_flight",
            Self::Confirmation => "confirmation",
            Self::Stability => "stability",
            Self::Coverage => "coverage",
            Self::Epoch => "epoch",
            Self::StaleTarget => "stale_target",
            Self::StaleDecision => "stale_decision",
            Self::Deadline => "deadline",
            Self::OwnerClosed => "owner_closed",
        }
    }

    /// The blocking reason of a failed candidate admission.
    #[must_use]
    pub const fn from_admission(reason: RetryAdmission) -> Self {
        match reason {
            RetryAdmission::AlreadyInFlight => Self::InFlight,
            RetryAdmission::RecoveryWait => Self::RecoveryWait,
            RetryAdmission::Cooling => Self::Cooling,
            RetryAdmission::PeerRetry => Self::PeerRetry,
            RetryAdmission::RefusalBackoff => Self::RefusalBackoff,
            RetryAdmission::DialAfter => Self::DialAfter,
            RetryAdmission::Coverage | RetryAdmission::ClaimOnly => Self::NoEligibleCandidate,
            RetryAdmission::Unauthorized => Self::Unauthorized,
            RetryAdmission::CandidateAvoided => Self::CandidateAvoided,
            RetryAdmission::Capacity => Self::Capacity,
            RetryAdmission::Deadline => Self::Deadline,
            RetryAdmission::Stale => Self::StaleTarget,
        }
    }

    /// Why work planned for target `revision` can no longer be applied:
    /// the binding stopped, or a newer target superseded it.
    const fn superseded(stopped: bool, current: u64, revision: u64) -> Option<Self> {
        if stopped {
            Some(Self::OwnerClosed)
        } else if current != revision {
            Some(Self::StaleTarget)
        } else {
            None
        }
    }
}

impl fmt::Display for ControllerBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl ControllerBlock {
    fn from_owner(error: &ControllerError) -> Self {
        match error {
            ControllerError::Closed => Self::OwnerClosed,
            _ => Self::QueueFull,
        }
    }
}

/// One unresolved quota in the currently observed target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaDeficit {
    /// Group identity.
    pub group: String,
    /// Quota identity.
    pub quota: String,
    /// Count of missing complete members.
    pub missing: usize,
}

/// Disposition of a member named by a replacement intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplacementOutcome {
    /// The member is present or its replacement still needs required coverage.
    Pending,
    /// The controller drained the member, it retired and required coverage is confirmed.
    Done,
    /// The member disappeared before the controller committed its replacement.
    Abandoned,
}

/// Why a member's replacement has its current disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplacementReason {
    /// The member still belongs to the session.
    Present,
    /// Graceful removal has started.
    Draining,
    /// The member retired and required coverage is missing.
    AwaitingCoverage,
    /// The controller retired the member and required coverage is confirmed.
    Retired,
    /// The member left without the binding committing its retirement.
    Gone,
}

/// A target's replacement feedback, in intent and member order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReplacementState {
    /// Stable intent identity.
    pub intent: String,
    /// Original member.
    pub member: MemberId,
    /// Current disposition.
    pub outcome: ReplacementOutcome,
    /// Reason for the current disposition.
    pub reason: ReplacementReason,
}

fn replacement_states(
    target: &SessionTarget,
    members: &[MemberSnapshot],
    capacity: CapacitySnapshot<()>,
    replaced: &BTreeSet<MemberId>,
) -> Vec<ReplacementState> {
    target
        .replace
        .iter()
        .flat_map(|intent| {
            intent.members.iter().map(|&member| {
                use ReplacementOutcome::{Abandoned, Done, Pending};
                use ReplacementReason::{AwaitingCoverage, Draining, Gone, Present, Retired};
                let (outcome, reason) = if let Some(m) = members.iter().find(|m| m.id == member) {
                    (Pending, if m.draining { Draining } else { Present })
                } else if !replaced.contains(&member) {
                    (Abandoned, Gone)
                } else if !capacity.covered.contains(capacity.required) {
                    (Pending, AwaitingCoverage)
                } else {
                    (Done, Retired)
                };
                ReplacementState {
                    intent: intent.id.clone(),
                    member,
                    outcome,
                    reason,
                }
            })
        })
        .collect()
}

/// A candidate's place in the controller order without admission.
type OrderKey = (bool, u64, std::cmp::Reverse<u64>, usize);

/// The controller order of a candidate registered at `index`: standby
/// last, then tier, then descending score where `score` ranks (D160), then
/// registration order.
fn order_key(standby: bool, tier: u64, score: Option<f64>, index: usize) -> OrderKey {
    (
        standby,
        tier,
        std::cmp::Reverse(score.map_or(0, score_order)),
        index,
    )
}

/// The score part of the automatic upgrade gate: at least three settled
/// handshakes and an upgrade score of at least `floor`, the incumbent's
/// upgrade score times the upgrade ratio. Starts check pending retries
/// through admission; the role swap, which starts nothing, checks them
/// itself.
fn upgrade_score_passes(score: &super::cache::CarrierRank, floor: f64) -> bool {
    score.attempts >= 3 && score.reliability >= floor
}

/// Latest progress from the controller.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ControllerSnapshot {
    evidence: Arc<[QualityReference]>,
    /// Session-local identity of the binding.
    pub generation: u64,
    /// Generation replaced by this binding, when installed by takeover.
    pub predecessor: Option<u64>,
    /// Installed target revision.
    pub revision: u64,
    /// Core capacity and coverage.
    pub capacity: CapacitySnapshot<()>,
    /// Core member table.
    pub members: Vec<MemberSnapshot>,
    /// Per-attachment health and quality at the same owner observation as the member table.
    pub paths: Vec<crate::PipeStats>,
    /// Deficits in deterministic group and quota order.
    pub deficits: Vec<QuotaDeficit>,
    /// Current outcome of each member named by a replacement intent.
    pub replacements: Vec<ReplacementState>,
    /// Openers in this binding.
    pub attempts: Vec<crate::AttemptId>,
    /// The most recent terminal attempt observed by the controller.
    pub last_attempt: Option<crate::AttemptResult>,
    /// Current blocked reason, if any.
    pub blocked: Option<ControllerBlock>,
    /// Earliest time-based eligibility change.
    pub next_retry: Option<Instant>,
    /// Actual opener calls retaining a shared host work slot.
    pub host_calls_in_flight: usize,
    /// Attachments retaining cleanup permits from this binding.
    pub cleanup_in_flight: usize,
    /// Opener work slots charged to the domain.
    pub domain_openers: usize,
    /// Cleanup permits charged to the domain.
    pub domain_cleanup: usize,
    /// Quotas with carrier affinity, in deterministic group and quota order.
    pub affinity: Vec<QuotaAffinityView>,
    /// Anchor changes of this binding, by cause.
    pub affinity_switches: AffinitySwitches,
    /// Each quota with a primary percent: its primary and standby members as
    /// last applied, in deterministic group and quota order.
    pub roles: Vec<QuotaRoles>,
}

static DOMAINS: std::sync::LazyLock<Mutex<BTreeMap<String, Weak<Domain>>>> =
    std::sync::LazyLock::new(Mutex::default);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A binding's host start inputs: the candidates' `DialAfter` times and
/// the direction degradation.
#[derive(Clone, Default)]
pub(super) struct DialSchedule(
    Arc<Mutex<BTreeMap<CandidateId, Instant>>>,
    Arc<Mutex<eligibility::Eligibility>>,
);

impl DialSchedule {
    pub(super) fn from_options(options: BTreeMap<CandidateId, Instant>) -> Self {
        Self(Arc::new(Mutex::new(options)), Arc::default())
    }

    /// A copy for a new binding: the `DialAfter` times carry over, the
    /// degradation facts start empty.
    fn independent(&self) -> Self {
        Self::from_options(lock(&self.0).clone())
    }

    /// Resolves the degradation for one planning pass on the session's
    /// current evidence.
    fn resolve_degradation(
        &self,
        session: crate::SessionId,
        capacity: CapacitySnapshot<()>,
        (members, stats): (&[MemberSnapshot], &[crate::PipeStats]),
        now: Instant,
    ) {
        let current = |candidate: &CandidateId, reference: &QualityReference| {
            reference.valid(session, capacity, members, stats, now)
                && members
                    .iter()
                    .any(|m| m.id == reference.member && m.candidate.as_ref() == Some(candidate))
        };
        lock(&self.1).resolve(&eligibility::Evidence {
            now,
            scope: (capacity.policy_revision, capacity.auth_generation),
            current: &current,
        });
    }

    #[cfg(test)]
    pub(super) fn degrade(&self, candidate: &CandidateId, directions: Directions, end: Instant) {
        lock(&self.1).degrade(candidate, directions, end);
    }

    /// When `candidate` stays degraded in one of `directions`.
    fn degraded_until(&self, candidate: &CandidateId, directions: Directions) -> Option<Instant> {
        lock(&self.1).degraded_until(candidate, directions)
    }

    pub(super) fn blocked(&self, candidate: &CandidateId, now: Instant) -> Option<Instant> {
        lock(&self.0)
            .get(candidate)
            .copied()
            .filter(|&deadline| now < deadline)
    }

    pub(super) fn gate(&self, candidate: &CandidateId) -> DialGate {
        DialGate {
            schedule: self.clone(),
            candidate: candidate.clone(),
            recovery_cutoff: None,
            recovery_stagger: None,
            degradation: Directions::NONE,
        }
    }

    pub(super) fn set(&self, candidate: CandidateId, at: Option<Instant>) {
        let mut times = lock(&self.0);
        if let Some(at) = at {
            times.insert(candidate, at);
        } else {
            times.remove(&candidate);
        }
    }
}

#[derive(Clone)]
pub(super) struct DialGate {
    schedule: DialSchedule,
    candidate: CandidateId,
    recovery_cutoff: Option<Instant>,
    recovery_stagger: Option<Instant>,
    /// The directions an ordinary start through this gate needs, whose
    /// degradation holds it.
    degradation: Directions,
}

impl DialGate {
    pub(super) fn blocked(&self, now: Instant) -> Option<Instant> {
        self.schedule.blocked(&self.candidate, now)
    }

    /// The latest recovery start that still leaves a full attempt before a
    /// suspended session's grace expires. It caps the shared cadence wait.
    pub(super) const fn recovery_cutoff(&self) -> Option<Instant> {
        self.recovery_cutoff
    }

    /// What a start through this gate is, for its suppression count.
    pub(super) const fn start_kind(&self, recovery: bool) -> super::cache::StartKind {
        super::cache::StartKind::of(recovery, self.recovery_cutoff, self.recovery_stagger)
    }

    /// Sets a recovery start's cutoff and its race stagger, the time it
    /// may start after the previous recovery start.
    const fn with_recovery(mut self, cutoff: Option<Instant>, stagger: Option<Instant>) -> Self {
        self.recovery_cutoff = cutoff;
        self.recovery_stagger = stagger;
        self
    }

    /// Sets the directions an ordinary start through this gate needs.
    pub(super) const fn with_degradation(mut self, directions: Directions) -> Self {
        self.degradation = directions;
        self
    }

    /// When the degradation of a needed direction ends, while it holds an
    /// ordinary start; hard recovery only ranks by it.
    pub(super) fn degraded(&self, recovery: bool, now: Instant) -> Option<Instant> {
        if recovery {
            return None;
        }
        self.schedule
            .degraded_until(&self.candidate, self.degradation)
            .filter(|&end| now < end)
    }
}

#[derive(Debug, Clone)]
/// A domain controller that can establish and manage multiple sessions.
///
/// Register each carrier mode as a [`Candidate`] with its identity, kind
/// and opener. [`Self::open`] establishes the first carrier and
/// [`Self::manage`] takes over maintenance of a live multipath session.
/// Submit [`SessionTarget`] revisions to grow or replace members. The
/// controller protects direction coverage and shares retry admission across
/// its sessions under [`ControllerOptions::limits`]. Persist carrier
/// history between processes with [`CarrierCache::export`] and
/// [`CarrierCache::import`].
pub struct SessionController<D: Driver>(Arc<Controller<D>>);

struct Controller<D: Driver> {
    /// Candidate identities by registration index; the cache keys, the only
    /// mutable part of a registration, live in `source`'s registry.
    by_id: BTreeMap<CandidateId, usize>,
    ids: Vec<CandidateId>,
    source: Arc<ChoiceSource<D>>,
    dial_after: DialSchedule,
    domain: Arc<Domain>,
    clock: ClockDomain,
    cache: CarrierCache,
    choice: ChoicePolicy,
    upgrade_ratio: f64,
    timeout: Duration,
    closed: watch::Sender<bool>,
    bindings: watch::Sender<usize>,
    registration: Mutex<()>,
    /// The live bindings, for a rekey to reach their recovery demand.
    bound: Mutex<Vec<Weak<Binding<D>>>>,
    /// A fixture's hold of the next takeover after its provisional domain
    /// admission, before its commit (feature `test-hooks`).
    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    takeover_hold: Mutex<Option<Arc<FixtureHold>>>,
}

/// A point where a fixture holds a controller call until released
/// (feature `test-hooks`). The call blocks its thread there.
#[cfg(all(feature = "test-hooks", feature = "tokio"))]
#[derive(Debug, Default)]
pub struct FixtureHold {
    state: Mutex<(bool, bool)>,
    changed: std::sync::Condvar,
}

#[cfg(all(feature = "test-hooks", feature = "tokio"))]
impl FixtureHold {
    /// Whether a call is waiting at the hold.
    #[must_use]
    pub fn reached(&self) -> bool {
        lock(&self.state).0
    }

    /// Lets the held call go on; later calls pass.
    pub fn release(&self) {
        lock(&self.state).1 = true;
        self.changed.notify_all();
    }

    fn wait(&self) {
        let mut state = lock(&self.state);
        state.0 = true;
        while !state.1 {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

impl<D: Driver> fmt::Debug for Controller<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Controller")
            .field("candidates", &self.by_id)
            .finish_non_exhaustive()
    }
}

impl<D: Driver> SessionController<D> {
    /// Creates a controller and binds its candidates and cache to the domain.
    ///
    /// # Errors
    ///
    /// Rejects duplicate identities, conflicting domain bindings and invalid options.
    pub fn new(options: ControllerOptions<D>) -> Result<Self, ControllerError> {
        if !options.upgrade_ratio.is_finite() || options.upgrade_ratio <= 1.0 {
            return Err(ControllerError::Invalid("invalid upgrade ratio"));
        }
        if options.domain.is_empty()
            || options.limits.attempt_timeout.is_zero()
            || options.limits.attempt_timeout > crate::proto::session::MAX_JOIN_TIMEOUT
        {
            return Err(ControllerError::Invalid("invalid domain or limits"));
        }
        let mut by_id = BTreeMap::new();
        let mut ids = Vec::new();
        for (index, candidate) in options.candidates.iter().enumerate() {
            let id = &candidate.id;
            let key = candidate.key();
            if id.0.is_empty()
                || key.is_empty()
                || by_id.insert(id.clone(), index).is_some()
                || candidate.layout.is_empty()
                || candidate.layout.len() > options.limits.cleanup_attachments.get()
                || candidate
                    .layout
                    .iter()
                    .any(|a| a.directions == Directions::NONE || a.options.validate().is_err())
            {
                return Err(ControllerError::Invalid("invalid candidate registration"));
            }
            ids.push(id.clone());
        }
        if options.dial_after.keys().any(|id| !by_id.contains_key(id)) {
            return Err(ControllerError::Invalid("unknown DialAfter candidate"));
        }
        let cache = match options.cache {
            Some(cache) if *cache.clock_domain() != options.clock_domain => {
                return Err(ControllerError::ClockDomainMismatch);
            }
            Some(cache) => cache,
            None => {
                let mut config = CarrierCacheConfig::default();
                config.clock_domain.clone_from(&options.clock_domain);
                if options.choice == ChoicePolicy::Static {
                    config.backoff = crate::Backoff::default();
                }
                CarrierCache::new(config).map_err(ControllerError::Config)?
            }
        };
        let mut domains = lock(&DOMAINS);
        domains.retain(|_, current| current.strong_count() != 0);
        if domains
            .get(&options.domain)
            .and_then(Weak::upgrade)
            .is_some_and(|domain| !domain.released())
        {
            return Err(ControllerError::DomainInUse);
        }
        let dial_after = DialSchedule::from_options(options.dial_after);
        let domain = Domain::new(options.limits.clone());
        let source = Arc::new(ChoiceSource::new(
            options.candidates.clone(),
            options.choice == ChoicePolicy::D160,
            cache.clone(),
            options.limits.attempt_timeout,
            dial_after.clone(),
        ));
        let controller = Arc::new(Controller {
            by_id,
            ids,
            source,
            dial_after,
            domain,
            clock: options.clock_domain,
            cache,
            choice: options.choice,
            upgrade_ratio: options.upgrade_ratio,
            timeout: options.limits.attempt_timeout,
            closed: watch::Sender::new(false),
            bindings: watch::Sender::new(0),
            registration: Mutex::new(()),
            bound: Mutex::new(Vec::new()),
            #[cfg(all(feature = "test-hooks", feature = "tokio"))]
            takeover_hold: Mutex::new(None),
        });
        domains.insert(options.domain, Arc::downgrade(&controller.domain));
        Ok(Self(controller))
    }

    /// Establishes a session and applies its initial target.
    ///
    /// # Errors
    ///
    /// Returns a registration, bootstrap or capability error.
    pub(super) async fn open_async(
        &self,
        mut config: Config,
        target: SessionTarget,
    ) -> Result<(Session<D>, Option<SessionControl<D>>), ControllerError> {
        target.validate(&self.0)?;
        if config.runtime.clock_domain != ClockDomain::default()
            && config.runtime.clock_domain != self.0.clock
        {
            return Err(ControllerError::ClockDomainMismatch);
        }
        config.runtime.clock_domain.clone_from(&self.0.clock);
        config.validate().map_err(ControllerError::Config)?;
        config.security.early_data = crate::EarlyData::default();
        let config = Arc::new(config);
        let owner = self.0.domain.owner();
        owner.enqueue()?;
        let mut trials = BootstrapError::default();
        let mut closed = self.0.closed.subscribe();
        let established = tokio::select! {
            biased;
            _ = closed.wait_for(|&closed| closed) => return Err(ControllerError::Closed),
            result = self.0.source.race_bootstrap(&config,target.credential.clone(), &owner, &mut trials) => result,
        };
        let Some((index, session, sequence)) = established else {
            if trials.results.is_empty()
                && let Some(next) = self.0.source.next_dial_after()
            {
                return Err(ControllerError::DialAfter(next));
            }
            return Err(ControllerError::Bootstrap(trials));
        };
        let candidate = self.0.candidate(index);
        session.seed_attempts(sequence);
        session.report_carrier(
            &trials.results,
            Some((candidate.kind(), candidate.variant().cloned())),
        );
        if session.info().multipath != Multipath::InUse {
            if target.requires_members() {
                session.abort_op(crate::VarInt::from_u32(0), b"");
                return Err(ControllerError::NotNegotiated);
            }
            return Ok((session, None));
        }
        let first = MemberClaim::new(self.0.id(index).clone(), [PipeId(0)]);
        match self.bind(&session, target, Some(owner), None, &[first]) {
            Ok(control) => Ok((session, Some(control))),
            Err(error) => {
                session.abort_op(crate::VarInt::from_u32(0), b"");
                Err(error)
            }
        }
    }

    /// Attaches a controller to a session. `claims` attributes pipes it did
    /// not open in the same step, so that its first plan already counts
    /// them. Every other pipe stays with the host.
    ///
    /// # Errors
    ///
    /// Rejects invalid claims, targets or bindings; the session stays
    /// unmanaged and its members unchanged.
    pub fn manage(
        &self,
        session: &Session<D>,
        target: SessionTarget,
        claims: &[MemberClaim],
    ) -> Result<SessionControl<D>, ControllerError> {
        if session.info().multipath != Multipath::InUse {
            return Err(ControllerError::NotNegotiated);
        }
        self.bind(session, target, None, None, claims)
    }

    /// Atomically replaces a binding. `claims` applies as in
    /// [`Self::manage`]; members the previous controller owned keep their
    /// candidate without one.
    ///
    /// # Errors
    ///
    /// Rejects stale bindings and invalid claims or targets; the previous
    /// binding stays in charge.
    pub fn take_over(
        &self,
        previous: &SessionControl<D>,
        target: SessionTarget,
        claims: &[MemberClaim],
    ) -> Result<SessionControl<D>, ControllerError> {
        // A fixture holds the takeover after its provisional admission to
        // the new domain, before the commit that compares the binding.
        #[cfg(all(feature = "test-hooks", feature = "tokio"))]
        let owner = match lock(&self.0.takeover_hold).take() {
            Some(hold) => {
                let owner = self.0.domain.owner();
                owner.enqueue()?;
                hold.wait();
                Some(owner)
            }
            None => None,
        };
        #[cfg(not(all(feature = "test-hooks", feature = "tokio")))]
        let owner = None;
        let _install = lock(&previous.0.install);
        let session = previous
            .0
            .session
            .upgrade()
            .ok_or(ControllerError::StaleBinding)?;
        self.bind(&session, target, owner, Some(&previous.0), claims)
    }

    fn bind(
        &self,
        session: &Session<D>,
        target: SessionTarget,
        owner: Option<Owner>,
        previous: Option<&Binding<D>>,
        claims: &[MemberClaim],
    ) -> Result<SessionControl<D>, ControllerError> {
        target.validate(&self.0)?;
        if session.info().clock_domain != self.0.clock {
            return Err(ControllerError::ClockDomainMismatch);
        }
        let _registration = lock(&self.0.registration);
        if *self.0.closed.borrow() {
            return Err(ControllerError::Closed);
        }
        let owner = if let Some(owner) = owner {
            owner
        } else {
            let owner = self.0.domain.owner();
            owner.enqueue()?;
            owner
        };

        let (generation, capacity, members, paths) = session.command(|state| {
            // One table for the whole binding decision.
            let table = self.0.source.registry();
            if state.core.error().is_some() {
                return Err(ControllerError::Closed);
            }
            let capacity = state.capacity();
            let members = state.core.members();
            if target
                .replace
                .iter()
                .any(|intent| !intent.observations.is_empty())
            {
                return Err(ControllerError::StaleDecision);
            }
            let changes = &mut state.control.get_or_insert_default().changes;
            if let Some(old) = previous {
                if changes.controller.map(|stamp| stamp.0) != Some(old.generation) {
                    return Err(ControllerError::StaleBinding);
                }
                if Arc::ptr_eq(&old.controller, &self.0) {
                    return Err(ControllerError::Invalid("cannot take over own binding"));
                }
            } else if changes.controller.is_some() {
                return Err(ControllerError::AlreadyManaged);
            }
            let pool = state.control.as_ref().expect("prepared control");
            for member in &members {
                if let Some(index) = member
                    .candidate
                    .as_ref()
                    .and_then(|id| self.0.by_id.get(id))
                    && pool
                        .origins
                        .get(&member.id)
                        .is_some_and(|old| !old.same_candidate(&MemberOrigin::of(&table[*index])))
                {
                    return Err(ControllerError::Invalid("live candidate identity changed"));
                }
            }
            self.0.check_envelope(&target, capacity)?;
            let changes = &mut state.control.as_mut().expect("prepared control").changes;
            let generation = changes
                .generation
                .checked_add(1)
                .ok_or(ControllerError::Invalid("binding generation exhausted"))?;
            let claims = self.0.check_claims(&table, state, claims, true)?;
            // Everything is checked: from here on nothing fails.
            let changes = &mut state.control.as_mut().expect("prepared control").changes;
            changes.generation = generation;
            changes.controller = Some((generation, target.revision));
            let mut demand = RecoveryDemand::new(&self.0, &table, owner.starts.clone());
            demand.refresh(capacity, &state.core);
            if let Some(old) = previous
                && old.controller.cache.shares_history(&self.0.cache)
            {
                // A successor that keeps the groups and the replace policy
                // takes over the demand's opportunities; one that changes
                // either starts new ones.
                let prior = old.target.borrow();
                if prior.groups == target.groups && prior.replace == target.replace {
                    owner.starts.inherit(&old.owner.starts);
                }
            }
            state.control.as_mut().expect("installed control").demand = Some(demand);
            let outage = super::cache::OutageLog::new(self.0.cache.clone());
            let next = ControllerFeedback {
                sources: self
                    .0
                    .by_id
                    .iter()
                    .map(|(id, &index)| {
                        (
                            id.clone(),
                            self.0.source.feedback(&table[index]).with_outage(&outage),
                        )
                    })
                    .collect(),
                members: BTreeMap::new(),
                outage,
            };
            state.transfer_controller_feedback(Some(next));
            if let Some(old) = previous {
                old.revoke();
                super::capacity_change::invalidate_batches(
                    state,
                    target.revision,
                    true,
                    state.now(),
                );
            }
            // The previous binding has withdrawn its changes by now.
            apply_claims(state, claims);
            state.enroll_confirmed_members(None);
            let (capacity, members) = (state.capacity(), state.core.members());
            state.app_event(crate::SessionEvent::TargetChanged {
                generation,
                revision: target.revision,
                initial: true,
                predecessor: previous.map(|old| old.generation),
            });
            state.notify_capacity_change();
            Ok((generation, capacity, members, state.control_paths()))
        })?;
        self.0.bindings.send_modify(|count| *count += 1);
        let predecessor = previous.map(|old| old.generation);
        let (domain_openers, domain_cleanup) = self.0.domain.usage();
        let (host_calls_in_flight, cleanup_in_flight) = owner.usage();
        let snapshot = ControllerSnapshot {
            evidence: evidence::capture(
                session.id(),
                (generation, target.revision),
                capacity,
                &members,
                &paths,
            ),
            generation,
            predecessor,
            revision: target.revision,
            capacity,
            replacements: replacement_states(&target, &members, capacity, &BTreeSet::new()),
            members,
            paths,
            deficits: Vec::new(),
            attempts: Vec::new(),
            last_attempt: None,
            blocked: None,
            next_retry: None,
            host_calls_in_flight,
            cleanup_in_flight,
            domain_openers,
            domain_cleanup,
            affinity: Vec::new(),
            affinity_switches: AffinitySwitches::default(),
            roles: Vec::new(),
        };
        let state = Arc::new(Binding {
            generation,
            predecessor,
            controller: self.0.clone(),
            owner,
            session: session.downgrade(),
            target: watch::Sender::new(target),
            dial_after: self.0.dial_after.independent(),
            stop: watch::Sender::new(false),
            done: watch::Sender::new(false),
            snapshot: watch::Sender::new(snapshot),
            install: Mutex::new(()),
            affinity: Mutex::default(),
            roles: Mutex::default(),
            replaced: Mutex::default(),
            #[cfg(test)]
            passes: crate::atomic::AtomicU64::new(0),
            #[cfg(test)]
            role_notices: crate::atomic::AtomicU64::new(0),
        });
        {
            let mut bound = lock(&self.0.bound);
            bound.retain(|binding| binding.strong_count() != 0);
            bound.push(Arc::downgrade(&state));
        }
        D::spawn_join(session.shared(), reconcile(state.clone()));
        Ok(SessionControl(state))
    }

    /// Moves registered candidates to new cache keys, for example after a
    /// network change. A key names the experience namespace (score,
    /// cooldown, retry cadence, history) used for the future decisions of
    /// every session this controller serves; it is not the candidate's
    /// identity. Members and attempts keep the key they were started or
    /// bound with, and their feedback is charged to it; the recovery demand
    /// of each bound session moves to the new keys. The update is atomic.
    ///
    /// # Errors
    ///
    /// [`ControllerError::NoEligibleCandidate`] names an unregistered
    /// candidate, [`ControllerError::Invalid`] an empty key, and
    /// [`ControllerError::Closed`] a closed controller; nothing changes.
    pub fn rekey_candidates(
        &self,
        keys: BTreeMap<CandidateId, String>,
    ) -> Result<(), ControllerError> {
        let mut changes = Vec::with_capacity(keys.len());
        for (id, key) in keys {
            let &index = self
                .0
                .by_id
                .get(&id)
                .ok_or(ControllerError::NoEligibleCandidate)?;
            if key.is_empty() {
                return Err(ControllerError::Invalid("empty cache key"));
            }
            changes.push((index, Arc::<str>::from(key)));
        }
        let _registration = lock(&self.0.registration);
        if *self.0.closed.borrow() {
            return Err(ControllerError::Closed);
        }
        self.0.source.rekey(&changes);
        let table = self.0.source.registry();
        let bound: Vec<_> = {
            let mut bound = lock(&self.0.bound);
            bound.retain(|binding| binding.strong_count() != 0);
            bound.iter().filter_map(Weak::upgrade).collect()
        };
        for binding in bound {
            let Some(session) = binding.session.upgrade() else {
                continue;
            };
            session.command(|state| state.rekey_controller_demand(&binding, &table));
            // The planner reads the new keys on its next pass.
            binding.target.send_modify(|_| {});
        }
        Ok(())
    }

    /// Stops this controller and all of its bindings.
    pub fn close(&self) {
        let _registration = lock(&self.0.registration);
        self.0.closed.send_replace(true);
        self.0.domain.close();
    }

    /// Waits until the controller has been closed.
    pub async fn done(&self) {
        let _ = self.0.closed.subscribe().wait_for(|&closed| closed).await;
        let _ = self
            .0
            .bindings
            .subscribe()
            .wait_for(|&count| count == 0)
            .await;
        let mut changed = self.0.domain.subscribe();
        while !self.0.domain.idle() {
            let _ = changed.changed().await;
        }
    }
}

#[cfg(all(feature = "test-hooks", feature = "tokio"))]
impl<D: Driver> SessionController<D> {
    pub(crate) fn fixture_permits(&self) -> PermitProbe {
        PermitProbe::new(&self.0.domain)
    }

    pub(crate) fn fixture_domain(&self) -> DomainView {
        self.0.domain.fixture_view()
    }

    pub(crate) fn fixture_hold_takeover(&self) -> Arc<FixtureHold> {
        let hold = Arc::new(FixtureHold::default());
        *lock(&self.0.takeover_hold) = Some(hold.clone());
        hold
    }

    pub(crate) fn fixture_hold_grants(&self, held: bool) {
        self.0.domain.fixture_hold_grants(held);
    }
}

#[cfg(all(feature = "test-hooks", feature = "tokio"))]
impl<D: Driver> Session<D> {
    pub(crate) fn fixture_controller_binding(&self) -> Option<(u64, u64)> {
        self.command(|state| {
            state
                .control
                .as_ref()
                .and_then(|control| control.changes.controller)
        })
    }
}

#[cfg(feature = "tokio")]
impl SessionController<super::tokio::Tokio> {
    #[cfg(feature = "test-hooks")]
    pub(crate) fn fixture_ranking(&self) -> Vec<CandidateId> {
        self.0.source.fixture_ranking()
    }

    /// Establishes and manages an asynchronous session.
    ///
    /// # Errors
    ///
    /// Returns the target, admission or transport error.
    pub async fn open(
        &self,
        config: Config,
        target: SessionTarget,
    ) -> Result<
        (
            super::tokio::Session,
            Option<crate::control::SessionControl>,
        ),
        ControllerError,
    > {
        self.open_async(config, target).await
    }
}

struct Binding<D: Driver> {
    generation: u64,
    predecessor: Option<u64>,
    controller: Arc<Controller<D>>,
    owner: Owner,
    session: WeakSession<D>,
    target: watch::Sender<SessionTarget>,
    dial_after: DialSchedule,
    stop: watch::Sender<bool>,
    done: watch::Sender<bool>,
    snapshot: watch::Sender<ControllerSnapshot>,
    install: Mutex<()>,
    /// Quota anchors; changed only under the session owner.
    affinity: Mutex<affinity::Anchors>,
    /// The roles last applied to the members of each quota with a primary
    /// percent, by group and quota.
    roles: Mutex<BTreeMap<(String, String), roles::Applied>>,
    replaced: Mutex<BTreeSet<MemberId>>,
    /// Passes of the reconcile loop, for tests that bound its wakeups.
    #[cfg(test)]
    passes: crate::atomic::AtomicU64,
    /// Capacity notifications of role flips, for tests that count them.
    #[cfg(test)]
    role_notices: crate::atomic::AtomicU64,
}

/// The optional controller binding of an established session.
#[derive(Clone)]
pub struct SessionControl<D: Driver>(Arc<Binding<D>>);

impl<D: Driver> fmt::Debug for SessionControl<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionControl")
            .field("revision", &self.0.target.borrow().revision)
            .finish_non_exhaustive()
    }
}

impl<D: Driver> SessionControl<D> {
    /// Accepts a degradation end time for `candidate` in `directions`
    /// under the session's current scope, as an accepted eligibility
    /// update would, without its evidence check.
    #[cfg(all(test, feature = "tokio"))]
    pub(in crate::driver) fn accept_degradation(
        &self,
        candidate: &CandidateId,
        directions: Directions,
        end: Instant,
    ) {
        let session = self.0.session.upgrade().expect("live session");
        let capacity = session.shared().lock().capacity();
        let scope = (capacity.policy_revision, capacity.auth_generation);
        lock(&self.0.dial_after.1).accept_end(candidate, directions, (end, scope));
    }

    /// Installs one coherent new target revision.
    ///
    /// While a capacity change that the host began is unfinished, the
    /// controller still opens missing members, but begins to drain only those
    /// that a [`ReplaceIntent`] names; a replacement already under way goes
    /// on. It plans again once that change commits or rolls back.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid or conflicting targets or a stopped binding.
    pub fn set_target(&self, target: SessionTarget) -> Result<(), ControllerError> {
        let _install = lock(&self.0.install);
        target.validate(&self.0.controller)?;
        if *self.0.stop.borrow() {
            return Err(ControllerError::StaleBinding);
        }
        if *self.0.controller.closed.borrow() {
            return Err(ControllerError::Closed);
        }
        let current = self.0.target.borrow();
        if *current == target {
            return Ok(());
        }
        let revision = current.revision;
        if target.revision <= revision {
            return Err(ControllerError::Conflict { revision });
        }
        let renews_replacement = current.renews_replacement(&target);
        drop(current);
        let session = self.0.session.upgrade().ok_or(ControllerError::Closed)?;
        session.command(|state| {
            if !state.controller_current((self.0.generation, revision)) {
                return Err(ControllerError::StaleBinding);
            }
            self.0
                .controller
                .check_envelope(&target, state.capacity())?;
            if !target.accepts_evidence(state, self.0.generation, revision) {
                self.0.suppress_stale(&target, &state.core.members());
                return Err(ControllerError::StaleDecision);
            }
            self.0.owner.enqueue()?;
            state
                .control
                .as_mut()
                .expect("installed control")
                .changes
                .controller = Some((self.0.generation, target.revision));
            if renews_replacement {
                super::capacity_change::renew_confirmed_replacement(
                    state,
                    self.0.generation,
                    revision,
                    target.revision,
                );
            }
            super::capacity_change::invalidate_batches(
                state,
                target.revision,
                true,
                self.0.controller.clock.now(),
            );
            state.app_event(crate::SessionEvent::TargetChanged {
                generation: self.0.generation,
                revision: target.revision,
                initial: false,
                predecessor: None,
            });
            self.0.owner.starts.prepare(target.revision);
            lock(&self.0.replaced)
                .retain(|id| target.replace.iter().any(|r| r.members.contains(id)));
            self.0.target.send_replace(target);
            state.notify_capacity_change();
            Ok(())
        })
    }

    /// Attributes pipes the controller did not open to one of its
    /// candidates, for example one the host added after the binding. The
    /// member counts from the next plan on. An attempt already running for
    /// the same quota goes on; a member beyond the quota drains as usual.
    ///
    /// Claiming a member that has the candidate sets its
    /// [`keep`](MemberClaim::keep), and changes nothing when that is the
    /// same. Keeping a member withdraws an unfinished change of this
    /// controller that is going to drain it.
    ///
    /// # Errors
    ///
    /// Nothing changes. [`ControllerError::NoEligibleCandidate`] for an
    /// unregistered candidate; [`ControllerError::Pipe`] with
    /// [`PipeError::UnknownPipe`](crate::PipeError::UnknownPipe) for a pipe
    /// that is unknown or gone; [`ControllerError::Change`] with
    /// [`ChangeError::Capacity`] while an unfinished capacity change added
    /// the member or is going to drain it, so that the claim can be repeated
    /// once the change ended (for a member that has the candidate, a change
    /// of this controller that is going to drain it does not count);
    /// [`ControllerError::StaleDecision`] for a member that got the candidate
    /// under a different registration;
    /// [`ControllerError::Invalid`] for any other claim that does not hold
    /// (see [`MemberClaim`]); [`ControllerError::StaleBinding`] or
    /// [`ControllerError::Closed`] as for any change.
    pub fn claim(&self, claim: &MemberClaim) -> Result<(), ControllerError> {
        let controller = &self.0.controller;
        self.move_members(|state| {
            let table = controller.source.registry();
            let claims =
                controller.check_claims(&table, state, std::slice::from_ref(claim), false)?;
            let changed = apply_claims(state, claims);
            if changed {
                state.enroll_confirmed_members(None);
            }
            Ok(changed)
        })
    }

    /// Returns an attributed member to the host. It keeps its pipes, its
    /// member ID, its age and the pipe settings in force; it loses its
    /// candidate and [`keep`](MemberClaim::keep). Its health feedback ends
    /// without counting a fault, its rotation limits end, and the quota it
    /// filled is filled again. An unfinished change of this controller that
    /// is going to drain the member is withdrawn. Unclaiming a member without
    /// a candidate changes nothing.
    ///
    /// # Errors
    ///
    /// Nothing changes. [`ControllerError::Change`] with
    /// [`ChangeError::UnknownMember`] for a member that is unknown or gone,
    /// or with [`ChangeError::Capacity`] while an unfinished capacity change
    /// added the member or one of the host is going to drain it;
    /// [`ControllerError::Invalid`] for a draining member;
    /// [`ControllerError::StaleBinding`] or [`ControllerError::Closed`] as
    /// for any change.
    pub fn unclaim(&self, member: MemberId) -> Result<(), ControllerError> {
        self.move_members(|state| {
            let members = state.core.members();
            let Some(found) = members.iter().find(|m| m.id == member) else {
                return Err(ControllerError::Change(ChangeError::UnknownMember(member)));
            };
            if found.candidate.is_none() {
                return Ok(false);
            }
            claims::check_movable(state, found)?;
            let at = state.now();
            super::capacity_change::withdraw_drains(state, member, at);
            state.end_member_feedback(member);
            state.core.unclaim_member(member);
            Ok(true)
        })
    }

    /// One change of who has which member, under the installed target; `apply`
    /// tells whether the planner has to look again.
    fn move_members(
        &self,
        apply: impl FnOnce(&mut State<D>) -> Result<bool, ControllerError>,
    ) -> Result<(), ControllerError> {
        let _install = lock(&self.0.install);
        if *self.0.stop.borrow() {
            return Err(ControllerError::StaleBinding);
        }
        let session = self.0.session.upgrade().ok_or(ControllerError::Closed)?;
        session.command(|state| {
            if !state.controller_current((self.0.generation, self.0.target.borrow().revision)) {
                return Err(ControllerError::StaleBinding);
            }
            if *self.0.controller.closed.borrow() || state.core.error().is_some() {
                return Err(ControllerError::Closed);
            }
            if apply(state)? {
                state.notify_capacity_change();
            }
            Ok(())
        })
    }

    /// Updates this session's earliest start for a candidate. `None` clears the restriction.
    ///
    /// # Errors
    ///
    /// Returns an error for a stopped binding or an unregistered candidate.
    pub fn set_dial_after(
        &self,
        candidate: CandidateId,
        at: Option<Instant>,
    ) -> Result<(), ControllerError> {
        if !self.0.controller.by_id.contains_key(&candidate) {
            return Err(ControllerError::Invalid("unknown DialAfter candidate"));
        }
        let session = self.0.session.upgrade().ok_or(ControllerError::Closed)?;
        session.command(|state| {
            if !state.controller_current((self.0.generation, self.0.target.borrow().revision)) {
                return Err(ControllerError::StaleBinding);
            }
            if *self.0.controller.closed.borrow() || state.core.error().is_some() {
                return Err(ControllerError::Closed);
            }
            self.0.dial_after.set(candidate, at);
            state.notify_capacity_change();
            Ok(())
        })
    }

    /// Replaces this binding's direction qualifications: a candidate
    /// degraded in a direction a start needs ranks after the others of its
    /// stage and tier, and an ordinary start (growth, affinity, upgrade)
    /// waits for the end of the degradation, reported as
    /// [`ControllerBlock::Cooling`]; hard recovery may still use it. A new
    /// binding starts with none. A rejected update changes nothing.
    ///
    /// # Errors
    ///
    /// [`ControllerError::Invalid`] for an unregistered candidate, a
    /// direction other than one the candidate serves or a duplicate entry;
    /// [`ControllerError::EligibilityOrder`] for a late update;
    /// [`ControllerError::StaleDecision`] for evidence that is not current
    /// evidence of its candidate; [`ControllerError::StaleBinding`] or
    /// [`ControllerError::Closed`] as for any change.
    pub fn update_eligibility(&self, update: EligibilityUpdate) -> Result<(), ControllerError> {
        let session = self.0.session.upgrade().ok_or(ControllerError::Closed)?;
        let controller = &self.0.controller;
        session.command(|state| {
            if !state.controller_current((self.0.generation, self.0.target.borrow().revision)) {
                return Err(ControllerError::StaleBinding);
            }
            if *controller.closed.borrow() || state.core.error().is_some() {
                return Err(ControllerError::Closed);
            }
            let (members, paths, capacity) = (
                state.core.members(),
                state.control_paths(),
                state.capacity(),
            );
            let id = state.session_id();
            let now = state.now();
            let current = |candidate: &CandidateId, reference: &QualityReference| {
                reference.valid(id, capacity, &members, &paths, now)
                    && members.iter().any(|m| {
                        m.id == reference.member && m.candidate.as_ref() == Some(candidate)
                    })
            };
            let evidence = eligibility::Evidence {
                now,
                scope: (capacity.policy_revision, capacity.auth_generation),
                current: &current,
            };
            lock(&self.0.dial_after.1).apply(
                update,
                |candidate| {
                    let index = *controller.by_id.get(candidate)?;
                    Some(controller.member_spec(index).expected())
                },
                &evidence,
            )?;
            state.notify_capacity_change();
            Ok(())
        })
    }

    /// Reads the last committed controller plan and its core observation.
    #[must_use]
    pub fn snapshot(&self) -> ControllerSnapshot {
        let mut snapshot = self.0.snapshot.borrow().clone();
        (snapshot.host_calls_in_flight, snapshot.cleanup_in_flight) = self.0.owner.usage();
        (snapshot.domain_openers, snapshot.domain_cleanup) = self.0.controller.domain.usage();
        snapshot
    }

    /// Subscribes to the latest snapshot. Slow observers can resume from a snapshot.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<ControllerSnapshot> {
        self.0.snapshot.subscribe()
    }

    /// Releases this binding and preserves the session's confirmed coverage.
    ///
    /// # Errors
    ///
    /// Returns a stale binding error if a different binding won the comparison.
    pub fn release(&self) -> Result<(), ControllerError> {
        let _install = lock(&self.0.install);
        let session = self
            .0
            .session
            .upgrade()
            .ok_or(ControllerError::StaleBinding)?;
        session.command(|state| {
            let changes = &mut state.control.get_or_insert_default().changes;
            if changes.controller.map(|stamp| stamp.0) != Some(self.0.generation) {
                return Err(ControllerError::StaleBinding);
            }
            changes.controller = None;
            state.control.as_mut().expect("installed control").demand = None;
            state.transfer_controller_feedback(None);
            self.0.revoke();
            super::capacity_change::invalidate_batches(state, 0, true, state.now());
            state.core.set_member_rotation(&[]);
            state.notify_capacity_change();
            Ok(())
        })
    }

    /// Resolves when the controller binding has stopped.
    pub async fn done(&self) {
        let _ = self.0.done.subscribe().wait_for(|&done| done).await;
    }
}

pub(super) struct RecoveryDemand {
    cache: CarrierCache,
    keys: Vec<(CandidateId, Directions, super::cache::Key)>,
    held: BTreeSet<super::cache::Key>,
    stamp: Option<(Directions, u64)>,
    starts: domain::StartOpportunities,
}

impl RecoveryDemand {
    fn new<D: Driver>(
        controller: &Controller<D>,
        table: &[Arc<Candidate<D>>],
        starts: domain::StartOpportunities,
    ) -> Self {
        Self {
            cache: controller.cache.clone(),
            keys: Self::keys(controller, table),
            held: BTreeSet::new(),
            stamp: None,
            starts,
        }
    }

    fn keys<D: Driver>(
        controller: &Controller<D>,
        table: &[Arc<Candidate<D>>],
    ) -> Vec<(CandidateId, Directions, super::cache::Key)> {
        table
            .iter()
            .enumerate()
            .filter(|(_, candidate)| candidate.can_dial())
            .map(|(i, candidate)| {
                (
                    controller.id(i).clone(),
                    candidate.expected(),
                    super::cache::candidate_key(candidate.key(), candidate),
                )
            })
            .collect()
    }

    /// Moves the demand to the keys of `table`: the next refresh withdraws
    /// what the old keys held and registers the new ones, and keys the two
    /// tables share keep their registration and start opportunities.
    fn rekey<D: Driver>(&mut self, controller: &Controller<D>, table: &[Arc<Candidate<D>>]) {
        self.keys = Self::keys(controller, table);
        self.stamp = None;
    }

    pub(super) fn refresh(
        &mut self,
        capacity: CapacitySnapshot<()>,
        core: &crate::proto::session::SessionCore,
    ) {
        let need = capacity.required.difference(capacity.covered);
        let stamp = (need, capacity.policy_revision);
        if self.stamp.replace(stamp) == Some(stamp) {
            return;
        }
        let policy = core.session_policy();
        let wanted: BTreeSet<_> = self
            .keys
            .iter()
            .filter(|(id, dirs, _)| overlaps(*dirs, need) && policy.allows_candidate(id, *dirs))
            .map(|(_, _, key)| key.clone())
            .collect();
        for key in wanted.difference(&self.held) {
            self.cache.recovery_demand(key, true);
            self.starts.hold_recovery(key, true);
        }
        for key in self.held.difference(&wanted) {
            self.cache.recovery_demand(key, false);
            // The recovery demand ended: a later one is a new opportunity.
            self.starts.hold_recovery(key, false);
        }
        self.held = wanted;
    }
}

impl Drop for RecoveryDemand {
    fn drop(&mut self) {
        for key in &self.held {
            self.cache.recovery_demand(key, false);
            self.starts.hold_recovery(key, false);
        }
    }
}

#[derive(Default)]
struct CandidateSelection {
    dial: Option<usize>,
    /// The start of `dial` moves its quota off the anchor.
    moves: Option<affinity::Move>,
    retry: Option<(Instant, ControllerBlock)>,
    suppressed: Vec<BlockedStart>,
    /// The start is due but for one of these members, which has to settle.
    unsettled: Vec<MemberId>,
}

impl CandidateSelection {
    /// The start waits until one of `members` settles.
    fn awaiting(members: Vec<MemberId>) -> Self {
        Self {
            unsettled: members,
            ..Self::default()
        }
    }
}

/// See [`Controller::rank`].
type CandidateRank = (
    u8,
    u64,
    bool,
    Option<Instant>,
    bool,
    std::cmp::Reverse<u64>,
    usize,
);

struct BlockedStart {
    index: usize,
    reason: RetryAdmission,
}

impl<D: Driver> Controller<D> {
    fn check_envelope(
        &self,
        target: &SessionTarget,
        capacity: CapacitySnapshot<()>,
    ) -> Result<(), ControllerError> {
        let mut remaining = capacity.protocol_envelope;
        for quota in target.groups.iter().flat_map(|group| &group.quotas) {
            let slots = quota
                .candidates
                .iter()
                .map(|p| self.candidate(self.by_id[&p.id]).layout.len())
                .min()
                .unwrap_or(0);
            remaining = quota
                .count
                .checked_mul(slots)
                .and_then(|n| remaining.checked_sub(n))
                .ok_or(ControllerError::Invalid("quota exceeds protocol envelope"))?;
        }
        Ok(())
    }

    fn id(&self, index: usize) -> &CandidateId {
        &self.ids[index]
    }

    /// The candidate registered at `index` now, with the cache key later
    /// decisions use.
    fn candidate(&self, index: usize) -> Arc<Candidate<D>> {
        self.source.candidate(index)
    }

    fn member_spec(&self, index: usize) -> MemberSpec {
        MemberSpec {
            candidate: Some(self.id(index).clone()),
            attachments: self.candidate(index).layout.clone(),
        }
    }

    /// A member's per-direction scheduling preference: the target's, else
    /// the registered values. It schedules attached members and never ranks
    /// candidates.
    fn priority(&self, index: usize, preferred: Option<PathPreference>) -> PathPreference {
        let candidate = self.candidate(index);
        preferred.unwrap_or(PathPreference {
            tier: candidate.tier,
            standby: candidate.standby,
            weight: 1,
        })
    }

    fn score(&self, index: usize, at: Instant) -> super::cache::CarrierRank {
        self.score_of(&self.candidate(index), at)
    }

    fn score_of(&self, candidate: &Candidate<D>, at: Instant) -> super::cache::CarrierRank {
        self.cache.rank_at(
            candidate.key(),
            candidate.kind(),
            candidate.variant().map_or("", |v| v.as_ref()),
            at,
        )
    }

    /// A candidate's place in one start opportunity: stage (ready, then
    /// ordinarily cooling in recovery, then standby), registered tier,
    /// directional degradation, ordinary retry in recovery's cooling
    /// stage, anchors first, score where it ranks, registration order.
    fn rank(
        &self,
        index: usize,
        (recovery, degraded): (bool, bool),
        at: Instant,
        anchors: &BTreeSet<usize>,
    ) -> CandidateRank {
        let candidate = &*self.candidate(index);
        let stage = if candidate.standby {
            2
        } else {
            u8::from(recovery && self.cache.cooling(candidate.key(), candidate))
        };
        let score = self.score_of(candidate, at);
        let bucket = if recovery || self.choice == ChoicePolicy::D160 {
            score_order(score.score)
        } else {
            0
        };
        let cool = score.retry_at.filter(|_| recovery && stage == 1);
        (
            stage,
            candidate.tier,
            degraded,
            cool,
            !anchors.contains(&index),
            std::cmp::Reverse(bucket),
            index,
        )
    }

    /// The rank of `index` for an ordinary start of `quota`.
    fn ordinary_rank(
        &self,
        schedule: &DialSchedule,
        index: usize,
        quota: &MemberQuota,
        at: Instant,
    ) -> CandidateRank {
        let degraded = schedule
            .degraded_until(self.id(index), quota.directions)
            .is_some();
        self.rank(index, (false, degraded), at, &BTreeSet::new())
    }

    /// One start opportunity: the candidates that can cover `need`, in rank
    /// order, each through the hard gates in their fixed order. The first
    /// that passes every gate starts; only the blocked candidates ranked
    /// before it were due, so only they are reported.
    fn choose(
        &self,
        (schedule, session): (&DialSchedule, &Session<D>),
        eligible: &[TargetCandidate],
        need: Directions,
        recovery: bool,
        at: Instant,
        (anchors, avoided): (&BTreeSet<usize>, &BTreeMap<&CandidateId, Option<Instant>>),
    ) -> CandidateSelection {
        let mut selection = CandidateSelection::default();
        let policy = session.membership().session_policy();
        let refusal = session
            .membership()
            .capacity()
            .peer_retry_at
            .filter(|&end| at < end);
        let cutoff = recovery
            .then(|| recovery_cutoff(session, self.timeout))
            .flatten();
        let mut ranked: Vec<_> = eligible
            .iter()
            .filter_map(|path| {
                let index = self.by_id[&path.id];
                if !self.candidate(index).can_dial() {
                    return None;
                }
                let expected = self.member_spec(index).expected();
                let covers_need = if recovery {
                    expected.difference(need) != expected
                } else {
                    expected.contains(need)
                };
                // The directions this start needs of the candidate.
                let needed = if recovery {
                    expected.difference(expected.difference(need))
                } else {
                    need
                };
                let degraded = schedule
                    .degraded_until(self.id(index), needed)
                    .filter(|&end| at < end);
                covers_need.then(|| {
                    let rank = self.rank(index, (recovery, degraded.is_some()), at, anchors);
                    (rank, index, expected, degraded)
                })
            })
            .collect();
        ranked.sort_unstable_by_key(|&(rank, ..)| rank);
        for (_, index, expected, degraded) in ranked {
            let candidate = &*self.candidate(index);
            let recovery_due = !recovery
                || self
                    .cache
                    .recovery_due(candidate.key(), candidate, at, cutoff);
            // Gate 4 for an ordinary start counts the degradation as
            // cooling, its end one of the timed gates.
            let host = super::cache::HostGates {
                degraded: degraded.filter(|_| !recovery),
                refusal,
                dial_after: schedule.blocked(self.id(index), at),
            };
            let avoided_until = avoided.get(self.id(index));
            let admission = if !policy.allows_candidate(self.id(index), expected) {
                Err(RetryAdmission::Unauthorized)
            } else if avoided_until.is_some() {
                Err(RetryAdmission::CandidateAvoided)
            } else {
                self.cache
                    .candidate_admission(candidate.key(), candidate, recovery, cutoff, host)
            };
            match admission {
                Ok(_) => {
                    selection.dial = Some(index);
                    break;
                }
                Err(reason) => {
                    // The next start is the latest over every timed gate
                    // that fails.
                    let next = self
                        .cache
                        .next_candidate_retry(candidate.key(), candidate, recovery, cutoff)
                        .max(host.dial_after)
                        .max(host.degraded)
                        .max(host.refusal)
                        .max(avoided_until.copied().flatten());
                    if let Some(next) = next {
                        note_retry(
                            &mut selection.retry,
                            next,
                            ControllerBlock::from_admission(reason),
                        );
                    }
                    if recovery_due {
                        selection.suppressed.push(BlockedStart { index, reason });
                    }
                }
            }
        }
        selection
    }

    /// The upgrade of `member`, once it is settled.
    fn upgrade(
        &self,
        schedule: &DialSchedule,
        session: &Session<D>,
        member: &MemberSnapshot,
        quota: &MemberQuota,
        at: Instant,
    ) -> CandidateSelection {
        if self.choice != ChoicePolicy::D160 || is_held(member) {
            return CandidateSelection::default();
        }
        let Some(&current) = member.candidate.as_ref().and_then(|id| self.by_id.get(id)) else {
            return CandidateSelection::default();
        };
        let floor = self.score(current, at).reliability * self.upgrade_ratio;
        let tier = self.candidate(current).tier;
        let alternatives: Vec<_> = quota
            .candidates
            .iter()
            .filter(|path| {
                let index = self.by_id[&path.id];
                let candidate = self.candidate(index);
                let score = self.score(index, at);
                index != current
                    && !candidate.standby
                    && candidate.tier <= tier
                    && upgrade_score_passes(&score, floor)
            })
            .cloned()
            .collect();
        let mut selection = self.choose(
            (schedule, session),
            &alternatives,
            quota.directions,
            false,
            at,
            (&BTreeSet::new(), &BTreeMap::new()),
        );
        if !is_settled(member) {
            if selection.dial.is_some() {
                return CandidateSelection::awaiting(vec![member.id]);
            }
            selection.suppressed.clear();
        }
        selection
    }

    /// One candidate's start opportunity and, when it is unavailable in the
    /// affinity sense, the blocker. Waits leave the blocker empty.
    fn affinity_probe(
        &self,
        schedule: &DialSchedule,
        session: &Session<D>,
        path: &TargetCandidate,
        directions: Directions,
        at: Instant,
    ) -> (CandidateSelection, Option<RetryAdmission>) {
        if !self.candidate(self.by_id[&path.id]).can_dial() {
            return (
                CandidateSelection::default(),
                Some(RetryAdmission::ClaimOnly),
            );
        }
        let selection = self.choose(
            (schedule, session),
            std::slice::from_ref(path),
            directions,
            false,
            at,
            (&BTreeSet::new(), &BTreeMap::new()),
        );
        if selection.dial.is_some() {
            return (selection, None);
        }
        let unavailable = if selection.suppressed.is_empty() && selection.retry.is_none() {
            // Its layout does not cover the quota's directions.
            Some(RetryAdmission::Coverage)
        } else {
            selection
                .suppressed
                .iter()
                .map(|s| s.reason)
                .find(|reason| {
                    matches!(
                        reason,
                        RetryAdmission::Cooling
                            | RetryAdmission::PeerRetry
                            | RetryAdmission::RefusalBackoff
                            | RetryAdmission::Unauthorized
                    )
                })
        };
        (selection, unavailable)
    }

    /// Ranking order without admission: the registered standby and tier,
    /// score under D160, registration.
    fn order_key(&self, index: usize, at: Instant) -> OrderKey {
        let candidate = self.candidate(index);
        let score = (self.choice == ChoicePolicy::D160).then(|| self.score(index, at).score);
        order_key(candidate.standby, candidate.tier, score, index)
    }

    /// The start that fills one missing member of a quota.
    fn grow(
        &self,
        anchor: Option<&CandidateId>,
        (schedule, session): (&DialSchedule, &Session<D>),
        rule: &MemberQuota,
        at: Instant,
        avoided: &BTreeMap<&CandidateId, Option<Instant>>,
    ) -> CandidateSelection {
        if rule.affinity.is_none() {
            return self.choose(
                (schedule, session),
                &rule.candidates,
                rule.directions,
                false,
                at,
                (&BTreeSet::new(), avoided),
            );
        }
        if avoided.is_empty() {
            return self.affine_start(anchor, (schedule, session), rule, at);
        }
        let (filtered, mut suppressed) = self.replacement_quota(session, rule, avoided);
        let mut selection = self.affine_start(anchor, (schedule, session), &filtered, at);
        if let Some(dial) = selection.dial {
            // Avoided candidates ranked after the starter were not due.
            let rank = |index| self.ordinary_rank(schedule, index, rule, at);
            let started = rank(dial);
            suppressed.retain(|blocked| rank(blocked.index) < started);
        } else {
            for blocked in &suppressed {
                let candidate = [TargetCandidate {
                    id: self.id(blocked.index).clone(),
                    send: None,
                    receive: None,
                }];
                let result = self.choose(
                    (schedule, session),
                    &candidate,
                    rule.directions,
                    false,
                    at,
                    (&BTreeSet::new(), avoided),
                );
                if let Some((due, reason)) = result.retry {
                    note_retry(&mut selection.retry, due, reason);
                }
            }
        }
        selection.suppressed.extend(suppressed);
        selection
    }

    fn replacement_quota(
        &self,
        session: &Session<D>,
        rule: &MemberQuota,
        avoided: &BTreeMap<&CandidateId, Option<Instant>>,
    ) -> (MemberQuota, Vec<BlockedStart>) {
        let policy = session.membership().session_policy();
        let mut filtered = rule.clone();
        let mut suppressed = Vec::new();
        filtered.candidates.retain(|path| {
            if !avoided.contains_key(&path.id) {
                return true;
            }
            let index = self.by_id[&path.id];
            let expected = self.member_spec(index).expected();
            if self.candidate(index).can_dial()
                && expected.contains(rule.directions)
                && policy.allows_candidate(&path.id, expected)
            {
                suppressed.push(BlockedStart {
                    index,
                    reason: RetryAdmission::CandidateAvoided,
                });
            }
            false
        });
        (filtered, suppressed)
    }

    /// Growth of a quota with affinity: the anchor, or the next available
    /// candidate when the anchor is unavailable.
    fn affine_start(
        &self,
        anchor: Option<&CandidateId>,
        (schedule, session): (&DialSchedule, &Session<D>),
        rule: &MemberQuota,
        at: Instant,
    ) -> CandidateSelection {
        let none = BTreeSet::new();
        let Some(path) = anchor.and_then(|id| rule.candidates.iter().find(|p| p.id == *id)) else {
            return self.choose(
                (schedule, session),
                &rule.candidates,
                rule.directions,
                false,
                at,
                (&none, &BTreeMap::new()),
            );
        };
        let (selection, unavailable) =
            self.affinity_probe(schedule, session, path, rule.directions, at);
        let Some(blocker) = unavailable else {
            return selection;
        };
        let others: Vec<_> = rule
            .candidates
            .iter()
            .filter(|p| p.id != path.id)
            .cloned()
            .collect();
        let mut next = self.choose(
            (schedule, session),
            &others,
            rule.directions,
            false,
            at,
            (&none, &BTreeMap::new()),
        );
        next.moves = next.dial.map(|_| affinity::Move::Failover(blocker));
        next.suppressed.extend(selection.suppressed);
        if let Some((due, reason)) = selection.retry {
            note_retry(&mut next.retry, due, reason);
        }
        next
    }

    /// The return candidate of a quota with affinity: the first candidate
    /// ranked before the anchor that passes the score gate, and the first
    /// that also passes the hold and is available.
    fn return_target(
        &self,
        (schedule, session): (&DialSchedule, &Session<D>),
        rule: &MemberQuota,
        anchor: usize,
        at: Instant,
    ) -> ReturnTarget {
        let mut out = ReturnTarget::default();
        let Some(hold) = rule
            .affinity
            .and_then(|affinity| affinity.effective_return_hold())
        else {
            return out;
        };
        if !rule.candidates.iter().any(|p| &p.id == self.id(anchor)) {
            return out;
        }
        let incumbent = self.order_key(anchor, at);
        let floor = self.score(anchor, at).reliability * self.upgrade_ratio;
        let mut ahead: Vec<_> = rule
            .candidates
            .iter()
            .filter_map(|path| {
                let index = self.by_id[&path.id];
                let key = self.order_key(index, at);
                let ahead = key < incumbent && self.candidate(index).can_dial();
                ahead.then_some((key, index, path))
            })
            .collect();
        ahead.sort_unstable_by_key(|&(key, ..)| key);
        for (key, index, path) in ahead {
            if self.choice == ChoicePolicy::D160
                && (key.0, key.1) == (incumbent.0, incumbent.1)
                && !upgrade_score_passes(&self.score(index, at), floor)
            {
                continue;
            }
            let candidate = self.candidate(index);
            let since = self.cache.fault_since(candidate.key(), &candidate);
            let eligible = affinity::return_eligible_at(since, hold);
            if out.candidate.is_none() {
                out.candidate = Some(index);
                out.eligible_at = eligible;
            }
            if (since.is_none() || eligible.is_some_and(|due| at >= due))
                && self
                    .affinity_probe(schedule, session, path, rule.directions, at)
                    .1
                    .is_none()
            {
                out.ready = Some(path.clone());
                break;
            }
        }
        out
    }

    /// Steady-state replacement of a quota with affinity: return to a
    /// better-ranked candidate, else converge a member not on the anchor,
    /// which would move twice if it went before a due return. Both go
    /// through the planned replacement path one member at a time and wait
    /// until any member of the anchor is settled.
    fn affine_replace(
        &self,
        anchor: Option<&CandidateId>,
        (schedule, session): (&DialSchedule, &Session<D>),
        rule: &MemberQuota,
        matched: &[&MemberSnapshot],
        at: Instant,
    ) -> (CandidateSelection, Option<MemberId>) {
        let none = || (CandidateSelection::default(), None);
        let Some(path) = anchor.and_then(|id| rule.candidates.iter().find(|p| p.id == *id)) else {
            return none();
        };
        let (on_anchor, mixed): (Vec<&MemberSnapshot>, Vec<_>) = matched
            .iter()
            .filter(|m| !is_held(m))
            .partition(|m| m.candidate.as_ref() == Some(&path.id));
        // A kept member can settle the anchor, but is never replaced.
        let first = |members: &[&MemberSnapshot]| {
            let replaceable = members.iter().filter(|m| !m.kept);
            replaceable.map(|m| m.id).min()
        };
        let back = first(&on_anchor).and_then(|member| {
            let target = self.return_target((schedule, session), rule, self.by_id[&path.id], at);
            Some((target.ready?, member))
        });
        let (path, member, moves) = if let Some((back, member)) = &back {
            (back, *member, Some(affinity::Move::Return))
        } else if let Some(member) = first(&mixed) {
            (path, member, None)
        } else {
            return none();
        };
        let (mut selection, _) = self.affinity_probe(schedule, session, path, rule.directions, at);
        if selection.dial.is_none() {
            return (selection, None);
        }
        if !on_anchor.iter().any(|m| is_settled(m)) {
            let members = on_anchor.iter().map(|m| m.id).collect();
            return (CandidateSelection::awaiting(members), None);
        }
        selection.moves = moves;
        (selection, Some(member))
    }
}

#[derive(Default)]
struct ReturnTarget {
    candidate: Option<usize>,
    eligible_at: Option<Instant>,
    ready: Option<TargetCandidate>,
}

fn note_retry(wait: &mut Option<(Instant, ControllerBlock)>, at: Instant, reason: ControllerBlock) {
    if wait.is_none_or(|(due, _)| at < due) {
        *wait = Some((at, reason));
    }
}

fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Whether every direction of the member is stable.
fn is_settled(member: &MemberSnapshot) -> bool {
    member.stable.contains(member.expected)
}

/// Whether the host holds a part of the member.
fn is_held(member: &MemberSnapshot) -> bool {
    !member.held.is_empty()
}

struct QuotaMatching<'a> {
    quotas: Vec<(&'a GroupTarget, &'a MemberQuota)>,
    members: Vec<Option<usize>>,
    quota_slots: Vec<usize>,
}

impl<'a> QuotaMatching<'a> {
    fn match_target<D: Driver>(
        controller: &Controller<D>,
        target: &'a SessionTarget,
        members: &[MemberSnapshot],
        excluded: &BTreeSet<MemberId>,
    ) -> Self {
        let mut quotas: Vec<_> = target
            .groups
            .iter()
            .flat_map(|group| group.quotas.iter().map(move |quota| (group, quota)))
            .collect();
        quotas.sort_unstable_by_key(|(grp, quota)| (&grp.id, &quota.id));
        let slots: Vec<_> = quotas
            .iter()
            .enumerate()
            .flat_map(|(i, (_, quota))| {
                std::iter::repeat_n(i, quota.count.min(members.len().saturating_add(1)))
            })
            .collect();
        // Kept members first, then serving ones, then registration order.
        let mut order: Vec<_> =
            members
                .iter()
                .enumerate()
                .filter_map(|(i, member)| {
                    let candidate = member
                        .candidate
                        .as_ref()
                        .and_then(|id| controller.by_id.get(id))?;
                    (member.complete && !member.draining && !excluded.contains(&member.id))
                        .then_some((!member.kept, is_held(member), *candidate, member.id, i))
                })
                .collect();
        order.sort_unstable();
        // A held member keeps its slot, so its promised directions count.
        let fits = |member: &MemberSnapshot, quota: usize| {
            let rule: &MemberQuota = quotas[quota].1;
            member.expected.contains(rule.directions)
                && rule
                    .candidates
                    .iter()
                    .any(|path| Some(&path.id) == member.candidate.as_ref())
        };
        // Choose the members first. An augmenting path never unmatches a
        // member, so in this order the most members are matched, among them
        // the most kept ones.
        let choices: Vec<Vec<usize>> = order
            .iter()
            .map(|&(.., index)| {
                (0..slots.len())
                    .filter(|&slot| fits(&members[index], slots[slot]))
                    .collect()
            })
            .collect();
        let mut filled = vec![None; slots.len()];
        for member in 0..choices.len() {
            augment(member, 0, &choices, &mut filled);
        }
        let mut assigned = vec![None; members.len()];
        for (slot, member) in filled.into_iter().enumerate() {
            if let Some(member) = member {
                assigned[order[member].4] = Some(slot);
            }
        }
        // Then place exactly these members: fix the slots in order, each with
        // the first member that leaves a place for all the others.
        order.retain(|&(.., index)| assigned[index].is_some());
        order.sort_unstable_by_key(|&(_, _, candidate, id, _)| (candidate, id));
        let edges: Vec<Vec<usize>> = slots
            .iter()
            .map(|&quota| {
                order
                    .iter()
                    .map(|&(.., index)| index)
                    .filter(|&index| fits(&members[index], quota))
                    .collect()
            })
            .collect();
        for (slot, candidates) in edges.iter().enumerate() {
            for &candidate in candidates {
                let previous = assigned[candidate];
                if previous.is_some_and(|old| old < slot) {
                    continue;
                }
                if previous == Some(slot) {
                    break;
                }
                let current = assigned.iter().position(|&owner| owner == Some(slot));
                assigned[candidate] = Some(slot);
                let Some(member) = current else { break };
                assigned[member] = None;
                let repaired = (slot + 1..edges.len()).any(|later| {
                    !assigned.contains(&Some(later))
                        && augment(later, slot + 1, &edges, &mut assigned)
                });
                if repaired {
                    break;
                }
                assigned[candidate] = previous;
                assigned[member] = Some(slot);
            }
        }
        let mut result = vec![None; slots.len()];
        for (member, slot) in assigned.into_iter().enumerate() {
            if let Some(slot) = slot {
                result[slot] = Some(member);
            }
        }
        Self {
            quotas,
            members: result,
            quota_slots: slots,
        }
    }

    /// The members matched to one quota.
    fn quota_members<'m>(
        &self,
        quota: usize,
        members: &'m [MemberSnapshot],
    ) -> Vec<&'m MemberSnapshot> {
        self.quota_slots
            .iter()
            .zip(&self.members)
            .filter(|&(&q, _)| q == quota)
            .filter_map(|(_, &member)| member.map(|index| &members[index]))
            .collect()
    }

    fn deficits(&self) -> Vec<QuotaDeficit> {
        let mut completed = vec![0; self.quotas.len()];
        for (&quota, assigned) in self.quota_slots.iter().zip(&self.members) {
            completed[quota] += usize::from(assigned.is_some());
        }
        self.quotas
            .iter()
            .zip(completed)
            .filter_map(|((group, quota), count)| {
                let missing = quota.count - count;
                (missing != 0).then(|| QuotaDeficit {
                    group: group.id.clone(),
                    quota: quota.id.clone(),
                    missing,
                })
            })
            .collect()
    }
}

/// Matches `slot` along an augmenting path, or changes nothing. The two sides
/// can also be the other way around: `edges` of the side that is matched one
/// by one, `assigned` by the other.
fn augment(
    slot: usize,
    first_unfixed: usize,
    edges: &[Vec<usize>],
    assigned: &mut [Option<usize>],
) -> bool {
    let mut seen = vec![false; assigned.len()];
    let mut stack = vec![(slot, 0)];
    let mut path = Vec::new();
    while let Some((slot, next)) = stack.last_mut() {
        let Some(&member) = edges[*slot].get(*next) else {
            stack.pop();
            path.pop();
            continue;
        };
        *next += 1;
        let previous = assigned[member];
        if seen[member] || previous.is_some_and(|old| old < first_unfixed) {
            continue;
        }
        seen[member] = true;
        if let Some(occupied) = previous {
            path.push((member, *slot));
            stack.push((occupied, 0));
        } else {
            assigned[member] = Some(*slot);
            for (member, destination) in path {
                assigned[member] = Some(destination);
            }
            return true;
        }
    }
    false
}

pub(crate) const CONTROLLER_STAGGER: Duration = Duration::from_millis(250);

struct ReplacementPlan<'a> {
    retiring: BTreeSet<MemberId>,
    avoided: BTreeMap<&'a CandidateId, Option<Instant>>,
    epoch: u64,
    next: Option<Instant>,
    stale: bool,
}

impl<'a> ReplacementPlan<'a> {
    fn new<D: Driver>(
        binding: &Binding<D>,
        session: &Session<D>,
        target: &'a SessionTarget,
        (members, stats): (&[MemberSnapshot], &[crate::PipeStats]),
        (capacity, at): (CapacitySnapshot<()>, Instant),
    ) -> Self {
        let mut epoch = 0;
        let mut stale = false;
        let mut next = None;
        let mut avoided = BTreeMap::new();
        let mut retiring = BTreeSet::new();
        let serving = |id: MemberId| {
            members.iter().any(|m| {
                m.id == id && !m.draining && (m.covered != Directions::NONE || !m.held.is_empty())
            })
        };
        for intent in &target.replace {
            if !intent.members.iter().any(|&id| serving(id)) {
                continue;
            }
            if !intent
                .observations
                .iter()
                .filter(|input| serving(input.member))
                .all(|input| input.valid(session.id(), capacity, members, stats, at))
            {
                stale = true;
                session.command(|state| {
                    if state.controller_current((binding.generation, target.revision)) {
                        binding.suppress_stale(target, members);
                    }
                });
                continue;
            }
            for input in intent
                .observations
                .iter()
                .filter(|input| serving(input.member))
            {
                next = earliest(next, input.valid_until());
            }
            for &member in intent.members.iter().filter(|&&id| serving(id)) {
                retiring.insert(member);
                epoch = epoch.max(intent.min_epoch);
            }
            for avoid in &intent.avoid {
                if avoid.until.is_none_or(|until| at < until) {
                    avoided
                        .entry(&avoid.candidate)
                        .and_modify(|end: &mut Option<Instant>| {
                            *end = end.zip(avoid.until).map(|(a, b)| a.max(b));
                        })
                        .or_insert(avoid.until);
                }
            }
        }
        Self {
            retiring,
            avoided,
            epoch,
            next,
            stale,
        }
    }
}

struct Plan {
    deficit: Vec<QuotaDeficit>,
    pool: Option<String>,
    /// The start: candidate, cause and, for an ordinary start, the
    /// directions whose degradation holds it.
    dial: Option<(usize, AttemptCause, Directions)>,
    /// The group and quota of a start that moves the quota off its anchor:
    /// recorded once the start is made.
    moves: Option<(String, String, affinity::Move)>,
    /// The start fills a quota with a primary percent: the new member joins
    /// with its outbound directions standby until an evaluation admits it.
    standby_start: bool,
    needed: Directions,
    drain: Vec<MemberId>,
    replace_limit: usize,
    epoch: u64,
    next: Option<Instant>,
    /// The timed gate behind `next`, when one is.
    retry: Option<ControllerBlock>,
    blocked: Option<ControllerBlock>,
    suppressed: Vec<BlockedStart>,
    affinity: Vec<QuotaAffinityView>,
    affinity_wake: Option<Instant>,
    /// Missing members of quotas whose growth waits on a key in flight.
    in_flight: BTreeMap<usize, usize>,
    in_flight_quotas: BTreeSet<(String, String)>,
    /// The members that a move only waits for to settle.
    unsettled: Vec<MemberId>,
}

impl Plan {
    fn note_in_flight(
        &mut self,
        group: &GroupTarget,
        rule: &MemberQuota,
        selection: &CandidateSelection,
    ) {
        let Some(index) = selection
            .suppressed
            .iter()
            .find(|s| s.reason == RetryAdmission::AlreadyInFlight)
            .map(|s| s.index)
        else {
            return;
        };
        if !self
            .in_flight_quotas
            .insert((group.id.clone(), rule.id.clone()))
        {
            return;
        }
        let missing = self
            .deficit
            .iter()
            .find(|d| d.group == group.id && d.quota == rule.id)
            .map_or(0, |d| d.missing);
        *self.in_flight.entry(index).or_default() += missing;
    }

    /// The pass starts candidate `index` for `rule` of `group`.
    fn start(
        &mut self,
        (group, rule): (&GroupTarget, &MemberQuota),
        index: usize,
        moves: Option<affinity::Move>,
    ) {
        self.dial = Some((index, AttemptCause::Target, rule.directions));
        self.moves = moves.map(|why| (group.id.clone(), rule.id.clone(), why));
        self.standby_start = rule.primary_percent != 0;
        self.pool = Some(group.id.clone());
    }

    /// Whether every member the plan drains is the controller's to drain, or
    /// named by a replacement intent.
    fn drains_managed(&self, target: &SessionTarget, members: &[MemberSnapshot]) -> bool {
        self.drain.iter().all(|id| {
            members
                .iter()
                .filter(|m| m.id == *id)
                .all(|m| m.candidate.is_some() && !m.kept)
                || target.replace.iter().any(|r| r.members.contains(id))
        })
    }

    /// A target dial that drains a member is a replacement.
    fn mark_replace(&mut self, drain: &[MemberId]) {
        if !drain.is_empty()
            && let Some((_, cause @ AttemptCause::Target, _)) = &mut self.dial
        {
            *cause = AttemptCause::Replace;
        }
    }

    /// Applies one start opportunity's result: the only place a choice's
    /// suppressions, retry and block reach the plan.
    fn consider(&mut self, selection: CandidateSelection) -> Option<usize> {
        self.unsettled.extend(selection.unsettled);
        if selection.dial.is_some() {
            self.suppressed.extend(selection.suppressed);
            return selection.dial;
        }
        if selection
            .suppressed
            .iter()
            .any(|s| s.reason == RetryAdmission::AlreadyInFlight)
        {
            self.blocked = Some(ControllerBlock::InFlight);
        }
        self.suppressed.extend(selection.suppressed);
        if let Some((at, reason)) = selection.retry
            && self.next.is_none_or(|next| at <= next)
        {
            self.next = Some(at);
            self.retry = Some(reason);
            self.blocked = Some(reason);
        }
        selection.dial
    }

    fn waits_for_domain(&self) -> bool {
        matches!(
            self.blocked,
            Some(
                ControllerBlock::Execution
                    | ControllerBlock::InFlight
                    | ControllerBlock::Cleanup
                    | ControllerBlock::QueueFull
            )
        )
    }

    fn no_candidate(&self) -> ControllerBlock {
        if self
            .suppressed
            .iter()
            .any(|start| start.reason == RetryAdmission::CandidateAvoided)
        {
            ControllerBlock::CandidateAvoided
        } else if let Some(retry) = self.retry {
            retry
        } else if self
            .suppressed
            .iter()
            .any(|start| start.reason == RetryAdmission::Unauthorized)
        {
            ControllerBlock::Unauthorized
        } else {
            ControllerBlock::NoEligibleCandidate
        }
    }

    /// Records a running batch attempt. Once it has started, each further
    /// due start of its key that it holds back counts one in-flight
    /// suppression, once per attempt; rescans add none.
    fn hold_behind<D: Driver>(
        &self,
        dial: &mut InProgress,
        attempts: &mut Vec<crate::AttemptId>,
        binding: &Binding<D>,
        session: &Session<D>,
        revision: u64,
    ) {
        let snapshot = dial.attempt.snapshot();
        if snapshot.id.0 != 0 {
            attempts.push(snapshot.id);
        }
        if snapshot.started.is_none() || self.dial.is_some() {
            return;
        }
        // The attempt's own slot is among the missing members.
        let waiting = self
            .in_flight
            .get(&dial.index)
            .map_or(0, |missing| missing.saturating_sub(1));
        if waiting == 0 {
            return;
        }
        // Each waiting start reports in its own slot of the current
        // opportunity; the cache counts each once, and the next attempt's
        // start opens a new opportunity.
        let controller = &binding.controller;
        session.command(|state| {
            if state.controller_current((binding.generation, revision)) {
                let candidate = controller.candidate(dial.index);
                let key = super::cache::candidate_key(candidate.key(), &candidate);
                for slot in 1..=waiting as u64 {
                    let opportunity = binding.owner.starts.opportunity(&key, slot);
                    controller.cache.suppress_start(
                        candidate.key(),
                        &candidate,
                        &opportunity,
                        super::cache::StartKind::Ordinary,
                        ControllerBlock::InFlight,
                    );
                }
            }
        });
    }

    fn count_due_starts<D: Driver>(
        &self,
        binding: &Binding<D>,
        session: &Session<D>,
        revision: u64,
        stagger: Option<Instant>,
    ) {
        if self.suppressed.is_empty() {
            return;
        }
        let recovery = if self.needed == Directions::NONE {
            super::cache::StartKind::Ordinary
        } else {
            super::cache::StartKind::Recovery {
                cutoff: recovery_cutoff(session, binding.controller.timeout),
                stagger,
            }
        };
        session.command(|state| {
            if state.controller_current((binding.generation, revision)) {
                for start in &self.suppressed {
                    binding.controller.source.suppress_due(
                        &binding.owner,
                        &binding.controller.candidate(start.index),
                        recovery,
                        ControllerBlock::from_admission(start.reason),
                    );
                }
            }
        });
    }

    fn mark_rotation<D: Driver>(
        binding: &Binding<D>,
        session: &Session<D>,
        revision: u64,
        slots: &QuotaMatching<'_>,
        (members, stats): (&[MemberSnapshot], &[crate::PipeStats]),
        (excluded, next): (&mut BTreeSet<MemberId>, &mut Option<Instant>),
        at: Instant,
    ) {
        let rotation: Vec<_> = slots
            .quota_slots
            .iter()
            .zip(&slots.members)
            .filter_map(|(&quota, &member)| {
                let rule = slots.quotas[quota].0.rotation;
                let id = members[member?].id;
                (rule.send_bytes.is_some() || rule.receive_bytes.is_some()).then_some((
                    id,
                    rule.send_bytes,
                    rule.receive_bytes,
                ))
            })
            .collect();
        session.command(|state| {
            if !state.controller_current((binding.generation, revision)) {
                return;
            }
            state.core.set_member_rotation(&rotation);
            for (&quota, &member) in slots.quota_slots.iter().zip(&slots.members) {
                if let Some(index) = member {
                    let rotation = slots.quotas[quota].0.rotation;
                    let member = &members[index];
                    // Its bytes still count, for the time it is not kept.
                    if member.kept {
                        continue;
                    }
                    let age = stats
                        .iter()
                        .filter(|s| member.pipes.contains(&s.pipe))
                        .map(|s| s.attached_for)
                        .max()
                        .unwrap_or_default();
                    if state.core.member_rotation_due(member.id)
                        || rotation.max_age.is_some_and(|limit| age >= limit)
                    {
                        excluded.insert(member.id);
                    } else if let Some(age_limit) = rotation.max_age {
                        *next = earliest(*next, at.checked_add(age_limit.saturating_sub(age)));
                    }
                }
            }
        });
    }

    /// Installs each matched member's candidate preferences, with every
    /// direction standby where a quota's primary percent keeps the member
    /// standby. Returns the standby members that would be primary were they
    /// settled.
    fn install_preferences<D: Driver>(
        binding: &Binding<D>,
        session: &Session<D>,
        target: &SessionTarget,
        slots: &QuotaMatching,
        (members, at): (&[MemberSnapshot], Instant),
    ) -> Vec<MemberId> {
        let controller = &binding.controller;
        let (standby, unsettled, flipped) = binding.assign_roles(slots, members, at);
        for (&quota, member) in slots.quota_slots.iter().zip(&slots.members) {
            if let Some(index) = *member {
                let member = &members[index];
                let rule = slots.quotas[quota].1;
                let Some(path) = rule
                    .candidates
                    .iter()
                    .find(|path| Some(&path.id) == member.candidate.as_ref())
                else {
                    continue;
                };
                let candidate = controller.by_id[&path.id];
                let mut send = controller.priority(candidate, path.send);
                let mut receive = controller.priority(candidate, path.receive);
                if standby.contains(&member.id) {
                    send.standby = true;
                    receive.standby = true;
                }
                session.install_member_preferences(
                    (binding.generation, target.revision),
                    &member.pipes,
                    send,
                    receive,
                );
            }
        }
        // A role flip is a capacity change for hosts that watch it.
        if flipped && session.notify_role_change((binding.generation, target.revision)) {
            #[cfg(test)]
            binding
                .role_notices
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        unsettled
    }

    /// The members to drain, in order: those that an intent names, those due
    /// for rotation, and, unless a change of the host is unfinished, those
    /// that fill no quota.
    fn surplus<D: Driver>(
        controller: &Controller<D>,
        target: &SessionTarget,
        slots: &QuotaMatching,
        (members, host_change): (&[MemberSnapshot], bool),
        (retiring, excluded): (&BTreeSet<MemberId>, &BTreeSet<MemberId>),
    ) -> Vec<MemberId> {
        let managed = |member: &MemberSnapshot| {
            let candidate = member.candidate.as_ref();
            candidate.is_some_and(|id| controller.by_id.contains_key(id))
        };
        let mut surplus: Vec<_> = members
            .iter()
            .enumerate()
            .filter(|(index, member)| {
                !slots.members.contains(&Some(*index))
                    && !member.draining
                    // Complete without coverage: held.
                    && (member.covered != Directions::NONE
                        || member.complete
                        || retiring.contains(&member.id))
                    && (excluded.contains(&member.id)
                        || !host_change
                            && !member.kept
                            && !target.groups.is_empty()
                            && managed(member))
            })
            // A held member takes no coverage with it.
            .map(|(_, member)| (!retiring.contains(&member.id), !is_held(member), member.id))
            .collect();
        surplus.sort_unstable();
        surplus.into_iter().map(|(.., id)| id).collect()
    }

    fn new<D: Driver>(
        binding: &Binding<D>,
        session: &Session<D>,
        target: &SessionTarget,
        observed: &SessionObservation,
        (at, need): (Instant, Directions),
        (launched, last_pool): (&BTreeSet<usize>, Option<&str>),
    ) -> Self {
        let SessionObservation {
            capacity,
            ref members,
            paths: ref stats,
            host_change,
        } = *observed;
        let controller = &binding.controller;
        let schedule = &binding.dial_after;
        schedule.resolve_degradation(session.id(), capacity, (members, stats), at);
        let ReplacementPlan {
            retiring,
            avoided,
            epoch,
            mut next,
            stale,
        } = ReplacementPlan::new(binding, session, target, (members, stats), (capacity, at));
        let mut excluded = retiring.clone();
        let slots = QuotaMatching::match_target(controller, target, members, &excluded);
        Self::mark_rotation(
            binding,
            session,
            target.revision,
            &slots,
            (members, stats),
            (&mut excluded, &mut next),
            at,
        );
        // Which members stay is the host's to say until its change ends: only
        // the intents retire one meanwhile. The end wakes the planner.
        if host_change {
            excluded.clone_from(&retiring);
        }
        let slots = QuotaMatching::match_target(controller, target, members, &excluded);
        let mut plan = Self {
            deficit: slots.deficits(),
            pool: None,
            dial: None,
            moves: None,
            standby_start: false,
            needed: need,
            drain: Vec::new(),
            replace_limit: 1,
            epoch,
            next,
            retry: None,
            blocked: stale.then_some(ControllerBlock::StaleDecision),
            suppressed: Vec::new(),
            affinity: Vec::new(),
            affinity_wake: None,
            in_flight: BTreeMap::new(),
            in_flight_quotas: BTreeSet::new(),
            unsettled: Vec::new(),
        };
        let need = plan.needed;
        plan.unsettled = Self::install_preferences(binding, session, target, &slots, (members, at));
        let anchored = binding.observe_affinity(session, target, &slots, members, at, &mut plan);
        if need != Directions::NONE {
            let all: Vec<_> = controller
                .by_id
                .iter()
                .filter(|(_, index)| !launched.contains(index))
                .map(|(id, _)| TargetCandidate {
                    id: id.clone(),
                    send: None,
                    receive: None,
                })
                .collect();
            if let Some(index) = plan.consider(controller.choose(
                (schedule, session),
                &all,
                need,
                true,
                at,
                (&anchored, &avoided),
            )) {
                let expected = controller.member_spec(index).expected();
                plan.dial = Some((index, AttemptCause::Recovery, Directions::NONE));
                plan.blocked = None;
                plan.needed = need.difference(need.difference(expected));
                plan.epoch = 0;
                return plan;
            }
            let reason = plan.no_candidate();
            plan.blocked.get_or_insert(reason);
            return plan;
        }
        if target.groups.is_empty() && target.replace.is_empty() {
            return plan;
        }
        // Find deficits already present before excluding the intent's members.
        // If none of the intent's members filled a target slot, ordinary
        // reconciliation uses the outstanding target deficits to replace them.
        let before_replace = (!avoided.is_empty()).then(|| {
            let rotation = excluded.difference(&retiring).copied().collect();
            QuotaMatching::match_target(controller, target, members, &rotation)
        });
        let before_replace = before_replace.as_ref().filter(|before| {
            before
                .members
                .iter()
                .zip(&slots.members)
                .any(|(before, after)| before.is_some() && after.is_none())
        });
        let mut drain = Self::surplus(
            controller,
            target,
            &slots,
            (members, host_change),
            (&retiring, &excluded),
        );
        let count = slots.quota_slots.len();
        let pivot = last_pool.map_or(0, |last| {
            slots
                .quota_slots
                .partition_point(|&quota| slots.quotas[quota].0.id.as_str() <= last)
        });
        let order = (pivot..count).chain(0..pivot);
        // A replacement needs the join room of its candidate's attachments. A
        // group without it passes the start on to the next one, as every
        // other gate of a start does.
        let has_room = |replaced: &[MemberId], index| {
            let attachments = controller.candidate(index).layout.len();
            replaced.is_empty() || replacement_size(session, replaced, attachments) != 0
        };
        for i in order.clone() {
            if slots.members[i].is_some() {
                continue;
            }
            let (group, rule) = slots.quotas[slots.quota_slots[i]];
            let unrelated_growth = before_replace.is_some_and(|before| before.members[i].is_none());
            let no_avoidance = BTreeMap::new();
            let active_avoidance = if unrelated_growth {
                &no_avoidance
            } else {
                &avoided
            };
            let anchor = binding.anchor(group, rule);
            let selection = controller.grow(
                anchor.as_ref(),
                (schedule, session),
                rule,
                at,
                active_avoidance,
            );
            if selection.dial.is_none() {
                plan.note_in_flight(group, rule, &selection);
            }
            let moves = selection.moves;
            if let Some(index) = plan.consider(selection) {
                let count: usize = group
                    .quotas
                    .iter()
                    .fold(0, |count: usize, quota| count.saturating_add(quota.count));
                let replace_limit = group
                    .max_replace_batch
                    .map_or(1, NonZeroUsize::get)
                    .min(count.div_ceil(2))
                    .min(
                        slots
                            .quota_slots
                            .iter()
                            .zip(&slots.members)
                            .filter(|(quota, member)| {
                                **quota == slots.quota_slots[i] && member.is_none()
                            })
                            .count(),
                    );
                let replaced: Vec<MemberId> = drain
                    .iter()
                    .copied()
                    .filter(|id| !unrelated_growth || !retiring.contains(id))
                    .take(replace_limit.max(1))
                    .collect();
                if !has_room(&replaced, index) {
                    plan.blocked.get_or_insert(ControllerBlock::NoJoinCapacity);
                    continue;
                }
                if unrelated_growth {
                    drain.retain(|id| !retiring.contains(id));
                    plan.epoch = 0;
                }
                plan.start((group, rule), index, moves);
                plan.replace_limit = replace_limit;
                break;
            }
        }
        if plan.dial.is_none() && !plan.deficit.is_empty() {
            let reason = plan.no_candidate();
            plan.blocked.get_or_insert(reason);
            return plan;
        }
        if !host_change && plan.dial.is_none() && drain.is_empty() {
            for i in order {
                if let Some(index) = slots.members[i] {
                    let (group, quota) = slots.quotas[slots.quota_slots[i]];
                    // Affinity absorbs per-member upgrades.
                    if quota.affinity.is_some() || members[index].kept {
                        continue;
                    }
                    if let Some(candidate) = plan.consider(controller.upgrade(
                        schedule,
                        session,
                        &members[index],
                        quota,
                        at,
                    )) {
                        if !has_room(&[members[index].id], candidate) {
                            plan.blocked.get_or_insert(ControllerBlock::NoJoinCapacity);
                            continue;
                        }
                        plan.start((group, quota), candidate, None);
                        drain.push(members[index].id);
                        break;
                    }
                }
            }
        }
        if !host_change && plan.dial.is_none() && drain.is_empty() {
            for (quota, (group, rule)) in slots.quotas.iter().enumerate() {
                if rule.affinity.is_none() {
                    continue;
                }
                let matched = slots.quota_members(quota, members);
                let anchor = binding.anchor(group, rule);
                let (selection, retire) = controller.affine_replace(
                    anchor.as_ref(),
                    (schedule, session),
                    rule,
                    &matched,
                    at,
                );
                let moves = selection.moves;
                if let Some(candidate) = plan.consider(selection)
                    && let Some(retire) = retire
                {
                    if !has_room(&[retire], candidate) {
                        plan.blocked.get_or_insert(ControllerBlock::NoJoinCapacity);
                        continue;
                    }
                    plan.start((group, rule), candidate, moves);
                    drain.push(retire);
                    break;
                }
            }
        }
        drain.truncate(plan.replace_limit.max(1));
        plan.mark_replace(&drain);
        if plan.dial.is_some() {
            plan.blocked = None;
        }
        plan.drain = drain;
        plan
    }
}

struct Batch<D: Driver> {
    count: usize,
    change: CapacityChangeFor<D>,
    dial: Option<InProgress>,
}

struct InProgress {
    attempt: Attempt,
    index: usize,
    slot: usize,
    /// The directions whose degradation holds the batch's next start.
    need: Directions,
}

struct Recovery<D: Driver> {
    change: Option<CapacityChangeFor<D>>,
    running: Vec<InProgress>,
    retry_round: bool,
    launched: BTreeSet<usize>,
    stagger: Option<Instant>,
    awaiting_start: Option<Attempt>,
}

/// Required service still missing after adopting the confirmed alternatives.
struct RecoveryNeed(Directions);

impl RecoveryNeed {
    fn includes(&self, provided: Directions) -> bool {
        overlaps(self.0, provided)
    }

    fn confirmed(&mut self, covered: Directions) {
        self.0 = self.0.difference(covered);
    }
}

impl<D: Driver> Default for Recovery<D> {
    fn default() -> Self {
        Self {
            change: None,
            running: Vec::new(),
            retry_round: false,
            launched: BTreeSet::new(),
            stagger: None,
            awaiting_start: None,
        }
    }
}

impl<D: Driver> Recovery<D> {
    fn round_ended(&self, need: Directions, plan: &Plan) -> bool {
        need != Directions::NONE
            && self.running.is_empty()
            && plan.dial.is_none()
            && !self.launched.is_empty()
    }

    fn observe(
        &mut self,
        capacity: CapacitySnapshot<()>,
        members: &[MemberSnapshot],
        last_attempt: &mut Option<crate::AttemptResult>,
    ) -> Directions {
        if let Some(attempt) = &self.awaiting_start {
            let snapshot = attempt.snapshot();
            if let Some(started) = snapshot.started {
                self.stagger = started.checked_add(CONTROLLER_STAGGER);
                self.awaiting_start = None;
            } else if snapshot.result.is_some() {
                self.awaiting_start = None;
            }
        }
        let Some(change) = &self.change else {
            return capacity.required.difference(capacity.covered);
        };
        let mut need = RecoveryNeed(
            members
                .iter()
                .filter(|member| {
                    !self
                        .running
                        .iter()
                        .any(|dial| dial.attempt.member() == member.id)
                })
                .fold(capacity.required, |need, member| {
                    need.difference(member.covered)
                }),
        );
        self.running.sort_by_cached_key(|dial| {
            let at = dial.attempt.finished_at();
            (at.is_none(), at)
        });
        let mut failed = false;
        self.running.retain_mut(|dial| {
            if let Some(result) = dial.attempt.snapshot().result {
                let wanted = if result.reason == AttemptReason::Confirmed {
                    need.0
                } else {
                    Directions::NONE
                };
                need.confirmed(change.finish_recovery(dial.slot, wanted));
                if result.reason == AttemptReason::DialAfter {
                    self.launched.remove(&dial.index);
                }
                // Every failure drew a recovery retry; the next round waits for it.
                self.retry_round |= result.reason.is_failure();
                failed |= result.reason != AttemptReason::Confirmed;
                *last_attempt = Some(result);
                false
            } else if need.includes(dial.attempt.snapshot().need) {
                true
            } else {
                change.finish_recovery(dial.slot, Directions::NONE);
                if let Some(result) = dial.attempt.snapshot().result {
                    *last_attempt = Some(result);
                }
                if self
                    .awaiting_start
                    .as_ref()
                    .is_some_and(|attempt| attempt.member() == dial.attempt.member())
                {
                    self.awaiting_start = None;
                }
                false
            }
        });
        let covered_by_running = self.running.iter().fold(Directions::NONE, |covered, dial| {
            covered.union(dial.attempt.snapshot().need)
        });
        if failed && !covered_by_running.contains(need.0) {
            self.stagger = None;
        }
        if need.0 == Directions::NONE {
            *self = Self::default();
        } else if self.running.is_empty() && !change.recovery_active() {
            self.change = None;
            self.stagger = None;
        }
        need.0
    }

    fn start(&mut self, change: Option<CapacityChangeFor<D>>, dial: InProgress) {
        if let Some(change) = change {
            debug_assert!(self.change.is_none());
            self.change = Some(change);
        }
        self.launched.insert(dial.index);
        self.awaiting_start = Some(dial.attempt.clone());
        self.running.push(dial);
    }
}

/// The latest recovery start that leaves a full attempt before the session's
/// resume grace expires, while it is suspended.
fn recovery_cutoff<D: Driver>(session: &Session<D>, attempt_timeout: Duration) -> Option<Instant> {
    grace_cutoff(
        session.shared().lock().core.recovery_grace_deadline(),
        attempt_timeout,
    )
}

/// Without a known grace deadline there is no cap.
fn grace_cutoff(grace: Option<Instant>, attempt_timeout: Duration) -> Option<Instant> {
    grace.and_then(|grace| grace.checked_sub(attempt_timeout))
}

fn overlaps(first: Directions, second: Directions) -> bool {
    first.difference(second) != first
}

impl<D: Driver> Binding<D> {
    /// Counts a reconcile pass for tests that bound the loop's wakeups.
    #[cfg(test)]
    fn count_pass(&self) {
        self.passes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(not(test))]
    const fn count_pass(&self) {
        let _ = self;
    }

    fn suppress_stale(&self, target: &SessionTarget, members: &[MemberSnapshot]) {
        for input in target
            .replace
            .iter()
            .flat_map(|intent| &intent.observations)
        {
            if let Some(index) = members
                .iter()
                .find(|m| m.id == input.member)
                .and_then(|m| m.candidate.as_ref())
                .and_then(|id| self.controller.by_id.get(id))
            {
                self.controller.source.suppress_due(
                    &self.owner,
                    &self.controller.candidate(*index),
                    super::cache::StartKind::Ordinary,
                    ControllerBlock::StaleDecision,
                );
            }
        }
    }

    /// The anchor of `rule`, which has one only with affinity.
    fn anchor(&self, group: &GroupTarget, rule: &MemberQuota) -> Option<CandidateId> {
        rule.affinity?;
        lock(&self.affinity).anchor(&group.id, &rule.id).cloned()
    }

    /// Commits the quota anchors for the observed member table, publishes
    /// their changes, and fills the plan's affinity view. Returns the
    /// anchored candidates.
    fn observe_affinity(
        &self,
        session: &Session<D>,
        target: &SessionTarget,
        slots: &QuotaMatching<'_>,
        members: &[MemberSnapshot],
        at: Instant,
        plan: &mut Plan,
    ) -> BTreeSet<usize> {
        let controller = &self.controller;
        let schedule = &self.dial_after;
        let affine: Vec<_> = slots
            .quotas
            .iter()
            .enumerate()
            .filter(|(_, (_, rule))| rule.affinity.is_some())
            .collect();
        if affine.is_empty() && lock(&self.affinity).anchored().next().is_none() {
            lock(&self.affinity).observe(&[], &[], |_, _, _| None, |_| 0);
            return BTreeSet::new();
        }
        // Admission reads the session, so probe before taking its owner.
        let mut unavailable = BTreeMap::new();
        for (_, (group, rule)) in &affine {
            let anchor = lock(&self.affinity).anchor(&group.id, &rule.id).cloned();
            if let Some(path) = anchor.and_then(|id| rule.candidates.iter().find(|p| p.id == id)) {
                let (_, blocker) =
                    controller.affinity_probe(schedule, session, path, rule.directions, at);
                unavailable.insert((group.id.as_str(), rule.id.as_str()), blocker);
            }
        }
        let quotas: Vec<_> = affine
            .iter()
            .map(|&(quota, (group, rule))| affinity::QuotaMembers {
                group: &group.id,
                quota: &rule.id,
                candidates: rule.candidates.iter().map(|p| &p.id).collect(),
                members: slots.quota_members(quota, members),
            })
            .collect();
        let settled = lock(&self.replaced);
        let replaced: Vec<_> = target
            .replace
            .iter()
            .filter(|intent| {
                !intent.members.is_empty()
                    && intent
                        .members
                        .iter()
                        .all(|id| settled.contains(id) && members.iter().all(|m| m.id != *id))
            })
            .map(|intent| intent.id.as_str())
            .collect();
        drop(settled);
        let registration =
            |id: &CandidateId| controller.by_id.get(id).copied().unwrap_or(usize::MAX);
        session.command(|state| {
            if !state.controller_current((self.generation, target.revision)) {
                return;
            }
            let changes = lock(&self.affinity).observe(
                &quotas,
                &replaced,
                |group, quota, _| unavailable.get(&(group, quota)).copied().flatten(),
                registration,
            );
            for change in changes {
                state.app_event(crate::SessionEvent::QuotaCarrierChanged {
                    group: change.group,
                    quota: change.quota,
                    from: change.from,
                    to: change.to,
                    cause: change.cause,
                    blocker: change.blocker,
                });
            }
        });
        let mut anchored = BTreeSet::new();
        for (_, (group, rule)) in &affine {
            let anchor = lock(&self.affinity).anchor(&group.id, &rule.id).cloned();
            let mut view = QuotaAffinityView {
                group: group.id.clone(),
                quota: rule.id.clone(),
                anchor: anchor.clone(),
                return_candidate: None,
                return_eligible_at: None,
                blocked: None,
            };
            if let Some(&index) = anchor.as_ref().and_then(|id| controller.by_id.get(id)) {
                anchored.insert(index);
                if let Some(path) = rule
                    .candidates
                    .iter()
                    .find(|p| Some(&p.id) == anchor.as_ref())
                {
                    let (selection, unavailable) =
                        controller.affinity_probe(schedule, session, path, rule.directions, at);
                    if selection.dial.is_none() {
                        view.blocked = selection
                            .suppressed
                            .first()
                            .map(|s| s.reason)
                            .or(unavailable)
                            .map(ControllerBlock::from_admission);
                    }
                }
                let ahead = controller.return_target((schedule, session), rule, index, at);
                view.return_candidate = ahead.candidate.map(|i| controller.id(i).clone());
                view.return_eligible_at = ahead.eligible_at;
                if let Some(due) = ahead.eligible_at.filter(|&due| due > at) {
                    plan.affinity_wake = earliest(plan.affinity_wake, Some(due));
                }
            }
            plan.affinity.push(view);
        }
        anchored
    }

    fn detach(&self) {
        let _install = lock(&self.install);
        if let Some(session) = self.session.upgrade() {
            session.command(|state| {
                if let Some(pool) = &mut state.control
                    && pool.changes.controller.map(|stamp| stamp.0) == Some(self.generation)
                {
                    pool.changes.controller = None;
                    pool.demand = None;
                    state.transfer_controller_feedback(None);
                    super::capacity_change::invalidate_batches(state, 0, true, state.now());
                    state.core.set_member_rotation(&[]);
                    state.notify_capacity_change();
                }
            });
        }
        self.revoke();
    }

    fn revoke(&self) {
        self.stop.send_replace(true);
        self.owner.withdraw();
    }

    fn update_pending(
        &self,
        revision: u64,
        plan: &mut Plan,
        active: bool,
        need: Directions,
    ) -> bool {
        let _install = lock(&self.install);
        if *self.stop.borrow() || self.target.borrow().revision != revision {
            return false;
        }
        match plan.blocked {
            Some(
                ControllerBlock::Execution
                | ControllerBlock::InFlight
                | ControllerBlock::Cleanup
                | ControllerBlock::QueueFull,
            ) => {}
            // Work in progress waits for its commit, not for domain permits:
            // withdraw the demand a renewed target queued so arbitration
            // does not keep waking this binding.
            Some(
                ControllerBlock::Stability
                | ControllerBlock::Confirmation
                | ControllerBlock::Coverage
                | ControllerBlock::StaleDecision,
            ) if active => {
                self.owner.withdraw();
            }
            // Work blocked by its own capacity, authorization, retry or
            // deadline gives up its ready position; it enters again at the
            // tail once ready.
            Some(
                ControllerBlock::Cooling
                | ControllerBlock::RecoveryWait
                | ControllerBlock::PeerRetry
                | ControllerBlock::RefusalBackoff
                | ControllerBlock::DialAfter
                | ControllerBlock::Deadline
                | ControllerBlock::Capacity
                | ControllerBlock::StaleTarget
                | ControllerBlock::OwnerClosed
                | ControllerBlock::NoJoinCapacity
                | ControllerBlock::NoEligibleCandidate
                | ControllerBlock::CandidateAvoided
                | ControllerBlock::Unauthorized,
            ) => {
                self.owner.withdraw();
            }
            None if active
                || (plan.dial.is_none()
                    && plan.drain.is_empty()
                    && plan.deficit.is_empty()
                    && need == Directions::NONE) =>
            {
                self.owner.withdraw();
            }
            _ => {
                if !active
                    && (need != Directions::NONE
                        || !plan.deficit.is_empty()
                        || !plan.drain.is_empty())
                    && matches!(self.owner.enqueue(), Err(ControllerError::QueueFull))
                {
                    plan.blocked = Some(ControllerBlock::QueueFull);
                } else {
                    self.owner.blocked();
                }
            }
        }
        true
    }

    /// Evaluates the roles of every quota from the roles last applied,
    /// records those of the quotas with a primary percent and returns the
    /// standby members, those of them that would be primary were they
    /// settled, and whether a role flipped. A quota whose percent
    /// became zero returns its members to primary, which flips the standby
    /// ones.
    fn assign_roles(
        &self,
        slots: &QuotaMatching<'_>,
        members: &[MemberSnapshot],
        at: Instant,
    ) -> (BTreeSet<MemberId>, Vec<MemberId>, bool) {
        let controller = &self.controller;
        let d160 = controller.choice == ChoicePolicy::D160;
        let mut applied = lock(&self.roles);
        let mut next = BTreeMap::new();
        let mut standby = BTreeSet::new();
        let mut unsettled = Vec::new();
        let mut flipped = false;
        let empty = roles::Applied::new();
        for (quota, (group, rule)) in slots.quotas.iter().enumerate() {
            let key = (group.id.clone(), rule.id.clone());
            let previous = applied.get(&key).unwrap_or(&empty);
            if rule.primary_percent == 0 && previous.is_empty() {
                continue;
            }
            let candidates: BTreeMap<_, _> = rule
                .candidates
                .iter()
                .map(|path| {
                    let index = controller.by_id[&path.id];
                    let candidate = controller.candidate(index);
                    let score = controller.score(index, at);
                    let degraded = self
                        .dial_after
                        .degraded_until(&path.id, rule.directions)
                        .is_some_and(|end| at < end);
                    let role = roles::RoleCandidate {
                        order: order_key(
                            candidate.standby,
                            candidate.tier,
                            d160.then_some(score.score),
                            index,
                        ),
                        standby: candidate.standby,
                        tier: candidate.tier,
                        score,
                        degraded,
                    };
                    (&path.id, role)
                })
                .collect();
            let inputs: Vec<_> = slots
                .quota_members(quota, members)
                .into_iter()
                .map(|member| roles::RoleInput {
                    id: member.id,
                    candidate: member.candidate.as_ref().and_then(|id| candidates.get(id)),
                    settled: is_settled(member),
                    held: !member.held.is_empty(),
                })
                .collect();
            let ranking = roles::RoleRanking {
                percent: rule.primary_percent,
                ratio: controller.upgrade_ratio,
                d160,
            };
            let (roles, waiting) = roles::evaluate(ranking, &inputs, previous);
            unsettled.extend(waiting);
            flipped |= roles::flipped(rule.primary_percent, previous, &roles);
            if rule.primary_percent != 0 {
                standby.extend(roles.iter().filter(|&(_, &p)| !p).map(|(&id, _)| id));
                next.insert(key, roles);
            }
        }
        *applied = next;
        (standby, unsettled, flipped)
    }

    /// Asks for the evidence that settles `members`: an idle pipe is
    /// otherwise probed late or never. A pipe that was asked and has not
    /// answered is not asked again.
    fn observe_stability(&self, session: &Session<D>, revision: u64, members: &[MemberId]) {
        if members.is_empty() {
            return;
        }
        session.command(|state| {
            if !state.controller_current((self.generation, revision)) {
                return;
            }
            let at = state.now();
            for member in state.core.members() {
                if members.contains(&member.id) {
                    for pipe in member.pipes {
                        state.core.observe_pipe_stability(pipe, at);
                    }
                }
            }
        });
    }

    /// The applied roles of the target's quotas with a primary percent.
    fn roles_view(&self, target: &SessionTarget) -> Vec<QuotaRoles> {
        let applied = lock(&self.roles);
        let mut out: Vec<_> = target
            .groups
            .iter()
            .flat_map(|group| group.quotas.iter().map(move |quota| (group, quota)))
            .filter(|(_, quota)| quota.primary_percent != 0)
            .map(|(group, quota)| {
                let mut view = QuotaRoles {
                    group: group.id.clone(),
                    quota: quota.id.clone(),
                    primary_percent: quota.primary_percent,
                    primary: Vec::new(),
                    standby: Vec::new(),
                };
                let key = (group.id.clone(), quota.id.clone());
                for (&id, &primary) in applied.get(&key).into_iter().flatten() {
                    if primary {
                        view.primary.push(id);
                    } else {
                        view.standby.push(id);
                    }
                }
                view
            })
            .collect();
        out.sort_unstable_by(|a, b| (&a.group, &a.quota).cmp(&(&b.group, &b.quota)));
        out
    }

    fn publish_snapshot(
        &self,
        session: &Session<D>,
        target: &SessionTarget,
        observed: SessionObservation,
        plan: Plan,
        attempts: Vec<crate::AttemptId>,
        last_attempt: Option<crate::AttemptResult>,
    ) {
        let _install = lock(&self.install);
        let revision = target.revision;
        if *self.stop.borrow() || self.target.borrow().revision != revision {
            return;
        }
        let (domain_openers, domain_cleanup) = self.controller.domain.usage();
        let (host_calls_in_flight, cleanup_in_flight) = self.owner.usage();
        let SessionObservation {
            capacity,
            members,
            paths,
            ..
        } = observed;
        self.snapshot.send_replace(ControllerSnapshot {
            evidence: evidence::capture(
                session.id(),
                (self.generation, revision),
                capacity,
                &members,
                &paths,
            ),
            generation: self.generation,
            predecessor: self.predecessor,
            revision,
            capacity,
            replacements: replacement_states(target, &members, capacity, &lock(&self.replaced)),
            members,
            paths,
            deficits: plan.deficit,
            attempts,
            last_attempt,
            blocked: plan.blocked,
            next_retry: plan.next,
            host_calls_in_flight,
            cleanup_in_flight,
            domain_openers,
            domain_cleanup,
            affinity: plan.affinity,
            affinity_switches: lock(&self.affinity).switches,
            roles: self.roles_view(target),
        });
    }
}

struct SessionObservation {
    capacity: CapacitySnapshot<()>,
    members: Vec<MemberSnapshot>,
    paths: Vec<crate::PipeStats>,
    /// A capacity change of the host is unfinished.
    host_change: bool,
}

struct BindingCount<'a>(&'a watch::Sender<usize>);

impl Drop for BindingCount<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

async fn reconcile<D: Driver>(binding: Arc<Binding<D>>) {
    let _bound = BindingCount(&binding.controller.bindings);
    let live = super::resources::Live::<{ super::resources::Kind::Maintainer as usize }>::new();
    let controller = &binding.controller;
    let mut domain_changes = controller.domain.subscribe();
    let mut target_changes = binding.target.subscribe();
    let mut cache = controller.cache.subscribe();
    let mut stopped = binding.stop.subscribe();
    let mut closed = controller.closed.subscribe();
    let Some(shared) = binding.session.shared() else {
        binding.revoke();
        binding.done.send_replace(true);
        return;
    };
    let mut carrier_release = shared.lock().observe_carrier_release();
    drop(shared);
    let mut in_progress: Option<Batch<D>> = None;
    let mut recovery = Recovery::default();
    let mut admission = None;
    let mut current_revision = None;
    let mut last_attempt = None;
    let mut last_pool: Option<String> = None;
    loop {
        binding.count_pass();
        if *stopped.borrow() || *closed.borrow() {
            break;
        }
        let Some(session) = binding.session.upgrade() else {
            break;
        };
        if session.close_reason().is_some() {
            break;
        }
        let target = target_changes.borrow_and_update().clone();
        let at = controller.clock.now();
        let observed = {
            let state = session.shared().lock();
            SessionObservation {
                capacity: state.capacity(),
                members: state.core.members(),
                paths: state.control_paths(),
                host_change: state.host_change_unfinished(),
            }
        };
        let capacity = observed.capacity;
        if current_revision != Some((target.revision, capacity.policy_revision)) {
            if in_progress.as_ref().is_some_and(|work| {
                !work.change.is_current(
                    (binding.generation, target.revision),
                    capacity.policy_revision,
                )
            }) {
                in_progress = None;
            }
            recovery = Recovery::default();
            admission = None;
            current_revision = Some((target.revision, capacity.policy_revision));
        }
        let need = recovery.observe(capacity, &observed.members, &mut last_attempt);
        if session.shared().lock().capacity().observed != capacity.observed {
            continue;
        }
        let feedback = session.command(|state| {
            if state.controller_current((binding.generation, target.revision)) {
                state.observe_controller_feedback()
            } else {
                None
            }
        });
        let mut plan = Plan::new(
            &binding,
            &session,
            &target,
            &observed,
            (at, need),
            (&recovery.launched, last_pool.as_deref()),
        );
        let round_ended = recovery.round_ended(need, &plan);
        let parked = round_ended && !recovery.retry_round && plan.suppressed.is_empty();
        if round_ended && recovery.retry_round {
            recovery = Recovery::default();
            plan = Plan::new(
                &binding,
                &session,
                &target,
                &observed,
                (at, need),
                (&recovery.launched, last_pool.as_deref()),
            );
        }
        plan.next = earliest(earliest(plan.next, feedback), plan.affinity_wake);
        binding.observe_stability(&session, target.revision, &plan.unsettled);
        let mut attempts: Vec<_> = recovery
            .running
            .iter()
            .map(|dial| dial.attempt.snapshot().id)
            .filter(|id| id.0 != 0)
            .collect();
        if need != Directions::NONE {
            // A direction can become eligible while an ordinary rotation is pending.
            in_progress = None;
            if let Some(due) = recovery.stagger.filter(|&due| due > at) {
                plan.next = plan.next.filter(|_| plan.dial.is_none()).max(Some(due));
            } else if recovery.awaiting_start.is_none() {
                plan.count_due_starts(&binding, &session, target.revision, recovery.stagger);
                if plan.dial.is_some() {
                    match apply_plan(
                        &binding,
                        &session,
                        &target,
                        capacity,
                        &plan,
                        (&mut admission, Some(&mut recovery)),
                    ) {
                        Ok(_) => {}
                        Err(block) => plan.blocked = Some(block),
                    }
                }
            }
        } else if let Some(job) = in_progress.as_mut() {
            match drive_batch(
                &binding,
                &session,
                &target,
                job,
                &mut plan,
                &mut attempts,
                &mut last_attempt,
            ) {
                BatchProgress::Done => {
                    in_progress = None;
                    continue;
                }
                BatchProgress::Advanced => continue,
                BatchProgress::Waiting => {}
            }
        } else {
            let epoch_ready = plan.epoch <= session.security().epoch().unwrap_or(0);
            if epoch_ready {
                plan.count_due_starts(&binding, &session, target.revision, None);
            }
            if (plan.dial.is_some() || !plan.drain.is_empty()) && plan.blocked.is_none() {
                if epoch_ready {
                    match apply_plan(
                        &binding,
                        &session,
                        &target,
                        capacity,
                        &plan,
                        (&mut admission, None),
                    ) {
                        Ok(job) => {
                            if plan.pool.is_some() {
                                last_pool = plan.pool.take();
                            }
                            commit_at_deadline(&binding, &target, job.as_ref().map(|j| &j.change));
                            in_progress = job;
                            continue;
                        }
                        Err(block) => plan.blocked = Some(block),
                    }
                } else {
                    session.command(|state| {
                        state.advance_controller_epoch(
                            (binding.generation, target.revision),
                            capacity.policy_revision,
                        );
                    });
                    plan.blocked = Some(ControllerBlock::Epoch);
                }
            }
        }
        if plan.blocked == Some(ControllerBlock::DialAfter)
            && let Some((index, ..)) = plan.dial
        {
            let after = binding
                .dial_after
                .blocked(controller.id(index), controller.clock.now());
            plan.next = earliest(plan.next, after);
        }
        if plan.dial.is_none() {
            admission = None;
        }
        let active = in_progress.is_some() || !recovery.running.is_empty();
        if !active && plan.dial.is_none() && plan.suppressed.is_empty() && plan.deficit.is_empty() {
            binding.owner.starts.end();
        }
        if !binding.update_pending(target.revision, &mut plan, active, need) {
            continue;
        }
        // For pending commits the core publishes the wakeup when stability,
        // epoch or protocol occupancy changes. Cache and budget wakeups can
        // come from work on a different session in this controller domain.
        let ready_at = plan.next.filter(|&due| due > at);
        // A pass blocked by its own capacity or policy is not helped by
        // the domain wake that withdrawing its demand just published.
        let wait_domain = parked || plan.waits_for_domain();
        binding.publish_snapshot(
            &session,
            &target,
            observed,
            plan,
            attempts,
            last_attempt.clone(),
        );
        let shared = session.shared().clone();
        drop(session);
        if parked {
            cache.borrow_and_update();
            domain_changes.borrow_and_update();
            carrier_release.borrow_and_update();
        }
        tokio::select! {
            biased;
            _ = stopped.wait_for(|&stopped| stopped) => break,
            _ = closed.wait_for(|&closed| closed) => break,
            _ = target_changes.changed() => {}
            _ = capacity_changed(&shared, capacity.observed) => {}
            _ = carrier_release.changed() => {}
            _ = cache.changed() => {}
            () = async {
                if let Some(at) = ready_at {
                    super::deadline::sleep::<D>(&controller.clock, Some(at)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = domain_changes.changed(), if wait_domain => {}
        }
        if parked {
            recovery.retry_round = true;
        }
    }
    // The handle keeps its work's logical end: an attempt that a takeover
    // or release finished is no longer running, and the latest result is
    // the handle's last attempt.
    let ended: Vec<_> = recovery
        .running
        .iter()
        .chain(in_progress.as_ref().and_then(|job| job.dial.as_ref()))
        .filter_map(|dial| dial.attempt.snapshot().result)
        .collect();
    if !ended.is_empty() {
        binding.snapshot.send_modify(|snapshot| {
            snapshot
                .attempts
                .retain(|id| !ended.iter().any(|result| result.id == *id));
            if let Some(last) = ended.into_iter().last() {
                snapshot.last_attempt = Some(last);
            }
        });
    }
    drop(in_progress);
    drop(recovery);
    drop(admission);
    binding.detach();
    drop(live);
    binding.done.send_replace(true);
}

enum BatchProgress {
    Done,
    Advanced,
    Waiting,
}

fn drive_batch<D: Driver>(
    binding: &Binding<D>,
    session: &Session<D>,
    target: &SessionTarget,
    job: &mut Batch<D>,
    plan: &mut Plan,
    attempts: &mut Vec<crate::AttemptId>,
    last_attempt: &mut Option<crate::AttemptResult>,
) -> BatchProgress {
    if job.change.lost_member().is_some() {
        return BatchProgress::Done;
    }
    let ready = if let Some(dial) = job.dial.as_mut() {
        if let Some(result) = dial.attempt.snapshot().result {
            let confirmed = result.reason == AttemptReason::Confirmed;
            *last_attempt = Some(result);
            if !confirmed {
                return BatchProgress::Done;
            }
            if dial.slot + 1 == job.count {
                true
            } else {
                match start_replacement(
                    binding,
                    target,
                    &job.change,
                    (dial.index, dial.slot + 1, dial.need),
                ) {
                    Ok(next) => {
                        *dial = next;
                        return BatchProgress::Advanced;
                    }
                    // The change was withdrawn.
                    Err(ControllerBlock::StaleTarget) => return BatchProgress::Done,
                    Err(block) => {
                        plan.blocked = Some(block);
                        false
                    }
                }
            }
        } else {
            plan.hold_behind(dial, attempts, binding, session, target.revision);
            false
        }
    } else {
        true
    };
    if ready {
        if let Err(
            block @ (ControllerBlock::Stability
            | ControllerBlock::Coverage
            | ControllerBlock::Cleanup
            | ControllerBlock::QueueFull
            | ControllerBlock::StaleDecision),
        ) = commit_change(binding, target, &job.change)
        {
            plan.blocked = Some(block);
        } else {
            return BatchProgress::Done;
        }
    }
    BatchProgress::Waiting
}

/// Whether an unfinished change of the host keeps the controller from
/// beginning to drain these members: unless an intent of the target names
/// them all.
fn host_change_holds<D: Driver>(
    state: &State<D>,
    target: &SessionTarget,
    drain: &[MemberId],
) -> bool {
    let named = |id| target.replace.iter().any(|r| r.members.contains(id));
    state.host_change_unfinished() && !drain.iter().all(named)
}

/// How many of the drained members, in order, one replacement start with
/// `attachments` attachments replaces at once; zero when the join room admits
/// none. The room depends on the drained prefix: only the local attachments
/// of drained members return a steady slot. The core's rule is the one
/// admission applies to the batch.
fn replacement_size<D: Driver>(
    session: &Session<D>,
    drain: &[MemberId],
    attachments: usize,
) -> usize {
    let state = session.shared().lock();
    let (now, reserved) = (state.now(), state.reserved_joins());
    (1..=drain.len())
        .rev()
        .find(|&size| {
            state
                .core
                .replacement_join_room(now, &drain[..size], reserved)
                >= size * attachments
        })
        .unwrap_or(0)
}

fn apply_plan<D: Driver>(
    binding: &Binding<D>,
    session: &Session<D>,
    target: &SessionTarget,
    capacity: CapacitySnapshot<()>,
    plan: &Plan,
    (admission, recovery): (&mut Option<ChangeAdmissionFor<D>>, Option<&mut Recovery<D>>),
) -> Result<Option<Batch<D>>, ControllerBlock> {
    let _install = lock(&binding.install);
    if let Some(block) = ControllerBlock::superseded(
        *binding.stop.borrow(),
        binding.target.borrow().revision,
        target.revision,
    ) {
        return Err(block);
    }
    // The host may have kept or unclaimed a member since the plan was made.
    if !plan.drains_managed(target, &session.membership().capacity().members) {
        return Err(ControllerBlock::StaleTarget);
    }
    // It may also have begun a change, up to the admission of this one.
    let host_yields = |state: &State<D>| {
        if host_change_holds(state, target, &plan.drain) {
            return Err(ChangeError::Stale);
        }
        Ok(())
    };
    let controller = &binding.controller;
    let owner = &binding.owner;
    owner
        .enqueue()
        .map_err(|error| ControllerBlock::from_owner(&error))?;
    let mut request = ChangeRequest::new(&capacity, controller.timeout);
    request.credential.clone_from(&target.credential);
    request.drain.clone_from(&plan.drain);
    request.min_epoch = plan.epoch;
    let Some((index, cause, need)) = plan.dial else {
        let change = session
            .begin_target_change(
                request,
                Some((binding.generation, target.revision)),
                host_yields,
            )
            .map_err(|error| blocked(&error))?;
        return Ok(Some(Batch {
            change,
            dial: None,
            count: 0,
        }));
    };
    // The key this attempt starts under, for admission, its feedback and
    // the release of its token alike.
    let candidate = controller.candidate(index);
    let (cutoff, stagger) = if cause == AttemptCause::Recovery {
        (
            recovery_cutoff(session, controller.timeout),
            recovery.as_ref().and_then(|recovery| recovery.stagger),
        )
    } else {
        (None, None)
    };
    let gate = binding
        .dial_after
        .gate(controller.id(index))
        .with_recovery(cutoff, stagger)
        .with_degradation(need);
    let recovery_start = gate.start_kind(cause == AttemptCause::Recovery);
    let count_block = |error: ChangeError| {
        let block = start_blocked(&error);
        controller
            .source
            .suppress_due(owner, &candidate, recovery_start, block);
        block
    };
    let mut spec = controller.member_spec(index);
    if plan.standby_start {
        roles::join_standby(&mut spec);
    }
    let count = if request.drain.is_empty() {
        1
    } else {
        let count = replacement_size(session, &request.drain, candidate.layout.len());
        if count == 0 {
            *admission = None;
            return Err(ControllerBlock::NoJoinCapacity);
        }
        request.drain.truncate(count);
        count
    };
    request.add.resize(count, spec);
    if admission
        .as_ref()
        .is_none_or(|waiting| !waiting.matches(&request, (binding.generation, target.revision)))
    {
        *admission = Some(
            session
                .queue_target_change(request, Some((binding.generation, target.revision)))
                .map_err(count_block)?,
        );
    }
    let mut granted = None;
    let mut domain_block = None;
    let mode = recovery
        .as_ref()
        .map_or(RecoveryAdmission::Ordinary, |recovery| {
            recovery.change.as_ref().map_or(
                RecoveryAdmission::Begin,
                CapacityChangeFor::continue_recovery,
            )
        });
    let next = admission
        .as_mut()
        .expect("queued change")
        .try_admit_with(mode, |state| {
            if let Err(error) = host_yields(state) {
                domain_block = Some(blocked(&error));
                return Err(error);
            }
            match controller.source.grant_attempt(
                owner,
                &candidate,
                candidate.layout.len(),
                cause == AttemptCause::Recovery,
                false,
                &gate,
            ) {
                Ok(grant) => {
                    granted = Some(grant);
                    Ok(())
                }
                Err(reason) => {
                    domain_block = Some(reason);
                    Err(ChangeError::Capacity)
                }
            }
        });
    if !matches!(next, Err(ChangeError::Capacity)) {
        *admission = None;
    }
    if matches!(next, Err(ChangeError::Deadline)) {
        owner.withdraw();
    }
    let (change, slot) = next.map_err(|error| {
        if matches!(error, ChangeError::Cancelled | ChangeError::Deadline)
            && let Some(recovery) = recovery.as_ref()
            && recovery.running.is_empty()
        {
            // An expired transaction is replaced after its last attempt settles.
            owner.blocked();
        }
        domain_block.unwrap_or_else(|| count_block(error))
    })?;
    let batch = change
        .as_ref()
        .or_else(|| recovery.as_ref().and_then(|race| race.change.as_ref()))
        .expect("admitted batch");
    let (grant, permit) = granted.expect("admitted controller change");
    controller.cache.prime(candidate.key(), &candidate);
    let attempt = batch
        .start_member_with(
            slot,
            candidate.start_opener(),
            cause,
            (cause == AttemptCause::Recovery).then_some(plan.needed),
            Some(super::capacity_change::ManagedAttempt::new(
                permit,
                grant,
                MemberOrigin::of(&candidate),
            )),
        )
        .map_err(|error| {
            if recovery.is_some() {
                batch.finish_recovery(slot, Directions::NONE);
            }
            count_block(error)
        })?;
    if let Some((group, quota, why)) = &plan.moves {
        lock(&binding.affinity).started((group, quota), controller.id(index).clone(), *why);
    }
    let dial = InProgress {
        attempt,
        index,
        slot,
        need,
    };
    if let Some(recovery) = recovery {
        recovery.start(change, dial);
        Ok(None)
    } else {
        Ok(Some(Batch {
            change: change.expect("new batch"),
            dial: Some(dial),
            count,
        }))
    }
}

fn start_replacement<D: Driver>(
    binding: &Binding<D>,
    target: &SessionTarget,
    change: &CapacityChangeFor<D>,
    (index, slot, need): (usize, usize, Directions),
) -> Result<InProgress, ControllerBlock> {
    let _install = lock(&binding.install);
    if let Some(block) = ControllerBlock::superseded(
        *binding.stop.borrow(),
        binding.target.borrow().revision,
        target.revision,
    ) {
        return Err(block);
    }
    let controller = &binding.controller;
    let candidate = controller.candidate(index);
    let gate = binding
        .dial_after
        .gate(controller.id(index))
        .with_degradation(need);
    binding
        .owner
        .enqueue()
        .map_err(|error| ControllerBlock::from_owner(&error))?;
    let (grant, permit) = controller.source.grant_attempt(
        &binding.owner,
        &candidate,
        candidate.layout.len(),
        false,
        false,
        &gate,
    )?;
    let attempt = change
        .start_member_with(
            slot,
            candidate.start_opener(),
            AttemptCause::Target,
            None,
            Some(super::capacity_change::ManagedAttempt::new(
                permit,
                grant,
                MemberOrigin::of(&candidate),
            )),
        )
        .map_err(|error| blocked(&error))?;
    Ok(InProgress {
        attempt,
        index,
        slot,
        need,
    })
}

/// The started batch's deadline verdict commits it through
/// [`commit_change`], with the retirement reservation, as this loop would.
fn commit_at_deadline<D: Driver>(
    binding: &Arc<Binding<D>>,
    target: &SessionTarget,
    change: Option<&CapacityChangeFor<D>>,
) {
    let Some(change) = change else {
        return;
    };
    let binding = Arc::downgrade(binding);
    let target = target.clone();
    change.set_verdict_commit(Box::new(move |change| {
        binding
            .upgrade()
            .is_some_and(|binding| commit_change(&binding, &target, change).is_ok())
    }));
}

fn commit_change<D: Driver>(
    binding: &Binding<D>,
    target: &SessionTarget,
    change: &CapacityChangeFor<D>,
) -> Result<(), ControllerBlock> {
    let _install = lock(&binding.install);
    if let Some(block) = ControllerBlock::superseded(
        *binding.stop.borrow(),
        binding.target.borrow().revision,
        target.revision,
    ) {
        return Err(block);
    }
    let owner = &binding.owner;
    let mut cleanup = None;
    let mut domain_block = None;
    let (result, retiring) = change
        .commit_controlled(
            |state, drain| target.check_evidence(state, Some(drain)),
            |pipes| {
                if pipes.is_empty() {
                    owner.withdraw();
                    return Ok(());
                }
                match owner.grant(
                    Demand {
                        opener: false,
                        cleanup: pipes.len(),
                    },
                    false,
                ) {
                    Ok(grant) => {
                        cleanup = Some(grant.cleanup);
                        Ok(())
                    }
                    Err(reason) => {
                        domain_block = Some(reason);
                        Err(ChangeError::Capacity)
                    }
                }
            },
        )
        .map_err(|error| domain_block.unwrap_or_else(|| blocked(&error)))?;
    lock(&binding.replaced).extend(result.draining.into_iter().filter(|id| {
        target
            .replace
            .iter()
            .any(|intent| intent.members.contains(id))
    }));
    if let Some(mut cleanup) = cleanup {
        for (outcome, permit) in retiring
            .into_iter()
            .zip(std::iter::from_fn(|| cleanup.split()))
        {
            D::spawn_controller(async move {
                let _permit = permit;
                outcome.released.wait().await;
            });
        }
    }
    Ok(())
}

/// The reason a blocked start reports and counts: [`blocked`], except
/// that missing direction coverage on a start means the candidate cannot
/// supply the needed directions (`coverage` names a retirement that would
/// remove required coverage, which no start reports).
fn start_blocked(error: &ChangeError) -> ControllerBlock {
    match error {
        ChangeError::Coverage => ControllerBlock::NoEligibleCandidate,
        error => blocked(error),
    }
}

/// The one classification of a capacity change error, for the snapshot and
/// the suppression counters alike.
fn blocked(error: &ChangeError) -> ControllerBlock {
    match error {
        ChangeError::Deadline => ControllerBlock::Deadline,
        ChangeError::Coverage => ControllerBlock::Coverage,
        ChangeError::Unauthorized => ControllerBlock::Unauthorized,
        ChangeError::StaleDecision => ControllerBlock::StaleDecision,
        ChangeError::Unstable => ControllerBlock::Stability,
        ChangeError::Epoch => ControllerBlock::Epoch,
        ChangeError::Unconfirmed => ControllerBlock::Confirmation,
        ChangeError::Closed(_) => ControllerBlock::OwnerClosed,
        ChangeError::Stale | ChangeError::Cancelled | ChangeError::UnknownMember(_) => {
            ControllerBlock::StaleTarget
        }
        _ => ControllerBlock::Capacity,
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct MemberOrigin {
    /// The key the member's feedback is charged to: the one it started under.
    pub(super) key: super::cache::Key,
    target: Option<String>,
    layout: Vec<Directions>,
}

impl MemberOrigin {
    fn of<D: Driver>(candidate: &Candidate<D>) -> Self {
        Self {
            key: super::cache::candidate_key(candidate.key(), candidate),
            target: candidate.target().map(|target| target.base().to_owned()),
            layout: candidate
                .layout
                .iter()
                .map(|part| part.directions)
                .collect(),
        }
    }

    /// Whether `other` describes the same candidate: carrier kind, variant,
    /// target and layout. The cache key is the attribution of feedback, not
    /// identity, and may differ after a rekey or between controllers.
    fn same_candidate(&self, other: &Self) -> bool {
        self.key.1 == other.key.1
            && self.key.2 == other.key.2
            && self.target == other.target
            && self.layout == other.layout
    }
}

pub(super) struct ControllerFeedback {
    pub(super) sources: BTreeMap<CandidateId, FeedbackSource>,
    pub(super) members: BTreeMap<MemberId, Arc<MemberFaults>>,
    pub(super) outage: super::cache::OutageLog,
}

impl<D: Driver> State<D> {
    fn host_change_unfinished(&self) -> bool {
        let control = self.control.as_ref();
        control.is_some_and(|control| control.changes.host_unfinished())
    }

    /// The binding's outage journal, after recording the current coverage.
    pub(super) fn outage_log(&self) -> Option<super::cache::OutageLog> {
        let log = self.control.as_ref()?.feedback.as_ref()?.outage.clone();
        log.observe(self.connected());
        Some(log)
    }

    fn connected(&self) -> bool {
        let (send, receive) = self.core.service_directions(&[]);
        send || receive
    }

    /// Coverage changes reach the binding through dispatch. A pipe that
    /// carries again ends an outage as a success.
    pub(super) fn observe_outage(&self) {
        if let Some(feedback) = self
            .control
            .as_ref()
            .and_then(|pool| pool.feedback.as_ref())
        {
            feedback.outage.observe(self.connected());
        }
    }

    /// Moves this controller's binding's recovery demand to the keys of
    /// `table`. A binding that was replaced or released has none.
    fn rekey_controller_demand(&mut self, binding: &Binding<D>, table: &[Arc<Candidate<D>>]) {
        let current = self.control.as_ref().is_some_and(|pool| {
            pool.changes.controller.map(|stamp| stamp.0) == Some(binding.generation)
        });
        if !current {
            return;
        }
        if let Some(demand) = self.control.as_mut().and_then(|pool| pool.demand.as_mut()) {
            demand.rekey(&binding.controller, table);
        }
        self.refresh_controller_demand();
    }

    pub(super) fn transfer_controller_feedback(&mut self, mut next: Option<ControllerFeedback>) {
        let at = self.now();
        let Some(pool) = self.control.as_mut() else {
            return;
        };
        if let Some(old) = pool.feedback.take() {
            if let Some(next) = &next {
                next.outage.adopt(&old.outage);
            }
            let paths = self.control_paths();
            let members = self.core.members();
            for (id, observer) in old.members {
                let member = members.iter().find(|member| member.id == id);
                if let Some(member) = member {
                    let metrics: Vec<_> = paths
                        .iter()
                        .filter(|pipe| member.pipes.contains(&pipe.pipe))
                        .collect();
                    observer.observe_performance(&metrics);
                }
                if let Some(next) = &mut next
                    && let Some(member) = member
                {
                    let source = member
                        .candidate
                        .as_ref()
                        .and_then(|id| next.sources.get(id));
                    observer.transfer(source.cloned(), at);
                    next.members.insert(id, observer);
                } else {
                    observer.transfer(None, at);
                }
            }
        }
        self.control.as_mut().expect("installed control").feedback = next;
    }

    /// Starts the feedback of the confirmed members that have none yet,
    /// whatever their health: one that is suspect now is observed too.
    pub(super) fn enroll_confirmed_members(&mut self, pipe: Option<PipeId>) {
        let Some(mut feedback) = self.control.as_mut().and_then(|pool| pool.feedback.take()) else {
            return;
        };
        let at = self.now();
        for member in self.core.members() {
            if member.draining
                || !self.core.member_attached(member.id)
                || pipe.is_some_and(|id| !member.pipes.contains(&id))
                || feedback.members.contains_key(&member.id)
            {
                continue;
            }
            let Some(source) = member
                .candidate
                .as_ref()
                .and_then(|id| feedback.sources.get(id))
            else {
                continue;
            };
            // The member's feedback goes to the key it started under, not
            // the candidate's current one.
            let source = match self
                .control
                .as_ref()
                .and_then(|pool| pool.origins.get(&member.id))
            {
                Some(origin) => source.clone().attributed(origin.key.clone()),
                None => source.clone(),
            };
            let metrics: Vec<_> = member
                .pipes
                .iter()
                .filter_map(|&id| self.core.pipe_info(id))
                .collect();
            let observer = MemberFaults::new(source, at, &metrics);
            let capacity: Arc<dyn crate::proto::session::CapacityObserver> = observer.clone();
            for &pipe in &member.pipes {
                self.pipe_end(pipe).watch_faults(&observer);
                self.core
                    .watch_capacity(pipe, Arc::downgrade(&capacity), at);
                self.core.observe_pipe_stability(pipe, at);
            }
            observer.observe_performance(&metrics.iter().collect::<Vec<_>>());
            feedback.members.insert(member.id, observer);
        }
        self.control.as_mut().expect("installed control").feedback = Some(feedback);
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(super) fn capture_fixture_member_rtt(
        &self,
        pipe: PipeId,
    ) -> Option<super::choice::MemberRttObservation> {
        let member = self.core.member_for_pipe(pipe)?;
        let feedback = self.control.as_ref()?.feedback.as_ref()?;
        let observer = feedback.members.get(&member)?;
        observer.capture_rtt(self.core.pipe_info(pipe)?.protocol_rtt?)
    }

    /// Ends the feedback of `member`, which leaves the controller, without a
    /// fault.
    fn end_member_feedback(&mut self, member: MemberId) {
        self.observe_controller_feedback();
        let at = self.now();
        let Some(control) = &mut self.control else {
            return;
        };
        control.origins.remove(&member);
        let feedback = control.feedback.as_mut();
        if let Some(observer) = feedback.and_then(|f| f.members.remove(&member)) {
            observer.transfer(None, at);
        }
    }

    pub(super) fn observe_controller_feedback(&mut self) -> Option<Instant> {
        let feedback = self.control.as_ref()?.feedback.as_ref()?;
        let members = self.core.members();
        let paths = self.control_paths();
        let at = self.now();
        feedback.members.iter().fold(None, |next, (id, observer)| {
            if let Some(member) = members.iter().find(|member| member.id == *id) {
                let stats: Vec<_> = paths
                    .iter()
                    .filter(|pipe| member.pipes.contains(&pipe.pipe))
                    .collect();
                observer.observe_performance(&stats);
            }
            earliest(next, observer.observe_time(at))
        })
    }

    pub(super) fn prune_controller_members(&mut self) {
        if let Some(pool) = &mut self.control
            && (!pool.origins.is_empty()
                || pool
                    .feedback
                    .as_ref()
                    .is_some_and(|f| !f.members.is_empty()))
        {
            let members = self.core.members();
            let live = |id: &MemberId| members.iter().any(|member| member.id == *id);
            pool.origins.retain(|id, _| live(id));
            if let Some(feedback) = &mut pool.feedback {
                let at = self.core.config().runtime.clock_domain.now();
                feedback.members.retain(|id, observer| {
                    let present = live(id);
                    if !present {
                        observer.transfer(None, at);
                    }
                    present
                });
            }
        }
    }
}

impl<D: Driver> Session<D> {
    /// Notifies a capacity change for the binding revision `stamp`; false
    /// when a newer binding or revision owns the session.
    fn notify_role_change(&self, stamp: (u64, u64)) -> bool {
        self.command(|state| {
            let current = state.control.as_ref().and_then(|c| c.changes.controller) == Some(stamp);
            if current {
                state.notify_capacity_change();
            }
            current
        })
    }

    fn install_member_preferences(
        &self,
        stamp: (u64, u64),
        pipes: &[PipeId],
        send: PathPreference,
        receive: PathPreference,
    ) {
        self.command(|state| {
            if state.control.as_ref().and_then(|c| c.changes.controller) != Some(stamp) {
                return;
            }
            let mut changed = false;
            // A member unclaimed since the plan was made keeps its settings.
            for &pipe in pipes {
                if state.core.has_candidate(pipe) {
                    changed |= state.core.set_local_path_preference(pipe, send, receive);
                }
            }
            if changed {
                D::wake_driver(state);
            }
        });
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::{Directions, RecoveryNeed};

    #[test]
    fn send_confirmation_keeps_the_duplex_alternative() {
        let mut need = RecoveryNeed(Directions::BOTH);
        assert!(need.includes(Directions::SEND));
        assert!(need.includes(Directions::BOTH));

        need.confirmed(Directions::SEND);
        assert_eq!(need.0, Directions::RECEIVE);
        assert!(need.includes(Directions::BOTH));
        assert!(!need.includes(Directions::SEND));

        need.confirmed(Directions::BOTH);
        assert_eq!(need.0, Directions::NONE);
        assert!(!need.includes(Directions::BOTH));
    }

    /// A blocked start counts under the reason the snapshot reports, never
    /// merged; only missing coverage on a start reads as
    /// `no_eligible_candidate`.
    #[test]
    fn a_blocked_start_counts_the_snapshot_reason() {
        use super::{ChangeError, ControllerBlock, blocked, start_blocked};

        for error in [
            ChangeError::Deadline,
            ChangeError::Unauthorized,
            ChangeError::StaleDecision,
            ChangeError::Unstable,
            ChangeError::Epoch,
            ChangeError::Unconfirmed,
            ChangeError::Stale,
            ChangeError::Cancelled,
            ChangeError::Capacity,
        ] {
            assert_eq!(start_blocked(&error), blocked(&error), "{error:?}");
        }
        assert_eq!(
            start_blocked(&ChangeError::StaleDecision),
            ControllerBlock::StaleDecision
        );
        assert_eq!(
            start_blocked(&ChangeError::Coverage),
            ControllerBlock::NoEligibleCandidate
        );
        assert_eq!(blocked(&ChangeError::Coverage), ControllerBlock::Coverage);
    }
}

#[cfg(all(test, feature = "tokio"))]
pub(super) mod owner_tests {
    use super::*;

    pub(in crate::driver) async fn session() -> (crate::Session, crate::Session, crate::Listener) {
        session_with_policy(
            crate::SessionPolicy::with_steady_attachments(6),
            ClockDomain::default(),
        )
        .await
    }

    pub(in crate::driver) async fn session_with_policy(
        policy: crate::SessionPolicy,
        clock_domain: ClockDomain,
    ) -> (crate::Session, crate::Session, crate::Listener) {
        let mut cfg = Config {
            runtime: crate::RuntimeConfig {
                clock_domain,
                ..Default::default()
            },
            multipath: crate::MultipathConfig {
                pipe_auth: crate::PipeAuth {
                    psk: Some(crate::JoinSecret::new([42; 32])),
                    end_to_end: true,
                    ..Default::default()
                },
                resume_timeout: Some(Duration::from_secs(120)),
                ..Default::default()
            },
            timeouts: crate::TimeoutsConfig {
                max_idle_timeout: None,
                ..Default::default()
            },

            ..Config::default()
        };
        cfg.multipath.install(policy);
        let listener = crate::Listener::new(cfg.clone(), crate::ListenerConfig::default()).unwrap();
        let (a, b) = tokio::io::duplex(64 * 1024);
        let peer = listener.clone();
        tokio::spawn(async move {
            let _ = peer
                .handle_pipe(crate::PipeIo::new(b), crate::PipeHint::default())
                .await;
        });
        let client = crate::Session::start(
            crate::PipeIo::new(a).with_carrier(crate::CarrierKind::Streaming),
            crate::Role::Client,
            cfg,
        )
        .await
        .unwrap();
        let peer = listener.accept().await.unwrap();
        (client, peer, listener)
    }

    #[tokio::test(start_paused = true)]
    async fn stale_controller_plans_cannot_advance_epoch() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (session, _peer, _listener) = session().await;
            let first =
                SessionController::new(ControllerOptions::new("epoch-fence-first", Vec::new()))
                    .unwrap();
            let old = first
                .manage(&session, SessionTarget::default(), &[])
                .unwrap();
            let generation = old.snapshot().generation;
            let cap = session.membership().capacity();
            let before = session.security().epoch();
            old.set_target(SessionTarget {
                credential: None,
                revision: 1,
                ..Default::default()
            })
            .unwrap();
            assert!(!session.command(|state| {
                state.advance_controller_epoch((generation, 0), cap.policy_revision)
            }));
            let next =
                SessionController::new(ControllerOptions::new("epoch-fence-next", Vec::new()))
                    .unwrap();
            let next = next
                .take_over(
                    &old,
                    SessionTarget {
                        credential: None,
                        revision: 1,
                        ..Default::default()
                    },
                    &[],
                )
                .unwrap();
            assert!(!session.command(|state| {
                state.advance_controller_epoch((generation, 1), cap.policy_revision)
            }));
            assert_eq!(session.security().epoch(), before);
            assert!(session.command(|state| {
                state.advance_controller_epoch((next.snapshot().generation, 1), cap.policy_revision)
            }));
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_session_before_reconcile_withdraws_its_recovery_demand() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (session, _peer, _listener) = session().await;
            let candidate = crate::control::Candidate::new(
                "demand",
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::single(|_| async {
                    unreachable!("the caller drops the session before the worker is polled")
                }),
            )
            .with_cache_key("demand");
            let cache = CarrierCache::default();
            let mut opts =
                ControllerOptions::new("demand-before-reconcile", vec![candidate.clone()]);
            opts.cache = Some(cache.clone());
            let ctl = SessionController::new(opts).unwrap();
            session.pipe(PipeId(0)).unwrap().abort().unwrap();
            let old = ctl.manage(&session, SessionTarget::default(), &[]).unwrap();
            let permit = cache.begin("demand", &candidate, true, None).unwrap();
            let start = permit.start_handle();
            start.start().unwrap();
            let at = cache.clock_domain().now();
            assert!(
                permit
                    .commit_cadence(AttemptReason::DialFailed, true, at, Some(1.0), None)
                    .is_ok()
            );
            assert!(
                cache
                    .retry_metrics("demand", crate::CarrierKind::Streaming, "")
                    .recovery_retry_at
                    .is_some()
            );
            super::super::capacity_change::OpenerAdmission::host_returned(&start);
            drop(permit);
            assert_eq!(cache.checked_pins().len(), 1);
            drop(session);
            old.done().await;
            assert_eq!(
                cache
                    .retry_metrics("demand", crate::CarrierKind::Streaming, "")
                    .recovery_retry_at,
                None
            );
            // Closing the session withdrew the last demand: the entry is evictable.
            assert_eq!(cache.checked_pins().len(), 0);
        })
        .await
        .unwrap();
    }

    /// A failed takeover (here a full pending-owner queue) leaves the old
    /// binding and its recovery pins untouched; a committed one keeps the
    /// keys the next binding still needs and unpins the rest.
    #[tokio::test(start_paused = true)]
    async fn takeover_failure_keeps_and_success_moves_recovery_pins() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (session, _peer, _listener) = session().await;
            let (other, _other_peer, _other_listener) = self::session().await;
            let candidate = |identity: &str| {
                crate::control::Candidate::new(
                    identity,
                    crate::CarrierKind::Streaming,
                    crate::CarrierOpener::single(|_| async {
                        unreachable!("the test never polls the controller workers")
                    }),
                )
                .with_cache_key(identity)
            };
            let cache = CarrierCache::default();
            let controller = |domain: &str, identity: &str, pending: usize| {
                let mut opts = ControllerOptions::new(domain, vec![candidate(identity)]);
                opts.cache = Some(cache.clone());
                opts.limits.pending_owners = NonZeroUsize::new(pending).unwrap();
                SessionController::new(opts).unwrap()
            };
            session.pipe(PipeId(0)).unwrap().abort().unwrap();
            let first = controller("pins-first", "demand", 64);
            let old = first
                .manage(&session, SessionTarget::default(), &[])
                .unwrap();
            let pinned = cache.checked_pins();
            assert_eq!(pinned.len(), 1);
            assert_eq!(pinned[0].0, "demand");

            let full = controller("pins-full", "demand", 1);
            let _occupant = full.manage(&other, SessionTarget::default(), &[]).unwrap();
            assert!(matches!(
                full.take_over(&old, SessionTarget::default(), &[]),
                Err(ControllerError::QueueFull)
            ));
            let generation = old.snapshot().generation;
            old.set_target(SessionTarget {
                credential: None,
                revision: 1,
                ..Default::default()
            })
            .unwrap();
            assert_eq!(old.snapshot().generation, generation);
            assert_eq!(cache.checked_pins(), pinned);

            let same = controller("pins-same", "demand", 64);
            let next = same.take_over(&old, SessionTarget::default(), &[]).unwrap();
            assert_eq!(cache.checked_pins(), pinned);
            assert!(matches!(
                old.set_target(SessionTarget::default()),
                Err(ControllerError::StaleBinding)
            ));

            let moved = controller("pins-moved", "elsewhere", 64);
            let _last = moved
                .take_over(&next, SessionTarget::default(), &[])
                .unwrap();
            let now = cache.checked_pins();
            assert_eq!(now.len(), 1);
            assert_eq!(now[0].0, "elsewhere");
        })
        .await
        .unwrap();
    }

    fn rekey_candidate(identity: &str, key: &str) -> Candidate<crate::driver::tokio::Tokio> {
        crate::control::Candidate::new(
            identity,
            crate::CarrierKind::Streaming,
            crate::CarrierOpener::single(|_| async {
                unreachable!("the test never opens a carrier")
            }),
        )
        .with_cache_key(key)
    }

    fn new_keys(keys: &[(&str, &str)]) -> BTreeMap<CandidateId, String> {
        keys.iter()
            .map(|&(id, key)| (id.into(), key.to_owned()))
            .collect()
    }

    /// Against every assignment: the most members are matched, among them the
    /// most kept ones, and each to a quota it fits.
    #[test]
    fn matching_takes_the_most_members_and_the_most_kept_ones() {
        fn best(members: &[MemberSnapshot], quotas: &mut [MemberQuota]) -> (usize, usize) {
            let Some((member, rest)) = members.split_first() else {
                return (0, 0);
            };
            let mut found = best(rest, quotas);
            for i in 0..quotas.len() {
                if quotas[i].count != 0 && fits(member, &quotas[i]) {
                    quotas[i].count -= 1;
                    let (all, kept) = best(rest, quotas);
                    found = found.max((all + 1, kept + usize::from(member.kept)));
                    quotas[i].count += 1;
                }
            }
            found
        }
        fn fits(member: &MemberSnapshot, quota: &MemberQuota) -> bool {
            member.expected.contains(quota.directions)
                && quota
                    .candidates
                    .iter()
                    .any(|c| Some(&c.id) == member.candidate.as_ref())
        }

        let names = ["a", "b", "c", "d"];
        let ctl = SessionController::<crate::driver::tokio::Tokio>::new(ControllerOptions::new(
            "matching",
            names
                .map(|id| Candidate::claim_only(id, crate::CarrierKind::Streaming))
                .into(),
        ))
        .unwrap();
        let mut state = 0x9e37_79b9_u64;
        let mut draw = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        for case in 0..2000 {
            let count = draw(7);
            let members: Vec<_> = (0..count)
                .map(|id| MemberSnapshot {
                    id: MemberId(id + 1),
                    candidate: Some(names[usize::try_from(draw(4)).unwrap()].into()),
                    expected: [Directions::BOTH, Directions::SEND][usize::from(draw(4) == 0)],
                    pipes: Vec::new(),
                    covered: Directions::NONE,
                    stable: Directions::NONE,
                    complete: true,
                    draining: false,
                    held: vec![PipeId(id); usize::from(draw(4) == 0)],
                    kept: draw(3) == 0,
                })
                .collect();
            let mut quotas: Vec<_> = (0..=draw(3))
                .map(|id| MemberQuota {
                    id: id.to_string(),
                    count: usize::try_from(draw(3)).unwrap(),
                    directions: [Directions::BOTH, Directions::SEND][usize::from(draw(3) == 0)],
                    candidates: names
                        .iter()
                        .filter(|_| draw(2) == 0)
                        .map(|&id| TargetCandidate {
                            id: id.into(),
                            send: None,
                            receive: None,
                        })
                        .collect(),
                    affinity: None,
                    primary_percent: 0,
                })
                .collect();
            let target = SessionTarget {
                groups: vec![GroupTarget {
                    id: "g".into(),
                    quotas: quotas.clone(),
                    rotation: RotationPolicy::default(),
                    max_replace_batch: None,
                }],
                ..SessionTarget::default()
            };
            let slots = QuotaMatching::match_target(&ctl.0, &target, &members, &BTreeSet::new());
            let mut matched = BTreeSet::new();
            for (&quota, index) in slots.quota_slots.iter().zip(&slots.members) {
                if let Some(index) = *index {
                    assert!(matched.insert(index), "case {case}");
                    assert!(fits(&members[index], slots.quotas[quota].1), "case {case}");
                }
            }
            let kept = matched.iter().filter(|&&i| members[i].kept).count();
            let most = best(&members, &mut quotas);
            assert_eq!((matched.len(), kept), most, "case {case}");
            let every_kept: Vec<_> = members.iter().filter(|m| m.kept).cloned().collect();
            let most_kept = best(&every_kept, &mut quotas).0;
            assert_eq!(kept, most_kept, "case {case}");
        }
    }

    /// A rejected rekey changes nothing; an accepted one swaps the table
    /// and leaves a table already read as it was.
    #[tokio::test(start_paused = true)]
    async fn rekeying_candidates_is_atomic() {
        let ctl = SessionController::new(ControllerOptions::new(
            "rekey-atomic",
            vec![rekey_candidate("a", "a"), rekey_candidate("b", "b")],
        ))
        .unwrap();
        let before = ctl.0.source.registry();
        assert!(matches!(
            ctl.rekey_candidates(new_keys(&[("a", "a2"), ("missing", "x")])),
            Err(ControllerError::NoEligibleCandidate)
        ));
        assert!(matches!(
            ctl.rekey_candidates(new_keys(&[("a", "a2"), ("b", "")])),
            Err(ControllerError::Invalid(_))
        ));
        assert!(Arc::ptr_eq(&before, &ctl.0.source.registry()));
        ctl.rekey_candidates(new_keys(&[("a", "a2")])).unwrap();
        let after = ctl.0.source.registry();
        assert_eq!((after[0].key(), after[1].key()), ("a2", "b"));
        assert_eq!((before[0].key(), before[1].key()), ("a", "b"));
        assert_eq!(ctl.0.by_id[&CandidateId::from("a")], 0);
    }

    /// Later decisions read the experience of the new key.
    #[tokio::test(start_paused = true)]
    async fn rekeyed_candidates_are_ranked_under_the_new_key() {
        let cache = CarrierCache::default();
        let candidate = rekey_candidate("a", "old");
        let mut options = ControllerOptions::new("rekey-score", vec![candidate.clone()]);
        options.cache = Some(cache.clone());
        let ctl = SessionController::new(options).unwrap();
        let at = cache.clock_domain().now();
        cache.record(
            "old",
            &candidate,
            crate::driver::cache::CacheOutcome::Failed,
            true,
        );
        assert_eq!(ctl.0.score(0, at).attempts, 1);
        ctl.rekey_candidates(new_keys(&[("a", "new")])).unwrap();
        assert_eq!(ctl.0.score(0, at).attempts, 0);
        assert_eq!(
            cache
                .score("old", crate::CarrierKind::Streaming, "")
                .attempts,
            1
        );
    }

    /// The recovery demand of a bound session moves to the new keys; the
    /// keys that stay keep theirs.
    #[tokio::test(start_paused = true)]
    async fn rekeying_moves_the_recovery_demand() {
        let (session, _peer, _listener) = session().await;
        let cache = CarrierCache::default();
        let mut options = ControllerOptions::new(
            "rekey-demand",
            vec![rekey_candidate("a", "a1"), rekey_candidate("b", "b1")],
        );
        options.cache = Some(cache.clone());
        let ctl = SessionController::new(options).unwrap();
        session.pipe(PipeId(0)).unwrap().abort().unwrap();
        let handle = ctl.manage(&session, SessionTarget::default(), &[]).unwrap();
        let pinned = |cache: &CarrierCache| -> BTreeSet<String> {
            cache.checked_pins().into_iter().map(|key| key.0).collect()
        };
        let set = |keys: &[&str]| keys.iter().map(|&k| k.to_owned()).collect::<BTreeSet<_>>();
        assert_eq!(pinned(&cache), set(&["a1", "b1"]));
        ctl.rekey_candidates(new_keys(&[("a", "a2")])).unwrap();
        assert_eq!(pinned(&cache), set(&["a2", "b1"]));
        ctl.rekey_candidates(new_keys(&[("a", "a2"), ("b", "b2")]))
            .unwrap();
        assert_eq!(pinned(&cache), set(&["a2", "b2"]));
        handle.release().unwrap();
        assert!(pinned(&cache).is_empty());
    }

    /// An attempt admitted before a rekey releases its token on the key it
    /// started under; the next start is admitted under the new key.
    #[tokio::test(start_paused = true)]
    async fn an_attempt_in_flight_keeps_its_key_across_a_rekey() {
        let cache = CarrierCache::default();
        let mut options =
            ControllerOptions::new("rekey-attempt", vec![rekey_candidate("a", "old")]);
        options.cache = Some(cache.clone());
        let ctl = SessionController::new(options).unwrap();
        let owner = ctl.0.domain.owner();
        owner.enqueue().unwrap();
        let candidate = ctl.0.candidate(0);
        let gate = ctl.0.dial_after.independent().gate(ctl.0.id(0));
        let (_grant, permit) = ctl
            .0
            .source
            .grant_attempt(&owner, &candidate, 1, false, false, &gate)
            .unwrap();
        ctl.rekey_candidates(new_keys(&[("a", "new")])).unwrap();
        let now = ctl.0.candidate(0);
        assert_eq!(now.key(), "new");
        // The old key is still in flight; the new one is free.
        assert!(cache.begin("old", &candidate, false, None).is_err());
        drop(cache.begin(now.key(), &now, false, None).unwrap());
        drop(permit);
        drop(cache.begin("old", &candidate, false, None).unwrap());
    }

    fn fault_pipe_zero(session: &crate::Session) {
        session.command(|state| {
            let pipe = PipeId(0);
            let before = state.core.pipe_health(pipe).unwrap().send;
            let reason = crate::PipeHealthReason::CarrierError;
            state
                .pipe_end(pipe)
                .report_health(&crate::PipeHealthChange {
                    seq: 1,
                    pipe,
                    half: crate::PipeHalf::Outbound,
                    before,
                    after: crate::DirectionHealth {
                        reason,
                        state: crate::PipeHealthState::Ended,
                        can_carry: false,
                        settled: false,
                        ..before
                    },
                    reason,
                    at: state.now(),
                    since_join: Duration::ZERO,
                    failure: None,
                    physical_failure: None,
                });
        });
    }

    /// A member joined before a rekey is not retired, and its fault is
    /// charged to the key it joined under.
    #[tokio::test(start_paused = true)]
    async fn a_member_keeps_its_key_across_a_rekey() {
        let (session, _peer, _listener) = session().await;
        let cache = CarrierCache::default();
        let mut options = ControllerOptions::new("rekey-member", vec![rekey_candidate("m", "old")]);
        options.cache = Some(cache.clone());
        let ctl = SessionController::new(options).unwrap();
        let handle = ctl
            .manage(
                &session,
                SessionTarget::default(),
                &[MemberClaim::new("m", [PipeId(0)])],
            )
            .unwrap();
        ctl.rekey_candidates(new_keys(&[("m", "new")])).unwrap();
        fault_pipe_zero(&session);
        let faults = |key: &str| {
            cache
                .retry_metrics(key, crate::CarrierKind::Streaming, "")
                .faults
        };
        assert_eq!((faults("old"), faults("new")), (1, 0));
        handle.release().unwrap();
    }

    fn feedback_is_stable(session: &crate::Session, pipe: PipeId) -> bool {
        session.command(|state| {
            let member = state.core.member_for_pipe(pipe).unwrap();
            let feedback = state.control.as_ref().unwrap().feedback.as_ref().unwrap();
            feedback.members[&member].is_stable()
        })
    }

    /// Feedback starts from the state of the pipes at the binding: an
    /// earlier binding's fault is neither counted again nor taken for the
    /// state of a pipe that has recovered since.
    #[tokio::test(start_paused = true)]
    async fn a_new_binding_does_not_repeat_an_old_fault() {
        let (session, _peer, _listener) = session().await;
        let cache = CarrierCache::default();
        let mut options = ControllerOptions::new("old-fault", vec![rekey_candidate("m", "key")]);
        options.cache = Some(cache.clone());
        let ctl = SessionController::new(options).unwrap();
        let claims = [MemberClaim::new("m", [PipeId(0)])];
        let manage = || ctl.manage(&session, SessionTarget::default(), &claims);
        let first = manage().unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(feedback_is_stable(&session, PipeId(0)));
        fault_pipe_zero(&session);
        assert!(!feedback_is_stable(&session, PipeId(0)));
        first.release().unwrap();
        let second = manage().unwrap();
        assert!(feedback_is_stable(&session, PipeId(0)));
        let metrics = cache.retry_metrics("key", crate::CarrierKind::Streaming, "");
        assert_eq!(metrics.faults, 1);
        second.release().unwrap();
    }

    /// A held pipe serves nothing, so its member is not stable, whether the
    /// hold came before or after the binding and in whichever direction the
    /// pipe carries.
    #[tokio::test(start_paused = true)]
    async fn a_held_member_is_not_stable() {
        let (session, _peer, listener) = session().await;
        for (domain, directions, direction) in [
            ("held-both", Directions::BOTH, crate::PipeDirection::Bidi),
            (
                "held-receive",
                Directions::RECEIVE,
                crate::PipeDirection::In,
            ),
        ] {
            let mut options = crate::PipeOptions::new();
            options.direction = direction;
            let (near, far) = tokio::io::duplex(64 * 1024);
            let peer = listener.clone();
            tokio::spawn(async move {
                let _ = peer
                    .handle_pipe(crate::PipeIo::new(far), crate::PipeHint::default())
                    .await;
            });
            let near = crate::PipeIo::new(near).with_carrier(crate::CarrierKind::Streaming);
            let pipe = session.add_pipe(near, options).await.unwrap();
            let candidate = crate::control::Candidate::new(
                domain,
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::single(|_| async { unreachable!("nothing is missing") }),
            )
            .with_layout(vec![crate::AttachmentSpec::new(
                directions,
                crate::PipeOptions::new(),
            )]);
            let ctl =
                SessionController::new(ControllerOptions::new(domain, vec![candidate])).unwrap();
            let hold = |held| {
                let update = crate::PipeUpdate {
                    hold: crate::Change::Set(held),
                    ..Default::default()
                };
                pipe.update(&update).unwrap();
            };
            let claims = [MemberClaim::new(domain, [pipe.id()])];
            let manage = || ctl.manage(&session, SessionTarget::default(), &claims);
            let handle = manage().unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert!(feedback_is_stable(&session, pipe.id()), "{domain}");
            hold(true);
            assert!(!feedback_is_stable(&session, pipe.id()), "{domain}");
            handle.release().unwrap();
            let handle = manage().unwrap();
            assert!(!feedback_is_stable(&session, pipe.id()), "{domain}");
            hold(false);
            assert!(feedback_is_stable(&session, pipe.id()), "{domain}");
            handle.release().unwrap();
        }
    }

    /// A controller whose candidate has another cache key takes the binding
    /// over; the member's feedback stays on the key it joined under.
    #[tokio::test(start_paused = true)]
    async fn takeover_across_cache_keys_keeps_the_members_key() {
        let (session, _peer, _listener) = session().await;
        let cache = CarrierCache::default();
        let controller = |domain: &str, key: &str| {
            let mut options = ControllerOptions::new(domain, vec![rekey_candidate("m", key)]);
            options.cache = Some(cache.clone());
            SessionController::new(options).unwrap()
        };
        let first = controller("rekey-takeover-first", "old");
        let old = first
            .manage(
                &session,
                SessionTarget::default(),
                &[MemberClaim::new("m", [PipeId(0)])],
            )
            .unwrap();
        let second = controller("rekey-takeover-second", "new");
        let next = second
            .take_over(&old, SessionTarget::default(), &[])
            .unwrap();
        fault_pipe_zero(&session);
        let faults = |key: &str| {
            cache
                .retry_metrics(key, crate::CarrierKind::Streaming, "")
                .faults
        };
        assert_eq!((faults("old"), faults("new")), (1, 0));
        next.release().unwrap();
    }

    /// Every refused takeover leaves the old binding in charge: same
    /// generation and revision, and its handle still sets targets. (The
    /// full pending-owner queue is the test above; a different cache key is
    /// no refusal, see `takeover_across_cache_keys_keeps_the_members_key`.)
    #[tokio::test(start_paused = true)]
    async fn takeover_failure_leaves_the_binding_untouched() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (session, _peer, _listener) = session().await;
            let candidate = |key: &str, kind| {
                crate::control::Candidate::new(
                    "boot",
                    kind,
                    crate::CarrierOpener::single(|_| async {
                        unreachable!("the test never polls the controller workers")
                    }),
                )
                .with_cache_key(key)
            };
            let boot = [MemberClaim::new("boot", [PipeId(0)])];
            let streaming = crate::CarrierKind::Streaming;
            let old = SessionController::new(ControllerOptions::new(
                "untouched-current",
                vec![candidate("key", streaming)],
            ))
            .unwrap()
            .manage(&session, SessionTarget::default(), &boot)
            .unwrap();
            let before = old.snapshot();
            let split = candidate("key", streaming).with_join_opener(
                vec![
                    crate::AttachmentSpec::new(Directions::SEND, crate::PipeOptions::default()),
                    crate::AttachmentSpec::new(Directions::RECEIVE, crate::PipeOptions::default()),
                ],
                crate::CarrierOpener::new(|_| std::future::pending::<crate::OpenedCarriers>()),
            );
            let missing = [MemberClaim::new("missing", [PipeId(0)])];
            let rows: Vec<(&str, crate::control::Candidate, &[MemberClaim])> = vec![
                ("kind", candidate("key", crate::CarrierKind::Quic), &boot),
                ("layout", split, &boot),
                ("clock", candidate("key", streaming), &[]),
                ("unregistered", candidate("key", streaming), &missing),
                ("closed", candidate("key", streaming), &[]),
            ];
            for (row, candidate, claims) in rows {
                let mut opts = ControllerOptions::new(row, vec![candidate]);
                if row == "clock" {
                    opts.clock_domain = ClockDomain::new();
                }
                let ctl = SessionController::new(opts).unwrap();
                if row == "closed" {
                    ctl.close();
                }
                let target = SessionTarget {
                    credential: None,
                    revision: 1,
                    ..Default::default()
                };
                let err = ctl
                    .take_over(&old, target, claims)
                    .err()
                    .unwrap_or_else(|| panic!("{row}: the takeover succeeded"));
                let expected = match row {
                    "clock" => matches!(err, ControllerError::ClockDomainMismatch),
                    "closed" => matches!(err, ControllerError::Closed),
                    "unregistered" => matches!(err, ControllerError::NoEligibleCandidate),
                    _ => matches!(err, ControllerError::Invalid(_)),
                };
                assert!(expected, "{row}: {err:?}");
                let after = old.snapshot();
                assert_eq!(
                    (after.generation, after.revision),
                    (before.generation, before.revision),
                    "{row} changed the old binding"
                );
                old.set_target(SessionTarget::default())
                    .unwrap_or_else(|e| panic!("{row} changed ownership: {e:?}"));
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn no_grace_deadline_means_no_recovery_cap() {
        let at = ClockDomain::default().now();
        assert_eq!(grace_cutoff(None, Duration::from_secs(10)), None);
        assert_eq!(
            grace_cutoff(Some(at + Duration::from_secs(30)), Duration::from_secs(10)),
            Some(at + Duration::from_secs(20))
        );
    }

    fn host_opener_bug() -> std::io::Result<crate::PipeIo> {
        panic!("host opener bug")
    }

    /// A host opener failure (here a panic, reported as `hook_failed`) is no
    /// evidence against the carrier. The next attempt must still follow the
    /// recovery cadence instead of waiting for an unrelated change.
    #[tokio::test(start_paused = true)]
    async fn unattributed_recovery_failure_schedules_the_next_attempt() {
        tokio::time::timeout(Duration::from_secs(100), async {
            let (session, _peer, _listener) = session().await;
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let candidate = crate::control::Candidate::new(
                "hook",
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::single({
                    let dial = {
                        let calls = calls.clone();
                        move || {
                            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            async move { host_opener_bug() }
                        }
                    };
                    move |_| dial()
                }),
            )
            .with_cache_key("hook");
            let mut config = CarrierCacheConfig::default();
            config.recovery_sample = || 1.0;
            let cache = CarrierCache::new(config).unwrap();
            let mut opts = ControllerOptions::new("unattributed-recovery", vec![candidate]);
            opts.cache = Some(cache.clone());
            let ctl = SessionController::new(opts).unwrap();
            session.pipe(PipeId(0)).unwrap().abort().unwrap();
            let handle = ctl.manage(&session, SessionTarget::default(), &[]).unwrap();
            // Cadence 1 s, 2 s, 4 s: four starts within 8 s.
            tokio::time::sleep(Duration::from_secs(8)).await;
            let calls = calls.load(std::sync::atomic::Ordering::Relaxed);
            let metrics = cache.retry_metrics("hook", crate::CarrierKind::Streaming, "");
            assert!(calls >= 4, "starts {calls}, {metrics:?}");
            let score = cache.score("hook", crate::CarrierKind::Streaming, "");
            assert_eq!(
                score.cooldown_level, 0,
                "an unattributed failure is not charged"
            );
            // The failed candidates leave no member behind.
            let members = session.membership().capacity().members;
            assert!(
                members
                    .iter()
                    .all(|member| member.candidate.as_ref().is_none_or(|id| &*id.0 != "hook")),
                "{members:?}"
            );
            handle.release().unwrap();
        })
        .await
        .unwrap();
    }

    /// A clock that never advances: a confirmed replacement stays unsettled.
    struct Frozen(Instant);

    impl crate::MonotonicClock for Frozen {
        fn now(&self) -> Instant {
            self.0
        }

        fn sleep_until(
            &self,
            _: Instant,
        ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(std::future::pending())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn runtime_stability_hold_still_requires_round_trip() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (session, _peer, _listener) = session().await;
            let mut policy = session.membership().session_policy();
            assert_eq!(policy.stability.hold_for, Duration::from_secs(5));
            policy.revision = 1;
            policy.stability.hold_for = Duration::ZERO;
            session.membership().set_session_policy(policy).unwrap();
            session.command(|state| {
                state
                    .core
                    .revalidate_pipes(Some(PipeId(0)), state.now())
                    .unwrap();
                assert!(!state.core.pipe_health(PipeId(0)).unwrap().send.settled);
            });
            while !session
                .pipe(PipeId(0))
                .unwrap()
                .health()
                .unwrap()
                .send
                .settled
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }

    /// A clock the test moves.
    struct Manual(watch::Sender<Instant>);

    impl crate::MonotonicClock for Manual {
        fn now(&self) -> Instant {
            *self.0.borrow()
        }

        fn sleep_until(
            &self,
            deadline: Instant,
        ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            let mut time = self.0.subscribe();
            Box::pin(async move {
                let _ = time.wait_for(|&now| now >= deadline).await;
            })
        }
    }

    /// A bootstrap session established before its deadline is kept by an
    /// owner that gets to it only after the deadline passed: the
    /// establishment, not the late clock read, is the verdict.
    #[tokio::test]
    async fn bootstrap_established_in_time_survives_a_late_owner() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let time = watch::Sender::new(Instant::now());
            let clock = ClockDomain::with_source(Manual(time.clone()));
            let cfg = Config {
                runtime: crate::RuntimeConfig {
                    clock_domain: clock.clone(),
                    ..Default::default()
                },
                multipath: crate::MultipathConfig {
                    pipe_auth: crate::PipeAuth {
                        psk: Some(crate::JoinSecret::new([42; 32])),
                        end_to_end: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                timeouts: crate::TimeoutsConfig {
                    max_idle_timeout: None,
                    ..Default::default()
                },

                ..Config::default()
            };
            let listener = crate::Listener::new(
                Config {
                    runtime: crate::RuntimeConfig {
                        clock_domain: ClockDomain::default(),
                        ..Default::default()
                    },
                    ..cfg.clone()
                },
                crate::ListenerConfig::default(),
            )
            .unwrap();
            let joins = listener.clone();
            let candidate = crate::control::Candidate::new(
                "boot",
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::single(move |_| {
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    let joins = joins.clone();
                    tokio::spawn(async move {
                        let _ = joins
                            .handle_pipe(crate::PipeIo::new(far), crate::PipeHint::default())
                            .await;
                    });
                    async move { Ok(crate::PipeIo::new(near)) }
                }),
            )
            .with_cache_key("boot");
            super::super::choice::bootstrap_hook::set(clock.clone(), move |established| {
                Box::pin(async move {
                    established.await;
                    // The owner runs late: far past every bootstrap deadline.
                    time.send_modify(|now| *now += Duration::from_secs(3600));
                })
            });
            let mut opts = ControllerOptions::new("late-bootstrap-owner", vec![candidate]);
            opts.clock_domain = clock;
            let ctl = SessionController::new(opts).unwrap();
            let (session, _) = ctl
                .open(cfg, SessionTarget::default())
                .await
                .expect("the established bootstrap is kept");
            drop(listener.accept().await.unwrap());
            drop(session);
        })
        .await
        .unwrap();
    }

    /// A one-member request with a 10 s deadline.
    fn manual_member(session: &crate::Session) -> CapacityChangeFor<super::super::tokio::Tokio> {
        let mut request =
            ChangeRequest::new(&session.membership().capacity(), Duration::from_secs(10));
        request.add.push(MemberSpec {
            candidate: None,
            attachments: vec![crate::AttachmentSpec::new(
                Directions::BOTH,
                crate::PipeOptions::default(),
            )],
        });
        session.membership().begin_change(request).unwrap()
    }

    async fn manual_session(
        time: &watch::Sender<Instant>,
    ) -> (crate::Session, crate::Session, crate::Listener) {
        session_with_policy(
            crate::SessionPolicy::with_steady_attachments(6),
            ClockDomain::with_source(Manual(time.clone())),
        )
        .await
    }

    /// The host cancels a batch past its deadline before the deadline
    /// verdict ran: the cancellation keeps its reason.
    #[tokio::test]
    async fn cancel_before_the_verdict_is_no_deadline() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let time = watch::Sender::new(Instant::now());
            let (session, _peer, _listener) = manual_session(&time).await;
            let change = manual_member(&session);
            let attempt = change
                .start_member(
                    0,
                    crate::CarrierOpener::new(|_| {
                        std::future::pending::<std::io::Result<Vec<crate::PipeIo>>>()
                    }),
                )
                .unwrap();
            // Past the deadline, with no turn for its verdict in between.
            time.send_modify(|now| *now += Duration::from_secs(11));
            change.cancel();
            assert_eq!(attempt.wait().await.reason, AttemptReason::NoLongerNeeded);
        })
        .await
        .unwrap();
    }

    /// An opener failure applied after the deadline verdict ran is the
    /// verdict's: the attempt ended with the deadline, without the refusal.
    #[tokio::test]
    async fn refusal_after_the_verdict_is_the_deadline() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let time = watch::Sender::new(Instant::now());
            let (session, _peer, _listener) = manual_session(&time).await;
            let change = manual_member(&session);
            let (release, gate) = tokio::sync::oneshot::channel::<()>();
            let (opened, mut started) = watch::channel(false);
            let gate = Mutex::new(Some(gate));
            let attempt = change
                .start_member(
                    0,
                    crate::CarrierOpener::new(move |_| {
                        opened.send_replace(true);
                        let gate = gate.lock().unwrap().take().expect("one open");
                        async move {
                            let _ = gate.await;
                            Err::<Vec<crate::PipeIo>, _>(
                                crate::control::CarrierRetryAfter::new(Duration::from_secs(30))
                                    .into(),
                            )
                        }
                    }),
                )
                .unwrap();
            started.wait_for(|&open| open).await.unwrap();
            time.send_modify(|now| *now += Duration::from_secs(11));
            let result = attempt.wait().await;
            let _ = release.send(());
            tokio::task::yield_now().await;
            assert_eq!(result.reason, AttemptReason::Deadline);
            assert!(result.open_error.is_none());
            assert_eq!(attempt.wait().await.reason, AttemptReason::Deadline);
            assert!(matches!(change.commit(), Err(ChangeError::Deadline)));
        })
        .await
        .unwrap();
    }

    static SAMPLING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static SAMPLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// A recovery sampler the test holds until it lets go.
    fn held_sample() -> f64 {
        SAMPLING.store(true, std::sync::atomic::Ordering::SeqCst);
        while !SAMPLED.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        1.0
    }

    /// A refusal applied before the deadline, whose result still waits for
    /// its recovery sample when the deadline passes and its verdict runs,
    /// stays a refusal with its retry-after.
    #[tokio::test]
    async fn refusal_before_the_verdict_keeps_its_retry_after() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let time = watch::Sender::new(Instant::now());
            let clock = ClockDomain::with_source(Manual(time.clone()));
            let (session, _peer, _listener) = session_with_policy(
                crate::SessionPolicy::with_steady_attachments(6),
                clock.clone(),
            )
            .await;
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let candidate = crate::control::Candidate::new(
                "refusing",
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::single({
                    let dial = {
                        let calls = calls.clone();
                        move || {
                            let first =
                                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                            async move {
                                if first {
                                    Err(crate::control::CarrierRetryAfter::new(
                                        Duration::from_secs(30),
                                    )
                                    .into())
                                } else {
                                    std::future::pending::<std::io::Result<crate::PipeIo>>().await
                                }
                            }
                        }
                    };
                    move |_| dial()
                }),
            )
            .with_cache_key("refusing");
            let mut config = CarrierCacheConfig::default();
            config.clock_domain = clock.clone();
            config.recovery_sample = held_sample;
            let mut opts = ControllerOptions::new("refusal-before-verdict", vec![candidate]);
            opts.cache = Some(CarrierCache::new(config).unwrap());
            opts.clock_domain = clock;
            let ctl = SessionController::new(opts).unwrap();
            session.pipe(PipeId(0)).unwrap().abort().unwrap();
            let handle = ctl.manage(&session, SessionTarget::default(), &[]).unwrap();
            while !SAMPLING.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            // The refusal is applied; its result waits for the sample. The
            // deadline passes and its verdict runs before the sample.
            time.send_modify(|now| *now += Duration::from_secs(11));
            tokio::time::sleep(Duration::from_millis(50)).await;
            SAMPLED.store(true, std::sync::atomic::Ordering::SeqCst);
            let result = loop {
                if let Some(result) = handle.snapshot().last_attempt {
                    break result;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            };
            assert_eq!(result.reason, AttemptReason::DialFailed, "{result:?}");
            let retry = result
                .open_error
                .as_ref()
                .and_then(|error| error.get_ref())
                .and_then(|error| error.downcast_ref::<crate::control::CarrierRetryAfter>());
            assert!(retry.is_some(), "{result:?}");
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            handle.release().unwrap();
        })
        .await
        .unwrap();
    }

    pub(in crate::driver) struct PausedTokioClock;

    impl crate::MonotonicClock for PausedTokioClock {
        fn now(&self) -> Instant {
            tokio::time::Instant::now().into_std()
        }

        fn sleep_until(
            &self,
            deadline: Instant,
        ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(tokio::time::sleep_until(deadline.into()))
        }
    }

    /// A joining candidate to `listener`.
    fn joining(listener: &crate::Listener) -> crate::control::Candidate {
        let listener = listener.clone();
        crate::control::Candidate::new(
            "next",
            crate::CarrierKind::Streaming,
            crate::CarrierOpener::single(move |_| {
                let (near, far) = tokio::io::duplex(64 * 1024);
                let joins = listener.clone();
                tokio::spawn(async move {
                    let _ = joins
                        .handle_pipe(crate::PipeIo::new(far), crate::PipeHint::default())
                        .await;
                });
                async move { Ok(crate::PipeIo::new(near)) }
            }),
        )
        .with_cache_key("next")
    }

    fn one_member(
        session: &crate::Session,
        candidate: &crate::control::Candidate,
    ) -> ChangeRequest {
        let mut req = ChangeRequest::new(&session.membership().capacity(), Duration::from_secs(10));
        req.add.push(MemberSpec {
            candidate: Some("next".into()),
            attachments: candidate.layout.clone(),
        });
        req
    }

    /// Nobody commits a batch that is complete before its deadline: the
    /// deadline verdict does, and a later commit returns its result.
    #[tokio::test(start_paused = true)]
    async fn batch_ready_before_deadline_commits_at_verdict() {
        tokio::time::timeout(Duration::from_secs(60), async {
            let clock = ClockDomain::with_source(PausedTokioClock);
            let (session, _peer, listener) =
                session_with_policy(crate::SessionPolicy::with_steady_attachments(4), clock).await;
            let candidate = joining(&listener);
            let change = session
                .membership()
                .begin_change(one_member(&session, &candidate))
                .unwrap();
            let result = change
                .start_member(0, candidate.start_opener())
                .unwrap()
                .wait()
                .await;
            assert_eq!(result.reason, AttemptReason::Confirmed);
            tokio::time::sleep(Duration::from_secs(11)).await;
            let committed = change
                .commit()
                .expect("a batch committable before its deadline is committed");
            assert_eq!(committed.draining.len(), 0);
            let member = result.member.unwrap();
            assert!(
                session
                    .membership()
                    .capacity()
                    .members
                    .iter()
                    .any(|m| m.id == member)
            );
        })
        .await
        .unwrap();
    }

    /// A batch not committable by its deadline is rolled back by the
    /// verdict itself: its attempt ends with Deadline, its reservation is
    /// released, and commit reports the deadline.
    #[tokio::test(start_paused = true)]
    async fn batch_not_ready_by_deadline_rolls_back() {
        tokio::time::timeout(Duration::from_secs(60), async {
            let clock = ClockDomain::with_source(PausedTokioClock);
            let (session, _peer, listener) =
                session_with_policy(crate::SessionPolicy::with_steady_attachments(4), clock).await;
            let candidate = joining(&listener);
            let change = session
                .membership()
                .begin_change(one_member(&session, &candidate))
                .unwrap();
            let attempt = change
                .start_member(
                    0,
                    crate::CarrierOpener::new(|_| {
                        std::future::pending::<std::io::Result<Vec<crate::PipeIo>>>()
                    }),
                )
                .unwrap();
            assert_eq!(attempt.wait().await.reason, AttemptReason::Deadline);
            assert_eq!(session.membership().capacity().reserved_attachments, 0);
            assert!(matches!(change.commit(), Err(ChangeError::Deadline)));
        })
        .await
        .unwrap();
    }

    /// A replacement batch's later member starts through the batch's
    /// quota directions: a degradation that appears while the first member
    /// opens holds the next one as cooling.
    #[tokio::test(start_paused = true)]
    async fn a_replacement_batch_rechecks_degradation_for_its_next_member() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let clock = ClockDomain::with_source(PausedTokioClock);
            let mut policy = crate::SessionPolicy::with_steady_attachments(4);
            policy.limits.join_headroom = 2;
            let (session, _peer, listener) = session_with_policy(policy, clock.clone()).await;
            let control: Arc<Mutex<Option<SessionControl<crate::driver::tokio::Tokio>>>> =
                Arc::default();
            let opened = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let candidate = {
                let (control, opened) = (control.clone(), opened.clone());
                crate::control::Candidate::new(
                    "next",
                    crate::CarrierKind::Streaming,
                    crate::CarrierOpener::single(move |_| {
                        if let Some(control) = lock(&control).as_ref() {
                            opened.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let end = crate::MonotonicClock::now(&PausedTokioClock)
                                + Duration::from_secs(60);
                            control.accept_degradation(&"next".into(), Directions::SEND, end);
                        }
                        let (near, far) = tokio::io::duplex(64 * 1024);
                        let joins = listener.clone();
                        tokio::spawn(async move {
                            let _ = joins
                                .handle_pipe(crate::PipeIo::new(far), crate::PipeHint::default())
                                .await;
                        });
                        async move { Ok(crate::PipeIo::new(near)) }
                    }),
                )
                .with_cache_key("next")
            };
            let mut old = Vec::new();
            for _ in 0..3 {
                let mut req =
                    ChangeRequest::new(&session.membership().capacity(), Duration::from_secs(10));
                req.add.push(MemberSpec {
                    candidate: Some("next".into()),
                    attachments: candidate.layout.clone(),
                });
                let change = session.membership().begin_change(req).unwrap();
                let result = change
                    .start_member(0, candidate.start_opener())
                    .unwrap()
                    .wait()
                    .await;
                assert_eq!(result.reason, AttemptReason::Confirmed);
                change.commit().unwrap();
                old.push(result.member.unwrap());
            }
            let mut opts = ControllerOptions::new("batch-degradation", vec![candidate]);
            opts.clock_domain = clock;
            let ctl = SessionController::new(opts).unwrap();
            let target = SessionTarget {
                credential: None,
                revision: 1,
                groups: vec![GroupTarget {
                    max_replace_batch: NonZeroUsize::new(2),
                    id: "main".into(),
                    quotas: vec![MemberQuota {
                        affinity: None,
                        primary_percent: 0,
                        id: "member".into(),
                        count: 3,
                        directions: Directions::BOTH,
                        candidates: vec![TargetCandidate {
                            id: "next".into(),
                            send: None,
                            receive: None,
                        }],
                    }],
                    rotation: RotationPolicy::default(),
                }],
                replace: vec![ReplaceIntent {
                    avoid: Vec::new(),
                    id: "migration".into(),
                    members: old,
                    min_epoch: 0,
                    observations: Vec::new(),
                }],
            };
            let handle = ctl.manage(&session, target, &[]).unwrap();
            *lock(&control) = Some(handle.clone());
            let mut view = handle.subscribe();
            view.wait_for(|s| s.blocked == Some(ControllerBlock::Cooling))
                .await
                .unwrap();
            assert_eq!(opened.load(std::sync::atomic::Ordering::Relaxed), 1);
            ctl.close();
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn replacement_batch_obeys_headroom() {
        // The replacement room is the free steady slots plus the slots the
        // drained local attachments return, within the unretired cap:
        // `join_headroom` bounds only what coexists beyond the steady target.
        for (old_members, requested, headroom, expected) in [
            (3, None, 2, 1),
            (3, Some(2), 2, 2),
            (3, Some(2), 1, 1),
            (3, Some(2), 0, 0),
            (3, Some(3), 3, 2),
            // A free steady slot takes a replacement without any headroom.
            (2, None, 0, 1),
        ] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let clock = ClockDomain::with_source(PausedTokioClock);
                let mut policy = crate::SessionPolicy::with_steady_attachments(4);
                policy.limits.join_headroom = headroom;
                let (session, _peer, listener) = session_with_policy(policy, clock.clone()).await;
                let candidate = crate::control::Candidate::new("next",crate::CarrierKind::Streaming,crate::CarrierOpener::single(move |_| {
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    let joins = listener.clone();
                    tokio::spawn(async move {
                        let _ = joins
                            .handle_pipe(crate::PipeIo::new(far), crate::PipeHint::default())
                            .await;
                    });
                    async move { Ok(crate::PipeIo::new(near)) }
                })).with_cache_key("next");
                let initial = session.membership().capacity().local_attachments;
                let mut old = Vec::new();
                for _ in 0..old_members {
                    let mut req = ChangeRequest::new(&session.membership().capacity(), Duration::from_secs(10));
                    req.add.push(MemberSpec {
                        candidate: Some("next".into()),
                        attachments: candidate.layout.clone(),
                    });
                    let change = session.membership().begin_change(req).unwrap();
                    let result = change
                        .start_member(0, candidate.start_opener())
                        .unwrap()
                        .wait()
                        .await;
                    assert_eq!(result.reason, AttemptReason::Confirmed);
                    change.commit().unwrap();
                    old.push(result.member.unwrap());
                }
                let mut opts = ControllerOptions::new("batch-headroom", vec![candidate]);
                opts.clock_domain = clock;
                let ctl = SessionController::new(opts).unwrap();
                let target = SessionTarget {credential:None,
                    revision: 1,
                    groups: vec![GroupTarget {
                        max_replace_batch: requested.and_then(NonZeroUsize::new),
                        id: "main".into(),
                        quotas: vec![MemberQuota {
                            affinity: None,
                            primary_percent: 0,
                            id: "member".into(),
                            count: 3,
                            directions: Directions::BOTH,
                            candidates: vec![TargetCandidate {
                                id: "next".into(),
                                send: None,
                                receive: None,
                            }],
                        }],
                        rotation: RotationPolicy::default(),
                    }],
                    replace: vec![ReplaceIntent {
                        avoid: Vec::new(),
                        id: "migration".into(),
                        members: old,
                        min_epoch: 0,
                        observations: Vec::new(),
                    }],
                };
                let handle = ctl.manage(&session, target, &[]).unwrap();
                let mut view = handle.subscribe();
                let wanted = if expected == 0 {
                    ControllerBlock::NoJoinCapacity
                } else {
                    ControllerBlock::Stability
                };
                let current = view
                    .wait_for(|s| s.revision == 1 && s.blocked == Some(wanted))
                    .await
                    .unwrap();
                assert_eq!(
                    current.capacity.local_attachments,
                    initial + old_members + expected
                );
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{old_members} members, replacement cap {requested:?}, Join headroom {headroom}: timed out"
                )
            });
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_capacity_block_waits_without_readmitting_its_own_demand() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (session, _peer, _listener) = session_with_policy(
                crate::SessionPolicy::with_steady_attachments(1),
                ClockDomain::default(),
            )
            .await;
            let candidate = crate::control::Candidate::new(
                "current",
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::single(|_| async {
                    panic!("the established member occupies steady capacity");
                }),
            )
            .with_cache_key("current");
            let controller = SessionController::new(ControllerOptions::new(
                "capacity-blocked-pass",
                vec![candidate],
            ))
            .unwrap();
            let target = SessionTarget {
                credential: None,
                revision: 1,
                groups: vec![GroupTarget {
                    max_replace_batch: None,
                    id: "g".into(),
                    quotas: vec![MemberQuota {
                        id: "q".into(),
                        count: 2,
                        directions: Directions::BOTH,
                        candidates: vec![TargetCandidate {
                            id: "current".into(),
                            receive: None,
                            send: None,
                        }],
                        affinity: None,
                        primary_percent: 0,
                    }],
                    rotation: RotationPolicy::default(),
                }],
                replace: Vec::new(),
            };
            let handle = controller
                .manage(
                    &session,
                    target,
                    &[MemberClaim::new("current", [PipeId(0)])],
                )
                .unwrap();
            let mut view = handle.subscribe();
            view.wait_for(|v| v.blocked == Some(ControllerBlock::Capacity))
                .await
                .unwrap();
            let passes = || handle.0.passes.load(std::sync::atomic::Ordering::Relaxed);
            let before = passes();
            for _ in 0..256 {
                tokio::task::yield_now().await;
            }
            assert!(passes() - before <= 3);
            assert!(!handle.0.owner.is_pending());
            assert_eq!(session.membership().capacity().reserved_attachments, 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn lost_addition_ends_pending_batch_before_deadline() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (session, _peer, listener) = session().await;
            let candidate = crate::control::Candidate::new(
                "next",
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::single(move |_| {
                    let (near, far) = tokio::io::duplex(65536);
                    let listener = listener.clone();
                    tokio::spawn(async move {
                        let _ = listener
                            .handle_pipe(crate::PipeIo::new(far), crate::PipeHint::default())
                            .await;
                    });
                    async move { Ok(crate::PipeIo::new(near)) }
                }),
            )
            .with_cache_key("next");
            let mut request =
                ChangeRequest::new(&session.membership().capacity(), Duration::from_secs(60));
            request.add.resize(
                2,
                MemberSpec {
                    candidate: Some("next".into()),
                    attachments: candidate.layout.clone(),
                },
            );
            let batch = session.membership().begin_change(request).unwrap();
            let first = batch
                .start_member(0, candidate.start_opener())
                .unwrap()
                .wait()
                .await;
            assert_eq!(first.reason, AttemptReason::Confirmed);
            let member = first.member.unwrap();
            let second = batch
                .start_member(
                    1,
                    crate::CarrierOpener::new(|_| std::future::pending::<crate::OpenedCarriers>()),
                )
                .unwrap();
            session.pipe(first.pipes[0]).unwrap().abort().unwrap();
            assert_eq!(second.wait().await.reason, AttemptReason::NoLongerNeeded);
            assert!(matches!(batch.commit(), Err(ChangeError::UnknownMember(id)) if id == member));
            assert_eq!(session.membership().capacity().reserved_attachments, 0);
        })
        .await
        .unwrap();
    }

    /// A replacement batch whose drained member left the session before the
    /// commit still commits: the old member is already retired, and failing
    /// the batch would roll back the confirmed replacement that fills its
    /// slot.
    #[tokio::test(start_paused = true)]
    async fn replacement_commits_when_the_drained_member_already_left() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let (session, _peer, listener) = session().await;
            let candidate = crate::control::Candidate::new(
                "next",
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::single(move |_| {
                    let (near, far) = tokio::io::duplex(65536);
                    let listener = listener.clone();
                    tokio::spawn(async move {
                        let _ = listener
                            .handle_pipe(crate::PipeIo::new(far), crate::PipeHint::default())
                            .await;
                    });
                    async move { Ok(crate::PipeIo::new(near)) }
                }),
            )
            .with_cache_key("next");
            let old = session.membership().capacity().members[0].clone();
            let mut request =
                ChangeRequest::new(&session.membership().capacity(), Duration::from_secs(60));
            request.add.push(MemberSpec {
                candidate: Some("next".into()),
                attachments: candidate.layout.clone(),
            });
            request.drain.push(old.id);
            let batch = session.membership().begin_change(request).unwrap();
            let added = batch
                .start_member(0, candidate.start_opener())
                .unwrap()
                .wait()
                .await;
            assert_eq!(added.reason, AttemptReason::Confirmed);
            let replacement = added.member.unwrap();
            for pipe in &old.pipes {
                session.pipe(*pipe).unwrap().abort().unwrap();
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
            assert!(
                session
                    .membership()
                    .capacity()
                    .members
                    .iter()
                    .all(|m| m.id != old.id)
            );
            let result = batch
                .commit()
                .expect("the drained member is retired already");
            assert_eq!(result.draining.len(), 0);
            assert!(
                session
                    .membership()
                    .capacity()
                    .members
                    .iter()
                    .any(|m| m.id == replacement && !m.draining)
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn replacement_avoidance_expires_and_retirement_settles() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let clock = ClockDomain::with_source(PausedTokioClock);
            let (session, _peer, listener) = session_with_policy(
                crate::SessionPolicy::with_steady_attachments(2),
                clock.clone(),
            )
            .await;
            let candidate = crate::control::Candidate::new(
                "next",
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::single(move |_| {
                    let (near, far) = tokio::io::duplex(65536);
                    let listener = listener.clone();
                    tokio::spawn(async move {
                        let _ = listener
                            .handle_pipe(crate::PipeIo::new(far), crate::PipeHint::default())
                            .await;
                    });
                    async move { Ok(crate::PipeIo::new(near)) }
                }),
            )
            .with_cache_key("next");
            let mut options = ControllerOptions::new("avoidance-expiry", vec![candidate]);
            options.clock_domain = clock.clone();
            let mut config = CarrierCacheConfig::default();
            config.clock_domain = clock.clone();
            let cache = CarrierCache::new(config).unwrap();
            options.cache = Some(cache.clone());
            let controller = SessionController::new(options).unwrap();
            let member = session.membership().capacity().members[0].id;
            let until = clock.now() + Duration::from_secs(2);
            let target = SessionTarget {
                credential: None,
                revision: 1,
                groups: vec![GroupTarget {
                    max_replace_batch: None,
                    id: "g".into(),
                    quotas: vec![MemberQuota {
                        id: "q".into(),
                        count: 1,
                        directions: Directions::BOTH,
                        candidates: vec![TargetCandidate {
                            id: "next".into(),
                            receive: None,
                            send: None,
                        }],
                        affinity: None,
                        primary_percent: 0,
                    }],
                    rotation: RotationPolicy::default(),
                }],
                replace: vec![ReplaceIntent {
                    id: "replace".into(),
                    members: vec![member],
                    min_epoch: 0,
                    observations: Vec::new(),
                    avoid: vec![CandidateAvoidance {
                        candidate: "next".into(),
                        until: Some(until),
                    }],
                }],
            };
            let handle = controller.manage(&session, target, &[]).unwrap();
            let mut view = handle.subscribe();
            {
                let blocked = view
                    .wait_for(|v| v.next_retry == Some(until))
                    .await
                    .unwrap();
                assert_eq!(blocked.blocked, Some(ControllerBlock::CandidateAvoided));
                assert_eq!(blocked.replacements[0].reason, ReplacementReason::Present);
                assert_eq!(blocked.attempts, []);
                let metrics = cache.retry_metrics("next", crate::CarrierKind::Streaming, "");
                assert_eq!(metrics.suppressions[&ControllerBlock::CandidateAvoided], 1);
                assert_eq!(metrics.attempted_starts, 0);
                assert_eq!(metrics.faults, 0);
                assert_eq!(metrics.remaining, Duration::ZERO);
            }
            let settled = view
                .wait_for(|v| v.replacements[0].outcome == ReplacementOutcome::Done)
                .await
                .unwrap();
            assert_eq!(settled.replacements[0].member, member);
            assert_eq!(settled.replacements[0].reason, ReplacementReason::Retired);
            assert_ne!(settled.blocked, Some(ControllerBlock::CandidateAvoided));
            let metrics = cache.retry_metrics("next", crate::CarrierKind::Streaming, "");
            assert_eq!(metrics.suppressions[&ControllerBlock::CandidateAvoided], 1);
            assert!(metrics.attempted_starts > 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn replacement_avoidance_reports_a_skip_with_an_alternative_and_allows_growth() {
        let clock = ClockDomain::with_source(PausedTokioClock);
        let (session, _peer, listener) = session_with_policy(
            crate::SessionPolicy::with_steady_attachments(3),
            clock.clone(),
        )
        .await;
        tokio::time::timeout(Duration::from_secs(30), async {
            let candidate = |name: &'static str| {
                let listener = listener.clone();
                crate::control::Candidate::new(
                    name,
                    crate::CarrierKind::Streaming,
                    crate::CarrierOpener::single(move |_| {
                        assert_ne!(name, "resident");
                        let (near, far) = tokio::io::duplex(65536);
                        let listener = listener.clone();
                        tokio::spawn(async move {
                            let _ = listener
                                .handle_pipe(crate::PipeIo::new(far), crate::PipeHint::default())
                                .await;
                        });
                        async move { Ok(crate::PipeIo::new(near)) }
                    }),
                )
                .with_cache_key(name)
            };
            let mut options = ControllerOptions::new(
                "avoidance-alternative",
                vec![
                    candidate("resident"),
                    candidate("alternative"),
                    candidate("grow"),
                ],
            );
            let mut config = CarrierCacheConfig::default();
            config.clock_domain = clock.clone();
            let cache = CarrierCache::new(config).unwrap();
            options.clock_domain = clock;
            options.cache = Some(cache.clone());
            let controller = SessionController::new(options).unwrap();
            let member = session.membership().capacity().members[0].id;
            let group = |id: &str, candidates: &[&str]| GroupTarget {
                id: id.into(),
                quotas: vec![MemberQuota {
                    id: "q".into(),
                    count: 1,
                    directions: Directions::BOTH,
                    candidates: candidates
                        .iter()
                        .map(|&id| TargetCandidate {
                            id: id.into(),
                            receive: None,
                            send: None,
                        })
                        .collect(),
                    affinity: None,
                    primary_percent: 0,
                }],
                max_replace_batch: None,
                rotation: RotationPolicy::default(),
            };
            let target = SessionTarget {
                credential: None,
                revision: 1,
                groups: vec![
                    group("growth", &["grow"]),
                    group("replacement", &["resident", "alternative"]),
                ],
                replace: vec![ReplaceIntent {
                    id: "replace".into(),
                    members: vec![member],
                    min_epoch: 0,
                    observations: Vec::new(),
                    avoid: ["resident", "grow"]
                        .map(|candidate| CandidateAvoidance {
                            candidate: candidate.into(),
                            until: None,
                        })
                        .into(),
                }],
            };
            let handle = controller
                .manage(
                    &session,
                    target,
                    &[MemberClaim::new("resident", [PipeId(0)])],
                )
                .unwrap();
            let mut view = handle.subscribe();
            let confirmed = view
                .wait_for(|v| {
                    v.last_attempt.as_ref().is_some_and(|attempt| {
                        attempt.reason == AttemptReason::Confirmed
                            && v.members.iter().any(|m| {
                                Some(m.id) == attempt.member
                                    && m.candidate == Some("alternative".into())
                            })
                    })
                })
                .await
                .unwrap();
            assert_ne!(confirmed.blocked, Some(ControllerBlock::CandidateAvoided));
            let metrics = |name| cache.retry_metrics(name, crate::CarrierKind::Streaming, "");
            let skipped = metrics("resident");
            assert_eq!(skipped.suppressions[&ControllerBlock::CandidateAvoided], 1);
            assert_eq!(skipped.attempted_starts, 0);
            assert_eq!(skipped.faults, 0);
            assert_eq!(skipped.remaining, Duration::ZERO);
            for id in ["alternative", "grow"] {
                assert!(metrics(id).attempted_starts > 0);
                assert!(
                    confirmed
                        .members
                        .iter()
                        .any(|m| m.candidate == Some(id.into()))
                );
            }
            assert!(
                !metrics("grow")
                    .suppressions
                    .contains_key(&ControllerBlock::CandidateAvoided)
            );
        })
        .await
        .unwrap();
    }

    /// Renewing a replacement's evidence while its batch waits for Settle
    /// keeps the batch under the new revision. The binding must withdraw the
    /// demand that `set_target` queued and park, not keep waking.
    #[tokio::test]
    async fn renewed_replacement_waits_for_settle_without_spinning() {
        tokio::time::timeout(Duration::from_secs(20), async {
            let clock = ClockDomain::with_source(Frozen(Instant::now()));
            let mut cfg = Config {
                multipath: crate::MultipathConfig {
                    pipe_auth: crate::PipeAuth {
                        psk: Some(crate::JoinSecret::new([42; 32])),
                        end_to_end: true,
                        ..Default::default()
                    },
                    resume_timeout: Some(Duration::from_secs(120)),
                    ..Default::default()
                },
                timeouts: crate::TimeoutsConfig {
                    max_idle_timeout: None,
                    ..Default::default()
                },
                runtime: crate::RuntimeConfig {
                    clock_domain: clock.clone(),
                    ..Default::default()
                },

                ..Config::default()
            };
            cfg.multipath.steady_attachments = 6;
            let listener =
                crate::Listener::new(cfg.clone(), crate::ListenerConfig::default()).unwrap();
            let (a, b) = tokio::io::duplex(64 * 1024);
            let peer = listener.clone();
            tokio::spawn(async move {
                let _ = peer
                    .handle_pipe(crate::PipeIo::new(b), crate::PipeHint::default())
                    .await;
            });
            let session = crate::Session::start(
                crate::PipeIo::new(a).with_carrier(crate::CarrierKind::Streaming),
                crate::Role::Client,
                cfg,
            )
            .await
            .unwrap();
            let _peer = listener.accept().await.unwrap();
            let joins = listener.clone();
            let candidate = crate::control::Candidate::new(
                "next",
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::single(move |_| {
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    let joins = joins.clone();
                    tokio::spawn(async move {
                        let _ = joins
                            .handle_pipe(crate::PipeIo::new(far), crate::PipeHint::default())
                            .await;
                    });
                    async move { Ok(crate::PipeIo::new(near)) }
                }),
            )
            .with_cache_key("next");
            let mut cache_config = CarrierCacheConfig::default();
            cache_config.clock_domain = clock.clone();
            let mut opts = ControllerOptions::new("renewed-replacement", vec![candidate]);
            opts.clock_domain = clock.clone();
            opts.cache = Some(CarrierCache::new(cache_config).unwrap());
            let ctl = SessionController::new(opts).unwrap();
            let base = session.membership().capacity().members[0].id;
            let target = |revision| SessionTarget {
                credential: None,
                revision,
                groups: vec![GroupTarget {
                    max_replace_batch: None,
                    id: "main".into(),
                    quotas: vec![MemberQuota {
                        affinity: None,
                        primary_percent: 0,
                        id: "member".into(),
                        count: 1,
                        directions: Directions::BOTH,
                        candidates: vec![TargetCandidate {
                            id: "next".into(),
                            send: None,
                            receive: None,
                        }],
                    }],
                    rotation: RotationPolicy::default(),
                }],
                replace: vec![ReplaceIntent {
                    avoid: Vec::new(),
                    id: "replace".into(),
                    members: vec![base],
                    min_epoch: 0,
                    observations: Vec::new(),
                }],
            };
            let handle = ctl.manage(&session, target(1), &[]).unwrap();
            let mut view = handle.subscribe();
            view.wait_for(|s| s.blocked == Some(ControllerBlock::Stability))
                .await
                .unwrap();
            for revision in 2..6 {
                handle.set_target(target(revision)).unwrap();
                view.wait_for(|s| {
                    s.revision == revision && s.blocked == Some(ControllerBlock::Stability)
                })
                .await
                .unwrap();
                for _ in 0..64 {
                    tokio::task::yield_now().await;
                }
                let before = handle.0.passes.load(std::sync::atomic::Ordering::Relaxed);
                for _ in 0..256 {
                    tokio::task::yield_now().await;
                }
                let after = handle.0.passes.load(std::sync::atomic::Ordering::Relaxed);
                assert!(
                    after - before <= 2,
                    "revision {revision}: {} passes while parked",
                    after - before
                );
                assert!(
                    !handle.0.owner.is_pending(),
                    "revision {revision}: demand left queued"
                );
            }
            handle.release().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn confirmed_member_feedback_exists_before_the_worker_runs() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (session, _peer, _listener) = session().await;
            let candidate = crate::control::Candidate::new(
                "member",
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::single(|_| async {
                    unreachable!("no opener before the first fault")
                }),
            )
            .with_cache_key("member");
            let cache = CarrierCache::default();
            let mut options = ControllerOptions::new("feedback-at-confirmation", vec![candidate]);
            options.cache = Some(cache.clone());
            let controller = SessionController::new(options).unwrap();
            let handle = controller
                .manage(
                    &session,
                    SessionTarget::default(),
                    &[MemberClaim::new("member", [PipeId(0)])],
                )
                .unwrap();
            session.command(|state| {
                let pipe = PipeId(0);
                let before = state.core.pipe_health(pipe).unwrap().send;
                let reason = crate::PipeHealthReason::CarrierError;
                state
                    .pipe_end(pipe)
                    .report_health(&crate::PipeHealthChange {
                        seq: 1,
                        pipe,
                        half: crate::PipeHalf::Outbound,
                        before,
                        after: crate::DirectionHealth {
                            reason,
                            state: crate::PipeHealthState::Ended,
                            ..before
                        },
                        reason,
                        at: state.now(),
                        since_join: Duration::ZERO,
                        failure: None,
                        physical_failure: None,
                    });
            });
            assert_eq!(
                cache
                    .retry_metrics("member", crate::CarrierKind::Streaming, "")
                    .faults,
                1
            );
            handle.release().unwrap();
        })
        .await
        .unwrap();
    }

    /// A start that moves a quota off its anchor is recorded once it is made:
    /// one the session has no join room for, a return or a failover, leaves
    /// nothing behind.
    #[tokio::test(start_paused = true)]
    async fn a_start_without_join_room_records_no_anchor_move() {
        for failover in [false, true] {
            let (session, _peer, _listener) = session().await;
            let mut policy = session.membership().session_policy();
            policy.revision += 1;
            policy.limits.steady_attachments = 4;
            session.membership().set_session_policy(policy).unwrap();
            let wide = crate::control::Candidate::new(
                "wide",
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::new(|_| {
                    std::future::ready(Err::<Vec<crate::PipeIo>, _>(std::io::Error::other(
                        "no join room",
                    )))
                }),
            )
            .with_layout(vec![
                crate::AttachmentSpec::new(
                    Directions::BOTH,
                    crate::PipeOptions::new()
                );
                8
            ])
            .with_tier(u64::from(failover));
            let member = crate::control::Candidate::new(
                "member",
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::single(|_| async {
                    unreachable!("the anchor is not started")
                }),
            )
            .with_cache_key("member")
            .with_tier(u64::from(!failover));
            let cache = CarrierCache::default();
            let mut options = ControllerOptions::new("no-room", vec![wide, member]);
            options.cache = Some(cache.clone());
            let controller = SessionController::new(options).unwrap();
            let target = |revision, candidates: &[&str], count| SessionTarget {
                credential: None,
                revision,
                groups: vec![GroupTarget {
                    max_replace_batch: None,
                    id: "main".into(),
                    quotas: vec![MemberQuota {
                        id: "quota".into(),
                        count,
                        directions: Directions::BOTH,
                        candidates: candidates
                            .iter()
                            .map(|&id| TargetCandidate {
                                id: id.into(),
                                send: None,
                                receive: None,
                            })
                            .collect(),
                        affinity: Some(QuotaAffinity::default()),
                        primary_percent: 0,
                    }],
                    rotation: RotationPolicy::default(),
                }],
                replace: Vec::new(),
            };
            let handle = controller
                .manage(
                    &session,
                    target(1, &["member"], 1),
                    &[MemberClaim::new("member", [PipeId(0)])],
                )
                .unwrap();
            let mut view = handle.subscribe();
            view.wait_for(|s| s.affinity.first().is_some_and(|q| q.anchor.is_some()))
                .await
                .unwrap();
            if failover {
                let source =
                    cache.register_report_source("member", crate::CarrierKind::Streaming, "");
                for sequence in 1..=3 {
                    cache
                        .report_from(
                            &source,
                            sequence,
                            crate::control::CacheOutcome::Failed,
                            crate::control::CarrierObservation::default(),
                        )
                        .unwrap();
                }
            }
            handle
                .set_target(target(2, &["wide", "member"], 1 + usize::from(failover)))
                .unwrap();
            let blocked = tokio::time::timeout(
                Duration::from_mins(1),
                view.wait_for(|s| {
                    s.revision == 2
                        && matches!(
                            s.blocked,
                            Some(ControllerBlock::NoJoinCapacity | ControllerBlock::Capacity)
                        )
                }),
            )
            .await
            .map(|s| s.unwrap().blocked);
            assert!(blocked.is_ok(), "{failover}: {:?}", handle.snapshot());
            assert!(
                !lock(&handle.0.affinity).moving("main", "quota"),
                "{failover}"
            );
            handle.release().unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn affinity_anchor_reaches_snapshot_and_events() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (session, _peer, _listener) = session().await;
            let candidate = crate::control::Candidate::new(
                "member",
                crate::CarrierKind::Streaming,
                crate::CarrierOpener::single(|_| async {
                    unreachable!("the bootstrap member fills the quota")
                }),
            )
            .with_cache_key("member");
            let controller =
                SessionController::new(ControllerOptions::new("affinity-wiring", vec![candidate]))
                    .unwrap();
            let target = SessionTarget {
                credential: None,
                revision: 1,
                groups: vec![GroupTarget {
                    max_replace_batch: None,
                    id: "main".into(),
                    quotas: vec![MemberQuota {
                        id: "member".into(),
                        count: 1,
                        directions: Directions::BOTH,
                        candidates: vec![TargetCandidate {
                            id: "member".into(),
                            send: None,
                            receive: None,
                        }],
                        affinity: Some(QuotaAffinity::default()),
                        primary_percent: 0,
                    }],
                    rotation: RotationPolicy::default(),
                }],
                replace: Vec::new(),
            };
            let handle = controller
                .manage(&session, target, &[MemberClaim::new("member", [PipeId(0)])])
                .unwrap();
            let mut view = handle.subscribe();
            let snapshot = view
                .wait_for(|s| s.affinity.first().is_some_and(|q| q.anchor.is_some()))
                .await
                .unwrap()
                .clone();
            let quota = &snapshot.affinity[0];
            assert_eq!(
                (quota.group.as_str(), quota.quota.as_str()),
                ("main", "member")
            );
            assert_eq!(quota.anchor, Some("member".into()));
            assert_eq!(quota.return_candidate, None);
            assert_eq!(snapshot.affinity_switches, AffinitySwitches::default());
            loop {
                if let Some(crate::SessionEvent::QuotaCarrierChanged {
                    group,
                    quota,
                    from,
                    to,
                    cause,
                    blocker,
                }) = session.next_event().await
                {
                    assert_eq!((group.as_str(), quota.as_str()), ("main", "member"));
                    assert_eq!((from, to), (None, Some("member".into())));
                    assert!(matches!(
                        cause,
                        AffinityCause::Adopted | AffinityCause::Initial
                    ));
                    assert_eq!(blocker, None);
                    break;
                }
            }
            handle.release().unwrap();
        })
        .await
        .unwrap();
    }

    /// An anchor with an attempt in flight holds every further start of its
    /// quota: no other candidate starts, the blocked start is suppressed
    /// once, and the snapshot reports the in-flight wait.
    #[tokio::test(start_paused = true)]
    async fn affinity_growth_waits_for_the_anchors_attempt_in_flight() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (session, _peer, _listener) = session().await;
            let calls: Arc<Mutex<Vec<&'static str>>> = Arc::default();
            let candidate = |name: &'static str| {
                let calls = calls.clone();
                crate::control::Candidate::new(
                    name,
                    crate::CarrierKind::Streaming,
                    crate::CarrierOpener::new(move |_| {
                        lock(&calls).push(name);
                        std::future::pending::<crate::OpenedCarriers>()
                    }),
                )
                .with_layout(vec![crate::AttachmentSpec::new(
                    Directions::BOTH,
                    crate::PipeOptions::new(),
                )])
            };
            let mut options =
                ControllerOptions::new("affinity-in-flight", vec![candidate("x"), candidate("y")]);
            options.choice = ChoicePolicy::D160;
            let cache = CarrierCache::default();
            options.cache = Some(cache.clone());
            let controller = SessionController::new(options).unwrap();
            let target = SessionTarget {
                credential: None,
                revision: 1,
                groups: vec![GroupTarget {
                    max_replace_batch: None,
                    id: "g".into(),
                    quotas: vec![MemberQuota {
                        id: "q".into(),
                        count: 4,
                        directions: Directions::BOTH,
                        candidates: ["x", "y"]
                            .map(|id| TargetCandidate {
                                id: id.into(),
                                send: None,
                                receive: None,
                            })
                            .to_vec(),
                        affinity: Some(QuotaAffinity::default()),
                        primary_percent: 0,
                    }],
                    rotation: RotationPolicy::default(),
                }],
                replace: Vec::new(),
            };
            let handle = controller
                .manage(&session, target, &[MemberClaim::new("x", [PipeId(0)])])
                .unwrap();
            let mut view = handle.subscribe();
            view.wait_for(|s| {
                s.affinity.first().and_then(|q| q.anchor.clone()) == Some("x".into())
                    && s.blocked.is_some()
            })
            .await
            .unwrap();
            for _ in 0..512 {
                tokio::task::yield_now().await;
            }
            let snapshot = handle.snapshot();
            assert_eq!(*lock(&calls), ["x"], "growth must wait for the anchor");
            assert_eq!(snapshot.deficits[0].missing, 3);
            assert_eq!(snapshot.blocked, Some(ControllerBlock::InFlight));
            assert_eq!(
                snapshot.affinity[0].blocked,
                Some(ControllerBlock::InFlight)
            );
            assert_eq!(snapshot.affinity_switches, AffinitySwitches::default());
            let suppressed = |name| {
                cache
                    .retry_metrics(name, crate::CarrierKind::Streaming, "")
                    .suppressions
                    .get(&ControllerBlock::InFlight)
                    .copied()
                    .unwrap_or(0)
            };
            // count - matched - 1 starts wait behind the open attempt.
            assert_eq!((suppressed("x"), suppressed("y")), (2, 0));
            // A rescan during the same attempt adds none.
            tokio::time::advance(Duration::from_secs(1)).await;
            let before = handle.0.passes.load(std::sync::atomic::Ordering::Relaxed);
            handle.set_dial_after("y".into(), None).unwrap();
            for _ in 0..512 {
                tokio::task::yield_now().await;
            }
            assert!(handle.0.passes.load(std::sync::atomic::Ordering::Relaxed) > before);
            assert_eq!(handle.snapshot().blocked, Some(ControllerBlock::InFlight));
            assert_eq!((suppressed("x"), suppressed("y")), (2, 0));
            handle.release().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn quality_references_keep_the_original_expiry_and_withdrawal_version() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (session, _peer, _listener) = session().await;
            let controller = SessionController::new(ControllerOptions::new(
                "quality-reference-fence",
                Vec::new(),
            ))
            .unwrap();
            let handle = controller
                .manage(&session, SessionTarget::default(), &[])
                .unwrap();
            let capacity = session.shared().lock().capacity();
            let mut view = handle.snapshot();
            let at = session.command(|state| state.now());
            let mut paths = session.command(|state| state.control_paths());
            let path = &mut paths[0];
            path.ack_delivery = Some(crate::AckDelivery {
                start: at.checked_sub(Duration::from_millis(10)).unwrap(),
                end: at,
                interval: Duration::from_millis(10),
                delivered: 100,
                bytes_per_second: 10_000,
                load: crate::DeliveryLoad::Backlogged,
                valid_for: Duration::from_secs(2),
            });
            view.evidence = evidence::capture(
                session.id(),
                (view.generation, view.revision),
                capacity,
                &view.members,
                &paths,
            );
            let original = view
                .quality_reference(
                    PipeId(0),
                    crate::PipeHalf::Outbound,
                    QualityMeasurement::Delivery,
                )
                .unwrap();
            let newer = at + Duration::from_secs(1);
            paths[0].ack_delivery.as_mut().unwrap().end = newer;
            assert!(original.valid(session.id(), capacity, &view.members, &paths, newer));
            view.paths[0].ack_delivery = paths[0].ack_delivery.map(|mut sample| {
                sample.valid_for = Duration::from_secs(60);
                sample
            });
            let reread = view
                .quality_reference(
                    PipeId(0),
                    crate::PipeHalf::Outbound,
                    QualityMeasurement::Delivery,
                )
                .unwrap();
            assert_eq!(original, reread);
            assert!(!original.valid(
                session.id(),
                capacity,
                &view.members,
                &paths,
                at + Duration::from_secs(2)
            ));
            paths[0].delivery_version += 1;
            assert!(!original.valid(session.id(), capacity, &view.members, &paths, newer));
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod block_tests {
    use super::*;

    /// A stopped binding is `owner_closed`, a newer target revision
    /// `stale_target`; neither is capacity.
    #[test]
    fn superseded_work_reports_its_own_reason() {
        assert_eq!(
            ControllerBlock::superseded(true, 2, 1),
            Some(ControllerBlock::OwnerClosed)
        );
        assert_eq!(
            ControllerBlock::superseded(false, 2, 1),
            Some(ControllerBlock::StaleTarget)
        );
        assert_eq!(ControllerBlock::superseded(false, 1, 1), None);
        assert_eq!(blocked(&ChangeError::Stale), ControllerBlock::StaleTarget);
        assert_eq!(
            blocked(&ChangeError::Unconfirmed),
            ControllerBlock::Confirmation
        );
    }

    #[test]
    fn blocking_reasons_have_the_spec_names() {
        use ControllerBlock as B;
        let names: Vec<_> = [
            B::Capacity,
            B::Execution,
            B::Cleanup,
            B::QueueFull,
            B::NoJoinCapacity,
            B::Unauthorized,
            B::NoEligibleCandidate,
            B::CandidateAvoided,
            B::Cooling,
            B::RecoveryWait,
            B::PeerRetry,
            B::RefusalBackoff,
            B::DialAfter,
            B::InFlight,
            B::Confirmation,
            B::Stability,
            B::Coverage,
            B::Epoch,
            B::StaleTarget,
            B::StaleDecision,
            B::Deadline,
            B::OwnerClosed,
        ]
        .map(B::name)
        .into();
        assert_eq!(
            names,
            [
                "blocked_capacity",
                "blocked_execution",
                "blocked_cleanup",
                "queue_full",
                "no_join_capacity",
                "unauthorized",
                "no_eligible_candidate",
                "candidate_avoided",
                "cooling",
                "recovery_wait",
                "peer_retry",
                "refusal_backoff",
                "dial_after",
                "in_flight",
                "confirmation",
                "stability",
                "coverage",
                "epoch",
                "stale_target",
                "stale_decision",
                "deadline",
                "owner_closed",
            ]
        );
    }
}
