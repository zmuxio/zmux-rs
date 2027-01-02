//! Local capacity and authorization policy under the session owner.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Instant;

use super::{AuthorizeJoin, InvalidConfig, SessionCore, SessionError, State};

/// Local scheduling preferences for one member direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathPreference {
    /// Smaller tiers serve first.
    pub tier: u64,
    /// Reserved for fallback until needed.
    pub standby: bool,
    /// Relative weight. Zero is a deliberate setting.
    pub weight: u64,
}

impl Default for PathPreference {
    fn default() -> Self {
        Self {
            tier: 0,
            standby: false,
            weight: 1,
        }
    }
}

/// Host-assigned identity of a candidate within a controller domain.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CandidateId(pub Arc<str>);

impl From<&str> for CandidateId {
    fn from(value: &str) -> Self {
        Self(value.into())
    }
}

/// Stable, session-local identity of a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemberId(pub u64);

/// A member projected from the session owner's attachment state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MemberSnapshot {
    /// Stable identity.
    pub id: MemberId,
    /// Explicitly registered candidate, when known.
    pub candidate: Option<CandidateId>,
    /// Directions the original member promised.
    pub expected: Directions,
    /// Currently indexed attachment identifiers.
    pub pipes: Vec<super::PipeId>,
    /// Current directions of service.
    pub covered: Directions,
    /// Directions with current evidence that have completed their hold.
    pub stable: Directions,
    /// Every promised attachment is confirmed and its health provides its
    /// directions; a held attachment counts by its health, not its hold.
    pub complete: bool,
    /// Graceful removal of at least one attachment has started.
    pub draining: bool,
    /// Its held attachments: kept and probed, but
    /// covering no direction.
    pub held: Vec<super::PipeId>,
    /// Only the host retires it: the controller counts it, but does not
    /// drain it ([`MemberClaim::keep`](crate::control::MemberClaim::keep)).
    pub kept: bool,
}

impl MemberSnapshot {
    fn new(id: MemberId) -> Self {
        Self {
            id,
            candidate: None,
            expected: Directions::NONE,
            pipes: Vec::new(),
            covered: Directions::NONE,
            stable: Directions::NONE,
            complete: true,
            draining: false,
            held: Vec::new(),
            kept: false,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct MemberBinding {
    pub(super) id: MemberId,
    pub(super) candidate: Option<CandidateId>,
    pub(super) expected: Directions,
    pub(super) attachments: usize,
    pub(super) kept: bool,
}

/// Local directions of service, which can be combined.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Directions(u8);

impl Directions {
    /// Neither direction.
    pub const NONE: Self = Self(0);
    /// The local send direction.
    pub const SEND: Self = Self(1);
    /// The local receive direction.
    pub const RECEIVE: Self = Self(2);
    /// Both local directions.
    pub const BOTH: Self = Self(3);

    /// Whether all the requested directions are present.
    #[must_use]
    pub const fn contains(self, requested: Self) -> bool {
        self.0 & requested.0 == requested.0
    }

    /// Combines the directions from two sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the directions absent from this set.
    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub(crate) const fn from_halves(send: bool, receive: bool) -> Self {
        Self((send as u8) | (receive as u8) << 1)
    }
}

/// A view of one session's local limits and occupancy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CapacitySnapshot<M = Vec<MemberSnapshot>> {
    /// Members observed together with the limits.
    pub members: M,
    /// Observation watermark for change notification.
    pub observed: u64,
    /// Local protocol slots reserved by work that has not submitted a Join.
    pub reserved_attachments: usize,
    /// Revision of the policy in force.
    pub policy_revision: u64,
    /// Generation of the authorization policy in force.
    pub auth_generation: u64,
    /// The current configured limits.
    pub limits: CapacityLimits,
    /// Effective carrier quota, including its resolved default.
    pub local_carrier_limit: usize,
    /// Unretired attachments initiated by the local endpoint.
    pub local_attachments: usize,
    /// Unretired attachments initiated by the peer.
    pub peer_attachments: usize,
    /// Peer Joins awaiting protocol confirmation.
    pub pending_peer_joins: usize,
    /// Earliest retry required by the peer's recent Join resource refusals.
    pub peer_retry_at: Option<Instant>,
    /// Host authorization calls still in progress.
    pub authorizing_peer_joins: usize,
    /// Carriers with outstanding local I/O or teardown.
    pub local_carriers: usize,
    /// The directions required by an established session.
    pub required: Directions,
    /// Directions currently covered by a confirmed attachment.
    pub covered: Directions,
    /// Covered directions which have settled.
    pub stable: Directions,
    /// Unretired held attachments, counted apart:
    /// they cover no direction.
    pub held_attachments: usize,
}

/// Local limits for protocol attachments and carrier work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CapacityLimits {
    /// Steady-state local attachments. The default is one. Multipath is
    /// offered above one, so start with at least two to add pipes later.
    /// Raising it makes room for more pipes; the application dials and adds
    /// them.
    pub steady_attachments: u32,
    /// Additional protocol attachment slots for Join. The default is eight.
    pub join_headroom: u32,
    /// Outstanding physical carriers. The default is twice the larger of
    /// [`attachment_limit`](Self::attachment_limit) and the number of
    /// unretired attachments of both ends. A value set here stays as it is
    /// when `steady_attachments` changes.
    pub local_carriers: Option<NonZeroUsize>,
    /// The separate limits on authorizing and unconfirmed peer Joins. A Join
    /// beyond the first waits for its turn until its timeout; one beyond the
    /// second ends the oldest. Unset, each is
    /// `steady_attachments + join_headroom` and at least four.
    pub pending_peer_joins: Option<NonZeroUsize>,
    /// Maximum recovery admissions ahead of an eligible ordinary request.
    pub recovery_burst: NonZeroUsize,
}

impl Default for CapacityLimits {
    fn default() -> Self {
        Self {
            steady_attachments: 1,
            join_headroom: 8,
            local_carriers: None,
            pending_peer_joins: None,
            recovery_burst: NonZeroUsize::new(4).expect("positive default"),
        }
    }
}

impl CapacityLimits {
    pub(super) fn validate(self) -> Result<(), InvalidConfig> {
        if self.steady_attachments == 0 {
            return Err(InvalidConfig::new(
                "multipath.steady_attachments",
                "0 is invalid, set at least 1",
            ));
        }
        let limit = u64::from(self.steady_attachments) + u64::from(self.join_headroom);
        if usize::try_from(limit * 2).is_err() {
            return Err(InvalidConfig::new(
                "multipath.join_headroom",
                "the attachment limit exceeds the resource index range",
            ));
        }
        Ok(())
    }

    /// The limit in force on authorizing and on unconfirmed peer Joins.
    #[must_use]
    pub fn peer_join_limit(self) -> usize {
        self.pending_peer_joins
            .map_or_else(|| self.attachment_limit().max(4), NonZeroUsize::get)
    }

    /// The unretired attachments either end may have joined at a time:
    /// `steady_attachments + join_headroom`.
    #[must_use]
    pub const fn attachment_limit(self) -> usize {
        self.steady_attachments as usize + self.join_headroom as usize
    }
}

/// A versioned session capacity and Join authorization policy.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct SessionPolicy {
    /// Policy revision. An update must increase this value.
    pub revision: u64,
    /// Revokes prior Join authorizations as part of this update. The
    /// session advances its authorization generation and drains previously
    /// authorized incoming attachments. This flag applies to one commit.
    pub revoke_join_authorization: bool,
    /// Authorization of authenticated incoming Joins. The default allows them.
    pub authorize_join: Option<AuthorizeJoin>,
    /// Known routes for incoming Joins. When set, every requested half
    /// must carry a route verified by the local carrier adapter and present
    /// in this set. An empty set refuses all incoming Joins.
    pub join_source_routes: Option<Arc<BTreeSet<Arc<str>>>>,
    /// Directions unavailable for named local candidates.
    pub candidate_exclusions:
        Option<Arc<std::collections::BTreeMap<CandidateId, super::DirectionExclusion>>>,
    /// Local capacity limits.
    pub limits: CapacityLimits,
    /// Continuous health required before a pipe can replace existing service.
    pub stability: super::StabilityPolicy,
}

impl SessionPolicy {
    /// The initial policy with the given steady-state attachment limit.
    #[must_use]
    pub fn with_steady_attachments(steady_attachments: u32) -> Self {
        let mut policy = Self::default();
        policy.limits.steady_attachments = steady_attachments;
        policy
    }

    pub(crate) fn permits_join_sources(
        &self,
        sources: Option<&super::CarrierHalfSources>,
        (inbound, outbound): (bool, bool),
    ) -> bool {
        self.join_source_routes.as_ref().is_none_or(|routes| {
            sources.is_some_and(|sources| {
                let allowed = |route: &Option<Arc<str>>| {
                    route.as_ref().is_some_and(|route| routes.contains(route))
                };
                (!inbound || allowed(&sources.receive.route))
                    && (!outbound || allowed(&sources.send.route))
            })
        })
    }

    /// Whether current topology permits a candidate to provide these directions.
    #[must_use]
    pub fn allows_candidate(&self, candidate: &CandidateId, directions: Directions) -> bool {
        let excluded = self.exclusion(candidate);
        !(excluded.send && directions.contains(Directions::SEND)
            || excluded.receive && directions.contains(Directions::RECEIVE))
    }

    pub(super) fn exclusion(&self, candidate: &CandidateId) -> super::DirectionExclusion {
        self.candidate_exclusions
            .as_ref()
            .and_then(|rules| rules.get(candidate))
            .copied()
            .unwrap_or_default()
    }
}

/// Why a session policy update could not be committed.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum SessionPolicyError {
    /// The session has closed.
    Closed(SessionError),
    /// The revision failed to increase.
    Conflict {
        /// Current revision.
        revision: u64,
        /// Current authorization generation.
        auth_generation: u64,
    },
    /// The limits are invalid.
    Capacity(InvalidConfig),
}

impl std::fmt::Display for SessionPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed(error) => error.fmt(f),
            Self::Capacity(error) => error.fmt(f),
            Self::Conflict {
                revision,
                auth_generation,
            } => {
                write!(
                    f,
                    "session policy conflict at revision {revision}, authorization generation {auth_generation}"
                )
            }
        }
    }
}

impl std::error::Error for SessionPolicyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Closed(error) => Some(error),
            Self::Capacity(error) => Some(error),
            Self::Conflict { .. } => None,
        }
    }
}

impl SessionCore {
    /// Resolves any currently indexed attachment to its member.
    #[must_use]
    pub fn member_for_pipe(&self, pipe: super::PipeId) -> Option<MemberId> {
        let attachment = self.att(pipe.0).filter(|a| !a.unattached())?;
        Some(
            attachment
                .member()
                .map_or_else(|| MemberId(attachment.seq() + 1), |binding| binding.id),
        )
    }

    /// Lists the current members in session-local identifier order.
    #[must_use]
    pub fn members(&self) -> Vec<MemberSnapshot> {
        let mut members = Vec::new();
        self.members_into(&mut members);
        members
    }

    /// [`SessionCore::members`] in `members`, whose lists are used again.
    pub(crate) fn members_into(&self, members: &mut Vec<MemberSnapshot>) {
        let mut count = 0;
        let indexed = || self.atts.iter().filter(|a| !a.unattached());
        let member_of = |a: &super::pipes::Attachment| {
            a.member().map_or_else(|| MemberId(a.seq() + 1), |b| b.id)
        };
        for attachment in indexed() {
            let pipe = super::PipeId(attachment.id());
            let binding = attachment.member();
            let directions =
                Directions::from_halves(attachment.out().is_some(), attachment.inp().is_some());
            let id = member_of(attachment);
            let at = match members[..count].binary_search_by_key(&id, |m| m.id) {
                Ok(at) => at,
                Err(at) => {
                    if count == members.len() {
                        members.push(MemberSnapshot::new(id));
                    }
                    let member = &mut members[count];
                    let (mut pipes, mut held) = (
                        std::mem::take(&mut member.pipes),
                        std::mem::take(&mut member.held),
                    );
                    pipes.clear();
                    held.clear();
                    *member = MemberSnapshot {
                        candidate: binding.and_then(|b| b.candidate.clone()),
                        expected: binding.map_or(directions, |b| b.expected),
                        kept: binding.is_some_and(|b| b.kept),
                        pipes,
                        held,
                        ..MemberSnapshot::new(id)
                    };
                    members[at..=count].rotate_right(1);
                    count += 1;
                    at
                }
            };
            let member = &mut members[at];
            let (health, health_stable) = self.attachment_coverage(attachment);
            // A held attachment serves no direction, but completeness looks
            // through the hold: a warm attachment is not broken.
            let (covered, stable) = if attachment.held() {
                member.held.push(pipe);
                (Directions::NONE, Directions::NONE)
            } else {
                (health, health_stable)
            };
            member.draining |= attachment.draining();
            member.pipes.push(pipe);
            member.covered = member.covered.union(covered);
            member.stable = member.stable.union(stable);
            member.complete &= health.contains(directions);
        }
        members.truncate(count);
        for attachment in indexed() {
            let promised = attachment.member().map_or(1, |b| b.attachments);
            if let Ok(at) = members.binary_search_by_key(&member_of(attachment), |m| m.id) {
                members[at].complete &= members[at].pipes.len() == promised;
            }
        }
    }

    /// Whether every promised attachment of member `id` is confirmed by the
    /// peer, whatever its health.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn member_attached(&self, id: MemberId) -> bool {
        let bindings = self.member_bindings(id);
        let attached = |pipe| self.pipe_serves(pipe);
        bindings
            .first()
            .is_some_and(|(_, binding)| binding.attachments == bindings.len())
            && bindings.iter().all(|&(pipe, _)| attached(pipe))
    }

    /// Whether the member of `pipe` has a candidate.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn has_candidate(&self, pipe: super::PipeId) -> bool {
        let binding = self.att(pipe.0).and_then(|a| a.member());
        binding.is_some_and(|binding| binding.candidate.is_some())
    }

    /// Sets whether only the host retires member `id`, one with a candidate.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn keep_member(&mut self, id: MemberId, kept: bool) {
        for (pipe, binding) in self.member_bindings(id) {
            if let Some(attachment) = self.att_mut(pipe.0) {
                attachment.bind_member(MemberBinding { kept, ..binding });
            }
        }
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn member_bindings(&self, id: MemberId) -> Vec<(super::PipeId, MemberBinding)> {
        self.atts
            .iter()
            .filter_map(|a| Some((super::PipeId(a.id()), a.member()?.clone())))
            .filter(|(_, binding)| binding.id == id)
            .collect()
    }

    /// Takes the candidate from member `id`, with its topology exclusion.
    /// The member, its pipes and their settings stay.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn unclaim_member(&mut self, id: MemberId) {
        for (pipe, binding) in self.member_bindings(id) {
            self.assign_member(pipe, id, None, binding.expected, binding.attachments);
        }
    }

    /// Projects capacity under the protocol owner. Driver resource counts
    /// are supplied by the driver when publishing its public snapshot.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn capacity_snapshot<M>(
        &self,
        authorizing_peer_joins: usize,
        local_carriers: usize,
        members: M,
    ) -> CapacitySnapshot<M> {
        let policy = &self.config.multipath;
        let (covered, stable) = self.coverage_except(&[]);
        CapacitySnapshot {
            members,
            observed: 0,
            reserved_attachments: 0,
            policy_revision: policy.revision,
            auth_generation: self.auth_generation,
            limits: policy.limits(),
            local_carrier_limit: self.local_carrier_limit(),
            local_attachments: self.occupied_slots(true),
            peer_attachments: self.occupied_slots(false),
            pending_peer_joins: self.pending_peer_joins(),
            peer_retry_at: self.peer_join_retry(),
            authorizing_peer_joins,
            local_carriers,
            required: Directions::BOTH,
            covered,
            stable,
            held_attachments: self
                .atts
                .iter()
                .filter(|a| !a.unattached() && a.held())
                .count(),
        }
    }

    /// The policy currently in force.
    pub fn session_policy(&self) -> SessionPolicy {
        self.config.multipath.policy()
    }

    /// The authorization generation owned by this session.
    pub(crate) fn auth_generation(&self) -> u64 {
        self.auth_generation
    }

    /// Installs a newer policy atomically. Limits above or below those the
    /// session started with apply from now on: a lower one closes nothing, a
    /// higher one starts the joins that waited for a slot, and what the
    /// session knows of used pipe IDs stays. The authorizer applies to future
    /// calls. Revocation also invalidates existing authorizations.
    ///
    /// # Errors
    ///
    /// Returns an error if the session has closed, the revisions conflict, or
    /// the limits are invalid.
    pub fn set_session_policy(
        &mut self,
        policy: SessionPolicy,
        now: Instant,
    ) -> Result<(), SessionPolicyError> {
        self.tick(now);
        let now = self.now;
        if let Some(error) = self.error() {
            return Err(SessionPolicyError::Closed(error.clone()));
        }
        let current = &self.config.multipath;
        if policy.revision <= current.revision {
            return Err(SessionPolicyError::Conflict {
                revision: current.revision,
                auth_generation: self.auth_generation,
            });
        }
        policy
            .limits
            .validate()
            .map_err(SessionPolicyError::Capacity)?;
        let hold_changed = policy.stability.hold_for != current.stability.hold_for;
        let revoke = policy.revoke_join_authorization;
        let source_changed = policy.join_source_routes != current.join_source_routes;
        let topology_changed = policy.candidate_exclusions != current.candidate_exclusions;
        let config = Arc::make_mut(&mut self.config);
        config.multipath.install(policy);
        if revoke {
            self.auth_generation = self.auth_generation.wrapping_add(1);
        }
        if self.mp.is_some() && self.state < State::Closing {
            if revoke || source_changed {
                self.revoke_peer_attachments(revoke, now);
            }
            if topology_changed {
                for member in self.members() {
                    if let Some(candidate) = member.candidate {
                        let exclusion = self.session_policy().exclusion(&candidate);
                        for pipe in member.pipes {
                            self.set_pipe_topology_exclusion(pipe, exclusion, now);
                        }
                    }
                }
            }
            if hold_changed {
                self.sync_all_pipe_health();
            }
            self.release_deferred_joins(now);
        }
        Ok(())
    }

    /// Effective local carrier budget. Attachments kept after the limit was
    /// lowered count in its automatic default, or their repairs could get no
    /// carrier.
    pub fn local_carrier_limit(&self) -> usize {
        self.config.multipath.local_carriers.map_or_else(
            || {
                let unretired = self.atts.iter().filter(|a| !a.unattached()).count();
                2 * self.cap().max(unretired)
            },
            NonZeroUsize::get,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::session::{Config, Role};

    #[test]
    fn limits_follow_the_policy_in_force() {
        let now = Instant::now();
        let mut config = Config::multipath(crate::PipeAuth {
            psk: Some(crate::JoinSecret::new([1; 32])),
            ..Default::default()
        });
        config.multipath.steady_attachments = 32;
        let mut core = SessionCore::new(config, Role::Client, None, now).unwrap();
        let initial = core.session_policy().limits;
        assert_eq!(initial.attachment_limit(), 40);
        assert_eq!(initial.join_headroom, 8);
        assert_eq!(initial.peer_join_limit(), 40);
        assert_eq!(SessionPolicy::default().limits.peer_join_limit(), 9);
        assert_eq!(core.local_carrier_limit(), 80);
        // Lowered, then raised past the initial limits.
        for (steady, limit) in [(1, 1), (200, 200)] {
            let mut policy = core.session_policy();
            policy.revision += 1;
            policy.limits.steady_attachments = steady;
            policy.limits.join_headroom = 0;
            core.set_session_policy(policy, now).unwrap();
            assert_eq!(core.cap(), limit);
            assert_eq!(core.local_carrier_limit(), 2 * limit);
            assert!(core.multipath_offered());
        }
        let mut policy = core.session_policy();
        assert!(policy.limits.local_carriers.is_none());
        assert!(matches!(
            core.set_session_policy(policy.clone(), now),
            Err(SessionPolicyError::Conflict { .. })
        ));
        policy.revision += 1;
        policy.revoke_join_authorization = true;
        policy.stability.hold_for = std::time::Duration::MAX;
        policy.limits.local_carriers = NonZeroUsize::new(3);
        core.set_session_policy(policy, now).unwrap();
        assert_eq!(core.local_carrier_limit(), 3);
        let mut restored = core.session_policy();
        assert!(!restored.revoke_join_authorization);
        restored.revision += 1;
        restored.limits.local_carriers = None;
        core.set_session_policy(restored, now).unwrap();
        assert_eq!(core.local_carrier_limit(), 400);
    }
}
