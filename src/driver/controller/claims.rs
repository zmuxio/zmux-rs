//! Attribution of pipes the controller did not open to its candidates.

use std::collections::BTreeSet;

use super::{Controller, ControllerError, MemberOrigin};
use crate::driver::capacity_change::withdraw_drains;
use crate::driver::choice::Candidate;
use crate::driver::handle::{Driver, State};
use crate::{CandidateId, ChangeError, Directions, MemberId, MemberSnapshot, PipeError, PipeId};

/// Pipes the controller did not open that together form one member of a
/// candidate: the first pipe of the session, or pipes the host added.
///
/// The candidate is registered, and the carrier kind and variant of every
/// pipe are the candidate's. The directions of the pipes match its layout
/// one to one. The pipes are whole members without a candidate, confirmed,
/// available and not draining, that no unfinished capacity change added or is
/// going to drain. The peer's pipes belong to the peer; the first pipe can be
/// claimed at both ends. Claiming exactly one member that already has this
/// candidate, whoever opened it, only sets its [`keep`](Self::keep).
///
/// Several pipes become one member with the lowest of their member IDs. From
/// then on the controller treats it as one it opened itself: it fills quotas,
/// rotates, and drains when the target no longer wants it, unless it is kept.
/// The candidate and `keep` belong to the member: they stay when the binding
/// is released or taken over, until `SessionControl::unclaim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberClaim {
    /// The registered candidate the member belongs to.
    pub candidate: CandidateId,
    /// Every pipe of the member.
    pub pipes: Vec<PipeId>,
    /// Leaves the retirement of the member to the host (off by default). The
    /// member counts toward the quotas, which take kept members before
    /// others, but the controller does not drain it: not beyond the quotas,
    /// not for a target that no longer wants it, and not in a rotation, an
    /// upgrade or a change of carrier. The host retires it with a capacity
    /// change, a [`ReplaceIntent`](super::ReplaceIntent) that names it, or by
    /// closing its pipes.
    pub keep: bool,
}

impl MemberClaim {
    /// Claims `pipes` as one member of `candidate`.
    #[must_use]
    pub fn new(candidate: impl Into<CandidateId>, pipes: impl IntoIterator<Item = PipeId>) -> Self {
        Self {
            candidate: candidate.into(),
            pipes: pipes.into_iter().collect(),
            keep: false,
        }
    }

    /// Sets [`keep`](Self::keep).
    #[must_use]
    pub const fn with_keep(mut self, keep: bool) -> Self {
        self.keep = keep;
        self
    }
}

/// A checked claim.
pub(super) struct Attribution {
    candidate: CandidateId,
    origin: MemberOrigin,
    /// The lowest of the claimed members, which stays.
    member: MemberId,
    expected: Directions,
    pipes: Vec<PipeId>,
    /// The pipes were members without a candidate.
    assign: bool,
    /// The new `keep` of the member, when it changes.
    keep: Option<bool>,
}

/// Checks that `member` can move between the hands of the host and the
/// controller: the controller withdraws its own drains of the member, but an
/// addition may still be rolled back, and the changes of the host stay.
pub(super) fn check_movable<D: Driver>(
    state: &State<D>,
    member: &MemberSnapshot,
) -> Result<(), ControllerError> {
    if member.draining {
        return Err(ControllerError::Invalid("member is draining"));
    }
    let control = state.control.as_ref();
    if control.is_some_and(|control| control.changes.holds(member.id, true)) {
        return Err(ControllerError::Change(ChangeError::Capacity));
    }
    Ok(())
}

impl<D: Driver> Controller<D> {
    /// Checks all `claims` against the session, changing nothing. A new
    /// binding (`rebinding`) withdraws the changes of the previous one, so
    /// their drains do not count.
    pub(super) fn check_claims(
        &self,
        table: &[std::sync::Arc<Candidate<D>>],
        state: &State<D>,
        claims: &[MemberClaim],
        rebinding: bool,
    ) -> Result<Vec<Attribution>, ControllerError> {
        if claims.is_empty() {
            return Ok(Vec::new());
        }
        let members = state.core.members();
        let mut named = BTreeSet::new();
        claims
            .iter()
            .map(|claim| self.check_claim(table, state, &members, claim, rebinding, &mut named))
            .collect()
    }

    fn check_claim(
        &self,
        table: &[std::sync::Arc<Candidate<D>>],
        state: &State<D>,
        members: &[MemberSnapshot],
        claim: &MemberClaim,
        rebinding: bool,
        named: &mut BTreeSet<PipeId>,
    ) -> Result<Attribution, ControllerError> {
        let refused = |reason| Err(ControllerError::Invalid(reason));
        let Some(candidate) = self.by_id.get(&claim.candidate).map(|&index| &table[index]) else {
            return Err(ControllerError::NoEligibleCandidate);
        };
        if claim.pipes.is_empty() {
            return refused("claim names no pipe");
        }
        let origin = MemberOrigin::of(candidate);
        let mut layout = origin.layout.clone();
        let mut expected = Directions::NONE;
        for &id in &claim.pipes {
            if !named.insert(id) {
                return refused("claims name a pipe twice");
            }
            let Some(pipe) = state.core.pipe_stats(id) else {
                return Err(ControllerError::Pipe(PipeError::UnknownPipe));
            };
            if pipe.carrier != Some(candidate.kind())
                || pipe.variant.as_ref() != candidate.variant()
            {
                return refused("claimed pipe has another carrier");
            }
            let directions = Directions::from_halves(pipe.send.is_some(), pipe.receive.is_some());
            let Some(part) = layout.iter().position(|&part| part == directions) else {
                return refused("claimed pipes do not match the candidate layout");
            };
            layout.swap_remove(part);
            expected = expected.union(directions);
        }
        if !layout.is_empty() {
            return refused("claimed pipes do not match the candidate layout");
        }
        let claimed: Vec<_> = members
            .iter()
            .filter(|member| member.pipes.iter().any(|pipe| claim.pipes.contains(pipe)))
            .collect();
        let whole =
            |member: &MemberSnapshot| member.pipes.iter().all(|pipe| claim.pipes.contains(pipe));
        let attributed = claimed
            .iter()
            .find(|member| member.candidate.as_ref() == Some(&claim.candidate) && whole(member));
        if let Some(member) = attributed {
            let known = state
                .control
                .as_ref()
                .and_then(|control| control.origins.get(&member.id));
            if known.is_some_and(|known| !known.same_candidate(&origin)) {
                return Err(ControllerError::StaleDecision);
            }
            if claimed.len() != 1 {
                return refused("claim extends a member that has its candidate");
            }
            if member.kept != claim.keep {
                check_movable(state, member)?;
            }
        } else {
            for member in &claimed {
                let joined_by_peer = |&pipe: &PipeId| {
                    pipe != PipeId(0)
                        && state
                            .core
                            .pipe_stats(pipe)
                            .is_some_and(|p| !p.joined_locally)
                };
                if member.pipes.iter().any(joined_by_peer) {
                    return refused("claimed pipe was joined by the peer");
                }
                if !member.complete || member.draining {
                    return refused("claimed member is not confirmed and available");
                }
                if !whole(member) {
                    return refused("claim names only a part of a member");
                }
                if member.candidate.is_some() {
                    return refused("claimed pipe belongs to another candidate");
                }
                if state
                    .control
                    .as_ref()
                    .is_some_and(|control| control.changes.holds(member.id, rebinding))
                {
                    return Err(ControllerError::Change(ChangeError::Capacity));
                }
            }
        }
        let kept = attributed.is_some_and(|member| member.kept);
        let member = claimed
            .iter()
            .map(|member| member.id)
            .min()
            .expect("every known pipe has a member");
        Ok(Attribution {
            candidate: claim.candidate.clone(),
            origin,
            member,
            expected,
            pipes: claim.pipes.clone(),
            assign: attributed.is_none(),
            keep: (kept != claim.keep).then_some(claim.keep),
        })
    }
}

/// Applies checked claims; whether the member table changed. The caller
/// enrolls the members for feedback and wakes the planner.
pub(super) fn apply_claims<D: Driver>(state: &mut State<D>, claims: Vec<Attribution>) -> bool {
    let mut changed = false;
    for claim in claims {
        if claim.assign {
            changed = true;
            for &pipe in &claim.pipes {
                state.core.assign_member(
                    pipe,
                    claim.member,
                    Some(claim.candidate.clone()),
                    claim.expected,
                    claim.pipes.len(),
                );
            }
        }
        if let Some(keep) = claim.keep {
            changed = true;
            if keep {
                let at = state.now();
                withdraw_drains(state, claim.member, at);
            }
            state.core.keep_member(claim.member, keep);
        }
        // A member the host gave its candidate has no origin yet; one that a
        // withdrawn change added is gone.
        if state.core.member_for_pipe(claim.pipes[0]) == Some(claim.member) {
            let origins = &mut state.control.get_or_insert_default().origins;
            origins.entry(claim.member).or_insert(claim.origin);
        }
    }
    changed
}
