//! Quota carrier affinity: the per-quota anchor and when it changes.
//!
//! The anchor is binding state owned next to the member table. It changes
//! only in [`Anchors::observe`], which the controller runs under the session
//! owner, in the same commit that publishes the resulting events.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::{CandidateId, MemberId, MemberSnapshot, RetryAdmission};

/// How long a better-ranked candidate must stay free of faults before a
/// quota with affinity returns to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnHold {
    /// Return once this much time has passed since the candidate's last
    /// committed fault or ordinary retry time. Zero leaves only the score gate.
    After(Duration),
    /// Never return automatically; the quota changes carrier only when its
    /// anchor becomes unavailable.
    Never,
}

/// Keeps a quota on one carrier candidate at a time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuotaAffinity {
    /// Return hysteresis. `None` selects [`QuotaAffinity::DEFAULT_RETURN_HOLD`];
    /// only [`ReturnHold::Never`] disables automatic return.
    pub return_hold: Option<ReturnHold>,
}

impl QuotaAffinity {
    /// Default return hold, equal to the cooldown's healthy reset interval.
    pub const DEFAULT_RETURN_HOLD: Duration = Duration::from_secs(600);

    /// The effective hold, or `None` when automatic return is disabled.
    #[must_use]
    pub const fn effective_return_hold(&self) -> Option<Duration> {
        match self.return_hold {
            None => Some(Self::DEFAULT_RETURN_HOLD),
            Some(ReturnHold::After(hold)) => Some(hold),
            Some(ReturnHold::Never) => None,
        }
    }
}

/// Why a quota's anchor changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum AffinityCause {
    /// Derived from adopted members (bind, takeover, enabling, replacement).
    Adopted,
    /// The first member of a quota without an anchor confirmed.
    Initial,
    /// A member started because the anchor was unavailable confirmed.
    Failover,
    /// A return replacement confirmed.
    Return,
    /// The anchor left the target.
    Removed,
}

/// The blocking reason reported for an anchor that was unavailable when its
/// quota failed over; waits have none. Names come from
/// [`ControllerBlock::name`](super::ControllerBlock::name). Unlike a start
/// suppression, a layout that no longer covers the quota's directions reports
/// [`ControllerBlock::Coverage`](super::ControllerBlock::Coverage).
pub(super) const fn failover_blocker(reason: RetryAdmission) -> Option<super::ControllerBlock> {
    use super::ControllerBlock;
    match reason {
        RetryAdmission::Coverage => Some(ControllerBlock::Coverage),
        RetryAdmission::Cooling
        | RetryAdmission::PeerRetry
        | RetryAdmission::RefusalBackoff
        | RetryAdmission::Unauthorized
        | RetryAdmission::ClaimOnly => Some(ControllerBlock::from_admission(reason)),
        _ => None,
    }
}

/// Anchor changes counted by cause.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AffinitySwitches {
    /// Changes to the next candidate after the anchor became unavailable.
    pub failover: u64,
    /// Returns to a better-ranked candidate.
    pub returned: u64,
    /// Anchors cleared because they left the target.
    pub removed: u64,
}

impl AffinitySwitches {
    /// The count for one cause; adoption and initial choices are not switches.
    #[must_use]
    pub const fn get(&self, cause: AffinityCause) -> u64 {
        match cause {
            AffinityCause::Failover => self.failover,
            AffinityCause::Return => self.returned,
            AffinityCause::Removed => self.removed,
            AffinityCause::Adopted | AffinityCause::Initial => 0,
        }
    }

    fn count(&mut self, cause: AffinityCause) {
        match cause {
            AffinityCause::Failover => self.failover += 1,
            AffinityCause::Return => self.returned += 1,
            AffinityCause::Removed => self.removed += 1,
            AffinityCause::Adopted | AffinityCause::Initial => {}
        }
    }
}

/// Affinity state of one quota in a controller snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct QuotaAffinityView {
    /// Group identity.
    pub group: String,
    /// Quota identity.
    pub quota: String,
    /// Current anchor candidate.
    pub anchor: Option<CandidateId>,
    /// Highest-ranked ready return, or the candidate due first.
    pub return_candidate: Option<CandidateId>,
    /// Owner time at which its hold and timed admission gates clear, when known.
    pub return_eligible_at: Option<Instant>,
    /// Why starts on the anchor are currently held back, if they are.
    pub blocked: Option<super::ControllerBlock>,
}

/// One committed anchor change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Change {
    pub(super) group: String,
    pub(super) quota: String,
    pub(super) from: Option<CandidateId>,
    pub(super) to: Option<CandidateId>,
    pub(super) cause: AffinityCause,
    pub(super) blocker: Option<super::ControllerBlock>,
}

/// The members a quota with affinity currently holds.
pub(super) struct QuotaMembers<'a> {
    pub(super) group: &'a str,
    pub(super) quota: &'a str,
    /// Candidate ids of the quota in target order.
    pub(super) candidates: Vec<&'a CandidateId>,
    /// Members matched to the quota.
    pub(super) members: Vec<&'a MemberSnapshot>,
}

/// Why a start moves a quota off its anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Move {
    /// The anchor is unavailable, for this reason.
    Failover(RetryAdmission),
    /// A better-ranked candidate takes over.
    Return,
}

#[derive(Debug, Default)]
struct AnchorState {
    anchor: Option<CandidateId>,
    seen: BTreeSet<MemberId>,
    replacing: BTreeSet<MemberId>,
    failover: Option<(CandidateId, RetryAdmission)>,
    returning: Option<CandidateId>,
}

/// The anchors of one binding.
#[derive(Debug, Default)]
pub(super) struct Anchors {
    quotas: BTreeMap<(String, String), AnchorState>,
    pub(super) switches: AffinitySwitches,
    /// Re-derivations after completed replacement intents, changed or not.
    pub(super) rederivations: u64,
}

fn confirmed(member: &MemberSnapshot) -> bool {
    member.complete && member.held.is_empty()
}

/// The candidate with the most matched, non-held, fully stable members; ties
/// go to the earliest confirmed member, then to registration order.
pub(super) fn derive(
    members: &[&MemberSnapshot],
    registration: impl Fn(&CandidateId) -> usize + Copy,
) -> Option<CandidateId> {
    let mut counts: BTreeMap<&CandidateId, (usize, MemberId)> = BTreeMap::new();
    for member in members {
        if !confirmed(member) || !member.stable.contains(member.expected) {
            continue;
        }
        let Some(id) = member.candidate.as_ref() else {
            continue;
        };
        let entry = counts.entry(id).or_insert((0, member.id));
        entry.0 += 1;
        entry.1 = entry.1.min(member.id);
    }
    counts
        .into_iter()
        .min_by_key(|(id, (count, first))| (std::cmp::Reverse(*count), *first, registration(id)))
        .map(|(id, _)| id.clone())
}

impl Anchors {
    /// The anchor of a quota, if it has one.
    pub(super) fn anchor(&self, group: &str, quota: &str) -> Option<&CandidateId> {
        self.quotas
            .get(&(group.to_owned(), quota.to_owned()))?
            .anchor
            .as_ref()
    }

    /// Every current anchor.
    pub(super) fn anchored(&self) -> impl Iterator<Item = &CandidateId> {
        self.quotas
            .values()
            .filter_map(|state| state.anchor.as_ref())
    }

    /// Records a start that was made and moves the quota off its anchor once
    /// its member is confirmed.
    pub(super) fn started(&mut self, (group, quota): (&str, &str), to: CandidateId, why: Move) {
        if let Some(state) = self.quotas.get_mut(&(group.to_owned(), quota.to_owned())) {
            match why {
                Move::Failover(blocker) => state.failover = Some((to, blocker)),
                Move::Return => state.returning = Some(to),
            }
        }
    }

    /// Whether a start that moves the quota off its anchor was made and is
    /// not confirmed.
    #[cfg(all(test, feature = "tokio"))]
    pub(super) fn moving(&self, group: &str, quota: &str) -> bool {
        self.quotas
            .get(&(group.to_owned(), quota.to_owned()))
            .is_some_and(|state| state.failover.is_some() || state.returning.is_some())
    }

    /// Applies the commit points to the observed member table.
    ///
    /// `replacing` names members the host wants to replace. Only their
    /// quotas adopt new anchors. `unavailable` reports the anchor's
    /// unavailability blocker, `registration` the candidate's order.
    pub(super) fn observe(
        &mut self,
        quotas: &[QuotaMembers<'_>],
        replacing: &BTreeSet<MemberId>,
        unavailable: impl Fn(&str, &str, &CandidateId) -> Option<RetryAdmission>,
        registration: impl Fn(&CandidateId) -> usize + Copy,
    ) -> Vec<Change> {
        let live: BTreeSet<_> = quotas
            .iter()
            .map(|q| (q.group.to_owned(), q.quota.to_owned()))
            .collect();
        self.quotas.retain(|key, _| live.contains(key));
        let mut changes = Vec::new();
        for quota in quotas {
            let key = (quota.group.to_owned(), quota.quota.to_owned());
            let fresh = !self.quotas.contains_key(&key);
            let state = self.quotas.entry(key).or_default();
            let mut change = |state: &mut AnchorState,
                              switches: &mut AffinitySwitches,
                              to: Option<CandidateId>,
                              cause: AffinityCause,
                              blocker: Option<RetryAdmission>| {
                let from = std::mem::replace(&mut state.anchor, to.clone());
                state.failover = None;
                state.returning = None;
                if from == to {
                    return;
                }
                switches.count(cause);
                changes.push(Change {
                    group: quota.group.to_owned(),
                    quota: quota.quota.to_owned(),
                    from,
                    to,
                    cause,
                    blocker: blocker.and_then(failover_blocker),
                });
            };
            if fresh && let Some(derived) = derive(&quota.members, registration) {
                state
                    .seen
                    .extend(quota.members.iter().filter(|m| confirmed(m)).map(|m| m.id));
                change(
                    state,
                    &mut self.switches,
                    Some(derived),
                    AffinityCause::Adopted,
                    None,
                );
            }
            state.replacing.retain(|id| replacing.contains(id));
            state.replacing.extend(
                quota
                    .members
                    .iter()
                    .filter(|m| !m.draining && replacing.contains(&m.id))
                    .map(|m| m.id),
            );
            let directed = !state.replacing.is_empty();
            if let Some(anchor) = &state.anchor
                && !directed
                && !quota.candidates.contains(&anchor)
            {
                change(
                    state,
                    &mut self.switches,
                    None,
                    AffinityCause::Removed,
                    None,
                );
            }
            let mut arrived: Vec<_> = quota
                .members
                .iter()
                .filter(|m| confirmed(m) && !state.seen.contains(&m.id))
                .collect();
            arrived.sort_unstable_by_key(|m| m.id);
            for member in arrived {
                state.seen.insert(member.id);
                if directed {
                    continue;
                }
                let Some(candidate) = member.candidate.clone() else {
                    continue;
                };
                let Some(anchor) = state.anchor.clone() else {
                    change(
                        state,
                        &mut self.switches,
                        Some(candidate),
                        AffinityCause::Initial,
                        None,
                    );
                    continue;
                };
                if candidate == anchor {
                    // The first confirmation wins; a later failover is mixed.
                    state.failover = None;
                    continue;
                }
                let pending = state
                    .failover
                    .as_ref()
                    .filter(|(to, _)| *to == candidate)
                    .map(|&(_, blocker)| blocker);
                if let Some(blocker) =
                    pending.or_else(|| unavailable(quota.group, quota.quota, &anchor))
                {
                    change(
                        state,
                        &mut self.switches,
                        Some(candidate),
                        AffinityCause::Failover,
                        Some(blocker),
                    );
                } else if state.returning.as_ref() == Some(&candidate) {
                    change(
                        state,
                        &mut self.switches,
                        Some(candidate),
                        AffinityCause::Return,
                        None,
                    );
                }
            }
            let present: BTreeSet<_> = quota.members.iter().map(|m| m.id).collect();
            state.seen.retain(|id| present.contains(id));
            if directed
                && !quota
                    .members
                    .iter()
                    .any(|m| !m.draining && state.replacing.contains(&m.id))
                && let Some(derived) = derive(&quota.members, registration)
            {
                state.replacing.clear();
                self.rederivations += 1;
                change(
                    state,
                    &mut self.switches,
                    Some(derived),
                    AffinityCause::Adopted,
                    None,
                );
            }
        }
        changes
    }
}

/// The later of a candidate's most recent committed fault and its ordinary
/// retry time, plus the hold. `None` when the candidate has no fault record.
pub(super) fn return_eligible_at(since: Option<Instant>, hold: Duration) -> Option<Instant> {
    since.and_then(|since| since.checked_add(hold))
}

#[cfg(all(test, feature="tokio", zmux_dev_checkout))]
#[rustfmt::skip]
#[path = "affinity_vectors.rs"]
mod vectors;
