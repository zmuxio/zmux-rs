//! The quota primary ratio: of the members matched to a quota with a
//! primary percent, which carry traffic as primaries and which stay standby.
//! The evaluation is a pure function of the ranked candidates, their scores,
//! the degraded set, the members and the roles last applied.

use std::collections::BTreeMap;

use super::super::cache::CarrierRank;
use super::super::capacity_change::MemberSpec;
use crate::{Change, Directions, MemberId};

/// The primary and standby members of a quota with a primary percent, as
/// last applied, each in [`MemberId`] order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct QuotaRoles {
    /// Group identity.
    pub group: String,
    /// Quota identity.
    pub quota: String,
    /// The quota's primary percent.
    pub primary_percent: u8,
    /// Members that carry traffic.
    pub primary: Vec<MemberId>,
    /// Members whose every direction is standby.
    pub standby: Vec<MemberId>,
}

/// The roles last applied to one quota's members: `true` is primary.
pub(super) type Applied = BTreeMap<MemberId, bool>;

/// What the evaluation reads of one candidate.
#[derive(Debug)]
pub(super) struct RoleCandidate<K> {
    /// The candidate's place in the controller order.
    pub(super) order: K,
    /// Registered standby status and tier.
    pub(super) standby: bool,
    pub(super) tier: u64,
    /// The carrier score: its pending retry holds back a swap under every
    /// choice; it ranks and gates only under score ranking.
    pub(super) score: CarrierRank,
    /// A quota direction of the candidate is degraded in the session.
    pub(super) degraded: bool,
}

/// One member matched to the quota: complete and not draining.
#[derive(Debug)]
pub(super) struct RoleInput<'a, K> {
    pub(super) id: MemberId,
    /// `None` when the candidate is not in the quota's order: it is
    /// unranked and ranks after every ranked one.
    pub(super) candidate: Option<&'a RoleCandidate<K>>,
    /// Every expected direction is stable.
    pub(super) settled: bool,
    pub(super) held: bool,
}

/// The evaluation's controller inputs.
#[derive(Debug, Clone, Copy)]
pub(super) struct RoleRanking {
    pub(super) percent: u8,
    pub(super) ratio: f64,
    pub(super) d160: bool,
}

/// The number of primaries among `n` members: at least one while any exists.
fn primary_count(n: usize, percent: u8) -> usize {
    if n == 0 {
        0
    } else {
        (n * usize::from(percent) / 100).max(1)
    }
}

/// Whether standby `x`, ranked strictly before primary `y`, takes `y`'s
/// place once it is settled. `x` must be not degraded and without a pending
/// retry, under every choice. An unranked `y`, a better standby status or
/// tier, or registration order under static choice, is a standing
/// preference; under score ranking at the same status and tier `x` must
/// pass the upgrade gate against `y`.
fn promotes<K>(rk: RoleRanking, x: &RoleInput<'_, K>, y: &RoleInput<'_, K>) -> bool {
    let Some(xc) = x.candidate else {
        return false;
    };
    if xc.degraded || xc.score.retry_at.is_some() {
        return false;
    }
    let Some(yc) = y.candidate else {
        return true;
    };
    if !rk.d160 || (xc.standby, xc.tier) != (yc.standby, yc.tier) {
        return true;
    }
    super::upgrade_score_passes(&xc.score, yc.score.reliability * rk.ratio)
}

/// Whether `next` flips a role against `previous`: a member present in it
/// with another role, or, with a nonzero percent, a newly present member
/// that is primary (it joined standby).
pub(super) fn flipped(percent: u8, previous: &Applied, next: &Applied) -> bool {
    next.iter().any(|(id, &primary)| match previous.get(id) {
        Some(&was) => was != primary,
        None => primary && percent != 0,
    })
}

/// A member's rank by its candidate's place in the controller order; a
/// candidate missing from the order ranks last.
fn rank<'a, K>(m: &RoleInput<'a, K>) -> (bool, Option<&'a K>) {
    let order = m.candidate.map(|c| &c.order);
    (order.is_none(), order)
}

/// Evaluates the roles of one quota's members, starting from `previous`.
/// Zero percent keeps every member primary. A held member keeps its role
/// (standby when it never had one) and is not counted. Returns also the
/// standby members that only have to settle to become primary.
pub(super) fn evaluate<K: Ord>(
    rk: RoleRanking,
    inputs: &[RoleInput<'_, K>],
    previous: &Applied,
) -> (Applied, Vec<MemberId>) {
    let mut out = Applied::new();
    let mut unsettled = Vec::new();
    let mut members = Vec::with_capacity(inputs.len());
    for m in inputs {
        if rk.percent == 0 {
            out.insert(m.id, true);
        } else if m.held {
            out.insert(m.id, previous.get(&m.id).copied().unwrap_or(false));
        } else {
            members.push(m);
        }
    }
    if members.is_empty() {
        return (out, unsettled);
    }
    // Rank: candidate order (missing last), then MemberID.
    members.sort_by(|a, b| rank(a).cmp(&rank(b)).then(a.id.cmp(&b.id)));
    let k = primary_count(members.len(), rk.percent);
    let mut primary: Vec<bool> = members
        .iter()
        .map(|m| previous.get(&m.id).copied().unwrap_or(false))
        .collect();
    let mut count = primary.iter().filter(|&&p| p).count();
    for p in primary.iter_mut().rev() {
        if count <= k {
            break;
        }
        if *p {
            *p = false;
            count -= 1;
        }
    }
    for p in &mut primary {
        if count >= k {
            break;
        }
        if !*p {
            *p = true;
            count += 1;
        }
    }
    // Each swap moves a primary to a strictly better rank, so this ends.
    while let Some(worst) = primary.iter().rposition(|&p| p) {
        let challenger = (0..members.len()).find(|&i| {
            let x = members[i];
            if primary[i] || rank(x) >= rank(members[worst]) || !promotes(rk, x, members[worst]) {
                return false;
            }
            if !x.settled && !unsettled.contains(&x.id) {
                unsettled.push(x.id);
            }
            x.settled
        });
        let Some(i) = challenger else {
            break;
        };
        primary[i] = true;
        primary[worst] = false;
    }
    out.extend(members.iter().map(|m| m.id).zip(primary));
    (out, unsettled)
}

/// Starts a new member's outbound directions standby: it joins as standby
/// and becomes primary when an evaluation admits it. Its receive direction
/// gets the receive request (`PIPE_STATUS`) once it is matched, through the
/// same preference path as every role change.
pub(super) fn join_standby(spec: &mut MemberSpec) {
    for attachment in &mut spec.attachments {
        if attachment.directions.contains(Directions::SEND) {
            attachment.options.send_standby = Change::Set(true);
        }
    }
}

// Dev-only and absent from published trees: `include!` keeps rustfmt from
// resolving the file there.
#[cfg(all(test, zmux_dev_checkout))]
mod vectors {
    include!("roles_vectors.rs");
}

#[cfg(all(test, feature = "tokio"))]
#[path = "roles_managed.rs"]
mod managed;
