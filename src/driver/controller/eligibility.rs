//! The host's direction degradation: per registered candidate and local
//! direction, degraded, healthy or unknown, bound to current quality
//! evidence from an attachment of that candidate.

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::time::Instant;

use super::{ControllerError, StaleReference};
use crate::{CandidateId, Directions, PipeHalf, QualityReference};

/// A host's assessment of one candidate in one local direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateEligibility {
    /// No assessment: clears evidence-based degradation and keeps an
    /// accepted end time.
    Unknown,
    /// The direction is healthy: clears its degradation and end time.
    Healthy,
    /// The direction is degraded until `until`, or, without one, for as
    /// long as its evidence is valid. An accepted end time outlives the
    /// attachment and its evidence.
    Degraded {
        /// Absolute end of the degradation.
        until: Option<Instant>,
    },
}

/// One candidate direction's assessment and the evidence it rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateQualification {
    /// A registered candidate.
    pub candidate: CandidateId,
    /// [`Directions::SEND`] or [`Directions::RECEIVE`], the direction of
    /// `reference`.
    pub direction: Directions,
    /// The assessment.
    pub state: CandidateEligibility,
    /// A measurement of a pipe of `candidate` in `direction`
    /// ([`Reading::reference`](crate::Reading::reference)); required unless
    /// `state` is [`CandidateEligibility::Unknown`].
    pub reference: Option<QualityReference>,
}

/// Every qualification of a controller binding, replacing the earlier
/// ones (`SessionControl::update_eligibility`). Within one
/// `generation` the `sequence` strictly increases; a new generation
/// clears every earlier fact, end times included, and may restart the
/// sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibilityUpdate {
    /// Host-assigned network generation.
    pub generation: NonZeroU64,
    /// Order of updates within the generation.
    pub sequence: NonZeroU64,
    /// The assessments; an omitted candidate direction is unknown.
    pub qualifications: Vec<CandidateQualification>,
}

/// What an accepted end time is bound to: the session policy revision and
/// the Join authorization generation it was accepted under.
type Scope = (u64, u64);

#[derive(Debug, Clone, Default)]
struct Fact {
    reference: Option<QualityReference>,
    until: Option<(Instant, Scope)>,
}

/// A binding's accepted facts and their resolution for one planning pass.
#[derive(Debug, Default)]
pub(super) struct Eligibility {
    stamp: Option<(NonZeroU64, NonZeroU64)>,
    facts: BTreeMap<(CandidateId, bool), Fact>,
    /// Active degradation ends, by candidate and send side, as of the last
    /// [`Eligibility::resolve`].
    active: BTreeMap<(CandidateId, bool), Instant>,
}

/// The session state an update and a resolution are checked against.
pub(super) struct Evidence<'a> {
    pub(super) now: Instant,
    pub(super) scope: Scope,
    /// Whether `reference` is current evidence of `candidate`.
    pub(super) current: &'a dyn Fn(&CandidateId, &QualityReference) -> bool,
}

const fn side(direction: Directions) -> Option<bool> {
    if direction.contains(Directions::SEND) && !direction.contains(Directions::RECEIVE) {
        Some(true)
    } else if direction.contains(Directions::RECEIVE) && !direction.contains(Directions::SEND) {
        Some(false)
    } else {
        None
    }
}

impl Eligibility {
    /// Validates and applies `update` atomically: a rejected update leaves
    /// the earlier facts and sequence unchanged.
    pub(super) fn apply(
        &mut self,
        update: EligibilityUpdate,
        registered: impl Fn(&CandidateId) -> Option<Directions>,
        evidence: &Evidence<'_>,
    ) -> Result<(), ControllerError> {
        let stamp = (update.generation, update.sequence);
        if self.stamp.is_some_and(|(generation, sequence)| {
            update.generation < generation
                || update.generation == generation && update.sequence <= sequence
        }) {
            return Err(ControllerError::EligibilityOrder);
        }
        let same_generation = self
            .stamp
            .is_some_and(|(generation, _)| generation == update.generation);
        let mut facts: BTreeMap<_, _> = if same_generation {
            self.facts
                .iter()
                .filter_map(|(key, fact)| {
                    let until = fact
                        .until
                        .filter(|&(at, scope)| evidence.now < at && scope == evidence.scope)?;
                    Some((
                        key.clone(),
                        Fact {
                            reference: None,
                            until: Some(until),
                        },
                    ))
                })
                .collect()
        } else {
            BTreeMap::new()
        };
        let mut seen = std::collections::BTreeSet::new();
        for (i, q) in update.qualifications.into_iter().enumerate() {
            let send = side(q.direction)
                .filter(|_| registered(&q.candidate).is_some_and(|d| d.contains(q.direction)))
                .ok_or(ControllerError::Invalid("eligibility candidate direction"))?;
            let key = (q.candidate, send);
            if !seen.insert(key.clone()) {
                return Err(ControllerError::Invalid("duplicate eligibility entry"));
            }
            let half = if send {
                PipeHalf::Outbound
            } else {
                PipeHalf::Inbound
            };
            let stands = q.reference.as_ref().map_or(
                q.state == CandidateEligibility::Unknown,
                |reference| {
                    reference.binding().direction == half && (evidence.current)(&key.0, reference)
                },
            );
            if !stands {
                return Err(ControllerError::StaleReference(Box::new(
                    StaleReference::new(
                        q.reference.as_ref(),
                        format!("qualifications[{i}].reference"),
                    ),
                )));
            }
            match q.state {
                CandidateEligibility::Unknown => {}
                CandidateEligibility::Degraded { until: None } => {
                    let until = facts.get(&key).and_then(|f| f.until);
                    facts.insert(
                        key,
                        Fact {
                            reference: q.reference,
                            until,
                        },
                    );
                }
                CandidateEligibility::Degraded { until: Some(at) } if at > evidence.now => {
                    facts.insert(
                        key,
                        Fact {
                            reference: None,
                            until: Some((at, evidence.scope)),
                        },
                    );
                }
                // Healthy, or an end time already reached.
                CandidateEligibility::Healthy | CandidateEligibility::Degraded { .. } => {
                    facts.remove(&key);
                }
            }
        }
        self.stamp = Some(stamp);
        self.facts = facts;
        self.resolve(evidence);
        Ok(())
    }

    /// Resolves which directions are degraded now, and until when.
    pub(super) fn resolve(&mut self, evidence: &Evidence<'_>) {
        self.active.clear();
        for (key, fact) in &self.facts {
            let until = fact
                .until
                .filter(|&(at, scope)| evidence.now < at && scope == evidence.scope)
                .map(|(at, _)| at);
            let evidenced = fact
                .reference
                .as_ref()
                .filter(|reference| (evidence.current)(&key.0, reference))
                .map(QualityReference::valid_until)
                .filter(|&at| evidence.now < at);
            if let Some(end) = until.max(evidenced) {
                self.active.insert(key.clone(), end);
            }
        }
    }

    /// Marks `candidate` degraded in `directions` until `end`, as a
    /// resolution would.
    #[cfg(test)]
    pub(super) fn degrade(
        &mut self,
        candidate: &CandidateId,
        directions: Directions,
        end: Instant,
    ) {
        for (direction, send) in [(Directions::SEND, true), (Directions::RECEIVE, false)] {
            if directions.contains(direction) {
                self.active.insert((candidate.clone(), send), end);
            }
        }
    }

    /// Accepts an end time for `candidate` in `directions` under `scope`,
    /// as an accepted update would, without its evidence check.
    #[cfg(all(test, feature = "tokio"))]
    pub(super) fn accept_end(
        &mut self,
        candidate: &CandidateId,
        directions: Directions,
        (end, scope): (Instant, Scope),
    ) {
        for (direction, send) in [(Directions::SEND, true), (Directions::RECEIVE, false)] {
            if directions.contains(direction) {
                let until = Some((end, scope));
                self.facts.insert(
                    (candidate.clone(), send),
                    Fact {
                        reference: None,
                        until,
                    },
                );
                self.active.insert((candidate.clone(), send), end);
            }
        }
    }

    /// The first possible end of the degradation of `candidate` in any of
    /// `directions`, as of the last resolution; `None` when none of them
    /// is degraded.
    pub(super) fn degraded_until(
        &self,
        candidate: &CandidateId,
        directions: Directions,
    ) -> Option<Instant> {
        if self.active.is_empty() {
            return None;
        }
        [(Directions::SEND, true), (Directions::RECEIVE, false)]
            .into_iter()
            .filter(|&(direction, _)| directions.contains(direction))
            .filter_map(|(_, send)| self.active.get(&(candidate.clone(), send)).copied())
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(generation: u64, sequence: u64, entries: &[(&str, Directions)]) -> EligibilityUpdate {
        EligibilityUpdate {
            generation: NonZeroU64::new(generation).unwrap(),
            sequence: NonZeroU64::new(sequence).unwrap(),
            qualifications: entries
                .iter()
                .map(|&(candidate, direction)| CandidateQualification {
                    candidate: candidate.into(),
                    direction,
                    state: CandidateEligibility::Unknown,
                    reference: None,
                })
                .collect(),
        }
    }

    /// Updates are ordered by generation, then strictly by sequence; a
    /// rejected update changes nothing.
    #[test]
    fn updates_are_ordered_and_validated() {
        let current = |_: &CandidateId, _: &QualityReference| true;
        let evidence = Evidence {
            now: Instant::now(),
            scope: (0, 0),
            current: &current,
        };
        let registered = |c: &CandidateId| (c.0.as_ref() == "a").then_some(Directions::SEND);
        let mut e = Eligibility::default();
        let apply = |e: &mut Eligibility, u| e.apply(u, registered, &evidence);
        assert!(apply(&mut e, update(1, 2, &[])).is_ok());
        for late in [update(1, 2, &[]), update(1, 1, &[])] {
            assert!(matches!(
                apply(&mut e, late),
                Err(ControllerError::EligibilityOrder)
            ));
        }
        for invalid in [
            update(1, 3, &[("b", Directions::SEND)]),
            update(1, 3, &[("a", Directions::RECEIVE)]),
            update(1, 3, &[("a", Directions::SEND.union(Directions::RECEIVE))]),
            update(1, 3, &[("a", Directions::SEND), ("a", Directions::SEND)]),
        ] {
            assert!(matches!(
                apply(&mut e, invalid),
                Err(ControllerError::Invalid(_))
            ));
        }
        let mut degraded = update(1, 3, &[("a", Directions::SEND)]);
        degraded.qualifications[0].state = CandidateEligibility::Degraded { until: None };
        assert!(matches!(
            apply(&mut e, degraded),
            Err(ControllerError::StaleReference(stale))
                if stale.reference.is_none() && stale.field == "qualifications[0].reference"
        ));
        assert!(apply(&mut e, update(1, 3, &[("a", Directions::SEND)])).is_ok());
        assert!(apply(&mut e, update(2, 1, &[])).is_ok());
    }
}
