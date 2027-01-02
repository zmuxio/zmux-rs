//! Physical fee coverage: the bytes billed at a host's authoritative
//! boundary, reconciled from the cumulative counters of its providers.
//!
//! A [`PhysicalLedger`] keeps one nominated observer per billed leg and
//! direction. The host feeds it dated cumulative counters
//! ([`PhysicalLedger::observe`]); the ledger never queries a provider and
//! sits on no protocol or carrier I/O path. Each admitted pair of the same
//! generation contributes its nonnegative difference once; repeated
//! observations add nothing, several pipes or lanes on one leg are one
//! observer, and distinct legs add up. [`PhysicalLedger::snapshot`]
//! publishes the known bytes together with their coverage: `Exact` only
//! when every selected leg is covered up to a final cut without gaps.
//! Application payload, record and channel accounting and carrier samples
//! never fill a physical gap.

use std::collections::HashMap;
use std::fmt;
use std::num::NonZeroU64;
use std::time::Instant;

/// The local direction at a billed observation point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PhysicalDirection {
    /// Traffic this endpoint sends.
    Send,
    /// Traffic this endpoint receives.
    Receive,
}

/// Identifies disjoint billed traffic. Pipes and lanes reusing the same leg
/// use the same identity.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PhysicalLegId {
    /// The billed line.
    pub line: String,
    /// The physical leg of the line.
    pub leg: String,
    /// The local direction on the leg.
    pub direction: PhysicalDirection,
}

/// The nominated observer of a leg, bound to its actual boundary and
/// traffic scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysicalObserver {
    /// The observer's name; observations name it.
    pub name: String,
    /// The billed boundary the counters are taken at.
    pub boundary: String,
    /// The traffic the counters cover, e.g. a whole line direction.
    pub scope: String,
    /// The traffic classes covered; empty for all traffic in the scope.
    pub classes: Vec<String>,
}

/// A billed leg and its observer, `None` for a leg without physical
/// coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysicalLegConfig {
    /// The leg.
    pub id: PhysicalLegId,
    /// Its authoritative observer.
    pub observer: Option<PhysicalObserver>,
}

/// A dated cumulative counter at the configured boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysicalCounter {
    /// When the provider took the counter.
    pub at: Instant,
    /// The counter generation. A provider reset starts a higher one.
    pub generation: NonZeroU64,
    /// Cumulative billed bytes of the generation.
    pub bytes: u64,
    /// The provider attests that the generation began at zero; otherwise
    /// its first counter is a baseline.
    pub from_zero: bool,
    /// The provider's final cut of the generation.
    pub final_cut: bool,
    /// Billed traffic classes or intervals the provider did not observe.
    pub missing_traffic: Vec<String>,
}

/// How completely the known bytes cover the selected scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PhysicalPrecision {
    /// No usable physical input.
    Unavailable,
    /// The known bytes, with missing classes, intervals, legs or tail.
    LowerBound,
    /// The entire scope and interval, up to a final cut.
    Exact,
}

/// Why part of a leg's billed traffic is not covered.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PhysicalGapReason {
    /// The generation ended without a final cut.
    Tail,
    /// A generation began from an unmeasured baseline after another.
    Head,
    /// The counter went backwards without a new generation.
    CounterRegression,
    /// Observers were exchanged without a common cut of the same scope.
    ObserverCut,
    /// The known bytes saturated.
    Overflow,
    /// A traffic class or interval the provider reported missing.
    MissingTraffic(String),
}

/// A gap of a leg's coverage.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PhysicalGap {
    /// The leg.
    pub leg: PhysicalLegId,
    /// The counter generation of the gap, `None` before the first.
    pub generation: Option<NonZeroU64>,
    /// The observer then nominated.
    pub observer: Option<String>,
    /// Why the traffic is not covered.
    pub reason: PhysicalGapReason,
}

/// Known billed traffic and its coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysicalCoverage {
    /// How completely `known_bytes` covers the selection.
    pub precision: PhysicalPrecision,
    /// The common scope of the counted legs, `mixed` when they differ.
    pub scope: Option<String>,
    /// The common boundary of the counted legs, `mixed` when they differ.
    pub boundary: Option<String>,
    /// Billed bytes known from the counted legs (saturating).
    pub known_bytes: u64,
    /// Legs with at least one admitted counter.
    pub legs_counted: usize,
    /// Selected legs without any counter.
    pub missing_legs: Vec<PhysicalLegId>,
    /// The gaps of the counted legs.
    pub gaps: Vec<PhysicalGap>,
    /// Every selected leg reached a final cut or was finished.
    pub final_cut: bool,
}

/// A rejected configuration or observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PhysicalError {
    /// The legs or the observer are not valid.
    Configuration,
    /// The observation is not from the leg's nominated observer.
    Observer,
    /// The observation is out of order, after the leg finished, or changes
    /// a final cut.
    Observation,
    /// The counter went backwards without a new generation; the leg keeps
    /// its committed bytes and reports the gap.
    Regression,
}

impl fmt::Display for PhysicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Configuration => "invalid physical accounting configuration",
            Self::Observer => "non-authoritative physical observer",
            Self::Observation => "invalid or stale physical observation",
            Self::Regression => "physical counter regression",
        })
    }
}

impl std::error::Error for PhysicalError {}

/// Reconciles host-supplied cumulative counters per billed leg.
#[derive(Debug)]
pub struct PhysicalLedger {
    legs: HashMap<PhysicalLegId, Leg>,
    order: Vec<PhysicalLegId>,
}

#[derive(Debug)]
struct Leg {
    observer: Option<PhysicalObserver>,
    at: Option<Instant>,
    generation: Option<NonZeroU64>,
    latest: u64,
    known: u64,
    gaps: Vec<PhysicalGap>,
    cut: bool,
    ended: bool,
}

impl Leg {
    fn gap(&mut self, id: &PhysicalLegId, reason: PhysicalGapReason) {
        let gap = PhysicalGap {
            leg: id.clone(),
            generation: self.generation,
            observer: self.observer.as_ref().map(|o| o.name.clone()),
            reason,
        };
        if !self.gaps.contains(&gap) {
            self.gaps.push(gap);
        }
    }

    fn missing(&mut self, id: &PhysicalLegId, traffic: &[String]) {
        for missing in traffic {
            self.gap(id, PhysicalGapReason::MissingTraffic(missing.clone()));
        }
    }
}

fn normalized(observer: &PhysicalObserver) -> Result<PhysicalObserver, PhysicalError> {
    if observer.name.is_empty() || observer.boundary.is_empty() || observer.scope.is_empty() {
        return Err(PhysicalError::Configuration);
    }
    let mut observer = observer.clone();
    observer.classes.sort_unstable();
    observer.classes.dedup();
    Ok(observer)
}

impl PhysicalLedger {
    /// Defines the billed legs, each with at most one authoritative
    /// observer.
    ///
    /// # Errors
    ///
    /// [`PhysicalError::Configuration`] for no legs, a repeated leg, an
    /// empty line or leg name, or an observer without a name, boundary or
    /// scope.
    pub fn new(legs: &[PhysicalLegConfig]) -> Result<Self, PhysicalError> {
        if legs.is_empty() {
            return Err(PhysicalError::Configuration);
        }
        let mut ledger = Self {
            legs: HashMap::with_capacity(legs.len()),
            order: Vec::with_capacity(legs.len()),
        };
        for config in legs {
            if config.id.line.is_empty()
                || config.id.leg.is_empty()
                || ledger.legs.contains_key(&config.id)
            {
                return Err(PhysicalError::Configuration);
            }
            let observer = config.observer.as_ref().map(normalized).transpose()?;
            ledger.legs.insert(
                config.id.clone(),
                Leg {
                    observer,
                    at: None,
                    generation: None,
                    latest: 0,
                    known: 0,
                    gaps: Vec::new(),
                    cut: false,
                    ended: false,
                },
            );
            ledger.order.push(config.id.clone());
        }
        Ok(ledger)
    }

    /// Commits a cumulative counter from the leg's nominated observer.
    ///
    /// # Errors
    ///
    /// [`PhysicalError::Observer`] for an unknown leg or another observer,
    /// [`PhysicalError::Observation`] for an older generation or time, a
    /// finished leg, or a change after a final cut, and
    /// [`PhysicalError::Regression`] when the counter of the same
    /// generation went backwards (recorded as a gap).
    pub fn observe(
        &mut self,
        id: &PhysicalLegId,
        observer: &str,
        counter: &PhysicalCounter,
    ) -> Result<(), PhysicalError> {
        let leg = self
            .legs
            .get_mut(id)
            .filter(|leg| leg.observer.as_ref().is_some_and(|o| o.name == observer))
            .ok_or(PhysicalError::Observer)?;
        if leg.ended
            || leg.generation > Some(counter.generation)
            || leg.at.is_some_and(|at| counter.at < at)
        {
            return Err(PhysicalError::Observation);
        }
        if leg.generation == Some(counter.generation) {
            if counter.bytes < leg.latest {
                leg.gap(id, PhysicalGapReason::CounterRegression);
                return Err(PhysicalError::Regression);
            }
            if leg.cut && counter.bytes != leg.latest {
                return Err(PhysicalError::Observation);
            }
        } else {
            let restarting = leg.generation.is_some();
            if restarting && !leg.cut {
                leg.gap(id, PhysicalGapReason::Tail);
            }
            leg.generation = Some(counter.generation);
            leg.latest = 0;
            leg.cut = false;
            if !counter.from_zero {
                leg.latest = counter.bytes;
                if restarting {
                    leg.gap(id, PhysicalGapReason::Head);
                }
            }
        }
        leg.missing(id, &counter.missing_traffic);
        let (known, overflow) = leg.known.overflowing_add(counter.bytes - leg.latest);
        if overflow {
            leg.known = u64::MAX;
            leg.gap(id, PhysicalGapReason::Overflow);
        } else {
            leg.known = known;
        }
        leg.latest = counter.bytes;
        leg.at = Some(counter.at);
        leg.cut |= counter.final_cut;
        Ok(())
    }

    /// Nominates another observer for the same leg; `baseline` is its first
    /// counter. Coverage stays exact only when the previous observer ended
    /// at a final cut at the same time with the same boundary, scope and
    /// classes; otherwise the exchange is an `ObserverCut` gap.
    ///
    /// # Errors
    ///
    /// [`PhysicalError::Configuration`] for an invalid observer,
    /// [`PhysicalError::Observation`] for an unknown or finished leg, the
    /// current observer, or a baseline older than the last counter.
    pub fn replace_observer(
        &mut self,
        id: &PhysicalLegId,
        next: &PhysicalObserver,
        baseline: &PhysicalCounter,
    ) -> Result<(), PhysicalError> {
        let next = normalized(next)?;
        let leg = self.legs.get_mut(id).ok_or(PhysicalError::Observation)?;
        if leg.ended
            || leg.observer.as_ref().is_some_and(|o| o.name == next.name)
            || leg.at.is_some_and(|at| baseline.at < at)
        {
            return Err(PhysicalError::Observation);
        }
        let continuous = leg.cut
            && leg.at == Some(baseline.at)
            && leg.observer.as_ref().is_some_and(|o| {
                o.boundary == next.boundary && o.scope == next.scope && o.classes == next.classes
            });
        if !continuous {
            leg.gap(id, PhysicalGapReason::ObserverCut);
        }
        leg.observer = Some(next);
        leg.at = Some(baseline.at);
        leg.generation = Some(baseline.generation);
        leg.latest = baseline.bytes;
        leg.cut = baseline.final_cut;
        leg.missing(id, &baseline.missing_traffic);
        Ok(())
    }

    /// Seals the leg. Without a final cut from the provider its known bytes
    /// stay available with a `Tail` gap.
    ///
    /// # Errors
    ///
    /// [`PhysicalError::Configuration`] for an unknown leg.
    pub fn finish(&mut self, id: &PhysicalLegId) -> Result<(), PhysicalError> {
        let leg = self.legs.get_mut(id).ok_or(PhysicalError::Configuration)?;
        if leg.generation.is_some() && !leg.cut {
            leg.gap(id, PhysicalGapReason::Tail);
        }
        leg.ended = true;
        Ok(())
    }

    /// The covered aggregate of one leg, or of all legs with `None`.
    #[must_use]
    pub fn snapshot(&self, only: Option<&PhysicalLegId>) -> PhysicalCoverage {
        let mut view = PhysicalCoverage {
            precision: PhysicalPrecision::Unavailable,
            scope: None,
            boundary: None,
            known_bytes: 0,
            legs_counted: 0,
            missing_legs: Vec::new(),
            gaps: Vec::new(),
            final_cut: true,
        };
        let mixed = |common: &mut Option<String>, value: &str| {
            if common.as_deref() != Some(value) {
                *common = Some("mixed".to_owned());
            }
        };
        for id in self
            .order
            .iter()
            .filter(|id| only.is_none_or(|only| only == *id))
        {
            let leg = &self.legs[id];
            view.final_cut &= leg.cut || leg.ended;
            let (Some(_), Some(observer)) = (leg.generation, leg.observer.as_ref()) else {
                view.missing_legs.push(id.clone());
                continue;
            };
            if view.legs_counted == 0 {
                view.scope = Some(observer.scope.clone());
                view.boundary = Some(observer.boundary.clone());
            } else {
                mixed(&mut view.scope, &observer.scope);
                mixed(&mut view.boundary, &observer.boundary);
            }
            view.legs_counted += 1;
            view.gaps.extend(leg.gaps.iter().cloned());
            let (known, overflow) = view.known_bytes.overflowing_add(leg.known);
            if overflow {
                view.known_bytes = u64::MAX;
                view.gaps.push(PhysicalGap {
                    leg: id.clone(),
                    generation: None,
                    observer: None,
                    reason: PhysicalGapReason::Overflow,
                });
            } else {
                view.known_bytes = known;
            }
        }
        if view.legs_counted != 0 {
            view.precision =
                if view.final_cut && view.gaps.is_empty() && view.missing_legs.is_empty() {
                    PhysicalPrecision::Exact
                } else {
                    PhysicalPrecision::LowerBound
                };
        }
        view
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn leg(name: &str) -> PhysicalLegId {
        PhysicalLegId {
            line: "line".into(),
            leg: name.into(),
            direction: PhysicalDirection::Send,
        }
    }

    fn observer(name: &str, classes: &[&str]) -> PhysicalObserver {
        PhysicalObserver {
            name: name.into(),
            boundary: "link".into(),
            scope: "line".into(),
            classes: classes.iter().map(|&c| c.to_owned()).collect(),
        }
    }

    fn counter(at: Instant, generation: u64, bytes: u64) -> PhysicalCounter {
        PhysicalCounter {
            at,
            generation: NonZeroU64::new(generation).unwrap(),
            bytes,
            from_zero: false,
            final_cut: false,
            missing_traffic: Vec::new(),
        }
    }

    #[test]
    fn configuration_is_validated() {
        assert_eq!(
            PhysicalLedger::new(&[]).unwrap_err(),
            PhysicalError::Configuration
        );
        let config = PhysicalLegConfig {
            id: leg("a"),
            observer: Some(observer("first", &[])),
        };
        assert!(PhysicalLedger::new(&[config.clone(), config.clone()]).is_err());
        let mut nameless = config;
        nameless.observer.as_mut().unwrap().boundary.clear();
        assert!(PhysicalLedger::new(&[nameless]).is_err());
    }

    #[test]
    fn observer_replacement_is_exact_only_at_a_shared_cut() {
        for exact in [true, false] {
            let id = leg("a");
            let mut ledger = PhysicalLedger::new(&[PhysicalLegConfig {
                id: id.clone(),
                observer: Some(observer("first", &["payload", "setup"])),
            }])
            .unwrap();
            let cut = Instant::now();
            let mut first = counter(cut, 9, 12);
            first.from_zero = true;
            first.final_cut = exact;
            ledger.observe(&id, "first", &first).unwrap();
            ledger
                .replace_observer(
                    &id,
                    &observer("second", &["setup", "payload", "setup"]),
                    &counter(cut, 1, 100),
                )
                .unwrap();
            let mut end = counter(cut + Duration::from_secs(1), 1, 130);
            end.final_cut = true;
            assert_eq!(
                ledger.observe(&id, "first", &end),
                Err(PhysicalError::Observer)
            );
            ledger.observe(&id, "second", &end).unwrap();
            let view = ledger.snapshot(Some(&id));
            assert_eq!(view.known_bytes, 42);
            assert!(view.final_cut);
            assert_eq!(view.boundary.as_deref(), Some("link"));
            assert_eq!(
                view.precision,
                if exact {
                    PhysicalPrecision::Exact
                } else {
                    PhysicalPrecision::LowerBound
                }
            );
        }
    }

    #[test]
    fn regression_and_resets_keep_committed_bytes() {
        let id = leg("a");
        let mut ledger = PhysicalLedger::new(&[PhysicalLegConfig {
            id: id.clone(),
            observer: Some(observer("o", &[])),
        }])
        .unwrap();
        let t = Instant::now();
        ledger.observe(&id, "o", &counter(t, 1, 100)).unwrap();
        ledger.observe(&id, "o", &counter(t, 1, 130)).unwrap();
        assert_eq!(
            ledger.observe(&id, "o", &counter(t, 1, 120)),
            Err(PhysicalError::Regression)
        );
        assert_eq!(
            ledger.observe(
                &id,
                "o",
                &counter(t.checked_sub(Duration::from_secs(1)).unwrap(), 1, 140)
            ),
            Err(PhysicalError::Observation)
        );
        // A baseline after another generation leaves its head unmeasured.
        ledger.observe(&id, "o", &counter(t, 2, 50)).unwrap();
        ledger.observe(&id, "o", &counter(t, 2, 55)).unwrap();
        ledger.finish(&id).unwrap();
        let view = ledger.snapshot(None);
        assert_eq!(view.known_bytes, 35);
        assert_eq!(view.precision, PhysicalPrecision::LowerBound);
        let reasons: Vec<_> = view
            .gaps
            .iter()
            .map(|gap| (gap.generation.map(NonZeroU64::get), gap.reason.clone()))
            .collect();
        assert_eq!(
            reasons,
            [
                (Some(1), PhysicalGapReason::CounterRegression),
                (Some(1), PhysicalGapReason::Tail),
                (Some(2), PhysicalGapReason::Head),
                (Some(2), PhysicalGapReason::Tail),
            ]
        );
        assert_eq!(
            ledger.observe(&id, "o", &counter(t, 2, 60)),
            Err(PhysicalError::Observation)
        );
    }

    #[test]
    fn a_final_cut_is_fixed_and_overflow_saturates() {
        let id = leg("a");
        let mut ledger = PhysicalLedger::new(&[PhysicalLegConfig {
            id: id.clone(),
            observer: Some(observer("o", &[])),
        }])
        .unwrap();
        let t = Instant::now();
        let mut start = counter(t, 1, u64::MAX - 1);
        start.from_zero = true;
        ledger.observe(&id, "o", &start).unwrap();
        let mut end = counter(t, 1, u64::MAX);
        end.final_cut = true;
        ledger.observe(&id, "o", &end).unwrap();
        ledger.observe(&id, "o", &end).unwrap();
        let mut reset = counter(t, 2, 5);
        reset.from_zero = true;
        ledger.observe(&id, "o", &reset).unwrap();
        let view = ledger.snapshot(None);
        assert_eq!(view.known_bytes, u64::MAX);
        assert!(
            view.gaps
                .iter()
                .any(|gap| gap.reason == PhysicalGapReason::Overflow)
        );
    }
}

#[cfg(all(feature = "tokio", not(loom)))]
mod pool;
#[cfg(all(feature = "tokio", not(loom)))]
pub use pool::{
    CarrierLease, CarrierPool, ConnectionDecision, ConnectionMember, ConnectionView,
    DecisionRejected, PoolConnection, PoolLimits,
};
