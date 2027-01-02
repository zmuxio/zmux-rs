//! Measurements that a target or an eligibility update relies on.

use std::fmt;

use super::{MemberId, SessionTarget};
use crate::QualityReference;
use crate::driver::handle::{Driver, State};

/// A [`QualityReference`] of a target or an eligibility update is missing or no
/// longer supports it. The others may be valid: drop or renew this one and try
/// again.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StaleReference {
    /// The reference, equal to the one given. `None` if there was none, as
    /// without a current measurement.
    pub reference: Option<QualityReference>,
    /// Where it was given, such as `replace[0].observations[2]`.
    pub field: String,
}

impl StaleReference {
    pub(super) fn new(reference: Option<&QualityReference>, field: String) -> Self {
        Self {
            reference: reference.cloned(),
            field,
        }
    }
}

impl fmt::Display for StaleReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "stale quality reference: {}", self.field)
    }
}

impl std::error::Error for StaleReference {}

impl SessionTarget {
    /// The first observation that `stands` denies.
    pub(super) fn stale_observation(
        &self,
        stands: impl Fn(&QualityReference) -> bool,
    ) -> Option<Box<StaleReference>> {
        self.replace.iter().enumerate().find_map(|(n, intent)| {
            let inputs = intent.observations.iter().enumerate();
            inputs
                .filter(|(_, input)| !stands(input))
                .map(|(i, input)| {
                    let field = format!("replace[{n}].observations[{i}]");
                    Box::new(StaleReference::new(Some(input), field))
                })
                .next()
        })
    }

    /// Checks every observation of a target that the binding `control` is to
    /// take.
    pub(super) fn check_observations<D: Driver>(
        &self,
        state: &State<D>,
        control: u64,
    ) -> Result<(), Box<StaleReference>> {
        let now = state.now();
        self.stale_observation(|input| state.reference_stands(control, input, now))
            .map_or(Ok(()), Err)
    }

    /// Checks the observations of the members that are about to be drained.
    pub(super) fn check_retirement<D: Driver>(
        &self,
        state: &State<D>,
        control: u64,
        drain: &[MemberId],
    ) -> Result<(), Box<StaleReference>> {
        let now = state.now();
        self.stale_observation(|input| {
            !drain.contains(&input.binding().member) || state.reference_stands(control, input, now)
        })
        .map_or(Ok(()), Err)
    }
}
