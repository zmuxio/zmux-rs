//! Quality events: an optional band around the last
//! reported smoothed RTT and delivery rate of each outbound pipe, and an
//! optional floor under the session's outbound capacity.
//!
//! Both are off until the application sets them, and cost nothing then: a
//! session without either holds no state for them (one empty pointer), and
//! the paths that update the estimates test that pointer and nothing else.
//! Once set, each estimate change is judged in O(1): the pipe's band
//! against its last report, and the floor's sum, which keeps each counted
//! pipe's contribution and is rebuilt only when the set of usable pipes
//! changes (when the scheduler's pipe views are rebuilt anyway). They never
//! influence scheduling.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::pipes::OutPipe;
use super::{CoreEvent, Inherit, PipeError, PipeId, SessionCore};
use crate::util::f64_of;

/// The band of [`SessionCore::set_quality_band`] (`QualityBand`):
/// `PipeQualityChanged` is reported for an outbound pipe
/// when its smoothed RTT leaves ±`rtt` around the last reported value, or
/// its delivery rate `R_p` leaves [last / `rate_ratio`, last × `rate_ratio`];
/// the band then recentres on the reported values. The first estimates
/// measured after the band is set are the first report, without an event.
///
/// A band is checked where it is set (the setters and the `PipeUpdate` or
/// `PipeOptions` that carry it), before anything changes: a zero `rtt` or
/// `min_interval`, a `rate_ratio` that is not finite and at least 1, and a
/// band with both halves off are [`InvalidConfig`](crate::InvalidConfig).
/// Clearing a band is `None` of the setter or `Change::Clear`, not an
/// empty band.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QualityBand {
    /// The half-width of the RTT band, a positive duration; `None`: the
    /// RTT half off (the default).
    pub rtt: Option<Duration>,
    /// The ratio of the rate band, finite and at least 1 (1 reports every
    /// change of the rate); `None`: the rate half off (the default).
    pub rate_ratio: Option<f64>,
    /// At most one event per pipe in this interval, the latest values
    /// winning, a positive duration (default
    /// [`QualityBand::DEFAULT_MIN_INTERVAL`], 1 s); `None`: no minimum.
    pub min_interval: Option<Duration>,
}

impl QualityBand {
    /// The default minimum interval between two events of a pipe.
    pub const DEFAULT_MIN_INTERVAL: Duration = Duration::from_secs(1);

    /// A band of ±`rtt` and [last / `rate_ratio`, last × `rate_ratio`]
    /// (`None`: that half off), with the default minimum interval.
    #[must_use]
    pub fn new(rtt: Option<Duration>, rate_ratio: Option<f64>) -> Self {
        Self {
            rtt,
            rate_ratio,
            min_interval: Some(Self::DEFAULT_MIN_INTERVAL),
        }
    }

    /// Whether the band is valid: a positive `rtt` and `min_interval` when
    /// set, a `rate_ratio` finite and at least 1 when set, and at least one
    /// half on.
    ///
    /// # Errors
    ///
    /// [`InvalidConfig`](crate::InvalidConfig) naming the field.
    pub fn validate(&self) -> Result<(), crate::InvalidConfig> {
        let e = |f, r| Err(crate::InvalidConfig::new(f, r));
        if self.rtt == Some(Duration::ZERO) {
            return e("QualityBand::rtt", "zero: turn the RTT half off with None");
        }
        // NaN is not finite.
        if self
            .rate_ratio
            .is_some_and(|r| !(r.is_finite() && r >= 1.0))
        {
            return e("QualityBand::rate_ratio", "not finite and at least 1");
        }
        if self.min_interval == Some(Duration::ZERO) {
            return e(
                "QualityBand::min_interval",
                "zero: set no minimum with None",
            );
        }
        if self.rtt.is_none() && self.rate_ratio.is_none() {
            return e("QualityBand", "both halves off: clear the band instead");
        }
        Ok(())
    }
}

impl Default for QualityBand {
    /// Both halves off, the default minimum interval: set at least one
    /// half before using it.
    fn default() -> Self {
        Self::new(None, None)
    }
}

/// The floor of [`SessionCore::set_capacity_floor`] (`CapacityFloor`):
/// `CapacityBelow` is reported once when the sum of the
/// delivery rates of the usable, non-standby outbound pipes falls below
/// `rate`, and `CapacityRestored` once when it rises to `rate` ×
/// `recovery_ratio` or more again. A pipe counts 0 until its rate has been
/// measured (the initial value is not a measurement). zmux only reports:
/// the application decides. A floor is checked by the setter, before
/// anything changes ([`CapacityFloor::validate`]).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CapacityFloor {
    /// The floor in bytes per second, at least 1.
    pub rate: u64,
    /// The ratio above the floor that restores it, finite and at least 1
    /// (1 is no hysteresis; [`CapacityFloor::new`] takes
    /// [`CapacityFloor::DEFAULT_RECOVERY_RATIO`], 1.25).
    pub recovery_ratio: f64,
}

impl CapacityFloor {
    /// The default ratio that restores the floor.
    pub const DEFAULT_RECOVERY_RATIO: f64 = 1.25;

    /// A floor of `rate` bytes per second with the default ratio.
    #[must_use]
    pub fn new(rate: u64) -> Self {
        Self {
            rate,
            recovery_ratio: Self::DEFAULT_RECOVERY_RATIO,
        }
    }

    /// Whether the floor is valid: `rate` at least 1 and `recovery_ratio`
    /// finite and at least 1 (an infinite one would never restore).
    ///
    /// # Errors
    ///
    /// [`InvalidConfig`](crate::InvalidConfig) naming the field.
    pub fn validate(&self) -> Result<(), crate::InvalidConfig> {
        if self.rate == 0 {
            return Err(crate::InvalidConfig::new(
                "CapacityFloor::rate",
                "zero: clear the floor with None",
            ));
        }
        let r = self.recovery_ratio;
        // NaN is not finite.
        if !(r.is_finite() && r >= 1.0) {
            return Err(crate::InvalidConfig::new(
                "CapacityFloor::recovery_ratio",
                "not finite and at least 1",
            ));
        }
        Ok(())
    }
}

/// The state of quality events, boxed in a session that set any.
#[derive(Debug, Default)]
pub(super) struct Quality {
    /// The band of the pipes that have none of their own.
    default: Option<QualityBand>,
    /// Per outbound pipe (retired pipes leave).
    pipes: HashMap<u64, PipeQuality>,
    floor: Option<Floor>,
    /// The earliest moment a held-back report is due.
    due: Option<Instant>,
    /// Reused for the held-back reports and the floor's members.
    scratch: Vec<(u64, u64)>,
}

#[derive(Debug, Default)]
struct PipeQuality {
    /// The pipe's own setting: the default (`Session`), its own band, or
    /// off (`Set(None)`).
    own: Inherit<Option<QualityBand>>,
    /// The last reported smoothed RTT, the band's centre.
    rtt: Option<Duration>,
    /// The last reported delivery rate.
    rate: Option<u64>,
    /// When the last event was reported.
    at: Option<Instant>,
    /// A report waits for the minimum interval.
    held: bool,
    /// The pipe's contribution to the floor's sum while it counts.
    counted: Option<u64>,
}

impl PipeQuality {
    /// The band changed: the next estimates are the first report.
    fn recentre(&mut self) {
        self.rtt = None;
        self.rate = None;
        self.held = false;
    }
}

#[derive(Debug)]
struct Floor {
    /// The floor asked for.
    asked: CapacityFloor,
    /// `CapacityBelow` was reported last.
    below: bool,
    /// The sum of the counted pipes' rates.
    pub(super) sum: u64,
    /// The pipe-view generation the counted pipes were taken at (a
    /// multipath session), or `None` before.
    pub(super) generation: Option<u64>,
}

impl Quality {
    fn band(&self, id: u64) -> Option<QualityBand> {
        match self.pipes.get(&id).map_or(Inherit::Session, |p| p.own) {
            Inherit::Session => self.default,
            Inherit::Set(own) => own,
        }
    }

    /// Whether nothing is set any more.
    fn unused(&self) -> bool {
        self.default.is_none()
            && self.floor.is_none()
            && self.pipes.values().all(|p| p.own == Inherit::Session)
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.pipes.capacity() * (size_of::<(u64, PipeQuality)>() + 1)
            + self.scratch.capacity() * size_of::<(u64, u64)>()
    }
}

/// `k` as a ratio of at least 1.
fn check_band(band: Option<&QualityBand>) -> Result<(), PipeError> {
    match band {
        Some(b) => b.validate().map_err(PipeError::InvalidOptions),
        None => Ok(()),
    }
}

impl SessionCore {
    /// Sets the quality band of the session's outbound pipes that have
    /// none of their own (`None`: none), pipe 0 of a session without
    /// multipath included: see [`QualityBand`] and
    /// [`CoreEvent::PipeQualityChanged`]. Off until set; inbound directions
    /// have no sender estimates (the peer reports its own), and the rate
    /// of a session without multipath needs pipe acknowledgement. A band
    /// that is not [valid](QualityBand::validate) changes nothing:
    /// [`PipeError::InvalidOptions`].
    pub fn set_quality_band(&mut self, band: Option<QualityBand>) -> Result<(), PipeError> {
        check_band(band.as_ref())?;
        let q = self.quality.get_or_insert_default();
        q.default = band;
        for p in q.pipes.values_mut().filter(|p| p.own == Inherit::Session) {
            p.recentre();
        }
        self.quality_settled();
        Ok(())
    }

    /// The quality band of the session's outbound pipes that have none of
    /// their own; `None`: none.
    pub fn quality_band(&self) -> Option<QualityBand> {
        self.quality.as_deref()?.default
    }

    /// The floor under the session's outbound capacity; `None`: none.
    pub fn capacity_floor(&self) -> Option<CapacityFloor> {
        self.quality.as_deref()?.floor.as_ref().map(|f| f.asked)
    }

    pub(super) fn apply_pipe_quality_band(
        &mut self,
        pipe: PipeId,
        band: Inherit<Option<QualityBand>>,
    ) {
        let p = self
            .quality
            .get_or_insert_default()
            .pipes
            .entry(pipe.0)
            .or_default();
        p.own = band;
        p.recentre();
        self.quality_settled();
    }

    /// The band setting the pipe holds: [`Inherit::Session`] follows the
    /// session's, `Set(None)` is off for the pipe.
    pub(crate) fn pipe_band_setting(&self, pipe: PipeId) -> Inherit<Option<QualityBand>> {
        self.quality
            .as_ref()
            .and_then(|q| q.pipes.get(&pipe.0))
            .map_or(Inherit::Session, |p| p.own)
    }

    /// Sets the floor under the session's outbound capacity (`None`:
    /// none): see [`CapacityFloor`], [`CoreEvent::CapacityBelow`] and
    /// [`CoreEvent::CapacityRestored`]. A capacity already below the floor is
    /// reported at once. A floor that is not
    /// [valid](CapacityFloor::validate) changes nothing:
    /// [`PipeError::InvalidOptions`].
    pub fn set_capacity_floor(&mut self, floor: Option<CapacityFloor>) -> Result<(), PipeError> {
        if let Some(f) = floor {
            f.validate().map_err(PipeError::InvalidOptions)?;
        }
        let q = self.quality.get_or_insert_default();
        q.floor = floor.map(|asked| Floor {
            asked,
            below: false,
            sum: 0,
            generation: None,
        });
        for p in q.pipes.values_mut() {
            p.counted = None;
        }
        self.quality_settled();
        self.floor_rebuild();
        Ok(())
    }

    /// Drops the state once nothing is set, and the entries of pipes that
    /// need none.
    fn quality_settled(&mut self) {
        let Some(q) = self.quality.as_deref_mut() else {
            return;
        };
        if q.unused() {
            self.quality = None;
            return;
        }
        if q.default.is_none() && q.floor.is_none() {
            q.pipes.retain(|_, p| p.own != Inherit::Session);
        }
    }

    /// A pipe was retired: its state goes.
    pub(super) fn quality_retired(&mut self, id: u64) {
        if let Some(q) = self.quality.as_deref_mut() {
            q.pipes.remove(&id);
        }
    }

    /// The estimates of outbound pipe `id` may have changed: its band and
    /// the floor are judged. Free when neither is set.
    #[inline]
    pub(super) fn quality_sample(&mut self, id: u64, now: Instant) {
        if self.quality.is_some() {
            self.band_check(id, now);
            self.floor_update(id);
        }
    }

    /// The smoothed RTT and the measured delivery rate of an outbound
    /// pipe, as its statistics report them.
    fn quality_estimates(&self, o: &OutPipe) -> (Option<Duration>, Option<u64>) {
        let rtt = self.rtt_of(Some(o)).srtt;
        let acked = self.acknowledged();
        let est = o.est();
        (rtt, (acked && est.rate_sampled).then_some(est.rate))
    }

    /// Judges pipe `id`'s estimates against its band.
    #[allow(
        clippy::many_single_char_names,
        reason = "o the pipe, q the quality state, p its pipe entry, r a sample, w and k the band"
    )]
    fn band_check(&mut self, id: u64, now: Instant) {
        let Some(band) = self.quality.as_deref().and_then(|q| q.band(id)) else {
            return;
        };
        let Some(o) = self.out_ref(id) else {
            return;
        };
        let (rtt, rate) = self.quality_estimates(o);
        let Some(q) = self.quality.as_deref_mut() else {
            return;
        };
        let p = q.pipes.entry(id).or_default();
        let mut out = false;
        match (p.rtt, rtt) {
            (None, Some(r)) => p.rtt = Some(r),
            (Some(last), Some(r)) => {
                if let Some(w) = band.rtt {
                    out |= r.abs_diff(last) > w;
                }
            }
            _ => {}
        }
        match (p.rate, rate) {
            (None, Some(r)) => p.rate = Some(r),
            (Some(last), Some(r)) if band.rate_ratio.is_some() => {
                let k = band.rate_ratio.unwrap_or(1.0);
                let (r, last) = (f64_of(r), f64_of(last));
                out |= r < last / k || r > last * k;
            }
            _ => {}
        }
        if !out {
            // Back within the band: a held report lapses.
            p.held = false;
            return;
        }
        let due = match p.at {
            None => Some(now),
            // A deadline beyond the clock never comes.
            Some(t) => band.min_interval.map_or(Some(t), |m| t.checked_add(m)),
        };
        if due.is_some_and(|d| now >= d) {
            p.rtt = rtt.or(p.rtt);
            p.rate = rate.or(p.rate);
            p.at = Some(now);
            p.held = false;
            self.events.push_back(CoreEvent::PipeQualityChanged {
                pipe: PipeId(id),
                smoothed_rtt: rtt,
                delivery_rate: rate,
            });
        } else if let Some(d) = due {
            p.held = true;
            q.due = Some(q.due.map_or(d, |e| e.min(d)));
        }
    }

    /// What an outbound pipe adds to the floor's sum: its rate once
    /// measured.
    pub(super) fn floor_rate(&self, o: &OutPipe) -> u64 {
        let est = o.est();
        let acked = self.acknowledged();
        if acked && est.rate_sampled {
            est.rate
        } else {
            0
        }
    }

    /// Takes the counted pipes and their sum afresh: the usable,
    /// non-standby outbound pipes, and none on
    /// failover; pipe 0 while it is active outside multipath. In a
    /// multipath session it reads the pipe views, so it runs only where
    /// they are current: at a command or a timer, never while an input is
    /// being processed.
    pub(super) fn floor_rebuild(&mut self) {
        if self.state >= super::State::Closing {
            return;
        }
        let Some(mut members) = self
            .quality
            .as_deref_mut()
            .filter(|q| q.floor.is_some())
            .map(|q| std::mem::take(&mut q.scratch))
        else {
            return;
        };
        members.clear();
        let generation = self.view_generation();
        if generation.is_some() {
            let v = self.views();
            if v.class().is_some_and(|c| !c.standby()) {
                members.extend(v.usable().iter().map(|&i| {
                    let a = self.atts.at(i);
                    (a.id(), a.out().map_or(0, |o| self.floor_rate(o)))
                }));
            }
        } else if let Some(o) = self.out_ref(0).filter(|o| o.usable(true)) {
            members.push((0, self.floor_rate(o)));
        }
        let Some(q) = self.quality.as_deref_mut() else {
            return;
        };
        for p in q.pipes.values_mut() {
            p.counted = None;
        }
        let mut sum = 0u64;
        for &(id, rate) in &members {
            q.pipes.entry(id).or_default().counted = Some(rate);
            sum = sum.saturating_add(rate);
        }
        q.scratch = members;
        if let Some(f) = q.floor.as_mut() {
            f.sum = sum;
            f.generation = generation;
        }
        self.floor_report();
    }

    /// Reports a crossing of the floor.
    pub(super) fn floor_report(&mut self) {
        let Some(f) = self.quality.as_deref_mut().and_then(|q| q.floor.as_mut()) else {
            return;
        };
        let rate = f.sum;
        let event = if !f.below && rate < f.asked.rate {
            CoreEvent::CapacityBelow { rate }
        } else if f.below && f64_of(rate) >= f64_of(f.asked.rate) * f.asked.recovery_ratio {
            CoreEvent::CapacityRestored { rate }
        } else {
            return;
        };
        f.below = !f.below;
        self.events.push_back(event);
    }

    /// The next quality deadline: a held-back report, or at once when the
    /// usable pipes changed since the floor took them.
    pub(super) fn quality_deadline(&self) -> Option<Instant> {
        let q = self.quality.as_deref()?;
        if self.floor_stale() {
            Some(self.now)
        } else {
            q.due
        }
    }

    /// Timers: held-back reports that are due are judged again with the
    /// latest estimates, and the floor follows changes of the usable
    /// pipes.
    pub(super) fn quality_timeout(&mut self, now: Instant) {
        let Some(q) = self.quality.as_deref_mut() else {
            return;
        };
        if q.due.is_some_and(|d| d <= now) {
            q.due = None;
            let mut held = std::mem::take(&mut q.scratch);
            held.clear();
            held.extend(
                q.pipes
                    .iter()
                    .filter(|(_, p)| p.held)
                    .map(|(&id, _)| (id, 0)),
            );
            for &(id, _) in &held {
                if let Some(p) = self
                    .quality
                    .as_deref_mut()
                    .and_then(|q| q.pipes.get_mut(&id))
                {
                    p.held = false;
                }
                self.band_check(id, now);
            }
            if let Some(q) = self.quality.as_deref_mut() {
                q.scratch = held;
            }
        }
        if self.floor_stale() {
            self.floor_rebuild();
        }
    }
}

impl SessionCore {
    /// Pipe `id`'s rate may have changed: the sum takes the difference
    /// while the counted pipes are current, else they are taken again.
    pub(super) fn floor_update(&mut self, id: u64) {
        let Some(f) = self.quality.as_deref().and_then(|q| q.floor.as_ref()) else {
            return;
        };
        if !self.per_pipe() {
            self.floor_rebuild();
            return;
        }
        if f.generation != self.view_generation() {
            // The usable pipes changed: they are taken again at the next
            // timer, which is due at once ([`SessionCore::quality_deadline`]),
            // where the pipe views are current.
            return;
        }
        let rate = self.out_ref(id).map_or(0, |o| self.floor_rate(o));
        let Some(q) = self.quality.as_deref_mut() else {
            return;
        };
        let (Some(counted), Some(f)) = (
            q.pipes.get_mut(&id).and_then(|p| p.counted.as_mut()),
            q.floor.as_mut(),
        ) else {
            return;
        };
        let old = std::mem::replace(counted, rate);
        if old != rate {
            f.sum = f.sum.saturating_sub(old).saturating_add(rate);
            self.floor_report();
        }
    }

    /// The usable pipes may have changed since the floor took them.
    pub(super) fn floor_stale(&self) -> bool {
        self.state < super::State::Closing
            && self
                .quality
                .as_deref()
                .and_then(|q| q.floor.as_ref())
                .is_some_and(|f| self.per_pipe() && f.generation != self.view_generation())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::sched::tests::{FAST, two_pipes};
    use super::*;
    use crate::proto::session::Scheduler;

    const MS: Duration = Duration::from_millis(1);

    fn events(a: &mut SessionCore) -> Vec<CoreEvent> {
        std::iter::from_fn(|| a.poll_event())
            .filter(|e| {
                matches!(
                    e,
                    CoreEvent::PipeQualityChanged { .. }
                        | CoreEvent::CapacityBelow { .. }
                        | CoreEvent::CapacityRestored { .. }
                )
            })
            .collect()
    }

    fn set_srtt(a: &mut SessionCore, id: u64, srtt: Duration) {
        let i = a.att_index(id).unwrap();
        a.atts.at_mut(i).out_mut().unwrap().est_mut().srtt = srtt;
    }

    fn set_rate(a: &mut SessionCore, id: u64, rate: u64) {
        let i = a.att_index(id).unwrap();
        let est = a.atts.at_mut(i).out_mut().unwrap().est_mut();
        est.rate = rate;
        est.rate_sampled = true;
    }

    fn quality(pipe: u64, rtt: Duration, rate: u64) -> CoreEvent {
        CoreEvent::PipeQualityChanged {
            pipe: PipeId(pipe),
            smoothed_rtt: Some(rtt),
            delivery_rate: Some(rate),
        }
    }

    #[test]
    fn a_band_is_checked_field_by_field() {
        let band = |r| QualityBand::new(None, Some(r));
        for ok in [1.0, 1.5, 1e300] {
            assert!(band(ok).validate().is_ok(), "{ok}");
        }
        for bad in [
            0.0,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
            -1.0,
            0.5,
            0.999,
        ] {
            assert!(band(bad).validate().is_err(), "{bad}");
        }
        assert!(QualityBand::new(Some(MS), None).validate().is_ok());
        let no_minimum = QualityBand {
            min_interval: None,
            ..QualityBand::new(Some(MS), None)
        };
        assert!(no_minimum.validate().is_ok());
        for bad in [
            QualityBand::default(),
            QualityBand::new(Some(Duration::ZERO), None),
            QualityBand {
                min_interval: Some(Duration::ZERO),
                ..QualityBand::new(Some(MS), None)
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        assert_eq!(
            QualityBand::default().min_interval,
            Some(QualityBand::DEFAULT_MIN_INTERVAL)
        );
    }

    #[test]
    fn a_floor_needs_a_rate_and_a_finite_ratio_of_at_least_one() {
        let floor = |r| CapacityFloor {
            rate: 1,
            recovery_ratio: r,
        };
        for ok in [1.0, 1.25, 1e300] {
            assert!(floor(ok).validate().is_ok(), "{ok}");
        }
        for bad in [0.0, f64::INFINITY, f64::NEG_INFINITY, f64::NAN, -1.0, 0.5] {
            assert!(floor(bad).validate().is_err(), "{bad}");
        }
        assert!(CapacityFloor::new(0).validate().is_err());
        assert_eq!(
            CapacityFloor::new(1).recovery_ratio,
            CapacityFloor::DEFAULT_RECOVERY_RATIO
        );
    }

    /// An invalid band or floor is refused by the setter and changes
    /// nothing.
    #[test]
    fn an_invalid_band_or_floor_changes_nothing() {
        let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
        let good = QualityBand::new(Some(MS), None);
        a.set_quality_band(Some(good)).unwrap();
        for bad in [QualityBand::default(), QualityBand::new(None, Some(0.0))] {
            assert!(matches!(
                a.set_quality_band(Some(bad)),
                Err(PipeError::InvalidOptions(_))
            ));
            assert!(matches!(
                a.update_pipe(
                    PipeId(2),
                    &crate::PipeUpdate {
                        quality_band: crate::Change::Set(Some(bad)),
                        ..Default::default()
                    }
                ),
                Err(PipeError::InvalidOptions(_))
            ));
        }
        assert_eq!(a.quality_band(), Some(good));
        assert!(matches!(
            a.set_capacity_floor(Some(CapacityFloor::new(0))),
            Err(PipeError::InvalidOptions(_))
        ));
        assert_eq!(a.capacity_floor(), None);
    }

    /// Nothing set, nothing held; clearing what was set frees it again.
    #[test]
    fn unset_quality_holds_no_state() {
        let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
        assert!(a.quality.is_none());
        let now = a.now;
        a.quality_sample(0, now);
        assert!(a.quality.is_none() && events(&mut a).is_empty());
        a.set_quality_band(Some(QualityBand::new(Some(MS), Some(1.5))))
            .unwrap();
        a.update_pipe(
            PipeId(2),
            &crate::PipeUpdate {
                quality_band: crate::Change::Set(Some(QualityBand::new(None, Some(2.0)))),
                ..Default::default()
            },
        )
        .unwrap();
        a.set_capacity_floor(Some(CapacityFloor::new(1))).unwrap();
        a.quality_sample(0, now);
        assert!(a.quality.is_some());
        a.set_quality_band(None).unwrap();
        a.set_capacity_floor(None).unwrap();
        assert!(a.quality.is_some(), "pipe 2 still has its own band");
        a.update_pipe(
            PipeId(2),
            &crate::PipeUpdate {
                quality_band: crate::Change::Clear,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(a.quality.is_none());
        assert!(matches!(
            a.update_pipe(
                PipeId(4),
                &crate::PipeUpdate {
                    quality_band: crate::Change::Clear,
                    ..Default::default()
                }
            ),
            Err(PipeError::UnknownPipe)
        ));
    }

    /// The first estimates after the band is set are the first report; an
    /// event when the RTT leaves ±RTT or the rate leaves [last / k, last ×
    /// k], and the band recentres on what was reported.
    #[test]
    fn a_band_reports_leaving_it_and_recentres() {
        let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
        let now = a.now;
        a.set_quality_band(Some(QualityBand {
            min_interval: None,
            ..QualityBand::new(Some(5 * MS), Some(2.0))
        }))
        .unwrap();
        a.quality_sample(0, now);
        a.quality_sample(2, now);
        assert!(events(&mut a).is_empty(), "the first report has no event");
        // Within the band: 10 ± 5 ms, FAST / 2 to FAST x 2.
        set_srtt(&mut a, 0, 15 * MS);
        set_rate(&mut a, 0, FAST * 2);
        a.quality_sample(0, now);
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        set_srtt(&mut a, 0, 16 * MS);
        a.quality_sample(0, now);
        assert_eq!(events(&mut a), [quality(0, 16 * MS, FAST * 2)]);
        // Recentred on 16 ms and 2 x FAST: 20 ms is within, half of FAST
        // below.
        set_srtt(&mut a, 0, 20 * MS);
        a.quality_sample(0, now);
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        set_rate(&mut a, 0, FAST / 2);
        a.quality_sample(0, now);
        assert_eq!(events(&mut a), [quality(0, 20 * MS, FAST / 2)]);
        // A pipe's own band wins: one with the RTT half off reports no RTT.
        a.update_pipe(
            PipeId(2),
            &crate::PipeUpdate {
                quality_band: crate::Change::Set(Some(QualityBand::new(None, Some(1e300)))),
                ..Default::default()
            },
        )
        .unwrap();
        set_srtt(&mut a, 2, 500 * MS);
        a.quality_sample(2, now);
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        // Off for pipe 0 under the session's band: no report, whatever
        // its estimates do; following the session again reports anew.
        a.update_pipe(
            PipeId(0),
            &crate::PipeUpdate {
                quality_band: crate::Change::Set(None),
                ..Default::default()
            },
        )
        .unwrap();
        set_srtt(&mut a, 0, 500 * MS);
        a.quality_sample(0, now);
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        a.update_pipe(
            PipeId(0),
            &crate::PipeUpdate {
                quality_band: crate::Change::Clear,
                ..Default::default()
            },
        )
        .unwrap();
        a.quality_sample(0, now);
        set_srtt(&mut a, 0, 900 * MS);
        a.quality_sample(0, now);
        assert_eq!(events(&mut a), [quality(0, 900 * MS, FAST / 2)]);
    }

    /// At most one event per pipe per `MinInterval`, with the latest values
    /// when the interval ends; a pipe that went back into its band by
    /// then reports nothing.
    #[test]
    fn min_interval_holds_reports_back_with_the_latest_values() {
        let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
        let t0 = a.now;
        a.set_quality_band(Some(QualityBand::new(Some(5 * MS), None)))
            .unwrap();
        a.quality_sample(0, t0);
        set_srtt(&mut a, 0, 30 * MS);
        a.quality_sample(0, t0);
        assert_eq!(events(&mut a), [quality(0, 30 * MS, FAST)]);
        // Out again 100 ms later: held until t0 + 1 s.
        let t1 = t0 + 100 * MS;
        set_srtt(&mut a, 0, 50 * MS);
        a.quality_sample(0, t1);
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        let due = t0 + Duration::from_secs(1);
        assert!(a.poll_timeout().is_some_and(|t| t <= due));
        set_srtt(&mut a, 0, 60 * MS);
        a.quality_sample(0, t1 + MS);
        a.handle_timeout(due);
        assert_eq!(events(&mut a), [quality(0, 60 * MS, FAST)]);
        // Out and back within the interval: nothing at its end.
        set_srtt(&mut a, 0, 90 * MS);
        a.quality_sample(0, due + MS);
        set_srtt(&mut a, 0, 62 * MS);
        a.quality_sample(0, due + 2 * MS);
        a.handle_timeout(due + Duration::from_secs(1));
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        assert!(a.quality.as_deref().unwrap().due.is_none());
    }

    /// The floor: reported at once when set below it, the initial rate of
    /// an unmeasured pipe counts 0, standby pipes do not count, and the
    /// restore needs the ratio above the floor.
    #[test]
    fn the_capacity_floor_reports_crossings_once() {
        // Pipe 2 has not measured its rate: only pipe 0 counts.
        let (mut a, _) = two_pipes(Scheduler::SpreadEta, None, 0);
        a.set_capacity_floor(Some(CapacityFloor::new(FAST + 1)))
            .unwrap();
        assert_eq!(events(&mut a), [CoreEvent::CapacityBelow { rate: FAST }]);
        let now = a.now;
        // Measured, but not 1.25 x the floor yet: no event, and none again
        // for the same state.
        set_rate(&mut a, 2, FAST / 8);
        a.quality_sample(2, now);
        a.quality_sample(0, now);
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        set_rate(&mut a, 2, FAST / 2);
        a.quality_sample(2, now);
        assert_eq!(
            events(&mut a),
            [CoreEvent::CapacityRestored {
                rate: FAST + FAST / 2
            }]
        );

        // Above the floor when set: nothing; a pipe becoming standby
        // leaves the sum, reported at the next timer, which is due at once.
        let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
        a.set_capacity_floor(Some(CapacityFloor::new(FAST + FAST / 2)))
            .unwrap();
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        a.update_pipe(
            PipeId(2),
            &crate::PipeUpdate {
                send_standby: crate::Change::Set(true),
                ..Default::default()
            },
        )
        .unwrap();
        let now = a.now;
        assert_eq!(a.poll_timeout(), Some(now));
        a.handle_timeout(now);
        assert_eq!(events(&mut a), [CoreEvent::CapacityBelow { rate: FAST }]);
        assert_ne!(a.poll_timeout(), Some(now));
        // Back to two pipes: restored.
        a.update_pipe(
            PipeId(2),
            &crate::PipeUpdate {
                send_standby: crate::Change::Set(false),
                ..Default::default()
            },
        )
        .unwrap();
        a.handle_timeout(now);
        assert_eq!(
            events(&mut a),
            [CoreEvent::CapacityRestored { rate: 2 * FAST }]
        );
        // On failover (only standby pipes usable) nothing counts.
        a.update_pipe(
            PipeId(0),
            &crate::PipeUpdate {
                send_standby: crate::Change::Set(true),
                ..Default::default()
            },
        )
        .unwrap();
        a.update_pipe(
            PipeId(2),
            &crate::PipeUpdate {
                send_standby: crate::Change::Set(true),
                ..Default::default()
            },
        )
        .unwrap();
        a.handle_timeout(now);
        assert_eq!(events(&mut a), [CoreEvent::CapacityBelow { rate: 0 }]);
    }
}
