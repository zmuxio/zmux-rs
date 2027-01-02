//! Quality events: a pipe has new measurements, narrowed by an optional band
//! around the last reported values, and an optional floor under the session's
//! outbound capacity.
//!
//! A session whose events nobody reads and that has no floor holds no state
//! for them (one empty pointer), and the paths that measure test that pointer
//! and nothing else. Otherwise each measurement is judged in O(1): the pipe's
//! band against its last report, and the floor's sum, which keeps each counted
//! pipe's contribution and is rebuilt only when the set of usable pipes
//! changes (when the scheduler's pipe views are rebuilt anyway). They never
//! influence scheduling.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::pipes::OutPipe;
use super::reading::after;
use super::snapshot::PipeLinks;
use super::{CoreEvent, Inherit, PipeError, PipeId, SessionCore};
use crate::util::{f64_of, u64_sat};

/// Narrows `PipeQualityChanged`. With `rtt` set, an event needs a
/// [`smoothed`](super::PipeRtt::smoothed) round trip more than `rtt` away from
/// that of the last event; with `rate_ratio` set, a
/// [`capacity`](super::PipeSend::capacity) outside [last / `rate_ratio`,
/// last × `rate_ratio`]; with both, either of them. With neither, every new
/// measurement counts. The first measurement is always reported.
///
/// A band is checked where it is set (the setters and the `PipeUpdate` or
/// `PipeOptions` that carry it), before anything changes: a zero `rtt` or
/// `min_interval` and a `rate_ratio` that is not finite and at least 1 are
/// [`InvalidConfig`](crate::InvalidConfig).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QualityBand {
    /// The change of the round trip that counts, a positive duration; `None`:
    /// not compared (the default).
    pub rtt: Option<Duration>,
    /// The ratio of the rate band, finite and at least 1 (1 reports every
    /// change of the rate); `None`: not compared (the default).
    pub rate_ratio: Option<f64>,
    /// At most one event per pipe in this interval, a positive duration
    /// (default [`QualityBand::DEFAULT_MIN_INTERVAL`], 1 s); an event that
    /// comes too early is delivered when it ends. `None`: no minimum.
    pub min_interval: Option<Duration>,
}

impl QualityBand {
    /// The default minimum interval between two events of a pipe.
    pub const DEFAULT_MIN_INTERVAL: Duration = Duration::from_secs(1);

    /// A band of ±`rtt` and [last / `rate_ratio`, last × `rate_ratio`]
    /// (`None`: not compared), with the default minimum interval.
    #[must_use]
    pub fn new(rtt: Option<Duration>, rate_ratio: Option<f64>) -> Self {
        Self {
            rtt,
            rate_ratio,
            min_interval: Some(Self::DEFAULT_MIN_INTERVAL),
        }
    }

    /// Whether the band is valid: a positive `rtt` and `min_interval` when
    /// set, and a `rate_ratio` finite and at least 1 when set.
    ///
    /// # Errors
    ///
    /// [`InvalidConfig`](crate::InvalidConfig) naming the field.
    pub fn validate(&self) -> Result<(), crate::InvalidConfig> {
        let e = |f, r| Err(crate::InvalidConfig::new(f, r));
        if self.rtt == Some(Duration::ZERO) {
            return e("QualityBand::rtt", "zero: leave it out with None");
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
        Ok(())
    }
}

impl Default for QualityBand {
    /// Every new measurement, at most one event per pipe per second.
    fn default() -> Self {
        Self::new(None, None)
    }
}

/// The floor of [`SessionCore::set_capacity_floor`] (`CapacityFloor`):
/// `CapacityBelow` is reported once when, while data is sent, the sum of the
/// delivery rates of the usable, non-standby outbound pipes falls below
/// `rate`, and `CapacityRestored` once when it rises to `rate` ×
/// `recovery_ratio` or more again. An idle pipe without a current rate does
/// not count, and while data shows no more than a lower bound of a pipe, the
/// sum can only meet the floor. A little data does not prove a recovery: the
/// shortage stays until enough is sent to show the higher rate, or until the
/// floor is set again. zmux only reports: the application decides. A floor is checked by the setter, before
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

/// The state of quality events, boxed in a session that needs any.
#[derive(Debug, Default)]
pub(super) struct Quality {
    /// Something reads the events.
    observed: bool,
    /// The band of the pipes that have none of their own.
    default: Option<QualityBand>,
    /// Per pipe (retired pipes leave).
    pipes: HashMap<u64, PipeQuality>,
    floor: Option<Floor>,
    /// The earliest moment a held-back report is due.
    due: Option<Instant>,
    /// Reused for the pipes to report and the floor's members.
    scratch: Vec<(u64, u64)>,
}

#[derive(Debug, Default)]
struct PipeQuality {
    /// The pipe's own setting, if it does not follow the session.
    own: Inherit<QualityBand>,
    /// The application was told of measurements that still stand.
    reported: bool,
    /// The smoothed round trip at the last report.
    rtt: Option<Duration>,
    /// The capacity at the last report.
    rate: Option<u64>,
    /// When the last event was reported.
    at: Option<Instant>,
    /// When the report held back by the minimum interval is due.
    held: Option<Instant>,
    /// The pipe's contribution to the floor's sum while it counts.
    counted: Option<u64>,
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

/// What one pipe adds to the floor's sum.
#[derive(Debug, Clone, Copy)]
enum FloorShare {
    /// It is idle and nothing current is known of it.
    None,
    Measured(u64),
    /// Data shows no more than a lower bound.
    AtLeast(u64),
}

impl FloorShare {
    fn rate(self) -> u64 {
        match self {
            Self::None => 0,
            Self::Measured(rate) | Self::AtLeast(rate) => rate,
        }
    }
}

impl Quality {
    /// The band in force on pipe `id`.
    fn band(&self, id: u64) -> QualityBand {
        match self.pipes.get(&id).map_or(Inherit::Session, |p| p.own) {
            Inherit::Session => self.default.unwrap_or_default(),
            Inherit::Set(own) => own,
        }
    }

    /// Whether nothing needs it any more.
    fn unused(&self) -> bool {
        !self.observed
            && self.default.is_none()
            && self.floor.is_none()
            && self.pipes.values().all(|p| p.own == Inherit::Session)
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.pipes.capacity() * (size_of::<(u64, PipeQuality)>() + 1)
            + self.scratch.capacity() * size_of::<(u64, u64)>()
    }
}

fn check_band(band: Option<&QualityBand>) -> Result<(), PipeError> {
    match band {
        Some(b) => b.validate().map_err(PipeError::InvalidOptions),
        None => Ok(()),
    }
}

/// Whether `now` is beyond `band` around `last`. A value that the last report
/// did not have is.
fn beyond(
    band: &QualityBand,
    last: (Option<Duration>, Option<u64>),
    now: (Option<Duration>, Option<u64>),
) -> bool {
    let rtt = band
        .rtt
        .zip(now.0)
        .is_some_and(|(width, rtt)| last.0.is_none_or(|last| rtt.abs_diff(last) > width));
    let rate = band.rate_ratio.zip(now.1).is_some_and(|(k, rate)| {
        last.1.is_none_or(|last| {
            let (rate, last) = (f64_of(rate), f64_of(last));
            rate > last * k || rate * k < last
        })
    });
    rtt || rate
}

impl SessionCore {
    /// Something started or stopped reading the events. Who starts is told
    /// once about every pipe that already has measurements. Returns whether
    /// this changed anything.
    pub fn observe_quality(&mut self, on: bool) -> bool {
        if self.quality.as_deref().is_some_and(|q| q.observed) == on {
            return false;
        }
        let q = self.quality.get_or_insert_default();
        q.observed = on;
        q.due = None;
        for p in q.pipes.values_mut() {
            p.reported = false;
            p.held = None;
        }
        if on {
            let now = self.now;
            let measured: Vec<u64> = self
                .atts
                .iter()
                .map(super::pipes::Attachment::id)
                .filter(|&id| self.has_measurement(PipeId(id), now))
                .collect();
            for id in measured {
                self.quality_measured(id, now);
            }
        } else {
            self.quality_settled();
        }
        true
    }

    /// Whether pipe `id` has any reading.
    fn has_measurement(&self, id: PipeId, now: Instant) -> bool {
        let Some(x) = self.pipe_stats_at(id, now, &PipeLinks::default()) else {
            return false;
        };
        x.rtt.smoothed.at().is_some()
            || x.send.is_some_and(|s| s.throughput.at().is_some())
            || x.receive.is_some_and(|r| {
                r.throughput.at().is_some()
                    || r.extra_delay.at().is_some()
                    || r.loss.at().is_some()
                    || r.peer_throughput.at().is_some()
            })
            || self
                .att(id.0)
                .is_some_and(super::pipes::Attachment::loss_known)
    }

    /// Sets the quality band of the session's pipes that have none of their
    /// own (`None`: every new measurement counts): see [`QualityBand`] and
    /// [`CoreEvent::PipeQualityChanged`]. A band that is not
    /// [valid](QualityBand::validate) changes nothing:
    /// [`PipeError::InvalidOptions`].
    pub fn set_quality_band(&mut self, band: Option<QualityBand>) -> Result<(), PipeError> {
        check_band(band.as_ref())?;
        self.quality.get_or_insert_default().default = band;
        self.quality_settled();
        Ok(())
    }

    /// The quality band of the session's pipes that have none of their own;
    /// `None`: every new measurement counts.
    pub fn quality_band(&self) -> Option<QualityBand> {
        self.quality.as_deref()?.default
    }

    /// The floor under the session's outbound capacity; `None`: none.
    pub fn capacity_floor(&self) -> Option<CapacityFloor> {
        self.quality.as_deref()?.floor.as_ref().map(|f| f.asked)
    }

    pub(super) fn apply_pipe_quality_band(&mut self, pipe: PipeId, band: Inherit<QualityBand>) {
        self.quality
            .get_or_insert_default()
            .pipes
            .entry(pipe.0)
            .or_default()
            .own = band;
        self.quality_settled();
    }

    /// The band setting the pipe holds: [`Inherit::Session`] follows the
    /// session's.
    pub(crate) fn pipe_band_setting(&self, pipe: PipeId) -> Inherit<QualityBand> {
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
        if !q.observed && q.floor.is_none() {
            q.pipes.retain(|_, p| p.own != Inherit::Session);
        }
    }

    /// A pipe was retired: its state goes.
    pub(super) fn quality_retired(&mut self, id: u64) {
        if let Some(q) = self.quality.as_deref_mut() {
            q.pipes.remove(&id);
        }
    }

    /// The estimates of outbound pipe `id` may have changed: the floor is
    /// judged, and what was measured just now is reported. Free when nothing
    /// needs either.
    #[inline]
    pub(super) fn quality_sample(&mut self, id: u64, now: Instant) {
        if self.quality.is_some() {
            self.floor_update(id);
            if self.estimated_at(id, now) {
                self.quality_measured(id, now);
            }
        }
    }

    /// Whether the round trip or the capacity of pipe `id` was measured at
    /// `now`.
    fn estimated_at(&self, id: u64, now: Instant) -> bool {
        self.att(id).is_some_and(|a| {
            self.smoothed_rtt(a, now).at() == Some(now)
                || a.out()
                    .is_some_and(|o| o.est().capacity(now).at() == Some(now))
        })
    }

    /// The driver read the carrier's loss of pipe `id` anew.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn loss_measured(&mut self, id: PipeId, now: Instant) {
        if let Some(a) = self.att_mut(id.0) {
            a.note_loss();
            self.quality_measured(id.0, now);
        }
    }

    /// What was measured of pipe `id` is gone. That is told at once if it was
    /// reported, and the next measurement is a first one again.
    pub(super) fn quality_dropped(&mut self, id: u64) {
        let Some(p) = self
            .quality
            .as_deref_mut()
            .filter(|q| q.observed)
            .and_then(|q| q.pipes.get_mut(&id))
            .filter(|p| p.reported)
        else {
            return;
        };
        p.reported = false;
        p.held = None;
        self.events
            .push_back(CoreEvent::PipeQualityChanged { pipe: PipeId(id) });
    }

    /// The values a band compares.
    fn banded_values(&self, id: u64, now: Instant) -> (Option<Duration>, Option<u64>) {
        let Some((a, o)) = self.att(id).and_then(|a| Some((a, a.out()?))) else {
            return (None, None);
        };
        (
            self.smoothed_rtt(a, now).get(),
            self.capacity_of(o, now).get(),
        )
    }

    /// Pipe `id` has a new measurement: whatever measures one calls it. It is
    /// reported, now or once the minimum interval allows, if the band in
    /// force lets it through.
    #[inline]
    pub(super) fn quality_measured(&mut self, id: u64, now: Instant) {
        if self.quality.as_deref().is_some_and(|q| q.observed) {
            self.judge_measurement(id, now);
        }
    }

    fn judge_measurement(&mut self, id: u64, now: Instant) {
        if self.att(id).is_none() {
            return;
        }
        let q = self.quality.as_deref().expect("observed");
        let band = q.band(id);
        if let Some(p) = q.pipes.get(&id).filter(|p| p.reported) {
            if p.held.is_some() {
                return;
            }
            if (band.rtt.is_some() || band.rate_ratio.is_some())
                && !beyond(&band, (p.rtt, p.rate), self.banded_values(id, now))
            {
                return;
            }
            let due = p.at.zip(band.min_interval).map(|(at, min)| after(at, min));
            if let Some(due) = due.filter(|&due| now < due) {
                let q = self.quality.as_deref_mut().expect("observed");
                q.pipes.get_mut(&id).expect("reported").held = Some(due);
                q.due = Some(q.due.map_or(due, |d| d.min(due)));
                return;
            }
        }
        self.report_quality(id, now);
    }

    fn report_quality(&mut self, id: u64, now: Instant) {
        let (rtt, rate) = self.banded_values(id, now);
        let p = self
            .quality
            .get_or_insert_default()
            .pipes
            .entry(id)
            .or_default();
        *p = PipeQuality {
            reported: true,
            rtt,
            rate,
            at: Some(now),
            held: None,
            own: p.own,
            counted: p.counted,
        };
        self.events
            .push_back(CoreEvent::PipeQualityChanged { pipe: PipeId(id) });
    }

    /// What an outbound pipe adds to the floor's sum: the measured capacity of
    /// its path, or what the path delivered while nothing else held the data
    /// back.
    fn floor_share(&self, o: &OutPipe) -> FloorShare {
        if !self.acknowledged() {
            return FloorShare::None;
        }
        let (est, now) = (o.est(), self.now);
        let service = est.service(now);
        if service.known {
            return FloorShare::Measured(u64_sat(service.rate));
        }
        // A carrier that tells its backlog need not be probed for a slope.
        if let Some(d) = est
            .ack_delivery()
            .filter(|d| d.load == super::DeliveryLoad::Backlogged && d.current(now, None))
        {
            return FloorShare::Measured(d.bytes_per_second);
        }
        let of_data = service.low > 0.0
            && service
                .valid
                .is_some_and(|v| est.carried_at().is_some_and(|at| v.at <= at));
        if of_data || o.sends_data(now) {
            FloorShare::AtLeast(u64_sat(service.low))
        } else {
            FloorShare::None
        }
    }

    /// The sum of the counted pipes' rates now, and whether it shows a
    /// shortage where it does not meet the floor.
    fn floor_now(&self) -> (u64, bool) {
        let pipes = self.quality.as_deref().into_iter().flat_map(|q| &q.pipes);
        let (mut sum, mut usable, mut measured, mut unknown) = (0u64, false, false, false);
        for (&id, _) in pipes.filter(|(_, p)| p.counted.is_some()) {
            usable = true;
            let share = self
                .out_ref(id)
                .map_or(FloorShare::None, |o| self.floor_share(o));
            measured |= matches!(share, FloorShare::Measured(_));
            unknown |= matches!(share, FloorShare::AtLeast(_));
            sum = sum.saturating_add(share.rate());
        }
        let sending = || {
            let mut out = self.atts.iter().filter_map(|a| a.out());
            out.any(|o| o.sends_data(self.now))
        };
        let short = if usable {
            measured && !unknown && sending()
        } else {
            // An established session without a usable pipe has no capacity,
            // which nothing has to measure.
            self.is_established() && (self.streams.send_flow().buffered > 0 || sending())
        };
        (sum, short)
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
                    (a.id(), a.out().map_or(0, |o| self.floor_share(o).rate()))
                }));
            }
        } else if let Some(o) = self.out_ref(0).filter(|o| o.usable(true)) {
            members.push((0, self.floor_share(o).rate()));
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

    /// Reports a crossing of the floor. Only data being sent shows a shortage.
    pub(super) fn floor_report(&mut self) {
        let crosses = |f: &Floor, sum: u64| {
            if f.below {
                f64_of(sum) >= f64_of(f.asked.rate) * f.asked.recovery_ratio
            } else {
                sum < f.asked.rate
            }
        };
        let floor = self.quality.as_deref().and_then(|q| q.floor.as_ref());
        if !floor.is_some_and(|f| crosses(f, f.sum)) {
            return;
        }
        // The sum kept can contain a rate that expired since.
        let (rate, short) = self.floor_now();
        let Some(f) = self.quality.as_deref_mut().and_then(|q| q.floor.as_mut()) else {
            return;
        };
        if !crosses(f, rate) || !f.below && !short {
            return;
        }
        let event = if f.below {
            CoreEvent::CapacityRestored { rate }
        } else {
            CoreEvent::CapacityBelow { rate }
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

    /// Timers: the held-back reports that are due, and the floor follows
    /// changes of the usable pipes.
    pub(super) fn quality_timeout(&mut self, now: Instant) {
        let Some(q) = self.quality.as_deref_mut() else {
            return;
        };
        if q.due.is_some_and(|d| d <= now) {
            let mut due = std::mem::take(&mut q.scratch);
            due.clear();
            due.extend(
                q.pipes
                    .iter()
                    .filter(|(_, p)| p.held.is_some_and(|d| d <= now))
                    .map(|(&id, _)| (id, 0)),
            );
            q.due = q
                .pipes
                .values()
                .filter_map(|p| p.held)
                .filter(|&d| d > now)
                .min();
            for &(id, _) in &due {
                self.report_quality(id, now);
            }
            if let Some(q) = self.quality.as_deref_mut() {
                q.scratch = due;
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
        let rate = self.out_ref(id).map_or(0, |o| self.floor_share(o).rate());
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
        f.sum = f.sum.saturating_sub(old).saturating_add(rate);
        self.floor_report();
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
        a.out_mut(id).unwrap().est_mut().srtt = srtt;
    }

    /// Pipe `id` has a new round trip `at`, the one set before.
    fn sample(a: &mut SessionCore, id: u64, at: Instant) {
        a.out_mut(id).unwrap().est_mut().last_sample = Some(at);
        a.quality_sample(id, at);
    }

    /// A moment at which the rates of [`two_pipes`] are known.
    fn settled(a: &SessionCore) -> Instant {
        a.now + MS
    }

    fn set_rate(a: &mut SessionCore, id: u64, rate: u64) {
        let now = a.now;
        let est = a.out_mut(id).unwrap().est_mut();
        est.serve(rate, now);
    }

    /// Stream data is under way on pipe 2: an idle session is short of nothing.
    fn send_data(a: &mut SessionCore) {
        let now = a.now;
        let o = a.out_mut(2).unwrap();
        o.mark_batch(crate::proto::session::delivery::Marks {
            stream: true,
            restricted: false,
            paced: true,
        });
        o.batch_sent(0, 1000, 1, Some(1000), 0);
        o.mp_batch_sent(0, true, None, now, &[]);
    }

    fn quality(pipe: u64) -> CoreEvent {
        CoreEvent::PipeQualityChanged { pipe: PipeId(pipe) }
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
        assert!(QualityBand::default().validate().is_ok());
        for bad in [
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
        for bad in [
            QualityBand::new(Some(Duration::ZERO), None),
            QualityBand::new(None, Some(0.0)),
        ] {
            assert!(matches!(
                a.set_quality_band(Some(bad)),
                Err(PipeError::InvalidOptions(_))
            ));
            assert!(matches!(
                a.update_pipe(
                    PipeId(2),
                    &crate::PipeUpdate {
                        quality_band: crate::Change::Set(bad),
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
                quality_band: crate::Change::Set(QualityBand::new(None, Some(2.0))),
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

    /// The first measurement is reported; then an event when the RTT leaves
    /// ±RTT or the rate leaves [last / k, last × k], and the band recentres
    /// on what was reported.
    #[test]
    fn a_band_reports_leaving_it_and_recentres() {
        let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
        let now = settled(&a);
        a.observe_quality(true);
        assert_eq!(events(&mut a), [quality(0), quality(2)]);
        a.set_quality_band(Some(QualityBand {
            min_interval: None,
            ..QualityBand::new(Some(5 * MS), Some(2.0))
        }))
        .unwrap();
        // Within the band: 10 ± 5 ms, FAST / 2 to FAST x 2.
        set_srtt(&mut a, 0, 15 * MS);
        set_rate(&mut a, 0, FAST * 2);
        sample(&mut a, 0, now);
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        set_srtt(&mut a, 0, 16 * MS);
        sample(&mut a, 0, now);
        assert_eq!(events(&mut a), [quality(0)]);
        // Recentred on 16 ms and 2 x FAST: 20 ms is within, half of FAST
        // below.
        set_srtt(&mut a, 0, 20 * MS);
        sample(&mut a, 0, now);
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        set_rate(&mut a, 0, FAST / 2);
        sample(&mut a, 0, now);
        assert_eq!(events(&mut a), [quality(0)]);
        // A pipe's own band wins: one with the RTT half off reports no RTT.
        a.update_pipe(
            PipeId(2),
            &crate::PipeUpdate {
                quality_band: crate::Change::Set(QualityBand::new(None, Some(1e300))),
                ..Default::default()
            },
        )
        .unwrap();
        set_srtt(&mut a, 2, 500 * MS);
        sample(&mut a, 2, now);
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        // An empty band for pipe 0 under the session's: every measurement counts,
        // at the default interval.
        a.update_pipe(
            PipeId(0),
            &crate::PipeUpdate {
                quality_band: crate::Change::Set(QualityBand::default()),
                ..Default::default()
            },
        )
        .unwrap();
        sample(&mut a, 0, now + MS);
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        let now = now + Duration::from_secs(1);
        a.handle_timeout(now);
        assert_eq!(events(&mut a), [quality(0)]);
        a.update_pipe(
            PipeId(0),
            &crate::PipeUpdate {
                quality_band: crate::Change::Clear,
                ..Default::default()
            },
        )
        .unwrap();
        sample(&mut a, 0, now);
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        set_srtt(&mut a, 0, 900 * MS);
        sample(&mut a, 0, now);
        assert_eq!(events(&mut a), [quality(0)]);
    }

    /// At most one event per pipe per `MinInterval`, with the latest values
    /// when the interval ends.
    #[test]
    fn min_interval_holds_reports_back_with_the_latest_values() {
        let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
        let t0 = settled(&a);
        a.now = t0;
        a.set_quality_band(Some(QualityBand::new(Some(5 * MS), None)))
            .unwrap();
        sample(&mut a, 0, t0);
        assert_eq!(
            events(&mut a),
            Vec::<CoreEvent>::new(),
            "nothing reads them"
        );
        a.observe_quality(true);
        events(&mut a);
        sample(&mut a, 0, t0);
        let first = a.quality.as_deref().unwrap().pipes[&0].at.unwrap();
        // Out 100 ms later: held until a second after the first.
        let t1 = t0 + 100 * MS;
        set_srtt(&mut a, 0, 50 * MS);
        sample(&mut a, 0, t1);
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        let due = first + Duration::from_secs(1);
        assert!(a.poll_timeout().is_some_and(|t| t <= due));
        set_srtt(&mut a, 0, 60 * MS);
        sample(&mut a, 0, t1 + MS);
        a.handle_timeout(due);
        assert_eq!(events(&mut a), [quality(0)]);
        // Centred on the 60 ms it had then.
        set_srtt(&mut a, 0, 62 * MS);
        sample(&mut a, 0, due + 2 * MS);
        a.handle_timeout(due + Duration::from_secs(1));
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        assert!(a.quality.as_deref().unwrap().due.is_none());
    }

    /// The floor: a sum below it is reported once, and not while a counted
    /// pipe has an unknown rate; standby pipes do not count, and the restore
    /// needs the ratio above the floor.
    #[test]
    fn the_capacity_floor_reports_crossings_once() {
        // Pipe 2 has not measured its rate.
        let (mut a, _) = two_pipes(Scheduler::SpreadEta, None, 0);
        a.now = settled(&a);
        send_data(&mut a);
        a.set_capacity_floor(Some(CapacityFloor::new(2 * FAST)))
            .unwrap();
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        let now = a.now;
        set_rate(&mut a, 2, FAST / 2);
        a.quality_sample(2, now);
        let rate = FAST + FAST / 2;
        assert_eq!(events(&mut a), [CoreEvent::CapacityBelow { rate }]);
        // At the floor, but not 1.25 x it: no event, and none again for the
        // same state.
        set_rate(&mut a, 2, FAST);
        a.quality_sample(2, now);
        a.quality_sample(0, now);
        assert_eq!(events(&mut a), Vec::<CoreEvent>::new());
        set_rate(&mut a, 2, FAST + FAST / 2);
        a.quality_sample(2, now);
        let rate = 2 * FAST + FAST / 2;
        assert_eq!(events(&mut a), [CoreEvent::CapacityRestored { rate }]);

        // Above the floor when set: nothing; a pipe becoming standby
        // leaves the sum, reported at the next timer, which is due at once.
        let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
        a.handle_timeout(settled(&a));
        send_data(&mut a);
        events(&mut a);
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
        assert!(a.poll_timeout().is_some_and(|at| at <= now));
        a.handle_timeout(now);
        assert_eq!(events(&mut a), [CoreEvent::CapacityBelow { rate: FAST }]);
        assert!(a.quality_deadline().is_none_or(|at| at > now));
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
