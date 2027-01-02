//! Retry rounds shared by carrier scoring and the private recovery keys.

use std::time::{Duration, Instant};

use crate::Backoff;

/// When repeated short drops of a carrier make its next wait longer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortDropPolicy {
    /// Short drops within [`Self::window`] that do, 3 by default.
    pub drops: std::num::NonZeroUsize,
    /// How long a short drop counts, 10 min by default.
    pub window: Duration,
    /// The shortest nominal wait then, 10 min by default.
    pub wait: Duration,
}

impl Default for ShortDropPolicy {
    fn default() -> Self {
        Self {
            drops: std::num::NonZeroUsize::new(3).expect("not zero"),
            window: Duration::from_secs(10 * 60),
            wait: Duration::from_secs(10 * 60),
        }
    }
}

pub(super) const DROP_WINDOW: Duration = Duration::from_secs(60);
pub(super) const HEALTH_RESET: Duration = Duration::from_secs(10 * 60);
/// The default of
/// [`CarrierCacheConfig::recovery_backoff`](crate::control::CarrierCacheConfig::recovery_backoff).
pub(super) const RECOVERY_BACKOFF: Backoff = Backoff {
    min: Duration::from_secs(1),
    max: Duration::from_secs(60),
    jitter: 0.5,
    jitter_up: 0.0,
};

/// The recovery sequence of a key, independent of ordinary scoring history:
/// attempts keep apart by half of the time the outage has lasted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct RecoveryCadence {
    /// The wait before jitter.
    pub(super) nominal: Duration,
    pub(super) sampled: Duration,
    pub(super) retry_at: Option<Instant>,
    /// How many waits the sequence drew.
    pub(super) advances: u64,
    /// Which draw of the cache it is.
    round: u64,
    /// How long an attempt may take to succeed, or zero.
    usual: Duration,
    /// When the first failed attempt of the sequence began.
    since: Option<Instant>,
    /// The shortest nominal wait.
    least: Duration,
    /// The end of the wait that `network_changed` ended early.
    cut: Option<Instant>,
}

impl RecoveryCadence {
    /// Whether both are the wait one failure drew, however it ended since.
    pub(super) fn same_round(&self, other: Self) -> bool {
        self.round == other.round
    }

    /// Names the wait just drawn.
    pub(super) fn drawn(&mut self, round: u64, usual: Duration) {
        (self.round, self.usual) = (round, usual);
    }

    /// An attempt that began at `started` failed at `now` or was not answered
    /// in time. Its own duration counts towards the distance. One that
    /// `network_changed` let precede the end of a wait does not lengthen that
    /// wait.
    pub(super) fn advance(
        &mut self,
        (started, now): (Instant, Instant),
        backoff: Backoff,
        sample: f64,
    ) {
        let since = *self.since.get_or_insert(started);
        let apart = now.saturating_duration_since(since) / 2;
        let nominal = apart
            .saturating_sub(now.saturating_duration_since(started))
            .clamp(backoff.min, backoff.max);
        let mut sampled = backoff.sampled_wait(nominal, sample);
        if let Some(end) = self.cut.filter(|&end| end > now) {
            sampled = sampled.min(end - now);
        }
        self.wait(now, nominal, sampled, backoff.min);
    }

    /// Waits for `sampled` from `now`.
    pub(super) fn wait(
        &mut self,
        now: Instant,
        nominal: Duration,
        sampled: Duration,
        least: Duration,
    ) {
        self.nominal = nominal;
        self.sampled = sampled;
        self.least = least;
        self.retry_at = now.checked_add(sampled);
        self.cut = None;
        self.advances += 1;
    }

    /// When the current wait was drawn.
    pub(super) fn drawn_at(&self) -> Option<Instant> {
        self.retry_at?.checked_sub(self.sampled)
    }

    /// Ends the wait at `at` for one attempt.
    pub(super) fn end_early(&mut self, at: Instant) {
        end_early(&mut self.retry_at, &mut self.cut, at);
    }

    /// The time gate for a session that ends at `grace` without a pipe. Its
    /// wait is bounded by half of what was left when the wait was drawn:
    /// whatever time an attempt takes, one starts with at least that and not
    /// much more than twice that left. One more starts when once to twice the
    /// usual time of an attempt is left; the draw of the wait spreads it,
    /// since hosts that lost the same peer together also end together.
    pub(super) fn gate(&self, grace: Option<Instant>) -> Option<Instant> {
        let retry = self.retry_at?;
        let Some((drawn, grace)) = self.drawn_at().zip(grace).filter(|(d, g)| d < g) else {
            return Some(retry);
        };
        let (mut gate, left) = (retry, grace - drawn);
        let bound = (left / 2).max(self.least);
        if bound < self.nominal {
            gate = drawn + self.share(bound);
        }
        if !self.usual.is_zero()
            && self.usual < left
            && let Some(last) = (grace + self.share(self.usual))
                .checked_sub(self.usual.saturating_mul(2))
                .filter(|&last| last > drawn)
        {
            gate = gate.min(last);
        }
        Some(gate)
    }

    /// The part of `time` that the draw took of the nominal wait.
    fn share(&self, time: Duration) -> Duration {
        let part = self.sampled.as_nanos() * time.as_nanos() / self.nominal.as_nanos().max(1);
        Duration::from_nanos(u64::try_from(part).unwrap_or(u64::MAX))
    }
}

/// Moves the end of a wait to `at` for one attempt, unless it ends before,
/// and keeps its own end in `cut`.
pub(super) fn end_early(until: &mut Option<Instant>, cut: &mut Option<Instant>, at: Instant) {
    if until.is_some_and(|end| end > at) {
        *cut = until.replace(at);
    }
}

/// A run of rounds in which pipes that the peer had accepted were lost
/// within the observation window. A round begins with the loss of a pipe
/// that joined after the round before had begun: pipes lost together, or by
/// one interruption at different times, are one round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DropRun {
    /// The first loss of the latest round.
    began: Instant,
    /// The waits the run has had.
    paced: Duration,
    /// When the last of them ended.
    pub(super) until: Instant,
}

impl DropRun {
    /// A pipe was lost at `now`, `lived` after it joined: the nominal and
    /// the sampled wait the loss adds, if any. The first round adds none.
    /// From the second on, attempts keep apart by half of the waits the run
    /// has had, the time the pipe lived included. The waits grow up to the
    /// window even where the backoff's maximum is less, which is chosen for a
    /// peer that cannot be reached.
    pub(super) fn lost(
        run: &mut Option<Self>,
        now: Instant,
        lived: Duration,
        window: Duration,
        backoff: Backoff,
    ) -> Option<(Duration, Duration)> {
        let fresh = Self {
            began: now,
            paced: Duration::ZERO,
            until: now,
        };
        let gap = |at: Instant| now.saturating_duration_since(at);
        let Some(run) = run
            .as_mut()
            .filter(|run| gap(run.until) < lived.saturating_add(window))
        else {
            *run = Some(fresh);
            return None;
        };
        if gap(run.began) < lived {
            return None;
        }
        run.began = now;
        let nominal = (run.paced / 2).clamp(backoff.min, backoff.max.max(window));
        let wait = if lived < nominal {
            backoff.wait(nominal).saturating_sub(lived)
        } else {
            Duration::ZERO
        };
        run.paced = run.paced.saturating_add(wait);
        run.until = crate::util::saturating_deadline(now, wait);
        (!wait.is_zero()).then_some((nominal, wait))
    }
}

/// What spaces the attempts of a host's opens after a failure.
#[derive(Clone, Copy, Debug)]
pub(super) struct OpenPause {
    pub(super) from: Instant,
    /// From the failure.
    pub(super) wait: Duration,
    /// The random part of `wait`, from the call of open.
    pub(super) stagger: Duration,
}

impl OpenPause {
    /// Does not depend on how long the attempt took: one that timed out
    /// heard nothing from the peer, and has kept the attempts apart already.
    pub(super) fn draw(now: Instant, backoff: Backoff) -> Self {
        let wait = backoff.sampled_wait(backoff.min, crate::backoff::uniform());
        Self {
            from: now,
            wait,
            stagger: wait.saturating_sub(backoff.sampled_wait(backoff.min, 0.0)),
        }
    }
}

/// Why a candidate entered a retry cooldown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CooldownReason {
    /// A carrier open or protocol handshake failed.
    Attempt,
    /// Service failed inside the initial survival window.
    ShortDrop,
    /// Service failed at or after the initial survival window.
    LateDrop,
    /// The carrier path was definitively rejected.
    Rejected,
}

#[cfg(feature = "blocking")]
impl CooldownReason {
    pub(crate) fn from_pipe_error(error: &crate::PipeError) -> Option<Self> {
        use crate::{PipeError, PipeFailure};
        match error {
            PipeError::Io(error) => (!matches!(
                error.kind(),
                std::io::ErrorKind::Interrupted
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::QuotaExceeded
            ))
            .then_some(Self::Attempt),
            PipeError::Failed(PipeFailure::Aborted | PipeFailure::CallerDeadline) => None,
            PipeError::Failed(_) => Some(Self::Attempt),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub(super) struct Cooling<P> {
    #[serde(flatten)]
    pub(super) point: P,
    pub(super) nominal_ms: i64,
    #[serde(skip)]
    pub(super) last_nominal: Option<Duration>,

    pub(super) remaining_ms: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub(super) idle_ns: i64,

    pub(super) level: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) short: Vec<P>,
    #[serde(skip)]
    pub(super) until: Option<Instant>,
    /// The end of the wait that `network_changed` ended early.
    #[serde(skip)]
    pub(super) cut: Option<Instant>,

    #[serde(skip)]
    pub(super) local: Option<LocalCooldown>,
}

/// Process-local details of an active cooldown.
#[derive(Debug, Clone, Copy)]
pub(super) struct LocalCooldown {
    pub(super) episode: u64,
    pub(super) reason: CooldownReason,
    pub(super) at: Instant,
    pub(super) sampled_wait: Duration,
}

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

impl<P: Clone> Cooling<P> {
    pub(super) fn committed(&self) -> bool {
        self.level != 0 || !self.nominal().is_zero()
    }

    pub(super) fn idle(&self, now: Instant) -> Duration {
        self.until.map_or(Duration::ZERO, |end| {
            now.saturating_duration_since(end)
                .saturating_add(Duration::from_nanos(self.idle_ns.unsigned_abs()))
        })
    }

    pub(super) fn expired(&self, now: Instant, reset: Duration) -> bool {
        self.committed() && self.idle(now) >= reset
    }

    pub(super) fn nominal(&self) -> Duration {
        self.last_nominal
            .unwrap_or_else(|| Duration::from_millis(self.nominal_ms.unsigned_abs()))
    }

    /// When the wait ends, whether or not `network_changed` lets an attempt
    /// precede it.
    pub(super) fn end(&self) -> Option<Instant> {
        self.until.max(self.cut)
    }

    /// Ends the wait at `at` for one attempt.
    pub(super) fn end_early(&mut self, at: Instant) {
        end_early(&mut self.until, &mut self.cut, at);
    }

    pub(super) fn active(&self, now: Instant) -> Option<Instant> {
        self.until.filter(|&end| end > now)
    }

    pub(super) fn escalate(
        &mut self,
        settings: Backoff,
        now: Instant,
        point: P,
        reason: CooldownReason,
        short_drops: Option<ShortDropPolicy>,
        age: impl Fn(&P) -> Duration,
    ) -> Duration {
        let mut nominal = settings.next_nominal(self.nominal());
        if reason == CooldownReason::ShortDrop
            && let Some(policy) = short_drops
        {
            let drops = policy.drops.get();
            self.short.retain(|point| age(point) < policy.window);
            self.short.push(point.clone());
            self.short.drain(..self.short.len().saturating_sub(drops));
            if self.short.len() == drops {
                nominal = nominal.max(policy.wait);
            }
        }

        if reason == CooldownReason::Rejected {
            nominal = settings.max;
        }
        let sampled_wait = settings.wait(nominal);

        {
            self.level = self.level.saturating_add(1);
        }
        self.nominal_ms = millis(nominal);
        self.last_nominal = Some(nominal);
        self.point = point;
        self.idle_ns = 0;
        self.until = Some(crate::util::saturating_deadline(now, sampled_wait));
        self.cut = None;
        sampled_wait
    }
}

pub(super) fn millis(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

/// A private key has a single cooling history and a minimum inter-attempt pace.
#[cfg(feature = "blocking")]
pub(crate) struct PrivateRetry {
    settings: Backoff,
    cooling: Cooling<Option<Instant>>,
    pace: Option<Instant>,
    cadence: RecoveryCadence,
    hard_retry: Option<Instant>,
}

#[cfg(feature = "blocking")]
impl PrivateRetry {
    pub(crate) fn new(settings: Backoff) -> Self {
        Self {
            settings,
            cooling: Cooling::default(),
            pace: None,
            cadence: RecoveryCadence::default(),
            hard_retry: None,
        }
    }

    pub(crate) fn deadline(&self, now: Instant, missing: bool) -> Option<Instant> {
        let soft = if missing {
            self.cadence.retry_at
        } else {
            self.pace.max(self.cooling.active(now))
        };
        soft.max(self.hard_retry).filter(|&end| end > now)
    }

    pub(crate) fn attempt_ended(
        &mut self,
        result: &crate::AttemptResult,
        (started, now): (Instant, Instant),
        missing: bool,
    ) {
        if result.reason == crate::AttemptReason::Confirmed || !missing {
            self.cadence = RecoveryCadence::default();
        } else if result.id.0 != 0 && result.candidate_failed() {
            let sample = crate::backoff::random_fraction();
            self.cadence
                .advance((started, now), RECOVERY_BACKOFF, sample);
        }
    }

    pub(crate) fn success(&mut self, attempt: Instant) {
        self.pace = self.pace.max(Some(crate::util::saturating_deadline(
            attempt,
            self.settings.wait(self.settings.min),
        )));
    }

    pub(crate) fn failure(&mut self, now: Instant, reason: CooldownReason) {
        if self.cooling.expired(now, HEALTH_RESET) {
            self.cooling = Cooling::default();
        }
        self.cooling
            .escalate(self.settings, now, Some(now), reason, None, |point| {
                point.map_or(Duration::MAX, |at| now.saturating_duration_since(at))
            });
    }

    fn recovered(&mut self, since: Instant, now: Instant) -> bool {
        if now.saturating_duration_since(since) >= HEALTH_RESET
            && self.cooling.point.is_none_or(|failure| failure <= since)
        {
            self.cooling = Cooling::default();
            true
        } else {
            false
        }
    }
}

/// Counts one handshake and each subsequent service fault for a member.
#[derive(Default)]
#[cfg(feature = "blocking")]
pub(crate) struct PrivateMember {
    joined: Option<Instant>,
    last_fault: u64,
    active_fault: bool,
    healthy_since: Option<Instant>,
    reset: bool,
}

#[cfg(feature = "blocking")]
pub(crate) struct MemberHealth {
    pub(crate) joined: Option<Instant>,
    pub(crate) fault: Option<crate::PipeHealthChange>,
    pub(crate) settled: bool,
    recovered: bool,
}

#[cfg(feature = "blocking")]
impl MemberHealth {
    pub(crate) fn from_pipes<D: super::handle::Driver>(
        pipes: &[super::handle::Pipe<D>],
        infos: &[crate::PipeStats],
        joined: Option<Instant>,
    ) -> Self {
        let fault = pipes
            .iter()
            .filter_map(super::handle::Pipe::last_health_fault)
            .max_by_key(|change| change.seq);
        let settled = infos
            .iter()
            .all(|info| info.ended_at.is_none() && info.health.settled());
        let serves = |info: &crate::PipeStats| info.ended_at.is_none() && info.peer_attached;
        let recovered = infos.iter().all(|info| {
            serves(info) && info.health.send.recovered() && info.health.receive.recovered()
        });
        if !settled {
            for (pipe, info) in pipes.iter().zip(infos) {
                if serves(info) && !info.health.ending() && !info.health.settled() {
                    pipe.observe_stability();
                }
            }
        }
        Self {
            joined,
            fault,
            settled,
            recovered,
        }
    }
}

#[cfg(feature = "blocking")]
impl PrivateMember {
    pub(crate) fn established(joined: Instant) -> Self {
        Self {
            joined: Some(joined),
            ..Self::default()
        }
    }

    pub(crate) fn observe(
        &mut self,
        retry: &mut PrivateRetry,
        now: Instant,
        started: Instant,
        health: MemberHealth,
    ) {
        if self.joined.is_none()
            && let Some(joined) = health.joined
        {
            self.joined = Some(joined);
            retry.success(started);
        }
        if let Some(fault) = health.fault.filter(|fault| fault.seq > self.last_fault) {
            self.last_fault = fault.seq;
            if !self.active_fault {
                let reason = if self
                    .joined
                    .is_some_and(|joined| fault.at.saturating_duration_since(joined) < DROP_WINDOW)
                {
                    CooldownReason::ShortDrop
                } else {
                    CooldownReason::LateDrop
                };
                retry.failure(now, reason);
                if let Some(event) = fault.physical_failure {
                    retry.hard_retry = retry.hard_retry.max(event.retry_at);
                }
                self.active_fault = true;
                self.healthy_since = None;
                self.reset = false;
            }
        }
        if health.recovered {
            self.active_fault = false;
        }
        if health.settled {
            let since = *self.healthy_since.get_or_insert(now);
            if !self.reset {
                self.reset = retry.recovered(since, now);
            }
        } else {
            self.healthy_since = None;
            self.reset = false;
        }
    }
}

#[cfg(test)]
mod cadence_tests {
    use super::*;

    #[test]
    fn full_jitter_includes_both_ends() {
        let now = Instant::now();
        let backoff = Backoff {
            jitter: 1.0,
            ..RECOVERY_BACKOFF
        };
        for (sample, want) in [(0.0, 0), (0.5, 500), (1.0, 1000)] {
            let mut c = RecoveryCadence::default();
            c.advance((now, now), backoff, sample);
            assert_eq!(c.nominal, Duration::from_secs(1));
            assert_eq!(c.sampled, Duration::from_millis(want));
            assert_eq!(c.retry_at, now.checked_add(c.sampled));
        }
    }

    /// Pipes lost one after another soon after they joined: the first loss
    /// adds no wait, then the distances grow up to the window, also where
    /// unreachable peers are tried often. A pipe that lived longer than the
    /// wait is replaced at once, and pipes lost together are one round.
    #[test]
    fn accepted_and_lost_pipes_are_paced_by_round() {
        for max in [RECOVERY_BACKOFF.max, Duration::from_secs(2)] {
            let backoff = Backoff {
                jitter: 0.0,
                max,
                ..RECOVERY_BACKOFF
            };
            let window = Duration::from_secs(60);
            let lived = Duration::from_millis(10);
            let mut now = Instant::now();
            let mut run = None;
            assert_eq!(DropRun::lost(&mut run, now, lived, window, backoff), None);
            let mut waits = Vec::new();
            for _ in 0..16 {
                now += lived;
                let (nominal, wait) = DropRun::lost(&mut run, now, lived, window, backoff).unwrap();
                assert_eq!(wait + lived, nominal);
                // Another member of the same round, lost with it.
                assert_eq!(
                    DropRun::lost(&mut run, now, 2 * lived, window, backoff),
                    None
                );
                waits.push(nominal);
                now += wait;
            }
            assert!(waits.is_sorted(), "{waits:?}");
            assert_eq!(waits[0], backoff.min);
            assert_eq!(waits[15], backoff.max.max(window), "{waits:?}");
            now += Duration::from_secs(30);
            let long = backoff.max.max(window);
            assert_eq!(DropRun::lost(&mut run, now, long, window, backoff), None);
        }
    }
}
