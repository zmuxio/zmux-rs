//! Probation of an outbound pipe and the probation history of a path.

use std::time::{Duration, Instant};

/// Probation of an outbound pipe.
#[derive(Debug, Clone, Default)]
pub(super) struct Probation {
    /// When the current probation started (`None` when none runs).
    started: Option<Instant>,
    /// Its backoff exponent `k_p`.
    k: u32,
    /// Frozen for this return, even if another pipe fails.
    uptime: Option<Duration>,
    /// The probation history of a pipe of fate group 0 (others keep it
    /// per fate group).
    history: History,
    /// When the last probation probe was sent.
    ping: Option<Instant>,
    /// The start of the current ACTIVE period when it counts for the
    /// uptime cap: it began once the path had history.
    up_since: Option<Instant>,
}

impl Probation {
    /// In probation.
    pub(super) fn active(&self) -> bool {
        self.started.is_some()
    }

    /// When the current probation started, and its exponent.
    pub(super) fn current(&self) -> Option<(Instant, u32, Option<Duration>)> {
        self.started.map(|s| (s, self.k, self.uptime))
    }

    /// The pipe's own history (fate group 0).
    pub(super) fn history(&self) -> History {
        self.history
    }

    pub(super) fn history_mut(&mut self) -> &mut History {
        &mut self.history
    }

    /// Snapshot the path history at activation.
    pub(super) fn start(&mut self, history: History, enabled: bool, now: Instant) {
        self.k = history.k;
        self.uptime = history.u_max();
        self.started = enabled.then_some(now);
        self.ping = None;
        self.up_since = history.trouble.then_some(now);
    }

    /// The probation was disabled: one in progress ends now; whether one
    /// was.
    pub(super) fn cancel(&mut self) -> bool {
        if self.started.take().is_some() {
            self.ping = None;
            return true;
        }
        false
    }

    /// The probation ended when due.
    pub(super) fn end(&mut self) {
        self.started = None;
    }

    /// The pipe became suspect: a probation in progress ends, and so does
    /// the ACTIVE period. Whether it was in probation, and when the period
    /// began if it counts for the uptime cap.
    pub(super) fn suspected(&mut self) -> (bool, Option<Instant>) {
        (self.started.take().is_some(), self.up_since.take())
    }

    /// The attachment failed: whether it was in probation, and when the
    /// ACTIVE period it ends began if it counts for the uptime cap.
    pub(super) fn failed(&mut self) -> (bool, Option<Instant>) {
        (self.active(), self.up_since.take())
    }

    /// A probation probe is due every `every`: whether one goes now.
    pub(super) fn probe(&mut self, every: Duration, now: Instant) -> bool {
        if self.ping.is_none_or(|t| now >= t + every) {
            self.ping = Some(now);
            return true;
        }
        false
    }

    /// When the next probation probe is due, every `every`.
    pub(super) fn next_probe(&self, every: Duration, now: Instant) -> Instant {
        self.ping.map_or(now, |t| t + every)
    }
}

/// The probation history of a pipe, or of a non-zero fate group and
/// direction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct History {
    /// The backoff exponent k of the next probation.
    k: u32,
    /// When the last probation ended, and the 10 x base window after it.
    ended: Option<(Instant, Duration)>,
    /// A suspicion or failure in a probation or within 10 x base after one:
    /// the next probation raises k.
    pending: bool,
    /// The path has history: a pipe of it has been suspect or has failed
    /// (the 1 s floor of the base applies).
    trouble: bool,
    /// Last two qualifying ACTIVE periods, newest first.
    uptime: [Option<Duration>; 2],
}

impl History {
    /// The largest backoff exponent.
    const MAX_K: u32 = 6;
    /// Bases after the end of a probation within which a suspicion still
    /// raises k, and after which k returns to 0.
    const RECENT: u32 = 10;

    /// The path has history: a pipe of it has been suspect or has failed.
    pub(crate) fn trouble(&self) -> bool {
        self.trouble
    }

    /// `U_max`, while it is remembered.
    pub(crate) fn u_max(&self) -> Option<Duration> {
        self.uptime[0].max(self.uptime[1])
    }

    /// When the last probation ended.
    pub(crate) fn ended(&self) -> Option<(Instant, Duration)> {
        self.ended
    }

    /// A probation ended at `end`, with the backoff base `base`.
    pub(crate) fn probation_ended(&mut self, end: Instant, base: Duration) {
        self.ended = Some((end, base));
    }

    /// Whether `at` falls within 10 bases after the last probation ended.
    pub(crate) fn recent(&self, at: Instant) -> bool {
        // A base too large to add is recent for ever.
        self.ended.is_some_and(|(end, base)| {
            base.checked_mul(Self::RECENT)
                .and_then(|d| end.checked_add(d))
                .is_none_or(|until| at <= until)
        })
    }

    /// A suspicion or failure at `at`, `in_probation` or not, which ends
    /// an ACTIVE period that counts for the uptime cap when it began at
    /// `up_since`.
    pub(crate) fn trouble_at(
        &mut self,
        in_probation: bool,
        up_since: Option<Instant>,
        at: Instant,
    ) {
        self.decay(!in_probation, at);
        if self.trouble
            && let Some(from) = up_since
        {
            self.uptime = [Some(at.saturating_duration_since(from)), self.uptime[0]];
        }
        self.trouble = true;
        self.pending |= in_probation || self.recent(at);
        self.ended = None;
    }

    /// Consume pending trouble once and stop the healthy clock.
    pub(crate) fn begin(&mut self, now: Instant) -> Self {
        self.decay(true, now);
        self.ended = None;
        if std::mem::take(&mut self.pending) {
            self.k = (self.k + 1).min(Self::MAX_K);
        }
        *self
    }

    /// A full healthy interval forgets the floor as well as the backoff.
    pub(crate) fn decay(&mut self, quiet: bool, now: Instant) {
        if quiet && !self.pending && self.ended.is_some() && !self.recent(now) {
            *self = Self::default();
        }
    }

    /// Whether the history no longer matters at `now`: k is 0, nothing is
    /// pending, no probation ended within 10 bases, and the path never had
    /// trouble.
    pub(crate) fn quiet(&self, now: Instant) -> bool {
        self.k == 0 && !self.pending && !self.trouble && !self.recent(now)
    }
}
