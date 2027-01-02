//! One attempt on a key, from its reservation to its end or until the cache
//! stops it for another one.
//!
//! An attempt that is not answered in the usual time goes on, but holds the
//! key no longer: a recovery or an open may start another one beside it, and
//! the first to succeed wins.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use super::outage::{OutageJournal, OutageLog};
use super::table::{Removal, Table};
use super::{
    CacheOutcome, CarrierCache, CarrierObservation, CarrierRetryAfter, CooldownReason, Entry,
    HostGates, Key, NetworkChange, RetryMetrics, StartKind, Write,
};
use crate::driver::capacity_change::{OpenerAdmission, RetryAdmission};
use crate::driver::controller::domain::{StartOpportunities, StartOpportunity, Work};
use crate::driver::handle::Driver;

/// What an attempt has come to. The cache writes it under the entries lock;
/// its owner follows it.
#[derive(Clone, Copy, Debug, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about one attempt"
)]
pub(in crate::driver) struct Progress {
    /// The opener's entry.
    pub(super) began: Option<Instant>,
    /// It began before the cooldown's end.
    pub(super) early: bool,
    /// Its answer is, so it holds the key no longer.
    pub(in crate::driver) overdue: bool,
    /// The cache ended it for another one.
    pub(in crate::driver) stopped: bool,
    /// It has drawn the pause of later opens.
    pub(super) paused: bool,
    /// `network_changed` let it start.
    pub(super) granted: bool,
    /// `network_changed` came after it: it holds the key no longer, and its
    /// failure says nothing about the candidate now.
    pub(in crate::driver) outdated: bool,
}

impl Progress {
    /// Whether its failure draws no recovery wait: one was drawn when it
    /// became overdue, or `network_changed` came after it.
    const fn paced(&self) -> bool {
        self.overdue || self.outdated
    }
}

#[derive(Debug)]
pub(super) struct AttemptTicket {
    handshake_recorded: AtomicBool,
    replies: Mutex<(usize, Option<Instant>)>,
    key: Key,
    start: StartKind,
    reserved: Instant,
    progress: watch::Sender<Progress>,
}

impl AttemptTicket {
    pub(super) fn new(key: Key, start: StartKind, attachments: usize, reserved: Instant) -> Self {
        Self {
            handshake_recorded: AtomicBool::new(false),
            replies: Mutex::new((attachments, None)),
            key,
            start,
            reserved,
            progress: watch::Sender::new(Progress::default()),
        }
    }

    pub(super) fn progress(&self) -> Progress {
        *self.progress.borrow()
    }

    fn set(&self, change: impl FnOnce(&mut Progress)) {
        self.progress.send_modify(change);
    }

    /// The handshake succeeded: it is evidence of the network as it is.
    pub(super) fn succeeded(&self) {
        self.set(|p| (p.outdated, p.early) = (false, false));
    }

    /// Whether the attempt still has to draw the pause after its failure:
    /// once, and not if `network_changed` ended the pauses before it.
    pub(super) fn takes_pause(&self) -> bool {
        let progress = self.progress();
        if progress.paused || progress.outdated {
            return false;
        }
        self.set(|p| p.paused = true);
        true
    }

    /// Takes back that the attempt preceded the cooldown's end.
    pub(super) fn end_early(&self) {
        self.set(|p| p.early = false);
    }

    /// `network_changed` came after the attempt; whether it has to end for
    /// one on the new network. One that an earlier call let start goes on,
    /// so that frequent calls do not keep every attempt from its end.
    pub(super) fn outdate(&self) -> bool {
        let progress = self.progress();
        if progress.began.is_none() {
            return false;
        }
        self.set(|p| p.outdated = true);
        !progress.granted
    }

    /// Frees the key at once, whether or not the opener heeds it.
    pub(super) fn stop(self: &Arc<Self>, entries: &mut Table) -> bool {
        let stopped = entries.end_attempt(&self.key, self);
        if stopped {
            self.set(|p| p.stopped = true);
        }
        stopped
    }
}

#[derive(Clone)]
pub(in crate::driver) struct AttemptStart {
    cache: CarrierCache,
    ticket: Arc<AttemptTicket>,
    dial: Option<crate::driver::controller::DialGate>,
    /// The demand owner's opportunities on this key, which the start ends.
    opportunity: Option<StartOpportunities>,
    /// The permits it takes of the controller's domain.
    work: Option<Work>,
}

impl AttemptStart {
    pub(in crate::driver) fn progress(&self) -> Progress {
        self.ticket.progress()
    }

    /// When the attempt reserved its key.
    pub(in crate::driver) fn reserved(&self) -> Instant {
        self.ticket.reserved
    }

    /// Whether the attempt was admitted under another key than `key`.
    pub(in crate::driver) fn moved(&self, key: &str) -> bool {
        self.ticket.key.0 != key
    }

    /// Charges the outcome of the attempt to its key, once.
    pub(in crate::driver) fn handshake(&self, outcome: CacheOutcome, at: Option<Instant>) {
        self.handshake_journaled(outcome, at, None);
    }

    fn handshake_journaled(
        &self,
        outcome: CacheOutcome,
        at: Option<Instant>,
        journal: Option<&mut OutageJournal>,
    ) {
        if !self.ticket.handshake_recorded.swap(true, Ordering::Relaxed) {
            let _ = self.cache.update(
                &self.ticket.key,
                outcome,
                CarrierObservation {
                    at,
                    ..CarrierObservation::default()
                },
                Write {
                    journal,
                    attempt: Some(&self.ticket),
                    ..Write::new(true)
                },
            );
        }
    }

    pub(in crate::driver) fn start(&self) -> Result<(), RetryAdmission> {
        self.start_after(None, false)
    }

    /// Opener entry: the key's gates in their fixed order, with the
    /// session's Join refusal backoff (`refusal`) after the peer retry and
    /// the attempt's deadline (`expired`) after them all.
    pub(in crate::driver) fn start_after(
        &self,
        refusal: Option<Instant>,
        expired: bool,
    ) -> Result<(), RetryAdmission> {
        let now = self.cache.clock_domain().now();
        let mut entries = self.cache.entries_at(now);
        let Some(entry) = entries.touch(&self.ticket.key) else {
            return Err(RetryAdmission::Stale);
        };
        let mut result = self.check_start(entry, now, refusal);
        if result.is_ok() && expired {
            result = Err(RetryAdmission::Deadline);
        }
        if let Err(reason) = result {
            entry.suppress_start(
                self.current_opportunity().as_ref(),
                self.ticket.start,
                now,
                crate::control::ControllerBlock::from_admission(reason),
            );
            return Err(reason);
        }
        if let Some(opportunities) = &self.opportunity {
            entry.end_opportunity(&opportunities.identity());
        }
        let granted = entry.change.due;
        if granted {
            entry.change = NetworkChange {
                due: false,
                from: self.cache.least_distance(now),
            };
        }
        let early = entry.cooling.end().is_some_and(|end| now < end);
        self.ticket
            .set(|p| (p.began, p.early, p.granted) = (Some(now), early, granted));
        entry.metrics.attempted_starts = entry.metrics.attempted_starts.saturating_add(1);
        Ok(())
    }

    fn check_start(
        &self,
        entry: &Entry,
        now: Instant,
        refusal: Option<Instant>,
    ) -> Result<(), RetryAdmission> {
        if self.progress().began.is_some() || !entry.pins.has_attempt(&self.ticket) {
            return Err(RetryAdmission::Stale);
        }
        CarrierCache::key_gates(
            entry,
            now,
            self.ticket.start,
            HostGates {
                refusal: refusal.filter(|&until| now < until),
                ..HostGates::of(self.dial.as_ref(), self.ticket.start, now)
            },
        )?;
        entry.busy(self.ticket.start, Some(&self.ticket))
    }

    fn current_opportunity(&self) -> Option<StartOpportunity> {
        self.opportunity
            .as_ref()
            .map(|starts| starts.opportunity(&self.ticket.key, 0))
    }

    pub(in crate::driver) fn suppress(&self, reason: crate::control::ControllerBlock) {
        let opportunity = self.current_opportunity();
        let now = self.cache.clock_domain().now();
        self.cache
            .entries()
            .use_entry(&self.ticket.key)
            .suppress_start(opportunity.as_ref(), self.ticket.start, now, reason);
    }

    /// The attempt of an open reached its own limit, which is no fault of
    /// the candidate and cools nothing. It paces later opens.
    pub(in crate::driver) fn timed_out(&self) {
        let now = self.cache.clock_domain().now();
        if self.progress().began.is_some() {
            self.cache
                .entries_at(now)
                .use_entry(&self.ticket.key)
                .pause_after(Some(&self.ticket), &self.cache.0.config, now);
        }
    }

    pub(in crate::driver) fn sample(&self) -> f64 {
        (self.cache.0.config.recovery_sample)()
    }

    /// Waits until the attempt's answer is overdue: after the usual time,
    /// and early enough for another attempt to get as long before
    /// `deadline`.
    pub(in crate::driver) async fn until_overdue<D: Driver>(
        &self,
        deadline: &mut watch::Receiver<Instant>,
    ) {
        let clock = self.cache.clock_domain();
        let began = self.ticket.progress.subscribe();
        let began = { began }
            .wait_for(|p| p.began.is_some())
            .await
            .map(|p| p.began);
        let Ok(Some(began)) = began else {
            return std::future::pending().await;
        };
        let mut live = true;
        loop {
            let end = *deadline.borrow_and_update();
            let now = clock.now();
            let usual = self
                .cache
                .entries()
                .get(&self.ticket.key)
                .map_or(Duration::ZERO, Entry::usual);
            let mut due = now + end.saturating_duration_since(now) / 2;
            if !usual.is_zero() {
                due = due.min(crate::util::saturating_deadline(began, usual));
            }
            tokio::select! {
                biased;
                changed = deadline.changed(), if live => live = changed.is_ok(),
                () = crate::driver::deadline::sleep::<D>(clock, Some(due)) => return,
            }
        }
    }

    /// Whether the recovery that becomes overdue has a wait to draw.
    pub(in crate::driver) fn paces(&self) -> bool {
        matches!(self.ticket.start, StartKind::Recovery { .. }) && !self.progress().paced()
    }

    /// Ends the attempt's hold of its key. A recovery paces the next one as
    /// if it had failed, with `sample`.
    pub(in crate::driver) fn overdue(&self, at: Instant, sample: f64, outage: Option<&OutageLog>) {
        let commit = |journal: Option<&mut OutageJournal>| {
            let mut entries = self.cache.entries();
            let Some(entry) = entries
                .touch(&self.ticket.key)
                .filter(|entry| entry.pins.has_attempt(&self.ticket))
            else {
                return;
            };
            if self.ticket.start == StartKind::Open {
                entry.pause_after(Some(&self.ticket), &self.cache.0.config, at);
            } else if self.paces() {
                self.pace(entry, at, sample, journal);
            }
            self.ticket.set(|p| p.overdue = true);
            drop(entries);
            self.cache.notify();
        };
        match outage {
            Some(outage) => outage.with(false, commit),
            None => commit(None),
        }
    }

    /// Draws the recovery wait after this attempt, if a session waits.
    fn pace(
        &self,
        entry: &mut Entry,
        at: Instant,
        sample: f64,
        journal: Option<&mut OutageJournal>,
    ) {
        let Some(began) = self.progress().began.filter(|_| entry.pins.demand() != 0) else {
            return;
        };
        let before = entry.recovery;
        let backoff = self.cache.0.config.recovery_backoff;
        entry.recovery.advance((began, at), backoff, sample);
        self.cache.drew(entry);
        if let Some(journal) = journal {
            journal.recovery(&self.ticket.key, entry.id, before, entry.recovery);
        }
    }

    /// From half of the time until `deadline` the overdue attempt's permits
    /// go to a recovery or an open that lacks them.
    pub(in crate::driver) async fn offer_permits<D: Driver>(
        &self,
        deadline: &watch::Receiver<Instant>,
    ) {
        let end = *deadline.borrow();
        let half = self.ticket.reserved + end.saturating_duration_since(self.ticket.reserved) / 2;
        crate::driver::deadline::sleep::<D>(self.cache.clock_domain(), Some(half)).await;
        if let Some(work) = &self.work {
            work.offer(self.clone(), end);
        }
    }

    /// Waits until the cache ends the attempt for another one.
    pub(in crate::driver) async fn stopped(&self) {
        let mut progress = self.ticket.progress.subscribe();
        let _ = progress.wait_for(|p| p.stopped).await;
    }

    /// Ends the attempt for another one; whether it was still in progress.
    pub(in crate::driver) fn stop(&self) -> bool {
        let stopped = self.ticket.stop(&mut self.cache.entries());
        if stopped {
            self.cache.notify();
        }
        stopped
    }

    /// The candidate moves to another key and the attempt ends. If it comes
    /// back soon, as between two networks that take turns, its next attempt
    /// keeps the least distance from this one.
    pub(in crate::driver) fn leave(&self) {
        if let Some(began) = self.progress().began.filter(|_| self.in_progress()) {
            let from = self.cache.least_distance(began);
            self.cache.entries().use_entry(&self.ticket.key).change =
                NetworkChange { due: true, from };
        }
        self.stop();
    }

    pub(in crate::driver) fn record_refusal(&self, error: &std::io::Error) {
        self.record_refusal_at(error, self.cache.clock_domain().now());
    }

    fn record_refusal_at(&self, error: &std::io::Error, at: Instant) {
        let Some(delay) = CarrierRetryAfter::find(error) else {
            return;
        };
        let mut entries = self.cache.entries();
        if let Some(entry) = entries
            .get_mut(&self.ticket.key)
            .filter(|entry| entry.pins.has_attempt(&self.ticket))
        {
            entry.defer_until(crate::util::saturating_deadline(at, delay));
        }
        drop(entries);
        self.cache.notify();
    }

    pub(in crate::driver) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.ticket, &other.ticket)
    }

    pub(in crate::driver) fn in_progress(&self) -> bool {
        let entries = self.cache.entries();
        let entry = entries.get(&self.ticket.key);
        entry.is_some_and(|entry| entry.pins.has_attempt(&self.ticket))
    }

    fn finish(&self) {
        self.release_key();
        if let Some(work) = self.work.as_ref().filter(|_| self.progress().overdue) {
            work.withdraw(self);
        }
    }

    fn release_key(&self) {
        let mut entries = self.cache.entries();
        let key = &self.ticket.key;
        entries.touch(key);
        if !entries.end_attempt(key, &self.ticket) {
            return;
        }
        let entry = &entries[key];
        if !entry.pins.pinned()
            && !entry.has_snapshot_data()
            && entry.hard_retry.is_none()
            && entry.pause.is_none()
            && entry.change.from.is_none()
            && entry.metrics == RetryMetrics::default()
        {
            entries.remove(key, Removal::Empty);
        }
        drop(entries);
        self.cache.notify();
    }
}

impl OpenerAdmission for AttemptStart {
    fn start(&self, refusal: Option<Instant>, expired: bool) -> Result<(), RetryAdmission> {
        self.start_after(refusal, expired)
    }
    fn suppress(&self, reason: crate::control::ControllerBlock) {
        self.suppress(reason);
    }
    fn replied(&self, at: Instant) {
        let mut replies = self
            .ticket
            .replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if replies.0 == 0 {
            return;
        }
        replies.0 -= 1;
        replies.1 = Some(replies.1.map_or(at, |prior| prior.max(at)));
        if replies.0 == 0 {
            self.handshake(CacheOutcome::Usable, replies.1);
        }
    }
}

/// The attempt's place on its key, which its drop gives up.
pub(crate) struct AttemptPermit(AttemptStart);

impl AttemptPermit {
    pub(super) fn new(
        cache: &CarrierCache,
        ticket: Arc<AttemptTicket>,
        dial: Option<crate::driver::controller::DialGate>,
    ) -> Self {
        Self(AttemptStart {
            cache: cache.clone(),
            ticket,
            dial,
            opportunity: None,
            work: None,
        })
    }

    pub(in crate::driver) fn with_opportunity(mut self, opportunity: StartOpportunities) -> Self {
        self.0.opportunity = Some(opportunity);
        self
    }

    pub(in crate::driver) fn with_work(mut self, work: Work) -> Self {
        self.0.work = Some(work);
        self
    }

    pub(in crate::driver) fn start_handle(&self) -> AttemptStart {
        self.0.clone()
    }

    /// The peer accepted the attempt.
    pub(in crate::driver) fn confirm(&self) {
        let start = &self.0;
        let now = start.cache.clock_domain().now();
        if let Some(began) = start.progress().began
            && let Some(entry) = start.cache.entries_at(now).touch(&start.ticket.key)
            && entry.confirm_recovery(now, now.saturating_duration_since(began))
        {
            start.cache.notify();
        }
    }

    /// Linearizes the demand check with its cadence update while the session
    /// still owns the attempt. Sampling happens only after releasing both owners.
    pub(in crate::driver) fn commit_cadence(
        &self,
        reason: crate::AttemptReason,
        failed: bool,
        at: Instant,
        sample: Option<f64>,
        outage: Option<&OutageLog>,
    ) -> Result<(), AttemptStart> {
        let start = &self.0;
        let Some(began) = start.progress().began else {
            return Ok(());
        };
        // Lock order: the outage journal before the cache entries.
        let commit = |journal: Option<&mut OutageJournal>| {
            let mut entries = start.cache.entries();
            let Some(entry) = entries.touch(&start.ticket.key) else {
                return Ok(());
            };
            let before = entry.recovery;
            if reason == crate::AttemptReason::Confirmed {
                entry.confirm_recovery(at, at.saturating_duration_since(began));
            } else if failed && start.paces() && entry.pins.demand() != 0 {
                let Some(sample) = sample else {
                    return Err(start.clone());
                };
                start.pace(entry, at, sample, journal);
            }
            if before != entry.recovery {
                start.cache.notify();
            }
            Ok(())
        };
        match outage {
            Some(outage) => outage.with(false, commit),
            None => commit(None),
        }
    }

    #[cfg(test)]
    pub(in crate::driver) fn record_refusal(&self, error: &std::io::Error) {
        self.0.record_refusal(error);
    }

    pub(in crate::driver) fn settle(
        self,
        result: &crate::AttemptResult,
        at: Instant,
        outage: Option<&OutageLog>,
    ) {
        match outage {
            Some(outage) => {
                outage.with(false, |journal| self.settle_journaled(result, at, journal));
            }
            None => self.settle_journaled(result, at, None),
        }
    }

    fn settle_journaled(
        &self,
        result: &crate::AttemptResult,
        at: Instant,
        journal: Option<&mut OutageJournal>,
    ) {
        let start = &self.0;
        if start.progress().began.is_none() {
            return;
        }
        if let Some(error) = &result.open_error {
            start.record_refusal_at(error, at);
        }
        if result.candidate_failed() {
            let now = start.cache.owner_clock();
            if start.ticket.handshake_recorded.load(Ordering::Relaxed) {
                let mut entries = start.cache.entries();
                if let Some(entry) = entries.touch(&start.ticket.key) {
                    start.cache.attempt_failed(
                        &start.ticket.key,
                        entry,
                        CooldownReason::Attempt,
                        now,
                        (Some(&start.ticket), journal),
                    );
                }
            } else {
                start.handshake_journaled(CacheOutcome::Failed, Some(at), journal);
            }
            start.cache.notify();
        }
    }
}

impl Drop for AttemptPermit {
    fn drop(&mut self) {
        self.0.finish();
    }
}
