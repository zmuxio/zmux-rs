//! What each pipe of a multipath session is known to serve: the evidence
//! that bytes sent after a stall arrive, the input that shows a pipe
//! receives, and the attachments a join may replace.

use std::time::{Duration, Instant};

use crate::proto::session::config::MAX_ONE_WAY_PROBE;
use crate::proto::session::pipes::{Attachment, InPipe, InState, OutPipe, OutState};
use crate::proto::session::{CoreEvent, Directions, Inherit, PipeFailure, SessionCore, State};

/// The one keep-alive of an idle period, which may be sent once more on
/// another pipe when its own stops serving.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum KeepAlive {
    /// None to repeat.
    #[default]
    Idle,
    /// The next request is the keep-alive.
    Requested,
    /// It went out on this pipe.
    Sent(u64),
}

/// No slot is left for a peer's join.
pub(super) struct Full;

impl SessionCore {
    // ---- evidence of service ---------------------------------------------------

    /// Whether the attachment may serve the session: the peer has it and no
    /// hold keeps its data back.
    pub(super) fn available(a: &Attachment) -> bool {
        a.peer_attached()
            && !a.unattached()
            && !a.held()
            && !a.out().is_some_and(OutPipe::active_held)
    }

    /// Whether the outbound pipe of `a` is known to deliver: ACTIVE,
    /// available, and not awaiting proof of a delivery after a stall.
    pub(in crate::proto::session) fn delivers(a: &Attachment) -> bool {
        Self::available(a)
            && !a.health().is_some_and(|h| h.exclusion.send)
            && a.out()
                .is_some_and(|o| o.takes_new_data() && !o.awaiting_proof())
    }

    fn receives(a: &Attachment) -> Option<&InPipe> {
        a.inp().filter(|p| {
            p.state() == InState::Open
                && Self::available(a)
                && !a.health().is_some_and(|h| h.exclusion.receive)
        })
    }

    /// Reviews which pipes serve, after a change of membership or of a
    /// pipe's state, and after an acknowledgement that may end a doubt.
    ///
    /// While a pipe is suspect, only an acknowledged byte sent after its
    /// stall began shows that another one delivers: an idle pipe may share
    /// the outage.
    pub(in crate::proto::session) fn review_service(&mut self, now: Instant) {
        if self.mp.is_none() || self.state == State::Closed {
            return;
        }
        let mut latest_in: Option<Instant> = None;
        let mut latest_out: Option<Instant> = None;
        let mut newest_stall: Option<Instant> = None;
        for a in self.atts.iter().filter(|a| Self::available(a)) {
            if let Some(p) = Self::receives(a).filter(|p| p.records() > 0) {
                latest_in = latest_in.max(Some(p.last_record()));
            }
            if a.health().is_some_and(|h| h.exclusion.send) {
                continue;
            }
            match a.out() {
                Some(o) if o.state() == OutState::Active => {
                    latest_out = latest_out.max(o.acked_sent());
                }
                Some(o) if o.state() == OutState::Suspect => {
                    newest_stall = newest_stall.max(o.stall_start());
                }
                _ => {}
            }
        }
        let stalled = |o: &OutPipe| newest_stall.is_some() && o.acked_sent() <= newest_stall;
        let proven = self.atts.iter().any(|a| {
            Self::available(a)
                && !a.health().is_some_and(|h| h.exclusion.send)
                && a.out()
                    .is_some_and(|o| o.may_carry() && !stalled(o) && o.returned())
        });
        let mut changed = false;
        for i in 0..self.atts.len() {
            let a = self.atts.at(i);
            let (id, attached) = (a.id(), a.peer_attached());
            let Some(o) = a.out() else {
                continue;
            };
            let active = o.state() == OutState::Active;
            let alternative = (o.state() == OutState::Suspect && latest_out > o.stall_start())
                .then_some(latest_out)
                .flatten();
            // Until a returned pipe delivered all it held, a proven one
            // serves, if there is any, and repeats what it still holds.
            let returning = proven && active && !o.returned();
            let awaiting = active && attached && (stalled(o) || returning);
            let was = o.returning();
            let o = self.atts.at_mut(i).out_mut().expect("present");
            o.set_alternative(alternative.is_some(), now);
            if was != returning {
                o.set_returning(returning);
                if returning {
                    self.reinject(id, now, true);
                } else {
                    self.restore_retained(id);
                }
            }
            if let Some(o) = self.out_mut(id)
                && o.awaiting_proof() != awaiting
            {
                o.set_awaiting_proof(awaiting);
                self.views_changed();
                if !awaiting {
                    self.ask_input(id, now);
                }
                self.sync_pipe_health(id);
                changed = true;
            }
        }
        if changed {
            self.advance_pick_generation();
            self.release_deferred_joins(now);
        }
        self.retry_keep_alive();
        self.prove_inbound(latest_in);
        self.review_relief();
    }

    /// An acknowledgement moved a pipe that awaits proof. One for bytes of
    /// before the stall can leave it idle without any: it is probed then as
    /// an idle sibling of a suspect pipe is.
    pub(super) fn review_proof(&mut self, id: u64, now: Instant) {
        let pending = |a: &Attachment| {
            Self::available(a)
                && !a.health().is_some_and(|h| h.exclusion.send)
                && a.out().is_some_and(OutPipe::awaiting_proof)
        };
        if !self.att(id).is_some_and(pending) {
            return;
        }
        self.review_service(now);
        if self.att(id).is_some_and(pending) {
            self.probe_idle(id, now);
        }
        self.check_standby_takeover();
        self.check_resume(now);
    }

    /// Probes pipe `id` unless it is not ACTIVE or has bytes that will show
    /// whether it delivers.
    fn probe_idle(&mut self, id: u64, now: Instant) {
        let idle = self.att(id).is_some_and(|a| {
            Self::available(a)
                && !a.health().is_some_and(|h| h.exclusion.send)
                && a.out()
                    .is_some_and(|o| o.takes_new_data() && o.oldest_unacked_eliciting().is_none())
        });
        if idle && let Some(o) = self.out_mut(id) {
            o.want_ping(now);
        }
    }

    /// A pipe became suspect: its idle siblings may share the outage.
    pub(super) fn probe_siblings(&mut self, now: Instant) {
        for i in 0..self.atts.len() {
            self.probe_idle(self.atts.at(i).id(), now);
        }
    }

    /// Probes a pipe that sends again according to acknowledgements on other
    /// pipes. They do not show that it still receives, the peer's answer on
    /// it does.
    pub(super) fn ask_input(&mut self, id: u64, now: Instant) {
        if let Some(a) = self.att_mut(id)
            && a.inp().is_some()
            && let Some(o) = a.out_mut()
            && o.unheard()
            && o.state() == OutState::Active
        {
            o.want_ping(now);
        }
    }

    // ---- input -----------------------------------------------------------------

    /// New bytes of a record, or a datagram, arrived on pipe `id`. It shows
    /// that the pipe receives, and neither that it delivers nor that the
    /// session is in use.
    pub(in crate::proto::session) fn receive_progress(&mut self, id: u64, now: Instant) {
        if self.mp.is_none() {
            return;
        }
        let Some(a) = self.att(id) else {
            return;
        };
        let replaceable = |core: &Self| {
            core.att(id)
                .and_then(|a| core.replaceable_at(a))
                .is_some_and(|at| at <= now)
        };
        let was = replaceable(self);
        let paused = a
            .out()
            .is_some_and(|o| o.state() == OutState::Suspect && self.input_paused(a, o, now));
        self.heard(id);
        let a = self.att_mut(id).expect("present");
        a.input_arrived(now);
        if paused && let Some(o) = a.out_mut() {
            o.input_was_paused();
        }
        if was && !replaceable(self) {
            self.push_event(CoreEvent::CapacityChanged);
        }
    }

    /// Whether a stalled pipe has received nothing for `T_suspect`.
    pub(super) fn input_paused(&self, a: &Attachment, o: &OutPipe, now: Instant) -> bool {
        a.input_at()
            .max(o.stall_start())
            .is_some_and(|from| now.saturating_duration_since(from) >= self.absolute_stall_limit(o))
    }

    /// Input arrived on pipe `id`: it receives.
    pub(super) fn heard(&mut self, id: u64) {
        if self.out_mut(id).is_some_and(OutPipe::heard) {
            self.push_event(CoreEvent::CapacityChanged);
        }
    }

    /// How long an inbound pipe may be silent before another one's record
    /// shows that the silence is its own.
    pub(super) fn inbound_interval(&self) -> Duration {
        let live = self.atts.iter().filter(|a| a.in_live()).count();
        let live = u32::try_from(live).unwrap_or(u32::MAX);
        MAX_ONE_WAY_PROBE.saturating_add(Duration::from_millis(125).saturating_mul(live))
    }

    /// The latest record of an available inbound pipe is of `latest`. It
    /// isolates the silence of an inbound-only pipe once that one missed a
    /// whole probe interval; the first such record counts.
    fn prove_inbound(&mut self, latest: Option<Instant>) {
        let interval = self.inbound_interval();
        let mut next: Option<Instant> = None;
        for i in 0..self.atts.len() {
            let a = self.atts.at_mut(i);
            let Some(until) = a
                .inp()
                .filter(|p| p.state() == InState::Open)
                .and_then(|p| p.last_progress().checked_add(interval))
                .filter(|_| a.out().is_none())
            else {
                continue;
            };
            let isolated = latest.filter(|&at| at > until);
            a.set_isolated(isolated);
            if isolated.is_none() {
                next = Some(next.map_or(until, |n| n.min(until)));
            }
        }
        self.mp_mut().inbound_proof = next;
    }

    /// A complete record arrived on pipe `id`.
    pub(super) fn inbound_record(&mut self, id: u64, now: Instant) {
        let interval = self.inbound_interval();
        let a = self.att_mut(id).expect("present");
        let mut again = None;
        if a.out().is_none() && a.isolated().is_some() {
            a.set_isolated(None);
            again = now.checked_add(interval);
        }
        let receives = self.att(id).is_some_and(|a| Self::receives(a).is_some());
        let mp = self.mp_mut();
        mp.inbound_proof = mp.inbound_proof.into_iter().chain(again).min();
        // An ordinary record looks at no other pipe.
        if receives && mp.inbound_proof.is_some_and(|at| now > at) {
            self.prove_inbound(Some(now));
        }
    }

    // ---- the keep-alive --------------------------------------------------------

    /// Sends the keep-alive once more when its pipe became suspect or is
    /// gone and another one is known to deliver. The idle deadline stays.
    fn retry_keep_alive(&mut self) {
        let KeepAlive::Sent(pipe) = self.mp().keep_alive else {
            return;
        };
        if !matches!(self.state, State::Active | State::Draining)
            || self
                .out_ref(pipe)
                .is_some_and(|o| !matches!(o.state(), OutState::Suspect | OutState::Failed))
        {
            return;
        }
        let next = self.control_pipe(None).filter(|&next| next != pipe);
        if !next
            .and_then(|next| self.att(next))
            .is_some_and(Self::delivers)
        {
            return;
        }
        self.mp_mut().keep_alive = KeepAlive::Idle;
        if self.ping.outstanding.is_some() {
            self.ping_expired();
        }
        self.ping.request_pending = true;
    }

    /// Whether the idle timeout suspends the session: resume is in use, no
    /// outbound pipe is known to deliver, and none has a dead timeout of its
    /// own, which would decide how long a stall may last.
    pub(in crate::proto::session) fn idle_suspends(&self) -> bool {
        self.mp.as_deref().is_some_and(super::mpath::Mp::resume)
            && !self.atts.iter().any(|a| {
                !a.held()
                    && a.out().filter(|o| o.is_live()).is_some_and(|o| {
                        let (_, dead) = if o.state() == OutState::Suspect {
                            o.held_detection()
                        } else {
                            o.detection()
                        };
                        dead != crate::DeadTimeout::Auto || Self::delivers(a)
                    })
            })
    }

    // ---- coverage --------------------------------------------------------------

    /// What the health of `a` covers, held or not, and what of it has
    /// settled. A pipe that is known to send again through acknowledgements
    /// on other pipes still has to show that it receives.
    pub(in crate::proto::session) fn attachment_coverage(
        &self,
        a: &Attachment,
    ) -> (Directions, Directions) {
        let Some(health) = self.pipe_health(crate::proto::session::PipeId(a.id())) else {
            return (Directions::NONE, Directions::NONE);
        };
        let (covered, stable) = crate::proto::session::health::covered_directions(&health);
        if covered == Directions::BOTH && a.unheard() {
            return (Directions::SEND, stable.difference(Directions::RECEIVE));
        }
        (covered, stable)
    }

    /// The coverage of the attachments `counts` selects. Service returns in
    /// both directions only with a pipe known to receive.
    pub(in crate::proto::session) fn coverage_of(
        &self,
        mut counts: impl FnMut(&Attachment) -> bool,
    ) -> (Directions, Directions) {
        let (mut covered, mut stable) = (Directions::NONE, Directions::NONE);
        let mut heard = false;
        for a in &self.atts {
            // A held attachment serves no direction.
            if a.held() || !counts(a) {
                continue;
            }
            let (own, settled) = self.attachment_coverage(a);
            covered = covered.union(own);
            stable = stable.union(settled);
            heard |= own.contains(Directions::RECEIVE) && !a.unheard();
        }
        if covered == Directions::BOTH && !heard {
            return (Directions::SEND, stable.difference(Directions::RECEIVE));
        }
        (covered, stable)
    }

    // ---- slots -----------------------------------------------------------------

    /// The slots taken by unretired attachments of one joiner. A join that
    /// replaces an attachment shares its slot until one of them is gone.
    pub(in crate::proto::session) fn occupied_slots(&self, local: bool) -> usize {
        self.atts
            .iter()
            .filter(|a| {
                a.joiner_local() == local
                    && !a.unattached()
                    && !a.deferred()
                    && a.replaces().is_none_or(|old| self.att(old).is_none())
            })
            .count()
    }

    /// The free slots for joins of our own, less than none while the cap is
    /// below what is attached.
    pub(super) fn local_slots(&self) -> i64 {
        signed(self.join_cap(true)) - signed(self.occupied_slots(true))
    }

    /// The joins of our own that bring `provide` which fit in free slots or
    /// in those of attachments they replace.
    pub(super) fn reclaimable_slots(&self, provide: Directions) -> usize {
        let (_, replaceable) = self.replacement_slots(true, provide);
        usize::try_from(self.local_slots() + signed(replaceable)).unwrap_or(0)
    }

    /// The attachment a join that brings `provide` replaces first, and how
    /// many distinct ones a batch of such joins could. Only the joiner gives
    /// up a live attachment; the acceptor reclaims failed ones on its own.
    pub(super) fn replacement_slots(
        &self,
        local: bool,
        provide: Directions,
    ) -> (Option<u64>, usize) {
        let claimed = |id| self.atts.iter().any(|a| a.replaces() == Some(id));
        let serves_receive = |a: &Attachment| {
            !a.held() && self.attachment_coverage(a).0.contains(Directions::RECEIVE)
        };
        let brings_receive = provide.contains(Directions::RECEIVE);
        let receivers = if local {
            let receivers = self.atts.iter();
            receivers
                .filter(|a| serves_receive(a) && !claimed(a.id()))
                .count()
        } else {
            0
        };
        let mut given_up = 0;
        let mut slots = 0;
        let mut best = None;
        for a in &self.atts {
            if a.joiner_local() != local
                || a.unattached()
                || a.deferred()
                || a.joining_local()
                || a.out().is_some_and(OutPipe::active_held)
                || a.graceful_shutdown_pending()
                || local && a.held()
                || claimed(a.id())
            {
                continue;
            }
            // Failed ones first, the oldest the peer knows of before others.
            let rank = if !a.out_live() && !a.in_live() {
                (u8::from(!a.abandon_acked()), None, a.seq())
            } else {
                if !local || self.replaceable_at(a).is_none_or(|at| at > self.now) {
                    continue;
                }
                if serves_receive(a) {
                    if receivers == 1 && !brings_receive {
                        continue;
                    }
                    given_up += 1;
                }
                let silent = a.input_at() <= a.out().and_then(OutPipe::stall_start);
                (2 + u8::from(!silent), a.last_progress(), a.seq())
            };
            slots += 1;
            if best.is_none_or(|(least, _)| rank < least) {
                best = Some((rank, a.id()));
            }
        }
        // A batch that only sends cannot promise away every receiver.
        if !brings_receive && receivers > 0 && given_up == receivers {
            slots -= 1;
        }
        (best.map(|(_, id)| id), slots)
    }

    /// When a join of ours may replace `a` although it has not failed: at
    /// once when nothing arrived since its stall began. An acknowledgement
    /// can be late behind a download, so a pipe with newer input first has to
    /// be quiet for `T_suspect` or, while nothing covers sending, stalled for
    /// `T_fail` and for twice the lag proven lately.
    pub(super) fn replaceable_at(&self, a: &Attachment) -> Option<Instant> {
        let o = a
            .out()
            .filter(|o| o.state() == OutState::Suspect && a.joiner_local() && a.peer_attached())?;
        let stall = o.stall_start()?;
        let Some(input) = a.input_at().filter(|&at| at > stall) else {
            return Some(stall);
        };
        let quiet = input.checked_add(self.absolute_stall_limit(o))?;
        if quiet <= self.now {
            return Some(quiet);
        }
        let fail = self.stall_fail_limit(o, o.held_detection().0);
        let stalled = stall.checked_add(
            o.ack_lag()
                .map_or(fail, |lag| fail.max(lag.saturating_mul(2))),
        );
        match stalled.filter(|&at| at < quiet) {
            Some(at) if !self.coverage_of(|_| true).0.contains(Directions::SEND) => Some(at),
            _ => Some(quiet),
        }
    }

    /// When the choice of what to replace is to be made again for `a`.
    /// The suspicion itself announces a silent pipe.
    pub(super) fn replace_due(&self, a: &Attachment) -> Option<Instant> {
        let o = a.out()?;
        let stall = o.stall_start()?;
        a.input_at().filter(|&at| at > stall)?;
        let at = self.replaceable_at(a)?;
        (o.announced() != Some(at)).then_some(at)
    }

    /// The time [`Self::replace_due`] gave has come.
    pub(super) fn announce_replaceable(&mut self, id: u64, now: Instant) {
        let at = self.att(id).and_then(|a| self.replaceable_at(a));
        if let Some(o) = self.out_mut(id) {
            o.announce(at);
        }
        self.push_event(CoreEvent::CapacityChanged);
        self.release_deferred_joins(now);
    }

    /// Whether the local join `id`, held until now, may go. It names an
    /// attachment to replace only when no slot is free: here or, for a
    /// missing direction, at the peer, which shows by refusing the last
    /// join. `recovery`: the controller restores a direction within the
    /// steady attachments and leaves the headroom to planned changes, which
    /// would be blocked if the old pipe recovered.
    pub(super) fn admit_join(&mut self, id: u64, recovery: bool) -> bool {
        let Some(a) = self.att(id) else {
            return false;
        };
        let room = self.local_slots();
        if self.slot_awaited(a, room) {
            return false;
        }
        let provide = Directions::from_halves(a.out().is_some(), a.inp().is_some());
        let missing = provide.difference(self.coverage_of(|_| true).0) != Directions::NONE;
        let over_steady = self.steady_used() > self.steady_target();
        let refused = self.mp().join_backoff.refused;
        if !a.held()
            && (room <= 0 || (recovery && over_steady || refused) && missing)
            && let (Some(old), slots) = self.replacement_slots(true, provide)
            && room + signed(slots) > 0
        {
            self.att_mut(id).expect("present").replace(old);
            return true;
        }
        room > 0
    }

    /// Whether the waiting join `a` leaves the slots there are to others:
    /// to waiting joins that bring a direction nothing covers, when `a`
    /// brings none. One that could not start anyway keeps no slot from it.
    fn slot_awaited(&self, a: &Attachment, room: i64) -> bool {
        let missing = Directions::BOTH.difference(self.coverage_of(|_| true).0);
        if missing == Directions::NONE {
            return false;
        }
        // The slots a join can use, and whether it restores a direction. A
        // held one serves none and replaces nothing.
        let slots = |a: &Attachment| {
            if a.held() {
                return (room, false);
            }
            let provide = Directions::from_halves(a.out().is_some(), a.inp().is_some());
            let (_, replaceable) = self.replacement_slots(true, provide);
            let restores = provide.difference(missing) != provide;
            (room + signed(replaceable), restores)
        };
        let (own, restores) = slots(a);
        if restores {
            return false;
        }
        let first = self
            .atts
            .iter()
            .filter(|other| other.deferred() && other.id() != a.id())
            .map(slots)
            .filter(|&(usable, restores)| restores && usable > 0)
            .count();
        first > 0 && own <= signed(first)
    }

    /// The slot of a peer's join that offers to replace `replaces`, by the
    /// state of the moment: an attachment it takes the place of, or none for
    /// a free slot. No live attachment but the named one is given up.
    pub(super) fn peer_slot(&self, replaces: Option<u64>) -> Result<Option<u64>, Full> {
        let full = self.occupied_slots(false) >= self.join_cap(false);
        if full && let (Some(failed), _) = self.replacement_slots(false, Directions::NONE) {
            return Ok(Some(failed));
        }
        let named = replaces.filter(|&old| {
            self.atts.iter().all(|a| a.replaces() != Some(old))
                && self.att(old).is_some_and(|a| {
                    !a.joiner_local()
                        && !a.unattached()
                        && !a.out().is_some_and(OutPipe::active_held)
                })
        });
        if named.is_none() && full {
            return Err(Full);
        }
        Ok(named)
    }

    /// The peer uses the new attachment `id`: what it replaces goes, whether
    /// or not it recovered meanwhile.
    pub(super) fn commit_replacement(&mut self, id: u64, now: Instant) {
        let Some(old) = self.att_mut(id).and_then(Attachment::take_replaces) else {
            return;
        };
        let Some(o) = self.att(old) else {
            return;
        };
        // Its records arrived after all. Without their lag a saturated
        // download would move to a new pipe at every T_fail.
        let lags = o
            .out()
            .filter(|o| o.state() == OutState::Active)
            .and_then(OutPipe::ack_lags);
        if let (Some(lags), Some(o)) = (lags, self.out_mut(id)) {
            o.inherit_lags(lags);
        }
        if let Some(a) = self.att_mut(old) {
            a.set_replaced_by(id);
        }
        self.displace(old, now);
        self.after_pipe_change(now);
    }

    /// Retires an attachment at once, without `PIPE_ABANDON`.
    fn displace(&mut self, id: u64, now: Instant) {
        if self.att(id).is_some_and(|a| !a.failed()) {
            self.fail_attachment(id, PipeFailure::Aborted, now);
        }
        self.discard(id, now);
    }

    /// Retires a failed attachment whose `PIPE_ABANDON` is not needed.
    pub(super) fn discard(&mut self, id: u64, now: Instant) {
        if let Some(i) = self.att_index(id) {
            self.atts.at_mut(i).drop_abandon();
            self.retire_at_index(i, now);
        }
    }

    // ---- limits ----------------------------------------------------------------

    /// `T_fail` for the stall cost `cost` under the suspect floor `floor`.
    pub(super) fn fail_limit(cost: Duration, floor: Duration) -> Duration {
        Duration::from_secs(2)
            .max(floor)
            .max(cost.saturating_mul(8))
    }

    /// `T_dead` for the stall cost `cost`, the suspect floor `floor` and the
    /// dead timeout in force; `None` while a stall never ends a pipe.
    pub(super) fn dead_limit(
        &self,
        cost: Duration,
        floor: Duration,
        setting: crate::DeadTimeout,
    ) -> Option<Duration> {
        let dead = match setting {
            crate::DeadTimeout::Off => return None,
            crate::DeadTimeout::After(timeout) => timeout,
            crate::DeadTimeout::Auto => {
                let idle = self
                    .idle_timeout()
                    .unwrap_or(crate::proto::session::DEFAULT_MAX_IDLE_TIMEOUT);
                Self::fail_limit(cost, floor).max(idle / 2)
            }
        };
        Some(dead.max(floor).max(cost.saturating_mul(2)))
    }

    /// When the silence of an inbound pipe without an outbound half ends it.
    pub(super) fn silence_due(&self, a: &Attachment) -> Option<Instant> {
        let p = a.inp()?;
        if p.state() != InState::Open
            || a.out().is_some()
            || a.health().is_some_and(|h| h.exclusion.receive)
        {
            return None;
        }
        let live = || self.atts.outs().filter(|o| o.is_live());
        let srtt = live()
            .map(|o| o.est().srtt)
            .max()
            .unwrap_or(crate::proto::session::pipes::INITIAL_RTT);
        let mad = self.mp().peer_mad();
        let cost = live()
            .map(|o| o.est().pto(mad))
            .max()
            .unwrap_or_else(|| crate::proto::session::estimator::initial_pto(mad));
        let limit = self.inbound_interval()
            + Duration::from_secs(2)
                .max(srtt * 2)
                .max(p.gap().saturating_sub(MAX_ONE_WAY_PROBE));
        let liveness = &self.config.scheduling.liveness;
        let own = a.own_liveness();
        let floor = match own.suspect_floor {
            Inherit::Set(floor) => floor,
            Inherit::Session => liveness.suspect_floor,
        };
        let setting =
            super::mpath::dead_timeout_of(liveness, own.dead_timeout, a.carrier_reports_failure());
        let dead = self
            .dead_limit(cost, floor, setting)
            .map(|dead| dead.max(limit));
        let record = p.last_progress();
        let quiet = a.input_at().map_or(record, |at| at.max(record));
        let Some(isolated) = a.isolated() else {
            return quiet.checked_add(dead?);
        };
        let fail = Self::fail_limit(cost, floor);
        let normal = quiet.checked_add(limit.min(Duration::from_secs(20)))?;
        let last = dead.and_then(|dead| record.checked_add(dead.max(fail)));
        let recovery = isolated.checked_add(fail).into_iter().chain(last).min()?;
        Some(normal.max(recovery))
    }
}

fn signed(slots: usize) -> i64 {
    i64::try_from(slots).unwrap_or(i64::MAX)
}
