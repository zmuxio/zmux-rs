//! Pacing: the session's side of the carrier
//! queue limiter, which pipes it bounds, and the limiter's inputs from the
//! sends and acknowledgements of a pipe.

use std::time::{Duration, Instant};

use super::PipeId;
use super::SessionCore;
use super::estimator::AckSample;
use super::limiter::{AckEvent, GRANULARITY, Limiter, Params};
use super::pipes::OutPipe;
use super::rate::time_at;
use super::service::PACKET;
use crate::proto::params::{DEFAULT_ACK_THRESHOLD, DEFAULT_MAX_ACK_DELAY_MS};
use crate::util::saturating_deadline;

impl SessionCore {
    /// The limiter's view of the session: B, the peer's acknowledgement
    /// threshold and delay, `spread_chunk`.
    pub(super) fn pacing_params(&self) -> Params {
        let (threshold, max_ack_delay) = match self.peer_tp.as_ref() {
            Some(t) => (t.ack_threshold(), t.ack_delay()),
            None => (
                DEFAULT_ACK_THRESHOLD,
                Duration::from_millis(DEFAULT_MAX_ACK_DELAY_MS),
            ),
        };
        Params {
            budget: self.config.windows.latency_budget,
            threshold,
            max_ack_delay,
            chunk: self.config.scheduling.spread_chunk as u64,
        }
    }

    /// Whether the limiter bounds a pipe: one whose peer acknowledges it. It
    /// also paces the pipe when the carrier has neither a low-water mark nor
    /// an unsent count.
    pub(super) fn limits_pipes(&self) -> bool {
        self.acknowledged() && !configured!(false, self.config.test_hooks.unpaced)
    }

    pub(super) fn lane_coverage_changed(&mut self, id: u64, now: Instant) {
        if self.out_mut(id).is_some_and(|o| o.refresh_lane_counts(now)) {
            self.refresh_carrier_bound(id, now);
        }
    }

    /// Switch bounds without resetting the write or acknowledgement ledger.
    pub(super) fn refresh_carrier_bound(&mut self, id: u64, now: Instant) {
        let Some(out) = self.out_mut(id) else { return };
        out.set_gated(false);
        out.show_queue();
        self.set_pacing_deadline(id, None);
        self.refresh_limiter(id, now);
        self.quality_sample(id, now);
    }

    /// Decides again whether the limiter of pipe `id` holds it, and until
    /// when.
    pub(super) fn refresh_limiter(&mut self, id: u64, now: Instant) {
        let params = self.pacing_params();
        let Some(out) = self.out_mut(id).filter(|out| !out.writes_ended()) else {
            return;
        };
        let in_flight = out.limiter_in_flight();
        let deadline = out
            .limiter_parts()
            .and_then(|(limiter, est)| limiter.refresh(now, in_flight, est, &params));
        debug_assert!(deadline.is_none_or(|at| at > now));
        self.track_pace(id, deadline);
    }

    /// The release of the limiter's hold. A gated pipe keeps the re-check of
    /// its carrier.
    fn track_pace(&mut self, id: u64, deadline: Option<Instant>) {
        if !self.out_ref(id).is_some_and(OutPipe::gated) {
            self.set_pacing_deadline(id, deadline);
        }
    }

    /// Gives pipe `id` its limiter: with the first data, not for control
    /// traffic alone. What was measured before seeds it.
    fn limit_pipe(&mut self, id: u64, now: Instant) {
        let params = self.pacing_params();
        let ping = self.ping.latest.filter(|_| self.mp.is_none());
        let Some(out) = self.out_mut(id).filter(|out| out.limiter().is_none()) else {
            return;
        };
        let known = out.est().min_rtt().or(ping);
        out.limit(now);
        if let (Some(rtt), Some((limiter, est))) = (known, out.limiter_parts()) {
            limiter.ping_sample(now, rtt, est, &params);
            self.views_changed();
        }
    }

    /// The bytes of stream data, reinjection and copies pipe `id` may take
    /// now: the lesser of what the limiter and the bound of its carrier
    /// leave, `None` when it has neither.
    pub(super) fn pacing_room(&mut self, id: u64, now: Instant) -> Option<u64> {
        // Nothing was sent yet that a limiter bounds. It and the readings it
        // keeps are most of what an idle pipe would hold.
        let idle = self.streams.len() == 0
            && !self.datagrams_pending()
            && self.out_ref(id)?.limiter().is_none();
        if idle || !self.limits_pipes() {
            return self.backlog_room(id, now);
        }
        self.limit_pipe(id, now);
        let params = self.pacing_params();
        let out = self.out_ref(id)?;
        let room = out
            .limiter()?
            .room(now, out.limiter_in_flight(), out.est(), &params);
        Some(self.backlog_room(id, now).map_or(room, |n| n.min(room)))
    }

    /// The room of a backlog-bound carrier: the low-water mark less what it
    /// holds (its last unsent count plus the write calls in progress, which
    /// no count includes yet, so a stale count never lets it take more);
    /// `None` for any other carrier. Less than a packet is none. Without room
    /// the pipe is held until a re-check, when about half the mark should have
    /// drained at `R_p`; a lower count reported before then lifts it at once
    /// ([`SessionCore::set_pipe_unsent`]).
    pub(super) fn backlog_room(&mut self, id: u64, now: Instant) -> Option<u64> {
        let o = self.out_ref(id)?;
        if !o.backlog_bound() {
            return None;
        }
        let mark = self.notsent_lowat(PipeId(id));
        let (held, rate, gated) = (o.queued(), o.est().proven_rate(), o.gated());
        if held.saturating_add(PACKET) <= mark {
            if gated {
                self.out_mut(id)?.set_gated(false);
                self.set_pacing_deadline(id, None);
            }
            return Some(mark - held);
        }
        let wait = rate.map_or(GRANULARITY, |rate| {
            time_at(held.saturating_sub(mark / 2), rate).max(GRANULARITY)
        });
        self.out_mut(id)?.set_gated(true);
        self.set_pacing_deadline(id, Some(saturating_deadline(now, wait)));
        Some(0)
    }

    /// Feeds an acknowledgement of pipe `id` to its limiter, after the
    /// estimator took the samples: the one call per acknowledgement, from
    /// a multipath session's `PIPE_ACK` and from the single pipe's; then the
    /// quality reports judge the new estimates.
    pub(super) fn pace_ack(&mut self, id: u64, sample: &AckSample, now: Instant) {
        self.delivery_advance(id, sample, now);
        let p = self.pacing_params();
        let Some(i) = self.att_index(id) else {
            return;
        };
        let out = self.atts.at(i).out();
        let others_probe = out
            .and_then(OutPipe::limiter)
            .is_some_and(|l| l.check_due(now))
            && self.atts.iter().any(|a| {
                let limiter = a.out().and_then(OutPipe::limiter);
                a.id() != id && limiter.is_some_and(Limiter::probing)
            });
        let Some(out) = self
            .atts
            .at_mut(i)
            .out_mut()
            .filter(|out| !out.writes_ended())
        else {
            self.quality_sample(id, now);
            return;
        };
        if sample.round_end
            && let Some((_, est)) = out.limiter_parts()
        {
            est.settle_jitter(2 * p.chunk, now);
        }
        let (was, delays) = (out.held_by_limiter(), out.est().delays(now));
        let ev = AckEvent {
            sample,
            acked: out.acked(),
            sent: out.eliciting_end().max(out.acked()),
            in_flight: out.limiter_in_flight(),
            others_probe,
        };
        let deadline = out
            .limiter_parts()
            .and_then(|(limiter, est)| limiter.on_ack(now, &ev, est, &p));
        let (held, probing) = (
            out.held_by_limiter(),
            out.limiter().is_some_and(Limiter::probing),
        );
        let moved = out.est().delays(now) != delays;
        self.track_pace(id, deadline);
        if moved {
            self.views_changed();
        }
        // The writer may wait for its carrier and not see that a hold begins.
        if held && (!was || probing) && self.awaits_pipe(id) {
            self.held_with_data(id, now);
        }
        // The estimators and the limiter's rate bound took the
        // acknowledgement.
        self.quality_sample(id, now);
    }

    /// Charge the records actually handed to the carrier, after shaping.
    pub(super) fn pace_sent(&mut self, id: u64, batch: &super::TransmitBuf, now: Instant) {
        let p = self.pacing_params();
        let Some(out) = self.out_mut(id).filter(|out| !out.writes_ended()) else {
            return;
        };
        let sent = out.eliciting_end();
        if let Some((limiter, est)) = out.limiter_parts() {
            limiter.note_sent(sent);
            limiter.on_sent(now, batch.len() as u64, || batch.paced_bytes(), est, &p);
            self.refresh_limiter(id, now);
        }
    }

    /// Updates the pipe's only pacing appointment.
    pub(super) fn set_pacing_deadline(&mut self, id: u64, at: Option<Instant>) {
        if at.is_some() {
            self.pacing_timers.get_or_insert_default().set(id, at);
        } else if let Some(timers) = &mut self.pacing_timers {
            timers.set(id, None);
        }
    }

    /// The earliest moment a held pipe may send again.
    pub(super) fn pacing_deadline(&self) -> Option<Instant> {
        self.pacing_timers.as_deref()?.next()
    }

    /// Updates only pipes whose bucket was due for a refill.
    pub(super) fn pacing_timeout(&mut self, now: Instant) {
        if self.pacing_deadline().is_none_or(|at| at > now) {
            return;
        }
        while let Some((_, id)) = self.pacing_timers.as_mut().and_then(|q| q.take_due(now)) {
            if let Some(out) = self.out_mut(id)
                && out.gated()
            {
                // The re-check of a gated carrier: its next write opportunity
                // recomputes the room from a newer count.
                out.set_gated(false);
            }
            self.refresh_limiter(id, now);
        }
    }
}
