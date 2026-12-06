//! Held attachments (MULTIPATH Section 9.1): the frame-class send gate,
//! the host's hold and release, the peer's hold, the frames a held
//! outbound direction carries, and the re-evaluation of session liveness
//! a hold change triggers.
//!
//! An attachment is held while either end holds it (`hold_local` or
//! `hold_peer` of its [`TierState`](crate::proto::session::pipes::TierState)).
//! A held pipe is live but not *serving*: it is excluded from the usable
//! class, the control order, coverage, suspension and resumption, and it
//! carries only the frames [`SendClass::HeldAllowed`] names.

use std::time::{Duration, Instant};

use crate::proto::frame::Frame;
use crate::proto::session::output::Records;
use crate::proto::session::pipes::{Attachment, OutPipe, OutState};
use crate::proto::session::{CoreEvent, PipeError, PipeId, SessionCore};

/// The class of an outbound frame for the send gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::proto::session) enum SendClass {
    /// STREAM (new data, FIN, retransmission, reinjection), the first
    /// batch, DATAGRAM originals and copies, prefix and shaping data.
    Data,
    /// Every other session frame.
    Control,
    /// What a held outbound direction may carry: `PIPE_PING`, the
    /// `PIPE_ACK` answering this attachment's `PIPE_PING`, this
    /// attachment's `PIPE_STATUS` and `PIPE_ABANDON`, `CONNECTION_CLOSE`
    /// (SPEC Section 6.5) and PADDING.
    HeldAllowed,
}

impl SendClass {
    /// The class of `frame` placed on the outbound pipe of attachment
    /// `pipe`; `answers_ping`: a `PIPE_ACK` answers a `PIPE_PING` that
    /// arrived on this attachment.
    pub(in crate::proto::session) fn of(frame: &Frame<'_>, pipe: u64, answers_ping: bool) -> Self {
        match frame {
            Frame::PipePing | Frame::Padding(_) | Frame::ConnectionClose(_) => Self::HeldAllowed,
            Frame::PipeAck(_) if answers_ping => Self::HeldAllowed,
            Frame::PipeStatus(f) if f.pipe_id == pipe => Self::HeldAllowed,
            Frame::PipeHold(f) if f.pipe_id == pipe => Self::HeldAllowed,
            Frame::PipeAbandon(f) if f.pipe_id == pipe => Self::HeldAllowed,
            Frame::Stream(_) | Frame::Datagram(_) => Self::Data,
            _ => Self::Control,
        }
    }
}

/// The send gate (rule S1a): whether a frame of `class` may go on an
/// outbound direction, `held` or not. The S1 row of the pipe's state is
/// checked by the caller; on a held direction only
/// [`SendClass::HeldAllowed`] passes.
#[inline]
pub(in crate::proto::session) const fn may_send(held: bool, class: SendClass) -> bool {
    !held || matches!(class, SendClass::HeldAllowed)
}

/// Who holds an attachment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct HoldSource {
    /// The local host holds it.
    pub local: bool,
    /// The peer holds it.
    pub peer: bool,
}

impl HoldSource {
    /// From (local, peer).
    pub(crate) const fn of((local, peer): (bool, bool)) -> Self {
        Self { local, peer }
    }

    /// Whether anyone holds it.
    #[must_use]
    pub const fn any(self) -> bool {
        self.local || self.peer
    }
}

impl SessionCore {
    /// Whether holding attachments is negotiated (`zmux_pipe_hold` from both
    /// ends, with multipath).
    #[must_use]
    pub fn hold_negotiated(&self) -> bool {
        self.features.pipe_hold
    }

    /// Who holds attachment `pipe`; `None` for an unknown pipe.
    #[must_use]
    pub fn pipe_hold(&self, pipe: PipeId) -> Option<HoldSource> {
        let a = self.att(pipe.0).filter(|a| !a.unattached())?;
        let (local, peer) = a.tier().hold_sources();
        Some(HoldSource { local, peer })
    }

    /// Holds or releases attachment `pipe` for the local host (MULTIPATH
    /// Section 9.1). A hold or release is sent as `PIPE_STATUS` (Status 2,
    /// or the underlying request on release); repeating the current value
    /// changes nothing. Only the peer releases its own hold.
    ///
    /// Holding the last serving attachment is accepted: the session then
    /// suspends when resume is in use, and otherwise closes with
    /// `NO_VIABLE_PATH`.
    ///
    /// # Errors
    ///
    /// [`PipeError::NotNegotiated`] when hold is not negotiated (nothing
    /// changes), [`PipeError::UnknownPipe`] for an unknown pipe.
    pub fn set_pipe_hold(&mut self, pipe: PipeId, hold: bool) -> Result<(), PipeError> {
        if !self.features.pipe_hold {
            return Err(PipeError::NotNegotiated);
        }
        let i = self
            .att_index(pipe.0)
            .filter(|&i| !self.atts.at(i).unattached())
            .ok_or(PipeError::UnknownPipe)?;
        let before = self.atts.at(i).tier().hold_sources();
        if !self.atts.at_mut(i).tier_mut().set_hold_local(hold) {
            return Ok(());
        }
        // A join not sent yet carries the hold in its Hello; otherwise a
        // PIPE_STATUS does, when the peer has an outbound direction.
        let requested = !self.atts.at(i).deferred() && self.atts.at(i).inp().is_some();
        if requested {
            self.atts.at_mut(i).tier_mut().request();
        }
        if hold {
            self.enter_hold(i, requested);
        } else {
            self.unsettle_hold(i);
        }
        self.hold_changed(i, before);
        Ok(())
    }

    // ---- settled holds -----------------------------------------------------
    //
    // The local hold of an attachment has settled once the peer applied it
    // and every stream record sent on the pipe was acknowledged or
    // reinjected: the peer then sends nothing new on it. The peer applied it
    // when it acknowledged the `PIPE_STATUS` carrying the hold (or a later
    // one), when a join held from its Hello was confirmed, or when the
    // attachment has no inbound direction left (no peer outbound to stop).
    // `check_hold_settled` is the one evaluation, run wherever an input
    // changes. Nothing is reinjected for it: data in flight settles through
    // the acknowledgements or the suspect and failure paths.

    /// Starts a new local hold of attachment `i`: one more generation,
    /// carried by the latest `PIPE_STATUS` (`requested`) or by the Hello of
    /// a join.
    pub(in crate::proto::session) fn enter_hold(&mut self, i: usize, requested: bool) {
        let seq = if requested {
            self.atts.at(i).tier().seq()
        } else {
            0
        };
        let settle = self.atts.at_mut(i).hold_settle_mut();
        settle.generation += 1;
        settle.status_seq = seq;
        settle.peer_applied = false;
        settle.settled = false;
    }

    /// The hold of attachment `i` was released: its settling ends.
    fn unsettle_hold(&mut self, i: usize) {
        let settle = self.atts.at_mut(i).hold_settle_mut();
        settle.peer_applied = false;
        settle.settled = false;
    }

    /// An attachment on its way out (failed, abandoned, retired, or its
    /// join's confirmation failed and the peer's attachment was discarded):
    /// its hold settles no more. The API's exit list, no other condition.
    fn hold_ending(a: &Attachment) -> bool {
        a.failed()
            || a.peer_discarded()
            || a.unattached()
            || a.abandoning()
            || a.out().is_some_and(|o| {
                matches!(
                    o.state(),
                    OutState::Draining | OutState::Failed | OutState::Closed
                )
            })
    }

    /// Settles the local hold of attachment `id` once its conditions hold.
    pub(in crate::proto::session) fn check_hold_settled(&mut self, id: u64) {
        let Some(a) = self.att(id) else {
            return;
        };
        let settle = *a.hold_settle();
        if !a.tier().hold_sources().0 || settle.settled || Self::hold_ending(a) {
            return;
        }
        let applied = settle.peer_applied
            || a.inp()
                .is_none_or(|p| p.state() == crate::proto::session::InState::Ended);
        if !applied || a.out().is_some_and(OutPipe::stream_pending) {
            return;
        }
        let held_by = HoldSource::of(a.tier().hold_sources());
        let settle = self.att_mut(id).expect("present").hold_settle_mut();
        settle.peer_applied = true;
        settle.settled = true;
        self.push_event(CoreEvent::PipeHoldSettled {
            pipe: PipeId(id),
            held_by,
        });
    }

    /// The peer acknowledged our `PIPE_STATUS` `seq` of attachment `id`: it
    /// applied the hold that status or an earlier one carried.
    pub(in crate::proto::session) fn hold_status_acked(&mut self, id: u64, seq: u64) {
        let Some(a) = self.att_mut(id) else {
            return;
        };
        if !a.tier().hold_sources().0 || seq < a.hold_settle().status_seq {
            return;
        }
        a.hold_settle_mut().peer_applied = true;
        self.check_hold_settled(id);
    }

    /// Our join `id` was confirmed: a hold its Hello carried is applied by
    /// the peer.
    pub(in crate::proto::session) fn hold_joined(&mut self, id: u64) {
        let Some(a) = self.att_mut(id) else {
            return;
        };
        if a.tier().hold_sources().0 && a.hold_settle().status_seq == 0 {
            a.hold_settle_mut().peer_applied = true;
        }
        self.check_hold_settled(id);
    }

    /// Evaluates every local hold again after a suspension ended,
    /// conclusions from before it not carried over: the peer applies the
    /// hold anew through a new `PIPE_STATUS`.
    pub(in crate::proto::session) fn hold_resumed(&mut self) {
        let ids: Vec<usize> = (0..self.atts.len())
            .filter(|&i| {
                let a = self.atts.at(i);
                a.tier().hold_sources().0 && !Self::hold_ending(a)
            })
            .collect();
        for i in ids {
            let id = self.atts.at(i).id();
            let settle = self.atts.at_mut(i).hold_settle_mut();
            settle.peer_applied = false;
            settle.settled = false;
            if self
                .atts
                .at(i)
                .inp()
                .is_some_and(|p| p.state() != crate::proto::session::InState::Ended)
            {
                self.atts.at_mut(i).tier_mut().request();
                let seq = self.atts.at(i).tier().seq();
                self.atts.at_mut(i).hold_settle_mut().status_seq = seq;
            }
            self.check_hold_settled(id);
        }
    }

    /// Whether the local hold of attachment `pipe` settled. `generation` is
    /// the hold the caller waits for, 0 on its first call; the result is the
    /// current one.
    ///
    /// # Errors
    ///
    /// [`PipeError::NotHeld`] for a hold not in force or of another
    /// generation, [`PipeError::Failed`] for an attachment that failed,
    /// [`PipeError::UnknownPipe`] for one that is going away or unknown, and
    /// [`PipeError::SessionLost`] once the session ended.
    pub fn hold_settled(&self, pipe: PipeId, generation: u64) -> Result<(u64, bool), PipeError> {
        if let Some(e) = self.lost() {
            return Err(PipeError::SessionLost(e));
        }
        let a = self
            .att(pipe.0)
            .filter(|a| !a.unattached())
            .ok_or(PipeError::UnknownPipe)?;
        if a.failed() {
            return Err(PipeError::Failed(
                a.failure()
                    .unwrap_or(crate::proto::session::PipeFailure::Aborted),
            ));
        }
        if Self::hold_ending(a) {
            return Err(PipeError::UnknownPipe);
        }
        let settle = a.hold_settle();
        if !a.tier().hold_sources().0 || generation != 0 && generation != settle.generation {
            return Err(PipeError::NotHeld);
        }
        Ok((settle.generation, settle.settled))
    }

    /// After the hold sources of attachment `i` changed from `before`:
    /// the event, the pipe views, takeover and the session's liveness, in
    /// the same step.
    pub(in crate::proto::session) fn hold_changed(&mut self, i: usize, before: (bool, bool)) {
        let a = self.atts.at(i);
        let after = a.tier().hold_sources();
        if after == before {
            return;
        }
        let pipe = PipeId(a.id());
        let held = after.0 || after.1;
        self.views_changed();
        self.push_event(CoreEvent::PipeHold {
            pipe,
            held,
            held_by: HoldSource {
                local: after.0,
                peer: after.1,
            },
        });
        self.check_standby_takeover();
        let now = self.now;
        self.after_pipe_change(now);
        self.check_hold_settled(pipe.0);
    }

    /// Reports the hold a new attachment `pipe` came with (a Hello with
    /// Status 2), if any, as its first `PipeHold`.
    pub(in crate::proto::session) fn report_hold(&mut self, pipe: u64) {
        let Some(a) = self.att(pipe) else {
            return;
        };
        let (local, peer) = a.tier().hold_sources();
        if local || peer {
            self.push_event(CoreEvent::PipeHold {
                pipe: PipeId(pipe),
                held: true,
                held_by: HoldSource::of((local, peer)),
            });
        }
    }

    /// The probe period of a held outbound direction: `standby_probe`, or
    /// its default when standby probing is off (it never turns off for a
    /// held pipe).
    pub(in crate::proto::session) fn held_probe(&self) -> Duration {
        self.config
            .standby_probe()
            .unwrap_or(crate::proto::session::DEFAULT_STANDBY_PROBE)
    }

    /// A frame arrived on attachment `pipe`: on a held attachment, one that
    /// a held direction does not carry (the peer sent it before the hold
    /// took effect there) is processed as on any other and only counted.
    pub(in crate::proto::session) fn note_held_arrival(&mut self, pipe: u64, frame: &Frame<'_>) {
        if SendClass::of(frame, pipe, true) != SendClass::HeldAllowed
            && self.att(pipe).is_some_and(Attachment::held)
            && let Some(mp) = self.mp.as_deref_mut()
        {
            mp.counters.held_arrivals += 1;
        }
    }

    /// Whether held pipe `a` has frames to write: what
    /// [`SessionCore::write_held_frames`] would put on it.
    pub(in crate::proto::session) fn held_wants_write(
        &self,
        a: &Attachment,
        o: &OutPipe,
        now: Instant,
    ) -> bool {
        let id = a.id();
        if a.abandon_owed(true) || o.answers_ping() || self.ping_due(id, now) {
            return true;
        }
        self.control_pipe(None).is_none()
            && (a.abandon_to_write(true).is_some() || (!a.status_held() && a.tier().status_owed()))
    }

    /// The frames of a batch on held pipe `id`: its `PIPE_PING`, the
    /// `PIPE_ACK` answering a `PIPE_PING` that arrived on the attachment,
    /// and the attachment's own `PIPE_ABANDON` and `PIPE_STATUS` when no
    /// serving pipe carries control frames. Every frame passes the gate.
    pub(in crate::proto::session) fn write_held_frames(
        &mut self,
        id: u64,
        w: &mut Records<'_>,
        now: Instant,
    ) {
        debug_assert!(may_send(true, SendClass::of(&Frame::PipePing, id, false)));
        self.write_pipe_ping(id, w, now);
        let pair = self.out_ref(id).is_some_and(OutPipe::answers_ping);
        if pair {
            self.write_pipe_ack(id, w, now);
        } else if let Some(o) = self.out_mut(id) {
            // Only the answer to a probe goes here; snapshots go on the
            // serving pipes.
            o.no_first_snapshot();
        }
        let elsewhere = self.control_pipe(None).is_some();
        if !elsewhere || self.att(id).is_some_and(|a| a.abandon_owed(true)) {
            self.write_abandon(w, Some(id));
        }
        if !elsewhere
            && let Some(i) = self.att_index(id)
            && !self.atts.at(i).status_held()
        {
            self.write_status(i, w);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::frame::{
        ConnectionClose, MaxData, Padding, PipeAbandon, PipeAck, PipeHold, PipeStatus,
        PipeStatusValue,
    };

    #[test]
    fn held_gate_admits_only_the_keepalive_list() {
        let status = |pipe| {
            Frame::PipeStatus(PipeStatus {
                pipe_id: pipe,
                sequence: 1,
                status: PipeStatusValue::Available,
                priority: 0,
            })
        };
        let hold = |pipe| Frame::PipeHold(PipeHold::new(pipe, 2, 0));
        let abandon = |pipe| {
            Frame::PipeAbandon(PipeAbandon {
                pipe_id: pipe,
                error_code: 0,
            })
        };
        let ack = Frame::PipeAck(PipeAck::new(&[]));
        let close = Frame::ConnectionClose(ConnectionClose {
            application: false,
            error_code: 0,
            frame_type: 0,
            reason: b"",
        });
        let allowed = [
            (Frame::PipePing, false),
            (Frame::Padding(Padding { len: 3 }), false),
            (close, false),
            (ack.clone(), true),
            (status(2), false),
            (hold(2), false),
            (abandon(2), false),
        ];
        for (f, answers) in &allowed {
            let class = SendClass::of(f, 2, *answers);
            assert_eq!(class, SendClass::HeldAllowed, "{f:?}");
            assert!(may_send(true, class));
            assert!(may_send(false, class));
        }
        let refused = [
            ack,
            status(4),
            hold(4),
            abandon(4),
            Frame::MaxData(MaxData { maximum: 1 }),
            Frame::QxPing(crate::proto::frame::QxPing {
                response: false,
                sequence: 1,
            }),
        ];
        for f in &refused {
            let class = SendClass::of(f, 2, false);
            assert_ne!(class, SendClass::HeldAllowed, "{f:?}");
            assert!(!may_send(true, class));
            assert!(may_send(false, class));
        }
        assert!(!may_send(true, SendClass::Data));
        assert!(!may_send(true, SendClass::Control));
    }
}
