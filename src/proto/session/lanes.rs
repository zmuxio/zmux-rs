//! Lanes at the session level:
//! opening the lanes of outbound pipes and accepting the peer's, the ends
//! of lanes, and the placement of frames on the lanes of a pipe.
//!
//! A pipe is one pipe for everything else: its estimates, failure
//! detection and place in the scheduler see its cumulative
//! acknowledgement point (`pipes/lanes.rs`).
//!
//! The mode checks here are protocol rules: lanes of a pipe outside
//! multipath keep data on lane 0 until it is acknowledged, and an orderly
//! close waits for the other lanes.

use std::time::Instant;

use super::pipes::{
    Attachment, LaneEnd, LaneState, OutLane, OutLanes, OutPipe, OutState, SentFrame,
};
use super::tp::TpValues;
use super::{
    CarrierError, CoreEvent, LaneId, PipeEnd, SessionCore, SessionError, State, StreamKey,
};

use crate::proto::Error;
use crate::proto::frame::{Frame, FrameType};
use crate::proto::record::Framing;

/// What became of a lane the peer opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LaneAccept {
    /// The lane belongs to the pipe: feed its bytes, from its first, to
    /// [`SessionCore::receive`] and the other receive calls.
    Accepted,
    /// It names no pipe of the session with a live inbound direction:
    /// abort reading it and do nothing else.
    Refused,
    /// It breaks the rules of the peer's lanes: the session is closing
    /// with the error; abort reading it.
    Violation,
}

impl SessionCore {
    /// The Lane Key every `PIPE_LANE` toward this endpoint carries: the key by which a driver routes
    /// the streams the peer opens to the session, comparing it in constant
    /// time ([`crate::proto::keys::lane_key_eq`]).
    pub fn lane_key(&self) -> Option<[u8; 16]> {
        self.local_tp().lane_key
    }

    /// The carrier of the pipe's lane 0 offers lanes (or no longer): the
    /// adapter opens further streams of its connection on
    /// [`CoreEvent::OpenLane`].
    pub fn set_pipe_lanes(&mut self, pipe: super::PipeId, offered: bool) {
        if let Some(o) = self.out_mut(pipe.0) {
            o.set_lanes_offered(offered);
        }
    }

    /// The driver attached the stream of a lane it was asked to open with
    /// [`CoreEvent::OpenLane`]: its first record, `PIPE_LANE` alone, goes out
    /// with the next [`SessionCore::poll_transmit`] for it. `false` when the
    /// lane was not asked for (or no longer is).
    pub fn lane_opened(&mut self, lane: LaneId, framing: Framing, now: Instant) -> bool {
        self.tick(now);
        if self.state >= State::Closing {
            return false;
        }
        let attached = self
            .out_mut(lane.pipe.0)
            .is_some_and(|o| o.lane_attached(lane.lane.0, framing));
        if attached && let Some(at) = self.now.checked_add(self.config.join_wait()) {
            self.lane_open_timers
                .get_or_insert_default()
                .set(lane, Some(at));
        }
        attached
    }

    /// Whether inbound pipe `pipe` is OPEN:
    /// the session is established and not closing, and the pipe is
    /// attached, takes records and has not ended. A new stream on its
    /// carrier connection may be its lane.
    pub fn inbound_open(&self, pipe: super::PipeId) -> bool {
        matches!(
            self.state,
            State::Active | State::Draining | State::Suspended
        ) && self
            .att(pipe.0)
            .and_then(Attachment::inp)
            .is_some_and(|p| p.state() == super::InState::Open)
    }

    /// The copy lane of outbound pipe `pipe`, while it has one open.
    pub fn copy_lane(&self, pipe: super::PipeId) -> Option<u64> {
        self.out_ref(pipe.0)?.lanes()?.copy_lane()
    }

    /// The peer's `initial_max_streams_bidi`, once its parameters arrived: a
    /// stream carrier's lanes on this session are at most half of it.
    pub fn peer_initial_streams_bidi(&self) -> Option<u64> {
        self.peer_tp.as_ref().map(|t| t.streams_bidi)
    }

    /// The driver did not open lane `lane` this time, which is no refusal:
    /// a carrier that shares its stream credit with the application opens
    /// a lane only when it can at once. The
    /// writer asks again at its next chance.
    pub fn lane_unopened(&mut self, lane: LaneId, now: Instant) {
        self.tick(now);
        if let Some(o) = self.out_mut(lane.pipe.0) {
            o.lane_unopened(lane.lane.0, now);
        }
    }

    /// A new stream that the peer opened on the carrier connection of the
    /// pipe's lane 0, whose first record begins with `PIPE_LANE` naming this
    /// session's Lane Key, the pipe and the lane (the driver checked the key and the connection).
    /// Its bytes, from its first, go to the receive calls once it is accepted.
    pub fn accept_lane(&mut self, lane: LaneId, framing: Framing, now: Instant) -> LaneAccept {
        self.tick(now);
        let (pipe, number) = (lane.pipe.0, lane.lane.0);
        if self.state >= State::Closing || !self.att(pipe).is_some_and(Attachment::in_live) {
            return LaneAccept::Refused;
        }
        let ty = FrameType::PIPE_LANE.0;
        if self.peer_tp.is_none() || !self.features.lanes_in {
            // A frame of a feature not in use.
            self.protocol_error(
                Error::frame_encoding(ty, "lanes not available toward the receiver"),
                now,
            );
            return LaneAccept::Violation;
        }
        if number == 0 || number >= self.local_tp().max_lanes() {
            self.protocol_error(
                Error::protocol_violation(ty, "PIPE_LANE with a lane number out of range"),
                now,
            );
            return LaneAccept::Violation;
        }
        let max = self.local_tp().max_record_size();
        let Ok(grant) = self.reserve_work(super::pipes::InPipe::LANE_CONTROL as u64) else {
            return LaneAccept::Refused;
        };
        let added = self
            .inp_mut(pipe)
            .and_then(|p| p.add_lane(number, framing, max, now, grant));
        if added.is_none() {
            self.protocol_error(
                Error::protocol_violation(ty, "PIPE_LANE for a lane already open"),
                now,
            );
            return LaneAccept::Violation;
        }
        LaneAccept::Accepted
    }

    /// A frame of the first record of an inbound lane: `PIPE_LANE` naming
    /// the lane, then PADDING only.
    pub(super) fn on_lane_first_frame(&mut self, frame: &Frame<'_>) -> Result<(), Error> {
        let (id, li) = (self.rx, self.rx_lane);
        let key = self.lane_key();
        let Some(p) = self.inp_mut(id) else {
            return Ok(());
        };
        let number = p.lane_number(li);
        let eliciting = !matches!(frame, Frame::Padding(_));
        let first = p.frame_in(li, eliciting, false, false);
        let ty = frame.frame_type().0;
        match frame {
            Frame::PipeLane(f) if first => {
                if Some(f.lane_key) == key && f.pipe_id == id && f.lane == number {
                    Ok(())
                } else {
                    Err(Error::protocol_violation(
                        ty,
                        "PIPE_LANE does not name the lane it opens",
                    ))
                }
            }
            Frame::Padding(_) if !first => Ok(()),
            _ => Err(Error::protocol_violation(
                ty,
                "a lane's first record holds a frame other than PIPE_LANE and PADDING",
            )),
        }
    }

    // ---- ends of lanes ------------------------------------------------------------

    /// Lane `li` (not 0) of inbound pipe `pipe` ended.
    pub(super) fn inbound_lane_ended(&mut self, pipe: u64, li: usize, end: PipeEnd, now: Instant) {
        let Some(p) = self.inp_mut(pipe) else {
            return;
        };
        match p.lane_ended(li, matches!(end, PipeEnd::Eof)) {
            LaneEnd::Nothing => {}
            LaneEnd::Graceful => self.inbound_ended(pipe, end, true, now),
            LaneEnd::Failed => self.inbound_ended(pipe, end, false, now),
        }
    }

    /// Lane `n` (not 0) of outbound pipe `pipe` failed under us, or its
    /// stream ended or was reset: before it was confirmed it is refused,
    /// which costs the pipe nothing; after, the pipe failed.
    pub(super) fn outbound_lane_failed(
        &mut self,
        pipe: u64,
        n: u64,
        error: CarrierError,
        now: Instant,
    ) {
        let Some(o) = self.out_mut(pipe) else {
            return;
        };
        if o.refuse_lane(n) {
            self.cancel_lane_open(super::PipeId(pipe).lane(n));
            return;
        }
        let confirmed = o
            .lanes()
            .and_then(|l| l.get(n))
            .is_some_and(OutLane::confirmed);
        if let Some(l) = o.lanes_mut() {
            l.lane_closed(n);
        }
        if confirmed {
            self.outbound_failed(
                super::PipeId::new(pipe).lane(n),
                super::PipeFailure::Carrier(error),
                now,
            );
        }
    }

    /// A write call on lane `n` (not 0) of pipe `pipe` progressed or ended
    /// (each lane's writability is reported as for a
    /// pipe).
    pub(super) fn lane_write(&mut self, pipe: u64, n: u64, write: &super::PipeWrite, now: Instant) {
        self.tick(now);
        if write.end.is_none() {
            return;
        }
        if let Some(o) = self.out_mut(pipe) {
            o.lane_write(n, write.refused, now);
        }
    }

    // ---- opening lanes ----------------------------------------------------------

    /// Asks the driver for the next lane of outbound pipe `pipe` when one
    /// may be opened: the peer's Max Lanes
    /// allows it, its carrier offers lanes, lane 0 has an acknowledged
    /// position and no lane is unconfirmed or was refused.
    pub(super) fn request_lane(&mut self, pipe: u64) {
        let Some(max) = self.peer_tp.as_ref().map(TpValues::max_lanes) else {
            return;
        };
        if self.closing_for_lanes() || self.peer_lane_key().is_none() {
            return;
        }
        let now = self.now;
        if !self
            .out_ref(pipe)
            .is_some_and(|o| o.may_open_lane(max, now))
        {
            return;
        }
        let Ok(grant) = self.reserve_work(OutLanes::CONTROL as u64) else {
            return;
        };
        let o = self.out_mut(pipe).unwrap();
        let n = o.request_lane();
        o.lanes_mut().unwrap().fund_last(grant);
        self.push_event(CoreEvent::OpenLane(super::PipeId(pipe).lane(n)));
    }

    /// Whether the session's streams are delivered independently: it uses
    /// more than one pipe, or its pipe has lanes. A stream of such a
    /// session is a carrier whose lanes pay off.
    pub fn carries_independent_streams(&self) -> bool {
        self.atts.iter().filter(|a| a.out_live()).count() > 1
            || self.atts.iter().any(|a| {
                a.out().is_some_and(|o| o.lane_count() > 1)
                    || a.inp().is_some_and(|p| p.lane_count() > 1)
            })
    }

    /// The peer's Lane Key, which our `PIPE_LANE` frames carry, while lanes
    /// are available toward it.
    pub(super) fn peer_lane_key(&self) -> Option<[u8; 16]> {
        if !self.features.lanes_out {
            return None;
        }
        self.peer_tp.as_ref()?.lane_key
    }

    /// When an opening lane is due to be refused for not being confirmed
    /// within the handshake timeout.
    pub(super) fn lanes_deadline(&self) -> Option<Instant> {
        self.lane_open_timers.as_ref()?.next()
    }

    pub(in crate::proto::session) fn cancel_lane_open(&mut self, lane: LaneId) {
        if let Some(timers) = &mut self.lane_open_timers {
            timers.set(lane, None);
        }
    }

    pub(in crate::proto::session) fn cancel_pipe_lane_open(&mut self, pipe: u64) {
        if let Some(number) = self.out_ref(pipe).and_then(|out| out.lanes()?.opening()) {
            self.cancel_lane_open(super::PipeId(pipe).lane(number));
        }
    }

    /// Refuses the lanes not confirmed within the handshake timeout: the
    /// driver resets them.
    pub(super) fn lanes_timeouts(&mut self, now: Instant) {
        while let Some((_, lane)) = self
            .lane_open_timers
            .as_mut()
            .and_then(|timers| timers.take_due(now))
        {
            if self
                .out_mut(lane.pipe.0)
                .is_some_and(|o| o.refuse_lane(lane.lane.0))
            {
                self.push_event(CoreEvent::ResetLane(lane));
            }
        }
    }

    // ---- placement -------------------------------------

    /// The stream directions bound to a lane of `pipe`, with the lane.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn lane_bindings(&self, pipe: super::PipeId) -> Vec<(u64, StreamKey)> {
        self.out_ref(pipe.0)
            .and_then(OutPipe::lanes)
            .map(OutLanes::bindings)
            .unwrap_or_default()
    }

    /// The lane of outbound pipe `o` stream direction `key` writes on now:
    /// the lane it is bound to while its data there is unacknowledged;
    /// lane 0 for the directions that go there (urgent, or sent
    /// redundantly); else the confirmed data lane with the fewest bound
    /// directions, then the fewest unacknowledged bytes; lane 0 while
    /// there is none. A pipe without lanes is its lane 0.
    pub(super) fn lane_for(&self, o: &OutPipe, key: StreamKey) -> u64 {
        let Some(lanes) = o.lanes() else {
            return 0;
        };
        if let Some(n) = lanes.bound(key) {
            return n;
        }
        // A direction of the batch being built binds to its lane.
        if lanes.in_batch(key) {
            return self.tx_lane;
        }
        // Outside multipath a direction with data on lane 0 from before the
        // pipe had lanes stays there until it is acknowledged.
        if self.on_lane_zero(key) || (!self.is_multipath() && lanes.before_unacked()) {
            return 0;
        }
        lanes
            .iter()
            .filter(|&(n, _)| lanes.data_lane(n))
            .map(|(n, _)| (self.lane_load(lanes, n), lanes.unacked(n), n))
            .min()
            .map_or(0, |(_, _, n)| n)
    }

    /// Whether a direction that is not bound would need a data lane that
    /// the pipe does not have free: every data lane has a bound direction
    /// (or there is none), so the writer opens one.
    pub(super) fn wants_data_lane(&self, o: &OutPipe, key: StreamKey) -> bool {
        if self.on_lane_zero(key) {
            return false;
        }
        match o.lanes() {
            None => true,
            Some(lanes) => {
                lanes.bound(key).is_none()
                    && !lanes.in_batch(key)
                    && lanes
                        .iter()
                        .filter(|&(n, _)| lanes.data_lane(n))
                        .all(|(n, _)| self.lane_load(lanes, n) > 0)
            }
        }
    }

    /// The directions on lane `n`: those bound to it, and those of the
    /// batch being built for it, which bind to it once it is written.
    fn lane_load(&self, lanes: &OutLanes, n: u64) -> usize {
        let batch = if self.tx_lanes && self.tx_lane == n {
            lanes.batch_unbound()
        } else {
            0
        };
        lanes.bound_on(n) + batch
    }

    /// A closing session, its graceful flush included, opens no lane and
    /// waits for none: what is left goes on the lanes it has.
    fn closing_for_lanes(&self) -> bool {
        self.state >= State::Closing || self.close_flush.is_some()
    }

    /// Whether the writer may ask for another lane of `o` now.
    pub(super) fn may_request_lane(&self, o: &OutPipe) -> bool {
        !self.closing_for_lanes()
            && self.peer_lane_key().is_some()
            && self
                .peer_tp
                .as_ref()
                .is_some_and(|tp| o.may_open_lane(tp.max_lanes(), self.now))
            && self
                .write_domain()
                .is_none_or(|d| d.write_funding().room() >= OutLanes::CONTROL as u64)
    }

    /// Where direction `key` writes on `o` now ([`Self::lane_for`]), or
    /// that it waits:
    /// - a direction that does not belong on lane 0 but is bound there
    ///   stops writing on it once the pipe has a confirmed data lane; its
    ///   binding then ends with lane 0's acknowledgement and it moves;
    /// - an unbound direction whose lane already carries a direction (bound,
    ///   or in the batch being built) waits while the pipe opens a lane or
    ///   may open one (`open`: the writer asks for it now). Only when no
    ///   lane is free and none can be opened, or the session is closing,
    ///   does it share one.
    pub(super) fn lane_place(&self, o: &OutPipe, key: StreamKey) -> LanePlace {
        let n = self.lane_for(o, key);
        let Some(lanes) = o.lanes() else {
            return LanePlace::Lane(n);
        };
        if self.on_lane_zero(key) {
            return LanePlace::Lane(n);
        }
        let has_data_lane = lanes.iter().any(|(m, _)| lanes.data_lane(m));
        if n == 0 && lanes.bound(key) == Some(0) && has_data_lane {
            return LanePlace::Wait { open: false };
        }
        if !self.closing_for_lanes()
            && lanes.bound(key).is_none()
            && !lanes.in_batch(key)
            && self.lane_load(lanes, n) > 0
            && self.wants_data_lane(o, key)
        {
            let open = self.may_request_lane(o);
            if open || lanes.unconfirmed().is_some() {
                return LanePlace::Wait { open };
            }
        }
        LanePlace::Lane(n)
    }

    /// Notes that the batch being written carries a STREAM frame of `key`:
    /// it binds to the batch's lane while the pipe has lanes.
    #[inline]
    pub(super) fn note_lane_frame(&mut self, key: StreamKey) {
        if self.tx_lanes
            && let Some(l) = self.out_mut(self.tx).and_then(OutPipe::lanes_mut)
        {
            l.note(key);
        }
    }

    /// Whether this lane can start a data write before pacing.
    pub(super) fn lane_open(o: &OutPipe, n: u64) -> bool {
        if n == 0 {
            o.open() && o.write_idle()
        } else {
            o.lanes()
                .and_then(|l| l.get(n))
                .is_some_and(|l| l.state() == LaneState::Confirmed && !l.writes_ended() && l.open())
        }
    }

    // ---- the orderly close ---------------------------------

    /// Whether an orderly `CONNECTION_CLOSE` waits for a `PIPE_ACK` to
    /// cover the records it must not overtake ([`Self::close_covered`]).
    pub(super) fn close_waiting(&self) -> bool {
        self.close.as_ref().is_some_and(|c| c.wait.is_some())
    }

    /// Whether a `PIPE_ACK` covers the records `CONNECTION_CLOSE` must not
    /// overtake. Without multipath those on the lanes other than 0 of the
    /// pipe: the peer would otherwise discard data that a written FIN or
    /// reset counts as delivered. In a multipath session, whose peer closes
    /// on the first copy it reads and discards what arrives afterwards,
    /// those on every lane of every outbound pipe that has not failed, and
    /// first of all what a failed pipe carried: reinjected stream data, a
    /// FIN or a reset still to be written again counts as uncovered while
    /// a live pipe can carry it.
    pub(super) fn close_covered(&self) -> bool {
        // Once every inbound pipe has ended no acknowledgement can arrive:
        // nothing more becomes covered.
        if self.inbound_ended_everywhere() {
            return true;
        }
        if !self.is_multipath() {
            return self
                .out_ref(0)
                .and_then(OutPipe::lanes)
                .is_none_or(OutLanes::others_covered);
        }
        if self.reinjection_pending() && self.atts.outs().any(OutPipe::is_live) {
            return false;
        }
        self.atts
            .iter()
            .filter(|a| !a.failed())
            .filter_map(Attachment::out)
            .filter(|o| o.state() != OutState::Failed)
            .all(|o| {
                (o.zero_covered() && o.lanes().is_none_or(OutLanes::others_covered))
                    || self.replaced_stream_copies(o)
            })
    }

    /// An ACK of an earlier record can restore a suspect pipe. Check the
    /// stream ranges and FIN independently of the pipe's current state.
    fn replaced_stream_copies(&self, out: &OutPipe) -> bool {
        let mut replaced = false;
        for (_, frame) in out.retained_frames() {
            if let SentFrame::Stream {
                key, off, len, fin, ..
            } = frame
            {
                replaced = true;
                if let Some(send) = self.streams.send(key)
                    && !send.state.is_terminal()
                    && (send.first_unacked(off) < off + len || fin && !send.mp().fin_acked)
                {
                    return false;
                }
            } else if let SentFrame::Reset { key } = frame {
                replaced = true;
                if self
                    .streams
                    .send(key)
                    .is_some_and(|send| !send.state.is_terminal())
                {
                    return false;
                }
            }
        }
        replaced
    }

    /// Whether every inbound pipe has ended (also when there is none).
    pub(super) fn inbound_ended_everywhere(&self) -> bool {
        self.atts
            .iter()
            .filter_map(Attachment::inp)
            .all(|p| p.state() == super::InState::Ended)
    }

    /// Whether reinjected stream data, a FIN or a `RESET_STREAM` waits to
    /// be written again (multipath).
    pub(super) fn reinjection_pending(&self) -> bool {
        self.streams.keys().any(|k| {
            self.streams
                .send(k)
                .is_some_and(|s| !s.state.is_terminal() && (s.has_lost() || s.mp().reset_lost))
        })
    }

    /// During the close wait, whether multipath pipe `id` has transport
    /// work for lane 0: the pipe-layer frames (`PIPE_ACK` above all, which
    /// the peer's own close wait depends on), reinjected stream data, and on
    /// the control pipe a reset written again. Nothing new.
    pub(super) fn close_wait_owed(&self, id: u64) -> bool {
        let Some(a) = self.att(id) else {
            return false;
        };
        let Some(o) = a.out() else {
            return false;
        };
        if self.mp.is_none() || !o.is_live() {
            return false;
        }
        let now = self.now;
        if a.abandon_owed(true) || self.wants_pipe_ack(id, now) || self.ping_due(id, now, None) {
            return true;
        }
        let control = self.control_pipe(None) == Some(id);
        if control
            && (self.mp_control_pending()
                || self.streams.keys().any(|k| {
                    self.streams
                        .send(k)
                        .is_some_and(|s| s.mp().reset_lost && !s.state.is_terminal())
                }))
        {
            return true;
        }
        self.deferred_controls(id)
            || self.repair_destination(id)
                && o.is_writable()
                && self.reinject_room(id) > 0
                && self.reinjection_data_pending()
    }

    /// Whether reinjected stream data or a FIN waits to be written again.
    /// The streams themselves tell, not the scheduler's queue: a closing
    /// session schedules nothing.
    pub(super) fn reinjection_data_pending(&self) -> bool {
        self.close_wait_lost().is_some()
    }

    /// The first stream whose reinjected data or FIN waits to be written
    /// again during the close wait.
    pub(super) fn close_wait_lost(&self) -> Option<StreamKey> {
        self.streams.keys().find(|&k| {
            self.streams
                .send(k)
                .is_some_and(|s| !s.state.is_terminal() && s.has_lost())
        })
    }

    /// The timers of the close wait: the acknowledgement deadline, and the
    /// end of a reinjection hold that keeps reinjected data back.
    pub(super) fn close_wait_deadline(&self) -> Option<Instant> {
        if !self.close_waiting() || self.mp.is_none() {
            return None;
        }
        let now = self.now;
        let hold = self
            .reinjection_data_pending()
            .then(|| {
                self.atts
                    .outs()
                    .filter(|o| o.is_live())
                    .filter_map(|o| o.reinject_hold_after(now))
                    .min()
            })
            .flatten();
        [self.ack_timer(), hold].into_iter().flatten().min()
    }

    /// The close starts: an orderly one (no error, or the application's)
    /// waits for progress on the records it must not overtake.
    pub(super) fn start_close_wait(&mut self, now: Instant, caller: Option<Instant>) {
        let remote = self.error.as_deref().is_some_and(SessionError::is_remote);
        let orderly = match self.close.as_ref().map(|c| &c.frame) {
            Some(super::CloseFrame::Application { .. }) => true,
            Some(super::CloseFrame::Transport { code, .. }) => *code == 0,
            None => false,
        };
        if remote || !orderly || self.close_covered() {
            return;
        }
        if self.handoff_expired || caller.is_some_and(|at| at <= now) {
            return;
        }
        let wait = super::ProgressWait::new(now, self.idle_timeout(), caller);
        self.close.as_mut().expect("orderly close has a frame").wait = Some(wait);
        self.linger_deadline = None;
        if caller.is_none() {
            self.handoff_deadline = None;
        }
    }

    /// The close waits no longer: the records are covered, the wait is
    /// over, or the peer's `CONNECTION_CLOSE` arrived.
    pub(super) fn end_close_wait(&mut self) {
        if self.close.as_mut().and_then(|c| c.wait.take()).is_some() && self.state == State::Closing
        {
            // A driver keeps its original hand-off deadline through the wait.
            self.shut_down_outs();
            self.linger_deadline = Some(self.now + self.linger_timeout());
            if self.handoff_deadline.is_none() {
                self.handoff_deadline = Some(self.now + self.handoff_limit());
            }
        }
    }

    pub(super) fn close_progress(&mut self, now: Instant) {
        if let Some(wait) = self.close.as_mut().and_then(|c| c.wait.as_mut()) {
            wait.advance(now);
            self.recheck_close_wait();
        }
    }

    /// An acknowledgement moved or a pipe failed: the close stops waiting
    /// once what it waits for is covered (a failed pipe no longer counts).
    pub(super) fn recheck_close_wait(&mut self) {
        if self.close_waiting() && self.close_covered() {
            self.end_close_wait();
        }
    }

    /// A lane's position moved on the single pipe: the directions it
    /// released send the control frames of their sending parts that waited
    /// for it, on lane 0 now; the close may stop waiting.
    pub(super) fn single_lane_acked(&mut self, lane: u64, now: Instant) {
        let released = self
            .out_mut(0)
            .and_then(OutPipe::lanes_mut)
            .map(OutLanes::take_released)
            .unwrap_or_default();
        for key in released {
            if self.send_ctrl_owed(key) {
                self.streams.queue_ctrl(key);
            }
        }
        if lane != 0 {
            self.close_progress(now);
        }
    }

    /// Outside multipath, whether the control frames of `key`'s sending
    /// part (`STREAM_DATA_BLOCKED`, its reset) wait because its frames are
    /// on another lane than the batch's until a `PIPE_ACK` covers them.
    pub(super) fn send_ctrl_elsewhere(&self, key: StreamKey) -> bool {
        self.tx_lanes
            && !self.is_multipath()
            && self
                .out_ref(self.tx)
                .and_then(OutPipe::lanes)
                .and_then(|l| l.bound(key))
                .is_some_and(|n| n != self.tx_lane)
    }

    /// Whether `key`'s sending part owes a control frame: a
    /// `STREAM_DATA_BLOCKED` or its reset.
    fn send_ctrl_owed(&self, key: StreamKey) -> bool {
        self.streams.send(key).is_some_and(|send| {
            send.blocked_at.is_some() || send.cold().reset.is_some_and(|r| !r.written)
        })
    }
}

/// The positions of the lanes of a pipe's directions, by lane number;
/// empty when neither direction has lanes.
pub(super) fn lane_infos(
    o: Option<&OutPipe>,
    i: Option<&super::pipes::InPipe>,
    acknowledgements: bool,
) -> Vec<super::LaneStats> {
    fn at(lanes: &mut Vec<super::LaneStats>, n: u64) -> &mut super::LaneStats {
        let k = match lanes.binary_search_by_key(&n, |l| l.lane.0) {
            Ok(k) => k,
            Err(k) => {
                lanes.insert(
                    k,
                    super::LaneStats {
                        lane: super::Lane(n),
                        position_sent: None,
                        position_acked: None,
                        position_received: None,
                    },
                );
                k
            }
        };
        &mut lanes[k]
    }
    let out = o.and_then(OutPipe::lanes);
    let inp = i.filter(|p| p.lane_count() > 1);
    if out.is_none() && inp.is_none() {
        return Vec::new();
    }
    let mut lanes: Vec<super::LaneStats> = Vec::new();
    if let Some(o) = o {
        let numbers =
            std::iter::once(0).chain(out.into_iter().flat_map(|l| l.iter().map(|(n, _)| n)));
        for n in numbers {
            let x = at(&mut lanes, n);
            x.position_sent = Some(o.sent_on(n));
            x.position_acked = acknowledgements.then(|| o.acked_on(n));
        }
    }
    if let Some(p) = i {
        for (n, pos) in p.lane_positions() {
            at(&mut lanes, n).position_received = Some(pos);
        }
    }
    lanes
}

/// Where a stream direction writes on a pipe now ([`SessionCore::lane_place`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LanePlace {
    /// On this lane.
    Lane(u64),
    /// Nowhere yet: it waits for a lane; `open` when the writer asks for one now.
    Wait { open: bool },
}

#[cfg(all(test, any(feature = "blocking", feature = "tokio"), not(loom)))]
mod close_tests {
    use super::super::{Scheduler, State, sched::tests::two_pipes};
    use crate::VarInt;
    use std::time::Duration;

    #[test]
    fn late_ack() {
        check_wait(10, false, 600, true, &[600]);
    }

    #[test]
    fn progressing_ack() {
        check_wait(10, false, 6000, true, &[1500, 3000, 4500, 6000]);
    }

    #[test]
    fn stalled_ack() {
        check_wait(10, false, 2000, false, &[]);
    }

    #[test]
    fn partial_then_stalled() {
        check_wait(10, false, 3200, false, &[1200]);
    }

    #[test]
    fn slow_ack_hits_idle_limit() {
        check_wait(5, false, 5000, false, &[1500, 3000, 4500]);
    }

    #[test]
    fn caller_limit() {
        check_wait(10, true, 900, false, &[600]);
    }

    #[test]
    fn a_blocked_flush_reserves_time_for_handoff() {
        let (mut s, _) = two_pipes(Scheduler::Affinity, None, 1);
        let start = s.now;
        s.close_bounded(VarInt::ZERO, b"", start);
        s.handle_timeout(start + Duration::from_millis(899));
        assert!(s.close_flush.is_some());
        s.handle_timeout(start + Duration::from_millis(900));
        assert_eq!(s.state, State::Closing);
        assert!(!s.close_waiting());
        assert_eq!(s.handoff_deadline, Some(start + Duration::from_secs(1)));
    }

    fn check_wait(idle: u64, bounded: bool, end: u64, covered: bool, advances: &[u64]) {
        let (mut s, _) = two_pipes(Scheduler::Affinity, None, 0);
        s.peer_tp.as_mut().unwrap().max_idle_timeout = Some(Duration::from_secs(idle));
        let start = s.now;
        let out = s.out_mut(2).unwrap();
        out.batch_sent(0, 10, 1, Some(10), 0);
        out.mp_batch_sent(0, true, None, start);
        let last = out.sent_on(0);
        let at = |ms| start + Duration::from_millis(ms);
        if bounded {
            s.close_bounded(VarInt::ZERO, b"", start);
        } else {
            s.close(VarInt::ZERO, b"", start);
        }
        let mut pos = last - 10;
        for &ms in advances {
            s.handle_timeout(at(ms));
            assert!(s.close_waiting(), "early close at {ms}");
            pos = if covered && ms == end { last } else { pos + 1 };
            s.process_ack(2, 0, pos, Duration::ZERO, None, at(ms));
        }
        if !covered {
            s.handle_timeout(at(end).checked_sub(Duration::from_nanos(1)).unwrap());
            assert!(s.close_waiting());
        }
        s.handle_timeout(at(end));
        assert_eq!(s.state, State::Closing);
        assert!(!s.close_waiting());
    }
}
