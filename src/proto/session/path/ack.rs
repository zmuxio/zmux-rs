//! Multipath acknowledgement and reinjection: receive positions and
//! `PIPE_ACK` generation, `PIPE_ACK` processing with RTT and delivery-rate
//! sampling, and re-sending the information of suspect and failed pipes.
use crate::util::Reclaim;

use crate::PipeHalf;
use std::time::{Duration, Instant};

use crate::proto::frame::{Frame, PipeAck, PipeAckEntry};
use crate::proto::session::estimator::{AckSample, initial_pto};
use crate::proto::session::output::Records;
use crate::proto::session::pipes::{Attachment, Batch, InPipe, OutPipe, OutState, SentFrame};
use crate::proto::session::stream::{RecvState, SendState};
use crate::proto::session::{BIDI, CoreEvent, PipeId, SessionCore, StreamKey, UNI};
use crate::proto::{DetailKey, Error};

/// Snapshots listing at most this many pipes are always complete; larger
/// ones omit the unchanged entries.
const PARTIAL_SNAPSHOT: usize = 8;
/// A snapshot sent this long after the last complete one, or before any,
/// is complete. Only a snapshot that is due anyway: none is sent for it.
pub(in crate::proto::session) const COMPLETE_SNAPSHOT: Duration = Duration::from_secs(1);

/// The acknowledgement state of a multipath session: what `PIPE_ACK` owes,
/// the primary pipe and its redundant copy, and the scratch of snapshots
/// and acknowledged frames.
#[derive(Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent state flags, not a mode that an enum would encode"
)]
pub(crate) struct AckState {
    /// Our own `zmux_max_ack_delay` and `zmux_ack_threshold`.
    local_mad: Duration,
    threshold: u64,
    /// A `PIPE_ACK` is owed now (`PIPE_PING` received, a pipe ended).
    ack_now: bool,
    /// The primary pipe owes it whatever the session's activity: a pipe
    /// ended, or a `PIPE_PING` arrived on a pipe pair without a usable
    /// outbound direction to answer on.
    primary_owed: bool,
    /// Inbound positions changed since the last snapshot on the primary
    /// pipe; when the redundant copy is due, and on which pipe the last
    /// snapshot went.
    snapshot_dirty: bool,
    copy_due: Option<Instant>,
    primary: Option<u64>,
    /// The next primary snapshot must be complete: it answers a `PIPE_PING`
    /// in the first record of a newly attached inbound pipe.
    complete_owed: bool,
    /// When the last complete `PIPE_ACK` snapshot was sent.
    complete_ack_at: Option<Instant>,
    /// Scratch for `PIPE_ACK` entries and acknowledged frames.
    scratch: Vec<PipeAckEntry>,
    frames: Vec<SentFrame>,
    deferred_controls: bool,
}

impl SentFrame {
    pub(crate) fn repeated_control(self) -> bool {
        !matches!(
            self,
            Self::Stream { .. } | Self::Ping { .. } | Self::EpochAnswer { .. }
        )
    }
}

impl AckState {
    pub(in crate::proto::session) fn new(local_mad: Duration, threshold: u64) -> Self {
        Self {
            local_mad,
            threshold,
            ack_now: false,
            primary_owed: false,
            snapshot_dirty: false,
            copy_due: None,
            primary: None,
            complete_owed: false,
            complete_ack_at: None,
            scratch: Vec::new(),
            frames: Vec::new(),
            deferred_controls: false,
        }
    }

    /// Heap bytes held.
    pub(in crate::proto::session) fn heap_bytes(&self) -> usize {
        self.frames.capacity() * size_of::<SentFrame>()
            + self.scratch.capacity() * size_of::<PipeAckEntry>()
    }

    /// A `PIPE_ACK` is owed now (a pipe ended).
    pub(in crate::proto::session) fn owe_now(&mut self) {
        self.ack_now = true;
        self.primary_owed = true;
    }

    /// The pipe the last primary snapshot went on.
    pub(in crate::proto::session) fn primary(&self) -> Option<u64> {
        self.primary
    }

    /// When the redundant copy of the snapshot is due.
    pub(in crate::proto::session) fn copy_due(&self) -> Option<Instant> {
        self.copy_due
    }

    /// The redundant copy goes at `at` at the latest.
    pub(in crate::proto::session) fn copy_by(&mut self, at: Instant) {
        self.copy_due.get_or_insert(at);
    }

    /// The redundant copy goes at once (the primary pipe became suspect).
    pub(in crate::proto::session) fn copy_now(&mut self, now: Instant) {
        if self.copy_due.is_some() {
            self.copy_due = Some(now);
        }
    }

    /// The session is closing: no copy is due any more.
    pub(in crate::proto::session) fn closing(&mut self) {
        self.copy_due = None;
    }
}

/// Builds a snapshot of the inbound pipes of `atts` into `entries`, every
/// lane of a pipe with lanes in its own entry: complete when `complete` or
/// when it lists at most [`PARTIAL_SNAPSHOT`] entries, otherwise only the
/// entries changed since the last complete snapshot. Whether it is
/// complete.
pub(in crate::proto::session) fn snapshot_of(
    atts: &crate::proto::session::pipes::Attachments,
    entries: &mut Vec<PipeAckEntry>,
    complete: bool,
    now: Instant,
) -> bool {
    let fill = |entries: &mut Vec<PipeAckEntry>, complete: bool| {
        entries.clear();
        for a in atts {
            if let Some(p) = a.inp() {
                p.ack_entries(a.id(), complete, now, entries);
            }
        }
    };
    fill(entries, true);
    if complete || entries.len() <= PARTIAL_SNAPSHOT {
        return true;
    }
    fill(entries, false);
    false
}

impl SessionCore {
    /// Reports one of our joins that was not attached before, once it is.
    fn note_attached(&mut self, id: u64) {
        // Once installed, the timeout verdict retires an unconfirmed pipe.
        // Its last input pass can still carry the confirmation.
        if self.att_mut(id).is_some_and(Attachment::confirm_peer) {
            self.sync_pipe_health(id);
            self.push_event(CoreEvent::PipeAttached { pipe: PipeId(id) });
        }
    }

    // ---- receive positions --------------------------------------------------------

    /// A complete record of `len` bytes was processed on the inbound pipe
    /// `self.rx`.
    pub(in crate::proto::session) fn mp_record_end(&mut self, len: u64, now: Instant) {
        let (id, li) = (self.rx, self.rx_lane);
        let (threshold, delay) = {
            let acks = self.mp().acks();
            (acks.threshold, acks.local_mad)
        };
        let attached = self.att(id).is_none_or(Attachment::peer_attached);
        let Some(p) = self.inp_mut(id) else {
            return;
        };
        let rec = p.mp_record(li, len, threshold, delay, now);
        if p.records_received() == 1 {
            self.push_event(CoreEvent::PipeReceiving { pipe: PipeId(id) });
        }
        if !attached {
            self.note_attached(id);
        }
        self.record_health_proof(id, PipeHalf::Inbound, [None; 2], false);
        // The answer to a PIPE_PING in the first record of a newly attached
        // pipe is a complete snapshot.
        let first_ping = rec.first_ping && id != 0;
        let acks = self.mp_mut().acks_mut();
        acks.snapshot_dirty = true;
        acks.ack_now |= rec.immediate;
        acks.complete_owed |= first_ping;
        if rec.ping {
            // The answer goes on the probed pair when its outbound
            // direction is neither suspect nor failed; else on the primary
            // pipe whatever the session's activity. A held pair, which no
            // primary pipe serves, answers its own probes while suspect too.
            let held = self.att(id).is_some_and(Attachment::held);
            match self.out_mut(id).filter(|o| {
                o.is_live() && !o.shutdown_pending() && (held || o.state() != OutState::Suspect)
            }) {
                Some(o) => o.answer_ping(),
                None => self.mp_mut().acks_mut().primary_owed = true,
            }
        }
        if rec.activity {
            self.restart_idle(now);
        }
    }

    /// The acknowledgement timer: when a `PIPE_ACK` becomes due, while it is
    /// in the future (a due one is the transmit path's business).
    pub(in crate::proto::session) fn ack_timer(&self) -> Option<Instant> {
        if self.mp.as_deref()?.acks().ack_now {
            return None;
        }
        self.ack_deadline().filter(|&t| t > self.now)
    }

    /// When a `PIPE_ACK` is due on the primary pipe; never while the answers
    /// on the probed pairs acknowledge everything owed.
    pub(in crate::proto::session) fn ack_deadline(&self) -> Option<Instant> {
        let acks = self.mp.as_deref()?.acks();
        if self.pairs_answer_all() {
            return None;
        }
        if acks.ack_now {
            return Some(self.now);
        }
        let mad = acks.local_mad;
        self.atts
            .iter()
            .filter_map(|a| a.inp()?.unacked_since())
            .min()
            .map(|t| t + mad)
    }

    /// When a shaping delay of `pipe`'s next record ends because the record
    /// carries a pending `PIPE_ACK`: our `zmux_max_ack_delay` after the first
    /// ack-eliciting byte it reports, on any
    /// inbound pipe, not only those the primary `PIPE_ACK` owes. The peer's
    /// `T_suspect` counts on that bound: held longer, its working pipe turns
    /// suspect at every exchange. `None` when the record carries none.
    pub(in crate::proto::session) fn ack_release(&self, pipe: u64) -> Option<Instant> {
        let Some(mp) = self.mp.as_deref() else {
            return self.single_ack_release();
        };
        let carries = self.snapshot_first(pipe)
            || self.out_ref(pipe).is_some_and(OutPipe::answers_ping)
            || !self.pairs_answer_all() && self.control_pipe(None) == Some(pipe);
        if !carries {
            return None;
        }
        let mad = mp.acks().local_mad;
        self.atts
            .iter()
            .filter_map(|a| a.inp()?.unacked_since())
            .min()
            .map(|t| t + mad)
    }

    pub(in crate::proto::session) fn ack_due(&self, now: Instant) -> bool {
        self.ack_deadline().is_some_and(|t| now >= t)
    }

    /// Whether, in a quiet session, everything a `PIPE_ACK` owes is
    /// `PIPE_PING` frames answered on their own pipe pairs: such an answer
    /// goes only there, neither on the primary pipe nor as the redundant
    /// copy.
    fn pairs_answer_all(&self) -> bool {
        let Some(mp) = self.mp.as_deref() else {
            return false;
        };
        let acks = mp.acks();
        self.is_quiet(self.now)
            && !acks.primary_owed
            && self.atts.outs().any(OutPipe::answers_ping)
            && !self
                .atts
                .iter()
                .any(|a| a.inp().is_some_and(InPipe::unacked_other))
    }

    // ---- pipe choice --------------------------------------------------------------

    /// The estimated one-way delay of an outbound pipe.
    pub(in crate::proto::session) fn owd(&self, o: &OutPipe) -> Duration {
        match self.mp {
            Some(_) => self.views().owd(o),
            // The single pipe is the live pipe with the smallest min_rtt.
            None => crate::proto::session::tier::owd(o, o.est().min_rtt.get().unwrap_or_default()),
        }
    }

    /// The pipe that carries control frames and `PIPE_ACK` first, optionally
    /// excluding one (for the redundant copy): the first in the
    /// acknowledgement control order (ACTIVE first, then the most preferred
    /// tier, non-standby, then the lowest priority, then the lowest one-way
    /// delay). A carrier that refused its last bytes keeps the role: it takes
    /// bytes again soon, and the frames go first in its next batch, while a
    /// slower pipe whose carrier takes everything would deliver them behind
    /// its own queue.
    pub(in crate::proto::session) fn control_pipe(&self, except: Option<u64>) -> Option<u64> {
        let views = self.views();
        views
            .control()
            .iter()
            .map(|&i| self.atts.at(i))
            .find(|a| Some(a.id()) != except && a.out().is_some())
            .map(Attachment::id)
    }

    /// Whether `pipe` should carry the session's control frames now.
    pub(in crate::proto::session) fn is_control_pipe(&self, pipe: u64) -> bool {
        self.mp.is_none() || self.control_pipe(None) == Some(pipe)
    }

    // ---- writing PIPE_ACK --------------------------------------------------------

    /// Whether `pipe` has a `PIPE_ACK` to write now.
    pub(in crate::proto::session) fn wants_pipe_ack(&self, pipe: u64, now: Instant) -> bool {
        let Some(mp) = self.mp.as_deref() else {
            return false;
        };
        if self.snapshot_first(pipe) || self.out_ref(pipe).is_some_and(OutPipe::answers_ping) {
            return true;
        }
        if self.ack_due(now) && self.control_pipe(None) == Some(pipe) {
            return true;
        }
        let acks = mp.acks();
        acks.copy_due.is_some_and(|t| now >= t)
            && acks.primary.is_some()
            && self.copy_pipe() == Some(pipe)
    }

    /// The lane-zero record positions once reliable setup work has drained.
    #[cfg(all(
        feature = "test-hooks",
        any(feature = "tokio", feature = "blocking"),
        not(loom)
    ))]
    pub(crate) fn reliable_setup_end(&self, pipes: &[PipeId]) -> Option<Vec<u64>> {
        let acks = self.mp.as_deref()?.acks();
        if acks.copy_due().is_some() || self.ack_deadline().is_some() {
            return None;
        }
        pipes
            .iter()
            .map(|&pipe| {
                let out = self.out_ref(pipe.get())?;
                (out.sent() != 0
                    && !out.revalidating()
                    && out.ping_wanted().is_none()
                    && !self.wants_pipe_ack(pipe.get(), self.now))
                .then(|| out.sent())
            })
            .collect()
    }

    /// The pipe for the redundant copy of the snapshot.
    fn copy_pipe(&self) -> Option<u64> {
        let primary = self.mp().acks().primary;
        self.control_pipe(primary)
    }

    /// Whether the first record on a new outbound pipe still owes its
    /// complete snapshot; only when there is at least one entry.
    fn snapshot_first(&self, pipe: u64) -> bool {
        self.out_ref(pipe).is_some_and(OutPipe::snapshot_first)
            && self
                .atts
                .iter()
                .any(|a| a.inp().is_some_and(InPipe::listed))
    }

    /// Builds the current snapshot into `entries`; returns whether it is
    /// complete. A large snapshot may omit the pipes and lanes whose
    /// position has not changed since the last complete one, unless none
    /// was sent or [`COMPLETE_SNAPSHOT`] passed since; `complete` forces a
    /// complete one.
    fn snapshot(&self, entries: &mut Vec<PipeAckEntry>, complete: bool, now: Instant) -> bool {
        let complete = complete
            || self
                .mp()
                .acks()
                .complete_ack_at
                .is_none_or(|t| now.saturating_duration_since(t) >= COMPLETE_SNAPSHOT);
        snapshot_of(&self.atts, entries, complete, now)
    }

    /// Writes `PIPE_ACK` on `pipe` when it is due there (primary), the
    /// redundant copy is due there, or it is the first record on a new
    /// outbound pipe (a complete snapshot). Returns whether it wrote the
    /// redundant copy, with which the credit copies go.
    pub(in crate::proto::session) fn write_pipe_ack(
        &mut self,
        pipe: u64,
        w: &mut Records<'_>,
        now: Instant,
    ) -> bool {
        let Some(mp) = self.mp.as_deref() else {
            return false;
        };
        let first = self.snapshot_first(pipe);
        // The answer to a PIPE_PING that arrived on this pipe pair.
        let pair = self.out_ref(pipe).is_some_and(OutPipe::answers_ping);
        // It is all that is owed (a quiet session's probes).
        let pair_only = pair && self.pairs_answer_all();
        // Due, or a credit update goes out in this batch while something
        // is unacknowledged.
        let due = self.ack_due(now)
            || (self
                .atts
                .iter()
                .any(|a| a.inp().is_some_and(|p| p.unacked() > 0))
                && self.credit_update_pending());
        let primary = due && self.control_pipe(None) == Some(pipe);
        let copy = !primary
            && mp.acks().copy_due.is_some_and(|t| now >= t)
            && mp.acks().primary.is_some()
            && self.copy_pipe() == Some(pipe);
        if !primary && !copy && !first && !pair {
            if let Some(o) = self.out_mut(pipe) {
                // Nothing to report: the first record owes nothing.
                o.no_first_snapshot();
            }
            return false;
        }
        let force = first || ((primary || pair_only) && self.mp().acks().complete_owed);
        let mut entries = std::mem::take(&mut self.mp_mut().acks_mut().scratch);
        let complete = self.snapshot(&mut entries, force, now);
        let at = self.ack_time(now);
        let written = entries.is_empty()
            || Self::write_snapshot(&entries, at, w, first || pair_only || primary);
        entries.reclaim();
        self.mp_mut().acks_mut().scratch = entries;
        if !written {
            // The complete snapshot is still owed, at the start of the next
            // record.
            return false;
        }
        if let Some(o) = self.out_mut(pipe) {
            o.pipe_ack_written();
        }
        if (primary || pair_only) && complete {
            self.mp_mut().acks_mut().complete_owed = false;
        }
        if !primary && !copy {
            // The first record's snapshot, and the answer on the probed
            // pair, are in addition to the others: same-value copies,
            // unless the answers on the probed pairs are all that is owed.
            if complete {
                self.mp_mut().acks_mut().complete_ack_at = Some(now);
                for p in self.atts.inps_mut() {
                    p.complete_sent();
                }
            }
            if pair_only {
                for p in self.atts.inps_mut() {
                    p.ack_sent(now);
                }
                let acks = self.mp_mut().acks_mut();
                acks.ack_now = false;
                acks.snapshot_dirty = false;
            }
            if pair {
                self.liveness_ping(pipe, w, now);
            }
            return false;
        }
        if complete {
            self.mp_mut().acks_mut().complete_ack_at = Some(now);
            for p in self.atts.inps_mut() {
                p.complete_sent();
            }
        }
        if primary {
            let alternate = self.control_pipe(Some(pipe)).is_some();
            for p in self.atts.inps_mut() {
                p.ack_sent(now);
            }
            let acks = self.mp_mut().acks_mut();
            let dirty = std::mem::take(&mut acks.snapshot_dirty);
            acks.ack_now = false;
            acks.primary_owed = false;
            acks.primary = Some(pipe);
            if !alternate {
                acks.copy_due = None;
            } else if dirty {
                acks.copy_by(now + crate::proto::session::mpath::ACK_COPY_INTERVAL);
            }
        } else {
            self.mp_mut().acks_mut().copy_due = None;
        }
        // The answer on a probed pair always; the primary PIPE_ACK and its
        // copy only while the session is busy: in a quiet one their pipes
        // are idle pipes, probed as such.
        if pair || !self.is_quiet(now) {
            self.liveness_ping(pipe, w, now);
        }
        copy
    }

    /// A `PIPE_ACK` written on a pipe whose last ack-eliciting byte (or its
    /// becoming live) is more than `R_p` = max(1 s, `T_suspect`) ago gets a
    /// `PIPE_PING` in the same record: the answer on a probed pair, which
    /// starts the pipe's next probe wait, and in a busy session the primary
    /// `PIPE_ACK` and its redundant copy (return-pipe liveness).
    fn liveness_ping(&mut self, pipe: u64, w: &mut Records<'_>, now: Instant) {
        let t_suspect = self.out_ref(pipe).map(|o| self.absolute_stall_limit(o));
        if let Some(o) = self.out_mut(pipe) {
            let quiet = t_suspect.unwrap_or_default().max(Duration::from_secs(1));
            o.check_liveness(quiet, now);
        }
        self.write_pipe_ping(pipe, w, now);
    }

    /// The ACK Time of a snapshot written at `now`, when `zmux_ack_time` is
    /// in use: the session's clock in microseconds.
    pub(in crate::proto::session) fn ack_time(&self, now: Instant) -> Option<u64> {
        self.features.ack_time.then(|| {
            u64::try_from(now.saturating_duration_since(self.clock_epoch).as_micros())
                .unwrap_or(u64::MAX)
                .min(crate::proto::varint::MAX)
        })
    }

    /// Adds what the `PIPE_ACK` carried to the samples of its advance, with
    /// its entry's ACK Delay `delay`: the peer's receipt of the acknowledged
    /// bytes on its own clock, ACK Time less ACK Delay, which times a
    /// delivery window without the acknowledgement's return trip; and the
    /// forward delay sample of the RTT sample, ACK Time - ACK Delay - the
    /// sampled byte's send time, the byte's one-way delay plus the offset of
    /// the peer's clock from ours.
    pub(in crate::proto::session) fn stamp_sample(
        &self,
        sample: &mut AckSample,
        ack_time: Option<u64>,
        delay: Duration,
    ) {
        let micros = u64::try_from(delay.as_micros()).unwrap_or(u64::MAX);
        sample.peer = ack_time.and_then(|t| t.checked_sub(micros));
        let (Some(t), Some(rtt)) = (ack_time, &mut sample.rtt) else {
            return;
        };
        let nanos = |d: Duration| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
        let sent = nanos(rtt.sent_at.saturating_duration_since(self.clock_epoch));
        let peer = i64::try_from(t).map_or(i64::MAX, |t| t.saturating_mul(1000));
        rtt.fwd = Some(peer.saturating_sub(nanos(delay)).saturating_sub(sent));
    }

    /// Writes a snapshot: one `PIPE_ACK`, or several with strictly increasing
    /// subsets when one does not fit in a record, all with ACK Time
    /// `ack_time` when it is in use. `false` when the batch could not take
    /// all of it.
    pub(in crate::proto::session) fn write_snapshot(
        entries: &[PipeAckEntry],
        ack_time: Option<u64>,
        w: &mut Records<'_>,
        own: bool,
    ) -> bool {
        let frame = |e| {
            let f = PipeAck::new(e);
            Frame::PipeAck(ack_time.map_or(f, |t| f.with_ack_time(t)))
        };
        if w.try_frame_with_origin(&frame(entries), own) {
            return true;
        }
        // An entry takes at most 32 bytes; the frame header at most 16.
        let per = (w.max_record().saturating_sub(16) / 32).max(1);
        if per >= entries.len() {
            return false;
        }
        entries
            .chunks(per)
            .all(|c| w.try_frame_with_origin(&frame(c), own))
    }

    // ---- receiving PIPE_ACK --------------------------------------------------------

    /// Processes a received `PIPE_ACK`.
    pub(in crate::proto::session) fn on_pipe_ack(
        &mut self,
        f: &PipeAck<'_>,
        now: Instant,
    ) -> Result<(), Error> {
        let ty = 0x0b2b_3eeb;
        // The first PIPE_ACK after a pipe became live ends its reinjection
        // hold.
        for o in self.atts.outs_mut() {
            o.end_reinject_hold();
        }
        for e in f.entries() {
            if self.mp().is_local(e.pipe_id) && !self.local_id_taken(e.pipe_id) {
                return Err(
                    Error::protocol_violation(ty, "PIPE_ACK for an untaken local pipe ID")
                        .detail(DetailKey::Pipe, e.pipe_id),
                );
            }
            if e.position == 0 || self.is_retired(e.pipe_id) {
                continue;
            }
            let sent = self.sent_on(e.pipe_id, e.lane);
            if e.position > sent {
                // The peer claims data never sent; with resume the two
                // states diverged, which fails closed.
                let reason = "PIPE_ACK acknowledges bytes never sent";
                let err = if self.mp().resume() {
                    Error::new(
                        crate::proto::TransportErrorCode::ZMUX_RESUME_FAILED,
                        ty,
                        reason,
                    )
                } else {
                    Error::protocol_violation(ty, reason)
                };
                return Err(err
                    .detail(DetailKey::Pipe, e.pipe_id)
                    .detail(DetailKey::Pos, e.position)
                    .detail(DetailKey::Limit, sent));
            }
            let delay = Duration::from_micros(e.ack_delay.min(u64::MAX >> 2));
            let attached = self.att(e.pipe_id).is_none_or(Attachment::peer_attached);
            self.process_ack(e.pipe_id, e.lane, e.position, delay, f.ack_time(), now);
            if !attached {
                self.note_attached(e.pipe_id);
            }
        }
        Ok(())
    }

    /// The bytes written on a lane of an outbound pipe: 0 for a pipe without
    /// an outbound direction and for a lane never opened.
    pub(in crate::proto::session) fn sent_on(&self, pipe: u64, lane: u64) -> u64 {
        self.out_ref(pipe).map_or(0, |o| o.sent_on(lane))
    }

    /// The peer's position on lane `lane` of an outbound pipe advanced to
    /// `pos`; `delay` is the entry's ACK Delay. The frames the lane carried
    /// up to it are acknowledged, and the pipe's samples and progress come
    /// from its cumulative acknowledgement point; `ack_time` is the frame's
    /// ACK Time, when `zmux_ack_time` is in use.
    pub(in crate::proto::session) fn process_ack(
        &mut self,
        id: u64,
        lane: u64,
        pos: u64,
        delay: Duration,
        ack_time: Option<u64>,
        now: Instant,
    ) {
        let peer_mad = self.mp().peer_mad();
        let quiet = self.is_quiet(now);
        let suspended_at = self.mp().suspension().since();
        let deaf = self.mp().no_inbound();
        // Bytes sent while no inbound pipe was live give no samples.
        let heard =
            |t: Instant| deaf.is_none_or(|(from, to)| t < from || to.is_some_and(|to| t >= to));
        let matched_return = self.rx == id;
        let receive_floor = self.receive_probe_floor(id);
        let Some(o) = self.out_mut(id) else {
            return;
        };
        let (moved, cum) = o.ack_lane(lane, pos, now);
        if !(moved || matched_return && receive_floor.is_some()) {
            return;
        }
        let (acked_ping, returned_ping) = o.pings_acked(lane, pos, matched_return, receive_floor);
        if !moved {
            self.record_health_proof(id, PipeHalf::Outbound, [None, returned_ping], false);
            return;
        }
        if let Some(l) = o.lanes_mut() {
            l.clear_released();
        }
        // Bytes sent before the session last suspended give no samples.
        let heard = |b: &Batch| suspended_at.is_none_or(|s| b.time >= s) && heard(b.time);
        let mut ack = cum.map(|cum| o.mp_acked(cum, delay, peer_mad, quiet, heard, now));
        if let Some(a) = &mut ack {
            self.stamp_sample(&mut a.sample, ack_time, delay);
        }
        self.sample_carrier(id, now);
        if lane != 0 {
            self.cancel_lane_open(PipeId(id).lane(lane));
        }
        if let Some(ack) = &ack {
            // The ACK may change eligibility and the one-way delays. Invalidate
            // the views before delivery qualification or any other scheduler read.
            if ack.unpenalized {
                self.advance_pick_generation();
            } else if ack.sample.min_moved {
                self.views_changed();
            }
            self.pace_ack(id, &ack.sample, now);
            if ack.unpenalized {
                self.check_standby_takeover();
            }
            if ack.revalidated {
                self.end_revalidation(id);
            }
        }
        // Frames now acknowledged.
        let mut acked = std::mem::take(&mut self.mp_mut().acks_mut().frames);
        self.out_mut(id)
            .expect("present")
            .take_acked_frames(lane, &mut acked);
        // The pipe position passed these frames: what the ledger keeps of
        // their streams depends on it, before any of them is processed.
        for f in &acked {
            if let SentFrame::Stream { key, .. } = *f {
                self.streams.touch(key);
            }
        }
        for f in acked.drain(..) {
            self.frame_acked(f, now);
        }
        // Return excess scratch before its source log releases pages.
        if acked.capacity() * size_of::<SentFrame>() > crate::util::SCRATCH_PAGE {
            acked.reclaim();
        }
        self.mp_mut().acks_mut().frames = acked;
        self.look_again();
        let revalidated = ack.as_ref().is_some_and(|ack| ack.revalidated);
        if let Some(ack) = ack {
            if ack.activity {
                // A record with an activity frame was acknowledged: the
                // idle timer restarts.
                self.restart_idle(now);
            }
            self.try_recover_pipe(id, now);
        }
        let returned_ping = returned_ping.or(acked_ping.filter(|_| matched_return && revalidated));
        self.record_health_proof(
            id,
            PipeHalf::Outbound,
            [acked_ping, returned_ping],
            revalidated,
        );
        // The close may stop waiting for acknowledgements.
        if self.close_waiting() {
            if self.out_ref(id).is_some_and(OutPipe::is_live) {
                self.close_progress(now);
            } else {
                // A late ACK can cover a copy already sent on another pipe.
                self.recheck_close_wait();
            }
        }
        self.check_drained(id, now);
        self.check_hold_settled(id);
        self.try_retire(now);
        if self.state == crate::proto::session::State::Suspended {
            self.check_resume(now);
        }
    }

    /// Enroll under the session lock so an ACK racing installation is delivered once.
    #[cfg(all(any(feature = "blocking", feature = "tokio"), not(loom)))]
    pub(crate) fn watch_capacity(
        &mut self,
        id: PipeId,
        observer: std::sync::Weak<dyn super::CapacityObserver>,
        now: Instant,
    ) {
        if let Some(out) = self.out_mut(id.0) {
            out.capacity_observer = Some(observer);
            self.publish_capacity(id.0, now);
        }
    }

    pub(in crate::proto::session) fn publish_capacity(&mut self, id: u64, now: Instant) {
        let Some(out) = self.out_ref(id) else { return };
        if out.capacity_credited {
            return;
        }
        let Some(observer) = out
            .capacity_observer
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
        else {
            return;
        };
        let Some(rate) = out
            .est()
            .ack_delivery()
            .filter(|rate| rate.load == crate::DeliveryLoad::Backlogged)
        else {
            return;
        };
        if self
            .pipe_health(PipeId(id))
            .is_some_and(|health| rate.current(now, &health))
        {
            self.out_mut(id).expect("same attachment").capacity_credited = true;
            observer.capacity_sample(rate);
        }
    }

    /// A fixed stream binding gives its pipe uncapped scheduling share.
    /// A movable binding, a spreading quota or a custom answer cannot prove this.
    pub(in crate::proto::session) fn unrestricted_delivery_stream(
        &self,
        pipe: u64,
        key: StreamKey,
    ) -> bool {
        use crate::proto::session::Scheduler;
        let policy = self.policy_for(key);
        if self.atts.len() == 1 {
            return !matches!(policy, Scheduler::Custom(_));
        }
        matches!(policy, Scheduler::Affinity)
            && self
                .streams
                .send(key)
                .is_some_and(|send| send.mp().bound == Some(pipe))
    }

    /// A retained frame was acknowledged.
    fn frame_acked(&mut self, f: SentFrame, now: Instant) {
        if f.repeated_control() {
            self.cancel_repair(f);
        }
        match f {
            SentFrame::Stream {
                key, off, len, fin, ..
            } => self.stream_acked(key, off, len, fin),
            SentFrame::Reset { key } => {
                if let Some(send) = self.streams.send_mut(key)
                    && send.cold().reset.is_some_and(|r| r.written)
                {
                    send.mp_mut().reset_acked = true;
                    send.mp_mut().reset_lost = false;
                    self.check_send_done(key);
                }
            }
            SentFrame::PipeAbandon { pipe } => {
                let delay = self.retire_delay();
                if let Some(a) = self.att_mut(pipe) {
                    a.abandon_acknowledged(delay, now);
                }
                self.exchange_progress(pipe, now);
            }
            SentFrame::PriorityUpdate { key, seq } => {
                if let Some(s) = self.streams.get_mut(key)
                    && s.extra().priority_sent.is_some_and(|(q, _)| q == seq)
                {
                    s.extra_mut().priority_resend = false;
                }
            }
            SentFrame::EpochAnswer { epoch } => self.epoch_answer_acked(epoch, now),
            // The peer applied the request, a local hold included; the
            // acknowledgement may come on another pipe's lane.
            SentFrame::PipeStatus { pipe, seq } => self.hold_status_acked(pipe, seq),
            _ => {}
        }
    }

    /// The delay of unilateral retirement: max(2 s, 3 x PTO).
    fn retire_delay(&self) -> Duration {
        let mad = self.mp().peer_mad();
        let mut pto = None::<Duration>;
        for active_only in [true, false] {
            for o in self.atts.outs() {
                if o.is_live() && (!active_only || o.state() == OutState::Active) {
                    let p = o.est().pto(mad);
                    pto = Some(pto.map_or(p, |x| x.max(p)));
                }
            }
            if pto.is_some() {
                break;
            }
        }
        let pto = pto.unwrap_or_else(|| initial_pto(mad));
        Duration::from_secs(2).max(pto * 3)
    }

    /// Stream bytes `off..off + len` (and the FIN) were acknowledged.
    fn stream_acked(&mut self, key: StreamKey, off: u64, len: u64, fin: bool) {
        let mut released = (0, 0);
        if let Some((s, chunks)) = self.streams.stream_and_chunks(key)
            && let Some(send) = s.send.as_mut()
        {
            let before = send.flight();
            let m = send.mp_mut();
            m.open_acked |= off == 0;
            m.ack(off, off + len);
            send.mp_mut().lost.remove(off, off + len);
            if fin {
                send.mp_mut().fin_acked = true;
                send.mp_mut().fin_lost = false;
            }
            if !send.mp().preamble_acked
                && (send.preamble.is_none() || send.mp().acked.contains(0, send.base))
            {
                send.mp_mut().preamble_acked = true;
            }
            // Release the acknowledged prefix of the bytes held.
            if send.mp().preamble_acked {
                let floor = send.mp().buf_floor;
                let end = send.mp().acked.contiguous_end(floor);
                let n = end.saturating_sub(floor).min(send.buf.kept());
                if n > 0 {
                    send.buf.release(n, chunks);
                    let m = send.mp_mut();
                    m.release_below(floor + n);
                    m.buf_floor = floor + n;
                }
            }
            let floor = send.mp().buf_floor;
            if off + len > floor {
                send.buf
                    .gap_ack(off.saturating_sub(floor), off + len - floor, chunks);
            }
            released = (before.0 - send.unacked(), before.1 - send.unacked_payload());
        }
        if released.0 > 0 {
            self.flight_change(released, (0, 0));
            // Acknowledged bytes free send-buffer room.
            self.sync_holder(key);
            self.wake_send_waiters();
        }
        self.acknowledge_repair(key);
        self.head_moved(key);
        self.check_send_done(key);
    }

    /// A multipath sending part reaches "Data Recvd" or "Reset Recvd"
    /// once acknowledged.
    pub(in crate::proto::session) fn check_send_done(&mut self, key: StreamKey) {
        let Some(send) = self.streams.send_mut(key) else {
            return;
        };
        let done = match send.state {
            SendState::DataSent => {
                send.mp().fin_acked
                    && send.buf.kept() == 0
                    && send.buf.is_empty()
                    && (send.base == 0 || send.mp().preamble_acked)
                    && !send.has_lost()
            }
            SendState::ResetSent => {
                // The reset and every byte below its Reliable Size.
                let r = send.mp().reliable_sent.unwrap_or(0);
                send.cold().reset.is_some_and(|r| r.written)
                    && send.mp().reset_acked
                    && (send.base == 0 || r == 0 || send.mp().preamble_acked)
                    && (send.mp().buf_floor >= r
                        || send.mp().acked.contains(send.mp().buf_floor, r))
                    && send.mp().lost.first().is_none_or(|(a, _)| a >= r)
            }
            _ => false,
        };
        if !done {
            return;
        }
        self.cancel_leaving(key);
        let send = self.streams.send_mut(key).expect("present");
        let reset = send.state == SendState::ResetSent;
        let kept = send.flight();
        send.state = if reset {
            SendState::ResetRecvd
        } else {
            SendState::DataRecvd
        };
        send.buf.clear();
        let m = send.mp_mut();
        m.lost.clear();
        m.clear_ranges();
        m.drop_carried(u64::MAX);
        self.flight_change(kept, (0, 0));
        self.notify_writable(key);
        self.try_discard(key);
    }

    // ---- reinjection --------------------------------------------------------------

    pub(in crate::proto::session) fn repair_destination(&self, id: u64) -> bool {
        self.att(id).is_some_and(|a| {
            !a.held()
                && !a.health().is_some_and(|h| h.exclusion.send)
                && a.out().is_some_and(OutPipe::may_carry)
        })
    }

    pub(in crate::proto::session) fn deferred_controls(&self, id: u64) -> bool {
        self.mp
            .as_deref()
            .is_some_and(|m| m.acks().deferred_controls)
            && self.repair_destination(id)
    }

    pub(in crate::proto::session) fn resume_controls(&mut self, now: Instant) {
        self.mp_mut().acks_mut().deferred_controls = false;
        let mut frames = std::mem::take(&mut self.mp_mut().acks_mut().frames);
        for o in self.atts.outs_mut() {
            o.resume_controls(&mut frames);
        }
        for f in frames.drain(..) {
            self.reinject_frame(f, now);
        }
        self.subtract_live(None, &mut frames);
        self.return_frames(frames);
    }

    pub(in crate::proto::session) fn charge_reinjection(
        &mut self,
        key: StreamKey,
        mut start: u64,
        end: u64,
    ) {
        while start < end {
            // The reverse index survives a failed pipe releasing its log.
            // Under memory pressure it can omit entries, so also check the logs.
            let source = self.streams.send(key).and_then(|s| {
                s.mp()
                    .carriers(start)
                    .filter(|c| self.out_ref(c.pipe).is_some_and(|o| o.lost_at(c.pos)))
                    .last()
            });
            if let Some(c) = source {
                let next = end.min(c.end);
                self.out_mut(c.pipe)
                    .expect("indexed pipe")
                    .count_reinjected(next - start);
                start = next;
                continue;
            }
            // Probe all cursors before scanning an unrelated pipe's history.
            let Some(next) = [false, true].into_iter().find_map(|scan| {
                self.atts
                    .outs_mut()
                    .find_map(|o| o.charge_reinjection(key, start, end, scan))
            }) else {
                break;
            };
            start = next;
        }
    }

    // Re-arm the source log. A later loss subtracts surviving copies by
    // range, even if a copy split one of the original frames.
    pub(in crate::proto::session) fn restore_retained(&mut self, id: u64) {
        if self.att(id).is_none_or(|a| {
            a.health().is_some_and(|h| h.exclusion.send)
                || a.out().is_none_or(|o| o.state() != OutState::Active)
        }) {
            return;
        }
        self.out_mut(id).expect("active").restore_retained();
        let mut frames = std::mem::take(&mut self.mp_mut().acks_mut().frames);
        self.subtract_pipe(id, &mut frames);
        self.return_frames(frames);
    }

    pub(in crate::proto::session) fn subtract_live(
        &mut self,
        lost: Option<u64>,
        frames: &mut Vec<SentFrame>,
    ) {
        for i in 0..self.atts.len() {
            let a = self.atts.at(i);
            if Some(a.id()) != lost
                && a.out().is_some_and(OutPipe::may_carry)
                && !a.health().is_some_and(|h| h.exclusion.send)
            {
                self.subtract_pipe(a.id(), frames);
            }
        }
    }

    fn subtract_pipe(&mut self, id: u64, frames: &mut Vec<SentFrame>) {
        let Some(out) = self.out_ref(id) else {
            return;
        };
        frames.extend(out.retained_frames().map(|(_, f)| f));
        for f in frames.drain(..) {
            self.cancel_repair(f);
        }
    }

    pub(in crate::proto::session) fn cancel_repair(&mut self, f: SentFrame) {
        match f {
            SentFrame::Stream {
                key, off, len, fin, ..
            } => {
                if let Some(send) = self.streams.send_mut(key)
                    && send.has_lost()
                {
                    let m = send.mp_mut();
                    m.lost.remove(off, off + len);
                    if fin {
                        m.fin_lost = false;
                    }
                    if !send.has_pending() {
                        self.unschedule(key);
                    }
                }
            }
            SentFrame::Reset { key } => {
                if let Some(s) = self.streams.send_mut(key)
                    && s.mp().reset_lost
                {
                    s.mp_mut().reset_lost = false;
                }
            }
            SentFrame::StopSending { key } => {
                if let Some(r) = self.streams.recv_mut(key) {
                    r.stop_pending = false;
                }
            }
            SentFrame::MaxStreamData { key, value } => {
                if let Some(r) = self.streams.recv_mut(key)
                    && r.limit == value
                {
                    r.resend = false;
                }
            }
            SentFrame::MaxData(v) => self.streams.cancel_limit_repeat(None, v, false),
            SentFrame::MaxStreams { dir, value } => {
                self.streams.cancel_limit_repeat(Some(dir), value, false);
            }
            SentFrame::DataBlocked(v) => self.streams.cancel_limit_repeat(None, v, true),
            SentFrame::StreamsBlocked { dir, value } => {
                self.streams.cancel_limit_repeat(Some(dir), value, true);
            }
            SentFrame::StreamDataBlocked { key, value } => {
                if let Some(s) = self.streams.send_mut(key)
                    && s.blocked_at == Some(value)
                {
                    s.blocked_at = None;
                    s.blocked_reported = Some(value);
                }
            }
            SentFrame::GoAway(b, u) => {
                if self.goaway().resend == Some((b, u)) {
                    self.goaway_mut().resend = None;
                }
            }
            SentFrame::PriorityUpdate { key, seq } => {
                if let Some(s) = self.streams.get_mut(key)
                    && s.extra().priority_sent.is_some_and(|(q, _)| q == seq)
                {
                    s.extra_mut().priority_resend = false;
                }
            }
            SentFrame::PipeStatus { pipe, seq } => {
                if let Some(a) = self.att_mut(pipe) {
                    a.tier_mut().cancel_repeat(seq);
                }
            }
            SentFrame::PipeAbandon { pipe } => {
                if let Some(a) = self.att_mut(pipe) {
                    a.cancel_abandon_repeat();
                }
            }
            SentFrame::Ping { .. } | SentFrame::EpochAnswer { .. } => {}
        }
    }

    pub(in crate::proto::session) fn reinject(&mut self, id: u64, now: Instant, temporary: bool) {
        // A suspect pipe can still write control. Keep its repeats in the
        // log while it would be their only destination.
        let defer = temporary
            && !self
                .atts
                .iter()
                .any(|a| a.id() != id && self.repair_destination(a.id()));
        let mut frames = std::mem::take(&mut self.mp_mut().acks_mut().frames);
        let Some(o) = self.out_mut(id) else {
            self.mp_mut().acks_mut().frames = frames;
            return;
        };
        if o.take_reinjection(&mut frames, defer) {
            self.mp_mut().acks_mut().deferred_controls = true;
        }
        self.release_repair_copies(id);
        if frames.is_empty() {
            self.mp_mut().acks_mut().frames = frames;
            return;
        }
        let repair =
            self.close_waiting() && frames.iter().any(|f| matches!(f, SentFrame::Stream { .. }));
        self.mp_mut().counters.reinjections += 1;
        for f in frames.drain(..) {
            self.reinject_frame(f, now);
        }
        self.subtract_live(Some(id), &mut frames);
        self.return_frames(frames);
        if repair {
            self.close_progress(now);
        }
        self.check_hold_settled(id);
    }

    fn return_frames(&mut self, mut frames: Vec<SentFrame>) {
        if frames.capacity() * size_of::<SentFrame>() > crate::util::SCRATCH_PAGE {
            frames.reclaim();
        }
        self.mp_mut().acks_mut().frames = frames;
    }

    pub(in crate::proto::session) fn reinject_frame(&mut self, f: SentFrame, now: Instant) {
        match f {
            SentFrame::Stream {
                key, off, len, fin, ..
            } => {
                // Reinjection comes first: what is left to leave afterwards
                // is looked for again.
                self.cancel_leaving(key);
                let repairs = self.mp.as_deref().expect("multipath").repairs().copies(key);
                let Some(send) = self.streams.send_mut(key) else {
                    return;
                };
                if send.state.is_terminal() {
                    return;
                }
                // After a reset only data below the Reliable Size counts.
                let limit = match send.cold().reset {
                    Some(_) => send
                        .mp()
                        .reliable_sent
                        .or(send.reset_reliable())
                        .unwrap_or(0),
                    None => u64::MAX,
                };
                let end = (off + len).min(limit);
                let start = off.max(send.held_from());
                if end > start {
                    if !send.has_lost() {
                        send.waits.age_mut().lost_at = Some(now);
                    }
                    // Only the parts not acknowledged meanwhile, without
                    // allocating.
                    let m = send.mp_mut();
                    let (acked, lost) = (&m.acked, &mut m.lost);
                    for (mut a, b) in acked.gaps(start, end) {
                        for copy in repairs {
                            if copy.end <= a || copy.start >= b {
                                continue;
                            }
                            if a < copy.start {
                                lost.insert(a, copy.start);
                            }
                            a = a.max(copy.end);
                        }
                        if a < b {
                            lost.insert(a, b);
                        }
                    }
                }
                if fin && send.cold().reset.is_none() && !send.mp().fin_acked {
                    send.mp_mut().fin_lost = true;
                }
                if send.has_lost() {
                    self.schedule(key);
                }
            }
            SentFrame::Reset { key } => {
                if let Some(send) = self.streams.send_mut(key)
                    && !send.mp().reset_acked
                    && !send.state.is_terminal()
                {
                    send.mp_mut().reset_lost = true;
                    self.streams.queue_ctrl(key);
                }
            }
            SentFrame::StopSending { key } => {
                if let Some(r) = self.streams.recv_mut(key)
                    && !r.state.is_terminal()
                    && r.cold().stopped.is_some()
                    && r.cold().reset.is_none()
                {
                    r.stop_pending = true;
                    self.streams.queue_ctrl(key);
                }
            }
            SentFrame::MaxData(..) => self.streams.max_data_lost(),
            SentFrame::MaxStreamData { key, .. } => {
                if let Some(r) = self.streams.recv_mut(key)
                    && r.state == RecvState::Recv
                    && r.cold().stopped.is_none()
                {
                    r.resend = true;
                    self.streams.queue_ctrl(key);
                }
            }
            SentFrame::MaxStreams { dir, .. } => {
                if dir == BIDI || dir == UNI {
                    self.streams.max_streams_lost(dir);
                }
            }
            SentFrame::DataBlocked(..) => self.streams.data_blocked_lost(),
            SentFrame::StreamDataBlocked { key, .. } => {
                if let Some(send) = self.streams.send_mut(key)
                    && send.blocked_reported == Some(send.max_data)
                    && send.offset >= send.max_data
                {
                    send.blocked_at = Some(send.max_data);
                    send.blocked_reported = None;
                    self.streams.queue_ctrl(key);
                }
            }
            SentFrame::StreamsBlocked { dir, .. } => self.streams.streams_blocked_lost(dir),
            SentFrame::GoAway(..) => {
                if let Some(sent) = self.goaway().sent {
                    self.goaway_mut().resend = Some(sent);
                }
            }
            SentFrame::PriorityUpdate { key, seq } => {
                if let Some(s) = self.streams.get_mut(key)
                    && s.extra().priority_sent.is_some_and(|(q, _)| q == seq)
                {
                    s.extra_mut().priority_resend = true;
                    self.streams.queue_ctrl(key);
                }
            }
            SentFrame::PipeStatus { pipe, seq } => {
                // Only the latest request is sent again.
                if let Some(a) = self.att_mut(pipe) {
                    a.tier_mut().request_again(seq);
                }
            }
            SentFrame::PipeAbandon { pipe } => {
                if let Some(a) = self.att_mut(pipe) {
                    a.abandon_lost();
                }
            }
            // An answer repeats on its own until this end switches.
            SentFrame::EpochAnswer { .. } => {}
            SentFrame::Ping { seq } => {
                // The request stops being outstanding with its pipe; a
                // GOAWAY fence asks again.
                if self.ping.outstanding.is_some_and(|(s, _)| s == seq) {
                    self.ping_lost();
                }
                if self.goaway().fence == Some(seq) {
                    self.goaway_mut().fence = None;
                    self.goaway_mut().fence_pending = true;
                    self.ping.request_pending = true;
                }
            }
        }
        let _ = now;
    }
}

#[cfg(all(test, any(feature = "blocking", feature = "tokio"), not(loom)))]
mod capacity_tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::PipeId;
    use crate::proto::session::{CapacityObserver, Scheduler, sched::tests::two_pipes};
    use crate::{AckDelivery, DeliveryLoad};

    #[derive(Default)]
    struct Samples(Mutex<Vec<AckDelivery>>);

    impl CapacityObserver for Samples {
        fn capacity_sample(&self, sample: AckDelivery) {
            self.0.lock().unwrap().push(sample);
        }
    }

    #[test]
    fn same_pair_ack_proves_receive_after_a_cross_pipe_ack() {
        use crate::{DirectionExclusion, PipeProofKind};

        let (mut session, _) = two_pipes(Scheduler::Affinity, None, 0);
        let now = session.now;
        let pipe = PipeId(2);
        // Start a new receive generation with no evidence from setup.
        session.set_pipe_topology_exclusion(
            pipe,
            DirectionExclusion {
                send: false,
                receive: true,
            },
            now,
        );
        session.set_pipe_topology_exclusion(pipe, DirectionExclusion::default(), now);
        assert_eq!(session.pipe_health(pipe).unwrap().receive.proof_kind, None);

        let out = session.out_mut(pipe.get()).unwrap();
        out.ping_written();
        out.batch_sent(0, 10, 1, Some(10), 0);
        out.mp_batch_sent(0, true, None, now);
        let end = out.sent_on(0);
        session.rx = 0;
        session.process_ack(pipe.get(), 0, end, Duration::ZERO, None, now);
        assert_eq!(session.pipe_health(pipe).unwrap().receive.proof_kind, None);

        session.rx = pipe.get();
        session.process_ack(pipe.get(), 0, end, Duration::ZERO, None, now);
        assert_eq!(
            session.pipe_health(pipe).unwrap().receive.proof_kind,
            Some(PipeProofKind::ProbeRoundTrip)
        );
    }

    #[test]
    fn enrollment_credits_the_original_interval_once_even_across_observers() {
        let (mut session, _) = two_pipes(Scheduler::Affinity, None, 0);
        let start = session.now;
        let end = start + Duration::from_secs(1);
        let sample = AckDelivery {
            start,
            end,
            interval: end - start,
            delivered: 1500,
            bytes_per_second: 1500,
            valid_for: Duration::from_secs(10),
            load: DeliveryLoad::Backlogged,
        };
        let closed = crate::proto::session::delivery::Closed {
            start,
            end,
            interval: end - start,
            bytes: 1500,
            limits: crate::proto::session::delivery::Limits::NONE,
            carried: true,
            chained: false,
        };
        session
            .out_mut(0)
            .unwrap()
            .delivered(crate::proto::session::delivery::Latest::new(
                &closed,
                DeliveryLoad::Backlogged,
            ));
        let first = Arc::new(Samples::default());
        let second = Arc::new(Samples::default());
        for owner in [&first, &second] {
            let sink: Arc<dyn CapacityObserver> = owner.clone();
            session.watch_capacity(PipeId(0), Arc::downgrade(&sink), end);
        }
        assert_eq!(*first.0.lock().unwrap(), [sample]);
        assert!(second.0.lock().unwrap().is_empty());
        let out = session.out_mut(0).unwrap();
        out.capacity_credited = false;
        session.publish_capacity(0, end + sample.valid_for);
        assert!(second.0.lock().unwrap().is_empty());
    }
}

#[cfg(all(test, any(feature = "blocking", feature = "tokio"), not(loom)))]
mod snapshot_tests {
    use std::time::Duration;

    use super::{COMPLETE_SNAPSHOT, PARTIAL_SNAPSHOT};
    use crate::proto::record::Framing;
    use crate::proto::session::pipes::{Attachment, InPipe, InState};
    use crate::proto::session::{Scheduler, sched::tests::two_pipes};

    #[test]
    fn snapshot_copy_keeps_its_deadline_and_follows_the_last_sender() {
        use crate::proto::session::{Change, PipeId, PipeUpdate, TransmitBuf};
        let (mut core, _) = two_pipes(Scheduler::Affinity, None, 0);
        let mut out = TransmitBuf::default();
        let start = core.now;
        let mut primary = |core: &mut crate::proto::session::SessionCore, id, now| {
            core.mp_mut().acks_mut().snapshot_dirty = true;
            core.mp_mut().acks_mut().owe_now();
            core.poll_transmit(PipeId(id), now, &mut out);
            assert!(!out.is_empty());
            core.pipe_written(PipeId(id), out.len() as u64, now);
            assert_eq!(core.mp().acks().primary(), Some(id));
        };
        primary(&mut core, 0, start);
        let due = start + Duration::from_millis(50);
        assert_eq!(core.mp().acks().copy_due(), Some(due));
        core.update_pipe(
            PipeId(0),
            &PipeUpdate {
                send_priority: Change::Set(1),
                ..Default::default()
            },
        )
        .unwrap();
        let later = start + Duration::from_millis(20);
        primary(&mut core, 2, later);
        assert_eq!(core.mp().acks().copy_due(), Some(due));
        core.suspect(0, later);
        assert_eq!(core.mp().acks().copy_due(), Some(due));
        core.suspect(2, later);
        assert_eq!(core.mp().acks().copy_due(), Some(later));
        assert_eq!(core.copy_pipe(), Some(0));
        assert!(core.wants_pipe_ack(0, later));
        assert!(!core.wants_pipe_ack(2, later));
    }

    #[test]
    fn a_held_alternative_does_not_schedule_a_snapshot_copy() {
        use crate::proto::session::{Change, PipeId, PipeUpdate, TransmitBuf};
        let (mut core, _) = two_pipes(Scheduler::Affinity, None, 0);
        core.update_pipe(
            PipeId(2),
            &PipeUpdate {
                hold: Change::Set(true),
                ..Default::default()
            },
        )
        .unwrap();
        core.mp_mut().acks_mut().snapshot_dirty = true;
        core.mp_mut().acks_mut().owe_now();
        core.poll_transmit(PipeId(0), core.now, &mut TransmitBuf::default());
        assert_eq!(core.mp().acks().primary(), Some(0));
        assert_eq!(core.mp().acks().copy_due(), None);
        core.suspect(0, core.now);
        assert_eq!(core.mp().acks().copy_due(), None);
    }

    /// The first snapshot is complete; a later
    /// one may list only what changed since the last complete one, until
    /// a second has passed since it.
    #[test]
    fn a_due_snapshot_is_complete_first_and_after_a_second() {
        let (mut s, _) = two_pipes(Scheduler::SpreadEta, None, 0);
        let now = s.now;
        for id in (11..).step_by(2).take(PARTIAL_SNAPSHOT) {
            let mut inp = InPipe::new(Framing::ByteStream, 65_535, InState::Open, now);
            inp.single_record(0, 100);
            s.atts.insert(Attachment::accepted(id, 0, id).with_inp(inp));
        }
        s.mp_mut().acks_mut().complete_ack_at = None;
        let mut entries = Vec::new();
        assert!(s.snapshot(&mut entries, false, now));
        let all = entries.len();
        assert!(all > PARTIAL_SNAPSHOT);

        s.mp_mut().acks_mut().complete_ack_at = Some(now);
        for p in s.atts.inps_mut() {
            p.complete_sent();
        }
        s.inp_mut(11).unwrap().single_record(0, 10);
        let before = now
            + COMPLETE_SNAPSHOT
                .checked_sub(Duration::from_micros(1))
                .unwrap();
        assert!(!s.snapshot(&mut entries, false, before));
        assert_eq!(entries.iter().map(|e| e.pipe_id).collect::<Vec<_>>(), [11]);
        assert!(s.snapshot(&mut entries, false, now + COMPLETE_SNAPSHOT));
        assert_eq!(entries.len(), all);
    }
}
