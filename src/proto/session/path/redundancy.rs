//! Redundant urgent data: a chunk of a stream direction whose redundancy
//! is on is taken by whichever of the two pipes of its eligible tier with
//! the earliest arrival writes first, and a copy is queued for the other;
//! the first `spread_chunk` of new data after an idle period of a pipe is
//! copied likewise. Copies wait outside the carrier for their pipe's next
//! write opportunity, go ahead of its other stream data, and are bounded
//! by the copy bytes outstanding, counted by the ledger.

use std::num::NonZeroUsize;
use std::time::Duration;

mod queue;
use queue::QueuedCopy;
pub(in crate::proto::session) use queue::{CopyQueue, CopyStore};

use crate::proto::session::output::{Copied, Records};
use crate::proto::session::pipes::{Attachment, OutPipe, SentFrame};
use crate::proto::session::stream::SendPart;
use crate::proto::session::tier::Gate;
use crate::proto::session::{Redundancy, Scheduler, SessionCore, StreamKey};

/// An idle period lasts at least max(this, `T_suspect`).
const IDLE: Duration = Duration::from_secs(1);
const REPLICA_WINDOW: usize = 10;
const REPLICA_BUCKETS: usize = REPLICA_WINDOW + 1;

#[derive(Debug, Default)]
pub(in crate::proto::session) struct ReplicaBudget {
    buckets: [ReplicaBucket; REPLICA_BUCKETS],
}

#[derive(Clone, Copy, Debug, Default)]
struct ReplicaBucket {
    second: u64,
    original: u64,
    extra: u64,
}

impl ReplicaBudget {
    fn record(&mut self, second: u64, bytes: u64, extra: bool) {
        let index = usize::try_from(second % REPLICA_BUCKETS as u64).expect("bucket index");
        let slot = &mut self.buckets[index];
        if slot.second != second {
            *slot = ReplicaBucket {
                second,
                ..ReplicaBucket::default()
            };
        }
        let counter = if extra {
            &mut slot.extra
        } else {
            &mut slot.original
        };
        *counter = counter.saturating_add(bytes);
    }

    /// The original and extra bytes that count at `second`.
    fn window(&self, second: u64) -> (u128, u128) {
        let (mut original, mut extra) = (0u128, 0u128);
        for slot in &self.buckets {
            let age = second.saturating_sub(slot.second);
            if age < REPLICA_WINDOW as u64 {
                original += u128::from(slot.original);
            }
            if age <= REPLICA_WINDOW as u64 {
                extra += u128::from(slot.extra);
            }
        }
        (original, extra)
    }

    fn room(&self, second: u64, percent: u8, burst: u64) -> u64 {
        let (original, extra) = self.window(second);
        let allowance = original * u128::from(percent) / 100 + u128::from(burst);
        u64::try_from(allowance.saturating_sub(extra)).unwrap_or(u64::MAX)
    }
}

impl SessionCore {
    pub(super) fn replicas_enabled(&self) -> bool {
        self.config.datagram.copy_budget_percent != 0
    }

    pub(in crate::proto::session) fn replica_bytes(&mut self, bytes: u64, extra: bool) {
        if bytes == 0 || self.mp.is_none() {
            return;
        }
        let second = self.now.saturating_duration_since(self.started).as_secs();
        self.mp_mut()
            .replica_budget
            .get_or_insert_with(Box::default)
            .record(second, bytes, extra);
    }

    pub(in crate::proto::session) fn replica_room(&self) -> u64 {
        let Some(mp) = self.mp.as_deref() else {
            return 0;
        };
        if !self.replicas_enabled() {
            return 0;
        }
        let percent = self.config.datagram.copy_budget_percent;
        let second = self.now.saturating_duration_since(self.started).as_secs();
        mp.replica_budget
            .as_ref()
            .map_or(mp.replica_burst, |budget| {
                budget.room(second, percent, mp.replica_burst)
            })
    }

    /// The original and charged extra bytes in the admission window, and
    /// the room for the next extra.
    #[cfg(all(
        feature = "test-hooks",
        any(feature = "tokio", feature = "blocking"),
        not(loom)
    ))]
    pub(crate) fn replica_balance(&self) -> (u64, u64, u64) {
        let second = self.now.saturating_duration_since(self.started).as_secs();
        let (original, extra) = self
            .mp
            .as_deref()
            .and_then(|mp| mp.replica_budget.as_ref())
            .map_or((0, 0), |budget| budget.window(second));
        let narrow = |bytes: u128| u64::try_from(bytes).unwrap_or(u64::MAX);
        (narrow(original), narrow(extra), self.replica_room())
    }

    pub(in crate::proto::session) fn next_replica_tier(&self, first: u64) -> Option<u64> {
        self.atts
            .iter()
            .filter(|a| {
                !a.standby() && a.send_tier() > first && a.out().is_some_and(|o| o.usable(false))
            })
            .map(Attachment::send_tier)
            .min()
    }

    pub(in crate::proto::session) fn replica_eligible(
        &self,
        original: &Attachment,
        candidate: &Attachment,
        next_tier: Option<u64>,
    ) -> bool {
        let tier = candidate.send_tier();
        candidate.id() != original.id()
            && candidate.out().is_some_and(|o| o.usable(false))
            && if candidate.standby() {
                self.config.datagram.replica_standby
            } else {
                tier == original.send_tier() || next_tier == Some(tier)
            }
    }
}

pub(in crate::proto::session) fn independent_fates(a: &Attachment, b: &Attachment) -> bool {
    let fate = a.fate();
    if fate.1 != 0 && fate == b.fate() {
        return false;
    }
    if a.physical_connection()
        .is_some_and(|id| Some(id) == b.physical_connection())
    {
        return false;
    }
    matches!((a.replica_domain(), b.replica_domain()), (Some(x), Some(y)) if x != y)
}

/// Whether a stream direction's chunks are sent redundantly: its own
/// `set_redundant` setting, else the session's `redundancy` (urgency 0 to
/// 2).
pub(in crate::proto::session) fn redundant(send: &SendPart, session: Redundancy) -> bool {
    send.mp()
        .redundant
        .unwrap_or(session == Redundancy::Urgent && send.priority.urgency() <= 2)
}

impl SessionCore {
    pub(in crate::proto::session) fn redundant(&self, send: &SendPart) -> bool {
        redundant(send, self.config.scheduling.redundancy)
    }

    fn earliest_two(
        &self,
        gate: &Gate,
        tier: u64,
        len: u64,
        except: Option<u64>,
    ) -> [Option<u64>; 2] {
        let views = self.views();
        let mut best: [Option<(f64, u64)>; 2] = [None, None];
        let earlier = |x: (f64, u64), y: Option<(f64, u64)>| {
            y.is_none_or(|y| x.0.total_cmp(&y.0).then(x.1.cmp(&y.1)).is_lt())
        };
        let mut consider = |a: &Attachment| {
            let Some(o) = a.out().filter(|_| Some(a.id()) != except) else {
                return;
            };
            let x = (self.eta(o, len), a.id());
            if earlier(x, best[0]) {
                best = [Some(x), best[0]];
            } else if earlier(x, best[1]) {
                best[1] = Some(x);
            }
        };
        if views.class() == Some(gate.class()) {
            if let Some(t) = views.tier(tier) {
                views
                    .pipes(t)
                    .iter()
                    .for_each(|&i| consider(self.atts.at(i)));
            }
        } else {
            // A gate of an earlier moment of the same decision.
            self.atts
                .iter()
                .filter(|a| gate.usable(a) && a.send_tier() == tier)
                .for_each(consider);
        }
        best.map(|b| b.map(|(_, id)| id))
    }

    /// Whether pipe `id` of `tier` is one of the pair that may take a
    /// redundant chunk of `len` bytes: the two pipes of the tier with the
    /// smallest ETA. A tier with a single usable pipe has no pair.
    pub(in crate::proto::session) fn in_pair(
        &self,
        gate: &Gate,
        tier: u64,
        len: u64,
        id: u64,
    ) -> bool {
        match self.earliest_two(gate, tier, len, None) {
            [Some(a), Some(b)] => a == id || b == id,
            _ => false,
        }
    }

    /// The eligible target with the smallest ETA for a copy.
    fn copy_target(&self, gate: &Gate, writer: u64, len: u64) -> Option<u64> {
        let original = self.att(writer)?;
        if !gate.admits(original) {
            return None;
        }
        self.earliest_two(gate, original.send_tier(), len, Some(writer))[0]
    }

    /// The bound on the copy bytes outstanding: `max(spread_chunk`,
    /// retransmit budget / 64).
    pub(super) fn copy_bound(&self) -> u64 {
        (self.config.scheduling.spread_chunk as u64).max(self.retransmit_budget() / 64)
    }

    /// Whether a pipe is idle: nothing ack-eliciting unacknowledged and no
    /// acknowledgement progress for max(1 s, `T_suspect`), counted from when
    /// it became usable if it never had any.
    fn idle(&self, o: &OutPipe) -> bool {
        let quiet = self.now.saturating_duration_since(o.last_advance());
        quiet >= IDLE
            && o.oldest_unacked_eliciting().is_none()
            && quiet >= self.absolute_stall_limit(o)
    }

    /// A frame of new data, stream bytes `off..off + n` and maybe the FIN,
    /// went on pipe `pipe` under `gate`: a copy of it is queued for the
    /// other pipe of the eligible tier when the direction is redundant, or
    /// of its part within the first `spread_chunk` after an idle period of
    /// the pipe; at most one copy, within the bound.
    pub(in crate::proto::session) fn copy_chunk(
        &mut self,
        pipe: u64,
        key: StreamKey,
        (off, n, fin): (u64, u64, bool),
        gate: Option<&Gate>,
    ) {
        if !self.replicas_enabled() {
            return;
        }
        let chunk = self.config.scheduling.spread_chunk as u64;
        // The first new data of the batch on a pipe idle until it: the
        // frames before it in the batch are not in flight yet. Copies and
        // reinjected data ahead of it in the batch do not count.
        let arm = !self.mp().batch().new_data()
            && self
                .out_ref(pipe)
                .is_some_and(|o| o.idle_copy_clear() && self.idle(o));
        let Some(o) = self.out_mut(pipe) else {
            return;
        };
        let idle = o.idle_copy_take(arm.then_some(chunk), n);
        let Some(send) = self.streams.send(key) else {
            return;
        };
        let urgent = self.redundant(send);
        let active = matches!(self.policy_for(key), Scheduler::SessionAffinity);
        let (end, fin) = if urgent {
            (off + n, fin)
        } else if !active
            && idle > 0
            && send
                .mp()
                .redundant
                .unwrap_or(self.config.scheduling.redundancy != Redundancy::Off)
        {
            (off + idle, fin && idle == n)
        } else {
            return;
        };
        let Some(gate) = gate.filter(|g| self.att(pipe).is_some_and(|a| g.admits(a))) else {
            return;
        };
        let charge = (end - off).max(u64::from(fin));
        if charge == 0
            || off == 0 && end < send.base
            || self.ledger().map_or(0, |l| l.copies()) + charge > self.copy_bound()
            || end - off > self.replica_room()
        {
            return;
        }
        let other = if active {
            None
        } else {
            self.copy_target(gate, pipe, end - off)
        };
        let (target, lane) = if let Some(id) = other {
            (id, 0)
        } else if urgent
            && self.tx_lane == 0
            && let Some(n) = self.copy_lane_for(pipe)
        {
            (pipe, n)
        } else {
            return;
        };
        let m = self
            .streams
            .send_mut(key)
            .expect("sending direction")
            .mp_mut();
        m.copy(off, end);
        if fin {
            m.copy_fin = Some(off);
        }
        let copy = |id, lane| QueuedCopy::new(super::PipeId(id).lane(lane), key, off, end, fin);
        self.queue_copy(copy(target, lane));
        let unknown = |o: &OutPipe| self.route_service(o).rate == 0.0;
        if urgent || target == pipe || !self.out_ref(pipe).is_some_and(unknown) {
            return;
        }
        // Nothing tells the pipes apart yet. The same data on each of them
        // does within a round trip, and the fastest one leaves no hole.
        let tier = self.att(pipe).map(Attachment::send_tier);
        let others: Vec<_> = self
            .atts
            .iter()
            .filter(|a| gate.admits(a) && Some(a.send_tier()) == tier)
            .filter(|a| a.id() != pipe && a.id() != target)
            .filter(|a| {
                a.out()
                    .is_some_and(|o| o.oldest_unacked_eliciting().is_none() && unknown(o))
            })
            .map(Attachment::id)
            .collect();
        for id in others {
            self.queue_copy(copy(id, 0));
        }
    }

    fn queue_copy(&mut self, copy: QueuedCopy) {
        let target = copy.target;
        let index = self.att_index(target.pipe.0).expect("selected pipe");
        let writer = self.atts.at_mut(index).out_mut().unwrap();
        let writer = writer.copies_mut(target.lane.0).unwrap();
        let send = self.streams.send_mut(copy.key).expect("sending direction");
        self.mp.as_deref_mut().unwrap().queued_copies.push(
            writer,
            &mut send.mp_mut().queued_copies,
            copy,
        );
    }

    fn copy_lane_for(&mut self, pipe: u64) -> Option<u64> {
        if !self.out_ref(pipe)?.lanes_offered() {
            return None;
        }
        let found = self
            .out_mut(pipe)?
            .lanes_mut()
            .and_then(crate::proto::session::pipes::OutLanes::find_copy_lane);
        if found.is_none() {
            // Confirmation alone does not reserve a lane.
            self.request_lane(pipe);
        }
        found
    }

    /// Unlink completed copies before another writer inspects the lane.
    pub(in crate::proto::session) fn prune_copies(&mut self, key: StreamKey) {
        self.unlink_copies(key, Self::copy_done);
    }

    /// Retirement drops every queued range, including unacknowledged data.
    pub(super) fn discard_copies(&mut self, key: StreamKey) {
        self.unlink_copies(key, |_, _| true);
    }

    fn unlink_copies(&mut self, key: StreamKey, remove: impl Fn(&Self, &QueuedCopy) -> bool) {
        let mut next = self
            .streams
            .send(key)
            .and_then(|s| s.mp.as_deref()?.queued_copies.first);
        while let Some(id) = next {
            #[cfg(test)]
            super::sched::tests::COPY_VISITS.set(super::sched::tests::COPY_VISITS.get() + 1);
            let copy = self.mp().queued_copies.get(id);
            next = copy.next_for_stream();
            if remove(self, &copy) {
                self.unlink_copy(id, copy);
            }
        }
    }

    fn unlink_copy(&mut self, id: NonZeroUsize, copy: QueuedCopy) {
        let target = copy.target;
        let index = self.att_index(target.pipe.0).expect("queued copy target");
        let out = self.atts.at_mut(index).out_mut().unwrap();
        let writer = out.copies_mut(target.lane.0).expect("queued copy lane");
        let stream = &mut self
            .streams
            .send_mut(copy.key)
            .expect("queued direction")
            .mp_mut()
            .queued_copies;
        self.mp
            .as_deref_mut()
            .unwrap()
            .queued_copies
            .remove(writer, stream, id);
        if target.lane.0 != 0 && writer.is_empty() {
            out.lanes_mut().unwrap().release_copy_lane();
        }
    }

    fn next_copy(&self, pipe: u64, lane: u64) -> Option<(NonZeroUsize, QueuedCopy)> {
        let id = self.out_ref(pipe)?.copies(lane)?.first?;
        Some((id, self.mp().queued_copies.get(id)))
    }

    fn cancel_copy(&mut self, c: QueuedCopy) {
        if self.copy_waits_elsewhere(&c) {
            return;
        }
        if let Some(send) = self.streams.send_mut(c.key) {
            let m = send.mp_mut();
            m.uncopy(c.off, c.end);
            if c.fin {
                m.copy_fin = None;
            }
            self.streams.touch(c.key);
        }
    }

    /// Whether another pipe still has to send the data of `c`, which is
    /// unlinked.
    fn copy_waits_elsewhere(&self, c: &QueuedCopy) -> bool {
        let first = self
            .streams
            .send(c.key)
            .and_then(|s| s.mp.as_deref()?.queued_copies.first);
        let copy = |id| self.mp().queued_copies.get(id);
        std::iter::successors(first, |&id| copy(id).next_for_stream())
            .map(copy)
            .any(|other| other.off < c.end && c.off < other.end)
    }

    fn copy_done(&self, c: &QueuedCopy) -> bool {
        let Some(send) = self.streams.send(c.key) else {
            return true;
        };
        let fin = c.fin && !send.mp().fin_acked && send.cold().reset.is_none();
        let end = c.end.min(send.offset).min(send.owed_end());
        !fin && send.first_unacked(c.off) >= end
    }

    // When the aggregate queue reaches the mark, a control or copy
    // lane can still spend its own remaining space on replicas.
    pub(in crate::proto::session) fn copy_room(&self, id: u64, lane: u64) -> Option<u64> {
        let o = self.out_ref(id)?;
        if !o.gated() || !o.backlog_bound() || !o.copies_queued(lane) {
            return None;
        }
        let queued = o.lanes()?.queued_on(lane)?;
        let mark = self.notsent_lowat(super::PipeId(id));
        (queued < mark).then(|| mark - queued)
    }

    /// Whether copies wait for lane `lane` of pipe `id`.
    pub(in crate::proto::session) fn copies_queued(&self, id: u64, lane: u64) -> bool {
        self.out_ref(id)
            .is_some_and(|o| o.takes_new_data() && o.copies_queued(lane))
    }

    /// Writes the copies queued for pipe `id`, ahead of its other stream
    /// data; those whose data is acknowledged or no longer owed are
    /// dropped, and all of them when the pipe is no longer eligible under
    /// the tier gate of the write (late binding). `false` when
    /// the batch filled up.
    pub(in crate::proto::session) fn write_copies(&mut self, id: u64, w: &mut Records<'_>) -> bool {
        let lane = self.tx_lane;
        if !self.copies_queued(id, lane) {
            return true;
        }
        if !self.replicas_enabled()
            || !self
                .gate()
                .is_some_and(|g| self.att(id).is_some_and(|a| g.admits(a)))
        {
            self.drop_copies(id);
            return true;
        }
        while let Some((slot, c)) = self.next_copy(id, lane) {
            if self.copy_done(&c) {
                self.unlink_copy(slot, c);
                continue;
            }
            let send = self
                .streams
                .send(c.key)
                .expect("a copy with data left has its stream");
            // An acknowledged prefix is not sent again; the frame at offset
            // 0 carries the whole preamble.
            let start = match send.first_unacked(c.off).min(c.end) {
                s if s < send.base => 0,
                s => s,
            };
            let fin = c.fin && !send.mp().fin_acked && send.cold().reset.is_none();
            let end = c.end.min(send.owed_end());
            let gap_end = send
                .mp()
                .acked
                .within(start, end)
                .next()
                .map_or(end, |(a, _)| a);
            let mut budget_end = start.saturating_add(self.replica_room()).min(gap_end);
            if let Some(left) = self.pace_left
                && self.out_ref(id).is_some_and(OutPipe::gated)
            {
                if left == 0 || start < send.base && left < send.base - start {
                    return false;
                }
                budget_end = budget_end.min(start.saturating_add(left));
            }
            if start < send.base && budget_end < send.base {
                self.drop_copies(id);
                return true;
            }
            if budget_end == start && start < end {
                self.drop_copies(id);
                return true;
            }
            let Ok((n, _)) = self.write_copy(
                c.key,
                start,
                budget_end,
                fin && budget_end == end,
                w,
                Copied::Extra,
            ) else {
                return false;
            };
            self.replica_bytes(n, true);
            if n > 0
                && let Some((_, SentFrame::Stream { copy, .. })) =
                    self.mp_mut().batch_mut().txlog.last_mut()
            {
                *copy = true;
            }
            self.mp_mut().counters.bytes_redundant += n;
            if n > 0 {
                self.mp_mut().repairs_mut().note_copy(id, c.key);
            }
            let o = self.out_mut(id).expect("present");
            o.redundant(n);
            if n == 0 || start + n >= end {
                self.unlink_copy(slot, c);
            } else {
                self.mp_mut().queued_copies.advance(slot, start + n);
            }
        }
        true
    }

    /// Drops the copies queued for pipe `id`, on lane 0 and on its copy
    /// lane: they leave the bound.
    fn drop_copies(&mut self, id: u64) {
        let copy_lane = self
            .out_ref(id)
            .and_then(OutPipe::lanes)
            .and_then(crate::proto::session::pipes::OutLanes::queued_lane);
        for lane in std::iter::once(0).chain(copy_lane) {
            while let Some((slot, c)) = self.next_copy(id, lane) {
                self.unlink_copy(slot, c);
                self.cancel_copy(c);
            }
        }
    }

    /// Pipe `id` became suspect, failed or started draining: its queued
    /// copies are dropped, its trials, its idle copy and its revalidation
    /// end.
    pub(in crate::proto::session) fn unsettle(&mut self, id: u64) {
        self.reset_trials(id);
        self.drop_copies(id);
        if let Some(o) = self.out_mut(id) {
            o.end_idle_copy();
        }
        self.end_revalidation(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::frame::Priority;
    use crate::proto::session::stream::SendBuf;

    #[test]
    fn copy_budget_expires_originals_before_charges() {
        let rate = crate::proto::session::Config::default()
            .datagram
            .copy_budget_percent;
        assert_eq!(rate, 20);
        let mut budget = ReplicaBudget::default();
        let burst = 100;
        budget.record(0, 500, false);
        for _ in 0..2 {
            budget.record(0, 100, false);
            assert!(budget.room(0, rate, burst) >= 100);
            budget.record(0, 100, true);
        }
        assert_eq!(budget.room(9, rate, burst), 40);
        budget.record(10, 100, false);
        assert_eq!(budget.room(10, rate, burst), 0);
        budget.record(11, 104, false);
        assert_eq!(budget.room(11, rate, burst), 140);
        budget.record(11, 1, false);
        assert_eq!(budget.room(11, rate, burst), 141);
    }

    #[test]
    fn clearing_the_stream_setting_follows_the_session_again() {
        let mut send = SendPart::with_buf(0, SendBuf::default());
        send.priority = Priority::new(1, false).unwrap_or(Priority::WIRE_DEFAULT);
        let urgent = |s: &SendPart, r| redundant(s, r);
        // Unset: urgency 1 under "urgent" is redundant, under "off" not.
        assert!(urgent(&send, Redundancy::Urgent));
        assert!(!urgent(&send, Redundancy::Off));
        send.mp_mut().redundant = Some(false);
        assert!(!urgent(&send, Redundancy::Urgent));
        send.mp_mut().redundant = Some(true);
        assert!(urgent(&send, Redundancy::Off));
        // `set_redundant(None)` clears it: the session's parameter again.
        send.mp_mut().redundant = None;
        assert!(urgent(&send, Redundancy::Urgent));
        assert!(!urgent(&send, Redundancy::Off));
    }
}
