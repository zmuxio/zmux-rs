//! The fair share of the session send buffer and the write marks of the
//! sending parts.
//!
//! **Fair sharing** (by water-filling). The
//! session `send_buffer` shares unsent bytes across directions. A direction
//! within that floor keeps what it holds; the
//! other n directions share the rest: each may hold max(64 KiB,
//! (`send_buffer` - the small holdings) / n). A message of up to 64 KiB is
//! eligible before bulk traffic within its physical grant, and a small message
//! stream does not halve a bulk stream's share.
//!
//! **Reservations in order.** Only a reservation larger than the room it
//! has queues for room, in arrival order, so smaller requests cannot keep
//! taking the room it waits for. A plain write needs one byte, which the
//! floor and the fair share already guarantee: it never queues, and
//! queuing it would hold the other bulk writers to their floor.
//!
//! **Waiting data** (the age test of tier
//! saturation). Each sending part keeps write marks (end offset, time),
//! writes within 1 ms merged; a write that has to wait for buffer space
//! dates its bytes from when it started waiting (a next write that starts
//! waiting within 1 ms of the previous one completing continues that
//! wait); data that waited for credit dates from when the credit arrived;
//! reinjected information from when it was queued.

use crate::util::Reclaim;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::super::CoreEvent;
use super::super::stream::{Age, Blocked, SendPart, Stream, StreamKey};
use super::Streams;
use crate::proto::frame::Dir;

/// Entry `at` of the waiting writers as a stream records it: one entry per
/// stream slot at most, and slots are `u32`.
#[allow(
    clippy::cast_possible_truncation,
    reason = "bounded by the number of stream slots, which are u32"
)]
const fn entry(at: usize) -> u32 {
    at as u32
}

/// Every stream direction may hold this much whatever the others hold.
pub(in super::super) const SHARE_FLOOR: u64 = 64 * 1024;

/// Writes this close together share one mark.
const MARK_MERGE: Duration = Duration::from_millis(1);

impl SendPart {
    /// Completion estimates include only the outstanding part of a blocked write.
    pub(crate) fn demand(&self) -> u64 {
        let pending = self
            .waits
            .age
            .as_ref()
            .filter(|_| self.outcome.is_none())
            .map_or(0, |a| {
                a.pending.max(a.refill.as_ref().map_or(0, |r| r.prediction))
            });
        (self.buf.len() + self.preamble_left as u64).saturating_add(pending)
    }

    /// Application bytes committed to a pipe (taken out of the unsent
    /// part of the buffer).
    fn committed(&self) -> u64 {
        self.written - self.buf.len()
    }

    /// The time the oldest uncommitted byte started to wait, if the part
    /// has uncommitted bytes.
    fn oldest_mark(&self) -> Option<Instant> {
        let committed = self.committed();
        self.waits
            .age
            .as_ref()?
            .marks
            .iter()
            .find(|&&(end, _)| end > committed)
            .map(|&(_, t)| t)
    }

    /// The wait starts of a part's data: since when its oldest data that
    /// is ready (within stream credit) has waited, session credit aside,
    /// and the earlier of its writer's wait and its reinjection.
    pub(crate) fn wait_starts(&self, ready: bool) -> (Option<Instant>, Option<Instant>) {
        let Some(a) = self.waits.age.as_deref() else {
            return (None, None);
        };
        let mark = self
            .oldest_mark()
            .filter(|_| ready)
            .map(|t| a.credit_at.map_or(t, |c| c.max(t)));
        let writer = a.wait_start.filter(|_| self.waits.waiting);
        let lost = a.lost_at.filter(|_| self.has_lost());
        let wait = match (writer, lost) {
            (Some(w), Some(l)) => Some(w.min(l)),
            (w, l) => w.or(l),
        };
        (mark, wait)
    }

    /// Drops the marks of bytes committed to a pipe.
    pub(in super::super) fn pop_marks(&mut self) {
        let done = self.committed();
        let lost = self.has_lost();
        let Some(a) = self.waits.age.as_deref_mut() else {
            return;
        };
        if let Some(r) = &mut a.refill {
            r.handoff(done);
        }
        if self.buf.is_empty() {
            a.refill = None;
        }
        while a.marks.front().is_some_and(|&(e, _)| e <= done) {
            a.marks.pop_front();
        }
        if a.marks.capacity() * size_of::<(u64, Instant)>() > crate::util::SCRATCH_PAGE
            && a.marks.is_empty()
        {
            a.marks = VecDeque::new();
            a.space = None;
        }
        if !lost {
            a.lost_at = None;
        }
    }
}

#[derive(Debug)]
pub(super) struct RoomRequest {
    key: StreamKey,
    minimum: u64,
    bypassed: bool,
}

impl Streams {
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(in super::super) fn queue_room(&mut self, key: StreamKey, minimum: u64) {
        let requests = &mut self.index.get_or_insert_default().room;
        if let Some(r) = requests.iter_mut().find(|r| r.key == key) {
            r.minimum = minimum;
        } else {
            requests.push(RoomRequest {
                key,
                minimum,
                bypassed: false,
            });
        }
    }

    fn room_order(&self, buffer: u64) -> Option<(&RoomRequest, Option<StreamKey>)> {
        let mut head = None;
        for r in &self.index.as_ref()?.room {
            let Some(s) = self.send(r.key) else { continue };
            let occupied = s.buf.len() + s.cold().reserved;
            if s.outcome.is_some()
                || s.cold()
                    .send_limit
                    .unwrap_or(buffer)
                    .saturating_sub(occupied)
                    < r.minimum
            {
                continue;
            }
            head.get_or_insert(r);
            if self.direction_room(r.key, buffer) >= r.minimum {
                return Some((head?, Some(r.key)));
            }
            if r.bypassed {
                break;
            }
        }
        Some((head?, None))
    }

    pub(in super::super) fn end_room(&mut self, key: StreamKey) -> bool {
        let Some(index) = &mut self.index else {
            return false;
        };
        let Some(i) = index.room.iter().position(|r| r.key == key) else {
            return false;
        };
        index.room.remove(i);
        true
    }

    // Independent floor use never spends a shared turn.
    #[inline]
    pub(in super::super) fn used_room(&mut self, key: StreamKey, buffer: u64) {
        if self.index.as_ref().is_none_or(|i| i.room.is_empty()) {
            return;
        }
        self.consume_turn(key, buffer);
    }

    #[cold]
    fn consume_turn(&mut self, key: StreamKey, buffer: u64) {
        let Some(s) = self.send(key) else { return };
        if s.buf.len() + s.cold().reserved > SHARE_FLOOR
            && let Some((head, _)) = self.room_order(buffer)
            && head.key != key
        {
            let first = head.key;
            if let Some(r) = self
                .index
                .as_mut()
                .and_then(|i| i.room.iter_mut().find(|r| r.key == first))
            {
                r.bypassed = true;
            }
        }
        self.end_room(key);
    }

    // ---- fair sharing --------------------------------------------------------

    /// Room for new data on a stream direction, within its own limit, its
    /// fair share and the session buffer (with the 64 KiB floor).
    pub(in super::super) fn send_room(&self, key: StreamKey, buffer: u64) -> u64 {
        let room = self.direction_room(key, buffer);
        if room == 0 || self.index.as_ref().is_none_or(|i| i.room.is_empty()) {
            return room;
        }
        let s = self.send(key).unwrap();
        let floor = SHARE_FLOOR.saturating_sub(s.buf.len() + s.cold().reserved);
        if room > floor
            && let Some((head, ready)) = self.room_order(buffer)
            && ready != Some(key)
            && (ready.is_some() || (head.bypassed && head.key != key))
        {
            return floor;
        }
        room
    }

    fn direction_room(&self, key: StreamKey, buffer: u64) -> u64 {
        #[cfg(debug_assertions)]
        if self.slab.len() <= 64 {
            self.check_holders();
        }
        let Some(send) = self.send(key) else {
            return 0;
        };
        let total = buffer;
        let held = send.buf.len() + send.cold().reserved;
        // Water-filling (max-min): directions within the floor keep what
        // they hold; the rest of the buffer is shared by the others, this
        // one counted among them as it asks for more.
        let n = self.send_holders + u64::from(!send.waits.holding);
        let small = self.small_held - send.waits.small;
        let share = SHARE_FLOOR.max(total.saturating_sub(small) / n.max(1));
        let own = send.cold().send_limit.unwrap_or(total);
        let stream_room = own.min(share).saturating_sub(held);
        let session_held = self.send_flow.buffered + self.send_flow.reserved;
        let session_room = total.saturating_sub(session_held);
        let floor_room = SHARE_FLOOR.min(own).saturating_sub(held);
        stream_room.min(session_room.max(floor_room))
    }

    /// The bytes below which a waiting writer that counts in the fair share
    /// and has no limit of its own has room (see [`Self::send_room`]):
    /// its share, and its floor while the session buffer is full.
    pub(in super::super) fn room_below(&self, buffer: u64) -> u64 {
        let total = buffer;
        let n = self.send_holders.max(1);
        let share = SHARE_FLOOR.max(total.saturating_sub(self.small_held) / n);
        match total.saturating_sub(self.send_flow.buffered + self.send_flow.reserved) {
            0 => SHARE_FLOOR.min(total),
            _ => share.min(total),
        }
    }

    /// Whether a direction within its floor holds bytes (on a single pipe
    /// every byte held is unsent).
    pub(in super::super) fn small_held(&self) -> bool {
        self.small_held > 0
    }

    /// Updates whether a direction counts in the fair share: it holds
    /// more bytes than its floor. `true` when it left the fair share: a larger share for the
    /// others, whose writers are to be woken.
    pub(in super::super) fn sync_holder(&mut self, key: StreamKey) -> bool {
        self.sync_waiting(key);
        let Some(send) = self.send(key) else {
            return false;
        };
        // A direction within its 64 KiB floor takes nothing from the shared
        // part (the floor is on top of it), so only one holding more counts in n.
        let held = if send.state.is_terminal() {
            0
        } else {
            send.buf.len() + send.cold().reserved
        };
        let holding = held > SHARE_FLOOR;
        let small = if holding { 0 } else { held };
        if (holding, small) == (send.waits.holding, send.waits.small) {
            return false;
        }
        let Some(send) = self.slab.get_mut(key).and_then(|s| s.send.as_mut()) else {
            return false;
        };
        let before = std::mem::replace(&mut send.waits.small, small);
        self.small_held = self.small_held - before + small;
        if holding == send.waits.holding {
            return false;
        }
        send.waits.holding = holding;
        if holding {
            self.send_holders += 1;
            false
        } else {
            self.send_holders -= 1;
            true
        }
    }

    /// What of a direction waits for the peer.
    fn waiting_of(stream: &Stream) -> Blocked {
        let Some(send) = stream.send.as_ref().filter(|s| !s.state.is_terminal()) else {
            return Blocked::default();
        };
        let unsent = send.buf.len();
        if stream.id.is_none() {
            return Blocked {
                bytes: unsent,
                unopened: true,
            };
        }
        let end = send.offset + send.preamble_left as u64 + unsent;
        Blocked {
            bytes: end.saturating_sub(send.max_data).min(unsent),
            unopened: false,
        }
    }

    /// Counts anew what of a direction waits for the peer, after its data, its
    /// window or its identifier changed.
    pub(in super::super) fn sync_waiting(&mut self, key: StreamKey) {
        let Some(stream) = self.slab.get_mut(key) else {
            return;
        };
        let blocked = Self::waiting_of(stream);
        let dir = stream.dir;
        let Some(send) = &mut stream.send else {
            return;
        };
        let before = std::mem::replace(&mut send.waits.blocked, blocked);
        if before != blocked {
            let waiting = &mut self.index.get_or_insert_default().waiting;
            *waiting.slot(before, dir) -= before.bytes;
            *waiting.slot(blocked, dir) += blocked.bytes;
        }
    }

    /// The written bytes that wait for a stream window, and those of streams
    /// that the peer does not let open.
    pub(in super::super) fn waiting(&self) -> (u64, u64) {
        let waiting = self.index.as_deref().map(|i| i.waiting);
        let waiting = waiting.unwrap_or_default();
        #[cfg(debug_assertions)]
        {
            let mut all = super::Waiting::default();
            for stream in self.slab.keys().filter_map(|k| self.slab.get(k)) {
                let blocked = Self::waiting_of(stream);
                *all.slot(blocked, stream.dir) += blocked.bytes;
            }
            debug_assert_eq!(all, waiting, "waiting bytes out of step");
        }
        let limited = (0..2)
            .filter(|&d| self.local_dirs[d].next_index >= self.local_dirs[d].peer_max)
            .map(|d| waiting.unopened[d])
            .sum();
        (waiting.window, limited)
    }

    /// A stream leaves the table: it no longer counts in the fair share.
    pub(super) fn drop_holder(&mut self, dir: Dir, send: &SendPart) {
        let blocked = send.waits.blocked;
        if let Some(index) = self.index.as_deref_mut() {
            *index.waiting.slot(blocked, dir) -= blocked.bytes;
        }
        if send.waiter.is_some() {
            self.waiters_gone += 1;
        }
        if send.waits.holding {
            self.send_holders -= 1;
        }
        self.small_held -= send.waits.small;
    }

    /// Recounts the fair-share holders (debug builds check the running
    /// count against it).
    #[cfg(debug_assertions)]
    fn check_holders(&self) {
        let parts = || self.slab.keys().filter_map(|k| self.send(k));
        let n = parts().filter(|s| s.waits.holding).count() as u64;
        debug_assert_eq!(n, self.send_holders, "fair-share holders out of step");
        let small: u64 = parts().map(|s| s.waits.small).sum();
        debug_assert_eq!(small, self.small_held, "fair-share small bytes out of step");
    }

    // ---- waiting writers -----------------------------------------------------

    /// Registers the writer of `key` as waiting for room, once.
    pub(in super::super) fn add_send_waiter(&mut self, key: StreamKey) {
        let waits = self.send(key).is_some_and(|s| s.waiter.is_some());
        if !waits && let Some(send) = self.slab.get_mut(key).and_then(|s| s.send.as_mut()) {
            send.waiter = Some(entry(self.send_waiters.len()));
            self.send_waiters.push(key);
        }
    }

    /// The writers waiting for room, in the order they began to wait (the
    /// entries of streams that stopped waiting included), for the debug
    /// recounts.
    #[cfg(debug_assertions)]
    pub(in super::super) fn send_waiters(&self) -> &[StreamKey] {
        &self.send_waiters
    }

    /// Starts waking writers: `None` when none waits or writers are being
    /// woken already, else whether at most half of the entries are stale
    /// (a multipath session then looks only at those its ledger points
    /// to). [`Self::stop_waking`] ends it.
    pub(in super::super) fn start_waking(&mut self) -> Option<bool> {
        if self.send_waiters.is_empty() || self.waking {
            return None;
        }
        self.waking = true;
        Some(self.waiters_gone * 2 <= self.send_waiters.len())
    }

    /// Writers are woken no more.
    pub(in super::super) fn stop_waking(&mut self) {
        self.waking = false;
    }

    /// The scratch list of waiting entries to look at, empty.
    pub(in super::super) fn take_wake_scratch(&mut self) -> Vec<u32> {
        let mut v = std::mem::take(&mut self.wake_scratch);
        v.clear();
        v
    }

    /// Keeps the scratch list for the next wake.
    pub(in super::super) fn put_wake_scratch(&mut self, v: Vec<u32>) {
        let mut v = v;
        v.reclaim();
        self.wake_scratch = v;
    }

    /// Wakes the writer of entry `at`, if the entry is current and the
    /// writer has room (or its part ended).
    pub(in super::super) fn wake_at(
        &mut self,
        at: u32,
        buffer: u64,
        events: &mut VecDeque<CoreEvent>,
    ) -> bool {
        let key = self.send_waiters[at as usize];
        self.wake_key(key, at, buffer, events)
    }

    fn wake_key(
        &mut self,
        key: StreamKey,
        at: u32,
        buffer: u64,
        events: &mut VecDeque<CoreEvent>,
    ) -> bool {
        let Some(send) = self.send(key) else {
            return false;
        };
        if send.waiter != Some(at) || (send.outcome.is_none() && self.send_room(key, buffer) == 0) {
            return false;
        }
        if let Some(send) = self.send_mut(key) {
            send.waiter = None;
        }
        self.waiters_gone += 1;
        // Waking re-syncs the part's standing; a share that grew wakes no
        // one more while writers are being woken.
        self.sync_holder(key);
        self.notify_writable(key, events);
        true
    }

    /// Looks at every entry, wakes the writers with room, and drops the
    /// entries that are no longer current.
    pub(in super::super) fn wake_every(&mut self, buffer: u64, events: &mut VecDeque<CoreEvent>) {
        let mut waiters = std::mem::take(&mut self.send_waiters);
        let mut kept = 0;
        for at in 0..waiters.len() {
            let k = waiters[at];
            if self.wake_key(k, entry(at), buffer, events) {
                continue;
            }
            let current = self.send(k).is_some_and(|s| s.waiter == Some(entry(at)));
            if current {
                waiters[kept] = k;
                self.renumber_waiter(k, kept);
                kept += 1;
            }
        }
        waiters.truncate(kept);
        // Writers that began to wait meanwhile come after.
        for k in std::mem::take(&mut self.send_waiters) {
            self.renumber_waiter(k, waiters.len());
            waiters.push(k);
        }
        self.waiters_gone = 0;
        waiters.reclaim();
        self.send_waiters = waiters;
    }

    /// Moves a waiting writer's entry to `at`.
    fn renumber_waiter(&mut self, key: StreamKey, at: usize) {
        let at = Some(entry(at));
        let moved = self
            .send(key)
            .is_some_and(|s| s.waiter.is_some() && s.waiter != at);
        if moved && let Some(send) = self.send_mut(key) {
            send.waiter = at;
        }
    }

    /// Whether the writer of entry `at` would be woken now (debug builds
    /// check the ledger's candidates against it).
    #[cfg(debug_assertions)]
    pub(in super::super) fn has_room_at(&self, at: usize, buffer: u64) -> bool {
        let k = self.send_waiters[at];
        self.send(k).is_some_and(|s| {
            s.waiter == Some(entry(at)) && (s.outcome.is_some() || self.send_room(k, buffer) > 0)
        })
    }

    // ---- write marks ---------------------------------------------------------

    /// Records `n` bytes the application just wrote at `now`; `waiting`
    /// when the write could not take all its data and waits for space.
    pub(in super::super) fn mark_write(
        &mut self,
        key: StreamKey,
        n: u64,
        waiting: bool,
        mp: bool,
        now: Instant,
    ) {
        let Some(send) = self.send(key) else {
            return;
        };
        // Nothing to record: no bytes, and the writer waits as before (a
        // wait in a multipath session already dated).
        let dated = |a: &Age| !waiting || a.wait_start.is_some();
        if n == 0
            && send.waits.waiting == waiting
            && (!mp || send.waits.age.as_deref().is_some_and(dated))
        {
            return;
        }
        let domain = self.chunks.domain.as_ref();
        let Some(send) = self.slab.get_mut(key).and_then(|s| s.send.as_mut()) else {
            return;
        };
        if n > 0 {
            send.waits.bulk = send.buf.len() + send.cold().reserved > SHARE_FLOOR;
        }
        let send_was_waiting = send.waits.waiting;
        let started = waiting && !send.waits.waiting;
        let ended = !waiting && send.waits.waiting;
        send.waits.waiting = waiting;
        if !mp {
            // Only the fair share needs to know: no ages on a single pipe.
            return;
        }
        let end = send.written;
        let done = send.committed();
        let a = send.waits.age_mut();
        a.pending = a.pending.saturating_sub(n);
        if !send_was_waiting
            && a.wait_end
                .is_some_and(|end| now.saturating_duration_since(end) > MARK_MERGE)
        {
            a.refill = None;
        }
        if let Some(r) = &mut a.refill {
            r.accept(n);
        }
        // A wait that began before the session became multipath (a writer
        // blocked since before establishment) has no start yet: it starts
        // now rather than never.
        if started || (waiting && a.wait_start.is_none()) {
            // A write that starts waiting within 1 ms of the previous one
            // completing continues that wait.
            let continues = a
                .wait_end
                .is_some_and(|e| now.saturating_duration_since(e) <= MARK_MERGE);
            if !continues || a.wait_start.is_none() {
                a.wait_start = Some(now);
            }
        }
        let at = if waiting || ended {
            a.wait_start.unwrap_or(now)
        } else {
            now
        };
        if ended {
            a.wait_end = Some(now);
        }
        if n == 0 {
            return;
        }
        while a.marks.front().is_some_and(|&(e, _)| e <= done) {
            a.marks.pop_front();
        }
        if let Some(back) = a.marks.back_mut()
            && at.saturating_duration_since(back.1) <= MARK_MERGE
            && back.1 <= at
        {
            back.0 = end;
            return;
        }
        if a.marks.len() == a.marks.capacity()
            && let Some(domain) = domain
            && !domain.grow_observations::<(u64, Instant)>(&mut a.space, a.marks.capacity(), |n| {
                a.marks.reserve_exact(n);
            })
        {
            // Preserve the oldest waiting timestamp if the optional
            // finer-grained timing sample cannot be funded.
            if let Some(back) = a.marks.back_mut() {
                back.0 = end;
            }
            return;
        }
        a.marks.push_back((end, at));
    }

    // ---- capacity waits ------------------------------------------------------

    /// A sending part waits for `min` bytes of send capacity (with several
    /// waiters, the smallest threshold counts); `false` when the part is
    /// gone.
    pub(in super::super) fn add_capacity_wait(&mut self, key: StreamKey, min: u64) -> bool {
        let Some(send) = self.slab.get_mut(key).and_then(|s| s.send.as_mut()) else {
            return false;
        };
        // Several waiters may wait with different thresholds: the part is
        // notified at the smallest, and a waiter with a larger one checks
        // again and registers again.
        let wait = &mut send.cold_mut().capacity_wait;
        if let Some(m) = wait {
            *m = (*m).min(min);
        } else {
            *wait = Some(min);
            self.capacity_waiters.push(key);
        }
        true
    }

    /// The send capacity a part waits for.
    pub(in super::super) fn capacity_wait(&self, key: StreamKey) -> Option<u64> {
        self.send(key)?.cold().capacity_wait
    }

    /// A part's capacity wait is over; its entry leaves the list.
    pub(in super::super) fn end_capacity_wait(&mut self, key: StreamKey) {
        self.clear_capacity_wait(key);
        if let Some(i) = self.capacity_waiters.iter().position(|&k| k == key) {
            self.capacity_waiters.swap_remove(i);
        }
    }

    /// A part's capacity wait is over (its entry is dropped by the caller).
    pub(in super::super) fn clear_capacity_wait(&mut self, key: StreamKey) {
        if let Some(send) = self.send_mut(key) {
            send.cold_mut().capacity_wait = None;
        }
    }

    /// The parts waiting for send capacity, taken out to be looked at.
    pub(in super::super) fn take_capacity_waiters(&mut self) -> Vec<StreamKey> {
        std::mem::take(&mut self.capacity_waiters)
    }

    /// The parts still waiting after a look, none of them stale.
    pub(in super::super) fn restore_capacity_waiters(&mut self, waiters: Vec<StreamKey>) {
        self.capacity_waiters = waiters;
        self.capacity_gone = 0;
    }
}
