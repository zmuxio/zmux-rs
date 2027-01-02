//! The running aggregates the multipath scheduler reads at every decision per urgency level the
//! ready data within stream credit (X of tier saturation, the backlog of `spread-eta`), in total
//! and per direction in order (the round robin's share of ECF's backlog), and the incremental
//! directions with data ready (BLEST's n), the reinjected information pending, the oldest wait
//! start, per pipe the expected bytes of the directions bound to it (`A_p` of `affinity`), the
//! directions with new data by how a decision treats them, the waiting writers, and the redundant
//! copy bytes outstanding.
//!
//! The ledger keeps what each stream contributes. The stream slab notes
//! every stream it hands out for change, and those are brought up to date
//! before any read ([`crate::proto::session::SessionCore::ledger`]), so no change can bypass
//! the aggregates and a read costs O(1), or O(log n), instead of a pass
//! over the streams. Debug builds check them against a recount.

use crate::util::Reclaim;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

mod amounts;

use amounts::Amounts;

use crate::proto::session::stream::{SendPart, StreamKey};
use crate::proto::session::{LaneId, PipeId, Redundancy, Scheduler};

/// Tags kept in the ledger, empty ones included, before the empty ones are
/// dropped: the fixed tags (Lost, eight Chunk levels, `SessionAffinity`,
/// `RoundRobin`, Each) and the Bound tags of a few pipes.
const TAGS_KEPT: usize = 32;

/// What one scheduled stream direction contributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::proto::session) struct Share {
    /// Its queue (urgency level).
    pub(in crate::proto::session) level: u8,
    /// Ready data within the stream credit.
    pub(in crate::proto::session) ready: u64,
    /// The direction is incremental: the round robin of its level serves
    /// it in turns.
    incremental: bool,
    restricted: bool,
    /// Reinjected bytes pending.
    lost: u64,
    /// New data is ready and the direction holds at most 64 KiB unsent: a
    /// small direction whose data is latency-sensitive.
    small: bool,
    /// When its oldest ready data started to wait, session credit aside.
    mark: Option<Instant>,
    /// When its writer started to wait or its reinjected information was
    /// queued, whichever is first.
    wait: Option<Instant>,
    /// The pipe it is bound to, and its expected bytes.
    load: Option<(u64, u64)>,
    /// How a decision for a pipe treats it.
    pub(in crate::proto::session) tag: Tag,
    /// The writer shared by directions whose placement can be judged together.
    lane: Option<LaneId>,
}

/// How a scheduling decision for a pipe treats a direction with new data
/// (`data_for_pipe`): alike for all directions of a tag, or one by one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::proto::session) enum Tag {
    /// Lost data pending: it goes before the direction's new data, and alike
    /// for every direction.
    Lost,
    /// `affinity`, bound to this pipe: it goes there while the pipe is
    /// usable, and nowhere else.
    Bound(u64),
    /// `spread-eta` with a whole chunk ready within stream credit, by
    /// urgency.
    Chunk(u8),
    /// `session-affinity`, and the session's `spread-round-robin`: one
    /// pipe for all.
    SessionAffinity,
    RoundRobin,
    /// Any other: looked at one by one.
    Each,
}

impl Share {
    /// The contribution of a sending part: `None` unless it is queued.
    /// `policy` is the session's scheduling policy, `chunk` its spread
    /// chunk, `redundancy` its redundancy setting.
    pub(in crate::proto::session) fn of(
        send: &SendPart,
        policy: &Scheduler,
        chunk: u64,
        redundancy: Redundancy,
    ) -> Option<Self> {
        let level = send.queued?;
        let raw = send.buf.len() + send.preamble_left as u64;
        let ready = send.demand().min(send.max_data.saturating_sub(send.offset));
        let losing = send.has_lost();
        let (mark, wait) = send.wait_starts(ready > 0);
        let m = send.mp();
        let tag = match m.scheduler.as_ref().unwrap_or(policy) {
            _ if losing => Tag::Lost,
            _ if m.leaving.is_some() => Tag::Each,
            // Either pipe of its pair may take it, whatever the policy.
            _ if crate::proto::session::redundancy::redundant(send, redundancy) => Tag::Each,
            Scheduler::Affinity => match m.bound {
                Some(pipe) => Tag::Bound(pipe),
                None => Tag::Each,
            },
            Scheduler::SpreadEta if raw >= chunk && ready >= chunk => {
                Tag::Chunk(send.priority.urgency())
            }
            Scheduler::SessionAffinity => Tag::SessionAffinity,
            Scheduler::SpreadRoundRobin if m.scheduler.is_none() => Tag::RoundRobin,
            _ => Tag::Each,
        };
        Some(Self {
            level,
            ready,
            restricted: matches!(
                m.scheduler.as_ref().unwrap_or(policy),
                Scheduler::SessionAffinity
            ),
            incremental: send.priority.incremental(),
            lost: m.lost.iter().map(|(a, b)| b - a).sum(),
            small: ready > 0 && raw <= crate::proto::session::streams::SHARE_FLOOR,
            mark,
            wait,
            load: m.bound.map(|pipe| (pipe, send.demand())),
            tag,
            lane: None,
        })
    }
}

/// The expected bytes of the directions bound to one pipe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PipeLoad {
    pipe: u64,
    streams: u64,
    /// The sum of the known expected bytes.
    bytes: u128,
}

/// A writer waiting for send-buffer room,
/// with its entry in the list of waiting writers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::proto::session) enum Waiter {
    /// One whose room depends only on the bytes it holds: it counts in the
    /// fair share, has no limit of its own, and its part goes on.
    Holds { held: u64, at: u32 },
    /// Any other, which only a look at the part tells.
    Other { at: u32 },
}

impl Waiter {
    pub(in crate::proto::session) fn of(send: &SendPart) -> Option<Self> {
        let at = send.waiter?;
        let plain = send.outcome.is_none()
            && send.waits.holding
            && send.cold().send_limit.is_none()
            && !send.state.is_terminal();
        Some(if plain {
            Self::Holds {
                held: send.buf.len(),
                at,
            }
        } else {
            Self::Other { at }
        })
    }
}

/// The contributions counted for one stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    key: StreamKey,
    share: Option<Share>,
    waiter: Option<Waiter>,
    copies: u64,
}

/// What a stream contributes, worked out from its sending part.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::proto::session) struct Parts {
    pub(in crate::proto::session) share: Option<Share>,
    pub(in crate::proto::session) waiter: Option<Waiter>,
    /// Its redundant copy bytes outstanding.
    pub(in crate::proto::session) copies: u64,
}

/// The running aggregates (see the module documentation).
#[derive(Debug, Default)]
pub(crate) struct Ledger {
    /// The contributions counted for each slab slot.
    entries: Vec<Option<Entry>>,
    ready: [u64; 8],
    restricted: u64,
    /// Per level, the ready data of each incremental direction that has
    /// some, in order, and how many they are; and the ready data of the
    /// non-incremental ones, which the round robin serves in full (`N_u`).
    amounts: Option<Box<[Amounts; 8]>>,
    sharers: [u64; 8],
    whole: [u64; 8],
    lost: u64,
    losing: u64,
    /// Scheduled small directions with new data ready.
    small: u64,
    /// Multisets of the wait starts.
    marks: BTreeMap<Instant, u64>,
    waits: BTreeMap<Instant, u64>,
    loads: Vec<PipeLoad>,
    /// The directions with new data, by how a decision treats them.
    tags: BTreeMap<(Tag, Option<LaneId>), BTreeSet<StreamKey>>,
    /// The entries of the waiting writers whose room depends only on the
    /// bytes they hold, by those bytes, and of the others, with their
    /// streams (while entries are renumbered, two streams may name one for
    /// a moment).
    holds: BTreeSet<(u64, u32, StreamKey)>,
    others: BTreeSet<(u32, StreamKey)>,
    /// Redundant copy bytes outstanding.
    copies: u64,
}

fn add(set: &mut BTreeMap<Instant, u64>, t: Option<Instant>) {
    if let Some(t) = t {
        *set.entry(t).or_default() += 1;
    }
}

fn sub(set: &mut BTreeMap<Instant, u64>, t: Option<Instant>) {
    if let Some(t) = t
        && let std::collections::btree_map::Entry::Occupied(mut e) = set.entry(t)
    {
        *e.get_mut() -= 1;
        if *e.get() == 0 {
            e.remove();
        }
    }
}

static EMPTY_AMOUNTS: [Amounts; 8] = [const { Amounts::EMPTY }; 8];

impl Ledger {
    fn amounts(&self) -> &[Amounts; 8] {
        self.amounts.as_deref().unwrap_or(&EMPTY_AMOUNTS)
    }

    pub(in crate::proto::session) const SLOT: usize = 3 * size_of::<Option<Entry>>();

    pub(super) fn amounts_heap_bytes(&self) -> usize {
        self.amounts.as_deref().map_or(0, size_of_val)
            + self.entries.capacity() * size_of::<Option<Entry>>()
            + self.loads.capacity() * size_of::<PipeLoad>()
    }

    /// Brings the contributions of `key` up to date.
    pub(in crate::proto::session) fn update(&mut self, key: StreamKey, p: Parts) {
        let slot = key.slot as usize;
        let new = (p != Parts::default()).then_some(Entry {
            key,
            share: p.share,
            waiter: p.waiter,
            copies: p.copies,
        });
        if self.entries.len() <= slot {
            if new.is_none() {
                return;
            }
            self.entries.resize(slot + 1, None);
        }
        let old = self.entries[slot];
        if old == new {
            return;
        }
        if new.is_none() && old.is_some_and(|e| e.key != key) {
            // A stale key (a discarded stream's, the slot reused since)
            // must not clear the entry of the stream that has it now.
            return;
        }
        // A removed stream's key goes first, so a different key here is a
        // stale one.
        self.entries[slot] = new;
        if new.is_none() && slot + 1 == self.entries.len() {
            while self.entries.last().is_some_and(Option::is_none) {
                self.entries.pop();
            }
            self.entries.reclaim();
        }
        self.count_tag(
            key,
            old.and_then(|e| e.share).map(|s| (s.tag, s.lane)),
            p.share.map(|s| (s.tag, s.lane)),
        );
        self.count(old.and_then(|e| e.share), p.share);
        let (a, b) = (old.and_then(|e| e.waiter), p.waiter);
        if a != b {
            if let Some(w) = a {
                self.count_waiter(key, w, false);
            }
            if let Some(w) = b {
                self.count_waiter(key, w, true);
            }
        }
        self.copies = self.copies - old.map_or(0, |e| e.copies) + p.copies;
    }

    fn count_waiter(&mut self, key: StreamKey, w: Waiter, add_it: bool) {
        match (w, add_it) {
            (Waiter::Holds { held, at }, true) => self.holds.insert((held, at, key)),
            (Waiter::Holds { held, at }, false) => self.holds.remove(&(held, at, key)),
            (Waiter::Other { at }, true) => self.others.insert((at, key)),
            (Waiter::Other { at }, false) => self.others.remove(&(at, key)),
        };
    }

    /// Adds the entries of the waiting writers that may have room when
    /// room starts below `below` bytes held: those holding less, but not
    /// less than `from`, and the others unless `from` is above 0 (they
    /// were taken before).
    pub(in crate::proto::session) fn waiters_below(
        &self,
        below: u64,
        from: u64,
        out: &mut Vec<u32>,
    ) {
        let least = StreamKey {
            slot: 0,
            generation: 0,
        };
        if from < below {
            let range = (from, 0, least)..(below, 0, least);
            out.extend(self.holds.range(range).map(|&(_, at, _)| at));
        }
        if from == 0 {
            out.extend(self.others.iter().map(|&(at, _)| at));
        }
    }

    fn entry(&self, key: StreamKey) -> Option<Entry> {
        match self.entries.get(key.slot as usize) {
            Some(&Some(e)) if e.key == key => Some(e),
            _ => None,
        }
    }

    /// Replaces a contribution `old` by `new`, touching the multisets only
    /// where they differ.
    fn count(&mut self, old: Option<Share>, new: Option<Share>) {
        if old == new {
            return;
        }
        if let Some(s) = old {
            self.ready[usize::from(s.level)] -= s.ready;
            if s.restricted {
                self.restricted -= s.ready;
            }
            self.lost -= s.lost;
            self.losing -= u64::from(matches!(s.tag, Tag::Lost));
            self.small -= u64::from(s.small);
        }
        if let Some(s) = new {
            self.ready[usize::from(s.level)] += s.ready;
            if s.restricted {
                self.restricted += s.ready;
            }
            self.lost += s.lost;
            self.losing += u64::from(matches!(s.tag, Tag::Lost));
            self.small += u64::from(s.small);
        }
        let ready =
            |s: Share| (s.ready > 0).then_some((usize::from(s.level), s.ready, s.incremental));
        let (a, b) = (old.and_then(ready), new.and_then(ready));
        if a != b {
            if let Some((level, r, incremental)) = a {
                if incremental {
                    self.amounts.as_mut().expect("counted incremental amount")[level].remove(r);
                    self.sharers[level] -= 1;
                } else {
                    self.whole[level] -= r;
                }
            }
            if let Some((level, r, incremental)) = b {
                if incremental {
                    self.amounts.get_or_insert_with(Box::default)[level].insert(r);
                    self.sharers[level] += 1;
                } else {
                    self.whole[level] += r;
                }
            }
        }
        let (a, b) = (old.and_then(|s| s.mark), new.and_then(|s| s.mark));
        if a != b {
            sub(&mut self.marks, a);
            add(&mut self.marks, b);
        }
        let (a, b) = (old.and_then(|s| s.wait), new.and_then(|s| s.wait));
        if a != b {
            sub(&mut self.waits, a);
            add(&mut self.waits, b);
        }
        let (a, b) = (old.and_then(|s| s.load), new.and_then(|s| s.load));
        if a != b {
            if let Some((pipe, e)) = a {
                self.count_load(pipe, e, false);
            }
            if let Some((pipe, e)) = b {
                self.count_load(pipe, e, true);
            }
        }
    }

    fn count_tag(
        &mut self,
        key: StreamKey,
        old: Option<(Tag, Option<LaneId>)>,
        new: Option<(Tag, Option<LaneId>)>,
    ) {
        if old == new {
            return;
        }
        // A set that empties is kept, with its node: a direction that
        // leaves its queue and comes back (a stream drained and written
        // again, thousands of times a second at 10 Gbit/s) allocates
        // nothing. Empty sets are dropped only when a new tag needs room
        // beyond a few dozen (tags of pipes gone).
        if let Some(t) = old
            && let Some(set) = self.tags.get_mut(&t)
        {
            set.remove(&key);
        }
        if let Some(t) = new {
            if !self.tags.contains_key(&t) && self.tags.len() >= TAGS_KEPT {
                self.tags.retain(|_, s| !s.is_empty());
            }
            self.tags.entry(t).or_default().insert(key);
        }
    }

    fn count_load(&mut self, pipe: u64, expected: u64, add_it: bool) {
        let i = if let Some(i) = self.loads.iter().position(|l| l.pipe == pipe) {
            i
        } else {
            self.loads.push(PipeLoad {
                pipe,
                ..PipeLoad::default()
            });
            self.loads.len() - 1
        };
        let l = &mut self.loads[i];
        if add_it {
            l.streams += 1;
        } else {
            l.streams -= 1;
        }
        if add_it {
            l.bytes += u128::from(expected);
        } else {
            l.bytes -= u128::from(expected);
        }
        if l.streams == 0 {
            self.loads.swap_remove(i);
        }
    }

    /// The contribution of a scheduled stream direction.
    pub(in crate::proto::session) fn share(&self, key: StreamKey) -> Option<Share> {
        self.entry(key)?.share
    }

    /// Ready data within stream credit of the levels below `levels`.
    pub(in crate::proto::session) fn ready_below(&self, levels: usize) -> u64 {
        self.ready[..levels.min(8)].iter().sum()
    }

    /// The ready data within stream credit of level `level`.
    pub(in crate::proto::session) fn ready_at(&self, level: u8) -> u64 {
        self.ready.get(usize::from(level)).copied().unwrap_or(0)
    }

    /// The ready data within stream credit of level `level` that comes
    /// before `cap` bytes of an incremental direction: every
    /// non-incremental direction's in full (`N_u`), each incremental one's up
    /// to `cap`.
    pub(in crate::proto::session) fn ready_capped(&self, level: u8, cap: u64) -> u64 {
        let l = usize::from(level);
        let shared = self
            .amounts()
            .get(l)
            .map_or(0, |a| u64::try_from(a.capped_sum(cap)).unwrap_or(u64::MAX));
        self.whole
            .get(l)
            .copied()
            .unwrap_or(0)
            .saturating_add(shared)
    }

    /// The incremental directions of level `level` with data ready within
    /// stream credit.
    pub(in crate::proto::session) fn sharers(&self, level: u8) -> u64 {
        self.sharers.get(usize::from(level)).copied().unwrap_or(0)
    }

    /// Count only the scheduled prefix covered by session credit. The
    /// aggregate suffices unless credit cuts through a mix of policies.
    pub(super) fn restricted_within(
        &self,
        mut room: u64,
        ready: u64,
        queue: impl Iterator<Item = StreamKey>,
    ) -> u64 {
        if room >= ready || self.restricted == 0 || self.restricted == ready {
            return self.restricted.min(room);
        }
        let mut restricted = 0;
        for s in queue.filter_map(|key| self.share(key)) {
            let n = room.min(s.ready);
            if s.restricted {
                restricted += n;
            }
            room -= n;
            if room == 0 {
                break;
            }
        }
        restricted
    }

    /// Reinjected bytes pending.
    pub(in crate::proto::session) fn lost(&self) -> u64 {
        self.lost
    }

    /// Redundant copy bytes outstanding.
    pub(in crate::proto::session) fn copies(&self) -> u64 {
        self.copies
    }

    /// The directions with new data, by how a decision treats them.
    pub(in crate::proto::session) fn tags(
        &self,
    ) -> impl Iterator<Item = ((Tag, Option<LaneId>), &BTreeSet<StreamKey>)> {
        self.tags
            .iter()
            .filter(|(_, s)| !s.is_empty())
            .map(|(&t, s)| (t, s))
    }

    /// Whether a scheduled small direction has new data ready.
    pub(in crate::proto::session) fn any_small(&self) -> bool {
        self.small > 0
    }

    /// Whether a scheduled direction has reinjected information pending.
    pub(in crate::proto::session) fn any_lost(&self) -> bool {
        self.losing > 0
    }

    /// The earliest start of the ready data's waits, and of the writers'
    /// waits and the reinjections.
    pub(in crate::proto::session) fn oldest(&self) -> (Option<Instant>, Option<Instant>) {
        let first = |m: &BTreeMap<Instant, u64>| m.first_key_value().map(|(&t, _)| t);
        (first(&self.marks), first(&self.waits))
    }

    /// `A_p`: the expected bytes of the directions bound to `pipe`, but for
    /// `except`'s.
    pub(in crate::proto::session) fn load(&self, pipe: u64, except: StreamKey) -> u64 {
        let Some(l) = self.loads.iter().find(|l| l.pipe == pipe) else {
            return 0;
        };
        let mut sum = l.bytes;
        if let Some((p, e)) = self.share(except).and_then(|s| s.load)
            && p == pipe
        {
            sum -= u128::from(e);
        }
        u64::try_from(sum).unwrap_or(u64::MAX)
    }

    /// Debug builds: the aggregates equal `fresh`, a recount.
    #[cfg(debug_assertions)]
    fn check(&self, fresh: &Self) {
        let entries = |l: &Self| -> Vec<Entry> { l.entries.iter().flatten().copied().collect() };
        debug_assert_eq!(entries(self), entries(fresh), "ledger: stale contributions");
        debug_assert_eq!(self.ready, fresh.ready, "ledger: ready data");
        debug_assert_eq!(self.restricted, fresh.restricted, "ledger: restricted data");
        debug_assert!(
            self.amounts()
                .iter()
                .zip(fresh.amounts())
                .all(|(a, b)| a.items() == b.items()),
            "ledger: ready amounts"
        );
        debug_assert_eq!(self.sharers, fresh.sharers, "ledger: sharers");
        debug_assert_eq!(
            self.whole, fresh.whole,
            "ledger: non-incremental ready data"
        );
        debug_assert_eq!(self.lost, fresh.lost, "ledger: lost bytes");
        debug_assert_eq!(self.losing, fresh.losing, "ledger: lost parts");
        debug_assert_eq!(self.small, fresh.small, "ledger: small directions");
        debug_assert_eq!(self.marks, fresh.marks, "ledger: marks");
        debug_assert_eq!(self.waits, fresh.waits, "ledger: waits");
        let sorted = |v: &[PipeLoad]| {
            let mut v = v.to_vec();
            v.sort_by_key(|l| l.pipe);
            v
        };
        debug_assert_eq!(
            sorted(&self.loads),
            sorted(&fresh.loads),
            "ledger: pipe loads"
        );
        debug_assert!(self.tags().eq(fresh.tags()), "ledger: decision tags");
        debug_assert_eq!(self.holds, fresh.holds, "ledger: waiting writers");
        debug_assert_eq!(self.others, fresh.others, "ledger: other writers");
        debug_assert_eq!(self.copies, fresh.copies, "ledger: copy bytes");
    }
}

impl crate::proto::session::SessionCore {
    /// The ledger of a multipath session, brought up to date with the
    /// streams changed since the last read. Debug builds check it against
    /// a recount.
    pub(in crate::proto::session) fn ledger(&self) -> Option<std::cell::Ref<'_, Ledger>> {
        let mp = self.mp.as_deref()?;
        let ledger = mp.ledger();
        // A read nested in another (a `Ref` held up the call chain) sees the
        // outer read's snapshot: the refresh is the outermost read's.
        if self.streams.has_touched()
            && let Ok(mut l) = ledger.try_borrow_mut()
        {
            self.streams.take_touched(|key, s| {
                let parts = s
                    .and_then(|s| s.send.as_ref())
                    .map_or_else(Parts::default, |send| self.parts_of(key, send));
                l.update(key, parts);
            });
        }
        let l = ledger.borrow();
        #[cfg(debug_assertions)]
        if self.streams.len() <= 64 {
            l.check(&self.recount());
        }
        Some(l)
    }

    /// What a stream contributes to the ledger.
    fn parts_of(&self, key: StreamKey, send: &SendPart) -> Parts {
        let mut share = Share::of(
            send,
            &self.config.scheduling.scheduler,
            self.config.scheduling.spread_chunk as u64,
            self.config.scheduling.redundancy,
        );
        if let Some(s) = &mut share {
            // Read the lane index when the direction changes, not on every
            // readiness probe. The open batch binds its directions already.
            let mut lanes = self.atts.iter().filter_map(|a| {
                let l = a.out()?.lanes()?;
                let n = l
                    .bound(key)
                    .or_else(|| l.in_batch(key).then_some(self.tx_lane))?;
                Some(PipeId(a.id()).lane(n))
            });
            s.lane = lanes.next();
            // One lane cannot describe the choices on several pipes.
            if s.tag != Tag::Lost && lanes.next().is_some() {
                s.tag = Tag::Each;
            }
        }
        Parts {
            share,
            waiter: Waiter::of(send),
            copies: send.copies_outstanding(),
        }
    }

    /// A ledger counted from scratch, from the scheduler queues, the
    /// waiting writers and the directions with copies outstanding.
    #[cfg(debug_assertions)]
    fn recount(&self) -> Ledger {
        let mut fresh = Ledger::default();
        let mut keys: Vec<StreamKey> = Vec::new();
        for (u, q) in self.streams.queue().levels().iter().enumerate() {
            for key in q.iter().map(|ready| ready.key) {
                if let Some(send) = self.streams.send(key) {
                    debug_assert_eq!(
                        send.queued.map(usize::from),
                        Some(u),
                        "queued at another level"
                    );
                    keys.push(key);
                }
            }
        }
        keys.extend(self.streams.send_waiters());
        keys.extend(self.streams.keys().filter(|&k| {
            self.streams
                .send(k)
                .is_some_and(|send| send.copies_outstanding() > 0)
        }));
        keys.sort_unstable();
        keys.dedup();
        for key in keys {
            if let Some(send) = self.streams.send(key) {
                fresh.update(key, self.parts_of(key, send));
            }
        }
        fresh
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stale key (a discarded stream's, its slot reused) never touches
    /// the entry of the stream that has the slot now.
    #[test]
    fn a_stale_key_leaves_the_slots_new_owner_alone() {
        let old = StreamKey {
            slot: 3,
            generation: 1,
        };
        let new = StreamKey {
            slot: 3,
            generation: 2,
        };
        let mut l = Ledger::default();
        l.update(
            new,
            Parts {
                copies: 7,
                ..Parts::default()
            },
        );
        l.update(old, Parts::default());
        assert_eq!(l.entry(new).map(|e| e.copies), Some(7));
    }
}
