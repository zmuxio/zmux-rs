//! Opportunistic reinjection: sends the lowest unacknowledged data of a
//! stream once more when it is late on its pipe and another one delivers it
//! earlier.

use std::cell::RefCell;
use std::collections::{BTreeMap, BinaryHeap};
use std::time::{Duration, Instant};

use crate::proto::session::binding::{JUDGE_EVERY, copy_arrival};
use crate::proto::session::output::{Copied, Records};
use crate::proto::session::pipes::{OutPipe, OutState};
use crate::proto::session::stream::{Carry, SendPart};
use crate::proto::session::tier::Gate;
use crate::proto::session::{SessionCore, StreamKey};
use crate::util::f64_of;

/// What was sent again of each stream although the pipe that carries it
/// still works.
#[derive(Debug, Default)]
pub(crate) struct Repairs {
    copies: BTreeMap<StreamKey, Vec<RepairCopy>>,
    /// The pipes that carried copies of a stream that counted on them.
    copied: BTreeMap<StreamKey, Vec<u64>>,
    watch: RefCell<Watch>,
}

/// When to look at the streams in flight for late data, and what the last
/// look found. Between looks no stream is examined but those in `due`.
#[derive(Debug, Default)]
struct Watch {
    /// The next look. An input that may bring a repair forward brings the
    /// look forward ([`Repairs::look_by`]).
    next: Option<Instant>,
    /// Set when the last look left streams aside whose repair another input
    /// may allow. Time is one: a silent pipe seems slower as it goes by. So
    /// a write opportunity looks again from here on, but no timer does.
    waiting: Option<Instant>,
    /// More is late than `due` lists.
    more: bool,
    /// The late data that some pipe delivers earlier, the earliest sent
    /// last: no more than may be on its way as copies at a time.
    due: Vec<DueRepair>,
    /// Scratch: the pipes as one look sees them.
    routes: Vec<Route>,
    /// Scratch: the pipes whose late data has no copy for this writer.
    passed: Vec<u64>,
    #[cfg(test)]
    examined: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct DueRepair {
    sent: Instant,
    key: StreamKey,
    original: Original,
    len: u64,
    /// It is late for a pipe that could take it at the last look; else only
    /// for one that could not then.
    ripe: bool,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct RepairCopy {
    pub(super) target: u64,
    pub(super) start: u64,
    pub(super) end: u64,
}

/// The frame that holds the lowest unacknowledged data of a stream: its
/// pipe, its record's position there and its stream offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Original {
    pipe: u64,
    pos: u64,
    off: u64,
}

/// The data that holds up a stream, and where and when it was sent.
#[derive(Debug, Clone, Copy)]
struct Blocking {
    key: StreamKey,
    /// The part to copy: the unacknowledged rest of the frame.
    start: u64,
    end: u64,
    /// The original handoff and its frozen confirmation wait.
    original: Original,
    sent: Instant,
    /// The handoff, or the last growth of the acknowledged prefix: one that
    /// still grows is not overdue.
    from: Instant,
    source_wait: Duration,
}

impl Blocking {
    /// The range with the whole preamble, which goes in one frame.
    fn whole(self, send: &SendPart) -> Self {
        let start = if self.start < send.base {
            0
        } else {
            self.start
        };
        Self { start, ..self }
    }

    /// When a copy is worth it that is so `after` the last progress.
    fn late_at(&self, after: Duration) -> Option<Instant> {
        self.from.checked_add(after)
    }
}

struct Opportunity {
    range: Blocking,
    penalize: bool,
}

/// What the choice of a repair needs of a pipe with a round trip, in seconds
/// and bytes per second.
#[derive(Debug)]
struct Route {
    id: u64,
    /// What it proved, 0 for nothing.
    low: f64,
    /// When the first byte of a copy arrives.
    arrival: f64,
    owd: f64,
    /// The round trip above its minimum.
    excess: f64,
    error: f64,
    /// What the delay of its acknowledgements hides at the least.
    batching: f64,
    /// The pipe is about to be judged by its stall.
    suspect: bool,
    /// Its last delivery proof, while it may be relied on.
    proof: Option<Instant>,
    /// The bytes it takes now. What makes it none changes from one write to
    /// the next, and only delays a copy.
    room: u64,
}

/// The pipes that deliver a range earlier than the one that carries it.
#[derive(Debug, Clone, Copy, Default)]
struct Targets {
    /// The first to deliver it of those that can take it now, and the time
    /// from the handoff after which that is worth a copy.
    now: Option<(u64, Duration)>,
    /// The same time of the first of those that cannot.
    later: Option<Duration>,
}

impl Repairs {
    pub(super) fn forget(&mut self, key: StreamKey) {
        self.copies.remove(&key);
        self.copied.remove(&key);
    }

    /// Pipe `id` carried a copy of `key`.
    pub(super) fn note_copy(&mut self, id: u64, key: StreamKey) {
        let pipes = self.copied.entry(key).or_default();
        if !pipes.contains(&id) {
            pipes.push(id);
        }
    }

    pub(super) fn copied_on(&self, key: StreamKey) -> &[u64] {
        self.copied.get(&key).map_or(&[], Vec::as_slice)
    }

    pub(super) fn copies(&self, key: StreamKey) -> &[RepairCopy] {
        self.copies.get(&key).map_or(&[], Vec::as_slice)
    }

    pub(super) fn heap_bytes(&self) -> usize {
        let watch = self.watch.borrow();
        watch.due.capacity() * size_of::<DueRepair>()
            + watch.routes.capacity() * size_of::<Route>()
            + watch.passed.capacity() * size_of::<u64>()
    }

    /// How many times a stream was examined for late data.
    #[cfg(test)]
    pub(super) fn examined(&self) -> u64 {
        self.watch.borrow().examined
    }

    /// Looks for late data at `at`, unless a look comes earlier.
    pub(super) fn look_by(&mut self, at: Option<Instant>) {
        self.watch.get_mut().look_by(at);
    }

    /// Delivery proof, an estimate or a pipe changed: what waits may go now.
    pub(in crate::proto::session) fn input_changed(&mut self, now: Instant) {
        let watch = self.watch.get_mut();
        if watch.waiting.is_some() {
            watch.look_by(Some(now));
        }
    }
}

impl Targets {
    // Choose the minimum ETA over destinations that can admit this exact
    // range. The ACK detector independently chooses by PTO plus queue.
    fn of(core: &SessionCore, b: &Blocking, routes: &[Route]) -> Self {
        let mut found = Self::default();
        let from = b.original.pipe;
        let Some(source) = routes.iter().find(|r| r.id == from && !r.suspect) else {
            return found;
        };
        let len = b.end - b.start;
        let source_arrival = source.owd + source.excess;
        let (mut first, mut blocked) = (f64::INFINITY, f64::INFINITY);
        for r in routes {
            if r.id == from
                || r.suspect
                || r.low <= 0.0
                || r.proof.is_none_or(|proof| proof <= b.sent)
            {
                continue;
            }
            let service = f64_of(len) / r.low;
            let eta = r.arrival + service + r.excess;
            // Both the original and the copy can wait for a delayed
            // acknowledgement.
            let after = eta + (r.error + source.error).max(r.batching);
            // A copy displaces as much service of its pipe.
            if after + service >= source_arrival {
                continue;
            }
            let Ok(after) = Duration::try_from_secs_f64(after) else {
                continue;
            };
            if r.room < len
                || !core
                    .out_ref(r.id)
                    .is_some_and(|o| core.carrier_ready(o, b.key))
            {
                if eta < blocked {
                    (blocked, found.later) = (eta, Some(after));
                }
            } else if eta < first || eta <= first && found.now.is_some_and(|(id, _)| r.id < id) {
                (first, found.now) = (eta, Some((r.id, after)));
            }
        }
        found
    }
}

impl Watch {
    fn look_by(&mut self, at: Option<Instant>) {
        self.next = self.next.into_iter().chain(at).min();
    }
}

impl SessionCore {
    /// The lowest unacknowledged range of the first transmission.
    /// A partial repair continues in that same frame, while an already
    /// copied frame awaits ACK or ordinary reinjection.
    fn stream_blocking(&self, key: StreamKey, send: &SendPart) -> Option<Blocking> {
        let lowest = send.first_unacked(0);
        if lowest >= send.offset || send.mp().lost.contains(lowest, lowest + 1) {
            return None;
        }
        let c = send.mp().carriers(lowest).next()?;
        let o = self.out_ref(c.pipe)?;
        if o.state() != OutState::Active || !o.confirmed() || o.covered_at(c.pos) {
            return None;
        }
        let mut b = self.blocking_at(o, c, key, send, lowest)?;
        let start = send.mp().repeated.contiguous_end(b.start);
        // A proactive copy may already own the range in the shared budget.
        let (first, end) = send.mp().copied.gaps(start.min(b.end), b.end).next()?;
        if first != start || (start < send.base && end < send.base.min(b.end)) {
            return None;
        }
        b.start = start;
        b.end = end;
        Some(b)
    }

    /// Describes the part from `x` to the end of the frame `c` of pipe
    /// `o`.
    fn blocking_at(
        &self,
        o: &OutPipe,
        c: Carry,
        key: StreamKey,
        send: &SendPart,
        x: u64,
    ) -> Option<Blocking> {
        let batch = o.batch_reaching(c.pos)?;
        // The part ends at the next acknowledged byte, and never goes past
        // the Reliable Size of a reset: the peer does not need what a reset
        // dropped, and the sender no longer holds it.
        let end = send
            .mp()
            .acked
            .iter()
            .find(|&(s, _)| s > x)
            .map_or(c.end, |(s, _)| s.min(c.end))
            .min(send.offset)
            .min(send.owed_end())
            .min(x.saturating_add(
                (self.config.scheduling.spread_chunk as u64).max(send.base.saturating_sub(x)),
            ));
        if end <= x {
            return None;
        }
        Some(Blocking {
            key,
            start: x,
            end,
            original: Original {
                pipe: c.pipe,
                pos: c.pos,
                off: c.off,
            },
            sent: batch.time,
            from: send
                .mp()
                .advanced
                .map_or(batch.time, |at| at.max(batch.time)),
            source_wait: batch
                .confirmation?
                .after(end - if x < send.base { 0 } else { x }),
        })
    }

    /// Reads what the choice of a repair needs of each pipe.
    fn read_routes(&self, gate: Option<Gate>, now: Instant, routes: &mut Vec<Route>) {
        let inbound_live = self.atts.any_in_live();
        let mad = self.mp().peer_mad();
        routes.clear();
        let views = self.views();
        routes.extend(self.atts.iter().filter_map(|a| {
            let (id, o) = (a.id(), a.out()?);
            let (base, owd) = (o.path_base()?, views.owd(o, now));
            let low = self.route_service(o).low;
            let batching = mad.saturating_add(mad.max(o.path_rtt() / 2));
            Some(Route {
                id,
                low,
                arrival: copy_arrival(o, owd, low),
                owd: owd.as_secs_f64(),
                excess: o.path_rtt().saturating_sub(base).as_secs_f64(),
                error: o.est().arrival_error().unwrap_or_default().as_secs_f64(),
                batching: batching.as_secs_f64(),
                suspect: self
                    .suspect_deadline(id, o, inbound_live, now)
                    .is_some_and(|(due, _)| due <= now),
                proof: self
                    .delivery_reference(a, inbound_live, now)
                    .map(|(proof, _)| proof),
                room: if gate.is_some_and(|gate| gate.admits(a))
                    && o.stream_open()
                    && !o.limiter_held()
                    && !self.shape_holds_all(id)
                    && !self.record_planned(id)
                {
                    self.reinject_room(id)
                } else {
                    0
                },
            })
        }));
    }

    /// Whether credit keeps the sender from new data of the stream.
    fn credit_keeps_back(&self, send: &SendPart) -> bool {
        (send.preamble_left > 0 || !send.buf.is_empty())
            && (send.offset >= send.max_data || self.streams.send_flow().exhausted())
    }

    /// Late data starts no earlier than this long after its handoff.
    fn least_age(&self, b: &Blocking) -> Duration {
        (self.mp().peer_mad() * 2).min(b.source_wait)
    }

    /// Looks at every stream in flight once the time for it has come: notes
    /// what is late, and when to look next.
    fn look_for_late(&self, watch: &mut Watch, now: Instant) {
        if watch.next.is_none_or(|at| now < at) {
            return;
        }
        (watch.next, watch.waiting, watch.more) = (None, None, false);
        let again = now.checked_add(JUDGE_EVERY);
        let mut found = std::mem::take(&mut watch.due);
        found.clear();
        let mut found = BinaryHeap::from(found);
        let Some(mp) = self.mp.as_deref().filter(|_| self.atts.len() > 1) else {
            watch.due = found.into_vec();
            return;
        };
        watch.routes.clear();
        let bound = self.copy_bound();
        let mut bytes = 0;
        for key in mp.bindings().flying() {
            let Some(send) = self.streams.send(*key) else {
                continue;
            };
            if send.mp().carried.is_empty() {
                continue;
            }
            #[cfg(test)]
            {
                watch.examined += 1;
            }
            let Some(b) = self.stream_blocking(*key, send) else {
                watch.waiting = again;
                continue;
            };
            let least = b.sent + self.least_age(&b);
            if least > now {
                watch.look_by(Some(least));
                continue;
            }
            let b = b.whole(send);
            if watch.routes.is_empty() {
                self.read_routes(self.gate(), now, &mut watch.routes);
            }
            let targets = Targets::of(self, &b, &watch.routes);
            let time = |after| b.late_at(after);
            let at = targets.now.and_then(|(_, after)| time(after));
            let ripe = at.is_some_and(|at| at <= now);
            let at = at.into_iter().chain(targets.later.and_then(time)).min();
            let len = b.end - b.start;
            if let Some(at) = at.filter(|&at| at > now) {
                watch.look_by(Some(at));
                watch.waiting = again;
            } else if targets.now.is_none() && targets.later.is_none() || len > bound {
                watch.waiting = again;
            } else {
                bytes += len;
                found.push(DueRepair {
                    sent: b.sent,
                    key: *key,
                    original: b.original,
                    len,
                    ripe,
                });
                while let Some(newest) = found.peek().map(|d| d.len)
                    && bytes - newest >= bound
                {
                    bytes -= newest;
                    watch.more = true;
                    found.pop();
                }
            }
        }
        watch.due = found.into_sorted_vec();
        watch.due.reverse();
    }

    /// What to send again on pipe `writer` now. Of the late data of each
    /// pipe only the earliest sent is tried: what `writer` cannot do for
    /// that, it cannot for the rest.
    fn due_repair(
        &self,
        now: Instant,
        gate: impl FnOnce() -> Option<Gate>,
        writer: u64,
    ) -> Option<Opportunity> {
        let watch = &mut *self.mp.as_deref()?.repairs().watch.borrow_mut();
        if watch.waiting.is_some_and(|at| at <= now) {
            watch.look_by(Some(now));
        }
        self.look_for_late(watch, now);
        if watch.due.is_empty() {
            return None;
        }
        let outstanding = self.ledger().map_or(0, |l| l.copies());
        let budget = self.copy_bound().saturating_sub(outstanding);
        let budget = budget.min(self.replica_room());
        if budget == 0 {
            return None;
        }
        self.read_routes(gate(), now, &mut watch.routes);
        watch.passed.clear();
        watch.passed.push(writer);
        let mut i = watch.due.len();
        while i > 0 {
            i -= 1;
            let due = watch.due[i];
            if watch.passed.contains(&due.original.pipe) {
                continue;
            }
            #[cfg(test)]
            {
                watch.examined += 1;
            }
            let b = self.streams.send(due.key).and_then(|send| {
                let b = self.stream_blocking(due.key, send)?;
                (b.original == due.original).then(|| (b.whole(send), send))
            });
            let targets = b.map(|(b, _)| Targets::of(self, &b, &watch.routes));
            let (Some((b, send)), Some(targets)) = (b, targets) else {
                watch.due.remove(i);
                watch.waiting = now.checked_add(JUDGE_EVERY);
                continue;
            };
            match targets.now {
                Some((_, after)) if !due.ripe && b.late_at(after).is_some_and(|at| at > now) => {
                    watch.due.remove(i);
                    watch.look_by(b.late_at(after));
                }
                Some((target, _)) if target == writer && (b.start > 0 || budget >= send.base) => {
                    let end = b.end.min(b.start.saturating_add(budget));
                    return Some(Opportunity {
                        range: Blocking { end, ..b },
                        penalize: self.credit_keeps_back(send),
                    });
                }
                None if targets.later.is_none() => {
                    watch.due.remove(i);
                    watch.waiting = now.checked_add(JUDGE_EVERY);
                }
                _ => watch.passed.push(due.original.pipe),
            }
        }
        if watch.due.is_empty() && watch.more {
            watch.look_by(Some(now));
        }
        None
    }

    pub(in crate::proto::session) fn opp_due(&self, writer: u64, lane: u64, now: Instant) -> bool {
        self.due_repair(now, || self.gate(), writer)
            .is_some_and(|copy| {
                self.out_ref(writer)
                    .is_some_and(|o| self.lane_for(o, copy.range.key) == lane)
            })
    }

    /// Only a future look wakes the timer. Past-due work waits for an
    /// input that changes delivery proof or scheduler admission.
    pub(in crate::proto::session) fn opp_deadline(&self) -> Option<Instant> {
        let watch = &mut *self.mp.as_deref()?.repairs().watch.borrow_mut();
        self.look_for_late(watch, self.now);
        watch.next.filter(|&at| at > self.now)
    }

    /// Bytes of `key` were acknowledged: what holds it up now may be late
    /// before the next look.
    pub(super) fn head_moved(&mut self, key: StreamKey) {
        let at = self
            .streams
            .send(key)
            .filter(|send| !send.mp().carried.is_empty())
            .and_then(|send| self.stream_blocking(key, send))
            .map(|b| b.sent + self.least_age(&b));
        self.mp_mut().repairs_mut().look_by(at);
    }

    pub(in crate::proto::session) fn write_opportunistic(
        &mut self,
        id: u64,
        now: Instant,
        gate: Option<Gate>,
        w: &mut Records<'_>,
    ) -> bool {
        let Some(copy) = self.due_repair(now, || gate, id) else {
            return true;
        };
        let b = copy.range;
        if self
            .out_ref(id)
            .is_none_or(|o| self.lane_for(o, b.key) != self.tx_lane)
        {
            return true;
        }
        let Ok((n, _)) = self.write_copy(b.key, b.start, b.end, false, w, Copied::Extra) else {
            return false;
        };
        if n == 0 {
            return true;
        }
        if let Some(send) = self.streams.send_mut(b.key) {
            send.mp_mut().copy(b.start, b.start + n);
        }
        self.note_lane_frame(b.key);
        self.replica_bytes(n, true);
        self.repair_sent(id, b.key, b.start, n);
        if copy.penalize {
            self.penalize(b.original.pipe);
        }
        true
    }

    /// `n` bytes of `key` from `start` went on pipe `id` although the pipe
    /// that carries them still works: should that fail meanwhile, they are
    /// not sent a third time.
    pub(super) fn repair_sent(&mut self, id: u64, key: StreamKey, start: u64, n: u64) {
        if n == 0 {
            return;
        }
        let end = start + n;
        let mp = self.mp_mut();
        mp.repairs_mut().note_copy(id, key);
        let copies = mp.repairs_mut().copies.entry(key).or_default();
        match copies.last_mut() {
            Some(last) if last.target == id && last.end == start => last.end = end,
            _ => copies.push(RepairCopy {
                target: id,
                start,
                end,
            }),
        }
        mp.counters.bytes_opportunistic += n;
        mp.counters.bytes_reinjected += n;
        if let Some(o) = self.out_mut(id) {
            o.opportunistic(n);
        }
    }

    /// Acknowledgement on any transmission releases the corresponding
    /// repair reservation through the stream's normal copy accounting.
    pub(super) fn acknowledge_repair(&mut self, key: StreamKey) {
        if let Some(copies) = self
            .mp
            .as_deref_mut()
            .and_then(|mp| mp.repairs_mut().copies.get_mut(&key))
        {
            copies.retain(|c| {
                self.streams
                    .send(key)
                    .is_some_and(|send| send.first_unacked(c.start) < c.end.min(send.owed_end()))
            });
            if copies.is_empty() {
                self.mp_mut().repairs_mut().copies.remove(&key);
            }
        }
    }

    /// Release optional copy reservations on a departing writer. Its
    /// retained frames are still handled by ordinary reinjection.
    pub(super) fn release_repair_copies(&mut self, id: u64) {
        let Some(mp) = self.mp.as_deref_mut() else {
            return;
        };
        mp.repairs_mut().copied.retain(|_, pipes| {
            pipes.retain(|&pipe| pipe != id);
            !pipes.is_empty()
        });
        mp.repairs_mut().copies.retain(|&key, copies| {
            copies.retain(|copy| {
                if copy.target != id {
                    return true;
                }
                if let Some(send) = self.streams.send_mut(key) {
                    send.mp_mut().uncopy(copy.start, copy.end);
                }
                false
            });
            !copies.is_empty()
        });
    }

    /// The opportunistic-reinjection penalty, once per episode: the
    /// pipe's rate samples are discarded and its rate halved, and it
    /// takes no new stream data until the last ack-eliciting record
    /// before the repair is acknowledged.
    fn penalize(&mut self, id: u64) {
        let Some(true) = self.out_mut(id).and_then(OutPipe::penalize) else {
            return;
        };
        self.leave_soon();
        self.advance_pick_generation();
        self.check_standby_takeover();
        self.mp_mut().counters.penalties += 1;
        self.quality_sample(id, self.now);
    }
}
