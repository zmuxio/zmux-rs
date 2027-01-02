//! Multipath scheduling: which stream data goes on which outbound pipe
//! when the pipe can take bytes (late binding).

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::util::{f64_of, u64_sat};

use crate::proto::session::estimator::Confirmation;
use crate::proto::session::ledger::Tag;
use crate::proto::session::mpath::Mp;
use crate::proto::session::pipes::{Attachment, OutPipe};
use crate::proto::session::policy::{
    FrameInfo, PickAnswer, PickRequest, Picked, PipeSnapshot, Scheduler,
};
use crate::proto::session::route::{INITIAL_FLIGHT, start_rate};
use crate::proto::session::stream::SendPart;
use crate::proto::session::tier::Gate;
use crate::proto::session::{PipeId, SessionCore, StreamKey};

/// Fixed minimum of the multipath low-water formula.
pub(in crate::proto::session) const NOTSENT_LOWAT: u64 = 32 * 1024;

/// ECF hysteresis.
const BETA: f64 = 0.25;

/// The custom-policy decisions of a multipath session.
#[derive(Debug, Default)]
pub(crate) struct Picks {
    /// Answers that could not be applied (stale, invalid, or a panic): the
    /// chunk took the `affinity` choice.
    fallbacks: Cell<u64>,
    /// Answers applied.
    applied: u64,
    /// The generation: it advances when a decision can no longer be
    /// applied (the pipe set, a pipe's state or eligibility changed), never
    /// with metrics.
    pub(in crate::proto::session) generation: u64,
    /// Advances with every input (records, timers, writes, pipe changes):
    /// a "wait" answer holds until the next one.
    input_epoch: u64,
    /// Stream directions whose next chunk needs a custom decision, for the
    /// next call.
    pending: RefCell<Vec<StreamKey>>,
    /// The directions of the call under way, and its generation.
    out: Vec<StreamKey>,
    out_gen: u64,
    /// Stream directions holding an answer not yet used.
    picked: Vec<StreamKey>,
}

impl Picks {
    /// Answers not applied, and answers applied.
    pub(in crate::proto::session) fn counts(&self) -> (u64, u64) {
        (self.fallbacks.get(), self.applied)
    }

    /// A stream is gone: it holds no answer. Its place among the
    /// directions waiting for a decision goes when they are next taken
    /// (`take_pick` skips a stream that is gone), not with a scan of every
    /// waiting one per stream discarded.
    pub(in crate::proto::session) fn forget(&mut self, key: StreamKey) {
        if let Some(i) = self.picked.iter().position(|&k| k == key) {
            self.picked.swap_remove(i);
        }
    }
}

/// What every stream's choice at one write opportunity of a pipe
/// shares: the tier gate and the pipe's place in it, worked out once
/// for the decision instead of once per stream.
#[derive(Debug)]
pub(in crate::proto::session) struct Decision {
    pub(in crate::proto::session) id: u64,
    pub(in crate::proto::session) gate: Option<Gate>,
    /// The pipe exists and is writable: no stream goes on it otherwise.
    open: bool,
    lane: Option<u64>,
    tier: u64,
    /// The pipe of the tier with the earliest arrival of a whole chunk.
    fastest: Option<u64>,
    /// A writer checking readiness or building a batch must arrange a
    /// wakeup when it yields. A demand estimate has no such obligation.
    arm_wait: bool,
    pub(in crate::proto::session) lane_specific: bool,
    /// The session's round-robin choice, computed lazily.
    round_robin: OnceCell<Option<u64>>,
    /// The `affinity` bindings chosen in the decision, by what they depend
    /// on (expected bytes, the pipe whose load counts the direction).
    bindings: Cell<[Option<Bound>; BINDING_MEMO]>,
    /// The ETA inputs of the pipe and of the fastest of its tier.
    etas: OnceCell<(Option<Eta>, Option<Eta>)>,
    /// Whether the pipe is in the pair of its tier for a redundant chunk,
    /// by chunk length: redundant directions are decided one by one, and
    /// the first answer for a length serves the others.
    pairs: Cell<[Option<(u64, bool)>; PAIR_MEMO]>,
    /// ECF backlogs by what they depend on: the directions of a level with
    /// the same ready data share one.
    backlogs: Cell<[Option<(Backlog, u64)>; BACKLOG_MEMO]>,
}

impl Decision {
    pub(in crate::proto::session) fn for_writer(mut self) -> Self {
        self.arm_wait = true;
        self
    }

    /// Readies the decision for the pipe's next chunk under an unchanged
    /// gate and unchanged pipe views (one gate per
    /// chunk; the same inputs give the same gate, and the same decision).
    /// What the chunk just written may have changed is worked out again:
    /// the round-robin choice (its current values), the
    /// bindings (the pipe loads) and the ECF backlogs (ready data). The
    /// arrival estimates and the pair answers depend only
    /// on the pipes, which a chunk does not change.
    pub(in crate::proto::session) fn renew(&mut self) {
        self.round_robin = OnceCell::new();
        self.bindings.set([None; BINDING_MEMO]);
        self.backlogs.set([None; BACKLOG_MEMO]);
    }

    /// Debug builds: what the decision keeps across chunks equals a fresh
    /// decision's.
    #[cfg(debug_assertions)]
    #[allow(
        clippy::many_single_char_names,
        reason = "names follow the scheduler's notation: p the decision's pipe, f the fastest, d the decision"
    )]
    pub(in crate::proto::session) fn check_renewed(&self, s: &SessionCore) {
        let fresh = s.decision(self.id, Some(s.tx_lane), self.gate);
        let core = |d: &Self| (d.id, d.gate, d.open, d.tier, d.fastest);
        debug_assert_eq!(core(self), core(&fresh), "renewed decision out of date");
        if let Some(&(p, f)) = self.etas.get() {
            let (q, g) = s.decision_etas(&fresh);
            let bits = |e: Eta| [e.rate, e.start, e.arrival, e.delay, e.owd].map(f64::to_bits);
            let same = |a: Option<Eta>, b: Option<Eta>| a.map(bits) == b.map(bits);
            debug_assert!(
                same(p, q) && same(f, g),
                "renewed arrival estimates out of date"
            );
        }
        for (len, pair) in self.pairs.get().into_iter().flatten() {
            let gate = self.gate.expect("a pair needs a gate");
            debug_assert_eq!(
                pair,
                s.in_pair(&gate, self.tier, len, self.id),
                "renewed pair"
            );
        }
    }
}

/// What the arrival of data on a pipe depends on at a decision, in bytes per
/// second and seconds.
#[derive(Debug, Clone, Copy)]
pub(in crate::proto::session) struct Eta {
    /// The service, 0 while none is known.
    pub(super) rate: f64,
    /// What orders it then.
    pub(super) start: f64,
    /// When the first new byte arrives.
    pub(super) arrival: f64,
    /// The part of that which no visible queue explains.
    pub(super) delay: f64,
    pub(super) owd: f64,
}

impl Eta {
    /// When `len` bytes have arrived.
    pub(in crate::proto::session) fn of(&self, len: u64) -> f64 {
        self.arrival + f64_of(len) / self.speed()
    }

    fn speed(&self) -> f64 {
        if self.rate > 0.0 {
            self.rate
        } else {
            self.start
        }
    }
}

/// How rate-weighted spreading weighs the pipes of a tier.
#[derive(Debug, Clone, Copy)]
enum Weighing {
    Configured,
    /// The configured weight times the service.
    Service,
    /// No pipe has a known service: by their first windows.
    Start,
}

/// What an `affinity` binding choice depends on besides the pipes.
type Like = (u64, Option<u64>);

/// A binding chosen in a decision, by what it depended on.
type Bound = (Like, Option<u64>);

/// Bindings remembered per decision: enough for the kinds of direction a
/// session has at once; others are chosen one by one.
const BINDING_MEMO: usize = 8;

/// Pair answers remembered per decision: whole chunks share one length,
/// smaller redundant writes are looked at one by one beyond these.
const PAIR_MEMO: usize = 4;

/// What an ECF backlog depends on: the urgency level, the ready data of the
/// direction whose round-robin share it is (`None`: all of the level) and
/// the chunk length.
type Backlog = (u8, Option<u64>, u64);

/// ECF backlogs remembered per decision: the levels and ready amounts of
/// the directions looked at in one decision are few; others are worked out
/// one by one (each in O(log n)).
const BACKLOG_MEMO: usize = 8;

impl SessionCore {
    /// Only visible wait and binding costs use this estimate. Tier backlog,
    /// carrier room and counters always read the actual queue from the pipe.
    pub(super) fn placement_queue(o: &OutPipe) -> u64 {
        if o.stream_writable() {
            o.queued()
        } else {
            o.queued().max(NOTSENT_LOWAT)
        }
    }

    /// How much more a pipe may reinject now: one chunk in all while its
    /// reinjection hold lasts, else no limit.
    pub(in crate::proto::session) fn reinject_room(&self, id: u64) -> u64 {
        self.out_ref(id)
            .and_then(|o| o.reinject_room(self.config.scheduling.spread_chunk as u64, self.now))
            .unwrap_or(u64::MAX)
    }

    /// When `len` bytes sent on `o` have arrived, in seconds.
    pub(in crate::proto::session) fn eta(&self, o: &OutPipe, len: u64) -> f64 {
        self.eta_inputs(o).of(len)
    }

    /// What the arrival of data on `o` depends on now.
    pub(in crate::proto::session) fn eta_inputs(&self, o: &OutPipe) -> Eta {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(replay) = o.est().replay() {
            let eta = replay.eta.as_secs_f64();
            return Eta {
                rate: f64::INFINITY,
                start: f64::INFINITY,
                arrival: eta,
                delay: eta,
                owd: eta,
            };
        }
        let (rate, start) = (self.route_service(o).rate, start_rate(o));
        let (queued, owd) = (f64_of(Self::placement_queue(o)), self.owd(o).as_secs_f64());
        let mad = self.mp.as_deref().map_or(Duration::ZERO, Mp::peer_mad);
        let age = o.outstanding_age(self.now).saturating_sub(mad);
        let base = o.path_base().unwrap_or_else(|| o.path_rtt());
        let excess = o.path_rtt().max(age).saturating_sub(base).as_secs_f64();
        let (delay, ahead) = if rate > 0.0 {
            // The queue already shows in the round trip.
            let visible = queued / rate;
            (owd + (excess - visible).max(0.0), visible)
        } else {
            // A carrier can hold back what is not on its way yet.
            let flying = f64_of(o.placement_flight());
            (owd + excess, flying.max(queued) / start)
        };
        Eta {
            rate,
            start,
            arrival: delay + ahead,
            delay,
            owd,
        }
    }

    /// When the peer's report of data handed to `o` now is overdue, by what
    /// the pipe has proven: never while that is nothing.
    pub(super) fn confirmed_by(&self, o: &OutPipe, peer_mad: Duration) -> Confirmation {
        let service = self.route_service(o);
        let mut eta = self.eta_inputs(o);
        #[cfg(any(test, feature = "test-hooks"))]
        let fixed = o.est().replay().is_some();
        #[cfg(not(any(test, feature = "test-hooks")))]
        let fixed = false;
        if !fixed && !service.known {
            // A lower bound of 0 makes this infinite.
            eta.arrival = eta.delay + f64_of(Self::placement_queue(o).max(1)) / service.low;
            eta.rate = service.low;
        }
        Confirmation {
            eta,
            return_flight: o
                .est()
                .confirmation_return(service.known || fixed, peer_mad),
        }
    }

    pub(in crate::proto::session) fn refill_horizon(&self) -> f64 {
        let chunk = f64_of(self.config.scheduling.spread_chunk as u64);
        self.atts
            .outs()
            .filter(|o| o.takes_new_data())
            .map(|o| {
                let eta = self.eta_inputs(o);
                eta.owd + chunk / eta.speed()
            })
            .fold(0.0, f64::max)
    }

    /// The ETA inputs of pipe `id`.
    fn eta_of(&self, id: u64) -> Option<Eta> {
        Some(self.eta_inputs(self.out_ref(id)?))
    }

    /// The ETA inputs of the decision's pipe and of the fastest pipe of its
    /// tier for a whole chunk.
    fn decision_etas(&self, d: &Decision) -> (Option<Eta>, Option<Eta>) {
        *d.etas
            .get_or_init(|| (self.eta_of(d.id), d.fastest.and_then(|f| self.eta_of(f))))
    }

    /// The pipe of a tier with the smallest ETA for `len` bytes.
    fn fastest_in(&self, gate: &Gate, tier: u64, len: u64) -> Option<u64> {
        let views = self.views();
        let eta = |a: &Attachment| Some((self.eta(a.out()?, len), a.id()));
        let min = |a: (f64, u64), b: (f64, u64)| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1));
        if views.class() == Some(gate.class()) {
            views
                .pipes(views.tier(tier)?)
                .iter()
                .filter_map(|&i| eta(self.atts.at(i)))
                .min_by(|a, b| min(*a, *b))
        } else {
            // A gate of an earlier moment of the same decision.
            self.atts
                .iter()
                .filter(|a| gate.usable(a) && a.send_tier() == tier)
                .filter_map(eta)
                .min_by(|a, b| min(*a, *b))
        }
        .map(|(_, q)| q)
    }

    pub(super) fn stream_open_on(&self, a: &Attachment, key: StreamKey) -> bool {
        a.out()
            .is_some_and(|o| !o.limiter_held() && self.carrier_ready(o, key))
    }

    pub(super) fn carrier_ready(&self, o: &OutPipe, key: StreamKey) -> bool {
        matches!(self.lane_place(o, key), super::lanes::LanePlace::Lane(n) if Self::lane_open(o, n))
    }

    pub(super) fn lane_blocked_for(&self, id: u64, key: StreamKey) -> bool {
        self.out_ref(id)
            .is_some_and(|o| o.lanes().is_some() && o.stream_open() && !self.carrier_ready(o, key))
    }

    pub(super) fn resend_room(&self, a: &Attachment, key: StreamKey) -> u64 {
        if self.stream_open_on(a, key)
            && !self.shape_holds_all(a.id())
            && !self.record_planned(a.id())
        {
            self.reinject_room(a.id())
        } else {
            0
        }
    }

    // Only an outstanding ACK can release the pace hold. The carrier
    // itself must be ready for this direction.
    fn ack_wait(&self, id: u64, key: StreamKey) -> Option<Duration> {
        let o = self.out_ref(id)?;
        if !o.limiter_held()
            || o.backlog_bound()
            || !self.carrier_ready(o, key)
            || self.shape_holds_all(id)
            || self.record_planned(id)
        {
            return None;
        }
        self.progress_by(o)?
            .checked_duration_since(self.now)
            .filter(|d| !d.is_zero())
    }

    pub(super) fn progress_by(&self, o: &OutPipe) -> Option<Instant> {
        o.ack_stall_from(self.mp().detect_from())?
            .checked_add(o.stall_cost(self.mp().peer_mad(), self.now))
    }

    fn defer_to(&self, d: &Decision, id: u64) {
        if d.arm_wait
            && let Some(o) = self.out_ref(id)
        {
            o.placement_wait().set(true);
        }
    }

    fn resend_target(&self, d: &Decision, key: StreamKey, send: &SendPart) -> Option<u64> {
        let gate = d.gate?;
        let (start, end) = send.mp().lost.first().unwrap_or((send.offset, send.offset));
        let need = if start < send.base { send.base } else { 1 };
        let n = (end - start)
            .min(self.config.scheduling.spread_chunk as u64)
            .max(need);
        if !self.takes_work(&gate, self.att(d.id)?, Some(key), need) {
            return None;
        }
        let mut best = None;
        let mut waiting = None;
        for a in self
            .atts
            .iter()
            .filter(|a| gate.admits(a) && a.send_tier() == d.tier)
        {
            let id = a.id();
            let o = a.out()?;
            let room = self.resend_room(a, key);
            if room >= need {
                let candidate = (room < n, self.eta(o, n), id);
                if best.is_none_or(|prior| candidate < prior) {
                    best = Some(candidate);
                }
            } else if self.reinject_room(id) >= n
                && let Some(left) = self.ack_wait(id, key)
            {
                let predicted = o.oldest_unacked_watched()?.checked_add(o.path_rtt())?;
                let wait = if predicted > self.now {
                    left.min(predicted - self.now)
                } else {
                    left.saturating_sub(left / 2)
                };
                let candidate = (self.eta(o, n) + wait.as_secs_f64(), id);
                if waiting.is_none_or(|prior| candidate < prior) {
                    waiting = Some(candidate);
                }
            }
        }
        let (partial, arrival, id) = best?;
        if !partial
            && let Some((later, fast)) = waiting
            && later < arrival
        {
            if self.resend_room(self.att(d.id)?, key) >= n {
                self.defer_to(d, fast);
            }
            return None;
        }
        Some(id)
    }

    /// The scheduling policy of a stream direction.
    pub(in crate::proto::session) fn policy_for(&self, key: StreamKey) -> &Scheduler {
        self.streams
            .send(key)
            .and_then(|s| s.mp().scheduler.as_ref())
            .unwrap_or(&self.config.scheduling.scheduler)
    }

    /// A lane write opportunity, or an unpaced probe of the whole pipe.
    pub(in crate::proto::session) fn decision(
        &self,
        id: u64,
        lane: Option<u64>,
        gate: Option<Gate>,
    ) -> Decision {
        let a = self.att(id);
        let open = a.and_then(Attachment::out).is_some_and(|o| match lane {
            Some(n) => Self::lane_open(o, n) && !o.limiter_held(),
            None => o.stream_writable(),
        });
        let tier = a.map_or(0, Attachment::send_tier);
        let chunk = self.config.scheduling.spread_chunk as u64;
        Decision {
            id,
            gate,
            open,
            lane,
            tier,
            fastest: gate.and_then(|g| self.fastest_in(&g, tier, chunk)),
            arm_wait: false,
            lane_specific: self.atts.outs().any(|o| o.lanes().is_some()),
            round_robin: OnceCell::new(),
            bindings: Cell::new([None; BINDING_MEMO]),
            etas: OnceCell::new(),
            pairs: Cell::new([None; PAIR_MEMO]),
            backlogs: Cell::new([None; BACKLOG_MEMO]),
        }
    }

    // Only the writer asks for capacity. An unbound stream with no
    // writable destination must still get a chance to start a lane.
    pub(in crate::proto::session) fn needs_lane(&self, d: &Decision, key: StreamKey) -> bool {
        let Some(gate) = d.gate else { return false };
        let Some(a) = self.att(d.id) else {
            return false;
        };
        let Some(o) = a.out() else { return false };
        if !d.open
            || !gate.admits(a)
            || !matches!(
                self.lane_place(o, key),
                super::lanes::LanePlace::Wait { open: true }
            )
        {
            return false;
        }
        let need = self
            .streams
            .send(key)
            .filter(|s| s.has_lost())
            .map_or(0, |s| s.base.max(1));
        self.takes_work(&gate, a, Some(key), need)
            && !self.atts.iter().any(|b| {
                gate.admits(b)
                    && b.send_tier() == d.tier
                    && if need > 0 {
                        self.resend_room(b, key) >= need
                    } else {
                        self.stream_open_on(b, key)
                    }
            })
    }

    fn direction_ready(&self, d: &Decision, a: &Attachment, key: StreamKey) -> bool {
        !d.lane_specific
            || a.out().is_some_and(|o| match d.lane {
                Some(n) if d.arm_wait => matches!(self.lane_place(o, key),
                    super::lanes::LanePlace::Lane(at) if at == n),
                Some(_) => self.carrier_ready(o, key),
                None => match self.lane_place(o, key) {
                    super::lanes::LanePlace::Lane(0) => o.is_writable(),
                    super::lanes::LanePlace::Lane(n) => o
                        .lanes()
                        .and_then(|l| l.get(n))
                        .is_some_and(super::pipes::OutLane::is_writable),
                    super::lanes::LanePlace::Wait { .. } => false,
                },
            })
    }

    pub(in crate::proto::session) fn stream_on_pipe(&self, d: &Decision, key: StreamKey) -> bool {
        #[cfg(test)]
        tests::PLACEMENTS.set(tests::PLACEMENTS.get() + 1);
        if !d.open {
            return false;
        }
        let Some(send) = self.streams.send(key) else {
            return false;
        };
        let Some(gate) = d.gate else {
            // No pipe is usable: stream data waits.
            return false;
        };
        let id = d.id;
        let Some(a) = self.att(id) else {
            return false;
        };
        if !self.direction_ready(d, a, key) {
            return false;
        }
        if send.has_lost() {
            return self.resend_target(d, key, send) == Some(id);
        }
        if let Some(run) = send.mp().leaving
            && run.target != id
            && self.att(run.target).is_some_and(|b| gate.admits(b))
            && self.ack_wait(run.target, key).is_some()
        {
            self.defer_to(d, run.target);
            return false;
        }
        let takes = self.takes_work(&gate, a, Some(key), 0);
        if takes
            && !matches!(
                self.policy_for(key),
                Scheduler::SessionAffinity | Scheduler::Custom(_)
            )
            && self.redundant(send)
        {
            let ready = send.buf.len() + send.preamble_left as u64;
            let len = ready.min(self.config.scheduling.spread_chunk as u64).max(1);
            if self.decision_in_pair(d, &gate, len) {
                return true;
            }
        }
        match self.policy_for(key) {
            // A binding and a custom policy apply the gate themselves.
            Scheduler::Affinity => gate.usable(a) && self.affinity_target(key, d) == Some(id),
            Scheduler::Custom(_) => self.custom_ok(d, key),
            _ if !takes => false,
            Scheduler::SpreadEta => self.ordered_on(d, key, send, id),
            // A weighted turn must fit the same ordered delivery and credit
            // as any other placement.
            Scheduler::SpreadRateWeighted => self
                .round_robin_turn(d, key, &gate)
                .is_some_and(|turn| self.ordered_on(d, key, send, turn)),
            Scheduler::SpreadRoundRobin => self.round_robin_turn(d, key, &gate) == Some(id),
            Scheduler::SessionAffinity => self.active_for(&gate, d.tier, key) == Some(id),
        }
    }

    /// The pipe whose round-robin turn it is in a decision.
    fn round_robin_turn(&self, d: &Decision, key: StreamKey, gate: &Gate) -> Option<u64> {
        if d.lane_specific || self.own_round_robin(key) {
            return self.round_robin_pick(key, gate, d.tier);
        }
        *d.round_robin
            .get_or_init(|| self.round_robin_pick(key, gate, d.tier))
    }

    /// Whether the decision's pipe is one of the pair of its tier that may
    /// take a redundant chunk of `len` bytes, worked out once per length.
    fn decision_in_pair(&self, d: &Decision, gate: &Gate, len: u64) -> bool {
        let mut memo = d.pairs.get();
        if let Some(&(_, pair)) = memo.iter().flatten().find(|(l, _)| *l == len) {
            return pair;
        }
        let pair = self.in_pair(gate, d.tier, len, d.id);
        if let Some(free) = memo.iter_mut().find(|m| m.is_none()) {
            *free = Some((len, pair));
            d.pairs.set(memo);
        }
        pair
    }

    /// The same readiness test for the driver and the batch builder.
    pub(in crate::proto::session) fn work_on(&self, d: &Decision, key: StreamKey) -> bool {
        self.stream_on_pipe(d, key)
            || d.lane == Some(0) && d.lane_specific && self.needs_lane(d, key)
    }

    /// Each ledger group shares a placement rule and a lane. Skip whole
    /// groups bound to other writers before evaluating individual policies.
    pub(in crate::proto::session) fn any_stream_on(&self, d: &Decision, fresh: bool) -> bool {
        if !d.open {
            return false;
        }
        let Some(l) = self.ledger() else { return false };
        let Some(gate) = d.gate else { return false };
        let Some(a) = self.att(d.id) else {
            return false;
        };
        for ((tag, lane), set) in l.tags() {
            if !fresh && tag != Tag::Lost {
                break;
            }
            if d.arm_wait
                && let (Some(bound), Some(n)) = (lane, d.lane)
                && bound.pipe.0 == d.id
                && bound.lane.0 != n
            {
                continue;
            }
            let key = *set.first().expect("nonempty placement group");
            let each = || set.iter().any(|&k| self.work_on(d, k));
            let found = match tag {
                Tag::Lost | Tag::Each => each(),
                Tag::Chunk(_)
                    if self.direction_ready(d, a, key)
                        && self.takes_work(&gate, a, Some(key), 0) =>
                {
                    self.whole_chunk_on(d, key).unwrap_or_else(each)
                }
                Tag::Bound(p)
                    if !self.att(p).is_some_and(|b| gate.usable(b))
                        || self.lane_blocked_for(p, key) =>
                {
                    each()
                }
                _ => self.work_on(d, key),
            };
            if found {
                return true;
            }
        }
        false
    }

    /// The pipe an `affinity` stream direction sends on now: the one it is
    /// bound to while that is usable, else the one it would bind to.
    fn affinity_target(&self, key: StreamKey, d: &Decision) -> Option<u64> {
        let send = self.streams.send(key)?;
        let class = d.gate?.class();
        match send.mp().bound {
            Some(p)
                if self.att(p).is_some_and(|a| class.usable(a))
                    && !self.lane_blocked_for(p, key) =>
            {
                Some(p)
            }
            _ if d.lane_specific => self.binding_choice(key),
            bound => self.binding_for(d, key, send, bound),
        }
    }

    /// [`Self::binding_choice`] within a decision: directions alike in
    /// what the choice depends on (their expected bytes, and the pipe whose
    /// load counts them) get the same pipe, so the first answer serves the
    /// others.
    fn binding_for(
        &self,
        d: &Decision,
        key: StreamKey,
        send: &SendPart,
        counted_on: Option<u64>,
    ) -> Option<u64> {
        let like = (send.demand(), counted_on);
        let mut memo = d.bindings.get();
        if let Some((_, pipe)) = memo.iter().flatten().find(|(l, _)| *l == like) {
            debug_assert_eq!(*pipe, self.binding_choice(key), "unlike bindings");
            return *pipe;
        }
        let pipe = self.binding_choice(key);
        if let Some(free) = memo.iter_mut().find(|m| m.is_none()) {
            *free = Some((like, pipe));
            d.bindings.set(memo);
        }
        pipe
    }

    /// Records the pipe an `affinity` direction sent `n` bytes of new data
    /// on; a custom answer uses up its bytes (a miss serves one chunk).
    pub(in crate::proto::session) fn bind_on_send(&mut self, id: u64, key: StreamKey, n: u64) {
        if !matches!(
            self.policy_for(key),
            Scheduler::Affinity | Scheduler::Custom(_)
        ) {
            return;
        }
        if let Some(send) = self.streams.send_mut(key) {
            let drained = send.buf.is_empty() && send.preamble_left == 0;
            let m = send.mp_mut();
            let used = match &mut m.picked {
                Some(Picked::Pipe {
                    left: Some(left), ..
                }) => {
                    *left = left.saturating_sub(n);
                    *left == 0
                }
                Some(Picked::Pipe { left: None, .. } | Picked::Wait { .. }) | None => false,
                Some(Picked::Affinity { left }) => {
                    *left = left.saturating_sub(n);
                    drained || *left == 0
                }
            };
            if used {
                m.picked = None;
                if let Some(p) = self.picks()
                    && let Some(i) = p.picked.iter().position(|&k| k == key)
                {
                    p.picked.swap_remove(i);
                }
            }
        }
        self.bind(key, id);
    }

    /// Compares pipe `on` with the fastest eligible path for
    /// the same direction, including healthy paths waiting for an ACK.
    fn spread_path(
        &self,
        d: &Decision,
        key: StreamKey,
        chunk: u64,
        on: u64,
    ) -> Option<(u64, Eta, Eta)> {
        let gate = d.gate?;
        let whole = self.config.scheduling.spread_chunk as u64;
        // f: the pipe of the tier with the smallest ETA.
        let (fid, p, f) = if chunk == whole {
            let (p, f) = self.decision_etas(d);
            (d.fastest, p, f)
        } else {
            let fid = self.fastest_in(&gate, d.tier, chunk);
            (fid, None, fid.and_then(|f| self.eta_of(f)))
        };
        let p = p.filter(|_| on == d.id).or_else(|| self.eta_of(on));
        let (fid, f) = if let Some(id) = fid
            && (self.lane_blocked_for(id, key)
                || id != on
                    && self.out_ref(id).is_some_and(|o| {
                        o.limiter_held() && !o.backlog_bound() && self.ack_wait(id, key).is_none()
                    })) {
            let id = self
                .atts
                .iter()
                .filter(|a| {
                    gate.admits(a) && a.send_tier() == d.tier && self.stream_open_on(a, key)
                })
                .filter_map(|a| Some((self.eta(a.out()?, chunk), a.id())))
                .min_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)))
                .map(|(_, id)| id);
            (id, id.and_then(|id| self.eta_of(id)))
        } else {
            (fid, f)
        };
        Some((fid?, p?, f?))
    }

    /// Whether the chunk of `key` goes on the decision's pipe when pipe `on`
    /// has the turn: `on` takes it if that fits ordered delivery and the
    /// receive credit, else the pipe that delivers it first.
    fn ordered_on(&self, d: &Decision, key: StreamKey, send: &SendPart, on: u64) -> bool {
        let Some(target) = self.ordered_target(d, key, send, on) else {
            return false;
        };
        if target != d.id && self.ack_wait(target, key).is_some() {
            self.defer_to(d, target);
        }
        target == d.id
    }

    #[allow(
        clippy::many_single_char_names,
        reason = "names follow the scheduler's notation: p the pipe, f the fastest, d the decision"
    )]
    fn ordered_target(
        &self,
        d: &Decision,
        key: StreamKey,
        send: &SendPart,
        on: u64,
    ) -> Option<u64> {
        let ready = (send.buf.len() + send.preamble_left as u64)
            .min(send.max_data.saturating_sub(send.offset));
        let whole = self.config.scheduling.spread_chunk as u64;
        let chunk = whole.min(ready).max(1);
        let (fid, p, f) = self.spread_path(d, key, chunk, on)?;
        if fid == on || self.lane_blocked_for(on, key) {
            return Some(fid);
        }
        let eta_p = p.of(chunk);
        if eta_p <= f.of(chunk) {
            // Equal pipes share a stream instead of one waiting for ECF
            // and BLEST.
            return Some(on);
        }
        // ECF with the backlog f carries before this direction's last ready
        // byte.
        let u = send.priority.urgency();
        let ready = send.demand().min(send.max_data.saturating_sub(send.offset));
        let share = self.round_robin_share(send).then_some(ready);
        let (backlog, beta) = self.ecf_backlog(d, u, share, chunk);

        // BLEST: the fast pipe must not stall on the window meanwhile.
        let stream_room = send.max_data.saturating_sub(send.offset);
        let n = if configured!(false, self.config.test_hooks.no_blest_share)
            || !send.priority.incremental()
        {
            1
        } else {
            self.ledger().map_or(1, |l| l.sharers(u)).max(1)
        };
        let accept = eta_p <= (1.0 + beta) * f.of(backlog + chunk)
            && self
                .blest_need(f, eta_p)
                .is_some_and(|need| need / f64_of(n) <= f64_of(stream_room));
        Some(if accept { on } else { fid })
    }

    /// Whether ECF counts the round robin's share of a direction's level
    /// rather than all of it: an incremental direction, which the level
    /// serves in turns.
    #[cfg_attr(
        not(feature = "test-hooks"),
        expect(
            clippy::unused_self,
            reason = "only the test hooks read the session here"
        )
    )]
    fn round_robin_share(&self, send: &SendPart) -> bool {
        send.priority.incremental() && !configured!(false, self.config.test_hooks.no_ecf_share)
    }

    /// What the fast pipe sends until `arrival`, if the session's credit
    /// lasts for it: it waits at the peer meanwhile.
    fn blest_need(&self, fast: Eta, arrival: f64) -> Option<f64> {
        let need = fast.rate * (arrival - fast.owd).max(0.0);
        (need <= f64_of(self.streams.send_flow().room())).then_some(need)
    }

    /// Whether `spread-eta` puts the directions of urgency `u` with a whole
    /// chunk ready within stream credit, `key` one of them, on the
    /// decision's pipe: `Some` when it decides alike for all of them, `None`
    /// when only some go. ECF's backlog grows with a direction's ready data
    /// (at least a chunk here, at most all of the level), and BLEST's
    /// stream term takes F / n <= F against a stream credit of at least a
    /// chunk; the other conditions are the same for all.
    #[allow(
        clippy::many_single_char_names,
        reason = "names follow the scheduler's notation: p the decision's pipe, f the fastest, d the decision"
    )]
    fn whole_chunk_on(&self, d: &Decision, key: StreamKey) -> Option<bool> {
        let whole = self.config.scheduling.spread_chunk as u64;
        let send = self.streams.get(key)?.send.as_ref()?;
        let Some((fid, p, f)) = self.spread_path(d, key, whole, d.id) else {
            return Some(false);
        };
        let eta_p = p.of(whole);
        if fid == d.id || eta_p <= f.of(whole) {
            return Some(true);
        }
        let u = send.priority.urgency();
        let ecf = |share: Option<u64>| {
            let (backlog, beta) = self.ecf_backlog(d, u, share, whole);
            eta_p <= (1.0 + beta) * f.of(backlog + whole)
        };
        // The largest backlog: all of the level.
        let Some(need) = ecf(None).then(|| self.blest_need(f, eta_p)).flatten() else {
            if self.ack_wait(fid, key).is_some() {
                self.defer_to(d, fid);
            }
            return Some(false);
        };
        if need <= f64_of(whole)
            && (configured!(false, self.config.test_hooks.no_ecf_share) || ecf(Some(whole)))
        {
            // The smallest backlog passes too.
            Some(true)
        } else {
            None
        }
    }

    /// The ECF backlog B before a chunk of `len` bytes of urgency `u`, and
    /// beta: min(session send credit, U + the
    /// level's part) - len, where U is the ready data of the more urgent
    /// levels and the level's part is, for a direction served in turns with
    /// `share` = Some(r) bytes ready, the sum over the level of `min(ready_j`,
    /// r), else all ready data of the level. Urgency 0 to 2 counts only the
    /// more urgent levels: min(session send credit, U), beta 0.
    fn ecf_backlog(&self, d: &Decision, u: u8, share: Option<u64>, len: u64) -> (u64, f64) {
        if u <= 2 {
            return (self.backlog_of(d, (u, None, 0)), 0.0);
        }
        (self.backlog_of(d, (u, share, len)), BETA)
    }

    /// [`Self::ecf_backlog`]'s B, remembered within the decision.
    fn backlog_of(&self, d: &Decision, key: Backlog) -> u64 {
        let mut memo = d.backlogs.get();
        if let Some(&(_, b)) = memo.iter().flatten().find(|(k, _)| *k == key) {
            return b;
        }
        let (u, share, len) = key;
        let b = self.ledger().map_or(0, |l| {
            let more_urgent = l.ready_below(usize::from(u));
            let level = match share {
                _ if u <= 2 => 0,
                Some(r) => l.ready_capped(u, r),
                None => l.ready_at(u),
            };
            more_urgent
                .saturating_add(level)
                .min(self.streams.send_flow().room())
                .saturating_sub(len)
        });
        if let Some(free) = memo.iter_mut().find(|m| m.is_none()) {
            *free = Some((key, b));
            d.backlogs.set(memo);
        }
        b
    }

    /// Whether a stream direction has a round-robin policy of its own (its
    /// own current values), rather than the session's.
    fn own_round_robin(&self, key: StreamKey) -> bool {
        self.streams.send(key).is_some_and(|s| {
            matches!(
                s.mp().scheduler,
                Some(Scheduler::SpreadRoundRobin | Scheduler::SpreadRateWeighted)
            )
        })
    }

    /// Configured weight of an eligible writer. Equal weights apply when
    /// every eligible writer has weight zero.
    fn candidate_weight(
        &self,
        gate: &Gate,
        tier: u64,
        key: StreamKey,
        a: &Attachment,
        all_zero: bool,
    ) -> Option<u64> {
        let weight = if all_zero { 1 } else { a.tier().weight() };
        (weight > 0 && gate.admits(a) && a.send_tier() == tier && self.stream_open_on(a, key))
            .then_some(weight)
    }

    fn weights_all_zero(&self, gate: &Gate, tier: u64, key: StreamKey) -> bool {
        !self
            .atts
            .iter()
            .any(|a| self.candidate_weight(gate, tier, key, a, false).is_some())
    }

    /// How the turns of `key` are weighed: by the configured weights, which
    /// rate-weighted spreading multiplies by the service of the pipes.
    fn weighing(&self, gate: &Gate, tier: u64, key: StreamKey, all_zero: bool) -> Weighing {
        if !matches!(self.policy_for(key), Scheduler::SpreadRateWeighted) {
            return Weighing::Configured;
        }
        let known = self.atts.iter().any(|a| {
            self.candidate_weight(gate, tier, key, a, all_zero)
                .is_some()
                && a.out().is_some_and(|o| self.route_service(o).rate > 0.0)
        });
        if known {
            Weighing::Service
        } else if all_zero {
            Weighing::Start
        } else {
            Weighing::Configured
        }
    }

    /// The weight of a candidate of the tier, which may be large: an `f64`
    /// rounds it to a relative error of 2^-53, which only perturbs the shares
    /// that much.
    fn rr_weight(
        &self,
        gate: &Gate,
        tier: u64,
        key: StreamKey,
        a: &Attachment,
        (all_zero, weighing): (bool, Weighing),
    ) -> Option<f64> {
        let w = f64_of(self.candidate_weight(gate, tier, key, a, all_zero)?);
        let o = a.out()?;
        let w = match weighing {
            Weighing::Configured => w,
            Weighing::Service => w * self.route_service(o).rate,
            Weighing::Start => start_rate(o),
        };
        (w > 0.0).then_some(w)
    }

    /// How [`Self::rr_weight`] weighs the candidates of the tier.
    fn rr_weighing(&self, gate: &Gate, tier: u64, key: StreamKey) -> (bool, Weighing) {
        let all_zero = self.weights_all_zero(gate, tier, key);
        (all_zero, self.weighing(gate, tier, key, all_zero))
    }

    /// The candidates of the tier and their weights.
    fn rr_weights<'a>(
        &'a self,
        key: StreamKey,
        gate: &Gate,
        tier: u64,
    ) -> impl Iterator<Item = (u64, f64)> + 'a {
        let gate = *gate;
        let how = self.rr_weighing(&gate, tier, key);
        self.atts
            .iter()
            .filter_map(move |a| Some((a.id(), self.rr_weight(&gate, tier, key, a, how)?)))
    }

    #[cfg(all(
        feature = "test-hooks",
        any(feature = "tokio", feature = "blocking"),
        not(loom)
    ))]
    pub(crate) fn sample_fixture_path(
        &mut self,
        pipe: PipeId,
        rtt: Option<Duration>,
        rate: Option<u64>,
    ) {
        let now = self.now;
        let out = self.out_mut(pipe.get()).expect("fixture pipe");
        if rtt.is_some() {
            out.evidence_mut().restart();
        }
        let est = out.est_mut();
        if let Some(rtt) = rtt {
            // This is the fixture's initial path measurement. Discard
            // the zero-delay samples from the in-memory handshake.
            *est = crate::proto::session::path_state::PathState::new(rtt, now);
            est.rtt_sample(rtt, Duration::ZERO, false, now);
        }
        if let Some(rate) = rate {
            est.serve(rate, now);
        }
        self.views_changed();
        self.quality_sample(pipe.get(), now);
    }

    #[cfg(all(
        feature = "test-hooks",
        any(feature = "tokio", feature = "blocking"),
        not(loom)
    ))]
    pub(crate) fn fixture_delivery_rate(&self, pipe: PipeId) -> Option<u64> {
        let est = self.out_ref(pipe.get())?.est();
        est.sampled.then_some(est.rate())
    }

    #[cfg(all(
        feature = "test-hooks",
        any(feature = "tokio", feature = "blocking"),
        not(loom)
    ))]
    pub(crate) fn fixture_rate_weights(&self, key: StreamKey) -> Vec<(PipeId, f64)> {
        let Some(gate) = self.gate() else {
            return Vec::new();
        };
        self.rr_weights(key, &gate, 0)
            .map(|(id, weight)| (PipeId::new(id), weight))
            .collect()
    }

    /// The current value of a pipe in the round-robin instance a stream
    /// direction uses.
    fn rr_current(&self, key: StreamKey, own: bool, pipe: u64) -> f64 {
        if own {
            self.streams
                .send(key)
                .and_then(|s| s.mp().rr.iter().find(|e| e.0 == pipe))
                .map_or(0.0, |e| e.1)
        } else {
            self.out_ref(pipe).map_or(0.0, OutPipe::rr_current)
        }
    }

    /// The pipe the round-robin gives the next chunk among the candidates
    /// of a tier: the largest balance plus share, the lowest ID on a
    /// tie.
    fn round_robin_pick(&self, key: StreamKey, gate: &Gate, tier: u64) -> Option<u64> {
        let own = self.own_round_robin(key);
        let (id, filled) = if own {
            self.streams.send(key)?.mp().rr_fill
        } else {
            self.mp().rr_fill
        };
        if filled > 0 && self.rr_weights(key, gate, tier).any(|(p, _)| p == id) {
            return Some(id);
        }
        let total: f64 = self.rr_weights(key, gate, tier).map(|(_, w)| w).sum();
        self.rr_weights(key, gate, tier)
            .map(|(id, w)| (self.rr_current(key, own, id) + w / total, id))
            .max_by(|a, b| a.0.total_cmp(&b.0).then(b.1.cmp(&a.1)))
            .map(|(_, id)| id)
    }

    /// The most one write of `key` on `pipe` may carry: `spread_chunk`,
    /// or under a round-robin policy, with a gate, what is left of the
    /// chunk `pipe` is filling, so that no write crosses a chunk boundary.
    pub(in crate::proto::session) fn chunk_room(
        &self,
        pipe: u64,
        key: StreamKey,
        gated: bool,
    ) -> u64 {
        let chunk = (self.config.scheduling.spread_chunk as u64).max(1);
        let policy = self.policy_for(key);
        if matches!(policy, Scheduler::Custom(_))
            && let Some(
                Picked::Pipe {
                    left: Some(left), ..
                }
                | Picked::Affinity { left },
            ) = self.streams.send(key).and_then(|s| s.mp().picked)
        {
            return chunk.min(left);
        }
        if !gated
            || !matches!(
                policy,
                Scheduler::SpreadRoundRobin | Scheduler::SpreadRateWeighted
            )
        {
            return chunk;
        }
        let fill = if self.own_round_robin(key) {
            self.streams.send(key).map(|s| s.mp().rr_fill)
        } else {
            self.mp.as_deref().map(|m| m.rr_fill)
        };
        match fill {
            Some((at, so_far)) if at == pipe && so_far < chunk => chunk - so_far,
            _ => chunk,
        }
    }

    /// `n` bytes of new data of `key` went to `pipe` under a round-robin
    /// policy. A chunk is `spread_chunk` bytes, or less when the write took
    /// all the ready data; a write that a limit cut short (stream or
    /// session credit, record room) while more data waits does not end
    /// one: the pipe keeps the turn until it has filled its chunk, so a
    /// pipe whose turns meet a trickle of credit does not get a few bytes
    /// per turn while the other fills whole chunks. A write on another
    /// pipe (the turn's pipe stopped being a candidate) starts a chunk
    /// there.
    pub(in crate::proto::session) fn round_robin_sent(
        &mut self,
        pipe: u64,
        key: StreamKey,
        gate: &Gate,
        n: u64,
    ) {
        if n == 0 {
            // A FIN alone fills nothing.
            return;
        }
        let chunk = (self.config.scheduling.spread_chunk as u64).max(1);
        let own = self.own_round_robin(key);
        let fill = if own {
            self.streams.send(key).map(|s| s.mp().rr_fill)
        } else {
            self.mp.as_deref().map(|m| m.rr_fill)
        };
        let Some((at, so_far)) = fill else {
            return;
        };
        let mut bytes = if at == pipe {
            so_far.saturating_add(n)
        } else {
            n
        };
        while bytes >= chunk {
            self.round_robin_commit(pipe, key, gate);
            bytes -= chunk;
        }
        // A write that took all the ready data ends its chunk: the
        // application, not a limit, made it short.
        if bytes > 0 && self.streams.send(key).is_none_or(|s| s.buf.is_empty()) {
            self.round_robin_commit(pipe, key, gate);
            bytes = 0;
        }
        let fill = (pipe, bytes);
        if own {
            if let Some(s) = self.streams.send_mut(key) {
                s.mp_mut().rr_fill = fill;
            }
        } else {
            self.mp_mut().rr_fill = fill;
        }
    }

    /// A chunk of `key` went to `pipe` under a round-robin policy: every
    /// candidate of the pipe's tier gains its share and the chosen one
    /// spends one chunk; pipes that were not candidates gain nothing, and
    /// a pipe that is not eligible starts from 0 when it is again.
    fn round_robin_commit(&mut self, pipe: u64, key: StreamKey, gate: &Gate) {
        let Some(tier) = self.att(pipe).map(Attachment::send_tier) else {
            return;
        };
        let own = self.own_round_robin(key);
        // The turns taken below change no weight.
        let how = self.rr_weighing(gate, tier, key);
        let sum: f64 = self.rr_weights(key, gate, tier).map(|(_, w)| w).sum();
        let mut rr = if own {
            let Some(send) = self.streams.send_mut(key) else {
                return;
            };
            std::mem::take(&mut send.mp_mut().rr)
        } else {
            Vec::new()
        };
        rr.retain(|e| self.att(e.0).is_some_and(|a| gate.admits(a)));
        for i in 0..self.atts.len() {
            let a = self.atts.at(i);
            let id = a.id();
            let delta = gate.admits(a).then(|| {
                let Some(w) = self.rr_weight(gate, tier, key, a, how) else {
                    return 0.0;
                };
                if id == pipe { (w - sum) / sum } else { w / sum }
            });
            if own {
                if let Some(d) = delta {
                    match rr.iter_mut().find(|e| e.0 == id) {
                        Some(e) => e.1 = (e.1 + d).clamp(-1.0, 1.0),
                        None if d != 0.0 => rr.push((id, d)),
                        None => {}
                    }
                }
            } else if let Some(o) = self.atts.at_mut(i).out_mut() {
                o.rr_step(delta);
            }
        }
        if own {
            self.streams
                .send_mut(key)
                .expect("sending direction")
                .mp_mut()
                .rr = rr;
        }
    }

    pub(in crate::proto::session) fn reset_round_robin(&mut self) {
        for o in self.atts.outs_mut() {
            o.rr_step(None);
        }
        if let Some(m) = self.mp.as_deref_mut() {
            m.rr_fill = (0, 0);
        }
    }

    /// Whether the chunk of a custom-policy direction goes on the
    /// decision's pipe: per its answer while that is current, else (a
    /// stale or invalid answer) the `affinity` choice; without an answer
    /// the decision is requested from the driver. The policy sees every
    /// pipe that may carry new data with the gate's view and may override
    /// the gate, but not put new data on a JOINING pipe while another is usable.
    fn custom_ok(&self, d: &Decision, key: StreamKey) -> bool {
        let id = d.id;
        let Some(send) = self.streams.send(key) else {
            return false;
        };
        let mp = self.mp().picks();
        // A custom policy may override the tiers, but a JOINING
        // pipe takes no new data while another pipe is usable.
        let may_carry = || {
            d.gate
                .is_some_and(|g| self.att(id).is_some_and(|a| g.class().usable(a)))
        };
        // A sticky answer holds only while its pipe exists and takes new
        // data.
        let holds = |pipe: u64| {
            d.gate
                .is_some_and(|gate| self.att(pipe).is_some_and(|a| gate.usable(a)))
        };
        match send.mp().picked {
            Some(Picked::Pipe {
                pipe, generation, ..
            }) if generation == mp.generation && holds(pipe) => pipe == id && may_carry(),
            Some(Picked::Wait { generation, epoch })
                if generation == mp.generation && epoch == mp.input_epoch =>
            {
                false
            }
            Some(Picked::Pipe { .. } | Picked::Affinity { .. }) => {
                // A stale answer: this chunk goes by `affinity`.
                may_carry() && self.affinity_target(key, d) == Some(id)
            }
            Some(Picked::Wait { .. }) | None => {
                // Joins the next call (the one under way already asks for
                // the directions it carries).
                if self
                    .streams
                    .get(key)
                    .is_some_and(|s| !s.pick_queued.replace(true))
                {
                    mp.pending.borrow_mut().push(key);
                }
                false
            }
        }
    }

    /// A policy change of direction `only`, or
    /// of every direction that follows the session's policy: their custom
    /// answers are discarded, not counted as misses, and so is the call
    /// under way, whole (its answers find nothing to apply to when they
    /// come back); a direction still under a custom policy is asked again.
    pub(in crate::proto::session) fn reset_picks(&mut self, only: Option<StreamKey>) {
        let Some(mp) = self.mp.as_deref_mut() else {
            return;
        };
        let mp = mp.picks_mut();
        for k in mp.out.drain(..) {
            if let Some(s) = self.streams.get(k) {
                s.pick_queued.set(false);
            }
        }
        let streams = &mut self.streams;
        let affected = |streams: &mut crate::proto::session::streams::Streams, k: StreamKey| {
            let Some(send) = streams.send_mut(k) else {
                return true;
            };
            let follows = match only {
                Some(x) => x == k,
                None => send.mp().scheduler.is_none(),
            };
            if follows {
                send.mp_mut().picked = None;
            }
            follows
        };
        mp.pending.get_mut().retain(|&k| {
            let drop = affected(streams, k);
            if drop && let Some(s) = streams.get(k) {
                s.pick_queued.set(false);
            }
            !drop
        });
        mp.picked.retain(|&k| !affected(streams, k));
        if let Some(k) = only
            && let Some(send) = self.streams.send_mut(k)
        {
            let m = send.mp_mut();
            m.rr.clear();
            m.rr_fill = (0, 0);
        }
    }

    /// A direction no longer waits for a custom decision.
    fn unqueue_pick(&self, key: StreamKey) {
        if let Some(s) = self.streams.get(key) {
            s.pick_queued.set(false);
        }
    }

    /// Whether custom decisions wait for the driver.
    pub fn wants_pick(&self) -> bool {
        self.mp
            .as_deref()
            .map(Mp::picks)
            .is_some_and(|p| !p.pending.borrow().is_empty() && p.out.is_empty())
    }

    /// Hands the driver every stream direction waiting for a custom
    /// decision, with a value-only view of the pipes, copied into `req`
    /// (no handle, nothing that leads back to the session). Returns `false`
    /// when none waits. A `true` must be followed by one
    /// [`SessionCore::answer_pick`] with `req`, even when the driver did not
    /// run the policy (its answers are then counted as misses): until then
    /// no other decision is handed out, and the directions waiting for one
    /// are not scheduled.
    pub fn take_pick(&mut self, req: &mut PickRequest) -> bool {
        if !self.wants_pick() {
            return false;
        }
        let pending = std::mem::take(&mut *self.mp().picks().pending.borrow_mut());
        let Some(gate) = self.gate() else {
            // Nothing can carry data: the directions ask again when
            // something can.
            for &key in &pending {
                self.unqueue_pick(key);
            }
            return false;
        };
        req.frames.clear();
        req.keys.clear();
        req.answers.clear();
        req.panicked = false;
        req.policy = None;
        for key in pending {
            let Some(Scheduler::Custom(policy)) =
                self.streams.get(key).map(|_| self.policy_for(key))
            else {
                self.unqueue_pick(key);
                continue;
            };
            // One policy per call: directions with another wait for the
            // next one.
            if req.policy.as_ref().is_some_and(|p| !Arc::ptr_eq(p, policy)) {
                self.mp().picks().pending.borrow_mut().push(key);
                continue;
            }
            let policy = policy.clone();
            let Some(s) = self.streams.get(key) else {
                continue;
            };
            let Some(send) = s.send.as_ref() else {
                self.unqueue_pick(key);
                continue;
            };
            req.frames.push(FrameInfo {
                stream: s.id,
                urgency: send.priority.urgency(),
                len: send.demand(),
                last_pipe: send.mp().bound.map(PipeId),
                eligible_tier: Some(gate.top()),
            });
            req.keys.push(key);
            req.policy = Some(policy);
        }
        if req.keys.is_empty() {
            return false;
        }
        req.pipes.clear();
        let class = gate.class();
        let now = self.now;
        req.pipes.extend(self.atts.iter().filter_map(|a| {
            // The usable pipes: not a JOINING one while another is usable
            //.
            let o = a.out().filter(|o| o.takes_new_data() && class.usable(a))?;
            let shaping = self.shape_share(a.id());
            Some(PipeSnapshot {
                pipe: PipeId(a.id()),
                state: o.public_state(),
                rtt: self.smoothed_rtt(a, now).get(),
                rtt_variation: self.rtt_variation(o, now).get(),
                capacity: self.capacity_of(o, now).get(),
                bytes_in_flight: o.placement_flight(),
                bytes_ahead: o.queued(),
                priority: a.send_tier(),
                weight: a.tier().weight(),
                accepts_new_data: gate.admits(a),
                writable: o.stream_open(),
                standby: a.standby(),
                on_probation: o.in_probation(),
                tier_saturated: gate.saturated(a.send_tier()).unwrap_or(false),
                shaping_active: shaping.shaped,
                shaping_weight: shaping.weight,
            })
        }));
        let generation = self.mp().picks().generation;
        req.generation = generation;
        let mp = self.mp_mut().picks_mut();
        mp.out.clear();
        mp.out.extend_from_slice(&req.keys);
        mp.out_gen = generation;
        true
    }

    // The ID (and hence the encoded preamble) may not exist until
    // the first write. A positive grant must cover that indivisible frame.
    fn opening_bytes(&self, key: StreamKey) -> u64 {
        match self.streams.get(key) {
            Some(s) if s.id.is_none() => self.preamble_len(key) as u64,
            Some(s) => s.send.as_ref().map_or(0, |send| send.preamble_left as u64),
            None => 0,
        }
    }

    /// The PRIORITY field can grow the opening frame after a pick.
    pub(in crate::proto::session) fn check_opening_grant(&mut self, key: StreamKey) {
        if let Some(Picked::Pipe {
            left: Some(left), ..
        }) = self.streams.send(key).and_then(|s| s.mp().picked)
            && left < self.opening_bytes(key)
        {
            self.streams
                .send_mut(key)
                .expect("picked stream")
                .mp_mut()
                .picked = Some(Picked::Affinity {
                left: self.config.scheduling.spread_chunk as u64,
            });
            let mp = self.mp().picks();
            mp.fallbacks.set(mp.fallbacks.get() + 1);
        }
    }

    /// Applies the answers of `req` if its view is still current;
    /// otherwise (and for an invalid answer or a panic) the next chunk of
    /// each direction takes the `affinity` choice and the miss is counted,
    /// with no retry.
    pub fn answer_pick(&mut self, req: &PickRequest) {
        let Some(mp) = self.picks() else {
            return;
        };
        if mp.out.is_empty() {
            return;
        }
        mp.out.clear();
        // The answers are for the request handed out last, and nothing changed
        // since it was.
        let current = req.generation == mp.out_gen && mp.out_gen == mp.generation;
        let epoch = mp.input_epoch;
        let generation = req.generation;
        let fallback = Picked::Affinity {
            left: self.config.scheduling.spread_chunk as u64,
        };
        for (i, &key) in req.keys.iter().enumerate() {
            self.unqueue_pick(key);
            let answer = if req.panicked {
                None
            } else {
                req.answers.get(i).copied()
            };
            let picked = match answer {
                Some(PickAnswer::Pipe { index, bytes }) if current => req
                    .pipes
                    .get(index)
                    .filter(|_| bytes == 0 || bytes >= self.opening_bytes(key))
                    .filter(|p| {
                        self.atts.iter().any(|a| {
                            a.id() == p.pipe.0 && a.out().is_some_and(OutPipe::takes_new_data)
                        })
                    })
                    .map_or(fallback, |p| Picked::Pipe {
                        pipe: p.pipe.0,
                        generation,
                        left: (bytes > 0).then_some(bytes),
                    }),
                Some(PickAnswer::Wait) if current => Picked::Wait { generation, epoch },
                _ => fallback,
            };
            let mp = self.mp_mut().picks_mut();
            match picked {
                Picked::Affinity { .. } => mp.fallbacks.set(mp.fallbacks.get() + 1),
                Picked::Pipe { .. } => mp.applied += 1,
                Picked::Wait { .. } => {}
            }
            let Some(send) = self.streams.send_mut(key) else {
                continue;
            };
            let fresh = send.mp_mut().picked.replace(picked).is_none();
            if fresh {
                self.mp_mut().picks_mut().picked.push(key);
            }
        }
    }

    /// The custom-policy view no longer applies: sticky answers become misses.
    pub(in crate::proto::session) fn advance_pick_generation(&mut self) {
        self.views_changed();
        let Some(mp) = self.picks() else {
            return;
        };
        mp.generation += 1;

        let picked = std::mem::take(&mut mp.picked);
        let mut misses = 0;
        for &k in &picked {
            if let Some(send) = self.streams.send_mut(k)
                && matches!(send.mp().picked, Some(Picked::Pipe { .. }))
            {
                send.mp_mut().picked = Some(Picked::Affinity {
                    left: self.config.scheduling.spread_chunk as u64,
                });
                misses += 1;
            }
        }
        let mp = self.mp_mut().picks_mut();
        mp.fallbacks.set(mp.fallbacks.get() + misses);
        mp.picked = picked;
    }

    /// An input arrived: "wait" answers expire.
    pub(in crate::proto::session) fn pick_input(&mut self) {
        if let Some(mp) = self.mp.as_deref_mut() {
            mp.picks_mut().input_epoch += 1;
        }
    }

    /// The bytes that may wait for acknowledgements in all: some round trips
    /// of every pipe, and what the pipes may have under way.
    pub(in crate::proto::session) fn retransmit_budget(&self) -> u64 {
        let Some(mp) = self.mp.as_deref() else {
            return u64::MAX;
        };
        let mad = mp.peer_mad();
        let (mut sum, mut limits) = (0.0, 0_u64);
        for o in self.atts.outs().filter(|o| o.is_live()) {
            let proven = self.route_service(o).sure();
            let round = proven * (o.path_rtt() + mad).as_secs_f64();
            sum += round;
            limits = limits.saturating_add(self.flight_limit(o, round));
        }
        u64_sat(4.0 * sum).max(limits).max(1 << 20)
    }

    /// What `o`, which serves `round` bytes in a round trip, may have under
    /// way whatever other pipes retain.
    fn flight_limit(&self, o: &OutPipe, round: f64) -> u64 {
        let flight = match o.limiter() {
            Some(limiter) => limiter.window(o.est(), &self.pacing_params()),
            None if round > 0.0 => u64_sat(2.0 * round),
            None => INITIAL_FLIGHT,
        };
        flight.max(self.config.scheduling.spread_chunk as u64)
    }

    /// How many more bytes of new data pipe `id` may retain. What slow pipes
    /// hold does not keep a pipe from its own flight.
    pub(in crate::proto::session) fn retained_room(&self, id: u64) -> u64 {
        let Some(mp) = self.mp.as_deref() else {
            return u64::MAX;
        };
        let shared = self.retransmit_budget().saturating_sub(mp.retained());
        let own = self.out_ref(id).map_or(0, |o| {
            let round = o.path_rtt() + mp.peer_mad();
            let round = self.route_service(o).sure() * round.as_secs_f64();
            let trial = o.evidence().map_or(0, |e| e.trial_flight);
            let flight = o.placement_flight().saturating_sub(trial);
            self.flight_limit(o, round).saturating_sub(flight)
        });
        own.max(shared)
    }
}

#[cfg(any(
    test,
    all(
        feature = "test-hooks",
        any(feature = "tokio", feature = "blocking"),
        not(loom)
    )
))]
impl SessionCore {
    /// Scripts the path estimates of `pipe`. Its deviation stays as scripted
    /// before unless it is given.
    pub(crate) fn fixture_replay_estimates(
        &mut self,
        pipe: PipeId,
        srtt: Duration,
        rttvar: Duration,
        eta: Duration,
        deviation: Option<Duration>,
    ) {
        let Some(out) = self.out_mut(pipe.get()) else {
            return;
        };
        let est = out.est_mut();
        est.srtt = srtt;
        est.rttvar = rttvar;
        let deviation =
            deviation.unwrap_or_else(|| est.replay().map_or(rttvar, |prior| prior.deviation));
        est.fixture.get_or_insert_with(Box::default).replay =
            Some(crate::proto::session::estimator::ReplayEstimates {
                srtt,
                rttvar,
                eta,
                deviation,
                base: Duration::ZERO,
            });
        // The one-way delays are the scripted times.
        let replays = self.atts.outs().filter_map(|o| o.est().replay());
        let least = replays.map(|r| r.eta).min().unwrap_or_default();
        for i in 0..self.atts.len() {
            let fixture = self.atts.at_mut(i).out_mut();
            let fixture = fixture.and_then(|o| o.est_mut().fixture.as_mut());
            if let Some(replay) = fixture.and_then(|f| f.replay.as_mut()) {
                replay.base = replay.eta + least;
            }
        }
        self.views_changed();
    }
}

/// Scripted inputs and probes of the outbound-stall replay fixtures, which
/// drive a detached core with the path estimates and ACK positions they
/// name.
#[cfg(all(
    feature = "test-hooks",
    any(feature = "tokio", feature = "blocking"),
    not(loom)
))]
impl SessionCore {
    pub(crate) fn fixture_want_ping(&mut self, pipe: PipeId, now: Instant) {
        if let Some(out) = self.out_mut(pipe.get()) {
            out.want_ping(now);
        }
    }

    pub(crate) fn fixture_drop_probation_ping(&mut self, pipe: PipeId) {
        if let Some(out) = self.out_mut(pipe.get()) {
            out.fixture_drop_probation_ping();
        }
    }

    /// Runs `hand_off` with the `PIPE_PING` limits set aside: what it
    /// writes neither waits for nor spends the session's probe slots.
    pub(crate) fn fixture_outside_ping_limits<T>(
        &mut self,
        hand_off: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let probes = self
            .mp
            .as_deref_mut()
            .map(|mp| std::mem::take(mp.probes_mut()));
        let requests = std::mem::take(&mut self.requests);
        let result = hand_off(self);
        self.requests = requests;
        if let (Some(mp), Some(probes)) = (self.mp.as_deref_mut(), probes) {
            *mp.probes_mut() = probes;
        }
        result
    }

    pub(crate) fn fixture_sent(&self, pipe: PipeId) -> Option<u64> {
        self.out_ref(pipe.get()).map(OutPipe::sent)
    }

    /// A `PIPE_ACK` for lane 0 of `pipe`, arriving on `pipe`, without ACK Delay.
    pub(crate) fn fixture_ack(&mut self, pipe: PipeId, pos: u64, now: Instant) {
        self.tick(now);
        self.rx = pipe.get();
        self.process_ack(pipe.get(), 0, pos, Duration::ZERO, None, now);
    }

    /// The latest copy of a stream's data: its pipe, stream range and pipe position.
    pub(crate) fn fixture_last_copy(&self, key: StreamKey) -> Option<(PipeId, u64, u64, u64)> {
        let copy = self.streams.send(key)?.mp().copies.back()?;
        Some((PipeId::new(copy.pipe), copy.off, copy.end, copy.pos))
    }

    /// The pipe showed that the bytes the next acknowledgement waits for take
    /// `time`.
    pub(crate) fn fixture_show_pace(&mut self, pipe: PipeId, time: Duration) {
        if let Some(o) = self.out_mut(pipe.get()) {
            o.show_pace(o.next_ack_bytes(), time);
        }
    }

    pub(crate) fn fixture_delivery_fresh(&self, pipe: PipeId, now: Instant) -> bool {
        let Some(out) = self.out_ref(pipe.get()) else {
            return false;
        };
        let cost = out.proven_cost(self.mp().peer_mad(), self.now);
        out.delivery_proof_at(now, cost).is_some()
    }

    pub(crate) fn fixture_peer_max_ack_delay(&self) -> Duration {
        self.mp().peer_mad()
    }

    pub(crate) fn fixture_preamble_len(&self, key: StreamKey) -> usize {
        self.preamble_len(key)
    }

    pub(crate) fn fixture_tick(&mut self, now: Instant) {
        self.tick(now);
    }
}

#[cfg(test)]
pub(in crate::proto::session) mod tests;
