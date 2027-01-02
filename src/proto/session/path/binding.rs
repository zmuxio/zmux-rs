//! `affinity` bindings, and how a direction leaves a slow pipe.
//!
//! A direction is bound to the pipe that delivers what it has to send first.
//! Every binding is judged again while data is under way, by what the pipes
//! have proven: a direction moves once another pipe delivers it earlier at
//! the least than its own does at the most. What a much slower pipe still
//! holds of a direction then goes out once more on the faster one, ahead of
//! the direction's new data. Under the policies that spread, a direction
//! that can send nothing new leaves slow pipes in the same way.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use crate::proto::session::mpath::Mp;
use crate::proto::session::output::{Copied, Records};
use crate::proto::session::pipes::{Attachment, OutPipe, OutState, SentFrame};
use crate::proto::session::policy::Scheduler;
use crate::proto::session::rate::{ServiceReading, time_at};
use crate::proto::session::route::{PACKET, start_rate};
use crate::proto::session::stream::SendPart;
use crate::proto::session::streams::Streams;
use crate::proto::session::tier::Gate;
use crate::proto::session::trial::Offer;
use crate::proto::session::{SessionCore, StreamKey};
use crate::util::{f64_of, u64_sat};

/// The longest wait for a pass over the bindings. It only delays a decision:
/// the evidence carries its own times.
pub(super) const JUDGE_EVERY: Duration = Duration::from_millis(20);

/// What choosing between the usable pipes reads of one.
#[derive(Debug, Clone, Copy)]
pub(super) struct Judged {
    pub(super) id: u64,
    pub(super) tier: u64,
    pub(super) service: ServiceReading,
    /// What orders it while its service is unknown.
    pub(super) start: f64,
    /// The bytes waiting for the pipe and those under way.
    queue: f64,
    flight: f64,
    /// In seconds: the round trip without a queue, how long its gate holds
    /// data back, and the one-way delay.
    pub(super) base: f64,
    pub(super) hold: f64,
    delay: f64,
    /// How far off `delay` may be, if that is known.
    pub(super) error: Option<f64>,
    /// When the forward delay behind `delay` was last seen, if it is one.
    timed: Option<Instant>,
    pub(super) trip: f64,
}

impl Judged {
    /// How long `load` bytes take behind what the pipe has at the rate `v`.
    /// A direction's `own` bytes under way do not queue ahead of its new
    /// ones: both progress at the same time.
    pub(super) fn cost(&self, load: f64, own: f64, v: f64) -> f64 {
        let queued = (self.queue - own) / v;
        let flying = (self.flight - own) / v - self.base;
        queued.max(flying).max(self.hold) + load / v
    }

    /// The rate at which [`Self::cost`] reaches `time`.
    pub(super) fn break_even(&self, load: f64, own: f64, time: f64) -> f64 {
        if time <= self.hold {
            return f64::INFINITY;
        }
        ((self.queue - own + load) / time)
            .max((self.flight - own + load) / (time + self.base))
            .max(load / (time - self.hold))
    }

    /// By how much `other` surely delivers a byte earlier for its delay
    /// alone, in seconds; negative when it takes longer.
    pub(super) fn delay_gain(&self, other: &Self) -> f64 {
        let gain = self.delay - other.delay;
        if gain <= 0.0 {
            return gain;
        }
        match (self.error, other.error) {
            (Some(a), Some(b)) => (gain - a - b - self.drift(other)).max(0.0),
            _ => 0.0,
        }
    }

    /// How far the two clocks may have drifted apart between the forward
    /// delays compared: 100 ppm.
    fn drift(&self, other: &Self) -> f64 {
        let (Some(a), Some(b)) = (self.timed, other.timed) else {
            return 0.0;
        };
        a.max(b).duration_since(a.min(b)).as_secs_f64() / 1e4
    }

    /// How long it takes until a direction with `own` bytes under way on this
    /// pipe has as many on `other`, of the same tier. What it queues here it
    /// will queue there as well, up to a round trip, after which `other` serves
    /// it at its full rate.
    pub(super) fn move_cost(&self, other: &Self, own: f64) -> f64 {
        if other.tier == self.tier {
            (own / other.service.low).min(other.base)
        } else {
            0.0
        }
    }

    /// What the pipe has before new data, in seconds of its rate.
    fn backlog(&self) -> f64 {
        self.queue.max(self.flight - self.service.rate * self.base)
    }
}

/// Copies of a direction that leaves slow pipes, still to be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Leaving {
    /// The pipe they were queued for.
    pub(super) target: u64,
    urgency: u8,
    start: u64,
    end: u64,
}

/// The state of the judgements.
#[derive(Debug, Default)]
pub(crate) struct Bindings {
    /// When the bindings may be judged next.
    judge_at: Option<Instant>,
    /// When to look at the data in flight without a write opportunity.
    look_at: Option<Instant>,
    /// Directions with first transmissions in flight. One that has none any
    /// more stays until the next look.
    flying: Vec<StreamKey>,
    /// The directions with copies queued, by target and urgency.
    leaving: BTreeSet<(u64, u8, StreamKey)>,
    /// Scratch of the choices.
    paces: RefCell<Vec<Judged>>,
    /// The first time at which what the present judgement relied on may be
    /// different.
    expiry: Cell<Option<Instant>>,
    /// The measurement of a pipe under way, and the last one.
    pub(super) trials: Option<Box<super::trial::Trials>>,
}

impl Bindings {
    pub(super) fn heap_bytes(&self) -> usize {
        self.flying.capacity() * size_of::<StreamKey>()
            + self.paces.borrow().capacity() * size_of::<Judged>()
            + self.leaving.len() * size_of::<(u64, u8, StreamKey)>()
    }

    /// A first transmission of `key` was handed to a pipe.
    pub(in crate::proto::session) fn sent(&mut self, key: StreamKey, streams: &mut Streams) {
        let flies = |streams: &mut Streams, key| {
            let Some(m) = streams.send_mut(key).and_then(|s| s.mp.as_deref_mut()) else {
                return false;
            };
            m.flying = !m.carried.is_empty();
            m.flying
        };
        if streams.send(key).is_none_or(|s| s.mp().flying) || !flies(streams, key) {
            return;
        }
        if self.flying.len() == self.flying.capacity() {
            self.flying.retain(|f| flies(streams, *f));
        }
        self.flying.push(key);
    }

    /// The directions with first transmissions in flight, and some that have
    /// none any more or are gone.
    pub(super) fn flying(&self) -> &[StreamKey] {
        &self.flying
    }

    /// Data in flight is due at `at`.
    pub(in crate::proto::session) fn due(&mut self, at: Option<Instant>) {
        self.look_at = self.look_at.into_iter().chain(at).min();
    }
}

impl SessionCore {
    /// Fills `out` with the usable pipes, the most-preferred tier first.
    fn read_paces(&self, out: &mut Vec<Judged>) {
        out.clear();
        let views = self.views();
        out.extend(views.usable().iter().map(|&i| {
            let a = self.atts.at(i);
            let o = a.out().expect("usable");
            let path = o.est().propagation(self.now);
            Judged {
                id: a.id(),
                tier: a.send_tier(),
                service: self.route_service(o),
                start: start_rate(o),
                queue: f64_of(SessionCore::placement_queue(o)),
                flight: f64_of(o.placement_flight()),
                base: path
                    .map_or_else(|| o.path_base().unwrap_or_default(), |(path, _)| path.rtt)
                    .as_secs_f64(),
                timed: path
                    .filter(|(path, _)| path.forward.is_some())
                    .map(|(_, valid)| valid.at),
                hold: self.shape_hold(a.id()).as_secs_f64(),
                delay: views.owd(o, self.now).as_secs_f64(),
                error: o.est().arrival_error().map(|error| error.as_secs_f64()),
                trip: o.path_rtt().as_secs_f64(),
            }
        }));
    }

    /// Runs `f` with the usable pipes as they are now.
    fn with_paces<T>(&self, f: impl FnOnce(&[Judged]) -> T) -> T {
        let mut paces = self.mp().bindings().paces.borrow_mut();
        self.read_paces(&mut paces);
        f(&paces)
    }

    /// The bindings are judged again at `at`, if that is yet to come.
    pub(super) fn judge_expiry(&self, at: Option<Instant>) {
        let expiry = &self.mp().bindings().expiry;
        let at = at.filter(|&at| at > self.now);
        expiry.set(expiry.get().into_iter().chain(at).min());
    }

    /// What `p` carries of other directions, and `send` has to send.
    pub(super) fn load_on(&self, p: &Judged, key: StreamKey, send: &SendPart) -> f64 {
        let others = self.ledger().map_or(0, |l| l.load(p.id, key));
        f64_of(others) + f64_of(send.demand())
    }

    /// The tier a direction binds within: the first that would send all it
    /// has, the direction included, within the overflow delay. A tier with a
    /// pipe of unknown service cannot tell, so only its age passes it over.
    fn passing_tier<'a>(
        &self,
        key: StreamKey,
        send: &SendPart,
        gate: &Gate,
        paces: &'a [Judged],
    ) -> Option<&'a [Judged]> {
        if paces.first()?.tier == paces.last()?.tier {
            return Some(paces);
        }
        let delay = self.overflow_delay().as_secs_f64();
        let expected = f64_of(send.demand());
        let tiers = paces
            .chunk_by(|a, b| a.tier == b.tier)
            .take_while(|tier| tier[0].tier <= gate.last());
        for tier in tiers {
            let (mut wait, mut rate, mut unknown) = (expected, 0.0, false);
            for p in tier.iter().filter(|p| !self.lane_blocked_for(p.id, key)) {
                unknown |= !p.service.known;
                wait += p.backlog() + self.load_on(p, key, send) - expected;
                rate += p.service.rate;
            }
            let last = tier[0].tier == gate.last();
            let passes = if unknown {
                last || paces
                    .iter()
                    .take_while(|p| p.tier <= tier[0].tier)
                    .any(|p| self.judged_open(p, key))
            } else if rate == 0.0 {
                last
            } else {
                wait <= rate * delay
            };
            if passes {
                return Some(tier);
            }
        }
        None
    }

    /// Whether `p` takes data of `key` now.
    fn judged_open(&self, p: &Judged, key: StreamKey) -> bool {
        self.att(p.id).is_some_and(|a| self.stream_open_on(a, key))
    }

    /// The pipe a direction binds to, of the tier it passes to. One that is
    /// bound to `current` moves only for a proven gain.
    fn choose(
        &self,
        key: StreamKey,
        send: &SendPart,
        gate: &Gate,
        paces: &[Judged],
        current: Option<u64>,
    ) -> Option<u64> {
        let passing = self.passing_tier(key, send, gate, paces);
        let within = passing.unwrap_or(paces);
        let free = |p: &&Judged| !self.lane_blocked_for(p.id, key);
        let bound = current.and_then(|id| paces.iter().filter(free).find(|p| p.id == id));
        if let Some(p) = bound {
            // What a pipe of a better tier delivered proves that it has room,
            // whatever the others of its tier have shown.
            let delay = self.overflow_delay().as_secs_f64();
            let roomy = |q: &&Judged| {
                let low = q.service.low;
                low > 0.0
                    && low >= q.break_even(self.load_on(q, key, send), 0.0, delay)
                    && self.judged_open(q, key)
            };
            let better = paces.iter().take_while(|q| q.tier < p.tier);
            if let Some(q) = better.take_while(|q| q.tier <= gate.last()).find(roomy) {
                return Some(q.id);
            }
        }
        // An overflowing tier cannot hold an available lower one idle when
        // the bound pipe cannot take the work. A tier of unknown service
        // cannot prove that it has room for what is bound elsewhere.
        let bound = bound.filter(|p| {
            passing.is_none_or(|tier| {
                let t = tier[0].tier;
                let unknown = tier.iter().any(|q| !q.service.known);
                (unknown || t >= p.tier) && (t <= p.tier || self.judged_open(p, key))
            })
        });
        match bound {
            Some(p) => Some(self.better(key, send, within, p)),
            None => self.soonest(key, send, within),
        }
    }

    /// The pipe that delivers an unbound direction first.
    fn soonest(&self, key: StreamKey, send: &SendPart, within: &[Judged]) -> Option<u64> {
        let any_open = within.iter().any(|q| self.judged_open(q, key));
        within
            .iter()
            .filter(|q| !self.lane_blocked_for(q.id, key))
            // Nothing tells when a closed one of unknown rate takes more.
            .filter(|q| !any_open || q.service.rate > 0.0 || self.judged_open(q, key))
            .map(|q| {
                let v = if q.service.rate > 0.0 {
                    q.service.rate
                } else {
                    q.start
                };
                let arrival = q.delay + q.cost(self.load_on(q, key, send), 0.0, v);
                (arrival, q.id)
            })
            .min_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)))
            .map(|(_, id)| id)
    }

    /// The pipe that delivers a direction bound to `p` earlier at the least
    /// than `p` at the most, or `p`. The silence of `p` can prove that later.
    fn better(&self, key: StreamKey, send: &SendPart, within: &[Judged], p: &Judged) -> u64 {
        if p.service.rate == 0.0
            && let Some(q) = self.overtaker(key, send, within, p)
        {
            return q;
        }
        let own = f64_of(send.unacked());
        let load = self.load_on(p, key, send);
        let stay = p.cost(load, own, p.service.high);
        let mut best = (0.0, p.id);
        for q in within {
            if q.id == p.id || q.service.low <= 0.0 || self.lane_blocked_for(q.id, key) {
                continue;
            }
            let cost = q.cost(self.load_on(q, key, send), 0.0, q.service.low) + p.move_cost(q, own)
                - p.delay_gain(q);
            let gain = stay - cost;
            if gain > best.0 || gain > 0.0 && gain >= best.0 && q.id < best.1 {
                best = (gain, q.id);
            } else if gain <= 0.0
                && cost > 0.0
                && let Some(o) = self.out_ref(p.id)
            {
                self.judge_expiry(self.overdue_at(o, p.break_even(load, own, cost)));
            }
        }
        best.1
    }

    /// The pipe that proved the most among those with copies of `key`, once
    /// one delivered first data that `p`, whose service is unknown, still has
    /// under way. The copies were sent no earlier, so this needs no allowance
    /// for an error. It does not say by how much the pipe is faster, so it
    /// must not have more to carry than `p`.
    fn overtaker(
        &self,
        key: StreamKey,
        send: &SendPart,
        within: &[Judged],
        p: &Judged,
    ) -> Option<u64> {
        let copied = self.mp().repairs().copied_on(key);
        if copied.is_empty() || !self.delivered_elsewhere(key, send, p.id) {
            return None;
        }
        let load = self.load_on(p, key, send);
        within
            .iter()
            .filter(|q| q.id != p.id && copied.contains(&q.id))
            .filter(|q| q.service.low > p.service.low && self.load_on(q, key, send) <= load)
            .filter(|q| !self.lane_blocked_for(q.id, key))
            .max_by(|a, b| {
                let order = a.service.low.total_cmp(&b.service.low);
                order.then(b.id.cmp(&a.id))
            })
            .map(|q| q.id)
    }

    /// Whether the peer has acknowledged data of the first chunk of `key`
    /// that pipe `id` still has under way.
    fn delivered_elsewhere(&self, key: StreamKey, send: &SendPart, id: u64) -> bool {
        let chunk = self.config.scheduling.spread_chunk as u64;
        self.out_ref(id).is_some_and(|o| {
            o.retained_frames().any(|(_, f)| {
                matches!(f, SentFrame::Stream { key: k, off, len, trial: false, .. }
                    if k == key
                        && len > 0
                        && off < chunk
                        && send.first_unacked(off) >= off + len)
            })
        })
    }

    /// The pipe the next chunk of an unbound `affinity` direction goes on.
    pub(in crate::proto::session) fn binding_choice(&self, key: StreamKey) -> Option<u64> {
        let send = self.streams.send(key)?;
        let gate = self.gate()?;
        self.with_paces(|paces| self.choose(key, send, &gate, paces, None))
    }

    /// Binds `key` to pipe `id`: what it has to send counts there from now
    /// on, and so does credit it waits for.
    pub(in crate::proto::session) fn bind(&mut self, key: StreamKey, id: u64) {
        let Some(send) = self.streams.send_mut(key) else {
            return;
        };
        if send.mp().bound != Some(id) {
            send.mp_mut().bound = Some(id);
            self.sync_credit(key);
        }
    }

    /// Judges the binding of `key` and moves it, or looks for what a trial
    /// could tell about its pipe.
    fn judge(&mut self, key: StreamKey, gate: &Gate, paces: &[Judged], offer: &mut Option<Offer>) {
        let Some(send) = self.streams.send(key) else {
            return;
        };
        let from = match self.policy_for(key) {
            Scheduler::Affinity => {
                let Some(bound) = send.mp().bound else {
                    return;
                };
                let to = self.choose(key, send, gate, paces, Some(bound));
                if let Some(to) = to.filter(|&to| to != bound) {
                    self.trial_moved(key, to, offer);
                    self.bind(key, to);
                    return;
                }
                Some(bound)
            }
            Scheduler::SpreadEta | Scheduler::SpreadRateWeighted => None,
            _ => return,
        };
        self.offer_trial(key, gate, paces, from, offer);
    }

    /// Judges the binding of every direction with data to send or in flight,
    /// unless that was done a moment ago, and has directions leave slow
    /// pipes. The driver looks at every pipe afterwards, so one that a
    /// direction moved to gets its write opportunity.
    pub(in crate::proto::session) fn judge_bindings(&mut self) {
        let now = self.now;
        let Some(mp) = self.mp.as_deref_mut().filter(|_| self.atts.len() > 1) else {
            return;
        };
        let bindings = mp.bindings_mut();
        if bindings.judge_at.is_some_and(|at| now < at) {
            return;
        }
        bindings.expiry.set(None);
        let mut paces = bindings.paces.take();
        self.read_paces(&mut paces);
        let gate = self.gate();
        self.review_trial(gate.as_ref(), &paces);
        let mut judged = 0_u32;
        if let Some(gate) = &gate {
            let mut offer = None;
            for u in 0..self.streams.queue().levels().len() {
                for i in 0..self.streams.queue().level(u).len() {
                    let key = self.streams.queue().level(u)[i].key;
                    self.judge(key, gate, &paces, &mut offer);
                    judged += 1;
                }
            }
            // Those that wait for acknowledgements alone.
            for i in 0..self.mp().bindings().flying.len() {
                let key = self.mp().bindings().flying[i];
                if self.streams.send(key).is_some_and(|s| s.queued.is_none()) {
                    self.judge(key, gate, &paces, &mut offer);
                    judged += 1;
                }
            }
            self.apply_trial(offer, &paces);
        }
        if judged > 0 {
            for p in &paces {
                if p.service.low > 0.0 {
                    self.judge_expiry(p.service.expires());
                }
                self.judge_expiry(self.out_ref(p.id).and_then(|o| self.retry_at(o)));
            }
        }
        // At most one judgement of a direction for each packet that the pipes
        // can send, so that the passes cost less than the sending.
        let rate: f64 = paces.iter().map(|p| p.service.rate.max(p.start)).sum();
        let packets = u64::from(judged.max(1)) * PACKET;
        let wait = time_at(packets, rate).min(JUDGE_EVERY);
        let bindings = self.mp_mut().bindings_mut();
        bindings.paces.replace(paces);
        bindings.judge_at = now.checked_add(wait);
        if let Some(at) = bindings.expiry.take() {
            bindings.due(Some(at).max(bindings.judge_at));
        }
        self.leave_slow_pipes();
    }

    /// The pipes changed, or an acknowledgement came: what is in flight may
    /// have a faster way now, and nothing else may tell a direction that
    /// credit holds back.
    pub(in crate::proto::session) fn look_again(&mut self) {
        let now = self.now;
        let Some(mp) = self.mp.as_deref_mut().filter(|_| self.atts.len() > 1) else {
            return;
        };
        let flying = mp.retained() > 0;
        mp.repairs_mut().input_changed(now);
        let b = mp.bindings_mut();
        if flying {
            b.due(Some(now));
        } else {
            b.look_at = None;
        }
    }

    /// Pipe `id` is no longer one to keep data on: its directions are looked
    /// at right away.
    pub(in crate::proto::session) fn leave_soon(&mut self) {
        let now = self.now;
        if let Some(b) = self.mp.as_deref_mut().map(Mp::bindings_mut) {
            b.due(Some(now));
        }
    }

    /// When to look at the data in flight next.
    pub(in crate::proto::session) fn look_deadline(&self) -> Option<Instant> {
        self.mp.as_deref()?.bindings().look_at
    }

    /// Looks at the data in flight when some of it is due.
    pub(in crate::proto::session) fn look_timeout(&mut self, now: Instant) {
        if self.look_deadline().is_none_or(|at| now < at) {
            return;
        }
        let bindings = self.mp_mut().bindings_mut();
        bindings.look_at = None;
        if let Some(at) = bindings.judge_at.filter(|&at| now < at) {
            bindings.due(Some(at));
            self.leave_slow_pipes();
        } else {
            self.judge_bindings();
        }
        // The first transmission that holds up each direction. Once it is
        // late, only acknowledgements and pipe changes are reason to look.
        let flying = self.mp().bindings().flying.iter();
        let next = flying
            .filter_map(|&key| self.first_due(key))
            .filter(|&at| at > now)
            .min();
        self.mp_mut().bindings_mut().due(next);
    }

    /// When the first unacknowledged frame of `key` should have been
    /// acknowledged by the estimates at its handoff.
    fn first_due(&self, key: StreamKey) -> Option<Instant> {
        let c = self.streams.send(key)?.mp().carried.front()?;
        let batch = self.out_ref(c.pipe)?.batch_reaching(c.pos)?;
        batch
            .time
            .checked_add(batch.confirmation?.after(c.end - c.off))
    }

    /// Queues copies for every direction that is to leave a slow pipe, and
    /// drops those whose target is no longer the right one.
    fn leave_slow_pipes(&mut self) {
        let mut flying = std::mem::take(&mut self.mp_mut().bindings_mut().flying);
        flying.retain(|&key| {
            let Some(m) = self.streams.send(key).map(SendPart::mp) else {
                return false;
            };
            if !m.carried.is_empty() {
                return true;
            }
            self.streams.send_mut(key).expect("present").mp_mut().flying = false;
            false
        });
        if self.slow_pipe() {
            for &key in &flying {
                self.leave_slow(key);
            }
        }
        self.mp_mut().bindings_mut().flying = flying;
    }

    /// Whether some pipe may be worth leaving, or copies are queued: else no
    /// direction needs a look. The silence of one can show that later.
    fn slow_pipe(&mut self) -> bool {
        if !self.mp().bindings().leaving.is_empty() {
            return true;
        }
        let views = self.views();
        let usable = views.usable().iter();
        let fastest = usable
            .filter_map(|&i| self.atts.at(i).out())
            .map(|o| o.est().proven_low(self.now))
            .fold(0.0, f64::max);
        drop(views);
        if fastest <= 0.0 {
            return false;
        }
        let mut due = None;
        for o in self.atts.outs().filter(|o| holds_data(o)) {
            if fastest > 2.0 * self.route_service(o).high {
                return true;
            }
            let at = self.overdue_at(o, fastest / 2.0);
            due = due.into_iter().chain(at.filter(|&at| at > self.now)).min();
        }
        self.mp_mut().bindings_mut().due(due);
        false
    }

    /// Whether the credit of a direction lets it send a whole chunk of new
    /// data, or all it has.
    pub(super) fn sends_new(&self, send: &SendPart) -> bool {
        let flow = self.streams.send_flow();
        let credit = send.max_data.saturating_sub(send.offset);
        let credit = credit.min(flow.max.saturating_sub(flow.used));
        let n = unsent(send).min(self.config.scheduling.spread_chunk as u64);
        n > 0 && credit >= n
    }

    /// Where the copies of a direction that leaves slow pipes go: to the
    /// pipe it is bound to, and under a policy that spreads to the fastest,
    /// once the direction has no new data that its credit lets go.
    fn leave_target(&self, key: StreamKey, send: &SendPart) -> Option<u64> {
        let views = self.views();
        let mut usable = views.usable().iter().map(|&i| self.atts.at(i));
        let bound = matches!(self.policy_for(key), Scheduler::Affinity);
        if bound && send.demand() > 0 {
            return usable
                .map(Attachment::id)
                .find(|&id| Some(id) == send.mp().bound);
        }
        if !bound && self.sends_new(send) {
            return None;
        }
        let last = self.gate()?.last();
        usable
            .by_ref()
            .filter(|a| a.send_tier() <= last)
            .filter_map(|a| Some((a.out()?.est().proven_low(self.now), a.id())))
            .max_by(|(v, p), (w, q)| v.total_cmp(w).then(q.cmp(p)))
            .map(|(_, id)| id)
    }

    /// Lets a direction leave the pipes that its target is much faster than:
    /// what they still hold of it and the target would deliver earlier is
    /// queued for that, one run at a time of what was not sent again yet.
    fn leave_slow(&mut self, key: StreamKey) {
        let Some(send) = self.streams.send(key) else {
            return;
        };
        let pending = send.mp().leaving;
        let target = self.leave_target(key, send);
        if let Some(run) = pending {
            if target == Some(run.target)
                || !matches!(self.policy_for(key), Scheduler::Affinity)
                    && self
                        .views()
                        .usable()
                        .iter()
                        .any(|&i| self.atts.at(i).id() == run.target)
            {
                return;
            }
            self.cancel_leaving(key);
        }
        let Some(send) = self.streams.send(key).filter(|s| !s.has_lost()) else {
            return;
        };
        let urgency = send.priority.urgency();
        let Some(target) = target else {
            return;
        };
        let (run, look) = self.run_to_leave(send, target);
        self.mp_mut().bindings_mut().due(look);
        let Some((start, end)) = run else {
            return;
        };
        let m = self.streams.send_mut(key).expect("present").mp_mut();
        m.copy(start, end);
        m.leaving = Some(Leaving {
            target,
            urgency,
            start,
            end,
        });
        let bindings = self.mp_mut().bindings_mut();
        bindings.leaving.insert((target, urgency, key));
    }

    /// The first contiguous run of bytes that pipe `to` would deliver so much
    /// before the slow pipes they were sent on once that the copies pay, and
    /// when the silence of a pipe may show that of others.
    fn run_to_leave(&self, send: &SendPart, to: u64) -> (Option<(u64, u64)>, Option<Instant>) {
        let Some(q) = self.out_ref(to) else {
            return (None, None);
        };
        // A copy risks no data, and its acknowledgement renews the reading.
        let fast = q.est().proven_low(self.now);
        if fast <= 0.0 {
            return (None, None);
        }
        let views = self.views();
        let first = copy_arrival(q, views.owd(q, self.now), fast);
        let m = send.mp();
        // The pipe of the frame before.
        let mut slow: Option<Source> = None;
        let mut look: Option<Instant> = None;
        let mut run: Option<(u64, u64)> = None;
        for c in &m.carried {
            if slow.is_none_or(|s| s.id != c.pipe) {
                look = look.into_iter().chain(self.source_due(slow, fast)).min();
                let o = self
                    .out_ref(c.pipe)
                    .filter(|o| c.pipe != to && holds_data(o));
                slow = Some(Source::new(c.pipe, o, |o| {
                    // The acknowledgement of what it holds takes the way back.
                    let back = o.path_base().unwrap_or_default();
                    let back = back.saturating_sub(views.owd(o, self.now)).as_secs_f64();
                    let high = self.route_service(o).high;
                    (
                        first + back,
                        if fast > 2.0 * high {
                            high
                        } else {
                            f64::INFINITY
                        },
                    )
                }));
            }
            let source = slow.as_mut().expect("just read");
            if !source.leaves(c.pos) {
                if run.is_some() {
                    break;
                }
                continue;
            }
            let (from, to) = (c.off.max(send.held_from()), c.end.min(send.owed_end()));
            for (a, b) in m.acked.gaps(from, to) {
                for (a, b) in m.repeated.gaps(a, b) {
                    for (a, b) in m.copied.gaps(a, b) {
                        match &mut run {
                            None => run = Some((a, b)),
                            Some((_, end)) if *end == a => *end = b,
                            Some(_) => return (run, look),
                        }
                    }
                }
            }
        }
        look = look.into_iter().chain(self.source_due(slow, fast)).min();
        (run, look)
    }

    /// When the silence of `source` shows that what it holds is better sent
    /// again at `fast`.
    fn source_due(&self, source: Option<Source>, fast: f64) -> Option<Instant> {
        let source = source.filter(|s| s.ahead > 0)?;
        let o = self.out_ref(source.id)?;
        let rate = (fast / 2.0).min(f64_of(source.ahead) / source.first);
        self.overdue_at(o, rate).filter(|&at| at > self.now)
    }

    /// Drops the copies queued for `key`: they count no longer.
    pub(in crate::proto::session) fn cancel_leaving(&mut self, key: StreamKey) {
        if let Some(run) = self.take_leaving(key)
            && let Some(send) = self.streams.send_mut(key)
        {
            send.mp_mut().uncopy(run.start, run.end);
        }
    }

    fn take_leaving(&mut self, key: StreamKey) -> Option<Leaving> {
        self.streams.send(key)?.mp.as_deref()?.leaving?;
        let run = self.streams.send_mut(key)?.mp_mut().leaving.take()?;
        self.mp_mut()
            .bindings_mut()
            .leaving
            .remove(&(run.target, run.urgency, key));
        Some(run)
    }

    /// The most urgent direction with copies queued for pipe `id`, while that
    /// takes data.
    pub(in crate::proto::session) fn next_leaving(
        &self,
        id: u64,
        lane: u64,
    ) -> Option<(u8, StreamKey)> {
        let least = StreamKey {
            slot: 0,
            generation: 0,
        };
        let leaving = &self.mp.as_deref()?.bindings().leaving;
        let o = self.out_ref(id).filter(|o| o.takes_new_data())?;
        leaving
            .range((id, 0, least)..)
            .take_while(|&&(target, _, _)| target == id)
            .find_map(|&(_, urgency, key)| {
                (self.lane_for(o, key) == lane && self.carrier_ready(o, key))
                    .then_some((urgency, key))
            })
    }

    /// Writes the next copy queued for pipe `id`, of `key`. `false` when the
    /// batch filled up.
    pub(in crate::proto::session) fn write_leaving(
        &mut self,
        id: u64,
        key: StreamKey,
        w: &mut Records<'_>,
    ) -> bool {
        let Some(send) = self.streams.send(key) else {
            return true;
        };
        let Some(run) = send.mp().leaving else {
            return true;
        };
        // What was acknowledged meanwhile is not sent, and the frame at
        // offset 0 carries the whole preamble.
        let start = match send.first_unacked(run.start) {
            s if s < send.base => 0,
            s => s,
        };
        let end = run.end.min(send.owed_end());
        let mut copied = 0;
        if start < end {
            let Ok((n, _)) = self.write_copy(key, start, end, false, w, Copied::Extra) else {
                return false;
            };
            copied = n;
            if n > 0 {
                self.note_lane_frame(key);
            }
            self.batch_stream_bytes += n;
            self.repair_sent(id, key, start, n);
        }
        if copied > 0 && start + copied < end {
            let m = self.streams.send_mut(key).expect("present").mp_mut();
            m.leaving.as_mut().expect("queued").start = start + copied;
            return true;
        }
        // Sent, or nothing of it is held any more: on with the rest.
        self.take_leaving(key);
        self.leave_slow(key);
        true
    }
}

/// A pipe that carries data of a direction, as leaving it is weighed.
#[derive(Debug, Clone, Copy)]
struct Source {
    id: u64,
    acked: u64,
    /// The time a copy takes, less that of the way back.
    first: f64,
    /// Up to which position the pipe is as good as the copies.
    near: u64,
    /// The most bytes ahead of a frame that is not worth a copy yet.
    ahead: u64,
}

impl Source {
    fn new(id: u64, o: Option<&OutPipe>, weigh: impl Fn(&OutPipe) -> (f64, f64)) -> Self {
        let Some(o) = o else {
            return Self {
                id,
                acked: u64::MAX,
                first: 0.0,
                near: u64::MAX,
                ahead: 0,
            };
        };
        let (first, high) = weigh(o);
        let acked = o.acked();
        Self {
            id,
            acked,
            first,
            near: acked.saturating_add(u64_sat(first * high)),
            ahead: 0,
        }
    }

    /// Whether the frame whose record ends at `pos` is worth a copy.
    fn leaves(&mut self, pos: u64) -> bool {
        if pos <= self.near {
            self.ahead = self.ahead.max(pos.saturating_sub(self.acked));
            return false;
        }
        true
    }
}

/// When the first byte of a copy handed to `o` arrives, in seconds, if the
/// pipe serves `rate`.
pub(super) fn copy_arrival(o: &OutPipe, owd: Duration, rate: f64) -> f64 {
    let base = o.path_base().unwrap_or_default().as_secs_f64();
    let flying = f64_of(o.placement_flight()) / rate - base;
    (f64_of(SessionCore::placement_queue(o)) / rate).max(flying) + owd.as_secs_f64()
}

/// The bytes of a direction that were never sent.
fn unsent(send: &SendPart) -> u64 {
    send.preamble_left as u64 + send.buf.len()
}

/// The pipe holds data that may still arrive, if late.
fn holds_data(o: &OutPipe) -> bool {
    matches!(o.state(), OutState::Active | OutState::Draining) && o.placement_flight() > 0
}

#[cfg(test)]
mod tests;
