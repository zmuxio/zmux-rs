//! Measuring a pipe whose service is unknown with copies of data that is
//! under way anyway.
//!
//! A direction moves only to a pipe that proved that it is faster. One that
//! carries nothing proves nothing, so a direction whose pipe keeps it
//! waiting lends it copies of its latest data, in trains that grow until they
//! show the service or the allowance for copies is used up. Nothing relies on
//! them: the pipe of the original answers for the data.

use std::cmp::Ordering;
use std::time::{Duration, Instant};

use crate::proto::session::binding::Judged;
use crate::proto::session::output::{Copied, Records};
use crate::proto::session::pipes::{Attachment, OutPipe};
use crate::proto::session::policy::Scheduler;
use crate::proto::session::rate::{FULL_GROWTH, time_at};
use crate::proto::session::route::{Evidence, INITIAL_FLIGHT, PACKET, Sharing};
use crate::proto::session::stream::SendPart;
use crate::proto::session::tier::Gate;
use crate::proto::session::{SessionCore, StreamKey};
use crate::util::{f64_of, u64_sat};

/// How long the allowance remembers what was sent: the longest wait for that of
/// a train, and for an answer of a better tier.
const SPAN: Duration = Duration::from_secs(10);

/// Copies of outstanding data that measure pipe `to`.
#[derive(Debug, Clone, Copy)]
struct Trial {
    from: u64,
    to: u64,
    key: StreamKey,
    /// Where the next copy starts, 0 before the first.
    cursor: u64,
    used: u64,
    /// The bytes the decision is worth.
    limit: u64,
    /// The size of the first train, and how many were written.
    unit: f64,
    trains: i32,
    /// What is left of the present one.
    left: u64,
    began: Instant,
    /// When the first copy was written.
    first: Option<Instant>,
    /// When the allowance must cover the next train.
    fund: Option<Instant>,
}

/// The pipes of the last trial, and the bounds of its source before it.
#[derive(Debug, Clone, Copy)]
struct Pair {
    from: u64,
    to: u64,
    began: Instant,
    low: f64,
    high: f64,
}

#[derive(Debug, Default)]
pub(in crate::proto::session) struct Trials {
    now: Option<Trial>,
    last: Option<Pair>,
}

/// The direction whose copies measure pipe `to` for `from`.
#[derive(Debug, Clone, Copy)]
pub(in crate::proto::session) struct Offer {
    from: u64,
    to: u64,
    key: StreamKey,
    pending: f64,
}

impl Trial {
    /// Spread out, copies show only how fast the allowance grows. To prove
    /// twice the service of the source, a train has to last longer there
    /// than the error of its timing hides. One that proved nothing leaves
    /// half the gain in doubt.
    fn train(&self) -> u64 {
        let left = self.limit.saturating_sub(self.used);
        u64_sat(self.unit * 2.0_f64.powi(self.trains)).min(left)
    }

    /// The allowance it waits for: a whole train to start one.
    fn need(&self) -> u64 {
        if self.left == 0 { self.train() } else { 1 }
    }
}

/// The measurement copies under way on `o`.
fn trial_flight(o: &OutPipe) -> u64 {
    o.evidence().map_or(0, |e| e.trial_flight)
}

fn find(paces: &[Judged], id: u64) -> Option<&Judged> {
    paces.iter().find(|p| p.id == id)
}

/// Whether `p` serves less than the last trial of a pipe compared that with, by
/// more than tells two services apart. That the pipe had no gain to offer then
/// says nothing any more.
fn fell_behind(p: &Judged, tried: &Evidence) -> bool {
    p.service.high * FULL_GROWTH < tried.against
}

impl SessionCore {
    fn trial(&self) -> Option<Trial> {
        self.mp.as_deref()?.bindings().trials.as_deref()?.now
    }

    fn trial_mut(&mut self) -> Option<&mut Trial> {
        let trials = self.mp.as_deref_mut()?.bindings_mut().trials.as_deref_mut();
        trials?.now.as_mut()
    }

    fn cancel_trial(&mut self) {
        let now = self.now;
        let trials = self.mp_mut().bindings_mut().trials.as_deref_mut();
        let Some(t) = trials.and_then(|trials| trials.now.take()) else {
            return;
        };
        let tier = |id| self.att(id).map(Attachment::send_tier);
        let within = tier(t.from).is_some_and(|from| tier(t.to) >= Some(from));
        let first = t.first.filter(|_| within);
        if let Some(q) = self.out_mut(t.to) {
            let evidence = q.evidence_mut();
            evidence.tried = Some(now);
            evidence.occupied = first.map_or(Duration::ZERO, |at| now - at);
        }
    }

    /// Ends a trial that showed what it could. The longer trials keep
    /// finding no gain, the rarer they get.
    fn conclude_trial(&mut self, paces: &[Judged]) {
        let Some(t) = self.trial() else {
            return;
        };
        if let (Some(p), Some(q)) = (find(paces, t.from), find(paces, t.to))
            && let Some(o) = self.out_mut(t.to)
        {
            let evidence = o.evidence_mut();
            let fell = if q.tier < p.tier {
                p.service.lowered > evidence.unproven
            } else {
                fell_behind(p, evidence)
            };
            if fell || evidence.unproven.is_none() {
                evidence.unproven = Some(t.began);
            }
            evidence.against = p.service.low;
        }
        self.cancel_trial();
    }

    /// Pipe `id` stopped working, or runs on another path: what trials
    /// showed of it is void.
    pub(in crate::proto::session) fn reset_trials(&mut self, id: u64) {
        if self.trial().is_some_and(|t| t.from == id || t.to == id) {
            self.cancel_trial();
        }
        if let Some(o) = self.out_mut(id).filter(|o| o.evidence().is_some()) {
            o.evidence_mut().forget_trials();
        }
    }

    /// Whether the direction may still measure `t.to` for `t.from`.
    fn valid_trial(&self, gate: &Gate, t: &Trial) -> bool {
        if !gate.class().regular() || !self.replicas_enabled() {
            return false;
        }
        let (Some(p), Some(q)) = (self.att(t.from), self.att(t.to)) else {
            return false;
        };
        // A better tier without a known service can withdraw the one of its
        // source, which then goes on with the directions bound to it.
        let source = match q.send_tier().cmp(&p.send_tier()) {
            Ordering::Less => gate.usable(p),
            Ordering::Equal => gate.admits(p),
            Ordering::Greater => false,
        };
        if !source || !gate.admits(q) {
            return false;
        }
        let Some(send) = self.streams.send(t.key) else {
            return false;
        };
        if send.cold().reset.is_some() || self.redundant(send) {
            return false;
        }
        match self.policy_for(t.key) {
            Scheduler::Affinity => {
                let bound = send.mp().bound;
                let behind = || {
                    let known = q.out().is_some_and(|o| self.route_service(o).known);
                    !known && self.left_behind(send, t.to) == Some(t.from)
                };
                (bound == Some(t.from) || bound == Some(t.to) && behind())
                    && !self.lane_blocked_for(t.from, t.key)
            }
            Scheduler::SpreadEta | Scheduler::SpreadRateWeighted => true,
            _ => false,
        }
    }

    /// Whether the direction has data under way to copy.
    fn trial_data(&self, send: &SendPart) -> bool {
        send.cold().reset.is_none()
            && !send.state.is_terminal()
            && !self.redundant(send)
            && !send.has_lost()
            && send.unacked_payload() > 0
    }

    /// The pipe that still holds the first data of a direction bound to
    /// `to`, where that stops new data. Then nothing but copies can show the
    /// service of `to`, and without it the data would wait for the other
    /// pipe.
    fn left_behind(&self, send: &SendPart, to: u64) -> Option<u64> {
        if self.sends_new(send) {
            return None;
        }
        let first = send.mp().carriers(send.first_unacked(0)).next()?.pipe;
        (first != to).then_some(first)
    }

    /// Whether `p` and `q` were seen to share a bottleneck while `p` serves
    /// as it did before that. Neither can gain on the other. Service that
    /// does not return once the trial is over was not lost to it.
    fn share_link(&self, p: &Judged, q: &Judged) -> bool {
        let sharing = self
            .out_ref(q.id)
            .and_then(|o| o.evidence())
            .and_then(|e| e.sharing);
        sharing.is_some_and(|s| {
            s.pipe == p.id
                && (!p.service.known || p.service.low <= s.high && p.service.high >= s.low)
        })
    }

    /// Takes `key` for `best` if its copies measure a pipe worth it: the one
    /// tried the longest ago, by the direction with the most to send.
    pub(super) fn offer_trial(
        &self,
        key: StreamKey,
        gate: &Gate,
        paces: &[Judged],
        from: Option<u64>,
        best: &mut Option<Offer>,
    ) {
        if !self.replicas_enabled() || !gate.class().regular() {
            return;
        }
        let Some(send) = self.streams.send(key).filter(|send| self.trial_data(send)) else {
            return;
        };
        // The only target when it is not the source.
        let bound = from.filter(|&id| find(paces, id).is_some_and(|q| !q.service.known));
        let behind = bound.and_then(|id| self.left_behind(send, id));
        let (from, bound) = (behind.or(from), behind.and(bound));
        let free = |p: &&Judged| !self.lane_blocked_for(p.id, key);
        let p = match from {
            Some(id) => find(paces, id).filter(free),
            None => paces
                .iter()
                .take_while(|p| p.tier == paces[0].tier)
                .filter(free)
                .filter(|p| p.service.known)
                .max_by(|a, b| {
                    let order = a.service.rate.total_cmp(&b.service.rate);
                    order.then(b.id.cmp(&a.id))
                }),
        };
        let Some(p) = p else {
            return;
        };
        let pending = f64_of(send.demand());
        if let Some(t) = self.trial() {
            let other =
                best.is_some_and(|b| b.key == t.key || key != t.key && pending <= b.pending);
            if p.id == t.from && !other {
                *best = Some(Offer {
                    from: p.id,
                    to: t.to,
                    key,
                    pending,
                });
            }
            return;
        }
        let (high, own) = (p.service.high, f64_of(send.unacked()));
        let stay = p.cost(self.load_on(p, key, send), own, high);
        // A direction bound to a lower tier keeps the better ones idle, where
        // nothing else shows that they have room again.
        let last = p.tier.min(gate.last());
        for q in paces.iter().filter(|q| q.tier <= last && q.id != p.id) {
            if bound.is_some_and(|id| id != q.id) {
                continue;
            }
            let preferred = q.tier < p.tier;
            if self.share_link(p, q) {
                continue;
            }
            let Some(o) = self.out_ref(q.id) else {
                continue;
            };
            let retry = self.retry_at(o);
            let waits = retry.is_some_and(|at| self.now < at);
            // After a trial of a better tier the interval alone decides: what is
            // known of it may be no more than the limiter let out.
            let skip = if preferred {
                waits || q.service.known && retry.is_none()
            } else {
                q.service.known || waits && !o.evidence().is_some_and(|e| fell_behind(p, e))
            };
            if skip {
                continue;
            }
            let gain = p.delay_gain(q);
            let slow = preferred || gain > 0.0 || (own + pending) / high > q.trip;
            if self.trial_time(p, q, stay) <= q.hold || !slow {
                if !p.service.known
                    && q.trip > 0.0
                    && let Some(o) = self.out_ref(p.id)
                {
                    self.judge_expiry(self.overdue_at(o, (own + pending) / q.trip));
                }
                continue;
            }
            let better = match best {
                None => true,
                Some(b) if b.to == q.id => pending > b.pending,
                Some(b) => self.tried_before(q, b.to, paces),
            };
            if better {
                *best = Some(Offer {
                    from: p.id,
                    to: q.id,
                    key,
                    pending,
                });
            }
        }
    }

    /// The order of trial targets: the least recently tried, then the one
    /// that answers soonest.
    fn tried_before(&self, q: &Judged, other: u64, paces: &[Judged]) -> bool {
        let tried = |id| self.out_ref(id)?.evidence()?.tried;
        let trip = |id| find(paces, id).map_or(f64::INFINITY, |p| p.trip);
        let order = tried(q.id).cmp(&tried(other));
        let order = order.then(q.trip.total_cmp(&trip(other)));
        order.then(q.id.cmp(&other)).is_lt()
    }

    /// The time in which `q` has to serve a direction to take it from `p`, which
    /// needs `stay`. A better tier takes back what it can send within the
    /// overflow delay, whatever the delays of the two.
    fn trial_time(&self, p: &Judged, q: &Judged, stay: f64) -> f64 {
        if q.tier < p.tier {
            self.config.scheduling.overflow_delay.as_secs_f64()
        } else {
            stay + p.delay_gain(q)
        }
    }

    /// What finding out is worth: two chunks at the ends and the trains up to
    /// the first round big enough to prove the rate at which the direction
    /// gains.
    fn trial_budget(&self, offer: &Offer, paces: &[Judged]) -> u64 {
        let (Some(p), Some(q)) = (find(paces, offer.from), find(paces, offer.to)) else {
            return 0;
        };
        let Some(send) = self.streams.send(offer.key) else {
            return 0;
        };
        let load = self.load_on(p, offer.key, send);
        let stay = p.cost(load, f64_of(send.unacked()), p.service.high);
        let time = self.trial_time(p, q, stay);
        if time <= q.hold {
            return 0;
        }
        let rate = q.break_even(self.load_on(q, offer.key, send), 0.0, time);
        let chunk = self.config.scheduling.spread_chunk as u64;
        let trains = 4.0 * rate * (q.trip + q.error.unwrap_or_default());
        u64_sat((2.0 * f64_of(chunk) + trains).ceil())
    }

    /// Looks for service that the source lost since the last trial began: its
    /// reports come in after the copies.
    fn note_sharing(&mut self, paces: &[Judged]) {
        let Some(l) = self
            .mp()
            .bindings()
            .trials
            .as_deref()
            .and_then(|trials| trials.last)
        else {
            return;
        };
        let Some(p) = find(paces, l.from) else {
            return;
        };
        if !p.service.known
            || p.service.changed().is_none_or(|at| at <= l.began)
            || p.service.high >= l.low
        {
            return;
        }
        if let Some(q) = self.out_mut(l.to) {
            q.evidence_mut().sharing = Some(Sharing {
                pipe: l.from,
                low: l.low,
                high: l.high,
            });
        }
        if self.trial().is_some_and(|t| t.to == l.to) {
            self.conclude_trial(paces);
        }
        if let Some(trials) = self.mp_mut().bindings_mut().trials.as_deref_mut() {
            trials.last = None;
        }
    }

    /// Ends the trial under way if it may not go on, or has shown all.
    pub(super) fn review_trial(&mut self, gate: Option<&Gate>, paces: &[Judged]) {
        if let Some(t) = self.trial()
            && !gate.is_some_and(|gate| self.valid_trial(gate, &t))
        {
            self.cancel_trial();
        }
        self.note_sharing(paces);
        let Some(t) = self.trial() else {
            return;
        };
        let Some(q) = self.out_ref(t.to) else {
            return;
        };
        if self.progress_by(q).is_some_and(|at| at <= self.now) {
            self.cancel_trial();
            return;
        }
        let answer = t.began.max(q.arrived_at()) + SPAN;
        let (Some(p), Some(q)) = (find(paces, t.from), find(paces, t.to)) else {
            return;
        };
        if q.tier < p.tier {
            // A delivery that proves it fast enough moves the direction. What
            // the copies show in between is no more than the limiter let out.
            if self.now >= answer {
                self.cancel_trial();
                return;
            }
        } else if q.service.known {
            // Both bounds are proven: more bytes teach nothing.
            self.conclude_trial(paces);
            return;
        }
        if self.too_slow(&t, p, q) {
            self.conclude_trial(paces);
        }
    }

    /// Whether the copies alone prove that `q` serves less than it takes to
    /// get the direction from `p`.
    fn too_slow(&self, t: &Trial, p: &Judged, q: &Judged) -> bool {
        let (Some(o), Some(send)) = (self.out_ref(t.to), self.streams.send(t.key)) else {
            return false;
        };
        let Some(high) = Self::busy_since(o, t.began) else {
            return false;
        };
        let own = f64_of(send.unacked());
        let stay = p.cost(self.load_on(p, t.key, send), own, p.service.high);
        let time = self.trial_time(p, q, stay);
        let (load, copies) = (self.load_on(q, t.key, send), f64_of(trial_flight(o)));
        let need = q.break_even(load, copies, time);
        let need = if q.tier < p.tier {
            need
        } else {
            // What the move takes along, as in `Judged::move_cost`.
            (need + own / time).min(q.break_even(load, copies, time - q.base))
        };
        high < need
    }

    /// Starts the trial offered, or goes on with the one under way, until the
    /// next judgement.
    pub(super) fn apply_trial(&mut self, offer: Option<Offer>, paces: &[Judged]) {
        let Some(offer) = offer else {
            self.cancel_trial();
            return;
        };
        let (Some(p), Some(q)) = (find(paces, offer.from), find(paces, offer.to)) else {
            return;
        };
        if self.trial().is_none() {
            // The measurement itself cannot earn a larger one.
            let limit = self.trial_budget(&offer, paces);
            let began = self.now;
            let trials = &mut self.mp_mut().bindings_mut().trials;
            let trials = trials.get_or_insert_default();
            trials.now = Some(Trial {
                from: p.id,
                to: q.id,
                key: offer.key,
                cursor: 0,
                used: 0,
                limit,
                unit: 0.0,
                trains: 0,
                left: 0,
                began,
                first: None,
                fund: None,
            });
            trials.last = Some(Pair {
                from: p.id,
                to: q.id,
                began,
                low: p.service.low,
                high: p.service.high,
            });
        }
        let t = self.trial_mut().expect("present");
        if t.key != offer.key {
            (t.key, t.cursor) = (offer.key, 0);
        }
        t.unit = if p.service.high.is_finite() {
            let error = q.error.unwrap_or_default();
            (2.0 * p.service.high * error).max(f64_of(PACKET))
        } else {
            f64_of(INITIAL_FLIGHT)
        };
        let t = *t;
        let Some(o) = self.out_ref(t.to) else {
            return;
        };
        if t.used >= t.limit {
            if trial_flight(o) > 0 {
                return;
            }
            if q.tier < p.tier {
                // Nothing is decided.
                self.cancel_trial();
            } else {
                self.conclude_trial(paces);
            }
            return;
        }
        self.judge_expiry(self.progress_by(o));
        if q.tier < p.tier {
            self.judge_expiry(Some(t.began.max(o.arrived_at()) + SPAN));
        }
        // A direction that needs more than its pipe serves earns the train at
        // that pace, sending once per feedback. One that earns it at less
        // than half of that pace leaves the trial to others.
        let (need, room) = (t.need(), self.replica_room());
        if room >= need {
            return;
        }
        let fund = t.fund.unwrap_or_else(|| {
            let percent = f64::from(self.config.datagram.copy_budget_percent);
            let earn = time_at(2 * (need - room), p.service.high * percent / 100.0);
            let source = self.out_ref(t.from);
            let turn = source.map_or(Duration::ZERO, |o| {
                o.est().confirmation_at(0, 1.0, self.now)
            });
            self.now + SPAN.min(turn.saturating_mul(2).saturating_add(earn))
        });
        if fund <= self.now {
            self.conclude_trial(paces);
            return;
        }
        self.trial_mut().expect("present").fund = Some(fund);
        self.judge_expiry(Some(fund));
    }

    /// `key` is about to move to pipe `to`. If that was measured with its
    /// data, the last copy still under way spares one more.
    pub(super) fn trial_moved(&mut self, key: StreamKey, to: u64, offer: &mut Option<Offer>) {
        let Some(t) = self.trial().filter(|t| t.key == key) else {
            return;
        };
        if t.to == to && t.used > 0 && t.cursor > 0 {
            self.accept_trial(&t);
        }
        *offer = None;
        self.cancel_trial();
    }

    fn accept_trial(&mut self, t: &Trial) {
        use crate::proto::session::pipes::SentFrame;
        let last = self.out_ref(t.to).and_then(|o| {
            o.retained_frames()
                .filter_map(|(_, f)| match f {
                    SentFrame::Stream {
                        key,
                        off,
                        len,
                        trial: true,
                        ..
                    } if key == t.key && off + len == t.cursor => Some(off),
                    _ => None,
                })
                .last()
        });
        let Some(start) = last else {
            return;
        };
        let Some(send) = self.streams.send(t.key) else {
            return;
        };
        let gaps: Vec<_> = send.mp().acked.gaps(start, t.cursor).collect();
        for (start, end) in gaps {
            let send = self.streams.send_mut(t.key).expect("present");
            send.mp_mut().repeated.insert(start, end);
        }
        self.mp_mut().repairs_mut().note_copy(t.to, t.key);
    }

    /// The trial while it has data for pipe `id`, whether or not its carrier
    /// takes them now, and the allowance left.
    fn open_trial(&self, id: u64) -> Option<(Trial, u64)> {
        let t = self.trial().filter(|t| t.to == id && t.used < t.limit)?;
        self.out_ref(id).filter(|o| o.usable(false))?;
        let room = self.replica_room();
        let open = self.trial_data(self.streams.send(t.key)?) && room >= t.need().max(1);
        open.then_some((t, room))
    }

    pub(super) fn trial_waits(&self, id: u64) -> bool {
        self.open_trial(id).is_some()
    }

    /// The next copy of the trial that `lane` of pipe `id` may write.
    fn next_trial(&self, id: u64, lane: u64) -> Option<(Trial, u64, u64)> {
        let (t, room) = self.open_trial(id)?;
        let o = self.out_ref(id)?;
        if self.lane_for(o, t.key) != lane || !self.carrier_ready(o, t.key) {
            return None;
        }
        let send = self.streams.send(t.key)?;
        let gate = self.gate()?;
        if !self.valid_trial(&gate, &t) {
            return None;
        }
        let base = send.base.max(send.mp().buf_floor);
        let start = if t.cursor > 0 {
            t.cursor
        } else {
            send.offset.saturating_sub(t.limit - t.used)
        };
        let start = start.max(base).min(send.offset);
        // At the end the train goes on with what is sent next.
        let (start, end) = send.mp().acked.gaps(start, send.offset).next()?;
        let left = if t.left == 0 { t.train() } else { t.left };
        let n = left.min(t.limit - t.used).min(room).min(end - start);
        (n > 0).then_some((t, start, start + n))
    }

    pub(in crate::proto::session) fn trial_ready(&self, id: u64, lane: u64) -> bool {
        self.trial().is_some() && self.next_trial(id, lane).is_some()
    }

    /// Writes what is left of the present train on pipe `id`, after all its
    /// other data.
    pub(in crate::proto::session) fn write_trial(&mut self, id: u64, w: &mut Records<'_>) {
        while let Some((t, start, end)) = self.next_trial(id, self.tx_lane) {
            let Ok((n, _)) = self.write_copy(t.key, start, end, false, w, Copied::Trial) else {
                return;
            };
            if n == 0 {
                return;
            }
            self.batch_stream_bytes += n;
            self.replica_bytes(n, true);
            self.note_lane_frame(t.key);
            if let Some(o) = self.out_mut(id) {
                o.evidence_mut().trial_flight += n;
            }
            let now = self.now;
            let t = self.trial_mut().expect("present");
            t.first.get_or_insert(now);
            if t.left == 0 {
                t.left = t.train();
                t.trains += 1;
            }
            t.fund = None;
            t.cursor = start + n;
            t.used += n;
            t.left = t.left.saturating_sub(n);
            if t.left == 0 {
                // The next train waits for what this one shows.
                return;
            }
        }
    }
}
