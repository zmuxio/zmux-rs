//! `affinity` bindings, and how a direction leaves a slow pipe.
//!
//! A direction is bound to the pipe that delivers what it has to send first.
//! Every binding is judged again at a fixed interval, and a move takes effect
//! at once. What a much slower pipe still holds of a direction then goes out
//! once more on the faster one, ahead of the direction's new data. Under the
//! policies that spread, a direction that can send nothing new leaves slow
//! pipes in the same way.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use crate::proto::session::mpath::Mp;
use crate::proto::session::opp::Late;
use crate::proto::session::output::Records;
use crate::proto::session::pipes::{OutPipe, OutState};
use crate::proto::session::policy::Scheduler;
use crate::proto::session::stream::SendPart;
use crate::proto::session::streams::Streams;
use crate::proto::session::{SessionCore, StreamKey};
use crate::util::f64_of;

/// Bindings are judged at most once in this time.
pub(super) const JUDGE_EVERY: Duration = Duration::from_millis(20);
/// While another rate is known, a pipe whose rate is not counts as this many
/// times as fast as the fastest known one: without a load it would never show
/// its rate.
const UNTRIED_GAIN: f64 = 4.0;
/// Trying a pipe costs a few round trips if it is slow, so only a direction
/// that needs this many does.
const TRY_ROUNDS: f64 = 10.0;
/// A pipe this many times as fast as another is much faster.
const MUCH_FASTER: f64 = 2.0;

/// What choosing between the usable pipes reads of one.
#[derive(Debug, Clone, Copy)]
struct Pace {
    id: u64,
    tier: u64,
    /// In seconds.
    owd: f64,
    srtt: f64,
    /// The binding rate, in bytes per second.
    rate: f64,
    /// What lies ahead of a byte handed to the pipe now.
    backlog: f64,
    /// The rate is a multiple of another pipe's: choosing this one is a try.
    guess: bool,
}

impl Pace {
    fn show(&mut self, o: &OutPipe, rate: f64) {
        self.rate = rate;
        self.backlog = backlog(o, rate);
    }

    /// When the pipe has delivered `load` bytes after its backlog.
    fn cost(&self, load: f64) -> f64 {
        self.owd + (self.backlog + load) / self.rate
    }
}

/// Half the round trip of `o` without a queue, in seconds.
fn half_trip(o: &OutPipe) -> f64 {
    (o.est().min_rtt.get().unwrap_or_default() / 2).as_secs_f64()
}

/// `B_p`: what `o` was not given yet, or the bytes in flight beyond those that
/// fill a round trip at `rate`.
fn backlog(o: &OutPipe, rate: f64) -> f64 {
    let filled = rate * o.est().min_rtt.get().unwrap_or_default().as_secs_f64();
    f64_of(SessionCore::placement_queue(o)).max(f64_of(o.in_flight()) - filled)
}

/// Copies of a direction that leaves slow pipes, still to be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Leaving {
    /// The pipe they were queued for.
    target: u64,
    urgency: u8,
    start: u64,
    end: u64,
}

/// A direction with first transmissions in flight.
#[derive(Debug)]
pub(super) struct Flying {
    pub(super) key: StreamKey,
    /// When its lowest unacknowledged data is late.
    pub(super) late: Cell<Option<Late>>,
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
    flying: Vec<Flying>,
    /// The directions with copies queued, by target and urgency.
    leaving: BTreeSet<(u64, u8, StreamKey)>,
    /// Scratch of the choices.
    paces: RefCell<Vec<Pace>>,
}

impl Bindings {
    pub(super) fn heap_bytes(&self) -> usize {
        self.flying.capacity() * size_of::<Flying>()
            + self.paces.borrow().capacity() * size_of::<Pace>()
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
            self.flying.retain(|f| flies(streams, f.key));
        }
        self.flying.push(Flying {
            key,
            late: Cell::new(None),
        });
    }

    /// The directions with first transmissions in flight, and some that have
    /// none any more or are gone.
    pub(super) fn flying(&self) -> &[Flying] {
        &self.flying
    }

    /// Data in flight is due at `at`.
    pub(in crate::proto::session) fn due(&mut self, at: Option<Instant>) {
        self.look_at = self.look_at.into_iter().chain(at).min();
    }
}

impl SessionCore {
    /// `rate`, assumed for `o`, limited to what the pipe has shown.
    fn shown_rate(&self, o: &OutPipe, rate: f64) -> f64 {
        let mp = self.mp();
        o.shown_rate(rate, mp.peer_mad(), mp.detect_from(), self.now)
    }

    /// Fills `out` with the usable pipes, the most-preferred tier first. With
    /// `guess`, those whose rate is unknown count as worth a try.
    fn read_paces(&self, guess: bool, out: &mut Vec<Pace>) {
        out.clear();
        let now = self.now;
        let views = self.views();
        let pipes = || {
            let of = |&i: &usize| (self.atts.at(i), self.atts.at(i).out().expect("usable"));
            views.usable().iter().map(of)
        };
        out.extend(pipes().map(|(a, o)| {
            let mut pace = Pace {
                id: a.id(),
                tier: a.send_tier(),
                owd: views.owd(o).as_secs_f64(),
                srtt: o.est().srtt.as_secs_f64(),
                rate: 0.0,
                backlog: 0.0,
                guess: false,
            };
            pace.show(o, self.shown_rate(o, f64_of(o.est().rate)));
            pace
        }));
        if !guess {
            return;
        }
        let known = pipes()
            .zip(out.iter())
            .filter(|((_, o), _)| o.est().rate_known(now))
            .map(|(_, pace)| pace.rate)
            .fold(0.0, f64::max);
        for ((_, o), pace) in pipes().zip(out) {
            if f64_of(o.est().rate) < UNTRIED_GAIN * known && !o.est().rate_known(now) {
                pace.guess = true;
                pace.show(o, self.shown_rate(o, UNTRIED_GAIN * known));
            }
        }
    }

    /// Runs `f` with the usable pipes as they are now.
    fn with_paces<T>(&self, f: impl FnOnce(&[Pace]) -> T) -> T {
        let mut paces = self.mp().bindings().paces.borrow_mut();
        self.read_paces(false, &mut paces);
        f(&paces)
    }

    /// The pipe a direction binds to: of the first tier that would send all
    /// it has, the direction included, within the overflow delay, or of all
    /// when none would, the one that delivers what the direction has to send
    /// first.
    fn choose<'a>(&self, key: StreamKey, send: &SendPart, paces: &'a [Pace]) -> Option<&'a Pace> {
        let ledger = self.ledger()?;
        let expected = f64_of(send.demand());
        let others = |p: &Pace| f64_of(ledger.load(p.id, key));
        let delay = self.overflow_delay().as_secs_f64();
        paces
            .chunk_by(|a, b| a.tier == b.tier)
            .find(|tier| {
                let load: f64 = tier.iter().map(|p| p.backlog + others(p)).sum();
                let rate: f64 = tier.iter().map(|p| p.rate).sum();
                expected + load <= delay * rate
            })
            .unwrap_or(paces)
            .iter()
            .map(|p| (p.cost(others(p) + expected), p))
            .min_by(|(a, p), (b, q)| a.total_cmp(b).then(p.id.cmp(&q.id)))
            .map(|(_, p)| p)
    }

    /// The pipe the next chunk of an unbound `affinity` direction goes on.
    pub(in crate::proto::session) fn binding_choice(&self, key: StreamKey) -> Option<u64> {
        let send = self.streams.send(key)?;
        self.with_paces(|paces| self.choose(key, send, paces).map(|p| p.id))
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

    /// The pipe `key` should move to from the one it is bound to. The
    /// receiver holds what arrives on the new pipe until the old one has
    /// delivered the rest, so the gain must exceed a round trip of that,
    /// unless it is not usable or in a less-preferred tier.
    fn better_pipe(&self, key: StreamKey, paces: &[Pace]) -> Option<u64> {
        let send = self.streams.send(key)?;
        let bound = send.mp().bound?;
        if !matches!(self.policy_for(key), Scheduler::Affinity) {
            return None;
        }
        let q = self.choose(key, send, paces)?;
        if let Some(p) = paces.iter().find(|p| p.id == bound)
            && q.tier >= p.tier
        {
            let ledger = self.ledger()?;
            let expected = f64_of(send.demand());
            let cost = |p: &Pace| p.cost(f64_of(ledger.load(p.id, key)) + expected);
            let stay = cost(p);
            if q.id == bound
                || cost(q) + p.srtt >= stay
                || q.guess && stay < TRY_ROUNDS * (p.srtt + q.srtt)
            {
                return None;
            }
        }
        Some(q.id)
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
        bindings.judge_at = now.checked_add(JUDGE_EVERY);
        let mut paces = bindings.paces.take();
        self.read_paces(true, &mut paces);
        for u in 0..self.streams.queue().levels().len() {
            for i in 0..self.streams.queue().level(u).len() {
                let key = self.streams.queue().level(u)[i].key;
                if let Some(to) = self.better_pipe(key, &paces) {
                    self.bind(key, to);
                }
            }
        }
        // Those that wait for acknowledgements alone.
        for i in 0..self.mp().bindings().flying.len() {
            let key = self.mp().bindings().flying[i].key;
            if self.streams.send(key).is_some_and(|s| s.queued.is_none())
                && let Some(to) = self.better_pipe(key, &paces)
            {
                self.bind(key, to);
            }
        }
        self.mp_mut().bindings_mut().paces.replace(paces);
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
        if bindings.judge_at.is_some_and(|at| now < at) {
            self.leave_slow_pipes();
        } else {
            self.judge_bindings();
        }
        // The first transmission that holds up each direction. Once it is
        // late, only acknowledgements and pipe changes are reason to look.
        let flying = self.mp().bindings().flying.iter();
        let next = flying
            .filter_map(|f| self.first_due(f.key))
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
        flying.retain(|&Flying { key, .. }| {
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
            for &Flying { key, .. } in &flying {
                self.leave_slow(key);
            }
        }
        self.mp_mut().bindings_mut().flying = flying;
    }

    /// Whether some pipe may be worth leaving, or copies are queued: else no
    /// direction needs a look.
    fn slow_pipe(&self) -> bool {
        if !self.mp().bindings().leaving.is_empty() {
            return true;
        }
        let fastest = self.with_paces(|p| p.iter().map(|p| p.rate).fold(0.0, f64::max));
        self.atts
            .outs()
            .filter(|o| holds_data(o))
            .any(|o| fastest > MUCH_FASTER * self.shown_rate(o, f64_of(o.est().rate)))
    }

    /// Whether credit keeps a direction from sending its new data. A few
    /// bytes of credit are none: only a chunk, or all there is, lets it go on.
    fn held_back(&self, send: &SendPart) -> bool {
        let flow = self.streams.send_flow();
        let credit = send.max_data.saturating_sub(send.offset);
        let credit = credit.min(flow.max.saturating_sub(flow.used));
        credit < unsent(send).min(self.config.scheduling.spread_chunk as u64)
    }

    /// Where the copies of a direction that leaves slow pipes go: to the
    /// pipe it is bound to, and under a policy that spreads to the fastest,
    /// once the direction has no new data that its credit lets go.
    fn leave_target<'a>(
        &self,
        key: StreamKey,
        send: &SendPart,
        paces: &'a [Pace],
    ) -> Option<&'a Pace> {
        if matches!(self.policy_for(key), Scheduler::Affinity) {
            return paces.iter().find(|p| Some(p.id) == send.mp().bound);
        }
        if unsent(send) > 0 && !self.held_back(send) {
            return None;
        }
        let last = self.gate()?.last();
        paces
            .iter()
            .filter(|p| p.tier <= last)
            .max_by(|p, q| p.rate.total_cmp(&q.rate).then(q.id.cmp(&p.id)))
    }

    /// Lets a direction leave the pipes that its target is much faster than:
    /// what they still hold of it and the target would deliver earlier is
    /// queued for that, one run at a time of what was not sent again yet.
    fn leave_slow(&mut self, key: StreamKey) {
        let Some(send) = self.streams.send(key) else {
            return;
        };
        let pending = send.mp().leaving;
        let target = self.with_paces(|paces| self.leave_target(key, send, paces).copied());
        if let Some(run) = pending {
            if target.is_some_and(|q| q.id == run.target)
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
        let Some((q, run)) = target.and_then(|q| Some((q, self.run_to_leave(send, &q)?))) else {
            return;
        };
        let urgency = send.priority.urgency();
        let (start, end) = run;
        let m = self.streams.send_mut(key).expect("present").mp_mut();
        m.copy(start, end);
        m.leaving = Some(Leaving {
            target: q.id,
            urgency,
            start,
            end,
        });
        let bindings = self.mp_mut().bindings_mut();
        bindings.leaving.insert((q.id, urgency, key));
    }

    /// The first contiguous run of bytes that `q` would deliver before the
    /// slow pipes they were sent on once.
    fn run_to_leave(&self, send: &SendPart, q: &Pace) -> Option<(u64, u64)> {
        let first = q.backlog / q.rate + half_trip(self.out_ref(q.id)?);
        let m = send.mp();
        // The pipe of the frame before: its rate, and up to which position
        // it is as good as `q`.
        let mut slow: Option<(u64, u64)> = None;
        let mut run: Option<(u64, u64)> = None;
        for c in &m.carried {
            let near = match slow {
                Some((id, near)) if id == c.pipe => near,
                _ => {
                    let near =
                        self.out_ref(c.pipe)
                            .filter(|o| holds_data(o))
                            .map_or(u64::MAX, |x| {
                                let rate = self.shown_rate(x, f64_of(x.est().rate));
                                if q.rate <= MUCH_FASTER * rate {
                                    return u64::MAX;
                                }
                                let ahead = (first + half_trip(x)) * rate;
                                x.acked().saturating_add(crate::util::u64_sat(ahead))
                            });
                    slow = Some((c.pipe, near));
                    near
                }
            };
            if c.pos <= near {
                continue;
            }
            let (from, to) = (c.off.max(send.held_from()), c.end.min(send.owed_end()));
            for (a, b) in m.acked.gaps(from, to) {
                for (a, b) in m.repeated.gaps(a, b) {
                    for (a, b) in m.copied.gaps(a, b) {
                        match &mut run {
                            None => run = Some((a, b)),
                            Some((_, end)) if *end == a => *end = b,
                            Some(_) => return run,
                        }
                    }
                }
            }
        }
        run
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
    pub(in crate::proto::session) fn next_leaving(&self, id: u64) -> Option<(u8, StreamKey)> {
        let least = StreamKey {
            slot: 0,
            generation: 0,
        };
        let leaving = &self.mp.as_deref()?.bindings().leaving;
        let &(target, urgency, key) = leaving.range((id, 0, least)..).next()?;
        (target == id && self.out_ref(id)?.takes_new_data()).then_some((urgency, key))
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
            let Ok((n, _)) = self.write_copy(key, start, end, false, w, true) else {
                return false;
            };
            copied = n;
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

/// The bytes of a direction that were never sent.
fn unsent(send: &SendPart) -> u64 {
    send.preamble_left as u64 + send.buf.len()
}

/// The pipe holds data that may still arrive, if late.
fn holds_data(o: &OutPipe) -> bool {
    matches!(o.state(), OutState::Active | OutState::Draining) && o.in_flight() > 0
}

#[cfg(test)]
mod tests;
