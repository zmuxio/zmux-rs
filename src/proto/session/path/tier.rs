//! Tiers: the priority, standby flag and weight of each outbound direction,
//! `PIPE_STATUS` requests for the peer's directions, standby takeover,
//! probation, tier saturation, and the tier gate that every scheduling
//! policy runs behind.
//!
//! Tier saturation is a property of a tier, not of a pipe: the data offered
//! to a tier (what is ready and what the more-preferred tiers cannot absorb
//! within the overflow delay D), plus what its pipes already queue, takes
//! longer than D to drain at the tier's aggregate rate, or data has waited
//! for the tier longer than D. Only that excess flows on to the next tier;
//! a pipe that merely refuses bytes for a moment saturates nothing.

use std::time::{Duration, Instant};

use crate::proto::Error;
use crate::proto::frame::{Frame, PipeHold, PipeStatus, PipeStatusValue};
use crate::proto::session::hold;
use crate::proto::session::output::Records;
use crate::proto::session::path_state::Propagation;
use crate::proto::session::pipes::RequestStatus;
use crate::proto::session::pipes::{Attachment, History, OutPipe, OutState, SentFrame, TierState};
use crate::proto::session::{
    Cap, Change, CoreEvent, Inherit, PipeError, PipeId, PipeLiveness, Scheduler, SessionCore,
};
use crate::util::u64_sat;

/// The floor of the probation base for a path with history.
const PROBATION_FLOOR: Duration = Duration::from_secs(1);
/// Probation probes go out at least every max(srtt, this).
const PROBATION_PROBE: Duration = Duration::from_millis(200);
/// At most one saturation event per tier in this interval.
const SATURATION_EVENTS: Duration = Duration::from_secs(1);

/// Which outbound pipes are usable for new stream data at one moment
/// (11 and 11.1): ACTIVE, not penalized, out of
/// probation and awaiting neither revalidation nor proof of a delivery
/// unless no pipe in none of these states is usable, and standby pipes only
/// on failover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::proto::session) struct Class {
    /// Failover: only standby pipes are usable.
    standby: bool,
    /// Pipes in probation or awaiting revalidation count as usable: no
    /// pipe in neither state, standby pipes included, is usable.
    probation_ok: bool,
    /// Pipes that still have to show that they deliver count as usable: no
    /// other pipe is.
    unproven_ok: bool,
}

impl Class {
    /// Pipes of an ordinary session: no failover, no pipe in probation.
    pub(super) fn regular(self) -> bool {
        !self.standby && !self.probation_ok
    }

    /// Whether the attachment's outbound pipe is usable in this class.
    pub(in crate::proto::session) fn usable(self, a: &Attachment) -> bool {
        hold::may_send(a.held(), hold::SendClass::Data)
            && a.standby() == self.standby
            && a.health().is_none_or(|health| {
                !health.exclusion.send && (self.probation_ok || !health.outbound_held())
            })
            && a.out().is_some_and(|o| {
                o.usable(self.probation_ok) && (self.unproven_ok || !o.awaiting_proof())
            })
    }

    /// Failover: the usable pipes are standby ones.
    pub(in crate::proto::session) fn standby(self) -> bool {
        self.standby
    }
}

/// The tier gate at one scheduling decision.
/// The usable tiers in order of preference: the first is eligible, and
/// each further one while every tier before it is saturated. A policy runs
/// within the tier of the pipe that has a write opportunity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::proto::session) struct Gate {
    class: Class,
    /// The most-preferred usable tier.
    top: u64,
    /// The least-preferred eligible tier.
    last: u64,
    /// The least-preferred eligible tier that is offered data the tiers
    /// before it cannot drain within D (their excess). A tier after it is
    /// eligible because data has waited longer than D, and takes data only
    /// while no pipe of a more-preferred tier can take it.
    fed: u64,
    active_fed: u64,
    /// `last` is saturated too (every usable tier is).
    all_saturated: bool,
}

impl Gate {
    /// The usable class.
    pub(in crate::proto::session) fn class(&self) -> Class {
        self.class
    }

    /// Whether the attachment's outbound pipe is usable.
    pub(in crate::proto::session) fn usable(&self, a: &Attachment) -> bool {
        self.class.usable(a)
    }

    /// Whether the attachment's outbound pipe is eligible: usable, in an
    /// eligible tier.
    pub(in crate::proto::session) fn admits(&self, a: &Attachment) -> bool {
        self.usable(a) && a.send_tier() <= self.last
    }

    /// The most-preferred usable tier.
    pub(in crate::proto::session) fn top(&self) -> u64 {
        self.top
    }

    /// The least-preferred eligible tier.
    pub(in crate::proto::session) fn last(&self) -> u64 {
        self.last
    }

    /// Whether an eligible tier is saturated (`None` beyond the eligible
    /// tiers, where the cascade did not look).
    pub(in crate::proto::session) fn saturated(&self, tier: u64) -> Option<bool> {
        (tier <= self.last).then_some(tier < self.last || self.all_saturated)
    }
}

impl Gate {
    /// The gate over the usable tiers of `class`, most preferred first:
    /// the first is eligible, and each further one while every tier before
    /// it is saturated.
    fn of(class: Class, tiers: impl Iterator<Item = Tier>) -> Option<Self> {
        let mut gate: Option<Self> = None;
        for t in tiers {
            let g = gate.get_or_insert(Self {
                class,
                top: t.priority,
                last: t.priority,
                fed: t.priority,
                active_fed: t.priority,
                all_saturated: false,
            });
            g.last = t.priority;
            if t.restricted > 0 {
                g.active_fed = t.priority;
            }
            if t.offered > t.restricted {
                g.fed = t.priority;
            }
            g.all_saturated = t.saturated;
            if !t.saturated {
                break;
            }
        }
        gate
    }
}

/// `Q_t` and `R_t` of one usable tier, and when it last became eligible (the
/// age test of the tiers after the most-preferred one).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(in crate::proto::session) struct TierLoad {
    priority: u64,
    queued: u64,
    rate: u64,
    /// The service of some pipe is not known: `rate` leaves it out.
    unknown: bool,
    active_rate: u64,
    active_unknown: bool,
    active_queue: u64,
    since: Option<Instant>,
}

/// The tier loads a batch's gates are worked out from (see
/// [`SessionCore::gate_from`]); kept by the session so that the batches reuse
/// one allocation.
#[derive(Debug, Default)]
pub(crate) struct GateInputs {
    generation: Option<u64>,
    class: Option<Class>,
    loads: Vec<TierLoad>,
}

impl GateInputs {
    /// Forgets the loads: they are taken again at the next gate.
    pub(in crate::proto::session) fn reset(&mut self) {
        self.generation = None;
    }
}

/// The cascade over the usable tiers, most
/// preferred first: each tier is offered the ready data (the most-preferred
/// one) or the excess of the tier before it, and is saturated when that and
/// its queue take longer than D to drain at its rate, or when the oldest
/// waiting data has waited D for it.
struct Cascade {
    offered: u64,
    restricted: u64,
    oldest: Option<Instant>,
    now: Instant,
    d: Duration,
    /// The next tier is the most-preferred one.
    first: bool,
}

impl Cascade {
    fn next(&mut self, t: &TierLoad) -> Tier {
        let capacity = |rate| u64_sat(crate::util::f64_of(rate) * self.d.as_secs_f64());
        let shared = self.offered - self.restricted;
        // Nothing tells when a pipe of unknown service is saturated but the
        // age of what waits for it: it passes no excess on.
        let restricted = if t.active_unknown { 0 } else { self.restricted };
        let (rate, queued, unknown) = if self.restricted > 0 && shared == 0 {
            (t.active_rate, t.active_queue, t.active_unknown)
        } else {
            (t.rate, t.queued, t.unknown)
        };
        let used = restricted.min(capacity(t.active_rate).saturating_sub(t.active_queue));
        let room = capacity(rate);
        let drained_late = restricted > used
            || !unknown && queued.saturating_add(shared).saturating_add(used) > room;
        // The age test: the oldest waiting data has waited D or longer,
        // counted for a tier other than the most-preferred one from when
        // it last became eligible.
        let aged = self.oldest.is_some_and(|w| {
            let since = if self.first {
                w
            } else {
                w.max(t.since.unwrap_or(self.now))
            };
            self.now.saturating_duration_since(since) >= self.d
        });
        let tier = Tier {
            priority: t.priority,
            queued,
            rate,
            restricted: self.restricted,
            offered: self.offered,
            saturated: drained_late || aged,
        };
        // Only what this tier cannot absorb within D moves on.
        let shared = if unknown { 0 } else { shared };
        self.restricted = restricted - used;
        self.offered = self.restricted
            + shared.saturating_sub(room.saturating_sub(queued).saturating_sub(used));
        self.first = false;
        tier
    }
}

/// One usable tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::proto::session) struct Tier {
    pub(in crate::proto::session) priority: u64,
    /// `Q_t`: bytes committed to the tier's pipes and not yet transmitted.
    pub(in crate::proto::session) queued: u64,
    /// `R_t`: the aggregate delivery rate.
    pub(in crate::proto::session) rate: u64,
    /// The data offered to the tier: ready data for the most-preferred
    /// tier, the excess of the tier before it otherwise.
    pub(in crate::proto::session) offered: u64,
    restricted: u64,
    pub(in crate::proto::session) saturated: bool,
}

/// Stream data waiting for the pipes (X of the most-preferred tier), and
/// since when the oldest of that data has waited (the age test).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::proto::session) struct Backlog {
    pub(in crate::proto::session) bytes: u64,
    restricted: u64,
    pub(in crate::proto::session) oldest: Option<Instant>,
}

/// The tier state of a multipath session: the pipe views and their
/// generation, since when data waits for each tier and the tiers last
/// seen, the saturation reports, and the probation history of each
/// non-zero fate group.
#[derive(Debug, Default)]
pub(crate) struct Tiers {
    /// The pipe views and the generation they stand for.
    view_generation: u64,
    views: std::cell::RefCell<Views>,
    /// Since when data waits for each tier (by priority), and the tiers
    /// with their last evaluation.
    wait: Vec<(u64, Instant)>,
    seen: Vec<(u64, bool)>,
    /// Tier saturation as last reported.
    reports: Vec<TierReport>,
    /// The probation history of each non-zero fate group, keyed by
    /// (joined locally, fate group).
    fate_history: Vec<((bool, u64), History)>,
}

impl Tiers {
    /// The generation of the pipe views: it advances whenever a view may
    /// change.
    #[inline]
    pub(in crate::proto::session) fn view_generation(&self) -> u64 {
        self.view_generation
    }
}

/// A tier's saturation as last reported (one event per second).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TierReport {
    pub(crate) priority: u64,
    pub(crate) saturated: bool,
    pub(crate) at: Instant,
}

/// The pipe views every scheduling decision reads, kept while the view
/// generation stands ([`SessionCore::views_changed`]): it advances whenever an
/// attachment comes or goes, or an outbound pipe changes state, usability, tier,
/// standby flag or minimum RTT. A decision reads them instead of passing over
/// every pipe, or every pair of pipes, again; debug builds check them against a
/// rebuild.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Views {
    generation: Option<u64>,
    /// The path of the live outbound pipes with the shortest round trip, for
    /// the one-way delays.
    nearest: Option<Propagation>,
    /// When the first path of a live pipe that they rest on lapses.
    until: Option<Instant>,
    /// The usable class, `None` when no pipe is usable.
    class: Option<Class>,
    /// The usable tiers, most preferred first.
    tiers: Vec<TierView>,
    /// The attachment indices of the usable pipes, tier by tier, in
    /// attachment order within a tier.
    usable: Vec<usize>,
    /// The attachment indices of the pipes that may carry control frames,
    /// in control order.
    control: Vec<usize>,
}

/// One usable tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::proto::session) struct TierView {
    pub(in crate::proto::session) priority: u64,
    /// Its pipes: `usable[start..end]`.
    start: usize,
    end: usize,
    /// The usable pipe with the smallest OWD (the active pipe of
    /// `session-affinity`), an attachment index.
    active: usize,
}

impl Views {
    /// The usable class, `None` when no pipe is usable.
    pub(in crate::proto::session) fn class(&self) -> Option<Class> {
        self.class
    }

    /// The usable tiers, most preferred first.
    pub(in crate::proto::session) fn tiers(&self) -> &[TierView] {
        &self.tiers
    }

    /// The attachment indices of a tier's usable pipes.
    pub(in crate::proto::session) fn pipes(&self, t: &TierView) -> &[usize] {
        &self.usable[t.start..t.end]
    }

    /// The usable tier of a priority.
    pub(in crate::proto::session) fn tier(&self, priority: u64) -> Option<&TierView> {
        let i = self
            .tiers
            .binary_search_by_key(&priority, |t| t.priority)
            .ok()?;
        Some(&self.tiers[i])
    }

    /// The attachment indices of every usable pipe.
    pub(in crate::proto::session) fn usable(&self) -> &[usize] {
        &self.usable
    }

    /// The candidates for control frames, in control order.
    pub(in crate::proto::session) fn control(&self) -> &[usize] {
        &self.control
    }

    /// The estimated one-way delay of an outbound pipe.
    pub(in crate::proto::session) fn owd(&self, o: &OutPipe, now: Instant) -> Duration {
        owd(o, self.nearest, now)
    }
}

/// The one-way delay of a pipe given the nearest path. That one takes half its
/// round trip there. Another takes as much longer as its forward delay is, if
/// both are known, else as its round trip is. Without a path of its own it is
/// half the least round trip, or half the smoothed one before a sample.
pub(in crate::proto::session) fn owd(
    o: &OutPipe,
    nearest: Option<Propagation>,
    now: Instant,
) -> Duration {
    let Some((own, _)) = o.est().propagation(now) else {
        return o.path_base().unwrap_or_else(|| o.path_rtt()) / 2;
    };
    let nearest = nearest.unwrap_or(own);
    let half = nearest.rtt / 2;
    if let (Some(there), Some(least)) = (own.forward, nearest.forward) {
        let more = Duration::from_nanos(there.abs_diff(least));
        return if there < least {
            half.saturating_sub(more)
        } else {
            half.saturating_add(more)
        };
    }
    own.rtt.saturating_sub(nearest.rtt.min(own.rtt) / 2)
}

impl SessionCore {
    // ---- the pipe views ------------------------------------------------------------

    /// A pipe changed in a way the pipe views depend on.
    pub(in crate::proto::session) fn views_changed(&mut self) {
        if let Some(mp) = self.mp.as_deref_mut() {
            mp.tiers_mut().view_generation += 1;
        }
        self.look_again();
        self.prune_datagram_replicas();
        if self.datagrams_pending() {
            self.channel_kick();
        }
    }

    /// The pipe views, rebuilt when the generation moved on.
    pub(in crate::proto::session) fn views(&self) -> std::cell::Ref<'_, Views> {
        let tiers = self.mp().tiers();
        let generation = tiers.view_generation;
        let stands = |v: &Views| {
            v.generation == Some(generation) && v.until.is_none_or(|until| self.now < until)
        };
        if !stands(&tiers.views.borrow()) {
            let mut v = tiers.views.borrow_mut();
            #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
            self.count_work(|mut work| {
                work.empty_path_scans += 1;
                work
            });
            self.build_views(&mut v);
            v.generation = Some(generation);
        }
        let v = tiers.views.borrow();
        #[cfg(debug_assertions)]
        {
            let mut fresh = Views::default();
            self.build_views(&mut fresh);
            // Confirmed since, a path stands longer.
            (fresh.generation, fresh.until) = (v.generation, v.until);
            debug_assert_eq!(
                *v, fresh,
                "pipe views out of date: a change did not advance the view generation"
            );
        }
        v
    }

    fn build_views(&self, v: &mut Views) {
        (v.nearest, v.until) = (None, None);
        for o in self.atts.outs().filter(|x| x.is_live()) {
            let Some((path, valid)) = o.est().propagation(self.now) else {
                continue;
            };
            v.until = v.until.into_iter().chain([valid.expires]).min();
            if v.nearest.is_none_or(|n| path.rtt < n.rtt) {
                v.nearest = Some(path);
            }
        }
        let any = |c: Class| self.atts.iter().any(|a| c.usable(a));
        v.class = [(false, false), (true, false), (true, true)]
            .into_iter()
            .flat_map(|(probation_ok, unproven_ok)| {
                [false, true].map(|standby| Class {
                    standby,
                    probation_ok,
                    unproven_ok,
                })
            })
            .find(|&class| any(class));
        v.usable.clear();
        v.tiers.clear();
        if let Some(class) = v.class {
            v.usable
                .extend((0..self.atts.len()).filter(|&i| class.usable(self.atts.at(i))));
            // Stable: attachment order within a tier.
            v.usable.sort_by_key(|&i| self.atts.at(i).send_tier());
            let mut start = 0;
            while start < v.usable.len() {
                let priority = self.atts.at(v.usable[start]).send_tier();
                let end = start
                    + v.usable[start..]
                        .iter()
                        .take_while(|&&i| self.atts.at(i).send_tier() == priority)
                        .count();
                let active = v.usable[start..end]
                    .iter()
                    .filter_map(|&i| {
                        let a = self.atts.at(i);
                        Some((owd(a.out()?, v.nearest, self.now), a.id(), i))
                    })
                    .min()
                    .map_or(v.usable[start], |(_, _, i)| i);
                v.tiers.push(TierView {
                    priority,
                    start,
                    end,
                    active,
                });
                start = end;
            }
        }
        // The control order: ACTIVE first, then the most preferred tier
        // (non-standby, then the lowest priority), then the lowest one-way
        // delay.
        v.control.clear();
        // A held pipe carries no session control frame (rule S1a).
        v.control.extend((0..self.atts.len()).filter(|&i| {
            let a = self.atts.at(i);
            hold::may_send(a.held(), hold::SendClass::Control)
                && a.out().and_then(OutPipe::control_rank).is_some()
        }));
        let key = |i: usize| {
            let a = self.atts.at(i);
            let o = a.out().expect("control candidates have one");
            (
                o.control_rank(),
                a.health().is_some_and(|h| h.exclusion.send),
                a.standby(),
                a.send_tier(),
                owd(o, v.nearest, self.now),
                a.id(),
            )
        };
        v.control.sort_by_key(|&i| key(i));
    }

    // ---- the gate ------------------------------------------------------------------

    /// The usable class now; `None` when no pipe is usable.
    pub(in crate::proto::session) fn class(&self) -> Option<Class> {
        self.views().class
    }

    /// Stream data ready to send and not committed to a pipe, within the
    /// stream and session credit, plus the reinjected information pending
    /// (X), from the ledger. Outside multipath
    /// there are no tiers to saturate: nothing waits for one.
    pub(in crate::proto::session) fn waiting_data(&self) -> Backlog {
        let Some(l) = self.ledger() else {
            return Backlog::default();
        };
        let session_room = self.streams.send_flow().room();
        let ready = l.ready_below(8);
        let fresh = ready.min(session_room);
        let (marks, waits) = l.oldest();
        // Ready data waits from when session credit last arrived at the
        // earliest.
        let marks = marks
            .filter(|_| session_room > 0)
            .map(|t| self.streams.send_flow().credit_at.map_or(t, |c| c.max(t)));
        let datagrams = &self.dgram().send;
        Backlog {
            restricted: l.restricted_within(fresh, ready, self.streams.queue().keys()),
            bytes: (fresh + l.lost()).saturating_add(datagrams.bytes()),
            oldest: marks
                .into_iter()
                .chain(waits)
                .chain(datagrams.iter().map(|d| d.at))
                .min(),
        }
    }

    /// The overflow delay D of tier saturation.
    pub(in crate::proto::session) fn overflow_delay(&self) -> Duration {
        self.config.scheduling.overflow_delay
    }

    /// Calls `f` with the usable tiers in order of preference, while it
    /// returns `true`.
    pub(in crate::proto::session) fn for_each_tier(
        &self,
        backlog: Backlog,
        mut f: impl FnMut(Tier) -> bool,
    ) {
        let views = self.views();
        let mut c = self.cascade(backlog);
        for t in views.tiers() {
            if !f(c.next(&self.tier_load(&views, t, c.first))) {
                return;
            }
        }
    }

    /// The cascade for `backlog` now.
    fn cascade(&self, backlog: Backlog) -> Cascade {
        Cascade {
            offered: backlog.bytes,
            restricted: backlog.restricted,
            oldest: backlog.oldest,
            now: self.now,
            d: self.overflow_delay(),
            first: true,
        }
    }

    /// `Q_t` and `R_t` of a usable tier, and when it last became eligible
    /// unless it is the most-preferred one (`first`).
    fn tier_load(&self, views: &Views, t: &TierView, first: bool) -> TierLoad {
        let (mut queued, mut rate, mut unknown) = (0u64, 0u64, false);
        let known = |o: &OutPipe| {
            let service = self.route_service(o);
            service.known.then(|| u64_sat(service.rate))
        };
        // Keep the active contribution separately for constrained demand.
        let active = self.atts.at(t.active).out().expect("active pipe");
        let pipes = views.pipes(t);
        for &i in pipes {
            if let Some(o) = self.atts.at(i).out() {
                // Q_p of tier saturation: what is known committed, with no
                // allowance for a pipe that merely refuses bytes: "not
                // writable" is not saturation.
                queued += o.queued();
                let service = known(o);
                unknown |= service.is_none();
                rate = rate.saturating_add(service.unwrap_or(0));
            }
        }
        TierLoad {
            priority: t.priority,
            unknown,
            active_rate: known(active).unwrap_or(0),
            active_unknown: known(active).is_none(),
            active_queue: active.queued(),
            queued,
            rate,
            since: (!first).then(|| self.eligible_since(t.priority)).flatten(),
        }
    }

    /// The tier gate of a decision (see [`Self::gate`]) from the tier loads
    /// of `inputs`, taken once per view generation: within one batch only
    /// the backlog moves, so the gate costs a few operations per tier
    /// instead of a pass over the pipes. `inputs` must be
    /// [reset](GateInputs::reset) whenever anything else may have changed
    /// (the time, the carriers' queues, the rates).
    pub(in crate::proto::session) fn gate_from(
        &self,
        inputs: &mut GateInputs,
        backlog: Backlog,
    ) -> Option<Gate> {
        let generation = self.mp().tiers().view_generation;
        if inputs.generation != Some(generation) {
            let views = self.views();
            inputs.generation = Some(generation);
            inputs.class = views.class();
            inputs.loads.clear();
            for (n, t) in views.tiers().iter().enumerate() {
                inputs.loads.push(self.tier_load(&views, t, n == 0));
            }
        }
        let gate = match inputs.class {
            Some(class) => {
                #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
                self.count_gate_build();
                let mut c = self.cascade(backlog);
                Gate::of(class, inputs.loads.iter().map(|t| c.next(t)))
            }
            None => None,
        };
        debug_assert_eq!(gate, self.build_gate(), "gate inputs out of date");
        gate
    }

    /// The active pipe of a usable tier of `class` under
    /// `session-affinity`: the usable pipe with the smallest
    /// OWD.
    pub(in crate::proto::session) fn tier_active(&self, class: Class, tier: u64) -> Option<u64> {
        let views = self.views();
        if views.class() == Some(class) {
            return views.tier(tier).map(|t| self.atts.at(t.active).id());
        }
        // A class of an earlier moment of the same decision.
        self.atts
            .iter()
            .filter(|a| class.usable(a) && a.send_tier() == tier)
            .filter_map(|a| Some((views.owd(a.out()?, self.now), a.id())))
            .min()
            .map(|(_, id)| id)
    }

    /// When a tier last became eligible, as last recorded.
    fn eligible_since(&self, priority: u64) -> Option<Instant> {
        self.mp
            .as_deref()?
            .tiers()
            .wait
            .iter()
            .find(|&&(p, _)| p == priority)
            .map(|&(_, t)| t)
    }

    /// The tier gate now; `None` when no pipe is usable.
    pub(in crate::proto::session) fn gate(&self) -> Option<Gate> {
        let gate = self.build_gate();
        #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
        if gate.is_some() {
            self.count_gate_build();
        }
        gate
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    fn count_gate_build(&self) {
        self.count_work(|mut work| {
            work.gate_builds += 1;
            work
        });
    }

    fn build_gate(&self) -> Option<Gate> {
        let class = self.class()?;
        let views = self.views();
        let mut c = self.cascade(self.waiting_data());
        Gate::of(
            class,
            views
                .tiers()
                .iter()
                .map(|t| c.next(&self.tier_load(&views, t, c.first))),
        )
    }

    /// Whether an eligible pipe takes new data now: only the excess
    /// overflows, so a pipe of a tier that is
    /// eligible only because data waited too long takes data only while no
    /// pipe of a more-preferred tier can take bytes.
    pub(in crate::proto::session) fn takes(&self, gate: &Gate, a: &Attachment) -> bool {
        self.takes_work(gate, a, None, 0)
    }

    pub(super) fn takes_work(
        &self,
        gate: &Gate,
        a: &Attachment,
        key: Option<super::StreamKey>,
        need: u64,
    ) -> bool {
        if !gate.admits(a) {
            return false;
        }
        let tier = a.send_tier();
        let active = need == 0
            && key.is_some_and(|k| matches!(self.policy_for(k), Scheduler::SessionAffinity));
        if tier <= if active { gate.active_fed } else { gate.fed } {
            return true;
        }
        !self.atts.iter().any(|b| {
            if !gate.usable(b) || b.send_tier() >= tier {
                return false;
            }
            let Some(k) = key else {
                return b.out().is_some_and(OutPipe::stream_open);
            };
            if need > 0 {
                return self.resend_room(b, k) >= need;
            }
            (!active || self.active_for(gate, b.send_tier(), k) == Some(b.id()))
                && self.stream_open_on(b, k)
        })
    }

    pub(super) fn active_for(&self, gate: &Gate, tier: u64, key: super::StreamKey) -> Option<u64> {
        let id = self.tier_active(gate.class(), tier)?;
        if !self.lane_blocked_for(id, key) {
            return Some(id);
        }
        let views = self.views();
        self.atts
            .iter()
            .filter(|a| gate.usable(a) && a.send_tier() == tier && self.stream_open_on(a, key))
            .filter_map(|a| Some((views.owd(a.out()?, self.now), a.id())))
            .min()
            .map(|(_, id)| id)
    }

    /// Whether the tier of an attachment's outbound pipe is saturated now.
    pub(in crate::proto::session) fn tier_saturated(&self, a: &Attachment) -> bool {
        if !self.class().is_some_and(|c| c.usable(a)) {
            return false;
        }
        let tier = a.send_tier();
        let mut saturated = false;
        self.for_each_tier(self.waiting_data(), |t| {
            if t.priority == tier {
                saturated = t.saturated;
                return false;
            }
            true
        });
        saturated
    }

    /// Updates since when data waits for each tier, reports tier
    /// saturation changes, and the standby takeover. Called at every batch
    /// and timer, and when writers or pipes change.
    pub(in crate::proto::session) fn refresh_tiers(&mut self) {
        if self.mp.is_none() {
            return;
        }
        let now = self.now;
        self.check_standby_takeover();
        let class = self.class();
        let backlog = self.waiting_data();
        // The moment each eligible tier became eligible (the age test of
        // the tiers after the most-preferred one).
        let mut seen = std::mem::take(&mut self.mp_mut().tiers_mut().seen);
        seen.clear();
        if class.is_some() {
            self.for_each_tier(backlog, |t| {
                seen.push((t.priority, t.saturated));
                t.saturated
            });
        }
        let mut since = std::mem::take(&mut self.mp_mut().tiers_mut().wait);
        since.retain(|&(p, _)| seen.iter().any(|&(q, _)| q == p));
        for &(p, _) in &seen {
            if !since.iter().any(|w| w.0 == p) {
                since.push((p, now));
            }
        }
        self.mp_mut().tiers_mut().wait = since;
        seen.clear();
        if class.is_some() {
            self.for_each_tier(backlog, |t| {
                seen.push((t.priority, t.saturated));
                true
            });
        }
        self.report_saturation(&seen, now);
        self.mp_mut().tiers_mut().seen = seen;
    }

    /// Emits `TierSaturation` for tiers whose state changed, at most once
    /// per tier per second, the latest state winning; a tier that is gone
    /// is reported unsaturated.
    fn report_saturation(&mut self, seen: &[(u64, bool)], now: Instant) {
        let mut reports = std::mem::take(&mut self.mp_mut().tiers_mut().reports);
        for &(priority, saturated) in seen {
            match reports.iter_mut().find(|r| r.priority == priority) {
                Some(r) if r.saturated == saturated => {}
                Some(r) if now < r.at + SATURATION_EVENTS => {}
                Some(r) => {
                    r.saturated = saturated;
                    r.at = now;
                    self.push_event(CoreEvent::TierSaturation {
                        priority,
                        saturated,
                    });
                }
                None if saturated => {
                    reports.push(TierReport {
                        priority,
                        saturated,
                        at: now,
                    });
                    self.push_event(CoreEvent::TierSaturation {
                        priority,
                        saturated,
                    });
                }
                None => {}
            }
        }
        reports.retain_mut(|r| {
            if seen.iter().any(|&(p, _)| p == r.priority) || now < r.at + SATURATION_EVENTS {
                return true;
            }
            if !r.saturated {
                return false;
            }
            r.saturated = false;
            r.at = now;
            self.push_event(CoreEvent::TierSaturation {
                priority: r.priority,
                saturated: false,
            });
            true
        });
        self.mp_mut().tiers_mut().reports = reports;
    }

    /// The next tier deadline: a wait that will exceed D, or a held-back
    /// saturation report.
    pub(in crate::proto::session) fn tier_deadline(&self) -> Option<Instant> {
        let mp = self.mp.as_deref()?.tiers();
        let d = self.overflow_delay();
        let now = self.now;
        // The oldest waiting data reaches D: in the most-preferred tier, and
        // in each eligible tier from when it became eligible.
        let oldest = (!self.streams.queue().is_empty())
            .then(|| self.waiting_data().oldest)
            .flatten();
        let waits = oldest.into_iter().flat_map(|t| {
            std::iter::once(t.checked_add(d))
                .chain(mp.wait.iter().map(move |&(_, s)| t.max(s).checked_add(d)))
                .flatten()
        });
        let reports = mp
            .reports
            .iter()
            .filter(|r| {
                mp.seen
                    .iter()
                    .find(|&&(p, _)| p == r.priority)
                    .is_none_or(|&(_, s)| s != r.saturated)
            })
            .map(|r| r.at + SATURATION_EVENTS);
        waits.chain(reports).filter(|&t| t > now).min()
    }

    // ---- settings ------------------------------------------------------------------

    fn tier_att(&self, pipe: PipeId) -> Result<usize, PipeError> {
        if self.mp.is_none() {
            return Err(PipeError::NotNegotiated);
        }
        self.att_index(pipe.0).ok_or(PipeError::UnknownPipe)
    }

    #[cfg(all(any(feature = "blocking", feature = "tokio"), not(loom)))]
    pub(crate) fn set_local_path_preference(
        &mut self,
        pipe: PipeId,
        send: crate::PathPreference,
        receive: crate::PathPreference,
    ) -> bool {
        let Ok(i) = self.tier_att(pipe) else {
            return false;
        };
        let a = self.atts.at(i);
        let outbound = a.out().is_some();
        let inbound = a.inp().is_some();
        let send_changed = outbound && effective(a) != (send.tier, send.standby, send.weight);
        if send_changed {
            self.change_tier(i, |tier| {
                tier.set_send_priority(Some(send.tier));
                tier.set_send_standby(Some(send.standby));
                tier.set_weight(send.weight);
            });
        }
        let received = inbound && self.apply_receive_preference(i, pipe, Some(receive));
        send_changed || received
    }

    fn apply_receive_preference(
        &mut self,
        i: usize,
        pipe: PipeId,
        preference: Option<crate::PathPreference>,
    ) -> bool {
        let mp = self.mp_mut();
        if preference.is_none() && mp.join_control.is_none() {
            return false;
        }
        let control = mp.join_control.get_or_insert_default();
        let mut changed = control.receive.get(&pipe) != preference.as_ref();
        if changed {
            if let Some(preference) = preference {
                control.receive.insert(pipe, preference);
            } else {
                control.receive.remove(&pipe);
            }
            control.receive_changed = true;
        }
        // The peer serves this direction: its standby flag and tier go out
        // as the receive request, replacing the earlier one (the Hello's
        // included). Clearing the preference leaves the request in force.
        if let Some(preference) = preference {
            let t = self.atts.at(i).tier();
            let wanted = (preference.standby, preference.tier);
            if (t.receive_standby(), t.receive_priority()) != wanted {
                self.change_tier(i, |t| t.set_receive(Some(wanted.0), Some(wanted.1)));
                self.request_status(i);
                changed = true;
            }
        }
        changed
    }

    fn local_receive_preference(&self, pipe: PipeId) -> Option<crate::PathPreference> {
        self.mp
            .as_ref()?
            .join_control
            .as_ref()?
            .receive
            .get(&pipe)
            .copied()
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn take_receive_order(
        &mut self,
    ) -> Option<&std::collections::HashMap<PipeId, crate::PathPreference>> {
        let control = self.mp.as_mut()?.join_control.as_mut()?;
        std::mem::take(&mut control.receive_changed).then_some(&control.receive)
    }

    /// Applies the changes of `update` to a pipe together: an invalid
    /// value is [`PipeError::InvalidOptions`] and changes nothing, and one
    /// `PIPE_STATUS` carries both receive fields when the request in force
    /// changes.
    pub fn update_pipe(&mut self, pipe: PipeId, update: &PipeUpdate) -> Result<(), PipeError> {
        let i = self.tier_att(pipe)?;
        if (!update.hold.is_keep() || !update.liveness.is_keep()) && self.atts.at(i).unattached() {
            return Err(PipeError::UnknownPipe);
        }
        let u = update;
        if !matches!(u.replica_domain, Change::Keep) && self.atts.at(i).out().is_none() {
            return Err(PipeError::UnknownPipe);
        }
        if !matches!(u.local_receive_preference, Change::Keep) && self.atts.at(i).inp().is_none() {
            return Err(PipeError::InvalidArgument);
        }
        if let Change::Set(pref) = u.local_receive_preference {
            crate::PipeOptions::check_preference(pref, u.receive_priority, u.receive_standby)?;
        }
        if let Change::Set(l) = &u.liveness {
            l.validate().map_err(PipeError::InvalidOptions)?;
        }
        if let Change::Set(b) = &u.quality_band {
            b.validate().map_err(PipeError::InvalidOptions)?;
        }
        if matches!(u.probation, Change::Set(Some(Cap::Fixed(d))) if d.is_zero()) {
            return Err(PipeError::InvalidOptions(crate::InvalidConfig::new(
                "probation",
                "a base of zero: turn probation off with None",
            )));
        }
        u.replica_domain.apply(|domain| {
            if self.atts.at(i).replica_domain() != domain {
                self.atts.at_mut(i).set_replica_domain(domain);
                self.reset_datagram_pairings(pipe.0);
            }
        });
        u.local_receive_preference.apply(|pref| {
            self.apply_receive_preference(i, pipe, pref);
        });
        let t = self.atts.at(i).tier();
        let before = (t.receive_standby(), t.receive_priority());
        let after = (
            match u.receive_standby {
                Change::Keep => before.0,
                Change::Clear => false,
                Change::Set(s) => s,
            },
            match u.receive_priority {
                Change::Keep => before.1,
                Change::Clear => 0,
                Change::Set(p) => p,
            },
        );
        self.change_tier(i, |t| {
            match u.send_priority {
                Change::Keep => {}
                Change::Clear => t.set_send_priority(None),
                Change::Set(p) => t.set_send_priority(Some(p)),
            }
            match u.send_standby {
                Change::Keep => {}
                Change::Clear => t.set_send_standby(None),
                Change::Set(s) => t.set_send_standby(Some(s)),
            }
            t.set_receive(Some(after.0), Some(after.1));
            match u.weight {
                Change::Keep => {}
                Change::Clear => t.set_weight(1),
                Change::Set(w) => t.set_weight(w),
            }
        });
        match u.probation {
            Change::Keep => {}
            Change::Clear => self.apply_pipe_probation(i, Inherit::Session),
            Change::Set(p) => self.apply_pipe_probation(i, Inherit::Set(p)),
        }
        match u.liveness {
            Change::Keep => {}
            Change::Clear => self.apply_pipe_liveness(i, &PipeLiveness::default()),
            Change::Set(l) => self.apply_pipe_liveness(i, &l),
        }
        match u.quality_band {
            Change::Keep => {}
            Change::Clear => self.apply_pipe_quality_band(pipe, Inherit::Session),
            Change::Set(b) => self.apply_pipe_quality_band(pipe, Inherit::Set(b)),
        }
        let requested = match u.hold {
            Change::Keep => false,
            Change::Clear => self.apply_hold(i, false),
            Change::Set(value) => self.apply_hold(i, value),
        };
        if after != before && !requested {
            self.request_status(i);
        }
        Ok(())
    }

    /// The options a pipe is in use with: those it was added with (for one
    /// the peer joined, the direction from this endpoint's view and the
    /// defaults), each runtime setting as the pipe holds it now (the tier
    /// settings, the liveness and the quality band, after every update),
    /// and the values fixed by the join as it made them: the record mode
    /// and the key group, whoever chose them. `None` for a pipe not known.
    pub fn pipe_options(&self, pipe: PipeId) -> Option<crate::proto::session::PipeOptions> {
        let a = self.att(pipe.0).filter(|a| !a.unattached())?;
        let mut o = a.options().cloned().unwrap_or_default();
        o.local_receive_preference = self.local_receive_preference(pipe);
        o.replica_domain = a.replica_domain();
        o.report_tier(a.tier().settings());
        o.report_quality_band(self.pipe_band_setting(pipe));
        o.fate_group = a.fate_group();
        o.hold = a.tier().hold_sources().0;
        if let Some(mode) = self.pipe_record_mode(pipe) {
            o.record_mode = Inherit::Set(mode);
        }
        if let Some(group) = a.key_group() {
            o.key_group = Inherit::Set(group);
        }
        Some(o)
    }

    /// The outbound pipe `pipe` sends a `PIPE_PING` at once (within the
    /// `PIPE_PING` limit, longest waiting first) and awaits revalidation until
    /// its acknowledged position reaches it. A pipe already awaiting
    /// revalidation, or one that is suspect, draining or gone, is left as it
    /// is.
    pub fn revalidate_pipe(&mut self, pipe: PipeId, now: Instant) -> Result<(), PipeError> {
        self.tick(now);
        if self.mp.is_none() {
            return Err(PipeError::NotNegotiated);
        }
        let i = self.att_index(pipe.0).ok_or(PipeError::UnknownPipe)?;
        if self
            .atts
            .at_mut(i)
            .out_mut()
            .is_some_and(|o| o.revalidate(now))
        {
            self.revalidation_started(pipe.0);
        }
        Ok(())
    }

    /// Pipe `id` awaits revalidation from now on.
    pub(in crate::proto::session) fn revalidation_started(&mut self, id: u64) {
        self.sync_pipe_health(id);
        // Usability changed.
        self.advance_pick_generation();
        self.check_standby_takeover();
    }

    /// A revalidation of pipe `id` ends: its `PIPE_PING` was acknowledged,
    /// or the pipe became suspect, failed, started draining or went away.
    pub(in crate::proto::session) fn end_revalidation(&mut self, id: u64) {
        if self.out_mut(id).is_some_and(OutPipe::end_revalidation) {
            self.sync_pipe_health(id);
            self.advance_pick_generation();
            self.check_standby_takeover();
        }
    }

    /// Sets the probation base of a pipe, or makes it follow the session's.
    /// Applies from the pipe's next probation.
    fn apply_pipe_probation(&mut self, i: usize, probation: Inherit<Option<Cap<Duration>>>) {
        self.atts.at_mut(i).tier_mut().set_probation(probation);
        if self.probation_base(self.atts.at(i)).is_none()
            && let Some(o) = self.atts.at_mut(i).out_mut()
            && o.cancel_probation()
        {
            let base = self.backoff_base(self.atts.at(i));
            let now = self.now;
            self.update_history(i, |h| h.probation_ended(now, base));
            self.advance_pick_generation();
            self.check_standby_takeover();
        }
    }

    /// Applies a change to an attachment's settings and reports a change
    /// of the effective values.
    fn change_tier(&mut self, i: usize, f: impl FnOnce(&mut TierState)) {
        let before = effective(self.atts.at(i));
        let hold = self.atts.at(i).tier().hold_sources();
        f(self.atts.at_mut(i).tier_mut());
        if self.atts.at(i).tier().hold_sources() != hold {
            self.views_changed();
        }
        self.report_tier(i, before);
        self.check_standby_takeover();
    }

    /// A `PIPE_STATUS` request is owed for an attachment that has an inbound
    /// direction to ask about.
    fn request_status(&mut self, i: usize) {
        let a = self.atts.at_mut(i);
        if a.inp().is_some() {
            a.tier_mut().request();
        }
    }

    /// Emits `PipePriorityChanged` when the effective values differ from
    /// `before`.
    fn report_tier(&mut self, i: usize, before: (u64, bool, u64)) {
        let a = self.atts.at(i);
        let now = effective(a);
        if now != before && a.out().is_some() {
            let (send_priority, source) = a.tier().send_priority();
            self.push_event(CoreEvent::PipePriorityChanged {
                pipe: PipeId(a.id()),
                send_priority,
                standby: now.1,
                weight: now.2,
                source,
            });
        }
    }

    /// Applies the options of a new attachment.
    pub(in crate::proto::session) fn init_tier(
        &mut self,
        i: usize,
        opts: &crate::proto::session::PipeOptions,
    ) {
        // The initial request travels in the Hello.
        self.atts.at_mut(i).tier_mut().configure(
            opts.own_send_priority(),
            opts.own_send_standby(),
            opts.receive_priority_value(),
            opts.receive_standby_value(),
            opts.weight_value(),
            opts.own_probation(),
        );
        if let Some(domain) = opts.replica_domain {
            self.atts.at_mut(i).set_replica_domain(Some(domain));
        }
        if let Some(pref) = opts.local_receive_preference {
            let id = PipeId(self.atts.at(i).id());
            let control = self.mp_mut().join_control.get_or_insert_default();
            control.receive.insert(id, pref);
            control.receive_changed = true;
        }
        // A held join: Status 2 in the Hello, an empty first batch.
        if self.atts.at_mut(i).tier_mut().set_hold_local(opts.hold) {
            self.enter_hold(i, false);
        }
    }

    // ---- PIPE_STATUS -----------------------------------------------------------------

    /// `PIPE_STATUS`: the peer's request for the local outbound direction
    /// of an attachment.
    pub(in crate::proto::session) fn on_pipe_status(
        &mut self,
        id: u64,
        seq: u64,
        status: RequestStatus,
        priority: u64,
    ) -> Result<(), Error> {
        const TYPE: u64 = 0x227b_2811;
        if self.mp().is_local(id) && !self.local_id_taken(id) {
            return Err(Error::protocol_violation(
                TYPE,
                "PIPE_STATUS for an untaken local pipe ID",
            )
            .detail(crate::proto::DetailKey::Pipe, id));
        }
        // Without attachment state, retired, or without an outbound
        // direction: ignored, never stored.
        let Some(i) = self.att_index(id) else {
            return Ok(());
        };
        let a = self.atts.at(i);
        if a.out().is_none() || a.unattached() || !a.tier().newer(seq) {
            return Ok(());
        }
        let before = a.tier().hold_sources();
        self.change_tier(i, |t| t.peer_status(seq, status, priority));
        self.hold_changed(i, before);
        Ok(())
    }

    /// Writes attachment `i`'s `PIPE_STATUS` when one is owed; `false` when
    /// the batch is full.
    pub(in crate::proto::session) fn write_status(
        &mut self,
        i: usize,
        w: &mut Records<'_>,
    ) -> bool {
        while let Some((seq, status, priority)) = self.atts.at(i).tier().owed() {
            let pipe = self.atts.at(i).id();
            let frame = match status {
                RequestStatus::Held => Frame::PipeHold(PipeHold::new(pipe, seq, priority)),
                RequestStatus::Available | RequestStatus::Standby => {
                    Frame::PipeStatus(PipeStatus {
                        pipe_id: pipe,
                        sequence: seq,
                        status: if status == RequestStatus::Standby {
                            PipeStatusValue::Standby
                        } else {
                            PipeStatusValue::Available
                        },
                        priority,
                    })
                }
            };
            if !w.try_frame(&frame) {
                return false;
            }
            self.atts.at_mut(i).tier_mut().status_written();
            self.log(w, SentFrame::PipeStatus { pipe, seq });
        }
        true
    }

    /// A standby takeover: while an attachment's own standby outbound pipe
    /// carries the traffic because no non-standby pipe is usable, the
    /// standby request for the peer's direction is replaced by "available"
    /// with the configured priority; once a non-standby pipe is usable
    /// again (after its probation) the configured request is restored.
    pub(in crate::proto::session) fn check_standby_takeover(&mut self) {
        if self.mp.is_none() {
            return;
        }
        let class = self.class();
        for i in 0..self.atts.len() {
            let a = self.atts.at(i);
            // A held pipe never takes over.
            let want = a.tier().receive_standby()
                && !a.held()
                && a.standby()
                && class.is_some_and(|c| c.standby() && c.usable(a));
            if want != a.tier().takeover() {
                self.atts.at_mut(i).tier_mut().set_takeover(want);
                self.request_status(i);
            }
        }
    }

    // ---- probation ------------------------------------------

    /// The probation base of attachment `a` now, from the current smoothed
    /// RTT: 4 x `smoothed_rtt` for a path without history, max(1 s, 4 x
    /// `smoothed_rtt`) otherwise; `None` when probation is disabled.
    fn probation_base(&self, a: &Attachment) -> Option<Duration> {
        let srtt = a.out()?.path_rtt();
        match a.tier().probation().or(self.config.scheduling.probation)? {
            Cap::Fixed(d) => Some(d),
            Cap::Auto if self.history(a).trouble() => Some(PROBATION_FLOOR.max(srtt * 4)),
            Cap::Auto => Some(srtt * 4),
        }
    }

    /// The base of the 10 x base windows of the backoff: always with the
    /// 1 s floor.
    fn backoff_base(&self, a: &Attachment) -> Duration {
        let srtt = a.out().map_or_else(Duration::default, OutPipe::path_rtt);
        match a.tier().probation().or(self.config.scheduling.probation) {
            Some(Cap::Fixed(d)) => d,
            _ => PROBATION_FLOOR.max(srtt * 4),
        }
    }

    /// When the probation of attachment `a` ends: its start plus
    /// min(base x 2^k, max(base, 2 x `U_max`)), with the base of now, and
    /// without the uptime cap while no uptime was observed.
    pub(in crate::proto::session) fn probation_end(&self, a: &Attachment) -> Option<Instant> {
        let (started, k, uptime) = a.out()?.probation()?;
        let base = self.probation_base(a)?;
        let backoff = base.checked_mul(1 << k);
        let cap = uptime.map(|u| base.max(u.saturating_mul(2)));
        let length = match (backoff, cap) {
            (Some(b), Some(c)) => Some(b.min(c)),
            (b, c) => b.or(c),
        };
        // A huge configured base never ends rather than overflowing.
        length.and_then(|d| started.checked_add(d))
    }

    /// The probation history of attachment `a`: its fate group's, or its
    /// own for fate group 0.
    fn history(&self, a: &Attachment) -> History {
        match (a.fate_group(), self.mp.as_deref()) {
            (0, _) | (_, None) => a.out().map(OutPipe::history).unwrap_or_default(),
            (_, Some(mp)) => mp
                .tiers()
                .fate_history
                .iter()
                .find(|h| h.0 == a.fate())
                .map(|h| h.1)
                .unwrap_or_default(),
        }
    }

    /// Changes the probation history of attachment `i`.
    fn update_history<R>(&mut self, i: usize, f: impl FnOnce(&mut History) -> R) -> R {
        let att = self.atts.at_mut(i);
        let (local, group) = att.fate();
        if group == 0 || self.mp.is_none() {
            return match att.out_mut() {
                Some(o) => f(o.history_mut()),
                None => f(&mut History::default()),
            };
        }
        let mp = self
            .mp
            .as_deref_mut()
            .expect("multipath in use")
            .tiers_mut();
        if let Some(h) = mp.fate_history.iter_mut().find(|h| h.0 == (local, group)) {
            f(&mut h.1)
        } else {
            let mut history = History::default();
            let out = f(&mut history);
            mp.fate_history.push(((local, group), history));
            out
        }
    }

    /// The pipe joined, or returned from SUSPECT to ACTIVE: it is in
    /// probation, with k raised when a suspicion or failure is pending.
    pub(in crate::proto::session) fn start_probation(&mut self, id: u64, now: Instant) {
        let Some(i) = self.att_index(id) else {
            return;
        };
        if self.atts.at(i).out().is_none() {
            return;
        }
        let history = self.update_history(i, |h| h.begin(now));
        let enabled = self.probation_base(self.atts.at(i)).is_some();
        if let Some(o) = self.atts.at_mut(i).out_mut() {
            o.start_probation(history, enabled, now);
        }
        if !enabled {
            let base = self.backoff_base(self.atts.at(i));
            self.update_history(i, |h| h.probation_ended(now, base));
        }
    }

    /// Ends the probation of attachment `i` when it is due.
    fn end_probation_if_due(&mut self, i: usize, now: Instant) {
        let a = self.atts.at(i);
        let Some(end) = self.probation_end(a).filter(|&e| now >= e) else {
            return;
        };
        let base = self.backoff_base(a);
        if let Some(o) = self.atts.at_mut(i).out_mut() {
            o.end_probation();
        }
        self.update_history(i, |h| h.probation_ended(end, base));
        self.sync_pipe_health(self.atts.at(i).id());
        // Eligibility changed.
        self.advance_pick_generation();
        self.check_standby_takeover();
    }

    /// The pipe became suspect: a probation in progress ends, and the
    /// suspicion counts in the history (unless the attachment is being
    /// removed gracefully): within or soon after a probation it raises k
    /// for the next one.
    pub(in crate::proto::session) fn probation_suspect(&mut self, id: u64, now: Instant) {
        let Some(i) = self.att_index(id) else {
            return;
        };
        let Some(o) = self.atts.at_mut(i).out_mut() else {
            return;
        };
        let (in_probation, up_since) = o.probation_suspected();
        if self.atts.at(i).outside_fate() {
            return;
        }
        self.update_history(i, |h| h.trouble_at(in_probation, up_since, now));
    }

    /// The pipe returned from SUSPECT to ACTIVE: every return enters
    /// probation.
    pub(in crate::proto::session) fn probation_recovered(&mut self, id: u64, now: Instant) {
        self.start_probation(id, now);
    }

    /// The attachment failed: the failure counts like a suspicion in its
    /// fate group's history, so that a rejoin on the same path starts with
    /// the raised backoff.
    pub(in crate::proto::session) fn probation_failed(&mut self, i: usize, now: Instant) {
        let a = self.atts.at_mut(i);
        if a.fate_group() == 0 || a.outside_fate() {
            return;
        }
        let (in_probation, up_since) = a.out_mut().map_or((false, None), OutPipe::probation_failed);
        self.update_history(i, |h| h.trouble_at(in_probation, up_since, now));
    }

    /// Probations that ended by `now`, the decay of k, and the probes
    /// probation asks for.
    pub(in crate::proto::session) fn probation_timers(&mut self, now: Instant) {
        for i in 0..self.atts.len() {
            self.end_probation_if_due(i, now);
            let a = self.atts.at_mut(i);
            let own = a.fate_group() == 0;
            let Some(o) = a.out_mut() else {
                continue;
            };
            let busy = o.in_probation() || o.state() == OutState::Suspect;
            if own {
                o.history_mut().decay(!busy, now);
            }
            let every = o.path_rtt().max(PROBATION_PROBE);
            o.probation_probe(every, now);
        }
        // The fate groups: quiet while no pipe of the group is suspect or
        // in probation.
        if let Some(mp) = self.mp.as_deref_mut() {
            let atts = &self.atts;
            for ((local, group), h) in &mut mp.tiers_mut().fate_history {
                let busy = atts.iter().any(|a| {
                    a.fate() == (*local, *group)
                        && !a.failed()
                        && a.out()
                            .is_some_and(|o| o.in_probation() || o.state() == OutState::Suspect)
                });
                h.decay(!busy, now);
            }
        }
        self.prune_fate_history(now);
    }

    /// Forgets the probation history of fate groups that no attachment
    /// uses any more once it no longer matters (a suspicion would start
    /// over at k = 0), and keeps at most the attachment limit such groups (the
    /// most recent), so that a peer cycling through fate groups cannot
    /// grow the state.
    fn prune_fate_history(&mut self, now: Instant) {
        let Some(mp) = self.mp.as_deref() else {
            return;
        };
        if mp.tiers().fate_history.is_empty() {
            return;
        }
        let cap = self.cap();
        let atts = &self.atts;
        let unused = |key: (bool, u64)| !atts.iter().any(|a| a.fate() == key && !a.failed());
        let Some(mp) = self
            .mp
            .as_deref_mut()
            .map(crate::proto::session::mpath::Mp::tiers_mut)
        else {
            return;
        };
        mp.fate_history
            .retain(|&(key, h)| !unused(key) || !h.quiet(now));
        let mut idle = mp
            .fate_history
            .iter()
            .filter(|&&(key, _)| unused(key))
            .count();
        while idle > cap {
            // The group whose last probation ended first.
            let Some(oldest) = mp
                .fate_history
                .iter()
                .enumerate()
                .filter(|&(_, &(key, _))| unused(key))
                .min_by_key(|&(_, &(_, h))| h.ended())
                .map(|(i, _)| i)
            else {
                break;
            };
            mp.fate_history.swap_remove(oldest);
            idle -= 1;
        }
    }

    /// The next probation deadline of attachment `a`: its end, or its next
    /// probe.
    pub(in crate::proto::session) fn probation_deadline(
        &self,
        a: &Attachment,
        now: Instant,
    ) -> Option<Instant> {
        let o = a.out().filter(|o| o.is_live())?;
        let end = self.probation_end(a)?;
        let probe = o.next_probation_probe(o.path_rtt().max(PROBATION_PROBE), now);
        Some(end.min(probe))
    }
}

/// The effective priority, standby flag and weight of an attachment's
/// outbound direction.
fn effective(a: &Attachment) -> (u64, bool, u64) {
    (a.send_tier(), a.standby(), a.tier().weight())
}

/// A batch change of a live pipe's runtime settings, applied together by
/// `Pipe::update`: each field is a [`Change`], [`Change::Keep`] by default.
///
/// | field | [`Change::Clear`] | [`Change::Set`] |
/// |---|---|---|
/// | `send_priority`, `send_standby` | follow the peer's latest request, else 0 and available | this value, which wins over the peer's request |
/// | `receive_priority`, `receive_standby` | request 0 and available again | request this value |
/// | `weight` | 1 | this value (0 excludes the pipe) |
/// | `probation`, `liveness`, `quality_band` | follow the session's | this value (`probation` `None`: off for this pipe) |
///
/// A changed request for the peer's outbound direction is sent as one
/// `PIPE_STATUS`, only when it differs from the request in force.
///
/// ```
/// use zmux::{Change, PipeUpdate};
///
/// // Make the pipe a fallback both ways.
/// let update = PipeUpdate {
///     send_priority: Change::Set(10),
///     receive_priority: Change::Set(10),
///     ..Default::default()
/// };
/// assert_eq!(update.weight, Change::Keep);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PipeUpdate {
    /// Local failure domain for replicas.
    pub replica_domain: Change<std::num::NonZeroU64>,
    /// Order local reads and request the same standby and tier from the peer.
    /// Clearing this setting preserves the last peer request.
    pub local_receive_preference: Change<crate::PathPreference>,
    /// Local hold. Clearing releases only this endpoint's request.
    pub hold: Change<bool>,
    /// The tier of the local outbound direction.
    pub send_priority: Change<u64>,
    /// The tier requested for the peer's outbound direction.
    pub receive_priority: Change<u64>,
    /// Whether the local outbound direction is standby.
    pub send_standby: Change<bool>,
    /// Whether the peer is asked to use its outbound direction only on
    /// failover.
    pub receive_standby: Change<bool>,
    /// The outbound direction's weight.
    pub weight: Change<u64>,
    /// The probation base (`Set(None)`: off).
    pub probation: Change<Option<Cap<Duration>>>,
    /// The pipe's own liveness settings, as a whole.
    pub liveness: Change<PipeLiveness>,
    /// The pipe's own quality band ([`QualityBand`](crate::QualityBand)).
    pub quality_band: Change<crate::QualityBand>,
}
