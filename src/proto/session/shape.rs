//! Executes the [`Shaper`]s of the outbound pipes within the protocol's
//! limits, the direction's [`Budget`] and the session's [`Limits`]. Nothing here exists until a
//! factory, an instance or something to meter is set: the paths that
//! consult it test `SessionCore::shape` for `None`.
//!
//! While a batch is built the state moves into the batch's [`Records`]
//! ([`ShapeTx`]) and comes back when the batch ends; stream events of that
//! time wait in `SessionCore::shape_lent`, which also answers for the gates
//! and delays of the pipes meanwhile.

use std::collections::{BTreeMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::output::Records;
use super::pipes::{Attachment, OutLane, OutPipe};
use super::shape_accounts::{
    Accounts, Ask, At, CarrierPayment, OfferedRecord, Payer, Payment, Pays, Shortfall, Storage,
};
use super::shape_gate::TokenBucket;
use super::shaping::{
    AccountMeter, Budget, Caps, ChargeId, DatagramPlan, DatagramView, Effects, Event, EventKind,
    Factory, Injection, InjectionAmount, InjectionStats, JoinDispatch, JoinUnit, Limits,
    MAX_ACCOUNT_RATE, Meters, ObservationWindow, Placement, RecordPlan, RecordView, RecordWire,
    Rules, RuntimeReason, ShapedPipe, Shaper, Stats, UnitClass, UnitKind, UnitPlan, burst_floor,
};
use super::transmit::{CoverPayment, CoverWrite, ShapeWrite};
use super::{CarrierKind, LaneId, PipeId, SessionCore, State, TransmitBuf};

/// Backs PADDING frames (0x00 bytes).
static ZERO: [u8; 65535] = [0; 65535];

impl InjectionStats {
    fn record(&mut self, reason: Option<RuntimeReason>) {
        let count = match reason {
            None => &mut self.accepted,
            Some(RuntimeReason::TargetMet) => &mut self.target_met,
            Some(RuntimeReason::Disabled) => &mut self.disabled,
            Some(RuntimeReason::RateLimit) => &mut self.rate_limit,
            Some(RuntimeReason::ClippedRoom) => &mut self.clipped_room,
            Some(RuntimeReason::InsufficientCredit) => &mut self.insufficient_credit,
            Some(RuntimeReason::OverheadLimit) => &mut self.overhead_limit,
            Some(_) => return,
        };
        *count += 1;
        if !matches!(reason, None | Some(RuntimeReason::TargetMet)) {
            self.rejected += 1;
        }
    }
}

/// What the session needs of the shaping state while a batch holds it.
#[derive(Debug, Default)]
pub(super) struct Lent {
    /// Stream events for the shapers.
    events: Vec<(EventKind, u64, bool)>,
    pipes: Vec<LentPipe>,
}

/// What keeps a pipe from sending, as the batch of a pipe began. That pipe is
/// known to send.
#[derive(Debug)]
struct LentPipe {
    pipe: u64,
    delayed: bool,
    planned: bool,
    gate: LentGate,
    share: Share,
}

/// What the scheduler knows about the shaping of a pipe.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Share {
    /// It has a shaper.
    pub(super) shaped: bool,
    /// The weight its shaper set.
    pub(super) weight: Option<u32>,
}

/// Whose stream data the gate of a pipe holds.
#[derive(Debug, PartialEq, Eq)]
enum LentGate {
    Open,
    LaneZero,
    AllLanes,
}

struct HeldRecords {
    lane: LaneId,
    selected: Instant,
    deliveries: VecDeque<HeldDelivery>,
    ack_activity: bool,
}

struct HeldDelivery {
    due: Instant,
    first: usize,
    out: TransmitBuf,
    log: Vec<(u32, super::pipes::SentFrame)>,
    activity: Vec<u32>,
}

// The ordinary bytes stay unsealed. Only the current intent can own this
// insertion point and the reservation of its cost.
struct FrozenCover {
    record: usize,
    insert: usize,
    admission: CoverAdmission,
    pad: usize,
    reserved: Payment,
}

pub(crate) struct Shaping {
    held_records: BTreeMap<u64, HeldRecords>,
    factory: Option<Arc<dyn Factory>>,
    /// Bumped by `set_shaper`: an instance of an older one is replaced.
    generation: u64,
    next_instance: u64,
    /// The switches and the delay bound in force: the local limits under the budget.
    rules: Rules,
    pub(super) accounts: Accounts,
    /// The session clock as last seen.
    last_us: u64,
    pub(super) stats: Stats,
    injection_counts: InjectionStats,
    pipe_record_splits: BTreeMap<u64, (u64, u64)>,
    pipe_injection_counts: BTreeMap<u64, InjectionStats>,
    pipes: Vec<PipeShape>,
    /// Time 0 of the session clock shapers see.
    base: Instant,
    /// Counts the batches the state was lent to; a `StreamOpen` request
    /// belongs to the batch it was answered in.
    batch: u64,
    feedback: VecDeque<(u64, Event)>,
    reports: Vec<Event>,
    /// Handshake receipts that arrive before their pipe's first instance.
    initial_wire: BTreeMap<u64, u64>,
    /// The allocation of [`SessionCore::shape_lent`] between batches.
    lent: Option<Box<Lent>>,
}

impl std::fmt::Debug for Shaping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shaping")
            .field("generation", &self.generation)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// The shaping state of one outbound pipe.
struct PipeShape {
    pipe: u64,
    generation: u64,
    instance: u64,
    /// `None`: not shaped.
    shaper: Option<Box<dyn Shaper>>,
    caps: Caps,
    seq: u64,
    /// The plan of the next record, once made.
    plan: Option<RecordPlan>,
    cursor_open: bool,
    /// How that record's lengths convert.
    wire: RecordWire,
    delay_start: Option<Instant>,
    delay_prior: Duration,
    datagram_wait_until: Option<Instant>,
    record_wait: Duration,
    /// The lane whose stream data waits with the delayed record. `None` when a
    /// datagram opens the record: its flow alone keeps that time.
    delay_lane: Option<u64>,
    /// The delay that shaping has added to the stream data of each lane that
    /// waits, until the lane sends.
    waits: Vec<(u64, Duration)>,
    /// The planned record's earliest send time (`RecordPlan::delay`):
    /// until then the pipe sends nothing but `CONNECTION_CLOSE`, and the
    /// frames owed meanwhile wait in that record.
    delay_until: Option<Instant>,
    /// Stream data waits until then (a gate's pause).
    hold: Option<Instant>,
    /// Gates applied: a batch that sees it change takes the new gate's
    /// room.
    gates: u64,
    /// The rate as answered; the bucket holds the rate in force.
    rate_asked: u64,
    bucket: TokenBucket,
    inject: Option<Injection>,
    frozen: Option<FrozenCover>,
    observation: Observation,
    /// The batch and record carrying that first frame, once written.
    inject_merge: Option<(u64, u32)>,
    wake: Option<u64>,
    weight: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum ObservationDispatch {
    BeforePolicy,
    Active { instance: u64, sequence: u64 },
}

/// A structural Join can precede installation of any policy. Keep only
/// its wire counter until an attachment needs the full observation state.
#[derive(Default, Debug)]
pub(super) struct JoinWire {
    bytes: u64,
    active: bool,
}

#[derive(Default)]
struct Observation {
    wire: u64,
    sequence: u64,
    pending: BTreeMap<u64, u64>,
    windows: BTreeMap<u32, Window>,
}

struct Window {
    key: ObservationWindow,
    after: u64,
    proved: u64,
}

impl Observation {
    fn reset(&mut self, key: ObservationWindow) {
        self.windows.insert(
            key.owner,
            Window {
                key,
                after: self.sequence,
                proved: 0,
            },
        );
    }

    fn window(&self, key: ObservationWindow) -> (u64, u64) {
        let (proved, after) = match self.windows.get(&key.owner) {
            Some(w) if w.key == key => (w.proved, w.after),
            None if key.id == 0 => (self.wire, 0),
            _ => return (0, u64::MAX),
        };
        let pending = self
            .pending
            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
            .fold(0u64, |sum, (_, n)| sum.saturating_add(*n));
        (proved, pending)
    }

    fn prove(&mut self, sequence: u64, bytes: u64) {
        self.wire = self.wire.saturating_add(bytes);
        for window in self.windows.values_mut().filter(|w| sequence > w.after) {
            window.proved = window.proved.saturating_add(bytes);
        }
    }
}

impl PipeShape {
    fn new(pipe: u64, generation: u64) -> Self {
        Self {
            pipe,
            generation,
            instance: 0,
            shaper: None,
            caps: Caps::NONE,
            seq: 0,
            plan: None,
            cursor_open: false,
            wire: RecordWire::default(),
            delay_start: None,
            delay_prior: Duration::ZERO,
            datagram_wait_until: None,
            record_wait: Duration::ZERO,
            delay_lane: None,
            waits: Vec::new(),
            delay_until: None,
            hold: None,
            gates: 0,
            rate_asked: 0,
            bucket: TokenBucket::default(),
            inject: None,
            frozen: None,
            observation: Observation::default(),
            inject_merge: None,
            wake: None,
            weight: None,
        }
    }

    /// The bucket at `us`.
    fn bucket_at(&self, us: u64) -> TokenBucket {
        let mut b = self.bucket;
        b.fill(us);
        b
    }

    /// Whether the planned record waits for its delay: it has not passed,
    /// and `ack` (the deadline of a `PIPE_ACK` the record carries, see
    /// [`SessionCore::ack_release`]) has not either.
    fn delayed(&self, now: Instant, ack: Option<Instant>) -> bool {
        self.shaper.is_some()
            && self.plan.is_some()
            && self.delay_until.is_some_and(|t| now < t)
            && ack.is_none_or(|t| now < t)
    }

    /// Whether the gate is closed for the pipe's stream data.
    fn closed(&self, now: Instant, us: u64) -> bool {
        self.shaper.is_some()
            && (self.hold.is_some_and(|h| now < h)
                || self.bucket.rate > 0 && self.bucket_at(us).held())
    }

    /// The delay that shaping has added to the data `lane` holds.
    fn waited(&self, lane: u64) -> Duration {
        self.waits
            .iter()
            .find(|(n, _)| *n == lane)
            .map_or(Duration::ZERO, |&(_, waited)| waited)
    }

    fn add_wait(&mut self, lane: u64, wait: Duration) -> Duration {
        if let Some((_, waited)) = self.waits.iter_mut().find(|(n, _)| *n == lane) {
            *waited = waited.saturating_add(wait);
            return *waited;
        }
        if !wait.is_zero() {
            self.waits.push((lane, wait));
        }
        wait
    }

    /// `lane` sends stream data that it held.
    fn end_wait(&mut self, lane: u64) {
        self.waits.retain(|(n, _)| *n != lane);
    }

    /// Whether the gate holds the data of `lane`: it is closed, and the
    /// lane's delay has not reached `max`.
    fn held(&self, lane: u64, now: Instant, us: u64, max: Duration) -> bool {
        self.closed(now, us) && self.waited(lane) < max
    }
}

impl Shaping {
    /// `H_p`: the longest the next pause may
    /// last; zero when none may or nothing bounds one.
    pub(super) fn hold_bound(&self) -> Duration {
        self.rules.max_added_delay
    }

    /// `H_p` of `pipe`: [`Self::hold_bound`] for a
    /// pipe whose shaper plans its records, zero for any other.
    pub(super) fn probe_hold(&self, pipe: u64) -> Duration {
        let planned = self.index(pipe).is_some_and(|i| {
            let p = &self.pipes[i];
            p.shaper.is_some() && p.caps.contains(Caps::PLAN)
        });
        if planned {
            self.hold_bound()
        } else {
            Duration::ZERO
        }
    }

    pub(super) fn new(rules: Rules, accounts: Accounts, base: Instant, now: Instant) -> Self {
        Self {
            held_records: BTreeMap::new(),
            factory: None,
            generation: 0,
            next_instance: 0,
            rules,
            accounts,
            last_us: u64::try_from(now.saturating_duration_since(base).as_micros())
                .unwrap_or(u64::MAX),
            stats: Stats::default(),
            injection_counts: InjectionStats::default(),
            pipe_record_splits: BTreeMap::new(),
            pipe_injection_counts: BTreeMap::new(),
            pipes: Vec::new(),
            base,
            batch: 0,
            feedback: VecDeque::new(),
            reports: Vec::new(),
            initial_wire: BTreeMap::new(),
            lent: None,
        }
    }

    /// Puts the budget and the local limits in force, `None`: shaping is disabled; the
    /// accounts continue by name.
    fn set_limits(&mut self, budget: Option<&Budget>, local: &Limits, now: Instant) {
        let limits = rules_in_force(budget, local);
        self.rules = limits;
        for held in self.held_records.values_mut() {
            let cap = later(held.selected, limits.max_added_delay);
            for delivery in &mut held.deliveries {
                delivery.due = delivery.due.min(cap);
            }
        }
        let at = self.at(now);
        self.accounts.install(at, budget, local);
        for i in 0..self.pipes.len() {
            let p = &mut self.pipes[i];
            if limits.no_pause {
                p.hold = None;
                p.rate_asked = 0;
                p.bucket = TokenBucket::default();
                p.gates += 1;
            }
            if let Some((start, until)) = p.delay_start.zip(p.delay_until) {
                let delay = bounded_delay(
                    limits,
                    until.saturating_duration_since(start),
                    p.delay_prior,
                );
                p.delay_until = Some(now.min(until).max(later(start, delay)));
            }
            if limits.no_padding
                && let Some(plan) = &mut p.plan
            {
                plan.pad_to = 0;
                plan.pad_multiple = 0;
                plan.pad = 0;
            }
        }
    }

    /// The session clock as last seen.
    const fn account_now(&self) -> u64 {
        self.last_us
    }

    /// `now` on the clocks of the accounts.
    fn at(&self, now: Instant) -> At {
        let since = now.saturating_duration_since(self.base);
        At {
            us: u64::try_from(since.as_micros()).unwrap_or(u64::MAX),
            second: since.as_secs(),
        }
    }

    const fn at_us(us: u64) -> At {
        At {
            us,
            second: us / 1_000_000,
        }
    }

    /// The session's readings at `us`.
    /// The session's readings at `us`, its accounts as the shaper of `pipe` reads them.
    fn meters(&self, pipe: u64, us: u64) -> Meters {
        let mut m = account_meters(&self.accounts, pipe, Self::at_us(us));
        m.stall_spent = u64::try_from(self.stats.stall_spent.as_micros()).unwrap_or(u64::MAX);
        m
    }

    /// The readings of the shaper of the pipe at `i` at `us`.
    fn pipe_meters(&self, i: usize, us: u64) -> Meters {
        let mut meters = self.meters(self.pipes[i].pipe, us);
        let observation = &self.pipes[i].observation;
        meters.wire_out = observation.wire;
        meters.window_out = observation
            .windows
            .get(&0)
            .map_or(observation.wire, |w| w.proved);
        if !observation.windows.is_empty() {
            meters = meters.with_windows(
                observation
                    .windows
                    .values()
                    .map(|w| (w.key, w.proved))
                    .collect::<Vec<_>>(),
            );
        }
        meters
    }

    fn micros(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.base).as_micros()).unwrap_or(u64::MAX)
    }

    /// The instant of time `t` of the session clock.
    fn instant(&self, t: u64) -> Instant {
        later(self.base, Duration::from_micros(t))
    }

    fn index(&self, pipe: u64) -> Option<usize> {
        self.pipes.iter().position(|p| p.pipe == pipe)
    }

    /// The index of `pipe`'s active state, installing the factory's
    /// instance when it has none of the current generation.
    pub(super) fn active(
        &mut self,
        shaped: &ShapedPipe,
        now: Instant,
        record: usize,
    ) -> Option<usize> {
        let pipe = shaped.id.0;
        let i = match self.index(pipe) {
            Some(i) if self.pipes[i].generation == self.generation => i,
            _ => {
                let x = self.factory.clone().and_then(|f| {
                    catch_unwind(AssertUnwindSafe(|| f.shaper(shaped))).unwrap_or_else(|_| {
                        self.stats.faults += 1;
                        None
                    })
                });
                self.install(pipe, x, now, record)
            }
        };
        self.pipes[i].shaper.is_some().then_some(i)
    }

    fn adjudicate(
        &mut self,
        i: usize,
        request: Injection,
        now: u64,
        result: Result<CoverWrite, RuntimeReason>,
        cost: usize,
    ) {
        let pipe = &self.pipes[i];
        let mut event = Event::new(EventKind::InjectionRejected, PipeId(pipe.pipe), now);
        event.request_id = request.id;
        event.request_owner = Some(request.owner);
        match result {
            Ok(write) => {
                self.stats.injection_accepted_bytes = self
                    .stats
                    .injection_accepted_bytes
                    .saturating_add(write.len as u64);
                event.kind = EventKind::InjectionAccepted;
                event.len = write.len;
                event.wire_cost = cost;
            }
            Err(reason) => {
                event.reason = Some(reason);
                if reason != RuntimeReason::TargetMet {
                    let count = &mut self.stats.runtime_reasons[reason as usize];
                    *count = count.saturating_add(1);
                }
            }
        }
        if event.reason != Some(RuntimeReason::Cancelled) {
            self.injection_counts.record(event.reason);
            self.pipe_injection_counts
                .entry(pipe.pipe)
                .or_default()
                .record(event.reason);
        }
        self.feedback.push_back((pipe.instance, event.clone()));
        self.reports.push(event);
    }

    fn release_frozen(&mut self, i: usize, now: u64) {
        if let Some(cover) = self.pipes[i].frozen.take() {
            self.accounts.release(cover.reserved, Self::at_us(now));
        }
    }

    fn reject_pending(&mut self, i: usize, now: u64, reason: RuntimeReason) {
        self.release_frozen(i, now);
        let pipe = &mut self.pipes[i];
        if let Some(request) = pipe.inject.take() {
            pipe.inject_merge = None;
            self.adjudicate(i, request, now, Err(reason), 0);
        }
    }

    fn end_stream_cover(&mut self, stream: u64, now: Instant) {
        let us = self.micros(now);
        for i in 0..self.pipes.len() {
            if self.pipes[i]
                .inject
                .is_some_and(|r| r.stream_id == Some(stream))
            {
                self.reject_pending(i, us, RuntimeReason::ClippedRoom);
            }
        }
    }

    fn dispatch_feedback(&mut self, record: usize) {
        for _ in 0..self.feedback.len() {
            let (instance, event) = self.feedback.pop_front().expect("feedback snapshot");
            if event.request_id != 0
                && let Some(i) = self.index(event.pipe.0)
                && self.pipes[i].instance == instance
                && self.pipes[i].generation == self.generation
            {
                self.event(i, event, record);
            }
        }
    }

    fn install(
        &mut self,
        pipe: u64,
        x: Option<Box<dyn Shaper>>,
        now: Instant,
        record: usize,
    ) -> usize {
        if let Some(held) = self.held_records.get_mut(&pipe) {
            for delivery in &mut held.deliveries {
                delivery.due = delivery.due.min(now);
            }
        }
        let i = if let Some(i) = self.index(pipe) {
            self.release_frozen(i, self.micros(now));
            let e = Event::new(EventKind::Replaced, PipeId(pipe), self.micros(now));
            self.event(i, e, record);
            let p = &self.pipes[i];
            let carried = p.delay_prior.saturating_add(p.record_wait);
            // The observation belongs to the attachment: a replaced policy starts its own
            // windows on the same wire counter.
            let previous =
                std::mem::replace(&mut self.pipes[i], PipeShape::new(pipe, self.generation));
            self.pipes[i].observation.wire = previous.observation.wire;
            self.pipes[i].waits = previous.waits;
            self.pipes[i].delay_prior = carried;
            i
        } else {
            self.pipes.push(PipeShape::new(pipe, self.generation));
            let at = self.at(now);
            self.accounts.attach(pipe, at);
            self.pipes.len() - 1
        };
        self.next_instance = self.next_instance.wrapping_add(1);
        self.pipes[i].instance = self.next_instance;
        if let Some(bytes) = self.initial_wire.remove(&pipe) {
            self.pipes[i].observation.wire = bytes;
        }
        let Some(x) = x else {
            return i;
        };
        self.pipes[i].shaper = Some(x);
        let mut caps = Caps::NONE;
        if self.call(i, |x| caps = x.capabilities()) {
            self.pipes[i].caps = caps;
            let e = Event::new(EventKind::Start, PipeId(pipe), self.micros(now));
            self.event(i, e, record);
        }
        i
    }

    // An intervening VM entry observes the irrevocable first plan. A later
    // optional suffix starts a cursor from the resulting event state.
    fn finish_cursor(&mut self, i: usize, accepted: usize) {
        if std::mem::take(&mut self.pipes[i].cursor_open) {
            self.call(i, |x| x.finish_records(accepted));
        }
    }

    /// Runs the instance; a panic ends shaping of the pipe.
    fn call(&mut self, i: usize, f: impl FnOnce(&mut dyn Shaper)) -> bool {
        let Some(x) = self.pipes[i].shaper.as_deref_mut() else {
            return false;
        };
        if catch_unwind(AssertUnwindSafe(|| f(x))).is_ok() {
            return true;
        }
        self.stats.faults += 1;
        let now = self.instant(self.account_now());
        self.stop(i, false, now);
        false
    }

    fn stop(&mut self, i: usize, notify: bool, now: Instant) {
        let p = &self.pipes[i];
        if p.shaper.is_none() {
            return;
        }
        let pipe = p.pipe;
        if notify {
            self.finish_cursor(i, 1);
            let e = Event::new(EventKind::Stopped, PipeId(pipe), self.micros(now));
            self.call(i, |x| x.on_event(&e, &mut Effects::default()));
        }
        let (pipe, generation) = (self.pipes[i].pipe, self.pipes[i].generation);
        self.release_frozen(i, self.micros(now));
        let previous = std::mem::replace(&mut self.pipes[i], PipeShape::new(pipe, generation));
        self.pipes[i].observation = previous.observation;
        self.pipes[i].instance = previous.instance;
    }

    /// Delivers a notification and applies the answer.
    fn event(&mut self, i: usize, mut e: Event, record: usize) {
        self.finish_cursor(
            i,
            usize::from(!matches!(
                e.kind,
                EventKind::Replaced | EventKind::PipeFailed
            )),
        );
        self.last_us = self.last_us.max(e.now);
        if self.pipes[i].caps.contains(Caps::BUDGET) {
            e.meters = self.pipe_meters(i, e.now);
        }
        let mut r = Effects::default();
        if self.call(i, |x| x.on_event(&e, &mut r)) {
            if e.kind.may_inject() {
                self.apply(i, &r, self.instant(e.now), record, Some(&e));
            } else {
                self.transfer(i, e.now, &r);
            }
        }
    }

    /// Executes the transfers of the entry that just ran, in order.
    fn transfer(&mut self, i: usize, us: u64, r: &Effects) {
        let pipe = self.pipes[i].pipe;
        for transfer in &r.transfers {
            self.accounts.transfer(pipe, transfer, Self::at_us(us));
        }
    }

    fn apply(
        &mut self,
        i: usize,
        r: &Effects,
        now: Instant,
        record: usize,
        origin: Option<&Event>,
    ) {
        let us = self.micros(now);
        self.transfer(i, us, r);
        if r.stop {
            self.stop(i, true, now);
            return;
        }
        let mut next = r.inject;
        if let Some(Some(mut request)) = next {
            if request.place == Placement::MergeStreamFirstFrame {
                let opening = origin.filter(|e| e.kind == EventKind::StreamOpen);
                if opening.is_some_and(|e| e.peer_uni) {
                    next = None;
                } else {
                    request.stream_id = opening.and_then(|e| e.stream);
                    next = Some(Some(request));
                }
            } else {
                request.stream_id = None;
                next = Some(Some(request));
            }
        }
        let pipe = &mut self.pipes[i];
        for &window in &r.reset {
            pipe.observation.reset(window);
        }
        let reset = pipe.inject.is_some_and(|r| {
            if let InjectionAmount::To { window, .. } = r.amount {
                pipe.observation
                    .windows
                    .get(&window.owner)
                    .is_some_and(|w| w.key != window)
            } else {
                false
            }
        });
        if reset || next.is_some() {
            let reason = if reset {
                RuntimeReason::Cancelled
            } else {
                RuntimeReason::ClippedRoom
            };
            self.reject_pending(i, us, reason);
        }
        let p = &mut self.pipes[i];
        if let Some(Some(request)) = next {
            p.inject = Some(request);
            if request.place == Placement::MergeStreamFirstFrame && request.stream_id.is_none() {
                self.reject_pending(i, us, RuntimeReason::ClippedRoom);
            }
        }
        let p = &mut self.pipes[i];
        if let Some(wake) = r.wake {
            p.wake = wake;
        }
        if let Some(w) = r.weight.filter(|w| *w > 0) {
            p.weight = Some(w);
        }
        if let Some(g) = r.gate.filter(|_| !self.rules.no_pause) {
            let (burst, raised) = burst_floor(g.burst, record as u64);
            let rate = g.rate.min(MAX_ACCOUNT_RATE);
            let bound = self.rules.max_added_delay;
            let p = &mut self.pipes[i];
            let rated = p.rate_asked != rate || p.bucket.burst != burst.cast_signed();
            let until = later(now, Duration::from_micros(g.pause_until.saturating_sub(us)));
            let from = p.hold.map_or(now, |hold| hold.max(now));
            let paused = until > from;
            if paused {
                p.hold = Some(until);
                // No lane waits longer than the bound.
                if until.saturating_duration_since(from) > bound {
                    self.stats.clamped += 1;
                    self.stats.runtime_reasons[RuntimeReason::PolicyDeadline as usize] += 1;
                }
            }
            if rated {
                if raised && rate != 0 {
                    self.stats.clamped += 1;
                }
                p.rate_asked = rate;
                p.bucket.burst = burst.cast_signed();
                p.bucket.rate = rate;
                p.bucket.reset(us);
            }
            if paused || rated {
                p.gates += 1;
            }
        }
    }

    /// Bounds a pause by the limits; returns its end.
    fn pause(&mut self, asked: Duration, now: Instant, prior: Duration) -> Option<Instant> {
        let delay = bounded_delay(self.rules, asked, prior);
        if delay < asked {
            self.stats.clamped += 1;
            self.stats.runtime_reasons[RuntimeReason::PolicyDeadline as usize] += 1;
        }
        (!delay.is_zero()).then(|| later(now, delay))
    }

    /// Whether the gate of `pipe` holds the data of `lane`.
    pub(super) fn held(&self, pipe: u64, lane: u64, now: Instant) -> bool {
        let us = self.micros(now);
        self.index(pipe)
            .is_some_and(|i| self.pipes[i].held(lane, now, us, self.rules.max_added_delay))
    }

    fn closed(&self, i: usize, now: Instant) -> bool {
        !self.rules.max_added_delay.is_zero() && self.pipes[i].closed(now, self.micros(now))
    }

    /// Whether the gate of `pipe` holds the data of every lane.
    fn holds_all(&self, pipe: u64, now: Instant) -> bool {
        let max = self.rules.max_added_delay;
        self.index(pipe).is_some_and(|i| {
            self.closed(i, now) && self.pipes[i].waits.iter().all(|&(_, waited)| waited < max)
        })
    }

    pub(super) fn delayed(&self, pipe: u64, now: Instant, ack: Option<Instant>) -> bool {
        self.index(pipe)
            .is_some_and(|i| self.pipes[i].delayed(now, ack))
    }

    pub(super) fn blocks_probe(&self, core: &SessionCore, pipe: u64) -> bool {
        self.held_records.contains_key(&pipe) || self.record_delayed(core, pipe)
    }

    fn record_delayed(&self, core: &SessionCore, pipe: u64) -> bool {
        self.delayed(pipe, core.now, core.ack_release(pipe))
            && !core.record_flow_budget(pipe).is_zero()
            && !core.lane_released(self, pipe)
    }

    /// Whether `pipe` has an injection due.
    pub(super) fn inject_due(&self, pipe: u64, now: Instant) -> bool {
        self.index(pipe).is_some_and(|i| {
            self.pipes[i].inject.is_some_and(|r| {
                r.not_before <= self.micros(now)
                    && matches!(
                        r.place,
                        Placement::Standalone | Placement::MergeOpportunistic
                    )
            })
        })
    }

    /// When the gate lets `lane` write: when it opens, or when the lane's
    /// delay is used up.
    fn release(&self, i: usize, lane: u64, now: Instant) -> Instant {
        let left = self
            .rules
            .max_added_delay
            .saturating_sub(self.pipes[i].waited(lane));
        self.opens(i, now).min(later(now, left))
    }

    /// When the gate opens for every lane.
    fn opens(&self, i: usize, now: Instant) -> Instant {
        let p = &self.pipes[i];
        let mut t = p.hold.unwrap_or(now);
        let us = self.micros(now);
        let b = p.bucket_at(us);
        if b.rate > 0 && b.held() {
            let at = b
                .release()
                .map_or_else(|| later(now, Duration::MAX), |x| self.instant(x));
            t = t.max(at);
        }
        t.max(now)
    }

    fn share(&self, pipe: u64) -> Share {
        let p = self.index(pipe).map(|i| &self.pipes[i]);
        p.filter(|p| p.shaper.is_some())
            .map_or_else(Share::default, |p| Share {
                shaped: true,
                weight: p.weight,
            })
    }

    /// Stream data room of a batch of `lane` by the gate (`None`:
    /// unbounded).
    fn room(&mut self, i: usize, lane: u64, now: Instant) -> Option<u64> {
        let us = self.micros(now);
        let bound = self.rules.max_added_delay;
        let p = &mut self.pipes[i];
        let waited = p.waited(lane);
        p.bucket.fill(us);
        if p.closed(now, us) {
            return (waited < bound).then_some(0);
        }
        p.hold = None;
        (p.bucket.rate != 0).then_some(p.bucket.tokens.max(0).cast_unsigned())
    }

    /// The earliest shaping deadline but those of the gates; `ack` the
    /// deadline of a `PIPE_ACK` a pipe's next record carries.
    pub(super) fn deadline(
        &self,
        now: Instant,
        ack: impl Fn(u64) -> Option<Instant>,
    ) -> Option<Instant> {
        let mut t = (!self.feedback.is_empty()).then_some(now);
        let mut at = |x: Instant| t = Some(t.map_or(x, |t| t.min(x)));
        let us = self.micros(now);
        for p in self.pipes.iter().filter(|p| p.shaper.is_some()) {
            if let Some(x) = p.wake {
                at(self.instant(x));
            }
            if let Some(x) = p.inject.filter(|r| {
                r.not_before > us
                    && (matches!(
                        r.place,
                        Placement::Standalone | Placement::MergeOpportunistic
                    ) || CoverAdmission::decide(*r, &p.observation, None)
                        == Err(RuntimeReason::TargetMet))
            }) {
                at(self.instant(x.not_before));
            }
            if let Some(until) = p.delay_until.filter(|_| p.plan.is_some()) {
                // Exactly: the delayed record goes at its time, or at the
                // deadline of the PIPE_ACK it carries.
                let ack = ack(p.pipe);
                if p.delayed(now, ack) {
                    at(ack.map_or(until, |a| a.min(until)));
                }
            }
        }
        t
    }

    /// Sends the wakes due in this turn.
    pub(super) fn timeout(&mut self, now: Instant, record: usize) {
        let t = self.micros(now);
        for i in 0..self.pipes.len() {
            let p = &self.pipes[i];
            if p.shaper.is_some() && p.wake.is_some_and(|w| w <= t) {
                let pipe = p.pipe;
                self.pipes[i].wake = None;
                self.event(i, Event::new(EventKind::Timer, PipeId(pipe), t), record);
            }
        }
    }

    fn due_target(pipe: &PipeShape, now: u64) -> bool {
        pipe.inject.is_some_and(|r| {
            r.not_before <= now
                && CoverAdmission::decide(r, &pipe.observation, None)
                    == Err(RuntimeReason::TargetMet)
        })
    }

    fn due_targets(&mut self, now: Instant, eligible: impl Fn(u64) -> bool) {
        let us = self.micros(now);
        for i in 0..self.pipes.len() {
            let p = &self.pipes[i];
            if eligible(p.pipe) && Self::due_target(p, us) {
                self.reject_pending(i, us, RuntimeReason::TargetMet);
            }
        }
    }

    /// Delivers an event to every pipe whose instance asked for `cap`.
    pub(super) fn broadcast(&mut self, cap: Caps, e: &Event, record: usize) {
        for i in 0..self.pipes.len() {
            let p = &self.pipes[i];
            if p.shaper.is_some() && p.caps.contains(cap) {
                let mut e = e.clone();
                e.pipe = PipeId(p.pipe);
                self.event(i, e, record);
            }
        }
    }

    /// Ends shaping of a pipe: its outbound direction failed
    /// ([`EventKind::PipeFailed`]) or it was retired ([`EventKind::Stopped`]).
    /// The one place a pipe's shaping state goes.
    pub(super) fn pipe_ended(&mut self, pipe: u64, kind: EventKind, now: Instant) {
        if let Some(i) = self.index(pipe) {
            let e = Event::new(kind, PipeId(pipe), self.micros(now));
            self.event(i, e, 0);
            self.release_frozen(i, self.micros(now));
            self.pipes.remove(i);
        }
        let at = self.at(now);
        end_attachment(&mut self.accounts, pipe, kind, at);
        self.initial_wire.remove(&pipe);
    }
}

/// The outbound attachment of `pipe` failed ([`EventKind::PipeFailed`]): its balances are
/// void; or it was retired ([`EventKind::Stopped`]): its readings stay the session's.
fn end_attachment(accounts: &mut Accounts, pipe: u64, kind: EventKind, at: At) {
    if kind == EventKind::Stopped {
        accounts.retire(pipe, at);
    } else {
        accounts.end(pipe, at);
    }
}

/// The shaping state lent to a batch.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about the batch and its next record"
)]
pub(super) struct ShapeTx {
    pub(super) s: Box<Shaping>,
    /// The increments the batch reserved, in dispatch order.
    payment: Payment,
    /// The last unit of `payment` is the plan increment of the record or split group still
    /// open: what its plans add next joins it.
    unit_open: bool,
    /// The records of an accepted split group that have not ended.
    group_records: usize,
    /// The charge of that group: its first plan's.
    group_pays: Option<Pays>,
    /// The charge of the plan whose Flush waits for the next record.
    flush_charge: Option<ChargeId>,
    /// The effective `MaxLen`, retained through padding and cover placement.
    merge_max: usize,
    i: usize,
    pipe: u64,
    lane: u64,
    now: Instant,
    /// The carrier's write overhead.
    overhead: usize,
    /// The deadline of a `PIPE_ACK` the batch's records carry: a shaping
    /// delay ends there.
    ack: Option<Instant>,
    /// What the datagrams of lane 0 may still wait. `None`: a lane has waited
    /// long enough, and no record of the batch is delayed.
    pub(super) datagram_delay_left: Option<Duration>,
    /// A datagram opens the next record.
    pub(super) opens_datagram: bool,
    /// Stream data room by the gate; `None`: unbounded.
    pub(super) room: Option<u64>,
    /// Stream data bytes written.
    pub(super) spent: u64,
    /// Stream data waits for the rest of the batch.
    pub(super) data_held: bool,
    /// The record that opens next waits for its plan's delay: the batch
    /// takes nothing more.
    pub(super) delayed: bool,
    /// The pipe's gate count the room is of.
    gates: u64,
    /// `spent` when the gate the room is of was applied in the batch.
    gate_spent: u64,
    other_first_frames: Vec<(usize, Injection)>,
}

/// The readings of `accounts` as the shaper of `pipe` reads them at `at`.
fn account_meters(accounts: &Accounts, pipe: u64, at: At) -> Meters {
    let mut readings: Vec<AccountMeter> = Vec::new();
    accounts.meters(pipe, at, &mut readings);
    Meters::new(accounts.earned()).with_accounts(readings)
}

/// `now + d` for a duration of a shaper, of any size: one beyond the clock's
/// range is a time that does not come in the life of a session.
pub(super) fn later(now: Instant, d: Duration) -> Instant {
    const FAR: Duration = Duration::from_secs(1 << 32);
    now.checked_add(d)
        .or_else(|| now.checked_add(FAR))
        .unwrap_or(now)
}

pub(super) fn bounded_delay(limits: Rules, asked: Duration, prior: Duration) -> Duration {
    asked.min(limits.max_added_delay.saturating_sub(prior))
}

/// The switches and delay bound in force; a disabled direction takes no plans.
pub(super) fn rules_in_force(budget: Option<&Budget>, local: &Limits) -> Rules {
    budget.map_or(
        Rules {
            no_padding: true,
            no_injection: true,
            no_pause: true,
            max_added_delay: Duration::ZERO,
        },
        |budget| local.rules_under(budget),
    )
}

pub(super) struct CoverOutcome {
    request: Injection,
    paid: Option<CoverPayment>,
    reason: Option<RuntimeReason>,
}

impl ShapeTx {
    fn at(&self) -> At {
        self.s.at(self.now)
    }

    /// The charge the planned record pays under: within a split group the group's.
    fn record_pays(&self) -> Option<Pays> {
        if self.group_records != 0 {
            return self.group_pays;
        }
        self.s
            .accounts
            .pays(UnitClass::Record, self.planned().and_then(|p| p.charge))
    }

    /// What the planned record's charge admits now.
    fn extra_room(&self) -> u64 {
        self.record_pays()
            .map_or(0, |pays| self.s.accounts.room(self.pipe, pays, self.at()))
    }

    /// Reserves what the plans of the open record or split group add; returns the bytes
    /// admitted.
    fn admit_record(&mut self, pays: Option<Pays>, ask: Ask) -> u64 {
        let before = self.payment.units();
        let at = self.at();
        let ask = ask.extending(self.unit_open);
        let taken = self
            .s
            .accounts
            .admit(&mut self.payment, self.pipe, pays, ask, at);
        self.unit_open |= self.payment.units() > before;
        taken
    }

    /// Reserves a unit of its own: the cost of a cover or of a Flush envelope.
    fn admit_unit(&mut self, pays: Option<Pays>, cost: u64) -> bool {
        let at = self.at();
        self.unit_open = false;
        self.s
            .accounts
            .admit(&mut self.payment, self.pipe, pays, Ask::whole(cost), at)
            == cost
    }

    /// The increments the batch reserved.
    pub(super) fn take_payment(&mut self) -> Payment {
        self.unit_open = false;
        std::mem::take(&mut self.payment)
    }

    /// Plans the record that opens next, the first of a carrier write call
    /// when `write_start`; returns its largest frames length.
    pub(super) fn prep(&mut self, limit: usize, write_start: bool, size_field: bool) -> usize {
        let i = self.i;
        if self.s.pipes[i].shaper.is_none() {
            return limit;
        }
        let wire = self.wire(write_start, size_field);
        self.s.pipes[i].wire = wire;
        if self.planned().is_none() {
            let mut plan = RecordPlan::default();
            if self.s.pipes[i].caps.contains(Caps::PLAN) {
                let view = self.view(limit, write_start);
                if !self.s.call(i, |shaper| {
                    shaper.begin_records();
                    plan = shaper.sample_record(&view);
                }) {
                    return limit;
                }
                self.s.pipes[i].cursor_open = true;
            }
            self.install_plan(limit, wire, plan);
        } else if let Some(plan) = &mut self.s.pipes[i].plan {
            let (cap, _) = wire.frames_max(plan);
            self.merge_max = if cap == 0 { limit } else { limit.min(cap) };
        }
        if self.s.pipes[i].delayed(self.now, self.ack) {
            self.delayed = true;
        }
        limit
    }

    fn view(&self, limit: usize, write_start: bool) -> RecordView {
        let p = &self.s.pipes[self.i];
        let now = self.s.micros(self.now);
        let mut v = RecordView::new(PipeId(self.pipe), self.lane, p.seq, limit, now)
            .with_write_start(write_start);
        if p.caps.contains(Caps::BUDGET) {
            v = v.with_meters(self.s.pipe_meters(self.i, now));
        }
        v
    }

    pub(super) fn wire(&self, start: bool, size_field: bool) -> RecordWire {
        RecordWire {
            size_field,
            overhead: if start { self.overhead } else { 0 },
        }
    }

    pub(super) fn install_plan(&mut self, limit: usize, wire: RecordWire, mut plan: RecordPlan) {
        let i = self.i;
        let now = self.now;
        let s = &mut *self.s;
        if s.pipes[i].shaper.is_none() {
            self.merge_max = limit;
            return;
        }
        s.pipes[i].wire = wire;
        if s.rules.no_padding && (plan.pad_to | plan.pad_multiple | plan.pad) != 0 {
            plan.pad_to = 0;
            plan.pad_multiple = 0;
            plan.pad = 0;
            s.stats.clamped += 1;
        }
        // No padding target goes beyond a record, so that the padding
        // arithmetic cannot overflow.
        let most = wire.wire(limit);
        for (f, m) in [
            (&mut plan.pad_to, most),
            (&mut plan.pad_multiple, most),
            (&mut plan.pad, limit),
        ] {
            if *f > m {
                *f = m;
                s.stats.clamped += 1;
            }
        }
        let (split_limit, clamped) = wire.frames_max(&mut plan);
        self.merge_max = if split_limit == 0 {
            limit
        } else {
            limit.min(split_limit)
        };
        s.stats.clamped += u64::from(clamped);
        let effects = std::mem::take(&mut plan.effects);
        let delay = plan.delay;
        s.pipes[i].plan = Some(plan);
        if !effects.is_empty() {
            s.apply(i, &effects, now, limit, None);
            self.regate();
            if self.s.pipes[i].shaper.is_none() {
                return;
            }
        }
        let s = &mut *self.s;
        let lane = (!self.opens_datagram).then_some(self.lane);
        // A lane that sent data in this batch waits anew.
        let waited = lane
            .filter(|_| self.spent == 0)
            .map_or(Duration::ZERO, |lane| s.pipes[i].waited(lane));
        let prior = s.pipes[i].delay_prior.max(waited);
        let bounded = delay.min(self.datagram_delay_left.unwrap_or_default());
        if bounded < delay {
            s.stats.clamped += 1;
            s.stats.runtime_reasons[RuntimeReason::PolicyDeadline as usize] += 1;
        }
        s.pipes[i].delay_until = s.pause(bounded, now, prior);
        s.pipes[i].delay_prior = prior;
        s.pipes[i].delay_start = s.pipes[i].delay_until.map(|_| now);
        s.pipes[i].delay_lane = lane;
    }

    /// After a gate was applied during the batch (by a plan or an event), the stream data room is
    /// the new gate's: from its full bucket, which pays only for the data written after it.
    fn regate(&mut self) {
        let gates = self.s.pipes[self.i].gates;
        if gates == self.gates {
            return;
        }
        self.gates = gates;
        self.gate_spent = self.spent;
        if self.spent > 0 {
            self.s.pipes[self.i].end_wait(self.lane);
        }
        self.room = self.s.room(self.i, self.lane, self.now);
        self.data_held = self.room == Some(0);
    }

    pub(super) fn has_plan(&self) -> bool {
        self.planned().is_some()
    }

    pub(super) fn splitting(&self) -> bool {
        self.planned().is_some_and(|p| p.max_len != 0 || p.flush)
    }

    pub(super) fn flush_requested(&self) -> bool {
        self.planned().is_some_and(|p| p.flush)
    }

    pub(super) fn record_selection(
        &mut self,
        limit: usize,
        select: impl FnOnce(
            &RecordPlan,
            RecordView,
            usize,
            u64,
            Duration,
            &mut dyn FnMut(&RecordView) -> RecordPlan,
        ) -> usize,
    ) -> bool {
        let Some(mut plan) = self.planned().cloned() else {
            return false;
        };
        plan.max_len = self.merge_max;
        let view = self.view(limit, false);
        let room = self.extra_room();
        let overhead = self.overhead;
        let delay = self
            .s
            .rules
            .max_added_delay
            .saturating_sub(self.s.pipes[self.i].delay_prior + self.s.pipes[self.i].record_wait)
            .min(self.datagram_delay_left.unwrap_or_default())
            .min(self.ack.map_or(Duration::MAX, |deadline| {
                deadline.saturating_duration_since(self.now)
            }));
        let first = std::mem::take(&mut self.s.pipes[self.i].cursor_open);
        self.s.call(self.i, |x| {
            if !first {
                x.begin_records();
            }
            let extra = select(&plan, view, overhead, room, delay, &mut |view| {
                x.sample_record(view)
            });
            x.finish_records(usize::from(first) + extra);
        })
    }

    /// Counts `count` optional boundaries of `cost` bytes: those of a split group
    /// (`group`), which pays as one increment under its first plan's charge, its framing
    /// admitted whole before the padding of its records, or the envelope of a Flush, which
    /// the plan that asked for it pays. Returns whether the boundaries were `accept`ed and
    /// paid for.
    pub(super) fn account_splits(
        &mut self,
        count: usize,
        cost: usize,
        accept: bool,
        group: bool,
    ) -> bool {
        let flush = self.flush_charge.take();
        let accept = accept
            && if group {
                let pays = self.record_pays();
                self.unit_open = false;
                let admitted = self.admit_record(pays, Ask::whole(cost as u64)) == cost as u64;
                if admitted {
                    self.group_records = count + 1;
                    self.group_pays = pays;
                }
                admitted
            } else {
                let pays = self.s.accounts.pays(UnitClass::Record, flush);
                self.admit_unit(pays, cost as u64)
            };
        let counts = self.s.pipe_record_splits.entry(self.pipe).or_default();
        let (pipe, total) = if accept {
            (&mut counts.0, &mut self.s.stats.record_splits)
        } else {
            (
                &mut counts.1,
                &mut self.s.stats.record_split_rejected_overhead_limit,
            )
        };
        *pipe = pipe.saturating_add(count as u64);
        *total = total.saturating_add(count as u64);
        accept
    }

    pub(super) fn release_at(&self, delay: Duration) -> Instant {
        let end = later(self.now, delay);
        self.ack.map_or(end, |ack| end.min(ack).max(self.now))
    }

    pub(super) fn flush_affordable(&self) -> bool {
        self.s
            .accounts
            .pays(UnitClass::Record, self.flush_charge)
            .is_some_and(|pays| {
                self.s.accounts.room(self.pipe, pays, self.at()) >= self.overhead as u64
            })
    }

    pub(super) fn split_write_overhead(&self) -> usize {
        self.overhead
    }

    fn planned(&self) -> Option<&RecordPlan> {
        self.s.pipes[self.i].plan.as_ref()
    }

    /// The PADDING the plan adds to a record of `n` frames bytes.
    fn padding_for(&self, n: usize) -> usize {
        let Some(p) = self.planned() else {
            return 0;
        };
        let s = &self.s.pipes[self.i];
        s.wire.frames(n, p) - n
    }

    /// A report can use the remaining allowance and displace planned padding.
    pub(super) fn peer_quality_room(&self, body: usize) -> usize {
        let wire = self.s.pipes[self.i].wire;
        let budget = crate::util::usize_sat(self.extra_room());
        wire.frames_within(wire.wire(body).saturating_add(budget))
            .saturating_sub(body)
    }

    pub(super) fn spend_peer_quality(&mut self, body: usize, len: usize) {
        let wire = self.s.pipes[self.i].wire;
        let extra = (wire.wire(body + len) - wire.wire(body)) as u64;
        self.admit_record(self.record_pays(), Ask::upto(extra));
    }

    /// Closes the plan of a record that is ending with `len` frames bytes
    /// and `avail` bytes of room; returns the PADDING to add.
    pub(super) fn end_record(&mut self, len: usize, avail: usize, report_bytes: usize) -> usize {
        if self.planned().is_none() || len == 0 {
            return 0;
        }
        self.s.finish_cursor(self.i, 1);
        if self.planned().is_none() {
            return 0;
        }
        let want = self
            .padding_for(len - report_bytes)
            .saturating_sub(report_bytes);
        let pays = self.record_pays();
        let room = self.extra_room();
        let wire = self.s.pipes[self.i].wire;
        let base = wire.wire(len);
        let most = want.min(avail);
        let budget = crate::util::usize_sat(room).min(wire.wire(len + most) - base);
        let pad = most.min(
            wire.frames_within(base.saturating_add(budget))
                .saturating_sub(len),
        );
        let extra = wire.wire(len + pad) - base;
        let clipped = wire.wire(len + most) - wire.wire(len + pad);
        self.admit_record(pays, Ask::upto(extra as u64).with_clipped(clipped as u64));
        self.group_records = self.group_records.saturating_sub(1);
        if self.group_records == 0 {
            self.unit_open = false;
        }
        let s = &mut *self.s;
        if pad < want {
            let reason = if pad < want.min(avail) {
                RuntimeReason::OverheadLimit
            } else {
                RuntimeReason::ClippedRoom
            };
            s.stats.clamped += 1;
            s.stats.runtime_reasons[reason as usize] += 1;
        }
        let p = &mut s.pipes[self.i];
        let plan = p.plan.take().expect("planned");
        p.delay_prior = Duration::ZERO;
        p.record_wait = Duration::ZERO;
        p.delay_start = None;
        p.delay_until = None;
        p.seq += 1;
        self.flush_charge = plan.charge.filter(|_| plan.flush);
        if plan.stop {
            self.s.stop(self.i, true, self.now);
            self.regate();
        }
        pad
    }
}

impl SessionCore {
    pub(super) fn note_join_delay(&mut self, delay: Duration) {
        if !delay.is_zero() {
            let s = self.shaping();
            s.stats.max_added_delay = s.stats.max_added_delay.max(delay);
        }
    }

    /// The factory installed on every outbound pipe (the configured one or
    /// the last [`Self::set_shaper`]); `None`: no shaping.
    pub fn shaper(&self) -> Option<Arc<dyn Factory>> {
        self.shape.as_deref()?.factory.clone()
    }

    /// Installs `factory` on every outbound pipe under the built-in budget; `None` disables
    /// shaping and freezes every account, the local ones included. Handshakes and peer
    /// quality reports are not shaped while it is disabled. The accounts continue by name.
    pub fn set_shaper(
        &mut self,
        factory: Option<Arc<dyn Factory>>,
    ) -> Result<(), crate::InvalidConfig> {
        self.set_shaper_budgeted(factory, Budget::default())
    }

    /// Installs `factory` as [`Self::set_shaper`] does, under `budget`, one session's
    /// answer of a [`super::shaping::ShapingBudget`].
    pub fn set_shaper_budgeted(
        &mut self,
        factory: Option<Arc<dyn Factory>>,
        budget: Budget,
    ) -> Result<(), crate::InvalidConfig> {
        let local = self.shaping_limits();
        if let Some(factory) = &factory {
            budget.validate_under(&local)?;
            Self::validate_gate(
                factory.required_gate_wait(self.shape_preamble_bound()),
                local.rules_under(&budget),
            )?;
        }
        self.clear_native_plans();
        // Without a factory shaping is disabled: every account freezes.
        self.shape_budget = factory.as_ref().map(|_| Storage::Private(Box::new(budget)));
        self.shaping();
        self.install_limits(&local);
        self.install_shaper(factory);
        Ok(())
    }

    /// Puts `budget` in force without a shaper: joins and the carrier's own handshake pay
    /// under it.
    pub(super) fn install_budget(&mut self, budget: Budget) -> Result<(), crate::InvalidConfig> {
        let local = self.shaping_limits();
        budget.validate_under(&local)?;
        self.shape_budget = Some(Storage::Private(Box::new(budget)));
        self.install_limits(&local);
        Ok(())
    }

    /// Puts the budget and `local` in force; without a budget shaping is disabled and every
    /// account, local ones included, freezes.
    pub(super) fn install_limits(&mut self, local: &Limits) {
        let now = self.now;
        let at = self.shape_at();
        let budget = self.shape_budget.as_deref();
        match self.shape.as_deref_mut() {
            Some(s) => s.set_limits(budget, local, now),
            None => self.shape_accounts.install(at, budget, local),
        }
    }

    fn install_shaper(&mut self, factory: Option<Arc<dyn Factory>>) {
        let record = self.max_record();
        let now = self.now;
        let s = self.shaping();
        s.factory = factory;
        s.generation += 1;
        let pipes: Vec<ShapedPipe> = self
            .atts
            .iter()
            .filter(|a| a.out().is_some())
            .map(Attachment::shaped)
            .collect();
        let s = self.shape.as_deref_mut().expect("present");
        for p in pipes {
            s.active(&p, now, record);
        }
        self.channel_kick();
    }

    /// Replaces the session's local limits, tighter or looser; invalid ones change
    /// nothing. The accounts continue by name.
    pub fn set_shaping_limits(&mut self, limits: Limits) -> Result<(), crate::InvalidConfig> {
        limits.validate()?;
        if let Some(budget) = self.shape_budget.as_deref()
            && let Some(s) = self.shape.as_deref()
        {
            budget.validate_under(&limits)?;
            let effective = limits.rules_under(budget);
            let preamble = self.shape_preamble_bound();
            if let Some(factory) = &s.factory {
                Self::validate_gate(factory.required_gate_wait(preamble), effective)?;
            }
            for pipe in &s.pipes {
                if let Some(shaper) = &pipe.shaper {
                    Self::validate_gate(shaper.required_gate_wait(preamble), effective)?;
                }
            }
        }
        self.shaping();
        self.install_limits(&limits);
        Arc::make_mut(&mut self.config).shaping.limits = Some(Box::new(limits));
        self.constrain_native_flows();
        Ok(())
    }

    fn shape_preamble_bound(&self) -> u64 {
        // A peer can increase the advertised allowance at confirmation.
        self.config.max_preamble
    }

    fn validate_gate(required: Duration, limits: Rules) -> Result<(), crate::InvalidConfig> {
        if !limits.no_pause && required > limits.max_added_delay {
            return Err(crate::InvalidConfig::new(
                "shaping profile",
                "conflict: rate and burst cannot meet max_added_delay",
            ));
        }
        Ok(())
    }

    /// The session's local limits.
    pub fn shaping_limits(&self) -> Limits {
        self.config
            .shaping
            .limits
            .as_deref()
            .cloned()
            .unwrap_or_default()
    }

    /// The budget in force for the sending direction: the configured one, or the built-in
    /// one until another is installed; `None`: shaping is disabled.
    pub fn shaping_budget(&self) -> Option<Budget> {
        self.shape_budget.as_deref().cloned()
    }

    /// Whether shaping is enabled on the sending direction: a session starts with the
    /// built-in budget, and only [`Self::set_shaper`] with no factory disables it.
    pub(super) fn shaping_enabled(&self) -> bool {
        self.shape_budget.is_some()
    }

    /// The switches and the delay bound in force: the local limits under the budget.
    pub fn shaping_rules(&self) -> Rules {
        self.shape.as_deref().map_or_else(
            || {
                let local = self.config.shaping.limits.as_deref();
                let none = Limits::default();
                rules_in_force(self.shape_budget.as_deref(), local.unwrap_or(&none))
            },
            |s| s.rules,
        )
    }

    /// The session's readings at the last owner input.
    pub fn shaping_meters(&self) -> Meters {
        self.shaping_meters_at(self.now)
    }

    pub(crate) fn shaping_meters_at(&self, now: Instant) -> Meters {
        self.shape.as_deref().map_or_else(
            || {
                let mut meters = account_meters(&self.shape_accounts, 0, self.shape_at());
                let wire = self
                    .mp
                    .as_ref()
                    .and_then(|m| m.join_wire.as_ref()?.get(&0))
                    .filter(|w| w.active)
                    .map_or(0, |w| w.bytes);
                meters.wire_out = wire;
                meters.window_out = wire;
                meters
            },
            |s| {
                let us = s.micros(now.max(self.now));
                s.index(0)
                    .map_or_else(|| s.meters(0, us), |i| s.pipe_meters(i, us))
            },
        )
    }

    /// The accounts of the sending direction: the shaping state's, and before there is one
    /// the history every account starts from.
    pub(super) fn accounts(&self) -> &Accounts {
        self.shape
            .as_deref()
            .map_or(&self.shape_accounts, |s| &s.accounts)
    }

    pub(super) fn accounts_mut(&mut self) -> &mut Accounts {
        debug_assert!(self.shape_lent.is_none(), "the state is lent to a batch");
        match self.shape.as_deref_mut() {
            Some(s) => &mut s.accounts,
            None => &mut self.shape_accounts,
        }
    }

    /// What a handshake message of `pipe` may add under `charge`: the message is the
    /// attachment's first planned unit when nothing preceded it.
    pub(super) fn shape_handshake_room(&mut self, pipe: u64, charge: Option<ChargeId>) -> u64 {
        let at = self.shape_at();
        let accounts = self.accounts_mut();
        accounts.attach(pipe, at);
        accounts
            .pays(UnitClass::Handshake, charge)
            .map_or(0, |pays| accounts.room(pipe, pays, at))
    }

    /// Reserves the structural layout before the seal callback writes it.
    pub(super) fn seal_shaped_join<T, E>(
        &mut self,
        pipe: u64,
        overhead: usize,
        (extra_at, extra): (usize, usize),
        charge: Option<ChargeId>,
        seal: impl FnOnce() -> Result<(Vec<u8>, T), E>,
    ) -> Result<(JoinUnit, T), E> {
        let at = self.shape_at();
        let mut payment = Payment::default();
        if extra != 0 {
            let accounts = self.accounts_mut();
            accounts.attach(pipe, at);
            let pays = accounts.pays(UnitClass::Handshake, charge);
            let taken = accounts.admit(&mut payment, pipe, pays, Ask::whole(extra as u64), at);
            debug_assert_eq!(taken, extra as u64, "the layout stays within its charge");
        }
        match seal() {
            Ok((bytes, state)) => {
                assert!(extra_at.saturating_add(extra) <= bytes.len());
                let observation =
                    self.observe_dispatch(pipe, bytes.len().saturating_add(overhead) as u64);
                self.accounts_mut().commit(&mut payment, at.second);
                let dispatch = JoinDispatch {
                    at: at.second,
                    pipe,
                    overhead,
                    observation,
                    extra_at,
                    payment,
                };
                Ok((JoinUnit::new(bytes, dispatch), state))
            }
            Err(error) => {
                self.accounts_mut().release(payment, at);
                Err(error)
            }
        }
    }

    /// Settles an outbound Join once, with the carrier-proved prefix and whether
    /// terminal progress after that prefix is unidentified.
    pub fn complete_join_write(
        &mut self,
        unit: &mut JoinUnit,
        accepted: usize,
        unknown: bool,
        now: Instant,
    ) {
        self.tick(now);
        let Some(mut dispatch) = unit.dispatch.take() else {
            return;
        };
        let accepted = accepted.min(unit.len());
        let wire = accepted
            + if accepted == unit.len() && accepted > 0 {
                dispatch.overhead
            } else {
                0
            };
        if dispatch.observation.is_some() {
            self.observe_progress(dispatch.pipe, dispatch.observation, wire as u64, true);
        } else {
            self.observe_handshake(dispatch.pipe, wire as u64);
        }
        #[cfg(all(feature = "tokio", not(loom)))]
        {
            let complete = accepted == unit.len();
            for handoff in unit.handoffs.drain(..) {
                if complete {
                    handoff.handed_off(super::splice_handoff::Medium::Stream);
                }
            }
        }

        let extra =
            (accepted.saturating_sub(dispatch.extra_at) as u64).min(dispatch.payment.bytes());
        let at = self.shape_at();
        let accounts = self.accounts_mut();
        accounts.prove_ordinary(
            Some(dispatch.payment.payer(dispatch.pipe)),
            dispatch.at,
            at.second,
            wire as u64 - extra,
            false,
        );
        accounts.prove(&mut dispatch.payment, extra, at);
        accounts.finish(dispatch.payment, at, unknown);
    }

    /// Counts `wire` proved bytes of the messages and records `pipe` carried before its
    /// own first record.
    pub(super) fn observe_handshake(&mut self, pipe: u64, wire: u64) {
        if wire == 0 || self.mp.is_some() && self.is_retired(pipe) {
            return;
        }
        if self.shape.is_none()
            && let Some(mp) = self.mp.as_deref_mut()
        {
            let wires = mp.join_wire.get_or_insert_default();
            wires.entry(pipe).or_default();
        }
        self.prove_join_wire(pipe, wire);
    }

    /// Takes over what the carrier of `pipe` wrote before this session attached it: the
    /// messages of its own handshake and a record written ahead of the classification, all
    /// at their original dispatch, or none of them. Returns the record's reservation, which
    /// [`Self::settle_offered`] or the record's own progress settles.
    ///
    /// # Errors
    ///
    /// The shaping in force does not allow or cannot fund them: the attachment is discarded
    /// with no readings.
    pub(crate) fn admit_carrier(
        &mut self,
        pipe: u64,
        carrier: &CarrierPayment,
    ) -> Result<Payment, crate::InvalidConfig> {
        let (messages, record) = (&carrier.messages, carrier.record.as_ref());
        if messages.is_empty() && record.is_none() {
            return Ok(Payment::default());
        }
        let rules = self.shaping_rules();
        let allowed = messages
            .iter()
            .map(|m| (m.extra(), m.delay))
            .chain(record.map(|r| (r.extra(), r.delay)))
            .all(|(extra, delay)| {
                (extra == 0 || !rules.no_padding)
                    && (delay.is_zero() || !rules.no_pause && delay <= rules.max_added_delay)
            });
        // Admission starts the pipe accounts itself.
        let at = self.shape_at();
        let paid = messages
            .iter()
            .map(|m| (UnitClass::Handshake, m.paid.as_slice()))
            .chain(record.map(|r| (UnitClass::Record, &r.paid[..])));
        let payments = if allowed {
            self.accounts_mut().redeem_opening(pipe, paid, at)
        } else {
            None
        };
        let Some(mut payments) = payments else {
            return Err(crate::InvalidConfig::new(
                "shaping",
                "does not cover what the carrier's handshake already added",
            ));
        };
        let mut reserved = Payment::default();
        if let Some(record) = record {
            reserved = payments.pop().expect("the record's payment");
            reserved.add_clipped(record.clipped);
        }
        // Receipts carry the host's time: only what elapsed since crosses into the
        // session's clock.
        let now = self.now;
        let dispatched = |at| {
            let elapsed = carrier.taken.saturating_duration_since(at);
            now.checked_sub(elapsed).unwrap_or(now)
        };
        // The session's clock starts with the first byte of its first carrier.
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        if self.state == State::Establishing
            && let Some(first) = messages
                .first()
                .map(|m| dispatched(m.at))
                .into_iter()
                .chain(record.map(|r| r.at))
                .min()
            && first < self.started
        {
            self.move_shaping_origin(first);
        }
        let at = self.shape_at();
        for (message, mut payment) in messages.iter().zip(payments) {
            let second = self.dispatch_second(dispatched(message.at));
            let accounts = self.accounts_mut();
            accounts.commit(&mut payment, second);
            let payer = Some(payment.payer(pipe));
            accounts.prove_ordinary(payer, second, at.second, message.baseline, false);
            accounts.prove(&mut payment, message.extra(), at);
            accounts.finish(payment, at, false);
            self.observe_handshake(pipe, message.baseline.saturating_add(message.extra()));
            self.note_handshake_delay(message.delay);
        }
        if let Some(record) = record {
            self.note_handshake_delay(record.delay);
        }
        Ok(reserved)
    }

    /// [`Self::admit_carrier`] for a join of `pipe`, whose offered record no session owns.
    pub(super) fn admit_join_carrier(
        &mut self,
        pipe: u64,
        carrier: &CarrierPayment,
    ) -> Result<(), crate::InvalidConfig> {
        let reserved = self.admit_carrier(pipe, carrier)?;
        if let Some(record) = &carrier.record {
            self.settle_offered(pipe, record, reserved);
        }
        Ok(())
    }

    /// Ends the accounts a peer join's Reply started for an attachment that sends nothing.
    pub(super) fn end_join_accounts(&mut self, pipe: u64) {
        let at = self.shape_at();
        self.accounts_mut().retire(pipe, at);
    }

    /// The dispatch second of `at`; what went out before the session existed counts in its
    /// first one.
    pub(super) fn dispatch_second(&self, at: Instant) -> u64 {
        at.saturating_duration_since(self.started).as_secs()
    }

    fn note_handshake_delay(&mut self, delay: Duration) {
        if !delay.is_zero() {
            let stats = &mut self.shaping().stats;
            stats.stall_spent = stats.stall_spent.saturating_add(delay);
            stats.max_added_delay = stats.max_added_delay.max(delay);
        }
    }

    /// Settles the parameters record a carrier of `pipe` carried before it turned out a
    /// join: its bytes count on the attachment, not as a record of the session.
    fn settle_offered(&mut self, pipe: u64, record: &OfferedRecord, mut payment: Payment) {
        let second = self.dispatch_second(record.at);
        let at = self.shape_at();
        let accounts = self.accounts_mut();
        accounts.commit(&mut payment, second);
        let payer = Some(payment.payer(pipe));
        accounts.prove_ordinary(payer, second, at.second, record.baseline, false);
        accounts.prove(&mut payment, record.extra(), at);
        accounts.finish(payment, at, false);
        self.observe_handshake(pipe, record.baseline.saturating_add(record.extra()));
    }

    /// Moves time 0 of the session clock back to `origin`: the shapers' clock and the
    /// accounts' with it.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn move_shaping_origin(&mut self, origin: Instant) {
        let moved = u64::try_from(self.started.saturating_duration_since(origin).as_micros())
            .unwrap_or(u64::MAX);
        self.started = origin;
        if let Some(shaping) = self.shape.as_deref_mut() {
            shaping.base = origin;
            shaping.last_us = shaping.last_us.saturating_add(moved);
        }
        self.accounts_mut().rebase(moved);
    }

    /// `n` bytes of the session's own were confirmed on `pipe`.
    pub(super) fn shaping_earn(&mut self, pipe: u64, n: u64) {
        self.accounts_mut().earn(Some(pipe), n);
    }

    /// Records whether `pipe`'s carrier reports its own failure (its reads
    /// or writes fail when its path fails): its stall then never fails it
    /// unless its own dead timeout is set. Set when the pipe is created;
    /// `false` when there is no such pipe.
    pub fn set_pipe_reports_failure(&mut self, pipe: PipeId, on: bool) -> bool {
        let c = self.config.scheduling.liveness;
        let Some(a) = self.att_mut(pipe.0) else {
            return false;
        };
        a.set_carrier_reports_failure(on);
        let own = a.own_liveness();
        let dead = crate::proto::session::path::mpath::dead_timeout_of(&c, own.dead_timeout, on);
        if let Some(o) = a.out_mut() {
            o.set_detection_limits(own.suspect_floor.or(c.suspect_floor), dead);
        }
        true
    }

    /// Records the kind of pipe `pipe`'s carrier: the [`ShapedPipe`] a
    /// shaper factory sees, and the kind in pipe events and statistics.
    /// Set it before the pipe's first record is made (on the bootstrap
    /// pipe right after the core is created, on others when they are
    /// added or accepted). `false` when there is no such pipe.
    pub fn set_pipe_carrier(&mut self, pipe: PipeId, kind: Option<CarrierKind>) -> bool {
        match self.att_mut(pipe.0) {
            Some(a) => {
                a.set_carrier(kind);
                true
            }
            None => false,
        }
    }

    /// Records the host's label of the transform pipe `pipe`'s carrier runs:
    /// the [`ShapedPipe`] a shaper factory sees, and pipe statistics. Set it
    /// like [`Self::set_pipe_carrier`]. `false` when there is no such pipe.
    pub fn set_pipe_variant(&mut self, pipe: PipeId, variant: Option<Arc<str>>) -> bool {
        let Some(a) = self.att_mut(pipe.0) else {
            return false;
        };
        a.set_variant(variant);
        true
    }

    /// Records the write overhead of pipe `pipe`'s carrier: the fixed
    /// bytes the layers below zmux add to each write call. Record layout
    /// uses this value at each actual write start.
    /// Set it with the kind. `false` when there is no such pipe.
    pub fn set_pipe_write_overhead(&mut self, pipe: PipeId, bytes: u16) -> bool {
        match self.att_mut(pipe.0) {
            Some(a) => {
                a.set_write_overhead(bytes);
                true
            }
            None => false,
        }
    }

    /// Keeps the host's value of the admission that accepted pipe `pipe`'s
    /// carrier ([`crate::AdmissionVerdict::Accept`]), opaque to the core, for as
    /// long as the pipe's state. `false` when there is no such pipe.
    pub fn set_pipe_admitted(
        &mut self,
        pipe: PipeId,
        value: Option<crate::proto::admission::AdmittedValue>,
    ) -> bool {
        match self.att_mut(pipe.0) {
            Some(a) => {
                a.set_admitted(value);
                true
            }
            None => false,
        }
    }

    /// The host's admission value of pipe `pipe`'s carrier
    /// ([`SessionCore::set_pipe_admitted`]).
    pub fn pipe_admitted(&self, pipe: PipeId) -> Option<crate::proto::admission::AdmittedValue> {
        self.att(pipe.0).and_then(|a| a.admitted().cloned())
    }

    /// The kind of pipe `pipe`'s carrier ([`SessionCore::set_pipe_carrier`]).
    pub fn pipe_carrier(&self, pipe: PipeId) -> Option<CarrierKind> {
        self.att(pipe.0).and_then(Attachment::carrier)
    }

    /// Installs `shaper` on an outbound pipe until the next
    /// [`SessionCore::set_shaper`]; `None`: the pipe is not shaped. `false`
    /// when the pipe has no outbound direction, or for a shaper while shaping is
    /// disabled.
    pub fn set_pipe_shaper(&mut self, pipe: PipeId, shaper: Option<Box<dyn Shaper>>) -> bool {
        if self.out_ref(pipe.0).is_none() || (shaper.is_some() && !self.shaping_enabled()) {
            return false;
        }
        if let Some(shaper) = &shaper
            && Self::validate_gate(
                shaper.required_gate_wait(self.shape_preamble_bound()),
                self.shaping_rules(),
            )
            .is_err()
        {
            return false;
        }
        self.clear_native_plan(pipe.0);
        let (record, now) = (self.max_record(), self.now);
        self.shaping().install(pipe.0, shaper, now, record);
        self.channel_kick();
        true
    }

    /// Optional record boundaries on `pipe`: admitted and refused.
    pub(super) fn record_split_counts(&self, pipe: u64) -> (u64, u64) {
        self.shape
            .as_deref()
            .and_then(|s| s.pipe_record_splits.get(&pipe).copied())
            .unwrap_or_default()
    }

    /// Whether the shaper holds the output of `pipe` back at `now`.
    pub(super) fn shape_holds(&self, pipe: u64, now: Instant) -> bool {
        self.shape
            .as_deref()
            .is_some_and(|s| s.holds_all(pipe, now) || s.delayed(pipe, now, None))
    }

    pub(super) fn pipe_injection_counts(&self, pipe: u64) -> InjectionStats {
        self.shape
            .as_deref()
            .and_then(|s| s.pipe_injection_counts.get(&pipe))
            .copied()
            .unwrap_or_default()
    }

    /// The shaping counters and the readings of the accounts.
    pub fn shaping_stats(&self) -> Stats {
        let mut stats = Stats::default();
        if let Some(s) = self.shape.as_ref() {
            stats = s.stats.clone();
            stats.injection_accepted_requests = s.injection_counts.accepted;
            stats.injection_rejected_requests = s.injection_counts.rejected;
            stats.injection_target_met_requests = s.injection_counts.target_met;
            stats.injection_rejected_disabled = s.injection_counts.disabled;
            stats.injection_rejected_rate_limit = s.injection_counts.rate_limit;
            stats.injection_rejected_clipped_room = s.injection_counts.clipped_room;
            stats.injection_rejected_insufficient_credit = s.injection_counts.insufficient_credit;
            stats.injection_rejected_overhead_limit = s.injection_counts.overhead_limit;
            stats.generation = s.generation;
        }
        let at = self.shape_at();
        let accounts = self.accounts();
        (stats.accounts, stats.local_accounts, stats.clipped_bytes) = accounts.stats(None, at);
        stats.baseline_bytes = accounts.baseline();
        stats.precision = accounts.precision(at.second);
        stats.handshake_unplanned = self.join_shaping.unplanned;
        stats.faults += self.join_shaping.faults;
        stats
    }

    /// The readings of the accounts for `pipe`: the budget's, the local ones, and the
    /// clipped bytes.
    pub(super) fn shape_account_stats(
        &self,
        pipe: u64,
    ) -> (
        Vec<super::shaping::AccountStats>,
        Vec<super::shaping::AccountStats>,
        u64,
    ) {
        self.accounts().stats(Some(pipe), self.shape_at())
    }

    fn shaping(&mut self) -> &mut Shaping {
        if self.shape.is_none() {
            let (base, now) = (self.started, self.now);
            let local = self.shaping_limits();
            let accounts = std::mem::take(&mut self.shape_accounts);
            let rules = rules_in_force(self.shape_budget.as_deref(), &local);
            let mut shaping = Box::new(Shaping::new(rules, accounts, base, now));
            if let Some(wires) = self.mp.as_mut().and_then(|mp| mp.join_wire.take()) {
                for (pipe, wire) in wires {
                    if wire.active {
                        // This attachment already had an observation instance.
                        // Replacing it starts the new policy's counters afresh.
                        let i = shaping.install(pipe, None, now, 0);
                        shaping.pipes[i].observation.wire = wire.bytes;
                    } else {
                        shaping.initial_wire.insert(pipe, wire.bytes);
                    }
                }
            }
            self.shape = Some(shaping);
        }
        self.shape.as_deref_mut().expect("present")
    }

    /// Lends the shaping state of pipe `id` to a batch of lane `lane`;
    /// `limit` is the batch's record size.
    pub(super) fn shape_lend(
        &mut self,
        id: u64,
        lane: u64,
        limit: usize,
        now: Instant,
    ) -> Option<ShapeTx> {
        let shaped = self
            .att(id)
            .map_or(ShapedPipe::new(PipeId(id), None), Attachment::shaped);
        let overhead = usize::from(shaped.write_overhead);
        let mut lent = self.shape.as_deref_mut()?.lent.take().unwrap_or_default();
        let shaping = self.shape.as_deref()?;
        // The delay of a record holds the whole pipe: it ends for a lane that
        // has waited as long as shaping may hold it.
        let released = self.lane_released(shaping, id);
        let clipped = released && shaping.delayed(id, now, self.ack_release(id));
        // A delay also holds the datagrams that lane 0 is to send.
        let datagram_delay_left = (!released).then(|| self.record_flow_budget(id));
        let pipes = shaping.pipes.iter().map(|p| {
            let (pipe, other) = (p.pipe, p.pipe != id);
            LentPipe {
                pipe,
                delayed: other && shaping.record_delayed(self, pipe),
                planned: other && self.record_planned(pipe),
                gate: if other && shaping.holds_all(pipe, self.now) {
                    LentGate::AllLanes
                } else if other && shaping.held(pipe, 0, self.now) {
                    LentGate::LaneZero
                } else {
                    LentGate::Open
                },
                share: shaping.share(pipe),
            }
        });
        lent.pipes.clear();
        lent.pipes.extend(pipes);
        if clipped {
            self.note_shape_clip(RuntimeReason::PolicyDeadline);
        }
        let mut s = self.shape.take()?;
        s.batch = s.batch.wrapping_add(1);
        s.last_us = s.micros(now);
        let Some(i) = s.active(&shaped, now, limit) else {
            self.shape = Some(s);
            return None;
        };
        let pipe = &mut s.pipes[i];
        if let Some(until) = &mut pipe.delay_until {
            *until = (*until).min(later(now, datagram_delay_left.unwrap_or_default()));
        }
        let room = s.room(i, lane, now);
        let gates = s.pipes[i].gates;
        let ack = self.ack_release(id);
        self.shape_lent = Some(lent);
        Some(ShapeTx {
            s,
            i,
            pipe: id,
            lane,
            now,
            payment: Payment::default(),
            unit_open: false,
            group_records: 0,
            group_pays: None,
            flush_charge: None,
            merge_max: limit,
            overhead,
            ack,
            datagram_delay_left,
            opens_datagram: false,
            room,
            spent: 0,
            data_held: room == Some(0),
            delayed: false,
            gates,
            gate_spent: 0,
            other_first_frames: Vec::new(),
        })
    }

    /// Takes the shaping state back from a batch.
    #[allow(
        clippy::many_single_char_names,
        reason = "the batch notation: w the records, t the lent state, s the shaper, p its pipe, e an event"
    )]
    pub(super) fn shape_return(&mut self, w: &mut Records<'_>) {
        let Some(mut t) = w.shape.take() else {
            return;
        };
        let p = &mut t.s.pipes[t.i];
        if p.bucket.rate > 0 && t.spent != t.gate_spent {
            p.bucket.take(t.spent - t.gate_spent);
        }
        if t.spent > 0 {
            p.end_wait(t.lane);
        }
        if !p.waits.is_empty() && !self.gate_work() {
            p.waits.clear();
        }
        let record = w.max_record();
        let mut s = t.s;
        if let Some(mut lent) = self.shape_lent.take() {
            Self::deliver_stream_events(&mut s, &mut lent.events, self.now, record);
            s.lent = Some(lent);
        }
        self.shape = Some(s);
    }

    /// Delivers the stream events raised inside the batch so far to the lent
    /// shaper: a `StreamOpen` cover is then laid out in the record that
    /// carries the stream's first frame.
    fn shape_flush_streams(&mut self, w: &mut Records<'_>) {
        let Some(lent) = self.shape_lent.as_deref_mut() else {
            return;
        };
        if lent.events.is_empty() {
            return;
        }
        let record = w.max_record();
        let Some(t) = w.shape.as_mut() else { return };
        Self::deliver_stream_events(&mut t.s, &mut lent.events, self.now, record);
    }

    fn deliver_stream_events(
        s: &mut Shaping,
        pending: &mut Vec<(EventKind, u64, bool)>,
        now: Instant,
        record: usize,
    ) {
        for (kind, stream, cover) in pending.drain(..) {
            if kind == EventKind::StreamEnd {
                s.end_stream_cover(stream, now);
            }
            let mut e = Event::new(kind, PipeId(0), s.micros(now)).with_stream(stream);
            e.peer_uni = kind == EventKind::StreamOpen && !cover;
            s.broadcast(Caps::STREAMS, &e, record);
        }
    }

    /// A STREAM frame of stream `id` is in the open record: a
    /// `StreamOpen` it raised is answered while that record is open, and our
    /// first frame on a stream marks the record for its cover.
    pub(super) fn shape_frame_written(&mut self, w: &mut Records<'_>, id: u64, first: bool) {
        self.shape_flush_streams(w);
        if !first {
            return;
        }
        let index = w.log_index();
        let eligible = w.cover_eligible;
        if let Some(t) = w.shape.as_mut() {
            let us = t.s.micros(t.now);
            for i in 0..t.s.pipes.len() {
                let p = &mut t.s.pipes[i];
                if let Some(r) = p.inject.filter(|r| r.stream_id == Some(id)) {
                    if i == t.i && t.lane == 0 && eligible && us >= r.not_before {
                        p.inject_merge = Some((t.s.batch, index));
                    } else {
                        p.inject = None;
                        p.inject_merge = None;
                        t.s.release_frozen(i, us);
                        t.other_first_frames.push((i, r));
                    }
                }
            }
        } else if let Some(s) = self.shape.as_deref_mut() {
            s.end_stream_cover(id, self.now);
        }
    }

    pub(super) fn cover_eligible(&self, pipe: u64) -> bool {
        self.state == State::Active
            && self.is_established()
            && !self.early_retains()
            && self
                .out_ref(pipe)
                .is_some_and(|out| out.takes_new_data() && out.confirmed())
    }

    /// Finalizes optional padding before a length-less DATAGRAM tail.
    pub(super) fn shape_tail(&mut self, w: &mut Records<'_>, tail: usize) {
        self.shape_flush_streams(w);
        w.end_shaped_layout(tail);
        w.merge_cover(tail);
    }

    /// Consumes at most one due cover request after ordinary output.
    pub(super) fn shape_inject(&mut self, w: &mut Records<'_>) {
        self.shape_flush_streams(w);
        w.end_record();
        let Some(t) = w.shape.as_ref() else { return };
        if !w.cover_eligible || t.lane != 0 || t.delayed {
            return;
        }
        if !t.s.pipes[t.i].inject.is_some_and(|r| {
            r.not_before <= t.s.micros(t.now)
                && matches!(
                    r.place,
                    Placement::Standalone | Placement::MergeOpportunistic
                )
        }) {
            return;
        }
        let limited = self.is_plain_qmux_peer();
        let rate_out = limited && self.requests.available(t.now) < 2;
        if w.lay_cover(0, true, rate_out) && limited {
            self.requests.record(self.now);
        }
    }

    /// Whether pipe `id` has standalone output to select.
    pub(super) fn shape_wants(&self, id: u64) -> bool {
        self.cover_eligible(id)
            && self
                .shape
                .as_deref()
                .is_some_and(|s| s.inject_due(id, self.now))
    }

    /// Whether the planned record of pipe `id` waits for its delay: the
    /// pipe sends nothing but `CONNECTION_CLOSE` until then.
    ///
    /// This looks for the data of its lanes, so what places data asks
    /// [`Self::record_planned`].
    pub(super) fn shape_delayed(&self, id: u64) -> bool {
        match self.shape.as_deref() {
            Some(s) => s.record_delayed(self, id),
            None => self.lent_pipe(id).is_some_and(|p| p.delayed),
        }
    }

    /// Whether the planned record of pipe `id` has a delay that has not passed.
    pub(super) fn record_planned(&self, id: u64) -> bool {
        match self.shape.as_deref() {
            Some(s) => s.delayed(id, self.now, self.ack_release(id)),
            None => self.lent_pipe(id).is_some_and(|p| p.planned),
        }
    }

    /// Whether the gate of pipe `id` holds the stream data of `lane` now.
    pub(super) fn shape_held(&self, id: u64, lane: u64) -> bool {
        match self.shape.as_deref() {
            Some(s) => s.held(id, lane, self.now),
            None => self.lent_pipe(id).is_some_and(|p| p.gate != LentGate::Open),
        }
    }

    /// How long the gate of pipe `id`, or the delay of its planned record,
    /// still holds its stream data back.
    pub(super) fn shape_hold(&self, id: u64) -> Duration {
        let Some((s, i)) = self.shape.as_deref().and_then(|s| Some((s, s.index(id)?))) else {
            return Duration::ZERO;
        };
        let p = &s.pipes[i];
        let gate = s.closed(i, self.now).then(|| s.opens(i, self.now));
        let record = p
            .delay_until
            .filter(|_| p.delayed(self.now, self.ack_release(id)));
        gate.max(record).map_or(Duration::ZERO, |until| {
            until.saturating_duration_since(self.now)
        })
    }

    /// Whether the gate of pipe `id` holds the stream data of every lane now.
    pub(super) fn shape_holds_all(&self, id: u64) -> bool {
        match self.shape.as_deref() {
            Some(s) => s.holds_all(id, self.now),
            None => self
                .lent_pipe(id)
                .is_some_and(|p| p.gate == LentGate::AllLanes),
        }
    }

    pub(super) fn shape_share(&self, id: u64) -> Share {
        match self.shape.as_deref() {
            Some(s) => s.share(id),
            None => self.lent_pipe(id).map_or_else(Share::default, |p| p.share),
        }
    }

    /// Whether the session has shaping state, lent to a batch or not.
    pub(super) fn shaped(&self) -> bool {
        self.shape.is_some() || self.shape_lent.is_some()
    }

    fn lent_pipe(&self, id: u64) -> Option<&LentPipe> {
        self.shape_lent
            .as_ref()?
            .pipes
            .iter()
            .find(|p| p.pipe == id)
    }

    /// Whether shaping alone can keep `lane` of `o` from sending: it has
    /// stream data, and its carrier and the limiter would take it.
    fn lane_waits(&self, id: u64, o: &OutPipe, lane: u64) -> bool {
        !o.limiter_held()
            && Self::lane_open(o, lane)
            && if self.mp.is_some() || o.lanes().is_some() {
                self.data_for_lane(o, id, lane)
                    || self.next_leaving(id, lane).is_some()
                    || self.trial_ready(id, lane)
            } else {
                self.data_waiting() || self.opening_ready()
            }
    }

    /// Whether the gate of `pipe` is closed and lets a lane write that has
    /// used up the delay shaping may add.
    fn lane_released(&self, s: &Shaping, pipe: u64) -> bool {
        let max = s.rules.max_added_delay;
        s.index(pipe).is_some_and(|i| {
            s.closed(i, self.now)
                && s.pipes[i].waits.iter().any(|&(lane, waited)| {
                    waited >= max
                        && self
                            .out_ref(pipe)
                            .is_some_and(|o| self.lane_waits(pipe, o, lane))
                })
        })
    }

    /// Whether the session has stream data that a gate can hold.
    fn gate_work(&self) -> bool {
        self.data_waiting()
            || self.opening_ready()
            || self.mp.as_deref().is_some_and(|mp| mp.retained() > 0)
    }

    /// The lanes of pipe `id` that shaping alone can keep from sending.
    fn waiting_lanes(&self, id: u64) -> impl Iterator<Item = u64> + '_ {
        let out = self.out_ref(id);
        let lanes = out
            .and_then(|o| o.lanes())
            .into_iter()
            .flat_map(|lanes| lanes.iter().map(|(n, _)| n));
        std::iter::once(0)
            .chain(lanes)
            .filter(move |&n| out.is_some_and(|o| self.lane_waits(id, o, n)))
    }

    /// When the gates let the first lane write that waits for them. Retained
    /// data that may go again waits for the gate to open.
    fn gate_deadline(&self, s: &Shaping) -> Option<Instant> {
        if !self.gate_work() {
            return None;
        }
        (0..s.pipes.len())
            .filter(|&i| s.closed(i, self.now))
            .map(|i| {
                self.waiting_lanes(s.pipes[i].pipe)
                    .map(|lane| s.release(i, lane, self.now))
                    .filter(|&at| at > self.now)
                    .fold(s.opens(i, self.now), Instant::min)
            })
            .min()
    }

    /// Splits the ordinary batch before its send positions are published. Each
    /// delivery's final record lengths determine its retained frame positions.
    pub(super) fn park_suffix(&mut self, lane: LaneId, out: &mut TransmitBuf, ack_activity: bool) {
        let now = self.now;
        let mut parts = out.deliveries(now, self.accounts_mut());
        let write = out.take_shape_write().expect("original dispatch");
        self.observe_progress(lane.pipe.0, write.observation, 0, true);
        self.finish_shape_bytes(write.payment, false);
        let mut deliveries = VecDeque::new();
        let mut first = 0;
        let (log, activity) = self.batch_log().map_or_else(Default::default, |b| {
            (
                std::mem::take(&mut b.txlog),
                std::mem::take(&mut b.txactivity),
            )
        });
        let mut log = log.into_iter().peekable();
        let mut activity = activity.into_iter().peekable();
        for (due, mut part) in parts.drain(..) {
            let end = first + part.records().len();
            let overhead = part.shape_write().expect("split dispatch").overhead;
            let observed = self.observe_dispatch(
                lane.pipe.0,
                part.wire_volume(crate::util::usize_sat(overhead)),
            );
            part.shape_write_mut().expect("split dispatch").observation = observed;
            let mut delivery = HeldDelivery {
                due,
                first,
                out: part,
                log: Vec::new(),
                activity: Vec::new(),
            };
            let base = u32::try_from(first).expect("bounded batch");
            while let Some((i, f)) = log.next_if(|(i, _)| (*i as usize) < end) {
                delivery.log.push((i - base, f));
            }
            while let Some(i) = activity.next_if(|i| (*i as usize) < end) {
                delivery.activity.push(i - base);
            }
            deliveries.push_back(delivery);
            first = end;
        }
        let prefix = deliveries.pop_front().expect("ready prefix");
        if let Some(b) = self.batch_log() {
            b.txlog = prefix.log;
            b.txactivity = prefix.activity;
        }
        *out = prefix.out;
        let second = self.shape_at().second;
        out.shape_write_mut()
            .expect("split dispatch")
            .commit(self.accounts_mut(), second);
        self.shaping().held_records.insert(
            lane.pipe.0,
            HeldRecords {
                selected: now,
                ack_activity,
                lane,
                deliveries,
            },
        );
    }

    pub(super) fn reliable_records_held(&self) -> bool {
        self.shape.as_ref().is_some_and(|shape| {
            shape
                .held_records
                .values()
                .any(|held| held.deliveries.iter().any(|d| d.out.reliable_end() != 0))
        })
    }

    pub(super) fn held_records_ready(&self, lane: LaneId) -> Option<bool> {
        let held = self.shape.as_ref()?.held_records.get(&lane.pipe.0)?;
        let due = held.deliveries.front()?.due;
        Some(
            held.lane == lane
                && (self.state == State::Closing
                    || due <= self.now
                    || self
                        .ack_release(lane.pipe.0)
                        .is_some_and(|ack| ack <= self.now)),
        )
    }

    pub(super) fn poll_held_records(
        &mut self,
        lane: LaneId,
        out: &mut TransmitBuf,
    ) -> Option<super::Transmit> {
        let ready = self.held_records_ready(lane)?;
        if self.state >= State::Closing && !self.close_waiting() {
            self.cancel_held_records(lane.pipe.0);
            return None;
        }
        out.clear();
        if !ready {
            return Some(super::Transmit::Idle);
        }
        let s = self.shape.as_mut().expect("held dispatch");
        let held = s.held_records.get_mut(&lane.pipe.0).expect("ready");
        let delivery = held.deliveries.pop_front().expect("held records");
        let elapsed = delivery
            .due
            .min(self.now)
            .saturating_duration_since(held.selected);
        s.stats.max_added_delay = s.stats.max_added_delay.max(elapsed);
        s.stats.stall_spent += elapsed;
        let ack_activity = held.ack_activity;
        let last = held.deliveries.is_empty();
        if last {
            s.held_records.remove(&lane.pipe.0);
        }
        let mut part = delivery.out;
        part.set_max_len(out.max_len());
        part.set_max_message(out.max_message());
        self.release_delivery_cover(lane, &mut part, delivery.first, last);
        let second = self.shape_at().second;
        part.shape_write_mut()
            .expect("held dispatch")
            .commit(self.accounts_mut(), second);
        self.tx = lane.pipe.0;
        self.tx_lane = lane.lane.0;
        self.tx_lanes = self
            .out_ref(lane.pipe.0)
            .is_some_and(|o| o.lanes().is_some());
        if let Some(b) = self.batch_log() {
            b.txlog = delivery.log;
            b.txactivity = delivery.activity;
        }
        self.count_sent(part.len(), part.records().len() as u64);
        self.after_batch(lane.pipe.0, &part, part.eliciting_end(), self.now);
        if ack_activity
            && !self.is_multipath()
            && self.pipe_ack.is_some()
            && let Some(end) = self.out_ref(lane.pipe.0).map(OutPipe::sent)
        {
            self.note_acked_activity(end);
        }
        self.pace_sent(lane.pipe.0, &part, self.now);
        *out = part;
        Some(super::Transmit::Data)
    }

    fn release_delivery_cover(
        &mut self,
        lane: LaneId,
        out: &mut TransmitBuf,
        first: usize,
        last: bool,
    ) {
        let pipe = lane.pipe.0;
        let eligible = lane.lane.0 == 0 && self.cover_eligible(pipe);
        let limited = self.is_plain_qmux_peer();
        let s = self.shape.as_deref_mut().expect("held delivery");
        let Some(i) = s.index(pipe) else { return };
        let Some(c) = &s.pipes[i].frozen else { return };
        let end = first + out.records().len();
        if c.record >= end && !(c.admission.standalone && last && c.record == end) {
            return;
        }
        let c = s.pipes[i].frozen.take().expect("bound cover");
        let request = s.pipes[i].inject.take().expect("bound intent");
        s.pipes[i].inject_merge = None;
        let at = s.at(self.now);
        let mut admission = c.admission;
        admission.disabled = !eligible || s.rules.no_padding || s.rules.no_injection;
        admission.room = c.pad;
        let message_room = if out.is_records() {
            out.max_message().saturating_sub(admission.before)
        } else {
            usize::MAX
        };
        admission.room = admission.room.min(message_room);
        let physical = out.room().saturating_add(if admission.standalone {
            admission.wire.overhead
        } else {
            0
        });
        admission.room = admission.fitting(admission.room, physical as u64);
        // A target pays from what it reserved when it was bound; any other cover is
        // reconciled against its accounts now, without its own earlier reservation.
        let target = matches!(request.amount, InjectionAmount::To { .. });
        let mut reserved = c.reserved;
        let pays = s.accounts.pays(UnitClass::Cover, request.charge);
        if target {
            admission.limit = reserved.bytes();
        } else {
            s.accounts.release(std::mem::take(&mut reserved), at);
            admission.limit = pays.map_or(0, |pays| s.accounts.room(pipe, pays, at));
            let want = match request.amount {
                InjectionAmount::Len(len) => admission.cost(len.min(admission.room)),
                InjectionAmount::To { .. } => admission.cost(1),
            };
            admission.short = match s.accounts.shortfall(pipe, pays, want as u64, at) {
                Shortfall::Window => RuntimeReason::OverheadLimit,
                Shortfall::Credit => RuntimeReason::InsufficientCredit,
            };
        }
        admission.candidate = 0; // All selected ordinary deliveries are in observation.pending.
        admission.rate_out =
            admission.standalone && limited && self.requests.available(self.now) < 2;
        let result = CoverAdmission::decide(request, &s.pipes[i].observation, Some(admission));
        // The layout is written only once paid for: a target from what it reserved, any
        // other cover from its accounts now.
        let payment = match result {
            Ok(Some((_, cost))) if target => Some(if cost as u64 == reserved.bytes() {
                std::mem::take(&mut reserved)
            } else {
                s.accounts.take_prefix(&mut reserved, cost as u64)
            }),
            Ok(Some((_, cost))) => {
                let mut admitted = Payment::default();
                let taken =
                    s.accounts
                        .admit(&mut admitted, pipe, pays, Ask::whole(cost as u64), at);
                if taken == cost as u64 {
                    Some(admitted)
                } else {
                    s.accounts.release(admitted, at);
                    None
                }
            }
            _ => None,
        };
        let result = match (result, payment) {
            (Ok(Some(layout)), Some(payment)) => Ok((layout, payment)),
            (Ok(Some(_)), None) => Err(admission.short),
            (Err(reason), _) => Err(reason),
            (Ok(None), _) => unreachable!("bound layout"),
        };
        match result {
            Ok(((pad, cost), payment)) => {
                if admission.standalone && limited {
                    self.requests.record(self.now);
                }
                let (record_start, start) = out.insert_cover(c.record - first, c.insert, pad);
                let cover = CoverWrite {
                    start,
                    len: pad,
                    request_id: request.id,
                    owner: request.owner,
                };
                let write = out.shape_write_mut().expect("held dispatch");
                let envelope = admission.wire.overhead as u64;
                write.covers.push(CoverPayment {
                    write: cover,
                    payment,
                    record_start,
                    header_extra: (cost - pad) as u64 - envelope,
                    envelope,
                });
                if let Some(ObservationDispatch::Active { sequence, .. }) = write.observation
                    && let Some(pending) = s.pipes[i].observation.pending.get_mut(&sequence)
                {
                    *pending += cost as u64;
                }
                s.adjudicate(i, request, at.us, Ok(cover), cost);
            }
            Err(reason) => s.adjudicate(i, request, at.us, Err(reason), 0),
        }
        s.accounts.release(reserved, at);
    }

    pub(super) fn cancel_held_writes(&mut self) {
        while let Some(pipe) = self
            .shape
            .as_ref()
            .and_then(|s| s.held_records.keys().next().copied())
        {
            self.cancel_held_records(pipe);
        }
    }

    fn cancel_held_records(&mut self, pipe: u64) {
        if let Some(held) = self
            .shape
            .as_mut()
            .and_then(|s| s.held_records.remove(&pipe))
        {
            let s = self.shape.as_mut().expect("held delivery");
            if let Some(i) = s.index(pipe)
                && s.pipes[i].frozen.is_some()
            {
                s.reject_pending(i, s.micros(self.now), RuntimeReason::Cancelled);
            }
            for mut delivery in held.deliveries {
                for (_, frame) in delivery.log {
                    self.reinject_frame(frame, self.now);
                }
                self.transmit_progress(held.lane, &mut delivery.out, 0, true, self.now);
            }
            if self.mp.is_some() {
                self.subtract_live(None, &mut Vec::new());
            }
        }
    }

    pub(super) fn shape_deadline(&self) -> Option<Instant> {
        if self.state >= State::Closing {
            return None;
        }
        let s = self.shape.as_deref()?;
        let us = s.micros(self.now);
        if s.pipes
            .iter()
            .any(|p| self.cover_eligible(p.pipe) && Shaping::due_target(p, us))
        {
            return Some(self.now);
        }
        let ordinary = s.deadline(self.now, |id| self.ack_release(id));
        let gates = self.gate_deadline(s);
        let datagrams = s.pipes.iter().filter_map(|p| {
            let end = self.record_shaping_wait(p.pipe)?;
            let budget = self.record_flow_budget(p.pipe);
            (!budget.is_zero() && budget != Duration::MAX)
                .then(|| end.min(later(self.now, budget)))
                .filter(|&end| end > self.now)
        });
        let held = s.held_records.values().filter_map(|h| {
            let end = h.deliveries.front()?.due;
            let due = self
                .ack_release(h.lane.pipe.0)
                .map_or(end, |ack| ack.min(end));
            (due > self.now).then_some(due)
        });
        ordinary
            .into_iter()
            .chain(gates)
            .chain(datagrams)
            .chain(held)
            .min()
    }

    pub(super) fn shape_pipe_failed(&mut self, id: u64) {
        if let Some(wires) = self.mp.as_mut().and_then(|mp| mp.join_wire.as_mut()) {
            wires.remove(&id);
        }
        self.cancel_held_records(id);
        self.clear_native_plan(id);
        self.shape_pipe_ended(id, EventKind::PipeFailed);
    }

    /// A retired pipe's shaping state goes (a failed one's went already).
    pub(super) fn shape_retired(&mut self, id: u64) {
        if let Some(wires) = self.mp.as_mut().and_then(|mp| mp.join_wire.as_mut()) {
            wires.remove(&id);
        }
        self.cancel_held_records(id);
        self.clear_native_plan(id);
        self.shape_pipe_ended(id, EventKind::Stopped);
        if let Some(s) = self.shape.as_deref_mut() {
            s.pipe_injection_counts.remove(&id);
            s.pipe_record_splits.remove(&id);
        }
    }

    /// Ends the pipe's shaping state; before there is one, the attachment its handshake
    /// messages started in the accounts.
    fn shape_pipe_ended(&mut self, id: u64, kind: EventKind) {
        let (now, at) = (self.now, self.shape_at());
        match self.shape.as_deref_mut() {
            Some(s) => s.pipe_ended(id, kind, now),
            None => end_attachment(&mut self.shape_accounts, id, kind, at),
        }
    }

    pub(super) fn end_stream_cover(&mut self, stream: u64) {
        if let Some(s) = self.shape.as_deref_mut() {
            s.end_stream_cover(stream, self.now);
        }
    }

    /// Reports a stream event; `cover` false: its answer creates no cover
    /// intent (a peer-opened unidirectional stream).
    pub(super) fn shape_stream(&mut self, kind: EventKind, stream: u64, cover: bool) {
        let (record, now) = (self.max_record(), self.now);
        if let Some(s) = self.shape.as_deref_mut() {
            Self::deliver_stream_events(s, &mut vec![(kind, stream, cover)], now, record);
        } else if let Some(lent) = self.shape_lent.as_deref_mut() {
            lent.events.push((kind, stream, cover));
        }
    }
}

impl SessionCore {
    pub(super) fn activate_join_wire(&mut self, pipe: u64) -> bool {
        let Some(wires) = self.mp.as_mut().and_then(|mp| mp.join_wire.as_mut()) else {
            return false;
        };
        wires.entry(pipe).or_default().active = true;
        true
    }

    fn prove_join_wire(&mut self, pipe: u64, bytes: u64) {
        if let Some(wire) = self
            .mp
            .as_mut()
            .and_then(|mp| mp.join_wire.as_mut()?.get_mut(&pipe))
        {
            wire.bytes = wire.bytes.saturating_add(bytes);
        } else if let Some(s) = self.shape.as_deref_mut() {
            // The attachment's volume counts every proved byte, across replacements.
            if let Some(i) = s.index(pipe) {
                s.pipes[i].observation.prove(0, bytes);
            } else {
                let total = s.initial_wire.entry(pipe).or_default();
                *total = total.saturating_add(bytes);
            }
        }
    }

    pub(super) fn observe_dispatch(
        &mut self,
        pipe: u64,
        bytes: u64,
    ) -> Option<ObservationDispatch> {
        let Some(shaping) = self.shape.as_deref_mut() else {
            let wire = self.mp.as_ref()?.join_wire.as_ref()?.get(&pipe)?;
            return wire.active.then_some(ObservationDispatch::BeforePolicy);
        };
        let i = shaping.index(pipe)?;
        let p = &mut shaping.pipes[i];
        p.observation.sequence += 1;
        let sequence = p.observation.sequence;
        p.observation.pending.insert(sequence, bytes);
        Some(ObservationDispatch::Active {
            instance: p.instance,
            sequence,
        })
    }

    pub(super) fn observe_progress(
        &mut self,
        pipe: u64,
        dispatch: Option<ObservationDispatch>,
        proved: u64,
        terminal: bool,
    ) {
        let Some(dispatch) = dispatch else { return };
        let ObservationDispatch::Active { instance, sequence } = dispatch else {
            self.prove_join_wire(pipe, proved);
            return;
        };
        let Some(shaping) = self.shape.as_deref_mut() else {
            return;
        };
        let Some(i) = shaping.index(pipe) else { return };
        let p = &mut shaping.pipes[i];
        if p.instance != instance {
            // A replaced instance's write still counts on the attachment, in no window.
            p.observation.wire = p.observation.wire.saturating_add(proved);
            return;
        }
        if let Some(pending) = p.observation.pending.get_mut(&sequence) {
            *pending = pending.saturating_sub(proved);
            p.observation.prove(sequence, proved);
            if terminal {
                p.observation.pending.remove(&sequence);
            }
        }
    }

    pub(super) fn shape_activate(&mut self, pipe: u64) -> bool {
        if self.shape.is_none() {
            self.activate_join_wire(pipe);
            return false;
        }
        let Some(attachment) = self.att(pipe) else {
            return false;
        };
        let pipe = attachment.shaped();
        let record = self.max_record();
        let s = self.shape.as_deref_mut().expect("present");
        s.active(&pipe, self.now, record).is_some()
    }

    pub(super) fn native_shaper_instance(&self, pipe: u64) -> Option<u64> {
        let s = self.shape.as_deref()?;
        let p = &s.pipes[s.index(pipe)?];
        (p.shaper.is_some() && p.caps.contains(Caps::DATAGRAM_PLAN)).then_some(p.instance)
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn plans_records(&self, pipe: PipeId) -> bool {
        self.shape.as_ref().is_some_and(|s| {
            s.index(pipe.0).map_or_else(
                || s.factory.is_some(),
                |i| s.pipes[i].caps.contains(Caps::PLAN),
            )
        })
    }

    pub(super) fn shape_instance(&self, pipe: u64) -> Option<u64> {
        let s = self.shape.as_deref()?;
        let p = &s.pipes[s.index(pipe)?];
        p.shaper.as_ref().map(|_| p.instance)
    }

    /// The plan of a selected native datagram.
    pub(super) fn shape_native_plan(&mut self, mut view: DatagramView) -> Option<UnitPlan> {
        let record = self.max_record();
        let s = self.shape.as_deref_mut()?;
        let i = s.index(view.pipe.0)?;
        let caps = s.pipes[i].caps;
        if !caps.contains(Caps::DATAGRAM_PLAN) {
            return None;
        }
        view.now = s.micros(self.now);
        if caps.contains(Caps::BUDGET) {
            view.meters = s.pipe_meters(i, view.now);
        }
        let mut plan = DatagramPlan::default();
        s.finish_cursor(i, 1);
        if !s.call(i, |shaper| shaper.plan_datagram(&view, &mut plan)) {
            return None;
        }
        s.apply(i, &plan.effects, self.now, record, None);
        s.pipes[i].shaper.as_ref().map(|_| plan.unit)
    }

    pub(super) fn bounded_native_delay(&mut self, asked: Duration, prior: Duration) -> Duration {
        let delay = bounded_delay(self.shaping_rules(), asked, prior);
        if delay < asked {
            self.note_shape_clip(RuntimeReason::PolicyDeadline);
        }
        delay
    }

    /// Now on the clocks of the accounts.
    pub(super) fn shape_at(&self) -> At {
        let since = self.now.saturating_duration_since(self.started);
        At {
            us: u64::try_from(since.as_micros()).unwrap_or(u64::MAX),
            second: since.as_secs(),
        }
    }

    /// Reserves the padding of a native unit of `pipe`: as much of `want` bytes as the
    /// charge admits. Returns the padding admitted and its payment.
    pub(super) fn hold_native_shape(
        &mut self,
        pipe: u64,
        want: usize,
        charge: Option<ChargeId>,
    ) -> (usize, Payment) {
        let at = self.shape_at();
        let mut payment = Payment::default();
        let accounts = self.accounts_mut();
        let pays = accounts.pays(UnitClass::Datagram, charge);
        let pad = accounts.admit(&mut payment, pipe, pays, Ask::upto(want as u64), at);
        (crate::util::usize_sat(pad), payment)
    }

    /// Gives up a reservation that was not dispatched.
    pub(super) fn release_shape_bytes(&mut self, payment: Payment) {
        let at = self.shape_at();
        self.accounts_mut().release(payment, at);
    }

    /// The reservation of `payment` is dispatched now.
    pub(super) fn commit_shape_bytes(&mut self, payment: &mut Payment) {
        let second = self.shape_at().second;
        self.accounts_mut().commit(payment, second);
    }

    pub(super) fn finish_shape_bytes(&mut self, payment: Payment, unknown: bool) {
        let at = self.shape_at();
        self.accounts_mut().finish(payment, at, unknown);
    }

    /// A native unit of `bytes` wire bytes, `pad` of them padding, was accepted whole.
    pub(super) fn settle_native_shape(
        &mut self,
        pipe: u64,
        mut payment: Payment,
        bytes: usize,
        pad: usize,
    ) {
        let at = self.shape_at();
        let accounts = self.accounts_mut();
        accounts.prove_ordinary(
            Some(payment.payer(pipe)),
            payment.second(),
            at.second,
            (bytes - pad) as u64,
            false,
        );
        accounts.prove(&mut payment, pad as u64, at);
        accounts.finish(payment, at, false);
    }

    pub(super) fn note_shape_reason(&mut self, reason: RuntimeReason) {
        if let Some(s) = self.shape.as_deref_mut() {
            let count = &mut s.stats.runtime_reasons[reason as usize];
            *count = count.saturating_add(1);
        }
    }

    pub(super) fn note_shape_clip(&mut self, reason: RuntimeReason) {
        if let Some(s) = self.shape.as_deref_mut() {
            s.stats.clamped = s.stats.clamped.saturating_add(1);
            let count = &mut s.stats.runtime_reasons[reason as usize];
            *count = count.saturating_add(1);
        }
    }

    pub(super) fn record_shaping_wait(&self, pipe: u64) -> Option<Instant> {
        let s = self.shape.as_deref()?;
        let i = s.index(pipe)?;
        let p = &s.pipes[i];
        let ack = self.ack_release(pipe);
        let record = p
            .delay_until
            .filter(|_| p.delayed(self.now, ack))
            .map(|end| ack.map_or(end, |ack| end.min(ack)));
        let gate = s.held(pipe, 0, self.now).then(|| s.release(i, 0, self.now));
        record.into_iter().chain(gate).max()
    }

    pub(super) fn advance_shaping_waits(&mut self, until: Instant) {
        let Some(s) = self.shape.as_ref() else {
            return;
        };
        if self.state >= State::Closing {
            return;
        }
        let now = self.now;
        let reliable = s
            .pipes
            .iter()
            .any(|p| p.delayed(now, self.ack_release(p.pipe)) || p.closed(now, s.micros(now)));
        if reliable || self.native_shape_deadline().is_some() {
            self.advance_datagram_waits(until);
        }
        if !reliable {
            return;
        }
        let pipes = self.shape.as_ref().expect("shaping").pipes.len();
        for i in 0..pipes {
            let s = self.shape.as_ref().expect("shaping");
            let p = &s.pipes[i];
            let pipe = p.pipe;
            let Some(out) = self.out_ref(pipe) else {
                continue;
            };
            let lanes = out.lanes();
            let gone = |n: u64| !lanes.and_then(|l| l.get(n)).is_some_and(OutLane::attached);
            let waits = p.waits.iter().map(|&(n, _)| n);
            let ended: Vec<_> = waits.filter(|&n| n != 0 && gone(n)).collect();
            let ack = self.ack_release(pipe);
            let accounted = p.datagram_wait_until.unwrap_or(now).max(now);
            let record_end = p
                .delay_until
                .filter(|_| p.delayed(now, ack))
                .filter(|_| p.delay_lane.is_some_and(|n| Self::lane_open(out, n)))
                .map(|end| until.min(end).min(ack.unwrap_or(end)));
            let closed = s.closed(i, now);
            let waits: Vec<_> = if closed || record_end.is_some() {
                self.waiting_lanes(pipe)
                    .map(|lane| {
                        let gate = closed.then(|| until.min(s.release(i, lane, now)));
                        let end = gate.max(record_end.filter(|_| p.delay_lane == Some(lane)));
                        (lane, end.unwrap_or(now))
                    })
                    .collect()
            } else {
                Vec::new()
            };
            let s = self.shape.as_mut().expect("shaping");
            let p = &mut s.pipes[i];
            if let Some(end) = record_end {
                p.record_wait += end.saturating_duration_since(accounted);
                let delay = p.delay_prior.saturating_add(p.record_wait);
                s.stats.max_added_delay = s.stats.max_added_delay.max(delay);
            }
            p.waits.retain(|(n, _)| !ended.contains(n));
            // Lanes that wait together stall the pipe once.
            let mut end = record_end.unwrap_or(now);
            for (lane, lane_end) in waits {
                let waited = p.add_wait(lane, lane_end.saturating_duration_since(now));
                s.stats.max_added_delay = s.stats.max_added_delay.max(waited);
                end = end.max(lane_end);
            }
            let stall = end.saturating_duration_since(accounted);
            s.stats.stall_spent = s.stats.stall_spent.saturating_add(stall);
            p.datagram_wait_until = None;
        }
    }

    pub(super) fn note_datagram_delay(
        &mut self,
        route: super::datagram::DatagramRoute,
        until: Instant,
        added: Duration,
        spent: Duration,
    ) {
        if added.is_zero() {
            return;
        }
        if let Some(s) = self.shape.as_deref_mut() {
            s.stats.stall_spent = s.stats.stall_spent.saturating_add(added);
            s.stats.max_added_delay = s.stats.max_added_delay.max(spent);
            if let super::datagram::DatagramRoute::Record(pipe) = route
                && let Some(i) = s.index(pipe)
            {
                let p = &mut s.pipes[i];
                p.datagram_wait_until =
                    Some(p.datagram_wait_until.map_or(until, |at| at.max(until)));
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "attribution of a completed outbound unit"
    )]
    pub(super) fn shape_outbound(
        &mut self,
        pipe: u64,
        lane: u64,
        generation: Option<u64>,
        len: usize,
        data: bool,
        control: bool,
        native: bool,
    ) -> bool {
        if generation.is_none()
            || self.shape_instance(pipe) != generation
            || !self.cover_eligible(pipe)
        {
            return false;
        }
        let record = self.max_record();
        let s = self.shape.as_deref_mut().expect("generation matched");
        let i = s.index(pipe).expect("generation matched");
        let caps = s.pipes[i].caps;
        if !caps.contains(Caps::OUTBOUND)
            || !(data || control && caps.contains(Caps::INCLUDE_CONTROL))
        {
            return false;
        }
        let mut event = Event::new(EventKind::Outbound, PipeId(pipe), s.micros(self.now))
            .with_lane(lane)
            .with_len(len);
        event.unit = if native {
            UnitKind::NativeDatagram
        } else {
            UnitKind::Record
        };
        event.data = data;
        event.control = control;
        s.event(i, event, record);
        true
    }

    /// Closes a batch, taking a lent shaping state back and committing its attribution.
    pub(super) fn shape_finish(&mut self, w: &mut Records<'_>) -> u64 {
        let records = w.finish();
        if w.has_log_map()
            && let Some(batch) = self.batch_log()
        {
            for (index, _) in &mut batch.txlog {
                *index = w.frame_records(*index).1;
            }
            let activity = std::mem::take(&mut batch.txactivity);
            for frame in activity {
                let (first, last) = w.frame_records(frame);
                batch.txactivity.extend(first..=last);
            }
            batch.txactivity.dedup();
        }
        self.peer_quality_committed(w.committed_quality.take());
        self.peer_quality_unwritten(w.offered_quality.take());
        let overhead = self.att(self.tx).map_or(0, Attachment::write_overhead);
        if self.shape.is_none() && w.shape.is_none() {
            if records != 0 {
                w.out.plain_write = Some(super::transmit::PlainWrite {
                    second: self.shape_at().second,
                    observe_join: self.activate_join_wire(self.tx),
                    overhead,
                    provisional: w.provisional,
                });
            }
            if w.oversized {
                self.fail_internal("a frame exceeds the record limit", self.now);
            }
            return records;
        }
        let overhead = usize::from(overhead);
        let generation = w.shape.as_ref().and_then(|t| {
            let pipe = &t.s.pipes[t.i];
            (w.cover_eligible
                && (pipe.caps.contains(Caps::OUTBOUND)
                    || !w.covers.is_empty()
                    || pipe.frozen.is_some()))
            .then_some(pipe.instance)
        });
        let payment = w.shape.as_mut().map(ShapeTx::take_payment);
        let first_frames = w
            .shape
            .as_mut()
            .map(|t| std::mem::take(&mut t.other_first_frames));
        self.shape_return(w);
        let payment = payment.unwrap_or_default();
        let payment = if records == 0 {
            self.release_shape_bytes(payment);
            None
        } else {
            debug_assert_eq!(
                payment.bytes()
                    + w.covers
                        .iter()
                        .filter_map(|c| c.paid.as_ref())
                        .map(|c| c.header_extra + c.write.len as u64)
                        .sum::<u64>(),
                w.out
                    .records()
                    .iter()
                    .map(|record| {
                        record.extra(w.out.is_records())
                            + u64::from(record.split_write) * overhead as u64
                    })
                    .sum::<u64>(),
                "the batch reserved its increments"
            );
            Some(payment)
        };
        let covers = std::mem::take(&mut w.covers)
            .into_iter()
            .filter_map(|outcome| self.commit_cover(outcome))
            .collect();
        if let Some(shaping) = self.shape.as_deref_mut() {
            let now = shaping.micros(self.now);
            for (i, request) in first_frames.into_iter().flatten() {
                shaping.adjudicate(i, request, now, Err(RuntimeReason::ClippedRoom), 0);
            }
        }
        if let Some(payment) = payment {
            let observation = self.observe_dispatch(self.tx, w.out.wire_volume(overhead));
            let mut write = ShapeWrite {
                generation,
                covers,
                provisional: w.provisional,
                payment,
                observation,
                overhead: overhead as u64,
            };
            // Records held for a delay commit when released.
            if !w.out.has_deferred_records() {
                let second = self.shape_at().second;
                write.commit(self.accounts_mut(), second);
            }
            w.out.set_shape_write(write);
        }
        if w.oversized {
            self.fail_internal("a frame exceeds the record limit", self.now);
        }
        records
    }

    pub(super) fn flush_cover_reports(&mut self) {
        if let Some(s) = self.shape.as_deref_mut() {
            self.events.extend(
                s.reports
                    .drain(..)
                    .map(|e| super::CoreEvent::Shaping(Box::new(e))),
            );
        }
    }

    pub(super) fn shape_owner_turn(&mut self) {
        let Some(mut shaping) = self.shape.take() else {
            return;
        };
        let record = self.max_record();
        // Feedback emitted while draining this snapshot remains queued for the next turn.
        shaping.dispatch_feedback(record);
        shaping.due_targets(self.now, |pipe| self.cover_eligible(pipe));
        if self.state < State::Closing {
            shaping.timeout(self.now, record);
        }
        self.shape = Some(shaping);
    }

    fn commit_cover(&mut self, outcome: CoverOutcome) -> Option<CoverPayment> {
        let s = self.shape.as_deref_mut()?;
        let i = s.index(self.tx)?;
        let now = s.micros(self.now);
        let result = outcome
            .paid
            .as_ref()
            .map(|c| c.write)
            .ok_or_else(|| outcome.reason.expect("refusal reason"));
        let cost = outcome.paid.as_ref().map_or(0, |c| c.payment.bytes());
        s.adjudicate(
            i,
            outcome.request,
            now,
            result,
            crate::util::usize_sat(cost),
        );
        outcome.paid
    }

    /// Reports the absolute accepted byte-stream prefix of this batch. For a
    /// message carrier the prefix includes the synthetic record Size fields.
    pub fn transmit_progress(
        &mut self,
        lane: LaneId,
        out: &mut TransmitBuf,
        accepted: u64,
        final_result: bool,
        now: Instant,
    ) -> bool {
        self.settle_transmit(lane, out, accepted, final_result, false, now)
    }

    /// Reports the last proved prefix when a handoff's outcome cannot be identified.
    pub fn transmit_progress_unknown(
        &mut self,
        lane: LaneId,
        out: &mut TransmitBuf,
        accepted: u64,
        now: Instant,
    ) -> bool {
        self.settle_transmit(lane, out, accepted, true, true, now)
    }

    fn settle_transmit(
        &mut self,
        lane: LaneId,
        out: &mut TransmitBuf,
        accepted: u64,
        final_result: bool,
        unknown: bool,
        now: Instant,
    ) -> bool {
        if out.finalized {
            return false;
        }
        out.finalized = final_result;
        self.tick(now);
        let accepted = accepted.min(out.stream_len()).max(out.reported);
        #[cfg(all(feature = "tokio", not(loom)))]
        out.settle_handoffs(accepted, final_result);
        let plain = out.plain_write;
        let provisional = plain.map_or_else(
            || out.shape_write().and_then(|s| s.provisional),
            |p| p.provisional,
        );
        let generation = out.shape_write().and_then(|s| s.generation);
        let mut notified = false;
        let reported = out.reported;
        if accepted > out.reported {
            let (baseline, extra) = out.wire_progress(accepted);
            let current = provisional.is_none_or(|start| start == self.bootstrap_start());
            let early = provisional.is_some() && self.early_retains();
            let at = self.shape_at();
            if let Some(write) = plain {
                if write.observe_join {
                    self.prove_join_wire(lane.pipe.0, baseline);
                }
                if current {
                    self.accounts_mut().prove_ordinary(
                        Some(Payer::pipe(lane.pipe.0)),
                        write.second,
                        at.second,
                        baseline,
                        early,
                    );
                }
            } else if let Some(write) = out.shape_write() {
                let observation = write.observation;
                self.observe_progress(lane.pipe.0, observation, baseline + extra, final_result);
                let write = out.shape_write_mut().expect("shaped write");
                let accounts = self.accounts_mut();
                if current {
                    let payer = write.covers.first().map_or_else(
                        || write.payment.payer(lane.pipe.0),
                        |cover| cover.payment.payer(lane.pipe.0),
                    );
                    accounts.prove_ordinary(
                        Some(payer),
                        write.payment.second(),
                        at.second,
                        baseline,
                        early,
                    );
                }
                let mut record_extra = extra;
                for cover in &mut write.covers {
                    let proved = cover.proved(accepted) - cover.proved(reported);
                    accounts.prove(&mut cover.payment, proved, at);
                    record_extra -= proved;
                }
                accounts.prove(&mut write.payment, record_extra, at);
            }
            let records = out.records();
            let mut index = if out.reported == 0 {
                0
            } else {
                records.partition_point(|record| record.end <= out.reported)
            };
            while let Some(record) = records.get(index).filter(|r| r.end <= accepted) {
                let len = record.end - index.checked_sub(1).map_or(0, |prev| records[prev].end);
                #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
                self.member_bytes(lane.pipe, true, len);
                let len = if out.is_records() {
                    RecordWire {
                        size_field: true,
                        overhead: 0,
                    }
                    .frames_within(crate::util::usize_sat(len))
                } else {
                    crate::util::usize_sat(len)
                };
                if let Some(start) = provisional {
                    self.confirm_provisional_own(start, u64::from(record.own));
                } else {
                    self.shaping_earn(lane.pipe.0, u64::from(record.own));
                    notified |= generation.is_some()
                        && self.shape_outbound(
                            lane.pipe.0,
                            lane.lane.0,
                            generation,
                            len,
                            record.flags.data,
                            record.flags.control,
                            false,
                        );
                }
                index += 1;
            }
            out.reported = accepted;
        }
        if let Some(write) = out.shape_write() {
            for cover in write.covers.iter().map(|c| c.write) {
                let intersection = |pos: u64| pos.saturating_sub(cover.start).min(cover.len as u64);
                let proved = intersection(accepted);
                let delta = proved - intersection(reported);
                let reason = if final_result && proved < cover.len as u64 {
                    if accepted == 0 && !unknown {
                        Some(RuntimeReason::CarrierRejected)
                    } else {
                        Some(RuntimeReason::PartialProgress)
                    }
                } else {
                    None
                };
                if delta != 0 || reason.is_some() {
                    self.notify_cover_progress(lane, generation, cover, delta, reason);
                    notified = true;
                }
            }
        }
        if final_result && let Some(mut write) = out.take_shape_write() {
            if !unknown && write.overhead != 0 && accepted != 0 {
                let records = out.records();
                let i = records.partition_point(|r| r.end <= accepted);
                let start = i.checked_sub(1).map_or(0, |prev| records[prev].end);
                if accepted > start && records.get(i).is_some_and(|r| r.split_write) {
                    // A partial inner prefix cannot certify the outer envelope.
                    let envelope = self
                        .accounts_mut()
                        .take_prefix(&mut write.payment, write.overhead);
                    self.finish_shape_bytes(envelope, true);
                }
            }
            self.observe_progress(lane.pipe.0, write.observation, 0, true);
            for cover in write.covers.into_iter().rev() {
                self.finish_shape_bytes(cover.payment, unknown);
            }
            self.finish_shape_bytes(write.payment, unknown);
        }
        notified
    }

    fn notify_cover_progress(
        &mut self,
        lane: LaneId,
        generation: Option<u64>,
        cover: CoverWrite,
        delta: u64,
        reason: Option<RuntimeReason>,
    ) {
        let record = self.max_record();
        let s = self.shape.as_deref_mut().expect("cover account");
        s.stats.injection_sent_bytes = s.stats.injection_sent_bytes.saturating_add(delta);
        let mut e = Event::new(
            EventKind::InjectionCarrierCompleted,
            lane.pipe,
            s.micros(self.now),
        )
        .with_lane(lane.lane.0)
        .with_len(crate::util::usize_sat(delta));
        e.request_id = cover.request_id;
        e.request_owner = Some(cover.owner);
        e.reason = reason;
        if let Some(reason) = reason {
            let count = &mut s.stats.runtime_reasons[reason as usize];
            *count = count.saturating_add(1);
        }
        if let Some(i) = s.index(lane.pipe.0)
            && generation == Some(s.pipes[i].instance)
        {
            s.event(i, e.clone(), record);
        }
        self.flush_cover_reports();
        self.push_event(super::CoreEvent::Shaping(Box::new(e)));
    }
}

impl Records<'_> {
    /// Writes a record of `n` bytes of PADDING.
    pub(super) fn padding_record(&mut self, n: usize) {
        debug_assert!(!self.out.in_record());
        self.out.begin_record(self.max_record());
        self.shaping_padding(n);
        self.end_plain();
    }

    /// PADDING bytes.
    pub(super) fn padding(&mut self, n: usize) {
        if n > 0 {
            self.payload(&ZERO[..n]);
        }
    }
}

#[derive(Clone, Copy)]
struct CoverAdmission {
    wire: RecordWire,
    before: usize,
    room: usize,
    standalone: bool,
    rate_out: bool,
    disabled: bool,
    /// What the cover's charge admits.
    limit: u64,
    /// Why the charge admits no more.
    short: RuntimeReason,
    candidate: u64,
}

impl CoverAdmission {
    fn cost(&self, pad: usize) -> usize {
        let base = if self.standalone {
            0
        } else {
            self.wire.wire(self.before)
        };
        self.wire.wire(self.before + pad).saturating_sub(base)
    }

    fn fitting(&self, pad: usize, limit: u64) -> usize {
        let (mut lo, mut hi) = (0, pad);
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if self.cost(mid) as u64 <= limit {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        lo
    }

    /// All due, eligible cover layouts use this refusal order.
    fn decide(
        request: Injection,
        observation: &Observation,
        layout: Option<Self>,
    ) -> Result<Option<(usize, usize)>, RuntimeReason> {
        let gap = if let InjectionAmount::To { bytes, window } = request.amount {
            let (proved, pending) = observation.window(window);
            if proved >= bytes {
                return Err(RuntimeReason::TargetMet);
            }
            Some(bytes.saturating_sub(proved.saturating_add(pending)))
        } else {
            None
        };
        let Some(layout) = layout else {
            return Ok(None);
        };
        if layout.disabled {
            return Err(RuntimeReason::Disabled);
        }
        if layout.rate_out {
            return Err(RuntimeReason::RateLimit);
        }
        let feasible = match request.amount {
            InjectionAmount::Len(len) => len.min(layout.room),
            InjectionAmount::To { .. } => {
                let remaining = gap.expect("target gap").saturating_sub(layout.candidate);
                layout.fitting(layout.room, remaining)
            }
        };
        if feasible == 0 {
            return Err(RuntimeReason::ClippedRoom);
        }
        let cap = |pad, limit| {
            if gap.is_some() {
                layout.fitting(pad, limit)
            } else if layout.cost(pad) as u64 <= limit {
                pad
            } else {
                0
            }
        };
        let pad = cap(feasible, layout.limit);
        if pad == 0 {
            return Err(layout.short);
        }
        Ok(Some((pad, layout.cost(pad))))
    }
}

impl Records<'_> {
    /// Attaches the pending intent to the first eligible ordinary candidate.
    pub(super) fn merge_cover(&mut self, tail: usize) {
        let Some(t) = self.shape.as_ref() else { return };
        if !self.cover_eligible
            || t.lane != 0
            || t.delayed
            || !self.record_cover_candidate
            || !self.out.in_record()
            || self.out.record_len() + tail == 0
        {
            return;
        }
        let p = &t.s.pipes[t.i];
        if p.inject.is_some_and(|r| {
            r.not_before <= t.s.micros(t.now)
                && match r.place {
                    Placement::Standalone => false,
                    Placement::MergeOpportunistic | Placement::MergeNext => true,
                    Placement::MergeStreamFirstFrame => {
                        p.inject_merge.is_some_and(|(batch, index)| {
                            batch == t.s.batch && self.frame_records(index).0 == self.record_index()
                        })
                    }
                }
        }) {
            self.lay_cover(tail, false, false);
        }
    }

    fn lay_cover(&mut self, tail: usize, standalone: bool, rate_out: bool) -> bool {
        let max = self.max_record();
        let Some(t) = self.shape.as_mut() else {
            return false;
        };
        if t.s.pipes[t.i].frozen.is_some() {
            return false;
        }
        let Some(request) = t.s.pipes[t.i].inject else {
            return false;
        };
        let before = self.out.record_len() + tail;
        let width = if standalone {
            self.out.size_width(max)
        } else {
            0
        };
        let placement_max = if standalone {
            max
        } else {
            max.min(t.merge_max)
        };
        let room = self
            .out
            .room()
            .saturating_sub(width + tail)
            .min(placement_max.saturating_sub(before));
        let messages = self.out.is_records();
        let wire = RecordWire {
            size_field: !messages,
            overhead: if standalone && (messages || self.out.is_empty()) {
                t.overhead
            } else {
                0
            },
        };
        let selected = self.out.wire_volume(t.overhead)
            + if standalone {
                0
            } else {
                RecordWire {
                    size_field: !messages,
                    overhead: t.s.pipes[t.i].wire.overhead,
                }
                .wire(before) as u64
            };
        let at = t.at();
        let pays = t.s.accounts.pays(UnitClass::Cover, request.charge);
        let mut admission = CoverAdmission {
            wire,
            before,
            room,
            standalone,
            rate_out,
            candidate: selected,
            disabled: t.s.rules.no_padding || t.s.rules.no_injection,
            limit: pays.map_or(0, |pays| t.s.accounts.room(t.pipe, pays, at)),
            short: RuntimeReason::InsufficientCredit,
        };
        // The first chain that cannot pay the request names the refusal: a `len` request
        // whole, a target a byte of padding.
        let want = match request.amount {
            InjectionAmount::Len(len) => admission.cost(len.min(room)),
            InjectionAmount::To { .. } => admission.cost(1),
        };
        admission.short = match t.s.accounts.shortfall(t.pipe, pays, want as u64, at) {
            Shortfall::Window => RuntimeReason::OverheadLimit,
            Shortfall::Credit => RuntimeReason::InsufficientCredit,
        };
        let mut result =
            CoverAdmission::decide(request, &t.s.pipes[t.i].observation, Some(admission));
        if !standalone
            && room == 0
            && result == Err(RuntimeReason::ClippedRoom)
            && request.place == Placement::MergeOpportunistic
        {
            // The opportunity was this record. Let the ordinary standalone
            // selector handle the remaining request once it reaches release.
            t.s.pipes[t.i].inject = Some(Injection {
                place: Placement::Standalone,
                ..request
            });
            return false;
        }
        // A full batch can leave standalone work to the next write. Other refusals
        // are already final, including reasons ordered before the room check.
        if standalone
            && !self.out.is_empty()
            && room == 0
            && result == Err(RuntimeReason::ClippedRoom)
        {
            return false;
        }
        if self.out.has_deferred_records()
            && let Ok(Some((pad, cost))) = result
        {
            // The cover waits with the records before it, holding what its layout costs.
            let mut reserved = Payment::default();
            let taken =
                t.s.accounts
                    .admit(&mut reserved, t.pipe, pays, Ask::whole(cost as u64), at);
            if taken == cost as u64 {
                t.s.pipes[t.i].frozen = Some(FrozenCover {
                    record: self.out.records().len(),
                    insert: before - tail,
                    admission,
                    pad,
                    reserved,
                });
                return false;
            }
            t.s.accounts.release(reserved, at);
            result = Err(admission.short);
        }
        let p = &mut t.s.pipes[t.i];
        p.inject = None;
        p.inject_merge = None;
        // A layout is written only once paid for.
        let mut payment = Payment::default();
        if let Ok(Some((_, cost))) = result {
            let taken =
                t.s.accounts
                    .admit(&mut payment, t.pipe, pays, Ask::whole(cost as u64), at);
            if taken != cost as u64 {
                t.s.accounts.release(std::mem::take(&mut payment), at);
                result = Err(admission.short);
            }
        }
        let (paid, reason) = match result {
            Ok(Some((pad, cost))) => {
                let head = crate::proto::varint::len((before + pad) as u64);
                let record_start = self.out.stream_len();
                let start = record_start + (head + before - tail) as u64;
                let write = CoverWrite {
                    start,
                    len: pad,
                    request_id: request.id,
                    owner: request.owner,
                };
                if standalone {
                    self.padding_record(pad);
                } else {
                    self.shaping_padding(pad);
                }
                let envelope = wire.overhead as u64;
                (
                    Some(CoverPayment {
                        write,
                        payment,
                        record_start,
                        header_extra: (cost - pad) as u64 - envelope,
                        envelope,
                    }),
                    None,
                )
            }
            Err(reason) => (None, Some(reason)),
            Ok(None) => unreachable!("placement opportunity"),
        };
        let accepted = paid.is_some();
        self.covers.push(CoverOutcome {
            request,
            paid,
            reason,
        });
        accepted
    }
}

#[cfg(all(test, zmux_dev_checkout))]
#[rustfmt::skip]
mod lane_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::super::shaping::{Account, AccountKind, Balance, Charge, Scope, Transfer, Window};

    fn shaping(rules: Rules) -> Shaping {
        let now = Instant::now();
        Shaping::new(rules, Accounts::default(), now, now)
    }

    /// The rules of the built-in budget under `local`.
    fn rules(local: &Limits) -> Rules {
        local.rules_under(&Budget::lightweight())
    }

    /// A budget whose records pay from a direction window alone.
    fn window_budget(ppm: u32, floor: u64, delay: Duration) -> Budget {
        let mut budget = Budget::new(delay);
        let ongoing = budget.add_account(Account::new(
            "ongoing",
            Scope::Direction,
            AccountKind::Window(Window::new(10, ppm, floor)),
        ));
        let charge = budget.add_charge(Charge::new("ongoing", vec![vec![ongoing]]));
        budget.defaults[UnitClass::Record.index()] = Some(charge);
        budget
    }

    fn pipe(s: &mut Shaping, shaper: impl Shaper + 'static) {
        s.pipes.push(PipeShape::new(1, 0));
        s.pipes[0].shaper = Some(Box::new(shaper));
    }

    struct FlushRecords;

    impl Shaper for FlushRecords {
        fn capabilities(&self) -> Caps {
            Caps::PLAN
        }

        fn sample_record(&mut self, _: &RecordView) -> RecordPlan {
            RecordPlan {
                flush: true,
                ..Default::default()
            }
        }
    }

    #[test]
    fn forced_boundary_reserves_and_settles_framing() {
        for floor in [0, 1] {
            let now = Instant::now();
            let mut core =
                SessionCore::new(crate::Config::default(), crate::Role::Client, None, now).unwrap();
            let mut budget = window_budget(0, floor, Duration::ZERO);
            budget.no_injection = true;
            core.shape_budget = Some(Storage::Private(Box::new(budget)));
            core.set_shaping_limits(Limits::default()).unwrap();
            pipe(core.shaping(), FlushRecords);
            core.shaping().pipes[0].caps = Caps::PLAN;
            let mut transmit = TransmitBuf::default();
            let mut records = Records::new(&mut transmit, 8192);
            records.shape = core.shape_lend(1, 0, 8192, now);
            for _ in 0..2 {
                assert!(records.ensure(1));
                records.payload(&[0]);
            }
            assert_eq!(core.shape_finish(&mut records), 1 + floor);
            assert_eq!(core.record_split_counts(1), (floor, 1 - floor));
            let records = transmit.records();
            assert_eq!(
                records
                    .iter()
                    .map(|record| record.extra(false))
                    .sum::<u64>(),
                floor
            );
            if floor != 0 {
                assert_eq!(transmit.write_boundaries(), &[2]);
                assert_eq!(records[1].progress(false, 0, 1), (0, 1));
            } else {
                assert_eq!(transmit.write_boundaries(), &[] as &[usize]);
            }
        }
    }

    /// A balance released at the start pays the padding a zero window cannot, and only
    /// what it paid leaves it.
    #[test]
    fn a_released_tranche_funds_padding_with_a_zero_window() {
        struct ReleaseAndPad;
        impl Shaper for ReleaseAndPad {
            fn capabilities(&self) -> Caps {
                Caps::PLAN
            }
            fn sample_record(&mut self, _: &RecordView) -> RecordPlan {
                RecordPlan {
                    pad: 10,
                    ..Default::default()
                }
            }
            fn on_event(&mut self, event: &Event, effects: &mut Effects) {
                if event.kind == EventKind::Start {
                    effects.transfers.push(Transfer::Release {
                        account: super::super::shaping::AccountId(1),
                        len: 7,
                        for_us: 10_000_000,
                    });
                }
            }
        }

        let now = Instant::now();
        let mut core =
            SessionCore::new(crate::Config::default(), crate::Role::Client, None, now).unwrap();
        core.attach_pipe(PipeId(0), crate::proto::record::Framing::ByteStream, now);
        let mut budget = Budget::new(Duration::ZERO);
        let ongoing = budget.add_account(Account::new(
            "ongoing",
            Scope::Direction,
            AccountKind::Window(Window::new(10, 0, 0)),
        ));
        let burst = budget.add_account(Account::new(
            "burst",
            Scope::Direction,
            AccountKind::Balance(Balance::new(7, 7).with_gated(true)),
        ));
        let charge = budget.add_charge(Charge::new("ongoing", vec![vec![burst, ongoing]]));
        budget.defaults[UnitClass::Record.index()] = Some(charge);
        core.set_shaper_budgeted(
            Some(Arc::new(|_: &ShapedPipe| {
                Some(Box::new(ReleaseAndPad) as Box<dyn Shaper>)
            })),
            budget,
        )
        .unwrap();

        let mut out = TransmitBuf::default();
        core.poll_transmit(PipeId(0), now, &mut out);
        let stats = core.shaping_stats();
        let burst = stats.account("burst").unwrap();
        assert_eq!((burst.released_bytes, burst.reserved_bytes), (7, 7));
        let accepted = out.stream_len();
        assert_eq!(out.records().iter().map(|r| r.extra(false)).sum::<u64>(), 7);
        core.transmit_progress(PipeId(0).lane(0), &mut out, accepted, true, now);
        let stats = core.shaping_stats();
        assert_eq!(stats.account("burst").unwrap().consumed_bytes, 7);
        let ongoing = stats.account("ongoing").unwrap();
        assert_eq!((ongoing.consumed_bytes, ongoing.short_bytes), (0, 0));
        assert_eq!(stats.clipped_bytes, 3);
    }

    /// `set_shaper(None)` disables shaping: every account freezes, the built-in budget's and
    /// the local ones, and enabling again continues them without a second `initial`.
    #[test]
    fn disabling_the_shaper_freezes_every_account() {
        let start = Instant::now();
        let mut core =
            SessionCore::new(crate::Config::default(), crate::Role::Client, None, start).unwrap();
        let mut limits = Limits::default();
        let cap = limits.accounts.len();
        limits.accounts.push(Account::new(
            "cap",
            Scope::Direction,
            AccountKind::Balance(Balance::new(1000, 0).with_per_sec(100)),
        ));
        limits.require.push(super::super::shaping::Require::new(
            super::super::shaping::AccountId(u8::try_from(cap).unwrap()),
        ));
        core.set_shaping_limits(limits).unwrap();
        let readings = |core: &SessionCore| {
            let stats = core.shaping_stats();
            let cap = stats.local_account("cap").unwrap();
            let ongoing = stats.account("ongoing").unwrap();
            (cap.balance, cap.left, ongoing.left)
        };
        core.tick(start + Duration::from_secs(2));
        assert_eq!(readings(&core), (Some(200), Some(200), Some(540)));
        core.set_shaper(None).unwrap();
        core.tick(start + Duration::from_secs(7));
        assert_eq!(readings(&core), (Some(200), Some(0), Some(0)));
        let factory: Arc<dyn Factory> = Arc::new(|_: &ShapedPipe| None);
        core.set_shaper(Some(factory)).unwrap();
        assert_eq!(readings(&core), (Some(200), Some(200), Some(540)));
        core.tick(start + Duration::from_secs(8));
        assert_eq!(readings(&core), (Some(300), Some(300), Some(540)));
    }

    /// While shaping is disabled no handshake shaper plans a Join and no pipe takes a
    /// shaper of its own, so that peer quality reports are not shaped either.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[test]
    fn a_disabled_direction_shapes_no_handshake_and_no_pipe() {
        let now = Instant::now();
        let config = crate::Config {
            shaping: crate::ShapingConfig {
                handshake_shaper: Some(super::super::shaping::HandshakeShaper::new(|_| {
                    Some(UnitPlan::default())
                })),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut core = SessionCore::new(config, crate::Role::Client, None, now).unwrap();
        core.attach_pipe(PipeId(0), crate::proto::record::Framing::ByteStream, now);
        assert!(core.shaping_budget().is_some());
        assert!(core.join_shaper().is_some());
        core.set_shaper(None).unwrap();
        assert!(core.shaping_budget().is_none());
        assert!(core.join_shaper().is_none());
        assert!(!core.set_pipe_shaper(PipeId(0), Some(Box::new(FlushRecords))));
        assert!(core.set_pipe_shaper(PipeId(0), None));
        let records = core.shape_lend(0, 0, 8192, now);
        assert!(
            records.is_none(),
            "a disabled direction lends no shaping state"
        );
        let factory: Arc<dyn Factory> = Arc::new(|_: &ShapedPipe| None);
        core.set_shaper(Some(factory)).unwrap();
        assert!(core.shaping_budget().is_some());
        assert!(core.join_shaper().is_some());
        assert!(core.set_pipe_shaper(PipeId(0), Some(Box::new(FlushRecords))));
    }

    #[test]
    fn builtin_accounts_keep_history_and_payments_private() {
        let now = Instant::now();
        let new =
            || SessionCore::new(crate::Config::default(), crate::Role::Client, None, now).unwrap();
        let mut first = new();
        let second = new();
        assert_eq!(first.accounts().heap_bytes(), 0);
        assert_eq!(first.shaping_budget(), Some(Budget::lightweight()));

        let at = first.shape_at();
        let accounts = first.accounts_mut();
        accounts.attach(1, at);
        accounts.prove_ordinary(Some(Payer::pipe(1)), 0, 0, 20_000, false);
        let pays = accounts.pays(UnitClass::Record, None);
        let mut payment = Payment::default();
        assert_eq!(
            accounts.admit(&mut payment, 1, pays, Ask::whole(100), at),
            100
        );
        accounts.commit(&mut payment, 0);
        // Changing the policy while the write is in flight preserves the
        // account that paid, including the history before the first charge.
        accounts.install(at, None, &Limits::default());
        accounts.prove(&mut payment, 100, at);
        accounts.finish(payment, at, false);
        accounts.install(at, Some(&Budget::lightweight()), &Limits::default());
        let stats = first.shaping_stats();
        let ongoing = stats.account("ongoing").unwrap();
        assert_eq!(ongoing.baseline_bytes, Some(20_000));
        assert_eq!(ongoing.consumed_bytes, 100);
        assert_eq!(first.shape_account_stats(1).0[0].consumed_bytes, 100);
        let untouched = second.shaping_stats();
        let ongoing = untouched.account("ongoing").unwrap();
        assert_eq!(ongoing.baseline_bytes, Some(0));
        assert_eq!(ongoing.consumed_bytes, 0);
        assert_eq!(second.accounts().heap_bytes(), 0);
    }

    /// The attachment a Join's handshake started in the accounts before there is a shaping
    /// state ends, and goes, with its pipe.
    #[test]
    fn a_pipe_without_a_shaping_state_leaves_the_accounts() {
        let now = Instant::now();
        let mut core =
            SessionCore::new(crate::Config::default(), crate::Role::Client, None, now).unwrap();
        assert!(core.shape.is_none());
        let empty = core.accounts().heap_bytes();
        for (pipe, failed) in [(5, false), (6, true)] {
            core.shape_handshake_room(pipe, None);
            assert!(core.accounts().heap_bytes() > empty);
            if failed {
                core.shape_pipe_failed(pipe);
            }
            core.shape_retired(pipe);
            assert!(core.shape.is_none());
            assert_eq!(core.accounts().heap_bytes(), empty);
        }
    }

    /// The records of a split group pay under the charge of its first plan, whatever
    /// charge the plans of the later records name.
    #[test]
    fn a_split_group_pays_under_its_first_plan() {
        struct Split(Option<ChargeId>, bool);
        impl Shaper for Split {
            fn capabilities(&self) -> Caps {
                Caps::PLAN
            }
            fn sample_record(&mut self, _: &RecordView) -> RecordPlan {
                let first = !std::mem::replace(&mut self.1, true);
                RecordPlan {
                    max_len: 64,
                    pad: 2,
                    charge: if first { None } else { self.0 },
                    ..Default::default()
                }
            }
        }

        let now = Instant::now();
        let mut core =
            SessionCore::new(crate::Config::default(), crate::Role::Client, None, now).unwrap();
        let mut budget = window_budget(0, 1000, Duration::ZERO);
        budget.no_injection = true;
        let other = budget.add_account(Account::new(
            "other",
            Scope::Direction,
            AccountKind::Balance(Balance::new(1000, 1000)),
        ));
        let charge = budget.add_charge(Charge::new("other", vec![vec![other]]));
        core.shape_budget = Some(Storage::Private(Box::new(budget)));
        core.set_shaping_limits(Limits::default()).unwrap();
        pipe(core.shaping(), Split(Some(charge), false));
        core.shaping().pipes[0].caps = Caps::PLAN;
        let mut transmit = TransmitBuf::default();
        let mut records = Records::new(&mut transmit, 8192);
        records.shape = core.shape_lend(1, 0, 8192, now);
        for i in 0..3 {
            assert!(records.ensure(40));
            if i != 1 {
                records.elicit();
            }
            records.payload(&[1; 40]);
        }
        assert_eq!(core.shape_finish(&mut records), 3);
        let ends = transmit.records();
        assert!(ends[0].flags.eliciting && !ends[1].flags.eliciting && ends[2].flags.eliciting);
        let stats = core.shaping_stats();
        let ongoing = stats.account("ongoing").unwrap();
        let other = stats.account("other").unwrap();
        assert!(ongoing.reserved_bytes > 0);
        assert_eq!((other.reserved_bytes, other.left), (0, Some(1000)));
    }

    #[test]
    fn merge_cover_uses_only_room_left_below_max_len() {
        struct CutAndPad(usize);
        impl Shaper for CutAndPad {
            fn capabilities(&self) -> Caps {
                Caps::PLAN
            }
            fn sample_record(&mut self, _: &RecordView) -> RecordPlan {
                RecordPlan {
                    max_len: 66,
                    pad: self.0,
                    ..Default::default()
                }
            }
        }

        for place in [
            Placement::MergeNext,
            Placement::MergeOpportunistic,
            Placement::MergeStreamFirstFrame,
        ] {
            for (ordinary, padding, padded, merged) in [
                (60, 0, 60, 4),
                (64, 0, 64, 0),
                (70, 0, 70, 0),
                (60, 6, 65, 0),
            ] {
                let now = Instant::now();
                let mut core =
                    SessionCore::new(crate::Config::default(), crate::Role::Client, None, now)
                        .unwrap();
                let mut budget = Budget::lightweight();
                let ongoing = budget.account("ongoing").unwrap();
                let cover = budget.add_account(Account::new(
                    "cover",
                    Scope::Direction,
                    AccountKind::Balance(Balance::new(100, 100)),
                ));
                let charge =
                    budget.add_charge(Charge::new("cover", vec![vec![cover], vec![ongoing]]));
                budget.defaults[UnitClass::Cover.index()] = Some(charge);
                core.shape_budget = Some(Storage::Private(Box::new(budget)));
                core.set_shaping_limits(Limits::default()).unwrap();
                pipe(core.shaping(), CutAndPad(padding));
                core.shaping().pipes[0].caps = Caps::PLAN;
                let mut out = TransmitBuf::default();
                let mut w = Records::new(&mut out, 8192);
                w.shape = core.shape_lend(1, 0, 8192, now);
                assert!(w.ensure(ordinary));
                w.payload(&[0; 70][..ordinary]);
                w.cover_eligible = true;
                w.record_cover_candidate = true;
                let shape = w.shape.as_mut().unwrap();
                shape.s.pipes[0].inject =
                    Some(Injection::new(1, 0, InjectionAmount::Len(10), place));
                shape.s.pipes[0].inject_merge = Some((shape.s.batch, 0));
                w.end_record();
                if merged != 0 {
                    assert_eq!(w.covers[0].paid.as_ref().unwrap().write.len, merged);
                } else if place == Placement::MergeOpportunistic {
                    assert!(w.covers.is_empty());
                    assert!(w.lay_cover(0, true, false));
                    assert_eq!(w.covers[0].paid.as_ref().unwrap().write.len, 10);
                    assert_eq!(
                        w.covers[0].paid.as_ref().unwrap().record_start,
                        w.out.records()[0].end
                    );
                } else {
                    assert_eq!(w.covers[0].reason, Some(RuntimeReason::ClippedRoom));
                }
                assert_eq!(
                    w.out.records()[0].end,
                    (padded + merged + crate::proto::varint::len((padded + merged) as u64)) as u64
                );
            }
        }
    }

    #[test]
    fn merged_cover_pays_for_size_growth_before_plan_padding() {
        struct Pad;
        impl Shaper for Pad {
            fn capabilities(&self) -> Caps {
                Caps::PLAN
            }
            fn sample_record(&mut self, _: &RecordView) -> RecordPlan {
                RecordPlan {
                    pad: 2,
                    ..RecordPlan::default()
                }
            }
        }

        let now = Instant::now();
        let mut core =
            SessionCore::new(crate::Config::default(), crate::Role::Client, None, now).unwrap();
        let mut budget = Budget::lightweight();
        let cover = budget.add_account(Account::new(
            "cover",
            Scope::Direction,
            AccountKind::Balance(Balance::new(100, 100)),
        ));
        let charge = budget.add_charge(Charge::new("cover", vec![vec![cover]]));
        budget.defaults[UnitClass::Cover.index()] = Some(charge);
        core.shape_budget = Some(Storage::Private(Box::new(budget)));
        core.set_shaping_limits(Limits::default()).unwrap();
        pipe(core.shaping(), Pad);
        core.shaping().pipes[0].caps = Caps::PLAN;
        core.tx = 1;
        let mut output = TransmitBuf::default();
        let mut records = Records::new(&mut output, 8192);
        records.shape = core.shape_lend(1, 0, 8192, now);
        assert!(records.ensure(60));
        records.payload(&[0; 60]);
        records.cover_eligible = true;
        records.record_cover_candidate = true;
        let shape = records.shape.as_mut().unwrap();
        shape.s.pipes[0].inject = Some(Injection::new(
            1,
            0,
            InjectionAmount::Len(4),
            Placement::MergeNext,
        ));
        assert_eq!(core.shape_finish(&mut records), 1);
        assert_eq!(output.shape_write().unwrap().covers[0].header_extra, 1);

        let lane = PipeId(1).lane(0);
        core.transmit_progress(lane, &mut output, 1, false, now);
        let stats = core.shaping_stats();
        assert_eq!(stats.account("cover").unwrap().consumed_bytes, 1);
        assert_eq!(stats.account("ongoing").unwrap().consumed_bytes, 0);
        assert_eq!(stats.account("ongoing").unwrap().baseline_bytes, Some(0));
        core.transmit_progress(lane, &mut output, 65, true, now);
        let stats = core.shaping_stats();
        let cover = stats.account("cover").unwrap();
        let ongoing = stats.account("ongoing").unwrap();
        assert_eq!((cover.consumed_bytes, cover.left), (2, Some(98)));
        assert_eq!((ongoing.consumed_bytes, ongoing.reserved_bytes), (2, 0));
    }

    /// Answers a wake with nothing, or with a time of its own.
    struct Waked(Arc<AtomicUsize>, Option<u64>);

    impl Shaper for Waked {
        fn capabilities(&self) -> Caps {
            Caps::default()
        }
        fn on_event(&mut self, e: &Event, r: &mut Effects) {
            if e.kind == EventKind::Timer {
                self.0.fetch_add(1, Ordering::SeqCst);
                if let Some(at) = self.1 {
                    r.wake = Some(Some(at));
                }
            }
        }
    }

    /// A pipe that ends, failed or retired, leaves the shaping state with
    /// its shaper, which is told once; a retired pipe's wake no longer
    /// drives the session's timer.
    #[test]
    fn cover_admission_uses_stable_reason_priority() {
        let observation = Observation::default();
        let placement = Placement::Standalone;
        let len = Injection::new(1, 0, InjectionAmount::Len(4), placement);
        let target = Injection::new(
            2,
            0,
            InjectionAmount::To {
                bytes: 0,
                window: ObservationWindow::default(),
            },
            placement,
        );
        let mut layout = CoverAdmission {
            wire: RecordWire {
                size_field: true,
                overhead: 0,
            },
            before: 0,
            room: 0,
            standalone: true,
            rate_out: true,
            disabled: true,
            limit: 0,
            short: RuntimeReason::InsufficientCredit,
            candidate: 0,
        };
        assert_eq!(
            CoverAdmission::decide(target, &observation, Some(layout)),
            Err(RuntimeReason::TargetMet)
        );
        assert_eq!(
            CoverAdmission::decide(len, &observation, Some(layout)),
            Err(RuntimeReason::Disabled)
        );
        layout.disabled = false;
        assert_eq!(
            CoverAdmission::decide(len, &observation, Some(layout)),
            Err(RuntimeReason::RateLimit)
        );
        layout.rate_out = false;
        assert_eq!(
            CoverAdmission::decide(len, &observation, Some(layout)),
            Err(RuntimeReason::ClippedRoom)
        );
        layout.room = 4;
        assert_eq!(
            CoverAdmission::decide(len, &observation, Some(layout)),
            Err(RuntimeReason::InsufficientCredit)
        );
        layout.short = RuntimeReason::OverheadLimit;
        assert_eq!(
            CoverAdmission::decide(len, &observation, Some(layout)),
            Err(RuntimeReason::OverheadLimit)
        );
        layout.limit = 5;
        assert_eq!(
            CoverAdmission::decide(len, &observation, Some(layout)),
            Ok(Some((4, 5)))
        );
    }

    #[test]
    fn an_ended_pipe_leaves_the_shaping_state() {
        for kind in [EventKind::Stopped, EventKind::PipeFailed] {
            let mut s = shaping(Rules::default());
            let woken = Arc::new(AtomicUsize::new(0));
            pipe(&mut s, Waked(woken, Some(1)));
            assert!(s.index(1).is_some());
            s.pipe_ended(1, kind, Instant::now());
            assert!(s.index(1).is_none(), "{kind:?}");
            assert_eq!(s.pipes.len(), 0);
        }
    }

    /// The core's release point: a `PipeRetired` event, pushed as the
    /// retirement paths push it, takes the pipe's shaping state with it.
    #[test]
    fn a_retired_pipe_event_releases_its_shaping_state() {
        let now = Instant::now();
        let mut core =
            SessionCore::new(crate::Config::default(), crate::Role::Client, None, now).unwrap();
        let woken = Arc::new(AtomicUsize::new(0));
        pipe(core.shaping(), Waked(woken, Some(1)));
        assert!(core.shaping().index(1).is_some());
        let request = Injection::new(1, 0, InjectionAmount::Len(1), Placement::Standalone);
        let reasons = [
            RuntimeReason::Disabled,
            RuntimeReason::RateLimit,
            RuntimeReason::ClippedRoom,
            RuntimeReason::InsufficientCredit,
            RuntimeReason::OverheadLimit,
            RuntimeReason::TargetMet,
            RuntimeReason::Cancelled,
        ];
        for reason in reasons {
            core.shaping().adjudicate(0, request, 0, Err(reason), 0);
        }
        let counts = core.pipe_injection_counts(1);
        assert_eq!(counts.rejected, 5);
        assert_eq!(counts.target_met, 1);
        assert_eq!(counts.disabled, 1);
        assert_eq!(counts.rate_limit, 1);
        assert_eq!(counts.clipped_room, 1);
        assert_eq!(counts.insufficient_credit, 1);
        assert_eq!(counts.overhead_limit, 1);
        core.push_event(crate::proto::session::CoreEvent::PipeRetired {
            pipe: PipeId(1),
            join_failure: None,
            failed: false,
        });
        assert!(core.shaping().index(1).is_none());
        assert_eq!(core.pipe_injection_counts(1).rejected, 0);
    }

    #[test]
    fn hold_bound_uses_the_budget_and_local_prohibition() {
        let mut limits = Limits::default();
        assert_eq!(
            shaping(rules(&limits)).hold_bound(),
            Duration::from_micros(2000)
        );
        let budget = window_budget(0, 0, Duration::from_millis(300));
        assert_eq!(
            shaping(limits.rules_under(&budget)).hold_bound(),
            Duration::from_millis(300)
        );
        limits.max_added_delay = Some(Duration::from_millis(100));
        assert_eq!(
            shaping(limits.rules_under(&budget)).hold_bound(),
            Duration::from_millis(100)
        );
        limits.no_pause = true;
        assert_eq!(
            shaping(limits.rules_under(&budget)).hold_bound(),
            Duration::ZERO
        );
    }

    fn pause_to(s: &mut Shaping, at: u64, now: Instant) {
        let effects = Effects {
            gate: Some(super::super::shaping::Gate::new(at, 0, 0)),
            ..Effects::default()
        };
        s.apply(0, &effects, now, 1200, None);
    }

    #[test]
    fn repeated_pauses_count_once() {
        let budget = window_budget(0, 0, Duration::from_millis(100));
        let mut s = shaping(Limits::default().rules_under(&budget));
        pipe(&mut s, Waked(Arc::default(), None));
        let now = s.base;
        pause_to(&mut s, 500_000, now);
        assert_eq!(s.stats.stall_spent, Duration::ZERO);
        assert_eq!(s.pipes[0].hold, Some(now + Duration::from_millis(500)));
        assert_eq!(s.stats.clamped, 1);
        for _ in 0..5 {
            pause_to(&mut s, 500_000, now);
        }
        assert_eq!(s.stats.stall_spent, Duration::ZERO);
        assert_eq!(s.stats.clamped, 1);
        // Only the extension counts.
        pause_to(&mut s, 510_000, now);
        assert_eq!(s.pipes[0].hold, Some(now + Duration::from_millis(510)));
        assert_eq!(s.stats.clamped, 1);
    }

    /// A shaper's times take a duration of any size.
    #[test]
    fn the_longest_duration_does_not_panic() {
        let now = Instant::now();
        assert!(later(now, Duration::MAX) > now);
        let mut s = shaping(rules(&Limits::default()));
        assert!(
            s.pause(Duration::MAX, now, Duration::ZERO)
                .is_some_and(|t| t > now)
        );
    }

    #[test]
    fn switches_and_the_default_bound_reduce_a_pause() {
        let now = Instant::now();
        let five = Duration::from_secs(5);
        let mut s = shaping(rules(&Limits::default()));
        assert_eq!(
            s.pause(five, now, Duration::ZERO),
            Some(now + Duration::from_micros(2000))
        );
        assert_eq!(s.stats.clamped, 1);
        let mut s = shaping(rules(&Limits {
            no_pause: true,
            ..Limits::default()
        }));
        assert_eq!(s.pause(five, now, Duration::ZERO), None);
        assert_eq!(s.stats.stall_spent, Duration::ZERO);
    }
}
