//! Executes the [`Shaper`]s of the outbound pipes within the protocol's
//! limits and the session's [`Limits`]. Nothing here exists until a
//! factory, an instance or something to meter is set: the paths that
//! consult it test `SessionCore::shape` for `None`.
//!
//! While a batch is built the state moves into the batch's [`Records`]
//! ([`ShapeTx`]) and comes back when the batch ends; stream events of that
//! time wait in `SessionCore::shape_pending`.

use std::collections::{BTreeMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::output::Records;
use super::pipes::Attachment;
use super::shape_account::{TokenBucket, WireAccount};
use super::shape_ledger::{Dispatch, Grants, Reservation};
use super::shaping::{
    Budget, Caps, DatagramPlan, DatagramView, Effects, Event, EventKind, Factory, Injection,
    InjectionAmount, JoinDispatch, JoinUnit, Limits, MAX_ACCOUNT_RATE, Meters, ObservationWindow,
    Placement, RecordPlan, RecordView, RecordWire, RuntimeReason, ShapedPipe, Shaper, Stats,
    UnitKind, UnitPlan, burst_floor,
};
use super::transmit::{CoverWrite, ShapeWrite};
use super::{CarrierKind, LaneId, PipeId, SessionCore, State, TransmitBuf};

/// Backs PADDING frames (0x00 bytes).
static ZERO: [u8; 65535] = [0; 65535];

#[derive(Clone, Copy, Default)]
pub(super) struct InjectionCounts {
    pub(super) accepted: u64,
    pub(super) target_met: u64,
    pub(super) disabled: u64,
    pub(super) rate_limit: u64,
    pub(super) clipped_room: u64,
    pub(super) insufficient_cover_credit: u64,
    pub(super) overhead_limit: u64,
}

impl InjectionCounts {
    pub(super) fn rejected(self) -> u64 {
        [
            self.disabled,
            self.rate_limit,
            self.clipped_room,
            self.insufficient_cover_credit,
            self.overhead_limit,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }

    fn record(&mut self, reason: Option<RuntimeReason>) {
        let count = match reason {
            None => &mut self.accepted,
            Some(RuntimeReason::TargetMet) => &mut self.target_met,
            Some(RuntimeReason::Disabled) => &mut self.disabled,
            Some(RuntimeReason::RateLimit) => &mut self.rate_limit,
            Some(RuntimeReason::ClippedRoom) => &mut self.clipped_room,
            Some(RuntimeReason::InsufficientCoverCredit) => &mut self.insufficient_cover_credit,
            Some(RuntimeReason::OverheadLimit) => &mut self.overhead_limit,
            Some(_) => return,
        };
        *count = count.saturating_add(1);
    }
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
    eliciting: Option<usize>,
}

// The ordinary bytes stay unsealed. Only the current intent can own this
// insertion point, its cover credit and its grant/window reservation.
struct FrozenCover {
    record: usize,
    insert: usize,
    admission: CoverAdmission,
    pad: usize,
    reserved: Reservation,
    protect_target: bool,
}

pub(crate) struct Shaping {
    held_records: BTreeMap<u64, HeldRecords>,
    frozen_window: u64,
    frozen_credit: u64,
    factory: Option<Arc<dyn Factory>>,
    /// Bumped by `set_shaper`: an instance of an older one is replaced.
    generation: u64,
    next_instance: u64,
    /// The local limits under the budget.
    limits: Limits,
    account: WireAccount,
    grant_account: WireAccount,
    grants: Grants,
    /// The session's bytes earned, as of the last batch.
    earn: u64,
    pub(super) stats: Stats,
    injection_counts: InjectionCounts,
    pipe_record_splits: BTreeMap<u64, (u64, u64)>,
    pipe_injection_counts: BTreeMap<u64, InjectionCounts>,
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
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    establish_imported: bool,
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
    gate_wait: Duration,
    /// The planned record's earliest send time (`RecordPlan::delay`):
    /// until then the pipe sends nothing but `CONNECTION_CLOSE`, and the
    /// frames owed meanwhile wait in that record.
    delay_until: Option<Instant>,
    /// Stream data waits until then (a gate's pause).
    hold: Option<Instant>,
    /// The latest `pause_until` taken, whose pause is counted.
    paused_until: u64,
    /// Gates applied: a batch that sees it change takes the new gate's
    /// room.
    gates: u64,
    /// The rate as answered; the bucket holds the rate in force.
    rate_asked: u64,
    bucket: TokenBucket,
    /// Start of the current contiguous shaping gate interval.
    held_since: Option<u64>,
    inject: Option<Injection>,
    frozen: Option<FrozenCover>,
    observation: Observation,
    imported_join: bool,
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
            gate_wait: Duration::ZERO,
            delay_until: None,
            hold: None,
            paused_until: 0,
            gates: 0,
            rate_asked: 0,
            bucket: TokenBucket::default(),
            held_since: None,
            inject: None,
            frozen: None,
            observation: Observation::default(),
            imported_join: false,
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

    fn held(&self, now: Instant, us: u64, max: Duration) -> bool {
        self.shaper.is_some()
            && !max.is_zero()
            && self
                .held_since
                .is_none_or(|start| Duration::from_micros(us.saturating_sub(start)) < max)
            && (self.hold.is_some_and(|h| now < h)
                || self.bucket.rate > 0 && self.bucket_at(us).held())
    }
}

impl Shaping {
    /// `H_p`: the longest the next pause may
    /// last; zero when none may or nothing bounds one.
    pub(super) fn hold_bound(&self) -> Duration {
        self.limits.max_added_delay()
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

    pub(super) fn new(limits: Limits, base: Instant, now: Instant, earn: u64) -> Self {
        let mut account = WireAccount::default();
        let us = u64::try_from(now.saturating_duration_since(base).as_micros()).unwrap_or(u64::MAX);
        account.set(us, limits.wire);
        let mut grant_account = WireAccount::default();
        grant_account.set(us, limits.grant);
        Self {
            held_records: BTreeMap::new(),
            frozen_window: 0,
            frozen_credit: 0,
            factory: None,
            generation: 0,
            next_instance: 0,
            limits,
            account,
            grant_account,
            grants: Grants::default(),
            earn,
            stats: Stats::default(),
            injection_counts: InjectionCounts::default(),
            pipe_record_splits: BTreeMap::new(),
            pipe_injection_counts: BTreeMap::new(),
            pipes: Vec::new(),
            base,
            batch: 0,
            feedback: VecDeque::new(),
            reports: Vec::new(),
            initial_wire: BTreeMap::new(),
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            establish_imported: false,
        }
    }

    /// Puts new limits in force; the account carries over.
    fn set_limits(&mut self, limits: Limits, now: Instant) {
        // Baseline expiry preserves a bound target. A newly tightened profile
        // still applies at delivery, independently of the owner's delay limit.
        let tighter = [
            (self.limits.profile, limits.profile),
            (self.limits.local_profile, limits.local_profile),
        ]
        .into_iter()
        .any(|(old, new)| {
            new.is_some_and(|new| {
                old.is_none_or(|old| {
                    new.window_seconds != old.window_seconds
                        || new.extra_bytes_ppm < old.extra_bytes_ppm
                        || new.floor_bytes < old.floor_bytes
                })
            })
        });
        if tighter {
            for cover in self.pipes.iter_mut().filter_map(|p| p.frozen.as_mut()) {
                cover.protect_target = false;
            }
        }
        self.limits = limits;
        for held in self.held_records.values_mut() {
            let cap = later(held.selected, limits.max_added_delay());
            for delivery in &mut held.deliveries {
                delivery.due = delivery.due.min(cap);
            }
        }
        let us = self.micros(now);
        self.account.set(us, limits.wire);
        self.grant_account.set(us, limits.grant);
        self.grants.expire(us);
        for i in 0..self.pipes.len() {
            let p = &mut self.pipes[i];
            if limits.no_pause {
                p.hold = None;
                p.rate_asked = 0;
                p.bucket = TokenBucket::default();
                p.gates += 1;
                self.settle_held(i);
            } else if let Some(hold) = p.hold {
                let start = p
                    .held_since
                    .map_or(now, |us| later(self.base, Duration::from_micros(us)));
                p.hold = Some(
                    hold.min(later(start, limits.max_added_delay()))
                        .max(now.min(hold)),
                );
            }
            let p = &mut self.pipes[i];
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

    /// The session clock as last seen by the account.
    const fn account_now(&self) -> u64 {
        self.account.last_us
    }

    /// Finishes the gate's accumulated eligible stream wait.
    fn settle_held(&mut self, i: usize) -> Duration {
        self.pipes[i].held_since = None;
        let elapsed = std::mem::take(&mut self.pipes[i].gate_wait);
        self.stats.stall_spent = self.stats.stall_spent.saturating_add(elapsed);
        self.stats.max_added_delay = self.stats.max_added_delay.max(elapsed);
        elapsed
    }

    /// The session's readings at `us`.
    fn meters(&self, us: u64) -> Meters {
        let mut account = self.account;
        account.accrue(us, 0);
        let stall = u64::try_from(self.stats.stall_spent.as_micros()).unwrap_or(u64::MAX);
        let mut m = Meters::new(account.left(), u64::MAX, account.spent, self.earn);
        m.stall_spent = stall;
        m
    }

    /// `now` on the session clock.
    fn pipe_meters(&self, i: usize, us: u64) -> Meters {
        let mut meters = self.meters(us);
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
                assert!(
                    self.account.charge(now, cost as u64),
                    "checked cover layout"
                );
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

    fn take_frozen(&mut self, i: usize) -> Option<FrozenCover> {
        let cover = self.pipes[i].frozen.take()?;
        self.frozen_window -= cover.reserved.window;
        self.frozen_credit -= cover.reserved.bytes();
        Some(cover)
    }

    fn release_frozen(&mut self, i: usize, now: u64) {
        if let Some(cover) = self.take_frozen(i) {
            self.grants.release(cover.reserved, now, false);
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
            self.settle_held(i);
            let p = &self.pipes[i];
            let elapsed = p.record_wait;
            let carried = p.delay_prior.saturating_add(elapsed);
            self.stats.stall_spent = self.stats.stall_spent.saturating_add(elapsed);
            self.stats.max_added_delay = self.stats.max_added_delay.max(carried);
            self.pipes[i] = PipeShape::new(pipe, self.generation);
            self.pipes[i].delay_prior = carried;
            i
        } else {
            self.pipes.push(PipeShape::new(pipe, self.generation));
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
        self.settle_held(i);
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
        if self.pipes[i].caps.contains(Caps::BUDGET) {
            e.meters = self.pipe_meters(i, e.now);
        }
        let mut r = Effects::default();
        if self.call(i, |x| x.on_event(&e, &mut r)) {
            if e.kind.may_inject() {
                self.apply(i, &r, self.instant(e.now), record, Some(&e));
            } else if e.kind == EventKind::InjectionCarrierCompleted {
                self.take_grants(i, e.now, &r.grants);
            }
        }
    }

    fn take_grants(&mut self, i: usize, us: u64, requests: &[u64]) {
        if !requests.is_empty() {
            self.grants.expire(us);
            self.grant_account.accrue(us, 0);
            let window = self
                .limits
                .profile
                .unwrap_or(super::shaping::ProfileLimits::LIGHTWEIGHT)
                .window_seconds;
            let expires = us.saturating_add(u64::from(window) * 1_000_000);
            let pipe = self.pipes[i].pipe;
            for &asked in requests {
                let amount = asked.min(self.grant_account.left());
                if self.grant_account.charge(us, amount) {
                    self.grants.issue(pipe, expires, amount);
                }
            }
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
        self.take_grants(i, us, &r.grants);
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
        if let Some(g) = r.gate.filter(|_| !self.limits.no_pause) {
            let (burst, raised) = burst_floor(g.burst, record as u64);
            let rate = g.rate.min(MAX_ACCOUNT_RATE);
            let bound = self.limits.max_added_delay();
            let p = &mut self.pipes[i];
            let was_held = p.held(now, us, bound);
            let rated = p.rate_asked != rate || p.bucket.burst != burst.cast_signed();
            let paused = g.pause_until > p.paused_until && g.pause_until > us;
            if paused {
                p.paused_until = g.pause_until;
                let start = p.held_since.filter(|_| was_held).unwrap_or(us);
                let cap =
                    start.saturating_add(u64::try_from(bound.as_micros()).unwrap_or(u64::MAX));
                let until = g.pause_until.min(cap);
                p.hold = Some(later(now, Duration::from_micros(until.saturating_sub(us))));
                if until < g.pause_until {
                    self.stats.clamped += 1;
                    self.stats.runtime_reasons[RuntimeReason::PolicyDeadline as usize] += 1;
                }
                if !was_held {
                    p.held_since = Some(us);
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
        let delay = bounded_delay(self.limits, asked, prior);
        if delay < asked {
            self.stats.clamped += 1;
            self.stats.runtime_reasons[RuntimeReason::PolicyDeadline as usize] += 1;
        }
        (!delay.is_zero()).then(|| later(now, delay))
    }

    fn max_added_delay(&self) -> Duration {
        self.pipes
            .iter()
            .map(|pipe| {
                pipe.delay_prior
                    .saturating_add(pipe.record_wait)
                    .max(pipe.gate_wait)
            })
            .fold(self.stats.max_added_delay, Duration::max)
    }

    pub(super) fn held(&self, pipe: u64, now: Instant) -> bool {
        let us = self.micros(now);
        self.index(pipe)
            .is_some_and(|i| self.pipes[i].held(now, us, self.limits.max_added_delay()))
    }

    pub(super) fn delayed(&self, pipe: u64, now: Instant, ack: Option<Instant>) -> bool {
        self.index(pipe)
            .is_some_and(|i| self.pipes[i].delayed(now, ack))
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

    /// When a held pipe is released.
    fn release(&self, i: usize, now: Instant) -> Instant {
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
        if let Some(start) = p.held_since {
            t = t.min(later(self.instant(start), self.limits.max_added_delay()));
        }
        t.max(now)
    }

    /// The shaper weight of `pipe`: `None` when the pipe has no shaper, `Some(None)` when
    /// its shaper sets no weight.
    #[allow(
        clippy::option_option,
        reason = "no shaper and a shaper without a weight differ for the scheduler"
    )]
    pub(super) fn weight(&self, pipe: u64) -> Option<Option<u32>> {
        let p = &self.pipes[self.index(pipe)?];
        p.shaper.is_some().then_some(p.weight)
    }

    /// Stream data room of a batch by the gate: `None` unbounded.
    fn room(&mut self, i: usize, now: Instant) -> (Option<u64>, Duration) {
        let us = self.micros(now);
        let bound = self.limits.max_added_delay();
        let p = &mut self.pipes[i];
        if p.held(now, us, bound) {
            return (Some(0), Duration::ZERO);
        }
        p.bucket.fill(us);
        p.hold = None;
        let room = (p.bucket.rate != 0 && !p.bucket.held())
            .then_some(p.bucket.tokens.max(0).cast_unsigned());
        let prior = self.settle_held(i);
        (room, prior)
    }

    /// The earliest shaping deadline; `data` whether stream data waits,
    /// `ack` the deadline of a `PIPE_ACK` a pipe's next record carries.
    pub(super) fn deadline(
        &self,
        now: Instant,
        data: bool,
        ack: impl Fn(u64) -> Option<Instant>,
    ) -> Option<Instant> {
        let mut t = (!self.feedback.is_empty()).then_some(now);
        let mut at = |x: Instant| t = Some(t.map_or(x, |t| t.min(x)));
        let us = self.micros(now);
        for (i, p) in self
            .pipes
            .iter()
            .enumerate()
            .filter(|(_, p)| p.shaper.is_some())
        {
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
            if data && p.held(now, us, self.limits.max_added_delay()) {
                at(self.release(i, now));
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
            self.settle_held(i);
            let p = &self.pipes[i];
            self.stats.stall_spent = self.stats.stall_spent.saturating_add(p.record_wait);
            self.stats.max_added_delay = self
                .stats
                .max_added_delay
                .max(p.delay_prior + p.record_wait);
            self.release_frozen(i, self.micros(now));
            self.pipes.remove(i);
        }
        self.initial_wire.remove(&pipe);
    }
}

/// The shaping state lent to a batch.
pub(super) struct ShapeTx {
    s: Box<Shaping>,
    window_room: Option<u64>,
    extra_used: u64,
    split_reservation: Reservation,
    /// The effective `MaxLen`, retained through padding and cover placement.
    merge_max: usize,
    cover_cost: u64,
    i: usize,
    pipe: u64,
    lane: u64,
    now: Instant,
    /// The carrier's write overhead.
    overhead: usize,
    /// The deadline of a `PIPE_ACK` the batch's records carry: a shaping
    /// delay ends there.
    ack: Option<Instant>,
    gate_delay: Duration,
    pub(super) datagram_delay_left: Duration,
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

/// `now + d` for a duration of a shaper, of any size: one beyond the clock's
/// range is a time that does not come in the life of a session.
pub(super) fn later(now: Instant, d: Duration) -> Instant {
    const FAR: Duration = Duration::from_secs(1 << 32);
    now.checked_add(d)
        .or_else(|| now.checked_add(FAR))
        .unwrap_or(now)
}

pub(super) fn bounded_delay(limits: Limits, asked: Duration, prior: Duration) -> Duration {
    asked.min(limits.max_added_delay().saturating_sub(prior))
}

#[derive(Clone, Copy)]
pub(super) struct CoverOutcome {
    request: Injection,
    write: Option<CoverWrite>,
    cost: usize,
    reason: Option<RuntimeReason>,
    standalone: bool,
}

impl ShapeTx {
    fn extra_room(&self) -> u64 {
        self.window_room.map_or(0, |room| {
            room.saturating_sub(self.s.frozen_window)
                .saturating_add(self.s.grants.room(self.s.micros(self.now)))
                .saturating_sub(self.extra_used)
        })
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
        if s.limits.no_padding && (plan.pad_to | plan.pad_multiple | plan.pad) != 0 {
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
        let prior = s.pipes[i]
            .delay_prior
            .saturating_add(std::mem::take(&mut self.gate_delay));
        let bounded = delay.min(self.datagram_delay_left);
        if bounded < delay {
            s.stats.clamped += 1;
            s.stats.runtime_reasons[RuntimeReason::PolicyDeadline as usize] += 1;
        }
        s.pipes[i].delay_until = s.pause(bounded, now, prior);
        s.pipes[i].delay_prior = prior;
        s.pipes[i].delay_start = s.pipes[i].delay_until.map(|_| now);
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
        let (room, delay) = self.s.room(self.i, self.now);
        self.room = room;
        self.gate_delay = self.gate_delay.max(delay);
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
            .limits
            .max_added_delay()
            .saturating_sub(self.s.pipes[self.i].delay_prior + self.s.pipes[self.i].record_wait)
            .min(self.datagram_delay_left)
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

    pub(super) fn account_splits(&mut self, count: usize, cost: usize, accept: bool) {
        if accept {
            let reserved = self
                .s
                .grants
                .reserve(self.pipe, self.s.micros(self.now), cost as u64);
            self.extra_used += reserved.window;
            self.split_reservation.append(reserved);
        }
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
    }

    pub(super) fn release_at(&self, delay: Duration) -> Instant {
        let end = later(self.now, delay);
        self.ack.map_or(end, |ack| end.min(ack).max(self.now))
    }

    pub(super) fn flush_affordable(&self) -> bool {
        self.extra_room() >= self.overhead as u64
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
        self.extra_used += (wire.wire(body + len) - wire.wire(body)) as u64;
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
        let room = self.extra_room();
        let s = &mut *self.s;
        let p = &s.pipes[self.i];
        let wire = p.wire;
        let base = wire.wire(len);
        let most = want.min(avail);
        let budget = crate::util::usize_sat(room).min(wire.wire(len + most) - base);
        let pad = most.min(
            wire.frames_within(base.saturating_add(budget))
                .saturating_sub(len),
        );
        let extra = wire.wire(len + pad) - base;
        self.extra_used += extra as u64;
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
        let prior = std::mem::take(&mut p.delay_prior);
        p.delay_start = None;
        p.delay_until = None;
        let elapsed = std::mem::take(&mut p.record_wait);
        s.stats.stall_spent = s.stats.stall_spent.saturating_add(elapsed);
        s.stats.max_added_delay = s.stats.max_added_delay.max(prior.saturating_add(elapsed));
        p.seq += 1;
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

    /// Installs `factory` on every outbound pipe, with no configuration budget; `None`: no
    /// shaping. The account carries over.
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
        budget.validate_under(&self.shaping_limits())?;
        if let Some(factory) = &factory {
            Self::validate_gate(
                factory.required_gate_wait(Self::shape_preamble_bound()),
                self.shaping_limits().under(&budget),
            )?;
        }
        self.clear_native_plans();
        self.shape_budget = factory.as_ref().map(|_| Box::new(budget));
        let limits = self.shaping_limits_in_force();
        let now = self.now;
        self.shaping().set_limits(limits, now);
        self.install_shaper(factory);
        Ok(())
    }

    fn install_shaper(&mut self, factory: Option<Arc<dyn Factory>>) {
        if let Some(mp) = &mut self.mp {
            mp.acks_mut().invalidate_backlog();
        }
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
    /// nothing. The account's spending carries over.
    pub fn set_shaping_limits(&mut self, limits: Limits) -> Result<(), crate::InvalidConfig> {
        limits.validate()?;
        if let Some(budget) = self.shape_budget.as_deref()
            && let Some(s) = self.shape.as_deref()
        {
            budget.validate_under(&limits)?;
            let effective = limits.under(budget);
            let preamble = Self::shape_preamble_bound();
            if let Some(factory) = &s.factory {
                Self::validate_gate(factory.required_gate_wait(preamble), effective)?;
            }
            for pipe in &s.pipes {
                if let Some(shaper) = &pipe.shaper {
                    Self::validate_gate(shaper.required_gate_wait(preamble), effective)?;
                }
            }
        }
        Arc::make_mut(&mut self.config).shaping_limits = Some(Box::new(limits));
        let eff = self.shaping_limits_in_force();
        let now = self.now;
        self.shaping().set_limits(eff, now);
        self.constrain_native_flows();
        Ok(())
    }

    const fn shape_preamble_bound() -> u64 {
        // A peer can increase the advertised allowance at confirmation.
        super::api::MAX_LOCAL_PREAMBLE
    }

    fn validate_gate(required: Duration, limits: Limits) -> Result<(), crate::InvalidConfig> {
        if !limits.no_pause && required > limits.max_added_delay() {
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
            .shaping_limits
            .as_deref()
            .copied()
            .unwrap_or_default()
    }

    /// The local limits under the budget.
    pub fn shaping_limits_in_force(&self) -> Limits {
        let limits = self.shaping_limits();
        self.shape_budget.as_deref().map_or_else(
            || {
                let mut disabled = limits;
                disabled.wire = None;
                disabled.grant = None;
                disabled.profile = None;
                disabled
            },
            |budget| limits.under(budget),
        )
    }

    /// The session's readings at the last owner input.
    pub fn shaping_meters(&self) -> Meters {
        self.shaping_meters_at(self.now)
    }

    pub(crate) fn shaping_meters_at(&self, now: Instant) -> Meters {
        self.shape.as_deref().map_or_else(
            || {
                let mut meters = Meters::new(0, u64::MAX, 0, self.earn_bytes);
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
                    .map_or_else(|| s.meters(us), |i| s.pipe_meters(i, us))
            },
        )
    }

    /// Reserves the structural layout before the seal callback writes it.
    pub(super) fn seal_shaped_join<T, E>(
        &mut self,
        pipe: u64,
        overhead: usize,
        extra_at: usize,
        extra: usize,
        seal: impl FnOnce() -> Result<(Vec<u8>, T), E>,
    ) -> Result<(JoinUnit, T), E> {
        if extra != 0 {
            self.shaping().stats.handshake_reserved_bytes += extra as u64;
        }
        match seal() {
            Ok((bytes, state)) => {
                assert!(extra_at.saturating_add(extra) <= bytes.len());
                let observation =
                    self.observe_dispatch(pipe, bytes.len().saturating_add(overhead) as u64);
                let dispatch = JoinDispatch {
                    at: self.shape_second(),
                    pipe,
                    overhead,
                    observation,
                    extra_at,
                    extra,
                };
                Ok((JoinUnit::new(bytes, dispatch), state))
            }
            Err(error) => {
                if extra != 0 {
                    self.shaping().stats.handshake_reserved_bytes -= extra as u64;
                }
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
        let Some(dispatch) = unit.dispatch.take() else {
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
        } else if wire != 0 && !self.is_retired(dispatch.pipe) {
            if let Some(shaping) = self.shape.as_deref_mut() {
                if let Some(i) = shaping.index(dispatch.pipe) {
                    shaping.pipes[i].observation.prove(0, wire as u64);
                } else {
                    let total = shaping.initial_wire.entry(dispatch.pipe).or_default();
                    *total = total.saturating_add(wire as u64);
                }
            } else {
                let entry = self
                    .mp_mut()
                    .join_wire
                    .get_or_insert_default()
                    .entry(dispatch.pipe)
                    .or_default();
                entry.bytes = entry.bytes.saturating_add(wire as u64);
            }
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

        let extra = accepted
            .saturating_sub(dispatch.extra_at)
            .min(dispatch.extra);
        let ledger_now = self.shape_ledger_now();
        self.shape_ledger
            .prove_baseline(dispatch.at, ledger_now, (wire - extra) as u64);
        if dispatch.extra != 0 {
            let stats = &mut self.shaping().stats;
            stats.handshake_reserved_bytes -= dispatch.extra as u64;
            stats.handshake_measured_bytes =
                stats.handshake_measured_bytes.saturating_add(extra as u64);
            if unknown {
                stats.handshake_unresolved_bytes = stats
                    .handshake_unresolved_bytes
                    .saturating_add((dispatch.extra - extra) as u64);
            }
        }
    }

    /// Validates and transfers completed Establish layouts as one owner operation.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn complete_establish(
        &mut self,
        receipts: super::shaping::EstablishReceipts,
    ) -> Result<(), crate::InvalidConfig> {
        if receipts[0].is_none() && receipts[1].is_some() {
            return Err(crate::InvalidConfig::new(
                "shaping Establish",
                "missing first structural receipt",
            ));
        }
        if receipts[0].is_none() {
            return Ok(());
        }
        let mut last = None;
        let delay_bound = self.shape_budget.as_ref().map_or_else(
            || self.shaping_limits().max_added_delay(),
            |_| self.shaping_limits_in_force().max_added_delay(),
        );
        for receipt in receipts.iter().flatten() {
            if receipt.extra > receipt.allowance
                || receipt.allowance > crate::proto::seal::HANDSHAKE_MESSAGE_FLOOR as u64
                || receipt.delay > delay_bound
                || last.is_some_and(|at| receipt.at < at)
                || receipt.at > self.now
            {
                return Err(crate::InvalidConfig::new(
                    "shaping Establish",
                    "invalid structural receipt",
                ));
            }
            last = Some(receipt.at);
        }
        if self.shaping().establish_imported {
            return Ok(());
        }
        self.shaping().establish_imported = true;
        // A session created after Establish uses the first outbound message as
        // its observation clock origin, before any records have been dispatched.
        if let [Some(first), _] = receipts {
            self.started = self.started.min(first.at);
            if let Some(shaping) = &mut self.shape {
                shaping.base = self.started;
                shaping.account.last_us = self
                    .now
                    .saturating_duration_since(self.started)
                    .as_micros()
                    .try_into()
                    .unwrap_or(u64::MAX);
            }
        }
        for receipt in receipts.into_iter().flatten() {
            let at = receipt.at.saturating_duration_since(self.started).as_secs();
            let ledger_now = self.shape_ledger_now();
            self.shape_ledger
                .prove_baseline(at, ledger_now, receipt.baseline);
            let shaping = self.shaping();
            let wire = receipt.baseline.saturating_add(receipt.extra);
            if let Some(i) = shaping.index(0) {
                shaping.pipes[i].observation.prove(0, wire);
            } else {
                let total = shaping.initial_wire.entry(0).or_default();
                *total = total.saturating_add(wire);
            }
            let stats = &mut shaping.stats;
            stats.handshake_measured_bytes =
                stats.handshake_measured_bytes.saturating_add(receipt.extra);
            stats.stall_spent = stats.stall_spent.saturating_add(receipt.delay);
            stats.max_added_delay = stats.max_added_delay.max(receipt.delay);
        }
        Ok(())
    }

    pub(super) fn shaping_earn(&mut self, n: u64) {
        self.earn_bytes = self.earn_bytes.saturating_add(n);
        if let Some(s) = self.shape.as_deref_mut() {
            s.earn = self.earn_bytes;
            let us = s.micros(self.now);
            s.account.accrue(us, n);
            s.grant_account.accrue(us, n);
        }
    }

    /// Records whether `pipe`'s carrier reports its own failure (its reads
    /// or writes fail when its path fails): its stall then never fails it
    /// unless its own dead timeout is set. Set when the pipe is created;
    /// `false` when there is no such pipe.
    pub fn set_pipe_reports_failure(&mut self, pipe: PipeId, on: bool) -> bool {
        let c = self.config.liveness;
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
    /// when the pipe has no outbound direction.
    pub fn set_pipe_shaper(&mut self, pipe: PipeId, shaper: Option<Box<dyn Shaper>>) -> bool {
        if self.out_ref(pipe.0).is_none() {
            return false;
        }
        let budget = self.shape_budget.as_deref().copied().unwrap_or_default();
        let limits = self.shaping_limits().under(&budget);
        if let Some(shaper) = &shaper
            && Self::validate_gate(
                shaper.required_gate_wait(Self::shape_preamble_bound()),
                limits,
            )
            .is_err()
        {
            return false;
        }
        if let Some(mp) = &mut self.mp {
            mp.acks_mut().invalidate_backlog();
        }
        self.clear_native_plan(pipe.0);
        let (record, now) = (self.max_record(), self.now);
        if self.shape_budget.is_none() && shaper.is_some() {
            self.shape_budget = Some(Box::new(budget));
            self.shaping().set_limits(limits, now);
        }
        self.shaping().install(pipe.0, shaper, now, record);
        if self
            .shape
            .as_deref()
            .is_some_and(|s| s.factory.is_none() && s.pipes.iter().all(|p| p.shaper.is_none()))
        {
            self.shape_budget = None;
            let limits = self.shaping_limits_in_force();
            self.shaping().set_limits(limits, now);
        }
        self.channel_kick();
        true
    }

    pub(super) fn injection_counts(&self) -> InjectionCounts {
        self.shape
            .as_deref()
            .map_or_else(InjectionCounts::default, |s| s.injection_counts)
    }

    pub(super) fn record_split_counts(&self, pipe: Option<u64>) -> (u64, u64) {
        self.shape.as_deref().map_or((0, 0), |s| match pipe {
            Some(id) => s.pipe_record_splits.get(&id).copied().unwrap_or_default(),
            None => (
                s.stats.record_splits,
                s.stats.record_split_rejected_overhead_limit,
            ),
        })
    }

    pub(super) fn pipe_injection_counts(&self, pipe: u64) -> InjectionCounts {
        self.shape
            .as_deref()
            .and_then(|s| s.pipe_injection_counts.get(&pipe))
            .copied()
            .unwrap_or_default()
    }

    /// The shaping counters.
    pub fn shaping_stats(&self) -> Stats {
        let mut stats = Stats::default();
        if let Some(s) = self.shape.as_ref() {
            stats = s.stats;
            stats.injection_accepted_requests = s.injection_counts.accepted;
            stats.injection_rejected_requests = s.injection_counts.rejected();
            stats.injection_target_met_requests = s.injection_counts.target_met;
            stats.injection_rejected_disabled = s.injection_counts.disabled;
            stats.injection_rejected_rate_limit = s.injection_counts.rate_limit;
            stats.injection_rejected_clipped_room = s.injection_counts.clipped_room;
            stats.injection_rejected_insufficient_cover_credit =
                s.injection_counts.insufficient_cover_credit;
            stats.injection_rejected_overhead_limit = s.injection_counts.overhead_limit;

            stats.grants = s.grants.stats(s.micros(self.now));
            stats.generation = s.generation;
            stats.wire_spent = s.account.spent;
            stats.max_added_delay = s.max_added_delay();
        }
        stats.ledger = self.shape_ledger.stats(
            self.now.saturating_duration_since(self.started).as_secs(),
            self.shaping_limits_in_force(),
        );
        if let Some(s) = &self.shape {
            for window in [&mut stats.ledger.policy, &mut stats.ledger.local]
                .into_iter()
                .flatten()
            {
                window.reserved_bytes += s.frozen_window;
            }
        }
        stats.handshake_unplanned = self.join_shaping.unplanned;
        stats.faults += self.join_shaping.faults;
        stats
    }

    pub(super) fn shape_grant_stats(&self, pipe: Option<u64>) -> super::shaping::GrantStats {
        self.shape
            .as_ref()
            .map_or_else(super::shaping::GrantStats::default, |s| {
                let now = s.micros(self.now);
                pipe.map_or_else(|| s.grants.stats(now), |id| s.grants.pipe_stats(id, now))
            })
    }

    fn shaping(&mut self) -> &mut Shaping {
        let limits = self.shaping_limits_in_force();
        let (base, now, earn) = (self.started, self.now, self.earn_bytes);
        self.shape.get_or_insert_with(|| {
            let mut shaping = Box::new(Shaping::new(limits, base, now, earn));
            if let Some(wires) = self.mp.as_mut().and_then(|mp| mp.join_wire.take()) {
                for (pipe, wire) in wires {
                    if wire.active {
                        // This attachment already had an observation instance.
                        // Replacing it starts the new policy's counters afresh.
                        let i = shaping.install(pipe, None, now, 0);
                        shaping.pipes[i].observation.wire = wire.bytes;
                        shaping.pipes[i].imported_join = true;
                    } else {
                        shaping.initial_wire.insert(pipe, wire.bytes);
                    }
                }
            }
            shaping
        })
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
        let (second, limits) = self.shape_ledger_now();
        let window_room = self.shape_ledger.room(second, limits);
        let datagram_delay_left = if lane == 0 {
            self.record_flow_budget(id)
        } else {
            Duration::MAX
        };
        let mut s = self.shape.take()?;
        s.batch = s.batch.wrapping_add(1);
        let Some(i) = s.active(&shaped, now, limit) else {
            self.shape = Some(s);
            return None;
        };
        let pipe = &mut s.pipes[i];
        if let Some(until) = &mut pipe.delay_until {
            *until = (*until).min(later(now, datagram_delay_left));
        }
        let (room, gate_delay) = s.room(i, now);
        let gates = s.pipes[i].gates;
        let ack = self.ack_release(id);
        self.shape_pending = Some(Vec::new());
        Some(ShapeTx {
            s,
            i,
            pipe: id,
            lane,
            now,
            window_room,
            extra_used: 0,
            split_reservation: Reservation::default(),
            merge_max: limit,
            cover_cost: 0,
            overhead,
            ack,
            gate_delay,
            datagram_delay_left,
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
            p.bucket.tokens -= (t.spent - t.gate_spent).cast_signed();
            if p.bucket.held() {
                p.held_since.get_or_insert(
                    self.now
                        .saturating_duration_since(t.s.base)
                        .as_micros()
                        .try_into()
                        .unwrap_or(u64::MAX),
                );
            }
        }
        let record = w.max_record();
        let mut s = t.s;
        Self::deliver_stream_events(&mut s, self.shape_pending.take(), self.now, record);
        self.shape = Some(s);
    }

    /// Delivers the stream events raised inside the batch so far to the lent
    /// shaper: a `StreamOpen` cover is then laid out in the record that
    /// carries the stream's first frame.
    fn shape_flush_streams(&mut self, w: &mut Records<'_>) {
        if self.shape_pending.as_ref().is_none_or(Vec::is_empty) {
            return;
        }
        let record = w.max_record();
        let Some(t) = w.shape.as_mut() else { return };
        let pending = self.shape_pending.replace(Vec::new());
        Self::deliver_stream_events(&mut t.s, pending, self.now, record);
    }

    fn deliver_stream_events(
        s: &mut Shaping,
        pending: Option<Vec<(EventKind, u64, bool)>>,
        now: Instant,
        record: usize,
    ) {
        for (kind, stream, cover) in pending.unwrap_or_default() {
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
    pub(super) fn shape_delayed(&self, id: u64) -> bool {
        self.shape
            .as_deref()
            .is_some_and(|s| s.delayed(id, self.now, self.ack_release(id)))
            && !self.record_flow_budget(id).is_zero()
    }

    /// Whether the gate of pipe `id` holds stream data now.
    pub(super) fn shape_held(&self, id: u64) -> bool {
        self.shape.as_deref().is_some_and(|s| s.held(id, self.now))
    }

    /// Splits the ordinary batch before its send positions are published. Each
    /// delivery's final record lengths determine its retained frame positions.
    pub(super) fn park_suffix(
        &mut self,
        lane: LaneId,
        out: &mut TransmitBuf,
        eliciting: Option<u64>,
        ack_activity: bool,
    ) -> Option<u64> {
        let now = self.now;
        let eliciting = eliciting.and_then(|end| out.records().iter().position(|r| r.end == end));
        let mut parts = out.deliveries(now);
        let write = out.take_shape_write().expect("original dispatch");
        self.observe_progress(lane.pipe.0, write.observation, 0, true);
        self.finish_shape_bytes(write.dispatch, false);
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
                eliciting: eliciting
                    .filter(|i| (first..end).contains(i))
                    .map(|i| i - first),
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
        self.shaping().held_records.insert(
            lane.pipe.0,
            HeldRecords {
                selected: now,
                ack_activity,
                lane,
                deliveries,
            },
        );
        prefix.eliciting.map(|i| out.records()[i].end)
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
        let second = self.shape_second();
        part.shape_write_mut()
            .expect("held dispatch")
            .dispatch
            .bind(second);
        self.tx = lane.pipe.0;
        self.tx_lane = lane.lane.0;
        self.tx_lanes = self
            .out_ref(lane.pipe.0)
            .is_some_and(|o| o.lanes().is_some());
        if let Some(b) = self.batch_log() {
            b.txlog = delivery.log;
            b.txactivity = delivery.activity;
        }
        let eliciting = delivery.eliciting.map(|i| part.records()[i].end);
        self.count_sent(part.len(), part.records().len() as u64);
        self.after_batch(lane.pipe.0, &part, eliciting, self.now);
        if ack_activity
            && !self.is_multipath()
            && self.pipe_ack.is_some()
            && let Some(end) = self.out_ref(lane.pipe.0).map(super::pipes::OutPipe::sent)
        {
            self.note_acked_activity(end);
        }
        self.pace_sent(lane.pipe.0, part.len() as u64, self.now);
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
        let (second, limits) = self.shape_ledger_now();
        let window = self.shape_ledger.room(second, limits);
        let limited = self.is_plain_qmux_peer();
        let s = self.shape.as_deref_mut().expect("held delivery");
        let Some(i) = s.index(pipe) else { return };
        let Some(c) = &s.pipes[i].frozen else { return };
        let end = first + out.records().len();
        if c.record >= end && !(c.admission.standalone && last && c.record == end) {
            return;
        }
        let c = s.take_frozen(i).expect("bound cover");
        let request = s.pipes[i].inject.take().expect("bound intent");
        s.pipes[i].inject_merge = None;
        let us = s.micros(self.now);
        s.account.accrue(us, 0);
        let mut admission = c.admission;
        admission.disabled = !eligible || limits.no_padding || limits.no_injection;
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
        admission.credit = s.account.left().saturating_sub(s.frozen_credit);
        let target = c.protect_target;
        let held_grants = c.reserved.bytes() - c.reserved.window;
        admission.allowance = window.map_or(0, |room| {
            if target {
                c.reserved.bytes()
            } else {
                room.saturating_sub(s.frozen_window)
                    .saturating_add(held_grants)
                    .saturating_add(s.grants.room(us))
            }
        });
        admission.candidate = 0; // All selected ordinary deliveries are in observation.pending.
        admission.rate_out =
            admission.standalone && limited && self.requests.available(self.now) < 2;
        let result = CoverAdmission::decide(request, &s.pipes[i].observation, Some(admission));
        let mut reserved = c.reserved;
        match result {
            Ok(Some((pad, cost))) => {
                if admission.standalone && limited {
                    self.requests.record(self.now);
                }
                let start = out.insert_cover(c.record - first, c.insert, pad);
                let cover = CoverWrite {
                    start,
                    len: pad,
                    request_id: request.id,
                    owner: request.owner,
                };
                let write = out.shape_write_mut().expect("held dispatch");
                if admission.standalone {
                    write.extra_overhead = admission.wire.overhead as u64;
                }
                write.covers.push(cover);
                let mut admitted = reserved.take_prefix(if target {
                    cost as u64
                } else {
                    held_grants.min(cost as u64)
                });
                let remaining = cost as u64 - admitted.bytes();
                if remaining > 0 {
                    admitted.append(s.grants.reserve(pipe, us, remaining));
                }
                self.shape_ledger.reserve(admitted.window);
                write.dispatch.reservation.append(admitted);
                if let Some(ObservationDispatch::Active { sequence, .. }) = write.observation
                    && let Some(pending) = s.pipes[i].observation.pending.get_mut(&sequence)
                {
                    *pending += cost as u64;
                }
                s.adjudicate(i, request, us, Ok(cover), cost);
            }
            Err(reason) => s.adjudicate(i, request, us, Err(reason), 0),
            Ok(None) => unreachable!("bound layout"),
        }
        s.grants.release(reserved, us, false);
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
        let ordinary = s.deadline(self.now, self.data_pending(), |id| self.ack_release(id));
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
        ordinary.into_iter().chain(datagrams).chain(held).min()
    }

    pub(super) fn shape_pipe_failed(&mut self, id: u64) {
        if let Some(wires) = self.mp.as_mut().and_then(|mp| mp.join_wire.as_mut()) {
            wires.remove(&id);
        }
        self.cancel_held_records(id);
        self.clear_native_plan(id);
        let now = self.now;
        if let Some(s) = self.shape.as_deref_mut() {
            s.pipe_ended(id, EventKind::PipeFailed, now);
        }
    }

    /// A retired pipe's shaping state goes (a failed one's went already).
    pub(super) fn shape_retired(&mut self, id: u64) {
        if let Some(wires) = self.mp.as_mut().and_then(|mp| mp.join_wire.as_mut()) {
            wires.remove(&id);
        }
        self.cancel_held_records(id);
        self.clear_native_plan(id);
        let now = self.now;
        if let Some(s) = self.shape.as_deref_mut() {
            s.pipe_ended(id, EventKind::Stopped, now);
            s.pipe_injection_counts.remove(&id);
            s.pipe_record_splits.remove(&id);
            s.grants.retire(id);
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
            Self::deliver_stream_events(s, Some(vec![(kind, stream, cover)]), now, record);
        } else if let Some(q) = self.shape_pending.as_mut() {
            q.push((kind, stream, cover));
        }
    }
}

impl SessionCore {
    fn activate_join_wire(&mut self, pipe: u64) -> bool {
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
        } else if let Some(s) = self.shape.as_deref_mut()
            && let Some(i) = s.index(pipe)
            && s.pipes[i].imported_join
        {
            s.pipes[i].observation.prove(0, bytes);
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
        let delay = bounded_delay(self.shaping_limits_in_force(), asked, prior);
        if delay < asked {
            self.note_shape_clip(RuntimeReason::PolicyDeadline);
        }
        delay
    }

    fn shape_second(&self) -> u64 {
        self.now.saturating_duration_since(self.started).as_secs()
    }

    pub(super) fn shape_overhead_room(&self) -> u64 {
        let (second, limits) = self.shape_ledger_now();
        self.shape_ledger.room(second, limits).map_or(0, |room| {
            self.shape.as_ref().map_or(room, |s| {
                room.saturating_sub(s.frozen_window)
                    .saturating_add(s.grants.room(s.micros(self.now)))
            })
        })
    }

    fn shape_ledger_now(&self) -> (u64, Limits) {
        (self.shape_second(), self.shaping_limits_in_force())
    }

    fn shape_reservation(&mut self, pipe: u64, extra: u64) -> Reservation {
        self.shape
            .as_deref_mut()
            .map_or_else(Reservation::default, |s| {
                s.grants.reserve(pipe, s.micros(self.now), extra)
            })
    }

    pub(super) fn hold_shape_bytes(&mut self, pipe: u64, extra: u64) -> Reservation {
        let reservation = self.shape_reservation(pipe, extra);
        self.shape_ledger.reserve(reservation.window);
        reservation
    }

    pub(super) fn release_shape_bytes(&mut self, reservation: Reservation) {
        self.shape_ledger.release(reservation.window);
        if let Some(s) = self.shape.as_deref_mut() {
            s.grants.release(reservation, s.micros(self.now), false);
        }
    }

    pub(super) fn commit_shape_bytes(&mut self, pipe: u64, extra: u64) -> Dispatch {
        let (second, limits) = self.shape_ledger_now();
        let reservation = self.shape_reservation(pipe, extra);
        self.shape_ledger.commit(second, limits, reservation)
    }

    pub(super) fn finish_shape_bytes(&mut self, dispatch: Dispatch, unknown: bool) {
        let now = self.shape_ledger_now();
        self.shape_ledger.finish(&dispatch, now, unknown);
        if let Some(s) = self.shape.as_deref_mut() {
            s.grants
                .release(dispatch.reservation, s.micros(self.now), unknown);
        }
    }

    pub(super) fn settle_native_shape(&mut self, mut dispatch: Dispatch, bytes: usize, pad: usize) {
        self.prove_shape_bytes(&mut dispatch, (bytes - pad) as u64, pad as u64, false);
        self.finish_shape_bytes(dispatch, false);
    }

    fn prove_shape_bytes(
        &mut self,
        dispatch: &mut Dispatch,
        baseline: u64,
        extra: u64,
        provisional: bool,
    ) {
        let now = self.shape_ledger_now();
        let window = self.shape.as_deref_mut().map_or(extra, |s| {
            s.grants.progress(&mut dispatch.reservation, extra)
        });
        self.shape_ledger
            .progress(dispatch, now, baseline, (extra, window), provisional);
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
        let gate = s.held(pipe, self.now).then(|| s.release(i, self.now));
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
            .any(|p| p.delayed(now, self.ack_release(p.pipe)) || s.held(p.pipe, now));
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
            if !self
                .out_ref(pipe)
                .is_some_and(|out| out.open() && out.write_idle())
            {
                continue;
            }
            let ack = self.ack_release(pipe);
            let accounted = p.datagram_wait_until.unwrap_or(now);
            let record_end = p
                .delay_until
                .filter(|_| p.delayed(now, ack))
                .map(|end| until.min(end).min(ack.unwrap_or(end)));
            let gate_wait = if s.held(pipe, now)
                && if self.mp.is_some() {
                    self.data_for_pipe(pipe)
                } else {
                    self.data_pending()
                } {
                let end = until.min(s.release(i, now));
                end.saturating_duration_since(record_end.unwrap_or(now).max(accounted))
            } else {
                Duration::ZERO
            };
            let p = &mut self.shape.as_mut().expect("shaping").pipes[i];
            if let Some(end) = record_end {
                p.record_wait += end.saturating_duration_since(now.max(accounted));
            }
            p.gate_wait += gate_wait;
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
        let overhead = self.att(self.tx).map_or(0, Attachment::write_overhead);
        if self.shape.is_none() && w.shape.is_none() {
            if records != 0 {
                let (second, limits) = self.shape_ledger_now();
                self.shape_ledger.prune(second, limits);
                w.out.plain_write = Some(super::transmit::PlainWrite {
                    second,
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
        let mut splits = w
            .shape
            .as_mut()
            .map(|t| std::mem::take(&mut t.split_reservation))
            .unwrap_or_default();
        let first_frames = w
            .shape
            .as_mut()
            .map(|t| std::mem::take(&mut t.other_first_frames));
        self.shape_return(w);
        let extra_overhead = if w
            .covers
            .last()
            .is_some_and(|c| c.write.is_some() && c.standalone)
            && (w.out.is_records() || records == 1)
        {
            overhead as u64
        } else {
            0
        };
        let dispatch = (records != 0).then(|| {
            let extra: u64 = w
                .out
                .records()
                .iter()
                .map(|record| {
                    record.extra(w.out.is_records())
                        + u64::from(record.split_write) * overhead as u64
                })
                .sum();
            let rest = extra + extra_overhead - splits.bytes();
            splits.append(self.shape_reservation(self.tx, rest));
            let (second, limits) = self.shape_ledger_now();
            self.shape_ledger.commit(second, limits, splits)
        });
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
        if let Some(dispatch) = dispatch {
            let observation = self.observe_dispatch(self.tx, w.out.wire_volume(overhead));
            w.out.set_shape_write(ShapeWrite {
                generation,
                covers,
                provisional: w.provisional,
                dispatch,
                observation,
                overhead: overhead as u64,
                extra_overhead,
            });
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

    fn commit_cover(&mut self, outcome: CoverOutcome) -> Option<CoverWrite> {
        let s = self.shape.as_deref_mut()?;
        let i = s.index(self.tx)?;
        let now = s.micros(self.now);
        let result = outcome
            .write
            .ok_or_else(|| outcome.reason.expect("refusal reason"));
        s.adjudicate(i, outcome.request, now, result, outcome.cost);
        outcome.write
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
            if let Some(write) = plain {
                if write.observe_join {
                    self.prove_join_wire(lane.pipe.0, baseline);
                }
                if current {
                    let now = self.shape_ledger_now();
                    self.shape_ledger.prove_plain(
                        write.second,
                        now,
                        baseline,
                        provisional.is_some() && self.early_retains(),
                    );
                }
            } else if let Some(write) = out.shape_write_mut() {
                self.observe_progress(
                    lane.pipe.0,
                    write.observation,
                    baseline + extra,
                    final_result,
                );
                self.prove_shape_bytes(
                    &mut write.dispatch,
                    if current { baseline } else { 0 },
                    extra,
                    provisional.is_some() && self.early_retains(),
                );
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
                    self.shaping_earn(u64::from(record.own));
                    notified |= generation.is_some()
                        && self.shape_outbound(
                            lane.pipe.0,
                            lane.lane.0,
                            generation,
                            len,
                            record.data,
                            record.control,
                            false,
                        );
                }
                index += 1;
            }
            out.reported = accepted;
        }
        if let Some(write) = out.shape_write() {
            for &cover in &write.covers {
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
        if final_result
            && unknown
            && let Some(plain) = plain
        {
            self.shape_ledger
                .unknown_plain(plain.second, self.shape_ledger_now());
        }
        if final_result && let Some(mut write) = out.take_shape_write() {
            if !unknown && write.overhead != 0 && accepted != 0 {
                let records = out.records();
                let i = records.partition_point(|r| r.end <= accepted);
                let start = i.checked_sub(1).map_or(0, |prev| records[prev].end);
                if accepted > start && records.get(i).is_some_and(|r| r.split_write) {
                    // A partial inner prefix cannot certify the outer envelope.
                    let envelope = write.dispatch.take_prefix(write.overhead);
                    self.finish_shape_bytes(envelope, true);
                }
            }
            self.observe_progress(lane.pipe.0, write.observation, 0, true);
            self.finish_shape_bytes(write.dispatch, unknown);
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
    credit: u64,
    allowance: u64,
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
        let pad = cap(feasible, layout.credit);
        if pad == 0 {
            return Err(RuntimeReason::InsufficientCoverCredit);
        }
        let pad = cap(pad, layout.allowance);
        if pad == 0 {
            return Err(RuntimeReason::OverheadLimit);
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
        let us = t.s.micros(t.now);
        t.s.account.accrue(us, 0);
        let admission = CoverAdmission {
            wire,
            before,
            room,
            standalone,
            rate_out,
            candidate: selected,
            disabled: t.s.limits.no_padding || t.s.limits.no_injection,
            credit: t
                .s
                .account
                .left()
                .saturating_sub(t.s.frozen_credit)
                .saturating_sub(t.cover_cost),
            allowance: t.extra_room(),
        };
        let result = CoverAdmission::decide(request, &t.s.pipes[t.i].observation, Some(admission));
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
            let reserved = t.s.grants.reserve(t.pipe, us, cost as u64);
            t.s.frozen_window += reserved.window;
            t.s.frozen_credit += reserved.bytes();
            t.s.pipes[t.i].frozen = Some(FrozenCover {
                record: self.out.records().len(),
                insert: before - tail,
                admission,
                pad,
                reserved,
                protect_target: matches!(request.amount, InjectionAmount::To { .. }),
            });
            return false;
        }
        let p = &mut t.s.pipes[t.i];
        p.inject = None;
        p.inject_merge = None;
        let (write, cost, reason) = match result {
            Ok(Some((pad, cost))) => {
                t.extra_used += cost as u64;
                t.cover_cost += cost as u64;
                let head = crate::proto::varint::len((before + pad) as u64);
                let start = self.out.stream_len() + (head + before - tail) as u64;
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
                (Some(write), cost, None)
            }
            Err(reason) => (None, 0, Some(reason)),
            Ok(None) => unreachable!("placement opportunity"),
        };
        self.covers.push(CoverOutcome {
            request,
            write,
            cost,
            reason,
            standalone,
        });
        write.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn shaping(limits: Limits) -> Shaping {
        {
            let now = Instant::now();
            Shaping::new(limits, now, now, 0)
        }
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
            let mut limits = core.shaping_limits();
            limits.profile = Some(crate::shaping::ProfileLimits::new(
                10,
                0,
                floor,
                Duration::ZERO,
            ));
            core.shape_budget = Some(Box::new(Budget::new(None, limits.profile, true)));
            core.set_shaping_limits(limits).unwrap();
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
            assert_eq!(core.record_split_counts(Some(1)), (floor, 1 - floor));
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

    #[test]
    fn start_grant_funds_padding_with_a_zero_window() {
        struct GrantAndPad;
        impl Shaper for GrantAndPad {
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
                    effects.grants.push(7);
                }
            }
        }

        let now = Instant::now();
        let mut core =
            SessionCore::new(crate::Config::default(), crate::Role::Client, None, now).unwrap();
        core.attach_pipe(PipeId(0), crate::proto::record::Framing::ByteStream, now);
        let mut budget = Budget::new(
            None,
            Some(super::super::shaping::ProfileLimits::new(
                10,
                0,
                0,
                Duration::ZERO,
            )),
            false,
        );
        budget.grant = Some(super::super::shaping::Account::new(7, 7, 0, 0));
        core.set_shaper_budgeted(
            Some(Arc::new(|_: &ShapedPipe| {
                Some(Box::new(GrantAndPad) as Box<dyn Shaper>)
            })),
            budget,
        )
        .unwrap();

        let mut out = TransmitBuf::default();
        core.poll_transmit(PipeId(0), now, &mut out);
        assert_eq!(core.shaping_stats().grants.granted_bytes, 7);
        assert_eq!(core.shaping_stats().grants.granted_used_bytes, 0);
        let accepted = out.stream_len();
        assert_eq!(out.records().iter().map(|r| r.extra(false)).sum::<u64>(), 7);
        core.transmit_progress(PipeId(0).lane(0), &mut out, accepted, true, now);
        let stats = core.shaping_stats();
        assert_eq!(stats.grants.granted_used_bytes, 7);
        assert_eq!(stats.grants.ongoing_used_bytes, 0);
        assert_eq!(stats.ledger.measured_bytes, 7);
        assert_eq!(stats.ledger.policy.unwrap().consumed_bytes, 0);
    }

    #[test]
    fn grant_expiry_is_fixed_by_the_policy_at_issue() {
        use super::super::shaping::{Account, ProfileLimits};

        let profile = |seconds| ProfileLimits::new(seconds, 0, 0, Duration::ZERO);
        let mut local = Limits {
            profile: Some(profile(30)),
            ..Limits::default()
        };
        let mut budget = Budget::new(None, Some(profile(10)), false);
        budget.grant = Some(Account::new(14, 14, 0, 0));
        let mut s = shaping(local.under(&budget));
        pipe(&mut s, Waked(Arc::default(), None));
        s.take_grants(0, 1_000_000, &[7]);

        local.profile = Some(profile(40));
        budget.profile = Some(profile(20));
        s.set_limits(local.under(&budget), s.base + Duration::from_secs(5));
        s.take_grants(0, 5_000_000, &[7]);

        assert_eq!(s.grants.room(10_999_999), 14);
        assert_eq!(s.grants.room(11_000_000), 7);
        assert_eq!(s.grants.stats(11_000_000).granted_expired_bytes, 7);
        assert_eq!(s.grants.room(24_999_999), 7);
        assert_eq!(s.grants.room(25_000_000), 0);
        assert_eq!(s.grants.stats(25_000_000).granted_expired_bytes, 14);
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
                let account = super::super::shaping::Account::new(100, 100, 0, 0);
                core.shape_budget = Some(Box::new(Budget::new(Some(account), None, false)));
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
                    assert_eq!(w.covers[0].write.unwrap().len, merged);
                } else if place == Placement::MergeOpportunistic {
                    assert!(w.covers.is_empty());
                    assert!(w.lay_cover(0, true, false));
                    assert_eq!(w.covers[0].write.unwrap().len, 10);
                    assert!(w.covers[0].standalone);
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
            credit: 0,
            allowance: 0,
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
            Err(RuntimeReason::InsufficientCoverCredit)
        );
        layout.credit = 5;
        assert_eq!(
            CoverAdmission::decide(len, &observation, Some(layout)),
            Err(RuntimeReason::OverheadLimit)
        );
        layout.allowance = 5;
        assert_eq!(
            CoverAdmission::decide(len, &observation, Some(layout)),
            Ok(Some((4, 5)))
        );
    }

    #[test]
    fn an_ended_pipe_leaves_the_shaping_state() {
        for kind in [EventKind::Stopped, EventKind::PipeFailed] {
            let mut s = shaping(Limits::default());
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
            RuntimeReason::InsufficientCoverCredit,
            RuntimeReason::OverheadLimit,
            RuntimeReason::TargetMet,
            RuntimeReason::Cancelled,
        ];
        for reason in reasons {
            core.shaping().adjudicate(0, request, 0, Err(reason), 0);
        }
        let counts = core.pipe_injection_counts(1);
        assert_eq!(counts.rejected(), 5);
        assert_eq!(counts.target_met, 1);
        assert_eq!(counts.disabled, 1);
        assert_eq!(counts.rate_limit, 1);
        assert_eq!(counts.clipped_room, 1);
        assert_eq!(counts.insufficient_cover_credit, 1);
        assert_eq!(counts.overhead_limit, 1);
        core.push_event(crate::proto::session::CoreEvent::PipeRetired {
            pipe: PipeId(1),
            join_failure: None,
            failed: false,
        });
        assert!(core.shaping().index(1).is_none());
        assert_eq!(core.pipe_injection_counts(1).rejected(), 0);
        assert_eq!(core.stats().injection_rejected_requests, 5);
        assert_eq!(core.stats().injection_target_met_requests, 1);
    }

    #[test]
    fn hold_bound_uses_profile_and_local_prohibition() {
        let mut limits = Limits::default();
        assert_eq!(shaping(limits).hold_bound(), Duration::from_micros(2000));
        limits.profile = Some(super::super::shaping::ProfileLimits::new(
            10,
            0,
            0,
            Duration::from_millis(300),
        ));
        assert_eq!(shaping(limits).hold_bound(), Duration::from_millis(300));
        limits.no_pause = true;
        assert_eq!(shaping(limits).hold_bound(), Duration::ZERO);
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
        let mut s = shaping(Limits {
            profile: Some(super::super::shaping::ProfileLimits::new(
                10,
                0,
                0,
                Duration::from_millis(100),
            )),
            ..Limits::default()
        });
        pipe(&mut s, Waked(Arc::default(), None));
        let now = s.base;
        pause_to(&mut s, 500_000, now);
        assert_eq!(s.stats.stall_spent, Duration::ZERO);
        assert_eq!(s.pipes[0].hold, Some(now + Duration::from_millis(100)));
        assert_eq!(s.stats.clamped, 1);
        for _ in 0..5 {
            pause_to(&mut s, 500_000, now);
        }
        assert_eq!(s.stats.stall_spent, Duration::ZERO);
        assert_eq!(s.stats.clamped, 1);
        // Repeated or extended effects share the already-running wait.
        pause_to(&mut s, 510_000, now);
        assert_eq!(s.pipes[0].hold, Some(now + Duration::from_millis(100)));
    }

    /// A shaper's times take a duration of any size.
    #[test]
    fn the_longest_duration_does_not_panic() {
        let now = Instant::now();
        assert!(later(now, Duration::MAX) > now);
        let mut s = shaping(Limits::default());
        assert!(
            s.pause(Duration::MAX, now, Duration::ZERO)
                .is_some_and(|t| t > now)
        );
    }

    #[test]
    fn switches_and_the_default_bound_reduce_a_pause() {
        let now = Instant::now();
        let five = Duration::from_secs(5);
        let mut s = shaping(Limits::default());
        assert_eq!(
            s.pause(five, now, Duration::ZERO),
            Some(now + Duration::from_micros(2000))
        );
        assert_eq!(s.stats.clamped, 1);
        let mut s = shaping(Limits {
            no_pause: true,
            ..Limits::default()
        });
        assert_eq!(s.pause(five, now, Duration::ZERO), None);
        assert_eq!(s.stats.stall_spent, Duration::ZERO);
    }
}
