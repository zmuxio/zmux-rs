//! The accounts of one sending direction: every increment of every unit class is
//! admitted, committed and settled here, by the direction's single owner.
//!
//! An increment pays under a charge: each chain of the charge pays the whole increment, its
//! accounts in order. What an account paid of one unit is a part; the parts of the units
//! of one handoff are a [`Payment`], which survives every replacement and settles against
//! the instances that paid.

use crate::util::Reclaim;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, LazyLock};

use super::accounts::{
    Account, AccountKind, AccountMeter, AccountStats, Balance, Budget, ChargeId, CreditAmount,
    Limits, MAX_TRANCHES, Scope, Transfer, UnitClass, Window, name_heap_bytes,
};
use super::shaping::{CostPrecision, EstablishReceipt};

/// The frozen accounts kept per scope; beyond them the one frozen longest is discarded.
const MAX_FROZEN: usize = 64;

/// The session clock of an operation: microseconds for balances and tranches, the one-second
/// bin for windows.
#[derive(Debug, Clone, Copy, Default)]
pub struct At {
    pub us: u64,
    pub second: u64,
}

/// What `d` units earn at `per` per 10^6 units; `rem` keeps the remainder. `per` is at most
/// 2^43, so the remainder's product stays below 2^63.
pub fn refill(d: u64, per: u64, rem: &mut u64) -> u64 {
    let (q, r) = (d / 1_000_000, d % 1_000_000);
    let x = r * per + *rem;
    *rem = x % 1_000_000;
    q.saturating_mul(per).saturating_add(x / 1_000_000)
}

/// The level of a balance and its accrual.
#[derive(Debug, Clone, Default)]
pub struct BalanceState {
    level: u64,
    remainder: u64,
    last_us: u64,
    /// The scope's own bytes already accrued for.
    own_seen: u64,
    /// `initial` was given: under the first positive ceiling.
    initialized: bool,
    tranches: Vec<Tranche>,
    next_tranche: u64,
}

/// Bytes a `release` moved out of a gated balance.
#[derive(Debug, Clone, Copy)]
struct Tranche {
    id: u64,
    expires: u64,
    left: u64,
    reserved: u64,
}

impl BalanceState {
    /// Accrues to `us` with `confirmed` newly confirmed own bytes; returns what was added.
    pub fn accrue(&mut self, params: Option<Balance>, us: u64, confirmed: u64) -> u64 {
        let elapsed = us.saturating_sub(self.last_us);
        self.last_us = self.last_us.max(us);
        let Some(p) = params else { return 0 };
        let room = p.ceiling.saturating_sub(self.level);
        if room == 0 {
            return 0;
        }
        let scale = 1_000_000;
        let refill = u128::from(confirmed) * u128::from(p.per_mb)
            + u128::from(elapsed) * u128::from(p.per_sec)
            + u128::from(self.remainder);
        let before = self.level;
        if refill >= u128::from(room) * scale {
            self.level = p.ceiling;
            self.remainder = 0;
        } else {
            self.level += u64::try_from(refill / scale).expect("refill bounded by ceiling");
            self.remainder = u64::try_from(refill % scale).expect("fraction bounded by scale");
        }
        self.level - before
    }

    /// Clamps to the ceiling of `params`, or freezes without them; returns what the clamp
    /// discarded.
    pub fn clamp(&mut self, params: Option<Balance>) -> u64 {
        match params {
            Some(p) if self.level >= p.ceiling => {
                let void = self.level - p.ceiling;
                self.level = p.ceiling;
                self.remainder = 0;
                void
            }
            Some(_) => 0,
            None => {
                self.remainder = 0;
                0
            }
        }
    }

    /// Gives `initial` once, under the first positive ceiling; returns what it gave.
    const fn start(&mut self, p: Balance) -> u64 {
        if self.initialized || p.ceiling == 0 {
            return 0;
        }
        self.initialized = true;
        self.level = p.initial;
        p.initial
    }

    /// Takes up to `n` of the level; returns the part taken.
    pub fn take(&mut self, n: u64) -> u64 {
        let n = n.min(self.level);
        self.level -= n;
        n
    }

    /// Returns `n` to the level up to `ceiling`; returns the part kept.
    fn give_back(&mut self, ceiling: u64, n: u64) -> u64 {
        let kept = n.min(ceiling.saturating_sub(self.level));
        self.level += kept;
        if kept != 0 && self.level == ceiling {
            self.remainder = 0;
        }
        kept
    }

    /// The unexpired tranches with bytes left to pay.
    fn live(&self, us: u64) -> impl Iterator<Item = &Tranche> {
        self.tranches
            .iter()
            .filter(move |t| us < t.expires && t.left != 0)
    }
}

/// What a window account consumed in one dispatch second.
#[derive(Debug, Clone, Copy, Default)]
struct Used {
    second: u64,
    consumed: u64,
    unresolved: u64,
}

#[derive(Debug, Clone, Default)]
struct WindowState {
    reserved: u64,
    used: VecDeque<Used>,
    /// The consumed and unresolved bytes of the bins kept.
    consumed: u64,
    unresolved: u64,
    /// Consumption before this second was discarded with its bins.
    discarded_until: u64,
}

impl WindowState {
    fn prune(&mut self, first: u64) {
        while let Some(u) = self.used.pop_front_if(|u| u.second < first) {
            self.consumed = self.consumed.saturating_sub(u.consumed);
            self.unresolved = self.unresolved.saturating_sub(u.unresolved);
            if u.consumed != 0 || u.unresolved != 0 {
                self.discarded_until = self.discarded_until.max(u.second + 1);
            }
        }
    }

    /// Adds consumed and unresolved bytes to the bin of `second`.
    fn charge(&mut self, second: u64, consumed: u64, unresolved: u64) {
        let index = self.used.partition_point(|u| u.second < second);
        if self.used.get(index).is_none_or(|u| u.second != second) {
            self.used.insert(
                index,
                Used {
                    second,
                    ..Used::default()
                },
            );
        }
        let bin = &mut self.used[index];
        bin.consumed = bin.consumed.saturating_add(consumed);
        bin.unresolved = bin.unresolved.saturating_add(unresolved);
        self.consumed = self.consumed.saturating_add(consumed);
        self.unresolved = self.unresolved.saturating_add(unresolved);
    }

    /// The consumed and unresolved bytes in the window that starts at `first`: the running
    /// sums less the bins before it that were not pruned yet.
    fn in_window(&self, first: Option<u64>) -> (u64, u64) {
        let (mut consumed, mut unresolved) = (self.consumed, self.unresolved);
        if let Some(first) = first {
            for u in self.used.iter().take_while(|u| u.second < first) {
                consumed = consumed.saturating_sub(u.consumed);
                unresolved = unresolved.saturating_sub(u.unresolved);
            }
        }
        (consumed, unresolved)
    }
}

/// The proved ordinary bytes of a scope by dispatch second, shared by its window accounts.
#[derive(Debug, Default)]
struct History {
    bins: VecDeque<(u64, u64, u64)>,
    /// Earliest dispatch second still eligible, even after the window grows.
    first: u64,
    /// The proved bytes of the bins kept.
    kept: u64,
    baseline: u64,
    provisional: u64,
}

impl History {
    fn prune(&mut self, first: u64) {
        if first <= self.first {
            return;
        }
        self.first = first;
        while let Some(bin) = self.bins.pop_front_if(|b| b.0 < self.first) {
            self.kept = self.kept.saturating_sub(bin.1);
        }
    }

    fn prove(&mut self, at: u64, first: u64, bytes: u64, provisional: bool) {
        let total = if provisional {
            &mut self.provisional
        } else {
            &mut self.baseline
        };
        *total = total.saturating_add(bytes);
        self.prune(first);
        if bytes == 0 || at < self.first {
            return;
        }
        let index = self.bins.partition_point(|b| b.0 < at);
        if self.bins.get(index).is_none_or(|b| b.0 != at) {
            // Setup and otherwise idle sessions normally use one observation bin.
            if self.bins.capacity() == 0 {
                self.bins.reserve_exact(1);
            }
            self.bins.insert(index, (at, 0, 0));
        }
        let bin = &mut self.bins[index];
        if provisional {
            bin.2 = bin.2.saturating_add(bytes);
        } else {
            bin.1 = bin.1.saturating_add(bytes);
            self.kept = self.kept.saturating_add(bytes);
        }
    }

    fn early_verdict(&mut self, accepted: bool) {
        let provisional = std::mem::take(&mut self.provisional);
        if accepted {
            self.baseline = self.baseline.saturating_add(provisional);
        }
        for bin in &mut self.bins {
            let provisional = std::mem::take(&mut bin.2);
            if accepted {
                bin.1 = bin.1.saturating_add(provisional);
                self.kept = self.kept.saturating_add(provisional);
            }
        }
    }

    /// B of a window of `seconds` at `second`: the bins that start strictly after its
    /// beginning, the running sum less the bins kept for a longer window.
    fn baseline(&self, second: u64, seconds: u64) -> u64 {
        let Some(first) = second.checked_sub(seconds) else {
            return self.kept;
        };
        self.bins
            .iter()
            .take_while(|b| b.0 <= first)
            .fold(self.kept, |sum, b| sum.saturating_sub(b.1))
    }
}

/// The cumulative readings of an instance, and of what a pipe's units paid from an account.
#[derive(Debug, Clone, Copy, Default)]
struct Counters {
    credited: u64,
    released: u64,
    expired: u64,
    void: u64,
    reserved: u64,
    consumed: u64,
    unresolved: u64,
    short: u64,
}

impl Counters {
    fn add(&mut self, other: &Self) {
        for (sum, n) in [
            (&mut self.credited, other.credited),
            (&mut self.released, other.released),
            (&mut self.expired, other.expired),
            (&mut self.void, other.void),
            (&mut self.reserved, other.reserved),
            (&mut self.consumed, other.consumed),
            (&mut self.unresolved, other.unresolved),
            (&mut self.short, other.short),
        ] {
            *sum = sum.saturating_add(n);
        }
    }
}

#[derive(Debug, Clone, Default)]
enum State {
    /// The scope instance has not started the account.
    #[default]
    None,
    Balance(BalanceState),
    Window(WindowState),
    Open,
}

/// One account of one scope instance.
#[derive(Debug, Clone, Default)]
struct Instance {
    state: State,
    counters: Counters,
    /// The instance ended with its attachment: nothing returns to it.
    ended: bool,
}

impl Instance {
    /// Heap bytes held by the state of the instance.
    fn heap_bytes(&self) -> usize {
        match &self.state {
            State::Balance(b) => b.tranches.capacity() * size_of::<Tranche>(),
            State::Window(w) => w.used.capacity() * size_of::<Used>(),
            State::None | State::Open => 0,
        }
    }
}

/// An account's identity and, while a budget defines it, its parameters.
#[derive(Debug, Clone)]
struct Slot {
    name: Arc<str>,
    scope: Scope,
    local: bool,
    /// The last parameters installed, retained while frozen.
    kind: AccountKind,
    /// Changes when the slot is given to another account.
    epoch: u16,
    /// The order in which accounts froze.
    frozen_at: Option<u64>,
    dead: bool,
}

impl Slot {
    fn active_kind(&self) -> Option<AccountKind> {
        self.frozen_at.is_none().then_some(self.kind)
    }

    fn settle_kind(&self) -> Option<AccountKind> {
        // A frozen window still ages under its last length; a frozen balance
        // does not accrue.
        self.window()
            .map(AccountKind::Window)
            .or(self.active_kind())
    }

    const fn window(&self) -> Option<Window> {
        match self.kind {
            AccountKind::Window(w) => Some(w),
            _ => None,
        }
    }
}

/// The built-in budget and the tables it starts with are immutable across
/// sessions. A payment or a replacement takes a private copy of just the
/// table it changes. Ordinary byte history always belongs to the session.
#[derive(Debug)]
pub(super) enum Storage<T: 'static> {
    Shared(&'static T),
    Private(Box<T>),
}

impl Default for Storage<Readings> {
    fn default() -> Self {
        static EMPTY: LazyLock<Readings> = LazyLock::new(Readings::default);
        Self::Shared(&EMPTY)
    }
}

impl Default for Storage<Tables> {
    fn default() -> Self {
        static EMPTY: LazyLock<Tables> = LazyLock::new(Tables::default);
        Self::Shared(&EMPTY)
    }
}

impl<T> std::ops::Deref for Storage<T> {
    type Target = T;

    fn deref(&self) -> &T {
        match self {
            Self::Shared(value) => value,
            Self::Private(value) => value,
        }
    }
}

impl<T: Clone> std::ops::DerefMut for Storage<T> {
    fn deref_mut(&mut self) -> &mut T {
        if let Self::Shared(value) = self {
            *self = Self::Private(Box::new((*value).clone()));
        }
        match self {
            Self::Private(value) => value,
            Self::Shared(_) => unreachable!(),
        }
    }
}

impl<T> Storage<T> {
    pub(super) fn heap_bytes(&self, heap: impl FnOnce(&T) -> usize) -> usize {
        match self {
            Self::Shared(_) => 0,
            Self::Private(value) => size_of::<T>() + heap(value),
        }
    }
}

#[derive(Debug, Default, Clone)]
struct Readings {
    /// Slots for the other scope stay [`State::None`].
    instances: Vec<Instance>,
    /// What this pipe's units paid from direction accounts, by slot.
    paid: Vec<Counters>,
}

impl Readings {
    fn pipe(n: usize) -> Self {
        Self {
            instances: vec![Instance::default(); n],
            paid: vec![Counters::default(); n],
        }
    }
}

/// The instances of one scope: the direction's, or one outbound attachment's.
#[derive(Debug, Default)]
struct ScopeState {
    /// The outbound attachment, never reused; 0 for the direction.
    id: u64,
    history: History,
    /// Confirmed own bytes of the scope.
    own: u64,
    readings: Storage<Readings>,
    clipped: u64,
    ended: bool,
}

impl ScopeState {
    /// Heap bytes held: the history bins, the instances and the paid counters.
    fn heap_bytes(&self) -> usize {
        self.history.bins.capacity() * size_of::<(u64, u64, u64)>()
            + self.readings.heap_bytes(|r| {
                r.instances.capacity() * size_of::<Instance>()
                    + r.instances.iter().map(Instance::heap_bytes).sum::<usize>()
                    + r.paid.capacity() * size_of::<Counters>()
            })
    }
}

/// What one account paid of one unit in one chain.
#[derive(Debug, Clone, Copy)]
struct Part {
    slot: u16,
    epoch: u16,
    /// The tranche of a gated balance; 0: none.
    tranche: u64,
    bytes: u64,
    /// What reached the account and went on down its chain.
    short: u64,
    /// The last part of its chain.
    last: bool,
}

/// The increment of one unit and where its parts start.
#[derive(Debug, Clone, Copy)]
struct Unit {
    /// Unproved bytes of the increment.
    left: u64,
    parts: usize,
    clipped: u64,
    /// `None`: the class of the unit has no charge.
    pays: Option<Pays>,
}

/// The pipe of a unit and the outbound attachment of that pipe it was dispatched on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Payer {
    pipe: u64,
    /// The attachment's [`ScopeState::id`]; 0: the one the pipe has when it settles.
    scope: u64,
}

impl Payer {
    /// A unit of `pipe` that settles against the pipe's attachment of the time.
    #[must_use]
    pub const fn pipe(pipe: u64) -> Self {
        Self { pipe, scope: 0 }
    }
}

/// The parts of the units of one handoff, in dispatch order.
#[derive(Debug, Default)]
pub struct Payment {
    payer: Payer,
    second: u64,
    committed: bool,
    units: VecDeque<Unit>,
    parts: Vec<Part>,
}

impl Payment {
    /// The unproved bytes of the increment.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.units.iter().map(|u| u.left).sum()
    }

    /// The units that hold unproved bytes or counts to commit.
    #[must_use]
    pub fn units(&self) -> usize {
        self.units.len()
    }

    /// The dispatch second, once committed.
    #[must_use]
    pub const fn second(&self) -> u64 {
        self.second
    }

    /// Who paid: the attachment its parts were admitted on, else `pipe`'s.
    #[must_use]
    pub const fn payer(&self, pipe: u64) -> Payer {
        if self.payer.scope != 0 {
            self.payer
        } else {
            Payer::pipe(pipe)
        }
    }

    fn parts_of(&self, unit: usize) -> std::ops::Range<usize> {
        let start = self.units[unit].parts;
        let end = self
            .units
            .get(unit + 1)
            .map_or(self.parts.len(), |next| next.parts);
        start..end
    }
}

/// The budget and the local limits in force, resolved to slots.
#[derive(Debug, Default, Clone)]
struct Policy {
    /// The slot of each account of the budget.
    accounts: Vec<u16>,
    /// The slot of each local account.
    local: Vec<u16>,
    /// The chains of each charge, as slots.
    charges: Vec<Vec<Vec<u16>>>,
    defaults: [Option<ChargeId>; UnitClass::COUNT],
    /// The local chains of each class.
    require: [Vec<u16>; UnitClass::COUNT],
}

impl Policy {
    /// Heap bytes held by the resolved slots and chains.
    fn heap_bytes(&self) -> usize {
        let chains = |chain: &Vec<u16>| chain.capacity() * size_of::<u16>();
        chains(&self.accounts)
            + chains(&self.local)
            + self.charges.capacity() * size_of::<Vec<Vec<u16>>>()
            + self
                .charges
                .iter()
                .map(|charge| {
                    charge.capacity() * size_of::<Vec<u16>>()
                        + charge.iter().map(chains).sum::<usize>()
                })
                .sum::<usize>()
            + self.require.iter().map(chains).sum::<usize>()
    }
}

/// What a unit asks of its charge.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ask {
    /// The increment.
    pub bytes: u64,
    /// The increment is admitted whole or not at all; else as much of it as the charge
    /// admits.
    pub atomic: bool,
    /// Requested padding the unit's layout already gave up.
    pub clipped: u64,
    /// The increment joins the last unit of the payment, still open, when it pays under
    /// the same charge.
    pub extend: bool,
}

impl Ask {
    /// `bytes`, whole or not at all.
    #[must_use]
    pub const fn whole(bytes: u64) -> Self {
        Self {
            bytes,
            atomic: true,
            clipped: 0,
            extend: false,
        }
    }

    /// As much of `bytes` as the charge admits.
    #[must_use]
    pub const fn upto(bytes: u64) -> Self {
        Self {
            bytes,
            atomic: false,
            clipped: 0,
            extend: false,
        }
    }

    /// With `clipped` padding the layout gave up.
    #[must_use]
    pub const fn with_clipped(mut self, clipped: u64) -> Self {
        self.clipped = clipped;
        self
    }

    /// Joining the open last unit when `extend`.
    #[must_use]
    pub const fn extending(mut self, extend: bool) -> Self {
        self.extend = extend;
        self
    }
}

/// The charge an increment pays under: a charge of the budget with the local chains of the
/// unit's class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pays {
    charge: ChargeId,
    class: UnitClass,
}

/// Why a charge admitted less than asked: the kind of the last account of its first chain
/// that fell short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shortfall {
    Window,
    Credit,
}

#[derive(Debug, Default, Clone)]
struct Tables {
    slots: Vec<Slot>,
    policy: Policy,
    /// What the pipe instances of retired attachments read, by slot.
    retired: Vec<Counters>,
}

pub(super) static BUILTIN: LazyLock<Budget> = LazyLock::new(Budget::lightweight);

/// Install the built-in direction once through the ordinary policy code.
static INITIAL: LazyLock<Accounts> = LazyLock::new(|| {
    let mut accounts = Accounts::default();
    accounts.install(At::default(), Some(&BUILTIN), &Limits::default());
    accounts
});

static INITIAL_PIPE: LazyLock<Readings> =
    LazyLock::new(|| Readings::pipe(INITIAL.tables.slots.len()));

/// Only empty storage crosses payments. Parts can also be borrowed
/// independently while two chains merge.
#[derive(Debug, Default)]
struct Workspaces {
    parts: Vec<Vec<Part>>,
    units: Vec<VecDeque<Unit>>,
}

impl Workspaces {
    fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.parts.capacity() * size_of::<Vec<Part>>()
            + self.units.capacity() * size_of::<VecDeque<Unit>>()
            + self
                .parts
                .iter()
                .map(|v| v.capacity() * size_of::<Part>())
                .sum::<usize>()
            + self
                .units
                .iter()
                .map(|v| v.capacity() * size_of::<Unit>())
                .sum::<usize>()
    }
}

/// The accounts of one sending direction.
#[derive(Debug, Default)]
pub struct Accounts {
    tables: Storage<Tables>,
    direction: ScopeState,
    pipes: BTreeMap<u64, Box<ScopeState>>,
    retired_clipped: u64,
    freezes: u64,
    /// The last [`ScopeState::id`] given to an outbound attachment.
    attachments: u64,
    /// The longest window of the direction scope and of the pipe scope, in seconds; 0: none.
    longest: [u64; 2],
    spare: Option<Box<Workspaces>>,
}

impl Accounts {
    fn reuse(&mut self, payment: &mut Payment) {
        let Some(spare) = self.spare.as_mut() else {
            return;
        };
        if payment.parts.capacity() == 0
            && let Some(parts) = spare.parts.pop()
        {
            payment.parts = parts;
        }
        if payment.units.capacity() == 0
            && let Some(units) = spare.units.pop()
        {
            payment.units = units;
        }
    }

    fn recycle(&mut self, payment: &mut Payment) {
        if payment.parts.capacity() != 0 {
            let mut parts = std::mem::take(&mut payment.parts);
            parts.clear();
            parts.reclaim();
            self.spare.get_or_insert_default().parts.push(parts);
        }
        if payment.units.capacity() != 0 {
            let mut units = std::mem::take(&mut payment.units);
            units.clear();
            units.reclaim();
            self.spare.get_or_insert_default().units.push(units);
        }
    }

    pub(super) fn release_idle(&mut self) {
        self.spare = None;
    }

    /// Join and Establish messages can pay before a shaper is installed.
    /// Local accounts need their own initial balances from the start.
    pub(super) fn builtin(local: Option<&Limits>) -> Self {
        if let Some(limits) = local.filter(|l| !l.accounts.is_empty()) {
            let mut accounts = Self::default();
            accounts.install(At::default(), Some(&BUILTIN), limits);
            return accounts;
        }
        Self {
            tables: Storage::Shared(&INITIAL.tables),
            direction: ScopeState {
                readings: Storage::Shared(&INITIAL.direction.readings),
                ..ScopeState::default()
            },
            longest: INITIAL.longest,
            ..Self::default()
        }
    }

    /// Heap bytes held, for memory accounting. An account name counts in equal parts for
    /// the holders that share it.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.tables.heap_bytes(|t| {
            t.slots.capacity() * size_of::<Slot>()
                + t.slots
                    .iter()
                    .map(|s| name_heap_bytes(&s.name))
                    .sum::<usize>()
                + t.policy.heap_bytes()
                + t.retired.capacity() * size_of::<Counters>()
        }) + self.direction.heap_bytes()
            + self.pipes.len() * (size_of::<ScopeState>() + 2 * size_of::<(u64, Box<ScopeState>)>())
            + self.pipes.values().map(|s| s.heap_bytes()).sum::<usize>()
            + self.spare.as_deref().map_or(0, Workspaces::heap_bytes)
    }

    // ---- installation and lifetime ----

    fn slot_of(&self, account: &Account, local: bool) -> Option<usize> {
        self.tables.slots.iter().position(|s| {
            !s.dead
                && s.local == local
                && s.scope == account.scope
                && std::mem::discriminant(&s.kind) == std::mem::discriminant(&account.kind)
                && s.name == account.name
        })
    }

    /// Puts `budget` and `limits` in force; `None`: shaping is disabled and every account
    /// freezes. Both were validated.
    pub fn install(&mut self, at: At, budget: Option<&Budget>, limits: &Limits) {
        self.prune_history(at.second);
        self.settle_all(at);
        let mut defined = vec![false; self.tables.slots.len()];
        let mut policy = Policy::default();
        let sources = [
            (budget.map_or(&[][..], |b| &b.accounts[..]), false),
            (
                if budget.is_some() {
                    &limits.accounts[..]
                } else {
                    &[][..]
                },
                true,
            ),
        ];
        for (accounts, local) in sources {
            for account in accounts {
                let i = self.slot_of(account, local).unwrap_or_else(|| {
                    let slot = Slot {
                        name: account.name.clone(),
                        scope: account.scope,
                        local,
                        kind: account.kind,
                        epoch: 0,
                        frozen_at: None,
                        dead: false,
                    };
                    self.new_slot(slot)
                });
                if defined.len() <= i {
                    defined.resize(i + 1, false);
                }
                defined[i] = true;
                self.tables.slots[i].kind = account.kind;
                self.tables.slots[i].frozen_at = None;
                let slot = u16::try_from(i).expect("bounded slots");
                if local {
                    policy.local.push(slot);
                } else {
                    policy.accounts.push(slot);
                }
            }
        }
        // The names that disappeared freeze, in the byte order of their names.
        let mut frozen: Vec<usize> = (0..self.tables.slots.len())
            .filter(|&i| {
                !defined[i]
                    && !self.tables.slots[i].dead
                    && self.tables.slots[i].frozen_at.is_none()
            })
            .collect();
        frozen.sort_by(|&a, &b| {
            self.tables.slots[a]
                .name
                .as_bytes()
                .cmp(self.tables.slots[b].name.as_bytes())
        });
        for i in frozen {
            self.freezes += 1;
            self.tables.slots[i].frozen_at = Some(self.freezes);
            self.each_instance(i, |instance, _| {
                if let State::Balance(b) = &mut instance.state {
                    b.clamp(None);
                }
            });
        }
        if let Some(budget) = budget {
            policy.charges = budget
                .charges
                .iter()
                .map(|charge| {
                    charge
                        .chains
                        .iter()
                        .map(|chain| chain.iter().map(|a| policy.accounts[a.index()]).collect())
                        .collect()
                })
                .collect();
            policy.defaults = budget.defaults;
            for class in UnitClass::ALL {
                policy.require[class.index()] = limits
                    .required(class)
                    .map(|a| policy.local[a.index()])
                    .collect();
            }
        }
        self.tables.policy = policy;
        self.bound_frozen();
        self.longest = [Scope::Direction, Scope::Pipe].map(|scope| {
            self.tables
                .slots
                .iter()
                .filter(|s| s.scope == scope && !s.dead)
                .filter_map(Slot::window)
                .map(|w| u64::from(w.window_seconds))
                .max()
                .unwrap_or(0)
        });
        self.prune_history(at.second);
        // The defined accounts start or continue on every instance of their scope.
        for i in 0..self.tables.slots.len() {
            if defined[i] {
                let slot = self.tables.slots[i].clone();
                self.each_instance(i, |instance, scope| start(instance, scope, &slot, at));
            }
        }
    }

    fn new_slot(&mut self, slot: Slot) -> usize {
        if let Some(i) = self.tables.slots.iter().position(|s| s.dead) {
            let epoch = self.tables.slots[i].epoch.wrapping_add(1);
            self.tables.slots[i] = Slot { epoch, ..slot };
            return i;
        }
        self.tables.slots.push(slot);
        self.tables.retired.push(Counters::default());
        let n = self.tables.slots.len();
        self.direction
            .readings
            .instances
            .resize(n, Instance::default());
        for pipe in self.pipes.values_mut() {
            pipe.readings.instances.resize(n, Instance::default());
            pipe.readings.paid.resize(n, Counters::default());
        }
        n - 1
    }

    /// Discards the accounts frozen longest beyond the bound of each scope.
    fn bound_frozen(&mut self) {
        for (scope, local) in [
            (Scope::Direction, false),
            (Scope::Pipe, false),
            (Scope::Direction, true),
            (Scope::Pipe, true),
        ] {
            loop {
                let frozen = self.tables.slots.iter().enumerate().filter(|(_, s)| {
                    !s.dead && s.frozen_at.is_some() && s.scope == scope && s.local == local
                });
                if frozen.clone().count() <= MAX_FROZEN {
                    break;
                }
                let (oldest, _) = frozen
                    .min_by_key(|(_, s)| s.frozen_at)
                    .expect("more than the bound");
                self.tables.slots[oldest].dead = true;
                self.tables.retired[oldest] = Counters::default();
                self.each_instance(oldest, |instance, _| *instance = Instance::default());
                for pipe in self.pipes.values_mut() {
                    pipe.readings.paid[oldest] = Counters::default();
                }
            }
        }
    }

    fn each_instance(&mut self, slot: usize, mut f: impl FnMut(&mut Instance, &ScopeState)) {
        let scopes: &mut dyn Iterator<Item = &mut ScopeState> = match self.tables.slots[slot].scope
        {
            Scope::Direction => &mut std::iter::once(&mut self.direction),
            Scope::Pipe => &mut self.pipes.values_mut().map(Box::as_mut),
        };
        for scope in scopes {
            let mut instance = std::mem::take(&mut scope.readings.instances[slot]);
            f(&mut instance, scope);
            scope.readings.instances[slot] = instance;
        }
    }

    /// Settles accrual and expiry of every balance under the parameters in force.
    fn settle_all(&mut self, at: At) {
        for i in 0..self.tables.slots.len() {
            let kind = self.tables.slots[i].settle_kind();
            self.each_instance(i, |instance, scope| settle(instance, scope, kind, at));
        }
    }

    /// Starts the instances of a new outbound attachment; one that exists stays. Returns
    /// whether the attachment is new.
    pub fn attach(&mut self, pipe: u64, at: At) -> bool {
        match self.pipes.get(&pipe) {
            Some(scope) if !scope.ended => return false,
            // Another attachment of the pipe: the readings of the ended one stay the
            // session's.
            Some(_) => self.retire(pipe, at),
            None => {}
        }
        let n = self.tables.slots.len();
        self.attachments += 1;
        // No pipe account starts under the built-in policy. A Join with
        // no padding only needs its own byte history and attachment ID.
        let readings: Storage<Readings> = match self.tables {
            Storage::Shared(_) if n != 0 => Storage::Shared(&INITIAL_PIPE),
            _ => Storage::Private(Box::new(Readings::pipe(n))),
        };
        let mut scope = ScopeState {
            id: self.attachments,
            readings,
            ..ScopeState::default()
        };
        for (i, slot) in self.tables.slots.iter().enumerate() {
            if slot.scope == Scope::Pipe && slot.frozen_at.is_none() && !slot.dead {
                let mut instance = Instance::default();
                start(&mut instance, &scope, slot, at);
                scope.readings.instances[i] = instance;
            }
        }
        self.pipes.insert(pipe, Box::new(scope));
        true
    }

    /// Withdraws the attachment of `pipe` that [`Self::attach`] just started and that never
    /// took effect: nothing of it remains in the readings. Its payments were released.
    fn detach(&mut self, pipe: u64) {
        let scope = self.pipes.remove(&pipe);
        debug_assert!(
            scope.is_none_or(|s| s
                .readings
                .instances
                .iter()
                .all(|i| i.counters.reserved == 0)),
            "a withdrawn attachment holds no reservation"
        );
    }

    /// Ends the outbound attachment of `pipe`, voiding each unreleased balance.
    pub fn end(&mut self, pipe: u64, at: At) {
        let Some(mut scope) = self.pipes.remove(&pipe) else {
            return;
        };
        if !scope.ended {
            scope.ended = true;
            for (i, slot) in self.tables.slots.iter().enumerate() {
                if slot.scope != Scope::Pipe {
                    continue;
                }
                let mut instance = std::mem::take(&mut scope.readings.instances[i]);
                settle(&mut instance, &scope, slot.settle_kind(), at);
                if let State::Balance(b) = &mut instance.state {
                    // Only the unreleased balance is void on end. Tranches
                    // expire separately; their in-flight parts still settle.
                    instance.counters.void =
                        instance.counters.void.saturating_add(b.take(u64::MAX));
                }
                instance.ended = true;
                scope.readings.instances[i] = instance;
            }
        }
        self.pipes.insert(pipe, scope);
    }

    /// `pipe` was retired: what its instances read stays in the session's readings.
    pub fn retire(&mut self, pipe: u64, at: At) {
        self.end(pipe, at);
        if let Some(scope) = self.pipes.remove(&pipe) {
            for (i, instance) in scope.readings.instances.iter().enumerate() {
                if self.tables.slots[i].scope == Scope::Pipe {
                    self.tables.retired[i].add(&instance.counters);
                }
            }
            self.retired_clipped = self.retired_clipped.saturating_add(scope.clipped);
        }
    }

    // ---- baseline and own bytes ----

    /// The longest window of `scope`, including frozen windows.
    const fn longest(&self, scope: Scope) -> u64 {
        match scope {
            Scope::Direction => self.longest[0],
            Scope::Pipe => self.longest[1],
        }
    }

    fn prune_history(&mut self, now: u64) {
        self.direction
            .history
            .prune(now.saturating_sub(self.longest(Scope::Direction)));
        let first = now.saturating_sub(self.longest(Scope::Pipe));
        for scope in self.pipes.values_mut() {
            scope.history.prune(first);
        }
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    /// The session clock's origin moved `us` microseconds earlier: every time kept on it
    /// moves with it, so that nothing accrues or expires for the move.
    pub fn rebase(&mut self, us: u64) {
        let seconds = us / 1_000_000;
        for scope in
            std::iter::once(&mut self.direction).chain(self.pipes.values_mut().map(Box::as_mut))
        {
            if scope.history.first != 0 {
                scope.history.first = scope.history.first.saturating_add(seconds);
            }
            for bin in &mut scope.history.bins {
                bin.0 = bin.0.saturating_add(seconds);
            }
            for instance in &mut scope.readings.instances {
                match &mut instance.state {
                    State::Balance(b) => {
                        b.last_us = b.last_us.saturating_add(us);
                        for t in &mut b.tranches {
                            t.expires = t.expires.saturating_add(us);
                        }
                    }
                    State::Window(w) => {
                        for bin in &mut w.used {
                            bin.second = bin.second.saturating_add(seconds);
                        }
                        if w.discarded_until != 0 {
                            w.discarded_until = w.discarded_until.saturating_add(seconds);
                        }
                    }
                    State::None | State::Open => {}
                }
            }
        }
    }

    /// `bytes` ordinary bytes dispatched in second `at` by `payer` were proved.
    pub fn prove_ordinary(
        &mut self,
        payer: Option<Payer>,
        at: u64,
        now: u64,
        bytes: u64,
        provisional: bool,
    ) {
        let first = now.saturating_sub(self.longest(Scope::Direction));
        self.direction.history.prove(at, first, bytes, provisional);
        let first = now.saturating_sub(self.longest(Scope::Pipe));
        if let Some(scope) = payer.and_then(|payer| self.attachment_mut(payer)) {
            scope.history.prove(at, first, bytes, provisional);
        }
    }

    /// The attachment `payer` paid on, while it is the pipe's.
    fn attachment_mut(&mut self, payer: Payer) -> Option<&mut ScopeState> {
        self.pipes
            .get_mut(&payer.pipe)
            .map(Box::as_mut)
            .filter(|scope| payer.scope == 0 || scope.id == payer.scope)
    }

    /// The carrier accepted or rejected the early data: its ordinary bytes count or not.
    pub fn early_verdict(&mut self, accepted: bool) {
        self.direction.history.early_verdict(accepted);
        for scope in self.pipes.values_mut() {
            scope.history.early_verdict(accepted);
        }
    }

    /// `own` bytes of the endpoint's own were confirmed on `pipe`.
    pub fn earn(&mut self, pipe: Option<u64>, own: u64) {
        self.direction.own = self.direction.own.saturating_add(own);
        if let Some(scope) = pipe.and_then(|pipe| self.pipes.get_mut(&pipe)) {
            scope.own = scope.own.saturating_add(own);
        }
    }

    /// The direction's confirmed own bytes.
    #[must_use]
    pub const fn earned(&self) -> u64 {
        self.direction.own
    }

    /// All proved ordinary bytes of the direction.
    #[must_use]
    pub const fn baseline(&self) -> u64 {
        self.direction.history.baseline
    }

    // ---- admission ----

    /// The charge a unit of `class` pays under when its plan names `named`; `None`: the
    /// class has no optional bytes.
    #[must_use]
    pub fn pays(&self, class: UnitClass, named: Option<ChargeId>) -> Option<Pays> {
        // A charge the budget does not define pays nothing: no other charge stands in.
        let charge = match named {
            Some(c) => Some(c).filter(|c| c.index() < self.tables.policy.charges.len())?,
            None => self.tables.policy.defaults[class.index()]?,
        };
        Some(Pays { charge, class })
    }

    fn chains(&self, pays: Pays) -> impl Iterator<Item = &[u16]> + Clone {
        self.tables.policy.charges[pays.charge.index()]
            .iter()
            .map(Vec::as_slice)
            .chain(
                self.tables.policy.require[pays.class.index()]
                    .iter()
                    .map(std::slice::from_ref),
            )
    }

    fn scope(&self, slot: usize, pipe: u64) -> Option<&ScopeState> {
        match self.tables.slots[slot].scope {
            Scope::Direction => Some(&self.direction),
            Scope::Pipe => self.pipes.get(&pipe).map(Box::as_ref),
        }
    }

    /// What the account of `slot` can pay a unit of `pipe` now.
    fn available(&self, slot: usize, pipe: u64, at: At) -> u64 {
        let def = &self.tables.slots[slot];
        let Some(scope) = self.scope(slot, pipe) else {
            return 0;
        };
        let instance = &scope.readings.instances[slot];
        if instance.ended {
            return 0;
        }
        match (&instance.state, def.active_kind()) {
            (State::Open, Some(AccountKind::Open)) => u64::MAX,
            (State::Balance(b), Some(AccountKind::Balance(p))) => {
                if p.gated {
                    b.live(at.us).fold(0, |sum, t| sum.saturating_add(t.left))
                } else {
                    let mut projected = b.clone();
                    projected.accrue(Some(p), at.us, scope.own - b.own_seen);
                    projected.level
                }
            }
            (State::Window(w), Some(AccountKind::Window(p))) => {
                window_left(w, &scope.history, p, at.second)
            }
            _ => 0,
        }
    }

    /// What `pays` admits of a unit of `pipe` now.
    #[must_use]
    pub fn room(&self, pipe: u64, pays: Pays, at: At) -> u64 {
        self.chains(pays)
            .map(|chain| {
                chain.iter().fold(0_u64, |sum, &slot| {
                    sum.saturating_add(self.available(usize::from(slot), pipe, at))
                })
            })
            .min()
            .unwrap_or(u64::MAX)
    }

    /// Reserves the increment of one unit of `pipe` under `pays` as `ask` says. The unit
    /// joins `payment`; returns the bytes admitted.
    pub fn admit(
        &mut self,
        payment: &mut Payment,
        pipe: u64,
        pays: Option<Pays>,
        ask: Ask,
        at: At,
    ) -> u64 {
        let Ask {
            bytes: want,
            atomic,
            clipped,
            extend,
        } = ask;
        let room = pays.map_or(0, |pays| self.room(pipe, pays, at));
        let take = if atomic && want > room {
            0
        } else {
            want.min(room)
        };
        self.reuse(payment);
        payment.payer = Payer {
            pipe,
            scope: self.pipes.get(&pipe).map_or(0, |scope| scope.id),
        };
        let unit = Unit {
            left: take,
            parts: payment.parts.len(),
            // An increment refused whole gave up no padding of its own.
            clipped: clipped.saturating_add(if atomic { 0 } else { want - take }),
            pays,
        };
        let extend =
            extend && !payment.committed && payment.units.back().is_some_and(|u| u.pays == pays);
        if let Some(pays) = pays.filter(|_| take != 0) {
            let charge = pays.charge.index();
            let chains = self.tables.policy.charges[charge].len();
            let local = self.tables.policy.require[pays.class.index()].len();
            for c in 0..chains + local {
                let len = if c < chains {
                    self.tables.policy.charges[charge][c].len()
                } else {
                    1
                };
                let mut rest = take;
                for a in 0..len {
                    let slot = if c < chains {
                        self.tables.policy.charges[charge][c][a]
                    } else {
                        self.tables.policy.require[pays.class.index()][c - chains]
                    };
                    let before = payment.parts.len();
                    rest -= self.reserve(payment, usize::from(slot), pipe, rest, at);
                    if payment.parts.len() == before {
                        payment.parts.push(Part {
                            slot,
                            epoch: self.tables.slots[usize::from(slot)].epoch,
                            tranche: 0,
                            bytes: 0,
                            short: 0,
                            last: false,
                        });
                    }
                    payment.parts.last_mut().expect("a part").short = rest;
                    if rest == 0 {
                        break;
                    }
                }
                debug_assert_eq!(rest, 0, "a chain pays what the charge admits");
                payment.parts.last_mut().expect("a part").last = true;
            }
        }
        if extend {
            let last = payment.units.back_mut().expect("the unit extended");
            let (start, old) = (last.parts, last.left);
            last.left += unit.left;
            last.clipped = last.clipped.saturating_add(unit.clipped);
            if old == 0 {
                last.parts = unit.parts;
            } else if let Some(pays) = pays.filter(|_| take != 0) {
                self.merge(payment, start, unit.parts, pays);
            }
        } else if take != 0 || unit.clipped != 0 {
            payment.units.push_back(unit);
        }
        take
    }

    /// Makes the parts from `start` and those from `mid`, each the chains of `pays` in
    /// order, the parts of one unit: every chain's accounts in order, an account's earlier
    /// parts first.
    fn merge(&mut self, payment: &mut Payment, start: usize, mid: usize, pays: Pays) {
        let mut out = self
            .spare
            .get_or_insert_default()
            .parts
            .pop()
            .unwrap_or_default();
        let (mut old, mut new) = (start, mid);
        let end_of = |parts: &[Part], from: usize, to: usize| {
            parts[from..to]
                .iter()
                .position(|p| p.last)
                .map_or(to, |i| from + i + 1)
        };
        for chain in self.chains(pays) {
            let old_end = end_of(&payment.parts, old, mid);
            let new_end = end_of(&payment.parts, new, payment.parts.len());
            let first = out.len();
            for &slot in chain {
                let before = out.len();
                let mut short = 0;
                for part in payment.parts[old..old_end]
                    .iter()
                    .chain(&payment.parts[new..new_end])
                    .filter(|p| p.slot == slot)
                {
                    short += part.short;
                    match out[before..]
                        .iter_mut()
                        .find(|p: &&mut Part| p.tranche == part.tranche)
                    {
                        Some(same) => same.bytes += part.bytes,
                        None => out.push(Part {
                            short: 0,
                            last: false,
                            ..*part
                        }),
                    }
                }
                if let Some(last) = out[before..].last_mut() {
                    last.short = short;
                }
            }
            if let Some(last) = out[first..].last_mut() {
                last.last = true;
            }
            (old, new) = (old_end, new_end);
        }
        payment.parts.truncate(start);
        payment.parts.append(&mut out);
        self.spare.get_or_insert_default().parts.push(out);
    }

    /// Why `pays` does not admit `want` bytes of a unit of `pipe`: the first chain that
    /// cannot pay them names it.
    #[must_use]
    pub fn shortfall(&self, pipe: u64, pays: Option<Pays>, want: u64, at: At) -> Shortfall {
        let Some(pays) = pays else {
            return Shortfall::Credit;
        };
        for chain in self.chains(pays) {
            let sum = chain.iter().fold(0_u64, |sum, &slot| {
                sum.saturating_add(self.available(usize::from(slot), pipe, at))
            });
            if sum < want {
                let last =
                    &self.tables.slots[usize::from(*chain.last().expect("a chain is not empty"))];
                return if last.window().is_some() {
                    Shortfall::Window
                } else {
                    Shortfall::Credit
                };
            }
        }
        Shortfall::Credit
    }

    /// Takes up to `want` from the account of `slot`, as parts of `payment`; returns the
    /// bytes taken.
    fn reserve(&mut self, payment: &mut Payment, slot: usize, pipe: u64, want: u64, at: At) -> u64 {
        let (kind, epoch, home) = {
            let def = &self.tables.slots[slot];
            (def.active_kind(), def.epoch, def.scope)
        };
        let (scope, payer) = match home {
            Scope::Direction => (&mut self.direction, self.pipes.get_mut(&pipe)),
            Scope::Pipe => match self.pipes.get_mut(&pipe) {
                Some(scope) => (scope.as_mut(), None),
                None => return 0,
            },
        };
        let mut instance = std::mem::take(&mut scope.readings.instances[slot]);
        settle(&mut instance, scope, kind, at);
        let part = |tranche, bytes| Part {
            slot: u16::try_from(slot).expect("bounded slots"),
            epoch,
            tranche,
            bytes,
            short: 0,
            last: false,
        };
        let mut taken = 0;
        match (&mut instance.state, kind) {
            (State::Open, Some(AccountKind::Open)) => {
                taken = want;
                payment.parts.push(part(0, want));
            }
            (State::Balance(b), Some(AccountKind::Balance(p))) => {
                if p.gated {
                    for t in b.tranches.iter_mut().filter(|t| at.us < t.expires) {
                        let n = (want - taken).min(t.left);
                        if n != 0 {
                            t.left -= n;
                            t.reserved += n;
                            taken += n;
                            payment.parts.push(part(t.id, n));
                        }
                    }
                } else {
                    taken = b.take(want);
                    if taken != 0 {
                        payment.parts.push(part(0, taken));
                    }
                }
            }
            (State::Window(w), Some(AccountKind::Window(p))) => {
                taken = want.min(window_left(w, &scope.history, p, at.second));
                if taken != 0 {
                    w.reserved += taken;
                    payment.parts.push(part(0, taken));
                }
            }
            _ => {}
        }
        instance.counters.reserved += taken;
        scope.readings.instances[slot] = instance;
        // A unit of no attachment (a message before its pipe) pays as the direction.
        if let Some(payer) = payer {
            payer.readings.paid[slot].reserved += taken;
        }
        taken
    }

    /// Gives an independently settled prefix of `extra` bytes of the increment of `payment`
    /// its parts, with the shortfall of those parts and the clipped bytes of the units it
    /// starts: what the prefix's commit counts.
    #[must_use]
    pub fn take_prefix(&mut self, payment: &mut Payment, mut extra: u64) -> Payment {
        let mut prefix = Payment {
            payer: payment.payer,
            second: payment.second,
            committed: payment.committed,
            ..Payment::default()
        };
        // Units without unproved bytes go with the prefix that reaches them, so that the
        // last prefix takes the rest.
        while !payment.units.is_empty() && (extra != 0 || payment.units[0].left == 0) {
            let n = extra.min(payment.units[0].left);
            extra -= n;
            payment.units[0].left -= n;
            self.reuse(&mut prefix);
            prefix.units.push_back(Unit {
                left: n,
                parts: prefix.parts.len(),
                clipped: std::mem::take(&mut payment.units[0].clipped),
                pays: payment.units[0].pays,
            });
            let mut rest = n;
            for i in payment.parts_of(0) {
                let part = payment.parts[i];
                let moved = rest.min(part.bytes);
                rest -= moved;
                // What reached the account of the prefix and went on down its chain.
                let short = rest.min(part.short);
                payment.parts[i].bytes -= moved;
                payment.parts[i].short -= short;
                prefix.parts.push(Part {
                    bytes: moved,
                    short,
                    ..part
                });
                if part.last {
                    rest = n;
                }
            }
            if payment.units[0].left != 0 {
                break;
            }
            payment.units.pop_front();
            if payment.units.is_empty() {
                payment.parts.clear();
            }
        }
        prefix
    }

    /// Takes the handshake messages that ran before the attachment of `pipe`, each the
    /// optional bytes it adds under its charge, as one: every message is admitted in full
    /// after those before it, or none is. On failure every reservation is released and
    /// the pipe instances created for the transfer are discarded with no readings.
    pub fn admit_handshake(
        &mut self,
        pipe: u64,
        messages: impl IntoIterator<Item = (Option<ChargeId>, u64)>,
        at: At,
    ) -> Option<Vec<Payment>> {
        let fresh = self.attach(pipe, at);
        let mut payments = Vec::new();
        for (charge, extra) in messages {
            let mut payment = Payment::default();
            let pays = self.pays(UnitClass::Handshake, charge);
            if self.admit(&mut payment, pipe, pays, Ask::whole(extra), at) != extra {
                self.release(payment, at);
                // Newest first, as every return.
                while let Some(payment) = payments.pop() {
                    self.release(payment, at);
                }
                if fresh {
                    self.detach(pipe);
                }
                return None;
            }
            payments.push(payment);
        }
        Some(payments)
    }

    /// The handoff of `payment` is irreversible: its parts are bound to the dispatch second
    /// and what its units fell short counts.
    pub fn commit(&mut self, payment: &mut Payment, second: u64) {
        payment.second = second;
        if std::mem::replace(&mut payment.committed, true) {
            return;
        }
        let mut clipped = 0_u64;
        for unit in &payment.units {
            clipped = clipped.saturating_add(unit.clipped);
        }
        for i in 0..payment.parts.len() {
            let part = payment.parts[i];
            if part.short != 0 {
                self.count(payment.payer, part, |c| &mut c.short, part.short, false);
            }
        }
        if clipped != 0 {
            match self.attachment_mut(payment.payer) {
                Some(scope) => scope.clipped = scope.clipped.saturating_add(clipped),
                None => self.retired_clipped = self.retired_clipped.saturating_add(clipped),
            }
        }
    }

    /// Adds `n` to a reading of the account that paid `part` (subtracts when `sub`), on its
    /// instance and on the paying attachment; an attachment gone reads as retired.
    fn count(
        &mut self,
        payer: Payer,
        part: Part,
        field: impl Fn(&mut Counters) -> &mut u64,
        n: u64,
        sub: bool,
    ) {
        let slot = usize::from(part.slot);
        if self.tables.slots[slot].epoch != part.epoch || self.tables.slots[slot].dead {
            return;
        }
        let apply = |counters: &mut Counters| {
            let value = field(counters);
            *value = if sub {
                value.saturating_sub(n)
            } else {
                value.saturating_add(n)
            };
        };
        match self.tables.slots[slot].scope {
            Scope::Direction => {
                apply(&mut self.direction.readings.instances[slot].counters);
                if let Some(scope) = self.attachment_mut(payer) {
                    apply(&mut scope.readings.paid[slot]);
                }
            }
            Scope::Pipe => match self.attachment_mut(payer) {
                Some(scope) => apply(&mut scope.readings.instances[slot].counters),
                None => apply(&mut self.tables.retired[slot]),
            },
        }
    }

    /// `extra` more bytes of the increment of `payment` were proved: they fill its units in
    /// dispatch order, and in every chain of a unit its accounts in order.
    pub fn prove(&mut self, payment: &mut Payment, mut extra: u64, at: At) {
        while extra != 0 && !payment.units.is_empty() {
            let n = extra.min(payment.units[0].left);
            extra -= n;
            payment.units[0].left -= n;
            let range = payment.parts_of(0);
            let mut rest = n;
            for i in range.clone() {
                let part = payment.parts[i];
                let proved = rest.min(part.bytes);
                payment.parts[i].bytes -= proved;
                rest -= proved;
                if proved != 0 {
                    self.proved(payment.payer, payment.second, part, proved, at);
                }
                if part.last {
                    rest = n;
                }
            }
            if payment.units[0].left != 0 {
                break;
            }
            // Parts emptied by the proof leave with their unit.
            self.drop_unit(payment, range);
        }
    }

    fn drop_unit(&mut self, payment: &mut Payment, range: std::ops::Range<usize>) {
        debug_assert!(payment.parts[range.clone()].iter().all(|p| p.bytes == 0));
        payment.units.pop_front();
        if payment.units.is_empty() {
            self.recycle(payment);
        }
    }

    fn proved(&mut self, payer: Payer, second: u64, part: Part, n: u64, at: At) {
        self.count(payer, part, |c| &mut c.reserved, n, true);
        self.count(payer, part, |c| &mut c.consumed, n, false);
        let slot = usize::from(part.slot);
        if self.tables.slots[slot].epoch != part.epoch || self.tables.slots[slot].dead {
            return;
        }
        let seconds = self.window_seconds(slot);
        let Some(instance) = self.instance_mut(slot, payer) else {
            return;
        };
        match &mut instance.state {
            State::Window(w) => {
                w.reserved -= n;
                let first = at.second.saturating_sub(seconds);
                w.prune(first);
                if second < first {
                    w.discarded_until = w.discarded_until.max(second + 1);
                } else {
                    w.charge(second, n, 0);
                }
            }
            State::Balance(b) => {
                if let Some(t) = b.tranches.iter_mut().find(|t| t.id == part.tranche) {
                    t.reserved -= n;
                }
            }
            _ => {}
        }
    }

    fn window_seconds(&self, slot: usize) -> u64 {
        self.tables.slots[slot]
            .window()
            .map_or(0, |w| u64::from(w.window_seconds))
    }

    /// The instance of `slot` that `payer` paid from.
    fn instance_mut(&mut self, slot: usize, payer: Payer) -> Option<&mut Instance> {
        match self.tables.slots[slot].scope {
            Scope::Direction => Some(&mut self.direction.readings.instances[slot]),
            Scope::Pipe => self
                .attachment_mut(payer)
                .map(|s| &mut s.readings.instances[slot]),
        }
    }

    /// Ends `payment` at its terminal result: on a known one the unproved bytes of every
    /// part go back, the newest part first; on an unknown one they stay with their account
    /// as an unresolved upper estimate.
    pub fn finish(&mut self, mut payment: Payment, at: At, unknown: bool) {
        for i in (0..payment.parts.len()).rev() {
            let part = payment.parts[i];
            if part.bytes != 0 {
                self.unproved(payment.payer, payment.second, part, at, unknown);
            }
        }
        self.recycle(&mut payment);
    }

    fn unproved(&mut self, payer: Payer, second: u64, part: Part, at: At, unknown: bool) {
        let n = part.bytes;
        self.count(payer, part, |c| &mut c.reserved, n, true);
        if unknown {
            self.count(payer, part, |c| &mut c.unresolved, n, false);
        }
        let slot = usize::from(part.slot);
        if self.tables.slots[slot].epoch != part.epoch || self.tables.slots[slot].dead {
            return;
        }
        let kind = self.tables.slots[slot].active_kind();
        let settle_kind = self.tables.slots[slot].settle_kind();
        let seconds = self.window_seconds(slot);
        let Some(scope) = (match self.tables.slots[slot].scope {
            Scope::Direction => Some(&mut self.direction),
            Scope::Pipe => self.attachment_mut(payer),
        }) else {
            // The attachment that paid was retired: what it read stays the session's.
            if !unknown {
                self.tables.retired[slot].void = self.tables.retired[slot].void.saturating_add(n);
            }
            return;
        };
        let mut instance = std::mem::take(&mut scope.readings.instances[slot]);
        settle(&mut instance, scope, settle_kind, at);
        // A frozen or ended account takes nothing back: the bytes are void.
        let usable = kind.is_some() && !instance.ended;
        let mut void = 0;
        let mut expired = 0;
        match &mut instance.state {
            State::Window(w) => {
                w.reserved -= n;
                if unknown {
                    let first = at.second.saturating_sub(seconds);
                    w.prune(first);
                    if second >= first {
                        w.charge(second, 0, n);
                    }
                }
            }
            State::Balance(b) => {
                let tranche = b.tranches.iter_mut().find(|t| t.id == part.tranche);
                if let Some(t) = tranche {
                    t.reserved -= n;
                    if !unknown {
                        if !usable {
                            void = n;
                        } else if at.us < t.expires {
                            t.left += n;
                        } else {
                            expired = n;
                        }
                    }
                } else if !unknown {
                    let kept = match kind {
                        Some(AccountKind::Balance(p)) if usable && part.tranche == 0 => {
                            b.give_back(p.ceiling, n)
                        }
                        _ => 0,
                    };
                    if part.tranche == 0 || !usable {
                        void = n - kept;
                    } else {
                        expired = n;
                    }
                }
                b.tranches.retain(|t| t.left != 0 || t.reserved != 0);
            }
            _ => {}
        }
        instance.counters.void = instance.counters.void.saturating_add(void);
        instance.counters.expired = instance.counters.expired.saturating_add(expired);
        scope.readings.instances[slot] = instance;
    }

    /// Withdraws an uncommitted `payment` in full.
    pub fn release(&mut self, payment: Payment, at: At) {
        debug_assert!(!payment.committed);
        self.finish(payment, at, false);
    }

    // ---- transfers ----

    /// Executes a machine's `transfer` for the shaper of `pipe`.
    pub fn transfer(&mut self, pipe: u64, transfer: &Transfer, at: At) {
        let (account, release) = match *transfer {
            Transfer::Release {
                account,
                len,
                for_us,
            } => (account, Some((len, for_us))),
            Transfer::Credit { account, .. } => (account, None),
        };
        let Some(&slot) = self.tables.policy.accounts.get(account.index()) else {
            return;
        };
        let slot = usize::from(slot);
        let kind = self.tables.slots[slot].active_kind();
        let Some(AccountKind::Balance(params)) = kind else {
            return;
        };
        let Some(scope) = (match self.tables.slots[slot].scope {
            Scope::Direction => Some(&mut self.direction),
            Scope::Pipe => self.pipes.get_mut(&pipe).map(Box::as_mut),
        }) else {
            return;
        };
        let mut instance = std::mem::take(&mut scope.readings.instances[slot]);
        settle(&mut instance, scope, kind, at);
        if let State::Balance(b) = &mut instance.state
            && !instance.ended
        {
            match (*transfer, release) {
                (_, Some((len, for_us))) => {
                    if params.gated && b.live(at.us).count() < MAX_TRANCHES {
                        let n = b.take(len);
                        if n != 0 {
                            b.next_tranche += 1;
                            b.tranches.push(Tranche {
                                id: b.next_tranche,
                                expires: at.us.saturating_add(for_us),
                                left: n,
                                reserved: 0,
                            });
                            instance.counters.released =
                                instance.counters.released.saturating_add(n);
                        }
                    }
                }
                (Transfer::Credit { amount, .. }, None) => {
                    let n = match amount {
                        CreditAmount::Len(n) => n,
                        CreditAmount::To(level) => level.saturating_sub(b.level),
                    };
                    let added = b.give_back(params.ceiling, n);
                    instance.counters.credited = instance.counters.credited.saturating_add(added);
                }
                _ => {}
            }
        }
        scope.readings.instances[slot] = instance;
    }

    // ---- readings ----

    /// What a shaper of `pipe` reads of each account of the budget.
    pub fn meters(&self, pipe: u64, at: At, out: &mut Vec<AccountMeter>) {
        out.clear();
        out.extend(self.tables.policy.accounts.iter().map(|&slot| {
            let slot = usize::from(slot);
            let scope = self.scope(slot, pipe);
            AccountMeter::new(
                self.available(slot, pipe, at),
                scope.map_or(0, |s| s.readings.instances[slot].counters.consumed),
                scope.map_or(0, |s| s.own),
            )
        }));
    }

    /// Whether a window of the direction holds an unresolved estimate inside its window.
    #[must_use]
    pub fn precision(&self, second: u64) -> CostPrecision {
        let unresolved = self.tables.slots.iter().enumerate().any(|(i, slot)| {
            let State::Window(w) = &self.direction.readings.instances[i].state else {
                return false;
            };
            slot.scope == Scope::Direction
                && !slot.dead
                && w.in_window(second.checked_sub(self.window_seconds(i))).1 != 0
        });
        if unresolved {
            CostPrecision::Unavailable
        } else {
            CostPrecision::Exact
        }
    }

    /// The readings of every account for the session (`pipe` `None`) or for one pipe: the
    /// budget's, then the local ones, and the clipped bytes.
    #[must_use]
    pub fn stats(&self, pipe: Option<u64>, at: At) -> (Vec<AccountStats>, Vec<AccountStats>, u64) {
        let mut out = (Vec::new(), Vec::new(), 0);
        // A name reads the account defined now, else the one frozen last.
        let mut order: Vec<usize> = (0..self.tables.slots.len())
            .filter(|&i| !self.tables.slots[i].dead)
            .collect();
        order.sort_by_key(|&i| {
            let frozen = self.tables.slots[i].frozen_at;
            (frozen.is_some(), std::cmp::Reverse(frozen))
        });
        let position = |slots: &[u16], i: usize| slots.iter().position(|&s| usize::from(s) == i);
        order.sort_by_key(|&i| {
            let slot = &self.tables.slots[i];
            let defined = if slot.local {
                position(&self.tables.policy.local, i)
            } else {
                position(&self.tables.policy.accounts, i)
            };
            (defined.is_none(), defined)
        });
        for i in order {
            let slot = &self.tables.slots[i];
            let list = if slot.local { &mut out.1 } else { &mut out.0 };
            if list.iter().any(|s: &AccountStats| s.name == slot.name) {
                continue;
            }
            list.push(self.read(i, pipe, at));
        }
        out.2 = match pipe {
            Some(pipe) => self.pipes.get(&pipe).map_or(0, |s| s.clipped),
            None => self
                .pipes
                .values()
                .fold(self.retired_clipped, |sum, s| sum.saturating_add(s.clipped)),
        };
        out
    }

    fn read(&self, i: usize, pipe: Option<u64>, at: At) -> AccountStats {
        let slot = &self.tables.slots[i];
        let mut stats = AccountStats {
            name: slot.name.clone(),
            ..AccountStats::default()
        };
        let instance = match (slot.scope, pipe) {
            (Scope::Direction, None) => {
                Some((&self.direction, &self.direction.readings.instances[i]))
            }
            (Scope::Pipe, Some(pipe)) => self
                .pipes
                .get(&pipe)
                .map(|s| (s.as_ref(), &s.readings.instances[i])),
            _ => None,
        };
        let counters = match (instance, pipe) {
            (Some((scope, instance)), _) => {
                let mut projected = instance.clone();
                settle(&mut projected, scope, slot.settle_kind(), at);
                match &projected.state {
                    State::Balance(b) => {
                        stats.balance = Some(b.level);
                        stats.left = Some(self.available(i, pipe.unwrap_or(0), at));
                    }
                    // A frozen window has no allowance and reads nothing of its window.
                    State::Window(_) if slot.frozen_at.is_some() => {
                        stats.balance = Some(0);
                        stats.left = Some(0);
                    }
                    State::Window(w) => {
                        let seconds = self.window_seconds(i);
                        let baseline = scope.history.baseline(at.second, seconds);
                        let (consumed, unresolved) = w.in_window(at.second.checked_sub(seconds));
                        stats.baseline_bytes = Some(baseline);
                        stats.window_bytes = Some(consumed.saturating_add(unresolved));
                        stats.balance = Some(slot.window().map_or(0, |p| p.allowance(baseline)));
                        stats.left = Some(self.available(i, pipe.unwrap_or(0), at));
                    }
                    State::Open | State::None => {}
                }
                projected.counters
            }
            // What this pipe's units paid from a direction account.
            (None, Some(pipe)) => {
                let paid = self
                    .pipes
                    .get(&pipe)
                    .map(|s| s.readings.paid[i])
                    .unwrap_or_default();
                Counters {
                    reserved: paid.reserved,
                    consumed: paid.consumed,
                    unresolved: paid.unresolved,
                    short: paid.short,
                    ..Counters::default()
                }
            }
            // The sum over the attachments of a pipe account.
            (None, None) => {
                let mut sum = self.tables.retired[i];
                for scope in self.pipes.values() {
                    let mut projected = scope.readings.instances[i].clone();
                    settle(&mut projected, scope, slot.settle_kind(), at);
                    sum.add(&projected.counters);
                }
                sum
            }
        };
        stats.credited_bytes = counters.credited;
        stats.released_bytes = counters.released;
        stats.expired_bytes = counters.expired;
        stats.void_bytes = counters.void;
        stats.reserved_bytes = counters.reserved;
        stats.consumed_bytes = counters.consumed;
        stats.unresolved_bytes = counters.unresolved;
        stats.short_bytes = counters.short;
        stats
    }
}

/// What an Establish message may add under `charge` after `earlier` messages: the accounts
/// of a session that does not exist yet, started for its first attachment.
#[must_use]
pub fn establish_room(
    budget: &Budget,
    limits: &Limits,
    earlier: &[EstablishReceipt],
    charge: Option<ChargeId>,
) -> u64 {
    let at = At::default();
    let mut accounts = Accounts::default();
    accounts.install(at, Some(budget), limits);
    let earlier = earlier.iter().map(|r| (r.charge, r.extra));
    if accounts.admit_handshake(0, earlier, at).is_none() {
        return 0;
    }
    accounts
        .pays(UnitClass::Handshake, charge)
        .map_or(0, |pays| accounts.room(0, pays, at))
}

/// What a window can pay at `second`.
fn window_left(w: &WindowState, history: &History, p: Window, second: u64) -> u64 {
    let seconds = u64::from(p.window_seconds);
    let first = second.checked_sub(seconds);
    if !first.map_or(w.discarded_until == 0, |s| s >= w.discarded_until) {
        return 0;
    }
    let (consumed, unresolved) = w.in_window(first);
    p.allowance(history.baseline(second, seconds))
        .saturating_sub(consumed)
        .saturating_sub(unresolved)
        .saturating_sub(w.reserved)
}

/// Starts `instance` under the parameters of `slot` when it has not started, and continues
/// it under them when it has.
fn start(instance: &mut Instance, scope: &ScopeState, slot: &Slot, at: At) {
    if instance.ended || scope.ended {
        return;
    }
    match (&mut instance.state, slot.active_kind()) {
        (State::None, Some(AccountKind::Balance(p))) => {
            let mut b = BalanceState {
                last_us: at.us,
                own_seen: scope.own,
                ..BalanceState::default()
            };
            let initial = b.start(p);
            instance.counters.credited = instance.counters.credited.saturating_add(initial);
            instance.state = State::Balance(b);
        }
        (State::None, Some(AccountKind::Window(_))) => {
            instance.state = State::Window(WindowState::default());
        }
        (State::None, Some(AccountKind::Open)) => instance.state = State::Open,
        (State::Balance(b), Some(AccountKind::Balance(p))) => {
            // What accrued while the name was away is not earned.
            b.last_us = b.last_us.max(at.us);
            b.own_seen = scope.own;
            let initial = b.start(p);
            instance.counters.credited = instance.counters.credited.saturating_add(initial);
            let void = b.clamp(Some(p));
            instance.counters.void = instance.counters.void.saturating_add(void);
        }
        _ => {}
    }
}

/// Brings an instance to `at` under the parameters in force (`kind`, `None` while frozen): a
/// balance's accrual and the expiry of its tranches, the bins a window no longer reads.
fn settle(instance: &mut Instance, scope: &ScopeState, kind: Option<AccountKind>, at: At) {
    let b = match (&mut instance.state, kind) {
        (State::Balance(b), _) => b,
        (State::Window(w), Some(AccountKind::Window(p))) => {
            w.prune(at.second.saturating_sub(u64::from(p.window_seconds)));
            return;
        }
        _ => return,
    };
    let confirmed = scope.own.saturating_sub(b.own_seen);
    b.own_seen = scope.own;
    let params = match kind {
        Some(AccountKind::Balance(p)) if !instance.ended => Some(p),
        _ => None,
    };
    let added = b.accrue(params, at.us, confirmed);
    instance.counters.credited = instance.counters.credited.saturating_add(added);
    let mut expired = 0_u64;
    for t in &mut b.tranches {
        if at.us >= t.expires {
            expired = expired.saturating_add(std::mem::take(&mut t.left));
        }
    }
    b.tranches.retain(|t| t.left != 0 || t.reserved != 0);
    instance.counters.expired = instance.counters.expired.saturating_add(expired);
}

#[cfg(all(test, zmux_dev_checkout))]
#[rustfmt::skip]
mod tests;
