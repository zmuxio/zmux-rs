//! A memory domain's reservation ledger. Carriers and sessions can share
//! the ledger without taking each other's owner locks.

use std::collections::HashMap;
use std::fmt;
use std::hash::BuildHasherDefault;

use crate::atomic::AtomicU64;
use crate::proto::session::Backing;
use crate::util::{CapacityPool, IdHasher};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Storage {
    Exact,
    Blocks,
    Shared,
}

/// The admitted prefix and the least peak needed to retry its minimum.
/// Callers execute the selected storage strategy and retain the same
/// threshold if funding races with another budget owner.
#[derive(Clone, Copy, Debug)]
pub(crate) struct WritePlan {
    pub(crate) len: u64,
    pub(crate) need: u64,
    pub(crate) storage: Storage,
    pub(crate) source: Funds,
}

impl Default for WritePlan {
    fn default() -> Self {
        Self {
            len: 0,
            need: u64::MAX,
            storage: Storage::Blocks,
            source: Funds::Shared,
        }
    }
}
impl WritePlan {
    #[inline]
    pub(crate) fn consider(&mut self, len: u64, need: u64, storage: Storage) {
        self.need = self.need.min(need);
        if len > self.len || (len == self.len && storage > self.storage) {
            self.len = len;
            self.storage = storage;
        }
    }
}

/// Marginal price of a run with uniform allocation and descriptor cost.
/// `tail` bytes already have storage. A compact owned buffer has unit
/// granularity. Ordinary writes use the actual block and root prices.
#[derive(Clone, Copy)]
pub(crate) struct CopyBlocks {
    pub(crate) tail: u64,
    pub(crate) block: u64,
    pub(crate) price: u64,
}

impl CopyBlocks {
    pub(crate) fn room(self, available: u64, max: u64) -> u64 {
        self.tail
            .saturating_add((available / self.price).saturating_mul(self.block))
            .min(max)
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn cost(self, len: u64) -> u64 {
        len.saturating_sub(self.tail).div_ceil(self.block) * self.price
    }
}

/// Price the immutable and copy alternatives against one registry and
/// one limit, holding the budget lock until the selected grant is paid.
pub(crate) struct WriteFunding<'a> {
    ledger: &'a Arc<Ledger>,
    source: Funds,
    state: MutexGuard<'a, LedgerState>,
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[derive(Clone, Copy)]
pub(crate) struct WriteQuote {
    pub(crate) limit: Option<u64>,
    pub(crate) root: Option<u64>,
}

impl WriteFunding<'_> {
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn quote(&self, view: Option<&crate::Chunk>) -> WriteQuote {
        WriteQuote {
            limit: self.state.snapshot.limit,
            root: view.map(|v| self.root(v)),
        }
    }

    pub(crate) fn fund_root(
        mut self,
        backing: Backing,
        packet_metadata: usize,
    ) -> Result<WriteRoot, u64> {
        let root = self.ledger.fund_root_locked(
            &mut self.state,
            (backing, packet_metadata),
            0,
            false,
            self.source,
        )?;
        self.ledger.publish(self.state);
        Ok(root)
    }

    pub(crate) fn cached(&self) -> usize {
        self.state
            .write_roots
            .as_ref()
            .map_or(0, |r| r.reusable_count)
    }

    pub(crate) fn root(&self, view: &crate::Chunk) -> u64 {
        self.ledger.root_price(&self.state, view)
    }

    /// The largest amount one admission covers.
    pub(crate) fn room(&self) -> u64 {
        self.ledger.source_room(&self.state, self.source)
    }

    /// Whether a grant of `bytes` leaves the shared room for the session's
    /// own send space.
    pub(crate) fn owns(&self, bytes: u64) -> bool {
        self.source == Funds::Own
            && bytes > self.ledger.growth_room(&self.state)
            && self.ledger.own_size() != 0
    }

    /// Consume the decision. The physical increment and the new logical
    /// reservation become visible in the same public budget snapshot.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn issue(
        self,
        bytes: u64,
        input: Option<&crate::Chunk>,
        owner: Attribution,
        len: u64,
    ) -> Option<(Reservation, Option<crate::Chunk>)> {
        let Self {
            ledger,
            source,
            mut state,
        } = self;
        let bound = if let Some(view) = input
            && !view
                .write
                .as_ref()
                .is_some_and(|root| root.belongs_to(ledger))
        {
            let root = ledger
                .fund_root_locked(
                    &mut state,
                    (view.backing, 0),
                    bytes,
                    owner == Attribution::Asyncio,
                    source,
                )
                .ok()?;
            let mut paid = view.clone();
            paid.write = Some(root);
            Some(paid)
        } else {
            if !ledger.admit(&mut state, bytes, source) {
                return None;
            }
            input.cloned()
        };
        if len != 0 {
            ledger.project(&mut state, |w| w.core += len);
        }
        ledger.publish(state);
        Some((
            Reservation {
                ledger: ledger.clone(),
                bytes,
            },
            bound,
        ))
    }
}

/// The grant of an offered session within the sum of all offers, until the
/// carrier is known to start that session or the offer ends. The grant itself
/// is not affected.
#[derive(Debug, Default)]
pub(crate) struct OfferShare(Option<(Arc<Ledger>, u64)>);

impl Drop for OfferShare {
    fn drop(&mut self) {
        if let Some((ledger, bytes)) = self.0.take()
            && let Some(host) = &mut ledger.lock().host
        {
            host.offers -= u128::from(bytes);
        }
    }
}

/// What an admission may spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Funds {
    /// The room of the budget.
    Shared,
    /// Also the session's own send space, when the room is short. Only for
    /// bytes within the credit of their stream: they can leave, so what
    /// they draw always returns.
    Own,
}

/// Storage for stream data that a session pays for when it is admitted.
/// Writes draw it while the budget has no room for them, and every refund
/// of the session restores it first, so that open streams always proceed.
/// It changes under the budget lock and is read without one.
#[derive(Default)]
struct SendSpace {
    size: AtomicU32,
    drawn: AtomicU32,
}

impl SendSpace {
    fn size(&self) -> u32 {
        self.size.load(Ordering::Relaxed)
    }

    fn drawn(&self) -> u32 {
        self.drawn.load(Ordering::Relaxed)
    }

    fn left(&self) -> u64 {
        u64::from(self.size().saturating_sub(self.drawn()))
    }
}

/// How a registered wait uses the session's own send space.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnUse {
    /// Only the room of the budget helps.
    None,
    /// Woken once the space covers the need.
    Watch,
    /// The space that covers the need is kept for this wait.
    Claim,
}

/// Which layer holds a write before it enters the send queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attribution {
    /// A native stream writer.
    Core,
    /// A convenience queue owned by an asyncio writer.
    Asyncio,
}

/// Failure to reserve the requested minimum send capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveError {
    /// Independent progress could make space.
    Exhausted,
    /// The minimum write cannot be funded.
    Impossible,
    /// This direction has ended.
    Closed,
}

impl fmt::Display for ReserveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Exhausted => "insufficient room for reservation",
            Self::Impossible => "reservation exceeds the available budget",
            Self::Closed => "stream closed",
        })
    }
}
impl std::error::Error for ReserveError {}

macro_rules! memory_fields {
    ($($field:ident),+ $(,)?) => {
        /// Detached memory gauges for one session. Byte amounts are capacities
        /// except for logical payload and credit counters.
        #[derive(Debug,Clone,Copy,Default,PartialEq,Eq)]
        pub struct SessionMemory {
            /// At least one counter exceeded the public range.
            pub overflow: bool,
            $(#[doc=stringify!($field)] pub $field:u64,)+
        }
        /// One atomic observation of the shared budget.
        #[derive(Debug,Clone,Copy,Default,PartialEq,Eq)]
        pub struct MemorySnapshot {
            /// The live hard limit, in bytes.
            pub limit:Option<u64>,
            /// Host pressure at this cut.
            pub pressure:bool,
            /// Last pressure transition.
            pub sequence:u64,
            /// Replaced pending notifications.
            pub pressure_coalesced:u64,
            /// Consumers awaiting a physical grant.
            pub waiting_consumers: u64,
            /// Readiness subscriptions awaiting a threshold.
            pub waiting_observers: u64,
            /// Committed grants awaiting collection.
            pub offered_bytes: u64,
            /// Available bytes protected for the oldest consumer.
            pub protected_bytes: u64,
            /// Immediately reclaimable storage outside commitments.
            pub idle_cache:u64,
            /// At least one counter exceeded the public range.
            pub overflow:bool,
            $(#[doc=stringify!($field)] pub $field:u64,)+
        }
    }
}
memory_fields! {
    generation, committed, net_releasable, reserved_uncommitted, preamble_unsent,
    preamble_in_flight, flight_bytes, foreign, capsule_backing, datagram_metadata,
    core_committed, carrier_committed, asyncio_committed,
    asyncio_queued, asyncio_flushing, live_unique_backing, unfulfilled_credit_reserve,
    metadata_reserve, unspent_progress_workspace, loaned, gap_pinned, workspace_in_use,
    datagram_backing, carrier_backing, send_buffered, retained, recv_buffered,
    outstanding_credit, datagram_send_bytes, datagram_receive_bytes, datagram_receive_entries,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub(crate) used: u64,
    pub(crate) limit: Option<u64>,
    pub(crate) pressure: bool,
    pub(crate) generation: u64,
}

impl Snapshot {
    pub(crate) fn available(self) -> Option<u64> {
        self.limit.map(|limit| limit.saturating_sub(self.used))
    }
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[derive(Default)]
pub(crate) struct BudgetWait {
    ledger: std::sync::OnceLock<std::sync::Weak<Ledger>>,
    waker: Mutex<(u64, Option<std::task::Waker>)>,
    rechecked: AtomicU64,
    observing: AtomicBool,
    age: AtomicU64,
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl Drop for BudgetWait {
    fn drop(&mut self) {
        if let Some(old) = self
            .waker
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .take()
        {
            crate::lock_scope::retire(old);
        }
        let Some(ledger) = self.ledger.get().and_then(std::sync::Weak::upgrade) else {
            return;
        };
        let mut state = ledger.lock();
        if let Some(index) = state.waits.as_deref_mut() {
            let owner = self.owner(&ledger);
            let removed = index.unregister(owner);
            if index.cancel(owner) || removed {
                ledger.released.fetch_add(2, Ordering::Release);
                ledger.publish(state);
            }
        }
    }
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
thread_local! {
    // Scoped strictly to a synchronous core call. Never cross a poll or
    // a limiter callback with another request's spending authority.
    static CLAIM: std::cell::Cell<(usize, u64)> = const { std::cell::Cell::new((0,0)) };
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl BudgetWait {
    fn owner(&self, ledger: &Ledger) -> (usize, u64) {
        (
            std::ptr::from_ref(ledger).addr(),
            self.age.load(Ordering::Relaxed),
        )
    }

    /// Bind this synchronous attempt to its offer. Return any part it
    /// could not use, including on terminal, cancellation or unwind.
    pub(crate) fn attempt<T>(slot: Option<&Self>, f: impl FnOnce() -> T) -> T {
        struct Reset(Arc<Ledger>, (usize, u64), (usize, u64));
        impl Drop for Reset {
            fn drop(&mut self) {
                CLAIM.set(self.2);
                let mut state = self.0.lock();
                if state.waits.as_deref_mut().is_some_and(|i| {
                    if i.bypass_owner == Some(self.1) {
                        i.bypass_owner = None;
                    }
                    i.cancel(self.1)
                }) {
                    self.0.released.fetch_add(2, Ordering::Release);
                    self.0.publish(state);
                }
            }
        }
        let Some(slot) = slot else { return f() };
        let Some(ledger) = slot.ledger.get().and_then(std::sync::Weak::upgrade) else {
            return f();
        };
        // Keep the request in age order during a speculative retry.
        // A concurrent release can fund this same owner, and a successful
        // growth retires its registration before dispatching again.
        let owner = slot.owner(&ledger);
        let _reset = Reset(ledger, owner, CLAIM.replace(owner));
        f()
    }

    fn arm(self: &Arc<Self>, waker: &std::task::Waker) -> Notice {
        let mut pending = self.waker.lock().unwrap_or_else(PoisonError::into_inner);
        pending.0 = pending.0.wrapping_add(1);
        let notice = Notice(Arc::downgrade(self), pending.0);
        if !pending.1.as_ref().is_some_and(|w| w.will_wake(waker)) {
            let old = pending.1.replace(waker.clone());
            drop(pending);
            if let Some(old) = old {
                crate::lock_scope::retire(old);
            }
        }
        notice
    }
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) struct WriteTurn((usize, u64));

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl Drop for WriteTurn {
    fn drop(&mut self) {
        CLAIM.set(self.0);
    }
}

use super::listener::PressureEvent;
use crate::atomic::AtomicI64;

/// A shared memory commitment limit for standalone sessions and listeners.
/// Clones refer to the same ledger, including reservations that outlive a session.
///
/// A budget accounts for live commitments. Idle pipes release their read
/// and write buffers after a second, and the process-wide receive pool
/// retains up to 8 MiB of idle backing capacity. The global allocator
/// controls when released allocations leave the process. Its arena
/// and purge settings can affect resident memory after a burst, so
/// measure both live heap and resident memory with the application's workload.
#[derive(Debug, Clone)]
pub struct MemoryBudget(pub(crate) Arc<Ledger>);

impl Default for MemoryBudget {
    fn default() -> Self {
        Self::new(Some(super::session::DEFAULT_MEMORY_BUDGET))
    }
}

type Hook = Arc<dyn Fn(PressureEvent) + Send + Sync>;
#[derive(Default)]
struct Recipient {
    hook: Option<Hook>,
    pending: Option<PressureEvent>,
    signal: Option<std::sync::mpsc::SyncSender<()>>,
}

impl Recipient {
    fn notify(
        &mut self,
        event: PressureEvent,
        signals: &mut Vec<std::sync::mpsc::SyncSender<()>>,
    ) -> u64 {
        if self.hook.is_none() {
            return 0;
        }
        let replaced = self.pending.replace(event).is_some();
        if let Some(tx) = &self.signal {
            signals.push(tx.clone());
        }
        u64::from(replaced)
    }
}

pub(crate) struct Subscription(std::sync::Weak<Ledger>, u64);
impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some(ledger) = self.0.upgrade() {
            let old = ledger
                .lock()
                .policy
                .as_mut()
                .and_then(|p| p.recipients.remove(&self.1));
            drop(old);
        }
    }
}

impl MemoryBudget {
    /// Creates an independent budget in bytes. `None` is unlimited.
    /// Outstanding commitments remain charged in both modes.
    #[must_use]
    pub fn new(limit: Option<u64>) -> Self {
        let ledger = Ledger::new(limit);
        ledger.publish(ledger.lock());
        Self(ledger)
    }
    /// The warm root slots belong to the shared registry, independently
    /// of any session, until reused or the last active root leaves.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    #[must_use]
    pub fn write_registry_storage(&self) -> [u64; 3] {
        let state = self.0.lock();
        state.write_roots.as_ref().map_or([0; 3], |r| {
            [
                (r.active.len() + usize::from(r.first.is_some())) as u64,
                r.reusable_count as u64,
                WriteSlot::OVERHEAD,
            ]
        })
    }

    /// Returns the maintained totals and pressure state at a single cut.
    #[must_use]
    pub fn snapshot(&self) -> MemorySnapshot {
        let state = self.0.lock();
        let cut = state.snapshot;
        let host = state.host.as_deref();
        let mut m = host.map(|h| h.gauges).unwrap_or_default();
        m.limit = cut.limit;
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        if let Some(i) = &state.waits {
            m.waiting_consumers = i.requests.len() as u64;
            m.waiting_observers = i.observers.len() as u64;
            m.offered_bytes = i.held;
            m.protected_bytes = i.protected(cut.available().unwrap_or(u64::MAX), state.ceiling());
        }
        m.pressure = cut.pressure;
        m.committed = cut.used;
        m.overflow = state.total > u128::from(u64::MAX);
        m.carrier_backing = u64::try_from(state.carrier_growth).unwrap_or(u64::MAX);
        m.carrier_committed = m.carrier_committed.saturating_add(m.carrier_backing);
        let (idle, delta) = self.0.cache_cut();
        m.idle_cache += idle;
        m.generation = cut.generation.wrapping_add(delta);
        m.sequence = state.sequence;
        m.pressure_coalesced = state.coalesced;
        m.unfulfilled_credit_reserve =
            u64::try_from(host.map_or(0, |h| h.windows)).unwrap_or(u64::MAX);
        m.unspent_progress_workspace = m
            .unspent_progress_workspace
            .saturating_sub(m.workspace_in_use);
        m.live_unique_backing = m
            .committed
            .saturating_sub(m.unfulfilled_credit_reserve)
            .saturating_sub(m.metadata_reserve)
            .saturating_sub(m.unspent_progress_workspace);
        m.core_committed = m
            .committed
            .saturating_sub(m.asyncio_committed)
            .saturating_sub(m.carrier_committed);
        m.net_releasable = u64::try_from(state.total)
            .unwrap_or(u64::MAX)
            .saturating_sub(u64::try_from(host.map_or(0, |h| h.continuing)).unwrap_or(u64::MAX))
            .saturating_sub(m.asyncio_committed);

        m
    }

    /// Current limit in bytes.
    #[must_use]
    pub fn limit(&self) -> Option<u64> {
        self.0.snapshot().limit
    }
    /// Total outstanding commitments, including unused reservations.
    #[must_use]
    pub fn used(&self) -> u64 {
        self.0.snapshot().used
    }
    /// Whether the shared budget is under pressure.
    #[must_use]
    pub fn pressure(&self) -> bool {
        self.0.pressure()
    }
    /// Changes the limit atomically with grants and refunds. The limit may
    /// lie below what is committed: nothing granted is taken back, so
    /// [`Self::used`] then exceeds [`Self::limit`], and nothing more is
    /// granted until releases bring it below the limit. Sessions keep
    /// transferring on the storage they already hold.
    pub fn set_limit(&self, limit: Option<u64>) {
        self.0.set_limit(limit);
    }
    /// Replaces the callback for subsequent pressure transitions. Callbacks run
    /// serially off the I/O path with the snapshot from each transition.
    pub fn on_pressure(&self, hook: Option<Arc<dyn Fn(PressureEvent) + Send + Sync>>) {
        self.install(0, hook);
    }

    pub(crate) fn subscribe(&self, hook: Hook, queue: u64) -> Result<Subscription, ReserveError> {
        let cost = queue
            .checked_add(
                (size_of::<Recipient>() + size_of::<PressureEvent>() + size_of::<Subscription>())
                    as u64,
            )
            .ok_or(ReserveError::Impossible)?;
        let grant = self.0.reserve(cost).ok_or_else(|| {
            if self.limit().is_some_and(|limit| cost > limit) {
                ReserveError::Impossible
            } else {
                ReserveError::Exhausted
            }
        })?;
        let grant = grant.continuation();
        let id = {
            let mut state = self.0.lock();
            let policy = state.policy.get_or_insert_with(Box::default);
            policy.next += 1;
            let id = policy.next;
            policy.recipients.insert(id, Recipient::default());
            id
        };
        // The callback retains its payment across concurrent cancellation.
        self.install(
            id,
            Some(Arc::new(move |edge| {
                let _keep = &grant;
                hook(edge);
            })),
        );
        Ok(Subscription(Arc::downgrade(&self.0), id))
    }

    fn install(&self, id: u64, hook: Option<Hook>) {
        let mut state = self.0.lock();
        let r = if id == 0 && hook.is_some() {
            state
                .host
                .as_mut()
                .expect("public budget")
                .recipient
                .get_or_insert_with(Box::default)
                .as_mut()
        } else if let Some(r) = state.recipient(id) {
            r
        } else {
            return;
        };
        r.pending = None;
        let old = std::mem::replace(&mut r.hook, hook);
        if r.hook.is_none() || r.signal.is_some() {
            drop(state);
            drop(old);
            return;
        }
        let (signal, rx) = std::sync::mpsc::sync_channel(1);
        let weak = Arc::downgrade(&self.0);
        r.signal = Some(signal);
        drop(state);
        std::thread::spawn(move || {
            while rx.recv().is_ok() {
                let next = weak.upgrade().and_then(|ledger| {
                    let mut state = ledger.lock();
                    let r = state.recipient(id)?;
                    Some((r.hook.clone()?, r.pending.take()?))
                });
                if let Some((callback, event)) = next {
                    let _ =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| callback(event)));
                }
            }
        });
    }
}

#[derive(Default)]
struct Policy {
    next: u64,
    recipients: HashMap<u64, Recipient>,
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    worker: Option<std::sync::mpsc::SyncSender<()>>,
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    suspended: Vec<Arc<Suspended>>,
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    observers: Vec<std::sync::Weak<BudgetWait>>,
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) struct Suspended {
    pub(crate) size: Box<dyn Fn() -> Option<usize> + Send + Sync>,
    pub(crate) close: Box<dyn Fn() + Send + Sync>,
    pub(crate) alive: std::sync::Weak<()>,
}

/// Grant tokens keep their originating session projection, even if their
/// final owner is a carrier or a read lease. All projections of a budget
/// share exactly one admission lock, wait index and set of root identities.
pub(crate) struct Ledger {
    book: Arc<LedgerBook>,
    // Only the session's Streams writes this part of the generation.
    // It is atomic for readers outside the core lock.
    private_flow: AtomicU64,
    local: Option<Mutex<SessionTotals>>,
    space: SendSpace,
    /// Outside the totals because of their alignment. It changes under the
    /// budget lock.
    carrier_growth: AtomicU64,
}
#[derive(Default, Clone, Copy, PartialEq)]
pub(crate) struct SessionUses {
    pub(crate) fulfilled: u64,
    pub(crate) packet_roots: u64,
    pub(crate) metadata: u64,
    pub(crate) foreign: u64,
    pub(crate) gap_pinned: u64,
    pub(crate) loaned: u64,
    pub(crate) workspace: u64,
    pub(crate) continuing: u64,
    pub(crate) idle: u64,
    pub(crate) callback: u64,
    pub(crate) core: u64,
    pub(crate) queued: u64,
    pub(crate) flushing: u64,
    pub(crate) committed: u64,
}

#[derive(Default)]
struct SessionTotals {
    // Private roots can change owners without changing admission totals.
    receive_generation: u64,
    window: u64,
    receive: Option<Box<ReceiveUses>>,
    uses: Option<Box<SessionUses>>,
    committed: u128,
}

// A reader or a loan already pays for its root. Only a root kept by
// reassembly alone materializes credit. A span can contain many ranges,
// and multiple spans can name the very same allocation.
#[derive(Default)]
struct ReadRefs {
    spans: u32,
    paid: u32,
}

#[derive(Default)]
struct ReceiveUses {
    roots: HashMap<u64, ReadRefs, BuildHasherDefault<IdHasher>>,
    materialized: u64,
}

// One index entry per backing at most, including hash control bytes,
// spare buckets and overlap while the table grows. The minimum table
// and reader/loan handoffs are covered by the store's turn allowance.
pub(crate) const READ_ROOT_ENTRY: usize = 4 * (size_of::<(u64, ReadRefs)>() + 1);
pub(crate) const READ_ROOT_INDEX: usize = size_of::<ReceiveUses>() + 2 * 16;

impl ReceiveUses {
    fn change(&mut self, backing: Backing, paid: bool, add: bool) {
        if backing.size == 0 {
            return;
        }
        let mut entry = match self.roots.entry(backing.id) {
            std::collections::hash_map::Entry::Occupied(entry) => entry,
            std::collections::hash_map::Entry::Vacant(entry) => {
                assert!(add, "removing an unknown receive root");
                entry.insert_entry(ReadRefs::default())
            }
        };
        let refs = entry.get_mut();
        let before = refs.spans != 0 && refs.paid == 0;
        let count = if paid {
            &mut refs.paid
        } else {
            &mut refs.spans
        };
        if add {
            *count += 1;
        } else {
            *count -= 1;
        }
        let after = refs.spans != 0 && refs.paid == 0;
        if before != after {
            if after {
                self.materialized += backing.size as u64;
            } else {
                self.materialized -= backing.size as u64;
            }
        }
        if refs.spans == 0 && refs.paid == 0 {
            entry.remove();
        }
    }
}

impl SessionTotals {
    fn unfulfilled(&self) -> u64 {
        self.window
            .saturating_sub(self.receive.as_deref().map_or(0, |r| r.materialized))
    }
}

impl std::ops::Deref for Ledger {
    type Target = LedgerBook;
    fn deref(&self) -> &Self::Target {
        &self.book
    }
}

pub(crate) struct LedgerBook {
    state: Mutex<LedgerState>,
    transfer_done: std::sync::Condvar,
    cache: Option<Arc<IdleCounter>>,
    pressure_sequence: AtomicU64,
    /// A registered request waits for bytes. Unlike pressure it has no
    /// threshold: the room left can be anything below the request.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    starved: AtomicBool,
    /// Release epoch in the upper bits, with a registered wait in bit zero.
    released: AtomicU64,
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[derive(Default, Debug, Clone)]
struct Notice(std::sync::Weak<BudgetWait>, u64);

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
type WaitRequest = ((usize, u64), Notice);

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[derive(Default)]
struct WaitIndex {
    next: u64,
    bypassed: Option<u64>,
    bypass_owner: Option<(usize, u64)>,
    observers: std::collections::BTreeMap<(u64, u64), WaitRequest>,
    requests: std::collections::BTreeMap<(u64, u64), WaitRequest>,
    offers: std::collections::BTreeMap<(usize, u64), u64>,
    held: u64,
    by_age: std::collections::BTreeMap<u64, u64>,
    // Waits whose need the send space of their session can cover, by
    // session and age, and what of it is kept for those already woken.
    own: std::collections::BTreeMap<(usize, u64), (u64, OwnUse, Notice)>,
    own_offers: std::collections::BTreeMap<(usize, u64), u64>,
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl WaitIndex {
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn starved(&self) -> bool {
        self.requests
            .last_key_value()
            .is_some_and(|(&(need, _), _)| need > 0)
    }

    fn protected(&self, room: u64, ceiling: u64) -> u64 {
        self.by_age
            .first_key_value()
            .filter(|(age, need)| Some(**age) == self.bypassed && **need <= ceiling)
            .map_or(0, |(_, need)| room.min(*need))
    }

    fn unregister(&mut self, owner: (usize, u64)) -> bool {
        let claimed = matches!(self.own.remove(&owner), Some((_, OwnUse::Claim, _)));
        if let Some(need) = self.by_age.remove(&owner.1) {
            self.requests.remove(&(need, owner.1));
            return true;
        }
        self.observers.retain(|&(_, id), _| id != owner.1);
        claimed
    }

    fn cancel(&mut self, owner: (usize, u64)) -> bool {
        let own = self.own_offers.remove(&owner).is_some();
        if let Some(n) = self.offers.remove(&owner) {
            self.held -= n;
            return true;
        }
        own
    }

    fn offered(&self, owner: (usize, u64)) -> bool {
        self.offers.contains_key(&owner) || self.own_offers.contains_key(&owner)
    }

    /// Ends the waits a lower limit has to price again.
    fn recall(&mut self) -> Vec<Notice> {
        self.by_age.clear();
        self.own.clear();
        std::mem::take(&mut self.requests)
            .into_values()
            .chain(std::mem::take(&mut self.observers).into_values())
            .map(|(_, w)| w)
            .collect()
    }

    /// What `owner` may draw of the `left` bytes of its session's space.
    fn own_room(&self, owner: (usize, u64), left: u64) -> u64 {
        let session = (owner.0, 0)..=(owner.0, u64::MAX);
        let older = self
            .own
            .range(session.clone())
            .find(|(_, (_, using, _))| *using == OwnUse::Claim);
        if older.is_some_and(|(&(_, age), _)| owner.1 == 0 || age < owner.1) {
            return 0;
        }
        let kept: u64 = self
            .own_offers
            .range(session)
            .filter(|(other, _)| **other != owner)
            .map(|(_, n)| n)
            .sum();
        left.saturating_sub(kept)
    }

    fn spend_own(&mut self, owner: (usize, u64), amount: u64) {
        if owner.1 != 0 {
            self.unregister(owner);
        }
        if let Some(kept) = self.own_offers.get_mut(&owner) {
            *kept = kept.saturating_sub(amount);
            if *kept == 0 {
                self.own_offers.remove(&owner);
            }
        }
    }

    /// Hands the `left` bytes of the send space of `session` to its waits,
    /// oldest first.
    fn offer_own(&mut self, session: usize, left: u64) -> Vec<Notice> {
        let mut ready = Vec::new();
        let kept: u64 = self
            .own_offers
            .range((session, 0)..=(session, u64::MAX))
            .map(|(_, n)| n)
            .sum();
        let mut left = left.saturating_sub(kept);
        let mut next = 0;
        while let Some((&owner, &(need, using, _))) =
            self.own.range((session, next)..=(session, u64::MAX)).next()
        {
            next = owner.1 + 1;
            if need > left {
                // Nothing is kept for a watch, so it holds back no claim.
                if using == OwnUse::Watch {
                    continue;
                }
                break;
            }
            let (_, _, notice) = self.own[&owner].clone();
            self.unregister(owner);
            if notice.0.strong_count() == 0 {
                continue;
            }
            if using == OwnUse::Claim {
                self.own_offers.insert(owner, need);
                left -= need;
            }
            ready.push(notice);
        }
        ready
    }

    fn spend(&mut self, owner: (usize, u64), amount: u64) {
        if let Some(left) = self.offers.get_mut(&owner) {
            let n = amount.min(*left);
            self.held -= n;
            *left -= n;
            if *left == 0 {
                self.offers.remove(&owner);
            }
        }
    }

    fn offer(&mut self, mut room: u64, ceiling: u64) -> Vec<Notice> {
        let mut ready = Vec::new();
        while let Some((&head, &need)) = self.by_age.first_key_value() {
            let key = if need <= room {
                (need, head)
            } else {
                if self.bypassed == Some(head) && need <= ceiling {
                    break;
                }
                let Some((&key, _)) = self
                    .requests
                    .range(..=(room, u64::MAX))
                    .min_by_key(|&(&(_, age), _)| age)
                else {
                    break;
                };
                key
            };
            let (owner, weak) = self.requests.remove(&key).unwrap();
            self.by_age.remove(&key.1);
            self.own.remove(&owner);
            if weak.0.strong_count() == 0 {
                continue;
            }
            if key.1 != head {
                self.bypassed = Some(head);
                self.bypass_owner = None;
            }
            room -= key.0;
            self.held += key.0;
            self.offers.insert(owner, key.0);
            ready.push(weak);
        }
        room -= self.protected(room, ceiling);
        while self
            .observers
            .first_key_value()
            .is_some_and(|(&(need, _), _)| need <= room)
        {
            let (_, (owner, notice)) = self.observers.pop_first().unwrap();
            self.own.remove(&owner);
            ready.push(notice);
        }
        ready
    }
}

impl LedgerState {
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn ceiling(&self) -> u64 {
        self.snapshot.limit.map_or(u64::MAX, |limit| {
            let fixed = self.host.as_ref().map_or(0, |h| h.fixed);
            limit.saturating_sub(u64::try_from(fixed).unwrap_or(u64::MAX))
        })
    }

    fn recipient(&mut self, id: u64) -> Option<&mut Recipient> {
        if id == 0 {
            self.host.as_mut()?.recipient.as_deref_mut()
        } else {
            self.policy.as_mut()?.recipients.get_mut(&id)
        }
    }
}

// Only shared budgets have an aggregate reader and competing windows.
// Store their totals with the host callback, outside private ledgers.
#[derive(Default)]
struct BudgetHost {
    // Session bootstrap, pinned direction slots and initial windows.
    fixed: u128,
    /// What sessions on carriers not known as theirs yet were granted.
    offers: u128,
    recipient: Option<Box<Recipient>>,
    gauges: MemorySnapshot,
    windows: u128,
    // Multiplicities let a quote replace just its own peak, even on a tie.
    // These bytes are available to actual claims and never enter total.
    turns: std::collections::BTreeMap<u64, usize>,
    continuing: u128,
}

struct LedgerState {
    transferring: bool,
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    waits: Option<Box<WaitIndex>>,
    host: Option<Box<BudgetHost>>,
    snapshot: Snapshot,
    total: u128,
    carrier_growth: u128,

    sequence: u64,
    coalesced: u64,
    policy: Option<Box<Policy>>,
    write_roots: Option<Box<WriteRegistry>>,
}

impl fmt::Debug for Ledger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Ledger").field(&self.snapshot()).finish()
    }
}

// Pool insertion and retirement run under the pool lock. Atomic byte
// totals avoid taking a budget lock there. A reader under the budget
// lock retries only when a deposit raced the withdrawal sample.
#[derive(Default)]
struct IdleCounter {
    returned: AtomicU64,
    taken: AtomicU64,
}
impl IdleCounter {
    fn cut(&self) -> (u64, u64) {
        loop {
            let before = self.returned.load(Ordering::SeqCst);
            let taken = self.taken.load(Ordering::SeqCst);
            if before == self.returned.load(Ordering::SeqCst) {
                return (before.wrapping_sub(taken), before.wrapping_add(taken));
            }
        }
    }
}

/// An idle cell cannot keep the originating session or budget alive.
pub(crate) struct IdleCell(std::sync::Weak<IdleCounter>, u64);
impl Drop for IdleCell {
    fn drop(&mut self) {
        if let Some(cache) = self.0.upgrade() {
            cache.taken.fetch_add(self.1, Ordering::SeqCst);
        }
    }
}

// A marker excludes normal operations during a transfer without holding
// a leaf mutex while acquiring another. Competing transfers install their
// markers in the same order. On failure the original charges remain live.
struct Transfer<'a>(&'a Ledger);
impl<'a> Transfer<'a> {
    fn begin(ledger: &'a Ledger) -> Self {
        ledger.lock().transferring = true;
        Self(ledger)
    }
    fn state(&self) -> MutexGuard<'_, LedgerState> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
impl Drop for Transfer<'_> {
    fn drop(&mut self) {
        self.state().transferring = false;
        self.0.transfer_done.notify_all();
    }
}

impl Ledger {
    pub(crate) fn idle_cell(&self, size: u64) -> Option<IdleCell> {
        let cache = self.cache.as_ref()?;
        cache.returned.fetch_add(size, Ordering::SeqCst);
        Some(IdleCell(Arc::downgrade(cache), size))
    }

    fn cache_cut(&self) -> (u64, u64) {
        self.cache.as_deref().map_or((0, 0), IdleCounter::cut)
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn suspended(self: &Arc<Self>, entry: Suspended) {
        let mut state = self.lock();
        let exhausted = state.snapshot.available() == Some(0);
        let policy = state.policy.get_or_insert_with(Box::default);
        policy.suspended.retain(|e| e.alive.strong_count() != 0);
        policy.suspended.push(Arc::new(entry));
        let tx = policy.worker.get_or_insert_with(|| {
            let weak = Arc::downgrade(&self.book);
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            std::thread::spawn(move || {
                while rx.recv().is_ok() {
                    if let Some(book) = weak.upgrade() {
                        Ledger {
                            book,
                            private_flow: AtomicU64::new(0),
                            local: None,
                            space: SendSpace::default(),
                            carrier_growth: AtomicU64::new(0),
                        }
                        .relieve();
                    }
                }
            });
            tx
        });
        if exhausted {
            let tx = tx.clone();
            drop(state);
            crate::lock_scope::outside_session(move || {
                let _ = tx.try_send(());
            });
        }
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn relieve(&self) {
        loop {
            let entries = {
                let state = self.lock();
                if state.snapshot.available() != Some(0) {
                    return;
                }
                state.policy.as_ref().unwrap().suspended.clone()
            };
            let Some((_, candidate)) = entries
                .iter()
                .filter(|e| e.alive.strong_count() != 0)
                .filter_map(|e| Some(((e.size)()?, e)))
                .filter(|(size, _)| *size > 0)
                .max_by_key(|(size, _)| *size)
            else {
                return;
            };
            {
                let mut state = self.lock();
                if state.snapshot.available() != Some(0) {
                    return;
                }
                let list = &mut state.policy.as_mut().unwrap().suspended;
                if list.len() != entries.len() {
                    continue;
                }
                list.retain(|e| !Arc::ptr_eq(e, candidate));
            }
            if candidate.alive.strong_count() != 0 {
                (candidate.close)();
            }
        }
    }

    pub(crate) fn new(limit: Option<u64>) -> Arc<Self> {
        Self::create(limit, true)
    }

    /// A private domain has no public budget handle, subscriptions or
    /// independent aggregate reader. Its one session owns the counters.
    pub(crate) fn private() -> Arc<Self> {
        Self::create(Some(super::session::DEFAULT_MEMORY_BUDGET), false)
    }

    fn create(limit: Option<u64>, public: bool) -> Arc<Self> {
        Arc::new(Self {
            local: None,
            space: SendSpace::default(),
            carrier_growth: AtomicU64::new(0),
            private_flow: AtomicU64::new(0),
            book: Arc::new(LedgerBook {
                transfer_done: std::sync::Condvar::new(),
                cache: public.then(Arc::default),
                state: Mutex::new(LedgerState {
                    transferring: false,
                    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
                    waits: None,
                    host: public.then(Box::default),
                    total: 0,
                    carrier_growth: 0,
                    sequence: 0,
                    coalesced: 0,
                    snapshot: Snapshot {
                        used: 0,
                        limit,
                        pressure: false,
                        generation: 0,
                    },
                    policy: None,
                    write_roots: None,
                }),
                pressure_sequence: AtomicU64::new(0),
                #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
                starved: AtomicBool::new(false),
                released: AtomicU64::new(0),
            }),
        })
    }

    #[cfg(test)]
    pub(crate) fn same_budget(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.book, &other.book)
    }

    pub(crate) fn session(&self) -> Arc<Self> {
        Arc::new(Self {
            book: self.book.clone(),
            private_flow: AtomicU64::new(0),
            local: Some(Mutex::default()),
            space: SendSpace::default(),
            carrier_growth: AtomicU64::new(0),
        })
    }

    /// Replaces a charge of `old` by `new`, at one cut of the budget and
    /// the session. A refund restores the session's own send space before
    /// it lowers the total.
    fn settle(&self, state: &mut LedgerState, old: u64, new: u64) {
        let mut paid = old;
        if let Some(local) = &self.local {
            let mut totals = local.lock().unwrap_or_else(PoisonError::into_inner);
            if new < old {
                paid -= self.restore(&mut totals, state, old - new);
            }
            totals.committed = totals.committed - u128::from(paid) + u128::from(new);
        }
        state.total = state.total - u128::from(paid) + u128::from(new);
    }

    /// Gives up to `refund` bytes back to the send space, and returns how many.
    fn restore(&self, totals: &mut SessionTotals, state: &mut LedgerState, refund: u64) -> u64 {
        let bytes = u32::try_from(refund)
            .unwrap_or(u32::MAX)
            .min(self.space.drawn());
        if bytes == 0 {
            return 0;
        }
        self.space.drawn.fetch_sub(bytes, Ordering::Relaxed);
        let bytes = u64::from(bytes);
        Self::project_locked(totals, state, |u| u.workspace -= bytes);
        self.released.fetch_add(2, Ordering::Release);
        bytes
    }

    /// The size of the session's own send space.
    pub(crate) fn own_size(&self) -> u64 {
        u64::from(self.space.size())
    }

    /// What writes hold of the send space.
    pub(crate) fn own_drawn(&self) -> u64 {
        u64::from(self.space.drawn())
    }

    /// Whether no write holds part of the send space, after the budget
    /// has taken over what they hold if it has the room. Only then can data
    /// go into storage already paid for without regard to stream credit.
    pub(crate) fn own_settled(&self) -> bool {
        self.own_drawn() == 0 || self.take_over(false)
    }

    /// Moves what is drawn from the send space to the budget: when it has
    /// the room, or whatever its limit with `force`.
    #[cold]
    pub(crate) fn take_over(&self, force: bool) -> bool {
        let Some(local) = &self.local else {
            return true;
        };
        let mut state = self.lock();
        let drawn = self.own_drawn();
        if drawn == 0 {
            return true;
        }
        if !force && !self.growth_fits(&state, drawn) {
            return false;
        }
        let mut totals = local.lock().unwrap_or_else(PoisonError::into_inner);
        self.space.drawn.store(0, Ordering::Relaxed);
        totals.committed += u128::from(drawn);
        Self::project_locked(&mut totals, &mut state, |u| u.workspace -= drawn);
        drop(totals);
        state.total += u128::from(drawn);
        self.released.fetch_add(2, Ordering::Release);
        self.publish(state);
        true
    }

    /// `bytes` of an admitted grant are the session's own send space from
    /// now on, or no longer with 0, before that grant is returned.
    pub(crate) fn set_own_size(&self, bytes: u64) {
        if self.local.is_some() {
            let _state = self.lock();
            let size = u32::try_from(bytes).unwrap_or(u32::MAX);
            self.space.size.store(size, Ordering::Relaxed);
        }
    }

    /// The part of the send space the current operation may draw: what is
    /// kept for others is not, nor anything while an older claim waits.
    fn own_room(&self, state: &LedgerState) -> u64 {
        let left = self.space.left();
        #[cfg(not(all(any(feature = "tokio", feature = "blocking"), not(loom))))]
        let _ = state;
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        if left != 0
            && let Some(index) = &state.waits
        {
            return index.own_room(self.owner(), left);
        }
        left
    }

    /// The largest amount one admission covers: a grant is paid by the room
    /// or by the send space, never by both.
    fn source_room(&self, state: &LedgerState, source: Funds) -> u64 {
        let room = self.growth_room(state);
        match source {
            Funds::Shared => room,
            Funds::Own => room.max(self.own_room(state)),
        }
    }

    /// Charges `bytes`, or draws them from the send space.
    fn admit(&self, state: &mut LedgerState, bytes: u64, source: Funds) -> bool {
        if self.growth_fits(state, bytes) {
            self.settle(state, 0, bytes);
            return true;
        }
        source == Funds::Own && self.draw(state, bytes)
    }

    #[cold]
    fn draw(&self, state: &mut LedgerState, bytes: u64) -> bool {
        if bytes > self.own_room(state) {
            return false;
        }
        let (Some(local), Ok(drawn)) = (&self.local, u32::try_from(bytes)) else {
            return false;
        };
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        if let Some(index) = state.waits.as_deref_mut() {
            index.spend_own(self.owner(), bytes);
        }
        let mut totals = local.lock().unwrap_or_else(PoisonError::into_inner);
        self.space.drawn.fetch_add(drawn, Ordering::Relaxed);
        Self::project_locked(&mut totals, state, |u| u.workspace += bytes);
        true
    }

    /// Adjust the aggregate by the change in this window's unmaterialized
    /// part, under the same guard as its grants and workspace projections.
    fn receive_change(
        &self,
        state: &mut LedgerState,
        f: impl FnOnce(&mut SessionTotals, &mut LedgerState),
    ) {
        if let Some(local) = &self.local {
            let mut t = local.lock().unwrap_or_else(PoisonError::into_inner);
            let before = t.unfulfilled();
            f(&mut t, state);
            if let Some(host) = &mut state.host {
                host.windows = host.windows - u128::from(before) + u128::from(t.unfulfilled());
            }
        }
    }

    fn resize_window(&self, state: &mut LedgerState, old: u64, new: u64) {
        if self.local.is_some() {
            self.receive_change(state, |t, _| t.window = t.window - old + new);
        } else if let Some(host) = &mut state.host {
            host.windows = host.windows - u128::from(old) + u128::from(new);
        }
    }

    // Rehash only when returning the descriptor grant, not as the
    // application drains each batch. Paid readers and loans may remain.
    pub(crate) fn trim_receive_index(&self, funded: usize) {
        if let Some(local) = &self.local {
            let mut totals = local.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(uses) = &mut totals.receive
                && uses.roots.capacity() > funded
            {
                uses.roots.shrink_to_fit();
            }
        }
    }

    // Adjacent records often leave no spans between them. Keep the
    // funded index warm until idle, then give back its empty storage.
    pub(crate) fn release_idle_index(&self) {
        if let Some(local) = &self.local {
            let mut totals = local.lock().unwrap_or_else(PoisonError::into_inner);
            if totals
                .receive
                .as_ref()
                .is_some_and(|r| r.roots.is_empty() && r.materialized == 0)
            {
                totals.receive = None;
            }
            if totals.uses.as_deref() == Some(&SessionUses::default()) {
                totals.uses = None;
            }
        }
    }

    pub(crate) fn tracks_idle_cache(&self) -> bool {
        self.cache.is_some()
    }

    pub(crate) fn receive_roots(
        &self,
        old: Backing,
        new: Backing,
        paid: bool,
        usage: impl FnOnce(&mut SessionUses),
    ) {
        let change = |t: &mut SessionTotals| {
            let r = t.receive.get_or_insert_default();
            r.change(old, paid, false);
            r.change(new, paid, true);
        };
        // A private session has no aggregate window. The local guard
        // alone serializes this reclassification with session_cut. Never
        // take the admission lock while holding it.
        if self.cache.is_none()
            && let Some(local) = &self.local
        {
            let mut t = local.lock().unwrap_or_else(PoisonError::into_inner);
            change(&mut t);
            if paid {
                usage(t.uses.get_or_insert_default());
            }
            t.receive_generation = t.receive_generation.wrapping_add(1);
            return;
        }
        let mut state = self.lock();
        self.receive_change(&mut state, |t, state| {
            change(t);
            if paid {
                Self::project_locked(t, state, usage);
            }
        });
        state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
    }

    pub(crate) fn receive_pages(&self, old: usize, new: usize) {
        let mut state = self.lock();
        self.receive_change(&mut state, |t, _| {
            let r = t.receive.get_or_insert_default();
            r.materialized = r.materialized - old as u64 + new as u64;
        });
        state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
    }

    /// Only cold uses allocate counters. A unique root changes its
    /// projection and the aggregate under the same publication lock.
    pub(crate) fn usage(&self, change: impl FnOnce(&mut SessionUses)) {
        let mut state = self.lock();
        self.project(&mut state, change);
        state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
    }

    /// Publish both sides of the transfer in the same budget snapshot.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn transfer_write(&self, added: u64, retire: impl FnOnce(&mut SessionUses)) {
        let mut state = self.lock();
        self.project(&mut state, retire);
        if let Some(host) = &mut state.host {
            host.gauges.send_buffered += added;
        }
        state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
    }

    fn project(&self, state: &mut LedgerState, change: impl FnOnce(&mut SessionUses)) {
        let Some(local) = &self.local else {
            return;
        };
        let mut totals = local.lock().unwrap_or_else(PoisonError::into_inner);
        Self::project_locked(&mut totals, state, change);
    }

    // Root payments and their classification always change together.
    // Keep the session guard for both parts of this publication. `reused`
    // is the metadata of a cached slot, which stays charged to the budget.
    fn charge_root(
        &self,
        state: &mut LedgerState,
        (bytes, reused): (u64, u64),
        source: Funds,
        change: impl FnOnce(&mut SessionUses),
    ) -> bool {
        let bytes = if self.growth_fits(state, bytes) {
            bytes
        } else if source == Funds::Own && self.draw(state, bytes) {
            0
        } else {
            return false;
        };
        state.total += u128::from(bytes);
        if let Some(local) = &self.local {
            let mut totals = local.lock().unwrap_or_else(PoisonError::into_inner);
            totals.committed += u128::from(bytes + reused);
            Self::project_locked(&mut totals, state, change);
        }
        true
    }

    /// Returns `paid`, of which the budget keeps or adds the difference to
    /// `refund` for the slots it caches.
    fn refund_root(
        &self,
        state: &mut LedgerState,
        (paid, refund): (u64, u64),
        change: impl FnOnce(&mut SessionUses),
    ) {
        let mut restored = 0;
        if let Some(local) = &self.local {
            let mut totals = local.lock().unwrap_or_else(PoisonError::into_inner);
            restored = self.restore(&mut totals, state, paid.min(refund));
            totals.committed -= u128::from(paid - restored);
            Self::project_locked(&mut totals, state, change);
        }
        state.total -= u128::from(refund - restored);
    }

    fn project_locked(
        totals: &mut SessionTotals,
        state: &mut LedgerState,
        change: impl FnOnce(&mut SessionUses),
    ) {
        let uses = totals.uses.get_or_insert_with(Box::default);
        if state.host.is_none() {
            change(uses);
            return;
        }
        let old = **uses;
        change(uses);
        let new = **uses;
        if let Some(host) = &mut state.host {
            let g = &mut host.gauges;
            macro_rules! replace {
                ($dst:ident, $src:ident) => {
                    g.$dst = g.$dst - old.$src + new.$src
                };
            }
            replace!(datagram_backing, packet_roots);
            replace!(metadata_reserve, metadata);
            replace!(reserved_uncommitted, core);
            replace!(asyncio_queued, queued);
            replace!(asyncio_flushing, flushing);
            replace!(asyncio_committed, committed);
            replace!(workspace_in_use, workspace);
            replace!(loaned, loaned);
            replace!(foreign, foreign);
            replace!(gap_pinned, gap_pinned);
            replace!(idle_cache, idle);
            host.continuing =
                host.continuing - u128::from(old.continuing) - u128::from(old.callback)
                    + u128::from(new.continuing)
                    + u128::from(new.callback);
        }
    }

    pub(crate) fn session_cut(&self) -> (u64, u64, bool, u64, SessionUses) {
        let state = self.lock();
        let (bytes, growth, receive_generation, writes) = self.local.as_ref().map_or(
            (state.total, state.carrier_growth, 0, SessionUses::default()),
            |v| {
                let local = v.lock().unwrap_or_else(PoisonError::into_inner);
                (
                    local.committed,
                    u128::from(self.carrier_growth.load(Ordering::Relaxed)),
                    local.receive_generation,
                    SessionUses {
                        fulfilled: local.window - local.unfulfilled(),
                        ..local.uses.as_deref().copied().unwrap_or_default()
                    },
                )
            },
        );
        (
            state
                .snapshot
                .generation
                .wrapping_add(receive_generation)
                .wrapping_add(self.cache_cut().1)
                .wrapping_add(self.private_flow.load(Ordering::Relaxed)),
            u64::try_from(bytes).unwrap_or(u64::MAX),
            bytes > u128::from(u64::MAX),
            u64::try_from(growth).unwrap_or(u64::MAX),
            writes,
        )
    }

    fn lock(&self) -> MutexGuard<'_, LedgerState> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while state.transferring {
            state = self
                .transfer_done
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state
    }

    #[cfg(all(
        test,
        zmux_dev_checkout,
        feature = "tokio",
        feature = "test-hooks",
        not(loom),
        not(shuttle)
    ))]
    pub(crate) fn write_root_count(&self) -> usize {
        self.lock().write_roots.as_ref().map_or(0, |roots| {
            roots.active.len() + usize::from(roots.first.is_some())
        })
    }

    pub(crate) const ROOT_COST: u64 = WriteSlot::OVERHEAD;

    pub(crate) fn write_funding(self: &Arc<Self>) -> WriteFunding<'_> {
        self.funding(Funds::Shared)
    }

    pub(crate) fn funding(self: &Arc<Self>, source: Funds) -> WriteFunding<'_> {
        WriteFunding {
            ledger: self,
            source,
            state: self.lock(),
        }
    }

    fn root_price(self: &Arc<Self>, state: &LedgerState, chunk: &crate::Chunk) -> u64 {
        if chunk
            .write
            .as_ref()
            .is_some_and(|root| root.belongs_to(self))
        {
            return 0;
        }
        let roots = state.write_roots.as_deref();
        if roots.is_some_and(|r| r.get(chunk.backing.id).is_some()) {
            return 0;
        }
        let slot = if roots.is_some_and(|r| r.reusable_count != 0) {
            0
        } else {
            WriteSlot::OVERHEAD
        };
        (chunk.backing_capacity() as u64).saturating_add(slot)
    }

    fn fund_root_locked(
        self: &Arc<Self>,
        state: &mut LedgerState,
        (backing, packet_metadata): (Backing, usize),
        extra: u64,
        asyncio: bool,
        source: Funds,
    ) -> Result<WriteRoot, u64> {
        let fits = extra == 0 || self.growth_fits(state, extra);
        if let Some(slot) = state
            .write_roots
            .as_deref()
            .and_then(|roots| roots.get(backing.id))
        {
            if fits {
                let root = slot.share();
                if extra != 0 {
                    self.settle(state, 0, extra);
                }
                return Ok(root);
            }
            if source == Funds::Shared || !self.draw(state, extra) {
                return Err(extra);
            }
            let roots = state.write_roots.as_deref().expect("live registry");
            return Ok(roots.get(backing.id).expect("locked registry").share());
        }
        let overhead = if state
            .write_roots
            .as_deref()
            .is_none_or(|roots| roots.reusable_count == 0)
        {
            WriteSlot::OVERHEAD
        } else {
            0
        };
        let storage = (backing.size as u64)
            .checked_add(packet_metadata as u64)
            .ok_or(u64::MAX)?;
        let bytes = storage
            .checked_add(overhead)
            .and_then(|n| n.checked_add(extra))
            .ok_or(u64::MAX)?;
        let reused = WriteSlot::OVERHEAD - overhead;
        let paid = self.charge_root(state, (bytes, reused), source, |u| {
            if asyncio {
                u.committed += backing.size as u64;
            }
            u.metadata += WriteSlot::OVERHEAD + packet_metadata as u64;
            if packet_metadata != 0 {
                u.packet_roots += backing.size as u64;
            }
        });
        if !paid {
            return Err(bytes);
        }
        let roots = state.write_roots.get_or_insert_with(Box::default);
        let slot = roots.pop().unwrap_or_else(WriteSlot::take);
        slot.start(
            self,
            backing.id,
            WriteGrant::Ledger(Reservation {
                ledger: self.clone(),
                bytes: storage + WriteSlot::OVERHEAD,
            }),
        );
        slot.asyncio.store(asyncio, Ordering::Relaxed);
        slot.packet.store(
            u16::try_from(packet_metadata).expect("packet descriptor"),
            Ordering::Relaxed,
        );
        roots.insert(backing.id, slot.clone());
        Ok(WriteRoot(slot))
    }

    pub(crate) const CONTROL: usize = size_of::<Self>()
        + size_of::<LedgerBook>()
        + 4 * size_of::<usize>()
        + size_of::<WriteRegistry>()
        + WriteRegistry::SMALL_INDEX
        + size_of::<SessionUses>()
        + size_of::<SessionTotals>();

    pub(crate) fn state_heap_bytes(&self) -> usize {
        let state = self.lock();
        size_of::<Self>()
            + size_of::<LedgerBook>()
            + 4 * size_of::<usize>()
            + state.write_roots.as_deref().map_or(0, size_of_val)
    }

    /// Only called by the unique Streams of this session, under the core
    /// lock. Private snapshots already read the byte counts from those
    /// flows. There is only one writer of this generation component, so
    /// it needs no atomic read-modify-write on each frame.
    #[inline]
    pub(super) fn update_flow(&self, change: impl FnOnce(&mut MemorySnapshot)) {
        if self.cache.is_none() {
            let n = self.private_flow.load(Ordering::Relaxed);
            self.private_flow
                .store(n.wrapping_add(1), Ordering::Relaxed);
        } else {
            self.update(change);
        }
    }

    pub(crate) fn update_floor(
        &self,
        old: u64,
        new: u64,
        change: impl FnOnce(&mut MemorySnapshot),
    ) {
        let mut state = self.lock();
        if let Some(host) = &mut state.host {
            host.fixed = host.fixed - u128::from(old) + u128::from(new);
            change(&mut host.gauges);
        }
        state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
    }

    pub(crate) fn update(&self, change: impl FnOnce(&mut MemorySnapshot)) {
        self.update_floor(0, 0, change);
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        let state = self.lock();
        let mut cut = state.snapshot;
        if self.cache.is_none()
            && let Some(local) = &self.local
        {
            let t = local.lock().unwrap_or_else(PoisonError::into_inner);
            cut.generation = cut.generation.wrapping_add(t.receive_generation);
        }
        cut.generation = cut
            .generation
            .wrapping_add(self.private_flow.load(Ordering::Relaxed));
        cut
    }

    pub(crate) fn pressure(&self) -> bool {
        self.pressure_sequence() & 1 != 0
    }
    pub(crate) fn pressure_sequence(&self) -> u64 {
        self.pressure_sequence.load(Ordering::Acquire)
    }

    /// Whether a request waits for more room than is left.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn starved(&self) -> bool {
        self.starved.load(Ordering::Acquire)
    }

    /// Applies to later grants only. Pressure, prices and dispatch follow
    /// at the same cut.
    pub(crate) fn set_limit(&self, limit: Option<u64>) {
        let mut state = self.lock();
        let old = state.snapshot.limit;
        if limit == old {
            return;
        }
        state.snapshot.limit = limit;
        self.released.fetch_add(2, Ordering::Release);
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        let pending = if limit.is_some() && (old.is_none() || limit < old) {
            // The waiters price themselves again, at their old age, without
            // revoking any promises.
            state
                .waits
                .as_deref_mut()
                .map(WaitIndex::recall)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        self.publish(state);
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        Self::broadcast(pending, false);
    }

    pub(crate) fn reserve(self: &Arc<Self>, bytes: u64) -> Option<Reservation> {
        if bytes != 0 {
            self.resize(0, bytes)?;
        }
        Some(Reservation {
            ledger: self.clone(),
            bytes,
        })
    }

    fn growth_fits(&self, state: &LedgerState, bytes: u64) -> bool {
        bytes <= self.growth_room(state)
    }

    /// Fund optional indexes before growth, retaining the old storage
    /// until the move is complete. Missing observations never block credit.
    pub(crate) fn grow_observations<T>(
        self: &Arc<Self>,
        grant: &mut Option<Reservation>,
        old: usize,
        grow: impl FnOnce(usize),
    ) -> bool {
        let new = old.saturating_mul(2).max(4);
        let Some(bytes) = new.checked_mul(size_of::<T>()) else {
            return false;
        };
        let Some(mut space) = self.reserve_observation(bytes as u64) else {
            return false;
        };
        grow(new - old);
        assert!(space.resize(((new - old) * size_of::<T>()) as u64));
        if let Some(existing) = grant {
            existing.absorb(space);
        } else {
            *grant = Some(space);
        }
        true
    }

    /// Timing evidence is optional. Preserve waiting writers and enough
    /// space for the next receive turnover without entering pressure.
    pub(crate) fn reserve_observation(self: &Arc<Self>, bytes: u64) -> Option<Reservation> {
        let mut state = self.lock();
        let turn = state
            .host
            .as_ref()
            .and_then(|host| host.turns.last_key_value())
            .map_or(0, |(&n, _)| n);
        if self.optional_room(&state).saturating_sub(turn) <= bytes {
            return None;
        }
        self.settle(&mut state, 0, bytes);
        self.publish(state);
        Some(Reservation {
            ledger: self.clone(),
            bytes,
        })
    }

    pub(crate) fn reserve_growth(self: &Arc<Self>, bytes: u64) -> Option<Reservation> {
        self.reserve_from(bytes, Funds::Shared)
    }

    pub(crate) fn reserve_from(self: &Arc<Self>, bytes: u64, source: Funds) -> Option<Reservation> {
        let mut state = self.lock();
        if !self.admit(&mut state, bytes, source) {
            return None;
        }
        self.publish(state);
        Some(Reservation {
            ledger: self.clone(),
            bytes,
        })
    }

    /// Select the plan under the same lock as all competing admissions.
    ///
    /// An `offer` is granted within half of what earlier offers leave, so
    /// that all of them never hold more than they leave free.
    pub(crate) fn reserve_receive<T>(
        self: &Arc<Self>,
        offer: Option<&mut OfferShare>,
        plan: impl FnOnce(u64) -> Option<(u64, u64, T)>,
    ) -> Option<(Reservation, ReceiveWindow, T)> {
        let mut state = self.lock();
        let mut remaining = self.growth_room(&state);
        if offer.is_some()
            && state.snapshot.limit.is_some()
            && let Some(host) = &state.host
        {
            let offers = u64::try_from(host.offers).unwrap_or(u64::MAX);
            remaining = remaining.saturating_sub(offers) / 2;
        }
        let (fixed, bytes, result) = plan(remaining)?;
        let total = fixed.checked_add(bytes)?;
        if total > remaining {
            return None;
        }
        self.settle(&mut state, 0, total);
        if let Some(host) = &mut state.host {
            host.fixed += u128::from(bytes);
            if let Some(share) = offer {
                debug_assert!(share.0.is_none());
                host.offers += u128::from(total);
                share.0 = Some((self.clone(), total));
            }
        }
        self.resize_window(&mut state, 0, bytes);
        self.publish(state);
        Some((
            Reservation {
                ledger: self.clone(),
                bytes: fixed,
            },
            ReceiveWindow {
                ledger: self.clone(),
                initial: bytes,
                bytes,
                peak: 0,
                keep: 0,
                growth_limit: None,
            },
            result,
        ))
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn owner(&self) -> (usize, u64) {
        let id = std::ptr::from_ref(self).addr();
        let token = CLAIM.get();
        if token.0 == id { token } else { (id, 0) }
    }

    /// Directory growth and payload funding form one admission. Give an
    /// immediate caller an identity only when it can pass a queued writer.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[inline]
    pub(crate) fn write_turn(&self) -> Option<WriteTurn> {
        if !self.starved() || self.owner().1 != 0 {
            return None;
        }
        self.contended_turn()
    }

    #[cold]
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn contended_turn(&self) -> Option<WriteTurn> {
        let mut state = self.lock();
        let index = state.waits.as_mut()?;
        if index.by_age.is_empty() {
            return None;
        }
        index.next += 1;
        Some(WriteTurn(
            CLAIM.replace((std::ptr::from_ref(self).addr(), index.next)),
        ))
    }

    fn growth_room(&self, state: &LedgerState) -> u64 {
        let room = state.snapshot.available().unwrap_or(u64::MAX);
        #[cfg(not(all(any(feature = "tokio", feature = "blocking"), not(loom))))]
        let _ = self;
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        if let Some(i) = &state.waits {
            let owner = self.owner();
            let protection = if i.bypassed == Some(owner.1) || i.bypass_owner == Some(owner) {
                0
            } else {
                i.protected(room, state.ceiling())
            };
            return (room - protection).saturating_add(i.offers.get(&owner).copied().unwrap_or(0));
        }
        room
    }

    fn optional_room(&self, state: &LedgerState) -> u64 {
        if state.snapshot.pressure {
            return 0;
        }
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        if state.waits.as_ref().is_some_and(|i| !i.requests.is_empty()) {
            return 0;
        }
        self.growth_room(state)
    }

    fn resize(&self, old: u64, new: u64) -> Option<Snapshot> {
        self.resize_grant(old, new, false)
    }

    fn resize_grant(&self, old: u64, new: u64, carrier: bool) -> Option<Snapshot> {
        let mut state = self.lock();
        if new > old && new - old > self.growth_room(&state) {
            self.publish(state);
            return None;
        }
        self.settle(&mut state, old, new);
        if carrier {
            state.carrier_growth = state.carrier_growth - u128::from(old) + u128::from(new);
            let growth = self.carrier_growth.load(Ordering::Relaxed);
            self.carrier_growth
                .store(growth - old + new, Ordering::Relaxed);
        }
        let snapshot = self.publish(state);

        Some(snapshot)
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn release_epoch(&self) -> u64 {
        self.released.load(Ordering::Acquire) >> 1
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn release_event(&self) {
        if self.released.fetch_add(2, Ordering::Release) & 1 != 0 {
            self.publish(self.lock());
        }
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn broadcast(waiting: Vec<Notice>, edge: bool) {
        // A user waker can run a different writer synchronously.
        struct Restore((usize, u64));
        impl Drop for Restore {
            fn drop(&mut self) {
                CLAIM.set(self.0);
            }
        }
        if waiting.is_empty() {
            return;
        }
        crate::lock_scope::outside_session(move || {
            let _restore = Restore(CLAIM.replace((0, 0)));
            for Notice(weak, generation) in waiting {
                let Some(waiter) = weak.upgrade() else {
                    continue;
                };
                if edge {
                    waiter.observing.store(false, Ordering::Release);
                }
                let waker = {
                    let mut pending = waiter.waker.lock().unwrap_or_else(PoisonError::into_inner);
                    if !edge && pending.0 != generation {
                        continue;
                    }
                    pending.1.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            }
        });
    }

    /// Idle sessions only need pressure transitions. Ordinary releases
    /// wake the (usually much smaller) set of unsatisfied grant requests.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn observe(
        &self,
        seen: bool,
        slot: &mut Option<Arc<BudgetWait>>,
        waker: &std::task::Waker,
    ) -> bool {
        // Observation carries no entitlement to the last blocked operation.
        if slot
            .as_ref()
            .is_some_and(|s| s.age.load(Ordering::Relaxed) != 0)
        {
            *slot = None;
        }
        let slot = slot.get_or_insert_with(Arc::default);
        slot.arm(waker);
        if !slot.observing.swap(true, Ordering::AcqRel) {
            let mut state = self.lock();
            let list = &mut state.policy.get_or_insert_with(Box::default).observers;
            if list.len() == list.capacity() {
                list.retain(|entry| entry.strong_count() != 0);
            }
            list.push(Arc::downgrade(slot));
        }
        self.pressure() != seen
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn close_waits(&self) {
        // The session wakes all its callers, including futures which
        // have not yet polled a delivered offer. Recycle those bytes now.
        let id = std::ptr::from_ref(self).addr();
        let mut state = self.lock();
        let Some(index) = state.waits.as_deref_mut() else {
            return;
        };
        index.observers.retain(|_, (owner, _)| owner.0 != id);
        index.own.retain(|owner, _| owner.0 != id);
        index.own_offers.retain(|owner, _| owner.0 != id);
        index.requests.retain(|&(_, age), (owner, _)| {
            if owner.0 == id {
                index.by_age.remove(&age);
                false
            } else {
                true
            }
        });
        index.offers.retain(|owner, n| {
            if owner.0 == id {
                index.held -= *n;
                false
            } else {
                true
            }
        });
        self.released.fetch_add(2, Ordering::Release);
        self.publish(state);
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn watch(
        self: &Arc<Self>,
        expected: u64,
        need: u64,
        slot: &mut Option<Arc<BudgetWait>>,
        waker: &std::task::Waker,
        observer: bool,
        own: OwnUse,
    ) -> bool {
        let slot = slot.get_or_insert_with(Arc::default);
        let notice = slot.arm(waker);
        // The send space never covers a larger need, whatever returns to it.
        let own = (own != OwnUse::None && need <= self.own_size()).then_some(own);
        let mut state = self.lock();
        let waits = state.waits.get_or_insert_with(Box::default);
        let current = self.released.fetch_or(1, Ordering::AcqRel) >> 1;
        // One immediate recheck covers a release before subscription. If
        // the carrier still cannot take a batch, its own writable event
        // must drive it, without repeatedly polling this old mismatch.
        slot.ledger.get_or_init(|| Arc::downgrade(self));
        let age = slot.age.load(Ordering::Relaxed);
        if age != 0 {
            waits.unregister(slot.owner(self));
        }
        if current != expected && slot.rechecked.swap(current, Ordering::Relaxed) != current {
            if waits.requests.is_empty() && waits.observers.is_empty() {
                self.released.fetch_and(!1, Ordering::AcqRel);
            }
            return true;
        }
        let age = if age == 0 {
            waits.next += 1;
            slot.age.store(waits.next, Ordering::Relaxed);
            waits.next
        } else {
            age
        };
        if waits.offered(slot.owner(self)) {
            return true;
        }
        if let Some(own) = own {
            waits
                .own
                .insert(slot.owner(self), (need, own, notice.clone()));
        }
        if observer || need == 0 {
            waits
                .observers
                .insert((need, age), (slot.owner(self), notice));
        } else {
            waits.by_age.insert(age, need);
            waits
                .requests
                .insert((need, age), (slot.owner(self), notice));
        }
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        self.starved.store(waits.starved(), Ordering::Release);
        false
    }

    #[inline]
    fn record_cut(&self, state: &mut LedgerState, used: u128) {
        if used < u128::from(state.snapshot.used) {
            self.released.fetch_add(2, Ordering::Release);
        }
        state.snapshot.used = u64::try_from(used).unwrap_or(u64::MAX);
        state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
    }

    fn publish(&self, state: MutexGuard<'_, LedgerState>) -> Snapshot {
        // No dispatch or pressure transition can occur on this cut.
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        if state.waits.is_none()
            && !state.snapshot.pressure
            && state
                .snapshot
                .limit
                .is_none_or(|limit| state.total < u128::from(limit))
        {
            let mut state = state;
            let used = state.total;
            self.record_cut(&mut state, used);
            return state.snapshot;
        }
        self.dispatch_cut(state)
    }

    #[cfg_attr(all(any(feature = "tokio", feature = "blocking"), not(loom)), cold)]
    fn dispatch_cut(&self, mut state: MutexGuard<'_, LedgerState>) -> Snapshot {
        let deliver = self.prepare(&mut state);
        drop(state);
        deliver()
    }

    // An ownership move publishes two cuts before unlocking either book.
    // No wake, allocator purge or application code can run under those locks.
    fn prepare(&self, state: &mut LedgerState) -> impl FnOnce() -> Snapshot + use<> {
        let used = state.total;
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        let (ready, used) = {
            let ceiling = state.ceiling();
            let left = self.space.left();
            let previous = state.snapshot.used;
            let limit = state.snapshot.limit.unwrap_or(u64::MAX);
            if let Some(index) = state.waits.as_deref_mut() {
                let increase = (used + u128::from(index.held)).saturating_sub(u128::from(previous));
                if increase > 0 {
                    let owner = self.owner();
                    if increase > u128::from(index.offers.get(&owner).copied().unwrap_or(0))
                        && let Some((&head, _)) = index.by_age.first_key_value()
                        && (owner.1 == 0 || owner.1 > head)
                        && index.bypassed != Some(head)
                    {
                        index.bypassed = Some(head);
                        index.bypass_owner = (owner.1 != 0).then_some(owner);
                    }
                    if owner.1 != 0 && index.by_age.contains_key(&owner.1) {
                        index.unregister(owner);
                    }
                    index.spend(owner, u64::try_from(increase).unwrap_or(u64::MAX));
                }
                let room = u128::from(limit).saturating_sub(used + u128::from(index.held));
                let mut ready = index.offer(u64::try_from(room).unwrap_or(u64::MAX), ceiling);
                if left != 0 && !index.own.is_empty() {
                    ready.extend(index.offer_own(std::ptr::from_ref(self).addr(), left));
                }
                if index.requests.is_empty() && index.observers.is_empty() {
                    self.released.fetch_and(!1, Ordering::AcqRel);
                }
                #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
                self.starved.store(index.starved(), Ordering::Release);
                (ready, used + u128::from(index.held))
            } else {
                (Vec::new(), used)
            }
        };
        self.record_cut(state, used);
        let mut signals = Vec::new();
        let exhausted = state.snapshot.available() == Some(0);
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        if exhausted && let Some(tx) = state.policy.as_ref().and_then(|p| p.worker.as_ref()) {
            signals.push(tx.clone());
        }
        let pressure = exhausted
            || state.snapshot.pressure
                && state
                    .snapshot
                    .limit
                    .is_some_and(|limit| state.snapshot.used >= limit - limit / 4);
        let transition = pressure != state.snapshot.pressure;
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        let mut observers = Vec::new();
        if transition {
            state.snapshot.pressure = pressure;
            state.sequence += 1;
            self.pressure_sequence
                .store(state.sequence, Ordering::Release);
            let event = state.snapshot;
            let edge = PressureEvent {
                sequence: state.sequence,
                used: event.used,
                limit: event.limit,
                pressure,
            };
            let mut replaced = state
                .host
                .as_deref_mut()
                .and_then(|host| host.recipient.as_deref_mut())
                .map_or(0, |recipient| recipient.notify(edge, &mut signals));
            if let Some(policy) = state.policy.as_mut() {
                for r in policy.recipients.values_mut() {
                    replaced += r.notify(edge, &mut signals);
                }
            }
            state.coalesced = state.coalesced.saturating_add(replaced);
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            {
                observers = state
                    .policy
                    .as_mut()
                    .map(|p| std::mem::take(&mut p.observers))
                    .unwrap_or_default();
            }
            self.released.fetch_add(2, Ordering::Release);
        }
        let event = state.snapshot;
        move || {
            if !signals.is_empty() || (transition && pressure) {
                let notify = move || {
                    for tx in signals {
                        let _ = tx.try_send(());
                    }
                    if transition && pressure {
                        super::receive::reclaim();
                    }
                };
                #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
                crate::lock_scope::outside_session(notify);
                #[cfg(not(all(any(feature = "tokio", feature = "blocking"), not(loom))))]
                notify();
            }
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            {
                Self::broadcast(observers.into_iter().map(|w| Notice(w, 0)).collect(), true);
                Self::broadcast(ready, false);
            }
            event
        }
    }
}

/// Physical send backing held by one or more views in an ownership domain.
#[derive(Debug)]
pub(crate) struct WriteRoot(Arc<WriteSlot>);

impl WriteRoot {
    /// One identity per loan pool. The bytes carry the actual lease and
    /// keep the pool funded. A same-domain handoff only needs its proof.
    pub(crate) fn prepaid(ledger: &Arc<Ledger>) -> Self {
        let slot = WriteSlot::take();
        slot.start(ledger, 0, WriteGrant::Prepaid);
        Self(slot)
    }

    pub(crate) fn gap(&self, domain: &Arc<Ledger>, size: u64) -> GapPin {
        let ledger = self.owner().unwrap_or_else(|| domain.clone());
        let mut state = ledger.lock();
        if self.0.gaps.fetch_add(1, Ordering::Relaxed) == 0 {
            ledger.project(&mut state, |u| u.gap_pinned += size);
            state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
        }
        drop(state);
        GapPin(self.clone(), ledger, size)
    }

    /// The first handoff of any alias transfers the whole backing.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn accept_root(&self, size: usize) {
        if self.0.asyncio.swap(false, Ordering::AcqRel) {
            self.owner()
                .expect("queued root")
                .usage(|u| u.committed -= size as u64);
        }
    }

    fn owner(&self) -> Option<Arc<Ledger>> {
        self.owner_except(None)
    }

    fn owner_except(&self, target: Option<&Arc<Ledger>>) -> Option<Arc<Ledger>> {
        let slot = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        match &slot.as_ref()?.1 {
            WriteGrant::Ledger(grant) => {
                let owner = grant.domain();
                if target.is_some_and(|other| Arc::ptr_eq(other, owner)) {
                    return None;
                }
                Some(owner.clone())
            }
            WriteGrant::Prepaid => None,
            #[cfg(all(feature = "tokio", not(loom)))]
            WriteGrant::Workspace(_) => None,
        }
    }

    /// Transfer an exclusive root between projections at one generation.
    pub(crate) fn reassign(&self, to: &Arc<Ledger>) {
        let Some(from) = self.owner() else { return };
        if Arc::ptr_eq(&from, to) || !self.belongs_to(to) {
            return;
        }
        let mut state = from.lock();
        if self.0.refs.load(Ordering::Acquire) != 1 || self.0.packet.load(Ordering::Relaxed) != 0 {
            return;
        }
        let mut slot = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((_, WriteGrant::Ledger(grant))) = slot.as_mut() else {
            return;
        };
        let bytes = grant.bytes;
        let size = bytes - WriteSlot::OVERHEAD;
        // Leaving a session whose send space paid for it, the root needs a
        // grant of its own. Without one it stays with its owner.
        let owed = from.own_drawn().min(bytes);
        if owed != 0 && !to.growth_fits(&state, owed) {
            return;
        }
        from.settle(&mut state, bytes, 0);
        to.settle(&mut state, 0, bytes);
        from.project(&mut state, |u| {
            u.metadata -= WriteSlot::OVERHEAD;
            if self.0.foreign.load(Ordering::Relaxed) {
                u.foreign -= size;
            }
        });
        to.project(&mut state, |u| {
            u.metadata += WriteSlot::OVERHEAD;
            u.foreign += size;
        });
        self.0.foreign.store(true, Ordering::Relaxed);
        grant.ledger = to.clone();
        drop(slot);
        from.publish(state);
    }

    pub(crate) fn transferable(&self) -> bool {
        self.0.refs.load(Ordering::Acquire) == 1
            && self.owner().is_some()
            && self.0.packet.load(Ordering::Relaxed) == 0
    }

    /// Move the existing slot. Order the transfer markers by
    /// budget address so transfers in opposite directions cannot deadlock.
    pub(crate) fn move_exclusive(&self, to: &Arc<Ledger>) -> bool {
        let Some(from) = self.owner() else {
            return false;
        };
        let a = Arc::as_ptr(&from.book);
        let b = Arc::as_ptr(&to.book);
        debug_assert_ne!(a, b);
        let (source, destination) = if a < b {
            (Transfer::begin(&from), Transfer::begin(to))
        } else {
            let dst = Transfer::begin(to);
            (Transfer::begin(&from), dst)
        };
        if self.0.refs.load(Ordering::Acquire) != 1 || self.0.packet.load(Ordering::Relaxed) != 0 {
            return false;
        }
        let (id, bytes) = {
            let slot = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
            let Some((id, WriteGrant::Ledger(grant))) = slot.as_ref() else {
                return false;
            };
            (*id, grant.bytes)
        };
        let size = bytes - WriteSlot::OVERHEAD;
        let dst = destination.state();
        let cached = dst
            .write_roots
            .as_deref()
            .is_some_and(|r| r.reusable_count != 0);
        let cost = if cached { size } else { bytes };
        if !to.growth_fits(&dst, cost)
            || dst
                .write_roots
                .as_deref()
                .is_some_and(|r| r.get(id).is_some())
        {
            return false;
        }

        drop(dst);

        let mut src = source.state();
        let roots = src.write_roots.as_deref_mut().expect("source registry");
        let moved = roots.remove(id).expect("exclusive slot");
        let mut refund = bytes;
        if roots.first.is_none() && roots.active.is_empty() {
            refund += roots.reusable_count as u64 * WriteSlot::OVERHEAD;
            roots.empty_cache();
        }
        let foreign = self.0.foreign.swap(true, Ordering::Relaxed);
        from.refund_root(&mut src, (bytes, refund), |u| {
            u.metadata -= WriteSlot::OVERHEAD;
            if foreign {
                u.foreign -= size;
            }
        });
        let returned = from.prepare(&mut src);
        drop(src);

        self.0.domain.store(b.addr(), Ordering::Release);
        {
            let mut slot = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
            let Some((_, WriteGrant::Ledger(grant))) = slot.as_mut() else {
                unreachable!()
            };
            grant.ledger = to.clone();
        }
        let mut dst = destination.state();
        let roots = dst.write_roots.get_or_insert_with(Box::default);
        let spare = roots.pop();
        roots.insert(id, moved);
        let paid = to.charge_root(&mut dst, (cost, bytes - cost), Funds::Shared, |u| {
            u.metadata += WriteSlot::OVERHEAD;
            u.foreign += size;
        });
        assert!(paid, "the destination is held since it was priced");
        let charged = to.prepare(&mut dst);
        drop(dst);
        drop((source, destination));
        if let Some(spare) = spare {
            WriteSlot::recycle(spare);
        }
        returned();
        charged();
        true
    }

    /// An exported view can outlast the session that paid for the root.
    /// Count the continuing commitment on the first export only.
    pub(crate) fn export(&self, target: Option<&Arc<Ledger>>, size: usize) -> Option<ExternalHold> {
        let owner = self.owner_except(target)?;
        let bytes =
            size as u64 + WriteSlot::OVERHEAD + u64::from(self.0.packet.load(Ordering::Relaxed));
        let mut state = owner.lock();
        if self.0.external.fetch_add(1, Ordering::Relaxed) == 0 {
            owner.project(&mut state, |u| u.continuing += bytes);
            state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
        }
        drop(state);
        Some(ExternalHold(self.clone(), owner, bytes))
    }

    /// Each datagram has a descriptor. The capacity gauge is per root.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn packet_view(
        &self,
        bytes: bytes::Bytes,
        size: usize,
        descriptor: Reservation,
    ) -> bytes::Bytes {
        let owner = self.owner().unwrap_or_else(|| descriptor.domain().clone());
        if self.0.packet.load(Ordering::Relaxed) == 0 {
            owner.usage(|u| {
                if self.0.packets.fetch_add(1, Ordering::Relaxed) == 0 {
                    u.packet_roots += size as u64;
                }
            });
        }
        bytes::Bytes::from_owner(PacketView {
            bytes,
            _payment: PacketPayment {
                root: self.clone(),
                descriptor,
                size,
            },
        })
    }

    pub(crate) fn domain_id(&self) -> usize {
        self.0.domain.load(Ordering::Relaxed)
    }

    pub(crate) fn belongs_to(&self, ledger: &Arc<Ledger>) -> bool {
        self.domain_id() == Arc::as_ptr(&ledger.book).addr()
    }
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) struct PacketView {
    bytes: bytes::Bytes,
    _payment: PacketPayment,
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl AsRef<[u8]> for PacketView {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
struct PacketPayment {
    root: WriteRoot,
    descriptor: Reservation,
    size: usize,
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl Drop for PacketPayment {
    fn drop(&mut self) {
        let domain = self.descriptor.domain();
        domain.usage(|u| u.metadata -= self.descriptor.bytes());
        if self.root.0.packet.load(Ordering::Relaxed) == 0 {
            let owner = self.root.owner().unwrap_or_else(|| domain.clone());
            owner.usage(|u| {
                if self.root.0.packets.fetch_sub(1, Ordering::Relaxed) == 1 {
                    u.packet_roots -= self.size as u64;
                }
            });
        }
    }
}

#[derive(Debug)]
pub(crate) struct GapPin(WriteRoot, Arc<Ledger>, u64);
impl Drop for GapPin {
    fn drop(&mut self) {
        let mut state = self.1.lock();
        if self.0.0.gaps.fetch_sub(1, Ordering::Relaxed) == 1 {
            self.1.project(&mut state, |u| u.gap_pinned -= self.2);
            state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
        }
    }
}

pub(crate) struct ExternalHold(WriteRoot, Arc<Ledger>, u64);
impl Drop for ExternalHold {
    fn drop(&mut self) {
        let mut state = self.1.lock();
        if self.0.0.external.fetch_sub(1, Ordering::Relaxed) == 1 {
            self.1.project(&mut state, |u| u.continuing -= self.2);
            state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
        }
    }
}

impl Clone for WriteRoot {
    #[inline]
    fn clone(&self) -> Self {
        self.0.share()
    }
}

impl Drop for WriteRoot {
    #[inline]
    fn drop(&mut self) {
        // No lock in the common case. The last *potential* ledger owner
        // takes the registry lock before decrementing to zero, which
        // serializes the release against accepting another view of this root.
        let mut refs = self.0.refs.load(Ordering::Acquire);
        while refs > 1 {
            match self.0.refs.compare_exchange_weak(
                refs,
                refs - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(now) => refs = now,
            }
        }
        self.release_last();
    }
}

impl WriteRoot {
    #[cold]
    fn release_last(&self) {
        let ledger = {
            let state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
            let (_, grant) = state.as_ref().expect("a live token holds a grant");
            match grant {
                WriteGrant::Ledger(grant) => grant.domain().clone(),
                WriteGrant::Prepaid => {
                    let mut state = state;
                    state.take();
                    drop(state);
                    WriteSlot::recycle(self.0.clone());
                    return;
                }
                #[cfg(all(feature = "tokio", not(loom)))]
                WriteGrant::Workspace(_charge) => {
                    // Workspace roots are never looked up in the registry.
                    let mut state = state;
                    let retired = state.take();
                    drop(state);
                    drop(retired);
                    WriteSlot::recycle(self.0.clone());
                    return;
                }
            }
        };
        let mut state = ledger.lock();
        // Another session can take a cached slot. While this one owes its
        // send space, all of the refund returns there.
        let keep = state.snapshot.limit.is_none() || ledger.own_drawn() == 0;
        let roots = state
            .write_roots
            .as_deref_mut()
            .expect("live backing registry");
        if self.0.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        let (id, grant) = self
            .0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .expect("the last view returns the grant");
        let WriteGrant::Ledger(mut grant) = grant else {
            unreachable!("only ledger roots enter the registry");
        };
        // No token remains and the registry guard excludes new aliases.
        // Clear only non-default annotations before recycling the slot.
        let asyncio = self.0.asyncio.load(Ordering::Relaxed);
        let foreign = self.0.foreign.load(Ordering::Relaxed);
        let packet = u64::from(self.0.packet.load(Ordering::Relaxed));
        if asyncio {
            self.0.asyncio.store(false, Ordering::Relaxed);
        }
        if foreign {
            self.0.foreign.store(false, Ordering::Relaxed);
        }
        if packet != 0 {
            self.0.packet.store(0, Ordering::Relaxed);
        }
        let capacity = grant.bytes - WriteSlot::OVERHEAD;
        let paid = grant.bytes;
        let slot = roots.remove(id).expect("live backing");
        // A tiny charged cache of the metadata alone makes repeated buf
        // writes allocate nothing after their first use.
        if roots.first.is_none() && roots.active.is_empty() {
            grant.bytes += roots.reusable_count as u64 * WriteSlot::OVERHEAD;
            roots.empty_cache();
            WriteSlot::recycle(slot);
        } else if !keep {
            WriteSlot::recycle(slot);
        } else if roots.cache(slot) {
            grant.bytes -= WriteSlot::OVERHEAD;
        }
        let bytes = std::mem::take(&mut grant.bytes);
        {
            ledger.refund_root(&mut state, (paid, bytes), |u| {
                u.metadata -= WriteSlot::OVERHEAD;
                if asyncio {
                    u.committed -= capacity;
                }
                if foreign {
                    u.foreign -= capacity;
                }
                if packet != 0 {
                    u.metadata -= packet;
                    u.packet_roots -= capacity - packet;
                }
            });
        }
        ledger.publish(state);
    }
}

type WriteIndex = HashMap<u64, Arc<WriteSlot>, BuildHasherDefault<IdHasher>>;

#[derive(Default)]
struct WriteRegistry {
    /// The common case when a forwarding stream has one backing in flight.
    first: Option<(u64, Arc<WriteSlot>)>,
    active: WriteIndex,
    reusable: [Option<Arc<WriteSlot>>; 8],
    reusable_count: usize,
}

impl WriteRegistry {
    // Last directory retained when there are no more active roots. Include
    // the control group at the end of the hash table.
    const SMALL_INDEX: usize = 32 * (size_of::<(u64, Arc<WriteSlot>)>() + 1) + 16;

    #[inline]
    fn get(&self, id: u64) -> Option<&Arc<WriteSlot>> {
        if let Some((_, first)) = self.first.as_ref().filter(|(known, _)| *known == id) {
            return Some(first);
        }
        self.active.get(&id)
    }

    fn insert(&mut self, id: u64, slot: Arc<WriteSlot>) {
        if self.first.is_none() {
            self.first = Some((id, slot));
            return;
        }
        if self.active.len() == self.active.capacity() {
            self.resize_index(self.active.len() + 1);
        }
        self.active.insert(id, slot);
    }

    fn remove(&mut self, id: u64) -> Option<Arc<WriteSlot>> {
        if self.first.as_ref().is_some_and(|(known, _)| *known == id) {
            return self.first.take().map(|(_, slot)| slot);
        }
        let slot = self.active.remove(&id);
        // Transfers and final drops use the same capacity policy.
        if self.active.capacity() > 32 && self.active.len() < self.active.capacity() / 4 {
            self.resize_index(self.active.len().max(16));
        }
        slot
    }

    #[cold]
    fn resize_index(&mut self, wanted: usize) {
        let mut next = take_index_storage(wanted);
        let mut previous = std::mem::take(&mut self.active);
        next.extend(previous.drain());
        self.active = next;
        give_index_storage(previous);
    }

    fn pop(&mut self) -> Option<Arc<WriteSlot>> {
        self.reusable_count = self.reusable_count.checked_sub(1)?;
        self.reusable[self.reusable_count].take()
    }

    /// Returns whether the slot stays charged to this ledger.
    fn cache(&mut self, slot: Arc<WriteSlot>) -> bool {
        let Some(entry) = self.reusable.get_mut(self.reusable_count) else {
            WriteSlot::recycle(slot);
            return false;
        };
        *entry = Some(slot);
        self.reusable_count += 1;
        true
    }

    fn empty_cache(&mut self) {
        while let Some(slot) = self.pop() {
            WriteSlot::recycle(slot);
        }
    }
}

impl Drop for WriteRegistry {
    fn drop(&mut self) {
        self.empty_cache();
        debug_assert!(self.first.is_none() && self.active.is_empty());
        give_index_storage(std::mem::take(&mut self.active));
    }
}

/// Idle index buffers, bounded by actual capacity.
static WRITE_INDICES: Mutex<CapacityPool<WriteIndex>> = Mutex::new(CapacityPool::new(2048));

pub(super) fn storage_pressure(active: bool) {
    CapacityPool::pressure(&WRITE_INDICES, active);
    CapacityPool::pressure(&WRITE_SLOTS, active);
}

fn take_index_storage(wanted: usize) -> WriteIndex {
    let range = wanted..=wanted.saturating_mul(2).saturating_add(1);
    let cached = WRITE_INDICES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take(range);
    cached.unwrap_or_else(|| {
        WriteIndex::with_capacity_and_hasher(wanted, BuildHasherDefault::default())
    })
}

fn give_index_storage(mut index: WriteIndex) {
    debug_assert!(index.is_empty());
    index.clear();
    WRITE_INDICES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .give(index.capacity(), index);
}

// A small process cache of empty ownership slots. A cached slot holds
// neither the backing nor a reference to its former ledger. Only the
// hot per-domain cache counts against that domain.
static WRITE_SLOTS: Mutex<CapacityPool<Arc<WriteSlot>>> = Mutex::new(CapacityPool::new(256));

#[derive(Debug, Default)]
struct WriteSlot {
    domain: AtomicUsize,
    refs: AtomicUsize,
    foreign: AtomicBool,
    asyncio: AtomicBool,
    packet: std::sync::atomic::AtomicU16,
    packets: AtomicUsize,
    external: AtomicUsize,
    gaps: AtomicUsize,
    state: Mutex<Option<(u64, WriteGrant)>>,
}

impl WriteSlot {
    // Arc strong/weak counters, shared BytesMut owner (Vec + original
    // capacity and refcount), and the active root directory. At 7/8 load,
    // moving a quarter-full table to at most twice its live count takes
    // fewer than eight buckets per key including both allocations.
    const OVERHEAD: u64 = (size_of::<Self>()
        + 7 * size_of::<usize>()
        + 8 * (size_of::<(u64, Arc<Self>)>() + 1)) as u64;

    fn take() -> Arc<Self> {
        let saved = WRITE_SLOTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(1..=1);
        saved.unwrap_or_default()
    }

    fn recycle(slot: Arc<Self>) {
        WRITE_SLOTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .give(1, slot);
    }

    fn start(&self, ledger: &Arc<Ledger>, id: u64, grant: WriteGrant) {
        debug_assert_eq!(self.packets.load(Ordering::Relaxed), 0);
        self.domain
            .store(Arc::as_ptr(&ledger.book).addr(), Ordering::Relaxed);
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = Some((id, grant));
        self.refs.store(1, Ordering::Release);
    }

    #[inline]
    fn share(self: &Arc<Self>) -> WriteRoot {
        self.refs.fetch_add(1, Ordering::Relaxed);
        WriteRoot(self.clone())
    }
}

#[derive(Debug)]
enum WriteGrant {
    Ledger(Reservation),
    Prepaid,
    #[cfg(all(feature = "tokio", not(loom)))]
    Workspace(WorkspaceCharge),
}

#[cfg(all(feature = "tokio", not(loom)))]
#[derive(Debug)]
struct WorkspaceCharge {
    space: Arc<WriteWorkspace>,
    bytes: u64,
}

#[cfg(all(feature = "tokio", not(loom)))]
impl Drop for WorkspaceCharge {
    fn drop(&mut self) {
        let domain = self.space.domain();
        let mut state = domain.lock();
        let last = self.space.used.fetch_sub(self.bytes, Ordering::AcqRel) == self.bytes;
        domain.project(&mut state, |u| {
            u.workspace -= self.bytes;
            if last {
                u.continuing -= WriteWorkspace::COST;
            }
        });
        state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
        drop(state);
        let waiter = {
            let mut blocked = self
                .space
                .blocked
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if self
                .space
                .used
                .load(Ordering::Acquire)
                .saturating_add(blocked.0)
                <= WriteWorkspace::COST
            {
                std::mem::take(&mut blocked.1)
            } else {
                Notice::default()
            }
        };
        if waiter.0.strong_count() != 0 {
            Ledger::broadcast(vec![waiter], false);
        }
    }
}

/// One carrier record. Replacements need an incremental grant. Each
/// root which uses it keeps the space alive through carrier retention.
#[cfg(all(feature = "tokio", not(loom)))]
#[derive(Debug)]
pub(crate) struct WriteWorkspace {
    grant: Reservation,
    used: AtomicU64,
    // One writer owns the workspace. A retained record can become
    // reusable without freeing any bytes in the shared budget.
    blocked: Mutex<(u64, Notice)>,
}

#[cfg(all(feature = "tokio", not(loom)))]
impl WriteWorkspace {
    pub(crate) const MAX_ROOT: usize = crate::proto::receive::FRAMED_RECORD;
    pub(crate) const COST: u64 = Self::MAX_ROOT as u64 + WriteSlot::OVERHEAD;

    pub(crate) fn new(grant: Reservation) -> Arc<Self> {
        assert_eq!(grant.bytes(), Self::COST);
        Arc::new(Self {
            grant,
            used: AtomicU64::new(0),
            blocked: Mutex::default(),
        })
    }

    pub(crate) fn watch(
        &self,
        epoch: u64,
        slot: &mut Option<Arc<BudgetWait>>,
        waker: &std::task::Waker,
    ) -> bool {
        let need = self
            .blocked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .0;
        let cached = self.domain().write_funding().cached();
        let growth = if cached == 0 {
            need
        } else {
            need.saturating_sub(WriteSlot::OVERHEAD)
        };
        if self
            .domain()
            .watch(epoch, growth, slot, waker, false, OwnUse::None)
        {
            return true;
        }
        let mut blocked = self.blocked.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = slot.as_ref().unwrap();
        blocked.1 = Notice(
            Arc::downgrade(slot),
            slot.waker.lock().unwrap_or_else(PoisonError::into_inner).0,
        );
        self.used.load(Ordering::Acquire).saturating_add(need) <= Self::COST
    }

    pub(crate) fn domain(&self) -> &Arc<Ledger> {
        self.grant.domain()
    }

    pub(crate) fn take(self: &Arc<Self>, backing: Backing) -> Option<WriteRoot> {
        let bytes = (backing.size as u64).checked_add(WriteSlot::OVERHEAD)?;
        let domain = self.domain();
        let mut state = domain.lock();
        let previous =
            crate::atomic::try_update(&self.used, Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|&next| next <= Self::COST)
            });
        let Ok(previous) = previous else {
            drop(state);
            *self.blocked.lock().unwrap_or_else(PoisonError::into_inner) =
                (bytes, Notice::default());
            return None;
        };
        domain.project(&mut state, |u| {
            u.workspace += bytes;
            if previous == 0 {
                u.continuing += Self::COST;
            }
        });
        state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
        drop(state);
        let slot = WriteSlot::take();
        slot.start(
            self.domain(),
            backing.id,
            WriteGrant::Workspace(WorkspaceCharge {
                space: self.clone(),
                bytes,
            }),
        );
        Some(WriteRoot(slot))
    }
}

/// Optional carrier capacity beyond the mandatory progress grant.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[derive(Debug)]
pub(crate) struct CarrierGrant {
    domain: Arc<Ledger>,
    bytes: u64,
}
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl CarrierGrant {
    pub(crate) fn grow(slot: &mut Option<Self>, domain: &Arc<Ledger>, bytes: u64) -> u64 {
        let old = slot.as_ref().map_or(0, |s| s.bytes);
        if old < bytes && domain.resize_grant(old, bytes, true).is_some() {
            slot.get_or_insert_with(|| Self {
                domain: domain.clone(),
                bytes: 0,
            })
            .bytes = bytes;
            bytes
        } else {
            old
        }
    }
}
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl Drop for CarrierGrant {
    fn drop(&mut self) {
        self.domain.resize_grant(self.bytes, 0, true);
    }
}

/// An exclusive grant. Moving the token keeps the charge in the same
/// ledger, and dropping it returns what the owner still holds.
#[derive(Debug)]
pub(crate) struct Reservation {
    ledger: Arc<Ledger>,
    bytes: u64,
}

/// In-flight callbacks keep their grants after a session closes.
#[derive(Debug)]
pub(crate) struct Continuation(Reservation);

impl Drop for Continuation {
    fn drop(&mut self) {
        let grant = &mut self.0;
        let owner = grant.domain().clone();
        let mut state = owner.lock();
        let cost = std::mem::take(&mut grant.bytes);
        if owner.local.is_some() {
            owner.project(&mut state, |u| u.callback -= cost);
        } else if let Some(host) = &mut state.host {
            host.continuing -= u128::from(cost);
        }
        owner.settle(&mut state, cost, 0);
        owner.publish(state);
    }
}

impl Reservation {
    pub(crate) fn continuation(self) -> Continuation {
        let mut state = self.ledger.lock();
        if self.ledger.local.is_some() {
            self.ledger
                .project(&mut state, |u| u.callback += self.bytes);
        } else if let Some(host) = &mut state.host {
            host.continuing += u128::from(self.bytes);
        }
        state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
        drop(state);
        Continuation(self)
    }

    pub(crate) fn domain(&self) -> &Arc<Ledger> {
        &self.ledger
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Grows an existing grant by as many complete units as fit. It uses
    /// the same admission transaction as a new carrier reservation.
    pub(crate) fn grow_units(&mut self, cost: u64, wanted: u64) -> u64 {
        if wanted == 0 {
            return 0;
        }
        let mut state = self.ledger.lock();
        let room = self.ledger.growth_room(&state);
        let units = (room.min(u64::MAX - self.bytes) / cost).min(wanted);
        let bytes = units * cost;
        self.bytes += bytes;
        self.ledger.settle(&mut state, 0, bytes);
        self.ledger.publish(state);
        units
    }

    pub(crate) fn resize_growth(&mut self, bytes: u64) -> bool {
        if bytes <= self.bytes {
            return self.resize(bytes);
        }
        let mut state = self.ledger.lock();
        let added = bytes - self.bytes;
        if !self.ledger.admit(&mut state, added, Funds::Shared) {
            return false;
        }
        self.bytes = bytes;
        self.ledger.publish(state);
        true
    }

    /// Raises the grant to `bytes` if the budget has that much to spare:
    /// not under pressure, nor while a stream waits for room.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn grow_optional(&mut self, bytes: u64) -> bool {
        let Some(added) = bytes.checked_sub(self.bytes).filter(|&n| n != 0) else {
            return true;
        };
        let mut state = self.ledger.lock();
        if self.ledger.optional_room(&state) < added {
            return false;
        }
        self.bytes = bytes;
        self.ledger.settle(&mut state, 0, added);
        self.ledger.publish(state);
        true
    }

    pub(crate) fn release_epoch(&self) -> u64 {
        self.ledger.released.load(Ordering::Acquire) >> 1
    }

    pub(crate) fn reserve(&self, bytes: u64) -> Option<Self> {
        self.ledger.reserve(bytes)
    }

    /// Reuse an existing identity or convert a prepaid payload and slot
    /// into its first grant. Lookup and publication share the budget lock.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn claim_root(&mut self, backing: Backing, len: usize) -> Option<WriteRoot> {
        let ledger = self.ledger.clone();
        let mut state = ledger.lock();
        if let Some(slot) = state.write_roots.as_ref().and_then(|r| r.get(backing.id)) {
            let root = slot.share();
            ledger.project(&mut state, |u| u.metadata -= WriteSlot::OVERHEAD);
            state.snapshot.generation = state.snapshot.generation.wrapping_add(1);
            return Some(root);
        }
        let cost = (backing.size as u64).checked_add(WriteSlot::OVERHEAD)?;
        let extra = backing.size.saturating_sub(len) as u64;
        if extra != 0 {
            let amount = self.bytes.checked_add(extra)?;
            if !ledger.admit(&mut state, extra, Funds::Shared) {
                return None;
            }
            self.bytes = amount;
        }
        let slot = WriteSlot::take();
        slot.start(
            &ledger,
            backing.id,
            WriteGrant::Ledger(self.split_off(cost)),
        );
        state
            .write_roots
            .get_or_insert_with(Box::default)
            .insert(backing.id, slot.clone());
        ledger.publish(state);
        Some(WriteRoot(slot))
    }

    /// Transfer a payment between two owners in the same projection.
    pub(crate) fn absorb(&mut self, mut other: Self) {
        assert!(Arc::ptr_eq(&self.ledger, &other.ledger));
        self.bytes += std::mem::take(&mut other.bytes);
    }

    /// Assigns part of an admitted grant to a different owner.
    pub(crate) fn split_off(&mut self, bytes: u64) -> Self {
        self.bytes = self
            .bytes
            .checked_sub(bytes)
            .expect("split within reservation");
        Self {
            ledger: self.ledger.clone(),
            bytes,
        }
    }

    /// Grows or shrinks this grant atomically. Refusal preserves its bytes.
    pub(crate) fn resize(&mut self, bytes: u64) -> bool {
        if bytes == self.bytes {
            return true;
        }
        if self.ledger.resize(self.bytes, bytes).is_none() {
            return false;
        }
        self.bytes = bytes;
        true
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.bytes != 0 {
            let released = self.ledger.resize(self.bytes, 0);
            debug_assert!(released.is_some());
        }
    }
}

/// The receive-position grant participates in listener fairness independently
/// of transport, direction and other work reservations.
#[derive(Debug)]
pub(crate) struct ReceiveWindow {
    ledger: Arc<Ledger>,
    initial: u64,
    bytes: u64,
    /// Absolute cost after one more replacement, before deducting reusable space.
    peak: u64,
    /// Ledger room that growth leaves to the owner's other admissions.
    keep: u64,
    pub(crate) growth_limit: Option<Arc<AtomicI64>>,
}

impl ReceiveWindow {
    pub(crate) fn initial_bytes(&self) -> u64 {
        self.initial.min(self.bytes)
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Growth leaves `bytes` of the ledger's room unused.
    pub(crate) fn keep_free(&mut self, bytes: u64) {
        self.keep = bytes;
    }

    fn listener_room(&self, state: &LedgerState) -> u64 {
        let Some(limit) = &self.growth_limit else {
            return u64::MAX;
        };
        let cap = match limit.load(Ordering::Relaxed) {
            ..0 => u64::MAX,
            0 => state.snapshot.limit.map_or(u64::MAX, |v| v / 4),
            n => n.unsigned_abs(),
        };
        self.initial.saturating_add(cap).saturating_sub(self.bytes)
    }

    fn turn(&self) -> u64 {
        self.peak.saturating_sub(self.bytes)
    }

    fn replace_turn(state: &mut LedgerState, old: u64, new: u64) {
        let Some(host) = &mut state.host else { return };
        if old == new {
            return;
        }
        if old != 0 {
            let count = host.turns.get_mut(&old).expect("registered receive window");
            *count -= 1;
            if *count == 0 {
                host.turns.remove(&old);
            }
        }
        if new != 0 {
            *host.turns.entry(new).or_default() += 1;
        }
    }

    pub(crate) fn set_peak(&mut self, peak: u64) {
        let turn = peak.saturating_sub(self.bytes);
        if self.ledger.cache.is_some() && self.turn() != turn {
            Self::replace_turn(&mut self.ledger.lock(), self.turn(), turn);
        }
        self.peak = peak;
    }

    // Two absolute ceilings implement g + max(own turn, other turns).
    // Only the first ceiling covers the other receivers. The second also
    // bounds this receiver's peak against its listener allowance.
    fn limits(&self, state: &LedgerState) -> (u64, u64) {
        if state.snapshot.pressure {
            return (0, 0);
        }
        let listener = self.listener_room(state);
        let (window, peak) = if state.snapshot.limit.is_some() {
            let other = state
                .host
                .as_deref()
                .and_then(|host| {
                    host.turns
                        .iter()
                        .rev()
                        .find(|&(&turn, &count)| turn != self.turn() || count > 1)
                })
                .map_or(0, |(&turn, _)| turn);
            let room = self.ledger.optional_room(state);
            // Credit cannot be taken back, so growth up to a listener's
            // limit would lock out later sessions. It leaves the quarter
            // that must be free again for pressure to end.
            let quarter = match self.growth_limit {
                Some(_) => state.snapshot.limit.map_or(0, |limit| limit / 4),
                None => 0,
            };
            let host = room.saturating_sub(self.keep).saturating_sub(1);
            (
                host.saturating_sub(other)
                    .min(room.saturating_sub(quarter))
                    .min(listener),
                host.min(listener),
            )
        } else {
            (listener, listener)
        };
        (
            self.bytes.saturating_add(window),
            self.bytes.saturating_add(peak),
        )
    }

    pub(crate) fn limits_now(&self) -> (u64, u64) {
        self.limits(&self.ledger.lock())
    }

    /// Re-price both the proposal and its turnover under the admission lock.
    pub(crate) fn grow_optional<T>(
        &mut self,
        plan: impl FnOnce((u64, u64)) -> Option<(u64, u64, T)>,
    ) -> Option<T> {
        let ledger = self.ledger.clone();
        let state = ledger.lock();
        let limits = self.limits(&state);
        let (bytes, peak, result) = plan(limits)?;
        assert!(bytes <= limits.0 && peak <= limits.1);
        self.commit(state, bytes, peak);
        Some(result)
    }

    /// Required credit can spend the headroom. It never requests another
    /// record in addition to the one being replaced.
    pub(crate) fn grow(&mut self, price: impl FnOnce(u64) -> (u64, u64)) {
        let ledger = self.ledger.clone();
        let state = ledger.lock();
        let room = if state.snapshot.pressure {
            0
        } else {
            self.ledger
                .optional_room(&state)
                .saturating_sub(self.keep)
                .min(self.listener_room(&state))
        };
        let limit = self.bytes.saturating_add(room);
        let (bytes, peak) = price(limit);
        assert!(bytes <= limit);
        self.commit(state, bytes, peak);
    }

    fn commit(&mut self, mut state: MutexGuard<'_, LedgerState>, bytes: u64, peak: u64) {
        let new = bytes.max(self.bytes);
        Self::replace_turn(&mut state, self.turn(), peak.saturating_sub(new));
        self.peak = peak;
        if new > self.bytes {
            self.replace(&mut state, new);
            self.bytes = new;
            self.ledger.publish(state);
        }
    }

    pub(crate) fn shrink(&mut self, bytes: u64) {
        if bytes < self.bytes {
            self.release(Some(bytes));
        }
    }

    fn replace(&self, state: &mut LedgerState, new: u64) {
        self.ledger.settle(state, self.bytes, new);
        if let Some(host) = &mut state.host {
            host.fixed =
                host.fixed - u128::from(self.initial_bytes()) + u128::from(self.initial.min(new));
        }
        self.ledger.resize_window(state, self.bytes, new);
    }

    fn release(&mut self, new: Option<u64>) {
        let mut state = self.ledger.lock();
        Self::replace_turn(
            &mut state,
            self.turn(),
            new.map_or(0, |n| self.peak.saturating_sub(n)),
        );
        self.replace(&mut state, new.unwrap_or(0));
        self.bytes = new.unwrap_or(0);
        self.ledger.publish(state);
    }
}

impl Drop for ReceiveWindow {
    fn drop(&mut self) {
        self.release(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Counts its wakes.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[derive(Default)]
    struct Count(AtomicU64);
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    impl std::task::Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn private_gauge_updates_advance_the_same_session_cut_as_grants() {
        let session = Ledger::private().session();
        let initial = session.session_cut().0;
        session.update(|_| panic!("private ledger has no host gauges"));
        let grant = session.reserve(1).unwrap();
        let (generation, committed, ..) = session.session_cut();
        assert_eq!(generation, initial + 2);
        assert_eq!(session.snapshot().generation, generation);
        assert_eq!(committed, 1);
        drop(grant);
        assert_eq!(session.session_cut().1, 0);
    }

    #[test]
    fn private_reclassification_preserves_grants_and_combines_generations() {
        let session = Ledger::private().session();
        let (_, window, ()) = session
            .reserve_receive(None, |_| Some((0, 4096, ())))
            .unwrap();
        let root = Backing::new(4096);
        let empty = Backing::default();
        let initial = session.session_cut().0;
        session.receive_roots(empty, root, false, |_| {});
        assert_eq!(session.session_cut().4.fulfilled, 4096);
        let payment = session.reserve(4096).unwrap();
        session.receive_roots(empty, root, true, |u| u.workspace += 4096);
        session.update_flow(|_| unreachable!());
        session.update(|_| unreachable!());
        let (generation, committed, _, _, uses) = session.session_cut();
        assert_eq!(generation, initial + 5);
        assert_eq!(session.snapshot().generation, generation);
        assert_eq!((committed, uses.workspace, uses.fulfilled), (8192, 4096, 0));
        session.receive_roots(root, empty, true, |u| u.workspace -= 4096);
        drop(payment);
        assert_eq!(session.session_cut().4.fulfilled, 4096);
        session.receive_roots(root, empty, false, |_| {});
        drop(window);
        assert_eq!(session.session_cut().1, 0);
    }

    #[test]
    fn receive_index_reuses_a_batch_and_preserves_paid_roots_on_trim() {
        let session = Ledger::new(None).session();
        let totals = || session.local.as_ref().unwrap().lock().unwrap();
        let capacity = || totals().receive.as_ref().unwrap().roots.capacity();
        let paid = Backing::new(1024);
        let empty = Backing::default();
        session.receive_roots(empty, paid, true, |_| {});
        let roots = (0..80).map(|_| Backing::new(256)).collect::<Vec<_>>();
        for &root in &roots {
            session.receive_roots(empty, root, false, |_| {});
        }
        let warm = capacity();
        for root in roots {
            session.receive_roots(root, empty, false, |_| {});
        }
        // Slots of removed roots may leave the reported capacity until a
        // rehash, so only a rehash can change it from here.
        let kept = capacity();
        session.trim_receive_index(warm);
        assert_eq!(capacity(), kept);
        session.trim_receive_index(0);
        assert!(capacity() < kept);
        session.receive_roots(paid, empty, true, |_| {});
        session.release_idle_index();
        assert!(totals().receive.is_none());
    }

    #[test]
    #[cfg(all(feature = "tokio", not(loom)))]
    fn z19_workspace_wait_is_local_until_enough_room_returns() {
        use std::task::Waker;
        let budget = MemoryBudget::new(Some(WriteWorkspace::COST + 10));
        let session = budget.0.session();
        let space = WriteWorkspace::new(session.reserve(WriteWorkspace::COST).unwrap());
        let root = || Backing::new(WriteWorkspace::MAX_ROOT);
        let held = space.take(root()).unwrap();
        assert!(space.take(root()).is_none());
        let epoch = space.domain().release_epoch();
        let count = Arc::new(Count::default());
        let w = Waker::from(count.clone());
        let mut slot = None;
        assert!(!space.watch(epoch, &mut slot, &w));
        drop(session.reserve(10).unwrap());
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
        drop(held);
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        let next = BudgetWait::attempt(slot.as_deref(), || space.take(root())).unwrap();
        drop((next, space, slot));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    #[cfg(all(feature = "tokio", not(loom)))]
    fn z19_retained_record_holds_the_workspace_once() {
        let budget = MemoryBudget::new(Some(WriteWorkspace::COST));
        let workspace =
            WriteWorkspace::new(budget.0.session().reserve(WriteWorkspace::COST).unwrap());
        let first = workspace.take(Backing::new(200)).unwrap();
        let second = workspace.take(Backing::new(300)).unwrap();
        assert_eq!(
            budget.snapshot().workspace_in_use,
            500 + 2 * WriteSlot::OVERHEAD
        );
        assert_eq!(budget.snapshot().net_releasable, 0);
        drop((first, workspace));
        assert_eq!(budget.snapshot().net_releasable, 0);
        drop(second);
        assert_eq!(budget.snapshot().workspace_in_use, 0);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn z19_callback_survives_session_close() {
        let budget = MemoryBudget::new(None);
        let ledger = budget.0.session();
        let owner = ledger.reserve(512).unwrap();
        let callback = ledger.reserve(256).unwrap().continuation();
        assert_eq!(budget.snapshot().net_releasable, 512);
        drop((ledger, owner));
        assert_eq!((budget.used(), budget.snapshot().net_releasable), (256, 0));
        drop(callback);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn bootstrap_prices_the_current_room() {
        let ledger = Ledger::new(Some(100));
        let (_, window, ()) = ledger
            .reserve_receive(None, |room| Some((10, room - 10, ())))
            .unwrap();
        assert_eq!(window.bytes(), 90);
    }

    #[test]
    fn byte_exact_turnover_keeps_dispatch_and_one_free_byte() {
        const LIMIT: u64 = 1 << 30;
        const RECORD: u64 = 65535;
        for keep in [0, 8192] {
            let budget = MemoryBudget::new(Some(LIMIT));
            let (_fixed, mut window, ()) = budget
                .0
                .reserve_receive(None, |_| Some((0, 1, ())))
                .unwrap();
            window.keep_free(keep);
            let quote = |(window, peak): (u64, u64)| window.min(peak.saturating_sub(RECORD));
            let allowed = quote(window.limits_now());
            assert_eq!(allowed, LIMIT - keep - 65536);
            assert_eq!(budget.used(), 1);
            window
                .grow_optional(|limits| {
                    let granted = quote(limits);
                    Some((granted, granted + RECORD, ()))
                })
                .unwrap();
            assert_eq!(quote(window.limits_now()), allowed);
            assert_eq!(LIMIT - budget.used(), keep + 65536);
            window.grow(|room| {
                assert!(room >= allowed + RECORD);
                (allowed + RECORD, allowed + 2 * RECORD)
            });
            let _dispatch = budget.0.reserve(keep).unwrap();
            assert_eq!(LIMIT - budget.used(), 1);
            assert_eq!(budget.snapshot().sequence, 0);
        }
    }

    #[test]
    fn receive_growth_limit_changes_leave_existing_grants_live() {
        let ledger = Ledger::new(Some(1000));
        let (_fixed, mut window, ()) = ledger
            .reserve_receive(None, |_| Some((0, 100, ())))
            .unwrap();
        let limit = Arc::new(AtomicI64::new(0));
        window.growth_limit = Some(limit.clone());
        window.grow(|room| (room, room));
        assert_eq!(window.bytes(), 350, "zero means a quarter of the budget");

        limit.store(100, Ordering::Relaxed);
        assert_eq!(window.bytes(), 350);
        window.grow(|room| (room, room));
        assert_eq!(window.bytes(), 350);
        window.shrink(150);
        window.grow(|room| (room, room));
        assert_eq!(window.bytes(), 200);

        limit.store(-1, Ordering::Relaxed);
        window.grow(|room| (room, room));
        assert_eq!(window.bytes(), 1000, "negative removes the growth cap");
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[test]
    fn release_wakes_an_installed_waiter_and_a_racing_registration_rechecks_once() {
        use std::task::Waker;
        let ledger = Ledger::new(Some(100));
        let watched = ledger.reserve(80).unwrap();
        let excess = ledger.reserve(20).unwrap();
        let count = Arc::new(Count::default());
        let waker = Waker::from(count.clone());
        let mut waiter = None;
        let epoch = watched.release_epoch();
        assert!(
            !watched
                .domain()
                .watch(epoch, 12, &mut waiter, &waker, false, OwnUse::None)
        );
        let mut other = None;
        assert!(
            !watched
                .domain()
                .watch(epoch, 21, &mut other, &waker, false, OwnUse::None)
        );
        drop(excess);
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert!(
            watched
                .domain()
                .watch(epoch, 12, &mut waiter, &waker, false, OwnUse::None)
        );
        assert!(
            watched
                .domain()
                .watch(epoch, 12, &mut waiter, &waker, false, OwnUse::None)
        );
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[test]
    fn z19_grants_are_exclusive_cancel_safe_and_age_ordered() {
        let budget = MemoryBudget::new(Some(100));
        let ledger = budget.0.session();
        let mut hold = ledger.reserve(100).unwrap();
        let mut first = None;
        let mut second = None;
        let mut small = None;
        let w = std::task::Waker::noop();
        let epoch = hold.release_epoch();
        for (n, slot) in [(50, &mut first), (50, &mut second), (10, &mut small)] {
            assert!(!ledger.watch(epoch, n, slot, w, false, OwnUse::None));
        }
        assert!(hold.resize(90));
        assert!(ledger.reserve(1).is_none());
        let tiny = BudgetWait::attempt(small.as_deref(), || ledger.reserve(10)).unwrap();
        assert!(hold.resize(40));
        assert_eq!(budget.used(), 100);
        assert!(ledger.reserve(1).is_none());
        assert!(BudgetWait::attempt(second.as_deref(), || ledger.reserve(1)).is_none());
        assert!(!ledger.watch(
            hold.release_epoch(),
            50,
            &mut second,
            w,
            false,
            OwnUse::None
        ));
        // Abort the oldest offer before claiming it. Its successor owns
        // it before even a competing thread can observe a free byte.
        drop(first);
        assert!(ledger.reserve(1).is_none());
        let claim = BudgetWait::attempt(second.as_deref(), || ledger.reserve(42)).unwrap();
        assert_eq!(budget.used(), 92);
        drop((claim, small, second, tiny, hold));
        assert_eq!(budget.used(), 0);
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[test]
    fn z19_aging_ends_on_cancel_and_failed_claim_passes_room_on() {
        let ledger = Ledger::new(Some(100));
        let mut live = ledger.reserve(100).unwrap();
        let (mut big, mut a, mut b) = (None, None, None);
        let w = std::task::Waker::noop();
        for (n, s) in [(90, &mut big), (50, &mut a), (50, &mut b)] {
            assert!(!ledger.watch(live.release_epoch(), n, s, w, false, OwnUse::None));
        }
        assert!(live.resize(80));
        assert_eq!(ledger.optional_room(&ledger.lock()), 0);
        drop(big);
        assert!(live.resize(40));
        assert!(BudgetWait::attempt(a.as_deref(), || ledger.reserve(61)).is_none());
        assert!(ledger.reserve(11).is_none());
        let held = BudgetWait::attempt(b.as_deref(), || ledger.reserve(50)).unwrap();
        assert!(ledger.pressure());
        assert_eq!(ledger.optional_room(&ledger.lock()), 0);
        assert_eq!(ledger.write_funding().room(), 10);
        drop((live, held));
        assert_eq!(ledger.snapshot().used, 0);
    }

    #[test]
    fn pressure_edges_do_not_require_a_recipient() {
        let budget = MemoryBudget::new(Some(1));
        budget.on_pressure(None);
        drop(budget.0.reserve(1).unwrap());
        let state = budget.0.lock();
        assert_eq!(state.sequence, 2);
        assert!(state.host.as_ref().unwrap().recipient.is_none());
        assert!(state.policy.is_none());
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[test]
    fn z19_pressure_coalesces_and_does_not_block_reentrant_limits() {
        let budget = MemoryBudget::new(Some(100));
        let (tx, rx) = std::sync::mpsc::channel();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let wait = barrier.clone();
        let alias = budget.clone();
        budget.on_pressure(Some(Arc::new(move |event| {
            let _ = alias.used();
            tx.send(event).unwrap();
            if event.sequence == 1 {
                wait.wait();
            }
        })));
        assert!(budget.0.reserve(101).is_none());
        assert!(!budget.pressure());
        let held = budget.0.reserve(100).unwrap();
        assert_eq!(rx.recv().unwrap().sequence, 1);
        budget.set_limit(None);
        budget.set_limit(Some(100));
        drop(held);
        barrier.wait();
        let edge = rx.recv().unwrap();
        assert_eq!(
            (edge.sequence, edge.pressure, edge.limit, edge.used),
            (4, false, Some(100), 0)
        );
        assert_eq!(budget.0.lock().coalesced, 2);
        budget.on_pressure(None);
    }

    #[test]
    fn a_limit_meets_a_total_beyond_its_counter() {
        let ledger = Ledger::new(None);
        let most = ledger.reserve(u64::MAX).unwrap();
        let more = ledger.reserve(10).unwrap();
        for limit in [u64::MAX, 7] {
            ledger.set_limit(Some(limit));
            assert!(ledger.snapshot().pressure);
            assert!(ledger.reserve(1).is_none());
        }
        drop(more);
        assert!(ledger.reserve(1).is_none());
        drop(most);
        assert!(!ledger.snapshot().pressure);
        assert!(ledger.reserve(7).is_some());
        assert_eq!(ledger.snapshot().used, 0);
    }

    #[test]
    fn offers_never_hold_more_than_they_leave_free() {
        let budget = Ledger::new(Some(1000));
        let whole = |room| Some((10, room, ()));
        let plan = |room: u64| (room >= 30).then(|| (10, room.min(100) - 10, ()));
        let mut held = Vec::new();
        loop {
            let ledger = budget.session();
            let mut share = OfferShare::default();
            let Some(grant) = ledger.reserve_receive(Some(&mut share), plan) else {
                assert!(share.0.is_none());
                break;
            };
            held.push((grant, share));
            let used = budget.snapshot().used;
            assert!(used <= 1000 - used);
        }
        assert!(held.len() > 2);
        let used = budget.snapshot().used;
        // An identified carrier keeps its grant and leaves the sum.
        let (first, share) = held.remove(0);
        drop(share);
        assert_eq!(budget.snapshot().used, used);
        let offers: u64 = held.iter().map(|(_, s)| s.0.as_ref().unwrap().1).sum();
        assert_eq!(
            budget.lock().host.as_ref().unwrap().offers,
            u128::from(offers)
        );
        // A session is granted from all the room.
        let ledger = budget.session();
        assert!(ledger.reserve_receive(None, whole).is_none());
        let free = budget.snapshot().available().unwrap();
        let all = ledger.reserve_receive(None, |room| Some((0, room, ())));
        assert_eq!(all.unwrap().1.bytes(), free);
        drop((held, first));
        assert_eq!(budget.lock().host.as_ref().unwrap().offers, 0);
        assert_eq!(budget.snapshot().used, 0);
        // Without a limit nothing is held back.
        budget.set_limit(None);
        let mut share = OfferShare::default();
        let grant = budget
            .session()
            .reserve_receive(Some(&mut share), |room| Some((0, room / 2, ())));
        assert_eq!(grant.unwrap().1.bytes(), u64::MAX / 2);
    }

    #[test]
    fn a_draw_leaves_the_total_and_a_refund_restores_it_first() {
        let budget = Ledger::new(None);
        let ledger = budget.session();
        let shared = ledger.reserve(50).unwrap();
        ledger.set_own_size(100);
        ledger.set_limit(Some(0));
        assert!(ledger.reserve_growth(1).is_none());
        assert!(ledger.reserve_from(101, Funds::Own).is_none());
        let own = ledger.reserve_from(80, Funds::Own).unwrap();
        assert!(ledger.reserve_from(21, Funds::Own).is_none());
        assert!(budget.session().reserve_from(1, Funds::Own).is_none());
        assert_eq!(budget.snapshot().used, 50);
        drop(shared);
        assert_eq!(budget.snapshot().used, 50);
        let again = ledger.reserve_from(70, Funds::Own).unwrap();
        // Each grant is whole, from one of both.
        ledger.set_limit(Some(60));
        assert!(ledger.reserve_from(31, Funds::Own).is_none());
        let small = ledger.reserve_from(10, Funds::Own).unwrap();
        assert_eq!(budget.snapshot().used, 60);
        drop((own, again, small));
        assert_eq!(budget.snapshot().used, 0);
        assert_eq!(ledger.own_drawn(), 0);
    }

    #[test]
    fn a_cached_slot_never_costs_a_session_its_send_space() {
        let budget = Ledger::new(None);
        let (first, second) = (budget.session(), budget.session());
        first.set_own_size(4096);
        let live = crate::Chunk::from(vec![0; 64]);
        let _live = second.write_funding().fund_root(live.backing, 0).unwrap();
        budget.set_limit(Some(budget.snapshot().used));
        for _ in 0..100 {
            let data = crate::Chunk::from(vec![0; 1024]);
            let root = first
                .funding(Funds::Own)
                .fund_root(data.backing, 0)
                .unwrap();
            drop(root);
            assert_eq!(first.own_drawn(), 0);
        }
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[test]
    fn the_oldest_wait_keeps_the_send_space_it_needs() {
        let ledger = Ledger::new(Some(0)).session();
        ledger.set_own_size(100);
        let hold = ledger.reserve_from(60, Funds::Own).unwrap();
        let w = std::task::Waker::noop();
        let mut oldest = None;
        assert!(!ledger.watch(
            hold.release_epoch(),
            80,
            &mut oldest,
            w,
            false,
            OwnUse::Claim
        ));
        assert!(ledger.reserve_from(10, Funds::Own).is_none());
        drop(hold);
        assert!(ledger.reserve_from(30, Funds::Own).is_none());
        let kept =
            BudgetWait::attempt(oldest.as_deref(), || ledger.reserve_from(80, Funds::Own)).unwrap();
        assert!(ledger.reserve_from(20, Funds::Own).is_some());
        drop((kept, oldest));
        assert!(ledger.reserve_from(100, Funds::Own).is_some());
        // A wait that ends gives up its place and what was kept for it.
        let hold = ledger.reserve_from(60, Funds::Own).unwrap();
        for woken in [false, true] {
            let mut wait = None;
            let epoch = hold.release_epoch();
            assert!(!ledger.watch(epoch, 80, &mut wait, w, false, OwnUse::Claim) || woken);
            drop(wait);
            assert!(ledger.reserve_from(40, Funds::Own).is_some());
        }
        drop(hold);
        assert_eq!(ledger.snapshot().used, 0);
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[test]
    fn a_watch_that_does_not_fit_holds_back_no_claim() {
        let ledger = Ledger::new(Some(0)).session();
        ledger.set_own_size(100);
        let _hold = ledger.reserve_from(70, Funds::Own).unwrap();
        let rest = ledger.reserve_from(30, Funds::Own).unwrap();
        let w = std::task::Waker::noop();
        let (mut large, mut small, mut last) = (None, None, None);
        let epoch = rest.release_epoch();
        for (need, slot, own) in [
            (90, &mut large, OwnUse::Watch),
            (20, &mut small, OwnUse::Claim),
            (20, &mut last, OwnUse::Claim),
        ] {
            assert!(!ledger.watch(epoch, need, slot, w, false, own));
        }
        drop(rest);
        // The first claim has its 20 of the 30, and the second still waits.
        let take = |slot: &Option<Arc<BudgetWait>>| {
            let offered = {
                let state = ledger.lock();
                let owner = slot.as_deref().unwrap().owner(&ledger);
                state.waits.as_ref().unwrap().offered(owner)
            };
            offered.then(|| {
                BudgetWait::attempt(slot.as_deref(), || ledger.reserve_from(20, Funds::Own))
            })
        };
        assert!(take(&large).is_none() && take(&last).is_none());
        let kept = take(&small).unwrap().unwrap();
        assert!(take(&last).is_none());
        drop(kept);
        assert!(take(&last).unwrap().is_some());
    }

    #[test]
    fn the_budget_takes_over_what_is_drawn_once_it_has_the_room() {
        let budget = Ledger::new(Some(0));
        let ledger = budget.session();
        ledger.set_own_size(100);
        assert!(ledger.own_settled());
        for force in [false, true] {
            budget.set_limit(Some(0));
            let own = ledger.reserve_from(40, Funds::Own).unwrap();
            assert!(!ledger.own_settled());
            if force {
                ledger.take_over(true);
            } else {
                budget.set_limit(Some(39));
                assert!(!ledger.own_settled());
                budget.set_limit(Some(40));
            }
            assert!(ledger.own_settled());
            assert_eq!((budget.snapshot().used, ledger.session_cut().1), (40, 40));
            assert!(ledger.reserve_from(100, Funds::Own).is_some());
            drop(own);
            assert_eq!((budget.snapshot().used, ledger.session_cut().1), (0, 0));
        }
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[test]
    fn shared_memory_relief_skips_resumed_sessions_and_orders_by_size() {
        let budget = MemoryBudget::new(None);
        let (tx, rx) = std::sync::mpsc::channel();
        let mut live = Vec::new();
        for bytes in [32, 128, 64, 256] {
            let tx = tx.clone();
            let token = Arc::new(());
            budget.0.suspended(Suspended {
                size: Box::new(move || Some(bytes)),
                close: Box::new(move || tx.send(bytes).unwrap()),
                alive: Arc::downgrade(&token),
            });
            live.push(token);
        }
        live.pop();
        budget.set_limit(Some(0));
        for bytes in [128, 64, 32] {
            assert_eq!(rx.recv().unwrap(), bytes);
        }
    }

    #[test]
    fn a_limit_below_use_preserves_live_grants() {
        let ledger = Ledger::new(Some(900));
        let mut carrier = ledger.reserve(200).unwrap();
        let (receive, window, ()) = ledger
            .reserve_receive(None, |room| Some((100, room - 100, ())))
            .unwrap();
        assert_eq!(window.bytes(), 600);
        assert_eq!(receive.bytes(), 100);
        assert!(Arc::ptr_eq(&receive.ledger, &ledger));
        assert_eq!(ledger.snapshot().available(), Some(0));
        assert!(!carrier.resize(201));
        assert!(ledger.reserve_receive(None, |_| Some((0, 4, ()))).is_none());
        ledger.set_limit(Some(850));
        assert_eq!(ledger.snapshot().used, 900);
        assert_eq!(ledger.snapshot().limit, Some(850));
        assert_eq!(ledger.snapshot().available(), Some(0));
        assert!(carrier.resize(150));
        assert_eq!(ledger.snapshot().available(), Some(0));
        assert!(!carrier.resize(151));
        assert!(carrier.resize(100));
        assert_eq!(ledger.snapshot().available(), Some(50));
        drop((receive, window, carrier));
        assert_eq!(ledger.snapshot().used, 0);
    }

    #[test]
    fn pressure_uses_the_live_sum_and_three_quarter_hysteresis() {
        let ledger = Ledger::new(Some(100));
        let mut grant = ledger.reserve(100).unwrap();
        assert!(ledger.snapshot().pressure);
        assert!(grant.resize(75));
        assert!(ledger.snapshot().pressure);
        assert!(grant.resize(74));
        assert!(!ledger.snapshot().pressure);
        assert!(grant.resize(100));
        assert!(ledger.snapshot().pressure);
        ledger.set_limit(None);
        assert!(!ledger.snapshot().pressure);
    }

    #[test]
    fn competing_reservations_cannot_overcommit_a_domain() {
        let ledger = Ledger::new(Some(100));
        let entered = std::sync::Barrier::new(3);
        let attempted = std::sync::Barrier::new(3);
        std::thread::scope(|scope| {
            let reserve = || {
                entered.wait();
                let held = ledger.reserve(60);
                attempted.wait();
                held.is_some()
            };
            let left = scope.spawn(reserve);
            let right = scope.spawn(reserve);
            entered.wait();
            attempted.wait();
            assert_ne!(left.join().unwrap(), right.join().unwrap());
        });
        assert_eq!(ledger.snapshot().used, 0);
    }
    #[test]
    fn z19_fixed_hook_and_paid_subscription() {
        let budget = MemoryBudget::new(Some(1));
        budget.on_pressure(Some(Arc::new(|_| {})));
        budget.on_pressure(None);
        assert_eq!(budget.used(), 0);
        let mut cfg = crate::ListenerConfig {
            memory_budget: Some(budget.clone()),
            ..crate::ListenerConfig::default()
        };
        assert!(matches!(cfg.events(8), Err(ReserveError::Impossible)));
        assert!(cfg.logger.is_none());
        budget.set_limit(None);
        let events = cfg.events(8).unwrap();
        assert!(budget.used() > 0);
        events.close();
        assert_eq!(budget.used(), 0);
    }
}
