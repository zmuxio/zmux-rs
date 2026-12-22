use crate::atomic::AtomicU64;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::watch;

use crate::driver::cache::Key;

use super::{ControllerBlock, ControllerError, ControllerLimits, lock};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::driver) struct Demand {
    pub(in crate::driver) opener: bool,
    pub(in crate::driver) cleanup: usize,
}

struct State {
    pending: VecDeque<(u64, Option<Demand>)>,
    openers: usize,
    cleanup: usize,
    closed: bool,
    /// A fixture holds every grant (feature `test-hooks`).
    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    grants_held: bool,
}

pub(in crate::driver) struct Domain {
    limits: ControllerLimits,
    next: AtomicU64,
    state: Mutex<State>,
    changed: watch::Sender<()>,
}

impl Domain {
    pub(in crate::driver) fn new(limits: ControllerLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            next: AtomicU64::new(0),
            state: Mutex::new(State {
                pending: VecDeque::new(),
                openers: 0,
                cleanup: 0,
                closed: false,
                #[cfg(all(feature = "test-hooks", feature = "tokio"))]
                grants_held: false,
            }),
            changed: watch::Sender::new(()),
        })
    }

    pub(in crate::driver) fn owner(self: &Arc<Self>) -> Owner {
        Owner {
            domain: self.clone(),
            id: self.next.fetch_add(1, Ordering::Relaxed),
            starts: StartOpportunities::default(),
            usage: Arc::default(),
        }
    }

    pub(in crate::driver) fn subscribe(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    pub(in crate::driver) fn usage(&self) -> (usize, usize) {
        let state = lock(&self.state);
        (state.openers, state.cleanup)
    }

    pub(in crate::driver) fn idle(&self) -> bool {
        let state = lock(&self.state);
        state.openers == 0 && state.cleanup == 0 && state.pending.is_empty()
    }

    pub(in crate::driver) fn released(&self) -> bool {
        let state = lock(&self.state);
        state.closed && state.openers == 0 && state.cleanup == 0
    }

    pub(in crate::driver) fn close(&self) {
        let mut state = lock(&self.state);
        state.closed = true;
        state.pending.clear();
        self.changed.send_replace(());
    }

    /// Holds (`true`) or releases every grant of the domain: held, a ready
    /// owner keeps its queue position and waits as for shared permits.
    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(in crate::driver) fn fixture_hold_grants(&self, held: bool) {
        lock(&self.state).grants_held = held;
        self.changed.send_replace(());
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(in crate::driver) fn fixture_view(&self) -> DomainView {
        let state = lock(&self.state);
        DomainView {
            limits: self.limits.clone(),
            pending_owners: state.pending.len(),
            openers: state.openers,
            cleanup: state.cleanup,
        }
    }

    fn release(&self, bill: &Usage, opener: bool, cleanup: usize) {
        let mut state = lock(&self.state);
        state.openers -= usize::from(opener);
        state.cleanup -= cleanup;
        bill.openers
            .fetch_sub(usize::from(opener), Ordering::Relaxed);
        bill.cleanup.fetch_sub(cleanup, Ordering::Relaxed);
        self.changed.send_replace(());
    }
}

/// The start opportunities of one demand owner. It names
/// them and never deduplicates: the key's cache entry counts each blocked
/// start once per (key, demand identity, opportunity, slot). An opportunity
/// ends when the target revision changes, the demand is satisfied, the
/// key's start happens, or the key's recovery demand is withdrawn; a change
/// of the missing directions alone keeps it.
#[derive(Clone, Default)]
pub(in crate::driver) struct StartOpportunities(Arc<Mutex<Opportunities>>);

#[derive(Default)]
struct Opportunities {
    /// The demand identity in the cache's counter; a takeover keeps it.
    identity: Arc<()>,
    epoch: u64,
    started: BTreeMap<Key, u64>,
    plan: Option<u64>,
    /// The keys the demand's recovery holds now: a direction it still
    /// needs. Not handed over: the successor's demand holds its own.
    recovery: std::collections::BTreeSet<Key>,
}

/// One start opportunity of a demand owner on a key. `slot` tells apart
/// the starts of one opportunity that wait at once (the further starts of
/// an affinity quota behind its attempt); 0 otherwise.
#[derive(Clone, Debug)]
pub(in crate::driver) struct StartOpportunity {
    pub(in crate::driver) identity: Weak<()>,
    pub(in crate::driver) epoch: u64,
    pub(in crate::driver) started: u64,
    pub(in crate::driver) slot: u64,
    /// The demand's recovery holds the key (a recovery start may count).
    pub(in crate::driver) recovery_held: bool,
}

impl StartOpportunities {
    pub(in crate::driver) fn opportunity(&self, key: &Key, slot: u64) -> StartOpportunity {
        let state = lock(&self.0);
        StartOpportunity {
            identity: Arc::downgrade(&state.identity),
            epoch: state.epoch,
            started: state.started.get(key).copied().unwrap_or(0),
            slot,
            recovery_held: state.recovery.contains(key),
        }
    }

    /// The target revision of the next choice: a new one opens new
    /// opportunities.
    pub(in crate::driver) fn prepare(&self, revision: u64) {
        let mut state = lock(&self.0);
        if state.plan != Some(revision) {
            state.plan = Some(revision);
            state.epoch += 1;
            state.started.clear();
        }
    }

    /// The demand is satisfied: its opportunities end.
    pub(in crate::driver) fn end(&self) {
        let mut state = lock(&self.0);
        state.epoch += 1;
        state.started.clear();
    }

    /// The key's start happened, or its recovery demand was withdrawn: its
    /// next blocked start is a new opportunity.
    pub(in crate::driver) fn started(&self, key: &Key) {
        *lock(&self.0).started.entry(key.clone()).or_default() += 1;
    }

    /// The demand's recovery holds `key` (`true`) or withdrew it; a
    /// withdrawal ends the key's opportunity.
    pub(in crate::driver) fn hold_recovery(&self, key: &Key, held: bool) {
        let mut state = lock(&self.0);
        if held {
            state.recovery.insert(key.clone());
        } else if state.recovery.remove(key) {
            *state.started.entry(key.clone()).or_default() += 1;
        }
    }

    /// A binding commit that keeps the target's groups and replace policy
    /// hands the demand's identity, epoch and start counts, ordinary and
    /// recovery alike, to its successor: no new opportunity opens at the
    /// cut.
    pub(in crate::driver) fn inherit(&self, previous: &Self) {
        let old = lock(&previous.0);
        let mut state = lock(&self.0);
        state.identity = old.identity.clone();
        state.epoch = old.epoch;
        state.started = old.started.clone();
        state.plan = old.plan;
    }
}

#[derive(Default)]
struct Usage {
    openers: AtomicUsize,
    cleanup: AtomicUsize,
}

pub(in crate::driver) struct Owner {
    domain: Arc<Domain>,
    id: u64,
    pub(in crate::driver) starts: StartOpportunities,
    usage: Arc<Usage>,
}

impl Owner {
    #[cfg(all(test, feature = "tokio"))]
    pub(in crate::driver) fn is_pending(&self) -> bool {
        lock(&self.domain.state)
            .pending
            .iter()
            .any(|(id, _)| *id == self.id)
    }

    pub(in crate::driver) fn usage(&self) -> (usize, usize) {
        let _state = lock(&self.domain.state);
        (
            self.usage.openers.load(Ordering::Relaxed),
            self.usage.cleanup.load(Ordering::Relaxed),
        )
    }

    pub(in crate::driver) fn subscribe(&self) -> watch::Receiver<()> {
        self.domain.subscribe()
    }

    pub(in crate::driver) fn enqueue(&self) -> Result<(), ControllerError> {
        self.ensure_pending(&mut lock(&self.domain.state))
            .map(|_| ())
    }

    fn ensure_pending(&self, state: &mut State) -> Result<usize, ControllerError> {
        if state.closed {
            return Err(ControllerError::Closed);
        }
        if let Some(index) = state.pending.iter().position(|(id, _)| *id == self.id) {
            return Ok(index);
        }
        let index = state.pending.len();
        if index == self.domain.limits.pending_owners.get() {
            return Err(ControllerError::QueueFull);
        }
        state.pending.push_back((self.id, None));
        Ok(index)
    }

    pub(in crate::driver) fn blocked(&self) {
        let mut state = lock(&self.domain.state);
        if let Some(index) = state.pending.iter().position(|(id, _)| *id == self.id)
            && state.pending[index].1.is_some()
        {
            state.pending.remove(index);
            state.pending.push_back((self.id, None));
            self.domain.changed.send_replace(());
        }
    }

    pub(in crate::driver) fn withdraw(&self) {
        let mut state = lock(&self.domain.state);
        if let Some(index) = state.pending.iter().position(|(id, _)| *id == self.id) {
            state.pending.remove(index);
            self.domain.changed.send_replace(());
        }
    }

    pub(in crate::driver) fn grant(
        &self,
        demand: Demand,
        keep_pending: bool,
    ) -> Result<Grant, ControllerBlock> {
        self.grant_with(demand, keep_pending, || Ok(()))
            .map(|(grant, ())| grant)
    }

    pub(in crate::driver) fn grant_with<T>(
        &self,
        demand: Demand,
        keep_pending: bool,
        admit: impl FnOnce() -> Result<T, ControllerBlock>,
    ) -> Result<(Grant, T), ControllerBlock> {
        let mut state = lock(&self.domain.state);
        if state.closed {
            return Err(ControllerBlock::OwnerClosed);
        }
        if demand.cleanup > self.domain.limits.cleanup_attachments.get() {
            return Err(ControllerBlock::Cleanup);
        }
        let index = self
            .ensure_pending(&mut state)
            .map_err(|error| ControllerBlock::from_owner(&error))?;
        let openers = self.domain.limits.concurrent_openers.get() - state.openers;
        let cleanup = self.domain.limits.cleanup_attachments.get() - state.cleanup;
        if state.pending[index].1.replace(demand) != Some(demand) {
            self.domain.changed.send_replace(());
        }
        #[cfg(all(feature = "test-hooks", feature = "tokio"))]
        if state.grants_held {
            return Err(if demand.opener {
                ControllerBlock::Execution
            } else {
                ControllerBlock::Cleanup
            });
        }
        if demand.opener && openers == 0 {
            return Err(ControllerBlock::Execution);
        }
        if demand.cleanup > cleanup {
            return Err(ControllerBlock::Cleanup);
        }
        let (mut opener_priority, mut cleanup_priority) = (false, false);
        for (_, earlier) in state.pending.iter().take(index) {
            if let Some(earlier) = earlier
                && !(earlier.opener && opener_priority || earlier.cleanup != 0 && cleanup_priority)
            {
                opener_priority |= earlier.opener;
                cleanup_priority |= earlier.cleanup != 0;
            }
        }
        if demand.cleanup != 0 && cleanup_priority {
            return Err(ControllerBlock::Cleanup);
        }
        if demand.opener && opener_priority {
            return Err(ControllerBlock::Execution);
        }
        let admitted = admit()?;
        state.pending.remove(index);
        if keep_pending {
            state.pending.push_back((self.id, None));
        }
        state.openers += usize::from(demand.opener);
        state.cleanup += demand.cleanup;
        self.usage
            .openers
            .fetch_add(usize::from(demand.opener), Ordering::Relaxed);
        self.usage
            .cleanup
            .fetch_add(demand.cleanup, Ordering::Relaxed);
        self.domain.changed.send_replace(());
        Ok((
            Grant {
                opener: demand
                    .opener
                    .then(|| Permit::new(&self.domain, &self.usage, true, 0)),
                cleanup: Permit::new(&self.domain, &self.usage, false, demand.cleanup),
            },
            admitted,
        ))
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.withdraw();
    }
}

/// A controller domain's resolved limits, queue and charged permits at one
/// observation (feature `test-hooks`).
#[cfg(all(feature = "test-hooks", feature = "tokio"))]
#[derive(Debug, Clone)]
pub struct DomainView {
    /// Resolved limits.
    pub limits: ControllerLimits,
    /// Pending ready or blocked owner entries.
    pub pending_owners: usize,
    /// Opener slots charged to executing host calls.
    pub openers: usize,
    /// Charged attachment cleanup permits.
    pub cleanup: usize,
}

/// One owner entry of a controller domain's queue that takes opener and
/// cleanup permits as one grant, for arbitration fixtures (feature
/// `test-hooks`). Dropping it releases its permits and its entry.
#[cfg(all(feature = "test-hooks", feature = "tokio"))]
pub struct PermitProbe {
    owner: Owner,
    grant: Option<Grant>,
}

#[cfg(all(feature = "test-hooks", feature = "tokio"))]
impl std::fmt::Debug for PermitProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PermitProbe")
            .field("owner", &self.owner.id)
            .field("held", &self.grant.is_some())
            .finish()
    }
}

#[cfg(all(feature = "test-hooks", feature = "tokio"))]
impl PermitProbe {
    pub(in crate::driver) fn new(domain: &Arc<Domain>) -> Self {
        Self {
            owner: domain.owner(),
            grant: None,
        }
    }

    /// Requests the permits at this owner's queue position.
    ///
    /// # Errors
    ///
    /// The permit class the domain cannot grant yet. The owner keeps its
    /// queue position and demand.
    pub fn request(&mut self, opener: bool, cleanup: usize) -> Result<(), ControllerBlock> {
        let grant = self.owner.grant(Demand { opener, cleanup }, false)?;
        self.grant = Some(grant);
        Ok(())
    }

    /// Releases the held permits and withdraws the pending demand. Returns
    /// whether permits were held.
    pub fn release(&mut self) -> bool {
        let held = self.grant.take().is_some();
        self.owner.withdraw();
        held
    }

    /// Whether the probe holds granted permits.
    #[must_use]
    pub fn held(&self) -> bool {
        self.grant.is_some()
    }
}

pub(in crate::driver) struct Grant {
    pub(in crate::driver) opener: Option<Permit>,
    pub(in crate::driver) cleanup: Permit,
}

impl Grant {
    pub(in crate::driver) fn reserve_opener<D: crate::driver::handle::Driver>(
        self,
        opener: crate::driver::capacity_change::CarrierOpenerFor<D::Carrier>,
    ) -> (
        crate::driver::capacity_change::CarrierOpenerFor<D::Carrier>,
        Vec<CleanupObserver>,
    ) {
        let Grant {
            opener: execution,
            mut cleanup,
        } = self;
        let slots: Vec<CleanupSlot> = std::iter::from_fn(|| cleanup.split())
            .map(|permit| Arc::new(Mutex::new(Some(permit))))
            .collect();
        let observed = slots.iter().map(Arc::downgrade).collect();
        let reserved = Mutex::new(Some((execution, slots)));
        let wrapped = crate::driver::capacity_change::CarrierOpenerFor::new(move |request| {
            let reserved = lock(&reserved).take().expect("one controller attempt");
            let opener = opener.clone();
            async move {
                let (execution, slots) = reserved;
                let mut result = opener.open(request).await;
                drop(execution);
                for (io, slot) in result.carriers.iter_mut().zip(slots) {
                    D::hold_cleanup(io, slot);
                }
                result
            }
        });
        (wrapped, observed)
    }
}

pub(in crate::driver) struct Permit {
    domain: Arc<Domain>,
    bill: Arc<Usage>,
    opener: bool,
    cleanup: usize,
}

impl Permit {
    fn new(domain: &Arc<Domain>, bill: &Arc<Usage>, opener: bool, cleanup: usize) -> Self {
        Self {
            domain: domain.clone(),
            bill: bill.clone(),
            opener,
            cleanup,
        }
    }

    pub(in crate::driver) fn split(&mut self) -> Option<Self> {
        if self.cleanup == 0 {
            return None;
        }
        self.cleanup -= 1;
        Some(Self::new(&self.domain, &self.bill, false, 1))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if self.opener || self.cleanup != 0 {
            self.domain.release(&self.bill, self.opener, self.cleanup);
        }
    }
}

type CleanupSlot = Arc<Mutex<Option<Permit>>>;
pub(in crate::driver) type CleanupObserver = Weak<Mutex<Option<Permit>>>;

pub(in crate::driver) fn confirm(slot: &CleanupObserver) {
    if let Some(slot) = slot.upgrade() {
        lock(&slot).take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SINGLE: Demand = Demand {
        opener: true,
        cleanup: 1,
    };
    const SPLIT: Demand = Demand {
        opener: true,
        cleanup: 2,
    };

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn controller_queue_is_bounded_and_coalesces() {
        let options = crate::control::ControllerOptions::new("controller-test-queue", Vec::new());
        let controller = crate::control::SessionController::new(options).unwrap();
        let domain = &controller.0.domain;
        let owners = (0..64).map(|_| domain.owner()).collect::<Vec<_>>();
        for owner in &owners {
            owner.enqueue().unwrap();
        }
        owners[0].enqueue().unwrap();
        assert!(matches!(
            controller
                .open(
                    crate::Config::default(),
                    super::super::SessionTarget::default()
                )
                .await,
            Err(ControllerError::QueueFull)
        ));
        owners[0].withdraw();
        let extra = domain.owner();
        extra.enqueue().unwrap();
        assert!(matches!(
            owners[0].enqueue(),
            Err(ControllerError::QueueFull)
        ));
    }

    #[test]
    fn controller_execution_and_cleanup_have_independent_limits() {
        let domain = Domain::new(ControllerLimits::default());
        let owners = (0..6).map(|_| domain.owner()).collect::<Vec<_>>();
        let mut running = owners
            .iter()
            .take(4)
            .map(|owner| owner.grant(SPLIT, false).unwrap())
            .collect::<Vec<_>>();
        assert!(matches!(
            owners[4].grant(SINGLE, false),
            Err(ControllerBlock::Execution)
        ));
        drop(running[0].opener.take());
        assert!(matches!(
            owners[4].grant(SINGLE, false),
            Err(ControllerBlock::Cleanup)
        ));
        drop(running[0].cleanup.split());
        let _next = owners[4].grant(SINGLE, false).unwrap();
        assert!(matches!(
            owners[5].grant(SINGLE, false),
            Err(ControllerBlock::Execution)
        ));
    }

    #[test]
    fn controller_accumulates_contested_cleanup_for_split() {
        let domain = Domain::new(ControllerLimits::default());
        let retiring = domain.owner();
        let mut cleanup = retiring
            .grant(
                Demand {
                    opener: false,
                    cleanup: 8,
                },
                false,
            )
            .unwrap()
            .cleanup;
        let split = domain.owner();
        let single = domain.owner();
        split.enqueue().unwrap();
        single.enqueue().unwrap();
        assert!(matches!(
            split.grant(SPLIT, false),
            Err(ControllerBlock::Cleanup)
        ));
        drop(cleanup.split());
        assert!(matches!(
            single.grant(SINGLE, false),
            Err(ControllerBlock::Cleanup)
        ));
        drop(cleanup.split());
        let _split = split.grant(SPLIT, false).unwrap();
        assert!(matches!(
            single.grant(SINGLE, false),
            Err(ControllerBlock::Cleanup)
        ));
    }

    #[test]
    fn a_waiting_opener_keeps_its_cleanup_class() {
        let domain = Domain::new(ControllerLimits::default());
        let opener_only = Demand {
            opener: true,
            cleanup: 0,
        };
        let cleanup_only = Demand {
            opener: false,
            cleanup: 1,
        };
        let mut occupied = (0..4)
            .map(|_| domain.owner().grant(opener_only, false).unwrap())
            .collect::<Vec<_>>();
        let first = domain.owner();
        let later = domain.owner();
        assert!(matches!(
            first.grant(SINGLE, false),
            Err(ControllerBlock::Execution)
        ));
        assert!(matches!(
            later.grant(cleanup_only, false),
            Err(ControllerBlock::Cleanup)
        ));
        drop(occupied[0].opener.take());
        let _grant = first.grant(SINGLE, false).unwrap();
        assert!(later.grant(cleanup_only, false).is_ok());
        domain.close();
        assert!(matches!(
            later.grant(cleanup_only, false),
            Err(ControllerBlock::OwnerClosed)
        ));
    }
}

#[cfg(test)]
#[test]
fn a_handed_over_opportunity_keeps_its_identity_epoch_and_starts() {
    let first = Domain::new(ControllerLimits::default()).owner();
    let next = Domain::new(ControllerLimits::default()).owner();
    let key = (
        "shared".into(),
        crate::CarrierKind::Streaming,
        String::new(),
    );
    first.starts.prepare(1);
    first.starts.started(&key);
    let before = first.starts.opportunity(&key, 0);
    next.starts.inherit(&first.starts);
    let after = next.starts.opportunity(&key, 0);
    assert!(before.identity.ptr_eq(&after.identity));
    assert_eq!((before.epoch, before.started), (after.epoch, after.started));
    // The same revision opens nothing new; a new one does.
    next.starts.prepare(1);
    assert_eq!(next.starts.opportunity(&key, 0).epoch, after.epoch);
    next.starts.prepare(2);
    assert_ne!(next.starts.opportunity(&key, 0).epoch, after.epoch);
}
