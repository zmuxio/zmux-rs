use crate::atomic::AtomicU64;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use tokio::sync::watch;

use crate::driver::cache::{AttemptStart, Key};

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
    /// Overdue attempts that had half of their time, the longest first.
    silent: Vec<Silent>,
    /// The last one stopped for its permits.
    yielding: Option<(Weak<()>, Instant)>,
    /// A fixture holds every grant (feature `test-hooks`).
    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    grants_held: bool,
}

/// An overdue attempt whose permits others may have.
struct Silent {
    attempt: AttemptStart,
    permits: Weak<()>,
    deadline: Instant,
}

/// The permits that an attempt takes of its domain.
#[derive(Clone)]
pub(in crate::driver) struct Work {
    domain: Arc<Domain>,
    /// Alive while the domain has not got all of them back.
    permits: Weak<()>,
}

impl Work {
    /// Offers the permits of `attempt`, which ends at `deadline`, to a
    /// recovery or an open that lacks them.
    pub(in crate::driver) fn offer(&self, attempt: AttemptStart, deadline: Instant) {
        let mut state = lock(&self.domain.state);
        if !attempt.in_progress() {
            return;
        }
        state.silent.push(Silent {
            attempt,
            permits: self.permits.clone(),
            deadline,
        });
        self.domain.changed.send_replace(());
    }

    /// The attempt ended.
    pub(in crate::driver) fn withdraw(&self, attempt: &AttemptStart) {
        let mut state = lock(&self.domain.state);
        state.silent.retain(|silent| !silent.attempt.same(attempt));
    }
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
                silent: Vec::new(),
                yielding: None,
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
        state.silent.clear();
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

    /// Stops the overdue attempt that has waited the longest, so that its
    /// permits go to a recovery or an open that lacks them. Each has had half
    /// of its time: dials that only became slower than usual still succeed.
    /// One is stopped at a time: the next only once the permits of the one
    /// before are back, or its deadline has passed without.
    pub(in crate::driver) fn stop_silent(&self, now: Instant) {
        let mut state = lock(&self.state);
        let yielding = state.yielding.as_ref();
        if yielding.is_some_and(|(permits, end)| permits.strong_count() != 0 && now < *end) {
            return;
        }
        while !state.silent.is_empty() {
            let silent = state.silent.remove(0);
            if silent.attempt.stop() {
                state.yielding = Some((silent.permits, silent.deadline));
                return;
            }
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
/// start once per (key, demand identity, opportunity, slot). All
/// opportunities end when the target revision changes or the demand is
/// satisfied. The one on a key also ends when the key's start happens or its
/// recovery demand is withdrawn: the key's entry then forgets it, so the
/// demand keeps no count per key. A change of the missing directions alone
/// keeps it.
#[derive(Clone, Default)]
pub(in crate::driver) struct StartOpportunities(Arc<Mutex<Opportunities>>);

#[derive(Default)]
struct Opportunities {
    /// The demand identity in the cache's counter; a takeover hands it on.
    identity: Arc<()>,
    epoch: u64,
    plan: Option<u64>,
    /// The keys the demand's recovery holds now: a direction it still
    /// needs. Not handed over: the successor's demand holds its own.
    recovery: std::collections::BTreeSet<Key>,
}

/// One start opportunity of a demand owner. `slot` tells apart
/// the starts of one opportunity that wait at once (the further starts of
/// an affinity quota behind its attempt); 0 otherwise.
#[derive(Clone, Debug)]
pub(in crate::driver) struct StartOpportunity {
    pub(in crate::driver) identity: Weak<()>,
    pub(in crate::driver) epoch: u64,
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
        }
    }

    /// The demand is satisfied: its opportunities end.
    pub(in crate::driver) fn end(&self) {
        lock(&self.0).epoch += 1;
    }

    /// The demand identity in the cache's counter.
    pub(in crate::driver) fn identity(&self) -> Weak<()> {
        Arc::downgrade(&lock(&self.0).identity)
    }

    /// The demand's recovery holds `key` (`true`) or withdrew it.
    pub(in crate::driver) fn hold_recovery(&self, key: &Key, held: bool) {
        let mut state = lock(&self.0);
        if held {
            state.recovery.insert(key.clone());
        } else {
            state.recovery.remove(key);
        }
    }

    /// A binding commit that keeps the target's groups and replace policy
    /// hands the demand's identity and epoch, ordinary and recovery alike,
    /// to its successor: no new opportunity opens at the cut. The
    /// predecessor goes on under a new identity.
    pub(in crate::driver) fn inherit(&self, previous: &Self) {
        let mut old = lock(&previous.0);
        let mut state = lock(&self.0);
        state.identity = std::mem::take(&mut old.identity);
        state.epoch = old.epoch;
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

    /// See [`Domain::stop_silent`].
    pub(in crate::driver) fn stop_silent(&self, now: Instant) {
        self.domain.stop_silent(now);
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
        let all = Arc::new(());
        let permit =
            |opener, cleanup| Permit::new(&self.domain, &self.usage, Some(&all), opener, cleanup);
        Ok((
            Grant {
                opener: demand.opener.then(|| permit(true, 0)),
                cleanup: permit(false, demand.cleanup),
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
    pub(in crate::driver) fn work(&self) -> Work {
        Work {
            domain: self.cleanup.domain.clone(),
            permits: self
                .cleanup
                .all
                .as_ref()
                .map(Arc::downgrade)
                .unwrap_or_default(),
        }
    }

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
        let until_return = opener.runs_until_return();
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
        (wrapped.wrapping(until_return), observed)
    }
}

pub(in crate::driver) struct Permit {
    domain: Arc<Domain>,
    bill: Arc<Usage>,
    /// Shared by the permits of one grant; gone before they are back.
    all: Option<Arc<()>>,
    opener: bool,
    cleanup: usize,
}

impl Permit {
    fn new(
        domain: &Arc<Domain>,
        bill: &Arc<Usage>,
        all: Option<&Arc<()>>,
        opener: bool,
        cleanup: usize,
    ) -> Self {
        Self {
            all: all.cloned(),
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
        Some(Self::new(
            &self.domain,
            &self.bill,
            self.all.as_ref(),
            false,
            1,
        ))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.all = None;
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
fn a_handed_over_opportunity_keeps_its_identity_and_epoch() {
    let first = Domain::new(ControllerLimits::default()).owner();
    let next = Domain::new(ControllerLimits::default()).owner();
    let key = (
        "shared".into(),
        crate::CarrierKind::Streaming,
        String::new(),
    );
    first.starts.prepare(1);
    let before = first.starts.opportunity(&key, 0);
    next.starts.inherit(&first.starts);
    let after = next.starts.opportunity(&key, 0);
    assert!(before.identity.ptr_eq(&after.identity));
    assert_eq!(before.epoch, after.epoch);
    assert!(!first.starts.identity().ptr_eq(&after.identity));
    // The same revision opens nothing new; a new one does.
    next.starts.prepare(1);
    assert_eq!(next.starts.opportunity(&key, 0).epoch, after.epoch);
    next.starts.prepare(2);
    assert_ne!(next.starts.opportunity(&key, 0).epoch, after.epoch);
}
