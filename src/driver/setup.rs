//! Ownership of a listener admission. A `Slot` is a lookup key in `ListenerCore`.
//! Only Reservation owns the right to return it. Neither Reservation nor Setup is Clone.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use super::attachment::Attachment;
use crate::atomic::AtomicU64;
use crate::proto::listener::{
    AdmissionStats, CarrierId, Entered, ListenerCore, ListenerLimits, ListenerStats, Slot,
};
use std::sync::atomic::Ordering::Relaxed;

/// Outcome counters common to all listener runtimes.
#[derive(Default)]
pub(super) struct ListenerCounts {
    pub(super) sessions: AtomicU64,
    pub(super) joins: AtomicU64,
    pub(super) setup_failures: AtomicU64,
    pub(super) rejected: AtomicU64,
    pub(super) refused: AtomicU64,
    pub(super) timed_out: AtomicU64,
    peak_pending: AtomicU64,
}

impl ListenerCounts {
    /// Takes a slot and records the resulting occupancy under the listener lock.
    pub(super) fn enter(&self, core: &mut ListenerCore, source: u64) -> Entered {
        let entered = core.enter(source);
        if matches!(entered, Entered::Taken { .. }) {
            let held = core.slot_count() as u64;
            // All writes are serialized by the listener lock; stats only reads.
            if held > self.peak_pending.load(Relaxed) {
                self.peak_pending.store(held, Relaxed);
            }
        }
        entered
    }

    pub(super) fn snapshot(&self, admission: AdmissionStats) -> ListenerStats {
        ListenerStats {
            sessions: self.sessions.load(Relaxed),
            joins: self.joins.load(Relaxed),
            setup_failures: self.setup_failures.load(Relaxed),
            rejected: self.rejected.load(Relaxed),
            refused: self.refused.load(Relaxed),
            timed_out: self.timed_out.load(Relaxed),
            peak_pending: self.peak_pending.load(Relaxed),
            admission,
        }
    }
}

#[derive(Default)]
pub(super) struct AdmissionCounts {
    accepted: AtomicU64,
    fallback: AtomicU64,
    takeover: AtomicU64,
    stalled: AtomicU64,
    closed: AtomicU64,
    too_large: AtomicU64,
    peek_timed_out: AtomicU64,
    handshake_failed: AtomicU64,
    variants: Mutex<AdmissionVariants>,
}

/// The outcome of a carrier's admission, counted once
/// ([`AdmissionStats`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    Accepted,
    Fallback,
    Takeover,
    Stalled,
    Closed,
    TooLarge,
    PeekTimedOut,
    HandshakeFailed,
}

impl AdmissionCounts {
    /// Counts an outcome, and the verdict of a labelled decision.
    pub(super) fn count(&self, outcome: Outcome, variant: Option<&Arc<str>>) {
        let total = match outcome {
            Outcome::Accepted => &self.accepted,
            Outcome::Fallback => &self.fallback,
            Outcome::Takeover => &self.takeover,
            Outcome::Stalled => &self.stalled,
            Outcome::Closed => &self.closed,
            Outcome::TooLarge => &self.too_large,
            Outcome::PeekTimedOut => &self.peek_timed_out,
            Outcome::HandshakeFailed => &self.handshake_failed,
        };
        total.fetch_add(1, Relaxed);
        match outcome {
            Outcome::Accepted => self.count_variant(variant, |v| v.accepted += 1),
            Outcome::Fallback => self.count_variant(variant, |v| v.fallback += 1),
            Outcome::Takeover => self.count_variant(variant, |v| v.takeover += 1),
            Outcome::Stalled => self.count_variant(variant, |v| v.stalled += 1),
            Outcome::Closed => self.count_variant(variant, |v| v.closed += 1),
            _ => {}
        }
    }

    pub(super) fn snapshot(&self) -> AdmissionStats {
        AdmissionStats {
            accepted: self.accepted.load(Relaxed),
            fallback: self.fallback.load(Relaxed),
            takeover: self.takeover.load(Relaxed),
            stalled: self.stalled.load(Relaxed),
            closed: self.closed.load(Relaxed),
            too_large: self.too_large.load(Relaxed),
            peek_timed_out: self.peek_timed_out.load(Relaxed),
            handshake_failed: self.handshake_failed.load(Relaxed),
        }
    }

    pub(super) fn variants(&self) -> AdmissionVariants {
        self.variants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn count_variant(&self, variant: Option<&Arc<str>>, bump: impl FnOnce(&mut VariantStats)) {
        if let Some(v) = variant {
            let mut m = self.variants.lock().unwrap_or_else(PoisonError::into_inner);
            bump(m.variants.entry(v.clone()).or_default());
        }
    }
}

/// The admission's verdicts on the carriers it labelled
/// ([`crate::AdmissionDecision::variant`]), per label; they count in the totals of
/// [`AdmissionStats`] as well.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct VariantStats {
    /// Accepted.
    pub accepted: u64,
    /// To the fallback target.
    pub fallback: u64,
    /// Carriers handed to the byte-stream target by Takeover, counted at dispatch.
    pub takeover: u64,
    /// Stalled.
    pub stalled: u64,
    /// Closed at once.
    pub closed: u64,
}

/// The admission's verdicts per label (`Listener::variant_stats`), a copy.
/// Labels are supplied by the host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AdmissionVariants {
    /// Verdict counts for each label.
    pub variants: HashMap<Arc<str>, VariantStats>,
}

/// What the listener's admission decided on an HTTP request taken as a
/// carrier (`Entry::decide_upgrade` of either driver, and
/// `Entry::decide_request` of the tokio one). A request sent to fallback is
/// handled by its adapter. A takeover delivers its carrier to the listener's
/// fallback.
#[derive(PartialEq, Eq)]
#[non_exhaustive]
pub enum Admit {
    /// Accepted: the prefix bytes of the body after those the decision
    /// removed, to be given back in front of the carrier
    /// (`PipeIo::with_prefix`; none on a head), which then goes to the
    /// listener.
    Accept(Vec<u8>),
    /// An upgrade's head deferred the decision to its carrier: complete the
    /// upgrade and hand the carrier on, which is decided on its first bytes.
    Defer,
    /// To the adapter's HTTP fallback, every byte of the body read
    /// replayed in front (none on a head).
    Fallback(Vec<u8>),
    /// An explicit carrier takeover by the listener's byte-stream target:
    /// answer it as an accepted carrier (the response head), make its
    /// carrier (request body in, response body out for a bidirectional
    /// one) and hand it, these bytes replayed in front of the body, to
    /// `Entry::take_over`. Without a listener's fallback the verdict is
    /// [`Admit::Stall`].
    TakeOver(Vec<u8>),
    /// Stall it (`Entry::stall`), then end it without a response.
    Stall,
    /// End it at once.
    Close,
}

impl std::fmt::Debug for Admit {
    /// Of the bytes only their number: they may hold a credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (name, bytes) = match self {
            Self::Accept(bytes) => ("Accept", bytes),
            Self::Fallback(bytes) => ("Fallback", bytes),
            Self::TakeOver(bytes) => ("TakeOver", bytes),
            Self::Defer => return f.write_str("Defer"),
            Self::Stall => return f.write_str("Stall"),
            Self::Close => return f.write_str("Close"),
        };
        f.debug_tuple(name).field(&bytes.len()).finish()
    }
}

/// How long an admission stalls the source `source`: a point of its stall
/// interval that only the source and the listener's `key` choose.
pub(super) fn stall_duration(
    admission: &crate::Admission,
    key: &crate::util::HmacSha256,
    source: u64,
) -> Duration {
    let (min, max) = admission.stall_interval();
    let mac = key.mac(&[&source.to_be_bytes()]);
    let mut v = [0u8; 16];
    v.copy_from_slice(&mac[..16]);
    let span = max.saturating_sub(min).as_nanos() + 1;
    let off = u64::try_from(u128::from_be_bytes(v) % span).unwrap_or(u64::MAX);
    min.saturating_add(Duration::from_nanos(off))
}

/// Updates the core and account while the listener lock is held, returning
/// the suspended sessions to close after the lock is released.
pub(super) fn update_listener_limits<S>(
    core: &mut ListenerCore,
    account: &super::account::Account<S>,
    limits: ListenerLimits,
) -> Result<Vec<Arc<S>>, crate::InvalidConfig> {
    limits.validate()?;
    account.set_growth_limit(limits.session_receive_growth_limit);
    core.set_limits(limits)?;
    Ok(account.trim_to(limits.max_suspended))
}

/// A native critical section of a listener or of one carrier's setup. Like
/// the session lock, this marks the lock scope until the underlying guard
/// has been released: no host code runs inside.
pub(super) struct ListenerLock<'a, T> {
    guard: std::sync::MutexGuard<'a, T>,
    #[cfg(debug_assertions)]
    _scope: crate::lock_scope::Token,
}

impl<'a, T> From<std::sync::MutexGuard<'a, T>> for ListenerLock<'a, T> {
    fn from(guard: std::sync::MutexGuard<'a, T>) -> Self {
        Self {
            guard,
            #[cfg(debug_assertions)]
            _scope: crate::lock_scope::Token::new(),
        }
    }
}

impl<T> std::ops::Deref for ListenerLock<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> std::ops::DerefMut for ListenerLock<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

#[cfg(feature = "blocking")]
impl<'a, T> ListenerLock<'a, T> {
    pub(super) fn into_wait(self) -> std::sync::MutexGuard<'a, T> {
        self.guard
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum CommitError {
    ListenerClosed,
    Evicted,
    Withdrawn,
    Refused,
}

impl From<CommitError> for crate::HandleError {
    fn from(_: CommitError) -> Self {
        Self::Refused
    }
}

/// Checks a handoff while the caller holds the listener lock. The return
/// value identifies which carrier to deregister before releasing that lock.
pub(super) fn check_handoff(
    closed: bool,
    evicted: bool,
    remove: bool,
    id: Option<CarrierId>,
    willing: impl FnOnce() -> bool,
) -> Result<Option<CarrierId>, CommitError> {
    if closed {
        return Err(CommitError::ListenerClosed);
    }
    if evicted {
        return Err(CommitError::Evicted);
    }
    if !willing() {
        return Err(CommitError::Withdrawn);
    }
    Ok(id.filter(|_| remove))
}

pub(super) trait SlotTable: Send + Sync + 'static {
    fn deregister(&self, id: CarrierId);
    fn release(&self, slot: Slot);
    /// Holds the listener lock through the final withdrawal check and deregistration.
    fn commit(
        &self,
        id: Option<CarrierId>,
        slot: Option<Slot>,
        remove: bool,
        willing: impl FnOnce() -> bool,
    ) -> Result<(), CommitError>;
}

/// A pending carrier registration, released on every exit from setup.
pub(super) struct Registration<T: SlotTable> {
    pub(super) table: Arc<T>,
    pub(super) id: CarrierId,
}

impl<T: SlotTable> Drop for Registration<T> {
    fn drop(&mut self) {
        self.table.deregister(self.id);
    }
}

// Endpoints without a listener cannot construct a reservation.
#[cfg(feature = "tokio")]
impl SlotTable for std::convert::Infallible {
    fn deregister(&self, _: CarrierId) {
        match *self {}
    }

    fn release(&self, _: Slot) {
        match *self {}
    }

    fn commit(
        &self,
        _: Option<CarrierId>,
        _: Option<Slot>,
        _: bool,
        _: impl FnOnce() -> bool,
    ) -> Result<(), CommitError> {
        match *self {}
    }
}

struct Reservation<T: SlotTable> {
    listener: Weak<T>,
    id: Slot,
}

impl<T: SlotTable> Drop for Reservation<T> {
    fn drop(&mut self) {
        if let Some(listener) = self.listener.upgrade() {
            listener.release(self.id);
        }
    }
}

/// The terminal disposition specifies who owns the admission's resources.
#[derive(Clone, Copy)]
enum Fate {
    Publish,
    Session,
    #[cfg(feature = "tokio")]
    Returned,
    Transfer(Transfer),
    #[cfg(feature = "tokio")]
    Exempt,
    Refused,
    Stalled,
    Cancelled,
    Stopped,
    HostFailed,
}

/// Dispositions that move an uninstalled carrier out of setup.
#[derive(Clone, Copy)]
pub(super) enum Transfer {
    Reply,
    Fallback,
}

/// A setup is linear. The carrier may change representation (raw pipe, transformed
/// pipe, establishing session) without cloning its reservation or its authority.
pub(super) struct Setup<O, C> {
    carrier: C,
    owner: O,
}

pub(super) trait Owner {
    type Table: SlotTable;
    fn authority(&mut self) -> &mut Authority<Self::Table>;
}

impl<O: Owner> Owner for &mut O {
    type Table = O::Table;
    fn authority(&mut self) -> &mut Authority<Self::Table> {
        (**self).authority()
    }
}

/// When the stall of a carrier refused at `refused` ends, whatever the host
/// still does about it: a Join (Profile 2) after the listener's join
/// timeout, any other carrier after the handshake timeout, at most the
/// listener's longest stall.
pub(super) fn stall_end(
    refused: Instant,
    info: &crate::RejectInfo,
    join: Duration,
    handshake: Option<Duration>,
    most: Duration,
) -> Option<Instant> {
    refused.checked_add(if info.profile == Some(2) {
        join
    } else {
        handshake.map_or(most, |t| t.min(most))
    })
}

/// The listener's cleanup worker owns this carrier and reservation together.
pub(super) struct Stall<C> {
    carrier: C,
    id: Slot,
    _group: Arc<Attachment>,
}

impl<C> Stall<C> {
    #[cfg(feature = "tokio")]
    pub(super) fn slot(&self) -> Slot {
        self.id
    }

    pub(super) fn carrier_mut(&mut self) -> &mut C {
        &mut self.carrier
    }

    #[cfg(feature = "blocking")]
    pub(super) fn wait(self, wait: impl FnOnce(Slot)) {
        wait(self.id);
        drop(self.carrier);
    }
}

enum Phase<T: SlotTable> {
    Pending {
        slot: Option<Reservation<T>>,
        group: Option<Arc<Attachment>>,
    },
    Publishing {
        slot: Option<Reservation<T>>,
        group: Option<Arc<Attachment>>,
    },
    Stalled {
        id: Slot,
        _group: Arc<Attachment>,
    },
    Transferred,
}

/// Each caller competes exactly once with the setup that receives its carrier.
#[derive(Debug, Default)]
pub(super) struct Handoff(std::sync::atomic::AtomicU8);

impl Handoff {
    const OPEN: u8 = 0;
    const WITHDRAWN: u8 = 1;
    const COMMITTED: u8 = 2;

    #[cfg(feature = "tokio")]
    pub(super) fn withdraw(&self) -> bool {
        self.choose(Self::WITHDRAWN).is_ok()
    }

    fn choose(&self, outcome: u8) -> Result<u8, u8> {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        self.0
            .compare_exchange(Self::OPEN, outcome, AcqRel, Acquire)
    }

    pub(super) fn commit(&self) -> bool {
        matches!(self.choose(Self::COMMITTED), Ok(_) | Err(Self::COMMITTED))
    }

    fn willing(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire) != Self::WITHDRAWN
    }
}

pub(super) struct Authority<T: SlotTable> {
    state: Phase<T>,
    table: Option<Weak<T>>,
    registration: Option<CarrierId>,
    // Foreign runtimes may request cancellation before they can drop the future.
    withdrawal: Option<Arc<Handoff>>,
    partner: Option<Arc<Handoff>>,
}

impl<T: SlotTable> Authority<T> {
    fn retain(slot: Option<Reservation<T>>, group: Option<Arc<Attachment>>) {
        if let (Some(group), Some(slot)) = (group, slot) {
            group.hold(slot);
        }
    }

    fn arbitrate(&self, remove: bool, check: fn(&Handoff) -> bool) -> Result<(), CommitError> {
        let willing = || {
            // Settle both receipts. A withdrawn half still allows its partner to commit.
            let first = self.withdrawal.as_deref().is_none_or(check);
            let second = self.partner.as_deref().is_some_and(check);
            first || second
        };
        if let Some(table) = &self.table {
            table.upgrade().ok_or(CommitError::ListenerClosed)?.commit(
                self.registration,
                self.slot(),
                remove,
                willing,
            )
        } else {
            willing().then_some(()).ok_or(CommitError::Withdrawn)
        }
    }

    /// Releases a bootstrap's pending reservation under the publication lock.
    pub(super) fn release_published_slot(&mut self, release: impl FnOnce(Slot)) {
        let Phase::Publishing { slot, .. } = &mut self.state else {
            unreachable!("bootstrap publication");
        };
        if let Some(mut reservation) = slot.take() {
            reservation.listener = Weak::new();
            release(reservation.id);
        }
    }

    pub(super) fn checkpoint(&self) -> Result<(), CommitError> {
        self.arbitrate(false, Handoff::willing)
    }

    fn transition(&mut self, event: Fate) -> Result<(), CommitError> {
        if matches!(self.state, Phase::Pending { .. })
            && matches!(event, Fate::Publish | Fate::Transfer(_) | Fate::Stalled)
        {
            self.arbitrate(!matches!(event, Fate::Stalled), Handoff::commit)?;
        }
        match std::mem::replace(&mut self.state, Phase::Transferred) {
            Phase::Publishing { slot, group } => match event {
                Fate::Session => Ok(()),
                Fate::Refused | Fate::Cancelled => {
                    Self::retain(slot, group);
                    Ok(())
                }
                #[cfg(feature = "tokio")]
                Fate::Returned | Fate::Exempt => {
                    self.state = Phase::Publishing { slot, group };
                    Err(CommitError::Refused)
                }
                Fate::Publish
                | Fate::Transfer(_)
                | Fate::Stalled
                | Fate::Stopped
                | Fate::HostFailed => {
                    self.state = Phase::Publishing { slot, group };
                    Err(CommitError::Refused)
                }
            },
            Phase::Pending { slot, group } => match event {
                Fate::Publish => {
                    self.state = Phase::Publishing { slot, group };
                    Ok(())
                }
                Fate::Session => {
                    self.state = Phase::Pending { slot, group };
                    Err(CommitError::Refused)
                }
                Fate::Transfer(Transfer::Fallback) => Ok(()),
                #[cfg(feature = "tokio")]
                Fate::Returned => Ok(()),
                #[cfg(feature = "tokio")]
                Fate::Exempt => {
                    self.state = Phase::Pending { slot: None, group };
                    drop(slot);
                    Ok(())
                }
                Fate::Stalled => {
                    let slot = slot.ok_or(CommitError::Refused)?;
                    let id = slot.id;
                    let group = group.unwrap_or_default();
                    group.hold(slot);
                    self.state = Phase::Stalled { id, _group: group };
                    Ok(())
                }
                Fate::Transfer(Transfer::Reply)
                | Fate::Refused
                | Fate::Cancelled
                | Fate::Stopped
                | Fate::HostFailed => {
                    Self::retain(slot, group);
                    Ok(())
                }
            },
            settled @ (Phase::Transferred | Phase::Stalled { .. }) => {
                self.state = settled;
                Err(CommitError::Refused)
            }
        }
    }
}

impl<T: SlotTable> Owner for Authority<T> {
    type Table = T;
    fn authority(&mut self) -> &mut Self {
        self
    }
}

#[cfg(feature = "tokio")]
impl Authority<std::convert::Infallible> {
    pub(super) fn direct() -> Self {
        Self::new()
    }
}

impl<T: SlotTable> Authority<T> {
    fn new() -> Self {
        Self {
            state: Phase::Pending {
                slot: None,
                group: None,
            },
            withdrawal: None,
            partner: None,
            table: None,
            registration: None,
        }
    }

    pub(super) fn listener(table: &Arc<T>) -> Self {
        let mut authority = Self::new();
        authority.table = Some(Arc::downgrade(table));
        authority
    }

    pub(super) fn register(&mut self, id: CarrierId) {
        self.registration = Some(id);
    }

    #[cfg(feature = "tokio")]
    pub(super) fn withdrawal(&mut self) -> Arc<Handoff> {
        self.withdrawal.get_or_insert_default().clone()
    }

    #[cfg(feature = "tokio")]
    pub(super) fn observe_withdrawal(&mut self, gate: Arc<Handoff>) {
        self.withdrawal = Some(gate);
    }

    pub(super) fn stalled<C>(&mut self, carrier: C) -> Option<Stall<C>> {
        if !matches!(self.state, Phase::Stalled { .. }) {
            return None;
        }
        let Phase::Stalled { id, _group: group } =
            std::mem::replace(&mut self.state, Phase::Transferred)
        else {
            unreachable!()
        };
        Some(Stall {
            carrier,
            id,
            _group: group,
        })
    }

    /// The table issues a slot only after this owner can accept it. The ID
    /// enters its drop guard before returning to either driver.
    pub(super) fn reserve<R>(
        &mut self,
        listener: &Arc<T>,
        acquire: impl FnOnce() -> Result<(Slot, R), crate::HandleError>,
    ) -> Result<R, crate::HandleError> {
        let Phase::Pending { slot, .. } = &mut self.state else {
            return Err(crate::HandleError::Refused);
        };
        if slot.is_some() {
            return Err(crate::HandleError::Refused);
        }
        let (id, result) = acquire()?;
        *slot = Some(Reservation {
            listener: Arc::downgrade(listener),
            id,
        });
        Ok(result)
    }

    pub(super) fn slot(&self) -> Option<Slot> {
        match &self.state {
            Phase::Pending { slot, .. } => slot.as_ref().map(|r| r.id),
            Phase::Stalled { id, .. } => Some(*id),
            Phase::Publishing { .. } | Phase::Transferred => None,
        }
    }

    #[cfg(feature = "tokio")]
    pub(super) fn stalling(&self) -> bool {
        matches!(self.state, Phase::Stalled { .. })
    }

    pub(super) fn admission_worker(&mut self) -> Box<dyn Send + Sync> {
        let Phase::Pending { group, .. } = &mut self.state else {
            unreachable!("decisions precede handoff")
        };
        Box::new(group.get_or_insert_default().worker())
    }

    pub(super) fn bind(&mut self, attachment: &Arc<Attachment>) {
        if let Phase::Pending { group, .. } = &mut self.state {
            attachment.adopt(group.as_ref());
            *group = Some(attachment.clone());
        }
    }

    pub(super) fn stop(&mut self) -> Result<(), crate::HandleError> {
        self.transition(Fate::Stopped).map_err(Into::into)
    }

    pub(super) fn host_failed(&mut self) -> Result<(), crate::HandleError> {
        self.transition(Fate::HostFailed).map_err(Into::into)
    }

    pub(super) fn stall(&mut self) -> Result<(), crate::HandleError> {
        self.transition(Fate::Stalled).map_err(Into::into)
    }

    #[cfg(feature = "tokio")]
    pub(super) fn exempt(&mut self) -> Result<(), crate::HandleError> {
        self.transition(Fate::Exempt).map_err(Into::into)
    }

    #[cfg(feature = "tokio")]
    pub(super) fn give_back(&mut self) -> Result<(), crate::HandleError> {
        self.transition(Fate::Returned).map_err(Into::into)
    }
}

#[cfg(feature = "tokio")]
impl<C> Setup<Authority<std::convert::Infallible>, C> {
    /// A process-wide lane probe has no reservation. Its resolved target
    /// supplies the listener participating in the installation commit.
    pub(super) fn at_listener<T: SlotTable>(self, table: &Arc<T>) -> Setup<Authority<T>, C> {
        Setup::new(Authority::listener(table), self.carrier)
    }
}

impl<O: Owner, C> Setup<O, C> {
    pub(super) fn new(owner: O, carrier: C) -> Self {
        Self { carrier, owner }
    }

    pub(super) fn parts(&mut self) -> (&mut O, &mut C) {
        (&mut self.owner, &mut self.carrier)
    }

    #[cfg(feature = "blocking")]
    pub(super) fn map<D>(self, f: impl FnOnce(C) -> D) -> Setup<O, D> {
        Setup::new(self.owner, f(self.carrier))
    }

    #[cfg(feature = "tokio")]
    pub(super) fn register<P: Owner<Table = O::Table>>(
        self,
        f: impl FnOnce(O) -> P,
    ) -> Setup<P, C> {
        Setup::new(f(self.owner), self.carrier)
    }

    /// A transform can move the carrier, while its original authority stays
    /// in this frame through the host call, errors and cancellation.
    #[cfg(feature = "tokio")]
    pub(super) async fn prepare<D>(
        mut self,
        f: impl AsyncFnOnce(&mut O, C) -> Result<D, crate::HandleError>,
    ) -> Result<Setup<O, D>, crate::HandleError> {
        let carrier = f(&mut self.owner, self.carrier).await?;
        Ok(Setup::new(self.owner, carrier))
    }

    #[cfg(feature = "blocking")]
    pub(super) fn prepare_blocking<D>(
        mut self,
        f: impl FnOnce(&mut O, C) -> Result<D, crate::HandleError>,
    ) -> Result<Setup<O, D>, crate::HandleError> {
        let carrier = f(&mut self.owner, self.carrier)?;
        Ok(Setup::new(self.owner, carrier))
    }

    #[cfg(feature = "tokio")]
    pub(super) fn pair(
        mut self,
        mut second: Self,
        combine: impl FnOnce(C, C) -> C,
        group: &Arc<Attachment>,
    ) -> Result<Self, crate::HandleError> {
        self.owner.authority().partner = second.owner.authority().withdrawal.take();
        second.owner.authority().give_back()?;
        self.owner.authority().bind(group);
        Ok(Self::new(self.owner, combine(self.carrier, second.carrier)))
    }

    /// Synchronous publication cannot be cancelled partway. The driver's closure
    /// validates the listener/session state and moves the payload under its lock.
    /// Release the reservation after leaving that critical section.
    #[cfg(feature = "tokio")]
    pub(super) fn publish(
        self,
        publish: impl FnOnce(C) -> Result<(), crate::HandleError>,
    ) -> Result<(), crate::HandleError> {
        self.publication()?.finish(publish)
    }

    pub(super) fn publication(mut self) -> Result<Publication<O, C>, CommitError> {
        self.owner.authority().transition(Fate::Publish)?;
        Ok(Publication(self))
    }

    pub(super) fn claim(mut self, to: Transfer) -> Result<C, CommitError> {
        self.owner.authority().transition(Fate::Transfer(to))?;
        Ok(self.carrier)
    }
}

pub(super) struct Publication<O, C>(Setup<O, C>);

impl<O: Owner, C> Publication<O, C> {
    pub(super) fn finish(
        self,
        publish: impl FnOnce(C) -> Result<(), crate::HandleError>,
    ) -> Result<(), crate::HandleError> {
        self.finish_with_authority(|carrier, _| publish(carrier))
    }

    pub(super) fn finish_with_authority(
        self,
        publish: impl FnOnce(C, &mut Authority<O::Table>) -> Result<(), crate::HandleError>,
    ) -> Result<(), crate::HandleError> {
        let Setup { mut owner, carrier } = self.0;
        let outcome = publish(carrier, owner.authority());
        owner.authority().transition(if outcome.is_ok() {
            Fate::Session
        } else {
            Fate::Refused
        })?;
        outcome
    }
}

#[cfg(feature = "tokio")]
impl<O: Owner, C> Setup<O, Option<C>> {
    pub(super) fn transpose(self) -> Option<Setup<O, C>> {
        self.carrier.map(|carrier| Setup::new(self.owner, carrier))
    }
}

impl<T: SlotTable> Drop for Authority<T> {
    fn drop(&mut self) {
        let _ = self.transition(Fate::Cancelled);
    }
}

/// Observe cancellation before polling the next pre-handoff setup step. A
/// synchronous publication that completes in that poll wins irrevocably.
pub async fn while_open<T>(stop: impl Future, work: impl Future<Output = T>) -> Option<T> {
    let mut stop = std::pin::pin!(stop);
    let mut work = std::pin::pin!(work);
    std::future::poll_fn(|cx| {
        if stop.as_mut().poll(cx).is_ready() {
            std::task::Poll::Ready(None)
        } else {
            work.as_mut().poll(cx).map(Some)
        }
    })
    .await
}

/// Setup and its watchdog share one interrupt target across carrier transforms.
#[cfg(feature = "blocking")]
pub(super) struct Interrupt(Mutex<Option<Arc<super::blocking::Closer>>>);

#[cfg(feature = "blocking")]
impl Interrupt {
    pub(super) fn new(target: Arc<super::blocking::Closer>) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Some(target))))
    }

    pub(super) fn closer(self: &Arc<Self>) -> Arc<super::blocking::Closer> {
        let owner = self.clone();
        Arc::new(Box::new(move |how| {
            // A full shutdown is the last; a half one (a read ended while a
            // write runs on) keeps the target for it.
            let current = {
                let mut slot = owner.0.lock().unwrap_or_else(PoisonError::into_inner);
                if how == std::net::Shutdown::Both {
                    slot.take()
                } else {
                    slot.clone()
                }
            };
            if let Some(close) = current {
                close(how);
            }
        }))
    }

    pub(super) fn replace(
        &self,
        next: Arc<super::blocking::Closer>,
    ) -> Result<(), crate::HandleError> {
        let mut current = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if current.is_none() {
            drop(current);
            next(std::net::Shutdown::Both);
            return Err(crate::HandleError::Refused);
        }
        let old = current.replace(next);
        drop(current);
        drop(old);
        Ok(())
    }
}

/// The listener owns establishment and the queue. Only accept transfers a
/// session to the application, changing the close code used at shutdown.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionOwner {
    Establishing,
    Queued,
    Accepted,
}

type SessionMap<S> = Mutex<HashMap<crate::SessionId, (Weak<S>, SessionOwner)>>;

/// Owned by the session's accounting link until its driver ends, including
/// startup rollback. Removal never has to lock a listener or a session.
pub(super) struct SessionRegistration<S> {
    registry: Weak<SessionMap<S>>,
    id: crate::SessionId,
}

impl<S> Drop for SessionRegistration<S> {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            registry
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.id);
        }
    }
}

pub(super) struct Sessions<D: super::handle::Driver>(Arc<SessionMap<super::handle::Shared<D>>>);

impl<D: super::handle::Driver> Clone for Sessions<D> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<D: super::handle::Driver> Default for Sessions<D> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

impl<D: super::handle::Driver> Sessions<D> {
    pub(super) fn start(
        &self,
        session: &Arc<super::handle::Shared<D>>,
    ) -> SessionRegistration<super::handle::Shared<D>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                session.id,
                (Arc::downgrade(session), SessionOwner::Establishing),
            );
        SessionRegistration {
            registry: Arc::downgrade(&self.0),
            id: session.id,
        }
    }

    fn mark(&self, id: crate::SessionId, owner: SessionOwner) -> bool {
        let mut table = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = table.get_mut(&id) {
            entry.1 = owner;
            true
        } else {
            false
        }
    }

    pub(super) fn queue(&self, id: crate::SessionId) -> Result<(), crate::HandleError> {
        self.mark(id, SessionOwner::Queued)
            .then_some(())
            .ok_or(crate::HandleError::Rejected)
    }

    /// Whether the session left its establishment.
    pub(super) fn published(&self, id: crate::SessionId) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
            .is_some_and(|(_, owner)| *owner != SessionOwner::Establishing)
    }

    pub(super) fn accept(&self, id: crate::SessionId) {
        // A session already queued may have ended before the application took it.
        self.mark(id, SessionOwner::Accepted);
    }

    fn snapshot(&self, owner: SessionOwner) -> Vec<Weak<super::handle::Shared<D>>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|v| v.1 == owner)
            .map(|v| v.0.clone())
            .collect()
    }

    /// Capture under the listener lock, then close and notify the host outside it.
    pub(super) fn close_unaccepted(
        &self,
        queued: std::collections::VecDeque<super::bootstrap::Queued<super::handle::Session<D>>>,
        core: &ListenerCore,
    ) -> impl FnOnce() + use<D> {
        let establishing = self.establishing();
        let reason = core.shutdown_reason();
        move || {
            for session in establishing {
                session.close_unaccepted(reason.clone());
            }
            for entry in queued {
                entry.session.shared().close_unaccepted(reason.clone());
            }
        }
    }

    pub(super) fn establishing(&self) -> Vec<Arc<super::handle::Shared<D>>> {
        self.snapshot(SessionOwner::Establishing)
            .into_iter()
            .filter_map(|s| s.upgrade())
            .collect()
    }

    pub(super) fn accepted(&self) -> Vec<super::handle::Session<D>> {
        // Upgrading an application handle takes its session lock, after snapshot unlocks.
        self.snapshot(SessionOwner::Accepted)
            .into_iter()
            .filter_map(|s| super::handle::WeakSession::from_weak(s).upgrade())
            .collect()
    }
}

/// No grant is needed for a carrier that ends immediately after its parameters.
pub(super) fn bootstrap_refusal_records(
    framing: crate::proto::record::Framing,
    close: &crate::proto::setup::Close,
    config: &crate::Config,
    secure: bool,
) -> Vec<Vec<u8>> {
    use crate::proto::frame::{ConnectionClose, Frame, QxTransportParameters};
    use crate::proto::record::{Framing, RecordBuilder};
    use crate::proto::session::{clip_reason, random_key};
    use crate::proto::setup::Close;

    let mut parameters = config.transport_parameters(None, random_key(), random_key());
    if secure && let Some(mp) = parameters.zmux_multipath.as_mut() {
        mp.secret_flags = crate::proto::keys::secret_flags::EXPORTER;
    }
    let mut block = vec![0; parameters.encoded_len(None)];
    parameters
        .encode(None, &mut block)
        .expect("sized parameters");
    let (application, error_code, reason) = match close {
        Close::Transport(code, reason) => (false, code.0, clip_reason(reason)),
        Close::Application(code, reason) => (true, code.into_inner(), clip_reason(reason)),
    };
    let parameters = Frame::TransportParameters(QxTransportParameters::from_block(&block));
    let refusal = Frame::ConnectionClose(ConnectionClose {
        application,
        error_code,
        frame_type: 0,
        reason,
    });
    [parameters, refusal]
        .iter()
        .map(|frame| {
            let frames = frame.encoded_len();
            let mut out = vec![0; frames + 8];
            let mut record = RecordBuilder::new(&mut out, frames).expect("refusal record fits");
            record.push(frame).expect("sized frame");
            let len = record.finish().expect("valid refusal record");
            out.truncate(len);
            if framing == Framing::Records {
                out.drain(..len - frames);
            }
            out
        })
        .collect()
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

    #[derive(Default)]
    struct Table {
        stopped: AtomicBool,
        releases: AtomicUsize,
    }

    impl SlotTable for Table {
        fn deregister(&self, _: CarrierId) {}
        fn release(&self, _: Slot) {
            self.releases.fetch_add(1, SeqCst);
        }
        fn commit(
            &self,
            _: Option<CarrierId>,
            _: Option<Slot>,
            _: bool,
            willing: impl FnOnce() -> bool,
        ) -> Result<(), CommitError> {
            if self.stopped.load(SeqCst) {
                return Err(CommitError::ListenerClosed);
            }
            willing().then_some(()).ok_or(CommitError::Withdrawn)
        }
    }

    #[test]
    fn every_handoff_checks_stop_and_both_withdrawals_at_commit() {
        for fate in [
            Fate::Publish,
            Fate::Transfer(Transfer::Reply),
            Fate::Transfer(Transfer::Fallback),
            Fate::Stalled,
        ] {
            for (stop, left, right) in [
                (true, false, false),
                (false, true, true),
                (false, true, false),
                (false, false, true),
                (false, false, false),
            ] {
                let table = Arc::<Table>::default();
                let group = Arc::<Attachment>::default();
                let make = |id| {
                    let mut owner = Authority::listener(&table);
                    owner.reserve(&table, || Ok((Slot(id), ()))).unwrap();
                    let gate = owner.withdrawal();
                    (Setup::new(owner, ()), gate)
                };
                let (first, a) = make(1);
                let (second, b) = make(2);
                let mut combined = first.pair(second, |(), ()| (), &group).unwrap();
                assert_eq!(table.releases.load(SeqCst), 1);
                if left {
                    assert!(a.withdraw());
                }
                if right {
                    assert!(b.withdraw());
                }
                table.stopped.store(stop, SeqCst);
                let claimed = combined.owner.transition(fate);
                assert_eq!(claimed.is_ok(), !(stop || left && right));
                if claimed.is_ok() {
                    assert!(!a.withdraw() && !b.withdraw());
                    // A stop after commit cannot recall a handed-off resource.
                    table.stopped.store(true, SeqCst);
                    assert!(combined.owner.transition(fate).is_err());
                    if matches!(fate, Fate::Publish) {
                        combined.owner.transition(Fate::Refused).unwrap();
                    }
                }
                drop(combined);
                drop(group);
                assert_eq!(table.releases.load(SeqCst), 2);
            }
        }
        assert!(Authority::<Table>::new().stall().is_err());
    }
}
