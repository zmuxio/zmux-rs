//! Listener memory and suspended-session accounting. Carrier and session
//! grants commit on one live ledger. Session rounds observe only pressure
//! and suspension changes.
//!
//! The ledger and the suspended list are separate leaf locks. Accounts
//! return sessions to close after the session or listener lock is released.

use std::io;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Instant;

use crate::proto::memory::{Ledger, Reservation};
use crate::proto::session::SessionCore as Core;

/// The reader of a listener's live `max_suspended`.
type MaxSuspended = Box<dyn Fn() -> Option<usize> + Send + Sync>;

/// A carrier's memory reservation on its listener.
pub struct MemoryCharge(Reservation);

impl MemoryCharge {
    /// Changes the reservation before using more capacity. A refusal
    /// preserves the existing grant.
    ///
    /// # Errors
    ///
    /// The listener's budget has insufficient room for the increase.
    pub fn resize(&mut self, bytes: u64) -> io::Result<()> {
        if self.0.resize(bytes) {
            Ok(())
        } else {
            Err(exhausted())
        }
    }

    /// Raises the reservation to `bytes` if the budget has that much to
    /// spare. Returns `false` and keeps the reservation otherwise: the
    /// growth is optional and leaves the budget to the streams that wait
    /// for it.
    #[must_use]
    pub fn grow(&mut self, bytes: u64) -> bool {
        self.0.grow_optional(bytes)
    }
}

impl std::fmt::Debug for MemoryCharge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryCharge")
            .field("bytes", &self.0.bytes())
            .finish_non_exhaustive()
    }
}

fn exhausted() -> io::Error {
    io::Error::other("listener memory budget exhausted")
}

/// Suspended sessions a session's report picked for closing, and whether
/// the suspended limit is to be applied, both done once the session's lock
/// is released ([`Evictions::take`]).
pub(crate) struct Evictions<S> {
    close: Vec<Arc<S>>,
    trim: Option<Arc<Account<S>>>,
}

impl<S> Evictions<S> {
    pub(crate) fn new() -> Self {
        Self {
            close: Vec::new(),
            trim: None,
        }
    }

    #[cfg(feature = "blocking")]
    pub(crate) fn is_empty(&self) -> bool {
        self.close.is_empty() && self.trim.is_none()
    }

    /// The sessions to close: those picked, and the longest-suspended ones
    /// beyond the listener's limit. Called without the session's lock.
    pub(crate) fn take(&mut self) -> Vec<Arc<S>> {
        let mut close = std::mem::take(&mut self.close);
        if let Some(a) = self.trim.take() {
            close.extend(a.trim());
        }
        close
    }
}

/// The listener's side.
pub(crate) struct Account<S> {
    /// Shared by session and carrier grants.
    pub(crate) ledger: Arc<Ledger>,
    /// Reads the live suspended-session limit without a session lock.
    max_suspended: OnceLock<MaxSuspended>,
    growth: Arc<crate::atomic::AtomicI64>,
    state: Mutex<State<S>>,
}

struct State<S> {
    /// Suspended sessions, by when they were suspended (a session that
    /// resumed or ended is dropped when met).
    suspended: Vec<(Instant, Weak<S>)>,
}

impl<S> Account<S> {
    pub(crate) fn new(
        limits: crate::proto::listener::ListenerLimits,
        budget: Option<crate::MemoryBudget>,
    ) -> Arc<Self> {
        let ledger = budget.unwrap_or_default().0;
        Arc::new(Self {
            ledger,
            growth: Arc::new(crate::atomic::AtomicI64::new(
                limits.session_receive_growth_limit,
            )),
            max_suspended: OnceLock::new(),
            state: Mutex::new(State {
                suspended: Vec::new(),
            }),
        })
    }

    /// Reserves `bytes` for a carrier on the listener's ledger.
    pub(crate) fn reserve(&self, bytes: u64) -> io::Result<MemoryCharge> {
        self.ledger
            .reserve(bytes)
            .map(MemoryCharge)
            .ok_or_else(exhausted)
    }

    /// Binds the reader of the listener's live `max_suspended`, once.
    pub(crate) fn bind_max_suspended(&self, read: MaxSuspended) {
        let _ = self.max_suspended.set(read);
    }

    /// The longest-suspended sessions beyond `max`, for the caller to
    /// close without any lock held.
    pub(crate) fn trim_to(&self, max: usize) -> Vec<Arc<S>> {
        let mut close = Vec::new();
        AccountLink::enforce(&mut self.lock(), max, &mut close);
        close
    }

    /// [`Account::trim_to`] the listener's live `max_suspended`: takes the
    /// listener's lock, then this one.
    fn trim(&self) -> Vec<Arc<S>> {
        match self.max_suspended.get().and_then(|read| read()) {
            Some(max) => self.trim_to(max),
            None => Vec::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State<S>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn set_growth_limit(&self, limit: i64) {
        self.growth
            .store(limit, std::sync::atomic::Ordering::Relaxed);
        self.ledger.release_event();
    }
}

/// A session's link to its listener's account, under the session's lock.
pub(crate) struct AccountLink<S> {
    _registration: Option<super::setup::SessionRegistration<S>>,
    account: Arc<Account<S>>,
    suspended: bool,
    linked: bool,
}

impl<S> AccountLink<S> {
    pub(super) fn new(
        account: Arc<Account<S>>,
        registration: Option<super::setup::SessionRegistration<S>>,
    ) -> Self {
        Self {
            _registration: registration,
            account,
            suspended: false,
            linked: false,
        }
    }

    /// Reconciles suspension and pressure without measuring session buffers.
    pub(crate) fn report(&mut self, core: &mut Core, me: &Arc<S>, out: &mut Evictions<S>) {
        let suspended = core.suspended_since();
        let a = &self.account;
        if !self.linked {
            core.link_growth(a.growth.clone());
            self.linked = true;
        }
        let started = suspended.filter(|_| !self.suspended);
        let resumed = suspended.is_none() && self.suspended;
        self.suspended = suspended.is_some();
        if started.is_none() && !resumed {
            return;
        }
        let mut st = a.lock();
        let mine = |w: &Weak<S>| std::ptr::eq(w.as_ptr(), Arc::as_ptr(me));
        if resumed {
            st.suspended.retain(|(_, w)| !mine(w));
        }
        if let Some(t) = started {
            // Kept in suspension order.
            let i = st.suspended.partition_point(|&(u, _)| u <= t);
            st.suspended.insert(i, (t, Arc::downgrade(me)));
        }
        if started.is_some() {
            // The limit is the listener's, read without this session's lock.
            out.trim = Some(a.clone());
        }
    }

    /// Drops the sessions that ended and picks the oldest suspended ones
    /// beyond the limit for closing. A
    /// session that resumed left the list at its own report.
    fn enforce(st: &mut State<S>, max: usize, close: &mut Vec<Arc<S>>) {
        st.suspended.retain(|(_, w)| w.strong_count() > 0);
        let excess = st.suspended.len().saturating_sub(max);
        for (_, w) in st.suspended.drain(..excess) {
            if let Some(s) = w.upgrade() {
                close.push(s);
            }
        }
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use std::time::Duration;
    /// A lowered `max_suspended` gives the longest-suspended sessions
    /// beyond it back for closing.
    #[test]
    fn a_lowered_max_suspended_trims_the_oldest() {
        let account = Account::<u8>::new(crate::ListenerLimits::default(), None);
        let t0 = Instant::now();
        let s: Vec<_> = (0..3u8).map(Arc::new).collect();
        account.lock().suspended = s
            .iter()
            .enumerate()
            .map(|(i, x)| (t0 + Duration::from_secs(i as u64), Arc::downgrade(x)))
            .collect();
        assert_eq!(account.trim_to(1), vec![s[0].clone(), s[1].clone()]);
        assert_eq!(account.lock().suspended.len(), 1);
    }
}
