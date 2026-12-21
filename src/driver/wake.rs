//! Wake-ups after unlocking, by construction.
//!
//! A session's state lives behind one mutex (the core lock). Whoever holds it
//! never wakes a task or a thread: a woken task would run on another worker
//! at once and block on the lock its waker still holds. Instead, every
//! wake-up decided under the lock is pushed into the state's [`WakeList`], and
//! [`Locked`], the only way to the state, wakes them after it released the
//! mutex:
//!
//! ```text
//! let mut s = Locked::lock(&mutex);   // lock
//! s.wakes.push(waker);                // decide (under the lock)
//! drop(s);                            // unlock, then wake
//! ```
//!
//! A wake-up decided under the lock is never lost: the list is moved out of
//! the state while the lock is still held, so the next holder starts with an
//! empty list and the wake-ups of each critical section are delivered by the
//! thread that ran it, right after its unlock.

use crate::lock_scope as held;
use std::task::Waker;

use super::sync::{Mutex, MutexGuard, lock};

/// Wake-ups an inline buffer holds before the list allocates.
const INLINE: usize = 4;

/// Wakers collected under a lock, to wake once it is released. The first
/// few live inline (a critical section rarely wakes more than the reader of
/// one stream and the session task), so collecting them does not allocate.
/// Dropping the list wakes every waker in it.
#[derive(Default)]
pub(crate) struct WakeList {
    inline: [Option<Waker>; INLINE],
    len: usize,
    more: Vec<Waker>,
}

impl WakeList {
    /// No wake-up is pending.
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Adds a wake-up.
    pub(crate) fn push(&mut self, waker: Waker) {
        if let Some(slot) = self.inline.get_mut(self.len) {
            *slot = Some(waker);
        } else {
            self.more.push(waker);
        }
        self.len += 1;
    }

    /// Adds wake-ups.
    pub(crate) fn extend(&mut self, wakers: impl IntoIterator<Item = Waker>) {
        for w in wakers {
            self.push(w);
        }
    }

    /// Wakes everything collected.
    pub(crate) fn wake_all(&mut self) {
        if self.len == 0 {
            return;
        }
        held::assert_none();
        for w in self.inline.iter_mut().filter_map(Option::take) {
            w.wake();
        }
        for w in self.more.drain(..) {
            w.wake();
        }
        self.len = 0;
    }
}

impl Drop for WakeList {
    fn drop(&mut self) {
        self.wake_all();
    }
}

/// State behind a session lock that defers work until the lock is released.
pub trait Defer {
    /// The deferred work; dropping it does the work (wakes the wakers).
    type After: 'static;

    /// Moves the deferred work out, `None` when there is none.
    fn take_after(&mut self) -> Option<Self::After>;

    /// A panic unwound through the lock: the state is suspect.
    fn poison(&mut self) {}
}

/// The core lock: a guard of the state that runs the state's deferred work
/// (see [`Defer`]) once the mutex is released. Fields drop in declaration
/// order: `guard` (unlock), then `after` (wake).
pub struct Locked<'a, T: Defer> {
    guard: MutexGuard<'a, T>,
    /// The thread was unwinding when it took the lock: as for std's mutex,
    /// only a panic that starts while the lock is held poisons.
    panicking: bool,
    #[cfg(any(debug_assertions, all(test, loom)))]
    _held: held::Token,
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    _receipts: held::ReceiptScope,
    after: Option<T::After>,
}

impl<'a, T: Defer> Locked<'a, T> {
    /// Locks `mutex`.
    pub(crate) fn lock(mutex: &'a Mutex<T>) -> Self {
        let guard = lock(mutex);
        Self {
            guard,
            panicking: std::thread::panicking(),
            #[cfg(any(debug_assertions, all(test, loom)))]
            _held: held::Token::new(),
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            _receipts: held::ReceiptScope::new(),
            after: None,
        }
    }
}

impl<T: Defer> Drop for Locked<'_, T> {
    fn drop(&mut self) {
        if !self.panicking && std::thread::panicking() {
            self.guard.poison();
        }
        // Taken while the lock is held; run when `after` drops, after the
        // guard.
        self.after = self.guard.take_after();
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        if self.after.is_some() && held::ReceiptScope::nested() {
            let after = self.after.take();
            held::outside_session(move || drop(after));
        }
    }
}

impl<T: Defer> std::ops::Deref for Locked<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T: Defer> std::ops::DerefMut for Locked<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

#[cfg(all(test, any(all(debug_assertions, feature = "tokio"), loom)))]
pub(crate) use held::any as lock_held;

#[cfg(all(test, not(loom)))]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use super::*;

    /// Counts wake-ups, and checks that the state's mutex is free when woken.
    struct Check {
        woken: AtomicUsize,
        mutex: Arc<Mutex<State>>,
    }

    impl Wake for Check {
        fn wake(self: Arc<Self>) {
            assert!(self.mutex.try_lock().is_ok(), "woken under the lock");
            self.woken.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[derive(Default)]
    struct State {
        wakes: WakeList,
    }

    impl Defer for State {
        type After = WakeList;

        fn take_after(&mut self) -> Option<WakeList> {
            (!self.wakes.is_empty()).then(|| std::mem::take(&mut self.wakes))
        }
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[test]
    fn nested_wakes_wait_for_the_outer_unlock() {
        let outer = Arc::new(Mutex::new(State::default()));
        let inner = Mutex::new(State::default());
        let check = Arc::new(Check {
            woken: AtomicUsize::new(0),
            mutex: outer.clone(),
        });
        let guard = Locked::lock(&outer);
        Locked::lock(&inner).wakes.push(Waker::from(check.clone()));
        assert_eq!(check.woken.load(Ordering::Relaxed), 0);
        drop(guard);
        assert_eq!(check.woken.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn wake_ups_run_after_the_unlock_including_overflow() {
        let mutex = Arc::new(Mutex::new(State::default()));
        let check = Arc::new(Check {
            woken: AtomicUsize::new(0),
            mutex: mutex.clone(),
        });
        {
            let mut s = Locked::lock(&mutex);
            for _ in 0..INLINE + 3 {
                s.wakes.push(Waker::from(check.clone()));
            }
            assert_eq!(check.woken.load(Ordering::Relaxed), 0);
        }
        assert_eq!(check.woken.load(Ordering::Relaxed), INLINE + 3);
        // The next holder starts empty.
        assert!(Locked::lock(&mutex).wakes.is_empty());
    }
}

/// Shows no state: it may hold keys or locks.
impl<T: Defer> std::fmt::Debug for Locked<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Locked").finish_non_exhaustive()
    }
}
