//! How many Establish replies compute at the same time.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use crate::ConfigError;

/// Bounds how many Establish replies compute at the same time: their key
/// agreement, encryption and a [`KeySigner`](crate::KeySigner)'s signature.
/// A reply holds a permit only for that computation, never while it waits
/// for the host: the Gate, the application data, a signer of the host's own,
/// which bounds its own work, or a shaped delay. A reply without a permit
/// waits for one in arrival order, as long as its handshake may last. Clone
/// the same object into each configuration that shares the limit.
#[derive(Debug, Clone)]
pub struct HandshakeLimits {
    total: usize,
    anonymous: usize,
    state: Arc<Mutex<State>>,
}

#[derive(Debug, Default)]
struct State {
    total: usize,
    anonymous: usize,
    arrivals: u64,
    /// The waiting replies by arrival: those with a pre-shared key, and the
    /// anonymous ones, which do not hold up the others beyond their share.
    psk: BTreeMap<u64, Waker>,
    unknown: BTreeMap<u64, Waker>,
    /// Permits given to replies that have not seen it yet.
    granted: Vec<u64>,
}

impl State {
    fn queue(&mut self, anonymous: bool) -> &mut BTreeMap<u64, Waker> {
        if anonymous {
            &mut self.unknown
        } else {
            &mut self.psk
        }
    }
}

impl HandshakeLimits {
    /// Sets the total and anonymous limits. A zero anonymous limit refuses
    /// anonymous clients. At least one permit is kept for clients with a
    /// pre-shared key.
    ///
    /// # Errors
    ///
    /// The anonymous limit must be below the total limit.
    pub fn new(total: usize, anonymous: usize) -> Result<Self, ConfigError> {
        if anonymous >= total {
            return Err(ConfigError(
                "anonymous handshake limit must be below the total",
            ));
        }
        Ok(Self {
            total,
            anonymous,
            state: Arc::default(),
        })
    }

    pub(crate) fn takes_anonymous(&self) -> bool {
        self.anonymous != 0
    }

    /// Waits for a permit. Dropped unfinished, it leaves the queue.
    pub(crate) fn acquire(&self, anonymous: bool) -> Acquire<'_> {
        Acquire {
            limits: self,
            anonymous,
            arrival: None,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives the free permits to the replies that wait the longest.
    fn grant(&self, state: &mut State) -> Vec<Waker> {
        let mut wake = Vec::new();
        while state.total < self.total {
            let known = state.psk.first_key_value().map(|(&arrival, _)| arrival);
            let anonymous = state
                .unknown
                .first_key_value()
                .map(|(&arrival, _)| arrival)
                .filter(|&at| state.anonymous < self.anonymous && known.is_none_or(|k| at < k));
            let Some(arrival) = anonymous.or(known) else {
                break;
            };
            state.total += 1;
            state.anonymous += usize::from(anonymous.is_some());
            state.granted.push(arrival);
            wake.extend(state.queue(anonymous.is_some()).remove(&arrival));
        }
        wake
    }

    fn release(&self, anonymous: bool) {
        let mut state = self.lock();
        state.total -= 1;
        state.anonymous -= usize::from(anonymous);
        let wake = self.grant(&mut state);
        drop(state);
        wake.into_iter().for_each(Waker::wake);
    }
}

impl Default for HandshakeLimits {
    fn default() -> Self {
        let total = std::thread::available_parallelism().map_or(2, |n| n.get().max(2));
        Self {
            total,
            anonymous: total.div_ceil(2),
            state: Arc::default(),
        }
    }
}

/// [`HandshakeLimits::acquire`].
pub(crate) struct Acquire<'a> {
    limits: &'a HandshakeLimits,
    anonymous: bool,
    /// Its place in the queue, until it took its permit.
    arrival: Option<u64>,
}

impl Future for Acquire<'_> {
    type Output = ReplyPermit;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ReplyPermit> {
        let this = self.get_mut();
        let mut state = this.limits.lock();
        let arrival = *this.arrival.get_or_insert_with(|| {
            state.arrivals += 1;
            state.arrivals
        });
        let mut wake = Vec::new();
        if !state.granted.contains(&arrival) {
            state
                .queue(this.anonymous)
                .insert(arrival, cx.waker().clone());
            wake = this.limits.grant(&mut state);
        }
        let taken = state.granted.iter().position(|&a| a == arrival);
        if let Some(at) = taken {
            state.granted.swap_remove(at);
            this.arrival = None;
        }
        drop(state);
        wake.into_iter().for_each(Waker::wake);
        if taken.is_none() {
            return Poll::Pending;
        }
        Poll::Ready(ReplyPermit {
            limits: this.limits.clone(),
            anonymous: this.anonymous,
        })
    }
}

impl Drop for Acquire<'_> {
    fn drop(&mut self) {
        let Some(arrival) = self.arrival else {
            return;
        };
        let mut state = self.limits.lock();
        state.queue(self.anonymous).remove(&arrival);
        let granted = state.granted.iter().position(|&a| a == arrival);
        if let Some(at) = granted {
            state.granted.swap_remove(at);
        }
        drop(state);
        if granted.is_some() {
            self.limits.release(self.anonymous);
        }
    }
}

/// A reply computes while it holds one.
pub(crate) struct ReplyPermit {
    limits: HandshakeLimits,
    anonymous: bool,
}

impl Drop for ReplyPermit {
    fn drop(&mut self) {
        self.limits.release(self.anonymous);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poll(wait: &mut Acquire<'_>) -> Option<ReplyPermit> {
        match Pin::new(wait).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(permit) => Some(permit),
            Poll::Pending => None,
        }
    }

    #[test]
    fn replies_wait_in_order_and_anonymous_ones_keep_to_their_share() {
        assert!(HandshakeLimits::new(2, 2).is_err());
        let limits = HandshakeLimits::new(2, 1).unwrap();
        let shared = limits.clone();
        let first = poll(&mut limits.acquire(true)).unwrap();
        let mut unknown = shared.acquire(true);
        assert!(poll(&mut unknown).is_none());
        // Beyond its share it does not hold up a client with a key.
        let known = poll(&mut shared.acquire(false)).unwrap();
        let mut later = limits.acquire(false);
        assert!(poll(&mut later).is_none());
        drop(first);
        // Both could run; the one that waited longer does.
        assert!(poll(&mut later).is_none());
        let unknown = poll(&mut unknown).unwrap();
        drop(known);
        let later = poll(&mut later).unwrap();
        drop((unknown, later));
        assert_eq!(limits.lock().total, 0);
        assert_eq!(limits.lock().anonymous, 0);
    }

    #[test]
    fn a_reply_that_stops_waiting_passes_its_permit_on() {
        let limits = HandshakeLimits::new(1, 0).unwrap();
        assert!(!limits.takes_anonymous());
        let first = poll(&mut limits.acquire(false)).unwrap();
        let (mut a, mut b, mut c) = (
            limits.acquire(false),
            limits.acquire(false),
            limits.acquire(false),
        );
        assert!(poll(&mut a).is_none() && poll(&mut b).is_none() && poll(&mut c).is_none());
        drop(a);
        drop(first);
        drop(b);
        let c = poll(&mut c).unwrap();
        drop(c);
        assert!(poll(&mut limits.acquire(false)).is_some());
    }
}
