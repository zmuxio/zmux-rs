//! What a multi-stream carrier's connection holds, charged to the sessions
//! whose pipes it carries.

use std::sync::{Arc, Mutex, Weak};

use super::sync::lock;
use crate::proto::memory::Reservation;

/// One connection's charge in one session.
pub(crate) type SessionCharge = Mutex<Reservation>;

/// Memory a carrier's connection holds for the sessions whose pipes it
/// carries, such as a QUIC connection's receive window
/// ([`PipeIo::with_connection_memory`](crate::PipeIo::with_connection_memory)).
/// Make one per connection and give a clone to each of its pipes. Each
/// session with a pipe on the connection is charged once.
#[derive(Clone, Debug)]
pub struct ConnectionMemory(Arc<Mutex<Held>>);

#[derive(Debug)]
struct Held {
    bytes: u64,
    /// The charges of the sessions on the connection. Their carrier
    /// attachments own them through teardown.
    grants: Vec<Weak<SessionCharge>>,
}

impl ConnectionMemory {
    /// A connection that holds `bytes`.
    #[must_use]
    pub fn new(bytes: u64) -> Self {
        Self(Arc::new(Mutex::new(Held {
            bytes,
            grants: Vec::new(),
        })))
    }

    /// What the connection holds.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        lock(&self.0).bytes
    }

    /// Charges every session on the connection for `bytes` before the
    /// connection holds that much. Returns `false`, with every charge
    /// unchanged, when the connection carries no session or a session has
    /// no memory to spare: the growth is optional and leaves the budget to
    /// the streams that wait for it.
    #[must_use]
    pub fn grow(&self, bytes: u64) -> bool {
        let mut held = lock(&self.0);
        if bytes <= held.bytes {
            return true;
        }
        held.grants.retain(|grant| grant.strong_count() != 0);
        let grants: Vec<_> = held.grants.iter().filter_map(Weak::upgrade).collect();
        if grants.is_empty() {
            return false;
        }
        for (i, grant) in grants.iter().enumerate() {
            if !lock(grant).grow_optional(bytes) {
                for grant in &grants[..i] {
                    lock(grant).resize(held.bytes);
                }
                return false;
            }
        }
        held.bytes = bytes;
        true
    }

    /// Takes over the charge a session made for the connection, brought to
    /// what the connection holds by now. `None` if the session has no room
    /// for that.
    pub(crate) fn hold(&self, mut charge: Reservation) -> Option<Arc<SessionCharge>> {
        let mut held = lock(&self.0);
        if !charge.resize(held.bytes) {
            return None;
        }
        let grant = Arc::new(Mutex::new(charge));
        held.grants.retain(|grant| grant.strong_count() != 0);
        held.grants.push(Arc::downgrade(&grant));
        Some(grant)
    }

    /// Whether `grant` is one of this connection's charges.
    pub(crate) fn holds(&self, grant: &Arc<SessionCharge>) -> bool {
        lock(&self.0)
            .grants
            .iter()
            .any(|known| std::ptr::eq(known.as_ptr(), Arc::as_ptr(grant)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::memory::Ledger;

    #[test]
    fn growth_charges_every_session_or_none() {
        let (wide, narrow) = (Ledger::new(Some(1000)), Ledger::new(Some(100)));
        let memory = ConnectionMemory::new(10);
        assert!(!memory.grow(20), "no session to charge");
        let first = memory.hold(wide.reserve(10).unwrap()).unwrap();
        assert!(memory.grow(20));
        // Charged for the size before the growth; brought up to date.
        let second = memory.hold(narrow.reserve(10).unwrap()).unwrap();
        assert_eq!(lock(&second).bytes(), 20);
        assert!(memory.holds(&first) && memory.holds(&second));
        assert!(!memory.grow(500), "the narrow budget has no room");
        assert_eq!(
            (memory.bytes(), lock(&first).bytes(), lock(&second).bytes()),
            (20, 20, 20)
        );
        drop(second);
        assert!(memory.grow(500));
        assert_eq!(lock(&first).bytes(), 500);
    }
}
