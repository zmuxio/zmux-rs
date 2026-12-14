//! Backing identity and external read leases.

use bytes::Bytes;

/// A read buffer of the driver that received data may reference: an
/// identifier that grows with every new buffer of the session, and the
/// bytes the buffer holds alive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Backing {
    /// Grows with every buffer the driver reads into.
    pub(crate) id: u64,
    /// The size of the buffer's allocation.
    pub(crate) size: usize,
}

impl Backing {
    pub(crate) fn new(size: usize) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            size,
        }
    }
}

/// An immutable range together with the allocation that holds it.
#[derive(Debug, Default)]
pub(crate) struct Segment {
    pub(crate) bytes: Bytes,
    pub(crate) backing: Backing,
}

impl Segment {
    /// A reader may have returned its empty tail at Pending while a
    /// range pinned the record. Only its last owner can recycle it.
    pub(crate) fn recycle_record(self, owner: Option<&crate::proto::memory::Ledger>) {
        if !self.bytes.is_empty()
            && let Ok(buffer) = self.bytes.try_into_mut()
        {
            crate::proto::receive::return_streaming(buffer, self.backing.size, owner);
        }
    }
}

pub(super) use loans::ReadLoans;

mod loans {
    use super::{Backing, Bytes};
    use crate::proto::memory::WriteRoot;
    use crate::util::Reclaim;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, PoisonError};

    const LOAN_BYTES: usize = 8 * 1024 * 1024;
    const LOAN_SLOTS: usize = 32_768;

    #[derive(Debug, Default)]
    struct LoanState {
        bytes: usize,
        slots: usize,
        // A datagram already paid for its root. Keep its charge with
        // every lease, including views which outlive the source session.
        roots: HashMap<u64, (usize, Option<WriteRoot>)>,
        unfunded: usize,
        grant: Option<crate::proto::memory::Reservation>,
        /// The most root bytes held at once.
        #[cfg(feature = "test-hooks")]
        peak: usize,
    }

    #[derive(Debug)]
    pub(in crate::proto::session) struct ReadLoans {
        state: Mutex<LoanState>,
        proof: Option<WriteRoot>,
        // Return the last record view without taking the loan lock twice.
        domain: Option<Arc<crate::proto::memory::Ledger>>,
        bytes: usize,
        slots: usize,
    }

    impl Default for ReadLoans {
        fn default() -> Self {
            Self::with_limits(LOAN_BYTES, LOAN_SLOTS)
        }
    }

    impl ReadLoans {
        pub(in crate::proto::session) fn fund(&mut self, grant: crate::proto::memory::Reservation) {
            self.domain = Some(grant.domain().clone());
            self.proof = Some(WriteRoot::prepaid(grant.domain()));
            self.state
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .grant = Some(grant);
        }
        #[cfg(any(test, all(feature = "test-hooks", feature = "tokio")))]
        pub(crate) fn with_slots(slots: usize) -> Self {
            Self::with_limits(LOAN_BYTES, slots)
        }

        /// At most `bytes` of loaned root capacity and `slots` live leases.
        pub(crate) fn with_limits(bytes: usize, slots: usize) -> Self {
            Self {
                state: Mutex::default(),
                proof: None,
                domain: None,
                bytes,
                slots,
            }
        }

        /// The root bytes and lease slots these loans may hold.
        #[cfg(all(
            feature = "test-hooks",
            any(feature = "tokio", feature = "blocking"),
            not(loom)
        ))]
        pub(crate) fn limits(&self) -> (usize, usize) {
            (self.bytes, self.slots)
        }

        /// The root bytes and lease slots held now.
        #[cfg(all(
            feature = "test-hooks",
            any(feature = "tokio", feature = "blocking"),
            not(loom)
        ))]
        pub(crate) fn held(&self) -> (usize, usize) {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            (state.bytes, state.slots)
        }

        /// The most root bytes held at once.
        #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
        pub(crate) fn peak(&self) -> usize {
            self.state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .peak
        }

        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        pub(in crate::proto::session) fn lend(
            self: &Arc<Self>,
            backing: Backing,
            bytes: impl FnOnce() -> Bytes,
        ) -> Option<Bytes> {
            let loan = self.acquire(backing)?;
            Some(loan.attach(bytes()))
        }

        pub(in crate::proto::session) fn acquire(
            self: &Arc<Self>,
            backing: Backing,
        ) -> Option<ReadLoan> {
            self.acquire_backed(backing, None)
        }

        pub(in crate::proto::session) fn acquire_backed(
            self: &Arc<Self>,
            backing: Backing,
            prepaid: Option<&WriteRoot>,
        ) -> Option<ReadLoan> {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.slots == self.slots {
                return None;
            }
            if let Some((count, _)) = state.roots.get_mut(&backing.id) {
                *count += 1;
            } else {
                let charged = state.bytes.checked_add(backing.size)?;
                if charged > self.bytes {
                    return None;
                }
                let old_workspace = state.unfunded.min(crate::proto::receive::MAX_CLASS);
                let was_empty = state.bytes == 0;
                if prepaid.is_none() {
                    let needed = state.unfunded + backing.size;
                    if let Some(grant) = &mut state.grant
                        && needed as u64 > grant.bytes()
                        && !grant.resize_growth(needed as u64)
                    {
                        return None;
                    }
                    state.unfunded = needed;
                }
                state.roots.insert(backing.id, (1, prepaid.cloned()));
                state.bytes = charged;
                if let Some(grant) = &state.grant {
                    grant
                        .domain()
                        .receive_roots(Backing::default(), backing, true, |u| {
                            u.loaned += backing.size as u64;
                            u.workspace += (state.unfunded.min(crate::proto::receive::MAX_CLASS)
                                - old_workspace) as u64;
                            // An outstanding view retains the pool and its whole
                            // progress grant, even when the visible slice is tiny.
                            let old = if was_empty {
                                0
                            } else {
                                crate::proto::receive::MAX_CLASS.max(
                                    state.unfunded
                                        - if prepaid.is_none() { backing.size } else { 0 },
                                )
                            };
                            u.continuing += grant.bytes() - old as u64;
                            if prepaid.is_some() {
                                u.continuing += backing.size as u64;
                            }
                        });
                }
                #[cfg(feature = "test-hooks")]
                {
                    state.peak = state.peak.max(charged);
                }
            }
            state.slots += 1;
            Some(ReadLoan {
                loans: self.clone(),
                backing,
            })
        }
    }

    pub(in crate::proto::session) struct ReadLoan {
        loans: Arc<ReadLoans>,
        backing: Backing,
    }

    impl ReadLoan {
        pub(in crate::proto::session) fn chunk(self, bytes: Bytes) -> crate::Chunk {
            let write = self.loans.proof.clone();
            let backing = self.backing;
            let mut chunk = crate::Chunk::backed(self.attach(bytes), backing);
            chunk.write = write;
            chunk
        }

        fn attach(self, bytes: Bytes) -> Bytes {
            Bytes::from_owner(LoanedBytes { bytes, loan: self })
        }
    }

    impl Drop for ReadLoan {
        fn drop(&mut self) {
            let mut state = self
                .loans
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let (count, _) = state.roots.get_mut(&self.backing.id).expect("live loan");
            *count -= 1;
            if *count == 0 {
                let (_, paid) = state.roots.remove(&self.backing.id).unwrap();
                let old_workspace = state.unfunded.min(crate::proto::receive::MAX_CLASS);
                if paid.is_none() {
                    state.unfunded -= self.backing.size;
                }
                state.roots.reclaim();
                state.bytes -= self.backing.size;
                let keep = state.unfunded.max(crate::proto::receive::MAX_CLASS);
                let still_held = if state.bytes == 0 { 0 } else { keep };
                let workspace =
                    old_workspace - state.unfunded.min(crate::proto::receive::MAX_CLASS);
                if let Some(grant) = &mut state.grant {
                    grant
                        .domain()
                        .receive_roots(self.backing, Backing::default(), true, |u| {
                            u.loaned -= self.backing.size as u64;
                            u.workspace -= workspace as u64;
                            u.continuing -= grant.bytes() - still_held as u64;
                            if paid.is_some() {
                                u.continuing -= self.backing.size as u64;
                            }
                        });
                    assert!(grant.resize(keep as u64));
                }
            }
            state.slots -= 1;
        }
    }

    struct LoanedBytes {
        bytes: Bytes,
        loan: ReadLoan,
    }

    impl Drop for LoanedBytes {
        fn drop(&mut self) {
            // The receive queue and reader may both be gone by now.
            // Release the view before returning the loan's grant.
            super::Segment {
                bytes: std::mem::take(&mut self.bytes),
                backing: self.loan.backing,
            }
            .recycle_record(self.loan.loans.domain.as_deref());
        }
    }

    impl AsRef<[u8]> for LoanedBytes {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn loans_charge_the_root_once_and_release_at_the_last_slice() {
            let loans = Arc::new(ReadLoans::with_slots(2));
            let full = Backing::new(LOAN_BYTES);
            let next = Backing::new(1);
            let first = loans.acquire(full).unwrap();
            let second = loans.acquire(full).unwrap();
            assert!(loans.acquire(full).is_none());
            drop(first);
            assert!(loans.acquire(next).is_none());
            drop(second);
            assert!(loans.acquire(next).is_some());
        }
    }
}
