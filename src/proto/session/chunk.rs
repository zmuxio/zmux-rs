//! Write ownership of immutable transport ranges.

use std::ops::{Deref, RangeBounds};
use std::sync::{Arc, Mutex, Weak};

use bytes::{Buf, Bytes};

use super::Backing;
use crate::proto::memory::{Ledger, WriteRoot};

/// A complete immutable allocation retained by a foreign runtime.
/// Construct one [`Chunk`] per owner and derive all views from that chunk.
/// The root must remain immutable and at a stable address until drop.
pub trait ChunkOwner: Send + Sync + 'static {
    /// The complete initialized payload of the allocation.
    fn as_bytes(&self) -> &[u8];
    /// The physical bytes retained, including object overhead and unused capacity.
    fn capacity(&self) -> usize;
}

// The Bytes owner keeps this identity alive even through byte-only
// transports. The weak index never holds a payment or a runtime object.
pub(super) struct OwnerRoot {
    owner: Box<dyn ChunkOwner>,
    backing: Backing,
    payment: Mutex<Option<WriteRoot>>,
}

struct Foreign(Arc<OwnerRoot>);
impl AsRef<[u8]> for Foreign {
    fn as_ref(&self) -> &[u8] {
        self.0.owner.as_bytes()
    }
}

/// A non-owning reference to an immutable root created by [`Chunk::from_owner`].
#[derive(Clone, Debug)]
pub struct WeakChunk(Weak<OwnerRoot>);

impl WeakChunk {
    /// Recover the complete root if any strong view still exists.
    #[must_use]
    pub fn upgrade(&self) -> Option<Chunk> {
        self.0.upgrade().map(Chunk::owned)
    }
}

/// An immutable range of an allocation whose capacity is known. Slices and
/// clones preserve the backing and any reservation already attached to it.
#[derive(Clone, Debug, Default)]
pub struct Chunk {
    pub(crate) bytes: Bytes,
    pub(crate) backing: Backing,
    pub(crate) write: Option<WriteRoot>,
    pub(super) owner: Weak<OwnerRoot>,
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) handoff: Option<super::splice_handoff::HandoffSpan>,
}

struct Exported<T>(
    T,
    #[allow(dead_code)] Option<crate::proto::memory::ExternalHold>,
);
impl<T: AsRef<[u8]>> AsRef<[u8]> for Exported<T> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl Chunk {
    /// An empty chunk.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: Bytes::new(),
            backing: Backing { id: 0, size: 0 },
            write: None,
            owner: Weak::new(),
            #[cfg(all(feature = "tokio", not(loom)))]
            handoff: None,
        }
    }

    /// Take an immutable owner. All clones and slices share its identity,
    /// capacity and lifetime, even if they are submitted independently.
    ///
    /// # Panics
    /// If the owner reports less capacity than its initialized bytes.
    #[must_use]
    pub fn from_owner<O: ChunkOwner>(owner: O) -> Self {
        let capacity = owner.capacity();
        assert!(
            capacity >= owner.as_bytes().len(),
            "owner smaller than its payload"
        );
        Self::owned(Arc::new(OwnerRoot {
            owner: Box::new(owner),
            backing: Backing::new(capacity),
            payment: Mutex::new(None),
        }))
    }

    fn owned(root: Arc<OwnerRoot>) -> Self {
        let weak = Arc::downgrade(&root);
        let backing = root.backing;
        let mut chunk = Self::backed(Bytes::from_owner(Foreign(root)), backing);
        chunk.owner = weak;
        chunk
    }

    /// Index an external immutable root without retaining it or its payment.
    /// Upgrading returns the entire root, including when called on a slice.
    ///
    /// # Panics
    /// If the chunk does not reference a [`Self::from_owner`] root.
    #[must_use]
    pub fn downgrade(&self) -> WeakChunk {
        assert_ne!(self.owner.strong_count(), 0, "expected a ChunkOwner root");
        WeakChunk(self.owner.clone())
    }

    /// Borrows program-static bytes.
    #[must_use]
    pub fn from_static(data: &'static [u8]) -> Self {
        Self::backed(Bytes::from_static(data), Backing::new(data.len()))
    }

    /// Copies data into a backing with a known capacity. Use this for
    /// externally owned views whose original allocation size is unknown.
    #[must_use]
    pub fn copy_from_slice(data: &[u8]) -> Self {
        Self::from(data.to_vec())
    }

    pub(crate) fn backed(bytes: Bytes, backing: Backing) -> Self {
        Self {
            bytes,
            backing,
            write: None,
            owner: Weak::new(),
            #[cfg(all(feature = "tokio", not(loom)))]
            handoff: None,
        }
    }

    /// A chunk over `data` whose backing capacity is `capacity`, counting in
    /// `releases` each time the last view of the allocation is dropped: the
    /// host-contract fixtures' `last_owner_releases`.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    #[must_use]
    pub fn fixture_counted(
        data: Vec<u8>,
        capacity: usize,
        releases: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        struct Counted(Vec<u8>, Arc<std::sync::atomic::AtomicU64>);
        impl AsRef<[u8]> for Counted {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
        impl Drop for Counted {
            fn drop(&mut self) {
                self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        Self::backed(
            Bytes::from_owner(Counted(data, releases)),
            Backing::new(capacity),
        )
    }

    /// Whether no other view owns these bytes.
    pub fn is_unique(&self) -> bool {
        self.bytes.is_unique()
    }

    pub(crate) fn reserve(&mut self, domain: &Arc<Ledger>, previous: Option<&Self>) -> bool {
        if self.is_empty() {
            return true;
        }
        if self.write.is_none()
            && let Some(owner) = self.owner.upgrade()
        {
            let mut payment = owner
                .payment
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if payment.is_none() {
                *payment = domain.write_funding().fund_root(self.backing, 0).ok();
            }
            self.write.clone_from(&payment);
            if self.write.is_none() {
                return false;
            }
        }
        if let Some(root) = self.write.as_ref() {
            if root.belongs_to(domain) {
                if self.bytes.is_unique() {
                    root.reassign(domain);
                }
                if let Some(hold) = root.export(Some(domain), self.backing.size) {
                    self.bytes =
                        Bytes::from_owner(Exported(std::mem::take(&mut self.bytes), Some(hold)));
                }
                return true;
            }
            if self.bytes.is_unique() && root.transferable() {
                return root.move_exclusive(domain);
            }
            // The source may still have aliases in a different budget.
            let backing = Backing::new(self.len());
            let Some(write) = domain.write_funding().fund_root(backing, 0).ok() else {
                return false;
            };
            self.owner = Weak::new();
            self.bytes = Bytes::copy_from_slice(&self.bytes);
            self.backing = backing;
            self.write = Some(write);
            return true;
        }
        let shared = previous
            .filter(|chunk| chunk.backing == self.backing)
            .and_then(|chunk| chunk.write.as_ref())
            .filter(|root| root.belongs_to(domain))
            .cloned();
        let Some(root) = shared.or_else(|| domain.write_funding().fund_root(self.backing, 0).ok())
        else {
            return false;
        };
        if let Some(hold) = root.export(Some(domain), self.backing.size) {
            self.bytes = Bytes::from_owner(Exported(std::mem::take(&mut self.bytes), Some(hold)));
        }
        self.write = Some(root);
        true
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn submit(self, input: &Self) -> Self {
        assert!(
            self.backing == input.backing
                && self.len() == input.len()
                && self.as_ptr() == input.as_ptr(),
            "reserved a different immutable view"
        );
        let root = self.write.as_ref().expect("reserved backing");
        root.accept_root(self.backing.size);
        if let Some(owner) = self.owner.upgrade() {
            let mut payment = owner
                .payment
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if payment.is_none() {
                *payment = Some(root.clone());
            }
        }
        self
    }

    /// Consume one prepaid root slot. A shared root needs no extra payment,
    /// even at a full limit. A foreign grant must stay with its source.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn adopt(
        &mut self,
        paid: &mut crate::proto::memory::Reservation,
        len: usize,
    ) -> bool {
        let owner = self.owner.upgrade();
        let mut payment = owner.as_ref().map(|o| {
            o.payment
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        if let Some(p) = &payment {
            self.write.clone_from(p);
        }
        if let Some(root) = &self.write {
            if !root.belongs_to(paid.domain()) {
                return false;
            }
            paid.domain().usage(|u| u.metadata -= Ledger::ROOT_COST);
        } else {
            let Some(root) = paid.claim_root(self.backing, len) else {
                return false;
            };
            if let Some(p) = payment.as_mut() {
                **p = Some(root.clone());
            }
            self.write = Some(root);
        }
        true
    }

    /// The number of bytes in this view.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the view is empty.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The entire allocation capacity this view can keep alive.
    #[must_use]
    pub fn backing_capacity(&self) -> usize {
        self.backing.size
    }

    /// A subrange of the same backing.
    #[must_use]
    pub fn slice(&self, range: impl RangeBounds<usize>) -> Self {
        let bytes = self.bytes.slice(range);
        #[cfg(all(feature = "tokio", not(loom)))]
        let offset = if self.handoff.is_some() && !bytes.is_empty() {
            bytes.as_ptr() as usize - self.bytes.as_ptr() as usize
        } else {
            0
        };
        self.subrange(
            bytes,
            #[cfg(all(feature = "tokio", not(loom)))]
            offset,
        )
    }

    fn subrange(
        &self,
        bytes: Bytes,
        #[cfg(all(feature = "tokio", not(loom)))] offset: usize,
    ) -> Self {
        if bytes.is_empty() {
            return Self::new();
        }
        #[cfg(all(feature = "tokio", not(loom)))]
        let handoff = self
            .handoff
            .as_ref()
            .map(|span| span.slice(offset, bytes.len()));
        Self {
            bytes,
            backing: self.backing,
            write: self.write.clone(),
            owner: self.owner.clone(),
            #[cfg(all(feature = "tokio", not(loom)))]
            handoff,
        }
    }

    /// Splits at `at`, keeping the prefix and returning the suffix.
    #[must_use]
    pub fn split_off(&mut self, at: usize) -> Self {
        let bytes = self.bytes.split_off(at);
        let suffix = self.subrange(
            bytes,
            #[cfg(all(feature = "tokio", not(loom)))]
            at,
        );
        if self.bytes.is_empty() {
            *self = Self::new();
        } else {
            #[cfg(all(feature = "tokio", not(loom)))]
            self.keep_receipt(0);
        }
        suffix
    }

    /// Splits at `at`, returning the prefix and keeping the suffix.
    #[must_use]
    pub fn split_to(&mut self, at: usize) -> Self {
        let bytes = self.bytes.split_to(at);
        let prefix = self.subrange(
            bytes,
            #[cfg(all(feature = "tokio", not(loom)))]
            0,
        );
        if self.bytes.is_empty() {
            *self = Self::new();
        } else {
            #[cfg(all(feature = "tokio", not(loom)))]
            self.keep_receipt(at);
        }
        prefix
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    fn keep_receipt(&mut self, offset: usize) {
        if let Some(handoff) = &self.handoff {
            self.handoff = Some(handoff.slice(offset, self.bytes.len()));
        }
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        if len == 0 {
            self.clear();
        } else {
            self.bytes.truncate(len);
            #[cfg(all(feature = "tokio", not(loom)))]
            self.keep_receipt(0);
        }
    }

    /// Releases the current range.
    pub fn clear(&mut self) {
        *self = Self::new();
    }

    /// Hands the bytes to a byte-only transport API. The returned owner
    /// keeps the reservation through cloning, slicing, and transport retention.
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        if let Some(root) = self.write.as_ref() {
            let hold = root.export(None, self.backing.size);
            Bytes::from_owner(Exported(self, hold))
        } else {
            self.bytes
        }
    }
}

impl From<Vec<u8>> for Chunk {
    fn from(data: Vec<u8>) -> Self {
        let backing = Backing::new(data.capacity());
        Self::backed(Bytes::from(data), backing)
    }
}

impl PartialEq for Chunk {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for Chunk {}

impl AsRef<[u8]> for Chunk {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Deref for Chunk {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_ref()
    }
}

impl Buf for Chunk {
    fn remaining(&self) -> usize {
        self.len()
    }

    fn chunk(&self) -> &[u8] {
        self.as_ref()
    }

    fn advance(&mut self, count: usize) {
        if count == self.len() {
            self.clear();
        } else {
            self.bytes.advance(count);
            #[cfg(all(feature = "tokio", not(loom)))]
            self.keep_receipt(count);
        }
    }

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        self.split_to(len).into_bytes()
    }
}

/// A fillable buffer that publishes immutable [`Chunk`] views of one allocation.
///
/// Publishing takes the initialized prefix and leaves any unused tail
/// available for another fill. All published prefixes retain the same
/// backing identity and its complete allocation capacity.
#[derive(Debug, Default)]
pub struct ChunkBuffer {
    pub(crate) bytes: bytes::BytesMut,
    backing: Backing,
    write: Option<WriteRoot>,
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) space: Option<Arc<crate::proto::memory::WriteWorkspace>>,
}

impl ChunkBuffer {
    /// Allocates a buffer for up to `capacity` bytes.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let mut buffer = Self::default();
        buffer.replace(Backing::new(capacity), None);
        buffer
    }

    /// Unwritten bytes available in the current tail.
    #[must_use]
    pub fn remaining_capacity(&self) -> usize {
        self.bytes.capacity() - self.bytes.len()
    }

    /// Appends initialized bytes within this allocation.
    ///
    /// # Panics
    ///
    /// Panics if the data exceeds [`Self::remaining_capacity`].
    pub fn extend_from_slice(&mut self, data: &[u8]) {
        assert!(data.len() <= self.remaining_capacity());
        self.bytes.extend_from_slice(data);
    }

    pub(crate) fn prepare(&mut self, size: usize) -> bool {
        if size == 0 || self.bytes.try_reclaim(size) {
            return true;
        }
        let backing = Backing::new(size);
        self.release_storage();
        #[cfg(all(feature = "tokio", not(loom)))]
        let write = if let Some(space) = self.space.as_ref() {
            let Some(write) = space
                .take(backing)
                .or_else(|| space.domain().write_funding().fund_root(backing, 0).ok())
            else {
                return false;
            };
            Some(write)
        } else {
            None
        };
        #[cfg(not(all(feature = "tokio", not(loom))))]
        let write = None;
        self.replace(backing, write);
        true
    }

    fn replace(&mut self, backing: Backing, write: Option<WriteRoot>) {
        self.bytes = bytes::BytesMut::with_capacity(backing.size);
        assert_eq!(self.bytes.capacity(), backing.size);
        self.backing = backing;
        self.write = write;
    }

    pub(crate) fn release_storage(&mut self) {
        self.bytes = bytes::BytesMut::new();
        self.backing = Backing::default();
        self.write = None;
    }

    /// Takes the initialized prefix as an immutable view.
    #[must_use]
    pub fn publish(&mut self) -> Chunk {
        if self.bytes.is_empty() {
            return Chunk::new();
        }
        Chunk {
            bytes: self.bytes.split().freeze(),
            backing: self.backing,
            write: self.write.clone(),
            owner: Weak::new(),
            #[cfg(all(feature = "tokio", not(loom)))]
            handoff: None,
        }
    }
}

impl AsRef<[u8]> for ChunkBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slices_and_byte_only_carriers_return_the_entire_root_at_the_last_view() {
        let ledger = Ledger::new(Some(16 * 1024));
        let mut data = Vec::with_capacity(8192);
        data.extend_from_slice(&[7; 32]);
        let original = Chunk::from(data);
        let mut first = original.slice(..4);
        let mut second = original.slice(4..8);
        assert!(first.reserve(&ledger, None));
        let used = ledger.snapshot().used;
        assert!(used >= 8192);
        assert!(second.reserve(&ledger, None));
        assert_eq!(ledger.snapshot().used, used);
        let mut carrier = second.into_bytes().slice(1..2);
        first.clear();
        assert_eq!(ledger.snapshot().used, used);
        assert_eq!(carrier.as_ref(), &[7]);
        carrier.clear();
        // The last registry entry returns both payload and slot metadata.
        assert_eq!(ledger.snapshot().used, 0);
        assert_eq!(original.len(), 32);
    }

    #[test]
    fn a_backing_can_cross_domains_while_each_ledger_retains_its_own_grant() {
        let a = Ledger::new(Some(16 * 1024));
        let b = Ledger::new(Some(16 * 1024));
        let mut root = Chunk::from(vec![1; 4096]);
        assert!(root.reserve(&a, None));
        let mut forwarded = root.clone();
        assert!(forwarded.reserve(&b, None));
        assert_ne!(root.backing, forwarded.backing);
        let a_used = a.snapshot().used;
        let b_used = b.snapshot().used;
        drop(root);
        assert_eq!(a_used, 4096 + Ledger::ROOT_COST);
        assert_eq!(a.snapshot().used, 0);
        assert_eq!(b.snapshot().used, b_used);
        drop(forwarded);
        assert_eq!(b.snapshot().used, 0);
    }

    #[test]
    fn z19_same_budget_projection_moves_once() {
        let budget = crate::MemoryBudget::new(None);
        let a = budget.0.session();
        let b = budget.0.session();
        let mut root = Chunk::from(vec![1; 4096]);
        assert!(root.reserve(&a, None));
        let before = budget.used();
        budget.set_limit(Some(before)).unwrap();
        assert!(root.reserve(&b, None));
        assert_eq!((a.session_cut().1, b.session_cut().1), (0, before));
        assert_eq!(b.session_cut().4.foreign, 4096);
        assert_eq!(budget.used(), before);
        drop(root);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn z19_transfer_and_export() {
        let a = crate::MemoryBudget::new(None);
        let b = crate::MemoryBudget::new(Some(1));
        let (source, dest) = (a.0.session(), b.0.session());
        let mut root = Chunk::from(vec![3; 8192]);
        let ptr = root.as_ptr();
        assert!(root.reserve(&source, None));
        let initial = a.used();
        assert!(!root.reserve(&dest, None));
        assert_eq!((a.used(), b.used()), (initial, 0));
        b.set_limit(None).unwrap();
        assert!(root.reserve(&dest, None));
        assert_eq!(ptr, root.as_ptr());
        assert_eq!(a.used(), 0);
        assert_eq!(b.snapshot().foreign, 8192);
        assert!(root.reserve(&source, None));
        assert_eq!((a.used(), b.used()), (initial, 0));
        assert_eq!((a.snapshot().foreign, b.snapshot().foreign), (8192, 0));
        assert!(root.reserve(&dest, None));
        assert_eq!(ptr, root.as_ptr());
        let view = root.into_bytes();
        assert_eq!(b.snapshot().net_releasable, 0);
        let copy = view.clone();
        drop(view);
        assert_eq!(b.used(), initial);
        drop(copy);
        assert_eq!(b.snapshot().foreign, 0);
        assert_eq!(b.used(), 0);
    }
}
