//! Per-stream state: the sending and receiving parts of RFC 9000 Section 3
//! with the zmux deltas (Reliable Size, preambles, early data).

use crate::util::Reclaim;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use bytes::{Buf, Bytes, BytesMut};

use super::ranges::RangeSet;
use super::reasm::Arrived;
use super::recv_store::{ReceiveQueue, ReceiveStore, Source};
use super::tuner::WindowUse;
use super::{Backing, Chunk};
use crate::proto::frame::{Dir, Priority};
use crate::proto::memory::{Funds, Ledger, Reservation, Storage, WritePlan, WriteRoot};
use crate::proto::meter::{Count, Meter};
use crate::util::{CapacityPool, usize_sat};

/// A handle to a stream in a session. It stays valid until the stream's
/// state is discarded; a stale handle is reported as a closed stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamKey {
    pub(crate) slot: u32,
    pub(crate) generation: u32,
}

/// RFC 9000 Section 3.1 sending-part states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SendState {
    /// Opened, nothing sent.
    Ready,
    /// Sending data.
    Send,
    /// Everything up to the FIN was sent; waiting for acknowledgement
    /// (multipath only: outside multipath a written FIN is acknowledged).
    DataSent,
    /// Everything up to the FIN was acknowledged.
    DataRecvd,
    /// A reset is pending or was written.
    ResetSent,
    /// The reset was written.
    ResetRecvd,
}

impl SendState {
    pub(crate) fn is_terminal(self) -> bool {
        matches!(self, Self::DataRecvd | Self::ResetRecvd)
    }
}

/// RFC 9000 Section 3.2 receiving-part states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecvState {
    Recv,
    SizeKnown,
    DataRecvd,
    DataRead,
    ResetRecvd,
    ResetRead,
}

impl RecvState {
    pub(crate) fn is_terminal(self) -> bool {
        matches!(self, Self::DataRead | Self::ResetRead)
    }
}

/// The size of the chunks `write` copies into.
const CHUNK: usize = 64 * 1024;
/// The smallest first chunk of a stream.
const SMALL_CHUNK: usize = 1024;
/// What a session pays for in advance, so that writes proceed while the
/// budget has no room: two half-size blocks or one twice that size, each
/// with a first segment directory.
pub(super) const SEND_SPACE: u64 =
    (CHUNK / 2) as u64 + 2 * (Ledger::ROOT_COST + 4 * size_of::<Seg>() as u64);
/// Chunks a batch being written may still reference, and one more.
const IN_FLIGHT: usize = super::DEFAULT_BATCH / CHUNK + 1;

/// Released chunks of the session's send buffers, reused by any stream once
/// nothing references them any more (a steady transfer allocates nothing).
/// Bounded by the session's send buffer, and counted in its memory; streams
/// themselves keep none, so an idle stream holds only its tail.
#[derive(Debug, Default)]
pub(crate) struct ChunkPool {
    // Shared budgets keep only reclaimable blocks. A private session
    // keeps a bounded set of charged anchors, including in-flight views.
    anchors: Vec<SendTail>,
    directory: Option<Box<Reservation>>,
    pub(super) domain: Option<Arc<Ledger>>,
    cap: usize,
}

impl ChunkPool {
    /// Keeps at most the chunks of `bytes` of send buffer, and those a
    /// batch may still reference.
    pub(crate) fn set_limit(&mut self, bytes: u64) {
        self.cap = usize::try_from(bytes / CHUNK as u64)
            .unwrap_or(usize::MAX)
            .saturating_add(IN_FLIGHT);
        self.truncate_idle(self.cap);
    }

    fn truncate_idle(&mut self, cap: usize) {
        let n = self.anchors.len().saturating_sub(cap);
        self.anchors.truncate(cap);
        if n > 0
            && let Some(d) = &self.domain
            && d.tracks_idle_cache()
        {
            d.usage(|u| u.idle -= (n * CHUNK) as u64);
        }
        if cap == 0 && self.directory.is_some() {
            self.return_directory();
        }
    }

    fn return_directory(&mut self) {
        if self.anchors.capacity() != 0 {
            give_write_storage(&CHUNK_STORAGE, std::mem::take(&mut self.anchors).into());
        }
        self.directory = None;
    }

    // Pay the peak before growing, including both directory allocations.
    // A refused optional cache entry simply releases its original root.
    #[cold]
    fn grow(&mut self) -> bool {
        let capacity = self
            .anchors
            .capacity()
            .saturating_mul(2)
            .max(4)
            .min(self.cap);
        let bytes = (capacity * size_of::<SendTail>() + size_of::<Reservation>()) as u64;
        if let Some(domain) = &self.domain
            && !domain.tracks_idle_cache()
        {
            if let Some(grant) = &mut self.directory {
                let overlap = (self.anchors.capacity() * size_of::<SendTail>()) as u64;
                if !grant.resize_growth(bytes + overlap) {
                    return false;
                }
            } else if let Some(grant) = domain.reserve_growth(bytes) {
                self.directory = Some(Box::new(grant));
            } else {
                return false;
            }
        }
        let mut queue = std::mem::take(&mut self.anchors).into();
        grow_write_storage(&CHUNK_STORAGE, &mut queue, capacity);
        self.anchors = queue.into();
        if let Some(grant) = &mut self.directory {
            assert!(grant.resize(bytes));
        }
        true
    }

    fn put(&mut self, mut tail: SendTail) {
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        if self.domain.as_ref().is_some_and(|d| d.starved()) {
            return;
        }
        if tail.backing.size != CHUNK
            || self.anchors.len() >= self.cap
            || self.domain.as_ref().is_some_and(|d| d.pressure())
        {
            return;
        }
        let private = self.domain.as_ref().is_some_and(|d| !d.tracks_idle_cache());
        if !private && !tail.bytes.try_reclaim(CHUNK) {
            return;
        }
        if self.anchors.len() == self.anchors.capacity() && !self.grow() {
            return;
        }
        if !private {
            tail.write = None;
            if let Some(domain) = &self.domain {
                domain.usage(|u| u.idle += CHUNK as u64);
            }
        }
        self.anchors.push(tail);
    }

    fn take(&mut self, source: Funds) -> Option<SendTail> {
        let Some(domain) = &self.domain else {
            return self.anchors.pop();
        };
        if !domain.tracks_idle_cache() {
            // The original token stays with the anchor. Reusing it needs
            // neither a registry lookup nor a refund/regrant window.
            let i = self
                .anchors
                .iter_mut()
                .position(|t| t.bytes.try_reclaim(CHUNK))?;
            return Some(self.anchors.swap_remove(i));
        }
        let mut tail = self.anchors.pop()?;
        domain.usage(|u| u.idle -= CHUNK as u64);
        tail.write = Some(domain.funding(source).fund_root(tail.backing, 0).ok()?);
        Some(tail)
    }

    fn allocate(&mut self, size: usize, source: Funds) -> Option<SendTail> {
        let backing = Backing::new(size);
        let write = match &self.domain {
            Some(domain) => Some(domain.funding(source).fund_root(backing, 0).ok()?),
            None => None,
        };
        let bytes = BytesMut::with_capacity(size);
        assert_eq!(bytes.capacity(), size);
        Some(SendTail {
            bytes,
            backing,
            write,
        })
    }

    pub(super) fn clear_idle(&mut self) {
        self.truncate_idle(0);
    }

    #[cfg(feature = "test-hooks")]
    pub(super) fn send_storage(slab: &Slab) -> (usize, usize, usize) {
        let mut segments = 0;
        let mut carries = 0;
        let mut seen = std::collections::HashSet::new();
        let mut payload = 0;
        for send in slab.keys().filter_map(|key| slab.get(key)?.send.as_ref()) {
            segments += send.buf.segs.capacity() * size_of::<Seg>();
            let mp = send.mp();
            carries += (mp.carried.capacity() + mp.copies.capacity()) * size_of::<Carry>();
            for root in send
                .buf
                .segs
                .iter()
                .map(|s| s.bytes.backing)
                .chain([send.buf.tail.backing])
            {
                if seen.insert(root.id) {
                    payload += root.size;
                }
            }
        }
        (payload, segments, carries)
    }

    /// Heap bytes held.
    pub(super) fn memory(&self, slab: &Slab) -> usize {
        // A suspended stream can hold a tiny slice of a large send
        // allocation, or many pieces of one root across several streams.
        let mut seen = std::collections::HashSet::new();
        let mut total = self.anchors.capacity() * size_of::<SendTail>()
            + self.directory.as_deref().map_or(0, size_of_val);
        let mut count = |root: Backing| {
            if root.size != 0 && seen.insert(root.id) {
                root.size
            } else {
                0
            }
        };
        for tail in &self.anchors {
            total += count(tail.backing);
        }
        for send in slab.keys().filter_map(|key| slab.get(key)?.send.as_ref()) {
            if let Some(a) = &send.waits.age {
                total += size_of::<Age>() + a.marks.capacity() * size_of::<(u64, Instant)>();
            }
            if let Some(mp) = &send.mp {
                total += size_of::<SendMp>()
                    + mp.range_bytes()
                    + mp.rr.capacity() * size_of::<(u64, f64)>()
                    + (mp.carried.capacity() + mp.copies.capacity()) * size_of::<Carry>();
            }
            let buf = &send.buf;
            total += buf.seg_space.as_deref().map_or(0, size_of_val);
            total += buf.segs.capacity() * size_of::<Seg>() + count(buf.tail.backing);
            for seg in &buf.segs {
                total += count(seg.bytes.backing);
            }
        }
        total
    }
}

static CHUNK_STORAGE: Mutex<CapacityPool<VecDeque<SendTail>>> =
    Mutex::new(CapacityPool::new(super::DEFAULT_BATCH));

impl Drop for ChunkPool {
    fn drop(&mut self) {
        self.clear_idle();
        self.return_directory();
    }
}

/// Stream data that the application wrote, in order, copied at most once:
/// `write` copies into `tail`, a growing buffer that reclaims its space in
/// place once what was taken from it is released (a steady transfer
/// allocates nothing), and `write_chunk` chunks are referenced. Runs of
/// [`super::COPY_THRESHOLD`] bytes or more leave as references (`tail` is
/// frozen into a segment for that), so bulk data goes from the
/// application's buffer to the carrier with one copy; smaller runs are
/// copied into the batch, which merges small frames.
///
/// A cursor separates the bytes already sent from the unsent ones. Outside
/// multipath, sent bytes are dropped at once; in a multipath session they
/// stay until a `PIPE_ACK` covers them and are
/// read again for reinjection.
#[derive(Debug, Default)]
pub(crate) struct SendBuf {
    /// Frozen data (chunks, and `tail` data that was referenced), oldest
    /// first; all of it precedes `tail`.
    segs: VecDeque<Seg>,
    seg_space: Option<Box<SegmentSpace>>,
    /// Data copied from `write`, after every segment: a chunk filled up to
    /// its capacity, never grown in place.
    tail: SendTail,
    /// Unsent bytes (after the cursor).
    len: u64,
    /// Sent bytes still held (before the cursor).
    kept: u64,
    /// The cursor: the index of its segment (`segs.len()` for `tail`) and
    /// the offset in it.
    seg: usize,
    seg_off: usize,
    #[cfg(all(feature = "tokio", not(loom)))]
    has_handoffs: bool,
}

#[derive(Debug)]
struct SegmentSpace {
    grant: Reservation,
    leased: usize,
    pending: bool,
}

impl SegmentSpace {
    fn new(grant: Reservation) -> Self {
        Self {
            grant,
            leased: 0,
            pending: false,
        }
    }

    // Only descriptors promised but not yet allocated are metadata.
    fn activate(&mut self) {
        if self.pending {
            self.pending = false;
            self.grant
                .domain()
                .usage(|u| u.metadata -= self.grant.bytes());
        }
    }

    fn trim(&mut self, bytes: u64) {
        assert!(self.grant.resize(bytes));
    }
}

impl Drop for SegmentSpace {
    fn drop(&mut self) {
        self.activate();
    }
}

#[derive(Debug, Default)]
struct SendTail {
    bytes: BytesMut,
    backing: Backing,
    write: Option<WriteRoot>,
}

#[derive(Debug)]
struct Seg {
    /// Exclusive offset in the current sequence of frozen segments.
    /// Releasing a prefix never renumbers the remaining segments.
    end: u64,
    gap: Option<(u64, crate::proto::memory::GapPin)>,
    bytes: Chunk,
    /// A full copied block cannot be reused until this segment leaves.
    /// Keep its empty handle here so in-flight data occupies no pool slots.
    anchor: Option<BytesMut>,
}

/// Empty segment arrays shared between writers. Each active array is charged
/// to its session for as long as it holds that storage.
static SEGMENT_POOL: Mutex<CapacityPool<VecDeque<Seg>>> =
    Mutex::new(CapacityPool::new(super::DEFAULT_BATCH));

pub(super) fn storage_pressure(active: bool) {
    CapacityPool::pressure(&SEGMENT_POOL, active);
    CapacityPool::pressure(&CHUNK_STORAGE, active);
}

fn give_write_storage<T>(pool: &Mutex<CapacityPool<VecDeque<T>>>, mut array: VecDeque<T>) {
    array.clear();
    let bytes = array.capacity() * size_of::<T>();
    pool.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .give(bytes, array);
}

#[cold]
fn grow_write_storage<T>(
    pool: &Mutex<CapacityPool<VecDeque<T>>>,
    current: &mut VecDeque<T>,
    capacity: usize,
) {
    let bytes = capacity * size_of::<T>();
    let saved = pool
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take(bytes..=bytes);
    let mut array = saved.unwrap_or_else(|| VecDeque::with_capacity(capacity));
    assert_eq!(array.capacity(), capacity);
    array.append(current);
    give_write_storage(pool, std::mem::replace(current, array));
}

impl Drop for SendBuf {
    fn drop(&mut self) {
        give_write_storage(&SEGMENT_POOL, std::mem::take(&mut self.segs));
    }
}

impl SendBuf {
    /// Unsent bytes.
    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Sent bytes still held for retransmission.
    pub(crate) fn kept(&self) -> u64 {
        self.kept
    }

    /// The bytes of run `i` (a segment, or `tail` for `segs.len()`).
    fn run(&self, i: usize) -> &[u8] {
        self.segs
            .get(i)
            .map_or(&self.tail.bytes[..], |s| &s.bytes[..])
    }

    fn frozen_end(&self) -> u64 {
        self.segs.back().map_or(0, |seg| seg.end)
    }

    fn floor(&self) -> u64 {
        self.segs
            .front()
            .map_or(0, |seg| seg.end - seg.bytes.len() as u64)
    }

    /// Locate a byte relative to the retained prefix. An index past the
    /// frozen segments addresses the mutable tail.
    fn locate(&self, off: u64) -> (usize, usize) {
        let pos = self.floor() + off;
        let index = self.segs.partition_point(|seg| seg.end <= pos);
        let start = if index == 0 {
            self.floor()
        } else {
            self.segs[index - 1].end
        };
        (index, usize_sat(pos - start))
    }

    fn block_size(&self, want: usize) -> usize {
        if self.segs.is_empty() && self.kept == 0 && self.tail.bytes.is_empty() {
            want.clamp(SMALL_CHUNK, CHUNK).next_power_of_two()
        } else {
            CHUNK
        }
    }

    // Grow the directory before acquiring the new root. Only the net
    // directory growth overlaps the new root.
    pub(super) fn push_peak(&self, root: u64) -> u64 {
        let Some(new) = self.segment_growth(1 + usize::from(!self.tail.bytes.is_empty())) else {
            return root;
        };
        let size = size_of::<Seg>() as u64;
        (new as u64 * size).max(root.saturating_add((new - self.funded_slots()) as u64 * size))
    }

    /// Quote a replacement while the old directory is still live.
    /// A simulation can reach the address-space limit without allocating.
    fn quote_growth(capacity: &mut usize, room: &mut u64) -> bool {
        let next = capacity.saturating_mul(2).max(4);
        if next > isize::MAX.cast_unsigned() / size_of::<Seg>() {
            return false;
        }
        let cost = (next * size_of::<Seg>()) as u64;
        if *room < cost {
            return false;
        }
        *room -= cost - (*capacity * size_of::<Seg>()) as u64;
        *capacity = next;
        true
    }

    /// Whether a copy of `n` bytes fits the storage the buffer already has.
    #[inline]
    pub(super) fn fits(&self, n: u64) -> bool {
        n <= (self.tail.bytes.capacity() - self.tail.bytes.len()) as u64
            && (!self.tail.bytes.is_empty()
                || self.segs.len() + self.leased() < self.funded_slots())
    }

    /// Select the longest prefix `source` covers against one registry
    /// snapshot. If no directory replacement is needed, bind a fresh root in
    /// that same critical section. A repeated view reuses the last segment
    /// directly.
    pub(super) fn plan(
        &self,
        logical: u64,
        domain: &Arc<Ledger>,
        view: Option<&mut Chunk>,
        receipt: bool,
        source: Funds,
    ) -> WritePlan {
        let tail = (self.tail.bytes.capacity() - self.tail.bytes.len()) as u64;
        let mut slots = self.segs.len() + self.leased();
        let mut capacity = self.funded_slots();
        let new_slot = self.tail.bytes.is_empty() && tail != 0;
        let mut plan = WritePlan {
            source,
            ..WritePlan::default()
        };
        if view.is_none() && self.fits(logical) {
            plan.consider(logical, 0, Storage::Blocks);
            return plan;
        }
        let directory = self.push_peak(0);
        if let Some(data) = view.as_ref()
            && directory == 0
            && (data.write.as_ref().is_some_and(|r| r.belongs_to(domain))
                || (data.write.is_none()
                    && self
                        .segs
                        .back()
                        .is_some_and(|s| s.bytes.backing == data.backing)))
        {
            plan.consider(logical, 0, Storage::Shared);
            return plan;
        }
        let funding = domain.funding(source);
        let (mut room, mut cached) = (funding.room(), funding.cached());
        let overhead = if cached == 0 { Ledger::ROOT_COST } else { 0 };
        let mut compact = false;
        if let Some(data) = view {
            compact = data.write.as_ref().is_some_and(|root| {
                !root.belongs_to(domain) && (!data.bytes.is_unique() || !root.transferable())
            });
            if !compact {
                let need = self.push_peak(funding.root(data));
                if need <= room {
                    if directory == 0 && data.write.is_none() && data.owner.strong_count() == 0 {
                        data.write = Some(funding.fund_root(data.backing, 0).expect("priced root"));
                    }
                    plan.consider(logical, need, Storage::Shared);
                    return plan;
                }
                plan.consider(0, need, Storage::Shared);
            }
        }
        // Short of a full block, the session's own space pays for less.
        let small = self.block_size(1) == SMALL_CHUNK || funding.owns(CHUNK as u64 + overhead);
        drop(funding);
        // A foreign alias or delivery receipt can require a separately
        // owned exact copy. Ordinary copies use the existing tail first.
        if receipt || compact {
            let need = self.push_peak(1 + overhead);
            let len = if room >= need {
                let growth = self
                    .segment_growth(1 + usize::from(!self.tail.bytes.is_empty()))
                    .map_or(0, |n| ((n - capacity) * size_of::<Seg>()) as u64);
                logical.min(room.saturating_sub(growth + overhead))
            } else {
                0
            };
            plan.consider(len, need, Storage::Exact);
            if receipt {
                return plan;
            }
        }
        let need = if tail > 0 {
            if new_slot { directory } else { 0 }
        } else {
            let block = if small { SMALL_CHUNK } else { CHUNK };
            self.push_peak(block as u64 + overhead)
        };
        plan.consider(0, need, Storage::Blocks);
        if new_slot && slots == capacity && !Self::quote_growth(&mut capacity, &mut room) {
            return plan;
        }
        slots += usize::from(!self.tail.bytes.is_empty() || new_slot);
        let mut available = tail;
        while available < logical {
            if slots == capacity && !Self::quote_growth(&mut capacity, &mut room) {
                break;
            }
            // Consecutive full chunks have the same price up to the
            // next segment growth or exhaustion of cached ownership slots.
            let overhead = if cached == 0 { Ledger::ROOT_COST } else { 0 };
            let price = CHUNK as u64 + overhead;
            let blocks = crate::proto::memory::CopyBlocks {
                tail: 0,
                block: CHUNK as u64,
                price,
            };
            let mut count =
                (capacity - slots).min(usize_sat(blocks.room(room, u64::MAX) / CHUNK as u64));
            if cached != 0 {
                count = count.min(cached);
                cached -= count;
            }
            if count == 0 {
                // A lone tail can be smaller than one full chunk.
                if available == 0 && small {
                    let bytes = room.saturating_sub(overhead);
                    if bytes >= SMALL_CHUNK as u64 {
                        available += 1u64 << bytes.ilog2();
                    }
                }
                break;
            }
            available = available.saturating_add(count as u64 * CHUNK as u64);
            room -= count as u64 * price;
            slots += count;
        }
        plan.consider(available.min(logical), need, Storage::Blocks);
        plan
    }

    /// Owner copies pay for both the overlapping directory replacement
    /// and the new backing before allocating the payload.
    pub(super) fn exact_copy(
        &mut self,
        data: &Chunk,
        n: usize,
        pool: &ChunkPool,
        source: Funds,
    ) -> Option<Chunk> {
        if !self.reserve_segments(1 + usize::from(!self.tail.bytes.is_empty()), pool, source) {
            return None;
        }
        let backing = Backing::new(n);
        let write = pool
            .domain
            .as_ref()?
            .funding(source)
            .fund_root(backing, 0)
            .ok()?;
        let mut copy = Chunk::backed(Bytes::copy_from_slice(&data[..n]), backing);
        copy.write = Some(write);
        #[cfg(all(feature = "tokio", not(loom)))]
        copy.handoff.clone_from(&data.handoff);
        Some(copy)
    }

    pub(crate) fn push_slice(
        &mut self,
        mut data: &[u8],
        pool: &mut ChunkPool,
        source: Funds,
    ) -> usize {
        let original = data.len();
        while !data.is_empty() {
            let room = self.tail.bytes.capacity() - self.tail.bytes.len();
            if room == 0 {
                if !self.next_chunk(data.len(), pool, source) {
                    break;
                }
                continue;
            }
            if self.tail.bytes.is_empty() && !self.reserve_segments(1, pool, source) {
                break;
            }
            let k = room.min(data.len());
            self.tail.bytes.extend_from_slice(&data[..k]);
            data = &data[k..];
        }
        let written = original - data.len();
        self.len += written as u64;
        written
    }

    /// Starts a new charged tail when the current one is full.
    fn next_chunk(&mut self, want: usize, pool: &mut ChunkPool, source: Funds) -> bool {
        // Every new tail has a slot reserved for when it is frozen.
        self.freeze_tail();
        if !self.reserve_segments(1, pool, source) {
            return false;
        }
        let size = self.block_size(want);
        if self
            .tail
            .bytes
            .try_reclaim(size.min(self.tail.backing.size))
            && self.tail.bytes.capacity() != 0
            && (self.tail.bytes.capacity() >= size || self.tail.bytes.capacity() >= want)
        {
            return true;
        }
        pool.put(std::mem::take(&mut self.tail));
        let Some(tail) = pool
            .take(source)
            .or_else(|| pool.allocate(size, source))
            .or_else(|| {
                // The session's own space may still cover a smaller block.
                let small = want.clamp(SMALL_CHUNK, CHUNK).next_power_of_two();
                (source == Funds::Own && small < size).then(|| pool.allocate(small, source))?
            })
        else {
            return false;
        };
        self.tail = tail;
        true
    }

    pub(crate) fn push_bytes(&mut self, data: &mut Chunk, pool: &ChunkPool, source: Funds) -> bool {
        if data.is_empty() {
            return true;
        }
        if !self.reserve_segments(1 + usize::from(!self.tail.bytes.is_empty()), pool, source)
            || pool
                .domain
                .as_ref()
                .is_some_and(|domain| !data.reserve(domain, self.segs.back().map(|seg| &seg.bytes)))
        {
            return false;
        }
        self.freeze_tail();
        self.len += data.len() as u64;
        #[cfg(all(feature = "tokio", not(loom)))]
        {
            self.has_handoffs |= data.handoff.is_some();
        }
        self.segs.push_back(Seg {
            end: self.frozen_end() + data.len() as u64,
            gap: None,
            bytes: std::mem::take(data),
            anchor: None,
        });
        true
    }

    fn leased(&self) -> usize {
        self.seg_space.as_ref().map_or(0, |s| s.leased)
    }

    // A lease can reserve descriptors before materializing a directory.
    // No high-water array survives cancellation of unsubmitted work.
    fn funded_slots(&self) -> usize {
        self.seg_space
            .as_ref()
            .filter(|s| s.pending)
            .map_or(self.segs.capacity(), |s| {
                usize_sat(s.grant.bytes()) / size_of::<Seg>()
            })
    }

    fn materialize_slots(&mut self) {
        if let Some(space) = self.seg_space.as_mut()
            && space.pending
        {
            space.activate();
            grow_write_storage(
                &SEGMENT_POOL,
                &mut self.segs,
                usize_sat(space.grant.bytes()) / size_of::<Seg>(),
            );
        }
    }

    fn segment_growth(&self, additional: usize) -> Option<usize> {
        let needed = (self.segs.len() + self.leased()).saturating_add(additional);
        let old = self.funded_slots();
        (needed > old).then(|| needed.max(old.saturating_mul(2)).max(4))
    }

    // A shared root must still admit a head view ahead of its outstanding
    // lease at zero headroom. Copy reservations use the normal first tier.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn deferred_slots(&self, segments: usize, shared: bool) -> Option<usize> {
        if self.segs.capacity() == 0 && self.tail.bytes.is_empty() && self.leased() == 0 {
            Some(if shared {
                segments.saturating_add(1)
            } else {
                segments.max(4)
            })
        } else {
            None
        }
    }

    // The old array remains live until the replacement is populated.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(super) fn lease_peak(&self, cost: u64, segments: usize, shared: bool) -> (u64, u64) {
        if let Some(segments) = self.deferred_slots(segments, shared) {
            let total =
                cost.saturating_add((segments as u64).saturating_mul(size_of::<Seg>() as u64));
            return (total, total);
        }
        let Some(new) =
            self.segment_growth(segments.saturating_add(usize::from(!self.tail.bytes.is_empty())))
        else {
            return (cost, cost);
        };
        let old = self.funded_slots();
        let size = size_of::<Seg>() as u64;
        let growth = ((new - old) as u64).saturating_mul(size);
        let retained = cost.saturating_add(growth);
        ((new as u64).saturating_mul(size).max(retained), retained)
    }

    // The caller has secured max(replacement, payload + net growth).
    // Move the net increment to the directory. The balance also funds
    // overlap while the old directory is being emptied.
    fn replace_segments(&mut self, new: usize, payment: Option<&mut Reservation>) {
        self.materialize_slots();
        let delta = ((new - self.segs.capacity()) * size_of::<Seg>()) as u64;
        if let Some(payment) = payment {
            let extra = payment.split_off(delta);
            if let Some(space) = self.seg_space.as_mut() {
                space.grant.absorb(extra);
            } else {
                self.seg_space = Some(Box::new(SegmentSpace::new(extra)));
            }
        }
        grow_write_storage(&SEGMENT_POOL, &mut self.segs, new);
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(super) fn lease_segments(
        &mut self,
        segments: usize,
        payment: &mut Reservation,
        shared: bool,
    ) {
        if let Some(slots) = self.deferred_slots(segments, shared) {
            let bytes = (slots * size_of::<Seg>()) as u64;
            let extra = payment.split_off(bytes);
            extra.domain().usage(|u| u.metadata += bytes);
            let space = if let Some(space) = self.seg_space.as_mut() {
                space.grant.absorb(extra);
                space
            } else {
                self.seg_space.insert(Box::new(SegmentSpace::new(extra)))
            };
            space.pending = true;
            space.leased += segments;
            return;
        }
        if let Some(new) = self.segment_growth(segments + usize::from(!self.tail.bytes.is_empty()))
        {
            self.replace_segments(new, Some(payment));
        }
        if segments != 0 {
            self.seg_space.as_mut().unwrap().leased += segments;
        }
    }
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(super) fn return_segments(&mut self, segments: usize, submit: bool) {
        if submit {
            self.materialize_slots();
        }
        if let Some(space) = self.seg_space.as_mut() {
            if space.pending {
                if space.leased == segments {
                    self.seg_space = None;
                    return;
                }
                // Readiness may briefly borrow the prepaid head, then
                // cancel. Keep it available for the write it just woke.
                let keep = ((space.leased - segments + 1) * size_of::<Seg>()) as u64;
                if space.leased * size_of::<Seg>() == usize_sat(space.grant.bytes())
                    && space.grant.bytes() > keep
                {
                    let refund = space.grant.bytes() - keep;
                    space.grant.domain().usage(|u| u.metadata -= refund);
                    space.trim(keep);
                }
            }
            space.leased -= segments;
        }
    }

    pub(super) fn reserve_segments(
        &mut self,
        additional: usize,
        pool: &ChunkPool,
        source: Funds,
    ) -> bool {
        let Some(new) = self.segment_growth(additional) else {
            self.materialize_slots();
            return true;
        };
        let mut payment = if let Some(domain) = &pool.domain {
            let bytes = (new * size_of::<Seg>()) as u64;
            let Some(grant) = domain.reserve_from(bytes, source) else {
                return false;
            };
            Some(grant)
        } else {
            None
        };
        self.replace_segments(new, payment.as_mut());
        true
    }

    /// Moves `tail`'s data into a segment, so that it can be referenced
    /// (or a chunk can follow it); the cursor keeps its place.
    fn freeze_tail(&mut self) {
        if !self.tail.bytes.is_empty() {
            let frozen = self.tail.bytes.split().freeze();
            let backing = self.tail.backing;
            let (anchor, write) = if backing.size == CHUNK && self.tail.bytes.capacity() == 0 {
                let tail = std::mem::take(&mut self.tail);
                (Some(tail.bytes), tail.write)
            } else {
                (None, self.tail.write.clone())
            };
            self.segs.push_back(Seg {
                end: self.frozen_end() + frozen.len() as u64,
                gap: None,
                anchor,
                bytes: Chunk {
                    bytes: frozen,
                    owner: std::sync::Weak::new(),
                    backing,
                    write,
                    #[cfg(all(feature = "tokio", not(loom)))]
                    handoff: None,
                },
            });
            // A cursor at the end of the frozen data moves to what follows.
            if self.seg < self.segs.len() && self.seg_off >= self.segs[self.seg].bytes.len() {
                self.seg += 1;
                self.seg_off = 0;
            }
        }
    }

    /// The length of the next contiguous unsent run.
    pub(crate) fn front_len(&self) -> usize {
        self.run(self.seg).len() - self.seg_off
    }

    /// The length of the next write from the front, and whether to share its backing.
    pub(super) fn front_for_write(&self, remaining: usize, threshold: usize) -> (usize, bool) {
        let count = self.front_len().min(remaining);
        #[cfg(all(feature = "tokio", not(loom)))]
        if self.has_handoffs
            && self
                .segs
                .get(self.seg)
                .is_some_and(|seg| seg.bytes.handoff.is_some())
        {
            return (count, true);
        }
        (count, count >= threshold)
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(super) fn visit_handoffs(
        &self,
        off: u64,
        len: usize,
        mut visit: impl FnMut(usize, super::splice_handoff::HandoffSpan),
    ) {
        if !self.has_handoffs || len == 0 {
            return;
        }
        let (first, mut skip) = self.locate(off);
        let mut remaining = len;
        for segment in self.segs.range(first..) {
            let size = segment.bytes.len();
            let count = remaining.min(size - skip);
            if let Some(handoff) = &segment.bytes.handoff {
                visit(len - remaining, handoff.slice(skip, count));
            }
            remaining -= count;
            if remaining == 0 {
                return;
            }
            skip = 0;
        }
    }

    /// Moves the cursor over `n` bytes of its run.
    fn advance_cursor(&mut self, n: usize) {
        self.seg_off += n;
        if self.seg < self.segs.len() && self.seg_off >= self.segs[self.seg].bytes.len() {
            self.seg += 1;
            self.seg_off = 0;
        }
        self.len -= n as u64;
        self.kept += n as u64;
    }

    /// Copies up to `dst.len()` unsent bytes into `dst` and moves them to
    /// the sent side; without `retain` they are dropped. Returns the number
    /// copied.
    pub(crate) fn copy_to(&mut self, dst: &mut [u8], retain: bool, pool: &mut ChunkPool) -> usize {
        let mut done = 0;
        while done < dst.len() && self.len > 0 {
            let run = &self.run(self.seg)[self.seg_off..];
            let k = (dst.len() - done).min(run.len());
            dst[done..done + k].copy_from_slice(&run[..k]);
            self.advance_cursor(k);
            done += k;
        }
        if !retain {
            self.release(self.kept, pool);
        }
        done
    }

    /// Takes up to `max` bytes of the front run without copying.
    pub(crate) fn take_shared(&mut self, max: usize, retain: bool, pool: &mut ChunkPool) -> Chunk {
        if self.seg == self.segs.len() {
            self.freeze_tail();
        }
        let Some(c) = self.segs.get(self.seg).map(|s| &s.bytes) else {
            return Chunk::new();
        };
        let k = (c.len() - self.seg_off).min(max);
        let out = c.slice(self.seg_off..self.seg_off + k);
        self.advance_cursor(k);
        if !retain {
            self.release(self.kept, pool);
        }
        out
    }

    /// Moves every sent byte still held back to the unsent side: they are
    /// sent again from the first (carrier early data that was rejected).
    pub(crate) fn rewind(&mut self) {
        self.len += self.kept;
        self.kept = 0;
        self.seg = 0;
        self.seg_off = 0;
    }

    // Only a selective acknowledgement above the contiguous floor can
    // start a pin. Record the rightmost byte it pins in each segment.
    pub(super) fn gap_ack(&mut self, start: u64, end: u64, pool: &ChunkPool) {
        let Some(domain) = pool.domain.as_ref() else {
            return;
        };
        if start >= end || start >= self.kept {
            return;
        }
        let end = end.min(self.kept);
        if end > self.kept - self.seg_off as u64 && self.seg == self.segs.len() {
            self.freeze_tail();
        }
        let (first, _) = self.locate(start);
        let limit = self.floor() + end;
        for seg in self.segs.range_mut(first..) {
            if let Some(root) = seg.bytes.write.as_ref() {
                let pin = seg
                    .gap
                    .get_or_insert_with(|| (0, root.gap(domain, seg.bytes.backing.size as u64)));
                pin.0 = pin.0.max(limit.min(seg.end));
            }
            if seg.end >= limit {
                break;
            }
        }
    }

    /// Drops `n` sent bytes from the front (acknowledged, or not needed).
    /// Under pressure an empty buffer keeps no storage: other streams may
    /// need it.
    pub(crate) fn release(&mut self, n: u64, pool: &mut ChunkPool) {
        self.release_prefix(n, pool);
        if self.len == 0 && self.kept == 0 && pool.domain.as_ref().is_some_and(|d| d.pressure()) {
            self.release_idle();
        }
    }

    fn release_prefix(&mut self, n: u64, pool: &mut ChunkPool) {
        let mut left = usize_sat(n.min(self.kept));
        self.kept -= left as u64;
        while left > 0 {
            let Some(front) = self.segs.front_mut().map(|s| &mut s.bytes) else {
                // The rest is at the front of `tail`; all of it keeps the
                // chunk's capacity for the next writes.
                if left == self.tail.bytes.len() {
                    self.tail.bytes.clear();
                } else {
                    self.tail.bytes.advance(left);
                }
                self.seg_off -= left;
                return;
            };
            let k = left.min(front.len());
            left -= k;
            if k == front.len() {
                let seg = self.segs.pop_front().expect("front segment");
                drop(seg.gap);
                drop(seg.bytes.bytes);
                if let Some(bytes) = seg.anchor {
                    pool.put(SendTail {
                        bytes,
                        backing: seg.bytes.backing,
                        write: seg.bytes.write,
                    });
                }
                self.trim_segments();
                if self.seg > 0 {
                    self.seg -= 1;
                } else {
                    self.seg_off = 0;
                }
            } else {
                front.advance(k);
                let front = self.segs.front_mut().unwrap();
                if front
                    .gap
                    .as_ref()
                    .is_some_and(|(end, _)| *end <= front.end - front.bytes.len() as u64)
                {
                    front.gap = None;
                }
                if self.seg == 0 {
                    self.seg_off -= k;
                }
            }
        }
    }

    fn trim_segments(&mut self) {
        let needed = self.segs.len() + self.leased() + usize::from(!self.tail.bytes.is_empty());
        let target = crate::util::spare_target(self.segs.capacity(), needed);
        if target < self.segs.capacity()
            && self.segs.capacity() * size_of::<Seg>() > crate::util::SCRATCH_PAGE
        {
            // Reuse the smaller directory deposited on growth. Return
            // the larger one for the next burst when possible.
            let bytes = target * size_of::<Seg>();
            let spare = SEGMENT_POOL
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(bytes..=bytes);
            if let Some(mut spare) = spare {
                spare.append(&mut self.segs);
                give_write_storage(&SEGMENT_POOL, std::mem::replace(&mut self.segs, spare));
            } else {
                self.segs.shrink_to(target);
            }
            if let Some(space) = &mut self.seg_space {
                space.trim((self.segs.capacity() * size_of::<Seg>()) as u64);
            }
        }
    }

    fn copy_range(&self, off: u64, mut dst: &mut [u8]) -> bool {
        let (first, mut skip) = self.locate(off);
        for i in first..=self.segs.len() {
            if dst.is_empty() {
                break;
            }
            let run = &self.run(i)[skip..];
            let count = run.len().min(dst.len());
            dst[..count].copy_from_slice(&run[..count]);
            dst = &mut dst[count..];
            skip = 0;
        }
        dst.is_empty()
    }

    /// Copies unsent bytes after the cursor, leaving them unsent (a first batch).
    pub(crate) fn peek_unsent(&self, off: u64, dst: &mut [u8]) -> bool {
        off <= self.len
            && dst.len() as u64 <= self.len - off
            && self.copy_range(self.kept + off, dst)
    }

    /// Copies retained bytes for reinjection.
    pub(crate) fn copy_kept(&self, off: u64, dst: &mut [u8]) -> bool {
        off <= self.kept && dst.len() as u64 <= self.kept - off && self.copy_range(off, dst)
    }

    /// Shares the sent range when it lies in one frozen segment.
    pub(crate) fn shared_kept(&self, off: u64, len: usize) -> Option<Chunk> {
        if off > self.kept || len as u64 > self.kept - off {
            return None;
        }
        let (index, skip) = self.locate(off);
        let bytes = &self.segs.get(index)?.bytes;
        (len <= bytes.len() - skip).then(|| bytes.slice(skip..skip + len))
    }

    /// Drops all data, sent and unsent; the buffers keep their capacity
    /// (a discarded stream's buffers serve the next stream).
    pub(crate) fn clear(&mut self) {
        self.segs.clear();
        self.tail.bytes.clear();
        self.trim_segments();
        self.len = 0;
        self.kept = 0;
        self.seg = 0;
        self.seg_off = 0;
    }

    pub(super) fn release_idle(&mut self) {
        if self.len == 0 && self.kept == 0 && self.leased() == 0 {
            *self = Self::default();
        }
    }

    /// Heap bytes the buffers hold.
    pub(crate) fn capacity(&self) -> usize {
        self.tail.backing.size + self.segs.capacity() * size_of::<Seg>()
    }

    /// Drops the unsent data; sent bytes stay held.
    pub(crate) fn clear_unsent(&mut self) {
        self.truncate(0);
    }

    /// Drops every unsent byte beyond the first `keep`.
    pub(crate) fn truncate(&mut self, keep: u64) {
        if keep >= self.len {
            return;
        }
        if self.kept == 0 && keep == 0 {
            self.clear();
            return;
        }
        let (i, off) = self.locate(self.kept + keep);
        // Run `i` keeps its first `off` bytes; later ones go.
        if i < self.segs.len() {
            if off > 0 {
                self.segs[i].end = self.floor() + self.kept + keep;
                self.segs[i].bytes.truncate(off);
                self.segs.truncate(i + 1);
            } else {
                self.segs.truncate(i);
            }
            self.tail = SendTail::default();
        } else {
            self.tail.bytes.truncate(off);
        }
        self.len = keep;
    }
}

/// A reset this endpoint owes or sent on its sending part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LocalReset {
    pub(crate) code: u64,
    /// Application bytes that must still be delivered (the reliable
    /// boundary), for `RESET_STREAM_AT`.
    pub(crate) reliable_app: Option<u64>,
    /// The preamble stays reliable.
    pub(crate) keep_preamble: bool,
    /// The reset answers the peer's `STOP_SENDING`.
    pub(crate) answer: bool,
    /// The frame was written.
    pub(crate) written: bool,
}

/// What ended the sending part first (the first outcome wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SendOutcome {
    /// The application finished the stream.
    Finished,
    /// The application reset the stream.
    Reset,
    /// The peer sent `STOP_SENDING` with this code.
    Stopped(u64),
}

/// What of a sending part waits for the peer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Blocked {
    /// The bytes its stream window does not take, or all of a stream that is
    /// not open yet.
    pub(crate) bytes: u64,
    /// They wait for the stream to open.
    pub(crate) unopened: bool,
}

/// The waiting state of a sending part's writer: the fair share, and in a
/// multipath session the age test (boxed, so that single-pipe streams do
/// not carry it).
#[derive(Debug, Default)]
pub(crate) struct Waits {
    /// A write waits for send-buffer space.
    pub(crate) waiting: bool,
    /// The last enqueue exceeded the small-direction floor. Draining
    /// that queue does not start a new exchange.
    pub(crate) bulk: bool,
    /// Counted in the session's `send_holders` (holds more than the floor).
    pub(crate) holding: bool,
    /// Bytes counted in the session's `small_held` (a direction within its
    /// floor).
    pub(crate) small: u64,
    /// Bytes counted in the session's `waiting`.
    pub(crate) blocked: Blocked,
    /// Multipath: how long data waits.
    pub(crate) age: Option<Box<Age>>,
    /// Where the direction is counted while stream credit holds its data
    /// back (`SessionCore::sync_credit`); a pipe's is
    /// [`SendMp::credit_pipe`].
    pub(crate) credit: super::credit_hold::Hold,
}

/// A continuous episode of queue limitation. Handoffs are measured in
/// application offsets, so retransmits cannot contribute to service.
#[derive(Debug)]
pub(crate) struct Refill {
    start: Instant,
    committed: u64,
    handed: u64,
    accepted: u64,
    intervals: u64,
    replenished: u64,
    pub(crate) prediction: u64,
}
impl Refill {
    pub(crate) fn new(start: Instant, committed: u64) -> Self {
        Self {
            start,
            committed,
            handed: 0,
            accepted: 0,
            intervals: 0,
            replenished: 0,
            prediction: 0,
        }
    }
    pub(crate) fn handoff(&mut self, done: u64) {
        if done > self.committed {
            self.handed += done - self.committed;
            self.committed = done;
            self.intervals += 1;
        }
    }
    pub(crate) fn accept(&mut self, n: u64) {
        let room = self.handed - self.accepted;
        if room > 0 && n > 0 {
            self.accepted += room.min(n);
            if self.accepted == self.handed {
                self.replenished = self.intervals;
            }
        }
    }
    pub(crate) fn limited(&mut self, now: Instant, horizon: f64) {
        let elapsed = now.saturating_duration_since(self.start).as_secs_f64();
        self.prediction = if elapsed > 0.0 && self.replenished >= 2 {
            crate::util::u64_sat(
                crate::util::f64_of(self.accepted.min(self.handed)) * horizon.min(elapsed)
                    / elapsed,
            )
        } else {
            0
        };
    }
}

/// The ages of a multipath sending part's waiting data.
#[derive(Debug, Default)]
pub(crate) struct Age {
    pub(crate) refill: Option<Refill>,
    pub(crate) pending: u64,
    /// Write marks of uncommitted bytes: (end, in application bytes
    /// written; when the bytes started to wait). Oldest first.
    pub(crate) marks: VecDeque<(u64, Instant)>,
    pub(crate) space: Option<Reservation>,
    /// Since when the current (or last) write waited for space.
    pub(crate) wait_start: Option<Instant>,
    /// When the last waiting write completed.
    pub(crate) wait_end: Option<Instant>,
    /// When stream credit last arrived after the part was blocked on it.
    pub(crate) credit_at: Option<Instant>,
    /// When reinjected information was first queued and is still pending.
    pub(crate) lost_at: Option<Instant>,
}

impl Waits {
    /// The age state, created on first use.
    pub(crate) fn age_mut(&mut self) -> &mut Age {
        self.age.get_or_insert_with(Box::default)
    }
}

/// The sending part of a stream.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent per-stream state flags, not one mode an enum would encode"
)]
#[derive(Debug)]
pub(crate) struct SendPart {
    pub(crate) state: SendState,
    /// The first outcome.
    pub(crate) outcome: Option<SendOutcome>,
    pub(crate) buf: SendBuf,
    /// Next stream offset to send.
    pub(crate) offset: u64,
    /// The peer's `MAX_STREAM_DATA`.
    pub(crate) max_data: u64,
    /// `STREAM_DATA_BLOCKED` to send at this limit.
    pub(crate) blocked_at: Option<u64>,
    /// The limit last reported in `STREAM_DATA_BLOCKED`.
    pub(crate) blocked_reported: Option<u64>,
    /// The application finished the stream.
    pub(crate) fin: bool,
    /// The FIN was written.
    pub(crate) fin_sent: bool,
    /// The preamble, built at the first emission (local streams with the
    /// preamble in use).
    pub(crate) preamble: Option<Bytes>,
    /// Bytes of the preamble not yet sent.
    pub(crate) preamble_left: usize,
    /// Preamble size (stream offset where application data starts).
    pub(crate) base: u64,
    /// Total bytes the application wrote.
    pub(crate) written: u64,
    /// RFC 9218 priority for local scheduling.
    pub(crate) priority: Priority,
    /// DRR deficit within the urgency level.
    pub(crate) deficit: i64,
    /// The urgency level whose scheduler queue holds the stream, while it
    /// is queued.
    pub(crate) queued: Option<u8>,
    /// While a writer waits for room: its entry in the session's list of
    /// waiting writers (`SessionCore::send_waiters`).
    pub(crate) waiter: Option<u32>,
    /// Waits until every byte written was sent (`SessionCore::data_sent`).
    pub(crate) sent_waiting: Option<u64>,
    /// A flush owes the opening frame, with nothing else to send
    /// (`SessionCore::flush`).
    pub(crate) open_want: bool,
    /// Write marks and waits (the fair share and the age test).
    pub(crate) waits: Waits,
    /// Multipath-only state, allocated when the stream first needs it in a
    /// multipath session (runtime zero cost on a single pipe).
    pub(crate) mp: Option<Box<SendMp>>,
    /// The rarely used state of a sending part: resets, `STOP_SENDING`, limits and waits.
    cold: Option<Box<SendCold>>,
}

/// The rarely used state of a sending part: resets, `STOP_SENDING`, limits
/// and waits.
#[derive(Debug, Clone)]
pub(crate) struct SendCold {
    pub(crate) reserved: u64,
    pub(crate) reset: Option<LocalReset>,
    /// The peer's `STOP_SENDING` code.
    pub(crate) stopped: Option<u64>,
    /// Reliable boundary set by the application, in application bytes.
    pub(crate) reliable_boundary: Option<u64>,
    /// Last `PRIORITY_UPDATE` sequence applied from the peer.
    pub(crate) peer_priority_seq: Option<u64>,
    /// Unsent bytes allowed for this stream (`set_send_buffer`).
    pub(crate) send_limit: Option<u64>,
    /// The `min` of a capacity wait, while the part is listed in
    /// `SessionCore::capacity_waiters`.
    pub(crate) capacity_wait: Option<u64>,
    /// A writer needs stream credit before it can use the send space.
    pub(crate) credit_wait: bool,
}

impl SendCold {
    const NONE: Self = Self {
        reserved: 0,
        reset: None,
        stopped: None,
        reliable_boundary: None,
        peer_priority_seq: None,
        send_limit: None,
        capacity_wait: None,
        credit_wait: false,
    };
}

/// The multipath part of a sending part: retention and acknowledgement,
/// reinjection, scheduling state.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent per-stream state flags, not one mode an enum would encode"
)]
#[derive(Debug, Default)]
pub(crate) struct SendMp {
    /// Multipath retention: the
    /// stream offset of the first byte held in `buf`.
    pub(crate) buf_floor: u64,
    /// Acknowledged ranges above `buf_floor` (multipath).
    pub(crate) acked: RangeSet,
    /// Ranges to send again (reinjection, multipath).
    pub(crate) lost: RangeSet,
    /// The FIN was acknowledged / must be sent again (multipath).
    pub(crate) fin_acked: bool,
    pub(crate) fin_lost: bool,
    /// The preamble was acknowledged (multipath).
    pub(crate) preamble_acked: bool,
    /// The reset was acknowledged / must be sent again (multipath).
    pub(crate) reset_acked: bool,
    pub(crate) reset_lost: bool,
    /// The smallest Reliable Size sent in a `RESET_STREAM_AT` (multipath).
    pub(crate) reliable_sent: Option<u64>,
    /// When the acknowledged prefix grew last.
    pub(crate) advanced: Option<Instant>,
    /// The bytes sent a second time, for whatever reason, above the bytes
    /// released: a slow pipe is no reason to send one again.
    pub(crate) repeated: RangeSet,
    /// The pipe the direction is bound to (`affinity`).
    pub(crate) bound: Option<u64>,
    /// The copies queued to leave a slow pipe.
    pub(crate) leaving: Option<super::binding::Leaving>,
    /// Listed among the directions with data in flight.
    pub(crate) flying: bool,
    /// Per-direction scheduler override.
    pub(crate) scheduler: Option<super::policy::Scheduler>,
    /// The current values of the direction's own `spread-round-robin`
    /// policy, by pipe; absent pipes are at 0.
    pub(crate) rr: Vec<(u64, f64)>,
    /// The chunk of that policy being filled: its pipe and bytes so far.
    pub(crate) rr_fill: (u64, u64),
    /// `set_redundant`: `None` follows the session's `redundancy`.
    pub(crate) redundant: Option<bool>,
    /// The ranges with a redundant copy queued or sent, above the bytes released.
    pub(crate) copied: RangeSet,
    /// The bytes of `copied` not in `acked`, kept as both change: the copy
    /// bound reads it at every ledger sync.
    copies_unacked: u64,
    pub(crate) copy_fin: Option<u64>,
    pub(in crate::proto::session) queued_copies: super::redundancy::CopyQueue,
    /// The custom policy's answer for the next chunk.
    pub(crate) picked: Option<super::policy::Picked>,
    /// The pipe that carried the stream's opening frame (multipath): its
    /// datagrams follow it there until the opening is acknowledged.
    pub(crate) open_pipe: Option<u64>,
    pub(crate) open_acked: bool,
    /// The pipe the direction is counted on ([`Waits::credit`]).
    pub(crate) credit_pipe: u64,
    /// The STREAM frames of the direction in the pipes' logs: the first transmissions in offset
    /// order, the copies (reinjected, opportunistic and redundant) in order of their ends,
    /// and the end of the first transmissions logged.
    pub(crate) carried: VecDeque<Carry>,
    carry_space: Option<Reservation>,
    pub(crate) copies: VecDeque<Carry>,
    pub(crate) logged_to: u64,
    /// The longest copy logged: a copy that carried byte `x` ends within
    /// it after `x`.
    copy_span: u64,
    /// Application bytes sent again as copies (reinjected, opportunistic,
    /// redundant).
    pub(crate) resent: u64,
}

/// A STREAM frame in a pipe's log: its stream range, the pipe, and the
/// pipe position after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Carry {
    pub(crate) off: u64,
    pub(crate) end: u64,
    pub(crate) pipe: u64,
    pub(crate) pos: u64,
}

impl SendMp {
    pub(super) fn range_bytes(&self) -> usize {
        self.acked.memory() + self.lost.memory() + self.copied.memory() + self.repeated.memory()
    }

    /// Logs a STREAM frame sent on a pipe.
    pub(crate) fn carry(&mut self, c: Carry, domain: Option<&Arc<Ledger>>) {
        if c.end <= c.off {
            return;
        }
        let first = c.off >= self.logged_to;
        if first {
            self.logged_to = c.end;
        }
        // This reverse index is only a shortcut for copies sent while the pipe
        // still works.
        // ACK, loss and reinjection always use the complete pipe log.
        let q = if first {
            &mut self.carried
        } else {
            &mut self.copies
        };
        if q.len() == q.capacity()
            && let Some(domain) = domain
            && !domain.grow_observations::<Carry>(&mut self.carry_space, q.capacity(), |n| {
                q.reserve_exact(n);
            })
        {
            return;
        }
        if first {
            self.carried.push_back(c);
        } else {
            // Redundant copies come in offset order and go at the back.
            self.copy_span = self.copy_span.max(c.end - c.off);
            let i = self.copies.partition_point(|x| x.end <= c.end);
            self.copies.insert(i, c);
        }
    }

    /// The frames that carried byte `x`.
    pub(crate) fn carriers(&self, x: u64) -> impl Iterator<Item = Carry> + '_ {
        let i = self.carried.partition_point(|c| c.end <= x);
        let first = self.carried.get(i).filter(|c| c.off <= x).copied();
        // The copies ending after `x`, up to those that start after it
        // whatever their length: the copies are in order of their ends.
        let j = self.copies.partition_point(|c| c.end <= x);
        let last = x.saturating_add(self.copy_span);
        first.into_iter().chain(
            self.copies
                .range(j..)
                .take_while(move |c| c.end <= last)
                .filter(move |c| c.off <= x)
                .copied(),
        )
    }

    pub(crate) fn opening_sent(&mut self, offset: u64, pipe: u64) {
        if offset == 0 && !self.open_acked {
            self.open_pipe = Some(pipe);
        }
    }

    /// Bytes `[off, end)` were acknowledged.
    pub(crate) fn ack(&mut self, off: u64, end: u64) {
        let copied = &self.copied;
        let newly: u64 = self
            .acked
            .gaps(off, end)
            .map(|(a, b)| copied.covered(a, b))
            .sum();
        self.copies_unacked -= newly;
        self.acked.insert(off, end);
    }

    /// Bytes `[off, end)` have a redundant copy queued.
    pub(crate) fn copy(&mut self, off: u64, end: u64) {
        let acked = &self.acked;
        let newly: u64 = self
            .copied
            .gaps(off, end)
            .map(|(a, b)| (b - a) - acked.covered(a, b))
            .sum();
        self.copies_unacked += newly;
        self.copied.insert(off, end);
    }

    /// The copy of bytes `[off, end)` was dropped.
    pub(crate) fn uncopy(&mut self, off: u64, end: u64) {
        let acked = &self.acked;
        let gone: u64 = self
            .copied
            .within(off, end)
            .map(|(a, b)| (b - a) - acked.covered(a, b))
            .sum();
        self.copies_unacked -= gone;
        self.copied.remove(off, end);
    }

    /// Forgets the acknowledged bytes below `floor`, released.
    pub(crate) fn release_below(&mut self, floor: u64) {
        debug_assert!(self.acked.contains(self.buf_floor.min(floor), floor));
        self.acked.remove_below(floor);
        self.acked.trim_spare();
        self.lost.trim_spare();
        self.copied.remove_below(floor);
        self.copied.trim_spare();
        self.repeated.remove_below(floor);
        self.repeated.trim_spare();
        self.drop_carried(floor);
    }

    /// Forgets every acknowledged and copied range.
    pub(crate) fn clear_ranges(&mut self) {
        self.acked.clear();
        self.acked.trim_spare();
        self.lost.trim_spare();
        self.copied.clear();
        self.copied.trim_spare();
        self.repeated.clear();
        self.repeated.trim_spare();
        self.copies_unacked = 0;
        self.copy_fin = None;
    }

    /// Forgets the frames below `floor` (released bytes are never copied).
    pub(crate) fn drop_carried(&mut self, floor: u64) {
        while self.carried.front().is_some_and(|c| c.end <= floor) {
            self.carried.pop_front();
        }
        while self.copies.front().is_some_and(|c| c.end <= floor) {
            self.copies.pop_front();
        }
    }

    fn release_idle_index(&mut self) {
        if self.carried.is_empty() && self.copies.is_empty() && self.carry_space.is_some() {
            self.carried = VecDeque::new();
            self.copies = VecDeque::new();
            self.carry_space = None;
        }
    }

    /// The state of a part that never needed any.
    pub(crate) const EMPTY: Self = Self {
        buf_floor: 0,
        acked: RangeSet::new(),
        lost: RangeSet::new(),
        fin_acked: false,
        fin_lost: false,
        preamble_acked: false,
        reset_acked: false,
        reset_lost: false,
        reliable_sent: None,
        advanced: None,
        repeated: RangeSet::new(),
        bound: None,
        leaving: None,
        flying: false,
        scheduler: None,
        rr: Vec::new(),
        rr_fill: (0, 0),
        redundant: None,
        copied: RangeSet::new(),
        copies_unacked: 0,
        copy_fin: None,
        queued_copies: super::redundancy::CopyQueue::EMPTY,
        picked: None,
        open_pipe: None,
        open_acked: false,
        credit_pipe: 0,
        carried: VecDeque::new(),
        carry_space: None,
        copies: VecDeque::new(),
        logged_to: 0,
        copy_span: 0,
        resent: 0,
    };
}

static EMPTY_SEND_MP: SendMp = SendMp::EMPTY;

/// One STREAM frame of a first batch.
pub(crate) struct BatchFrame {
    pub(crate) off: u64,
    pub(crate) data: Vec<u8>,
}

impl BatchFrame {
    fn header(id: u64, off: u64, len: usize) -> crate::proto::frame::StreamHeader {
        crate::proto::frame::StreamHeader {
            stream_id: id,
            offset: off,
            len: len as u64,
            fin: false,
            explicit_offset: off != 0,
            explicit_len: true,
        }
    }

    /// Appends the frame without a FIN.
    pub(crate) fn write(&self, id: u64, out: &mut Vec<u8>) {
        let header = Self::header(id, self.off, self.data.len());
        let at = out.len();
        out.resize(at + header.encoded_len(), 0);
        let _ = header.encode(&mut out[at..]);
        out.extend_from_slice(&self.data);
    }
}

impl SendPart {
    /// What of this direction a first batch of at most `limit` encoded bytes carries, with the
    /// new bytes of it, at most `room`: held bytes from the first unacknowledged one and
    /// unsent bytes after them. The frame at offset 0 carries the whole preamble.
    pub(crate) fn first_batch_frame(
        &self,
        id: u64,
        limit: usize,
        room: u64,
    ) -> Option<(BatchFrame, u64)> {
        let m = self.mp.as_deref()?;
        if self.cold().reset.is_some() || self.state.is_terminal() {
            return None;
        }
        let base = self.base;
        let start = if m.buf_floor > base { m.buf_floor } else { 0 };
        let unsent_room = self.max_data.saturating_sub(self.offset).min(room);
        let unsent = (self.preamble_left as u64 + self.buf.len()).min(unsent_room);
        let end = self.offset + unsent;
        let whole = usize::try_from(end - start).ok()?.min(limit);
        let header = BatchFrame::header(id, start, whole).encoded_len();
        let len = whole.min(limit.saturating_sub(header));
        if len == 0 || (start < base && (len as u64) < base) {
            return None;
        }
        let mut data = vec![0; len];
        let (head, rest) = data.split_at_mut(usize_sat(base.saturating_sub(start)).min(len));
        if !head.is_empty() {
            head.copy_from_slice(self.preamble.as_deref()?.get(..head.len())?);
        }
        let at = start.max(base);
        let kept_end = (m.buf_floor + self.buf.kept()).max(at);
        let (kept, fresh) = rest.split_at_mut(usize_sat(kept_end - at).min(rest.len()));
        if !self.buf.copy_kept(at - m.buf_floor, kept) {
            return None;
        }
        if !self.buf.peek_unsent(0, fresh) {
            return None;
        }
        let new = (start + len as u64).saturating_sub(self.offset);
        Some((BatchFrame { off: start, data }, new))
    }

    /// A first batch carried the next `new` bytes: they are sent, retained like any sent
    /// bytes. Returns how many count as sent (`new`, unless the buffer lacked some) and how
    /// many of those the application wrote (the rest a preamble).
    pub(crate) fn batch_sent(&mut self, new: u64, chunks: &mut ChunkPool) -> (u64, u64) {
        let pre = new.min(self.preamble_left as u64);
        self.preamble_left -= usize_sat(pre);
        let mut left = usize_sat(new - pre);
        while left > 0 {
            let took = self.buf.take_shared(left, true, chunks).len();
            if took == 0 {
                // The batch was built from these unsent bytes, so they are
                // there. Should they not be, only what was taken counts as
                // sent: the offset stays in step with the buffer, and the
                // rest goes again from the same offset, the same bytes.
                debug_assert!(
                    false,
                    "a batch carried {left} unsent bytes the buffer lacks"
                );
                break;
            }
            left -= took;
        }
        let app = new - pre - left as u64;
        let new = pre + app;
        self.offset += new;
        self.open_want = false;
        if self.state == SendState::Ready {
            self.state = SendState::Send;
        }
        (new, app)
    }
}

impl SendPart {
    /// Wakes writers when the earliest requested offset is sent.
    pub(crate) fn wait_sent_through(&mut self, through: u64) {
        self.sent_waiting = Some(self.sent_waiting.map_or(through, |old| old.min(through)));
    }

    /// A sending part whose data goes into `buf` (an empty buffer, maybe
    /// with capacity from a discarded stream).
    pub(crate) fn with_buf(max_data: u64, buf: SendBuf) -> Self {
        Self {
            state: SendState::Ready,
            outcome: None,
            buf,
            offset: 0,
            max_data,
            blocked_at: None,
            blocked_reported: None,
            fin: false,
            fin_sent: false,
            preamble: None,
            preamble_left: 0,
            base: 0,
            written: 0,
            priority: Priority::LOCAL_DEFAULT,
            deficit: 0,
            queued: None,
            waiter: None,
            sent_waiting: None,
            open_want: false,
            waits: Waits::default(),
            mp: None,
            cold: None,
        }
    }

    /// The rarely used state (the defaults while there is none).
    pub(crate) fn cold(&self) -> &SendCold {
        self.cold.as_deref().unwrap_or(&SendCold::NONE)
    }

    /// The reset owed or sent, without allocating the rarely used state.
    pub(crate) fn reset_mut(&mut self) -> Option<&mut LocalReset> {
        self.cold.as_deref_mut()?.reset.as_mut()
    }

    /// The rarely used state, allocated on first use.
    pub(crate) fn cold_mut(&mut self) -> &mut SendCold {
        self.cold.get_or_insert_with(|| Box::new(SendCold::NONE))
    }

    /// The Reliable Size of a reset, as a stream offset: `None` for a plain
    /// `RESET_STREAM`.
    pub(crate) fn reset_reliable(&self) -> Option<u64> {
        let r = self.cold().reset?;
        if r.reliable_app.is_none() && !(r.keep_preamble && self.base > 0) {
            return None;
        }
        Some(self.base + r.reliable_app.unwrap_or(0))
    }

    /// Whether the part has stream bytes or a FIN still to send.
    pub(crate) fn has_pending(&self) -> bool {
        if self.cold().reset.is_some() {
            // Only data below a Reliable Size is still owed.
            return self.reset_reliable().is_some_and(|r| self.offset < r) || self.has_lost();
        }
        self.preamble_left > 0
            || !self.buf.is_empty()
            || (self.fin && !self.fin_sent)
            || self.open_want
            || self.has_lost()
    }

    /// Application bytes written and owed that wait to be sent, for the first
    /// time or again.
    pub(crate) fn owed_payload(&self) -> u64 {
        let end = match self.cold().reset {
            Some(_) => self.reset_reliable().unwrap_or(0),
            None => self.base + self.written,
        };
        let again: u64 = self.mp.as_deref().map_or(0, |m| {
            m.lost
                .within(self.base, end.max(self.base))
                .map(|(from, to)| to - from)
                .sum()
        });
        end.saturating_sub(self.offset.max(self.base)) + again
    }

    /// Whether reinjected data or a FIN waits to be sent again.
    pub(crate) fn has_lost(&self) -> bool {
        self.mp
            .as_deref()
            .is_some_and(|m| !m.lost.is_empty() || m.fin_lost)
    }

    /// The multipath state (empty when none was needed).
    pub(crate) fn mp(&self) -> &SendMp {
        self.mp.as_deref().unwrap_or(&EMPTY_SEND_MP)
    }

    /// The multipath state, created on first use.
    pub(crate) fn mp_mut(&mut self) -> &mut SendMp {
        self.mp.get_or_insert_with(Box::default)
    }

    /// The multipath state in a multipath session (`mp`), created on first
    /// use; outside multipath only the state that exists (normally none).
    pub(crate) fn mp_in(&mut self, mp: bool) -> Option<&mut SendMp> {
        if mp {
            Some(self.mp_mut())
        } else {
            self.mp.as_deref_mut()
        }
    }

    /// The stream offset where the bytes still held start (multipath):
    /// the preamble while it is unacknowledged, then `buf_floor`.
    pub(crate) fn held_from(&self) -> u64 {
        if self.preamble.is_some() && !self.mp().preamble_acked {
            0
        } else {
            self.mp().buf_floor
        }
    }

    /// Sent bytes held for reinjection and not yet acknowledged, each
    /// counted once, the preamble included (multipath): what the
    /// retransmit budget bounds. Bytes held
    /// only because an earlier byte is unacknowledged do not count.
    pub(crate) fn unacked(&self) -> u64 {
        self.count_unacked(true)
    }

    /// Stream statistics count application payload only.
    pub(crate) fn unacked_payload(&self) -> u64 {
        self.count_unacked(false)
    }

    pub(crate) fn flight(&self) -> (u64, u64) {
        (self.unacked(), self.unacked_payload())
    }

    fn count_unacked(&self, include_preamble: bool) -> u64 {
        // Nothing is retained without multipath state.
        let Some(m) = self.mp.as_deref() else {
            return 0;
        };
        if self.state.is_terminal() {
            return 0;
        }
        let kept = self.buf.kept();
        let mut n = kept - m.acked.covered(m.buf_floor, m.buf_floor + kept);
        if include_preamble && self.preamble.is_some() && !m.preamble_acked {
            let sent = self.base - self.preamble_left as u64;
            n += sent - m.acked.covered(0, sent);
        }
        n
    }

    /// Redundant copy bytes, queued or sent, whose data is still owed and
    /// not acknowledged on any pipe: what the
    /// copy bound counts. After a reset only data below the Reliable Size
    /// is owed.
    pub(crate) fn copies_outstanding(&self) -> u64 {
        let Some(m) = self.mp.as_deref() else {
            return 0;
        };
        if self.state.is_terminal() {
            return 0;
        }
        // Bytes below the ones held are acknowledged: only a reset's
        // Reliable Size cuts the count, at the reset's end of the ranges.
        let owed = self.owed_end();
        let beyond: u64 = m
            .copied
            .within(owed, u64::MAX)
            .map(|(a, b)| (b - a) - m.acked.covered(a, b))
            .sum();
        let fin = m.copy_fin.is_some_and(|off| {
            !m.fin_acked && self.cold().reset.is_none() && self.first_unacked(off) >= self.offset
        });
        m.copies_unacked - beyond + u64::from(fin)
    }

    /// The end of the stream bytes still owed: all of them, or after a
    /// reset those below its Reliable Size, the smallest one sent
    /// (multipath).
    pub(crate) fn owed_end(&self) -> u64 {
        match self.cold().reset {
            Some(reset) if reset.written => self.mp().reliable_sent.unwrap_or(0),
            Some(_) => self.reset_reliable().unwrap_or(0),
            None => u64::MAX,
        }
    }

    /// The first sent byte at or after `from` that is not acknowledged
    /// (multipath).
    pub(crate) fn first_unacked(&self, from: u64) -> u64 {
        self.mp().acked.contiguous_end(from.max(self.held_from()))
    }

    /// Whether only a FIN is owed: a zero-length frame that stream and
    /// session credit and the retransmit budget never hold back, as it adds nothing to either sum.
    pub(crate) fn fin_only(&self) -> bool {
        self.preamble_left == 0
            && self.buf.is_empty()
            && ((self.fin && !self.fin_sent) || self.open_want)
            && self.cold().reset.is_none()
    }

    /// Whether stream credit holds the part back.
    pub(crate) fn credit_blocked(&self) -> bool {
        self.offset >= self.max_data && (self.preamble_left > 0 || !self.buf.is_empty())
    }
}

/// The receiving part of a stream.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent per-stream state flags, not one mode an enum would encode"
)]
#[derive(Debug)]
pub(crate) struct RecvPart {
    pub(crate) state: RecvState,
    /// Unread application data.
    pub(super) buf: ReceiveQueue,
    /// Stream offset of the first byte of `buf`.
    pub(crate) read_offset: u64,
    /// The highest offset received so far (the end of the contiguous data
    /// outside multipath).
    pub(crate) received: u64,
    /// The end of the data received without gaps: `buf` holds
    /// `read_offset..contig`.
    pub(crate) contig: u64,
    /// Arrival evidence beyond `arrived_to` for releasing connection credit.
    gaps: Option<Box<Arrived>>,
    /// Every byte below this offset arrived: each byte releases session credit once,
    /// when it arrives.
    pub(crate) arrived_to: u64,
    pub(crate) final_size: Option<u64>,
    /// `STOP_SENDING` still to write.
    pub(crate) stop_pending: bool,
    /// The application read the end of the stream.
    pub(crate) end_read: bool,
    /// The advertised `MAX_STREAM_DATA`.
    pub(crate) limit: u64,
    /// The current window (auto-tuned).
    pub(crate) window: u64,
    /// The initial window as set: the session's, or what
    /// `set_receive_window` set it to. Auto-tuning never changes it; it
    /// is what the getter reads.
    pub(crate) initial_window: u64,
    /// The stream's fixed auto-tuning cap (configured, or set by
    /// `set_receive_window`), or no limit under an automatic cap, which the
    /// session's memory allowance bounds instead.
    pub(crate) max_window: u64,
    /// What the application takes out of the window.
    pub(crate) usage: WindowUse,
    /// A `MAX_STREAM_DATA` update is owed.
    pub(crate) update_pending: bool,
    /// Preamble size; application data starts here.
    preamble_size: Option<NonZeroU16>,
    /// `MAX_STREAM_DATA` was lost with a pipe: send the limit again.
    pub(crate) resend: bool,
    /// Application bytes returned to the application.
    pub(crate) app_read: u64,
    /// The part of a local bidirectional stream counts in the session's
    /// `local_recv_window` until it is terminal.
    pub(crate) counts_open: bool,
    /// The rarely used state of a receiving part: resets, `STOP_SENDING`, blocked reports.
    cold: Option<Box<RecvCold>>,
}

/// The rarely used state of a receiving part: resets, `STOP_SENDING`,
/// blocked reports.
#[derive(Debug, Clone)]
pub(crate) struct RecvCold {
    /// A reset released the session credit of every byte from here to the
    /// final size that had not arrived; bytes there release nothing more
    /// and are not tracked.
    pub(crate) released_from: Option<u64>,
    /// Arrival count retained for statistics after a reset drops the
    /// noncontiguous evidence above its Reliable Size.
    released_arrivals: u64,
    /// The peer's reset: code and Reliable Size (the final size for
    /// `RESET_STREAM`).
    pub(crate) reset: Option<(u64, u64)>,
    /// The application stopped reading with this code.
    pub(crate) stopped: Option<u64>,
    /// The stop request was already handed to a writer.
    pub(crate) stop_written: bool,
    /// Largest limit reported in `STREAM_DATA_BLOCKED` (NE-4).
    pub(crate) blocked_seen: Option<u64>,
}

impl RecvCold {
    const NONE: Self = Self {
        released_from: None,
        released_arrivals: 0,
        reset: None,
        stopped: None,
        stop_written: false,
        blocked_seen: None,
    };
}

impl RecvPart {
    pub(super) fn can_receive_credit(&self) -> bool {
        self.state == RecvState::Recv && self.final_size.is_none() && self.cold().stopped.is_none()
    }

    pub(crate) fn preamble_size(&self) -> Option<u64> {
        self.preamble_size.map(|size| u64::from(size.get()))
    }

    /// The decoded Length field occupies at least one byte. The total
    /// was checked against the `u16` receive limit when it was parsed.
    pub(crate) fn set_preamble_size(&mut self, size: usize) {
        let size = u16::try_from(size).expect("validated preamble size");
        self.preamble_size = Some(NonZeroU16::new(size).expect("preamble includes its length"));
    }

    /// An automatic cap uses the funded session window without a fixed ceiling.
    pub(crate) fn automatic_cap(&self) -> bool {
        self.max_window == crate::proto::varint::MAX
    }

    /// A receiving part with no accepted ranges.
    pub(crate) fn new(window: u64, max_window: u64) -> Self {
        Self {
            max_window: max_window.max(window),
            state: RecvState::Recv,
            buf: ReceiveQueue::default(),
            read_offset: 0,
            received: 0,
            contig: 0,
            gaps: None,
            arrived_to: 0,
            final_size: None,
            stop_pending: false,
            end_read: false,
            limit: window,
            window,
            initial_window: window,
            usage: WindowUse::default(),
            update_pending: false,
            cold: None,
            preamble_size: None,
            resend: false,
            app_read: 0,
            counts_open: false,
        }
    }

    /// The rarely used state (the defaults while there is none).
    pub(crate) fn cold(&self) -> &RecvCold {
        self.cold.as_deref().unwrap_or(&RecvCold::NONE)
    }

    /// The rarely used state, allocated on first use.
    pub(crate) fn cold_mut(&mut self) -> &mut RecvCold {
        self.cold.get_or_insert_with(|| Box::new(RecvCold::NONE))
    }

    /// Bytes counted against the session window: max(received, final size).
    pub(crate) fn counted(&self) -> u64 {
        self.received.max(self.final_size.unwrap_or(0))
    }

    /// Records the arrival of `[start, end)`. Returns how many of its bytes
    /// arrived for the first time below the range a reset released: the
    /// bytes whose session credit is handled now.
    /// Bytes beyond a gap are not counted before they arrive.
    pub(crate) fn arrive(&mut self, store: &mut ReceiveStore, start: u64, end: u64) -> u64 {
        let end = end.min(self.cold().released_from.unwrap_or(u64::MAX));
        let start = start.max(self.arrived_to);
        if start >= end {
            return 0;
        }
        if start == self.arrived_to && self.gaps.as_deref().is_none_or(Arrived::is_empty) {
            // In order: the common case and the only one on a single pipe.
            self.arrived_to = end;
            return end - start;
        }
        let stopped = self.cold().stopped.is_some();
        let arrived = self.gaps.get_or_insert_with(|| {
            if stopped {
                Box::new(Arrived::missing(self.arrived_to))
            } else {
                store.take_evidence().unwrap_or_default()
            }
        });
        let fresh = arrived.insert(start, end, self.arrived_to);
        if let Some(e) = arrived.advance(self.arrived_to) {
            self.arrived_to = e;
        }
        if arrived.is_empty() {
            store.reuse_evidence(self.gaps.take().unwrap());
        }
        fresh
    }

    /// Bytes of `[start, end)` that arrived.
    pub(crate) fn arrived_in(&self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        let below = self.arrived_to.min(end).saturating_sub(start);
        below
            + self
                .gaps
                .as_ref()
                .map_or(0, |g| g.covered(start.max(self.arrived_to), end))
    }

    /// A reset with this Reliable Size and final size: the bytes of
    /// [Reliable Size, final size) that have not arrived will never be
    /// delivered; returns how many, released now and never again. A reset that lowers the Reliable
    /// Size releases the bytes between the two.
    pub(crate) fn credit_reset(&mut self, reliable: u64, final_size: u64) -> u64 {
        let upto = self.cold().released_from.unwrap_or(final_size);
        if reliable >= upto {
            return 0;
        }
        let received = self.arrived_in(reliable, upto);
        let cut = reliable.max(self.arrived_to);
        let released_arrivals = self.arrived_in(cut, upto);
        if let Some(gaps) = &mut self.gaps {
            gaps.remove_from(cut);
            if gaps.is_empty() {
                self.gaps = None;
            }
        }
        let cold = self.cold_mut();
        cold.released_from = Some(reliable);
        cold.released_arrivals += released_arrivals;
        (upto - reliable) - received
    }

    /// Bytes below the final size whose credit is not handled: below a
    /// reset's Reliable Size and not arrived yet. Discarding the part
    /// releases them, since they would be discarded on arrival.
    pub(crate) fn credit_owed(&self) -> u64 {
        self.final_size.map_or(0, |fs| {
            let limit = self.cold().released_from.unwrap_or(fs);
            limit - self.arrived_in(0, limit)
        })
    }

    /// Distinct bytes at or beyond `base` that arrived; never decreases.
    pub(crate) fn arrived_from(&self, base: u64) -> u64 {
        self.arrived_in(base, u64::MAX) + self.cold().released_arrivals
    }

    pub(super) fn protected_history(&self) -> u64 {
        self.gaps.as_deref().map_or(0, Arrived::protected_history)
    }

    pub(super) fn discard_arrival_data(&mut self) {
        let high = self
            .received
            .min(self.cold().released_from.unwrap_or(u64::MAX));
        if let Some(gaps) = &mut self.gaps {
            gaps.discard_data(self.arrived_to, high);
        }
    }

    /// Stores the validated bytes without replacing overlapping arrivals.
    pub(super) fn store(
        &mut self,
        store: &mut ReceiveStore,
        off: u64,
        data: &[u8],
        src: Source<'_>,
    ) -> u64 {
        let (contig, added) = self.buf.insert(store, self.contig, off, data, src);
        self.contig = contig;
        added
    }

    /// Moves held ranges across the newly recognized preamble boundary.
    pub(super) fn pull_held(&mut self, store: &mut ReceiveStore) -> u64 {
        let (contig, trimmed) = self.buf.promote(store, self.contig);
        self.contig = contig;
        trimmed
    }

    /// Heap bytes of the per-stream arrival bookkeeping.
    pub(super) fn memory(&self) -> usize {
        self.buf.heap_bytes()
            + self
                .gaps
                .as_deref()
                .map_or(0, |arrived| size_of::<Arrived>() + arrived.memory())
    }

    /// Bytes held for the application, contiguous or not.
    pub(crate) fn held(&self) -> u64 {
        self.buf.held()
    }

    /// Drops held data at or beyond the reliable boundary.
    pub(super) fn drop_from(&mut self, store: &mut ReceiveStore, limit: u64) -> u64 {
        self.contig = self.contig.min(limit.max(self.read_offset));
        self.buf.truncate(store, limit)
    }

    /// Drops every queued range, preserving the arrival evidence for credit.
    pub(super) fn drop_all(&mut self, store: &mut ReceiveStore) -> u64 {
        self.buf.clear(store)
    }
}

/// How the stream is offered to the application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Offer {
    /// Local stream, owned by the application from creation.
    Local,
    /// Peer stream not offered yet (waits for its preamble or for lower
    /// streams).
    Pending,
    /// In the accept queue.
    Queued,
    /// Accepted by the application.
    Accepted,
    /// Rejected by the stack (GOAWAY): never offered, needs no release.
    Rejected,
}

/// Why a local stream fails after the peer's GOAWAY.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GoAwayFail {
    /// Emitted or pinned, at or above the watermark: the peer does not
    /// process it ("rejected").
    Rejected,
    /// Neither emitted nor pinned when the GOAWAY arrived: it never opens
    /// ("going away").
    GoingAway,
    /// Its preamble no longer fits the peer's limit (the field, at most 8160) when its
    /// identifier was due (the peer's parameters arrived after the open): it never opens.
    PreambleTooLarge(u16),
}

impl GoAwayFail {
    /// A preamble over the limit `max` (at most 8160).
    pub(crate) fn too_large(max: u64) -> Self {
        Self::PreambleTooLarge(u16::try_from(max).unwrap_or(u16::MAX))
    }

    /// The error the stream's operations report.
    pub(crate) fn error(self) -> super::StreamError {
        match self {
            Self::Rejected => super::StreamError::Rejected,
            Self::GoingAway => super::StreamError::GoingAway,
            Self::PreambleTooLarge(max) => super::StreamError::PreambleTooLarge {
                max: u64::from(max),
            },
        }
    }
}

/// One stream.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent per-stream state flags, not one mode an enum would encode"
)]
#[derive(Debug)]
pub(crate) struct Stream {
    pub(crate) id: Option<u64>,
    pub(crate) dir: Dir,
    pub(crate) local: bool,
    pub(crate) send: Option<SendPart>,
    pub(crate) recv: Option<RecvPart>,
    pub(crate) offer: Offer,
    /// Owns one unit of the peer close read drain until delivery or retirement.
    pub(super) drain_wait: Cell<bool>,
    /// The application released its handles.
    pub(crate) released: bool,
    /// The application dropped its sending handle.
    pub(crate) send_released: bool,
    /// The application dropped its receiving handle.
    pub(crate) recv_released: bool,
    /// The identifier was requested before the first frame.
    pub(crate) pinned: bool,
    /// The opening frame of a pinned stream is owed.
    pub(crate) open_pending: bool,
    /// Opened by data that arrived as carrier early data.
    pub(crate) replayable: bool,
    /// The application declined the stream.
    pub(crate) rejected: bool,
    /// The stream failed because of the peer's GOAWAY.
    pub(crate) goaway: Option<GoAwayFail>,
    /// The stream's datagram flow, from its first datagram: most streams
    /// carry none and pay one pointer for it.
    pub(crate) datagrams: Option<Box<StreamDatagrams>>,
    /// The application byte counters, once a driver or the application
    /// asked for them ([`super::SessionCore::stream_meter`]).
    pub(crate) meter: Option<Arc<Meter>>,
    /// Where the statistics go when the stream is discarded, once a driver
    /// asked for it ([`super::SessionCore::observe_stream`]).
    pub(crate) final_snapshot: Option<std::sync::Weak<super::StreamView>>,
    /// Queued for a control frame.
    pub(crate) ctrl_queued: bool,
    /// Pending readiness notifications.
    pub(crate) notified_readable: bool,
    pub(crate) notified_writable: bool,
    /// The sending direction waits for a custom scheduling decision: in
    /// the multipath pick queue or in the call under way.
    pub(crate) pick_queued: Cell<bool>,
    /// The preamble's contents and the `PRIORITY_UPDATE` state: most streams have none.
    pub(super) extra: Option<Box<StreamExtra>>,
}

/// The preamble's contents and the `PRIORITY_UPDATE` state: most streams have
/// none.
#[derive(Debug, Clone)]
pub(crate) struct StreamExtra {
    /// `OPEN_INFO` of a peer stream, or the one to send on a local stream.
    pub(crate) open_info: Option<Bytes>,
    /// PRIORITY requested by the peer's preamble (peer streams), or to
    /// request from the peer (local streams, before the first frame).
    pub(crate) peer_priority: Option<Priority>,
    /// `PIPE_CARRIER`: sent by the peer (bidirectional peer streams), or to
    /// send (local streams).
    pub(crate) pipe_carrier: bool,
    /// Encoded TLVs holding the application TLVs: the peer's preamble body
    /// (peer streams that carried any), or the ones to send (local
    /// streams). Iterated with `AppTlvs`.
    pub(crate) app_tlvs: Option<Bytes>,
    /// Next `PRIORITY_UPDATE` sequence number to send.
    pub(crate) priority_seq: u64,
    /// `PRIORITY_UPDATE` to send.
    pub(crate) priority_update: Option<Priority>,
    /// The last `PRIORITY_UPDATE` sent (multipath: re-sent when lost).
    pub(crate) priority_sent: Option<(u64, Priority)>,
    pub(crate) priority_resend: bool,
}

impl StreamExtra {
    const NONE: Self = Self {
        open_info: None,
        peer_priority: None,
        pipe_carrier: false,
        app_tlvs: None,
        priority_seq: 1,
        priority_update: None,
        priority_sent: None,
        priority_resend: false,
    };
}

#[derive(Debug)]
pub(super) struct QueuedStreamDatagram {
    pub(super) order: u64,
    pub(super) context: u64,
    pub(super) data: Chunk,
    pub(super) at: Instant,
    pub(super) expires: Option<Instant>,
}

/// A stream's datagram flow (datagram flows).
#[derive(Debug, Default)]
pub(crate) struct StreamDatagrams {
    pub(crate) options: super::DatagramSendOptions,
    /// Received datagrams, not yet read: context, payload and when it was
    /// queued.
    pub(super) queue: VecDeque<QueuedStreamDatagram>,
    /// The entry for this queue in the session's expiry index.
    pub(super) expiry: Option<Instant>,
    /// The queue's delay bound (`DatagramConfig::queue_delay`).
    pub(crate) codel: super::codel::Codel,
    /// Counts.
    pub(crate) counts: DatagramCounts,
    /// The packet stream's send state, from its first packet.
    pub(crate) packet: Option<Box<super::packet_send::PacketSend>>,
}

/// The counts of a stream's datagrams.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct DatagramCounts {
    pub(crate) sent: u64,
    pub(crate) received: u64,
    pub(crate) dropped_recv: u64,
    pub(crate) expired_recv: u64,
    pub(crate) bytes_sent: u64,
    pub(crate) bytes_received: u64,
}

impl Stream {
    /// A queued offer holds the drain independently of its receiving part.
    pub(super) fn holds_unread(&self) -> bool {
        match self.offer {
            Offer::Queued => true,
            Offer::Local | Offer::Accepted => self.recv.as_ref().is_some_and(|r| {
                r.cold().stopped.is_none()
                    && (!r.buf.is_empty()
                        || matches!(r.state, RecvState::DataRecvd | RecvState::ResetRecvd))
            }),
            Offer::Pending | Offer::Rejected => false,
        }
    }

    /// Whether the opening frame of a pinned stream is still owed: not
    /// after a GOAWAY failed it or a reset, which carries the identifier,
    /// took its place.
    pub(crate) fn opening_owed(&self) -> bool {
        self.open_pending
            && self.goaway.is_none()
            && self
                .send
                .as_ref()
                .is_none_or(|send| send.cold().reset.is_none_or(|r| !r.written))
    }

    /// Whether a datagram that arrives for the stream is queued: not once
    /// the application released the stream or its receiving handle, nor after the parts ended or the stack rejected the stream.
    pub(crate) fn takes_datagrams(&self) -> bool {
        !self.released
            && !self.recv_released
            && !self.parts_terminal()
            && self.offer != Offer::Rejected
    }

    /// The stream's datagram flow, created on first use.
    pub(crate) fn datagrams_mut(&mut self) -> &mut StreamDatagrams {
        self.datagrams.get_or_insert_default()
    }

    /// The stream's datagram counts.
    pub(crate) fn datagram_counts(&self) -> DatagramCounts {
        self.datagrams
            .as_ref()
            .map(|d| d.counts)
            .unwrap_or_default()
    }

    /// Counts application bytes on the stream's meter, if it has one.
    #[inline]
    pub(crate) fn count(&self, c: Count, n: u64) {
        if let Some(m) = &self.meter {
            m.add(c, n);
        }
    }

    pub(crate) fn new(dir: Dir, local: bool) -> Self {
        Self {
            id: None,
            dir,
            local,
            send: None,
            recv: None,
            offer: if local { Offer::Local } else { Offer::Pending },
            drain_wait: Cell::new(false),
            released: false,
            send_released: false,
            recv_released: false,
            pinned: false,
            open_pending: false,
            replayable: false,
            rejected: false,
            goaway: None,
            extra: None,
            datagrams: None,
            meter: None,
            final_snapshot: None,
            ctrl_queued: false,
            notified_readable: false,
            notified_writable: false,
            pick_queued: Cell::new(false),
        }
    }

    /// The preamble's contents and the `PRIORITY_UPDATE` state (the
    /// defaults while there are none).
    pub(crate) fn extra(&self) -> &StreamExtra {
        self.extra.as_deref().unwrap_or(&StreamExtra::NONE)
    }

    /// The sending part, mutable, with the preamble's contents.
    pub(crate) fn send_and_extra(&mut self) -> (Option<&mut SendPart>, &StreamExtra) {
        (
            self.send.as_mut(),
            self.extra.as_deref().unwrap_or(&StreamExtra::NONE),
        )
    }

    /// The preamble's contents and the `PRIORITY_UPDATE` state, allocated on
    /// first use.
    pub(crate) fn extra_mut(&mut self) -> &mut StreamExtra {
        self.extra
            .get_or_insert_with(|| Box::new(StreamExtra::NONE))
    }

    /// Whether the stream still has work for a graceful session shutdown.
    pub(super) fn shutdown_pending(&self) -> bool {
        !self.parts_terminal()
            || self.ctrl_queued
            || self.send.as_ref().is_some_and(|s| s.queued.is_some())
    }

    /// Whether every part is terminal.
    pub(crate) fn parts_terminal(&self) -> bool {
        self.send.as_ref().is_none_or(|s| s.state.is_terminal())
            && self.recv.as_ref().is_none_or(|r| r.state.is_terminal())
    }
}

/// Streams per slab page.
const PAGE: usize = 64;

/// A slot: its generation, whether its key is in the touched list, and
/// the stream it holds.
#[derive(Debug, Default)]
struct Entry {
    generation: u32,
    touched: Cell<bool>,
    stream: Option<Stream>,
}

/// A slab of streams with generation-checked keys. Slots are allocated in
/// pages of [`PAGE`] so that growing never reserves more than a page of
/// unused slots.
///
/// With tracking on (multipath sessions) the slab notes every stream it
/// hands out for change, or removes: the scheduler's running aggregates
/// (`ledger.rs`) bring exactly those up to date before they are read, so
/// no change to a stream can bypass them.
#[derive(Debug, Default)]
pub(crate) struct Slab {
    pages: Vec<Box<[Entry]>>,
    free: Vec<u32>,
    /// Slots handed out so far.
    next: u32,
    // New pages start above every key ever handed out on a retired page.
    retired_generation: u32,
    /// One past the last occupied or generation-exhausted slot. Avoid
    /// rescanning a sparse upper half on every removal.
    occupied_end: u32,
    len: u32,
    local_sends: u32,
    track: bool,
    touched: RefCell<Vec<StreamKey>>,
}

impl Slab {
    // The id map includes control bytes and a move at its load limit.
    // Free and touched lists can double with the old storage still live.
    pub(super) const SEND: usize = size_of::<Entry>()
        + size_of::<SegmentSpace>()
        + 4 * (size_of::<(u64, StreamKey)>() + 1)
        + 3 * (size_of::<u32>() + size_of::<StreamKey>());
    pub(super) const MULTIPATH: usize = size_of::<SendMp>() + size_of::<Age>() + super::ledger::Ledger::SLOT
        // ACK, loss, copies and repeats can outlive the source log pages.
        + 4 * RangeSet::WARM_BYTES;
    pub(super) const FIRST_PAGE: usize = PAGE
        * (size_of::<Entry>() + size_of::<u32>() + size_of::<StreamKey>())
        + 4 * size_of::<Box<[Entry]>>();

    fn entry(&self, slot: u32) -> Option<&Entry> {
        let slot = slot as usize;
        self.pages.get(slot / PAGE).map(|p| &p[slot % PAGE])
    }

    fn entry_mut(&mut self, slot: u32) -> Option<&mut Entry> {
        let slot = slot as usize;
        self.pages.get_mut(slot / PAGE).map(|p| &mut p[slot % PAGE])
    }

    pub(crate) fn insert(&mut self, stream: Stream) -> StreamKey {
        self.len += 1;
        self.local_sends += u32::from(stream.local && stream.dir == Dir::Uni);
        let slot = if let Some(slot) = self.free.pop() {
            slot
        } else {
            let slot = self.next;
            self.next += 1;
            if slot as usize / PAGE == self.pages.len() {
                self.pages.push(
                    (0..PAGE)
                        .map(|_| Entry {
                            generation: self.retired_generation,
                            ..Entry::default()
                        })
                        .collect(),
                );
            }
            slot
        };
        self.occupied_end = self.occupied_end.max(slot + 1);
        let entry = self.entry_mut(slot).expect("slot allocated");
        // A slot whose generations are used up is never freed (`remove`).
        entry.generation += 1;
        entry.stream = Some(stream);
        StreamKey {
            slot,
            generation: entry.generation,
        }
    }

    pub(crate) fn get(&self, key: StreamKey) -> Option<&Stream> {
        match self.entry(key.slot) {
            Some(e) if e.generation == key.generation => e.stream.as_ref(),
            _ => None,
        }
    }

    pub(crate) fn get_mut(&mut self, key: StreamKey) -> Option<&mut Stream> {
        let track = self.track;
        let e = self
            .pages
            .get_mut(key.slot as usize / PAGE)
            .map(|p| &mut p[key.slot as usize % PAGE])?;
        if e.generation != key.generation {
            return None;
        }
        let s = e.stream.as_mut()?;
        if track && !e.touched.replace(true) {
            self.touched.get_mut().push(key);
        }
        Some(s)
    }

    pub(crate) fn remove(&mut self, key: StreamKey) -> Option<Stream> {
        let track = self.track;
        let entry = self.entry_mut(key.slot)?;
        if entry.generation != key.generation {
            return None;
        }
        let s = entry.stream.take()?;
        // The key leaves the aggregates; the slot's next stream starts
        // untouched.
        entry.touched.set(false);
        if track {
            self.touched.get_mut().push(key);
        }
        // Retired after its last generation: an old key never names a new
        // stream.
        if key.generation < u32::MAX {
            self.free.push(key.slot);
        }
        self.len -= 1;
        self.local_sends -= u32::from(s.local && s.dir == Dir::Uni);
        if self.occupied_end == key.slot + 1 {
            while self.occupied_end > 0
                && self
                    .entry(self.occupied_end - 1)
                    .is_some_and(|e| e.stream.is_none() && e.generation != u32::MAX)
            {
                self.occupied_end -= 1;
            }
        }
        if self.len() <= self.pages.len() * PAGE / 4 {
            self.reclaim_pages();
        }
        Some(s)
    }

    pub(super) fn reclaim_pages(&mut self) {
        let mut keep = self.pages.len();
        while keep > 1 && self.len() <= keep * PAGE / 4 {
            let half = keep.div_ceil(2);
            if self.occupied_end as usize > half * PAGE {
                break;
            }
            keep = half;
        }
        if keep == self.pages.len() {
            return;
        }
        let retired = self.pages[keep..]
            .iter()
            .flatten()
            .map(|e| e.generation)
            .max()
            .unwrap_or(0);
        self.retired_generation = self.retired_generation.max(retired);
        self.pages.truncate(keep);
        self.pages.reclaim();
        self.next = u32::try_from(keep * PAGE).expect("smaller slab");
        self.free.retain(|&slot| slot < self.next);
        self.free.reclaim();
    }

    pub(crate) fn len(&self) -> usize {
        self.len as usize
    }

    // Control admission pays for the partial page. A high numbered key can
    // pin every preceding page even after the other streams have closed.
    pub(super) fn slot_counts(&self) -> (u64, u64) {
        (
            u64::from(self.local_sends),
            self.pages.len().saturating_sub(1) as u64 * PAGE as u64,
        )
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "slot indices are bounded by the u32 slot space"
    )]
    pub(crate) fn keys(&self) -> impl Iterator<Item = StreamKey> + '_ {
        self.pages
            .iter()
            .flat_map(|p| p.iter())
            .enumerate()
            .filter_map(|(i, e)| {
                e.stream.as_ref().map(|_| StreamKey {
                    slot: i as u32,
                    generation: e.generation,
                })
            })
    }

    /// Starts noting changed streams, every present one first.
    pub(crate) fn track(&mut self) {
        if std::mem::replace(&mut self.track, true) {
            return;
        }
        let keys: Vec<StreamKey> = self.keys().collect();
        for key in keys {
            self.get_mut(key);
        }
    }

    /// Whether streams changed since the last [`Self::take_touched`].
    pub(crate) fn has_touched(&self) -> bool {
        !self.touched.borrow().is_empty()
    }

    /// Calls `f` with every stream changed or removed since the last call
    /// (`None` for a removed one), and forgets them.
    pub(crate) fn take_touched(&self, mut f: impl FnMut(StreamKey, Option<&Stream>)) {
        let mut touched = self.touched.borrow_mut();
        for &key in touched.iter() {
            let e = self
                .entry(key.slot)
                .filter(|e| e.generation == key.generation);
            if let Some(e) = e {
                e.touched.set(false);
            }
            f(key, e.and_then(|e| e.stream.as_ref()));
        }
        touched.reclaim();
        touched.clear();
    }

    pub(crate) fn release_idle_sends(&mut self) {
        for entry in self.pages.iter_mut().flat_map(|page| page.iter_mut()) {
            if let Some(send) = entry
                .stream
                .as_mut()
                .and_then(|stream| stream.send.as_mut())
            {
                send.buf.release_idle();
                if let Some(mp) = &mut send.mp {
                    mp.release_idle_index();
                }
            }
        }
    }

    pub(crate) fn memory(&self) -> usize {
        self.pages.len() * PAGE * size_of::<Entry>()
            + self.pages.capacity() * size_of::<Box<[Entry]>>()
            + self.free.capacity() * 4
            + self.touched.borrow().capacity() * size_of::<StreamKey>()
    }
}

/// The stream index.
pub(crate) const fn index(id: u64) -> u64 {
    id >> 2
}

/// The stream type of an identifier.
pub(crate) const fn dir_of(id: u64) -> Dir {
    if id & 2 == 0 { Dir::Bidi } else { Dir::Uni }
}

/// Whether the client (initiator) opened the stream.
pub(crate) const fn client_initiated(id: u64) -> bool {
    id & 1 == 0
}

/// The identifier of stream `index` of a type and initiator.
pub(crate) const fn make_id(index: u64, dir: Dir, client: bool) -> u64 {
    (index << 2) | if matches!(dir, Dir::Uni) { 2 } else { 0 } | if client { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[test]
    fn shared_leases_prepay_an_independent_head_until_submission() {
        let bytes = size_of::<Seg>() as u64;
        let budget = crate::MemoryBudget::new(Some(3 * bytes));
        let domain = budget.0.session();
        let mut buf = SendBuf::default();
        for submit in [false, true] {
            for (n, price) in [(2, 3 * bytes), (1, 0)] {
                assert_eq!(buf.lease_peak(0, n, true), (price, price));
                buf.lease_segments(n, &mut domain.reserve(price).unwrap(), true);
            }
            assert_eq!(buf.segs.capacity(), 0);
            assert_eq!(budget.snapshot().metadata_reserve, 3 * bytes);
            assert_eq!(budget.snapshot().live_unique_backing, 0);
            assert_eq!(buf.plan(1, &domain, None, false, Funds::Shared).len, 0);
            buf.return_segments(1, false);
            assert_eq!(budget.used(), 3 * bytes);
            assert_eq!(buf.lease_peak(0, 1, true), (0, 0));
            buf.lease_segments(1, &mut domain.reserve(0).unwrap(), true);
            buf.return_segments(1, false);
            assert_eq!(buf.lease_peak(0, 1, true), (0, 0));
            buf.return_segments(2, submit);
            assert_eq!(budget.snapshot().metadata_reserve, 0);
            assert_eq!(
                budget.snapshot().live_unique_backing,
                if submit { 3 * bytes } else { 0 }
            );
        }
        drop(buf);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn copied_prefix_accounts_for_rounded_tail_blocks() {
        let budget = crate::MemoryBudget::new(None);
        let domain = budget.0.session();
        let buf = SendBuf::default();
        let min = buf.plan(4096, &domain, None, false, Funds::Shared).need;
        for (extra, expected) in [(0, 1024), (1023, 1024), (1024, 2048)] {
            budget.set_limit(Some(min + extra));
            assert_eq!(
                buf.plan(4096, &domain, None, false, Funds::Shared).len,
                expected
            );
        }
    }

    #[test]
    fn directory_growth_stops_at_the_address_space_limit() {
        let max = isize::MAX.cast_unsigned() / size_of::<Seg>();
        let mut slots = max / 2 + 1;
        let mut room = u64::MAX;
        assert!(!SendBuf::quote_growth(&mut slots, &mut room));
        assert_eq!((slots, room), (max / 2 + 1, u64::MAX));
    }

    #[test]
    fn tls_exporter_split_client_echo_needs_a_slot_after_each_partial_freeze() {
        let budget = crate::MemoryBudget::new(None);
        let domain = budget.0.session();
        let mut pool = ChunkPool::default();
        pool.domain = Some(domain.clone());
        let mut buf = SendBuf::default();
        // TestInteropTLSExporterSplitClient: the peer echoes short reads
        // from a 64 KiB buffer while multipath keeps the unacked segments.
        // Force four distinct sends before any ACK, independent of timing.
        for _ in 0..4 {
            assert_eq!(buf.push_slice(&[1], &mut pool, Funds::Shared), 1);
            drop(buf.take_shared(1, true, &mut pool));
        }
        assert_eq!(buf.segs.len(), buf.segs.capacity());
        assert!(buf.tail.bytes.is_empty() && buf.tail.bytes.capacity() > 0);
        assert_eq!(
            buf.plan(64 << 10, &domain, None, false, Funds::Shared).len,
            64 << 10
        );
        budget.set_limit(Some(budget.used()));
        assert_eq!(buf.plan(1, &domain, None, false, Funds::Shared).len, 0);
        assert_eq!(
            buf.plan(CHUNK as u64, &domain, None, false, Funds::Shared)
                .len,
            0
        );
        assert_eq!(buf.push_slice(&[2], &mut pool, Funds::Shared), 0);
        budget.set_limit(None);
        assert_eq!(
            buf.plan(CHUNK as u64, &domain, None, false, Funds::Shared)
                .len,
            CHUNK as u64
        );
        assert_eq!(buf.push_slice(&[2], &mut pool, Funds::Shared), 1);
        assert_eq!(&buf.take_shared(1, true, &mut pool)[..], &[2]);
        assert_eq!(buf.segs.len(), 5);
        drop(buf);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn z19_gap_capacity_and_idle_cache_return_once() {
        let budget = crate::MemoryBudget::new(None);
        let mut pool = ChunkPool::default();
        pool.domain = Some(budget.0.session());
        pool.set_limit(CHUNK as u64);
        let mut buf = SendBuf::default();
        assert_eq!(
            buf.push_slice(&vec![8; CHUNK * 2], &mut pool, Funds::Shared),
            CHUNK * 2
        );
        for _ in 0..2 {
            drop(buf.take_shared(CHUNK, true, &mut pool));
        }
        let n = CHUNK as u64;
        assert!(
            budget.snapshot().live_unique_backing
                >= 2 * n + (buf.segs.capacity() * size_of::<Seg>()) as u64
        );
        buf.gap_ack(n, n + 1, &pool);
        buf.gap_ack(n + 1, n + 2, &pool);
        assert_eq!(budget.snapshot().gap_pinned, n);
        buf.release(n + 1, &mut pool);
        assert_eq!(budget.snapshot().gap_pinned, n);
        assert_eq!(budget.snapshot().idle_cache, n);
        buf.release(n - 1, &mut pool);
        assert_eq!(budget.snapshot().gap_pinned, 0);
        assert_eq!(budget.snapshot().idle_cache, n * 2);
        pool.clear_idle();
        drop(buf);
        assert_eq!((budget.snapshot().idle_cache, budget.used()), (0, 0));
    }

    #[test]
    fn private_anchor_stays_paid_until_idle_without_rebuying_the_root() {
        let ledger = Ledger::private().session();
        let mut pool = ChunkPool::default();
        pool.domain = Some(ledger.clone());
        pool.set_limit(CHUNK as u64);
        let mut tail = pool.allocate(CHUNK, Funds::Shared).unwrap();
        tail.bytes.resize(CHUNK, 1);
        let view = tail.bytes.split().freeze();
        pool.put(tail);
        let (generation, committed, ..) = ledger.session_cut();
        assert!(
            committed
                >= CHUNK as u64 + Ledger::ROOT_COST + pool.directory.as_ref().unwrap().bytes()
        );
        assert!(pool.take(Funds::Shared).is_none());
        drop(view);
        let mut reused = pool.take(Funds::Shared).unwrap();
        assert_eq!(ledger.session_cut().0, generation);
        assert_eq!(ledger.session_cut().1, committed);
        reused.bytes.resize(CHUNK, 2);
        drop(reused.bytes.split());
        pool.put(reused);
        pool.clear_idle();
        assert_eq!(ledger.session_cut().1, 0);
    }

    #[test]
    fn private_pool_reuses_only_retired_roots_in_release_order() {
        let mut pool = ChunkPool::default();
        pool.domain = Some(Ledger::private().session());
        pool.set_limit(64 * CHUNK as u64);
        let mut buf = SendBuf::default();
        let block = vec![7; CHUNK];
        let mut held = Vec::new();
        for _ in 0..pool.cap {
            assert_eq!(buf.push_slice(&block, &mut pool, Funds::Shared), CHUNK);
            held.push(buf.take_shared(CHUNK, false, &mut pool));
        }
        assert_eq!(pool.anchors.len(), pool.cap);
        assert!(pool.anchors.iter().all(|t| t.write.is_some()));
        assert!(pool.take(Funds::Shared).is_none());
        let last = held.pop().unwrap();
        let id = last.backing;
        let alias = last.slice(1..);
        drop(last);
        assert!(pool.take(Funds::Shared).is_none());
        std::thread::spawn(move || drop(alias)).join().unwrap();
        let tail = pool.take(Funds::Shared).unwrap();
        assert_eq!(tail.backing, id);
        assert_eq!(tail.bytes.capacity(), CHUNK);
        assert!(pool.take(Funds::Shared).is_none());
        pool.clear_idle();
        drop(held);
        assert!(pool.take(Funds::Shared).is_none());
    }

    #[test]
    fn segment_offsets_survive_partial_release_wrap_truncate_and_rewind() {
        let budget = crate::MemoryBudget::new(None);
        let mut pool = ChunkPool::default();
        pool.domain = Some(budget.0.session());
        let mut buf = SendBuf::default();
        let push = |buf: &mut SendBuf, byte| {
            assert!(buf.push_bytes(&mut Chunk::from(vec![byte; 3]), &pool, Funds::Shared));
        };
        for byte in 0..4 {
            push(&mut buf, byte);
        }
        let mut data = [0; 12];
        assert_eq!(buf.copy_to(&mut data, true, &mut pool), 12);
        buf.release(7, &mut pool);
        for byte in 4..6 {
            assert!(buf.push_bytes(&mut Chunk::from(vec![byte; 3]), &pool, Funds::Shared));
        }
        assert_eq!(buf.push_slice(&[6; 3], &mut pool, Funds::Shared), 3);
        assert!(buf.peek_unsent(5, &mut data[..4]));
        assert_eq!(&data[..4], &[5, 6, 6, 6]);
        buf.truncate(5);
        assert!(buf.push_bytes(&mut Chunk::from(vec![7; 2]), &pool, Funds::Shared));
        buf.rewind();
        assert_eq!(buf.copy_to(&mut data, true, &mut pool), 12);
        assert_eq!(data, [2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 7, 7]);
        assert_eq!(&buf.shared_kept(8, 2).unwrap()[..], &[5, 5]);
        assert!(buf.shared_kept(9, 2).is_none());
        assert!(buf.copy_kept(9, &mut data[..2]));
        assert_eq!(&data[..2], &[5, 7]);
        buf.gap_ack(9, 11, &pool);
        assert_eq!(budget.snapshot().gap_pinned, 5);
        buf.release(10, &mut pool);
        assert_eq!(budget.snapshot().gap_pinned, 2);
        buf.release(1, &mut pool);
        assert_eq!(budget.snapshot().gap_pinned, 0);
    }

    #[test]
    fn memory_full_send_blocks_enter_the_pool_on_release() {
        let mut pool = ChunkPool::default();
        pool.set_limit(CHUNK as u64);
        let mut buf = SendBuf::default();
        let block = vec![7; CHUNK];
        for _ in 0..2 * pool.cap {
            assert_eq!(buf.push_slice(&block, &mut pool, Funds::Shared), CHUNK);
            assert_eq!(buf.take_shared(CHUNK, true, &mut pool).len(), CHUNK);
        }
        assert!(pool.anchors.is_empty());
        let first = buf.segs.front().unwrap().bytes.backing;
        buf.release(CHUNK as u64, &mut pool);
        assert_eq!(pool.anchors.len(), 1);
        assert_eq!(buf.push_slice(&block, &mut pool, Funds::Shared), CHUNK);
        assert_eq!(buf.tail.backing, first);
        assert!(pool.anchors.is_empty());
    }

    #[test]
    fn memory_reclaims_retired_pages_without_reusing_keys() {
        let mut slab = Slab::default();
        let keys: Vec<_> = (0..PAGE * 8)
            .map(|_| slab.insert(Stream::new(Dir::Bidi, true)))
            .collect();
        for key in keys[2 * PAGE + 1..].iter().rev() {
            slab.remove(*key).unwrap();
        }
        assert_eq!(slab.pages.len(), 8);
        slab.remove(keys[2 * PAGE]).unwrap();
        assert_eq!(slab.pages.len(), 4);
        for _ in 0..8 {
            let key = slab.insert(Stream::new(Dir::Bidi, true));
            slab.remove(key).unwrap();
            assert_eq!(slab.pages.len(), 4);
        }
        for _ in 0..6 * PAGE {
            slab.insert(Stream::new(Dir::Bidi, true));
        }
        for key in &keys[2 * PAGE..] {
            assert!(slab.get(*key).is_none());
        }
    }

    /// A first batch said to carry more than the buffer holds stops at
    /// what it holds instead of looping, and counts only that as sent.
    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "the buffer lacks"))]
    fn batch_sent_stops_at_the_buffer() {
        let mut pool = ChunkPool::default();
        let mut buf = SendBuf::default();
        buf.push_slice(&[7; 10], &mut pool, Funds::Shared);
        let mut part = SendPart::with_buf(1000, buf);
        assert_eq!(part.batch_sent(20, &mut pool), (10, 10));
        assert_eq!(part.offset, 10);
        assert_eq!(part.buf.len(), 0);
    }
}
