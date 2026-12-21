//! Ownership of initialized carrier receive storage.

use std::collections::VecDeque;
use std::ops::Range;
use std::sync::{Mutex, Weak};

use bytes::{Bytes, BytesMut};

pub(crate) const MIN_CLASS: usize = 256;
pub(crate) const MAX_CLASS: usize = 128 * 1024;
const TYPICAL_SEALED_CLASS: usize = 1280;
// A maximum byte-stream record includes a four-byte length prefix. It
// must not rent the next power of two just for those three extra bytes.
pub(crate) const FRAMED_RECORD: usize = u16::MAX as usize + 4;
const _: () = assert!(super::params::ZMUX_MAX_RECORD_SIZE == u16::MAX as u64);
const CLASS_COUNT: usize = (MAX_CLASS.ilog2() - MIN_CLASS.ilog2() + 3) as usize;
const MAX_IDLE: usize = 8 * 1024 * 1024;
/// The decay period: a block that stays in a shared list for a whole
/// period is released.
pub(crate) const TRIM_PERIOD: std::time::Duration = std::time::Duration::from_secs(5);

struct IdleRead<T = BytesMut> {
    bytes: T,
    _tag: Option<super::memory::IdleCell>,
}

struct Pool {
    classes: [Vec<IdleRead<Vec<u8>>>; CLASS_COUNT],
    maps: [Vec<IdleRead<VecDeque<u64>>>; CLASS_COUNT],
    map_low: [usize; CLASS_COUNT],
    // A retired tail can return to a reader when its last exported view
    // has gone. Retain it within the same cap as the ready buffers.
    streaming: [VecDeque<IdleRead>; CLASS_COUNT],
    /// A single cap for pages, bitmaps and all receive buffers.
    idle: usize,
    max_idle: usize,
    pressured: usize,
    /// The fewest blocks each list held since the last trim.
    low: [usize; CLASS_COUNT],
    streaming_low: [usize; CLASS_COUNT],
    /// A trim thread runs while the lists hold blocks.
    trimming: bool,
    #[cfg(all(
        feature = "test-hooks",
        any(feature = "tokio", feature = "blocking"),
        not(loom)
    ))]
    manual: usize,
}

impl Pool {
    const fn new(max_idle: usize) -> Self {
        Self {
            classes: [const { Vec::new() }; CLASS_COUNT],
            maps: [const { Vec::new() }; CLASS_COUNT],
            map_low: [0; CLASS_COUNT],
            streaming: [const { VecDeque::new() }; CLASS_COUNT],
            idle: 0,
            max_idle,
            pressured: 0,
            low: [0; CLASS_COUNT],
            streaming_low: [0; CLASS_COUNT],
            trimming: false,
            #[cfg(all(
                feature = "test-hooks",
                any(feature = "tokio", feature = "blocking"),
                not(loom)
            ))]
            manual: 0,
        }
    }

    /// Releases the blocks each list kept unused since the previous pass,
    /// oldest first; returns whether the lists still hold any.
    fn trim(&mut self) -> bool {
        let mut listed = false;
        for index in 0..CLASS_COUNT {
            let maps = &mut self.maps[index];
            let n = self.map_low[index].min(maps.len());
            maps.drain(..n);
            self.idle -= n * class_size(index);
            self.map_low[index] = maps.len();
            listed |= !maps.is_empty();
            let records = &mut self.classes[index];
            let n = self.low[index].min(records.len());
            self.idle -= records
                .drain(..n)
                .map(|b| b.bytes.capacity())
                .sum::<usize>();
            self.low[index] = records.len();
            let buffers = &mut self.streaming[index];
            let n = self.streaming_low[index].min(buffers.len());
            buffers.drain(..n);
            self.idle -= n * class_size(index);
            self.streaming_low[index] = buffers.len();
            listed |= !records.is_empty() || !buffers.is_empty();
        }
        listed
    }

    /// Whether the caller must start the trim thread.
    fn arm(&mut self) -> bool {
        #[cfg(all(
            feature = "test-hooks",
            any(feature = "tokio", feature = "blocking"),
            not(loom)
        ))]
        if self.manual != 0 {
            return false;
        }
        !std::mem::replace(&mut self.trimming, true)
    }

    fn take_record(&mut self, index: usize) -> Option<Vec<u8>> {
        let storage = self.classes[index].pop()?.bytes;
        self.idle -= storage.capacity();
        self.low[index] = self.low[index].min(self.classes[index].len());
        Some(storage)
    }

    fn take_map(&mut self, index: usize) -> Option<VecDeque<u64>> {
        let map = self.maps[index].pop()?;
        self.idle -= class_size(index);
        self.map_low[index] = self.map_low[index].min(self.maps[index].len());
        Some(map.bytes)
    }

    fn store_map(
        &mut self,
        index: usize,
        mut bytes: VecDeque<u64>,
        owner: Option<&super::memory::Ledger>,
    ) {
        let capacity = class_size(index);
        if !owner.is_some_and(super::memory::Ledger::pressure)
            && self.reserve_idle(capacity, self.maps[index].is_empty())
        {
            bytes.clear();
            let tag = owner.and_then(|d| d.idle_cell(capacity as u64));
            self.maps[index].push(IdleRead { bytes, _tag: tag });
        }
    }

    fn reserve_idle(&mut self, bytes: usize, class_empty: bool) -> bool {
        if self.pressured > 0
            || bytes > self.max_idle
            || (!class_empty && bytes > self.max_idle - self.idle)
        {
            return false;
        }
        // A warm class must not be crowded out permanently by a burst
        // that filled the pool with other sizes.
        while bytes > self.max_idle - self.idle {
            let Some(evicted) = self.evict() else {
                return false;
            };
            self.idle -= evicted;
        }
        self.idle += bytes;
        true
    }

    fn evict(&mut self) -> Option<usize> {
        if let Some((index, buffer)) = self
            .streaming
            .iter_mut()
            .enumerate()
            .rev()
            .find_map(|(index, class)| class.pop_front().map(|buffer| (index, buffer)))
        {
            drop(buffer);
            self.streaming_low[index] = self.streaming_low[index].min(self.streaming[index].len());
            return Some(class_size(index));
        }
        if let Some(index) = self.maps.iter().rposition(|class| !class.is_empty()) {
            self.maps[index].pop();
            self.map_low[index] = self.map_low[index].min(self.maps[index].len());
            return Some(class_size(index));
        }
        let index = self.classes.iter().rposition(|class| !class.is_empty())?;
        let buffer = self.classes[index].pop()?;
        self.low[index] = self.low[index].min(self.classes[index].len());
        Some(buffer.bytes.capacity())
    }

    #[cfg(test)]
    fn give_record(&mut self, index: usize, storage: &mut Vec<u8>) {
        self.store_record(index, storage, None);
    }

    fn store_record(
        &mut self,
        index: usize,
        storage: &mut Vec<u8>,
        owner: Option<&super::memory::Ledger>,
    ) {
        if !owner.is_some_and(super::memory::Ledger::pressure)
            && self.reserve_idle(storage.capacity(), self.classes[index].is_empty())
        {
            let tag = owner.and_then(|d| d.idle_cell(storage.capacity() as u64));
            self.classes[index].push(IdleRead {
                bytes: std::mem::take(storage),
                _tag: tag,
            });
        }
    }

    #[cfg(test)]
    fn give_streaming(&mut self, index: usize, buffer: BytesMut) {
        self.store_streaming(index, buffer, None);
    }

    fn store_streaming(
        &mut self,
        index: usize,
        buffer: BytesMut,
        tag: Option<super::memory::IdleCell>,
    ) {
        let capacity = class_size(index);
        if !self.reserve_idle(capacity, self.streaming[index].is_empty())
            && self.streaming[index].pop_front().is_none()
        {
            return;
        }
        self.streaming[index].push_back(IdleRead {
            bytes: buffer,
            _tag: tag,
        });
    }

    fn take_streaming(&mut self, index: usize) -> Option<BytesMut> {
        let capacity = class_size(index);
        let buffers = &mut self.streaming[index];
        let ready = buffers
            .iter_mut()
            .rposition(|cell| cell.bytes.try_reclaim(capacity))?;
        self.idle -= capacity;
        let buffer = buffers.remove(ready).map(|cell| cell.bytes);
        self.streaming_low[index] = self.streaming_low[index].min(buffers.len());
        buffer
    }
}

/// A shared pool may purge additional entries. A pressured budget must
/// not disable reuse for unrelated endpoints.
#[cfg(all(
    feature = "test-hooks",
    any(feature = "tokio", feature = "blocking"),
    not(loom)
))]
pub(crate) fn manual_trim() -> impl Drop {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            let mut pool = POOL
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pool.pressure(true);
            pool.pressure(false);
            pool.manual -= 1;
        }
    }
    let mut pool = POOL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    pool.manual += 1;
    pool.pressure(true);
    pool.pressure(false);
    Guard
}

pub(crate) fn reclaim_idle() {
    let mut pool = POOL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    pool.pressure(true);
    pool.pressure(false);
}

pub(crate) fn reclaim() {
    reclaim_idle();
    super::session::storage_pressure(true);
    super::memory::storage_pressure(true);
    super::session::storage_pressure(false);
    super::memory::storage_pressure(false);
}

impl Pool {
    fn pressure(&mut self, active: bool) {
        if active {
            self.pressured += 1;
            self.low.fill(usize::MAX);
            self.map_low.fill(usize::MAX);
            self.streaming_low.fill(usize::MAX);
            self.trim();
        } else {
            self.pressured -= 1;
        }
    }
}

static POOL: Mutex<Pool> = Mutex::new(Pool::new(MAX_IDLE));

/// Starts the thread that trims the shared lists every [`TRIM_PERIOD`]
/// and exits once they are empty.
fn start_trim() {
    let spawned = std::thread::Builder::new()
        .name("zmux-receive-trim".into())
        .spawn(|| {
            loop {
                std::thread::sleep(TRIM_PERIOD);
                let Ok(mut pool) = POOL.lock() else { return };
                #[cfg(all(
                    feature = "test-hooks",
                    any(feature = "tokio", feature = "blocking"),
                    not(loom)
                ))]
                if pool.manual != 0 {
                    continue;
                }
                if !pool.trim() {
                    pool.trimming = false;
                    return;
                }
            }
        });
    if spawned.is_err()
        && let Ok(mut pool) = POOL.lock()
    {
        pool.trimming = false;
    }
}

fn class(capacity: usize) -> Option<usize> {
    if capacity == FRAMED_RECORD {
        return Some(CLASS_COUNT - 2);
    }
    if capacity == TYPICAL_SEALED_CLASS {
        return Some(3);
    }
    if (MIN_CLASS..=MAX_CLASS).contains(&capacity) && capacity.is_power_of_two() {
        let index = (capacity.ilog2() - MIN_CLASS.ilog2()) as usize;
        Some(
            index
                + usize::from(capacity > TYPICAL_SEALED_CLASS)
                + usize::from(capacity > FRAMED_RECORD),
        )
    } else {
        None
    }
}

fn class_size(index: usize) -> usize {
    if index == CLASS_COUNT - 2 {
        return FRAMED_RECORD;
    }
    if index == 3 {
        TYPICAL_SEALED_CLASS
    } else {
        MIN_CLASS << (index - usize::from(index > 3) - usize::from(index == CLASS_COUNT - 1))
    }
}

fn class_capacity(len: usize) -> usize {
    if (65_537..=FRAMED_RECORD).contains(&len) {
        return FRAMED_RECORD;
    }
    if (1025..=TYPICAL_SEALED_CLASS).contains(&len) {
        return TYPICAL_SEALED_CLASS;
    }
    len.max(MIN_CLASS)
        .checked_next_power_of_two()
        .unwrap_or(len)
}

/// Only round into a pooled class if the position grant covers its slack.
pub(crate) fn take_storage(len: usize, limit: usize) -> Vec<u8> {
    let capacity = class_capacity(len).min(limit);
    let mut bytes = class(capacity)
        .and_then(|index| POOL.lock().ok()?.take_record(index))
        .unwrap_or_else(|| Vec::with_capacity(capacity));
    bytes.clear();
    bytes
}

pub(crate) fn return_storage(mut bytes: Vec<u8>, owner: Option<&super::memory::Ledger>) {
    let Some(index) = class(bytes.capacity()) else {
        return;
    };
    if POOL.lock().is_ok_and(|mut pool| {
        pool.store_record(index, &mut bytes, owner);
        pool.arm()
    }) {
        start_trim();
    }
}

pub(crate) fn take_map(words: usize, limit: usize) -> VecDeque<u64> {
    let capacity = class_capacity(words * 8).min(limit * 8);
    class(capacity)
        .and_then(|index| POOL.lock().ok()?.take_map(index))
        .unwrap_or_else(|| VecDeque::with_capacity(capacity / 8))
}

pub(crate) fn return_map(bytes: VecDeque<u64>, owner: Option<&super::memory::Ledger>) {
    let Some(index) = class(bytes.capacity() * 8) else {
        return;
    };
    if POOL.lock().is_ok_and(|mut pool| {
        pool.store_map(index, bytes, owner);
        pool.arm()
    }) {
        start_trim();
    }
}

pub(crate) fn take_streaming(length: usize) -> BytesMut {
    let capacity = class_capacity(length);
    let reused = class(capacity).and_then(|index| POOL.lock().ok()?.take_streaming(index));
    reused.unwrap_or_else(|| BytesMut::with_capacity(capacity))
}

/// Keep only an immediately reusable, uniquely held root. A live
/// view keeps its original grant until its own release.
pub(crate) fn return_streaming(
    mut buffer: BytesMut,
    capacity: usize,
    owner: Option<&super::memory::Ledger>,
) {
    let Some(index) = class(capacity) else {
        return;
    };
    buffer.clear();
    // A tail with a live view is not reclaimable cache. Its existing
    // owner retains the only charge until that view is returned.
    if !buffer.try_reclaim(capacity) || buffer.capacity() != capacity {
        return;
    }
    let start = POOL.lock().is_ok_and(|mut pool| {
        if owner.is_some_and(super::memory::Ledger::pressure) {
            return false;
        }
        let tag = owner.and_then(|d| d.idle_cell(capacity as u64));
        pool.store_streaming(index, buffer, tag);
        pool.arm()
    });
    if start {
        start_trim();
    }
}

#[cfg(all(
    feature = "test-hooks",
    any(feature = "tokio", feature = "blocking"),
    not(loom)
))]
pub(crate) fn idle_bytes() -> usize {
    POOL.lock().map_or(0, |pool| pool.idle)
}

/// The idle backing the pool retains at most and its size classes.
#[cfg(all(
    feature = "test-hooks",
    any(feature = "tokio", feature = "blocking"),
    not(loom)
))]
pub(crate) fn allocator() -> (usize, Vec<usize>) {
    (MAX_IDLE, (0..CLASS_COUNT).map(class_size).collect())
}

// Net checkouts on this thread for fixtures which keep the allocation
// on the reader thread through its final return.
#[cfg(test)]
thread_local! {
    pub(crate) static RECORD_BALANCE: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
}

/// Storage exclusively held by a carrier while it fills a record.
#[derive(Default)]
pub(crate) struct ReceiveBuffer {
    storage: BytesMut,
    owner: Weak<super::memory::Ledger>,
}

impl ReceiveBuffer {
    pub(crate) fn take(len: usize) -> Self {
        #[cfg(test)]
        RECORD_BALANCE.set(RECORD_BALANCE.get() + 1);
        let mut storage = take_streaming(len);
        // The callback receives an initialized slice. Initialize only the
        // exact range it can observe, leaving the spare capacity private.
        storage.resize(len, 0);
        Self {
            storage,
            owner: Weak::new(),
        }
    }

    pub(crate) fn attribute(&mut self, owner: &std::sync::Arc<super::memory::Ledger>) {
        self.owner = std::sync::Arc::downgrade(owner);
    }

    pub(crate) fn from_vec(storage: Vec<u8>) -> Self {
        #[cfg(test)]
        if storage.capacity() != 0 {
            RECORD_BALANCE.set(RECORD_BALANCE.get() + 1);
        }
        Self {
            storage: Bytes::from(storage).into(),
            owner: Weak::new(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.storage.is_empty()
    }

    #[cfg(all(any(feature = "blocking", feature = "tokio"), not(loom)))]
    pub(crate) fn capacity(&self) -> usize {
        self.storage.capacity()
    }

    pub(crate) fn space(&mut self) -> &mut [u8] {
        &mut self.storage
    }

    pub(crate) fn publish(mut self, valid: Range<usize>) -> ReceivedRecord {
        assert!(valid.start <= valid.end && valid.end <= self.storage.len());
        self.storage.truncate(valid.end);
        ReceivedRecord {
            storage: self,
            start: valid.start,
        }
    }
}

impl Drop for ReceiveBuffer {
    fn drop(&mut self) {
        #[cfg(test)]
        if self.storage.capacity() != 0 {
            RECORD_BALANCE.set(RECORD_BALANCE.get() - 1);
        }
        let capacity = self.storage.capacity();
        if capacity != 0 {
            return_streaming(
                std::mem::take(&mut self.storage),
                capacity,
                self.owner.upgrade().as_deref(),
            );
        }
    }
}

/// One complete, immutable carrier record. Only its verified range is exposed.
pub struct ReceivedRecord {
    storage: ReceiveBuffer,
    start: usize,
}

impl ReceivedRecord {
    pub(super) fn attribute(&mut self, owner: &std::sync::Arc<super::memory::Ledger>) {
        self.storage.attribute(owner);
    }

    /// Takes ownership of an initialized carrier message without copying.
    #[must_use]
    pub fn from_vec(data: Vec<u8>) -> Self {
        let len = data.len();
        ReceiveBuffer::from_vec(data).publish(0..len)
    }

    /// Copies a short-lived carrier message into owned receive storage.
    #[must_use]
    pub fn copy_from_slice(data: &[u8]) -> Self {
        if data.is_empty() {
            return ReceiveBuffer::default().publish(0..0);
        }
        let mut buf = ReceiveBuffer::take(data.len());
        buf.space()[..data.len()].copy_from_slice(data);
        buf.publish(0..data.len())
    }

    /// The capacity of the backing allocation, including unpublished bytes.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.storage.storage.capacity()
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn copy_prefix(&mut self, max: usize, copy: impl FnOnce(&[u8])) -> usize {
        let len = max.min(self.as_ref().len());
        copy(&self.as_ref()[..len]);
        self.start += len;
        len
    }

    #[cfg(all(feature = "blocking", not(loom)))]
    pub(crate) fn into_buffer(mut self) -> ReceiveBuffer {
        if self.start != 0 {
            let storage = &mut self.storage.storage;
            storage.copy_within(self.start.., 0);
            storage.truncate(storage.len() - self.start);
        }
        self.storage
    }

    /// Keep the allocation's shared header through fill, freeze and reuse.
    /// The last exclusive view can return it to the streaming pool.
    pub(crate) fn into_bytes(mut self) -> Bytes {
        let storage = &mut self.storage.storage;
        if storage.is_empty() {
            return Bytes::new();
        }
        let bytes = storage.split().freeze();
        #[cfg(test)]
        RECORD_BALANCE.set(RECORD_BALANCE.get() - 1);
        *storage = BytesMut::new();
        bytes.slice(self.start..)
    }
}

impl AsRef<[u8]> for ReceivedRecord {
    fn as_ref(&self) -> &[u8] {
        &self.storage.storage[self.start..]
    }
}

impl std::fmt::Debug for ReceivedRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceivedRecord")
            .field("len", &self.as_ref().len())
            .field("capacity", &self.capacity())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_classes_cover_sealed_and_byte_stream_sizes() {
        let capacities = [
            256,
            512,
            1024,
            1280,
            2048,
            4096,
            8192,
            16384,
            32768,
            65_536,
            FRAMED_RECORD,
            131_072,
        ];
        let mut previous = 0;
        for (i, capacity) in capacities.into_iter().enumerate() {
            assert_eq!(class(capacity), Some(i));
            assert_eq!(class_size(i), capacity);
            assert_eq!(class_capacity(previous + 1), capacity);
            assert_eq!(class_capacity(capacity), capacity);
            previous = capacity;
        }
        assert_eq!(capacities.len(), CLASS_COUNT);
        assert_eq!(class(class_capacity(MAX_CLASS + 1)), None);
    }

    #[test]
    fn an_idle_class_can_make_space_in_a_full_pool() {
        let mut pool = Pool::new(1024);
        let mut large = vec![0; 1024];
        pool.give_record(class(1024).unwrap(), &mut large);
        assert_eq!(large.capacity(), 0);
        assert_eq!(pool.idle, 1024);

        let mut small = vec![0; 256];
        pool.give_record(class(256).unwrap(), &mut small);
        assert_eq!(small.capacity(), 0);
        assert!(pool.classes[class(1024).unwrap()].is_empty());
        assert_eq!(pool.idle, 256);
    }

    #[test]
    fn memory_pressure_flushes_all_lists_and_suppresses_refills() {
        let index = class(4096).unwrap();
        let mut pool = Pool::new(MAX_IDLE);
        let fill = |pool: &mut Pool| {
            pool.give_record(index, &mut vec![0; 4096]);
            pool.give_streaming(index, BytesMut::with_capacity(4096));
            pool.store_map(index, VecDeque::from(vec![1; 512]), None);
        };
        fill(&mut pool);
        assert_eq!(pool.idle, 3 * 4096);
        pool.pressure(true);
        pool.pressure(true);
        assert_eq!(pool.idle, 0);
        pool.pressure(false);
        fill(&mut pool);
        assert_eq!(pool.idle, 0);
        pool.pressure(false);
        fill(&mut pool);
        assert_eq!(pool.idle, 3 * 4096);
    }

    #[test]
    fn trim_releases_blocks_unused_for_a_whole_period() {
        let index = class(4096).unwrap();
        let mut pool = Pool::new(MAX_IDLE);
        for _ in 0..6 {
            pool.give_record(index, &mut vec![0; 4096]);
            pool.give_streaming(index, BytesMut::with_capacity(4096));
            pool.store_map(index, VecDeque::from(vec![1; 512]), None);
        }
        assert!(pool.trim(), "blocks returned during the period stay");
        assert_eq!(pool.classes[index].len(), 6);
        assert_eq!(pool.streaming[index].len(), 6);

        // Two blocks of each list in use during the period keep two listed.
        let taken: Vec<_> = (0..2).map(|_| pool.take_record(index).unwrap()).collect();
        let streamed: Vec<_> = (0..2)
            .map(|_| pool.take_streaming(index).unwrap())
            .collect();
        let maps: Vec<_> = (0..2).map(|_| pool.take_map(index).unwrap()).collect();
        for map in maps {
            assert!(map.is_empty());
            pool.store_map(index, map, None);
        }
        for mut storage in taken {
            pool.give_record(index, &mut storage);
        }
        for buffer in streamed {
            pool.give_streaming(index, buffer);
        }
        assert!(pool.trim());
        assert_eq!(pool.classes[index].len(), 2);
        assert_eq!(pool.streaming[index].len(), 2);
        assert_eq!(pool.maps[index].len(), 2);
        assert_eq!(pool.idle, 6 * 4096);

        assert!(!pool.trim(), "an idle period releases the rest");
        assert_eq!(pool.idle, 0);
    }

    #[test]
    fn z19_cache_reassigned_after_exclusive_checkout() {
        let old = crate::MemoryBudget::new(None);
        let next = crate::MemoryBudget::new(Some(MIN_CLASS as u64));
        let index = class(MIN_CLASS).unwrap();
        let mut pool = Pool::new(MIN_CLASS);
        let data = BytesMut::with_capacity(MIN_CLASS);
        let ptr = data.as_ptr();
        pool.store_streaming(index, data, old.0.idle_cell(MIN_CLASS as u64));
        assert_eq!(
            (old.used(), old.snapshot().idle_cache),
            (0, MIN_CLASS as u64)
        );
        let payment = next.0.reserve(MIN_CLASS as u64).unwrap();
        let buffer = pool.take_streaming(index).unwrap();
        assert_eq!(buffer.as_ptr(), ptr);
        assert_eq!(
            (old.snapshot().idle_cache, next.used()),
            (0, MIN_CLASS as u64)
        );
        drop(buffer);
        drop(payment);
        assert_eq!(next.used(), 0);
        let mut record = vec![0; MIN_CLASS];
        pool.store_record(index, &mut record, Some(&next.0));
        assert_eq!(next.snapshot().idle_cache, MIN_CLASS as u64);
        let mut reused = pool.take_record(index).unwrap();
        assert_eq!(next.snapshot().idle_cache, 0);
        pool.store_record(index, &mut reused, Some(&old.0));
        assert_eq!(old.snapshot().idle_cache, MIN_CLASS as u64);
        pool.pressure(true);
        assert_eq!(old.snapshot().idle_cache, 0);
    }

    #[test]
    fn a_retired_streaming_root_returns_after_its_last_view() {
        let capacity = MIN_CLASS;
        let index = class(capacity).unwrap();
        let mut pool = Pool::new(capacity);
        let mut tail = BytesMut::with_capacity(capacity);
        tail.extend_from_slice(b"published bytes");
        let view = tail.split().freeze();
        let pointer = view.as_ptr();
        pool.give_streaming(index, tail);

        assert_eq!(pool.idle, capacity);
        assert!(pool.take_streaming(index).is_none());
        assert_eq!(view.as_ref(), b"published bytes");
        drop(view);
        let ready = pool.take_streaming(index).unwrap();
        assert_eq!(ready.as_ptr(), pointer);
        assert_eq!(ready.capacity(), capacity);
        assert!(ready.is_empty());
        assert_eq!(pool.idle, 0);
    }

    #[test]
    fn a_pinned_streaming_root_can_be_displaced_at_the_limit() {
        let capacity = MIN_CLASS;
        let index = class(capacity).unwrap();
        let mut pool = Pool::new(capacity);
        let mut tail = BytesMut::with_capacity(capacity);
        tail.extend_from_slice(b"published bytes");
        let view = tail.split().freeze();
        pool.give_streaming(index, tail);

        let next = BytesMut::with_capacity(capacity);
        let pointer = next.as_ptr();
        pool.give_streaming(index, next);
        assert_eq!(pool.idle, capacity);
        assert_eq!(view.as_ref(), b"published bytes");
        assert_eq!(pool.take_streaming(index).unwrap().as_ptr(), pointer);
        assert_eq!(pool.idle, 0);
    }
}
