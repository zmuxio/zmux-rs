//! Paged ACK and retention queues. Removing a prefix retires whole pages
//! without copying the suffix. Reuse a page across successive ACK rounds.

use super::{Batch, SentFrame};
use crate::proto::session::stream::StreamKey;
use crate::util::{CapacityPool, Reclaim};
use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

type Pages<T> = Mutex<CapacityPool<VecDeque<T>>>;

pub(super) trait Entry: Sized + 'static {
    // One page of entries, rounded to a power of two for indexed lookup.
    const PAGE: usize = (crate::util::SCRATCH_PAGE / size_of::<Self>()).next_power_of_two();
    fn spare() -> &'static Pages<Self>;
    fn cursors() -> &'static Mutex<CapacityPool<Box<SampleStore<Self>>>>;
    fn directories() -> &'static Pages<VecDeque<Self>>;
}

macro_rules! entry {
    ($ty:ty) => {
        impl Entry for $ty {
            fn directories() -> &'static Pages<VecDeque<Self>> {
                static SPARE: Pages<VecDeque<$ty>> =
                    Mutex::new(CapacityPool::new(super::super::DEFAULT_BATCH));
                &SPARE
            }
            fn cursors() -> &'static Mutex<CapacityPool<Box<SampleStore<Self>>>> {
                static SPARE: Mutex<CapacityPool<Box<SampleStore<$ty>>>> =
                    Mutex::new(CapacityPool::new(super::super::DEFAULT_BATCH));
                &SPARE
            }
            fn spare() -> &'static Pages<Self> {
                static SPARE: Pages<$ty> =
                    Mutex::new(CapacityPool::new(super::super::DEFAULT_BATCH));
                &SPARE
            }
        }
    };
}
entry!(Batch);
entry!((u64, SentFrame));
entry!(u64);

/// Empty ACK pages are disposable, like the shared read buffers.
pub(crate) fn page_pressure(active: bool) {
    CapacityPool::pressure(Batch::cursors(), active);
    CapacityPool::pressure(u64::cursors(), active);
    CapacityPool::pressure(Batch::directories(), active);
    CapacityPool::pressure(u64::directories(), active);
    CapacityPool::pressure(Batch::spare(), active);
    CapacityPool::pressure(<(u64, SentFrame)>::spare(), active);
    CapacityPool::pressure(u64::spare(), active);
}

#[derive(Debug)]
pub(super) struct Fifo<T> {
    pages: VecDeque<VecDeque<T>>,
    len: usize,
}

impl<T> Default for Fifo<T> {
    fn default() -> Self {
        Self {
            pages: VecDeque::new(),
            len: 0,
        }
    }
}

impl<T: Entry> Fifo<T> {
    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.pages.capacity() * size_of::<VecDeque<T>>()
            + self.pages.iter().map(VecDeque::capacity).sum::<usize>() * size_of::<T>()
    }

    // Only the head and last page can be partially occupied. Empty
    // pages at the back are spares and never participate in indexing.
    fn locate(&self, i: usize) -> (usize, usize) {
        let head = self.pages[0].len();
        if i < head {
            (0, i)
        } else {
            (1 + (i - head) / T::PAGE, (i - head) % T::PAGE)
        }
    }

    pub(super) fn get(&self, i: usize) -> Option<&T> {
        if i >= self.len {
            return None;
        }
        let (p, at) = self.locate(i);
        self.pages[p].get(at)
    }

    pub(super) fn partition_point(&self, mut f: impl FnMut(&T) -> bool) -> usize {
        let mut lo = 0;
        let mut hi = self.len;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if f(self.get(mid).unwrap()) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    pub(super) fn range(&self, from: std::ops::RangeFrom<usize>) -> impl Iterator<Item = &T> {
        let (page, skip) = if from.start >= self.len {
            (self.pages.len(), 0)
        } else {
            self.locate(from.start)
        };
        self.pages.range(page..).flatten().skip(skip)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &T> {
        self.pages.iter().flatten()
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.pages.iter_mut().flatten()
    }

    pub(super) fn front(&self) -> Option<&T> {
        self.pages.front()?.front()
    }

    fn last(&self) -> usize {
        self.len.checked_sub(1).map_or(0, |i| self.locate(i).0)
    }

    pub(super) fn back_mut(&mut self) -> Option<&mut T> {
        let last = self.last();
        self.pages.get_mut(last)?.back_mut()
    }

    pub(super) fn pop_back(&mut self) -> Option<T> {
        let last = self.last();
        let value = self.pages.get_mut(last)?.pop_back()?;
        self.len -= 1;
        Some(value)
    }

    pub(super) fn pop_front(&mut self) -> Option<T> {
        let head = self.pages.front_mut()?;
        let value = head.pop_front()?;
        self.len -= 1;
        if head.is_empty() && self.len != 0 {
            self.pages.rotate_left(1);
        }
        Some(value)
    }

    pub(super) fn push_back(&mut self, value: T) {
        let mut last = self.last();
        if self.pages.is_empty() {
            self.pages.reserve_exact(1);
            self.pages.push_back(VecDeque::new());
        } else if self.pages[last].len() == T::PAGE {
            last += 1;
            if last == self.pages.len() {
                let bytes = T::PAGE * size_of::<T>();
                let page = T::spare()
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take_page(bytes)
                    .unwrap_or_else(|| VecDeque::with_capacity(T::PAGE));
                self.pages.push_back(page);
            }
        }
        self.pages[last].push_back(value);
        self.len += 1;
    }

    /// Called once per ACK. Keep the two pages straddling the cursor
    /// warm. Only empty pages can be returned to the shared cache.
    pub(super) fn reclaim(&mut self) {
        let mut keep = self.pages.len();
        if keep <= 2 || self.len > keep * T::PAGE / 4 {
            return;
        }
        while keep > 2 && self.len <= keep * T::PAGE / 4 {
            keep = keep.div_ceil(2);
        }
        let mut pool = T::spare().lock().unwrap_or_else(PoisonError::into_inner);
        while self.pages.len() > keep {
            let page = self.pages.pop_back().unwrap();
            debug_assert!(page.is_empty());
            // A short page left by shrink_to_fit can never satisfy a rent.
            if page.capacity() == T::PAGE {
                pool.give_page(T::PAGE * size_of::<T>(), page);
            }
        }
        self.pages.reclaim();
    }

    pub(super) fn shrink_to_fit(&mut self) {
        self.pages
            .truncate(if self.is_empty() { 0 } else { self.last() + 1 });
        for page in &mut self.pages {
            page.shrink_to_fit();
        }
        self.pages.shrink_to_fit();
    }
}

type Record = (u64, SentFrame);

/// Unlike timing samples, these records are required for loss recovery.
/// Admission buys two pages so a partial head can coexist with a full
/// dispatch. Buy additional pages before selection, never on publication.
/// The directory doubles and its old allocation may overlap its successor.
#[derive(Debug, Default)]
pub(super) struct FrameLog {
    fifo: Fifo<Record>,
    charge_at: usize,
    extra: Option<crate::proto::memory::Reservation>,
}

impl std::ops::Deref for FrameLog {
    type Target = Fifo<Record>;
    fn deref(&self) -> &Self::Target {
        &self.fifo
    }
}

impl FrameLog {
    // Moving frames to the ACK / reinjection scratch and inserting a
    // disjoint ACK range can overlap the pages. Both vectors double, so
    // allow old + new backing at the boundary. The direction also owns
    // its small, reusable interval vectors after the log drains.
    const RECOVERY: usize = 3 * (size_of::<SentFrame>() + size_of::<(u64, u64)>());
    const UNIT: usize =
        Record::PAGE * (size_of::<Record>() + Self::RECOVERY) + 3 * size_of::<VecDeque<Record>>();
    // The first page grows in place where possible. Otherwise its previous
    // backing can survive until the replacement has been allocated.
    pub(super) const MINIMUM: usize = 2 * Self::UNIT + Record::PAGE * size_of::<Record>();

    fn occupied(&self) -> usize {
        if self.last() == 0 {
            self.len
        } else {
            self.len + Record::PAGE - self.pages[0].len()
        }
    }

    pub(super) fn room(&mut self, ledger: &std::sync::Arc<crate::proto::memory::Ledger>) -> usize {
        let used = self.occupied();
        let retained = self
            .pages
            .len()
            .max(self.pages.capacity().div_ceil(2))
            .max(used.div_ceil(Record::PAGE) + 1)
            .max(2);
        let grant = self.extra.get_or_insert_with(|| {
            let unused = (Self::MINIMUM - self.fifo.heap_bytes()) as u64;
            ledger.usage(|u| u.metadata += unused);
            ledger.reserve(0).unwrap()
        });
        // No delayed delivery is outstanding when selecting a new batch.
        // Retire surplus pages only here: an ACK can arrive between parts
        // of a shaped batch whose suffix has already been promised.
        let keep = ((retained - 2) * Self::UNIT) as u64;
        if keep < grant.bytes() {
            let refund = grant.bytes() - keep;
            ledger.usage(|u| u.metadata -= refund);
            assert!(grant.resize(keep));
        }
        let mut available =
            (2 + crate::util::usize_sat(grant.bytes()) / Self::UNIT) * Record::PAGE - used;
        if available < Record::PAGE
            && let Some(extra) = ledger.reserve_observation(Self::UNIT as u64)
        {
            ledger.usage(|u| u.metadata += extra.bytes());
            grant.absorb(extra);
            available += Record::PAGE;
        }
        available.min(Record::PAGE)
    }

    fn changed(&self, before: usize) {
        if let Some(grant) = &self.extra {
            let after = self.fifo.heap_bytes();
            debug_assert!(after <= Self::MINIMUM + crate::util::usize_sat(grant.bytes()));
            if before != after {
                grant
                    .domain()
                    .usage(|u| u.metadata = u.metadata + before as u64 - after as u64);
            }
        }
    }

    pub(super) fn push_back(&mut self, item: Record) {
        let p = self.fifo.last();
        let grow = self
            .pages
            .get(p)
            .is_none_or(|page| page.len() == page.capacity());
        let before = grow.then(|| self.heap_bytes());
        self.fifo.push_back(item);
        if let Some(before) = before {
            self.changed(before);
        }
    }

    pub(super) fn pop_front(&mut self) {
        self.fifo.pop_front();
        self.charge_at = self.charge_at.saturating_sub(1);
    }

    // A resend can split or combine records. Try the next expected record
    // first, then wrap if the scheduler replayed streams out of order.
    pub(super) fn resend_end(
        &mut self,
        key: StreamKey,
        floor: u64,
        start: u64,
        end: u64,
        scan: bool,
    ) -> Option<u64> {
        let cursor = self.charge_at;
        let indices = (cursor..self.len).chain(0..cursor);
        for i in indices.take(if scan { self.len } else { 1 }) {
            if let Some(&(
                pos,
                SentFrame::Stream {
                    key: k,
                    off,
                    len,
                    trial: false,
                    ..
                },
            )) = self.get(i)
                && pos > floor
                && k == key
                && off <= start
                && start < off + len
            {
                self.charge_at = i + usize::from(end >= off + len);
                return Some(end.min(off + len));
            }
        }
        None
    }

    pub(super) fn reclaim(&mut self) {
        if self.pages.len() > 2 && self.len <= self.pages.len() * Record::PAGE / 4 {
            let before = self.heap_bytes();
            self.fifo.reclaim();
            self.changed(before);
        }
    }

    pub(super) fn shrink_to_fit(&mut self) {
        let before = self.heap_bytes();
        let keep = if self.is_empty() { 0 } else { self.last() + 1 };
        self.fifo.pages.truncate(keep);
        // Keep live pages at a power of two so regrowth cannot overshoot PAGE.
        self.fifo.pages.shrink_to_fit();
        self.changed(before);
    }
}

impl Drop for FrameLog {
    fn drop(&mut self) {
        if let Some(grant) = &self.extra {
            let unused = Self::MINIMUM as u64 + grant.bytes() - self.heap_bytes() as u64;
            grant.domain().usage(|u| u.metadata -= unused);
        }
    }
}

// Pay for the first cursor before allocating it too. If even that
// fails, remember only the stall clock or activity watermark in the
// pipe. There is no timing or delivery evidence for such an interval.
#[derive(Debug, Default)]
pub(super) enum Samples<T = Batch, F = Option<std::time::Instant>> {
    #[default]
    Empty,
    Omitted(F),
    Recording(Box<SampleStore<T>>),
}

macro_rules! samples {
    ($ty:ty, $fallback:ty) => {
        impl std::ops::Deref for Samples<$ty, $fallback> {
            type Target = SampleStore<$ty>;
            fn deref(&self) -> &Self::Target {
                static EMPTY: std::sync::OnceLock<SampleStore<$ty>> = std::sync::OnceLock::new();
                match self {
                    Self::Recording(store) => store,
                    _ => EMPTY.get_or_init(SampleStore::default),
                }
            }
        }
        impl std::ops::DerefMut for Samples<$ty, $fallback> {
            fn deref_mut(&mut self) -> &mut Self::Target {
                if matches!(self, Self::Empty) {
                    // Detached test pipes have no session ledger.
                    *self = Self::Recording(Box::default());
                }
                let Self::Recording(store) = self else {
                    unreachable!("no samples in an omitted interval")
                };
                store
            }
        }
    };
}
samples!(Batch, Option<std::time::Instant>);
samples!(u64, u64);

impl<T: Entry, F: Default> Samples<T, F> {
    const COST: usize = size_of::<SampleStore<T>>();

    pub(super) fn bind(&mut self, domain: &std::sync::Arc<crate::proto::memory::Ledger>) {
        if !matches!(self, Self::Empty) {
            return;
        }
        let Some(space) = domain.reserve_observation(Self::COST as u64) else {
            *self = Self::Omitted(F::default());
            return;
        };
        let mut store = T::cursors()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take_page(Self::COST)
            .unwrap_or_default();
        store.space = Some(space);
        *self = Self::Recording(store);
    }

    pub(super) fn reclaim(&mut self) {
        let Self::Recording(store) = self else { return };
        store.reclaim();
        if store.is_empty() && store.space.is_some() {
            let Self::Recording(mut empty) = std::mem::take(self) else {
                unreachable!()
            };
            let space = empty.space.take();
            T::cursors()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .give_page(Self::COST, empty);
            drop(space);
        }
    }

    // A teardown settles a partly filled page just like the last ACK.
    // Return the empty allocations before relinquishing their grants.
    pub(super) fn reset(&mut self) {
        if let Self::Recording(store) = self {
            store.first = None;
            for page in &mut store.rest.pages {
                page.clear();
            }
            store.rest.len = 0;
            self.reclaim();
        }
        *self = Self::Empty;
    }

    pub(super) fn release_idle(&mut self) {
        T::cursors()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        T::spare()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        T::directories()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        if let Self::Recording(store) = self {
            if store.is_empty() {
                *self = Self::Empty;
            } else {
                // Shrinking a partial page can allocate a replacement.
                // Only one copy overlaps at a time. When full, the paid
                // active page must wait for ACK or a later idle cut.
                let pages = &store.rest.pages;
                let peak = pages
                    .iter()
                    .filter(|p| p.capacity() > p.len())
                    .map(|p| p.len() * size_of::<T>())
                    .chain(
                        (pages.len() < pages.capacity())
                            .then_some(pages.len() * size_of::<VecDeque<T>>()),
                    )
                    .max()
                    .unwrap_or(0);
                let overlap = if let Some(space) = &store.space
                    && peak != 0
                {
                    let Some(grant) = space.domain().reserve_observation(peak as u64) else {
                        return;
                    };
                    Some(grant)
                } else {
                    None
                };
                store.rest.shrink_to_fit();
                drop(overlap);
                if let Some(space) = &mut store.space {
                    assert!(space.resize((Self::COST + store.rest.heap_bytes()) as u64));
                }
            }
        }
    }

    pub(super) fn allocated(&self) -> usize {
        match self {
            Self::Recording(store) => Self::COST + store.heap_bytes(),
            _ => 0,
        }
    }
}

// The cursor holds one sample. Later samples rent whole pages.
// Keep the capacity grant through ACK, including both directories while
// replacing one. A refusal coarsens only the newest timing interval.
#[derive(Debug)]
pub(super) struct SampleStore<T = Batch> {
    first: Option<T>,
    rest: Fifo<T>,
    space: Option<crate::proto::memory::Reservation>,
}

impl<T> Default for SampleStore<T> {
    fn default() -> Self {
        Self {
            first: None,
            rest: Fifo::default(),
            space: None,
        }
    }
}

impl<T: Entry> SampleStore<T> {
    const PAGE_BYTES: usize = T::PAGE * size_of::<T>();
    const HEADER: usize = size_of::<VecDeque<T>>();

    pub(super) fn len(&self) -> usize {
        usize::from(self.first.is_some()) + self.rest.len()
    }
    pub(super) fn is_empty(&self) -> bool {
        self.first.is_none()
    }
    pub(super) fn heap_bytes(&self) -> usize {
        self.rest.heap_bytes()
    }
    pub(super) fn front(&self) -> Option<&T> {
        self.first.as_ref()
    }
    pub(super) fn back_mut(&mut self) -> Option<&mut T> {
        self.rest.back_mut().or(self.first.as_mut())
    }
    pub(super) fn pop_back(&mut self) -> Option<T> {
        self.rest.pop_back().or_else(|| self.first.take())
    }
    pub(super) fn pop_front(&mut self) {
        self.first = self.rest.pop_front();
    }
    pub(super) fn iter(&self) -> impl Iterator<Item = &T> {
        self.first.iter().chain(self.rest.iter())
    }
    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.first.iter_mut().chain(self.rest.iter_mut())
    }
    pub(super) fn range(&self, from: std::ops::RangeFrom<usize>) -> impl Iterator<Item = &T> {
        self.first
            .iter()
            .skip(from.start)
            .chain(self.rest.range(from.start.saturating_sub(1)..))
    }
    pub(super) fn get(&self, i: usize) -> Option<&T> {
        if i == 0 {
            self.front()
        } else {
            self.rest.get(i - 1)
        }
    }
    pub(super) fn partition_point(&self, mut f: impl FnMut(&T) -> bool) -> usize {
        if self.front().is_some_and(&mut f) {
            1 + self.rest.partition_point(f)
        } else {
            0
        }
    }

    fn grow(&mut self) -> bool {
        let pages = &mut self.rest.pages;
        let old = pages.capacity();
        let next = if old == pages.len() {
            old.saturating_mul(2).max(1)
        } else {
            0
        };
        if let Some(space) = &mut self.space {
            let bytes = Self::PAGE_BYTES + next * Self::HEADER;
            let Some(extra) = space.domain().reserve_observation(bytes as u64) else {
                return false;
            };
            space.absorb(extra);
        }
        if next != 0 {
            let bytes = next * Self::HEADER;
            let mut pool = T::directories()
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // Each directory indexes at least one page. Bound the
            // cache by the same page count and never grow it on ACK.
            pool.prepare_pages(Self::PAGE_BYTES);
            let mut dst = pool
                .take(bytes..=bytes)
                .unwrap_or_else(|| VecDeque::with_capacity(next));
            dst.append(pages);
            pool.give_page(old * Self::HEADER, std::mem::replace(pages, dst));
            assert_eq!(pages.capacity(), next);
        }
        let page = T::spare()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take_page(Self::PAGE_BYTES)
            .unwrap_or_else(|| VecDeque::with_capacity(T::PAGE));
        pages.push_back(page);
        if next != 0
            && let Some(space) = &mut self.space
        {
            assert!(space.resize(space.bytes() - (old * Self::HEADER) as u64));
        }
        true
    }

    // Idle trimming may leave a short page. Fund a full replacement
    // with the old allocation still live before adding another sample.
    fn make_room(&mut self) -> bool {
        let last = self.rest.last();
        if self.rest.pages.is_empty()
            || (last + 1 == self.rest.pages.len() && self.rest.pages[last].len() == T::PAGE)
        {
            return self.grow();
        }
        let at = last + usize::from(self.rest.pages[last].len() == T::PAGE);
        let page = &mut self.rest.pages[at];
        if page.len() < page.capacity() {
            return true;
        }
        let old = page.capacity();
        if let Some(space) = &mut self.space {
            let Some(extra) = space.domain().reserve_observation(Self::PAGE_BYTES as u64) else {
                return false;
            };
            space.absorb(extra);
        }
        page.reserve_exact(T::PAGE - old);
        assert_eq!(page.capacity(), T::PAGE);
        if let Some(space) = &mut self.space {
            assert!(space.resize(space.bytes() - (old * size_of::<T>()) as u64));
        }
        true
    }

    fn push(&mut self, b: T, merge: impl FnOnce(&mut T, T)) {
        if self.first.is_none() {
            self.first = Some(b);
            return;
        }
        if !self.make_room() {
            let old = self.back_mut().expect("inline sample");
            merge(old, b);
            return;
        }
        self.rest.push_back(b);
    }

    pub(super) fn reclaim(&mut self) {
        if self.rest.is_empty() {
            if self.rest.pages.is_empty() {
                return;
            }
            let mut pages = std::mem::take(&mut self.rest.pages);
            let mut pool = T::spare().lock().unwrap_or_else(PoisonError::into_inner);
            for page in pages.drain(..) {
                debug_assert!(page.is_empty());
                if page.capacity() == T::PAGE {
                    pool.give_page(Self::PAGE_BYTES, page);
                }
            }
            drop(pool);
            T::directories()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .give_page(pages.capacity() * Self::HEADER, pages);
        } else {
            let keep = self.rest.last() + 1;
            if self.rest.pages.len() <= keep {
                return;
            }
            let mut pool = T::spare().lock().unwrap_or_else(PoisonError::into_inner);
            while self.rest.pages.len() > keep {
                let page = self.rest.pages.pop_back().unwrap();
                if page.capacity() == T::PAGE {
                    pool.give_page(Self::PAGE_BYTES, page);
                }
            }
        }
        if let Some(space) = &mut self.space {
            let bytes = size_of::<Self>() + self.rest.heap_bytes();
            assert!(space.resize(bytes as u64));
        }
    }
}

impl SampleStore<Batch> {
    #[allow(
        clippy::large_types_passed_by_value,
        reason = "the store takes the batch over"
    )]
    pub(super) fn push_back(&mut self, b: Batch) {
        self.push(b, |old, mut b| {
            if old.lane != b.lane {
                b.lane = u32::MAX;
            }
            // A full ledger must not keep moving the oldest stall timer.
            if old.eliciting {
                b.time = old.time;
            }
            b.start = old.start;
            b.timed = (0, 0);
            // The batch keeps what the one it absorbs holds apart from
            // others: a delivery window that reaches it cannot tell which.
            b.limits |= old.limits;
            b.stream |= old.stream;
            b.coarse = true;
            b.eliciting |= old.eliciting;
            b.watched |= old.watched;
            b.confirmation = None;
            *old = b;
        });
    }
}

impl SampleStore<u64> {
    pub(super) fn push_back(&mut self, end: u64) {
        // Under pressure delay the activity signal until both records
        // are acknowledged. Never signal for bytes still outstanding.
        self.push(end, |old, end| *old = end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resend_cursor_survives_partial_frames_and_prefix_ack() {
        let mut log = FrameLog::default();
        let key = StreamKey {
            slot: 0,
            generation: 0,
        };
        for off in [0, 10, 20] {
            log.push_back((
                off + 10,
                SentFrame::Stream {
                    key,
                    off,
                    len: 10,
                    copy: false,
                    trial: false,
                    fin: false,
                },
            ));
        }
        assert_eq!(log.resend_end(key, 0, 0, 12, false), Some(10));
        assert_eq!(log.resend_end(key, 0, 10, 12, false), Some(12));
        log.pop_front();
        assert_eq!(log.resend_end(key, 10, 12, 30, false), Some(20));
        assert_eq!(log.resend_end(key, 10, 20, 30, false), Some(30));
        assert_eq!(log.resend_end(key, 10, 20, 30, true), Some(30));
        assert_eq!(log.resend_end(key, 10, 10, 20, true), Some(20));
        assert_eq!(log.resend_end(key, 20, 10, 20, true), None);
    }

    #[test]
    fn mandatory_history_recycles_at_the_limit_and_funds_growth_before_dispatch() {
        let minimum = FrameLog::MINIMUM as u64;
        let budget = crate::MemoryBudget::new(Some(minimum));
        let ledger = budget.0.session();
        let prepaid = ledger.reserve(minimum).unwrap();
        let mut log = FrameLog::default();
        let mut next = 0;
        for _ in 0..2 {
            let n = log.room(&ledger);
            assert_eq!(n, Record::PAGE);
            for _ in 0..n {
                next += 1;
                log.push_back((next, SentFrame::MaxData(0)));
                assert_eq!(
                    budget.snapshot().live_unique_backing,
                    log.heap_bytes() as u64
                );
            }
        }
        assert_eq!(log.room(&ledger), 0);
        for i in 1..=Record::PAGE {
            assert_eq!(log.front().unwrap().0, i as u64);
            log.pop_front();
            log.reclaim();
            if i < Record::PAGE {
                assert_eq!(log.room(&ledger), 0);
            }
        }
        assert_eq!(log.room(&ledger), Record::PAGE);
        assert_eq!(budget.used(), minimum);
        log.push_back((next + 1, SentFrame::MaxData(0)));
        budget.set_limit(None);
        assert_eq!(log.room(&ledger), Record::PAGE);
        assert_eq!(budget.used(), minimum + FrameLog::UNIT as u64);
        for i in 0..Record::PAGE {
            log.push_back((next + 2 + i as u64, SentFrame::MaxData(0)));
        }
        assert_eq!(
            budget.snapshot().live_unique_backing,
            log.heap_bytes() as u64
        );
        while !log.is_empty() {
            log.pop_front();
        }
        log.reclaim();
        log.shrink_to_fit();
        assert_eq!(log.room(&ledger), Record::PAGE);
        assert_eq!(budget.used(), minimum);
        drop((log, prepaid));
        assert_eq!(budget.snapshot().metadata_reserve, 0);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn memory_fifo_preserves_partial_heads_across_reclamation() {
        let n = u64::PAGE;
        let mut fifo = Fifo::default();
        for i in 0..8 * n {
            fifo.push_back(i as u64);
        }
        let peak = fifo.heap_bytes();
        for i in 0..=6 * n {
            assert_eq!(fifo.pop_front(), Some(i as u64));
        }
        fifo.reclaim();
        assert!(fifo.heap_bytes() <= peak * 3 / 4);
        for i in 8 * n..12 * n {
            fifo.push_back(i as u64);
        }
        for i in 6 * n + 1..12 * n {
            let at = fifo.partition_point(|x| *x < i as u64);
            assert_eq!(at, i - 6 * n - 1);
            assert_eq!(fifo.range(at..).next(), Some(&(i as u64)));
        }
        while fifo.pop_back().is_some() {}
        fifo.reclaim();
        assert!(fifo.is_empty());
        fifo.push_back(42u64);
        assert_eq!(fifo.front(), Some(&42));
    }
}
