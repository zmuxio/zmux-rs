//! The receive deduplication window. Its width follows the datagrams that
//! arrived, never the sequence numbers they carry.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::proto::memory::{Ledger, Reservation};
use crate::util::usize_sat;

const BLOCK_WORDS: usize = 7;
/// Sequences per block.
const BLOCK_BITS: u64 = 64 * BLOCK_WORDS as u64;
/// Blocks held without a grant, 1,345 sequences.
const BASE_BLOCKS: usize = 4;
const EPOCH: Duration = Duration::from_secs(5);
/// Eight positions per arrival leave room for seven lost packets in eight
/// and cost about one byte.
const PER_ARRIVAL: u64 = 8;

pub(in crate::proto::session) enum Arrival {
    New,
    Duplicate,
    Stale,
}

/// One cache line of delivered sequences. The number names the range it
/// covers, so a slot left behind by the window reads as empty and an advance
/// never clears memory.
#[derive(Clone, Copy, Debug, Default)]
struct Block {
    /// One plus the block's index in the sequence space, zero when unused.
    number: u64,
    bits: [u64; BLOCK_WORDS],
}

/// The arrivals since an epoch began and the highest sequence at that moment.
#[derive(Clone, Copy, Debug)]
struct Mark {
    highest: u64,
    arrivals: u64,
}

/// The delivered sequences from `low` to `highest`, on a ring of blocks. The
/// automatic width covers what arrived during the last one to two epochs.
#[derive(Debug)]
pub(in crate::proto::session) struct ReceiveWindow {
    /// The length is a power of two.
    blocks: Box<[Block]>,
    space: Option<Reservation>,
    highest: u64,
    low: u64,
    width: u64,
    /// The configured width.
    fixed: Option<u64>,
    /// No growth is tried below this sequence.
    retry: u64,
    epoch: Instant,
    /// The previous and the current epoch.
    marks: [Mark; 2],
}

/// The width that `blocks` hold at any alignment.
fn width_of(blocks: usize) -> u64 {
    (blocks as u64 - 1) * BLOCK_BITS + 1
}

fn ring(blocks: usize) -> Box<[Block]> {
    vec![Block::default(); blocks].into_boxed_slice()
}

/// What a ring costs the memory budget.
fn cost(blocks: usize) -> u64 {
    if blocks <= BASE_BLOCKS {
        0
    } else {
        (blocks * size_of::<Block>()) as u64
    }
}

impl ReceiveWindow {
    pub(in crate::proto::session) fn new(fixed: Option<usize>, first: u64, now: Instant) -> Self {
        let mark = Mark {
            highest: first,
            arrivals: 0,
        };
        let mut window = Self {
            blocks: ring(BASE_BLOCKS),
            space: None,
            highest: first,
            low: 0,
            width: 0,
            fixed: fixed.map(|width| width as u64),
            retry: 0,
            epoch: now,
            marks: [mark; 2],
        };
        window.set_width();
        window
    }

    pub(in crate::proto::session) fn heap_bytes(&self) -> usize {
        size_of_val(&*self.blocks)
    }

    fn set_width(&mut self) {
        let width = width_of(self.blocks.len());
        self.width = self.fixed.map_or(width, |fixed| fixed.min(width));
    }

    /// The width that recent arrivals justify at `sequence`.
    fn wanted(&self, sequence: u64) -> u64 {
        self.fixed.unwrap_or_else(|| {
            let [previous, current] = self.marks;
            let arrivals = previous.arrivals.saturating_add(current.arrivals);
            (sequence - previous.highest).min(arrivals.saturating_mul(PER_ARRIVAL)) + 1
        })
    }

    /// Counts a new arrival. The window grows before it forgets a position
    /// that recent traffic can still repeat.
    pub(in crate::proto::session) fn advance(
        &mut self,
        sequence: u64,
        now: Instant,
        budget: Option<&Arc<Ledger>>,
    ) {
        if now.saturating_duration_since(self.epoch) >= EPOCH {
            self.turn(now, budget);
        }
        self.marks[1].arrivals += 1;
        if sequence < self.highest {
            return;
        }
        if sequence - self.low >= self.width {
            let wanted = self.wanted(sequence);
            if wanted > self.width && sequence >= self.retry && !self.resize(wanted, budget) {
                self.retry = sequence.saturating_add(self.width);
            }
            if sequence - self.low >= self.width {
                self.low = sequence + 1 - self.width;
            }
        }
        self.highest = sequence;
    }

    /// Starts an epoch and returns a width that the last two did not need.
    fn turn(&mut self, now: Instant, budget: Option<&Arc<Ledger>>) {
        let mark = Mark {
            highest: self.highest,
            arrivals: 0,
        };
        let quiet = now.saturating_duration_since(self.epoch) >= 2 * EPOCH;
        self.marks = [if quiet { mark } else { self.marks[1] }, mark];
        self.epoch = now;
        let wanted = self.wanted(self.highest);
        if self.fixed.is_none() && wanted.saturating_mul(4) < self.width {
            self.resize(2 * wanted, budget);
        }
    }

    /// Moves to the smallest ring that holds `width` sequences. Growth keeps
    /// every remembered position and is funded beside the old ring. Returns
    /// whether the budget allowed it.
    fn resize(&mut self, width: u64, budget: Option<&Arc<Ledger>>) -> bool {
        let blocks = usize_sat((width - 1).div_ceil(BLOCK_BITS).saturating_add(1))
            .max(BASE_BLOCKS)
            .checked_next_power_of_two();
        let Some(blocks) = blocks.filter(|n| n.checked_mul(size_of::<Block>()).is_some()) else {
            return false;
        };
        let old = self.blocks.len();
        if blocks == old {
            return true;
        }
        let mut space = None;
        if blocks > old
            && let Some(budget) = budget
        {
            space = budget.reserve_observation(cost(blocks));
            if space.is_none() {
                return false;
            }
        }
        let mut next = ring(blocks);
        self.low = self
            .low
            .max((self.highest + 1).saturating_sub(width_of(blocks)));
        for block in &self.blocks {
            if block.number > self.low / BLOCK_BITS {
                next[usize_sat(block.number - 1) & (blocks - 1)] = *block;
            }
        }
        self.blocks = next;
        if blocks > old {
            self.space = space;
        } else if let Some(mut space) = self.space.take()
            && blocks > BASE_BLOCKS
        {
            space.resize(cost(blocks));
            self.space = Some(space);
        }
        self.set_width();
        true
    }

    /// Returns the headroom of the automatic width, after the epochs that
    /// ended since the last arrival. Returns when the next one ends if the
    /// width can still shrink.
    pub(in crate::proto::session) fn trim(
        &mut self,
        now: Instant,
        budget: Option<&Arc<Ledger>>,
    ) -> Option<Instant> {
        if self.fixed.is_some() {
            return None;
        }
        if now.saturating_duration_since(self.epoch) >= EPOCH {
            self.turn(now, budget);
        }
        let wanted = self.wanted(self.highest);
        if wanted < self.width {
            self.resize(wanted, budget);
        }
        (self.blocks.len() > BASE_BLOCKS).then(|| self.epoch + EPOCH)
    }

    fn slot(&self, sequence: u64) -> (usize, u64, usize, u64) {
        let (block, bit) = (sequence / BLOCK_BITS, sequence % BLOCK_BITS);
        (
            usize_sat(block) & (self.blocks.len() - 1),
            block + 1,
            (bit / 64) as usize,
            1 << (bit % 64),
        )
    }

    pub(super) fn classify(&self, sequence: u64) -> Arrival {
        if sequence > self.highest {
            return Arrival::New;
        }
        if sequence < self.low {
            return Arrival::Stale;
        }
        let (slot, number, word, mask) = self.slot(sequence);
        let block = &self.blocks[slot];
        if block.number == number && block.bits[word] & mask != 0 {
            Arrival::Duplicate
        } else {
            Arrival::New
        }
    }

    /// Changes occupancy only while the window still covers the sequence.
    pub(in crate::proto::session) fn set(&mut self, sequence: u64, occupied: bool) {
        if sequence > self.highest || sequence < self.low {
            return;
        }
        let (slot, number, word, mask) = self.slot(sequence);
        let block = &mut self.blocks[slot];
        if block.number != number {
            *block = Block {
                number,
                ..Block::default()
            };
        }
        if occupied {
            block.bits[word] |= mask;
        } else {
            block.bits[word] &= !mask;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::varint;

    fn arrive(window: &mut ReceiveWindow, sequence: u64, now: Instant) -> bool {
        if !matches!(window.classify(sequence), Arrival::New) {
            return false;
        }
        window.advance(sequence, now, None);
        window.set(sequence, true);
        true
    }

    /// One huge number moves the window without growing it, and the width
    /// returns after the traffic.
    #[test]
    fn the_width_follows_arrivals() {
        let mut now = Instant::now();
        let mut window = ReceiveWindow::new(None, 0, now);
        let far = varint::MAX / 2;
        assert!(arrive(&mut window, 0, now));
        assert!(arrive(&mut window, far, now));
        assert_eq!(window.blocks.len(), BASE_BLOCKS);
        assert_eq!(window.low, far + 1 - window.width);
        for i in 1..=50_000 {
            now += Duration::from_micros(10);
            assert!(arrive(&mut window, far + i, now));
        }
        assert!((50_000..=2 * PER_ARRIVAL * 50_000).contains(&window.width));
        assert!(!arrive(&mut window, far + 1, now));
        now += Duration::from_secs(20);
        assert!(arrive(&mut window, far + 60_000, now));
        assert_eq!(window.blocks.len(), BASE_BLOCKS);
        assert!(!arrive(&mut window, far + 50_000, now), "forgot a delivery");
    }

    /// A configured width holds from the first packets on, at any size.
    #[test]
    fn a_configured_width_is_exact() {
        let now = Instant::now();
        let mut window = ReceiveWindow::new(Some(20_000), 0, now);
        assert!(arrive(&mut window, 0, now));
        assert!(arrive(&mut window, 30_000, now));
        assert!(arrive(&mut window, 10_001, now));
        assert!(!arrive(&mut window, 10_001, now));
        assert!(matches!(window.classify(10_000), Arrival::Stale));
    }

    /// Growth is paid for. A refusal keeps a correct narrow window, and every
    /// charge returns.
    #[test]
    fn growth_stays_within_the_budget() {
        for limit in [None, Some(2 << 10)] {
            let now = Instant::now();
            let budget = Ledger::new(limit);
            let mut window = ReceiveWindow::new(None, 0, now);
            for sequence in 0..20_000 {
                window.advance(sequence, now, Some(&budget));
                window.set(sequence, true);
            }
            assert_eq!(budget.snapshot().used, cost(window.blocks.len()));
            assert_eq!(window.width >= 20_000, limit.is_none());
            assert!(matches!(window.classify(19_999), Arrival::Duplicate));
            assert!(window.low + window.width >= 20_000);
            drop(window);
            assert_eq!(budget.snapshot().used, 0);
        }
    }
}
