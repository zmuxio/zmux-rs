//! Resident entry table: a slab-backed intrusive LRU over unpinned entries.
//!
//! Pinning state (in-flight attempt, recovery demand, healthy members) lives
//! in [`Pins`], whose fields only this module can change. Every setter ends
//! with `relink`, so membership in the evictable order always equals
//! "not pinned". All removals go through [`Table::remove`].

use std::collections::HashMap;
use std::sync::Arc;

use super::{AttemptTicket, Entry, Key};

/// Process-local state that keeps an entry resident.
#[derive(Debug, Clone, Default)]
pub(super) struct Pins {
    in_flight: Option<Arc<AttemptTicket>>,
    demand: usize,
    healthy: usize,
}

impl Pins {
    pub(super) const fn in_flight(&self) -> Option<&Arc<AttemptTicket>> {
        self.in_flight.as_ref()
    }

    pub(super) const fn demand(&self) -> usize {
        self.demand
    }

    pub(super) const fn pinned(&self) -> bool {
        self.in_flight.is_some() || self.demand != 0 || self.healthy != 0
    }
}

/// Why an entry leaves the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Removal {
    /// Bound eviction: counted.
    Evict,
    /// An empty entry after an attempt: indistinguishable from absence.
    Empty,
}

#[derive(Debug)]
struct Slot {
    key: Key,
    entry: Entry,
    prev: Option<usize>,
    next: Option<usize>,
    linked: bool,
}

#[derive(Debug, Default)]
pub(super) struct Table {
    index: HashMap<Key, usize>,
    slots: Vec<Option<Slot>>,
    free: Vec<usize>,
    /// Least recently used unpinned entry.
    head: Option<usize>,
    /// Most recently used unpinned entry.
    tail: Option<usize>,
    linked: usize,
    next_id: u64,
    pub(super) evictions: u64,
    pub(super) import_truncated: u64,
}

impl Table {
    pub(super) fn len(&self) -> usize {
        self.index.len()
    }

    pub(super) const fn evictable(&self) -> usize {
        self.linked
    }

    pub(super) fn get(&self, key: &Key) -> Option<&Entry> {
        self.index.get(key).map(|&slot| &self.slot(slot).entry)
    }

    /// Mutable access without a use: maintenance, settlement, cooldown reset.
    pub(super) fn get_mut(&mut self, key: &Key) -> Option<&mut Entry> {
        let slot = *self.index.get(key)?;
        Some(&mut self.slot_mut(slot).entry)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&Key, &Entry)> {
        self.slots
            .iter()
            .flatten()
            .map(|slot| (&slot.key, &slot.entry))
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = (&Key, &mut Entry)> {
        self.slots
            .iter_mut()
            .flatten()
            .map(|slot| (&slot.key, &mut slot.entry))
    }

    /// A use of an existing entry: moves it to the most recently used end.
    pub(super) fn touch(&mut self, key: &Key) -> Option<&mut Entry> {
        let slot = *self.index.get(key)?;
        if self.slot(slot).linked {
            self.unlink(slot);
            self.link_tail(slot);
        }
        Some(&mut self.slot_mut(slot).entry)
    }

    /// A use that creates the entry when absent.
    pub(super) fn use_entry(&mut self, key: &Key) -> &mut Entry {
        if self.index.contains_key(key) {
            return self.touch(key).expect("present");
        }
        let slot = self.insert(key.clone(), Entry::default());
        self.link_tail(slot);
        &mut self.slot_mut(slot).entry
    }

    /// Inserts an imported row at the cold end. The key must be absent.
    pub(super) fn insert_cold(&mut self, key: Key, entry: Entry) {
        let slot = self.insert(key, entry);
        self.link_head(slot);
    }

    fn insert(&mut self, key: Key, mut entry: Entry) -> usize {
        self.next_id += 1;
        entry.id = self.next_id;
        entry.pins = Pins::default();
        let value = Slot {
            key: key.clone(),
            entry,
            prev: None,
            next: None,
            linked: false,
        };
        let slot = if let Some(slot) = self.free.pop() {
            self.slots[slot] = Some(value);
            slot
        } else {
            self.slots.push(Some(value));
            self.slots.len() - 1
        };
        self.index.insert(key, slot);
        slot
    }

    pub(super) fn set_in_flight(&mut self, key: &Key, ticket: Option<Arc<AttemptTicket>>) {
        self.pin(key, |pins| pins.in_flight = ticket);
    }

    pub(super) fn add_demand(&mut self, key: &Key) {
        self.use_entry(key);
        self.pin(key, |pins| pins.demand += 1);
    }

    /// Returns whether the last demand was withdrawn.
    pub(super) fn drop_demand(&mut self, key: &Key) -> bool {
        let mut last = false;
        self.pin(key, |pins| {
            pins.demand -= 1;
            last = pins.demand == 0;
        });
        last
    }

    pub(super) fn add_healthy(&mut self, key: &Key) {
        self.use_entry(key);
        self.pin(key, |pins| pins.healthy += 1);
    }

    pub(super) fn drop_healthy(&mut self, key: &Key) {
        self.pin(key, |pins| pins.healthy -= 1);
    }

    fn pin(&mut self, key: &Key, change: impl FnOnce(&mut Pins)) {
        let Some(&slot) = self.index.get(key) else {
            return;
        };
        change(&mut self.slot_mut(slot).entry.pins);
        self.relink(slot);
    }

    /// The single place that computes pinning: pinned entries leave the
    /// order, an unpinned entry not yet in it joins at the MRU end.
    fn relink(&mut self, slot: usize) {
        let s = self.slot(slot);
        match (s.entry.pins.pinned(), s.linked) {
            (true, true) => self.unlink(slot),
            (false, false) => self.link_tail(slot),
            _ => {}
        }
    }

    /// The single removal path.
    pub(super) fn remove(&mut self, key: &Key, why: Removal) -> Option<Entry> {
        let slot = self.index.remove(key)?;
        if self.slot(slot).linked {
            self.unlink(slot);
        }
        let removed = self.slots[slot].take().expect("indexed slot");
        self.free.push(slot);
        if why == Removal::Evict {
            self.evictions = self.evictions.saturating_add(1);
        }
        Some(removed.entry)
    }

    /// The least recently used unpinned key. The most recently used entry is
    /// the one the current operation named and is never offered.
    pub(super) fn coldest(&self) -> Option<&Key> {
        let head = self.head?;
        (Some(head) != self.tail).then(|| &self.slot(head).key)
    }

    fn slot(&self, slot: usize) -> &Slot {
        self.slots[slot].as_ref().expect("live slot")
    }

    fn slot_mut(&mut self, slot: usize) -> &mut Slot {
        self.slots[slot].as_mut().expect("live slot")
    }

    fn unlink(&mut self, slot: usize) {
        let (prev, next) = {
            let s = self.slot_mut(slot);
            s.linked = false;
            (s.prev.take(), s.next.take())
        };
        match prev {
            Some(p) => self.slot_mut(p).next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.slot_mut(n).prev = prev,
            None => self.tail = prev,
        }
        self.linked -= 1;
    }

    fn link_tail(&mut self, slot: usize) {
        let tail = self.tail;
        {
            let s = self.slot_mut(slot);
            s.linked = true;
            s.prev = tail;
            s.next = None;
        }
        match tail {
            Some(t) => self.slot_mut(t).next = Some(slot),
            None => self.head = Some(slot),
        }
        self.tail = Some(slot);
        self.linked += 1;
    }

    fn link_head(&mut self, slot: usize) {
        let head = self.head;
        {
            let s = self.slot_mut(slot);
            s.linked = true;
            s.prev = None;
            s.next = head;
        }
        match head {
            Some(h) => self.slot_mut(h).prev = Some(slot),
            None => self.tail = Some(slot),
        }
        self.head = Some(slot);
        self.linked += 1;
    }

    /// Keys from least to most recently used, for tests.
    #[cfg(test)]
    pub(super) fn order(&self) -> Vec<Key> {
        let mut out = Vec::new();
        let mut at = self.head;
        while let Some(slot) = at {
            let s = self.slot(slot);
            out.push(s.key.clone());
            at = s.next;
        }
        out
    }

    /// Pinned keys, sorted, for tests.
    #[cfg(all(test, feature = "tokio"))]
    pub(super) fn pinned_keys(&self) -> Vec<Key> {
        let mut keys: Vec<_> = self
            .slots
            .iter()
            .flatten()
            .filter(|slot| slot.entry.pins.pinned())
            .map(|slot| slot.key.clone())
            .collect();
        keys.sort();
        keys
    }

    /// Checks "in the order ⇔ not pinned" for every resident entry.
    #[cfg(test)]
    pub(super) fn check_invariant(&self) {
        let order = self.order();
        assert_eq!(order.len(), self.linked);
        for slot in self.slots.iter().flatten() {
            assert_eq!(slot.linked, !slot.entry.pins.pinned(), "{:?}", slot.key);
            assert_eq!(order.contains(&slot.key), slot.linked);
        }
    }
}

impl std::ops::Index<&Key> for Table {
    type Output = Entry;

    fn index(&self, key: &Key) -> &Entry {
        self.get(key).expect("resident key")
    }
}
