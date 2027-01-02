//! Each pending copy belongs to a writer FIFO and to its stream. Both
//! indexes share one slot, so removing a copy from either is constant work.
use std::num::NonZeroUsize;

use crate::proto::session::{LaneId, StreamKey};
use crate::util::Reclaim;

#[derive(Debug, Default)]
pub(in crate::proto::session) struct CopyQueue {
    pub(super) first: Option<NonZeroUsize>,
    last: Option<NonZeroUsize>,
}

impl CopyQueue {
    pub(in crate::proto::session) const EMPTY: Self = Self {
        first: None,
        last: None,
    };

    pub(in crate::proto::session) fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    fn push(
        &mut self,
        slots: &mut [QueuedCopy],
        id: NonZeroUsize,
        links: fn(&mut QueuedCopy) -> &mut Links,
    ) {
        if let Some(last) = self.last.replace(id) {
            links(&mut slots[last.get() - 1]).next = Some(id);
            links(&mut slots[id.get() - 1]).prev = Some(last);
        } else {
            self.first = Some(id);
        }
    }

    fn remove(
        &mut self,
        slots: &mut [QueuedCopy],
        item: Links,
        links: fn(&mut QueuedCopy) -> &mut Links,
    ) {
        if let Some(prev) = item.prev {
            links(&mut slots[prev.get() - 1]).next = item.next;
        } else {
            self.first = item.next;
        }
        if let Some(next) = item.next {
            links(&mut slots[next.get() - 1]).prev = item.prev;
        } else {
            self.last = item.prev;
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Links {
    prev: Option<NonZeroUsize>,
    next: Option<NonZeroUsize>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct QueuedCopy {
    pub target: LaneId,
    pub key: StreamKey,
    pub off: u64,
    pub end: u64,
    pub fin: bool,
    writer: Links,
    stream: Links,
}

impl QueuedCopy {
    pub(super) fn new(target: LaneId, key: StreamKey, off: u64, end: u64, fin: bool) -> Self {
        Self {
            target,
            key,
            off,
            end,
            fin,
            writer: Links::default(),
            stream: Links::default(),
        }
    }

    pub(super) fn next_for_stream(&self) -> Option<NonZeroUsize> {
        self.stream.next
    }
}

#[derive(Debug, Default)]
pub(in crate::proto::session) struct CopyStore {
    slots: Vec<QueuedCopy>,
    // Free slots reuse the writer link until the next enqueue.
    free: Option<NonZeroUsize>,
    len: usize,
}

impl CopyStore {
    pub(in crate::proto::session) fn heap_bytes(&self) -> usize {
        self.slots.capacity() * size_of::<QueuedCopy>()
    }

    pub(super) fn get(&self, id: NonZeroUsize) -> QueuedCopy {
        self.slots[id.get() - 1]
    }

    pub(super) fn advance(&mut self, id: NonZeroUsize, off: u64) {
        self.slots[id.get() - 1].off = off;
    }

    pub(super) fn push(
        &mut self,
        writer: &mut CopyQueue,
        stream: &mut CopyQueue,
        copy: QueuedCopy,
    ) {
        let id = if let Some(id) = self.free {
            let item = &mut self.slots[id.get() - 1];
            self.free = item.writer.next;
            *item = copy;
            id
        } else {
            self.slots.push(copy);
            NonZeroUsize::new(self.slots.len()).unwrap()
        };
        self.len += 1;
        writer.push(&mut self.slots, id, |c| &mut c.writer);
        stream.push(&mut self.slots, id, |c| &mut c.stream);
    }

    pub(super) fn remove(
        &mut self,
        writer: &mut CopyQueue,
        stream: &mut CopyQueue,
        id: NonZeroUsize,
    ) {
        let item = self.get(id);
        writer.remove(&mut self.slots, item.writer, |c| &mut c.writer);
        stream.remove(&mut self.slots, item.stream, |c| &mut c.stream);
        self.len -= 1;
        if self.len == 0 {
            self.slots.clear();
            self.slots.reclaim();
            self.free = None;
        } else {
            self.slots[id.get() - 1].writer.next = self.free.replace(id);
        }
    }
}
