//! Session-local storage for accepted receive ranges. Ordered ranges carry
//! indices and offsets. Immutable backing views are owned by the span table.
use crate::util::Reclaim;

use std::cell::Cell;
use std::num::NonZeroU32;

use super::recv_buf::{Backing, Segment};
use bytes::{Buf, Bytes, BytesMut};
use std::collections::VecDeque;

use crate::proto::receive;

/// Stable until its slot is removed. Zero is the sentinel in queue and tree links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key(NonZeroU32);

impl Key {
    fn new(index: usize) -> Self {
        Self(NonZeroU32::new(u32::try_from(index + 1).expect("receive index fits in u32")).unwrap())
    }

    const fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

#[derive(Debug)]
enum Slot<T> {
    Live(T),
    Free(Option<Key>),
}

#[derive(Debug)]
struct Slots<T> {
    rows: Vec<Slot<T>>,
    free: Option<Key>,
}

impl<T> Default for Slots<T> {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            free: None,
        }
    }
}

// The descriptor arrays and retired copy directory grow geometrically.
// The first allocation is in BASE_COST, so the
// price for each additional occupied slot only needs the geometric bound.
const fn additional_rows(len: usize) -> usize {
    match len {
        0 => 4,
        1..8 => 1,
        _ => super::receive_capacity(len) - len,
    }
}

impl<T> Slots<T> {
    const INITIAL: usize = additional_rows(0);

    fn insert(&mut self, value: T) -> Key {
        if let Some(key) = self.free {
            let old = std::mem::replace(&mut self.rows[key.index()], Slot::Live(value));
            let Slot::Free(next) = old else {
                unreachable!("free receive slot")
            };
            self.free = next;
            return key;
        }
        let key = Key::new(self.rows.len());
        if self.rows.len() == self.rows.capacity() {
            // The commitment covers the occupied table and one geometric
            // growth even if the allocator has to move the allocation.
            let additional = additional_rows(self.rows.len());
            self.rows.reserve_exact(additional);
        }
        self.rows.push(Slot::Live(value));
        key
    }

    fn get(&self, key: Key) -> &T {
        match &self.rows[key.index()] {
            Slot::Live(value) => value,
            Slot::Free(_) => unreachable!("live receive slot"),
        }
    }

    fn get_mut(&mut self, key: Key) -> &mut T {
        match &mut self.rows[key.index()] {
            Slot::Live(value) => value,
            Slot::Free(_) => unreachable!("live receive slot"),
        }
    }

    fn remove(&mut self, key: Key) -> T {
        let old = std::mem::replace(&mut self.rows[key.index()], Slot::Free(self.free));
        self.free = Some(key);
        let Slot::Live(value) = old else {
            unreachable!("live receive slot")
        };
        value
    }

    fn heap_bytes(&self) -> usize {
        self.rows.capacity() * size_of::<Slot<T>>()
    }

    fn occupied(&self) -> impl Iterator<Item = &T> {
        self.rows.iter().filter_map(|slot| match slot {
            Slot::Live(value) => Some(value),
            Slot::Free(_) => None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range {
    span: Key,
    start: u32,
    len: u32,
}

impl Range {
    fn slice(self) -> std::ops::Range<usize> {
        self.start as usize..self.start as usize + self.len as usize
    }
}

#[derive(Debug)]
struct Span {
    segment: Segment,
    users: u32,
    copied_input: bool,
}

#[derive(Clone, Copy, Debug)]
struct Node {
    offset: u64,
    range: Range,
    left: Option<Key>,
    right: Option<Key>,
    height: u8,
}

impl Node {
    fn end(self) -> u64 {
        self.offset + u64::from(self.range.len)
    }
}

/// The endpoint's span and descriptor storage. In-order data is a FIFO;
/// while a hole exists the same nodes are indexed by stream offset in an AVL tree.
#[derive(Debug, Default)]
pub(super) struct ReceiveStore {
    arenas: Option<Box<ReceiveArenas>>,
    // Owned by the core, never by a pooled page. Borrow the session
    // projection for each span rather than upgrading a weak pointer.
    pub(super) owner: Option<std::sync::Arc<crate::proto::memory::Ledger>>,
    copies: Option<Box<CopiedInput>>,
}

#[derive(Debug, Default)]
struct ReceiveArenas {
    /// The next out-of-order run can reuse the previous evidence table.
    evidence: Option<Box<super::reasm::Arrived>>,
    nodes: Slots<Node>,
    spans: Slots<Span>,
    // Compaction visits every alias of a root together. Retain this
    // index only while the corresponding descriptor rows are funded.
    moves: Vec<(u64, usize)>,
}

static EMPTY_ARENAS: ReceiveArenas = ReceiveArenas {
    evidence: None,
    moves: Vec::new(),
    nodes: Slots {
        rows: Vec::new(),
        free: None,
    },
    spans: Slots {
        rows: Vec::new(),
        free: None,
    },
};

#[derive(Debug, Default)]
struct CopiedInput {
    owner: std::sync::Weak<crate::proto::memory::Ledger>,
    copied: usize,
    tail: Option<CopyBlock>,
    /// Each retired block still has at least one span in the queue. This
    /// handle returns it to the pool when the queue's last span leaves.
    retired: VecDeque<CopyBlock>,
}

#[derive(Debug)]
struct CopyBlock {
    tail: BytesMut,
    root: Backing,
    spans: u32,
}

impl Drop for CopiedInput {
    fn drop(&mut self) {
        if let Some(block) = self.tail.take() {
            self.recycle(block);
        }
        while let Some(block) = self.retired.pop_front() {
            self.recycle(block);
        }
    }
}

impl CopiedInput {
    fn recycle(&self, block: CopyBlock) {
        let owner = self.owner.upgrade();
        receive::return_streaming(block.tail, block.root.size, owner.as_deref());
    }

    fn pack(&mut self, data: &[u8]) -> (Segment, usize) {
        let mut retired = 0;
        if self.tail.as_mut().is_none_or(|block| {
            if block.tail.capacity() >= data.len() {
                return false;
            }
            if !block.tail.try_reclaim(data.len()) {
                return true;
            }
            // Reclaim can move the visible tail only once every previous
            // view has gone. Appending to an existing tail keeps its ID.
            block.root = Backing::new(block.root.size);
            false
        }) {
            let tail = receive::take_streaming(data.len());
            let root = Backing::new(tail.capacity());
            let next = CopyBlock {
                tail,
                root,
                spans: 0,
            };
            if let Some(old) = self.tail.replace(next) {
                if old.spans == 0 {
                    self.recycle(old);
                } else {
                    retired = old.root.size;
                    if self.retired.len() == self.retired.capacity() {
                        self.retired
                            .reserve_exact(additional_rows(self.retired.len()));
                    }
                    self.retired.push_back(old);
                }
            }
        }
        let block = self.tail.as_mut().expect("copy block installed");
        block.tail.extend_from_slice(data);
        let bytes = block.tail.split().freeze();
        block.spans += 1;
        (
            Segment {
                bytes,
                backing: block.root,
            },
            retired,
        )
    }

    fn release(&mut self, root: Backing) {
        if let Some(block) = &mut self.tail
            && block.root.id == root.id
        {
            block.spans -= 1;
            if block.spans == 0 && block.tail.try_reclaim(root.size) {
                let block = self.tail.take().expect("last span");
                self.recycle(block);
            }
            return;
        }
        let index = self
            .retired
            .binary_search_by_key(&root.id, |block| block.root.id)
            .expect("live copy block");
        let block = &mut self.retired[index];
        block.spans -= 1;
        if block.spans == 0 {
            let block = self.retired.remove(index).unwrap();
            self.recycle(block);
        }
    }
}

impl ReceiveStore {
    /// The descriptor index has a zero sentinel. Two more entries can be
    /// live while an input span is being handed over or a root compacted.
    pub(super) const MAX_POSITIONS: u64 = u32::MAX as u64 - 2;
    // Descriptors have a steady cost and a relocation cost. Only one
    // array grows at a time. Tally and move scratch follow node capacity.
    // The six words of slack per row cover the move pair and the
    // geometric headroom of both indexes.
    const ROWS: usize = size_of::<Slot<Node>>() + size_of::<Slot<Span>>() + size_of::<CopyBlock>();
    const TALLY: usize = size_of::<(u64, usize, usize)>();
    const ROW_MOVE: u64 = {
        let sizes = [
            size_of::<Slot<Node>>(),
            size_of::<Slot<Span>>(),
            size_of::<CopyBlock>(),
            Self::TALLY,
        ];
        let mut largest = sizes[0];
        let mut i = 1;
        while i < sizes.len() {
            if sizes[i] > largest {
                largest = sizes[i];
            }
            i += 1;
        }
        largest as u64
    };
    const ROW_COST: u64 = (super::receive_capacity(Self::ROWS)
        + Self::TALLY
        + 6 * size_of::<usize>()
        + crate::proto::memory::READ_ROOT_ENTRY) as u64;
    const DESCRIPTOR: u64 = Self::ROW_COST + Self::ROW_MOVE;

    // Between calls both lists satisfy their packing thresholds. Only the
    // current direction can split around gaps, restore clipped pages or
    // promote nodes before packing. Its extra rows stay in the shared arena.
    const DESCRIPTORS_PER_PAGE: u64 = 2 * Self::RANGES_PER_PAGE as u64;
    // Each stored gap can split an incoming frame once. Keep half of
    // each page's slots free for those splits until the next packing pass.
    const RANGES_PER_PAGE: usize = 4;
    const DESCRIPTORS_PER_DIRECTION: u64 = 2 * INLINE_RANGES as u64 + 2;
    // One split per inline gap, one restored short run per inline gap,
    // and six for clipped ends, rounding and span handoffs.
    const TURN_DESCRIPTORS: u64 = 2 * INLINE_RANGES as u64 + 6;

    // Two live maps, one presence and one credit. Growing a map,
    // relocating a descriptor array and resizing the sparse page deque
    // are mutually exclusive: none calls the others with an old allocation
    // outstanding. Charge the largest move on top of *all* resident rows.
    // The deque halves at 1/4 occupancy, hence four resident rows and
    // two overlapping. Edges and inline ranges have direction funding.
    const PAGE_ROW: u64 = 4 * size_of::<Option<Page>>() as u64;
    const MAP: u64 = super::receive_capacity(PAGE / 8) as u64;
    const MOVE: u64 = {
        let rows = Self::DESCRIPTORS_PER_PAGE * Self::ROW_MOVE;
        let pages = Self::PAGE_ROW / 2;
        let peak = if rows > pages { rows } else { pages };
        if peak > Self::MAP { peak } else { Self::MAP }
    };
    const PAGE_COST: u64 = super::receive_capacity(PAGE) as u64
        + 2 * Self::MAP
        + Self::PAGE_ROW
        + Self::DESCRIPTORS_PER_PAGE * Self::ROW_COST
        + Self::MOVE;

    pub(super) const fn cost(positions: u64) -> u64 {
        positions
            .saturating_mul(Self::PAGE_COST)
            .div_ceil(PAGE as u64)
    }

    pub(super) fn affordable(bytes: u64) -> u64 {
        bytes.saturating_mul(PAGE as u64) / Self::PAGE_COST
    }

    // Direction metadata only. Payload and gaps draw on the shared
    // position grant, including the first and last byte of a page.
    pub(super) const DIRECTION_ARENA: u64 = Self::DESCRIPTORS_PER_DIRECTION * Self::DESCRIPTOR;
    // ReceiveQueue is inline in the stream slot. Include its sending half
    // and multipath state even before a peer opens a bidirectional stream.
    pub(super) const DIRECTION_PRIVATE: u64 = super::stream::Slab::SLOT as u64
        + size_of::<Sparse>() as u64
        + size_of::<super::reasm::Arrived>() as u64
        + super::reasm::EVIDENCE_MARGIN as u64;
    pub(super) const DIRECTION_COST: u64 = Self::DIRECTION_ARENA + Self::DIRECTION_PRIVATE;

    pub(super) const BASE_COST: u64 = (Slots::<Node>::INITIAL * size_of::<Slot<Node>>()
        + (Slots::<Span>::INITIAL + 6) * size_of::<Slot<Span>>()
        + size_of::<ReceiveArenas>()
        + size_of::<super::reasm::Arrived>()
        + super::reasm::EVIDENCE_MARGIN
        + crate::proto::memory::READ_ROOT_INDEX
        + size_of::<CopiedInput>()
        + 4 * size_of::<CopyBlock>()) as u64
        + Self::TURN_DESCRIPTORS * Self::DESCRIPTOR;

    pub(super) fn heap_bytes(&self) -> usize {
        self.arenas.as_deref().map_or(0, |arenas| {
            size_of::<ReceiveArenas>()
                + arenas
                    .evidence
                    .as_ref()
                    .map_or(0, |a| size_of_val(&**a) + a.memory())
                + arenas.moves.capacity() * size_of::<(u64, usize)>()
                + arenas.nodes.heap_bytes()
                + arenas.spans.heap_bytes()
        }) + self.copies.as_deref().map_or(0, |copies| {
            size_of::<CopiedInput>() + copies.retired.capacity() * size_of::<CopyBlock>()
        })
    }

    pub(super) fn take_evidence(&mut self) -> Option<Box<super::reasm::Arrived>> {
        self.arenas.as_mut().and_then(|a| a.evidence.take())
    }

    pub(super) fn reuse_evidence(&mut self, mut evidence: Box<super::reasm::Arrived>) {
        evidence.reset(self.owner.as_deref());
        if let Some(arenas) = &mut self.arenas {
            arenas.evidence = Some(evidence);
        }
    }

    fn arenas(&self) -> &ReceiveArenas {
        self.arenas.as_deref().unwrap_or(&EMPTY_ARENAS)
    }

    fn arenas_mut(&mut self) -> &mut ReceiveArenas {
        self.arenas.as_deref_mut().expect("live receive ranges")
    }

    pub(super) fn take_copied_capacity(&mut self) -> usize {
        self.copies
            .as_mut()
            .map_or(0, |c| std::mem::take(&mut c.copied))
    }

    // Only count whole pages of the remaining window. Each page pays
    // for these rows in both tables, their tally and the root index.
    pub(super) fn funded_rows(positions: u64) -> usize {
        usize::try_from(positions / PAGE as u64 * Self::DESCRIPTORS_PER_PAGE).unwrap_or(usize::MAX)
    }

    pub(super) fn discard_unused(&mut self, funded: usize) -> bool {
        if self.arenas().nodes.occupied().next().is_some()
            || self.arenas().spans.occupied().next().is_some()
        {
            return false;
        }
        if let Some(arenas) = &mut self.arenas {
            if arenas
                .nodes
                .rows
                .capacity()
                .max(arenas.spans.rows.capacity())
                <= funded
            {
                arenas.evidence = None;
            } else {
                self.arenas = None;
            }
        }
        self.copies = None;
        true
    }

    pub(super) fn copying_backing(&self) -> Option<Backing> {
        Some(self.copies.as_deref()?.tail.as_ref()?.root)
    }

    /// Lists each charged root once, with the live payload of its ranges.
    pub(super) fn tally(&self, roots: &mut Vec<(u64, usize, usize)>) {
        roots.clear();
        roots.reserve_exact(self.arenas().nodes.rows.capacity());
        roots.extend(self.arenas().nodes.occupied().map(|node| {
            let root = self.arenas().spans.get(node.range.span).segment.backing;
            (root.id, root.size, node.range.len as usize)
        }));
        roots.sort_unstable_by_key(|&(id, _, _)| id);
        roots.dedup_by(|next, root| {
            if next.0 != root.0 {
                return false;
            }
            root.2 += next.2;
            true
        });
    }

    /// Copies the ranges of the selected roots into exact-sized blocks
    /// of small pieces, so a root given up in the steady state costs no
    /// allocation. Each selected node stays in its own queue position, even
    /// when many streams share a block.
    pub(super) fn compact(&mut self, selected: &[(u64, usize, usize)]) {
        // Finish all aliases of each root before starting the next one.
        // The descriptor allowance includes this temporary index.
        if selected.is_empty() {
            return;
        }
        let mut moves = std::mem::take(&mut self.arenas_mut().moves);
        moves.reserve_exact(self.arenas().nodes.rows.capacity());
        for index in 0..self.arenas().nodes.rows.len() {
            if let Some(node) = self.selected_node(index, selected) {
                moves.push((
                    self.arenas().spans.get(node.range.span).segment.backing.id,
                    index,
                ));
            }
        }
        moves.sort_unstable();
        let mut pending = &moves[..];
        while !pending.is_empty() {
            // Keep whole source roots together. The destination is sized
            // to the actual live slices, so there is no capacity rounding
            // on the replacement that might require a second compaction.
            let mut count = 0;
            let mut bytes = 0;
            while count < pending.len() {
                let id = pending[count].0;
                let end = count + pending[count..].partition_point(|m| m.0 == id);
                let held: usize = pending[count..end]
                    .iter()
                    .map(|&(_, i)| self.arenas().nodes.get(Key::new(i)).range.len as usize)
                    .sum();
                if count != 0 && bytes + held > receive::MAX_CLASS {
                    break;
                }
                count = end;
                bytes += held;
            }
            let mut target = BytesMut::with_capacity(bytes);
            let backing = Backing::new(bytes);
            for &(_, index) in &pending[..count] {
                let node = *self.arenas().nodes.get(Key::new(index));
                target.extend_from_slice(self.slice(node));
                let span = self.open_span(Segment {
                    bytes: target.split().freeze(),
                    backing,
                });
                self.arenas_mut().nodes.get_mut(Key::new(index)).range = Range {
                    span,
                    start: 0,
                    len: node.range.len,
                };
                self.close_span(node.range.span);
            }
            pending = &pending[count..];
        }
        moves.clear();
        self.arenas_mut().moves = moves;
    }

    fn selected_node(&self, index: usize, selected: &[(u64, usize, usize)]) -> Option<Node> {
        let Slot::Live(node) = self.arenas().nodes.rows[index] else {
            return None;
        };
        let id = self.arenas().spans.get(node.range.span).segment.backing.id;
        selected
            .binary_search_by_key(&id, |root| root.0)
            .ok()
            .map(|_| node)
    }

    fn open_span(&mut self, segment: Segment) -> Key {
        self.insert_span(Span {
            segment,
            users: 1,
            copied_input: false,
        })
    }

    fn insert_span(&mut self, span: Span) -> Key {
        if let Some(owner) = self.owner.as_deref() {
            owner.receive_roots(Backing::default(), span.segment.backing, false, |_| {});
        }
        // The first payload initializes the two shared descriptor tables.
        self.arenas
            .get_or_insert_with(Box::default)
            .spans
            .insert(span)
    }

    fn close_span(&mut self, key: Key) {
        let span = self.arenas_mut().spans.get_mut(key);
        span.users -= 1;
        if span.users == 0 {
            let span = self.arenas_mut().spans.remove(key);
            let backing = span.segment.backing;
            let copied = span.copied_input;
            let owner = self.owner.as_deref();
            if copied {
                drop(span);
                self.copies
                    .as_mut()
                    .expect("copy block exists")
                    .release(backing);
            } else {
                span.segment.recycle_record(owner);
            }
            if let Some(owner) = owner {
                owner.receive_roots(backing, Backing::default(), false, |_| {});
            }
        }
    }

    fn node(&mut self, offset: u64, span: Key, start: usize, len: usize) -> Key {
        debug_assert!(len > 0);
        let start = u32::try_from(start).expect("start within the receive span");
        let len = u32::try_from(len).expect("length within the receive span");
        self.arenas_mut().spans.get_mut(span).users += 1;
        self.arenas_mut().nodes.insert(Node {
            offset,
            range: Range { span, start, len },
            left: None,
            right: None,
            height: 1,
        })
    }

    fn discard(&mut self, key: Key) -> Node {
        let node = self.arenas_mut().nodes.remove(key);
        self.close_span(node.range.span);
        node
    }

    fn slice(&self, node: Node) -> &[u8] {
        &self.arenas().spans.get(node.range.span).segment.bytes[node.range.slice()]
    }

    fn segment(&self, node: Node, count: usize) -> Segment {
        let span = &self.arenas().spans.get(node.range.span).segment;
        let from = node.range.start as usize;
        Segment {
            bytes: span.bytes.slice(from..from + count),
            backing: span.backing,
        }
    }

    fn take_segment(&mut self, node: Node, count: usize) -> Segment {
        let span = self.arenas_mut().spans.get_mut(node.range.span);
        if count == node.range.len as usize && span.users == 1 {
            // The final descriptor can transfer its owner. Even a view of
            // the whole Bytes would clone it and promote an unshared Vec.
            let mut bytes = std::mem::take(&mut span.segment.bytes);
            bytes.advance(node.range.start as usize);
            bytes.truncate(count);
            Segment {
                bytes,
                backing: span.segment.backing,
            }
        } else {
            self.segment(node, count)
        }
    }

    fn height(&self, key: Option<Key>) -> u8 {
        key.map_or(0, |key| self.arenas().nodes.get(key).height)
    }

    fn set_children(&mut self, key: Key, left: Option<Key>, right: Option<Key>) {
        let height = self.height(left).max(self.height(right)) + 1;
        let node = self.arenas_mut().nodes.get_mut(key);
        node.left = left;
        node.right = right;
        node.height = height;
    }

    fn rotate_left(&mut self, key: Key) -> Key {
        let root = *self.arenas().nodes.get(key);
        let child = root.right.expect("right child");
        let pivot = *self.arenas().nodes.get(child);
        self.set_children(key, root.left, pivot.left);
        self.set_children(child, Some(key), pivot.right);
        child
    }

    fn rotate_right(&mut self, key: Key) -> Key {
        let root = *self.arenas().nodes.get(key);
        let child = root.left.expect("left child");
        let pivot = *self.arenas().nodes.get(child);
        self.set_children(key, pivot.right, root.right);
        self.set_children(child, pivot.left, Some(key));
        child
    }

    fn balance(&mut self, key: Key, mut left: Option<Key>, mut right: Option<Key>) -> Key {
        let l = self.height(left);
        let r = self.height(right);
        if l > r + 1 {
            let child = left.expect("taller left subtree");
            let pivot = *self.arenas().nodes.get(child);
            if self.height(pivot.right) > self.height(pivot.left) {
                left = Some(self.rotate_left(child));
            }
            self.set_children(key, left, right);
            return self.rotate_right(key);
        }
        if r > l + 1 {
            let child = right.expect("taller right subtree");
            let pivot = *self.arenas().nodes.get(child);
            if self.height(pivot.left) > self.height(pivot.right) {
                right = Some(self.rotate_right(child));
            }
            self.set_children(key, left, right);
            return self.rotate_left(key);
        }
        self.set_children(key, left, right);
        key
    }

    fn insert(&mut self, root: Option<Key>, key: Key, offset: u64) -> Key {
        let Some(root) = root else { return key };
        let mut node = *self.arenas().nodes.get(root);
        if offset < node.offset {
            node.left = Some(self.insert(node.left, key, offset));
        } else {
            debug_assert!(offset >= node.end());
            node.right = Some(self.insert(node.right, key, offset));
        }
        self.balance(root, node.left, node.right)
    }

    fn first(&self, mut key: Key) -> Key {
        while let Some(left) = self.arenas().nodes.get(key).left {
            key = left;
        }
        key
    }

    fn last(&self, mut key: Key) -> Key {
        while let Some(right) = self.arenas().nodes.get(key).right {
            key = right;
        }
        key
    }

    fn remove_first(&mut self, key: Key) -> (Option<Key>, Key) {
        let node = *self.arenas().nodes.get(key);
        let Some(left) = node.left else {
            return (node.right, key);
        };
        let (left, first) = self.remove_first(left);
        (Some(self.balance(key, left, node.right)), first)
    }

    fn remove_last(&mut self, key: Key) -> (Option<Key>, Key) {
        let node = *self.arenas().nodes.get(key);
        let Some(right) = node.right else {
            return (node.left, key);
        };
        let (right, last) = self.remove_last(right);
        (Some(self.balance(key, node.left, right)), last)
    }

    /// The node that contains `offset`, or the next held range after it.
    fn at_or_after(&self, mut root: Option<Key>, offset: u64) -> Option<Node> {
        let mut next = None;
        while let Some(key) = root {
            let node = *self.arenas().nodes.get(key);
            if offset < node.offset {
                next = Some(node);
                root = node.left;
            } else if offset < node.end() {
                return Some(node);
            } else {
                root = node.right;
            }
        }
        next
    }
}

/// An input turn temporarily owns one immutable span. All fresh ranges from
/// the turn can refer to it without cloning `Bytes` for each descriptor.
#[derive(Debug)]
pub(super) struct InputSpan<'a> {
    bytes: &'a Bytes,
    backing: Backing,
    span: Cell<Option<Key>>,
}

pub(super) type Source<'a> = Option<&'a InputSpan<'a>>;

impl<'a> InputSpan<'a> {
    pub(super) fn new(bytes: &'a Bytes, backing: Backing) -> Self {
        Self {
            bytes,
            backing,
            span: Cell::new(None),
        }
    }

    fn range(&self, store: &mut ReceiveStore, offset: u64, data: &[u8]) -> Key {
        let root = self.bytes.as_ptr_range();
        let part = data.as_ptr_range();
        if self.backing.size <= receive::MAX_CLASS
            && root.start <= part.start
            && part.end <= root.end
        {
            let span = self.span.get().unwrap_or_else(|| {
                let span = store.open_span(Segment {
                    bytes: self.bytes.clone(),
                    backing: self.backing,
                });
                self.span.set(Some(span));
                span
            });
            return store.node(
                offset,
                span,
                part.start.addr() - root.start.addr(),
                data.len(),
            );
        }
        copy_range(store, offset, data)
    }

    pub(super) fn finish(self, store: &mut ReceiveStore) {
        if let Some(span) = self.span.get() {
            store.close_span(span);
        }
    }
}

fn copy_range(store: &mut ReceiveStore, offset: u64, data: &[u8]) -> Key {
    let copies = store.copies.get_or_insert_with(|| {
        let mut copies = Box::<CopiedInput>::default();
        copies.owner = store
            .owner
            .as_ref()
            .map_or_else(std::sync::Weak::new, std::sync::Arc::downgrade);
        copies
    });
    let (segment, retired) = copies.pack(data);
    copies.copied += retired;
    let span = store.insert_span(Span {
        segment,
        users: 1,
        copied_input: true,
    });
    let key = store.node(offset, span, 0, data.len());
    store.close_span(span);
    key
}

/// A mutable page can fill unseen offsets without holding a separate node for
/// each byte. When its prefix is available, the prefix becomes a normal span.
const PAGE: usize = 16 * 1024;
const PAGE_FLOOR: u64 = (PAGE as u64) - 1;
const INLINE_RANGES: usize = 2;

// A page is an offset index, not a 4 KiB allocation. Bytes are packed
// by rank in the presence bitmap. Capacity grows geometrically with
// received payload and is trimmed when a prefix or suffix leaves.
#[derive(Debug, Default)]
struct Page {
    bytes: Vec<u8>,
}

impl Page {
    fn insert(&mut self, at: usize, data: &[u8]) {
        let old = self.bytes.len();
        let needed = old + data.len();
        debug_assert!(needed <= PAGE);
        if needed > self.bytes.capacity() {
            let limit = super::receive_capacity(needed).min(PAGE);
            if old == 0 {
                self.bytes = receive::take_storage(needed, limit);
            } else {
                self.bytes.reserve_exact(limit - old);
            }
        }
        self.bytes.resize(needed, 0);
        self.bytes.copy_within(at..old, at + data.len());
        self.bytes[at..at + data.len()].copy_from_slice(data);
    }
}

#[derive(Debug, Default)]
struct Sparse {
    first: u64,
    capacity: usize,
    pages: VecDeque<Option<Page>>,
    present: super::reasm::Bits,
}

impl Sparse {
    fn write(&mut self, mut offset: u64, mut data: &[u8]) {
        let base = offset & !PAGE_FLOOR;
        if self.pages.is_empty() {
            self.first = base;
        }
        while base < self.first {
            self.pages.push_front(None);
            self.first -= PAGE as u64;
        }
        while !data.is_empty() {
            let index = usize::try_from((offset - self.first) / PAGE as u64).unwrap();
            if self.pages.len() <= index {
                self.pages.resize_with(index + 1, || None);
            }
            let first = offset & !PAGE_FLOOR;
            let rank = crate::util::usize_sat(self.present.covered(first, offset));
            let count = (PAGE - crate::util::usize_sat(offset - first)).min(data.len());
            let page = self.pages[index].get_or_insert_with(Page::default);
            let previous = page.bytes.capacity();
            page.insert(rank, &data[..count]);
            self.capacity += page.bytes.capacity() - previous;
            offset += count as u64;
            data = &data[count..];
        }
    }

    fn promote(
        &mut self,
        mut from: u64,
        store: &mut ReceiveStore,
        queue: &mut ReceiveQueue,
    ) -> (u64, u64) {
        let original = from;
        let end = self.present.run_end(from);
        while from < end {
            let index = usize::try_from((from - self.first) / PAGE as u64).unwrap();
            let page = self.pages[index].as_ref().expect("present receive page");
            let first = from & !PAGE_FLOOR;
            let rank = crate::util::usize_sat(self.present.covered(first, from));
            let count =
                crate::util::usize_sat(end - from).min(PAGE - crate::util::usize_sat(from - first));
            let key = copy_range(store, from, &page.bytes[rank..rank + count]);
            queue.push(store, key);
            from += count as u64;
            if from & PAGE_FLOOR == 0 {
                self.capacity -= page.bytes.capacity();
                let page = self.pages[index].take().unwrap();
                receive::return_storage(page.bytes, store.owner.as_deref());
            }
        }
        let removed = self.present.remove_below(end);
        queue.pending -= removed;
        self.trim(true, store);
        (end, removed - (end - original))
    }

    fn trim(&mut self, prefix: bool, store: &ReceiveStore) {
        if self.present.is_empty() {
            for page in self.pages.drain(..).flatten() {
                receive::return_storage(page.bytes, store.owner.as_deref());
            }
            self.capacity = 0;
            self.pages.reclaim();
            return;
        }
        let start = self
            .present
            .first_from(self.first)
            .expect("nonempty presence map");
        let remove = usize::try_from((start - self.first) / PAGE as u64).unwrap();
        if remove != 0 {
            for page in self.pages.drain(..remove).flatten() {
                self.capacity -= page.bytes.capacity();
                receive::return_storage(page.bytes, store.owner.as_deref());
            }
            self.first += (remove * PAGE) as u64;
        }
        while let Some(last) = self.pages.len().checked_sub(1) {
            let start = self.first + (last * PAGE) as u64;
            if self.present.covered(start, start + PAGE as u64) != 0 {
                break;
            }
            if let Some(Some(page)) = self.pages.pop_back() {
                self.capacity -= page.bytes.capacity();
                receive::return_storage(page.bytes, store.owner.as_deref());
            }
        }
        self.pages.reclaim();
        let i = if prefix { 0 } else { self.pages.len() - 1 };
        let start = self.first + (i * PAGE) as u64;
        let left = crate::util::usize_sat(self.present.covered(start, start + PAGE as u64));
        let page = self.pages[i].as_mut().expect("nonempty boundary");
        if prefix {
            page.bytes.drain(..page.bytes.len() - left);
        } else {
            page.bytes.truncate(left);
        }
        if page.bytes.capacity() > super::receive_capacity(left) {
            let old = page.bytes.capacity();
            page.bytes.shrink_to_fit();
            self.capacity -= old - page.bytes.capacity();
        }
    }

    fn remaining_span(&self) -> u64 {
        self.present.bounds().map_or(0, |(first, end)| end - first)
    }

    fn has_at_most_runs(&self, limit: usize) -> bool {
        let mut next = self.present.first_from(self.first);
        for _ in 0..limit {
            let Some(at) = next else { return true };
            next = self.present.first_from(self.present.run_end(at));
        }
        next.is_none()
    }

    fn restore_ranges(&self, store: &mut ReceiveStore, queue: &mut ReceiveQueue) {
        let mut next = self.present.first_from(self.first);
        while let Some(mut offset) = next {
            let end = self.present.run_end(offset);
            while offset < end {
                let index = usize::try_from((offset - self.first) / PAGE as u64).unwrap();
                let page = self.pages[index].as_ref().expect("present receive page");
                let start =
                    crate::util::usize_sat(self.present.covered(offset & !PAGE_FLOOR, offset));
                let count = crate::util::usize_sat(end - offset).min(page.bytes.len() - start);
                let key = copy_range(store, offset, &page.bytes[start..start + count]);
                queue.push_gap(store, key, offset);
                offset += count as u64;
            }
            next = self.present.first_from(end);
        }
    }

    fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.present.memory()
            + self.pages.capacity() * size_of::<Option<Page>>()
            + self.capacity
    }
}

/// A stream's descriptor links. The FIFO uses `left` as its next link. When
/// a gap closes, the node moves straight from the offset tree to the FIFO.
#[derive(Debug, Default)]
pub(super) struct ReceiveQueue {
    head: Option<Key>,
    tail: Option<Key>,
    gaps: Option<Key>,
    gap_nodes: usize,
    sparse: Option<Box<Sparse>>,
    ready: usize,
    ready_nodes: usize,
    ready_packed_through: Option<Key>,
    pending: u64,
}

impl ReceiveQueue {
    pub(super) const fn len(&self) -> usize {
        self.ready
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.ready == 0
    }

    pub(super) const fn held(&self) -> u64 {
        self.ready as u64 + self.pending
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.sparse.as_deref().map_or(0, Sparse::heap_bytes)
    }

    // Page roots and both sparse indexes are paid out of credit. The
    // Sparse header is already part of the direction's metadata.
    pub(super) fn page_bytes(&self) -> usize {
        self.heap_bytes().saturating_sub(size_of::<Sparse>())
    }

    fn account_pages(&self, store: &ReceiveStore, before: usize) {
        let after = self.page_bytes();
        if before != after
            && let Some(owner) = store.owner.as_deref()
        {
            owner.receive_pages(before, after);
        }
    }

    fn maybe_pack(&mut self, store: &mut ReceiveStore, contig: u64) {
        if self.gap_nodes <= INLINE_RANGES {
            return;
        }
        let root = self.gaps.expect("gap nodes present");
        let end = store.arenas().nodes.get(store.last(root)).end();
        // Count all nodes, including intact extents. A normal reordered
        // run can stay zero-copy while its span funds its descriptors.
        let funded = (end - contig) / (PAGE / ReceiveStore::RANGES_PER_PAGE) as u64;
        if (self.gap_nodes - INLINE_RANGES) as u64 <= funded {
            return;
        }
        let mut sparse = self.sparse.take().unwrap_or_default();
        self.gaps = None;
        self.gap_nodes = 0;
        let mut old = Some(root);
        while let Some(root) = old {
            let (remaining, key) = store.remove_first(root);
            old = remaining;
            let node = *store.arenas().nodes.get(key);
            if Self::short(node) {
                sparse.write(node.offset, store.slice(node));
                sparse.present.insert(node.offset, node.end());
                store.discard(key);
            } else {
                store.set_children(key, None, None);
                self.push_gap(store, key, node.offset);
            }
        }
        self.sparse = Some(sparse);
    }

    fn short(node: Node) -> bool {
        (node.range.len as usize) < PAGE
    }

    fn push_gap(&mut self, store: &mut ReceiveStore, key: Key, offset: u64) {
        self.gap_nodes += 1;
        self.gaps = Some(store.insert(self.gaps, key, offset));
    }

    fn keep_sparse(&mut self, store: &mut ReceiveStore, mut sparse: Box<Sparse>) {
        if !sparse.present.is_empty() {
            if sparse.remaining_span() >= PAGE as u64 || !sparse.has_at_most_runs(INLINE_RANGES) {
                self.sparse = Some(sparse);
                return;
            }
            sparse.restore_ranges(store, self);
            for page in sparse.pages.drain(..).flatten() {
                receive::return_storage(page.bytes, store.owner.as_deref());
            }
        }
        sparse.present.recycle(store.owner.as_deref());
    }

    fn push(&mut self, store: &mut ReceiveStore, key: Key) {
        let node = store.arenas_mut().nodes.get_mut(key);
        self.ready += node.range.len as usize;
        let new = *node;
        node.left = None;
        node.right = None;
        if let Some(tail) = self.tail {
            let last = store.arenas_mut().nodes.get_mut(tail);
            let adjacent = last.range.span == new.range.span
                && last.range.start + last.range.len == new.range.start
                && last.end() == new.offset;
            if adjacent {
                last.range.len += new.range.len;
                store.discard(key);
                return;
            }
            last.left = Some(key);
        } else {
            self.head = Some(key);
        }
        self.tail = Some(key);
        self.ready_nodes += 1;
    }

    /// Apply the same density test to the FIFO. Packing leaves at most
    /// two nodes per page plus the tail, so subsequent inserts have room.
    /// An intact extent of at least a page is never moved here.
    fn pack_ready(&mut self, store: &mut ReceiveStore) {
        if self.ready_nodes
            <= INLINE_RANGES + 2 + self.ready / (PAGE / ReceiveStore::RANGES_PER_PAGE)
        {
            return;
        }
        let mut at = self
            .ready_packed_through
            .map_or(self.head, |key| store.arenas().nodes.get(key).left);
        while let Some(key) = at {
            let node = *store.arenas().nodes.get(key);
            at = node.left;
            if !Self::short(node) {
                self.ready_packed_through = Some(key);
                continue;
            }
            let mut len = node.range.len as usize;
            let mut end = at;
            while len < PAGE {
                let Some(next) = end else { break };
                let node = *store.arenas().nodes.get(next);
                if !Self::short(node) {
                    break;
                }
                len += node.range.len as usize;
                end = node.left;
            }
            if at == end {
                if end.is_some() {
                    self.ready_packed_through = Some(key);
                }
                continue;
            }
            let mut block = Vec::with_capacity(len);
            block.extend_from_slice(store.slice(node));
            while at != end {
                let next = at.expect("short runs precede the end");
                let part = *store.arenas().nodes.get(next);
                block.extend_from_slice(store.slice(part));
                at = part.left;
                store.discard(next);
                self.ready_nodes -= 1;
            }
            let span = store.open_span(Segment {
                backing: Backing::new(block.capacity()),
                bytes: Bytes::from(block),
            });
            let head = store.arenas_mut().nodes.get_mut(key);
            head.range = Range {
                span,
                start: 0,
                len: u32::try_from(len).expect("one compact run"),
            };
            head.left = end;
            store.close_span(node.range.span);
            if end.is_none() {
                self.tail = Some(key);
            }
            if len >= PAGE || end.is_some() {
                self.ready_packed_through = Some(key);
            }
        }
    }

    /// Keeps only offsets not already received. Returns the contiguous end
    /// and the increase in held bytes (including bytes retained beyond a gap).
    pub(super) fn insert(
        &mut self,
        store: &mut ReceiveStore,
        mut contig: u64,
        mut offset: u64,
        mut data: &[u8],
        input: Source<'_>,
    ) -> (u64, u64) {
        let end = offset + data.len() as u64;
        if end <= contig {
            return (contig, 0);
        }
        if offset < contig {
            data = &data[usize::try_from(contig - offset).unwrap()..];
            offset = contig;
        }
        let pages = self.page_bytes();
        let before = self.held();
        while offset < end {
            let next = store.at_or_after(self.gaps, offset);
            if let Some(overlap) = next.filter(|r| r.offset <= offset) {
                let skip = usize::try_from(end.min(overlap.end()) - offset).unwrap();
                offset += skip as u64;
                data = &data[skip..];
                continue;
            }
            let packed = self
                .sparse
                .as_ref()
                .and_then(|s| s.present.first_from(offset));
            if packed == Some(offset) {
                let until = self
                    .sparse
                    .as_ref()
                    .expect("packed data")
                    .present
                    .run_end(offset);
                let skip = usize::try_from(end.min(until) - offset).unwrap();
                offset += skip as u64;
                data = &data[skip..];
                continue;
            }
            let until = end
                .min(next.map_or(end, |r| r.offset))
                .min(packed.unwrap_or(end));
            let count = usize::try_from(until - offset).unwrap();
            if (offset != contig || packed.is_some())
                && count < PAGE
                && let Some(sparse) = &mut self.sparse
            {
                sparse.write(offset, &data[..count]);
                sparse.present.insert(offset, until);
                self.pending += count as u64;
            } else {
                let key = match input {
                    Some(input) => input.range(store, offset, &data[..count]),
                    None => copy_range(store, offset, &data[..count]),
                };
                if offset == contig {
                    self.push(store, key);
                    contig = until;
                    // Normalize after each newly contiguous range. One
                    // frame can close many disjoint packed prefixes.
                    (contig, _) = self.promote_inner(store, contig);
                } else {
                    self.pending += count as u64;
                    self.push_gap(store, key, offset);
                }
            }
            // A previously accepted range may extend beyond the new data.
            let done = contig.max(until).min(end);
            data = &data[usize::try_from(done - offset).unwrap()..];
            offset = done;
        }
        // One input may fill every other position of the same packed
        // span. Promote the complete run once, not one new byte at a time.
        if self
            .sparse
            .as_ref()
            .is_some_and(|s| s.present.run_end(contig) > contig)
        {
            (contig, _) = self.promote_inner(store, contig);
        }
        self.maybe_pack(store, contig);
        self.pack_ready(store);
        self.account_pages(store, pages);
        (contig, self.held() - before)
    }

    /// Moves newly contiguous nodes into the FIFO, discarding any parts
    /// that precede a preamble's newly recognized application boundary.
    pub(super) fn promote(&mut self, store: &mut ReceiveStore, contig: u64) -> (u64, u64) {
        let pages = self.page_bytes();
        let outcome = self.promote_inner(store, contig);
        self.account_pages(store, pages);
        outcome
    }

    fn promote_inner(&mut self, store: &mut ReceiveStore, mut contig: u64) -> (u64, u64) {
        let mut trimmed = 0;
        loop {
            if self
                .sparse
                .as_ref()
                .and_then(|s| s.present.bounds())
                .is_some_and(|(first, _)| first <= contig)
            {
                let mut sparse = self.sparse.take().expect("packed gaps");
                let (end, skipped) = sparse.promote(contig, store, self);
                contig = end;
                trimmed += skipped;
                self.keep_sparse(store, sparse);
            }
            let Some(root) = self.gaps else { break };
            let first = *store.arenas().nodes.get(store.first(root));
            if first.offset > contig {
                break;
            }
            let (remaining, key) = store.remove_first(root);
            self.gaps = remaining;
            self.gap_nodes -= 1;
            self.pending -= u64::from(first.range.len);
            let skip = (contig - first.offset).min(u64::from(first.range.len));
            trimmed += skip;
            if contig < first.end() {
                let node = store.arenas_mut().nodes.get_mut(key);
                let skip = u32::try_from(skip).unwrap();
                node.range.start += skip;
                node.range.len -= skip;
                node.offset = contig;
                self.push(store, key);
                contig = first.end();
            } else {
                store.discard(key);
            }
        }
        self.maybe_pack(store, contig);
        self.pack_ready(store);
        (contig, trimmed)
    }

    pub(super) fn front(&self, store: &ReceiveStore) -> Option<(Backing, usize)> {
        let node = store.arenas().nodes.get(self.head?);
        Some((
            store.arenas().spans.get(node.range.span).segment.backing,
            node.range.len as usize,
        ))
    }

    #[cfg(test)]
    pub(super) fn gaps(&self, store: &ReceiveStore) -> usize {
        fn collect(store: &ReceiveStore, key: Option<Key>, ranges: &mut Vec<(u64, u64)>) {
            let Some(key) = key else { return };
            let node = *store.arenas().nodes.get(key);
            collect(store, node.left, ranges);
            ranges.push((node.offset, node.end()));
            collect(store, node.right, ranges);
        }
        let mut ranges = Vec::new();
        collect(store, self.gaps, &mut ranges);
        if let Some(sparse) = &self.sparse {
            let mut next = sparse.present.first_from(0);
            while let Some(offset) = next {
                let end = sparse.present.run_end(offset);
                ranges.push((offset, end));
                next = sparse.present.first_from(end);
            }
            ranges.sort_unstable();
        }
        let mut previous = None;
        ranges
            .into_iter()
            .filter(|&(offset, end)| previous.replace(end) != Some(offset))
            .count()
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(super) fn transferable_front(&self, store: &ReceiveStore, count: usize) -> bool {
        let Some(head) = self.head.map(|key| store.arenas().nodes.get(key)) else {
            return false;
        };
        if count != head.range.len as usize {
            return false;
        }
        let span = store.arenas().spans.get(head.range.span);
        span.users == 1 && span.segment.bytes.is_unique()
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(super) fn peek(&self, store: &ReceiveStore, max: usize) -> Option<Segment> {
        let node = *store.arenas().nodes.get(self.head?);
        Some(store.segment(node, max.min(node.range.len as usize)))
    }

    pub(super) fn take(&mut self, store: &mut ReceiveStore, max: usize) -> Segment {
        let Some(key) = self.head.filter(|_| max != 0) else {
            return Segment::default();
        };
        let node = *store.arenas().nodes.get(key);
        let count = max.min(node.range.len as usize);
        let segment = store.take_segment(node, count);
        self.consume_front(store, key, node, count);
        self.pack_ready(store);
        segment
    }

    pub(super) fn consume(
        &mut self,
        store: &mut ReceiveStore,
        max: usize,
        mut visit: impl FnMut(usize, &[u8]),
    ) -> usize {
        let mut done = 0;
        while done < max {
            let Some(key) = self.head else { break };
            let node = *store.arenas().nodes.get(key);
            let count = (max - done).min(node.range.len as usize);
            visit(done, &store.slice(node)[..count]);
            self.consume_front(store, key, node, count);
            done += count;
        }
        // A long prefix may have funded many tiny trailing nodes.
        self.pack_ready(store);
        done
    }

    fn consume_front(&mut self, store: &mut ReceiveStore, key: Key, node: Node, count: usize) {
        self.ready -= count;
        if count == node.range.len as usize {
            self.head = node.left;
            if self.head.is_none() {
                self.tail = None;
            }
            self.ready_nodes -= 1;
            if self.ready_packed_through == Some(key) {
                self.ready_packed_through = None;
            }
            store.discard(key);
        } else {
            let current = store.arenas_mut().nodes.get_mut(key);
            let count = u32::try_from(count).unwrap();
            current.offset += u64::from(count);
            current.range.start += count;
            current.range.len -= count;
        }
    }

    pub(super) fn truncate(&mut self, store: &mut ReceiveStore, limit: u64) -> u64 {
        let pages = self.page_bytes();
        let before = self.held();
        if let Some(mut sparse) = self.sparse.take() {
            self.pending -= sparse.present.remove_from(limit);
            sparse.trim(false, store);
            self.keep_sparse(store, sparse);
        }
        while let Some(root) = self.gaps {
            let last = store.last(root);
            let node = *store.arenas().nodes.get(last);
            if node.end() <= limit {
                break;
            }
            if node.offset < limit {
                let retained = u32::try_from(limit - node.offset).unwrap();
                store.arenas_mut().nodes.get_mut(last).range.len = retained;
                self.pending -= u64::from(node.range.len - retained);
                break;
            }
            let (remaining, key) = store.remove_last(root);
            self.gaps = remaining;
            self.gap_nodes -= 1;
            self.pending -= u64::from(store.discard(key).range.len);
        }
        if let Some(tail) = self.tail
            && store.arenas().nodes.get(tail).end() > limit
        {
            let mut next = self.head;
            let mut last = None;
            self.tail = None;
            self.ready_packed_through = None;
            while let Some(key) = next {
                let node = *store.arenas().nodes.get(key);
                next = node.left;
                if node.end() <= limit {
                    last = Some(key);
                } else if node.offset < limit {
                    let kept = u32::try_from(limit - node.offset).unwrap();
                    store.arenas_mut().nodes.get_mut(key).range.len = kept;
                    self.ready -= (node.range.len - kept) as usize;
                    last = Some(key);
                } else {
                    self.ready -= store.discard(key).range.len as usize;
                    self.ready_nodes -= 1;
                }
            }
            if let Some(tail) = last {
                store.arenas_mut().nodes.get_mut(tail).left = None;
            } else {
                self.head = None;
            }
            self.tail = last;
        }
        // A RESET can remove the extent that paid for short ranges.
        if self.gap_nodes > INLINE_RANGES {
            let first = store.first(self.gaps.expect("gap nodes present"));
            self.maybe_pack(store, store.arenas().nodes.get(first).offset);
        }
        self.pack_ready(store);
        self.account_pages(store, pages);
        before - self.held()
    }

    pub(super) fn clear(&mut self, store: &mut ReceiveStore) -> u64 {
        // Discarding at offset zero drops both the FIFO and the tree.
        self.truncate(store, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drained_tables_survive_only_with_funded_capacity() {
        let mut store = ReceiveStore::default();
        let mut queue = ReceiveQueue::default();
        let funded = ReceiveStore::funded_rows(PAGE as u64);
        queue.insert(&mut store, 0, 0, b"data", None);
        assert!(!store.discard_unused(funded));
        assert_eq!(&queue.take(&mut store, 4).bytes[..], b"data");
        let rows = store.arenas().nodes.rows.as_ptr();
        assert!(store.discard_unused(funded));
        assert_eq!(store.arenas().nodes.rows.as_ptr(), rows);
        assert!(store.discard_unused(0));
        assert_eq!(store.heap_bytes(), 0);
    }

    #[test]
    fn publishing_from_a_borrowed_tail_keeps_live_root_identity() {
        let mut store = ReceiveStore::default();
        let mut queue = ReceiveQueue::default();
        queue.insert(&mut store, 0, 0, &[1; 8], None);
        let first = queue.take(&mut store, 8);

        queue.insert(&mut store, 8, 8, &[2; 16], None);
        let second = queue.take(&mut store, 16);
        assert_eq!(first.backing, second.backing);
        assert_eq!(first.bytes.as_ref(), &[1; 8]);
        assert_eq!(second.bytes.as_ref(), &[2; 16]);

        queue.insert(&mut store, 24, 24, &[3; receive::MIN_CLASS], None);
        let third = queue.take(&mut store, receive::MIN_CLASS);
        assert_ne!(third.backing.id, second.backing.id);
        assert_eq!(first.bytes.as_ref(), &[1; 8]);
        assert_eq!(second.bytes.as_ref(), &[2; 16]);
        assert_eq!(third.bytes.as_ref(), &[3; receive::MIN_CLASS]);
    }

    #[test]
    fn reordered_quarter_pages_keep_their_input_backing() {
        let mut store = ReceiveStore::default();
        let mut queue = ReceiveQueue::default();
        let bytes = Bytes::from_static(&[7; PAGE]);
        let backing = Backing::new(PAGE);
        let source = InputSpan::new(&bytes, backing);
        for start in (0..PAGE).step_by(PAGE / 4).rev() {
            queue.insert(
                &mut store,
                0,
                start as u64,
                &bytes[start..start + PAGE / 4],
                Some(&source),
            );
            assert!(queue.sparse.is_none());
        }
        source.finish(&mut store);
        assert_eq!(queue.len(), PAGE);
        assert_eq!(queue.front(&store).unwrap().0, backing);
    }

    #[test]
    fn fragmented_and_contiguous_ranges_share_the_span_table() {
        // Exercise every descriptor with a one-byte range. The data that
        // closes the holes deliberately disagrees with previously stored bytes.
        const POSITIONS: usize = 16;
        let mut store = ReceiveStore::default();
        let mut queue = ReceiveQueue::default();
        let original = Bytes::from_static(&[5; POSITIONS]);
        let backing = Backing::new(original.len());
        let source = InputSpan::new(&original, backing);
        for index in (1..POSITIONS).step_by(2).rev() {
            assert_eq!(
                queue.insert(
                    &mut store,
                    0,
                    index as u64,
                    &original[index..=index],
                    Some(&source)
                ),
                (0, 1)
            );
        }
        assert_eq!(queue.gaps(&store), POSITIONS / 2);
        assert!(queue.sparse.is_some());
        assert!(store.arenas().spans.rows.len() <= INLINE_RANGES + 2);
        assert!(
            store.heap_bytes() as u64
                <= ReceiveStore::cost(POSITIONS as u64 / 2) + ReceiveStore::BASE_COST
        );
        source.finish(&mut store);

        let overlap = Bytes::from_static(&[7; POSITIONS]);
        let source = InputSpan::new(&overlap, Backing::new(overlap.len()));
        assert_eq!(
            queue.insert(&mut store, 0, 0, &overlap, Some(&source)),
            (POSITIONS as u64, POSITIONS as u64 / 2)
        );
        source.finish(&mut store);
        assert_eq!(queue.gaps(&store), 0);
        assert_eq!(store.take_copied_capacity(), 0);
        assert_eq!(queue.truncate(&mut store, POSITIONS as u64 - 1), 1);
        assert_eq!(
            queue.consume(&mut store, POSITIONS, |offset, bytes| {
                for (i, byte) in bytes.iter().enumerate() {
                    assert_eq!(*byte, if (offset + i) % 2 == 0 { 7 } else { 5 });
                }
            }),
            POSITIONS - 1
        );
        assert_eq!(store.arenas().spans.occupied().count(), 0);
        assert_eq!(store.arenas().nodes.occupied().count(), 0);
    }

    #[test]
    fn sparse_truncation_inside_a_page_keeps_original_bytes_and_reverts_to_ranges() {
        let mut store = ReceiveStore::default();
        let mut queue = ReceiveQueue::default();
        let page = PAGE as u64;
        queue.insert(&mut store, 0, page + 1, &[7; 30], None);
        for i in (1..257u64).step_by(2) {
            queue.insert(&mut store, 0, 2 * page + i, &[8], None);
        }
        assert!(queue.sparse.is_some());

        let wire = Bytes::from(vec![3; 4 * PAGE]);
        let backing = Backing::new(wire.len());
        let source = InputSpan::new(&wire, backing);
        let offset = 8 * page;
        queue.insert(&mut store, 0, offset, &wire, Some(&source));
        source.finish(&mut store);
        let node = store.at_or_after(queue.gaps, offset).unwrap();
        let kept = store.segment(node, wire.len());
        assert_eq!(kept.backing, backing);
        assert_eq!(kept.bytes.as_ptr(), wire.as_ptr());

        assert_eq!(queue.truncate(&mut store, page + 15), 16 + 128 + 4 * page);
        assert!(queue.sparse.is_none());
        assert_eq!(queue.held(), 14);
        let filler = vec![9; PAGE + 15];
        assert_eq!(
            queue.insert(&mut store, 0, 0, &filler, None),
            (page + 15, page + 1)
        );
        let mut got = Vec::new();
        queue.consume(&mut store, filler.len(), |_, bytes| {
            got.extend_from_slice(bytes);
        });
        assert_eq!(&got[..=PAGE], &filler[..=PAGE]);
        assert_eq!(&got[PAGE + 1..], &[7; 14]);
    }

    #[test]
    fn compacting_a_retired_copy_block_returns_its_owner() {
        let mut store = ReceiveStore::default();
        let mut queue = ReceiveQueue::default();
        let size = receive::MIN_CLASS;
        queue.insert(&mut store, 0, 0, &vec![4; size], None);
        let old = store.copying_backing().unwrap();
        queue.insert(&mut store, size as u64, size as u64, &[5], None);
        assert_eq!(store.copies.as_ref().unwrap().retired.len(), 1);
        store.compact(&[(old.id, old.size, size)]);
        let copies = store.copies.as_ref().unwrap();
        assert!(copies.retired.iter().all(|block| block.root.id != old.id));
        let mut got = Vec::new();
        queue.consume(&mut store, size + 1, |_, bytes| {
            got.extend_from_slice(bytes);
        });
        assert_eq!(&got[..size], &vec![4; size]);
        assert_eq!(got[size], 5);
    }

    #[test]
    fn short_tails_and_clipped_gaps_release_the_turn_allowance_between_directions() {
        let mut store = ReceiveStore::default();
        let mut queues = Vec::new();
        let prefix = Bytes::from(vec![3; 32 * PAGE]);
        let end = prefix.len() as u64;
        for _ in 0..32 {
            let mut q = ReceiveQueue::default();
            let src = InputSpan::new(&prefix, Backing::new(prefix.len()));
            q.insert(&mut store, 0, 0, &prefix, Some(&src));
            src.finish(&mut store);
            for i in 0..32 {
                q.insert(
                    &mut store,
                    end + i,
                    end + i,
                    &[u8::try_from(i).unwrap()],
                    None,
                );
            }
            assert_eq!(q.consume(&mut store, prefix.len(), |_, _| {}), prefix.len());
            assert!(q.ready_nodes <= INLINE_RANGES + 2);
            let contig = end + 32;
            q.insert(&mut store, contig, contig + end, b"x", None);
            for i in 1..=32 {
                q.insert(&mut store, contig, contig + 2 * i, b"y", None);
            }
            assert_eq!(q.truncate(&mut store, contig + 65), 1);
            assert!(q.gap_nodes <= INLINE_RANGES);
            queues.push(q);
            let committed = queues.len() as u64 * ReceiveStore::DESCRIPTORS_PER_DIRECTION
                + ReceiveStore::TURN_DESCRIPTORS
                + 32 * ReceiveStore::DESCRIPTORS_PER_PAGE;
            assert!(store.arenas().nodes.rows.len() as u64 <= committed);
            assert!(store.arenas().spans.rows.len() as u64 <= committed);
        }
        for mut q in queues {
            assert_eq!(
                q.consume(&mut store, 32, |start, data| {
                    for (i, byte) in data.iter().enumerate() {
                        assert_eq!(usize::from(*byte), start + i);
                    }
                }),
                32
            );
            assert_eq!(q.clear(&mut store), 32);
        }
    }

    #[test]
    fn consecutive_tiny_frames_keep_a_page_granularity_of_descriptors() {
        let mut store = ReceiveStore::default();
        let mut queue = ReceiveQueue::default();
        let byte = Bytes::from_static(b"x");
        for offset in 0..257u64 {
            let input = InputSpan::new(&byte, Backing::new(1));
            assert_eq!(
                queue.insert(&mut store, offset, offset, &byte, Some(&input)),
                (offset + 1, 1)
            );
            input.finish(&mut store);
            let ready = usize::try_from(offset + 1).unwrap();
            let bound = INLINE_RANGES + 2 * ready.div_ceil(PAGE);
            assert!(store.arenas().nodes.occupied().count() <= bound);
            assert!(store.arenas().spans.occupied().count() <= bound);
        }
        assert_eq!(queue.clear(&mut store), 257);
    }

    #[test]
    fn one_frame_filling_packed_holes_keeps_the_arena_high_water_at_page_density() {
        const PAGES: usize = 128;
        const POSITIONS: usize = PAGES * PAGE;
        eprintln!(
            "page {} B, row {} B, descriptors {} x {} B, position {} B",
            PAGE,
            ReceiveStore::PAGE_ROW,
            ReceiveStore::DESCRIPTORS_PER_PAGE,
            ReceiveStore::DESCRIPTOR,
            ReceiveStore::cost(1)
        );

        let mut store = ReceiveStore::default();
        let mut queue = ReceiveQueue::default();
        for offset in (1..POSITIONS).step_by(2) {
            queue.insert(&mut store, 0, offset as u64, b"x", None);
        }
        assert!(queue.sparse.is_some());
        let filler = Bytes::from(vec![b'y'; POSITIONS]);
        let input = InputSpan::new(&filler, Backing::new(filler.len()));
        assert_eq!(
            queue.insert(&mut store, 0, 0, &filler, Some(&input)),
            (POSITIONS as u64, (POSITIONS / 2) as u64)
        );
        input.finish(&mut store);

        let committed = PAGES as u64 * ReceiveStore::DESCRIPTORS_PER_PAGE
            + ReceiveStore::DESCRIPTORS_PER_DIRECTION
            + ReceiveStore::TURN_DESCRIPTORS;
        assert!(store.arenas().nodes.rows.len() as u64 <= committed);
        assert!(store.arenas().spans.rows.len() as u64 <= committed);
        assert_eq!(
            queue.consume(&mut store, POSITIONS, |offset, bytes| {
                for (i, byte) in bytes.iter().enumerate() {
                    assert_eq!(*byte, if (offset + i) % 2 == 0 { b'y' } else { b'x' });
                }
            }),
            POSITIONS
        );
        assert!(queue.ready_packed_through.is_none());
    }

    #[test]
    fn compacted_sparse_roots_are_packed_across_streams() {
        let mut store = ReceiveStore::default();
        let mut left = ReceiveQueue::default();
        let mut right = ReceiveQueue::default();
        for byte in 0..u8::try_from(INLINE_RANGES + 2).unwrap() {
            let original = Bytes::from(vec![byte; 128 * 1024]);
            let source = InputSpan::new(&original, Backing::new(original.len()));
            for queue in [&mut left, &mut right] {
                queue.insert(
                    &mut store,
                    u64::from(byte),
                    u64::from(byte),
                    &original[..1],
                    Some(&source),
                );
            }
            source.finish(&mut store);
        }
        let mut selected = Vec::new();
        store.tally(&mut selected);
        assert_eq!(selected.len(), INLINE_RANGES + 2);
        store.compact(&selected);
        store.tally(&mut selected);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].1, selected[0].2);
        assert_eq!(selected[0].2, 2 * (INLINE_RANGES + 2));
        let scratch = store.arenas().moves.as_ptr();
        assert!(store.arenas().moves.capacity() >= selected[0].2);
        store.compact(&selected);
        assert_eq!(store.arenas().moves.as_ptr(), scratch);
        for queue in [&mut left, &mut right] {
            queue.consume(&mut store, INLINE_RANGES + 2, |offset, bytes| {
                assert_eq!(bytes, &[u8::try_from(offset).unwrap()]);
            });
        }
        assert_eq!(store.arenas().spans.occupied().count(), 0);
    }

    #[test]
    fn z19_layout() {
        eprintln!(
            "node={} span={} copy={} tally={} queue={} sparse={} arrived={} margin={} base={} page={} cost={}",
            size_of::<Slot<Node>>(),
            size_of::<Slot<Span>>(),
            size_of::<CopyBlock>(),
            size_of::<(u64, usize, usize)>(),
            size_of::<ReceiveQueue>(),
            size_of::<Sparse>(),
            size_of::<super::super::reasm::Arrived>(),
            super::super::reasm::EVIDENCE_MARGIN,
            ReceiveStore::BASE_COST,
            PAGE,
            ReceiveStore::PAGE_COST
        );
        assert_eq!(ReceiveStore::cost(PAGE as u64), ReceiveStore::PAGE_COST);
    }

    #[test]
    fn z19_compact_reverse_insert_and_boundary_reuse() {
        let mut store = ReceiveStore::default();
        let mut queue = ReceiveQueue::default();
        for i in (1..64u8).rev().step_by(2) {
            queue.insert(&mut store, 0, u64::from(i), &[i], None);
        }
        let sparse = queue.sparse.as_ref().unwrap();
        assert!(
            sparse
                .pages
                .iter()
                .flatten()
                .map(|p| p.bytes.capacity())
                .sum::<usize>()
                <= 32 + 32 / 4
        );
        queue.insert(&mut store, 0, 0, &[0; 64], None);
        assert_eq!(
            queue.consume(&mut store, 64, |start, bytes| {
                for (i, b) in bytes.iter().enumerate() {
                    let offset = start + i;
                    assert_eq!(
                        *b,
                        if offset % 2 == 0 {
                            0
                        } else {
                            u8::try_from(offset).unwrap()
                        }
                    );
                }
            }),
            64
        );
    }
}
