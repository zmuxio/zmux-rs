//! The stream layer: the streams of a session with their identifiers,
//! the per-direction stream credit, session flow control, the fair share of
//! the send buffers, the scheduling queues and the control-frame queue.
//!
//! Its state is private: the session looks streams up and reads the credit
//! state through [`Streams`], and changes it only through the operations
//! here, which keep the layer's running counts (the owed stream updates,
//! the open local receiving parts, the fair share, the queues) with the
//! streams they count.

mod ended;
mod flow;
mod share;
mod spare;

use crate::util::Reclaim;
use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasherDefault;

use super::CoreEvent;
use super::stream::{self, Blocked, ChunkPool, Offer, RecvPart, SendPart, Slab, Stream, StreamKey};
use super::{config, di};
use crate::proto::frame::Dir;
use crate::util::IdHasher;

use flow::RemoteStage;
#[cfg(test)]
pub(super) use flow::regular_delta;
pub(super) use flow::{LocalDir, RecvFlow, RemoteDir, SendFlow, Stopped};
pub(super) use share::SHARE_FLOOR;
use spare::Spare;

type IdMap = HashMap<u64, StreamKey, BuildHasherDefault<IdHasher>>;

/// Index, queues and recycled buffers that only exist once a stream is used.
#[derive(Debug, Default)]
struct StreamIndex {
    room: Vec<share::RoomRequest>,
    waiting: Waiting,
    /// Sum before clipping to u64, so closing a large window is exact.
    local_recv_window: u128,
    ids: IdMap,
    /// Streams with control frames to send, each once (its `ctrl_queued`
    /// tells): changed only through [`Streams::queue_ctrl`] and
    /// [`Streams::pop_ctrl`].
    ctrl: VecDeque<StreamKey>,
    /// Only needed once we begin rejecting or retiring streams.
    retirement: Option<Box<Retirement>>,
    /// Buffers of discarded streams for the next ones.
    spare: Spare,
    /// Pinned local streams whose opening frame is not written yet, per type
    /// in identifier order; later streams of the type wait for them.
    pinned: [VecDeque<StreamKey>; 2],
}

#[derive(Debug, Default)]
struct Retirement {
    /// Streams above a GOAWAY watermark, rejected after processing the opening frame.
    pending_rejects: Vec<StreamKey>,
    ended: ended::Handles,
}

pub(super) const RETIREMENT: usize = size_of::<Retirement>();

impl StreamIndex {
    fn heap_bytes(&self) -> usize {
        let keys = self.ctrl.capacity() + self.pinned.iter().map(VecDeque::capacity).sum::<usize>();
        size_of::<Self>()
            + self.room.capacity() * size_of::<share::RoomRequest>()
            + self.spare.heap_bytes()
            + self.retirement.as_ref().map_or(0, |r| {
                RETIREMENT
                    + r.ended.heap_bytes()
                    + r.pending_rejects.capacity() * size_of::<StreamKey>()
            })
            + self.ids.capacity() * (size_of::<(u64, StreamKey)>() + 1)
            + keys * size_of::<StreamKey>()
    }
}

/// The stream layer's state.
#[derive(Debug)]
pub(crate) struct Streams {
    /// Released chunks of the send buffers, shared by the streams.
    chunks: ChunkPool,
    /// Streams that owe a `MAX_STREAM_DATA` update.
    stream_updates: usize,
    slab: Slab,
    index: Option<Box<StreamIndex>>,
    local_dirs: [LocalDir; 2],
    remote_dirs: [RemoteDir; 2],
    recv_flow: RecvFlow,
    send_flow: SendFlow,
    /// Streams with data to send, per urgency: their membership changes
    /// only through [`Streams::enqueue`] and the `dequeue` methods, which
    /// keep each stream's `queued` level with it.
    sched: SendQueue,
    /// Every queued stream waits for session credit: nothing to send until
    /// `MAX_DATA` or a new stream.
    session_stalled: bool,
    /// Streams waiting for send-buffer room, in the order they began to
    /// wait. An entry is current while its stream's `waiter` names it;
    /// `waiters_gone` counts the others, dropped when they are many, and
    /// `waking` is set while writers are woken.
    send_waiters: Vec<StreamKey>,
    waiters_gone: usize,
    waking: bool,
    wake_scratch: Vec<u32>,
    /// Stream directions that hold unsent bytes or have a
    /// write waiting (the n of the fair share).
    send_holders: u64,
    /// Bytes held by the directions within their floor (the water-filling
    /// of the fair share).
    small_held: u64,
    /// Memory pressure: advertised stream slots remain valid, session credit is
    /// released only on consumption.
    memory_pressure: bool,
    /// Sending parts waiting for send capacity
    /// ([`super::SessionCore::wait_send_capacity`]), looked at when session
    /// credit arrives; a part's own credit and its sending look at it
    /// directly. Keys of discarded streams stay until the next look or
    /// compaction.
    capacity_waiters: Vec<StreamKey>,
    /// Discarded streams whose keys may still be in `capacity_waiters`.
    capacity_gone: usize,
}

/// Written bytes that wait for the peer, over the stream directions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Waiting {
    /// Beyond the window of their stream.
    window: u64,
    /// Of streams not open yet, per type.
    unopened: [u64; 2],
}

impl Waiting {
    /// The sum that counts `blocked` of a direction of type `dir`.
    fn slot(&mut self, blocked: Blocked, dir: Dir) -> &mut u64 {
        if blocked.unopened {
            &mut self.unopened[di(dir)]
        } else {
            &mut self.window
        }
    }
}

impl Streams {
    /// No streams yet: `send_buffer` bounds the chunk pool, `stream_limits`
    /// are the initial stream counts granted to the peer per type (more
    /// unidirectional ones on the first accept when `staged_uni`), and
    /// `window` is the session receive window.
    pub(super) fn new(
        send_buffer: u64,
        stream_limits: [u64; 2],
        targets: [u64; 2],
        staged_uni: bool,
        window: u64,
    ) -> Self {
        let mut chunks = ChunkPool::default();
        chunks.set_limit(send_buffer);
        let mut remote_dirs = stream_limits.map(RemoteDir::new);
        for (remote, target) in remote_dirs.iter_mut().zip(targets) {
            remote.target = target;
        }
        if staged_uni {
            let uni = &mut remote_dirs[super::UNI];
            uni.stage = RemoteStage::WaitingForAccept;
            uni.target = config::STAGED_UNI_STREAMS.1;
        }
        Self {
            chunks,
            stream_updates: 0,
            slab: Slab::default(),
            index: None,
            local_dirs: Default::default(),
            remote_dirs,
            recv_flow: RecvFlow::new(window),
            send_flow: SendFlow::default(),
            sched: SendQueue::default(),
            session_stalled: false,
            send_waiters: Vec::new(),
            waiters_gone: 0,
            waking: false,
            wake_scratch: Vec::new(),
            send_holders: 0,
            small_held: 0,
            memory_pressure: false,
            capacity_waiters: Vec::new(),
            capacity_gone: 0,
        }
    }

    // ---- lookup --------------------------------------------------------------

    #[inline]
    pub(super) fn get(&self, key: StreamKey) -> Option<&Stream> {
        self.slab.get(key)
    }

    /// The stream for change (noted for the multipath ledger).
    #[inline]
    pub(super) fn get_mut(&mut self, key: StreamKey) -> Option<&mut Stream> {
        self.slab.get_mut(key)
    }

    /// The stream's sending part.
    #[inline]
    pub(super) fn send(&self, key: StreamKey) -> Option<&SendPart> {
        self.slab.get(key)?.send.as_ref()
    }

    /// The stream's sending part, for change.
    #[inline]
    pub(super) fn send_mut(&mut self, key: StreamKey) -> Option<&mut SendPart> {
        self.slab.get_mut(key)?.send.as_mut()
    }

    /// The stream's receiving part.
    #[inline]
    pub(super) fn recv(&self, key: StreamKey) -> Option<&RecvPart> {
        self.slab.get(key)?.recv.as_ref()
    }

    /// The stream's receiving part, for change.
    #[inline]
    pub(super) fn recv_mut(&mut self, key: StreamKey) -> Option<&mut RecvPart> {
        self.slab.get_mut(key)?.recv.as_mut()
    }

    /// The stream for change, with the chunk pool its send buffer takes
    /// chunks from and releases them to.
    #[inline]
    pub(super) fn stream_and_chunks(
        &mut self,
        key: StreamKey,
    ) -> Option<(&mut Stream, &mut ChunkPool)> {
        Some((self.slab.get_mut(key)?, &mut self.chunks))
    }

    /// Notes the stream as changed for the multipath ledger.
    pub(super) fn touch(&mut self, key: StreamKey) {
        self.slab.get_mut(key);
    }

    /// The stream with this identifier.
    #[inline]
    pub(super) fn key_of(&self, id: u64) -> Option<StreamKey> {
        self.index.as_ref()?.ids.get(&id).copied()
    }

    /// Streams held.
    #[inline]
    pub(super) fn len(&self) -> usize {
        self.slab.len()
    }

    pub(super) fn slot_counts(&self) -> (u64, u64) {
        self.slab.slot_counts()
    }

    /// The keys of the streams held, in slot order.
    pub(super) fn keys(&self) -> impl Iterator<Item = StreamKey> + '_ {
        self.slab.keys()
    }

    /// Starts noting changed streams for the multipath ledger, every
    /// present one first.
    pub(super) fn track(&mut self) {
        self.slab.track();
    }

    /// Whether streams changed since the last [`Self::take_touched`].
    pub(super) fn has_touched(&self) -> bool {
        self.slab.has_touched()
    }

    /// Calls `f` with every stream changed or removed since the last call
    /// (`None` for a removed one), and forgets them.
    pub(super) fn take_touched(&self, f: impl FnMut(StreamKey, Option<&Stream>)) {
        self.slab.take_touched(f);
    }

    // ---- reading the credit state --------------------------------------------

    /// Stream credit of the local streams of type `d`.
    #[inline]
    pub(super) fn local_dir(&self, d: usize) -> &LocalDir {
        &self.local_dirs[d]
    }

    /// Stream credit of the peer's streams of type `d`.
    #[inline]
    pub(super) fn remote_dir(&self, d: usize) -> &RemoteDir {
        &self.remote_dirs[d]
    }

    /// Session receive flow control.
    #[inline]
    pub(super) fn recv_flow(&self) -> &RecvFlow {
        &self.recv_flow
    }

    /// Session send flow control.
    #[inline]
    pub(super) fn send_flow_mut(&mut self) -> &mut SendFlow {
        &mut self.send_flow
    }

    pub(super) fn send_flow(&self) -> &SendFlow {
        &self.send_flow
    }

    pub(super) fn local_recv_window(&self) -> u64 {
        self.index.as_ref().map_or(0, |i| {
            u64::try_from(i.local_recv_window).unwrap_or(u64::MAX)
        })
    }

    pub(super) fn set_stream_window(&mut self, key: StreamKey, window: u64) {
        let r = self.recv_mut(key).expect("receiving stream");
        let old = std::mem::replace(&mut r.window, window);
        if r.counts_open {
            let total = &mut self.index.as_mut().expect("open stream").local_recv_window;
            *total = *total - u128::from(old) + u128::from(window);
        }
    }

    /// Whether memory pressure is set.
    pub(super) fn memory_pressure(&self) -> bool {
        self.memory_pressure
    }

    pub(super) fn set_memory_pressure(&mut self, on: bool) -> bool {
        if on && !self.memory_pressure {
            self.slab.reclaim_pages();
            if let Some(index) = &mut self.index {
                index.ids.shrink_to_fit();
                index.ctrl.shrink_to_fit();
            }
            self.wake_scratch = Vec::new();
        }
        std::mem::replace(&mut self.memory_pressure, on) != on
    }

    /// Whether some local stream of a type failed after the peer's GOAWAY
    /// watermark arrived.
    pub(super) fn goaway_received(&self) -> bool {
        self.local_dirs.iter().any(|d| d.goaway.is_some())
    }

    /// Control frames of the stream layer are pending: credit updates,
    /// BLOCKED reports, or frames of streams.
    pub(super) fn control_pending(&self) -> bool {
        self.recv_flow.resend
            || self.send_flow.blocked_pending
            || self.send_flow.blocked_resend
            || self
                .remote_dirs
                .iter()
                .any(|d| d.update_pending || d.resend)
            || self
                .local_dirs
                .iter()
                .any(|d| d.blocked_pending || d.blocked_resend)
            || self.ctrl_pending()
    }

    /// A credit update (`MAX_DATA`, `MAX_STREAMS`, `MAX_STREAM_DATA`) waits.
    pub(super) fn credit_update_pending(&self) -> bool {
        #[cfg(debug_assertions)]
        if self.slab.len() <= 64 {
            let owed = self
                .slab
                .keys()
                .filter_map(|k| self.recv(k))
                .filter(|r| r.update_pending)
                .count();
            debug_assert_eq!(owed, self.stream_updates, "owed stream updates");
        }
        self.remote_dirs.iter().any(|d| d.update_pending) || self.stream_updates > 0
    }

    // ---- creating and discarding streams -------------------------------------

    pub(super) fn set_write_domain(
        &mut self,
        domain: Option<std::sync::Arc<crate::proto::memory::Ledger>>,
    ) {
        if let Some(d) = &domain {
            d.update(|g| g.outstanding_credit += self.recv_flow.unbacked_credit());
        }
        self.chunks.domain = domain;
    }

    pub(super) fn clear_free_chunks(&mut self) {
        self.chunks.clear_idle();
    }

    pub(super) fn release_idle_write_roots(&mut self) {
        self.slab.release_idle_sends();
        self.chunks.clear_idle();
        if let Some(index) = &mut self.index {
            index.spare.release_send();
        }
    }

    /// A sending part with stream credit `max_data`, on a spare buffer.
    pub(super) fn new_send_part(&mut self, max_data: u64) -> SendPart {
        SendPart::with_buf(max_data, self.index.get_or_insert_default().spare.send())
    }

    /// Takes stream credit for a new local stream of type `d`: `false`
    /// when an established session has none left (the opener waits).
    pub(super) fn reserve_local(&mut self, d: usize, established: bool) -> bool {
        self.local_dirs[d].reserve(established)
    }

    /// Gives back the stream credit of a local stream of type `d` that
    /// never got an identifier; `true` when an opener waited for it.
    pub(super) fn unreserve_local(&mut self, d: usize) -> bool {
        self.local_dirs[d].reserved -= 1;
        self.take_waiting(d)
    }

    /// Holds a new local stream.
    pub(super) fn insert(&mut self, s: Stream) -> StreamKey {
        if let Some(r) = s.recv.as_ref().filter(|r| r.counts_open) {
            self.index.get_or_insert_default().local_recv_window += u128::from(r.window);
        }
        self.slab.insert(s)
    }

    /// Holds a new peer stream `s` with identifier `id`. Streams at or
    /// above a GOAWAY watermark already sent are rejected, never offered,
    /// whatever frame opened them; [`Self::take_reject`] hands them out.
    pub(super) fn insert_peer(&mut self, id: u64, d: usize, mut s: Stream) -> StreamKey {
        let reject = self.remote_dirs[d].above_goaway(stream::index(id));
        if reject {
            s.offer = Offer::Rejected;
        }
        let key = self.slab.insert(s);
        let index = self.index.get_or_insert_default();
        index.ids.insert(id, key);
        if reject {
            index
                .retirement
                .get_or_insert_default()
                .pending_rejects
                .push(key);
        }
        key
    }

    /// The next peer stream opened above a GOAWAY watermark, to reject.
    pub(super) fn take_reject(&mut self) -> Option<StreamKey> {
        self.index
            .as_mut()?
            .retirement
            .as_mut()?
            .pending_rejects
            .pop()
    }

    /// The index of the next peer stream of type `d` to open implicitly
    /// up to `index`, counted as opened.
    pub(super) fn open_peer_index(&mut self, d: usize, index: u64) -> Option<u64> {
        let r = &mut self.remote_dirs[d];
        if r.opened > index {
            return None;
        }
        r.opened += 1;
        Some(r.opened - 1)
    }

    /// Allocates the next identifier of a local stream's type
    /// (`client`: this endpoint is the initiator) and returns the stream
    /// with it.
    pub(super) fn assign_id(&mut self, key: StreamKey, client: bool) -> Option<&mut Stream> {
        let s = self.slab.get_mut(key)?;
        let ld = &mut self.local_dirs[di(s.dir)];
        let id = stream::make_id(ld.next_index, s.dir, client);
        ld.next_index += 1;
        s.id = Some(id);
        self.index.get_or_insert_default().ids.insert(id, key);
        self.sync_waiting(key);
        self.slab.get_mut(key)
    }

    /// A local bidirectional stream's receiving part leaves `n_local` of
    /// the buffer cap once it is terminal, not
    /// when the stream is discarded.
    pub(super) fn settle_local_recv(&mut self, key: StreamKey) -> bool {
        if let Some(r) = self.recv_mut(key)
            && r.counts_open
            && r.state.is_terminal()
        {
            r.counts_open = false;
            let window = r.window;
            self.index.as_mut().expect("open stream").local_recv_window -= u128::from(window);
            return true;
        }
        false
    }

    /// Takes a stream out of the layer: out of the identifiers, the owed
    /// updates, the fair share and (eventually) the capacity waiters. The
    /// caller settles its credit and gives it to [`Self::recycle`].
    pub(super) fn remove(&mut self, key: StreamKey) -> Option<Stream> {
        let s = self.slab.remove(key)?;
        if s.recv.as_ref().is_some_and(|r| r.update_pending) {
            self.stream_updates -= 1;
        }
        if let Some(send) = &s.send {
            self.drop_holder(s.dir, send);
            if send.cold().capacity_wait.is_some() {
                // The stale key stays (a wake skips it); the list is
                // compacted once at least half of it may be stale:
                // amortized constant work per discarded stream.
                self.capacity_gone += 1;
                if self.capacity_gone * 2 >= self.capacity_waiters.len() {
                    let slab = &self.slab;
                    self.capacity_waiters.retain(|&k| {
                        slab.get(k)
                            .and_then(|s| s.send.as_ref())
                            .is_some_and(|s| s.cold().capacity_wait.is_some())
                    });
                    self.capacity_gone = 0;
                }
            }
        }
        if let Some(id) = s.id {
            let ids = &mut self.index.as_mut().expect("assigned stream identifier").ids;
            ids.remove(&id);
            ids.reclaim();
        }
        Some(s)
    }

    /// Keeps the buffers of a removed stream for the next ones; a local
    /// receiving part still open leaves `n_local`.
    pub(super) fn recycle(&mut self, s: Stream) {
        if let Some(r) = s.recv.as_ref().filter(|r| r.counts_open) {
            let window = r.window;
            self.index.as_mut().expect("open stream").local_recv_window -= u128::from(window);
        }
        let spare = &mut self.index.get_or_insert_default().spare;
        if let Some(send) = s.send {
            spare.put_send(send.buf);
        }
        if let Some(recv) = s.recv {
            debug_assert_eq!(recv.held(), 0);
        }
    }

    // ---- local streams -------------------------------------------------------

    /// Whether an opener of type `d` waited for credit; it waits no more.
    pub(super) fn take_waiting(&mut self, d: usize) -> bool {
        std::mem::replace(&mut self.local_dirs[d].waiting, false)
    }

    /// The peer's initial limits: `MAX_DATA` and `MAX_STREAMS` per type.
    pub(super) fn peer_limits(&mut self, max_data: u64, max_streams: [u64; 2]) {
        self.send_flow.max = max_data;
        for (d, max) in self.local_dirs.iter_mut().zip(max_streams) {
            d.peer_max = max;
        }
    }

    /// `MAX_STREAMS` raised the limit of type `d` to `max`; `false` when it
    /// did not.
    pub(super) fn raise_local(&mut self, d: usize, max: u64) -> bool {
        self.local_dirs[d].raise(max)
    }

    /// A local stream of type `d` waits for stream credit: `STREAMS_BLOCKED`
    /// is owed unless reported.
    pub(super) fn report_streams_blocked(&mut self, d: usize) {
        self.local_dirs[d].report_blocked();
    }

    /// The peer's GOAWAY watermark for type `d`: `true` when it lowered the
    /// minimum.
    pub(super) fn lower_goaway(&mut self, d: usize, watermark: u64) -> bool {
        self.local_dirs[d].goaway(watermark)
    }

    /// Pins a local stream's identifier: its opening frame goes out in
    /// identifier order (`write_openings`).
    pub(super) fn pin(&mut self, key: StreamKey) -> Option<()> {
        let s = self.slab.get_mut(key)?;
        s.pinned = true;
        s.open_pending = true;
        self.index.get_or_insert_default().pinned[di(s.dir)].push_back(key);
        Some(())
    }

    /// The pinned streams of type `d` whose opening frame is owed, in
    /// identifier order.
    pub(super) fn pinned(&self, d: usize) -> &VecDeque<StreamKey> {
        static EMPTY: VecDeque<StreamKey> = VecDeque::new();
        self.index.as_ref().map_or(&EMPTY, |index| &index.pinned[d])
    }

    /// Whether any type has a pinned stream whose opening frame is owed.
    pub(super) fn pinned_fronts(&self) -> impl Iterator<Item = StreamKey> + '_ {
        self.index
            .iter()
            .flat_map(|i| &i.pinned)
            .filter_map(|q| q.front().copied())
    }

    /// The first pinned stream of type `d` opened (or left): its control
    /// state set before the opening goes out now. `false` when the stream
    /// is gone.
    pub(super) fn unpin_first(&mut self, d: usize) -> bool {
        let Some(key) = self.index.as_mut().and_then(|i| i.pinned[d].pop_front()) else {
            return false;
        };
        let Some(s) = self.slab.get_mut(key) else {
            return false;
        };
        s.open_pending = false;
        self.queue_ctrl(key);
        true
    }

    /// A pinned stream of type `d` never opens.
    pub(super) fn unpin(&mut self, d: usize, key: StreamKey) {
        self.index.get_or_insert_default().pinned[d].retain(|&p| p != key);
    }

    // ---- peer streams --------------------------------------------------------

    pub(super) fn committed_peer_direction(&self, d: usize) -> u64 {
        let r = &self.remote_dirs[d];
        let issued = r.limit_sent.saturating_sub(r.discarded);
        if r.goaway_sent.is_some() || r.limit_sent == config::MAX_STREAM_CREDIT {
            return issued;
        }
        issued.max(r.initial).max(r.floor)
    }

    pub(super) fn peer_stream_growth(&mut self, d: usize, limit: u64) {
        let remote = &mut self.remote_dirs[d];
        if limit > remote.initial {
            remote.initial = limit;
            remote.update_pending = true;
        }
        if remote.activating() && remote.initial == remote.target {
            remote.stage = RemoteStage::Active;
            remote.floor = remote.target;
        }
    }

    /// The application asks for a peer stream of type `d` for the first
    /// time: staged credit is granted (when `grant`) and no longer staged.
    pub(super) fn unstage(&mut self, d: usize, grant: bool) {
        let r = &mut self.remote_dirs[d];
        debug_assert!(r.staged());
        r.stage = RemoteStage::Active;
        if grant {
            if r.initial < r.floor {
                r.initial = r.floor;
                r.update_pending = true;
            }
            if r.initial < r.target {
                r.stage = RemoteStage::Funding;
            }
        }
    }

    /// The next queued peer stream of type `d`, accepted.
    pub(super) fn accept(&mut self, d: usize) -> Option<StreamKey> {
        while let Some(key) = self.remote_dirs[d].accept.pop_front() {
            if let Some(s) = self.slab.get_mut(key)
                && s.offer == Offer::Queued
            {
                s.offer = Offer::Accepted;
                return Some(key);
            }
        }
        None
    }

    /// Offers peer stream `key` once it is ready: at once without
    /// preambles (`preamble` false), else when its own preamble arrived,
    /// regardless of lower-numbered streams.
    /// A stream stopped before its preamble arrived is never offered.
    pub(super) fn offer(
        &mut self,
        key: StreamKey,
        preamble: bool,
        events: &mut VecDeque<CoreEvent>,
    ) {
        let Some(s) = self.slab.get_mut(key) else {
            return;
        };
        let Some(id) = s.id.filter(|_| s.offer == Offer::Pending) else {
            return;
        };
        let recv = s.recv.as_ref();
        if preamble && recv.is_none_or(|r| r.preamble_size().is_none()) {
            if recv.is_some_and(|r| r.cold().stopped.is_some()) {
                s.offer = Offer::Rejected;
            }
            return;
        }
        s.offer = Offer::Queued;
        let dir = s.dir;
        let r = &mut self.remote_dirs[di(dir)];
        r.offered = r.offered.max((id >> 2) + 1);
        let was_empty = r.accept.is_empty();
        r.accept.push_back(key);
        if was_empty {
            events.push_back(CoreEvent::StreamOpened(dir));
        }
    }

    /// Raises the concurrency of the peer's streams of type `d` to `n`.
    pub(in super::super) fn raise_remote(&mut self, d: usize, n: u64) {
        let r = &mut self.remote_dirs[d];
        if n <= r.target {
            return;
        }
        r.target = n;
        r.floor = n;
        if !r.staged() {
            r.initial = n;
            r.stage = RemoteStage::Active;
            r.update_pending = true;
        }
    }

    /// A peer stream of type `d` was discarded: its count returns to the
    /// peer with `MAX_STREAMS`, owed when `raise` (an
    /// endpoint that sent GOAWAY raises `MAX_STREAMS` no more).
    pub(super) fn count_discarded(&mut self, d: usize, raise: bool) {
        let r = &mut self.remote_dirs[d];
        r.discarded += 1;
        if raise {
            let live = r.opened - r.discarded;
            if !r.activating() && r.initial > r.floor && live < r.initial.div_ceil(2) {
                r.initial -= 1;
            }
            r.update_pending = true;
        }
    }

    /// `STREAMS_BLOCKED` from the peer at `limit` for type `d`, new.
    pub(super) fn remote_blocked(&mut self, d: usize, limit: u64) {
        self.remote_dirs[d].blocked_seen = Some(limit);
    }

    /// GOAWAY with watermark `watermark` for type `d` was written: the
    /// lowest one sent, and `MAX_STREAMS` is owed no more.
    pub(super) fn goaway_written(&mut self, d: usize, watermark: u64) {
        let r = &mut self.remote_dirs[d];
        r.goaway_sent = Some(r.goaway_sent.map_or(watermark, |c| c.min(watermark)));
        r.update_pending = false;
    }

    /// The watermark of the final GOAWAY for type `d`.
    pub(super) fn set_goaway_watermark(&mut self, d: usize, watermark: u64) {
        self.remote_dirs[d].goaway_sent = Some(watermark);
    }

    // ---- notifications -------------------------------------------------------

    /// Notes the writable event of a stream, once until it is polled.
    pub(super) fn notify_writable(&mut self, key: StreamKey, events: &mut VecDeque<CoreEvent>) {
        if let Some(s) = self.slab.get_mut(key)
            && !s.notified_writable
        {
            s.notified_writable = true;
            events.push_back(CoreEvent::StreamWritable(key));
        }
    }

    #[cfg(feature = "test-hooks")]
    pub(super) fn send_storage(&self) -> (usize, usize, usize) {
        ChunkPool::send_storage(&self.slab)
    }

    // ---- memory --------------------------------------------------------------

    /// Heap bytes held by the layer: the stream table and the streams'
    /// slots, the pools, the identifiers and the lists.
    pub(super) fn heap_bytes(&self) -> usize {
        let keys = self.send_waiters.capacity()
            + self.capacity_waiters.capacity()
            + self
                .remote_dirs
                .iter()
                .map(|d| d.accept.capacity())
                .sum::<usize>();
        self.slab.memory()
            + self.index.as_deref().map_or(0, StreamIndex::heap_bytes)
            + self.chunks.memory(&self.slab)
            + self.sched.heap_bytes()
            + self.wake_scratch.capacity() * size_of::<u32>()
            + keys * size_of::<StreamKey>()
    }
}

/// A ready stream and its turn among data of the same urgency.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReadyStream {
    pub(super) key: StreamKey,
    pub(super) turn: u64,
}

/// The sending parts with data to send, by urgency (8 levels), in round
/// robin within a level.
#[derive(Debug, Default)]
pub(crate) struct SendQueue {
    /// Allocated with the first part queued: a session that never sends
    /// holds none.
    levels: Option<Box<[VecDeque<ReadyStream>; 8]>>,
    len: usize,
    /// Issues turns in the shared stream and datagram send order.
    last_turn: u64,
    /// Turns served at strict priority since a lower level was last
    /// served (anti-starvation).
    turns: u32,
}

/// The levels of a queue that never held a part.
static NO_LEVELS: [VecDeque<ReadyStream>; 8] = [const { VecDeque::new() }; 8];

impl SendQueue {
    /// Queued parts, all levels.
    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The queue of urgency `u`.
    pub(super) fn level(&self, u: usize) -> &VecDeque<ReadyStream> {
        &self.levels()[u]
    }

    /// The queues, by urgency.
    pub(super) fn levels(&self) -> &[VecDeque<ReadyStream>; 8] {
        self.levels.as_deref().unwrap_or(&NO_LEVELS)
    }

    /// Every queued part, by urgency and queue order.
    pub(super) fn keys(&self) -> impl Iterator<Item = StreamKey> + '_ {
        self.levels().iter().flatten().map(|ready| ready.key)
    }

    /// Moves the part at index `i` of level `u` to the back of its level.
    fn move_back(&mut self, u: usize, i: usize, turn: u64) {
        if let Some(q) = self.levels.as_deref_mut().map(|l| &mut l[u])
            && let Some(mut ready) = q.remove(i)
        {
            ready.turn = turn;
            q.push_back(ready);
        }
    }

    /// The next part: strict priority by urgency, except that every 16th
    /// turn goes to the next non-empty lower level so that no level
    /// starves.
    fn pick(&mut self) -> Option<(usize, StreamKey)> {
        let all = self.levels.as_deref()?;
        let mut levels = (0..8).filter(|&u| !all[u].is_empty());
        let first = levels.next()?;
        self.turns += 1;
        let u = if self.turns >= 16 {
            self.turns = 0;
            levels.next().unwrap_or(first)
        } else {
            first
        };
        all[u].front().map(|ready| (u, ready.key))
    }

    /// Heap bytes held.
    fn heap_bytes(&self) -> usize {
        self.levels.as_ref().map_or(0, |l| {
            size_of::<[VecDeque<ReadyStream>; 8]>()
                + l.iter()
                    .map(|q| q.capacity() * size_of::<ReadyStream>())
                    .sum::<usize>()
        })
    }

    fn push(&mut self, u: usize, ready: ReadyStream) {
        self.levels.get_or_insert_with(Box::default)[u].push_back(ready);
        self.len += 1;
    }

    fn remove_at(&mut self, u: usize, i: usize) -> Option<StreamKey> {
        let queue = &mut self.levels.as_deref_mut()?[u];
        let k = queue.remove(i)?;
        queue.reclaim();
        self.len -= 1;
        Some(k.key)
    }
}

impl Streams {
    pub(super) fn next_send_turn(&mut self) -> u64 {
        self.sched.last_turn += 1;
        self.sched.last_turn
    }

    /// The scheduling queues.
    #[inline]
    pub(super) fn queue(&self) -> &SendQueue {
        &self.sched
    }

    /// Every queued part waits for session credit.
    #[inline]
    pub(super) fn session_stalled(&self) -> bool {
        self.session_stalled
    }

    /// Stream data is queued, and not all of it waits for session credit.
    #[inline]
    pub(super) fn data_waiting(&self) -> bool {
        !self.sched.is_empty() && !self.session_stalled
    }

    /// The next part to serve (see [`SendQueue::pick`]), left queued.
    #[inline]
    pub(super) fn pick(&mut self) -> Option<(usize, StreamKey)> {
        self.sched.pick()
    }

    /// Moves the part at index `i` of level `u` to the back of its level.
    #[inline]
    pub(super) fn move_back(&mut self, u: usize, i: usize) {
        let turn = self.next_send_turn();
        self.sched.move_back(u, i, turn);
    }

    /// Queues the sending part of `key` at urgency `u` (it has something
    /// to send and is not queued).
    pub(super) fn enqueue(&mut self, key: StreamKey, u: u8) {
        let turn = self.next_send_turn();
        let Some(send) = self.slab.get_mut(key).and_then(|s| s.send.as_mut()) else {
            debug_assert!(false, "only a sending part is queued");
            return;
        };
        debug_assert!(send.queued.is_none());
        send.queued = Some(u);
        self.sched.push(usize::from(u), ReadyStream { key, turn });
        self.session_stalled = false;
    }

    /// Takes the part at index `i` of level `u` out of the queue.
    pub(super) fn dequeue_at(&mut self, u: usize, i: usize) -> Option<StreamKey> {
        let key = self.sched.remove_at(u, i)?;
        self.clear_queued(key);
        Some(key)
    }

    /// Takes `key` out of level `u`, wherever it is in it.
    pub(super) fn dequeue(&mut self, u: usize, key: StreamKey) {
        let at = self
            .sched
            .level(u)
            .iter()
            .position(|ready| ready.key == key);
        debug_assert!(at.is_some(), "a queued part is in the level it names");
        if let Some(i) = at {
            self.sched.remove_at(u, i);
        }
        self.clear_queued(key);
    }

    /// Queues a stream for its control frames.
    pub(super) fn queue_ctrl(&mut self, key: StreamKey) {
        if let Some(s) = self.slab.get_mut(key)
            && !s.ctrl_queued
        {
            s.ctrl_queued = true;
            self.index.get_or_insert_default().ctrl.push_back(key);
        }
    }

    /// Takes the next stream with control frames to send.
    pub(super) fn pop_ctrl(&mut self) -> Option<StreamKey> {
        let key = self.index.as_mut()?.ctrl.pop_front()?;
        if let Some(s) = self.slab.get_mut(key) {
            s.ctrl_queued = false;
        }
        Some(key)
    }

    /// Puts a stream whose control frames did not fit back first.
    pub(super) fn requeue_ctrl(&mut self, key: StreamKey) {
        if let Some(s) = self.slab.get_mut(key)
            && !s.ctrl_queued
        {
            s.ctrl_queued = true;
            self.index.get_or_insert_default().ctrl.push_front(key);
        }
    }

    /// Some stream has control frames to send.
    pub(super) fn ctrl_pending(&self) -> bool {
        self.index.as_ref().is_some_and(|i| !i.ctrl.is_empty())
    }

    /// Every queued part waits for session credit, when any is queued.
    pub(super) fn stall_if_queued(&mut self) {
        self.session_stalled = !self.sched.is_empty();
    }

    fn clear_queued(&mut self, key: StreamKey) {
        if let Some(send) = self.slab.get_mut(key).and_then(|s| s.send.as_mut()) {
            send.queued = None;
        }
    }
}

impl Drop for Streams {
    fn drop(&mut self) {
        if let Some(domain) = &self.chunks.domain {
            domain.update(|g| {
                g.outstanding_credit -= self.recv_flow.unbacked_credit();
                g.recv_buffered -= self.recv_flow.buffered;
                g.send_buffered -= self.send_flow.buffered;
                g.preamble_unsent -= self.send_flow.preamble_unsent;
                g.flight_bytes -= self.send_flow.flight.0;
                g.retained -= self.send_flow.flight.1;
                g.preamble_in_flight = g.flight_bytes - g.retained;
            });
        }
    }
}
