//! The sending side of a packet stream in the
//! core: the per-stream budget shared by the stream's queued datagrams and
//! capsules, the stream's FIFO capsule queue, and the send counters.
//!
//! A capsule enters the queue from a try write (evictable) or a blocking
//! write (kept until committed or withdrawn by its caller). A capsule
//! commits once its first prefix enters the ordered stream. The remaining
//! bytes stay in the same paid root and advance as logical room returns.
//! Only uncommitted try entries can be evicted, oldest first.

use std::collections::VecDeque;
use std::time::Instant;

#[cfg(all(feature = "tokio", not(loom)))]
use bytes::Bytes;

use super::datagram::QueueCharge;
use super::stream::StreamKey;
use super::{Chunk, DatagramDrop, DatagramError, SessionCore, StreamError};
#[cfg(all(feature = "tokio", not(loom)))]
use crate::proto::capsule;
use crate::proto::memory::Funds;
use crate::util::usize_sat;

/// A queued capsule: its header and payload in one backing.
#[derive(Debug)]
struct QueuedCapsule {
    /// Admission order, shared with the stream's queued datagrams.
    tag: u64,
    data: Chunk,
    payload: usize,
    deadline: Option<Instant>,
    /// The waiting call of a blocking write, which is never evicted.
    blocking: Option<u64>,
}

/// The fixed cost of an entry held for sending, whatever form it has,
/// against the byte bounds.
pub(super) const ENTRY_COST: usize = {
    let (datagram, capsule, copy) = (
        size_of::<super::OutDatagram>(),
        size_of::<QueuedCapsule>(),
        size_of::<super::datagram::DatagramReplica>(),
    );
    let larger = if datagram > capsule {
        datagram
    } else {
        capsule
    };
    if larger > copy { larger } else { copy }
};

/// How a blocking write's capsule left the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CapsuleOutcome {
    /// Committed to the ordered byte stream.
    Committed,
    /// Removed before its commit: expired, or the stream or session ended.
    Removed(PacketSendError),
}

/// Why a queued capsule was not committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PacketSendError {
    Datagram(DatagramError),
    Stream(StreamError),
}

/// The send counters of one packet stream, in the core.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PacketSendCounts {
    pub(crate) sent_datagrams: u64,
    pub(crate) sent_capsules: u64,
    pub(crate) dropped_too_large: u64,
    pub(crate) dropped_limited: u64,
    pub(crate) queued_capsules: u64,
    pub(crate) dropped_overflow: u64,
    pub(crate) dropped_deadline: u64,
    pub(crate) dropped_closed: u64,
    /// Gauge: queued capsule payload plus committed payload not yet sent.
    pub(crate) pending_capsule_bytes: u64,
}

/// A packet stream's sending state in the core.
#[derive(Debug, Default)]
pub(crate) struct PacketSend {
    queue: VecDeque<QueuedCapsule>,
    /// Already committed to the FIFO, awaiting logical stream room.
    suffix: Option<Chunk>,
    /// Payload bytes in `queue`.
    queued: usize,
    /// Committed capsules not yet entirely sent: the application offset of
    /// their end and their payload.
    committed: VecDeque<(u64, usize)>,
    /// The encoded size of the stream's largest capsule.
    largest: usize,
    #[cfg(all(feature = "tokio", not(loom)))]
    next_wait: u64,
    outcomes: Vec<(u64, CapsuleOutcome)>,
    counts: PacketSendCounts,
}

/// How the core took a packet.
#[cfg(all(feature = "tokio", not(loom)))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PacketSent {
    Datagram,
    /// Committed to the ordered byte stream.
    Capsule,
    /// Queued as an evictable try entry.
    CapsuleQueued,
    /// Queued for a blocking write, which waits for the outcome `id` until
    /// the packet's `deadline`.
    Waiting {
        id: u64,
        deadline: Option<Instant>,
    },
}

/// The encoded size of the largest capsule with a payload of `max_packet`.
#[cfg(all(feature = "tokio", not(loom)))]
fn largest_capsule(max_packet: usize) -> usize {
    let mut h = [0; capsule::MAX_HEADER];
    capsule::datagram_header(crate::proto::varint::MAX, max_packet, &mut h) + max_packet
}

impl PacketSend {
    fn unsent(&self) -> usize {
        self.committed.iter().map(|&(_, n)| n).sum()
    }

    fn remove(&mut self, i: usize) -> QueuedCapsule {
        let e = self.queue.remove(i).expect("queued capsule");
        self.queued -= e.payload;
        e
    }
}

impl SessionCore {
    fn packet_send(&self, key: StreamKey) -> Option<&PacketSend> {
        self.streams.datagrams(key)?.packet.as_deref()
    }

    fn packet_send_mut(&mut self, key: StreamKey) -> Option<&mut PacketSend> {
        self.streams
            .datagram_slot(key)?
            .as_deref_mut()?
            .packet
            .as_deref_mut()
    }

    fn packet_send_or_insert(&mut self, key: StreamKey) -> &mut PacketSend {
        self.streams
            .get_mut(key)
            .expect("checked stream")
            .datagrams_mut()
            .packet
            .get_or_insert_default()
    }

    /// The stream's send counters; `None` once the stream is gone.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn packet_send_counts(&mut self, key: StreamKey) -> PacketSendCounts {
        let Some(p) = self.packet_send_mut(key) else {
            return PacketSendCounts::default();
        };
        let unsent = p.unsent();
        let mut counts = p.counts;
        counts.pending_capsule_bytes = (p.queued + unsent) as u64;
        counts
    }

    pub(crate) fn count_packet(&mut self, key: StreamKey, f: impl FnOnce(&mut PacketSendCounts)) {
        if self.streams.get(key).is_some() {
            f(&mut self.packet_send_or_insert(key).counts);
        }
    }

    fn app_bytes_sent(&self, key: StreamKey) -> u64 {
        self.streams
            .get(key)
            .and_then(|s| s.send.as_ref())
            .map_or(u64::MAX, |send| send.offset.saturating_sub(send.base))
    }

    /// The stream's send charge: its queued and native in-flight datagrams,
    /// queued capsules, and committed capsules not sent yet, one item each.
    pub(super) fn stream_send_charge(&mut self, key: StreamKey) -> QueueCharge {
        let id = self.streams.get(key).and_then(|s| s.id);
        let datagrams = id.map_or(QueueCharge::EMPTY, |id| self.dgram().send.stream_charge(id));
        datagrams.join(self.capsule_charge(key, true))
    }

    /// The charge of the stream's capsules, optionally without the queued
    /// ones that can be evicted.
    fn capsule_charge(&self, key: StreamKey, evictable: bool) -> QueueCharge {
        let mut charge = QueueCharge::EMPTY;
        if let Some(p) = self.packet_send(key) {
            p.committed.iter().for_each(|&(_, n)| charge.add(n));
            p.queue
                .iter()
                .filter(|e| evictable || e.blocking.is_some())
                .for_each(|e| charge.add(e.payload));
        }
        charge
    }

    /// Retire the global charge at the same handoff as the stream bytes.
    pub(super) fn retire_capsules(&mut self, key: StreamKey) {
        if self.dgram().capsules.items == 0 {
            return;
        }
        let sent = self.app_bytes_sent(key);
        let full = self.datagram_queue_full();
        while let Some(p) = self.packet_send_mut(key)
            && p.committed.front().is_some_and(|&(end, _)| end <= sent)
        {
            let (_, payload) = p.committed.pop_front().unwrap();
            self.dgram_mut().capsule_remove(1, payload, 0);
        }
        if self
            .packet_send(key)
            .is_some_and(|p| p.queue.is_empty() && p.committed.is_empty())
        {
            self.unlist_capsule_stream(key);
        }
        self.datagram_room_returned(full);
    }

    /// Whether `held` is within the session's or the stream's send bounds.
    pub(super) fn packets_within(&self, scope: Option<StreamKey>, held: QueueCharge) -> bool {
        let bounds = &self.config.datagram;
        if scope.is_some() {
            held.within(bounds.stream_queue, self.config.stream_bytes_bound())
        } else {
            held.within(bounds.send_queue, Some(bounds.send_bytes.get()))
        }
    }

    /// Whether a packet of `len` bytes fits beside `held`.
    pub(super) fn packet_fits(
        &self,
        scope: Option<StreamKey>,
        mut held: QueueCharge,
        len: usize,
    ) -> bool {
        held.add(len);
        self.packets_within(scope, held)
    }

    /// Check protected entries before deciding on any eviction.
    pub(super) fn packet_admissible(&self, key: Option<StreamKey>, len: usize) -> bool {
        let d = self.dgram();
        let evictable = d
            .capsule_streams
            .iter()
            .fold(QueueCharge::EMPTY, |sum, &k| {
                let all = self.capsule_charge(k, true);
                sum.join(all.less(self.capsule_charge(k, false)))
            });
        let held = d.send.protected().join(d.fixed_charge()).less(evictable);
        if !self.packet_fits(None, held, len) {
            return false;
        }
        key.is_none_or(|k| {
            let native = self
                .streams
                .get(k)
                .and_then(|s| s.id)
                .map_or(QueueCharge::EMPTY, |id| d.send.protected_flow(Some(id)));
            self.packet_fits(key, native.join(self.capsule_charge(k, false)), len)
        })
    }

    #[cfg(any(test, all(feature = "tokio", not(loom))))]
    pub(super) fn make_packet_room(
        &mut self,
        key: Option<StreamKey>,
        len: usize,
        packet_stream: bool,
    ) -> bool {
        if !packet_stream && !self.packet_admissible(key, len) {
            return false;
        }
        self.evict_for_packet(key, len);
        true
    }

    /// Evicts the oldest queued entries of the stream and then of the session
    /// for a packet. Waiting copies leave in [`Self::evict_copies`].
    pub(super) fn evict_for_packet(&mut self, key: Option<StreamKey>, len: usize) {
        for scope in key.map(Some).into_iter().chain([None]) {
            loop {
                let d = self.dgram();
                let held = match scope {
                    Some(k) => self.stream_send_charge(k),
                    None => d.firm_charge(),
                };
                let pending = match scope {
                    None => self.dgram().send.replacements(None),
                    Some(k) => self
                        .streams
                        .get(k)
                        .and_then(|s| s.id)
                        .map(|id| self.dgram().send.replacements(Some(id)))
                        .unwrap_or_default(),
                };
                if self.packet_fits(scope, held.less(pending), len) {
                    break;
                }
                let d = self.dgram();
                let datagram = if let Some(k) = scope {
                    self.streams
                        .get(k)
                        .and_then(|s| s.id)
                        .and_then(|id| d.send.oldest_of(id))
                } else {
                    d.send
                        .iter()
                        .enumerate()
                        .map(|(i, p)| (i, p.tag))
                        .reduce(|a, b| if tag_before(a.1, b.1) { a } else { b })
                };
                let capsule = d
                    .capsule_streams
                    .iter()
                    .filter(|&&k| scope.is_none_or(|s| s == k))
                    .filter_map(|&k| {
                        let p = self.packet_send(k)?;
                        let i = p.queue.iter().position(|e| e.blocking.is_none())?;
                        Some((k, i, p.queue[i].tag))
                    })
                    .reduce(|a, b| if tag_before(a.2, b.2) { a } else { b });
                if let Some((k, i, tag)) = capsule
                    && datagram.is_none_or(|(_, other)| tag_before(tag, other))
                {
                    self.drop_capsule(k, i, DatagramDrop::QueueOverflow);
                } else if let Some((i, _)) = datagram {
                    let old = self
                        .remove_send_datagram(i, crate::shaping::RuntimeReason::Cancelled)
                        .unwrap();
                    self.count_datagram_drop(DatagramDrop::QueueOverflow, 1);
                    if let Some((id, _)) = old.flow
                        && let Some(k) = self.streams.key_of(id)
                    {
                        self.count_packet(k, |c| c.dropped_overflow += 1);
                    }
                    self.constrain_native_flows();
                } else {
                    debug_assert!(key.is_some(), "session admission checked protected entries");
                    break;
                }
            }
        }
    }

    /// Removes the queued try capsule `i` and counts its drop.
    fn drop_capsule(&mut self, key: StreamKey, i: usize, reason: DatagramDrop) {
        let Some(p) = self.packet_send_mut(key) else {
            return;
        };
        let e = p.remove(i);
        debug_assert!(e.blocking.is_none());
        match reason {
            DatagramDrop::QueueOverflow => p.counts.dropped_overflow += 1,
            DatagramDrop::Deadline => p.counts.dropped_deadline += 1,
            _ => p.counts.dropped_closed += 1,
        }
        let d = self.dgram_mut();
        d.capsule_remove(1, e.payload, e.data.backing_capacity());
        d.stats.capsules_dropped_send.count(reason, 1);
    }

    /// Queues a capsule on a packet stream: whole, after the stream's
    /// earlier capsules, evicting older entries to fit the stream's budget.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn queue_capsule(
        &mut self,
        key: StreamKey,
        context: u64,
        payload: &Bytes,
        deadline: Option<Instant>,
        (max_packet, blocking, plan): (usize, bool, &mut crate::proto::memory::WritePlan),
    ) -> Result<PacketSent, DatagramError> {
        self.writable_part(key)
            .map_err(|_| DatagramError::ClosedStream)?;

        let mut header = [0; capsule::MAX_HEADER];
        let width = capsule::datagram_header(context, payload.len(), &mut header);
        let data = self.packet_storage(&header[..width], payload, plan)?;
        if !self.make_packet_room(Some(key), payload.len(), true) {
            self.dgram_mut().stats.capsules_dropped_send.queue_overflow += 1;
            self.count_packet(key, |c| c.dropped_overflow += 1);
            return Err(DatagramError::Dropped(DatagramDrop::QueueOverflow));
        }
        self.evict_copies(payload.len());
        let tag = self.dgram_mut().send.next_admission();
        let d = self.dgram_mut();
        d.capsules.add(payload.len());
        d.capsule_bytes += data.backing_capacity();
        if let Some(domain) = &d.send.ledger {
            domain.packet_change(true, 1, payload.len(), data.backing_capacity());
        }
        if !d.capsule_streams.contains(&key) {
            d.capsule_streams.push(key);
        }
        let p = self.packet_send_or_insert(key);
        p.largest = p.largest.max(largest_capsule(max_packet)).max(data.len());
        let wait = blocking.then(|| {
            p.next_wait += 1;
            p.next_wait
        });
        p.queued += payload.len();
        p.queue.push_back(QueuedCapsule {
            tag,
            data,
            payload: payload.len(),
            deadline,
            blocking: wait,
        });
        if !blocking {
            p.counts.queued_capsules += 1;
        }
        self.dispatch_capsules(key);
        let p = self.packet_send_mut(key).expect("queued capsule");
        Ok(match wait {
            Some(id) => {
                let committed = p
                    .outcomes
                    .iter()
                    .position(|(w, o)| *w == id && *o == CapsuleOutcome::Committed);
                match committed {
                    Some(i) => {
                        p.outcomes.swap_remove(i);
                        PacketSent::Capsule
                    }
                    None => PacketSent::Waiting { id, deadline },
                }
            }
            None if p.queue.iter().any(|e| e.tag == tag) => PacketSent::CapsuleQueued,
            None => {
                // Committed at once: not a queued capsule after all.
                p.counts.queued_capsules -= 1;
                PacketSent::Capsule
            }
        })
    }

    /// Sends a packet on a packet stream in one owner turn: as a datagram
    /// (with the limiter's verdict `allowed`) or as a queued capsule,
    /// counting the outcome on the stream.
    #[cfg(all(feature = "tokio", not(loom)))]
    #[allow(clippy::too_many_arguments, reason = "one owner turn of a packet send")]
    pub(crate) fn send_stream_packet(
        &mut self,
        flow: (StreamKey, u64),
        data: Bytes,
        options: impl super::datagram::PacketSettings,
        policy: super::SendPolicy,
        allowed: bool,
        now: Instant,
        shape: (usize, bool, &mut crate::proto::memory::WritePlan),
    ) -> Result<PacketSent, DatagramError> {
        let result = self
            .prepare_stream_packet(flow, data.len(), options, policy, now)
            .and_then(|(options, representation)| match representation {
                super::PacketRepresentation::Capsule => {
                    self.queue_capsule(flow.0, flow.1, &data, options.deadline, shape)
                }
                super::PacketRepresentation::Datagram { stream_id, context } => self
                    .queue_stream_packet(
                        flow.0,
                        (stream_id, context),
                        data,
                        options,
                        allowed,
                        shape.2,
                    )
                    .map(|()| PacketSent::Datagram),
            });
        self.count_packet_result(flow.0, &result);
        result
    }

    /// Counts a packet send's outcome on its stream.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn count_packet_result(
        &mut self,
        key: StreamKey,
        result: &Result<PacketSent, DatagramError>,
    ) {
        match result {
            Ok(PacketSent::Datagram) => self.count_packet(key, |c| c.sent_datagrams += 1),
            Err(DatagramError::TooLarge { .. }) => {
                self.count_packet(key, |c| c.dropped_too_large += 1);
            }
            Err(DatagramError::Dropped(DatagramDrop::Limiter)) => {
                self.count_packet(key, |c| c.dropped_limited += 1);
            }
            _ => {}
        }
    }

    /// The outcome of the blocking write `id`, once it left the queue.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn capsule_outcome(&mut self, key: StreamKey, id: u64) -> Option<CapsuleOutcome> {
        self.dispatch_capsules(key);
        let Some(p) = self.packet_send_mut(key) else {
            return Some(CapsuleOutcome::Removed(PacketSendError::Stream(
                StreamError::ClosedLocally,
            )));
        };
        let i = p.outcomes.iter().position(|&(w, _)| w == id)?;
        Some(p.outcomes.swap_remove(i).1)
    }

    /// Withdraws the blocking write `id` (cancelled or expired): `true`
    /// when it was still queued and now never will be sent.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn withdraw_capsule(&mut self, key: StreamKey, id: u64, expired: bool) -> bool {
        let Some(p) = self.packet_send_mut(key) else {
            return false;
        };
        if let Some(i) = p.outcomes.iter().position(|&(w, _)| w == id) {
            p.outcomes.swap_remove(i);
            return false;
        }
        let Some(i) = p.queue.iter().position(|e| e.blocking == Some(id)) else {
            return false;
        };
        let e = p.remove(i);
        if expired {
            p.counts.dropped_deadline += 1;
        }
        let d = self.dgram_mut();
        d.capsule_remove(1, e.payload, e.data.backing_capacity());
        if expired {
            d.stats
                .capsules_dropped_send
                .count(DatagramDrop::Deadline, 1);
        }
        // The head may have changed.
        self.dispatch_capsules(key);
        true
    }

    pub(super) fn capsule_pending(&self, key: StreamKey) -> bool {
        self.packet_send(key).is_some_and(|p| p.suffix.is_some())
    }

    // The packet already pays for the root. Only the next segment and
    // the logical prefix need admission. The suffix stays irrevocable.
    fn stage_capsule(&mut self, key: StreamKey, data: &mut Chunk, room: u64) -> bool {
        let room = usize_sat(room).min(data.len());
        if room == 0 {
            self.wait_writable(key);
            return false;
        }
        let epoch = self.current_budget_epoch();
        let mut need = self
            .streams
            .send(key)
            .expect("live sender")
            .buf
            .push_peak(0);
        let (mut settled, mut drawn) = (true, 0);
        if let Some(domain) = self.write_domain() {
            settled = domain.own_settled();
            drawn = domain.own_drawn();
        }
        let within = usize_sat(self.stream_credit(key)).min(room);
        let ahead = if settled { room } else { 0 };
        for (n, source) in [(ahead, Funds::Shared), (within, Funds::Own)] {
            if n == 0 {
                continue;
            }
            let mut prefix = data.slice(..n);
            if self.streams.write_bytes(key, &mut prefix, source) == Some(true) {
                bytes::Buf::advance(data, n);
                self.wrote(key, n, !data.is_empty());
                return true;
            }
        }
        let source = if within == 0 {
            need += drawn;
            Funds::Shared
        } else {
            Funds::Own
        };
        self.wait_for_write_memory(key, epoch, (need, source), true);
        false
    }

    fn stage_suffix(&mut self, key: StreamKey) -> bool {
        let Some(mut data) = self.packet_send_mut(key).and_then(|p| p.suffix.take()) else {
            return true;
        };
        let room = self.send_room(key);
        self.stage_capsule(key, &mut data, room);
        if !data.is_empty() {
            self.packet_send_mut(key).unwrap().suffix = Some(data);
            return false;
        }
        if let Some(send) = self.streams.send_mut(key)
            && send.outcome == Some(super::stream::SendOutcome::Finished)
        {
            send.fin = true;
            self.schedule(key);
        }
        true
    }

    /// Moves the stream's queue heads into its send buffer while they may
    /// go, or empties the queue once the stream can no longer be written.
    pub(super) fn dispatch_capsules(&mut self, key: StreamKey) {
        if !self.stage_suffix(key) {
            return;
        }
        loop {
            let Some(p) = self.packet_send(key) else {
                return;
            };
            let Some(head) = p.queue.front() else {
                if p.committed.is_empty() {
                    self.unlist_capsule_stream(key);
                }
                return;
            };
            if let Err(e) = self.writable_part(key) {
                self.close_capsules(key, &e);
                return;
            }
            let (len, payload, deadline, blocking) =
                (head.data.len(), head.payload, head.deadline, head.blocking);
            if deadline.is_some_and(|at| at <= self.now) {
                let p = self.packet_send_mut(key).expect("queued capsule");
                let e = p.remove(0);
                let capacity = e.data.backing_capacity();
                p.counts.dropped_deadline += 1;
                if let Some(id) = blocking {
                    p.outcomes.push((
                        id,
                        CapsuleOutcome::Removed(PacketSendError::Datagram(DatagramError::Dropped(
                            DatagramDrop::Deadline,
                        ))),
                    ));
                }
                let d = self.dgram_mut();
                d.capsule_remove(1, payload, capacity);
                d.stats
                    .capsules_dropped_send
                    .count(DatagramDrop::Deadline, 1);
                continue;
            }
            let send = self.writable_part(key).expect("checked above");
            let unsent = send.buf.len() + send.preamble_left as u64;
            let largest = p.largest as u64;
            let room = self.send_room(key);
            if unsent != 0 && (unsent + len as u64 > largest || room < len as u64) {
                let written = send.written;
                self.wait_writable(key);
                self.streams
                    .send_mut(key)
                    .unwrap()
                    .wait_sent_through(written);
                return;
            }
            let end = send.written + len as u64;
            let mut e = self.packet_send_mut(key).unwrap().remove(0);
            let capacity = e.data.backing_capacity();
            if !self.stage_capsule(key, &mut e.data, room) {
                let p = self.packet_send_mut(key).unwrap();
                p.queued += e.payload;
                p.queue.push_front(e);
                return;
            }
            let partial = !e.data.is_empty();
            let p = self.packet_send_mut(key).unwrap();
            if partial {
                p.suffix = Some(e.data);
            }
            p.committed.push_back((end, payload));
            p.counts.sent_capsules += 1;
            if let Some(id) = blocking {
                p.outcomes.push((id, CapsuleOutcome::Committed));
            }
            let d = self.dgram_mut();
            d.capsule_remove(0, 0, capacity);
            d.stats.capsules_sent += 1;
            d.stats.capsule_bytes_sent += payload as u64;
            if partial {
                return;
            }
        }
    }

    /// The stream can no longer be written: its queued try capsules are
    /// dropped as a closed Flow, and its blocking writes fail with `error`.
    pub(crate) fn close_capsules(&mut self, key: StreamKey, error: &StreamError) {
        let Some(p) = self.packet_send_mut(key) else {
            return;
        };
        let mut dropped = 0;
        let mut items = p.queue.len();
        let mut bytes = p.queued;
        let mut freed = 0;
        let mut waiting = false;
        for e in std::mem::take(&mut p.queue) {
            freed += e.data.backing_capacity();
            match e.blocking {
                Some(id) => {
                    waiting = true;
                    p.outcomes.push((
                        id,
                        CapsuleOutcome::Removed(PacketSendError::Stream(error.clone())),
                    ));
                }
                None => dropped += 1,
            }
        }
        p.queued = 0;
        p.counts.dropped_closed += dropped;
        let discarded = self.lost().is_some()
            || self
                .streams
                .get(key)
                .and_then(|s| s.send.as_ref())
                .is_none_or(|send| {
                    matches!(
                        send.outcome,
                        Some(
                            super::stream::SendOutcome::Reset
                                | super::stream::SendOutcome::Stopped(_)
                        )
                    )
                });
        let p = self.packet_send_mut(key).expect("checked above");
        if discarded {
            // The committed bytes left with the buffer.
            items += p.committed.len();
            bytes += p.unsent();
            p.committed.clear();
            p.suffix = None;
        }
        let d = self.dgram_mut();
        d.capsule_remove(items, bytes, freed);
        d.stats
            .capsules_dropped_send
            .count(DatagramDrop::FlowClosed, dropped);
        if self.packet_send(key).is_none_or(|p| p.committed.is_empty()) {
            self.unlist_capsule_stream(key);
        }
        if waiting {
            self.notify_writable(key);
        }
    }

    fn unlist_capsule_stream(&mut self, key: StreamKey) {
        if let Some(d) = self.dgram.as_deref_mut()
            && let Some(i) = d.capsule_streams.iter().position(|&k| k == key)
        {
            d.capsule_streams.swap_remove(i);
        }
    }

    /// Ends every capsule queue once the session is lost.
    pub(super) fn close_all_capsules(&mut self) {
        let Some(e) = self.lost() else {
            return;
        };
        let keys = std::mem::take(&mut self.dgram_mut().capsule_streams);
        for key in keys {
            self.close_capsules(key, &StreamError::SessionLost(e.clone()));
        }
    }
}

/// Whether admission tag `a` precedes `b` (tags wrap).
pub(super) fn tag_before(a: u64, b: u64) -> bool {
    b.wrapping_sub(a).cast_signed() > 0
}

impl super::DatagramState {
    fn capsule_remove(&mut self, items: usize, bytes: usize, capacity: usize) {
        self.capsules.items -= items;
        self.capsules.bytes -= bytes;
        super::debit(&mut self.capsule_bytes, capacity);
        if let Some(domain) = &self.send.ledger {
            domain.packet_change(false, items, bytes, capacity);
        }
    }
}

impl Drop for super::DatagramState {
    fn drop(&mut self) {
        self.capsule_remove(self.capsules.items, self.capsules.bytes, self.capsule_bytes);
    }
}
