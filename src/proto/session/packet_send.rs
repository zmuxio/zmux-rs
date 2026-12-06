//! The sending side of a packet stream (EXTENSIONS.md Section 12) in the
//! core: the per-stream budget shared by the stream's queued datagrams and
//! capsules, the stream's FIFO capsule queue, and the send counters.
//!
//! A capsule enters the queue from a try write (evictable) or a blocking
//! write (kept until committed or withdrawn by its caller). The head moves
//! whole into the stream's send buffer when nothing committed is unsent,
//! or when what is unsent plus the head stays within one largest capsule
//! and the buffer has room for it. The bytes the buffer holds unsent are
//! therefore at most about one capsule, and the rest of the backlog is
//! evictable, oldest first.

use std::collections::VecDeque;
use std::time::Instant;

#[cfg(all(feature = "tokio", not(loom)))]
use bytes::Bytes;

use super::stream::StreamKey;
use super::{Chunk, DatagramDrop, DatagramError, SessionCore, StreamError};
#[cfg(all(feature = "tokio", not(loom)))]
use crate::proto::capsule;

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

/// How a blocking write's capsule left the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CapsuleOutcome {
    /// Committed whole to the send buffer.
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
    /// Committed whole to the send buffer.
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
    /// Committed payload not yet sent, after retiring what `sent`
    /// application bytes cover.
    fn retire(&mut self, sent: u64) -> usize {
        while self.committed.front().is_some_and(|&(end, _)| end <= sent) {
            self.committed.pop_front();
        }
        self.committed.iter().map(|&(_, n)| n).sum()
    }

    fn remove(&mut self, i: usize) -> QueuedCapsule {
        let e = self.queue.remove(i).expect("queued capsule");
        self.queued -= e.payload;
        e
    }
}

impl SessionCore {
    /// The per-stream, per-direction byte budget, `None` for unbounded.
    pub(super) fn stream_datagram_budget(&self) -> Option<usize> {
        self.config.stream_bytes_bound()
    }

    fn packet_send(&self, key: StreamKey) -> Option<&PacketSend> {
        self.streams
            .get(key)?
            .datagrams
            .as_deref()?
            .packet
            .as_deref()
    }

    fn packet_send_mut(&mut self, key: StreamKey) -> Option<&mut PacketSend> {
        self.streams
            .get_mut(key)?
            .datagrams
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
        let sent = self.app_bytes_sent(key);
        let Some(p) = self.packet_send_mut(key) else {
            return PacketSendCounts::default();
        };
        let unsent = p.retire(sent);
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

    /// The stream's send charge: items and payload bytes of its queued and
    /// native in-flight datagrams, queued capsules, and committed capsules
    /// not sent yet, one item each.
    pub(super) fn stream_send_charge(&mut self, key: StreamKey) -> (usize, usize) {
        let id = self.streams.get(key).and_then(|s| s.id);
        let (mut items, mut bytes) = id.map_or((0, 0), |id| self.dgram().send.stream_charge(id));
        let sent = self.app_bytes_sent(key);
        if let Some(p) = self.packet_send_mut(key) {
            let unsent = p.retire(sent);
            items += p.queue.len() + p.committed.len();
            bytes += p.queued + unsent;
        }
        (items, bytes)
    }

    /// Evicts the stream's oldest evictable entries, queued datagrams and
    /// try capsules in admission order, until `len` more payload bytes and
    /// one more item fit the stream's budget, or nothing evictable is left.
    pub(super) fn make_stream_room(&mut self, key: StreamKey, len: usize) {
        let budget = self.stream_datagram_budget();
        let slots = self.config.stream_queue_bound();
        let id = self.streams.get(key).and_then(|s| s.id);
        let mut evicted_datagrams = false;
        loop {
            let (items, bytes) = self.stream_send_charge(key);
            if slots.is_none_or(|slots| items < slots)
                && budget.is_none_or(|b| bytes.saturating_add(len) <= b)
            {
                break;
            }
            let datagram = id.and_then(|id| self.dgram().send.oldest_of(id));
            let capsule = self.packet_send(key).and_then(|p| {
                p.queue
                    .iter()
                    .position(|e| e.blocking.is_none())
                    .map(|i| (i, p.queue[i].tag))
            });
            let datagram_first = match (datagram, capsule) {
                (Some((_, d)), Some((_, c))) => tag_before(d, c),
                (Some(_), None) => true,
                (None, _) => false,
            };
            match (datagram, capsule) {
                (Some((i, _)), _) if datagram_first => {
                    self.remove_send_datagram(i, crate::shaping::RuntimeReason::Cancelled);
                    self.count_datagram_drop(DatagramDrop::QueueOverflow, 1);
                    self.count_packet(key, |c| c.dropped_overflow += 1);
                    evicted_datagrams = true;
                }
                (_, Some((i, _))) => {
                    self.drop_capsule(key, i, DatagramDrop::QueueOverflow);
                }
                _ => break,
            }
        }
        if evicted_datagrams {
            self.constrain_native_flows();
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
        super::debit(&mut d.capsule_bytes, e.data.backing_capacity());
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
        blocking: bool,
        max_packet: usize,
    ) -> Result<PacketSent, DatagramError> {
        self.writable_part(key)
            .map_err(|_| DatagramError::ClosedStream)?;
        self.make_stream_room(key, payload.len());
        let mut header = [0; capsule::MAX_HEADER];
        let width = capsule::datagram_header(context, payload.len(), &mut header);
        let mut encoded = Vec::with_capacity(width + payload.len());
        encoded.extend_from_slice(&header[..width]);
        encoded.extend_from_slice(payload);
        let data = Chunk::from(encoded);
        let tag = self.dgram_mut().send.next_admission();
        let d = self.dgram_mut();
        d.capsule_bytes += data.backing_capacity();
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
        options: super::DatagramSendOptions,
        policy: super::SendPolicy,
        allowed: bool,
        now: Instant,
        (max_packet, blocking): (usize, bool),
    ) -> Result<PacketSent, DatagramError> {
        let result = self
            .prepare_stream_packet(flow, data.len(), options, policy, now)
            .and_then(|(options, representation)| match representation {
                super::PacketRepresentation::Capsule => self.queue_capsule(
                    flow.0,
                    flow.1,
                    &data,
                    options.deadline,
                    blocking,
                    max_packet,
                ),
                super::PacketRepresentation::Datagram { stream_id, context } => self
                    .queue_stream_packet(flow.0, (stream_id, context), data, options, allowed)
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
        super::debit(&mut d.capsule_bytes, e.data.backing_capacity());
        if expired {
            d.stats
                .capsules_dropped_send
                .count(DatagramDrop::Deadline, 1);
        }
        // The head may have changed.
        self.dispatch_capsules(key);
        true
    }

    /// Moves the stream's queue heads into its send buffer while they may
    /// go, or empties the queue once the stream can no longer be written.
    pub(super) fn dispatch_capsules(&mut self, key: StreamKey) {
        loop {
            let Some(p) = self.packet_send(key) else {
                return;
            };
            let Some(head) = p.queue.front() else {
                self.unlist_capsule_stream(key);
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
                super::debit(&mut d.capsule_bytes, capacity);
                d.stats
                    .capsules_dropped_send
                    .count(DatagramDrop::Deadline, 1);
                continue;
            }
            let send = self.writable_part(key).expect("checked above");
            let unsent = send.buf.len() + send.preamble_left as u64;
            let largest = p.largest as u64;
            let fits = unsent == 0
                || (unsent + len as u64 <= largest && self.send_room(key) >= len as u64);
            if !fits {
                // Woken when room appears or every unsent byte left.
                let written = send.written;
                self.wait_writable(key);
                if let Some(send) = self.streams.send_mut(key) {
                    send.wait_sent_through(written);
                }
                return;
            }
            let epoch = self.current_budget_epoch();
            let p = self.packet_send_mut(key).expect("queued capsule");
            let e = p.remove(0);
            let capacity = e.data.backing_capacity();
            if !self
                .streams
                .write_bytes(key, e.data.clone())
                .expect("checked writable")
            {
                let p = self.packet_send_mut(key).expect("queued capsule");
                p.queued += e.payload;
                p.queue.push_front(e);
                self.wait_for_write_memory(key, epoch);
                return;
            }
            self.wrote(key, len, false);
            let end = self
                .streams
                .get(key)
                .and_then(|s| s.send.as_ref())
                .map_or(0, |s| s.written);
            let p = self.packet_send_mut(key).expect("queued capsule");
            p.committed.push_back((end, payload));
            p.counts.sent_capsules += 1;
            if let Some(id) = blocking {
                p.outcomes.push((id, CapsuleOutcome::Committed));
            }
            let d = self.dgram_mut();
            super::debit(&mut d.capsule_bytes, capacity);
            d.stats.capsules_sent += 1;
            d.stats.capsule_bytes_sent += payload as u64;
        }
    }

    /// The stream can no longer be written: its queued try capsules are
    /// dropped as a closed Flow, and its blocking writes fail with `error`.
    pub(crate) fn close_capsules(&mut self, key: StreamKey, error: &StreamError) {
        let Some(p) = self.packet_send_mut(key) else {
            return;
        };
        let mut dropped = 0;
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
            p.committed.clear();
        }
        let d = self.dgram_mut();
        super::debit(&mut d.capsule_bytes, freed);
        d.stats
            .capsules_dropped_send
            .count(DatagramDrop::ClosedFlow, dropped);
        self.unlist_capsule_stream(key);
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
fn tag_before(a: u64, b: u64) -> bool {
    b.wrapping_sub(a).cast_signed() > 0
}
