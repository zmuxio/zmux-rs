//! Receive payload ownership. Queue heads are ranked by size then global
//! admission order. Moving an entry changes its owner under the core lock.
use crate::util::Reclaim;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use super::{Chunk, SessionCore, StreamKey};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Queue {
    Session,
    Unopened(u64),
    Stream(StreamKey),
}

#[derive(Debug, Default)]
struct Holding {
    bytes: usize,
    entries: BTreeSet<u64>,
}

impl Holding {
    fn charge(&self) -> usize {
        self.bytes + self.entries.len() * SessionCore::RECV_METADATA
    }

    fn rank(&self, queue: Queue) -> Option<(usize, Reverse<u64>, Queue)> {
        let &head = self.entries.first()?;
        Some((self.charge(), Reverse(head), queue))
    }
}

#[derive(Debug, Default)]
pub(super) struct Index {
    pub(super) ledger: Option<std::sync::Arc<crate::proto::memory::Ledger>>,
    next: u64,
    pub(super) entries: u64,
    pub(super) total: usize,
    queues: BTreeMap<Queue, Holding>,
    ranks: BTreeSet<(usize, Reverse<u64>, Queue)>,
}

impl Drop for Index {
    fn drop(&mut self) {
        self.debit(self.entries, self.total);
    }
}

impl Index {
    fn debit(&self, n: u64, len: usize) {
        if let Some(d) = &self.ledger {
            d.update(|g| {
                g.datagram_receive_bytes -= len as u64;
                g.datagram_receive_entries -= n;
                g.datagram_metadata -= n * SessionCore::RECV_METADATA as u64;
            });
        }
    }
    pub(super) const fn new() -> Self {
        Self {
            ledger: None,
            next: 0,
            entries: 0,
            total: 0,
            queues: BTreeMap::new(),
            ranks: BTreeSet::new(),
        }
    }
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(super) fn newest(&self) -> u64 {
        self.next
    }
    pub(super) fn push(&mut self, queue: Queue, len: usize) -> u64 {
        self.next += 1;
        self.insert(queue, len, self.next);
        self.next
    }
    pub(super) fn insert(&mut self, queue: Queue, len: usize, order: u64) {
        if let Some(d) = &self.ledger {
            d.update(|g| {
                g.datagram_receive_bytes += len as u64;
                g.datagram_receive_entries += 1;
                g.datagram_metadata += SessionCore::RECV_METADATA as u64;
            });
        }
        self.entries += 1;
        let entry = self.queues.entry(queue).or_default();
        if let Some(rank) = entry.rank(queue) {
            self.ranks.remove(&rank);
        }
        assert!(entry.entries.insert(order));
        entry.bytes += len;
        self.total += len;
        self.ranks.extend(entry.rank(queue));
    }
    pub(super) fn remove(&mut self, queue: Queue, order: u64, len: usize) {
        self.debit(1, len);
        let entry = self.queues.get_mut(&queue).expect("live queue");
        self.ranks
            .remove(&entry.rank(queue).expect("nonempty queue"));
        assert!(entry.entries.remove(&order));
        self.entries -= 1;
        self.total -= len;
        entry.bytes -= len;
        if let Some(rank) = entry.rank(queue) {
            self.ranks.insert(rank);
        } else {
            self.queues.remove(&queue);
        }
    }
    /// What [`super::DatagramConfig::receive_bytes`] bounds.
    fn charge(&self) -> usize {
        self.total + crate::util::usize_sat(self.entries) * SessionCore::RECV_METADATA
    }
    pub(super) fn head(&self, queue: Queue) -> Option<u64> {
        self.queues.get(&queue)?.entries.first().copied()
    }
    fn victim(&self, arrival: Queue) -> (Queue, u64) {
        let &(largest, Reverse(head), queue) = self.ranks.last().expect("over budget");
        if let Some(entry) = self.queues.get(&arrival)
            && entry.charge() == largest
        {
            return (arrival, *entry.entries.first().unwrap());
        }
        (queue, head)
    }
}

impl SessionCore {
    /// The fixed cost of a received datagram, whatever state it waits in,
    /// against the byte bounds and the memory budget.
    pub(super) const RECV_METADATA: usize = size_of::<super::HeldDatagram>()
        + size_of::<super::stream::QueuedStreamDatagram>()
        + size_of::<Holding>()
        + size_of::<(usize, Reverse<u64>, Queue)>()
        + size_of::<super::ReceivedDatagram>();

    pub(super) fn received_packet(&mut self, payload: &[u8]) -> Option<Chunk> {
        if payload.len() <= self.config.datagram.receive_bytes {
            let backing = super::Backing::new(payload.len());
            if let Some(write) = self.write_domain().and_then(|domain| {
                domain
                    .write_funding()
                    .fund_root(backing, Self::RECV_METADATA)
                    .ok()
            }) {
                let mut data = Chunk::backed(bytes::Bytes::copy_from_slice(payload), backing);
                data.write = Some(write);
                return Some(data);
            }
        }
        if payload.len() > self.config.datagram.receive_bytes {
            self.dgram_mut().stats.receive_drops.queue_overflow += 1;
        } else {
            self.dgram_mut().counters.dropped_resource += 1;
        }
        self.count_dropped(1);
        None
    }

    pub(super) fn receive_backing(
        &mut self,
        stream: Option<(StreamKey, u64)>,
        data: &mut Chunk,
    ) -> bool {
        if data.write.is_some() {
            return true;
        }
        if let Some(packet) = self.received_packet(data) {
            *data = packet;
            return true;
        }
        if let Some(s) = stream.and_then(|(k, _)| self.streams.get_mut(k)) {
            s.datagrams_mut().counts.dropped_recv += 1;
        }
        false
    }

    /// Evicts the oldest entries of the arrival's queue and then of the
    /// largest one until the bounds hold. An arrival left alone stays: its
    /// payload fits by itself.
    pub(super) fn bound_receive(&mut self, arrival: Queue, order: u64) -> bool {
        let (limit, bytes) = match arrival {
            Queue::Session => (self.config.datagram.receive_queue, None),
            _ => (
                self.config.datagram.stream_queue,
                self.config.stream_bytes_bound(),
            ),
        };
        let total = self.config.datagram.receive_bytes;
        let mut accepted = true;
        loop {
            let index = &self.dgram().index;
            let local = index.queues.get(&arrival).is_some_and(|h| {
                h.entries.len() > 1
                    && (limit.is_some_and(|l| h.entries.len() > l.get())
                        || bytes.is_some_and(|b| h.charge() > b))
            });
            let (queue, tag) = if local {
                (arrival, index.head(arrival).unwrap())
            } else if index.entries > 1 && index.charge() > total {
                index.victim(arrival)
            } else {
                break;
            };
            let d = self.dgram_mut();
            d.stats.receive_drops.queue_overflow += 1;
            accepted &= tag != order;
            if let Some(packet) = d.held.remove(&tag) {
                d.unoffered.remove(&tag);
                d.index.remove(queue, tag, packet.data.len());
                self.occupy_datagram(packet.sequence, false);
                self.drop_received_datagram(packet.stream);
                continue;
            }
            match queue {
                Queue::Session => {
                    let (data, _, _) = d.recv.pop_front().unwrap();
                    d.index.remove(queue, tag, data.len());
                    if d.recv.is_empty() {
                        d.recv_codel.idle();
                    }
                    self.count_dropped(1);
                }
                Queue::Unopened(_) => {
                    let packet = d.waiting.remove(tag);
                    d.release_waiting_slot(&packet);
                    self.count_dropped(1);
                }
                Queue::Stream(key) => {
                    let q = self.streams.datagram_slot(key).unwrap().as_mut().unwrap();
                    let packet = q.queue.pop_front().unwrap();
                    q.queue.reclaim();

                    if q.queue.is_empty() {
                        q.codel.idle();
                    }
                    let d = self.dgram_mut();
                    d.index.remove(queue, tag, packet.data.len());
                    d.stream_bytes -= packet.data.backing_capacity();
                    self.drop_received_datagram(Some((key, packet.context)));
                    self.settle_stream_datagram_expiry(key);
                }
            }
        }
        accepted
    }
}
