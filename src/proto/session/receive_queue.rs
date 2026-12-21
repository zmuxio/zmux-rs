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
        if let Some(&head) = entry.entries.first() {
            self.ranks.remove(&(entry.bytes, Reverse(head), queue));
        }
        assert!(entry.entries.insert(order));
        entry.bytes += len;
        self.total += len;
        self.ranks
            .insert((entry.bytes, Reverse(*entry.entries.first().unwrap()), queue));
    }
    pub(super) fn remove(&mut self, queue: Queue, order: u64, len: usize) {
        self.debit(1, len);
        let entry = self.queues.get_mut(&queue).expect("live queue");
        self.ranks
            .remove(&(entry.bytes, Reverse(*entry.entries.first().unwrap()), queue));
        assert!(entry.entries.remove(&order));
        self.entries -= 1;
        self.total -= len;
        entry.bytes -= len;
        if let Some(&head) = entry.entries.first() {
            self.ranks.insert((entry.bytes, Reverse(head), queue));
        } else {
            self.queues.remove(&queue);
        }
    }
    pub(super) fn head(&self, queue: Queue) -> Option<u64> {
        self.queues.get(&queue)?.entries.first().copied()
    }
    fn victim(&self, arrival: Queue) -> (Queue, u64) {
        let &(largest, Reverse(head), queue) = self.ranks.last().expect("over budget");
        if let Some(entry) = self.queues.get(&arrival)
            && entry.bytes == largest
        {
            return (arrival, *entry.entries.first().unwrap());
        }
        (queue, head)
    }
}

impl SessionCore {
    pub(super) const RECV_METADATA: usize = size_of::<super::HeldDatagram>()
        + size_of::<super::stream::QueuedStreamDatagram>()
        + size_of::<Holding>()
        + size_of::<(usize, Reverse<u64>, Queue)>()
        + size_of::<super::ReceivedDatagram>();

    pub(super) fn descriptor_capacity(config: &super::Config) -> u64 {
        (config.datagram.receive_bytes as u64)
            .max((config.datagram.receive_queue as u64).saturating_mul(Self::RECV_METADATA as u64))
    }

    pub(super) fn received_packet(&mut self, payload: &[u8]) -> Option<Chunk> {
        if payload.len() <= self.config.datagram.receive_bytes
            && self.dgram().index.entries
                < Self::descriptor_capacity(&self.config) / Self::RECV_METADATA as u64
        {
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

    pub(super) fn bound_receive(&mut self, arrival: Queue, order: u64) -> bool {
        let (limit, bytes) = match arrival {
            Queue::Session => (Some(self.config.datagram.receive_queue), None),
            _ => (
                self.config.stream_queue_bound(),
                self.config.stream_bytes_bound(),
            ),
        };
        let mut accepted = true;
        loop {
            let index = &self.dgram().index;
            let local = index.queues.get(&arrival).is_some_and(|h| {
                limit.is_some_and(|l| h.entries.len() > l)
                    || h.entries.len() > 1 && bytes.is_some_and(|b| h.bytes > b)
            });
            let (queue, tag) = if local {
                (arrival, index.head(arrival).unwrap())
            } else if index.total > self.config.datagram.receive_bytes {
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
                    if packet.expires.is_some() {
                        self.refresh_stream_datagram_expiry(key);
                    }
                }
            }
        }
        accepted
    }
}
