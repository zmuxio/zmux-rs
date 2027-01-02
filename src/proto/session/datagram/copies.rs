//! Copies waiting for dispatch, in one queue per target pipe.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::proto::frame::DatagramPrefix;
use crate::proto::memory::Ledger;
use crate::proto::session::Chunk;
use crate::proto::session::codel::Codel;
use crate::proto::session::datagram_feedback::AdaptivePair;
use crate::util::Reclaim;

use super::QueueCharge;

#[derive(Debug)]
pub(in crate::proto::session) struct DatagramReplica {
    pub(super) original: u64,
    pub(in crate::proto::session) prefix: DatagramPrefix,
    pub(in crate::proto::session) data: Chunk,
    pub(super) at: Instant,
    pub(crate) deadline: Option<Instant>,
    pub(super) require_native: bool,
    pub(super) independent: bool,
    pub(super) adaptive: Option<AdaptivePair>,
    pub(in crate::proto::session) shape_held: Duration,
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(in crate::proto::session) handoff:
        Option<crate::proto::session::splice_handoff::HandoffSpan>,
}

impl DatagramReplica {
    pub(super) fn sequence(&self) -> u64 {
        let DatagramPrefix::Sequenced { sequence, .. } = self.prefix else {
            unreachable!("only same-family datagrams have replicas");
        };
        sequence
    }

    pub(super) fn wire_len(&self) -> usize {
        self.prefix.encoded_len() + self.data.len()
    }
}

#[derive(Debug)]
struct CopyQueue {
    target: u64,
    /// The head's turn in its urgency level, taken again after each dispatch.
    turn: u64,
    packets: VecDeque<DatagramReplica>,
    codel: Codel,
}

/// Each queue holds the copies of successive originals in order. Only its
/// head is a candidate for dispatch. CoDel keeps a slow pipe from building
/// up copies that come too late to help.
#[derive(Debug, Default)]
pub(in crate::proto::session) struct PendingCopies {
    pub(super) ledger: Option<Arc<Ledger>>,
    queues: Vec<CopyQueue>,
    waiting: QueueCharge,
    native: QueueCharge,
    /// At or before the earliest deadline of a waiting copy.
    deadline: Option<Instant>,
}

impl Drop for PendingCopies {
    fn drop(&mut self) {
        if let Some(d) = &self.ledger {
            let held = self.waiting.join(self.native);
            d.packet_change(false, held.items, held.bytes, 0);
        }
    }
}

impl PendingCopies {
    fn queue(&self, target: u64) -> Option<&CopyQueue> {
        self.queues.iter().find(|q| q.target == target)
    }

    pub(in crate::proto::session) fn head(&self, target: u64) -> Option<&DatagramReplica> {
        self.queue(target)?.packets.front()
    }

    pub(super) fn turn(&self, target: u64) -> Option<u64> {
        self.queue(target).map(|q| q.turn)
    }

    /// Every waiting copy with its target.
    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, &DatagramReplica)> {
        self.queues
            .iter()
            .flat_map(|q| q.packets.iter().map(|copy| (q.target, copy)))
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut DatagramReplica> {
        self.queues.iter_mut().flat_map(|q| &mut q.packets)
    }

    /// Copies waiting for dispatch.
    pub(super) fn waiting(&self) -> QueueCharge {
        self.waiting
    }

    /// Copies whose native submission is not settled.
    pub(super) fn native(&self) -> QueueCharge {
        self.native
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub(super) fn submit_native(&mut self, bytes: usize) {
        if let Some(d) = &self.ledger {
            d.packet_change(true, 1, bytes, 0);
        }
        self.native.add(bytes);
    }

    pub(in crate::proto::session) fn finish_native(&mut self, bytes: usize) {
        if let Some(d) = &self.ledger {
            d.packet_change(false, 1, bytes, 0);
        }
        self.native.remove(bytes);
    }

    pub(in crate::proto::session) fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.queues.capacity() * size_of::<CopyQueue>()
            + self
                .queues
                .iter()
                .map(|q| q.packets.capacity())
                .sum::<usize>()
                * size_of::<DatagramReplica>()
            + self.waiting.bytes
            + self.native.bytes
    }

    /// Appends a copy. `turn` applies when none waited for the pipe.
    pub(super) fn insert(&mut self, target: u64, packet: DatagramReplica, turn: u64) {
        if let Some(d) = &self.ledger {
            d.packet_change(true, 1, packet.data.len(), 0);
        }
        self.waiting.add(packet.data.len());
        if let Some(at) = packet.deadline {
            self.deadline = Some(self.deadline.map_or(at, |due| due.min(at)));
        }
        let i = self
            .queues
            .iter()
            .position(|q| q.target == target)
            .unwrap_or_else(|| {
                self.queues.push(CopyQueue {
                    target,
                    turn,
                    packets: VecDeque::new(),
                    codel: Codel::new(),
                });
                self.queues.len() - 1
            });
        let queue = &mut self.queues[i];
        if queue.packets.is_empty() {
            queue.turn = turn;
        }
        queue.packets.push_back(packet);
    }

    /// Takes the head for `target`. `turn` is the queue's next one after a
    /// dispatch.
    pub(super) fn pop(&mut self, target: u64, turn: Option<u64>) -> Option<DatagramReplica> {
        let queue = self.queues.iter_mut().find(|q| q.target == target)?;
        let packet = queue.packets.pop_front()?;
        queue.packets.reclaim();
        if let Some(turn) = turn {
            queue.turn = turn;
        }
        if queue.packets.is_empty() {
            queue.codel.idle();
        }
        if let Some(d) = &self.ledger {
            d.packet_change(false, 1, packet.data.len(), 0);
        }
        self.waiting.remove(packet.data.len());
        if self.waiting.items == 0 {
            self.deadline = None;
        }
        Some(packet)
    }

    /// The pipe with the copy of the oldest original.
    pub(super) fn oldest(&self) -> Option<u64> {
        self.queues
            .iter()
            .filter_map(|q| Some((q.packets.front()?.sequence(), q.target)))
            .min()
            .map(|(_, target)| target)
    }

    /// Whether the head for `target` is dropped as it leaves.
    pub(super) fn delayed(&mut self, target: u64, now: Instant, limit: Option<Duration>) -> bool {
        let Some(queue) = self.queues.iter_mut().find(|q| q.target == target) else {
            return false;
        };
        let alone = queue.packets.len() == 1;
        queue.packets.front().is_some_and(|head| {
            let eligible = head.at.checked_add(head.shape_held).unwrap_or(now);
            queue.codel.drop(eligible, now, limit, alone)
        })
    }

    /// Keeps the selected copies in one pass. Returns how many left.
    pub(super) fn retain(&mut self, mut keep: impl FnMut(u64, &DatagramReplica) -> bool) -> u64 {
        let before = self.waiting;
        self.deadline = None;
        for queue in &mut self.queues {
            queue.packets.retain(|copy| {
                if keep(queue.target, copy) {
                    if let Some(at) = copy.deadline {
                        self.deadline = Some(self.deadline.map_or(at, |due| due.min(at)));
                    }
                    return true;
                }
                self.waiting.remove(copy.data.len());
                false
            });
            queue.packets.reclaim();
            if queue.packets.is_empty() {
                queue.codel.idle();
            }
        }
        let gone = before.less(self.waiting);
        if let Some(d) = &self.ledger {
            d.packet_change(false, gone.items, gone.bytes, 0);
        }
        gone.items as u64
    }

    /// Forgets the empty queues of pipes that ended.
    pub(super) fn forget(&mut self, live: impl Fn(u64) -> bool) {
        self.queues
            .retain(|q| !q.packets.is_empty() || live(q.target));
    }
}
