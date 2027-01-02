//! Outcome counters at the session datagram owner.

use super::DatagramRoute;

/// Datagrams dropped, by reason.
///
/// Every datagram given to the session is queued, sent or counted here once.
/// Sent means handed to the carrier: a loss that the carrier keeps to itself,
/// such as that of a QUIC DATAGRAM frame dropped in the QUIC library or on the
/// network, is not a drop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DatagramDrops {
    /// It required the datagram channel of a carrier, and no pipe has one.
    pub no_native_path: u64,
    /// It did not fit the queue, or made room for a newer one.
    pub queue_overflow: u64,
    /// The limiter of the application refused it.
    pub limiter: u64,
    /// It stayed in the queue above the delay target.
    pub codel: u64,
    /// Its deadline passed, or the best path would have delivered it later.
    pub deadline: u64,
    /// The sequence numbers of its direction are used up.
    pub sequence_exhausted: u64,
    /// Its stream or the session ended first.
    pub flow_closed: u64,
    /// No remaining path takes its size, or its channel refused it for its
    /// size.
    pub too_large: u64,
    /// The memory budget had no room for it when it was to leave the queue.
    pub memory: u64,
    /// The carrier's channel refused it.
    pub carrier: u64,
    /// It was queued during the handshake, and the peer then turned out not to
    /// take it.
    pub not_negotiated: u64,
}

/// Why a datagram was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DatagramDrop {
    /// It required the datagram channel of a carrier, and no pipe has one.
    NoNativePath,
    /// It did not fit the queue, or made room for a newer one.
    QueueOverflow,
    /// The limiter of the application refused it.
    Limiter,
    /// It stayed in the queue above the delay target.
    Codel,
    /// Its deadline passed, or the best path would have delivered it later.
    Deadline,
    /// The sequence numbers of its direction are used up.
    SequenceExhausted,
    /// Its stream or the session ended first.
    FlowClosed,
    /// No remaining path takes its size, or its channel refused it for its
    /// size.
    TooLarge,
    /// The memory budget had no room for it when it was to leave the queue.
    Memory,
    /// The carrier's channel refused it.
    Carrier,
    /// It was queued during the handshake, and the peer then turned out not to
    /// take it.
    NotNegotiated,
}

impl DatagramDrops {
    const EMPTY: Self = Self {
        no_native_path: 0,
        queue_overflow: 0,
        limiter: 0,
        codel: 0,
        deadline: 0,
        sequence_exhausted: 0,
        flow_closed: 0,
        too_large: 0,
        memory: 0,
        carrier: 0,
        not_negotiated: 0,
    };

    pub(in crate::proto::session) fn count(&mut self, reason: DatagramDrop, count: u64) {
        let counter = match reason {
            DatagramDrop::NoNativePath => &mut self.no_native_path,
            DatagramDrop::QueueOverflow => &mut self.queue_overflow,
            DatagramDrop::Limiter => &mut self.limiter,
            DatagramDrop::Codel => &mut self.codel,
            DatagramDrop::Deadline => &mut self.deadline,
            DatagramDrop::SequenceExhausted => &mut self.sequence_exhausted,
            DatagramDrop::FlowClosed => &mut self.flow_closed,
            DatagramDrop::TooLarge => &mut self.too_large,
            DatagramDrop::Memory => &mut self.memory,
            DatagramDrop::Carrier => &mut self.carrier,
            DatagramDrop::NotNegotiated => &mut self.not_negotiated,
        };
        *counter += count;
    }

    /// The drops of all reasons.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.no_native_path
            + self.queue_overflow
            + self.limiter
            + self.codel
            + self.deadline
            + self.sequence_exhausted
            + self.flow_closed
            + self.too_large
            + self.memory
            + self.carrier
            + self.not_negotiated
    }
}

/// Replicas that could not be sent. These do not count as original datagram drops.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DatagramReplicaDegradation {
    /// The byte budget or pending-replica queue could not take another copy.
    pub budget: u64,
    /// There was no suitable additional pipe.
    pub no_eligible_pipe: u64,
    /// Required independence could not be proved.
    pub fate: u64,
    /// Candidate paths could not carry the copy's encoded size.
    pub size: u64,
    /// A copy expired or could not be delivered by its deadline.
    pub deadline: u64,
    /// The carrier returned an error for an attempted handoff.
    pub carrier_rejected: u64,
    /// The channel closed before the handoff.
    pub carrier_cancelled: u64,
}

// Order reflects how far a candidate made it through placement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::proto::session) enum ReplicaDegradation {
    NoEligiblePipe,
    Fate,
    Size,
    Deadline,
    Budget,
    CarrierRejected,
    CarrierCancelled,
}

impl DatagramReplicaDegradation {
    const EMPTY: Self = Self {
        budget: 0,
        no_eligible_pipe: 0,
        fate: 0,
        size: 0,
        deadline: 0,
        carrier_rejected: 0,
        carrier_cancelled: 0,
    };

    pub(in crate::proto::session) fn count(&mut self, reason: ReplicaDegradation, count: u64) {
        let counter = match reason {
            ReplicaDegradation::Budget => &mut self.budget,
            ReplicaDegradation::NoEligiblePipe => &mut self.no_eligible_pipe,
            ReplicaDegradation::Fate => &mut self.fate,
            ReplicaDegradation::Size => &mut self.size,
            ReplicaDegradation::Deadline => &mut self.deadline,
            ReplicaDegradation::CarrierRejected => &mut self.carrier_rejected,
            ReplicaDegradation::CarrierCancelled => &mut self.carrier_cancelled,
        };
        *counter += count;
    }
}

/// Local dispatch and acceptance counts for one outgoing representation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DatagramDispatchStats {
    /// Original dispatch attempts.
    pub originals: u64,
    /// Payload bytes in those original attempts.
    pub original_bytes: u64,
    /// Attempts accepted at the record or native handoff.
    pub originals_accepted: u64,
    /// Payload bytes accepted at original handoff.
    pub original_bytes_accepted: u64,
    /// Attempts the native carrier refused, cancelled or let expire.
    pub originals_failed: u64,
    /// Replica dispatch attempts.
    pub replicas: u64,
    /// Payload bytes in those replica attempts.
    pub replica_bytes: u64,
    /// Replicas accepted at the record or native handoff.
    pub replicas_accepted: u64,
    /// Payload bytes accepted at replica handoff.
    pub replica_bytes_accepted: u64,
    /// Attempts the native carrier refused, cancelled or let expire.
    pub replicas_failed: u64,
}

impl DatagramDispatchStats {
    const EMPTY: Self = Self {
        originals: 0,
        original_bytes: 0,
        originals_accepted: 0,
        original_bytes_accepted: 0,
        originals_failed: 0,
        replicas: 0,
        replica_bytes: 0,
        replicas_accepted: 0,
        replica_bytes_accepted: 0,
        replicas_failed: 0,
    };

    fn dispatch(&mut self, replica: bool, bytes: u64, accepted: bool) {
        if replica {
            self.replicas += 1;
            self.replica_bytes += bytes;
        } else {
            self.originals += 1;
            self.original_bytes += bytes;
        }
        if accepted {
            self.finish(replica, true, bytes);
        }
    }

    pub(in crate::proto::session) fn finish(&mut self, replica: bool, accepted: bool, bytes: u64) {
        match (replica, accepted) {
            (true, true) => {
                self.replicas_accepted += 1;
                self.replica_bytes_accepted += bytes;
            }
            (true, false) => self.replicas_failed += 1,
            (false, true) => {
                self.originals_accepted += 1;
                self.original_bytes_accepted += bytes;
            }
            (false, false) => self.originals_failed += 1,
        }
    }
}

/// Datagram outcomes in a session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DatagramStats {
    /// Inbound drops by reason.
    pub receive_drops: DatagramDrops,
    /// Inbound datagrams already received on this or another path.
    pub duplicates_dropped: u64,
    /// Inbound datagrams older than the sequence window.
    pub stale_dropped: u64,
    /// Outgoing original drops in datagram form. Capsule drops count in
    /// `capsules_dropped_send` only.
    pub drops: DatagramDrops,
    /// Packet-stream capsules committed to their stream's send buffer.
    pub capsules_sent: u64,
    /// Payload bytes of `capsules_sent`, without capsule headers.
    pub capsule_bytes_sent: u64,
    /// Packet-stream capsules dropped before their commit, by reason
    /// (`queue_overflow`, `deadline`, `closed_flow`).
    pub capsules_dropped_send: DatagramDrops,
    /// Outgoing replicas abandoned, with the original accounted separately.
    pub replica_degradation: DatagramReplicaDegradation,
    /// Outgoing record dispatches.
    pub record: DatagramDispatchStats,
    /// Outgoing native dispatches.
    pub native: DatagramDispatchStats,
}

impl DatagramStats {
    pub(in crate::proto::session) const EMPTY: Self = Self {
        receive_drops: DatagramDrops::EMPTY,
        duplicates_dropped: 0,
        stale_dropped: 0,
        drops: DatagramDrops::EMPTY,
        capsules_sent: 0,
        capsule_bytes_sent: 0,
        capsules_dropped_send: DatagramDrops::EMPTY,
        replica_degradation: DatagramReplicaDegradation::EMPTY,
        record: DatagramDispatchStats::EMPTY,
        native: DatagramDispatchStats::EMPTY,
    };

    pub(super) fn dispatch(&mut self, route: DatagramRoute, replica: bool, bytes: u64) {
        match route {
            DatagramRoute::Record(_) => self.record.dispatch(replica, bytes, true),
            DatagramRoute::Native(_) => self.native.dispatch(replica, bytes, false),
        }
    }
}
