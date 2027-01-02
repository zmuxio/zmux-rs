//! Session-direction Datagram sequence spaces, shared by records and native channels.
use crate::util::Reclaim;

use crate::proto::frame::{DatagramChannelKind, DatagramPrefix};
use crate::proto::varint;

use super::{Chunk, SessionCore};
use std::collections::BTreeMap;
use std::time::Duration;

mod copies;
mod stats;
mod window;
pub(super) use copies::{DatagramReplica, PendingCopies};
pub(super) use stats::ReplicaDegradation;
pub use stats::{
    DatagramDispatchStats, DatagramDrop, DatagramDrops, DatagramReplicaDegradation, DatagramStats,
};
use window::Arrival;
pub(super) use window::ReceiveWindow;

impl SessionCore {
    /// Additional datagram outcome counters for this session.
    pub fn datagram_stats(&self) -> DatagramStats {
        self.dgram().stats
    }

    pub(super) fn check_datagram_sequence(&self) -> Result<(), super::DatagramError> {
        if self.features.same_family && self.dgram().next_sequence > varint::MAX {
            return Err(super::DatagramError::SequenceExhausted);
        }
        Ok(())
    }

    pub(super) fn count_datagram_drop(&mut self, reason: DatagramDrop, count: u64) {
        if count > 0 {
            self.dgram_mut().stats.drops.count(reason, count);
        }
    }

    pub(super) fn discard_unsendable_datagrams(&mut self, reason: DatagramDrop) {
        if self.dgram().send.is_empty() {
            return;
        }
        let was_full = self.datagram_queue_full();
        // What has its Sequence already needs no other.
        let spare = reason == DatagramDrop::SequenceExhausted;
        let send = &mut self.dgram_mut().send;
        let dropped = send.drop_where(|packet| !(spare && packet.sequence.is_some()));
        self.datagram_room_returned(was_full);
        let count = dropped.len() as u64;
        for tag in dropped {
            self.send_datagram_left(tag, Some(crate::shaping::RuntimeReason::Cancelled));
        }
        self.count_datagram_drop(reason, count);
    }

    /// The prefix that will go on the next actual dispatch. Plain QMux uses
    /// an empty prefix. The maximum sequence is usable once.
    pub(super) fn next_datagram_prefix(&self, flow: Option<(u64, u64)>) -> Option<DatagramPrefix> {
        if !self.features.same_family {
            return Some(DatagramPrefix::Opaque);
        }
        let sequence = self.dgram().next_sequence;
        (sequence <= varint::MAX).then(|| DatagramPrefix::Sequenced {
            sequence,
            flow: self.flow_of(flow).expect("same family has a flow"),
        })
    }

    /// Counts datagram payload that passed on a pipe, every copy.
    pub(super) fn datagram_bytes_moved(&mut self, pipe: u64, half: PipeHalf, bytes: u64) {
        if let Some(a) = self.att_mut(pipe) {
            a.note_datagram(half, bytes);
        }
    }

    /// The prefix that `packet` leaves with.
    pub(super) fn datagram_prefix(&self, packet: &OutDatagram) -> Option<DatagramPrefix> {
        let Some(sequence) = packet.sequence else {
            return self.next_datagram_prefix(packet.flow);
        };
        let flow = self.flow_of(packet.flow)?;
        Some(DatagramPrefix::Sequenced { sequence, flow })
    }

    /// Returns an original that a channel refused for its size to its place
    /// in the queue, to leave in a record under the Sequence it has. Returns
    /// whether it did.
    pub(super) fn return_datagram(&mut self, mut packet: OutDatagram, sequence: u64) -> bool {
        if self.state >= State::Closing
            || packet.deadline.is_some_and(|at| at <= self.now)
            || !self.datagram_flow_open(packet.flow)
        {
            return false;
        }
        packet.sequence = Some(sequence);
        // Its copies were planned when it first left.
        packet.copy_policy = DatagramCopyPolicy::Single;
        let turn = self.streams.next_send_turn();
        self.dgram_mut().send.put_back(packet, turn);
        true
    }

    pub(super) fn datagram_dispatched(&mut self, route: DatagramRoute, packet: &OutDatagram) {
        let bytes = packet.data.len() as u64;
        self.dgram_mut().stats.dispatch(route, false, bytes);
        if let DatagramRoute::Record(pipe) = route {
            self.datagram_bytes_moved(pipe, PipeHalf::Outbound, bytes);
        }
        if self.features.same_family {
            let next = self.dgram().next_sequence;
            let sequence = packet.sequence.unwrap_or(next);
            self.note_datagram_dispatch((route.pipe(), route.channel()), sequence);
        }
        if self.features.same_family && packet.sequence.is_none() {
            let sequence = self.dgram().next_sequence;
            self.replica_bytes(packet.data.len() as u64, false);
            self.queue_datagram_replicas(route, packet, sequence);
            self.dgram_mut().next_sequence += 1;
            let next = self.dgram().next_sequence;
            if next > varint::MAX {
                self.discard_unsendable_datagrams(DatagramDrop::SequenceExhausted);
                self.note_datagram_path();
            }
        }
        // A head no larger than what just left has a path, unless it is
        // limited to channels or to records.
        if self.dgram().send.flows.back().is_some_and(|flow| {
            flow.stream == packet.flow.map(|(id, _)| id)
                && flow.packets.front().is_some_and(|next| {
                    next.data.len() > packet.data.len() || next.media() != packet.media()
                })
        }) {
            self.discard_oversized_datagram_heads();
        }
    }

    pub(super) fn advance_datagram_sequence(&mut self, sequence: u64) {
        let (width, now) = (self.config.datagram.dedup_window, self.now);
        let d = self.dgram_mut();
        d.window
            .get_or_insert_with(|| ReceiveWindow::new(width, sequence, now))
            .advance(sequence, now, d.send.ledger.as_ref());
    }

    pub(super) fn datagram_sequence_fresh(&mut self, sequence: u64) -> bool {
        let arrival = self
            .dgram()
            .window
            .as_ref()
            .map_or(Arrival::New, |w| w.classify(sequence));
        match arrival {
            Arrival::New => true,
            Arrival::Duplicate => {
                self.dgram_mut().stats.duplicates_dropped += 1;
                false
            }
            Arrival::Stale => {
                self.dgram_mut().stats.stale_dropped += 1;
                false
            }
        }
    }

    pub(super) fn occupy_datagram(&mut self, sequence: Option<u64>, occupied: bool) {
        if let Some(dgram) = self.dgram.as_deref_mut() {
            occupy_window(&mut dgram.window, sequence, occupied);
        }
    }
}

pub(super) fn occupy_window(
    window: &mut Option<ReceiveWindow>,
    sequence: Option<u64>,
    occupied: bool,
) {
    if let (Some(window), Some(sequence)) = (window, sequence) {
        window.set(sequence, occupied);
    }
}

use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::time::Instant;

use super::path::tier::Gate;
use super::pipes::{Attachment, PipeHalf};
use super::{OutDatagram, State};

/// An optional local deadline on a logical datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatagramDeadline {
    /// Overrides an inherited deadline.
    Never,
    /// Converts to an absolute deadline when this hop accepts the packet.
    After(Duration),
    /// An absolute instant on this process's monotonic clock.
    At(Instant),
}

/// Carrier policy for the original and any extra copies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DatagramCarrier {
    /// Use a native channel when one takes the datagram's size now, and a
    /// record otherwise, as when the carrier then refuses the size.
    #[default]
    PreferNative,
    /// Only a native datagram channel may carry this packet. One larger than
    /// every channel takes now is refused as too large.
    RequireNative,
}

/// The representations a packet stream allows when sending a packet.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendPolicy {
    /// Use a datagram when negotiated and structurally large enough.
    /// Otherwise use a reliable DATAGRAM capsule.
    #[default]
    PreferDatagram,
    /// Use a reliable DATAGRAM capsule.
    StreamOnly,
    /// Allow datagram representations only.
    DatagramOnly,
}

pub(crate) enum PacketRepresentation {
    Datagram { stream_id: u64, context: u64 },
    Capsule,
}

/// How many copies to attempt for a datagram.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DatagramCopyPolicy {
    #[default]
    /// Send a single copy.
    Single,
    /// Request this total number of copies.
    Duplicate(std::num::NonZeroU8),
    /// Choose replication using path evidence.
    Adaptive,
}

/// Local send options. Fields that are absent inherit the flow or session default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DatagramSendOptions {
    /// Expiration policy for this datagram.
    pub deadline: Option<DatagramDeadline>,
    /// Preferred transport.
    pub carrier: Option<DatagramCarrier>,
    /// Replication policy.
    pub copies: Option<DatagramCopyPolicy>,
    /// Override the urgency of the flow.
    pub urgent: Option<bool>,
    /// Require independent failure domains for replicas.
    pub independent_fate: Option<bool>,
}

/// Immediate sends inherit under the admission lock. Waiters carry the
/// resolved value across retries, including an absolute deadline.
pub(crate) trait PacketSettings: Copy {
    fn for_packet(
        self,
        core: &SessionCore,
        key: Option<super::StreamKey>,
        now: Instant,
    ) -> ResolvedDatagramOptions;
}

impl PacketSettings for DatagramSendOptions {
    fn for_packet(
        self,
        core: &SessionCore,
        key: Option<super::StreamKey>,
        now: Instant,
    ) -> ResolvedDatagramOptions {
        match key {
            Some(key) => core.stream_datagram_options(key, self),
            None => self.inherit(core.config.datagram.defaults),
        }
        .resolve(now)
    }
}

impl PacketSettings for ResolvedDatagramOptions {
    fn for_packet(self, _: &SessionCore, _: Option<super::StreamKey>, _: Instant) -> Self {
        self
    }
}

impl DatagramSendOptions {
    pub(crate) fn inherit(self, defaults: Self) -> Self {
        Self {
            deadline: self.deadline.or(defaults.deadline),
            carrier: self.carrier.or(defaults.carrier),
            copies: self.copies.or(defaults.copies),
            urgent: self.urgent.or(defaults.urgent),
            independent_fate: self.independent_fate.or(defaults.independent_fate),
        }
    }

    pub(crate) fn resolve(self, now: Instant) -> ResolvedDatagramOptions {
        let copies = match self.copies.unwrap_or_default() {
            DatagramCopyPolicy::Duplicate(n) if n.get() == 1 => DatagramCopyPolicy::Single,
            copies => copies,
        };
        ResolvedDatagramOptions {
            deadline: match self.deadline.unwrap_or(DatagramDeadline::Never) {
                DatagramDeadline::Never => None,
                DatagramDeadline::After(ttl) => now.checked_add(ttl),
                DatagramDeadline::At(at) => Some(at),
            },
            require_native: self.carrier == Some(DatagramCarrier::RequireNative),
            copies,
            urgent: self.urgent,
            independent_fate: self.independent_fate.unwrap_or_default(),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ResolvedDatagramOptions {
    pub(crate) deadline: Option<Instant>,
    pub(super) require_native: bool,
    copies: DatagramCopyPolicy,
    urgent: Option<bool>,
    independent_fate: bool,
}

impl super::DatagramState {
    fn waiting_copies(&self) -> QueueCharge {
        self.copies
            .as_deref()
            .map_or(QueueCharge::EMPTY, PendingCopies::waiting)
    }

    /// What an original can find in its way: queued and natively submitted
    /// originals, native copies and unsent capsules. Waiting copies make room.
    pub(super) fn firm_charge(&self) -> QueueCharge {
        self.send.charge().join(self.fixed_charge())
    }

    /// The part of [`Self::firm_charge`] outside the original queue.
    pub(super) fn fixed_charge(&self) -> QueueCharge {
        self.copies
            .as_deref()
            .map_or(QueueCharge::EMPTY, PendingCopies::native)
            .join(self.capsules)
    }

    /// Everything [`super::DatagramConfig::send_bytes`] bounds.
    pub(super) fn held_send(&self) -> QueueCharge {
        self.firm_charge().join(self.waiting_copies())
    }
}

#[cfg(feature = "test-hooks")]
impl SessionCore {
    /// The fixed cost of a datagram held for sending and of one received.
    #[doc(hidden)]
    pub const DATAGRAM_COSTS: (usize, usize) =
        (super::packet_send::ENTRY_COST, Self::RECV_METADATA);

    /// Seeds the outbound sequence for boundary tests.
    #[doc(hidden)]
    pub fn seed_datagram_sequence(&mut self, next: u64) {
        assert!(next <= varint::MAX);
        self.dgram_mut().next_sequence = next;
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn datagram_sequence(&self) -> u64 {
        self.dgram().next_sequence
    }
}

#[cfg(all(
    feature = "test-hooks",
    any(feature = "tokio", feature = "blocking"),
    not(loom)
))]
pub(crate) fn datagram_send_state(core: &SessionCore) -> (usize, u64) {
    (core.dgram().send.packets, core.datagram_sequence())
}

#[cfg(all(
    feature = "test-hooks",
    any(feature = "tokio", feature = "blocking"),
    not(loom)
))]
pub(crate) fn datagram_replica_credit(core: &mut SessionCore, bytes: u64) {
    core.replica_bytes(bytes, false);
}

/// Payload capacity of eligible paths for the original copy of a datagram.
///
/// Read it with `Session::datagram_path` or `SendStream::datagram_path`.
/// [`crate::SessionEvent::DatagramPathChanged`] reports changes. Use
/// [`Self::native`] to detect channels that can carry only an empty packet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DatagramPath {
    /// Structural limit, independent of temporary path availability.
    pub max_payload: Option<usize>,
    /// An eligible native channel can carry at least an empty packet.
    pub native: bool,
    /// Largest payload supported by an eligible record or native path.
    pub path_payload: Option<usize>,
    /// Largest payload supported by an eligible native datagram channel.
    pub native_payload: Option<usize>,
    /// Largest payload that fits in an eligible channel's current room.
    pub native_room: Option<usize>,
}

type Flow = Option<(u64, u64)>;

/// Datagrams held for unopened peer streams. Arrival order is independent
/// of the expiration order, because the RTT may change between arrivals.
#[derive(Debug, Default)]
pub(super) struct WaitingDatagrams {
    arrivals: BTreeMap<u64, super::WaitingDatagram>,
    expires: super::deadline::Deadlines<u64>,
}

impl WaitingDatagrams {
    pub(super) const fn new() -> Self {
        Self {
            arrivals: BTreeMap::new(),
            expires: super::deadline::Deadlines::new(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.arrivals.len()
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.arrivals.len() * size_of::<(u64, super::WaitingDatagram)>() + self.expires.heap_bytes()
    }

    pub(super) fn push(&mut self, packet: super::WaitingDatagram, until: Instant) {
        let tag = packet.order;
        self.arrivals.insert(tag, packet);
        self.expires.set(tag, Some(until));
    }

    pub(super) fn remove(&mut self, tag: u64) -> super::WaitingDatagram {
        self.expires.set(tag, None);
        self.arrivals.remove(&tag).unwrap()
    }

    #[cfg(test)]
    pub(super) fn pop_front(&mut self) -> Option<super::WaitingDatagram> {
        let (tag, packet) = self.arrivals.pop_first()?;
        self.expires.set(tag, None);
        Some(packet)
    }

    pub(super) fn take_opened(
        &mut self,
        opened: u64,
    ) -> impl Iterator<Item = super::WaitingDatagram> + '_ {
        let mut from = 0;
        std::iter::from_fn(move || {
            let (&tag, _) = self
                .arrivals
                .range(from..)
                .find(|(_, packet)| super::stream::index(packet.stream_id) < opened)?;
            from = tag;
            self.expires.set(tag, None);
            self.arrivals.remove(&tag)
        })
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.expires.next()
    }

    pub(super) fn take_due(&mut self, now: Instant) -> Option<super::WaitingDatagram> {
        let (_, tag) = self.expires.take_due(now)?;
        Some(
            self.arrivals
                .remove(&tag)
                .expect("indexed waiting datagram"),
        )
    }
}

#[cfg(test)]
mod send_bound_tests {
    use super::*;

    #[test]
    fn idle_queries_leave_datagrams_and_replicas_lazy() {
        let mut core = SessionCore::new(
            super::super::Config::default(),
            super::super::Role::Client,
            None,
            Instant::now(),
        )
        .unwrap();
        let _ = core.stats();
        let _ = core.datagram_stats();
        assert!(core.dgram.is_none());
        let ledger = core.write_domain().unwrap().clone();
        let state = core.dgram_mut();
        assert!(std::sync::Arc::ptr_eq(
            &ledger,
            state.send.ledger.as_ref().unwrap()
        ));
        assert!(std::sync::Arc::ptr_eq(
            &ledger,
            state.index.ledger.as_ref().unwrap()
        ));
        assert!(state.copies.is_none());
    }

    fn original(at: Instant) -> OutDatagram {
        OutDatagram {
            flow: None,
            data: Chunk::from_static(b"x"),
            at,
            deadline: None,
            require_native: false,
            sequence: None,
            copy_policy: DatagramCopyPolicy::Single,
            urgent: None,
            independent_fate: false,
            tag: 0,
            shape_held: Duration::ZERO,
            #[cfg(all(feature = "tokio", not(loom)))]
            handoff: None,
        }
    }

    /// An original makes room by dropping older originals.
    #[test]
    fn send_admission_evicts_the_oldest_original() {
        let config = super::super::Config {
            datagram: crate::DatagramConfig {
                send_queue: NonZeroUsize::new(2),
                ..Default::default()
            },
            ..Default::default()
        };
        let now = Instant::now();
        let mut core = SessionCore::new(config, super::super::Role::Client, None, now).unwrap();
        core.dgram_mut().send.queue(original(now), 0);
        core.dgram_mut().send.queue(original(now), 0);
        assert!(core.make_packet_room(None, 1, false));
        assert_eq!(core.dgram().send.charge().items, 1);
        assert_eq!(core.dgram().send.get(SendSlot::head(0)).unwrap().tag, 2);
    }

    /// Waiting copies share the send bounds, but the oldest of them give way
    /// to an original, and they never hold a waiting sender.
    #[test]
    fn waiting_copies_give_way_to_an_original() {
        let now = Instant::now();
        let config = super::super::Config {
            datagram: crate::DatagramConfig {
                send_queue: NonZeroUsize::new(3),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut core = SessionCore::new(config, super::super::Role::Client, None, now).unwrap();
        let copies = core.dgram_mut().copies.get_or_insert_with(Box::default);
        for (target, sequence) in [(2, 1), (1, 0), (2, 2)] {
            copies.insert(
                target,
                DatagramReplica {
                    original: 0,
                    prefix: DatagramPrefix::Sequenced {
                        sequence,
                        flow: crate::proto::payload::Flow::Session,
                    },
                    data: Chunk::from_static(b"x"),
                    at: now,
                    deadline: (sequence == 2).then_some(now),
                    require_native: false,
                    independent: false,
                    adaptive: None,
                    shape_held: Duration::ZERO,
                    #[cfg(all(feature = "tokio", not(loom)))]
                    handoff: None,
                },
                0,
            );
        }
        assert!(!core.datagram_queue_full());
        core.evict_copies(1);
        let left = |core: &SessionCore| {
            let copies = core.dgram().copies.as_deref().unwrap();
            copies.iter().map(|(_, c)| c.sequence()).collect::<Vec<_>>()
        };
        assert_eq!(left(&core), [1, 2]);
        assert_eq!(core.datagram_stats().replica_degradation.budget, 1);
        core.expire_send_datagrams();
        assert_eq!(left(&core), [1]);
        assert_eq!(core.dgram().held_send().items, 1);
    }

    /// Only serving a Flow's head rotates the Flow; dropping one keeps its
    /// place.
    #[test]
    fn only_a_take_rotates_the_flow() {
        let now = Instant::now();
        let mut send = SendDatagrams::new();
        for stream in [4, 4, 4, 8] {
            let mut packet = original(now);
            packet.flow = Some((stream, 0));
            send.queue(packet, 0);
        }
        let first = |send: &SendDatagrams| {
            send.get(SendSlot::head(0))
                .and_then(|p| p.flow)
                .map(|f| f.0)
        };
        assert_eq!(first(&send), Some(4));
        send.remove(SendSlot::head(0));
        assert_eq!(first(&send), Some(4));
        send.take(SendSlot::head(0), 1);
        assert_eq!(first(&send), Some(8));
    }
}

#[cfg(test)]
mod waiting_tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn expiry_order_is_independent_of_arrival_and_stream_open_order() {
        let mut waiting = WaitingDatagrams::new();
        let now = Instant::now();
        let short = now + Duration::from_millis(3);
        let medium = now + Duration::from_millis(9);
        let long = now + Duration::from_millis(15);
        let packet = |stream_id, context| super::super::WaitingDatagram {
            at: now,
            order: context,
            sequence: Some(context),
            stream_id,
            context,
            data: Chunk::new(),
            channel: false,
        };
        waiting.push(packet(4, 1), long);
        waiting.push(packet(8, 2), short);
        waiting.push(packet(4, 3), medium);
        waiting.push(packet(12, 4), medium);

        assert_eq!(waiting.deadline(), Some(short));
        let just_before = short.checked_sub(Duration::from_nanos(1)).unwrap();
        assert!(waiting.take_due(just_before).is_none());
        assert_eq!(waiting.take_due(short).unwrap().context, 2);
        assert_eq!(
            waiting
                .take_opened(2)
                .map(|p| p.context)
                .collect::<Vec<_>>(),
            [1, 3]
        );
        assert_eq!(waiting.deadline(), Some(medium));
        assert_eq!(waiting.pop_front().unwrap().context, 4);
        assert_eq!(waiting.deadline(), None);
        assert!(waiting.take_due(long).is_none());
    }
}

/// How many entries of a send Flow are looked at while its head waits for
/// its path.
const PASS_REACH: usize = 16;

/// An entry of the send queue: its Flow's index and its place in the Flow.
#[derive(Clone, Copy, Debug)]
pub(super) struct SendSlot {
    flow: usize,
    place: usize,
}

impl SendSlot {
    pub(super) const fn head(flow: usize) -> Self {
        Self { flow, place: 0 }
    }
}

/// What may carry an original.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Media {
    Any,
    Native,
    Record,
}

impl Media {
    pub(super) const fn of(require_native: bool) -> Self {
        if require_native {
            Self::Native
        } else {
            Self::Any
        }
    }
}

#[derive(Debug)]
struct FlowQueue {
    stream: Option<u64>,
    turn: u64,
    packets: VecDeque<OutDatagram>,
    bytes: usize,
    codel: super::codel::Codel,
}

/// Entries and payload bytes held for sending.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct QueueCharge {
    pub(super) items: usize,
    pub(super) bytes: usize,
}

impl QueueCharge {
    pub(super) const EMPTY: Self = Self { items: 0, bytes: 0 };

    pub(super) fn add(&mut self, bytes: usize) {
        self.items += 1;
        self.bytes += bytes;
    }

    pub(super) fn remove(&mut self, bytes: usize) {
        self.items -= 1;
        self.bytes -= bytes;
    }

    pub(super) fn join(self, other: Self) -> Self {
        Self {
            items: self.items + other.items,
            bytes: self.bytes + other.bytes,
        }
    }

    pub(super) fn less(self, part: Self) -> Self {
        Self {
            items: self.items - part.items,
            bytes: self.bytes - part.bytes,
        }
    }

    /// Whether the bounds hold. Each entry costs its descriptor beside its
    /// payload. A lone entry may have any size.
    pub(super) fn within(self, slots: Option<NonZeroUsize>, bytes: Option<usize>) -> bool {
        let cost = self
            .items
            .saturating_mul(super::packet_send::ENTRY_COST)
            .saturating_add(self.bytes);
        slots.is_none_or(|slots| self.items <= slots.get())
            && (self.items <= 1 || bytes.is_none_or(|bytes| cost <= bytes))
    }
}

/// Flow heads compete by urgency, with a deque rotation after service.
/// CoDel tracks each flow's standing delay independently.
#[derive(Debug, Default)]
pub(super) struct SendDatagrams {
    pub(super) ledger: Option<std::sync::Arc<crate::proto::memory::Ledger>>,
    flows: VecDeque<FlowQueue>,
    spare: VecDeque<OutDatagram>,
    packets: usize,
    bytes: usize,
    /// At or before the earliest deadline of a queued original.
    deadline: Option<Instant>,
    next_tag: u64,
    protected: QueueCharge,
    // A replacement grant excludes other grants from taking its place,
    // but cannot cause a concurrent commit to evict on its behalf.
    replacements: QueueCharge,
    protected_flows: BTreeMap<Option<u64>, (QueueCharge, QueueCharge)>,
}

impl crate::proto::memory::Ledger {
    pub(super) fn packet_change(&self, added: bool, items: usize, bytes: usize, capsules: usize) {
        self.update(|g| {
            let change = |n: &mut u64, amount: usize| {
                if added {
                    *n += amount as u64;
                } else {
                    *n -= amount as u64;
                }
            };
            change(&mut g.datagram_send_bytes, bytes);
            change(&mut g.datagram_metadata, items * size_of::<OutDatagram>());
            change(&mut g.capsule_backing, capsules);
        });
    }
}

impl Drop for SendDatagrams {
    fn drop(&mut self) {
        if let Some(d) = &self.ledger {
            let held = self.charge();
            d.packet_change(false, held.items, held.bytes, 0);
        }
    }
}

impl SendDatagrams {
    pub(super) const fn new() -> Self {
        Self {
            ledger: None,
            flows: VecDeque::new(),
            spare: VecDeque::new(),
            packets: 0,
            bytes: 0,
            deadline: None,
            next_tag: 0,
            protected: QueueCharge::EMPTY,
            replacements: QueueCharge::EMPTY,
            protected_flows: BTreeMap::new(),
        }
    }

    /// Queued originals and the protected ones.
    pub(super) fn charge(&self) -> QueueCharge {
        QueueCharge {
            items: self.packets,
            bytes: self.bytes,
        }
        .join(self.protected)
    }

    pub(super) fn protect(&mut self, stream: Option<u64>, bytes: usize, replacement: bool) {
        if let Some(d) = &self.ledger {
            d.packet_change(true, 1, bytes, 0);
        }
        self.protected.add(bytes);
        let flow = self.protected_flows.entry(stream).or_default();
        flow.0.add(bytes);
        if replacement {
            self.replacements.add(bytes);
            flow.1.add(bytes);
        }
    }

    pub(super) fn unprotect(&mut self, stream: Option<u64>, bytes: usize, replacement: bool) {
        if let Some(d) = &self.ledger {
            d.packet_change(false, 1, bytes, 0);
        }
        self.protected.remove(bytes);
        let std::collections::btree_map::Entry::Occupied(mut flow) =
            self.protected_flows.entry(stream)
        else {
            unreachable!("protected original has a charged Flow");
        };
        flow.get_mut().0.remove(bytes);
        if replacement {
            self.replacements.remove(bytes);
            flow.get_mut().1.remove(bytes);
        }
        if flow.get().0.items == 0 {
            flow.remove();
        }
    }

    pub(super) fn replacements(&self, stream: Option<u64>) -> QueueCharge {
        match stream {
            None => self.replacements,
            Some(_) => self
                .protected_flows
                .get(&stream)
                .map(|flow| flow.1)
                .unwrap_or_default(),
        }
    }

    pub(super) fn protected(&self) -> QueueCharge {
        self.protected
    }

    pub(super) fn protected_flow(&self, stream: Option<u64>) -> QueueCharge {
        self.protected_flows
            .get(&stream)
            .map(|flow| flow.0)
            .unwrap_or_default()
    }

    /// Items and payload bytes a stream's datagrams hold: queued, and
    /// protected by an outstanding grant or a native submission.
    pub(super) fn stream_charge(&self, stream: u64) -> QueueCharge {
        let flow = self.flows.iter().find(|q| q.stream == Some(stream));
        self.protected_flow(Some(stream)).join(QueueCharge {
            items: flow.map_or(0, |q| q.packets.len()),
            bytes: flow.map_or(0, |q| q.bytes),
        })
    }

    /// The flow index and admission tag of a stream's oldest queued datagram.
    pub(super) fn oldest_of(&self, stream: u64) -> Option<(usize, u64)> {
        let i = self.flows.iter().position(|q| q.stream == Some(stream))?;
        Some((i, self.flows[i].packets.front()?.tag))
    }

    /// The next admission tag, shared with a stream's queued capsules.
    pub(super) fn next_admission(&mut self) -> u64 {
        self.next_tag = self.next_tag.wrapping_add(1);
        self.next_tag
    }

    pub(super) fn bytes(&self) -> u64 {
        self.bytes as u64
    }

    pub(super) fn is_empty(&self) -> bool {
        self.packets == 0
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.charge().bytes
            + self.protected_flows.len() * size_of::<(Option<u64>, (QueueCharge, QueueCharge))>()
            + self.flows.capacity() * size_of::<FlowQueue>()
            + (self.spare.capacity()
                + self
                    .flows
                    .iter()
                    .map(|f| f.packets.capacity())
                    .sum::<usize>())
                * size_of::<OutDatagram>()
    }

    pub(super) fn get(&self, slot: SendSlot) -> Option<&OutDatagram> {
        self.flows.get(slot.flow)?.packets.get(slot.place)
    }

    /// Whether an entry behind the head of its Flow could have another path
    /// than the head.
    pub(super) fn mixed(&self) -> bool {
        self.flows.iter().any(|flow| {
            let head = &flow.packets[0];
            let behind = flow.packets.iter().take(PASS_REACH).skip(1);
            behind.into_iter().any(|packet| {
                packet.data.len() != head.data.len() || packet.media() != head.media()
            })
        })
    }

    pub(super) fn held_flow(&self, tag: u64) -> Option<&VecDeque<OutDatagram>> {
        self.flows
            .iter()
            .find(|flow| flow.packets.front().is_some_and(|p| p.tag == tag))
            .map(|flow| &flow.packets)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &OutDatagram> {
        self.flows.iter().filter_map(|flow| flow.packets.front())
    }

    /// Removes an entry without serving it: its Flow keeps its place in the
    /// rotation.
    pub(super) fn remove(&mut self, slot: SendSlot) -> Option<OutDatagram> {
        let q = self.flows.get_mut(slot.flow)?;
        let packet = q.packets.remove(slot.place)?;
        q.packets.reclaim();
        q.bytes -= packet.data.len();
        if let Some(d) = &self.ledger {
            d.packet_change(false, 1, packet.data.len(), 0);
        }
        self.bytes -= packet.data.len();
        self.packets -= 1;
        if q.packets.is_empty() {
            self.spare = self.flows.remove(slot.flow).expect("present flow").packets;
            self.flows.reclaim();
        }
        if self.packets == 0 {
            self.deadline = None;
        }
        Some(packet)
    }

    /// Serves an entry: its Flow moves to the end of the rotation.
    pub(super) fn take(&mut self, slot: SendSlot, next_turn: u64) -> Option<OutDatagram> {
        let q = self.flows.get_mut(slot.flow)?;
        q.turn = next_turn;
        let last = q.packets.len() == 1;
        let packet = self.remove(slot)?;
        if !last {
            let q = self.flows.remove(slot.flow).expect("present flow");
            self.flows.push_back(q);
        }
        Some(packet)
    }

    /// Append an already admitted packet. All evictions happen in
    /// `SessionCore::make_packet_room`, shared with capsule admission.
    pub(super) fn queue(&mut self, mut packet: OutDatagram, turn: u64) {
        packet.tag = self.next_admission();
        self.put_back(packet, turn);
    }

    /// Queues a packet at the place in its Flow that its admission gave it.
    fn put_back(&mut self, packet: OutDatagram, turn: u64) {
        let len = packet.data.len();
        let stream = packet.flow.map(|(stream, _)| stream);
        if let Some(d) = &self.ledger {
            d.packet_change(true, 1, len, 0);
        }
        let q = if let Some(index) = self.flows.iter().position(|q| q.stream == stream) {
            &mut self.flows[index]
        } else {
            self.flows.push_back(FlowQueue {
                stream,
                turn,
                packets: std::mem::take(&mut self.spare),
                bytes: 0,
                codel: super::codel::Codel::new(),
            });
            self.flows.back_mut().expect("new send flow")
        };
        if let Some(deadline) = packet.deadline {
            self.deadline = self
                .deadline
                .map_or(Some(deadline), |current| Some(current.min(deadline)));
        }
        let later = |p: &OutDatagram| super::packet_send::tag_before(packet.tag, p.tag);
        let behind = q.packets.iter().rev().take_while(|p| later(p)).count();
        q.packets.insert(q.packets.len() - behind, packet);
        q.bytes += len;
        self.packets += 1;
        self.bytes += len;
    }

    fn refresh_deadline(&mut self) {
        self.deadline = self
            .flows
            .iter()
            .flat_map(|q| q.packets.iter().filter_map(|p| p.deadline))
            .min();
    }

    /// Drops the queued originals whose deadline passed; their tags.
    fn expire(&mut self, now: Instant) -> Vec<u64> {
        if self.deadline.is_none_or(|deadline| deadline > now) {
            return Vec::new();
        }
        self.drop_where(|p| p.deadline.is_some_and(|due| due <= now))
    }

    /// Drops the queued originals that `which` names; their tags.
    fn drop_where(&mut self, which: impl Fn(&OutDatagram) -> bool) -> Vec<u64> {
        let mut dropped = Vec::new();
        let before = self.bytes;
        self.flows.retain_mut(|q| {
            q.packets.retain(|p| {
                if which(p) {
                    q.bytes -= p.data.len();
                    self.bytes -= p.data.len();
                    self.packets -= 1;
                    dropped.push(p.tag);
                    false
                } else {
                    true
                }
            });
            !q.packets.is_empty()
        });
        if let Some(domain) = &self.ledger {
            domain.packet_change(false, dropped.len(), before - self.bytes, 0);
        }
        self.refresh_deadline();
        dropped
    }

    pub(super) fn delayed(
        &mut self,
        slot: SendSlot,
        now: Instant,
        target: Option<Duration>,
    ) -> bool {
        let Some(q) = self.flows.get_mut(slot.flow) else {
            return false;
        };
        let packet = &q.packets[slot.place];
        let eligible = packet.at.checked_add(packet.shape_held).unwrap_or(now);
        q.codel.drop(eligible, now, target, q.packets.len() == 1)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DatagramRoute {
    Record(u64),
    Native(u64),
}

impl DatagramRoute {
    fn pipe(self) -> u64 {
        match self {
            Self::Record(id) | Self::Native(id) => id,
        }
    }

    fn channel(self) -> DatagramChannelKind {
        match self {
            Self::Record(_) => DatagramChannelKind::Record,
            Self::Native(_) => DatagramChannelKind::Native,
        }
    }

    fn feedback_path(self) -> (u64, DatagramChannelKind) {
        (self.pipe(), self.channel())
    }
}

/// Where a datagram would go. The estimate is infinite for a native channel
/// without room. A route that is not ready opens by itself: its writer is
/// busy, or the unit waits for room.
#[derive(Clone, Copy, Debug)]
struct Placement {
    eta: f64,
    route: DatagramRoute,
    ready: bool,
}

impl Placement {
    fn compare_eta(&self, other: &Self) -> std::cmp::Ordering {
        self.eta
            .total_cmp(&other.eta)
            .then_with(|| self.route.pipe().cmp(&other.route.pipe()))
    }

    /// The order of an original's routes.
    fn compare(&self, other: &Self) -> std::cmp::Ordering {
        other
            .route
            .channel()
            .cmp(&self.route.channel())
            .then_with(|| other.ready.cmp(&self.ready))
            .then_with(|| self.compare_eta(other))
    }
}

impl OutDatagram {
    pub(super) const fn media(&self) -> Media {
        if self.sequence.is_some() {
            Media::Record
        } else {
            Media::of(self.require_native)
        }
    }

    fn independent_replicas(&self) -> bool {
        self.copy_policy == DatagramCopyPolicy::Adaptive || self.independent_fate
    }
}

fn charge_shape_wait(
    spent: &mut Duration,
    start: Instant,
    end: Instant,
    deadline: Option<Instant>,
    limit: Duration,
) -> Duration {
    let end = deadline.map_or(end, |at| end.min(at));
    let added = end
        .saturating_duration_since(start)
        .min(limit.saturating_sub(*spent));
    *spent += added;
    added
}

fn datagram_replica_charge(bytes: usize) -> u64 {
    bytes.max(1) as u64
}

/// A transmit turn in its urgency level, shared with reliable streams.
pub(super) type SendRank = (usize, u64);

/// A datagram ready for the record writer on one pipe.
#[derive(Clone, Copy)]
pub(super) struct ReadyDatagram {
    pub(super) rank: SendRank,
    /// The queued original. `None` is the copy at the head of this pipe's
    /// queue.
    pub(super) slot: Option<SendSlot>,
}

#[derive(Clone, Copy)]
enum Affinity {
    Any,
    Follow(u64),
    Wait,
}

impl SessionCore {
    fn datagram_affinity(&self, flow: Flow) -> Affinity {
        let Some((id, _)) = flow.filter(|_| self.mp.is_some()) else {
            return Affinity::Any;
        };
        let Some(stream) = self
            .streams
            .key_of(id)
            .and_then(|key| self.streams.get(key))
        else {
            return Affinity::Wait;
        };
        if !stream.local {
            return Affinity::Any;
        }
        let Some(send) = stream.send.as_ref() else {
            return Affinity::Wait;
        };
        let mp = send.mp();
        if mp.open_acked {
            Affinity::Any
        } else {
            mp.open_pipe.map_or(Affinity::Wait, Affinity::Follow)
        }
    }

    pub(super) fn path_capacities(&self, flow: Flow) -> DatagramPath {
        let Some(data_limit) = self
            .peer_tp
            .as_ref()
            .map(super::tp::TpValues::max_datagram_frame_size)
            .filter(|&limit| limit > 0)
        else {
            return DatagramPath::default();
        };
        let Some(prefix) = self.next_datagram_prefix(flow) else {
            return DatagramPath::default();
        };
        let frame_header = 1 + prefix.reserved_len();
        let gate = self.path_gate();
        let mut path = DatagramPath {
            max_payload: self
                .max_datagram_frame()
                .and_then(|frame| frame.checked_sub(frame_header)),
            ..Default::default()
        };
        let affinity = self.datagram_affinity(flow);
        for a in self
            .atts
            .iter()
            .filter(|a| self.datagram_original_eligible(a, gate.as_ref(), affinity))
        {
            let pipe = a.id();
            let record = self
                .datagram_record_limit(pipe)
                .and_then(|limit| limit.checked_sub(frame_header));
            path.path_payload = path.path_payload.max(record);
            if matches!(affinity, Affinity::Any)
                && let Some(ch) = self.channel_for(pipe)
            {
                let prefix = ch.prefix.id().map_or(0, varint::len);
                let protocol = crate::util::usize_sat(data_limit);
                let payload = |size: usize| {
                    size.saturating_sub(prefix)
                        .min(protocol)
                        .checked_sub(frame_header)
                };
                path.native_payload = path.native_payload.max(payload(ch.capacity));
                path.native_room = path.native_room.max(payload(ch.room));
            }
        }
        path.path_payload = path.path_payload.max(path.native_room);
        path.native = path.native_room.is_some();
        path
    }

    fn datagram_original_eligible(
        &self,
        a: &Attachment,
        gate: Option<&Gate>,
        affinity: Affinity,
    ) -> bool {
        // Never on a held pipe, the opening pipe included.
        super::hold::may_send(a.held(), super::hold::SendClass::Data)
            && a.out().is_some_and(super::pipes::OutPipe::takes_new_data)
            && match affinity {
                Affinity::Wait => false,
                Affinity::Follow(pipe) => pipe == a.id(),
                Affinity::Any => self.mp.is_none() || gate.is_some_and(|gate| self.takes(gate, a)),
            }
    }

    /// The largest Datagram Data that an outgoing pipe takes as it is, and
    /// why larger ones cannot leave. Health, preference and the affinity of a
    /// stream change by themselves and are left out. Without a pipe the size
    /// is open, and it is `None` when nothing fits.
    pub(super) fn datagram_data_now(&self, media: Media) -> (Option<usize>, DatagramDrop) {
        let frame = self.peer_tp.as_ref().map_or(0, |peer| {
            crate::util::usize_sat(peer.max_datagram_frame_size())
        });
        let (mut most, mut native, mut pipes) = (None, false, false);
        for a in &self.atts {
            if !a.out().is_some_and(super::pipes::OutPipe::live_or_held) {
                continue;
            }
            pipes = true;
            if media != Media::Record
                && let Some(ch) = self.channel_for(a.id())
            {
                native = true;
                let header = crate::proto::frame::channel::datagram_len(ch.prefix.id(), 0);
                let data = ch.size().checked_sub(header);
                most = most.max(data.map(|data| data.min(frame.saturating_sub(1))));
            }
            if media != Media::Native {
                let record = self.datagram_record_limit(a.id());
                most = most.max(record.and_then(|limit| limit.checked_sub(1)));
            }
        }
        if !pipes {
            most = Some(usize::MAX);
        }
        let reason = if media == Media::Native && pipes && !native {
            DatagramDrop::NoNativePath
        } else {
            DatagramDrop::TooLarge
        };
        (most, reason)
    }

    pub(super) fn datagram_record_limit(&self, id: u64) -> Option<usize> {
        let peer = self.peer_tp.as_ref()?;
        let record =
            crate::util::usize_sat(peer.max_datagram_frame_size().min(peer.max_record_size()));
        let carrier = self.out_ref(id)?.max_record().unwrap_or(usize::MAX);
        Some(record.min(carrier))
    }

    fn datagram_route(
        &self,
        packet: &OutDatagram,
        gate: Option<&Gate>,
        before_shaping: bool,
    ) -> Option<Placement> {
        let prefix = self.datagram_prefix(packet)?;
        let affinity = self.datagram_affinity(packet.flow);
        if matches!(affinity, Affinity::Wait) || self.state >= State::Closing {
            return None;
        }
        let data_len = prefix.encoded_len() + packet.data.len();
        if let Some(pipe) = self.reserved_native_pipe(packet.tag)
            && self.native_original_fits(pipe, gate, affinity, data_len)
        {
            let a = self.att(pipe).expect("eligible pipe");
            if let Ok(place) = self.datagram_placement(a, data_len, true, true, before_shaping) {
                return Some(place);
            }
        }
        self.atts
            .iter()
            .filter_map(|a| {
                if !self.datagram_original_eligible(a, gate, affinity) {
                    return None;
                }
                let native = matches!(affinity, Affinity::Any) && packet.sequence.is_none();
                self.datagram_placement(a, data_len, packet.require_native, native, before_shaping)
                    .ok()
            })
            .min_by(Placement::compare)
    }

    fn native_original_fits(
        &self,
        pipe: u64,
        gate: Option<&Gate>,
        affinity: Affinity,
        data_len: usize,
    ) -> bool {
        matches!(affinity, Affinity::Any)
            && self
                .att(pipe)
                .is_some_and(|a| self.datagram_original_eligible(a, gate, affinity))
            && self.channel_for(pipe).is_some_and(|ch| {
                crate::proto::frame::channel::datagram_len(ch.prefix.id(), data_len) <= ch.room
            })
    }

    pub(super) fn reserved_native_original(&self, pipe: u64, tag: u64) -> Option<usize> {
        let gate = self.path_gate();
        self.dgram().send.iter().position(|p| {
            p.tag == tag
                && self.datagram_prefix(p).is_some_and(|prefix| {
                    self.native_original_fits(
                        pipe,
                        gate.as_ref(),
                        self.datagram_affinity(p.flow),
                        prefix.encoded_len() + p.data.len(),
                    )
                })
        })
    }

    fn datagram_placement(
        &self,
        attachment: &Attachment,
        data_len: usize,
        require_native: bool,
        native: bool,
        before_shaping: bool,
    ) -> Result<Placement, ReplicaDegradation> {
        let out = attachment.out().ok_or(ReplicaDegradation::NoEligiblePipe)?;
        let id = attachment.id();
        let limit = self
            .datagram_record_limit(id)
            .ok_or(ReplicaDegradation::NoEligiblePipe)?;
        let channel = native.then(|| self.channel_for(id)).flatten();
        if let Some((ch, len)) = channel
            .map(|ch| {
                let len = crate::proto::frame::channel::datagram_len(ch.prefix.id(), data_len);
                (ch, len)
            })
            .filter(|&(ch, len)| len <= ch.size())
        {
            let ready = len <= ch.room;
            let travel = self
                .rtt_of(Some(out))
                .unwrap_or_else(|| self.rtt_or_default())
                / 2;
            Ok(Placement {
                eta: if ready {
                    travel.as_secs_f64()
                } else {
                    f64::INFINITY
                },
                route: DatagramRoute::Native(id),
                ready,
            })
        } else if !require_native && data_len < limit {
            Ok(Placement {
                eta: if self.mp.is_some() {
                    self.eta(out, (data_len + 1) as u64)
                } else {
                    0.0
                },
                route: DatagramRoute::Record(id),
                ready: out.open()
                    && !out.limiter_held()
                    && if before_shaping {
                        out.write_idle()
                    } else {
                        !self.shape_delayed(id)
                    },
            })
        } else if require_native && channel.is_none() {
            Err(ReplicaDegradation::NoEligiblePipe)
        } else {
            Err(ReplicaDegradation::Size)
        }
    }

    fn queue_datagram_replicas(
        &mut self,
        route: DatagramRoute,
        packet: &OutDatagram,
        sequence: u64,
    ) {
        let requested = match packet.copy_policy {
            DatagramCopyPolicy::Duplicate(total) => usize::from(total.get()),
            DatagramCopyPolicy::Adaptive => 2,
            DatagramCopyPolicy::Single => return,
        };
        let prefix = DatagramPrefix::Sequenced {
            sequence,
            flow: self.flow_of(packet.flow).expect("same family has a flow"),
        };
        let wire_len = prefix.encoded_len() + packet.data.len();
        let adaptive = packet.copy_policy == DatagramCopyPolicy::Adaptive;
        let independent = packet.independent_replicas();
        let limit = self.config.datagram.copy_limit;
        let count = limit.map_or(requested, |n| requested.min(usize::from(n.get()))) - 1;
        if count == 0 {
            return;
        }
        // Before the OPEN fence no copy is requested: nothing is counted.
        if self.mp.is_some() && !matches!(self.datagram_affinity(packet.flow), Affinity::Any) {
            return;
        }
        if self.mp.is_none() {
            if !adaptive {
                self.dgram_mut()
                    .stats
                    .replica_degradation
                    .count(ReplicaDegradation::NoEligiblePipe, count as u64);
            }
            return;
        }
        let urgent = adaptive
            && packet.urgent.unwrap_or_else(|| {
                packet
                    .flow
                    .is_some_and(|(id, _)| self.datagram_urgency(Some(id)) <= 2)
            });
        let mut targets = Vec::new();
        for i in 0..count {
            // Copies never evict an original. The allowance covers only the
            // copies that an Adaptive packet decides on.
            let room = self.packet_fits(None, self.dgram().held_send(), packet.data.len())
                && (!adaptive || datagram_replica_charge(packet.data.len()) <= self.replica_room());
            let target = if !room {
                // Short of budget a nonurgent Adaptive copy is not evaluated,
                // and so not counted.
                if adaptive && !urgent {
                    break;
                }
                Err(ReplicaDegradation::Budget)
            } else if adaptive {
                match self.adaptive_target(route, packet, wire_len, urgent) {
                    Err(_) if !urgent => break,
                    target => target,
                }
            } else {
                self.pick_datagram_replica(route.pipe(), packet, wire_len, &targets)
            };
            let target = match target {
                Ok(target) => target,
                Err(reason) => {
                    self.dgram_mut()
                        .stats
                        .replica_degradation
                        .count(reason, (count - i) as u64);
                    break;
                }
            };
            targets.push(target.pipe());
            let turn = self.streams.next_send_turn();
            let adaptive = adaptive.then(|| {
                self.bind_adaptive_pair(route.feedback_path(), target.feedback_path(), urgent)
            });
            let at = self.now;
            let d = self.dgram_mut();
            let copies = d.copies.get_or_insert_with(Box::default);
            if copies.ledger.is_none() {
                copies.ledger.clone_from(&d.send.ledger);
            }
            copies.insert(
                target.pipe(),
                DatagramReplica {
                    original: route.pipe(),
                    prefix,
                    data: packet.data.clone(),
                    at,
                    #[cfg(all(feature = "tokio", not(loom)))]
                    handoff: packet.handoff.clone(),
                    deadline: packet.deadline,
                    require_native: packet.require_native,
                    independent,
                    adaptive,
                    shape_held: Duration::ZERO,
                },
                turn,
            );
        }
        if !targets.is_empty() {
            self.channel_kick();
        }
    }

    fn pick_datagram_replica(
        &self,
        source: u64,
        packet: &OutDatagram,
        wire_len: usize,
        selected: &[u64],
    ) -> Result<DatagramRoute, ReplicaDegradation> {
        let mut reason = ReplicaDegradation::NoEligiblePipe;
        let chosen = self
            .datagram_replica_candidates(source, packet, wire_len, selected)
            .filter_map(|place| match place {
                Ok(place) => Some(place),
                Err(failure) => {
                    reason = reason.max(failure);
                    None
                }
            })
            .min_by(Placement::compare_eta);
        chosen.map(|place| place.route).ok_or(reason)
    }

    fn datagram_replica_candidates<'a>(
        &'a self,
        source: u64,
        packet: &'a OutDatagram,
        wire_len: usize,
        selected: &'a [u64],
    ) -> impl Iterator<Item = Result<Placement, ReplicaDegradation>> + 'a {
        let original = self.att(source);
        let next_tier = original.and_then(|a| self.next_replica_tier(a.send_tier()));
        self.atts
            .iter()
            .filter(|target| !selected.contains(&target.id()))
            .filter_map(move |target| {
                let original = original?;
                let place = self
                    .place_datagram_replica(original, target, next_tier, wire_len, packet, selected)
                    .and_then(|place| {
                        // A copy may wait for a writer in the middle of a
                        // batch, not for a limiter.
                        let held = matches!(place.route, DatagramRoute::Record(_))
                            && target.out().is_none_or(super::pipes::OutPipe::limiter_held);
                        let adaptive = packet.copy_policy == DatagramCopyPolicy::Adaptive;
                        if held || adaptive && !place.ready {
                            Err(ReplicaDegradation::NoEligiblePipe)
                        } else if self.datagram_can_arrive(place.eta, packet.deadline) {
                            Ok(place)
                        } else {
                            Err(ReplicaDegradation::Deadline)
                        }
                    });
                Some(place)
            })
    }

    fn place_datagram_replica(
        &self,
        original: &Attachment,
        target: &Attachment,
        next_tier: Option<u64>,
        wire_len: usize,
        packet: &OutDatagram,
        selected: &[u64],
    ) -> Result<Placement, ReplicaDegradation> {
        use super::path::redundancy::independent_fates;
        let independent = packet.independent_replicas();
        self.check_datagram_replica(original, target, next_tier, independent)?;
        if independent
            && selected.iter().any(|&id| {
                self.att(id)
                    .is_none_or(|prev| !independent_fates(prev, target))
            })
        {
            return Err(ReplicaDegradation::Fate);
        }
        self.datagram_placement(target, wire_len, packet.require_native, true, false)
    }

    fn check_datagram_replica(
        &self,
        original: &Attachment,
        target: &Attachment,
        next_tier: Option<u64>,
        independent: bool,
    ) -> Result<(), ReplicaDegradation> {
        if !self.replica_eligible(original, target, next_tier) {
            return Err(ReplicaDegradation::NoEligiblePipe);
        }
        if independent && !super::path::redundancy::independent_fates(original, target) {
            return Err(ReplicaDegradation::Fate);
        }
        Ok(())
    }

    fn adaptive_target(
        &mut self,
        route: DatagramRoute,
        packet: &OutDatagram,
        wire_len: usize,
        urgent: bool,
    ) -> Result<DatagramRoute, ReplicaDegradation> {
        if urgent {
            return self.pick_datagram_replica(route.pipe(), packet, wire_len, &[]);
        }
        let mut candidates: Vec<_> = self
            .datagram_replica_candidates(route.pipe(), packet, wire_len, &[])
            .filter_map(Result::ok)
            .collect();
        candidates.sort_unstable_by(Placement::compare_eta);
        let target = candidates.into_iter().find_map(|place| {
            self.datagram_impairment(route.feedback_path(), place.route.feedback_path())
                .then_some(place.route)
        });
        if target.is_none() {
            self.clear_datagram_impairment(route.feedback_path());
        }
        target.ok_or(ReplicaDegradation::NoEligiblePipe)
    }

    fn datagram_can_arrive(&self, eta: f64, deadline: Option<Instant>) -> bool {
        deadline.is_none_or(|deadline| {
            deadline > self.now && eta <= deadline.saturating_duration_since(self.now).as_secs_f64()
        })
    }

    fn datagram_replica_route(
        &self,
        target: u64,
        copy: &DatagramReplica,
        before_shaping: bool,
    ) -> Result<Placement, ReplicaDegradation> {
        let source = self
            .att(copy.original)
            .ok_or(ReplicaDegradation::NoEligiblePipe)?;
        let target = self.att(target).ok_or(ReplicaDegradation::NoEligiblePipe)?;
        let next_tier = self.next_replica_tier(source.send_tier());
        self.check_datagram_replica(source, target, next_tier, copy.independent)?;
        let place = self.datagram_placement(
            target,
            copy.wire_len(),
            copy.require_native,
            true,
            before_shaping,
        )?;
        if copy.adaptive.as_ref().is_some_and(|pair| {
            pair.channel() != place.route.channel() || !self.adaptive_pair_current(pair)
        }) {
            return Err(ReplicaDegradation::NoEligiblePipe);
        }
        (!place.ready || self.datagram_can_arrive(place.eta, copy.deadline))
            .then_some(place)
            .ok_or(ReplicaDegradation::Deadline)
    }

    pub(crate) fn datagrams_pending(&self) -> bool {
        let state = self.dgram();
        !state.send.is_empty()
            || state
                .copies
                .as_ref()
                .is_some_and(|copies| copies.waiting().items != 0)
    }

    /// Drops the copies whose original's or own pipe takes no more data.
    pub(super) fn prune_datagram_replicas(&mut self) {
        let Some(mut copies) = self.dgram.as_deref_mut().and_then(|d| d.copies.take()) else {
            return;
        };
        let gone = copies.retain(|target, copy| {
            self.out_ref(target)
                .is_some_and(super::pipes::OutPipe::takes_new_data)
                && self.att(copy.original).is_some()
        });
        copies.forget(|target| self.out_ref(target).is_some());
        self.dgram_mut().copies = Some(copies);
        self.copies_left(ReplicaDegradation::NoEligiblePipe, gone);
    }

    /// Counts copies that left unsent. One of them may have held a native
    /// plan.
    fn copies_left(&mut self, reason: ReplicaDegradation, count: u64) {
        if count != 0 {
            self.dgram_mut()
                .stats
                .replica_degradation
                .count(reason, count);
            self.constrain_native_flows();
        }
    }

    fn drop_datagram_replica(&mut self, target: u64, reason: ReplicaDegradation) {
        let copies = self.dgram_mut().copies.as_deref_mut();
        if copies.and_then(|c| c.pop(target, None)).is_some() {
            self.copies_left(reason, 1);
        }
    }

    /// Gives up the oldest waiting copies until an original of `len` bytes
    /// fits beside the rest.
    pub(super) fn evict_copies(&mut self, len: usize) {
        loop {
            let d = self.dgram();
            let held = d.held_send().less(d.send.replacements(None));
            if self.packet_fits(None, held, len) {
                return;
            }
            let Some(target) = d.copies.as_ref().and_then(|copies| copies.oldest()) else {
                return;
            };
            self.drop_datagram_replica(target, ReplicaDegradation::Budget);
        }
    }

    /// A candidate on the current writer. A replica whose path became
    /// invalid also makes the writer ready so the queue can release it.
    pub(super) fn datagram_replica_due(&self, route: DatagramRoute) -> bool {
        self.dgram()
            .copies
            .as_ref()
            .and_then(|copies| copies.head(route.pipe()))
            .is_some_and(|copy| {
                self.datagram_replica_route(route.pipe(), copy, false)
                    .map_or(true, |place| place.ready && place.route == route)
            })
    }

    /// The copy at the head of the pipe's queue if it goes by `route` now.
    /// A native writer has thereby chosen it. The record writer still
    /// arbitrates, and then asks [`Self::refuse_datagram_replica`].
    pub(super) fn next_datagram_replica_for(
        &mut self,
        route: DatagramRoute,
        planned: Option<u64>,
    ) -> Option<&DatagramReplica> {
        let target = route.pipe();
        loop {
            let copy = self.dgram().copies.as_ref()?.head(target)?;
            if planned.is_some_and(|sequence| sequence != copy.sequence()) {
                return None;
            }
            match self.datagram_replica_route(target, copy, false) {
                Ok(place) if place.ready && place.route == route => {}
                Ok(_) => return None,
                Err(reason) => {
                    self.drop_datagram_replica(target, reason);
                    continue;
                }
            }
            if matches!(route, DatagramRoute::Native(_))
                && self.refuse_datagram_replica(target, planned.is_some())
            {
                continue;
            }
            return self.dgram().copies.as_ref()?.head(target);
        }
    }

    /// Whether the chosen head of the pipe's copies is dropped as it
    /// leaves: an Adaptive one beyond the allowance, or any that waited too
    /// long unless shaping selected it before.
    pub(super) fn refuse_datagram_replica(&mut self, target: u64, planned: bool) -> bool {
        let (limit, now) = (self.config.datagram.queue_delay, self.now);
        let room = self.replica_room();
        let Some(copies) = self.dgram_mut().copies.as_deref_mut() else {
            return false;
        };
        let beyond = copies.head(target).is_some_and(|copy| {
            copy.adaptive.is_some() && datagram_replica_charge(copy.data.len()) > room
        });
        let reason = if beyond {
            ReplicaDegradation::Budget
        } else if !planned && copies.delayed(target, now, limit) {
            ReplicaDegradation::NoEligiblePipe
        } else {
            return false;
        };
        self.drop_datagram_replica(target, reason);
        true
    }

    pub(super) fn native_replica_for_wait(
        &self,
        pipe: u64,
        sequence: u64,
    ) -> Option<&DatagramReplica> {
        let head = self.dgram().copies.as_ref()?.head(pipe)?;
        (head.sequence() == sequence).then_some(head)
    }

    /// Takes the head of the pipe's copies for its dispatch.
    pub(super) fn dispatch_datagram_replica(&mut self, route: DatagramRoute) {
        let turn = self.streams.next_send_turn();
        let state = self.dgram_mut();
        let copies = state.copies.as_deref_mut().expect("queued replica");
        let copy = copies
            .pop(route.pipe(), Some(turn))
            .expect("queued replica");
        let bytes = copy.data.len();
        if matches!(route, DatagramRoute::Native(_)) {
            copies.submit_native(bytes);
        }
        state.stats.dispatch(route, true, bytes as u64);
        if copy.adaptive.is_some() {
            self.replica_bytes(datagram_replica_charge(bytes), true);
        }
        if let DatagramRoute::Record(pipe) = route {
            self.datagram_bytes_moved(pipe, PipeHalf::Outbound, bytes as u64);
        }
        self.note_datagram_dispatch((route.pipe(), route.channel()), copy.sequence());
    }

    fn datagram_urgency(&self, stream: Option<u64>) -> usize {
        usize::from(
            match stream {
                None => crate::proto::frame::Priority::LOCAL_DEFAULT,
                Some(id) => self
                    .streams
                    .key_of(id)
                    .and_then(|key| self.priority(key))
                    .unwrap_or(crate::proto::frame::Priority::LOCAL_DEFAULT),
            }
            .urgency(),
        )
    }

    fn replica_rank(&self, target: u64) -> Option<SendRank> {
        let copies = self.dgram().copies.as_ref()?;
        let copy = copies.head(target)?;
        let stream = match copy.prefix {
            DatagramPrefix::Sequenced {
                flow: crate::proto::payload::Flow::Stream { stream_id, .. },
                ..
            } => Some(stream_id),
            _ => None,
        };
        Some((self.datagram_urgency(stream), copies.turn(target)?))
    }

    /// The dispatch a queued packet could use without a reliable shaping hold.
    fn ready_datagram_route(
        &self,
        packet: &OutDatagram,
        gate: Option<&Gate>,
    ) -> Option<DatagramRoute> {
        if !self.datagram_flow_open(packet.flow) {
            return None;
        }
        let place = self.datagram_route(packet, gate, true)?;
        (place.ready && self.datagram_can_arrive(place.eta, packet.deadline)).then_some(place.route)
    }

    /// A shaping hold of a Flow's head also holds its otherwise ready successors.
    fn ready_shape_flow<'a>(
        &'a self,
        packets: &'a VecDeque<OutDatagram>,
        gate: Option<&'a Gate>,
    ) -> impl Iterator<Item = &'a OutDatagram> {
        packets
            .iter()
            .filter(move |packet| self.ready_datagram_route(packet, gate).is_some())
    }

    fn datagram_wait_left(&self, spent: Duration, deadline: Option<Instant>) -> Duration {
        let left = self.shaping_rules().max_added_delay.saturating_sub(spent);
        deadline.map_or(left, |at| left.min(at.saturating_duration_since(self.now)))
    }

    pub(super) fn record_flow_budget(&self, pipe: u64) -> Duration {
        self.datagram_flow_budget(DatagramRoute::Record(pipe))
    }

    pub(super) fn datagram_flow_budget(&self, route: DatagramRoute) -> Duration {
        if !self.datagrams_pending() {
            return Duration::MAX;
        }
        let gate = self.path_gate();
        let originals = self
            .dgram()
            .send
            .flows
            .iter()
            .filter(|flow| {
                self.ready_datagram_route(&flow.packets[0], gate.as_ref()) == Some(route)
            })
            .flat_map(|flow| self.ready_shape_flow(&flow.packets, gate.as_ref()))
            .map(|packet| self.datagram_wait_left(packet.shape_held, packet.deadline));
        let replicas = self
            .dgram()
            .copies
            .iter()
            .flat_map(|copies| copies.iter())
            .filter(|&(target, copy)| {
                target == route.pipe() && self.ready_replica_route(target, copy) == Some(route)
            })
            .map(|(_, copy)| self.datagram_wait_left(copy.shape_held, copy.deadline));
        originals.chain(replicas).min().unwrap_or(Duration::MAX)
    }

    fn ready_replica_route(&self, target: u64, copy: &DatagramReplica) -> Option<DatagramRoute> {
        let place = self.datagram_replica_route(target, copy, true).ok()?;
        place.ready.then_some(place.route)
    }

    fn datagram_wait_end(&self, route: DatagramRoute) -> Option<Instant> {
        match route {
            DatagramRoute::Record(pipe) => self.record_shaping_wait(pipe),
            DatagramRoute::Native(pipe) => self.native_shaping_wait(pipe),
        }
        .filter(|&end| end > self.now)
    }

    /// The owner charges each queued unit once for elapsed shaping time,
    /// irrespective of which writer held its Flow. Queueing, expiry, route
    /// changes and writer completions advance the clock before changing eligibility.
    pub(super) fn advance_datagram_waits(&mut self, until: Instant) {
        if !self.datagrams_pending() {
            return;
        }
        let now = self.now;
        let limit = self.shaping_rules().max_added_delay;
        let gate = self.path_gate();
        let mut originals = Vec::new();
        for (flow, queue) in self.dgram().send.flows.iter().enumerate() {
            let head = &queue.packets[0];
            let Some(route) = self.ready_datagram_route(head, gate.as_ref()) else {
                continue;
            };
            let Some(end) = self.datagram_wait_end(route) else {
                continue;
            };
            for (index, packet) in queue.packets.iter().enumerate() {
                if self.ready_datagram_route(packet, gate.as_ref()).is_some() {
                    originals.push((flow, index, end, route));
                }
            }
        }
        let mut replicas = Vec::new();
        for (index, (target, copy)) in self
            .dgram()
            .copies
            .iter()
            .flat_map(|c| c.iter())
            .enumerate()
        {
            let Some(route) = self.ready_replica_route(target, copy) else {
                continue;
            };
            if let Some(end) = self.datagram_wait_end(route) {
                replicas.push((index, end, route));
            }
        }
        for (flow, index, end, route) in originals {
            let packet = &mut self.dgram_mut().send.flows[flow].packets[index];
            let added = charge_shape_wait(
                &mut packet.shape_held,
                now.max(packet.at),
                until.min(end),
                packet.deadline,
                limit,
            );
            let spent = packet.shape_held;
            self.note_datagram_delay(route, now + added, added, spent);
        }
        // Both passes visit the copies in the same order.
        let mut held = Vec::with_capacity(replicas.len());
        let mut replicas = replicas.into_iter().peekable();
        let copies = self.dgram.as_deref_mut().and_then(|d| d.copies.as_mut());
        for (index, copy) in copies.into_iter().flat_map(|c| c.iter_mut()).enumerate() {
            let Some((_, end, route)) = replicas.next_if(|&(i, ..)| i == index) else {
                continue;
            };
            let added = charge_shape_wait(
                &mut copy.shape_held,
                now,
                until.min(end),
                copy.deadline,
                limit,
            );
            held.push((route, added, copy.shape_held));
        }
        for (route, added, spent) in held {
            self.note_datagram_delay(route, now + added, added, spent);
        }
    }

    pub(super) fn ready_record_datagram(&mut self, pipe: u64) -> Option<ReadyDatagram> {
        let route = DatagramRoute::Record(pipe);
        let original = self.next_datagram_flow(route);
        let replica = self
            .next_datagram_replica_for(route, None)
            .is_some()
            .then(|| self.replica_rank(pipe))
            .flatten();
        match (original, replica) {
            // An original goes before the copies of its urgency.
            (Some((slot, rank)), replica) if replica.is_none_or(|copy| rank.0 <= copy.0) => {
                Some(ReadyDatagram {
                    rank,
                    slot: Some(slot),
                })
            }
            (_, replica) => replica.map(|rank| ReadyDatagram { rank, slot: None }),
        }
    }

    pub(super) fn next_datagram_flow(&self, route: DatagramRoute) -> Option<(SendSlot, SendRank)> {
        let send = &self.dgram().send;
        if send.is_empty() {
            return None;
        }
        let gate = self.path_gate();
        let mut best = None;
        for (index, flow) in send.flows.iter().enumerate() {
            let rank = (self.datagram_urgency(flow.stream), flow.turn);
            if best.is_some_and(|(_, current)| current <= rank) {
                continue;
            }
            if let Some(place) = self.leaving_datagram(&flow.packets, route, gate.as_ref()) {
                best = Some((SendSlot { flow: index, place }, rank));
            }
        }
        best
    }

    /// The entry of a send Flow that can leave by `route` now: the head, or
    /// the first behind it that does not wait while the head waits for its
    /// path. Datagrams have no order among themselves. A shaper plans the
    /// entries in their order, so a session with one keeps to it.
    fn leaving_datagram(
        &self,
        packets: &VecDeque<OutDatagram>,
        route: DatagramRoute,
        gate: Option<&Gate>,
    ) -> Option<usize> {
        let leaves = |packet: &OutDatagram, place: &Placement| {
            place.ready
                && route == place.route
                && self.datagram_can_arrive(place.eta, packet.deadline)
        };
        let head = packets.front().expect("nonempty flow");
        if self.reserved_native_pipe(head.tag).is_some() {
            return None;
        }
        let place = self.datagram_route(head, gate, false);
        if let Some(place) = &place
            && leaves(head, place)
        {
            return Some(0);
        }
        let waits = place.is_none_or(|place| {
            let idle = |pipe| {
                self.out_ref(pipe)
                    .is_some_and(super::pipes::OutPipe::write_idle)
            };
            !place.ready || matches!(place.route, DatagramRoute::Record(pipe) if !idle(pipe))
        });
        if packets.len() == 1
            || !waits
            || self.shaped()
            || !self.features.carrier_datagrams && self.atts.len() == 1
        {
            return None;
        }
        // The path depends on the size. What lies between two sizes that do
        // not leave does not leave either.
        let (mut low, mut high) = (head.data.len(), head.data.len());
        for (i, packet) in packets.iter().enumerate().take(PASS_REACH).skip(1) {
            let (len, same) = (packet.data.len(), packet.media() == head.media());
            if same && (low..=high).contains(&len) {
                continue;
            }
            let place = self.datagram_route(packet, gate, false);
            if place.is_some_and(|place| leaves(packet, &place)) {
                return Some(i);
            }
            if same {
                (low, high) = (low.min(len), high.max(len));
            }
        }
        None
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn plan_splice_datagrams(
        &mut self,
        flow: (super::StreamKey, u64),
        sizes: impl ExactSizeIterator<Item = usize> + Clone,
        options: ResolvedDatagramOptions,
        policy: SendPolicy,
    ) -> Result<PacketRepresentation, super::DatagramError> {
        if options
            .deadline
            .is_some_and(|deadline| deadline <= self.now)
        {
            return Err(super::DatagramError::Dropped(DatagramDrop::Deadline));
        }
        let remaining = (varint::MAX + 1).saturating_sub(self.dgram().next_sequence);
        if remaining < sizes.len() as u64 {
            return Err(super::DatagramError::SequenceExhausted);
        }
        let largest = sizes.clone().max().unwrap_or(0);
        let selected = self.stream_packet_representation(flow, largest, options, policy)?;
        if let PacketRepresentation::Datagram { .. } = selected
            && !self.splice_group_fits(flow.0, sizes)
        {
            return Err(super::DatagramError::Dropped(DatagramDrop::QueueOverflow));
        }
        Ok(selected)
    }

    /// Whether the bounds hold with a whole group beside what makes no room.
    #[cfg(all(feature = "tokio", not(loom)))]
    fn splice_group_fits(
        &mut self,
        key: super::StreamKey,
        sizes: impl Iterator<Item = usize>,
    ) -> bool {
        let mut group = QueueCharge::EMPTY;
        sizes.for_each(|size| group.add(size));
        let stream = self.stream_send_charge(key).join(group);
        let session = self.dgram().firm_charge().join(group);
        group.items == 0
            || self.packets_within(Some(key), stream) && self.packets_within(None, session)
    }

    /// Admits all splice children under the same target state before making
    /// any of them visible to ordinary datagram dispatch.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn commit_splice_datagrams(
        &mut self,
        flow: (super::StreamKey, u64),
        data: &[bytes::Bytes],
        options: ResolvedDatagramOptions,
        policy: SendPolicy,
        mut payment: Option<&mut super::splice_handoff::Prepayment<'_>>,
    ) -> Result<PacketRepresentation, super::DatagramError> {
        let selected =
            self.plan_splice_datagrams(flow, data.iter().map(bytes::Bytes::len), options, policy)?;
        let PacketRepresentation::Datagram { stream_id, context } = selected else {
            return Ok(selected);
        };
        let id = self.stream_id(flow.0).map_err(|error| match error {
            super::StreamError::Blocked => super::DatagramError::Blocked,
            _ => super::DatagramError::ClosedStream,
        })?;
        debug_assert_eq!(stream_id, id);
        let children = data
            .iter()
            .map(|child| {
                self.back_datagram(
                    child.clone(),
                    &mut crate::proto::memory::WritePlan::default(),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        for child in children {
            let mut packet = self.outgoing_datagram(Some((id, context)), child, options);
            if let Some(payment) = payment.as_mut() {
                let handoff = payment.prepare(packet.data.len());
                payment.accept(&handoff);
                packet.handoff = Some(handoff);
            }
            self.evict_copies(packet.data.len());
            let turn = self.streams.next_send_turn();
            let dgram = self.dgram_mut();
            dgram.send.queue(packet, turn);
        }
        self.constrain_native_flows();
        self.prepare_datagram_dispatch();
        self.channel_kick();
        Ok(selected)
    }

    pub(super) fn outgoing_datagram(
        &self,
        flow: Flow,
        data: Chunk,
        options: ResolvedDatagramOptions,
    ) -> OutDatagram {
        OutDatagram {
            flow,
            data,
            at: self.now,
            deadline: options.deadline,
            require_native: options.require_native,
            sequence: None,
            copy_policy: options.copies,
            urgent: options.urgent,
            independent_fate: options.independent_fate,
            tag: 0,
            shape_held: Duration::ZERO,
            #[cfg(all(feature = "tokio", not(loom)))]
            handoff: None,
        }
    }

    pub(super) fn datagram_send_deadline(&self) -> Option<Instant> {
        self.dgram()
            .send
            .deadline
            .into_iter()
            .chain(
                self.dgram()
                    .copies
                    .as_ref()
                    .and_then(|copies| copies.deadline()),
            )
            .min()
    }

    pub(super) fn expire_send_datagrams(&mut self) {
        let was_full = self.datagram_queue_full();
        let Some(d) = self.dgram.as_deref_mut() else {
            return;
        };
        let now = self.now;
        let late = d
            .copies
            .as_deref_mut()
            .filter(|copies| copies.deadline().is_some_and(|at| at <= now))
            .map_or(0, |copies| {
                copies.retain(|_, copy| copy.deadline.is_none_or(|at| at > now))
            });
        let expired = d.send.expire(now);
        d.stats
            .drops
            .count(DatagramDrop::Deadline, expired.len() as u64);
        self.copies_left(ReplicaDegradation::Deadline, late);
        self.datagram_room_returned(was_full);
        if !expired.is_empty() {
            for tag in expired {
                self.send_datagram_left(
                    tag,
                    Some(crate::shaping::RuntimeReason::ApplicationExpired),
                );
            }
            self.channel_kick();
        }
    }

    fn drop_datagrams_missing_eta(&mut self) {
        if self.datagram_send_deadline().is_none() {
            return;
        }
        let gate = self.path_gate();
        loop {
            let late = self.dgram().send.iter().position(|packet| {
                let Some(deadline) = packet.deadline else {
                    return false;
                };
                self.datagram_route(packet, gate.as_ref(), false)
                    .is_some_and(|place| {
                        place.ready
                            && place.eta
                                > deadline.saturating_duration_since(self.now).as_secs_f64()
                    })
            });
            let Some(i) = late else {
                return;
            };
            self.remove_send_datagram(i, crate::shaping::RuntimeReason::ApplicationExpired);
            self.count_datagram_drop(DatagramDrop::Deadline, 1);
        }
    }

    pub(super) fn prepare_datagram_dispatch(&mut self) {
        if !self.datagrams_pending() {
            return;
        }
        self.expire_send_datagrams();
        self.drop_datagrams_missing_eta();
        self.discard_oversized_datagram_heads();
    }

    /// Drops the heads that no path takes any more.
    pub(super) fn discard_oversized_datagram_heads(&mut self) {
        let Some(max_frame) = self.structural_datagram_frame_limit() else {
            self.discard_unsendable_datagrams(DatagramDrop::NotNegotiated);
            return;
        };
        let now =
            [Media::Any, Media::Native, Media::Record].map(|m| (m, self.datagram_data_now(m)));
        loop {
            let invalid = self
                .dgram()
                .send
                .iter()
                .enumerate()
                .find_map(|(i, packet)| {
                    let data = self
                        .datagram_prefix(packet)
                        .map(|prefix| prefix.encoded_len() + packet.data.len());
                    let of = now.iter().find(|(media, _)| *media == packet.media());
                    let (most, cause) = of.expect("every kind").1;
                    let reason = if !self.datagram_flow_open(packet.flow) {
                        DatagramDrop::FlowClosed
                    } else if packet.require_native && !self.features.carrier_datagrams {
                        DatagramDrop::NoNativePath
                    } else if data.is_none_or(|data| data >= max_frame) {
                        DatagramDrop::TooLarge
                    } else if data > most {
                        cause
                    } else {
                        return None;
                    };
                    Some((i, reason))
                });
            let Some((i, reason)) = invalid else {
                break;
            };
            self.remove_send_datagram(i, crate::shaping::RuntimeReason::Cancelled);
            self.count_datagram_drop(reason, 1);
        }
    }
}
