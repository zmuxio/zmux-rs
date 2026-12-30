//! Admissions that protect outstanding connection credit on the live ledger.

use std::sync::Arc;

use super::{PipeError, SessionCore, recv_store::ReceiveStore};
use crate::ConnectError;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
use crate::proto::memory::{Funds, OwnUse};
use crate::proto::memory::{Ledger, OfferShare, ReceiveWindow, Reservation};
use crate::proto::receive::MAX_CLASS;

/// Smallest initial `MAX_DATA` accepted when admission reduces the requested value.
pub(super) const MIN_INITIAL: u64 = 16 * 1024;

/// A reader may acquire Sealed framing after admission. Its expanded
/// key and a complete record can coexist. Retired roots need separate grants.
const RECORD_WORK: u64 = crate::proto::receive::FRAMED_RECORD as u64;
const INBOUND_WORK: u64 = RECORD_WORK + crate::proto::seal::Opener::KEY_WORK as u64;

/// Hello verification, key exchange, and the outgoing reply or confirm may
/// overlap while the carrier's setup bytes are still present.
const JOIN_WORK: u64 = 3 * MAX_CLASS as u64;

use ReceiveStore as Store;

// Core, shared handles, bootstrap, the first stream slab (even for one
// stream), and the first event allocation. These are managed control
// storage, distinct from the credit and byte-copy workspaces.
pub(super) const CONTROL: u64 = (size_of::<SessionCore>()
    + size_of::<super::Config>()
    + size_of::<super::Meter>()
    + 4 * size_of::<usize>()
    + size_of::<super::tuner::Tuner>()
    + Ledger::CONTROL
    + super::pipes::Attachment::CONTROL
    + size_of::<super::mpath::Mp>()
    + super::stream::Slab::FIRST_PAGE
    + super::streams::RETIREMENT
    + 4 * size_of::<super::CoreEvent>()) as u64;

// One framed record each way, one compaction destination, one loan and
// the storage that keeps writes going on a full budget. The compaction and
// loan owners can receive the largest allocator root.
const RECEIVE_FIXED: u64 = CONTROL
    + 2 * MAX_CLASS as u64
    + INBOUND_WORK
    + RECORD_WORK
    + ReceiveStore::BASE_COST
    + 4 * size_of::<(u64, usize, usize)>() as u64
    + super::stream::SEND_SPACE;

pub(super) fn batches([bidi, uni]: [u64; 2], stream_window: u64) -> [u64; 2] {
    let step = stream_window / 4;
    [bidi.min((step / 512).max(1)), uni.min((step / 256).max(1))]
}

#[cfg(test)]
const ADMISSION_BATCH: u64 = super::config::DEFAULT_INITIAL_STREAM_RECEIVE_WINDOW / 4 / 512;

#[cfg(test)]
fn configured_batch(config: &super::Config) -> [u64; 2] {
    batches(
        [
            config.max_incoming_streams,
            config.max_incoming_uni_streams.initial(),
        ],
        config.windows.initial_stream_receive_window,
    )
}

fn fit_batch(batch: [u64; 2], slots: u64) -> Option<[u64; 2]> {
    let n = batch[0].max(batch[1]);
    if n == 0 {
        return Some(batch);
    }
    let at = |k: u64| {
        batch.map(|v| {
            u64::try_from((u128::from(k) * u128::from(v)).div_ceil(u128::from(n))).unwrap()
        })
    };
    let (mut lo, mut hi) = (0, n);
    while lo < hi {
        let k = lo + (hi - lo).div_ceil(2);
        if at(k).iter().sum::<u64>() <= slots {
            lo = k;
        } else {
            hi = k - 1;
        }
    }
    (lo != 0).then(|| at(lo))
}

fn bootstrap_fixed(peer_directions: u64, transport: u64) -> Option<u64> {
    RECEIVE_FIXED
        .checked_add(peer_directions.checked_mul(ReceiveStore::DIRECTION_COST)?)?
        .checked_add(transport)
}

#[cfg(all(test, any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) fn minimum_listener_admission(config: &super::Config) -> u64 {
    bootstrap_fixed(
        u64::from(config.max_incoming_streams != 0)
            + u64::from(config.max_incoming_uni_streams.initial() != 0),
        0,
    )
    .and_then(|fixed| fixed.checked_add(Store::cost(MIN_INITIAL)))
    .unwrap_or(u64::MAX)
}

/// Direction-local backing can leave as the direction is discarded. The
/// shared arenas retain their descriptor allowance until they can be freed.
#[derive(Debug)]
struct DirectionCredit {
    grant: Reservation,
    slots: [u64; 3],
    arena_slots: u64,
}

const LOCAL: usize = 2;
// A local unidirectional stream needs a stream slot and a scheduler
// entry, but consumes neither receive positions nor receive descriptors.
const SEND_SLOT: u64 = super::stream::Slab::SEND as u64;

// Price from the immutable offer. A single-pipe session needs neither
// the multipath indexes nor the retained ACK, loss and copy directories.
pub(super) fn send_price(config: &super::Config) -> u64 {
    if config.offers_multipath() {
        SEND_SLOT + super::stream::Slab::MULTIPATH as u64
    } else {
        SEND_SLOT
    }
}

fn private_price(send: u64) -> u64 {
    Store::DIRECTION_PRIVATE + (send - SEND_SLOT)
}

fn direction_price(send: u64) -> u64 {
    Store::DIRECTION_COST + (send - SEND_SLOT)
}

impl DirectionCredit {
    fn receive_bytes(&self, cost: u64) -> u64 {
        self.arena_slots * Store::DIRECTION_ARENA
            + self.slots.iter().sum::<u64>() * private_price(cost)
    }

    fn open_send(&mut self, cost: u64, live: u64) -> bool {
        if self.grant.bytes() - self.receive_bytes(cost) > live * cost {
            return true;
        }
        if self.grant.grow_units(cost, 1) == 0 {
            return false;
        }
        self.grant
            .domain()
            .update_floor(0, cost, |g| g.metadata_reserve += cost);
        true
    }

    fn reusable(&self) -> u64 {
        self.arena_slots - self.slots.iter().sum::<u64>()
    }

    fn try_fund(&mut self, slots: [u64; 3], cost: u64) -> bool {
        let added: u64 = slots
            .iter()
            .zip(self.slots)
            .map(|(new, old)| new - old)
            .sum();
        let new_arena = added.saturating_sub(self.reusable());
        let Some(bytes) = added
            .checked_mul(private_price(cost))
            .and_then(|bytes| bytes.checked_add(new_arena.checked_mul(Store::DIRECTION_ARENA)?))
        else {
            return false;
        };
        let Some(total) = self.grant.bytes().checked_add(bytes) else {
            return false;
        };
        if !self.grant.resize_growth(total) {
            return false;
        }
        self.grant
            .domain()
            .update_floor(0, bytes, |g| g.metadata_reserve += bytes);
        self.arena_slots += new_arena;
        self.slots = slots;
        true
    }

    fn fund_peer(&mut self, d: usize, target: u64, cost: u64) -> u64 {
        let wanted = target.saturating_sub(self.slots[d]);
        if wanted == 0 {
            return target;
        }
        let reuse = self
            .grant
            .grow_units(private_price(cost), wanted.min(self.reusable()));
        let fresh = self.grant.grow_units(direction_price(cost), wanted - reuse);
        let added = reuse * private_price(cost) + fresh * direction_price(cost);
        self.grant
            .domain()
            .update_floor(0, added, |g| g.metadata_reserve += added);
        self.arena_slots += fresh;
        self.slots[d] += reuse + fresh;
        self.slots[d].min(target)
    }

    fn retire(&mut self, receive: Option<(usize, u64)>, (sends, floor): (u64, u64), cost: u64) {
        if let Some((d, keep)) = receive {
            self.slots[d] = self.slots[d].min(keep);
        }
        // Every receive direction already pays for a slab entry. Keep
        // the rest of the pinned pages at the lower send-only price.
        // Their vacant slots can be reused even at the budget limit.
        let uncovered = floor.saturating_sub(self.slots.iter().sum());
        let required = self.receive_bytes(cost) + sends.max(uncovered) * cost;
        let refund = self.grant.bytes() - required;
        if refund != 0 {
            self.grant
                .domain()
                .update_floor(refund, 0, |g| g.metadata_reserve -= refund);
            assert!(self.grant.resize(required));
        }
    }

    fn release_arena(&mut self) {
        let excess = self.reusable();
        if excess != 0 {
            self.grant
                .domain()
                .update_floor(excess * Store::DIRECTION_ARENA, 0, |g| {
                    g.metadata_reserve -= excess * Store::DIRECTION_ARENA;
                });
            assert!(
                self.grant
                    .resize(self.grant.bytes() - excess * ReceiveStore::DIRECTION_ARENA)
            );
            self.arena_slots -= excess;
        }
    }
}

/// The session promise covers W, paid unread bytes and any retained
/// evidence. Vacant slots above that total can also back the next record.
#[derive(Clone, Copy)]
pub(super) struct WindowPlan {
    window: u64,
    extra: u64,
    paid: u64,
    cap: u64,
    record: u64,
}

impl WindowPlan {
    fn turnover(self, window: u64, replaced: u64) -> u64 {
        self.record.min(
            self.cap
                .max(window)
                .saturating_sub(self.paid.saturating_add(replaced)),
        )
    }

    fn peak(self, window: u64, replaced: u64) -> u64 {
        let q = self.turnover(window, replaced);
        // The store's monotone price includes relocation, so the last
        // prefix is the peak. Round only after combining the positions.
        Store::cost(
            window
                .saturating_add(self.extra)
                .saturating_add(replaced)
                .saturating_add(q),
        )
    }

    fn allowance(self, (bytes, peak): (u64, u64)) -> u64 {
        let limit = Store::affordable(bytes)
            .min(Store::MAX_POSITIONS)
            .saturating_sub(self.extra);
        let positions = Store::affordable(peak).saturating_sub(self.extra);
        let q = self.turnover(self.window, 0);
        let mut high = limit.min(positions.saturating_sub(q));
        // Only an automatic cap rising past its floor near full occupancy
        // can make q depend on the proposed W.
        if q < self.record && high > self.cap {
            let mut low = self.cap;
            while low < high {
                let mid = low + (high - low).div_ceil(2);
                if self.peak(mid, 0) <= peak {
                    low = mid;
                } else {
                    high = mid - 1;
                }
            }
            high = low;
        }
        high.max(self.window)
    }
}

#[derive(Debug)]
pub(super) struct ReceiveCredit {
    // Admission work can move to the reader or loan allocator. It remains
    // unavailable to a writer for the lifetime of this endpoint.
    fixed: u64,
    descriptor_capacity: u64,
    grant: Reservation,
    #[cfg(all(feature = "tokio", not(loom)))]
    transport: Option<Reservation>,
    /// High watermark of promised and still-buffered positions. Free slots
    /// remain available in both arenas and can fund newly promised bytes.
    window: ReceiveWindow,
    directions: DirectionCredit,
    // A driver's control request is distinct from any application writer.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    control_wait: std::sync::Weak<crate::proto::memory::BudgetWait>,
    blocked_at: Option<u64>,
    streams_blocked_at: [Option<(u64, u64)>; 2],
}

impl Drop for ReceiveCredit {
    fn drop(&mut self) {
        #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
        super::probes::forget(self.grant.domain());
        self.grant.domain().set_own_size(0);
        self.grant
            .domain()
            .update_floor(self.fixed + self.directions.grant.bytes(), 0, |g| {
                g.metadata_reserve -= Store::BASE_COST + self.directions.grant.bytes();
                g.unspent_progress_workspace -= RECEIVE_FIXED - CONTROL - Store::BASE_COST;
                g.carrier_committed -= self.fixed - RECEIVE_FIXED;
            });
        self.grant
            .domain()
            .descriptor_capacity(self.descriptor_capacity, 0);
    }
}

impl ReceiveCredit {
    pub(super) fn fund_handles(
        &self,
        grant: &mut Option<Reservation>,
        bytes: u64,
    ) -> Result<(), u64> {
        let epoch = self.grant.release_epoch();
        if let Some(g) = grant {
            if g.resize(bytes) {
                return Ok(());
            }
        } else if let Some(g) = self.grant.reserve(bytes) {
            *grant = Some(g);
            return Ok(());
        }
        Err(epoch)
    }

    pub(super) fn set_descriptor_capacity(&mut self, capacity: u64) {
        self.grant
            .domain()
            .descriptor_capacity(self.descriptor_capacity, capacity);
        self.descriptor_capacity = capacity;
    }

    pub(super) fn admit(
        (ledger, offer): (&Arc<Ledger>, Option<&mut OfferShare>),
        wanted: u64,
        transport: u64,
        send: u64,
        batch: [u64; 2],
    ) -> Result<(Self, u64), ConnectError> {
        // Trusted trace hooks can override the protocol parameters below
        // the minimum. Application configuration always passes validation.
        let unit = direction_price(send);
        let minimum = wanted.min(MIN_INITIAL);
        let fixed = bootstrap_fixed(0, transport).ok_or(ConnectError::MemoryBudget)?;
        let (mut grant, mut window, [bidi, uni]) = ledger
            .reserve_receive(offer, |room| {
                let available = room.checked_sub(fixed)?;
                let slots = available.checked_sub(Store::cost(minimum))? / unit;
                let counts = fit_batch(batch, slots)?;
                let cost = counts.iter().sum::<u64>() * unit;
                let positions = wanted.min(Store::affordable(available - cost));
                Some((fixed + cost, Store::cost(positions), counts))
            })
            .ok_or(ConnectError::MemoryBudget)?;
        let batch_slots = bidi + uni;
        ledger.update_floor(0, fixed + batch_slots * unit, |g| {
            g.metadata_reserve += Store::BASE_COST + batch_slots * unit;
            g.unspent_progress_workspace += RECEIVE_FIXED - CONTROL - Store::BASE_COST;
            g.carrier_committed += transport;
        });
        ledger.set_own_size(super::stream::SEND_SPACE);
        // Window growth is optional; opening a bidirectional stream is not.
        // Growth leaves one local direction funded, and a released one
        // returns to that reserve.
        window.keep_free(unit);
        #[cfg(all(feature = "tokio", not(loom)))]
        let transport = (transport != 0).then(|| grant.split_off(transport));
        #[cfg(not(all(feature = "tokio", not(loom))))]
        drop(grant.split_off(transport));
        let positions = Store::affordable(window.bytes());
        let directions = DirectionCredit {
            grant: grant.split_off(batch_slots * unit),
            slots: [bidi, uni, 0],
            arena_slots: batch_slots,
        };
        Ok((
            Self {
                fixed,
                descriptor_capacity: 0,
                grant,
                #[cfg(all(feature = "tokio", not(loom)))]
                transport,
                window,
                directions,
                #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
                control_wait: std::sync::Weak::new(),
                blocked_at: None,
                streams_blocked_at: [None; 2],
            },
            positions,
        ))
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(super) fn domain(&self) -> &Arc<Ledger> {
        self.grant.domain()
    }

    pub(super) fn initial_stream_limits(&self) -> [u64; 2] {
        let [bidi, uni, _] = self.directions.slots;
        [bidi, uni]
    }

    pub(super) fn positions(&self) -> u64 {
        Store::affordable(self.window.bytes())
    }

    pub(super) fn possible(&self, plan: WindowPlan) -> u64 {
        plan.allowance(self.window.limits_now())
    }

    pub(super) fn grow(&mut self, plan: WindowPlan, target: u64) -> Option<u64> {
        self.window.grow_optional(|limits| {
            // The budget can change between quotation and commitment.
            let target = target.min(plan.allowance(limits));
            (target > plan.window).then(|| {
                (
                    Store::cost(target + plan.extra),
                    plan.peak(target, 0),
                    target,
                )
            })
        })
    }

    fn join_work(&self) -> Result<JoinWork, PipeError> {
        let grant = self
            .grant
            .reserve(JOIN_WORK)
            .ok_or(PipeError::MemoryBudget)?;
        Ok(JoinWork {
            _grant: Arc::new(grant.continuation()),
        })
    }

    fn open_direction(&mut self, cost: u64) -> bool {
        let mut slots = self.directions.slots;
        slots[LOCAL] += 1;
        self.directions.try_fund(slots, cost)
    }

    fn stream_release_epoch(&self, d: usize, limit: u64) -> Option<u64> {
        self.streams_blocked_at[d]
            .and_then(|(blocked_limit, epoch)| (blocked_limit == limit).then_some(epoch))
    }

    fn release_unused(&mut self, needed: u64) {
        self.window
            .shrink(Store::cost(needed.min(self.positions())));
        self.directions.release_arena();
    }

    fn reserve(&mut self, positions: u64, peak: impl FnOnce(u64) -> u64) -> u64 {
        if positions <= self.positions() {
            self.window.set_peak(peak(positions));
            self.blocked_at = None;
            return positions;
        }
        let epoch = self.grant.release_epoch();
        let fund = || {
            self.window.grow(|room| {
                let n = positions
                    .min(Store::affordable(room))
                    .min(Store::MAX_POSITIONS);
                (Store::cost(n), peak(n))
            });
        };
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        crate::proto::memory::BudgetWait::attempt(self.control_wait.upgrade().as_deref(), fund);
        #[cfg(not(all(any(feature = "tokio", feature = "blocking"), not(loom))))]
        fund();
        let granted = self.positions().min(positions);
        self.blocked_at = (granted < positions).then_some(epoch);
        granted
    }
}

/// The working grant travels with the handshake instead of an attachment ID.
/// Its work may survive the attachment, for example during an outgoing write.
#[derive(Debug, Clone)]
pub(crate) struct JoinWork {
    _grant: Arc<crate::proto::memory::Continuation>,
}

impl SessionCore {
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn link_growth(&mut self, growth: Arc<crate::atomic::AtomicI64>) {
        if let Some(credit) = &mut self.receive_credit {
            credit.window.growth_limit = Some(growth);
        }
    }

    pub(super) fn loans(&mut self) -> &Arc<super::recv_buf::ReadLoans> {
        if self.read_loans.get().is_none() {
            self.init_loans(super::recv_buf::ReadLoans::default());
        }
        self.read_loans.get().expect("funded loan pool")
    }

    pub(super) fn init_loans(&mut self, mut loans: super::recv_buf::ReadLoans) -> bool {
        if self.read_loans.get().is_some() {
            return false;
        }
        if let Some(credit) = &mut self.receive_credit {
            loans.fund(credit.grant.split_off(MAX_CLASS as u64));
        }
        self.read_loans.set(Arc::new(loans)).is_ok()
    }

    pub(crate) fn write_domain(&self) -> Option<&Arc<Ledger>> {
        self.receive_credit
            .as_ref()
            .map(|credit| credit.grant.domain())
    }

    pub(super) fn memory_stats(&self, stats: &super::SessionStats) -> crate::SessionMemory {
        let Some(credit) = &self.receive_credit else {
            return crate::SessionMemory::default();
        };
        let send = self.streams.send_flow();
        let recv = self.streams.recv_flow();
        let d = self.dgram();
        let metadata = credit.directions.grant.bytes() + Store::BASE_COST;
        let workspace = RECEIVE_FIXED - CONTROL - Store::BASE_COST;
        let (generation, committed, overflow, growth, writes) = credit.grant.domain().session_cut();
        let metadata = metadata + writes.metadata;
        let carrier = (credit.fixed - RECEIVE_FIXED).saturating_add(growth);
        let unspent = workspace.saturating_sub(writes.workspace);
        let unfulfilled = credit.window.bytes() - writes.fulfilled;
        let live = committed
            .saturating_sub(metadata)
            .saturating_sub(unfulfilled)
            .saturating_sub(unspent);
        crate::SessionMemory {
            generation,
            committed,
            overflow,
            net_releasable: committed
                .saturating_sub(writes.continuing)
                .saturating_sub(writes.callback)
                .saturating_sub(writes.committed),
            foreign: writes.foreign,
            gap_pinned: writes.gap_pinned,
            workspace_in_use: writes.workspace,
            reserved_uncommitted: writes.core,
            asyncio_queued: writes.queued,
            asyncio_flushing: writes.flushing,
            asyncio_committed: writes.committed,
            unfulfilled_credit_reserve: unfulfilled,
            metadata_reserve: metadata,
            unspent_progress_workspace: unspent,
            live_unique_backing: live,
            core_committed: committed
                .saturating_sub(carrier)
                .saturating_sub(writes.committed),
            carrier_committed: carrier,
            carrier_backing: growth,
            send_buffered: stats.send_buffered,
            recv_buffered: stats.recv_buffered,
            retained: stats.retained,
            preamble_unsent: send.preamble_unsent,
            preamble_in_flight: self.mp.as_ref().map_or(0, |mp| mp.preamble_in_flight),
            flight_bytes: self.mp.as_ref().map_or(0, |mp| mp.retained()),
            outstanding_credit: recv
                .unsettled(recv.limit_sent)
                .saturating_sub(recv.buffered),
            datagram_send_bytes: d.held_send_bytes() as u64,
            datagram_receive_bytes: d.index.total as u64,
            datagram_backing: writes.packet_roots,
            datagram_receive_entries: d.index.entries,
            receive_descriptor_capacity: credit.descriptor_capacity,
            datagram_metadata: d.index.entries * Self::RECV_METADATA as u64
                + (d.held_send_items() * size_of::<super::OutDatagram>()) as u64,
            capsule_backing: d.capsule_bytes as u64,
            loaned: writes.loaned,
        }
    }

    /// Whether no release of other work can make room for `additional`
    /// bytes under the current limit.
    pub(crate) fn impossible_grant(&self, additional: u64) -> bool {
        let Some(credit) = &self.receive_credit else {
            return false;
        };
        self.impossible_at_limit(additional, credit.grant.domain().snapshot().limit)
    }

    /// [`Self::impossible_grant`] for stream data: what fits in the
    /// session's own send space stays possible under any limit.
    pub(super) fn impossible_write(&self, need: u64, limit: Option<u64>) -> bool {
        self.impossible_at_limit(need, limit)
            && self
                .write_domain()
                .is_none_or(|domain| need > domain.own_size())
    }

    fn impossible_at_limit(&self, additional: u64, limit: Option<u64>) -> bool {
        let (Some(credit), Some(limit)) = (&self.receive_credit, limit) else {
            return false;
        };
        let permanent = credit
            .fixed
            .saturating_add(credit.directions.grant.bytes())
            .saturating_add(credit.window.initial_bytes());
        additional > limit.saturating_sub(permanent)
    }

    pub(crate) fn current_budget_epoch(&self) -> Option<u64> {
        self.receive_credit
            .as_ref()
            .map(|credit| credit.grant.release_epoch())
    }

    #[inline]
    pub(crate) fn wake_memory_waiters(&mut self) -> bool {
        let changed = self.refresh_pressure();
        let renewed = self.retry_held();
        (self.memory_blocked_at.is_some() && self.resume_memory_waiters()) || changed || renewed
    }

    // With no room for another handle, keep the already funded protocol
    // slot until either a handle or budget space becomes available.
    pub(super) fn retry_ended(&mut self, freed: bool) -> bool {
        let Some(epoch) = self.streams.handles_blocked_at() else {
            return false;
        };
        if !freed && Some(epoch) == self.current_budget_epoch() {
            return false;
        }
        self.streams.resume_handles();
        let before = self.streams.len();
        let ready: Vec<_> = self
            .streams
            .keys()
            .filter(|&k| self.streams.get(k).is_some_and(|s| !s.shutdown_pending()))
            .collect();
        for k in ready {
            self.try_discard(k);
        }
        self.streams.len() < before
    }

    pub(super) fn retry_held(&mut self) -> bool {
        let retired = self.retry_ended(false) | self.retry_growth();
        let held = self.streams.recv_flow().held;
        if held != 0
            && self.receive_credit.as_ref().is_some_and(|c| {
                c.blocked_at
                    .is_some_and(|epoch| epoch != c.grant.release_epoch())
            })
        {
            self.settle_receive();
            return retired || self.streams.recv_flow().held < held;
        }
        retired
    }

    #[cold]
    fn resume_memory_waiters(&mut self) -> bool {
        if self.memory_blocked_at == self.current_budget_epoch() {
            return false;
        }
        self.memory_blocked_at = None;
        if std::mem::take(&mut self.memory_opener) {
            self.push_event(super::CoreEvent::StreamsAvailable(super::Dir::Bidi));
        }
        let mut writers = std::mem::take(&mut self.memory_writers);
        for (key, ..) in writers.drain(..) {
            self.notify_writable(key);
        }
        self.memory_writers = writers;
        true
    }

    /// Gives the inbound work reservation to the I/O owner after bootstrap.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn take_bootstrap_reader(&mut self) -> Option<Reservation> {
        Some(self.receive_credit.as_mut()?.grant.split_off(INBOUND_WORK))
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn reserve_reader(&self) -> Result<Option<Reservation>, PipeError> {
        self.reserve_work(INBOUND_WORK)
    }

    pub(super) fn reserve_work(&self, bytes: u64) -> Result<Option<Reservation>, PipeError> {
        self.receive_credit
            .as_ref()
            .map(|memory| memory.grant.reserve(bytes).ok_or(PipeError::MemoryBudget))
            .transpose()
    }

    /// Detaches the bootstrap transport grant so that physical teardown, not
    /// protocol retirement, returns the memory.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn take_bootstrap_transport(&mut self) -> Option<Reservation> {
        self.receive_credit.as_mut()?.transport.take()
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn reserve_writer(&self) -> Result<Option<Reservation>, PipeError> {
        self.reserve_work(crate::proto::memory::WriteWorkspace::COST)
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn reserve_transport(&self, bytes: u64) -> Result<Option<Reservation>, PipeError> {
        self.reserve_work(bytes)
    }

    pub(super) fn reserve_join_work(&self) -> Result<Option<JoinWork>, PipeError> {
        self.receive_credit
            .as_ref()
            .map(ReceiveCredit::join_work)
            .transpose()
    }

    /// Once the FIFO opener owns its dependency, a later driver turn
    /// cannot consume or retain the opener's grant.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn take_open_dependency(&mut self, dir: super::Dir) -> Option<(u64, u64)> {
        self.memory_opener = false;
        let epoch = self.memory_blocked_at?;
        if self.memory_writers.is_empty() {
            self.memory_blocked_at = None;
        }
        let credit = self.receive_credit.as_ref()?;
        let cost = if dir == super::Dir::Uni {
            send_price(&self.config)
        } else if credit.directions.reusable() == 0 {
            direction_price(send_price(&self.config))
        } else {
            private_price(send_price(&self.config))
        };
        Some((epoch, cost))
    }

    pub(crate) fn open_impossible(&self, dir: super::Dir) -> bool {
        self.receive_credit.as_ref().is_some_and(|credit| {
            if dir == super::Dir::Uni {
                return self.streams.slot_counts().0 == 0
                    && self.impossible_grant(send_price(&self.config));
            }
            // A live local slot can be independently returned and reused.
            credit.directions.slots[LOCAL] == 0
                && self.impossible_grant(if credit.directions.reusable() == 0 {
                    direction_price(send_price(&self.config))
                } else {
                    private_price(send_price(&self.config))
                })
        })
    }

    pub(super) fn reserve_local_slot(&mut self, dir: super::Dir) -> bool {
        let cost = send_price(&self.config);
        self.receive_credit.as_mut().is_none_or(|credit| match dir {
            super::Dir::Bidi => credit.open_direction(cost),
            super::Dir::Uni => credit
                .directions
                .open_send(cost, self.streams.slot_counts().0),
        })
    }

    /// Extends the receive commitment before granting more peer slots.
    pub(super) fn reserve_peer_directions(&mut self, [bidi, uni]: [u64; 2]) -> bool {
        let cost = send_price(&self.config);
        self.receive_credit.as_mut().is_none_or(|credit| {
            let old = credit.directions.slots;
            credit
                .directions
                .try_fund([old[0].max(bidi), old[1].max(uni), old[LOCAL]], cost)
        })
    }

    pub(super) fn peer_stream_growth_ready(&self, d: usize) -> bool {
        let remote = self.streams.remote_dir(d);
        remote.needs_batch()
            && self.receive_credit.as_ref().is_none_or(|credit| {
                credit
                    .stream_release_epoch(d, remote.limit_sent)
                    .is_none_or(|epoch| epoch != credit.grant.release_epoch())
            })
    }

    pub(super) fn grow_peer_stream_credit(&mut self, d: usize) {
        let remote = self.streams.remote_dir(d);
        let (older, wire_limit) = (remote.initial, remote.limit_sent);
        let target = if remote.activating() {
            remote.target
        } else {
            remote.target.min(older.saturating_add(
                batches(
                    [remote.target; 2],
                    self.config.windows.initial_stream_receive_window,
                )[d],
            ))
        };
        let target = target
            .min(super::config::MAX_STREAM_CREDIT.saturating_sub(remote.discarded))
            .max(older);
        let cost = send_price(&self.config);
        let limit = self.receive_credit.as_mut().map_or(target, |credit| {
            let epoch = credit.grant.release_epoch();
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            let allowed = crate::proto::memory::BudgetWait::attempt(
                credit.control_wait.upgrade().as_deref(),
                || credit.directions.fund_peer(d, target, cost),
            );
            #[cfg(not(all(any(feature = "tokio", feature = "blocking"), not(loom))))]
            let allowed = credit.directions.fund_peer(d, target, cost);
            credit.streams_blocked_at[d] =
                (allowed <= older && target > older).then_some((wire_limit, epoch));
            allowed
        });
        self.streams.peer_stream_growth(d, limit);
        self.settle_receive();
    }

    pub(super) fn release_local_slot(&mut self, dir: super::Dir) {
        let cost = send_price(&self.config);
        if let Some(credit) = &mut self.receive_credit {
            let release =
                (dir == super::Dir::Bidi).then(|| (LOCAL, credit.directions.slots[LOCAL] - 1));
            credit
                .directions
                .retire(release, self.streams.slot_counts(), cost);
        }
    }

    pub(super) fn release_peer_receive(&mut self, d: usize) {
        let cost = send_price(&self.config);
        if let Some(credit) = &mut self.receive_credit {
            let keep = self.streams.committed_peer_direction(d);
            credit
                .directions
                .retire(Some((d, keep)), self.streams.slot_counts(), cost);
        }
    }

    /// Unread bytes with replacement credit and protected gaps have their
    /// own positions in the grant. Only the remainder can back a stream.
    pub(super) fn funded_window(&self) -> u64 {
        let f = self.streams.recv_flow();
        self.receive_credit.as_ref().map_or(f.window, |credit| {
            let extra = f.unsettled(f.credit()).saturating_sub(f.window);
            let keep = f.window.max(f.limit_sent.saturating_sub(f.released));
            keep.min(credit.positions().saturating_sub(extra))
        })
    }

    /// Keep the working window and all outstanding promises. The grant
    /// also pays for buffered replacements and protected receive history.
    pub(super) fn return_surplus(&mut self) {
        let f = self.streams.recv_flow();
        let needed = f.unsettled(f.credit().max(f.limit_sent));
        if let Some(credit) = &mut self.receive_credit
            && needed < credit.positions()
        {
            credit.window.shrink(Store::cost(needed));
        }
    }

    /// A lower current window can shed allocations once no ranges still
    /// use their indices. Outstanding advertised credit continues to count.
    pub(super) fn reclaim_receive_space(&mut self, idle: bool) {
        if idle || self.streams.memory_pressure() {
            self.return_surplus();
        }
        let flow = self.streams.recv_flow();
        if flow.buffered != 0 || flow.has_protected_history() {
            return;
        }
        let Some(credit) = &mut self.receive_credit else {
            return;
        };
        let needed = flow.unsettled(flow.limit_sent).max(flow.window);
        let excess = credit.positions().saturating_sub(needed);
        let reclaim_small = idle || self.streams.memory_pressure();
        let unused_limit = if reclaim_small { 0 } else { needed / 2 };
        if !idle && excess <= unused_limit && !(reclaim_small && credit.directions.reusable() != 0)
        {
            return;
        }
        // A busy reader routinely drains between window updates. Keep
        // only storage still covered after returning the surplus credit.
        let funded = if reclaim_small {
            0
        } else {
            Store::funded_rows(needed.min(credit.positions()))
        };
        if self.receive.discard_unused(funded) {
            if idle && !self.streams.memory_pressure() {
                // An idle driver will register its next input afresh.
                // Pressure cleanup can run inside tick(), after the
                // current input registered its root but before parsing.
                self.recv_refs.current = Vec::new();
            }
            let tally = self.recv_refs.tally.get_mut();
            if tally.capacity() > funded {
                *tally = Vec::new();
            } else {
                tally.clear();
            }
            credit.grant.domain().trim_receive_index(funded);
            self.recv_refs.retired_at_most = 0;
            self.recv_refs.referenced_at_least = 0;
            credit.release_unused(needed);
        }
    }

    pub(super) fn max_data_ready(&self) -> bool {
        let flow = self.streams.recv_flow();
        flow.update_pending
            && self.receive_credit.as_ref().is_none_or(|credit| {
                credit
                    .blocked_at
                    .is_none_or(|epoch| epoch != credit.grant.release_epoch())
                    || flow.unsettled(flow.limit_sent) < credit.positions()
            })
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn watch_receive_budget(
        &mut self,
        slot: &mut Option<Arc<crate::proto::memory::BudgetWait>>,
        waker: &std::task::Waker,
    ) -> bool {
        if self.state < super::State::Closing
            && let Some(credit) = &self.receive_credit
            && let Some(epoch) = credit
                .blocked_at
                .into_iter()
                .chain(self.growth_wait())
                .chain(self.memory_blocked_at)
                .chain(self.streams.handles_blocked_at())
                .chain((0..2).filter_map(|d| {
                    let remote = self.streams.remote_dir(d);
                    if !remote.needs_batch() {
                        return None;
                    }
                    credit.stream_release_epoch(d, remote.limit_sent)
                }))
                .min()
        {
            let mut need = u64::MAX;
            if self.memory_opener || credit.streams_blocked_at.iter().any(Option::is_some) {
                need = if credit.directions.reusable() > 0 {
                    private_price(send_price(&self.config))
                } else {
                    direction_price(send_price(&self.config))
                };
            }
            if credit.blocked_at.is_some() {
                // Held bytes can also be waiting on the listener alone.
                // Observe releases without taking an unusable host offer.
                let next = if self.streams.recv_flow().held != 0 {
                    0
                } else {
                    Store::cost(credit.positions() + 1) - credit.window.bytes()
                };
                need = need.min(next);
            }
            if self.streams.handles_blocked_at().is_some() || self.growth_wait().is_some() {
                need = 0;
            }
            // The writers draw the send space themselves once woken.
            let mut own = OwnUse::None;
            for &(_, cost, source) in &self.memory_writers {
                need = need.min(cost);
                if source == Funds::Own {
                    own = OwnUse::Watch;
                }
            }
            let domain = credit.grant.domain();
            let retry = domain.watch(epoch, need, slot, waker, false, own);
            self.receive_credit.as_mut().unwrap().control_wait =
                Arc::downgrade(slot.as_ref().unwrap());
            return retry;
        }
        if self.state < super::State::Closing
            && let Some(credit) = &self.receive_credit
            && (self.config.memory_budget.is_some() || credit.window.growth_limit.is_some())
        {
            return credit
                .grant
                .domain()
                .observe(self.streams.memory_pressure(), slot, waker);
        }
        *slot = None;
        false
    }

    pub(super) fn settle_local_recv(&mut self, key: super::StreamKey) {
        if self.streams.settle_local_recv(key) {
            self.settle_receive();
        }
    }

    pub(super) fn window_plan(&self) -> WindowPlan {
        self.plan_with_cap(self.buffer_cap())
    }

    fn plan_with_cap(&self, cap: u64) -> WindowPlan {
        let flow = self.streams.recv_flow();
        WindowPlan {
            window: flow.window,
            extra: flow.unsettled(flow.credit()).saturating_sub(flow.window),
            paid: flow.buffered - flow.held,
            cap,
            record: self.local_tp().max_record_size(),
        }
    }

    /// Fund unread originals and their replacements before releasing credit.
    /// A short grant leaves the remainder held, never a debt against growth.
    pub(super) fn settle_receive(&mut self) {
        let cap = self.buffer_cap();
        self.streams.refresh_receive_cap(cap);
        self.settle_with_cap(cap);
    }

    // Receive and consume already refreshed the cap for this flow change.
    pub(super) fn settle_with_cap(&mut self, cap: u64) {
        let plan = self.plan_with_cap(cap);
        let held = self.streams.recv_flow().held;
        let eligible = if held == 0 || self.memory_pressure() {
            0
        } else {
            held.min(plan.cap.saturating_sub(plan.paid))
        };
        let base = plan.window + plan.extra;
        let replaced = if let Some(credit) = &mut self.receive_credit {
            if eligible == 0 {
                credit.window.set_peak(plan.peak(plan.window, 0));
                if base <= credit.positions() {
                    credit.blocked_at = None;
                }
                return;
            }
            credit
                .reserve(base + eligible, |n| {
                    plan.peak(plan.window, n.saturating_sub(base))
                })
                .saturating_sub(base)
        } else {
            eligible
        };
        self.streams.release_held(replaced);
    }

    /// Reserves a new absolute `MAX_DATA` before it is written into a batch.
    pub(super) fn reserve_receive_credit(&mut self, wanted: u64) -> u64 {
        let flow = self.streams.recv_flow();
        let plan = self.window_plan();
        let outstanding = flow.unsettled(wanted);
        let positions = outstanding.min(ReceiveStore::MAX_POSITIONS);
        let granted = self.receive_credit.as_mut().map_or(positions, |credit| {
            if positions <= credit.positions() && positions == outstanding {
                if flow.held == 0 {
                    credit.blocked_at = None;
                }
                return positions;
            }
            let granted = credit.reserve(positions, |_| plan.peak(plan.window, 0));
            if granted < outstanding && credit.blocked_at.is_none() {
                credit.blocked_at = Some(credit.grant.release_epoch());
            }
            granted
        });
        wanted
            .saturating_sub(outstanding.saturating_sub(granted))
            .max(flow.limit_sent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::memory::Funds;

    /// A client that sends early data under credit it only assumes, for at
    /// most one stream, with the limit of its budget below use.
    fn early() -> (SessionCore, std::time::Instant) {
        use super::super::{Config, EarlyData, Role};
        let mut config = Config {
            memory_budget: Some(crate::MemoryBudget::new(None)),
            ..Config::default()
        };
        config.security.early_data = EarlyData::default().with_carrier_early_data(true);
        let now = std::time::Instant::now();
        let mut core = SessionCore::new(config, Role::Client, Some(Role::Client), now).unwrap();
        let remembered = crate::proto::params::TransportParameters {
            initial_max_data: Some(1 << 20),
            initial_max_streams_uni: Some(1),
            initial_max_stream_data_uni: Some(1 << 16),
            ..Default::default()
        };
        assert!(core.assume_remembered(&remembered));
        (core, now)
    }

    #[test]
    fn a_rejection_of_early_data_returns_the_send_space() {
        let (mut core, now) = early();
        let key = core.open(super::super::Dir::Uni).unwrap();
        let ledger = core.write_domain().unwrap().clone();
        ledger.set_limit(Some(0));
        let before = ledger.snapshot().used;
        assert_eq!(core.write(key, &[1; 1000]).unwrap(), 1000);
        let drawn = ledger.own_drawn();
        assert!(drawn != 0 && ledger.snapshot().used == before);
        core.carrier_early_data_settled(false, now);
        assert_eq!(ledger.own_drawn(), 0);
        assert_eq!(ledger.snapshot().used, before + drawn);
        // Nor does the stream get any before it has credit again.
        assert_eq!(core.write(key, &vec![1; 64 << 10]).unwrap(), 24);
        assert_eq!(core.write(key, &[1]).unwrap(), 0);
        assert_eq!(ledger.own_drawn(), 0);
    }

    #[test]
    fn streams_the_peer_does_not_admit_leave_the_send_space() {
        use super::super::{CoreEvent, Dir};
        let (mut core, _) = early();
        let first = core.open(Dir::Uni).unwrap();
        let second = core.open(Dir::Uni).unwrap();
        let ledger = core.write_domain().unwrap().clone();
        ledger.set_limit(Some(0));
        assert_eq!(core.write(second, &[1]).unwrap(), 0);
        assert_eq!(ledger.own_drawn(), 0);
        while core.poll_event().is_some() {}
        core.reset(first, crate::VarInt::ZERO).unwrap();
        let woken = |event| matches!(event, CoreEvent::StreamWritable(key) if key == second);
        assert!(std::iter::from_fn(|| core.poll_event()).any(woken));
        assert_eq!(core.write(second, &[1]).unwrap(), 1);
    }

    #[test]
    fn local_send_slot_is_funded_before_open_and_returned_on_retirement() {
        use super::super::{Config, Dir, Role};
        let mut core = SessionCore::new(
            Config::default(),
            Role::Client,
            None,
            std::time::Instant::now(),
        )
        .unwrap();
        let ledger = core.write_domain().unwrap().clone();
        let initial = ledger.snapshot().used;
        ledger.set_limit(Some(initial));
        assert!(!core.reserve_local_slot(Dir::Uni));
        ledger.set_limit(Some(initial + SEND_SLOT));
        assert!(core.reserve_local_slot(Dir::Uni));
        assert_eq!(ledger.snapshot().used, initial + SEND_SLOT);
        core.release_local_slot(Dir::Uni);
        assert_eq!(ledger.snapshot().used, initial);
    }

    #[test]
    fn ended_handles_release_direction_grants_and_pay_only_for_storage() {
        use super::super::{Config, Dir, Role};
        let mut core = SessionCore::new(
            Config::default(),
            Role::Client,
            None,
            std::time::Instant::now(),
        )
        .unwrap();
        let ledger = core.write_domain().unwrap().clone();
        let initial = ledger.snapshot().used;
        let mut held = Vec::new();
        for _ in 0..64 {
            let key = core.open(Dir::Uni).unwrap();
            core.reset(key, crate::VarInt::ZERO).unwrap();
            held.push(key);
            assert_eq!(core.streams.slot_counts(), (0, 0));
        }
        let storage = ledger.snapshot().used - initial;
        assert!(storage > 0 && storage < SEND_SLOT * 64);
        for key in held {
            core.release(key);
        }
        assert_eq!(ledger.snapshot().used, initial);
    }

    #[test]
    fn sparse_stream_pages_stay_funded_and_reusable_until_reclaimed() {
        use super::super::{Config, Dir, Role, UniCredit};
        let mut core = SessionCore::new(
            Config {
                max_incoming_streams: 0,
                max_incoming_uni_streams: UniCredit::Limit(0),
                ..Config::default()
            },
            Role::Client,
            None,
            std::time::Instant::now(),
        )
        .unwrap();
        let ledger = core.write_domain().unwrap().clone();
        let initial = ledger.snapshot().used;
        let mut keys: Vec<_> = (0..257).map(|_| core.open(Dir::Uni).unwrap()).collect();
        let last = keys.pop().unwrap();
        let retire = |core: &mut SessionCore, key| {
            let stream = core.streams.remove(key).unwrap();
            core.streams.recycle(stream);
            core.release_local_slot(Dir::Uni);
        };
        for key in keys {
            retire(&mut core, key);
        }
        let (live, pinned) = core.streams.slot_counts();
        assert_eq!(live, 1);
        assert!(pinned > live);
        let funded = initial + pinned * SEND_SLOT;
        assert_eq!(ledger.snapshot().used, funded);
        ledger.set_limit(Some(funded));
        let reused = core.open(Dir::Uni).unwrap();
        assert_eq!(ledger.snapshot().used, funded);
        retire(&mut core, reused);
        retire(&mut core, last);
        assert_eq!(ledger.snapshot().used, initial);
    }

    #[test]
    fn standalone_admission_uses_the_actual_budget_and_preserves_both_targets() {
        use crate::proto::session::{BIDI, Config, Role, UNI, UniCredit};
        let now = std::time::Instant::now();
        for memory_budget in [None, Some(crate::MemoryBudget::default())] {
            let config = Config {
                max_incoming_streams: 4 * ADMISSION_BATCH,
                max_incoming_uni_streams: UniCredit::Limit(3 * ADMISSION_BATCH),
                memory_budget: memory_budget.clone(),
                ..Config::default()
            };
            let mut core = SessionCore::new(config, Role::Client, None, now).unwrap();
            let params = core.local_parameters();
            assert_eq!(params.initial_max_streams_bidi, Some(ADMISSION_BATCH));
            assert_eq!(params.initial_max_streams_uni, Some(2 * ADMISSION_BATCH));
            let ledger = core.receive_credit.as_ref().unwrap().grant.domain().clone();
            if let Some(budget) = memory_budget {
                assert!(budget.0.same_budget(&ledger));
            }
            let entry = ledger.snapshot().used;
            ledger.set_limit(Some(entry));
            for (d, batches) in [(BIDI, 4), (UNI, 3)] {
                assert_eq!(core.streams.remote_dir(d).target, batches * ADMISSION_BATCH);
                let batch = ADMISSION_BATCH * (1 + d as u64);
                for i in 0..batch.div_ceil(2) {
                    assert_eq!(core.streams.open_peer_index(d, i), Some(i));
                }
                core.grow_peer_stream_credit(d);
                assert_eq!(core.streams.remote_dir(d).initial, batch);
            }
            let cost = ReceiveStore::DIRECTION_COST;
            ledger.set_limit(Some(entry + cost));
            assert!(core.peer_stream_growth_ready(UNI));
            core.grow_peer_stream_credit(UNI);
            assert_eq!(
                core.streams.remote_dir(UNI).initial,
                2 * ADMISSION_BATCH + 1
            );
            assert_eq!(ledger.snapshot().used, entry + cost);
            drop(core);
            assert_eq!(ledger.snapshot().used, 0);
        }
    }

    #[test]
    fn unlimited_staged_slots_remain_funded_after_limit_change() {
        use crate::proto::session::{Config, Dir, Role, UNI, config::STAGED_UNI_STREAMS};
        let budget = crate::MemoryBudget::new(None);
        let config = Config {
            memory_budget: Some(budget.clone()),
            ..Config::default()
        };
        let window = config.windows.initial_connection_receive_window;
        let mut core =
            SessionCore::new(config, Role::Client, None, std::time::Instant::now()).unwrap();
        let entry = budget.used();
        assert_eq!(
            entry,
            bootstrap_fixed(128 + 16, 0).unwrap() + Store::cost(window)
        );
        budget.set_limit(Some(entry - 1));
        assert!(!core.peer_stream_growth_ready(UNI));
        budget.set_limit(Some(entry));
        assert_eq!(core.accept(Dir::Uni).unwrap(), None);
        assert_eq!(core.streams.remote_dir(UNI).initial, STAGED_UNI_STREAMS.0);
        let limit = entry + ReceiveStore::DIRECTION_COST;
        budget.set_limit(Some(limit));
        assert!(core.peer_stream_growth_ready(UNI));
        core.grow_peer_stream_credit(UNI);
        assert_eq!(
            core.streams.remote_dir(UNI).initial,
            STAGED_UNI_STREAMS.0 + 1
        );
        assert_eq!(budget.used(), limit);
    }

    #[test]
    fn shared_24_mib_admission_capacity() {
        use crate::proto::session::{Cap, Config, Role, UniCredit};
        const LIMIT: u64 = 24 << 20;
        let gateway = Config {
            windows: crate::WindowsConfig {
                initial_stream_receive_window: 32 << 10,
                initial_connection_receive_window: 256 << 10,
                max_stream_receive_window: Cap::Fixed(4 << 20),
                max_connection_receive_window: Cap::Fixed(8 << 20),
                send_buffer: 1 << 20,
                ..Default::default()
            },
            datagram: crate::DatagramConfig {
                send_bytes: (256usize << 10).try_into().unwrap(),
                receive_bytes: 256 << 10,
                ..Default::default()
            },
            ..Config::default()
        };
        let embedded = Config {
            max_incoming_streams: 8,
            max_incoming_uni_streams: UniCredit::Limit(0),
            ..gateway.clone()
        };
        let now = std::time::Instant::now();
        for (name, mut config) in [
            ("default", Config::default()),
            ("gateway", gateway),
            ("embedded", embedded),
        ] {
            let budget = crate::MemoryBudget::new(Some(LIMIT));
            config.memory_budget = Some(budget.clone());
            let requested = config.windows.initial_connection_receive_window;
            let [bidi, uni] = configured_batch(&config);
            let fixed = bootstrap_fixed(bidi + uni, 0).unwrap();
            let full = fixed + Store::cost(requested);
            if name == "default" {
                assert!(LIMIT / full >= 8, "full endpoint costs {full}");
            }
            let minimum = bootstrap_fixed(u64::from(bidi != 0) + u64::from(uni != 0), 0).unwrap()
                + Store::cost(MIN_INITIAL);
            let mut live = Vec::new();
            while LIMIT - budget.used() >= minimum {
                let before = budget.used();
                let core = SessionCore::new(config.clone(), Role::Client, None, now).unwrap();
                let params = core.local_parameters();
                let [x, y] = fit_batch(
                    [bidi, uni],
                    (LIMIT - before - RECEIVE_FIXED - Store::cost(MIN_INITIAL))
                        / Store::DIRECTION_COST,
                )
                .unwrap();
                assert_eq!(params.initial_max_streams_bidi, Some(x));
                assert_eq!(params.initial_max_streams_uni, Some(y));
                let fixed = bootstrap_fixed(x + y, 0).unwrap();
                let granted = requested.min(Store::affordable(LIMIT - before - fixed));
                assert_eq!(params.initial_max_data, Some(granted));
                assert_eq!(budget.used() - before, fixed + Store::cost(granted));
                live.push(core);
            }
            let used = budget.used();
            assert!(SessionCore::new(config, Role::Client, None, now).is_err());
            assert_eq!(budget.used(), used);
            assert_eq!(
                live.len() as u64,
                LIMIT / full + u64::from(LIMIT % full >= minimum)
            );
            println!(
                "{name} fixed={} private={} arena={} slots={bidi}+{uni} positions={requested} cost_per_page={} full={full} count={} full_count={} last_window={} used={used}",
                RECEIVE_FIXED,
                ReceiveStore::DIRECTION_PRIVATE,
                ReceiveStore::DIRECTION_ARENA,
                Store::cost(4096),
                live.len(),
                LIMIT / full,
                live.last().unwrap().streams.recv_flow().limit_sent
            );
            drop(live);
            assert_eq!(budget.used(), 0);
        }
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    #[test]
    fn default_shared_budget_funds_many_full_initial_windows() {
        use crate::proto::session::{Config, DEFAULT_MEMORY_BUDGET};

        let config = Config::default();
        let peer_directions = configured_batch(&config);
        let transport = 6_250_000;
        let growth_floor = bootstrap_fixed(peer_directions.into_iter().sum(), transport).unwrap();
        let wanted = config.windows.initial_connection_receive_window;
        let ledger = Ledger::new(Some(DEFAULT_MEMORY_BUDGET));
        let mut full = Vec::new();
        while let Ok((credit, admitted)) = ReceiveCredit::admit(
            (&ledger, None),
            wanted,
            transport,
            SEND_SLOT,
            peer_directions,
        ) {
            if admitted < wanted {
                break;
            }
            full.push(credit);
        }
        assert!(
            full.len() >= 64,
            "default budget funded {} full windows",
            full.len()
        );
        println!(
            "{} B/position, {} full initial windows, {} B fixed per session",
            Store::cost(1),
            full.len(),
            growth_floor
        );
    }

    #[test]
    fn z19_vectors_and_proportional_admission() {
        for (c, s, m, b, u, logical) in [
            (1_048_576, 262_144, 65535, 256, 16, 1_380_348),
            (262_144, 32768, 65535, 256, 0, 532_476),
            (1, 1, 16382, 1, 1, 66297),
            (16384, 262_144, 65535, 0, 0, 278_524),
            (1_048_576, 262_144, 65535, 1 << 60, 1 << 60, 1_441_788),
        ] {
            let [x, y] = batches([b, u], s);
            assert_eq!(c + 512 * x + 256 * y + 4 * m, logical);
        }
        let limit = bootstrap_fixed(71, 0).unwrap() + Store::cost(MIN_INITIAL);
        let ledger = Ledger::new(Some(limit));
        let (credit, window) = ReceiveCredit::admit(
            (&ledger, None),
            1_048_576,
            0,
            SEND_SLOT,
            batches([256, 16], 262_144),
        )
        .unwrap();
        assert_eq!(
            (credit.initial_stream_limits(), window),
            ([63, 8], MIN_INITIAL)
        );
        assert_eq!(ledger.snapshot().used, limit);
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[test]
    fn admission_retry_uses_the_attempted_peak_for_views_copies_and_packets() {
        use super::super::{Config, Dir, Role};
        use crate::proto::memory::WritePlan;
        for size in [0, 1, 4096] {
            let budget = crate::MemoryBudget::new(None);
            let mut core = SessionCore::new(
                Config {
                    memory_budget: Some(budget.clone()),
                    ..Config::default()
                },
                Role::Client,
                None,
                std::time::Instant::now(),
            )
            .unwrap();
            let key = core.open(Dir::Uni).unwrap();
            let domain = core.write_domain().unwrap().clone();
            domain.set_own_size(0);
            let mut hold = domain.reserve(65536).unwrap();
            let used = budget.used();
            budget.set_limit(Some(used));
            let view = crate::Chunk::from(vec![1; size]);
            let attempt = |core: &mut SessionCore| {
                if size == 0 {
                    core.write(key, &[1]).unwrap()
                } else {
                    core.write_chunk(key, view.slice(..1)).unwrap()
                }
            };
            assert_eq!(attempt(&mut core), 0);
            let (_, need, _) = core.take_write_dependency(key).unwrap();
            assert!(need > 1);
            assert!(hold.resize(hold.bytes() - need + 1));
            assert_eq!(attempt(&mut core), 0);
            assert_eq!(core.take_write_dependency(key).unwrap().1, need);
            assert!(hold.resize(hold.bytes() - 1));
            assert_eq!(attempt(&mut core), 1);
            assert_eq!(budget.used(), used);
            let mut plan = WritePlan::default();
            assert!(core.packet_storage(&[1, 2], &[3; 64], &mut plan).is_err());
            let price = plan.need;
            assert!(price > 66 && price < hold.bytes());
            assert!(hold.resize(hold.bytes() - price));
            let paid = core
                .packet_storage(&[1, 2], &[3; 64], &mut WritePlan::default())
                .unwrap();
            assert_eq!(paid.len(), 66);
            assert_eq!(budget.used(), used);
        }
    }

    #[test]
    fn a_shared_foreign_byte_fits_even_when_a_send_block_cannot() {
        use crate::proto::session::{Config, Dir, Role};

        let budget = crate::MemoryBudget::new(None);
        let config = Config {
            windows: crate::WindowsConfig {
                initial_connection_receive_window: MIN_INITIAL,
                ..Default::default()
            },
            memory_budget: Some(budget.clone()),
            ..Config::default()
        };
        let mut core =
            SessionCore::new(config, Role::Client, None, std::time::Instant::now()).unwrap();
        let key = core.open(Dir::Uni).unwrap();
        let source = Funds::Shared;
        let minimum = core
            .streams
            .send(key)
            .unwrap()
            .buf
            .plan(1, core.write_domain().unwrap(), None, false, source)
            .need;
        let entry = budget.used();
        budget.set_limit(Some(entry + minimum - 1));
        assert!(core.impossible_grant(minimum));
        let source = Ledger::new(None);
        let mut original = crate::Chunk::from(vec![7; 4096]);
        assert!(original.reserve(&source, None));
        assert_eq!(core.write_chunk(key, original.slice(..1)).unwrap(), 1);
        assert!(budget.used() > entry);
        drop(original);
        assert_eq!(source.snapshot().used, 0);
        drop(core);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn a_peer_writer_retries_when_the_carrier_returns_its_last_view() {
        use crate::proto::session::{Config, CoreEvent, Dir, Role, UniCredit};

        const PAYLOAD: usize = 96 * 1024;
        let config = Config {
            windows: crate::WindowsConfig {
                initial_connection_receive_window: MIN_INITIAL,
                ..Default::default()
            },
            max_incoming_streams: 0,
            max_incoming_uni_streams: UniCredit::Limit(0),
            ..Config::default()
        };
        let entry = bootstrap_fixed(0, 0).unwrap() + Store::cost(MIN_INITIAL);
        // Both local send-only directions are open before the first root.
        let ledger = Ledger::new(Some(2 * (entry + SEND_SLOT) + PAYLOAD as u64 + 1024));
        let now = std::time::Instant::now();
        let open = |role| {
            SessionCore::new_in(
                config.clone().into(),
                role,
                None,
                now,
                Some(ledger.clone()),
                0,
                None,
            )
            .unwrap()
        };
        let mut first = open(Role::Client);
        let mut second = open(Role::Server);
        for core in [&first, &second] {
            core.write_domain().unwrap().set_own_size(0);
        }
        let key = first.open(Dir::Uni).unwrap();
        let waiting = second.open(Dir::Uni).unwrap();
        let mut data = crate::Chunk::from(vec![1; PAYLOAD]);
        assert!(data.reserve(&ledger, None));
        assert_ne!(first.write_chunk(key, data.clone()).unwrap(), 0);
        let carrier = data.into_bytes().slice(..1);
        let next = crate::Chunk::from(vec![2; PAYLOAD]);
        assert_eq!(second.write_chunk(waiting, next.clone()).unwrap(), 0);
        assert!(
            !std::iter::from_fn(|| second.poll_event())
                .any(|event| { matches!(event, CoreEvent::StreamWritable(k) if k == waiting) })
        );

        first.reset(key, crate::VarInt::ZERO).unwrap();
        assert_eq!(second.write_chunk(waiting, next.clone()).unwrap(), 0);
        drop(carrier);
        assert!(
            std::iter::from_fn(|| second.poll_event())
                .any(|event| { matches!(event, CoreEvent::StreamWritable(k) if k == waiting) })
        );
        assert_ne!(second.write_chunk(waiting, next).unwrap(), 0);
    }

    #[test]
    fn a_bidirectional_opener_retries_after_the_budget_releases() {
        use crate::proto::session::{Config, CoreEvent, Dir, OpenError, Role, UniCredit};

        let config = Config {
            windows: crate::WindowsConfig {
                initial_connection_receive_window: MIN_INITIAL,
                ..Default::default()
            },
            max_incoming_streams: 0,
            max_incoming_uni_streams: UniCredit::Limit(0),
            ..Config::default()
        };
        let entry = bootstrap_fixed(0, 0).unwrap() + Store::cost(MIN_INITIAL);
        let ledger = Ledger::new(Some(entry + 1024 * 1024));
        let mut core = SessionCore::new_in(
            config.into(),
            Role::Client,
            None,
            std::time::Instant::now(),
            Some(ledger.clone()),
            0,
            None,
        )
        .unwrap();
        let available = |core: &mut SessionCore| {
            std::iter::from_fn(|| core.poll_event())
                .any(|e| matches!(e, CoreEvent::StreamsAvailable(Dir::Bidi)))
        };
        let room = ledger.snapshot().available().unwrap();
        let other = ledger.reserve(room).unwrap();
        assert!(matches!(core.open(Dir::Bidi), Err(OpenError::MemoryBudget)));
        assert!(!available(&mut core));
        drop(other);
        assert!(available(&mut core), "the opener was not woken");
        core.open(Dir::Bidi).unwrap();
    }

    #[test]
    fn unlimited_accounts_for_unused_slots_and_local_opens() {
        use super::super::{Config, Dir, Role, UniCredit, config::MAX_STREAM_CREDIT};
        let budget = crate::MemoryBudget::new(None);
        let mut core = SessionCore::new(
            Config {
                max_incoming_streams: MAX_STREAM_CREDIT,
                max_incoming_uni_streams: UniCredit::Limit(MAX_STREAM_CREDIT),
                memory_budget: Some(budget.clone()),
                ..Config::default()
            },
            Role::Client,
            None,
            std::time::Instant::now(),
        )
        .unwrap();
        assert_eq!(
            core.receive_credit
                .as_ref()
                .unwrap()
                .initial_stream_limits(),
            [128, 256]
        );
        let before = budget.used();
        core.open(Dir::Bidi).unwrap();
        assert_eq!(budget.used(), before + Store::DIRECTION_COST);
        for limit in [before, budget.used()] {
            budget.set_limit(Some(limit));
            assert!(core.open(Dir::Bidi).is_err());
        }
    }

    #[test]
    fn an_incoming_stream_increase_reserves_both_directions_without_ingress() {
        use crate::proto::session::{BIDI, Config, Role, UNI, UniCredit};

        let config = Config {
            windows: crate::WindowsConfig {
                initial_connection_receive_window: MIN_INITIAL,
                ..Default::default()
            },
            max_incoming_streams: 2,
            max_incoming_uni_streams: UniCredit::Limit(1),
            ..Config::default()
        };
        let uni = 1;
        let entry = bootstrap_fixed(2 + uni, 0).unwrap() + Store::cost(MIN_INITIAL);
        let cost = ReceiveStore::DIRECTION_COST;
        let ledger = Ledger::new(Some(entry + 2 * cost));
        let mut core = SessionCore::new_in(
            config.into(),
            Role::Client,
            None,
            std::time::Instant::now(),
            Some(ledger.clone()),
            0,
            None,
        )
        .unwrap();

        assert_eq!(ledger.snapshot().used, entry);
        assert!(core.raise_incoming_streams(4, uni + 1).is_err());
        assert_eq!(core.streams.remote_dir(BIDI).target, 2);
        assert_eq!(core.streams.remote_dir(UNI).target, uni);
        assert_eq!(ledger.snapshot().used, entry);

        core.raise_incoming_streams(3, uni + 1).unwrap();
        assert_eq!(core.streams.remote_dir(BIDI).target, 3);
        assert_eq!(core.streams.remote_dir(UNI).target, uni + 1);
        assert_eq!(ledger.snapshot().used, entry + 2 * cost);
    }

    #[test]
    fn peer_slots_retry_after_release_and_return_after_drain() {
        use crate::proto::session::{BIDI, Config, Role, UniCredit};
        let config = Config {
            windows: crate::WindowsConfig {
                initial_connection_receive_window: 2 * MIN_INITIAL,
                ..Default::default()
            },
            max_incoming_streams: 4 * ADMISSION_BATCH,
            max_incoming_uni_streams: UniCredit::Limit(0),
            ..Config::default()
        };
        let entry = bootstrap_fixed(ADMISSION_BATCH, 0).unwrap() + Store::cost(MIN_INITIAL);
        let cost = ReceiveStore::DIRECTION_COST;
        let ledger = Ledger::new(Some(entry + cost));
        let held = ledger.reserve(cost).unwrap();
        let mut core = SessionCore::new_in(
            config.into(),
            Role::Server,
            None,
            std::time::Instant::now(),
            Some(ledger.clone()),
            0,
            None,
        )
        .unwrap();
        let wire = core.local_parameters();
        assert_eq!(wire.initial_max_data, Some(MIN_INITIAL));
        assert_eq!(wire.initial_max_streams_bidi, Some(ADMISSION_BATCH));
        for i in 0..ADMISSION_BATCH.div_ceil(2) {
            assert!(!core.peer_stream_growth_ready(BIDI));
            assert_eq!(core.streams.open_peer_index(BIDI, i), Some(i));
        }
        assert!(core.peer_stream_growth_ready(BIDI));
        core.grow_peer_stream_credit(BIDI);
        assert!(!core.peer_stream_growth_ready(BIDI));
        assert_eq!(core.streams.remote_dir(BIDI).initial, ADMISSION_BATCH);

        drop(held);
        assert!(core.peer_stream_growth_ready(BIDI));
        core.grow_peer_stream_credit(BIDI);
        assert_eq!(core.streams.remote_dir(BIDI).initial, ADMISSION_BATCH + 1);
        assert_eq!(ledger.snapshot().used, entry + cost);

        core.streams.max_streams_written(BIDI, ADMISSION_BATCH + 1);
        core.streams.max_streams_settled(BIDI);
        core.reclaim_receive_space(true);
        assert_eq!(
            ledger.snapshot().used,
            entry + cost,
            "unused wire credit stays backed"
        );
        core.stream_count_credit(BIDI);
        assert_eq!(
            ledger.snapshot().used,
            entry + ReceiveStore::DIRECTION_ARENA
        );
        core.reclaim_receive_space(true);
        assert_eq!(ledger.snapshot().used, entry);
    }

    #[test]
    fn staged_uni_accept_buys_available_slots_and_retries_without_peer_traffic() {
        use crate::proto::frame::Dir;
        use crate::proto::session::{Config, Role, UNI, config::STAGED_UNI_STREAMS};

        let (initial, target) = STAGED_UNI_STREAMS;
        let config = Config {
            windows: crate::WindowsConfig {
                initial_connection_receive_window: MIN_INITIAL,
                ..Default::default()
            },
            max_incoming_streams: 0,
            ..Config::default()
        };
        let entry = bootstrap_fixed(initial, 0).unwrap() + Store::cost(MIN_INITIAL);
        let cost = ReceiveStore::DIRECTION_COST;
        let ledger = Ledger::new(Some(entry + (target - initial) * cost));
        let other = ledger.reserve((target - initial - 1) * cost).unwrap();
        let mut core = SessionCore::new_in(
            config.into(),
            Role::Server,
            None,
            std::time::Instant::now(),
            Some(ledger.clone()),
            0,
            None,
        )
        .unwrap();
        assert_eq!(
            core.local_parameters().initial_max_streams_uni,
            Some(initial)
        );
        assert!(!core.peer_stream_growth_ready(UNI));

        assert_eq!(core.accept(Dir::Uni).unwrap(), None);
        let partial = initial + 1;
        assert_eq!(core.streams.remote_dir(UNI).initial, partial);
        assert_eq!(ledger.snapshot().used, entry + cost + other.bytes());
        core.streams.max_streams_written(UNI, partial);
        core.streams.max_streams_settled(UNI);
        assert!(core.peer_stream_growth_ready(UNI));
        core.grow_peer_stream_credit(UNI);
        assert!(!core.peer_stream_growth_ready(UNI));

        drop(other);
        assert!(core.peer_stream_growth_ready(UNI));
        core.grow_peer_stream_credit(UNI);
        assert_eq!(core.streams.remote_dir(UNI).initial, target);
        assert_eq!(ledger.snapshot().used, entry + (target - initial) * cost);
    }

    #[test]
    fn freeing_one_direction_preserves_another_directions_live_storage() {
        use crate::proto::session::{BIDI, Config, Role, UNI, UniCredit};

        let config = Config {
            windows: crate::WindowsConfig {
                initial_connection_receive_window: MIN_INITIAL,
                ..Default::default()
            },
            max_incoming_streams: ADMISSION_BATCH + 1,
            max_incoming_uni_streams: UniCredit::Limit(1),
            ..Config::default()
        };
        let entry = bootstrap_fixed(ADMISSION_BATCH + 1, 0).unwrap() + Store::cost(MIN_INITIAL);
        let ledger = Ledger::new(Some(entry + ReceiveStore::DIRECTION_COST));
        let mut core = SessionCore::new_in(
            config.into(),
            Role::Server,
            None,
            std::time::Instant::now(),
            Some(ledger.clone()),
            0,
            None,
        )
        .unwrap();
        for i in 0..ADMISSION_BATCH.div_ceil(2) {
            assert_eq!(core.streams.open_peer_index(BIDI, i), Some(i));
        }
        assert!(core.peer_stream_growth_ready(BIDI));
        core.grow_peer_stream_credit(BIDI);
        core.streams.max_streams_written(BIDI, ADMISSION_BATCH + 1);
        core.streams.max_streams_settled(BIDI);

        assert_eq!(core.streams.open_peer_index(UNI, 0), Some(0));
        core.streams.count_received(1);
        core.credit_received(1, 1, 0);
        core.stream_count_credit(BIDI);
        core.reclaim_receive_space(true);
        assert_eq!(core.streams.recv_flow().buffered, 1);
        assert_eq!(
            core.receive_credit.as_ref().unwrap().directions.slots[UNI],
            1
        );
        assert_eq!(
            ledger.snapshot().used,
            entry + ReceiveStore::DIRECTION_ARENA
        );
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[test]
    fn pressure_keeps_advertised_credit_then_returns_space_as_it_is_consumed() {
        use crate::proto::session::{Config, Role, UniCredit, WindowIncrease};

        let config = Config {
            windows: crate::WindowsConfig {
                initial_connection_receive_window: MIN_INITIAL,
                ..Default::default()
            },
            hooks: crate::HooksConfig {
                allow_connection_window_increase: Some(WindowIncrease::new(|_| true)),
                ..Default::default()
            },
            max_incoming_streams: 0,
            max_incoming_uni_streams: UniCredit::Limit(0),
            ..Config::default()
        };
        let entry = minimum_listener_admission(&config);
        let ledger = Ledger::new(Some(4 * entry));
        let now = std::time::Instant::now();
        let mut core = SessionCore::new_in(
            config.into(),
            Role::Client,
            None,
            now,
            Some(ledger.clone()),
            0,
            None,
        )
        .unwrap();
        let advertised = 2 * MIN_INITIAL;
        core.grow_session_window(advertised, None);
        let (generation, _) = core.take_window_increase().unwrap();
        core.answer_window_increase(generation, true);
        let granted = core.reserve_receive_credit(advertised);
        assert_eq!(granted, advertised);
        core.streams.max_data_written(granted);
        core.grow_session_window(2 * advertised, None);
        let (stale, _) = core.take_window_increase().unwrap();

        ledger.set_limit(Some(ledger.snapshot().used));
        core.tick(now);
        core.answer_window_increase(stale, true);
        assert_eq!(core.streams.recv_flow().window, MIN_INITIAL);
        assert_eq!(core.streams.recv_flow().limit_sent, advertised);
        ledger.set_limit(Some(entry));
        assert!(ledger.snapshot().used > entry);

        core.streams.count_received(MIN_INITIAL);
        core.credit_received(MIN_INITIAL, MIN_INITIAL, 0);
        core.credit_consumed(MIN_INITIAL);
        assert_eq!(core.streams.recv_flow().limit_sent, advertised);
        assert_eq!(ledger.snapshot().used, entry);
    }

    #[test]
    fn join_reservation_outlives_protocol_cancellation() {
        const CAP: u64 = RECEIVE_FIXED + Store::cost(MIN_INITIAL) + 2 * JOIN_WORK;
        let ledger = Ledger::new(Some(CAP));
        let (credit, _) =
            ReceiveCredit::admit((&ledger, None), MIN_INITIAL, 0, SEND_SLOT, [0; 2]).unwrap();

        let first = credit.join_work().unwrap();
        let writing = first.clone();
        drop(first);
        let second = credit.join_work().unwrap();
        assert_eq!(ledger.snapshot().used, CAP);
        assert!(matches!(credit.join_work(), Err(PipeError::MemoryBudget)));

        drop(writing);
        let replacement = credit.join_work().unwrap();
        assert_eq!(ledger.snapshot().used, CAP);
        drop(credit);
        assert_eq!(ledger.snapshot().used, 2 * JOIN_WORK);

        drop(second);
        assert_eq!(ledger.snapshot().used, JOIN_WORK);
        drop(replacement);
        assert_eq!(ledger.snapshot().used, 0);
    }

    #[test]
    fn initial_credit_has_an_exact_minimum_and_is_reserved_on_the_shared_ledger() {
        const CUTOFF: u64 = RECEIVE_FIXED + Store::cost(MIN_INITIAL);
        let ledger = Ledger::new(Some(CUTOFF + 64));
        let carrier = ledger.reserve(65).unwrap();
        assert!(ReceiveCredit::admit((&ledger, None), 1 << 20, 0, SEND_SLOT, [0; 2]).is_err());
        assert_eq!(ledger.snapshot().used, 65);
        drop(carrier);
        let carrier = ledger.reserve(64).unwrap();
        let (mut credit, advertised) =
            ReceiveCredit::admit((&ledger, None), 1 << 20, 0, SEND_SLOT, [0; 2]).unwrap();
        assert_eq!(advertised, 16 * 1024);
        assert_eq!(ledger.snapshot().used, CUTOFF + 64);
        assert_eq!(credit.reserve(advertised + 1, Store::cost), advertised);
        assert!(ledger.reserve(1).is_none());
        drop((carrier, credit));
        assert_eq!(ledger.snapshot().used, 0);
    }

    #[test]
    fn window_growth_leaves_the_next_local_stream_funded() {
        let ledger = Ledger::new(Some(64 << 20));
        let (mut credit, advertised) =
            ReceiveCredit::admit((&ledger, None), 1 << 20, 0, SEND_SLOT, [4; 2]).unwrap();
        let plan = WindowPlan {
            window: advertised,
            extra: 0,
            paid: 0,
            cap: 96 << 20,
            record: 65535,
        };
        let granted = credit.possible(plan);
        assert!(granted > advertised);
        assert_eq!(credit.grow(plan, granted + 1), Some(granted));
        let plan = WindowPlan {
            window: granted,
            ..plan
        };
        assert_eq!(credit.possible(plan), granted);
        assert!(credit.open_direction(SEND_SLOT));
        credit
            .directions
            .retire(Some((LOCAL, 0)), (0, 0), SEND_SLOT);
        assert_eq!(credit.grow(plan, granted + 1), None);
        assert!(credit.open_direction(SEND_SLOT));
        drop(credit);
        assert_eq!(ledger.snapshot().used, 0);
    }
}

#[cfg(test)]
#[test]
fn z19_root_feasibility() {
    use super::{Chunk, Config, Dir, Role, StreamError};
    let budget = crate::MemoryBudget::new(Some(24 << 20));
    let root = Chunk::from(vec![7; 20 << 20]);
    for data in [root.clone(), root.slice(..10)] {
        let mut core = SessionCore::new(
            Config {
                memory_budget: Some(budget.clone()),
                ..Config::default()
            },
            Role::Client,
            None,
            std::time::Instant::now(),
        )
        .unwrap();
        let key = core.open(Dir::Bidi).unwrap();
        core.write_domain().unwrap().set_own_size(0);
        let entry = budget.used();
        let hold = budget.0.reserve((24 << 20) - entry).unwrap();
        assert_eq!(core.write_room(key), Ok(0));
        drop(hold);
        budget.set_limit(Some(entry));
        assert!(matches!(
            core.poll_write_room(key),
            Err(StreamError::MemoryBudget { permanent: true })
        ));
        assert_eq!(core.memory_writers, []);
        budget.set_limit(Some(24 << 20));
        let extra = budget
            .0
            .reserve(8_763_536u64.saturating_sub(entry))
            .unwrap();
        let before = budget.used();
        assert_eq!(before, 8_763_536);
        let expected = data
            .len()
            .min(usize::try_from(core.write_room(key).unwrap()).unwrap());
        let n = core.write_chunk(key, data).unwrap();
        assert_eq!(n, expected);
        assert!(n > 0 && budget.used() - before < 20 << 20);
        eprintln!(
            "entry={entry} accepted={n} additional={}",
            budget.used() - before
        );
        drop(extra);
    }
    assert_eq!(budget.used(), 0);
}

#[cfg(test)]
mod turnover {
    use super::*;
    use crate::MemoryBudget;
    use crate::proto::session::{Cap, Config, Role, UniCredit, WindowIncrease};
    use std::time::{Duration, Instant};

    const INITIAL: u64 = 131_072;
    const WINDOW: u64 = 196_608;
    const RECORD: u64 = 65535;

    fn receiver(budget: &MemoryBudget, mut config: Config, record: u64) -> SessionCore {
        config.memory_budget = Some(budget.clone());
        let mut params = config.initial_parameters();
        params.max_record_size = Some(record);
        config.test_hooks.transport_parameters = Some(params);
        SessionCore::new(config, Role::Server, None, Instant::now()).unwrap()
    }

    fn config() -> Config {
        Config {
            windows: crate::WindowsConfig {
                initial_connection_receive_window: INITIAL,
                initial_stream_receive_window: 8 << 20,
                ..Default::default()
            },
            max_incoming_streams: 128,
            max_incoming_uni_streams: UniCredit::Limit(16),
            ..Config::default()
        }
    }

    #[test]
    fn invalid_replay_counts_are_rejected_before_admission() {
        let mut cfg = config();
        let mut params = cfg.initial_parameters();
        params.initial_max_streams_bidi = Some(u64::MAX);
        params.initial_max_streams_uni = Some(u64::MAX);
        cfg.test_hooks.transport_parameters = Some(params);
        assert!(SessionCore::new(cfg, Role::Server, None, Instant::now()).is_err());
    }

    #[test]
    fn last_position_matches_fixed_credit_for_71_rounds() {
        let run = |fixed: bool| {
            let budget = MemoryBudget::new(None);
            let mut cfg = config();
            if fixed {
                cfg.windows.initial_connection_receive_window = WINDOW;
                cfg.windows.max_connection_receive_window = Cap::Fixed(WINDOW);
            }
            let mut core = receiver(&budget, cfg, RECORD);
            // Isolate the prepaid case. No further opens or dispatch costs.
            core.receive_credit.as_mut().unwrap().window.keep_free(0);
            let limit = budget.used() - Store::cost(core.streams.recv_flow().window)
                + Store::cost(WINDOW + RECORD)
                + 1;
            budget.set_limit(Some(limit));
            let origin = core.now;
            if !fixed {
                core.grow_session_window(WINDOW, None);
                assert_eq!(core.streams.recv_flow().window, WINDOW);
                core.streams.max_data_written(WINDOW);
                core.streams.max_data_settled(false);
            }
            let turn = Store::cost(WINDOW + RECORD) - Store::cost(WINDOW);
            assert_eq!(limit - budget.used(), turn + 1);
            let data = vec![42; usize::try_from(RECORD).unwrap()];
            let mut out = vec![0; data.len()];
            let mut delivered = 0;
            let mut trace = Vec::new();
            for round in 1..=71 {
                let now = origin + Duration::from_millis(100 * round);
                core.tick(now);
                if !fixed {
                    core.grow_session_window(WINDOW + 1, None);
                }
                assert_eq!(core.streams.recv_flow().window, WINDOW);
                let frame = crate::proto::frame::Stream {
                    stream_id: 2,
                    offset: delivered,
                    data: &data,
                    fin: false,
                    explicit_offset: true,
                    explicit_len: true,
                };
                core.on_stream(frame, 0x08, now, None).unwrap();
                assert_eq!(core.streams.recv_flow().held, 0);
                assert!(core.max_data_ready());
                let wanted = core.session_credit_value(now);
                let credit = core.reserve_receive_credit(wanted);
                assert_eq!(credit, WINDOW + round * RECORD);
                assert_eq!(limit - budget.used(), 1);
                core.streams.max_data_written(credit);
                core.streams.max_data_settled(false);
                let key = core.streams.key_of(2).unwrap();
                let (read, _) = core.read(key, &mut out).unwrap().unwrap();
                assert_eq!(out, data);
                delivered += read as u64;
                assert_eq!(delivered, round * RECORD);
                trace.push((core.now - origin, credit, delivered));
                assert_eq!(budget.snapshot().sequence, 0);
            }
            eprintln!(
                "fixed={fixed} turn={turn} peak={} free=1 delivered={delivered} transitions=0",
                limit - 1
            );
            // Required work may use the last byte. Retiring the receiver
            // then takes commitment below the hysteresis threshold.
            let last = budget.0.reserve(1).unwrap();
            assert!(budget.pressure());
            assert_eq!(budget.snapshot().sequence, 1);
            drop(core);
            assert!(!budget.pressure());
            assert_eq!(budget.snapshot().sequence, 2);
            drop(last);
            assert_eq!(budget.used(), 0);
            trace
        };
        assert_eq!(run(false), run(true));
    }

    #[test]
    fn shared_maximum_reprices_other_receivers_and_excludes_reusable_space() {
        let budget = MemoryBudget::new(None);
        let mut small = receiver(&budget, config(), 16382);
        let mut large = receiver(&budget, config(), RECORD);
        let turn = Store::cost(INITIAL + RECORD) - Store::cost(INITIAL);
        let limit = budget.used() + Store::DIRECTION_COST + Store::cost(WINDOW)
            - Store::cost(INITIAL)
            + turn
            + 1;
        budget.set_limit(Some(limit));
        small.grow_session_window(WINDOW, None);
        assert_eq!(small.streams.recv_flow().window, WINDOW);
        assert_eq!(limit - budget.used(), Store::DIRECTION_COST + turn + 1);
        large.credit_received(RECORD, RECORD, 0);
        assert_eq!(large.streams.recv_flow().released, RECORD);
        assert_eq!(limit - budget.used(), Store::DIRECTION_COST + 1);
        large.credit_consumed(RECORD);
        // The large receiver can reuse its high-water grant. Return
        // precisely enough host room for the smaller receiver's own turn.
        eprintln!(
            "shared turns: small={} large={turn}",
            Store::cost(WINDOW + 1 + 16382) - Store::cost(WINDOW + 1)
        );
        let new_limit = budget.used() + Store::DIRECTION_COST + Store::cost(WINDOW + 1 + 16382)
            - Store::cost(WINDOW)
            + 1;
        budget.set_limit(Some(new_limit));
        small.grow_session_window(WINDOW + 1, None);
        assert_eq!(small.streams.recv_flow().window, WINDOW + 1);
        large.reclaim_receive_space(true);
        small.grow_session_window(WINDOW + 1 + 16382, None);
        assert_eq!(small.streams.recv_flow().window, WINDOW + 1 + 16382);
        assert_eq!(budget.snapshot().sequence, 0);
    }

    #[test]
    fn held_and_partial_turnover_obey_the_live_listener_limit() {
        use crate::atomic::AtomicI64;
        use std::sync::atomic::Ordering;
        let budget = MemoryBudget::new(None);
        let mut cfg = config();
        cfg.max_incoming_streams = 0;
        cfg.max_incoming_uni_streams = UniCredit::Limit(0);
        let cap = INITIAL + 13;
        cfg.windows.max_connection_receive_window = Cap::Fixed(cap);
        let mut core = receiver(&budget, cfg, RECORD);
        let limit = Arc::new(AtomicI64::new(1));
        core.receive_credit.as_mut().unwrap().window.growth_limit = Some(limit.clone());
        let entry = budget.used();
        let paid = cap - 17;
        core.credit_received(paid, paid, 0);
        assert_eq!(core.streams.recv_flow().held, paid);
        assert_eq!(budget.used(), entry);
        let target = INITIAL + 7;
        let allowance = Store::cost(target + cap) - Store::cost(INITIAL);
        limit.store(i64::try_from(allowance).unwrap(), Ordering::Relaxed);
        core.grow_session_window(WINDOW, None);
        assert_eq!(core.window_growth(), 0);
        core.grow_session_window(target, None);
        assert_eq!(core.streams.recv_flow().held, 0);
        assert_eq!(core.streams.recv_flow().released, paid);
        assert_eq!(core.streams.recv_flow().window, target);
        assert_eq!(
            budget.used() - entry,
            Store::cost(target + paid) - Store::cost(INITIAL)
        );
        core.credit_received(18, 18, 0);
        assert_eq!(core.streams.recv_flow().held, 1);
        assert_eq!(budget.used() - entry, allowance);
        assert_eq!(budget.snapshot().sequence, 0);
    }

    #[test]
    fn approval_and_retry_recheck_the_last_byte() {
        let budget = MemoryBudget::new(None);
        let mut cfg = config();
        cfg.hooks.allow_connection_window_increase = Some(WindowIncrease::new(|_| true));
        let mut core = receiver(&budget, cfg, RECORD);
        core.streams
            .session_tuner()
            .prepare_trial(INITIAL, core.now);
        let entry = budget.used();
        let limit =
            entry + Store::DIRECTION_COST + Store::cost(WINDOW + RECORD) - Store::cost(INITIAL) + 1;
        budget.set_limit(Some(limit));
        core.grow_session_window(WINDOW + 1, None);
        assert!(core.take_window_increase().is_none());
        core.grow_session_window(WINDOW, Some(super::super::credit::TrialOwner::Session));
        budget.set_limit(Some(limit - 1));
        assert!(core.take_window_increase().is_none());
        budget.set_limit(Some(limit));
        core.grow_session_window(WINDOW, Some(super::super::credit::TrialOwner::Session));
        let (generation, delta) = core.take_window_increase().unwrap();
        assert_eq!(delta, WINDOW - INITIAL);
        // Leave room for turnover but no optional positions until retry.
        budget.set_limit(Some(
            entry + Store::DIRECTION_COST + Store::cost(INITIAL + RECORD) - Store::cost(INITIAL)
                + 1,
        ));
        core.answer_window_increase(generation, true);
        assert_eq!(core.window_growth(), 0);
        assert!(core.take_window_increase().is_none());
        assert_eq!(budget.used(), entry);
        assert!(!core.streams.recv_flow().tuner.validating());
        assert!(core.growth_wait().is_some());
        budget.set_limit(Some(limit));
        core.tick(core.now);
        assert!(core.streams.recv_flow().tuner.validating());
        assert_eq!(core.window_growth(), delta);
        assert_eq!(budget.snapshot().sequence, 0);
    }
}
