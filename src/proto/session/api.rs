//! Application commands: opening and accepting streams, reading and
//! writing, termination, priorities, datagrams and pings.
use crate::util::Reclaim;

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::Queue;
use bytes::Bytes;

use super::datagram::{DatagramDrop, ResolvedDatagramOptions, SendSlot};
use super::recv_store::{ReceiveQueue, ReceiveStore};

use super::pipes::OutState;
use super::stream::{
    GoAwayFail, LocalReset, RecvPart, RecvState, SendOutcome, SendPart, SendState, Stream,
    StreamKey,
};
use super::streams::Stopped;
use super::tp::TpValues;
use super::{
    CoreEvent, DatagramError, DatagramSendOptions, OpenError, OutDatagram, PacketRepresentation,
    PipeError, PipeId, SendPolicy, SessionCore, SessionError, StreamError, di, dir_of_index,
};
use crate::proto::frame::{DatagramPrefix, Dir, Priority};
use crate::proto::meter::Count;
use crate::proto::payload::{AppTlvs, GreaseTlv, WirePreamble};
use crate::proto::{ApplicationErrorCode, VarInt, varint};
use crate::util::usize_sat;

/// The preamble limit before the peer's parameters without remembered
/// ones.
const MIN_PREAMBLE_FLOOR: u64 = 1024;

/// Smallest per-stream window or send buffer: with less, a write would
/// wait before a whole record can be filled.
const MIN_STREAM_WINDOW: u64 = 16 * 1024;

/// A source range pinned for an application read or a relay. The
/// stream key supplies the generation and the offset identifies the
/// range within it. No credit moves until commit.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) struct ReadPlan {
    pub(crate) offset: u64,
    pub(crate) len: usize,
    pub(crate) chunk: Option<super::Chunk>,
}

use crate::proto::memory::{Funds, Storage, WritePlan};

/// Storage available to a write. A binding can contribute an existing
/// grant for the directory, root slots and a writable tail. Compact
/// commit buffers have byte granularity.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) struct WriteInput<'a> {
    pub(crate) plan: WritePlan,
    pub(crate) view: Option<&'a super::Chunk>,
    pub(crate) block: u64,
    pub(crate) prepaid: Option<&'a mut crate::proto::memory::Reservation>,
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl<'a> From<Option<&'a super::Chunk>> for WriteInput<'a> {
    fn from(view: Option<&'a super::Chunk>) -> Self {
        Self {
            plan: WritePlan::default(),
            view,
            block: 1,
            prepaid: None,
        }
    }
}

/// Issued under the stream lock, transferred to the caller after unlocking.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) struct WriteLease {
    pub(crate) grant: crate::proto::memory::Reservation,
    pub(crate) bound: Option<super::Chunk>,
    pub(crate) len: usize,
}

/// Cost of the smallest acceptable lease, before and after replacing
/// the segment directory. A known backing is funded separately.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) struct LeaseCost {
    payload_and_metadata: u64,
    pub(crate) peak: u64,
    retained: u64,
    pub(crate) need: u64,
}

/// What a read found.
enum Readable {
    /// This many bytes are buffered.
    Data(usize),
    /// The stream ended cleanly and everything was read.
    End,
    /// Nothing yet.
    Pending,
}

/// The outcome of a write-side wait (see [`SessionCore::send_outcome`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcomeKind {
    /// The FIN was written (on a single pipe: acknowledged). Delivery ends
    /// at the peer's zmux endpoint, not its application.
    Finished,
    /// The peer sent `STOP_SENDING` with this code.
    Stopped(VarInt),
    /// The application reset the stream.
    Reset,
}

/// The send capacity of a sending part (see
/// [`SessionCore::send_capacity`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SendCapacity {
    /// The bytes the part could transmit now: the smaller of its remaining
    /// stream credit and the session's remaining credit, minus what it
    /// holds unsent (0 at least). Before the first frame the preamble is
    /// not counted yet.
    pub capacity: u64,
    /// The bytes the part holds unsent (preamble included).
    pub unsent: u64,
}

impl SendCapacity {
    /// Whether a wait for `min` bytes of capacity is over: the capacity is at
    /// least `min` (taken as 1 at least), or above
    /// 0 while the part holds nothing unsent, since a peer window smaller
    /// than `min` would otherwise never satisfy it.
    #[must_use]
    pub fn reaches(&self, min: u64) -> bool {
        self.capacity >= min.max(1) || (self.capacity > 0 && self.unsent == 0)
    }
}

impl SessionCore {
    // ---- opening and accepting ------------------------------------------------

    /// Opens a stream of a type. Opening reserves stream-count credit, so
    /// the stream's identifier is always below the peer's limit; nothing is
    /// sent until the first write or [`SessionCore::stream_id`]. Fails with [`OpenError::Blocked`]
    /// without credit; the driver waits for [`CoreEvent::StreamsAvailable`] and tries again.
    /// Before establishment the peer's limits are unknown: the stream is created
    /// and its data waits for the peer's parameters (and for credit).
    pub fn open(&mut self, dir: Dir) -> Result<StreamKey, OpenError> {
        if let Some(e) = self.lost() {
            return Err(OpenError::SessionLost(e));
        }
        // After any GOAWAY from the peer no new stream opens, whatever the
        // watermarks.
        if self.goaway().shutdown.is_some() || self.streams.goaway_received() {
            return Err(OpenError::GoingAway);
        }
        let established = self.is_established();
        let d = di(dir);
        if !self.streams.reserve_local(d, established) {
            return Err(OpenError::Blocked);
        }
        self.refresh_pressure();
        let epoch = self.current_budget_epoch();
        if !self.reserve_local_slot(dir) {
            self.streams.unreserve_local(d);
            // A waiting opener retries after the budget's next release.
            // A failed request must not sleep on its own idle anchors.
            // The epoch captured before admission covers these releases too.
            self.streams.release_idle_write_roots();
            if self.memory_blocked_at.is_none() {
                self.memory_blocked_at = epoch;
            }
            self.memory_opener = !self.open_impossible(dir);
            return Err(OpenError::MemoryBudget);
        }
        let peer = self.send_tp();
        let mut s = Stream::new(dir, true);
        match dir {
            Dir::Bidi => {
                let send = peer.map_or(0, |p| p.window_bidi_remote);
                s.send = Some(self.streams.new_send_part(send));
                let window = self.local_tp().window_bidi_local;
                let mut recv = RecvPart::new(window, self.config.stream_window_cap());
                // Counts in n_local while open.
                recv.counts_open = true;
                s.recv = Some(recv);
            }
            Dir::Uni => {
                let send = peer.map_or(0, |p| p.window_uni);
                s.send = Some(self.streams.new_send_part(send));
            }
        }
        self.stats.streams_opened_local += 1;
        let key = self.streams.insert(s);
        if dir == Dir::Bidi {
            self.settle_receive();
        }
        Ok(key)
    }

    /// The next peer stream of a type, in identifier order, or `None` when
    /// none is ready (wait for [`CoreEvent::StreamOpened`]). During a peer
    /// close, queued offers precede the session error until the read drain ends.
    pub fn accept(&mut self, dir: Dir) -> Result<Option<StreamKey>, SessionError> {
        let d = di(dir);
        if self.draining_peer_close()
            && let Some(key) = self.streams.accept(d)
        {
            if let Some(w) = self.close.as_mut().and_then(|c| c.reads.as_mut()) {
                w.advance(self.now);
            }
            self.update_read_drain(key);
            return Ok(Some(key));
        }
        if let Some(e) = self.lost() {
            return Err(e);
        }
        if let Some(f) = &self.close_flush {
            return Err(SessionError::ApplicationClosed {
                code: f.code,
                reason: f.reason.clone(),
                remote: false,
            });
        }
        if self.streams.remote_dir(d).staged() {
            let grant = !self.goaway_announced();
            self.streams.unstage(d, grant);
            if self.streams.remote_dir(d).activating() {
                self.grow_peer_stream_credit(d);
            }
        }
        Ok(self.streams.accept(d))
    }

    /// The peer's reset of the stream, once received: its code and Reliable
    /// Size in application bytes; `Ok(None)` when the stream ended with a
    /// FIN instead, or while neither arrived (`Err` once the session ended).
    pub fn received_reset(&self, key: StreamKey) -> Result<Option<(VarInt, u64)>, StreamError> {
        if let Some(e) = self.streams.ended(key) {
            if !e.has_recv() {
                return Err(StreamError::ClosedLocally);
            }
            return Ok(e.reset.map(|(code, n)| (super::varint(code), n)));
        }

        let s = self.streams.get(key).ok_or(StreamError::ClosedLocally)?;
        let r = s.recv.as_ref().ok_or(StreamError::ClosedLocally)?;
        if let Some((code, reliable)) = r.cold().reset {
            let base = r.preamble_size().unwrap_or(0);
            return Ok(Some((super::varint(code), reliable.saturating_sub(base))));
        }
        if r.final_size.is_none()
            && let Some(e) = self.lost()
        {
            return Err(StreamError::SessionLost(e));
        }
        Ok(None)
    }

    /// What the receiving part has for the application, without taking
    /// it: `Ok(Some(n))` with `n` bytes readable now, `Ok(Some(0))` once the
    /// stream ended cleanly and everything was read, `Ok(None)` while
    /// nothing is available (wait for [`CoreEvent::StreamReadable`]), or
    /// the error a read would report.
    pub fn readable_len(&self, key: StreamKey) -> Result<Option<usize>, StreamError> {
        Ok(match self.read_state(key)? {
            Readable::Data(n) => Some(n),
            Readable::End => Some(0),
            Readable::Pending => None,
        })
    }

    /// Whether the receiving part's end is known: a FIN (final size) or a
    /// reset arrived.
    pub fn recv_end_known(&self, key: StreamKey) -> bool {
        if let Some(e) = self.streams.ended(key) {
            return e.has_recv();
        }

        self.streams
            .recv(key)
            .is_some_and(|r| r.final_size.is_some())
    }

    /// The stream's identifier. Before the stream's first frame this pins
    /// the identifier and sends the opening frame as soon as flow control
    /// allows, before any later stream of the type.
    pub fn stream_id(&mut self, key: StreamKey) -> Result<u64, StreamError> {
        if let Some(e) = self.streams.ended(key) {
            return e.id.ok_or_else(|| {
                e.goaway
                    .map_or(StreamError::ClosedLocally, GoAwayFail::error)
            });
        }

        let s = self.streams.get(key).ok_or(StreamError::ClosedLocally)?;
        if let Some(id) = s.id {
            return Ok(id);
        }
        if !self.is_established() && self.lost().is_none() {
            // The role, and so the identifier, is known at establishment.
            return Err(StreamError::NotEstablished);
        }
        if let Some(f) = s.goaway {
            return Err(f.error());
        }
        if let Some(e) = self.lost() {
            return Err(StreamError::SessionLost(e));
        }
        if s.send.as_ref().is_some_and(|x| x.state.is_terminal()) {
            // Cancelled before its first frame: it never gets one.
            return Err(StreamError::ClosedLocally);
        }
        let d = di(s.dir);
        let ld = &self.streams.local_dir(d);
        if ld.goaway.is_some() {
            // Unemitted and unpinned when the GOAWAY arrived.
            self.unschedule(key);
            self.reject_unopened(key, GoAwayFail::GoingAway);
            return Err(StreamError::GoingAway);
        }
        if ld.next_index >= ld.peer_max {
            // Opened before establishment beyond the peer's limit.
            return Err(StreamError::Blocked);
        }
        if self.preamble_len(key) as u64 > self.preamble_limit() {
            // The peer's parameters arrived below the limit the open
            // assumed: only this stream fails, nothing is sent.
            self.unschedule(key);
            let max = self.preamble_limit();
            self.reject_unopened(key, GoAwayFail::too_large(max));
            return Err(StreamError::PreambleTooLarge { max });
        }
        self.unschedule(key);
        self.assign_id(key);
        // Opening frames go out in identifier order (`write_openings`).
        self.streams.pin(key).ok_or(StreamError::ClosedLocally)?;
        s_id(self, key)
    }

    /// The stream with this identifier, while the core holds it.
    pub fn stream_key(&self, id: u64) -> Option<StreamKey> {
        self.streams.key_of(id)
    }

    /// The stream's identifier if it has one, without pinning it.
    pub fn peek_stream_id(&self, key: StreamKey) -> Option<u64> {
        if let Some(e) = self.streams.ended(key) {
            return e.id;
        }

        self.streams.get(key)?.id
    }

    /// The stream's type, while the core holds it.
    pub fn stream_dir(&self, key: StreamKey) -> Option<Dir> {
        if let Some(e) = self.streams.ended(key) {
            return Some(e.dir);
        }

        self.streams.get(key).map(|s| s.dir)
    }

    /// Whether this endpoint opened the stream.
    pub fn is_local_stream(&self, key: StreamKey) -> Option<bool> {
        if let Some(e) = self.streams.ended(key) {
            return Some(e.local);
        }

        self.streams.get(key).map(|s| s.local)
    }

    // ---- writing -------------------------------------------------------------

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn reserve_write(
        &mut self,
        key: StreamKey,
        lengths: std::ops::RangeInclusive<usize>,
        overhead: u64,
        owner: crate::Attribution,
        segments: usize,
        storage: &mut WriteInput<'_>,
    ) -> Result<WriteLease, crate::ReserveError> {
        use crate::ReserveError;
        self.writable_part(key).map_err(|_| ReserveError::Closed)?;
        let (min, max) = (*lengths.start() as u64, *lengths.end() as u64);
        if min > max || (min == 0 && max != 0) || segments == 0 || segments as u64 > max.max(1) {
            return Err(ReserveError::Impossible);
        }
        let min = min.max((segments as u64).min(max));
        let shape = (overhead, owner, segments);
        let lease = self.lease_write(key, (min, max), shape, storage, Funds::Shared);
        if !matches!(lease, Err(ReserveError::Exhausted)) || !self.backed() {
            return lease;
        }
        let credit = self.stream_credit(key);
        if min > credit {
            return lease;
        }
        self.lease_write(key, (min, max.min(credit)), shape, storage, Funds::Own)
    }

    /// One attempt to fund a lease from `source`. The send space pays for
    /// copies only. While part of it is drawn, a lease beyond the credit of
    /// the stream gets storage of its own.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn lease_write(
        &mut self,
        key: StreamKey,
        (min, max): (u64, u64),
        (overhead, owner, segments): (u64, crate::Attribution, usize),
        storage: &mut WriteInput<'_>,
        source: Funds,
    ) -> Result<WriteLease, crate::ReserveError> {
        use crate::ReserveError;
        let domain = self.write_domain().ok_or(ReserveError::Closed)?.clone();
        let reach = if domain.own_settled() {
            u64::MAX
        } else {
            self.stream_credit(key)
        };
        let input = storage
            .view
            .filter(|_| source == Funds::Shared && min <= reach);
        let upper = max.min(self.send_room(key));
        let funding = domain.funding(source);
        let quote =
            |view| self.lease_peak(key, min, overhead, owner, segments, funding.quote(view));
        let room = funding.room();
        let decision = &mut storage.plan;
        *decision = WritePlan {
            source,
            ..WritePlan::default()
        };
        if let Some(view) = input {
            match quote(input) {
                Ok(reference) => {
                    let fits = upper >= min && reference.need <= room;
                    decision.consider(
                        if fits { upper.min(reach) } else { 0 },
                        reference.need,
                        Storage::Shared,
                    );
                    if fits {
                        let (grant, bound) = funding
                            .issue(reference.peak, input, owner, decision.len)
                            .ok_or(ReserveError::Exhausted)?;
                        let len = usize_sat(decision.len);
                        let bound = bound.map(|paid| {
                            if view.len() == len {
                                paid
                            } else {
                                paid.slice(..len)
                            }
                        });
                        return Ok(self.issue_lease(
                            key,
                            overhead,
                            owner,
                            segments,
                            reference.payload_and_metadata,
                            WriteLease { grant, bound, len },
                        ));
                    }
                }
                Err(ReserveError::Impossible) => {}
                Err(error) => return Err(error),
            }
        }
        let plan = quote(None).map_err(|error| {
            if decision.storage == Storage::Shared {
                ReserveError::Exhausted
            } else {
                error
            }
        })?;
        // Charge remaining descriptors first. Any excess prepayment
        // funds an existing tail. The directory replacement peak may
        // overlap the final payload, so it is a floor, not an addend.
        let paid = storage.prepaid.as_ref().map_or(0, |r| r.bytes());
        let fixed = plan.retained - min;
        let blocks = crate::proto::memory::CopyBlocks {
            tail: paid.saturating_sub(fixed),
            block: storage.block,
            price: storage.block,
        };
        let extra = fixed.saturating_sub(paid);
        let peak = plan.peak.saturating_sub(paid);
        let need = peak.max(extra.saturating_add(blocks.cost(min)));
        let available = if need <= room && upper >= min {
            blocks.room(room - extra, upper)
        } else {
            0
        };
        decision.consider(available, need, Storage::Blocks);
        let len = decision.len;
        if len < min || need > room {
            return Err(ReserveError::Exhausted);
        }
        let bytes = peak.max(extra + blocks.cost(len));
        let (mut grant, _) = funding
            .issue(bytes, None, owner, len)
            .ok_or(ReserveError::Exhausted)?;
        if let Some(prepaid) = &mut storage.prepaid {
            grant.absorb(prepaid.split_off(paid.min(fixed + len)));
        }
        Ok(self.issue_lease(
            key,
            overhead,
            owner,
            segments,
            plan.payload_and_metadata - min + len,
            WriteLease {
                grant,
                bound: None,
                len: usize_sat(len),
            },
        ))
    }

    /// Convert prepaid storage to one logical lease under the session lock.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn issue_lease(
        &mut self,
        key: StreamKey,
        overhead: u64,
        owner: crate::Attribution,
        segments: usize,
        cost: u64,
        mut lease: WriteLease,
    ) -> WriteLease {
        let len = lease.len as u64;
        let payload = if lease.bound.is_some() { 0 } else { len };
        self.send_part(key)
            .buf
            .lease_segments(segments, &mut lease.grant, lease.bound.is_some());
        assert!(lease.grant.resize(cost));
        self.send_part(key).cold_mut().reserved += len;
        self.streams.send_flow_mut().reserved += len;
        self.streams.used_room(key, self.config.windows.send_buffer);
        lease.grant.domain().usage(|w| {
            let metadata = cost - overhead - payload;
            w.metadata += metadata;
            w.continuing += metadata;
            match owner {
                crate::Attribution::Core => w.continuing += payload,
                crate::Attribution::Asyncio => w.committed += payload + overhead,
            }
        });
        self.sync_holder(key);
        lease
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn lease_peak(
        &self,
        key: StreamKey,
        len: u64,
        overhead: u64,
        owner: crate::Attribution,
        segments: usize,
        quote: crate::proto::memory::WriteQuote,
    ) -> Result<LeaseCost, crate::ReserveError> {
        use crate::ReserveError;
        let send = self.writable_part(key).map_err(|_| ReserveError::Closed)?;
        let cost = Self::lease_cost(len, overhead, owner, segments, quote.root.is_some())?;
        // An indivisible request cannot depend on its own future handoff.
        let maximum = self
            .config
            .windows
            .send_buffer
            .max(super::streams::SHARE_FLOOR)
            .min(
                send.cold()
                    .send_limit
                    .unwrap_or(self.config.windows.send_buffer),
            );
        if len > maximum {
            return Err(ReserveError::Impossible);
        }
        let (peak, retained) = send.buf.lease_peak(cost, segments, quote.root.is_some());
        let root = quote.root.unwrap_or(0);
        let need = peak.checked_add(root).ok_or(ReserveError::Impossible)?;
        if self.impossible_write(cost.saturating_add(root), quote.limit)
            || (send.buf.is_empty()
                && send.buf.kept() == 0
                && self.impossible_write(need, quote.limit))
        {
            return Err(ReserveError::Impossible);
        }
        Ok(LeaseCost {
            payload_and_metadata: cost,
            peak,
            retained,
            need,
        })
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn lease_cost(
        len: u64,
        overhead: u64,
        owner: crate::Attribution,
        segments: usize,
        shared: bool,
    ) -> Result<u64, crate::ReserveError> {
        if segments == 0 || segments > usize::try_from(len.max(1)).unwrap_or(usize::MAX) {
            return Err(crate::ReserveError::Impossible);
        }
        // Transfer the one payload grant to the retained or filled root.
        // Only the caller's separate batch overhead needs additional room.
        let external = match owner {
            crate::Attribution::Asyncio => Some(overhead),
            crate::Attribution::Core if overhead == 0 => Some(0),
            crate::Attribution::Core => None,
        };
        if shared {
            return external.ok_or(crate::ReserveError::Impossible);
        }
        external
            .and_then(|n| n.checked_add(len))
            .and_then(|n| {
                n.checked_add(
                    (segments as u64).checked_mul(crate::proto::memory::Ledger::ROOT_COST)?,
                )
            })
            .ok_or(crate::ReserveError::Impossible)
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn wait_lease(&mut self, key: StreamKey, len: u64) -> bool {
        if len <= self.send_room(key) {
            if self.streams.end_room(key) {
                self.wake_send_waiters();
            }
            return false;
        }
        self.streams.queue_room(key, len);
        self.blocked_write(key, usize_sat(len));
        true
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn settle_write(
        &mut self,
        key: StreamKey,
        len: u64,
        segments: usize,
        data: Option<super::Chunk>,
        transfer: impl FnOnce(u64),
    ) -> usize {
        self.streams.send_flow_mut().reserved -= len;
        if let Some(send) = self.streams.send_mut(key) {
            send.cold_mut().reserved -= len;
            send.buf.return_segments(segments, data.is_some());
        }
        let mut written = 0;
        if let Some(mut chunk) = data
            && self.writable_part(key).is_ok()
        {
            let n = chunk.len();
            if self.streams.stage_bytes(key, &mut chunk, Funds::Shared) == Some(true) {
                written = n;
            }
        }
        // The session lock protects the local transition. The shared
        // budget publishes both logical gauges in a single generation.
        self.streams.send_flow_mut().buffered += written as u64;
        transfer(written as u64);
        if written != 0 {
            self.record_write(key, written, false);
        } else {
            self.sync_holder(key);
        }
        if (written as u64) < len {
            self.wake_send_waiters();
            self.retry_credit_wait(key);
        }
        written
    }

    /// Room for new data on the stream's sending part, or the outcome that
    /// ended it.
    pub fn write_room(&self, key: StreamKey) -> Result<u64, StreamError> {
        self.write_plan(key, self.send_room(key), None, false)
            .map(|plan| plan.len)
    }

    #[inline]
    fn write_plan(
        &self,
        key: StreamKey,
        logical: u64,
        view: Option<&mut super::Chunk>,
        receipt: bool,
    ) -> Result<WritePlan, StreamError> {
        let send = self.writable_part(key)?;
        let free = |len, storage| WritePlan {
            len,
            need: 0,
            storage,
            source: Funds::Shared,
        };
        let Some(domain) = self.write_domain().filter(|_| logical != 0) else {
            let storage = if view.is_some() {
                Storage::Shared
            } else {
                Storage::Blocks
            };
            return Ok(free(logical, storage));
        };
        if view.is_none() && domain.own_drawn() == 0 && send.buf.fits(logical) {
            return Ok(free(logical, Storage::Blocks));
        }
        self.funded_plan(key, logical, view, receipt)
    }

    /// The plan of a write that needs more storage than its stream has.
    fn funded_plan(
        &self,
        key: StreamKey,
        logical: u64,
        view: Option<&mut super::Chunk>,
        receipt: bool,
    ) -> Result<WritePlan, StreamError> {
        let send = self.streams.send(key).expect("a writable part");
        let domain = self.write_domain().expect("a funded write");
        // While part of the send space is drawn, nothing beyond the credit
        // may join what it paid for.
        let within = if domain.own_settled() {
            logical
        } else {
            logical.min(self.stream_credit(key))
        };
        let plan = if within == 0 {
            WritePlan::default()
        } else {
            send.buf.plan(within, domain, view, receipt, Funds::Shared)
        };
        if plan.len == logical {
            return Ok(plan);
        }
        self.plan_short(key, logical, receipt, plan)
    }

    /// The plan of a write when the budget covers only `plan` of it.
    #[cold]
    fn plan_short(
        &self,
        key: StreamKey,
        logical: u64,
        receipt: bool,
        mut plan: WritePlan,
    ) -> Result<WritePlan, StreamError> {
        let send = self.streams.send(key).expect("a writable part");
        let domain = self.write_domain().expect("a funded write");
        if domain.own_size() != 0 {
            let within = logical.min(self.stream_credit(key));
            if within > plan.len {
                // A copy leaves with the stream. A view would hold the space
                // for as long as anyone else keeps it.
                let own = send.buf.plan(within, domain, None, receipt, Funds::Own);
                if own.len > plan.len || plan.len == 0 {
                    plan = own;
                }
            } else if plan.len == 0 {
                // It waits for credit, or until the budget covers the write
                // and what is drawn.
                let drawn = domain.own_drawn();
                if drawn != 0 {
                    let shared = send.buf.plan(logical, domain, None, receipt, Funds::Shared);
                    plan.need = shared.need.saturating_add(drawn);
                }
                return Ok(plan);
            }
        }
        if plan.len == 0
            && send.buf.is_empty()
            && send.buf.kept() == 0
            && self.impossible_write(plan.need, domain.snapshot().limit)
        {
            return Err(StreamError::MemoryBudget { permanent: true });
        }
        Ok(plan)
    }

    /// Whether the session has send space of its own.
    fn backed(&self) -> bool {
        self.write_domain()
            .is_some_and(|domain| domain.own_size() != 0)
    }

    /// The stream credit that nothing written or reserved has claimed. The
    /// session's own send space pays only for bytes within it. The credit
    /// of the session does not count: it returns whatever this stream does.
    pub(super) fn stream_credit(&self, key: StreamKey) -> u64 {
        let Some(s) = self.streams.get(key) else {
            return 0;
        };
        let Some(send) = s.send.as_ref() else {
            return 0;
        };
        if s.local && s.id.is_none() {
            // More streams than the peer admits: this one may have to wait.
            let dir = self.streams.local_dir(di(s.dir));
            if dir.reserved > dir.peer_max {
                return 0;
            }
        }
        let claimed = send.offset + send.buf.len() + send.preamble_left as u64;
        send.max_data
            .saturating_sub(claimed.saturating_add(send.cold().reserved))
    }

    /// Has the writer tried again once the stream gets credit, when its
    /// refused admission could not use the send space without.
    pub(crate) fn await_credit(&mut self, key: StreamKey, source: Funds) {
        if source == Funds::Shared && self.backed() {
            self.send_part(key).cold_mut().credit_wait = true;
        }
    }

    /// The stream credit of `key` grew.
    pub(super) fn retry_credit_wait(&mut self, key: StreamKey) {
        if let Some(send) = self.streams.send_mut(key)
            && send.cold().credit_wait
        {
            send.cold_mut().credit_wait = false;
            self.notify_writable(key);
        }
    }

    /// The peer may admit every open stream of type `d` now.
    pub(super) fn retry_unopened(&mut self, d: usize) {
        let dir = self.streams.local_dir(d);
        if dir.reserved > dir.peer_max || !self.backed() {
            return;
        }
        let unopened: Vec<_> = self
            .streams
            .keys()
            .filter(|&key| {
                self.streams.get(key).is_some_and(|s| {
                    let waits = |send: &SendPart| send.cold().credit_wait;
                    s.local
                        && s.id.is_none()
                        && di(s.dir) == d
                        && s.send.as_ref().is_some_and(waits)
                })
            })
            .collect();
        for key in unopened {
            self.retry_credit_wait(key);
        }
    }

    /// Room for new data on the stream's sending part, as
    /// [`SessionCore::write`] takes it, or the outcome that ended it; with
    /// no room, registers for [`CoreEvent::StreamWritable`] once
    /// there is some or the part ends, as a write that took nothing does.
    pub fn poll_write_room(&mut self, key: StreamKey) -> Result<u64, StreamError> {
        self.refresh_pressure();
        let epoch = self.current_budget_epoch();
        let plan = self.write_plan(key, self.send_room(key), None, false)?;
        let room = plan.len;
        if room == 0 {
            if plan.need > 0 {
                self.wait_for_write_memory(key, epoch, (plan.need, plan.source), false);
            } else {
                self.streams.add_send_waiter(key);
            }
        }
        Ok(room)
    }

    /// The sending part, while the application may still write to it.
    pub(super) fn writable_part(&self, key: StreamKey) -> Result<&SendPart, StreamError> {
        if let Some(e) = self.streams.ended(key) {
            return Err(e.write_error());
        }

        let s = self.streams.get(key).ok_or(StreamError::ClosedLocally)?;
        if let Some(f) = s.goaway {
            return Err(f.error());
        }
        let send = s.send.as_ref().ok_or(StreamError::ClosedLocally)?;
        match send.outcome {
            Some(SendOutcome::Finished | SendOutcome::Reset) => {
                return Err(StreamError::ClosedLocally);
            }
            Some(SendOutcome::Stopped(code)) => return Err(stopped_error(code)),
            None => {}
        }
        if let Some(e) = self.lost() {
            return Err(StreamError::SessionLost(e));
        }
        Ok(send)
    }

    /// The send capacity of the sending part, or the
    /// outcome that ended it, as [`SessionCore::write`] reports it. Nothing
    /// changes it but credit from the peer and the part's own writes: what
    /// is sent leaves both the credit and the unsent bytes.
    pub fn send_capacity(&self, key: StreamKey) -> Result<SendCapacity, StreamError> {
        let send = self.writable_part(key)?;
        let stream_left = send.max_data.saturating_sub(send.offset);
        let session_left = self.streams.send_flow().room();
        let unsent = send.buf.len() + send.preamble_left as u64;
        Ok(SendCapacity {
            capacity: stream_left.min(session_left).saturating_sub(unsent),
            unsent,
        })
    }

    /// Registers for [`CoreEvent::StreamWritable`] once a wait for
    /// `min` bytes of send capacity is over ([`SendCapacity::reaches`]), or
    /// the part ended. The part is woken only then, not on every change of
    /// credit, so that a caller that wants a chunk's worth costs one
    /// wake-up per chunk. Registrations until the notification keep the
    /// smallest `min` (a waiter for more checks again when it is woken);
    /// one that is over already notifies at once.
    pub fn wait_send_capacity(&mut self, key: StreamKey, min: u64) {
        if self.streams.add_capacity_wait(key, min) {
            self.check_capacity_wait(key);
        }
    }

    /// Whether the capacity wait of `key` for `min` bytes is over: it
    /// reached `min`, or the part ended.
    fn capacity_wait_over(&self, key: StreamKey, min: u64) -> bool {
        self.send_capacity(key)
            .as_ref()
            .map_or(true, |c| c.reaches(min))
    }

    /// The part's own credit grew or its unsent bytes left: ends its
    /// capacity wait, waking it, if that is over.
    pub(super) fn check_capacity_wait(&mut self, key: StreamKey) {
        let Some(min) = self.streams.capacity_wait(key) else {
            return;
        };
        if !self.capacity_wait_over(key, min) {
            return;
        }
        self.streams.end_capacity_wait(key);
        self.notify_writable(key);
    }

    /// Session credit arrived: wakes the parts whose capacity wait is over
    /// now; the others stay listed. Keys of discarded streams leave.
    pub(super) fn wake_capacity_waiters(&mut self) {
        let mut waiters = self.streams.take_capacity_waiters();
        waiters.retain(|&key| {
            let Some(min) = self.streams.capacity_wait(key) else {
                return false;
            };
            if !self.capacity_wait_over(key, min) {
                return true;
            }
            self.streams.clear_capacity_wait(key);
            self.notify_writable(key);
            false
        });
        self.streams.restore_capacity_waiters(waiters);
    }

    /// Writes as much of `data` as the send buffers take and returns the
    /// count; 0 means wait for [`CoreEvent::StreamWritable`].
    pub fn write(&mut self, key: StreamKey, data: &[u8]) -> Result<usize, StreamError> {
        self.refresh_pressure();
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        let _turn = self.write_domain().and_then(|domain| domain.write_turn());
        let epoch = self.current_budget_epoch();
        let plan = self.write_plan(key, self.send_room(key).min(data.len() as u64), None, false)?;
        let n = usize_sat(plan.len);
        if n == 0 {
            if !data.is_empty() {
                if plan.need == 0 {
                    self.blocked_write(key, data.len());
                } else {
                    self.wait_for_write_memory(key, epoch, (plan.need, plan.source), true);
                }
            }
            return Ok(0);
        }
        Ok(self.write_quoted(key, data, plan, epoch))
    }

    fn write_quoted(
        &mut self,
        key: StreamKey,
        data: &[u8],
        plan: WritePlan,
        epoch: Option<u64>,
    ) -> usize {
        let n = usize_sat(plan.len);
        let written = self
            .streams
            .write_slice(key, &data[..n], plan.source)
            .expect("checked by write_room");
        if written < n {
            self.wait_for_write_memory(key, epoch, (plan.need, plan.source), true);
        }
        self.wrote(
            key,
            written,
            written == n && n < data.len() && self.send_room(key) == 0,
        );
        written
    }

    /// Shares an affordable root or copies a funded prefix. Returns the
    /// count accepted or zero while waiting for room.
    pub fn write_chunk(
        &mut self,
        key: StreamKey,
        mut data: super::Chunk,
    ) -> Result<usize, StreamError> {
        self.write_chunk_inner(
            key,
            &mut data,
            #[cfg(all(feature = "tokio", not(loom)))]
            None,
        )
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn write_splice_chunk(
        &mut self,
        key: StreamKey,
        mut data: super::Chunk,
        payment: &mut super::splice_handoff::Prepayment<'_>,
    ) -> Result<usize, StreamError> {
        self.write_chunk_inner(key, &mut data, Some(payment))
    }

    // Move the entire root on success. A short prefix keeps the suffix
    // with its caller, so it cannot use exclusive cross-budget transfer.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn write_chunk_from(
        &mut self,
        key: StreamKey,
        data: &mut super::Chunk,
    ) -> Result<usize, StreamError> {
        let n = self.write_chunk_inner(
            key,
            data,
            #[cfg(all(feature = "tokio", not(loom)))]
            None,
        )?;
        if !data.is_empty() && n > 0 {
            bytes::Buf::advance(data, n);
        }
        Ok(n)
    }

    fn write_chunk_inner(
        &mut self,
        key: StreamKey,
        input: &mut super::Chunk,
        #[cfg(all(feature = "tokio", not(loom)))] mut payment: Option<
            &mut super::splice_handoff::Prepayment<'_>,
        >,
    ) -> Result<usize, StreamError> {
        self.refresh_pressure();
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        let _turn = self.write_domain().and_then(|domain| domain.write_turn());
        let epoch = self.current_budget_epoch();
        let n = usize_sat(self.send_room(key).min(input.len() as u64));
        if n == 0 {
            self.writable_part(key)?;
            if !input.is_empty() {
                self.blocked_write(key, input.len());
            }
            return Ok(0);
        }
        let data_len = input.len();
        let mut prefix;
        let data = if n < data_len {
            prefix = input.slice(..n);
            &mut prefix
        } else {
            input
        };
        #[cfg(all(feature = "tokio", not(loom)))]
        let receipt_required = payment.is_some() || data.handoff.is_some();
        #[cfg(not(all(feature = "tokio", not(loom))))]
        let receipt_required = false;
        let plan = self.write_plan(key, n as u64, Some(data), receipt_required)?;
        let n = usize_sat(plan.len);
        if n == 0 {
            self.wait_for_write_memory(key, epoch, (plan.need, plan.source), true);
            return Ok(0);
        }
        let mut copy;
        let data = match plan.storage {
            Storage::Blocks => return Ok(self.write_quoted(key, data, plan, epoch)),
            Storage::Shared => data,
            Storage::Exact => {
                let (stream, pool) = self.streams.stream_and_chunks(key).unwrap();
                let Some(paid) =
                    stream
                        .send
                        .as_mut()
                        .unwrap()
                        .buf
                        .exact_copy(data, n, pool, plan.source)
                else {
                    self.wait_for_write_memory(key, epoch, (plan.need, plan.source), true);
                    return Ok(0);
                };
                copy = paid;
                &mut copy
            }
        };
        #[cfg(all(feature = "tokio", not(loom)))]
        let receipt = payment.as_ref().map(|payment| {
            let receipt = payment.prepare(n);
            data.handoff = Some(receipt.clone());
            receipt
        });
        if self.streams.write_bytes(key, data, plan.source) != Some(true) {
            self.wait_for_write_memory(key, epoch, (plan.need, plan.source), true);
            return Ok(0);
        }
        #[cfg(all(feature = "tokio", not(loom)))]
        if let (Some(payment), Some(receipt)) = (payment.as_mut(), receipt) {
            payment.accept(&receipt);
        }
        let partial = n < data_len;
        self.wrote(key, n, partial);
        Ok(n)
    }

    /// Whether every byte written to the sending part has been passed to a
    /// carrier (none is unsent); if not, registers for
    /// [`CoreEvent::StreamWritable`] once that is so or the part ends.
    pub fn data_sent(&mut self, key: StreamKey) -> Result<bool, StreamError> {
        self.data_sent_through(key, None)
    }

    /// Waits for a prefix up to the given application offset to leave the
    /// send buffer. None means all bytes written.
    pub(crate) fn data_sent_through(
        &mut self,
        key: StreamKey,
        through: Option<u64>,
    ) -> Result<bool, StreamError> {
        let send = self.writable_part(key)?;
        let through = through.unwrap_or(send.written);
        if send.offset.saturating_sub(send.base) >= through {
            return Ok(true);
        }
        self.send_part(key).wait_sent_through(through);
        Ok(false)
    }

    fn send_part(&mut self, key: StreamKey) -> &mut SendPart {
        self.streams.send_mut(key).expect("checked by write_room")
    }

    /// Destructive transitions also retire the stream's queue share and packets.
    pub(super) fn drop_unsent(&mut self, key: StreamKey, n: u64) {
        self.streams.sync_unsent(0, n);
        self.streams.sync_holder(key);
        self.close_capsules(key, &StreamError::ClosedLocally);
    }

    /// Bookkeeping after `n` bytes were written: the application bytes,
    /// the write marks, the fair share and the scheduler.
    pub(super) fn wrote(&mut self, key: StreamKey, n: usize, waiting: bool) {
        if n > 0 {
            self.streams.used_room(key, self.config.windows.send_buffer);
        }
        self.record_write(key, n, waiting);
    }

    // A lease already spent its turn when the space was reserved.
    fn record_write(&mut self, key: StreamKey, n: usize, waiting: bool) {
        self.meter.add(Count::Written, n as u64);
        if let Some(s) = self.streams.get(key) {
            s.count(Count::Written, n as u64);
        }
        self.mark_write(key, n as u64, waiting);
        if waiting {
            self.wait_writable(key);
        }
        self.sync_holder(key);
        self.schedule(key);
        self.sync_credit(key);
        if n > 0 && self.streams.send_flow().buffered == n as u64 {
            // Without a usable pipe no acknowledgement follows that would
            // check the floor.
            self.floor_report();
        }
    }

    /// Registers a writer that waits for room; it is woken once
    /// [`SessionCore::send_room`] is positive again.
    fn blocked_write(&mut self, key: StreamKey, bytes: usize) {
        if self.mp.is_some() {
            self.send_part(key).waits.age_mut().pending = bytes as u64;
        }
        self.wait_writable(key);
    }

    pub(super) fn wait_writable(&mut self, key: StreamKey) {
        self.mark_write(key, 0, true);
        if self.mp.is_some() && self.send_room(key) == 0 {
            let horizon = self.refill_horizon();
            let now = self.now;
            let send = self.send_part(key);
            let done = send.written - send.buf.len();
            send.waits
                .age_mut()
                .refill
                .get_or_insert_with(|| super::stream::Refill::new(now, done))
                .limited(now, horizon);
        }
        self.streams.add_send_waiter(key);
        self.sync_holder(key);
    }

    // A driver ticket takes over the dependency from the sans-IO event list.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn take_write_dependency(&mut self, key: StreamKey) -> Option<(u64, u64, Funds)> {
        let i = self.memory_writers.iter().position(|&(k, ..)| k == key)?;
        let (_, cost, source) = self.memory_writers.swap_remove(i);
        let epoch = self.memory_blocked_at?;
        if self.memory_writers.is_empty() && !self.memory_opener {
            self.memory_blocked_at = None;
        }
        Some((epoch, cost, source))
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn end_write_wait(&mut self, key: StreamKey, cancelled: bool) {
        if self.streams.end_room(key) {
            self.wake_send_waiters();
        }
        self.take_write_dependency(key);
        let Some(send) = self.streams.send_mut(key) else {
            return;
        };
        if let Some(a) = &mut send.waits.age {
            a.pending = 0;
            if cancelled {
                a.refill = None;
            }
        }
        if send.waits.waiting {
            self.mark_write(key, 0, false);
            self.sync_holder(key);
        }
    }

    pub(super) fn wait_for_write_memory(
        &mut self,
        key: StreamKey,
        epoch: Option<u64>,
        (need, source): (u64, Funds),
        consumer: bool,
    ) {
        self.await_credit(key, source);
        if consumer
            && let Some(a) = self
                .streams
                .send_mut(key)
                .and_then(|s| s.waits.age.as_mut())
        {
            a.pending = 0;
            a.refill = None;
        }
        // A failed request must not sleep on its own idle anchors, nor on
        // what idle streams hold of the send space. Under pressure they
        // hold nothing. The epoch captured before admission covers these
        // releases too.
        if self
            .write_domain()
            .is_some_and(|domain| !domain.pressure() && domain.own_drawn() != 0)
        {
            self.streams.release_idle_write_roots();
        } else {
            self.streams.clear_free_chunks();
        }
        if self.memory_blocked_at.is_none() {
            self.memory_blocked_at = epoch;
        }
        if let Some(wait) = self.memory_writers.iter_mut().find(|(k, ..)| *k == key) {
            *wait = (key, need, source);
        } else {
            self.memory_writers.push((key, need, source));
        }
    }

    /// Makes the stream's opening frame owed, with the data written so far
    /// in it: as soon as credit lets, even with nothing written; before
    /// establishment as soon as the stream may open, in early data if that
    /// is in use. [`SessionCore::flushed`] tells when it left.
    ///
    /// A finished or reset part flushes as usual: only a part the peer
    /// stopped or a lost session reports an error, and a stop only before
    /// everything the flush waits for was passed on ([`SessionCore::flushed`]).
    pub fn flush(&mut self, key: StreamKey) -> Result<(), StreamError> {
        if let Some(e) = self.streams.ended(key) {
            return e.flush(self.lost());
        }
        if self.sent_before_stop(key) {
            return Ok(());
        }
        let reset = self.flushable_part(key)?.outcome == Some(SendOutcome::Reset);
        let s = self.streams.get(key).ok_or(StreamError::ClosedLocally)?;
        if s.id.is_none() && !reset {
            self.send_part(key).open_want = true;
            self.schedule(key);
        }
        Ok(())
    }

    /// Whether the stream's opening frame and every byte written were passed
    /// to a carrier (nothing is left to pass of a reset part), or are queued
    /// in the held first flight, which leaves with them; if not,
    /// registers for [`CoreEvent::StreamWritable`] once that is so or
    /// the part ends.
    ///
    /// A `STOP_SENDING` that arrives once the opening frame and every byte
    /// written were passed on does not fail the flush: what it waited for
    /// happened, and the next write or finish reports the stop. A stop
    /// before that fails it.
    pub fn flushed(&mut self, key: StreamKey) -> Result<bool, StreamError> {
        if let Some(e) = self.streams.ended(key) {
            return e.flush(self.lost()).map(|()| true);
        }
        if self.sent_before_stop(key) {
            return Ok(true);
        }
        let send = self.flushable_part(key)?;
        if send.outcome == Some(SendOutcome::Reset) {
            return Ok(true);
        }
        if self.first_held.is_some() {
            return Ok(true);
        }
        let done = send.buf.is_empty() && send.preamble_left == 0 && !send.open_want;
        let s = self.streams.get(key).ok_or(StreamError::ClosedLocally)?;
        if done && s.id.is_some() && !s.open_pending {
            return Ok(true);
        }
        let through = send.written;
        self.send_part(key).wait_sent_through(through);
        Ok(false)
    }

    /// Whether the peer stopped a sending part only after its opening frame
    /// and every byte written were passed to a carrier.
    pub(super) fn sent_before_stop(&self, key: StreamKey) -> bool {
        let Some(s) = self.streams.get(key) else {
            return false;
        };
        let Some(send) = s.send.as_ref() else {
            return false;
        };
        matches!(send.outcome, Some(SendOutcome::Stopped(_)))
            && s.goaway.is_none()
            && self.lost().is_none()
            && s.id.is_some()
            && !s.open_pending
            && send.preamble_left == 0
            && send.offset.saturating_sub(send.base) >= send.written
    }

    /// The sending part as a flush sees it: finishing or resetting it is no
    /// error.
    fn flushable_part(&self, key: StreamKey) -> Result<&SendPart, StreamError> {
        let s = self.streams.get(key).ok_or(StreamError::ClosedLocally)?;
        if let Some(f) = s.goaway {
            return Err(f.error());
        }
        let send = s.send.as_ref().ok_or(StreamError::ClosedLocally)?;
        if let Some(SendOutcome::Stopped(code)) = send.outcome {
            return Err(stopped_error(code));
        }
        if let Some(e) = self.lost() {
            return Err(StreamError::SessionLost(e));
        }
        Ok(send)
    }

    /// Ends the stream cleanly: a FIN follows the data written.
    pub fn finish(&mut self, key: StreamKey) -> Result<(), StreamError> {
        if let Some(e) = self.streams.ended(key) {
            return Err(e.write_error());
        }

        let suffix = self.capsule_pending(key);
        let lost = self.lost();
        let s = self
            .streams
            .get_mut(key)
            .ok_or(StreamError::ClosedLocally)?;
        if let Some(f) = s.goaway {
            return Err(f.error());
        }
        let send = s.send.as_mut().ok_or(StreamError::ClosedLocally)?;
        match send.outcome {
            Some(SendOutcome::Finished | SendOutcome::Reset) => {
                return Err(StreamError::ClosedLocally);
            }
            Some(SendOutcome::Stopped(code)) => return Err(stopped_error(code)),
            None => {}
        }
        if let Some(e) = lost {
            return Err(StreamError::SessionLost(e));
        }
        send.fin = !suffix;
        send.outcome = Some(SendOutcome::Finished);
        self.schedule(key);
        Ok(())
    }

    /// Resets the sending part. Data below the reliable boundary is still
    /// delivered (`RESET_STREAM_AT`); a stream that has
    /// sent nothing yet consumes no identifier.
    pub fn reset(&mut self, key: StreamKey, code: VarInt) -> Result<(), StreamError> {
        if let Some(e) = self.streams.ended(key) {
            if !e.has_send() || e.send.fin_sent {
                return Err(StreamError::ClosedLocally);
            }
            return Ok(());
        }

        let s = self.streams.get(key).ok_or(StreamError::ClosedLocally)?;
        let send = s.send.as_ref().ok_or(StreamError::ClosedLocally)?;
        if send.fin_sent {
            return Err(StreamError::ClosedLocally);
        }
        if send.cold().reset.is_some() || s.goaway.is_some() {
            return Ok(());
        }
        if let Some(e) = self.lost() {
            // A pending local write after the peer's close fails with the
            // session's error.
            if self.draining_peer_close() {
                return Err(StreamError::SessionLost(e));
            }
            return Ok(());
        }
        self.local_reset(key, code.into_inner());
        Ok(())
    }

    /// Marks the data written so far as reliable: a later reset still
    /// delivers it.
    pub fn set_reliable_boundary(&mut self, key: StreamKey) -> Result<(), StreamError> {
        self.set_reliable_boundary_at(key, None)
    }

    /// Marks a prefix up to an application offset as reliable. None marks
    /// all bytes written.
    pub(crate) fn set_reliable_boundary_at(
        &mut self,
        key: StreamKey,
        through: Option<u64>,
    ) -> Result<(), StreamError> {
        let send = self
            .streams
            .send_mut(key)
            .ok_or(StreamError::ClosedLocally)?;
        if send.outcome.is_some() {
            return Err(StreamError::ClosedLocally);
        }
        let boundary = through.unwrap_or(send.written);
        debug_assert!(boundary <= send.written);
        send.cold_mut().reliable_boundary = Some(boundary.min(send.written));
        Ok(())
    }

    /// The outcome of the sending part, once it ended: for `stopped()`.
    pub fn send_outcome(&self, key: StreamKey) -> Option<Result<SendOutcomeKind, StreamError>> {
        if let Some(e) = self.streams.ended(key) {
            if let Some(f) = e.goaway {
                return Some(Err(f.error()));
            }
            return Some(Ok(match e.send.outcome? {
                SendOutcome::Stopped(code) => SendOutcomeKind::Stopped(super::varint(code)),
                SendOutcome::Reset => SendOutcomeKind::Reset,
                SendOutcome::Finished => SendOutcomeKind::Finished,
            }));
        }

        let Some(s) = self.streams.get(key) else {
            return Some(Err(StreamError::ClosedLocally));
        };
        if let Some(f) = s.goaway {
            return Some(Err(f.error()));
        }
        let send = s.send.as_ref()?;
        match send.outcome {
            Some(SendOutcome::Stopped(code)) => {
                return Some(Ok(SendOutcomeKind::Stopped(super::varint(code))));
            }
            Some(SendOutcome::Reset) => return Some(Ok(SendOutcomeKind::Reset)),
            Some(SendOutcome::Finished) if send.state == SendState::DataRecvd => {
                return Some(Ok(SendOutcomeKind::Finished));
            }
            _ => {}
        }
        self.lost().map(|e| Err(StreamError::SessionLost(e)))
    }

    /// Resets the local sending part with `code`.
    pub(super) fn local_reset(&mut self, key: StreamKey, code: u64) {
        self.reset_send(key, code);
        self.sync_credit(key);
    }

    fn reset_send(&mut self, key: StreamKey, code: u64) {
        let preamble = self.features.preamble;
        let Some(s) = self.streams.get_mut(key) else {
            return;
        };
        let id = s.id;
        let local = s.local;
        let unopened = local && s.id.is_none();
        let Some(send) = s.send.as_mut() else {
            return;
        };
        if send.cold().reset.is_some() || send.fin_sent || send.state.is_terminal() {
            return;
        }
        if send.outcome.is_none() || send.outcome == Some(SendOutcome::Finished) {
            send.outcome = Some(SendOutcome::Reset);
        }
        send.fin = false;
        if unopened && send.cold().reliable_boundary.is_none_or(|b| b == 0) {
            // Nothing was sent: no identifier is consumed.
            let unsent = send.buf.len();
            send.buf.clear();
            send.open_want = false;
            send.state = SendState::ResetRecvd;
            send.cold_mut().reset = Some(LocalReset {
                code,
                reliable_app: None,
                keep_preamble: false,
                answer: false,
                written: true,
            });
            let dir = s.dir;
            if let Some(r) = s.recv.as_mut() {
                // The peer never heard of the stream: nothing will arrive,
                // so the receiving part ends cleanly where it is (a reader
                // sees the end, as on a stream the peer finished empty).
                r.final_size = Some(r.read_offset);
                r.state = RecvState::DataRead;
            }
            self.drop_unsent(key, unsent);
            let d = di(dir);
            if self.streams.unreserve_local(d) {
                self.push_event(CoreEvent::StreamsAvailable(dir_of_index(d)));
            }
            self.retry_unopened(d);
            self.unschedule(key);
            self.wake_send_waiters();
            self.notify_writable(key);
            self.notify_readable(key);
            self.try_discard(key);
            return;
        }
        // Keep the preamble reliable on streams this endpoint opened, unless
        // the peer asked to stop; keep the data
        // below the application's boundary.
        let keep_preamble = preamble && local && send.cold().stopped.is_none();
        let reliable_app = send.cold().reliable_boundary.filter(|&b| b > 0);
        let app_sent = send.offset.saturating_sub(send.base);
        let keep = reliable_app.map_or(0, |b| b.saturating_sub(app_sent));
        let before = send.buf.len();
        send.buf.truncate(keep);
        let dropped = before - send.buf.len();
        send.cold_mut().reset = Some(LocalReset {
            code,
            reliable_app,
            keep_preamble,
            answer: false,
            written: false,
        });
        send.state = SendState::ResetSent;
        self.prune_copies(key);
        self.drop_unsent(key, dropped);
        self.unschedule(key);
        self.schedule(key);
        self.streams.queue_ctrl(key);
        self.wake_send_waiters();
        self.notify_writable(key);
        if let Some(id) = id {
            self.end_stream_cover(id);
        }
    }

    /// Answers the peer's `STOP_SENDING` with a reset carrying its code; the
    /// reset keeps nothing reliable.
    pub(super) fn respond_to_stop(&mut self, key: StreamKey, code: u64) {
        let id = self.peek_stream_id(key);
        let Some(send) = self.streams.send_mut(key) else {
            return;
        };
        if send.fin_sent || send.state.is_terminal() || send.cold().reset.is_some() {
            return;
        }
        let unsent = send.buf.len();
        let before = send.flight();
        send.buf.clear();
        if let Some(m) = send.mp.as_deref_mut() {
            m.lost.clear();
            m.fin_lost = false;
        }
        send.fin = false;
        send.cold_mut().reset = Some(LocalReset {
            code,
            reliable_app: None,
            keep_preamble: false,
            answer: true,
            written: false,
        });
        let after = send.flight();
        send.state = SendState::ResetSent;
        self.prune_copies(key);
        self.drop_unsent(key, unsent);
        self.flight_change(before, after);
        self.unschedule(key);
        self.streams.queue_ctrl(key);
        self.wake_send_waiters();
        if let Some(id) = id {
            self.end_stream_cover(id);
        }
    }

    // ---- reading -------------------------------------------------------------

    /// What the receiving part has for the application.
    fn read_state(&self, key: StreamKey) -> Result<Readable, StreamError> {
        if let Some(e) = self.streams.ended(key) {
            if let Some(f) = e.goaway {
                return Err(f.error());
            }
            if e.stopped {
                return Err(StreamError::ClosedLocally);
            }
            return e
                .reset
                .map_or(Ok(Readable::End), |(code, n)| Err(reset_error(code, n)));
        }

        let s = self.streams.get(key).ok_or(StreamError::ClosedLocally)?;
        if let Some(f) = s.goaway {
            return Err(f.error());
        }
        let r = s.recv.as_ref().ok_or(StreamError::ClosedLocally)?;
        if r.cold().stopped.is_some() || s.rejected {
            return Err(StreamError::ClosedLocally);
        }
        let lost = self.lost();
        if !r.buf.is_empty() {
            // After the peer's close, what arrived stays readable until the
            // session is CLOSED (SessionCore::peer_close_unread).
            if let Some(e) = lost
                && r.final_size.is_none()
                && r.cold().reset.is_none()
                && !self.draining_peer_close()
            {
                return Err(StreamError::SessionLost(e));
            }
            return Ok(Readable::Data(r.buf.len()));
        }
        if let Some((code, reliable)) = r.cold().reset {
            // The reset takes effect once the data below its Reliable Size
            // was read; a session that ended before that data arrived
            // reports its own error.
            if r.read_offset >= reliable {
                let base = r.preamble_size().unwrap_or(0);
                return Err(reset_error(code, reliable.saturating_sub(base)));
            }
        } else if r.final_size.is_some_and(|f| r.read_offset >= f) {
            return Ok(Readable::End);
        }
        match lost {
            Some(e) => Err(StreamError::SessionLost(e)),
            None => Ok(Readable::Pending),
        }
    }

    /// Reads into `buf`. Returns `Some((n, fin))` with `fin` set when the
    /// stream ended cleanly and everything was read (`n` may then be 0),
    /// or `None` when nothing is available yet (wait for
    /// [`CoreEvent::StreamReadable`]). Data below a peer's Reliable Size
    /// is read before the reset is reported.
    pub fn read(
        &mut self,
        key: StreamKey,
        buf: &mut [u8],
    ) -> Result<Option<(usize, bool)>, StreamError> {
        self.read_with(key, buf.len(), |queue, store, n| {
            let read = queue.consume(store, n, |offset, bytes| {
                buf[offset..offset + bytes.len()].copy_from_slice(bytes);
            });
            (read, ())
        })
        .map(|r| r.map(|(n, fin, ())| (n, fin)))
    }

    /// Appends up to `max` bytes to `out`. The stream's buffer keeps its
    /// capacity (unlike [`SessionCore::read_chunk`], which may share it), so
    /// collecting a stream into a vector allocates only the vector.
    pub fn read_append(
        &mut self,
        key: StreamKey,
        out: &mut Vec<u8>,
        max: usize,
    ) -> Result<Option<(usize, bool)>, StreamError> {
        self.read_with(key, max, |queue, store, n| {
            (
                queue.consume(store, n, |_, bytes| out.extend_from_slice(bytes)),
                (),
            )
        })
        .map(|r| r.map(|(n, fin, ())| (n, fin)))
    }

    /// Reads up to `max` bytes as one chunk without copying: a piece of the
    /// received data (the data may be held in several pieces; a chunk ends
    /// with its piece). Same results as [`SessionCore::read`], and
    /// [`StreamError::BorrowLimit`], consuming nothing, when the session's
    /// read leases cannot take one more: a chunk is a lease of its backing
    /// until dropped.
    pub fn read_chunk(
        &mut self,
        key: StreamKey,
        max: usize,
    ) -> Result<Option<(super::Chunk, bool)>, StreamError> {
        let loan = match self.read_state(key) {
            Ok(Readable::Data(_)) if max != 0 => {
                let recv = self.streams.recv(key).expect("checked by readable");
                let (backing, _) = recv.buf.front(&self.receive).expect("readable range");
                let loans = self.loans();
                Some(loans.acquire(backing).ok_or(StreamError::BorrowLimit)?)
            }
            _ => None,
        };
        self.read_segment(key, max).map(|read| {
            read.map(|(segment, fin)| {
                let chunk = match loan {
                    Some(loan) if !segment.bytes.is_empty() => loan.chunk(segment.bytes),
                    _ => super::Chunk::backed(segment.bytes, segment.backing),
                };
                (chunk, fin)
            })
        })
    }

    /// [`SessionCore::read_chunk`] for readers of the library itself: a copy
    /// when no lease is left, so that views the application keeps of one
    /// stream do not end the reading of another.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn read_chunk_or_copy(
        &mut self,
        key: StreamKey,
        max: usize,
    ) -> Result<Option<(super::Chunk, bool)>, StreamError> {
        match self.read_chunk(key, max) {
            Err(StreamError::BorrowLimit) => {}
            read => return read,
        }
        let read = self.read_segment(key, max)?;
        Ok(read.map(|(segment, fin)| (super::Chunk::copy_from_slice(&segment.bytes), fin)))
    }

    /// Prepares a read of a chunk for the library itself: a copy when no
    /// lease is left.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn prepare_chunk_or_copy(
        &mut self,
        key: StreamKey,
        max: usize,
    ) -> Result<Option<ReadPlan>, StreamError> {
        match self.prepare_read(key, max, true) {
            Err(StreamError::BorrowLimit) => {}
            plan => return plan,
        }
        let plan = self.prepare_read(key, max, false)?;
        Ok(plan.map(|plan| {
            let recv = self.streams.recv(key).expect("readable stream");
            let segment = recv.buf.peek(&self.receive, plan.len);
            let segment = segment.expect("readable range");
            ReadPlan {
                len: segment.bytes.len(),
                chunk: Some(super::Chunk::copy_from_slice(&segment.bytes)),
                ..plan
            }
        }))
    }

    pub(crate) fn read_segment(
        &mut self,
        key: StreamKey,
        max: usize,
    ) -> Result<Option<(super::Segment, bool)>, StreamError> {
        self.read_with(key, max, |queue, store, n| {
            let segment = queue.take(store, n);
            (segment.bytes.len(), segment)
        })
        .map(|r| r.map(|(_, fin, b)| (b, fin)))
    }

    /// Checks external pin eligibility before asking the splice owner whether
    /// the destination fits. Only the normal read commit removes receive
    /// ownership and advances offset and credit.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn read_splice_chunk(
        &mut self,
        key: StreamKey,
        max: usize,
        mut fits_root: impl FnMut(super::Backing) -> bool,
        mut fits_copy: impl FnMut(usize) -> bool,
    ) -> Result<Option<(usize, bool, super::SpliceChunk)>, StreamError> {
        let ready = self.read_state(key);
        let Ok(Readable::Data(available)) = ready else {
            return self.read_ready(key, max, ready, |_, _, _| unreachable!());
        };
        let recv = self.streams.recv(key).expect("checked by readable");
        let (backing, segment) = recv.buf.front(&self.receive).expect("readable range");
        let count = max.min(available).min(segment);
        if count == 0 {
            return Ok(Some((0, false, super::SpliceChunk::default())));
        }
        let transferable = recv.buf.transferable_front(&self.receive, count);
        let loan = self.loans().acquire(backing);
        if let Some(loan) = loan
            && fits_root(backing)
            && transferable
        {
            return self.read_ready(key, count, ready, |queue, store, n| {
                let segment = queue.take(store, n);
                let chunk = loan.chunk(segment.bytes);
                (
                    chunk.len(),
                    super::SpliceChunk {
                        data: chunk,
                        copied: false,
                    },
                )
            });
        }
        if !fits_copy(count) {
            return Err(StreamError::BorrowLimit);
        }
        self.read_ready(key, count, ready, |queue, store, n| {
            let mut bytes = vec![0; n].into_boxed_slice();
            let consumed = queue.consume(store, n, |offset, data| {
                bytes[offset..offset + data.len()].copy_from_slice(data);
            });
            debug_assert_eq!(n, consumed);
            (
                consumed,
                super::SpliceChunk {
                    data: super::Chunk::from(bytes.into_vec()),
                    copied: true,
                },
            )
        })
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn prepare_read(
        &mut self,
        key: StreamKey,
        max: usize,
        chunk: bool,
    ) -> Result<Option<ReadPlan>, StreamError> {
        let ready = self.read_state(key);
        match ready {
            Ok(Readable::Data(n)) => {
                let n = n.min(max);
                let loans = chunk.then(|| self.loans().clone());
                let recv = self.streams.recv(key).expect("readable stream");
                let offset = recv.read_offset;
                let chunk = if let Some(loans) = loans {
                    let segment = recv.buf.peek(&self.receive, n).expect("readable range");
                    let loan = loans
                        .acquire(segment.backing)
                        .ok_or(StreamError::BorrowLimit)?;
                    Some(loan.chunk(segment.bytes))
                } else {
                    None
                };
                Ok(Some(ReadPlan {
                    offset,
                    len: chunk.as_ref().map_or(n, super::Chunk::len),
                    chunk,
                }))
            }
            Ok(Readable::End) => Ok(Some(ReadPlan {
                offset: 0,
                len: 0,
                chunk: chunk.then(super::Chunk::default),
            })),
            Ok(Readable::Pending) => Ok(None),
            Err(_) => self
                .read_ready::<()>(key, 0, ready, |_, _, _| unreachable!())
                .map(|_| unreachable!()),
        }
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn commit_read(
        &mut self,
        key: StreamKey,
        offset: u64,
        n: usize,
        mut buffer: Option<&mut [u8]>,
    ) -> bool {
        let ready = self.read_state(key);
        let unchanged = match ready {
            Ok(Readable::Data(available)) => {
                n != 0
                    && available >= n
                    && self
                        .streams
                        .recv(key)
                        .is_some_and(|recv| recv.read_offset == offset)
            }
            Ok(Readable::End) => n == 0,
            _ => false,
        };
        if !unchanged {
            return false;
        }
        self.read_ready(key, n, ready, |queue, store, count| {
            let consumed = queue.consume(store, count, |offset, bytes| {
                if let Some(buffer) = &mut buffer {
                    buffer[offset..offset + bytes.len()].copy_from_slice(bytes);
                }
            });
            debug_assert_eq!(consumed, count);
            (consumed, ())
        })
        .is_ok()
    }

    /// Consumes the `n` bytes pinned at `offset` that the target of a relay
    /// accepted; `false` when the source changed since. A reset may have cut
    /// the range: what is left of it is consumed all the same, so that no
    /// byte is offered twice, and the reset follows.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn commit_pinned(&mut self, key: StreamKey, offset: u64, n: usize) -> bool {
        let left = self
            .streams
            .recv(key)
            .filter(|recv| recv.cold().reset.is_some())
            .map_or(n, |recv| recv.buf.len().min(n));
        self.commit_read(key, offset, left, None) && left == n
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fn test_read_loan_slots(&mut self, slots: usize) -> bool {
        self.init_loans(super::recv_buf::ReadLoans::with_slots(slots))
    }

    #[cfg(all(
        feature = "test-hooks",
        any(feature = "tokio", feature = "blocking"),
        not(loom)
    ))]
    pub(crate) fn test_read_loan_limits(&mut self, bytes: usize, slots: usize) -> bool {
        self.init_loans(super::recv_buf::ReadLoans::with_limits(bytes, slots))
    }

    /// The read leases' limits and what the live leases hold: root bytes
    /// and slots each.
    #[cfg(all(
        feature = "test-hooks",
        any(feature = "tokio", feature = "blocking"),
        not(loom)
    ))]
    pub(crate) fn read_loan_state(&self) -> ((usize, usize), (usize, usize)) {
        let default;
        let loans = if let Some(loans) = self.read_loans.get() {
            loans.as_ref()
        } else {
            default = super::recv_buf::ReadLoans::default();
            &default
        };
        (loans.limits(), loans.held())
    }

    fn read_with<T: Default>(
        &mut self,
        key: StreamKey,
        max: usize,
        take: impl FnOnce(&mut ReceiveQueue, &mut ReceiveStore, usize) -> (usize, T),
    ) -> Result<Option<(usize, bool, T)>, StreamError> {
        let ready = self.read_state(key);
        self.read_ready(key, max, ready, take)
    }

    fn read_ready<T: Default>(
        &mut self,
        key: StreamKey,
        max: usize,
        ready: Result<Readable, StreamError>,
        take: impl FnOnce(&mut ReceiveQueue, &mut ReceiveStore, usize) -> (usize, T),
    ) -> Result<Option<(usize, bool, T)>, StreamError> {
        let counted =
            self.draining_peer_close() && self.streams.get(key).is_some_and(|s| s.drain_wait.get());
        let r = self.read_inner(key, max, ready, take);
        if counted {
            if (matches!(&r, Ok(Some((1.., _, _))))
                || self.streams.get(key).is_none_or(|s| !s.holds_unread()))
                && let Some(w) = self.close.as_mut().and_then(|c| c.reads.as_mut())
            {
                w.advance(self.now);
            }
            self.update_read_drain(key);
        }
        r
    }

    fn read_inner<T: Default>(
        &mut self,
        key: StreamKey,
        max: usize,
        ready: Result<Readable, StreamError>,
        take: impl FnOnce(&mut ReceiveQueue, &mut ReceiveStore, usize) -> (usize, T),
    ) -> Result<Option<(usize, bool, T)>, StreamError> {
        let n = match ready {
            Ok(Readable::Data(n)) => n.min(max),
            Ok(Readable::End) => {
                self.end_read(key);
                return Ok(Some((0, true, T::default())));
            }
            Ok(Readable::Pending) => return Ok(None),
            Err(e) => {
                if matches!(e, StreamError::Reset { .. } | StreamError::Rejected) {
                    self.reset_read(key);
                }
                return Err(e);
            }
        };
        if n == 0 {
            return Ok(Some((0, false, T::default())));
        }
        let s = self.streams.get_mut(key).expect("checked by readable");
        let r = s.recv.as_mut().expect("checked by readable");
        let (n, out) = take(&mut r.buf, &mut self.receive, n);
        s.count(Count::Read, n as u64);
        let r = s.recv.as_mut().expect("checked by readable");
        r.read_offset += n as u64;
        r.app_read += n as u64;
        self.meter.add(Count::Read, n as u64);
        let fin =
            r.buf.is_empty() && r.cold().reset.is_none() && r.final_size == Some(r.read_offset);
        self.credit_consumed(n as u64);
        self.tune_read(key, n as u64);
        self.streams.check_stream_credit(key);
        if fin {
            self.end_read(key);
        }
        Ok(Some((n, fin, out)))
    }

    /// The application read the end of the stream.
    fn end_read(&mut self, key: StreamKey) {
        let Some(r) = self.streams.recv_mut(key) else {
            return;
        };
        r.end_read = true;
        r.state = RecvState::DataRead;
        self.try_discard(key);
    }

    /// The application saw the peer's reset.
    fn reset_read(&mut self, key: StreamKey) {
        if let Some(r) = self.streams.recv_mut(key)
            && r.state == RecvState::ResetRecvd
        {
            r.state = RecvState::ResetRead;
        }
        self.try_discard(key);
    }

    /// Stops reading: `STOP_SENDING` with `code`, and unread data is
    /// discarded.
    pub fn stop(&mut self, key: StreamKey, code: VarInt) -> Result<(), StreamError> {
        if let Some(e) = self.streams.ended(key) {
            if !e.has_recv() {
                return Err(StreamError::ClosedLocally);
            }
            return self
                .lost()
                .filter(|_| self.draining_peer_close())
                .map_or(Ok(()), |e| Err(StreamError::SessionLost(e)));
        }

        let s = self.streams.get(key).ok_or(StreamError::ClosedLocally)?;
        if s.recv.is_none() {
            return Err(StreamError::ClosedLocally);
        }
        // During the read drain after the peer's close: what was unread is
        // discarded, nothing is sent, and the call fails with the session's
        // error, as every pending local operation does.
        let lost = self.lost().filter(|_| self.draining_peer_close());
        self.local_stop(key, code.into_inner());
        self.try_discard(key);
        lost.map_or(Ok(()), |e| Err(StreamError::SessionLost(e)))
    }

    /// `STOP_SENDING` on the local receiving part (application stop, release
    /// or rejection). Data still buffered is discarded and counts as
    /// consumed.
    pub(super) fn local_stop(&mut self, key: StreamKey, code: u64) {
        self.stop_recv_part(key, code);
        if self.draining_peer_close() {
            self.update_read_drain(key);
        } else if self.state == super::State::Closing {
            self.maybe_closed(self.now);
        }
    }

    fn stop_recv_part(&mut self, key: StreamKey, code: u64) {
        let Some(Stopped {
            local,
            dropped,
            stop_pending,
        }) = self.streams.stop_recv(key, code, &mut self.receive)
        else {
            return;
        };
        self.credit_consumed(dropped);
        if stop_pending {
            self.streams.queue_ctrl(key);
        }
        self.settle_local_recv(key);
        if !local {
            // A stream stopped before its preamble arrived is never offered.
            self.offer(key);
        }
    }

    // ---- releasing -------------------------------------------------------------

    /// The application dropped every handle of the stream without finishing
    /// it: an unfinished sending part is reset with `ZMUX_CANCELLED` and an
    /// unread receiving part stopped with code 0. The stream's
    /// state is discarded once both parts end.
    pub fn release(&mut self, key: StreamKey) {
        self.release_send(key);
        self.release_recv(key);
    }

    /// The application dropped its sending handle.
    pub fn release_send(&mut self, key: StreamKey) {
        if let Some(e) = self.streams.ended_mut(key) {
            e.released.send = true;

            self.mark_released(key);
            return;
        }

        let Some(s) = self.streams.get_mut(key) else {
            return;
        };
        if s.send_released {
            return;
        }
        s.send_released = true;
        let unfinished = s
            .send
            .as_ref()
            .is_some_and(|x| x.outcome.is_none() && !x.state.is_terminal());
        if unfinished {
            self.local_reset(key, ApplicationErrorCode::ZMUX_CANCELLED.0);
        }
        self.mark_released(key);
    }

    /// The application dropped its receiving handle.
    pub fn release_recv(&mut self, key: StreamKey) {
        if let Some(e) = self.streams.ended_mut(key) {
            e.released.recv = true;
            self.clear_stream_datagrams(key);
            self.mark_released(key);
            return;
        }

        let Some(s) = self.streams.get_mut(key) else {
            return;
        };
        if s.recv_released {
            return;
        }
        s.recv_released = true;
        if s.recv.is_some() {
            self.local_stop(key, 0);
        }
        self.clear_stream_datagrams(key);
        self.mark_released(key);
    }

    fn mark_released(&mut self, key: StreamKey) {
        if let Some(e) = self.streams.ended(key) {
            if e.released.send && e.released.recv {
                self.streams.forget_ended(key);
                self.retry_ended(true);
            }
            return;
        }

        let Some(s) = self.streams.get_mut(key) else {
            return;
        };
        let send_done = s.send.is_none() || s.send_released;
        let recv_done = s.recv.is_none() || s.recv_released;
        s.released = send_done && recv_done;
        self.try_discard(key);
    }

    /// Declines an accepted stream before reading it: `STOP_SENDING` with
    /// `ZMUX_REJECTED`, and `RESET_STREAM` with `ZMUX_REJECTED` on a sending
    /// part not written to. Releases the
    /// receiving handle, and the sending handle when it was reset.
    pub fn reject(&mut self, key: StreamKey) -> Result<(), StreamError> {
        let s = self
            .streams
            .get_mut(key)
            .ok_or(StreamError::ClosedLocally)?;
        if s.recv.is_none() {
            return Err(StreamError::ClosedLocally);
        }
        s.rejected = true;
        let code = ApplicationErrorCode::ZMUX_REJECTED.0;
        let unwritten = s
            .send
            .as_ref()
            .is_some_and(|x| x.written == 0 && x.outcome.is_none());
        self.local_stop(key, code);
        if unwritten {
            self.local_reset(key, code);
            if let Some(s) = self.streams.get_mut(key) {
                s.send_released = true;
            }
        }
        if let Some(s) = self.streams.get_mut(key) {
            s.recv_released = true;
        }
        self.clear_stream_datagrams(key);
        self.mark_released(key);
        Ok(())
    }

    // ---- priorities and metadata -------------------------------------------------

    /// Sets the session's default scheduling policy.
    pub fn set_scheduler(&mut self, direction: crate::Direction, policy: super::Scheduler) {
        if direction == crate::Direction::Receive {
            Arc::make_mut(&mut self.config).scheduling.receive_scheduler = policy;
            return;
        }
        Arc::make_mut(&mut self.config).scheduling.scheduler = policy;
        // The previous policy's state is discarded; the new one starts
        // from its initial state at the next chunk.
        self.reset_round_robin();
        self.reset_picks(None);
        let keys: Vec<StreamKey> = self.streams.keys().collect();
        for k in keys {
            if let Some(m) = self.streams.send_mut(k).and_then(|s| s.mp.as_deref_mut())
                && m.scheduler.is_none()
            {
                m.bound = None;
                self.sync_credit(k);
            }
        }
    }

    /// The session's default scheduling policy: the configured one or the
    /// last [`Self::set_scheduler`].
    pub fn scheduler(&self, direction: crate::Direction) -> super::Scheduler {
        if direction == crate::Direction::Receive {
            return self.config.scheduling.receive_scheduler.clone();
        }
        self.config.scheduling.scheduler.clone()
    }

    /// The scheduling policy set on a stream's sending part; `None`: the
    /// session's.
    pub fn stream_scheduler(
        &self,
        key: StreamKey,
    ) -> Result<Option<super::Scheduler>, StreamError> {
        if let Some(e) = self.streams.ended(key) {
            return e
                .has_send()
                .then(|| e.last.settings.scheduler.clone())
                .ok_or(StreamError::ClosedLocally);
        }

        let send = self.streams.send(key).ok_or(StreamError::ClosedLocally)?;
        Ok(send.mp().scheduler.clone())
    }

    /// The redundancy set on a stream's sending part; `None`: the part
    /// follows the session's `redundancy` parameter.
    pub fn stream_redundant(&self, key: StreamKey) -> Result<Option<bool>, StreamError> {
        if let Some(e) = self.streams.ended(key) {
            return e
                .has_send()
                .then_some(e.last.settings.redundant)
                .ok_or(StreamError::ClosedLocally);
        }

        let send = self.streams.send(key).ok_or(StreamError::ClosedLocally)?;
        Ok(send.mp().redundant)
    }

    /// Sets the scheduling policy of a stream's sending part; `None` uses
    /// the session default.
    pub fn set_stream_scheduler(
        &mut self,
        key: StreamKey,
        policy: Option<super::Scheduler>,
    ) -> Result<(), StreamError> {
        if let Some(last) = self.streams.ended_settings(key, true) {
            last.scheduler = policy;
            return Ok(());
        }
        let send = self
            .streams
            .send_mut(key)
            .ok_or(StreamError::ClosedLocally)?;
        let m = send.mp_mut();
        m.scheduler = policy;
        m.bound = None;
        self.reset_picks(Some(key));
        self.sync_credit(key);
        Ok(())
    }

    /// Turns redundancy on (`Some(true)`) or off (`Some(false)`) for the
    /// stream's sending part: copies of its chunks on a second pipe of the
    /// tier, within the session's copy bound. `None`, as before the first
    /// call, has the part follow the session's `redundancy` parameter.
    pub fn set_redundant(&mut self, key: StreamKey, on: Option<bool>) -> Result<(), StreamError> {
        if let Some(last) = self.streams.ended_settings(key, true) {
            last.redundant = on;
            return Ok(());
        }
        let send = self
            .streams
            .send_mut(key)
            .ok_or(StreamError::ClosedLocally)?;
        send.mp_mut().redundant = on;
        Ok(())
    }

    /// Sets the local scheduling priority of the stream's sending part
    /// (RFC 9218 urgency and incremental).
    pub fn set_priority(&mut self, key: StreamKey, priority: Priority) -> Result<(), StreamError> {
        if let Some(last) = self.streams.ended_settings(key, true) {
            last.priority = priority;
            return Ok(());
        }
        let send = self
            .streams
            .send_mut(key)
            .ok_or(StreamError::ClosedLocally)?;
        send.priority = priority;
        self.reschedule(key);
        Ok(())
    }

    /// The local scheduling priority of the stream's sending part.
    pub fn priority(&self, key: StreamKey) -> Option<Priority> {
        if let Some(e) = self.streams.ended(key) {
            return e.has_send().then_some(e.last.settings.priority);
        }

        Some(self.streams.get(key)?.send.as_ref()?.priority)
    }

    /// Asks the peer to schedule its sending part of the stream with
    /// `priority`: the PRIORITY TLV of a local stream's preamble before its
    /// first frame, `PRIORITY_UPDATE` otherwise.
    pub fn set_peer_priority(
        &mut self,
        key: StreamKey,
        priority: Priority,
    ) -> Result<(), StreamError> {
        let preamble = self.features.preamble;
        // Before the peer's parameters only the preamble's PRIORITY TLV of
        // an early stream can carry the request.
        let early = self.early_open();
        if !(self.features.priority || early && preamble) {
            return Err(StreamError::NotNegotiated);
        }
        if self.features.priority
            && let Some(last) = self.streams.ended_settings(key, false)
        {
            last.peer_priority = Some(priority);
            return Ok(());
        }
        let s = self
            .streams
            .get_mut(key)
            .ok_or(StreamError::ClosedLocally)?;
        if s.recv.is_none() {
            return Err(StreamError::ClosedLocally);
        }
        if s.local && s.id.is_none() && preamble {
            s.extra_mut().peer_priority = Some(priority);
            self.check_opening_grant(key);
            return Ok(());
        }
        if !self.features.priority {
            // An early stream past its first frame: no PRIORITY_UPDATE yet.
            return Err(StreamError::NotNegotiated);
        }
        let s = self.streams.get_mut(key).expect("checked above");
        s.extra_mut().priority_update = Some(priority);
        self.streams.queue_ctrl(key);
        Ok(())
    }

    /// Opens a stream of type `dir` with `preamble`: [`SessionCore::open`] when it is empty. The
    /// preamble must fit the peer's Maximum Preamble Size and one of our records, with room for a
    /// PRIORITY TLV set later ([`OpenError::PreambleTooLarge`]), and needs the
    /// peer's `zmux_preamble` ([`OpenError::NotNegotiated`]; before
    /// establishment [`OpenError::NotEstablished`], unless the stream is
    /// an early one, whose preamble counts within the assumed set).
    pub fn open_with(
        &mut self,
        dir: Dir,
        preamble: &super::Preamble,
    ) -> Result<StreamKey, OpenError> {
        if preamble.is_empty() {
            return self.open(dir);
        }
        if let Some(e) = self.lost() {
            return Err(OpenError::SessionLost(e));
        }
        // Early streams carry their preamble within the assumed set.
        if !self.is_established() && !self.early_open() {
            return Err(OpenError::NotEstablished);
        }
        if !self.features.preamble {
            return Err(OpenError::NotNegotiated);
        }
        preamble.check(dir)?;
        let (info, tlvs, carrier) = preamble.parts();
        let limit = self.preamble_limit();
        // Room for the GREASE TLV of the first preamble: the test hook's,
        // or the largest random one (an 8-byte type and 8 bytes of value).
        let grease = self.first_grease.map(|_| {
            configured!(
                None::<(u64, Vec<u8>)>,
                self.config.test_hooks.grease_tlv.clone()
            )
            .unwrap_or((
                crate::proto::payload::grease_tlv_type(1 << 40).unwrap_or(0x21),
                vec![0; 8],
            ))
        });
        let len = WirePreamble {
            open_info: info.as_deref(),
            // A PRIORITY set before the first frame always fits.
            priority: Some(Priority::WIRE_DEFAULT),
            pipe_carrier: carrier,
            app_tlvs: AppTlvs::whole(tlvs.as_deref().unwrap_or_default()),
        }
        .encoded_len(
            grease
                .as_ref()
                .map(|(ty, v)| GreaseTlv { ty: *ty, value: v }),
        );
        if len as u64 > limit {
            return Err(OpenError::PreambleTooLarge { max: limit });
        }
        let key = self.open(dir)?;
        let s = self.streams.get_mut(key).expect("just opened");
        let e = s.extra_mut();
        (e.open_info, e.app_tlvs, e.pipe_carrier) = (info, tlvs, carrier);
        Ok(key)
    }

    /// The largest preamble a local stream may send now: the peer's
    /// Maximum Preamble Size, or before its parameters the assumed set's
    /// (remembered, or 1024 bytes, which hold until they arrive); at most
    /// [`Config::max_preamble`](super::Config::max_preamble), which is whole in one record
    /// of the carrier record floor: a preamble that passes fits any pipe, now or later.
    pub(super) fn preamble_limit(&self) -> u64 {
        self.send_tp()
            .map_or(MIN_PREAMBLE_FLOOR, TpValues::preamble)
            .min(self.config.max_preamble)
    }

    /// The stream's preamble: the peer's for a peer stream, the one it was
    /// opened with for a local stream. The values share the stream's
    /// buffer.
    pub fn preamble(&self, key: StreamKey) -> super::Preamble {
        if let Some(e) = self.streams.ended(key) {
            return e.extra.as_ref().map_or_else(super::Preamble::default, |x| {
                super::Preamble::from_parts(
                    x.open_info.clone(),
                    x.app_tlvs.as_ref(),
                    x.pipe_carrier,
                )
            });
        }

        let Some(s) = self.streams.get(key) else {
            return super::Preamble::default();
        };
        let e = s.extra();
        super::Preamble::from_parts(e.open_info.clone(), e.app_tlvs.as_ref(), e.pipe_carrier)
    }

    /// The PRIORITY the peer requested in its preamble (peer streams).
    pub fn preamble_priority(&self, key: StreamKey) -> Option<Priority> {
        if let Some(e) = self.streams.ended(key) {
            return e.extra.as_ref().filter(|_| !e.local)?.peer_priority;
        }

        let s = self.streams.get(key)?;
        if s.local {
            None
        } else {
            s.extra().peer_priority
        }
    }

    /// Sets the stream's receive window: `initial` is advertised at once
    /// when it is above the window in force, `max` caps auto-tuning, 0
    /// making the cap automatic whatever the session's configuration says.
    /// Both must be at most the largest varint (2^62 - 1). Credit already advertised is never withdrawn: an
    /// `initial` below the window in force changes only the setting
    /// [`Self::receive_window`] reads back.
    ///
    /// # Errors
    ///
    /// [`StreamError::InvalidArgument`]: an `initial` of 0, an `initial` or `max` above the
    /// largest varint, or a nonzero `max` below `initial`; nothing changed. [`StreamError::ClosedLocally`]: the stream has no
    /// receiving part.
    pub fn set_receive_window(
        &mut self,
        key: StreamKey,
        initial: u64,
        max: u64,
    ) -> Result<(), StreamError> {
        let largest = varint::MAX;
        if initial == 0 || initial > largest || max > largest || (max != 0 && max < initial) {
            return Err(StreamError::InvalidArgument);
        }
        if let Some(last) = self.streams.ended_settings(key, false) {
            last.receive_window = (initial, if max == largest { 0 } else { max });
            return Ok(());
        }
        let r = self
            .streams
            .recv_mut(key)
            .ok_or(StreamError::ClosedLocally)?;
        r.max_window = if max == 0 { largest } else { max };
        r.initial_window = initial;
        if initial > r.window {
            let update = r.state == RecvState::Recv
                && r.cold().stopped.is_none()
                && r.read_offset + initial > r.limit;
            self.streams.set_stream_window(key, initial);
            self.settle_receive();
            if update {
                self.streams.mark_stream_update(key, true);
                self.streams.queue_ctrl(key);
            }
        }
        Ok(())
    }

    /// The stream's receive window settings: the initial window as set (the
    /// session's, or what `set_receive_window` set it to), never the
    /// window auto-tuning has grown it to, and the cap as set, 0 when it is
    /// automatic.
    pub fn receive_window(&self, key: StreamKey) -> Option<(u64, u64)> {
        if let Some(e) = self.streams.ended(key) {
            return e.has_recv().then_some(e.last.settings.receive_window);
        }

        let r = self.streams.recv(key)?;
        let cap = if r.automatic_cap() { 0 } else { r.max_window };
        Some((r.initial_window, cap))
    }

    /// The bound of the sending part's written-but-unsent bytes in force:
    /// its own ([`Self::set_send_buffer`]) or the session's.
    pub fn stream_send_buffer(&self, key: StreamKey) -> Option<u64> {
        if let Some(e) = self.streams.ended(key) {
            return e.has_send().then_some(e.last.settings.send_buffer);
        }

        let send = self.streams.send(key)?;
        Some(
            send.cold()
                .send_limit
                .unwrap_or(self.config.windows.send_buffer),
        )
    }

    /// The priority asked of the peer for the stream's sending part, the
    /// latest request: one still to be sent, the last one sent, or the
    /// PRIORITY TLV of a local stream's preamble. `None`: none asked.
    pub fn asked_peer_priority(&self, key: StreamKey) -> Option<Priority> {
        if let Some(e) = self.streams.ended(key) {
            return e.last.settings.peer_priority;
        }

        let s = self.streams.get(key)?;
        s.recv.as_ref()?;
        let e = s.extra();
        e.priority_update
            .or(e.priority_sent.map(|(_, p)| p))
            .or(if s.local { e.peer_priority } else { None })
    }

    /// The stream's runtime settings as it holds them now: the one place
    /// that reads them, for the sending part, the receiving part and a
    /// handle that holds neither. A setting of a part the stream does not
    /// have is the default of [`StreamSettings`]. `None` once the core no
    /// longer holds the stream.
    pub fn stream_settings(&self, key: StreamKey) -> Option<super::StreamSettings> {
        if let Some(e) = self.streams.ended(key) {
            return Some(e.last.settings.clone());
        }

        self.streams.get(key)?;
        Some(super::StreamSettings {
            priority: self.priority(key).unwrap_or(Priority::LOCAL_DEFAULT),
            scheduler: self.stream_scheduler(key).ok().flatten(),
            redundant: self.stream_redundant(key).ok().flatten(),
            send_buffer: self.stream_send_buffer(key).unwrap_or_default(),
            receive_window: self.receive_window(key).unwrap_or_default(),
            peer_priority: self.asked_peer_priority(key),
        })
    }

    /// Bounds the stream's written-but-unsent bytes. A write already
    /// waiting for room (the setting does not need the part: a handle sets
    /// it while the part is in a write) takes the new bound: a larger one
    /// wakes it.
    pub fn set_send_buffer(&mut self, key: StreamKey, bytes: u64) -> Result<(), StreamError> {
        if let Some(last) = self.streams.ended_settings(key, true) {
            last.send_buffer = bytes.max(MIN_STREAM_WINDOW);
            return Ok(());
        }
        let send = self
            .streams
            .send_mut(key)
            .ok_or(StreamError::ClosedLocally)?;
        send.cold_mut().send_limit = Some(bytes.max(MIN_STREAM_WINDOW));
        self.wake_send_waiters();
        Ok(())
    }

    // ---- datagrams ---------------------------------------------------------------

    /// The largest session datagram payload the peer accepts, accounting for
    /// the widest sequence and the session Flow when applicable.
    pub fn max_datagram_payload(&self) -> Option<usize> {
        self.datagram_payload_limit(self.max_datagram_frame()?, None)
    }

    /// The largest payload of a datagram on this stream for the specified context.
    /// An unpinned stream uses its next possible identifier without claiming it.
    pub fn max_stream_datagram_payload(&self, key: StreamKey, context: u64) -> Option<usize> {
        let flow = self.stream_datagram_candidate(key, context).ok()?;
        self.datagram_payload_limit(self.max_datagram_frame()?, Some(flow))
    }

    fn datagram_payload_limit(&self, frame: usize, flow: Option<(u64, u64)>) -> Option<usize> {
        frame.checked_sub(1 + self.next_datagram_prefix(flow)?.reserved_len())
    }

    /// The largest DATAGRAM frame this endpoint may send: the peer's
    /// limits and the largest record of every carrier that may carry it,
    /// whatever this endpoint's own record size. The one bound of both the
    /// sizes reported and the frames written: a frame is a record of its own
    /// at most, written without a Length field when it is last in its record.
    pub(super) fn max_datagram_frame(&self) -> Option<usize> {
        let peer = self.peer_tp.as_ref()?;
        let frame = Some(peer.max_datagram_frame_size()).filter(|&m| m > 0)?;
        let protocol_limit = usize_sat(frame.min(peer.max_record_size()));
        let record = self
            .atts
            .iter()
            .filter(|a| a.out().is_some_and(super::pipes::OutPipe::is_live))
            .filter_map(|a| self.datagram_record_limit(a.id()))
            .max()
            .unwrap_or(protocol_limit);
        let native = self
            .atts
            .iter()
            .filter_map(|a| self.channel_for(a.id()))
            .map(|ch| {
                ch.capacity
                    .saturating_sub(ch.prefix.id().map_or(0, varint::len))
            })
            .max()
            .unwrap_or(0)
            .min(usize_sat(frame));
        Some(record.max(native))
    }

    fn plan_datagram(
        &mut self,
        target: Option<(StreamKey, u64)>,
        len: usize,
        settings: impl super::datagram::PacketSettings,
        allowed: bool,
        now: Instant,
        wait: crate::DatagramWait,
    ) -> Result<(ResolvedDatagramOptions, Option<(u64, u64)>), DatagramError> {
        let key = target.map(|(key, _)| key);
        let (options, flow) = if let Some(pair) = target {
            let (options, repr) =
                self.prepare_stream_packet(pair, len, settings, SendPolicy::DatagramOnly, now)?;
            let PacketRepresentation::Datagram { stream_id, context } = repr else {
                unreachable!("datagram-only policy")
            };
            self.check_datagram_admission(options, allowed)?;
            (options, Some((stream_id, context)))
        } else {
            (
                self.prepare_session_packet(len, settings, allowed, now)?,
                None,
            )
        };
        let may_evict = wait == crate::DatagramWait::MemoryOnly;
        if !may_evict {
            if !self.packet_fits(None, self.dgram().firm_charge(), len)
                || key.is_some_and(|k| {
                    let held = self.stream_send_charge(k);
                    !self.packet_fits(key, held, len)
                })
            {
                self.dgram_mut().counters.byte_wait = true;
                return Err(DatagramError::Blocked);
            }
        } else if !self.packet_admissible(key, len) {
            return Err(DatagramError::Dropped(DatagramDrop::QueueOverflow));
        }
        Ok((options, flow))
    }

    fn pin_datagram_flow(
        &mut self,
        key: Option<StreamKey>,
        flow: Option<(u64, u64)>,
    ) -> Result<(), DatagramError> {
        if let Some(key) = key {
            let id = self.stream_id(key).map_err(|e| match e {
                StreamError::Blocked => DatagramError::Blocked,
                _ => DatagramError::ClosedStream,
            })?;
            debug_assert_eq!(Some(id), flow.map(|p| p.0));
        }

        Ok(())
    }

    /// Price, fund and publish an ordinary Bytes send under one lock.
    pub(crate) fn send_bytes(
        &mut self,
        target: Option<(StreamKey, u64)>,
        data: Bytes,
        settings: impl super::datagram::PacketSettings,
        allowed: bool,
        now: Instant,
        waiting: Option<(crate::DatagramWait, &mut WritePlan)>,
    ) -> Result<(), DatagramError> {
        let direct = waiting.is_none();
        let mut local = WritePlan::default();
        let (mode, plan) = waiting.unwrap_or((crate::DatagramWait::MemoryOnly, &mut local));
        let (options, flow) = self
            .plan_datagram(target, data.len(), settings, allowed, now, mode)
            .inspect_err(|e| {
                if matches!(e, DatagramError::Dropped(DatagramDrop::QueueOverflow)) {
                    self.count_datagram_drop(DatagramDrop::QueueOverflow, 1);
                }
            })?;
        let data = self.back_datagram(data, plan).inspect_err(|_| {
            if direct {
                self.packet_refused();
            }
        })?;
        let key = target.map(|p| p.0);
        self.pin_datagram_flow(key, flow)?;
        if mode == crate::DatagramWait::MemoryOnly {
            self.evict_for_packet(key, data.len());
        }
        self.dispatch_funded(flow, data, options);
        Ok(())
    }

    /// Queues a session datagram with per-packet settings.
    pub fn try_send_datagram(
        &mut self,
        data: Bytes,
        options: DatagramSendOptions,
        allowed: bool,
        now: Instant,
    ) -> Result<(), DatagramError> {
        self.send_bytes(None, data, options, allowed, now, None)
    }

    fn prepare_session_packet(
        &mut self,
        len: usize,
        options: impl super::datagram::PacketSettings,
        allowed: bool,
        now: Instant,
    ) -> Result<ResolvedDatagramOptions, DatagramError> {
        self.tick(now);
        if let Some(e) = self.lost() {
            return Err(DatagramError::SessionLost(e));
        }
        self.check_datagram_sequence()?;
        let options = options.for_packet(self, None, self.now);
        self.check_datagram_deadline(options)?;
        let max = self
            .structural_datagram_frame_limit()
            .and_then(|frame| self.datagram_payload_limit(frame, None))
            .ok_or(DatagramError::NotNegotiated)?;
        if len > max {
            return Err(DatagramError::TooLarge { max });
        }
        self.check_datagram_admission(options, allowed)?;
        self.check_datagram_size_now(None, options.require_native, len)
            .map_err(|(now, reason)| self.refuse_datagram_size(now, reason))?;
        Ok(options)
    }

    /// Whether a path takes `len` bytes as it is, with the Sequence they would
    /// get. Otherwise the largest payload that one takes at every width of the
    /// Sequence, and why a larger one cannot leave.
    fn check_datagram_size_now(
        &self,
        flow: Option<(u64, u64)>,
        require_native: bool,
        len: usize,
    ) -> Result<(), (Option<usize>, DatagramDrop)> {
        let (data, reason) = self.datagram_data_now(super::datagram::Media::of(require_native));
        let prefix = self.next_datagram_prefix(flow);
        let payload = |prefix: Option<usize>| data.and_then(|data| data.checked_sub(prefix?));
        if payload(prefix.map(DatagramPrefix::encoded_len)).is_some_and(|max| len <= max) {
            return Ok(());
        }
        Err((payload(prefix.map(DatagramPrefix::reserved_len)), reason))
    }

    fn refuse_datagram_size(&mut self, max: Option<usize>, reason: DatagramDrop) -> DatagramError {
        if reason == DatagramDrop::NoNativePath {
            return self.drop_datagram_admission(reason);
        }
        DatagramError::TooLarge {
            max: max.unwrap_or(0),
        }
    }

    pub(super) fn structural_datagram_frame_limit(&self) -> Option<usize> {
        let peer = self.peer_tp.as_ref()?;
        let mut bytes = peer.max_datagram_frame_size();
        if !self.features.carrier_datagrams {
            let record = self
                .atts
                .iter()
                .filter_map(|attachment| self.datagram_record_limit(attachment.id()))
                .max()
                .map_or_else(|| peer.max_record_size(), |size| size as u64);
            bytes = bytes.min(record);
        }
        (bytes > 0).then(|| usize_sat(bytes))
    }

    pub(crate) fn drop_datagram_admission(&mut self, reason: DatagramDrop) -> DatagramError {
        self.count_datagram_drop(reason, 1);
        DatagramError::Dropped(reason)
    }

    fn check_datagram_deadline(
        &mut self,
        options: ResolvedDatagramOptions,
    ) -> Result<(), DatagramError> {
        if options.deadline.is_some_and(|at| at <= self.now) {
            return Err(self.drop_datagram_admission(DatagramDrop::Deadline));
        }
        Ok(())
    }

    fn check_datagram_admission(
        &mut self,
        options: ResolvedDatagramOptions,
        allowed: bool,
    ) -> Result<(), DatagramError> {
        if options.require_native && !self.features.carrier_datagrams {
            return Err(self.drop_datagram_admission(DatagramDrop::NoNativePath));
        }
        if !allowed {
            return Err(self.drop_datagram_admission(DatagramDrop::Limiter));
        }
        Ok(())
    }

    /// Sets the default settings of a stream's outbound datagram flow.
    pub fn set_stream_datagram_options(
        &mut self,
        key: StreamKey,
        options: DatagramSendOptions,
    ) -> Result<(), DatagramError> {
        self.streams
            .datagram_slot(key)
            .ok_or(DatagramError::ClosedStream)?
            .get_or_insert_default()
            .options = options;
        Ok(())
    }

    pub(crate) fn stream_datagram_defaults(&self, key: StreamKey) -> DatagramSendOptions {
        self.streams
            .datagrams(key)
            .map_or_else(DatagramSendOptions::default, |d| d.options)
    }

    /// Effective per-packet settings on this flow.
    pub(crate) fn stream_datagram_options(
        &self,
        key: StreamKey,
        options: DatagramSendOptions,
    ) -> DatagramSendOptions {
        options
            .inherit(self.stream_datagram_defaults(key))
            .inherit(self.config.datagram.defaults)
    }

    /// Queues a stream datagram with per-packet settings.
    pub fn try_send_stream_datagram(
        &mut self,
        key: StreamKey,
        context: u64,
        data: Bytes,
        options: DatagramSendOptions,
        allowed: bool,
        now: Instant,
    ) -> Result<(), DatagramError> {
        self.send_bytes(Some((key, context)), data, options, allowed, now, None)
    }

    pub(crate) fn prepare_stream_packet(
        &mut self,
        flow: (StreamKey, u64),
        largest: usize,
        options: impl super::datagram::PacketSettings,
        policy: SendPolicy,
        now: Instant,
    ) -> Result<(ResolvedDatagramOptions, PacketRepresentation), DatagramError> {
        self.tick(now);
        let options = options.for_packet(self, Some(flow.0), self.now);
        let candidate = self.stream_packet_representation(flow, largest, options, policy)?;
        Ok((options, candidate))
    }

    /// The authoritative representation choice for a single packet or group.
    pub(crate) fn stream_packet_representation(
        &mut self,
        (key, context): (StreamKey, u64),
        largest: usize,
        options: ResolvedDatagramOptions,
        policy: SendPolicy,
    ) -> Result<PacketRepresentation, DatagramError> {
        if let Some(e) = self.lost() {
            return Err(DatagramError::SessionLost(e));
        }
        if policy == SendPolicy::StreamOnly && options.require_native {
            return Err(DatagramError::InvalidOptions(crate::InvalidConfig::new(
                "packet_policy",
                "a capsule-only stream cannot require native datagrams",
            )));
        }
        if context > varint::MAX {
            return Err(DatagramError::InvalidOptions(crate::InvalidConfig::new(
                "datagram_context",
                "above 2^62 - 1",
            )));
        }
        if !self
            .streams
            .get(key)
            .is_some_and(Self::stream_can_send_datagrams)
        {
            return Err(DatagramError::ClosedStream);
        }
        self.check_datagram_deadline(options)?;
        if policy == SendPolicy::StreamOnly {
            return Ok(PacketRepresentation::Capsule);
        }
        let fallback = policy == SendPolicy::PreferDatagram && !options.require_native;
        // What a datagram can carry now on any path, so a packet the hop
        // cannot carry becomes a capsule, not a drop.
        let frame = self
            .max_datagram_frame()
            .filter(|_| self.features.same_family);
        let Some(frame) = frame else {
            return if fallback && self.peer_tp.is_some() {
                Ok(PacketRepresentation::Capsule)
            } else {
                Err(DatagramError::NotNegotiated)
            };
        };
        self.check_datagram_sequence()?;
        let candidate = self.stream_datagram_candidate(key, context)?;
        if options.require_native && !self.features.carrier_datagrams {
            return Err(self.drop_datagram_admission(DatagramDrop::NoNativePath));
        }
        let limit = self.datagram_payload_limit(frame, Some(candidate));
        // Nothing above the limit fits a path.
        let len = if limit.is_some_and(|limit| largest <= limit) {
            largest
        } else {
            usize::MAX
        };
        let fits = self.check_datagram_size_now(Some(candidate), options.require_native, len);
        if let Err((now, reason)) = fits {
            return if fallback {
                Ok(PacketRepresentation::Capsule)
            } else {
                // `None` is below every size.
                Err(self.refuse_datagram_size(now.min(limit), reason))
            };
        }
        let (stream_id, context) = candidate;
        Ok(PacketRepresentation::Datagram { stream_id, context })
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn commit_stream_packet(
        &mut self,
        key: StreamKey,
        context: u64,
        data: Bytes,
        options: ResolvedDatagramOptions,
        allowed: bool,
        plan: &mut WritePlan,
    ) -> Result<(), DatagramError> {
        let PacketRepresentation::Datagram { stream_id, context } = self
            .stream_packet_representation(
                (key, context),
                data.len(),
                options,
                SendPolicy::DatagramOnly,
            )?
        else {
            unreachable!("datagram-only policy selected a capsule")
        };
        self.queue_stream_packet(key, (stream_id, context), data, options, allowed, plan)
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(super) fn queue_stream_packet(
        &mut self,
        key: StreamKey,
        candidate: (u64, u64),
        data: Bytes,
        options: ResolvedDatagramOptions,
        allowed: bool,
        plan: &mut WritePlan,
    ) -> Result<(), DatagramError> {
        if !allowed {
            return Err(self.drop_datagram_admission(DatagramDrop::Limiter));
        }
        let data = self.back_datagram(data, plan)?;
        self.pin_datagram_flow(Some(key), Some(candidate))?;
        self.evict_for_packet(Some(key), data.len());
        self.dispatch_funded(Some(candidate), data, options);
        Ok(())
    }

    /// Checks stream and Flow/Context admissibility without assigning a stream ID.
    pub(super) fn stream_datagram_candidate(
        &self,
        key: StreamKey,
        context: u64,
    ) -> Result<(u64, u64), DatagramError> {
        if !self.features.same_family {
            return Err(DatagramError::NotNegotiated);
        }
        let stream = self.streams.get(key).ok_or(DatagramError::ClosedStream)?;
        if !Self::stream_can_send_datagrams(stream) || context > varint::MAX {
            return Err(DatagramError::ClosedStream);
        }
        let id = stream.id.unwrap_or_else(|| {
            let client = matches!(self.role, super::Role::Client);
            super::stream::make_id(
                self.streams.local_dir(di(stream.dir)).next_index,
                stream.dir,
                client,
            )
        });
        Ok((id, context))
    }

    fn stream_can_send_datagrams(stream: &Stream) -> bool {
        stream.dir == Dir::Bidi
            && !stream.send_released
            && !stream.parts_terminal()
            && stream.goaway.is_none()
    }

    pub(super) fn datagram_flow_open(&self, flow: Option<(u64, u64)>) -> bool {
        flow.is_none_or(|(id, _)| {
            self.streams
                .key_of(id)
                .and_then(|key| self.streams.get(key))
                .is_some_and(Self::stream_can_send_datagrams)
        })
    }

    /// Reserve a private root and its queue descriptor before encoding.
    pub(super) fn packet_storage(
        &self,
        header: &[u8],
        data: &[u8],
        plan: &mut WritePlan,
    ) -> Result<super::Chunk, DatagramError> {
        let len = header.len() + data.len();
        let backing = super::Backing::new(len);
        let write = self
            .write_domain()
            .map(|domain| {
                domain
                    .write_funding()
                    .fund_root(backing, size_of::<OutDatagram>())
                    .map_err(|need| {
                        plan.consider(0, need, Storage::Blocks);
                        DatagramError::ResourceExhausted
                    })
            })
            .transpose()?;
        plan.len = len as u64;
        let mut bytes = Vec::with_capacity(len);
        bytes.extend_from_slice(header);
        bytes.extend_from_slice(data);
        let mut chunk = super::Chunk::backed(Bytes::from(bytes), backing);
        chunk.write = write;
        Ok(chunk)
    }

    pub(super) fn back_datagram(
        &self,
        data: Bytes,
        plan: &mut WritePlan,
    ) -> Result<super::Chunk, DatagramError> {
        let packet = self.packet_storage(&[], &data, plan);
        // Release the caller's backing before enqueueing the funded copy.
        drop(data);
        packet
    }

    pub(crate) fn packet_refused(&mut self) {
        self.dgram_mut().counters.resource_refusals += 1;
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn reserve_packet_storage(
        &mut self,
        (input, plan, wait): (Option<&super::Chunk>, &mut WritePlan, crate::DatagramWait),
        target: Option<(StreamKey, u64)>,
        len: usize,
        settings: impl super::datagram::PacketSettings,
        allowed: bool,
        now: Instant,
    ) -> Result<super::PacketGrant, DatagramError> {
        let (options, flow) = self.plan_datagram(target, len, settings, allowed, now, wait)?;
        let key = target.map(|p| p.0);
        let may_evict = wait == crate::DatagramWait::MemoryOnly;
        let (payment, bound) = if let Some(domain) = self.write_domain() {
            let funding = domain.write_funding();
            let descriptor = super::PacketGrant::DESCRIPTOR;
            let copy = super::PacketGrant::copy_cost(len);
            let available = funding.room();
            let root = funding
                .quote(input)
                .root
                .map(|n| n.saturating_add(descriptor));
            plan.consider(
                if copy <= available { len as u64 } else { 0 },
                copy,
                Storage::Blocks,
            );
            if let Some(price) = root {
                plan.consider(
                    if price <= available { len as u64 } else { 0 },
                    price,
                    Storage::Shared,
                );
            }
            if plan.need > available {
                return Err(DatagramError::ResourceExhausted);
            }
            let shared = input.filter(|_| {
                plan.storage == Storage::Shared && root.is_some_and(|cost| cost <= available)
            });
            let cost = if shared.is_some() { descriptor } else { copy };
            let (grant, view) = funding
                .issue(cost, shared, crate::Attribution::Core, 0)
                .ok_or(DatagramError::ResourceExhausted)?;
            (Some(grant), view)
        } else {
            (None, None)
        };
        self.pin_datagram_flow(key, flow)?;
        self.dgram_mut()
            .send
            .protect(flow.map(|p| p.0), len, may_evict);
        if let Some(paid) = &payment {
            let cost = paid.bytes();
            paid.domain().usage(|u| {
                let payload = if bound.is_some() { 0 } else { len as u64 };
                u.packet_roots += payload;
                u.metadata += cost - payload;
                u.continuing += cost;
            });
        }
        Ok(super::PacketGrant {
            may_evict,
            bound,
            flow,
            len,
            options,
            payment,
        })
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn settle_packet(
        &mut self,
        grant: super::PacketGrant,
        payload: Option<super::Chunk>,
    ) {
        let was_full = self.datagram_queue_full();
        self.dgram_mut()
            .send
            .unprotect(grant.flow.map(|p| p.0), grant.len, grant.may_evict);
        if let Some(data) = payload {
            if self.lost().is_none() && self.datagram_flow_open(grant.flow) {
                if grant.may_evict {
                    let key = grant.flow.and_then(|(id, _)| self.streams.key_of(id));
                    self.evict_for_packet(key, grant.len);
                }
                self.dispatch_funded(grant.flow, data, grant.options);
                return;
            }
            self.count_datagram_drop(DatagramDrop::FlowClosed, 1);
        }
        drop(grant);
        self.datagram_room_returned(was_full);
    }

    fn dispatch_funded(
        &mut self,
        flow: Option<(u64, u64)>,
        data: super::Chunk,
        options: ResolvedDatagramOptions,
    ) {
        self.evict_copies(data.len());
        let packet = self.outgoing_datagram(flow, data, options);
        let turn = self.streams.next_send_turn();
        let dgram = self.dgram_mut();
        dgram.send.queue(packet, turn);
        self.constrain_native_flows();
        self.prepare_datagram_dispatch();
        self.channel_kick();
    }

    /// Serves a queued datagram: its Flow moves to the end of the rotation.
    pub(super) fn take_send_datagram(&mut self, slot: SendSlot) -> Option<OutDatagram> {
        let turn = self.streams.next_send_turn();
        self.leave_send_queue(slot, Some(turn), None)
    }

    /// Drops the head of send Flow `i` without serving it; the Flow keeps
    /// its place. `reason`: what the shaping engine records for a native
    /// plan the original held.
    pub(super) fn remove_send_datagram(
        &mut self,
        i: usize,
        reason: crate::shaping::RuntimeReason,
    ) -> Option<OutDatagram> {
        self.leave_send_queue(SendSlot::head(i), None, Some(reason))
    }

    fn leave_send_queue(
        &mut self,
        slot: SendSlot,
        turn: Option<u64>,
        reason: Option<crate::shaping::RuntimeReason>,
    ) -> Option<OutDatagram> {
        let was_full = self.datagram_queue_full();
        let d = self.dgram_mut();
        let o = match turn {
            Some(turn) => d.send.take(slot, turn),
            None => d.send.remove(slot),
        }?;
        self.datagram_room_returned(was_full);
        self.send_datagram_left(o.tag, reason);
        Some(o)
    }

    /// The one exit of every original leaving the send queue (served,
    /// evicted, expired or dropped): a native plan it held is withdrawn,
    /// and the shaping engine records `reason` when it was not served.
    pub(super) fn send_datagram_left(
        &mut self,
        tag: u64,
        reason: Option<crate::shaping::RuntimeReason>,
    ) {
        if let Some(pipe) = self.reserved_native_pipe(tag) {
            self.clear_native_plan(pipe);
            if let Some(reason) = reason {
                self.note_shape_reason(reason);
            }
        }
    }

    /// Decides on a queued datagram about to leave the send queue
    /// ([`super::DatagramConfig::queue_delay`]): `true` drops it, removed
    /// and counted.
    pub(super) fn send_delay_drop(&mut self, slot: SendSlot) -> bool {
        let (target, now) = (self.config.datagram.queue_delay, self.now);
        let d = self.dgram_mut();
        if !d.send.delayed(slot, now, target) {
            return false;
        }
        let _ = self.leave_send_queue(slot, None, Some(crate::shaping::RuntimeReason::Cancelled));
        self.count_datagram_drop(DatagramDrop::Codel, 1);
        self.discard_oversized_datagram_heads();
        true
    }

    /// Whether the datagram send queue is full (a waiting sender waits for
    /// [`CoreEvent::DatagramsUnblocked`]): not even an empty datagram fits.
    /// Copies waiting for dispatch do not count, because they give way.
    pub fn datagram_queue_full(&self) -> bool {
        !self.packet_fits(None, self.dgram().firm_charge(), 0)
    }

    /// Signals [`CoreEvent::DatagramsUnblocked`] once the send queue,
    /// full before an original or a copy left (`was_full`), has room.
    pub(super) fn datagram_room_returned(&mut self, was_full: bool) {
        let byte_wait = self
            .dgram
            .as_deref_mut()
            .is_some_and(|d| std::mem::take(&mut d.counters.byte_wait));
        if byte_wait || (was_full && !self.datagram_queue_full()) {
            self.events.push_back(CoreEvent::DatagramsUnblocked);
        }
    }

    /// Whether received datagrams are held for the receive limiter
    /// ([`super::ReceivedDatagram`]).
    pub fn has_received_datagrams(&self) -> bool {
        !self.dgram().unoffered.is_empty()
    }

    /// Moves the received datagrams held for the receive limiter to the
    /// end of `into`, oldest first ([`super::ReceivedDatagram`]).
    pub fn take_received_datagrams(&mut self, into: &mut Vec<super::ReceivedDatagram>) {
        // Their bytes stay counted until they are handed back.
        if let Some(d) = self.dgram.as_deref_mut() {
            while let Some(order) = d.unoffered.pop_first() {
                let packet = &d.held[&order];
                into.push(super::ReceivedDatagram {
                    order,
                    len: packet.data.len(),
                    granted: None,
                });
            }
        }
    }

    /// Takes back the datagrams of [`SessionCore::take_received_datagrams`]
    /// with the limiter's verdicts, emptying `datagrams`: those it allowed
    /// go to the application's queues (a stream that ended or was released
    /// meanwhile drops its own), the others are dropped and counted
    /// (`dropped_by_receive_limiter`). Returns the grants of the allowed ones
    /// the queues refused, for the driver to refund outside the lock.
    #[must_use = "the grants of refused datagrams are refunded"]
    pub fn admit_datagrams(&mut self, datagrams: &mut Vec<super::ReceivedDatagram>) -> u64 {
        let mut refused = 0;
        for verdict in datagrams.drain(..) {
            let Some(d) = self.dgram_mut().held.remove(&verdict.order) else {
                refused += verdict.granted.unwrap_or(0);
                continue;
            };
            let queue = d
                .stream
                .map_or(Queue::Session, |(key, _)| Queue::Stream(key));
            let Some(granted) = verdict.granted else {
                self.dgram_mut()
                    .index
                    .remove(queue, verdict.order, d.data.len());
                self.dgram_mut().stats.receive_drops.limiter += 1;
                self.dgram_mut().counters.dropped_limit += 1;
                self.occupy_datagram(d.sequence, false);
                continue;
            };
            let usable = d
                .stream
                .is_none_or(|(k, _)| self.streams.get(k).is_some_and(Stream::takes_datagrams));
            if usable {
                self.queue_received_datagram(d.stream, d.data, verdict.order, d.at);
            } else {
                self.dgram_mut()
                    .index
                    .remove(queue, verdict.order, d.data.len());
                refused += granted;
                self.drop_received_datagram(d.stream);
                self.occupy_datagram(d.sequence, false);
            }
        }
        refused
    }

    /// The next session datagram at `now`. Datagrams queued longer than
    /// [`super::DatagramConfig::queue_delay`] allows are dropped on the
    /// way (CoDel), counted.
    pub fn recv_datagram(&mut self, now: Instant) -> Result<Option<Bytes>, SessionError> {
        self.tick(now);
        let (target, now) = (self.config.datagram.queue_delay, self.now);
        let mut dropped = 0;
        let mut next = None;
        if let Some(d) = self.dgram.as_deref_mut() {
            while let Some((data, at, order)) = d.recv.pop_front() {
                d.index.remove(Queue::Session, order, data.len());
                if d.recv_codel.drop(at, now, target, d.recv.is_empty()) {
                    d.stats.receive_drops.codel += 1;
                    dropped += 1;
                    continue;
                }
                next = Some(data);
                break;
            }
            d.recv.reclaim();
            if d.recv.is_empty() {
                d.recv_codel.idle();
            }
        }
        if dropped > 0 {
            self.count_dropped(dropped);
        }
        match next {
            Some(d) => {
                self.meter.add(Count::DatagramReceived, d.len() as u64);
                Ok(Some(d.into_bytes()))
            }
            None => self.lost().map_or(Ok(None), Err),
        }
    }

    /// The next datagram of a stream at `now`, with its context. Datagrams
    /// queued longer than [`super::DatagramConfig::queue_delay`] allows
    /// are dropped on the way (CoDel), counted.
    pub fn recv_stream_datagram(
        &mut self,
        key: StreamKey,
        now: Instant,
    ) -> Result<Option<(u64, Bytes)>, StreamError> {
        if !self.stream_datagram_head(key, now)? {
            return Ok(None);
        }
        let packet = self.take_stream_datagram(key);
        Ok(Some((packet.context, packet.data.into_bytes())))
    }

    fn stream_datagram_head(&mut self, key: StreamKey, now: Instant) -> Result<bool, StreamError> {
        self.tick(now);
        let (target, now) = (self.config.datagram.queue_delay, self.now);
        self.expire_stream_datagrams(now);
        let s = self
            .streams
            .datagram_slot(key)
            .ok_or(StreamError::ClosedLocally)?;
        let mut dropped = 0;
        let mut capacity = 0;
        let mut ready = false;
        if let Some(q) = s.as_mut() {
            while q
                .queue
                .front()
                .is_some_and(|head| q.codel.drop(head.at, now, target, q.queue.len() == 1))
            {
                let head = q.queue.pop_front().expect("queued datagram");
                let d = self.dgram.as_mut().unwrap();
                d.index
                    .remove(Queue::Stream(key), head.order, head.data.len());
                d.stats.receive_drops.codel += 1;

                capacity += head.data.backing_capacity();
                dropped += 1;
            }
            ready = !q.queue.is_empty();
            if !ready {
                q.codel.idle();
            }
            q.counts.dropped_recv += dropped;
        }
        if dropped > 0 {
            super::debit(&mut self.dgram_mut().stream_bytes, capacity);
            self.count_dropped(dropped);
            self.settle_stream_datagram_expiry(key);
        }
        if ready {
            Ok(true)
        } else {
            self.lost()
                .map_or(Ok(false), |error| Err(StreamError::SessionLost(error)))
        }
    }

    fn take_stream_datagram(&mut self, key: StreamKey) -> super::stream::QueuedStreamDatagram {
        let queue = self
            .streams
            .datagram_slot(key)
            .and_then(Option::as_mut)
            .expect("ready datagram stream");
        let packet = queue.queue.pop_front().expect("ready datagram");
        let len = packet.data.len();
        queue.queue.reclaim();
        queue.counts.bytes_received += len as u64;

        if queue.queue.is_empty() {
            queue.codel.idle();
        }
        self.streams.count_datagram_read(key, len as u64);
        self.dgram_mut()
            .index
            .remove(Queue::Stream(key), packet.order, len);
        super::debit(
            &mut self.dgram_mut().stream_bytes,
            packet.data.backing_capacity(),
        );
        self.meter.add(Count::DatagramReceived, len as u64);
        self.settle_stream_datagram_expiry(key);
        packet
    }

    /// The arrival order of the newest datagram the session received.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn newest_datagram(&self) -> u64 {
        self.dgram().index.newest()
    }

    /// The arrival order of the oldest datagram queued on a stream.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn oldest_stream_datagram(&self, key: StreamKey) -> Option<u64> {
        Some(self.streams.datagrams(key)?.queue.front()?.order)
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn read_splice_datagram(
        &mut self,
        key: StreamKey,
        now: Instant,
        max: usize,
        fits_root: impl FnOnce(super::Backing) -> bool,
        fits_copy: impl FnOnce(usize) -> bool,
    ) -> Result<Option<super::SpliceDatagram>, StreamError> {
        if !self.stream_datagram_head(key, now)? {
            return Ok(None);
        }
        let loans = self.loans().clone();
        let queue = self
            .streams
            .datagrams(key)
            .expect("checked by stream_datagram_head");
        let head = queue.queue.front().expect("ready datagram");
        let len = head.data.len();
        if len > max {
            self.take_stream_datagram(key);
            return Ok(Some(super::SpliceDatagram::TooLarge));
        }
        let backing = head.data.backing;
        let (data, copied) = if len == 0 {
            (super::Chunk::new(), false)
        } else {
            let loan = loans.acquire_backed(backing, head.data.write.as_ref());
            if let Some(loan) = loan
                && fits_root(backing)
            {
                let packet = self.take_stream_datagram(key);
                #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
                {
                    self.splice_probe(|c| c.0 += backing.size as u64);
                }
                let chunk = loan.chunk(packet.data.bytes);
                return Ok(Some(super::SpliceDatagram::Data {
                    context: packet.context,
                    order: packet.order,
                    data: chunk,
                    remaining: packet
                        .expires
                        .map(|expires| expires.saturating_duration_since(self.now)),
                    copied: false,
                }));
            }
            if !fits_copy(len) {
                #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
                {
                    self.splice_probe(|c| c.1 += 1);
                }
                return Err(StreamError::BorrowLimit);
            }
            let copy = super::Chunk::copy_from_slice(&head.data);
            (copy, true)
        };
        let packet = self.take_stream_datagram(key);
        Ok(Some(super::SpliceDatagram::Data {
            context: packet.context,
            order: packet.order,
            data,
            remaining: packet
                .expires
                .map(|expires| expires.saturating_duration_since(self.now)),
            copied,
        }))
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fn fixture_splice_receive_datagram(
        &mut self,
        stream: u64,
        context: u64,
        data: super::Chunk,
        expires: Option<Instant>,
    ) -> bool {
        let Some(key) = self.streams.key_of(stream) else {
            return false;
        };
        // The fixture injects an owned receive root, not an opaque
        // payload. Fund its declared capacity before queueing the view.
        let mut data = data;
        if data.write.is_none() {
            if data.len() > self.config.datagram.receive_bytes {
                return false;
            }
            let Some(root) = self.write_domain().and_then(|domain| {
                domain
                    .write_funding()
                    .fund_root(data.backing, Self::RECV_METADATA)
                    .ok()
            }) else {
                return false;
            };
            data.write = Some(root);
        }
        self.queue_stream_datagram(key, context, data, expires)
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fn fixture_splice_receive_state(&self, stream: u64) -> Option<SpliceReceiveState> {
        let queue = self
            .streams
            .get(self.streams.key_of(stream)?)?
            .datagrams
            .as_ref()?;
        let loans = self
            .read_loans
            .get()
            .map(|loans| (loans.held().0, loans.peak()));
        let (borrowed_bytes, peak_borrowed_bytes) = loans.unwrap_or_default();
        let (transferred_root_bytes, borrow_limit_failures) = self.splice_probe(|_| {});
        Some(SpliceReceiveState {
            queued_datagrams: queue.queue.len(),
            held_root_bytes: self.dgram().stream_bytes,
            receive_expired: queue.counts.expired_recv,
            transferred_root_bytes,
            borrowed_bytes,
            peak_borrowed_bytes,
            borrow_limit_failures,
        })
    }

    /// Raises the number of bidirectional and of unidirectional streams the
    /// peer may have open to `bidi` and `uni`, sending the credit as
    /// `MAX_STREAMS`. The credit only grows: a value at
    /// or below the current one leaves that type as it is, so 0 raises
    /// nothing. While unidirectional credit is staged, `uni` raises the
    /// value the first accept moves it to. After a GOAWAY no credit is
    /// sent. A value above [`MAX_STREAM_CREDIT`](crate::MAX_STREAM_CREDIT)
    /// (2^60) or beyond the available memory budget is refused atomically.
    pub fn raise_incoming_streams(
        &mut self,
        bidi: u64,
        uni: u64,
    ) -> Result<(), crate::InvalidConfig> {
        use super::config::MAX_STREAM_CREDIT;
        if bidi > MAX_STREAM_CREDIT || uni > MAX_STREAM_CREDIT {
            return Err(crate::InvalidConfig::new(
                "raise_incoming_streams",
                "a limit above MAX_STREAM_CREDIT (2^60)",
            ));
        }
        if self.goaway().sent.is_some() || self.lost().is_some() {
            return Ok(());
        }
        let bidi_dir = di(Dir::Bidi);
        let uni_dir = di(Dir::Uni);
        let requested = [(bidi_dir, bidi), (uni_dir, uni)].map(|(d, n)| {
            if n > self.streams.remote_dir(d).target {
                n
            } else {
                0
            }
        });
        if !self.reserve_peer_directions(requested) {
            return Err(crate::InvalidConfig::new(
                "memory_budget",
                "cannot reserve more incoming stream directions",
            ));
        }
        self.streams.raise_remote(bidi_dir, bidi);
        self.streams.raise_remote(uni_dir, uni);
        self.settle_receive();
        Ok(())
    }

    // ---- liveness ----------------------------------------------------------------

    /// Sends a `QX_PING` request, or joins the one outstanding, with every peer, plain QMux peers
    /// included. The response updates the RTT estimate. Returns the
    /// request's ticket for [`SessionCore::ping_rtt`]. Until the ticket is
    /// answered, a request that stops being outstanding without its
    /// response (its timeout, or the loss of its pipe) is sent again.
    pub fn ping(&mut self) -> Result<u64, SessionError> {
        if let Some(e) = self.lost() {
            return Err(e);
        }
        if self.ping.outstanding.is_none() {
            self.ping.request_pending = true;
        }
        let ticket = self.ping.answered + 1;
        self.ping.wanted = self.ping.wanted.max(ticket);
        Ok(ticket)
    }

    /// Measures the round trip of pipe `pipe` like [`SessionCore::ping`]: it
    /// joins a `PIPE_PING` under way on the pipe, whoever asked for it, or
    /// sends one. [`CoreEvent::PipePingAnswered`] tells when to ask
    /// [`SessionCore::pipe_ping_rtt`] for the ticket returned.
    ///
    /// # Errors
    ///
    /// [`PipeError::SessionLost`] after the session ended,
    /// [`PipeError::UnknownPipe`] for a pipe that is gone or whose sending
    /// direction failed, and [`PipeError::WrongDirection`] for a pipe that
    /// only receives.
    pub fn ping_pipe(&mut self, pipe: PipeId) -> Result<u64, PipeError> {
        if let Some(e) = self.lost() {
            return Err(PipeError::SessionLost(e));
        }
        let now = self.now;
        let multipath = self.mp.is_some();
        let Some(a) = self.att_mut(pipe.0).filter(|a| !a.unattached()) else {
            return Err(PipeError::UnknownPipe);
        };
        let Some(out) = a.out_mut() else {
            return Err(PipeError::WrongDirection);
        };
        if out.state() == OutState::Failed {
            return Err(PipeError::UnknownPipe);
        }
        if multipath {
            return Ok(out.join_ping(now));
        }
        self.ping().map_err(PipeError::SessionLost)
    }

    /// The round trip of a [`SessionCore::ping_pipe`] ticket, once it is
    /// answered.
    pub fn pipe_ping_rtt(&self, pipe: PipeId, ticket: u64) -> Option<Duration> {
        if self.mp.is_none() {
            return self.ping_rtt(ticket);
        }
        self.out_ref(pipe.0)?.ping_rtt(ticket)
    }

    /// The RTT measured by the request of a [`SessionCore::ping`] ticket, once
    /// its response arrived (or a later one's, which was sent after it).
    pub fn ping_rtt(&self, ticket: u64) -> Option<Duration> {
        if self.ping.answered >= ticket {
            self.ping.latest
        } else {
            None
        }
    }
}

fn s_id(s: &SessionCore, key: StreamKey) -> Result<u64, StreamError> {
    s.streams
        .get(key)
        .and_then(|s| s.id)
        .ok_or(StreamError::ClosedLocally)
}

/// The write error for a peer's `STOP_SENDING` code.
pub(super) fn stopped_error(code: u64) -> StreamError {
    if code == ApplicationErrorCode::ZMUX_REJECTED.0 {
        StreamError::Rejected
    } else {
        StreamError::Stopped(super::varint(code))
    }
}

/// The read error for a peer's reset: its code and the Reliable Size in
/// application bytes.
fn reset_error(code: u64, reliable_app: u64) -> StreamError {
    if code == ApplicationErrorCode::ZMUX_REJECTED.0 {
        StreamError::Rejected
    } else {
        StreamError::Reset {
            code: super::varint(code),
            reliable_size: reliable_app,
        }
    }
}

/// What a splice fixture reads of a stream's receive side
/// (`test_hooks::splice_receive_state`). The root counters are the
/// session's; the queue figures are the stream's.
#[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpliceReceiveState {
    /// Datagrams waiting in the receive queue.
    pub queued_datagrams: usize,
    /// Root capacity those datagrams hold against the receive budget.
    pub held_root_bytes: usize,
    /// Datagrams that expired in the receive queue.
    pub receive_expired: u64,
    /// Root capacity a splice took from the queue without copying.
    pub transferred_root_bytes: u64,
    /// Root capacity lent to readers now.
    pub borrowed_bytes: usize,
    /// The most root capacity lent at once.
    pub peak_borrowed_bytes: usize,
    /// Takes a splice's bounds refused with `BorrowLimit`.
    pub borrow_limit_failures: u64,
}
