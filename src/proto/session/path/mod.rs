//! The path layer: where a session on one pipe and a multipath session
//! differ in what they keep and measure. Callers ask the layer and get the
//! value of the session's mode (or nothing, for state only multipath
//! keeps); they do not branch on the mode themselves.
//!
//! Mode checks that stay where they are: the protocol's rules that differ
//! by mode (frames of the multipath layer are a violation outside it,
//! duplicates and stale frames go uncharged in it, a single pipe's STREAM
//! data arrives in order, a stale `QX_PING` is ignored there), and the
//! multipath module's own entry points.

pub(super) mod ack;
pub(super) mod binding;
pub(super) mod epoch;
pub(super) mod hold;
pub(super) mod join;
pub(super) mod ledger;
pub(super) mod mpath;
pub(super) mod opp;
pub(super) mod outage;
pub(super) mod redundancy;
pub(super) mod relief;
pub(super) mod resume;
pub(super) mod route;
pub(super) mod sched;
pub(super) mod tier;
pub(super) mod trial;

use super::output::{BatchLog, LanePick, Records, SinglePick};
use super::rate::served;
use super::rtt::{UNMEASURED_BATCH, WRITE_CALL_MAX};
use super::sched::Picks;
use super::stream::Offer;

use super::tier::Gate;
#[allow(clippy::wildcard_imports)]
use super::*;
use crate::proto::frame::DatagramPrefix;
use crate::proto::payload::Flow;
use crate::proto::session::pipes::Probe;
use crate::proto::varint;
use crate::util::{f64_of, u64_sat, usize_sat};

impl SessionCore {
    /// A session with acknowledgement: multipath or pipe acknowledgement
    /// in use, as between zmux endpoints always.
    pub(super) fn acknowledged(&self) -> bool {
        self.mp.is_some() || self.pipe_ack.is_some()
    }

    /// The log of the batch being built, which multipath keeps for its
    /// acknowledgements and reinjection.
    pub(super) fn batch_log(&mut self) -> Option<&mut BatchLog> {
        self.mp.as_deref_mut().map(mpath::Mp::batch_mut)
    }

    /// The scheduler's outstanding picks (multipath only).
    pub(super) fn picks(&mut self) -> Option<&mut Picks> {
        self.mp.as_deref_mut().map(mpath::Mp::picks_mut)
    }

    /// The tier gate now, in a multipath session.
    pub(super) fn path_gate(&self) -> Option<Gate> {
        self.mp.as_ref().and_then(|_| self.gate())
    }

    /// The minimum RTT that bounds pipe `id`'s work: the pipe's in a
    /// multipath session, else the session minimum.
    pub(super) fn rtt_min(&self, id: u64) -> Option<Duration> {
        if self.mp.is_some() {
            self.pipe_min_rtt(id)
        } else {
            self.session_rtt_min()
        }
    }

    /// The carrier minimum takes precedence over independent samples.
    pub(super) fn session_rtt_min(&self) -> Option<Duration> {
        self.carrier_rtt()
            .or_else(|| self.independent_min.map(|(_, r)| r))
    }

    /// The sending rate of a pipe in bytes per second: its delivery-rate
    /// estimate in a multipath session, else the rate the session hands
    /// bytes to its carrier; 0 before the first measurement.
    pub(super) fn pipe_send_rate(&self, pipe: PipeId) -> u64 {
        if self.mp.is_some() {
            self.out_ref(pipe.0).map_or(0, OutPipe::path_rate)
        } else {
            self.send_rate.get().unwrap_or(0)
        }
    }
}

// The forks between the two modes' handling of the same event.
impl SessionCore {
    pub(super) fn preamble_change(&mut self, added: u64, removed: u64) {
        if added == removed {
            return;
        }
        let p = &mut self.streams.send_flow_mut().preamble_unsent;
        *p = *p - removed + added;
        if let Some(domain) = self.write_domain() {
            domain.update(|g| g.preamble_unsent = g.preamble_unsent - removed + added);
        }
    }

    /// One accounting transition per distinct range. Replicas and
    /// reinjection never enter this path.
    pub(super) fn flight_change(&mut self, before: (u64, u64), after: (u64, u64)) {
        let Some(mp) = self.mp.as_deref_mut() else {
            return;
        };
        mp.change_flight(before, after);
        let f = &mut self.streams.send_flow_mut().flight;
        f.0 = f.0 - before.0 + after.0;
        f.1 = f.1 - before.1 + after.1;
        if let Some(domain) = self.write_domain() {
            domain.update(|g| {
                g.flight_bytes = g.flight_bytes - before.0 + after.0;
                g.retained = g.retained - before.1 + after.1;
                g.preamble_in_flight = g.flight_bytes - g.retained;
            });
        }
    }

    /// The session's RTT estimate changed: on a single pipe, that pipe's
    /// quality (a multipath pipe samples its own).
    pub(super) fn session_rtt_sampled(&mut self, now: Instant) {
        if self.mp.is_none() {
            self.quality_sample(0, now);
        }
    }

    /// The next deadline of the mode's own timers.
    pub(super) fn path_deadline(&self) -> Option<Instant> {
        if self.mp.is_some() {
            self.mp_deadline()
        } else {
            self.single_pipe_ack_timer()
        }
    }

    /// Fires the mode's own timers that are due (a single pipe's are
    /// fired with the session's).
    pub(super) fn path_timeout(&mut self, now: Instant) {
        if self.mp.is_some() {
            self.mp_timeout(now);
        }
    }

    /// Inbound pipe `pipe` ended (`end` of the carrier that ended last): at
    /// a record boundary of every lane (`clean`), or otherwise.
    pub(super) fn inbound_ended(&mut self, pipe: u64, end: PipeEnd, clean: bool, now: Instant) {
        if self.mp.is_some() {
            self.mp_inbound_ended(pipe, end, clean, now);
        } else {
            self.single_inbound_ended(pipe, end, clean, now);
        }
    }
}

impl SessionCore {
    /// Pipe-layer control frames are pending (`PIPE_ABANDON`, `PIPE_STATUS`).
    pub(super) fn mp_control_pending(&self) -> bool {
        self.mp.is_some()
            && self
                .atts
                .iter()
                .any(|a| a.abandon_owed(false) || (a.tier().status_owed() && !a.status_held()))
    }

    /// Whether lane zero can start a record carrying its queued probe.
    pub(super) fn ping_contender(&self, a: &Attachment, shape: Option<&shape::Shaping>) -> bool {
        let id = a.id();
        a.out().is_some_and(|o| {
            o.ping_wanted().is_some()
                && o.is_live()
                && o.open()
                && o.write_idle()
                && !o.shutdown_pending()
                && !o.in_handshake()
        }) && !self.holds_active(id)
            && !shape.is_some_and(|s| s.blocks_probe(self, id))
    }

    /// When the limits let pipe `id` send the `PIPE_PING` it wants since
    /// `since`; `None` while more earlier requests wait than a limit admits
    /// at once. Those reserve only the slots their writers can use.
    pub(super) fn ping_at(
        &self,
        id: u64,
        out: &OutPipe,
        since: Instant,
        now: Instant,
        shape: Option<&shape::Shaping>,
    ) -> Option<Instant> {
        let probes = self.mp().probes();
        let slots = probes.available(Probe::Pipe, now);
        if slots >= self.atts.len() {
            return Some(now);
        }
        let first = |id: u64, out: &OutPipe| id != 0 && out.pings_sent() == 0;
        let joined = first(id, out);
        let (mut rank, mut joined_rank) = (1, 1);
        for a in &self.atts {
            let Some(o) = a.out() else {
                continue;
            };
            if o.ping_wanted().is_some_and(|t| (t, a.id()) < (since, id))
                && self.ping_contender(a, shape)
            {
                rank += 1;
                joined_rank += usize::from(first(a.id(), o));
            }
        }
        // The first one of a joined pipe has an allowance of its own.
        let own = joined
            .then(|| probes.slots_at(Probe::Joined, now, joined_rank))
            .flatten();
        probes
            .slots_at(Probe::Pipe, now, rank)
            .into_iter()
            .chain(own)
            .min()
    }

    pub(super) fn ping_due(&self, id: u64, now: Instant, record: Option<&Records<'_>>) -> bool {
        if self.mp.is_none() {
            return false;
        }
        let Some(o) = self.out_ref(id) else {
            return false;
        };
        let Some(since) = o.ping_wanted() else {
            return false;
        };
        if !o.is_live() || o.shutdown_pending() {
            return false;
        }
        // An encoder already has a write opportunity. A sleeping writer still needs one.
        if record.is_none() && !(o.open() && o.write_idle()) {
            return false;
        }
        let shape = record
            .and_then(|w| w.shape.as_ref().map(|tx| tx.s.as_ref()))
            .or(self.shape.as_deref());
        self.ping_at(id, o, since, now, shape)
            .is_some_and(|due| due <= now)
    }

    /// Owes a copy of a credit frame just written, when the window is the
    /// bottleneck: the latest value rides with the next redundant snapshot
    /// on the second pipe, due at most 50 ms later.
    pub(super) fn copy_credit(&mut self, kind: mpath::CreditCopy) {
        if self.mp.is_none() {
            return;
        }
        let tx = self.tx;
        let now = self.now;
        let second = self.control_pipe(Some(tx)).is_some();
        let Some(mp) = self.mp.as_deref_mut().filter(|_| second) else {
            return;
        };
        let copies = &mut mp.batch_mut().credit_copies;
        if let Some(c) = copies.iter_mut().find(|c| c.0 == kind) {
            c.1 = tx;
        } else {
            copies.push((kind, tx));
        }
        mp.acks_mut().copy_by(now + mpath::ACK_COPY_INTERVAL);
    }

    pub(super) fn count_sent(&mut self, bytes: usize, records: u64) {
        self.stats.bytes_sent += bytes as u64;
        self.stats.records_sent += records;
        if self.mp.is_none() {
            let rtt = self.session_rtt_min();
            self.send_rate.update(self.now, self.stats.bytes_sent, rtt);
        }
    }
}

impl SessionCore {
    /// The pipe-view generation of a multipath session.
    pub(super) fn view_generation(&self) -> Option<u64> {
        self.mp.as_deref().map(|m| m.tiers().view_generation())
    }
}

impl SessionCore {
    /// The Session Nonces both endpoints sent in `zmux_multipath` this
    /// endpoint's first, while multipath is in use.
    pub fn session_nonces(&self) -> Option<([u8; 16], [u8; 16])> {
        if !self.is_multipath() {
            return None;
        }
        let local_nonce = self.local_tp().multipath.as_ref()?.session_nonce;
        let peer = self.peer_tp.as_ref()?.multipath.as_ref()?;
        Some((local_nonce, peer.session_nonce))
    }

    /// The RTT estimate rules use: the smoothed RTT or 333 ms. In a multipath session it is the
    /// largest smoothed RTT of the live outbound pipes.
    pub(super) fn rtt_or_default(&self) -> Duration {
        if self.mp.is_some()
            && let Some(r) = self
                .atts
                .outs()
                .filter(|o| o.is_live())
                .map(OutPipe::path_rtt)
                .max()
        {
            return r;
        }
        self.srtt.unwrap_or(INITIAL_RTT)
    }
}

impl SessionCore {
    /// The `TCP_NOTSENT_LOWAT` a pipe's carrier should use now: on a single pipe max(128 KiB, send
    /// rate x `RTT_min` / 8), in a multipath session max(32 KiB, `R_p` x
    /// `RTT_min_p` / 8) per pipe. Without an `RTT_min` the floor. The driver
    /// applies it at most every 20 ms and only when it changes by more than
    /// 25 %, never above the carrier's send buffer.
    pub fn notsent_lowat(&self, pipe: PipeId) -> u64 {
        const SINGLE: u64 = 128 * 1024;
        if self.mp.is_some() {
            let Some(o) = self.out_ref(pipe.0) else {
                return sched::NOTSENT_LOWAT;
            };
            let Some(rtt) = o.min_rtt() else {
                return sched::NOTSENT_LOWAT;
            };
            let term = u64_sat(f64_of(o.path_rate()) * rtt.as_secs_f64() / 8.0);
            return sched::NOTSENT_LOWAT.max(term);
        }
        let Some(rtt) = self.session_rtt_min() else {
            return SINGLE;
        };
        let term = u64_sat(f64_of(self.send_rate.get().unwrap_or(0)) * rtt.as_secs_f64() / 8.0);
        SINGLE.max(term)
    }
}

impl SessionCore {
    /// Whether the driver should write to the pipe (the lane of it) when
    /// it can.
    pub fn wants_write(&self, at: impl Into<LaneId>) -> bool {
        let at = at.into();
        if self.holds_first_flight(at.pipe.0) || self.holds_active(at.pipe.0) {
            return false;
        }
        if self.shape.is_some()
            && let Some(ready) = self.held_records_ready(at)
        {
            return ready;
        }
        if at.lane.0 != 0 {
            return self.lane_wants_write(at.pipe.0, at.lane.0);
        }
        if self.close_flush.is_some() && self.close_flushed() {
            // The flush is over: the write that ends it sends CONNECTION_CLOSE.
            return true;
        }
        let id = at.pipe.0;
        let Some(a) = self.att(id) else {
            return false;
        };
        let Some(o) = a.out() else {
            return false;
        };
        if o.writes_ended() || self.state == State::Closed || o.in_handshake() {
            return false;
        }
        // A record whose plan sets a delay waits for it, and the pipe
        // sends nothing else meanwhile but CONNECTION_CLOSE.
        let delayed = self.shape.is_some() && self.shape_delayed(id);
        if self.state == State::Closing {
            // An orderly close that waits for its acknowledgements writes
            // only the transport work due meanwhile: PIPE_ACK, and in a
            // multipath session the pipe-layer frames and what a failed
            // pipe carried.
            return !self.close_waiting()
                || !delayed
                    && (o.leading_frames_owed()
                        || self.single_pipe_ack_due(self.now)
                        || self.close_wait_owed(id));
        }
        if o.shutdown_pending() {
            // Drained, or failed: the write side is to be closed.
            return true;
        }
        if delayed {
            return false;
        }
        if o.leading_frames_owed() {
            return true;
        }
        if !self.peer_ready() {
            // Carrier early data under remembered QMux parameters.
            return self.early_open() && id == 0 && (self.opening_ready() || self.data_pending());
        }
        if self.shape.is_some() && self.shape_wants(id) {
            return true;
        }
        if self.wants_datagram_ack(id) {
            return true;
        }
        let held = self.shape.is_some() && self.shape_held(id, 0);
        if self.mp.is_none() {
            return self.control_pending()
                || self.datagram_record_due(id)
                || !held && (self.opening_ready() || self.data_pending())
                || self.single_pipe_ack_due(self.now);
        }
        if !o.is_live() {
            return false;
        }
        let now = self.now;
        if a.held() {
            return self.held_wants_write(a, o, now);
        }
        if self.deferred_controls(id)
            || a.abandon_owed(true)
            || self.wants_pipe_ack(id, now)
            || self.ping_due(id, now, None)
            || self.epoch_owed(id, now)
        {
            return true;
        }
        let control = self.control_pipe(None) == Some(id);
        if control && (self.control_pending() || self.mp_control_pending()) {
            return true;
        }
        if control && o.takes_new_data() && self.opening_ready() {
            return true;
        }
        if self.datagram_record_due(id) {
            return true;
        }
        // Look for ready stream data before checking for copies and
        // blocked-prefix repairs. Both wait for the pacing and shape gates.
        !held && self.data_for_pipe(id)
            || self.copy_room(id, 0).is_some()
            || (!o.limiter_held()
                && (self.copies_queued(id, 0)
                    || !held
                        && o.open()
                        && (self.next_leaving(id, 0).is_some() || self.trial_ready(id, 0))
                    || self.opp_due(id, 0, now)))
    }

    /// Whether a scheduled stream has data for this pipe and lane.
    pub(super) fn data_for_lane(&self, o: &OutPipe, id: u64, lane: u64) -> bool {
        if self.streams.queue().is_empty() {
            return false;
        }
        if self.mp.is_none() {
            let stalled = self.streams.session_stalled();
            return self
                .streams
                .queue()
                .keys()
                .any(|key| (!stalled || self.fin_only(key)) && self.writes_on_lane(o, key, lane));
        }
        self.scheduled_data(id, Some(lane))
    }

    /// Whether `key` has work for lane `lane` of `o`: it writes there, or it
    /// waits for a lane the pipe may open now and lane 0's writer asks for it.
    fn writes_on_lane(&self, o: &OutPipe, key: StreamKey, lane: u64) -> bool {
        match self.lane_place(o, key) {
            lanes::LanePlace::Lane(n) => n == lane,
            lanes::LanePlace::Wait { open } => open && lane == 0,
        }
    }

    /// Whether the stream data of the batch just written to pipe `id` fails
    /// to prove the pipe's share: some direction it carries is not held to
    /// the pipe unrestricted. Redundant copies neither prove nor disprove a
    /// backlog: they count as no stream data and restrict nothing.
    pub(super) fn batch_restricted(&self, id: u64) -> bool {
        self.mp.as_deref().is_some_and(|mp| {
            mp.batch().txlog.iter().any(|(_, frame)| {
                matches!(frame, pipes::SentFrame::Stream { key, copy: false, .. }
                    if !self.unrestricted_delivery_stream(id, *key))
            })
        })
    }

    /// Accounts a batch handed to pipe `id`: its position, the retained
    /// frames and the batch log; `eliciting` is where its last
    /// ack-eliciting byte ends, if any.
    pub(super) fn after_batch(
        &mut self,
        id: u64,
        out: &TransmitBuf,
        eliciting: Option<u64>,
        now: Instant,
    ) {
        let (lane, tx_lanes) = (self.tx_lane, self.tx_lanes);
        let stream = std::mem::take(&mut self.batch_stream_bytes) > 0;
        let total = out.stream_len();
        let mp = self.mp.is_some();
        let peer_mad = self
            .mp
            .as_deref()
            .map_or(Duration::ZERO, mpath::Mp::peer_mad);
        let confirmation = (total > 0)
            .then(|| self.mp.as_deref().filter(|m| m.batch().has_streams()))
            .flatten()
            .and_then(|_| {
                let o = self.out_ref(id)?;
                Some(self.confirmed_by(o, peer_mad))
            });
        let restricted = self.batch_restricted(id);
        let marks = delivery::Marks {
            stream,
            restricted,
            paced: out.carries_paced(),
        };
        let domain = self.mp.as_ref().and_then(|_| self.write_domain()).cloned();
        let alone = self.atts.len() == 1;
        let Some(o) = self.atts.get_mut(id).and_then(Attachment::out_mut) else {
            return;
        };
        let base = o.sent();
        if let Some(mp) = self.mp.as_deref_mut() {
            let (m, bindings, repairs) = mp.batch_parts();
            if total != 0
                && let Some(ledger) = domain.as_ref()
            {
                o.fund_batches(ledger, !m.txactivity.is_empty());
            }
            m.new_data = false;
            m.txlog_new = false;
            let ends = out.records();
            let mut shortest = None::<u64>;
            for (idx, f) in m.txlog.drain(..) {
                let end = ends.get(idx as usize).map_or(total, |record| record.end);
                o.retain_frame(lane, base + end, f);
                if let pipes::SentFrame::Stream {
                    key,
                    off,
                    len,
                    trial: false,
                    ..
                } = f
                    && let Some(send) = self.streams.send_mut(key)
                {
                    send.mp_mut().carry(
                        stream::Carry {
                            off,
                            end: off + len,
                            pipe: id,
                            pos: base + end,
                        },
                        domain.as_ref(),
                    );
                    bindings.sent(key, &mut self.streams);
                    shortest = Some(shortest.map_or(len, |least| least.min(len)));
                }
            }
            if let Some(len) = shortest {
                let wait = confirmation.map(|c| c.after(len)).filter(|_| !alone);
                bindings.due(wait.and_then(|wait| now.checked_add(wait)));
                repairs.look_by(wait.map(|wait| now + wait.min(peer_mad * 2)));
            }
            for idx in m.txactivity.drain(..) {
                let end = ends.get(idx as usize).map_or(total, |record| record.end);
                o.activity_at(base + end);
            }
        }
        if total == 0 {
            return;
        }
        o.batch_sent(
            lane,
            total,
            out.records().len() as u64,
            eliciting,
            out.reliable_end(),
        );
        if let Some(l) = o.lanes_mut() {
            if tx_lanes {
                l.bind_batch(lane, base + total);
            } else {
                // The batch asked for the pipe's first lane on the way: its
                // directions noted no binding, so like the bytes before it
                // the batch holds every direction on lane 0 until it is
                // acknowledged.
                l.lanes_began_after(base + total);
            }
        }
        // While the lane is busy, others may pass a head that waits for it.
        if lane == 0
            && self.features.carrier_datagrams
            && self.dgram.as_deref().is_some_and(|d| d.send.mixed())
        {
            self.channel_kick();
        }
        let eliciting = eliciting.is_some();
        if !mp {
            // Pipe acknowledgement keeps the sample state of each batch
            // even without multipath; so does the first batch, sent
            // before the peer's parameters tell whether it is in use.
            self.single_batch_sent(eliciting, out.records(), marks, now);
            return;
        }
        if let Some(o) = self.out_mut(id) {
            o.mark_batch(marks);
            o.mp_batch_sent(lane, eliciting, confirmation, now, out.records());
            if eliciting {
                o.record_prefixes(out.records(), domain.as_ref());
            }
            self.relief_sent(id, lane, now);
        }
        self.batch_stream_bytes = 0;
    }

    fn datagram_record_due(&self, pipe: u64) -> bool {
        let route = datagram::DatagramRoute::Record(pipe);
        (!self.shape_held(pipe, 0) || self.record_flow_budget(pipe).is_zero())
            && (self.next_datagram_flow(route).is_some() || self.datagram_replica_due(route))
    }

    /// Writes the datagram chosen for this pipe's next record turn. A
    /// CoDel drop also consumes the flow's turn.
    pub(super) fn write_record_datagram(
        &mut self,
        pipe: u64,
        w: &mut Records<'_>,
        max_frame: usize,
        datagram: datagram::ReadyDatagram,
    ) -> bool {
        if let Some(shape) = &mut w.shape {
            let left = &mut shape.datagram_delay_left;
            *left = left.map(|_| self.record_flow_budget(pipe));
        }
        let route = datagram::DatagramRoute::Record(pipe);
        let Some(slot) = datagram.slot else {
            if self.refuse_datagram_replica(pipe, false) {
                return true;
            }
            let copy = self
                .dgram()
                .copies
                .as_ref()
                .and_then(|copies| copies.head(pipe))
                .expect("selected replica");
            let total = copy.prefix.encoded_len() + copy.data.len();
            let Some(last) = Self::reserve_datagram_record(w, total, max_frame) else {
                return false;
            };
            let (prefix, data) = (copy.prefix, copy.data.clone());
            #[cfg(all(feature = "tokio", not(loom)))]
            if let Some(handoff) = copy.handoff.clone() {
                w.out.track_handoff(handoff, splice_handoff::Medium::Record);
            }
            self.dispatch_datagram_replica(route);
            self.emit_datagram_record(w, last, prefix, data, false);
            return true;
        };
        let packet = self.dgram().send.get(slot).expect("selected datagram");
        let prefix = self
            .datagram_prefix(packet)
            .expect("selected datagram prefix");
        let flow = self.flow_of(packet.flow);
        let total = prefix.encoded_len() + packet.data.len();
        let Some(last) = Self::reserve_datagram_record(w, total, max_frame) else {
            return false;
        };
        if self.send_delay_drop(slot) {
            return true;
        }
        let packet = self.take_send_datagram(slot).expect("selected datagram");
        let len = packet.data.len() as u64;
        #[cfg(all(feature = "tokio", not(loom)))]
        if let Some(handoff) = packet.handoff.clone() {
            w.out.track_handoff(handoff, splice_handoff::Medium::Record);
        }
        self.datagram_dispatched(route, &packet);
        Self::spend_data_room(&mut self.pace_left, w, len);
        self.emit_datagram_record(w, last, prefix, packet.data, true);
        self.datagram_sent(flow, len);
        if !self.dgram().send.is_empty() && self.features.carrier_datagrams {
            self.channel_kick();
        }
        true
    }

    fn reserve_datagram_record(
        w: &mut Records<'_>,
        total: usize,
        max_frame: usize,
    ) -> Option<bool> {
        let with_len = 1 + varint::len(total as u64) + total;
        let last = with_len > max_frame.min(w.max_record());
        let frame_len = if last { 1 + total } else { with_len };
        if let Some(shape) = &mut w.shape {
            shape.opens_datagram = true;
        }
        let room = if frame_len <= w.max_record() {
            w.ensure(frame_len)
        } else {
            w.own_record(frame_len)
        };
        if let Some(shape) = &mut w.shape {
            shape.opens_datagram = false;
        }
        room.then_some(last)
    }

    fn emit_datagram_record(
        &mut self,
        w: &mut Records<'_>,
        last: bool,
        prefix: DatagramPrefix,
        data: Chunk,
        original: bool,
    ) {
        let mut header = [0u8; 9 + 24];
        let mut n = 1;
        if last {
            header[0] = 0x30;
        } else {
            header[0] = 0x31;
            let total = prefix.encoded_len() + data.len();
            n += varint::encode(total as u64, &mut header[1..]).expect("sized datagram length");
        }
        n += prefix
            .encode(&mut header[n..])
            .expect("sized datagram prefix");
        w.record_cover_candidate = true;
        w.note_paced(n + data.len());
        if original {
            w.note_own(data.len(), true, false);
        }
        w.elicit();
        if last {
            self.shape_tail(w, n + data.len());
        }
        w.out.push_bytes(&header[..n]);
        // Keep the write reservation with the payload through carrier
        // handoff. Small bodies coalesce with the header as for STREAM.
        if data.len() >= transmit::COPY_THRESHOLD {
            w.out.push_shared(data);
        } else {
            w.payload(&data);
        }
        w.activity = true;
        w.traffic = true;
        self.note_activity(w);
        if last {
            w.end_record();
        }
    }

    /// Counts a datagram handed to a carrier, in a record or on a datagram
    /// channel: application bytes, and its stream's.
    pub(super) fn datagram_sent(&mut self, flow: Option<Flow>, len: u64) {
        self.dgram_mut().counters.sent += 1;
        self.meter.add(Count::DatagramSent, len);
        if let Some(Flow::Stream { stream_id, .. }) = flow
            && let Some(s) = self
                .streams
                .key_of(stream_id)
                .and_then(|k| self.streams.get_mut(k))
        {
            let d = &mut s.datagrams_mut().counts;
            d.sent += 1;
            d.bytes_sent += len;
            s.count(Count::DatagramSent, len);
        }
    }

    /// Queues a stream in the scheduler when it has something to send.
    pub(super) fn schedule(&mut self, key: StreamKey) {
        self.pick_input();
        self.sync_credit(key);
        if !self.peer_ready() && !self.early_open() {
            return;
        }
        let Some(s) = self.streams.get_mut(key) else {
            return;
        };
        if s.goaway.is_some() || s.open_pending {
            return;
        }
        let Some(send) = s.send.as_mut() else {
            return;
        };
        if send.queued.is_some() || !send.has_pending() {
            return;
        }
        // A stream without an identifier is scheduled even without credit:
        // its first frame gives it one (STREAM_DATA_BLOCKED at a zero
        // window opens it at the peer).
        if send.credit_blocked()
            && send.cold().reset.is_none()
            && s.id.is_some()
            && !send.has_lost()
        {
            // Wait for MAX_STREAM_DATA; report the block once.
            if send.blocked_reported != Some(send.max_data) {
                send.blocked_at = Some(send.max_data);
                self.streams.queue_ctrl(key);
            }
            return;
        }
        let u = send.priority.urgency();
        self.streams.enqueue(key, u);
    }

    pub(super) fn write_data(&mut self, pipe: u64, w: &mut Records<'_>, record_datagrams: bool) {
        let datagram_limit = if record_datagrams && self.datagrams_pending() {
            self.prepare_datagram_dispatch();
            self.datagram_record_limit(pipe)
        } else {
            None
        };
        if self.mp.is_some() {
            self.write_data_mp(pipe, w, datagram_limit);
            return;
        }
        if self.out_ref(pipe).is_some_and(|o| o.lanes().is_some()) {
            let lane = self.tx_lane;
            self.write_streams(
                pipe,
                &mut LanePick {
                    lane,
                    skipped: Vec::new(),
                    checked: None,
                },
                w,
                datagram_limit,
            );
            return;
        }
        let offered = self.out_ref(pipe).is_some_and(OutPipe::lanes_offered);
        self.write_streams(
            pipe,
            &mut SinglePick { offered, passed: 0 },
            w,
            datagram_limit,
        );
    }

    /// Retire protocol state once, independently of the application's handles.
    /// Keep unaccepted streams in the accept queue and replayable data in the slab.
    pub(super) fn try_discard(&mut self, key: StreamKey) {
        if self.early_retains() {
            // Carrier early data may still be rejected and sent again.
            return;
        }
        self.settle_local_recv(key);
        let Some(s) = self.streams.get(key) else {
            return;
        };
        if s.shutdown_pending() {
            return;
        }
        let discard = s.released || s.offer == Offer::Rejected;
        let settled = self
            .goaway
            .as_mut()
            .is_some_and(|g| g.draining.remove(&key));
        if !discard && matches!(s.offer, Offer::Queued | Offer::Pending) {
            if settled {
                self.check_shutdown_done(None);
            }
            return;
        }
        let view = s.final_snapshot.as_ref().and_then(std::sync::Weak::upgrade);
        if !discard || view.is_some() {
            let last = StreamFinal {
                stats: self.stream_stats(key).expect("terminal stream"),
                settings: self.stream_settings(key).expect("terminal stream"),
            };
            if discard {
                if let Some(slot) = view {
                    let _ = slot.last.set(Box::new(last));
                }
            } else if !self.streams.save_ended(
                key,
                last,
                self.sent_before_stop(key),
                self.receive_credit.as_ref(),
            ) {
                if settled {
                    self.check_shutdown_done(None);
                }
                return;
            }
        }
        if discard {
            self.clear_stream_datagrams(key);
        }
        self.retire_stream(key);
    }

    pub(super) fn retire_stream(&mut self, key: StreamKey) {
        self.release_credit(key);
        // Both queues need the direction while unlinking it. A rejected
        // stream can retire without ever receiving a data acknowledgement.
        self.discard_copies(key);
        self.cancel_leaving(key);
        let Some(mut s) = self.streams.remove(key) else {
            return;
        };
        if let Some(id) = s.id
            && self.shaped()
        {
            self.shape_stream(shaping::EventKind::StreamEnd, id, true);
        }
        if let Some(mp) = self.mp.as_deref_mut() {
            mp.picks_mut().forget(key);
            mp.repairs_mut().forget(key);
        }
        if let Some(recv) = &mut s.recv {
            self.streams
                .replace_protected_history(recv.protected_history(), 0);
            let held = recv.drop_all(&mut self.receive);
            if held > 0 {
                self.credit_consumed(held);
            }
        }
        if let Some(owed) = s.recv.as_ref().map(stream::RecvPart::credit_owed)
            && owed > 0
        {
            // Bytes below a Reliable Size that never arrived would be
            // discarded on arrival.
            self.credit_received(0, 0, owed);
        }
        if let Some(send) = &s.send {
            self.preamble_change(0, send.preamble_left as u64);
            self.flight_change(send.flight(), (0, 0));
        }
        let local = s.local.then_some(s.dir);
        let peer_direction = (!s.local).then(|| di(s.dir));
        let held = s.drain_wait.take();
        self.streams.recycle(s);
        if let Some(dir) = local {
            self.release_local_slot(dir);
        }
        if let Some(d) = peer_direction {
            self.stream_count_credit(d);
        }
        self.settle_receive();
        if self.streams.memory_pressure() {
            self.reclaim_receive_space(false);
        }
        if held && self.draining_peer_close() {
            self.complete_read();
        }
        self.check_shutdown_done(None);
    }
}

impl SessionCore {
    /// Data bytes the session holds: unread received data (reassembly
    /// included), written data not yet sent, retained unacknowledged data
    /// and queued datagrams (the listener's memory budget).
    pub fn held_bytes(&self) -> u64 {
        // Sent bytes held for reinjection, the acknowledged ones behind a
        // gap included.
        let kept: u64 = if self.mp.is_some() {
            self.streams
                .keys()
                .filter_map(|k| self.streams.get(k)?.send.as_ref())
                .map(|s| s.buf.kept())
                .sum()
        } else {
            0
        };
        self.streams.recv_flow().buffered
            + self.streams.send_flow().buffered
            + kept
            + self.dgram().index.total as u64
            + self.dgram().held_send().bytes as u64
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fn idle_layout(&self) -> [usize; 18] {
        let mut bytes = [0; 18];
        bytes[0] = size_of::<Self>();
        if let Some(mp) = &self.mp {
            bytes[1] = mp.heap_bytes();
            bytes[2] = mp.control_bytes();
            for member in self.atts.iter().filter_map(Attachment::member) {
                bytes[3] += 1;
                bytes[4] += size_of_val(member);
            }
        }
        bytes[5] = self.atts.heap_bytes();
        for (index, att) in (&self.atts).into_iter().take(2).enumerate() {
            let pos = 6 + 6 * index;
            bytes[pos] = size_of_val(att);
            bytes[pos + 1] = att.heap_bytes();
            if let Some(out) = att.out() {
                bytes[pos + 2..pos + 6].copy_from_slice(&out.idle_evidence_bytes());
            }
        }
        bytes
    }

    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn storage_breakdown(&self) -> [(&'static str, usize); 21] {
        let mut history = [0; 5];
        for o in self.atts.outs() {
            for (sum, n) in history.iter_mut().zip(o.history_bytes()) {
                *sum += n;
            }
        }
        let [logs, delivery, activity, rates, probes] = history;
        let streams = self.streams.heap_bytes();
        let recv = self.received_data_memory();
        let attachments = self.atts.heap_bytes();
        let path = self.mp.as_deref().map_or(0, mpath::Mp::heap_bytes);
        let (acks, batch, schedule) = self.mp.as_deref().map_or((0, 0, 0), |m| {
            (
                m.acks().heap_bytes(),
                m.batch().heap_bytes(),
                m.ledger().borrow().amounts_heap_bytes(),
            )
        });
        let ledger = self.write_domain().map_or(0, |d| d.state_heap_bytes());
        let events = self.events.capacity() * size_of::<CoreEvent>();
        let (payload, segments, carries) = self.streams.send_storage();
        let idle = self.idle_send_storage();
        let mut ranges = 0;
        let mut marks = 0;
        for k in self.streams.keys() {
            if let Some(s) = self.streams.send(k) {
                ranges += s.mp().range_bytes();
                if let Some(a) = &s.waits.age {
                    marks += a.marks.capacity() * size_of::<(u64, Instant)>();
                }
            }
        }
        [
            (
                "streams",
                streams - payload - segments - carries - idle - ranges - marks,
            ),
            ("receive", recv),
            ("log", logs),
            ("delivery", delivery),
            ("activity", activity),
            ("rates", rates),
            ("probes", probes),
            ("attachment", attachments - history.iter().sum::<usize>()),
            ("path", path - acks - batch - schedule),
            ("ack_scratch", acks),
            ("batch", batch),
            ("schedule", schedule),
            ("ledger", ledger),
            ("events", events),
            (
                "other",
                self.memory_usage() - streams - recv - attachments - path - ledger - events,
            ),
            ("payload", payload),
            ("segments", segments),
            ("carry", carries),
            ("idle", idle),
            ("ranges", ranges),
            ("marks", marks),
        ]
    }

    /// Independent decomposition for the two-pipe benchmark, with no
    /// lanes, external loans, datagrams, or active transport adapter.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn storage_plan(&self) -> [(&'static str, u64); 4] {
        let uses = self.write_domain().unwrap().session_cut().4;
        let n = self.atts.len();
        [
            (
                "control",
                memory::CONTROL + (n.saturating_sub(1) * Attachment::CONTROL) as u64
                    - (n * OutPipe::LOG_BASE) as u64,
            ),
            ("fulfilled", uses.fulfilled),
            ("write_metadata", uses.metadata),
            ("workspace", uses.workspace),
        ]
    }

    /// Idle send roots included in this core's memory estimate. The receive
    /// pool shared across cores is outside that estimate.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn idle_send_storage(&self) -> usize {
        self.write_domain()
            .map_or(0, |d| usize_sat(d.session_cut().4.idle))
    }

    /// Heap and inline bytes the core holds, for memory accounting.
    pub fn memory_usage(&self) -> usize {
        // The configuration counts in equal parts for the sessions that
        // share it.
        let crypto = &self.config.security.session_crypto;
        let config = (size_of::<Config>()
            + 2 * size_of::<usize>()
            + (crypto.suites.capacity() + crypto.groups.capacity()) * size_of::<u64>())
            / Arc::strong_count(&self.config);
        let mut n =
            size_of::<Self>() + config + self.streams.heap_bytes() + self.received_data_memory();
        n += self.window_increase.as_deref().map_or(0, size_of_val);
        n += self.recv_refs.heap_bytes();
        n += self
            .write_domain()
            .map_or(0, |ledger| ledger.state_heap_bytes());
        n += self.memory_writers.capacity() * size_of::<(StreamKey, u64, Funds)>();
        n += self
            .lane_open_timers
            .as_ref()
            .map_or(0, |timers| size_of_val(&**timers) + timers.heap_bytes());
        n += self.events.capacity() * size_of::<CoreEvent>();
        n += size_of_val(self.meter.as_ref()) + 2 * size_of::<usize>();
        n += self
            .shape_budget
            .as_ref()
            .map_or(0, |budget| budget.heap_bytes(shaping::Budget::heap_bytes));
        n += self.accounts().heap_bytes();
        // Attachments (with their pipe halves) live inline in `atts`.
        n += self.atts.heap_bytes();
        n += self.mp.as_deref().map_or(0, mpath::Mp::heap_bytes);
        n += self.grease.1.capacity();
        n += self.error.as_ref().map_or(0, |_| size_of::<SessionError>());
        n += self.close.as_ref().map_or(0, |_| size_of::<ClosingFrame>());
        n += self
            .goaway
            .as_deref()
            .map_or(0, |g| size_of::<GoAwayState>() + g.reason.len());
        n += self.dgram.as_deref().map_or(0, DatagramState::heap_bytes);
        n += self
            .quality
            .as_deref()
            .map_or(0, quality::Quality::heap_bytes);
        n += self
            .peer_quality
            .as_deref()
            .map_or(0, peer_quality::PeerQuality::heap_bytes);
        n
    }

    /// Lane `at` failed and took the outbound pipe down.
    pub(super) fn outbound_failed(&mut self, at: LaneId, cause: PipeFailure, now: Instant) {
        let pipe = at.pipe.0;
        if !self.out_mut(pipe).is_some_and(OutPipe::write_failed) {
            if at.lane.0 != 0 && self.write_failure.is_some() {
                self.set_error(SessionError::PipesLost { last: Some(cause) });
                self.closed_now();
            }
            return;
        }
        self.set_pacing_deadline(pipe, None);
        self.cancel_pipe_lane_open(pipe);
        self.views_changed();
        if self.mp.is_some() && (self.state < State::Closing || self.close_waiting()) {
            // During the close wait a failed pipe's records are reinjected.
            self.mp_outbound_failed(pipe, cause, now);
            return;
        }
        if self.state == State::Closing {
            // A failed write also releases a previously read peer close.
            self.settle_pipe(pipe, now);
            self.maybe_closed(now);
            return;
        }
        if self.state == State::Closed {
            return;
        }
        if self.mp.is_none()
            && at.lane.0 == 0
            && self
                .att(pipe)
                .and_then(Attachment::inp)
                .is_some_and(|p| p.state() != InState::Ended && p.lane_reads(0))
        {
            self.write_failure = Some(cause);
            self.linger_deadline = Some(now + self.linger_timeout());
            return;
        }
        self.set_error(SessionError::PipesLost { last: Some(cause) });
        self.closed_now();
    }

    /// The GOAWAY PING fence completed: phase 2 follows at once, or one
    /// SRTT later in a multipath session and in a session whose pipe
    /// toward this endpoint has lanes, as the response may have overtaken
    /// stream frames on a slower pipe or lane.
    pub(super) fn fence_completed(&mut self, now: Instant) {
        let lanes = self.mp.is_none()
            && self
                .atts
                .first()
                .and_then(Attachment::inp)
                .is_some_and(|p| p.lane_count() > 1);
        if self.mp.is_some() || lanes {
            let at = now + self.rtt_or_default();
            self.goaway_mut().fence = None;
            self.goaway_mut().phase_two_at = Some(at);
        } else {
            self.goaway_phase_two(now);
        }
    }
}

impl SessionCore {
    /// Updates whether a direction counts in the fair share; one that
    /// left it leaves a larger share for the others.
    pub(super) fn sync_holder(&mut self, key: StreamKey) {
        if self.streams.sync_holder(key) {
            self.wake_send_waiters();
        }
    }

    /// Records `n` bytes the application just wrote; `waiting` when the
    /// write could not take all its data and waits for space.
    pub(super) fn mark_write(&mut self, key: StreamKey, n: u64, waiting: bool) {
        let mp = self.mp.is_some();
        self.streams.mark_write(key, n, waiting, mp, self.now);
    }

    /// Wakes the writers waiting for send-buffer room that have room now
    /// (their own share, or the session buffer), in the order they began to
    /// wait. A multipath session looks only at those the ledger shows may
    /// have room.
    pub(super) fn wake_send_waiters(&mut self) {
        let Some(few_stale) = self.streams.start_waking() else {
            return;
        };
        // The session buffer stays as it is while writers are woken.
        let buffer = self.config.windows.send_buffer;
        if self.mp.is_some() && few_stale {
            self.wake_some(buffer);
        } else {
            self.streams.wake_every(buffer, &mut self.events);
        }
        self.streams.stop_waking();
    }
}

impl SessionCore {
    /// The most bytes a driver hands a pipe's carrier in the write call it
    /// is about to make, of a batch (or what is left of one) of `batch`
    /// bytes: the whole of it, except while
    /// latency-sensitive work waits ([`SessionCore`]'s own state, and
    /// `input_pending`: bytes the driver received and has not handed to the
    /// core yet), when the bound clamp(R x B / 2, 16 KiB, 64 KiB) lets a
    /// request, an acknowledgement or credit wait for at most one short
    /// call. Independent of the carrier: any carrier works with it, whatever
    /// signals it offers.
    pub fn write_call_limit(
        &self,
        pipe: PipeId,
        batch: usize,
        input_pending: bool,
        now: Instant,
    ) -> usize {
        let rate = self.pipe_send_rate(pipe);
        let mut limit = batch as u64;
        if self.latency_work(pipe.0, input_pending, now) {
            let budget = self.config.windows.latency_budget.as_secs_f64();
            let bound =
                u64_sat(f64_of(rate) * budget / 2.0).clamp(WRITE_CALL_MIN as u64, WRITE_CALL_MAX);
            limit = limit.min(bound);
        }
        usize::try_from(limit).unwrap_or(usize::MAX).max(1)
    }

    /// The size up to which stream data fills a batch of pipe `id` in a
    /// multipath session: what comes later waits behind all of it. Once the
    /// pipe has shown a rate, what it serves until the batch can be reported.
    /// Before that little, but on a carrier with lanes that bounds its own
    /// queue: there nothing waits, and short writes leave packets partly filled.
    pub(super) fn data_batch(&self, id: u64, now: Instant) -> usize {
        let Some(o) = self.out_ref(id).filter(|_| self.mp.is_some()) else {
            return usize::MAX;
        };
        let rate = o.est().service(now).sure();
        if rate > 0.0 {
            let interval = o.est().confirmation_at(0, rate, now);
            usize_sat(served(rate, interval)).max(UNMEASURED_BATCH)
        } else if o.low_water() && o.lanes_offered() {
            usize::MAX
        } else {
            UNMEASURED_BATCH
        }
    }
}

impl SessionCore {
    #[allow(
        clippy::unnecessary_wraps,
        reason = "one of the record-event handlers the input loop matches on, which all return a Result"
    )]
    pub(super) fn on_record_end(&mut self, len: u64, now: Instant) -> Result<(), Error> {
        self.stats.records_received += 1;
        let (id, li) = (self.rx, self.rx_lane);
        if self.inp_mut(id).is_none() {
            return Ok(());
        }
        if self.mp.is_some() {
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            self.member_bytes(PipeId(id), false, len);
            self.mp_record_end(len, now);
        } else {
            let mut activity = false;
            if let Some(p) = self.inp_mut(id) {
                let (eliciting, act) = p.single_record(li, len, now);
                activity = act;
                self.single_record_end(len, eliciting, now);
            }
            // With acknowledgement only a record with an activity frame
            // counts; without it, every record.
            if activity || !self.acknowledged() {
                self.restart_idle(now);
            }
        }
        if self.att_mut(id).is_some_and(|a| a.record_arrived(len, now)) {
            self.quality_measured(id, now);
        }
        Ok(())
    }
}

// The path layer's properties and the hooks of what multipath alone does.
impl SessionCore {
    /// Whether sent stream data is kept until a `PIPE_ACK` covers it and
    /// resent when lost; a single pipe drops what it wrote.
    #[inline]
    pub(super) fn retains(&self) -> bool {
        self.mp.is_some()
    }

    /// Whether outbound pipes are measured, scheduled and failed one by
    /// one; a single pipe is the session's.
    #[inline]
    pub(super) fn per_pipe(&self) -> bool {
        self.mp.is_some()
    }

    /// The pipe-layer frames of a batch on pipe `id`: `PIPE_ACK`, `PIPE_PING`
    /// and the pipe control frames in a multipath session, the single
    /// pipe's acknowledgement when it is in use.
    pub(super) fn write_path_frames(&mut self, id: u64, w: &mut Records<'_>, now: Instant) {
        if self.mp.is_some() {
            self.write_pipe_frames(id, w, now);
        } else if self.pipe_ack.is_some() {
            self.write_single_pipe_ack(w, now);
        }
    }

    /// Whether pipe `id` takes data in this batch: a multipath pipe while
    /// the scheduler lets it, a single pipe always.
    pub(super) fn pipe_takes_data(&self, id: u64) -> bool {
        self.out_ref(id)
            .is_some_and(|o| o.takes_new_data() || self.mp.is_none())
    }

    /// Whether data waits for pipe `id`, whatever holds it back.
    pub(super) fn awaits_pipe(&self, id: u64) -> bool {
        if self.mp.is_none() {
            return self.data_waiting();
        }
        self.copies_queued(id, 0)
            || self
                .copy_lane(PipeId(id))
                .is_some_and(|n| self.copies_queued(id, n))
            || self.scheduled_data(id, None)
            || self.trial_waits(id)
    }

    /// The end of a write opportunity of a multipath pipe: application
    /// limited when it stays writable with nothing for it, else (data waits
    /// for it, the limiter holding it or not) the pipe is the bottleneck.
    pub(super) fn opportunity_ended(&mut self, id: u64) {
        if self.mp.is_some()
            && self
                .out_ref(id)
                .is_some_and(|o| o.stream_writable() && o.is_live())
        {
            let waiting = self.awaits_pipe(id);
            if waiting && self.held_locally(id, self.now) {
                self.held_with_data(id, self.now);
            }
            let credit = !waiting && self.credit_holds(id);
            if let Some(o) = self.out_mut(id) {
                o.opportunity_ended(waiting, credit);
            }
        }
    }

    /// GOAWAY while suspended: the drain starts once the session resumes.
    pub(super) fn drain_after_suspension(&mut self) {
        if let Some(mp) = self.mp.as_deref_mut() {
            mp.suspension_mut().drain_after();
        }
    }
}

impl SessionCore {
    /// Whether a direction that is not bound goes on lane 0: urgency 0 to
    /// 2 outside multipath (which sends nothing twice), a direction sent
    /// redundantly in a multipath session.
    pub(super) fn on_lane_zero(&self, key: StreamKey) -> bool {
        let Some(send) = self.streams.send(key) else {
            return true;
        };
        if self.mp.is_some() {
            self.redundant(send)
        } else {
            send.priority.urgency() <= 2
        }
    }
}
