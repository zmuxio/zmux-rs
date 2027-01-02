//! What a snapshot reads of a session: nothing here changes the session,
//! sends, wakes or schedules, and the time of the snapshot is an argument.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::pipes::{Attachment, InPipe, OutLane, OutPipe, OutState, PipeHalf};
use super::reading::{EvidenceBinding, EvidenceKind, RTT_LIFE, Reading, after, flow_life};
use super::stats::{
    CapsuleDetails, DatagramDetails, JoinDetails, LaneState, PeerRequest, PipeDiagnostics,
    PipeLanes, PipeReceive, PipeRtt, PipeSend, PipeShapingStats, PipeStats, ReceiveLane, RttSource,
    SendLane, SendLimit, SessionDatagrams, SessionDiagnostics, SessionPipes, SessionReceive,
    SessionSend, SessionStats, SessionStreams, StreamReceive, StreamSend, StreamStats,
};
use super::stream::{SendPart, Stream};
use super::tier::Gate;
use super::{
    DeliveryLoad, HoldSource, InboundState, Lane, OutboundState, PipeId, SessionCore, State,
    StreamKey,
};
use crate::proto::frame::{DatagramChannelKind, Dir};

/// How long loss and what the peer reported stay evidence where no session
/// controller says so.
const QUALITY_WINDOW: Duration = Duration::from_secs(60);

/// What the host adds to the readings of a pipe: what they are evidence of,
/// per direction, and how long loss and peer reports stay evidence.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PipeLinks<'a> {
    pub(crate) send: Option<&'a Arc<EvidenceBinding>>,
    pub(crate) receive: Option<&'a Arc<EvidenceBinding>>,
    pub(crate) window: Duration,
}

impl Default for PipeLinks<'_> {
    fn default() -> Self {
        Self {
            send: None,
            receive: None,
            window: QUALITY_WINDOW,
        }
    }
}

impl DeliveryLoad {
    fn limit(self) -> Option<SendLimit> {
        match self {
            Self::ApplicationLimited => Some(SendLimit::NoData),
            Self::CreditLimited => Some(SendLimit::Window),
            Self::LocallyLimited => Some(SendLimit::Local),
            Self::Backlogged => Some(SendLimit::None),
            Self::Unknown => None,
        }
    }
}

/// What limited a transfer, as the reading `speed` of it.
pub(super) fn limit_reading(speed: &Reading<u64>, load: DeliveryLoad) -> Reading<SendLimit> {
    load.limit()
        .map(|limit| speed.clone().map(|_| limit))
        .unwrap_or_default()
}

impl PipeStats {
    /// The last state of a pipe that no longer exists.
    pub(crate) fn keep(mut self) -> Self {
        let rtt = &mut self.rtt;
        for r in [&mut rtt.smoothed, &mut rtt.latest, &mut rtt.base] {
            r.unbind();
        }
        if let Some(send) = &mut self.send {
            send.throughput.unbind();
            send.limit.unbind();
            send.loss.unbind();
        }
        if let Some(receive) = &mut self.receive {
            receive.throughput.unbind();
            receive.extra_delay.unbind();
            receive.loss.unbind();
            receive.peer_limit.unbind();
            receive.peer_throughput.unbind();
        }
        self
    }
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl super::mpath::PipeLast {
    /// What is left to say of a pipe whose last state nobody kept.
    pub(crate) fn forgotten(pipe: PipeId, at: Instant) -> Self {
        let ended_at = Some(at);
        Self {
            stats: PipeStats {
                at,
                pipe,
                member: None,
                label: None,
                carrier: None,
                variant: None,
                record_mode: None,
                generation: 0,
                started_at: at,
                ended_at,
                last_traffic_at: None,
                joined_locally: false,
                peer_attached: false,
                held_by: HoldSource::default(),
                revalidating: false,
                failure: None,
                rtt: PipeRtt::default(),
                send: None,
                receive: None,
                health: super::PipeHealth::default(),
            },
            lanes: PipeLanes {
                at,
                ended_at,
                send: Vec::new(),
                receive: Vec::new(),
                refused: 0,
            },
            diagnostics: PipeDiagnostics {
                at,
                pipe,
                ended_at,
                fate_group: 0,
                epoch: None,
                replace_by: None,
                replaced_by: None,
                probation_until: None,
                hold_settled: false,
                priority_source: super::SettingSource::Default,
                standby_source: super::SettingSource::Default,
                peer_request: None,
                priority_requested: 0,
                request_seq: 0,
                tier_saturated: false,
                rtt_source: None,
                one_way_delay: Reading::default(),
                ack_due_at: None,
                fails_at: None,
                stall_count: 0,
                stall_time: Duration::ZERO,
                last_suspect_at: None,
                suspect_count: 0,
                pings_sent: 0,
                pings_answered: 0,
                records_sent: 0,
                records_received: 0,
                bytes_reinjected: 0,
                bytes_opportunistic: 0,
                bytes_redundant: 0,
                bytes_duplicate: 0,
                bytes_unacked_at_failure: Reading::default(),
                records_lost: Reading::default(),
                datagrams_in_records: None,
                datagrams_native: None,
            },
            shaping: PipeShapingStats {
                at,
                ended_at,
                injections: super::shaping::InjectionStats::default(),
                record_splits: 0,
                record_splits_rejected: 0,
                accounts: Vec::new(),
                local_accounts: Vec::new(),
                bytes_clipped: 0,
            },
        }
    }
}

/// The moment of a snapshot and, for a pipe being given up, that it ends now.
#[derive(Debug, Clone, Copy)]
pub(super) struct Moment {
    now: Instant,
    ended: Option<Instant>,
    /// The time itself, which goes on after the end.
    #[cfg_attr(
        not(all(any(feature = "tokio", feature = "blocking"), not(loom))),
        allow(dead_code)
    )]
    clock: Instant,
}

impl SessionCore {
    /// When the session ended.
    pub fn ended_at(&self) -> Option<Instant> {
        self.ended_at.as_deref().copied()
    }

    /// The moment a snapshot taken at `now` shows: once the session has
    /// ended, its end.
    pub(crate) fn snapshot_time(&self, now: Instant) -> Instant {
        self.ended_at().unwrap_or(now)
    }

    fn moment(&self, now: Instant) -> Moment {
        Moment {
            now: self.snapshot_time(now),
            ended: self.ended_at(),
            clock: now,
        }
    }

    // ---- streams ---------------------------------------------------------------

    /// The state of a stream; `None` once the core no longer holds it.
    pub fn stream_stats(&self, key: StreamKey) -> Option<StreamStats> {
        let at = self.snapshot_time(self.now);
        if let Some(e) = self.streams.ended(key) {
            return Some(StreamStats { at, ..e.stats() });
        }
        let s = self.streams.get(key)?;
        let d = s.datagram_counts();
        let send = s.send.as_ref().map(|send| {
            let m = send.mp();
            let first = send.offset.saturating_sub(send.base);
            let over = send.state.is_terminal();
            StreamSend {
                bytes_unsent: if over { 0 } else { send.buf.len() },
                window_remaining: self.window_remaining(key, s, send),
                bytes_retained: if over { 0 } else { send.unacked_payload() },
                bytes_written: send.written,
                bytes_sent: first + m.resent,
                // Without multipath what reached the carrier is delivered.
                bytes_acked: if self.retains() {
                    let floor = m.buf_floor.max(send.base);
                    floor - send.base + m.acked.covered(floor, u64::MAX)
                } else {
                    first
                },
                datagrams_sent: d.sent,
                datagram_bytes_sent: d.bytes_sent,
                pipe: m.bound.map(PipeId),
            }
        });
        let receive = s.recv.as_ref().map(|r| StreamReceive {
            bytes_unread: r.buf.len() as u64,
            window: r.window,
            bytes_read: r.app_read,
            bytes_received: match r.preamble_size() {
                Some(base) => r.arrived_from(base),
                // Nothing counts before a peer stream's preamble.
                None if self.features.preamble && !s.local => 0,
                None => r.arrived_from(0),
            },
            datagrams_received: d.received,
            datagram_bytes_read: d.bytes_received,
            datagrams_dropped: d.dropped_recv,
        });
        Some(StreamStats { at, send, receive })
    }

    /// The payload the peer still accepts on a stream, 0 when nothing can
    /// follow.
    fn window_remaining(&self, key: StreamKey, stream: &Stream, send: &SendPart) -> u64 {
        let Some(peer) = self.send_tp().filter(|_| {
            (self.peer_ready() || self.early_open())
                && self.state < State::Closing
                && !send.fin_sent
                && !send.state.is_terminal()
                && send.cold().reset.is_none()
        }) else {
            return 0;
        };
        if stream.id.is_none() {
            let window = match stream.dir {
                Dir::Bidi => peer.window_bidi_remote,
                Dir::Uni => peer.window_uni,
            };
            return window.saturating_sub(self.preamble_len(key) as u64);
        }
        send.max_data.saturating_sub(send.offset.max(send.base))
    }

    // ---- pipes -----------------------------------------------------------------

    /// The pipes, each as [`SessionCore::pipe_stats`] shows it.
    pub fn pipes(&self) -> Vec<PipeStats> {
        let gate = self.path_gate();
        self.listed_pipes()
            .map(|a| self.read_pipe(a, gate, self.moment(self.now), &PipeLinks::default()))
            .collect()
    }

    /// The pipes of [`SessionCore::pipes`], in its order.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn listed_ids(&self) -> impl Iterator<Item = PipeId> {
        self.listed_pipes().map(|a| PipeId(a.id()))
    }

    /// Whether an answer to a ping can still arrive for `pipe`.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn pipe_answers(&self, pipe: PipeId) -> bool {
        self.out_ref(pipe.0)
            .is_some_and(|o| o.state() != OutState::Failed)
    }

    /// The state of one pipe; `None` when unknown.
    pub fn pipe_stats(&self, pipe: PipeId) -> Option<PipeStats> {
        self.pipe_stats_at(pipe, self.now, &PipeLinks::default())
    }

    pub(crate) fn pipe_stats_at(
        &self,
        pipe: PipeId,
        now: Instant,
        links: &PipeLinks<'_>,
    ) -> Option<PipeStats> {
        let a = self.known_pipe(pipe)?;
        Some(self.read_pipe(a, self.path_gate(), self.moment(now), links))
    }

    fn known_pipe(&self, pipe: PipeId) -> Option<&Attachment> {
        self.att(pipe.0).filter(|a| !a.unattached())
    }

    /// The states of both directions. The end of the pipe or of the session
    /// ends what had not ended by itself.
    fn direction_states(
        a: &Attachment,
        ended: bool,
    ) -> (Option<OutboundState>, Option<InboundState>) {
        let send = a.out().map(|o| match o.public_state() {
            OutboundState::Failed => OutboundState::Failed,
            _ if ended => OutboundState::Closed,
            state => state,
        });
        let receive = a.inp().map(|i| {
            if ended {
                InboundState::Ended
            } else {
                i.state().public()
            }
        });
        (send, receive)
    }

    fn read_pipe(
        &self,
        a: &Attachment,
        gate: Option<Gate>,
        at: Moment,
        links: &PipeLinks<'_>,
    ) -> PipeStats {
        let id = PipeId(a.id());
        let health = self.pipe_health(id).unwrap_or_default();
        let quality = a.out().and_then(OutPipe::quality);
        let established = self.was_established();
        let (send, receive) = Self::direction_states(a, at.ended.is_some());
        let peer_attached = self.pipe_serves(id);
        PipeStats {
            at: at.now,
            pipe: id,
            member: self.member_for_pipe(id),
            label: a.label().cloned(),
            carrier: a.carrier(),
            variant: a.variant().cloned(),
            record_mode: self.pipe_record_mode(id),
            generation: a.path_generation(),
            started_at: self.pipe_started(a),
            ended_at: at.ended,
            last_traffic_at: a.traffic_at(),
            joined_locally: established && a.joiner_local(),
            peer_attached,
            held_by: HoldSource::of(a.tier().hold_sources()),
            revalidating: quality.is_some_and(|q| q.revalidating),
            failure: a.failure(),
            rtt: a
                .out()
                .map(|o| self.read_rtt(a, o, &health, at.now, links))
                .unwrap_or_default(),
            send: a.out().zip(send).map(|(o, state)| PipeSend {
                ready: peer_attached
                    && state != OutboundState::Joining
                    && !state.is_terminal()
                    && o.is_live(),
                on_probation: quality.is_some_and(|q| q.in_probation),
                accepts_new_data: at.ended.is_none()
                    && self.is_established()
                    && match gate {
                        Some(gate) => gate.admits(a),
                        None => o.is_live(),
                    },
                ..self.read_send(a, o, state, &health, at, links)
            }),
            receive: a.inp().zip(receive).map(|(i, state)| PipeReceive {
                ready: peer_attached && state == InboundState::Open,
                ..self.read_receive(a, i, state, at.now, links)
            }),
            health,
        }
    }

    /// Since when a pipe is in use.
    fn pipe_started(&self, a: &Attachment) -> Instant {
        let opened = a.inp().map(InPipe::opened_at);
        if self.mp.is_none() {
            return self.established_at.or(opened).unwrap_or(self.clock_epoch);
        }
        a.out()
            .and_then(OutPipe::quality)
            .and_then(|q| q.joined_at)
            .into_iter()
            .chain(opened)
            .min()
            .unwrap_or(self.clock_epoch)
    }

    /// `value` of the pipe's estimates, which its acknowledgements gave.
    fn acked_rtt(&self, o: &OutPipe, value: Option<Duration>, now: Instant) -> Reading<Duration> {
        let est = o.est();
        match (est.last_sample, value) {
            (Some(at), Some(value)) if est.sampled && self.acknowledged() => {
                Reading::new(value, at, after(at, rtt_life(est)), Duration::ZERO, now)
            }
            _ => Reading::default(),
        }
    }

    /// The last answered ping, for the only pipe of a session without
    /// acknowledgements.
    fn pinged_rtt(&self, a: &Attachment, now: Instant) -> Reading<Duration> {
        match (self.ping.latest, self.ping.latest_at) {
            (Some(rtt), Some(at)) if self.mp.is_none() && self.ping.pipe == a.id() => {
                Reading::new(rtt, at, after(at, RTT_LIFE), Duration::ZERO, now)
            }
            _ => Reading::default(),
        }
    }

    /// What the connection of pipe `a` lost lately.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn read_loss(
        &self,
        a: &Attachment,
        health: &super::PipeHealth,
        at: Moment,
        links: &PipeLinks<'_>,
    ) -> Reading<super::Loss> {
        let clock = &self.config.runtime.clock_domain;
        let Some(view) = a
            .counters()
            .and_then(|counters| counters.cache.upgrade())
            .and_then(|cache| cache.projected(clock, at.clock, at.now))
        else {
            return Reading::default();
        };
        let mut loss = view.loss;
        let Some(end) = loss.at().filter(|&end| end <= at.now) else {
            return Reading::default();
        };
        let since = end.checked_sub(loss.interval());
        // Packets lost on the way the connection took before tell nothing.
        if a.path_changed_at()
            .is_some_and(|changed| since < Some(changed))
        {
            return Reading::default();
        }
        loss = loss.proving_until(after(end, links.window));
        if health
            .send
            .stable_since
            .is_some_and(|stable| since >= Some(stable))
        {
            let (version, generation) = view.evidence;
            loss.bind(links.send, EvidenceKind::Loss, version, generation);
        }
        loss
    }

    #[cfg(not(all(any(feature = "tokio", feature = "blocking"), not(loom))))]
    #[expect(clippy::unused_self, reason = "only a driver samples connections")]
    fn read_loss(
        &self,
        _: &Attachment,
        _: &super::PipeHealth,
        _: Moment,
        _: &PipeLinks<'_>,
    ) -> Reading<super::Loss> {
        Reading::default()
    }

    /// Adds the latest sample of every connection under the pipes, each once.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn carrier_samples(&self, now: Instant, samples: &mut Vec<super::CarrierSample>) {
        let at = self.moment(now);
        let clock = &self.config.runtime.clock_domain;
        for a in self.listed_pipes() {
            let view = a
                .counters()
                .and_then(|counters| counters.cache.upgrade())
                .and_then(|cache| cache.projected(clock, at.clock, at.now));
            let Some(mut sample) = view.map(|view| view.sample) else {
                continue;
            };
            sample.min_rtt = self.carrier_min_rtt(a, at.now);
            match samples
                .iter_mut()
                .find(|s| s.carrier_id == sample.carrier_id)
            {
                Some(listed) if listed.min_rtt.at().is_none() => listed.min_rtt = sample.min_rtt,
                Some(_) => {}
                None => samples.push(sample),
            }
        }
    }

    /// What the readings of one direction of `pipe` are evidence of, under the
    /// control `control` of `session`.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn evidence_binding(
        &self,
        (session, control): (crate::SessionId, u64),
        pipe: PipeId,
        direction: PipeHalf,
    ) -> Option<EvidenceBinding> {
        let a = self.known_pipe(pipe)?;
        let health = self.pipe_health(pipe)?;
        let service = match direction {
            // Only a direction that serves has something to say.
            PipeHalf::Outbound => Some(health.send.generation).filter(|&g| g != 0)?,
            PipeHalf::Inbound => a.inp().map(|_| health.receive.generation)?,
        };
        Some(EvidenceBinding {
            session,
            control,
            member: self.member_for_pipe(pipe)?,
            pipe,
            direction,
            path: a.path_generation(),
            service,
        })
    }

    /// Since when `pipe` is in use.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn pipe_started_at(&self, pipe: PipeId) -> Option<Instant> {
        self.known_pipe(pipe).map(|a| self.pipe_started(a))
    }

    /// [`PipeRtt::smoothed`] of `pipe`.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn pipe_rtt(&self, pipe: PipeId, now: Instant) -> Reading<Duration> {
        self.known_pipe(pipe)
            .map(|a| self.smoothed_rtt(a, now))
            .unwrap_or_default()
    }

    /// Whether the facts that `reference` stands for still hold, as far as
    /// the session itself knows them.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn evidence_stands(&self, reference: &super::QualityReference) -> bool {
        let b = reference.binding();
        let (Some(a), Some(health)) = (self.known_pipe(b.pipe), self.pipe_health(b.pipe)) else {
            return false;
        };
        let service = match b.direction {
            PipeHalf::Outbound => health.send.generation,
            PipeHalf::Inbound => health.receive.generation,
        };
        if self.member_for_pipe(b.pipe) != Some(b.member)
            || a.path_generation() != b.path
            || service != b.service
        {
            return false;
        }
        let (version, detail) = reference.measurement();
        match (b.direction, reference.kind()) {
            (PipeHalf::Outbound, EvidenceKind::Throughput | EvidenceKind::Limit) => {
                a.out().is_some_and(|o| {
                    o.est().delivered.is_some() && o.est().delivery_version == version
                })
            }
            (PipeHalf::Outbound, EvidenceKind::Loss) => a
                .counters()
                .and_then(|counters| counters.cache.upgrade())
                .is_some_and(|cache| cache.loss_stands((version, detail))),
            (PipeHalf::Inbound, EvidenceKind::Loss) => self.known_pipe(PipeId(detail)).is_some(),
            (PipeHalf::Inbound, EvidenceKind::ExtraDelay) => {
                self.lane_timing_stands(b.pipe.0, detail, version)
            }
            _ => true,
        }
    }

    /// [`PipeRtt::smoothed`] of pipe `a`.
    pub(super) fn smoothed_rtt(&self, a: &Attachment, now: Instant) -> Reading<Duration> {
        let acked = a
            .out()
            .map(|o| self.acked_rtt(o, Some(o.est().srtt), now))
            .unwrap_or_default();
        if acked.at().is_some() {
            acked
        } else {
            self.pinged_rtt(a, now)
        }
    }

    /// [`PipeRtt::variation`] of a pipe that sends.
    pub(super) fn rtt_variation(&self, o: &OutPipe, now: Instant) -> Reading<Duration> {
        self.acked_rtt(o, Some(o.est().rttvar), now)
    }

    /// [`PipeSend::capacity`] of a pipe that sends.
    pub(super) fn capacity_of(&self, o: &OutPipe, now: Instant) -> Reading<u64> {
        if self.acknowledged() {
            o.est().capacity(now)
        } else {
            Reading::default()
        }
    }

    fn read_rtt(
        &self,
        a: &Attachment,
        o: &OutPipe,
        health: &super::PipeHealth,
        now: Instant,
        links: &PipeLinks<'_>,
    ) -> PipeRtt {
        let est = o.est();
        let mut rtt = PipeRtt {
            smoothed: self.acked_rtt(o, Some(est.srtt), now),
            latest: self.acked_rtt(o, est.latest, now),
            base: a.base_rtt(now),
            variation: self.acked_rtt(o, Some(est.rttvar), now),
        };
        #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
        if let Some((at, value, life)) = est.fixture.as_ref().and_then(|f| f.fixture_baseline_rtt) {
            rtt.base = Reading::new(value, at, after(at, life), Duration::ZERO, now);
        }
        if rtt.smoothed.at().is_none() {
            rtt.smoothed = self.pinged_rtt(a, now);
            rtt.latest = rtt.smoothed.clone();
            return rtt;
        }
        // What was measured before the direction last stopped working does not
        // speak for it as it is now.
        let current = |r: &Reading<Duration>| r.at() >= health.send.stable_since;
        for (reading, kind) in [
            (&mut rtt.smoothed, EvidenceKind::Rtt),
            (&mut rtt.latest, EvidenceKind::Rtt),
            (&mut rtt.base, EvidenceKind::BaseRtt),
        ] {
            if current(reading) {
                reading.bind(links.send, kind, 0, 0);
            }
        }
        rtt
    }

    fn read_send(
        &self,
        a: &Attachment,
        o: &OutPipe,
        state: OutboundState,
        health: &super::PipeHealth,
        at: Moment,
        links: &PipeLinks<'_>,
    ) -> PipeSend {
        let now = at.now;
        let est = o.est();
        let bytes_sent = o.bytes_written();
        let acked = self.acknowledged();
        let count = |n| {
            if acked {
                Reading::momentary(n, now).bytes()
            } else {
                Reading::default()
            }
        };
        let (mut throughput, mut limit) = Default::default();
        if let Some(d) = est.ack_delivery().filter(|_| acked) {
            let until = after(d.end, flow_life(d.interval));
            throughput = Reading::new(d.bytes_per_second, d.end, until, d.interval, now)
                .rate()
                .proving_until(after(d.end, d.valid_for));
            limit = limit_reading(&throughput, d.load);
            if health
                .send
                .stable_since
                .is_some_and(|since| d.start >= since)
            {
                throughput.bind(
                    links.send,
                    EvidenceKind::Throughput,
                    est.delivery_version,
                    0,
                );
                limit.bind(links.send, EvidenceKind::Limit, est.delivery_version, 0);
            }
        }
        let capacity = if acked {
            est.capacity(now)
        } else {
            Reading::default()
        };
        let bytes_queued = o.unsent_reading(None, now);
        let queue_delay = match (bytes_queued.get(), capacity.get()) {
            // Whatever the capacity is.
            (Some(0), _) => bytes_queued.clone().map(|_| Duration::ZERO),
            (Some(queued), Some(rate)) => {
                capacity_time(&bytes_queued, &capacity, queued, rate, now)
            }
            _ => Reading::default(),
        };
        let (priority, _) = a.tier().send_priority();
        PipeSend {
            state,
            ready: false,
            live: !state.is_terminal() && o.is_live(),
            accepts_new_data: false,
            writable: at.ended.is_none() && self.is_established() && o.stream_open(),
            rate_limited: o.limiter_held() || self.shape_holds(a.id(), now),
            standby: a.standby(),
            on_probation: false,
            priority,
            weight: a.tier().weight(),
            carrier_id: a.carrier_id().cloned(),
            capacity,
            throughput,
            limit,
            queue_delay,
            loss: self.read_loss(a, health, at, links),
            bytes_queued,
            bytes_in_flight: count(o.in_flight()),
            bytes_acked: count(o.acked().min(bytes_sent)),
            last_ack_at: (acked && o.acked() != 0).then(|| o.last_advance()),
            bytes_sent,
            datagram_bytes_sent: a.datagram_bytes(PipeHalf::Outbound),
        }
    }

    fn read_receive(
        &self,
        a: &Attachment,
        i: &InPipe,
        state: InboundState,
        now: Instant,
        links: &PipeLinks<'_>,
    ) -> PipeReceive {
        let mut throughput = a.arrival(now);
        throughput.bind(links.receive, EvidenceKind::Throughput, 0, 0);
        let peer = self.peer_readings(a, now, links);
        PipeReceive {
            state,
            ready: false,
            live: !state.is_terminal(),
            standby_requested: a.tier().receive_standby(),
            carrier_id: a.carrier_id().cloned(),
            throughput,
            extra_delay: peer.extra_delay,
            loss: peer.loss,
            peer_limit: peer.limit,
            peer_throughput: peer.throughput,
            bytes_received: i.bytes_received(),
            datagram_bytes_received: a.datagram_bytes(PipeHalf::Inbound),
            last_received_at: (i.records() > 0).then(|| i.last_record()),
        }
    }

    /// The lanes of a pipe; `None` when unknown.
    pub fn pipe_lanes(&self, pipe: PipeId) -> Option<PipeLanes> {
        self.pipe_lanes_at(pipe, self.now)
    }

    pub(crate) fn pipe_lanes_at(&self, pipe: PipeId, now: Instant) -> Option<PipeLanes> {
        Some(self.read_lanes(self.known_pipe(pipe)?, self.moment(now)))
    }

    fn read_lanes(&self, a: &Attachment, at: Moment) -> PipeLanes {
        let (send, receive) = Self::direction_states(a, at.ended.is_some());
        let mut lanes = PipeLanes {
            at: at.now,
            ended_at: at.ended,
            send: Vec::new(),
            receive: Vec::new(),
            refused: 0,
        };
        if let Some((o, state)) = a.out().zip(send) {
            let more = o.lanes();
            lanes.refused = more.map_or(0, super::pipes::OutLanes::refused);
            lanes.send.push(self.read_lane(o, state, 0, None, at));
            for (n, lane) in more.into_iter().flat_map(super::pipes::OutLanes::iter) {
                let done = lane.writes_ended() && o.acked_on(n) >= o.sent_on(n);
                if !(done || lane.was_refused()) {
                    lanes.send.push(self.read_lane(o, state, n, Some(lane), at));
                }
            }
        }
        if let Some((i, state)) = a.inp().zip(receive) {
            lanes
                .receive
                .extend(i.open_lanes().map(|(n, first, position)| ReceiveLane {
                    lane: Lane(n),
                    state: if state == InboundState::Joining || first && state == InboundState::Open
                    {
                        LaneState::Opening
                    } else if state == InboundState::Ended || n == 0 && i.zero_ended() {
                        LaneState::Closing
                    } else {
                        LaneState::Open
                    },
                    bytes_received: position,
                }));
        }
        lanes
    }

    fn read_lane(
        &self,
        o: &OutPipe,
        pipe: OutboundState,
        n: u64,
        lane: Option<&OutLane>,
        at: Moment,
    ) -> SendLane {
        let shut = lane.map_or_else(|| o.lane_zero_ended(), OutLane::writes_ended);
        let opening = lane.map_or(pipe == OutboundState::Joining, |l| !l.confirmed());
        let state = if opening {
            LaneState::Opening
        } else if shut || !matches!(pipe, OutboundState::Active | OutboundState::Suspect) {
            LaneState::Closing
        } else {
            LaneState::Open
        };
        let open = lane.map_or_else(|| o.open() && o.write_idle(), OutLane::open);
        let bytes_sent = o.sent_on(n);
        let count = |n| Reading::momentary(n, at.now);
        let more = o.lanes();
        SendLane {
            lane: Lane(n),
            state,
            writable: at.ended.is_none()
                && self.is_established()
                && state != LaneState::Opening
                && !shut
                && pipe != OutboundState::Failed
                && !o.limiter_held()
                && open,
            bytes_sent,
            bytes_acked: if self.acknowledged() {
                count(o.acked_on(n).min(bytes_sent)).bytes()
            } else {
                Reading::default()
            },
            bytes_queued: o.unsent_reading(Some(n), at.now),
            streams_unacked: more
                .filter(|lanes| lanes.opened() > 0)
                .map(|lanes| count(lanes.bound_on(n) as u64))
                .unwrap_or_default(),
        }
    }

    /// The history and the settings of a pipe; `None` when unknown.
    pub fn pipe_diagnostics(&self, pipe: PipeId) -> Option<PipeDiagnostics> {
        self.pipe_diagnostics_at(pipe, self.now, QUALITY_WINDOW)
    }

    /// Datagram feedback counts for `window`.
    pub(crate) fn pipe_diagnostics_at(
        &self,
        pipe: PipeId,
        now: Instant,
        window: Duration,
    ) -> Option<PipeDiagnostics> {
        Some(self.read_diagnostics(self.known_pipe(pipe)?, self.moment(now), window))
    }

    fn read_diagnostics(&self, a: &Attachment, at: Moment, window: Duration) -> PipeDiagnostics {
        let now = at.now;
        let id = PipeId(a.id());
        let (o, i, tier) = (a.out(), a.inp(), a.tier());
        let q = o.and_then(OutPipe::quality).unwrap_or_default();
        let acked = o.filter(|_| self.acknowledged());
        let smoothed = o.map(|o| self.acked_rtt(o, Some(o.est().srtt), now));
        let acks = smoothed.as_ref().is_some_and(|r| r.at().is_some());
        let pings = !acks && o.is_some() && self.pinged_rtt(a, now).at().is_some();
        let failed = acked.filter(|o| o.state() == OutState::Failed);
        let count = |n| Reading::momentary(n, now);
        let (live, clocks) = match o {
            Some(o) if at.ended.is_none() && self.mp.is_some() => (true, self.stall_clocks(a, o)),
            _ => (false, (None, None)),
        };
        let stalls = o.map(|o| self.stalls(a, o, now)).unwrap_or_default();
        let feedback = |kind| self.datagram_feedback_at(id, kind, now, window);
        PipeDiagnostics {
            at: now,
            pipe: id,
            ended_at: at.ended,
            fate_group: a.fate_group(),
            epoch: self.pipe_epoch(a.id()),
            replace_by: self.pipe_replace_by(a.id()),
            replaced_by: a.replaced_by().map(PipeId),
            probation_until: self.probation_end(a),
            hold_settled: tier.hold_sources().0 && a.hold_settle().settled,
            priority_source: tier.send_priority().1,
            standby_source: tier.standby().1,
            peer_request: tier
                .peer_request()
                .map(|(standby, priority)| PeerRequest { priority, standby }),
            priority_requested: tier.receive_priority(),
            request_seq: tier.seq(),
            tier_saturated: live && self.tier_saturated(a),
            rtt_source: match (acks, pings) {
                (true, _) => Some(RttSource::Acks),
                (_, true) => Some(RttSource::Pings),
                _ => None,
            },
            one_way_delay: match (o, smoothed) {
                (Some(o), Some(smoothed)) => smoothed.map(|_| self.owd(o)),
                _ => Reading::default(),
            },
            ack_due_at: clocks.0,
            fails_at: clocks.1,
            stall_count: stalls.count,
            stall_time: stalls.time,
            last_suspect_at: o.and_then(OutPipe::suspected_at),
            suspect_count: q.suspect_count,
            pings_sent: q.pings_sent,
            pings_answered: q.pings_answered,
            records_sent: o.map_or(0, OutPipe::records),
            records_received: i.map_or(0, InPipe::records),
            bytes_reinjected: q.bytes_reinjected,
            bytes_opportunistic: q.bytes_opportunistic,
            bytes_redundant: q.bytes_redundant,
            bytes_duplicate: i.map_or(0, InPipe::dup_bytes),
            bytes_unacked_at_failure: failed.map(|o| count(o.lost()).bytes()).unwrap_or_default(),
            records_lost: failed
                .map(|o| {
                    let (lost, sent) = (u128::from(o.lost()), u128::from(o.bytes_written()));
                    let records = lost * u128::from(o.records());
                    count(u64::try_from(records.div_ceil(sent.max(1))).unwrap_or(u64::MAX))
                })
                .unwrap_or_default(),
            datagrams_in_records: feedback(DatagramChannelKind::Record),
            datagrams_native: feedback(DatagramChannelKind::Native),
        }
    }

    /// What shaping did on a pipe; `None` when unknown.
    pub fn pipe_shaping_stats(&self, pipe: PipeId) -> Option<PipeShapingStats> {
        self.pipe_shaping_stats_at(pipe, self.now)
    }

    pub(crate) fn pipe_shaping_stats_at(
        &self,
        pipe: PipeId,
        now: Instant,
    ) -> Option<PipeShapingStats> {
        Some(self.read_shaping(self.known_pipe(pipe)?, self.moment(now)))
    }

    fn read_shaping(&self, a: &Attachment, at: Moment) -> PipeShapingStats {
        let (record_splits, record_splits_rejected) = self.record_split_counts(a.id());
        let (accounts, local_accounts, bytes_clipped) = self.shape_account_stats(a.id());
        PipeShapingStats {
            at: at.now,
            ended_at: at.ended,
            injections: self.pipe_injection_counts(a.id()),
            record_splits,
            record_splits_rejected,
            accounts,
            local_accounts,
            bytes_clipped,
        }
    }

    /// The last state of a pipe that is being given up now.
    pub(super) fn last_reads(&self, a: &Attachment) -> Box<super::mpath::PipeLast> {
        let at = Moment {
            now: self.now,
            ended: Some(self.now),
            clock: self.now,
        };
        Box::new(super::mpath::PipeLast {
            stats: self.read_pipe(a, None, at, &PipeLinks::default()).keep(),
            lanes: self.read_lanes(a, at),
            diagnostics: self.read_diagnostics(a, at, QUALITY_WINDOW),
            shaping: self.read_shaping(a, at),
        })
    }

    /// The smallest round trip the operating system saw on the connection of
    /// pipe `a`.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn carrier_min_rtt(&self, a: &Attachment, now: Instant) -> Reading<Duration> {
        let carrier = if self.mp.is_none() {
            self.carrier_rtt.as_deref()
        } else {
            a.out().and_then(OutPipe::carrier_min)
        };
        carrier.map(|c| c.reading(now)).unwrap_or_default()
    }

    // ---- the session -----------------------------------------------------------

    /// The state of the session.
    pub fn stats(&self) -> SessionStats {
        self.stats_at(self.now)
    }

    pub(crate) fn stats_at(&self, now: Instant) -> SessionStats {
        let at = self.moment(now);
        let c = &self.stats;
        let app = self.meter.get();
        let d = &self.dgram().counters;
        let mp = self.mp.as_deref();
        let closed = self.state == State::Closed;
        SessionStats {
            at: at.now,
            ended_at: at.ended,
            carrier: None,
            drain_outcome: self.drain_outcome,
            unsent_bytes: self.goaway().discarded.unwrap_or(0),
            suspensions: mp.map_or(0, |mp| mp.counters.suspensions),
            suspended_time: mp.map_or(Duration::ZERO, |mp| {
                let waiting = mp
                    .suspension()
                    .since()
                    .map_or(Duration::ZERO, |t| at.now.saturating_duration_since(t));
                mp.counters.suspended_time + waiting
            }),
            send: SessionSend {
                bytes_written: app.bytes_written,
                bytes_sent: c.bytes_sent,
                ..if closed {
                    SessionSend::default()
                } else {
                    self.waiting_to_send()
                }
            },
            receive: SessionReceive {
                bytes_unread: self.streams.recv_flow().buffered,
                window: if closed {
                    0
                } else {
                    self.streams.recv_flow().window
                },
                bytes_read: app.bytes_read,
                bytes_received: c.bytes_received,
            },
            streams: SessionStreams {
                active: if closed { 0 } else { self.streams.len() as u64 },
                opened_locally: c.streams_opened_local,
                opened_by_peer: c.streams_opened_remote,
                open_waits: c.stream_credit_waits,
            },
            datagrams: SessionDatagrams {
                sent: d.sent,
                received: d.received,
                bytes_sent: app.datagram_bytes_sent,
                bytes_read: app.datagram_bytes_received,
                dropped_sending: self.dgram().stats.drops.total(),
                dropped_receiving: d.dropped_recv,
            },
            pipes: SessionPipes {
                active: if closed { 0 } else { self.active_pipes() },
                added: c.pipes_added,
                failed: mp.map_or(0, |mp| mp.counters.pipe_failures),
            },
        }
    }

    fn active_pipes(&self) -> u64 {
        self.atts
            .outs()
            .filter(|o| match &self.mp {
                Some(_) => o.state() == OutState::Active,
                None => self.is_established() && o.is_live(),
            })
            .count() as u64
    }

    /// The written bytes not sent yet, divided by what they wait for.
    fn waiting_to_send(&self) -> SessionSend {
        let flow = self.streams.send_flow();
        let mut s = SessionSend {
            bytes_unsent: flow.buffered,
            bytes_retained: self
                .mp
                .as_deref()
                .map_or(0, |mp| mp.retained() - mp.preamble_in_flight),
            ..SessionSend::default()
        };
        if !self.was_established() {
            return s;
        }
        let (stream, unopened) = self.streams.waiting();
        s.window_remaining = flow.room();
        s.bytes_blocked_by_stream_windows = stream;
        s.bytes_blocked_by_stream_limit = unopened;
        // The preambles queued ahead of the payload use the window as well.
        let free = s.window_remaining.saturating_sub(flow.preamble_unsent);
        s.bytes_blocked_by_session_window = flow
            .buffered
            .saturating_sub(stream + unopened)
            .saturating_sub(free);
        s
    }

    /// The history of the session and its parts.
    pub fn diagnostics(&self) -> SessionDiagnostics {
        self.diagnostics_at(self.now)
    }

    pub(crate) fn diagnostics_at(&self, now: Instant) -> SessionDiagnostics {
        let at = self.moment(now);
        let c = &self.stats;
        let none = super::MultipathCounters::default();
        let mp = self.mp.as_deref();
        let m = mp.map_or(&none, |mp| &mp.counters);
        let (scheduler_fallbacks, scheduler_answers) = mp.map_or((0, 0), |mp| mp.picks().counts());
        let d = &self.dgram().counters;
        let x = &self.dgram().stats;
        let copies = x.replica_degradation;
        SessionDiagnostics {
            at: at.now,
            ended_at: at.ended,
            records_sent: c.records_sent,
            records_received: c.records_received,
            reinjections: m.reinjections,
            bytes_reinjected: m.bytes_reinjected,
            bytes_opportunistic: m.bytes_opportunistic,
            bytes_redundant: m.bytes_redundant,
            bytes_duplicate: c.bytes_duplicate_received,
            slowdown_penalties: m.penalties,
            frames_on_held_pipes: m.held_arrivals,
            datagrams: DatagramDetails {
                sent_natively: d.sent_channel,
                received_natively: d.received_channel,
                send_drops: x.drops,
                receive_drops: x.receive_drops,
                dropped_by_receive_limiter: d.dropped_limit,
                dropped_for_memory: d.dropped_resource,
                refused_for_memory: d.resource_refusals,
                duplicates: x.duplicates_dropped,
                too_old: x.stale_dropped,
                copies_sent: x.record.replicas_accepted + x.native.replicas_accepted,
                copy_bytes_sent: x.record.replica_bytes_accepted + x.native.replica_bytes_accepted,
                copies_skipped_for_budget: copies.budget,
                // A copy the carrier refused or cancelled after its dispatch
                // was not delivered either.
                copies_skipped_for_path: copies.no_eligible_pipe
                    + copies.size
                    + copies.deadline
                    + copies.carrier_rejected
                    + copies.carrier_cancelled,
                copies_skipped_for_independence: copies.fate,
                copies_skipped: copies,
                in_records: x.record,
                native: x.native,
            },
            capsules: CapsuleDetails {
                sent: x.capsules_sent,
                bytes_sent: x.capsule_bytes_sent,
                drops: x.capsules_dropped_send,
            },
            joins: JoinDetails {
                failures_in_a_row: m.join_failures,
                refused: m.join_refusals,
                waited_for_keys: m.join_pending,
                not_authentic: c.join_auth_failures,
                replayed: m.join_replays,
                frames_dropped: m.join_batch_dropped,
            },
            memory: self.memory_stats(),
            scheduler_answers,
            scheduler_fallbacks,
            quality_reports_discarded: self
                .peer_quality
                .as_deref()
                .map_or(0, super::peer_quality::PeerQuality::discards),
            no_effect_budget: self.budget.tokens(),
            first_flight_timeouts: c.first_flight_timeouts,
            log_lines_dropped: 0,
        }
    }
}

/// How long a round trip of `est` holds.
fn rtt_life(est: &super::path_state::PathState) -> Duration {
    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    if let Some(life) = est.fixture.as_ref().and_then(|f| f.fixture_rtt_validity) {
        return life;
    }
    let _ = est;
    RTT_LIFE
}

/// The time `queued` bytes take at `rate`, as old as the older reading.
fn capacity_time(
    queue: &Reading<u64>,
    capacity: &Reading<u64>,
    queued: u64,
    rate: u64,
    now: Instant,
) -> Reading<Duration> {
    let nanos = u128::from(queued) * 1_000_000_000 / u128::from(rate.max(1));
    let time = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
    let (at, until) = (
        queue.at().min(capacity.at()).unwrap_or(now),
        queue
            .valid_until()
            .min(capacity.valid_until())
            .unwrap_or(now),
    );
    Reading::new(time, at, until, Duration::ZERO, now)
}

#[cfg(test)]
mod tests {
    use super::super::sched::tests::{FAST, two_pipes};
    use super::super::{Config, Role, Scheduler};
    use super::*;
    use crate::proto::record::Framing;

    const MS: Duration = Duration::from_millis(1);

    fn send(core: &SessionCore, pipe: u64) -> PipeSend {
        core.pipe_stats(PipeId(pipe)).unwrap().send.unwrap()
    }

    /// A rate and what held it back are current only while data moves.
    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    #[test]
    fn a_delivery_rate_ends_with_the_data() {
        let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
        let end = a.now + 1000 * MS;
        a.fixture_ack_delivery(PipeId(2), a.now, 10_000, end);
        for (after, current) in [
            (Duration::ZERO, true),
            (1999 * MS, true),
            (2000 * MS, false),
        ] {
            a.now = end + after;
            let send = send(&a, 2);
            assert_eq!(send.throughput.get(), current.then_some(10_000));
            // No stream data was in it: what held it back is not known.
            assert_eq!(send.limit.get(), None);
            assert_eq!(send.throughput.last(), Some(10_000));
            assert_eq!(send.throughput.at(), Some(end));
        }
    }

    /// An empty queue takes no time, whatever the capacity is.
    #[test]
    fn the_queue_delay_needs_a_queue_and_a_rate() {
        let (mut a, _) = two_pipes(Scheduler::SpreadEta, None, 0);
        assert_eq!(send(&a, 2).queue_delay.at(), None);
        let now = a.now;
        a.set_pipe_unsent(PipeId(2), 0, now);
        assert_eq!(send(&a, 2).capacity.get(), None);
        assert_eq!(send(&a, 2).queue_delay.get(), Some(Duration::ZERO));
        a.set_pipe_unsent(PipeId(2), 1000, now);
        assert_eq!(send(&a, 2).queue_delay.get(), None);
    }

    /// The end of the session ends its pipes, with and without multipath.
    #[test]
    fn a_pipe_ends_with_the_session() {
        let now = Instant::now();
        let mut one = SessionCore::new(Config::default(), Role::Client, None, now).unwrap();
        one.attach_pipe(PipeId(0), Framing::ByteStream, now);
        let (two, _) = two_pipes(Scheduler::SpreadEta, None, 0);
        for mut core in [one, two] {
            assert_eq!(core.stats().ended_at, None);
            let now = core.now + MS;
            core.tick(now);
            core.closed_now();
            let stats = core.pipe_stats(PipeId(0)).unwrap();
            assert_eq!(core.stats().ended_at, Some(now));
            assert_eq!(stats.ended_at, Some(now));
            assert!(!stats.send.unwrap().live && !stats.receive.unwrap().live);
            assert!(!stats.health.can_carry());
        }
    }
}
