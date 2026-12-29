//! The outbound pipe of an attachment: its state machine, positions, the sample
//! state of the batches in flight, the retained frames, write progress, probes,
//! penalties, probation and the redundant copies queued for it.

use super::fifo::{FrameLog, Samples};
use crate::util::Reclaim;
use std::cell::Cell;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::lanes::{LaneTx, OutLane, OutLanes};
use super::probation::{History, Probation};
use super::{
    AckSample, Batch, Estimator, OutState, OutboundState, Revalidation, RttSample, SentFrame,
};
use crate::proto::record::Framing;
use crate::proto::session::Period;
use crate::proto::session::delivery::{Bubbles, Limits, Marks, Reached};
use crate::proto::session::estimator::initial_pto;
use crate::proto::session::limiter::{Held, Limiter};
use crate::proto::session::service::Service;
use crate::proto::session::stream::StreamKey;
use crate::util::{drain_time, f64_of, u64_sat};

/// A redundant copy queued for a pipe: the stream range of the frame it
/// copies, and whether that frame carried the FIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QueuedCopy {
    source: u64,
    key: StreamKey,
    off: u64,
    end: u64,
    fin: bool,
}

impl QueuedCopy {
    /// A copy of stream `key`'s bytes `off..end`, with the FIN when `fin`.
    pub(crate) fn new(source: u64, key: StreamKey, off: u64, end: u64, fin: bool) -> Self {
        Self {
            source,
            key,
            off,
            end,
            fin,
        }
    }

    pub(crate) fn source(&self) -> u64 {
        self.source
    }

    /// The stream.
    #[inline]
    pub(crate) fn key(&self) -> StreamKey {
        self.key
    }

    /// Where the bytes still to copy start.
    #[inline]
    pub(crate) fn off(&self) -> u64 {
        self.off
    }

    /// Where the copied range ends.
    #[inline]
    pub(crate) fn end(&self) -> u64 {
        self.end
    }

    /// The copied frame carried the FIN.
    #[inline]
    pub(crate) fn fin(&self) -> bool {
        self.fin
    }
}

/// What a batch starts with, taken when the batch is built.
#[derive(Debug, Clone, Copy)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent state flags, not a mode that an enum would encode"
)]
pub(crate) struct BatchStart {
    /// The joiner's first record after Proven.
    pub(crate) joined_first: bool,
    pub(crate) framing: Framing,
    /// `QX_TRANSPORT_PARAMETERS` is still to be written first.
    pub(crate) parameters: bool,
    /// The pipe is live.
    pub(crate) live: bool,
    /// `CONNECTION_CLOSE` was written on it.
    pub(crate) close_sent: bool,
    /// The write side is to be shut down with this batch.
    pub(crate) shutdown: bool,
}

/// The quality counters of an outbound pipe.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PipeQuality {
    pub(crate) joined_at: Option<Instant>,
    pub(crate) suspect_count: u64,
    pub(crate) in_probation: bool,
    pub(crate) revalidating: bool,
    pub(crate) bytes_reinjected: u64,
    pub(crate) bytes_opportunistic: u64,
    pub(crate) bytes_redundant: u64,
    pub(crate) pings_sent: u64,
    pub(crate) pings_answered: u64,
}

/// A write stall: a carrier takes no bytes while some wait for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WriteStall {
    pub(crate) from: Instant,
    /// The bytes of the write call in progress: they may take their time.
    pub(crate) bytes: u64,
}

/// What an advance of the acknowledged position brought.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Acked {
    /// The samples it gave.
    pub(crate) sample: AckSample,
    /// The opportunistic-reinjection penalty ended.
    pub(crate) unpenalized: bool,
    /// The revalidation's `PIPE_PING` was acknowledged.
    pub(crate) revalidated: bool,
    /// A record that carried an activity frame was acknowledged.
    pub(crate) activity: bool,
}

/// Delivery measured in the current outbound health generation.
#[derive(Debug, Default)]
struct DeliveryProof {
    sent_at_start: u64,
    rtt_at: Option<Instant>,
    advance: Option<(Instant, Duration)>,
    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    fixture_waiting: Option<Instant>,
}

/// What holds a pipe's writes back: the one write-progress input of a pipe, in
/// the state each driver style reports. The write-stall clock runs from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hold {
    /// A write call in progress (a blocking driver's): when it started, and
    /// its size.
    Call { start: Instant, bytes: u64 },
    /// The carrier refused bytes (a non-blocking driver's): when the call
    /// that found it full ended.
    Refused { end: Instant },
}

/// The outbound pipe of an attachment.
#[derive(Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent state flags, not a mode that an enum would encode"
)]
pub(crate) struct OutPipe {
    framing: Framing,
    state: OutState,
    /// `QX_TRANSPORT_PARAMETERS` written (bootstrap pipes; true elsewhere).
    tp_sent: bool,
    /// Held for the host's activation hook: no data, control or close is
    /// placed on it, and it writes nothing.
    active_held: bool,
    /// The largest record plaintext of the carrier, local.
    max_record: Option<usize>,
    close_sent: bool,
    /// Write side to be shut down with the next batch.
    shutdown: bool,
    /// The driver was told to shut down.
    shutdown_reported: bool,
    /// The carrier completed the requested graceful shutdown.
    shutdown_complete: bool,
    /// The state last reported in a `PipeState` event (`None` before the
    /// first): the event carries it, so that the transition is the core's.
    pub(crate) reported: Option<OutboundState>,
    /// The driver will not write any more (carrier closed).
    out_closed: bool,
    /// The driver was told to abort the carrier.
    abort_reported: bool,
    /// Bytes passed to the carrier (the send position).
    sent: u64,
    /// The largest acknowledged position.
    acked: u64,
    /// The last acknowledgement advance, or when the pipe became usable.
    last_advance: Instant,
    batches: Samples,
    // Earlier ack-eliciting record ends within multi-record writes.
    prefix_ends: Samples<u64, u64>,
    /// Positions up to which every batch is acknowledged or not
    /// ack-eliciting, respectively not watched: where the searches for the
    /// oldest unacknowledged ones resume, so that a run of batches without
    /// ack-eliciting frames (`PIPE_ACK` alone) is passed over once.
    eliciting_from: Cell<u64>,
    watched_from: Cell<u64>,
    est: Estimator,
    pub(in crate::proto::session) capacity_credited: bool,
    pub(in crate::proto::session) capacity_observer:
        Option<std::sync::Weak<dyn crate::proto::session::CapacityObserver>>,
    /// A write call in progress, or a carrier that refuses bytes.
    hold: Option<Hold>,
    /// Stream data waited when the hold began.
    held_with_data: bool,
    /// The carrier has a low-water mark (`TCP_NOTSENT_LOWAT)`: the carrier
    /// queue limiter does not pace it.
    low_water: bool,
    /// Bytes of the last batch handed to the carrier.
    last_batch: u64,
    /// Bytes of lane 0's batch that the carrier has not taken yet: the
    /// write calls in progress (part of the queue `Q_p`).
    writing: u64,
    // Bytes following the last reliable record in this batch. Compare with
    // the existing remaining-byte count only when the session ends.
    reliable_tail: u64,
    /// The carrier reports its unsent bytes (an optional capability).
    unsent_reported: bool,
    /// The position after the last ack-eliciting batch: what follows it
    /// (records of `PIPE_ACK` alone) the peer need not acknowledge.
    eliciting_end: u64,
    /// Carrier bytes not yet transmitted, as the adapter reports them.
    carrier_unsent: u64,
    /// A backlog-bound carrier holds a mark's worth unsent: the pipe waits
    /// for a re-check ([`SessionCore::pacing_room`]).
    gated: bool,
    /// The carrier's own RTT estimate, as the adapter reports it.
    carrier_rtt: Option<Duration>,
    /// Bumped whenever the pipe is seen as the bottleneck: it held the
    /// writes back (a call in progress, or a refusal) while stream data
    /// waited.
    bottleneck_epoch: u64,
    /// The pipe's last application-limited moments (a write opportunity
    /// that left it writable with nothing to send for it) in flight.
    bubbles: Bubbles,
    /// What the session noted of the batch about to be recorded.
    marks: Marks,
    /// The position after the last batch that carried what the limiter
    /// paces.
    paced_end: u64,
    /// Streams bound to this pipe that await stream credit.
    credit_held: u32,
    /// Records written so far.
    records: u64,
    /// The carrier queue limiter, which paces
    /// the pipe while its carrier has neither a low-water mark nor an
    /// unsent count. Allocated while the pipe is paced.
    limiter: Option<Box<Limiter>>,
    /// Multipath state of the pipe, allocated only in a multipath session.
    mp: Option<Box<OutMp>>,
    /// The carrier offers lanes: the adapter opens further streams of lane
    /// 0's connection.
    lanes_offered: bool,
    /// The lanes, allocated with the first one: without them the pipe is
    /// its lane 0, whose positions are the send order.
    lanes: Option<Box<OutLanes>>,
    /// The carrier's datagram channel, as the driver last reported it.
    channel: Option<Box<Channel>>,
    /// Bytes sent and not acknowledged when the pipe failed.
    lost: u64,
}

/// A pipe carrier's datagram channel as the core uses it to decide where a
/// DATAGRAM frame goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Channel {
    /// Routing prefix encoded into the carrier buffer.
    pub(crate) prefix: crate::proto::frame::channel::Prefix,
    /// Largest structurally supported channel datagram, including the pipe ID.
    pub(crate) capacity: usize,
    /// Current room, including the pipe ID.
    pub(crate) room: usize,
}

/// The multipath part of an outbound pipe.
#[derive(Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent state flags, not a mode that an enum would encode"
)]
struct OutMp {
    /// A DRAINING pipe that stalled.
    suspect_mark: bool,
    /// The join was confirmed (or needs no confirmation).
    confirmed: bool,
    usable_at: Instant,
    /// Retained frames: (end position of their record, frame).
    log: FrameLog,
    /// End positions of records that carried an activity frame.
    activity_ends: Samples<u64, u64>,
    /// Since when bytes wait for this pipe while its carrier refuses them.
    waiting_since: Option<Instant>,
    /// When the carrier's unsent count last decreased.
    unsent_progress: Instant,
    /// Loss processed through this position since the last recovery.
    reinjected_upto: u64,
    controls_upto: u64,
    /// When the last ack-eliciting byte was sent.
    last_eliciting: Option<Instant>,
    /// The current idle-probe wait is a bootstrap pipe's first, drawn from
    /// the whole interval: no `PIPE_PING` was sent on the pipe by either
    /// end. A joined pipe carried the joiner's `PIPE_PING`, so both of its
    /// ends draw as usual.
    boot_wait: bool,
    /// A `PIPE_PING` is owed since this time.
    ping_wanted: Option<Instant>,
    /// When the pipe entered DRAINING.
    drain_since: Option<Instant>,
    /// When the join was sent (handshake timeout of an unconfirmed pipe).
    joined_at: Instant,
    suspect_floor: Duration,
    dead_timeout: crate::DeadTimeout,
    /// The two above when the pipe last turned suspect.
    suspect_held: (Duration, crate::DeadTimeout),
    /// The pipe's own idle-probe interval and jitter (`None`: the
    /// session's), and the draw u of the current wait, k (1 - j u), made
    /// when the wait starts from the pipe's generator.
    probe_interval: Option<Period>,
    probe_jitter: Option<f64>,
    probe_rng: u64,
    probe_u: f64,
    /// `H_p` of the current wait, fixed when it is first measured after it
    /// started (in nanoseconds; `u64::MAX`: not yet), so that a
    /// guardrail's budget used up meanwhile does not move the deadline.
    /// Atomic only to be set from a shared borrow; the core is single-owner.
    probe_hold: crate::atomic::AtomicU64,
    /// No new stream data until the acknowledged position reaches this
    /// (opportunistic-reinjection penalty).
    penalty_until: Option<u64>,
    /// A new pipe reinjects at most one chunk until the first `PIPE_ACK` received
    /// after it became live, or this deadline (one smoothed RTT); and the bytes
    /// it reinjected meanwhile.
    reinject_hold: Option<Instant>,
    reinject_held: u64,
    /// The first record carries a complete `PIPE_ACK` snapshot.
    snapshot_first: bool,
    /// The joiner's first record after Proven is due.
    joined_first: bool,
    probation: Probation,
    /// The send position when the pipe last became SUSPECT: bytes up to
    /// it give no RTT or rate samples.
    suspect_pos: u64,
    /// Cumulative progress in this suspicion, even if the carrier was
    /// still completing a write when the acknowledgement arrived.
    recovery_acked: bool,
    /// The `spread-round-robin` current value of the session's policy.
    rr_current: f64,
    /// Quality counters.
    suspect_count: u64,
    pings_sent: u64,
    pings_answered: u64,
    bytes_reinjected: u64,
    bytes_opportunistic: u64,
    /// Redundant copies sent.
    bytes_redundant: u64,
    /// A `PIPE_PING` went into the current batch.
    ping_in_batch: bool,
    /// The `PIPE_PING` owed is that of a suspicion.
    suspect_ping: bool,
    /// The current batch carries it.
    probe_in_batch: bool,
    /// The send positions after the unacknowledged batches that carried
    /// a suspicion's `PIPE_PING`, in order: their RTT samples are taken
    /// despite a later suspicion when the path delivered them at its own
    /// pace. Suspicions alone add to it.
    probe_ends: Vec<u64>,
    /// The send time of the batch holding the last byte an advance
    /// acknowledged, and when that advance arrived: the pace of the path
    /// that a suspicion's `PIPE_PING` is checked against.
    prev_ack: Option<(Instant, Instant)>,
    /// Probes awaiting a cumulative acknowledgement or a same-pair return.
    probes: Vec<SentProbe>,
    probe_space: Option<crate::proto::memory::Reservation>,
    /// A `PIPE_PING` arrived on the attachment's inbound pipe: the `PIPE_ACK`
    /// that answers it also goes on this pipe.
    answer_ping: bool,
    /// Awaiting revalidation.
    revalidating: Option<Revalidation>,
    delivery_proof: DeliveryProof,
    /// How long the pipe takes for its bytes, and when the peer received
    /// the bytes of the last advance.
    service: Service,
    arrived_at: Instant,
    /// When peer data last arrived on the attachment.
    data_at: Option<Instant>,
    /// Redundant copies queued for the pipe's next write opportunity, and
    /// the bytes of new data still to be copied after an idle period.
    copies: VecDeque<QueuedCopy>,
    idle_copy: u64,
}

#[derive(Debug)]
struct SentProbe {
    lane: u64,
    end: u64,
    sequence: u64,
    acknowledged: bool,
}

/// The detection settings of a multipath outbound pipe: the `T_suspect`
/// floor, the dead timeout, its idle-probe interval and jitter (`None`:
/// the session's) and the seed of its idle-probe draws.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Detection {
    pub(crate) suspect_floor: Duration,
    pub(crate) dead_timeout: crate::DeadTimeout,
    pub(crate) probe_interval: Option<Period>,
    pub(crate) probe_jitter: Option<f64>,
    pub(crate) probe_seed: u64,
}

impl Detection {
    /// The settings of a pipe outside multipath (none is used).
    const NONE: Self = Self {
        suspect_floor: Duration::ZERO,
        dead_timeout: crate::DeadTimeout::Auto,
        probe_interval: None,
        probe_jitter: None,
        probe_seed: 0,
    };
}

/// The next value of a `SplitMix64` generator.
pub(crate) fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

impl OutMp {
    fn new(state: OutState, d: Detection, now: Instant) -> Self {
        let mut m = Self {
            suspect_mark: false,
            confirmed: !matches!(state, OutState::Joining | OutState::Deferred),
            usable_at: now,
            log: FrameLog::default(),
            activity_ends: Samples::default(),
            unsent_progress: now,
            waiting_since: None,
            reinjected_upto: 0,
            controls_upto: 0,
            last_eliciting: None,
            boot_wait: false,
            ping_wanted: None,
            drain_since: None,
            joined_at: now,
            suspect_floor: d.suspect_floor,
            dead_timeout: d.dead_timeout,
            suspect_held: (d.suspect_floor, d.dead_timeout),
            probe_interval: d.probe_interval,
            probe_jitter: d.probe_jitter,
            probe_rng: d.probe_seed,
            probe_u: 0.0,
            probe_hold: crate::atomic::AtomicU64::new(u64::MAX),
            penalty_until: None,
            reinject_hold: None,
            reinject_held: 0,
            snapshot_first: false,
            joined_first: false,
            probation: Probation::default(),
            suspect_pos: 0,
            recovery_acked: false,
            rr_current: 0.0,
            suspect_count: 0,
            pings_sent: 0,
            pings_answered: 0,
            bytes_reinjected: 0,
            bytes_opportunistic: 0,
            bytes_redundant: 0,
            ping_in_batch: false,
            suspect_ping: false,
            probe_in_batch: false,
            probe_ends: Vec::new(),
            prev_ack: None,
            probes: Vec::new(),
            probe_space: None,
            answer_ping: false,
            revalidating: None,
            delivery_proof: DeliveryProof::default(),
            service: Service::default(),
            arrived_at: now,
            data_at: None,
            copies: VecDeque::new(),
            idle_copy: 0,
        };
        m.draw_probe_wait();
        m
    }

    /// A new idle-probe wait starts: its draw u in \[0, 1).
    fn draw_probe_wait(&mut self) {
        self.probe_u = f64_of(splitmix(&mut self.probe_rng) >> 11) / f64_of(1u64 << 53);
        *self.probe_hold.get_mut() = u64::MAX;
    }

    /// The idle probe's reference: the last ack-eliciting byte, or when the
    /// pipe became usable if later.
    fn last_eliciting_or_usable(&self) -> Instant {
        self.last_eliciting
            .unwrap_or(self.usable_at)
            .max(self.usable_at)
    }
}

impl OutPipe {
    pub(crate) fn new(
        framing: Framing,
        state: OutState,
        initial_rtt: Duration,
        now: Instant,
    ) -> Self {
        Self {
            framing,
            state,
            tp_sent: true,
            active_held: false,
            max_record: None,
            close_sent: false,
            shutdown: false,
            shutdown_reported: false,
            shutdown_complete: false,
            reported: None,
            out_closed: false,
            abort_reported: false,
            sent: 0,
            acked: 0,
            last_advance: now,
            batches: Samples::default(),
            prefix_ends: Samples::default(),
            eliciting_from: Cell::new(0),
            watched_from: Cell::new(0),
            est: Estimator::new(initial_rtt, now),
            capacity_observer: None,
            capacity_credited: false,
            hold: None,
            held_with_data: false,
            low_water: false,
            last_batch: 0,
            writing: 0,
            reliable_tail: 0,
            unsent_reported: false,
            eliciting_end: 0,
            carrier_unsent: 0,
            gated: false,
            carrier_rtt: None,
            bottleneck_epoch: 0,
            bubbles: Bubbles::default(),
            marks: Marks::default(),
            paced_end: 0,
            credit_held: 0,
            records: 0,
            limiter: None,
            mp: None,
            lanes_offered: false,
            lanes: None,
            channel: None,
            lost: 0,
        }
    }

    /// Bytes sent and not acknowledged when the pipe failed (0 before).
    pub(crate) fn lost(&self) -> u64 {
        self.lost
    }

    /// The acknowledged positions summed over every lane.
    pub(crate) fn acked_total(&self) -> u64 {
        match self.lanes.as_deref() {
            Some(l) => {
                l.tx(0).map_or(0, LaneTx::acked)
                    + l.iter().map(|(_, x)| x.tx().acked()).sum::<u64>()
            }
            None => self.acked,
        }
    }

    /// The pipe with its multipath state, for a multipath session: the
    /// detection floor and dead timeout of failure detection.
    pub(crate) fn with_mp(mut self, d: Detection, now: Instant) -> Self {
        self.mp = Some(Box::new(OutMp::new(self.state, d, now)));
        self
    }

    /// A bootstrap pipe: `QX_TRANSPORT_PARAMETERS` opens its first
    /// record.
    pub(crate) fn with_parameters_first(mut self) -> Self {
        self.tp_sent = false;
        if let Some(m) = self.mp.as_deref_mut() {
            m.boot_wait = true;
        }
        self
    }

    /// The bootstrap pipe of a session that starts using multipath: its
    /// multipath state with the detection settings, usable from now.
    pub(crate) fn start_multipath(self, d: Detection, now: Instant) -> Self {
        let mut o = self.with_mp(d, now);
        let m = o.mp_mut();
        m.usable_at = now;
        m.boot_wait = true;
        o.last_advance = now;
        o
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fn idle_evidence_bytes(&self) -> [usize; 4] {
        [
            size_of_val(&self.est) + self.est.min_rtt.heap_bytes(),
            self.batches.allocated() + self.prefix_ends.allocated(),
            self.limiter
                .as_ref()
                .map_or(0, |l| size_of::<Limiter>() + l.memory()),
            self.mp.as_ref().map_or(0, |m| {
                size_of::<OutMp>()
                    + m.log.heap_bytes()
                    + m.activity_ends.allocated()
                    + m.copies.capacity() * size_of::<QueuedCopy>()
            }),
        ]
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) fn history_bytes(&self) -> [usize; 5] {
        let lanes = self
            .lanes
            .as_deref()
            .map_or(0, |l| l.logs().map(|(_, log)| log.heap_bytes()).sum());
        [
            self.mp().log.heap_bytes() + lanes,
            self.batches.allocated() + self.prefix_ends.allocated(),
            self.mp().activity_ends.allocated(),
            self.est.rate_bytes(),
            self.mp().probes.capacity() * size_of::<SentProbe>()
                + self.mp().probe_ends.capacity() * size_of::<u64>(),
        ]
    }

    /// Heap bytes the pipe holds.
    pub(crate) fn heap_bytes(&self) -> usize {
        #[cfg(any(test, feature = "test-hooks"))]
        let fixture_bytes = self.est.fixture.as_deref().map_or(0, size_of_val);
        #[cfg(not(any(test, feature = "test-hooks")))]
        let fixture_bytes = 0;
        fixture_bytes
            + self.est.rate_bytes()
            + self.mp.as_deref().map_or(0, |m| {
                m.probes.capacity() * size_of::<SentProbe>()
                    + m.probe_ends.capacity() * size_of::<u64>()
            })
            + self.est.min_rtt.heap_bytes()
            + self.batches.allocated()
            + self.prefix_ends.allocated()
            + self.channel.as_ref().map_or(0, |_| size_of::<Channel>())
            + self.lanes.as_deref().map_or(0, OutLanes::heap_bytes)
            + self
                .limiter
                .as_ref()
                .map_or(0, |l| size_of::<Limiter>() + l.memory())
            + self.mp.as_deref().map_or(0, |m| {
                size_of::<OutMp>()
                    + m.log.heap_bytes()
                    + m.activity_ends.allocated()
                    + m.copies.capacity() * size_of::<QueuedCopy>()
            })
    }

    /// The multipath state: a pipe of a multipath session has it; any
    /// other reads the state of a pipe that never needed any.
    #[inline]
    fn mp(&self) -> &OutMp {
        // The core reads no clock: the defaults take their times from the
        // first pipe that asks (no time in them is ever used).
        static NONE: std::sync::OnceLock<OutMp> = std::sync::OnceLock::new();
        self.mp.as_deref().unwrap_or_else(|| {
            NONE.get_or_init(|| OutMp::new(OutState::Active, Detection::NONE, self.last_advance))
        })
    }

    /// The multipath state, allocated on first use (a pipe of a multipath
    /// session has it from the start, with its detection settings).
    #[inline]
    fn mp_mut(&mut self) -> &mut OutMp {
        let (state, at) = (self.state, self.last_advance);
        self.mp
            .get_or_insert_with(|| Box::new(OutMp::new(state, Detection::NONE, at)))
    }

    pub(super) const CONTROL: usize = size_of::<OutMp>()
        + FrameLog::MINIMUM
        + Estimator::RATE_COST
        + 4 * (size_of::<SentProbe>() + size_of::<u64>());

    #[cfg(feature = "test-hooks")]
    pub(crate) const LOG_BASE: usize = FrameLog::MINIMUM;

    pub(crate) fn prepare_ping(
        &mut self,
        domain: &std::sync::Arc<crate::proto::memory::Ledger>,
    ) -> bool {
        let m = self.mp_mut();
        let proofs = m.probe_ends.capacity();
        if m.suspect_ping
            && proofs != 0
            && m.probe_ends.len() == proofs
            && !domain.grow_observations::<u64>(&mut m.probe_space, proofs, |n| {
                m.probe_ends.reserve_exact(n);
            })
        {
            return false;
        }
        let old = m.probes.capacity();
        old == 0
            || m.probes.len() < old
            || domain.grow_observations::<SentProbe>(&mut m.probe_space, old, |n| {
                m.probes.reserve_exact(n);
            })
    }

    pub(crate) fn history_room(
        &mut self,
        lane: u64,
        ledger: &std::sync::Arc<crate::proto::memory::Ledger>,
    ) -> usize {
        match self.lanes.as_deref_mut().and_then(|l| l.log_mut(lane)) {
            Some(log) => log.room(ledger),
            None => self.mp_mut().log.room(ledger),
        }
    }

    // ---- the carrier queue limiter --------------------

    /// Whether the carrier queue limiter, or the bound of a backlog-bound
    /// carrier, holds the pipe back.
    #[inline]
    pub(crate) fn limiter_held(&self) -> bool {
        self.gated || self.limiter.as_ref().is_some_and(|l| l.held())
    }

    /// The carrier reports its unsent bytes but has no low-water mark: the
    /// core applies its own backlog bound.
    pub(crate) fn backlog_bound(&self) -> bool {
        self.unsent_reported && !self.low_water
    }

    /// Whether a backlog-bound carrier waits for a re-check.
    pub(crate) fn gated(&self) -> bool {
        self.gated
    }

    pub(crate) fn set_gated(&mut self, gated: bool) {
        self.gated = gated;
    }

    /// The limiter, if the pipe is paced, with the estimator it reads.
    pub(crate) fn limiter_parts(&mut self) -> Option<(&mut Limiter, &mut Estimator)> {
        Some((self.limiter.as_deref_mut()?, &mut self.est))
    }

    /// The limiter while the pipe is paced.
    pub(crate) fn limiter(&self) -> Option<&Limiter> {
        self.limiter.as_deref()
    }

    /// The pipe is paced from now on (`true`), or no longer.
    pub(crate) fn set_paced(&mut self, paced: bool, now: Instant) {
        match (paced, self.limiter.is_some()) {
            (true, false) => self.limiter = Some(Box::new(Limiter::new(now))),
            (false, true) => self.limiter = None,
            _ => {}
        }
    }

    /// The carrier declared a low-water mark or an unsent count: the
    /// limiter no longer applies, and nor does its rate bound.
    pub(crate) fn unpace(&mut self, now: Instant) {
        self.est.set_rate_lo(None);
        self.set_paced(false, now);
    }

    /// The carrier tells how much it queues: a low-water mark or an unsent
    /// count; otherwise the limiter paces it.
    pub(crate) fn carrier_signals_queue(&self) -> bool {
        self.low_water || self.unsent_reported
    }

    // ---- state -----------------------------------------------------------------------

    #[inline]
    pub(crate) fn state(&self) -> OutState {
        self.state
    }

    /// The state as the API reports it.
    #[inline]
    pub(crate) fn public_state(&self) -> OutboundState {
        self.state.public()
    }

    #[inline]
    pub(crate) fn is_live(&self) -> bool {
        self.state.is_live() && !self.out_closed
    }

    /// Live, or a local join held before it is sent ([`OutState::Deferred`]):
    /// a held join is pending, not failed.
    #[inline]
    pub(crate) fn live_or_held(&self) -> bool {
        (self.state.is_live() || self.state == OutState::Deferred) && !self.out_closed
    }

    /// Usable for new stream data: never before its handshake.
    #[inline]
    pub(crate) fn takes_new_data(&self) -> bool {
        self.state == OutState::Active && !self.out_closed && !self.shutdown && !self.active_held
    }

    /// Held for the host's activation hook.
    #[inline]
    pub(crate) fn active_held(&self) -> bool {
        self.active_held
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn hold_active(&mut self) {
        self.active_held = true;
    }

    /// The hold ends: liveness clocks start now, and the first record
    /// carries a complete snapshot and a `PIPE_PING`, as at attachment.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn release_active(&mut self, now: Instant) {
        self.active_held = false;
        self.last_advance = now;
        let reinject_hold = now + self.est.srtt;
        if let Some(m) = self.mp.as_deref_mut() {
            m.joined_at = now;
            m.usable_at = now;
            m.ping_wanted = Some(now);
            m.snapshot_first = true;
            m.reinject_hold = Some(reinject_hold);
        }
    }

    /// The write side is to be shut down with the next batch (drained or
    /// failed).
    #[inline]
    pub(crate) fn shutdown_pending(&self) -> bool {
        self.shutdown
    }

    /// The carrier is closed: the driver writes no more.
    #[inline]
    pub(crate) fn out_closed(&self) -> bool {
        self.out_closed
    }

    /// A graceful outbound close still owns carrier writers until their
    /// shutdown calls complete, including a shutdown batch with zero bytes.
    pub(crate) fn graceful_shutdown_pending(&self) -> bool {
        self.state == OutState::Closed
            && !((self.shutdown_complete || self.out_closed)
                && self.lanes().is_none_or(OutLanes::shutdown_complete))
    }

    /// The driver writes no more: the carrier is closed, or was told to
    /// shut down or to abort (a failed pipe's carrier is aborted, never
    /// shut down gracefully: its peer must not take its end for a clean
    /// one).
    #[inline]
    pub(crate) fn writes_ended(&self) -> bool {
        self.out_closed || self.shutdown_reported || self.abort_reported
    }

    /// The first frames of the pipe are owed: `QX_TRANSPORT_PARAMETERS`
    /// has not been sent on it yet.
    #[inline]
    pub(crate) fn leading_frames_owed(&self) -> bool {
        !self.tp_sent
    }

    /// Live, and not yet told to shut down: a batch may still be written.
    #[inline]
    pub(crate) fn unwritten(&self) -> bool {
        self.state.is_live() && !self.shutdown_reported && !self.out_closed
    }

    /// The write side is done: closed, shut down, or no longer live.
    #[inline]
    pub(crate) fn write_done(&self) -> bool {
        self.out_closed || self.shutdown_reported || !self.state.is_live()
    }

    /// The join was confirmed (or needed none).
    #[inline]
    pub(crate) fn confirmed(&self) -> bool {
        self.mp().confirmed
    }

    /// A DRAINING pipe that stalled.
    #[inline]
    pub(crate) fn suspect_mark(&self) -> bool {
        self.mp().suspect_mark
    }

    /// The pipe is suspect, or draining and marked suspect: bytes
    /// acknowledged now measure the outage.
    #[inline]
    pub(crate) fn in_outage(&self) -> bool {
        self.state == OutState::Suspect || self.mp().suspect_mark
    }

    /// The preference class of the pipe for control frames: ACTIVE,
    /// JOINING, SUSPECT, DRAINING, DRAINING marked suspect.
    #[inline]
    pub(crate) fn control_rank(&self) -> Option<u8> {
        if !self.is_live() || self.shutdown || self.active_held {
            return None;
        }
        Some(match self.state {
            OutState::Active => 0,
            OutState::Joining => 1,
            OutState::Suspect => 2,
            OutState::Draining if !self.mp().suspect_mark => 3,
            OutState::Draining => 4,
            _ => return None,
        })
    }

    /// Usable for new stream data at a scheduling decision (11 and 11.1):
    /// ACTIVE (a JOINING pipe is not usable
    /// until its join is confirmed), not penalized, and out of probation
    /// and not awaiting revalidation unless `probation_ok`.
    #[inline]
    pub(crate) fn usable(&self, probation_ok: bool) -> bool {
        self.state == OutState::Active
            && !self.active_held
            && !self.out_closed
            && !self.shutdown
            && self.mp.as_deref().is_none_or(|m| {
                m.penalty_until.is_none()
                    && (probation_ok || (!m.probation.active() && m.revalidating.is_none()))
            })
    }

    /// Whether a revalidation may start: ACTIVE, open, and none awaited.
    fn revalidatable(&self) -> bool {
        self.state == OutState::Active
            && !self.out_closed
            && !self.shutdown
            && self.mp().revalidating.is_none()
    }

    /// Whether the pipe may carry the endpoint's pending stream data and reinjection
    /// for the write-stall rule: ACTIVE, open, and not penalized (standby and lower
    /// tiers included).
    #[inline]
    pub(crate) fn may_carry(&self) -> bool {
        self.takes_new_data() && self.mp.as_deref().is_none_or(|m| m.penalty_until.is_none())
    }

    /// A deferred join goes: the pipe is joining.
    pub(crate) fn release_join(&mut self) {
        self.state = OutState::Joining;
    }

    /// Its handshake runs: nothing but the handshake reaches the carrier.
    #[inline]
    pub(crate) fn in_handshake(&self) -> bool {
        matches!(self.state, OutState::Joining | OutState::Deferred)
    }

    /// The joiner's first record after Proven is still due.
    pub(crate) fn joined_first(&self) -> bool {
        self.mp.as_deref().is_some_and(|m| m.joined_first)
    }

    /// The largest record plaintext of the pipe's carrier.
    pub(crate) fn set_max_record(&mut self, max: usize) {
        self.max_record = Some(max);
    }

    /// See [`OutPipe::set_max_record`].
    pub(crate) fn max_record(&self) -> Option<usize> {
        self.max_record
    }

    /// The join goes now: its handshake timeout runs. No stall clock runs until it is
    /// ACTIVE.
    pub(crate) fn start_join(&mut self, now: Instant) {
        self.mp_mut().joined_at = now;
    }

    /// A verified Reply: ACTIVE. Stall clocks start here, the first record carries a
    /// complete snapshot and a `PIPE_PING`, and reinjection waits for a `PIPE_ACK` for up to a
    /// smoothed RTT.
    pub(crate) fn join_proven(&mut self, now: Instant) {
        let reinject_hold = now + self.est.srtt;
        self.state = OutState::Active;
        self.last_advance = now;
        let m = self.mp_mut();
        m.confirmed = true;
        m.joined_at = now;
        m.usable_at = now;
        m.draw_probe_wait();
        m.ping_wanted = Some(now);
        m.snapshot_first = true;
        m.joined_first = true;
        m.reinject_hold = Some(reinject_hold);
    }

    /// The pipe of a join accepted from the peer: its first record carries a complete
    /// snapshot and a `PIPE_PING`, and reinjection waits for a `PIPE_ACK` for up to a smoothed
    /// RTT.
    pub(crate) fn accepted(mut self, now: Instant) -> Self {
        let reinject_hold = now + self.est.srtt;
        let m = self.mp_mut();
        m.ping_wanted = Some(now);
        m.snapshot_first = true;
        m.reinject_hold = Some(reinject_hold);
        self
    }

    /// Starts draining: `false` when it drains, failed or closed already.
    pub(crate) fn start_drain(&mut self, now: Instant) -> bool {
        if matches!(
            self.state,
            OutState::Draining | OutState::Failed | OutState::Closed
        ) {
            return false;
        }
        self.state = OutState::Draining;
        let m = self.mp_mut();
        m.drain_since = Some(now);
        m.waiting_since = None;
        true
    }

    /// When the pipe entered DRAINING.
    #[inline]
    pub(crate) fn drain_since(&self) -> Option<Instant> {
        self.mp().drain_since
    }

    /// The pipe becomes suspect, or a DRAINING one is marked so: `false` when
    /// nothing changed. A `PIPE_PING` is owed, and the bytes sent so far give no
    /// samples.
    pub(crate) fn suspect(&mut self, now: Instant) -> bool {
        match self.state {
            OutState::Active => self.state = OutState::Suspect,
            OutState::Draining if !self.mp().suspect_mark => self.mp_mut().suspect_mark = true,
            _ => return false,
        }
        let sent = self.sent;
        let m = self.mp_mut();
        m.ping_wanted.get_or_insert(now);
        m.suspect_ping = true;
        m.suspect_held = (m.suspect_floor, m.dead_timeout);
        // Bytes held through the outage give no samples.
        m.suspect_pos = sent;
        m.recovery_acked = false;
        m.suspect_count += 1;
        true
    }

    /// Recovery needs both cumulative progress and a writable carrier.
    pub(crate) fn try_recover(&mut self) -> bool {
        if self.state == OutState::Suspect && self.open() && self.mp().recovery_acked {
            self.state = OutState::Active;
            return true;
        }
        false
    }

    /// The attachment failed, after its information was reinjected: the pipe stops,
    /// its retained state goes and its write side is shut down. Whether the driver
    /// is still to be told to abort the carrier.
    pub(crate) fn fail(&mut self) -> bool {
        self.lost = self.bytes_written().saturating_sub(self.acked_total());
        self.state = OutState::Failed;
        // The storage goes too: a failed pipe waits for its retirement.
        self.forget_batches();
        if let Some(l) = self.lanes.as_deref_mut() {
            l.forget();
        }
        let m = self.mp_mut();
        m.log = FrameLog::default();
        m.activity_ends.reset();
        m.waiting_since = None;
        m.ping_wanted = None;
        m.suspect_ping = false;
        m.probe_ends = Vec::new();
        self.shutdown = true;
        let report = !self.out_closed && !self.abort_reported && !self.shutdown_reported;
        self.abort_reported = true;
        report
    }

    /// A drained pipe closes: its write side is shut down with the next
    /// batch.
    pub(crate) fn close_drained(&mut self) {
        self.state = OutState::Closed;
        self.shutdown = true;
    }

    /// The session is closing: a live pipe's write side is shut down.
    pub(crate) fn shut_down(&mut self) {
        if self.is_live() {
            self.shutdown = true;
        }
    }

    /// A write failed: the carrier is gone and its write side shut down;
    /// `false` when it was closed already.
    pub(crate) fn write_failed(&mut self) -> bool {
        if self.out_closed {
            return false;
        }
        self.out_closed = true;
        self.shutdown = true;
        true
    }

    /// The carrier is closed under the pipe.
    pub(crate) fn carrier_closed(&mut self) {
        self.out_closed = true;
    }

    /// The session closed: nothing more is written.
    pub(crate) fn session_closed(&mut self) {
        self.forget_batches();
        if let Some(mp) = self.mp.as_deref_mut() {
            mp.activity_ends.reset();
        }
        self.shutdown = true;
        self.out_closed = true;
    }

    /// The driver was told to abort the carrier.
    pub(crate) fn abort_reported(&mut self) {
        self.abort_reported = true;
    }

    /// The driver has not been told to end the carrier: it is still to be
    /// closed when the attachment retires.
    pub(crate) fn close_unreported(&self) -> bool {
        !self.out_closed && !self.abort_reported && !self.shutdown_reported
    }

    /// The last progress: the last acknowledgement advance, or the join.
    #[inline]
    pub(crate) fn last_progress(&self) -> Instant {
        self.last_advance.max(self.mp().joined_at)
    }

    /// Replaces the floor of `T_suspect` and the dead timeout of this pipe.
    pub(crate) fn set_detection_limits(&mut self, floor: Duration, dead: crate::DeadTimeout) {
        if self.mp.is_some() {
            let m = self.mp_mut();
            m.suspect_floor = floor;
            m.dead_timeout = dead;
        }
    }

    /// Replaces this pipe's own idle-probe settings.
    pub(crate) fn set_probe(&mut self, interval: Option<Period>, jitter: Option<f64>) {
        if self.mp.is_some() {
            let m = self.mp_mut();
            m.probe_interval = interval;
            m.probe_jitter = jitter;
        }
    }

    /// The floor of `T_suspect` and the dead timeout when the pipe last turned
    /// suspect.
    #[inline]
    pub(crate) fn held_detection(&self) -> (Duration, crate::DeadTimeout) {
        self.mp().suspect_held
    }

    /// The floor of `T_suspect` and the dead timeout of this pipe.
    #[inline]
    pub(crate) fn detection(&self) -> (Duration, crate::DeadTimeout) {
        (self.mp().suspect_floor, self.mp().dead_timeout)
    }

    // ---- building batches ----------------------------------------------------------

    /// A batch starts: what it begins with, `None` when the pipe writes no
    /// more. The parameters are written once.
    pub(crate) fn begin_batch(&mut self, closed: bool) -> Option<BatchStart> {
        if self.out_closed || self.shutdown_reported || closed || self.in_handshake() {
            return None;
        }
        Some(BatchStart {
            framing: self.framing,
            parameters: !std::mem::replace(&mut self.tp_sent, true),
            joined_first: self
                .mp
                .as_deref_mut()
                .is_some_and(|m| std::mem::take(&mut m.joined_first)),
            live: self.state.is_live(),
            close_sent: self.close_sent,
            shutdown: self.shutdown,
        })
    }

    /// Gives back what [`OutPipe::begin_batch`] took for a batch that wrote
    /// nothing: the transport parameters still owed.
    pub(crate) fn unbegin_batch(&mut self, parameters: bool, joined_first: bool) {
        if parameters {
            self.tp_sent = false;
        }
        if joined_first {
            self.mp_mut().joined_first = true;
        }
    }

    /// The pipe's carrier no longer holds a close back: it took the whole
    /// batch with `CONNECTION_CLOSE` (nothing follows it, and a lane's next
    /// batch is taken only once the last is written), or the pipe cannot
    /// carry it: closed, shut down without it, not live, or still in its
    /// handshake.
    pub(crate) fn close_handed_off(&self) -> bool {
        if self.close_sent {
            return self.out_closed || self.writing == 0;
        }
        self.out_closed || self.shutdown_reported || !self.state.is_live() || self.in_handshake()
    }

    pub(crate) fn reliable_pending(&self) -> bool {
        self.writing > self.reliable_tail
            || self
                .lanes
                .as_deref()
                .is_some_and(OutLanes::reliable_pending)
    }

    /// Lane zero handed the complete close to the carrier.
    pub(crate) fn close_accepted(&self) -> bool {
        self.close_sent && self.writing == 0 && !self.out_closed
    }

    /// The batch with `CONNECTION_CLOSE` was written, with the shutdown.
    pub(crate) fn close_written(&mut self) {
        self.close_sent = true;
        self.shutdown_reported = true;
    }

    /// The batch with the shutdown was written.
    pub(crate) fn shutdown_written(&mut self) {
        self.shutdown_reported = true;
    }

    pub(crate) fn shutdown_complete(&mut self) {
        self.shutdown_complete = true;
    }

    /// A retained frame of a batch on lane `lane`, whose record ends at
    /// send-order position `end`.
    #[inline]
    pub(crate) fn retain_frame(&mut self, lane: u64, end: u64, f: SentFrame) {
        match self.lanes.as_deref_mut().and_then(|l| l.log_mut(lane)) {
            Some(log) => log.push_back((end, f)),
            None => self.mp_mut().log.push_back((end, f)),
        }
    }

    /// A record of a batch, ending at `end`, carried an activity frame.
    #[inline]
    pub(crate) fn activity_at(&mut self, end: u64) {
        match &mut self.mp_mut().activity_ends {
            Samples::Omitted(last) => *last = end,
            ends => ends.push_back(end),
        }
    }

    /// A batch of `total` bytes in `records` records went to lane `lane`'s
    /// carrier; its last ack-eliciting byte ends `eliciting` bytes in, if
    /// any. Its bytes continue the pipe's send order.
    #[inline]
    pub(crate) fn batch_sent(
        &mut self,
        lane: u64,
        total: u64,
        records: u64,
        eliciting: Option<u64>,
        reliable_end: u64,
    ) {
        let base = self.sent;
        if let Some(l) = self.lanes.as_deref_mut() {
            if lane == 0
                && let Some(end) = eliciting
            {
                l.eliciting_zero = l.tx(0).expect("lane zero").sent() + end;
            }
            l.wrote(lane, base, total);
        }
        // The lane's previous batch is written: a driver takes the next one
        // only then.
        match self.lanes.as_deref_mut() {
            Some(l) if lane != 0 => l.set_writing(lane, total, total - reliable_end),
            _ => {
                self.writing = total;
                self.reliable_tail = total - reliable_end;
            }
        }
        self.sent += total;
        self.records += records;
        self.last_batch = total;
        if let Some(end) = eliciting {
            self.eliciting_end = base + end;
        }
    }

    /// The multipath bookkeeping of a batch just sent: an outstanding
    /// `PIPE_PING` (and a revalidation's), the bytes waiting for the pipe,
    /// the idle probe's reference, and the batch's sample state.
    pub(in crate::proto::session) fn mp_batch_sent(
        &mut self,
        lane: u64,
        eliciting: bool,
        confirmation: Option<super::super::estimator::Confirmation>,
        now: Instant,
    ) {
        let sent = self.sent;
        let lane_end = self.sent_on(lane);
        let m = self.mp_mut();
        let ping = std::mem::take(&mut m.ping_in_batch);
        let probe = std::mem::take(&mut m.probe_in_batch);
        if ping {
            m.probes.push(SentProbe {
                lane,
                end: lane_end,
                sequence: m.pings_sent,
                acknowledged: false,
            });
            if m.revalidating == Some(Revalidation::PingOwed) {
                m.revalidating = Some(Revalidation::Until(sent));
            }
        }
        m.waiting_since = None;
        if eliciting {
            m.last_eliciting = Some(now);
        }
        if ping {
            // A PIPE_PING went: the next idle-probe wait starts.
            m.boot_wait = false;
            m.draw_probe_wait();
        }
        if probe {
            self.mp_mut().probe_ends.push(sent);
        }
        // Past the bound of the single pipe's samples, a batch the peer is
        // not made to acknowledge (PIPE_ACK alone) joins the latest such
        // entry: a peer that never acknowledges them cannot make the state
        // grow with them.
        if !eliciting
            && self.batches.len() >= crate::proto::session::pipe_ack::SAMPLE_ENTRIES
            && let Some(last) = self.batches.back_mut()
            && !last.eliciting
        {
            last.end = self.sent;
            self.marks = Marks::default();
            return;
        }
        self.record_batch(lane, eliciting, confirmation, now);
    }

    // ---- positions -------------------------------------------------------------------

    /// The send position: bytes passed to the carrier.
    #[inline]
    pub(crate) fn framing(&self) -> Framing {
        self.framing
    }

    /// The carrier's framing, known only once a reserved pipe's carrier
    /// is attached (before any byte was written).
    pub(crate) fn set_framing(&mut self, framing: Framing) {
        self.framing = framing;
    }

    pub(crate) fn sent(&self) -> u64 {
        self.sent
    }

    /// The largest acknowledged position.
    #[inline]
    pub(crate) fn acked(&self) -> u64 {
        self.acked
    }

    /// Whether a `PIPE_ACK` covers every ack-eliciting record of lane 0
    /// (of the pipe without lanes); records of `PIPE_ACK` alone after them
    /// need no acknowledgement.
    #[inline]
    pub(crate) fn zero_covered(&self) -> bool {
        self.acked_on(0)
            >= self
                .lanes
                .as_ref()
                .map_or(self.eliciting_end, |l| l.eliciting_zero)
    }

    /// The position after the last ack-eliciting batch.
    #[inline]
    pub(crate) fn eliciting_end(&self) -> u64 {
        self.eliciting_end
    }

    /// The last acknowledgement advance, or when the pipe became usable.
    #[inline]
    pub(crate) fn last_advance(&self) -> Instant {
        self.last_advance
    }

    /// Records written so far.
    #[inline]
    pub(crate) fn records(&self) -> u64 {
        self.records
    }

    /// Unacknowledged bytes in flight.
    #[inline]
    pub(crate) fn in_flight(&self) -> u64 {
        self.sent - self.acked
    }

    /// The bytes in flight that an acknowledgement is due for: up to the
    /// end of the last ack-eliciting batch, as RFC 9002 Section 2 counts
    /// bytes in flight. A trailing run of records that elicit nothing is
    /// acknowledged only with later data, if ever.
    #[inline]
    pub(crate) fn eliciting_in_flight(&self) -> u64 {
        self.eliciting_end.saturating_sub(self.acked)
    }

    /// The pipe's estimates.
    #[inline]
    pub(crate) fn est(&self) -> &Estimator {
        &self.est
    }

    pub(in crate::proto::session) fn withdraw_delivery_evidence(&mut self) {
        self.est.discard_window();
        if self.est.delivered.take().is_some() {
            self.est.delivery_version += 1;
        }
    }

    pub(in crate::proto::session) fn discard_window(&mut self) {
        self.est.discard_window();
    }

    /// The delivery window, allocated when the pipe has none.
    pub(in crate::proto::session) fn window_mut(
        &mut self,
    ) -> &mut crate::proto::session::delivery::Window {
        self.est.window.get_or_insert_default()
    }

    /// A delivery window closed: its sample is the pipe's latest, and not
    /// yet credited to a capacity observer.
    pub(in crate::proto::session) fn delivered(
        &mut self,
        sample: crate::proto::session::delivery::Latest,
    ) {
        self.capacity_credited = false;
        self.est.delivered = Some(sample);
    }

    /// Notes what the session knows of the batch about to be recorded.
    pub(in crate::proto::session) fn mark_batch(&mut self, marks: Marks) {
        self.marks = marks;
    }

    /// Streams bound to this pipe that await stream credit.
    pub(in crate::proto::session) fn credit_held(&self) -> u32 {
        self.credit_held
    }

    pub(in crate::proto::session) fn credit_held_mut(&mut self) -> &mut u32 {
        &mut self.credit_held
    }

    /// The estimates, for tests that set them up.
    #[cfg(any(
        test,
        all(
            feature = "test-hooks",
            any(feature = "tokio", feature = "blocking"),
            not(loom)
        )
    ))]
    pub(crate) fn est_mut(&mut self) -> &mut Estimator {
        &mut self.est
    }

    /// The carrier's own RTT estimate, as the adapter reports it.
    #[inline]
    pub(crate) fn carrier_rtt(&self) -> Option<Duration> {
        self.carrier_rtt
    }

    /// The adapter reports the carrier's RTT estimate (`None`: unknown).
    pub(crate) fn set_carrier_rtt(&mut self, rtt: Option<Duration>) {
        self.carrier_rtt = rtt;
    }

    /// `pipe_min_rtt`: the carrier's minimum
    /// when it reports one, else the minimum of the pipe's samples.
    #[inline]
    pub(crate) fn min_rtt(&self) -> Option<Duration> {
        self.carrier_rtt.or(self.est.min_rtt.get())
    }

    // ---- the batches in flight ----------------------------

    /// The oldest unacknowledged batch that `pick` selects, searched from
    /// the position `from` and above, which then moves past the batches
    /// passed over: amortized constant work per batch. Batch ends only
    /// grow, and a batch becomes neither ack-eliciting nor watched later.
    fn oldest_unacked(&self, from: &Cell<u64>, pick: impl Fn(&Batch) -> bool) -> Option<&Batch> {
        let floor = from.get().max(self.acked);
        let i = self.batches.partition_point(|b| b.end <= floor);
        let mut passed = floor;
        let found = self.batches.range(i..).find(|b| {
            let hit = pick(b);
            if !hit {
                passed = b.end;
            }
            hit
        });
        from.set(passed);
        found
    }

    /// When the oldest unacknowledged batch failure detection waits for
    /// was sent.
    pub(crate) fn oldest_unacked_watched(&self) -> Option<Instant> {
        if let Samples::Omitted(at) = self.batches {
            return at;
        }
        self.oldest_watched_batch().map(|b| b.time)
    }

    fn oldest_watched_batch(&self) -> Option<&Batch> {
        self.oldest_unacked(&self.watched_from, |b| b.watched)
    }

    /// Batches are in send order, but lane ACKs can retire them out of
    /// order. A confirmation belongs only to a batch carrying STREAM.
    pub(crate) fn outstanding_age(&self, now: Instant) -> Duration {
        if self.in_outage() {
            return Duration::ZERO;
        }
        let cutoff = self.acked.max(self.mp().suspect_pos);
        self.batches
            .iter()
            .find(|b| {
                b.eliciting
                    && b.confirmation.is_some()
                    && b.end > cutoff
                    && b.end > self.lane_floor(u64::from(b.lane))
            })
            .map_or(Duration::ZERO, |b| now.saturating_duration_since(b.time))
    }

    /// The frames retained since position `pos` was reached.
    #[cfg(test)]
    pub(crate) fn frames_after(&self, pos: u64) -> impl Iterator<Item = SentFrame> + '_ {
        let from = self.mp().log.partition_point(|&(end, _)| end <= pos);
        self.mp().log.range(from..).map(|&(_, frame)| frame)
    }

    /// The oldest unacknowledged ack-eliciting batch.
    fn oldest_eliciting_batch(&self) -> Option<&Batch> {
        self.oldest_unacked(&self.eliciting_from, |b| b.eliciting)
    }

    /// The oldest unacknowledged ack-eliciting batch's send time.
    pub(crate) fn oldest_unacked_eliciting(&self) -> Option<Instant> {
        if let Samples::Omitted(at) = self.batches {
            return at;
        }
        self.oldest_eliciting_batch().map(|b| b.time)
    }

    /// The first batch that ends at or after `pos`.
    pub(crate) fn batch_reaching(&self, pos: u64) -> Option<&Batch> {
        let i = self.batches.partition_point(|b| b.end < pos);
        self.batches.get(i)
    }

    /// The batches sent so far are not watched by failure detection: they
    /// went out before multipath was in use.
    pub(crate) fn unwatch_batches(&mut self) {
        self.withdraw_delivery_evidence();
        if let Samples::Omitted(at) = &mut self.batches {
            *at = None;
            return;
        }
        if self.batches.is_empty() {
            return;
        }
        for b in self.batches.iter_mut() {
            b.watched = false;
        }
    }

    /// Frees the batch storage of an idle pipe when it has no samples to keep.
    pub(crate) fn release_idle(&mut self) {
        if let Some(mp) = &mut self.mp
            && mp.probes.is_empty()
            && mp.probe_ends.is_empty()
        {
            mp.probe_ends = Vec::new();
            mp.probes = Vec::new();
            mp.probe_space = None;
        }
        // On a single pipe, trailing ACK-only or padding batches can give
        // an RTT sample only while an earlier ack-eliciting batch is still
        // in flight. Multipath also uses the timestamp of an ACK-only batch
        // to judge the timing of a subsequent probe.
        if self.batches.is_empty() && !matches!(self.batches, Samples::Omitted(Some(_)))
            || (self.mp.is_none()
                && !self.batches.is_empty()
                && self.batches.iter().all(|b| !b.eliciting))
        {
            self.forget_batches();
        }
        self.batches.release_idle();
        self.prefix_ends.release_idle();
        self.est.release_idle();
        if self.eliciting_in_flight() == 0 {
            // The next batch of an idle pipe would discard what it holds.
            self.est.window = None;
        }
        if let Some(lanes) = &mut self.lanes {
            lanes.release_spare();
        }
        if let Some(mp) = &mut self.mp {
            // An idle attachment keeps its unacknowledged entries. Return
            // the unused capacity from the burst that delivered them.
            mp.log.shrink_to_fit();
            mp.activity_ends.release_idle();
            mp.copies.shrink_to_fit();
        }
    }

    /// The sample state of the batches sent so far is not needed (no pipe
    /// acknowledgement).
    pub(crate) fn forget_batches(&mut self) {
        self.batches.reset();
        self.prefix_ends.reset();
    }

    pub(in crate::proto::session) fn fund_batches(
        &mut self,
        ledger: &std::sync::Arc<crate::proto::memory::Ledger>,
        activity: bool,
    ) {
        self.batches.bind(ledger);
        if activity && let Some(mp) = self.mp.as_deref_mut() {
            mp.activity_ends.bind(ledger);
        }
    }

    /// Keep only boundaries earlier than the one already in the batch.
    /// An omitted or merged timing entry cannot supply a prefix sample.
    pub(in crate::proto::session) fn record_prefixes(
        &mut self,
        records: &[super::super::transmit::RecordWrite],
        ledger: Option<&std::sync::Arc<crate::proto::memory::Ledger>>,
    ) {
        if records.len() < 2 || self.batches.is_empty() {
            return;
        }
        let base = self.sent - self.last_batch;
        let Some(batch) = self.batches.back_mut() else {
            return;
        };
        if batch.timed != (base, self.sent) {
            return;
        }
        for r in &records[..records.len() - 1] {
            if !r.flags.eliciting {
                continue;
            }
            if let Some(domain) = ledger {
                self.prefix_ends.bind(domain);
            }
            if matches!(self.prefix_ends, Samples::Omitted(_))
                || self.prefix_ends.len() >= super::super::pipe_ack::SAMPLE_ENTRIES
            {
                break;
            }
            self.prefix_ends.push_back(base + r.end);
        }
    }

    fn take_prefix(&mut self, pos: u64) -> u64 {
        let mut covered = 0;
        while let Some(&end) = self.prefix_ends.front().filter(|&&end| end <= pos) {
            covered = end;
            self.prefix_ends.pop_front();
        }
        if covered != 0 {
            self.prefix_ends.reclaim();
        }
        covered
    }

    /// Keeps the sample state of the batch just handed to the carrier, the
    /// last `last_batch` bytes up to `sent`.
    fn record_batch(
        &mut self,
        lane: u64,
        eliciting: bool,
        confirmation: Option<super::super::estimator::Confirmation>,
        now: Instant,
    ) {
        let marks = std::mem::take(&mut self.marks);
        if marks.paced {
            self.paced_end = self.sent;
        }
        if let Samples::Omitted(at) = &mut self.batches {
            if eliciting {
                at.get_or_insert(now);
                // Nothing keeps what this batch holds apart.
                self.est.discard_window();
            }
            return;
        }
        if self.oldest_unacked_eliciting().is_none() {
            // Nothing in flight: the delivery-rate interval starts now.
            // Records without ack-eliciting frames (PIPE_ACK alone) do not
            // count, as in RFC 9002: nothing makes the peer acknowledge
            // them soon, and one left unacknowledged across an idle period
            // would stretch the first samples of the next burst over that
            // period.
            if let Some(limiter) = &mut self.limiter {
                let idle = now.saturating_duration_since(self.est.delivered_time);
                limiter.idle(now, idle);
            }
            self.est.delivered_time = now;
            self.est.first_sent_time = now;
            if eliciting {
                // The pipe was idle: a window never spans the gap.
                self.est.discard_window();
            }
        }
        // A window counts only an observed application-limited moment or
        // credit block whose bytes are still in flight, not the bubble a
        // new pipe starts with.
        let mut limits = Limits::NONE;
        if eliciting {
            limits |= self.bubbles.limits();
            if marks.restricted {
                limits |= Limits::RESTRICTED;
            }
        }
        // Q_p now includes the batch itself (`batch_sent`): what is ahead
        // of it excludes it.
        let queued = self.queued();
        let unsent_ahead = queued.saturating_sub(self.last_batch);
        let start = self.sent - self.last_batch.min(self.sent);
        self.batches.push_back(Batch {
            start,
            end: self.sent,
            time: now,
            timed: (start, self.sent),
            eliciting,
            last_elicits: eliciting && self.eliciting_end == self.sent,
            watched: eliciting,
            delivered: self.acked,
            delivered_time: self.est.delivered_time,
            first_sent_time: self.est.first_sent_time,
            bottleneck_epoch: self.bottleneck_epoch,
            // The limiter holds data but lets control pass. Bytes in flight
            // that are all control take up none of the path's rate, and over
            // the peer's ACK Delay they would read as a rate of a few bytes
            // a millisecond: they are application-limited however much data
            // waits.
            in_bubble: self.bubbles.hold(self.acked) || self.paced_end <= self.acked,
            limits,
            stream: eliciting && marks.stream,
            coarse: false,
            unsent_ahead,
            lane: u32::try_from(lane).unwrap_or(u32::MAX),
            confirmation,
        });
    }

    /// Keeps the sample state of a batch of the single pipe, at most
    /// `entries` of them: beyond that a batch joins the latest entry (an
    /// ack-eliciting one replaces a non-eliciting entry with its own send
    /// time, from where the one it replaces started), so that a peer that
    /// acknowledges late cannot make the state grow with the batches sent
    /// meanwhile.
    pub(crate) fn record_single_batch(
        &mut self,
        lane: u64,
        eliciting: bool,
        entries: usize,
        now: Instant,
    ) {
        let mut start = None;
        if self.batches.len() >= entries
            && let Some(last) = self.batches.back_mut()
        {
            if !eliciting || last.eliciting {
                // The entry's lane is that of its first batch: only
                // multipath reads it (`covered`). Its marks join the
                // entry's.
                let marks = std::mem::take(&mut self.marks);
                if marks.paced {
                    self.paced_end = self.sent;
                }
                if eliciting {
                    last.limits |= self.bubbles.limits();
                    if marks.restricted {
                        last.limits |= Limits::RESTRICTED;
                    }
                    last.stream |= marks.stream;
                }
                last.end = self.sent;
                return;
            }
            // An ack-eliciting batch does not inherit the send time and
            // delivery state of non-eliciting ones before it: they may be
            // old (acknowledgements alone draw no acknowledgement), which
            // would make a huge RTT sample. The entry starts afresh, but
            // from where the one it replaces started, so that positions
            // there still give samples.
            start = self.batches.pop_back().map(|b| b.start);
        }
        self.record_batch(lane, eliciting, None, now);
        if let Some(start) = start
            && let Some(b) = self.batches.back_mut()
        {
            b.start = start;
        }
    }

    /// Advances the acknowledged position to `pos`, above the current one,
    /// takes the RTT and delivery-rate samples
    /// from the batches it covers and releases them. An RTT sample needs
    /// `rtt_ok`; `usable` says whether a batch may give samples at all
    /// (never one that would measure an outage), and `proven_ok` whether one
    /// that `usable` refuses may still give a queue-proven rate sample.
    /// `ack_delay` is the entry's ACK Delay, `peer_mad` the peer's
    /// `zmux_max_ack_delay`; a `quiet` sample enters `min_rtt` only while it has
    /// none.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sample_ack(
        &mut self,
        pos: u64,
        ack_delay: Duration,
        peer_mad: Duration,
        rtt_ok: bool,
        quiet: bool,
        usable: impl Fn(&Batch) -> bool,
        proven_ok: impl Fn(&Batch) -> bool,
        now: Instant,
    ) -> AckSample {
        let old = self.acked;
        self.acked = pos;
        self.last_advance = now;
        // The idle period is over once the pipe is acknowledged again: what
        // is left of the first chunk's copy lapses.
        if let Some(m) = self.mp.as_deref_mut() {
            m.idle_copy = 0;
        }
        let mut s = AckSample {
            held: ack_delay.min(peer_mad),
            peer_mad,
            ..AckSample::default()
        };
        // The delivery window takes what the advance reaches.
        let reached = self.reached(pos);
        if let Some(window) = &mut self.est.window {
            window.reach(reached);
        }
        // RTT sample from the batch that holds byte pos - 1.
        let carrier = self
            .batches
            .iter()
            .find(|b| b.end >= pos)
            .filter(|b| b.start < pos)
            .copied();
        // The entry's ACK Delay counts from its own lane's newest byte,
        // top - 1 in send order: the RTT sample is that byte's.
        // Without lanes it is byte pos - 1. A byte whose batch
        // joined a coarser entry has no known send time.
        let top = self
            .lanes
            .as_mut()
            .and_then(|l| l.entry_top.take())
            .unwrap_or(pos);
        let timed = self
            .batches
            .iter()
            .find(|b| b.end >= top)
            .filter(|b| top > 0 && top <= pos && b.timed.0 < top && top <= b.timed.1)
            .copied();
        if let (Some(b), Some(m)) = (carrier, self.mp.as_deref_mut()) {
            m.prev_ack = (b.timed.1 != 0).then_some((b.time, now));
        }
        let mut eliciting = false;
        for b in self.batches.iter() {
            eliciting |= b.end > old && b.eliciting;
            if b.end >= pos {
                break;
            }
        }
        if let Some(b) = timed
            && rtt_ok
            && eliciting
            && usable(&b)
        {
            let stale = self
                .est
                .last_sample
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(1));
            if ack_delay <= peer_mad || stale {
                let latest = now.saturating_duration_since(b.time);
                let min_rtt = self.est.min_rtt.get();
                let first = !self.est.sampled;
                let adjusted = self
                    .est
                    .rtt_sample(latest, ack_delay.min(peer_mad), quiet, now);
                s.min_moved = self.est.min_rtt.get() != min_rtt;
                s.rtt = Some(RttSample {
                    first,
                    latest,
                    adjusted,
                    unsent_ahead: b.unsent_ahead,
                    sent_at: b.time,
                    fwd: None,
                });
            }
        }
        // Delivery rate from the most recently sent ack-eliciting range
        // covered. A range of PIPE_ACK or PADDING alone is acknowledged
        // only with whatever the peer acknowledges next, on its timer: its
        // few bytes over that wait would read as a rate of a few hundred
        // bytes a second and, as a bottleneck sample, replace R_p (a
        // session-affinity pipe was then held for seconds by the limiter).
        // Queue-proven: the corrected RTT of the batch exceeds min_rtt by at least
        // 4 x min_rtt. A FIFO path held its bytes that long and was busy all the
        // while, so the sample is the path's rate: a bottleneck sample, in a bubble
        // too, and taken also from bytes sent before the pipe became SUSPECT (its
        // RTT sample stays out). The batch must also have been sent behind a
        // backlog of the pipe that takes at least 4 x min_rtt at R_p: a smaller
        // one (none, or a few control bytes) does not explain the delay, which
        // a rise of the propagation delay alone gives as well, and the sample
        // of a few bytes over an idle interval would replace R_p with a few
        // hundred bytes a second.
        // A zero RTT provides no positive lower bound for the queue proof.
        self.est.expire_rates(now);
        let min_rtt = self.est.min_rtt.get().filter(|m| !m.is_zero());
        let rate = self.est.rate;
        // How long the path held the newest byte.
        let held = |b: &Batch| {
            now.saturating_duration_since(b.time)
                .saturating_sub(ack_delay.min(peer_mad))
        };
        let proven = |b: &Batch| {
            // ACK delay is for the entry's newest byte. A merged tail or
            // a different write cannot prove that this batch queued.
            timed.is_some_and(|last| last.timed == b.timed)
                && min_rtt.is_some_and(|m| {
                    held(b).saturating_sub(m) >= m.saturating_mul(4)
                        && drain_time(b.start.saturating_sub(b.delivered), rate)
                            >= m.saturating_mul(4)
                })
        };
        let prefix = self.take_prefix(pos);
        if let Some(b) = self
            .batches
            .iter()
            .take_while(|b| b.start < pos)
            .filter(|b| {
                (b.last_elicits && old < b.timed.1 && b.timed.1 <= pos)
                    || (b.timed.0 < prefix && prefix <= b.timed.1)
            })
            .last()
            .copied()
            .filter(|b| b.timed.1 != 0 && (usable(b) || (proven(b) && proven_ok(b))))
        {
            // As BBR, the delivered bytes over the longer of the send and
            // the acknowledgement interval, but each with its own bytes:
            // the position may cover part of a later batch, sent after
            // this one, outside its send interval. Counting those over the
            // send interval would overstate the rate (by up to a batch per
            // round trip on a slow pipe whose peer acknowledges on its
            // timer, which the estimator's maximum then keeps).
            let send = b.time.saturating_duration_since(b.first_sent_time);
            let ack = now.saturating_duration_since(b.delivered_time);
            let rate_over =
                |bytes: u64, d: Duration| (!d.is_zero()).then(|| f64_of(bytes) / d.as_secs_f64());
            let sent_rate = rate_over(b.timed.1.min(pos).saturating_sub(b.delivered), send);
            let acked_rate = rate_over(pos - b.delivered, ack);
            let rate = match (sent_rate, acked_rate) {
                (Some(s), Some(a)) => Some(s.min(a)),
                (s, a) => s.or(a),
            }
            .map(u64_sat)
            .filter(|&r| r > 0);
            if let Some(rate) = rate {
                let limited = b.in_bubble || self.bottleneck_epoch == b.bottleneck_epoch;
                let queued = proven(&b);
                let app_limited = limited && !queued;
                // The queue kept the pipe busy while it held the batch. Where
                // that is less than half of the interval, the sample measures
                // a pause of the sender or an acknowledgement that the peer
                // held back: the pipe is at least as fast.
                let paused = queued
                    && limited
                    && rate <= self.est.rate
                    && held(&b).saturating_mul(2) < send.max(ack);
                let data = s
                    .rtt
                    .as_ref()
                    .filter(|r| {
                        b.confirmation.is_some() && ack_delay <= peer_mad && r.sent_at == b.time
                    })
                    .map(|r| {
                        let ahead = drain_time(b.unsent_ahead, self.est.rate);
                        (r.adjusted, r.adjusted.saturating_sub(ahead))
                    });
                let inflated =
                    app_limited && self.mp.is_some() && self.est.reject_inflated(rate, data);
                if !paused && !inflated {
                    self.est.rate_sample(rate, app_limited, now);
                    s.rate = Some((rate, app_limited));
                }
            }
            // The sampled range is covered even when the rest of its
            // write or a merged tail is not. Advance both interval origins.
            self.est.first_sent_time = b.time;
        }
        self.est.delivered_time = now;
        if pos > self.est.round_end {
            self.est.round += 1;
            self.est.round_end = self.sent;
            s.round_end = true;
        }
        self.est.expire_rates(now);
        let discard_tail = self.mp.is_none() && pos >= self.eliciting_end;
        while self
            .batches
            .front()
            .is_some_and(|b| discard_tail || b.end <= pos)
        {
            self.batches.pop_front();
        }
        self.batches.reclaim();
        if matches!(self.prefix_ends, Samples::Omitted(_)) && pos >= self.eliciting_end {
            self.prefix_ends = Samples::Empty;
        }
        if matches!(self.batches, Samples::Omitted(_)) && pos >= self.eliciting_end {
            self.batches = Samples::Empty;
        }
        self.bubbles.acked(pos);
        s
    }

    /// What an advance of the acknowledged position to `pos` reaches among
    /// the batches in flight: the limits and stream data of every batch it
    /// covers, a partly covered one included. A batch that absorbed others
    /// keeps where the first began, so it counts as reached; an omitted
    /// record or a coarse batch hides what the advance covers. One past all
    /// that asked for an acknowledgement holds the time the pipe ran dry,
    /// an application-limited moment.
    fn reached(&self, pos: u64) -> Reached {
        let mut reached = Reached::default();
        if matches!(self.batches, Samples::Omitted(_)) {
            reached.coarse = true;
            return reached;
        }
        for b in self.batches.iter().take_while(|b| b.start < pos) {
            reached.limits |= b.limits;
            reached.carried |= b.stream;
            reached.coarse |= b.coarse;
        }
        if pos > self.eliciting_end {
            reached.limits |= Limits::BUBBLE;
        }
        reached
    }

    /// Whether the advance to `pos` acknowledges a suspicion's `PIPE_PING`
    /// alone, apart from the bytes acknowledged before it by at least half
    /// the time between their sending: the path delivered them at its own
    /// pace, and the sample measures the path. Released together after an
    /// outage (in one advance, or both at once), the sample would measure
    /// the outage.
    fn probe_paced(&self, pos: u64, now: Instant) -> bool {
        let Some((prev_sent, prev_at)) = self.mp().prev_ack else {
            return false;
        };
        let old = self.acked;
        let mut covered = self
            .batches
            .iter()
            .take_while(|b| b.start < pos)
            .filter(|b| b.end > old && b.eliciting);
        let Some(b) = covered.next() else {
            return false;
        };
        if b.end < pos || covered.next().is_some() || !self.mp().probe_ends.contains(&b.end) {
            // Acknowledged together with earlier bytes, or not alone.
            return false;
        }
        now.saturating_duration_since(prev_at) >= b.time.saturating_duration_since(prev_sent) / 2
    }

    /// A `PIPE_ACK` of a multipath session advanced the acknowledged position
    /// to `pos` (see [`OutPipe::sample_ack`]): bytes sent before the pipe
    /// last became SUSPECT, or while it is suspect, and those `heard`
    /// rejects give no samples. The penalty, the outstanding `PIPE_PING`
    /// frames and a revalidation end when the position reaches them, and
    /// the acknowledged activity records go. `quiet`: the session is quiet,
    /// and the sample keeps out of `min_rtt`.
    pub(crate) fn mp_acked(
        &mut self,
        pos: u64,
        ack_delay: Duration,
        peer_mad: Duration,
        quiet: bool,
        heard: impl Fn(&Batch) -> bool,
        now: Instant,
    ) -> Acked {
        // Bytes sent before the pipe last became SUSPECT give no samples; nor
        // do bytes acknowledged while the
        // pipe is suspect: a probe sent during the outage measures the
        // outage, not the path.
        let outage = if self.in_outage() {
            self.sent
        } else {
            self.mp().suspect_pos
        };
        // The PIPE_PING of a suspicion was sent into it: its sample counts
        // only when the path delivered it at its own pace. It then counts
        // after another suspicion as well: on a path whose round trip
        // exceeds T_suspect, discarding it kept the estimate, and so the
        // suspicions, from ever catching up.
        let paced = self.probe_paced(pos, now);
        let probe = |b: &Batch| self.mp().probe_ends.contains(&b.end);
        let held = self.batch_reaching(pos).is_some_and(probe);
        // probe_paced checked that the batch is the probe's.
        let usable = |b: &Batch| (paced || !held && b.end > outage) && heard(b);
        let rtt_ok = self.state != OutState::Failed;
        // Bytes sent before SUSPECT (or acknowledged while suspect) still give a
        // queue-proven rate sample; a failed pipe and a suspension give none.
        let proven_ok = |b: &Batch| rtt_ok && heard(b);
        let fence = self.mp().delivery_proof.sent_at_start;
        let floor = self.acked.max(fence);
        let delivered = pos > floor
            && !self.in_outage()
            && !self.revalidating()
            && self
                .batches
                .range(self.batches.partition_point(|b| b.end <= floor)..)
                .take_while(|b| b.start < pos)
                .any(|b| b.watched && heard(b));
        self.observe_service(pos, ack_delay, peer_mad, now);
        let current_rtt = delivered && self.batch_reaching(pos).is_some_and(|b| b.start >= fence);
        let sample = self.sample_ack(
            pos, ack_delay, peer_mad, rtt_ok, quiet, usable, proven_ok, now,
        );
        let cost = self.proven_cost(peer_mad);
        let suspect = self.state == OutState::Suspect;
        let m = self.mp_mut();
        m.recovery_acked |= suspect;
        if current_rtt && sample.rtt.is_some() {
            m.delivery_proof.rtt_at = Some(now);
        }
        if delivered {
            m.delivery_proof.advance = Some((now, cost));
        }
        if !m.probe_ends.is_empty() {
            m.probe_ends.retain(|&e| e > pos);
        }
        let unpenalized = m.penalty_until.is_some_and(|p| pos >= p);
        if unpenalized {
            m.penalty_until = None;
        }
        // The acknowledged position reached the revalidation's PIPE_PING.
        let revalidated = matches!(m.revalidating, Some(Revalidation::Until(e)) if pos >= e);
        let mut activity = false;
        while m.activity_ends.front().is_some_and(|&e| e <= pos) {
            m.activity_ends.pop_front();
            activity = true;
        }
        m.activity_ends.reclaim();
        if let Samples::Omitted(end) = m.activity_ends
            && pos >= end
        {
            activity = end != 0;
            m.activity_ends = Samples::Empty;
        }
        Acked {
            sample,
            unpenalized,
            revalidated,
            activity,
        }
    }

    // ---- retained frames ------------------------------------------------------------

    /// The send-order position up to which lane `lane`'s bytes are all
    /// acknowledged: every frame it carried that ends there or before is
    /// acknowledged. Without lanes, the acknowledged position.
    #[inline]
    fn lane_floor(&self, lane: u64) -> u64 {
        match self.lanes.as_deref() {
            Some(l) => l.floor_of(lane).unwrap_or(u64::MAX),
            None => self.acked,
        }
    }

    /// Moves the retained frames of lane `lane` that its position covers
    /// to `acked`.
    pub(crate) fn take_acked_frames(&mut self, lane: u64, acked: &mut Vec<SentFrame>) {
        let floor = self.lane_floor(lane);
        let log = match self.lanes.as_deref_mut().and_then(|l| l.log_mut(lane)) {
            Some(log) => log,
            None => &mut self.mp_mut().log,
        };
        while let Some(&(end, f)) = log.front() {
            if end > floor {
                break;
            }
            log.pop_front();
            acked.push(f);
        }
        log.reclaim();
    }

    /// Whether the frame of lane `lane` whose record ends at send-order
    /// position `end` is acknowledged.
    #[inline]
    pub(crate) fn covered(&self, lane: u64, end: u64) -> bool {
        end <= self.lane_floor(lane)
    }

    /// Whether what the pipe sent up to send-order position `end`, in the
    /// batch that holds it, is acknowledged: by the cumulative point, or by
    /// the position of the lane the batch went on.
    pub(crate) fn covered_at(&self, end: u64) -> bool {
        if end <= self.acked {
            return true;
        }
        self.lanes.is_some()
            && self
                .batch_reaching(end)
                .is_some_and(|b| b.lane != u32::MAX && self.covered(u64::from(b.lane), end))
    }

    /// Stream data beyond the acknowledged position is retained.
    pub(crate) fn stream_unacked(&self) -> bool {
        let unacked = |lane: u64, log: &FrameLog| {
            let floor = self.lane_floor(lane);
            log.iter()
                .any(|(end, f)| *end > floor && matches!(f, SentFrame::Stream { .. }))
        };
        unacked(0, &self.mp().log)
            || self
                .lanes
                .as_deref()
                .is_some_and(|l| l.logs().any(|(n, log)| unacked(n, log)))
    }

    /// Stream data that is neither acknowledged nor reinjected: what the
    /// pipe may still deliver to the peer on its own.
    pub(crate) fn stream_pending(&self) -> bool {
        let upto = self.mp().reinjected_upto;
        let pending = |lane: u64, log: &FrameLog| {
            let floor = self.lane_floor(lane).max(upto);
            log.iter()
                .any(|(end, f)| *end > floor && matches!(f, SentFrame::Stream { .. }))
        };
        pending(0, &self.mp().log)
            || self
                .lanes
                .as_deref()
                .is_some_and(|l| l.logs().any(|(n, log)| pending(n, log)))
    }

    /// The retained log is authoritative even when a stream's optional
    /// scheduling index has no room. Positions are in send order.
    pub(crate) fn retained_frames(&self) -> impl Iterator<Item = (u64, SentFrame)> + '_ {
        std::iter::once((0, &self.mp().log))
            .chain(self.lanes.as_deref().into_iter().flat_map(OutLanes::logs))
            .flat_map(|(lane, log)| {
                let floor = self.lane_floor(lane);
                log.iter().copied().filter(move |(end, _)| *end > floor)
            })
    }

    pub(crate) fn take_reinjection(&mut self, frames: &mut Vec<SentFrame>, defer: bool) -> bool {
        let upto = self.mp().reinjected_upto;
        let controls = self.mp().controls_upto;
        let mut pending = false;
        for (end, f) in self.retained_frames() {
            if f.repeated_control() {
                if end <= controls {
                    continue;
                }
                if defer {
                    pending = true;
                    continue;
                }
            } else if end <= upto {
                continue;
            }
            frames.push(f);
        }
        let sent = self.sent;
        let m = self.mp_mut();
        m.reinjected_upto = sent;
        if !pending {
            m.controls_upto = sent;
        }
        pending
    }

    pub(crate) fn restore_retained(&mut self) {
        let m = self.mp_mut();
        m.reinjected_upto = 0;
        m.controls_upto = 0;
    }

    pub(crate) fn resume_controls(&mut self, frames: &mut Vec<SentFrame>) {
        let lo = self.mp().controls_upto;
        let hi = self.mp().reinjected_upto;
        if lo < hi {
            frames.extend(self.retained_frames().filter_map(|(end, f)| {
                (lo < end && end <= hi && f.repeated_control()).then_some(f)
            }));
            self.mp_mut().controls_upto = hi;
        }
    }

    pub(crate) fn lost_at(&self, end: u64) -> bool {
        end <= self.mp().reinjected_upto
    }

    pub(crate) fn count_reinjected(&mut self, bytes: u64) {
        self.mp_mut().bytes_reinjected += bytes;
    }

    pub(crate) fn charge_reinjection(
        &mut self,
        key: StreamKey,
        start: u64,
        end: u64,
        scan: bool,
    ) -> Option<u64> {
        if self.mp().reinjected_upto == 0 {
            return None;
        }
        let lanes = self.lanes.as_deref().map_or(1, OutLanes::next_number);
        for lane in 0..lanes {
            let floor = self.lane_floor(lane);
            let log = match self.lanes.as_deref_mut().and_then(|l| l.log_mut(lane)) {
                Some(log) => log,
                None => &mut self.mp_mut().log,
            };
            if let Some(next) = log.resend_end(key, floor, start, end, scan) {
                self.count_reinjected(next - start);
                return Some(next);
            }
        }
        None
    }

    // ---- lanes ----------------------------------------------------------------------

    /// The lanes, once one was opened.
    #[inline]
    pub(crate) fn lanes(&self) -> Option<&OutLanes> {
        self.lanes.as_deref()
    }

    /// The carrier offers lanes (or no longer).
    pub(crate) fn set_lanes_offered(&mut self, on: bool) {
        self.lanes_offered = on;
    }

    /// The carrier's datagram channel, as the driver reports it.
    pub(crate) fn set_channel(&mut self, channel: Channel) {
        **self.channel.get_or_insert_with(|| Box::new(channel)) = channel;
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn clear_channel(&mut self) -> bool {
        self.channel.take().is_some()
    }

    /// The carrier's datagram channel.
    #[inline]
    pub(crate) fn channel(&self) -> Option<Channel> {
        self.channel.as_deref().copied()
    }

    /// Whether the carrier offers lanes.
    #[inline]
    pub(crate) fn lanes_offered(&self) -> bool {
        self.lanes_offered
    }

    /// The lanes of the direction, lane 0 included.
    pub(crate) fn lane_count(&self) -> u64 {
        1 + self.lanes.as_deref().map_or(0, OutLanes::opened)
    }

    /// Bytes written to the carriers, over every lane (the first records of
    /// lanes included).
    pub(crate) fn bytes_written(&self) -> u64 {
        match self.lanes.as_deref() {
            Some(l) => {
                l.tx(0).map_or(0, LaneTx::sent) + l.iter().map(|(_, x)| x.tx().sent()).sum::<u64>()
            }
            None => self.sent,
        }
    }

    /// The bytes written on lane `lane` (its position): 0 for a lane never
    /// opened.
    pub(crate) fn sent_on(&self, lane: u64) -> u64 {
        match self.lanes.as_deref() {
            Some(l) => l.tx(lane).map_or(0, LaneTx::sent),
            None if lane == 0 => self.sent,
            None => 0,
        }
    }

    /// The position acknowledged on lane `lane`.
    pub(crate) fn acked_on(&self, lane: u64) -> u64 {
        match self.lanes.as_deref() {
            Some(l) => l.tx(lane).map_or(0, LaneTx::acked),
            None if lane == 0 => self.acked,
            None => 0,
        }
    }

    /// Reports the most recent newly acknowledged probe and the newest one
    /// proved on its own pair. While the receive round needs proof, retain
    /// the first cross-acknowledged probe per lane so an equal or older
    /// same-pair snapshot can still prove that round.
    pub(crate) fn pings_acked(
        &mut self,
        lane: u64,
        pos: u64,
        matched_return: bool,
        receive_floor: Option<u64>,
    ) -> (Option<u64>, Option<u64>) {
        let Some(m) = self.mp.as_deref_mut() else {
            return (None, None);
        };
        let mut latest = None;
        let mut returned = None;
        let mut retained = false;
        m.probes.retain_mut(|probe| {
            let current = receive_floor.is_some_and(|floor| probe.sequence > floor);
            if probe.lane != lane || probe.end > pos {
                return !probe.acknowledged || current;
            }
            if !probe.acknowledged {
                probe.acknowledged = true;
                latest = latest.max(Some(probe.sequence));
                m.pings_answered += 1;
            }
            if !current {
                return false;
            }
            if matched_return {
                returned = returned.max(Some(probe.sequence));
                return false;
            }
            !std::mem::replace(&mut retained, true)
        });
        (latest, returned)
    }

    pub(crate) fn pings_sent(&self) -> u64 {
        self.mp().pings_sent
    }

    pub(crate) fn revalidating(&self) -> bool {
        self.mp().revalidating.is_some()
    }

    /// The peer acknowledged position `pos`, at most the bytes written
    /// there, on lane `lane`: whether the lane's position moved, and the
    /// cumulative acknowledgement point when it advanced. Without lanes
    /// both move together. With lanes the held bytes are taken again at
    /// `now`.
    pub(crate) fn ack_lane(&mut self, lane: u64, pos: u64, now: Instant) -> (bool, Option<u64>) {
        let span = self.held_span();
        let Some(l) = self.lanes.as_deref_mut() else {
            let moved = lane == 0 && pos > self.acked;
            return (moved, moved.then_some(pos));
        };
        let top = l.top(lane, pos);
        if !l.ack(lane, pos) {
            return (false, None);
        }
        l.note_held(self.sent, now, span);
        let cum = l.cumulative(self.sent);
        l.entry_top = (cum > self.acked).then_some(top.unwrap_or(0));
        (true, (cum > self.acked).then_some(cum))
    }

    /// The window of the held bytes' minimum: `RTT_base_p`.
    fn held_span(&self) -> Duration {
        self.limiter
            .as_deref()
            .map_or(self.est.srtt, |l| l.base_rtt(&self.est))
    }

    /// The held bytes the limiter leaves out of the bytes in flight at
    /// `now`: all of them during start-up, the
    /// smallest count of the last `RTT_base_p` afterwards; none without
    /// lanes or a limiter.
    pub(crate) fn held_out(&self, now: Instant) -> Held {
        match self.lanes.as_deref() {
            Some(l) => Held {
                now: l.held().count(),
                min: l.held().min(now, self.held_span()),
            },
            None => Held::default(),
        }
    }

    /// The bytes in flight as the limiter counts them at `now`: the
    /// ack-eliciting bytes beyond the acknowledged position, less the held
    /// bytes it leaves out.
    pub(crate) fn limiter_in_flight(&self, now: Instant) -> u64 {
        let raw = self.eliciting_in_flight();
        match self.limiter.as_deref() {
            Some(l) => raw.saturating_sub(l.left_out(self.held_out(now))),
            None => raw,
        }
    }

    /// Whether a lane may be opened now: the carrier offers lanes, a
    /// position above 0 is acknowledged on lane 0, no lane is unconfirmed,
    /// none was refused, and the next number is below the peer's `max`
    /// (its Max Lanes).
    pub(crate) fn may_open_lane(&self, max: u64, now: Instant) -> bool {
        if !self.lanes_offered || !self.takes_new_data() || self.acked_on(0) == 0 {
            return false;
        }
        match self.lanes.as_deref() {
            None => max > 1,
            Some(l) => {
                !l.closed()
                    && l.unconfirmed().is_none()
                    && l.next_number() < max
                    && l.retry_due(now)
            }
        }
    }

    /// Requests the next lane: its number. The driver attaches its stream
    /// with [`Self::lane_attached`].
    pub(crate) fn request_lane(&mut self) -> u64 {
        let (sent, acked, unsent) = (self.sent, self.acked, self.carrier_unsent);
        self.lanes
            .get_or_insert_with(|| Box::new(OutLanes::new(sent, acked, unsent, self.eliciting_end)))
            .request()
    }

    /// The driver attached requested lane `n`; `false` when it is not one.
    pub(crate) fn lane_attached(&mut self, n: u64, framing: Framing) -> bool {
        self.lanes
            .as_deref_mut()
            .is_some_and(|l| l.attach(n, framing))
    }

    /// Requested lane `n` was not opened this time (no error): requested
    /// again later.
    /// Not before one smoothed RTT: a stream may be free by then.
    pub(crate) fn lane_unopened(&mut self, n: u64, now: Instant) -> bool {
        let retry_at = now + self.est.srtt;
        self.lanes
            .as_deref_mut()
            .is_some_and(|l| l.unrequest(n, retry_at))
    }

    /// Lane `n` ended before it was confirmed: refused. `false` when it was
    /// not unconfirmed.
    pub(crate) fn refuse_lane(&mut self, n: u64) -> bool {
        self.lanes.as_deref_mut().is_some_and(|l| l.refuse(n))
    }

    /// The lanes, to change their bindings and write state.
    #[inline]
    pub(crate) fn lanes_mut(&mut self) -> Option<&mut OutLanes> {
        self.lanes.as_deref_mut()
    }

    // ---- write progress -------------------------------------------------------------

    /// Lane zero did not refuse the last bytes.
    #[inline]
    pub(crate) fn is_writable(&self) -> bool {
        !matches!(self.hold, Some(Hold::Refused { .. }))
    }

    /// Lane zero is writable with no write call in progress.
    #[inline]
    pub(crate) fn open(&self) -> bool {
        self.hold.is_none()
    }

    /// Some stream lane can start a write and pacing allows it.
    pub(crate) fn stream_open(&self) -> bool {
        !self.limiter_held()
            && (self.open() && self.write_idle()
                || self
                    .lanes()
                    .is_some_and(|lanes| lanes.data_lanes().any(OutLane::open)))
    }

    /// A stream lane accepts bytes, including during its current write.
    pub(crate) fn stream_writable(&self) -> bool {
        self.is_writable()
            || self
                .lanes()
                .is_some_and(|lanes| lanes.data_lanes().any(OutLane::is_writable))
    }

    pub(crate) fn write_idle(&self) -> bool {
        self.writing == 0
    }

    /// The carrier declares a low-water mark (or no longer); `true` when it
    /// declares one it did not have.
    pub(crate) fn set_low_water(&mut self, on: bool) -> bool {
        let new = on && !self.low_water;
        self.low_water = on;
        new
    }

    /// The carrier's unsent bytes; `true` when this is the first count it
    /// reports (which declares the capability).
    pub(crate) fn set_unsent(&mut self, bytes: u64, now: Instant) -> bool {
        let first = !self.unsent_reported;
        if (first || bytes < self.carrier_unsent || bytes == 0)
            && let Some(m) = self.mp.as_deref_mut()
        {
            m.unsent_progress = now;
        }
        self.unsent_reported = true;
        self.carrier_unsent = bytes;
        first
    }

    /// The unsent bytes of lane `lane`'s carrier stream; the pipe's are
    /// the sum over its lanes. `true` when this
    /// is the first count the pipe reports.
    pub(crate) fn set_lane_unsent(&mut self, lane: u64, bytes: u64, now: Instant) -> bool {
        let total = match self.lanes.as_deref_mut() {
            Some(l) => l.set_unsent(lane, bytes),
            None if lane == 0 => bytes,
            None => return false,
        };
        self.set_unsent(total, now)
    }

    /// A write to lane `lane` (not 0) ended, the carrier refusing bytes or
    /// not: the lane's writability and write stall
    /// ([`OutPipe::write_stall_from`]).
    pub(crate) fn lane_write(&mut self, lane: u64, refused: bool, now: Instant) {
        if let Some(l) = self.lanes.as_deref_mut() {
            l.set_writable(lane, !refused, now);
        }
    }

    /// The carrier's unsent bytes, `None` until the adapter reported a
    /// count (reported as `queued_bytes`).
    #[inline]
    pub(crate) fn reported_unsent(&self) -> Option<u64> {
        self.unsent_reported.then_some(self.carrier_unsent)
    }

    /// The carrier took `bytes` of the batch being written on lane `lane`.
    pub(crate) fn written(&mut self, lane: u64, bytes: u64) {
        match self.lanes.as_deref_mut() {
            Some(l) if lane != 0 => l.took(lane, bytes),
            _ => self.writing = self.writing.saturating_sub(bytes),
        }
    }

    /// Whether the batch of lane 0 was taken whole and the parameters were
    /// in the first one.
    pub(crate) fn parameters_written(&self) -> bool {
        self.tp_sent && self.writing == 0
    }

    /// `Q_p`: bytes committed to the pipe and not yet transmitted, over its
    /// lanes: those of the batches whose write calls have not finished (in
    /// full until a call returns, then what the carrier did not take) plus
    /// the carrier's unsent count, 0 where the adapter reports none.
    #[inline]
    pub(crate) fn queued(&self) -> u64 {
        self.carrier_unsent + self.writing + self.lanes.as_deref().map_or(0, OutLanes::writing)
    }

    /// A write call's progress: `w` reports a call that started, or one
    /// that ended and whether the carrier refused bytes. `has_data`: stream
    /// data waits for a pipe, which makes a pipe that holds the writes the
    /// bottleneck, when the hold begins or ends. `waits`: bytes wait for
    /// this one, which starts the write-stall clock of a refusing carrier.
    /// A refusal reported again changes nothing.
    pub(crate) fn write_progress(
        &mut self,
        w: &super::super::PipeWrite,
        has_data: bool,
        waits: bool,
        now: Instant,
    ) {
        let hold = match w.end {
            None => Hold::Call {
                start: w.start,
                bytes: w.bytes,
            },
            Some(end) if w.refused => Hold::Refused { end },
            Some(end) => {
                if w.bytes > 0
                    && let Some(l) = self.lanes.as_deref_mut()
                {
                    l.zero_progress(end);
                }
                if self.hold.take().is_none() {
                    return;
                }
                if let Some(m) = self.mp.as_deref_mut() {
                    m.waiting_since = None;
                }
                if std::mem::take(&mut self.held_with_data) || has_data {
                    self.bottleneck_epoch += 1;
                }
                return;
            }
        };
        match self.hold {
            Some(Hold::Refused { .. }) if matches!(hold, Hold::Refused { .. }) => return,
            None => self.held_with_data = has_data,
            Some(_) => self.held_with_data |= has_data,
        }
        self.hold = Some(hold);
        if waits && matches!(hold, Hold::Refused { .. }) {
            self.mp_mut().waiting_since = Some(now);
        }
    }

    /// When a write opportunity ends with nothing
    /// more for the pipe, empty or not, the pipe is application limited
    /// (`waiting` false), and for a delivery window the moment is the
    /// peer's (`credit`) while data for the pipe waits for its credit;
    /// one that ended while data waited for the pipe
    /// (its batch bound reached, a capped frame, the limiter holding it)
    /// makes the pipe the bottleneck. Taking a waiting end for neither left
    /// the bytes in flight of a pipe loaded in both directions, whose
    /// writer arriving data wakes while it is held, without a bottleneck
    /// sample.
    pub(crate) fn opportunity_ended(&mut self, waiting: bool, credit: bool) {
        if waiting {
            self.bottleneck_epoch += 1;
            return;
        }
        self.bubbles.end(self.sent, credit);
    }

    /// Bytes wait for the pipe while it refuses them: the write-stall
    /// clock starts now.
    pub(crate) fn refused_since(&mut self, now: Instant) {
        self.mp_mut().waiting_since = Some(now);
    }

    /// Whether the write-stall clock of a refusing pipe is still to start:
    /// live, not writable, no bytes recorded as waiting.
    pub(crate) fn refusing_unclocked(&self) -> bool {
        !self.is_writable() && self.is_live() && self.mp().waiting_since.is_none()
    }

    /// The write stall of the pipe, if it has one: since a write call in
    /// progress started, or since a refusing carrier, while bytes wait (since
    /// `waits_since` when none were recorded), last took some: when its
    /// unsent count last decreased, or the end of the call that found it
    /// full.
    ///
    /// With lanes, the oldest of their stalls, but not before any lane last
    /// took bytes. None starts before the pipe became usable.
    pub(crate) fn write_stall(
        &self,
        waits_since: impl FnOnce() -> Option<Instant>,
    ) -> Option<WriteStall> {
        let zero = self.lane_zero_stall(waits_since);
        let stall = match self.lanes.as_deref() {
            Some(l) => l.stall(zero),
            None => zero,
        }?;
        Some(WriteStall {
            from: stall.from.max(self.mp().usable_at),
            ..stall
        })
    }

    /// The write stall of the pipe's own carrier (lane 0).
    fn lane_zero_stall(&self, waits_since: impl FnOnce() -> Option<Instant>) -> Option<WriteStall> {
        match self.hold? {
            Hold::Call { start, bytes } => Some(WriteStall { from: start, bytes }),
            Hold::Refused { end } => {
                let m = self.mp();
                let since = m.waiting_since.or_else(waits_since)?;
                Some(WriteStall {
                    from: since.max(if self.unsent_reported {
                        m.unsent_progress
                    } else {
                        end
                    }),
                    bytes: 0,
                })
            }
        }
    }

    /// Peer data arrived on the attachment: its acknowledgements may wait
    /// behind that data.
    pub(crate) fn data_arrived(&mut self, now: Instant) {
        if let Some(m) = self.mp.as_deref_mut() {
            m.data_at = Some(now);
        }
    }

    /// When peer data last arrived on the attachment.
    pub(crate) fn data_at(&self) -> Option<Instant> {
        self.mp().data_at
    }

    /// The start of a new outbound health evidence generation.
    pub(in crate::proto::session) fn reset_delivery_proof(&mut self) {
        let sent = self.sent;
        self.mp_mut().delivery_proof = DeliveryProof {
            sent_at_start: sent,
            ..DeliveryProof::default()
        };
    }

    /// The bytes whose arrival lets the peer advance the pipe's
    /// acknowledged position: the rest of the oldest unacknowledged write up
    /// to the end of its first ack-eliciting record.
    pub(in crate::proto::session) fn next_ack_bytes(&self) -> u64 {
        if self.acked >= self.eliciting_end {
            return 0;
        }
        self.oldest_eliciting_batch().map_or(0, |b| {
            let end = self.prefix_ends.front().map_or(b.end, |&e| e.min(b.end));
            end.saturating_sub(self.acked.max(b.start))
        })
    }

    /// How long `bytes` may take on the pipe. For many more than its pace
    /// comes from, the initial estimate still holds, whatever small frames
    /// measured.
    fn transmit_time(&self, bytes: u64, peer_mad: Duration) -> Duration {
        let unproven = initial_pto(peer_mad).saturating_sub(self.est.pto(peer_mad));
        self.mp().service.transmit(bytes, unproven)
    }

    /// The longest healthy acknowledgement stall of the pipe.
    pub(in crate::proto::session) fn stall_cost(&self, peer_mad: Duration) -> Duration {
        self.est
            .pto(peer_mad)
            .saturating_add(self.transmit_time(self.next_ack_bytes(), peer_mad))
    }

    /// [`Self::stall_cost`] with only the transmission time the pipe has
    /// shown: the measure for comparing pipes.
    pub(in crate::proto::session) fn proven_cost(&self, peer_mad: Duration) -> Duration {
        self.est.pto(peer_mad).saturating_add(self.proven_time())
    }

    /// The time the bytes the next acknowledgement waits for are known to
    /// take.
    pub(in crate::proto::session) fn proven_time(&self) -> Duration {
        self.mp().service.proven(self.next_ack_bytes())
    }

    /// The longest healthy write of `bytes`.
    pub(in crate::proto::session) fn write_cost(&self, bytes: u64, peer_mad: Duration) -> Duration {
        self.est
            .pto(peer_mad)
            .saturating_add(self.transmit_time(bytes, peer_mad))
    }

    /// `rate` limited to what the pipe has shown. A rate is a maximum, which
    /// hides a drop. The pace tells, and so does the oldest unacknowledged
    /// write, watched `from` an instant on: neither it nor what was ahead of
    /// it has arrived.
    pub(in crate::proto::session) fn shown_rate(
        &self,
        rate: f64,
        peer_mad: Duration,
        from: Instant,
        now: Instant,
    ) -> f64 {
        let late = self.oldest_watched_batch().and_then(|b| {
            let waited = now.saturating_duration_since(b.time.max(from));
            let late = waited.saturating_sub(self.est.pto(peer_mad));
            (!late.is_zero()).then(|| f64_of(b.end - b.delivered) / late.as_secs_f64())
        });
        rate.min(self.mp().service.rate().unwrap_or(f64::INFINITY))
            .min(late.unwrap_or(f64::INFINITY))
            .max(1.0)
    }

    /// The pipe showed that `bytes` take `time` (tests).
    #[cfg(any(
        test,
        all(
            feature = "test-hooks",
            any(feature = "tokio", feature = "blocking"),
            not(loom)
        )
    ))]
    pub(in crate::proto::session) fn show_pace(&mut self, bytes: u64, time: Duration) {
        self.mp_mut().service = Service::shown(bytes, time);
    }

    /// Records the gap that an advance of the acknowledged position to `pos`
    /// ends, before it changes the stall clock or the RTT estimate.
    ///
    /// The pipe moved nothing but these bytes since the previous advance or,
    /// had it been idle by then, since they can have reached the bottleneck:
    /// no earlier than the oldest and no later than the newest of the writes
    /// the advance reaches.
    fn observe_service(&mut self, pos: u64, ack_delay: Duration, peer_mad: Duration, now: Instant) {
        // The ACK Delay counts from the newest byte of the entry's own lane.
        let timed = self
            .lanes
            .as_ref()
            .and_then(|l| l.entry_top)
            .is_none_or(|top| top == pos);
        let held = if timed {
            ack_delay.min(peer_mad)
        } else {
            Duration::ZERO
        };
        let arrived = now.checked_sub(held).unwrap_or(now);
        let previous = std::mem::replace(&mut self.mp_mut().arrived_at, arrived);
        if !self.est.sampled || self.oldest_unacked_watched().is_none() {
            return;
        }
        let min_rtt = self.est.min_rtt.get().unwrap_or_default();
        let Some(oldest) = self.oldest_eliciting_batch() else {
            return;
        };
        let from = self.acked.max(oldest.start);
        let reached = self
            .batches
            .range(self.batches.partition_point(|b| b.end <= from)..)
            .take_while(|b| b.start < pos)
            .filter(|b| b.eliciting)
            .last();
        let Some(newest) = reached.filter(|b| !b.coarse && b.timed == (b.start, b.end)) else {
            // The times of its writes are not known.
            return;
        };
        let since = |sent: Instant| arrived.saturating_duration_since(previous.max(sent + min_rtt));
        let (least, most) = (since(newest.time), since(oldest.time));
        self.mp_mut()
            .service
            .observe(pos.saturating_sub(from), least, most, peer_mad);
    }

    /// The most recent eligible proof at this cut.
    pub(in crate::proto::session) fn delivery_proof_at(
        &self,
        now: Instant,
        cost: Duration,
    ) -> Option<Instant> {
        let proof = &self.mp().delivery_proof;
        let (at, at_ack) = proof.advance?;
        let fresh_rtt = now.saturating_duration_since(proof.rtt_at?)
            < super::super::estimator::RTT_EVIDENCE_WINDOW;
        (fresh_rtt && now.saturating_duration_since(at) < at_ack.min(cost).saturating_mul(2))
            .then_some(at)
    }

    /// The reference time of an ack stall, not before `detect_from`, if
    /// the pipe has one.
    pub(crate) fn ack_stall_from(&self, detect_from: Instant) -> Option<Instant> {
        let oldest = self.oldest_unacked_watched();
        #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
        let oldest = oldest.or(self.mp().delivery_proof.fixture_waiting);
        let oldest = oldest?;
        let from = self.last_advance.max(oldest);
        Some(from.max(detect_from))
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(in crate::proto::session) fn fixture_stall_evidence(
        &mut self,
        now: Instant,
        cost: Duration,
        peer_mad: Duration,
        waiting: bool,
    ) {
        self.est.srtt = cost.saturating_sub(peer_mad + Duration::from_millis(1));
        self.est.rttvar = Duration::ZERO;
        let proof = &mut self.mp_mut().delivery_proof;
        if waiting {
            proof.fixture_waiting = Some(now);
        } else {
            proof.rtt_at = Some(now);
            proof.advance = Some((now, cost));
        }
    }

    /// The time the carrier's unsent bytes need to be transmitted,
    /// `queued_bytes` / `R_p`; `None` where the adapter reports no count.
    pub(crate) fn queue_delay(&self) -> Option<Duration> {
        let unsent = self.reported_unsent()?;
        Some(drain_time(unsent, self.est.rate))
    }

    // ---- probes ---------------------------------------------------------------------

    /// Since when a `PIPE_PING` is owed.
    #[inline]
    pub(crate) fn ping_wanted(&self) -> Option<Instant> {
        self.mp().ping_wanted
    }

    /// A `PIPE_PING` is owed from now, unless one is.
    pub(crate) fn want_ping(&mut self, now: Instant) {
        self.mp_mut().ping_wanted.get_or_insert(now);
    }

    /// A `PIPE_PING` is due now (an idle probe).
    pub(crate) fn probe(&mut self, now: Instant) {
        self.mp_mut().ping_wanted = Some(now);
    }

    /// A `PIPE_PING` went into the batch being written.
    pub(crate) fn ping_written(&mut self) {
        let m = self.mp_mut();
        m.ping_wanted = None;
        m.pings_sent += 1;
        m.ping_in_batch = true;
        m.probe_in_batch |= std::mem::take(&mut m.suspect_ping);
    }

    /// The reference of the idle probe: the last ack-eliciting byte, or
    /// when the pipe became usable if later.
    #[inline]
    pub(crate) fn last_eliciting(&self) -> Instant {
        self.mp().last_eliciting_or_usable()
    }

    /// The pipe's own idle-probe interval and jitter (`None`: the
    /// session's), the draw u of the current wait, and whether it draws as
    /// usual (false: a bootstrap pipe's first wait, from the whole interval).
    #[inline]
    pub(crate) fn probe_settings(&self) -> (Option<Period>, Option<f64>, f64, bool) {
        let m = self.mp();
        (m.probe_interval, m.probe_jitter, m.probe_u, !m.boot_wait)
    }

    /// `H_p` of the current idle-probe wait: `hold()` the first time it is
    /// asked for after the wait started, the same value after.
    pub(crate) fn probe_hold(&self, hold: impl FnOnce() -> Duration) -> Duration {
        use std::sync::atomic::Ordering::Relaxed;
        // Without multipath state nothing is kept: the shared default is
        // never written.
        let Some(mp) = self.mp.as_deref() else {
            return hold();
        };
        let c = &mp.probe_hold;
        match c.load(Relaxed) {
            u64::MAX => {
                let h = hold();
                let n = u64::try_from(h.as_nanos()).unwrap_or(u64::MAX - 1);
                c.store(n, Relaxed);
                Duration::from_nanos(n)
            }
            n => Duration::from_nanos(n),
        }
    }

    /// Return-pipe liveness: a `PIPE_PING` is owed when the pipe has sent
    /// nothing ack-eliciting for longer than `quiet`, unless the batch
    /// carries one.
    pub(crate) fn check_liveness(&mut self, quiet: Duration, now: Instant) {
        // An advance of the acknowledged position proves the pipe as a
        // sent byte does: an answer that
        // acknowledges the pipe's own PIPE_PING carries none, so PIPE_PING
        // frames never answer each other however long an exchange takes.
        let last = self.mp().last_eliciting_or_usable().max(self.last_advance);
        let m = self.mp_mut();
        // One PIPE_PING per batch is enough.
        if !m.ping_in_batch && now.saturating_duration_since(last) > quiet {
            m.ping_wanted.get_or_insert(now);
        }
    }

    // ---- PIPE_ACK on the pipe -------------------------------------------------------

    /// The first record still owes its complete snapshot.
    #[inline]
    pub(crate) fn snapshot_first(&self) -> bool {
        self.mp().snapshot_first
    }

    /// A `PIPE_PING` arrived on the attachment's inbound pipe: the `PIPE_ACK`
    /// that answers it goes on this pipe too.
    #[inline]
    pub(crate) fn answers_ping(&self) -> bool {
        self.mp().answer_ping
    }

    /// The answer to a `PIPE_PING` goes on this pipe too.
    pub(crate) fn answer_ping(&mut self) {
        self.mp_mut().answer_ping = true;
    }

    /// The first record owes no snapshot any more (nothing to report).
    pub(crate) fn no_first_snapshot(&mut self) {
        self.mp_mut().snapshot_first = false;
    }

    /// A `PIPE_ACK` went on the pipe: the first record's snapshot and the
    /// answer to a `PIPE_PING` are written.
    pub(crate) fn pipe_ack_written(&mut self) {
        let m = self.mp_mut();
        m.snapshot_first = false;
        m.answer_ping = false;
    }

    // ---- reinjection hold -----------------------------------------------------------

    /// The reinjection hold ends: a `PIPE_ACK` arrived.
    pub(crate) fn end_reinject_hold(&mut self) {
        self.mp_mut().reinject_hold = None;
    }

    /// When the reinjection hold ends, while it lasts after `now`.
    #[inline]
    pub(crate) fn reinject_hold_after(&self, now: Instant) -> Option<Instant> {
        self.mp().reinject_hold.filter(|&t| t > now)
    }

    /// The bytes the pipe may still reinject while its reinjection hold
    /// lasts at `now` (`chunk` in all); `None` without a hold.
    #[inline]
    pub(crate) fn reinject_room(&self, chunk: u64, now: Instant) -> Option<u64> {
        let m = self.mp();
        m.reinject_hold
            .is_some_and(|t| now < t)
            .then(|| chunk.saturating_sub(m.reinject_held))
    }

    /// The reinjection hold is used up for now (a frame at offset 0 needs
    /// more than it leaves): at least `chunk` counts as reinjected.
    pub(crate) fn exhaust_reinject_hold(&mut self, chunk: u64) {
        let m = self.mp_mut();
        m.reinject_held = m.reinject_held.max(chunk);
    }

    /// The pipe reinjected `n` bytes: they count against the hold while
    /// one is set.
    pub(crate) fn reinjected(&mut self, n: u64) {
        let m = self.mp_mut();
        if m.reinject_hold.is_some() {
            m.reinject_held += n;
        }
    }

    // ---- penalties and counters ------------------------------------------------------

    /// The opportunistic-reinjection penalty: the pipe takes no new stream
    /// data until everything sent so far is acknowledged; the first of an
    /// episode halves its rate. `None` when nothing is in flight, else
    /// whether this started an episode.
    pub(crate) fn penalize(&mut self) -> Option<bool> {
        if self.acked >= self.sent {
            return None;
        }
        let sent = self.sent;
        let first = self.mp().penalty_until.is_none();
        if first {
            self.est.penalize();
        }
        self.mp_mut().penalty_until = Some(sent);
        Some(first)
    }

    /// Bytes copied opportunistically onto the pipe.
    pub(crate) fn opportunistic(&mut self, n: u64) {
        self.mp_mut().bytes_opportunistic += n;
    }

    /// The quality counters: `None` outside
    /// multipath.
    pub(crate) fn quality(&self) -> Option<PipeQuality> {
        let m = self.mp.as_deref()?;
        Some(PipeQuality {
            joined_at: Some(m.joined_at),
            suspect_count: m.suspect_count,
            in_probation: m.probation.active(),
            revalidating: m.revalidating.is_some(),
            bytes_reinjected: m.bytes_reinjected,
            bytes_opportunistic: m.bytes_opportunistic,
            bytes_redundant: m.bytes_redundant,
            pings_sent: m.pings_sent,
            pings_answered: m.pings_answered,
        })
    }

    /// The `spread-round-robin` current value of the session's policy.
    #[inline]
    pub(crate) fn rr_current(&self) -> f64 {
        self.mp().rr_current
    }

    /// Moves the round-robin current value by `delta`, or resets it for a
    /// pipe that is not eligible (`None`).
    pub(crate) fn rr_step(&mut self, delta: Option<f64>) {
        let m = self.mp_mut();
        m.rr_current = delta.map_or(0.0, |d| m.rr_current + d);
    }

    // ---- revalidation ----------------------------------

    /// Starts a revalidation: its `PIPE_PING` is owed now. `false` when the
    /// pipe is not eligible or awaits one.
    pub(crate) fn revalidate(&mut self, now: Instant) -> bool {
        if !self.revalidatable() {
            return false;
        }
        let m = self.mp_mut();
        m.revalidating = Some(Revalidation::PingOwed);
        m.ping_wanted.get_or_insert(now);
        true
    }

    /// The revalidation ends; whether one was awaited.
    pub(crate) fn end_revalidation(&mut self) -> bool {
        self.mp_mut().revalidating.take().is_some()
    }

    // ---- probation ---------------------------------------

    /// In probation.
    #[inline]
    pub(crate) fn in_probation(&self) -> bool {
        self.mp().probation.active()
    }

    /// When the current probation started, and its exponent.
    pub(crate) fn probation(&self) -> Option<(Instant, u32)> {
        self.mp.as_deref()?.probation.current()
    }

    /// The pipe's own probation history (fate group 0).
    pub(crate) fn history(&self) -> History {
        self.mp().probation.history()
    }

    /// The pipe's own probation history, to change.
    pub(crate) fn history_mut(&mut self) -> &mut History {
        self.mp_mut().probation.history_mut()
    }

    /// A probation with exponent `k` starts now, when `enabled`; the ACTIVE
    /// period that begins counts for the uptime cap when `counted`.
    pub(crate) fn start_probation(&mut self, k: u32, enabled: bool, counted: bool, now: Instant) {
        self.mp_mut().probation.start(k, enabled, counted, now);
    }

    /// Probation was disabled: one in progress ends now; whether one did.
    pub(crate) fn cancel_probation(&mut self) -> bool {
        self.mp_mut().probation.cancel()
    }

    /// The probation ended when due.
    pub(crate) fn end_probation(&mut self) {
        self.mp_mut().probation.end();
    }

    /// The pipe became suspect: whether it was in probation, and when its
    /// ACTIVE period began if it counts for the uptime cap.
    pub(crate) fn probation_suspected(&mut self) -> (bool, Option<Instant>) {
        self.mp_mut().probation.suspected()
    }

    /// The attachment failed: whether the pipe was in probation, and when
    /// its ACTIVE period began if it counts for the uptime cap.
    pub(crate) fn probation_failed(&mut self) -> (bool, Option<Instant>) {
        self.mp_mut().probation.failed()
    }

    /// The probes of a probation, every `every`: a `PIPE_PING` is owed when
    /// one is due.
    pub(crate) fn probation_probe(&mut self, every: Duration, now: Instant) {
        if self.mp().probation.active() && self.is_live() {
            let m = self.mp_mut();
            if m.probation.probe(every, now) {
                m.ping_wanted.get_or_insert(now);
            }
        }
    }

    /// Withdraws an owed probation probe, keeping one that suspicion asked
    /// for (the replay fixtures suppress periodic probes).
    #[cfg(all(
        feature = "test-hooks",
        any(feature = "tokio", feature = "blocking"),
        not(loom)
    ))]
    pub(crate) fn fixture_drop_probation_ping(&mut self) {
        let m = self.mp_mut();
        if m.probation.active() && !m.suspect_ping {
            m.ping_wanted = None;
        }
    }

    /// When the next probation probe is due, every `every`.
    pub(crate) fn next_probation_probe(&self, every: Duration, now: Instant) -> Instant {
        self.mp().probation.next_probe(every, now)
    }

    // ---- redundant copies -------------------------------

    /// The copies queued for lane `lane`: lane 0's for redundant chunks of
    /// another pipe, the copy lane's for those of the pipe itself in a tier
    /// where it is the only usable pipe.
    fn copies(&self, lane: u64) -> Option<&VecDeque<QueuedCopy>> {
        if lane == 0 {
            return Some(&self.mp().copies);
        }
        self.lanes.as_deref()?.copies(lane)
    }

    fn copies_mut(&mut self, lane: u64) -> Option<&mut VecDeque<QueuedCopy>> {
        if lane == 0 {
            return Some(&mut self.mp_mut().copies);
        }
        self.lanes.as_deref_mut()?.copies_mut(lane)
    }

    /// The first copy queued for lane `lane`.
    #[inline]
    pub(crate) fn next_copy(&self, lane: u64) -> Option<QueuedCopy> {
        self.copies(lane)?.front().copied()
    }

    /// Copies are queued for lane `lane`.
    #[inline]
    pub(crate) fn copies_queued(&self, lane: u64) -> bool {
        self.copies(lane).is_some_and(|c| !c.is_empty())
    }

    /// The first copy queued for lane `lane` is done.
    pub(crate) fn pop_copy(&mut self, lane: u64) {
        if let Some(c) = self.copies_mut(lane) {
            c.pop_front();
            c.reclaim();
        }
    }

    /// The first copy queued for lane `lane` was sent up to `off`.
    pub(crate) fn copy_sent_to(&mut self, lane: u64, off: u64) {
        if let Some(front) = self.copies_mut(lane).and_then(VecDeque::front_mut) {
            front.off = off;
        }
    }

    /// Queues a copy for lane `lane`; returns how many are queued.
    pub(crate) fn queue_copy(&mut self, lane: u64, c: QueuedCopy) -> usize {
        let Some(copies) = self.copies_mut(lane) else {
            return 0;
        };
        copies.push_back(c);
        copies.len()
    }

    /// Takes the queue of copies of lane `lane`, to filter it (it keeps its
    /// capacity when given back).
    pub(crate) fn take_copies(&mut self, lane: u64) -> VecDeque<QueuedCopy> {
        self.copies_mut(lane)
            .map(std::mem::take)
            .unwrap_or_default()
    }

    /// Gives the queue of copies of lane `lane` back.
    pub(crate) fn restore_copies(&mut self, lane: u64, copies: VecDeque<QueuedCopy>) {
        if let Some(c) = self.copies_mut(lane) {
            *c = copies;
        }
    }

    /// Redundant bytes sent on the pipe.
    pub(crate) fn redundant(&mut self, n: u64) {
        self.mp_mut().bytes_redundant += n;
    }

    /// The first chunk of new data after an idle period is copied: whether
    /// no such copy runs.
    pub(crate) fn idle_copy_clear(&self) -> bool {
        self.mp().idle_copy == 0
    }

    /// New data of `n` bytes goes on the pipe: the part of it still to be
    /// copied after an idle period (`arm`, `chunk` from now on).
    pub(crate) fn idle_copy_take(&mut self, arm: Option<u64>, n: u64) -> u64 {
        let m = self.mp_mut();
        if let Some(chunk) = arm {
            m.idle_copy = chunk;
        }
        let idle = m.idle_copy.min(n);
        m.idle_copy -= idle;
        idle
    }

    /// The idle copy lapses.
    pub(crate) fn end_idle_copy(&mut self) {
        self.mp_mut().idle_copy = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::limiter::{AckEvent, Params};
    use super::super::super::transmit::RecordWrite;
    use super::*;
    use crate::proto::session::PipeWrite;

    const MS: Duration = Duration::from_millis(1);

    /// A multipath pipe at the initial rate of 1 MB/s.
    fn pipe(now: Instant) -> OutPipe {
        OutPipe::new(Framing::ByteStream, OutState::Active, MS * 100, now).with_mp(
            Detection {
                suspect_floor: MS * 250,
                dead_timeout: crate::DeadTimeout::Auto,
                probe_interval: None,
                probe_jitter: None,
                probe_seed: 0,
            },
            now,
        )
    }

    /// Adapter-reported unsent bytes beyond the range of `Duration` saturate
    /// rather than panic.
    #[test]
    fn a_huge_unsent_count_saturates_the_queue_delay() {
        let t = Instant::now();
        let mut o = pipe(t);
        o.est_mut().rate = 1;
        o.set_unsent(u64::MAX, t);
        assert!(o.queue_delay().is_some());
        o.est_mut().rate = 0;
        assert!(o.queue_delay().is_some());
    }

    /// A failed pipe lost what it had sent and not had acknowledged; a
    /// live one nothing.
    #[test]
    fn a_failure_loses_the_unacknowledged_bytes() {
        let mut o = pipe(Instant::now());
        o.sent = 1000;
        o.acked = 400;
        assert_eq!(o.lost(), 0);
        o.fail();
        assert_eq!(o.lost(), 600);
    }

    #[test]
    fn outstanding_probe_tables_keep_the_old_proof_on_failed_growth() {
        let now = Instant::now();
        let mut o = pipe(now);
        let budget = crate::MemoryBudget::new(None);
        let ledger = budget.0.session();
        let admitted = ledger.reserve(OutPipe::CONTROL as u64).unwrap();
        budget.set_limit(Some(budget.used()));
        for _ in 0..4 {
            o.mp_mut().suspect_ping = true;
            assert!(o.prepare_ping(&ledger));
            o.ping_written();
            o.batch_sent(0, 100, 1, Some(100), 0);
            o.mp_batch_sent(0, true, None, now);
        }
        o.mp_mut().suspect_ping = true;
        assert!(!o.prepare_ping(&ledger));
        assert_eq!(o.mp().probe_ends, [100, 200, 300, 400]);
        assert_eq!(o.mp().probes.len(), 4);
        budget.set_limit(None);
        assert!(o.prepare_ping(&ledger));
        assert_eq!(
            budget.used() - admitted.bytes(),
            4 * (size_of::<SentProbe>() + size_of::<u64>()) as u64
        );
        o.pings_acked(0, 400, true, None);
        o.mp_mut().probe_ends.clear();
        o.release_idle();
        assert_eq!(budget.used(), admitted.bytes());
    }

    /// Each `PIPE_PING` counts as answered once, when the acknowledged
    /// position of its record's lane reaches the record's end, whatever
    /// later pings do.
    #[test]
    fn pings_are_answered_each_once_by_their_own_record() {
        let now = Instant::now();
        let mut o = pipe(now);
        for _ in 0..2 {
            o.ping_written();
            o.batch_sent(0, 100, 1, Some(100), 0);
            o.mp_batch_sent(0, true, None, now);
        }
        assert_eq!(o.mp().pings_sent, 2);
        // A position inside the first record answers nothing.
        o.pings_acked(0, 99, false, None);
        assert_eq!(o.mp().pings_answered, 0);
        // The first record's end answers the first ping only.
        o.pings_acked(0, 100, false, None);
        assert_eq!(o.mp().pings_answered, 1);
        // Another lane's position answers none of lane 0's.
        o.pings_acked(1, 1000, false, None);
        assert_eq!(o.mp().pings_answered, 1);
        o.pings_acked(0, 200, false, None);
        o.pings_acked(0, 300, false, None);
        assert_eq!(o.mp().pings_answered, 2);
    }

    /// Each idle-probe wait draws u once, when it starts: ack-eliciting
    /// batches keep it, a batch with a `PIPE_PING` draws the next; the draws
    /// cover [0, 1) to within 10% of both ends.
    #[test]
    fn probe_waits_draw_once_per_wait() {
        let now = Instant::now();
        let mut o = pipe(now);
        let mut us = Vec::new();
        for _ in 0..1000 {
            let u = o.probe_settings().2;
            assert!((0.0..1.0).contains(&u));
            o.mp_batch_sent(0, true, None, now);
            assert_eq!(o.probe_settings().2, u, "an eliciting batch drew again");
            o.ping_written();
            o.mp_batch_sent(0, true, None, now);
            us.push(u);
        }
        assert!(us.iter().any(|&u| u < 0.1) && us.iter().any(|&u| u > 0.9));
        assert!(us.windows(2).all(|w| w[0].to_bits() != w[1].to_bits()));
    }

    /// Only a bootstrap pipe draws its first idle-probe wait from the whole
    /// interval: a joined pipe carried the joiner's `PIPE_PING`, so both of
    /// its ends draw as usual from the start.
    #[test]
    fn only_a_bootstrap_pipe_draws_its_first_wait_from_the_whole_interval() {
        let now = Instant::now();
        assert!(pipe(now).accepted(now).probe_settings().3, "accepted join");
        let mut joiner = pipe(now);
        joiner.join_proven(now);
        assert!(joiner.probe_settings().3, "join proven");
        let mut boot = pipe(now).with_parameters_first();
        assert!(!boot.probe_settings().3, "bootstrap");
        boot.ping_written();
        boot.mp_batch_sent(0, true, None, now);
        assert!(boot.probe_settings().3, "bootstrap after a PIPE_PING");
        let mut started = OutPipe::new(Framing::ByteStream, OutState::Active, MS * 100, now)
            .start_multipath(Detection::NONE, now);
        assert!(!started.probe_settings().3, "bootstrap starting multipath");
        started.ping_written();
        started.mp_batch_sent(0, true, None, now);
        assert!(started.probe_settings().3);
    }

    /// `H_p` is fixed for a wait the first time it is measured and taken
    /// again only when the next wait starts (a `PIPE_PING` went).
    #[test]
    fn probe_hold_is_fixed_per_wait() {
        let now = Instant::now();
        let mut o = pipe(now);
        assert_eq!(o.probe_hold(|| MS * 300), MS * 300);
        // A guardrail's budget spent meanwhile does not move it.
        assert_eq!(o.probe_hold(|| MS * 100), MS * 300);
        o.mp_batch_sent(0, true, None, now);
        assert_eq!(o.probe_hold(|| MS * 100), MS * 300);
        o.ping_written();
        o.mp_batch_sent(0, true, None, now);
        assert_eq!(o.probe_hold(|| MS * 100), MS * 100);
    }

    #[test]
    fn both_driver_styles_feed_one_write_stall_clock() {
        let t0 = Instant::now();
        let mut o = pipe(t0);
        let stall = |from: Instant, bytes: u64| Some(WriteStall { from, bytes });
        // A blocking call of 100 kB in progress stalls from its start: how
        // long so many bytes may take is the limit's business.
        o.write_progress(&PipeWrite::started(t0, 100_000), true, false, t0);
        assert!(o.is_writable() && !o.open());
        assert_eq!(o.queued(), 0, "a call reports no queue of its own");
        assert_eq!(o.write_stall(|| None), stall(t0, 100_000));
        // Its return while data waits makes the pipe the bottleneck.
        let t1 = t0 + MS * 30;
        o.write_progress(
            &PipeWrite::returned(t0, t1, 100_000, false),
            false,
            false,
            t1,
        );
        assert!(o.open() && o.bottleneck_epoch == 1);
        assert_eq!(o.write_stall(|| Some(t1)), None);

        // A non-blocking carrier that refuses bytes while bytes wait: from
        // when they waited.
        let t2 = t0 + MS * 40;
        o.write_progress(&PipeWrite::returned(t2, t2, 0, true), false, true, t2);
        assert!(!o.is_writable() && !o.open());
        assert_eq!(o.write_stall(|| None), stall(t2, 0));
        // A refusal again changes nothing; the carrier taking bytes ends
        // the hold, without a bottleneck when no data waited.
        let t3 = t0 + MS * 60;
        o.write_progress(&PipeWrite::returned(t3, t3, 0, true), false, true, t3);
        assert_eq!(o.write_stall(|| None), stall(t2, 0));
        o.write_progress(&PipeWrite::returned(t3, t3, 1000, false), false, false, t3);
        assert!(o.is_writable() && o.open() && o.bottleneck_epoch == 1);
        assert_eq!(o.write_stall(|| Some(t3)), None);
    }

    /// A batch of `len` bytes of the send order on lane `lane`, with its
    /// sample state, as a write opportunity leaves it.
    fn batch(o: &mut OutPipe, lane: u64, len: u64, now: Instant) {
        o.batch_sent(lane, len, 1, Some(len), 0);
        o.mp_batch_sent(lane, true, None, now);
    }

    /// Acknowledges `pos` on `lane` as a `PIPE_ACK` entry does: the samples
    /// come from the cumulative point when it advances.
    fn ack(o: &mut OutPipe, lane: u64, pos: u64, now: Instant) -> Option<u64> {
        let (_, cum) = o.ack_lane(lane, pos, now);
        if let Some(c) = cum {
            o.mp_acked(c, Duration::ZERO, MS * 25, false, |_| true, now);
        }
        cum
    }

    #[test]
    fn multipath_samples_only_newly_covered_eliciting_records() {
        use crate::proto::session::transmit::RecordWrite;

        let now = Instant::now();
        let mut o = pipe(now);
        let budget = crate::MemoryBudget::new(Some(1 << 20));
        let ledger = budget.0.session();
        o.fund_batches(&ledger, false);
        let mut end = 0;
        let records = [false, true, false, true, false].map(|eliciting| {
            end += 8000;
            let mut record = RecordWrite::default();
            record.end = end;
            record.flags.eliciting = eliciting;
            record
        });
        o.batch_sent(0, end, 5, Some(32_000), 0);
        o.mp_batch_sent(0, true, None, now);
        o.record_prefixes(&records, Some(&ledger));
        o.release_idle();
        for (i, record) in records.iter().enumerate() {
            let at = now + MS * u32::try_from(i + 1).unwrap();
            let sample = o.sample_ack(
                record.end,
                Duration::ZERO,
                MS * 25,
                true,
                false,
                |_| true,
                |_| true,
                at,
            );
            assert_eq!(sample.rate.is_some(), record.flags.eliciting);
            assert_eq!(o.in_flight(), end - record.end);
        }
        assert_eq!(o.est.rate, 8_000_000);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn batch_pages_are_live_until_ack_or_teardown() {
        let now = Instant::now();
        let budget = crate::MemoryBudget::new(Some(1 << 20));
        let mut o = pipe(now);
        let domain = budget.0.session();
        for _ in 0..3 {
            o.fund_batches(&domain, true);
            for i in 0..128 {
                batch(&mut o, 0, 100, now);
                o.activity_at(o.sent());
                if i == 3 {
                    let paid = budget.used();
                    budget.set_limit(Some(paid));
                    o.release_idle();
                    assert_eq!(budget.used(), paid, "no overlap room to move active pages");
                    budget.set_limit(Some(1 << 20));
                    o.release_idle();
                    assert!(budget.used() < paid);
                }
                assert_eq!(
                    (o.batches.allocated() + o.mp().activity_ends.allocated()) as u64,
                    budget.snapshot().live_unique_backing
                );
            }
            let pos = o.sent();
            assert_eq!(ack(&mut o, 0, pos, now + MS), Some(pos));
            assert_eq!(budget.used(), 0);
        }
        o.fund_batches(&domain, true);
        batch(&mut o, 0, 1, now);
        assert!(budget.used() > 0);
        o.session_closed();
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn unfunded_single_pipe_ack_still_advances_without_evidence() {
        let now = Instant::now();
        let mut o = OutPipe::new(Framing::ByteStream, OutState::Active, MS * 100, now);
        let budget = crate::MemoryBudget::new(Some(1));
        o.fund_batches(&budget.0.session(), false);
        o.batch_sent(0, 100, 1, Some(100), 0);
        o.record_single_batch(
            0,
            true,
            crate::proto::session::pipe_ack::SAMPLE_ENTRIES,
            now,
        );
        o.release_idle();
        assert_eq!(o.oldest_unacked_watched(), Some(now));
        let sample = o.sample_ack(
            100,
            Duration::ZERO,
            MS * 25,
            true,
            false,
            |_| true,
            |_| true,
            now + MS,
        );
        assert_eq!(o.in_flight(), 0);
        assert!(sample.rtt.is_none() && sample.rate.is_none());
        assert_eq!(o.oldest_unacked_watched(), None);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn no_room_for_sample_pages_does_not_ack_another_lane() {
        let now = Instant::now();
        let budget = crate::MemoryBudget::new(Some(1));
        let mut o = pipe(now);
        let domain = budget.0.session();
        o.fund_batches(&domain, true);
        batch(&mut o, 0, 1, now);
        o.activity_at(1);
        assert_eq!(o.oldest_unacked_watched(), Some(now));
        assert_eq!(o.batches.allocated() + o.mp().activity_ends.allocated(), 0);
        assert_eq!(ack(&mut o, 0, 1, now), Some(1));
        assert_eq!(o.oldest_unacked_watched(), None);
        budget.set_limit(Some(
            (size_of::<super::super::fifo::SampleStore<Batch>>()
                + size_of::<super::super::fifo::SampleStore<u64>>()
                + 1) as u64,
        ));
        o.fund_batches(&domain, true);
        assert_eq!(o.request_lane(), 1);
        assert!(o.lane_attached(1, Framing::ByteStream));
        o.lanes_mut().unwrap().wrote_first(1, 23);
        assert_eq!(ack(&mut o, 1, 23, now), None);
        batch(&mut o, 0, 100, now);
        batch(&mut o, 1, 100, now + MS);
        assert_eq!(ack(&mut o, 1, 123, now + MS * 20), None);
        assert!(!o.covered_at(101));
        assert_eq!(o.batches.len(), 1);
        assert_eq!(o.batches.front().unwrap().timed, (0, 0));
        assert_eq!(ack(&mut o, 0, 101, now + MS * 21), Some(201));
        assert!(o.mp().prev_ack.is_none());
        assert!(o.batches.is_empty());
        assert_eq!(budget.used(), 0);
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn idle_release_keeps_ack_only_batches_until_they_cannot_sample_rtt() {
        let now = Instant::now();
        let mut o = OutPipe::new(Framing::ByteStream, OutState::Active, MS * 100, now);
        let mad = MS * 25;
        let entries = crate::proto::session::pipe_ack::SAMPLE_ENTRIES;
        let sample = |o: &mut OutPipe, pos, at| {
            assert_eq!(o.ack_lane(0, pos, at), (true, Some(pos)));
            o.sample_ack(
                pos,
                Duration::ZERO,
                mad,
                true,
                false,
                |_| true,
                |_| true,
                at,
            )
        };

        o.batch_sent(0, 100, 1, Some(100), 0);
        o.record_single_batch(0, true, entries, now);
        o.batch_sent(0, 20, 1, None, 0);
        o.record_single_batch(0, false, entries, now + MS * 5);
        o.release_idle();
        let ack = sample(&mut o, 120, now + MS * 20);
        assert_eq!(ack.rtt.unwrap().latest, MS * 15);

        o.batch_sent(0, 20, 1, None, 0);
        o.record_single_batch(0, false, entries, now + MS * 25);
        o.release_idle();
        assert_eq!(o.batches.heap_bytes(), 0);
        let ack = sample(&mut o, 140, now + MS * 40);
        assert!(ack.rtt.is_none() && ack.rate.is_none());
        assert_eq!(o.acked(), 140);
    }

    /// A `PIPE_PING` followed by a batch that elicits nothing (the
    /// acknowledgement of the peer's `PIPE_PONG`): the peer's ACK Delay
    /// counts from the later batch's arrival, so the RTT sample is taken
    /// from that batch's send time, not from the `PIPE_PING`'s.
    #[test]
    fn rtt_sample_counts_from_the_last_acknowledged_byte() {
        let now = Instant::now();
        let entries = crate::proto::session::pipe_ack::SAMPLE_ENTRIES;
        // Path RTT 20 ms: PIPE_PING at 0, an acknowledgement alone at 20 ms
        // (arriving at 30 ms); the peer acknowledges at 35 ms, 5 ms after
        // the newest byte arrived, which reaches us at 45 ms. With only the
        // PIPE_PING acknowledged, the sample counts from it.
        for (pos, at) in [(120, 45), (100, 25)] {
            let mut o = OutPipe::new(Framing::ByteStream, OutState::Active, MS * 100, now);
            o.batch_sent(0, 100, 1, Some(100), 0);
            o.record_single_batch(0, true, entries, now);
            o.batch_sent(0, 20, 1, None, 0);
            o.record_single_batch(0, false, entries, now + MS * 20);
            let at = now + MS * at;
            assert_eq!(o.ack_lane(0, pos, at), (true, Some(pos)));
            let ack = o.sample_ack(pos, MS * 5, MS * 25, true, false, |_| true, |_| true, at);
            assert_eq!(
                ack.rtt.unwrap().latest,
                MS * 25,
                "acknowledged through {pos}"
            );
        }
    }

    /// With lanes an entry's ACK Delay counts from its own lane's newest
    /// byte, and the RTT sample is that byte's, taken only when the entry
    /// advances the cumulative point past it.
    /// Send order A on lane 0 at 0, B on lane 1 at 1 ms, C on lane 0 at
    /// 2 ms; path RTT 20 ms.
    #[test]
    fn lane_rtt_sample_is_the_entry_newest_byte() {
        let start = Instant::now();
        let setup = || {
            let mut o = pipe(start);
            batch(&mut o, 0, 1, start);
            assert_eq!(ack(&mut o, 0, 1, start), Some(1));
            assert_eq!(o.request_lane(), 1);
            assert!(o.lane_attached(1, Framing::ByteStream));
            o.lanes_mut().unwrap().wrote_first(1, 23);
            assert_eq!(ack(&mut o, 1, 23, start), None);
            batch(&mut o, 0, 100, start);
            batch(&mut o, 1, 100, start + MS);
            batch(&mut o, 0, 100, start + MS * 2);
            o
        };
        let rtt = |o: &mut OutPipe, lane, pos, at| {
            let cum = o.ack_lane(lane, pos, at).1;
            let s = cum.map(|c| o.mp_acked(c, Duration::ZERO, MS * 25, false, |_| true, at));
            (cum, s.and_then(|a| a.sample.rtt).map(|r| r.latest))
        };
        // Lane 1 first: the point stays. Lane 0 then moves it to the end,
        // past its newest byte C: sampled from C.
        let mut o = setup();
        assert_eq!(rtt(&mut o, 1, 123, start + MS * 21), (None, None));
        assert_eq!(
            rtt(&mut o, 0, 201, start + MS * 22),
            (Some(301), Some(MS * 20))
        );
        // Lane 0 first: the point stops at B, below C, from whose arrival
        // the entry's delay counts: no RTT sample (from A it would read
        // 22 ms). Lane 1 then moves the point past B: sampled from B.
        let mut o = setup();
        assert_eq!(rtt(&mut o, 0, 201, start + MS * 22), (Some(101), None));
        assert_eq!(
            rtt(&mut o, 1, 123, start + MS * 23),
            (Some(301), Some(MS * 22))
        );
    }

    fn single_ack(o: &mut OutPipe, pos: u64, at: Instant) -> AckSample {
        assert_eq!(o.ack_lane(0, pos, at), (true, Some(pos)));
        o.sample_ack(
            pos,
            Duration::ZERO,
            MS * 25,
            true,
            false,
            |_| true,
            |_| true,
            at,
        )
    }

    /// Past the bound of the single pipe's samples batches that elicit
    /// nothing join the latest such entry, which keeps its first send time:
    /// a later one's byte has no known send time and gives no RTT sample.
    #[test]
    fn joined_batch_gives_no_rtt_sample() {
        let now = Instant::now();
        let mut o = OutPipe::new(Framing::ByteStream, OutState::Active, MS * 100, now);
        o.batch_sent(0, 100, 1, Some(100), 0);
        o.record_single_batch(0, true, 2, now);
        o.batch_sent(0, 20, 1, None, 0);
        o.record_single_batch(0, false, 2, now + MS * 10);
        o.batch_sent(0, 20, 1, None, 0);
        o.record_single_batch(0, false, 2, now + MS * 20);
        let at = now + MS * 40;
        let ack = single_ack(&mut o, 140, at);
        assert!(ack.rtt.is_none(), "{:?}", ack.rtt);
    }

    #[test]
    fn prompt_prefix_acks_measure_one_delivery_interval() {
        use crate::proto::session::transmit::RecordWrite;

        let t = Instant::now();
        let mut o = pipe(t);
        let records = [1000, 2000].map(|end| {
            let mut record = RecordWrite::default();
            record.end = end;
            record.flags.eliciting = true;
            record
        });
        // Each ACK covers the previous tail and one of the two new records.
        // The send interval must not grow with the lifetime of the stream.
        for i in 0..20 {
            let now = t + i * MS;
            o.batch_sent(0, 2000, 2, Some(2000), 0);
            o.mp_batch_sent(0, true, None, now);
            o.record_prefixes(&records, None);
            let pos = o.sent() - 1000;
            let sample = o.sample_ack(
                pos,
                Duration::ZERO,
                MS * 25,
                true,
                false,
                |_| true,
                |_| true,
                now + MS,
            );
            let expected = if i == 0 { 1_000_000 } else { 2_000_000 };
            assert_eq!(sample.rate.unwrap().0, expected);
        }
    }

    /// A credit update in the last timing slot is followed by more writes.
    /// The ACK covers the timed update, but only part of the merged tail.
    #[test]
    fn merged_tail_cannot_prove_a_queue_or_freeze_the_send_clock() {
        let t = Instant::now();
        let mut o = OutPipe::new(Framing::ByteStream, OutState::Active, MS, t);
        let send = |o: &mut OutPipe, n, at| {
            o.batch_sent(0, n, 1, Some(n), 0);
            o.record_single_batch(0, true, 2, at);
        };
        send(&mut o, 100, t);
        single_ack(&mut o, 100, t + MS);
        send(&mut o, 5000, t + MS);
        send(&mut o, 1000, t + 10 * MS);
        send(&mut o, 100, t + 19 * MS);
        send(&mut o, 100, t + 20 * MS);
        let ack = single_ack(&mut o, 6200, t + 20 * MS);
        assert!(ack.rtt.is_none());
        assert_eq!(o.est().first_sent_time, t + 10 * MS);
        assert!(ack.rate.unwrap().1, "ACK delay belongs to the untimed tail");
    }

    /// The rate sample of a second 1000-byte batch, sent after one write
    /// opportunity ended with `waiting` data, acknowledged 10 ms later: its
    /// value and whether it was application limited.
    fn sample_after_opportunity(waiting: bool) -> (u64, bool) {
        let now = Instant::now();
        let mut o = OutPipe::new(Framing::ByteStream, OutState::Active, MS * 100, now);
        let entries = crate::proto::session::pipe_ack::SAMPLE_ENTRIES;
        o.mark_batch(STREAM);
        o.batch_sent(0, 1000, 1, Some(1000), 0);
        o.record_single_batch(0, true, entries, now);
        single_ack(&mut o, 1000, now + MS * 10);
        o.mark_batch(STREAM);
        o.batch_sent(0, 1000, 1, Some(1000), 0);
        o.record_single_batch(0, true, entries, now + MS * 10);
        // The writer's turn ends: the batch bound reached while more data
        // waits (no limiter here), or with nothing more.
        o.opportunity_ended(waiting, false);
        single_ack(&mut o, 2000, now + MS * 20)
            .rate
            .expect("a rate sample")
    }

    #[test]
    fn an_opportunity_that_ends_while_data_waits_is_a_bottleneck_moment() {
        // Pending data makes the pipe the bottleneck regardless of why the turn ended.
        let (_, app_limited) = sample_after_opportunity(true);
        assert!(!app_limited);
        // With nothing more for the pipe it is application limited.
        let (_, app_limited) = sample_after_opportunity(false);
        assert!(app_limited);
    }

    /// The first bytes after an idle time are application limited, though
    /// data waits by then: the pipe had run dry. Those sent once some of them
    /// were acknowledged are not.
    #[test]
    fn the_first_bytes_after_idle_are_application_limited() {
        let t0 = Instant::now();
        let mut o = OutPipe::new(Framing::ByteStream, OutState::Active, MS * 100, t0);
        let entries = crate::proto::session::pipe_ack::SAMPLE_ENTRIES;
        let mut sample = |pos: u64, waiting: bool| {
            let sent = t0 + MS * 10 * u32::try_from(pos / 1000).unwrap();
            o.mark_batch(STREAM);
            o.batch_sent(0, 1000, 1, Some(1000), 0);
            o.record_single_batch(0, true, entries, sent);
            o.opportunity_ended(waiting, false);
            single_ack(&mut o, pos, sent + MS * 10).rate.unwrap().1
        };
        assert!(sample(1000, false), "a new pipe");
        assert!(sample(2000, true), "after an idle time");
        assert!(!sample(3000, true), "within a burst");
    }

    /// A slow path of 20 kB/s and 20 ms behind a deep carrier buffer: a
    /// small batch gives `min_rtt`, then 2 s of batches handed over at once,
    /// which the carrier takes whole (never a bottleneck by refusal), are
    /// acknowledged as the path serialises them. `suspect` marks the pipe
    /// SUSPECT once they are handed over. Returns `R_p` after the last.
    fn deep_buffer_rate(suspect: bool) -> u64 {
        let t0 = Instant::now();
        let mut o = pipe(t0);
        let (rate, rtt) = (20_000.0, MS * 20);
        let mut pos = 0;
        let mut done = t0;
        let mut acks = Vec::new();
        for (i, len) in std::iter::once(20)
            // Past 80 kB ahead (4 x min_rtt at the initial 1 MB/s) a batch's
            // backlog explains its delay.
            .chain(std::iter::repeat_n(1000, 200))
            .enumerate()
        {
            let sent = if i == 0 { t0 } else { t0 + rtt * 2 };
            batch(&mut o, 0, len, sent);
            pos += len;
            done = done.max(sent) + Duration::from_secs_f64(f64_of(len) / rate);
            acks.push((pos, done + rtt));
            if i == 0 {
                ack(&mut o, 0, pos, done + rtt);
                acks.clear();
            }
        }
        if suspect {
            assert!(o.suspect(t0 + rtt * 2));
        }
        for (p, at) in acks {
            ack(&mut o, 0, p, at);
        }
        o.est().rate
    }

    /// Queue-proven samples: on a deep carrier buffer `R_p` converges to the
    /// slow path's rate, though no write was ever refused.
    #[test]
    fn a_deep_buffer_slow_pipe_converges() {
        let r = deep_buffer_rate(false);
        assert!((10_000..=40_000).contains(&r), "R_p {r}");
    }

    /// The rate sample of `len` bytes sent behind an unacknowledged 1000,
    /// 101 ms after these, on a pipe of 20 kB/s and 10 ms: a queue proves
    /// it. The peer has them `after` ms later and holds its acknowledgement
    /// for another `held`. In `busy` the pipe was the bottleneck meanwhile.
    fn sample_after_a_pause(len: u64, after: u64, held: u64, busy: bool) -> Option<(u64, bool)> {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut o = pipe(t0);
        batch(&mut o, 0, 20, t0);
        single_ack(&mut o, 20, t0 + ms(10));
        o.est_mut().rate_sample(20_000, false, t0 + ms(10));
        let burst = t0 + ms(20);
        for _ in 0..2 {
            o.marks.paced = true;
            batch(&mut o, 0, 1000, burst);
        }
        single_ack(&mut o, 1020, burst + ms(100));
        assert_eq!(o.est().rate, 20_000);
        let sent = burst + ms(101);
        o.marks.paced = true;
        batch(&mut o, 0, len, sent);
        if busy {
            o.opportunity_ended(true, false);
        }
        let (pos, at) = (2020 + len, sent + ms(after + held));
        assert_eq!(o.ack_lane(0, pos, at), (true, Some(pos)));
        let sample = o.sample_ack(pos, ms(held), MS * 25, true, false, |_| true, |_| true, at);
        let est = o.est();
        assert_eq!((est.first_sent_time, est.delivered_time), (sent, at));
        sample.rate
    }

    /// A queue that was there for less than half of the time a sample
    /// measures proves no rate below the one known.
    #[test]
    fn a_pause_lowers_no_rate() {
        assert_eq!(sample_after_a_pause(200, 50, 0, false), None);
        let slow = 1200 * 1000 / 101;
        assert_eq!(sample_after_a_pause(200, 51, 0, false), Some((slow, false)));
        // Nor does the time in which the peer held its acknowledgement.
        assert_eq!(sample_after_a_pause(200, 50, 25, false), None);
        // The pipe refused bytes meanwhile.
        assert_eq!(sample_after_a_pause(200, 50, 0, true), Some((slow, false)));
        // Faster than the rate.
        let fast = 6000 * 1000 / 101;
        assert_eq!(
            sample_after_a_pause(5000, 50, 0, false),
            Some((fast, false))
        );
    }

    /// Bytes sent before SUSPECT give no RTT sample but a queue-proven rate
    /// sample: `R_p` does not stay at its old maximum.
    #[test]
    fn a_suspect_pipe_does_not_keep_its_old_rate() {
        let r = deep_buffer_rate(true);
        assert!((10_000..=40_000).contains(&r), "R_p {r}");
    }

    /// A rise of the propagation delay delays a lone batch as much as a queue
    /// would: with nothing of the pipe unacknowledged ahead it proves no
    /// queue, so its few bytes over the idle time before it do not replace
    /// `R_p`.
    #[test]
    fn a_small_backlog_after_a_delay_rise_is_not_queue_proven() {
        let t0 = Instant::now();
        let mut o = pipe(t0);
        let mut pos = 0;
        let mut at = t0;
        for _ in 0..4 {
            batch(&mut o, 0, 3000, at);
            pos += 3000;
            ack(&mut o, 0, pos, at + MS * 50);
            at += MS * 100;
        }
        let before = o.est().rate;
        // Alone, then behind a few unacknowledged bytes (a PIPE_PING ahead):
        // neither backlog explains a 400 ms delay at R_p.
        for ahead in [0, 36] {
            for _ in 0..20 {
                if ahead > 0 {
                    batch(&mut o, 0, ahead, at);
                    pos += ahead;
                }
                batch(&mut o, 0, 36, at);
                pos += 36;
                ack(&mut o, 0, pos, at + MS * 400);
                at += MS * 1000;
            }
            let r = o.est().rate;
            assert!(r >= before, "ahead {ahead}: R_p {r} fell from {before}");
        }
    }

    /// `Q_p` and `unsent_ahead` on a slow carrier that reports no unsent
    /// count: a batch whose write call has not returned counts in full
    /// ahead of a batch handed to another lane, then by what the carrier
    /// did not take; a count the carrier reports adds to it, and is all
    /// `queued_bytes` shows.
    #[test]
    fn unsent_ahead_counts_the_batches_still_being_written() {
        let t0 = Instant::now();
        let mut o = pipe(t0);
        assert_eq!(o.request_lane(), 1);
        assert!(o.lane_attached(1, Framing::ByteStream));
        o.lanes_mut().unwrap().wrote_first(1, 23);
        // 50 kB on lane 0 that the carrier has taken none of yet.
        o.batch_sent(0, 50_000, 1, None, 0);
        o.mp_batch_sent(0, false, None, t0);
        assert_eq!((o.queued(), o.reported_unsent()), (50_000, None));
        batch(&mut o, 1, 1000, t0);
        let b = o.oldest_eliciting_batch().expect("the batch on lane 1");
        assert_eq!(b.unsent_ahead, 50_000);
        o.written(0, 20_000);
        assert_eq!(o.queued(), 31_000);
        o.set_lane_unsent(1, 400, t0);
        assert_eq!((o.queued(), o.reported_unsent()), (31_400, Some(400)));
        o.written(1, 1000);
        o.written(0, 30_000);
        assert_eq!(o.queued(), 400);
    }

    /// The gap of an advance that reaches writes of different times: the
    /// pipe was busy at least since the newest can have reached it, at most
    /// since the oldest. What the next acknowledgement waits for is the rest
    /// of the oldest write up to its first ack-eliciting record.
    #[test]
    fn an_advance_shows_what_its_bytes_took() {
        let t0 = Instant::now();
        let mad = MS * 25;
        let mut o = pipe(t0);
        let feed = |o: &mut OutPipe, pos: u64, delay: Duration, now: Instant| {
            o.mp_acked(pos, delay, mad, false, |_| true, now);
        };
        // The first RTT sample itself shows no pace: there was no minimum.
        batch(&mut o, 0, 2000, t0);
        assert_eq!(o.next_ack_bytes(), 2000);
        feed(&mut o, 2000, Duration::ZERO, t0 + MS * 10);
        assert_eq!((o.proven_time(), o.next_ack_bytes()), (Duration::ZERO, 0));
        assert_eq!(o.mp().service, Service::default());
        let (t1, t2) = (t0 + MS * 1000, t0 + MS * 1500);
        batch(&mut o, 0, 8000, t1);
        batch(&mut o, 0, 8000, t2);
        // Held back for 5 ms: arrived 90 ms after the newest can have.
        feed(&mut o, 18_000, MS * 5, t2 + MS * 105);
        let mut want = Service::default();
        want.observe(16_000, MS * 90, MS * 590, mad);
        assert_eq!(o.mp().service, want);
        // Part of a write: only its own bytes count, and the rest of it is
        // what the next acknowledgement waits for.
        let t3 = t0 + MS * 3000;
        o.batch_sent(0, 16_000, 2, Some(16_000), 0);
        o.mp_batch_sent(0, true, None, t3);
        let records = [4000, 16_000].map(|end| {
            let mut record = RecordWrite::default();
            record.end = end;
            record.flags.eliciting = true;
            record
        });
        o.record_prefixes(&records, None);
        assert_eq!(o.next_ack_bytes(), 4000);
        assert_eq!(o.proven_time(), Duration::from_micros(22_500));
        feed(&mut o, 22_000, Duration::ZERO, t3 + MS * 40);
        assert_eq!(o.next_ack_bytes(), 12_000);
        want.observe(4000, MS * 30, MS * 30, mad);
        assert_eq!(o.mp().service, want);
        // A merged record has no known times: it shows nothing.
        o.batches.back_mut().unwrap().coarse = true;
        feed(&mut o, 34_000, Duration::ZERO, t3 + MS * 900);
        assert_eq!(o.mp().service, want);
        assert_eq!(o.mp().arrived_at, t3 + MS * 900);
    }

    /// The cumulative acknowledgement point: a lane acknowledged ahead of another moves no
    /// whole-pipe state, neither the samples nor the last progress nor the ack stall, until
    /// the point moves; the first record of a lane is outside the send order.
    #[test]
    fn the_cumulative_point_moves_as_the_position_of_a_pipe_without_lanes() {
        let t0 = Instant::now();
        let mut o = pipe(t0);
        batch(&mut o, 0, 100, t0);
        assert_eq!(ack(&mut o, 0, 100, t0 + MS * 10), Some(100));
        assert_eq!(o.acked(), 100);
        // Lane 1 opens: its PIPE_LANE record is outside the send order, and
        // its confirmation moves nothing of the pipe.
        assert_eq!(o.request_lane(), 1);
        assert!(o.lane_attached(1, Framing::ByteStream));
        o.lanes_mut().unwrap().wrote_first(1, 23);
        assert_eq!(o.sent(), 100);
        assert_eq!(ack(&mut o, 1, 23, t0 + MS * 20), None);
        assert!(o.lanes().unwrap().get(1).unwrap().confirmed());
        // Send order 100..200 on lane 1, then 200..300 on lane 0.
        let t1 = t0 + MS * 30;
        batch(&mut o, 1, 100, t1);
        batch(&mut o, 0, 100, t1);
        assert_eq!((o.sent_on(0), o.sent_on(1)), (200, 123));
        // Lane 0 acknowledged ahead: its frames are, the pipe is not.
        let advance = o.last_advance();
        assert_eq!(ack(&mut o, 0, 200, t1 + MS * 5), None);
        assert_eq!(o.acked(), 100);
        assert_eq!(o.last_advance(), advance);
        assert!(o.covered(0, 300) && !o.covered(1, 200));
        assert_eq!(o.oldest_unacked_eliciting(), Some(t1));
        // Lane 1 caught up: the point moves past both.
        assert_eq!(ack(&mut o, 1, 123, t1 + MS * 50), Some(300));
        assert_eq!(o.acked(), 300);
        assert_eq!(o.oldest_unacked_eliciting(), None);
        // A refused lane's acknowledgement is ignored.
        assert_eq!(o.request_lane(), 2);
        assert!(o.lane_attached(2, Framing::ByteStream));
        o.lanes_mut().unwrap().wrote_first(2, 23);
        assert!(o.refuse_lane(2));
        assert_eq!(o.ack_lane(2, 23, t1), (false, None));
        assert!(
            !o.may_open_lane(16, Instant::now()),
            "no lane after a refusal"
        );
    }

    #[test]
    fn relative_stall_proof_uses_current_generation_cumulative_acks() {
        let start = Instant::now();
        let mut out = pipe(start);
        let mad = MS * 25;
        batch(&mut out, 0, 100, start);
        out.reset_delivery_proof();
        let old_ack = start + MS * 10;
        assert_eq!(ack(&mut out, 0, 100, old_ack), Some(100));
        assert!(
            out.delivery_proof_at(old_ack, out.stall_cost(mad))
                .is_none()
        );

        assert_eq!(out.request_lane(), 1);
        assert!(out.lane_attached(1, Framing::ByteStream));
        out.lanes_mut().unwrap().wrote_first(1, 23);
        assert_eq!(ack(&mut out, 1, 23, old_ack), None);
        batch(&mut out, 1, 100, old_ack);
        batch(&mut out, 0, 100, old_ack);
        let same_lane = old_ack + MS * 5;
        assert_eq!(ack(&mut out, 0, 200, same_lane), None);
        assert!(
            out.delivery_proof_at(same_lane, out.stall_cost(mad))
                .is_none()
        );
        let both_lanes = old_ack + MS * 20;
        assert_eq!(ack(&mut out, 1, 123, both_lanes), Some(300));
        let cost = out.stall_cost(mad);
        assert_eq!(out.delivery_proof_at(both_lanes, cost), Some(both_lanes));
        assert_eq!(ack(&mut out, 1, 123, both_lanes + MS), None);
        assert_eq!(
            out.delivery_proof_at(both_lanes + MS, cost),
            Some(both_lanes)
        );
        assert!(
            out.delivery_proof_at(both_lanes + 2 * cost, 2 * cost)
                .is_none()
        );
    }

    /// Held bytes: bytes acknowledged on lane 2 behind a hold on lane 1 are all
    /// left out of the limiter's bytes in flight in start-up; afterwards a
    /// hold shorter than `RTT_base_p` still counts, and one that lasts leaves
    /// out its smallest count of the last `RTT_base_p`, which keeps the
    /// in-flight cap open for bytes that have not arrived.
    #[test]
    fn held_bytes_leave_the_limiters_flight_as_the_phase_says() {
        let t0 = Instant::now();
        let base = MS * 100;
        let mut o = pipe(t0);
        batch(&mut o, 0, 100, t0);
        assert_eq!(ack(&mut o, 0, 100, t0), Some(100));
        for n in [1, 2] {
            assert_eq!(o.request_lane(), n);
            assert!(o.lane_attached(n, Framing::ByteStream));
            o.lanes_mut().unwrap().wrote_first(n, 23);
            assert_eq!(ack(&mut o, n, 23, t0), None);
        }
        o.set_paced(true, t0);
        // Send order 100..10100 on lane 1, 10100..20100 on lane 2.
        batch(&mut o, 1, 10_000, t0);
        batch(&mut o, 2, 10_000, t0);
        assert_eq!(o.limiter_in_flight(t0), 20_000);
        // Start-up: lane 2 acknowledged behind lane 1's hole; every held
        // byte is left out at once.
        let t1 = t0 + MS * 10;
        assert_eq!(ack(&mut o, 2, 23 + 10_000, t1), None);
        assert_eq!(o.held_out(t1).now, 10_000);
        assert_eq!(o.limiter_in_flight(t1), 10_000);
        // Past start-up (RTT_base_p 100 ms), the hole repaired: nothing
        // held.
        o.limiter.as_deref_mut().unwrap().cruise(base, t1);
        let t2 = t1 + MS * 5;
        assert_eq!(ack(&mut o, 1, 23 + 10_000, t2), Some(20_100));
        assert_eq!(o.held_out(t2).now, 0);
        // Send order 20100..30100 on lane 1, 30100..40100 on lane 2; lane 2
        // acknowledged behind a new hole on lane 1.
        batch(&mut o, 1, 10_000, t2);
        batch(&mut o, 2, 10_000, t2);
        let t3 = t2 + MS * 10;
        assert_eq!(ack(&mut o, 2, 23 + 20_000, t3), None);
        assert_eq!(o.held_out(t3).now, 10_000);
        // The hold counts until it lasted RTT_base_p.
        assert_eq!(o.limiter_in_flight(t3 + MS * 50), 20_000);
        assert_eq!(o.limiter_in_flight(t3 + base), 10_000);
        // Lane 1 repaired in steps while still held: the count stays
        // (lane 2's bytes are still beyond the point).
        let t4 = t3 + MS * 200;
        assert_eq!(ack(&mut o, 1, 23 + 15_000, t4), Some(25_100));
        let t5 = t4 + MS * 20;
        assert_eq!(ack(&mut o, 1, 23 + 17_000, t5), Some(27_100));
        assert_eq!(o.held_out(t5).now, 10_000);
        // More data on lane 2, acknowledged at once: 13 000 held. The
        // smallest count of the last RTT_base_p is what is left out.
        batch(&mut o, 2, 3_000, t5);
        let t6 = t5 + MS * 30;
        assert_eq!(ack(&mut o, 2, 23 + 23_000, t6), None);
        assert_eq!(o.held_out(t6).now, 13_000);
        assert_eq!(o.held_out(t6 + MS * 50).min, 10_000);
        assert_eq!(o.held_out(t6 + base).min, 13_000);
        // Lane 1 repaired: nothing held, everything acknowledged.
        let t7 = t6 + base + MS;
        assert_eq!(ack(&mut o, 1, 23 + 20_000, t7), Some(43_100));
        assert_eq!(o.held_out(t7).now, 0);
        assert_eq!(o.held_out(t7).min, 0);
        assert_eq!(o.limiter_in_flight(t7), 0);
    }

    /// A time with nothing in flight took no sample, so it does not show
    /// that the base rose: the first data after it is not held to a probe.
    /// The same time with bytes in flight is.
    #[test]
    fn idle_time_leaves_the_base_measured() {
        let t0 = Instant::now();
        let base = MS * 100;
        let probing_after = |idle: bool| {
            let mut o = pipe(t0);
            o.set_paced(true, t0);
            batch(&mut o, 0, 10_000, t0);
            let p = Params {
                budget: MS * 5,
                threshold: 64 << 10,
                max_ack_delay: MS * 25,
                chunk: 16 << 10,
            };
            let feed = |o: &mut OutPipe, pos: u64, now: Instant| {
                let sample = o
                    .mp_acked(pos, Duration::ZERO, MS * 25, false, |_| true, now)
                    .sample;
                let ev = AckEvent {
                    sample: &sample,
                    acked: o.acked(),
                    sent: o.eliciting_end(),
                    held: o.held_out(now),
                };
                let (limiter, est) = o.limiter_parts().unwrap();
                limiter.on_ack(now, &ev, est, &p);
            };
            o.limiter.as_deref_mut().unwrap().cruise(base, t0);
            if !idle {
                batch(&mut o, 0, 10_000, t0);
            }
            feed(&mut o, 10_000, t0 + base);
            let resumed = t0 + Duration::from_secs(20);
            if idle {
                batch(&mut o, 0, 10_000, resumed);
            }
            feed(&mut o, 20_000, resumed + base * 2);
            o.limiter().unwrap().probing()
        };
        assert!(probing_after(false), "in flight");
        assert!(!probing_after(true), "idle");
    }

    /// The answer to a `PIPE_PING` carries a `PIPE_PING` of its own only when
    /// the pipe has gone unproven for `R_p`: an advance of its acknowledged
    /// position proves it as a sent ack-eliciting byte does, so an answer
    /// that acknowledges the pipe's own `PIPE_PING` carries none, however
    /// long that exchange took.
    #[test]
    fn an_answer_after_an_advance_has_no_ping() {
        let t0 = Instant::now();
        let r = Duration::from_secs(1);
        let mut o = pipe(t0);
        let now = t0 + Duration::from_secs(10);
        o.last_advance = now.checked_sub(MS * 950).unwrap();
        o.check_liveness(r, now);
        assert_eq!(o.ping_wanted(), None);
        o.last_advance = now.checked_sub(r * 2).unwrap();
        o.check_liveness(r, now);
        assert_eq!(o.ping_wanted(), Some(now));
    }

    use crate::proto::session::delivery::Advance;

    const STREAM: Marks = Marks {
        stream: true,
        restricted: false,
        paced: true,
    };

    /// Sends a stream batch of `len` bytes under `marks` on lane 0 of the
    /// multipath pipe and returns what it recorded.
    fn marked(o: &mut OutPipe, len: u64, marks: Marks, now: Instant) -> Batch {
        o.mark_batch(marks);
        batch(o, 0, len, now);
        *o.batches.back_mut().expect("recorded")
    }

    /// While the limiter holds stream data, control still passes. A few
    /// control bytes acknowledged after the peer's ACK Delay are no measure
    /// of the path and leave `R_p` alone even once the older maximum aged
    /// out; behind stream data in flight they still measure it.
    #[test]
    fn control_sent_while_data_is_held_gives_no_bottleneck_sample() {
        const CHUNK: u64 = 16 << 10;
        let t0 = Instant::now();
        let delay = MS * 25;
        let held = || {
            let mut o = pipe(t0);
            marked(&mut o, CHUNK, STREAM, t0);
            o.opportunity_ended(true, false);
            let t = t0 + Duration::from_micros(250);
            ack(&mut o, 0, CHUNK, t);
            let peak = o.est().rate;
            assert_eq!(peak, CHUNK * 4000);
            // Chunks acknowledged within one clock tick give no sample, but
            // end round trips: the peak leaves the window.
            for _ in 0..12 {
                marked(&mut o, CHUNK, STREAM, t);
                o.opportunity_ended(true, false);
                let end = o.sent();
                ack(&mut o, 0, end, t);
            }
            assert_eq!(o.est().rate, peak);
            (o, peak, t)
        };

        let (mut o, peak, t) = held();
        for len in [23, 20] {
            marked(&mut o, len, Marks::default(), t);
            o.opportunity_ended(true, false);
        }
        let end = o.sent();
        ack(&mut o, 0, end, t + delay);
        assert_eq!(o.est().rate, peak, "control alone");

        let (mut o, _, t) = held();
        marked(&mut o, CHUNK, STREAM, t);
        o.opportunity_ended(true, false);
        marked(&mut o, 23, Marks::default(), t);
        o.opportunity_ended(true, false);
        let end = o.sent();
        ack(&mut o, 0, end, t + delay);
        assert_eq!(o.est().rate, (CHUNK + 23) * 40, "control behind data");
    }

    /// The limits a batch records when it is sent: none for a new pipe's
    /// start, a bubble while an application-limited moment is in flight and
    /// no longer once the acknowledgements reach it, a credit block's while
    /// its bytes are, and a restricted share's besides.
    #[test]
    fn a_batch_records_the_limits_it_is_sent_under() {
        let now = Instant::now();
        let mut o = pipe(now);
        let first = marked(&mut o, 100, STREAM, now);
        assert!(first.limits.is_none() && first.stream);
        // Nothing waits when the write opportunity ends: the application's.
        o.opportunity_ended(false, false);
        assert_eq!(marked(&mut o, 100, STREAM, now).limits, Limits::BUBBLE);
        // The acknowledgements reach the moment.
        ack(&mut o, 0, 100, now);
        assert!(marked(&mut o, 100, STREAM, now).limits.is_none());
        // Data waits for the peer's credit when the opportunity ends.
        o.opportunity_ended(false, true);
        assert_eq!(marked(&mut o, 100, STREAM, now).limits, Limits::CREDIT);
        let restricted = Marks {
            stream: true,
            restricted: true,
            paced: true,
        };
        assert_eq!(
            marked(&mut o, 100, restricted, now).limits,
            Limits::CREDIT | Limits::RESTRICTED
        );
        // A block with data waiting for the pipe is the pipe's own.
        ack(&mut o, 0, 500, now);
        o.opportunity_ended(true, false);
        assert!(marked(&mut o, 100, STREAM, now).limits.is_none());
        // A batch without stream data records none, and no limits either
        // when nothing in it elicits an acknowledgement.
        let ack_only = {
            o.mark_batch(Marks::default());
            o.batch_sent(0, 10, 1, None, 0);
            o.mp_batch_sent(0, false, None, now);
            *o.batches.back_mut().unwrap()
        };
        assert!(ack_only.limits.is_none() && !ack_only.stream);
    }

    /// An advance past everything that asked for an acknowledgement holds
    /// the time the pipe ran dry: it proves no backlog.
    #[test]
    fn an_advance_past_the_data_is_application_limited() {
        let now = Instant::now();
        let mut o = pipe(now);
        marked(&mut o, 100, STREAM, now);
        o.opportunity_ended(true, false);
        assert!(o.reached(100).limits.is_none());
        o.mark_batch(Marks::default());
        o.batch_sent(0, 20, 1, None, 0);
        o.mp_batch_sent(0, false, None, now);
        assert!(o.reached(100).limits.is_none());
        assert_eq!(o.reached(120).limits, Limits::BUBBLE);
        // Data after it is in flight again.
        marked(&mut o, 100, STREAM, now);
        assert!(o.reached(120).limits.is_none());
    }

    /// A batch that joins the newest sample, past the bound of the single
    /// pipe's samples, keeps its limits; an advance into the joined batch
    /// reaches them, and one that stops before the sample's start does not.
    #[test]
    fn limits_survive_absorption_into_the_newest_sample() {
        let now = Instant::now();
        let mut o = pipe(now);
        let single = |o: &mut OutPipe, marks: Marks| {
            o.mark_batch(marks);
            o.batch_sent(0, 10, 1, Some(10), 0);
            o.record_single_batch(0, true, 3, now);
        };
        single(&mut o, STREAM);
        single(&mut o, STREAM);
        single(&mut o, STREAM);
        single(
            &mut o,
            Marks {
                stream: true,
                restricted: true,
                paced: true,
            },
        );
        single(&mut o, STREAM);
        assert_eq!(o.batches.len(), 3);
        let newest = *o.batches.back_mut().unwrap();
        assert_eq!((newest.start, newest.end), (20, 50));
        assert_eq!(newest.limits, Limits::RESTRICTED);
        let none = Reached {
            carried: true,
            ..Reached::default()
        };
        assert_eq!(o.reached(15), none);
        assert_eq!(
            o.reached(25),
            Reached {
                limits: Limits::RESTRICTED,
                ..none
            }
        );
    }

    /// An advance that reaches a coarse batch, whole or in part, or a record
    /// the sample state could not keep, discards the open window; one that
    /// acknowledges part of a batch takes that batch's limits.
    #[test]
    fn a_coarse_record_hides_what_an_advance_covers() {
        let now = Instant::now();
        let mut o = pipe(now);
        let budget = crate::MemoryBudget::new(Some(
            (size_of::<super::super::fifo::SampleStore<Batch>>()
                + size_of::<super::super::fifo::SampleStore<u64>>()
                + 1) as u64,
        ));
        o.fund_batches(&budget.0.session(), true);
        let restricted = Marks {
            stream: true,
            restricted: true,
            paced: true,
        };
        assert!(!marked(&mut o, 100, STREAM, now).coarse);
        // No room for a second sample: it joins the first.
        let joined = marked(&mut o, 100, restricted, now + MS);
        assert_eq!(o.batches.len(), 1);
        assert!(joined.coarse && joined.limits == Limits::RESTRICTED && joined.stream);
        assert!(o.reached(1).coarse);
        // An advance that reaches it discards the window.
        let open = |o: &mut OutPipe| {
            o.window_mut().advance(&Advance {
                now,
                receipt: now,
                peer: None,
                cum: 0,
                round: 1,
                round_end: true,
                floor: MS * 25,
                topology: 0,
                generation: 0,
            });
            assert!(o.window_mut().is_open());
        };
        open(&mut o);
        ack(&mut o, 0, 150, now + MS * 10);
        assert!(!o.window_mut().is_open());
        // A record that was omitted covers nothing the window can tell.
        let mut o = pipe(now);
        o.batches = Samples::Omitted(None);
        assert!(o.reached(1).coarse);
        open(&mut o);
        batch(&mut o, 0, 10, now);
        assert!(
            !o.window_mut().is_open(),
            "an omitted batch hides what it holds"
        );
    }

    /// An advance takes the limits of a partly acknowledged batch, and a
    /// batch sent after an idle pipe discards the open window; one sent
    /// with data in flight does not.
    #[test]
    fn the_window_follows_the_batches_in_flight() {
        let now = Instant::now();
        let mut o = pipe(now);
        let open = |o: &mut OutPipe, cum| {
            o.window_mut().advance(&Advance {
                now,
                receipt: now,
                peer: None,
                cum,
                round: 1,
                round_end: true,
                floor: MS * 25,
                topology: 0,
                generation: 0,
            });
        };
        marked(&mut o, 100, STREAM, now);
        o.opportunity_ended(false, false);
        marked(&mut o, 100, STREAM, now);
        ack(&mut o, 0, 10, now);
        open(&mut o, 10);
        // All of the first batch and part of the second.
        let reached = o.reached(150);
        assert_eq!(reached.limits, Limits::BUBBLE);
        assert!(reached.carried && !reached.coarse);
        o.window_mut().reach(reached);
        assert_eq!(o.window_mut().limits(), Limits::BUBBLE);
        // Data in flight: the window stays, also when storage is given back.
        marked(&mut o, 100, STREAM, now);
        o.release_idle();
        assert!(o.est.window.as_ref().is_some_and(|w| w.is_open()));
        // Idle: the next eliciting batch ends it.
        ack(&mut o, 0, 300, now);
        marked(&mut o, 100, STREAM, now + MS * 500);
        assert!(!o.window_mut().is_open());
        ack(&mut o, 0, 400, now + MS * 500);
        o.release_idle();
        assert!(o.est.window.is_none(), "an idle pipe keeps none");
    }
}
