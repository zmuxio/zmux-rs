//! The outbound pipe of an attachment: its state machine, positions, the sample
//! state of the batches in flight, the retained frames, write progress, probes,
//! penalties, probation and the redundant copies queued for it.

use super::super::redundancy::CopyQueue;
use super::fifo::{FrameLog, Samples};
use std::cell::Cell;
use std::time::{Duration, Instant};

use super::lanes::{LaneTx, OutLane, OutLanes};
use super::probation::{History, Probation};
use super::{AckSample, Batch, OutState, OutboundState, Revalidation, RttSample, SentFrame};
use crate::proto::record::Framing;
use crate::proto::session::Period;
use crate::proto::session::delivery::{Bubbles, Limits, Marks, Reached};
use crate::proto::session::estimator::{Receipt, initial_pto};
use crate::proto::session::limiter::Limiter;
use crate::proto::session::path_state::{Arrival, PathState};
use crate::proto::session::rate::served;
use crate::proto::session::reading::{Reading, after};
use crate::proto::session::route::{self, Evidence};
use crate::proto::session::rtt::CarrierMin;
use crate::proto::session::service::{LeftBehind, PACKET, Shown, StallTerm, Stalls};
use crate::proto::session::stream::StreamKey;
use crate::util::{drain_time, f64_of, saturating_deadline};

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

/// Who is told the capacity of a pipe.
#[derive(Debug)]
pub(in crate::proto::session) struct CapacityWatch {
    pub(in crate::proto::session) observer:
        std::sync::Weak<dyn crate::proto::session::CapacityObserver>,
    /// When the last capacity given was measured and until when it holds.
    pub(in crate::proto::session) given: Option<(Instant, Instant)>,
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
    est: PathState,
    pub(in crate::proto::session) capacity_credited: bool,
    pub(in crate::proto::session) capacity_watch: Option<Box<CapacityWatch>>,
    /// A write call in progress, or a carrier that refuses bytes.
    hold: Option<Hold>,
    placement_wait: Cell<bool>,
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
    /// All attached sending lanes report their unsent bytes.
    unsent_covered: bool,
    /// The position after the last ack-eliciting batch: what follows it
    /// (records of `PIPE_ACK` alone) the peer need not acknowledge.
    eliciting_end: u64,
    /// Carrier bytes not yet transmitted, as the adapter reports them, and
    /// when that count was last read.
    carrier_unsent: Option<(u64, Instant)>,
    /// A backlog-bound carrier holds a mark's worth unsent: the pipe waits
    /// for a re-check ([`SessionCore::pacing_room`]).
    gated: bool,
    /// The carrier's own RTT estimate, as the adapter reports it.
    carrier_rtt: Option<Box<CarrierMin>>,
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
    /// The carrier queue limiter, allocated with the first data: it also paces
    /// the pipe while its carrier has neither a low-water mark nor an
    /// unsent count.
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
    channel: Option<Box<Channel<Option<usize>>>>,
    /// What was sent up to this position measures no present path.
    path_from: u64,
    /// Bytes sent and not acknowledged when the pipe failed.
    lost: u64,
}

/// A pipe carrier's datagram channel as the core uses it to decide where a
/// DATAGRAM frame goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Channel<C = usize> {
    /// Routing prefix encoded into the carrier buffer.
    pub(crate) prefix: crate::proto::frame::channel::Prefix,
    /// Largest structurally supported channel datagram, including the pipe ID.
    pub(crate) capacity: C,
    /// Current room, including the pipe ID. Zero while the channel takes none.
    pub(crate) room: usize,
}

impl Channel {
    /// The largest channel datagram the path takes: the room, which follows
    /// the path MTU, or the hard limit while the channel takes none.
    pub(crate) fn size(&self) -> usize {
        if self.room == 0 {
            self.capacity
        } else {
            self.room
        }
    }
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
    ping_in_batch: Option<u32>,
    ping: PipePing,
    /// When the pipe last turned suspect.
    suspected_at: Option<Instant>,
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
    reply: super::super::ack::Snapshot,
    /// Awaiting revalidation.
    revalidating: Option<Revalidation>,
    delivery_proof: DeliveryProof,
    /// What judges the stall of the acknowledgements, and of the writes.
    ack_term: StallTerm,
    write_term: StallTerm,
    left: Option<Box<LeftBehind>>,
    stalls: Stalls,
    /// When the peer received the bytes of the last advance.
    arrived_at: Instant,
    evidence: Option<Box<Evidence>>,
    /// When the newest ack-eliciting write known to have arrived was sent.
    acked_sent: Option<Instant>,
    /// What a stall left to prove, while there is any.
    outage: Option<Box<Outage>>,
    /// Redundant copies queued for the pipe's next write opportunity, and
    /// the bytes of new data still to be copied after an idle period.
    copies: CopyQueue,
    idle_copy: u64,
}

/// A stall of an outbound pipe and what is to be proven after it, its own
/// or that of a sibling.
#[derive(Debug, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent state flags, not a mode that an enum would encode"
)]
struct Outage {
    /// The stall, while the pipe is suspect.
    stall: Option<Stall>,
    /// How late the acknowledgements came behind the input of a pipe that
    /// kept receiving.
    lags: AckLags,
    /// The position whose acknowledgement shows that all sent before the
    /// recovery arrived.
    return_end: u64,
    /// Another pipe serves until then.
    returning: bool,
    /// The pipe has not delivered since the newest stall.
    awaiting_proof: bool,
    /// The pipe has not received since.
    unheard: bool,
}

/// The longest acknowledgement lag and the longest measured after it, which
/// takes over when the first expires, each with the time it was measured.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AckLags([Option<(Duration, Instant)>; 2]);

impl AckLags {
    fn longest(&self) -> Option<Duration> {
        self.0[0].map(|(lag, _)| lag)
    }

    fn add(&mut self, lag: Duration, now: Instant) {
        let reaches = |kept: Option<(Duration, Instant)>| kept.is_none_or(|(kept, _)| lag >= kept);
        let measured = Some((lag, now));
        if reaches(self.0[0]) {
            self.0 = [measured, None];
        } else if reaches(self.0[1]) {
            self.0[1] = measured;
        }
    }

    /// Drops the lags older, when a stall starts, than the wait they would
    /// impose.
    fn expire(&mut self, start: Instant) {
        while self.0[0]
            .is_some_and(|(lag, at)| start.saturating_duration_since(at) > lag.saturating_mul(2))
        {
            self.0 = [self.0[1], None];
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Stall {
    start: Instant,
    suspected_at: Instant,
    /// Since when another pipe is known to deliver.
    alternative: Option<Instant>,
    /// The time last announced at which the pipe may be replaced.
    announced: Option<Instant>,
    /// Its input paused meanwhile.
    input_paused: bool,
    /// The start, or the last `PIPE_ACK` since that advanced any lane: with a
    /// gap on another lane or a full carrier the pipe delivers and stays
    /// suspect.
    heard: Instant,
    /// When the session could do without its input.
    relieved: Option<Instant>,
}

#[derive(Debug)]
struct SentProbe {
    lane: u64,
    end: u64,
    sequence: u64,
    acknowledged: bool,
}

/// The round trip of the `PIPE_PING` under way on one pipe, whoever asked
/// for it: the application's ping joins it, and asks for one if there is
/// none.
#[derive(Debug, Default)]
struct PipePing {
    /// The application waits for an answer.
    wanted: bool,
    /// The lane that carried it, the position after it, and when it went.
    under_way: Option<(u64, u64, Instant)>,
    /// Answers so far (tickets), and the round trip of the last.
    answered: u64,
    rtt: Duration,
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
            ping_in_batch: None,
            ping: PipePing::default(),
            suspected_at: None,
            suspect_ping: false,
            probe_in_batch: false,
            probe_ends: Vec::new(),
            prev_ack: None,
            probes: Vec::new(),
            probe_space: None,
            answer_ping: false,
            reply: super::super::ack::Snapshot::default(),
            revalidating: None,
            delivery_proof: DeliveryProof::default(),
            ack_term: StallTerm::default(),
            write_term: StallTerm::default(),
            left: None,
            stalls: Stalls::default(),
            arrived_at: now,
            evidence: None,
            acked_sent: None,
            outage: None,
            copies: CopyQueue::default(),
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
            est: PathState::new(initial_rtt, now),
            capacity_watch: None,
            capacity_credited: false,
            hold: None,
            placement_wait: Cell::new(false),
            held_with_data: false,
            low_water: false,
            last_batch: 0,
            writing: 0,
            reliable_tail: 0,
            unsent_covered: false,
            eliciting_end: 0,
            carrier_unsent: None,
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
            path_from: 0,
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
            size_of_val(&self.est) + self.est.heap_bytes(),
            self.batches.allocated() + self.prefix_ends.allocated(),
            self.limiter_bytes(),
            self.mp.as_ref().map_or(0, |m| {
                size_of::<OutMp>() + m.log.heap_bytes() + m.activity_ends.allocated()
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
            + self.est.heap_bytes()
            + self.mp.as_deref().map_or(0, |m| {
                m.probes.capacity() * size_of::<SentProbe>()
                    + m.reply.heap_bytes()
                    + m.probe_ends.capacity() * size_of::<u64>()
            })
            + self.carrier_rtt.as_deref().map_or(0, size_of_val)
            + self.capacity_watch.as_deref().map_or(0, size_of_val)
            + self.batches.allocated()
            + self.prefix_ends.allocated()
            + self
                .channel
                .as_ref()
                .map_or(0, |_| size_of::<Channel<Option<usize>>>())
            + self.lanes.as_deref().map_or(0, OutLanes::heap_bytes)
            + self.limiter_bytes()
            + self.mp.as_deref().map_or(0, |m| {
                size_of::<OutMp>() + m.log.heap_bytes() + m.activity_ends.allocated()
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
        + PathState::RATE_COST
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
        self.gated || self.held_by_limiter()
    }

    /// Whether the limiter itself does: a full carrier is the path's bound.
    pub(crate) fn held_by_limiter(&self) -> bool {
        self.limiter().is_some_and(Limiter::held)
    }

    /// The carrier reports its unsent bytes but has no low-water mark: the
    /// core applies its own backlog bound.
    pub(crate) fn backlog_bound(&self) -> bool {
        self.unsent_covered && !self.low_water
    }

    /// Whether the carrier bounds its unsent queue itself.
    pub(crate) fn low_water(&self) -> bool {
        self.low_water
    }

    /// Whether a backlog-bound carrier waits for a re-check.
    pub(crate) fn gated(&self) -> bool {
        self.gated
    }

    pub(crate) fn set_gated(&mut self, gated: bool) {
        self.gated = gated;
    }

    /// The limiter with the path it reads.
    pub(crate) fn limiter_parts(&mut self) -> Option<(&mut Limiter, &mut PathState)> {
        Some((self.limiter.as_deref_mut()?, &mut self.est))
    }

    pub(crate) fn limiter(&self) -> Option<&Limiter> {
        self.limiter.as_deref()
    }

    fn limiter_bytes(&self) -> usize {
        self.limiter.as_ref().map_or(0, |_| size_of::<Limiter>())
    }

    /// The limiter bounds the pipe from now on: the first data needs it.
    pub(crate) fn limit(&mut self, now: Instant) {
        self.est.carry_data(now);
        let unpaced = self.carrier_signals_queue();
        self.limiter
            .get_or_insert_with(|| Box::new(Limiter::new(now)))
            .set_unpaced(unpaced);
    }

    /// The carrier shows its own queue, or no longer does.
    pub(crate) fn show_queue(&mut self) {
        let unpaced = self.carrier_signals_queue();
        if let Some(limiter) = self.limiter.as_deref_mut() {
            limiter.set_unpaced(unpaced);
        }
    }

    /// Whether stream data is under way, that whose acknowledgement is being
    /// handled at `now` included.
    pub(crate) fn sends_data(&self, now: Instant) -> bool {
        self.est.carried_at() == Some(now) || self.batches.iter().any(|b| b.stream)
    }

    /// The carrier tells how much it queues: a low-water mark or an unsent
    /// count; otherwise the limiter paces it.
    pub(crate) fn carrier_signals_queue(&self) -> bool {
        self.low_water || self.unsent_covered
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
        let reinject_hold = now + self.path_rtt();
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

    /// The preference class of the pipe for control frames: ACTIVE, JOINING
    /// or awaiting proof, SUSPECT, DRAINING, DRAINING marked suspect.
    #[inline]
    pub(crate) fn control_rank(&self) -> Option<u8> {
        if !self.is_live() || self.shutdown || self.active_held {
            return None;
        }
        Some(match self.state {
            OutState::Active if !self.awaiting_proof() => 0,
            OutState::Active | OutState::Joining => 1,
            OutState::Suspect => 2,
            OutState::Draining if !self.mp().suspect_mark => 3,
            OutState::Draining => 4,
            _ => return None,
        })
    }

    /// Usable for new stream data at a scheduling decision (11 and 11.1):
    /// ACTIVE (a JOINING pipe is not usable
    /// until its join is confirmed), not penalized, and out of probation
    /// and awaiting neither revalidation nor proof of a delivery unless
    /// `probation_ok`.
    #[inline]
    pub(crate) fn usable(&self, probation_ok: bool) -> bool {
        self.state == OutState::Active
            && !self.active_held
            && !self.out_closed
            && !self.shutdown
            && self.mp.as_deref().is_none_or(|m| {
                m.penalty_until.is_none()
                    && (probation_ok
                        || (!m.probation.active()
                            && m.revalidating.is_none()
                            && m.outage.as_deref().is_none_or(|o| !o.awaiting_proof)))
            })
    }

    /// Whether a revalidation may start: ACTIVE and open.
    fn revalidatable(&self) -> bool {
        self.state == OutState::Active && !self.out_closed && !self.shutdown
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
        let reinject_hold = now + self.path_rtt();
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
        let reinject_hold = now + self.path_rtt();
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

    /// The pipe becomes suspect, stalled since `start`, or a DRAINING one is
    /// marked so: `false` when nothing changed. A `PIPE_PING` is owed, and the
    /// bytes sent so far give no samples.
    pub(crate) fn suspect(&mut self, start: Instant, now: Instant) -> bool {
        match self.state {
            OutState::Active => {
                self.state = OutState::Suspect;
                let advanced = self.lanes.as_deref().and_then(|l| l.advanced);
                let heard = start.max(self.last_advance).max(advanced.unwrap_or(start));
                let outage = self.outage_mut();
                outage.lags.expire(start);
                outage.stall = Some(Stall {
                    start,
                    suspected_at: now,
                    alternative: None,
                    announced: None,
                    input_paused: false,
                    heard,
                    relieved: None,
                });
                outage.unheard = true;
            }
            OutState::Draining if !self.mp().suspect_mark => self.mp_mut().suspect_mark = true,
            _ => return false,
        }
        let sent = self.sent;
        let m = self.mp_mut();
        m.suspected_at = Some(now);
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
    pub(crate) fn recoverable(&self) -> bool {
        self.state == OutState::Suspect && self.open() && self.mp().recovery_acked
    }

    /// The suspect pipe delivers again. `input_paused`: it receives nothing
    /// at present.
    pub(crate) fn recover(&mut self, input_paused: bool, now: Instant) {
        self.state = OutState::Active;
        let sent = self.sent;
        let outage = self.outage_mut();
        outage.return_end = sent;
        // Only a pipe that kept receiving proves its acknowledgements late.
        // Otherwise the stall was an outage and says nothing about the next
        // one. A shorter lag does not renew a longer one.
        if let Some(stall) = outage.stall.take()
            && !stall.input_paused
            && !input_paused
        {
            outage
                .lags
                .add(now.saturating_duration_since(stall.start), now);
        }
    }

    // ---- what a stall leaves to prove ------------------------------------------

    fn outage(&self) -> Option<&Outage> {
        self.mp.as_deref()?.outage.as_deref()
    }

    fn outage_mut(&mut self) -> &mut Outage {
        self.mp_mut().outage.get_or_insert_default()
    }

    /// Frees the record of a past stall once nothing depends on it.
    fn settle_outage(&mut self) {
        let acked = self.acked;
        let m = self.mp_mut();
        if m.outage.as_deref().is_some_and(|o| {
            o.stall.is_none()
                && o.lags.longest().is_none()
                && o.return_end <= acked
                && !o.returning
                && !o.awaiting_proof
                && !o.unheard
        }) {
            m.outage = None;
        }
    }

    fn stall(&self) -> Option<&Stall> {
        self.outage()?.stall.as_ref()
    }

    fn stall_mut(&mut self) -> Option<&mut Stall> {
        self.mp
            .as_deref_mut()?
            .outage
            .as_deref_mut()?
            .stall
            .as_mut()
    }

    /// When the newest ack-eliciting write known to have arrived was sent.
    pub(crate) fn acked_sent(&self) -> Option<Instant> {
        self.mp.as_deref()?.acked_sent
    }

    /// The peer uses our join: what it was sent when the pipe opened arrived.
    pub(crate) fn join_arrived(&mut self) {
        let m = self.mp_mut();
        m.acked_sent = m.acked_sent.max(Some(m.joined_at));
    }

    /// When the stall of a suspect pipe began.
    #[inline]
    pub(crate) fn stall_start(&self) -> Option<Instant> {
        self.stall().map(|stall| stall.start)
    }

    /// Since when another pipe is known to deliver while this one stalls.
    pub(crate) fn alternative(&self) -> Option<Instant> {
        self.stall()?.alternative
    }

    /// Another pipe is known to deliver, or none is any more. One that did
    /// when the pipe became suspect served without a break.
    pub(crate) fn set_alternative(&mut self, known: bool, now: Instant) {
        if let Some(stall) = self.stall_mut() {
            if !known {
                stall.relieved = None;
            }
            stall.alternative = known.then(|| {
                stall.alternative.unwrap_or(if stall.suspected_at == now {
                    stall.start
                } else {
                    now
                })
            });
        }
    }

    /// Since when a suspect pipe with an alternative delivers nothing, until
    /// it is relieved.
    pub(crate) fn awaits_relief(&self) -> Option<Instant> {
        let stall = self.stall().filter(|_| self.state == OutState::Suspect)?;
        (stall.alternative.is_some() && stall.relieved.is_none()).then_some(stall.heard)
    }

    /// The session can do without the input of the suspect pipe.
    pub(crate) fn relieve(&mut self, now: Instant) {
        if let Some(stall) = self.stall_mut() {
            stall.relieved = Some(now);
        }
    }

    pub(crate) fn relieved(&self) -> Option<Instant> {
        self.stall()?.relieved
    }

    /// The pipe's input paused during the stall.
    pub(crate) fn input_was_paused(&mut self) {
        if let Some(stall) = self.stall_mut() {
            stall.input_paused = true;
        }
    }

    /// The time last announced at which the suspect pipe may be replaced.
    pub(crate) fn announced(&self) -> Option<Instant> {
        self.stall()?.announced
    }

    pub(crate) fn announce(&mut self, at: Option<Instant>) {
        if let Some(stall) = self.stall_mut() {
            stall.announced = at;
        }
    }

    /// How late acknowledgements lately came on a pipe that kept receiving.
    pub(crate) fn ack_lag(&self) -> Option<Duration> {
        self.outage()?.lags.longest()
    }

    /// The lags for the pipe that replaces this one.
    pub(crate) fn ack_lags(&self) -> Option<AckLags> {
        self.outage()
            .map(|o| o.lags)
            .filter(|lags| lags.longest().is_some())
    }

    /// The pipe takes over the lags of the one it replaces.
    pub(crate) fn inherit_lags(&mut self, lags: AckLags) {
        self.outage_mut().lags = lags;
    }

    /// Whether all that was sent before the last recovery arrived.
    pub(crate) fn returned(&self) -> bool {
        self.outage().is_none_or(|o| self.acked >= o.return_end)
    }

    /// Another pipe serves until all of it has.
    pub(crate) fn returning(&self) -> bool {
        self.outage().is_some_and(|o| o.returning)
    }

    pub(crate) fn set_returning(&mut self, returning: bool) {
        self.outage_mut().returning = returning;
        self.settle_outage();
    }

    /// Whether the ACTIVE pipe still has to show that it delivers: it has not
    /// since the newest stall of any pipe, or is returning.
    #[inline]
    pub(crate) fn awaiting_proof(&self) -> bool {
        self.outage().is_some_and(|o| o.awaiting_proof)
    }

    pub(crate) fn set_awaiting_proof(&mut self, awaiting: bool) {
        let outage = self.outage_mut();
        outage.awaiting_proof = awaiting;
        outage.unheard |= awaiting;
        self.settle_outage();
    }

    /// Whether the pipe has not received since it was last doubted.
    #[inline]
    pub(crate) fn unheard(&self) -> bool {
        self.outage().is_some_and(|o| o.unheard)
    }

    /// Input arrived on the attachment; whether that was in doubt.
    pub(crate) fn heard(&mut self) -> bool {
        if !self.unheard() {
            return false;
        }
        self.outage_mut().unheard = false;
        self.settle_outage();
        true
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
        m.outage = None;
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
        records: &[super::super::transmit::RecordWrite],
    ) {
        let sent = self.sent;
        let lane_end = self.sent_on(lane);
        let m = self.mp_mut();
        let ping = m.ping_in_batch.take();
        let tail = ping
            .and_then(|idx| records.get(idx as usize))
            .zip(records.last())
            .map_or(0, |(r, last)| last.end - r.end);
        let probe = std::mem::take(&mut m.probe_in_batch);
        if ping.is_some() {
            m.ping.under_way.get_or_insert((lane, lane_end - tail, now));
            m.probes.push(SentProbe {
                lane,
                end: lane_end - tail,
                sequence: m.pings_sent,
                acknowledged: false,
            });
            if m.revalidating == Some(Revalidation::PingOwed) {
                m.revalidating = Some(Revalidation::Until(sent - tail));
            }
        }
        if eliciting {
            m.last_eliciting = Some(now);
        }
        if ping.is_some() {
            // A PIPE_PING went: the next idle-probe wait starts.
            m.boot_wait = false;
            m.draw_probe_wait();
        }
        if probe {
            self.mp_mut().probe_ends.push(sent - tail);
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

    /// Delivery rate used by placement.
    #[inline]
    pub(crate) fn path_rate(&self) -> u64 {
        self.est.rate()
    }

    pub(crate) fn path_rtt(&self) -> Duration {
        self.est.srtt
    }

    pub(crate) fn path_base(&self) -> Option<Duration> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(replay) = self.est.replay() {
            return Some(replay.base);
        }
        self.est.min_rtt()
    }

    pub(crate) fn placement_flight(&self) -> u64 {
        self.in_flight()
            .saturating_sub(self.lanes().map_or(0, OutLanes::held))
    }

    pub(crate) fn placement_wait(&self) -> &Cell<bool> {
        &self.placement_wait
    }

    pub(crate) fn est(&self) -> &PathState {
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

    /// Data for the pipe waits for this endpoint's limiter or shaper. Whether
    /// that prolongs the last rate shown.
    pub(in crate::proto::session) fn held_with_data(&mut self, now: Instant) -> bool {
        let probe_end = self.limiter().and_then(Limiter::probe_end);
        let longer = self.est.hold_delivery(self.sent, probe_end, now);
        self.capacity_credited &= !longer;
        longer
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
    pub(crate) fn est_mut(&mut self) -> &mut PathState {
        &mut self.est
    }

    /// The pipe continues on a path about which nothing is known. Positions,
    /// flight and the start of a stall stay.
    pub(in crate::proto::session) fn path_changed(&mut self, initial_rtt: Duration, now: Instant) {
        self.path_from = self.sent;
        self.est.restart(initial_rtt, self.sent, now);
        if let Some(carrier) = self.carrier_rtt.as_deref_mut() {
            carrier.path_changed();
        }
        if let Some(l) = &mut self.limiter {
            **l = Limiter::new(now);
        }
        if let Some(l) = self.lanes.as_deref_mut() {
            l.forget_offsets();
        }
        // Until the writer has read the carrier's unsent count again.
        self.gated = false;
        if let Some(m) = self.mp.as_deref_mut() {
            m.ack_term.clear();
            m.write_term.clear();
            m.left = None;
            if let Some(outage) = m.outage.as_deref_mut() {
                outage.lags = AckLags::default();
            }
            if let Some(e) = &mut m.evidence {
                e.restart();
            }
            m.prev_ack = None;
            m.delivery_proof.rtt_at = None;
            if m.ping.under_way.take().is_some() && m.ping.wanted {
                // The answer would time the path the pipe left.
                m.ping_wanted.get_or_insert(now);
            }
        }
    }

    /// The pipe uses another carrier, whose minimum RTT is its own.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(in crate::proto::session) fn forget_carrier_rtt(&mut self) {
        self.carrier_rtt = None;
    }

    /// Whether the acknowledged position passed what the former path took.
    pub(in crate::proto::session) fn on_path(&self) -> bool {
        self.acked >= self.path_from
    }

    /// The carrier's own RTT estimate, as the adapter reports it.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[inline]
    pub(in crate::proto::session) fn carrier_min(&self) -> Option<&CarrierMin> {
        self.carrier_rtt.as_deref()
    }

    pub(crate) fn carrier_rtt(&self) -> Option<Duration> {
        self.carrier_rtt.as_deref()?.get()
    }

    /// Tells `observer` the capacity of the pipe from now on.
    #[cfg(all(any(feature = "blocking", feature = "tokio"), not(loom)))]
    pub(in crate::proto::session) fn watch_capacity(
        &mut self,
        observer: std::sync::Weak<dyn crate::proto::session::CapacityObserver>,
    ) {
        self.capacity_watch = Some(Box::new(CapacityWatch {
            observer,
            given: None,
        }));
    }

    /// The adapter reports the carrier's RTT estimate (`None`: unknown).
    pub(crate) fn set_carrier_rtt(&mut self, rtt: Option<Duration>, now: Instant) {
        CarrierMin::report(&mut self.carrier_rtt, rtt, now);
    }

    /// `pipe_min_rtt`: the carrier's minimum
    /// when it reports one, else the minimum of the pipe's samples.
    #[inline]
    pub(crate) fn min_rtt(&self) -> Option<Duration> {
        self.carrier_rtt().or(self.path_base())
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
        }
    }

    /// Frees what the estimates of an idle pipe no longer need at `now`.
    pub(crate) fn release_estimates(&mut self, now: Instant) {
        self.est.release_idle(now);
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
            self.est.carry_data(now);
        }
        if let Samples::Omitted(at) = &mut self.batches {
            if eliciting {
                at.get_or_insert(now);
                // Nothing keeps what this batch holds apart.
                self.est.discard_window();
            }
            return;
        }
        let empty = self.oldest_unacked_eliciting().is_none();
        if empty {
            // Nothing in flight: the delivery-rate interval starts now.
            // Records without ack-eliciting frames (PIPE_ACK alone) do not
            // count, as in RFC 9002: nothing makes the peer acknowledge
            // them soon, and one left unacknowledged across an idle period
            // would stretch the first samples of the next burst over that
            // period.
            if let Some((limiter, est)) = self.limiter_parts() {
                let idle = now.saturating_duration_since(est.delivered_time);
                limiter.idle(now, idle, est);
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
            limits |= self.bubbles.limits(self.acked);
            if marks.restricted {
                limits |= Limits::RESTRICTED;
            }
        }
        // Q_p now includes the batch itself (`batch_sent`): what is ahead
        // of it excludes it.
        let queued = self.queued();
        let unsent_ahead = queued.saturating_sub(self.last_batch);
        let start = self.sent - self.last_batch.min(self.sent);
        let backlog = start.saturating_sub(self.acked + self.held_bytes());
        let drained = empty && unsent_ahead == 0;
        let (ahead, origin) = if eliciting {
            self.est.sent(self.sent - start, backlog, drained, now)
        } else {
            (Duration::ZERO, None)
        };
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
            backlog,
            ahead,
            drained: eliciting && drained,
            origin,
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
                    last.limits |= self.bubbles.limits(self.acked);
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
    /// A `quiet` sample enters `min_rtt` only while it has
    /// none.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sample_ack(
        &mut self,
        pos: u64,
        receipt: Receipt,
        rtt_ok: bool,
        quiet: bool,
        usable: impl Fn(&Batch) -> bool,
        proven_ok: impl Fn(&Batch) -> bool,
        now: Instant,
    ) -> AckSample {
        let old = self.acked;
        self.acked = pos;
        // The idle period is over once the pipe is acknowledged again: what
        // is left of the first chunk's copy lapses.
        if let Some(m) = self.mp.as_deref_mut() {
            m.idle_copy = 0;
        }
        let hold = receipt.held();
        self.est.peer_delay(receipt.peer_mad);
        let mut s = AckSample {
            held: hold,
            peer_mad: receipt.peer_mad,
            peer: receipt.peer,
            ..AckSample::default()
        };
        // The delivery window takes what the advance reaches.
        let reached = self.reached(pos);
        if reached.carried {
            self.est.note_carried(now);
        }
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
            .filter(|b| b.start >= self.path_from)
            .copied();
        if let (Some(b), Some(m)) = (carrier, self.mp.as_deref_mut()) {
            m.prev_ack = (b.timed.1 != 0).then_some((b.time, now));
        }
        let alone = |b: &Batch| {
            b.start <= b.delivered && b.unsent_ahead == 0 && !b.coarse && b.timed.1 == top
        };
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
            if receipt.timely() || stale {
                let latest = now.saturating_duration_since(b.time);
                let min_rtt = self.est.min_rtt();
                let adjusted = self.est.rtt_sample(latest, hold, quiet, now);
                s.min_moved = self.est.min_rtt() != min_rtt;
                s.rtt = Some(RttSample {
                    latest,
                    adjusted,
                    own: b.backlog + (b.end - b.start),
                    queued: b.backlog.min(served(self.est.peak(), b.ahead)) + (b.end - b.start),
                    sent_at: b.time,
                    alone: receipt.timely() && alone(&b),
                    fwd: None,
                });
                let exact = receipt.timely()
                    && b.eliciting
                    && b.timed == (b.start, b.end)
                    && (top, b.end) == (pos, pos)
                    && !reached.coarse
                    && self.held_bytes() == 0;
                if exact && !adjusted.is_zero() && (self.lanes.is_none() || !reached.carried) {
                    self.observe_arrival(&b, old, receipt, reached.carried, now);
                }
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
        let min_rtt = self.est.min_rtt().filter(|m| !m.is_zero());
        let rate = self.est.rate();
        // How long the path held the newest byte.
        let in_path = |b: &Batch| now.saturating_duration_since(b.time).saturating_sub(hold);
        let proven = |b: &Batch| {
            // ACK delay is for the entry's newest byte. A merged tail or
            // a different write cannot prove that this batch queued.
            timed.is_some_and(|last| last.timed == b.timed)
                && min_rtt.is_some_and(|m| {
                    in_path(b).saturating_sub(m) >= m.saturating_mul(4)
                        && drain_time(b.start.saturating_sub(b.delivered), rate)
                            >= m.saturating_mul(4)
                })
        };
        let prefix = self.take_prefix(pos);
        // An acknowledgement can first reach an old tail of PIPE_ACK or
        // PADDING alone. It ends no stall.
        s.progress = prefix != 0
            || old < self.eliciting_end && self.eliciting_end <= pos
            || self
                .batches
                .iter()
                .take_while(|b| b.end <= pos)
                .any(|b| b.eliciting && b.end > old);
        if s.progress || self.state != OutState::Suspect {
            self.last_advance = now;
        }
        let newest = self
            .batches
            .iter()
            .take_while(|b| b.start < pos)
            .filter(|b| {
                (b.last_elicits && old < b.timed.1 && b.timed.1 <= pos)
                    || (b.timed.0 < prefix && prefix <= b.timed.1)
            })
            .last()
            .copied()
            .filter(|b| b.timed.1 != 0);
        s.arrived = newest.map(|b| b.time);
        // The interval of a batch sent while the former path still held
        // bytes counts those.
        let from = self.path_from;
        if let Some(b) = newest.filter(|b| b.delivered >= from) {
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
            .filter(|&r| r > 0.0);
            let bytes = pos - b.delivered;
            // Bytes sent before the last suspicion are late, also where the
            // PIPE_PING sent into the stall ends their delivery.
            let (stall, count) = self
                .mp
                .as_deref()
                .map_or((0, 0), |m| (m.suspect_pos, m.suspect_count));
            let after = pos.saturating_sub(stall.max(old));
            // An interval that began before the suspicion may hold an outage, be
            // it that of the sending or that of the acknowledgements. The
            // latter alone tells whether the bytes arrived in time.
            let since = self.mp.as_deref().and_then(|m| m.suspected_at);
            let in_time = since.is_none_or(|at| b.delivered_time > at);
            let clean = in_time && since.is_none_or(|at| b.first_sent_time > at);
            if old < stall && after <= PACKET {
                if let Some(rate) = rate.filter(|_| proven_ok(&b)) {
                    self.est.delivered_late(count, bytes, rate, now);
                }
            } else if in_time {
                self.est.delivered_in_time(after);
            }
            let samples = clean && usable(&b) || proven(&b) && proven_ok(&b);
            if let Some(rate) = rate.filter(|_| samples) {
                let limited = b.in_bubble || self.bottleneck_epoch == b.bottleneck_epoch;
                let queued = proven(&b);
                let app_limited = limited && !queued;
                // The queue kept the pipe busy while it held the batch. Where
                // that is less than half of the interval, the sample measures
                // a pause of the sender or an acknowledgement that the peer
                // held back: the pipe is at least as fast.
                let paused = queued
                    && limited
                    && rate <= self.est.peak()
                    && in_path(&b).saturating_mul(2) < send.max(ack);
                let data = s
                    .rtt
                    .as_ref()
                    .filter(|r| b.confirmation.is_some() && receipt.timely() && r.sent_at == b.time)
                    .map(|r| {
                        let ahead = drain_time(b.unsent_ahead, self.est.rate());
                        (r.adjusted, r.adjusted.saturating_sub(ahead))
                    });
                let inflated =
                    app_limited && self.mp.is_some() && self.est.reject_inflated(rate, data);
                if !paused && !inflated {
                    let bottleneck = self.est.rate_sample(rate, bytes, b.time, !app_limited, now);
                    s.bottleneck = bottleneck.then_some(rate);
                }
            }
            // The range is covered even when the rest of its write or a merged
            // tail is not, or it gives no sample. Advance both interval origins.
            self.est.first_sent_time = b.time;
        }
        self.est.delivered_time = now;
        if pos > self.est.round_end {
            self.est.round += 1;
            self.est.round_end = self.sent;
            s.round_end = true;
        }
        self.est.note_proven(now);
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
        if let Samples::Omitted(since) = self.batches
            && pos >= self.eliciting_end
        {
            // All of it was sent at this time or later.
            s.arrived = s.arrived.max(since);
            self.batches = Samples::Empty;
        }
        s
    }

    /// Times the arrival of `b`, which ends the advance from `from`.
    fn observe_arrival(
        &mut self,
        b: &Batch,
        from: u64,
        receipt: Receipt,
        carried: bool,
        now: Instant,
    ) {
        let local = now.checked_sub(receipt.held()).unwrap_or(now);
        let mut a = Arrival {
            pos: b.end,
            size: b.end - b.start,
            sent: b.time,
            peer: receipt.peer,
            local,
            backlog: b.backlog,
            ahead: b.ahead,
            origin: b.origin,
            clear: b.drained && from <= b.start,
            limited: b.limits.by_application(),
        };
        // The first write into an empty pipe starts the clock of its flight.
        if let Some(first) = self.oldest_eliciting_batch().copied()
            && first.drained
            && from <= first.start
            && (a.peer.is_some() || first.time == b.time)
        {
            a.clear = true;
            match self.est.served_in(b.ahead, now) {
                Some(ahead) if first.time != b.time => {
                    a.size += (b.end - from - a.size).min(ahead);
                }
                _ => (a.sent, a.size) = (first.time, b.end - from),
            }
        }
        self.est.observe(now, &a, None, carried);
    }

    /// Times the arrivals of `lane`, whose report came last, even while an earlier lane still pins the acknowledged position. Comes
    /// after [`Self::ack_lane`] and before the samples of the advance.
    pub(crate) fn lane_arrival(
        &mut self,
        lane: u64,
        receipt: Receipt,
        usable: impl Fn(&Batch) -> bool,
        now: Instant,
    ) {
        let Some(lanes) = self.lanes.as_deref_mut() else {
            return;
        };
        let pos = lanes.cumulative(self.sent).max(self.acked) + lanes.held();
        let from = std::mem::replace(&mut lanes.delivered, pos).max(self.acked);
        let (Some(top), true, true) = (lanes.top, receipt.timely(), pos > from) else {
            return;
        };
        let local = now.checked_sub(receipt.held()).unwrap_or(now);
        let Some(b) = self.batch_reaching(top).copied().filter(|b| {
            b.stream
                && !b.coarse
                && b.start < top
                && b.timed == (b.start, b.end)
                && b.start >= self.path_from
                && b.time < local
                && usable(b)
        }) else {
            return;
        };
        let a = Arrival {
            pos,
            size: (b.end - b.start).min(pos - from),
            sent: b.time,
            peer: receipt.peer,
            local,
            backlog: b.backlog,
            ahead: b.ahead,
            origin: b.origin,
            clear: b.drained && top == pos,
            limited: b.limits.by_application(),
        };
        if let Some(offset) = self.lanes.as_deref_mut().and_then(|l| l.offset_mut(lane)) {
            self.est.observe(now, &a, Some(offset), true);
        }
    }

    /// The bytes acknowledged on their own lanes beyond the acknowledged
    /// position.
    pub(in crate::proto::session) fn held_bytes(&self) -> u64 {
        self.lanes.as_deref().map_or(0, OutLanes::held)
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
        receipt: Receipt,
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
        let peer_mad = receipt.peer_mad;
        self.observe_service(pos, receipt.delay, peer_mad, now);
        let current_rtt = delivered && self.batch_reaching(pos).is_some_and(|b| b.start >= fence);
        let sample = self.sample_ack(pos, receipt, rtt_ok, quiet, usable, proven_ok, now);
        let cost = self.proven_cost(peer_mad, now);
        let suspect = self.state == OutState::Suspect;
        let m = self.mp_mut();
        m.recovery_acked |= suspect && sample.progress;
        m.acked_sent = m.acked_sent.max(sample.arrived);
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
        let mut measured = 0;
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
            if let SentFrame::Stream {
                trial: true, len, ..
            } = f
            {
                measured += len;
            }
        }
        log.reclaim();
        if measured > 0 {
            self.evidence_mut().trial_flight -= measured;
        }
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

    /// The retained frames not reinjected: the pipe still answers for
    /// them, and its loss sends them again. It answers for no measurement
    /// copy. Those reinjected stay in the log
    /// for a late acknowledgement, and are others' to deliver until
    /// [`Self::restore_retained`].
    pub(crate) fn answered_frames(&self) -> impl Iterator<Item = SentFrame> + '_ {
        let (data, controls) = (self.mp().reinjected_upto, self.mp().controls_upto);
        self.retained_frames().filter_map(move |(end, f)| {
            let upto = if f.repeated_control() { controls } else { data };
            let trial = matches!(f, SentFrame::Stream { trial: true, .. });
            (end > upto && !trial).then_some(f)
        })
    }

    pub(crate) fn take_reinjection(&mut self, frames: &mut Vec<SentFrame>, defer: bool) -> bool {
        let mut pending = false;
        for f in self.answered_frames() {
            if defer && f.repeated_control() {
                pending = true;
            } else {
                frames.push(f);
            }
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
    pub(crate) fn set_channel(&mut self, channel: Channel<Option<usize>>) {
        **self.channel.get_or_insert_with(|| Box::new(channel)) = channel;
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn clear_channel(&mut self) -> bool {
        self.channel.take().is_some()
    }

    /// The carrier's datagram channel.
    #[inline]
    pub(crate) fn channel(&self) -> Option<Channel<Option<usize>>> {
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

    /// Joins the `PIPE_PING` under way, or owes one: its ticket.
    pub(crate) fn join_ping(&mut self, now: Instant) -> u64 {
        let ping = &mut self.mp_mut().ping;
        let ticket = ping.answered + 1;
        if !std::mem::replace(&mut ping.wanted, true) && ping.under_way.is_none() {
            self.want_ping(now);
        }
        ticket
    }

    /// The round trip of a [`Self::join_ping`] ticket, once it is answered.
    pub(crate) fn ping_rtt(&self, ticket: u64) -> Option<Duration> {
        let ping = &self.mp().ping;
        (ping.answered >= ticket).then_some(ping.rtt)
    }

    /// Lane `lane` is acknowledged up to `pos`: whether that answers a ping of
    /// the application.
    pub(crate) fn ping_answered(&mut self, lane: u64, pos: u64, now: Instant) -> bool {
        let Some(m) = self.mp.as_deref_mut() else {
            return false;
        };
        let Some((on, end, sent)) = m.ping.under_way else {
            return false;
        };
        if on != lane || pos < end {
            return false;
        }
        m.ping.under_way = None;
        m.ping.answered += 1;
        m.ping.rtt = now.saturating_duration_since(sent);
        std::mem::take(&mut m.ping.wanted)
    }

    pub(crate) fn pings_sent(&self) -> u64 {
        self.mp().pings_sent
    }

    /// When the pipe last turned suspect.
    pub(crate) fn suspected_at(&self) -> Option<Instant> {
        self.mp().suspected_at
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
        let (moved, cum) = self.advance_lane(lane, pos, now);
        if moved && let Some(stall) = self.stall_mut() {
            (stall.heard, stall.relieved) = (now, None);
        }
        (moved, cum)
    }

    fn advance_lane(&mut self, lane: u64, pos: u64, now: Instant) -> (bool, Option<u64>) {
        let Some(l) = self.lanes.as_deref_mut() else {
            let moved = lane == 0 && pos > self.acked;
            return (moved, moved.then_some(pos));
        };
        let top = l.top(lane, pos);
        if !l.ack(lane, pos) {
            return (false, None);
        }
        (l.advanced, l.top) = (Some(now), top);
        l.note_held(self.sent);
        let cum = l.cumulative(self.sent);
        l.entry_top = (cum > self.acked).then_some(top.unwrap_or(0));
        (true, (cum > self.acked).then_some(cum))
    }

    /// The bytes in flight as the limiter counts them: the ack-eliciting
    /// bytes beyond the acknowledged position, less those acknowledged on
    /// their own lanes.
    pub(crate) fn limiter_in_flight(&self) -> u64 {
        self.eliciting_in_flight().saturating_sub(self.held_bytes())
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
        let (sent, acked, unsent) = (self.sent, self.acked, self.unsent());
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

    #[cfg(test)]
    pub(in crate::proto::session) fn set_writing(&mut self, bytes: u64) {
        self.writing = bytes;
    }

    pub(crate) fn write_idle(&self) -> bool {
        self.writing == 0
    }

    pub(crate) fn set_low_water(&mut self, on: bool) -> bool {
        std::mem::replace(&mut self.low_water, on) != on
    }

    pub(crate) fn set_lane_unsent(&mut self, lane: u64, bytes: Option<u64>, now: Instant) -> bool {
        if let Some(lanes) = self.lanes.as_deref_mut() {
            lanes.set_unsent(lane, bytes);
            self.refresh_lane_counts(now)
        } else {
            lane == 0 && self.update_unsent(bytes, bytes.is_some(), now)
        }
    }

    pub(crate) fn refresh_lane_counts(&mut self, now: Instant) -> bool {
        let (total, covered) = self.lanes.as_deref().expect("attached lanes").unsent();
        self.update_unsent(total, covered, now)
    }

    fn update_unsent(&mut self, total: Option<u64>, covered: bool, now: Instant) -> bool {
        if covered
            && (!self.unsent_covered || total < self.unsent() || total == Some(0))
            && let Some(m) = self.mp.as_deref_mut()
        {
            m.unsent_progress = now;
        }
        self.carrier_unsent = total.map(|n| (n, now));
        std::mem::replace(&mut self.unsent_covered, covered) != covered
    }

    /// What the carrier holds unsent on `lane`, or over all lanes if each
    /// tells, until the bytes it counts could have been acknowledged.
    pub(crate) fn unsent_reading(&self, lane: Option<u64>, now: Instant) -> Reading<u64> {
        let Some((total, at)) = self.carrier_unsent else {
            return Reading::default();
        };
        let unsent = match (lane, self.lanes.as_deref()) {
            (Some(n), Some(lanes)) => lanes.queued_on(n),
            (Some(_), None) => Some(total),
            (None, _) => self.unsent_covered.then_some(total),
        };
        unsent
            .map(|n| {
                let life = self.est.srtt.saturating_add(drain_time(n, self.est.rate()));
                Reading::new(n, at, after(at, life), Duration::ZERO, now).bytes()
            })
            .unwrap_or_default()
    }

    /// Carrier bytes not yet transmitted, as the adapter reports them.
    fn unsent(&self) -> Option<u64> {
        self.carrier_unsent.map(|(n, _)| n)
    }

    /// Nothing more is written on lane 0.
    pub(crate) fn lane_zero_ended(&self) -> bool {
        self.shutdown || self.close_sent || self.out_closed
    }

    /// Whether the pipe has shown how long its bytes take, for the bytes the
    /// next acknowledgement waits for.
    pub(crate) fn service_known(&self, now: Instant) -> bool {
        self.ack_service(now).covers(self.next_ack_bytes())
    }

    /// The sum of available counts, absent when no lane reports.
    #[cfg(test)]
    pub(crate) fn reported_unsent(&self) -> Option<u64> {
        self.unsent()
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
        self.unsent()
            .unwrap_or(0)
            .saturating_add(self.writing)
            .saturating_add(self.lanes.as_deref().map_or(0, OutLanes::writing))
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
    pub(crate) fn refresh_refusal(&mut self, waiting: bool, now: Instant) {
        let since = &mut self.mp_mut().waiting_since;
        if waiting {
            since.get_or_insert(now);
        } else {
            *since = None;
        }
    }

    /// A write in progress counts from when it started, or since a refusing carrier, while bytes wait (since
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
                    from: since.max(if self.unsent_covered {
                        m.unsent_progress
                    } else {
                        end
                    }),
                    bytes: 0,
                })
            }
        }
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

    /// What the pipe has shown about its service when the stall from `start`
    /// was first judged by `term`: the least it proved last, or else the most.
    fn shown(&self, term: fn(&OutMp) -> &StallTerm, start: Instant, now: Instant) -> Shown {
        let shown = || {
            let mut reading = self.est.service(now);
            reading.low = self.est.proven_low(now);
            reading.bound_busy(self, PACKET, now);
            Shown::new(&reading)
        };
        match self.mp.as_deref() {
            Some(mp) => term(mp).of(start, shown),
            None => shown(),
        }
    }

    /// The service that judges the acknowledgement stall.
    fn ack_service(&self, now: Instant) -> Shown {
        let oldest = self.oldest_unacked_watched();
        let start = oldest.map_or(self.last_advance, |at| at.max(self.last_advance));
        self.shown(|mp| &mp.ack_term, start, now)
    }

    /// What the next acknowledgement was left behind with, until the new path
    /// has shown a round trip.
    fn left_behind(&self) -> Option<&LeftBehind> {
        let left = self.mp().left.as_deref();
        left.filter(|l| l.end > self.acked && !self.est.sampled)
    }

    /// What judges the bytes under way after a change of network now. Without a
    /// round trip since the change before, what was under way then still goes by
    /// its own.
    pub(in crate::proto::session) fn leaving(
        &mut self,
        peer_mad: Duration,
        now: Instant,
    ) -> Option<Box<LeftBehind>> {
        self.mp.as_deref()?;
        self.oldest_unacked_watched()?;
        if !self.est.sampled {
            return self.mp_mut().left.take();
        }
        Some(Box::new(LeftBehind {
            end: self.eliciting_end,
            pto: self.est.pto(peer_mad),
            round: self.est.own_round(now).unwrap_or_default(),
            shown: self.ack_service(now),
        }))
    }

    pub(in crate::proto::session) fn stalls(&self) -> Stalls {
        self.mp.as_deref().map_or(Stalls::default(), |mp| mp.stalls)
    }

    pub(in crate::proto::session) fn set_stalls(&mut self, stalls: Stalls) {
        self.mp_mut().stalls = stalls;
    }

    pub(in crate::proto::session) fn set_left_behind(&mut self, left: Option<Box<LeftBehind>>) {
        self.mp_mut().left = left;
    }

    /// The PTO and the service that judge the acknowledgement stall.
    fn ack_basis(&self, peer_mad: Duration, now: Instant) -> (Duration, Shown) {
        self.left_behind().map_or_else(
            || (self.est.pto(peer_mad), self.ack_service(now)),
            |left| (left.pto, left.shown),
        )
    }

    /// The longest healthy acknowledgement stall of the pipe.
    pub(in crate::proto::session) fn stall_cost(
        &self,
        peer_mad: Duration,
        now: Instant,
    ) -> Duration {
        let (pto, shown) = self.ack_basis(peer_mad, now);
        shown.confirmation(
            pto,
            initial_pto(peer_mad),
            self.next_ack_bytes(),
            self.in_flight(),
        )
    }

    /// [`Self::stall_cost`] with only the transmission time the pipe has
    /// shown: the measure for comparing pipes.
    pub(in crate::proto::session) fn proven_cost(
        &self,
        peer_mad: Duration,
        now: Instant,
    ) -> Duration {
        let (pto, shown) = self.ack_basis(peer_mad, now);
        pto.saturating_add(shown.time(self.next_ack_bytes()))
    }

    /// The least time for the next acknowledgement however fast other pipes
    /// are: the pipe's round trip and its bytes take their time.
    pub(in crate::proto::session) fn own_time(&self, peer_mad: Duration, now: Instant) -> Duration {
        let sent = self.ack_basis(peer_mad, now).1.time(self.next_ack_bytes());
        let round = self
            .left_behind()
            .map(|left| left.round)
            .or_else(|| self.est.own_round(now));
        let round = round.map_or(Duration::ZERO, |round| round.saturating_add(sent));
        round.max(sent.saturating_mul(2))
    }

    /// The longest healthy write of `bytes` that stalls since `start`.
    pub(in crate::proto::session) fn write_cost(
        &self,
        bytes: u64,
        start: Instant,
        peer_mad: Duration,
        now: Instant,
    ) -> Duration {
        let shown = self.shown(|mp| &mp.write_term, start, now);
        shown.confirmation(
            self.est.pto(peer_mad),
            initial_pto(peer_mad),
            bytes,
            self.in_flight(),
        )
    }

    /// When the last acknowledgement that advanced the position left the peer.
    pub(in crate::proto::session) fn arrived_at(&self) -> Instant {
        self.mp().arrived_at
    }

    pub(in crate::proto::session) fn evidence(&self) -> Option<&Evidence> {
        self.mp().evidence.as_deref()
    }

    pub(in crate::proto::session) fn evidence_mut(&mut self) -> &mut Evidence {
        self.mp_mut().evidence.get_or_insert_default()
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
        self.est
            .show_rate(crate::proto::session::rate::per_second(bytes, time));
        let mp = self.mp_mut();
        mp.ack_term.clear();
        mp.write_term.clear();
    }

    /// Takes an advance of the acknowledged position to `pos` for the time in
    /// which the pipe had more to serve, before the advance changes the stall
    /// clock or the RTT estimate.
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
        let reached = self.newly_reached(pos);
        let bytes = reached.map_or(0, |(from, _)| pos.saturating_sub(from));
        if self.mp().evidence.is_some() || bytes > PACKET {
            let transit = self.est.transit(now);
            let advance = transit
                .zip(reached)
                .map(|(transit, (_, newest))| route::Advance {
                    bytes,
                    previous,
                    arrived,
                    start: saturating_deadline(newest, transit),
                });
            self.evidence_mut().advanced(advance);
        }
    }

    /// Where the advance of the acknowledged position to `pos` begins, and
    /// when the newest write it reaches was sent: `None` if that is not known or
    /// tells nothing of the service.
    fn newly_reached(&self, pos: u64) -> Option<(u64, Instant)> {
        if !self.est.sampled {
            return None;
        }
        self.oldest_unacked_watched()?;
        let oldest = self.oldest_eliciting_batch()?;
        let from = self.acked.max(oldest.start);
        if from < self.path_from {
            return None;
        }
        // The times of its writes may not be known.
        self.batches
            .range(self.batches.partition_point(|b| b.end <= from)..)
            .take_while(|b| b.start < pos)
            .filter(|b| b.eliciting)
            .last()
            .filter(|b| !b.coarse && b.timed == (b.start, b.end))
            .map(|newest| (from, newest.time))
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
            // As with a real acknowledgement, of a record that left one
            // delivery ago.
            self.mp_mut().acked_sent = now.checked_sub(cost);
        }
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
    pub(crate) fn ping_written(&mut self, record: u32) {
        let m = self.mp_mut();
        m.ping_wanted = None;
        m.pings_sent += 1;
        m.ping_in_batch = Some(record);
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
        if m.ping_in_batch.is_none() && now.saturating_duration_since(last) > quiet {
            m.ping_wanted.get_or_insert(now);
        }
    }

    // ---- PIPE_ACK on the pipe -------------------------------------------------------

    /// The first record still owes its complete snapshot.
    #[inline]
    pub(crate) fn snapshot_first(&self) -> bool {
        self.mp().snapshot_first
    }

    /// The writer has more of a reply snapshot to send.
    #[inline]
    pub(crate) fn reply_pending(&self) -> bool {
        self.mp().reply.pending()
    }

    pub(in crate::proto::session) fn reply_snapshot(&mut self) -> &mut super::super::ack::Snapshot {
        &mut self.mp_mut().reply
    }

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

    /// Acknowledgement advanced on this pipe.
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

    /// Freeze the last ack-eliciting position on the first repair.
    pub(crate) fn penalize(&mut self) -> Option<bool> {
        if self.acked >= self.eliciting_end {
            return None;
        }
        if self.mp().penalty_until.is_some() {
            return Some(false);
        }
        self.est.penalize();
        self.mp_mut().penalty_until = Some(self.eliciting_end);
        Some(true)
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
        m.rr_current = delta.map_or(0.0, |d| (m.rr_current + d).clamp(-1.0, 1.0));
    }

    // ---- revalidation ----------------------------------

    /// Starts a revalidation: its `PIPE_PING` is owed now. `false` when the
    /// pipe is not eligible or awaits one.
    pub(crate) fn revalidate(&mut self, now: Instant) -> bool {
        if !self.revalidatable() || self.revalidating() {
            return false;
        }
        let m = self.mp_mut();
        m.revalidating = Some(Revalidation::PingOwed);
        m.ping_wanted.get_or_insert(now);
        true
    }

    /// The network changed: an ACTIVE pipe awaits the answer to a `PIPE_PING`
    /// sent from now on, and a suspect one sends its next probe now. Whether
    /// a revalidation started.
    pub(crate) fn check_network(&mut self, now: Instant) -> bool {
        if self.revalidatable() {
            let m = self.mp_mut();
            m.ping_wanted.get_or_insert(now);
            return m.revalidating.replace(Revalidation::PingOwed).is_none();
        }
        if self.state == OutState::Suspect && !self.out_closed {
            let m = self.mp_mut();
            m.ping_wanted.get_or_insert(now);
            m.suspect_ping = true;
        }
        false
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
    pub(crate) fn probation(&self) -> Option<(Instant, u32, Option<Duration>)> {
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

    /// A join or recovery starts a fresh placement trial.
    pub(crate) fn start_probation(&mut self, history: History, enabled: bool, now: Instant) {
        self.mp_mut().probation.start(history, enabled, now);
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
    pub(in crate::proto::session) fn copies(&self, lane: u64) -> Option<&CopyQueue> {
        if lane == 0 {
            return Some(&self.mp().copies);
        }
        self.lanes.as_deref()?.copies(lane)
    }

    pub(in crate::proto::session) fn copies_mut(&mut self, lane: u64) -> Option<&mut CopyQueue> {
        if lane == 0 {
            return Some(&mut self.mp_mut().copies);
        }
        self.lanes.as_deref_mut()?.copies_mut(lane)
    }

    /// Copies are queued for lane `lane`.
    #[inline]
    pub(crate) fn copies_queued(&self, lane: u64) -> bool {
        self.copies(lane).is_some_and(|c| !c.is_empty())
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
    const AT_ONCE: Receipt = Receipt {
        delay: Duration::ZERO,
        peer_mad: Duration::from_millis(25),
        peer: None,
    };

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

    /// A stall from `start` on ends `lag` later.
    fn late_ack(o: &mut OutPipe, lag: Duration, start: Instant) {
        assert!(o.suspect(start, start));
        o.recover(false, start + lag);
    }

    /// A lag that expires leaves the newer, shorter one in force.
    #[test]
    fn a_shorter_ack_lag_outlives_a_longer_one() {
        let second = Duration::from_secs(1);
        let origin = Instant::now();
        // When the next stall starts, and the longest lag that still counts.
        for (start, longest) in [(18, Some(4)), (19, Some(3)), (23, Some(3)), (24, None)] {
            let mut o = pipe(origin);
            late_ack(&mut o, second * 4, origin + second * 6);
            late_ack(&mut o, second * 3, origin + second * 14);
            late_ack(&mut o, second, origin + second * 17);
            let start = origin + second * start;
            assert!(o.suspect(start, start));
            assert_eq!(o.ack_lag(), longest.map(|n| second * n));
        }
    }

    /// The lag belongs to the path on which it was seen.
    #[test]
    fn a_new_path_has_no_ack_lag() {
        let now = Instant::now();
        let mut o = pipe(now);
        late_ack(&mut o, MS * 3000, now);
        assert!(o.ack_lag().is_some());
        o.path_changed(MS * 100, now + MS * 3000);
        assert_eq!(o.ack_lag(), None);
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
            o.ping_written(0);
            o.batch_sent(0, 100, 1, Some(100), 0);
            o.mp_batch_sent(0, true, None, now, &[]);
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
            o.ping_written(0);
            o.batch_sent(0, 100, 1, Some(100), 0);
            o.mp_batch_sent(0, true, None, now, &[]);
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
            o.mp_batch_sent(0, true, None, now, &[]);
            assert_eq!(o.probe_settings().2, u, "an eliciting batch drew again");
            o.ping_written(0);
            o.mp_batch_sent(0, true, None, now, &[]);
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
        boot.ping_written(0);
        boot.mp_batch_sent(0, true, None, now, &[]);
        assert!(boot.probe_settings().3, "bootstrap after a PIPE_PING");
        let mut started = OutPipe::new(Framing::ByteStream, OutState::Active, MS * 100, now)
            .start_multipath(Detection::NONE, now);
        assert!(!started.probe_settings().3, "bootstrap starting multipath");
        started.ping_written(0);
        started.mp_batch_sent(0, true, None, now, &[]);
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
        o.mp_batch_sent(0, true, None, now, &[]);
        assert_eq!(o.probe_hold(|| MS * 100), MS * 300);
        o.ping_written(0);
        o.mp_batch_sent(0, true, None, now, &[]);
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
        o.mp_batch_sent(lane, true, None, now, &[]);
    }

    /// Acknowledges `pos` on `lane` as a `PIPE_ACK` entry does: the samples
    /// come from the cumulative point when it advances.
    fn ack(o: &mut OutPipe, lane: u64, pos: u64, now: Instant) -> Option<u64> {
        let (_, cum) = o.ack_lane(lane, pos, now);
        if let Some(c) = cum {
            o.mp_acked(c, AT_ONCE, false, |_| true, now);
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
        o.mark_batch(STREAM);
        o.batch_sent(0, end, 5, Some(32_000), 0);
        o.mp_batch_sent(0, true, None, now, &[]);
        o.record_prefixes(&records, Some(&ledger));
        o.release_idle();
        for (i, record) in records.iter().enumerate() {
            let at = now + MS * u32::try_from(i + 1).unwrap();
            let sample = o.sample_ack(record.end, AT_ONCE, true, false, |_| true, |_| true, at);
            assert_eq!(sample.arrived.is_some(), record.flags.eliciting);
            assert_eq!(o.in_flight(), end - record.end);
        }
        assert_eq!(o.est.rate(), 8_000_000);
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
        let sample = o.sample_ack(100, AT_ONCE, true, false, |_| true, |_| true, now + MS);
        assert_eq!(o.in_flight(), 0);
        assert!(sample.rtt.is_none() && sample.bottleneck.is_none());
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
        let entries = crate::proto::session::pipe_ack::SAMPLE_ENTRIES;
        let sample = |o: &mut OutPipe, pos, at| {
            assert_eq!(o.ack_lane(0, pos, at), (true, Some(pos)));
            o.sample_ack(pos, AT_ONCE, true, false, |_| true, |_| true, at)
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
        assert!(ack.rtt.is_none() && ack.bottleneck.is_none());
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
            let ack = o.sample_ack(
                pos,
                Receipt::new(MS * 5, MS * 25, None),
                true,
                false,
                |_| true,
                |_| true,
                at,
            );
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
            let s = cum.map(|c| o.mp_acked(c, AT_ONCE, false, |_| true, at));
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
        o.sample_ack(pos, AT_ONCE, true, false, |_| true, |_| true, at)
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
            o.mark_batch(STREAM);
            o.batch_sent(0, 2000, 2, Some(2000), 0);
            o.mp_batch_sent(0, true, None, now, &[]);
            o.record_prefixes(&records, None);
            o.opportunity_ended(true, false);
            let pos = o.sent() - 1000;
            let sample = o.sample_ack(pos, AT_ONCE, true, false, |_| true, |_| true, now + MS);
            // The first bytes of a new pipe are no bottleneck sample.
            assert_eq!(sample.bottleneck, (i > 0).then_some(2e6));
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
        assert!(
            ack.bottleneck.is_none(),
            "ACK delay belongs to the untimed tail"
        );
    }

    /// The rate sample of a second 1000-byte batch, sent after one write
    /// opportunity ended with `waiting` data, acknowledged 10 ms later, if the
    /// pipe was the bottleneck.
    fn sample_after_opportunity(waiting: bool) -> Option<f64> {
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
        single_ack(&mut o, 2000, now + MS * 20).bottleneck
    }

    #[test]
    fn an_opportunity_that_ends_while_data_waits_is_a_bottleneck_moment() {
        // Pending data makes the pipe the bottleneck regardless of why the turn ended.
        assert!(sample_after_opportunity(true).is_some());
        // With nothing more for the pipe it is application limited.
        assert!(sample_after_opportunity(false).is_none());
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
            single_ack(&mut o, pos, sent + MS * 10).bottleneck.is_none()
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
            marked(&mut o, len, STREAM, sent);
            pos += len;
            done = done.max(sent) + Duration::from_secs_f64(f64_of(len) / rate);
            acks.push((pos, done + rtt));
            if i == 0 {
                ack(&mut o, 0, pos, done + rtt);
                acks.clear();
            }
        }
        if suspect {
            assert!(o.suspect(t0 + rtt * 2, t0 + rtt * 2));
        }
        for (p, at) in acks {
            ack(&mut o, 0, p, at);
        }
        o.est().rate()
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
    fn sample_after_a_pause(len: u64, after: u64, held: u64, busy: bool) -> Option<f64> {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        // The minimum has stood for a second, so it outlasts the queue.
        let before = t0.checked_sub(ms(1000)).unwrap();
        let mut o = pipe(before);
        batch(&mut o, 0, 10, before);
        single_ack(&mut o, 10, before + ms(10));
        batch(&mut o, 0, 10, t0);
        single_ack(&mut o, 20, t0 + ms(10));
        o.est_mut().serve(20_000, t0 + ms(10));
        let burst = t0 + ms(20);
        for _ in 0..2 {
            o.marks.paced = true;
            batch(&mut o, 0, 1000, burst);
        }
        single_ack(&mut o, 1020, burst + ms(100));
        assert_eq!(o.est().rate(), 20_000);
        let sent = burst + ms(101);
        o.marks.paced = true;
        batch(&mut o, 0, len, sent);
        if busy {
            o.opportunity_ended(true, false);
        }
        let (pos, at) = (2020 + len, sent + ms(after + held));
        assert_eq!(o.ack_lane(0, pos, at), (true, Some(pos)));
        let sample = o.sample_ack(
            pos,
            Receipt::new(ms(held), MS * 25, None),
            true,
            false,
            |_| true,
            |_| true,
            at,
        );
        let est = o.est();
        assert_eq!((est.first_sent_time, est.delivered_time), (sent, at));
        sample.bottleneck
    }

    /// A queue that was there for less than half of the time a sample
    /// measures proves no rate below the one known.
    #[test]
    fn a_pause_lowers_no_rate() {
        assert_eq!(sample_after_a_pause(200, 50, 0, false), None);
        let slow = 1200.0 / 0.101;
        assert_eq!(sample_after_a_pause(200, 51, 0, false), Some(slow));
        // Nor does the time in which the peer held its acknowledgement.
        assert_eq!(sample_after_a_pause(200, 50, 25, false), None);
        // The pipe refused bytes meanwhile.
        assert_eq!(sample_after_a_pause(200, 50, 0, true), Some(slow));
        // Faster than the rate.
        let fast = 6000.0 / 0.101;
        assert_eq!(sample_after_a_pause(5000, 50, 0, false), Some(fast));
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
            marked(&mut o, 3000, STREAM, at);
            pos += 3000;
            ack(&mut o, 0, pos, at + MS * 50);
            at += MS * 100;
        }
        let before = o.est().rate();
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
            let r = o.est().rate();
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
        o.mp_batch_sent(0, false, None, t0, &[]);
        assert_eq!((o.queued(), o.reported_unsent()), (50_000, None));
        batch(&mut o, 1, 1000, t0);
        let b = o.oldest_eliciting_batch().expect("the batch on lane 1");
        assert_eq!(b.unsent_ahead, 50_000);
        o.written(0, 20_000);
        assert_eq!(o.queued(), 31_000);
        o.set_lane_unsent(1, Some(400), t0);
        assert_eq!((o.queued(), o.reported_unsent()), (31_400, Some(400)));
        o.written(1, 1000);
        o.written(0, 30_000);
        assert_eq!(o.queued(), 400);
    }

    /// What the next acknowledgement waits for is the rest of the oldest write
    /// up to its first ack-eliciting record.
    #[test]
    fn the_next_acknowledgement_waits_for_the_first_record() {
        let t0 = Instant::now();
        let mad = MS * 25;
        let mut o = pipe(t0);
        let feed = |o: &mut OutPipe, pos: u64, now: Instant| {
            let receipt = Receipt::new(Duration::ZERO, mad, None);
            o.mp_acked(pos, receipt, false, |_| true, now);
        };
        batch(&mut o, 0, 2000, t0);
        assert_eq!(o.next_ack_bytes(), 2000);
        feed(&mut o, 2000, t0 + MS * 10);
        assert_eq!(o.next_ack_bytes(), 0);
        let t1 = t0 + MS * 1000;
        o.batch_sent(0, 16_000, 2, Some(16_000), 0);
        o.mp_batch_sent(0, true, None, t1, &[]);
        let records = [4000, 16_000].map(|end| {
            let mut record = RecordWrite::default();
            record.end = end;
            record.flags.eliciting = true;
            record
        });
        o.record_prefixes(&records, None);
        assert_eq!(o.next_ack_bytes(), 4000);
        o.show_pace(16_000, MS * 90);
        assert_eq!(o.proven_cost(mad, t1), o.est.pto(mad) + MS * 90 / 4);
        feed(&mut o, 6000, t1 + MS * 40);
        assert_eq!(o.next_ack_bytes(), 12_000);
        assert_eq!(o.mp().arrived_at, t1 + MS * 40);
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
            out.delivery_proof_at(old_ack, out.stall_cost(mad, old_ack))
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
            out.delivery_proof_at(same_lane, out.stall_cost(mad, same_lane))
                .is_none()
        );
        let both_lanes = old_ack + MS * 20;
        assert_eq!(ack(&mut out, 1, 123, both_lanes), Some(300));
        let cost = out.stall_cost(mad, same_lane);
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

    /// Bytes acknowledged on lane 2 behind a hole on lane 1 are left out of the
    /// limiter's bytes in flight at once.
    #[test]
    fn held_bytes_leave_the_limiters_flight() {
        let t0 = Instant::now();
        let mut o = pipe(t0);
        batch(&mut o, 0, 100, t0);
        assert_eq!(ack(&mut o, 0, 100, t0), Some(100));
        for n in [1, 2] {
            assert_eq!(o.request_lane(), n);
            assert!(o.lane_attached(n, Framing::ByteStream));
            o.lanes_mut().unwrap().wrote_first(n, 23);
            assert_eq!(ack(&mut o, n, 23, t0), None);
        }
        // Send order 100..10100 on lane 1, 10100..20100 on lane 2.
        batch(&mut o, 1, 10_000, t0);
        batch(&mut o, 2, 10_000, t0);
        assert_eq!(o.limiter_in_flight(), 20_000);
        assert_eq!(ack(&mut o, 2, 23 + 10_000, t0 + MS * 10), None);
        assert_eq!((o.held_bytes(), o.limiter_in_flight()), (10_000, 10_000));
        // Lane 1 repaired in steps.
        assert_eq!(ack(&mut o, 1, 23 + 5_000, t0 + MS * 12), Some(5_100));
        assert_eq!((o.held_bytes(), o.limiter_in_flight()), (10_000, 5_000));
        assert_eq!(ack(&mut o, 1, 23 + 10_000, t0 + MS * 15), Some(20_100));
        assert_eq!((o.held_bytes(), o.limiter_in_flight()), (0, 0));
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
            o.limit(t0);
            o.est_mut().set_base(base, t0);
            batch(&mut o, 0, 10_000, t0);
            let p = Params {
                budget: MS * 5,
                threshold: 64 << 10,
                max_ack_delay: MS * 25,
                chunk: 16 << 10,
            };
            let feed = |o: &mut OutPipe, pos: u64, now: Instant| {
                let sample = o.mp_acked(pos, AT_ONCE, false, |_| true, now).sample;
                let ev = AckEvent {
                    sample: &sample,
                    acked: o.acked(),
                    sent: o.eliciting_end(),
                    in_flight: o.limiter_in_flight(),
                    others_probe: false,
                };
                let (limiter, est) = o.limiter_parts().unwrap();
                limiter.on_ack(now, &ev, est, &p);
            };
            o.limiter_parts().unwrap().0.cruise(t0);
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
    /// of the path and leave `R_p` alone, behind a single write of stream data
    /// too.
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
            let peak = o.est().rate();
            assert_eq!(peak, CHUNK * 4000);
            // Chunks acknowledged within one clock tick end round trips, but
            // give no sample and take no time: the peak stays.
            for _ in 0..12 {
                marked(&mut o, CHUNK, STREAM, t);
                o.opportunity_ended(true, false);
                let end = o.sent();
                ack(&mut o, 0, end, t);
            }
            assert_eq!(o.est().rate(), peak);
            (o, peak, t)
        };

        let (mut o, peak, t) = held();
        for len in [23, 20] {
            marked(&mut o, len, Marks::default(), t);
            o.opportunity_ended(true, false);
        }
        let end = o.sent();
        ack(&mut o, 0, end, t + delay);
        assert_eq!(o.est().rate(), peak, "control alone");

        let (mut o, peak, t) = held();
        marked(&mut o, CHUNK, STREAM, t);
        o.opportunity_ended(true, false);
        marked(&mut o, 23, Marks::default(), t);
        o.opportunity_ended(true, false);
        let end = o.sent();
        ack(&mut o, 0, end, t + delay);
        assert_eq!(o.est().rate(), peak, "control behind data");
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
            o.mp_batch_sent(0, false, None, now, &[]);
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
        o.mp_batch_sent(0, false, None, now, &[]);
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
                held: false,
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
                held: false,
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
