/// What a host-contract fixture reads of a running direction.
#[cfg(feature = "tokio")]
pub use crate::driver::splice::SpliceFixtureView;

pub use crate::driver::resources::{Resources, Tables, resources, take_write_call_bytes};

#[cfg(feature = "tokio")]
pub use crate::driver::controller::{DomainView as ControllerDomainView, PermitProbe};

#[cfg(feature = "tokio")]
pub use crate::driver::events::HealthObserver;

#[cfg(feature = "tokio")]
pub use crate::driver::tokio::{
    driver_work, hold_join_feedback, hold_member_rtt, idle_layout, inbound_silence_deadline,
    peer_join_claimed, prove_replacement_stability, publish_session_baseline_rtt,
    stale_session_wake, transport_failure, update_session_rtt,
};

#[cfg(feature = "tokio")]
pub use crate::driver::capacity_change::controller_attempt;
#[cfg(feature = "tokio")]
pub use crate::driver::tokio::JoinFeedbackHold;

/// Seeds a pending recovery cadence for the scripted candidate.
#[cfg(feature = "tokio")]
pub fn advance_recovery(cache: &crate::control::CarrierCache, key: &str, kind: crate::CarrierKind) {
    cache.fixture_advance_recovery(key, kind);
}

/// The waits a key's recovery sequence drew since its last reset.
#[cfg(feature = "tokio")]
#[must_use]
pub fn recovery_advances(
    cache: &crate::control::CarrierCache,
    key: &str,
    kind: crate::CarrierKind,
) -> u64 {
    cache.fixture_recovery_advances(key, kind)
}

/// Candidate order used for opening a connection.
#[cfg(feature = "tokio")]
#[must_use]
pub fn controller_ranking(
    controller: &crate::control::SessionController,
) -> Vec<crate::CandidateId> {
    controller.fixture_ranking()
}
#[cfg(feature = "tokio")]
pub use crate::proto::session::DriverWork;

/// The stagger between starts within a controller's directional race.
#[cfg(feature = "tokio")]
pub const CONTROLLER_RACE_STAGGER: std::time::Duration =
    crate::driver::controller::CONTROLLER_STAGGER;

/// A new owner entry in the controller's domain queue that takes
/// permits like the controller's own work.
#[cfg(feature = "tokio")]
#[must_use]
pub fn controller_permits(controller: &crate::control::SessionController) -> PermitProbe {
    controller.fixture_permits()
}

/// The controller domain's resolved limits, queue length and charged permits.
#[cfg(feature = "tokio")]
#[must_use]
pub fn controller_domain(controller: &crate::control::SessionController) -> ControllerDomainView {
    controller.fixture_domain()
}

#[cfg(feature = "tokio")]
pub use crate::driver::controller::FixtureHold;

/// Holds the controller's next takeover after its provisional domain
/// admission and before its commit; the call blocks its thread there
/// until the returned hold is released.
#[cfg(feature = "tokio")]
#[must_use]
pub fn hold_takeover(
    controller: &crate::control::SessionController,
) -> std::sync::Arc<FixtureHold> {
    controller.fixture_hold_takeover()
}

/// Holds (`true`) or releases every grant of the controller's domain.
#[cfg(feature = "tokio")]
pub fn hold_controller_grants(controller: &crate::control::SessionController, held: bool) {
    controller.fixture_hold_grants(held);
}

/// The session owner's current controller binding: generation and target revision.
#[cfg(feature = "tokio")]
#[must_use]
pub fn controller_binding(session: &crate::Session) -> Option<(u64, u64)> {
    session.fixture_controller_binding()
}

/// Recovery demands pinning one cache key.
#[cfg(feature = "tokio")]
#[must_use]
pub fn recovery_demands(
    cache: &crate::control::CarrierCache,
    key: &str,
    kind: crate::CarrierKind,
    variant: &str,
) -> usize {
    cache.fixture_recovery_demands(key, kind, variant)
}

/// Subscribes to completed session owner turns, including dropped datagrams.
#[cfg(feature = "tokio")]
#[must_use]
pub fn session_revisions(session: &crate::Session) -> tokio::sync::watch::Receiver<()> {
    session.revisions()
}

/// Sets the borrow slot limit before the first read lease on a fixture session.
#[cfg(feature = "tokio")]
#[must_use]
pub fn limit_read_leases(session: &crate::Session, slots: usize) -> bool {
    session.test_read_loan_slots(slots)
}

/// Schedules an owned receive root with a controlled expiry for splice fixtures.
#[cfg(all(feature = "tokio", not(loom)))]
pub fn splice_receive_datagram(
    session: &crate::Session,
    stream: u64,
    context: u64,
    data: crate::Chunk,
    expires: Option<std::time::Instant>,
) -> bool {
    session.fixture_splice_receive_datagram(stream, context, data, expires)
}

/// Observes the receive queue, its root capacity, expiry, and the roots
/// a splice took, for splice fixtures.
#[cfg(all(feature = "tokio", not(loom)))]
#[must_use]
pub fn splice_receive_state(
    session: &crate::Session,
    stream: u64,
) -> Option<crate::proto::session::SpliceReceiveState> {
    session.fixture_splice_receive_state(stream)
}

/// The listener's slots in use.
#[cfg(feature = "tokio")]
#[must_use]
pub fn listener_slots(listener: &crate::Listener) -> usize {
    listener.slots()
}

/// Subscribes to committed listener counts.
#[cfg(feature = "tokio")]
#[must_use]
pub fn listener_revisions(listener: &crate::Listener) -> tokio::sync::watch::Receiver<()> {
    listener.revisions()
}

/// Reads the queued packet count and next sequence at a fixture barrier.
#[must_use]
pub fn datagram_send_state(core: &crate::proto::session::SessionCore) -> (usize, u64) {
    crate::proto::session::datagram_send_state(core)
}

/// Accounts original bytes for a fixture with an existing replica budget.
pub fn datagram_replica_credit(core: &mut crate::proto::session::SessionCore, bytes: u64) {
    crate::proto::session::datagram_replica_credit(core, bytes);
}

/// Reads the copy budget's admission window at the core's current time:
/// the original and charged extra payload bytes that count, and the room
/// for the next extra.
#[must_use]
pub fn datagram_replica_balance(core: &crate::proto::session::SessionCore) -> (u64, u64, u64) {
    core.replica_balance()
}

/// Feeds a peer `DATAGRAM_ACK` to the core's datagram timing owner at
/// `now`, as its receipt in a record does.
pub fn deliver_datagram_ack(
    core: &mut crate::proto::session::SessionCore,
    ack: crate::proto::frame::DatagramAck<'_>,
    now: std::time::Instant,
) {
    crate::proto::session::deliver_datagram_ack(core, ack, now);
}

/// Injects accepted path samples into the production estimators.
pub fn sample_scheduler_path(
    core: &mut crate::proto::session::SessionCore,
    pipe: crate::PipeId,
    rtt: Option<std::time::Duration>,
    rate: Option<u64>,
) {
    core.sample_fixture_path(pipe, rtt, rate);
}

/// The delivery rate the scheduler estimates for a pipe.
#[must_use]
pub fn delivery_rate(
    core: &crate::proto::session::SessionCore,
    pipe: crate::PipeId,
) -> Option<u64> {
    core.fixture_delivery_rate(pipe)
}

/// Reads the scheduler's effective weights for the fixture's active tier.
#[must_use]
pub fn scheduler_rate_weights(
    core: &crate::proto::session::SessionCore,
    key: crate::proto::session::StreamKey,
) -> Vec<(crate::PipeId, f64)> {
    core.fixture_rate_weights(key)
}

/// Outbound-stall replay probes on a detached core: the scripted path
/// estimates, probe requests, ACK positions and the readings a replay
/// asserts, each applied through the owner that handles the real input.
pub mod replay {
    use std::time::{Duration, Instant};

    use crate::PipeId;
    use crate::proto::session::{SessionCore, StreamKey};

    /// Pins the pipe's SRTT and RTTVAR, its ETA and the deviation of its
    /// confirmation allowance (`None` keeps the previous one, else RTTVAR).
    pub fn set_estimates(
        core: &mut SessionCore,
        pipe: PipeId,
        (srtt, rttvar, eta): (Duration, Duration, Duration),
        deviation: Option<Duration>,
    ) {
        core.fixture_replay_estimates(pipe, srtt, rttvar, eta, deviation);
    }

    /// The pipe showed that the bytes its next acknowledgement waits for
    /// take `time`.
    pub fn show_pace(core: &mut SessionCore, pipe: PipeId, time: Duration) {
        core.fixture_show_pace(pipe, time);
    }

    /// Owes a `PIPE_PING` on the pipe from `now`.
    pub fn want_ping(core: &mut SessionCore, pipe: PipeId, now: Instant) {
        core.fixture_want_ping(pipe, now);
    }

    /// Withdraws an owed probation probe; one that suspicion asked
    /// for stays (the replay suppresses periodic probes).
    pub fn drop_probation_ping(core: &mut SessionCore, pipe: PipeId) {
        core.fixture_drop_probation_ping(pipe);
    }

    /// Runs `hand_off` outside the `PIPE_PING` limits: a scripted
    /// control record neither waits for nor spends the probe slots.
    pub fn outside_ping_limits<T>(
        core: &mut SessionCore,
        hand_off: impl FnOnce(&mut SessionCore) -> T,
    ) -> T {
        core.fixture_outside_ping_limits(hand_off)
    }

    /// The outbound position handed to the carrier.
    #[must_use]
    pub fn sent(core: &SessionCore, pipe: PipeId) -> Option<u64> {
        core.fixture_sent(pipe)
    }

    /// Applies a lane-0 `PIPE_ACK` of `pos` that arrived on `pipe`.
    pub fn ack(core: &mut SessionCore, pipe: PipeId, pos: u64, now: Instant) {
        core.fixture_ack(pipe, pos, now);
    }

    /// The latest copy of a stream's data: its pipe, the stream range and
    /// the pipe position at its end.
    #[must_use]
    pub fn last_copy(core: &SessionCore, key: StreamKey) -> Option<(PipeId, u64, u64, u64)> {
        core.fixture_last_copy(key)
    }

    /// Whether the pipe holds current delivery evidence at `now`.
    #[must_use]
    pub fn delivery_fresh(core: &SessionCore, pipe: PipeId, now: Instant) -> bool {
        core.fixture_delivery_fresh(pipe, now)
    }

    /// The peer's maximum ACK delay as the stall detector applies it.
    #[must_use]
    pub fn peer_max_ack_delay(core: &SessionCore) -> Duration {
        core.fixture_peer_max_ack_delay()
    }

    /// The encoded preamble ahead of a stream's application bytes.
    #[must_use]
    pub fn preamble_len(core: &SessionCore, key: StreamKey) -> usize {
        core.fixture_preamble_len(key)
    }

    /// Moves the session clock to `now` without running its deadlines.
    pub fn tick(core: &mut SessionCore, now: Instant) {
        core.fixture_tick(now);
    }
}

/// Uses the supplied sample for a synchronous retry observation.
pub fn with_backoff_jitter<T>(sample: f64, observe: impl FnOnce() -> T) -> (T, u64) {
    crate::backoff::with_fixture_sample(sample, observe)
}

/// Builds one cache observation from a committed carrier failure.
#[must_use]
pub fn carrier_failure_observation(
    at: std::time::Instant,
    report: crate::adapter::CarrierFailureReport,
) -> crate::control::CarrierObservation {
    let retry_at = report.retry_after.and_then(|delay| at.checked_add(delay));
    crate::control::CarrierObservation {
        at: Some(at),
        physical_failure: Some(std::sync::Arc::new(crate::CarrierFailureEvent {
            report,
            at,
            retry_at,
        })),
        ..crate::control::CarrierObservation::default()
    }
}

#[cfg(feature = "tokio")]
pub use crate::driver::accounting::probe::AccountingProbe;

#[cfg(feature = "tokio")]
pub use crate::driver::carrier_stats::probe::CarrierSampleProbe;

/// Reads the same reliable setup cut from a directly driven core.
#[must_use]
pub fn core_reliable_setup_end(
    core: &crate::proto::session::SessionCore,
    pipes: &[crate::PipeId],
) -> Option<Vec<u64>> {
    core.reliable_setup_end(pipes)
}

/// The carrier contract every adapter's carriers keep, as a suite an
/// adapter runs on pairs of its carriers (tokio driver).
#[cfg(feature = "tokio")]
pub use crate::driver::conformance::{
    pattern_byte as carrier_conformance_byte, run as carrier_conformance,
};

/// A byte-stream carrier's halves as Sealed records (tokio driver).
#[cfg(feature = "tokio")]
pub use crate::driver::sealed::{
    SealedReadHalf, SealedWriteHalf, sealed_halves as tokio_sealed_halves,
};

/// A byte-stream carrier's halves as Sealed records (std driver).
#[cfg(feature = "blocking")]
pub use crate::driver::blocking::sealed_halves as blocking_sealed_halves;

/// The packet stream's capsule decoder run over a byte string, for the fuzz
/// targets.
#[cfg(feature = "tokio")]
pub use crate::proto::capsule::{CapsuleRun, decode_run as decode_capsules};

/// Incremental live heap of an idle attachment, worker registration and split adoption.
#[cfg(feature = "tokio")]
pub fn attachment_footprint(sample: impl Fn() -> i64) -> [i64; 3] {
    crate::driver::attachment_footprint(sample)
}

#[cfg(feature = "tokio")]
pub use crate::driver::tokio::{
    abort_all_pipes, expire_blocked_datagram, fire_session_timers, fixture_pipe_writability,
    inject_stall_evidence, measure_session_polls, record_ack_delivery, reliable_setup_end,
    seed_datagram_sequence, tap_datagram_channel,
};

/// Pipe observations without triggering a carrier refresh.
#[cfg(feature = "tokio")]
#[must_use]
pub fn pipe_signals(session: &crate::Session) -> Vec<crate::PipeStats> {
    session.pipe_signals()
}

/// Keep trimming on the thread whose allocations are being measured.
#[must_use]
pub fn manual_receive_trim() -> impl Drop {
    crate::proto::receive::manual_trim()
}

/// Reclaim idle receive buffers synchronously for lifecycle measurements.
pub fn reclaim_read_buffers() {
    crate::proto::receive::reclaim_idle();
}

/// Backing capacity in the process-wide idle receive pool.
#[must_use]
pub fn read_pool_idle_bytes() -> usize {
    crate::proto::receive::idle_bytes()
}

/// The process-wide receive allocator: the idle backing it retains at
/// most, the read block of an idle byte-stream reader, and its size
/// classes in ascending order.
#[must_use]
pub fn receive_allocator() -> (usize, usize, Vec<usize>) {
    let (idle_limit, classes) = crate::proto::receive::allocator();
    (idle_limit, crate::driver::IDLE_READ, classes)
}

/// Sets a fixture core's read-lease budget (loaned root bytes and live
/// lease slots) before its first lease.
#[must_use]
pub fn limit_core_read_leases(
    core: &mut crate::proto::session::SessionCore,
    bytes: usize,
    slots: usize,
) -> bool {
    core.test_read_loan_limits(bytes, slots)
}

/// A core's read-lease limits and what its live leases hold: (root
/// bytes, slots) each.
#[must_use]
pub fn core_read_leases(
    core: &crate::proto::session::SessionCore,
) -> ((usize, usize), (usize, usize)) {
    core.read_loan_state()
}

/// How often an outbound pipe of `session` became suspect, a DRAINING
/// one included, whose public state stays DRAINING and so reports no
/// `PipeSuspect` (tokio driver).
#[cfg(feature = "tokio")]
#[must_use]
pub fn suspects(session: &crate::Session) -> u64 {
    session.suspects()
}

/// The Lane Keys in the process's lane routing table (tokio driver).
#[cfg(feature = "tokio")]
#[must_use]
pub fn lane_keys() -> Vec<[u8; 16]> {
    crate::driver::lanes::registered()
}
