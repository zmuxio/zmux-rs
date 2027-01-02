//! An attachment: one pipe ID with up to one pipe in each direction, and
//! its multipath part (fate group, join and failure state, the
//! `PIPE_ABANDON` exchange, the tier settings).

use std::time::{Duration, Instant};

use super::{InPipe, InState, OutPipe, OutState, PipeHalf, TierState};
use crate::proto::TransportErrorCode as T;
use crate::proto::session::health::HealthTracker;
use crate::proto::session::measure::{ArrivalWindow, LeastRtt, quiet_before};
use crate::proto::session::reading::Reading;

/// What a pipe held when the session retired it, for the handles that
/// outlive it: its options and how it ended.
pub(crate) type FinalPipe = std::sync::Arc<std::sync::OnceLock<crate::proto::session::PipeFinal>>;

/// The settling of the local hold of an attachment
/// ([`SessionCore::hold_settled`](crate::proto::session::SessionCore::hold_settled)).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct HoldSettle {
    /// How many times this end entered the hold.
    pub(crate) generation: u64,
    /// The `PIPE_STATUS` sequence number that carries the current hold; 0:
    /// the join's Hello.
    pub(crate) status_seq: u64,
    /// The peer applied the hold.
    pub(crate) peer_applied: bool,
    /// The hold settled.
    pub(crate) settled: bool,
}

/// The attachment another one replaces, in the space of a `u64`.
#[derive(Debug, Clone, Copy)]
struct Replaces(Option<std::num::NonZeroU64>);

impl Replaces {
    const NONE: Self = Self(None);

    fn of(id: u64) -> Self {
        Self(std::num::NonZeroU64::new(id + 1))
    }

    fn get(self) -> Option<u64> {
        self.0.map(|id| id.get() - 1)
    }
}

/// An attachment: one pipe ID with up to one pipe in each direction.
#[derive(Debug)]
pub(crate) struct Attachment {
    id: u64,
    joiner_local: bool,
    inp: Option<InPipe>,
    out: Option<OutPipe>,
    /// The multipath part, allocated for the attachments of a multipath
    /// session (and on the first write to it otherwise).
    mp: Option<Box<AttMp>>,
    /// The carrier's kind ([`SessionCore::set_pipe_carrier`]).
    ///
    /// [`SessionCore::set_pipe_carrier`]: crate::proto::session::SessionCore::set_pipe_carrier
    carrier: Option<crate::proto::session::CarrierKind>,
    /// The carrier reports its own failure (`PipeIo::with_reports_failure`).
    carrier_reports_failure: bool,
    /// The carrier's write overhead
    /// ([`SessionCore::set_pipe_write_overhead`]).
    ///
    /// [`SessionCore::set_pipe_write_overhead`]: crate::proto::session::SessionCore::set_pipe_write_overhead
    write_overhead: u16,
    /// The carrier's loss was read at least once on this path.
    loss_known: bool,
    /// What its use showed. A pipe that carried nothing has none.
    usage: Option<Box<Usage>>,
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    watch: Option<Box<CarrierWatch>>,
}

/// What statistics and the sampling of carriers need of the past of a pipe:
/// the first reader gets it too, so it is kept from the first use on.
#[derive(Debug, Default)]
struct Usage {
    /// When a traffic frame last went each way.
    traffic_out: Option<Instant>,
    traffic_in: Option<Instant>,
    /// How often its carrier took another path, and when last.
    path_generation: u64,
    path_changed_at: Option<Instant>,
    /// The round trip of the path without queueing.
    least_rtt: LeastRtt,
    /// How fast records arrive on the present path.
    arrival: ArrivalWindow,
    /// Payload of the datagrams sent and received on it, copies included.
    datagram_bytes: [u64; 2],
}

/// Peer evidence can only advance a pending local join. Retirement and
/// public statistics use this decision even if a late ACK advanced counters.
#[derive(Debug, Clone, Copy)]
enum PeerAttachment {
    Pending(Option<crate::proto::session::JoinDeadline>),
    Attached,
    Ended,
}

/// The counter samples of the physical carrier of a pipe, for its loss and
/// the one in the session's reports.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[derive(Debug)]
pub(crate) struct CarrierCounters {
    pub(crate) cache: std::sync::Weak<crate::driver::carrier_stats::Cache>,
    /// The carrier's identity in its samples.
    pub(crate) carrier: super::super::CarrierConnId,
    /// The cache's publication number when its sample was last compared.
    pub(crate) examined: Option<u32>,
    /// The cache's publication number when its loss was last looked at.
    pub(crate) noticed: u32,
    /// The next sample is taken no earlier.
    pub(crate) sample_due: Instant,
    /// When a pipe with traffic samples again.
    pub(crate) turn: Option<Instant>,
    /// The last turn, and whether data was under way then.
    pub(crate) turned: Option<Instant>,
    pub(crate) open: bool,
}

/// What the session follows of the physical carrier of a pipe.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[derive(Debug, Default)]
struct CarrierWatch {
    /// The connection that the carrier names as its own.
    connection: Option<super::super::CarrierConnId>,
    /// A carrier that can move to another network path, and how many of its
    /// moves the session followed.
    route: Option<(std::sync::Arc<crate::driver::carrier_stats::Cache>, u32)>,
    counters: Option<CarrierCounters>,
}

/// The multipath part of an attachment: its fate group, join and failure
/// state, the `PIPE_ABANDON` exchange and the tier settings.
#[derive(Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent state flags, not a mode that an enum would encode"
)]
struct AttMp {
    // Keep the control and minimum dispatch storage until retirement.
    funding: Option<crate::proto::memory::Reservation>,
    /// Only explicit capacity assignments need more than the creation sequence.
    member: Option<Box<super::super::capacity::MemberBinding>>,
    accounting: Option<std::sync::Arc<crate::proto::session::accounting::Ledger>>,
    health: HealthTracker,
    fate_group: u64,
    replica_domain: Option<std::num::NonZeroU64>,
    /// A peer ID used without attachment state (refused join, or abandoned
    /// before it was seen): only its `PIPE_ABANDON` is kept, while the ID is
    /// in the replay window.
    unattached: bool,
    /// The join was confirmed: the acceptor attached it. Always true for
    /// attachments the peer joined.
    joined: bool,
    peer: PeerAttachment,
    /// The attachment failed (or was refused).
    failed: bool,
    /// Creation order, for "oldest".
    seq: u64,
    /// The record mode, fixed by its handshake.
    mode: Option<crate::proto::seal::RecordMode>,
    /// The Group of the join's key share, once the join has chosen it.
    key_group: Option<u64>,
    /// The refusal round our join was allowed to start in.
    join_round: u32,
    /// Our join was confirmed in that same round.
    join_kept: bool,
    /// The code of the local `PIPE_ABANDON`, once decided.
    abandon_code: Option<u64>,
    /// `PIPE_ABANDON` to (re)send.
    abandon_pending: bool,
    /// A graceful removal of our own outbound pipe puts `PIPE_ABANDON` on
    /// that pipe.
    abandon_on_self: bool,
    /// The local `PIPE_ABANDON` was written at least once.
    abandon_sent: bool,
    abandon_acked: bool,
    /// The peer's `PIPE_ABANDON` code.
    abandon_received: Option<u64>,
    /// Unilateral retirement deadline.
    retire_at: Option<Instant>,
    /// The attachment this one takes the place of once the peer uses it.
    replaces: Replaces,
    /// The attachment that took its place.
    replaced_by: Option<u64>,
    /// An inbound-only pipe missed a probe interval, and since when records
    /// arrive on another one.
    isolated: Option<Instant>,
    /// Priority, standby and weight.
    tier: TierState,
    /// The settling of the local hold.
    hold_settle: HoldSettle,
    /// Why it failed, once it did.
    failure: Option<crate::proto::session::PipeFailure>,
    /// The options of a pipe the application added (its fields that the
    /// tier state does not hold: label, fate group, detection settings).
    options: Option<Box<crate::proto::session::PipeOptions>>,
    /// Where the options and the end go when the attachment is retired, once
    /// a handle asked for it ([`SessionCore::pipe_final`]).
    ///
    /// [`SessionCore::pipe_final`]: crate::proto::session::SessionCore::pipe_final
    final_pipe: Option<FinalPipe>,
    /// The host's value of the admission that accepted the carrier
    /// ([`SessionCore::set_pipe_admitted`]).
    ///
    /// [`SessionCore::set_pipe_admitted`]: crate::proto::session::SessionCore::set_pipe_admitted
    admitted: Option<crate::proto::admission::AdmittedValue>,
    /// The host's label of the transform the carrier runs.
    variant: Option<std::sync::Arc<str>>,
}

impl AttMp {
    const fn new(fate_group: u64, seq: u64) -> Self {
        Self {
            funding: None,
            member: None,
            accounting: None,
            health: HealthTracker::new(),
            fate_group,
            replica_domain: None,
            unattached: false,
            joined: false,
            peer: PeerAttachment::Attached,
            failed: false,
            seq,
            mode: None,
            key_group: None,
            join_round: 0,
            join_kept: false,
            abandon_code: None,
            abandon_pending: false,
            abandon_on_self: false,
            abandon_sent: false,
            abandon_acked: false,
            abandon_received: None,
            retire_at: None,
            replaces: Replaces::NONE,
            replaced_by: None,
            isolated: None,
            tier: TierState::new(),
            hold_settle: HoldSettle {
                generation: 0,
                status_seq: 0,
                peer_applied: false,
                settled: false,
            },
            failure: None,
            options: None,
            final_pipe: None,
            admitted: None,
            variant: None,
        }
    }
}

/// What an attachment without a multipath part reads.
static NO_ATT_MP: AttMp = AttMp::new(0, 0);

impl Attachment {
    pub(in crate::proto::session) fn member(
        &self,
    ) -> Option<&super::super::capacity::MemberBinding> {
        self.mp().member.as_deref()
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(in crate::proto::session) fn bind_member(
        &mut self,
        member: super::super::capacity::MemberBinding,
    ) {
        self.mp_mut().member = Some(Box::new(member));
    }

    pub(in crate::proto::session) fn accounting(
        &self,
    ) -> Option<&std::sync::Arc<crate::proto::session::accounting::Ledger>> {
        self.mp().accounting.as_ref()
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(in crate::proto::session) fn set_accounting(
        &mut self,
        ledger: std::sync::Arc<crate::proto::session::accounting::Ledger>,
    ) {
        self.mp_mut().accounting = Some(ledger);
    }

    pub(in crate::proto::session) fn health(&self) -> Option<&HealthTracker> {
        self.mp.as_deref().map(|mp| &mp.health)
    }

    pub(in crate::proto::session) fn health_mut(&mut self) -> Option<&mut HealthTracker> {
        self.mp.as_deref_mut().map(|mp| &mut mp.health)
    }

    /// An attachment of a multipath session.
    pub(crate) fn new(id: u64, joiner_local: bool, fate_group: u64, seq: u64) -> Self {
        Self {
            id,
            joiner_local,
            inp: None,
            out: None,
            mp: Some(Box::new(AttMp {
                peer: if id != 0 && joiner_local {
                    PeerAttachment::Pending(None)
                } else {
                    PeerAttachment::Attached
                },
                ..AttMp::new(fate_group, seq)
            })),
            carrier: None,
            carrier_reports_failure: false,
            write_overhead: 0,
            loss_known: false,
            usage: None,
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            watch: None,
        }
    }

    /// An attachment the peer joined: its join is confirmed by being
    /// attached.
    pub(crate) fn accepted(id: u64, fate_group: u64, seq: u64) -> Self {
        let mut a = Self::new(id, false, fate_group, seq);
        a.mp_mut().joined = true;
        a
    }

    /// A peer-parity ID used without attachment state, with our
    /// `PIPE_ABANDON` (`code`) for it pending and the peer's, when it sent
    /// one.
    pub(crate) fn unattached_id(id: u64, seq: u64, code: u64, received: Option<u64>) -> Self {
        let mut a = Self::new(id, false, 0, seq);
        let m = a.mp_mut();
        m.unattached = true;
        m.failed = true;
        m.abandon_code = Some(code);
        m.abandon_pending = true;
        m.abandon_received = received;
        a
    }

    /// A traffic frame was sent or received on it.
    pub(crate) fn note_traffic(&mut self, half: PipeHalf, now: Instant) {
        let usage = self.usage.get_or_insert_default();
        *match half {
            PipeHalf::Outbound => &mut usage.traffic_out,
            PipeHalf::Inbound => &mut usage.traffic_in,
        } = Some(now);
    }

    /// When a traffic frame last went either way.
    pub(crate) fn traffic_at(&self) -> Option<Instant> {
        let usage = self.usage.as_deref()?;
        usage.traffic_out.max(usage.traffic_in)
    }

    /// How often its carrier took another path.
    pub(crate) fn path_generation(&self) -> u64 {
        self.usage.as_deref().map_or(0, |u| u.path_generation)
    }

    /// Since when its carrier is on the present path, unless on its first.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn path_changed_at(&self) -> Option<Instant> {
        self.usage.as_deref()?.path_changed_at
    }

    pub(crate) fn loss_known(&self) -> bool {
        self.loss_known
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn note_loss(&mut self) {
        self.loss_known = true;
    }

    /// Its carrier took another path.
    pub(crate) fn next_path(&mut self, now: Instant) {
        self.loss_known = false;
        let usage = self.usage.get_or_insert_default();
        usage.path_generation += 1;
        usage.path_changed_at = Some(now);
        usage.least_rtt = LeastRtt::default();
        usage.arrival = ArrivalWindow::default();
    }

    /// A round trip that a `PIPE_ACK` gave. `alone`: nothing of this end was
    /// under way with what it timed.
    pub(crate) fn acked_rtt(&mut self, rtt: Duration, sent: Instant, alone: bool, now: Instant) {
        let usage = self.usage.get_or_insert_default();
        let unqueued = alone && quiet_before(usage.traffic_in, sent, rtt);
        usage.least_rtt.observe(rtt, now, unqueued);
    }

    /// A round trip that a `QX_PING` gave.
    pub(crate) fn pinged_rtt(&mut self, rtt: Duration, sent: Instant, now: Instant) {
        let traffic = self.usage.as_deref().and_then(|u| u.traffic_out);
        let alone = quiet_before(traffic, sent, rtt);
        self.acked_rtt(rtt, sent, alone, now);
    }

    /// The round trip of the path without queueing.
    ///
    /// The limiter's reference covers what it paces by, so a queue that it
    /// cannot attribute, such as that of the peer's own data, raises it. It
    /// confirms the least round trip, also under load, but never replaces it by
    /// a larger one.
    pub(crate) fn base_rtt(&self, now: Instant) -> Reading<Duration> {
        let usage = self.usage.as_deref();
        let least = usage.map(|u| u.least_rtt.reading(now)).unwrap_or_default();
        let Some((est, (base, valid))) = self
            .out()
            .and_then(|o| Some((o.est(), o.est().base_reading()?)))
        else {
            return least;
        };
        let read = |rtt| Reading::new(rtt, valid.at, valid.expires, Duration::ZERO, now);
        let (Some(known), Some(until)) = (least.last(), least.valid_until()) else {
            return read(base);
        };
        if base <= known && (valid.holds(now) || until < valid.expires) {
            return read(base);
        }
        let agrees = base <= known.saturating_add(est.arrival_error().unwrap_or_default());
        if agrees && until < valid.expires {
            read(known)
        } else {
            least
        }
    }

    /// A record of `n` bytes arrived. Whether that measured the speed anew.
    pub(crate) fn record_arrived(&mut self, n: u64, now: Instant) -> bool {
        let usage = self.usage.get_or_insert_default();
        usage.arrival.advance(n, now)
    }

    /// How fast records arrive on the present path.
    pub(crate) fn arrival(&self, now: Instant) -> Reading<u64> {
        let usage = self.usage.as_deref();
        usage.map(|u| u.arrival.reading(now)).unwrap_or_default()
    }

    /// Datagram payload went over it.
    pub(crate) fn note_datagram(&mut self, half: PipeHalf, bytes: u64) {
        let usage = self.usage.get_or_insert_default();
        usage.datagram_bytes[usize::from(half == PipeHalf::Inbound)] += bytes;
    }

    pub(crate) fn datagram_bytes(&self, half: PipeHalf) -> u64 {
        let usage = self.usage.as_deref();
        usage.map_or(0, |u| {
            u.datagram_bytes[usize::from(half == PipeHalf::Inbound)]
        })
    }

    pub(crate) fn set_replaced_by(&mut self, id: u64) {
        self.mp_mut().replaced_by = Some(id);
    }

    /// The attachment that took its place.
    pub(crate) fn replaced_by(&self) -> Option<u64> {
        self.mp().replaced_by
    }

    /// The bootstrap pair of a session without multipath (yet).
    pub(crate) fn bootstrap(joiner_local: bool) -> Self {
        Self {
            id: 0,
            joiner_local,
            inp: None,
            out: None,
            mp: None,
            carrier: None,
            carrier_reports_failure: false,
            write_overhead: 0,
            loss_known: false,
            usage: None,
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            watch: None,
        }
    }

    /// The bootstrap pair becomes attachment 0 of a multipath session,
    /// joined by the initiator: its multipath parts are allocated with the
    /// outbound pipe's detection settings, and its clocks start now.
    pub(crate) fn start_multipath(
        &mut self,
        joiner_local: bool,
        detection: super::Detection,
        now: Instant,
    ) {
        self.joiner_local = joiner_local;
        if self.mp.is_none() {
            self.mp = Some(Box::new(AttMp::new(0, 0)));
        }
        if let Some(o) = self.out.take() {
            self.out = Some(o.start_multipath(detection, now));
        }
        if let Some(p) = &mut self.inp {
            p.restart(now);
        }
    }

    /// With the inbound pipe `p`.
    pub(crate) fn with_inp(mut self, p: InPipe) -> Self {
        self.inp = Some(p);
        self
    }

    /// With the outbound pipe `o`.
    pub(crate) fn with_out(mut self, o: OutPipe) -> Self {
        self.out = Some(o);
        self
    }

    /// Attaches the inbound half of the bootstrap pair, unless it has one.
    pub(crate) fn attach_inp(&mut self, p: impl FnOnce() -> InPipe) {
        if self.inp.is_none() {
            self.inp = Some(p());
        }
    }

    /// Attaches the outbound half of the bootstrap pair, unless it has one.
    pub(crate) fn attach_out(&mut self, o: impl FnOnce() -> OutPipe) {
        if self.out.is_none() {
            self.out = Some(o());
        }
    }

    /// Replaces the outbound half with a fresh one (the bootstrap pipe
    /// after its carrier rejected early data).
    pub(crate) fn replace_out(&mut self, o: OutPipe) {
        self.out = Some(o);
    }

    #[inline]
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn attach_by(&self) -> Option<crate::proto::session::JoinDeadline> {
        match self.mp().peer {
            PeerAttachment::Pending(deadline) => deadline,
            PeerAttachment::Attached | PeerAttachment::Ended => None,
        }
    }

    pub(crate) fn set_attach_by(&mut self, deadline: Option<crate::proto::session::JoinDeadline>) {
        if let PeerAttachment::Pending(slot) = &mut self.mp_mut().peer {
            *slot = deadline;
        }
    }

    /// The local endpoint joined it.
    #[inline]
    pub(crate) fn joiner_local(&self) -> bool {
        self.joiner_local
    }

    /// The peer has attached the pipe: pipe 0 and a pipe the peer joined
    /// are attached from the start; one of our joins once the peer showed
    /// it attached it, by a `PIPE_ACK` covering any byte on any lane of the
    /// outbound pipe or, for an inbound-only pipe, by a record received
    /// on it.
    pub(crate) fn peer_attached(&self) -> bool {
        matches!(self.mp().peer, PeerAttachment::Attached)
    }

    /// The peer's attachment of our join was discarded: its local
    /// confirmation failed before the peer showed it attached.
    pub(crate) fn peer_discarded(&self) -> bool {
        self.mp
            .as_deref()
            .is_some_and(|m| matches!(m.peer, PeerAttachment::Ended))
    }

    /// Whether the peer showed that it uses the attachment.
    pub(crate) fn peer_evidence(&self) -> bool {
        match (self.out(), self.inp()) {
            (Some(o), _) => o.acked_total() > 0,
            (None, Some(i)) => i.records_received() > 0,
            (None, None) => false,
        }
    }

    pub(crate) fn confirm_peer(&mut self) -> bool {
        if !matches!(self.mp().peer, PeerAttachment::Pending(_)) || !self.peer_evidence() {
            return false;
        }
        self.mp_mut().peer = PeerAttachment::Attached;
        if let Some(o) = self.out_mut() {
            o.join_arrived();
        }
        true
    }

    /// The attachment this one takes the place of once the peer uses it.
    #[inline]
    pub(crate) fn replaces(&self) -> Option<u64> {
        self.mp().replaces.get()
    }

    pub(crate) fn replace(&mut self, old: u64) {
        self.mp_mut().replaces = Replaces::of(old);
    }

    /// Takes the replacement once the peer uses this attachment.
    pub(crate) fn take_replaces(&mut self) -> Option<u64> {
        let old = self.replaces()?;
        self.peer_evidence().then(|| {
            self.mp_mut().replaces = Replaces::NONE;
            old
        })
    }

    /// Since when another inbound pipe shows that the silence of this one is
    /// its own.
    pub(crate) fn isolated(&self) -> Option<Instant> {
        self.mp().isolated
    }

    /// The first evidence counts until it is withdrawn.
    pub(crate) fn set_isolated(&mut self, at: Option<Instant>) {
        let isolated = &mut self.mp_mut().isolated;
        *isolated = at.map(|at| isolated.unwrap_or(at));
    }

    /// When bytes or a carrier datagram last arrived on it, or it opened.
    pub(crate) fn input_at(&self) -> Option<Instant> {
        self.inp().map(InPipe::input_at)
    }

    pub(crate) fn input_arrived(&mut self, now: Instant) {
        if let Some(p) = &mut self.inp {
            p.input_arrived(now);
        }
    }

    /// Whether its pair still has to show that it receives.
    pub(crate) fn unheard(&self) -> bool {
        self.out().is_some_and(OutPipe::unheard)
    }

    #[inline]
    pub(crate) fn inp(&self) -> Option<&InPipe> {
        self.inp.as_ref()
    }

    #[inline]
    pub(crate) fn inp_mut(&mut self) -> Option<&mut InPipe> {
        self.inp.as_mut()
    }

    #[inline]
    pub(crate) fn out(&self) -> Option<&OutPipe> {
        self.out.as_ref()
    }

    #[inline]
    pub(crate) fn out_mut(&mut self) -> Option<&mut OutPipe> {
        self.out.as_mut()
    }

    /// The multipath part (the defaults while it is not allocated).
    #[inline]
    fn mp(&self) -> &AttMp {
        self.mp.as_deref().unwrap_or(&NO_ATT_MP)
    }

    /// The multipath part, allocated on first use.
    fn mp_mut(&mut self) -> &mut AttMp {
        self.mp.get_or_insert_with(|| Box::new(AttMp::new(0, 0)))
    }

    // The list reserves exactly one new slot. During a move both lists
    // exist, so each live member pays for both copies of its inline part.
    pub(crate) const CONTROL: usize = 2 * size_of::<Self>()
        + size_of::<AttMp>()
        + size_of::<crate::proto::session::PipeOptions>()
        + OutPipe::CONTROL;

    pub(crate) fn fund(&mut self, grant: Option<crate::proto::memory::Reservation>) {
        self.mp_mut().funding = grant;
    }

    /// Heap bytes the attachment holds.
    pub(crate) fn heap_bytes(&self) -> usize {
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        let watch = self.watch.as_deref().map_or(0, size_of_val);
        #[cfg(not(all(any(feature = "tokio", feature = "blocking"), not(loom))))]
        let watch = 0;
        watch
            + self.out.as_ref().map_or(0, OutPipe::heap_bytes)
            + self.inp.as_ref().map_or(0, InPipe::heap_bytes)
            + self.usage.as_deref().map_or(0, size_of_val)
            + self.mp.as_deref().map_or(0, |m| {
                size_of::<AttMp>()
                    + m.tier.heap_bytes()
                    + m.member.as_deref().map_or(0, size_of_val)
            })
    }

    // ---- fate group, join and failure ---------------------------------------

    #[inline]
    pub(crate) fn fate_group(&self) -> u64 {
        self.mp().fate_group
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn set_fate_group(&mut self, group: u64) {
        self.mp_mut().fate_group = group;
    }

    /// The key of its fate group's probation history: the joiner and the
    /// group.
    #[inline]
    pub(crate) fn fate(&self) -> (bool, u64) {
        (self.joiner_local, self.mp().fate_group)
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn physical_connection(&self) -> Option<&super::super::CarrierConnId> {
        self.watch.as_deref()?.connection.as_ref()
    }

    #[cfg(not(all(any(feature = "tokio", feature = "blocking"), not(loom))))]
    #[expect(clippy::unused_self, reason = "only a driver has carriers to name")]
    pub(crate) const fn physical_connection(&self) -> Option<&super::super::CarrierConnId> {
        None
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn set_physical_connection(&mut self, connection: super::super::CarrierConnId) {
        self.watch.get_or_insert_default().connection = Some(connection);
    }

    /// The connection under the pipe, as statistics name it: pipes that share
    /// one have the same.
    pub(crate) fn carrier_id(&self) -> Option<&super::super::CarrierConnId> {
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        if let Some(counters) = self.counters() {
            return Some(&counters.carrier);
        }
        self.physical_connection()
    }

    /// The carrier can move to another network path.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn set_route(
        &mut self,
        cache: &std::sync::Arc<crate::driver::carrier_stats::Cache>,
    ) {
        self.watch.get_or_insert_default().route = Some((cache.clone(), cache.moves()));
    }

    /// The carrier's route, if it can move.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn route(&self) -> Option<&crate::driver::carrier_stats::Cache> {
        Some(&self.watch.as_deref()?.route.as_ref()?.0)
    }

    /// Whether the carrier moved since the last call.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn moved(&mut self) -> bool {
        self.watch
            .as_deref_mut()
            .and_then(|watch| watch.route.as_mut())
            .is_some_and(|(cache, seen)| {
                let moves = cache.moves();
                std::mem::replace(seen, moves) != moves
            })
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn set_counters(&mut self, counters: CarrierCounters) {
        self.watch.get_or_insert_default().counters = Some(counters);
    }

    /// The samples so far were of a carrier that is gone.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn forget_samples(&mut self) {
        if let Some(watch) = self.watch.as_deref_mut() {
            watch.counters = None;
        }
    }

    /// The counter samples of its physical carrier.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn counters(&self) -> Option<&CarrierCounters> {
        self.watch.as_deref()?.counters.as_ref()
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn counters_mut(&mut self) -> Option<&mut CarrierCounters> {
        self.watch.as_deref_mut()?.counters.as_mut()
    }

    pub(crate) fn replica_domain(&self) -> Option<std::num::NonZeroU64> {
        self.mp().replica_domain
    }

    pub(crate) fn set_replica_domain(&mut self, domain: Option<std::num::NonZeroU64>) {
        self.mp_mut().replica_domain = domain;
    }

    /// A peer ID used without attachment state.
    #[inline]
    pub(crate) fn unattached(&self) -> bool {
        self.mp().unattached
    }

    /// The join was confirmed (or the peer joined it).
    #[inline]
    pub(crate) fn joined(&self) -> bool {
        self.mp().joined
    }

    /// The attachment failed (or was refused).
    #[inline]
    pub(crate) fn failed(&self) -> bool {
        self.mp().failed
    }

    /// Whether this is a live local attachment counted against
    /// `steady_attachments`: failed and unattached ones no longer are, even
    /// while the peer still counts them toward the join cap.
    pub(crate) fn holds_steady_slot(&self) -> bool {
        self.joiner_local()
            && !self.unattached()
            && !self.failed()
            && (self.out().is_some()
                || self
                    .inp()
                    .is_some_and(|input| input.state() != InState::Ended))
    }

    /// Creation order.
    #[inline]
    pub(crate) fn seq(&self) -> u64 {
        self.mp().seq
    }

    /// Our join may start, after `round` rounds of refusals.
    pub(crate) fn join_started(&mut self, round: u32) {
        self.mp_mut().join_round = round;
    }

    /// Our join was confirmed after `round` rounds of refusals: a request
    /// for the peer's direction changed while JOINING goes out with its
    /// latest value only. Returns whether the join started in this round.
    pub(crate) fn join_confirmed(&mut self, round: u32) -> bool {
        let m = self.mp_mut();
        m.joined = true;
        m.join_kept = m.join_round == round;
        m.tier.keep_latest_request();
        m.join_kept
    }

    /// The record mode, fixed by its handshake.
    pub(crate) fn mode(&self) -> Option<crate::proto::seal::RecordMode> {
        self.mp().mode
    }

    /// The Group of the join's key share, once the join has chosen it.
    pub(crate) fn key_group(&self) -> Option<u64> {
        self.mp().key_group
    }

    /// Fixes the Group of the join's key share.
    pub(crate) fn set_key_group(&mut self, group: u64) {
        self.mp_mut().key_group = Some(group);
    }

    /// Fixes the record mode.
    pub(crate) fn set_mode(&mut self, mode: crate::proto::seal::RecordMode) {
        self.mp_mut().mode = Some(mode);
    }

    /// The refusal round our join was allowed to start in.
    pub(crate) fn join_round(&self) -> u32 {
        self.mp().join_round
    }

    /// Whether our join was confirmed in the round it started in.
    pub(crate) fn join_kept(&self) -> bool {
        self.mp().join_kept
    }

    /// Marks the attachment failed: `false` when it had failed already. A
    /// `PIPE_ABANDON` meant as the pipe's own last frame goes on another pipe
    /// now: the failed pipe writes nothing more.
    pub(crate) fn fail(&mut self) -> bool {
        let m = self.mp_mut();
        if m.failed {
            return false;
        }
        if matches!(m.peer, PeerAttachment::Pending(_)) {
            m.peer = PeerAttachment::Ended;
        }
        m.failed = true;
        m.abandon_on_self = false;
        true
    }

    /// Records why the attachment failed (the first cause stays).
    pub(crate) fn set_failure(&mut self, cause: crate::proto::session::PipeFailure) {
        self.mp_mut().failure.get_or_insert(cause);
    }

    /// Gives the cause behind the peer's `PIPE_ABANDON`.
    #[cfg(any(feature = "blocking", feature = "tokio"))]
    pub(crate) fn replace_notice(&mut self, cause: crate::proto::session::PipeFailure) {
        let failure = &mut self.mp_mut().failure;
        if matches!(
            failure,
            Some(crate::proto::session::PipeFailure::Abandoned(_))
        ) {
            *failure = Some(cause);
        }
    }

    /// Why the attachment failed, once it did.
    pub(crate) fn failure(&self) -> Option<crate::proto::session::PipeFailure> {
        self.mp().failure.clone()
    }

    /// Why our join ended before it was confirmed, if it did.
    pub(crate) fn join_failure(&self) -> Option<crate::proto::session::PipeFailure> {
        if !self.joiner_local() || self.peer_attached() {
            return None;
        }
        self.failure()
    }

    /// The carrier's kind.
    pub(crate) fn carrier(&self) -> Option<crate::proto::session::CarrierKind> {
        self.carrier
    }

    /// Sets the carrier's kind.
    pub(crate) fn set_carrier_reports_failure(&mut self, on: bool) {
        self.carrier_reports_failure = on;
    }

    /// Whether the carrier reports its own failure.
    pub(crate) fn carrier_reports_failure(&self) -> bool {
        self.carrier_reports_failure
    }

    pub(crate) fn set_carrier(&mut self, kind: Option<crate::proto::session::CarrierKind>) {
        self.carrier = kind;
    }

    pub(crate) fn write_overhead(&self) -> u16 {
        self.write_overhead
    }

    /// Sets the carrier's write overhead.
    pub(crate) fn set_write_overhead(&mut self, bytes: u16) {
        self.write_overhead = bytes;
    }

    /// The outbound pipe as a shaper factory sees it.
    pub(crate) fn shaped(&self) -> crate::proto::session::shaping::ShapedPipe {
        crate::proto::session::shaping::ShapedPipe::new(
            crate::proto::session::PipeId(self.id),
            self.carrier,
        )
        .with_write_overhead(self.write_overhead)
        .with_variant(self.variant().cloned())
    }

    /// The host's label of the transform the carrier runs.
    pub(crate) fn variant(&self) -> Option<&std::sync::Arc<str>> {
        self.mp().variant.as_ref()
    }

    /// Keeps the host's label of the transform the carrier runs.
    pub(crate) fn set_variant(&mut self, variant: Option<std::sync::Arc<str>>) {
        // The cold part is allocated only for a label.
        if variant.is_some() || self.mp.is_some() {
            self.mp_mut().variant = variant;
        }
    }

    /// The host's admission value of the carrier.
    pub(crate) fn admitted(&self) -> Option<&crate::proto::admission::AdmittedValue> {
        self.mp().admitted.as_ref()
    }

    /// Keeps the host's admission value of the carrier.
    pub(crate) fn set_admitted(&mut self, value: Option<crate::proto::admission::AdmittedValue>) {
        if value.is_some() || self.mp.is_some() {
            self.mp_mut().admitted = value;
        }
    }

    /// The application's label.
    pub(crate) fn label(&self) -> Option<&std::sync::Arc<str>> {
        self.mp().options.as_ref()?.label.as_ref()
    }

    /// The pipe's own liveness settings.
    pub(crate) fn own_liveness(&self) -> crate::proto::session::PipeLiveness {
        self.mp
            .as_deref()
            .and_then(|m| m.options.as_deref())
            .map(crate::proto::session::PipeOptions::own_liveness)
            .unwrap_or_default()
    }

    /// The options the application added the pipe with.
    pub(crate) fn options(&self) -> Option<&crate::proto::session::PipeOptions> {
        self.mp().options.as_deref()
    }

    /// Keeps the options the application adds the pipe with.
    pub(crate) fn options_mut(&mut self) -> &mut crate::PipeOptions {
        self.mp_mut().options.get_or_insert_default()
    }

    pub(crate) fn set_options(&mut self, options: &crate::proto::session::PipeOptions) {
        self.mp_mut().options = Some(Box::new(options.clone()));
    }

    /// The slot that receives the pipe's options and its end when it is
    /// retired, created on the first call.
    pub(crate) fn final_pipe(&mut self) -> FinalPipe {
        self.mp_mut()
            .final_pipe
            .get_or_insert_with(Default::default)
            .clone()
    }

    /// The slot of the final snapshot, when a handle other than the
    /// attachment holds it.
    pub(crate) fn final_pipe_wanted(&self) -> Option<&FinalPipe> {
        self.mp
            .as_deref()?
            .final_pipe
            .as_ref()
            .filter(|s| std::sync::Arc::strong_count(s) > 1)
    }

    // ---- the PIPE_ABANDON exchange --------------------------------------------------

    /// The peer's `PIPE_ABANDON` code, once received.
    #[inline]
    pub(crate) fn abandon_received(&self) -> Option<u64> {
        self.mp().abandon_received
    }

    /// Our `PIPE_ABANDON` was acknowledged.
    #[inline]
    pub(crate) fn abandon_acked(&self) -> bool {
        self.mp().abandon_acked
    }

    /// Decides the local `PIPE_ABANDON` with `code` unless one was decided,
    /// and owes it.
    pub(crate) fn abandon(&mut self, code: u64) {
        let m = self.mp_mut();
        if m.abandon_code.is_none() {
            m.abandon_code = Some(code);
            m.abandon_pending = true;
        }
    }

    /// A graceful removal: `PIPE_ABANDON(NO_ERROR)` unless one was decided, as
    /// the last frame of the drained pipe itself when it can still carry it.
    pub(crate) fn abandon_gracefully(&mut self) {
        let on_self = self
            .out
            .as_ref()
            .is_some_and(|o| o.is_live() && o.is_writable());
        let m = self.mp_mut();
        if m.abandon_code.is_none() {
            m.abandon_code = Some(0);
            m.abandon_pending = true;
            m.abandon_on_self = on_self;
        }
    }

    /// The attachment is retired at once without its `PIPE_ABANDON`.
    pub(crate) fn drop_abandon(&mut self) {
        self.mp_mut().abandon_pending = false;
    }

    /// The local `PIPE_ABANDON` waits to be written: on the attachment's own
    /// pipe (`on_self`) or on the control pipe.
    #[inline]
    pub(crate) fn abandon_owed(&self, on_self: bool) -> bool {
        let m = self.mp();
        m.abandon_pending && m.abandon_on_self == on_self
    }

    /// The local `PIPE_ABANDON` to write: its code, when it is owed and goes
    /// on the control pipe (or, with `own`, on whatever pipe writes it).
    pub(crate) fn abandon_to_write(&self, own: bool) -> Option<u64> {
        let m = self.mp();
        (m.abandon_pending && (own || !m.abandon_on_self)).then(|| m.abandon_code.unwrap_or(0))
    }

    /// The local `PIPE_ABANDON` was written.
    pub(crate) fn abandon_written(&mut self) {
        let m = self.mp_mut();
        m.abandon_pending = false;
        m.abandon_sent = true;
    }

    /// The local `PIPE_ABANDON` was acknowledged; without the peer's, the
    /// attachment retires unilaterally after `delay`.
    pub(crate) fn abandon_acknowledged(&mut self, delay: Duration, now: Instant) {
        let m = self.mp_mut();
        m.abandon_acked = true;
        m.abandon_pending = false;
        if m.abandon_received.is_none() {
            m.retire_at = Some(now + delay);
        }
    }

    /// The frame that carried the local `PIPE_ABANDON` was lost: it is owed
    /// again, on the control pipe, unless it was acknowledged.
    pub(crate) fn abandon_lost(&mut self) {
        let m = self.mp_mut();
        if !m.abandon_acked {
            m.abandon_pending = true;
            m.abandon_on_self = false;
        }
    }

    pub(crate) fn cancel_abandon_repeat(&mut self) {
        if self.mp().abandon_sent {
            self.mp_mut().abandon_pending = false;
        }
    }

    /// The peer's `PIPE_ABANDON` with `code`: `false` for a copy of one
    /// received already.
    pub(crate) fn abandon_arrived(&mut self, code: u64) -> bool {
        let m = self.mp_mut();
        if m.abandon_received.is_some() {
            return false;
        }
        m.abandon_received = Some(code);
        m.retire_at = None;
        true
    }

    /// When the attachment retires unilaterally.
    #[inline]
    pub(crate) fn retire_at(&self) -> Option<Instant> {
        self.mp().retire_at
    }

    /// Its graceful removal has started: `PIPE_ABANDON(NO_ERROR)` sent (or
    /// decided) or received. Its failure or suspicion then affects no other
    /// attachment of its fate group and does not count in the group's
    /// probation history.
    #[inline]
    pub(crate) fn draining(&self) -> bool {
        self.mp().abandon_code == Some(0) || self.mp().abandon_received == Some(0)
    }

    /// Abandoned with `ZMUX_PIPE_RESOURCE_LIMIT`, by either endpoint: it did
    /// not fail with its path.
    #[inline]
    pub(crate) fn limit_abandoned(&self) -> bool {
        let rl = Some(T::ZMUX_PIPE_RESOURCE_LIMIT.0);
        self.mp().abandon_code == rl || self.mp().abandon_received == rl
    }

    /// This endpoint abandoned it for its own resource limit: the peer's
    /// answer starts no join backoff.
    #[inline]
    pub(crate) fn own_limit_abandon(&self) -> bool {
        self.mp().abandon_code == Some(T::ZMUX_PIPE_RESOURCE_LIMIT.0)
    }

    /// Its failure or suspicion affects no other attachment of its fate
    /// group and counts for nothing in the probation history: its graceful
    /// removal started, or it was abandoned for a resource limit.
    #[inline]
    pub(crate) fn outside_fate(&self) -> bool {
        self.draining() || self.limit_abandoned()
    }

    /// The `PIPE_ABANDON` exchange is complete: ours sent, the peer's
    /// received.
    #[inline]
    pub(crate) fn exchange_complete(&self) -> bool {
        self.mp().abandon_sent && self.mp().abandon_received.is_some()
    }

    /// A graceful end of the inbound pipe is expected: the peer abandoned
    /// the attachment, or this endpoint started its graceful removal.
    pub(crate) fn end_expected(&self) -> bool {
        self.mp().abandon_received.is_some() || self.mp().abandon_code == Some(0)
    }

    /// Our `PIPE_ABANDON` is acknowledged; `unattached` too when only a bit
    /// in the replay window remains.
    pub(crate) fn own_abandon_done(&self) -> bool {
        self.mp().abandon_code.is_some() && self.mp().abandon_acked
    }

    /// Whether the peer has the attachment and receives on it, so that a
    /// report can name its outbound pipe.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn reportable(&self) -> bool {
        let m = self.mp();
        !m.failed
            && !m.unattached
            && !m.abandon_sent
            && m.abandon_received.is_none()
            && self.out.as_ref().is_some_and(|out| {
                matches!(
                    out.state(),
                    OutState::Active | OutState::Suspect | OutState::Draining
                )
            })
    }

    /// The abandon exchange of the attachment started, by either end.
    pub(crate) fn abandoning(&self) -> bool {
        self.mp().abandon_code.is_some() || self.mp().abandon_received.is_some()
    }

    /// The settling of the local hold.
    pub(crate) fn hold_settle(&self) -> &HoldSettle {
        &self.mp().hold_settle
    }

    pub(crate) fn hold_settle_mut(&mut self) -> &mut HoldSettle {
        &mut self.mp_mut().hold_settle
    }

    // ---- tier settings --------------------------------------------------------------

    /// The tier settings.
    #[inline]
    pub(crate) fn tier(&self) -> &TierState {
        &self.mp().tier
    }

    /// The tier settings, to change through their own operations.
    pub(crate) fn tier_mut(&mut self) -> &mut TierState {
        &mut self.mp_mut().tier
    }

    /// The outbound direction is standby: it takes new stream data only on failover.
    #[inline]
    pub(crate) fn standby(&self) -> bool {
        self.mp().tier.standby().0
    }

    /// Whether the attachment is held: either end
    /// holds it, and both directions carry only keep-alive frames.
    #[inline]
    pub(crate) fn held(&self) -> bool {
        self.mp().tier.held()
    }

    /// Whether the outbound pipe is live and serves the session: live and
    /// not held.
    #[inline]
    pub(crate) fn out_serving(&self) -> bool {
        self.out_live() && !self.held()
    }

    /// Whether the inbound pipe is live and serves the session.
    #[inline]
    pub(crate) fn in_serving(&self) -> bool {
        self.in_live() && !self.held()
    }

    /// The effective priority of the outbound direction: the local
    /// setting, then the peer's request, then 0.
    #[inline]
    pub(crate) fn send_tier(&self) -> u64 {
        self.mp().tier.send_priority().0
    }

    // ---- the pipes --------------------------------------------------------------

    /// A changed request of ours waits: while JOINING, for the attachment's own first
    /// record, or on a down attachment for the first record to arrive on it.
    pub(crate) fn status_held(&self) -> bool {
        if !self.joiner_local || self.id == 0 {
            return false;
        }
        self.joining_local()
            || self.out().is_some_and(OutPipe::joined_first)
            || (self.out().is_none() && self.inp().is_some_and(|p| p.records_received() == 0))
    }

    /// One of our joins that is not confirmed yet: it sends no `PIPE_STATUS`.
    #[inline]
    pub(crate) fn joining_local(&self) -> bool {
        self.id != 0 && self.joiner_local && !self.mp().joined && !self.mp().failed
    }

    /// The last progress: the later of the last advance of the outbound acknowledged
    /// position, the last record received inbound, and the attachment.
    pub(crate) fn last_progress(&self) -> Option<Instant> {
        let out = self.out.as_ref().map(OutPipe::last_progress);
        let inp = self.inp.as_ref().map(InPipe::last_progress);
        out.into_iter().chain(inp).max()
    }

    #[inline]
    pub(crate) fn in_live(&self) -> bool {
        self.inp.as_ref().is_some_and(InPipe::is_live)
    }

    #[inline]
    pub(crate) fn out_live(&self) -> bool {
        self.out.as_ref().is_some_and(OutPipe::is_live)
    }

    /// A local join not sent yet ([`OutState::Deferred`]).
    #[inline]
    pub(crate) fn deferred(&self) -> bool {
        self.out
            .as_ref()
            .is_some_and(|o| o.state() == OutState::Deferred)
            || self
                .inp
                .as_ref()
                .is_some_and(|p| p.state() == InState::Deferred)
    }

    /// Both halves ended (or absent).
    pub(crate) fn ends_done(&self) -> bool {
        self.inp
            .as_ref()
            .is_none_or(|p| p.state() == InState::Ended)
            && self.out.as_ref().is_none_or(|o| !o.state().is_live())
            && !self.graceful_shutdown_pending()
    }

    pub(crate) fn graceful_shutdown_pending(&self) -> bool {
        self.out
            .as_ref()
            .is_some_and(OutPipe::graceful_shutdown_pending)
    }
}
