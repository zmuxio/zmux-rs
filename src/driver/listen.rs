//! The tokio listener: new carriers start sessions or join existing
//! ones after verification, with the pending-join and rate limits and
//! the memory budget and suspended-session limits.

use crate::atomic::AtomicU64;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::oneshot;

use super::account::{Account, AccountLink};
use super::admission::{AdmitIo, Fallback, FirstMessage, discard, read_message, read_more};
use super::bootstrap::{CarrierSetup, Queued, SetupHost, SetupListener};
use super::deadline::{earlier, setup_wait, sleep, timeout};
use super::handle::{self, Shared};
use super::resources::{Kind, Live};
use super::sealed::{read_unit, seal_carrier, until};
use super::setup::{Authority, CommitError, ListenerLock, Owner, Setup, SlotTable, Transfer};
use super::stream_pipe::{claim_carrier, runs_over};
use super::tokio::{PipeIo, Session, Tokio};
use super::transform::InboundTransform;
use super::wait::{Ticket, WaitList};
use super::wake::WakeList;
use crate::proto::VarInt;
use crate::proto::admission::{
    Admission, AdmissionStage, AdmissionVerdict, AdmittedValue, CarrierInfo, Round, Step, step,
};
use crate::proto::exporter::CarrierExporter;
use crate::proto::listener::{
    CarrierId, CarrierIdentity, Classified, Entered, ListenerConfig, ListenerCore as Core,
    ListenerLimits, Paired, Refused, RejectAction, RejectError, RejectInfo, Slot,
};
use crate::proto::oob::PAIRING_TOKEN_LEN;
use crate::proto::record::Framing;
use crate::proto::session::{CarrierError, Config, PipeId, Role};
use crate::proto::setup::{Close, Ending, SetupClock};
use crate::util::{HmacSha256, random_u64};

/// What a carrier came with besides its bytes.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct PipeHint {
    /// The carrier's source, for the per-source limits and the stall
    /// duration: the client a trusted intermediary reported, or one the
    /// host resolved itself; the same value as [`CarrierInfo::source`].
    /// Unset, the listener takes the peer.
    pub source: Option<SocketAddr>,
    /// The directly connected peer ([`CarrierInfo::peer`]).
    pub peer: Option<SocketAddr>,
    /// The pairing token of a split bootstrap's carrier (for example the
    /// decoded `Zmux-Pipe-Pair` header): the carrier is one half of pipe
    /// pair 0, an uplink when it has only an inbound half, a downlink
    /// when it has only an outbound one. A token that is not
    /// [`PAIRING_TOKEN_LEN`] bytes is rejected.
    ///
    /// A half waits for its partner in a slot of the listener, until the
    /// other half arrives or the handshake timeout ends: 1024 per
    /// listener and 8 per source by default
    /// ([`crate::ListenerLimits::max_pending`],
    /// [`crate::ListenerLimits::max_pending_per_source`]), a source
    /// counted by its prefix ([`crate::ListenerLimits::source_prefix_v4`]).
    /// Without an admission
    /// ([`crate::ListenerConfig::admission`]), a few sources can keep
    /// those slots full and delay other clients' split bootstraps: serve a
    /// split bootstrap that the open Internet reaches with an admission,
    /// such as prefix authentication.
    pub pair: Option<Vec<u8>>,
    /// The carrier's entry, once an adapter made it enter the listener.
    entry: Option<Entry>,
    /// The admitted connection the carrier is a further stream of.
    connection: Option<Admitted>,
    /// The admission's value, set by the listener.
    value: Option<AdmittedValue>,
    clock: crate::ClockDomain,
    /// The setup of the carrier, set by the listener.
    setup: Option<CarrierSetup>,
}

/// A foreign event loop's synchronous cancellation of an ordinary carrier setup.
#[derive(Debug)]
#[doc(hidden)]
pub struct SetupCancellation(Arc<super::setup::Handoff>);

impl SetupCancellation {
    /// Returns true only when this call withdrew the pending setup.
    #[must_use]
    pub fn cancel(&self) -> bool {
        self.0.withdraw()
    }
}

/// A header writer's ownership of an admission. Move this receipt into the
/// operation that actually writes and flushes the accepted response. Drop it
/// after a failed write finishes, including any asynchronous cancellation.
pub struct ResponseHead {
    sent: oneshot::Sender<()>,
    _worker: Box<dyn Send + Sync>,
}

impl std::fmt::Debug for ResponseHead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseHead")
            .field("cancelled", &self.sent.is_closed())
            .finish_non_exhaustive()
    }
}

impl ResponseHead {
    /// Reports the completed successful flush to the pending takeover.
    pub fn flushed(self) {
        let _ = self.sent.send(());
    }

    /// Wait for setup to end. A foreign writer observes this signal on its
    /// own executor and keeps this guard until its actual completion.
    pub async fn cancelled(&mut self) {
        self.sent.closed().await;
    }
}

impl PipeHint {
    /// A hint with the directly connected peer, which is also the source.
    #[must_use]
    pub fn from_peer(peer: SocketAddr) -> Self {
        Self {
            peer: Some(peer),
            ..Self::default()
        }
    }

    /// The hint of a carrier that entered the listener ([`ListenerAdapter::enter`])
    /// and was admitted there ([`Entry::admit`]): its source and peer are
    /// the entry's, which [`Listener::handle_pipe`] goes on with.
    #[must_use]
    pub fn from_entry(entry: Entry) -> Self {
        Self {
            source: Some(entry.source),
            peer: Some(entry.peer),
            entry: Some(entry),
            ..Self::default()
        }
    }

    /// The hint of a further carrier (a stream) of a connection whose
    /// admission accepted it ([`Entry::admitted`]): it takes its own
    /// source slot in [`Listener::handle_pipe`], and is admitted already.
    #[must_use]
    pub fn from_admitted(admitted: Admitted) -> Self {
        Self {
            source: Some(admitted.source),
            peer: Some(admitted.peer),
            value: admitted.value.clone(),
            connection: Some(admitted),
            ..Self::default()
        }
    }

    /// The value of the admission that accepted the carrier
    /// ([`AdmissionVerdict::Accept`]): set by the listener before its inbound
    /// transform runs ([`InboundTransform`]); `None` without an
    /// admission or a value.
    #[must_use]
    pub fn admitted(&self) -> Option<&AdmittedValue> {
        self.value.as_ref()
    }

    /// The listener's clock during its inbound transform.
    #[must_use]
    pub fn clock_domain(&self) -> &crate::ClockDomain {
        &self.clock
    }

    /// The deadline in force for the inbound transform.
    #[must_use]
    pub fn transform_deadline(&self) -> Option<Instant> {
        self.setup.as_ref().and_then(|s| s.clock.deadline())
    }

    /// The carrier's setup, for an inbound transform whose handshake carries
    /// the parameters or authenticates the client.
    #[doc(hidden)]
    #[must_use]
    pub fn setup(&self) -> Option<CarrierSetup> {
        self.setup.clone()
    }

    /// With the carrier's source ([`PipeHint::source`]).
    #[must_use]
    pub fn with_source(mut self, source: SocketAddr) -> Self {
        self.source = Some(source);
        self
    }

    /// Takes the pairing token from a `Zmux-Pipe-Pair` header value; a
    /// value that does not decode is kept as an invalid token, so that the
    /// carrier is rejected rather than taken as a bidirectional one.
    #[must_use]
    pub fn with_pair_header(mut self, value: &str) -> Self {
        self.pair = Some(crate::proto::oob::decode_vec(value.as_bytes()).unwrap_or_default());
        self
    }
}

/// The counts of [`Listener::stats`].
#[derive(Default)]
struct Counts {
    common: super::setup::ListenerCounts,
    admission: AdmissionCounts,
    #[cfg(feature = "test-hooks")]
    revision: tokio::sync::watch::Sender<()>,
}

impl Counts {
    fn commit(&self, counter: fn(&super::setup::ListenerCounts) -> &AtomicU64) {
        counter(&self.common).fetch_add(1, Relaxed);
        #[cfg(feature = "test-hooks")]
        self.notify();
    }

    fn admit(&self, outcome: Outcome, variant: Option<&Arc<str>>) {
        self.admission.count(outcome, variant);
        #[cfg(feature = "test-hooks")]
        self.notify();
    }

    #[cfg(feature = "test-hooks")]
    fn notify(&self) {
        let _ = self.revision.send(());
    }
}

#[derive(Default)]
struct AdmissionCounts {
    accepted: AtomicU64,
    fallback: AtomicU64,
    takeover: AtomicU64,
    stalled: AtomicU64,
    closed: AtomicU64,
    stall_overflow: AtomicU64,
    too_large: AtomicU64,
    peek_timed_out: AtomicU64,
    handshake_failed: AtomicU64,
    variants: Mutex<AdmissionVariants>,
}

/// The outcome of a carrier's admission, counted once
/// ([`AdmissionStats`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Accepted,
    Fallback,
    Takeover,
    Stalled,
    StallOverflow,
    Closed,
    TooLarge,
    PeekTimedOut,
    HandshakeFailed,
}

impl AdmissionCounts {
    /// Counts an outcome, and the verdict of a labelled decision.
    fn count(&self, outcome: Outcome, variant: Option<&Arc<str>>) {
        let total = match outcome {
            Outcome::Accepted => &self.accepted,
            Outcome::Fallback => &self.fallback,
            Outcome::Takeover => &self.takeover,
            Outcome::Stalled => &self.stalled,
            Outcome::StallOverflow => &self.stall_overflow,
            Outcome::Closed => &self.closed,
            Outcome::TooLarge => &self.too_large,
            Outcome::PeekTimedOut => &self.peek_timed_out,
            Outcome::HandshakeFailed => &self.handshake_failed,
        };
        total.fetch_add(1, Relaxed);
        match outcome {
            Outcome::Accepted => self.count_variant(variant, |v| v.accepted += 1),
            Outcome::Fallback => self.count_variant(variant, |v| v.fallback += 1),
            Outcome::Takeover => self.count_variant(variant, |v| v.takeover += 1),
            Outcome::Stalled | Outcome::StallOverflow => {
                self.count_variant(variant, |v| v.stalled += 1);
            }
            Outcome::Closed => self.count_variant(variant, |v| v.closed += 1),
            _ => {}
        }
    }

    fn count_variant(&self, variant: Option<&Arc<str>>, bump: impl FnOnce(&mut VariantStats)) {
        if let Some(v) = variant {
            let mut m = self.variants.lock().unwrap_or_else(PoisonError::into_inner);
            bump(m.variants.entry(v.clone()).or_default());
        }
    }
}

/// The admission's verdicts on the carriers it labelled
/// ([`crate::AdmissionDecision::variant`]), per label; they count in the totals of
/// [`AdmissionStats`] as well.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct VariantStats {
    /// Accepted.
    pub accepted: u64,
    /// To the fallback target.
    pub fallback: u64,
    /// Carriers handed to the byte-stream target by Takeover, counted at dispatch.
    pub takeover: u64,
    /// Stalled.
    pub stalled: u64,
    /// Closed at once.
    pub closed: u64,
}

/// The admission's verdicts per label ([`Listener::variant_stats`]), a copy.
/// Labels are supplied by the host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AdmissionVariants {
    /// Verdict counts for each label.
    pub variants: HashMap<Arc<str>, VariantStats>,
}

pub(crate) use crate::proto::listener::HandleError;
pub use crate::proto::listener::{AdmissionStats, ListenerStats};

struct State_ {
    core: Core,
    accept: VecDeque<Queued<Session>>,
    accept_waiters: WaitList,
    /// Carriers waiting for their first record, woken by [`Listener::close`]
    /// and by an eviction.
    close_waiters: WaitList,
    /// Unconfirmed carriers evicted for a new one, until each saw it and
    /// closed.
    evicted: Vec<CarrierId>,
    /// The slots of stalled carriers evicted for a new carrier, until each
    /// saw it and closed.
    evicted_slots: Vec<Slot>,
    /// The halves of split bootstraps waiting for their other half, by
    /// pairing token; the core decides the pairing.
    pairs: HashMap<[u8; PAIRING_TOKEN_LEN], PairSlot>,
    /// Every session the listener started, until it ended: what
    /// [`Listener::shutdown`] closes.
    live: super::setup::Sessions<Tokio>,
    /// [`Listener::shutdown`] began: no new session, joins go on.
    closed: bool,
}

/// One request waiting for its complementary half.
struct PairSlot {
    id: CarrierId,
    setup: Setup<Entry, PipeIo>,
    hint: PipeHint,
    result: oneshot::Sender<Result<(), HandleError>>,
}

impl State_ {
    /// Ends the pending carrier the core evicted for a new one: it is woken
    /// to close. The wake-ups go to `wakes`, woken after the lock.
    fn evict(&mut self, evicted: Vec<CarrierId>, wakes: &mut WakeList) {
        let before = self.evicted.len();
        self.evicted
            .extend(evicted.into_iter().filter(|&id| self.core.done(id)));
        if self.evicted.len() != before {
            self.close_waiters.wake_all(wakes);
        }
    }

    /// Ends the stalled carrier whose slot a new carrier took: it is woken
    /// to close. The wake-ups go to `wakes`, woken after the lock.
    fn evict_slot(&mut self, evicted: Option<Slot>, wakes: &mut WakeList) {
        if let Some(e) = evicted {
            self.evicted_slots.push(e);
            self.close_waiters.wake_all(wakes);
        }
    }
}

pub(super) struct ListenShared {
    /// What happened to the carriers handed to the listener.
    counts: Counts,
    state: Mutex<State_>,
    /// The sessions by Locator.
    locators: Arc<handle::LocatorTable<Shared<Tokio>>>,
    /// The memory budget and suspended-session limit, which the sessions
    /// keep up to date (`super::account`).
    account: Arc<Account<Shared<Tokio>>>,
    config: Arc<Config>,
    /// What the setups of its carriers share.
    host: Arc<SetupHost>,
    /// The key of stall durations ([`Listener::stall_slot`]), drawn when
    /// the listener is made.
    stall_key: HmacSha256,
    /// [`ListenerConfig::trusted_proxies`], read without the lock.
    trusted: crate::proto::trusted::TrustedProxies,
    /// [`ListenerConfig::admission`].
    admission: Option<Admission>,
    /// [`ListenerConfig::fallback`].
    fallback: Option<Fallback>,
    /// [`ListenerConfig::inbound_transform`].
    transform: Option<InboundTransform>,
    /// [`ListenerConfig::on_reject`].
    on_reject: Option<crate::proto::listener::OnReject>,
    on_pipe_attached: Option<crate::OnPipeAttached>,
    /// The longest stall of a refused Establish: the admission's, or drawn.
    stall_max: Duration,
    _live: Live<{ Kind::Listener as usize }>,
}

impl ListenShared {
    fn lock(&self) -> ListenerLock<'_, State_> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .into()
    }
}

impl ListenShared {
    /// Reserves `bytes` on the listener's ledger.
    fn reserve_memory(&self, bytes: u64) -> io::Result<MemoryCharge> {
        let reservation = self.account.ledger.reserve(bytes);
        reservation
            .map(MemoryCharge)
            .ok_or_else(|| io::Error::other("listener memory budget exhausted"))
    }

    /// Why an outer handshake on `clock` ended without its carrier, when no
    /// admission counts it: out of time or failed, by the listener's clock.
    fn outer_end(&self, clock: &SetupClock) -> HandleError {
        let now = self.config.runtime.clock_domain.now();
        if clock.carrier_deadline().is_some_and(|at| now >= at) {
            HandleError::TimedOut
        } else {
            HandleError::SetupFailed
        }
    }
}

impl SetupListener for ListenShared {
    fn now(&self) -> Instant {
        self.config.runtime.clock_domain.now()
    }

    fn sample(&self, carrier: &CarrierSetup) {
        carrier.sample(&self.lock().core);
    }

    fn shutdown_reason(&self) -> Option<bytes::Bytes> {
        self.lock().core.shutdown_reason()
    }

    fn host(&self) -> &Arc<SetupHost> {
        &self.host
    }

    fn count(&self, why: &HandleError) {
        let c = &self.counts;
        match why {
            HandleError::InvalidConfig(_) | HandleError::Rejected | HandleError::HostRefused(_) => {
                c.commit(|counts| &counts.rejected);
            }
            HandleError::Refused => c.commit(|counts| &counts.refused),
            HandleError::TimedOut => c.commit(|counts| &counts.timed_out),
            HandleError::SetupFailed => c.commit(|counts| &counts.setup_failures),
            // Counted by the admission.
            HandleError::NotAdmitted | HandleError::Fallback(_) => {}
        }
    }
}

impl SlotTable for ListenShared {
    fn deregister(&self, id: CarrierId) {
        let mut st = self.lock();
        st.core.done(id);
        st.evicted.retain(|&evicted| evicted != id);
    }

    fn release(&self, slot: Slot) {
        let mut st = self.lock();
        st.core.release(slot);
        st.evicted_slots.retain(|&e| e != slot);
    }

    fn commit(
        &self,
        id: Option<CarrierId>,
        slot: Option<Slot>,
        remove: bool,
        willing: impl FnOnce() -> bool,
    ) -> Result<(), CommitError> {
        let mut st = self.lock();
        let evicted = slot.is_some_and(|slot| !st.core.holds_slot(slot))
            || id.is_some_and(|id| st.evicted.contains(&id));
        if let Some(id) = super::setup::check_handoff(st.closed, evicted, remove, id, willing)? {
            st.core.done(id);
        }
        Ok(())
    }
}

/// A carrier that entered a listener ([`ListenerAdapter::enter`]): it holds a
/// source slot ([`ListenerLimits::max_pending_per_source`]) and a slot of
/// the listener ([`ListenerLimits::max_pending`]) from before its outer
/// handshake, through its admission and, handed to
/// [`Listener::handle_pipe`] with [`PipeHint::from_entry`], until it enters
/// a session; or until it goes to the listener's fallback, is released
/// ([`Entry::release`]) or dropped. It counts once, however it ends.
/// Dropped before its admission
/// ([`Entry::admit`], [`Entry::admit_first`], [`Entry::decide_request`],
/// [`Entry::decide_upgrade`]), its outer handshake counts as failed, or
/// as timed out once the handshake timeout passed
/// ([`ListenerStats::timed_out`]); with an admission as failed there
/// ([`AdmissionStats::handshake_failed`]), or as closed if setup was
/// withdrawn or the listener stopped. Dropped while an upgrade's head
/// deferred its decision, the decision that never came counts as timed out
/// once the peek timeout passed, and as closed before. Dropped once
/// accepted, it counts as refused ([`ListenerStats::refused`]).
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts of the carrier's admission"
)]
pub struct Entry {
    shared: Arc<ListenShared>,
    key: u64,
    /// Its slots; `None` once a new carrier evicted it while it stalled,
    /// or once it went to the fallback.
    setup: Authority<ListenShared>,
    /// The setup's deadlines, parameters and outcome.
    carrier: CarrierSetup,
    source: SocketAddr,
    peer: SocketAddr,
    admitted: bool,
    handshaken: bool,
    admission_settled: bool,
    /// The stall interval starts at the decision, before task dispatch.
    stall_deadline: Option<Instant>,
    /// The metadata of the decision an upgrade's head deferred to its
    /// carrier ([`AdmissionVerdict::Defer`]), at the carrier's stage.
    deferred: Option<CarrierInfo>,
    /// Opaque host value and any principal verified by bound presentation.
    admission_evidence: Option<Box<super::tokio::AdmissionEvidence>>,
    /// The label the admission gave it.
    variant: Option<Arc<str>>,
    /// The metadata (set once a request carrier is to be taken over,
    /// [`Admit::TakeOver`]) and the value of a fallback verdict.
    fallback: Option<(Option<CarrierInfo>, Option<AdmittedValue>)>,
    /// Receipt from the committed fallback and its return guard.
    fallback_end: Option<FallbackEnd>,
}

enum FallbackEnd {
    Returned,
    Detached,
}

/// A stream setup may return as soon as the listener owns its stall. An
/// outer adapter that still owns a connection waits for that same task
/// before closing it.
enum AdmissionEnd {
    Failed(HandleError),
    Stalled(tokio::task::JoinHandle<()>),
}

impl From<HandleError> for AdmissionEnd {
    fn from(error: HandleError) -> Self {
        Self::Failed(error)
    }
}

impl From<AdmissionEnd> for HandleError {
    fn from(end: AdmissionEnd) -> Self {
        match end {
            AdmissionEnd::Failed(error) => error,
            AdmissionEnd::Stalled(_) => Self::NotAdmitted,
        }
    }
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("source", &self.source)
            .field("peer", &self.peer)
            .field("admitted", &self.admitted)
            .field("deferred", &self.deferred.is_some())
            .finish_non_exhaustive()
    }
}

/// The setups [`ListenerAdapter::serve_connections`] runs, oldest first.
#[derive(Default)]
struct SetupTasks(VecDeque<tokio::task::AbortHandle>);

impl SetupTasks {
    /// Makes room for one more setup within `most`: the finished ones are
    /// forgotten and, at the bound, the oldest running one is ended.
    fn make_room(&mut self, most: Option<usize>) {
        let Some(most) = most else {
            return;
        };
        self.0.retain(|h| !h.is_finished());
        while self.0.len() >= most.max(1) {
            if let Some(oldest) = self.0.pop_front() {
                oldest.abort();
            }
        }
    }

    fn push(&mut self, task: tokio::task::AbortHandle) {
        self.0.push_back(task);
    }
}

/// What the listener's admission decided on an HTTP request taken as a
/// carrier ([`Entry::decide_request`], [`Entry::decide_upgrade`]). A
/// request sent to fallback is handled by its adapter. A takeover delivers
/// its carrier to the byte-stream target ([`ListenerConfig::fallback`]).
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Admit {
    /// Accepted: the prefix bytes of the body after those the decision
    /// removed, to be given back in front of the carrier
    /// ([`PipeIo::with_prefix`]; none on a head), handed to
    /// [`Listener::handle_pipe`] with [`PipeHint::from_entry`].
    Accept(Vec<u8>),
    /// An upgrade's head deferred the decision to its carrier: complete the
    /// upgrade and admit the carrier with [`Entry::admit_first`].
    Defer,
    /// To the adapter's HTTP fallback, every byte of the body read
    /// replayed in front (none on a head).
    Fallback(Vec<u8>),
    /// An explicit carrier takeover by the listener's byte-stream target:
    /// answer it as an accepted carrier (the response head), make its
    /// carrier (request body in, response body out for a bidirectional
    /// one) and hand it, these bytes replayed in front of the body, to
    /// [`Entry::take_over`]. Without a listener's fallback the verdict is
    /// [`Admit::Stall`].
    TakeOver(Vec<u8>),
    /// Stall it ([`Entry::stall`]), then end it without a response.
    Stall,
    /// End it at once.
    Close,
}

/// What a bounded read of a prefix gave.
enum Read {
    /// The bytes, and whether the carrier ended short of the length asked.
    Got(Vec<u8>, bool),
    /// The peek timeout passed first: the bytes read so far.
    Late(Vec<u8>),
    /// The listener stopped taking carriers.
    Closed,
}

/// Why a decision gave no verdict.
enum NoDecision {
    /// Not within the peek timeout.
    Late,
    /// It panicked, or the listener stopped taking carriers.
    Closed,
}

/// What a carrier's prefix is to the listener's sessions
/// ([`ListenerAdapter::join_prefix`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JoinPrefix {
    /// A Join Hello whose Locator names a current session.
    Known,
    /// A Join Hello whose Locator names no current session.
    Unknown,
    /// Not a Join Hello, or a malformed one (a suite this build does not
    /// have, reserved mode bits, an empty Locator).
    NotJoin,
    /// The prefix ends inside the Hello's head: its total length.
    Need(usize),
}

/// The source of a carrier that its connection's admission accepted, for
/// the further carriers of that connection (the streams of a QUIC
/// connection): [`PipeHint::from_admitted`].
#[derive(Debug, Clone)]
pub struct Admitted {
    issuer: Weak<ListenShared>,
    source: SocketAddr,
    peer: SocketAddr,
    value: Option<AdmittedValue>,
}

impl Owner for Entry {
    type Table = ListenShared;
    fn authority(&mut self) -> &mut Authority<ListenShared> {
        &mut self.setup
    }
}

/// Marks requests whose server records the final HTTP fallback route.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct TrackRequestFallback;

/// Admission awaiting either an HTTP fallback dispatch or a not-found response.
#[doc(hidden)]
#[derive(Clone)]
pub struct RequestFallback(Arc<RequestFallbackCount>);

impl std::fmt::Debug for RequestFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestFallback").finish_non_exhaustive()
    }
}

struct RequestFallbackCount {
    shared: Arc<ListenShared>,
    variant: Option<Arc<str>>,
    settled: AtomicBool,
}

impl RequestFallbackCount {
    fn count(&self, outcome: Outcome) {
        if !self.settled.swap(true, Relaxed) {
            self.shared
                .counts
                .admission
                .count(outcome, self.variant.as_ref());
        }
    }
}

impl Drop for RequestFallbackCount {
    fn drop(&mut self) {
        self.count(Outcome::Closed);
    }
}

impl RequestFallback {
    /// Records the host dispatch or the server's targetless response.
    pub fn complete(self, has_target: bool) {
        self.0.count(if has_target {
            Outcome::Fallback
        } else {
            Outcome::Stalled
        });
    }
}

impl Entry {
    fn now(&self) -> Instant {
        self.shared.config.runtime.clock_domain.now()
    }

    /// The outer handshake bound for a connection delivering early streams.
    #[doc(hidden)]
    #[must_use]
    pub fn setup_deadline(&self) -> Option<Instant> {
        self.carrier.clock.carrier_deadline()
    }

    /// Starts admission (or the first record) before dispatch to another task.
    #[doc(hidden)]
    pub fn handshake_complete(&mut self) {
        if self.start().is_none() {
            self.carrier.clock.begin_first(self.now());
        }
    }

    fn new(
        shared: Arc<ListenShared>,
        clock: SetupClock,
        source: SocketAddr,
        peer: SocketAddr,
    ) -> Self {
        let info = CarrierInfo::new().with_source(source).with_peer(peer);
        let identity = CarrierIdentity {
            info,
            ..CarrierIdentity::default()
        };
        Self {
            carrier: CarrierSetup::new(shared.clone(), clock, identity),
            setup: Authority::listener(&shared),
            shared,
            key: 0,
            variant: None,
            source,
            peer,
            admitted: false,
            handshaken: true,
            admission_settled: false,
            stall_deadline: None,
            deferred: None,
            admission_evidence: None,
            fallback: None,
            fallback_end: None,
        }
    }

    /// Registers the host writer before dispatching an accepted response head.
    #[doc(hidden)]
    pub fn response_head(&mut self) -> (ResponseHead, oneshot::Receiver<()>) {
        let (sent, wait) = oneshot::channel();
        (
            ResponseHead {
                sent,
                _worker: self.setup.admission_worker(),
            },
            wait,
        )
    }

    /// The carrier's setup, for an adapter whose handshake lets it write
    /// before the handshake completes (TLS 1.3 half-RTT data): the
    /// parameters then leave with the server's first flight. `None` when the
    /// listener must see the carrier before any zmux byte: it has an
    /// admission ([`ListenerConfig::admission`]) or an inbound transform.
    #[doc(hidden)]
    #[must_use]
    pub fn early_setup(&self) -> Option<CarrierSetup> {
        (self.shared.admission.is_none() && self.shared.transform.is_none())
            .then(|| self.carrier.clone())
    }

    /// The carrier's source.
    #[must_use]
    pub fn source(&self) -> SocketAddr {
        self.source
    }

    /// The directly connected peer.
    #[must_use]
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// Whether the admission accepted it (or the listener has none).
    #[must_use]
    pub fn is_admitted(&self) -> bool {
        self.admitted
    }

    /// The admitted source of this carrier's connection, once its
    /// admission accepted it.
    #[must_use]
    pub fn admitted(&self) -> Option<Admitted> {
        self.admitted.then(|| Admitted {
            issuer: Arc::downgrade(&self.shared),
            source: self.source,
            peer: self.peer,
            value: self
                .admission_evidence
                .as_deref()
                .and_then(|evidence| evidence.value.clone()),
        })
    }

    /// Applies the listener's admission to a carrier once its outer
    /// handshake completed (or right away for one without), and acts on
    /// the decision: the accepted carrier, the bytes read given back in
    /// front, to be handed to [`Listener::handle_pipe`] with
    /// [`PipeHint::from_entry`]; `None` when it was not accepted, once it
    /// was handed to the listener's fallback
    /// ([`ListenerConfig::fallback`], a [`Takeover`](crate::Takeover); a
    /// stall without one) and the fallback completed, stalled, or closed.
    ///
    /// The prefix is read within the peek timeout and until the listener
    /// closes: up to [`Admission::peek`] bytes of a byte stream (more on
    /// [`AdmissionVerdict::More`]), or a message-framed carrier's first
    /// message, whole, at most [`Admission::max_message`] bytes (with a
    /// peek above 0, or after an upgrade's head deferred the decision). A
    /// longer message is closed without a decision, counted in
    /// [`AdmissionStats::too_large`] after an upgrade defers and in
    /// [`AdmissionStats::closed`] otherwise. So is a carrier whose first
    /// message does not come (it ends, fails, or sends an empty or a
    /// non-binary message), counted as closed, as is one the listener's
    /// close interrupts. `info` is the carrier's metadata (its source and
    /// peer are the entry's, its stage [`AdmissionStage::Carrier`] and its
    /// framing the carrier's), unless an upgrade's head deferred the
    /// decision ([`Entry::decide_upgrade`]): the head's is used then. Once
    /// the carrier is accepted, or without an admission, it is returned at
    /// once.
    pub async fn admit(&mut self, info: CarrierInfo, io: impl Into<AdmitIo>) -> Option<PipeIo> {
        match self.admission_result(info, io.into()).await {
            Ok(pipe) => pipe,
            Err(AdmissionEnd::Stalled(task)) => {
                let _ = task.await;
                None
            }
            Err(AdmissionEnd::Failed(_)) => None,
        }
    }

    // Some continues zmux setup; None means the fallback successfully served it.
    async fn admission_result(
        &mut self,
        info: CarrierInfo,
        mut io: AdmitIo,
    ) -> Result<Option<PipeIo>, AdmissionEnd> {
        if let Some(attachment) = io.attachment() {
            self.setup.bind(attachment);
        }
        if let Some((Some(metadata), _)) = &self.fallback {
            let metadata = metadata.clone();
            let prefix = io.given_back();
            return self
                .fall_back(metadata, prefix, io, Outcome::Takeover)
                .await
                .map(|()| None);
        }
        let deferred = self.deferred.take();
        let (adm, deadline) = match self.start() {
            Some((adm, deadline)) if !self.admitted => (adm, deadline),
            _ => {
                self.admitted = true;
                self.carrier.clock.begin_first(self.now());
                let given = io.given_back();
                return self
                    .make_pipe(io, given)
                    .map(Some)
                    .ok_or(AdmissionEnd::Failed(HandleError::SetupFailed));
            }
        };
        // Reading and deciding can hold large host and carrier state.
        // A listener without admission never allocates that setup future.
        Box::pin(self.admit_carrier(info, io, deferred, adm, deadline)).await
    }

    async fn admit_carrier(
        &mut self,
        info: CarrierInfo,
        mut io: AdmitIo,
        deferred: Option<CarrierInfo>,
        adm: Admission,
        deadline: Option<Instant>,
    ) -> Result<Option<PipeIo>, AdmissionEnd> {
        let framing = io.framing();
        let records = framing == Framing::Records;
        let mut info = match &deferred {
            Some(head) => head.clone(),
            None => self.carrier_info(info, AdmissionStage::Carrier),
        };
        info.framing = framing;
        let mut prefix = io.given_back();
        if records && (adm.peek() > 0 || deferred.is_some()) {
            let oversized = if deferred.is_some() {
                Outcome::TooLarge
            } else {
                Outcome::Closed
            };
            let ticket = adm.ticket_verifier().map(|(_, reject)| reject);
            let fallback_or_stall =
                ticket.is_some_and(|reject| reject != crate::PrefixRejection::Close);
            if prefix.is_empty() {
                let Some(r) = io.reader() else {
                    self.settle_admission(Outcome::Closed, None);
                    return Err(HandleError::NotAdmitted.into());
                };
                let listener = self.listener();
                let read = read_message(
                    r,
                    if fallback_or_stall {
                        crate::MAX_ADMISSION_MESSAGE
                    } else {
                        adm.max_message()
                    },
                    &self.shared.config.runtime.clock_domain,
                    deadline,
                );
                match until(listener.adapter().closed(), read).await {
                    Some(FirstMessage::Message(m) | FirstMessage::TooLarge(Some(m))) => prefix = m,
                    Some(FirstMessage::TooLarge(None)) => {
                        if let Some(reject) = ticket {
                            if self.reject_without_handoff(reject, oversized) == Admit::Stall {
                                return Err(self.stall_io(io, false));
                            }
                        } else {
                            self.settle_admission(oversized, None);
                        }
                        return Err(HandleError::NotAdmitted.into());
                    }
                    Some(FirstMessage::Late) => {
                        let route = self.ticket_rejection(&info, &adm, prefix, false, true);
                        return self.finish_carrier(route, info, io).await;
                    }
                    Some(FirstMessage::Failed) | None => {
                        self.settle_admission(Outcome::Closed, None);
                        return Err(HandleError::NotAdmitted.into());
                    }
                }
            }
            if prefix.len() > adm.max_message() {
                if let Some(reject) = ticket {
                    let route = self.finish(reject.verdict(), None, &info, prefix, false);
                    return self.finish_carrier(route, info, io).await;
                }
                self.settle_admission(oversized, None);
                return Err(HandleError::NotAdmitted.into());
            }
        } else if !records
            && prefix.len() < adm.peek()
            && let Some(r) = io.reader()
        {
            match self.read_bounded(prefix, adm.peek(), r, deadline).await {
                Read::Got(p, _) => prefix = p,
                Read::Late(p) => {
                    let verdict = self.ticket_rejection(&info, &adm, p, false, deferred.is_some());
                    return self.finish_carrier(verdict, info, io).await;
                }
                Read::Closed => {
                    self.settle_admission(Outcome::Closed, None);
                    return Err(HandleError::NotAdmitted.into());
                }
            }
        }
        let reader = if records { None } else { io.reader() };
        let verdict = self.decide_on(&info, prefix, reader, false).await;
        self.finish_carrier(verdict, info, io).await
    }

    async fn finish_carrier(
        &mut self,
        verdict: Admit,
        info: CarrierInfo,
        io: AdmitIo,
    ) -> Result<Option<PipeIo>, AdmissionEnd> {
        let takeover = matches!(verdict, Admit::TakeOver(_));
        match verdict {
            Admit::Accept(rest) => self
                .make_pipe(io, rest)
                .map(Some)
                .ok_or(AdmissionEnd::Failed(HandleError::SetupFailed)),
            Admit::Fallback(replay) | Admit::TakeOver(replay) => {
                let outcome = if takeover {
                    Outcome::Takeover
                } else {
                    Outcome::Fallback
                };
                self.fall_back(info, replay, io, outcome)
                    .await
                    .map(|()| None)
            }
            Admit::Stall => Err(self.stall_io(io, true)),
            Admit::Close | Admit::Defer => Err(HandleError::NotAdmitted.into()),
        }
    }

    /// [`Entry::admit`] for an adapter whose first carrier comes after the
    /// carrier's head decision or its outer handshake: `first` completes an
    /// HTTP upgrade or waits for the carrier (the first stream of a QUIC
    /// connection or a WebTransport session) and yields it.
    ///
    /// Unless the head was accepted already (or there is no admission),
    /// `first` runs within the peek timeout, counted from the head's
    /// decision ([`AdmissionVerdict::Defer`]) or from the end of the outer
    /// handshake (now, when nothing started it), and until the listener
    /// closes. If the first carrier does not arrive in time, ticket admission
    /// stalls for Stall or Fallback and closes for Close. Without a ticket
    /// policy this counts as timed out ([`AdmissionStats::peek_timed_out`]).
    /// An intervening listener close or outer handshake failure ends the
    /// attempt. An available carrier passes the admission as with
    /// [`Entry::admit`], `info` its metadata unless the head deferred the
    /// decision. Once accepted, the wait for the first carrier uses
    /// the remaining first-record budget. A carrier failure counts as
    /// a setup failure. On `None` the adapter closes what it
    /// upgraded.
    pub async fn admit_first<F>(&mut self, info: CarrierInfo, first: F) -> Option<PipeIo>
    where
        F: Future<Output = io::Result<AdmitIo>>,
    {
        self.admit_first_with_info(async { Ok((info, first.await?)) })
            .await
    }

    /// First-carrier admission when its metadata becomes available with the I/O.
    #[doc(hidden)]
    pub async fn admit_first_with_info<F>(&mut self, first: F) -> Option<PipeIo>
    where
        F: Future<Output = io::Result<(CarrierInfo, AdmitIo)>>,
    {
        let use_peek = !self.admitted && self.shared.admission.is_some();
        let deadline = if use_peek {
            self.start()?.1
        } else {
            let clock = &self.carrier.clock;
            clock
                .first_deadline()
                .map_or_else(|| clock.carrier_deadline(), |first| first.0)
        };
        let result = {
            let listener = self.listener();
            let mut first = std::pin::pin!(first);
            let first = until(
                sleep::<Tokio>(&self.shared.config.runtime.clock_domain, deadline),
                first.as_mut(),
            );
            until(listener.adapter().closed(), first).await
        };
        let ticket = self
            .shared
            .admission
            .as_ref()
            .and_then(Admission::ticket_verifier)
            .map(|(_, reject)| reject);
        let outcome = match result {
            Some(Some(Ok((info, io)))) => {
                if !use_peek || !self.elapsed(deadline) || ticket.is_some() {
                    return self.admit(info, io).await;
                }
                Outcome::PeekTimedOut
            }
            Some(_) if use_peek && ticket.is_none() && self.elapsed(deadline) => {
                Outcome::PeekTimedOut
            }
            Some(None) if !use_peek => {
                self.carrier.count(&HandleError::TimedOut);
                return None;
            }
            _ if !use_peek => {
                self.carrier.count(&HandleError::SetupFailed);
                return None;
            }
            Some(Some(Err(_))) => Outcome::HandshakeFailed,
            Some(None) => Outcome::PeekTimedOut,
            None => Outcome::Closed,
        };
        // Counted here: the deferral, if any, ends without its decision.
        self.deferred = None;
        self.fallback.take();
        if matches!(outcome, Outcome::PeekTimedOut)
            && let Some(reject) = ticket
        {
            if self.reject_without_handoff(reject, outcome) == Admit::Stall {
                self.stall_local(()).await;
            }
        } else {
            self.settle_current_admission(outcome);
        }
        None
    }

    /// The listener's decision on an HTTP request whose body (or nothing
    /// after its head) is the carrier, before anything is answered: up to
    /// [`Admission::peek`] bytes of `body` are read within the peek
    /// timeout and until the listener closes (more on
    /// [`AdmissionVerdict::More`]), and the decision is taken on them with
    /// `info` (the request head among it; its source and peer the entry's).
    /// A request without a body (`None`, or one that ends before its first
    /// byte) is decided on its head ([`AdmissionStage::Head`]). A late
    /// ticket on a protected entry uses the entry's refusal policy. For
    /// other admissions a late prefix closes the request. Without an
    /// admission it accepts at once. On `Admit::Fallback`, record the
    /// dispatch or not-found response with [`Entry::complete_request_fallback`].
    pub async fn decide_request<R>(&mut self, info: CarrierInfo, body: Option<&mut R>) -> Admit
    where
        R: AsyncRead + Unpin + Send,
    {
        let Some((adm, deadline)) = self.start() else {
            self.carrier.clock.begin_first(self.now());
            self.admitted = true;
            return Admit::Accept(Vec::new());
        };
        let mut info = self.carrier_info(info, AdmissionStage::Carrier);
        let mut prefix = Vec::new();
        let mut reader: Option<&mut (dyn AsyncRead + Unpin + Send)> = None;
        match body {
            None => info.stage = AdmissionStage::Head,
            Some(r) if adm.peek() > 0 => {
                match self
                    .read_bounded(Vec::new(), adm.peek(), &mut *r, deadline)
                    .await
                {
                    Read::Got(p, ended) if p.is_empty() && ended => {
                        info.stage = AdmissionStage::Head;
                    }
                    Read::Got(p, _) => {
                        prefix = p;
                        reader = Some(r);
                    }
                    Read::Late(p) => return self.ticket_rejection(&info, &adm, p, true, true),
                    Read::Closed => {
                        self.settle_admission(Outcome::Closed, None);
                        return Admit::Close;
                    }
                }
            }
            Some(r) => reader = Some(r),
        }
        self.decide_on(&info, prefix, reader, true).await
    }

    /// The listener's decision on the head of an HTTP upgrade (WebSocket,
    /// WebTransport), before anything is answered: `info` carries the
    /// request head (its source and peer the entry's; its stage
    /// [`AdmissionStage::Head`] and [`CarrierInfo::upgrade`] are set here).
    /// [`Admit::Defer`] defers the decision to the carrier: complete the
    /// upgrade and admit the carrier with [`Entry::admit_first`], which
    /// decides again with the same metadata at
    /// [`AdmissionStage::Carrier`]; the peek timeout runs on meanwhile.
    /// Without an admission it accepts at once.
    pub async fn decide_upgrade(&mut self, info: CarrierInfo) -> Admit {
        let info = self.carrier_info(info, AdmissionStage::Head).with_upgrade();
        let admit = self
            .decide_on(&info, Vec::new(), None::<&mut tokio::io::Empty>, true)
            .await;
        if admit == Admit::Defer {
            self.deferred = Some(info.with_stage(AdmissionStage::Carrier));
        }
        admit
    }

    /// One outer handshake operation before carrier handoff. A stopped listener
    /// or expired handshake drops the operation while the entry still owns its slot.
    #[doc(hidden)]
    pub async fn setup_step<F: Future>(&self, work: F) -> Option<F::Output> {
        let l = self.listener();
        super::setup::while_open(
            l.adapter().closed(),
            super::setup::while_open(
                sleep::<Tokio>(
                    &self.shared.config.runtime.clock_domain,
                    self.setup_deadline(),
                ),
                work,
            ),
        )
        .await
        .flatten()
    }

    /// Waits for a takeover response head to be written before committing the handoff.
    #[doc(hidden)]
    pub async fn takeover_head(&mut self, written: impl Future<Output = bool>) -> bool {
        let clock = &self.carrier.clock;
        let deadline = clock
            .admission_deadline()
            .map_or_else(|| clock.carrier_deadline(), |peek| peek.0);
        let listener = self.listener();
        let write = super::setup::while_open(
            sleep::<Tokio>(&self.shared.config.runtime.clock_domain, deadline),
            written,
        );
        let outcome = match super::setup::while_open(listener.adapter().closed(), write).await {
            Some(Some(true)) => return true,
            Some(Some(false)) => Outcome::HandshakeFailed,
            Some(None) => Outcome::PeekTimedOut,
            None => Outcome::Closed,
        };
        self.settle_current_admission(outcome);
        false
    }

    /// Completes an upgrade within the deadline of its pending admission.
    #[doc(hidden)]
    pub async fn upgrade_step<F, T>(&mut self, work: F) -> Option<io::Result<T>>
    where
        F: Future<Output = io::Result<T>>,
    {
        if self.admitted || self.shared.admission.is_none() {
            return self.setup_step(work).await;
        }
        let (_, deadline) = self.start()?;
        let listener = self.listener();
        let response = super::setup::while_open(
            sleep::<Tokio>(&self.shared.config.runtime.clock_domain, deadline),
            work,
        );
        let outcome = match until(listener.adapter().closed(), response).await {
            Some(Some(value)) => {
                if value.is_err() {
                    self.settle_admission(Outcome::HandshakeFailed, None);
                }
                return Some(value);
            }
            Some(None) => Outcome::PeekTimedOut,
            None => Outcome::Closed,
        };
        self.deferred = None;
        self.fallback.take();
        self.settle_current_admission(outcome);
        None
    }

    /// The entry's listener, for its close.
    fn listener(&self) -> Listener {
        Listener {
            shared: self.shared.clone(),
        }
    }

    /// `info` with the entry's source and peer, at `stage`, a byte stream.
    fn carrier_info(&self, info: CarrierInfo, stage: AdmissionStage) -> CarrierInfo {
        info.with_source(self.source)
            .with_peer(self.peer)
            .with_stage(stage)
            .with_framing(Framing::ByteStream)
    }

    /// The deadline of the admission, started at the first call: the end
    /// of the outer handshake. No timeout, or one beyond the clock's range,
    /// never ends.
    fn start(&mut self) -> Option<(Admission, Option<Instant>)> {
        self.handshaken = true;
        let adm = self.shared.admission.clone()?;
        let deadline = self.carrier.clock.admission(self.now(), adm.peek_timeout());
        Some((adm, deadline))
    }

    fn elapsed(&self, deadline: Option<Instant>) -> bool {
        deadline.is_some_and(|at| self.shared.config.runtime.clock_domain.now() >= at)
    }

    /// Reads `prefix` on to `need` bytes from `r`, by `deadline` and
    /// until the listener closes.
    async fn read_bounded<R>(
        &self,
        prefix: Vec<u8>,
        need: usize,
        r: &mut R,
        deadline: Option<Instant>,
    ) -> Read
    where
        R: AsyncRead + Unpin + Send + ?Sized,
    {
        let listener = self.listener();
        let read = read_more(
            prefix,
            need,
            r,
            &self.shared.config.runtime.clock_domain,
            deadline,
        );
        match until(listener.adapter().closed(), read).await {
            None => Read::Closed,
            Some((p, true)) => Read::Late(p),
            Some((p, false)) => {
                let ended = p.len() < need;
                Read::Got(p, ended)
            }
        }
    }

    fn settle_admission(&mut self, outcome: Outcome, variant: Option<&Arc<str>>) {
        if !std::mem::replace(&mut self.admission_settled, true) {
            self.shared.counts.admit(outcome, variant);
            // What the admission did not accept counts there only.
            if outcome != Outcome::Accepted {
                self.carrier.settle();
            }
        }
    }

    /// The admission ends without a decision of its own, if it has not: the
    /// carrier counts there, as the step it was in ended.
    fn abandon_admission(&mut self) {
        if self.shared.admission.is_none() || self.admission_settled {
            return;
        }
        let outcome = if self.handshaken {
            match self.carrier.clock.admission_deadline() {
                Some(peek) if self.elapsed(peek.0) => Outcome::PeekTimedOut,
                Some(_) => Outcome::Closed,
                None => return,
            }
        } else if self.setup.checkpoint().is_ok() {
            Outcome::HandshakeFailed
        } else {
            Outcome::Closed
        };
        self.settle_current_admission(outcome);
    }

    /// The carrier leaves this entry's hands without a decision of its own:
    /// whoever has it now counts it.
    fn admission_handed_on(&mut self) {
        self.admission_settled = true;
        self.carrier.settle();
    }

    fn settle_current_admission(&mut self, outcome: Outcome) {
        let variant = self.variant.take();
        self.settle_admission(outcome, variant.as_ref());
    }

    /// A prefix timeout can route an ordinary byte stream to fallback.
    fn late_outcome(
        &mut self,
        prefix: Vec<u8>,
        suppress: bool,
        variant: Option<Arc<str>>,
    ) -> Admit {
        let fallback = self
            .shared
            .admission
            .as_ref()
            .is_some_and(Admission::fallback_on_peek_timeout);
        if fallback && !suppress {
            if self.shared.fallback.is_none() {
                return self.reserve_stall(variant.as_ref());
            }
            self.variant = variant;
            return Admit::Fallback(prefix);
        }
        self.settle_admission(Outcome::PeekTimedOut, None);
        Admit::Close
    }

    fn ticket_rejection(
        &mut self,
        info: &CarrierInfo,
        admission: &Admission,
        prefix: Vec<u8>,
        request: bool,
        suppress_timeout_fallback: bool,
    ) -> Admit {
        if let Some((_, reject)) = admission.ticket_verifier() {
            self.finish(reject.verdict(), None, info, prefix, request)
        } else {
            self.late_outcome(prefix, suppress_timeout_fallback, None)
        }
    }

    /// A live carrier without a replayable admission input can only stall or close.
    fn reject_without_handoff(&mut self, reject: crate::PrefixRejection, closed: Outcome) -> Admit {
        if reject == crate::PrefixRejection::Close {
            self.settle_admission(closed, None);
            Admit::Close
        } else {
            self.reserve_stall(None)
        }
    }

    /// The decision on `prefix` at `info`'s stage, again on a longer one
    /// read from `reader` (a byte stream) after each
    /// [`AdmissionVerdict::More`], within the peek timeout and until the
    /// listener closes, counted once it is final ([`Admit::Defer`] is not:
    /// the decision then is the carrier's). `request`: an HTTP request,
    /// which a late prefix closes.
    async fn decide_on<R>(
        &mut self,
        info: &CarrierInfo,
        mut prefix: Vec<u8>,
        mut reader: Option<&mut R>,
        request: bool,
    ) -> Admit
    where
        R: AsyncRead + Unpin + Send + ?Sized,
    {
        let Some((adm, deadline)) = self.start() else {
            self.carrier.clock.begin_first(self.now());
            self.admitted = true;
            return Admit::Accept(prefix);
        };
        let suppress_timeout_fallback = request || info.upgrade;
        if let Some((_, reject)) = adm.ticket_verifier()
            && info.is_early_data()
        {
            return self.finish(reject.verdict(), None, info, prefix, request);
        }
        if info.is_head() && info.upgrade && adm.defers_ticket_upgrade() {
            return Admit::Defer;
        }
        // An exporter whose values come later is resolved first, within the
        // peek deadline and the listener's life: a decision reads its values
        // synchronously ([`CarrierInfo::export`]).
        if let Some(e) = info.exporter().filter(|e| !e.is_resolved()) {
            let resolve = timeout(
                &self.shared.config.runtime.clock_domain,
                deadline,
                e.resolve(),
            );
            match until(self.listener().adapter().closed(), resolve).await {
                Some(Some(())) => {}
                Some(None) => {
                    let records = info.framing == Framing::Records;
                    return self.ticket_rejection(
                        info,
                        &adm,
                        prefix,
                        request,
                        suppress_timeout_fallback || records,
                    );
                }
                None => {
                    self.settle_admission(Outcome::Closed, None);
                    return Admit::Close;
                }
            }
        }
        if let Some((verifier, reject)) = adm.ticket_verifier() {
            let clock = self.shared.config.runtime.clock_domain.clone();
            let attempt = crate::PrefixDeadline::new(clock.clone(), deadline);
            let listener = self.listener();
            let worker = self.setup.admission_worker();
            let work = crate::proto::decision::host_future(|| {
                verifier.redeem(info, &prefix, attempt, worker)
            });
            let result = until(listener.adapter().closed(), timeout(&clock, deadline, work)).await;
            let verdict = match result {
                Some(Some(Some(Some((skip, principal))))) if !self.elapsed(deadline) => {
                    if let Some(id) = principal {
                        self.admission_evidence
                            .get_or_insert_with(Box::default)
                            .bound_prefix = Some(id);
                    }
                    AdmissionVerdict::accept(skip)
                }
                Some(_) => reject.verdict(),
                None => {
                    self.settle_admission(Outcome::Closed, None);
                    return Admit::Close;
                }
            };
            return self.finish(verdict, None, info, prefix, request);
        }
        let mut short = false;
        loop {
            let decision = match self
                .call_decide(&adm, info.clone(), &prefix, deadline)
                .await
            {
                Ok(d) => d,
                Err(NoDecision::Late) => {
                    self.settle_admission(Outcome::PeekTimedOut, None);
                    return Admit::Close;
                }
                Err(NoDecision::Closed) => {
                    self.settle_admission(Outcome::Closed, None);
                    return Admit::Close;
                }
            };
            let crate::AdmissionDecision { verdict, variant } = decision;
            let round = Round {
                stage: info.stage,
                framing: info.framing,
                upgrade: info.upgrade,
                len: prefix.len(),
                can_read: reader.is_some(),
                short,
                max_peek: adm.max_peek(),
            };
            match step(verdict, &round) {
                Step::Defer => return Admit::Defer,
                Step::Read(need) => {
                    let Some(r) = reader.as_deref_mut() else {
                        unreachable!("a read without a reader");
                    };
                    match self.read_bounded(prefix, need, r, deadline).await {
                        Read::Got(p, ended) => (prefix, short) = (p, ended),
                        Read::Late(p) => {
                            return self.late_outcome(p, suppress_timeout_fallback, variant);
                        }
                        Read::Closed => {
                            self.settle_admission(Outcome::Closed, variant.as_ref());
                            return Admit::Close;
                        }
                    }
                }
                Step::Final(v) => {
                    return self.finish(v, variant, info, prefix, request);
                }
            }
        }
    }

    /// One call of the decision, within the peek timeout and until the
    /// listener closes.
    async fn call_decide(
        &mut self,
        adm: &Admission,
        info: CarrierInfo,
        prefix: &[u8],
        deadline: Option<Instant>,
    ) -> Result<crate::AdmissionDecision, NoDecision> {
        // A synchronous decision panics in the call itself.
        let decide = crate::Decision::catch(|| {
            adm.decider()
                .expect("host admission decider")
                .decide_with_worker(info, prefix, &mut || self.setup.admission_worker())
        });
        let later = match decide {
            None => return Err(NoDecision::Closed),
            Some(crate::Decision::Now(d)) => {
                return if self.elapsed(deadline) {
                    Err(NoDecision::Late)
                } else {
                    Ok(d)
                };
            }
            Some(later @ crate::Decision::Later(_)) => later,
        };
        let listener = self.listener();
        let timed = timeout(
            &self.shared.config.runtime.clock_domain,
            deadline,
            later.settle(),
        );
        match until(listener.adapter().closed(), timed).await {
            Some(Some(Some(_))) if self.elapsed(deadline) => Err(NoDecision::Late),
            Some(Some(Some(d))) => Ok(d),
            Some(None) => Err(NoDecision::Late),
            // Panicked, or cancelled with the listener.
            Some(Some(None)) | None => Err(NoDecision::Closed),
        }
    }

    /// Counts a final verdict and keeps an acceptance's value and label.
    fn finish(
        &mut self,
        verdict: AdmissionVerdict,
        variant: Option<Arc<str>>,
        info: &CarrierInfo,
        mut prefix: Vec<u8>,
        request: bool,
    ) -> Admit {
        match verdict {
            AdmissionVerdict::Accept { skip, value } => {
                self.carrier.clock.begin_first(self.now());
                self.settle_admission(Outcome::Accepted, variant.as_ref());
                self.admitted = true;
                self.carrier.describe(|c| c.info = info.clone());
                if value.is_some() {
                    self.admission_evidence
                        .get_or_insert_with(Box::default)
                        .value = value;
                }
                self.variant = variant;
                prefix.drain(..skip);
                Admit::Accept(prefix)
            }
            AdmissionVerdict::Fallback { value } => {
                if request
                    && Setup::new(&mut self.setup, ())
                        .claim(Transfer::Fallback)
                        .is_err()
                {
                    return Admit::Close;
                }
                if !request && self.shared.fallback.is_none() {
                    return self.reserve_stall(variant.as_ref());
                }
                self.variant = variant;
                self.fallback = Some((None, value));
                Admit::Fallback(prefix)
            }
            AdmissionVerdict::Takeover { value } => {
                if self.shared.fallback.is_none() {
                    return self.reserve_stall(variant.as_ref());
                }
                self.variant = variant;
                self.fallback = Some((Some(info.clone()), value));
                Admit::TakeOver(prefix)
            }
            AdmissionVerdict::Stall => self.reserve_stall(variant.as_ref()),
            _ => {
                self.settle_admission(Outcome::Closed, variant.as_ref());
                Admit::Close
            }
        }
    }

    fn reserve_stall(&mut self, variant: Option<&Arc<str>>) -> Admit {
        if self.start_stall() {
            self.settle_admission(Outcome::Stalled, variant);
            Admit::Stall
        } else {
            self.settle_admission(Outcome::StallOverflow, variant);
            Admit::Close
        }
    }

    /// Transfers responsibility for recording the HTTP fallback outcome.
    #[doc(hidden)]
    pub fn request_fallback(&mut self) -> Option<RequestFallback> {
        if self.admission_settled || !matches!(self.fallback, Some((None, _))) {
            return None;
        }
        self.admission_handed_on();
        Some(RequestFallback(Arc::new(RequestFallbackCount {
            shared: self.shared.clone(),
            variant: self.variant.take(),
            settled: AtomicBool::new(false),
        })))
    }

    /// Records an HTTP fallback on dispatch or when the adapter answers 404.
    #[doc(hidden)]
    pub fn complete_request_fallback(&mut self, has_target: bool) {
        if let Some(outcome) = self.request_fallback() {
            outcome.complete(has_target);
        }
    }

    fn make_pipe(&mut self, io: AdmitIo, rest: Vec<u8>) -> Option<PipeIo> {
        self.host(|| io.into_pipe(rest))
    }

    /// Runs the adapter's setup callback and settles a panic at this admission.
    #[doc(hidden)]
    pub fn host<T>(&mut self, call: impl FnOnce() -> T) -> Option<T> {
        let value = crate::proto::decision::host(call);
        if value.is_none() && self.setup.host_failed().is_ok() {
            if self.shared.admission.is_some() && !self.admission_settled && !self.admitted {
                let outcome = if self.handshaken {
                    Outcome::Closed
                } else {
                    Outcome::HandshakeFailed
                };
                self.settle_current_admission(outcome);
            }
            self.carrier.count(&HandleError::SetupFailed);
            self.handshaken = true;
        }
        value
    }

    /// Hands `io`, `replay` in front, to the listener's fallback, its slots
    /// given back first, until the fallback completes.
    async fn fall_back(
        &mut self,
        info: CarrierInfo,
        replay: Vec<u8>,
        io: AdmitIo,
        outcome: Outcome,
    ) -> Result<(), AdmissionEnd> {
        let listener = self.listener();
        let io = Setup::new(&mut self.setup, io);
        let committed = || {
            let (_, value) = self.fallback.take().unwrap_or_default();
            self.admission_settled = true;
            self.carrier.settle();
            let shared = self.shared.clone();
            let variant = self.variant.take();
            let dispatched = move || shared.counts.admit(outcome, variant.as_ref());
            (value, dispatched)
        };
        let served = listener
            .adapter()
            .hand_over(info, io, replay, committed)
            .await?;
        self.fallback_end = Some(if served.detached {
            FallbackEnd::Detached
        } else {
            FallbackEnd::Returned
        });
        match served.error {
            Some(error) => Err(HandleError::Fallback(crate::proto::listener::FallbackError(
                Arc::new(error),
            ))
            .into()),
            None => Ok(()),
        }
    }

    /// Hands a request carrier the admission gave to the listener's
    /// fallback ([`Admit::TakeOver`]) over: `io`, its carrier, `replay` in
    /// front, its slots given back first, until the fallback's future
    /// completed. The adapter answered the request as an accepted
    /// carrier's before, and closes what it holds of the request after,
    /// unless the host detached it ([`Entry::is_detached`]). Nothing
    /// happens on an entry the admission did not hand over so.
    pub async fn take_over(&mut self, io: impl Into<AdmitIo>, replay: Vec<u8>) {
        let Some((Some(info), _)) = &self.fallback else {
            return;
        };
        let info = info.clone();
        let _ = self
            .fall_back(info, replay, io.into(), Outcome::Takeover)
            .await;
    }

    /// Whether the host detached the carrier the listener's fallback took
    /// over ([`Takeover::detach`](crate::Takeover::detach)): its adapter
    /// then leaves what it holds of it (a QUIC connection, a WebTransport
    /// session, an HTTP request) to the host, instead of closing it.
    #[must_use]
    pub fn is_detached(&self) -> bool {
        matches!(self.fallback_end, Some(FallbackEnd::Detached))
    }

    /// Consumes a shared connection's failed entry. Once fallback took the
    /// connection, its return guard or the detached host owns the close.
    #[doc(hidden)]
    pub fn end_unclaimed_connection(mut self, close: impl FnOnce()) {
        if self.fallback_end.is_none() {
            self.host(close);
        }
    }

    /// The closed listener takes nothing more: refused, unless the carrier
    /// was still before its admission, which then counts it.
    fn refuse(&mut self) {
        self.abandon_admission();
        self.carrier.count(&HandleError::Refused);
    }

    /// [`ListenerAdapter::reserve_memory`] for this carrier. Without the room
    /// the listener refused it at a limit, and it counts as such
    /// ([`ListenerStats::refused`]) and nowhere else.
    ///
    /// # Errors
    ///
    /// The listener's budget has insufficient room: the entry is to be
    /// dropped or released.
    pub fn reserve_memory(&mut self, bytes: u64) -> io::Result<MemoryCharge> {
        let charge = self.shared.reserve_memory(bytes);
        if charge.is_err() {
            self.carrier.count(&HandleError::Refused);
            self.admission_settled = true;
        }
        charge
    }

    /// Whether an admission decided on the carrier, on its own metadata.
    fn decided(&self) -> bool {
        self.admitted && self.shared.admission.is_some() && self.admission_settled
    }

    /// Stalls `io` ([`Entry::stall`]), then ends its sending half
    /// gracefully, within [`DRAIN_LIMIT`](super::tokio::DRAIN_LIMIT).
    fn stall_io(&mut self, io: AdmitIo, discard_input: bool) -> AdmissionEnd {
        if self.start_stall()
            && let Some(mut stall) = self.setup.stalled(io)
        {
            let shared = self.shared.clone();
            let deadline = self.stall_deadline;
            AdmissionEnd::Stalled(tokio::spawn(async move {
                let records = stall.carrier_mut().framing() == Framing::Records;
                let slot = stall.slot();
                if let Some(closed) = stall.carrier_mut().stall_until.take() {
                    super::setup::while_open(
                        closed,
                        Self::stall_reading(&shared, deadline, slot, None, false),
                    )
                    .await;
                } else {
                    let reader = if discard_input {
                        stall.carrier_mut().reader()
                    } else {
                        None
                    };
                    Self::stall_reading(&shared, deadline, slot, reader, records).await;
                }
                let _ =
                    tokio::time::timeout(super::tokio::DRAIN_LIMIT, stall.carrier_mut().shutdown())
                        .await;
                drop(stall);
            }))
        } else {
            AdmissionEnd::Failed(HandleError::NotAdmitted)
        }
    }

    /// Counts the carrier as stalled: `false` when the listener closed,
    /// the source has `max_pending_per_source - 1` stalled carriers, or
    /// the listener's stalled carriers hold half of `max_pending`.
    fn start_stall(&mut self) -> bool {
        if self.setup.stalling() {
            return true;
        }
        let admitted = {
            let mut st = self.shared.lock();
            !st.closed && self.setup.slot().is_some_and(|s| st.core.stall(s))
        };
        if !admitted || self.setup.stall().is_err() {
            return false;
        }
        self.stall_deadline = self.stall_limit();
        true
    }

    fn stall_limit(&self) -> Option<Instant> {
        let started = self.shared.config.runtime.clock_domain.now();
        let adm = self.shared.admission.as_ref()?;
        let (min, max) = adm.stall_interval();
        let mac = self.shared.stall_key.mac(&[&self.key.to_be_bytes()]);
        let mut v = [0u8; 16];
        v.copy_from_slice(&mac[..16]);
        let span = max.saturating_sub(min).as_nanos() + 1;
        let off = u64::try_from(u128::from_be_bytes(v) % span).unwrap_or(u64::MAX);
        let duration = min.saturating_add(Duration::from_nanos(off));
        started.checked_add(duration)
    }

    fn stall_end(shared: &ListenShared, slot: Slot) -> Closing<'_> {
        Closing {
            shared,
            id: None,
            slot: Some(slot),
            ticket: None,
        }
    }

    /// Commits an admitted shared connection before its stream accept loop starts.
    #[doc(hidden)]
    pub fn hand_off_connection(mut self) -> Result<(), HandleError> {
        Setup::new(&mut self.setup, ()).publish(|()| Ok(()))?;
        // Its streams enter the listener one by one.
        self.carrier.settle();
        Ok(())
    }

    /// Gives the slots back without counting anything: for a carrier that
    /// will not be one after all (an HTTP request that turned out to
    /// belong to a carrier already set up), read as far as it goes.
    pub fn release(mut self) {
        self.handshaken = true;
        self.deferred = None;
        self.admission_handed_on();
        let _ = self.setup.give_back();
    }

    /// Stalls a request owned by the calling executor, including borrowed bodies.
    #[doc(hidden)]
    pub async fn stall_local<C>(&mut self, carrier: C) {
        if self.start_stall()
            && let Some(stall) = self.setup.stalled(carrier)
        {
            Self::stall_reading(&self.shared, self.stall_deadline, stall.slot(), None, false).await;
            drop(stall);
        }
    }

    /// Hands an adapter-owned request to listener stall cleanup. Dropping its
    /// observer ends that request; the task releases its slot after the reader.
    #[doc(hidden)]
    pub fn stall_request<R, F, W>(
        &mut self,
        reader: Option<R>,
        finish: F,
    ) -> impl Future<Output = ()> + use<R, F, W>
    where
        R: AsyncRead + Unpin + Send + 'static,
        F: FnOnce(Option<R>) -> W + Send + 'static,
        W: Future<Output = ()> + Send,
    {
        let (mut result, observe) = oneshot::channel();
        if self.start_stall()
            && let Some(mut stall) = self.setup.stalled(reader)
        {
            let shared = self.shared.clone();
            let deadline = self.stall_deadline;
            tokio::spawn(async move {
                let slot = stall.slot();
                let reader = stall
                    .carrier_mut()
                    .as_mut()
                    .map(|r| r as &mut (dyn AsyncRead + Unpin + Send));
                super::setup::while_open(
                    result.closed(),
                    Self::stall_reading(&shared, deadline, slot, reader, false),
                )
                .await;
                let end = stall.carrier_mut().take();
                let _ = tokio::time::timeout(
                    super::tokio::DRAIN_LIMIT,
                    crate::proto::decision::host_future(|| finish(end)),
                )
                .await;
                drop(stall);
                let _ = result.send(());
            });
        }
        async move {
            let _ = observe.await;
        }
    }

    /// Stalls a carrier the admission did not accept ([`Admit::Stall`] of
    /// an HTTP request): reads and discards what arrives on `reader` (or
    /// only waits, without one) until it ends, fails, the listener
    /// closes, or a duration in the admission's stall interval has passed,
    /// a function of the source alone for the listener's lifetime (a keyed
    /// MAC of the source, aggregated to its prefix as for every per-source
    /// limit, [`ListenerLimits::source_prefix_v4`]), or a new
    /// carrier that found every slot of the listener taken evicts it. The
    /// slots stay held meanwhile, until the entry is dropped. The caller
    /// then ends the carrier and drops the entry. [`Entry::admit`] stalls
    /// the carriers it decides on itself.
    ///
    /// A source stalls at most `max_pending_per_source - 1` carriers at
    /// once ([`ListenerLimits::max_pending_per_source`]), and the listener
    /// at most half of [`ListenerLimits::max_pending`]: beyond them, a
    /// [`AdmissionVerdict::Stall`] is [`Admit::Close`] (counted in
    /// [`AdmissionStats::stall_overflow`]).
    pub async fn stall<R>(&mut self, reader: Option<&mut R>)
    where
        R: AsyncRead + Unpin + Send,
    {
        if !self.start_stall() {
            return;
        }
        let Some(slot) = self.setup.slot() else {
            return;
        };
        Self::stall_reading(
            &self.shared,
            self.stall_deadline,
            slot,
            reader.map(|r| r as &mut (dyn AsyncRead + Unpin + Send)),
            false,
        )
        .await;
    }

    /// [`Entry::stall`] of a byte stream or of a message-framed carrier
    /// (`records`), which discards message by message.
    async fn stall_reading(
        shared: &ListenShared,
        deadline: Option<Instant>,
        slot: Slot,
        reader: Option<&mut (dyn AsyncRead + Unpin + Send)>,
        records: bool,
    ) {
        let clock = &shared.config.runtime.clock_domain;
        let wait = async {
            if let Some(r) = reader {
                discard(r, records).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let _ = until(
            Self::stall_end(shared, slot),
            timeout(clock, deadline, wait),
        )
        .await;
        shared.lock().core.unstall(slot);
    }

    /// Moves the slot to `source`, the client a trusted intermediary
    /// reported in the request the carrier's outer handshake read (a
    /// WebSocket upgrade's forwarding header field): `false` when that
    /// source has its share, and the carrier is closed at once (counted
    /// as refused).
    pub fn set_source(&mut self, source: SocketAddr) -> bool {
        let (key, moved) = {
            let mut st = self.shared.lock();
            let key = st.core.config().limits.source_key(source.ip());
            let moved =
                key == self.key || self.setup.slot().is_some_and(|s| st.core.move_slot(s, key));
            (key, moved)
        };
        if key != self.key {
            if !moved {
                // Refused before admission.
                self.carrier.count(&HandleError::Refused);
                self.handshaken = true;
                self.admission_settled = true;
                return false;
            }
            self.key = key;
        }
        self.carrier.describe(|c| {
            c.info = std::mem::take(&mut c.info).with_source(source);
        });
        self.source = source;
        true
    }
}

impl Drop for Entry {
    /// What an adapter gave up before the listener had it. A carrier whose
    /// outer handshake completed ends with its [`CarrierSetup`].
    fn drop(&mut self) {
        if self.shared.admission.is_some() {
            self.abandon_admission();
        } else if !self.handshaken {
            self.carrier
                .count(&self.shared.outer_end(&self.carrier.clock));
        }
    }
}

/// The address of a carrier the host gave without one.
const NO_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// A listener: hand it every new carrier. It starts a
/// session for a carrier that opens one and routes a carrier that joins an
/// existing session to it, after verifying its Hello.
///
/// # Example
///
/// A multipath server and a client with two TCP pipes on one machine:
///
/// ```
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use zmux::{Config, Listener, ListenerConfig, PipeAuth, PipeHint, PipeIo, PipeOptions, Session};
///
/// let mut config = Config::default();
/// config.multipath.steady_attachments = 8;
/// config.multipath.pipe_auth = PipeAuth{psk:Some(zmux::JoinSecret::new(b"a pre-shared key, 16 bytes or more".to_vec())),end_to_end:true,..Default::default()};
///
/// let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
/// let addr = tcp.local_addr()?;
/// let listener = Listener::new(config.clone(), ListenerConfig::default()).expect("valid listener configuration");
/// let l = listener.clone();
/// tokio::spawn(async move {
///     while let Ok((carrier, peer)) = tcp.accept().await {
///         let l = l.clone();
///         tokio::spawn(async move {
///             let _ = l.handle_pipe(PipeIo::from_tcp(carrier), PipeHint::from_peer(peer)).await;
///         });
///     }
/// });
/// tokio::spawn(async move {
///     while let Some(session) = listener.accept().await {
///         tokio::spawn(async move {
///             while let Ok((mut send, mut recv)) = session.accept_bi().await {
///                 let data = recv.read_to_end(1 << 20).await.unwrap_or_default();
///                 let _ = send.write_all(&data).await;
///                 let _ = send.finish();
///             }
///         });
///     }
/// });
///
/// let first = tokio::net::TcpStream::connect(addr).await?;
/// let session = Session::start(PipeIo::from_tcp(first), zmux::Role::Client, config).await?;
/// let second = tokio::net::TcpStream::connect(addr).await?;
/// let mut req = zmux::ChangeRequest::new(&session.membership().capacity(), zmux::DEFAULT_JOIN_TIMEOUT);
/// req.add.push(zmux::MemberSpec {
///     candidate: None,
///     attachments: vec![zmux::AttachmentSpec::new(zmux::Directions::BOTH, PipeOptions::default())],
/// });
/// let change = session.membership().begin_change(req)?;
/// let attempt = change.start_member(0, zmux::CarrierOpener::prepared(vec![PipeIo::from_tcp(second)]))?;
/// let result = attempt.wait().await;
/// change.commit()?;
/// let pipe = session.pipe(result.pipes[0]).expect("confirmed pipe");
/// // The second path is the fallback: it carries data only while the
/// // first one is saturated or has failed, and the server is asked to do
/// // the same on its side.
/// pipe.update(&zmux::PipeUpdate {
///     send_priority: zmux::Change::Set(10),
///     receive_priority: zmux::Change::Set(10),
///     ..Default::default()
/// })?;
///
/// let (mut send, mut recv) = session.open_bi(None).await?;
/// send.write_all(b"over two pipes").await?;
/// send.finish()?;
/// assert_eq!(recv.read_to_end(1 << 20).await?, b"over two pipes");
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Listener {
    shared: Arc<ListenShared>,
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Listener")
    }
}

impl Listener {
    /// The listener's operations for carrier adapters and own accept
    /// loops: carrier slots, admission, join lookups, memory charges and
    /// setup-failure counts ([`ListenerAdapter`]).
    #[must_use]
    pub fn adapter(&self) -> ListenerAdapter<'_> {
        ListenerAdapter { listener: self }
    }
}

/// The operations of a [`Listener`] that only carrier adapters and own
/// accept loops use ([`Listener::adapter`]): an application that serves
/// through the listener's `serve` entries or a carrier crate needs none of
/// them.
#[derive(Debug, Clone, Copy)]
pub struct ListenerAdapter<'a> {
    listener: &'a Listener,
}

impl<'a> ListenerAdapter<'a> {
    /// The first step of every carrier at every entry of the listener,
    /// before its outer handshake: a source slot (`source`, or `peer` when
    /// unset; counted by its prefix, [`ListenerLimits::source_prefix_v4`])
    /// and a slot of the
    /// listener, held by the returned [`Entry`]. With every slot of the
    /// listener taken, the carrier stalled longest is closed to make room.
    /// `None`: close the carrier at once, without a handshake; counted as
    /// refused when the source has its share, every slot is taken and none
    /// is stalled, or the listener is closed. Then the outer handshake, [`Entry::admit`], and [`Listener::handle_pipe`].
    #[must_use]
    pub fn enter(&self, peer: SocketAddr, source: Option<SocketAddr>) -> Option<Entry> {
        self.setup_guard().enter(peer, source)
    }

    /// The listener's admission ([`ListenerConfig::admission`]).
    #[must_use]
    pub fn admission(&self) -> Option<&'a Admission> {
        self.listener.shared.admission.as_ref()
    }

    /// Whether the listener has a fallback ([`ListenerConfig::fallback`]).
    #[must_use]
    pub fn has_fallback(&self) -> bool {
        self.listener.shared.fallback.is_some()
    }

    /// Hands a connection that never became a carrier to the listener's
    /// fallback ([`ListenerConfig::fallback`]), `replay` (what the adapter
    /// read of it) in front: for an adapter's own refusals, such as a
    /// request on a WebSocket server that is no upgrade. Resolves once the
    /// fallback completed (at once without one, the connection dropped).
    /// Counted nowhere: the adapter counts the refusal. The carriers the
    /// admission hands back reach the fallback through [`Entry::admit`].
    /// `true` when the host detached the carrier
    /// ([`Takeover::detach`](crate::Takeover::detach)): the adapter leaves
    /// what it holds of the connection to the host then.
    pub async fn take_over(&self, info: CarrierInfo, io: AdmitIo, replay: Vec<u8>) -> bool {
        self.take_over_request(info, io, replay, None).await
    }

    /// Dispatches an HTTP fallback, recording it when the host callback starts.
    #[doc(hidden)]
    pub async fn take_over_request(
        &self,
        info: CarrierInfo,
        io: AdmitIo,
        replay: Vec<u8>,
        outcome: Option<RequestFallback>,
    ) -> bool {
        self.hand_over(
            info,
            Setup::new(Authority::listener(&self.listener.shared), io),
            replay,
            || {
                (None, move || {
                    if let Some(outcome) = outcome {
                        outcome.complete(true);
                    }
                })
            },
        )
        .await
        .is_ok_and(|s| s.detached)
    }

    async fn hand_over<O: Owner, D: FnOnce() + Send + 'static>(
        &self,
        info: CarrierInfo,
        setup: Setup<O, AdmitIo>,
        replay: Vec<u8>,
        committed: impl FnOnce() -> (Option<AdmittedValue>, D),
    ) -> Result<super::admission::Served, HandleError> {
        let Some(f) = self.listener.shared.fallback.clone() else {
            return Err(HandleError::NotAdmitted);
        };
        let io = setup.claim(Transfer::Fallback)?;
        let (value, dispatched) = committed();
        let info = info.with_framing(io.framing());
        let served = f
            .serve(io.into_takeover(info, replay, value), dispatched)
            .await;
        if served.error.is_some()
            && let Some(l) = &self.listener.shared.host.logger
        {
            l.log(
                crate::LogLevel::Error,
                "zmux: the listener's fallback failed",
            );
        }
        Ok(served)
    }

    /// For use in an admission's decision: whether `prefix`, a byte-stream
    /// carrier's first bytes, begins a Join Hello (first byte `02`) whose
    /// Locator names a session of the listener at this moment. While the
    /// prefix is shorter than the Hello's clear head (through the nonce,
    /// at most 291 bytes for the suites defined) the answer is
    /// [`JoinPrefix::Need`], to ask for with [`AdmissionVerdict::More`]
    /// ([`Admission::with_max_peek`] must allow it). On a
    /// message-framed carrier the prefix is the whole message, and `Need`
    /// means it is too short. Advisory: the join still authenticates, and
    /// one whose session ended meanwhile is an unknown Locator.
    #[must_use]
    pub fn join_prefix(&self, prefix: &[u8]) -> JoinPrefix {
        use crate::proto::seal::{Error, join::JoinHello};
        match JoinHello::head_locator(prefix) {
            Ok(l) if self.listener.shared.locators.get(l).is_some() => JoinPrefix::Known,
            Ok(_) => JoinPrefix::Unknown,
            Err(Error::Incomplete { need }) => JoinPrefix::Need(need),
            Err(_) => JoinPrefix::NotJoin,
        }
    }

    /// The intermediaries the listener trusts to report a carrier's client
    /// ([`ListenerConfig::trusted_proxies`]): its adapters take a carrier's
    /// source from them.
    #[must_use]
    pub fn trusted_proxies(&self) -> &'a crate::proto::trusted::TrustedProxies {
        &self.listener.shared.trusted
    }

    /// [`ListenerLimits::handshake_timeout`] for a connection that arrives
    /// now.
    #[must_use]
    pub fn handshake_timeout(&self) -> Option<Duration> {
        self.listener.limits().handshake_timeout
    }

    /// The end of a wait of one handshake timeout from now; `None` is
    /// unbounded.
    #[must_use]
    pub fn handshake_deadline(&self) -> Option<Instant> {
        self.listener.handshake_deadline()
    }

    /// The listener's clock for admission and protocol setup.
    #[must_use]
    pub fn clock_domain(&self) -> &'a crate::ClockDomain {
        &self.listener.shared.config.runtime.clock_domain
    }

    /// Whether the listener is closed ([`Listener::close`]): an adapter
    /// tells with it why [`ListenerAdapter::enter`] gave no place.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.listener.shared.lock().closed
    }

    /// Ordinary carrier setup driven by a foreign event loop. Calling
    /// `cancel` synchronously competes for the same handoff as the listener.
    /// Dropping the returned future interrupts any outstanding I/O.
    #[doc(hidden)]
    pub fn cancellable_setup(
        &self,
        pipe: PipeIo,
        peer: SocketAddr,
        source: Option<SocketAddr>,
    ) -> (
        SetupCancellation,
        impl Future<Output = Result<(), HandleError>> + Send + use<>,
    ) {
        let gate = Arc::<super::setup::Handoff>::default();
        let cancel = SetupCancellation(gate.clone());
        let mut hint = PipeHint::from_peer(peer);
        hint.source = source;
        let listener = self.listener.clone();
        (cancel, async move {
            let result = listener.incoming(pipe, hint, Some(gate.clone())).await;
            // A setup error before handoff is also final before foreign delivery.
            gate.commit();
            result
        })
    }

    /// Drives one request carrier until its setup completes or the request disappears.
    /// Internal entry point for the HTTP-family adapters.
    #[doc(hidden)]
    pub async fn setup_until(
        &self,
        io: PipeIo,
        hint: PipeHint,
        gone: impl Future,
    ) -> Option<Result<(), HandleError>> {
        super::setup::while_open(gone, self.listener.handle_pipe(io, hint)).await
    }

    /// Resolves once the listener is closed ([`Listener::close`]): for
    /// accept loops of carriers, which end with it. Cancel-safe.
    pub async fn closed(self) {
        Closing {
            shared: &self.listener.shared,
            id: None,
            slot: None,
            ticket: None,
        }
        .await;
    }

    /// A guard for the setup of a connection that arrives now, for adapters
    /// with an accept loop of their own
    /// ([`ListenerAdapter::serve_connections`] makes one for each connection) and
    /// for a connection whose carriers enter the listener one by one, until
    /// the first does.
    #[must_use]
    pub fn setup_guard(&self) -> SetupGuard {
        let shared = &self.listener.shared;
        SetupGuard {
            clock: SetupClock::new(
                shared.config.runtime.clock_domain.now(),
                &self.listener.limits(),
            ),
            shared: Some(shared.clone()),
        }
    }

    /// Reserves a carrier's in-flight memory on the listener's ledger.
    /// Keep the returned grant until the corresponding buffers are gone.
    /// Nothing is counted: for a connection on its way into the listener use
    /// [`Entry::reserve_memory`] or [`SetupGuard::reserve_memory`].
    ///
    /// # Errors
    ///
    /// The listener's budget has insufficient room.
    pub fn reserve_memory(&self, bytes: u64) -> io::Result<MemoryCharge> {
        self.listener.shared.reserve_memory(bytes)
    }

    /// Counts a connection that an accept loop could not make a pipe input
    /// of: a failed TLS handshake, HTTP or WebSocket upgrade. For carrier
    /// adapters' own accept loops ([`ListenerStats::setup_failures`]); such a
    /// connection is counted nowhere else.
    pub fn count_setup_failure(&self) {
        self.listener.shared.count(&HandleError::SetupFailed);
    }
}

impl Listener {
    /// A listener that starts sessions with `config` and applies `limits`.
    /// Must be created inside a tokio runtime.
    ///
    /// # Errors
    ///
    /// [`ConnectError::InvalidConfig`](crate::ConnectError::InvalidConfig) when `config` is not valid, or
    /// `limits.instance_id` is longer than [`MAX_INSTANCE_ID_LEN`](crate::MAX_INSTANCE_ID_LEN). The
    /// secret source of each session is checked as its first carrier
    /// arrives, since its first pipe may be a secure carrier.
    pub fn new(
        config: impl Into<Arc<Config>>,
        limits: ListenerConfig,
    ) -> Result<Self, crate::ConnectError> {
        limits
            .validate()
            .map_err(crate::ConnectError::InvalidConfig)?;
        let config = config.into();
        config
            .check_inbound()
            .map_err(crate::ConnectError::InvalidConfig)?;
        let stall_max = limits
            .admission
            .as_ref()
            .map_or_else(crate::proto::admission::draw_stall_max, |a| {
                a.stall_interval().1
            });
        let trusted = limits.trusted_proxies.clone();
        let admission = limits.admission.clone();
        let fallback = limits.fallback.clone();
        let transform = limits.inbound_transform.clone();
        let on_reject = limits.on_reject.clone();
        let on_pipe_attached = limits.on_pipe_attached.clone();
        let account = Account::new(limits.limits, limits.memory_budget.clone());
        let locators: Arc<handle::LocatorTable<Shared<Tokio>>> = Arc::default();
        let host = Arc::new(SetupHost::new(
            config.clone(),
            &limits,
            account.ledger.clone(),
            locators.pending.clone(),
        ));
        let mut stall_key = [0u8; 32];
        for c in stall_key.as_chunks_mut::<8>().0 {
            *c = random_u64().to_le_bytes();
        }
        let shared = Arc::new(ListenShared {
            locators,
            host,
            counts: Counts::default(),
            account,
            state: Mutex::new(State_ {
                core: Core::new(limits),
                accept: VecDeque::new(),
                accept_waiters: WaitList::default(),
                close_waiters: WaitList::default(),
                evicted: Vec::new(),
                evicted_slots: Vec::new(),
                pairs: HashMap::new(),
                live: super::setup::Sessions::default(),
                closed: false,
            }),
            config,
            stall_key: HmacSha256::new(&stall_key),
            trusted,
            admission,
            fallback,
            transform,
            on_reject,
            on_pipe_attached,
            stall_max,
            _live: Live::new(),
        });
        let weak = Arc::downgrade(&shared);
        shared.account.bind_max_suspended(Box::new(move || {
            let s = weak.upgrade()?;
            let max = s.lock().core.config().limits.max_suspended;
            Some(max)
        }));
        Ok(Self { shared })
    }

    /// The response to a refused carrier `id` (none: one not yet
    /// registered): the policy's, or the default. A later answer is bounded
    /// by the handshake timeout from now, the listener's close and the
    /// carrier's eviction; one that panics, misses them or is stopped closes
    /// the carrier.
    async fn reject_response(&self, info: &RejectInfo, id: Option<CarrierId>) -> RejectAction {
        let Some(f) = &self.shared.on_reject else {
            return RejectAction::default_for(info);
        };
        let deadline = self.handshake_deadline();
        if let Some(a) = super::hooks::settle_by(
            f.ask(info),
            &self.shared.config.runtime.clock_domain,
            deadline,
            self.closed_or_evicted(id),
        )
        .await
        .flatten()
        {
            a
        } else {
            if let Some(l) = &self.shared.host.logger {
                l.log(
                    crate::LogLevel::Error,
                    "zmux: on_reject panicked or missed the handshake deadline; the carrier is closed",
                );
            }
            RejectAction::Close
        }
    }

    /// The handshake deadline, if representable.
    fn handshake_deadline(&self) -> Option<Instant> {
        let timeout = self.limits().handshake_timeout?;
        self.shared
            .config
            .runtime
            .clock_domain
            .now()
            .checked_add(timeout)
    }

    fn reserve(&self, entry: &mut Entry) -> Result<(), HandleError> {
        let source = entry.source;
        // The evicted carrier is woken after the lock.
        let mut wakes = WakeList::default();
        entry.key = entry.setup.reserve(&self.shared, || {
            let mut st = self.shared.lock();
            let key = st.core.config().limits.source_key(source.ip());
            if st.closed {
                return Err(HandleError::Refused);
            }
            match self.shared.counts.common.enter(&mut st.core, key) {
                Entered::Taken { slot, evicted } => {
                    st.evict_slot(evicted, &mut wakes);
                    Ok((slot, key))
                }
                Entered::SourceFull | Entered::Full => Err(HandleError::Refused),
            }
        })?;
        drop(wakes);
        Ok(())
    }

    /// The next session a carrier started, once established. `None` after
    /// [`Listener::close`] or once [`Listener::shutdown`] began.
    /// Cancel-safe.
    pub async fn accept(&self) -> Option<Session> {
        Accept {
            shared: &self.shared,
            ticket: None,
        }
        .await
    }

    /// Closes at once: `accept` returns `None`; every new carrier is
    /// refused, joins and resumptions included, carriers still in their
    /// handshake, admission or waiting for their first record are given
    /// up, the serve loops end, and sessions established but not accepted
    /// are closed. Sessions accepted go on.
    pub fn close(&self) {
        let mut wakes = WakeList::default();
        let mut st = self.shared.lock();
        st.closed = true;
        st.accept_waiters.wake_all(&mut wakes);
        st.close_waiters.wake_all(&mut wakes);
        // Nobody accepts these any more: queued, each would keep itself,
        // its carrier task and this listener alive for as long as its
        // peer.
        let unaccepted = std::mem::take(&mut st.accept);
        // Woken and dropped (each takes its session's lock) after the
        // listener's lock.
        let close_unaccepted = st.live.close_unaccepted(unaccepted, &st.core);
        drop(st);
        close_unaccepted();
    }

    /// Refuses subsequent bootstrap carriers after their handshake with
    /// `CONNECTION_REFUSED` and these reason bytes. Joins and lanes stay open.
    /// Repeating the call replaces the reason until graceful shutdown begins.
    pub fn drain(&self, reason: &[u8]) {
        self.shared.lock().core.drain(reason);
    }

    /// Resumes accepting new sessions. Has no effect after graceful shutdown begins.
    pub fn undrain(&self) {
        self.shared.lock().core.undrain();
    }

    /// Closes gracefully: `accept` returns `None` and new sessions are
    /// refused at once, while the listener goes on taking the joins and
    /// resumptions of its live sessions, through every entry; it shuts
    /// every accepted session down with `code` and `reason`
    /// ([`Session::shutdown`](Session#method.shutdown)), and once they all ended it closes
    /// ([`Listener::close`]). Cancelled (the future dropped, for example by
    /// `tokio::time::timeout` at a deadline), it closes the listener and
    /// the sessions left at once.
    ///
    /// # Errors
    ///
    /// Returns the first failure after all accepted sessions have terminated.
    pub async fn shutdown(&self, code: VarInt, reason: &[u8]) -> Result<(), crate::SessionError> {
        // Closes the listener however the shutdown ends.
        struct CloseOnDrop<'a>(&'a Listener);
        impl Drop for CloseOnDrop<'_> {
            fn drop(&mut self) {
                self.0.close();
            }
        }

        let (sessions, close_unaccepted) = {
            let mut wakes = WakeList::default();
            let mut st = self.shared.lock();
            st.core.begin_shutdown(reason);
            st.accept_waiters.wake_all(&mut wakes);
            let unaccepted = std::mem::take(&mut st.accept);
            (
                st.live.accepted(),
                st.live.close_unaccepted(unaccepted, &st.core),
            )
        };
        close_unaccepted();
        let _close = CloseOnDrop(self);
        handle::shutdown_sessions(&sessions, code, reason).await
    }

    /// The session configuration of the sessions it starts.
    #[must_use]
    pub fn config(&self) -> &Arc<Config> {
        &self.shared.config
    }

    /// The limits in effect ([`Listener::set_limits`]).
    #[must_use]
    pub fn limits(&self) -> ListenerLimits {
        self.shared.lock().core.config().limits
    }

    /// Replaces the listener's limits; invalid ones change nothing. New
    /// carriers and the next decisions on held ones use them at once:
    /// lowered pending bounds refuse or displace new carriers until the
    /// count is below them but close no carrier already held. A lowered `max_suspended` closes the longest-suspended sessions beyond
    /// it (`ZMUX_RESUME_TIMEOUT`), and changed timeouts apply to carriers
    /// that arrive after the call. The shared memory budget is changed
    /// through [`crate::MemoryBudget::set_limit`].
    ///
    /// # Errors
    ///
    /// A limit failed [`ListenerLimits::validate`] or the memory budget
    /// is below the outstanding charges.
    pub fn set_limits(&self, limits: ListenerLimits) -> Result<(), crate::InvalidConfig> {
        // Trimmed under the listener's lock (then the account's), so that
        // no suspension slips past the new limit; closed after it.
        let over = {
            let mut st = self.shared.lock();
            super::setup::update_listener_limits(&mut st.core, &self.shared.account, limits)?
        };
        for s in over {
            s.close_suspended();
        }
        Ok(())
    }

    /// Serves a TCP listener until [`Listener::close`]: every connection
    /// it accepts becomes a carrier ([`PipeIo::from_tcp`]), its source the
    /// peer or the client a trusted intermediary reports in a PROXY
    /// protocol header ([`ListenerConfig::trusted_proxies`],
    /// [`crate::adapter::proxied_source`]), admitted by the listener's admission
    /// and handed to [`Listener::handle_pipe`], as
    /// [`ListenerAdapter::serve_streams`] says. Run it in a task of its own:
    ///
    /// ```no_run
    /// # async fn example() -> std::io::Result<()> {
    /// use zmux::{Config, Listener, ListenerConfig, PipeAuth};
    ///
    /// let config = Config::multipath(PipeAuth{psk:Some(zmux::JoinSecret::new(*b"a pre-shared key of 32 bytes....")),..Default::default()});
    /// let listener = Listener::new(config, ListenerConfig::default()).expect("valid listener configuration");
    /// let tcp = tokio::net::TcpListener::bind("0.0.0.0:4433").await?;
    /// tokio::spawn(listener.clone().serve(tcp));
    /// while let Some(session) = listener.accept().await {
    ///     // ...
    /// #   drop(session);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn serve(self, tcp: tokio::net::TcpListener) {
        self.adapter()
            .serve_streams(
                || tcp.accept(),
                |stream| std::future::ready(Ok(stream)),
                |_: &tokio::net::TcpStream| CarrierInfo::new(),
                PipeIo::from_tcp,
            )
            .await;
    }
}
impl ListenerAdapter<'_> {
    /// Serves any listening byte-stream socket until [`Listener::close`]:
    /// `accept` yields a connection and its peer's address. Each
    /// connection, in a task of its own: a connection from an intermediary
    /// the listener trusts to send the PROXY protocol has its header read
    /// first ([`crate::adapter::proxied_source`]), and the client it reports is the
    /// source; the connection enters the listener ([`ListenerAdapter::enter`]:
    /// refused at once when its source has its share); `setup` (a TLS
    /// handshake) runs within the listener's handshake timeout; the
    /// listener's admission reads the prefix and decides with the metadata
    /// `info` gives (the source and peer filled in); an accepted
    /// connection becomes a carrier by `carrier`, handed to
    /// [`Listener::handle_pipe`] with the rest of the prefix in front
    /// ([`PipeIo::with_prefix`]); one decided on with Fallback goes to
    /// [`ListenerConfig::fallback`], every byte read replayed, or is
    /// stalled without one. Each connection holds its slots of the
    /// listener ([`ListenerAdapter::enter`]) from before its setup. Nothing is written on a connection before it is accepted.
    pub async fn serve_streams<T, A, AF, S, SF, C, I, P>(
        self,
        mut accept: A,
        setup: S,
        info: I,
        carrier: P,
    ) where
        A: FnMut() -> AF,
        AF: Future<Output = io::Result<(T, SocketAddr)>>,
        T: AsyncRead + Unpin + Send + 'static,
        S: Fn(T) -> SF + Send + Sync + 'static,
        SF: Future<Output = io::Result<C>> + Send + 'static,
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        I: Fn(&C) -> CarrierInfo + Send + Sync + 'static,
        P: Fn(C) -> PipeIo + Send + Sync + 'static,
    {
        let trusted = Arc::new(self.listener.shared.trusted.clone());
        let setup = Arc::new(setup);
        let (info, carrier) = (Arc::new(info), Arc::new(carrier));
        self.serve_connections(
            || {
                let next = accept();
                async move { Some(next.await) }
            },
            move |(mut conn, peer): (T, SocketAddr), guard| {
                let (trusted, setup) = (trusted.clone(), setup.clone());
                async move {
                    let source = super::admission::proxied_source(&mut conn, peer, &trusted)
                        .await
                        .map_err(drop)?;
                    let mut entry = guard.enter(peer, Some(source)).ok_or(())?;
                    // A failed handshake counts with the entry dropped.
                    let conn = setup(conn).await.map_err(drop)?;
                    entry.handshake_complete();
                    Ok::<_, ()>((conn, entry))
                }
            },
            move |l, (conn, mut entry): (C, Entry)| {
                let (info, carrier) = (info.clone(), carrier.clone());
                async move {
                    let meta = info(&conn);
                    let io = AdmitIo::stream(conn, move |c| carrier(c));
                    if let Some(io) = entry.admit(meta, io).await {
                        let _ = l.handle_pipe(io, PipeHint::from_entry(entry)).await;
                    }
                }
            },
        )
        .await;
    }

    /// The listener's one accept loop, for carriers of every kind: until
    /// [`Listener::close`], or until `accept` yields `None` (its source
    /// ended), each connection `accept` yields is set up by `setup` in a
    /// task of its own (entering the listener, a TLS or QUIC handshake, a
    /// WebSocket upgrade), within the listener's `handshake_timeout`, and
    /// then served by `serve` for as long as it needs (handing its
    /// carriers to [`Listener::handle_pipe`], for example). A setup that
    /// enters the listener ([`ListenerAdapter::enter`]) holds its slots from
    /// then on; whatever a setup does before it enters, or when it never
    /// does (a connection whose carriers enter one by one), at most
    /// `max_pending` of the listener's limits are in setup at once: a new
    /// connection beyond them ends the oldest setup, so that slow
    /// handshakes can neither pile up nor lock new clients out. The
    /// [`SetupGuard`] given to `setup` is the connection until it enters the
    /// listener ([`SetupGuard::enter`]) or is set up without
    /// ([`SetupGuard::done`]): dropped before, with the setup that failed,
    /// ran out of time, made room for a newer one or still ran when the
    /// listener closed, it counts the connection.
    /// Serving goes on after the close: it carries the sessions already
    /// accepted. Accept errors (a connection reset before it was accepted,
    /// no file descriptors left) are retried after a pause of up to
    /// 100 ms.
    ///
    /// The loop holds a handle of the listener until it ends.
    pub async fn serve_connections<T, A, AF, S, SF, C, E, H, HF>(
        self,
        mut accept: A,
        setup: S,
        serve: H,
    ) where
        A: FnMut() -> AF,
        AF: Future<Output = Option<io::Result<T>>>,
        S: Fn(T, SetupGuard) -> SF,
        SF: Future<Output = Result<C, E>> + Send + 'static,
        C: Send + 'static,
        H: Fn(Listener, C) -> HF + Send + Sync + 'static,
        HF: Future<Output = ()> + Send + 'static,
    {
        let serve = Arc::new(serve);
        // The setup tasks, oldest first; each spawns its serving apart, so
        // that aborting it ends only the setup.
        let mut setups = SetupTasks::default();
        while let Some(accepted) = self
            .listener
            .accept_or_close(crate::proto::decision::host_future(&mut accept))
            .await
        {
            let Some(accepted) = accepted else {
                self.count_setup_failure();
                break;
            };
            let Some(conn) = accepted else { break };
            let conn = match conn {
                Ok(conn) => conn,
                Err(e) => {
                    accept_failed(&e).await;
                    continue;
                }
            };
            let guard = self.setup_guard();
            let deadline = guard.deadline();
            setups.make_room(self.listener.limits().max_pending);
            let Some(made) = crate::proto::decision::host(|| setup(conn, guard)) else {
                continue;
            };
            let (l, serve) = (self.listener.clone(), serve.clone());
            let task = tokio::spawn(async move {
                let work = crate::proto::decision::host_future(|| made);
                let clock = &l.shared.config.runtime.clock_domain;
                if let Some(Some(Some(Ok(c)))) =
                    l.accept_or_close(timeout(clock, deadline, work)).await
                {
                    tokio::spawn(async move {
                        crate::proto::decision::host_future(|| serve(l, c)).await;
                    });
                }
            });
            setups.push(task.abort_handle());
        }
    }
}
impl Listener {
    /// `accept`'s result, or `None` once the listener is closed.
    async fn accept_or_close<T>(&self, accept: impl Future<Output = T>) -> Option<T> {
        super::setup::while_open(self.adapter().closed(), accept).await
    }

    /// Handles a new carrier: a new session (returned by
    /// [`Listener::accept`]) or a join of an existing one. A carrier that
    /// did not enter the listener through an adapter
    /// ([`PipeHint::from_entry`]) enters here: it takes a source slot (its
    /// hint's source, or peer), and the listener's admission reads its
    /// prefix and decides ([`Entry::admit`]); a carrier not accepted is
    /// stalled or closed ([`HandleError::NotAdmitted`]). Takes ownership on entry.
    /// Resolves when a bootstrap is queued, a join or lane is attached, or
    /// admission and any synchronous fallback have finished. Normal fallback return
    /// is success, including without detach. A failed fallback reports its cause in
    /// [`HandleError::Fallback`]. Dropping the
    /// future cancels pending setup. A stalled carrier or authenticated
    /// refusal holds its admission slots until the stall or reply flush
    /// completes. An attached carrier belongs to its session, which drives
    /// its I/O and close flush even after this call returns or serving stops.
    /// Use [`Pipe::closed`](crate::Pipe#method.closed) to wait for a carrier
    /// and its lanes and attachment workers, or
    /// [`Session::closed`](Session#method.closed) for session termination.
    /// A join over a stream of a session that runs over the session it
    /// joins ([`crate::stream_pipe`]) is refused: the carrier is closed
    /// and the session sends `PIPE_ABANDON(ZMUX_PIPE_RESOURCE_LIMIT)`.
    ///
    /// The first poll checks listener admission before any I/O or wait.
    /// A closed listener's carrier resolves
    /// `Err(HandleError::Refused)` on it, and so does one that came with its
    /// entry ([`PipeHint::from_entry`]) when the listener has no place for
    /// it. A caller that must answer at once (an HTTP exchange) may poll
    /// once with a no-op waker to learn that.
    ///
    /// # Errors
    ///
    /// The [`HandleError`] that says why the carrier was not used.
    pub fn handle_pipe(
        &self,
        pipe: PipeIo,
        hint: PipeHint,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.incoming(pipe, hint, None)
    }

    fn incoming(
        &self,
        mut pipe: PipeIo,
        mut hint: PipeHint,
        withdrawal: Option<Arc<super::setup::Handoff>>,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        let mut entry = hint.entry.take().unwrap_or_else(|| {
            let peer = hint.peer.or(hint.source).unwrap_or(NO_ADDR);
            let clock = SetupClock::new(
                self.shared.config.runtime.clock_domain.now(),
                &self.limits(),
            );
            Entry::new(
                self.shared.clone(),
                clock,
                hint.source.unwrap_or(peer),
                peer,
            )
        });
        if !pipe.carrier_pending()
            && (entry.admitted || hint.connection.is_some() || self.shared.admission.is_none())
        {
            entry.carrier.clock.begin_first(entry.now());
        }
        if let Some(gate) = withdrawal {
            entry.setup.observe_withdrawal(gate);
        }
        entry.setup.bind(pipe.attachment());
        // Another listener's entry is refused, and counted by this one.
        let foreign = (!Arc::ptr_eq(&self.shared, &entry.shared)).then(|| self.shared.clone());
        if foreign.is_some() {
            entry.admission_handed_on();
        }
        let carrier = entry.carrier.clone();
        let setup = Box::pin(self.clone().handle(Setup::new(entry, pipe), hint));
        async move {
            let r = setup.await;
            match (&foreign, &r) {
                (Some(listener), Err(e)) => listener.count(e),
                _ => carrier.conclude(&r),
            }
            r
        }
    }

    /// Resolves once at least `n` joins wait for the registration of a
    /// session whose Locator went out with its presented parameters.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub async fn joins_waiting(&self, n: usize) {
        self.shared.locators.pending.joins_waiting(n).await;
    }

    /// The admission's verdicts on the carriers it labelled, per label.
    pub fn variant_stats(&self) -> AdmissionVariants {
        self.shared
            .counts
            .admission
            .variants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) fn revisions(&self) -> tokio::sync::watch::Receiver<()> {
        self.shared.counts.revision.subscribe()
    }

    /// What happened to the carriers handed to the listener, and to the
    /// connections its `serve` loops set up: counts since it was made, for
    /// monitoring (a server whose certificate is wrong sees only setup
    /// failures).
    #[must_use]
    pub fn stats(&self) -> ListenerStats {
        let c = &self.shared.counts;
        c.common.snapshot({
            let a = &c.admission;
            AdmissionStats {
                accepted: a.accepted.load(Relaxed),
                fallback: a.fallback.load(Relaxed),
                takeover: a.takeover.load(Relaxed),
                stalled: a.stalled.load(Relaxed),
                closed: a.closed.load(Relaxed),
                stall_overflow: a.stall_overflow.load(Relaxed),
                too_large: a.too_large.load(Relaxed),
                peek_timed_out: a.peek_timed_out.load(Relaxed),
                handshake_failed: a.handshake_failed.load(Relaxed),
            }
        })
    }

    /// Owns the carrier during setup and transfers it at handoff.
    async fn handle(
        self,
        mut incoming: Setup<Entry, PipeIo>,
        mut hint: PipeHint,
    ) -> Result<(), HandleError> {
        let (entry, pipe) = incoming.parts();
        let shared = &self.shared;
        // Decided on the first poll (see `handle_pipe`).
        if !Arc::ptr_eq(shared, &entry.shared)
            || hint
                .connection
                .as_ref()
                .is_some_and(|a| !a.issuer.ptr_eq(&Arc::downgrade(shared)))
            || shared.lock().closed
        {
            entry.refuse();
            return Err(HandleError::Refused);
        }
        // A stream that may be a lane of a pipe on its connection waits
        // for its first record outside the limits: its connection was
        // admitted, and it takes a slot once it turns out a join or a
        // new session.
        let exempt = pipe.conn().and_then(super::lanes::Exempt::new);
        if exempt.is_some() {
            entry.setup.exempt()?;
            entry.admitted = true;
            entry.handshaken = true;
        } else if entry.setup.slot().is_none() {
            self.reserve(entry)?;
            entry.admitted = hint.connection.is_some();
        }
        let carrier = entry.carrier.clone();
        let clock = &shared.config.runtime.clock_domain;
        // What its admission decided on stays the one description of a
        // carrier; without one, the pipe brings it.
        if !entry.decided()
            && let Some(tls) = pipe.terminated_tls()
        {
            carrier.describe_tls(&tls);
        }
        // A carrier that is still in its handshake (half-RTT data) has the
        // parameters leave at once, when nothing reads it before
        // classification. Others write them alongside the first read: a
        // write here would block classification on a peer that does not read.
        if pipe.carrier_pending()
            && Self::takes_offer(pipe, &carrier)
            && hint.pair.is_none()
            && exempt.is_none()
            && self.adapter().admission().is_none()
            && shared.transform.is_none()
            && let Some(units) = carrier
                .offer(pipe.bootstrap_pipe(), None)
                .map_err(|e| Self::silent(&carrier, e))?
        {
            let write = self.write_offer(&carrier, pipe.writer.as_mut(), pipe.framing, &units);
            match self
                .accept_or_close(setup_wait(clock, &carrier.clock, write))
                .await
            {
                Some(Ok(true)) => {}
                None => {
                    entry.abandon_admission();
                    return self.finish(pipe, &carrier, Ending::stopped()).await;
                }
                Some(Err(bound)) => return Err(Self::ended(&carrier, Ending::lapsed(bound))),
                Some(Ok(false)) => return Err(Self::silent(&carrier, HandleError::SetupFailed)),
            }
        }
        // Nothing is read before the carrier's handshake completed: the
        // carrier holds its slots meanwhile, and a split half is paired only
        // after it.
        if let Some(done) = pipe.carrier_complete() {
            let completed = self
                .accept_or_close(setup_wait(clock, &carrier.clock, done))
                .await;
            let failed = match &completed {
                Some(Ok(Ok(_))) => pipe.carrier_handshake_failed(),
                _ => true,
            };
            if failed {
                entry.abandon_admission();
            }
            match completed {
                None => return self.finish(pipe, &carrier, Ending::stopped()).await,
                Some(Err(bound)) => return Err(Self::ended(&carrier, Ending::lapsed(bound))),
                Some(Ok(_)) if failed => {
                    return Err(Self::silent(&carrier, HandleError::SetupFailed));
                }
                Some(Ok(Err(_))) => unreachable!("a failed handshake"),
                Some(Ok(Ok(completed))) => {
                    let at = completed.unwrap_or_else(|| clock.now());
                    if entry.admitted || shared.admission.is_none() {
                        carrier.clock.restart(at);
                    } else {
                        carrier.clock.outer_complete(at);
                    }
                    entry.handshake_complete();
                }
            }
        }
        if exempt.is_none() && !entry.admitted {
            let admitted = incoming
                .prepare(async |entry, pipe| {
                    entry
                        .admission_result(entry.carrier.info(), pipe.into())
                        .await
                        .map_err(HandleError::from)
                })
                .await?;
            let Some(accepted) = admitted.transpose() else {
                return Ok(());
            };
            incoming = accepted;
        }
        let (entry, pipe) = incoming.parts();
        let mut evidence = entry.admission_evidence.take();
        if evidence.is_none()
            && let Some(value) = hint.connection.as_ref().and_then(|a| a.value.clone())
        {
            evidence = Some(Box::new(super::tokio::AdmissionEvidence {
                value: Some(value),
                bound_prefix: None,
            }));
        }
        hint.value = evidence
            .as_deref()
            .and_then(|evidence| evidence.value.clone());
        hint.clock.clone_from(&shared.config.runtime.clock_domain);
        pipe.admission_evidence = evidence;
        if let Some(v) = entry.variant.take()
            && pipe.variant.is_none()
        {
            pipe.variant = Some(v);
        }
        // A half is not transformed: a handshake needs both directions.
        if let Some(token) = hint.pair.take() {
            return self.handle_paired(incoming, hint, &token).await;
        }
        carrier.describe(|c| c.entry.clone_from(&hint.value));
        carrier
            .clock
            .begin_first(shared.config.runtime.clock_domain.now());
        let mut incoming = match self.prepare(incoming, &mut hint, exempt.is_none()).await? {
            Ok(incoming) => incoming,
            Err(result) => return result,
        };
        let (_, pipe) = incoming.parts();
        let id = {
            let mut st = shared.lock();
            if st.closed {
                None
            } else if exempt.is_none() {
                Some(st.core.open(None, pipe.framing))
            } else {
                Some(st.core.open_stream(pipe.framing))
            }
        };
        let Some(id) = id else {
            return self.finish(pipe, &carrier, Ending::stopped()).await;
        };
        // Leaves the pending carriers and gives its slots back however this
        // ends, a dropped handler included.
        let incoming = incoming.register(|entry| Pending::new(shared, id, entry));
        Box::pin(self.classify(incoming, hint, Origin::Single(exempt))).await
    }

    /// Whether the listener writes its parameters on `pipe` before it knows
    /// what the carrier becomes. A carrier whose adapter answers on its own
    /// once the listener takes it (an HTTP request, whose refusal or
    /// fallback is its own status) gets nothing before: its success head
    /// goes out once it starts a session, the parameters right behind it.
    fn takes_offer(pipe: &PipeIo, carrier: &CarrierSetup) -> bool {
        pipe.taken.is_none()
            && pipe.reader.is_some()
            && pipe.writer.is_some()
            && !carrier.has_offer()
    }

    /// Writes the planned parameters; whether the carrier took them whole.
    async fn write_offer(
        &self,
        carrier: &CarrierSetup,
        writer: Option<&mut super::tokio::Writer>,
        framing: Framing,
        units: &[Vec<u8>],
    ) -> bool {
        let Some(writer) = writer else {
            return false;
        };
        let delay = carrier.offer_delay();
        if !delay.is_zero() {
            let clock = &self.shared.config.runtime.clock_domain;
            sleep::<Tokio>(clock, clock.now().checked_add(delay)).await;
        }
        if !carrier.sending() {
            return false;
        }
        let whole = write_units(writer, framing, units).await.is_ok();
        if whole {
            carrier.sent();
        }
        whole
    }

    /// Ends the setup without another byte.
    fn silent(carrier: &CarrierSetup, why: HandleError) -> HandleError {
        Self::ended(carrier, Ending::Silent(why))
    }

    /// Ends the setup of a carrier no session owns: writes what its ending
    /// leaves to write and reads on until the peer ends, each within its own
    /// bound. A socket closed with input pending resets the connection, and
    /// the reset discards the close at the peer.
    async fn finish(
        &self,
        pipe: &mut PipeIo,
        carrier: &CarrierSetup,
        ending: Ending,
    ) -> Result<(), HandleError> {
        let writer = pipe.writer.is_some().then_some(pipe.framing);
        let ended = carrier.finish(ending, writer.map(|f| (f, &pipe.establish_receipts)));
        if !ended.units.is_empty() {
            if let Some(taken) = pipe.taken.take()
                && crate::proto::decision::host(taken).is_none()
            {
                return ended.result;
            }
            let clock = &self.shared.config.runtime.clock_domain;
            let limit = carrier.clock.close_deadline(clock.now());
            let write = async {
                for unit in &ended.units {
                    pipe.write_handshake(unit).await?;
                }
                Ok::<(), io::Error>(())
            };
            if !matches!(timeout(clock, limit, write).await, Some(Ok(()))) {
                return ended.result;
            }
            let limit = carrier.clock.linger_deadline(clock.now());
            let linger = async {
                pipe.shutdown_write().await?;
                let mut sink = Vec::new();
                while pipe.read_handshake(&mut sink).await? > 0 {
                    sink.clear();
                }
                Ok::<(), io::Error>(())
            };
            let _ = timeout(clock, limit, linger).await;
        }
        ended.result
    }

    /// Takes the carrier through the inbound transform and resolves its
    /// exporter. Unless `early`, the parameters wait for the classification.
    /// `Ok(Err(_))` is the result of a setup that ended here.
    async fn prepare<O: SetupOwner>(
        &self,
        setup: Setup<O, PipeIo>,
        hint: &mut PipeHint,
        early: bool,
    ) -> Result<Result<Setup<O, PipeIo>, Result<(), HandleError>>, HandleError> {
        let mut setup = setup;
        let carrier = setup.parts().0.entry().carrier.clone();
        let clock = &self.shared.config.runtime.clock_domain;
        // Refused before it reached the listener, or late.
        let ended = carrier
            .decided()
            .or_else(|| carrier.clock.expired(clock.now()).map(Ending::lapsed));
        if let Some(ending) = ended {
            let (_, pipe) = setup.parts();
            return Ok(Err(self.finish(pipe, &carrier, ending).await));
        }
        if let Some(t) = self.shared.transform.clone() {
            if !early {
                carrier.offer_late();
            }
            hint.setup = Some(carrier.clone());
            setup = setup
                .prepare(async |owner, mut pipe| {
                    let lease = pipe.attachment().clone();
                    let mut pipe = self
                        .transform(&t, pipe, hint, owner.entry(), &carrier)
                        .await?;
                    pipe.adopt_attachment(lease);
                    Ok(pipe)
                })
                .await?;
            hint.setup = None;
        }
        let (_, pipe) = setup.parts();
        if pipe
            .exporter
            .as_ref()
            .is_none_or(CarrierExporter::is_resolved)
        {
            return Ok(Ok(setup));
        }
        let resolved = self
            .accept_or_close(setup_wait(clock, &carrier.clock, pipe.resolve_exporter()))
            .await;
        let ending = match (resolved, carrier.clock.expired(clock.now())) {
            (None, _) => {
                setup.parts().0.authority().stop()?;
                Ending::stopped()
            }
            (Some(Err(bound)), _) | (_, Some(bound)) => Ending::lapsed(bound),
            (Some(Ok(())), None) => return Ok(Ok(setup)),
        };
        let (_, pipe) = setup.parts();
        Ok(Err(self.finish(pipe, &carrier, ending).await))
    }

    /// Selects the configuration of the new session on the carrier, once.
    async fn select(
        &self,
        carrier: &CarrierSetup,
        admitted: Option<AdmittedValue>,
    ) -> Result<(), Ending> {
        let Some((hook, request)) = carrier.identify(admitted)? else {
            return carrier.select(Some(Ok(None)));
        };
        let clock = &self.shared.config.runtime.clock_domain;
        let answer = match hook.ask(&request) {
            crate::proto::Decision::Now(answer) => answer,
            crate::proto::Decision::Later(answer) => self
                .accept_or_close(setup_wait(clock, &carrier.clock, answer))
                .await
                .ok_or_else(Ending::stopped)?
                .map_err(Ending::lapsed)?,
        };
        // The hook may have closed the listener.
        if self.adapter().is_closed() {
            return Err(Ending::stopped());
        }
        match carrier.clock.expired(clock.now()) {
            Some(bound) => Err(Ending::lapsed(bound)),
            None => carrier.select(answer),
        }
    }

    async fn classify(
        &self,
        mut setup: Setup<Pending, PipeIo>,
        hint: PipeHint,
        origin: Origin,
    ) -> Result<(), HandleError> {
        let (pending, pipe) = setup.parts();
        let carrier = pending.entry.carrier.clone();
        let shared = &self.shared;
        let domain = &shared.config.runtime.clock_domain;
        let id = pending.registration.id;
        // A transform authenticated the client of this carrier: the session
        // is known before its first record.
        let authenticated = carrier.is_authenticated();
        if authenticated {
            if let Err(ending) = self.select(&carrier, pipe.admitted_value().cloned()).await {
                return self.finish(pipe, &carrier, ending).await;
            }
            carrier.clock.await_first();
        }
        let units = if matches!(origin, Origin::Single(None) | Origin::Pair)
            && Self::takes_offer(pipe, &carrier)
        {
            carrier
                .offer(pipe.bootstrap_pipe(), None)
                .map_err(|e| Self::silent(&carrier, e))?
        } else {
            None
        };
        // The parameters go out while the first record is read: a peer that
        // does not read yet never holds the classification up.
        let framing = pipe.framing;
        let mut writer = units.as_ref().and_then(|_| pipe.writer.take());
        let mut target = None;
        let first = {
            let mut writing = std::pin::pin!(async {
                match &units {
                    Some(units) => {
                        self.write_offer(&carrier, writer.as_mut(), framing, units)
                            .await;
                    }
                    None => std::future::pending().await,
                }
            });
            let mut read = std::pin::pin!(until(
                self.closed_or_evicted(Some(id)),
                setup_wait(
                    domain,
                    &carrier.clock,
                    Self::first_record(shared, id, pipe, &carrier)
                ),
            ));
            let mut written = units.is_none();
            let first = loop {
                tokio::select! {
                    r = &mut read => break r,
                    () = &mut writing, if !written => written = true,
                }
            };
            let first = match first {
                None => Err(Ending::stopped()),
                Some(Err(bound)) => Err(Ending::lapsed(bound)),
                // EOF or a failed read supplied no accepted input.
                Some(Ok(Classified::Reject)) => carrier
                    .decided()
                    .or_else(|| carrier.clock.expired(domain.now()).map(Ending::lapsed))
                    .map_or(Ok(Classified::Reject), Err),
                Some(Ok(first)) => Ok(first),
            };
            match &first {
                Ok(Classified::Join { locator, .. }) => {
                    let live = shared.lock().live.clone();
                    target = super::bootstrap::join_target(
                        &carrier.clock,
                        (&shared.locators, &live, &shared.config),
                        locator,
                    );
                }
                Ok(_) => {}
                Err(ending) => {
                    carrier.decide(ending.clone());
                }
            }
            let first = if !written && first.is_ok() {
                // What was begun is finished: a session needs it whole, and
                // a join has the parameters ahead of its reply.
                let ended = until(
                    self.closed_or_evicted(Some(id)),
                    setup_wait(domain, &carrier.clock, writing.as_mut()),
                )
                .await;
                written = matches!(ended, Some(Ok(())));
                match ended {
                    None => Err(Ending::stopped()),
                    Some(Err(bound)) => Err(Ending::lapsed(bound)),
                    Some(Ok(())) => first,
                }
            } else {
                first
            };
            if !written {
                // The close follows the whole parameters.
                let limit = carrier.clock.close_deadline(domain.now());
                let _ = timeout(domain, limit, writing).await;
            }
            first
        };
        if units.is_some() {
            pipe.writer = writer;
        }
        let classified = match first {
            Ok(_) if carrier.torn() => {
                return Err(Self::silent(&carrier, HandleError::SetupFailed));
            }
            Ok(Classified::NewSession { first }) => Classified::NewSession { first },
            // An authenticated client starts a session, nothing else.
            Ok(_) if authenticated => {
                let ending = Ending::Refused(Close::PROTOCOL, HandleError::Rejected);
                return self.finish(pipe, &carrier, ending).await;
            }
            Ok(classified) => classified,
            Err(ending) => return self.finish(pipe, &carrier, ending).await,
        };
        let exempt = match origin {
            Origin::Single(exempt) => exempt,
            Origin::Pair => match classified {
                Classified::NewSession { .. } | Classified::Join { .. } => None,
                Classified::Reject
                | Classified::BadHello { .. }
                | Classified::Lane { .. }
                | Classified::NeedMore => return Err(HandleError::Rejected),
            },
        };
        if !matches!(
            classified,
            Classified::Reject | Classified::NewSession { .. }
        ) && let Some(taken) = pipe.taken.take()
        {
            crate::proto::decision::host(taken).ok_or(HandleError::SetupFailed)?;
        }
        // Its first record is in: a lane goes on without a slot; a join or
        // a new session takes one now, like any carrier.
        let was_exempt = exempt.is_some();
        drop(exempt);
        if was_exempt
            && matches!(
                classified,
                Classified::NewSession { .. } | Classified::Join { .. }
            )
        {
            match self.reserve(&mut pending.entry) {
                Ok(()) => {}
                Err(err) => {
                    // Known to be a join or a session now: the reject policy, though
                    // without a slot it cannot be stalled.
                    let profile = matches!(classified, Classified::Join { .. }).then_some(2);
                    let info =
                        RejectInfo::new(profile, None, "pending_limit", hint.source.or(hint.peer));
                    let refused = (&info, shared.config.runtime.clock_domain.now());
                    self.refuse(refused, None, None, None).await;
                    return Err(err);
                }
            }
        }
        match classified {
            Classified::NewSession { first } => {
                pipe.prefix = first;
                Box::pin(self.start_session(setup, carrier)).await
            }
            Classified::Lane {
                lane_key,
                pipe: id,
                lane,
                bytes,
            } => {
                carrier.finish(Ending::HandedOff, None).result?;
                super::lanes::route(setup, shared, &lane_key, PipeId(id).lane(lane), bytes)?;
                shared.counts.commit(|counts| &counts.joins);
                Ok(())
            }
            Classified::BadHello { reason } => {
                self.rejected(
                    setup,
                    RejectInfo::new(Some(2), None, reason, hint.source.or(hint.peer)),
                )
                .await
            }
            Classified::Join { locator, hello } => {
                let payment = carrier.hand_off(std::mem::take(&mut pipe.establish_receipts))?;
                let source = hint.source.or(hint.peer);
                let target = (&*locator, target);
                Box::pin(self.join(setup, carrier.clock, target, &hello, payment, source)).await
            }
            // First bytes that are no carrier this listener knows.
            _ if carrier.has_offer() => {
                let ending = Ending::Closed(Close::NO_ERROR, HandleError::Rejected);
                self.finish(pipe, &carrier, ending).await
            }
            _ => {
                let info = RejectInfo::new(None, None, "malformed", hint.source.or(hint.peer));
                self.rejected(setup, info).await
            }
        }
    }

    /// Applies the inbound transform to `pipe`, under the deadline in force
    /// and until the listener closes. An error ended the setup: a result of
    /// another kind and a failure close the carrier, a refusal goes to the
    /// reject policy, a stall keeping `entry`'s slots, unless the client
    /// holds the parameters and is told of it.
    async fn transform(
        &self,
        t: &InboundTransform,
        mut pipe: PipeIo,
        hint: &mut PipeHint,
        entry: &mut Entry,
        carrier: &CarrierSetup,
    ) -> Result<PipeIo, HandleError> {
        let shared = &self.shared;
        let clock = &shared.config.runtime.clock_domain;
        // The transform reads the carrier: it is the listener's now, never
        // handed on with bytes replayed.
        if let Some(taken) = pipe.taken.take() {
            crate::proto::decision::host(taken).ok_or(HandleError::SetupFailed)?;
        }
        let kind = (
            pipe.reader.is_some(),
            pipe.writer.is_some(),
            pipe.split_bootstrap,
        );
        let before = pipe.bootstrap_pipe();
        let outer = pipe.carrier;
        let original_evidence = pipe.admission_evidence.take();
        let sources = pipe.record_sources();
        let source = hint.source.or(hint.peer);
        let mut stopped = false;
        let result = {
            let mut run = std::pin::pin!(setup_wait(
                clock,
                &carrier.clock,
                crate::proto::decision::host_future(|| t.call(pipe, hint)),
            ));
            match self.accept_or_close(run.as_mut()).await {
                // A client that holds the parameters is told of the stop: its
                // handshake has the close bound to end.
                // So has a commit that began: a client it accepts is the host's
                // to release.
                None if carrier.has_offer() || carrier.clock.committing() => {
                    stopped = true;
                    let limit = carrier.clock.close_deadline(clock.now());
                    timeout(clock, limit, run).await
                }
                result => result,
            }
        };
        let mut io = match result {
            None => return Err(Self::ended(carrier, Ending::stopped())),
            Some(Err(bound)) => return Err(Self::ended(carrier, Ending::lapsed(bound))),
            Some(Ok(None)) => {
                entry.setup.host_failed()?;
                return Err(Self::silent(carrier, HandleError::SetupFailed));
            }
            Some(Ok(Some(Err(e)))) => {
                return Err(self.transform_refused(&e, source, entry, carrier).await);
            }
            Some(Ok(Some(Ok(io)))) => io,
        };
        if stopped {
            return Err(self.close_behind(&mut io, carrier, Ending::stopped()).await);
        }
        if !carrier.is_authenticated()
            && let Some(bound) = carrier.clock.expired(clock.now())
        {
            return Err(self
                .close_behind(&mut io, carrier, Ending::lapsed(bound))
                .await);
        }
        // A transform keeps the directions; parameters that went out inside
        // its handshake fix the rest.
        let same = kind == (io.reader.is_some(), io.writer.is_some(), io.split_bootstrap);
        if !same || !carrier.check(&before, &io.bootstrap_pipe()) {
            return Err(Self::silent(carrier, HandleError::SetupFailed));
        }
        io.carrier = outer;
        io.accounting_sources = Some(Box::new(sources));
        if let Some(evidence) = &mut io.admission_evidence {
            let original = original_evidence
                .map(|evidence| *evidence)
                .unwrap_or_default();
            evidence.bound_prefix = original.bound_prefix;
            if evidence.value.is_none() {
                evidence.value = original.value;
            }
        } else {
            io.admission_evidence = original_evidence;
        }
        Ok(io)
    }

    /// The end of a setup whose transform returned `error`.
    async fn transform_refused(
        &self,
        error: &io::Error,
        source: Option<SocketAddr>,
        entry: &mut Entry,
        carrier: &CarrierSetup,
    ) -> HandleError {
        let refused = self.shared.config.runtime.clock_domain.now();
        let inner = error.get_ref();
        // The carrier handed back stays open while it is stalled or closed.
        let (refusal, held) = match inner.and_then(|e| e.downcast_ref::<Refused<PipeIo>>()) {
            Some(r) => (Some(&r.error), r.take_carrier()),
            None => (inner.and_then(|e| e.downcast_ref::<RejectError>()), None),
        };
        let Some(refusal) = refusal else {
            return Self::silent(carrier, HandleError::SetupFailed);
        };
        let info = RejectInfo::from_error(refusal.clone(), source);
        match (carrier.refused(), held) {
            (ending, Some(mut held)) if ending.closes() => {
                // Told by a close already; the policy only learns of it.
                let _ = self.reject_response(&info, None).await;
                self.close_behind(&mut held, carrier, ending).await
            }
            (ending, held) => {
                let error = Self::ended(carrier, ending);
                self.refuse((&info, refused), None, Some(entry), held).await;
                error
            }
        }
    }

    /// [`Self::finish`] with an ending that is an error.
    async fn close_behind(
        &self,
        pipe: &mut PipeIo,
        carrier: &CarrierSetup,
        ending: Ending,
    ) -> HandleError {
        match self.finish(pipe, carrier, ending).await {
            Err(error) => error,
            Ok(()) => HandleError::SetupFailed,
        }
    }

    /// Ends the setup of a carrier that is gone.
    fn ended(carrier: &CarrierSetup, ending: Ending) -> HandleError {
        let result = carrier.finish(ending, None).result;
        result.err().unwrap_or(HandleError::SetupFailed)
    }

    /// A half of a split carrier: it holds its slots like any carrier until the pair is
    /// complete (so the listener's limits bound the unpaired halves, per source too), and
    /// the first half keeps its slot through combined setup. It
    /// waits for the other, with the same token and the opposite direction, within the
    /// handshake timeout from its arrival. Nothing is read before the pair is complete. The
    /// combined setup owns both halves and reports the same result to both callers.
    async fn handle_paired(
        &self,
        mut setup: Setup<Entry, PipeIo>,
        hint: PipeHint,
        token: &[u8],
    ) -> Result<(), HandleError> {
        let (entry, pipe) = setup.parts();
        let shared = &self.shared;
        let Ok(token) = <[u8; PAIRING_TOKEN_LEN]>::try_from(token) else {
            return Err(HandleError::Rejected);
        };
        let uplink = pipe.reader.is_some();
        if uplink == pipe.writer.is_some() {
            return Err(HandleError::Rejected);
        }
        let clock = &shared.config.runtime.clock_domain;
        let arrived = clock.now();
        let setup_clock = entry.carrier.clock.clone();
        // A half on a connection that carries a pipe has no slot yet: it takes one now.
        if entry.setup.slot().is_none() {
            self.reserve(entry)?;
        }
        let _withdraw = Withdraw(entry.setup.withdrawal());
        let (result, mut answer) = oneshot::channel();
        let (id, pair) = {
            let mut st = shared.lock();
            if st.closed {
                return Err(HandleError::Refused);
            }
            let id = st.core.open(None, pipe.framing);
            setup_clock.await_partner(arrived);
            let mut slot = PairSlot {
                id,
                setup,
                hint,
                result,
            };
            let pair = match st.core.pair(token, id, uplink, arrived) {
                Paired::Reject => {
                    st.core.done(id);
                    drop(st);
                    return Err(HandleError::Rejected);
                }
                Paired::Waiting => {
                    slot.setup.parts().1.attachment().hold(PairLease {
                        shared: Arc::downgrade(shared),
                        token,
                        id,
                    });
                    if let Some(old) = st.pairs.insert(token, slot) {
                        st.core.done(old.id);
                        drop(st);
                        drop(old);
                    }
                    None
                }
                Paired::Complete(_) => {
                    st.core.done(id);
                    let mut first = st.pairs.remove(&token).expect("waiting half");
                    first.setup.parts().0.carrier.sample(&st.core);
                    Some((first, slot))
                }
            };
            (id, pair)
        };
        if let Some((mut first, mut second)) = pair {
            let principal = |pipe: &PipeIo| {
                pipe.admission_evidence
                    .as_ref()
                    .and_then(|evidence| evidence.bound_prefix)
            };
            let framing = first.setup.parts().1.framing;
            if principal(first.setup.parts().1) != principal(second.setup.parts().1)
                || framing != second.setup.parts().1.framing
            {
                let _ = first.result.send(Err(HandleError::Rejected));
                return Err(HandleError::Rejected);
            }
            let both = first.setup.parts().0.carrier.clone();
            let half = second.setup.parts().0.carrier.clone();
            let l = self.clone();
            let lease = first.setup.parts().1.attachment().clone();
            let setup = first
                .setup
                .pair(
                    second.setup,
                    |first, second| {
                        let (up, down) = if uplink {
                            (second, first)
                        } else {
                            (first, second)
                        };
                        let mut pipe = PipeIo::paired(up, down);
                        pipe.adopt_attachment(lease.clone());
                        pipe
                    },
                    &lease,
                )?
                .register(|entry| Pending::new(shared, first.id, entry));
            // One carrier with one result from here on, whichever caller
            // still waits for it.
            half.merge(&both, arrived);
            let mut first_result = first.result;
            let mut second_result = second.result;
            tokio::spawn(async move {
                let r = {
                    let withdrawn = async {
                        first_result.closed().await;
                        second_result.closed().await;
                    };
                    let setup = Box::pin(l.setup_pair(setup, first.hint));
                    super::setup::while_open(
                        l.adapter().closed(),
                        super::setup::while_open(withdrawn, setup),
                    )
                    .await
                    .flatten()
                    .unwrap_or(Err(HandleError::Refused))
                };
                both.conclude(&r);
                let _ = first_result.send(r.clone());
                let _ = second_result.send(r);
            });
        } else {
            let mut waiting = WaitingPair { shared, token, id };
            // The partner may move the deadline once it takes this half over.
            let wait = setup_wait(clock, &setup_clock, &mut answer);
            let error = match until(self.adapter().closed(), wait).await {
                Some(Ok(result)) => return result.unwrap_or(Err(HandleError::TimedOut)),
                Some(Err(_)) => HandleError::TimedOut,
                None => HandleError::Refused,
            };
            // If the partner already took the slot, the combined setup owns
            // the deadline and the result, including a concurrent close.
            if waiting.withdraw() {
                return Err(error);
            }
        }
        answer.await.unwrap_or(Err(HandleError::Refused))
    }

    async fn setup_pair(
        &self,
        mut setup: Setup<Pending, PipeIo>,
        mut hint: PipeHint,
    ) -> Result<(), HandleError> {
        let (pending, io) = setup.parts();
        if let Some(taken) = io.taken.take() {
            crate::proto::decision::host(taken).ok_or(HandleError::SetupFailed)?;
        }
        hint.value = io.admitted_value().cloned();
        pending
            .entry
            .carrier
            .describe(|c| c.entry.clone_from(&hint.value));
        let mut setup = match self.prepare(setup, &mut hint, true).await? {
            Ok(setup) => setup,
            Err(result) => return result,
        };
        let (pending, io) = setup.parts();
        // The record is read from what the transform returned.
        self.shared
            .lock()
            .core
            .set_framing(pending.registration.id, io.framing);
        Box::pin(self.classify(setup, hint, Origin::Pair)).await
    }

    /// Reads until the listener classified the carrier.
    async fn first_record(
        shared: &ListenShared,
        id: CarrierId,
        pipe: &mut PipeIo,
        carrier: &CarrierSetup,
    ) -> Classified {
        super::lanes::first_record(pipe, |framing, bytes| {
            let now = shared.config.runtime.clock_domain.now();
            let mut st = shared.lock();
            carrier.classify(&mut st.core, id, framing, bytes, now)
        })
        .await
    }

    /// A new session on its bootstrap carrier, which keeps its slots until
    /// the transport parameters are exchanged.
    async fn start_session(
        &self,
        mut setup: Setup<Pending, PipeIo>,
        carrier: CarrierSetup,
    ) -> Result<(), HandleError> {
        let (_, pipe) = setup.parts();
        let domain = &self.shared.config.runtime.clock_domain;
        if self.adapter().is_closed() {
            return self.finish(pipe, &carrier, Ending::stopped()).await;
        }
        if !carrier.is_selected()
            && let Err(ending) = self.select(&carrier, pipe.admitted_value().cloned()).await
        {
            return self.finish(pipe, &carrier, ending).await;
        }
        carrier.clock.identify();
        if let Some(taken) = pipe.taken.take()
            && crate::proto::decision::host(taken).is_none()
        {
            return self
                .finish(
                    pipe,
                    &carrier,
                    Ending::host_failed("a takeover callback panicked"),
                )
                .await;
        }
        let core = match carrier.core(&pipe.bootstrap_pipe()) {
            Ok(core) => core,
            Err(ending) => return self.finish(pipe, &carrier, ending).await,
        };
        let setup = setup
            .prepare(async |_, pipe| {
                let mut pipe = Some(pipe);
                let shared = Shared::create_on(&mut pipe, core, Some(Role::Server), |shared| {
                    let registered = self.register_session(shared);
                    carrier.adopt(shared);
                    Some(registered)
                });
                let shared = match shared {
                    Ok(shared) => shared,
                    Err(e) => {
                        let mut pipe = pipe.take().expect("refused bootstrap carrier");
                        let ending = super::bootstrap::unstarted(&e);
                        return Err(self.close_behind(&mut pipe, &carrier, ending).await);
                    }
                };
                let closing = Closing {
                    shared: &self.shared,
                    id: None,
                    slot: None,
                    ticket: None,
                };
                let established = super::setup::while_open(
                    closing,
                    setup_wait(domain, &carrier.clock, shared.established()),
                )
                .await;
                let ending = match established {
                    None => Ending::stopped(),
                    Some(Err(bound)) => Ending::lapsed(bound),
                    Some(Ok(Ok(session))) => return Ok(session),
                    // Its own deadline is the setup's.
                    Some(Ok(Err(_))) => match carrier.clock.expired(domain.now()) {
                        Some(bound) => Ending::lapsed(bound),
                        None => Ending::rejected(),
                    },
                };
                Err(Self::ended(&carrier, ending))
            })
            .await?;
        let published = setup
            .publication()
            .map_err(HandleError::from)
            .and_then(|p| {
                p.finish_with_authority(|s, authority| {
                    let attached = self.attached_handle(&s, PipeId(0));
                    let mut wakes = WakeList::default();
                    let mut st = self.shared.lock();
                    if let Err(reason) = st.core.check_publication(st.closed, st.accept.len()) {
                        drop(st);
                        s.shared().close_unaccepted(reason);
                        return Err(HandleError::Refused);
                    }
                    st.live.queue(s.shared().id)?;
                    authority.release_published_slot(|slot| st.core.release(slot));
                    st.accept.push_back(carrier.publish(s));
                    self.shared.counts.commit(|counts| &counts.sessions);
                    st.accept_waiters.wake_all(&mut wakes);
                    drop(st);
                    Self::notify_pipe_attached(attached);
                    Ok(())
                })
            });
        published.map_err(|e| Self::ended(&carrier, Ending::Closed(Close::REFUSED, e)))
    }

    fn attached_handle(
        &self,
        session: &Session,
        id: PipeId,
    ) -> Option<(crate::OnPipeAttached, Session, crate::Pipe)> {
        let callback = self.shared.on_pipe_attached.clone()?;
        Some((callback, session.clone(), session.pipe(id)?))
    }

    fn join_attachment_handle(
        &self,
        session: &Arc<Shared<Tokio>>,
        id: PipeId,
    ) -> Option<(crate::OnPipeAttached, Session, crate::Pipe)> {
        self.shared.on_pipe_attached.as_ref()?;
        self.attached_handle(&session.application_handle(), id)
    }

    fn notify_pipe_attached(attached: Option<(crate::OnPipeAttached, Session, crate::Pipe)>) {
        if let Some((callback, session, pipe)) = attached {
            tokio::task::spawn_blocking(move || callback.call(session, pipe));
        }
    }

    // Called synchronously by Shared::create before any bootstrap I/O.
    fn register_session(&self, shared: &Arc<Shared<Tokio>>) -> Weak<ListenShared> {
        let registration = self.shared.lock().live.start(shared);
        shared.lock().io.account = Some(Box::new(AccountLink::new(
            self.shared.account.clone(),
            Some(registration),
        )));
        self.shared
            .locators
            .advertise(shared, self.shared.host.instance_id.len());
        Arc::downgrade(&self.shared)
    }

    /// The session `locator` names: the one found when the Join was
    /// classified, or the one that registers within the join's deadline when
    /// only its parameters had gone out. `Err` when the listener closes or
    /// evicts the join meanwhile.
    async fn await_presented(
        &self,
        clock: &SetupClock,
        (locator, found): (&[u8], Option<Arc<Shared<Tokio>>>),
        id: CarrierId,
    ) -> Result<Option<Arc<Shared<Tokio>>>, HandleError> {
        let presented = &self.shared.locators.pending;
        if found.is_some() || !presented.is_pending(locator) {
            return Ok(found.or_else(|| self.shared.locators.get(locator)));
        }
        let _waiting = presented.waiting();
        until(
            self.closed_or_evicted(Some(id)),
            setup_wait(
                &self.shared.config.runtime.clock_domain,
                clock,
                presented.settled(locator),
            ),
        )
        .await
        .ok_or(HandleError::Refused)?
        .map_err(|_| HandleError::TimedOut)?;
        Ok(self.shared.locators.get(locator))
    }

    /// Processes a Hello from its Locator lookup to Confirmed and, once
    /// Confirmed, hands the session the carrier.
    #[allow(clippy::too_many_arguments)]
    async fn join(
        &self,
        mut setup: Setup<Pending, PipeIo>,
        clock: SetupClock,
        target: (&[u8], Option<Arc<Shared<Tokio>>>),
        hello: &[u8],
        payment: crate::proto::session::CarrierPayment,
        source: Option<SocketAddr>,
    ) -> Result<(), HandleError> {
        use super::accept::{AcceptStep, JoinAccept, JoinCarrier};
        let (pending, pipe) = setup.parts();
        let session = self
            .await_presented(&clock, target, pending.registration.id)
            .await?;
        // A stream carrier of a session that runs over this one is refused once the join is
        // authenticated, so that a joiner that cannot see the loop backs off.
        let looped = session.as_ref().is_some_and(|session| {
            pipe.outer
                .as_ref()
                .and_then(Weak::upgrade)
                .is_some_and(|outer| runs_over(&outer, session))
        });
        // A Bound Hello needs a Binding of this carrier: it declares the contract, is not
        // split and has an exporter. A stream of a multiplexed session has none here: the
        // connection below it would vouch for streams the multiplexer's other carriers
        // open.
        let binding = (pipe.secure && !pipe.split)
            .then(|| {
                pipe.exporter
                    .as_ref()
                    .and_then(CarrierExporter::pipe_binding)
            })
            .flatten();
        let carrier = JoinCarrier {
            attachment: pipe.attachment().clone(),
            sources: pipe.record_sources(),
            framing: pipe.framing,
            binding,
            has_exporter: pipe.exporter.is_some(),
            secure: pipe.secure,
            reports_failure: pipe.reports_failure,
            admitted: pipe.admitted_value().cloned(),
            inbound: pipe.reader.is_some(),
            outbound: pipe.writer.is_some(),
            looped,
            overhead: pipe.write_overhead,
            max_record: pipe.max_record,
            kind: pipe.carrier,
            payment,
        };
        let mut acc = JoinAccept::new(
            session,
            self.shared.config.runtime.clock_domain.clone(),
            clock.deadline(),
            hello,
            carrier,
            pending.registration.id,
        );
        let deadline = acc.deadline();
        let clock = acc.clock_domain().clone();
        let mut timer = std::pin::pin!(sleep::<Tokio>(&clock, deadline));

        // Early data could be replayed. Wait for the carrier's handshake
        // before opening the Hello. Bound never accepts early data.
        if let Some(session) = acc.session()
            && let Some(done) = pipe.take_early_in()
        {
            let mode = JoinAccept::<Tokio>::parse_mode(pipe.framing, hello);
            if mode == Some(crate::proto::seal::RecordMode::Bound) {
                return self
                    .rejected(setup, RejectInfo::new(Some(2), mode, "early_data", source))
                    .await;
            }
            let early = until(self.join_stopped(pending.registration.id, session), done);
            match until(timer.as_mut(), early).await {
                Some(Some(())) => {}
                Some(None) => return Err(HandleError::Refused),
                None => return Err(HandleError::TimedOut),
            }
        }
        let open = async {
            let mut step = self.join_open(pending, &mut acc, None);
            loop {
                step = match step {
                    AcceptStep::WaitKeys => {
                        let session = acc.session().expect("named");
                        let keys = handle::join_keys_wait(session);
                        match until(self.closed_or_evicted(Some(pending.registration.id)), keys)
                            .await
                        {
                            Some(ready) => self.join_open(pending, &mut acc, Some(ready)),
                            None => {
                                return AcceptStep::End(
                                    acc.stopped(pending.entry.setup.checkpoint()),
                                );
                            }
                        }
                    }
                    AcceptStep::Ask(check, decision) => {
                        let session = acc.session().expect("named");
                        let ended = self.join_stopped(pending.registration.id, session);
                        match super::hooks::settle_by(decision, &clock, None, ended).await {
                            Some(ok) => {
                                if ok
                                    && matches!(check, super::accept::Check::Mode)
                                    && let Err(error) = pipe.reserve_carrier_memory(session)
                                {
                                    return AcceptStep::End(acc.failed(error.into()));
                                }
                                acc.allowed(check, ok)
                            }
                            None => {
                                return AcceptStep::End(
                                    acc.stopped(pending.entry.setup.checkpoint()),
                                );
                            }
                        }
                    }
                    AcceptStep::Delay(delay) => {
                        let session = acc.session().expect("named");
                        let ended = self.join_stopped(pending.registration.id, session);
                        let delay = sleep::<Tokio>(&clock, clock.now().checked_add(delay));
                        if until(ended, delay).await.is_none() {
                            return AcceptStep::End(acc.stopped(pending.entry.setup.checkpoint()));
                        }
                        acc.delayed(true)
                    }
                    finished => return finished,
                };
            }
        };
        let (reply, evicted) = match until(timer.as_mut(), open).await {
            None => return Err(HandleError::TimedOut),
            Some(AcceptStep::End(e)) => return Err(e),
            Some(AcceptStep::Reject(reason, mode)) => {
                return self
                    .rejected(setup, RejectInfo::new(Some(2), mode, reason, source))
                    .await;
            }
            Some(AcceptStep::Refuse(reply)) => {
                let write =
                    super::accept::JoinWrite::new(acc.session().expect("named").clone(), reply);
                let mut pipe = setup
                    .claim(Transfer::Reply)
                    .map_err(|e| acc.commit_failed(e))?;
                // Delivering the refusal is still part of the Join handshake.
                let end = earlier(deadline, clock.now().checked_add(super::tokio::DRAIN_LIMIT));
                let clock = clock.clone();
                tokio::spawn(async move {
                    let reply = crate::proto::decision::host_future(|| async move {
                        if super::sealed::write_join_unit(&mut pipe, write)
                            .await
                            .is_ok()
                        {
                            pipe.end_unused(true, false).await;
                        }
                    });
                    let _ = timeout(&clock, end, reply).await;
                });
                return Err(HandleError::Refused);
            }
            Some(AcceptStep::Reply { bytes, evicted }) => (bytes, evicted),
            Some(AcceptStep::WaitKeys | AcceptStep::Ask(..) | AcceptStep::Delay(_)) => {
                unreachable!("join still opening")
            }
        };
        let session = acc.session().expect("named").clone();
        {
            let mut wakes = WakeList::default();
            let mut st = self.shared.lock();
            st.evict(evicted, &mut wakes);
        }
        let write = super::accept::JoinWrite::new(session.clone(), reply);
        let confirm = async {
            super::sealed::write_join_unit(pipe, write).await?;
            // The acceptor's records wait for Confirmed.
            let mut input = Vec::new();
            loop {
                match acc.confirm(&mut input) {
                    Ok(true) => return Ok::<_, CarrierError>(input),
                    Ok(false) => {}
                    Err(()) => return Err(io::ErrorKind::InvalidData.into()),
                }
                if read_unit(pipe, &mut input).await? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
        };
        // An Unconfirmed carrier ends with its session and with the listener.
        let confirm = until(
            self.join_stopped(pending.registration.id, &session),
            confirm,
        );
        let confirmed = until(timer.as_mut(), confirm)
            .await
            .ok_or(HandleError::TimedOut)?;
        let rest = match confirmed {
            Some(Ok(rest)) => rest,
            Some(Err(e)) => return Err(acc.carrier_failed(e)),
            // Nothing the peer did: no authentication failure.
            None => return Err(acc.stopped(pending.entry.setup.checkpoint())),
        };
        if acc.sends_on_pipe() {
            pipe.register_carrier_stats();
        }
        // A pipe held for its activation hook: installed after the hook.
        let mut held = None;
        let mut callback = None;
        setup
            .publication()
            .map_err(|e| acc.commit_failed(e))?
            .finish(|mut pipe| {
                let super::accept::Attached {
                    mut install,
                    records,
                    want_in,
                    want_out,
                } = acc.attach()?;
                let attached = install.id();
                callback = self.join_attachment_handle(&session, attached);
                // A pipe of its session now, no longer taking a source slot.
                pipe.prefix = rest;
                pipe.resolve_lanes();
                let mut pipe = match records {
                    Some((s, o)) => seal_carrier(pipe, s, o),
                    None => pipe,
                };
                if let Some(m) = pipe.max_record {
                    // Fits: checked against the join's mode before it was confirmed.
                    if session
                        .set_pipe_limits(attached, m, pipe.write_overhead)
                        .is_err()
                    {
                        return Err(install.resource_limit());
                    }
                }
                pipe.release_unused(want_in, want_out);
                if claim_carrier(&session, attached.0, pipe.outer.take()).is_err() {
                    // A loop formed since the check above, through another session:
                    // ZMUX_PIPE_RESOURCE_LIMIT.
                    return Err(install.resource_limit());
                }
                if session.lock().core.holds_active(attached.0) {
                    held = Some((install, pipe));
                    return Ok(());
                }
                // A session closing meanwhile takes no new pipe (the guard forgets it).
                session
                    .attach_task(attached.0, pipe)
                    .map_err(|e| acc.failed(e.into()))?;
                install.installed().map_err(|e| acc.failed(e.into()))
            })?;
        if let Some((install, pipe)) = held {
            // The carrier stays here, untouched by the engine, until the hook
            // returns; the listener's close does not cancel it.
            let id = install.id();
            let admitted = session.lock().core.pipe_admitted(id);
            if super::activation::activate(session.clone(), id, false, admitted)
                .await
                .is_err()
            {
                drop(pipe);
                acc.failed(crate::JoinError::Refused);
                return Err(HandleError::Refused);
            }
            super::activation::release(&session, id);
            session
                .attach_task(id.0, pipe)
                .map_err(|e| acc.failed(e.into()))?;
            install.installed().map_err(|e| acc.failed(e.into()))?;
        }
        // Counted once attached.
        self.shared.counts.commit(|counts| &counts.joins);
        acc.report_success();
        Self::notify_pipe_attached(callback);
        drop(session);
        Ok(())
    }

    /// Opens the Hello unless the listener closed or evicted the carrier
    /// meanwhile; `ready` is the answer of a key wait, if one came first.
    fn join_open(
        &self,
        pending: &Pending,
        acc: &mut super::accept::JoinAccept<Tokio>,
        ready: Option<bool>,
    ) -> super::accept::AcceptStep {
        // The listener's lock is never taken under a session's.
        let closed = {
            let st = self.shared.lock();
            // Evicted for a newer carrier while it waits: closed like one
            // waiting for its first record.
            st.closed || st.evicted.contains(&pending.registration.id)
        };
        if closed {
            return super::accept::AcceptStep::End(HandleError::Refused);
        }
        match ready {
            None => acc.start(),
            Some(r) => acc.keys_ready(r),
        }
    }

    /// Ready once a Hello's handshake has nothing left to wait for: its session ended, the
    /// listener closed or the carrier was evicted.
    async fn join_stopped(&self, id: CarrierId, session: &Shared<Tokio>) {
        let ended = handle::session_ended_wait(session);
        let _ = until(self.closed_or_evicted(Some(id)), ended).await;
    }

    /// Ready once the listener closes or the carrier `id` (if any) was
    /// evicted.
    fn closed_or_evicted(&self, id: Option<CarrierId>) -> impl Future<Output = ()> + '_ {
        let mut closing = Closing {
            shared: &self.shared,
            id,
            slot: None,
            ticket: None,
        };
        std::future::poll_fn(move |cx| Pin::new(&mut closing).poll(cx))
    }

    /// The reject policy of an unauthenticated join: closed, or stalled without a byte for
    /// the listener's join timeout from the refusal, keeping its slot. The response and the
    /// way of ending are the same whether or not the Locator names a session.
    fn rejected(
        &self,
        setup: Setup<Pending, PipeIo>,
        info: RejectInfo,
    ) -> impl Future<Output = Result<(), HandleError>> + '_ {
        let refused = self.shared.config.runtime.clock_domain.now();
        // Rejection can hold a large admission state across a host callback.
        // Keep it out of every successful carrier setup's future.
        Box::pin(async move {
            setup
                .prepare(async |pending, pipe| {
                    self.refuse(
                        (&info, refused),
                        Some(pending.registration.id),
                        Some(&mut pending.entry),
                        Some(pipe),
                    )
                    .await;
                    Ok(())
                })
                .await?;
            Err(HandleError::Rejected)
        })
    }

    /// The reject policy for `info`, refused at `refused`: closed, or stalled without a
    /// byte ([`super::setup::stall_end`]). The stall requires and
    /// keeps the entry's slots. An Unconfirmed carrier's stall ends if it is evicted.
    async fn refuse(
        &self,
        (info, refused): (&RejectInfo, Instant),
        id: Option<CarrierId>,
        entry: Option<&mut Entry>,
        pipe: Option<PipeIo>,
    ) {
        let end = super::setup::stall_end(
            refused,
            info,
            self.shared.config.timeouts.join_timeout,
            self.limits().handshake_timeout,
            self.shared.stall_max,
        );
        if self.reject_response(info, id).await != RejectAction::Stall {
            return;
        }
        let Some(stall) = entry.and_then(|entry| {
            entry
                .start_stall()
                .then(|| entry.setup.stalled(pipe))
                .flatten()
        }) else {
            return;
        };
        let shared = self.shared.clone();
        tokio::spawn(async move {
            let _ = until(
                Entry::stall_end(&shared, stall.slot()),
                sleep::<Tokio>(&shared.config.runtime.clock_domain, end),
            )
            .await;
            drop(stall);
        });
    }
}

/// A carrier's memory reservation on its listener.
pub struct MemoryCharge(crate::proto::memory::Reservation);

impl MemoryCharge {
    /// Changes the reservation before using more capacity. A refusal
    /// preserves the existing grant.
    ///
    /// # Errors
    ///
    /// The listener's budget has insufficient room for the increase.
    pub fn resize(&mut self, bytes: u64) -> io::Result<()> {
        if self.0.resize(bytes) {
            Ok(())
        } else {
            Err(io::Error::other("listener memory budget exhausted"))
        }
    }
}

impl std::fmt::Debug for MemoryCharge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryCharge")
            .field("bytes", &self.0.bytes())
            .finish_non_exhaustive()
    }
}

enum Origin {
    Single(Option<super::lanes::Exempt>),
    Pair,
}

/// A carrier among the listener's pending carriers, until it is classified, joined or given
/// up, with the entry that holds its slots.
struct Pending {
    registration: super::setup::Registration<ListenShared>,
    entry: Entry,
}

impl Owner for Pending {
    type Table = ListenShared;
    fn authority(&mut self) -> &mut Authority<ListenShared> {
        &mut self.entry.setup
    }
}

/// The owner of a listener's carrier, with its entry.
trait SetupOwner: Owner<Table = ListenShared> {
    fn entry(&mut self) -> &mut Entry;
}

impl SetupOwner for Entry {
    fn entry(&mut self) -> &mut Entry {
        self
    }
}

impl SetupOwner for Pending {
    fn entry(&mut self) -> &mut Entry {
        &mut self.entry
    }
}

/// Writes `units` in order, a message each on a message carrier.
async fn write_units(
    writer: &mut super::tokio::Writer,
    framing: Framing,
    units: &[Vec<u8>],
) -> io::Result<()> {
    for unit in units {
        let atomic = framing == Framing::Records;
        super::sealed::write_writer_unit(writer, atomic, unit, &mut 0, &mut false).await?;
    }
    Ok(())
}

impl Pending {
    fn new(shared: &Arc<ListenShared>, id: CarrierId, mut entry: Entry) -> Self {
        entry.setup.register(id);
        Self {
            registration: super::setup::Registration {
                table: shared.clone(),
                id,
            },
            entry,
        }
    }
}

/// [`Listener::accept`]; dropped while waiting, it leaves the waiters.
struct Accept<'a> {
    shared: &'a ListenShared,
    ticket: Option<Ticket>,
}

impl Future for Accept<'_> {
    type Output = Option<Session>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Session>> {
        let this = self.get_mut();
        let mut st = this.shared.lock();
        let queued = st.accept.pop_front();
        if let Some(queued) = &queued {
            st.live.accept(queued.session.shared().id);
        }
        if queued.is_some() || st.closed || st.core.shutting_down() {
            if let Some(t) = this.ticket.take() {
                st.accept_waiters.remove(t);
            }
            drop(st);
            return Poll::Ready(queued.map(Queued::accept));
        }
        st.accept_waiters.register(&mut this.ticket, cx.waker());
        Poll::Pending
    }
}

impl Drop for Accept<'_> {
    fn drop(&mut self) {
        if let Some(t) = self.ticket.take() {
            self.shared.lock().accept_waiters.remove(t);
        }
    }
}

/// Resolves once the listener is closed; dropped while waiting, it leaves
/// the waiters.
struct Closing<'a> {
    shared: &'a ListenShared,
    /// The carrier, which an eviction ends too.
    id: Option<CarrierId>,
    /// The slots of a stalled carrier, which an eviction ends too.
    slot: Option<Slot>,
    ticket: Option<Ticket>,
}

impl Future for Closing<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let mut st = this.shared.lock();
        let evicted = this
            .id
            .and_then(|id| st.evicted.iter().position(|&e| e == id));
        // Seen by the stall's end, which then gives up the slot.
        let slot_gone = this.slot.is_some_and(|s| st.evicted_slots.contains(&s));
        if st.closed || evicted.is_some() || slot_gone {
            if let Some(t) = this.ticket.take() {
                st.close_waiters.remove(t);
            }
            return Poll::Ready(());
        }
        st.close_waiters.register(&mut this.ticket, cx.waker());
        Poll::Pending
    }
}

impl Drop for Closing<'_> {
    fn drop(&mut self) {
        if let Some(t) = self.ticket.take() {
            self.shared.lock().close_waiters.remove(t);
        }
    }
}

/// Withdraws an unmatched half synchronously when its caller drops the future.
struct Withdraw(Arc<super::setup::Handoff>);
impl Drop for Withdraw {
    fn drop(&mut self) {
        self.0.withdraw();
    }
}

struct WaitingPair<'a> {
    shared: &'a ListenShared,
    token: [u8; PAIRING_TOKEN_LEN],
    id: CarrierId,
}

impl WaitingPair<'_> {
    fn withdraw(&mut self) -> bool {
        let mut st = self.shared.lock();
        if st.pairs.get(&self.token).is_some_and(|s| s.id == self.id) {
            st.core.withdraw_pair(&self.token, self.id);
            st.core.done(self.id);
            let slot = st.pairs.remove(&self.token);
            drop(st);
            drop(slot);
            return true;
        }
        false
    }
}

impl Drop for WaitingPair<'_> {
    fn drop(&mut self) {
        self.withdraw();
    }
}

/// Shared by a split attachment and work that can outlive its carrier.
pub(crate) struct PairLease {
    shared: Weak<ListenShared>,
    token: [u8; PAIRING_TOKEN_LEN],
    id: CarrierId,
}

impl Drop for PairLease {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.upgrade() {
            let mut st = shared.lock();
            st.core.unpair(&self.token, self.id);
            st.core.done(self.id);
        }
    }
}

/// A connection from its arrival until it enters the listener
/// ([`SetupGuard::enter`]) or is set up without
/// ([`SetupGuard::done`]: an HTTP connection, whose requests enter one by
/// one). Dropped before, it counts the connection once: as a timeout past
/// its deadline ([`ListenerStats::timed_out`]), else as a setup failure
/// ([`ListenerStats::setup_failures`]); with an admission, as a failed
/// handshake there ([`AdmissionStats::handshake_failed`]), or as closed once
/// the listener is.
pub struct SetupGuard {
    shared: Option<Arc<ListenShared>>,
    clock: SetupClock,
}

impl std::fmt::Debug for SetupGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SetupGuard")
    }
}

impl SetupGuard {
    /// The end of the setup on the listener's clock, its `handshake_timeout`
    /// after the arrival; `None` is unbounded.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.clock.carrier_deadline()
    }

    /// The setup completed: nothing is counted.
    pub fn done(mut self) {
        self.shared = None;
    }

    /// [`ListenerAdapter::reserve_memory`] for this connection. Without the
    /// room the listener refused it at a limit, and it counts as such
    /// ([`ListenerStats::refused`]) and nowhere else.
    ///
    /// # Errors
    ///
    /// The listener's budget has insufficient room.
    pub fn reserve_memory(&mut self, bytes: u64) -> io::Result<MemoryCharge> {
        let Some(shared) = &self.shared else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        let charge = shared.reserve_memory(bytes);
        if charge.is_err() {
            shared.count(&HandleError::Refused);
            self.shared = None;
        }
        charge
    }

    /// [`ListenerAdapter::enter`] for this connection: its entry keeps the
    /// arrival and the deadline.
    #[must_use]
    pub fn enter(mut self, peer: SocketAddr, source: Option<SocketAddr>) -> Option<Entry> {
        let shared = self.shared.take()?;
        let mut entry = Entry::new(shared, self.clock.clone(), source.unwrap_or(peer), peer);
        if let Err(e) = entry.listener().reserve(&mut entry) {
            entry.carrier.count(&e);
            return None;
        }
        entry.handshaken = false;
        Some(entry)
    }
}

impl Drop for SetupGuard {
    fn drop(&mut self) {
        let Some(shared) = self.shared.take() else {
            return;
        };
        if shared.admission.is_none() {
            shared.count(&shared.outer_end(&self.clock));
            return;
        }
        let closed = shared.lock().closed;
        let outcome = if closed {
            Outcome::Closed
        } else {
            Outcome::HandshakeFailed
        };
        shared.counts.admit(outcome, None);
    }
}

/// After a failed accept: a connection that went away before it was
/// accepted is no reason to wait; anything else (no file descriptors or
/// memory left) is retried after 100 ms, so that an accept loop does not
/// spin.
async fn accept_failed(e: &io::Error) {
    // Host accept I/O backoff holds no protocol state.
    if super::accept_backs_off(e) {
        tokio::time::sleep(super::ACCEPT_BACKOFF).await;
    }
}

#[cfg(test)]
mod registration_tests {
    use super::*;
    use std::io;
    use std::sync::mpsc;
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    #[test]
    fn classified_input_retires_the_first_record_timer() {
        let mut options = ListenerConfig::default();
        options.limits.first_record_timeout = Duration::from_secs(1);
        options.limits.handshake_timeout = Some(Duration::from_secs(10));
        let listener = Listener::new(Config::default(), options).unwrap();
        for _ in 0..200 {
            let entry = listener
                .adapter()
                .enter("127.0.0.1:80".parse().unwrap(), None)
                .unwrap();
            let carrier = &entry.carrier;
            let now = carrier.now();
            carrier.clock.begin_first(now);
            let due = carrier.clock.deadline().unwrap();
            let mut st = listener.shared.lock();
            let id = st.core.open(None, Framing::Records);
            let first = carrier.classify(
                &mut st.core,
                id,
                Framing::Records,
                b"\xffQS0\r\n\r\n\0",
                now,
            );
            assert!(matches!(first, Classified::NewSession { .. }));
            drop(st);
            assert!(carrier.clock.expired(due).is_none());
            #[cfg(feature = "blocking")]
            assert!(matches!(carrier.expire(due), Ok(None)));
        }
    }

    struct FirstWrite {
        io: DuplexStream,
        listener: Listener,
        observed: Option<mpsc::Sender<bool>>,
    }
    impl AsyncRead for FirstWrite {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            dst: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, dst)
        }
    }
    impl AsyncWrite for FirstWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            src: &[u8],
        ) -> Poll<io::Result<usize>> {
            if let Some(observed) = self.observed.take() {
                let routed = self.listener.shared.locators.any();
                let ready = routed.is_some_and(|shared| shared.lock().io.account.is_some());
                let _ = observed.send(ready);
            }
            Pin::new(&mut self.io).poll_write(cx, src)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn listener_enforces_the_exact_initial_credit_cutoff_on_the_wire() {
        use crate::proto::{TransportErrorCode, session::SessionError};

        let config = Config::default();
        let cutoff = crate::proto::session::minimum_listener_admission(&config);
        for budget in [cutoff - 1, cutoff] {
            let options = ListenerConfig {
                memory_budget: Some(crate::MemoryBudget::new(Some(budget))),
                ..Default::default()
            };
            let listener = Listener::new(config.clone(), options).unwrap();
            let (a, b) = tokio::io::duplex(65_536);
            let (connect, setup) = tokio::time::timeout(Duration::from_secs(30), async {
                tokio::join!(
                    Session::start(PipeIo::new(a), Role::Client, config.clone()),
                    listener.handle_pipe(PipeIo::new(b), PipeHint::default())
                )
            })
            .await
            .expect("bootstrap watchdog");
            if budget == cutoff {
                assert!(setup.is_ok());
                assert!(connect.is_ok());
                assert_eq!(listener.shared.account.ledger.snapshot().used, cutoff);
            } else {
                assert_eq!(setup, Err(HandleError::Refused));
                let error = match connect {
                    Err(crate::ConnectError::SessionLost(error)) => error,
                    Ok(session) => tokio::time::timeout(Duration::from_secs(30), session.closing())
                        .await
                        .expect("refusal watchdog"),
                    Err(other) => panic!("unexpected connect error: {other}"),
                };
                assert!(
                    matches!(
                        error,
                        SessionError::TransportClosed {
                            code: TransportErrorCode::CONNECTION_REFUSED,
                            remote: true,
                            ..
                        }
                    ),
                    "{error:?}"
                );
                assert_eq!(listener.shared.account.ledger.snapshot().used, 0);
            }
            listener.close();
        }
    }

    #[tokio::test]
    async fn ended_session_leaves_the_registry_while_handles_are_retained() {
        let listener = Listener::new(Config::default(), ListenerConfig::default()).unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let (client, setup) = tokio::join!(
            Session::start(PipeIo::new(a), Role::Client, Config::default()),
            listener.handle_pipe(PipeIo::new(b), PipeHint::default())
        );
        setup.unwrap();
        let client = client.unwrap();
        let server = listener.accept().await.unwrap();
        assert_eq!(listener.shared.lock().live.accepted().len(), 1);
        client.close(VarInt::ZERO, b"").await;
        server.closed().await;
        assert!(listener.shared.lock().live.accepted().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn session_refusal_during_establishment() {
        let listener = Listener::new(Config::default(), ListenerConfig::default()).unwrap();
        let (client, server) = tokio::io::duplex(65536);
        let mut setup =
            std::pin::pin!(listener.handle_pipe(PipeIo::new(server), PipeHint::default()));
        let dial = tokio::spawn(Session::start(
            PipeIo::new(client),
            Role::Client,
            Config::default(),
        ));
        // Hold the setup between registration and publication.
        std::future::poll_fn(|cx| {
            assert!(setup.as_mut().poll(cx).is_pending());
            if listener.shared.lock().live.establishing().is_empty() {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
        listener
            .shutdown(VarInt::from_u32(42), b"maintenance")
            .await
            .unwrap();
        assert_eq!(setup.await, Err(HandleError::Refused));
        let error = match dial.await.unwrap() {
            Ok(session) => session.closing().await,
            Err(crate::ConnectError::SessionLost(error)) => error,
            Err(other) => panic!("{other:?}"),
        };
        assert!(matches!(error, crate::SessionError::TransportClosed {
            code: crate::TransportErrorCode::CONNECTION_REFUSED, reason, remote: true, ..
        } if reason.as_ref() == b"maintenance"));
        assert_eq!(listener.stats().sessions, 0);
        assert_eq!(listener.stats().refused, 1);
    }

    #[tokio::test]
    async fn client_connect_order_can_differ_from_listener_accept_order() {
        use std::future::poll_fn;
        use std::pin::pin;

        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = Listener::new(Config::default(), ListenerConfig::default()).unwrap();
            let (client, server) = tokio::io::duplex(65536);
            let mut first_setup = pin!(listener.handle_pipe(
                PipeIo::new(server).with_protocol("first"),
                PipeHint::default(),
            ));
            let mut first_client = pin!(Session::start(
                PipeIo::new(client),
                Role::Client,
                Config::default()
            ));
            let first_client = poll_fn(|cx| {
                // Once the server driver can do the handshake, hold its setup
                // future so it cannot publish the session to the accept queue.
                if listener.shared.lock().live.establishing().is_empty() {
                    assert!(first_setup.as_mut().poll(cx).is_pending());
                }
                first_client.as_mut().poll(cx)
            })
            .await
            .unwrap();
            assert_eq!(listener.stats().sessions, 0);

            let (client, server) = tokio::io::duplex(65536);
            let (second_client, second_setup) = tokio::join!(
                Session::start(PipeIo::new(client), Role::Client, Config::default()),
                listener.handle_pipe(
                    PipeIo::new(server).with_protocol("second"),
                    PipeHint::default()
                ),
            );
            let _second_client = second_client.unwrap();
            second_setup.unwrap();
            first_setup.await.unwrap();

            let second_server = listener.accept().await.unwrap();
            let first_server = listener.accept().await.unwrap();
            assert_eq!(second_server.info().protocol.as_deref(), Some("second"));
            assert_eq!(first_server.info().protocol.as_deref(), Some("first"));

            let mut send = first_client.open_uni(None).await.unwrap();
            send.write_chunk(crate::Chunk::from_static(b"first"))
                .await
                .unwrap();
            send.finish().unwrap();
            let mut recv = first_server.accept_uni().await.unwrap();
            assert_eq!(recv.read_to_end(5).await.unwrap(), b"first");
            let mut mismatched = pin!(second_server.accept_uni());
            assert!(poll_fn(|cx| Poll::Ready(mismatched.as_mut().poll(cx).is_pending())).await);
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn registration_and_accounting_precede_bootstrap_io() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let config = Config {
                multipath: crate::MultipathConfig {
                    steady_attachments: 4,
                    pipe_auth: crate::PipeAuth {
                        psk: Some(crate::JoinSecret::new(vec![7; 32])),
                        ..Default::default()
                    },
                    ..Default::default()
                },

                ..Config::default()
            };
            let config = Arc::new(config);
            let listener = Listener::new(config.clone(), ListenerConfig::default())
                .expect("valid listener configuration");
            let (a, b) = tokio::io::duplex(65536);
            let client = tokio::spawn(Session::start(PipeIo::new(a), Role::Client, config.clone()));
            let (observed, seen) = mpsc::channel();
            let carrier = FirstWrite {
                io: b,
                listener: listener.clone(),
                observed: Some(observed),
            };
            let shared = Shared::create(
                &mut Some(PipeIo::new(carrier)),
                config,
                Role::Server,
                Some(Role::Server),
                Some(&[9; 16]),
                Some(listener.shared.account.ledger.clone()),
                |shared| {
                    // Give another runtime worker a chance to expose any
                    // mistakenly started driver before registration.
                    assert!(
                        matches!(
                            seen.recv_timeout(Duration::from_millis(100)),
                            Err(mpsc::RecvTimeoutError::Timeout)
                        ),
                        "bootstrap I/O started before the registration callback"
                    );
                    Some(listener.register_session(shared))
                },
            )
            .expect("create session");
            assert!(
                seen.recv_timeout(Duration::from_secs(1))
                    .expect("first bootstrap write"),
                "bootstrap write lacked a live locator route or memory account"
            );
            let server = shared.established().await.expect("server established");
            let client = client
                .await
                .expect("client task")
                .expect("client established");
            server.abort(VarInt::ZERO, b"done");
            server.closing().await;
            client.closing().await;
            listener.close();
        })
        .await
        .expect("registration test deadline");
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::*;

    #[tokio::test]
    async fn rejected_pipe_stalls_do_not_add_admission_outcomes() {
        let limits = ListenerConfig {
            admission: Some(Admission::new(0, |_, _| AdmissionVerdict::accept(0))),
            on_reject: Some(crate::OnReject::new(|_| RejectAction::Stall)),
            ..ListenerConfig::default()
        };
        let listener = Listener::new(Config::default(), limits).unwrap();
        listener
            .refuse(
                (
                    &RejectInfo::new(Some(2), None, "pending_limit", None),
                    Instant::now(),
                ),
                None,
                None,
                None,
            )
            .await;
        assert_eq!(listener.stats().admission, AdmissionStats::default());
    }
}

#[cfg(test)]
mod setup_bound_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test(start_paused = true)]
    async fn takeover_head_settles_once() {
        for (case, expected) in [
            (0, (1, 0, 0, 0)),
            (1, (0, 1, 0, 0)),
            (2, (0, 0, 1, 0)),
            (3, (0, 0, 0, 1)),
        ] {
            let config = ListenerConfig {
                admission: Some(Admission::new(0, |_, _| AdmissionVerdict::takeover())),
                fallback: Some(Fallback::new(|_| async {})),
                ..ListenerConfig::default()
            };
            let listener = Listener::new(Config::default(), config).unwrap();
            let mut entry = listener.adapter().enter(NO_ADDR, None).unwrap();
            assert!(matches!(
                entry
                    .decide_request(CarrierInfo::new(), None::<&mut tokio::io::Empty>)
                    .await,
                Admit::TakeOver(_)
            ));
            let written = match case {
                0 => entry.takeover_head(std::future::ready(true)).await,
                1 => entry.takeover_head(std::future::ready(false)).await,
                2 => entry.takeover_head(std::future::pending()).await,
                _ => {
                    listener.close();
                    entry.takeover_head(std::future::pending()).await
                }
            };
            if written {
                let (io, _) = tokio::io::duplex(64);
                entry.take_over(PipeIo::new(io), Vec::new()).await;
            }
            drop(entry);
            let stats = listener.stats().admission;
            assert_eq!(
                (
                    stats.takeover,
                    stats.handshake_failed,
                    stats.peek_timed_out,
                    stats.closed
                ),
                expected
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overflowing_handshake_deadline_waits_until_listener_close() {
        let config = ListenerConfig {
            limits: ListenerLimits {
                handshake_timeout: None,
                ..ListenerLimits::default()
            },
            ..ListenerConfig::default()
        };
        let listener = Listener::new(Config::default(), config).unwrap();
        let entry = listener.adapter().enter(NO_ADDR, None).unwrap();
        let mut step = std::pin::pin!(entry.setup_step(std::future::pending::<()>()));
        assert!(std::future::poll_fn(|cx| Poll::Ready(step.as_mut().poll(cx).is_pending())).await);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(std::future::poll_fn(|cx| Poll::Ready(step.as_mut().poll(cx).is_pending())).await);
        listener.close();
        assert_eq!(step.await, None);
    }

    struct Live {
        count: Arc<AtomicUsize>,
        dropped: tokio::sync::mpsc::UnboundedSender<()>,
    }

    impl Drop for Live {
        fn drop(&mut self) {
            self.count.fetch_sub(1, Relaxed);
            let _ = self.dropped.send(());
        }
    }

    /// Setups that never enter the listener (a handshake before it, or
    /// carriers entering one by one) stay within `max_pending`: a new
    /// connection beyond it ends the oldest setup.
    #[tokio::test]
    async fn setups_without_an_entry_stay_within_max_pending() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let limits = ListenerConfig {
                limits: ListenerLimits {
                    handshake_timeout: None,
                    max_pending: Some(3),
                    ..ListenerLimits::default()
                },
                ..ListenerConfig::default()
            };
            let listener =
                Listener::new(Config::default(), limits).expect("valid listener configuration");
            let live = Arc::new(AtomicUsize::new(0));
            let count = live.clone();
            let (dropped, mut releases) = tokio::sync::mpsc::unbounded_channel();
            let mut accepted = 0;
            let host = listener.clone();
            let serving = tokio::spawn(async move {
                host.adapter()
                    .serve_connections(
                        move || {
                            accepted += 1;
                            let next = accepted <= 20;
                            async move {
                                if next {
                                    Some(Ok(()))
                                } else {
                                    std::future::pending().await
                                }
                            }
                        },
                        move |(), _| {
                            count.fetch_add(1, Relaxed);
                            let guard = Live {
                                count: count.clone(),
                                dropped: dropped.clone(),
                            };
                            async move {
                                let _guard = guard;
                                std::future::pending::<Result<(), ()>>().await
                            }
                        },
                        |_l, ()| async {},
                    )
                    .await;
            });
            for _ in 0..17 {
                releases.recv().await.unwrap();
            }
            assert_eq!(live.load(Relaxed), 3);
            listener.close();
            serving.await.expect("serve loop");
            for _ in 0..3 {
                releases.recv().await.unwrap();
            }
            assert_eq!(live.load(Relaxed), 0);
        })
        .await
        .expect("setup bound test watchdog");
    }
}
