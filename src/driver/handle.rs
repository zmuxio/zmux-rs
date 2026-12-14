//! The application's handles, shared by both drivers: [`Session`],
//! [`SendStream`], [`RecvStream`], and [`Pipe`] are
//! generic over the [`Driver`], so that every operation is written once:
//! lock the core, run one command, then either return or register a wait.
//!
//! Waiting operations are futures: the tokio driver awaits them, the std
//! driver runs them on the calling thread, parking it between polls with a
//! waker that unparks it (`blocking::block`). A wait leaves its list when
//! its future is dropped: an `async` caller that is cancelled, or a
//! blocking call that timed out.
//!
//! What differs between the drivers is behind [`Driver`]: their part of the
//! state under the core lock, the work they defer until after it, how they
//! learn that a command produced output (the session task, or the writer
//! threads), the tokio driver's write-through and read-through fast paths
//! (`super::through`), and how a carrier is attached.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, Weak};
#[cfg(all(feature = "test-hooks", feature = "blocking"))]
use std::sync::{Condvar, Mutex as StdMutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

#[cfg(feature = "tokio")]
use bytes::Buf;
use bytes::Bytes;

use super::attachment::{Attachment, JoinResources, PipeOutcome};
use super::events::EventQueue;
use super::hooks::{HookStart, TraceQueue, WindowHook, ask, trace};
use super::resources::{Kind, Live};
use super::sync::Mutex;
use super::wait::{Attempt, List, Open, Ticket, Wait, Waiters, Waiting, open_now};
use super::wake::{Defer, Locked, WakeList};
use super::{Event as AppEvent, GoAway, StreamId};
use crate::error::{ConnectError, ReadExactError, ReadToEndError};
use crate::proto::VarInt;
use crate::proto::exporter::CarrierExporter;
use crate::proto::frame::{Dir, Priority};
use crate::proto::limit::{self, DatagramLimiter};
use crate::proto::meter::Meter;
use crate::proto::record::Framing;
use crate::proto::session::TraceRecord;
use crate::proto::session::{
    self as core, CapacityFloor, Config, CoreEvent, DatagramError, LaneId, Multipath, OpenError,
    PipeError, PipeHalf, PipeId, PipeOptions, PipeStats, Preamble, QualityBand, ReceivedDatagram,
    Role, Scheduler, SendOutcomeKind, SessionError, SessionStats, State as CoreState, StreamError,
    StreamKey, StreamStats,
};
use crate::proto::session::{DirectionState, InboundState, LogLevel, Logger, OutboundState};
#[cfg(feature = "tokio")]
use crate::proto::session::{Piece, PieceCursor, TransmitBuf};

/// A driver of sessions: the tokio driver (`Tokio`, feature `tokio`) or the
/// std driver (`Blocking`, feature `blocking`). Sealed: its items are the
/// drivers' internals.
pub trait Driver: std::fmt::Debug + Clone + sealed::Sealed + Sized + Send + Sync + 'static {
    /// The driver's part of the session state, under the core lock.
    #[doc(hidden)]
    type Io: Send;
    /// Work the driver decides under the core lock and does after it.
    #[doc(hidden)]
    type Deferred: Default + Send;
    /// The driver's part of the session outside the core lock.
    #[doc(hidden)]
    type Paths: Send + Sync;
    /// The driver's carrier type (`PipeIo`).
    #[doc(hidden)]
    type Carrier: Send + 'static;
    /// What a stream handle keeps for blocking calls (their timeout).
    #[doc(hidden)]
    type Timeout: Copy + Default + Send + Sync + Unpin;
    /// The application's dial function (`zmux::Dial`,
    /// `zmux::blocking::Dial`).
    #[doc(hidden)]
    type Dial: Clone + Send + Sync + 'static;

    #[doc(hidden)]
    fn spawn_controller(future: impl Future<Output = ()> + Send + 'static);

    #[doc(hidden)]
    fn candidate_metadata(
        io: &mut Self::Carrier,
        kind: crate::CarrierKind,
        variant: Option<&Arc<str>>,
    );

    #[doc(hidden)]
    fn hold_cleanup(io: &mut Self::Carrier, guard: impl Send + 'static);

    #[doc(hidden)]
    fn controller_bootstrap(
        io: Self::Carrier,
        config: Arc<Config>,
    ) -> Result<Arc<Shared<Self>>, ConnectError>;

    #[doc(hidden)]
    fn spawn_join(shared: &Shared<Self>, f: impl Future<Output = ()> + Send + 'static);

    #[doc(hidden)]
    fn join_callback<T: Send + 'static>(
        call: impl FnOnce() -> crate::Decision<T> + Send + 'static,
    ) -> impl Future<Output = Option<crate::Decision<T>>> + Send;

    #[doc(hidden)]
    fn sleep_until(deadline: Instant) -> impl Future<Output = ()> + Send;

    #[doc(hidden)]
    fn resolve_join_exporter(carrier: &Self::Carrier) -> impl Future<Output = ()> + Send + 'static;

    /// The session clock.
    #[doc(hidden)]
    fn now() -> Instant;

    /// Whether deferred work is pending.
    #[doc(hidden)]
    fn deferred_pending(deferred: &Self::Deferred) -> bool;

    /// The core asked to close a carrier half.
    #[doc(hidden)]
    fn close_pipe(state: &mut State<Self>, pipe: u64, half: PipeHalf, abort: bool);

    /// The core asks for a lane of an outbound pipe: a driver whose
    /// carriers have no lanes refuses it, which costs the pipe nothing.
    #[doc(hidden)]
    fn open_lane(state: &mut State<Self>, lane: LaneId) {
        let now = state.now();
        state
            .core
            .write_failed(lane, std::io::ErrorKind::Unsupported, now);
    }

    /// The core resets an outbound lane not confirmed in time.
    #[doc(hidden)]
    fn reset_lane(_state: &mut State<Self>, _lane: LaneId) {}

    /// The session is CLOSED (in the critical section that closed it): the
    /// driver releases what it keeps for new lanes and pipes, which the
    /// session takes no more.
    #[doc(hidden)]
    fn session_closed(_state: &mut State<Self>) {}

    /// Whether the session's own tasks or threads have ended and released
    /// its carriers, after it is CLOSED: the whole end `closed` waits for.
    /// A driver that keeps nothing running after CLOSED answers at once;
    /// one that does wakes [`List::Close`] when it is done.
    #[doc(hidden)]
    fn released(_state: &State<Self>) -> bool {
        true
    }

    /// The driver has work outside the application's commands (a hook to
    /// start): wake whoever does it.
    #[doc(hidden)]
    fn wake_driver(state: &mut State<Self>);

    /// A host deadline verdict ([`after_input`]) is due: whether it waits
    /// for input the driver already read to be applied, the driver then
    /// calling [`State::release_verdicts`]. The tokio driver releases it in
    /// its next round, after it polled and applied its pipes' input; the
    /// std driver holds it for the readers that announced input.
    #[doc(hidden)]
    fn hold_verdict(state: &mut State<Self>) -> bool;

    /// After a command's events were dispatched: wake whoever writes when
    /// the core has output, and whoever runs timers when they changed.
    #[doc(hidden)]
    fn kick(state: &mut State<Self>);

    /// Ends a command that may have produced output (the tokio driver
    /// writes it through when it can).
    #[doc(hidden)]
    fn finish_write<'a>(_shared: &'a Shared<Self>, mut locked: Lock<'a, Self>) {
        locked.after_command();
    }

    /// An application read found nothing: the tokio driver reads the
    /// carrier through. Returns the core, locked, and whether it was
    /// unlocked meanwhile (the caller looks again before it waits).
    #[doc(hidden)]
    fn read_through<'a>(
        _shared: &'a Shared<Self>,
        locked: Lock<'a, Self>,
        _reader: &Waker,
    ) -> (Lock<'a, Self>, bool) {
        (locked, false)
    }

    /// The carrier's halves, binding and protocol.
    #[doc(hidden)]
    fn carrier_info(carrier: &mut Self::Carrier) -> CarrierInfo;

    /// Seeds the statistics before the carrier is published, outside driver locks.
    #[doc(hidden)]
    fn register_carrier_stats(carrier: &mut Self::Carrier);

    /// Whether `carrier` may become a pipe of the session: not when it
    /// runs over the session itself.
    #[doc(hidden)]
    fn check_carrier(
        _shared: &Arc<Shared<Self>>,
        _carrier: &Self::Carrier,
    ) -> Result<(), PipeError> {
        Ok(())
    }

    /// Starts the I/O of pipe `id` on `carrier` (an added pipe).
    #[doc(hidden)]
    fn attach(shared: &Arc<Shared<Self>>, id: u64, carrier: Self::Carrier)
    -> Result<(), PipeError>;

    /// Starts `dial` in the background (a task or a thread), adding the
    /// carrier it dials to `session` if the session is still in use; a
    /// failed dial or add is dropped. Returns whether it was started.
    #[doc(hidden)]
    fn start_rejoin(session: WeakSession<Self>, dial: Self::Dial) -> bool;

    /// The driver's tables for the leak tests: waits, closes, new pipes.
    #[doc(hidden)]
    #[cfg(feature = "test-hooks")]
    fn io_tables(io: &Self::Io) -> (usize, usize, usize, usize);
}

/// Implemented by the drivers only.
mod sealed {
    pub trait Sealed {}
    #[cfg(feature = "blocking")]
    impl Sealed for super::super::blocking::Blocking {}
    #[cfg(feature = "tokio")]
    impl Sealed for super::super::tokio::Tokio {}
}

/// What the core needs to know about a carrier.
pub struct CarrierInfo {
    #[cfg(feature = "tokio")]
    pub(crate) writer_memory: u64,
    pub(crate) accounting_sources: crate::CarrierHalfSources,
    pub(crate) attachment: Arc<Attachment>,
    pub(crate) inbound: Option<Framing>,
    pub(crate) outbound: Option<Framing>,
    pub(crate) exporter: Option<CarrierExporter>,
    pub(crate) protocol: Option<String>,
    /// The TLS or QUIC handshake this process ran for the carrier
    /// ([`crate::PipeIo::terminated_tls`]).
    pub(crate) tls: Option<crate::TlsState>,
    pub(crate) kind: Option<crate::CarrierKind>,
    pub(crate) variant: Option<Arc<str>>,
    pub(crate) write_overhead: u16,
    /// The largest record the carrier takes ([`crate::PipeIo::with_max_record`]).
    pub(crate) max_record: Option<usize>,
    pub(crate) admitted: Option<crate::AdmittedValue>,
    pub(crate) bound_prefix: Option<[u8; 16]>,
    /// The carrier declares the Bound contract ([`crate::PipeIo::with_carrier_secure`]).
    pub(crate) secure: bool,
    /// A split carrier: no Bound.
    pub(crate) split: bool,
    /// The carrier reports its own failure ([`crate::PipeIo::with_reports_failure`]).
    pub(crate) reports_failure: bool,
}

/// What of a bootstrap carrier its session's core takes at creation
/// ([`State::bootstrap_core`]).
#[derive(Clone, Copy)]
pub(crate) struct BootstrapShape {
    pub(crate) exporter: bool,
    pub(crate) max_record: Option<usize>,
    /// The carrier's memory for the session; `None` when it overflows.
    pub(crate) memory: Option<u64>,
    pub(crate) first_mode: Option<crate::proto::seal::RecordMode>,
    pub(crate) establish_receipts: crate::shaping::EstablishReceipts,
    pub(crate) inbound: Option<Framing>,
    pub(crate) outbound: Option<Framing>,
}

#[cfg(test)]
pub(crate) use crate::proto::seal::SEALED_MAX_RECORD;
pub(crate) use crate::proto::seal::{sealed_max_record, sealed_overhead};

/// A pipe input's record limit after `with_max_record(max)` on one that had `current`
/// (the specification's `MaxRecord` setting): 0 keeps the carrier's default, a value
/// below 8192 is an invalid configuration (there is no upper bound: the limit is a cap that
/// the peer's `max_record_size` and the implementation's own limit reduce), and the smaller
/// of the two limits holds.
pub(crate) fn checked_max_record(
    current: Option<usize>,
    max: usize,
) -> Result<Option<usize>, crate::proto::session::InvalidConfig> {
    crate::proto::session::check_max_record(max)?;
    Ok(match max {
        0 => current,
        _ => Some(current.map_or(max, |c| c.min(max))),
    })
}

/// The record limit a pipe's carrier reports, after its transforms' overhead, is at least
/// the carrier record floor; otherwise the pipe cannot be attached.
pub(crate) fn check_pipe_record_limit(
    limit: Option<usize>,
) -> Result<(), crate::proto::session::InvalidConfig> {
    limit.map_or(Ok(()), crate::proto::session::check_record_limit)
}

/// The record limit a pipe ends with, from its carrier's `lower` limit and framing: a
/// Sealed transform takes its overhead off. Checked with [`check_pipe_record_limit`].
pub(crate) fn pipe_record_limit(
    mode: crate::proto::seal::RecordMode,
    lower: Option<usize>,
    framing: Framing,
) -> Option<usize> {
    if mode == crate::proto::seal::RecordMode::Sealed {
        Some(sealed_max_record(lower, sealed_overhead(framing)))
    } else {
        lower
    }
}

impl CarrierInfo {
    /// Records what the core keeps of the carrier on pipe `id`.
    pub(crate) fn describe(&self, core: &mut core::SessionCore, id: PipeId) {
        core.set_pipe_carrier(id, self.kind);
        core.set_pipe_variant(id, self.variant.clone());
        core.set_pipe_write_overhead(id, self.write_overhead);
        core.set_pipe_reports_failure(id, self.reports_failure);
        if let Some(max) = self.max_record {
            // Checked before: `connect` (`check_pipe_record_limit`).
            let _ = core.set_pipe_max_record(id, max);
        }
        core.set_pipe_admitted(id, self.admitted.clone());
    }
}

/// The work of a critical section done after the unlock, in field order:
/// the driver's, then the wake-ups.
pub struct AfterUnlock<X> {
    _deferred: X,
    _wakes: WakeList,
    _logs: LogBatch,
}

/// A datagram's grant of the send limiter: refunded when dropped unless
/// [`DatagramAllowance::queued`] says the datagram was queued.
pub(crate) struct DatagramAllowance {
    limiter: Option<Arc<dyn crate::Limiter>>,
    /// The grant, `None` when the limiter refused.
    granted: Option<u64>,
}

impl DatagramAllowance {
    /// Whether the limiter allowed the datagram.
    pub(crate) const fn allowed(&self) -> bool {
        self.granted.is_some()
    }

    /// The datagram's outcome: its allowance stays taken if it was queued.
    pub(crate) fn queued(mut self, queued: Result<(), DatagramError>) -> Result<(), DatagramError> {
        if queued.is_ok() {
            self.commit();
        }
        queued
    }

    pub(crate) fn commit(&mut self) {
        self.granted = Some(0);
    }
}

impl Drop for DatagramAllowance {
    fn drop(&mut self) {
        if let Some(n) = self.granted {
            limit::refund(self.limiter.as_deref(), n);
        }
    }
}

/// The logger of a session: the configuration's, called directly, and the
/// subscriptions' queues ([`Config::events`]), which hold at most 256 of the
/// session's lines unread; a line that finds one full is dropped there and
/// counted in `dropped`.
fn session_logger(
    config: &Config,
    session: crate::SessionId,
    dropped: &Arc<std::sync::atomic::AtomicU64>,
) -> Option<Logger> {
    if config.subscriptions.is_empty() {
        return config.logger.clone();
    }
    let (direct, subs, dropped) = (
        config.logger.clone(),
        config.subscriptions.clone(),
        dropped.clone(),
    );
    Some(Logger::new(move |level, message| {
        if let Some(d) = &direct {
            d.log(level, message);
        }
        for s in &subs {
            if !s.push_log(session, level, message, &mut |w| w.wake()) {
                dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }))
}

/// Messages for the logger, logged after the unlock.
#[derive(Default)]
pub(crate) struct LogBatch {
    logger: Option<Logger>,
    items: Vec<(LogLevel, std::borrow::Cow<'static, str>)>,
}

impl LogBatch {
    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

impl Drop for LogBatch {
    fn drop(&mut self) {
        if let Some(l) = &self.logger {
            for (level, m) in self.items.drain(..) {
                l.log(level, &m);
            }
        }
    }
}

/// The state of a session behind its core lock.
/// A listener's table from Session Locator to session, under its own lock: a session
/// updates it with an epoch while it holds its own lock, so this lock is never held while
/// a session's is taken.
type LocatorMap<T> = (std::collections::HashMap<Vec<u8>, Weak<T>>, usize);

pub(crate) struct LocatorTable<T> {
    map: Mutex<LocatorMap<T>>,
    /// The Locators of presented sessions not registered yet.
    pub(crate) pending: Arc<PendingLocators>,
}

impl<T> Default for LocatorTable<T> {
    fn default() -> Self {
        Self {
            map: Mutex::new((std::collections::HashMap::new(), 0)),
            pending: Arc::default(),
        }
    }
}

/// The Locators a listener's peers may hold before the sessions they name
/// are registered: those of sessions it presented on carriers it has not
/// classified yet (their parameters went out). A join that names one waits
/// until the session is registered or its presentation is dropped; the
/// Locator itself names no session before.
#[derive(Default)]
pub(crate) struct PendingLocators {
    map: Mutex<PendingMap>,
    /// The joins waiting on a pending Locator, for tests.
    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    async_waiters: tokio::sync::watch::Sender<usize>,
    /// The same count, for the std driver's tests.
    #[cfg(all(feature = "test-hooks", feature = "blocking"))]
    blocking_waiters: (StdMutex<usize>, Condvar),
}

/// The pending Locators: their holds and the wakers of the joins waiting.
type PendingMap = std::collections::HashMap<Vec<u8>, (usize, Vec<Waker>)>;

/// A join waiting on a pending Locator ([`PendingLocators::waiting`]).
pub(crate) struct WaitingJoin<'a>(&'a PendingLocators);

impl Drop for WaitingJoin<'_> {
    fn drop(&mut self) {
        #[cfg(all(feature = "test-hooks", feature = "tokio"))]
        self.0.async_waiters.send_modify(|n| *n -= 1);
        #[cfg(all(feature = "test-hooks", feature = "blocking"))]
        self.0.count(false);
        let _ = self.0;
    }
}

impl PendingLocators {
    /// Counts a join that waits on a pending Locator while the result lives.
    pub(crate) fn waiting(&self) -> WaitingJoin<'_> {
        #[cfg(all(feature = "test-hooks", feature = "tokio"))]
        self.async_waiters.send_modify(|n| *n += 1);
        #[cfg(all(feature = "test-hooks", feature = "blocking"))]
        self.count(true);
        WaitingJoin(self)
    }

    #[cfg(all(feature = "test-hooks", feature = "blocking"))]
    fn count(&self, more: bool) {
        let (n, changed) = &self.blocking_waiters;
        let mut n = n.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if more {
            *n += 1;
        } else {
            *n -= 1;
        }
        changed.notify_all();
    }

    /// Blocks until at least `n` joins wait on a pending Locator.
    #[cfg(all(feature = "test-hooks", feature = "blocking"))]
    pub(crate) fn wait_joins_waiting(&self, n: usize) {
        let (count, changed) = &self.blocking_waiters;
        let held = count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(
            changed
                .wait_while(held, |c| *c < n)
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
    }

    /// Resolves once at least `n` joins wait on a pending Locator.
    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(crate) async fn joins_waiting(&self, n: usize) {
        let _ = self.async_waiters.subscribe().wait_for(|w| *w >= n).await;
    }

    /// Holds `locator` pending until the returned hold is dropped.
    pub(crate) fn hold(self: &Arc<Self>, locator: Vec<u8>) -> PendingLocator {
        super::sync::lock(&self.map)
            .entry(locator.clone())
            .or_default()
            .0 += 1;
        PendingLocator {
            set: self.clone(),
            locator,
        }
    }

    /// Whether a presented session holds `locator`.
    pub(crate) fn is_pending(&self, locator: &[u8]) -> bool {
        super::sync::lock(&self.map).contains_key(locator)
    }

    /// Ready once no presented session holds `locator`.
    pub(crate) fn settled<'a>(&'a self, locator: &'a [u8]) -> impl Future<Output = ()> + 'a {
        std::future::poll_fn(move |cx| {
            let mut map = super::sync::lock(&self.map);
            match map.get_mut(locator) {
                None => Poll::Ready(()),
                Some((_, wakers)) => {
                    if !wakers.iter().any(|w| w.will_wake(cx.waker())) {
                        wakers.push(cx.waker().clone());
                    }
                    Poll::Pending
                }
            }
        })
    }
}

/// A presented session's hold on its Locator ([`PendingLocators::hold`]):
/// dropped once the session is registered, or with the presentation; its
/// waiting joins are woken then.
pub(crate) struct PendingLocator {
    set: Arc<PendingLocators>,
    locator: Vec<u8>,
}

impl Drop for PendingLocator {
    fn drop(&mut self) {
        let wakers = {
            let mut map = super::sync::lock(&self.set.map);
            match map.get_mut(&self.locator) {
                Some((holds, _)) if *holds > 1 => {
                    *holds -= 1;
                    Vec::new()
                }
                Some(_) => map.remove(&self.locator).map(|e| e.1).unwrap_or_default(),
                None => Vec::new(),
            }
        };
        for w in wakers {
            w.wake();
        }
    }
}

impl<T> LocatorTable<T> {
    fn lock(&self) -> super::sync::MutexGuard<'_, LocatorMap<T>> {
        super::sync::lock(&self.map)
    }

    /// The session of a Locator, if it is still alive.
    pub(crate) fn get(&self, locator: &[u8]) -> Option<Arc<T>> {
        self.lock().0.get(locator).and_then(Weak::upgrade)
    }

    /// Any live session, for tests.
    #[cfg(test)]
    pub(crate) fn any(&self) -> Option<Arc<T>> {
        self.lock().0.values().find_map(Weak::upgrade)
    }

    /// Adds a Locator; ended sessions leave once the table doubled since the last pruning.
    pub(crate) fn insert(&self, locator: Vec<u8>, session: Weak<T>) {
        let mut g = self.lock();
        let (map, pruned) = &mut *g;
        map.insert(locator, session);
        if map.len() > 2 * (*pruned).max(16) {
            map.retain(|_, w| w.strong_count() > 0);
            *pruned = map.len();
        }
    }

    /// Replaces the Locators `held` of a session by `now`; returns `now`.
    pub(crate) fn replace(&self, held: &[Vec<u8>], now: &[Vec<u8>], session: &Weak<T>) {
        let mut g = self.lock();
        for old in held.iter().filter(|o| !now.contains(o)) {
            g.0.remove(old);
        }
        for new in now.iter().filter(|n| !held.contains(n)) {
            g.0.insert(new.clone(), session.clone());
        }
    }
}

impl<D: Driver> LocatorTable<Shared<D>> {
    /// Publish only a bootstrap that holds a place in the accept queue.
    /// Install epoch rotation at the same boundary as the initial locator.
    pub(super) fn advertise(self: &Arc<Self>, shared: &Arc<Shared<D>>, instance: usize) {
        let mut state = shared.lock();
        let locator = state.core.local_locator().to_vec();
        if locator.is_empty() {
            return;
        }
        let session = Arc::downgrade(shared);
        self.insert(locator.clone(), session.clone());
        let routes = Arc::downgrade(self);
        let mut held = vec![locator];
        state.core.set_locator_instance(instance);
        state.locator_hook = Some(Box::new(move |now| {
            if let Some(routes) = routes.upgrade() {
                routes.replace(&held, now, &session);
                held = now.to_vec();
            }
        }));
    }
}

/// A listener's link to a session's Locators: called with the Locators the session accepts
/// whenever an epoch changes them.
pub(crate) type LocatorHook = Box<dyn FnMut(&[Vec<u8>]) + Send>;

#[derive(Default)]
pub(super) struct ControlState {
    pub(super) changes: super::capacity_change::Changes,
    pub(super) demand: Option<super::controller::RecoveryDemand>,
    pub(super) feedback: Option<super::controller::ControllerFeedback>,
    pub(super) origins:
        std::collections::BTreeMap<crate::MemberId, super::controller::MemberOrigin>,
}

#[derive(Default)]
struct CarrierSelection {
    chosen: Option<(crate::CarrierKind, Option<Arc<str>>)>,
    tries: VecDeque<crate::CandidateResult>,
}

pub struct State<D: Driver> {
    pub(super) core: core::SessionCore,
    /// The listener's table of this session's Locators.
    pub(crate) locator_hook: Option<LocatorHook>,
    /// The bootstrap carrier's exporter: never called under the lock.
    boot_exporter: Option<Box<CarrierExporter>>,
    pub(super) waiters: Waiters<StreamKey>,
    /// Wake-ups decided under the lock, delivered after it.
    pub(super) wakes: WakeList,
    /// Host deadline verdicts waiting for input already read ([`after_input`]).
    verdicts: Verdicts,
    /// The driver's work for after the lock.
    pub(super) deferred: D::Deferred,
    /// Application handles (sessions and streams) alive.
    handles: usize,
    /// This endpoint established the bootstrap carrier, when known.
    dialer: Option<bool>,
    goaway: Option<GoAway>,
    /// The carrier kind a carrier mode chose, and its tries
    /// ([`State::report_carrier`]).
    carrier_selection: Option<Box<CarrierSelection>>,
    /// Session events for the application.
    events: EventQueue,
    /// Pipe state changes and suspensions seen so far ([`Session::pipes_changed_op`]).
    pipe_changes: u64,
    pub(super) control: Option<Box<ControlState>>,
    pipe_ends: PipeOutcomes,
    bootstrap: Weak<Attachment>,
    protocol: Option<String>,
    /// The bootstrap carrier's TLS handshake, when this process ran it.
    tls: Option<crate::TlsState>,
    /// `allow_connection_window_increase`'s mailbox.
    window_hook: WindowHook,
    /// The session's identity in this process.
    id: crate::SessionId,
    /// The tracer's queue, with a tracer.
    traces: Option<Box<TraceQueue>>,
    /// The hook context is to be started (by the driver, after the lock;
    /// [`State::take_hook_start`]).
    start_hook: bool,
    /// The datagram limiters, until [`Shared::new`] takes them.
    datagram_limiter: DatagramLimiter,
    /// The value of the admission that accepted the bootstrap carrier.
    admitted: Option<crate::AdmittedValue>,
    bound_prefix: Option<[u8; 16]>,
    /// Host authorization work and carriers that can outlast protocol Join.
    join_resources: Option<Arc<JoinResources>>,
    /// Received datagrams on their way past the receive limiter (reused).
    datagram_batch: Vec<ReceivedDatagram>,
    /// The redial sources running: the `redial` hook's and the pools'
    /// maintainers ([`SessionEvent::ResumeUnattended`](crate::SessionEvent::ResumeUnattended)).
    pub(crate) redial_sources: usize,
    /// Messages for the configuration's logger, after the unlock.
    logs: LogBatch,
    /// Log lines lost to a full subscription backlog (`log_lines_dropped`).
    log_dropped: Arc<std::sync::atomic::AtomicU64>,
    pub(super) io: D::Io,
}

/// The tries of carrier candidates a session's statistics keep, the
/// latest: a session that retries a kind for hours keeps a bounded
/// history.
pub(crate) const CARRIER_TRIES_KEPT: usize = 64;

/// The core lock of a session.
pub(crate) type Lock<'a, D> = Locked<'a, State<D>>;

impl<D: Driver> Defer for State<D> {
    type After = AfterUnlock<D::Deferred>;

    fn take_after(&mut self) -> Option<Self::After> {
        (!self.wakes.is_empty() || D::deferred_pending(&self.deferred) || !self.logs.is_empty())
            .then(|| AfterUnlock {
                _deferred: std::mem::take(&mut self.deferred),
                _wakes: std::mem::take(&mut self.wakes),
                _logs: LogBatch {
                    logger: self.logs.logger.clone(),
                    items: std::mem::take(&mut self.logs.items),
                },
            })
    }

    /// Closes the session with a transport `INTERNAL_ERROR`: what the core
    /// still can do of it, with no second panic out of a drop.
    fn poison(&mut self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let now = self.now();
            self.core.fail_internal("internal error", now);
            // Nothing else runs for this lock: the close must go out.
            self.after_command();
        }));
    }
}

impl<D: Driver> Waiting for State<D> {
    type Key = StreamKey;

    fn waits(&mut self) -> (&mut Waiters<StreamKey>, &mut WakeList) {
        (&mut self.waiters, &mut self.wakes)
    }
}

const fn di(dir: Dir) -> usize {
    match dir {
        Dir::Bidi => 0,
        Dir::Uni => 1,
    }
}

impl<D: Driver> State<D> {
    pub(super) fn session_id(&self) -> crate::SessionId {
        self.id
    }

    pub(super) fn controller_current(&self, stamp: (u64, u64)) -> bool {
        self.control
            .as_ref()
            .is_some_and(|pool| pool.changes.current(stamp))
    }

    pub(super) fn advance_controller_epoch(&mut self, stamp: (u64, u64), policy: u64) -> bool {
        self.controller_current(stamp)
            && self.core.session_policy().revision == policy
            && self.core.advance_epoch(self.now()).is_ok()
    }

    pub(super) fn refresh_controller_demand(&mut self) {
        if self
            .control
            .as_ref()
            .is_none_or(|pool| pool.demand.is_none())
        {
            return;
        }
        if self.core.error().is_some() {
            self.control.as_mut().expect("installed control").demand = None;
            return;
        }
        let capacity = self.capacity();
        let policy = self.core.session_policy();
        if let Some(demand) = self.control.as_mut().and_then(|pool| pool.demand.as_mut()) {
            demand.refresh(capacity, policy);
        }
    }

    pub(super) fn control_paths(&self) -> Vec<PipeStats> {
        let now = self.now();
        let mut paths = self.core.pipes_at(now);
        let bootstrap = self.bootstrap.upgrade();
        for path in &mut paths {
            let end = self.pipe_ends.get(path.pipe.0);
            let cache = if path.pipe == PipeId(0) {
                bootstrap
                    .as_ref()
                    .and_then(|pipe| pipe.sample_cache())
                    .or_else(|| end.and_then(|end| end.sample.get()))
            } else {
                end.and_then(|end| end.sample.get())
            };
            path.carrier_loss = cache.and_then(|cache| cache.loss(now));
        }
        paths
    }

    /// Registers (or refreshes) the stream wait holding `slot` in `list`.
    fn wait_stream(&mut self, list: List<StreamKey>, slot: &mut Option<Ticket>, waker: &Waker) {
        self.waiters.register(list, slot, waker);
    }

    /// The stream wait holding `slot` ends: it leaves `list` if it is still
    /// there (it was not woken).
    fn leave_stream(&mut self, list: List<StreamKey>, slot: &mut Option<Ticket>) {
        if let Some(t) = slot.take() {
            self.waiters.remove(list, t);
        }
    }

    // A stream wake and a budget wake can race. The ticket still owns
    // its offer until its poll consumes it, or its cancellation removes it.
    fn begin_write(
        &mut self,
        key: StreamKey,
        slot: &mut Option<Ticket>,
    ) -> Option<Arc<crate::proto::memory::BudgetWait>> {
        let offer = slot.and_then(|t| self.waiters.take_offer(t));
        self.leave_stream(List::Writable(key), slot);
        offer
    }

    fn park_write(
        &mut self,
        key: StreamKey,
        slot: &mut Option<Ticket>,
        w: &Waker,
        mut request: Option<Arc<crate::proto::memory::BudgetWait>>,
    ) {
        self.wait_stream(List::Writable(key), slot, w);
        if let Some((epoch, need)) = self.core.take_write_dependency(key)
            && let Some(domain) = self.core.write_domain()
        {
            if domain.watch(epoch, need, &mut request, w) {
                self.wakes.push(w.clone());
            }
            if let Some(request) = request {
                self.waiters.park_offer(slot.unwrap(), request);
            }
        }
    }

    /// The application event of a pipe direction's new state: `PipeAdded` when an outbound direction is first seen,
    /// then `PipeJoined`, `PipeSuspect`, `PipeRecovered`, `PipeFailed` or
    /// `PipeClosed`; a joining or draining direction, and an inbound one
    /// before it ended, have none.
    fn pipe_state_event(
        &mut self,
        pipe: PipeId,
        state: DirectionState,
        prev: Option<OutboundState>,
    ) -> Option<AppEvent> {
        let carrier = self.core.pipe_carrier(pipe);
        let out = match state {
            DirectionState::Inbound(InboundState::Ended) => {
                return Some(AppEvent::PipeClosed {
                    pipe,
                    half: PipeHalf::Inbound,
                    carrier,
                });
            }
            DirectionState::Inbound(_) => return None,
            DirectionState::Outbound(out) => out,
        };
        if prev.is_none() {
            self.app_event(AppEvent::PipeAdded { pipe, carrier });
        }
        if prev == Some(out) {
            return None;
        }
        Some(match out {
            OutboundState::Active if prev == Some(OutboundState::Suspect) => {
                AppEvent::PipeRecovered { pipe, carrier }
            }
            OutboundState::Active => AppEvent::PipeJoined { pipe, carrier },
            OutboundState::Suspect => AppEvent::PipeSuspect { pipe, carrier },
            OutboundState::Failed => AppEvent::PipeFailed {
                pipe,
                failure: self.core.pipe_failure(pipe),
                carrier,
            },
            OutboundState::Closed => AppEvent::PipeClosed {
                pipe,
                half: PipeHalf::Outbound,
                carrier,
            },
            OutboundState::Joining | OutboundState::Draining => return None,
        })
    }

    /// The core of a session on a bootstrap carrier, with the carrier
    /// attached and before any I/O: everything its parameters announce is
    /// fixed here, so that a listener may write them before it classifies
    /// the carrier (SPEC.md Section 13.2 rule 7) and start the session on
    /// this core ([`Self::with_core`]).
    pub(crate) fn bootstrap_core(
        config: Arc<Config>,
        role: Role,
        transport: Option<Role>,
        locator: Option<&[u8]>,
        carrier: BootstrapShape,
        listener_budget: Option<Arc<crate::proto::memory::Ledger>>,
    ) -> Result<core::SessionCore, ConnectError> {
        let now = config.clock_domain.now_with(D::now);
        if carrier.first_mode.is_none() && config.pipe_auth.exporter && !carrier.exporter {
            return Err(ConnectError::InvalidConfig(crate::InvalidConfig::new(
                "pipe_auth",
                "the exporter on a carrier without an exporter",
            )));
        }
        check_pipe_record_limit(carrier.max_record).map_err(ConnectError::InvalidConfig)?;
        let carrier_memory = carrier.memory.ok_or(ConnectError::MemoryBudget)?;
        let mut core = core::SessionCore::new_in(
            config,
            role,
            transport,
            now,
            listener_budget,
            carrier_memory,
        )?;
        if let Some(l) = locator {
            core.set_locator(l).map_err(ConnectError::InvalidConfig)?;
        }
        if carrier.exporter {
            core.announce_bootstrap_exporter();
        }
        core.config()
            .check_source(carrier.first_mode.is_some())
            .map_err(ConnectError::InvalidConfig)?;
        if let Some(mode) = carrier.first_mode {
            core.set_secure_first_pipe(mode);
        }
        core.complete_establish(carrier.establish_receipts)
            .map_err(ConnectError::InvalidConfig)?;
        core.attach_bootstrap(carrier.inbound, carrier.outbound, now);
        Ok(core)
    }

    /// A session on `core`, made by [`Self::bootstrap_core`] for `carrier`.
    pub(crate) fn with_core(
        mut core: core::SessionCore,
        transport: Option<Role>,
        carrier: CarrierInfo,
        io: D::Io,
    ) -> Result<Self, ConnectError> {
        let events = EventQueue::new();
        let config = core.config();
        let mut window_hook = WindowHook::new(config);
        // A tracer starts the hook context with the session.
        let id = crate::SessionId::next();
        let traces = TraceQueue::new(config, id).map(Box::new);
        let start_hook = traces.as_deref().is_some_and(TraceQueue::has_callback);
        if start_hook {
            window_hook.mark_started();
        }
        let datagram_limiter = config.datagram_limiter.clone();
        let log_dropped = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let logger = session_logger(config, id, &log_dropped);
        carrier
            .attachment
            .enable_accounting(&mut core, id, PipeId(0), carrier.accounting_sources.clone())
            .map_err(ConnectError::InvalidConfig)?;
        if let Some(grant) = core.take_bootstrap_reader()
            && carrier.inbound.is_some()
        {
            carrier.attachment.hold_reader_memory(grant);
        }
        carrier.describe(&mut core, PipeId(0));
        #[cfg(feature = "tokio")]
        if let Some(defaults) = carrier.attachment.pool_defaults() {
            core.set_bootstrap_carrier_defaults(defaults.fate_group, defaults.liveness);
        }
        let admitted = carrier.admitted.clone();
        let boot_exporter = carrier.exporter.clone().map(Box::new);
        Ok(Self {
            core,
            boot_exporter,
            waiters: Waiters::default(),
            wakes: WakeList::default(),
            verdicts: Verdicts::default(),
            deferred: D::Deferred::default(),
            handles: 0,
            dialer: transport.map(|r| r == Role::Client),
            goaway: None,
            carrier_selection: None,
            events,
            pipe_changes: 0,
            control: None,
            locator_hook: None,
            bootstrap: Arc::downgrade(&carrier.attachment),
            pipe_ends: PipeOutcomes {
                bootstrap: None,
                bootstrap_rtt: None,
                joined: std::collections::HashMap::new(),
            },
            protocol: carrier.protocol,
            tls: carrier.tls,
            window_hook,
            id,
            traces,
            start_hook,
            datagram_limiter,
            admitted,
            bound_prefix: carrier.bound_prefix,
            join_resources: None,
            datagram_batch: Vec::new(),
            redial_sources: 0,
            logs: LogBatch {
                logger,
                items: Vec::new(),
            },
            log_dropped,
            io,
        })
    }

    pub(super) fn now(&self) -> Instant {
        self.core.config().clock_domain.now_with(D::now)
    }

    pub(super) fn capacity(&self) -> crate::CapacitySnapshot {
        let (authorizing, joined_carriers) = self.join_resources.as_ref().map_or_else(
            || (0, 0),
            |resources| (resources.authorizing.used(), resources.carriers.used()),
        );
        let bootstrap = usize::from(self.bootstrap.strong_count() != 0);
        let mut snapshot = self
            .core
            .capacity_snapshot(authorizing, joined_carriers + bootstrap);
        snapshot.reserved_attachments = self.reserved_joins();
        snapshot.observed = self.capacity_observed();
        snapshot
    }

    pub(super) fn capacity_observed(&self) -> u64 {
        self.pipe_changes.wrapping_add(
            self.join_resources
                .as_deref()
                .map_or(0, JoinResources::released),
        )
    }

    pub(super) fn attempt_progress(
        &self,
        pipes: &[(PipeId, Arc<PipeOutcome>)],
    ) -> (Vec<PipeId>, Vec<PipeId>, Option<PipeError>) {
        let mut replied = Vec::new();
        let mut confirmed = Vec::new();
        let mut failure = None;
        for (id, end) in pipes {
            match attachment_result(&self.core, *id, end) {
                Some(Ok(())) => {
                    replied.push(*id);
                    confirmed.push(*id);
                }
                Some(Err(error)) => {
                    failure.get_or_insert(error);
                }
                None => {
                    if self
                        .core
                        .pipe_joined(*id)
                        .is_some_and(|result| result.is_ok())
                    {
                        replied.push(*id);
                    }
                }
            }
        }
        (replied, confirmed, failure)
    }

    pub(super) fn observe_carrier_release(&mut self) -> tokio::sync::watch::Receiver<()> {
        self.join_resources.get_or_insert_default().subscribe()
    }

    pub(super) fn enable_pipe_accounting(
        &mut self,
        attachment: &Attachment,
        pipe: PipeId,
        sources: crate::CarrierHalfSources,
    ) -> Result<(), crate::InvalidConfig> {
        attachment.enable_accounting(&mut self.core, self.id, pipe, sources)
    }

    fn take_carrier(&mut self, carrier: &Attachment) -> bool {
        let bootstrap = usize::from(self.bootstrap.strong_count() != 0);
        let room = self.core.local_carrier_limit().saturating_sub(bootstrap);
        let resources = self.join_resources.get_or_insert_default();
        carrier.take_carrier(resources, room)
    }

    pub(super) fn reserve_carriers(
        &mut self,
        count: usize,
    ) -> Option<super::attachment::CarrierReservation> {
        let bootstrap = usize::from(self.bootstrap.strong_count() != 0);
        let limit = self.core.local_carrier_limit().saturating_sub(bootstrap);
        let resources = self.join_resources.get_or_insert_default();
        super::attachment::CarrierReservation::new(resources, count, limit)
    }

    pub(super) fn pipe_end(&mut self, id: PipeId) -> Arc<PipeOutcome> {
        if let Some(end) = self.pipe_ends.get(id.0) {
            return end.clone();
        }
        if id == PipeId(0)
            && let Some(carrier) = self.bootstrap.upgrade()
        {
            let end = carrier.outcome().clone();
            self.pipe_ends.bootstrap = Some(end.clone());
            return end;
        }
        // A pipe that has already retired has no remaining carrier work.
        let end = Arc::<PipeOutcome>::default();
        end.released.finish_into(&mut WakeList::default());
        end
    }

    /// The slots of a handle of pipe `id`: its join outcome and its final
    /// snapshot (the latter stays empty for a pipe the core does not hold).
    fn pipe_slots(&mut self, id: PipeId) -> PipeSlots {
        let last = self.core.pipe_final(id).unwrap_or_default();
        let end = self.pipe_end(id);
        self.note_pipe_direction(id);
        (end, last)
    }

    fn note_pipe_direction(&mut self, id: PipeId) {
        if self.core.pipe_state(id, PipeHalf::Outbound).is_none()
            && self.core.pipe_state(id, PipeHalf::Inbound).is_some()
        {
            self.pipe_ends
                .commit_first_rtt(id, Err(PipeError::WrongDirection));
        }
    }

    /// Drains the core's events and wakes the operations they concern.
    pub(crate) fn dispatch(&mut self) {
        self.dispatch_events();
        self.observe_outage();
        self.refresh_controller_demand();
        // A close's hand-off follows the carriers' writes, which raise no
        // event.
        if self.core.close_handed_off() || self.core.close_returned() {
            self.waiters.wake_list(List::Close, &mut self.wakes);
        }
        #[cfg(all(feature = "test-hooks", feature = "tokio"))]
        self.core.notify_revision();
    }

    fn dispatch_pipe_retired(
        &mut self,
        pipe: PipeId,
        join_failure: Option<crate::PipeFailure>,
        failed: bool,
    ) {
        self.pipe_changes += 1;
        // Set before the waits wake: a join that ended unconfirmed
        // (refused, say) keeps its error for its handles.
        if let Some(end) = self.pipe_ends.remove(pipe.0) {
            if let Some(f) = join_failure {
                let _ = end.join.set(Err(PipeError::Failed(f)));
            }
            let error = end
                .join
                .get()
                .and_then(|result| result.as_ref().err())
                .cloned()
                .unwrap_or(PipeError::UnknownPipe);
            end.first_rtt.get_or_init(|| Err(Box::new(error)));
        }
        if pipe == PipeId(0) {
            self.pipe_ends
                .commit_first_rtt(pipe, Err(PipeError::UnknownPipe));
        }
        self.waiters.wake_list(List::Pipes, &mut self.wakes);
        self.waiters.wake_list(List::Channel, &mut self.wakes);
        if self.traces.is_some() {
            let e = TraceQueue::retired(pipe, failed);
            self.trace(&TraceRecord::Event(e));
        }
        self.events.retire(pipe.0, failed);
        self.waiters.wake_list(List::Events, &mut self.wakes);
    }

    fn dispatch_events(&mut self) {
        let mut members_retired = false;
        while let Some(e) = self.core.poll_event() {
            let addition_ended = match &e {
                CoreEvent::PipeHealthChanged(change)
                    if change.after.state == crate::PipeHealthState::Ended =>
                {
                    Some(change.pipe)
                }
                CoreEvent::PipeState { pipe, state, .. } if state.is_terminal() => Some(*pipe),
                CoreEvent::PipeRetired { pipe, .. } => Some(*pipe),
                _ => None,
            };
            let w = &mut self.waiters;
            let wakes = &mut self.wakes;
            members_retired |= matches!(e, CoreEvent::PipeRetired { .. });
            match e {
                CoreEvent::Established { protocol, .. } => {
                    // The carrier's own protocol (ALPN) wins.
                    if self.protocol.is_none() {
                        self.protocol = protocol.map(String::from);
                    }
                    w.wake_list(List::State, wakes);
                    // The channels' tasks end when the peer did not
                    // negotiate them.
                    w.wake_list(List::Channel, wakes);
                    self.trace(&TraceRecord::Established);
                }
                CoreEvent::StreamOpened(d) => w.wake_list(List::Accept(di(d)), wakes),
                CoreEvent::StreamReadable(k) => w.readable(k, wakes),
                CoreEvent::StreamWritable(k) => w.writable(k, wakes),
                CoreEvent::StreamDatagram(k) => w.stream_datagram(k, wakes),
                CoreEvent::StreamsAvailable(d) => w.open[di(d)].credit(wakes),
                CoreEvent::DatagramReceived => w.wake_list(List::DatagramRecv, wakes),
                CoreEvent::DatagramsUnblocked => w.wake_list(List::DatagramSend, wakes),
                CoreEvent::ChannelDatagrams => w.wake_list(List::Channel, wakes),
                CoreEvent::Shaping(event) => self.app_event(AppEvent::Shaping(event)),
                CoreEvent::GoAway {
                    max_bidi,
                    max_uni,
                    code,
                } => {
                    let g = GoAway {
                        max_bidi,
                        max_uni,
                        code,
                    };
                    self.goaway = Some(g);
                    w.fail_opens(wakes);
                    self.app_event(AppEvent::GoAwayReceived(g));
                }
                CoreEvent::ClosePipe { pipe, half, abort } => {
                    D::close_pipe(self, pipe.0, half, abort);
                }
                CoreEvent::OpenLane(lane) => D::open_lane(self, lane),
                CoreEvent::ResetLane(lane) => D::reset_lane(self, lane),
                CoreEvent::PipeState {
                    pipe,
                    state,
                    previous,
                } => {
                    self.pipe_changes += 1;
                    self.waiters.wake_list(List::Pipes, &mut self.wakes);
                    self.waiters.wake_list(List::Channel, &mut self.wakes);
                    if let Some(event) = self.pipe_state_event(pipe, state, previous) {
                        self.app_event(event);
                    }
                }
                CoreEvent::PipeHealthChanged(change) => {
                    if let Some(end) = self.pipe_ends.get(change.pipe.0) {
                        end.report_health(&change);
                    }
                    self.pipe_changes += 1;
                    self.waiters.wake_list(List::Pipes, &mut self.wakes);
                    self.app_event(AppEvent::PipeHealthChanged(change));
                }
                CoreEvent::PipeReceiving { .. } => {
                    self.waiters.wake_list(List::Pipes, &mut self.wakes);
                }
                CoreEvent::MemberRotationDue => {
                    self.notify_capacity_change();
                }
                CoreEvent::PipeFirstRtt(pipe) => {
                    self.pipe_ends.commit_first_rtt(pipe, Ok(()));
                    w.wake_list(List::Pipes, wakes);
                }
                CoreEvent::PipeSendEnded { pipe, failure } => {
                    let error = self
                        .pipe_ends
                        .get(pipe.0)
                        .and_then(|end| end.join.get())
                        .and_then(|result| result.as_ref().err())
                        .cloned()
                        .unwrap_or_else(|| {
                            failure.map_or(PipeError::UnknownPipe, PipeError::Failed)
                        });
                    self.pipe_ends.commit_first_rtt(pipe, Err(error));
                    w.wake_list(List::Pipes, wakes);
                }
                CoreEvent::PipeAttached { pipe } => {
                    if let Some(end) = self.pipe_ends.get(pipe.0) {
                        let _ = end.join.set(Ok(()));
                    }
                    self.enroll_confirmed_members(Some(pipe));
                    self.pipe_changes += 1;
                    self.waiters.wake_list(List::Pipes, &mut self.wakes);
                }
                CoreEvent::PipeRetired {
                    pipe,
                    join_failure,
                    failed,
                } => {
                    self.dispatch_pipe_retired(pipe, join_failure, failed);
                }
                CoreEvent::JoinAuthFailed { reason } => {
                    self.app_event(AppEvent::JoinAuthFailed { reason, count: 1 });
                }
                // A maintainer asks `join_ready` again on its own schedule;
                // the listener's joins held for the key, and `replace_pipes`
                // for an epoch in use, wait on the state list.
                CoreEvent::JoinKeysReady | CoreEvent::EpochInUse(_) => {
                    w.wake_list(List::State, wakes);
                    self.pipe_changes += 1;
                    w.wake_list(List::Pipes, wakes);
                }
                CoreEvent::EpochCommitted(epoch) => {
                    self.app_event(AppEvent::EpochCommitted { epoch });
                }
                CoreEvent::EpochDeleted(epoch) => {
                    self.app_event(AppEvent::EpochDeleted { epoch });
                }
                CoreEvent::LocatorsChanged => {
                    let locators = self.core.accepted_locators();
                    if let Some(hook) = self.locator_hook.as_mut() {
                        hook(&locators);
                    }
                }
                CoreEvent::PipePriorityChanged {
                    pipe,
                    send_priority,
                    standby,
                    weight,
                    source,
                } => self.app_event(AppEvent::PipePriorityChanged {
                    pipe,
                    send_priority,
                    standby,
                    weight,
                    source,
                }),
                CoreEvent::PipeHold {
                    pipe,
                    held,
                    held_by,
                } => {
                    // A wait for the hold to settle ends with its release.
                    self.waiters.wake_list(List::Pipes, &mut self.wakes);
                    self.app_event(AppEvent::PipeHold {
                        pipe,
                        held,
                        held_by,
                    });
                }
                CoreEvent::PipeHoldSettled { pipe, held_by } => {
                    self.waiters.wake_list(List::Pipes, &mut self.wakes);
                    self.app_event(AppEvent::PipeHoldSettled { pipe, held_by });
                }
                CoreEvent::TierSaturation {
                    priority,
                    saturated,
                } => self.app_event(AppEvent::TierSaturation {
                    priority,
                    saturated,
                }),
                CoreEvent::WindowIncrease => {
                    if self.window_hook.offer(&mut self.core) {
                        self.start_hook = true;
                        D::wake_driver(self);
                    }
                    if self.window_hook.pending() {
                        self.waiters.wake_list(List::Hook, &mut self.wakes);
                    }
                }
                CoreEvent::PipeQualityChanged {
                    pipe,
                    smoothed_rtt,
                    delivery_rate,
                } => self.app_event(AppEvent::PipeQualityChanged {
                    pipe,
                    smoothed_rtt,
                    delivery_rate,
                }),
                CoreEvent::CapacityBelow { rate } => {
                    self.app_event(AppEvent::CapacityBelow { rate });
                }
                CoreEvent::CapacityRestored { rate } => {
                    self.app_event(AppEvent::CapacityRestored { rate });
                }
                CoreEvent::DatagramPathChanged { path } => {
                    self.app_event(AppEvent::DatagramPathChanged { path });
                }
                CoreEvent::Suspended => {
                    self.pipe_changes += 1;
                    w.wake_list(List::Pipes, wakes);
                    super::capacity_change::tighten_suspended_attempts(self);
                    self.app_event(AppEvent::SessionSuspended);
                    let managed = self
                        .control
                        .as_ref()
                        .is_some_and(|c| c.changes.controller.is_some());
                    if !managed && self.redial_sources == 0 && self.core.can_rejoin() {
                        self.app_event(AppEvent::ResumeUnattended);
                        self.log(
                            LogLevel::Warn,
                            "zmux: session suspended without a redial hook or pipe pool: \
                             nothing will dial, and it ends at the resume grace period \
                             unless the application adds a pipe",
                        );
                    }
                }
                CoreEvent::Resumed => {
                    self.pipe_changes += 1;
                    w.wake_list(List::Pipes, wakes);
                    self.app_event(AppEvent::SessionResumed);
                }
                CoreEvent::PingAnswered { .. } => w.wake_list(List::Ping, wakes),
                CoreEvent::Closed(e) => {
                    super::capacity_change::close_batches(self);
                    self.transfer_controller_feedback(None);
                    let (w, wakes) = (&mut self.waiters, &mut self.wakes);
                    self.pipe_ends.close(&e);
                    w.close(wakes);
                    // From CLOSED on nothing enters the queue, and the
                    // tracer's `closed` is the last call.
                    self.events.freeze();
                    self.trace(&TraceRecord::Closed(e));
                }
                CoreEvent::Released => {
                    D::session_closed(self);
                    // `closed` resolves at the whole end.
                    self.waiters.wake_list(List::Close, &mut self.wakes);
                }
                _ => {}
            }
            if let Some(pipe) = addition_ended {
                super::capacity_change::addition_ended(self, pipe);
            }
        }
        if members_retired {
            self.prune_controller_members();
        }
    }

    /// Records the tries of a carrier mode's candidates and, with
    /// `chosen`, its choice of kind: events, and the statistics, which
    /// keep the latest [`CARRIER_TRIES_KEPT`] tries.
    pub(crate) fn report_carrier(
        &mut self,
        results: &[crate::CandidateResult],
        chosen: Option<(crate::CarrierKind, Option<Arc<str>>)>,
    ) {
        for r in results {
            let tries = &mut self.carrier_selection.get_or_insert_default().tries;
            if tries.len() == CARRIER_TRIES_KEPT {
                tries.pop_front();
            }
            tries.push_back(r.clone());
            self.app_event(AppEvent::CarrierCandidate {
                kind: r.kind,
                variant: r.variant.clone(),
                outcome: r.outcome,
                joined: r.joined,
            });
        }
        if let Some((kind, variant)) = chosen {
            self.carrier_selection.get_or_insert_default().chosen = Some((kind, variant.clone()));
            self.app_event(AppEvent::CarrierChosen(kind, variant));
        }
    }

    pub(super) fn reserved_joins(&self) -> usize {
        self.control
            .as_ref()
            .map_or(0, |pool| pool.changes.reserved())
    }

    pub(super) fn notify_capacity_change(&mut self) {
        self.pipe_changes += 1;
        self.waiters.wake_list(List::Pipes, &mut self.wakes);
    }

    pub(super) fn app_event(&mut self, e: AppEvent) {
        if self.traces.is_some() {
            self.trace(&TraceRecord::Event(e.clone()));
        }
        self.events.push(e);
        self.waiters.wake_list(List::Events, &mut self.wakes);
    }

    /// The hooks to run on the hook context, once it is to be started.
    pub(crate) fn take_hook_start(&mut self) -> Option<HookStart> {
        std::mem::take(&mut self.start_hook).then(|| HookStart {
            predicate: self.window_hook.predicate(),
            tracer: self.traces.as_deref().and_then(TraceQueue::tracer),
            logger: self.logs.logger.clone(),
        })
    }

    /// Queues an item for the tracer, if there is one.
    /// Logs `message` through the configuration's logger, after the
    /// unlock; nothing without a logger.
    pub(crate) fn log(
        &mut self,
        level: LogLevel,
        message: impl Into<std::borrow::Cow<'static, str>>,
    ) {
        if self.logs.logger.is_some() {
            self.logs.items.push((level, message.into()));
        }
    }

    fn trace(&mut self, item: &TraceRecord) {
        if let Some(t) = self.traces.as_deref_mut()
            && t.push(item, &mut self.wakes)
        {
            self.waiters.wake_list(List::Hook, &mut self.wakes);
        }
    }

    /// After an application command: dispatch its events and wake the
    /// driver if it has something to do.
    pub(crate) fn after_command(&mut self) {
        self.dispatch();
        D::kick(self);
    }
}

use crate::proto::session::StreamView;

impl StreamView {
    fn meter<D: Driver>(&self, conn: &Shared<D>, key: StreamKey) -> &Arc<Meter> {
        self.meter.get_or_init(|| {
            conn.lock()
                .core
                .stream_meter(key)
                .unwrap_or_else(|| self.final_meter())
        })
    }

    fn observe<D: Driver>(self: &Arc<Self>, conn: &Shared<D>, key: StreamKey) {
        conn.lock().core.observe_stream(key, self);
    }

    fn snapshot(&self) -> Option<&core::StreamFinal> {
        self.last.get().map(Box::as_ref)
    }
}

/// A stream's statistics: the core's while it holds the stream, else the
/// final ones it kept (read under the lock it sets them under).
fn stream_stats<D: Driver>(conn: &Shared<D>, key: StreamKey, view: &StreamView) -> StreamStats {
    let st = conn.lock();
    st.core
        .stream_stats(key)
        .or_else(|| view.snapshot().map(|f| f.stats.clone()))
        .unwrap_or_default()
}

/// A stream's runtime settings, read from the core under the lock: the one
/// implementation behind the getters of `SendStream`, `RecvStream` and
/// `StreamHandle`. The core holds a stream while any of its parts exists;
/// once it discarded it, the settings it held last are in the final slot
/// the handles share (the default only stands in for a stream the core
/// never held). A getter neither fails nor waits.
fn stream_settings<D: Driver>(
    conn: &Shared<D>,
    key: StreamKey,
    view: &StreamView,
) -> core::StreamSettings {
    let st = conn.lock();
    st.core
        .stream_settings(key)
        .or_else(|| view.snapshot().map(|f| f.settings.clone()))
        .unwrap_or_default()
}

/// A send buffer bound as the getters report it.
fn send_buffer_len(bytes: u64) -> usize {
    usize::try_from(bytes).unwrap_or(usize::MAX)
}

/// Runs a command on stream `key` that may produce output: the one way a
/// stream's part or handle changes the core.
fn stream_command<D: Driver, R>(
    shared: &Shared<D>,
    key: StreamKey,
    f: impl FnOnce(&mut core::SessionCore, StreamKey) -> R,
) -> R {
    let mut st = shared.lock();
    let r = f(&mut st.core, key);
    D::finish_write(shared, st);
    r
}

/// Sends a datagram on stream `key` with Context ID `context`: the one
/// implementation behind `SendStream::send_datagram` and
/// `StreamHandle::send_datagram` and the relay helper.
/// It acts on the core's stream, so it does not need the sending part and is
/// not affected by a write in flight. Never waits.
fn stream_send_datagram<D: Driver>(
    shared: &Shared<D>,
    key: StreamKey,
    context: u64,
    data: Bytes,
    options: crate::DatagramSendOptions,
) -> Result<(), DatagramError> {
    let allowance = shared.datagram_allowed(data.len());
    let allowed = allowance.allowed();
    let queued = stream_command(shared, key, |c, k| {
        let now = c.config().clock_domain.now_with(D::now);
        c.send_stream_datagram_with(k, context, data, options, allowed, now)
    });
    allowance.queued(queued)
}

/// The largest datagram payload on stream `key` with Context ID `context`:
/// the one implementation behind `SendStream::max_datagram_size` and
/// `StreamHandle::max_datagram_size`; `None` without datagram flows or once
/// the session discarded the stream.
fn stream_max_datagram_size<D: Driver>(
    shared: &Shared<D>,
    key: StreamKey,
    context: u64,
) -> Option<usize> {
    shared.lock().core.max_stream_datagram_size(key, context)
}

fn stream_datagram_path<D: Driver>(
    shared: &Shared<D>,
    key: StreamKey,
    context: u64,
) -> crate::DatagramPath {
    shared.lock().core.stream_datagram_path(key, context)
}

/// A stream's runtime-setting setters: the one implementation behind the
/// setters of `SendStream`, `RecvStream` and `StreamHandle`, like
/// [`stream_settings`] for the getters. They act on the core's stream, so
/// they do not need the part and are not affected by a read or write of it
/// in flight; each fails as the core answers: with
/// [`StreamError::ClosedLocally`] when the stream has no such part left (or
/// was discarded), and with the setting's own validation errors.
struct StreamSetters<'a, D: Driver> {
    shared: &'a Shared<D>,
    key: StreamKey,
}

impl<D: Driver> StreamSetters<'_, D> {
    fn priority(&self, priority: Priority) -> Result<(), StreamError> {
        stream_command(self.shared, self.key, |c, k| c.set_priority(k, priority))
    }

    fn scheduler(&self, policy: Option<Scheduler>) -> Result<(), StreamError> {
        stream_command(self.shared, self.key, |c, k| {
            c.set_stream_scheduler(k, policy)
        })
    }

    fn redundant(&self, on: Option<bool>) -> Result<(), StreamError> {
        stream_command(self.shared, self.key, |c, k| c.set_redundant(k, on))
    }

    fn send_buffer(&self, bytes: u64) -> Result<(), StreamError> {
        stream_command(self.shared, self.key, |c, k| c.set_send_buffer(k, bytes))
    }

    fn receive_window(&self, initial: u64, max: u64) -> Result<(), StreamError> {
        stream_command(self.shared, self.key, |c, k| {
            c.set_receive_window(k, initial, max)
        })
    }

    fn peer_priority(&self, priority: Priority) -> Result<(), StreamError> {
        stream_command(self.shared, self.key, |c, k| {
            c.set_peer_priority(k, priority)
        })
    }

    fn datagram_options(&self, options: crate::DatagramSendOptions) -> Result<(), DatagramError> {
        stream_command(self.shared, self.key, |c, k| {
            c.tick(c.config().clock_domain.now_with(D::now));
            c.set_stream_datagram_options(k, options)
        })
    }
}

/// The core's answer to opening a stream, for the openers' queue.
fn attempt(
    core: &mut core::SessionCore,
    dir: Dir,
    preamble: Option<&Preamble>,
) -> Attempt<StreamKey, OpenError> {
    let opened = match preamble {
        Some(p) => core.open_with(dir, p),
        None => core.open(dir),
    };
    match opened {
        Ok(k) => Attempt::Opened(k),
        Err(OpenError::Blocked) => Attempt::Blocked,
        Err(e) => Attempt::Failed(e),
    }
}

/// A session's shared part: the state behind the core lock, and the
/// driver's paths outside it.
pub struct Shared<D: Driver> {
    pub(crate) inner: Mutex<State<D>>,
    // The std driver has no paths.
    #[cfg(feature = "tokio")]
    pub(crate) paths: D::Paths,
    /// The session's application byte counters, read without the lock.
    meter: Arc<Meter>,
    /// The datagram limiters, called without the lock.
    datagram_limiter: DatagramLimiter,
    /// The session's identity in this process.
    pub(crate) id: crate::SessionId,
    _live: Live<{ Kind::Session as usize }>,
}

impl<D: Driver> Shared<D> {
    pub(super) fn reserve_reader_memory(&self, carrier: &Attachment) -> Result<(), PipeError> {
        if let Some(grant) = self.lock().core.reserve_reader()? {
            carrier.hold_reader_memory(grant);
        }
        Ok(())
    }

    pub(crate) fn close_reason(&self) -> Option<SessionError> {
        self.lock().core.error().cloned()
    }

    #[cfg(feature = "blocking")]
    pub(crate) fn begin_redial(
        &self,
        hook: &crate::Redial,
        direction: crate::PipeDirection,
        cause: crate::RedialCause,
    ) -> core::RedialCompletion {
        let id = self.lock().core.next_redial_attempt();
        hook.completion(crate::RedialAttempt {
            id,
            direction,
            cause,
        })
    }

    pub(crate) fn new(mut state: State<D>, paths: D::Paths) -> Self {
        // The std driver has no paths.
        #[cfg(not(feature = "tokio"))]
        let () = drop(paths);
        let meter = state.core.meter().clone();
        let datagram_limiter = std::mem::take(&mut state.datagram_limiter);
        let id = state.id;
        Self {
            id,
            inner: Mutex::new(state),
            #[cfg(feature = "tokio")]
            paths,
            meter,
            datagram_limiter,
            _live: Live::new(),
        }
    }

    /// After input: the received datagrams the core holds for the receive
    /// limiter pass it here, outside the lock, and go
    /// back to the core with the verdicts. Takes the lock of the critical
    /// section that received them; returns the core locked again, and
    /// whether it was unlocked meanwhile.
    pub(crate) fn police_datagrams<'a>(&'a self, mut locked: Lock<'a, D>) -> (Lock<'a, D>, bool) {
        let Some(limiter) = self.datagram_limiter.receive.as_deref() else {
            return (locked, false);
        };
        if !locked.core.has_received_datagrams() {
            return (locked, false);
        }
        let mut batch = std::mem::take(&mut locked.datagram_batch);
        locked.core.take_received_datagrams(&mut batch);
        drop(locked);
        // A limiter that panics leaves the datagrams to the guard, which
        // hands them back refused: their bytes never stay counted.
        let mut guard = Policed {
            shared: self,
            batch,
        };
        for d in &mut guard.batch {
            d.set_granted(limit::police(limiter, d.payload_len() as u64));
        }
        let mut batch = std::mem::take(&mut guard.batch);
        drop(guard);
        let mut locked = self.lock();
        let refused = locked.core.admit_datagrams(&mut batch);
        locked.datagram_batch = batch;
        locked.dispatch();
        if refused > 0 {
            // Granted, then refused by the queue: refunded outside the lock.
            drop(locked);
            limit::refund(Some(limiter), refused);
            locked = self.lock();
        }
        (locked, true)
    }

    /// The send limiter's allowance of a datagram of `len` payload bytes,
    /// taken before the lock: given back unless the datagram is queued.
    fn datagram_allowed(&self, len: usize) -> DatagramAllowance {
        let limiter = self.datagram_limiter.send.as_deref();
        DatagramAllowance {
            granted: limiter.map_or(Some(0), |l| limit::police(l, len as u64)),
            limiter: self.datagram_limiter.send.clone(),
        }
    }

    /// Locks the core.
    pub(crate) fn lock(&self) -> Lock<'_, D> {
        Locked::lock(&self.inner)
    }

    /// Runs one command and ends it.
    pub(super) fn command<R>(&self, f: impl FnOnce(&mut State<D>) -> R) -> R {
        let mut st = self.lock();
        let r = f(&mut st);
        st.after_command();
        r
    }

    #[cfg(feature = "tokio")]
    pub(super) fn application_handle(self: &Arc<Self>) -> Session<D> {
        Session {
            conn: ConnRef::new(self.clone()),
        }
    }

    /// Abandons the session if it is not established yet: closed without
    /// `CONNECTION_CLOSE` (the core's `abandon`).
    pub(crate) fn abandon(&self) {
        self.command(|st| st.core.abandon(st.now()));
    }

    /// Waits until the session is established. The handle is counted at
    /// once: dropping the future before establishment closes the session.
    pub(crate) fn established(
        self: Arc<Self>,
    ) -> impl Future<Output = Result<Session<D>, ConnectError>> {
        let conn = ConnRef::new(self);
        async move {
            Wait::new(&conn.inner, List::State, |st: &mut State<D>| {
                // With early data the session is usable as soon as its
                // parameters are written.
                if st.core.was_established() || st.core.early_data_open() {
                    return Some(Ok(()));
                }
                st.core
                    .error()
                    .map(|e| Err(ConnectError::SessionLost(e.clone())))
            })
            .await?;
            Ok(Session { conn })
        }
    }
}

/// Host deadline verdicts waiting for the driver ([`after_input`]): a
/// release ends every wait registered before it.
#[derive(Default)]
struct Verdicts {
    released: u64,
    waiting: Vec<Waker>,
}

impl<D: Driver> State<D> {
    /// Ends the verdict waits registered so far: the input the driver had
    /// read when they were registered is applied (after the lock).
    pub(super) fn release_verdicts(&mut self) {
        if self.verdicts.waiting.is_empty() {
            return;
        }
        self.verdicts.released += 1;
        for w in self.verdicts.waiting.drain(..) {
            self.wakes.push(w);
        }
    }
}

/// Waits before a host deadline verdict (an attempt's or a batch's
/// deadline, an establishment deadline) until input the driver already
/// read is applied, as the core's own timers do: the verdict then sees a
/// confirmation that arrived before it (the tokio driver polls its pipes
/// before its timers in a round; the std driver holds the timer for
/// readers with input). Bounded: input read after the wait began does not
/// extend it. A session that ended waits for nothing.
pub(super) async fn after_input<D: Driver>(shared: &Shared<D>) {
    let mut ticket = None;
    std::future::poll_fn(|cx| {
        let mut st = shared.lock();
        if st.core.error().is_some() {
            return Poll::Ready(());
        }
        match ticket {
            None if !D::hold_verdict(&mut st) => return Poll::Ready(()),
            None => ticket = Some(st.verdicts.released + 1),
            Some(t) if st.verdicts.released >= t => return Poll::Ready(()),
            Some(_) => {}
        }
        if !st.verdicts.waiting.iter().any(|w| w.will_wake(cx.waker())) {
            st.verdicts.waiting.push(cx.waker().clone());
        }
        Poll::Pending
    })
    .await;
}

/// Work for the hook context.
enum HookWork {
    Window(u64, u64),
    Trace(crate::SessionId, TraceRecord),
    /// The answer to the proposal of this generation.
    Answered(u64, bool),
}

/// A proposal's answer in progress: its generation and the predicate's
/// future (one per proposal, which the core keeps at most one of).
type Answering = (u64, Pin<Box<dyn Future<Output = bool> + Send>>);

/// The session's hook context (a task or a thread): runs
/// `allow_connection_window_increase` for each proposal and tells the
/// tracer the session's events, outside every lock and off the session's
/// I/O, until the session ended and the tracer was told. A later answer
/// and the tracer advance together: one waiting for the other would fill
/// the trace backlog. A later answer still pending when the session ended
/// is dropped.
pub(crate) async fn run_hook<D: Driver>(shared: Arc<Shared<D>>, hooks: HookStart) {
    let _live = Live::<{ Kind::Hook as usize }>::new();
    let mut answering: Option<Answering> = None;
    loop {
        let next = {
            let mut wait =
                std::pin::pin!(Wait::new(&shared.inner, List::Hook, |st: &mut State<D>| {
                    if let Some((generation, delta)) = st.window_hook.take() {
                        return Some(Some(HookWork::Window(generation, delta)));
                    }
                    if let Some(q) = st.traces.as_deref_mut()
                        && let Some(item) = q.take()
                    {
                        return Some(Some(HookWork::Trace(q.session, item)));
                    }
                    let traced = st.traces.as_deref().is_none_or(TraceQueue::finished);
                    (st.core.error().is_some() && traced).then_some(None)
                }));
            std::future::poll_fn(|cx| {
                if let Some((generation, answer)) = &mut answering
                    && let Poll::Ready(v) = answer.as_mut().poll(cx)
                {
                    return Poll::Ready(Some(HookWork::Answered(*generation, v)));
                }
                wait.as_mut().poll(cx)
            })
            .await
        };
        match next {
            None => return,
            Some(HookWork::Trace(session, item)) => {
                if let Some(t) = &hooks.tracer {
                    trace(t, session, &item, hooks.logger.as_ref());
                }
            }
            Some(HookWork::Window(generation, delta)) => match &hooks.predicate {
                Some(p) => {
                    let (p, logger) = (p.clone(), hooks.logger.clone());
                    answering = Some((
                        generation,
                        Box::pin(async move { ask(&p, delta, logger.as_ref()).await }),
                    ));
                }
                None => answer_window(&shared, generation, false),
            },
            Some(HookWork::Answered(generation, approved)) => {
                answering = None;
                answer_window(&shared, generation, approved);
            }
        }
    }
}

fn answer_window<D: Driver>(shared: &Shared<D>, generation: u64, approved: bool) {
    let mut st = shared.lock();
    st.core.answer_window_increase(generation, approved);
    st.after_command();
}

#[cfg(feature = "blocking")]
impl<D: Driver> State<D> {
    /// The hook context could not be started: the proposal is refused, so
    /// that the core proposes again later.
    pub(crate) fn hook_not_started(&mut self) {
        self.window_hook.not_started(&mut self.core);
        if let Some(t) = self.traces.as_deref_mut() {
            t.drop_callback();
        }
    }
}

/// A counted reference: the session closes with code 0 when the last
/// session and stream handle is dropped.
pub(crate) struct ConnRef<D: Driver>(Arc<Shared<D>>);

impl<D: Driver> ConnRef<D> {
    fn new(shared: Arc<Shared<D>>) -> Self {
        shared.lock().handles += 1;
        Self(shared)
    }
}

impl<D: Driver> Clone for ConnRef<D> {
    fn clone(&self) -> Self {
        Self::new(self.0.clone())
    }
}

impl<D: Driver> Drop for ConnRef<D> {
    fn drop(&mut self) {
        let mut st = self.0.lock();
        st.handles -= 1;
        if st.handles == 0 {
            let now = st.now();
            st.core.close(VarInt::ZERO, b"", now);
            st.after_command();
        }
    }
}

impl<D: Driver> std::ops::Deref for ConnRef<D> {
    type Target = Shared<D>;

    fn deref(&self) -> &Shared<D> {
        &self.0
    }
}

/// A running redial source of a session (the redial hook's or a pipe pool's), counted
/// while it lives: a suspension without one is unattended.
#[cfg(feature = "blocking")]
pub(crate) struct RedialSource<D: Driver>(Arc<Shared<D>>);

#[cfg(feature = "blocking")]
impl<D: Driver> RedialSource<D> {
    pub(crate) fn new(shared: &Arc<Shared<D>>) -> Self {
        shared.lock().redial_sources += 1;
        Self(shared.clone())
    }
}

#[cfg(feature = "blocking")]
impl<D: Driver> Drop for RedialSource<D> {
    fn drop(&mut self) {
        let mut st = self.0.lock();
        st.redial_sources = st.redial_sources.saturating_sub(1);
    }
}

/// A pipe serves its direction: an outbound one is ACTIVE and out of
/// probation, an inbound-only one (a downlink) is OPEN, and the peer
/// attached it ([`Pipe::attached`](crate::Pipe::attached)). Closing the member a replacement
/// replaces before the peer attached it could leave the peer with no live
/// pipe, and the session would end.
#[cfg(feature = "blocking")]
pub(crate) fn usable(info: &PipeStats) -> bool {
    info.health.can_carry()
}

/// A pipe no longer serves its direction.
#[cfg(feature = "blocking")]
pub(crate) fn dead(info: Option<&PipeStats>) -> bool {
    info.is_none_or(|i| i.health.ending())
}

/// A reference to a session that does not keep it in use: a background
/// job's (a rejoin's dial), which must not delay the close that dropping
/// the application's last handle starts.
pub struct WeakSession<D: Driver>(Weak<Shared<D>>);

impl<D: Driver> WeakSession<D> {
    /// The weak handle of a session's shared state.
    pub(crate) fn from_weak(shared: Weak<Shared<D>>) -> Self {
        Self(shared)
    }

    /// The shared state, while it exists: held, it does not keep the
    /// session open.
    pub(crate) fn shared(&self) -> Option<Arc<Shared<D>>> {
        self.0.upgrade()
    }

    /// A handle, while the application still holds one.
    pub(crate) fn upgrade(&self) -> Option<Session<D>> {
        let shared = self.0.upgrade()?;
        let mut st = shared.lock();
        if st.handles == 0 {
            return None;
        }
        st.handles += 1;
        drop(st);
        Some(Session {
            conn: ConnRef(shared),
        })
    }
}

/// Ready once a local join's handshake ended without its carrier: the attachment failed
/// (its handshake timeout, a removal) or the session ended.
pub(crate) fn join_failed_wait<D: Driver>(
    shared: &Shared<D>,
    id: PipeId,
) -> impl Future<Output = ()> + '_ {
    Wait::new(&shared.inner, List::Join, move |st: &mut State<D>| {
        matches!(st.core.pipe_joined(id), Some(Err(_))).then_some(())
    })
}

/// Ready once the session ended.
pub(crate) fn session_ended_wait<D: Driver>(shared: &Shared<D>) -> impl Future<Output = ()> + '_ {
    Wait::new(&shared.inner, List::Join, |st: &mut State<D>| {
        st.core.error().is_some().then_some(())
    })
}

pub(super) fn capacity_changed<D: Driver>(
    shared: &Shared<D>,
    observed: u64,
) -> impl Future<Output = crate::CapacitySnapshot> + '_ {
    Wait::new(&shared.inner, List::Pipes, move |state: &mut State<D>| {
        let capacity = state.capacity();
        (capacity.observed != observed || state.handles == 0 || state.core.error().is_some())
            .then_some(capacity)
    })
}

/// Ready once a deferred local join may go, or will never go.
pub(crate) fn join_released_wait<D: Driver>(
    shared: &Shared<D>,
    id: PipeId,
) -> impl Future<Output = ()> + '_ {
    Wait::new(&shared.inner, List::Join, move |st: &mut State<D>| {
        (!st.core.join_deferred(id)).then_some(())
    })
}

/// Ready once the join keys no longer wait for the deferred key: `true`, or
/// `false` when the session ended first.
pub(crate) fn join_keys_wait<D: Driver>(shared: &Shared<D>) -> impl Future<Output = bool> + '_ {
    Wait::new(&shared.inner, List::Join, |st: &mut State<D>| {
        if st.core.error().is_some() {
            return Some(false);
        }
        (st.core.is_established() && !st.core.join_pending()).then_some(true)
    })
}

/// A carrier a Hello of a session named: the session side of the acceptor's steps.
impl<D: Driver> Shared<D> {
    /// The acceptor's processing of a Hello from its Locator lookup to
    /// the Pipe ID check, including incremental memory admission.
    pub(crate) fn open_hello(
        &self,
        hello: &crate::proto::seal::join::JoinHello<'_>,
        binding: &[u8],
    ) -> crate::proto::session::OpenedHello {
        let mut st = self.lock();
        let now = st.now();
        let v = st.core.open_hello(hello, binding, now);
        st.after_command();
        v
    }

    /// A listener stopped before the application accepted this session.
    pub(crate) fn close_unaccepted(&self) {
        const UNACCEPTED_CLOSE_CODE: VarInt = VarInt::ZERO;
        self.command(|st| st.core.close(UNACCEPTED_CLOSE_CODE, b"", st.now()));
    }

    /// Queues `CONNECTION_REFUSED` for the session driver to flush within its close deadline.
    pub(crate) fn refuse(&self, reason: Bytes) {
        self.command(|st| st.core.refuse_with_reason(reason, st.now()));
    }

    pub(crate) fn report_suspension(self: &Arc<Self>, core: &mut core::SessionCore) {
        let Some((generation, alive)) = core.register_suspension() else {
            return;
        };
        let Some(domain) = core.write_domain() else {
            return;
        };
        let weak = Arc::downgrade(self);
        let owner = weak.clone();
        domain.suspended(crate::proto::memory::Suspended {
            alive,
            size: Box::new(move || {
                let shared = weak.upgrade()?;
                let st = shared.lock();
                st.core
                    .still_suspended(generation)
                    .then(|| crate::util::usize_sat(st.core.stats().memory.net_releasable))
            }),
            close: Box::new(move || {
                if let Some(shared) = owner.upgrade() {
                    let mut st = shared.lock();
                    if st.core.still_suspended(generation)
                        && st
                            .core
                            .write_domain()
                            .is_some_and(|d| d.snapshot().available() == Some(0))
                    {
                        let now = st.now();
                        st.core.close_suspended(now);
                        st.after_command();
                    }
                }
            }),
        });
    }

    /// Ends the session while it is suspended (the suspended-session
    /// limit of the listener's account).
    pub(crate) fn close_suspended(&self) {
        let mut st = self.lock();
        let now = st.now();
        st.core.close_suspended(now);
        st.after_command();
    }

    /// A Hello in Bound on a carrier without a Binding was refused.
    pub(crate) fn hello_without_binding(&self) {
        let mut st = self.lock();
        st.core.hello_without_binding();
        st.after_command();
    }

    /// The plan of a message of a Join, with the session's current limits: asked outside
    /// the lock.
    pub(crate) fn join_plan(
        &self,
        kind: Option<crate::CarrierKind>,
        message: &'static str,
    ) -> crate::shaping::UnitPlan {
        use crate::shaping::{HandshakeView, UnitPlan, ask_handshake};
        let (shaper, limits) = {
            let st = self.lock();
            (st.core.join_shaper(), st.core.shaping_rules())
        };
        let Some(shaper) = shaper else {
            return UnitPlan::default();
        };
        let view = HandshakeView::new(kind, "join", message);
        let answer = ask_handshake(&shaper, &view, &limits);
        self.lock().core.note_join_plan(answer)
    }

    /// Admits an authenticated carrier and captures its authorization work.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn begin_join_authorization(
        self: &Arc<Self>,
        join: &core::PeerJoin,
        carrier_kind: Option<crate::CarrierKind>,
        admitted: Option<&crate::AdmittedValue>,
        sources: &crate::CarrierHalfSources,
        carrier: &Attachment,
        deadline: Option<Instant>,
        report: Option<super::activation::InboundReport>,
    ) -> Result<Option<crate::Decision<bool>>, JoinError> {
        let mut st = self.lock();
        Self::check_join_admission(&mut st, deadline)?;
        let policy = st.core.session_policy();
        let auth_generation = join.auth_generation();
        if st.core.auth_generation() != auth_generation {
            return Err(JoinError::AuthorizationChanged);
        }
        if !policy.permits_join_sources(Some(sources), join.halves()) {
            return Err(JoinError::UnknownSource);
        }
        let authorize = policy.authorize_join.clone();
        let limit = policy.limits.pending_peer_joins.get();
        let work = if let Some(authorize) = authorize {
            let resources = st.join_resources.get_or_insert_default();
            if !resources.authorizing.try_acquire(limit) {
                return Err(JoinError::Capacity);
            }
            Some((authorize, AuthorizationPermit(resources.clone())))
        } else {
            None
        };
        if !st.take_carrier(carrier) {
            return Err(JoinError::Capacity);
        }
        let Some((authorize, permit)) = work else {
            return Ok(None);
        };
        let session = st.id;
        let principal = st.admitted.clone();
        drop(st);
        let request = crate::JoinAuthorization {
            session,
            auth_generation,
            join_epoch: join.epoch(),
            principal,
            sources: sources.clone(),
            pipe_id: PipeId(join.pipe().id),
            direction: join.direction(),
            record_mode: join.mode(),
            carrier_kind,
            admitted: admitted.cloned(),
            first_batch: join.first_batch(),
        };
        Ok(Some(crate::Decision::later(async move {
            let work = D::join_callback(move || {
                let answer = authorize.allows(request);
                // Armed the moment the host says yes: the report is owed
                // whatever happens to this Join afterwards.
                if matches!(answer, crate::Decision::Now(Some(true)))
                    && let Some(report) = &report
                {
                    report.arm();
                }
                crate::Decision::later(async move {
                    let _permit = permit;
                    let allowed = answer.settle().await == Some(Some(true));
                    if allowed && let Some(report) = &report {
                        report.arm();
                    }
                    allowed
                })
            })
            .await;
            match work {
                Some(answer) => answer.settle().await.unwrap_or(false),
                None => false,
            }
        })))
    }

    /// The rest of step 7.
    pub(crate) fn claim_hello(
        &self,
        join: &mut crate::proto::session::PeerJoin,
        carrier: &crate::proto::session::PeerCarrier,
        plan: &crate::shaping::UnitPlan,
        deadline: Option<Instant>,
    ) -> Result<crate::proto::session::ClaimedHello, JoinError> {
        let mut st = self.lock();
        let now = Self::check_join_admission(&mut st, deadline)?;
        let v = st.core.claim_hello(join, carrier, plan, now);
        st.after_command();
        Ok(v)
    }

    fn check_join_admission(
        st: &mut State<D>,
        deadline: Option<Instant>,
    ) -> Result<Instant, JoinError> {
        let now = st.core.join_clock(st.now());
        if deadline.is_some_and(|limit| now >= limit) {
            return Err(JoinError::Timeout);
        }
        if let Some(e) = st.core.error() {
            return Err(JoinError::SessionLost(e.clone()));
        }
        Ok(now)
    }

    /// Step 8.
    pub(crate) fn confirm_join(
        &self,
        join: crate::proto::session::PeerJoin,
        carrier: &crate::proto::session::PeerCarrier,
        outcome: &Arc<PipeOutcome>,
        deadline: Option<Instant>,
        (kind, overhead, admitted, reports_failure): (
            Option<crate::CarrierKind>,
            u16,
            Option<crate::AdmittedValue>,
            bool,
        ),
    ) -> Result<crate::proto::session::ConfirmedJoin, JoinError> {
        use crate::proto::session::ConfirmedJoin;
        let mut st = self.lock();
        let now = match Self::check_join_admission(&mut st, deadline) {
            Ok(now) => now,
            Err(error) => {
                st.core.cancel_peer_join(&join);
                return Err(error);
            }
        };
        let v = st.core.confirm_join(join, carrier, now);
        if let ConfirmedJoin::Attached { pipe, .. } = &v {
            // Before the session's first record on it.
            let pipe = *pipe;
            st.pipe_ends.joined.insert(pipe.0, outcome.clone());
            st.note_pipe_direction(pipe);
            st.core.set_pipe_carrier(pipe, kind);
            st.core.set_pipe_write_overhead(pipe, overhead);
            st.core.set_pipe_reports_failure(pipe, reports_failure);
            st.core.set_pipe_admitted(pipe, admitted);
            // Attached and settled; nothing more until the activation hook returns.
            if st.core.config().before_active.is_some() {
                st.core.hold_active(pipe, now);
            }
        }
        st.after_command();
        Ok(v)
    }
}

struct AuthorizationPermit(Arc<JoinResources>);

impl Drop for AuthorizationPermit {
    fn drop(&mut self) {
        self.0.authorizing.release();
    }
}

/// What replaces `pipe` in `replace_pipes`: a carrier of its direction, joined with its
/// options. `None` once it is gone.
#[cfg(feature = "blocking")]
pub(crate) fn replacement<D: Driver>(
    pipe: &Pipe<D>,
) -> Option<(super::PipeDirection, PipeOptions)> {
    let stats = pipe.pipe_signals()?;
    let direction = match (stats.inbound.is_some(), stats.outbound.is_some()) {
        (true, false) => super::PipeDirection::In,
        (false, true) => super::PipeDirection::Out,
        _ => super::PipeDirection::Bidi,
    };
    let mut opts = PipeApi::options(pipe);
    opts.direction = direction;
    // Unmanaged is reported only, never joined: the replacement chooses its own.
    if opts.record_mode == crate::Inherit::Set(crate::RecordMode::Unmanaged) {
        opts.record_mode = crate::Inherit::Session;
    }
    Some((direction, opts))
}

/// Ready once a pipe changed state or the session was suspended or resumed
/// after `seen` changes, or the session is closing or the application
/// dropped its last handle. Holds no handle.
#[cfg(feature = "blocking")]
pub(crate) fn pipes_changed_wait<D: Driver>(
    shared: &Shared<D>,
    seen: u64,
) -> impl Future<Output = ()> + '_ {
    Wait::new(&shared.inner, List::Pipes, move |st: &mut State<D>| {
        (st.pipe_changes != seen || st.handles == 0 || st.core.error().is_some()).then_some(())
    })
}

/// Closes the session when dropped: a graceful shutdown cancelled before
/// the session ended.
struct CloseOnDrop<'a, D: Driver> {
    session: &'a Session<D>,
    code: VarInt,
    reason: &'a [u8],
}

impl<D: Driver> Drop for CloseOnDrop<'_, D> {
    fn drop(&mut self) {
        self.session.begin_close(self.code, self.reason);
    }
}

/// The result of a graceful shutdown: the local application close it
/// requested, or the error that ended the session first.
fn shutdown_result(e: SessionError) -> Result<(), SessionError> {
    match e {
        SessionError::ApplicationClosed { remote: false, .. } => Ok(()),
        e => Err(e),
    }
}

/// Why a join ended before peer attachment.
#[derive(Debug, Clone)]
pub enum JoinError {
    /// A caller that can supply its cancellation error. The original error is retained.
    CallerCancelled(Arc<std::io::Error>),
    /// The caller's explicit deadline elapsed before attachment.
    CallerDeadline,
    /// Confirmation deadline elapsed.
    Timeout,
    /// The authorized carrier was refused.
    Refused,
    /// Local authorization denied the authenticated Hello.
    Denied,
    /// The authorization generation changed before Claim or confirmation.
    AuthorizationChanged,
    /// The local carrier source is unknown or outside the trusted routes.
    UnknownSource,
    /// The authorization execution budget is occupied.
    Capacity,
    /// Another pending join evicted it.
    Evicted,
    /// Setup was withdrawn.
    Cancelled,
    /// The listener stopped.
    ListenerClosed,
    /// The joining carrier ended.
    PipeGone,
    /// The pipe was aborted locally before peer attachment.
    PipeAborted,
    /// A handshake or carrier validation failed.
    Handshake(PipeError),
    /// The session's terminal error.
    SessionLost(SessionError),
}

impl JoinError {
    /// Whether the carrier disappeared before confirmation, including local abort.
    #[must_use]
    pub const fn is_gone(&self) -> bool {
        matches!(self, Self::PipeGone | Self::PipeAborted)
    }
}

impl From<PipeError> for JoinError {
    fn from(e: PipeError) -> Self {
        match e {
            PipeError::CallerCancelled(Some(reason)) => Self::CallerCancelled(reason),
            PipeError::CallerCancelled(None) => Self::Cancelled,
            PipeError::Failed(crate::PipeFailure::CallerDeadline) => Self::CallerDeadline,
            PipeError::Failed(crate::PipeFailure::JoinTimedOut) => Self::Timeout,
            PipeError::Failed(crate::PipeFailure::JoinRefused) | PipeError::Deferred => {
                Self::Refused
            }
            PipeError::Failed(crate::PipeFailure::Carrier(std::io::ErrorKind::InvalidData)) => {
                Self::Handshake(e)
            }
            PipeError::Failed(crate::PipeFailure::Carrier(_)) | PipeError::UnknownPipe => {
                Self::PipeGone
            }
            PipeError::Failed(crate::PipeFailure::Aborted) => Self::PipeAborted,
            PipeError::SessionLost(e) => Self::SessionLost(e),
            e => Self::Handshake(e),
        }
    }
}

// ---- sessions ------------------------------------------------------------------------

/// A zmux session: `zmux::Session` with the tokio
/// driver, `zmux::blocking::Session` with the std driver. Clones share the
/// session; it closes with code 0 when the last session and stream handle
/// is dropped.
pub struct Session<D: Driver> {
    conn: ConnRef<D>,
}

impl<D: Driver> Session<D> {
    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(crate) fn revisions(&self) -> tokio::sync::watch::Receiver<()> {
        self.conn.lock().core.revisions()
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(crate) fn fixture_reliable_setup_end(&self, pipes: &[PipeId]) -> Option<Vec<u64>> {
        self.conn.lock().core.reliable_setup_end(pipes)
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(crate) fn test_read_loan_slots(&self, slots: usize) -> bool {
        self.conn.lock().core.test_read_loan_slots(slots)
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(crate) fn fixture_splice_receive_datagram(
        &self,
        stream: u64,
        context: u64,
        data: crate::Chunk,
        expires: Option<Instant>,
    ) -> bool {
        self.conn.command(|state| {
            state
                .core
                .fixture_splice_receive_datagram(stream, context, data, expires)
        })
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(crate) fn fixture_splice_receive_state(
        &self,
        stream: u64,
    ) -> Option<crate::proto::session::SpliceReceiveState> {
        self.conn.lock().core.fixture_splice_receive_state(stream)
    }

    /// How often an outbound pipe became suspect, a DRAINING one included
    /// (`test_hooks::suspects`).
    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(crate) fn suspects(&self) -> u64 {
        self.conn.lock().core.suspects()
    }
}

impl<D: Driver> Clone for Session<D> {
    fn clone(&self) -> Self {
        Self {
            conn: self.conn.clone(),
        }
    }
}

impl<D: Driver> std::fmt::Debug for Session<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.stable_id())
            .finish()
    }
}

impl<D: Driver> Session<D> {
    /// The session's shared state.
    pub(crate) fn shared(&self) -> &Arc<Shared<D>> {
        &self.conn.0
    }

    /// The session's current capacity and authorization policy.
    pub fn session_policy(&self) -> crate::SessionPolicy {
        self.conn.lock().core.session_policy().clone()
    }

    /// The clock domain selected when creating this session.
    pub fn clock_domain(&self) -> crate::ClockDomain {
        self.conn.lock().core.config().clock_domain.clone()
    }

    /// Current capacity and direction coverage from the session owner.
    pub fn capacity(&self) -> crate::CapacitySnapshot {
        self.conn.lock().capacity()
    }

    /// The members currently indexed by the session owner.
    pub fn members(&self) -> Vec<crate::MemberSnapshot> {
        self.conn.lock().core.members()
    }

    /// Looks up the member from any of its currently indexed attachments.
    pub fn member_for_pipe(&self, pipe: PipeId) -> Option<crate::MemberId> {
        self.conn.lock().core.member_for_pipe(pipe)
    }

    pub(super) fn assign_bootstrap(&self, candidate: crate::CandidateId, attempts: u64) {
        self.command(|st| {
            st.control
                .get_or_insert_default()
                .changes
                .seed_attempts(attempts);
            st.core.assign_member(
                PipeId(0),
                crate::MemberId(1),
                Some(candidate),
                crate::Directions::BOTH,
                1,
            );
        });
    }

    /// Atomically plans the graceful retirement of the given attachments.
    ///
    /// # Errors
    ///
    /// Returns an error for unknown or repeated pipes, unavailable multipath,
    /// or a loss of coverage.
    pub fn drain_attachments(&self, pipes: &[PipeId]) -> Result<(), PipeError> {
        self.command(|st| st.core.drain_attachments(pipes, st.now(), |_| Ok(())))
    }

    /// Commits a newer local capacity and authorization policy. A replacement
    /// authorizer applies to future calls. Set
    /// [`crate::SessionPolicy::revoke_join_authorization`] to revoke existing
    /// Join authorizations in the same commit.
    ///
    /// # Errors
    ///
    /// Returns an error if the session closed, the revision conflicts, or
    /// the limits exceed the initial attachment envelope.
    pub fn set_session_policy(
        &self,
        policy: crate::SessionPolicy,
    ) -> Result<(), crate::SessionPolicyError> {
        let _submitted_authorizer = policy.authorize_join.clone();
        let (result, _retained_authorizer) = self.command(|st| {
            let old = st.core.session_policy().authorize_join.clone();
            let result = st.core.set_session_policy(policy, st.now());
            if result.is_ok() {
                let revision = st.core.session_policy().revision;
                super::capacity_change::invalidate_batches(st, revision, false, st.now());
                st.notify_capacity_change();
            }
            (result, old)
        });
        result
    }

    pub(super) fn command<R>(&self, f: impl FnOnce(&mut State<D>) -> R) -> R {
        self.conn.command(f)
    }

    /// Fund one session datagram before constructing its payload.
    pub fn try_reserve_datagram(
        &self,
        len: usize,
    ) -> Result<DatagramReservation, crate::PacketError> {
        self.try_reserve_datagram_with(len, crate::DatagramSendOptions::default())
    }
    /// Reserve a packet by immutable backing identity.
    pub fn try_reserve_datagram_chunk(
        &self,
        input: &crate::Chunk,
    ) -> Result<DatagramReservation, crate::PacketError> {
        self.try_reserve_datagram_chunk_with(input, crate::DatagramSendOptions::default())
    }

    /// Resolve the packet options and fund just the missing physical bytes.
    pub fn try_reserve_datagram_chunk_with(
        &self,
        input: &crate::Chunk,
        options: crate::DatagramSendOptions,
    ) -> Result<DatagramReservation, crate::PacketError> {
        DatagramReservation::immediate(&self.conn.0, None, input.len(), options, Some(input))
    }
    /// Resolve settings and protect the queue slot in the admission transaction.
    pub fn try_reserve_datagram_with(
        &self,
        len: usize,
        options: crate::DatagramSendOptions,
    ) -> Result<DatagramReservation, crate::PacketError> {
        DatagramReservation::immediate(&self.conn.0, None, len, options, None)
    }
    /// Wait for storage for a session datagram.
    pub async fn reserve_datagram(
        &self,
        len: usize,
    ) -> Result<DatagramReservation, crate::PacketError> {
        self.reserve_datagram_with(len, crate::DatagramSendOptions::default())
            .await
    }
    /// Wait for storage and resolve the packet settings at admission.
    pub async fn reserve_datagram_with(
        &self,
        len: usize,
        options: crate::DatagramSendOptions,
    ) -> Result<DatagramReservation, crate::PacketError> {
        self.reserve_packet_input(len, options, None).await
    }

    /// Wait for a packet grant for this immutable view.
    pub async fn reserve_datagram_chunk(
        &self,
        input: &crate::Chunk,
    ) -> Result<DatagramReservation, crate::PacketError> {
        self.reserve_datagram_chunk_with(input, crate::DatagramSendOptions::default())
            .await
    }

    /// Wait for a known-root packet grant with these packet settings.
    pub async fn reserve_datagram_chunk_with(
        &self,
        input: &crate::Chunk,
        options: crate::DatagramSendOptions,
    ) -> Result<DatagramReservation, crate::PacketError> {
        self.reserve_packet_input(input.len(), options, Some(input))
            .await
    }

    async fn reserve_packet_input(
        &self,
        len: usize,
        options: crate::DatagramSendOptions,
        input: Option<&crate::Chunk>,
    ) -> Result<DatagramReservation, crate::PacketError> {
        let allowance = self.conn.datagram_allowed(len);
        let mut wait = Wait::new(&self.conn.inner, List::DatagramSend, ());
        let mut subscription = None;
        let grant = std::future::poll_fn(|cx| {
            let mut retry = false;
            let poll = wait.poll_with(cx, |(), st, waker| {
                let epoch = st.core.current_budget_epoch();
                let now = st.now();
                let result =
                    crate::proto::memory::BudgetWait::attempt(subscription.as_deref(), || {
                        st.core.reserve_packet_storage(
                            input,
                            None,
                            len,
                            options,
                            allowance.allowed(),
                            now,
                        )
                    });
                st.after_command();
                if matches!(result, Err(DatagramError::ResourceExhausted)) {
                    let need = st.core.packet_need(len, input);
                    if let (Some(domain), Some(epoch)) = (st.core.write_domain(), epoch)
                        && !st.core.impossible_grant(need)
                    {
                        retry = domain.watch(epoch, need, &mut subscription, waker);
                        return None;
                    }
                    st.core.packet_refused();
                }
                Some(result)
            });
            if retry {
                cx.waker().wake_by_ref();
            }
            poll
        })
        .await?;
        Ok(DatagramReservation::funded(
            &self.conn.0,
            grant,
            len,
            allowance,
        ))
    }

    /// Queues a session datagram with per-packet settings.
    pub fn send_datagram_with(
        &self,
        data: Bytes,
        options: crate::DatagramSendOptions,
    ) -> Result<(), DatagramError> {
        let allowance = self.conn.datagram_allowed(data.len());
        let allowed = allowance.allowed();
        let queued =
            self.command(|st| st.core.send_datagram_with(data, options, allowed, st.now()));
        allowance.queued(queued)
    }

    /// Current original-copy payload capacities for session datagrams.
    pub fn datagram_path(&self) -> crate::DatagramPath {
        self.conn.lock().core.datagram_path()
    }

    /// Additional datagram outcome counters.
    pub fn datagram_stats(&self) -> crate::DatagramStats {
        self.conn.lock().core.datagram_stats()
    }

    /// Latest arrival feedback matched to this outbound pipe and carrier mode.
    pub fn datagram_feedback(
        &self,
        pipe: PipeId,
        channel: crate::DatagramChannelKind,
    ) -> Option<crate::DatagramFeedback> {
        let st = self.conn.lock();
        st.core.datagram_feedback_at(pipe, channel, st.now())
    }

    /// Publishes final outcomes attributed by a provider to original datagrams on this path.
    ///
    /// # Errors
    /// Returns [`crate::DatagramLossSourceExpired`] if this path now has a different identity
    /// and the sample still uses the previous source generation.
    pub fn report_datagram_loss(
        &self,
        pipe: PipeId,
        channel: crate::DatagramChannelKind,
        sample: crate::DatagramLossSample,
    ) -> Result<bool, crate::DatagramLossSourceExpired> {
        self.command(|st| {
            st.core
                .report_datagram_loss(pipe, channel, sample, st.now())
        })
    }

    /// Reportable arrivals on this live inbound pipe and carrier mode.
    pub fn datagram_arrivals(
        &self,
        pipe: PipeId,
        channel: crate::DatagramChannelKind,
    ) -> Option<crate::DatagramArrivals> {
        self.conn.lock().core.datagram_arrivals(pipe, channel)
    }

    fn send_stream(&self, key: StreamKey, view: Arc<StreamView>) -> SendStream<D> {
        SendStream {
            conn: self.conn.clone(),
            key,
            view,
            slot: None,
            #[cfg(feature = "blocking")]
            timeout: D::Timeout::default(),
        }
    }

    fn recv_stream(&self, key: StreamKey, view: Arc<StreamView>) -> RecvStream<D> {
        RecvStream {
            conn: self.conn.clone(),
            key,
            view,
            #[cfg(feature = "tokio")]
            slot: None,
            #[cfg(feature = "blocking")]
            timeout: D::Timeout::default(),
        }
    }

    fn bidi(&self, key: StreamKey) -> (SendStream<D>, RecvStream<D>) {
        let view = Arc::default();
        (
            self.send_stream(key, Arc::clone(&view)),
            self.recv_stream(key, view),
        )
    }

    /// Opens a stream of type `dir` with `preamble`, waiting for stream
    /// credit in arrival order. Dropped while waiting, the opener gives up
    /// its place.
    fn open_key<'a>(
        &'a self,
        dir: Dir,
        preamble: Option<&'a Preamble>,
    ) -> impl Future<Output = Result<StreamKey, OpenError>> + 'a {
        let mut request = None;
        Open::new(
            &self.conn.inner,
            di(dir),
            move |st: &mut State<D>, w: &Waker| loop {
                let a = crate::proto::memory::BudgetWait::attempt(request.as_deref(), || {
                    attempt(&mut st.core, dir, preamble)
                });
                if !matches!(a, Attempt::Failed(OpenError::MemoryBudget)) {
                    request = None;
                    return a;
                }
                let Some((epoch, need)) = st.core.take_open_dependency(dir) else {
                    return a;
                };
                if st.core.open_impossible(dir) {
                    return a;
                }
                let Some(domain) = st.core.write_domain() else {
                    return a;
                };
                if !domain.watch(epoch, need, &mut request, w) {
                    return Attempt::Blocked;
                }
            },
            |st: &mut State<D>, waits: bool| {
                if waits {
                    st.core.count_credit_wait();
                }
                st.after_command();
            },
        )
    }

    pub(crate) async fn open_bi_wait(
        &self,
        preamble: Option<&Preamble>,
    ) -> Result<(SendStream<D>, RecvStream<D>), OpenError> {
        Ok(self.bidi(self.open_key(Dir::Bidi, preamble).await?))
    }

    pub(crate) async fn open_uni_wait(
        &self,
        preamble: Option<&Preamble>,
    ) -> Result<SendStream<D>, OpenError> {
        Ok(self.send_stream(self.open_key(Dir::Uni, preamble).await?, Arc::default()))
    }

    fn try_open(&self, dir: Dir, preamble: Option<&Preamble>) -> Result<StreamKey, OpenError> {
        self.command(|st| {
            open_now(&st.waiters.open[di(dir)], || {
                let a = attempt(&mut st.core, dir, preamble);
                if matches!(a, Attempt::Failed(OpenError::MemoryBudget)) {
                    st.core.take_open_dependency(dir);
                }
                a
            })
            .unwrap_or(Err(OpenError::Blocked))
        })
    }

    fn accept_key(&self, dir: Dir) -> impl Future<Output = Result<StreamKey, SessionError>> + '_ {
        Wait::new(
            &self.conn.inner,
            List::Accept(di(dir)),
            move |st: &mut State<D>| {
                let r = st.core.accept(dir).transpose();
                // The first accept may grant lazy stream credit.
                st.after_command();
                r
            },
        )
    }

    pub(crate) async fn accept_bi_wait(
        &self,
    ) -> Result<(SendStream<D>, RecvStream<D>), SessionError> {
        Ok(self.bidi(self.accept_key(Dir::Bidi).await?))
    }

    pub(crate) async fn accept_uni_wait(&self) -> Result<RecvStream<D>, SessionError> {
        Ok(self.recv_stream(self.accept_key(Dir::Uni).await?, Arc::default()))
    }

    pub(crate) async fn send_datagram_wait_op(&self, data: Bytes) -> Result<(), DatagramError> {
        let allowance = self.conn.datagram_allowed(data.len());
        let allowed = allowance.allowed();
        let mut wait = Wait::new(&self.conn.inner, List::DatagramSend, ());
        let mut subscription = None;
        let queued = std::future::poll_fn(|cx| {
            let mut retry = false;
            let poll = wait.poll_with(cx, |(), st, waker| {
                let epoch = st.core.current_budget_epoch();
                let now = st.now();
                let result =
                    crate::proto::memory::BudgetWait::attempt(subscription.as_deref(), || {
                        st.core.send_session_packet(
                            data.clone(),
                            crate::DatagramSendOptions::default(),
                            allowed,
                            now,
                            true,
                        )
                    });
                st.after_command();
                match result {
                    Err(DatagramError::Blocked) => None,
                    Err(DatagramError::ResourceExhausted) => {
                        let need = core::SessionCore::packet_cost(data.len());
                        if let (Some(domain), Some(epoch)) = (st.core.write_domain(), epoch)
                            && !st.core.impossible_grant(need)
                        {
                            retry = domain.watch(epoch, need, &mut subscription, waker);
                            return None;
                        }
                        st.core.packet_refused();
                        Some(result)
                    }
                    _ => Some(result),
                }
            });
            if retry {
                cx.waker().wake_by_ref();
            }
            poll
        })
        .await;
        allowance.queued(queued)
    }

    pub(crate) fn read_datagram_op(
        &self,
    ) -> impl Future<Output = Result<Bytes, SessionError>> + '_ {
        Wait::new(&self.conn.inner, List::DatagramRecv, |st: &mut State<D>| {
            st.core.recv_datagram(st.now()).transpose()
        })
    }

    pub(crate) async fn shutdown_op(
        &self,
        code: VarInt,
        reason: &[u8],
    ) -> Result<(), SessionError> {
        self.command(|st| {
            st.core.shutdown(code, reason, st.now());
            // No stream opens from now on: waiting openers fail.
            st.waiters.fail_opens(&mut st.wakes);
        });
        // Cancelled (the future dropped before the end), the shutdown
        // falls back to an immediate close.
        let guard = CloseOnDrop {
            session: self,
            code,
            reason,
        };
        let result = shutdown_result(self.closing_op().await);
        self.close_handoff_op().await;
        std::mem::forget(guard);
        result
    }

    pub(crate) fn established_op(&self) -> impl Future<Output = Result<(), SessionError>> + '_ {
        Wait::new(&self.conn.inner, List::State, |st: &mut State<D>| {
            if st.core.was_established() {
                return Some(Ok(()));
            }
            st.core.error().cloned().map(Err)
        })
    }

    /// Starts `replace_pipes`: advances the epoch, and returns the pipes to replace and
    /// the epoch new joins use until the exchange completes.
    /// The pipes, the epoch and the advance come from one critical section,
    /// so that an epoch switch or a pipe added meanwhile cannot fall between
    /// them.
    #[cfg(feature = "blocking")]
    pub(crate) fn begin_replace_pipes(&self) -> Result<(Vec<Pipe<D>>, u64), PipeError> {
        let (ids, before) = self.command(|st| {
            let before = st.core.epoch().ok_or(PipeError::NotNegotiated)?;
            st.core.advance_epoch(st.now())?;
            let ids: Vec<_> = st.core.pipe_ids();
            let ids: Vec<_> = ids.into_iter().map(|id| (id, st.pipe_slots(id))).collect();
            Ok::<_, PipeError>((ids, before))
        })?;
        // The handles after the lock: cloning one takes it.
        let old = ids
            .into_iter()
            .map(|(id, (end, last))| Pipe {
                conn: self.conn.clone(),
                id,
                end,
                last,
            })
            .collect();
        Ok((old, before))
    }

    /// Resolves once new joins of this end use an epoch after `before`, or the session
    /// ended.
    #[cfg(feature = "blocking")]
    pub(crate) fn epoch_in_use_op(
        &self,
        before: u64,
    ) -> impl Future<Output = Result<(), PipeError>> + '_ {
        Wait::new(&self.conn.inner, List::State, move |st: &mut State<D>| {
            if let Some(e) = st.core.error() {
                return Some(Err(PipeError::SessionLost(e.clone())));
            }
            st.core
                .epoch()
                .is_some_and(|e| e > before)
                .then_some(Ok(()))
        })
    }

    pub(crate) fn closing_op(&self) -> impl Future<Output = SessionError> + '_ {
        Wait::new(&self.conn.inner, List::State, |st: &mut State<D>| {
            st.core.error().cloned()
        })
    }

    /// Resolves once the session has ended entirely: CLOSED (every pipe's
    /// inbound side ended or its linger timeout passed) and the driver's
    /// tasks or threads done with its carriers.
    pub(crate) fn wait_op(&self) -> impl Future<Output = SessionError> + '_ {
        Wait::new(&self.conn.inner, List::Close, |st: &mut State<D>| {
            (st.core.state() == CoreState::Closed && D::released(st)).then(|| {
                st.core
                    .error()
                    .cloned()
                    .unwrap_or(SessionError::PipesLost { last: None })
            })
        })
    }

    /// Starts a graceful close (the core's `close`) without waiting.
    pub(crate) fn begin_close(&self, code: VarInt, reason: &[u8]) {
        self.command(|st| st.core.close(code, reason, st.now()));
    }

    /// Aborts (the core's `abort`); never waits.
    pub(crate) fn abort_op(&self, code: VarInt, reason: &[u8]) {
        self.command(|st| st.core.abort(code, reason, st.now()));
    }

    /// Waits until a close no longer holds its caller: `CONNECTION_CLOSE`
    /// handed to the carriers, the hand-off limit passed, an abort, or the
    /// session's end (the core's `close_returned`).
    pub(crate) fn close_handoff_op(&self) -> impl Future<Output = ()> + '_ {
        Wait::new(&self.conn.inner, List::Close, |st: &mut State<D>| {
            st.core.close_returned().then_some(())
        })
    }

    pub(super) fn start_join_inner(
        &self,
        mut pipe: D::Carrier,
        opts: &PipeOptions,
        deadline: Option<core::JoinDeadline>,
        mut submission: Option<(
            &super::capacity_change::Submission,
            &mut super::attachment::CarrierReservation,
        )>,
    ) -> Result<Pipe<D>, PipeError> {
        let c = D::carrier_info(&mut pipe);
        #[cfg(feature = "tokio")]
        let merged = c
            .attachment
            .pool_defaults()
            .map(|defaults| defaults.merge(opts.clone()));
        #[cfg(feature = "tokio")]
        let opts = merged.as_ref().unwrap_or(opts);
        let end = c.attachment.outcome().clone();
        (|| {
            D::check_carrier(&self.conn.0, &pipe)?;
            opts.validate()?;
            // The handshake needs both directions, whatever the attachment's.
            let (Some(input), Some(output)) = (c.inbound, c.outbound) else {
                return Err(PipeError::InvalidArgument);
            };
            let info = crate::proto::session::RecordPolicyInput {
                has_exporter: c.exporter.is_some(),
                secure: c.secure,
                label: opts.label.clone(),
                is_first_pipe: false,
            };
            // Asked with no zmux lock held: the policy is the host's code. One that panics
            // leaves the default.
            let policy = self.conn.lock().core.config().record_policy.clone();
            let mode = match (opts.record_mode, policy) {
                (core::Inherit::Set(m), _) => m,
                (core::Inherit::Session, Some(policy)) => {
                    crate::proto::decision::host(|| policy.choose(&info))
                        .unwrap_or(crate::proto::seal::RecordMode::Sealed)
                }
                (core::Inherit::Session, None) => crate::proto::seal::RecordMode::Sealed,
            };
            // Unmanaged is reported only: no pipe is joined in it.
            if !mode.joinable() {
                return Err(PipeError::InvalidOptions(crate::InvalidConfig::new(
                    "record_policy",
                    "chose Unmanaged, which no pipe is joined in",
                )));
            }
            // The limit the pipe ends with: a Sealed transform takes its overhead off.
            let limit = pipe_record_limit(mode, c.max_record, input);
            check_pipe_record_limit(limit).map_err(PipeError::InvalidOptions)?;
            // Read here, without the lock: the carrier's handshake completed.
            let binding = if mode == crate::proto::seal::RecordMode::Bound {
                if !c.secure || c.split {
                    return Err(PipeError::InvalidArgument);
                }
                let binding = c.exporter.as_ref().and_then(CarrierExporter::pipe_binding);
                Some(binding.ok_or(PipeError::InvalidArgument)?)
            } else {
                None
            };
            let inbound = (opts.direction != crate::PipeDirection::Out).then_some(input);
            let outbound = (opts.direction != crate::PipeDirection::In).then_some(output);
            if outbound.is_some() {
                D::register_carrier_stats(&mut pipe);
            }
            let (id, slots) = self.command(|st| {
                let now = st.core.join_clock(st.now());
                if let Some(Err(e)) = c.attachment.outcome().join.get() {
                    return Err(e.clone());
                }
                if let Some(e) = st.core.error() {
                    return Err(PipeError::SessionLost(e.clone()));
                }
                if let Some(d) = deadline.filter(|d| now >= d.at()) {
                    return Err(PipeError::Failed(d.cause()));
                }
                let accounting = st.core.config().accounting;
                if accounting.enabled {
                    c.attachment
                        .accounting_sources(c.accounting_sources.clone())
                        .check(outbound.is_some(), inbound.is_some(), accounting)
                        .map_err(PipeError::InvalidOptions)?;
                }
                if submission.is_none()
                    && st.reserved_joins() != 0
                    && st.core.join_room(now) <= st.reserved_joins()
                {
                    return Err(PipeError::Deferred);
                }
                if let Some((submission, _)) = &submission {
                    submission.check(st, Some(now))?;
                }
                let admitted = match &mut submission {
                    Some((_, reservation)) => reservation.transfer(&c.attachment),
                    None => st.take_carrier(&c.attachment),
                };
                if !admitted {
                    return Err(PipeError::Deferred);
                }
                let id = st.core.add_pipe_with_deadline(
                    (inbound, outbound),
                    opts,
                    mode,
                    binding.as_deref(),
                    deadline,
                )?;
                st.enable_pipe_accounting(&c.attachment, id, c.accounting_sources.clone())
                    .map_err(PipeError::InvalidOptions)?;
                end.id.set(id).expect("one ID per submitted carrier");
                c.describe(&mut st.core, id);
                st.pipe_ends.joined.insert(id.0, end.clone());
                if let Some((submission, _)) = &submission {
                    submission.record(st, id, now);
                }
                Ok::<_, PipeError>((id, st.pipe_slots(id)))
            })?;
            self.attach(id, slots, pipe)
        })()
        .map_err(|cause| {
            // A binding can withdraw while the carrier's host validation or
            // installation runs. Preserve whichever error was committed first.
            end.join
                .get_or_init(|| Err(cause.clone()))
                .as_ref()
                .err()
                .cloned()
                .unwrap_or(cause)
        })
    }

    #[cfg(all(feature = "tokio", feature = "test-hooks"))]
    pub(crate) fn pipe_signals(&self) -> Vec<PipeStats> {
        let mut st = self.conn.lock();
        let now = st.now();
        st.core.tick(now);
        st.core.pipes()
    }

    /// The configured deadline for an individual submitted carrier.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn join_deadline(&self) -> Option<core::JoinDeadline> {
        let mut st = self.conn.lock();
        let now = st.now();
        st.core
            .join_clock(now)
            .checked_add(st.core.config().join_wait())
            .map(core::JoinDeadline::Protocol)
    }

    /// The count of pipe state changes and suspensions so far.
    #[cfg(feature = "blocking")]
    pub(crate) fn pipe_changes(&self) -> u64 {
        self.conn.lock().pipe_changes
    }

    pub(crate) async fn ping_op(&self) -> Result<Duration, SessionError> {
        let ticket = self.command(|st| st.core.ping())?;
        Wait::new(
            &self.conn.inner,
            List::Ping,
            move |st: &mut State<D>| match st.core.ping_rtt(ticket) {
                Some(rtt) => Some(Ok(rtt)),
                None => st.core.error().cloned().map(Err),
            },
        )
        .await
    }

    /// Whether multipath is in use.
    pub(crate) fn is_multipath(&self) -> bool {
        self.conn.lock().core.is_multipath()
    }

    /// Whether this endpoint has room for a join of its own now (see the
    /// core's `join_wanted`).
    pub(crate) fn join_wanted(&self) -> bool {
        {
            let state = self.conn.lock();
            state.core.join_wanted(state.now())
        }
    }

    /// Records carrier tries and a choice of kind (`State::report_carrier`).
    pub(crate) fn report_carrier(
        &self,
        results: &[crate::CandidateResult],
        chosen: Option<(crate::CarrierKind, Option<Arc<str>>)>,
    ) {
        self.command(|st| st.report_carrier(results, chosen));
    }

    /// A reference that does not keep the session in use.
    pub(crate) fn downgrade(&self) -> WeakSession<D> {
        WeakSession(Arc::downgrade(&self.conn.0))
    }

    /// Starts a graceful shutdown without waiting for it (see
    /// `shutdown`): GOAWAY when it is in use, no new streams, and the
    /// close once no stream remains.
    pub(crate) fn begin_shutdown(&self, code: VarInt, reason: &[u8]) {
        self.command(|st| {
            st.core.shutdown(code, reason, st.now());
            st.waiters.fail_opens(&mut st.wakes);
        });
    }

    /// Starts the I/O of a pipe the core knows; if that fails, the pipe
    /// fails.
    fn attach(
        &self,
        id: PipeId,
        (end, last): PipeSlots,
        pipe: D::Carrier,
    ) -> Result<Pipe<D>, PipeError> {
        if let Err(e) = D::attach(&self.conn.0, id.0, pipe) {
            drop(end);
            self.command(|st| {
                st.pipe_ends.remove(id.0);
                let _ = st.core.remove_pipe(id, false, st.now());
            });
            return Err(e);
        }
        Ok(Pipe {
            conn: self.conn.clone(),
            id,
            end,
            last,
        })
    }

    pub(crate) fn observe_pipe_health_events(&self) {
        self.conn.lock().events.observe_health();
    }

    pub(crate) fn next_event_op(&self) -> impl Future<Output = Option<AppEvent>> + '_ {
        Wait::new(&self.conn.inner, List::Events, |st: &mut State<D>| {
            st.events.observe_health();
            if let Some(e) = st.events.pop() {
                return Some(Some(e));
            }
            st.core.error().is_some().then_some(None)
        })
    }

    /// Unread event slots (tests of the queue's bound).
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn event_backlog(&self) -> usize {
        self.conn.lock().events.len()
    }

    /// The sizes of the session's driver tables, for leak tests.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn debug_tables(&self) -> super::resources::Tables {
        let st = self.conn.lock();
        let (waits, closing, new_pipes, lane_state) = D::io_tables(&st.io);
        super::resources::Tables {
            waits: st.waiters.entries() + waits,
            join_waits: st.waiters.join_waits(),
            pipe_events: st.events.len(),
            closing,
            new_pipes,
            lane_state,
            held_bytes: st.core.held_bytes(),
            memory_usage: st.core.memory_usage(),
            streams: st.core.stats().streams_active,
        }
    }
}

// ---- pipes ------------------------------------------------------------------------------

/// A pipe of a session: pipe 0, a pipe this
/// endpoint added or reserved, or one the peer joined
/// ([`Session::pipes`](crate::Session#method.pipes)). The setters return
/// [`PipeError::NotNegotiated`] on a session without multipath.
pub struct Pipe<D: Driver> {
    conn: ConnRef<D>,
    id: PipeId,
    /// How the pipe's join ended when it ended unconfirmed, kept past its
    /// retirement, when the core no longer knows the pipe.
    end: Arc<PipeOutcome>,
    /// The options the pipe held and how it ended when the session retired
    /// it, set by the core under the lock it is read under.
    last: Arc<OnceLock<core::PipeFinal>>,
}

impl<D: Driver> Pipe<D> {
    #[cfg(feature = "blocking")]
    pub(crate) fn record_replacement(&self, replacement: &Self) {
        self.end
            .successor
            .store(replacement.id.0, std::sync::atomic::Ordering::Release);
    }

    #[cfg(feature = "blocking")]
    pub(crate) fn replacement_id(&self) -> Option<PipeId> {
        let id = self
            .end
            .successor
            .load(std::sync::atomic::Ordering::Acquire);
        (id != 0).then_some(PipeId(id))
    }

    /// Sets the local outbound failure domain used by independent replicas.
    /// Use the same domain for pipes sharing a physical point of failure.
    pub fn set_replica_domain(
        &self,
        domain: Option<std::num::NonZeroU64>,
    ) -> Result<(), PipeError> {
        self.command(|core, id| core.set_pipe_replica_domain(id, domain))
    }

    /// Replaces the provider source of this pipe's outgoing datagram
    /// evidence for one carrier mode: the generation that
    /// [`DatagramLossSample::source_generation`](crate::DatagramLossSample)
    /// reports through [`Session::report_datagram_loss`].
    /// `generation` must be strictly higher than the current one. The
    /// path's loss and timing evidence are cleared, also when the first
    /// source is installed, and the first sample of the new generation is
    /// accepted whatever the time of the earlier ones. To declare the first
    /// source and keep the evidence, report a sample with zero finalized
    /// attempts instead.
    ///
    /// # Errors
    ///
    /// [`PipeError::NotEstablished`] before the session is established,
    /// [`PipeError::UnknownPipe`] without a live sending direction, and
    /// [`PipeError::InvalidArgument`] when the path keeps no datagram
    /// evidence (no same-family peer, or no native channel) or the
    /// generation is not strictly higher.
    pub fn set_datagram_source_generation(
        &self,
        channel: crate::DatagramChannelKind,
        generation: u64,
    ) -> Result<(), PipeError> {
        self.conn.command(|state| {
            let now = state.now();
            state
                .core
                .set_datagram_source_generation(self.id, channel, generation, now)
        })
    }

    #[cfg(feature = "blocking")]
    pub(crate) fn last_health_fault(&self) -> Option<crate::PipeHealthChange> {
        self.end
            .fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|journal| journal.latest.as_deref())
            .cloned()
    }

    pub(crate) fn health_snapshot(&self) -> Option<core::PipeHealth> {
        let mut st = self.conn.lock();
        let now = st.now();
        st.core.tick(now);
        st.core.pipe_health(self.id)
    }

    pub(crate) fn accounting_ticket(&self) -> Option<crate::AccountingTicket> {
        super::accounting::AccountingTicket::from_outcome(&self.end)
    }

    pub(crate) fn request_stability(&self) {
        let mut st = self.conn.lock();
        let now = st.now();
        st.core.observe_pipe_stability(self.id, now);
        st.after_command();
    }

    pub(crate) fn pipe_signals(&self) -> Option<PipeStats> {
        let mut st = self.conn.lock();
        let now = st.now();
        st.core.tick(now);
        let mut info = st.core.pipe_info(self.id)?;
        info.carrier_loss = self.end.sample.get().and_then(|cache| cache.loss(now));
        Some(info)
    }
}

impl<D: Driver> Clone for Pipe<D> {
    fn clone(&self) -> Self {
        Self {
            conn: self.conn.clone(),
            id: self.id,
            end: self.end.clone(),
            last: self.last.clone(),
        }
    }
}

impl<D: Driver> std::fmt::Debug for Pipe<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pipe")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The first terminal decision is retained across retirement. All callers
/// consult or settle it under the same session lock that processes ACKs.
fn attachment_result(
    core: &core::SessionCore,
    id: PipeId,
    end: &PipeOutcome,
) -> Option<Result<(), PipeError>> {
    if let Some(result) = end.join.get() {
        return Some(result.clone());
    }
    let result = core.pipe_attached(id)?;
    // Added pipes commit success at their ACK (outbound) or installation
    // (inbound). A confirmed core entry can still be waiting for its I/O.
    if id != PipeId(0) && result.is_ok() {
        return None;
    }
    Some(end.join.get_or_init(|| result).clone())
}

fn added_result(
    core: &core::SessionCore,
    id: PipeId,
    end: &PipeOutcome,
    reply: bool,
) -> Option<Result<(), PipeError>> {
    attachment_result(core, id, end).or_else(|| reply.then(|| core.pipe_joined(id)).flatten())
}

impl<D: Driver> Pipe<D> {
    /// Applies physical failure evidence from the registered carrier adapter.
    ///
    /// # Errors
    ///
    /// Returns an error for unknown attachments, a mismatched connection
    /// identity, or a retry delay the session clock cannot represent.
    pub fn report_carrier_failure(
        &self,
        report: crate::CarrierFailureReport,
    ) -> Result<bool, PipeError> {
        self.conn.command(|state| {
            let now = state.now();
            state.core.report_carrier_failure(self.id, report, now)
        })
    }

    /// Removes the pipe, warning through the logger when that leaves a
    /// direction without a pipe while streams are open.
    pub(crate) fn remove(&self, graceful: bool) -> Result<(), PipeError> {
        let id = self.id;
        self.conn.command(|st| {
            let stranding = st.core.is_multipath() && st.core.removal_strands_streams(id);
            let r = st.core.remove_pipe(id, graceful, st.now());
            if r.is_ok() && stranding {
                st.log(
                    LogLevel::Warn,
                    format!(
                        "zmux: pipe {} removed while streams are open: a direction has no pipe left, so the session suspends (resume) or ends",
                        id.0
                    ),
                );
            }
            r
        })
    }

    fn command<R>(&self, f: impl FnOnce(&mut core::SessionCore, PipeId) -> R) -> R {
        self.conn.command(|st| f(&mut st.core, self.id))
    }

    pub(crate) fn first_rtt_op(&self) -> impl Future<Output = Result<(), PipeError>> + '_ {
        Wait::new(
            &self.conn.inner,
            List::Pipes,
            move |state: &mut State<D>| {
                if state.core.pipe_ack_unavailable() {
                    return Some(Err(PipeError::NotNegotiated));
                }
                let result = if self.id == PipeId(0) {
                    state.pipe_ends.bootstrap_rtt.as_ref()
                } else {
                    self.end.first_rtt.get()
                }?;
                Some(result.as_ref().copied().map_err(|error| (**error).clone()))
            },
        )
    }

    /// Waits until the pipe's join is confirmed (the outbound pipe ACTIVE,
    /// an inbound-only pipe open; pipe 0 once established), or fails: the
    /// join failed or timed out ([`PipeError::Failed`]), the pipe is gone,
    /// the session ended.
    pub(crate) fn joined_op(&self) -> impl Future<Output = Result<(), PipeError>> + '_ {
        let (id, end) = (self.id, &self.end);
        Wait::new(&self.conn.inner, List::Pipes, move |st: &mut State<D>| {
            added_result(&st.core, id, end, true)
        })
    }
}

impl<D: Driver> Pipe<D> {
    pub(super) fn into_attempt_attachment(self) -> (PipeId, Arc<PipeOutcome>) {
        (self.id, self.end)
    }

    /// Waits until the peer attached the pipe (see the core's
    /// `pipe_attached`).
    pub(crate) fn attached_op(&self) -> impl Future<Output = Result<(), PipeError>> + '_ {
        let (id, end) = (self.id, &self.end);
        Wait::new(&self.conn.inner, List::Pipes, move |st: &mut State<D>| {
            attachment_result(&st.core, id, end)
        })
    }

    /// Waits until this end's hold of the pipe settled (see the core's
    /// `hold_settled`). It remembers the hold it first saw: a release, even
    /// followed by a new hold, ends the wait with [`PipeError::NotHeld`].
    pub(crate) fn wait_held_op(&self) -> impl Future<Output = Result<(), PipeError>> + '_ {
        let id = self.id;
        let mut generation = 0;
        Wait::new(
            &self.conn.inner,
            List::Pipes,
            move |st: &mut State<D>| match st.core.hold_settled(id, generation) {
                Ok((current, settled)) => {
                    generation = current;
                    settled.then_some(Ok(()))
                }
                Err(error) => Some(Err(error)),
            },
        )
    }

    /// Waits until the pipe ended (see the core's `pipe_closed`). Once the
    /// core retired the pipe, the end it had then answers: a wait that
    /// starts after the retirement reports the same cause as one that
    /// started before.
    pub(crate) async fn closed_op(&self) -> Result<(), PipeError> {
        let (id, last) = (self.id, &self.last);
        let result = Wait::new(
            &self.conn.inner,
            List::Pipes,
            move |st: &mut State<D>| match (st.core.pipe_closed(id), last.get()) {
                (Some(Ok(())), Some(f)) if !st.core.has_pipe(id) => Some(f.closed.clone()),
                (r, _) => r,
            },
        )
        .await;
        self.end.released.wait().await;
        result
    }

    /// The session the pipe belongs to.
    pub(crate) fn session_handle(&self) -> Session<D> {
        Session {
            conn: self.conn.clone(),
        }
    }
}

// ---- streams ------------------------------------------------------------------------------

/// A datagram received on a stream (`RecvStream::read_datagram`): its flow
/// context and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamDatagram {
    /// The datagram flow's context identifier.
    pub context: u64,
    /// The payload.
    pub payload: Bytes,
}

fn stream_datagram(
    r: Result<Option<(u64, Bytes)>, StreamError>,
) -> Option<Result<StreamDatagram, StreamError>> {
    r.transpose()
        .map(|r| r.map(|(context, payload)| StreamDatagram { context, payload }))
}

/// What `write_chunks` wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Written {
    /// Whole chunks taken (the next one may be partly taken).
    pub chunks: usize,
    /// Bytes taken.
    pub bytes: usize,
}

/// A stream call that waits in the stream's read or write list under its
/// own ticket, so that any number of calls may wait on one handle. Dropped
/// while it waits (an `async` call cancelled, or a blocking call timed
/// out), it leaves the list at once, taking out only its own wait.
struct StreamWait<'a, D: Driver, F> {
    conn: &'a ConnRef<D>,
    list: List<StreamKey>,
    ticket: Option<Ticket>,
    poll: F,
}

impl<'a, D: Driver, F> StreamWait<'a, D, F> {
    fn new(conn: &'a ConnRef<D>, list: List<StreamKey>, poll: F) -> Self {
        Self {
            conn,
            list,
            ticket: None,
            poll,
        }
    }
}

impl<D: Driver, R, F: FnMut(&Waker, &mut Option<Ticket>) -> Poll<R> + Unpin> Future
    for StreamWait<'_, D, F>
{
    type Output = R;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<R> {
        let this = self.get_mut();
        (this.poll)(cx.waker(), &mut this.ticket)
    }
}

impl<D: Driver, F> Drop for StreamWait<'_, D, F> {
    fn drop(&mut self) {
        // A call that completed left its list already.
        if self.ticket.is_some() {
            let mut st = self.conn.lock();
            st.leave_stream(self.list, &mut self.ticket);
            if let List::Writable(key) = self.list {
                st.core.end_write_wait(key, true);
            }
        }
    }
}

/// What a read that never waits found ([`RecvStream::try_read`](crate::RecvStream#method.try_read)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TryRead<T> {
    /// Data was taken.
    Data(T),
    /// The stream ended with a FIN and everything was read.
    Finished,
    /// Nothing to read now; wait with
    /// [`StreamHandle::readable`](crate::StreamHandle#method.readable).
    WouldBlock,
}

/// Whether the next read of the stream returns at once: data is readable,
/// or the receiving part ended in any way (a read then reports it).
fn ready_to_read(core: &core::SessionCore, key: StreamKey) -> bool {
    !matches!(core.readable_len(key), Ok(None))
}

/// A cheap, cloneable reference to one stream, for reading its metadata and
/// waiting for its readiness while its `SendStream` or `RecvStream` is busy
/// elsewhere (in a read or write in flight, or owned by another task). It
/// owns no part of the stream: dropping it stops or resets nothing, and it
/// does not keep the session open. Once the stream's handles are gone,
/// `readable` resolves and `writable` fails with the stream's error.
pub struct StreamHandle<D: Driver> {
    shared: Arc<Shared<D>>,
    key: StreamKey,
    view: Arc<StreamView>,
}

impl<D: Driver> Clone for StreamHandle<D> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            key: self.key,
            view: self.view.clone(),
        }
    }
}

impl<D: Driver> std::fmt::Debug for StreamHandle<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamHandle")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl<D: Driver> StreamHandle<D> {
    fn of(conn: &ConnRef<D>, key: StreamKey, view: &Arc<StreamView>) -> Self {
        view.observe(&conn.0, key);
        Self {
            shared: conn.0.clone(),
            key,
            view: view.clone(),
        }
    }

    /// The stream's ID, once it has one.
    pub fn id(&self) -> Option<StreamId> {
        self.shared
            .lock()
            .core
            .peek_stream_id(self.key)
            .map(StreamId)
    }

    /// A snapshot of the stream's statistics (final once it was released).
    pub fn stats(&self) -> StreamStats {
        stream_stats(&self.shared, self.key, &self.view)
    }

    /// The stream's application byte counters, read without a lock.
    pub fn meter(&self) -> &Arc<Meter> {
        self.view.meter(&self.shared, self.key)
    }

    /// The sending part's local scheduling priority: the last one set, or
    /// the peer's adjustment (PRIORITY TLV, `PRIORITY_UPDATE`) if that came
    /// later; the local default for a stream without a sending part. Like
    /// every getter of the handle it reads the core's state, so it answers
    /// while the part is busy in a write or a wait, never fails and never
    /// waits, and after the session closed returns the value held last.
    pub fn priority(&self) -> Priority {
        stream_settings(&self.shared, self.key, &self.view).priority
    }

    /// The scheduling policy set on the sending part; `None`: the
    /// session's. Never fails and never waits.
    pub fn scheduler(&self) -> Option<Scheduler> {
        stream_settings(&self.shared, self.key, &self.view).scheduler
    }

    /// The redundancy set on the sending part; `None`: it follows the
    /// session's `redundancy` parameter. Never fails and never waits.
    pub fn redundant(&self) -> Option<bool> {
        stream_settings(&self.shared, self.key, &self.view).redundant
    }

    /// The bound of the sending part's written-but-unsent bytes in force
    /// (0 for a stream without a sending part). Never fails and never
    /// waits.
    pub fn send_buffer(&self) -> usize {
        send_buffer_len(stream_settings(&self.shared, self.key, &self.view).send_buffer)
    }

    /// The priority last asked of the peer for its sending part of the
    /// stream; `None`: none asked. Never fails and never waits.
    pub fn peer_priority(&self) -> Option<Priority> {
        stream_settings(&self.shared, self.key, &self.view).peer_priority
    }

    /// The receiving part's window settings, `(initial, max)`: the initial
    /// window as set (or copied from the session), never the window
    /// auto-tuning has grown it to (that is `StreamStats::recv_window`), and
    /// the cap as set, 0 when it is automatic (`(0, 0)` for a stream without
    /// a receiving part). Never fails and never waits.
    pub fn receive_window(&self) -> (u64, u64) {
        stream_settings(&self.shared, self.key, &self.view).receive_window
    }

    fn setters(&self) -> StreamSetters<'_, D> {
        StreamSetters {
            shared: &self.shared,
            key: self.key,
        }
    }

    /// The largest payload of a datagram on the stream with Context ID
    /// `context` (see [`SendStream::max_datagram_size`]); `None` without
    /// datagram flows or once the session discarded the stream. Needs no
    /// part and works while a write is in flight.
    pub fn max_datagram_size(&self, context: u64) -> Option<usize> {
        stream_max_datagram_size(&self.shared, self.key, context)
    }

    /// The largest payload of a datagram on the stream with Context ID
    /// `context` that leaves as one carrier datagram (see
    /// [`SendStream::path_datagram_size`]); `None` without datagram flows
    /// or once the session discarded the stream.
    pub fn path_datagram_size(&self, context: u64) -> Option<usize> {
        self.datagram_path(context).payload
    }

    /// Current original-copy payload capacities for this flow and Context ID.
    /// Works while the sending part is busy. Returns an empty path when the
    /// outgoing flow is unavailable.
    pub fn datagram_path(&self, context: u64) -> crate::DatagramPath {
        stream_datagram_path(&self.shared, self.key, context)
    }

    /// Sends a datagram on the stream (see [`SendStream::send_datagram`]).
    /// Never waits; needs no part and works while a write is in flight.
    ///
    /// # Errors
    ///
    /// As [`SendStream::send_datagram`]: [`DatagramError::ClosedStream`] when
    /// the stream ended, its sending part was released or the session
    /// discarded it.
    pub fn send_datagram(&self, context: u64, data: Bytes) -> Result<(), DatagramError> {
        self.send_datagram_with(context, data, crate::DatagramSendOptions::default())
    }

    /// Queues a datagram on the stream with local per-packet settings.
    pub fn send_datagram_with(
        &self,
        context: u64,
        data: Bytes,
        options: crate::DatagramSendOptions,
    ) -> Result<(), DatagramError> {
        stream_send_datagram(&self.shared, self.key, context, data, options)
    }

    /// Attempts to send without waiting for physical room.
    pub fn try_send_datagram(&self, context: u64, data: Bytes) -> Result<(), crate::PacketError> {
        self.try_reserve_datagram(context, data.len())?
            .commit_bytes(data)
    }

    /// Sets the outgoing flow's default datagram options.
    pub fn set_datagram_options(
        &self,
        options: crate::DatagramSendOptions,
    ) -> Result<(), DatagramError> {
        self.setters().datagram_options(options)
    }

    /// Sets the sending part's local scheduling priority (see
    /// [`SendStream::set_priority`]). A setter of the handle acts on the
    /// stream, not on the part: it neither needs the part nor waits for it,
    /// so it works while the part is busy in a write or a wait.
    ///
    /// # Errors
    ///
    /// [`StreamError::ClosedLocally`]: the stream has no sending part (or it
    /// was released and the session discarded the stream).
    pub fn set_priority(&self, priority: Priority) -> Result<(), StreamError> {
        self.setters().priority(priority)
    }

    /// Sets the scheduling policy of the sending part; `None`: the
    /// session's (see [`SendStream::set_scheduler`]). Works while the part
    /// is busy.
    ///
    /// # Errors
    ///
    /// [`StreamError::ClosedLocally`], as [`Self::set_priority`].
    pub fn set_scheduler(&self, policy: Option<Scheduler>) -> Result<(), StreamError> {
        self.setters().scheduler(policy)
    }

    /// Turns redundancy on or off for the sending part; `None`: it follows
    /// the session's `redundancy` parameter (see
    /// [`SendStream::set_redundant`]). Works while the part is busy.
    ///
    /// # Errors
    ///
    /// [`StreamError::ClosedLocally`], as [`Self::set_priority`].
    pub fn set_redundant(&self, on: Option<bool>) -> Result<(), StreamError> {
        self.setters().redundant(on)
    }

    /// Bounds the sending part's written-but-unsent bytes (see
    /// [`SendStream::set_send_buffer`]). Works while the part is busy.
    ///
    /// # Errors
    ///
    /// [`StreamError::ClosedLocally`], as [`Self::set_priority`].
    pub fn set_send_buffer(&self, bytes: u64) -> Result<(), StreamError> {
        self.setters().send_buffer(bytes)
    }

    /// Sets the receiving part's window (see
    /// [`RecvStream::set_receive_window`]): `initial` is advertised at once
    /// when it is above the window in force, `max` caps auto-tuning (0:
    /// automatic). Works while the part is busy in a read.
    ///
    /// # Errors
    ///
    /// [`StreamError::InvalidArgument`]: an `initial` of 0, an
    /// `initial` or `max` above the largest varint (2^62 - 1), or a
    /// nonzero `max` below `initial`; nothing changed. [`StreamError::ClosedLocally`]: the stream has no
    /// receiving part (or it was released and the session discarded the
    /// stream).
    pub fn set_receive_window(&self, initial: u64, max: u64) -> Result<(), StreamError> {
        self.setters().receive_window(initial, max)
    }

    /// Asks the peer to schedule its sending part of the stream with
    /// `priority` (see [`RecvStream::set_peer_priority`]). Works while the
    /// part is busy.
    ///
    /// # Errors
    ///
    /// [`StreamError::NotNegotiated`] without the priority signal;
    /// [`StreamError::ClosedLocally`] as [`Self::set_receive_window`].
    pub fn set_peer_priority(&self, priority: Priority) -> Result<(), StreamError> {
        self.setters().peer_priority(priority)
    }

    /// Resolves once the next read would not wait: data is readable, or the
    /// receiving part has ended (the FIN, a reset, a stop by this endpoint,
    /// the session's end). It never fails: the read that follows reports
    /// the data or the end, once, in its own form. Consumes nothing, so it
    /// is cancel-safe at every point; any number may wait at once. With
    /// [`RecvStream::try_read`](crate::RecvStream#method.try_read) it is a read that a binding can cancel
    /// without losing data: wait here, then take synchronously.
    pub fn readable(&self) -> impl Future<Output = ()> + Send + 'static
    where
        D: 'static,
        Shared<D>: Send + Sync,
    {
        let (shared, key) = (self.shared.clone(), self.key);
        async move {
            Wait::new(
                &shared.inner,
                List::Readable(key),
                move |st: &mut State<D>| ready_to_read(&st.core, key).then_some(()),
            )
            .await;
        }
    }

    /// Resolves with the bytes [`SendStream::try_write`](crate::SendStream#method.try_write) takes now (more
    /// than 0), or with the error that ended the sending part. Consumes
    /// nothing; cancel-safe; any number may wait at once.
    pub fn writable(&self) -> impl Future<Output = Result<u64, StreamError>> + Send + 'static
    where
        D: 'static,
        Shared<D>: Send + Sync,
    {
        let (shared, key) = (self.shared.clone(), self.key);
        async move {
            Wait::new(
                &shared.inner,
                List::Writable(key),
                move |st: &mut State<D>| match st.core.poll_write_room(key) {
                    Ok(0) => None,
                    r => Some(r),
                },
            )
            .await
        }
    }
}

/// A stream wait held by a caller that polls the handle through a shared
/// reference (a relay, a packet stream): it leaves its list when dropped.
#[cfg(feature = "tokio")]
pub(crate) struct WaitSlot<'a, D: Driver> {
    conn: &'a ConnRef<D>,
    list: List<StreamKey>,
    pub(crate) ticket: Option<Ticket>,
}

#[cfg(feature = "tokio")]
impl<D: Driver> Drop for WaitSlot<'_, D> {
    fn drop(&mut self) {
        if self.ticket.is_some() {
            let mut st = self.conn.lock();
            st.leave_stream(self.list, &mut self.ticket);
            if let List::Writable(key) = self.list {
                st.core.end_write_wait(key, true);
            }
        }
    }
}

/// Number of independently committed nonempty pieces in one reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteOptions {
    /// Maximum number of pieces, including the unsplit remainder.
    pub segments: usize,
}
impl Default for WriteOptions {
    fn default() -> Self {
        Self { segments: 1 }
    }
}

type SettleWrite =
    dyn Fn(&WriteReservation, usize, Option<crate::Chunk>, bool) -> usize + Send + Sync;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteStage {
    Reserved,
    Queued,
    Flushing,
}

/// A prepaid portion of a stream's unsent room. Dropping it cancels the
/// unused portion. Splitting transfers ownership without a second grant.
#[must_use]
pub struct WriteReservation {
    bound: Option<crate::Chunk>,
    settle: Arc<SettleWrite>,
    // Only outstanding prefixes share caller metadata.
    batch: Option<Arc<BatchOverhead>>,
    grant: crate::proto::memory::Reservation,
    owner: crate::Attribution,
    stage: WriteStage,
    len: usize,
    segments: usize,
}

impl std::fmt::Debug for WriteReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteReservation")
            .field("len", &self.len)
            .field("owner", &self.owner)
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}
impl WriteReservation {
    fn new<D: Driver>(
        shared: &Arc<Shared<D>>,
        key: StreamKey,
        lengths: std::ops::RangeInclusive<usize>,
        overhead: usize,
        owner: crate::Attribution,
        segments: usize,
        input: Option<&crate::Chunk>,
    ) -> Result<Self, crate::ReserveError> {
        let grant = shared.lock().core.reserve_write(
            key,
            lengths,
            overhead as u64,
            owner,
            segments,
            core::WriteInput::from(input),
        )?;
        Ok(Self::from_grant(
            shared, key, overhead, owner, segments, grant,
        ))
    }

    fn from_grant<D: Driver>(
        shared: &Arc<Shared<D>>,
        key: StreamKey,
        overhead: usize,
        owner: crate::Attribution,
        segments: usize,
        core::WriteLease {
            mut grant,
            bound,
            len,
        }: core::WriteLease,
    ) -> Self {
        let batch =
            (overhead != 0).then(|| Arc::new(BatchOverhead(grant.split_off(overhead as u64))));
        let shared = shared.clone();
        let settle = Arc::new(
            move |lease: &WriteReservation,
                  segments: usize,
                  chunk: Option<crate::Chunk>,
                  copied: bool| {
                let mut st = shared.lock();
                let submitted = chunk.is_some();
                let n = st
                    .core
                    .settle_write(key, lease.len as u64, segments, chunk, |added| {
                        lease.retire(segments, submitted, added);
                    });
                #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
                st.core.count_work(|mut work| {
                    if copied {
                        work.copied_bytes += n as u64;
                    } else {
                        work.adopted_bytes += n as u64;
                    }
                    work
                });
                #[cfg(not(all(feature = "test-hooks", feature = "tokio", not(loom))))]
                let _ = copied;
                D::finish_write(&shared, st);
                n
            },
        );
        Self {
            bound,
            settle,
            batch,
            grant,
            owner,
            stage: WriteStage::Reserved,
            len,
            segments,
        }
    }

    /// Uncommitted room in this reservation.
    pub fn len(&self) -> usize {
        self.len
    }
    /// Whether this reservation has no room left.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Record acceptance of the entire grant by the asyncio writer.
    /// Also returns an interrupted flush to the queue without acquiring room.
    ///
    /// # Panics
    /// Requires a fresh or flushing asyncio reservation.
    pub fn mark_queued(&mut self) {
        assert_eq!(self.owner, crate::Attribution::Asyncio);
        assert_ne!(self.stage, WriteStage::Queued);
        self.grant.domain().usage(|w| {
            match self.stage {
                WriteStage::Reserved => w.core -= self.len as u64,
                WriteStage::Flushing => w.flushing -= self.len as u64,
                WriteStage::Queued => unreachable!(),
            }
            w.queued += self.len as u64;
        });
        self.stage = WriteStage::Queued;
    }

    /// Move queued bytes into the writer's in-progress flush. Committing
    /// directly from the queue performs the handoff synchronously.
    ///
    /// # Panics
    /// Requires a queued asyncio reservation.
    pub fn begin_flush(&mut self) {
        assert_eq!(self.stage, WriteStage::Queued);
        self.grant.domain().usage(|w| {
            w.queued -= self.len as u64;
            w.flushing += self.len as u64;
        });
        self.stage = WriteStage::Flushing;
    }

    /// Transfers the first `n` bytes.
    ///
    /// # Panics
    /// Panics if the payload or the declared number of nonempty pieces would be exceeded.
    pub fn split_to(&mut self, n: usize) -> Self {
        assert!(n <= self.len);
        let segments = if n == 0 {
            0
        } else if n == self.len {
            std::mem::take(&mut self.segments)
        } else {
            assert!(self.segments > 1, "split exceeds WriteOptions::segments");
            self.segments -= 1;
            1
        };
        self.len -= n;
        let cost = if n == 0 || self.bound.is_some() {
            0
        } else if self.len == 0 {
            self.grant.bytes()
        } else {
            segments as u64 * crate::proto::memory::Ledger::ROOT_COST + n as u64
        };
        Self {
            bound: if n == 0 {
                None
            } else if self.len == 0 {
                self.bound.take()
            } else {
                self.bound.as_mut().map(|v| v.split_to(n))
            },
            settle: self.settle.clone(),
            batch: if n == 0 {
                None
            } else if self.len == 0 {
                self.batch.take()
            } else {
                self.batch.clone()
            },
            grant: self.grant.split_off(cost),
            owner: self.owner,
            stage: self.stage,
            len: n,
            segments,
        }
    }

    /// Fills one authorized payload in place.
    ///
    /// # Errors
    /// Returns the error from `fill` and releases the entire grant.
    ///
    /// # Panics
    /// An immutable reservation requires [`Self::commit_chunk`].
    pub fn commit_with<E>(self, fill: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<usize, E> {
        let len = self.len;
        self.fill_prefix(len, fill)
    }

    fn fill_prefix<E>(
        self,
        n: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<usize, E> {
        assert!(
            self.bound.is_none(),
            "immutable reservation requires commit_chunk"
        );
        let mut data = vec![0; n];
        fill(&mut data)?;
        Ok(self.publish(crate::Chunk::from(data), true))
    }

    /// Copies the authorized prefix and releases unused room.
    ///
    /// # Panics
    /// An immutable reservation requires [`Self::commit_chunk`].
    pub fn commit_copy(self, data: &[u8]) -> usize {
        let n = data.len().min(self.len);
        self.fill_prefix(n, |out| {
            out.copy_from_slice(&data[..n]);
            Ok::<_, std::convert::Infallible>(())
        })
        .unwrap()
    }

    /// Takes a uniquely held root without a second allocation when its
    /// capacity is funded. Opaque, shared or unfunded views use a compact copy.
    ///
    /// # Panics
    /// An immutable reservation requires [`Self::commit_chunk`].
    pub fn commit_bytes(self, data: Bytes) -> usize {
        if data.is_empty() || data.len() > self.len {
            return self.commit_copy(&data);
        }
        let owned = match data.try_into_mut() {
            Ok(b) => Vec::from(b),
            Err(b) => return self.commit_copy(&b),
        };
        self.commit_chunk(crate::Chunk::from(owned))
    }

    /// Adopt the root once, or copy only the prepaid prefix if the
    /// backing belongs to another budget or its capacity cannot fit.
    ///
    /// # Panics
    /// A reservation made for an immutable view requires that same view
    /// (or its clone) here. A split requires its corresponding subrange.
    pub fn commit_chunk(self, chunk: crate::Chunk) -> usize {
        self.publish(chunk, false)
    }

    fn publish(mut self, mut chunk: crate::Chunk, copied: bool) -> usize {
        if chunk.is_empty() {
            return 0;
        }
        if let Some(view) = &self.bound {
            chunk = view.clone().submit(&chunk);
        } else if chunk.len() > self.len || !chunk.adopt(&mut self.grant, self.len) {
            return self.commit_copy(&chunk);
        }
        let pieces = std::mem::take(&mut self.segments);
        (self.settle)(&self, pieces, Some(chunk), copied)
    }

    /// Copies only the authorized prefix, in vector order.
    ///
    /// # Panics
    /// An immutable reservation requires [`Self::commit_chunk`].
    pub fn commit_vectored(self, bufs: &[std::io::IoSlice<'_>]) -> usize {
        let mut n = 0;
        for buf in bufs {
            n += buf.len().min(self.len - n);
            if n == self.len {
                break;
            }
        }
        self.fill_prefix(n, |mut out| {
            for buf in bufs {
                if out.is_empty() {
                    break;
                }
                let count = buf.len().min(out.len());
                out[..count].copy_from_slice(&buf[..count]);
                out = &mut out[count..];
            }
            Ok::<_, std::convert::Infallible>(())
        })
        .unwrap()
    }

    fn retire(&self, segments: usize, submitted: bool, added: u64) {
        let len = self.len as u64;
        self.grant.domain().transfer_write(added, |w| {
            match self.stage {
                WriteStage::Reserved => w.core -= len,
                WriteStage::Queued => w.queued -= len,
                WriteStage::Flushing => w.flushing -= len,
            }
            if self.bound.is_none() {
                let slot = crate::proto::memory::Ledger::ROOT_COST;
                w.continuing -= segments as u64 * slot;
                w.metadata -= (segments - usize::from(submitted)) as u64 * slot;
                match self.owner {
                    crate::Attribution::Core => w.continuing -= len,
                    crate::Attribution::Asyncio => w.committed -= len,
                }
            }
        });
    }
}

struct BatchOverhead(crate::proto::memory::Reservation);
impl Drop for BatchOverhead {
    fn drop(&mut self) {
        self.0.domain().usage(|w| w.committed -= self.0.bytes());
    }
}

impl Drop for WriteReservation {
    fn drop(&mut self) {
        if self.segments != 0 {
            (self.settle)(self, self.segments, None, false);
        }
    }
}

type SettlePacket = Box<dyn FnOnce(core::PacketGrant, Option<crate::Chunk>) + Send>;

/// One admitted datagram. The queue entry is protected from eviction
/// until commit. Dropping the reservation returns the slot, the backing
/// grant and the send limiter allowance.
#[must_use]
pub struct DatagramReservation {
    len: usize,
    grant: Option<core::PacketGrant>,
    settle: Option<SettlePacket>,
}

impl std::fmt::Debug for DatagramReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatagramReservation")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl DatagramReservation {
    fn new<D: Driver>(
        shared: &Arc<Shared<D>>,
        target: Option<(StreamKey, u64)>,
        len: usize,
        options: crate::DatagramSendOptions,
        input: Option<&crate::Chunk>,
        wait: Option<&crate::proto::memory::BudgetWait>,
    ) -> Result<Self, crate::PacketError> {
        let allowance = shared.datagram_allowed(len);
        let grant = shared.command(|st| {
            let now = st.now();
            crate::proto::memory::BudgetWait::attempt(wait, || {
                st.core.reserve_packet_storage(
                    input,
                    target,
                    len,
                    options,
                    allowance.allowed(),
                    now,
                )
            })
        })?;
        Ok(Self::funded(shared, grant, len, allowance))
    }

    fn immediate<D: Driver>(
        shared: &Arc<Shared<D>>,
        target: Option<(StreamKey, u64)>,
        len: usize,
        options: crate::DatagramSendOptions,
        input: Option<&crate::Chunk>,
    ) -> Result<Self, crate::PacketError> {
        Self::new(shared, target, len, options, input, None).inspect_err(|error| {
            if matches!(error, crate::PacketError::ResourceExhausted) {
                shared.lock().core.packet_refused();
            }
        })
    }

    fn funded<D: Driver>(
        shared: &Arc<Shared<D>>,
        grant: core::PacketGrant,
        len: usize,
        mut allowance: DatagramAllowance,
    ) -> Self {
        let shared = shared.clone();
        let settle = Box::new(move |grant, data: Option<crate::Chunk>| {
            if data.is_some() {
                allowance.commit();
            }
            shared.command(|st| st.core.settle_packet(grant, data));
        });
        Self {
            len,
            grant: Some(grant),
            settle: Some(settle),
        }
    }

    /// Fills the protected payload.
    ///
    /// # Errors
    /// Returns the error from `fill` and refunds storage and tokens.
    ///
    /// # Panics
    /// An immutable reservation requires [`Self::commit_chunk`].
    pub fn commit_with<E>(self, fill: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<usize, E> {
        let len = self.len;
        assert!(
            self.grant.as_ref().unwrap().bound.is_none(),
            "immutable reservation requires commit_chunk"
        );
        let mut payload = vec![0; len];
        fill(&mut payload)?;
        self.commit_chunk(crate::Chunk::from(payload))
            .expect("prepaid private packet");
        Ok(len)
    }

    /// Copies exactly the admitted length.
    ///
    /// # Errors
    /// Admission has already succeeded, so this currently always returns `Ok(())`.
    ///
    /// # Panics
    /// Panics on a length mismatch or an immutable reservation, which
    /// requires [`Self::commit_chunk`].
    pub fn commit_copy(self, data: &[u8]) -> Result<(), crate::PacketError> {
        assert_eq!(data.len(), self.len, "reserved datagram length");
        self.commit_with(|out| {
            out.copy_from_slice(data);
            Ok(())
        })
        .map(|_| ())
    }

    /// Takes a unique, funded allocation. Shared or opaque views and
    /// roots whose spare capacity cannot be funded are copied once.
    ///
    /// # Errors
    /// Admission has already succeeded, so this currently always returns `Ok(())`.
    ///
    /// # Panics
    /// Panics on a length mismatch or an immutable reservation, which
    /// requires [`Self::commit_chunk`].
    pub fn commit_bytes(self, data: Bytes) -> Result<(), crate::PacketError> {
        assert_eq!(data.len(), self.len, "reserved datagram length");
        if data.is_empty() {
            return self.commit_copy(&data);
        }
        let owned = match data.try_into_mut() {
            Ok(b) => Vec::from(b),
            Err(b) => return self.commit_copy(&b),
        };
        self.commit_chunk(crate::Chunk::from(owned))
    }

    /// Commit a known immutable root, copying only if it cannot be funded.
    ///
    /// # Errors
    /// Admission has already succeeded, so this currently always returns `Ok(())`.
    ///
    /// # Panics
    /// If the length differs from the admitted datagram or an immutable
    /// reservation is submitted with another view.
    pub fn commit_chunk(mut self, mut data: crate::Chunk) -> Result<(), crate::PacketError> {
        assert_eq!(data.len(), self.len, "reserved datagram length");
        if !self.grant.as_mut().unwrap().adopt(&mut data) {
            return self.commit_copy(&data);
        }
        self.settle.take().unwrap()(self.grant.take().unwrap(), Some(data));
        Ok(())
    }
}

impl Drop for DatagramReservation {
    fn drop(&mut self) {
        if let Some(settle) = self.settle.take() {
            settle(self.grant.take().unwrap(), None);
        }
    }
}

macro_rules! reservation_api {
    ($($shared:tt)+) => {
        /// Reserves the backing of one datagram without copying the input.
        pub fn try_reserve_datagram(&self,context:u64,len:usize)->Result<DatagramReservation,crate::PacketError>{
            self.try_reserve_datagram_with(context,len,Default::default())
        }

        /// Reserve a packet by immutable backing identity.
        pub fn try_reserve_datagram_chunk(&self, context: u64, input: &crate::Chunk)
            -> Result<DatagramReservation, crate::PacketError> {
            self.try_reserve_datagram_chunk_with(context, input, Default::default())
        }

        /// Resolve the packet options and fund just the missing physical bytes.
        pub fn try_reserve_datagram_chunk_with(&self, context: u64, input: &crate::Chunk, options: crate::DatagramSendOptions)
            -> Result<DatagramReservation, crate::PacketError> {
            DatagramReservation::immediate(&self.$($shared)+, Some((self.key,context)), input.len(), options, Some(input))
        }

        /// Resolve packet options and fund a stream datagram before copying.
        pub fn try_reserve_datagram_with(&self,context:u64,len:usize,options:crate::DatagramSendOptions)->Result<DatagramReservation,crate::PacketError>{
            DatagramReservation::immediate(&self.$($shared)+, Some((self.key,context)), len, options, None)
        }

        /// Reserve an immutable view by root identity. Commit that same
        /// view with `commit_chunk`. Clones retain the identity.
        pub fn try_reserve_chunk(&self, input: &crate::Chunk, overhead: usize,
            attribution: crate::Attribution) -> Result<WriteReservation, crate::ReserveError> {
            self.try_reserve_chunk_with(input, overhead, attribution, &WriteOptions::default())
        }

        /// Reserve a known view with its declared split count.
        pub fn try_reserve_chunk_with(&self, input: &crate::Chunk, overhead: usize,
            attribution: crate::Attribution, options: &WriteOptions)
            -> Result<WriteReservation, crate::ReserveError> {
            WriteReservation::new(&self.$($shared)+, self.key, input.len()..=input.len(), overhead,
                attribution, options.segments, Some(input))
        }

        /// Reserve the longest prefix of an immutable view with a single piece.
        pub fn try_reserve_chunk_prefix(&self, input: &crate::Chunk, min: usize,
            overhead: usize, attribution: crate::Attribution) -> Result<WriteReservation, crate::ReserveError> {
            self.try_reserve_chunk_prefix_with(input, min, overhead, attribution, &WriteOptions::default())
        }

        /// Reserve the longest prefix of an immutable view. Even a short
        /// prefix retains the entire root when shared. A divisible request
        /// can instead fund a compact copy. Commit the matching prefix
        /// with `commit_chunk(input.slice(..len))` using the granted length.
        pub fn try_reserve_chunk_prefix_with(&self, input: &crate::Chunk, min: usize,
            overhead: usize, attribution: crate::Attribution, options: &WriteOptions)
            -> Result<WriteReservation, crate::ReserveError> {
            if min == 0 {
                return Err(crate::ReserveError::Impossible);
            }
            WriteReservation::new(&self.$($shared)+, self.key, min..=input.len(), overhead,
                attribution, options.segments, Some(input))
        }
        /// Secures the complete input without waiting or accepting payload.
        pub fn try_reserve(&self,payload_len:usize,overhead:usize,attribution:crate::Attribution)
            ->Result<WriteReservation,crate::ReserveError> {
            self.try_reserve_with(payload_len,overhead,attribution,&WriteOptions::default())
        }

        /// Reserve the payload, caller storage and all core segment descriptors.
        pub fn try_reserve_with(&self,payload_len:usize,overhead:usize,attribution:crate::Attribution,options:&WriteOptions)
            ->Result<WriteReservation,crate::ReserveError> {
            WriteReservation::new(&self.$($shared)+, self.key, payload_len..=payload_len, overhead,
                attribution, options.segments, None)
        }

        /// Reserve the largest prefix up to `max` without waiting. For a
        /// nonempty input, require `1 <= min <= max`.
        /// Read the grant's length before filling it. No payload is accepted
        /// until commit. The fixed caller overhead is charged once.
        pub fn try_reserve_prefix(&self, max: usize, min: usize, overhead: usize,
            attribution: crate::Attribution) -> Result<WriteReservation, crate::ReserveError> {
            self.try_reserve_prefix_with(max, min, overhead, attribution, &WriteOptions::default())
        }

        /// As [`Self::try_reserve_prefix`], funding every declared piece.
        /// A nonempty grant must have at least one byte per piece.
        pub fn try_reserve_prefix_with(&self, max: usize, min: usize, overhead: usize,
            attribution: crate::Attribution, options: &WriteOptions)
            -> Result<WriteReservation, crate::ReserveError> {
            if min == 0 {
                return Err(crate::ReserveError::Impossible);
            }
            WriteReservation::new(&self.$($shared)+, self.key, min..=max, overhead,
                attribution, options.segments, None)
        }
    }
}

/// The sending part of a stream. Dropping it without
/// `finish` resets the stream with `ZMUX_CANCELLED`.
pub struct SendStream<D: Driver> {
    conn: ConnRef<D>,
    key: StreamKey,
    view: Arc<StreamView>,
    /// The wait of the handle's own `poll_*` calls (the calls that return
    /// futures wait under their own tickets).
    pub(crate) slot: Option<Ticket>,
    /// The tokio driver keeps none.
    #[cfg(feature = "blocking")]
    pub(crate) timeout: D::Timeout,
}

impl<D: Driver> std::fmt::Debug for SendStream<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendStream")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl<D: Driver> StreamHandle<D> {
    reservation_api!(shared);
}

impl<D: Driver> SendStream<D> {
    reservation_api!(conn.0);
    /// Current original-copy payload capacities for this flow and Context ID.
    pub fn datagram_path(&self, context: u64) -> crate::DatagramPath {
        stream_datagram_path(&self.conn.0, self.key, context)
    }

    /// Queues an outgoing stream datagram with per-packet settings.
    pub fn send_datagram_with(
        &self,
        context: u64,
        data: Bytes,
        options: crate::DatagramSendOptions,
    ) -> Result<(), DatagramError> {
        stream_send_datagram(&self.conn.0, self.key, context, data, options)
    }

    /// Sets the outgoing flow's defaults.
    pub fn set_datagram_options(
        &self,
        options: crate::DatagramSendOptions,
    ) -> Result<(), DatagramError> {
        self.setters().datagram_options(options)
    }

    /// Runs one of the handle's own polls with its wait slot.
    pub(crate) fn with_slot<R>(&mut self, f: impl FnOnce(&Self, &mut Option<Ticket>) -> R) -> R {
        let mut slot = self.slot.take();
        let r = f(self, &mut slot);
        self.slot = slot;
        r
    }

    /// A [`StreamHandle`] of this stream.
    pub fn handle(&self) -> StreamHandle<D> {
        StreamHandle::of(&self.conn, self.key, &self.view)
    }

    /// A write wait for a caller that polls through `&self`.
    #[cfg(feature = "tokio")]
    pub(crate) fn wait_slot(&self) -> WaitSlot<'_, D> {
        WaitSlot {
            conn: &self.conn,
            list: List::Writable(self.key),
            ticket: None,
        }
    }

    /// Makes the opening frame owed; `Ready` once it and every byte written
    /// were passed to a carrier, or with the error that ended the part.
    pub(crate) fn poll_flush_stream(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
    ) -> Poll<Result<(), StreamError>> {
        let mut st = self.conn.lock();
        st.leave_stream(List::Writable(self.key), slot);
        let r = st
            .core
            .flush(self.key)
            .and_then(|()| st.core.flushed(self.key));
        let out = match r {
            Ok(true) => Poll::Ready(Ok(())),
            Ok(false) => {
                st.wait_stream(List::Writable(self.key), slot, waker);
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(e)),
        };
        st.after_command();
        out
    }

    /// [`Self::poll_flush_stream`] as a call that waits.
    #[cfg(feature = "blocking")]
    pub(crate) fn flush_op(&self) -> impl Future<Output = Result<(), StreamError>> + '_ {
        StreamWait::new(
            &self.conn,
            List::Writable(self.key),
            move |w: &Waker, t: &mut Option<Ticket>| self.poll_flush_stream(w, t),
        )
    }

    /// Runs a command that may produce output.
    fn command<R>(&self, f: impl FnOnce(&mut core::SessionCore, StreamKey) -> R) -> R {
        stream_command(&self.conn.0, self.key, f)
    }

    fn setters(&self) -> StreamSetters<'_, D> {
        StreamSetters {
            shared: &self.conn.0,
            key: self.key,
        }
    }

    /// One write of `buf`: `Pending` registers the stream's writer.
    pub(crate) fn poll_write_buf(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        buf: &[u8],
    ) -> Poll<Result<usize, StreamError>> {
        let mut st = self.conn.lock();
        let request = st.begin_write(self.key, slot);
        match crate::proto::memory::BudgetWait::attempt(request.as_deref(), || {
            st.core.write(self.key, buf)
        }) {
            Ok(0) if !buf.is_empty() => {
                st.park_write(self.key, slot, waker, request);
                Poll::Pending
            }
            r => {
                st.core.end_write_wait(self.key, false);
                D::finish_write(&self.conn, st);
                Poll::Ready(r)
            }
        }
    }

    /// Waits for the complete payload and its batch metadata. Dropping the
    /// future unregisters both the stream and budget waits.
    pub async fn reserve(
        &self,
        payload_len: usize,
        overhead: usize,
        attribution: crate::Attribution,
    ) -> Result<WriteReservation, crate::ReserveError> {
        self.reserve_with(payload_len, overhead, attribution, &WriteOptions::default())
            .await
    }

    /// Wait for enough storage for every declared piece, without copying input.
    pub async fn reserve_with(
        &self,
        payload_len: usize,
        overhead: usize,
        attribution: crate::Attribution,
        options: &WriteOptions,
    ) -> Result<WriteReservation, crate::ReserveError> {
        self.reserve_input(payload_len, overhead, attribution, options, None)
            .await
    }

    /// Wait for room and the net cost of a known backing.
    pub async fn reserve_chunk(
        &self,
        input: &crate::Chunk,
        overhead: usize,
        attribution: crate::Attribution,
    ) -> Result<WriteReservation, crate::ReserveError> {
        self.reserve_chunk_with(input, overhead, attribution, &WriteOptions::default())
            .await
    }

    /// Like `reserve_chunk` with a declared segment count.
    pub async fn reserve_chunk_with(
        &self,
        input: &crate::Chunk,
        overhead: usize,
        attribution: crate::Attribution,
        options: &WriteOptions,
    ) -> Result<WriteReservation, crate::ReserveError> {
        self.reserve_input(input.len(), overhead, attribution, options, Some(input))
            .await
    }

    async fn reserve_input(
        &self,
        payload_len: usize,
        overhead: usize,
        attribution: crate::Attribution,
        options: &WriteOptions,
        input: Option<&crate::Chunk>,
    ) -> Result<WriteReservation, crate::ReserveError> {
        let segments = options.segments;
        let mut subscription = None;
        let len = payload_len as u64;
        StreamWait::new(
            &self.conn,
            List::Writable(self.key),
            move |w: &Waker, t: &mut Option<Ticket>| {
                let mut st = self.conn.lock();
                st.leave_stream(List::Writable(self.key), t);
                loop {
                    let epoch = st.core.current_budget_epoch();
                    break match crate::proto::memory::BudgetWait::attempt(
                        subscription.as_deref(),
                        || {
                            st.core.reserve_write(
                                self.key,
                                payload_len..=payload_len,
                                overhead as u64,
                                attribution,
                                segments,
                                core::WriteInput::from(input),
                            )
                        },
                    ) {
                        Ok(grant) => {
                            st.core.end_write_wait(self.key, false);
                            drop(st);
                            Poll::Ready(Ok(WriteReservation::from_grant(
                                &self.conn.0,
                                self.key,
                                overhead,
                                attribution,
                                segments,
                                grant,
                            )))
                        }
                        Err(crate::ReserveError::Exhausted) => {
                            if st.core.wait_lease(self.key, len) {
                                subscription = None;
                            } else {
                                let domain =
                                    st.core.write_domain().ok_or(crate::ReserveError::Closed)?;
                                let plan = st.core.lease_peak(
                                    self.key,
                                    len,
                                    overhead as u64,
                                    attribution,
                                    segments,
                                    domain.write_funding().quote(input),
                                )?;
                                if domain.watch(epoch.unwrap(), plan.need, &mut subscription, w) {
                                    continue;
                                }
                            }
                            st.wait_stream(List::Writable(self.key), t, w);
                            Poll::Pending
                        }
                        Err(error) => {
                            st.core.end_write_wait(self.key, true);
                            Poll::Ready(Err(error))
                        }
                    };
                }
            },
        )
        .await
    }

    pub(crate) fn reserve_datagram_op(
        &self,
        context: u64,
        len: usize,
    ) -> impl Future<Output = Result<DatagramReservation, crate::PacketError>> + '_ {
        self.reserve_datagram_with(context, len, crate::DatagramSendOptions::default())
    }

    /// Waits for an authorized stream datagram with these send settings.
    pub async fn reserve_datagram_with(
        &self,
        context: u64,
        len: usize,
        options: crate::DatagramSendOptions,
    ) -> Result<DatagramReservation, crate::PacketError> {
        self.reserve_packet_input(context, len, options, None).await
    }

    /// Wait for a packet grant for this immutable view.
    pub async fn reserve_datagram_chunk(
        &self,
        context: u64,
        input: &crate::Chunk,
    ) -> Result<DatagramReservation, crate::PacketError> {
        self.reserve_datagram_chunk_with(context, input, crate::DatagramSendOptions::default())
            .await
    }

    /// Wait for a known-root packet grant with these packet settings.
    pub async fn reserve_datagram_chunk_with(
        &self,
        context: u64,
        input: &crate::Chunk,
        options: crate::DatagramSendOptions,
    ) -> Result<DatagramReservation, crate::PacketError> {
        self.reserve_packet_input(context, input.len(), options, Some(input))
            .await
    }

    async fn reserve_packet_input(
        &self,
        context: u64,
        len: usize,
        options: crate::DatagramSendOptions,
        input: Option<&crate::Chunk>,
    ) -> Result<DatagramReservation, crate::PacketError> {
        let mut budget_wait = None;
        StreamWait::new(
            &self.conn,
            List::Writable(self.key),
            move |w: &Waker, t: &mut Option<Ticket>| {
                loop {
                    let (domain, epoch) = {
                        let mut st = self.conn.lock();
                        st.leave_stream(List::Writable(self.key), t);
                        (
                            st.core.write_domain().cloned(),
                            st.core.current_budget_epoch(),
                        )
                    };
                    let result = DatagramReservation::new(
                        &self.conn.0,
                        Some((self.key, context)),
                        len,
                        options,
                        input,
                        budget_wait.as_deref(),
                    );
                    if !matches!(result, Err(crate::PacketError::ResourceExhausted)) {
                        return Poll::Ready(result);
                    }
                    let Some(domain) = domain else {
                        return Poll::Ready(Err(crate::PacketError::Closed));
                    };
                    let mut st = self.conn.lock();
                    let need = st.core.packet_need(len, input);
                    if st.core.impossible_grant(need) {
                        st.core.packet_refused();
                        return Poll::Ready(Err(crate::PacketError::ResourceExhausted));
                    }
                    if st.core.error().is_some() || st.core.is_local_stream(self.key).is_none() {
                        return Poll::Ready(Err(crate::PacketError::Closed));
                    }
                    if !domain.watch(epoch.unwrap(), need, &mut budget_wait, w) {
                        st.wait_stream(List::Writable(self.key), t, w);
                        return Poll::Pending;
                    }
                }
            },
        )
        .await
    }

    pub(crate) fn write_op<'a>(
        &'a self,
        buf: &'a [u8],
    ) -> impl Future<Output = Result<usize, StreamError>> + 'a {
        StreamWait::new(
            &self.conn,
            List::Writable(self.key),
            move |w: &Waker, t: &mut Option<Ticket>| self.poll_write_buf(w, t, buf),
        )
    }

    pub(crate) async fn vectored_prefix_op(
        &self,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Result<usize, StreamError> {
        let mut total = 0;
        for buf in bufs.iter().filter(|b| !b.is_empty()) {
            let n = if total == 0 {
                self.write_op(buf).await?
            } else {
                let mut st = self.conn.lock();
                let n = st.core.write(self.key, buf).unwrap_or(0);
                st.core.end_write_wait(self.key, false);
                D::finish_write(&self.conn, st);
                n
            };
            total += n;
            if n < buf.len() {
                break;
            }
        }
        Ok(total)
    }

    pub(crate) async fn write_all_op(&self, mut buf: &[u8]) -> Result<(), StreamError> {
        while !buf.is_empty() {
            let n = self.write_op(buf).await?;
            buf = &buf[n..];
        }
        Ok(())
    }

    pub(crate) fn write_chunk_op(
        &self,
        mut data: crate::Chunk,
    ) -> impl Future<Output = Result<(), StreamError>> + '_ {
        StreamWait::new(
            &self.conn,
            List::Writable(self.key),
            move |w: &Waker, slot: &mut Option<Ticket>| {
                let mut st = self.conn.lock();
                let request = st.begin_write(self.key, slot);
                let mut wrote = false;
                while !data.is_empty() {
                    match crate::proto::memory::BudgetWait::attempt(request.as_deref(), || {
                        st.core.write_chunk_from(self.key, &mut data)
                    }) {
                        Ok(0) => {
                            st.park_write(self.key, slot, w, request);
                            if wrote {
                                // What went in is written through meanwhile.
                                D::finish_write(&self.conn, st);
                            } else {
                                st.after_command();
                            }
                            return Poll::Pending;
                        }
                        Ok(_) => {
                            wrote = true;
                        }
                        Err(e) => {
                            st.after_command();
                            return Poll::Ready(Err(e));
                        }
                    }
                }
                D::finish_write(&self.conn, st);
                Poll::Ready(Ok(()))
            },
        )
    }

    pub(crate) fn write_chunks_op<'a>(
        &'a self,
        bufs: &'a mut [crate::Chunk],
    ) -> impl Future<Output = Result<Written, StreamError>> + 'a {
        StreamWait::new(
            &self.conn,
            List::Writable(self.key),
            move |waker: &Waker, slot: &mut Option<Ticket>| {
                let mut st = self.conn.lock();
                let request = st.begin_write(self.key, slot);
                let mut w = Written::default();
                for b in bufs.iter_mut() {
                    if b.is_empty() {
                        w.chunks += 1;
                        continue;
                    }
                    match crate::proto::memory::BudgetWait::attempt(request.as_deref(), || {
                        st.core.write_chunk_from(self.key, b)
                    }) {
                        Ok(0) => break,
                        Ok(n) => {
                            w.bytes += n;
                            if !b.is_empty() {
                                break;
                            }
                            w.chunks += 1;
                        }
                        Err(e) if w.bytes == 0 => {
                            st.after_command();
                            return Poll::Ready(Err(e));
                        }
                        Err(_) => break,
                    }
                }
                if w.bytes == 0 && w.chunks < bufs.len() {
                    st.park_write(self.key, slot, waker, request);
                    st.after_command();
                    return Poll::Pending;
                }
                D::finish_write(&self.conn, st);
                Poll::Ready(Ok(w))
            },
        )
    }

    pub(crate) fn stopped_op(
        &self,
    ) -> impl Future<Output = Result<Option<VarInt>, StreamError>> + '_ {
        let key = self.key;
        Wait::new(
            &self.conn.inner,
            List::Stopped(key),
            move |st: &mut State<D>| {
                Some(match st.core.send_outcome(key)? {
                    Ok(SendOutcomeKind::Finished) => Ok(None),
                    Ok(SendOutcomeKind::Stopped(c)) => Ok(Some(c)),
                    Ok(_) => Err(StreamError::ClosedLocally),
                    Err(e) => Err(e),
                })
            },
        )
    }

    /// [`Self::stopped_op`], holding no borrow of the part.
    #[cfg(feature = "tokio")]
    pub(crate) fn stopped_owned_op(
        &self,
    ) -> impl Future<Output = Result<Option<VarInt>, StreamError>> + Send + 'static {
        let (conn, key) = (self.conn.clone(), self.key);
        async move {
            Wait::new(&conn.inner, List::Stopped(key), move |st: &mut State<D>| {
                Some(match st.core.send_outcome(key)? {
                    Ok(SendOutcomeKind::Finished) => Ok(None),
                    Ok(SendOutcomeKind::Stopped(c)) => Ok(Some(c)),
                    Ok(_) => Err(StreamError::ClosedLocally),
                    Err(e) => Err(e),
                })
            })
            .await
        }
    }

    fn poll_capacity(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        min: u64,
    ) -> Poll<Result<u64, StreamError>> {
        let mut st = self.conn.lock();
        st.leave_stream(List::Writable(self.key), slot);
        match st.core.send_capacity(self.key) {
            Err(e) => Poll::Ready(Err(e)),
            Ok(c) if c.reaches(min) => Poll::Ready(Ok(c.capacity)),
            Ok(_) => {
                st.core.wait_send_capacity(self.key, min);
                st.wait_stream(List::Writable(self.key), slot, waker);
                Poll::Pending
            }
        }
    }

    /// `Ready` with the bytes a write takes now (more than 0), or with the
    /// error that ended the part; `Pending` registers `waker` as the part's
    /// writer, woken once it has room or ended.
    fn poll_room(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
    ) -> Poll<Result<u64, StreamError>> {
        let mut st = self.conn.lock();
        let request = st.begin_write(self.key, slot);
        match crate::proto::memory::BudgetWait::attempt(request.as_deref(), || {
            st.core.poll_write_room(self.key)
        }) {
            Ok(0) => {
                st.park_write(self.key, slot, waker, request);
                st.after_command();
                Poll::Pending
            }
            r => Poll::Ready(r),
        }
    }

    pub(crate) fn writable_op(&self) -> impl Future<Output = Result<u64, StreamError>> + '_ {
        StreamWait::new(
            &self.conn,
            List::Writable(self.key),
            move |w: &Waker, t: &mut Option<Ticket>| self.poll_room(w, t),
        )
    }

    pub(crate) fn send_capacity_op(
        &self,
        min: u64,
    ) -> impl Future<Output = Result<u64, StreamError>> + '_ {
        StreamWait::new(
            &self.conn,
            List::Writable(self.key),
            move |w: &Waker, t: &mut Option<Ticket>| self.poll_capacity(w, t, min),
        )
    }
}

/// For the stream carriers and the relay helper (tokio driver).
#[cfg(feature = "tokio")]
impl<D: Driver> SendStream<D> {
    /// The session of the stream.
    pub(crate) fn shared(&self) -> &Arc<Shared<D>> {
        &self.conn.0
    }

    /// Selects the representation and queues a datagram in the session owner.
    /// Sends a packet on this packet stream in the core: as a datagram or
    /// as a capsule in the stream's capsule queue. Never waits.
    pub(crate) fn send_packet(
        &self,
        context: u64,
        data: Bytes,
        options: crate::DatagramSendOptions,
        policy: core::SendPolicy,
        shape: (usize, bool),
    ) -> Result<core::PacketSent, DatagramError> {
        if self.conn.0.datagram_limiter.send.is_none() {
            return stream_command(&self.conn.0, self.key, |core, key| {
                let now = core.config().clock_domain.now_with(D::now);
                core.send_stream_packet((key, context), data, options, policy, true, now, shape)
            });
        }
        let representation = stream_command(&self.conn.0, self.key, |c, key| {
            let now = c.config().clock_domain.now_with(D::now);
            let r = c.prepare_stream_packet((key, context), data.len(), options, policy, now);
            if let Err(e) = &r {
                c.count_packet_result(key, &Err(e.clone()));
            }
            r
        })?;
        if let (options, core::PacketRepresentation::Capsule) = representation {
            return stream_command(&self.conn.0, self.key, |core, key| {
                core.queue_capsule(key, context, &data, options.deadline, shape.1, shape.0)
            });
        }
        let options = representation.0;
        let allowance = self.conn.datagram_allowed(data.len());
        let queued = stream_command(&self.conn.0, self.key, |core, key| {
            core.tick(core.config().clock_domain.now_with(D::now));
            let r = core
                .commit_stream_packet(key, context, data, options, allowance.allowed())
                .map(|()| core::PacketSent::Datagram);
            core.count_packet_result(key, &r);
            r.map(|_| ())
        });
        allowance.queued(queued)?;
        Ok(core::PacketSent::Datagram)
    }

    /// The outcome of the blocking capsule write `id`, registering `waker`
    /// to be woken by the stream's progress or end while it is queued.
    pub(crate) fn poll_capsule(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        id: u64,
    ) -> Poll<core::CapsuleOutcome> {
        let mut st = self.conn.lock();
        st.leave_stream(List::Writable(self.key), slot);
        let outcome = st.core.capsule_outcome(self.key, id);
        if outcome.is_none() {
            st.wait_stream(List::Writable(self.key), slot, waker);
        }
        D::finish_write(&self.conn, st);
        outcome.map_or(Poll::Pending, Poll::Ready)
    }

    /// Withdraws the blocking capsule write `id`; `true` when it was still
    /// queued, and now will never be sent.
    pub(crate) fn withdraw_capsule(&self, id: u64, expired: bool) -> bool {
        stream_command(&self.conn.0, self.key, |core, key| {
            core.withdraw_capsule(key, id, expired)
        })
    }

    /// The packet stream's send counters.
    pub(crate) fn packet_send_counts(&self) -> core::PacketSendCounts {
        self.conn.lock().core.packet_send_counts(self.key)
    }

    /// Drops the stream's queued capsules, as its write closes.
    pub(crate) fn close_capsules(&self) {
        stream_command(&self.conn.0, self.key, |core, key| {
            core.close_capsules(key, &StreamError::ClosedLocally);
        });
    }

    pub(crate) fn resolve_splice_datagram_options(
        &self,
        options: crate::DatagramSendOptions,
        admitted: Instant,
    ) -> Result<core::ResolvedDatagramOptions, DatagramError> {
        let st = self.conn.lock();
        st.core
            .stream_datagram_options(self.key, options)
            .resolve(admitted)
    }

    pub(crate) fn datagram_allowance(&self, len: usize) -> DatagramAllowance {
        self.conn.datagram_allowed(len)
    }

    /// Plans each member before the splice requests its exact grant.
    pub(crate) fn datagram_group(
        &self,
        context: u64,
        sizes: &[usize],
        options: core::ResolvedDatagramOptions,
        policy: core::SendPolicy,
    ) -> Result<core::PacketRepresentation, DatagramError> {
        stream_command(&self.conn.0, self.key, |core, key| {
            core.tick(core.config().clock_domain.now_with(D::now));
            core.plan_splice_datagrams((key, context), sizes.iter().copied(), options, policy)
        })
    }

    /// Rechecks and commits the group in a single target owner turn.
    pub(crate) fn commit_datagram_group(
        &self,
        context: u64,
        data: &[Bytes],
        options: core::ResolvedDatagramOptions,
        policy: core::SendPolicy,
        payment: Option<&mut core::splice_handoff::Prepayment<'_>>,
    ) -> Result<core::PacketRepresentation, DatagramError> {
        stream_command(&self.conn.0, self.key, |core, key| {
            core.tick(core.config().clock_domain.now_with(D::now));
            core.commit_splice_datagrams((key, context), data, options, policy, payment)
        })
    }

    pub(crate) fn packet_clock(&self) -> crate::ClockDomain {
        self.conn.lock().core.config().clock_domain.clone()
    }

    /// Whether `recv` is the receiving part of this part's stream.
    #[must_use]
    pub fn same_stream(&self, recv: &RecvStream<D>) -> bool {
        Arc::ptr_eq(&self.conn.0, &recv.conn.0) && self.key == recv.key
    }

    /// [`SendStream::poll_send_capacity`](crate::SendStream#method.poll_send_capacity) with a waker.
    pub(crate) fn poll_capacity_with(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        min: u64,
    ) -> Poll<Result<u64, StreamError>> {
        self.poll_capacity(waker, slot, min)
    }

    /// Registers `waker` as the part's writer, to be woken when it ends (a
    /// `STOP_SENDING`, the session's end) or gets room; fails at once with
    /// what ended it.
    pub(crate) fn watch(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
    ) -> Result<(), StreamError> {
        let mut st = self.conn.lock();
        st.leave_stream(List::Writable(self.key), slot);
        st.core.write_room(self.key)?;
        st.wait_stream(List::Writable(self.key), slot, waker);
        Ok(())
    }

    /// Serializes expiry with first-byte acceptance by the target writer.
    pub(crate) fn poll_write_part_before(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        data: &mut crate::Chunk,
        deadline: Option<Instant>,
        payment: Option<&mut core::splice_handoff::Prepayment<'_>>,
    ) -> Poll<Result<Option<usize>, StreamError>> {
        let mut st = self.conn.lock();
        st.leave_stream(List::Writable(self.key), slot);
        if let Some(deadline) = deadline {
            st.core.write_room(self.key)?;
            if st.now() >= deadline {
                return Poll::Ready(Ok(None));
            }
        }
        let written = if let Some(payment) = payment {
            st.core.write_splice_chunk(self.key, data.clone(), payment)
        } else {
            st.core.write_chunk(self.key, data.clone())
        };
        match written {
            Ok(0) if !data.is_empty() => {
                st.wait_stream(List::Writable(self.key), slot, waker);
                st.after_command();
                Poll::Pending
            }
            Ok(n) => {
                data.advance(n);
                D::finish_write(&self.conn, st);
                Poll::Ready(Ok(Some(n)))
            }
            Err(e) => {
                st.after_command();
                Poll::Ready(Err(e))
            }
        }
    }

    /// `Ready` once the requested prefix was passed to a carrier, or with
    /// the error that ended the part. None waits for all bytes written.
    pub(crate) fn poll_sent(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        through: Option<u64>,
    ) -> Poll<Result<(), StreamError>> {
        let mut st = self.conn.lock();
        st.leave_stream(List::Writable(self.key), slot);
        match st.core.data_sent_through(self.key, through) {
            Ok(true) => Poll::Ready(Ok(())),
            Ok(false) => {
                st.wait_stream(List::Writable(self.key), slot, waker);
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    /// Whether the stream's peer accepts `RESET_STREAM_AT`.
    pub(crate) fn peer_accepts_reset_stream_at(&self) -> bool {
        self.conn.lock().core.peer_accepts_reset_stream_at()
    }

    /// [`SendStream::finish`](crate::SendStream#method.finish) through a shared reference.
    pub(crate) fn finish_shared(&self) -> Result<(), StreamError> {
        self.command(core::SessionCore::finish)
    }

    /// [`SendStream::reset`](crate::SendStream#method.reset) through a shared reference.
    pub(crate) fn reset_shared(&self, code: VarInt) -> Result<(), StreamError> {
        self.command(|c, k| c.reset(k, code))
    }

    /// Marks the given prefix as reliable. None marks all bytes written.
    pub(crate) fn set_reliable_boundary_shared(
        &self,
        through: Option<u64>,
    ) -> Result<(), StreamError> {
        self.command(|c, k| c.set_reliable_boundary_at(k, through))
    }

    /// One write of at most `limit` bytes of a batch from byte `from` on,
    /// within the send capacity, so that the part is not writable while
    /// it lacks credit: built bytes are copied, referenced payloads
    /// shared. `Pending` (the writer registered) while nothing can be
    /// written.
    pub(crate) fn poll_write_batch(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        out: &TransmitBuf,
        cursor: &mut PieceCursor,
        from: usize,
        limit: usize,
    ) -> Poll<Result<usize, StreamError>> {
        let mut st = self.conn.lock();
        st.leave_stream(List::Writable(self.key), slot);
        let capacity = match st.core.send_capacity(self.key) {
            Ok(c) => c.capacity,
            Err(e) => return Poll::Ready(Err(e)),
        };
        if capacity == 0 {
            st.core.wait_send_capacity(self.key, 1);
            st.wait_stream(List::Writable(self.key), slot, waker);
            return Poll::Pending;
        }
        let limit = limit.min(usize::try_from(capacity).unwrap_or(usize::MAX));
        let key = self.key;
        let mut failed = None;
        let core = &mut st.core;
        let n = out.take_pieces(cursor, from, limit, |piece| {
            let r = match piece {
                Piece::Copied(s) => core.write(key, s),
                Piece::Shared(b) => core.write_chunk(key, b),
            };
            r.unwrap_or_else(|e| {
                failed = Some(e);
                0
            })
        });
        if n > 0 {
            D::finish_write(&self.conn, st);
            return Poll::Ready(Ok(n));
        }
        if let Some(e) = failed {
            st.after_command();
            return Poll::Ready(Err(e));
        }
        st.wait_stream(List::Writable(self.key), slot, waker);
        st.after_command();
        Poll::Pending
    }

    /// One write of `buf` within the send capacity (see
    /// [`SendStream::poll_write_batch`](crate::SendStream#method.poll_write_batch)).
    pub(crate) fn poll_write_capped(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        buf: &[u8],
    ) -> Poll<Result<usize, StreamError>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let capacity = {
            let mut st = self.conn.lock();
            st.leave_stream(List::Writable(self.key), slot);
            match st.core.send_capacity(self.key) {
                Ok(c) if c.capacity > 0 => c.capacity,
                Ok(_) => {
                    st.core.wait_send_capacity(self.key, 1);
                    st.wait_stream(List::Writable(self.key), slot, waker);
                    return Poll::Pending;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        };
        let n = buf
            .len()
            .min(usize::try_from(capacity).unwrap_or(usize::MAX));
        self.poll_write_buf(waker, slot, &buf[..n])
    }
}

impl<D: Driver> Drop for SendStream<D> {
    fn drop(&mut self) {
        let mut st = self.conn.lock();
        st.leave_stream(List::Writable(self.key), &mut self.slot);
        let State { waiters, wakes, .. } = &mut *st;
        waiters.forget_send(self.key, wakes);
        st.core.release_send(self.key);
        D::finish_write(&self.conn, st);
    }
}

/// The receiving part of a stream. Dropping it before
/// the end stops the stream with code 0.
pub struct RecvStream<D: Driver> {
    conn: ConnRef<D>,
    key: StreamKey,
    view: Arc<StreamView>,
    /// The wait of the handle's own `poll_*` calls (the calls that return
    /// futures wait under their own tickets).
    #[cfg(feature = "tokio")]
    pub(crate) slot: Option<Ticket>,
    /// The tokio driver keeps none.
    #[cfg(feature = "blocking")]
    pub(crate) timeout: D::Timeout,
}

impl<D: Driver> std::fmt::Debug for RecvStream<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecvStream")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// Bounds the copy in one session-owner turn to the same amount as a
/// `read_to_end` step. `None` means the stream has no result yet.
fn read_into(
    core: &mut core::SessionCore,
    key: StreamKey,
    buf: &mut [u8],
) -> Option<Result<Option<usize>, StreamError>> {
    if buf.is_empty() {
        return Some(Ok(Some(0)));
    }
    let len = buf.len().min(READ_STEP);
    core.read(key, &mut buf[..len])
        .transpose()
        .map(|result| result.map(|(n, fin)| (n > 0 || !fin).then_some(n)))
}

/// A stream's next readable range. Dropping it leaves the stream unchanged.
#[derive(Debug)]
pub struct PreparedRead<'a, D: Driver> {
    recv: &'a mut RecvStream<D>,
    len: usize,
    chunk: Option<Bytes>,
}

impl<D: Driver> PreparedRead<'_, D> {
    /// Number of planned application bytes, zero for end of stream.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the range is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// An immutable leased prefix in chunk mode. Clones share the lease.
    pub fn chunk(&self) -> Option<&Bytes> {
        self.chunk.as_ref()
    }

    /// Commits the range and fills an exactly sized destination in copy mode.
    /// Returns false without consuming if it became unavailable.
    pub fn copy_into(self, dst: &mut [u8]) -> bool {
        self.chunk.is_none() && dst.len() == self.len && self.commit(Some(dst))
    }

    /// Commits the leased prefix. Returns false without consuming if the
    /// peer truncated it or the receiving part ended during preparation.
    pub fn consume(self) -> bool {
        self.chunk.is_some() && self.commit(None)
    }

    fn commit(self, dst: Option<&mut [u8]>) -> bool {
        self.recv
            .command(|core, key| core.commit_read(key, self.len, dst))
    }
}

const READ_STEP: usize = 64 * 1024;

impl<D: Driver> RecvStream<D> {
    /// Runs one of the handle's own polls with its wait slot.
    #[cfg(feature = "tokio")]
    pub(crate) fn with_slot<R>(&mut self, f: impl FnOnce(&Self, &mut Option<Ticket>) -> R) -> R {
        let mut slot = self.slot.take();
        let r = f(self, &mut slot);
        self.slot = slot;
        r
    }

    /// A [`StreamHandle`] of this stream.
    pub fn handle(&self) -> StreamHandle<D> {
        StreamHandle::of(&self.conn, self.key, &self.view)
    }

    /// Reads into `buf` what is there now, never waiting.
    ///
    /// # Errors
    ///
    /// The error that ended the receiving part (a reset among them).
    pub fn try_read(&mut self, buf: &mut [u8]) -> Result<TryRead<usize>, StreamError> {
        let read = self.command(|core, key| read_into(core, key, buf));
        Ok(match read {
            None => TryRead::WouldBlock,
            Some(read) => match read? {
                Some(n) => TryRead::Data(n),
                None => TryRead::Finished,
            },
        })
    }

    /// Prepares a nonblocking read without returning credit or advancing the
    /// stream. In chunk mode a lease keeps the selected backing alive.
    ///
    /// # Errors
    ///
    /// Returns the error that ended this receiving part, or a recoverable
    /// [`StreamError::BorrowLimit`] in chunk mode.
    pub fn prepare_read(
        &mut self,
        max: std::num::NonZeroUsize,
        chunk: bool,
    ) -> Result<Option<PreparedRead<'_, D>>, StreamError> {
        let max = max.get();
        let max = if chunk { max } else { max.min(READ_STEP) };
        let ready = {
            let mut state = self.conn.lock();
            let ready = state.core.prepare_read(self.key, max, chunk);
            if ready.is_err() {
                state.after_command();
            }
            ready?
        };
        Ok(ready.map(|(len, chunk)| PreparedRead {
            recv: self,
            len,
            chunk,
        }))
    }

    /// Takes one chunk of at most `max` bytes that is there now, without
    /// copying where possible, never waiting.
    ///
    /// # Errors
    ///
    /// The error that ended the receiving part (a reset among them).
    pub fn try_read_chunk(&mut self, max: usize) -> Result<TryRead<crate::Chunk>, StreamError> {
        self.conn
            .command(|st| match st.core.read_chunk(self.key, max) {
                Ok(None) => Ok(TryRead::WouldBlock),
                Ok(Some((b, true))) if b.is_empty() => Ok(TryRead::Finished),
                Ok(Some((b, _))) => Ok(TryRead::Data(b)),
                Err(e) => Err(e),
            })
    }

    /// A read wait for a caller that polls through `&self`.
    #[cfg(feature = "tokio")]
    pub(crate) fn wait_slot(&self) -> WaitSlot<'_, D> {
        WaitSlot {
            conn: &self.conn,
            list: List::Readable(self.key),
            ticket: None,
        }
    }

    fn command<R>(&self, f: impl FnOnce(&mut core::SessionCore, StreamKey) -> R) -> R {
        self.conn.command(|st| f(&mut st.core, self.key))
    }

    fn setters(&self) -> StreamSetters<'_, D> {
        StreamSetters {
            shared: &self.conn.0,
            key: self.key,
        }
    }

    /// Runs a read command, `None` while there is nothing to read; then
    /// reads the carrier through once (the tokio driver on a single pipe,
    /// see `super::through`) and tries again before it registers the
    /// stream's reader.
    fn poll_read_cmd<R>(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        f: impl FnMut(&mut core::SessionCore, StreamKey) -> Option<R>,
    ) -> Poll<R> {
        self.poll_read_keep(waker, slot, f, |_| false)
    }

    /// [`RecvStream::poll_read_cmd`](crate::RecvStream#method.poll_read_cmd) that also leaves `waker` registered
    /// as the reader when `keep` says so of the result, in the same
    /// critical section: a task that goes on to wait on something else is
    /// still woken by the part's next event.
    fn poll_read_keep<R>(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        mut f: impl FnMut(&mut core::SessionCore, StreamKey) -> Option<R>,
        keep: impl Fn(&R) -> bool,
    ) -> Poll<R> {
        let mut st = self.conn.lock();
        // This poll replaces its earlier registration, which data read
        // through below would otherwise wake again for nothing.
        st.leave_stream(List::Readable(self.key), slot);
        let mut through = true;
        loop {
            if let Some(r) = f(&mut st.core, self.key) {
                if keep(&r) {
                    st.wait_stream(List::Readable(self.key), slot, waker);
                }
                st.after_command();
                return Poll::Ready(r);
            }
            if through {
                through = false;
                // Whatever happened while the lock was released (data read
                // by the session task, or the session's end, which woke no
                // reader of this stream yet) is seen by trying again before
                // registering.
                let (again, unlocked) = D::read_through(&self.conn, st, waker);
                st = again;
                if unlocked {
                    continue;
                }
            }
            // Registered under the lock before `Pending`: whatever the
            // driver reads for this stream wakes this read.
            st.wait_stream(List::Readable(self.key), slot, waker);
            st.after_command();
            return Poll::Pending;
        }
    }

    /// One read into `buf` (`AsyncRead`).
    #[cfg(feature = "tokio")]
    pub(crate) fn poll_read_buf(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        buf: &mut [u8],
    ) -> Poll<Result<Option<usize>, StreamError>> {
        self.poll_read_cmd(waker, slot, |core, key| read_into(core, key, buf))
    }

    fn read_wait<'a, R>(
        &'a self,
        mut f: impl FnMut(&mut core::SessionCore, StreamKey) -> Option<R> + Unpin + 'a,
    ) -> impl Future<Output = R> + 'a {
        StreamWait::new(
            &self.conn,
            List::Readable(self.key),
            move |w: &Waker, t: &mut Option<Ticket>| self.poll_read_cmd(w, t, &mut f),
        )
    }

    pub(crate) fn read_op<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = Result<Option<usize>, StreamError>> + 'a {
        self.read_wait(move |core, key| read_into(core, key, buf))
    }

    pub(crate) async fn read_exact_op(&self, buf: &mut [u8]) -> Result<(), ReadExactError> {
        let mut done = 0;
        while done < buf.len() {
            match self
                .read_op(&mut buf[done..])
                .await
                .map_err(ReadExactError::Read)?
            {
                Some(n) => done += n,
                None => return Err(ReadExactError::FinishedEarly(done)),
            }
        }
        Ok(())
    }

    fn chunk_step(
        core: &mut core::SessionCore,
        key: StreamKey,
        max: usize,
    ) -> Option<Result<Option<crate::Chunk>, StreamError>> {
        match core.read_chunk(key, max) {
            Ok(None) => None,
            Ok(Some((b, true))) if b.is_empty() => Some(Ok(None)),
            Ok(Some((b, _))) => Some(Ok(Some(b))),
            Err(e) => Some(Err(e)),
        }
    }

    #[cfg(feature = "tokio")]
    fn segment_step(
        core: &mut core::SessionCore,
        key: StreamKey,
        max: usize,
    ) -> Option<Result<Option<core::Segment>, StreamError>> {
        match core.read_segment(key, max) {
            Ok(None) => None,
            Ok(Some((b, true))) if b.bytes.is_empty() => Some(Ok(None)),
            Ok(Some((b, _))) => Some(Ok(Some(b))),
            Err(e) => Some(Err(e)),
        }
    }

    pub(crate) fn read_chunk_op(
        &self,
        max: usize,
    ) -> impl Future<Output = Result<Option<crate::Chunk>, StreamError>> + '_ {
        self.read_wait(move |core, key| Self::chunk_step(core, key, max))
    }

    pub(crate) fn read_chunks_op<'a>(
        &'a self,
        bufs: &'a mut [crate::Chunk],
    ) -> impl Future<Output = Result<Option<usize>, StreamError>> + 'a {
        self.read_wait(move |core, key| {
            let mut n = 0;
            for slot in bufs.iter_mut() {
                match core.read_chunk(key, usize::MAX) {
                    Ok(Some((b, fin))) if !b.is_empty() => {
                        *slot = b;
                        n += 1;
                        if fin {
                            break;
                        }
                    }
                    Ok(Some((_, true))) if n == 0 => return Some(Ok(None)),
                    Err(e) if n == 0 => return Some(Err(e)),
                    Ok(_) | Err(_) => break,
                }
            }
            (n > 0 || bufs.is_empty()).then_some(Ok(Some(n)))
        })
    }

    pub(crate) async fn read_to_end_op(&self, limit: usize) -> Result<Vec<u8>, ReadToEndError> {
        let mut out = Vec::new();
        self.read_wait(|core, key| {
            loop {
                // One byte beyond the limit tells a stream that is too long.
                let max = (limit.saturating_add(1) - out.len()).min(READ_STEP);
                match core.read_append(key, &mut out, max) {
                    Ok(None) => return None,
                    Ok(Some((_, true))) => return Some(Ok(())),
                    Ok(Some(_)) if out.len() > limit => {
                        return Some(Err(ReadToEndError::TooLong));
                    }
                    Ok(Some(_)) => {}
                    Err(e) => return Some(Err(ReadToEndError::Read(e))),
                }
            }
        })
        .await?;
        Ok(out)
    }

    /// Resolves once the next read would not wait (see
    /// [`StreamHandle::readable`]).
    pub(crate) fn readable_op(&self) -> impl Future<Output = ()> + '_ {
        self.read_wait(|core, key| ready_to_read(core, key).then_some(()))
    }

    pub(crate) fn received_reset_op(
        &self,
    ) -> impl Future<Output = Result<Option<VarInt>, StreamError>> + '_ {
        self.read_wait(|core, key| match core.received_reset(key) {
            Ok(Some((code, _))) => Some(Ok(Some(code))),
            Ok(None) if core.recv_end_known(key) => Some(Ok(None)),
            Ok(None) => None,
            Err(e) => Some(Err(e)),
        })
    }

    pub(crate) fn read_datagram_op(
        &self,
    ) -> impl Future<Output = Result<StreamDatagram, StreamError>> + '_ {
        let key = self.key;
        Wait::new(
            &self.conn.inner,
            List::StreamDatagrams(key),
            move |st: &mut State<D>| stream_datagram(st.core.recv_stream_datagram(key, st.now())),
        )
    }

    /// [`Self::read_datagram_op`], holding no borrow of the part.
    #[cfg(feature = "tokio")]
    pub(crate) fn read_datagram_owned_op(
        &self,
    ) -> impl Future<Output = Result<StreamDatagram, StreamError>> + Send + 'static {
        let (conn, key) = (self.conn.clone(), self.key);
        async move {
            Wait::new(
                &conn.inner,
                List::StreamDatagrams(key),
                move |st: &mut State<D>| {
                    stream_datagram(st.core.recv_stream_datagram(key, st.now()))
                },
            )
            .await
        }
    }
}

/// What a receiving part has, as [`RecvStream::poll_upstream`](crate::RecvStream#method.poll_upstream) reports it.
#[cfg(feature = "tokio")]
#[derive(Debug, Clone, Copy)]
pub(crate) enum Upstream {
    /// The peer's reset arrived, before the data below its Reliable Size
    /// was read: its code and that size in application bytes.
    Reset(VarInt, u64),
    /// `n > 0` bytes readable, or 0 at the end of a stream that ended
    /// cleanly (everything read).
    Readable(usize),
}

/// For the stream carriers and the relay helper (tokio driver).
#[cfg(feature = "tokio")]
impl<D: Driver> RecvStream<D> {
    /// In one critical section, the peer's reset if it arrived, before the
    /// data below its Reliable Size was read, or else what the part has
    /// for the application without taking it, or the error a read would
    /// report. `Pending` registers the reader, and so does `Readable(n)`
    /// with `n > 0`, so that the part's next event (a reset, the session's
    /// end) wakes a task that goes on to wait for capacity.
    pub(crate) fn poll_upstream(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
    ) -> Poll<Result<Upstream, StreamError>> {
        self.poll_read_keep(
            waker,
            slot,
            |core, key| match core.received_reset(key) {
                Ok(Some((code, reliable))) => Some(Ok(Upstream::Reset(code, reliable))),
                Err(e) => Some(Err(e)),
                Ok(None) => core
                    .readable_len(key)
                    .transpose()
                    .map(|r| r.map(Upstream::Readable)),
            },
            |r| matches!(r, Ok(Upstream::Readable(n)) if *n > 0),
        )
    }

    /// The peer's reset if it arrived (see [`Upstream::Reset`]),
    /// or the error that ended the part's session; otherwise registers
    /// `waker` as the part's reader, in the same critical section, to be
    /// woken by its next event (data, a FIN, a reset, the session's end).
    pub(crate) fn watch(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
    ) -> Result<Option<(VarInt, u64)>, StreamError> {
        let mut st = self.conn.lock();
        st.leave_stream(List::Readable(self.key), slot);
        let reset = st.core.received_reset(self.key)?;
        if reset.is_none() {
            st.wait_stream(List::Readable(self.key), slot, waker);
        }
        Ok(reset)
    }

    /// One chunk of at most `max` bytes without copying where possible;
    /// `None` at the end of the stream; `Pending` registers the reader.
    pub(crate) fn poll_read_chunk(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        max: usize,
    ) -> Poll<Result<Option<crate::Chunk>, StreamError>> {
        self.poll_read_cmd(waker, slot, |core, key| Self::chunk_step(core, key, max))
    }

    /// Reads a range for a nested carrier, keeping its original backing.
    #[cfg(feature = "tokio")]
    pub(crate) fn poll_read_segment(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        max: usize,
    ) -> Poll<Result<Option<core::Segment>, StreamError>> {
        self.poll_read_cmd(waker, slot, |core, key| Self::segment_step(core, key, max))
    }

    /// [`RecvStream::poll_read_chunk`](crate::RecvStream#method.poll_read_chunk) that leaves the reader registered
    /// after a chunk, so that the part's next event wakes a task that goes
    /// on to wait for the chunk to be written.
    pub(crate) fn poll_take_chunk(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        max: usize,
    ) -> Poll<Result<Option<crate::Chunk>, StreamError>> {
        self.poll_read_keep(
            waker,
            slot,
            |core, key| Self::chunk_step(core, key, max),
            |r| matches!(r, Ok(Some(_))),
        )
    }

    pub(crate) fn poll_take_splice_chunk(
        &self,
        waker: &Waker,
        slot: &mut Option<Ticket>,
        max: usize,
        mut fits_root: impl FnMut(core::Backing) -> bool,
        mut fits_copy: impl FnMut(usize) -> bool,
    ) -> Poll<Result<Option<(crate::Chunk, bool)>, StreamError>> {
        self.poll_read_keep(
            waker,
            slot,
            |core, key| match core.read_splice_chunk(key, max, &mut fits_root, &mut fits_copy) {
                Ok(None) => None,
                Ok(Some((0, true, _))) => Some(Ok(None)),
                Ok(Some((_, _, chunk))) => Some(Ok(Some((chunk.data, chunk.copied)))),
                Err(error) => Some(Err(error)),
            },
            |result| matches!(result, Ok(Some(_))),
        )
    }

    pub(crate) fn splice_datagram_slot(&self) -> WaitSlot<'_, D> {
        WaitSlot {
            conn: &self.conn,
            list: List::StreamDatagrams(self.key),
            ticket: None,
        }
    }

    pub(crate) fn poll_splice_datagram(
        &self,
        cx: &Context<'_>,
        slot: &mut WaitSlot<'_, D>,
        max: usize,
        fits_root: impl FnOnce(core::Backing) -> bool,
        fits_copy: impl FnOnce(usize) -> bool,
    ) -> Poll<Result<core::SpliceDatagram, StreamError>> {
        let mut st = self.conn.lock();
        let now = st.now();
        st.leave_stream(slot.list, &mut slot.ticket);
        let result = st
            .core
            .read_splice_datagram(self.key, now, max, fits_root, fits_copy);
        let poll = match result {
            Ok(Some(packet)) => Poll::Ready(Ok(packet)),
            Ok(None) => {
                st.wait_stream(slot.list, &mut slot.ticket, cx.waker());
                Poll::Pending
            }
            Err(error) => Poll::Ready(Err(error)),
        };
        st.after_command();
        poll
    }

    /// [`RecvStream::stop`](crate::RecvStream#method.stop) through a shared reference.
    pub(crate) fn stop_shared(&self, code: VarInt) -> Result<(), StreamError> {
        self.command(|c, k| c.stop(k, code))
    }

    /// Ends both parts of the stream with `code`: stops the receiving part
    /// and resets the sending part, whose handle may be elsewhere.
    pub(crate) fn fail_shared(&self, code: VarInt) {
        self.command(|c, k| {
            let _ = c.stop(k, code);
            let _ = c.reset(k, code);
        });
    }
}

impl<D: Driver> Drop for RecvStream<D> {
    fn drop(&mut self) {
        let mut st = self.conn.lock();
        let State { waiters, wakes, .. } = &mut *st;
        waiters.forget_recv(self.key, wakes);
        st.core.release_recv(self.key);
        st.after_command();
    }
}

/// Received datagrams out of the core while the receive limiter polices
/// them: dropped with any left (the limiter panicked), they go back to the
/// core refused, so that the session's datagram bytes do not keep them.
struct Policed<'a, D: Driver> {
    shared: &'a Shared<D>,
    batch: Vec<ReceivedDatagram>,
}

impl<D: Driver> Drop for Policed<'_, D> {
    fn drop(&mut self) {
        if self.batch.is_empty() {
            return;
        }
        for d in &mut self.batch {
            d.set_granted(None);
        }
        let mut locked = self.shared.lock();
        let _ = locked.core.admit_datagrams(&mut self.batch);
        locked.dispatch();
    }
}

/// The Session operations both drivers share: the public methods of each
/// driver's type (`session_api!`) call them.
pub(crate) trait SessionApi<D: Driver> {
    fn try_open_bi(&self) -> Result<(SendStream<D>, RecvStream<D>), OpenError>;
    fn try_open_bi_with(
        &self,
        preamble: &Preamble,
    ) -> Result<(SendStream<D>, RecvStream<D>), OpenError>;
    fn try_open_uni(&self) -> Result<SendStream<D>, OpenError>;
    fn try_open_uni_with(&self, preamble: &Preamble) -> Result<SendStream<D>, OpenError>;
    fn send_datagram(&self, data: Bytes) -> Result<(), DatagramError>;
    fn max_datagram_size(&self) -> Option<usize>;
    fn path_datagram_size(&self) -> Option<usize>;
    fn close_reason(&self) -> Option<SessionError>;
    fn role(&self) -> Role;
    fn rtt(&self) -> Option<Duration>;
    fn goaway(&self) -> Option<GoAway>;
    fn admitted(&self) -> Option<crate::AdmittedValue>;
    fn bound_prefix_principal(&self) -> Option<[u8; 16]>;
    fn is_plain_qmux_peer(&self) -> bool;
    fn is_established(&self) -> bool;
    fn tls(&self) -> Option<crate::TlsState>;
    fn datagram_support(&self) -> crate::Support;
    fn reset_stream_at_support(&self) -> crate::Support;
    fn pipe_ack_in_use(&self) -> bool;
    fn resume_in_use(&self) -> bool;
    fn stats(&self) -> SessionStats;
    fn meter(&self) -> &Arc<Meter>;
    fn window_growth(&self) -> u64;
    fn stable_id(&self) -> usize;
    fn protocol(&self) -> Option<String>;
    fn parameters_to_remember(&self) -> Option<crate::proto::params::TransportParameters>;
    fn state(&self) -> CoreState;
    fn early_data(&self) -> crate::EarlyDataState;
    fn multipath(&self) -> Multipath;
    fn is_dialer(&self) -> Option<bool>;
    fn set_dialer(&self, dialer: bool);
    fn session_nonces(&self) -> Option<([u8; 16], [u8; 16])>;
    fn role_nonces(&self) -> Option<(u64, u64)>;
    fn set_scheduler(&self, policy: Scheduler);
    fn scheduler(&self) -> Scheduler;
    fn set_receive_scheduler(&self, policy: Scheduler);
    fn receive_scheduler(&self) -> Scheduler;
    fn set_join_secret(&self, psk: &[u8]) -> Result<(), PipeError>;
    fn join_pending(&self) -> bool;
    fn set_shaping_limits(&self, limits: core::shaping::Limits)
    -> Result<(), crate::InvalidConfig>;
    fn shaping_limits(&self) -> core::shaping::Limits;
    fn export_keying_material(
        &self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>, crate::proto::exporter::ExportError>;
    fn session_binding(&self) -> Option<[u8; 32]>;
    fn id(&self) -> crate::SessionId;
    #[cfg(feature = "test-hooks")]
    fn panic_under_lock(&self);
    fn liveness(&self) -> core::Liveness;
    fn set_liveness(&self, liveness: &core::Liveness) -> Result<(), crate::InvalidConfig>;
    fn raise_incoming_streams(&self, bidi: u64, uni: u64) -> Result<(), crate::InvalidConfig>;
    fn release_first_flight(&self);
    fn set_shaper_budgeted(
        &self,
        factory: Option<Arc<dyn core::shaping::Factory>>,
        budget: Option<core::shaping::ShapingBudget>,
    ) -> Result<(), crate::InvalidConfig>;
    fn shaping_meters(&self) -> core::shaping::Meters;
    fn shaping_stats(&self) -> core::shaping::Stats;
    fn shaping_budget(&self) -> Option<core::shaping::Budget>;
    fn set_quality_band(&self, band: Option<QualityBand>) -> Result<(), PipeError>;
    fn set_capacity_floor(&self, floor: Option<CapacityFloor>) -> Result<(), PipeError>;
    fn quality_band(&self) -> Option<QualityBand>;
    fn capacity_floor(&self) -> Option<CapacityFloor>;
    fn shaper(&self) -> Option<Arc<dyn core::shaping::Factory>>;
    fn join_ready(&self) -> bool;
    fn join_room(&self) -> usize;
    fn declare_end_to_end(&self);
    fn weakest_record_mode(&self) -> core::RecordMode;
    fn pipes(&self) -> Vec<Pipe<D>>;
    fn pipe(&self, id: PipeId) -> Option<Pipe<D>>;
    fn pipe_stats(&self) -> Vec<PipeStats>;
    fn revalidate_pipes(&self) -> Result<(), PipeError>;
    fn advance_epoch(&self) -> Result<(), PipeError>;
    fn epoch(&self) -> Option<u64>;
}

impl<D: Driver> SessionApi<D> for Session<D> {
    fn try_open_bi(&self) -> Result<(SendStream<D>, RecvStream<D>), OpenError> {
        Ok(self.bidi(self.try_open(Dir::Bidi, None)?))
    }

    fn try_open_bi_with(
        &self,
        preamble: &Preamble,
    ) -> Result<(SendStream<D>, RecvStream<D>), OpenError> {
        Ok(self.bidi(self.try_open(Dir::Bidi, Some(preamble))?))
    }

    fn try_open_uni(&self) -> Result<SendStream<D>, OpenError> {
        Ok(self.send_stream(self.try_open(Dir::Uni, None)?, Arc::default()))
    }

    fn try_open_uni_with(&self, preamble: &Preamble) -> Result<SendStream<D>, OpenError> {
        Ok(self.send_stream(self.try_open(Dir::Uni, Some(preamble))?, Arc::default()))
    }

    fn send_datagram(&self, data: Bytes) -> Result<(), DatagramError> {
        self.send_datagram_with(data, crate::DatagramSendOptions::default())
    }

    fn max_datagram_size(&self) -> Option<usize> {
        self.conn.lock().core.max_datagram_size()
    }

    fn path_datagram_size(&self) -> Option<usize> {
        self.conn.lock().core.path_datagram_size()
    }

    fn close_reason(&self) -> Option<SessionError> {
        self.conn.0.close_reason()
    }

    fn role(&self) -> Role {
        self.conn.lock().core.role()
    }

    fn rtt(&self) -> Option<Duration> {
        self.conn.lock().core.rtt()
    }

    fn goaway(&self) -> Option<GoAway> {
        self.conn.lock().goaway
    }

    fn admitted(&self) -> Option<crate::AdmittedValue> {
        self.conn.lock().admitted.clone()
    }

    fn bound_prefix_principal(&self) -> Option<[u8; 16]> {
        self.conn.lock().bound_prefix
    }

    fn is_plain_qmux_peer(&self) -> bool {
        self.conn.lock().core.is_plain_qmux_peer()
    }

    fn is_established(&self) -> bool {
        self.conn.lock().core.was_established()
    }

    fn tls(&self) -> Option<crate::TlsState> {
        self.conn.lock().tls.clone()
    }

    fn datagram_support(&self) -> crate::Support {
        let (local, peer) = self.conn.lock().core.datagram_support();
        crate::Support { local, peer }
    }

    fn reset_stream_at_support(&self) -> crate::Support {
        let (local, peer) = self.conn.lock().core.reset_stream_at_support();
        crate::Support { local, peer }
    }

    fn pipe_ack_in_use(&self) -> bool {
        self.conn.lock().core.features().pipe_ack
    }

    fn resume_in_use(&self) -> bool {
        self.conn.lock().core.features().resume
    }

    fn stats(&self) -> SessionStats {
        let mut st = self.conn.lock();
        // The durations since an event are current.
        let now = st.now();
        st.core.tick(now);
        let mut stats = st.core.stats();
        if let Some(selection) = &st.carrier_selection {
            stats.carrier = selection.chosen.as_ref().map(|c| c.0);
            stats.carrier_candidates = selection.tries.iter().cloned().collect();
        }
        stats.log_lines_dropped = st.log_dropped.load(std::sync::atomic::Ordering::Relaxed);
        stats
    }

    fn meter(&self) -> &Arc<Meter> {
        &self.conn.meter
    }

    fn window_growth(&self) -> u64 {
        self.conn.lock().core.window_growth()
    }

    fn stable_id(&self) -> usize {
        Arc::as_ptr(&self.conn.0) as usize
    }

    fn protocol(&self) -> Option<String> {
        self.conn.lock().protocol.clone()
    }

    fn parameters_to_remember(&self) -> Option<crate::proto::params::TransportParameters> {
        self.conn.lock().core.parameters_to_remember()
    }

    fn state(&self) -> CoreState {
        self.conn.lock().core.state()
    }

    fn early_data(&self) -> crate::EarlyDataState {
        self.conn.lock().core.early_data_state()
    }

    fn multipath(&self) -> Multipath {
        self.conn.lock().core.multipath()
    }

    fn is_dialer(&self) -> Option<bool> {
        self.conn.lock().dialer
    }

    fn set_dialer(&self, dialer: bool) {
        self.conn.lock().dialer = Some(dialer);
    }

    fn session_nonces(&self) -> Option<([u8; 16], [u8; 16])> {
        self.conn.lock().core.session_nonces()
    }

    fn role_nonces(&self) -> Option<(u64, u64)> {
        self.conn.lock().core.role_nonces()
    }

    fn set_scheduler(&self, policy: Scheduler) {
        self.command(|st| st.core.set_scheduler(policy));
    }

    fn scheduler(&self) -> Scheduler {
        self.conn.lock().core.scheduler()
    }

    fn set_receive_scheduler(&self, policy: Scheduler) {
        self.conn.lock().core.set_receive_scheduler(policy);
    }

    fn receive_scheduler(&self) -> Scheduler {
        self.conn.lock().core.receive_scheduler()
    }

    fn set_join_secret(&self, psk: &[u8]) -> Result<(), PipeError> {
        self.command(|st| st.core.set_join_secret(psk))
    }

    fn join_pending(&self) -> bool {
        self.conn.lock().core.join_pending()
    }

    fn set_shaping_limits(
        &self,
        limits: core::shaping::Limits,
    ) -> Result<(), crate::InvalidConfig> {
        self.command(|st| {
            let now = st.now();
            st.core.tick(now);
            st.core.set_shaping_limits(limits)
        })
    }

    fn shaping_limits(&self) -> core::shaping::Limits {
        self.conn.lock().core.shaping_limits()
    }

    fn export_keying_material(
        &self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>, crate::proto::exporter::ExportError> {
        // Outside the lock: the carrier's exporter is the host's code.
        let exporter = self.conn.lock().boot_exporter.clone();
        CarrierExporter::export_for_host(exporter.as_deref(), label, context, length)
    }

    fn session_binding(&self) -> Option<[u8; 32]> {
        self.conn.lock().core.session_binding()
    }

    fn id(&self) -> crate::SessionId {
        self.conn.id
    }

    #[cfg(feature = "test-hooks")]
    fn panic_under_lock(&self) {
        let _st = self.conn.lock();
        panic!("injected under the session lock");
    }

    fn liveness(&self) -> core::Liveness {
        self.conn.lock().core.config().liveness
    }

    fn set_liveness(&self, liveness: &core::Liveness) -> Result<(), crate::InvalidConfig> {
        self.command(|st| st.core.set_liveness(liveness))
    }

    fn raise_incoming_streams(&self, bidi: u64, uni: u64) -> Result<(), crate::InvalidConfig> {
        self.command(|st| st.core.raise_incoming_streams(bidi, uni))
    }

    fn release_first_flight(&self) {
        self.command(|st| {
            st.core.release_first_flight(st.now());
        });
    }

    fn set_shaper_budgeted(
        &self,
        factory: Option<Arc<dyn core::shaping::Factory>>,
        budget: Option<core::shaping::ShapingBudget>,
    ) -> Result<(), crate::InvalidConfig> {
        let b = budget
            .as_ref()
            .filter(|_| factory.is_some())
            .map(core::shaping::ShapingBudget::ask)
            .transpose()?
            .unwrap_or_default();
        self.command(|st| {
            let now = st.now();
            st.core.tick(now);
            st.core.set_shaper_budgeted(factory, b)
        })
    }

    fn shaping_meters(&self) -> core::shaping::Meters {
        {
            let state = self.conn.lock();
            state.core.shaping_meters_at(state.now())
        }
    }

    fn shaping_stats(&self) -> core::shaping::Stats {
        let mut state = self.conn.lock();
        let now = state.now();
        state.core.tick(now);
        state.core.shaping_stats()
    }

    fn shaping_budget(&self) -> Option<core::shaping::Budget> {
        self.conn.lock().core.shaping_budget()
    }

    fn set_quality_band(&self, band: Option<QualityBand>) -> Result<(), PipeError> {
        self.command(|st| st.core.set_quality_band(band))
    }

    fn set_capacity_floor(&self, floor: Option<CapacityFloor>) -> Result<(), PipeError> {
        self.command(|st| st.core.set_capacity_floor(floor))
    }

    fn quality_band(&self) -> Option<QualityBand> {
        self.conn.lock().core.quality_band()
    }

    fn capacity_floor(&self) -> Option<CapacityFloor> {
        self.conn.lock().core.capacity_floor()
    }

    fn shaper(&self) -> Option<Arc<dyn core::shaping::Factory>> {
        self.conn.lock().core.shaper()
    }

    fn join_ready(&self) -> bool {
        {
            let state = self.conn.lock();
            state.core.join_ready(state.now())
        }
    }

    fn join_room(&self) -> usize {
        let st = self.conn.lock();
        let room = st.core.join_room(st.now());
        room.saturating_sub(st.reserved_joins())
    }

    fn declare_end_to_end(&self) {
        self.command(|st| st.core.declare_end_to_end());
    }

    fn weakest_record_mode(&self) -> core::RecordMode {
        self.conn.lock().core.weakest_record_mode()
    }

    fn pipes(&self) -> Vec<Pipe<D>> {
        let ids: Vec<_> = {
            let mut st = self.conn.lock();
            let ids = st.core.pipe_ids();
            ids.into_iter().map(|id| (id, st.pipe_slots(id))).collect()
        };
        // The handles after the lock: cloning one takes it.
        ids.into_iter()
            .map(|(id, (end, last))| Pipe {
                conn: self.conn.clone(),
                id,
                end,
                last,
            })
            .collect()
    }

    fn pipe(&self, id: PipeId) -> Option<Pipe<D>> {
        let end = {
            let mut st = self.conn.lock();
            st.core.has_pipe(id).then(|| st.pipe_slots(id))
        };
        end.map(|(end, last)| Pipe {
            conn: self.conn.clone(),
            id,
            end,
            last,
        })
    }

    fn pipe_stats(&self) -> Vec<PipeStats> {
        let mut refreshes = Vec::new();
        let pipes = {
            let mut st = self.conn.lock();
            let now = st.now();
            st.core.tick(now);
            let mut pipes = st.core.pipes();
            let bootstrap = st.bootstrap.upgrade();
            for stats in &mut pipes {
                let end = st.pipe_ends.get(stats.pipe.0);
                let cache = if stats.pipe == PipeId(0) {
                    bootstrap
                        .as_ref()
                        .and_then(|attachment| attachment.sample_cache())
                        .or_else(|| end.and_then(|end| end.sample.get()))
                } else {
                    end.and_then(|end| end.sample.get())
                };
                if let Some(cache) = cache {
                    let (sample, refresh) = cache.read(now);
                    stats.carrier_sample = sample;
                    stats.carrier_loss = cache.loss(now);
                    refreshes.extend(refresh);
                }
            }
            pipes
        };
        for refresh in refreshes {
            refresh.submit();
        }
        pipes
    }

    fn revalidate_pipes(&self) -> Result<(), PipeError> {
        self.command(|st| st.core.revalidate_pipes(None, st.now()))
    }

    fn advance_epoch(&self) -> Result<(), PipeError> {
        self.command(|st| st.core.advance_epoch(st.now()))
    }

    fn epoch(&self) -> Option<u64> {
        self.conn.lock().core.epoch()
    }
}

/// The public methods of a driver's Session type: `$d` the driver,
/// `$carrier` its carrier type.
macro_rules! session_api {
    ($d:ty, $carrier:ty) => {
        /// Opens a bidirectional stream if credit is available now; while
        /// openers wait for credit it fails with [`OpenError::Blocked`] (it
        /// does not overtake them). Nothing is sent until the first write or
        /// [`SendStream::pin_id`](crate::SendStream#method.pin_id). Never waits.
        pub fn try_open_bi(&self) -> Result<(SendStream, RecvStream), crate::OpenError> {
            <Self as crate::driver::handle::SessionApi<$d>>::try_open_bi(self)
        }

        /// Opens a bidirectional stream with `preamble` if credit is available
        /// now (see [`Session::try_open_bi`](crate::Session#method.try_open_bi) and `open_bi_with`). Never waits.
        pub fn try_open_bi_with(
            &self,
            preamble: &crate::Preamble,
        ) -> Result<(SendStream, RecvStream), crate::OpenError> {
            <Self as crate::driver::handle::SessionApi<$d>>::try_open_bi_with(self, preamble)
        }

        /// Opens a unidirectional stream if credit is available now (see
        /// [`Session::try_open_bi`](crate::Session#method.try_open_bi)). Never waits.
        pub fn try_open_uni(&self) -> Result<SendStream, crate::OpenError> {
            <Self as crate::driver::handle::SessionApi<$d>>::try_open_uni(self)
        }

        /// Opens a unidirectional stream with `preamble` if credit is
        /// available now. Never waits.
        pub fn try_open_uni_with(
            &self,
            preamble: &crate::Preamble,
        ) -> Result<SendStream, crate::OpenError> {
            <Self as crate::driver::handle::SessionApi<$d>>::try_open_uni_with(self, preamble)
        }

        /// Queues a session datagram. Never waits. At capacity, queued originals
        /// make room in arrival order. If carrier outcomes occupy every slot,
        /// the new datagram is dropped.
        pub fn send_datagram(&self, data: ::bytes::Bytes) -> Result<(), crate::DatagramError> {
            <Self as crate::driver::handle::SessionApi<$d>>::send_datagram(self, data)
        }

        /// The largest session datagram payload the peer currently accepts,
        /// the MTU of a packet interface. The bound reflects the next
        /// Sequence width, Flow and the peer's negotiated limits.
        pub fn max_datagram_size(&self) -> Option<usize> {
            <Self as crate::driver::handle::SessionApi<$d>>::max_datagram_size(self)
        }

        /// Largest session datagram payload on an eligible path.
        /// [`Self::datagram_path`] also reports the native channel capacity.
        pub fn path_datagram_size(&self) -> Option<usize> {
            <Self as crate::driver::handle::SessionApi<$d>>::path_datagram_size(self)
        }

        /// Why the session ended, once it has.
        pub fn close_reason(&self) -> Option<crate::SessionError> {
            <Self as crate::driver::handle::SessionApi<$d>>::close_reason(self)
        }

        /// The local role (negotiated for a symmetric carrier).
        pub fn role(&self) -> crate::Role {
            <Self as crate::driver::handle::SessionApi<$d>>::role(self)
        }

        /// The smoothed RTT, once measured.
        pub fn rtt(&self) -> Option<::std::time::Duration> {
            <Self as crate::driver::handle::SessionApi<$d>>::rtt(self)
        }

        /// The peer's GOAWAY, if it sent one.
        pub fn goaway(&self) -> Option<crate::GoAway> {
            <Self as crate::driver::handle::SessionApi<$d>>::goaway(self)
        }

        /// The value of the admission that accepted the carrier that
        /// started the session ([`crate::AdmittedValue`]; the uplink's of a
        /// split bootstrap), for the session's lifetime, resumptions
        /// included; `None` without an admission, without a value, and on
        /// a client.
        pub fn admitted(&self) -> Option<crate::AdmittedValue> {
            <Self as crate::driver::handle::SessionApi<$d>>::admitted(self)
        }

        /// Ticket ID verified by bound presentation on the accepted bootstrap
        /// carrier (the uplink of a split bootstrap). An unbound presentation
        /// supplies no principal.
        #[must_use]
        pub fn bound_prefix_principal(&self) -> Option<[u8; 16]> {
            <Self as crate::driver::handle::SessionApi<$d>>::bound_prefix_principal(self)
        }

        /// Whether the peer is a plain QMux implementation.
        pub fn is_plain_qmux_peer(&self) -> bool {
            <Self as crate::driver::handle::SessionApi<$d>>::is_plain_qmux_peer(self)
        }

        /// Whether establishment completed (the peer's transport
        /// parameters were processed).
        pub fn is_established(&self) -> bool {
            <Self as crate::driver::handle::SessionApi<$d>>::is_established(self)
        }

        /// The QMux version in use: [`crate::QMUX_VERSION`], the only one.
        pub fn qmux_version(&self) -> &'static str {
            crate::QMUX_VERSION
        }

        /// The TLS or QUIC handshake this process ran for the bootstrap
        /// carrier ([`crate::PipeIo::with_terminated_tls`]); `None` where TLS
        /// ends outside the process or the carrier has none.
        pub fn tls(&self) -> Option<crate::TlsState> {
            <Self as crate::driver::handle::SessionApi<$d>>::tls(self)
        }

        /// DATAGRAM support of each side: announced locally
        /// (`enable_datagrams`) and by the peer (its
        /// `max_datagram_frame_size`).
        pub fn datagram_support(&self) -> crate::Support {
            <Self as crate::driver::handle::SessionApi<$d>>::datagram_support(self)
        }

        /// `RESET_STREAM_AT` support of each side (the `reset_stream_at`
        /// transport parameters).
        pub fn reset_stream_at_support(&self) -> crate::Support {
            <Self as crate::driver::handle::SessionApi<$d>>::reset_stream_at_support(self)
        }

        /// Whether pipe acknowledgement without multipath is in use.
        pub fn pipe_ack_in_use(&self) -> bool {
            <Self as crate::driver::handle::SessionApi<$d>>::pipe_ack_in_use(self)
        }

        /// Whether resume is in use.
        pub fn resume_in_use(&self) -> bool {
            <Self as crate::driver::handle::SessionApi<$d>>::resume_in_use(self)
        }

        /// A snapshot of the transport statistics.
        pub fn stats(&self) -> crate::SessionStats {
            <Self as crate::driver::handle::SessionApi<$d>>::stats(self)
        }

        /// The application byte counters of the session:
        /// totals over all its streams, released ones included, and its
        /// datagrams. Read without a lock, from any thread; the meter stays
        /// readable after the session closed and does not keep it open.
        pub fn meter(&self) -> &::std::sync::Arc<crate::Meter> {
            <Self as crate::driver::handle::SessionApi<$d>>::meter(self)
        }

        /// An identifier unique among live sessions of this process.
        pub fn stable_id(&self) -> usize {
            <Self as crate::driver::handle::SessionApi<$d>>::stable_id(self)
        }

        /// The application protocol: the bootstrap carrier's (its ALPN
        /// identifier, `PipeIo::with_protocol`), or else the one negotiated with
        /// [`Config::protocols`].
        pub fn protocol(&self) -> Option<String> {
            <Self as crate::driver::handle::SessionApi<$d>>::protocol(self)
        }

        /// The session state: established, suspended or closing.
        pub fn state(&self) -> crate::SessionState {
            <Self as crate::driver::handle::SessionApi<$d>>::state(self)
        }

        /// What became of the session's early data: not sent, pending
        /// until the peer's parameters arrive and the carrier settles
        /// its own early data, accepted or rejected.
        pub fn early_data(&self) -> crate::EarlyDataState {
            <Self as crate::driver::handle::SessionApi<$d>>::early_data(self)
        }

        /// Ends [`EarlyData::hold_first_flight`](crate::EarlyData::hold_first_flight):
        /// everything queued so far is built into records and written to the
        /// bootstrap carrier in one write, as far as one batch holds it.
        /// Calls after the first, and on a session without the hold, do
        /// nothing. It never blocks.
        pub fn release_first_flight(&self) {
            <Self as crate::driver::handle::SessionApi<$d>>::release_first_flight(self)
        }

        /// Whether multipath is in use, and why not.
        pub fn multipath(&self) -> crate::Multipath {
            <Self as crate::driver::handle::SessionApi<$d>>::multipath(self)
        }

        /// Whether this endpoint dialed the session, that is established its
        /// bootstrap carrier, whatever role negotiation decided: known for a
        /// session started with `connect` (the dialer) or `accept` and a
        /// listener (not the dialer), and for a symmetric carrier (`peer`)
        /// once the application designated it with
        /// [`Session::set_dialer`](crate::Session#method.set_dialer).
        pub fn is_dialer(&self) -> Option<bool> {
            <Self as crate::driver::handle::SessionApi<$d>>::is_dialer(self)
        }

        /// Designates whether this endpoint dialed the session: for a
        /// symmetric carrier, or a carrier whose client is not the session's
        /// initiator. Both endpoints must designate the same endpoint.
        pub fn set_dialer(&self, dialer: bool) {
            <Self as crate::driver::handle::SessionApi<$d>>::set_dialer(self, dialer)
        }

        /// Sets the default scheduling policy of new stream data.
        pub fn set_scheduler(&self, policy: crate::sched::Scheduler) {
            <Self as crate::driver::handle::SessionApi<$d>>::set_scheduler(self, policy)
        }

        /// The default scheduling policy of new stream data: the
        /// configured one or the last [`set_scheduler`](Self::set_scheduler).
        pub fn scheduler(&self) -> crate::sched::Scheduler {
            <Self as crate::driver::handle::SessionApi<$d>>::scheduler(self)
        }

        /// Sets the local receive scheduling preference.
        pub fn set_receive_scheduler(&self, policy: crate::sched::Scheduler) {
            <Self as crate::driver::handle::SessionApi<$d>>::set_receive_scheduler(self, policy);
        }

        /// Returns the local receive scheduling preference.
        pub fn receive_scheduler(&self) -> crate::sched::Scheduler {
            <Self as crate::driver::handle::SessionApi<$d>>::receive_scheduler(self)
        }

        /// Supplies the deferred pre-shared key
        /// ([`PipeAuth::deferred_psk`](crate::PipeAuth::deferred_psk)), of at
        /// least 16 bytes; only once. After establishment it derives the
        /// join keys and releases the peer's held joins. Fails with
        /// [`PipeError::InvalidArgument`],
        /// [`PipeError::JoinSecretSet`] or
        /// [`PipeError::NotNegotiated`].
        pub fn set_join_secret(&self, psk: &[u8]) -> Result<(), crate::PipeError> {
            <Self as crate::driver::handle::SessionApi<$d>>::set_join_secret(self, psk)
        }

        /// Whether the joins wait for the deferred pre-shared key.
        pub fn join_pending(&self) -> bool {
            <Self as crate::driver::handle::SessionApi<$d>>::join_pending(self)
        }

        /// Replaces the session's shaping limits; invalid ones change
        /// nothing.
        pub fn set_shaping_limits(
            &self,
            limits: crate::shaping::Limits,
        ) -> Result<(), crate::InvalidConfig> {
            <Self as crate::driver::handle::SessionApi<$d>>::set_shaping_limits(self, limits)
        }

        /// The session's shaping limits.
        pub fn shaping_limits(&self) -> crate::shaping::Limits {
            <Self as crate::driver::handle::SessionApi<$d>>::shaping_limits(self)
        }

        /// Exports keying material from the innermost end-to-end handshake
        /// of the bootstrap carrier (RFC 5705, RFC 8446 Section 7.5): a split
        /// bootstrap of two connections gives the uplink's value followed by
        /// the downlink's, `2 * length` bytes. Labels of zmux's own
        /// (`EXPORTER-zmux-`) are refused. Both ends obtain the same value.
        pub fn export_keying_material(
            &self,
            label: &str,
            context: &[u8],
            length: usize,
        ) -> Result<Vec<u8>, crate::ExportError> {
            <Self as crate::driver::handle::SessionApi<$d>>::export_keying_material(
                self, label, context, length,
            )
        }

        /// The 32-byte value that identifies this session, the same at both
        /// ends, for an application's authentication transcript. It is
        /// public, not a secret. `None` before establishment and without
        /// multipath, whose parameter carries the nonces.
        pub fn session_binding(&self) -> Option<[u8; 32]> {
            <Self as crate::driver::handle::SessionApi<$d>>::session_binding(self)
        }

        /// Panics while holding the session's lock (tests only).
        #[cfg(feature = "test-hooks")]
        #[doc(hidden)]
        pub fn panic_under_lock(&self) {
            <Self as crate::driver::handle::SessionApi<$d>>::panic_under_lock(self)
        }

        /// The session's liveness settings in effect.
        pub fn liveness(&self) -> crate::Liveness {
            <Self as crate::driver::handle::SessionApi<$d>>::liveness(self)
        }

        /// Replaces the session's liveness settings as a whole; invalid ones
        /// change nothing. The timers are rearmed at once. A pipe's own
        /// settings keep winning. Nothing is sent.
        pub fn set_liveness(&self, liveness: &crate::Liveness) -> Result<(), crate::InvalidConfig> {
            <Self as crate::driver::handle::SessionApi<$d>>::set_liveness(self, liveness)
        }

        /// Raises the number of bidirectional and of unidirectional streams
        /// the peer may have open, and sends the credit. The credit only
        /// grows: 0 raises nothing. [`MAX_STREAM_CREDIT`](crate::MAX_STREAM_CREDIT)
        /// is the encoding limit. Both values must fit the memory budget
        /// before either is raised.
        pub fn raise_incoming_streams(
            &self,
            bidi: u64,
            uni: u64,
        ) -> Result<(), crate::InvalidConfig> {
            <Self as crate::driver::handle::SessionApi<$d>>::raise_incoming_streams(self, bidi, uni)
        }

        /// Installs `factory` on every outbound pipe of the session, those
        /// joined later included, replacing earlier shapers (a pipe's own
        /// from [`Pipe::set_shaper`](crate::Pipe#method.set_shaper)
        /// included); `None` disables shaping until a factory is installed
        /// again: every account freezes, the local ones included, and
        /// handshakes and peer quality reports are not shaped. When installing
        /// a factory, `budget` is asked once for this session's budget under its
        /// shaping limits; `None`: the built-in budget. The accounts
        /// continue by name.
        ///
        /// # Errors
        ///
        /// Returns an error when the sampled budget is invalid for the session.
        pub fn set_shaper(
            &self,
            factory: Option<std::sync::Arc<dyn crate::shaping::Factory>>,
            budget: Option<crate::shaping::ShapingBudget>,
        ) -> Result<(), crate::InvalidConfig>
        where
            $d: 'static,
        {
            <Self as crate::driver::handle::SessionApi<$d>>::set_shaper_budgeted(
                self, factory, budget,
            )
        }

        /// The session's shaping readings.
        pub fn shaping_meters(&self) -> crate::shaping::Meters {
            <Self as crate::driver::handle::SessionApi<$d>>::shaping_meters(self)
        }

        /// The session's identity in this process: the one its trace
        /// records carry ([`Tracer`](crate::Tracer),
        /// [`HostEvent::Trace`](crate::HostEvent::Trace)).
        #[must_use]
        pub fn id(&self) -> crate::SessionId {
            <Self as crate::driver::handle::SessionApi<$d>>::id(self)
        }

        /// The shaping counters.
        pub fn shaping_stats(&self) -> crate::shaping::Stats {
            <Self as crate::driver::handle::SessionApi<$d>>::shaping_stats(self)
        }

        /// The budget in force for the direction the session sends: the
        /// configured one, or the built-in one; `None` while shaping is
        /// disabled ([`Self::set_shaper`] with no factory).
        #[must_use]
        pub fn shaping_budget(&self) -> Option<crate::shaping::Budget> {
            <Self as crate::driver::handle::SessionApi<$d>>::shaping_budget(self)
        }

        /// Sets the quality band of the session's outbound pipes that have
        /// none of their own (`None`: none), pipe 0 of a session without
        /// multipath included: [`SessionEvent::PipeQualityChanged`](crate::SessionEvent::PipeQualityChanged) reports a pipe
        /// whose smoothed RTT or delivery rate leaves the band around its last
        /// report. Off until set, and free then; it never
        /// influences scheduling. The rate of a session without multipath
        /// needs pipe acknowledgement. A band that is not
        /// [valid](QualityBand::validate) changes nothing:
        /// [`PipeError::InvalidOptions`](PipeError::InvalidOptions).
        pub fn set_quality_band(
            &self,
            band: Option<crate::QualityBand>,
        ) -> Result<(), crate::PipeError> {
            <Self as crate::driver::handle::SessionApi<$d>>::set_quality_band(self, band)
        }

        /// Sets the floor under the session's outbound capacity, the sum of
        /// the delivery rates of the usable non-standby outbound pipes (`None`:
        /// none): [`SessionEvent::CapacityBelow`](crate::SessionEvent::CapacityBelow) once when it falls below the
        /// floor, at once if it is below when set, and
        /// [`SessionEvent::CapacityRestored`](crate::SessionEvent::CapacityRestored) once when it rises to the floor
        /// times its ratio again. zmux only reports; the
        /// application decides, for example to dial another pipe. A floor
        /// that is not [valid](CapacityFloor::validate) changes
        /// nothing: [`PipeError::InvalidOptions`](PipeError::InvalidOptions).
        pub fn set_capacity_floor(
            &self,
            floor: Option<crate::CapacityFloor>,
        ) -> Result<(), crate::PipeError> {
            <Self as crate::driver::handle::SessionApi<$d>>::set_capacity_floor(self, floor)
        }

        /// The session's quality band, as [`set_quality_band`](Self::set_quality_band)
        /// set it; `None`: none.
        pub fn quality_band(&self) -> Option<crate::QualityBand> {
            <Self as crate::driver::handle::SessionApi<$d>>::quality_band(self)
        }

        /// The floor under the session's outbound capacity, as
        /// [`set_capacity_floor`](Self::set_capacity_floor) set it; `None`: none.
        pub fn capacity_floor(&self) -> Option<crate::CapacityFloor> {
            <Self as crate::driver::handle::SessionApi<$d>>::capacity_floor(self)
        }

        /// The factory shaping every outbound pipe, the configured one or the
        /// last [`set_shaper`](Self::set_shaper); `None`: no shaping.
        pub fn shaper(&self) -> Option<std::sync::Arc<dyn crate::shaping::Factory>> {
            <Self as crate::driver::handle::SessionApi<$d>>::shaper(self)
        }

        /// Starts a raw Join for protocol fixtures that exercise incomplete handshakes.
        #[cfg(feature = "test-hooks")]
        #[doc(hidden)]
        pub fn test_begin_join(
            &self,
            pipe: $carrier,
            opts: crate::PipeOptions,
        ) -> Result<Pipe, crate::PipeError> {
            self.start_join_inner(pipe, &opts, self.join_deadline(), None)
        }

        /// States that the host has proven pipe 0 end to end: a first pipe outside the
        /// secure carrier has no join keys until then. It sends nothing; a false
        /// declaration cannot be caught here.
        pub fn declare_end_to_end(&self) {
            <Self as crate::driver::handle::SessionApi<$d>>::declare_end_to_end(self)
        }

        /// The session's protection, that of its weakest pipe.
        pub fn weakest_record_mode(&self) -> crate::RecordMode {
            <Self as crate::driver::handle::SessionApi<$d>>::weakest_record_mode(self)
        }

        /// The session's pipes, every one alike: pipe 0,
        /// the pipes this endpoint added, those the peer joined and those a
        /// helper dialled; on a session without multipath, pipe 0 alone.
        pub fn pipes(&self) -> Vec<Pipe> {
            <Self as crate::driver::handle::SessionApi<$d>>::pipes(self)
        }

        /// The pipe `id`, while the session knows it (until it is retired).
        pub fn pipe(&self, id: crate::PipeId) -> Option<Pipe> {
            <Self as crate::driver::handle::SessionApi<$d>>::pipe(self, id)
        }

        /// The statistics of every pipe, in one critical
        /// section.
        pub fn pipe_stats(&self) -> Vec<crate::PipeStats> {
            <Self as crate::driver::handle::SessionApi<$d>>::pipe_stats(self)
        }

        /// Revalidates every live outbound pipe after a network change: each
        /// gets a `PIPE_PING` at once and takes no new stream
        /// data, while another pipe can, until it is acknowledged. Never waits.
        pub fn revalidate_pipes(&self) -> Result<(), crate::PipeError> {
            <Self as crate::driver::handle::SessionApi<$d>>::revalidate_pipes(self)
        }

        /// Starts a session epoch exchange as soon as this end is Stable: the session
        /// secret, the join keys and the Session Locators advance. Never waits.
        pub fn advance_epoch(&self) -> Result<(), crate::PipeError> {
            <Self as crate::driver::handle::SessionApi<$d>>::advance_epoch(self)
        }

        /// The session epoch new local joins use: it rises once this end switches to a
        /// committed epoch. `None` outside a multipath session.
        pub fn epoch(&self) -> Option<u64> {
            <Self as crate::driver::handle::SessionApi<$d>>::epoch(self)
        }
    };
}
pub(crate) use session_api;

/// The adapter view of each driver's session type (`zmux::adapter` and
/// `zmux::blocking::adapter`): the session operations that only carrier
/// adapters and helpers use.
macro_rules! session_adapter {
    ($d:ty) => {
        impl Session {
            /// The session's operations for carrier adapters and helpers:
            /// nonces, window growth, join readiness and the parameters
            /// kept for early data ([`SessionAdapter`]).
            pub fn adapter(&self) -> SessionAdapter<'_> {
                SessionAdapter { session: self }
            }
        }

        /// The operations of a session that only carrier adapters and
        /// helpers use ([`Session::adapter`](Session#method.adapter)).
        #[derive(Debug, Clone, Copy)]
        pub struct SessionAdapter<'a> {
            session: &'a Session,
        }

        impl SessionAdapter<'_> {
            /// How far the session's receive window grew above its initial size
            /// (what a listener's memory budget charges for it;
            /// growth goes through `allow_connection_window_increase` when set).
            pub fn window_growth(&self) -> u64 {
                <Session as crate::driver::handle::SessionApi<$d>>::window_growth(self.session)
            }

            /// The peer's transport parameters that carrier early data may
            /// assume on a later carrier that resumes this one's TLS session
            /// (the ones stored for 0-RTT), once the session is established
            /// with [`crate::EarlyData::carrier_early_data`] on. Carrier
            /// adapters keep them with the ticket.
            pub fn parameters_to_remember(
                &self,
            ) -> Option<crate::proto::params::TransportParameters> {
                <Session as crate::driver::handle::SessionApi<$d>>::parameters_to_remember(
                    self.session,
                )
            }

            /// The Session Nonces both endpoints sent in `zmux_multipath`,
            /// this endpoint's first, while multipath is in use.
            pub fn session_nonces(&self) -> Option<([u8; 16], [u8; 16])> {
                <Session as crate::driver::handle::SessionApi<$d>>::session_nonces(self.session)
            }

            /// The `zmux_role` nonces, this endpoint's first, when both
            /// endpoints negotiated the roles with `auto`.
            pub fn role_nonces(&self) -> Option<(u64, u64)> {
                <Session as crate::driver::handle::SessionApi<$d>>::role_nonces(self.session)
            }

            /// Whether a pipe added now would join at once rather than wait (the
            /// cap of unretired attachments, or the backoff after a refused join).
            /// Dial a carrier only then, so that none is held idle.
            pub fn join_ready(&self) -> bool {
                <Session as crate::driver::handle::SessionApi<$d>>::join_ready(self.session)
            }

            /// How many pipes may be added now: 0 unless
            /// [`join_ready`](Self::join_ready), else the room under
            /// the steady attachment limit. Dial at most this many carriers at once.
            pub fn join_room(&self) -> usize {
                <Session as crate::driver::handle::SessionApi<$d>>::join_room(self.session)
            }
        }
    };
}
pub(crate) use session_adapter;

/// The shared slots of a [`Pipe`] handle: how its join ended and its last
/// options.
/// A protocol attachment retains its result even when its carrier workers
/// already exited. Keep the bootstrap slot inline with the session.
struct PipeOutcomes {
    bootstrap: Option<Arc<PipeOutcome>>,
    bootstrap_rtt: Option<Result<(), Box<PipeError>>>,
    joined: std::collections::HashMap<u64, Arc<PipeOutcome>>,
}

impl PipeOutcomes {
    fn commit_first_rtt(&mut self, id: PipeId, result: Result<(), PipeError>) {
        if id == PipeId(0) {
            self.bootstrap_rtt
                .get_or_insert_with(|| result.map_err(Box::new));
        } else if let Some(end) = self.joined.get(&id.0) {
            end.first_rtt.get_or_init(|| result.map_err(Box::new));
        }
    }

    fn close(&mut self, cause: &SessionError) {
        self.commit_first_rtt(PipeId(0), Err(PipeError::SessionLost(cause.clone())));
        for end in self.values() {
            end.join
                .get_or_init(|| Err(PipeError::SessionLost(cause.clone())));
        }
        for end in self.joined.values() {
            end.first_rtt
                .get_or_init(|| Err(Box::new(PipeError::SessionLost(cause.clone()))));
        }
    }

    fn get(&self, id: u64) -> Option<&Arc<PipeOutcome>> {
        if id == 0 {
            self.bootstrap.as_ref()
        } else {
            self.joined.get(&id)
        }
    }

    fn remove(&mut self, id: u64) -> Option<Arc<PipeOutcome>> {
        if id == 0 {
            self.bootstrap.take()
        } else {
            self.joined.remove(&id)
        }
    }

    fn values(&self) -> impl Iterator<Item = &Arc<PipeOutcome>> {
        self.bootstrap.iter().chain(self.joined.values())
    }
}

type PipeSlots = (Arc<PipeOutcome>, Arc<OnceLock<core::PipeFinal>>);

/// The Pipe operations both drivers share: the public methods of each
/// driver's type (`pipe_api!`) call them.
pub(crate) trait PipeApi<D: Driver> {
    fn id(&self) -> PipeId;
    fn stats(&self) -> Option<PipeStats>;
    fn admitted(&self) -> Option<crate::AdmittedValue>;
    fn close(&self) -> Result<(), PipeError>;
    fn abort(&self) -> Result<(), PipeError>;
    fn update(&self, update: &crate::proto::session::PipeUpdate) -> Result<(), PipeError>;
    fn set_hold(&self, hold: bool) -> Result<(), PipeError>;
    fn set_shaper(&self, shaper: Option<Box<dyn core::shaping::Shaper>>) -> Result<(), PipeError>;
    fn options(&self) -> PipeOptions;
    fn revalidate(&self) -> Result<(), PipeError>;
}

impl<D: Driver> PipeApi<D> for Pipe<D> {
    fn id(&self) -> PipeId {
        self.id
    }

    fn stats(&self) -> Option<PipeStats> {
        let mut stats = self.pipe_signals()?;
        if let Some(cache) = self.end.sample.get() {
            let (sample, refresh) = cache.read(self.conn.lock().now());
            stats.carrier_sample = sample;
            if let Some(refresh) = refresh {
                refresh.submit();
            }
        }
        Some(stats)
    }

    fn admitted(&self) -> Option<crate::AdmittedValue> {
        self.conn.lock().core.pipe_admitted(self.id)
    }

    fn close(&self) -> Result<(), PipeError> {
        Pipe::remove(self, true)
    }

    fn abort(&self) -> Result<(), PipeError> {
        Pipe::remove(self, false)
    }

    fn update(&self, update: &crate::proto::session::PipeUpdate) -> Result<(), PipeError> {
        self.command(|c, p| c.update_pipe(p, update))
    }

    fn set_hold(&self, hold: bool) -> Result<(), PipeError> {
        self.command(|c, p| c.set_pipe_hold(p, hold))
    }

    fn set_shaper(&self, shaper: Option<Box<dyn core::shaping::Shaper>>) -> Result<(), PipeError> {
        self.command(|c, p| {
            if c.set_pipe_shaper(p, shaper) {
                Ok(())
            } else {
                Err(PipeError::InvalidArgument)
            }
        })
    }

    fn options(&self) -> PipeOptions {
        let st = self.conn.lock();
        // The core sets the last options as it retires the pipe, under this
        // lock; the default stands in for a pipe it never held.
        st.core
            .pipe_options(self.id)
            .or_else(|| self.last.get().map(|f| f.options.clone()))
            .unwrap_or_default()
    }

    fn revalidate(&self) -> Result<(), PipeError> {
        self.command(|c, p| {
            let now = c.config().clock_domain.now_with(D::now);
            c.revalidate_pipes(Some(p), now)
        })
    }
}

/// The public methods of a driver's Pipe type: `$d` the driver,
/// `$carrier` its carrier type.
macro_rules! pipe_api {
    ($d:ty, $carrier:ty) => {
        /// The session the pipe belongs to. The handle keeps the session
        /// in use as the pipe's does.
        pub fn session(&self) -> crate::driver::handle::Session<$d> {
            self.session_handle()
        }

        /// The pipe ID.
        pub fn id(&self) -> crate::PipeId {
            <Self as crate::driver::handle::PipeApi<$d>>::id(self)
        }

        /// The pipe's quality and settings, while the
        /// session keeps its state.
        pub fn stats(&self) -> Option<crate::PipeStats> {
            <Self as crate::driver::handle::PipeApi<$d>>::stats(self)
        }

        /// The committed directional health of the attachment.
        #[must_use]
        pub fn health(&self) -> Option<crate::PipeHealth> {
            self.health_snapshot()
        }

        /// The final record accounting ticket, when enabled on this session.
        #[must_use]
        pub fn accounting(&self) -> Option<crate::AccountingTicket> {
            self.accounting_ticket()
        }

        /// Requests current-round stability proof on this attachment.
        pub fn observe_stability(&self) {
            self.request_stability();
        }

        /// The value of the admission that accepted the carrier that
        /// brought the pipe ([`crate::AdmittedValue`]): its join's carrier
        /// (the half with the join of a split one); the session's for
        /// pipe 0. `None` without one, and once the session forgot the
        /// pipe.
        pub fn admitted(&self) -> Option<crate::AdmittedValue> {
            <Self as crate::driver::handle::PipeApi<$d>>::admitted(self)
        }

        /// Removes the pipe gracefully: `PIPE_ABANDON(NO_ERROR)` and drain.
        pub fn close(&self) -> Result<(), crate::PipeError> {
            <Self as crate::driver::handle::PipeApi<$d>>::close(self)
        }

        /// Removes the pipe abruptly: its information is re-sent elsewhere.
        pub fn abort(&self) -> Result<(), crate::PipeError> {
            <Self as crate::driver::handle::PipeApi<$d>>::abort(self)
        }

        /// Changes the pipe's runtime settings together
        /// ([`PipeUpdate`](crate::PipeUpdate)): each field keeps, clears or
        /// sets its setting. An invalid value changes nothing
        /// ([`PipeError::InvalidOptions`]).
        /// Changes apply from the next scheduling decision; a changed
        /// request for the peer's outbound direction goes out as one
        /// `PIPE_STATUS`, only when it differs from the request in force.
        pub fn update(&self, update: &crate::PipeUpdate) -> Result<(), crate::PipeError> {
            <Self as crate::driver::handle::PipeApi<$d>>::update(self, update)
        }

        /// Holds (`true`) or releases (`false`) the attachment for this
        /// end (MULTIPATH Section 9.1): a held attachment stays joined and
        /// probed and carries no traffic in either direction. Only the peer
        /// releases its own hold. Holding the last serving attachment
        /// suspends the session (resume) or closes it with `NO_VIABLE_PATH`.
        /// Returns `PipeError::NotNegotiated` when multipath is not in use.
        /// In that case the pipe keeps its current state.
        pub fn set_hold(&self, hold: bool) -> Result<(), crate::PipeError> {
            <Self as crate::driver::handle::PipeApi<$d>>::set_hold(self, hold)
        }

        /// Installs `shaper` on the pipe's outbound direction until the
        /// session's next [`Session::set_shaper`](crate::Session#method.set_shaper);
        /// `None`: the pipe is not shaped.
        /// [`PipeError::InvalidArgument`]
        /// when the pipe has no outbound direction, or for a shaper while the
        /// session's shaping is disabled.
        pub fn set_shaper(
            &self,
            shaper: Option<Box<dyn crate::shaping::Shaper>>,
        ) -> Result<(), crate::PipeError> {
            <Self as crate::driver::handle::PipeApi<$d>>::set_shaper(self, shaper)
        }

        /// The options the pipe is in use with: those it was added with
        /// (the defaults for a pipe the peer joined) and the settings
        /// changed since; the effective values, which may follow the peer's
        /// request, are in [`stats`](Self::stats). Never fails: once the
        /// session retired the pipe it returns the options the pipe held
        /// last.
        pub fn options(&self) -> crate::PipeOptions {
            <Self as crate::driver::handle::PipeApi<$d>>::options(self)
        }

        /// Revalidates the outbound pipe after a network change: a `PIPE_PING` at
        /// once, and no new stream data, while
        /// another pipe can take it, until it is acknowledged.
        pub fn revalidate(&self) -> Result<(), crate::PipeError> {
            <Self as crate::driver::handle::PipeApi<$d>>::revalidate(self)
        }
    };
}
pub(crate) use pipe_api;

/// The `SendStream` operations both drivers share: the public methods of each
/// driver's type (`sendstream_api!`) call them.
pub(crate) trait SendStreamApi<D: Driver> {
    fn id(&self) -> Option<StreamId>;
    fn pin_id(&self) -> Result<StreamId, StreamError>;
    fn set_scheduler(&self, policy: Option<Scheduler>) -> Result<(), StreamError>;
    fn set_redundant(&self, on: Option<bool>) -> Result<(), StreamError>;
    fn scheduler(&self) -> Option<Scheduler>;
    fn redundant(&self) -> Option<bool>;
    fn send_buffer(&self) -> usize;
    fn finish(&mut self) -> Result<(), StreamError>;
    fn reset(&mut self, code: VarInt) -> Result<(), StreamError>;
    fn set_reliable_boundary(&mut self) -> Result<(), StreamError>;
    fn set_priority(&self, priority: Priority) -> Result<(), StreamError>;
    fn priority(&self) -> Priority;
    fn set_send_buffer(&self, bytes: u64) -> Result<(), StreamError>;
    fn max_datagram_size(&self, context: u64) -> Option<usize>;
    fn path_datagram_size(&self, context: u64) -> Option<usize>;

    fn meter(&self) -> &Arc<Meter>;
    fn stats(&self) -> StreamStats;
    fn send_capacity(&self) -> u64;
    fn poll_send_capacity(
        &mut self,
        cx: &mut Context<'_>,
        min: u64,
    ) -> Poll<Result<u64, StreamError>>;
    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<Result<u64, StreamError>>;
    fn try_write(&mut self, buf: &[u8]) -> Result<usize, StreamError>;
    fn try_write_chunk(&mut self, chunk: &mut crate::Chunk) -> Result<usize, StreamError>;
}

impl<D: Driver> SendStreamApi<D> for SendStream<D> {
    fn id(&self) -> Option<StreamId> {
        self.conn.lock().core.peek_stream_id(self.key).map(StreamId)
    }

    fn pin_id(&self) -> Result<StreamId, StreamError> {
        self.command(core::SessionCore::stream_id).map(StreamId)
    }

    fn set_scheduler(&self, policy: Option<Scheduler>) -> Result<(), StreamError> {
        self.setters().scheduler(policy)
    }

    fn set_redundant(&self, on: Option<bool>) -> Result<(), StreamError> {
        self.setters().redundant(on)
    }

    fn scheduler(&self) -> Option<Scheduler> {
        stream_settings(&self.conn.0, self.key, &self.view).scheduler
    }

    fn redundant(&self) -> Option<bool> {
        stream_settings(&self.conn.0, self.key, &self.view).redundant
    }

    fn send_buffer(&self) -> usize {
        send_buffer_len(stream_settings(&self.conn.0, self.key, &self.view).send_buffer)
    }

    fn finish(&mut self) -> Result<(), StreamError> {
        self.command(core::SessionCore::finish)
    }

    fn reset(&mut self, code: VarInt) -> Result<(), StreamError> {
        self.command(|c, k| c.reset(k, code))
    }

    fn set_reliable_boundary(&mut self) -> Result<(), StreamError> {
        self.command(core::SessionCore::set_reliable_boundary)
    }

    fn set_priority(&self, priority: Priority) -> Result<(), StreamError> {
        self.setters().priority(priority)
    }

    fn priority(&self) -> Priority {
        stream_settings(&self.conn.0, self.key, &self.view).priority
    }

    fn set_send_buffer(&self, bytes: u64) -> Result<(), StreamError> {
        self.setters().send_buffer(bytes)
    }

    fn max_datagram_size(&self, context: u64) -> Option<usize> {
        stream_max_datagram_size(&self.conn.0, self.key, context)
    }

    fn path_datagram_size(&self, context: u64) -> Option<usize> {
        self.datagram_path(context).payload
    }

    fn meter(&self) -> &Arc<Meter> {
        self.view.meter(&self.conn.0, self.key)
    }

    fn stats(&self) -> StreamStats {
        stream_stats(&self.conn.0, self.key, &self.view)
    }

    fn send_capacity(&self) -> u64 {
        self.conn
            .lock()
            .core
            .send_capacity(self.key)
            .map_or(0, |c| c.capacity)
    }

    fn poll_send_capacity(
        &mut self,
        cx: &mut Context<'_>,
        min: u64,
    ) -> Poll<Result<u64, StreamError>> {
        self.with_slot(|s, slot| s.poll_capacity(cx.waker(), slot, min))
    }

    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<Result<u64, StreamError>> {
        self.with_slot(|s, slot| s.poll_room(cx.waker(), slot))
    }

    fn try_write(&mut self, buf: &[u8]) -> Result<usize, StreamError> {
        let mut st = self.conn.lock();
        let r = st.core.write(self.key, buf);
        st.core.end_write_wait(self.key, false);
        D::finish_write(&self.conn, st);
        r
    }

    fn try_write_chunk(&mut self, chunk: &mut crate::Chunk) -> Result<usize, StreamError> {
        let mut st = self.conn.lock();
        // Like `try_write`: whatever the outcome, the call ends with `finish_write`.
        let r = st.core.write_chunk_from(self.key, chunk);
        st.core.end_write_wait(self.key, false);
        D::finish_write(&self.conn, st);
        r
    }
}

/// The public methods of a driver's `SendStream` type: `$d` the driver,
/// `$carrier` its carrier type.
macro_rules! sendstream_api {
    ($d:ty, $carrier:ty) => {
        /// The stream's identifier, once it has one: a stream this
        /// endpoint opened gets it with its first frame (the first write,
        /// or [`pin_id`](Self::pin_id)), so that a stream cancelled before
        /// sends nothing. Reading it has no effect on the wire.
        pub fn id(&self) -> Option<crate::StreamId> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::id(self)
        }

        /// Assigns the stream's identifier now and returns it: before the
        /// first frame this pins the stream, whose opening frame (with its
        /// preamble) is sent as soon as flow control allows, ahead of any
        /// later stream's; a reset after it is seen by the peer. Before
        /// establishment the identifier is not known yet
        /// ([`StreamError::NotEstablished`](StreamError::NotEstablished)).
        pub fn pin_id(&self) -> Result<crate::StreamId, crate::StreamError> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::pin_id(self)
        }

        /// Sets the scheduling policy of this stream direction; `None` uses the
        /// session's.
        pub fn set_scheduler(
            &self,
            policy: Option<crate::sched::Scheduler>,
        ) -> Result<(), crate::StreamError> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::set_scheduler(self, policy)
        }

        /// Turns redundancy on (`Some(true)`) or off (`Some(false)`) for this
        /// stream direction: copies of its chunks on a second pipe of the
        /// tier, within the session's copy bound. `None`, as before the
        /// first call, has it follow the session's `redundancy` parameter.
        pub fn set_redundant(&self, on: Option<bool>) -> Result<(), crate::StreamError> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::set_redundant(self, on)
        }

        /// The scheduling policy set on this stream direction; `None`: the
        /// session's. Never fails and never waits: after the session closed
        /// it returns the value it held last.
        pub fn scheduler(&self) -> Option<crate::sched::Scheduler> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::scheduler(self)
        }

        /// The redundancy set on this stream direction; `None`: it follows
        /// the session's `redundancy` parameter. Never fails and never
        /// waits: after the session closed it returns the value it held last.
        pub fn redundant(&self) -> Option<bool> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::redundant(self)
        }

        /// The bound of the stream's written-but-unsent bytes in force: its
        /// own ([`set_send_buffer`](Self::set_send_buffer)) or the session's.
        /// Never fails and never waits: after the session closed it returns
        /// the value it held last.
        pub fn send_buffer(&self) -> usize {
            <Self as crate::driver::handle::SendStreamApi<$d>>::send_buffer(self)
        }

        /// Ends the stream cleanly: a FIN follows the data written. Its
        /// delivery, like every delivery zmux reports, ends at the peer's zmux
        /// endpoint, not its application.
        pub fn finish(&mut self) -> Result<(), crate::StreamError> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::finish(self)
        }

        /// Resets the stream with `code`. Data below the reliable boundary is
        /// still delivered (`RESET_STREAM_AT`).
        pub fn reset(&mut self, code: crate::VarInt) -> Result<(), crate::StreamError> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::reset(self, code)
        }

        /// Marks the data written so far as reliable: a later reset still
        /// delivers it.
        pub fn set_reliable_boundary(&mut self) -> Result<(), crate::StreamError> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::set_reliable_boundary(self)
        }

        /// Sets the local scheduling priority (RFC 9218 urgency and
        /// incremental): stricter urgency goes first. In a multipath session
        /// urgency 0 to 2 also sends a
        /// redundant copy of each chunk on a second pipe of the tier, within
        /// the session's copy bound (the `redundancy` setting);
        /// [`set_redundant`](Self::set_redundant) overrides
        /// it for this stream.
        pub fn set_priority(&self, priority: crate::Priority) -> Result<(), crate::StreamError> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::set_priority(self, priority)
        }

        /// The local scheduling priority: the last one set, or the peer's
        /// adjustment (PRIORITY TLV, `PRIORITY_UPDATE`) if that came later.
        /// Never fails and never waits: after the session closed it returns
        /// the value it held last.
        pub fn priority(&self) -> crate::Priority {
            <Self as crate::driver::handle::SendStreamApi<$d>>::priority(self)
        }

        /// Bounds the stream's written-but-unsent bytes.
        pub fn set_send_buffer(&self, bytes: u64) -> Result<(), crate::StreamError> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::set_send_buffer(self, bytes)
        }

        /// The largest payload of a datagram on this stream with Context ID
        /// `context`: the session's limit less the stream's Flow and
        /// Context ID; `None` without datagram flows. Until the stream has
        /// its ID ([`Self::id`]) the Flow counts at its largest encoding,
        /// 8 bytes.
        pub fn max_datagram_size(&self, context: u64) -> Option<usize> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::max_datagram_size(self, context)
        }

        /// The largest payload of a datagram on this stream with Context ID
        /// `context` that leaves as one datagram of the carrier instead of
        /// in a record (the session's `path_datagram_size` less the
        /// stream's Flow and Context ID), bounded by
        /// [`Self::max_datagram_size`]; `None` without datagram flows.
        pub fn path_datagram_size(&self, context: u64) -> Option<usize> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::path_datagram_size(self, context)
        }

        /// Sends a datagram on this stream (Flow = stream ID + 1). Never waits.
        pub fn try_send_datagram(
            &self,
            context: u64,
            data: ::bytes::Bytes,
        ) -> Result<(), crate::PacketError> {
            self.try_reserve_datagram(context, data.len())?
                .commit_bytes(data)
        }

        /// The application byte counters of the stream:
        /// `bytes_written` and `datagram_bytes_sent` are this sending part's.
        /// Read without a lock, from any thread; final once the part is
        /// terminal. A bidirectional stream's two handles share the meter.
        pub fn meter(&self) -> &::std::sync::Arc<crate::Meter> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::meter(self)
        }

        /// A snapshot of the stream's statistics (both parts of a
        /// bidirectional stream return the same one); once the session
        /// released the stream, its final values.
        pub fn stats(&self) -> crate::StreamStats {
            <Self as crate::driver::handle::SendStreamApi<$d>>::stats(self)
        }

        /// The send capacity: the bytes this part could
        /// transmit now, the smaller of its remaining stream credit and the
        /// session's remaining credit, minus what it holds unsent; 0 once the
        /// part ended. Never waits.
        pub fn send_capacity(&self) -> u64 {
            <Self as crate::driver::handle::SendStreamApi<$d>>::send_capacity(self)
        }

        /// Polls for send capacity (credit, not room: see
        /// [`poll_writable`](Self::poll_writable) for what a write takes) of
        /// at least `min` bytes, or of any while the
        /// part holds nothing unsent (so that a peer window smaller than `min`
        /// cannot stall the caller); `Ready` with the capacity, or at once
        /// with the error that ended the part: a reset or finish, the peer's
        /// `STOP_SENDING`, the session's end. `Pending` registers `cx`'s waker
        /// as the part's writer, as a write that waits does.
        pub fn poll_send_capacity(
            &mut self,
            cx: &mut ::std::task::Context<'_>,
            min: u64,
        ) -> ::std::task::Poll<Result<u64, crate::StreamError>> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::poll_send_capacity(self, cx, min)
        }

        /// Polls for room for a write: `Ready` with the bytes
        /// [`try_write`](Self::try_write) takes now (more than 0), or at once
        /// with the error that ended the part (a reset or finish, the
        /// peer's `STOP_SENDING`, the session's end). `Pending` registers
        /// `cx`'s waker as the part's writer, woken once the send buffers
        /// have room for it or the part ended, as a write that waits is.
        ///
        /// Room is what a write is admitted by; credit only paces what
        /// leaves the buffers, so room may be there while the
        /// [`send_capacity`](Self::send_capacity) is 0, and the other way
        /// round. With `try_write` it gives a fully cancel-safe write for
        /// bindings: poll for room (the poll consumes nothing and may be
        /// dropped at any point), then call `try_write` synchronously; on
        /// `Ok(0)` other streams took the shared room first, and the next
        /// poll waits for more.
        pub fn poll_writable(
            &mut self,
            cx: &mut ::std::task::Context<'_>,
        ) -> ::std::task::Poll<Result<u64, crate::StreamError>> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::poll_writable(self, cx)
        }

        /// Writes as much of `buf` as the send buffers take now, without
        /// waiting: the bytes taken, `Ok(0)` when they have no room (or
        /// `buf` is empty), or the error that ended the part. Never blocks
        /// and takes no waker: a write that finds no room only has the session
        /// record that the stream waits for room, and
        /// [`poll_writable`](Self::poll_writable) waits for it with a waker.
        pub fn try_write(&mut self, buf: &[u8]) -> Result<usize, crate::StreamError> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::try_write(self, buf)
        }

        /// The zero-copy form of [`try_write`](Self::try_write): takes as
        /// much of `chunk` as fits now without copying and advances it past
        /// the bytes taken; `Ok(0)` leaves it unchanged.
        pub fn try_write_chunk(
            &mut self,
            chunk: &mut crate::Chunk,
        ) -> Result<usize, crate::StreamError> {
            <Self as crate::driver::handle::SendStreamApi<$d>>::try_write_chunk(self, chunk)
        }
    };
}
pub(crate) use sendstream_api;

/// The `RecvStream` operations both drivers share: the public methods of each
/// driver's type (`recvstream_api!`) call them.
pub(crate) trait RecvStreamApi<D: Driver> {
    fn id(&self) -> Option<StreamId>;
    fn pin_id(&self) -> Result<StreamId, StreamError>;
    fn stop(&mut self, code: VarInt) -> Result<(), StreamError>;
    fn set_receive_window(&self, initial: u64, max: u64) -> Result<(), StreamError>;
    fn set_peer_priority(&self, priority: Priority) -> Result<(), StreamError>;
    fn receive_window(&self) -> (u64, u64);
    fn peer_priority(&self) -> Option<Priority>;
    fn reject(self) -> Result<(), StreamError>;
    fn preamble(&self) -> Preamble;
    fn is_replayable(&self) -> bool;
    fn preamble_priority(&self) -> Option<Priority>;
    fn meter(&self) -> &Arc<Meter>;
    fn stats(&self) -> StreamStats;
}

impl<D: Driver> RecvStreamApi<D> for RecvStream<D> {
    fn id(&self) -> Option<StreamId> {
        self.conn.lock().core.peek_stream_id(self.key).map(StreamId)
    }

    fn pin_id(&self) -> Result<StreamId, StreamError> {
        self.command(core::SessionCore::stream_id).map(StreamId)
    }

    fn stop(&mut self, code: VarInt) -> Result<(), StreamError> {
        self.command(|c, k| c.stop(k, code))
    }

    fn set_receive_window(&self, initial: u64, max: u64) -> Result<(), StreamError> {
        self.setters().receive_window(initial, max)
    }

    fn set_peer_priority(&self, priority: Priority) -> Result<(), StreamError> {
        self.setters().peer_priority(priority)
    }

    fn receive_window(&self) -> (u64, u64) {
        stream_settings(&self.conn.0, self.key, &self.view).receive_window
    }

    fn peer_priority(&self) -> Option<Priority> {
        stream_settings(&self.conn.0, self.key, &self.view).peer_priority
    }

    fn reject(self) -> Result<(), StreamError> {
        // Reject can release an unwritten sending part even while the
        // application still holds it.
        self.view.observe(&self.conn.0, self.key);
        self.command(core::SessionCore::reject)
    }

    fn preamble(&self) -> Preamble {
        self.conn.lock().core.preamble(self.key)
    }

    fn is_replayable(&self) -> bool {
        self.conn.lock().core.is_replayable(self.key)
    }

    fn preamble_priority(&self) -> Option<Priority> {
        self.conn.lock().core.preamble_priority(self.key)
    }

    fn meter(&self) -> &Arc<Meter> {
        self.view.meter(&self.conn.0, self.key)
    }

    fn stats(&self) -> StreamStats {
        stream_stats(&self.conn.0, self.key, &self.view)
    }
}

/// The public methods of a driver's `RecvStream` type: `$d` the driver,
/// `$carrier` its carrier type.
macro_rules! recvstream_api {
    ($d:ty, $carrier:ty) => {
        /// The stream's identifier, once it has one (see
        /// [`SendStream::id`](crate::SendStream#method.id)); a stream the
        /// peer opened always has one. No effect on the wire.
        pub fn id(&self) -> Option<crate::StreamId> {
            <Self as crate::driver::handle::RecvStreamApi<$d>>::id(self)
        }

        /// Assigns the identifier of a stream this endpoint opened now (see
        /// [`SendStream::pin_id`](crate::SendStream#method.pin_id)).
        pub fn pin_id(&self) -> Result<crate::StreamId, crate::StreamError> {
            <Self as crate::driver::handle::RecvStreamApi<$d>>::pin_id(self)
        }

        /// Stops reading: `STOP_SENDING` with `code`; unread data is discarded.
        pub fn stop(&mut self, code: crate::VarInt) -> Result<(), crate::StreamError> {
            <Self as crate::driver::handle::RecvStreamApi<$d>>::stop(self, code)
        }

        /// Sets the stream's receive window: `initial` is advertised at once
        /// when it is above the window in force, `max` caps auto-tuning, 0
        /// making the cap automatic whatever the session's configuration
        /// says. Credit
        /// already advertised is never withdrawn: an `initial` below the
        /// window in force changes only what `receive_window` reads back.
        ///
        /// # Errors
        ///
        /// [`StreamError::InvalidArgument`]: an `initial`
        /// of 0, an `initial` or `max` above the largest varint
        /// (2^62 - 1), or a nonzero `max` below `initial`; nothing changed.
        /// [`StreamError::ClosedLocally`]: the stream has
        /// no receiving part left.
        pub fn set_receive_window(&self, initial: u64, max: u64) -> Result<(), crate::StreamError> {
            <Self as crate::driver::handle::RecvStreamApi<$d>>::set_receive_window(
                self, initial, max,
            )
        }

        /// Asks the peer to schedule its sending part of this stream with
        /// `priority`.
        pub fn set_peer_priority(
            &self,
            priority: crate::Priority,
        ) -> Result<(), crate::StreamError> {
            <Self as crate::driver::handle::RecvStreamApi<$d>>::set_peer_priority(self, priority)
        }

        /// The stream's receive window settings, `(initial, max)`: the
        /// initial window as set (or copied from the session), never the
        /// window auto-tuning has grown it to (that is
        /// `StreamStats::recv_window`), and the cap as set, 0 when it is
        /// automatic. Never fails and never waits: after the session closed
        /// it returns the values it held last.
        pub fn receive_window(&self) -> (u64, u64) {
            <Self as crate::driver::handle::RecvStreamApi<$d>>::receive_window(self)
        }

        /// The priority last asked of the peer for its sending part of this
        /// stream ([`set_peer_priority`](Self::set_peer_priority) or the
        /// preamble's); `None`: none asked. Never fails and never waits:
        /// after the session closed it returns the value it held last.
        pub fn peer_priority(&self) -> Option<crate::Priority> {
            <Self as crate::driver::handle::RecvStreamApi<$d>>::peer_priority(self)
        }

        /// Declines the stream before reading it: `STOP_SENDING` and, on a
        /// sending part not written to, `RESET_STREAM`, both with
        /// `ZMUX_REJECTED`.
        pub fn reject(self) -> Result<(), crate::StreamError> {
            <Self as crate::driver::handle::RecvStreamApi<$d>>::reject(self)
        }

        /// The stream's preamble: the peer's for a stream it opened,
        /// which a relay passes on with
        /// [`Session::open_bi_with`](crate::Session#method.open_bi_with)-style opening; the one it was opened with
        /// for a local stream.
        pub fn preamble(&self) -> crate::Preamble {
            <Self as crate::driver::handle::RecvStreamApi<$d>>::preamble(self)
        }

        /// Whether this stream's opening arrived as carrier early data (TLS
        /// 1.3 early data, QUIC 0-RTT): an attacker may have replayed it,
        /// so act on its request only if doing it twice is harmless. It
        /// marks how the stream arrived and stays true for the stream's
        /// life, after the carrier's handshake completes too. Always false
        /// unless the server allowed carrier early data
        /// ([`crate::EarlyData::carrier_early_data`]).
        pub fn is_replayable(&self) -> bool {
            <Self as crate::driver::handle::RecvStreamApi<$d>>::is_replayable(self)
        }

        /// The priority the peer requested for this stream in its opening
        /// preamble (its PRIORITY TLV), `None` when it sent none: the
        /// opening value only, not a later `PRIORITY_UPDATE`.
        pub fn preamble_priority(&self) -> Option<crate::Priority> {
            <Self as crate::driver::handle::RecvStreamApi<$d>>::preamble_priority(self)
        }

        /// The application byte counters of the stream:
        /// `bytes_read` and `datagram_bytes_received` are this receiving
        /// part's. Read without a lock, from any thread; final once the part
        /// is terminal. A bidirectional stream's two handles share the meter.
        pub fn meter(&self) -> &::std::sync::Arc<crate::Meter> {
            <Self as crate::driver::handle::RecvStreamApi<$d>>::meter(self)
        }

        /// A snapshot of the stream's statistics (both parts of a
        /// bidirectional stream return the same one); once the session
        /// released the stream, its final values.
        pub fn stats(&self) -> crate::StreamStats {
            <Self as crate::driver::handle::RecvStreamApi<$d>>::stats(self)
        }
    };
}
pub(crate) use recvstream_api;

/// Shows no state: it may hold keys or locks.
impl std::fmt::Debug for CarrierInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CarrierInfo").finish_non_exhaustive()
    }
}

/// Shows no state: it may hold keys or locks.
impl<X> std::fmt::Debug for AfterUnlock<X> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AfterUnlock").finish_non_exhaustive()
    }
}

/// Shows no state: it may hold keys or locks.
impl<D: Driver> std::fmt::Debug for State<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State").finish_non_exhaustive()
    }
}

/// Shows no state: it may hold keys or locks.
impl<D: Driver> std::fmt::Debug for Shared<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

/// Shows no state: it may hold keys or locks.
impl<D: Driver> std::fmt::Debug for WeakSession<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WeakSession").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod record_limit_tests {
    use super::{
        SEALED_MAX_RECORD, check_pipe_record_limit, checked_max_record, sealed_max_record,
    };

    #[test]
    fn the_record_limit_rule() {
        assert_eq!(checked_max_record(None, 0), Ok(None));
        assert_eq!(checked_max_record(Some(9000), 0), Ok(Some(9000)));
        assert_eq!(checked_max_record(None, 8192), Ok(Some(8192)));
        assert_eq!(checked_max_record(None, 65535), Ok(Some(65535)));
        assert_eq!(checked_max_record(None, 1 << 20), Ok(Some(1 << 20)));
        assert_eq!(checked_max_record(None, usize::MAX), Ok(Some(usize::MAX)));
        assert_eq!(checked_max_record(Some(9000), 12000), Ok(Some(9000)));
        assert_eq!(checked_max_record(Some(12000), 9000), Ok(Some(9000)));
        for bad in [1, 512, 4096, 8191] {
            assert!(checked_max_record(None, bad).is_err(), "{bad}");
        }
        assert_eq!(sealed_max_record(None, 18), SEALED_MAX_RECORD);
        assert_eq!(sealed_max_record(Some(65535), 16), SEALED_MAX_RECORD);
        assert_eq!(sealed_max_record(Some(usize::MAX), 16), SEALED_MAX_RECORD);
        assert_eq!(sealed_max_record(Some(9000), 18), 8982);
        // The limit after a transform's overhead is what the floor holds.
        assert!(check_pipe_record_limit(None).is_ok());
        assert!(check_pipe_record_limit(Some(8192)).is_ok());
        assert!(check_pipe_record_limit(Some(8191)).is_err());
        assert!(check_pipe_record_limit(Some(sealed_max_record(Some(8192), 18))).is_err());
        assert!(check_pipe_record_limit(Some(sealed_max_record(Some(8210), 18))).is_ok());
    }
}

#[cfg(all(
    test,
    zmux_dev_checkout,
    feature = "tokio",
    feature = "test-hooks",
    not(shuttle)
))]
mod write_admission;
