//! A listener for the std driver: the steps of the tokio one, on the caller's thread. New
//! sessions are accepted and Joins verified over the same `ListenerCore` and session
//! operations, and carriers pass the same admission ([`entry`]). Split carriers and
//! lanes are tokio's.
//!
//! What both listeners decide is decided once: the first record's classification, the
//! slots, stalls and evictions, and whether a new session is admitted
//! (`ListenerCore`); a join's every outcome (`JoinAccept`); a later decision's end
//! (`hooks::settle_by`/`settle_blocking` with the listener's stop). What is written
//! here a second time is how each step waits and does its I/O: a parked thread with a
//! watchdog over a blocking carrier here, futures over an async one there. Sharing that
//! too would mean one listener over both I/O models, the blocking one emulated with
//! futures or the other way round, at the cost of a thread or a task per carrier.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use super::blocking::{
    Blocking, Closer, HandshakeWait, PipeIo, Session, Watchdog, run, spawn_pipe, wait_in_domain,
};
use super::bootstrap::{CarrierSetup, Queued, SetupHost, SetupListener};
use super::handle::{self, Driver, Shared};
use super::setup::{
    AdmissionCounts, AdmissionVariants, Authority, CommitError, ListenerLock, Setup, SlotTable,
    Transfer,
};
use crate::proto::VarInt;
use crate::proto::exporter::CarrierExporter;
use crate::proto::listener::{
    CarrierId, CarrierIdentity, Classified, Entered, HandleError, ListenerConfig, ListenerCore,
    ListenerLimits, ListenerStats, RejectAction, RejectError, RejectInfo, Slot,
};
use crate::proto::record::Framing;
use crate::proto::session::{CarrierError, CarrierPayment, Config};
use crate::proto::setup::{Close, Ending, SetupClock};
use crate::shaping::EstablishReceipts;

mod entry;
pub use entry::{Entry, Fallback, Takeover};

/// Where a carrier comes from.
#[derive(Debug, Clone, Copy, Default)]
pub struct PipeHint {
    /// The carrier's source, for its share of the slots and the transform.
    pub source: Option<SocketAddr>,
}

type TransformFn = dyn Fn(PipeIo, &PipeHint) -> io::Result<PipeIo> + Send + Sync;

/// A listener's inbound transform: what every carrier passes through before its first
/// record is read, under the setup deadline in force, enforced by the carrier's closer. A
/// `RejectError` goes to `on_reject`. Cheap to clone.
#[derive(Clone)]
pub struct InboundTransform(Arc<TransformFn>);

impl InboundTransform {
    /// The transform `f`.
    pub fn new(
        f: impl Fn(PipeIo, &PipeHint) -> io::Result<PipeIo> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(f))
    }
}

impl std::fmt::Debug for InboundTransform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InboundTransform(..)")
    }
}

/// What a blocking [`Listener`] runs on its carriers beside its configuration.
#[derive(Debug, Clone, Default)]
pub struct ListenerHooks {
    /// What every carrier passes through before its first record is read.
    pub inbound_transform: Option<InboundTransform>,
    /// Given the carriers the admission hands back
    /// ([`AdmissionVerdict::Fallback`](crate::AdmissionVerdict::Fallback),
    /// [`AdmissionVerdict::Takeover`](crate::AdmissionVerdict::Takeover)); without one
    /// they are stalled.
    pub fallback: Option<Fallback>,
}

impl ListenerHooks {
    /// With an inbound transform.
    #[must_use]
    pub fn with_inbound_transform(mut self, transform: InboundTransform) -> Self {
        self.inbound_transform = Some(transform);
        self
    }

    /// With a fallback.
    #[must_use]
    pub fn with_fallback(mut self, fallback: Fallback) -> Self {
        self.fallback = Some(fallback);
        self
    }
}

impl From<InboundTransform> for ListenerHooks {
    fn from(transform: InboundTransform) -> Self {
        Self::default().with_inbound_transform(transform)
    }
}

#[derive(Default)]
struct Counts {
    common: super::setup::ListenerCounts,
    admission: AdmissionCounts,
}

struct State {
    core: ListenerCore,
    live: super::setup::Sessions<Blocking>,
    accept: VecDeque<Queued<Session>>,
    /// The closers of the carriers being set up: eviction and `close` end their calls.
    carriers: HashMap<CarrierId, Arc<Closer>>,
    /// The carriers that hold a slot, to end the one a new carrier displaces.
    places: HashMap<Slot, CarrierId>,
    closed: bool,
    /// The addresses `serve` accepts on, which `close` connects to so that
    /// a blocked accept returns.
    serving: Vec<SocketAddr>,
    /// The waits of carriers in setup on a host decision, a session's keys
    /// or a delay ([`Stopped`]), by key: woken by `close` and by their
    /// carrier's eviction; each leaves when it ends.
    stop_wakers: Vec<(u64, Option<CarrierId>, std::task::Waker)>,
    /// The key of the next [`Stopped`].
    stop_key: u64,
}

type Carrier = Setup<Authority<Inner>, PipeIo>;
/// The session a Join names, when it was found.
type Target = Option<Arc<Shared<Blocking>>>;

struct Inner {
    config: Arc<Config>,
    transform: Option<InboundTransform>,
    admission: Option<crate::Admission>,
    fallback: Option<Fallback>,
    trusted: crate::TrustedProxies,
    /// Draws the admission's stall duration of a source.
    stall_key: crate::util::HmacSha256,
    /// What the setups of its carriers share.
    host: Arc<SetupHost>,
    /// The longest stall of a refused Establish, drawn.
    stall_max: Duration,
    st: Mutex<State>,
    /// The sessions by Locator.
    locators: Arc<handle::LocatorTable<Shared<Blocking>>>,
    /// Wakes `accept` callers: a session queued, the listener closed.
    accepted: Condvar,
    counts: Counts,
    /// The live threads that write on carriers being classified.
    writers: Arc<std::sync::atomic::AtomicUsize>,
    /// The memory budget and suspended limit the sessions keep up to date
    /// (`super::account`), shared with the tokio listener's semantics.
    account: Arc<super::account::Account<Shared<Blocking>>>,
    /// The carriers whose first record was read, for
    /// [`Listener::wait_first_records`].
    #[cfg(feature = "test-hooks")]
    first_records: (Mutex<usize>, Condvar),
}

impl Inner {
    fn lock(&self) -> ListenerLock<'_, State> {
        self.st
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .into()
    }

    /// Ready once the listener closes or the carrier `id` (if any) is no
    /// longer in setup (evicted): what ends a carrier's waits, as on the
    /// tokio listener.
    fn stopped(&self, id: Option<CarrierId>) -> Stopped<'_> {
        Stopped {
            inner: self,
            id,
            key: None,
        }
    }
}

impl SetupListener for Inner {
    fn now(&self) -> Instant {
        self.config.runtime.clock_domain.now_with(Blocking::now)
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
        let c = &self.counts.common;
        match why {
            HandleError::InvalidConfig(_) | HandleError::Rejected | HandleError::HostRefused(_) => {
                &c.rejected
            }
            HandleError::Refused => &c.refused,
            HandleError::TimedOut => &c.timed_out,
            HandleError::SetupFailed | HandleError::Fallback(_) => &c.setup_failures,
            HandleError::NotAdmitted => return,
        }
        .fetch_add(1, Relaxed);
    }
}

/// [`Inner::stopped`].
struct Stopped<'a> {
    inner: &'a Inner,
    id: Option<CarrierId>,
    /// Its entry in `stop_wakers` while registered.
    key: Option<u64>,
}

impl Future for Stopped<'_> {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        let this = self.get_mut();
        let mut st = this.inner.lock();
        let gone = this.id.is_some_and(|id| !st.carriers.contains_key(&id));
        if st.closed || gone {
            if let Some(k) = this.key.take() {
                st.stop_wakers.retain(|e| e.0 != k);
            }
            return std::task::Poll::Ready(());
        }
        let found = this
            .key
            .and_then(|k| st.stop_wakers.iter_mut().find(|e| e.0 == k));
        if let Some(e) = found {
            e.2.clone_from(cx.waker());
        } else {
            let k = st.stop_key;
            st.stop_key += 1;
            st.stop_wakers.push((k, this.id, cx.waker().clone()));
            this.key = Some(k);
        }
        std::task::Poll::Pending
    }
}

impl Drop for Stopped<'_> {
    fn drop(&mut self) {
        if let Some(k) = self.key.take() {
            self.inner.lock().stop_wakers.retain(|e| e.0 != k);
        }
    }
}

/// Wakes the waits [`Inner::stopped`] of carrier `id`, or all of them; they
/// stay registered until they end.
fn wake_stopped(st: &State, id: Option<CarrierId>, wakes: &mut super::wake::WakeList) {
    for e in &st.stop_wakers {
        if id.is_none() || e.1 == id {
            wakes.push(e.2.clone());
        }
    }
}

/// A listener for blocking sessions: hand it carriers with [`Listener::handle_pipe`], or a
/// socket with [`Listener::serve`], and take sessions with [`Listener::accept`]. Cheap to
/// clone. A carrier needs a closer for the timeouts to end a blocked call: `PipeIo::from_tcp`
/// has one, others take [`PipeIo::with_closer`]; one without is not taken
/// ([`HandleError::SetupFailed`]). The admission of its [`ListenerConfig`] decides as on the
/// tokio listener; the fallback and the inbound transform are blocking ones
/// ([`ListenerHooks`]).
#[derive(Clone)]
pub struct Listener {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listener").finish_non_exhaustive()
    }
}

impl SlotTable for Inner {
    fn deregister(&self, id: CarrierId) {
        let closer = {
            let mut st = self.lock();
            st.core.done(id);
            st.carriers.remove(&id)
        };
        drop(closer);
    }

    fn release(&self, slot: Slot) {
        let mut st = self.lock();
        st.core.release(slot);
        st.places.remove(&slot);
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
            || id.is_some_and(|id| !st.carriers.contains_key(&id));
        let removed = super::setup::check_handoff(st.closed, evicted, remove, id, willing)?
            .and_then(|id| {
                st.core.done(id);
                st.carriers.remove(&id)
            });
        drop(st);
        drop(removed);
        Ok(())
    }
}

type Pending = super::setup::Registration<Inner>;

impl Listener {
    /// A listener of sessions of `config`. The fallback and the inbound transform are
    /// those of `hooks`; the ones of `limits` are futures of the tokio driver's listener
    /// and must be unset.
    ///
    /// # Errors
    ///
    /// [`ConnectError::InvalidConfig`](crate::ConnectError::InvalidConfig) when one of
    /// them is set (it would silently not run), `config` is not valid, or
    /// `limits.instance_id` is too long.
    pub fn new(
        config: impl Into<Arc<Config>>,
        limits: ListenerConfig,
        hooks: ListenerHooks,
    ) -> Result<Self, crate::ConnectError> {
        let stall_max = limits
            .admission
            .as_ref()
            .map_or_else(crate::proto::admission::draw_stall_max, |a| {
                a.stall_interval().1
            });
        Self::with_stall_max(config, limits, hooks, stall_max)
    }

    /// [`Listener::new`] with the longest stall of a refused Establish.
    fn with_stall_max(
        config: impl Into<Arc<Config>>,
        limits: ListenerConfig,
        hooks: ListenerHooks,
        stall_max: Duration,
    ) -> Result<Self, crate::ConnectError> {
        use crate::ConnectError::InvalidConfig;
        #[cfg(feature = "tokio")]
        if limits.inbound_transform.is_some() || limits.fallback.is_some() {
            return Err(InvalidConfig(crate::InvalidConfig::new(
                "ListenerConfig::inbound_transform",
                "the std driver's listener takes its transform and fallback as ListenerHooks",
            )));
        }
        limits.validate().map_err(InvalidConfig)?;
        let config = config.into();
        config.check_inbound().map_err(InvalidConfig)?;
        let account = super::account::Account::new(limits.limits, limits.memory_budget.clone());
        let locators: Arc<handle::LocatorTable<Shared<Blocking>>> = Arc::default();
        let host = Arc::new(SetupHost::new(
            config.clone(),
            &limits,
            account.ledger.clone(),
            locators.pending.clone(),
        ));
        let mut stall_key = [0u8; 32];
        for c in stall_key.as_chunks_mut::<8>().0 {
            *c = crate::util::random_u64().to_le_bytes();
        }
        let inner = Arc::new(Inner {
            locators,
            config,
            transform: hooks.inbound_transform,
            admission: limits.admission.clone(),
            fallback: hooks.fallback,
            trusted: limits.trusted_proxies.clone(),
            stall_key: crate::util::HmacSha256::new(&stall_key),
            host,
            stall_max,
            st: Mutex::new(State {
                core: ListenerCore::new(limits),
                live: super::setup::Sessions::default(),
                accept: VecDeque::new(),
                carriers: HashMap::new(),
                places: HashMap::new(),
                stop_wakers: Vec::new(),
                stop_key: 0,
                closed: false,
                serving: Vec::new(),
            }),
            accepted: Condvar::new(),
            counts: Counts::default(),
            writers: Arc::default(),
            account,
            #[cfg(feature = "test-hooks")]
            first_records: Default::default(),
        });
        let weak = Arc::downgrade(&inner);
        inner.account.bind_max_suspended(Box::new(move || {
            let i = weak.upgrade()?;
            let max = i.lock().core.config().limits.max_suspended;
            Some(max)
        }));
        Ok(Self { inner })
    }

    /// Takes a carrier: returns once it started a session or joined one, or was not used.
    /// The session's threads then own it.
    ///
    /// # Errors
    ///
    /// The [`HandleError`] that says why the carrier was not used; the carrier
    /// is closed.
    pub fn handle_pipe(&self, pipe: PipeIo, hint: PipeHint) -> Result<(), HandleError> {
        self.take(pipe, hint, None)
    }

    /// [`Self::handle_pipe`] with the carrier's outer handshake, if it is still to run.
    fn take(
        &self,
        pipe: PipeIo,
        hint: PipeHint,
        outer: Option<entry::Outer<'_>>,
    ) -> Result<(), HandleError> {
        let incoming = Setup::new(Authority::listener(&self.inner), pipe);
        let mut carrier = None;
        let r = self.handle(incoming, hint, outer, &mut carrier);
        match (&carrier, &r) {
            (Some(carrier), r) => carrier.conclude(r),
            (None, Err(e)) => SetupListener::count(&*self.inner, e),
            (None, Ok(())) => {}
        }
        r
    }

    /// `set_up` is the carrier's setup once it has one.
    fn handle(
        &self,
        mut incoming: Carrier,
        mut hint: PipeHint,
        outer: Option<entry::Outer<'_>>,
        set_up: &mut Option<CarrierSetup>,
    ) -> Result<(), HandleError> {
        let (held, pipe) = incoming.parts();
        let inner = &*self.inner;
        // A session cannot start on a thread that drives sessions (a tokio
        // runtime's, `spawn_blocking` included): a setup failure, before
        // anything is read, not a rejection of the peer.
        if super::context::on_driver_thread() {
            return Err(HandleError::SetupFailed);
        }
        // Without a closer no deadline could end a blocked read: a silent
        // carrier would hold its slot and thread for good. It is not taken.
        let Some(closer) = pipe.shared_closer() else {
            return Err(HandleError::SetupFailed);
        };
        let interrupt = super::setup::Interrupt::new(closer);
        let closer = interrupt.closer();
        // Its slot first, before anything is read: none, and it is closed at once.
        let mut displaced = None;
        let mut wakes = super::wake::WakeList::default();
        let arrived = SetupListener::now(inner);
        let id = held.reserve(&self.inner, || {
            let mut st = inner.lock();
            let key = hint
                .source
                .map_or(0, |a| st.core.config().limits.source_key(a.ip()));
            if st.closed {
                return Err(HandleError::Refused);
            }
            let slot = match inner.counts.common.enter(&mut st.core, key) {
                Entered::Taken { slot, evicted } => {
                    // Out of setup now: its waits end, and its calls once
                    // the lock is released.
                    if let Some(gone) = evicted.and_then(|old| st.places.remove(&old)) {
                        displaced = st.carriers.remove(&gone);
                        wake_stopped(&st, Some(gone), &mut wakes);
                    }
                    slot
                }
                Entered::Full => return Err(HandleError::Refused),
            };
            let id = st.core.open(None, pipe.handshake_framing());
            st.carriers.insert(id, closer.clone());
            st.places.insert(slot, id);
            Ok((slot, id))
        })?;
        drop(wakes);
        if let Some(close) = displaced {
            close(Shutdown::Both);
        }
        let attachment = pipe.attachment.get_or_insert_default().clone();
        held.bind(&attachment);
        held.register(id);
        let pending = Arc::new(Pending {
            table: self.inner.clone(),
            id,
        });
        let times = SetupClock::new(arrived, &self.limits());
        // Otherwise the first record is next once those are over.
        let staged = outer.is_some() || inner.admission.is_some();
        if !staged {
            times.begin_first(arrived);
        }
        let identity = CarrierIdentity {
            info: hint.source.map_or_else(crate::CarrierInfo::new, |source| {
                crate::CarrierInfo::new()
                    .with_source(source)
                    .with_peer(source)
            }),
            entry: pipe.admitted_value().cloned(),
            ..CarrierIdentity::default()
        };
        let carrier = CarrierSetup::new(self.inner.clone(), times, identity);
        *set_up = Some(carrier.clone());
        // Without its watchdog a silent carrier would hold its slot and
        // thread for good: it is not taken.
        let alarm = Alarm::start(&self.inner, &carrier, &closer, pipe)?;
        let listed = inner
            .lock()
            .carriers
            .get_mut(&id)
            .map(|stop| *stop = alarm.stop());
        if listed.is_none() {
            // The listener closed meanwhile.
            return alarm.finish(pipe, Ending::stopped());
        }
        let mut bound_prefix = None;
        if staged {
            let mut served = false;
            let passed = incoming.prepare_blocking(|held, pipe| {
                let owners = (&carrier, &alarm, &interrupt);
                let mut entry = Entry::new((&self.inner, &pending), owners, held, hint);
                let passed = entry.run(pipe, outer);
                passed.map_err(|stopped| match stopped {
                    entry::Stopped::Served => {
                        served = true;
                        HandleError::NotAdmitted
                    }
                    entry::Stopped::Failed(HandleError::NotAdmitted) if entry.gave_way() => {
                        HandleError::Refused
                    }
                    entry::Stopped::Failed(why) => why,
                })
            });
            incoming = match passed {
                Ok(passed) => passed.map(|(mut pipe, passed)| {
                    hint.source = passed.source;
                    bound_prefix = passed.bound_prefix;
                    pipe.attachment = Some(attachment.clone());
                    pipe
                }),
                Err(_) if served => return Ok(()),
                Err(why) => return Err(why),
            };
            let (_, pipe) = incoming.parts();
            inner.lock().core.set_framing(id, pipe.handshake_framing());
        }
        if let Some(t) = &inner.transform {
            let (_, pipe) = incoming.parts();
            pipe.setup = Some(carrier.clone());
            let adopt = |mut pipe: PipeIo| {
                interrupt.replace(pipe.shared_closer().ok_or(HandleError::SetupFailed)?)?;
                alarm.follow(&pipe);
                pipe.attachment = Some(attachment.clone());
                Ok(pipe)
            };
            incoming = incoming.prepare_blocking(|held, pipe| {
                self.transform(t, (pipe, &pending), hint, (&carrier, &alarm), held, adopt)
            })?;
            let (_, pipe) = incoming.parts();
            inner.lock().core.set_framing(id, pipe.handshake_framing());
        }
        let (held, pipe) = incoming.parts();
        pipe.bound_prefix = bound_prefix;
        if let Some(exporter) = pipe.exporter_ref().filter(|e| !e.is_resolved()) {
            let stop = async {
                let _ = super::hooks::first(inner.stopped(Some(id)), alarm.watchdog.ended()).await;
            };
            if run(super::hooks::first(stop, exporter.resolve()), None)
                .flatten()
                .is_none()
                && alarm.check().is_ok()
            {
                held.stop()?;
                carrier.decide(Ending::stopped());
            }
        }
        if let Err(ending) = alarm.check() {
            return alarm.finish(pipe, ending);
        }
        let first = match self.classify(id, pipe, &carrier, &alarm) {
            Ok(classified) => classified,
            Err(ending) => return alarm.finish(pipe, ending),
        };
        match first {
            (Classified::NewSession { first }, _) => self.start_session(
                incoming.map(|pipe| pipe.with_prefix(first)),
                &carrier,
                &alarm,
                id,
            ),
            (Classified::Join { locator, hello }, target) => {
                let payment = carrier.hand_off(std::mem::take(&mut pipe.establish_receipts))?;
                let named = (locator.as_slice(), target, hello.as_slice(), payment);
                self.join(incoming, named, hint, &pending, alarm)
            }
            (Classified::BadHello { reason }, _) => {
                alarm.watchdog.disarm();
                self.reject_setup(
                    incoming,
                    &RejectInfo::new(Some(2), None, reason, hint.source),
                    &pending,
                )
            }
            _ if carrier.has_offer() => {
                let (_, pipe) = incoming.parts();
                alarm.finish(pipe, Ending::Closed(Close::NO_ERROR, HandleError::Rejected))
            }
            _ => {
                alarm.watchdog.disarm();
                self.reject_setup(
                    incoming,
                    &RejectInfo::new(None, None, "malformed", hint.source),
                    &pending,
                )
            }
        }
    }

    /// Reads the first record and says what the carrier is, the parameters
    /// of the session it would start offered meanwhile; a Join with the
    /// session it names.
    fn classify(
        &self,
        id: CarrierId,
        pipe: &mut PipeIo,
        carrier: &CarrierSetup,
        alarm: &Alarm,
    ) -> Result<(Classified, Target), Ending> {
        let inner = &*self.inner;
        // A transform authenticated the client of this carrier: the session
        // is known before its first record.
        let authenticated = carrier.is_authenticated();
        if authenticated {
            self.select(carrier, pipe, alarm)?;
            carrier.clock.await_first();
        }
        let mut units = Vec::new();
        if !carrier.has_offer() && pipe.has_reader() && pipe.has_writer() && !pipe.is_split() {
            units = carrier
                .offer(pipe.bootstrap_pipe(), None)
                .map_err(Ending::Silent)?
                .unwrap_or_default();
        }
        // A carrier with parameters on it has a thread that writes while the
        // record is read: a peer that does not read before it is answered
        // never holds the classification up, and one that writes nothing
        // still gets the close.
        let voice = if carrier.has_offer() {
            let framing = pipe.handshake_framing();
            match Voice::spawn(
                pipe.take_writer(),
                units,
                (carrier, framing, pipe.establish_receipts.clone()),
                (&self.inner, id, &alarm.closer),
            ) {
                Ok(voice) => Some(voice),
                Err(writer) => {
                    pipe.put_writer(writer);
                    carrier.withdraw();
                    None
                }
            }
        } else {
            None
        };
        alarm.speaks(voice.as_ref().map(|v| v.end.clone()));
        let classified = Self::first_record(inner, id, pipe, carrier);
        #[cfg(feature = "test-hooks")]
        {
            let (n, read) = &inner.first_records;
            *n.lock().unwrap_or_else(PoisonError::into_inner) += 1;
            read.notify_all();
        }
        let classified = alarm.check().map(|()| classified);
        let mut target = None;
        if let Ok(Classified::Join { locator, .. }) = &classified {
            let live = inner.lock().live.clone();
            target = super::bootstrap::join_target(
                &carrier.clock,
                (&inner.locators, &live, &inner.config),
                locator,
            );
        }
        if let Some(voice) = voice {
            // The parameters are out, or the deadline in force ended them.
            voice.end.written();
            alarm.speaks(None);
            let closing = voice.end.settle(false);
            if closing {
                // What the peer sends is read to its end or the linger bound
                // before the carrier is dropped: a socket closed with input
                // pending resets the connection, and the reset discards the
                // close at the peer.
                linger(pipe);
            }
            pipe.put_writer(voice.join());
        }
        alarm.check()?;
        let classified = classified?;
        if carrier.torn() {
            return Err(Ending::Silent(HandleError::SetupFailed));
        }
        if authenticated && !matches!(classified, Classified::NewSession { .. }) {
            // An authenticated client starts a session, nothing else.
            return Err(Ending::Refused(Close::PROTOCOL, HandleError::Rejected));
        }
        Ok((classified, target))
    }

    /// Selects the configuration of the new session on the carrier, once.
    fn select(&self, carrier: &CarrierSetup, pipe: &PipeIo, alarm: &Alarm) -> Result<(), Ending> {
        let Some((hook, request)) = carrier.identify(pipe.admitted_value().cloned())? else {
            return carrier.select(Some(Ok(None)));
        };
        let answer = super::hooks::settle_blocking(
            hook.ask(&request),
            &self.inner.config.runtime.clock_domain,
            carrier.clock.deadline(),
            self.inner.stopped(None),
        );
        alarm.check()?;
        carrier.select(answer.ok_or_else(Ending::stopped)?)
    }

    fn reject_setup(
        &self,
        setup: Carrier,
        info: &RejectInfo,
        pending: &Arc<Pending>,
    ) -> Result<(), HandleError> {
        let refused = SetupListener::now(&*self.inner);
        setup.prepare_blocking(|held, pipe| {
            self.reject_action((info, refused), pending, held, Some(pipe));
            Ok(())
        })?;
        Err(HandleError::Rejected)
    }

    /// Applies the inbound transform, under the deadline in force. An error
    /// ended the setup.
    fn transform(
        &self,
        t: &InboundTransform,
        (pipe, pending): (PipeIo, &Arc<Pending>),
        hint: PipeHint,
        (carrier, alarm): (&CarrierSetup, &Alarm),
        held: &mut Authority<Inner>,
        adopt: impl Fn(PipeIo) -> Result<PipeIo, HandleError>,
    ) -> Result<PipeIo, HandleError> {
        let kind = (pipe.has_reader(), pipe.has_writer(), pipe.is_split());
        let before = pipe.bootstrap_pipe();
        let transformed = crate::proto::decision::host(|| t.0(pipe, &hint));
        let ended = |ending| match carrier.finish(ending, None).result {
            Err(e) => e,
            Ok(()) => HandleError::SetupFailed,
        };
        let silent = |why| ended(Ending::Silent(why));
        let error = match transformed {
            None => {
                held.host_failed()?;
                return Err(silent(HandleError::SetupFailed));
            }
            Some(Ok(io)) => {
                let same = kind == (io.has_reader(), io.has_writer(), io.is_split());
                if !same || !carrier.check(&before, &io.bootstrap_pipe()) {
                    return Err(silent(HandleError::SetupFailed));
                }
                let mut io = adopt(io).map_err(silent)?;
                return match alarm.check() {
                    Ok(()) => Ok(io),
                    Err(ending) => Err(alarm.close(&mut io, ending)),
                };
            }
            Some(Err(error)) => error,
        };
        let refused = carrier.now();
        // The carrier handed back stays open while it is stalled or closed.
        let inner = error.get_ref();
        let (refusal, back) =
            match inner.and_then(|e| e.downcast_ref::<crate::proto::listener::Refused<PipeIo>>()) {
                Some(r) => (Some(&r.error), r.take_carrier().map(adopt).transpose()),
                None => (
                    inner.and_then(|e| e.downcast_ref::<RejectError>()),
                    Ok(None),
                ),
            };
        let back = back.map_err(silent)?;
        if let Err(ending) = alarm.check() {
            return Err(match back {
                Some(mut back) => alarm.close(&mut back, ending),
                None => ended(ending),
            });
        }
        let Some(refusal) = refusal else {
            return Err(silent(HandleError::SetupFailed));
        };
        let info = RejectInfo::from_error(refusal.clone(), hint.source);
        match (carrier.refused(), back) {
            (ending, Some(mut back)) if ending.closes() => {
                // Told by a close already; the policy only learns of it.
                self.reject_response(&info, pending.id);
                Err(alarm.close(&mut back, ending))
            }
            (ending, back) => {
                alarm.watchdog.disarm();
                let error = ended(ending);
                self.reject_action((&info, refused), pending, held, back);
                Err(error)
            }
        }
    }

    /// What the reject policy says of `info`.
    fn reject_response(&self, info: &RejectInfo, id: CarrierId) -> RejectAction {
        let clock = &self.inner.config.runtime.clock_domain;
        let (policy, handshake) = {
            let st = self.inner.lock();
            let config = st.core.config();
            (config.on_reject.clone(), config.limits.handshake_timeout)
        };
        let Some(f) = policy else {
            return RejectAction::default_for(info);
        };
        let now = SetupListener::now(&*self.inner);
        let deadline = handshake.and_then(|t| now.checked_add(t));
        super::hooks::settle_blocking(f.ask(info), clock, deadline, self.inner.stopped(Some(id)))
            .flatten()
            .unwrap_or_else(|| {
                if let Some(l) = &self.inner.host.logger {
                    l.log(
                        crate::LogLevel::Error,
                        "zmux: on_reject panicked or missed the handshake deadline; the carrier is closed",
                    );
                }
                RejectAction::Close
            })
    }

    /// The reject policy for `info`, refused at `refused`: closed, or stalled without a
    /// byte until [`super::setup::stall_end`], the listener closes or a new carrier
    /// displaces it, keeping its slot.
    fn reject_action(
        &self,
        (info, refused): (&RejectInfo, Instant),
        pending: &Arc<Pending>,
        held: &mut Authority<Inner>,
        pipe: Option<PipeIo>,
    ) {
        let id = pending.id;
        let clock = &self.inner.config.runtime.clock_domain;
        let until = super::setup::stall_end(
            refused,
            info,
            self.inner.config.timeouts.join_timeout,
            self.limits().handshake_timeout,
            self.inner.stall_max,
        );
        let action = self.reject_response(info, id);
        if action == RejectAction::Stall {
            let Some(slot) = held.slot() else {
                return;
            };
            let mut st = self.inner.lock();
            if st.closed || !st.core.stall(slot) {
                return;
            }
            drop(st);
            if held.stall().is_err() {
                return;
            }
            let Some(stall) = held.stalled(pipe) else {
                return;
            };
            let pending = pending.clone();
            let clock = clock.clone();
            thread::spawn(move || {
                stall.wait(|_| {
                    let _ = wait_in_domain(&clock, until, pending.table.stopped(Some(id)));
                });
                drop(pending);
            });
        }
    }

    fn first_record(
        inner: &Inner,
        id: CarrierId,
        pipe: &mut PipeIo,
        carrier: &CarrierSetup,
    ) -> Classified {
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match pipe.read_handshake(&mut buf) {
                Ok(n) if n > 0 => {}
                _ => return Classified::Reject,
            }
            let now = inner.config.runtime.clock_domain.now_with(Blocking::now);
            let mut st = inner.lock();
            let r = carrier.classify(&mut st.core, id, pipe.handshake_framing(), &buf, now);
            if r != Classified::NeedMore {
                return r;
            }
        }
    }

    fn start_session(
        &self,
        setup: Carrier,
        carrier: &CarrierSetup,
        alarm: &Alarm,
        id: CarrierId,
    ) -> Result<(), HandleError> {
        let inner = &*self.inner;
        let mut setup = setup;
        let (_, pipe) = setup.parts();
        if !carrier.is_selected()
            && let Err(ending) = self.select(carrier, pipe, alarm)
        {
            return alarm.finish(pipe, ending);
        }
        carrier.clock.identify();
        let core = match carrier.core(&pipe.bootstrap_pipe()) {
            Ok(core) => core,
            Err(ending) => return alarm.finish(pipe, ending),
        };
        let ended = |ending| {
            let result = carrier.finish(ending, None).result;
            result.err().unwrap_or(HandleError::Refused)
        };
        let setup = setup.prepare_blocking(|_, pipe| {
            let mut pipe = Some(pipe);
            let session = Session::listened(&mut pipe, core, |shared| {
                inner
                    .locators
                    .advertise(shared, inner.host.instance_id.len());
                let mut st = inner.lock();
                let registration = st.live.start(shared);
                // Stop now belongs to the session, including the first parameter write.
                if let Some(closer) = st.carriers.get_mut(&id) {
                    let (session, carrier) = (Arc::downgrade(shared), carrier.clone());
                    *closer = Arc::new(Box::new(move |_| {
                        carrier.decide(Ending::stopped());
                        if let Some(session) = session.upgrade() {
                            session.close_unaccepted(carrier.shutdown_reason());
                        }
                    }));
                }
                drop(st);
                carrier.adopt(shared);
                shared.lock().io.account = Some(Box::new(super::account::AccountLink::new(
                    inner.account.clone(),
                    Some(registration),
                )));
            });
            let session = match session {
                Ok(session) => session,
                Err(e) => {
                    let ending = alarm.check().err().unwrap_or_else(|| match &e {
                        super::blocking::WaitError::Failed(e) => super::bootstrap::unstarted(e),
                        _ => Ending::rejected(),
                    });
                    return Err(match pipe.take() {
                        Some(mut pipe) => alarm.close(&mut pipe, ending),
                        None => ended(ending),
                    });
                }
            };
            // Established: the watchdog no longer closes the carrier, which the
            // session owns now.
            if !alarm.watchdog.finish() {
                return Err(ended(Ending::Silent(HandleError::TimedOut)));
            }
            Ok(session)
        })?;
        let published = setup
            .publication()
            .map_err(HandleError::from)
            .and_then(|p| {
                p.finish_with_authority(|session, authority| {
                    let mut st = inner.lock();
                    // The session owns the carrier, including a refusal's close flush.
                    st.carriers.remove(&id);
                    if let Err(reason) = st.core.check_publication(st.closed, st.accept.len()) {
                        drop(st);
                        session.shared().close_unaccepted(reason);
                        return Err(HandleError::Refused);
                    }
                    st.live.queue(session.shared().id)?;
                    authority.release_published_slot(|slot| {
                        st.core.release(slot);
                        st.places.remove(&slot);
                    });
                    st.accept.push_back(carrier.publish(session));
                    inner.counts.common.sessions.fetch_add(1, Relaxed);
                    drop(st);
                    inner.accepted.notify_all();
                    Ok(())
                })
            });
        published.map_err(|e| ended(Ending::Closed(Close::REFUSED, e)))
    }

    /// The session `locator` names: the one found when the Join was
    /// classified, or the one that registers within the join's deadline when
    /// only its parameters had gone out.
    fn await_presented(
        &self,
        (locator, found): (&[u8], Target),
        id: CarrierId,
        watchdog: &Watchdog,
    ) -> Result<Target, HandleError> {
        let inner = &*self.inner;
        if found.is_some() || !inner.locators.pending.is_pending(locator) {
            return Ok(found.or_else(|| inner.locators.get(locator)));
        }
        let _waiting = inner.locators.pending.waiting();
        let stop = async {
            let _ = super::hooks::first(inner.stopped(Some(id)), watchdog.ended()).await;
        };
        match run(
            super::hooks::first(stop, inner.locators.pending.settled(locator)),
            None,
        )
        .flatten()
        {
            Some(()) => Ok(inner.locators.get(locator)),
            None if watchdog.expired() => Err(HandleError::TimedOut),
            None => Err(HandleError::Refused),
        }
    }

    /// The acceptor's processing of a Hello from its Locator lookup to Confirmed, and the session's
    /// threads on the carrier.
    fn join(
        &self,
        mut setup: Carrier,
        (locator, target, hello, payment): (&[u8], Target, &[u8], CarrierPayment),
        hint: PipeHint,
        pending: &Arc<Pending>,
        alarm: Alarm,
    ) -> Result<(), HandleError> {
        use super::accept::{AcceptStep, JoinAccept, JoinCarrier};
        let inner = &*self.inner;
        let deadline = alarm.carrier.clock.deadline();
        let watchdog = alarm.watchdog;
        let (_, pipe) = setup.parts();
        let framing = pipe.handshake_framing();
        // A Hello in Bound needs a Binding of this carrier (see the tokio listener).
        let binding = (pipe.is_secure() && !pipe.is_split())
            .then(|| pipe.exporter_ref().and_then(CarrierExporter::pipe_binding))
            .flatten();
        let carrier = JoinCarrier {
            attachment: pipe.attachment.get_or_insert_default().clone(),
            sources: pipe.record_sources(),
            framing,
            binding,
            has_exporter: pipe.exporter_ref().is_some(),
            secure: pipe.is_secure(),
            admitted: pipe.admitted_value().cloned(),
            inbound: pipe.has_reader(),
            outbound: pipe.has_writer(),
            looped: false,
            overhead: pipe.overhead(),
            max_record: pipe.record_limit(),
            kind: pipe.carrier(),
            variant: pipe.variant().cloned(),
            reports_failure: pipe.reports_failure,
            payment,
        };
        let session = self.await_presented((locator, target), pending.id, &watchdog)?;
        let clock = inner.config.runtime.clock_domain.clone();
        let mut acc = JoinAccept::new(session, clock, deadline, hello, carrier, pending.id);
        (|| {
            let (owner, pipe) = setup.parts();
            let clock = acc.clock_domain().clone();
            let timed_out = || watchdog.expired();
            let stopped = || async {
                let _ =
                    super::hooks::first(inner.stopped(Some(pending.id)), watchdog.ended()).await;
            };
            let open = |acc: &mut JoinAccept<Blocking>, ready: Option<bool>| {
                // Closed, or evicted for a newer carrier while it waited.
                let gone = {
                    let st = inner.lock();
                    st.closed || !st.carriers.contains_key(&pending.id)
                };
                if gone {
                    return AcceptStep::End(HandleError::Refused);
                }
                match ready {
                    None => acc.start(),
                    Some(r) => acc.keys_ready(r),
                }
            };
            let mut step = open(&mut acc, None);
            let (reply, evicted) = loop {
                if timed_out() {
                    return Err(HandleError::TimedOut);
                }
                step = match step {
                    // A stall lasts the listener's join timeout from the refusal, whether
                    // or not the Locator names a session: the response and the way of
                    // ending are the same.
                    AcceptStep::Reject(reason, mode) => {
                        watchdog.disarm();
                        let info = RejectInfo::new(Some(2), mode, reason, hint.source);
                        return self.reject_setup(setup, &info, pending);
                    }
                    AcceptStep::End(e) => return Err(e),
                    AcceptStep::WaitKeys => {
                        let session = acc.session().expect("named").clone();
                        match run(
                            super::hooks::first(stopped(), handle::join_keys_wait(&session)),
                            None,
                        )
                        .flatten()
                        {
                            Some(ready) => open(&mut acc, Some(ready)),
                            None if timed_out() => AcceptStep::End(HandleError::TimedOut),
                            None => AcceptStep::End(acc.stopped(owner.checkpoint())),
                        }
                    }
                    AcceptStep::Ask(check, d) => {
                        let session = acc.session().expect("named").clone();
                        let either =
                            super::hooks::first(stopped(), handle::session_ended_wait(&session));
                        let ended = async move {
                            let _ = either.await;
                        };
                        match super::hooks::settle_blocking(d, &clock, None, ended) {
                            Some(ok) => {
                                if ok
                                    && matches!(check, super::accept::Check::Mode)
                                    && let Err(error) = pipe.reserve_carrier_memory(&session)
                                {
                                    return Err(acc.failed(error.into()));
                                }
                                acc.allowed(check, ok)
                            }
                            None if timed_out() => AcceptStep::End(HandleError::TimedOut),
                            None => AcceptStep::End(acc.stopped(owner.checkpoint())),
                        }
                    }
                    AcceptStep::Delay(delay) => {
                        let session = acc.session().expect("named").clone();
                        let until = clock.now_with(Blocking::now).checked_add(delay);
                        let ended =
                            super::hooks::first(stopped(), handle::session_ended_wait(&session));
                        let stopped = wait_in_domain(&clock, until, ended).is_some();
                        if timed_out() {
                            AcceptStep::End(HandleError::TimedOut)
                        } else if stopped {
                            AcceptStep::End(acc.stopped(owner.checkpoint()))
                        } else {
                            acc.delayed(true)
                        }
                    }
                    AcceptStep::Refuse(reply) => {
                        // The Reply ends with a graceful end of the writing half, so that
                        // the joiner sees the refusal.
                        let limit = clock
                            .now_with(Blocking::now)
                            .checked_add(super::DRAIN_LIMIT);
                        watchdog.reset_at(&clock, super::deadline::earlier(deadline, limit));
                        let mut write = super::accept::JoinWrite::new(
                            acc.session().expect("named").clone(),
                            reply,
                        );
                        let pipe = setup
                            .claim(Transfer::Reply)
                            .map_err(|e| acc.commit_failed(e))?;
                        let _ =
                            thread::Builder::new()
                                .name("zmux-refusal".into())
                                .spawn(move || {
                                    let mut pipe = pipe;
                                    if pipe.write_join(&mut write).is_ok() {
                                        pipe.shutdown_write();
                                    }
                                    watchdog.disarm();
                                });
                        return Err(HandleError::Refused);
                    }
                    AcceptStep::Reply { bytes, evicted } => break (bytes, evicted),
                };
            };
            let session = acc.session().expect("named").clone();
            for id in evicted {
                let mut wakes = super::wake::WakeList::default();
                let mut st = inner.lock();
                st.core.done(id);
                wake_stopped(&st, Some(id), &mut wakes);
                let evicted = st.carriers.remove(&id);
                drop(st);
                if let Some(c) = evicted {
                    c(Shutdown::Both);
                }
            }
            let io_failed = |acc: &mut JoinAccept<Blocking>, error: CarrierError| {
                if let Err(e) = owner.checkpoint() {
                    acc.commit_failed(e)
                } else if timed_out() {
                    HandleError::TimedOut
                } else {
                    acc.carrier_failed(error)
                }
            };
            let mut write = super::accept::JoinWrite::new(session.clone(), reply);
            pipe.write_join(&mut write)
                .map_err(|e| io_failed(&mut acc, e.into()))?;
            let mut input = Vec::new();
            let rest = loop {
                match acc.confirm(&mut input) {
                    Ok(true) => break input,
                    Ok(false) => {}
                    Err(()) => return Err(acc.carrier_failed(io::ErrorKind::InvalidData.into())),
                }
                match pipe.read_handshake(&mut input) {
                    Ok(0) => {
                        return Err(io_failed(&mut acc, io::ErrorKind::UnexpectedEof.into()));
                    }
                    Ok(_) => {}
                    Err(e) => return Err(io_failed(&mut acc, e.into())),
                }
            };
            if acc.sends_on_pipe() {
                pipe.register_carrier_stats(super::NOTSENT_LOWAT_MULTIPATH);
            }
            // A pipe held for its activation hook: spawned after the hook.
            let mut held = None;
            setup
                .publication()
                .map_err(|e| acc.commit_failed(e))?
                .finish(|pipe| {
                    if !watchdog.finish() {
                        return Err(HandleError::TimedOut);
                    }
                    let super::accept::Attached {
                        mut install,
                        records,
                        want_in,
                        want_out,
                    } = acc.attach()?;
                    let mut io = pipe.with_prefix(rest);
                    if let Some((s, o)) = records {
                        io = io.seal_records(s, o);
                    }
                    let attached = install.id();
                    io.keep_directions(want_in, want_out)
                        .map_err(|_| install.resource_limit())?;
                    if let Some(m) = io.record_limit() {
                        let mut st = session.lock();
                        st.core
                            .set_pipe_max_record(attached, m)
                            .map_err(|_| install.resource_limit())?;
                        st.core.set_pipe_write_overhead(attached, io.overhead());
                    }
                    if session.lock().core.holds_active(attached.0) {
                        held = Some((install, io));
                        return Ok(());
                    }
                    spawn_pipe(&session, attached.0, io).map_err(|e| {
                        let reason = session.lock().core.error().cloned().map_or_else(
                            || crate::PipeError::Failed(crate::PipeFailure::Carrier(e.into())),
                            crate::PipeError::SessionLost,
                        );
                        acc.failed(reason.into())
                    })?;
                    install.installed().map_err(|e| acc.failed(e.into()))
                })?;
            if let Some((install, io)) = held {
                // The carrier stays here, untouched by the engine, until the
                // hook returns; the listener's close does not cancel it.
                let id = install.id();
                let admitted = session.lock().core.pipe_admitted(id);
                let activation = super::activation::activate(session.clone(), id, false, admitted);
                if !matches!(run(activation, None), Some(Ok(()))) {
                    drop(io);
                    acc.failed(crate::JoinError::Refused);
                    return Err(HandleError::Refused);
                }
                super::activation::release(&session, id);
                spawn_pipe(&session, id.0, io).map_err(|e| {
                    let reason = session.lock().core.error().cloned().map_or_else(
                        || crate::PipeError::Failed(crate::PipeFailure::Carrier(e.into())),
                        crate::PipeError::SessionLost,
                    );
                    acc.failed(reason.into())
                })?;
                install.installed().map_err(|e| acc.failed(e.into()))?;
            }
            inner.counts.common.joins.fetch_add(1, Relaxed);
            acc.report_success();
            Ok(())
        })()
    }

    /// The next session; `None` once the listener is closed.
    #[must_use]
    pub fn accept(&self) -> Option<Session> {
        // Without a deadline it never times out.
        self.accept_until(None).unwrap_or(None)
    }

    /// [`accept`](Listener::accept), waiting at most `timeout`
    /// ([`WaitError::TimedOut`](super::blocking::WaitError::TimedOut)).
    ///
    /// # Errors
    ///
    /// [`WaitError::TimedOut`](super::blocking::WaitError::TimedOut) when no
    /// session arrived and the listener did not close within `timeout`.
    pub fn accept_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<Session>, super::blocking::WaitError<std::convert::Infallible>> {
        // Host call bounds (accept and shutdown) use elapsed host time.
        self.accept_until(Instant::now().checked_add(timeout))
            .map_err(|()| super::blocking::WaitError::TimedOut)
    }

    /// The next session; `Err` once `until` passed.
    fn accept_until(&self, until: Option<Instant>) -> Result<Option<Session>, ()> {
        let mut st = self.inner.lock();
        loop {
            if let Some(queued) = st.accept.pop_front() {
                st.live.accept(queued.session.shared().id);
                drop(st);
                return Ok(Some(queued.accept()));
            }
            if st.closed || st.core.shutting_down() {
                return Ok(None);
            }
            st = match until {
                Some(u) => {
                    let left = u.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(());
                    }
                    self.inner
                        .accepted
                        .wait_timeout(st.into_wait(), left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
                None => self
                    .inner
                    .accepted
                    .wait(st.into_wait())
                    .unwrap_or_else(PoisonError::into_inner),
            }
            .into();
        }
    }

    /// Accepts on `tcp`, one thread per carrier, until the listener closes. The PROXY
    /// protocol header of an intermediary the listener trusts to send one is read first
    /// ([`ListenerConfig::trusted_proxies`]).
    ///
    /// # Errors
    ///
    /// Only the error of setting `tcp` non-blocking; accept errors are
    /// waited out.
    pub fn serve(&self, tcp: &TcpListener) -> io::Result<()> {
        if self.inner.trusted.proxy_protocol() {
            return self.adapter().serve_with(tcp, |_, pipe| Ok(Some(pipe)));
        }
        self.serve_carriers(tcp, |l, pipe, hint| {
            let _ = l.handle_pipe(pipe, hint);
        })
    }

    fn serve_carriers(
        &self,
        tcp: &TcpListener,
        handle: impl Fn(&Self, PipeIo, PipeHint) + Send + Sync + 'static,
    ) -> io::Result<()> {
        // Blocking accepts: `close` wakes a waiting one with a connection of
        // its own to the socket's address.
        tcp.set_nonblocking(false)?;
        let mut wake = tcp.local_addr()?;
        if wake.ip().is_unspecified() {
            wake.set_ip(match wake {
                SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
                SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
            });
        }
        {
            let mut st = self.inner.lock();
            if st.closed {
                return Ok(());
            }
            st.serving.push(wake);
        }
        let served = self.accept_loop(|| tcp.accept(), &Arc::new(handle));
        self.inner.lock().serving.retain(|a| *a != wake);
        served
    }

    fn accept_loop(
        &self,
        mut accept: impl FnMut() -> io::Result<(TcpStream, SocketAddr)>,
        handle: &Arc<impl Fn(&Self, PipeIo, PipeHint) + Send + Sync + 'static>,
    ) -> io::Result<()> {
        loop {
            let accepted = accept();
            if self.inner.lock().closed {
                return Ok(());
            }
            match accepted {
                Ok((stream, peer)) => {
                    let (l, handle) = (self.clone(), handle.clone());
                    let spawned =
                        thread::Builder::new()
                            .name("zmux-carrier".into())
                            .spawn(move || {
                                let hint = PipeHint { source: Some(peer) };
                                handle(&l, PipeIo::from_tcp(stream), hint);
                            });
                    if spawned.is_err() {
                        thread::sleep(super::ACCEPT_BACKOFF);
                    }
                }
                // Out of descriptors and the like pass; only closing ends the loop.
                Err(e) => {
                    if super::accept_backs_off(&e) {
                        thread::sleep(super::ACCEPT_BACKOFF);
                    }
                }
            }
        }
    }

    /// Closes: `accept` returns `None`, carriers in setup are shut down, sessions not
    /// accepted are closed. Sessions accepted go on.
    pub fn close(&self) {
        let mut wakes = super::wake::WakeList::default();
        let mut st = self.inner.lock();
        st.closed = true;
        wake_stopped(&st, None, &mut wakes);
        let carriers: Vec<_> = st.carriers.drain().map(|(_, c)| c).collect();
        let unaccepted = std::mem::take(&mut st.accept);
        let serving = std::mem::take(&mut st.serving);
        let close_unaccepted = st.live.close_unaccepted(unaccepted, &st.core);
        drop(st);
        drop(wakes);
        self.inner.accepted.notify_all();
        for c in carriers {
            c(Shutdown::Both);
        }
        close_unaccepted();
        // A serving loop blocked in accept sees the close with this
        // connection, which it drops.
        for a in serving {
            let _ = TcpStream::connect_timeout(&a, Duration::from_secs(1));
        }
    }

    /// Refuses subsequent bootstrap carriers after their handshake with
    /// `CONNECTION_REFUSED` and these reason bytes. Joins and lanes stay open.
    /// Repeating the call replaces the reason until graceful shutdown begins.
    pub fn drain(&self, reason: &[u8]) {
        self.inner.lock().core.drain(reason);
    }

    /// Resumes accepting new sessions. Has no effect after graceful shutdown begins.
    pub fn undrain(&self) {
        self.inner.lock().core.undrain();
    }

    /// Closes gracefully: new sessions are refused while joins go on, every accepted session is
    /// shut down with `code` and `reason`, all at once, and once they all ended the
    /// listener closes. Unbounded: see [`Listener::shutdown_timeout`].
    ///
    /// # Errors
    ///
    /// Returns the first failure after all accepted sessions have terminated.
    pub fn shutdown(&self, code: VarInt, reason: &[u8]) -> Result<(), super::blocking::WaitError> {
        self.shutdown_until(code, reason, None)
    }

    /// Waits up to `timeout` for all accepted sessions, then starts ordinary
    /// close on any that are still pending.
    ///
    /// # Errors
    ///
    /// Returns the first session failure or a wait error.
    pub fn shutdown_timeout(
        &self,
        code: VarInt,
        reason: &[u8],
        timeout: Duration,
    ) -> Result<(), super::blocking::WaitError> {
        self.shutdown_until(code, reason, Some(timeout))
    }

    fn shutdown_until(
        &self,
        code: VarInt,
        reason: &[u8],
        timeout: Option<Duration>,
    ) -> Result<(), super::blocking::WaitError> {
        struct CloseOnDrop<'a>(&'a Listener);
        impl Drop for CloseOnDrop<'_> {
            fn drop(&mut self) {
                self.0.close();
            }
        }
        super::blocking::call_timeout(timeout, async {
            let (live, close_unaccepted) = {
                let mut st = self.inner.lock();
                st.core.begin_shutdown(reason);
                let unaccepted = std::mem::take(&mut st.accept);
                (
                    st.live.accepted(),
                    st.live.close_unaccepted(unaccepted, &st.core),
                )
            };
            self.inner.accepted.notify_all();
            close_unaccepted();
            let _close = CloseOnDrop(self);
            handle::shutdown_sessions(&live, code, reason).await
        })
    }

    /// The listener's operations for own accept loops
    /// ([`ListenerAdapter`]).
    #[must_use]
    pub fn adapter(&self) -> ListenerAdapter<'_> {
        ListenerAdapter { listener: self }
    }

    /// The limits in effect ([`Listener::set_limits`]).
    #[must_use]
    pub fn limits(&self) -> ListenerLimits {
        self.inner.lock().core.config().limits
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
            let mut st = self.inner.lock();
            super::setup::update_listener_limits(&mut st.core, &self.inner.account, limits)?
        };
        for s in over {
            s.close_suspended();
        }
        Ok(())
    }

    /// Blocks until at least `n` joins wait for the registration of a
    /// session whose Locator went out with its presented parameters.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn wait_joins_waiting(&self, n: usize) {
        self.inner.locators.pending.wait_joins_waiting(n);
    }

    /// Blocks until the first records of at least `n` carriers were read
    /// and classified, their parameters possibly still being written.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn wait_first_records(&self, n: usize) {
        let (count, read) = &self.inner.first_records;
        let mut count = count.lock().unwrap_or_else(PoisonError::into_inner);
        while *count < n {
            count = read.wait(count).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// The threads that write on carriers being classified now: each is
    /// joined before its carrier goes on.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    #[must_use]
    pub fn presenting_writers(&self) -> usize {
        self.inner.writers.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// What happened to the carriers handed to the listener.
    #[must_use]
    pub fn stats(&self) -> ListenerStats {
        let c = &self.inner.counts;
        c.common.snapshot(c.admission.snapshot())
    }

    /// What the admission decided, by the labels of its decisions.
    #[must_use]
    pub fn variant_stats(&self) -> AdmissionVariants {
        self.inner.counts.admission.variants()
    }
}

/// The operations of a blocking [`Listener`] that only own accept loops
/// use ([`Listener::adapter`]).
#[derive(Debug, Clone, Copy)]
pub struct ListenerAdapter<'a> {
    listener: &'a Listener,
}

impl ListenerAdapter<'_> {
    /// Counts a connection that an accept loop could not make a pipe input
    /// of: a failed TLS handshake or upgrade
    /// ([`ListenerStats::setup_failures`]); such a connection is counted
    /// nowhere else.
    pub fn count_setup_failure(&self) {
        SetupListener::count(&*self.listener.inner, &HandleError::SetupFailed);
    }

    /// [`Listener::handle_pipe`] of a carrier whose outer handshake (TLS, a WebSocket
    /// upgrade) is still to run: `outer` runs it on the calling thread, the carrier
    /// holding its slot and bounded by the listener's `handshake_timeout`, and returns the
    /// carrier it made (see [`PipeIo::layered`]), or `None` when it ended the connection
    /// itself ([`Entry::stall`], [`Entry::fall_back`], a refused request). The admission
    /// and the inbound transform follow, and the first record's timeout starts after them.
    ///
    /// # Errors
    ///
    /// As for [`Listener::handle_pipe`]; a handshake that failed is
    /// [`HandleError::SetupFailed`], or [`HandleError::NotAdmitted`] where an admission
    /// counts it.
    pub fn handle_with(
        &self,
        pipe: PipeIo,
        hint: PipeHint,
        outer: impl FnOnce(&mut Entry<'_>, PipeIo) -> io::Result<Option<PipeIo>>,
    ) -> Result<(), HandleError> {
        self.listener.take(pipe, hint, Some(Box::new(outer)))
    }

    /// [`Listener::serve`] with `outer` as the handshake of every connection
    /// ([`ListenerAdapter::handle_with`]).
    ///
    /// # Errors
    ///
    /// As for [`Listener::serve`].
    pub fn serve_with(
        &self,
        tcp: &TcpListener,
        outer: impl Fn(&mut Entry<'_>, PipeIo) -> io::Result<Option<PipeIo>> + Send + Sync + 'static,
    ) -> io::Result<()> {
        self.listener.serve_carriers(tcp, move |l, pipe, hint| {
            let _ = l.adapter().handle_with(pipe, hint, |entry, mut pipe| {
                entry.read_proxy_header(&mut pipe)?;
                outer(entry, pipe)
            });
        })
    }
}

/// Ends the blocked calls of a carrier in setup: at the deadline in force
/// and when the listener closes.
struct Alarm {
    carrier: CarrierSetup,
    watchdog: Watchdog,
    closer: Arc<Closer>,
    stop: Arc<Closer>,
    wait: Arc<Mutex<HandshakeWait>>,
    end: Arc<Mutex<Option<Arc<VoiceEnd>>>>,
}

/// What an [`Alarm`] does from another thread.
struct Interrupter {
    carrier: CarrierSetup,
    closer: Arc<Closer>,
    end: Arc<Mutex<Option<Arc<VoiceEnd>>>>,
}

impl Interrupter {
    /// Fixes `ending`. `true` when the carrier stays open until the close
    /// bound for what its peer is told; otherwise it can be shut down.
    fn end(&self, ending: Ending) -> bool {
        if !self.carrier.decide(ending).closes() {
            return false;
        }
        let end = self
            .end
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        // Without a writer: inside a handshake that took the parameters
        // along, or whose commit runs.
        let stays = end.is_some() || self.carrier.has_offer() || self.carrier.clock.committing();
        if stays {
            self.carrier.clock.close_deadline(self.carrier.now());
        }
        if let Some(end) = end {
            end.settle(true);
        }
        stays
    }
}

impl Alarm {
    fn start(
        inner: &Arc<Inner>,
        carrier: &CarrierSetup,
        closer: &Arc<Closer>,
        pipe: &PipeIo,
    ) -> Result<Self, HandleError> {
        let clock = inner.config.runtime.clock_domain.clone();
        let end = Arc::default();
        let interrupter = || Interrupter {
            carrier: carrier.clone(),
            closer: closer.clone(),
            end: Arc::clone(&end),
        };
        let lapses = interrupter();
        let watchdog = Watchdog::new(
            closer.clone(),
            &clock,
            carrier.clock.deadline(),
            move || match lapses.carrier.expire(lapses.carrier.now()) {
                Err(()) => false,
                Ok(Some(ending)) => lapses.end(ending),
                Ok(None) => true,
            },
        )
        .map_err(|_| HandleError::SetupFailed)?;
        let wait = Arc::new(Mutex::new(pipe.handshake_wait()));
        let (moves, waits) = (watchdog.bound(), wait.clone());
        carrier.clock.on_move(move |at, closing| {
            moves.reset_at(&clock, at);
            if !closing {
                waits
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .limit_at(&clock, at);
            }
        });
        let stops = interrupter();
        let stop: Arc<Closer> = Arc::new(Box::new(move |how| {
            if how != Shutdown::Both || !stops.end(Ending::stopped()) {
                (stops.closer)(how);
            }
        }));
        let alarm = Self {
            carrier: carrier.clone(),
            watchdog,
            closer: closer.clone(),
            stop,
            wait,
            end,
        };
        alarm.follow(pipe);
        Ok(alarm)
    }

    /// The carrier's closer for the listener's own close.
    fn stop(&self) -> Arc<Closer> {
        self.stop.clone()
    }

    /// The waits of the carrier `pipe` follow the deadline from now on.
    fn follow(&self, pipe: &PipeIo) {
        let wait = pipe.handshake_wait();
        let clock = self.carrier.clock_domain();
        wait.limit_at(&clock, self.carrier.clock.deadline());
        *self.wait.lock().unwrap_or_else(PoisonError::into_inner) = wait;
    }

    /// `end` writes on the carrier from now on, the close first when the
    /// setup ended before.
    fn speaks(&self, end: Option<Arc<VoiceEnd>>) {
        self.end
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone_from(&end);
        if let Some(end) = end
            && self.carrier.decided().is_some_and(|ending| ending.closes())
        {
            end.settle(true);
        }
    }

    /// Whether the setup goes on.
    fn check(&self) -> Result<(), Ending> {
        if let Some(ending) = self.carrier.decided() {
            return Err(ending);
        }
        let now = self.carrier.clock_domain().now_with(Blocking::now);
        match self.carrier.clock.expired(now) {
            Some(bound) => Err(self.carrier.decide(Ending::lapsed(bound))),
            None => Ok(()),
        }
    }

    /// Ends the setup of a carrier no session owns: writes what its ending
    /// leaves to write and reads on until the peer ends, each within its own
    /// bound.
    fn finish(&self, pipe: &mut PipeIo, ending: Ending) -> Result<(), HandleError> {
        let framing = pipe.has_writer().then(|| pipe.handshake_framing());
        let writer = framing.map(|f| (f, &pipe.establish_receipts));
        let ended = self.carrier.finish(ending, writer);
        if !ended.units.is_empty() {
            let clock = &self.carrier.clock;
            clock.close_deadline(self.carrier.now());
            let written = ended
                .units
                .iter()
                .try_for_each(|unit| pipe.write_handshake(unit));
            if written.is_ok() {
                clock.linger_deadline(self.carrier.now());
                pipe.shutdown_write();
                linger(pipe);
            }
        }
        ended.result
    }

    /// [`Self::finish`] with an ending that is an error.
    fn close(&self, pipe: &mut PipeIo, ending: Ending) -> HandleError {
        let result = self.finish(pipe, ending);
        result.err().unwrap_or(HandleError::SetupFailed)
    }
}

/// Reads on until the peer ends or the carrier is shut down.
fn linger(pipe: &mut PipeIo) {
    let mut sink = Vec::new();
    while matches!(pipe.read_handshake(&mut sink), Ok(n) if n > 0) {
        sink.clear();
    }
}

type Writer = Box<dyn io::Write + Send>;

/// The writing half of a carrier being classified, on a thread of its own:
/// the parameters, and the close behind them when the setup ends there.
struct Voice {
    thread: thread::JoinHandle<Option<Writer>>,
    end: Arc<VoiceEnd>,
}

/// A live writer thread, counted on its listener while it runs.
struct LiveWriter(Arc<std::sync::atomic::AtomicUsize>);

impl LiveWriter {
    fn new(count: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(count.clone())
    }
}

impl Drop for LiveWriter {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// How a [`Voice`] ends once its parameters are written: the carrier goes
/// on, or the close follows them.
#[derive(Default)]
struct VoiceEnd {
    state: Mutex<VoiceState>,
    changed: Condvar,
}

#[derive(Default)]
struct VoiceState {
    /// The parameters are out, or their write failed.
    written: bool,
    /// `Some(true)` when the close follows them.
    closing: Option<bool>,
}

impl VoiceEnd {
    fn lock(&self) -> std::sync::MutexGuard<'_, VoiceState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<T>(&self, mut ready: impl FnMut(&VoiceState) -> Option<T>) -> T {
        let mut st = self.lock();
        loop {
            if let Some(value) = ready(&st) {
                return value;
            }
            st = self
                .changed
                .wait(st)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Waits until the writer is done with the parameters.
    fn written(&self) {
        self.wait(|st| st.written.then_some(()));
    }

    fn done(&self) {
        self.lock().written = true;
        self.changed.notify_all();
    }

    /// Decides it, once; whether the close follows.
    fn settle(&self, closing: bool) -> bool {
        let closing = *self.lock().closing.get_or_insert(closing);
        self.changed.notify_all();
        closing
    }
}

/// Marks a [`VoiceEnd`] written however its writer thread ends, a panic in
/// the carrier's writer included: its setup waits for that.
struct WrittenOnDrop(Arc<VoiceEnd>);

impl Drop for WrittenOnDrop {
    fn drop(&mut self) {
        self.0.done();
    }
}

impl Voice {
    /// Writes `units` on `writer`, then the close when its end decides on
    /// it; the writer back when no thread starts.
    fn spawn(
        writer: Option<Writer>,
        units: Vec<Vec<u8>>,
        (carrier, framing, messages): (&CarrierSetup, Framing, EstablishReceipts),
        (inner, id, closer): (&Arc<Inner>, CarrierId, &Arc<Closer>),
    ) -> Result<Self, Option<Writer>> {
        let Some(writer) = writer else {
            return Err(None);
        };
        let end = Arc::new(VoiceEnd::default());
        let slot = Arc::new(Mutex::new(Some(writer)));
        let taken = slot.clone();
        let live = LiveWriter::new(&inner.writers);
        let (carrier, ends, inner) = (carrier.clone(), end.clone(), inner.clone());
        let closer = closer.clone();
        let spawned = thread::Builder::new()
            .name("zmux-setup-write".into())
            .spawn(move || {
                let _live = live;
                let written = WrittenOnDrop(ends);
                let mut writer = taken
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()?;
                let write = |writer: &mut Writer, units: &[Vec<u8>]| {
                    units
                        .iter()
                        .try_for_each(|u| writer.write_all(u).and_then(|()| writer.flush()))
                        .is_ok()
                };
                let delay = carrier.offer_delay();
                if !units.is_empty() && !delay.is_zero() {
                    let until = SetupListener::now(&*inner).checked_add(delay);
                    let stopped = inner.stopped(Some(id));
                    let _ = wait_in_domain(&inner.config.runtime.clock_domain, until, stopped);
                }
                if !units.is_empty() && carrier.sending() && write(&mut writer, &units) {
                    carrier.sent();
                }
                written.0.done();
                if written.0.wait(|st| st.closing)
                    && let Some(ending) = carrier.decided()
                {
                    let ended = carrier.finish(ending, Some((framing, &messages)));
                    carrier.clock.close_deadline(carrier.now());
                    if !ended.units.is_empty() && write(&mut writer, &ended.units) {
                        carrier.clock.linger_deadline(carrier.now());
                        closer(Shutdown::Write);
                    }
                }
                Some(writer)
            });
        match spawned {
            Ok(thread) => Ok(Self { thread, end }),
            // The closure, and the live count with it, dropped: the writer
            // is still in its slot.
            Err(_) => Err(slot.lock().unwrap_or_else(PoisonError::into_inner).take()),
        }
    }

    /// The writer back.
    fn join(self) -> Option<Writer> {
        self.thread.join().ok().flatten()
    }
}

#[cfg(test)]
mod tests {
    use crate::ListenerLimits;
    use std::io::Read;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{InboundTransform, Listener, ListenerHooks, PipeHint};
    use crate::driver::blocking::PipeIo;
    use crate::proto::listener::{HandleError, ListenerConfig, Refused, RejectError};
    use crate::proto::session::Config;

    #[test]
    fn serve_goes_on_after_an_accept_error() {
        let listener = Listener::new(
            Config::default(),
            ListenerConfig::default(),
            ListenerHooks::default(),
        )
        .unwrap();
        let (reentered, accepting) = mpsc::channel();
        let (closed, resume) = mpsc::channel();
        let limit = Duration::from_secs(30);
        let serving = {
            let listener = listener.clone();
            std::thread::spawn(move || {
                let mut attempts = 0;
                listener.accept_loop(
                    || {
                        attempts += 1;
                        if attempts == 2 {
                            reentered.send(()).unwrap();
                            resume.recv_timeout(limit).unwrap();
                        }
                        assert!(attempts <= 2);
                        Err(std::io::ErrorKind::ConnectionAborted.into())
                    },
                    &std::sync::Arc::new(|_: &Listener, _, _| {}),
                )
            })
        };
        accepting.recv_timeout(limit).unwrap();
        listener.close();
        closed.send(()).unwrap();
        serving.join().unwrap().unwrap();
    }

    #[test]
    fn ended_session_leaves_registry_before_closed_returns() {
        let listener = Listener::new(
            Config::default(),
            ListenerConfig::default(),
            ListenerHooks::default(),
        )
        .unwrap();
        let (near, far) = pair();
        let setup = {
            let l = listener.clone();
            std::thread::spawn(move || l.handle_pipe(PipeIo::from_tcp(far), PipeHint::default()))
        };
        let client = crate::blocking::Session::start(
            PipeIo::from_tcp(near),
            crate::Role::Client,
            Config::default(),
        )
        .unwrap();
        setup.join().unwrap().unwrap();
        let server = listener.accept().unwrap();
        assert_eq!(listener.inner.lock().live.accepted().len(), 1);
        let _ = client.close(crate::VarInt::ZERO, b"");
        server.closed().unwrap();
        assert!(listener.inner.lock().live.accepted().is_empty());
    }

    #[test]
    fn confirmed_pipe_installation_races_shutdown_and_writer_failure() {
        use crate::blocking::Session;
        use std::sync::mpsc;
        let config = Config::multipath(crate::PipeAuth {
            psk: Some(crate::JoinSecret::new([7u8; 32])),
            end_to_end: true,
            ..Default::default()
        });
        for fail_writer in [false, true] {
            let listener = Listener::new(
                config.clone(),
                ListenerConfig::default(),
                ListenerHooks::default(),
            )
            .unwrap();
            let (near, far) = pair();
            let l = listener.clone();
            let setup = std::thread::spawn(move || {
                l.handle_pipe(PipeIo::from_tcp(far), PipeHint::default())
            });
            let client =
                Session::start(PipeIo::from_tcp(near), crate::Role::Client, config.clone())
                    .unwrap();
            let server = listener.accept().unwrap();
            setup.join().unwrap().unwrap();
            let (near, far) = pair();
            let (at, stage) = mpsc::channel();
            let (resume, gate) = mpsc::channel();
            let l = listener.clone();
            let setup = std::thread::spawn(move || {
                super::super::blocking::install_test::set(move |id, writer| {
                    if writer == fail_writer {
                        at.send(id).unwrap();
                        gate.recv_timeout(Duration::from_secs(3)).unwrap();
                        if writer {
                            return Err(std::io::ErrorKind::OutOfMemory.into());
                        }
                    }
                    Ok(())
                });
                let socket = far.try_clone().unwrap();
                let io = PipeIo::from_tcp(far).with_closer(move |how| {
                    let _ = socket.shutdown(how);
                    assert!(!fail_writer, "host closer");
                });
                l.handle_pipe(io, PipeHint::default())
            });
            let _added = client
                .test_begin_join(PipeIo::from_tcp(near), &crate::PipeOptions::default())
                .unwrap();
            let id = stage.recv_timeout(Duration::from_secs(3)).unwrap();
            let pipe = server.pipe(crate::PipeId::new(id)).unwrap();
            if !fail_writer {
                server.abort(crate::VarInt::from_u32(0), b"");
            }
            resume.send(()).unwrap();
            assert_eq!(setup.join().unwrap(), Err(HandleError::Refused));
            let _ = pipe.closed();
        }
    }

    /// A listener whose transform refuses every carrier as an Establish of `profile`,
    /// handing the carrier back, with this maximum stall.
    fn refusing(
        config: Config,
        profile: u64,
        limits: ListenerConfig,
        stall_max: Duration,
    ) -> Listener {
        let t = InboundTransform::new(move |p, _| {
            Err(Refused::error(
                RejectError::new(Some(profile), None, "auth"),
                p,
            ))
        });
        Listener::with_stall_max(config, limits, t.into(), stall_max).unwrap()
    }

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (b, _) = l.accept().unwrap();
        (a, b)
    }

    fn from(port: u16) -> PipeHint {
        PipeHint {
            source: Some(SocketAddr::from(([192, 0, 2, 1], port))),
        }
    }

    const WATCHDOG: Duration = Duration::from_secs(30);

    fn track_setups() -> (InboundTransform, mpsc::Receiver<()>) {
        let (entered, receive) = mpsc::channel();
        let transform = InboundTransform::new(move |pipe, _| {
            entered.send(()).unwrap();
            Ok(pipe)
        });
        (transform, receive)
    }

    /// The client's end reads nothing and then the end of the carrier.
    fn closed_silently(mut client: TcpStream) {
        client.set_read_timeout(Some(WATCHDOG)).unwrap();
        let mut buf = [0; 16];
        assert_eq!(client.read(&mut buf).unwrap(), 0);
    }

    /// Without `on_reject`, a refused Establish is stalled until the handshake timeout,
    /// never beyond the listener's maximum stall; a refused Join is closed at once.
    #[tokio::test]
    async fn a_refused_establish_stalls_at_most_the_handshake_timeout_and_the_stall_max() {
        let short = Duration::from_secs(20);
        let long = Duration::from_secs(90);
        for (timeout, stall_max) in [(short, long), (long, short)] {
            let (clock, domain) = crate::test_clock::ManualClock::domain(long);
            let mut timers = clock.registrations();
            let deadline = domain.now() + short;
            let config = Config {
                runtime: crate::RuntimeConfig {
                    clock_domain: domain,
                    ..Default::default()
                },
                ..Config::default()
            };
            let limits = ListenerConfig {
                limits: ListenerLimits {
                    handshake_timeout: Some(timeout),
                    ..ListenerLimits::default()
                },
                ..Default::default()
            };
            let l = refusing(config, 1, limits, stall_max);
            let (client, server) = pair();
            let accepting = l.clone();
            let handled = std::thread::spawn(move || {
                accepting.handle_pipe(PipeIo::from_tcp(server), from(1))
            });
            assert_eq!(handled.join().unwrap(), Err(HandleError::Rejected));
            assert_eq!(l.inner.lock().core.stalled(), 1);
            tokio::time::timeout(Duration::from_secs(30), async {
                while timers.recv().await.unwrap() != deadline {}
            })
            .await
            .unwrap();
            clock.advance(short);
            closed_silently(client);
        }
        let limits = ListenerConfig {
            limits: ListenerLimits {
                handshake_timeout: Some(long),
                ..ListenerLimits::default()
            },
            ..Default::default()
        };
        let l = refusing(Config::default(), 2, limits, long);
        let (client, server) = pair();
        let accepting = l.clone();
        let handled =
            std::thread::spawn(move || accepting.handle_pipe(PipeIo::from_tcp(server), from(1)));
        assert_eq!(handled.join().unwrap(), Err(HandleError::Rejected));
        assert_eq!(l.inner.lock().core.stalled(), 0);
        closed_silently(client);
    }

    /// A carrier from a source that holds every slot is closed at once, before anything is
    /// read, without the reject policy, and counted as refused.
    #[test]
    fn a_carrier_without_a_slot_is_closed_at_once() {
        use crate::proto::listener::{OnReject, RejectAction};
        let reasons = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = reasons.clone();
        let limits = ListenerConfig {
            limits: ListenerLimits {
                first_record_timeout: Duration::from_secs(3600),
                max_pending: Some(3),
                handshake_timeout: Some(Duration::from_secs(3600)),
                ..ListenerLimits::default()
            },
            on_reject: Some(OnReject::new(move |i| {
                seen.lock().unwrap().push((i.profile, i.reason));
                RejectAction::Stall
            })),
            ..Default::default()
        };
        let (transform, entering) = track_setups();
        let l = Listener::new(Config::default(), limits, transform.into()).unwrap();
        let mut held = Vec::new();
        for port in 1..=3 {
            let (c, s) = pair();
            let lh = l.clone();
            held.push((
                c,
                std::thread::spawn(move || lh.handle_pipe(PipeIo::from_tcp(s), from(port))),
            ));
        }
        for _ in 0..3 {
            entering.recv_timeout(WATCHDOG).unwrap();
        }
        let (c, s) = pair();
        assert_eq!(
            l.handle_pipe(PipeIo::from_tcp(s), from(4)),
            Err(HandleError::Refused)
        );
        closed_silently(c);
        assert!(reasons.lock().unwrap().is_empty());
        assert_eq!(l.stats().refused, 1);
        assert_eq!(l.stats().peak_pending, 3);
        l.close();
        for (c, t) in held {
            drop(c);
            let _ = t.join().unwrap();
        }
    }

    /// With /24 and /56 source prefixes, the addresses of one prefix are one source, whose
    /// newest carrier ends for one of another prefix once it holds every slot; values past the family's
    /// length are the configuration error.
    #[test]
    fn source_prefixes_aggregate_sources() {
        for bad in [(Some(33), None), (None, Some(129))] {
            let limits = ListenerConfig {
                limits: ListenerLimits {
                    source_prefix_v4: bad.0,
                    source_prefix_v6: bad.1,
                    ..ListenerLimits::default()
                },
                ..Default::default()
            };
            assert!(Listener::new(Config::default(), limits, ListenerHooks::default()).is_err());
        }
        let limits = ListenerConfig {
            limits: ListenerLimits {
                first_record_timeout: Duration::from_secs(3600),
                max_pending: Some(2),
                source_prefix_v4: Some(24),
                source_prefix_v6: Some(56),
                handshake_timeout: Some(Duration::from_secs(3600)),
                ..ListenerLimits::default()
            },
            ..Default::default()
        };
        let (transform, entering) = track_setups();
        let l = Listener::new(Config::default(), limits, transform.into()).unwrap();
        let at = |ip: &str| PipeHint {
            source: Some(SocketAddr::new(ip.parse().unwrap(), 4000)),
        };
        for (a, b, same, other) in [
            ("192.0.2.1", "192.0.2.77", "192.0.2.200", "192.0.3.1"),
            (
                "2001:db8:0:a1::1",
                "2001:db8:0:a2::1",
                "2001:db8:0:ff::1",
                "2001:db8:0:1a1::1",
            ),
        ] {
            let mut held = Vec::new();
            for ip in [a, b] {
                let (c, s) = pair();
                let (lh, hint) = (l.clone(), at(ip));
                held.push((
                    c,
                    std::thread::spawn(move || lh.handle_pipe(PipeIo::from_tcp(s), hint)),
                ));
                // The second is the newest.
                entering.recv_timeout(WATCHDOG).unwrap();
            }
            // A third address of the prefix: no slot for it.
            let (c, s) = pair();
            assert_eq!(
                l.handle_pipe(PipeIo::from_tcp(s), at(same)),
                Err(HandleError::Refused)
            );
            closed_silently(c);
            // Another prefix takes the place of its newest carrier.
            let (c, s) = pair();
            let (lh, hint) = (l.clone(), at(other));
            let task = std::thread::spawn(move || lh.handle_pipe(PipeIo::from_tcp(s), hint));
            entering.recv_timeout(WATCHDOG).unwrap();
            let (mut gone, ended) = held.pop().unwrap();
            // Its parameters may be out already.
            let _ = gone.read_to_end(&mut Vec::new());
            assert_eq!(ended.join().unwrap(), Err(HandleError::Refused));
            held.push((c, task));
            for (c, t) in held {
                drop(c);
                let _ = t.join().unwrap();
            }
        }
        assert_eq!(l.stats().refused, 4);
        l.close();
    }

    struct WakeSignal(mpsc::Sender<()>);

    impl std::task::Wake for WakeSignal {
        fn wake(self: std::sync::Arc<Self>) {
            let _ = self.0.send(());
        }
    }

    /// A new carrier with every slot taken evicts the oldest stall, and is closed at
    /// once, counted as refused, when none is stalled and its source has its share.
    #[test]
    fn the_global_bound_evicts_the_oldest_stall() {
        use crate::proto::listener::{OnReject, RejectAction};
        let hour = Duration::from_secs(3600);
        let limits = ListenerConfig {
            limits: ListenerLimits {
                first_record_timeout: hour,
                max_pending: Some(2),
                handshake_timeout: Some(hour),
                ..ListenerLimits::default()
            },
            on_reject: Some(OnReject::new(|_| RejectAction::Stall)),
            ..Default::default()
        };
        // The first two sources are refused, the others reach their first record.
        let (entered, entering) = mpsc::channel();
        let transform = InboundTransform::new(move |pipe, hint| {
            entered.send(()).unwrap();
            if hint.source.is_some_and(|source| source.port() <= 2) {
                return Err(Refused::error(
                    RejectError::new(Some(1), None, "auth"),
                    pipe,
                ));
            }
            Ok(pipe)
        });
        let l =
            Listener::with_stall_max(Config::default(), limits, transform.into(), hour).unwrap();
        let total = |l: &Listener| l.inner.lock().core.held(0).0;
        let stalls = |l: &Listener| l.inner.lock().core.stalled();
        let refused = |port: u16| {
            let (c, s) = pair();
            assert_eq!(
                l.handle_pipe(PipeIo::from_tcp(s), from(port)),
                Err(HandleError::Rejected)
            );
            entering.recv_timeout(WATCHDOG).unwrap();
            c
        };
        let silent = |port: u16| {
            let (c, s) = pair();
            let lh = l.clone();
            let t = std::thread::spawn(move || lh.handle_pipe(PipeIo::from_tcp(s), from(port)));
            (c, t)
        };
        let c1 = refused(1);
        assert_eq!(stalls(&l), 1);
        assert_eq!(l.stats().peak_pending, 1);
        // A wait of the stalled carrier ends with its eviction.
        let first = *l.inner.lock().carriers.keys().next().unwrap();
        let (woken, wake) = mpsc::channel();
        let waker = std::task::Waker::from(std::sync::Arc::new(WakeSignal(woken)));
        let mut stopped = std::pin::pin!(l.inner.stopped(Some(first)));
        let cx = &mut std::task::Context::from_waker(&waker);
        assert!(stopped.as_mut().poll(cx).is_pending());
        let c2 = refused(2);
        assert_eq!((total(&l), stalls(&l)), (2, 2));
        // Every slot taken: the older stall goes, then the other.
        let (c3, t3) = silent(3);
        wake.recv_timeout(WATCHDOG).unwrap();
        assert!(stopped.as_mut().poll(cx).is_ready());
        closed_silently(c1);
        entering.recv_timeout(WATCHDOG).unwrap();
        assert_eq!(stalls(&l), 1);
        let (c4, t4) = silent(4);
        closed_silently(c2);
        entering.recv_timeout(WATCHDOG).unwrap();
        assert_eq!(total(&l), 2);
        assert_eq!(stalls(&l), 0);
        // None stalled: the new one is closed at once.
        let rejected = l.stats().rejected;
        let (c5, s5) = pair();
        assert_eq!(
            l.handle_pipe(PipeIo::from_tcp(s5), from(5)),
            Err(HandleError::Refused)
        );
        closed_silently(c5);
        assert_eq!(l.stats().refused, 1);
        assert_eq!(l.stats().rejected, rejected);
        assert_eq!(l.stats().peak_pending, 2);
        l.close();
        for (c, t) in [(c3, t3), (c4, t4)] {
            drop(c);
            let _ = t.join().unwrap();
        }
        assert_eq!(total(&l), 0);
        assert_eq!(l.stats().peak_pending, 2);
    }

    /// A draining listener refuses a new session with `CONNECTION_REFUSED` after its own
    /// parameters, so that the peer reads why, as the tokio and Go listeners.
    #[test]
    fn blocking_session_refusal() {
        let l = Listener::new(
            Config::default(),
            ListenerConfig::default(),
            ListenerHooks::default(),
        )
        .unwrap();
        l.drain(b"maintenance");
        let (c, s) = pair();
        let client = std::thread::spawn(move || {
            match crate::driver::blocking::Session::start(
                PipeIo::from_tcp(c),
                crate::Role::Client,
                Config::default(),
            ) {
                Ok(s) => s.closing_timeout(Duration::from_secs(5)).unwrap(),
                Err(super::super::blocking::WaitError::Failed(
                    crate::ConnectError::SessionLost(e),
                )) => e,
                Err(e) => panic!("not refused: {e:?}"),
            }
        });
        assert_eq!(
            l.handle_pipe(PipeIo::from_tcp(s), PipeHint::default()),
            Err(HandleError::Refused)
        );
        match client.join().unwrap() {
            crate::SessionError::TransportClosed {
                code,
                reason,
                remote: true,
                ..
            } => {
                assert_eq!(code, crate::proto::TransportErrorCode::CONNECTION_REFUSED);
                assert_eq!(reason.as_ref(), b"maintenance");
            }
            other => panic!("not refused: {other:?}"),
        }
        assert_eq!(l.stats().refused, 1);
    }

    /// An accept loop's setup failures are counted, as with the tokio listener.
    #[test]
    fn setup_failures_are_counted() {
        let l = Listener::new(
            Config::default(),
            ListenerConfig::default(),
            ListenerHooks::default(),
        )
        .unwrap();
        l.adapter().count_setup_failure();
        l.adapter().count_setup_failure();
        assert_eq!(l.stats().setup_failures, 2);
        assert_eq!(l.stats().peak_pending, 0);
    }
}
