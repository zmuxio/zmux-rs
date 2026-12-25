//! The setup of a listener's carrier until a session, a join or a lane owns
//! it, for both drivers and for the handshakes that run inside a carrier:
//! the parameters offered before the carrier is classified, the one
//! selection of a new session's configuration, the session's core, and the
//! one decision that ends the setup. It does no I/O.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use super::handle::{
    self, BootstrapShape, Driver, PendingLocator, PendingLocators, Promise, Shared,
};
use super::setup::ListenerLock;
use crate::error::ConnectError;
use crate::proto::listener::{
    AbandonFn, CarrierId, CarrierIdentity, Classified, ConfigAnswer, HandleError, ListenerCore,
    OfferConfigFn, OfferRequest, RefusalError, SecureLayer, SessionConfigFn, SessionRequest,
};
use crate::proto::memory::Ledger;
use crate::proto::record::Framing;
use crate::proto::session::{
    CarrierPayment, Config, LogLevel, Logger, Offer, PipeId, Role, SessionCore,
};
use crate::proto::setup::{Close, Ending, SetupClock};

/// What of a bootstrap carrier the core of a session on it takes, read
/// without holding the carrier (each driver's `PipeIo::bootstrap_pipe`).
pub(crate) struct BootstrapPipe {
    pub(crate) shape: BootstrapShape,
    pub(crate) kind: Option<crate::CarrierKind>,
    pub(crate) variant: Option<Arc<str>>,
    pub(crate) write_overhead: u16,
    pub(crate) reports_failure: bool,
    pub(crate) admitted: Option<crate::AdmittedValue>,
    pub(crate) low_water: bool,
    pub(crate) lanes: bool,
    #[cfg(feature = "tokio")]
    pub(crate) channel: Option<Arc<dyn super::channel::DatagramChannel>>,
}

impl BootstrapPipe {
    /// The carrier this one becomes once an Establish finished on it in
    /// `mode` (its secure first pipe, its handshake exporter, and in Sealed
    /// its Sealed records), its receipts aside: what parameters carried in
    /// the handshake are made for. The carrier the listener is handed must
    /// match it ([`Self::same_shape`]).
    /// `workspace` is what the driver's Sealed writer holds for the session.
    pub(crate) fn established(
        mut self,
        mode: crate::proto::seal::RecordMode,
        workspace: u64,
    ) -> Self {
        let shape = &mut self.shape;
        shape.exporter = true;
        shape.first_mode = Some(mode);
        if mode == crate::proto::seal::RecordMode::Sealed {
            let lower = shape
                .outbound
                .or(shape.inbound)
                .unwrap_or(Framing::ByteStream);
            let overhead = handle::sealed_overhead(lower);
            self.write_overhead = self.write_overhead.saturating_add(overhead);
            shape.max_record = Some(handle::sealed_max_record(shape.max_record, overhead));
            shape.inbound = shape.inbound.map(|_| Framing::Records);
            shape.outbound = shape.outbound.map(|_| Framing::Records);
            // A Sealed writer works in its workspace; it hides the connection.
            shape.memory = Some(if shape.outbound.is_some() {
                workspace
            } else {
                0
            });
            self.lanes = false;
            #[cfg(feature = "tokio")]
            {
                self.channel = None;
            }
        }
        self
    }

    /// Whether parameters made for `self` suit the carrier `other` describes:
    /// the same shape, the receipts of its handshake aside.
    pub(crate) fn same_shape(&self, other: &Self) -> bool {
        let (a, b) = (&self.shape, &other.shape);
        a.exporter == b.exporter
            && a.max_record == b.max_record
            && a.memory == b.memory
            && a.first_mode == b.first_mode
            && a.inbound == b.inbound
            && a.outbound == b.outbound
            && self.write_overhead == other.write_overhead
            && self.lanes == other.lanes
    }
}

/// The core of a session on the carrier `pipe` describes, with what the
/// carrier offers that its parameters announce, and before any I/O. When the
/// peer holds the parameters already, the core takes them over; what the
/// session then owes to the offered record follows with [`Offer::transfer`].
pub(crate) fn bootstrap_core(
    pipe: &BootstrapPipe,
    config: Arc<Config>,
    (role, transport): (Role, Option<Role>),
    locator: Option<&[u8]>,
    listener_budget: Option<Arc<Ledger>>,
    promise: Promise<'_>,
    now: Instant,
) -> Result<SessionCore, ConnectError> {
    let mut core = handle::bootstrap_core(
        config,
        (role, transport),
        locator,
        &pipe.shape,
        listener_budget,
        promise,
        now,
    )?;
    // As `CarrierInfo::describe` will: the first record is shaped and sized
    // by these.
    core.set_pipe_carrier(PipeId(0), pipe.kind);
    core.set_pipe_variant(PipeId(0), pipe.variant.clone());
    core.set_pipe_write_overhead(PipeId(0), pipe.write_overhead);
    core.set_pipe_reports_failure(PipeId(0), pipe.reports_failure);
    if let Some(max) = pipe.shape.max_record {
        let _ = core.set_pipe_max_record(PipeId(0), max);
    }
    core.set_pipe_admitted(PipeId(0), pipe.admitted.clone());
    core.set_pipe_low_water(PipeId(0), pipe.low_water);
    core.set_pipe_lanes(PipeId(0), pipe.lanes);
    #[cfg(feature = "tokio")]
    if let Some(ch) = pipe
        .channel
        .as_ref()
        .filter(|_| core.config().enable_datagrams)
    {
        let (capacity, room) = ch.datagram_capacity();
        core.set_pipe_channel(PipeId(0), ch.channel_prefix(), capacity, room);
    }
    Ok(core)
}

/// What of a listener the setups of its carriers share.
pub(crate) struct SetupHost {
    pub(crate) config: Arc<Config>,
    pub(crate) offer_config: Option<OfferConfigFn>,
    pub(crate) session_config: Option<SessionConfigFn>,
    pub(crate) on_abandon: Option<AbandonFn>,
    pub(crate) logger: Option<Logger>,
    pub(crate) instance_id: Vec<u8>,
    pub(crate) ledger: Arc<Ledger>,
    pub(crate) pending: Arc<PendingLocators>,
}

impl SetupHost {
    pub(crate) fn new(
        config: Arc<Config>,
        limits: &crate::ListenerConfig,
        ledger: Arc<Ledger>,
        pending: Arc<PendingLocators>,
    ) -> Self {
        Self {
            config,
            offer_config: limits.offer_config.clone(),
            session_config: limits.session_config.clone(),
            on_abandon: limits.on_abandon.clone(),
            logger: limits.logger.clone(),
            instance_id: limits.instance_id.clone(),
            ledger,
            pending,
        }
    }

    fn log(&self, message: &str) {
        if let Some(l) = &self.logger {
            l.log(LogLevel::Warn, message);
        }
    }

    /// The new session on `carrier` never reaches `accept`.
    fn abandoned(&self, carrier: &CarrierIdentity, why: &HandleError) {
        if let Some(f) = &self.on_abandon
            && !f.tell(carrier, why)
        {
            self.log("zmux: on_abandon panicked");
        }
    }

    /// Runs `plan`, which asks what the configuration brings along (a shaping
    /// budget, a shaper): `None` when the host's code panicked.
    fn run<T>(&self, plan: impl FnOnce() -> T) -> Option<T> {
        let done = crate::proto::decision::host(plan);
        if done.is_none() {
            self.log("zmux: host code panicked in a carrier's setup");
        }
        done
    }

    /// A configuration a hook selected, as one of this listener.
    fn selected(&self, hook: &str, config: Config) -> Result<Arc<Config>, HandleError> {
        config
            .inbound(&self.config.runtime.clock_domain)
            .map(Arc::new)
            .map_err(|e| {
                self.log(&format!(
                    "zmux: {hook} returned an invalid configuration ({e})"
                ));
                HandleError::InvalidConfig(e)
            })
    }
}

/// A listener, as its carriers' setups see it. It is called outside every
/// lock of a setup.
pub(crate) trait SetupListener: Send + Sync {
    /// The time on the listener's clock.
    fn now(&self) -> Instant;
    fn sample(&self, carrier: &CarrierSetup);
    fn shutdown_reason(&self) -> Option<bytes::Bytes>;
    fn host(&self) -> &Arc<SetupHost>;
    /// Counts a carrier the listener did not use.
    fn count(&self, why: &HandleError);
}

/// How far the parameters went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// Planned; no byte is out.
    No,
    /// The carrier may have taken some of it.
    Partly,
    Whole,
}

/// Parameters planned on the carrier.
struct Offered {
    sent: Sent,
    /// Inside a handshake: the carrier that comes out of it must match.
    carried: bool,
    /// `None` while the session that takes it over is made.
    plan: Option<Box<Plan>>,
}

struct Plan {
    offer: Offer,
    pipe: BootstrapPipe,
    /// Joins that name the offered Locator wait while this is held.
    _hold: Option<PendingLocator>,
}

/// How far the carrier's new session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// None is known yet.
    Carrier,
    /// The carrier starts one: it ends in `accept` or is abandoned.
    Identified,
    /// Its configuration is selected.
    Selected,
    /// It is registered and owns the carrier and its close.
    Adopted,
    /// The setup ended.
    Over,
}

impl Stage {
    /// Whether a session would be abandoned here.
    fn pending(self) -> bool {
        matches!(self, Self::Identified | Self::Selected | Self::Adopted)
    }
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about one setup"
)]
struct Bootstrap {
    listener: Arc<dyn SetupListener>,
    carrier: CarrierIdentity,
    /// The configuration in force: the listener's, then the offered one,
    /// then the selected one.
    config: Arc<Config>,
    /// No handshake takes the parameters along.
    late: bool,
    /// `offer_config` was asked, or the selection came first.
    based: bool,
    offered: Option<Offered>,
    /// A secure handshake authenticated the client of this carrier.
    authenticated: bool,
    /// The carrier is the secure one its handshake made, whether or not the
    /// host took the client.
    secured: bool,
    admission: Option<Result<(), bytes::Bytes>>,
    stage: Stage,
    /// The host's value for the offered configuration.
    offer_value: Option<crate::AdmittedValue>,
    /// What a handshake inside the carrier refused its client with.
    refusal: Option<RefusalError>,
    ending: Option<Ending>,
    /// The listener counted the carrier, or something else counts it.
    counted: bool,
}

impl Bootstrap {
    /// The carrier starts a new session: what an offer holds is the
    /// session's from now on.
    fn identified(&mut self) {
        self.stage = Stage::Identified;
        if let Some(plan) = self.offered.as_mut().and_then(|o| o.plan.as_mut()) {
            plan.offer.identified();
        }
    }

    fn sample(&mut self, core: &ListenerCore) {
        self.admission
            .get_or_insert_with(|| core.bootstrap_refusal().map_or(Ok(()), Err));
    }

    /// Ends the setup, once, as `ending` or as decided before: the one place
    /// that says what the listener counts and the host is told.
    fn end(&mut self, ending: Ending) -> Ended {
        let ending = self.ending.get_or_insert(ending).clone();
        let stage = std::mem::replace(&mut self.stage, Stage::Over);
        let abandoned = ending.result().err().filter(|_| stage.pending());
        Ended {
            offered: self.offered.take(),
            owned: stage == Stage::Adopted,
            abandoned: abandoned.map(|why| (self.carrier.clone(), why)),
            ending,
        }
    }

    /// Whether the caller counts the carrier.
    fn counts(&mut self) -> bool {
        !std::mem::replace(&mut self.counted, true)
    }
}

impl Drop for Bootstrap {
    /// The last owner gave the carrier up, or ended it and left the count.
    fn drop(&mut self) {
        let ended = self.end(Ending::stopped());
        if self.counts() {
            let why = ended.ending.result().err();
            self.listener.count(&why.unwrap_or(HandleError::Refused));
        }
        ended.tell(self.listener.host());
    }
}

/// What [`Bootstrap::end`] took out of a setup, handled outside its lock.
struct Ended {
    ending: Ending,
    offered: Option<Offered>,
    /// A registered session owns the carrier and its close.
    owned: bool,
    /// The new session that never reaches `accept`, and why.
    abandoned: Option<(CarrierIdentity, HandleError)>,
}

impl Ended {
    fn tell(&self, host: &SetupHost) {
        if let Some((carrier, why)) = &self.abandoned {
            host.abandoned(carrier, why);
        }
    }
}

/// The end of the setup of a session that could not be started.
pub(crate) fn unstarted(error: &ConnectError) -> Ending {
    match error {
        ConnectError::MemoryBudget => Ending::Refused(Close::REFUSED, HandleError::Refused),
        ConnectError::InvalidConfig(e) if *e == crate::shaping::ShapingBudget::PANICKED => {
            Ending::host_failed("the shaping budget panicked")
        }
        _ => Ending::rejected(),
    }
}

/// A published session that `accept` has not returned yet. Dropped, it
/// closes the session, then tells a host that asked; drop it outside the
/// listener's lock.
pub(crate) struct Queued<S> {
    pub(crate) session: S,
    owed: Owed,
}

impl<S> Queued<S> {
    /// The host takes the session.
    pub(crate) fn accept(mut self) -> S {
        self.owed.0 = None;
        self.session
    }
}

/// What the host of a queued session is told unless it accepts it.
struct Owed(Option<Box<(Arc<SetupHost>, CarrierIdentity)>>);

impl Drop for Owed {
    fn drop(&mut self) {
        if let Some(owed) = self.0.take() {
            owed.0.abandoned(&owed.1, &HandleError::Refused);
        }
    }
}

/// What the end of a setup leaves to the driver.
pub(crate) struct Finish {
    /// The setup's result, as the listener reports and counts it.
    pub(crate) result: Result<(), HandleError>,
    /// The units that end the carrier, to write within the close bound.
    pub(crate) units: Vec<Vec<u8>>,
}

/// One carrier's setup: the only entry to its step, its parameters and its
/// refusal, shared by the listener, the carrier adapters that write while
/// the outer handshake runs and the transforms that run a handshake inside
/// the carrier. Every clone is the same setup, whose result is counted and
/// told once: by the first that ends it, or when the last clone is dropped.
/// Its lock guards its state only. Host code (hooks, shaping budgets and
/// shapers, the logger) runs between two critical sections: what it needs is
/// taken out, and what it made is kept unless the setup ended meanwhile.
#[doc(hidden)]
#[derive(Clone)]
pub struct CarrierSetup {
    listener: Arc<dyn SetupListener>,
    state: Arc<Mutex<Bootstrap>>,
    pub(crate) clock: SetupClock,
}

impl std::fmt::Debug for CarrierSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("CarrierSetup").field(&self.clock).finish()
    }
}

impl CarrierSetup {
    pub(crate) fn new(
        listener: Arc<dyn SetupListener>,
        clock: SetupClock,
        carrier: CarrierIdentity,
    ) -> Self {
        let config = listener.host().config.clone();
        Self {
            state: Arc::new(Mutex::new(Bootstrap {
                listener: listener.clone(),
                carrier,
                config,
                late: false,
                based: false,
                offered: None,
                authenticated: false,
                secured: false,
                admission: None,
                stage: Stage::Carrier,
                offer_value: None,
                refusal: None,
                ending: None,
                counted: false,
            })),
            listener,
            clock,
        }
    }

    fn lock(&self) -> ListenerLock<'_, Bootstrap> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .into()
    }

    /// The host of the listener.
    fn host(&self) -> &Arc<SetupHost> {
        self.listener.host()
    }

    /// The listener's clock.
    #[cfg(feature = "blocking")]
    pub(crate) fn clock_domain(&self) -> crate::ClockDomain {
        self.host().config.runtime.clock_domain.clone()
    }

    pub(super) fn now(&self) -> Instant {
        self.listener.now()
    }

    /// Describes the carrier, whose outer handshake may still run.
    pub(crate) fn describe(&self, change: impl FnOnce(&mut CarrierIdentity)) {
        change(&mut self.lock().carrier);
    }

    /// The client hello of a TLS handshake that still runs: its server name
    /// and the application protocol it will have.
    #[must_use]
    pub fn with_tls(self, tls: &crate::TlsState) -> Self {
        self.describe_tls(tls);
        self
    }

    /// [`Self::with_tls`] for the listener itself.
    pub(crate) fn describe_tls(&self, tls: &crate::TlsState) {
        self.describe(|c| {
            let info = std::mem::take(&mut c.info);
            c.info = info
                .with_alpn(tls.alpn.as_deref())
                .with_server_name(tls.server_name.as_deref());
        });
    }

    /// What is known of the outer carrier.
    #[cfg(feature = "tokio")]
    pub(crate) fn info(&self) -> crate::CarrierInfo {
        self.lock().carrier.info.clone()
    }

    /// The handshake a transform runs on the carrier starts.
    pub fn begin_handshake(&self) {
        self.clock.begin_handshake(self.now());
    }

    /// The host commits an authenticated client. `false` when the handshake
    /// expired before: the client is refused, nothing is committed.
    #[must_use]
    pub fn begin_commit(&self) -> bool {
        self.clock.begin_commit(self.now())
    }

    /// A pair keeps its decision through authentication and classification.
    pub(crate) fn sample(&self, core: &ListenerCore) {
        self.lock().sample(core);
    }

    /// Classify and sample under the same listener lock, before waiting for the writer.
    pub(crate) fn classify(
        &self,
        core: &mut ListenerCore,
        id: CarrierId,
        framing: Framing,
        bytes: &[u8],
        now: Instant,
    ) -> Classified {
        // The watchdog takes this same lock before committing an expiry.
        let mut b = self.lock();
        if b.ending.is_some() {
            return Classified::Reject;
        }
        if let Some(bound) = self.clock.expired(now) {
            b.ending.get_or_insert_with(|| Ending::lapsed(bound));
            return Classified::Reject;
        }
        let first = match framing {
            Framing::Records => core.message(id, bytes, now),
            Framing::ByteStream => core.data(id, bytes, now),
        };
        // Retire the first-record timer before releasing the decision lock.
        match first {
            Classified::NeedMore => {}
            Classified::Join { .. } => self.clock.await_locator(),
            _ => self.clock.identify(),
        }
        if matches!(first, Classified::NewSession { .. }) {
            b.sample(core);
            if b.stage == Stage::Carrier {
                b.identified();
                let identity = &mut b.carrier;
                identity.admitted.clone_from(&identity.entry);
            }
        }
        first
    }

    /// Claim the expiry under the classification lock. An existing decision
    /// means the watchdog is now bounding the close itself.
    #[cfg(feature = "blocking")]
    pub(super) fn expire(&self, now: Instant) -> Result<Option<Ending>, ()> {
        let mut b = self.lock();
        if b.ending.is_some() {
            return Err(());
        }
        b.ending = self.clock.expired(now).map(Ending::lapsed);
        Ok(b.ending.clone())
    }

    /// The host committed the client the transform's handshake authenticated,
    /// `admitted` its value: the carrier starts a new session, and whatever
    /// ends the setup before `accept` tells the host.
    pub fn authenticated(&self, admitted: &crate::AdmittedValue) {
        let now = self.now();
        self.listener.sample(self);
        let mut b = self.lock();
        b.authenticated = true;
        b.secured = true;
        b.carrier.admitted = Some(admitted.clone());
        b.identified();
        drop(b);
        self.clock.restart(now);
    }

    /// The host refused the client a transform's handshake authenticated.
    /// Whether the client is told, for which the transform hands back the
    /// finished carrier: when it holds the parameters, and always of an
    /// application close.
    #[must_use]
    pub fn refuse(&self, refusal: RefusalError) -> bool {
        let mut b = self.lock();
        let sent = b.offered.as_ref().is_some_and(|o| o.sent == Sent::Whole);
        let told = sent || matches!(refusal, RefusalError::Application { .. });
        b.secured = true;
        b.refusal = Some(refusal);
        told
    }

    /// How a transform's refusal ends the setup: with the close owed on the
    /// finished carrier ([`Self::refuse`]), else silently.
    pub(crate) fn refused(&self) -> Ending {
        let mut b = self.lock();
        let sent = b.offered.as_ref().is_some_and(|o| o.sent == Sent::Whole);
        match b.refusal.take().map(Ending::host_refused) {
            Some(Ending::Closed(_, why)) if !sent => Ending::Silent(why),
            Some(ending) => ending,
            None => Ending::Silent(HandleError::Rejected),
        }
    }

    /// Plans the parameters for the carrier `pipe` describes: the units to
    /// write, in order. `None` when none are offered: this carrier cannot
    /// have the configured one. An error refuses the carrier before any byte.
    pub(crate) fn offer(
        &self,
        pipe: BootstrapPipe,
        layer: Option<SecureLayer>,
    ) -> Result<Option<Vec<Vec<u8>>>, HandleError> {
        self.plan(pipe, layer).inspect_err(|e| {
            self.decide(Ending::Silent(e.clone()));
        })
    }

    fn plan(
        &self,
        pipe: BootstrapPipe,
        layer: Option<SecureLayer>,
    ) -> Result<Option<Vec<Vec<u8>>>, HandleError> {
        let carried = layer.is_some();
        let (request, known) = {
            let mut b = self.lock();
            if b.offered.is_some() {
                return Err(HandleError::SetupFailed);
            }
            if carried && b.late {
                return Ok(None);
            }
            let ask = !std::mem::replace(&mut b.based, true);
            let mut identity = b.carrier.clone();
            identity.admitted.clone_from(&identity.entry);
            let request = ask.then_some(OfferRequest {
                carrier: identity,
                layer,
            });
            (request, b.stage.pending())
        };
        let host = self.host();
        let based = match (&host.offer_config, &request) {
            (Some(f), Some(request)) => match f.ask(request) {
                Ok(None) => None,
                Ok(Some((config, value))) => {
                    let config = host.selected("offer_config", config)?;
                    Some((config, value))
                }
                Err(refusal) => {
                    host.log(&format!("zmux: offer_config failed: {refusal}"));
                    return Err(HandleError::HostRefused(Box::new(refusal)));
                }
            },
            _ => None,
        };
        let config = {
            let mut b = self.lock();
            let replaced = based.map(|(config, value)| {
                b.offer_value = value;
                std::mem::replace(&mut b.config, config)
            });
            let config = b.config.clone();
            drop(b);
            drop(replaced);
            config
        };
        let now = self.now();
        let locator = own_locator(&config, &host.instance_id);
        let planned = host.run(|| {
            Offer::plan(&config, carried, now, |candidate, share| {
                bootstrap_core(
                    &pipe,
                    candidate,
                    (Role::Server, Some(Role::Server)),
                    locator.as_deref(),
                    Some(host.ledger.clone()),
                    // A session known already is no offer to a stranger.
                    if known {
                        Promise::None
                    } else {
                        Promise::Offer(share)
                    },
                    now,
                )
            })
        });
        let offer = match planned {
            Some(Ok(offer)) => offer,
            Some(Err(_)) => return Ok(None),
            None => {
                let failed = RefusalError::failed("a hook of the configuration panicked");
                return Err(HandleError::HostRefused(Box::new(failed)));
            }
        };
        let units = offer.units();
        // A peer can use the Locator as soon as it has the parameters.
        let hold =
            (!offer.locator().is_empty()).then(|| host.pending.hold(offer.locator().to_vec()));
        let offered = Offered {
            sent: Sent::No,
            carried,
            plan: Some(Box::new(Plan {
                offer,
                pipe,
                _hold: hold,
            })),
        };
        let mut b = self.lock();
        if let Some(Err(why)) = b.ending.as_ref().map(Ending::result) {
            drop(b);
            return Err(why);
        }
        b.offered = Some(offered);
        Ok(Some(units))
    }

    /// A handshake inside the carrier does not take the parameters along:
    /// what the carrier is decides first whether a session may start on it.
    #[cfg(feature = "tokio")]
    pub(crate) fn offer_late(&self) {
        self.lock().late = true;
    }

    /// How long the plan of the parameters holds them back: their writer
    /// waits before [`Self::sending`].
    #[must_use]
    pub fn offer_delay(&self) -> std::time::Duration {
        let b = self.lock();
        let plan = b.offered.as_ref().and_then(|o| o.plan.as_ref());
        plan.map(|p| p.offer.delay()).unwrap_or_default()
    }

    /// The planned parameters are not sent after all.
    pub fn withdraw(&self) {
        let withdrawn = self.lock().offered.take_if(|o| o.sent == Sent::No);
        drop(withdrawn);
    }

    /// The carrier takes the first byte of the parameters now, unless the
    /// setup ended.
    #[must_use]
    pub fn sending(&self) -> bool {
        let now = self.now();
        let mut b = self.lock();
        let open = b.ending.is_none();
        let offered = b.offered.as_mut().filter(|_| open);
        let Some((sent, plan)) = offered.and_then(|o| Some((&mut o.sent, o.plan.as_mut()?))) else {
            return false;
        };
        plan.offer.dispatched(now);
        *sent = Sent::Partly;
        true
    }

    /// The carrier took the parameters whole.
    pub fn sent(&self) {
        if let Some(o) = self.lock().offered.as_mut() {
            o.sent = Sent::Whole;
        }
    }

    /// Whether parameters were planned on this carrier.
    pub(crate) fn has_offer(&self) -> bool {
        self.lock().offered.is_some()
    }

    /// Whether the carrier took the parameters in part only.
    pub(crate) fn torn(&self) -> bool {
        self.lock()
            .offered
            .as_ref()
            .is_some_and(|o| o.sent == Sent::Partly)
    }

    /// Whether a transform authenticated the client.
    pub(crate) fn is_authenticated(&self) -> bool {
        self.lock().authenticated
    }

    /// Checks the carrier `pipe` a transform made of `before`: one that
    /// carried the parameters is the one they were made for, and only a
    /// handshake that authenticated the client changes the framing or
    /// secures the first pipe.
    pub(crate) fn check(&self, before: &BootstrapPipe, pipe: &BootstrapPipe) -> bool {
        let b = self.lock();
        let kind = |p: &BootstrapPipe| (p.shape.first_mode, p.shape.inbound, p.shape.outbound);
        (b.authenticated || kind(pipe) == kind(before))
            && b.offered.as_ref().filter(|o| o.carried).is_none_or(|o| {
                b.authenticated && o.plan.as_ref().is_some_and(|p| p.pipe.same_shape(pipe))
            })
    }

    /// The carrier starts a new session, whose configuration is selected
    /// now: the hook to ask, if there is one. `admitted` is the peer the
    /// carrier authenticated.
    pub(crate) fn identify(
        &self,
        admitted: Option<crate::AdmittedValue>,
    ) -> Result<Option<(SessionConfigFn, SessionRequest)>, Ending> {
        self.clock.identify();
        let mut b = self.lock();
        b.identified();
        b.carrier.admitted = admitted
            .or_else(|| b.carrier.admitted.take())
            .or_else(|| b.carrier.entry.clone());
        if let Some(Err(reason)) = &b.admission {
            return Err(Self::drained(reason.clone()));
        }
        let Some(ask) = self.host().session_config.clone() else {
            return Ok(None);
        };
        let offered = b.offered.is_some().then(|| (*b.config).clone());
        let request = SessionRequest {
            carrier: b.carrier.clone(),
            offer_value: b.offer_value.take().filter(|_| offered.is_some()),
            offered,
        };
        Ok(Some((ask, request)))
    }

    /// Takes the hook's answer: `None` when the hook panicked.
    pub(crate) fn select(&self, answer: Option<ConfigAnswer>) -> Result<(), Ending> {
        let host = self.host();
        let refused = |why: &str| host.log(&format!("zmux: session_config {why}"));
        let config = match answer {
            Some(Ok(None)) => None,
            Some(Ok(Some(config))) => Some(
                host.selected("session_config", config)
                    .map_err(|e| Ending::Closed(Close::REFUSED, e))?,
            ),
            Some(Err(refusal)) => {
                refused(&format!("failed: {refusal}"));
                return Err(Ending::host_refused(refusal));
            }
            None => {
                refused("panicked");
                return Err(Ending::host_failed("session_config panicked"));
            }
        };
        let mut b = self.lock();
        if let Some(ending) = &b.ending {
            return Err(ending.clone());
        }
        let replaced = config.map(|config| std::mem::replace(&mut b.config, config));
        b.stage = Stage::Selected;
        // What follows is this session's, not another offer's.
        b.based = true;
        drop(b);
        drop(replaced);
        Ok(())
    }

    /// Whether the session's configuration is selected.
    pub(crate) fn is_selected(&self) -> bool {
        self.lock().stage == Stage::Selected
    }

    /// The new session's core on the carrier `pipe` describes, which holds
    /// the parameters the peer was sent and the session handshake's
    /// deadline. A registered session owns the carrier ([`Self::adopt`]).
    pub(crate) fn core(&self, pipe: &BootstrapPipe) -> Result<SessionCore, Ending> {
        if let Some(reason) = self.shutdown_reason() {
            return Err(Self::drained(reason));
        }
        let (config, mut plan) = {
            let mut b = self.lock();
            let plan = b.offered.as_mut().and_then(|o| o.plan.take());
            (b.config.clone(), plan)
        };
        let made = self.make_core(pipe, config, plan.as_deref_mut());
        let mut b = self.lock();
        let made = match &b.ending {
            Some(ending) => Err(ending.clone()),
            None => made,
        };
        // Without a session, the close still follows the parameters.
        if made.is_err() {
            if let Some(o) = b.offered.as_mut() {
                o.plan = plan;
            }
            drop(b);
            return made;
        }
        drop(b);
        let mut core = made?;
        if let Some(plan) = &mut plan {
            plan.offer.transfer(&mut core);
        }
        core.set_handshake_deadline(self.clock.handshake_deadline());
        // The plan holds the Locator until the session is registered.
        if let Some(o) = self.lock().offered.as_mut() {
            o.plan = plan;
        }
        Ok(core)
    }

    /// Makes the core of [`Self::core`], outside the lock.
    fn make_core(
        &self,
        pipe: &BootstrapPipe,
        config: Arc<Config>,
        plan: Option<&mut Plan>,
    ) -> Result<SessionCore, Ending> {
        let host = self.host();
        if plan.as_ref().is_some_and(|p| !p.pipe.same_shape(pipe)) {
            host.log("zmux: a carrier is not the one its parameters were made for");
            return Err(Ending::Closed(Close::INTERNAL, HandleError::SetupFailed));
        }
        let (locator, ledger) = if plan.is_some() {
            (None, None)
        } else {
            (
                own_locator(&config, &host.instance_id),
                Some(host.ledger.clone()),
            )
        };
        let now = self.now();
        let roles = (Role::Server, Some(Role::Server));
        let promise = plan.map_or(Promise::None, |p| Promise::Made(&mut p.offer));
        host.run(|| {
            bootstrap_core(
                pipe,
                config,
                roles,
                locator.as_deref(),
                ledger,
                promise,
                now,
            )
        })
        .ok_or_else(|| Ending::host_failed("a hook of the configuration panicked"))?
        .map_err(|e| {
            host.log(&format!("zmux: a new session was refused ({e})"));
            unstarted(&e)
        })
    }

    /// The session is registered: it owns the carrier and its close, and
    /// joins find its Locator.
    pub(crate) fn adopt<D: Driver>(&self, shared: &Shared<D>) {
        let mut b = self.lock();
        b.stage = Stage::Adopted;
        let offered = b.offered.take();
        drop(b);
        drop(offered);
        // Shutdown may have taken its snapshot while the core was being built.
        if let Some(reason) = self.shutdown_reason() {
            shared.close_unaccepted(Some(reason));
        }
    }

    pub(crate) fn shutdown_reason(&self) -> Option<bytes::Bytes> {
        self.listener.shutdown_reason()
    }

    fn drained(reason: bytes::Bytes) -> Ending {
        Ending::Refused(
            Close::Transport(crate::TransportErrorCode::CONNECTION_REFUSED, reason),
            HandleError::Refused,
        )
    }

    /// Fixes how the setup ends, unless it is fixed: parameters not begun
    /// stay unsent.
    pub(crate) fn decide(&self, ending: Ending) -> Ending {
        self.lock().ending.get_or_insert(ending).clone()
    }

    /// How the setup ends, once that is fixed.
    pub(crate) fn decided(&self) -> Option<Ending> {
        self.lock().ending.clone()
    }

    /// Ends the setup, once, as `ending` or as decided before, and counts a
    /// carrier that was not used: nothing the peer does with the close
    /// changes its result. `writer` is
    /// the carrier's when it can still be written, with the messages of the
    /// handshake that ran inside it.
    pub(crate) fn finish(
        &self,
        ending: Ending,
        writer: Option<(Framing, &crate::shaping::EstablishReceipts)>,
    ) -> Finish {
        let now = self.now();
        let shutdown = self.shutdown_reason();
        let mut b = self.lock();
        if b.stage.pending()
            && let Some(reason) = shutdown
            && matches!(
                b.ending.as_ref().unwrap_or(&ending),
                Ending::Closed(..) | Ending::Silent(HandleError::Refused)
            )
        {
            b.ending = Some(Self::drained(reason));
        }
        let mut ended = b.end(ending);
        let config = b.config.clone();
        let secure = b.secured;
        drop(b);
        let result = ended.ending.result();
        let offered = ended.offered.take();
        let units = writer
            .filter(|_| !ended.owned)
            .map(|writer| close_after(&ended.ending, offered, writer, now, &config, secure))
            .unwrap_or_default();
        if let Err(why) = &result {
            self.count(why);
        }
        ended.tell(self.host());
        Finish { result, units }
    }

    /// The driver is done with the carrier: what its setup did not end
    /// itself ends as `result` says.
    pub(crate) fn conclude(&self, result: &Result<(), HandleError>) {
        match result {
            Ok(()) => self.settle(),
            Err(why) => {
                self.finish(Ending::Silent(why.clone()), None);
                // Handed off, it is the join or the lane that failed.
                self.count(why);
            }
        }
    }

    /// The carrier was not used, as `why` says: counted once, with the first
    /// that says so.
    pub(crate) fn count(&self, why: &HandleError) {
        let counts = self.lock().counts();
        if counts {
            self.listener.count(why);
        }
    }

    /// The carrier counts elsewhere, or nowhere.
    pub(crate) fn settle(&self) {
        self.lock().counted = true;
    }

    /// The carrier is the other half of `first` from now on, whose setup is
    /// both halves' and has their one result.
    #[cfg(feature = "tokio")]
    pub(crate) fn merge(&self, first: &Self, now: Instant) {
        first.clock.pair(&self.clock, now);
        let ended = {
            let mut b = self.lock();
            b.counted = true;
            b.end(Ending::HandedOff)
        };
        drop(ended);
    }

    /// The carrier is a join's, which ends the setup: what it wrote so far,
    /// `messages` those of a handshake inside it, for its attachment.
    pub(crate) fn hand_off(
        &self,
        messages: crate::shaping::EstablishReceipts,
    ) -> Result<CarrierPayment, HandleError> {
        let written = {
            let b = self.lock();
            let plan = b.offered.as_ref().and_then(|o| o.plan.as_ref());
            plan.and_then(|p| p.offer.written())
        };
        self.finish(Ending::HandedOff, None).result?;
        Ok(CarrierPayment::new(messages, written))
    }

    /// The new session takes its place in the accept queue, which ends the
    /// setup. Calls nothing of the host's: the listener is locked.
    pub(crate) fn publish<S>(&self, session: S) -> Queued<S> {
        let host = self.host();
        let mut b = self.lock();
        b.ending = Some(Ending::Published);
        b.stage = Stage::Over;
        b.counted = true;
        let observed = host.on_abandon.is_some();
        let owed = observed.then(|| Box::new((host.clone(), std::mem::take(&mut b.carrier))));
        Queued {
            session,
            owed: Owed(owed),
        }
    }
}

/// The units that end a carrier no session owns, as `ending` says, behind
/// the parameters `offered` on it.
fn close_after(
    ending: &Ending,
    offered: Option<Offered>,
    (framing, messages): (Framing, &crate::shaping::EstablishReceipts),
    now: Instant,
    config: &Config,
    secure: bool,
) -> Vec<Vec<u8>> {
    let (close, unsent) = match ending {
        Ending::Refused(close, _) => (close, true),
        Ending::Closed(close, _) => (close, false),
        _ => return Vec::new(),
    };
    let mut units = Vec::new();
    let Some(offered) = offered else {
        if unsent {
            return super::setup::bootstrap_refusal_records(framing, close, config, secure);
        }
        return units;
    };
    let Some(mut plan) = offered.plan else {
        return units;
    };
    match offered.sent {
        Sent::Whole => {}
        Sent::No if unsent => {
            units = plan.offer.units();
            plan.offer.dispatched(now);
        }
        Sent::No | Sent::Partly => return units,
    }
    // The shaper of the parameters also shapes the close.
    let closed = crate::proto::decision::host(|| plan.offer.close(close, messages, now));
    units.extend(closed.unwrap_or_default());
    units
}

/// Each session of a listener has its own locator unless one is configured.
fn own_locator(config: &Config, instance_id: &[u8]) -> Option<Vec<u8>> {
    (config.offers_multipath() && config.own_locator().is_empty())
        .then(|| crate::proto::listener::random_locator(instance_id))
}

/// The session a Join names, looked up as it is classified: from here the
/// join timeout of that session bounds it, or the listener's own one while
/// the session is not published.
pub(super) fn join_target<D: Driver>(
    clock: &SetupClock,
    (locators, live, config): (
        &handle::LocatorTable<Shared<D>>,
        &super::setup::Sessions<D>,
        &Config,
    ),
    locator: &[u8],
) -> Option<Arc<Shared<D>>> {
    let now = config.runtime.clock_domain.now_with(D::now);
    let session = locators.get(locator);
    let timeout = match &session {
        Some(s) => live
            .published(s.id)
            .then(|| s.lock().core.config().timeouts.join_timeout),
        None => (!locators.pending.is_pending(locator)).then_some(config.timeouts.join_timeout),
    };
    clock.begin_join(now, timeout);
    session
}
