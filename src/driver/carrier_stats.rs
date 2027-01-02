//! Read-driven connection statistics. Native queries never hold driver or cache locks.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak, mpsc};
use std::time::{Duration, Instant};
#[cfg(feature = "tokio")]
use std::{any::TypeId, collections::HashMap};

use crate::atomic::AtomicU64;
use crate::proto::session::{CarrierLoss, CounterSample, after, flow_life};
use crate::{
    CarrierConnId, CarrierCounters, CarrierRoute, CarrierSample, CarrierSource, Loss, LossUnit,
    Reading,
};

enum Query {
    Tcp(Weak<std::net::TcpStream>),
    Adapter(Box<dyn Fn() -> Option<CarrierCounters> + Send + Sync>),
}

impl Query {
    #[cfg(feature = "tokio")]
    fn is_live(&self) -> bool {
        match self {
            Self::Tcp(socket) => socket.strong_count() != 0,
            Self::Adapter(_) => true,
        }
    }

    fn observe(&self) -> Option<CarrierCounters> {
        match self {
            Self::Tcp(socket) => super::tcp::TcpSocket::from_weak(socket)?.carrier_counters(),
            Self::Adapter(query) => {
                let counts: Option<Option<CarrierCounters>> =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(query)).ok();
                counts.flatten()
            }
        }
    }
}

pub(crate) struct Source {
    provider: CarrierSource,
    query: Option<Query>,
    route: Option<RouteQuery>,
    pub(super) dedicated: bool,
    #[cfg(feature = "tokio")]
    connection: Option<(ConnectionKey, CarrierConnId)>,
}

impl Default for Source {
    fn default() -> Self {
        Self {
            provider: CarrierSource::Unknown,
            query: None,
            route: None,
            dedicated: false,
            #[cfg(feature = "tokio")]
            connection: None,
        }
    }
}

impl Source {
    pub(crate) fn new(
        provider: CarrierSource,
        query: impl Fn() -> Option<CarrierCounters> + Send + Sync + 'static,
    ) -> Self {
        Self {
            provider,
            query: queryable(provider).then(|| Query::Adapter(Box::new(query))),
            route: None,
            dedicated: false,
            #[cfg(feature = "tokio")]
            connection: None,
        }
    }

    pub(crate) fn tcp(provider: CarrierSource, socket: Weak<std::net::TcpStream>) -> Self {
        Self {
            provider,
            query: queryable(provider).then_some(Query::Tcp(socket)),
            route: None,
            dedicated: true,
            #[cfg(feature = "tokio")]
            connection: None,
        }
    }

    /// The connection can move to another network path, which `route` shows.
    #[cfg(feature = "tokio")]
    pub(crate) fn set_route(&mut self, route: RouteQuery) {
        self.route = Some(route);
    }

    #[cfg(feature = "tokio")]
    pub(super) fn shared(&self) -> bool {
        self.connection.is_some()
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn set_connection(&mut self, connection: Option<CarrierConnId>) {
        if self.connection.is_none() {
            self.connection = connection.map(|id| {
                let owner = id.into_weak();
                (ConnectionKey::Allocation(owner.clone()), owner)
            });
        }
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn set_transport_identity<K: 'static>(&mut self, key: usize, owner: CarrierConnId) {
        self.connection = Some((
            ConnectionKey::Transport(TypeId::of::<K>(), key),
            owner.into_weak(),
        ));
    }

    pub(super) fn attach(self, now: fn() -> Instant) -> Option<Registration> {
        #[cfg(feature = "tokio")]
        let mut transport_owner = None;
        #[cfg(feature = "tokio")]
        let cache = match self.connection {
            Some((key, owner)) => {
                transport_owner = Some(owner.clone());
                shared_cache(key, owner)
            }
            None if self.dedicated => Arc::default(),
            None => return None,
        };
        #[cfg(not(feature = "tokio"))]
        let cache = self.dedicated.then(Arc::<Cache>::default)?;

        if let Some(route) = self.route {
            cache.follow(route);
        }
        let attached = now();
        let mut state = cache.lock();
        state.initialize_identity();
        state.users += 1;
        let query = self.query.map(Arc::new);
        #[cfg(feature = "tokio")]
        if let Some(owner) = transport_owner {
            state
                .transport_providers
                .retain(|(owner, _, query)| owner.is_live() && query.is_live());
            // Multiple socket wrappers can share one declared owner.
            if let Some(query) = &query
                && (matches!(query.as_ref(), Query::Tcp(_))
                    || !state
                        .transport_providers
                        .iter()
                        .any(|(existing, source, _)| {
                            *existing == owner && *source == self.provider
                        }))
            {
                state
                    .transport_providers
                    .push((owner, self.provider, query.clone()));
            }
        }
        if state.source.is_none()
            || (state.source == Some(CarrierSource::Unknown)
                && self.provider != CarrierSource::Unknown)
        {
            state.change_provider(self.provider);
            state.provider = query;
            if state.provider.is_none() {
                state.sampled_at = Some(attached);
            }
            cache.published();
        }
        // The first known source owns the cache for the connection's lifetime.
        drop(state);
        Some(Registration {
            cache,
            attached: AtomicBool::new(true),
        })
    }
}

fn queryable(provider: CarrierSource) -> bool {
    !matches!(
        provider,
        CarrierSource::Unknown | CarrierSource::WindowsSioTcpInfo
    )
}

#[cfg(feature = "tokio")]
#[derive(Clone, PartialEq, Eq, Hash)]
enum ConnectionKey {
    Allocation(CarrierConnId),
    Transport(TypeId, usize),
}

#[cfg(feature = "tokio")]
#[derive(Default)]
struct SharedCache {
    owners: Vec<CarrierConnId>,
    cache: Arc<Cache>,
}

#[cfg(feature = "tokio")]
#[derive(Default)]
struct Connections {
    entries: HashMap<ConnectionKey, SharedCache>,
    until_sweep: usize,
}

#[cfg(feature = "tokio")]
fn shared_cache(key: ConnectionKey, owner: CarrierConnId) -> Arc<Cache> {
    static CACHES: OnceLock<Mutex<Connections>> = OnceLock::new();
    let mut registry = CACHES
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let live = |entry: &SharedCache| entry.owners.iter().any(CarrierConnId::is_live);
    if registry.entries.get(&key).is_some_and(|entry| !live(entry)) {
        registry.entries.remove(&key);
    }
    if !registry.entries.contains_key(&key) {
        if registry.until_sweep == 0 {
            registry.entries.retain(|_, entry| live(entry));
            if registry.entries.capacity() > registry.entries.len().saturating_mul(4).max(64) {
                registry.entries.shrink_to_fit();
            }
            registry.until_sweep = registry.entries.capacity().max(64);
        }
        registry.until_sweep -= 1;
    }
    let entry = registry.entries.entry(key).or_default();
    entry.owners.retain(CarrierConnId::is_live);
    if !entry.owners.contains(&owner) {
        entry.owners.push(owner);
    }
    entry.cache.clone()
}

pub(super) struct Registration {
    pub(super) cache: Arc<Cache>,
    attached: AtomicBool,
}

impl Registration {
    pub(super) fn detach(&self) {
        let mut state = self.cache.lock();
        if self.attached.swap(false, Ordering::Relaxed) {
            state.users -= 1;
            if state.users == 0 {
                state.epoch += 1;
            }
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.detach();
    }
}

#[derive(Default)]
pub(crate) struct Cache {
    #[cfg(test)]
    native: Mutex<Option<Instant>>,
    state: Mutex<CacheState>,
    /// Changes with every completed query and every change of the source.
    publications: AtomicU32,
    /// Of a connection that can move to another network path.
    route: OnceLock<Box<Follow>>,
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cache").finish_non_exhaustive()
    }
}

pub(crate) type RouteQuery = Box<dyn Fn() -> Option<CarrierRoute> + Send + Sync>;

struct Follow {
    query: RouteQuery,
    last: Mutex<Option<CarrierRoute>>,
    /// When the route is read next, in nanoseconds since [`origin`].
    due: AtomicU64,
    /// The moves to another network path found so far.
    moves: AtomicU32,
}

/// The origin of the times kept in an atomic.
fn origin() -> Instant {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    *ORIGIN.get_or_init(Instant::now)
}

impl CarrierRoute {
    /// Whether this is another network path than `was`. Another port of the
    /// same peer is a NAT that forgot its mapping on the same path, and an
    /// unspecified address tells nothing.
    fn moved_from(&self, was: &Self) -> bool {
        let known = |at: SocketAddr| !at.ip().is_unspecified();
        let apart = |a, b| known(a) && known(b) && host(a) != host(b);
        apart(self.remote, was.remote)
            || self
                .local
                .zip(was.local)
                .is_some_and(|(now, was)| now.port() != was.port() || apart(now, was))
    }
}

/// The host of an address, without the port: an IPv4-mapped address is the
/// IPv4 one, and a link-local one counts with its interface.
fn host(at: SocketAddr) -> (IpAddr, u32) {
    let scope = match at {
        SocketAddr::V6(at) => at.scope_id(),
        SocketAddr::V4(_) => 0,
    };
    (at.ip().to_canonical(), scope)
}

/// What the pipes of a connection show of it.
pub(crate) struct View {
    pub(crate) sample: CarrierSample,
    pub(crate) loss: Reading<Loss>,
    /// What identifies the loss interval.
    pub(crate) evidence: (u64, u64),
}

/// The shortest time between two queries of a connection's counters.
const QUERY_GAP: Duration = Duration::from_secs(1);

impl Cache {
    #[cfg_attr(
        not(test),
        expect(clippy::unused_self, reason = "only tests inject a native clock")
    )]
    fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(at) = *self.native.lock().unwrap() {
            return at;
        }
        Instant::now()
    }

    #[cfg(test)]
    pub(crate) fn set_now(&self, now: Instant) {
        *self.native.lock().unwrap() = Some(now);
    }

    pub(crate) fn age(&self, sampled_at: Instant) -> Duration {
        self.now().saturating_duration_since(sampled_at)
    }

    /// What a snapshot of the moment `seen` shows when it is taken at `now`, both
    /// on `clock`. The native age is converted once per observation and clock
    /// domain.
    pub(crate) fn projected(
        &self,
        clock: &crate::ClockDomain,
        now: Instant,
        seen: Instant,
    ) -> Option<View> {
        let native = self.now();
        let key = clock.identity();
        let mut state = self.lock();
        let age = native.saturating_duration_since(state.sample()?.sampled_at);
        let at = if let Some(p) = state.projections.iter().find(|p| p.matches(key.as_ref())) {
            p.at
        } else {
            let at = now.checked_sub(age).unwrap_or(now);
            state
                .projections
                .retain(|p| p.key.as_ref().is_none_or(|key| key.strong_count() != 0));
            state.projections.push(Projection { key, at });
            at
        };
        state.view(at, seen)
    }

    /// Whether the loss interval of an earlier [`View`] with this `evidence`
    /// was neither withdrawn nor counted from other counters.
    pub(crate) fn loss_stands(&self, evidence: (u64, u64)) -> bool {
        let state = self.lock();
        state
            .interval()
            .is_some_and(|loss| (loss.version, state.generation) == evidence)
    }

    /// Whether there is a loss interval that counts something.
    pub(crate) fn has_loss(&self) -> bool {
        self.lock()
            .interval()
            .is_some_and(|loss| loss.counts.sent != 0)
    }

    /// The latest completed observation, including a gap.
    pub(crate) fn counters(&self) -> Option<CounterSample> {
        self.lock().sample()
    }

    /// A number that differs once [`counters`](Self::counters) may, read
    /// without the cache lock.
    pub(crate) fn publications(&self) -> u32 {
        self.publications.load(Ordering::Acquire)
    }

    /// Makes the connection one that can move. The first check reads where it
    /// is.
    fn follow(&self, query: RouteQuery) {
        self.route.get_or_init(|| {
            origin();
            Box::new(Follow {
                query,
                last: Mutex::default(),
                due: AtomicU64::new(0),
                moves: AtomicU32::new(0),
            })
        });
    }

    fn since_origin(&self) -> u64 {
        let elapsed = self.now().saturating_duration_since(origin());
        u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
    }

    /// Whether the connection can move.
    pub(crate) fn can_move(&self) -> bool {
        self.route.get().is_some()
    }

    /// Whether [`check_route`](Self::check_route) would read the route.
    #[cfg(feature = "tokio")]
    pub(crate) fn route_due(&self) -> bool {
        self.route
            .get()
            .is_some_and(|follow| self.since_origin() >= follow.due.load(Ordering::Acquire))
    }

    /// The moves of the connection to another network path found so far.
    pub(crate) fn moves(&self) -> u32 {
        self.route
            .get()
            .map_or(0, |follow| follow.moves.load(Ordering::Acquire))
    }

    /// Looks for a move at most once in a round trip of the connection, for
    /// reading the route takes the connection's own lock. The first check
    /// after a longer pause always reads it. The caller holds no session lock.
    #[cfg(feature = "tokio")]
    pub(crate) fn check_route(&self) {
        if !self.route_due() {
            return;
        }
        let Some(follow) = self.route.get() else {
            return;
        };
        let mut last = follow.last.lock().unwrap_or_else(PoisonError::into_inner);
        // Another user of the connection may have been first.
        if !self.route_due() {
            return;
        }
        let query = std::panic::AssertUnwindSafe(&follow.query);
        let next = std::panic::catch_unwind(query).ok().flatten();
        let wait = next.map_or(QUERY_GAP, |route| route.rtt);
        let wait = u64::try_from(wait.as_nanos()).unwrap_or(u64::MAX);
        let due = self.since_origin().saturating_add(wait).saturating_add(1);
        follow.due.store(due, Ordering::Release);
        let Some(next) = next else { return };
        if last.replace(next).is_some_and(|was| next.moved_from(&was)) {
            self.split_loss();
            follow.moves.fetch_add(1, Ordering::Release);
        }
    }

    /// What was lost between two samples on different paths describes
    /// neither: the next interval starts here.
    #[cfg(feature = "tokio")]
    fn split_loss(&self) {
        let provider = {
            let state = self.lock();
            state.live_provider().filter(|_| state.sampled_at.is_some())
        };
        let Some(provider) = provider else { return };
        let (now, counts) = (self.now(), provider.observe());
        let mut state = self.lock();
        let Some(source) = state.source else { return };
        state.withdraw();
        state.counts = None;
        state.publish(now, source, counts);
        drop(state);
        self.published();
    }

    /// The state changed: called after the change, so that a reader of the new
    /// number finds it.
    fn published(&self) {
        self.publications.fetch_add(1, Ordering::Release);
    }

    /// Refreshes the sample in the background when it is due. Returns how long
    /// until asking again can help.
    pub(crate) fn refresh(self: &Arc<Self>) -> Duration {
        let now = self.now();
        if let Some(refresh) = self.prepare(now) {
            refresh.submit();
            return QUERY_GAP;
        }
        let state = self.lock();
        state
            .queried_at
            .filter(|_| !state.in_flight)
            .map(|at| QUERY_GAP.saturating_sub(now.saturating_duration_since(at)))
            .filter(|wait| !wait.is_zero())
            .unwrap_or(QUERY_GAP)
    }

    pub(crate) fn identity(&self) -> Option<CarrierConnId> {
        let id = self.lock().carrier_id;
        (id != 0).then(|| CarrierConnId::from_sampled(id))
    }

    fn lock(&self) -> MutexGuard<'_, CacheState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(any(test, all(feature = "test-hooks", feature = "tokio")))]
    pub(super) fn read(self: &Arc<Self>, now: Instant) -> (Option<CounterSample>, Option<Refresh>) {
        (self.counters(), self.prepare(now))
    }

    #[cfg(test)]
    pub(super) fn request(self: &Arc<Self>) -> Option<Refresh> {
        self.prepare(self.now())
    }

    fn prepare(self: &Arc<Self>, now: Instant) -> Option<Refresh> {
        let mut state = self.lock();
        if state.users > 0
            && !state.in_flight
            && state
                .queried_at
                .is_none_or(|at| now.saturating_duration_since(at) >= QUERY_GAP)
            && let Some(provider) = state.live_provider()
        {
            state.in_flight = true;
            Some(Refresh {
                cache: self.clone(),
                provider,
                epoch: state.epoch,
            })
        } else {
            None
        }
    }
}

pub(super) struct Refresh {
    cache: Arc<Cache>,
    provider: Arc<Query>,
    epoch: u32,
}

impl Refresh {
    pub(super) fn submit(self) {
        static WORK: OnceLock<mpsc::Sender<Refresh>> = OnceLock::new();
        // Single flight bounds queued work to one request per connection.
        if let Err(work) = WORK.get_or_init(Self::workers).send(self) {
            work.0.publish(work.0.cache.now(), None);
        }
    }

    fn workers() -> mpsc::Sender<Self> {
        let (send, receive) = mpsc::channel();
        let receive = Arc::new(Mutex::new(receive));
        for _ in 0..4 {
            let receive = receive.clone();
            let _ = std::thread::Builder::new()
                .name("zmux-carrier-stats".into())
                .spawn(move || {
                    loop {
                        let work: Result<Refresh, _> = receive
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .recv();
                        let Ok(work) = work else { break };
                        work.run();
                    }
                });
        }
        send
    }

    pub(super) fn run(&self) {
        if self.cache.lock().epoch == self.epoch {
            let observed = self.cache.now();
            self.publish(observed, self.provider.observe());
        }
    }

    fn publish(&self, observed: Instant, counts: Option<CarrierCounters>) {
        let mut state = self.cache.lock();
        if state.epoch == self.epoch {
            let source = state.source.expect("selected provider");
            state.publish(observed, source, counts);
            self.cache.published();
        }
    }
}

impl Drop for Refresh {
    fn drop(&mut self) {
        self.cache.lock().in_flight = false;
    }
}

struct Projection {
    key: Option<Weak<dyn Send + Sync>>,
    at: Instant,
}

impl Projection {
    fn matches(&self, key: Option<&Weak<dyn Send + Sync>>) -> bool {
        match (self.key.as_ref(), key) {
            (Some(a), Some(b)) => a.ptr_eq(b),
            (None, None) => true,
            _ => false,
        }
    }
}

#[derive(Default)]
struct CacheState {
    projections: Vec<Projection>,
    provider: Option<Arc<Query>>,
    #[cfg(feature = "tokio")]
    transport_providers: Vec<(CarrierConnId, CarrierSource, Arc<Query>)>,
    in_flight: bool,
    users: u32,
    epoch: u32,
    sampled_at: Option<Instant>,
    queried_at: Option<Instant>,
    carrier_id: u64,
    generation: u64,
    source: Option<CarrierSource>,
    counts: Option<CarrierCounters>,
    loss: Option<Box<LossTracker>>,
}

#[derive(Default)]
struct LossTracker {
    version: u64,
    interval: Option<CarrierLoss>,
}

impl CacheState {
    fn interval(&self) -> Option<&CarrierLoss> {
        self.loss.as_deref()?.interval.as_ref()
    }

    /// The sample as taken `at`, on the clock of who asks.
    fn view(&self, at: Instant, now: Instant) -> Option<View> {
        let sample = self.sample()?;
        let carrier_id = CarrierConnId::from_sampled(self.carrier_id);
        let interval = self.interval();
        let loss = interval
            .filter(|loss| loss.counts.sent != 0)
            .map(|loss| {
                let CarrierCounters { unit, sent, lost } = loss.counts;
                let value = Loss {
                    sent,
                    lost,
                    unit: Some(unit),
                    carrier_id: Some(carrier_id.clone()),
                };
                let interval = loss.at.saturating_duration_since(loss.since);
                Reading::new(value, at, after(at, flow_life(interval)), interval, now)
            })
            .unwrap_or_default();
        Some(View {
            loss,
            evidence: (interval.map_or(0, |loss| loss.version), sample.generation),
            sample: CarrierSample {
                at,
                carrier_id,
                source: sample.source,
                restarts: sample.generation,
                counters: sample
                    .counts
                    .map(|counts| Reading::as_of(counts, at))
                    .unwrap_or_default(),
                min_rtt: Reading::default(),
            },
        })
    }

    fn initialize_identity(&mut self) {
        if self.carrier_id == 0 {
            self.carrier_id = CarrierConnId::sampled().get();
        }
    }

    fn live_provider(&self) -> Option<Arc<Query>> {
        #[cfg(feature = "tokio")]
        if !self.transport_providers.is_empty() {
            return self
                .transport_providers
                .iter()
                .find(|(owner, source, query)| {
                    owner.is_live() && Some(*source) == self.source && query.is_live()
                })
                .map(|(_, _, query)| query.clone());
        }
        self.provider.clone()
    }

    fn sample(&self) -> Option<CounterSample> {
        Some(CounterSample {
            generation: self.generation,
            source: self.source?,
            sampled_at: self.sampled_at?,
            counts: self.counts,
        })
    }

    fn change_provider(&mut self, source: CarrierSource) {
        self.source = Some(source);
        self.projections.clear();
        self.sampled_at = None;
        self.queried_at = None;
        self.counts = None;
        self.withdraw();
    }

    fn withdraw(&mut self) {
        if let Some(loss) = &mut self.loss
            && loss.interval.take().is_some()
        {
            loss.version += 1;
        }
    }

    fn publish(
        &mut self,
        sampled_at: Instant,
        source: CarrierSource,
        counts: Option<CarrierCounters>,
    ) {
        self.initialize_identity();
        if self.source != Some(source) {
            self.change_provider(source);
        }
        if self.queried_at.is_some_and(|at| sampled_at <= at) {
            return;
        }
        self.queried_at = Some(sampled_at);
        let Some(raw) = counts else {
            self.projections.clear();
            self.sampled_at = Some(sampled_at);
            self.counts = None;
            self.generation += 1;
            self.withdraw();
            return;
        };
        let (counts, reset) = normalize(self.counts, raw);
        if reset {
            self.generation += 1;
            self.withdraw();
        } else if let Some((since, before)) = self.sampled_at.zip(self.counts) {
            if counts.unit == before.unit && counts.sent == before.sent {
                // A retracted QUIC loss changes the baseline without renewing it.
                if counts.lost < before.lost {
                    self.counts = Some(counts);
                    self.withdraw();
                }
                return;
            }
            if counts.unit != before.unit || counts.lost < before.lost {
                self.withdraw();
            } else {
                let tracker = self.loss.get_or_insert_with(Box::default);
                tracker.interval = Some(CarrierLoss {
                    version: tracker.version,
                    since,
                    at: sampled_at,
                    counts: CarrierCounters::new(
                        counts.unit,
                        counts.sent - before.sent,
                        counts.lost - before.lost,
                    ),
                });
            }
        }
        self.projections.clear();
        self.sampled_at = Some(sampled_at);
        self.counts = Some(counts);
    }
}

// Compare widened counters so idle reads after a wrap keep their age.
fn normalize(previous: Option<CarrierCounters>, raw: CarrierCounters) -> (CarrierCounters, bool) {
    let Some(was) = previous.filter(|was| was.unit == raw.unit) else {
        return (raw, false);
    };
    match raw.unit {
        // The kernel counts these in 32 bits.
        LossUnit::TcpSegments => match (extend(was.sent, raw.sent), extend(was.lost, raw.lost)) {
            (Some(sent), Some(lost)) => (CarrierCounters::new(raw.unit, sent, lost), false),
            _ => (raw, true),
        },
        LossUnit::TcpPackets => (raw, raw.sent < was.sent || raw.lost < was.lost),
        // A packet thought lost can arrive after all.
        LossUnit::QuicPackets => (raw, raw.sent < was.sent),
    }
}

fn extend(previous: u64, current: u64) -> Option<u64> {
    const MODULUS: u64 = 1 << 32;
    const MASK: u64 = MODULUS - 1;
    let low = previous & MASK;
    if current >= low {
        Some((previous & !MASK) | current)
    } else if low >= 3 * (MODULUS / 4) && current < MODULUS / 4 {
        ((previous & !MASK) | current).checked_add(MODULUS)
    } else {
        None
    }
}

/// Test-only access to the sample cache of one connection shared by several
/// pipes, with its refreshes held until the fixture completes them.
#[cfg(all(feature = "test-hooks", feature = "tokio"))]
pub(crate) mod probe {
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Instant;

    use super::{Refresh, Registration, Source};
    use crate::{CarrierConnId, CarrierCounters, CarrierSample, CarrierSource, Loss, Reading};

    /// The shared cache of one connection, read as `Pipe::stats` reads it.
    pub struct CarrierSampleProbe {
        _connection: Arc<()>,
        paths: Vec<Registration>,
        held: Option<(Instant, Refresh)>,
        counts: Arc<Mutex<Option<CarrierCounters>>>,
        requests: u64,
    }

    impl std::fmt::Debug for CarrierSampleProbe {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("CarrierSampleProbe")
                .field("paths", &self.paths.len())
                .field("requests", &self.requests)
                .finish_non_exhaustive()
        }
    }

    impl CarrierSampleProbe {
        /// Attaches `paths` pipes to one connection whose provider reports
        /// the counters a fixture supplies.
        #[must_use]
        pub fn new(provider: CarrierSource, paths: usize, now: fn() -> Instant) -> Self {
            let connection = Arc::new(());
            let counts = Arc::new(Mutex::new(None));
            let paths = (0..paths)
                .filter_map(|_| {
                    let counts = counts.clone();
                    let mut source = Source::new(provider, move || {
                        *counts.lock().unwrap_or_else(PoisonError::into_inner)
                    });
                    source.set_connection(Some(CarrierConnId::new(&connection)));
                    source.attach(now)
                })
                .collect();
            Self {
                _connection: connection,
                paths,
                held: None,
                counts,
                requests: 0,
            }
        }

        /// Reads a pipe's sample and its loss at `now`; a refresh the
        /// read requests is held.
        ///
        /// # Panics
        /// Panics for an unknown path, or a second refresh while one is held.
        pub fn read(
            &mut self,
            path: usize,
            now: Instant,
        ) -> (Option<CarrierSample>, Reading<Loss>) {
            let cache = &self.paths[path].cache;
            let (sample, refresh) = cache.read(now);
            if let Some(refresh) = refresh {
                assert!(self.held.is_none(), "single flight");
                self.held = Some((now, refresh));
                self.requests += 1;
            }
            sample
                .and_then(|sample| cache.lock().view(sample.sampled_at, now))
                .map_or_else(Default::default, |view| (Some(view.sample), view.loss))
        }

        /// Completes the held refresh with the provider's counters; `false`
        /// without one.
        pub fn complete(&mut self, counts: CarrierCounters) -> bool {
            let Some((now, refresh)) = self.held.take() else {
                return false;
            };
            *self.counts.lock().unwrap_or_else(PoisonError::into_inner) = Some(counts);
            refresh.publish(now, refresh.provider.observe());
            true
        }

        /// The provider queries requested so far.
        #[must_use]
        pub fn requests(&self) -> u64 {
            self.requests
        }
    }
}

/// A physical carrier whose counters a test sets.
#[cfg(test)]
pub(crate) struct TestCarrier {
    registration: Registration,
    counts: Arc<Mutex<Option<CarrierCounters>>>,
}

#[cfg(test)]
impl TestCarrier {
    pub(crate) fn new(provider: CarrierSource) -> Self {
        let counts = Arc::new(Mutex::new(None));
        let set = counts.clone();
        Self {
            counts,
            ..Self::with_query(provider, move || *set.lock().unwrap())
        }
    }

    /// A carrier whose samples call `query`.
    pub(crate) fn with_query(
        provider: CarrierSource,
        query: impl Fn() -> Option<CarrierCounters> + Send + Sync + 'static,
    ) -> Self {
        let mut source = Source::new(provider, query);
        source.dedicated = true;
        Self {
            registration: source.attach(Instant::now).unwrap(),
            counts: Arc::default(),
        }
    }

    pub(crate) fn cache(&self) -> &Arc<Cache> {
        &self.registration.cache
    }

    /// The carrier can move; [`moves`](Self::moves) says that it did.
    #[cfg(feature = "tokio")]
    pub(crate) fn movable(self) -> Self {
        self.cache().follow(Box::new(|| None));
        self
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn moves(&self) {
        let cache = self.cache();
        let follow = cache.route.get().expect("movable");
        follow.moves.fetch_add(1, Ordering::Release);
    }

    /// Completes a sample taken at `now`.
    pub(crate) fn publish(&self, sent: u64, lost: u64, now: Instant) {
        *self.counts.lock().unwrap() = Some(match self.cache().lock().source {
            Some(CarrierSource::Quinn) => CarrierCounters::new(LossUnit::QuicPackets, sent, lost),
            _ => CarrierCounters::new(LossUnit::TcpSegments, sent, lost),
        });
        self.cache().set_now(now);
        let refresh = self.cache().read(now).1.expect("a sample is due");
        refresh.publish(now, refresh.provider.observe());
    }
}

#[cfg(test)]
mod tests {
    use super::super::attachment::Attachment;
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn quic(packets_sent: u64, packets_lost: u64) -> CarrierCounters {
        CarrierCounters::new(LossUnit::QuicPackets, packets_sent, packets_lost)
    }

    fn dedicated(mut source: Source) -> Registration {
        source.dedicated = true;
        source.attach(Instant::now).unwrap()
    }

    fn sample_first(cache: &Arc<Cache>) -> CounterSample {
        let (sample, request) = cache.read(Instant::now());
        assert!(sample.is_none());
        request.unwrap().run();
        cache.read(Instant::now()).0.unwrap()
    }

    #[test]
    fn no_identity_does_not_query() {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let source = Source::new(CarrierSource::Quinn, move || {
            count.fetch_add(1, Ordering::Relaxed);
            None
        });
        assert!(source.attach(Instant::now).is_none());
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn windows_publishes_once_and_last_detach_keeps_the_cache() {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let windows = dedicated(Source::new(CarrierSource::WindowsSioTcpInfo, move || {
            count.fetch_add(1, Ordering::Relaxed);
            None
        }));
        let first = windows.cache.read(Instant::now()).0.unwrap();
        assert_eq!(
            (first.source, first.counts),
            (CarrierSource::WindowsSioTcpInfo, None)
        );
        let due = first.sampled_at + Duration::from_secs(2);
        let (sample, refresh) = windows.cache.read(due);
        assert_eq!(sample, Some(first));
        assert!(refresh.is_none());
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        let attachment = Arc::<Attachment>::default();
        let mut source = Source::new(CarrierSource::Quinn, || Some(quic(0, 0)));
        source.dedicated = true;
        attachment.register_sample(source, Instant::now);
        let cache = attachment.sample_cache().unwrap().clone();
        let last = sample_first(&cache);
        drop(attachment);
        let (sample, refresh) = cache.read(last.sampled_at + Duration::from_secs(2));
        assert_eq!(sample, Some(last));
        assert!(refresh.is_none());
    }

    #[test]
    fn only_another_network_is_another_route() {
        let route = |local: Option<&str>, remote: &str| CarrierRoute {
            local: local.map(|at| at.parse().unwrap()),
            remote: remote.parse().unwrap(),
            rtt: Duration::ZERO,
        };
        let (here, there) = (Some("192.0.2.1:10"), "198.51.100.1:443");
        let was = route(here, there);
        for (next, moved) in [
            (route(here, there), false),
            // A NAT forgot its mapping.
            (route(here, "198.51.100.1:444"), false),
            (route(here, "[::ffff:198.51.100.1]:443"), false),
            (route(None, there), false),
            (route(Some("0.0.0.0:10"), there), false),
            (route(here, "198.51.100.2:443"), true),
            (route(Some("192.0.2.1:11"), there), true),
            (route(Some("192.0.2.2:10"), there), true),
        ] {
            assert_eq!(next.moved_from(&was), moved, "{next:?}");
        }
        // The same link-local address on another interface.
        let zone = |id| route(None, &format!("[fe80::1%{id}]:443"));
        assert!(!zone(1).moved_from(&zone(1)));
        assert!(zone(2).moved_from(&zone(1)));
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn a_route_is_read_once_in_a_round_trip_and_after_a_pause() {
        const RTT: Duration = Duration::from_millis(40);
        let (reads, port, peer) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(1)),
            Arc::new(AtomicUsize::new(1)),
        );
        let mut source = Source::new(CarrierSource::Quinn, {
            let sent = reads.clone();
            move || Some(quic(100 * sent.load(Ordering::Relaxed) as u64, 1))
        });
        source.set_route(Box::new({
            let (reads, port, peer) = (reads.clone(), port.clone(), peer.clone());
            move || {
                reads.fetch_add(1, Ordering::Relaxed);
                let host = u8::try_from(peer.load(Ordering::Relaxed)).unwrap();
                let port = u16::try_from(port.load(Ordering::Relaxed)).unwrap();
                Some(CarrierRoute {
                    local: None,
                    remote: ([192, 0, 2, host], port).into(),
                    rtt: RTT,
                })
            }
        }));
        let carrier = dedicated(source);
        let cache = &carrier.cache;
        let start = Instant::now() + Duration::from_secs(1);
        let check = |after: Duration| {
            cache.set_now(start + after);
            cache.check_route();
            (reads.load(Ordering::Relaxed), cache.moves())
        };
        assert!(cache.can_move());
        assert_eq!(check(Duration::ZERO), (1, 0));
        cache.read(start).1.unwrap().run();
        assert_eq!(check(RTT), (1, 0));
        port.store(2, Ordering::Relaxed);
        assert_eq!(check(RTT * 2), (2, 0));
        cache.read(start + Duration::from_secs(1)).1.unwrap();
        cache.set_now(start + Duration::from_secs(1));
        cache.read(start + Duration::from_secs(1)).1.unwrap().run();
        let version = cache.lock().interval().cloned().expect("an interval");
        peer.store(2, Ordering::Relaxed);
        // However long the pause, the first check finds the move.
        assert_eq!(check(Duration::from_secs(600)), (3, 1));
        assert_eq!(cache.lock().interval().cloned(), None);
        let sample = cache.counters().unwrap();
        assert_eq!(sample.counts, Some(quic(300, 1)));
        // The next interval starts at the move.
        reads.store(4, Ordering::Relaxed);
        cache.set_now(start + Duration::from_secs(601));
        cache.read(cache.now()).1.unwrap().run();
        let interval = cache.lock().interval().cloned().unwrap();
        assert_eq!((interval.counts.sent, interval.counts.lost), (100, 0));
        assert_ne!(interval.version, version.version);
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn transport_provider_survives_the_first_wrapper() {
        struct Transport;
        let attach = |owner: &Arc<u64>| {
            let weak = Arc::downgrade(owner);
            let mut source = Source::new(CarrierSource::Quinn, move || {
                weak.upgrade().map(|count| quic(*count, 0))
            });
            source.set_transport_identity::<Transport>(1, CarrierConnId::new(owner));
            source.attach(Instant::now).unwrap()
        };
        let first = Arc::new(10);
        let second = Arc::new(20);
        let first_registration = attach(&first);
        let second_registration = attach(&second);
        let cache = &second_registration.cache;
        let original = sample_first(cache);
        let identity = cache.identity();
        drop(first_registration);
        drop(first);
        let due = original.sampled_at + Duration::from_secs(2);
        cache.set_now(due);
        cache.read(due).1.unwrap().run();
        let updated = cache.read(due).0.unwrap();
        assert_eq!(cache.identity(), identity);
        assert_eq!(updated.generation, original.generation);
        assert_eq!(updated.counts, Some(quic(20, 0)));
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn shared_connection_clears_during_upgrade_and_keeps_the_first_known_provider() {
        let owner = Arc::new(());
        let attach = |mut source: Source| {
            source.set_connection(Some(CarrierConnId::new(&owner)));
            source.attach(Instant::now).unwrap()
        };
        let initial = attach(Source::default());
        let old = initial.cache.read(Instant::now()).0.unwrap();
        assert_eq!(old.source, CarrierSource::Unknown);
        let carrier_id = initial.cache.lock().carrier_id;
        let (started, start) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let gate = Mutex::new(gate);
        let seeded = AtomicBool::new(false);
        let first = attach(Source::new(CarrierSource::Quinn, move || {
            if !seeded.swap(true, Ordering::Relaxed) {
                started.send(()).unwrap();
                gate.lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(30))
                    .unwrap();
            }
            Some(quic(9, 3))
        }));
        let (sample, request) = first.cache.read(Instant::now());
        assert!(sample.is_none());
        let request = request.unwrap();
        std::thread::scope(|scope| {
            let worker = scope.spawn(move || request.run());
            start.recv_timeout(Duration::from_secs(30)).unwrap();
            let (absent, refresh) = initial.cache.read(Instant::now());
            release.send(()).unwrap();
            assert!(absent.is_none() && refresh.is_none());
            worker.join().unwrap();
        });
        let sample = first.cache.read(Instant::now()).0.unwrap();
        assert_eq!(first.cache.lock().carrier_id, carrier_id);
        assert_eq!(sample.counts, Some(quic(9, 3)));
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let second = attach(Source::new(CarrierSource::LinuxTcpInfo, move || {
            count.fetch_add(1, Ordering::Relaxed);
            None
        }));
        drop(first);
        let (cached, refresh) = second
            .cache
            .read(sample.sampled_at + Duration::from_secs(1));
        assert_eq!(cached, Some(sample));
        assert_eq!(refresh.unwrap().provider.observe(), Some(quic(9, 3)));
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn blocked_refresh_is_single_flight() {
        let limit = Duration::from_secs(30);
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let (started, start) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let gate = Mutex::new(gate);
        let registration = dedicated(Source::new(CarrierSource::Quinn, move || {
            if count.fetch_add(1, Ordering::Relaxed) == 0 {
                return Some(quic(200, 10));
            }
            started.send(()).unwrap();
            gate.lock().unwrap().recv_timeout(limit).unwrap();
            Some(quic(400, 12))
        }));
        let cache = &registration.cache;
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        let old = sample_first(cache);
        let due = old.sampled_at + Duration::from_secs(1);
        cache.set_now(due);
        let refresh = cache.read(due).1.unwrap();
        let (send, results) = mpsc::channel();
        std::thread::scope(|scope| {
            let worker = scope.spawn(move || refresh.run());
            start.recv_timeout(limit).unwrap();
            for _ in 0..16 {
                let send = send.clone();
                scope.spawn(move || {
                    let (sample, refresh) = cache.read(due);
                    send.send((sample, refresh.is_none())).unwrap();
                });
            }
            let observations: Vec<_> = (0..16).map(|_| results.recv_timeout(limit)).collect();
            release.send(()).unwrap();
            for observed in observations {
                assert_eq!(observed.unwrap(), (Some(old.clone()), true));
            }
            worker.join().unwrap();
        });
        let updated = cache.read(due).0.unwrap();
        assert!(updated.sampled_at >= due);
        assert_eq!(
            (updated.generation, updated.counts),
            (0, Some(quic(400, 12)))
        );
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn quic_loss_correction_withdraws_interval_and_preserves_age() {
        let mut state = CacheState::default();
        let start = Instant::now();
        for (i, (sent, lost)) in [(10, 1), (20, 3), (20, 2), (30, 2)].into_iter().enumerate() {
            state.publish(
                start + Duration::from_secs(i as u64),
                CarrierSource::Quinn,
                Some(quic(sent, lost)),
            );
            if i == 2 {
                assert_eq!(
                    state.sample().unwrap().sampled_at,
                    start + Duration::from_secs(1)
                );
                assert!(state.loss.as_ref().unwrap().interval.is_none());
            }
        }
        assert_eq!(state.generation, 0);
        let interval = state.loss.as_ref().unwrap().interval.as_ref().unwrap();
        assert_eq!((interval.counts.sent, interval.counts.lost), (10, 0));
    }

    #[test]
    fn loss_replacement_after_counter_correction_has_a_new_evidence_version() {
        let mut state = CacheState::default();
        let origin = Instant::now();
        for (step, (sent, lost)) in [(10, 1), (20, 3), (30, 2), (40, 3)].into_iter().enumerate() {
            state.publish(
                origin + Duration::from_secs(step as u64),
                CarrierSource::Quinn,
                Some(quic(sent, lost)),
            );
            assert_eq!(state.generation, 0);
            let tracker = state.loss.as_deref();
            assert_eq!(
                tracker.map_or(0, |tracker| tracker.version),
                (step / 2) as u64
            );
            assert_eq!(
                tracker.is_some_and(|tracker| tracker.interval.is_some()),
                step % 2 == 1
            );
        }
    }

    #[test]
    fn linux_wrap_and_reset() {
        const WRAP: u64 = 1 << 32;
        let mut state = CacheState::default();
        let start = Instant::now();
        for (index, (sent, retrans, expected_sent, expected_retrans, generation)) in [
            (WRAP - 10, WRAP - 2, WRAP - 10, WRAP - 2, 0),
            (5, 3, WRAP + 5, WRAP + 3, 0),
            (20, 1, 20, 1, 1),
            (18, 2, 18, 2, 2),
        ]
        .into_iter()
        .enumerate()
        {
            state.publish(
                start + Duration::from_secs(index as u64),
                CarrierSource::LinuxTcpInfo,
                Some(CarrierCounters::new(LossUnit::TcpSegments, sent, retrans)),
            );
            let sample = state.sample().unwrap();
            assert_eq!(sample.generation, generation);
            assert_eq!(
                sample.counts,
                Some(CarrierCounters::new(
                    LossUnit::TcpSegments,
                    expected_sent,
                    expected_retrans
                ))
            );
        }
        assert_eq!(extend(3 * WRAP / 4 - 1, 0), None);
        assert_eq!(extend(3 * WRAP / 4, WRAP / 4), None);
    }

    #[test]
    fn projection_is_shared_only_in_its_clock_domain() {
        let carrier = TestCarrier::new(CarrierSource::Quinn);
        let cache = carrier.cache();
        let a = crate::ClockDomain::new();
        let b = crate::ClockDomain::new();
        let native = Instant::now();
        let first = native + Duration::from_secs(200);
        let second = first + Duration::from_secs(100);
        carrier.publish(10, 1, native);
        carrier.publish(20, 2, native + QUERY_GAP);
        let elapsed = Duration::from_secs(5);
        cache.set_now(native + QUERY_GAP + elapsed);
        let expected = first.checked_sub(elapsed).unwrap();
        let view = cache.projected(&a, first, first).unwrap();
        assert_eq!(view.sample.at, expected);
        assert_eq!(view.loss.at(), Some(expected));
        assert_eq!(view.loss.interval(), QUERY_GAP);
        assert_eq!(
            cache
                .projected(&a.clone(), second, second)
                .unwrap()
                .sample
                .at,
            expected
        );
        assert_eq!(
            cache.projected(&b, second, second).unwrap().sample.at,
            second.checked_sub(elapsed).unwrap()
        );
        carrier.publish(30, 3, native + Duration::from_secs(7));
        let view = cache.projected(&a, first, first).unwrap();
        assert_eq!(view.sample.at, first);
        assert_eq!(view.loss.last().unwrap().sent, 10);
    }

    #[test]
    fn missing_counts_break_loss_continuity() {
        let mut state = CacheState::default();
        let start = Instant::now();
        for (i, counts) in [
            Some(quic(100, 0)),
            Some(quic(110, 5)),
            None,
            None,
            Some(quic(120, 6)),
            Some(quic(130, 7)),
        ]
        .into_iter()
        .enumerate()
        {
            let at = start + Duration::from_secs(i as u64);
            state.publish(at, CarrierSource::Quinn, counts);
            let sample = state.sample().unwrap();
            assert_eq!(sample.counts, counts);
            assert_eq!(sample.sampled_at, at);
            assert_eq!(sample.generation, [0, 0, 1, 2, 2, 2][i]);
            let interval = state.loss.as_ref().and_then(|loss| loss.interval.as_ref());
            assert_eq!(
                interval.map(|loss| (loss.counts.sent, loss.counts.lost)),
                match i {
                    1 => Some((10, 5)),
                    5 => Some((10, 1)),
                    _ => None,
                }
            );
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn observation_precedes_a_slow_provider() {
        let (entered, started) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let gate = Mutex::new(gate);
        let registration = dedicated(Source::new(CarrierSource::Quinn, move || {
            entered.send(()).unwrap();
            gate.lock().unwrap().recv().unwrap();
            Some(quic(1, 0))
        }));
        let now = tokio::time::Instant::now().into_std();
        let cache = &registration.cache;
        cache.set_now(now);
        let request = cache.read(now).1.unwrap();
        let worker = std::thread::spawn(move || request.run());
        started.recv().unwrap();
        assert!(cache.counters().is_none());
        tokio::time::advance(Duration::from_secs(9)).await;
        cache.set_now(tokio::time::Instant::now().into_std());
        release.send(()).unwrap();
        worker.join().unwrap();
        assert_eq!(cache.counters().unwrap().sampled_at, now);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn queued_sample_is_dated_when_observed() {
        let now = || tokio::time::Instant::now().into_std();
        let registration = dedicated(Source::new(CarrierSource::Quinn, || Some(quic(20, 2))));
        let cache = &registration.cache;
        let start = now();
        let first = cache.read(start).1.unwrap();
        first.publish(start, Some(quic(10, 1)));
        drop(first);
        tokio::time::advance(QUERY_GAP).await;
        let request = cache.read(now()).1.unwrap();
        // Keep three workers parked while the fourth drains the queue.
        let queue = Refresh::workers();
        let (started, events) = mpsc::channel();
        let mut held = Vec::new();
        for _ in 0..4 {
            let signal = started.clone();
            let (release, wait) = mpsc::channel();
            let wait = Mutex::new(wait);
            let blocked = dedicated(Source::new(CarrierSource::Quinn, move || {
                signal.send(()).unwrap();
                wait.lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(30))
                    .unwrap();
                None
            }));
            queue.send(blocked.cache.read(now()).1.unwrap()).unwrap();
            held.push((release, blocked));
        }
        for _ in 0..4 {
            events.recv_timeout(Duration::from_secs(30)).unwrap();
        }
        queue.send(request).unwrap();
        let fence = dedicated(Source::new(CarrierSource::Quinn, move || {
            started.send(()).unwrap();
            None
        }));
        queue.send(fence.cache.read(now()).1.unwrap()).unwrap();
        tokio::time::advance(Duration::from_secs(65)).await;
        cache.set_now(now());
        held[0].0.send(()).unwrap();
        events.recv_timeout(Duration::from_secs(30)).unwrap();
        for (release, _) in held.iter().skip(1) {
            release.send(()).unwrap();
        }

        assert_eq!(cache.counters().unwrap().sampled_at, now());
        assert_eq!(cache.lock().interval().unwrap().at, now());
    }

    #[test]
    fn idle_after_linux_wrap_keeps_the_last_observation() {
        let mut state = CacheState::default();
        let start = Instant::now();
        for (i, sent) in [u64::from(u32::MAX), 5, 5].into_iter().enumerate() {
            state.publish(
                start + Duration::from_secs(i as u64),
                CarrierSource::LinuxTcpInfo,
                Some(CarrierCounters::new(LossUnit::TcpSegments, sent, 0)),
            );
        }
        assert_eq!(state.sample().unwrap().sampled_at, start + QUERY_GAP);
    }
}
