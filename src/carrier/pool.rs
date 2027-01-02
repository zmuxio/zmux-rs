//! Physical connections leased by pipes across sessions.

use crate::atomic::AtomicU64;
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::num::{NonZeroU64, NonZeroUsize};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use futures_util::future::{BoxFuture, FutureExt as _, Shared};
use tokio::sync::oneshot;

use crate::{LogLevel, Logger, PipeIo, PipeLiveness, VarInt};

const DEFAULT_RECHECK: Duration = Duration::from_millis(100);
/// Keeps a policy from spinning.
const MIN_RECHECK: Duration = Duration::from_millis(10);

static NEXT_FATE_GROUP: AtomicU64 = AtomicU64::new(1);

/// Limits on the number and age of pipes on one physical connection.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct PoolLimits {
    /// Concurrent pipes allowed on each connection.
    pub concurrent_pipes: NonZeroUsize,
    /// Total leases over the connection's lifetime.
    pub lifetime_pipes: Option<NonZeroUsize>,
    /// Age after which a connection stops taking pipes.
    pub connection_age: Option<Duration>,
}

impl Default for PoolLimits {
    fn default() -> Self {
        Self {
            concurrent_pipes: NonZeroUsize::new(8).unwrap(),
            lifetime_pipes: None,
            connection_age: None,
        }
    }
}

impl PoolLimits {
    fn room(self, active: usize, total: usize) -> usize {
        let concurrent = self.concurrent_pipes.get() - active;
        self.lifetime_pipes.map_or(concurrent, |limit| {
            concurrent.min(limit.get().saturating_sub(total))
        })
    }
}

/// A physical connection in a pool policy's immutable view.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct ConnectionMember {
    /// Stable identity of this connection, shared by its joined pipes.
    pub fate_group: NonZeroU64,
    /// Time since establishment.
    pub age: Duration,
    /// Time since the last lease ended, or zero while leased.
    pub idle: Duration,
    /// Current pipe leases.
    pub pipes: usize,
    /// Whether the connection can take another lease at this cut.
    pub usable: bool,
}

/// Current connections and growth dials, observed at one pool cut.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ConnectionView {
    /// Physical connections, including ones still draining leases.
    pub members: Vec<ConnectionMember>,
    /// Time since starting the last dial.
    pub since_last_dial: Option<Duration>,
    /// In-progress dials started to grow the pool while it had spare room.
    pub dialing: usize,
}

/// A host's desired size, retirements and settings for future leases.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ConnectionDecision {
    /// Desired number of connections. Unset leaves growth driven by demand.
    pub count: Option<NonZeroUsize>,
    /// Minimum time between dial starts for policy-driven growth.
    pub dial_after: Duration,
    /// Connections to retire by fate group, whether or not count changes.
    pub retire_connections: Vec<NonZeroU64>,
    /// Time to the next look when nothing else causes one, 100 ms when unset.
    /// A time below 10 ms is 10 ms.
    pub recheck: Option<Duration>,
    /// Liveness defaults for new leases.
    pub liveness: PipeLiveness,
}

impl ConnectionDecision {
    fn validate(&self) -> io::Result<()> {
        self.liveness.validate().map_err(io::Error::other)
    }
}

type Policy = Box<dyn FnMut(&ConnectionView) -> io::Result<ConnectionDecision> + Send>;
/// Called for each rejected connection policy decision.
pub type DecisionRejected = Box<dyn Fn(&io::Error) + Send + 'static>;
type DialFuture<C> = Pin<Box<dyn Future<Output = io::Result<C>> + Send>>;
type Open<C> = Box<dyn Fn() -> DialFuture<C> + Send + Sync>;
type Close<C> = Box<dyn Fn(&C) + Send + Sync>;

/// Terminal state of a physical connection shared by pooled pipes.
pub trait PoolConnection: Send + Sync + 'static {
    /// Whether the connection has ended. Must return promptly without blocking.
    fn is_closed(&self) -> bool;

    /// Completes when the connection ends or stops accepting new pipes.
    /// Must also work when termination preceded the first poll.
    fn unavailable(&self) -> impl Future<Output = ()> + Send;
}

/// A Tokio pool of physical carrier connections shared by independent sessions.
///
/// Give the pool a dialer, a close callback and per-connection limits.
/// Take a lease with [`Self::get`], open a pipe on [`CarrierLease::connection`]
/// and pass [`CarrierLease::bind`]'s result to the usual bootstrap or Join
/// API. The lease stays with the pipe through teardown.
///
/// A connection policy can set a target count, retire specific fate groups
/// and set liveness defaults for subsequent leases. Shrinking cancels
/// excess growth dials from newest to oldest.
///
/// The dial future must release work when dropped. The close callback runs outside the
/// pool lock and must return promptly. A retired connection supplies no further leases
/// and closes after its last lease ends. Clones share one pool. Dropping the last pool
/// handle shuts it down, and outstanding pipe leases can drain afterwards.
pub struct CarrierPool<C: PoolConnection>(Arc<Owner<C>>);

impl<C: PoolConnection> Clone for CarrierPool<C> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<C: PoolConnection> fmt::Debug for CarrierPool<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierPool").finish_non_exhaustive()
    }
}

/// One pipe's use of a pooled connection. Dropping the lease releases it.
pub struct CarrierLease<C: PoolConnection> {
    pool: Arc<Pool<C>>,
    connection: Arc<C>,
    fate_group: NonZeroU64,
    liveness: PipeLiveness,
}

impl<C: PoolConnection> fmt::Debug for CarrierLease<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierLease")
            .field("fate_group", &self.fate_group)
            .finish_non_exhaustive()
    }
}

impl<C: PoolConnection> CarrierLease<C> {
    /// The connection on which to open the pipe.
    #[must_use]
    pub fn connection(&self) -> &C {
        &self.connection
    }

    /// The fate group shared by leases of this connection.
    #[must_use]
    pub fn fate_group(&self) -> NonZeroU64 {
        self.fate_group
    }

    /// The liveness defaults in force when this lease was taken.
    #[must_use]
    pub fn liveness(&self) -> PipeLiveness {
        self.liveness
    }

    /// Stops the connection from issuing new leases, for example after a failure.
    pub fn retire(&self) {
        self.pool.retire(self.fate_group);
    }

    /// Transfers the lease to the carrier through its entire teardown.
    /// The session uses this connection's fate group and liveness defaults
    /// for a bootstrap or Join. Explicit per-pipe options take precedence.
    #[must_use]
    pub fn bind(self, mut io: PipeIo) -> PipeIo {
        io.hold_pool_lease(self.fate_group.get(), self.liveness, self);
        io
    }
}

impl<C: PoolConnection> Drop for CarrierLease<C> {
    fn drop(&mut self) {
        self.pool.release(self.fate_group);
    }
}

struct Owner<C: PoolConnection> {
    pool: Arc<Pool<C>>,
    dial: Open<C>,
}

impl<C: PoolConnection> Drop for Owner<C> {
    fn drop(&mut self) {
        self.pool.shutdown();
    }
}

struct Pool<C: PoolConnection> {
    state: Mutex<State<C>>,
    changed: Condvar,
    limits: PoolLimits,
    close: Close<C>,
}

struct Monitor(tokio::task::AbortHandle);

impl Drop for Monitor {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Member<C> {
    _monitor: Monitor,
    key: NonZeroU64,
    connection: Arc<C>,
    born: Instant,
    idle_since: Instant,
    pipes: usize,
    total: usize,
    retired: bool,
}

impl<C: PoolConnection> Member<C> {
    fn live(&self) -> bool {
        !self.retired && !self.connection.is_closed()
    }

    fn room(&self, limits: PoolLimits) -> usize {
        if !self.live() {
            return 0;
        }
        limits.room(self.pipes, self.total)
    }

    fn retire_if_expired(&mut self, limits: PoolLimits, now: Instant) {
        self.retired |= self.connection.is_closed()
            || limits.lifetime_pipes.is_some_and(|n| self.total >= n.get())
            || limits
                .connection_age
                .is_some_and(|age| now.duration_since(self.born) >= age);
    }

    fn view(&self, now: Instant, limits: PoolLimits) -> ConnectionMember {
        let age = now.duration_since(self.born);
        ConnectionMember {
            fate_group: self.key,
            age,
            idle: if self.pipes == 0 {
                now.duration_since(self.idle_since)
            } else {
                Duration::ZERO
            },
            pipes: self.pipes,
            usable: self.room(limits) != 0 && limits.connection_age.is_none_or(|limit| age < limit),
        }
    }
}

type Waiter<C> = oneshot::Sender<io::Result<CarrierLease<C>>>;

struct Dial<C: PoolConnection> {
    growth: bool,
    work: Shared<BoxFuture<'static, ()>>,
    waiters: BTreeMap<u64, Waiter<C>>,
}

struct State<C: PoolConnection> {
    closed: bool,
    look: bool,
    decision: ConnectionDecision,
    members: Vec<Member<C>>,
    dials: BTreeMap<u64, Dial<C>>,
    next_request: u64,
    last_dial: Option<Instant>,
}

impl<C: PoolConnection> State<C> {
    fn new() -> Self {
        Self {
            closed: false,
            look: true,
            decision: ConnectionDecision::default(),
            members: Vec::new(),
            dials: BTreeMap::new(),
            next_request: 0,
            last_dial: None,
        }
    }

    fn growth_dials(&self) -> usize {
        self.dials.values().filter(|dial| dial.growth).count()
    }

    fn view(&self, now: Instant, limits: PoolLimits) -> ConnectionView {
        ConnectionView {
            members: self
                .members
                .iter()
                .filter(|member| !member.connection.is_closed())
                .map(|member| member.view(now, limits))
                .collect(),
            since_last_dial: self.last_dial.map(|at| now.duration_since(at)),
            dialing: self.growth_dials(),
        }
    }

    fn grow(&self, now: Instant) -> bool {
        self.decision.count.is_some_and(|count| {
            self.members.iter().filter(|member| member.live()).count() + self.dials.len()
                < count.get()
                && self
                    .last_dial
                    .is_none_or(|last| now.duration_since(last) >= self.decision.dial_after)
        })
    }

    fn expire(&mut self, limits: PoolLimits, now: Instant) -> Vec<Arc<C>> {
        for member in &mut self.members {
            member.retire_if_expired(limits, now);
        }
        self.collect_closed()
    }

    /// When the next connection reaches its age.
    fn next_expiry(&self, limits: PoolLimits) -> Option<Instant> {
        let age = limits.connection_age?;
        let members = self.members.iter().filter(|member| !member.retired);
        members.filter_map(|m| m.born.checked_add(age)).min()
    }

    fn collect_closed(&mut self) -> Vec<Arc<C>> {
        self.members
            .extract_if(.., |member| member.retired && member.pipes == 0)
            .map(|member| member.connection)
            .collect()
    }

    fn apply(
        &mut self,
        answer: ConnectionDecision,
        now: Instant,
        limits: PoolLimits,
    ) -> (Vec<Dial<C>>, Vec<Arc<C>>) {
        self.decision = answer;
        self.trim(now, limits)
    }

    fn trim(&mut self, now: Instant, limits: PoolLimits) -> (Vec<Dial<C>>, Vec<Arc<C>>) {
        let plan = ShrinkPlan::new(
            self.members
                .iter()
                .filter(|member| member.live())
                .map(|member| member.view(now, limits)),
            &self.dials,
            &self.decision,
        );
        let cancelled = plan
            .cancel
            .into_iter()
            .map(|id| self.dials.remove(&id).expect("growth dial"))
            .collect();
        let mut closing = Vec::new();
        for key in plan.retire {
            let index = self
                .members
                .iter()
                .position(|member| member.key == key)
                .expect("selected live member");
            let member = &mut self.members[index];
            member.retired = true;
            if member.pipes == 0 {
                closing.push(self.members.remove(index).connection);
            }
        }
        (cancelled, closing)
    }
}

#[derive(Default)]
struct ShrinkPlan {
    cancel: Vec<u64>,
    retire: Vec<NonZeroU64>,
}

impl ShrinkPlan {
    fn new<C: PoolConnection>(
        members: impl IntoIterator<Item = ConnectionMember>,
        dials: &BTreeMap<u64, Dial<C>>,
        answer: &ConnectionDecision,
    ) -> Self {
        let mut plan = Self::default();
        let mut live = Vec::new();
        for member in members {
            if answer.retire_connections.contains(&member.fate_group) {
                plan.retire.push(member.fate_group);
            } else {
                live.push(member);
            }
        }
        if let Some(count) = answer.count {
            let growth = dials.values().filter(|dial| dial.growth).count();
            let excess = (live.len() + growth).saturating_sub(count.get());
            plan.cancel.extend(
                dials
                    .iter()
                    .rev()
                    .filter_map(|(&id, dial)| dial.growth.then_some(id))
                    .take(excess),
            );
            let excess = excess - plan.cancel.len();
            if excess != 0 {
                live.sort_unstable_by_key(|member| {
                    (
                        Reverse(member.idle),
                        member.pipes,
                        member.age,
                        Reverse(member.fate_group),
                    )
                });
                plan.retire.extend(
                    live.into_iter()
                        .take(excess)
                        .map(|member| member.fate_group),
                );
            }
        }
        plan
    }
}

struct DialTicket<'a, C: PoolConnection> {
    pool: &'a Pool<C>,
    id: u64,
    request: u64,
}

impl<C: PoolConnection> Drop for DialTicket<'_, C> {
    fn drop(&mut self) {
        let mut state = self.pool.lock();
        let Some(dial) = state.dials.get_mut(&self.id) else {
            return;
        };
        let waiter = dial.waiters.remove(&self.request);
        let cancelled = if dial.waiters.is_empty() {
            self.pool.changed(&mut state);
            state.dials.remove(&self.id)
        } else {
            None
        };
        drop(state);
        drop((waiter, cancelled));
    }
}

impl<C: PoolConnection> Pool<C> {
    fn lock(&self) -> MutexGuard<'_, State<C>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn changed(&self, state: &mut State<C>) {
        state.look = true;
        self.changed.notify_one();
    }

    fn close_all(&self, closing: impl IntoIterator<Item = Arc<C>>) {
        for connection in closing {
            (self.close)(&connection);
        }
    }

    fn retire(&self, key: NonZeroU64) {
        let closing = {
            let mut state = self.lock();
            if let Some(member) = state.members.iter_mut().find(|member| member.key == key) {
                member.retired = true;
                self.changed(&mut state);
            }
            state.collect_closed()
        };
        self.close_all(closing);
    }

    fn release(&self, key: NonZeroU64) {
        let closing = {
            let mut state = self.lock();
            let now = Instant::now();
            let member = state
                .members
                .iter_mut()
                .find(|member| member.key == key)
                .expect("a live lease keeps its connection in the pool");
            member.pipes -= 1;
            if member.pipes == 0 {
                member.idle_since = now;
            }
            self.changed(&mut state);
            state.expire(self.limits, now)
        };
        self.close_all(closing);
    }

    fn shutdown(&self) {
        let (dials, closing) = {
            let mut state = self.lock();
            state.closed = true;
            self.changed(&mut state);
            for member in &mut state.members {
                member.retired = true;
            }
            (std::mem::take(&mut state.dials), state.collect_closed())
        };
        drop(dials);
        self.close_all(closing);
    }

    fn lease(
        self: &Arc<Self>,
        state: &mut State<C>,
        index: usize,
        now: Instant,
    ) -> CarrierLease<C> {
        let member = &mut state.members[index];
        member.pipes += 1;
        member.total = member.total.saturating_add(1);
        member.retire_if_expired(self.limits, now);
        let lease = CarrierLease {
            pool: self.clone(),
            connection: member.connection.clone(),
            fate_group: member.key,
            liveness: state.decision.liveness,
        };
        self.changed(state);
        lease
    }

    fn room(&self, state: &State<C>) -> Option<usize> {
        state
            .members
            .iter()
            .enumerate()
            .map(|(index, member)| (member.room(self.limits), Reverse(index)))
            .max()
            .filter(|(room, _)| *room != 0)
            .map(|(_, Reverse(index))| index)
    }

    fn run_policy(
        &self,
        mut policy: Policy,
        rejected: Option<&(dyn Fn(&io::Error) + Send)>,
        logger: Option<&Logger>,
    ) {
        let mut delay = Duration::ZERO;
        loop {
            let (view, expired) = {
                let state = self.lock();
                let (mut state, _) = self
                    .changed
                    .wait_timeout_while(state, delay, |state| !state.closed && !state.look)
                    .unwrap_or_else(PoisonError::into_inner);
                if state.closed {
                    return;
                }
                state.look = false;
                let now = Instant::now();
                let expired = state.expire(self.limits, now);
                (state.view(now, self.limits), expired)
            };
            self.close_all(expired);
            let result = catch_unwind(AssertUnwindSafe(|| policy(&view)))
                .unwrap_or_else(|_| Err(io::Error::other("carrier pool policy panicked")));
            let (answer, failure) =
                match result.and_then(|answer| answer.validate().map(|()| answer)) {
                    Ok(answer) => (answer, None),
                    Err(error) => (ConnectionDecision::default(), Some(error)),
                };
            delay = answer.recheck.unwrap_or(DEFAULT_RECHECK);
            let (cancelled, closing) = {
                let mut state = self.lock();
                if state.closed {
                    return;
                }
                let now = Instant::now();
                let mut expired = state.expire(self.limits, now);
                let (cancelled, retired) = state.apply(answer, now, self.limits);
                expired.extend(retired);
                if let Some(expiry) = state.next_expiry(self.limits) {
                    delay = delay.min(expiry.saturating_duration_since(now));
                }
                delay = delay.max(MIN_RECHECK);
                (cancelled, expired)
            };
            drop(cancelled);
            self.close_all(closing);
            if let Some(error) = failure {
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    if let Some(rejected) = rejected {
                        rejected(&error);
                    } else if let Some(logger) = logger {
                        logger.log(LogLevel::Warn, &format!("carrier pool policy: {error}"));
                    }
                }));
            }
        }
    }
}

fn next_fate_group() -> Option<NonZeroU64> {
    let mut key = NEXT_FATE_GROUP.load(Ordering::Relaxed);
    while key <= VarInt::MAX.into_inner() {
        match NEXT_FATE_GROUP.compare_exchange_weak(
            key,
            key + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return NonZeroU64::new(key),
            Err(current) => key = current,
        }
    }
    None
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "carrier pool closed")
}

impl<C: PoolConnection> CarrierPool<C> {
    /// Creates a demand-driven pool with the supplied transport dial and close.
    pub fn new<F, Fut>(
        limits: PoolLimits,
        dial: F,
        close: impl Fn(&C) + Send + Sync + 'static,
    ) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<C>> + Send + 'static,
    {
        Self(Arc::new(Owner {
            pool: Arc::new(Pool {
                state: Mutex::new(State::new()),
                changed: Condvar::new(),
                limits,
                close: Box::new(close),
            }),
            dial: Box::new(move || Box::pin(dial())),
        }))
    }

    /// Creates a pool with a single-flight policy on its own thread. Rechecks
    /// and maintenance continue while idle. A slow policy leaves dial and
    /// release operations free to use the last applied decision.
    ///
    /// # Errors
    /// Returns the operating system error if the policy thread cannot start.
    pub fn with_policy<F, Fut>(
        limits: PoolLimits,
        dial: F,
        close: impl Fn(&C) + Send + Sync + 'static,
        policy: impl FnMut(&ConnectionView) -> io::Result<ConnectionDecision> + Send + 'static,
        rejected: Option<DecisionRejected>,
        logger: Option<Logger>,
    ) -> io::Result<Self>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<C>> + Send + 'static,
    {
        let pool = Self::new(limits, dial, close);
        let worker = pool.0.pool.clone();
        std::thread::Builder::new()
            .name("zmux-carrier-pool".into())
            .spawn(move || {
                worker.run_policy(Box::new(policy), rejected.as_deref(), logger.as_ref());
            })?;
        Ok(pool)
    }

    /// Observes the current connections and growth dials.
    #[must_use]
    pub fn view(&self) -> ConnectionView {
        let pool = &self.0.pool;
        let state = pool.lock();
        state.view(Instant::now(), pool.limits)
    }

    /// Stops issuing leases on a connection, for example when its transport fails.
    /// Existing leases retain it until teardown.
    pub fn retire(&self, fate_group: NonZeroU64) {
        self.0.pool.retire(fate_group);
    }

    /// Retires all connections and stops in-progress dials. Existing leases
    /// continue until released. A policy already running may finish.
    pub fn shutdown(&self) {
        self.0.pool.shutdown();
    }

    /// Takes a lease. Concurrent requests share a demand dial up to the
    /// connection's limits. Dropping the last request cancels the dial.
    /// Shrinking cancels only growth dials, whose callers can fall back
    /// to existing room or an on-demand dial.
    ///
    /// # Errors
    /// Returns a dial error when no connection can serve the request, or
    /// `BrokenPipe` after shutdown.
    pub async fn get(&self) -> io::Result<CarrierLease<C>> {
        let pool = &self.0.pool;
        let mut growth_allowed = true;
        loop {
            let (_ticket, work, mut answer, expired) = {
                let mut state = pool.lock();
                if state.closed {
                    return Err(closed());
                }
                let now = Instant::now();
                let expired = state.expire(pool.limits, now);
                let room = pool.room(&state);
                let grow = growth_allowed && state.grow(now);
                if let Some(index) = room
                    && !grow
                {
                    let lease = pool.lease(&mut state, index, now);
                    drop(state);
                    pool.close_all(expired);
                    if !lease.connection().is_closed() {
                        return Ok(lease);
                    }
                    continue;
                }
                let request = state.next_request;
                state.next_request += 1;
                let capacity = pool.limits.room(0, 0);
                let id = if !grow
                    && let Some((&id, _)) = state
                        .dials
                        .iter()
                        .find(|(_, dial)| dial.waiters.len() < capacity)
                {
                    id
                } else {
                    state.last_dial = Some(now);
                    pool.changed(&mut state);
                    request
                };
                let dial = state.dials.entry(id).or_insert_with(|| {
                    let owner = Arc::downgrade(&self.0);
                    // Each waiter drives the same future, without a detached task.
                    let work = async move {
                        let Some(owner) = owner.upgrade() else { return };
                        let opened = (owner.dial)().await;
                        owner.pool.complete(id, opened);
                    }
                    .boxed()
                    .shared();
                    Dial {
                        growth: room.is_some(),
                        work,
                        waiters: BTreeMap::new(),
                    }
                });
                let (send, answer) = oneshot::channel();
                dial.waiters.insert(request, send);
                (
                    DialTicket { pool, id, request },
                    dial.work.clone(),
                    answer,
                    expired,
                )
            };
            pool.close_all(expired);
            let result = tokio::select! {
                biased;
                result = &mut answer => result,
                () = work => answer.await,
            };
            if let Ok(result) = result {
                let lease = result?;
                if lease.connection().is_closed() {
                    return Err(io::ErrorKind::NotConnected.into());
                }
                return Ok(lease);
            }
            // Shrink cancelled a growth dial, or shutdown closed the pool.
            growth_allowed = false;
        }
    }
}

impl<C: PoolConnection> Pool<C> {
    fn complete(self: &Arc<Self>, id: u64, opened: io::Result<C>) {
        let mut state = self.lock();
        let Some(dial) = state.dials.remove(&id) else {
            drop(state);
            if let Ok(connection) = opened {
                (self.close)(&connection);
            }
            return;
        };
        let now = Instant::now();
        let mut closing = state.expire(self.limits, now);
        self.changed(&mut state);
        let opened = opened
            .and_then(|connection| {
                let connection = Arc::new(connection);
                if connection.is_closed() {
                    closing.push(connection);
                    return Err(io::ErrorKind::NotConnected.into());
                }
                let Some(key) = next_fate_group() else {
                    closing.push(connection);
                    return Err(io::Error::other("carrier fate groups exhausted"));
                };
                let pool = Arc::downgrade(self);
                let watched = connection.clone();
                let monitor = tokio::spawn(async move {
                    watched.unavailable().await;
                    if let Some(pool) = pool.upgrade() {
                        pool.retire(key);
                    }
                });
                state.members.push(Member {
                    _monitor: Monitor(monitor.abort_handle()),
                    key,
                    connection,
                    born: now,
                    idle_since: now,
                    pipes: 0,
                    total: 0,
                    retired: false,
                });
                Ok(state.members.len() - 1)
            })
            .map_err(Arc::new);
        // Commit the reservations together. Delivery can wake or release a lease.
        let mut results = Vec::with_capacity(dial.waiters.len());
        for waiter in dial.waiters.into_values() {
            let result = match &opened {
                Ok(index) => Ok(self.lease(&mut state, *index, now)),
                Err(error) => match self.room(&state) {
                    Some(index) => Ok(self.lease(&mut state, index, now)),
                    None => Err(io::Error::new(error.kind(), error.clone())),
                },
            };
            results.push((waiter, result));
        }
        let mut cancelled = Vec::new();
        if opened.is_ok() && state.decision.count.is_some() {
            let (excess, retired) = state.trim(now, self.limits);
            cancelled = excess;
            closing.extend(retired);
        }
        drop(state);
        drop(cancelled);
        self.close_all(closing);
        for (waiter, result) in results {
            let _ = waiter.send(result);
        }
    }
}

#[cfg(test)]
mod tests;
