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

use tokio::sync::oneshot;

use crate::{LogLevel, Logger, PipeIo, PipeLiveness, VarInt};

const MAINTENANCE: Duration = Duration::from_millis(100);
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
    /// Maximum delay before the next look. The effective minimum is 10 ms.
    pub recheck: Option<Duration>,
    /// Liveness defaults for new leases.
    pub liveness: PipeLiveness,
}

impl ConnectionDecision {
    fn validate(&self) -> io::Result<()> {
        if self.recheck == Some(Duration::ZERO) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "zero recheck"));
        }
        self.liveness.validate().map_err(io::Error::other)
    }
}

type Policy = Box<dyn FnMut(&ConnectionView) -> io::Result<ConnectionDecision> + Send>;
/// Called for each rejected connection policy decision.
pub type DecisionRejected = Box<dyn Fn(&io::Error) + Send + 'static>;
type DialFuture<C> = Pin<Box<dyn Future<Output = io::Result<C>> + Send>>;
type Open<C> = Box<dyn Fn() -> DialFuture<C> + Send + Sync>;
type Close<C> = Box<dyn Fn(&C) + Send + Sync>;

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
pub struct CarrierPool<C: Send + Sync + 'static>(Arc<Owner<C>>);

impl<C: Send + Sync> Clone for CarrierPool<C> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<C: Send + Sync> fmt::Debug for CarrierPool<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierPool").finish_non_exhaustive()
    }
}

/// One pipe's use of a pooled connection. Dropping the lease releases it.
pub struct CarrierLease<C: Send + Sync + 'static> {
    pool: Arc<Pool<C>>,
    connection: Arc<C>,
    fate_group: NonZeroU64,
    liveness: PipeLiveness,
}

impl<C: Send + Sync> fmt::Debug for CarrierLease<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierLease")
            .field("fate_group", &self.fate_group)
            .finish_non_exhaustive()
    }
}

impl<C: Send + Sync> CarrierLease<C> {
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

impl<C: Send + Sync> Drop for CarrierLease<C> {
    fn drop(&mut self) {
        self.pool.release(self.fate_group);
    }
}

struct Owner<C: Send + Sync + 'static> {
    pool: Arc<Pool<C>>,
    dial: Open<C>,
}

impl<C: Send + Sync> Drop for Owner<C> {
    fn drop(&mut self) {
        self.pool.shutdown();
    }
}

struct Pool<C> {
    state: Mutex<State<C>>,
    changed: Condvar,
    limits: PoolLimits,
    close: Close<C>,
}

struct Member<C> {
    key: NonZeroU64,
    connection: Arc<C>,
    born: Instant,
    idle_since: Instant,
    pipes: usize,
    total: usize,
    retired: bool,
}

impl<C> Member<C> {
    fn room(&self, limits: PoolLimits) -> usize {
        if self.retired {
            return 0;
        }
        let concurrent = limits.concurrent_pipes.get() - self.pipes;
        limits.lifetime_pipes.map_or(concurrent, |limit| {
            concurrent.min(limit.get().saturating_sub(self.total))
        })
    }

    fn retire_if_expired(&mut self, limits: PoolLimits, now: Instant) {
        self.retired |= limits.lifetime_pipes.is_some_and(|n| self.total >= n.get())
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

struct Dial {
    growth: bool,
    stop: oneshot::Sender<()>,
}

struct State<C> {
    closed: bool,
    look: bool,
    decision: ConnectionDecision,
    members: Vec<Member<C>>,
    dials: BTreeMap<u64, Dial>,
    next_dial: u64,
    last_dial: Option<Instant>,
}

impl<C> State<C> {
    fn new() -> Self {
        Self {
            closed: false,
            look: true,
            decision: ConnectionDecision::default(),
            members: Vec::new(),
            dials: BTreeMap::new(),
            next_dial: 0,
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
                .map(|member| member.view(now, limits))
                .collect(),
            since_last_dial: self.last_dial.map(|at| now.duration_since(at)),
            dialing: self.growth_dials(),
        }
    }

    fn grow(&self, now: Instant) -> bool {
        self.decision.count.is_some_and(|count| {
            self.members.iter().filter(|member| !member.retired).count() + self.growth_dials()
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
    ) -> (Vec<Dial>, Vec<Arc<C>>) {
        let plan = ShrinkPlan::new(
            self.members
                .iter()
                .filter(|member| !member.retired)
                .map(|member| member.view(now, limits)),
            &self.dials,
            &answer,
        );
        self.decision = answer;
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
    fn new(
        members: impl IntoIterator<Item = ConnectionMember>,
        dials: &BTreeMap<u64, Dial>,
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

struct DialTicket<'a, C: Send + Sync> {
    pool: &'a Pool<C>,
    id: u64,
}

impl<C: Send + Sync> Drop for DialTicket<'_, C> {
    fn drop(&mut self) {
        let mut state = self.pool.lock();
        if state.dials.remove(&self.id).is_some() {
            self.pool.changed(&mut state);
        }
    }
}

impl<C: Send + Sync> Pool<C> {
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
            delay = answer
                .recheck
                .map_or(MAINTENANCE, |delay| delay.clamp(MIN_RECHECK, MAINTENANCE));
            let (cancelled, closing) = {
                let mut state = self.lock();
                if state.closed {
                    return;
                }
                let now = Instant::now();
                let mut expired = state.expire(self.limits, now);
                let (cancelled, retired) = state.apply(answer, now, self.limits);
                expired.extend(retired);
                (cancelled, expired)
            };
            for dial in cancelled {
                let _ = dial.stop.send(());
            }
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

impl<C: Send + Sync> CarrierPool<C> {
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

    /// Takes a lease. A growth dial cancelled by shrinking falls back to
    /// existing room or an on-demand dial. A demand dial survives shrinking.
    ///
    /// # Errors
    /// Returns a dial error when no connection can serve the request, or
    /// `BrokenPipe` after shutdown.
    pub async fn get(&self) -> io::Result<CarrierLease<C>> {
        let pool = &self.0.pool;
        let mut growth_allowed = true;
        loop {
            let (ticket, stop, expired) = {
                let mut state = pool.lock();
                if state.closed {
                    return Err(closed());
                }
                let now = Instant::now();
                let expired = state.expire(pool.limits, now);
                let room = pool.room(&state);
                if let Some(index) = room
                    && !(growth_allowed && state.grow(now))
                {
                    let lease = pool.lease(&mut state, index, now);
                    drop(state);
                    pool.close_all(expired);
                    return Ok(lease);
                }
                let id = state.next_dial;
                state.next_dial += 1;
                state.last_dial = Some(now);
                let (send, stop) = oneshot::channel();
                state.dials.insert(
                    id,
                    Dial {
                        stop: send,
                        growth: room.is_some(),
                    },
                );
                (DialTicket { pool, id }, stop, expired)
            };
            pool.close_all(expired);

            let opened = tokio::select! {
                biased;
                _ = stop => {
                    if pool.lock().closed {
                        return Err(closed());
                    }
                    growth_allowed = false;
                    continue;
                }
                conn = (self.0.dial)() => conn,
            };
            let mut state = pool.lock();
            let current = state.dials.remove(&ticket.id).is_some();
            pool.changed(&mut state);
            // Release the guard before the ticket or any connection is dropped.
            if !current {
                let stopped = state.closed;
                drop(state);
                if let Ok(connection) = opened {
                    (pool.close)(&connection);
                }
                if stopped {
                    return Err(closed());
                }
                growth_allowed = false;
                continue;
            }

            let now = Instant::now();
            let expired = state.expire(pool.limits, now);
            let answer = match opened {
                Ok(connection) => {
                    let Some(key) = next_fate_group() else {
                        drop(state);
                        pool.close_all(expired);
                        (pool.close)(&connection);
                        return Err(io::Error::other("carrier fate groups exhausted"));
                    };
                    state.members.push(Member {
                        key,
                        connection: Arc::new(connection),
                        born: now,
                        idle_since: now,
                        pipes: 0,
                        total: 0,
                        retired: false,
                    });
                    let index = state.members.len() - 1;
                    Ok(pool.lease(&mut state, index, now))
                }
                Err(error) => pool
                    .room(&state)
                    .map_or(Err(error), |index| Ok(pool.lease(&mut state, index, now))),
            };
            drop(state);
            pool.close_all(expired);
            return answer;
        }
    }
}

#[cfg(test)]
mod tests;
