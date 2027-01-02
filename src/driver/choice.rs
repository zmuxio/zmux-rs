//! Candidate registration, staggered bootstrap and committed member feedback.

use super::controller::domain::{CleanupObserver, Demand, Grant, Owner, confirm};
use super::controller::{CONTROLLER_STAGGER, ControllerBlock};
use crate::atomic::{AtomicU64, try_update};
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use super::cache::{
    AttemptPermit, CacheOutcome, CarrierCache, CarrierObservation, CarrierRank, StartKind,
};
use super::handle;
use super::handle::{Driver, Session};
use crate::ConnectError;
use crate::proto::session::{
    CandidateOutcome, CandidateResult, CarrierKind, Config, PipeFailure, PipeId, PipeOptions,
    SessionError,
};

use super::capacity_change::{
    AttachmentSpec, AttemptCause, AttemptId, CarrierOpenerFor, OpenRequest, OpenStage,
    OpenedCarriersFor,
};
/// One carrier a [`crate::control::SessionController`] may use: its kind and how to open a carrier
/// of it (the adapter's options, with the credential the server's
/// admission wants, captured in the dial). The adapters' `candidate`
/// constructors give ready ones. Cheap to clone.
pub struct Candidate<D: Driver> {
    kind: CarrierKind,
    pub(super) tier: u64,
    pub(super) standby: bool,
    variant: Option<Arc<str>>,
    target: Option<Arc<HttpTarget>>,
    /// `None`: claim-only.
    opener: Option<CarrierOpenerFor<D::Carrier>>,
    /// Registration identity within this controller.
    pub id: crate::CandidateId,
    cache_key: Arc<str>,
    pub(super) can_start: bool,
    pub(super) layout: Vec<AttachmentSpec>,
}

impl<D: Driver> Clone for Candidate<D> {
    fn clone(&self) -> Self {
        Self {
            kind: self.kind,
            tier: self.tier,
            standby: self.standby,
            variant: self.variant.clone(),
            target: self.target.clone(),
            opener: self.opener.clone(),
            id: self.id.clone(),
            cache_key: self.cache_key.clone(),
            can_start: self.can_start,
            layout: self.layout.clone(),
        }
    }
}

/// Immutable entry URL identifying a candidate.
#[derive(Debug)]
pub struct HttpTarget(String);

impl HttpTarget {
    /// A target at `base`.
    pub fn new(base: impl Into<String>) -> Self {
        Self(base.into())
    }

    /// The URL the target was made with.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.0
    }
}

impl<D: Driver> fmt::Debug for Candidate<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Candidate")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl<D: Driver> Candidate<D> {
    /// Registers an opener. The candidate identity is the initial cache key.
    #[must_use]
    pub fn new(
        id: impl Into<crate::CandidateId>,
        kind: CarrierKind,
        opener: CarrierOpenerFor<D::Carrier>,
    ) -> Self {
        let mut candidate = Self::claim_only(id, kind);
        candidate.opener = Some(opener);
        candidate.can_start = true;
        candidate
    }

    /// Registers a candidate without an opener, for connections that only
    /// the host or the peer can open. Its members come from claims alone
    /// ([`MemberClaim`](super::controller::MemberClaim)): it is listed in
    /// quotas and ranked like any other, but nothing is ever started for it.
    /// Its layout is one bidirectional attachment unless
    /// [`with_layout`](Self::with_layout) gives another.
    #[must_use]
    pub fn claim_only(id: impl Into<crate::CandidateId>, kind: CarrierKind) -> Self {
        let id = id.into();
        Self {
            kind,
            tier: 0,
            standby: false,
            variant: None,
            target: None,
            opener: None,
            cache_key: id.0.clone(),
            id,
            can_start: false,
            layout: vec![AttachmentSpec::new(
                crate::Directions::BOTH,
                PipeOptions::default(),
            )],
        }
    }

    /// Attributes observations to a stable cache key.
    #[must_use]
    pub fn with_cache_key(mut self, key: impl Into<Arc<str>>) -> Self {
        self.cache_key = key.into();
        self
    }

    /// The cache key a decision made now is charged to.
    pub(super) fn key(&self) -> &str {
        &self.cache_key
    }

    /// The directions the candidate's members cover.
    pub(super) fn expected(&self) -> crate::Directions {
        self.layout
            .iter()
            .fold(crate::Directions::NONE, |set, a| set.union(a.directions))
    }

    pub(super) fn can_bootstrap(&self) -> bool {
        self.can_start
            && self.layout.len() == 1
            && self.layout[0].directions == crate::Directions::BOTH
    }

    /// Prohibits using this candidate to establish a new session.
    #[must_use]
    pub fn join_only(mut self) -> Self {
        self.can_start = false;
        self
    }

    /// Declares the exact Join layout and how to open its carriers.
    #[must_use]
    pub fn with_join_opener(
        mut self,
        layout: Vec<AttachmentSpec>,
        opener: CarrierOpenerFor<D::Carrier>,
    ) -> Self {
        self.layout = layout;
        self.opener = Some(match self.opener {
            Some(bootstrap) => {
                let until_return = bootstrap.runs_until_return() || opener.runs_until_return();
                CarrierOpenerFor::new(move |req| {
                    let open = if req.stage == OpenStage::Bootstrap {
                        bootstrap.clone()
                    } else {
                        opener.clone()
                    };
                    async move { open.open(req).await }
                })
                .wrapping(until_return)
            }
            None => opener,
        });
        self
    }

    /// Sets the carrier layout supplied to the opener for each Join.
    #[must_use]
    pub fn with_layout(mut self, layout: Vec<AttachmentSpec>) -> Self {
        self.layout = layout;
        self
    }

    /// The registered opener, including carrier kind and variant attribution;
    /// `None` for a claim-only candidate.
    #[must_use]
    pub fn opener(&self) -> Option<CarrierOpenerFor<D::Carrier>> {
        let dial = self.opener.clone()?;
        let (kind, variant) = (self.kind, self.variant.clone());
        let until_return = dial.runs_until_return();
        let attributed = CarrierOpenerFor::new(move |request| {
            let (dial, variant) = (dial.clone(), variant.clone());
            async move {
                let mut opened = dial.open(request).await;
                for carrier in &mut opened.carriers {
                    D::candidate_metadata(carrier, kind, variant.as_ref());
                }
                opened
            }
        });
        Some(attributed.wrapping(until_return))
    }

    /// The opener of a candidate chosen for a start.
    pub(super) fn start_opener(&self) -> CarrierOpenerFor<D::Carrier> {
        self.opener()
            .expect("no claim-only candidate is chosen for a start")
    }

    /// Whether the controller can start the candidate at all.
    pub(super) fn can_dial(&self) -> bool {
        self.opener.is_some()
    }

    /// Sets candidate priority within a selection round. Smaller tiers go first.
    #[must_use]
    pub fn with_tier(mut self, tier: u64) -> Self {
        self.tier = tier;
        self
    }

    /// Defers this candidate to the standby round.
    #[must_use]
    pub fn with_standby(mut self, standby: bool) -> Self {
        self.standby = standby;
        self
    }

    /// Applies `wrap` to each carrier returned by the opener,
    /// once it is open, and returns the carrier to use, such as the same
    /// one with a host's shaping or accounting around it.
    #[must_use]
    pub fn map_carriers<F, Fut>(self, wrap: F) -> Self
    where
        F: Fn(D::Carrier) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<D::Carrier>> + Send + 'static,
    {
        let wrap = Arc::new(wrap);
        let wrapped = |inner: CarrierOpenerFor<D::Carrier>| {
            let until_return = inner.runs_until_return();
            CarrierOpenerFor::new(move |request| {
                let (inner, wrap) = (inner.clone(), wrap.clone());
                async move {
                    let mut opened = inner.open(request).await;
                    if opened.error.is_none() {
                        let mut carriers = Vec::with_capacity(opened.carriers.len());
                        for carrier in opened.carriers {
                            match wrap(carrier).await {
                                Ok(io) => carriers.push(io),
                                Err(error) => {
                                    opened.error = Some(error);
                                    break;
                                }
                            }
                        }
                        opened.carriers = carriers;
                    }
                    opened
                }
            })
            .wrapping(until_return)
        };
        Self {
            opener: self.opener.map(wrapped),
            ..self
        }
    }

    /// Names the configured entry URL of this candidate.
    #[must_use]
    pub fn with_target(mut self, target: Arc<HttpTarget>) -> Self {
        self.target = Some(target);
        self
    }

    /// The candidate's target ([`Candidate::with_target`]).
    #[must_use]
    pub fn target(&self) -> Option<&Arc<HttpTarget>> {
        self.target.as_ref()
    }

    /// The candidate's kind.
    #[must_use]
    pub fn kind(&self) -> CarrierKind {
        self.kind
    }

    /// Labels the transform the candidate's carriers run: the carriers'
    /// variant ([`PipeIo::with_variant`]). A kind with different variants
    /// makes different candidates, each with its own place in the
    /// [`CarrierCache`]. Order expresses the preference, as for kinds.
    #[must_use]
    pub fn with_variant(mut self, variant: impl Into<Arc<str>>) -> Self {
        self.variant = Some(variant.into());
        self
    }

    /// The candidate's variant ([`Candidate::with_variant`]).
    #[must_use]
    pub fn variant(&self) -> Option<&Arc<str>> {
        self.variant.as_ref()
    }
}

/// Why the candidates of an open waited, and until when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CarrierWait {
    /// What holds the candidate that can be tried first.
    pub reason: ControllerBlock,
    /// The earliest time at which a candidate can be tried.
    pub retry_at: Instant,
}

impl CarrierWait {
    /// Keeps the wait that ends first.
    fn note(waiting: &mut Option<Self>, reason: ControllerBlock, retry_at: Instant) {
        if waiting.is_none_or(|known| retry_at < known.retry_at) {
            *waiting = Some(Self { reason, retry_at });
        }
    }
}

/// Outcomes when no candidate could establish the session.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct BootstrapError {
    /// Actual attempts in observation order.
    pub results: Vec<CandidateResult>,
    /// What the untried candidates waited for when the open's time ended.
    pub waiting: Option<CarrierWait>,
    first_failure: Option<Arc<ConnectError>>,
}

// Equality compares the complete observed sequence. The underlying I/O
// error is retained for source traversal and has no identity in a snapshot.
impl PartialEq for BootstrapError {
    fn eq(&self, other: &Self) -> bool {
        self.results == other.results && self.waiting == other.waiting
    }
}
impl Eq for BootstrapError {}

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no usable carrier")?;
        for result in &self.results {
            write!(f, " {} {}", result.kind, result.outcome)?;
            if let Some(error) = &result.error {
                write!(f, " ({error})")?;
            }
        }
        if let Some(waiting) = &self.waiting {
            write!(f, " the others wait: {}", waiting.reason.name())?;
        }
        Ok(())
    }
}

impl std::error::Error for BootstrapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.first_failure.as_deref().map(|error| error as _)
    }
}

// Keep errors typed while racing candidates. Only the diagnostic snapshot
// enters session statistics, so successful sessions retain no failed I/O.
struct TrialResult {
    kind: CarrierKind,
    variant: Option<Arc<str>>,
    outcome: CandidateOutcome,
    error: Option<ConnectError>,
    /// The attempt reached its own limit, which is no fault of the candidate.
    expired: bool,
}

impl BootstrapError {
    fn push(&mut self, trial: TrialResult) {
        self.results.push(CandidateResult {
            kind: trial.kind,
            variant: trial.variant,
            outcome: trial.outcome,
            joined: false,
            error: trial.error.as_ref().map(ToString::to_string),
        });
        if self.first_failure.is_none() {
            self.first_failure = trial.error.map(Arc::new);
        }
    }
}

fn result<D: Driver>(
    cand: &Candidate<D>,
    r: Result<(), (CandidateOutcome, ConnectError)>,
) -> TrialResult {
    let (outcome, error) = match r {
        Ok(()) => (CandidateOutcome::Usable, None),
        Err((o, e)) => (o, Some(e)),
    };
    TrialResult {
        kind: cand.kind,
        variant: cand.variant.clone(),
        outcome,
        error,
        expired: false,
    }
}

/// An attempt that another one made unnecessary.
fn cancelled<D: Driver>(cand: &Candidate<D>) -> TrialResult {
    TrialResult {
        outcome: CandidateOutcome::Cancelled,
        ..result(cand, Ok(()))
    }
}

fn expired<D: Driver>(cand: &Candidate<D>, reason: impl Into<String>) -> TrialResult {
    let error = io::Error::new(io::ErrorKind::TimedOut, reason.into());
    TrialResult {
        expired: true,
        ..result(
            cand,
            Err((
                CandidateOutcome::TimedOut,
                ConnectError::Io(Arc::new(error)),
            )),
        )
    }
}

struct PendingEstablishment<D: Driver>(Option<std::sync::Weak<handle::Shared<D>>>);

impl<D: Driver> Drop for PendingEstablishment<D> {
    fn drop(&mut self) {
        if let Some(shared) = self.0.take().and_then(|weak| weak.upgrade()) {
            shared.abandon();
        }
    }
}

/// The outcome of a carrier that failed to open: a refusal (an HTTP status,
/// a refused connection or upgrade), a timeout, or another failure.
fn io_outcome(kind: io::ErrorKind) -> CandidateOutcome {
    match kind {
        io::ErrorKind::ConnectionRefused => CandidateOutcome::Refused,
        io::ErrorKind::TimedOut => CandidateOutcome::TimedOut,
        _ => CandidateOutcome::Failed,
    }
}

fn connect_outcome(e: &ConnectError) -> CandidateOutcome {
    match e {
        ConnectError::Io(e) => io_outcome(e.kind()),
        ConnectError::SessionLost(SessionError::HandshakeTimeout) => CandidateOutcome::TimedOut,
        ConnectError::SessionLost(SessionError::PipesLost {
            last: Some(PipeFailure::Carrier(e)),
        }) => io_outcome(e.kind()),
        _ => CandidateOutcome::Failed,
    }
}

struct PreparedCarrier<D: Driver> {
    io: D::Carrier,
    open_time: Duration,
    deadline: Instant,
    cleanup: CleanupObserver,
}

impl OpenRequest {
    /// A request for the first carrier, before a session exists.
    #[must_use]
    pub fn bootstrap(
        attempt: AttemptId,
        deadline: Instant,
        credential: Option<Arc<dyn crate::CarrierCredential>>,
    ) -> OpenRequest {
        OpenRequest {
            credential,
            attempt,
            cause: AttemptCause::Initial,
            need: crate::Directions::BOTH,
            stage: OpenStage::Bootstrap,
            layout: vec![AttachmentSpec::new(
                crate::Directions::BOTH,
                PipeOptions::default(),
            )],
            deadline,
        }
    }
}

fn one_bootstrap_carrier<C>(mut opened: OpenedCarriersFor<C>) -> io::Result<C> {
    if let Some(error) = opened.error {
        return Err(error);
    }
    if opened.carriers.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected one bootstrap carrier",
        ));
    }
    opened
        .carriers
        .pop()
        .ok_or_else(|| io::Error::other("missing bootstrap carrier"))
}

async fn prepare_bootstrap<D: Driver>(
    candidate: Arc<Candidate<D>>,
    clock: &crate::ClockDomain,
    sequence: Arc<AtomicU64>,
    (start, deadline): (Instant, Instant),
    mut grant: Grant,
    admission: super::cache::AttemptStart,
    credential: Option<Arc<dyn crate::CarrierCredential>>,
) -> Result<PreparedCarrier<D>, TrialResult> {
    // The domain remains busy through the physical return and its cache bookkeeping.
    let execution = grant.opener.take();
    let opener = candidate.start_opener();
    let until_return = opener.runs_until_return();
    let (opener, cleanup) = grant.reserve_opener::<D>(opener);
    let host_clock = clock.clone();
    let host_admission = admission.clone();
    let (send, task) = tokio::sync::oneshot::channel();
    D::spawn_controller(super::capacity_change::run_opener(
        send,
        until_return,
        async move {
            let _execution = execution;
            if host_clock.now() >= deadline {
                host_admission.suppress(ControllerBlock::Deadline);
                return Err(crate::RetryAdmission::Deadline);
            }
            host_admission.start()?;
            let previous = try_update(&sequence, Ordering::Relaxed, Ordering::Relaxed, |id| {
                id.checked_add(1)
            })
            .map_err(|_| crate::RetryAdmission::Stale)?;
            let attempt = AttemptId(previous + 1);
            super::capacity_change::catch_callback(async move {
                one_bootstrap_carrier(
                    opener
                        .open(OpenRequest::bootstrap(attempt, deadline, credential))
                        .await,
                )
            })
            .await
            .map_err(|_| crate::RetryAdmission::Stale)
        },
    ));
    let timed = super::deadline::sleep::<D>(clock, Some(deadline));
    let completion = tokio::select! {
        biased;
        () = timed => None,
        finished = task => Some(finished),
    };
    let io = match completion {
        Some(Ok(Ok(Ok(io)))) => io,
        Some(Ok(Ok(Err(error)))) => {
            admission.record_refusal(&error);
            return Err(result(
                &candidate,
                Err((io_outcome(error.kind()), ConnectError::Io(Arc::new(error)))),
            ));
        }
        Some(Ok(Err(reason))) => {
            return Err(result(
                &candidate,
                Err((
                    CandidateOutcome::Cancelled,
                    ConnectError::Io(Arc::new(io::Error::other(reason))),
                )),
            ));
        }
        Some(Err(error)) => {
            return Err(result(
                &candidate,
                Err((
                    CandidateOutcome::Failed,
                    ConnectError::Io(Arc::new(io::Error::other(error))),
                )),
            ));
        }
        None => {
            return Err(expired(
                &candidate,
                "the carrier did not open before the deadline",
            ));
        }
    };
    Ok(PreparedCarrier {
        io,
        cleanup: cleanup
            .into_iter()
            .next()
            .expect("one bootstrap attachment"),
        open_time: clock.now().saturating_duration_since(start),
        deadline,
    })
}

async fn establish_bootstrap<D: Driver>(
    cand: &Candidate<D>,
    config: &Arc<Config>,
    prepared: PreparedCarrier<D>,
) -> (Option<Session<D>>, TrialResult) {
    let now = config.runtime.clock_domain.now();
    let deadline = prepared.deadline;
    if now >= deadline {
        return (
            None,
            expired(cand, "the carrier's bootstrap deadline elapsed"),
        );
    }
    let mut timer = std::pin::pin!(super::deadline::sleep::<D>(
        &config.runtime.clock_domain,
        Some(deadline)
    ));
    // Exporter resolution and carrier registration may block on the native driver.
    // Keep the abandonment guard with the result even if the receiver has timed out.
    let (send, ready) = tokio::sync::oneshot::channel();
    let setup = config.clone();
    D::spawn_controller(async move {
        let result = D::controller_bootstrap(prepared.io, setup).map(|shared| {
            let guard = PendingEstablishment(Some(Arc::downgrade(&shared)));
            (shared, guard)
        });
        let _ = send.send(result);
    });
    let (shared, guard) = tokio::select! {
        biased;
        () = &mut timer => {
            return (None, expired(cand, "bootstrap deadline elapsed during carrier setup"));
        }
        setup = ready => match setup {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(error)) => return (None, result(cand, Err((connect_outcome(&error), error)))),
            Err(error) => return (None, result(cand, Err((CandidateOutcome::Failed, ConnectError::Io(Arc::new(io::Error::other(error))))))),
        }
    };
    #[cfg(test)]
    if let Some(hook) = bootstrap_hook::take(&config.runtime.clock_domain) {
        let session = shared.clone();
        hook(Box::pin(async move {
            let _ = session.established().await;
        }))
        .await;
    }
    let mut established = std::pin::pin!(shared.clone().established());
    // Abandon before dropping the establishment future closes the transport.
    let mut pending = guard;
    // The setup deadline is judged by its own timer, after input already
    // read is applied, against when the establishing input was applied
    // (`established_at`), not when this task got to it.
    let in_time = |shared: &handle::Shared<D>| {
        let st = shared.lock();
        st.core.established_at().is_none_or(|at| at < deadline)
    };
    let mut r = std::future::poll_fn(|cx| {
        if let Poll::Ready(r) = established.as_mut().poll(cx) {
            return Poll::Ready(Some(r));
        }
        timer.as_mut().poll(cx).map(|()| None)
    })
    .await;
    if r.is_none() {
        handle::after_input(&shared).await;
        r = std::future::poll_fn(|cx| match established.as_mut().poll(cx) {
            Poll::Ready(r) => Poll::Ready(Some(r)),
            Poll::Pending => Poll::Ready(None),
        })
        .await;
    }
    if matches!(r, Some(Ok(_))) && !in_time(&shared) {
        r = None;
    }
    match r {
        Some(Ok(s)) => {
            pending.0 = None;
            confirm(&prepared.cleanup);
            (Some(s), result(cand, Ok(())))
        }
        Some(Err(e)) => (None, result(cand, Err((connect_outcome(&e), e)))),
        None => {
            // Abandoned before the pending establishment is dropped, so
            // that the session closes without CONNECTION_CLOSE.
            let e = format!(
                "{} carrier: no transport parameters within {:?}",
                cand.kind,
                deadline.saturating_duration_since(now)
            );
            (None, expired(cand, e))
        }
    }
}

/// A hook run, keyed by the session's clock domain, after a bootstrap
/// carrier's session was set up and before its establishment is judged; it
/// gets the wait for the establishment (tests).
#[cfg(test)]
pub(super) mod bootstrap_hook {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;

    use crate::ClockDomain;

    pub(in crate::driver) type Wait = Pin<Box<dyn Future<Output = ()> + Send>>;
    type Hook = Box<dyn FnOnce(Wait) -> Wait + Send>;

    static HOOKS: Mutex<Vec<(ClockDomain, Hook)>> = Mutex::new(Vec::new());

    #[cfg(feature = "tokio")]
    pub(in crate::driver) fn set(
        clock: ClockDomain,
        hook: impl FnOnce(Wait) -> Wait + Send + 'static,
    ) {
        HOOKS.lock().unwrap().push((clock, Box::new(hook)));
    }

    pub(super) fn take(clock: &ClockDomain) -> Option<Hook> {
        let mut hooks = HOOKS.lock().unwrap();
        let i = hooks.iter().position(|(c, _)| c == clock)?;
        Some(hooks.swap_remove(i).1)
    }
}

/// Candidate registry, selection policy and shared observations of one choice.
pub(crate) struct ChoiceSource<D: Driver> {
    registry: tokio::sync::watch::Sender<Registry<D>>,
    scored: bool,
    cache: CarrierCache,
    attempt_timeout: Duration,
    dial_after: super::controller::DialSchedule,
}

/// The candidate table: immutable once built, replaced as a whole by a
/// rekey. A decision reads one snapshot and keeps it; an attempt keeps the
/// candidate (and its key) it started with.
pub(super) type Registry<D> = Arc<[Arc<Candidate<D>>]>;

struct Ranked<D: Driver> {
    candidate: Arc<Candidate<D>>,
    index: usize,
    group: (u8, u64),
    score: CarrierRank,
}

pub(super) fn score_order(score: f64) -> u64 {
    // At 2^23, adjacent f64 scores already differ by more than a bucket.
    let rounded = if score < f64::from(1 << 23) {
        (score * 1e9).round_ties_even() / 1e9 + 0.0
    } else {
        score
    };
    // A key in the scores' numeric order: negative scores' bit patterns
    // run backwards, so they are inverted, and the positive ones sort
    // above them (`-0.0` became `+0.0` above).
    let bits = rounded.to_bits();
    if bits >> 63 == 1 {
        !bits
    } else {
        bits | 1 << 63
    }
}

type TrialWork<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One attempt of an open, from the dial to the handshake's end.
struct OpenRun<'a, D: Driver> {
    candidate: Arc<Candidate<D>>,
    index: usize,
    permit: AttemptPermit,
    stage: RunStage<'a, D>,
    /// Lets others have the key and the permits once the answer is overdue.
    watch: TrialWork<'a, ()>,
    /// Another attempt may start beside it: it was not answered in time,
    late: bool,
    /// or the network changed.
    outdated: bool,
}

enum RunStage<'a, D: Driver> {
    Dialing(TrialWork<'a, Result<PreparedCarrier<D>, TrialResult>>),
    Dialed(PreparedCarrier<D>),
    Handshake {
        work: TrialWork<'a, (Option<Session<D>>, TrialResult)>,
        /// When another handshake may start beside it.
        overdue: Instant,
    },
}

/// The attempts of an open and what it has tried.
struct OpenRace<'a, D: Driver> {
    runs: Vec<OpenRun<'a, D>>,
    /// By the candidate's index: whether it has nothing left to start,
    used: Vec<bool>,
    /// when it was tried first,
    first: Vec<Option<Instant>>,
    /// and when it may be tried again beside an attempt not answered.
    again: Vec<Option<Instant>>,
    start_after: Instant,
}

impl<D: Driver> OpenRace<'_, D> {
    /// Lets the candidate begin again on the new network.
    fn afresh(&mut self, index: usize) {
        self.used[index] = false;
        self.first[index] = None;
        self.again[index] = None;
    }

    /// Takes the run's failure: it ends the candidate's tries, unless it
    /// comes from being stopped or from the old network.
    fn failed(&mut self, run: &OpenRun<'_, D>, moved: bool, now: Instant) {
        let state = run.permit.start_handle().progress();
        self.start_after = now;
        if state.outdated || moved {
            if !run.outdated {
                self.afresh(run.index);
            }
        } else {
            self.used[run.index] = !state.stopped;
        }
    }

    /// The attempt is overdue. The next ones of its candidate keep apart by
    /// half of the time it has been silent.
    fn overdue(&mut self, i: usize, now: Instant) {
        let run = &mut self.runs[i];
        run.late = true;
        let index = run.index;
        let silent = now.saturating_duration_since(self.first[index].unwrap_or(now));
        let taken = now.saturating_duration_since(run.permit.start_handle().reserved());
        self.used[index] = false;
        self.again[index] = now.checked_add((silent / 2).saturating_sub(taken));
        self.start_after = now;
    }

    fn running(&self) -> bool {
        self.runs.iter().any(|run| !run.late)
    }
}

/// What one pass of an open over its candidates found.
struct OpenPass<'a> {
    waiting: &'a mut Option<CarrierWait>,
    /// When to look again.
    retry: Option<Instant>,
    /// A candidate that may still start while the rest cools.
    others: bool,
    /// The domain has no permit for another attempt now.
    full: bool,
}

impl OpenPass<'_> {
    fn wait(&mut self, reason: ControllerBlock, until: Instant) {
        CarrierWait::note(self.waiting, reason, until);
        self.retry = super::deadline::earlier(self.retry, Some(until));
    }
}

enum OpenHold {
    Due,
    Waits,
    Cools,
}

/// The domain takes no more demand of this open.
struct OpenRefused;

/// The time an open has.
#[derive(Clone, Copy)]
struct OpenSpan {
    asked: Instant,
    /// The longest that a pause may hold a candidate.
    most: Duration,
    deadline: Option<Instant>,
}

enum RaceStep<D: Driver> {
    Ended,
    Opened(usize, Box<Result<PreparedCarrier<D>, TrialResult>>),
    Established(usize, Option<Session<D>>, TrialResult),
    Changed,
}

/// The health observer attached to a member's pipes runs in the state commit.
pub(crate) struct MemberFaults {
    joined: Instant,
    window_end: Option<Instant>,
    state: Mutex<MemberFaultState>,
}

struct MemberFaultState {
    source: Option<FeedbackSource>,
    needed: Vec<MemberDirection>,
    window_closed: bool,
    faulted: bool,
    service_since: Option<Instant>,
    exposure_since: Option<Instant>,
    sampled_rtt: Option<Instant>,
    /// Pins the cache entry while the member serves in all its directions.
    health: Option<super::cache::HealthPin>,
}

struct MemberDirection {
    pipe: PipeId,
    half: crate::PipeHalf,
    recovered: bool,
    settled: bool,
    /// A held pipe serves no direction, whatever its health.
    held: bool,
}

impl MemberDirection {
    fn serves(&self) -> bool {
        self.recovered && !self.held
    }

    fn stable(&self) -> bool {
        self.settled && self.serves()
    }
}

impl crate::proto::session::CapacityObserver for MemberFaults {
    fn capacity_sample(&self, capacity: &crate::Reading<u64>) {
        let (Some(rate), Some(at), Some(until)) =
            (capacity.get(), capacity.at(), capacity.valid_until())
        else {
            return;
        };
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.observation(
            CacheOutcome::Performance,
            CarrierObservation {
                at: Some(at),
                rate,
                valid_for: until.saturating_duration_since(at),
                ..CarrierObservation::default()
            },
        );
    }
}

impl MemberFaults {
    pub(super) fn new(
        source: FeedbackSource,
        joined: Instant,
        stats: &[crate::PipeStats],
    ) -> Arc<Self> {
        let mut needed = Vec::new();
        for info in stats {
            for (half, direction) in [
                (crate::PipeHalf::Outbound, info.health.send),
                (crate::PipeHalf::Inbound, info.health.receive),
            ] {
                if direction.state != crate::PipeHealthState::Absent {
                    needed.push(MemberDirection {
                        pipe: info.pipe,
                        half,
                        recovered: direction.recovered(),
                        settled: direction.settled,
                        held: info.held_by.any(),
                    });
                }
            }
        }
        let service_since = needed.iter().all(MemberDirection::serves).then_some(joined);
        let mut faults = MemberFaultState {
            source: Some(source),
            needed,
            window_closed: false,
            faulted: false,
            service_since,
            exposure_since: None,
            sampled_rtt: None,
            health: None,
        };
        faults.sync_health();
        let window_end = faults
            .source
            .as_ref()
            .and_then(|source| joined.checked_add(source.cache.drop_window()));
        Arc::new(Self {
            joined,
            window_end,
            state: Mutex::new(faults),
        })
    }

    pub(super) fn transfer(&self, next: Option<FeedbackSource>, at: Instant) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.advance(&mut state, at);
        // A member's feedback goes to the key it joined under: a takeover
        // moves the cache and journal, not the key.
        let next = match (next, &state.source) {
            (Some(next), Some(old)) => Some(next.attributed(old.key.clone())),
            (next, _) => next,
        };
        let same = state
            .source
            .as_ref()
            .zip(next.as_ref())
            .is_some_and(|(old, new)| old.cache.shares_history(&new.cache) && old.key == new.key);
        if !same {
            state.close_exposure(at);
            state.service_since = state.service_since.map(|_| at);
        }
        state.source = next;
        state.sync_health();
    }

    pub(crate) fn observe(&self, change: &crate::PipeHealthChange) {
        if let Some((source, outcome, observation)) = self.dropped(change) {
            source.observation(outcome, observation);
        }
    }

    /// As [`Self::observe`] for a pipe the peer's notice ended, which does
    /// not say whether its connection failed, and so took others with it.
    /// The drop is charged once that is known; no attempt for its key starts
    /// before.
    #[cfg(feature = "tokio")]
    pub(super) fn observe_notice(&self, change: &crate::PipeHealthChange) -> Option<DueDrop> {
        let (source, outcome, observation) = self.dropped(change)?;
        source.cache.await_fault(&source.key);
        Some(DueDrop {
            source,
            outcome,
            observation,
        })
    }

    /// Follows the member's health; the drop to charge, if the change is one.
    fn dropped(
        &self,
        change: &crate::PipeHealthChange,
    ) -> Option<(FeedbackSource, CacheOutcome, CarrierObservation)> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.advance(&mut state, change.at);
        let recovered = state.update(change.at, |part| {
            if part.pipe == change.pipe && part.half == change.half {
                part.recovered = change.after.recovered();
                part.settled = change.after.settled;
            }
        });
        if change.at >= self.joined && change.reason.is_fault() && !change.before.reason.is_fault()
        {
            if state.faulted {
                return None;
            }
            state.faulted = true;
            let duration = change.at.saturating_duration_since(self.joined);
            let outcome = if self.window_end.is_none_or(|end| change.at < end) {
                state.window_closed = true;
                CacheOutcome::ShortDrop
            } else {
                CacheOutcome::LateDrop
            };
            let observation = CarrierObservation {
                at: Some(change.at),
                duration,
                physical_failure: change.physical_failure.clone(),
                ..CarrierObservation::default()
            };
            return Some((state.source.clone()?, outcome, observation));
        }
        if state.faulted && recovered {
            state.faulted = false;
        }
        None
    }

    #[cfg(all(test, feature = "tokio"))]
    pub(super) fn is_stable(&self) -> bool {
        self.state.lock().unwrap().stable()
    }

    /// A hold ends the member's service without a fault, and its release
    /// resumes it.
    pub(crate) fn observe_hold(&self, pipe: PipeId, held: bool, at: Instant) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.advance(&mut state, at);
        if state.update(at, |part| {
            if part.pipe == pipe {
                part.held = held;
            }
        }) {
            state.faulted = false;
        }
    }

    pub(crate) fn observe_time(&self, now: Instant) -> Option<Instant> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.advance(&mut state, now)
    }

    /// Takes the latest round trip of the pipes of `member`.
    pub(super) fn observe_performance(
        &self,
        core: &crate::proto::session::SessionCore,
        member: &crate::MemberSnapshot,
        now: Instant,
    ) {
        let rtt = member
            .pipes
            .iter()
            .map(|&pipe| core.pipe_rtt(pipe, now))
            .max_by_key(crate::Reading::at);
        if let Some(mut observation) = rtt.and_then(|rtt| self.capture_rtt(&rtt)) {
            observation.deliver();
        }
    }

    pub(super) fn capture_rtt(
        &self,
        reading: &crate::Reading<Duration>,
    ) -> Option<MemberRttObservation> {
        let (at, rtt, until) = (reading.at()?, reading.last()?, reading.valid_until()?);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.sampled_rtt.is_some_and(|old| at <= old) {
            return None;
        }
        state.sampled_rtt = Some(at);
        let source = state.source.clone()?;
        let mut observation = CarrierObservation::measured(Some(at), Some(rtt), 0);
        observation.valid_for = until.saturating_duration_since(at);
        Some(MemberRttObservation(Some((source, observation))))
    }

    fn advance(&self, state: &mut MemberFaultState, now: Instant) -> Option<Instant> {
        let boundary = self.window_end?;
        let settled = !state.faulted && state.stable();
        let mut next = None;
        if !state.window_closed && now >= boundary {
            state.window_closed = true;
            if settled {
                state.observation(
                    CacheOutcome::Survived,
                    CarrierObservation {
                        at: Some(boundary),
                        duration: boundary.duration_since(self.joined),
                        ..CarrierObservation::default()
                    },
                );
                state.exposure_since = state.source.is_some().then_some(boundary);
            }
        } else if !state.window_closed {
            next = Some(boundary);
        }
        if settled && now >= boundary && state.source.is_some() {
            state.exposure_since.get_or_insert(now);
        }
        if settled
            && let Some(start) = state.service_since
            && let Some(source) = &state.source
            && let Some((deadline, hold)) = source.cache.health_deadline(&source.key, start, now)
        {
            if deadline <= now {
                state.observation(
                    CacheOutcome::Recovered,
                    CarrierObservation {
                        at: Some(deadline),
                        duration: hold,
                        ..CarrierObservation::default()
                    },
                );
            } else {
                next = Some(next.map_or(deadline, |at| at.min(deadline)));
            }
        }
        next
    }
}

/// One member measurement, addressed to the cache bound at capture.
pub(super) struct MemberRttObservation(Option<(FeedbackSource, CarrierObservation)>);

impl MemberRttObservation {
    pub(super) fn deliver(&mut self) {
        if let Some((source, sample)) = self.0.take() {
            source.observation(CacheOutcome::Performance, sample);
        }
    }
}

impl MemberFaultState {
    /// The single writer of the member's health pin.
    fn sync_health(&mut self) {
        let wanted = self
            .source
            .as_ref()
            .filter(|_| self.service_since.is_some());
        match (wanted, &self.health) {
            (Some(source), Some(pin)) if pin.holds(&source.cache, &source.key) => {}
            (Some(source), _) => {
                self.health = Some(super::cache::HealthPin::new(&source.cache, &source.key));
            }
            (None, _) => self.health = None,
        }
    }

    fn stable(&self) -> bool {
        !self.needed.is_empty() && self.needed.iter().all(MemberDirection::stable)
    }

    /// Changes the directions at `at` and follows the member's service and
    /// stability; whether it serves in all its directions now.
    fn update(&mut self, at: Instant, change: impl FnMut(&mut MemberDirection)) -> bool {
        let was_stable = self.stable();
        self.needed.iter_mut().for_each(change);
        let serves = !self.needed.is_empty() && self.needed.iter().all(MemberDirection::serves);
        if serves {
            self.service_since.get_or_insert(at);
        } else {
            self.service_since = None;
        }
        self.sync_health();
        if !self.stable() {
            self.close_exposure(at);
        } else if !was_stable && let Some(source) = &self.source {
            // The member became stable in all its directions: a pipe gain,
            // which makes the earlier drops final or ends an outage.
            source.regained();
        }
        serves
    }

    fn observation(&self, outcome: CacheOutcome, observation: CarrierObservation) {
        if let Some(source) = &self.source {
            source.observation(outcome, observation);
        }
    }

    fn close_exposure(&mut self, at: Instant) {
        if let Some(start) = self.exposure_since.take() {
            let duration = at.saturating_duration_since(start);
            if !duration.is_zero() {
                self.observation(
                    CacheOutcome::Lifetime,
                    CarrierObservation {
                        at: Some(at),
                        duration,
                        ..CarrierObservation::default()
                    },
                );
            }
        }
    }
}

impl<D: Driver> ChoiceSource<D> {
    pub(super) fn new(
        candidates: Vec<Candidate<D>>,
        scored: bool,
        cache: CarrierCache,
        attempt_timeout: Duration,
        dial_after: super::controller::DialSchedule,
    ) -> Self {
        Self {
            registry: tokio::sync::watch::Sender::new(
                candidates.into_iter().map(Arc::new).collect(),
            ),
            scored,
            cache,
            attempt_timeout,
            dial_after,
        }
    }

    /// The current candidate table.
    pub(super) fn registry(&self) -> Registry<D> {
        self.registry.borrow().clone()
    }

    /// The candidate now registered at `index`.
    pub(super) fn candidate(&self, index: usize) -> Arc<Candidate<D>> {
        self.registry()[index].clone()
    }

    /// Replaces the cache keys of the given candidates in one swap; the
    /// previous table stays valid for whoever holds it.
    pub(super) fn rekey(&self, keys: &[(usize, Arc<str>)]) {
        self.registry.send_if_modified(|registry| {
            if keys
                .iter()
                .all(|(i, key)| registry[*i].key() == key.as_ref())
            {
                return false;
            }
            let next = Arc::make_mut(registry);
            for (index, key) in keys {
                Arc::make_mut(&mut next[*index]).cache_key.clone_from(key);
            }
            true
        });
    }

    fn score(&self, candidate: &Candidate<D>, now: Instant) -> CarrierRank {
        self.cache.rank_at(
            candidate.key(),
            candidate.kind,
            candidate.variant.as_deref().unwrap_or_default(),
            now,
        )
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio"))]
    pub(super) fn fixture_ranking(&self) -> Vec<crate::CandidateId> {
        self.ranked()
            .into_iter()
            .map(|entry| entry.candidate.id.clone())
            .collect()
    }

    fn ranked(&self) -> Vec<Ranked<D>> {
        let now = self.cache.clock_domain().now();
        let mut order: Vec<_> = self
            .registry()
            .iter()
            .enumerate()
            .filter(|(_, candidate)| candidate.can_bootstrap())
            .map(|(index, candidate)| {
                let score = self.score(candidate, now);
                let round = if candidate.standby {
                    2
                } else {
                    u8::from(score.retry_at.is_some())
                };
                Ranked {
                    candidate: candidate.clone(),
                    index,
                    group: (round, candidate.tier),
                    score,
                }
            })
            .collect();
        order.sort_by_key(|rank| {
            (
                rank.group,
                rank.score.retry_at,
                std::cmp::Reverse(if self.scored {
                    score_order(rank.score.score)
                } else {
                    0
                }),
                rank.index,
            )
        });
        order
    }

    pub(super) async fn race_bootstrap(
        &self,
        config: &Arc<Config>,
        credential: Option<Arc<dyn crate::CarrierCredential>>,
        owner: &Owner,
        trials: &mut BootstrapError,
    ) -> Option<(usize, Session<D>, u64)> {
        let asked = self.cache.clock_domain().now();
        let limit = config.handshake_wait();
        let sequence = Arc::new(AtomicU64::new(0));
        let span = OpenSpan {
            asked,
            most: limit / 2,
            deadline: asked.checked_add(limit),
        };
        let (index, session) = self
            .race_candidates(config, credential, owner, trials, &sequence, span)
            .await?;
        Some((index, session, sequence.load(Ordering::Relaxed)))
    }

    /// Starts the candidates one after another and runs one handshake at a
    /// time. An attempt that is not answered in the usual time goes on, but
    /// holds up the others no longer: its candidate is tried again beside it,
    /// and the first session wins.
    async fn race_candidates(
        &self,
        config: &Arc<Config>,
        credential: Option<Arc<dyn crate::CarrierCredential>>,
        owner: &Owner,
        trials: &mut BootstrapError,
        sequence: &Arc<AtomicU64>,
        span: OpenSpan,
    ) -> Option<(usize, Session<D>)> {
        struct PendingDemand<'a>(&'a Owner);
        impl Drop for PendingDemand<'_> {
            fn drop(&mut self) {
                self.0.blocked();
            }
        }

        let _demand = PendingDemand(owner);
        let clock = self.cache.clock_domain();
        // Only a granted attempt fixes a candidate's key. Future starts
        // rank the remaining registrations afresh on every wake.
        let candidates = self.registry();
        let mut race = OpenRace::<'_, D> {
            runs: Vec::new(),
            used: candidates.iter().map(|c| !c.can_bootstrap()).collect(),
            first: vec![None; candidates.len()],
            again: vec![None; candidates.len()],
            start_after: span.asked,
        };
        drop(candidates);
        let mut ended = false;
        loop {
            let mut domain = owner.subscribe();
            let mut cache = self.cache.subscribe();
            let mut registry = self.registry.subscribe();
            let now = clock.now();
            self.review(&mut race, trials, now);
            let mut next = None;
            let mut full = false;
            // What runs at the deadline still decides the session's fate.
            if !ended && race.used.contains(&false) {
                if now < race.start_after {
                    next = Some(race.start_after);
                } else {
                    let mut pass = OpenPass {
                        waiting: &mut trials.waiting,
                        retry: None,
                        others: race.running(),
                        full: false,
                    };
                    match self.open_next(owner, &race, span, now, &mut pass) {
                        Ok(Some((rank, grant, permit))) => {
                            trials.waiting = None;
                            let run =
                                self.dial(rank, grant, permit, sequence, span, credential.as_ref());
                            race.used[run.index] = true;
                            race.first[run.index].get_or_insert(now);
                            race.runs.push(run);
                            race.start_after =
                                crate::util::saturating_deadline(now, CONTROLLER_STAGGER);
                            continue;
                        }
                        Ok(None) => (next, full) = (pass.retry, pass.full),
                        Err(OpenRefused) => return None,
                    }
                }
            }
            if !full {
                owner.blocked();
            }
            Self::shake_hands(&mut race, config, now);
            if race.runs.is_empty() && (ended || !race.used.contains(&false)) {
                return None;
            }
            for run in &race.runs {
                if let RunStage::Handshake { overdue, .. } = run.stage
                    && !run.late
                {
                    next = super::deadline::earlier(next, Some(overdue));
                }
            }
            let progress = std::future::poll_fn(|cx| {
                for (i, run) in race.runs.iter_mut().enumerate() {
                    let step = match &mut run.stage {
                        RunStage::Dialing(work) => work
                            .as_mut()
                            .poll(cx)
                            .map(|opened| RaceStep::Opened(i, Box::new(opened))),
                        RunStage::Dialed(_) => Poll::Pending,
                        RunStage::Handshake { work, .. } => work
                            .as_mut()
                            .poll(cx)
                            .map(|(session, report)| RaceStep::Established(i, session, report)),
                    };
                    if step.is_ready() {
                        return step;
                    }
                    let _ = run.watch.as_mut().poll(cx);
                }
                Poll::Pending
            });
            let step = tokio::select! {
                biased;
                step = progress => step,
                () = super::deadline::sleep::<D>(clock, span.deadline), if !ended => RaceStep::Ended,
                _ = domain.changed() => RaceStep::Changed,
                _ = cache.changed() => RaceStep::Changed,
                _ = registry.changed() => RaceStep::Changed,
                () = super::deadline::sleep::<D>(clock, next) => RaceStep::Changed,
            };
            match step {
                RaceStep::Ended => ended = true,
                RaceStep::Changed => {}
                RaceStep::Opened(i, opened) => match *opened {
                    Ok(carrier) => race.runs[i].stage = RunStage::Dialed(carrier),
                    Err(report) => self.fail(&mut race, i, report, trials),
                },
                RaceStep::Established(i, None, report) => self.fail(&mut race, i, report, trials),
                RaceStep::Established(i, Some(session), report) => {
                    let run = race.runs.remove(i);
                    run.permit.confirm();
                    Self::record(&run.permit, &report);
                    trials.push(report);
                    for run in &race.runs {
                        trials.push(cancelled(&run.candidate));
                    }
                    return Some((run.index, session));
                }
            }
        }
    }

    fn fail(
        &self,
        race: &mut OpenRace<'_, D>,
        i: usize,
        report: TrialResult,
        trials: &mut BootstrapError,
    ) {
        let run = race.runs.remove(i);
        Self::record(&run.permit, &report);
        trials.push(report);
        race.failed(&run, self.moved(&run), self.cache.clock_domain().now());
    }

    /// Whether the candidate has another key now.
    fn moved(&self, run: &OpenRun<'_, D>) -> bool {
        run.permit
            .start_handle()
            .moved(self.candidate(run.index).key())
    }

    /// Follows what the cache, the network and the registry did to the
    /// attempts.
    fn review(&self, race: &mut OpenRace<'_, D>, trials: &mut BootstrapError, now: Instant) {
        let mut i = 0;
        while i < race.runs.len() {
            let run = &race.runs[i];
            let start = run.permit.start_handle();
            let moved = self.moved(run);
            let state = start.progress();
            if moved || state.stopped {
                if moved {
                    start.leave();
                }
                let run = race.runs.remove(i);
                trials.push(cancelled(&run.candidate));
                race.failed(&run, moved, now);
                continue;
            }
            if let RunStage::Handshake { overdue, .. } = run.stage
                && now >= overdue
                && !state.overdue
            {
                start.overdue(now, 0.0, None);
            }
            let state = start.progress();
            if state.outdated && !run.outdated {
                let index = run.index;
                let run = &mut race.runs[i];
                (run.late, run.outdated) = (true, true);
                race.afresh(index);
                race.start_after = now;
            } else if state.overdue && !run.late {
                race.overdue(i, now);
            }
            i += 1;
        }
    }

    fn dial<'a>(
        &'a self,
        rank: Ranked<D>,
        grant: Grant,
        permit: AttemptPermit,
        sequence: &Arc<AtomicU64>,
        span: OpenSpan,
        credential: Option<&Arc<dyn crate::CarrierCredential>>,
    ) -> OpenRun<'a, D> {
        let clock = self.cache.clock_domain();
        let start = permit.start_handle();
        let at = start.reserved();
        let attempt = crate::util::saturating_deadline(at, self.attempt_timeout);
        let deadline = span.deadline.map_or(attempt, |d| attempt.min(d));
        let work = prepare_bootstrap(
            rank.candidate.clone(),
            clock,
            sequence.clone(),
            (at, deadline),
            grant,
            start.clone(),
            credential.cloned(),
        );
        let watch = async move {
            let (_fixed, mut end) = tokio::sync::watch::channel(deadline);
            start.until_overdue::<D>(&mut end).await;
            start.overdue(clock.now(), 0.0, None);
            start.offer_permits::<D>(&end).await;
            std::future::pending::<()>().await;
        };
        OpenRun {
            candidate: rank.candidate,
            index: rank.index,
            permit,
            stage: RunStage::Dialing(Box::pin(work)),
            watch: Box::pin(watch),
            late: false,
            outdated: false,
        }
    }

    /// Starts the next handshake unless one runs that is not overdue.
    fn shake_hands<'a>(race: &mut OpenRace<'a, D>, config: &'a Arc<Config>, now: Instant) {
        let mut runs = race.runs.iter();
        if runs.any(|run| !run.late && matches!(run.stage, RunStage::Handshake { .. })) {
            return;
        }
        let dialed = |run: &&mut OpenRun<'a, D>| matches!(run.stage, RunStage::Dialed(_));
        let Some(run) = race.runs.iter_mut().find(dialed) else {
            return;
        };
        let pending = RunStage::Dialing(Box::pin(std::future::pending()));
        let RunStage::Dialed(opened) = std::mem::replace(&mut run.stage, pending) else {
            unreachable!("a dialed run");
        };
        // The dial shows how fast the path answers.
        let usual = opened
            .open_time
            .saturating_mul(3)
            .clamp(Duration::from_secs(1), Duration::from_secs(3));
        let candidate = run.candidate.clone();
        run.stage = RunStage::Handshake {
            work: Box::pin(async move { establish_bootstrap(&candidate, config, opened).await }),
            overdue: crate::util::saturating_deadline(now, usual),
        };
    }

    /// The next candidate an open may try, with its attempt.
    ///
    /// Untried candidates and those that do not cool go first. The host
    /// asked for a session, so once nothing else is left to try, the
    /// candidate whose cooldown ends first is tried now.
    fn open_next(
        &self,
        owner: &Owner,
        race: &OpenRace<'_, D>,
        span: OpenSpan,
        at: Instant,
        pass: &mut OpenPass<'_>,
    ) -> Result<Option<(Ranked<D>, Grant, AttemptPermit)>, OpenRefused> {
        *pass.waiting = None;
        let mut ranked = self.ranked();
        ranked.retain(|rank| !race.used[rank.index]);
        ranked.sort_by_key(|rank| race.first[rank.index].is_some());
        let mut cooling = Vec::new();
        for rank in ranked {
            let mut times = self.cache.open_times(
                rank.candidate.key(),
                &rank.candidate,
                (span.asked, span.most, at),
            );
            times.ready = times.ready.max(race.again[rank.index]);
            match self.hold_open(owner, &rank.candidate, times, at, pass) {
                OpenHold::Waits => continue,
                OpenHold::Cools => {
                    cooling.push((times, rank));
                    continue;
                }
                OpenHold::Due => {}
            }
            if let Some((grant, permit)) = self.try_open(owner, &rank.candidate, at, pass)? {
                return Ok(Some((rank, grant, permit)));
            }
            if pass.full {
                return Ok(None);
            }
        }
        if pass.others {
            return Ok(None);
        }
        cooling.sort_by_key(|(times, _)| times.until);
        for (times, rank) in cooling {
            if let Some(ready) = times.ready.filter(|&ready| ready > at) {
                pass.wait(times.reason(), ready);
                break;
            }
            if let Some((grant, permit)) = self.try_open(owner, &rank.candidate, at, pass)? {
                return Ok(Some((rank, grant, permit)));
            }
            if pass.full {
                break;
            }
        }
        Ok(None)
    }

    /// Whether the candidate's pause, its cooldown or the host holds it back
    /// in an open, noting until when.
    fn hold_open(
        &self,
        owner: &Owner,
        candidate: &Candidate<D>,
        times: super::cache::OpenTimes,
        at: Instant,
        pass: &mut OpenPass<'_>,
    ) -> OpenHold {
        let start = StartKind::Open;
        let gate = self.dial_after.gate(&candidate.id);
        let after = gate.blocked(at);
        let ready = times.ready.filter(|&ready| ready > at);
        if after.is_none() && times.held.is_none() && ready.is_none() {
            return OpenHold::Due;
        }
        let host = super::cache::HostGates::of(Some(&gate), start, at);
        let admission = self
            .cache
            .candidate_admission(candidate.key(), candidate, start, host);
        let peer = self
            .cache
            .next_candidate_retry(candidate.key(), candidate, start, at);
        let cools = times.held.is_some();
        let (hold, reason) = match admission {
            Err(crate::RetryAdmission::PeerRetry) => (OpenHold::Waits, ControllerBlock::PeerRetry),
            _ if after.is_some() => (OpenHold::Waits, ControllerBlock::DialAfter),
            _ if cools => (OpenHold::Cools, times.reason()),
            _ => (OpenHold::Waits, times.reason()),
        };
        // A candidate that only pauses goes first once it is ready.
        pass.others |= after.is_some() || !cools && reason != ControllerBlock::PeerRetry;
        if let Some(until) = peer.max(after).max(ready).max(times.held) {
            pass.wait(reason, until);
        }
        self.suppress_due(owner, candidate, start, reason);
        hold
    }

    fn try_open(
        &self,
        owner: &Owner,
        candidate: &Candidate<D>,
        at: Instant,
        pass: &mut OpenPass<'_>,
    ) -> Result<Option<(Grant, AttemptPermit)>, OpenRefused> {
        let gate = self.dial_after.gate(&candidate.id);
        match self.grant_attempt(owner, candidate, 1, StartKind::Open, true, &gate) {
            Ok(granted) => return Ok(Some(granted)),
            Err(ControllerBlock::OwnerClosed | ControllerBlock::QueueFull) => {
                return Err(OpenRefused);
            }
            Err(ControllerBlock::Execution | ControllerBlock::Cleanup) => pass.full = true,
            Err(ControllerBlock::PeerRetry) => {
                let retry = self.cache.next_candidate_retry(
                    candidate.key(),
                    candidate,
                    StartKind::Open,
                    at,
                );
                if let Some(retry) = retry {
                    pass.wait(ControllerBlock::PeerRetry, retry);
                }
            }
            Err(_) => pass.others = true,
        }
        Ok(None)
    }

    pub(super) fn suppress_due(
        &self,
        owner: &Owner,
        candidate: &Candidate<D>,
        start: StartKind,
        reason: ControllerBlock,
    ) {
        let key = candidate.key();
        let opportunity = owner
            .starts
            .opportunity(&super::cache::candidate_key(key, candidate), 0);
        self.cache
            .suppress_start(key, candidate, &opportunity, start, reason);
    }

    pub(super) fn grant_attempt(
        &self,
        owner: &Owner,
        candidate: &Candidate<D>,
        cleanup: usize,
        start: StartKind,
        keep_pending: bool,
        gate: &super::controller::DialGate,
    ) -> Result<(Grant, AttemptPermit), ControllerBlock> {
        let key = candidate.key();
        let suppress = |reason| {
            let block = ControllerBlock::from_admission(reason);
            self.suppress_due(owner, candidate, start, block);
            block
        };
        let at = self.cache.clock_domain().now();
        if let Err(reason) = self.cache.candidate_admission(
            key,
            candidate,
            start,
            super::cache::HostGates::of(Some(gate), start, at),
        ) {
            if !keep_pending {
                owner.blocked();
            }
            return Err(suppress(reason));
        }
        let mut refused = None;
        let grant = owner.grant_with(
            Demand {
                opener: true,
                cleanup,
            },
            keep_pending,
            || {
                self.cache
                    .begin(key, candidate, start, Some(gate.clone()))
                    .map(|permit| permit.with_opportunity(owner.starts.clone()))
                    .map_err(|reason| {
                        refused = Some(reason);
                        ControllerBlock::from_admission(reason)
                    })
            },
        );
        if let Some(reason) = refused {
            if !keep_pending {
                owner.blocked();
            }
            suppress(reason);
        } else if let Err(
            block @ (ControllerBlock::Execution
            | ControllerBlock::Cleanup
            | ControllerBlock::QueueFull),
        ) = grant
        {
            self.suppress_due(owner, candidate, start, block);
            let due = match start {
                StartKind::Open => true,
                StartKind::Recovery { stagger, .. } => stagger.is_none_or(|due| due <= at),
                StartKind::Ordinary => false,
            };
            if due && block != ControllerBlock::QueueFull {
                owner.stop_silent(at);
            }
        }
        grant.map(|(grant, permit)| {
            let work = grant.work();
            (grant, permit.with_work(work))
        })
    }

    /// Charges an attempt's outcome to the key it started under.
    fn record(permit: &AttemptPermit, trial: &TrialResult) {
        let outcome = match trial.outcome {
            _ if trial.expired => return permit.start_handle().timed_out(),
            CandidateOutcome::Usable => CacheOutcome::Usable,
            CandidateOutcome::Refused | CandidateOutcome::Failed | CandidateOutcome::TimedOut => {
                CacheOutcome::Failed
            }
            CandidateOutcome::Cancelled => return,
        };
        permit.start_handle().handshake(outcome, None);
    }

    pub(super) fn feedback(&self, candidate: &Candidate<D>) -> FeedbackSource {
        FeedbackSource {
            cache: self.cache.clone(),
            key: super::cache::candidate_key(candidate.key(), candidate),
            outage: None,
        }
    }
}

#[derive(Clone)]
pub(super) struct FeedbackSource {
    cache: CarrierCache,
    key: super::cache::Key,
    outage: Option<super::cache::OutageLog>,
}

/// A drop whose charge waits for what the pipe's connection tells.
#[cfg(feature = "tokio")]
pub(super) struct DueDrop {
    source: FeedbackSource,
    outcome: CacheOutcome,
    observation: CarrierObservation,
}

#[cfg(feature = "tokio")]
impl DueDrop {
    pub(super) fn charge(mut self, failure: Option<Arc<crate::CarrierFailureEvent>>) {
        self.observation.physical_failure = failure;
        self.source.observation(self.outcome, self.observation);
        self.source.cache.fault_charged(&self.source.key);
    }
}

impl FeedbackSource {
    /// The same cache and outage journal, charged to `key`.
    pub(super) fn attributed(mut self, key: super::cache::Key) -> Self {
        self.key = key;
        self
    }

    pub(super) fn with_outage(mut self, outage: &super::cache::OutageLog) -> Self {
        if self.cache.shares_history(outage.cache()) {
            self.outage = Some(outage.clone());
        }
        self
    }

    fn observation(&self, outcome: CacheOutcome, sample: CarrierObservation) {
        match &self.outage {
            Some(outage) if matches!(outcome, CacheOutcome::ShortDrop | CacheOutcome::LateDrop) => {
                // A drop stays retractable until the session regains a pipe.
                outage.with(true, |journal| {
                    self.cache
                        .report_journaled(&self.key, outcome, sample, journal);
                });
            }
            _ => {
                let (key, kind, variant) = &self.key;
                let _ = self.cache.report(key, *kind, variant, outcome, sample);
            }
        }
    }

    fn regained(&self) {
        if let Some(outage) = &self.outage {
            outage.connected();
        }
    }
}

#[cfg(test)]
#[test]
fn score_order_treats_signed_zero_as_one_bucket() {
    assert_eq!(score_order(-0.0), score_order(0.0));
    assert_eq!(score_order(0.5e-9), score_order(0.0));
    assert!(score_order(1e-9) > score_order(0.0));
    assert!(score_order(-1.0) < score_order(-0.5));
    assert!(score_order(-0.5) < score_order(0.0));
    assert!(score_order(0.0) < score_order(0.5));
}

#[cfg(test)]
#[test]
fn a_carrier_error_while_draining_is_no_fault_of_the_carrier() {
    let cache = CarrierCache::default();
    let joined = crate::ClockDomain::default().now();
    let observer = MemberFaults {
        joined,
        window_end: None,
        state: Mutex::new(MemberFaultState {
            source: Some(FeedbackSource {
                cache: cache.clone(),
                key: ("route".into(), CarrierKind::Streaming, String::new()),
                outage: None,
            }),
            needed: Vec::new(),
            window_closed: false,
            faulted: false,
            service_since: None,
            exposure_since: None,
            sampled_rtt: None,
            health: None,
        }),
    };
    for (reason, faults) in [
        (crate::PipeHealthReason::PlannedDrain, 0),
        (crate::PipeHealthReason::CarrierError, 1),
    ] {
        let error = io::ErrorKind::ConnectionReset;
        observer.observe(&crate::PipeHealthChange {
            seq: 1,
            pipe: PipeId(0),
            half: crate::PipeHalf::Outbound,
            before: crate::DirectionHealth::default(),
            after: crate::DirectionHealth {
                reason,
                state: crate::PipeHealthState::Ended,
                ..crate::DirectionHealth::default()
            },
            reason,
            at: joined,
            since_join: Duration::ZERO,
            failure: Some(PipeFailure::Carrier(error.into())),
            physical_failure: None,
        });
        let metrics = cache.retry_metrics("route", CarrierKind::Streaming, "");
        assert_eq!(metrics.faults, faults, "{reason:?}");
    }
}

#[cfg(test)]
#[test]
fn feedback_transfer_keeps_original_window_and_closes_exposure() {
    let origin = crate::ClockDomain::default().now();
    let cache = |window| {
        let mut config = crate::control::CarrierCacheConfig::default();
        config.drop_window = Duration::from_secs(window);
        CarrierCache::new(config).unwrap()
    };
    let old = cache(10);
    let next = cache(1);
    let key = ("route".into(), CarrierKind::Streaming, String::new());
    let joined = origin.checked_sub(Duration::from_secs(20)).unwrap();
    let observer = MemberFaults {
        joined,
        window_end: Some(joined + Duration::from_secs(10)),
        state: Mutex::new(MemberFaultState {
            source: Some(FeedbackSource {
                cache: old.clone(),
                key: key.clone(),
                outage: None,
            }),
            needed: vec![MemberDirection {
                pipe: PipeId(0),
                half: crate::PipeHalf::Outbound,
                recovered: true,
                settled: true,
                held: false,
            }],
            window_closed: false,
            faulted: false,
            service_since: Some(joined),
            exposure_since: None,
            sampled_rtt: None,
            health: None,
        }),
    };
    let boundary = joined + Duration::from_secs(10);
    observer.transfer(
        Some(FeedbackSource {
            cache: next.clone(),
            key,
            outage: None,
        }),
        joined + Duration::from_secs(2),
    );
    assert_eq!(
        observer.observe_time(joined + Duration::from_secs(3)),
        Some(boundary)
    );
    assert_eq!(
        next.score("route", CarrierKind::Streaming, "")
            .window_survived,
        0.0
    );
    observer.observe_time(boundary);
    observer.transfer(None, boundary + Duration::from_secs(3));
    assert_eq!(
        old.score("route", CarrierKind::Streaming, "")
            .window_survived,
        0.0
    );
    let score = next.score("route", CarrierKind::Streaming, "");
    assert!(score.window_survived > 0.0);
    assert!(score.post_window_seconds > 2.9);
}
