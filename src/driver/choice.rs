//! Candidate registration, staggered bootstrap and committed member feedback.

use super::controller::domain::{CleanupObserver, Demand, Grant, Owner, confirm};
use super::controller::{CONTROLLER_STAGGER, ControllerBlock};
use crate::atomic::{AtomicU64, try_update};
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use super::cache::{AttemptPermit, CacheOutcome, CarrierCache, CarrierObservation, CarrierRank};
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

/// The URL of a candidate dialed at a URL and the URL redirects last led
/// it to: later carriers start from the final URL. Safe for concurrent use.
#[derive(Debug)]
pub struct HttpTarget {
    base: String,
    current: Mutex<Option<String>>,
}

impl HttpTarget {
    /// A target at `base`.
    pub fn new(base: impl Into<String>) -> Self {
        Self {
            base: base.into(),
            current: Mutex::new(None),
        }
    }

    /// The URL the next carrier starts from.
    pub fn url(&self) -> String {
        self.lock().clone().unwrap_or_else(|| self.base.clone())
    }

    /// The URL the target was made with.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Records the final URL of a carrier that redirects led to.
    pub fn redirected(&self, last: &str) {
        *self.lock() = (last != self.base).then(|| last.to_owned());
    }

    /// Starts the next carrier from the base URL again.
    pub fn reset(&self) {
        *self.lock() = None;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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
            Some(bootstrap) => CarrierOpenerFor::new(move |req| {
                let open = if req.stage == OpenStage::Bootstrap {
                    bootstrap.clone()
                } else {
                    opener.clone()
                };
                async move { open.open(req).await }
            }),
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
        Some(CarrierOpenerFor::new(move |request| {
            let (dial, variant) = (dial.clone(), variant.clone());
            async move {
                let mut opened = dial.open(request).await;
                for carrier in &mut opened.carriers {
                    D::candidate_metadata(carrier, kind, variant.as_ref());
                }
                opened
            }
        }))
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
        };
        Self {
            opener: self.opener.map(wrapped),
            ..self
        }
    }

    /// Names the target its dial opens carriers at, for a kind dialed at a
    /// URL: the dial starts at [`HttpTarget::url`] and records where
    /// redirects led it ([`HttpTarget::redirected`]); a carrier choice keeps
    /// that URL per server in its [`CarrierCache`] while the kind is
    /// usable, and starts the target at its base URL again after a failure.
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

/// Outcomes when no candidate could establish the session.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct BootstrapError {
    /// Actual attempts in observation order.
    pub results: Vec<CandidateResult>,
    first_failure: Option<Arc<ConnectError>>,
}

// Equality compares the complete observed sequence. The underlying I/O
// error is retained for source traversal and has no identity in a snapshot.
impl PartialEq for BootstrapError {
    fn eq(&self, other: &Self) -> bool {
        self.results == other.results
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
    }
}

fn timed_out(reason: impl Into<String>) -> ConnectError {
    ConnectError::Io(Arc::new(io::Error::new(
        io::ErrorKind::TimedOut,
        reason.into(),
    )))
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
    let (opener, cleanup) = grant.reserve_opener::<D>(candidate.start_opener());
    let host_clock = clock.clone();
    let host_admission = admission.clone();
    let (send, task) = tokio::sync::oneshot::channel();
    D::spawn_controller(async move {
        let _execution = execution;
        let result = async {
            if host_clock.now() >= deadline {
                host_admission.suppress(ControllerBlock::Deadline);
                return Err(crate::RetryAdmission::Deadline);
            }
            let _host = super::capacity_change::OpenerLifetime(&host_admission);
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
        }
        .await;
        let _ = send.send(result);
    });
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
            return Err(result(
                &candidate,
                Err((
                    CandidateOutcome::TimedOut,
                    timed_out("the carrier did not open before the deadline"),
                )),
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
    let remaining = prepared.deadline.saturating_duration_since(now);
    let limit = prepared
        .open_time
        .saturating_mul(3)
        .clamp(Duration::from_secs(1), Duration::from_secs(3))
        .min(remaining);
    if remaining.is_zero() {
        let error = "the carrier's bootstrap deadline elapsed".to_owned();
        return (
            None,
            result(cand, Err((CandidateOutcome::TimedOut, timed_out(error)))),
        );
    }
    let deadline = now.checked_add(limit).unwrap_or(prepared.deadline);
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
            return (None, result(cand, Err((CandidateOutcome::TimedOut, timed_out("bootstrap deadline elapsed during carrier setup")))));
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
                "{} carrier: no transport parameters within {limit:?}",
                cand.kind
            );
            (
                None,
                result(cand, Err((CandidateOutcome::TimedOut, timed_out(e)))),
            )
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
    registry: Mutex<Registry<D>>,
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

struct OpeningTrial<'a, D: Driver> {
    candidate: Arc<Candidate<D>>,
    index: usize,
    permit: AttemptPermit,
    work: TrialWork<'a, Result<PreparedCarrier<D>, TrialResult>>,
}

type TrialWork<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

struct BootstrapTrial<'a, D: Driver> {
    index: usize,
    work: TrialWork<'a, (Option<Session<D>>, TrialResult)>,
}

enum RaceStep<D: Driver> {
    Opened(usize, Box<Result<PreparedCarrier<D>, TrialResult>>),
    Established(Option<Session<D>>, TrialResult),
    StartNext(Option<(Grant, AttemptPermit)>),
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
    fn capacity_sample(&self, rate: crate::AckDelivery) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.observation(
            CacheOutcome::Performance,
            CarrierObservation {
                at: Some(rate.end),
                rate: rate.bytes_per_second,
                valid_for: rate.valid_for,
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
                        held: info.held,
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
                return;
            }
            state.faulted = true;
            let outcome = if self.window_end.is_none_or(|end| change.at < end) {
                state.window_closed = true;
                CacheOutcome::ShortDrop
            } else {
                CacheOutcome::LateDrop
            };
            state.observation(
                outcome,
                CarrierObservation {
                    at: Some(change.at),
                    physical_failure: change.physical_failure.clone(),
                    ..CarrierObservation::default()
                },
            );
        } else if state.faulted && recovered {
            state.faulted = false;
        }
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

    pub(super) fn observe_performance(&self, pipes: &[&crate::PipeStats]) {
        let rtt = pipes
            .iter()
            .filter_map(|pipe| pipe.protocol_rtt)
            .max_by_key(|sample| sample.0);
        if let Some(rtt) = rtt
            && let Some(mut observation) = self.capture_rtt(rtt)
        {
            observation.deliver();
        }
    }

    pub(super) fn capture_rtt(
        &self,
        (at, rtt, valid_for): (Instant, Duration, Duration),
    ) -> Option<MemberRttObservation> {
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
        observation.valid_for = valid_for;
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
            registry: Mutex::new(candidates.into_iter().map(Arc::new).collect()),
            scored,
            cache,
            attempt_timeout,
            dial_after,
        }
    }

    /// The current candidate table.
    pub(super) fn registry(&self) -> Registry<D> {
        self.registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The candidate now registered at `index`.
    pub(super) fn candidate(&self, index: usize) -> Arc<Candidate<D>> {
        self.registry()[index].clone()
    }

    /// Replaces the cache keys of the given candidates in one swap; the
    /// previous table stays valid for whoever holds it.
    pub(super) fn rekey(&self, keys: &[(usize, Arc<str>)]) {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut next = registry.to_vec();
        for (index, key) in keys {
            let mut candidate = (*next[*index]).clone();
            candidate.cache_key = key.clone();
            next[*index] = Arc::new(candidate);
        }
        *registry = next.into();
    }

    pub(super) fn next_dial_after(&self) -> Option<Instant> {
        let now = self.cache.clock_domain().now();
        self.registry()
            .iter()
            .filter(|candidate| candidate.can_bootstrap())
            .filter_map(|candidate| self.dial_after.blocked(&candidate.id, now))
            .min()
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
        let deadline = self
            .cache
            .clock_domain()
            .now()
            .checked_add(config.handshake_wait());
        let sequence = Arc::new(AtomicU64::new(0));
        let mut changed = self.cache.subscribe();
        loop {
            let order = self.ranked();
            for stage in order.chunk_by(|a, b| a.group == b.group) {
                let during = self.race_stage(
                    config,
                    credential.clone(),
                    owner,
                    stage,
                    trials,
                    (&sequence, deadline),
                );
                let established = tokio::select! {
                    biased;
                    () = super::deadline::sleep::<D>(self.cache.clock_domain(), deadline) => None,
                    established = during => established,
                };
                if let Some((index, session)) = established {
                    return Some((index, session, sequence.load(Ordering::Relaxed)));
                }
            }
            let now = self.cache.clock_domain().now();
            if !trials.results.is_empty()
                || order.is_empty()
                || deadline.is_some_and(|end| now >= end)
            {
                return None;
            }
            let retry = order
                .iter()
                .filter_map(|rank| {
                    let candidate = &*rank.candidate;
                    self.dial_after.blocked(&candidate.id, now).max(
                        self.cache
                            .next_candidate_retry(candidate.key(), candidate, false, None),
                    )
                })
                .chain(deadline)
                .min();
            owner.blocked();
            tokio::select! {
                () = super::deadline::sleep::<D>(self.cache.clock_domain(), retry) => {}
                _ = changed.changed() => {}
            }
        }
    }

    async fn race_stage(
        &self,
        config: &Arc<Config>,
        credential: Option<Arc<dyn crate::CarrierCredential>>,
        owner: &Owner,
        stage: &[Ranked<D>],
        trials: &mut BootstrapError,
        (sequence, deadline): (&Arc<AtomicU64>, Option<Instant>),
    ) -> Option<(usize, Session<D>)> {
        let mut remaining = stage.iter();
        let mut opening = Vec::<OpeningTrial<'_, D>>::new();
        let mut ready =
            VecDeque::<(Arc<Candidate<D>>, usize, AttemptPermit, PreparedCarrier<D>)>::new();
        let mut establishing = None::<BootstrapTrial<'_, D>>;
        let mut next_start = self.cache.clock_domain().now();
        loop {
            if establishing.is_none()
                && let Some((candidate, index, permit, opened)) = ready.pop_front()
            {
                let work = async move {
                    let result = establish_bootstrap(&candidate, config, opened).await;
                    if result.0.is_some() {
                        permit.confirm();
                    }
                    self.record(&candidate, result.1.outcome, true);
                    result
                };
                establishing = Some(BootstrapTrial {
                    index,
                    work: Box::pin(work),
                });
            }
            let occupied = opening.len() + ready.len() + usize::from(establishing.is_some());
            let can_start = remaining.len() != 0;
            if !can_start {
                if occupied == 0 {
                    return None;
                }
                owner.blocked();
            }
            let progress = std::future::poll_fn(|cx| {
                if let Some(trial) = &mut establishing
                    && let Poll::Ready((session, result)) = trial.work.as_mut().poll(cx)
                {
                    return Poll::Ready(RaceStep::Established(session, result));
                }
                for (i, trial) in opening.iter_mut().enumerate() {
                    if let Poll::Ready(result) = trial.work.as_mut().poll(cx) {
                        return Poll::Ready(RaceStep::Opened(i, Box::new(result)));
                    }
                }
                Poll::Pending
            });
            let step = tokio::select! {
                biased;
                step = progress => step,
                grant = self.bootstrap_grant(owner, remaining.as_slice(), next_start), if can_start => RaceStep::StartNext(grant),
            };

            match step {
                RaceStep::StartNext(grant) => {
                    let rank = remaining.next()?;
                    let (index, candidate) = (rank.index, rank.candidate.clone());
                    let Some((grant, permit)) = grant else {
                        continue;
                    };
                    let at = self.cache.clock_domain().now();
                    if deadline.is_some_and(|end| at >= end) {
                        return None;
                    }
                    self.cache.prime(candidate.key(), &candidate);
                    let work = prepare_bootstrap(
                        candidate.clone(),
                        self.cache.clock_domain(),
                        sequence.clone(),
                        (at, {
                            let attempt =
                                crate::util::saturating_deadline(at, self.attempt_timeout);
                            deadline.map_or(attempt, |d| attempt.min(d))
                        }),
                        grant,
                        permit.start_handle(),
                        credential.clone(),
                    );
                    opening.push(OpeningTrial {
                        candidate,
                        index,
                        permit,
                        work: Box::pin(work),
                    });
                    next_start = crate::util::saturating_deadline(at, CONTROLLER_STAGGER);
                }
                RaceStep::Opened(i, opened) => {
                    let trial = opening.remove(i);
                    match *opened {
                        Ok(carrier) => {
                            ready.push_back((trial.candidate, trial.index, trial.permit, carrier));
                        }
                        Err(report) => {
                            self.record(&trial.candidate, report.outcome, true);
                            trials.push(report);
                            next_start = self.cache.clock_domain().now();
                        }
                    }
                }
                RaceStep::Established(session, report) => {
                    let index = establishing.take()?.index;
                    trials.push(report);
                    if let Some(session) = session {
                        let cancelled = ready
                            .into_iter()
                            .map(|(candidate, ..)| candidate)
                            .chain(opening.into_iter().map(|trial| trial.candidate));
                        trials
                            .results
                            .extend(cancelled.map(|candidate| CandidateResult {
                                kind: candidate.kind,
                                variant: candidate.variant.clone(),
                                outcome: CandidateOutcome::Cancelled,
                                joined: false,
                                error: None,
                            }));
                        return Some((index, session));
                    }
                    next_start = self.cache.clock_domain().now();
                }
            }
        }
    }

    async fn bootstrap_grant(
        &self,
        owner: &Owner,
        remaining: &[Ranked<D>],
        next_start: Instant,
    ) -> Option<(Grant, AttemptPermit)> {
        struct PendingDemand<'a>(&'a Owner);
        impl Drop for PendingDemand<'_> {
            fn drop(&mut self) {
                self.0.blocked();
            }
        }

        let candidate = &remaining.first()?.candidate;
        let gate = self.dial_after.gate(&candidate.id);
        super::deadline::sleep::<D>(self.cache.clock_domain(), Some(next_start)).await;
        let _demand = PendingDemand(owner);
        let mut domain_changed = owner.subscribe();
        let mut cache_changed = self.cache.subscribe();
        loop {
            match self.grant_attempt(owner, candidate, 1, false, true, &gate) {
                Ok(grant) => return Some(grant),
                Err(
                    ControllerBlock::Cooling
                    | ControllerBlock::RecoveryWait
                    | ControllerBlock::PeerRetry
                    | ControllerBlock::RefusalBackoff
                    | ControllerBlock::DialAfter
                    | ControllerBlock::InFlight
                    | ControllerBlock::OwnerClosed,
                ) => return None,
                Err(_) => {
                    tokio::select! {
                        _ = domain_changed.changed() => {}
                        _ = cache_changed.changed() => {}
                    }
                }
            }
        }
    }

    pub(super) fn suppress_due(
        &self,
        owner: &Owner,
        candidate: &Candidate<D>,
        start: super::cache::StartKind,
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
        recovery: bool,
        keep_pending: bool,
        gate: &super::controller::DialGate,
    ) -> Result<(Grant, AttemptPermit), ControllerBlock> {
        let key = candidate.key();
        let suppress = |reason| {
            let block = ControllerBlock::from_admission(reason);
            self.suppress_due(owner, candidate, gate.start_kind(recovery), block);
            block
        };
        let at = self.cache.clock_domain().now();
        if let Err(reason) = self.cache.candidate_admission(
            key,
            candidate,
            recovery,
            gate.recovery_cutoff(),
            super::cache::HostGates::of(Some(gate), recovery, at),
        ) {
            owner.blocked();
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
                    .begin(key, candidate, recovery, Some(gate.clone()))
                    .map(|permit| permit.with_opportunity(owner.starts.clone()))
                    .map_err(|reason| {
                        refused = Some(reason);
                        ControllerBlock::from_admission(reason)
                    })
            },
        );
        if let Some(reason) = refused {
            owner.blocked();
            suppress(reason);
        } else if let Err(
            block @ (ControllerBlock::Execution
            | ControllerBlock::Cleanup
            | ControllerBlock::QueueFull),
        ) = grant
        {
            self.suppress_due(owner, candidate, gate.start_kind(recovery), block);
        }
        grant
    }

    /// Charges an attempt's outcome to the key it started under.
    fn record(&self, candidate: &Candidate<D>, feedback: CandidateOutcome, start_cooling: bool) {
        let outcome = match feedback {
            CandidateOutcome::Usable => CacheOutcome::Usable,
            CandidateOutcome::Refused | CandidateOutcome::Failed | CandidateOutcome::TimedOut => {
                CacheOutcome::Failed
            }
            CandidateOutcome::Cancelled => return,
        };
        self.cache
            .record(candidate.key(), candidate, outcome, start_cooling);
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
