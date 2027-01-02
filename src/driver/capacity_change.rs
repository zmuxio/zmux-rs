//! Explicit, session-owned reservations and independently observable Join attempts.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use super::attachment::{CarrierReservation, PipeOutcome};
use super::handle::{Driver, Session, Shared, State, WeakSession, session_ended_wait};
use crate::proto::session::JoinDeadline;
use crate::{
    AccountingTicket, CandidateId, Directions, MemberId, PipeDirection, PipeError, PipeFailure,
    PipeId, PipeOptions, SessionError,
};

#[cfg(all(test, zmux_dev_checkout, feature = "test-hooks", feature = "tokio"))]
#[rustfmt::skip]
mod reservation_vectors;

/// A locally suppressed attempt for a candidate key.
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum RetryAdmission {
    /// Another attempt has this key's only in-flight token.
    AlreadyInFlight,
    /// The shared missing-direction retry opportunity has not arrived.
    RecoveryWait,
    /// The ordinary scoring cooldown is active.
    Cooling,
    /// An authenticated peer retry delay for the key has not elapsed.
    PeerRetry,
    /// The peer's protocol Join refusal backoff has not elapsed.
    RefusalBackoff,
    /// The host's candidate schedule prohibits this start.
    DialAfter,
    /// Current direction demand does not authorize this work.
    Coverage,
    /// Authorization or topology excludes this candidate.
    Unauthorized,
    /// The candidate has no opener: its members come from claims alone.
    ClaimOnly,
    /// The active replacement intent avoids this candidate.
    CandidateAvoided,
    /// Opener or Join capacity is exhausted.
    Capacity,
    /// The operation deadline has elapsed.
    Deadline,
    /// The reservation was cancelled, superseded, or already started.
    Stale,
}

impl fmt::Display for RetryAdmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlreadyInFlight => "a candidate attempt is already in flight",
            Self::RecoveryWait => "waiting for recovery cadence",
            Self::Cooling => "the candidate is cooling",
            Self::PeerRetry => "the peer requires a later retry",
            Self::RefusalBackoff => "the peer's Join refusal backoff is running",
            Self::DialAfter => "the host requires a later start",
            Self::Coverage => "the candidate no longer supplies needed coverage",
            Self::Unauthorized => "the candidate is excluded by authorization or topology",
            Self::ClaimOnly => "the candidate has no opener",
            Self::CandidateAvoided => "the replacement intent avoids the candidate",
            Self::Capacity => "opener or Join capacity is exhausted",
            Self::Deadline => "the operation deadline elapsed",
            Self::Stale => "the attempt reservation is no longer current",
        })
    }
}

impl std::error::Error for RetryAdmission {}

/// Key gate for a controller-owned opener. Manual and private attempts need no gate.
pub(super) trait OpenerAdmission: Send + Sync {
    /// Opener entry, with the session's Join refusal backoff and whether
    /// the attempt's deadline has passed.
    fn start(&self, refusal: Option<Instant>, expired: bool) -> Result<(), RetryAdmission>;
    fn suppress(&self, reason: crate::control::ControllerBlock);
    fn replied(&self, at: Instant);
}

/// Runs a host's opener until it returns or, unless it goes on
/// [until then](CarrierOpenerFor::until_return), nobody waits for its result.
pub(super) async fn run_opener<T: Send>(
    mut result: tokio::sync::oneshot::Sender<T>,
    until_return: bool,
    open: impl Future<Output = T> + Send,
) {
    let opened = tokio::select! {
        biased;
        opened = open => opened,
        () = result.closed(), if !until_return => return,
    };
    let _ = result.send(opened);
}

/// One attachment in a member's intended layout.
#[derive(Debug, Clone, PartialEq)]
pub struct AttachmentSpec {
    /// Local directions served once the Join confirms.
    pub directions: Directions,
    /// Record, scheduling and liveness settings.
    pub options: PipeOptions,
}

impl AttachmentSpec {
    /// Declares the local direction independently of carrier I/O requirements.
    #[must_use]
    pub fn new(directions: Directions, options: PipeOptions) -> Self {
        Self {
            directions,
            options,
        }
    }

    fn join_options(&self) -> PipeOptions {
        let mut options = self.options.clone();
        options.direction = match self.directions {
            Directions::SEND => PipeDirection::Out,
            Directions::RECEIVE => PipeDirection::In,
            _ => PipeDirection::Bidi,
        };
        options
    }
}

/// One explicit member to open and hand over.
#[derive(Debug, Clone, PartialEq)]
pub struct MemberSpec {
    /// Host candidate identity, if known.
    pub candidate: Option<CandidateId>,
    /// Exact number and directions of carriers the opener will hand over.
    pub attachments: Vec<AttachmentSpec>,
}

impl MemberSpec {
    pub(super) fn expected(&self) -> Directions {
        self.attachments
            .iter()
            .fold(Directions::NONE, |set, a| set.union(a.directions))
    }
}

/// A batch of additions and planned retirements.
#[derive(Clone)]
pub struct ChangeRequest {
    /// Policy revision observed when planning this batch.
    pub policy_revision: u64,
    /// Capacity watermark from the observation used to plan the batch.
    pub observed: u64,
    /// Time allowed to make the change, its openers included. Zero uses the
    /// session Join timeout. A join ends
    /// [`MAX_JOIN_TIMEOUT`](crate::MAX_JOIN_TIMEOUT) after it began even if
    /// the change has longer.
    pub timeout: Duration,
    /// New members to prepare.
    pub add: Vec<MemberSpec>,
    /// Whole existing members to retire at commit.
    pub drain: Vec<MemberId>,
    /// Minimum epoch of new Joins, if required.
    pub min_epoch: u64,
    /// Default credential for this operation, excluded from logs and cache keys.
    pub credential: Option<Arc<dyn crate::CarrierCredential>>,
}
impl fmt::Debug for ChangeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangeRequest")
            .field("policy_revision", &self.policy_revision)
            .field("observed", &self.observed)
            .field("timeout", &self.timeout)
            .field("add", &self.add)
            .field("drain", &self.drain)
            .field("min_epoch", &self.min_epoch)
            .finish_non_exhaustive()
    }
}
impl PartialEq for ChangeRequest {
    fn eq(&self, other: &Self) -> bool {
        self.policy_revision == other.policy_revision
            && self.observed == other.observed
            && self.timeout == other.timeout
            && self.add == other.add
            && self.drain == other.drain
            && self.min_epoch == other.min_epoch
            && match (&self.credential, &other.credential) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }
}

impl ChangeRequest {
    /// Prepares a request based on an atomic capacity observation.
    #[must_use]
    pub fn new<M>(capacity: &crate::CapacitySnapshot<M>, timeout: Duration) -> Self {
        Self {
            credential: None,
            policy_revision: capacity.policy_revision,
            observed: capacity.observed,
            timeout,
            add: Vec::new(),
            drain: Vec::new(),
            min_epoch: 0,
        }
    }
}

/// A stable session-local identifier allocated when an opener starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttemptId(pub u64);

/// Why a carrier is being opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptCause {
    /// Establish the session.
    Initial,
    /// Explicit capacity change.
    Manual,
    /// Cover a missing direction.
    Recovery,
    /// Satisfy a target quota.
    Target,
    /// Replace a member the target drains.
    Replace,
}

/// Handshake to perform on the resources handed over by the opener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenStage {
    /// Start a session with one bidirectional carrier.
    Bootstrap,
    /// Add the declared layout to an existing session.
    Join,
}

/// The request actually granted to a carrier opener.
#[derive(Clone)]
#[non_exhaustive]
pub struct OpenRequest {
    /// Identity of this actual opener call.
    pub attempt: AttemptId,
    /// Why the resources are needed.
    pub cause: AttemptCause,
    /// Directions requested by this attempt.
    pub need: Directions,
    /// First handshake or Join.
    pub stage: OpenStage,
    /// Exact layout of the required carriers.
    pub layout: Vec<AttachmentSpec>,
    /// Monotonic setup deadline.
    pub deadline: Instant,
    /// Default credential for this operation, excluded from logs and cache keys.
    pub credential: Option<Arc<dyn crate::CarrierCredential>>,
}
impl fmt::Debug for OpenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenRequest")
            .field("attempt", &self.attempt)
            .field("cause", &self.cause)
            .field("need", &self.need)
            .field("stage", &self.stage)
            .field("layout", &self.layout)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

/// The resources already opened, including a possible partially failed open.
///
/// All returned carriers transfer to the attempt and are released by its executor.
#[derive(Debug)]
pub struct OpenedCarriersFor<C> {
    /// Carriers in the layout order.
    pub carriers: Vec<C>,
    /// Error completing the layout, if any.
    pub error: Option<io::Error>,
}

impl<C> OpenedCarriersFor<C> {
    /// Hands over a complete layout.
    #[must_use]
    pub fn ready(carriers: Vec<C>) -> Self {
        Self {
            carriers,
            error: None,
        }
    }
}

impl<C> From<io::Result<Vec<C>>> for OpenedCarriersFor<C> {
    fn from(result: io::Result<Vec<C>>) -> Self {
        match result {
            Ok(carriers) => Self::ready(carriers),
            Err(error) => Self {
                carriers: Vec::new(),
                error: Some(error),
            },
        }
    }
}

type OpenFuture<C> = Pin<Box<dyn Future<Output = OpenedCarriersFor<C>> + Send>>;
type OpenFn<C> = dyn Fn(OpenRequest) -> OpenFuture<C> + Send + Sync;

/// Opens the actual carriers and hands them to the session executor.
///
/// Its future is dropped once its attempt is no longer needed, and a
/// candidate may be opened again while an earlier attempt still waits.
pub struct CarrierOpenerFor<C> {
    open: Arc<OpenFn<C>>,
    until_return: bool,
}

impl<C> Clone for CarrierOpenerFor<C> {
    fn clone(&self) -> Self {
        Self {
            open: self.open.clone(),
            until_return: self.until_return,
        }
    }
}

impl<C: Send + 'static> CarrierOpenerFor<C> {
    /// Wraps an asynchronous opener.
    pub fn new<F, Fut, O>(open: F) -> Self
    where
        F: Fn(OpenRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = O> + Send + 'static,
        O: Into<OpenedCarriersFor<C>> + 'static,
    {
        Self {
            open: Arc::new(move |request| {
                let result = open(request);
                Box::pin(async move { result.await.into() })
            }),
            until_return: false,
        }
    }

    /// Keeps the opener's future until it returns, for work that dropping it
    /// does not stop, such as a dial on another thread: it counts against the
    /// controller's limits until then, and what it returns late is closed.
    #[must_use]
    pub fn until_return(mut self) -> Self {
        self.until_return = true;
        self
    }

    /// Runs as long as one of the openers it wraps does.
    pub(super) fn wrapping(mut self, until_return: bool) -> Self {
        self.until_return = until_return;
        self
    }

    pub(super) fn runs_until_return(&self) -> bool {
        self.until_return
    }

    /// Opens a single attachment using a request-aware dial function.
    pub fn single<F, Fut>(open: F) -> Self
    where
        F: Fn(OpenRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<C>> + Send + 'static,
    {
        Self::new(move |request| {
            let result = open(request);
            async move { result.await.map(|carrier| vec![carrier]) }
        })
    }

    /// Hands over carriers already owned by the caller on the first invocation.
    #[must_use]
    pub fn prepared(carriers: Vec<C>) -> Self {
        let carriers = super::sync::Mutex::new(Some(carriers));
        Self::new(move |_| {
            let carriers = super::sync::lock(&carriers)
                .take()
                .ok_or_else(|| io::Error::other("prepared carriers already handed over"));
            std::future::ready(carriers)
        })
    }

    /// Opens the requested carriers and transfers even partial results.
    pub async fn open(&self, request: OpenRequest) -> OpenedCarriersFor<C> {
        (self.open)(request).await
    }
}

impl<C> fmt::Debug for CarrierOpenerFor<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierOpener").finish_non_exhaustive()
    }
}

/// A terminal attempt's stable classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttemptReason {
    /// The opener returned a carrier error.
    DialFailed,
    /// The opener panicked or returned an invalid layout.
    HookFailed,
    /// The host cancelled the attempt.
    Cancelled,
    /// The policy or target changed before handoff.
    NoLongerNeeded,
    /// The host moved the permitted start after this reservation.
    DialAfter,
    /// The session closed.
    SessionClosed,
    /// The monotonic deadline elapsed.
    Deadline,
    /// An authenticated Join Reply refused the attachment.
    JoinRefused,
    /// The attachment failed before confirmation. This includes the peer
    /// closing the carrier without a Reply after denying Join authorization.
    ConfirmationFailed,
    /// All attachments confirmed.
    Confirmed,
}

/// A terminal, immutable attempt result.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AttemptResult {
    /// Attempt identity. Zero while admitted work is waiting for its opener to start.
    pub id: AttemptId,
    /// Originating controller generation, when managed.
    pub generation: Option<u64>,
    /// Session-local identity of the reserved capacity batch.
    pub batch: u64,
    /// Stable terminal reason.
    pub reason: AttemptReason,
    /// Original Join failure, when available.
    pub error: Option<PipeError>,
    /// Opener error, when available.
    pub open_error: Option<Arc<io::Error>>,
    /// Complete or retained degraded member.
    pub member: Option<MemberId>,
    /// Assigned attachment IDs in submission order.
    pub pipes: Vec<PipeId>,
    /// Accounting tickets of carriers taken into the session.
    pub tickets: Vec<AccountingTicket>,
}

impl AttemptReason {
    /// Whether the attempt itself failed to deliver. Recovery pacing advances
    /// on every such failure; attribution decides only the candidate charge.
    pub(crate) const fn is_failure(self) -> bool {
        match self {
            Self::DialFailed
            | Self::HookFailed
            | Self::Deadline
            | Self::JoinRefused
            | Self::ConfirmationFailed => true,
            Self::Cancelled
            | Self::NoLongerNeeded
            | Self::DialAfter
            | Self::SessionClosed
            | Self::Confirmed => false,
        }
    }
}

impl AttemptResult {
    pub(crate) fn candidate_failed(&self) -> bool {
        Self::attributed(self.reason, self.error.as_ref())
    }

    fn attributed(reason: AttemptReason, error: Option<&PipeError>) -> bool {
        reason == AttemptReason::DialFailed
            || matches!(
                reason,
                AttemptReason::ConfirmationFailed
                    | AttemptReason::Deadline
                    | AttemptReason::JoinRefused
            ) && matches!(
                error,
                Some(
                    PipeError::Io(_)
                        | PipeError::Failed(PipeFailure::Carrier(_) | PipeFailure::Stalled)
                )
            )
    }
}

/// Attempt progress. A stalled observer can read the latest snapshot.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AttemptSnapshot {
    /// Attempt identity. Zero while admitted work is waiting for its opener to start.
    pub id: AttemptId,
    /// Originating controller generation, when managed.
    pub generation: Option<u64>,
    /// Session-local identity of the reserved capacity batch.
    pub batch: u64,
    /// Reason for opening the carriers.
    pub cause: AttemptCause,
    /// Requested directions.
    pub need: Directions,
    /// Candidate assigned by the host.
    pub candidate: Option<CandidateId>,
    /// Member identity allocated at attempt admission.
    pub member: MemberId,
    /// Assigned attachment IDs in layout order.
    pub pipes: Vec<PipeId>,
    /// Attachments whose authenticated Reply was observed.
    pub replied: Vec<PipeId>,
    /// Attachments confirmed by the peer.
    pub confirmed: Vec<PipeId>,
    /// Monotonic time when host execution starts.
    pub started: Option<Instant>,
    /// Monotonic terminal time, once known.
    pub ended: Option<Instant>,
    /// Immutable terminal result, once available.
    pub result: Option<AttemptResult>,
}

/// An attempt observation handle. Dropping this handle only stops observation.
#[derive(Clone)]
pub struct Attempt {
    cancel: Arc<dyn Fn() + Send + Sync>,
    progress: watch::Receiver<AttemptSnapshot>,
}

impl fmt::Debug for Attempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attempt")
            .field("id", &self.progress.borrow().id)
            .finish_non_exhaustive()
    }
}

impl Attempt {
    fn new<D: Driver>(
        session: &Session<D>,
        submission: Submission,
        progress: watch::Receiver<AttemptSnapshot>,
    ) -> Self {
        let owner = session.downgrade();
        let cancel = Arc::new(move || {
            if let Some(shared) = owner.shared() {
                shared.command(|state| submission.cancel(state));
            }
        });
        Self { cancel, progress }
    }

    pub(super) fn member(&self) -> MemberId {
        self.progress.borrow().member
    }

    pub(super) fn finished_at(&self) -> Option<Instant> {
        self.progress.borrow().ended
    }

    /// Reads the latest progress.
    #[must_use]
    pub fn snapshot(&self) -> AttemptSnapshot {
        self.progress.borrow().clone()
    }

    /// Waits for an immutable result. Dropping this future cancels the wait.
    pub async fn wait(&self) -> AttemptResult {
        let mut progress = self.progress.clone();
        if let Ok(snapshot) = progress.wait_for(|p| p.result.is_some()).await
            && let Some(result) = &snapshot.result
        {
            return result.clone();
        }
        let abandoned = progress.borrow();
        AttemptResult {
            id: abandoned.id,
            generation: abandoned.generation,
            batch: abandoned.batch,
            reason: AttemptReason::SessionClosed,
            error: None,
            open_error: None,
            member: None,
            pipes: abandoned.pipes.clone(),
            tickets: Vec::new(),
        }
    }

    /// Requests cancellation of unconfirmed work.
    pub fn cancel(&self) {
        let pending = self.progress.borrow().result.is_none();
        if pending {
            (self.cancel)();
        }
    }
}

/// Why a capacity batch could not advance.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ChangeError {
    /// The session has closed.
    Closed(SessionError),
    /// The peer did not negotiate multipath.
    NotNegotiated,
    /// The submitted policy or controller revision is stale.
    Stale,
    /// A measurement that a retirement relies on no longer stands.
    StaleReference(Box<super::controller::StaleReference>),
    /// The absolute deadline has arrived.
    Deadline,
    /// Protocol or physical capacity is occupied, including a member that
    /// another transaction already intends to remove.
    Capacity,
    /// Current topology excludes one of the requested candidate directions.
    Unauthorized,
    /// The index is already claimed, or the request is invalid.
    Invalid,
    /// The named member is no longer indexed.
    UnknownMember(MemberId),
    /// The new members have not confirmed.
    Unconfirmed,
    /// The new members have not completed their stability hold.
    Unstable,
    /// Removing the requested members would lose a required direction.
    Coverage,
    /// The requested minimum epoch is not active.
    Epoch,
    /// The transaction is no longer active.
    Cancelled,
    /// The protocol refused the requested drain.
    Drain(PipeError),
    /// A prepared attachment failed. The settled reason survives even
    /// when the carrier supplied no error.
    Attempt {
        /// Terminal classification of the Join attempt.
        reason: AttemptReason,
        /// Underlying attachment or opener error, if any.
        error: Option<PipeError>,
    },
}

impl fmt::Display for ChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "capacity change: {self:?}")
    }
}

impl std::error::Error for ChangeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Closed(e) => Some(e),
            Self::StaleReference(e) => Some(&**e),
            Self::Drain(e) | Self::Attempt { error: Some(e), .. } => Some(e),
            _ => None,
        }
    }
}

impl From<PipeError> for ChangeError {
    fn from(error: PipeError) -> Self {
        match error {
            PipeError::NoDirectionCoverage => Self::Coverage,
            _ => Self::Drain(error),
        }
    }
}

#[derive(Default)]
pub(super) struct Changes {
    sequence: u64,
    attempts: u64,
    reserved: usize,
    batches: BTreeMap<u64, Batch>,
    waiting: BTreeMap<u64, Queued>,
    recovery_streak: usize,
    pub(super) generation: u64,
    pub(super) controller: Option<(u64, u64)>,
}

struct Queued {
    request: ChangeRequest,
    revision: Option<(u64, u64)>,
    deadline: Option<Instant>,
    total: usize,
}

impl Queued {
    fn repairs(&self, missing: Directions) -> bool {
        self.request.add.iter().any(|member| {
            let directions = member.expected();
            directions.difference(missing) != directions
        })
    }

    fn ready<D: Driver>(
        &self,
        state: &State<D>,
        capacity: crate::CapacitySnapshot<()>,
        at: Instant,
    ) -> bool {
        // Before the batch exists: nothing awaited has happened yet.
        if self.deadline.is_some_and(|deadline| at >= deadline)
            || self.request.policy_revision != capacity.policy_revision
            || self.request.min_epoch > state.core.epoch().unwrap_or(0)
            || self.revision.is_some_and(|revision| {
                state
                    .control
                    .as_ref()
                    .and_then(|control| control.changes.controller)
                    != Some(revision)
            })
        {
            return false;
        }
        if !self.request.drain.is_empty() {
            let members = state.core.members();
            let batches = state
                .control
                .as_ref()
                .map(|control| &control.changes.batches);
            if self.request.drain.iter().any(|id| {
                !members.iter().any(|m| m.id == *id)
                    || batches.is_some_and(|batches| {
                        batches.values().any(|b| b.request.drain.contains(id))
                    })
            }) {
                return false;
            }
        }
        self.total
            <= join_room(
                state,
                capacity,
                Room::of(
                    &self.request,
                    self.repairs(capacity.required.difference(capacity.covered)),
                ),
                at,
            )
    }
}

/// The capacity a batch is admitted against.
#[derive(Clone, Copy)]
pub(super) enum Room<'a> {
    /// New members within the steady target.
    Ordinary,
    /// A batch supplying a missing direction: the unretired cap alone.
    Repair,
    /// A batch draining these members: the core's replacement rule.
    Replacement(&'a [MemberId]),
}

impl<'a> Room<'a> {
    fn of(request: &'a ChangeRequest, repairs: bool) -> Self {
        if repairs {
            Self::Repair
        } else if request.drain.is_empty() {
            Self::Ordinary
        } else {
            Self::Replacement(&request.drain)
        }
    }
}

pub(super) fn join_room<D: Driver>(
    state: &State<D>,
    snapshot: crate::CapacitySnapshot<()>,
    room: Room<'_>,
    at: Instant,
) -> usize {
    let reserved = state.reserved_joins();
    let protocol = match room {
        Room::Ordinary => state.core.join_room(at).saturating_sub(reserved),
        Room::Repair => state.core.repair_join_room(at).saturating_sub(reserved),
        Room::Replacement(drain) => state.core.replacement_join_room(at, drain, reserved),
    };
    let unopened = state
        .control
        .as_ref()
        .map_or(0, |control| control.changes.unopened_carriers());
    let carriers = snapshot
        .local_carrier_limit
        .saturating_sub(snapshot.local_carriers);
    protocol.min(carriers.saturating_sub(unopened))
}

fn layout_size(request: &ChangeRequest) -> Result<usize, ChangeError> {
    let drains: BTreeSet<_> = request.drain.iter().collect();
    if drains.len() != request.drain.len() {
        return Err(ChangeError::Invalid);
    }
    request
        .add
        .iter()
        .try_fold(0usize, |total, member| {
            if member.attachments.is_empty()
                || member
                    .attachments
                    .iter()
                    .any(|a| a.directions == Directions::NONE || a.options.validate().is_err())
            {
                return None;
            }
            total.checked_add(member.attachments.len())
        })
        .ok_or(ChangeError::Invalid)
}

impl Changes {
    pub(super) fn current(&self, stamp: (u64, u64)) -> bool {
        self.controller == Some(stamp)
    }

    fn next_sequence(&mut self) -> Result<u64, ChangeError> {
        self.sequence = self.sequence.checked_add(1).ok_or(ChangeError::Invalid)?;
        Ok(self.sequence)
    }

    fn select<D: Driver>(
        &self,
        state: &State<D>,
        capacity: crate::CapacitySnapshot<()>,
        at: Instant,
    ) -> (Option<u64>, Option<u64>) {
        let missing = capacity.required.difference(capacity.covered);
        let (mut recovery, mut ordinary) = (None, None);
        for (&id, queued) in &self.waiting {
            if queued.ready(state, capacity, at) {
                let first = if queued.repairs(missing) {
                    &mut recovery
                } else {
                    &mut ordinary
                };
                first.get_or_insert(id);
                if recovery.is_some() && ordinary.is_some() {
                    break;
                }
            }
        }
        (recovery, ordinary)
    }

    pub(super) fn seed_attempts(&mut self, attempts: u64) {
        self.attempts = self.attempts.max(attempts);
    }

    /// Whether an unfinished change added `member`, which it may still roll
    /// back, or drains it when it commits. `withdrawn` leaves out the drains
    /// of the controller, for a caller that withdraws them.
    pub(super) fn holds(&self, member: MemberId, withdrawn: bool) -> bool {
        let batches = self.batches.values().map(|b| (b.revision, &b.request));
        let waiting = self.waiting.values().map(|q| (q.revision, &q.request));
        let drains = |(revision, request): (Option<_>, &ChangeRequest)| {
            !(withdrawn && revision.is_some()) && request.drain.contains(&member)
        };
        let mut work = self.batches.values().flat_map(|batch| batch.work.values());
        work.any(|work| work.id == Some(member)) || batches.chain(waiting).any(drains)
    }

    /// Whether a change the host began has neither committed nor rolled back.
    pub(super) fn host_unfinished(&self) -> bool {
        self.batches.values().any(|batch| batch.revision.is_none())
    }

    pub(super) fn reserved(&self) -> usize {
        self.reserved
    }

    fn unopened_carriers(&self) -> usize {
        self.batches
            .values()
            .map(|batch| {
                batch
                    .work
                    .values()
                    .filter(|work| work.id.is_none())
                    .map(|work| work.remaining)
                    .sum::<usize>()
            })
            .sum()
    }

    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(super) fn active_slots(&self) -> usize {
        self.waiting.len() + self.batches.len() + self.reserved
    }

    // BTreeMap::remove retains the last leaf (room for eleven full
    // transactions). Drop it when the last ticket or batch leaves.
    fn dequeue(&mut self, id: u64) -> Option<Queued> {
        let queued = self.waiting.remove(&id)?;
        if self.waiting.is_empty() {
            self.waiting = BTreeMap::new();
        }
        Some(queued)
    }

    fn remove(&mut self, id: u64) -> Option<Batch> {
        let batch = self.batches.remove(&id)?;
        if self.batches.is_empty() {
            self.batches = BTreeMap::new();
        }
        self.reserved -= batch
            .work
            .values()
            .map(|work| work.remaining)
            .sum::<usize>();
        batch.finished.send_replace(true);
        Some(batch)
    }
}

struct Batch {
    request: ChangeRequest,
    revision: Option<(u64, u64)>,
    deadline: watch::Sender<Instant>,
    recovery: bool,
    // A recovery batch whose attempt was confirmed and kept, so a later end
    // with no work left finishes it instead of rolling it back.
    recovered: bool,
    next_slot: usize,
    // Ordinary slots each name a reserved member. Recovery slots are attempts
    // within the one logical member transaction, sharing the batch's lifetime.
    work: BTreeMap<usize, AttemptWork>,
    finished: watch::Sender<bool>,
    lost: Arc<OnceLock<MemberId>>,
}

impl Batch {
    fn deadline(&self) -> Instant {
        *self.deadline.borrow()
    }

    fn check<D: Driver>(&self, state: &State<D>, at: Instant) -> Result<(), ChangeError> {
        check_request(
            state,
            &self.request,
            self.revision,
            Some((self.deadline(), at)),
        )
    }

    /// What [`check`](Self::check) asks of a batch, but the deadline: a
    /// commit does not read the clock (the deadline verdict ends the batch).
    fn check_committable<D: Driver>(&self, state: &State<D>) -> Result<(), ChangeError> {
        check_request(state, &self.request, self.revision, None)
    }

    fn lost_member<D: Driver>(&self, state: &State<D>, pipe: Option<PipeId>) -> Option<MemberId> {
        if self.recovery {
            return None;
        }
        self.work
            .values()
            .filter(|work| work.confirmed)
            .find_map(|work| {
                work.pipes
                    .iter()
                    .copied()
                    .filter(|id| pipe.is_none_or(|pipe| *id == pipe))
                    .any(|pipe| {
                        state.core.pipe_health(pipe).is_none_or(|health| {
                            use crate::PipeHealthState::Ended;
                            state.core.pipe_failure(pipe).is_some()
                                || health.send.state == Ended
                                || health.receive.state == Ended
                        })
                    })
                    .then_some(work.id)
                    .flatten()
            })
    }
}

fn check_request<D: Driver>(
    state: &State<D>,
    request: &ChangeRequest,
    revision: Option<(u64, u64)>,
    // The deadline and the time of a check before work starts.
    start: Option<(Instant, Instant)>,
) -> Result<(), ChangeError> {
    let core = &state.core;
    if let Some(error) = core.error() {
        return Err(ChangeError::Closed(error.clone()));
    }
    // Only before work starts (an attempt, a continuation, a Join not yet
    // sent): the awaited event cannot have happened, so refusing at the
    // deadline classifies nothing that already ended.
    if start.is_some_and(|(deadline, at)| at >= deadline) {
        return Err(ChangeError::Deadline);
    }
    if core.config().multipath.revision != request.policy_revision
        || revision.is_some_and(|rev| {
            state
                .control
                .as_ref()
                .is_none_or(|p| !p.changes.current(rev))
        })
    {
        return Err(ChangeError::Stale);
    }
    if request.min_epoch > core.epoch().unwrap_or(0) {
        return Err(ChangeError::Epoch);
    }
    Ok(())
}

struct AttemptWork {
    spec: MemberSpec,
    // Its own time: the alternatives of a recovery batch each have all of
    // it, and the batch lasts as long as the last of them.
    deadline: watch::Sender<Instant>,
    remaining: usize,
    stop: watch::Sender<bool>,
    id: Option<MemberId>,
    confirmed: bool,
    cancelled: bool,
    need: Option<Directions>,
    pipes: Vec<PipeId>,
    attempt: Option<AttemptSettlement>,
    // An ending already applied while its result waits for the recovery
    // sample: a later settle (the deadline verdict's included) keeps it.
    ended: Option<Ending>,
}

/// An attempt's applied ending: its reason and the errors it carries.
type Ending = (AttemptReason, Option<PipeError>, Option<Arc<io::Error>>);

struct AttemptSettlement {
    progress: watch::Sender<AttemptSnapshot>,
    feedback: Option<ManagedAttempt>,
    carriers: Option<CarrierReservation>,
}

pub(super) struct ManagedAttempt {
    pub(super) permit: super::cache::AttemptPermit,
    grant: Option<super::controller::domain::Grant>,
    cleanup: Vec<super::controller::domain::CleanupObserver>,
    pub(super) origin: super::controller::MemberOrigin,
}

impl ManagedAttempt {
    pub(super) fn new(
        permit: super::cache::AttemptPermit,
        grant: super::controller::domain::Grant,
        origin: super::controller::MemberOrigin,
    ) -> Self {
        Self {
            permit,
            grant: Some(grant),
            cleanup: Vec::new(),
            origin,
        }
    }
}

impl AttemptWork {
    fn new(spec: MemberSpec, deadline: Instant) -> Self {
        let remaining = spec.attachments.len();
        Self {
            spec,
            deadline: watch::Sender::new(deadline),
            remaining,
            stop: watch::channel(false).0,
            id: None,
            confirmed: false,
            cancelled: false,
            need: None,
            pipes: Vec::new(),
            attempt: None,
            ended: None,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Submission {
    batch: u64,
    index: usize,
}

impl Submission {
    /// Applies the ending an opener returned, as it hands it over: whoever
    /// settles the attempt later keeps it.
    fn opener_ended<D: Driver>(
        self,
        state: &mut State<D>,
        (reason, open_error): (AttemptReason, Option<Arc<io::Error>>),
    ) {
        if let Some(work) = state
            .control
            .as_mut()
            .and_then(|pool| pool.changes.batches.get_mut(&self.batch))
            .and_then(|batch| batch.work.get_mut(&self.index))
            .filter(|work| work.attempt.is_some() && work.ended.is_none())
        {
            work.ended = Some((reason, None, open_error));
        }
    }

    /// Whether the batch restores a missing direction.
    pub(super) fn recovers<D: Driver>(self, state: &State<D>) -> bool {
        state
            .control
            .as_ref()
            .and_then(|pool| pool.changes.batches.get(&self.batch))
            .is_some_and(|batch| batch.recovery)
    }

    /// The batch's and member's gates; with `at`, the deadline as well.
    pub(super) fn check<D: Driver>(
        self,
        state: &State<D>,
        at: Option<Instant>,
    ) -> Result<(), PipeError> {
        let changes = state
            .control
            .as_ref()
            .map(|p| &p.changes)
            .ok_or(PipeError::Deferred)?;
        let batch = changes
            .batches
            .get(&self.batch)
            .ok_or(PipeError::Deferred)?;
        at.map_or_else(
            || batch.check_committable(state),
            |at| batch.check(state, at),
        )
        .map_err(|error| match error {
            ChangeError::Deadline => PipeError::Failed(PipeFailure::CallerDeadline),
            ChangeError::Closed(error) => PipeError::SessionLost(error),
            _ => PipeError::Deferred,
        })?;
        let member = batch.work.get(&self.index).ok_or(PipeError::Deferred)?;
        if member.cancelled {
            return Err(PipeError::CallerCancelled(None));
        }
        let spec = &member.spec;
        if spec.candidate.as_ref().is_some_and(|candidate| {
            !state
                .core
                .session_policy()
                .allows_candidate(candidate, spec.expected())
        }) {
            return Err(PipeError::Deferred);
        }
        if member.pipes.is_empty()
            && member.need.is_some_and(|need| {
                let capacity = state.capacity();
                let missing = capacity.required.difference(capacity.covered);
                need.difference(missing) == need
            })
        {
            return Err(PipeError::Deferred);
        }
        if member.remaining == 0 {
            return Err(PipeError::InvalidArgument);
        }
        Ok(())
    }

    fn start_opener<D: Driver>(
        self,
        state: &mut State<D>,
        request: &mut OpenRequest,
        mut opener: CarrierOpenerFor<D::Carrier>,
        status: OpenerStatus<'_>,
        admission: Option<&dyn OpenerAdmission>,
    ) -> Result<(CarrierOpenerFor<D::Carrier>, CarrierReservation), AttemptReason> {
        // Logical completion and the opener's start arbitrate under the same owner lock.
        let OpenerStatus {
            cancelled,
            batch_finished,
            progress,
        } = status;
        let terminal = progress
            .borrow()
            .result
            .as_ref()
            .map(|result| result.reason);
        if let Some(reason) = terminal.or_else(|| {
            if *cancelled.borrow() {
                Some(AttemptReason::Cancelled)
            } else {
                batch_finished
                    .borrow()
                    .then_some(AttemptReason::NoLongerNeeded)
            }
        }) {
            return Err(reason);
        }
        let at = state.now();
        // The deadline is gate 7, checked after the key's gates below.
        self.check(state, None).map_err(|error| {
            let reason = join_failure(&error);
            if let Some(permit) = admission {
                let stale_binding = state.control.as_ref().is_none_or(|ctl| {
                    ctl.changes.batches.get(&self.batch).is_none_or(|batch| {
                        batch.revision.is_some() && batch.revision != ctl.changes.controller
                    })
                });
                let blocked = match reason {
                    AttemptReason::NoLongerNeeded if stale_binding => RetryAdmission::Stale,
                    AttemptReason::NoLongerNeeded
                        if request.cause == AttemptCause::Recovery && {
                            let capacity = state.capacity();
                            let missing = capacity.required.difference(capacity.covered);
                            request.need.difference(missing) == request.need
                        } =>
                    {
                        RetryAdmission::Coverage
                    }
                    AttemptReason::NoLongerNeeded => RetryAdmission::Unauthorized,
                    _ => RetryAdmission::Stale,
                };
                permit.suppress(crate::control::ControllerBlock::from_admission(blocked));
            }
            reason
        })?;
        // The Join refusal backoff is the last timed gate, after the key's
        // own.
        let refusal = state.capacity().peer_retry_at;
        let changes = &mut state.control.as_mut().expect("admitted attempt").changes;
        let id = changes
            .attempts
            .checked_add(1)
            .ok_or(AttemptReason::HookFailed)?;
        // Before the opener starts: no ending can have been applied yet.
        let expired = at >= request.deadline;
        if let Some(permit) = admission {
            permit
                .start(refusal, expired)
                .map_err(|reason| match reason {
                    RetryAdmission::DialAfter => AttemptReason::DialAfter,
                    RetryAdmission::Deadline => AttemptReason::Deadline,
                    _ => AttemptReason::NoLongerNeeded,
                })?;
        } else if expired {
            return Err(AttemptReason::Deadline);
        }
        let work = changes
            .batches
            .get_mut(&self.batch)
            .and_then(|batch| batch.work.get_mut(&self.index))
            .and_then(|work| work.attempt.as_mut())
            .expect("admitted attempt");
        let carriers = work.carriers.take().expect("reserved carriers");
        if let Some(feedback) = &mut work.feedback {
            let grant = feedback.grant.take().expect("reserved controller grant");
            (opener, feedback.cleanup) = grant.reserve_opener::<D>(opener);
        }
        changes.attempts = id;
        request.attempt = AttemptId(id);
        progress.send_modify(|snapshot| {
            snapshot.id = request.attempt;
            snapshot.started = Some(at);
        });
        let generation = progress.borrow().generation;
        if let Some(generation) = generation {
            state.app_event(crate::SessionEvent::AttemptStarted {
                generation,
                batch: self.batch,
                attempt: request.attempt,
            });
        }
        state.notify_capacity_change();
        Ok((opener, carriers))
    }

    fn cancel<D: Driver>(self, state: &mut State<D>) {
        let at = state.now();
        let Some(batch) = state
            .control
            .as_mut()
            .and_then(|control| control.changes.batches.get_mut(&self.batch))
        else {
            return;
        };
        let Some(work) = batch.work.get_mut(&self.index) else {
            return;
        };
        // No clock read: a cancellation before the deadline verdict ran
        // keeps its reason; after it, the attempt has already ended.
        if work.confirmed || work.cancelled {
            return;
        }
        let pipes: Vec<_> = work
            .pipes
            .iter()
            .copied()
            .filter(|&pipe| !state.core.pipe_serves(pipe))
            .collect();
        if pipes.is_empty() && work.remaining == 0 {
            return;
        }
        work.cancelled = true;
        work.stop.send_replace(true);
        self.settle(state, AttemptReason::Cancelled, None, None, None, at);
    }

    fn settle<D: Driver>(
        self,
        state: &mut State<D>,
        proposed: AttemptReason,
        mut error: Option<PipeError>,
        mut open_error: Option<Arc<io::Error>>,
        sample: Option<f64>,
        at: Instant,
    ) -> Option<super::cache::AttemptStart> {
        state.refresh_controller_demand();
        let outage = state.outage_log();
        let changes = &mut state.control.as_mut()?.changes;
        let stamp = changes.controller;
        let batch = changes.batches.get_mut(&self.batch)?;
        let replacement = !batch.request.drain.is_empty();
        let binding_changed = batch.revision.is_some() && batch.revision != stamp
            || batch.request.policy_revision != state.core.config().multipath.revision;
        let work = batch.work.get_mut(&self.index)?;
        let attempt = work.attempt.as_ref()?;
        let reason = if binding_changed {
            // A binding no longer current cancels whatever ended the
            // attempt, as in Go.
            error = None;
            open_error = None;
            AttemptReason::Cancelled
        } else if let Some((reason, applied, opened)) = work
            .ended
            .clone()
            .filter(|_| proposed != AttemptReason::HookFailed)
        {
            // Applied first: whoever settles it later (the deadline verdict
            // included) keeps its reason and errors. Only a recovery
            // sampler that failed while finishing it replaces it.
            error = applied;
            open_error = opened;
            reason
        } else if work.cancelled {
            error = None;
            open_error = None;
            AttemptReason::Cancelled
        } else if state.core.error().is_some() {
            error = None;
            open_error = None;
            AttemptReason::SessionClosed
        } else {
            // A confirmation is the event: the core judged the join deadline
            // when it applied the input, and the attempt's deadline timer
            // ends an unconfirmed attempt. A late settle does not read the
            // clock against it.
            proposed
        };
        if let Some(feedback) = &attempt.feedback
            && let Err(start) = feedback.permit.commit_cadence(
                reason,
                reason.is_failure(),
                at,
                sample,
                outage.as_ref(),
            )
        {
            work.ended = Some((reason, error, open_error));
            return Some(start);
        }
        let AttemptSettlement {
            progress,
            feedback,
            carriers,
        } = work.attempt.take().expect("checked attempt");
        drop(carriers);
        changes.reserved -= std::mem::take(&mut work.remaining);
        let confirmed = reason == AttemptReason::Confirmed;
        work.confirmed = confirmed;
        let pipes = work.pipes.clone();
        let outcomes: Vec<_> = pipes.iter().map(|&pipe| state.pipe_end(pipe)).collect();
        if confirmed && replacement {
            for &id in &pipes {
                state.core.observe_pipe_stability(id, at);
            }
        }
        if reason == AttemptReason::Deadline {
            for &id in &pipes {
                state.core.expire_join(id.get(), at);
            }
        }
        let retained = confirmed || !discard_additions(state, &pipes, at);
        let snapshot = progress.borrow();
        let result = AttemptResult {
            id: snapshot.id,
            generation: snapshot.generation,
            batch: snapshot.batch,
            reason,
            error,
            open_error,
            member: retained.then_some(snapshot.member),
            pipes,
            tickets: outcomes
                .iter()
                .filter_map(AccountingTicket::from_outcome)
                .collect(),
        };
        drop(snapshot);
        if let Some(feedback) = feedback {
            feedback.permit.settle(&result, at, outage.as_ref());
            if confirmed && let Some(outage) = &outage {
                outage.connected();
            }
            if confirmed {
                for slot in feedback.cleanup {
                    super::controller::domain::confirm(&slot);
                }
            }
        }
        if let Some(generation) = result.generation {
            state.app_event(crate::SessionEvent::AttemptFinished {
                generation,
                batch: self.batch,
                attempt: result.id,
                reason,
            });
        }
        progress.send_modify(|snapshot| {
            snapshot.ended = Some(at);
            snapshot.result = Some(result);
        });
        state.notify_capacity_change();
        None
    }

    pub(super) fn record<D: Driver>(self, state: &mut State<D>, pipe: PipeId, at: Instant) {
        let changes = &mut state.control.as_mut().expect("reserved submission").changes;
        let batch = changes
            .batches
            .get_mut(&self.batch)
            .expect("reserved batch");
        let member = batch.work.get_mut(&self.index).expect("reserved work");
        let spec = &member.spec;
        member.pipes.push(pipe);
        state.core.assign_member(
            pipe,
            member.id.expect("started member"),
            spec.candidate.clone(),
            spec.expected(),
            spec.attachments.len(),
        );
        if !batch.request.drain.is_empty() {
            state.core.stage_pipe_stability(pipe, at);
        }
        member.remaining -= 1;
        let member_id = member.id.expect("started member");
        let feedback = member
            .attempt
            .as_ref()
            .and_then(|attempt| attempt.feedback.as_ref())
            .map(|feedback| (feedback.origin.clone(), feedback.permit.start_handle()));
        changes.reserved -= 1;
        if let Some((origin, start)) = feedback {
            state
                .control
                .as_mut()
                .expect("installed control")
                .origins
                .entry(member_id)
                .or_insert(origin);
            state.pipe_end(pipe).watch_reply(Arc::new(start));
        }
    }
}

/// Report of an atomic capacity commit.
#[derive(Debug, Clone)]
pub struct ChangeResult {
    /// Members that started draining.
    pub draining: Vec<MemberId>,
    /// Capacity after the commit.
    pub capacity: crate::CapacitySnapshot<()>,
}

/// Finds an installed attempt by its host-visible identity.
#[cfg(all(feature = "test-hooks", feature = "tokio"))]
#[must_use]
pub fn controller_attempt(session: &crate::Session, id: AttemptId) -> Option<Attempt> {
    let state = session.shared().lock();
    let changes = &state.control.as_ref()?.changes;
    changes.batches.iter().find_map(|(&batch, work)| {
        work.work.iter().find_map(|(&index, member)| {
            let progress = &member.attempt.as_ref()?.progress;
            (progress.borrow().id == id)
                .then(|| Attempt::new(session, Submission { batch, index }, progress.subscribe()))
        })
    })
}

/// A pending capacity reservation. Dropping it cancels uncommitted work.
#[derive(Debug)]
pub struct CapacityChangeFor<D: Driver> {
    session: WeakSession<D>,
    id: u64,
    lost: Arc<OnceLock<MemberId>>,
    verdict: Arc<Verdict<D>>,
    /// The application's handle (not the deadline verdict's view of it):
    /// dropping it cancels uncommitted work.
    owned: bool,
}

/// How a batch ended by commit or by its deadline verdict, and how that
/// verdict commits it (its owner's commit path).
pub(super) struct Verdict<D: Driver> {
    result: OnceLock<Result<ChangeResult, ChangeError>>,
    commit: std::sync::Mutex<Option<VerdictCommit<D>>>,
}

/// Commits a batch at its deadline as its owner would; whether it did.
pub(super) type VerdictCommit<D> = Box<dyn FnOnce(&CapacityChangeFor<D>) -> bool + Send>;

impl<D: Driver> Default for Verdict<D> {
    fn default() -> Self {
        Self {
            result: OnceLock::new(),
            commit: std::sync::Mutex::new(None),
        }
    }
}

impl<D: Driver> fmt::Debug for Verdict<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verdict")
            .field("result", &self.result.get())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
enum Admission {
    Immediate,
    Queued(u64, RecoveryAdmission),
}

#[derive(Clone, Copy)]
pub(super) enum RecoveryAdmission {
    Ordinary,
    Begin,
    Continue(u64),
}

impl Admission {
    fn ticket(self) -> Option<u64> {
        match self {
            Self::Immediate => None,
            Self::Queued(ticket, _) => Some(ticket),
        }
    }
}

impl<D: Driver> Session<D> {
    /// A prepared carrier is a one-member capacity transaction. Dropping
    /// the admission or the owned change withdraws the ticket or batch.
    pub(super) async fn add_prepared(
        &self,
        carrier: D::Carrier,
        mut options: PipeOptions,
    ) -> Result<super::handle::Pipe<D>, ChangeError> {
        let return_on_reply = std::mem::take(&mut options.return_on_reply);
        let dirs = match options.direction {
            PipeDirection::Out => Directions::SEND,
            PipeDirection::In => Directions::RECEIVE,
            PipeDirection::Bidi => Directions::BOTH,
        };
        let mut request = ChangeRequest::new(&self.shared().lock().capacity(), Duration::ZERO);
        request.add.push(MemberSpec {
            candidate: None,
            attachments: vec![AttachmentSpec::new(dirs, options)],
        });
        let change = self.membership().queue_change(request)?.wait().await?;
        self.join_prepared(change, carrier, return_on_reply).await
    }

    async fn join_prepared(
        &self,
        change: CapacityChangeFor<D>,
        carrier: D::Carrier,
        return_on_reply: bool,
    ) -> Result<super::handle::Pipe<D>, ChangeError> {
        // add_pipe uses the configured Join timeout. There is no caller
        // deadline to report to handles of the pending attachment.
        let attempt = change.start_member_inner(
            0,
            CarrierOpenerFor::prepared(vec![carrier]),
            AttemptCause::Manual,
            None,
            None,
            JoinDeadline::Protocol,
        )?;
        if return_on_reply {
            let mut progress = attempt.progress.clone();
            let pipe = progress
                .wait_for(|p| !p.replied.is_empty() || p.result.is_some())
                .await
                .ok()
                .filter(|p| p.result.is_none())
                .and_then(|p| p.replied.first().copied());
            if let Some(pipe) = pipe.and_then(|id| self.pipe(id)) {
                self.commit_when_confirmed(change, attempt);
                return Ok(pipe);
            }
        }
        let result = attempt.wait().await;
        // The attempt owner settled the cause under the session lock. A
        // later close or policy change cannot reclassify that outcome.
        if result.reason != AttemptReason::Confirmed {
            return Err(ChangeError::Attempt {
                reason: result.reason,
                error: result
                    .error
                    .or_else(|| result.open_error.map(PipeError::Io)),
            });
        }
        change.commit()?;
        result
            .pipes
            .first()
            .and_then(|&id| self.pipe(id))
            .ok_or(ChangeError::Attempt {
                reason: result.reason,
                error: Some(PipeError::UnknownPipe),
            })
    }

    pub(super) fn single_member_change(
        &self,
        options: PipeOptions,
        deadline: Option<Instant>,
        retiring: Option<MemberId>,
    ) -> Result<CapacityChangeFor<D>, ChangeError> {
        let directions = match options.direction {
            PipeDirection::In => Directions::RECEIVE,
            PipeDirection::Out => Directions::SEND,
            PipeDirection::Bidi => Directions::BOTH,
        };
        let (capacity, deadline) = self.command(|state| {
            (
                state.capacity(),
                deadline.unwrap_or_else(|| {
                    crate::util::saturating_deadline(state.now(), state.core.config().join_wait())
                }),
            )
        });
        let mut request = ChangeRequest::new(&capacity, Duration::ZERO);
        request.add.push(MemberSpec {
            candidate: None,
            attachments: vec![AttachmentSpec::new(directions, options)],
        });
        request.drain.extend(retiring);
        let total = layout_size(&request)?;
        self.admit(
            request,
            None,
            total,
            Some(deadline),
            Admission::Immediate,
            |_| Ok(()),
        )
        .map(|(change, _)| change.expect("new change"))
    }

    pub(super) fn launch_recovery(&self, opener: CarrierOpenerFor<D::Carrier>) -> bool {
        let Ok(change) = self.single_member_change(PipeOptions::new(), None, None) else {
            return false;
        };
        let Ok(attempt) = change.start_member_with(0, opener, AttemptCause::Recovery, None, None)
        else {
            return false;
        };
        self.commit_when_confirmed(change, attempt);
        true
    }

    fn commit_when_confirmed(&self, change: CapacityChangeFor<D>, attempt: Attempt) {
        D::spawn_join(self.shared(), async move {
            if attempt.wait().await.reason == AttemptReason::Confirmed {
                let _ = change.commit();
            }
        });
    }

    /// Waits for a newer capacity observation without losing intervening commits.
    #[cfg(feature = "blocking")]
    pub(super) async fn capacity_changed_op(&self, observed: u64) -> crate::CapacitySnapshot {
        let mut released = self.shared().lock().observe_carrier_release();
        tokio::select! {
            snapshot = super::handle::capacity_changed(self.shared(), observed) => snapshot,
            _ = released.changed() => self.membership().capacity(),
        }
    }

    pub(super) fn begin_target_change(
        &self,
        request: ChangeRequest,
        revision: Option<(u64, u64)>,
        grant: impl FnOnce(&State<D>) -> Result<(), ChangeError>,
    ) -> Result<CapacityChangeFor<D>, ChangeError> {
        let total = layout_size(&request)?;
        let start = self.command(|state| state.now());
        let timeout = self.change_timeout(request.timeout);
        let deadline = crate::util::saturating_deadline(start, timeout);
        self.admit(
            request,
            revision,
            total,
            Some(deadline),
            Admission::Immediate,
            grant,
        )
        .map(|(change, _)| change.expect("new change"))
    }

    fn change_timeout(&self, timeout: Duration) -> Duration {
        if timeout.is_zero() {
            return self.shared().lock().core.config().join_wait();
        }
        timeout
    }

    pub(super) fn queue_target_change(
        &self,
        request: ChangeRequest,
        revision: Option<(u64, u64)>,
    ) -> Result<ChangeAdmissionFor<D>, ChangeError> {
        let total = layout_size(&request)?;
        let timeout = self.change_timeout(request.timeout);
        let deadline = if revision.is_some() {
            None
        } else {
            Some(crate::util::saturating_deadline(
                self.command(|state| state.now()),
                timeout,
            ))
        };
        let (id, request) = self.command(|state| {
            let changes = &mut state.control.get_or_insert_default().changes;
            let id = changes.next_sequence()?;
            changes.waiting.insert(
                id,
                Queued {
                    request: request.clone(),
                    revision,
                    deadline,
                    total,
                },
            );
            state.notify_capacity_change();
            Ok::<_, ChangeError>((id, request))
        })?;
        Ok(ChangeAdmissionFor {
            session: self.downgrade(),
            id,
            request,
            revision,
            deadline,
            total,
        })
    }

    fn admit(
        &self,
        mut request: ChangeRequest,
        revision: Option<(u64, u64)>,
        total: usize,
        deadline: Option<Instant>,
        admission: Admission,
        grant: impl FnOnce(&State<D>) -> Result<(), ChangeError>,
    ) -> Result<(Option<CapacityChangeFor<D>>, usize), ChangeError> {
        let ticket = admission.ticket();
        let (new_batch, slot) = self.command(|state| {
            let start = state.now();
            if !state.core.is_multipath() {
                return Err(ChangeError::NotNegotiated);
            }
            let snapshot = state.capacity();
            if request.observed > snapshot.observed {
                return Err(ChangeError::Invalid);
            }
            let policy = state.core.session_policy();
            if request.add.iter().any(|member| {
                member
                    .candidate
                    .as_ref()
                    .is_some_and(|candidate| !policy.allows_candidate(candidate, member.expected()))
            }) {
                return Err(ChangeError::Unauthorized);
            }
            let missing = snapshot.required.difference(snapshot.covered);
            let repairs = request.add.iter().any(|member| {
                let directions = member.expected();
                directions.difference(missing) != directions
            });
            let batches = state.control.as_ref().map(|p| &p.changes.batches);
            let present: BTreeSet<_> = state.core.members().into_iter().map(|m| m.id).collect();
            for member in &request.drain {
                if !present.contains(member) {
                    return Err(ChangeError::UnknownMember(*member));
                }
                if batches.is_some_and(|b| b.values().any(|p| p.request.drain.contains(member))) {
                    return Err(ChangeError::Capacity);
                }
            }
            let recovery = match admission {
                Admission::Queued(_, mode) => mode,
                Admission::Immediate => RecoveryAdmission::Ordinary,
            };
            let continuation = if let RecoveryAdmission::Continue(id) = recovery {
                let batch = batches
                    .and_then(|batches| batches.get(&id))
                    .filter(|batch| batch.recovery)
                    .ok_or(ChangeError::Cancelled)?;
                batch.check_committable(state)?;
                Some((id, batch.next_slot))
            } else {
                None
            };
            if !matches!(recovery, RecoveryAdmission::Ordinary) {
                if request.add.len() != 1 || !request.drain.is_empty() {
                    return Err(ChangeError::Invalid);
                }
                if !repairs {
                    return Err(ChangeError::Coverage);
                }
            }
            let requested_deadline = || crate::util::saturating_deadline(start, request.timeout);
            let cutoff = if revision.is_some() && total != 0 {
                super::deadline::earlier(deadline, state.core.attempt_grace_cutoff(start))
                    .map_or_else(requested_deadline, |at| at.min(requested_deadline()))
            } else {
                deadline.unwrap_or_else(requested_deadline)
            };
            check_request(state, &request, revision, Some((cutoff, start)))?;
            if total > join_room(state, snapshot, Room::of(&request, repairs), start) {
                return Err(ChangeError::Capacity);
            }
            let mut ordinary_ready = false;
            if total != 0
                && let Some(changes) = state.control.as_ref().map(|control| &control.changes)
            {
                let (recovery, ordinary) = changes.select(state, snapshot, start);
                ordinary_ready = ordinary.is_some();
                let ordinary_turn = changes.recovery_streak >= snapshot.limits.recovery_burst.get();
                let next = if ordinary_turn {
                    ordinary.or(recovery)
                } else {
                    recovery.or_else(|| (!repairs).then_some(ordinary).flatten())
                };
                if next.is_some_and(|next| Some(next) != ticket) {
                    return Err(ChangeError::Capacity);
                }
            }
            grant(state)?;
            let changes = &mut state.control.get_or_insert_default().changes;
            if let Some(ticket) = ticket {
                changes.dequeue(ticket);
            }
            if total != 0 {
                if repairs && ordinary_ready {
                    changes.recovery_streak = changes.recovery_streak.saturating_add(1);
                } else {
                    changes.recovery_streak = 0;
                }
            }
            changes.reserved += total;
            let reserved = if let Some((id, slot)) = continuation {
                let batch = changes
                    .batches
                    .get_mut(&id)
                    .expect("checked recovery batch");
                batch.next_slot += 1;
                if cutoff > batch.deadline() {
                    batch.deadline.send_replace(cutoff);
                }
                let layout = request.add.pop().expect("one layout");
                batch.work.insert(slot, AttemptWork::new(layout, cutoff));
                (None, slot)
            } else {
                let id = changes.next_sequence()?;
                let work: BTreeMap<_, _> = std::mem::take(&mut request.add)
                    .into_iter()
                    .map(|layout| AttemptWork::new(layout, cutoff))
                    .enumerate()
                    .collect();
                let (deadline, expires) = watch::channel(cutoff);
                let (finished, ended) = watch::channel(false);
                let lost = Arc::new(OnceLock::new());
                let batch = Batch {
                    request,
                    revision,
                    deadline,
                    recovery: matches!(recovery, RecoveryAdmission::Begin),
                    recovered: false,
                    next_slot: work.len(),
                    work,
                    finished,
                    lost: lost.clone(),
                };
                changes.batches.insert(id, batch);
                if let Some((generation, revision)) = revision {
                    state.app_event(crate::SessionEvent::BatchReserved {
                        generation,
                        revision,
                        batch: id,
                    });
                }
                (Some((id, expires, ended, lost)), 0)
            };
            state.notify_capacity_change();
            Ok(reserved)
        })?;
        let Some((id, expires, mut ended, lost)) = new_batch else {
            return Ok((None, slot));
        };
        let verdict = Arc::new(Verdict::default());
        let view = CapacityChangeFor {
            session: self.downgrade(),
            id,
            lost: lost.clone(),
            verdict: verdict.clone(),
            owned: false,
        };
        let clock = self.info().clock_domain;
        let shared = Arc::downgrade(self.shared());
        D::spawn_join(self.shared(), async move {
            // The batch's deadline verdict: its own timer, after input
            // already read (and the events it produced) is applied.
            let due = async {
                wait_for_deadline::<D>(&clock, expires).await;
                if let Some(shared) = shared.upgrade() {
                    super::handle::after_input(&shared).await;
                }
            };
            tokio::select! {
                _ = ended.wait_for(|done| *done) => {}
                () = due => view.deadline_verdict(),
            }
        });
        Ok((
            Some(CapacityChangeFor {
                session: self.downgrade(),
                id,
                lost,
                verdict,
                owned: true,
            }),
            0,
        ))
    }
}

/// A queued request for session-owned capacity.
#[derive(Debug)]
pub struct ChangeAdmissionFor<D: Driver> {
    session: WeakSession<D>,
    id: u64,
    request: ChangeRequest,
    revision: Option<(u64, u64)>,
    deadline: Option<Instant>,
    total: usize,
}

impl<D: Driver> ChangeAdmissionFor<D> {
    /// Tries to turn this request into a reserved capacity transaction.
    ///
    /// # Errors
    ///
    /// Returns capacity if the request still has to wait, or its terminal refusal.
    pub fn try_admit(&mut self) -> Result<CapacityChangeFor<D>, ChangeError> {
        self.try_admit_with(RecoveryAdmission::Ordinary, |_| Ok(()))
            .map(|(change, _)| change.expect("new change"))
    }

    pub(super) fn try_admit_with(
        &mut self,
        recovery: RecoveryAdmission,
        grant: impl FnOnce(&State<D>) -> Result<(), ChangeError>,
    ) -> Result<(Option<CapacityChangeFor<D>>, usize), ChangeError> {
        let session = self.session.upgrade().ok_or(ChangeError::Cancelled)?;
        if self.id == 0 {
            return Err(ChangeError::Cancelled);
        }
        let result = session.admit(
            self.request.clone(),
            self.revision,
            self.total,
            self.deadline,
            Admission::Queued(self.id, recovery),
            grant,
        );
        match &result {
            Ok(_) => self.id = 0,
            Err(ChangeError::Capacity) => {}
            Err(_) => self.withdraw(&session),
        }
        result
    }

    pub(super) fn matches(&self, request: &ChangeRequest, revision: (u64, u64)) -> bool {
        self.revision == Some(revision)
            && self.request.policy_revision == request.policy_revision
            && self.request.min_epoch == request.min_epoch
            && self.request.add == request.add
            && self.request.drain == request.drain
    }

    /// Waits for admission, withdrawing this request when dropped.
    ///
    /// # Errors
    ///
    /// Returns the admission error when the request expires or loses eligibility.
    pub async fn wait(mut self) -> Result<CapacityChangeFor<D>, ChangeError> {
        let session = self.session.upgrade().ok_or(ChangeError::Cancelled)?;
        let clock = session.info().clock_domain;
        let shared = session.shared().clone();
        let mut released = shared.lock().observe_carrier_release();
        drop(session);
        loop {
            // Expiry of peer refusal backoff opens Join room without
            // releasing a carrier or advancing the capacity watermark.
            let (observed, retry) = {
                let state = shared.lock();
                let capacity = state.capacity();
                (
                    capacity.observed,
                    capacity.peer_retry_at.filter(|&at| at > state.now()),
                )
            };
            match self.try_admit() {
                Err(ChangeError::Capacity) => {}
                result => return result,
            }
            tokio::select! {
                _ = super::handle::capacity_changed(&shared, observed) => {}
                _ = released.changed() => {}
                () = super::deadline::sleep::<D>(&clock, retry) => {}
                () = super::deadline::sleep::<D>(&clock, self.deadline) => return Err(ChangeError::Deadline),
            }
        }
    }

    fn withdraw(&mut self, session: &Session<D>) {
        let id = std::mem::take(&mut self.id);
        session.command(|state| {
            if state
                .control
                .as_mut()
                .and_then(|control| control.changes.dequeue(id))
                .is_some()
            {
                state.notify_capacity_change();
            }
        });
    }
}

impl<D: Driver> Drop for ChangeAdmissionFor<D> {
    fn drop(&mut self) {
        if self.id != 0
            && let Some(session) = self.session.upgrade()
        {
            self.withdraw(&session);
        }
    }
}

#[cfg(feature = "tokio")]
/// A queued asynchronous capacity request.
pub type ChangeAdmission = ChangeAdmissionFor<super::tokio::Tokio>;

impl<D: Driver> CapacityChangeFor<D> {
    /// Starts an opener for one reserved member and returns its attempt handle.
    ///
    /// # Errors
    ///
    /// A stale, expired or already claimed reservation cannot invoke the opener.
    pub fn start_member(
        &self,
        index: usize,
        opener: CarrierOpenerFor<D::Carrier>,
    ) -> Result<Attempt, ChangeError> {
        self.start_member_with(index, opener, AttemptCause::Manual, None, None)
    }

    pub(super) fn start_member_with(
        &self,
        index: usize,
        opener: CarrierOpenerFor<D::Carrier>,
        cause: AttemptCause,
        need: Option<Directions>,
        feedback: Option<ManagedAttempt>,
    ) -> Result<Attempt, ChangeError> {
        self.start_member_inner(index, opener, cause, need, feedback, JoinDeadline::Caller)
    }

    fn start_member_inner(
        &self,
        index: usize,
        opener: CarrierOpenerFor<D::Carrier>,
        cause: AttemptCause,
        need: Option<Directions>,
        feedback: Option<ManagedAttempt>,
        join_deadline: fn(Instant) -> JoinDeadline,
    ) -> Result<Attempt, ChangeError> {
        let session = self.session.upgrade().ok_or(ChangeError::Cancelled)?;
        let start = session.command(|state| state.now());
        let submission = Submission {
            batch: self.id,
            index,
        };
        let admission = feedback
            .as_ref()
            .map(|feedback| feedback.permit.start_handle());
        let (request, progress, observe, batch_finished, deadline_at, cancelled) = session
            .command(|state| {
                let changes = &state
                    .control
                    .as_ref()
                    .ok_or(ChangeError::Cancelled)?
                    .changes;
                let batch = changes
                    .batches
                    .get(&self.id)
                    .ok_or(ChangeError::Cancelled)?;
                batch.check(state, start)?;
                let member = batch.work.get(&index).ok_or(ChangeError::Invalid)?;
                if member.id.is_some() {
                    return Err(ChangeError::Invalid);
                }
                let carriers = member.remaining;
                let reservation = state
                    .reserve_carriers(carriers)
                    .ok_or(ChangeError::Capacity)?;
                let state_member = state.core.allocate_member();
                let changes = &mut state.control.as_mut().unwrap().changes;
                let batch = changes.batches.get_mut(&self.id).unwrap();
                let work = batch.work.get_mut(&index).expect("checked work");
                let deadline = *work.deadline.borrow();
                work.id = Some(state_member);
                work.need = need;
                let spec = &work.spec;
                let request = OpenRequest {
                    credential: batch.request.credential.clone(),
                    attempt: AttemptId(0),
                    cause,
                    need: need.unwrap_or_else(|| spec.expected()),
                    stage: OpenStage::Join,
                    layout: spec.attachments.clone(),
                    deadline,
                };
                let (progress, observe) = watch::channel(AttemptSnapshot {
                    id: request.attempt,
                    generation: batch.revision.map(|stamp| stamp.0),
                    batch: self.id,
                    cause,
                    need: request.need,
                    candidate: spec.candidate.clone(),
                    member: state_member,
                    pipes: Vec::new(),
                    replied: Vec::new(),
                    confirmed: Vec::new(),
                    started: None,
                    ended: None,
                    result: None,
                });
                work.attempt = Some(AttemptSettlement {
                    progress: progress.clone(),
                    feedback,
                    carriers: Some(reservation),
                });
                Ok((
                    request,
                    progress,
                    observe,
                    batch.finished.subscribe(),
                    work.deadline.subscribe(),
                    work.stop.subscribe(),
                ))
            })?;
        let weak = session.downgrade();
        D::spawn_join(
            session.shared(),
            run_attempt(
                weak,
                submission,
                request,
                opener,
                admission,
                cancelled,
                batch_finished,
                deadline_at,
                join_deadline,
                progress,
            ),
        );
        Ok(Attempt::new(&session, submission, observe))
    }

    /// Commits a complete batch, rechecking epoch, stability and coverage together.
    ///
    /// # Errors
    ///
    /// The batch remains pending after a stability or coverage error.
    ///
    /// A batch is committable until its deadline verdict, whatever the
    /// clock reads: at its deadline a batch this would commit is committed,
    /// any other is rolled back ([`ChangeError::Deadline`]). After the
    /// verdict this returns its result.
    pub fn commit(&self) -> Result<ChangeResult, ChangeError> {
        self.commit_inner(
            |_, _| Ok(()),
            None::<fn(&[PipeId]) -> Result<(), ChangeError>>,
        )
        .map(|(result, _)| result)
    }

    pub(super) fn commit_controlled(
        &self,
        validate: impl FnOnce(&State<D>, &[MemberId]) -> Result<(), ChangeError>,
        reserve: impl FnOnce(&[PipeId]) -> Result<(), ChangeError>,
    ) -> Result<(ChangeResult, Vec<Arc<PipeOutcome>>), ChangeError> {
        self.commit_inner(validate, Some(reserve))
    }

    fn commit_inner(
        &self,
        validate: impl FnOnce(&State<D>, &[MemberId]) -> Result<(), ChangeError>,
        reserve: Option<impl FnOnce(&[PipeId]) -> Result<(), ChangeError>>,
    ) -> Result<(ChangeResult, Vec<Arc<PipeOutcome>>), ChangeError> {
        if let Some(result) = self.verdict.result.get() {
            return result.clone().map(|result| (result, Vec::new()));
        }
        let session = self.session.upgrade().ok_or(ChangeError::Cancelled)?;
        session.command(|state| {
            if let Some(result) = self.verdict.result.get() {
                return result.clone().map(|result| (result, Vec::new()));
            }
            let now = state.now();
            state.core.tick(now);
            if let Some(member) = self.lost_member() {
                return Err(ChangeError::UnknownMember(member));
            }
            let changes = &state
                .control
                .as_ref()
                .ok_or(ChangeError::Cancelled)?
                .changes;
            let batch = changes
                .batches
                .get(&self.id)
                .ok_or(ChangeError::Cancelled)?;
            if let Some(id) = batch.lost_member(state, None) {
                let _ = self.lost.set(id);
                rollback_batch(state, self.id, AttemptReason::NoLongerNeeded, now);
                return Err(ChangeError::UnknownMember(id));
            }
            // No clock read: the deadline is the verdict's.
            batch.check_committable(state)?;
            let members = state.core.members();
            if batch.recovery {
                return Err(ChangeError::Invalid);
            }
            // A drained member that left the session meanwhile (its
            // attachments failed or were aborted) is already retired: the
            // batch's goal for it is met. Failing the batch would roll back
            // the replacement that covers its slot.
            let mut pipes = Vec::new();
            let mut draining = Vec::with_capacity(batch.request.drain.len());
            for &id in &batch.request.drain {
                if let Some(member) = members.iter().find(|m| m.id == id) {
                    pipes.extend_from_slice(&member.pipes);
                    draining.push(id);
                }
            }
            if !draining.is_empty() {
                validate(state, &draining)?;
            }
            for work in batch.work.values() {
                let member = members.iter().find(|m| Some(m.id) == work.id);
                if !work.confirmed || member.is_none_or(|m| !m.complete) {
                    return Err(ChangeError::Unconfirmed);
                }
                if !draining.is_empty() && member.is_some_and(|m| !m.stable.contains(m.expected)) {
                    return Err(ChangeError::Unstable);
                }
            }
            let mut retiring = Vec::new();
            if !pipes.is_empty() {
                state.core.drain_attachments(&pipes, now, |active| {
                    if let Some(reserve) = reserve {
                        reserve(active)?;
                        retiring.extend_from_slice(active);
                    }
                    Ok::<_, ChangeError>(())
                })?;
            }
            let outcomes = retiring.into_iter().map(|id| state.pipe_end(id)).collect();
            let batch = state
                .control
                .as_mut()
                .and_then(|pool| pool.changes.remove(self.id))
                .ok_or(ChangeError::Cancelled)?;
            if let Some((generation, _)) = batch.revision {
                for &member in &draining {
                    state.app_event(crate::SessionEvent::DrainCommitted {
                        generation,
                        batch: self.id,
                        member,
                    });
                }
            }
            state.notify_capacity_change();
            let result = ChangeResult {
                draining,
                capacity: state.capacity(),
            };
            let _ = self.verdict.result.set(Ok(result.clone()));
            Ok((result, outcomes))
        })
    }

    /// Sets how the deadline verdict commits the batch (the controller's
    /// commit path, with its retirement reservation); without it the
    /// verdict commits as [`commit`](Self::commit) does.
    pub(super) fn set_verdict_commit(&self, commit: VerdictCommit<D>) {
        *self
            .verdict
            .commit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(commit);
    }

    /// The batch's deadline verdict: a batch committable now is committed
    /// through its owner's commit path; any other is rolled back, its
    /// unfinished attempts ending with [`AttemptReason::Deadline`].
    fn deadline_verdict(&self) {
        let Some(session) = self.session.upgrade() else {
            return;
        };
        let commit = self
            .verdict
            .commit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let committed = match commit {
            Some(commit) => commit(self),
            None => self.commit().is_ok(),
        };
        if committed {
            return;
        }
        session.command(|state| {
            let exists = state
                .control
                .as_ref()
                .is_some_and(|control| control.changes.batches.contains_key(&self.id));
            if exists && self.verdict.result.get().is_none() {
                let _ = self.verdict.result.set(Err(ChangeError::Deadline));
                let at = state.now();
                rollback_batch(state, self.id, AttemptReason::Deadline, at);
            }
        });
    }

    pub(super) fn lost_member(&self) -> Option<MemberId> {
        self.lost.get().copied()
    }

    pub(super) fn continue_recovery(&self) -> RecoveryAdmission {
        RecoveryAdmission::Continue(self.id)
    }

    pub(super) fn is_current(&self, stamp: (u64, u64), policy: u64) -> bool {
        self.session.shared().is_some_and(|session| {
            let state = session.lock();
            state.controller_current(stamp)
                && state
                    .control
                    .as_ref()
                    .and_then(|pool| pool.changes.batches.get(&self.id))
                    .is_some_and(|batch| {
                        batch.revision == Some(stamp) && batch.request.policy_revision == policy
                    })
        })
    }

    pub(super) fn recovery_active(&self) -> bool {
        let Some(session) = self.session.upgrade() else {
            return false;
        };
        let state = session.shared().lock();
        state
            .control
            .as_ref()
            .and_then(|control| control.changes.batches.get(&self.id))
            // No clock read: the batch stays active until its deadline
            // verdict ends it.
            .is_some_and(|batch| batch.check_committable(&state).is_ok())
    }

    pub(super) fn finish_recovery(&self, slot: usize, need: Directions) -> Directions {
        let Some(session) = self.session.upgrade() else {
            return Directions::NONE;
        };
        session.command(|state| {
            let now = state.now();
            let Some(changes) = state.control.as_ref().map(|control| &control.changes) else {
                return Directions::NONE;
            };
            let Some(batch) = changes.batches.get(&self.id).filter(|batch| batch.recovery) else {
                return Directions::NONE;
            };
            let Some(work) = batch.work.get(&slot) else {
                return Directions::NONE;
            };
            let covered =
                // A confirmation is not re-judged by the clock.
                if work.confirmed && need != Directions::NONE && batch.check_committable(state).is_ok() {
                    state
                        .core
                        .members()
                        .into_iter()
                        .find(|member| {
                            Some(member.id) == work.id
                                && member.complete
                                && member.covered.difference(need) != member.covered
                        })
                        .map_or(Directions::NONE, |member| member.covered)
                } else {
                    Directions::NONE
                };
            if covered == Directions::NONE {
                Submission {
                    batch: self.id,
                    index: slot,
                }
                .settle(
                    state,
                    AttemptReason::NoLongerNeeded,
                    None,
                    None,
                    None,
                    now,
                );
            }
            let changes = &mut state.control.as_mut().expect("checked control").changes;
            let batch = changes.batches.get_mut(&self.id).expect("checked batch");
            batch.recovered |= covered != Directions::NONE;
            let work = batch.work.remove(&slot).expect("checked work");
            changes.reserved -= work.remaining;
            if covered == Directions::NONE {
                work.stop.send_replace(true);
                discard_additions(state, &work.pipes, now);
            }
            state.notify_capacity_change();
            covered
        })
    }

    /// Cancels work that has not crossed the drain commit point.
    pub fn cancel(&self) {
        if let Some(session) = self.session.upgrade() {
            cancel_batch(&session, self.id);
        }
    }
}

impl<D: Driver> Drop for CapacityChangeFor<D> {
    fn drop(&mut self) {
        if self.owned {
            self.cancel();
        }
    }
}

fn discard_additions<D: Driver>(state: &mut State<D>, pipes: &[PipeId], at: Instant) -> bool {
    for &pipe in pipes {
        if state.core.pipe_health(pipe).is_some() && !state.core.pipe_serves(pipe) {
            let _ = state.core.remove_pipe(pipe, false, at);
        }
    }
    let current = state.core.service_directions(&[]);
    let after = state.core.service_directions(pipes);
    if (current.0 && !after.0) || (current.1 && !after.1) {
        return false;
    }
    for pipe in pipes {
        let _ = state.core.remove_pipe(*pipe, false, at);
    }
    true
}

pub(super) fn renew_confirmed_replacement<D: Driver>(
    state: &mut State<D>,
    generation: u64,
    previous: u64,
    next: u64,
) {
    if let Some(pool) = &mut state.control {
        for batch in pool.changes.batches.values_mut() {
            if batch.revision == Some((generation, previous))
                && !batch.request.drain.is_empty()
                && !batch.work.is_empty()
                && batch.work.values().all(|work| work.confirmed)
            {
                batch.revision = Some((generation, next));
            }
        }
    }
}

pub(super) fn invalidate_batches<D: Driver>(
    state: &mut State<D>,
    revision: u64,
    target_only: bool,
    at: Instant,
) {
    let stamp = state.control.as_ref().and_then(|c| c.changes.controller);
    withdraw_changes(state, at, |owner, request| {
        if target_only {
            owner.is_some() && owner != stamp
        } else {
            request.policy_revision != revision
        }
    });
}

/// Withdraws the controller's unfinished changes that drain `member`.
pub(super) fn withdraw_drains<D: Driver>(state: &mut State<D>, member: MemberId, at: Instant) {
    withdraw_changes(state, at, |owner, request| {
        owner.is_some() && request.drain.contains(&member)
    });
}

/// Withdraws the unfinished changes that `obsolete` selects by their
/// controller revision (`None` for one of the host) and request.
fn withdraw_changes<D: Driver>(
    state: &mut State<D>,
    at: Instant,
    obsolete: impl Fn(Option<(u64, u64)>, &ChangeRequest) -> bool,
) {
    let Some(control) = &mut state.control else {
        return;
    };
    let changes = &mut control.changes;
    changes
        .waiting
        .retain(|_, queued| !obsolete(queued.revision, &queued.request));
    if changes.waiting.is_empty() {
        changes.waiting = BTreeMap::new();
    }
    let batches: Vec<_> = changes
        .batches
        .iter()
        .filter(|(_, batch)| obsolete(batch.revision, &batch.request))
        .map(|(&id, _)| id)
        .collect();
    for id in batches {
        rollback_batch(state, id, AttemptReason::Cancelled, at);
    }
}

pub(super) fn tighten_suspended_attempts<D: Driver>(state: &mut State<D>) {
    let now = state.now();
    let Some(cutoff) = state.core.attempt_grace_cutoff(now) else {
        return;
    };
    if let Some(control) = &mut state.control {
        for batch in control.changes.batches.values_mut() {
            if batch.revision.is_none() || batch.work.is_empty() {
                continue;
            }
            let attempts = batch.work.values().map(|work| &work.deadline);
            for deadline in attempts.chain([&batch.deadline]) {
                deadline.send_if_modified(|end| {
                    let tighter = cutoff < *end;
                    *end = cutoff.min(*end);
                    tighter
                });
            }
        }
    }
}

async fn wait_for_deadline<D: Driver>(
    clock: &crate::ClockDomain,
    mut deadline: watch::Receiver<Instant>,
) {
    loop {
        let at = *deadline.borrow_and_update();
        tokio::select! {
            biased;
            () = super::deadline::sleep::<D>(clock, Some(at)) => return,
            result = deadline.changed() => {
                if result.is_err() {
                    super::deadline::sleep::<D>(clock, Some(at)).await;
                    return;
                }
            }
        }
    }
}

fn rollback_batch<D: Driver>(state: &mut State<D>, id: u64, reason: AttemptReason, at: Instant) {
    let Some(batch) = state
        .control
        .as_ref()
        .and_then(|p| p.changes.batches.get(&id))
    else {
        return;
    };
    let slots: Vec<_> = batch.work.keys().copied().collect();
    // A started recovery that fails here has no later turn to draw its
    // sample in: it takes the full nominal wait, as with a failed sampler,
    // so that its result is committed before the batch goes.
    for index in slots {
        Submission { batch: id, index }.settle(state, reason, None, None, Some(1.0), at);
    }
    if let Some(batch) = state.control.as_mut().and_then(|p| p.changes.remove(id)) {
        let finished = batch.recovered && batch.work.is_empty();
        let pipes: Vec<_> = batch.work.into_values().flat_map(|m| m.pipes).collect();
        // Only the deadline verdict expires the joins; another ending
        // keeps its reason whatever the clock reads.
        if reason == AttemptReason::Deadline {
            for &pipe in &pipes {
                state.core.expire_join(pipe.get(), at);
            }
        }
        discard_additions(state, &pipes, at);
        if let Some((generation, _)) = batch.revision.filter(|_| !finished) {
            state.app_event(crate::SessionEvent::BatchRolledBack {
                generation,
                batch: id,
            });
        }
        state.notify_capacity_change();
    }
}

/// A confirmed addition lost an attachment while the other additions or
/// the stability hold were pending. End the batch under the same owner.
pub(super) fn addition_ended<D: Driver>(state: &mut State<D>, pipe: PipeId) {
    let Some(pool) = &state.control else { return };
    let lost: Vec<_> = pool
        .changes
        .batches
        .iter()
        .filter_map(|(&id, batch)| {
            let member = batch.lost_member(state, Some(pipe))?;
            let _ = batch.lost.set(member);
            Some(id)
        })
        .collect();
    let at = state.now();
    for id in lost {
        rollback_batch(state, id, AttemptReason::NoLongerNeeded, at);
    }
}

pub(super) fn close_batches<D: Driver>(state: &mut State<D>) {
    let Some(changes) = state.control.as_ref().map(|pool| &pool.changes) else {
        return;
    };
    let batches: Vec<_> = changes.batches.keys().copied().collect();
    let at = state.now();
    for id in batches {
        rollback_batch(state, id, AttemptReason::SessionClosed, at);
    }
}

/// The host's cancellation. A batch still here has no deadline verdict
/// yet (the verdict removes it), so it ends as no longer needed whatever
/// the clock reads.
fn cancel_batch<D: Driver>(session: &Session<D>, id: u64) {
    session.command(|state| {
        let at = state.now();
        rollback_batch(state, id, AttemptReason::NoLongerNeeded, at);
    });
}

#[derive(Clone, Copy)]
struct OpenerStatus<'a> {
    cancelled: &'a watch::Receiver<bool>,
    batch_finished: &'a watch::Receiver<bool>,
    progress: &'a watch::Sender<AttemptSnapshot>,
}

#[allow(
    clippy::too_many_arguments,
    reason = "one task owns each admitted attempt"
)]
async fn run_attempt<D: Driver>(
    weak: WeakSession<D>,
    submission: Submission,
    mut request: OpenRequest,
    opener: CarrierOpenerFor<D::Carrier>,
    admission: Option<super::cache::AttemptStart>,
    mut cancelled: watch::Receiver<bool>,
    mut batch_finished: watch::Receiver<bool>,
    deadline_at: watch::Receiver<Instant>,
    join_deadline: fn(Instant) -> JoinDeadline,
    progress: watch::Sender<AttemptSnapshot>,
) {
    let mut pipes = Vec::new();
    let mut error = None;
    let mut open_error = None;
    let Some(shared) = weak.shared() else {
        return;
    };
    let clock = shared.lock().core.config().runtime.clock_domain.clone();
    let supervised = supervise(admission.clone(), &shared, deadline_at.clone());
    let attempt = async {
        // The attempt's deadline verdict: its own timer, judged after input
        // already read (a confirmation that arrived first wins).
        let mut expires = std::pin::pin!(async {
            wait_for_deadline::<D>(&clock, deadline_at.clone()).await;
            super::handle::after_input(&shared).await;
        });
        let host_deadline = deadline_at.clone();
        let layout = request.layout.clone();
        let layout_len = layout.len();
        let owner = shared.clone();
        let stopped = cancelled.clone();
        let batch_ended = batch_finished.clone();
        let host_progress = progress.clone();
        let (handoff, mut host) = tokio::sync::oneshot::channel();
        let until_return = opener.runs_until_return();
        D::spawn_join(&shared, async move {
            let run = async move {
                #[cfg(all(test, zmux_dev_checkout, feature = "test-hooks", feature = "tokio"))]
                {
                    let hold = reservation_vectors::take_hold(owner.lock().session_id());
                    if let Some(hold) = hold {
                        let _ = hold.await;
                    }
                }
                let admission = admission
                    .as_ref()
                    .map(|start| start as &dyn OpenerAdmission);
                let (opener, reservation) = owner
                    .command(|state| {
                        request.deadline = *host_deadline.borrow();
                        submission.start_opener(
                            state,
                            &mut request,
                            opener,
                            OpenerStatus {
                                cancelled: &stopped,
                                batch_finished: &batch_ended,
                                progress: &host_progress,
                            },
                            admission,
                        )
                    })
                    .map_err(|reason| (reason, None))?;
                let open = catch_callback(async move { opener.open(request).await }).await;
                // An ending the opener returned is applied before it is
                // handed over: a deadline verdict that settles the attempt
                // first keeps it.
                let ending = match open {
                    Err(_) => (AttemptReason::HookFailed, None),
                    Ok(OpenedCarriersFor {
                        error: Some(failure),
                        ..
                    }) => (AttemptReason::DialFailed, Some(Arc::new(failure))),
                    Ok(open) if open.carriers.len() != layout_len => {
                        (AttemptReason::HookFailed, None)
                    }
                    Ok(open) => return Ok((open.carriers, reservation)),
                };
                owner.command(|state| submission.opener_ended(state, ending.clone()));
                Err(ending)
            };
            run_opener(handoff, until_return, run).await;
        });
        let open = tokio::select! {
            biased;
            // An opener result already returned happened before the
            // verdict looks: it is applied first, in every driver.
            open = &mut host => open,
            // Looked at once more: the opener may have returned while the
            // verdict waited for input already read.
            () = expires.as_mut() => match host.try_recv() {
                Ok(open) => Ok(open),
                Err(_) => return AttemptReason::Deadline,
            },
            () = session_ended_wait(&shared) => return AttemptReason::SessionClosed,
            Ok(_) = cancelled.wait_for(|&stop| stop) => return AttemptReason::Cancelled,
            _ = batch_finished.wait_for(|&stop| stop) => return AttemptReason::NoLongerNeeded,
        };
        #[cfg(all(test, feature = "blocking"))]
        {
            let session = shared.lock().session_id();
            opener_applied::wait(session);
        }
        let (carriers, mut reservation) = match open {
            Ok(Ok(handoff)) => handoff,
            Ok(Err((reason, failure))) => {
                open_error = failure;
                return reason;
            }
            Err(_) => return AttemptReason::HookFailed,
        };
        for (carrier, spec) in carriers.into_iter().zip(layout) {
            tokio::select! {
                biased;
                () = expires.as_mut() => return AttemptReason::Deadline,
                () = session_ended_wait(&shared) => return AttemptReason::SessionClosed,
                Ok(_) = cancelled.wait_for(|&stop| stop) => return AttemptReason::Cancelled,
                _ = batch_finished.wait_for(|&stop| stop) => return AttemptReason::NoLongerNeeded,
                () = D::resolve_join_exporter(&carrier) => {}
            }
            let Some(session) = weak.upgrade() else {
                return AttemptReason::SessionClosed;
            };
            let options = spec.join_options();
            let deadline = *deadline_at.borrow();
            let join = session.start_join_inner(
                carrier,
                &options,
                Some(join_deadline(deadline)),
                Some((&submission, &mut reservation)),
            );
            match join {
                Ok(pipe) => {
                    let attachment = pipe.into_attempt_attachment();
                    progress.send_modify(|p| p.pipes.push(attachment.0));
                    pipes.push(attachment);
                }
                Err(failure) => {
                    let reason = join_failure(&failure);
                    error = Some(failure);
                    return reason;
                }
            }
        }
        match wait_for_attachments(
            &shared,
            &pipes,
            &progress,
            expires.as_mut(),
            &mut cancelled,
            &mut batch_finished,
        )
        .await
        {
            Ok(reason) => reason,
            Err(failure) => {
                let reason = join_failure(&failure);
                error = Some(failure);
                reason
            }
        }
    };
    let reason = tokio::select! {
        biased;
        reason = attempt => reason,
        () = supervised => AttemptReason::NoLongerNeeded,
    };
    let pending = shared.command(|state| {
        submission.settle(
            state,
            reason,
            error.clone(),
            open_error.clone(),
            None,
            state.now(),
        )
    });
    if let Some(start) = pending {
        let sample = tokio::select! {
            biased;
            () = wait_for_deadline::<D>(&clock, deadline_at) => {
                // No time is left for the draw: the failure takes the full
                // nominal wait, as with a failed sampler. Without a sample
                // the commit would wait for one again, and the attempt
                // would never reach its result. The deadline bounds the
                // draw only: the ending was applied before it and keeps
                // its reason.
                shared.command(|state| {
                    submission.settle(
                        state,
                        reason,
                        error.clone(),
                        open_error.clone(),
                        Some(1.0),
                        state.now(),
                    );
                });
                return;
            }
            _ = cancelled.wait_for(|&stop| stop) => return,
            _ = batch_finished.wait_for(|&stop| stop) => return,
            sample = D::join_callback(move || crate::Decision::Now(start.sample())) => {
                sample.and_then(|decision| match decision {
                    crate::Decision::Now(sample) => Some(sample),
                    crate::Decision::Later(_) => None,
                })
            }
        };
        shared.command(|state| {
            let (reason, error, open_error) = if sample.is_some() {
                (reason, error, open_error)
            } else {
                (AttemptReason::HookFailed, None, None)
            };
            // A failed sampler still schedules the next recovery: it draws
            // the full nominal wait.
            let sample = sample.or(Some(1.0));
            submission.settle(state, reason, error, open_error, sample, state.now());
        });
    }
}

/// Lets others have the attempt's key once its answer is overdue, and later
/// its permits. Returns when the cache ends the attempt for another one.
async fn supervise<D: Driver>(
    admission: Option<super::cache::AttemptStart>,
    shared: &Shared<D>,
    deadline: watch::Receiver<Instant>,
) {
    let Some(start) = admission else {
        return std::future::pending().await;
    };
    let overdue = async {
        start.until_overdue::<D>(&mut deadline.clone()).await;
        let sample = if start.paces() {
            let sampler = start.clone();
            let call = move || crate::Decision::Now(sampler.sample());
            match D::join_callback(call).await {
                Some(crate::Decision::Now(sample)) => sample,
                // A failed sampler draws the full nominal wait.
                _ => 1.0,
            }
        } else {
            0.0
        };
        shared.command(|state| {
            state.refresh_controller_demand();
            let outage = state.outage_log();
            start.overdue(state.now(), sample, outage.as_ref());
        });
        start.offer_permits::<D>(&deadline).await;
        std::future::pending::<()>().await;
    };
    tokio::select! {
        biased;
        () = start.stopped() => {}
        () = overdue => {}
    }
}

async fn wait_for_attachments<D: Driver>(
    shared: &Shared<D>,
    pipes: &[(PipeId, Arc<PipeOutcome>)],
    progress: &watch::Sender<AttemptSnapshot>,
    mut expires: Pin<&mut (impl Future<Output = ()> + Send)>,
    cancelled: &mut watch::Receiver<bool>,
    batch_finished: &mut watch::Receiver<bool>,
) -> Result<AttemptReason, PipeError> {
    let mut timed_out = false;
    loop {
        let (observed, (replied, confirmed, failed)) = {
            let state = shared.lock();
            (state.capacity_observed(), state.attempt_progress(pipes))
        };
        progress.send_if_modified(|snapshot| {
            let mut changed = false;
            for (seen, fresh) in [
                (&mut snapshot.replied, replied),
                (&mut snapshot.confirmed, confirmed),
            ] {
                for pipe in fresh {
                    if !seen.contains(&pipe) {
                        seen.push(pipe);
                        changed = true;
                    }
                }
            }
            changed
        });
        if *cancelled.borrow() {
            return Ok(AttemptReason::Cancelled);
        }
        if let Some(failure) = failed {
            return Err(failure);
        }
        if progress.borrow().confirmed.len() == pipes.len() {
            return Ok(AttemptReason::Confirmed);
        }
        if timed_out {
            return Ok(AttemptReason::Deadline);
        }
        tokio::select! {
            biased;
            // Looked at once more: the verdict waited for input already
            // read, which may have confirmed the attempt.
            () = expires.as_mut() => timed_out = true,
            _ = super::handle::capacity_changed(shared, observed) => {}
            () = session_ended_wait(shared) => return Ok(AttemptReason::SessionClosed),
            Ok(_) = cancelled.wait_for(|&stop| stop) => return Ok(AttemptReason::Cancelled),
            _ = batch_finished.wait_for(|&stop| stop) => return Ok(AttemptReason::NoLongerNeeded),
        }
    }
}

pub(super) async fn catch_callback<F: Future>(future: F) -> std::thread::Result<F::Output> {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|cx| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| future.as_mut().poll(cx))) {
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Ok(std::task::Poll::Ready(value)) => std::task::Poll::Ready(Ok(value)),
            Err(error) => std::task::Poll::Ready(Err(error)),
        }
    })
    .await
}

fn join_failure(error: &PipeError) -> AttemptReason {
    match error {
        PipeError::SessionLost(_) => AttemptReason::SessionClosed,
        PipeError::Failed(PipeFailure::JoinTimedOut | PipeFailure::CallerDeadline) => {
            AttemptReason::Deadline
        }
        PipeError::Failed(PipeFailure::JoinRefused) => AttemptReason::JoinRefused,
        PipeError::Deferred => AttemptReason::NoLongerNeeded,
        PipeError::CallerCancelled(_) => AttemptReason::Cancelled,
        _ => AttemptReason::ConfirmationFailed,
    }
}

#[cfg(feature = "tokio")]
/// An asynchronous session capacity transaction.
pub type CapacityChange = CapacityChangeFor<super::tokio::Tokio>;
#[cfg(feature = "tokio")]
/// An opener of asynchronous carriers.
pub type CarrierOpener = CarrierOpenerFor<super::tokio::PipeIo>;
#[cfg(feature = "tokio")]
/// Asynchronous carriers returned by an opener.
pub type OpenedCarriers = OpenedCarriersFor<super::tokio::PipeIo>;

/// A confirmation settled by an owner that runs past the deadline stays
/// confirmed: the verdict is the event's, not the late clock read's.
#[cfg(all(test, feature = "tokio"))]
#[tokio::test(start_paused = true)]
async fn a_confirmation_settled_late_stays_confirmed() {
    use super::controller::owner_tests::session;

    tokio::time::timeout(Duration::from_secs(2), async {
        let (session, _peer, _listener) = session().await;
        let mut request =
            ChangeRequest::new(&session.membership().capacity(), Duration::from_secs(1));
        request.add.push(MemberSpec {
            candidate: None,
            attachments: vec![AttachmentSpec::new(
                Directions::BOTH,
                PipeOptions::default(),
            )],
        });
        let change = session.membership().begin_change(request).unwrap();
        let attempt = change
            .start_member(
                0,
                CarrierOpenerFor::new(|_| std::future::pending::<io::Result<Vec<crate::PipeIo>>>()),
            )
            .unwrap();
        session.command(|state| {
            let late = state.now() + Duration::from_secs(3600);
            let submission = Submission {
                batch: change.id,
                index: 0,
            };
            assert!(
                submission
                    .settle(state, AttemptReason::Confirmed, None, None, None, late)
                    .is_none()
            );
        });
        assert_eq!(attempt.wait().await.reason, AttemptReason::Confirmed);
    })
    .await
    .unwrap();
}

#[cfg(all(test, feature = "tokio"))]
#[tokio::test(start_paused = true)]
async fn a_stale_confirmation_cannot_settle_after_handoff() {
    use super::controller::owner_tests::session;

    tokio::time::timeout(Duration::from_secs(2), async {
        let (session, _peer, _listener) = session().await;
        let ctl = crate::control::SessionController::new(crate::control::ControllerOptions::new(
            "confirmation-fence",
            Vec::new(),
        ))
        .unwrap();
        let old = ctl
            .manage(&session, crate::control::SessionTarget::default(), &[])
            .unwrap();
        let generation = old.snapshot().generation;
        let local_carriers = session.membership().capacity().local_carriers;
        let mut request =
            ChangeRequest::new(&session.membership().capacity(), Duration::from_secs(1));
        request.add.push(MemberSpec {
            candidate: None,
            attachments: vec![AttachmentSpec::new(
                Directions::BOTH,
                PipeOptions::default(),
            )],
        });
        let change = session
            .begin_target_change(request, Some((generation, 0)), |_| Ok(()))
            .unwrap();
        let attempt = change
            .start_member(
                0,
                CarrierOpenerFor::new(|_| async {
                    Ok::<_, io::Error>(Vec::<crate::PipeIo>::new())
                }),
            )
            .unwrap();
        let successor = crate::control::SessionController::new(
            crate::control::ControllerOptions::new("confirmation-next", Vec::new()),
        )
        .unwrap();
        let _next = successor
            .take_over(&old, crate::control::SessionTarget::default(), &[])
            .unwrap();
        session.command(|state| {
            let submission = Submission {
                batch: change.id,
                index: 0,
            };
            assert!(
                submission
                    .settle(
                        state,
                        AttemptReason::Confirmed,
                        None,
                        None,
                        None,
                        state.now()
                    )
                    .is_none()
            );
        });
        let result = attempt.wait().await;
        assert_eq!(result.generation, Some(generation));
        assert_eq!(result.batch, change.id);
        assert_eq!(result.reason, AttemptReason::Cancelled);
        assert_eq!(
            session.membership().capacity().local_carriers,
            local_carriers
        );
        assert_eq!(session.membership().capacity().reserved_attachments, 0);
    })
    .await
    .unwrap();
}

#[cfg(all(test, feature = "tokio"))]
mod add_pipe_errors {
    use super::*;
    use crate::PipeIo;
    use crate::driver::controller::owner_tests::session;
    use tokio::io::{AsyncReadExt, duplex};

    fn revise(client: &crate::Session) {
        let mut policy = client.membership().session_policy();
        policy.revision += 1;
        client.membership().set_session_policy(policy).unwrap();
    }

    fn occupy_carriers(client: &crate::Session) -> CarrierReservation {
        client.command(|state| {
            let cut = state.capacity();
            let free = cut.local_carrier_limit - cut.local_carriers;
            assert!(free > 0);
            state.reserve_carriers(free).unwrap()
        })
    }

    #[tokio::test(start_paused = true)]
    async fn policy_change_while_queued_is_stale() {
        let (client, _peer, _listener) = session().await;
        let _occupied = occupy_carriers(&client);
        let (near, _far) = duplex(65536);
        let mut adding = std::pin::pin!(client.add_pipe(PipeIo::new(near), PipeOptions::new()));
        std::future::poll_fn(|cx| {
            assert!(adding.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        revise(&client);
        assert!(matches!(adding.await, Err(ChangeError::Stale)));
    }

    async fn interrupt_join(interrupt: impl FnOnce(&crate::Session)) -> ChangeError {
        let (client, _peer, _listener) = session().await;
        let (near, mut far) = duplex(65536);
        let adding = tokio::spawn(client.add_pipe(PipeIo::new(near), PipeOptions::new()));
        // The first Hello byte proves admission and attachment have both
        // happened. No Reply can race the interruption.
        far.read_u8().await.unwrap();
        interrupt(&client);
        adding.await.unwrap().unwrap_err()
    }

    #[tokio::test(start_paused = true)]
    async fn policy_change_during_join_is_cancelled() {
        let error = interrupt_join(revise).await;
        assert!(
            matches!(
                error,
                ChangeError::Attempt {
                    reason: AttemptReason::Cancelled,
                    error: None
                }
            ),
            "{error:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn local_close_during_join_keeps_the_settled_reason() {
        let error = interrupt_join(|s| s.abort(crate::VarInt::from_u32(7), b"")).await;
        assert!(
            matches!(
                error,
                ChangeError::Attempt {
                    reason: AttemptReason::SessionClosed,
                    error: None
                }
            ),
            "{error:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_taken_between_admission_and_start_is_capacity() {
        let (client, _peer, _listener) = session().await;
        let change = client
            .single_member_change(PipeOptions::new(), None, None)
            .unwrap();
        let _occupied = occupy_carriers(&client);
        let (near, _far) = duplex(65536);
        let result = client.join_prepared(change, PipeIo::new(near), false).await;
        assert!(matches!(result, Err(ChangeError::Capacity)), "{result:?}");
        assert_eq!(client.membership().capacity().reserved_attachments, 0);
    }
}

impl<D: Driver> super::handle::Membership<'_, D> {
    /// Reserves capacity for an exact layout and a set of whole member retirements.
    ///
    /// Start each reserved member with `CapacityChange::start_member`.
    /// Its `Attempt` exposes verified replies, confirmed attachments and
    /// the terminal result. Cancelling a wait leaves the attempt available
    /// to inspect or cancel explicitly.
    ///
    #[cfg_attr(
        feature = "tokio",
        doc = r#"
```no_run
use std::time::Duration;
use zmux::{AttachmentSpec, AttemptReason, CarrierOpener, ChangeRequest,
    Directions, MemberSpec, PipeIo, PipeOptions, Session};

async fn attach(session: &Session, second: PipeIo) -> Result<(), Box<dyn std::error::Error>> {
    let membership = session.membership();
    let mut request = ChangeRequest::new(&session.snapshot().capacity, Duration::from_secs(10));
    request.add.push(MemberSpec {
        candidate: None,
        attachments: vec![AttachmentSpec::new(
            Directions::BOTH, PipeOptions::default().with_send_priority(10),
        )],
    });
    let change = membership.begin_change(request)?;
    let attempt = change.start_member(0, CarrierOpener::prepared(vec![second]))?;
    let result = attempt.wait().await;
    if result.reason != AttemptReason::Confirmed {
        return Err(format!("Join ended with {:?}", result.reason).into());
    }
    change.commit()?;
    Ok(())
}
```
"#
    )]
    /// # Errors
    ///
    /// Returns why admission failed and the session can be observed again.
    pub fn begin_change(self, request: ChangeRequest) -> Result<CapacityChangeFor<D>, ChangeError> {
        self.0.begin_target_change(request, None, |_| Ok(()))
    }
    /// Queues a change for capacity admission. Dropping the receipt withdraws its place.
    ///
    /// # Errors
    ///
    /// Rejects an invalid layout or deadline.
    pub fn queue_change(
        self,
        request: ChangeRequest,
    ) -> Result<ChangeAdmissionFor<D>, ChangeError> {
        self.0.queue_target_change(request, None)
    }
}

/// A test's hold of an attempt between its opener result and applying it,
/// per session.
#[cfg(all(test, feature = "blocking"))]
pub(super) mod opener_applied {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, mpsc};

    use crate::SessionId;

    static HOLDS: Mutex<BTreeMap<SessionId, mpsc::Receiver<()>>> = Mutex::new(BTreeMap::new());

    /// Holds the session's next attempt until `release` sends or drops.
    pub(in crate::driver) fn hold(session: SessionId, release: mpsc::Receiver<()>) {
        HOLDS.lock().unwrap().insert(session, release);
    }

    pub(super) fn wait(session: SessionId) {
        let hold = HOLDS.lock().unwrap().remove(&session);
        if let Some(release) = hold {
            let _ = release.recv();
        }
    }
}
