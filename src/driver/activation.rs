//! The acceptor's activation point and the inbound Join report.
//!
//! [`BeforeActive`] runs once per accepted pipe, after attachment and
//! before the first active record: a Join acceptor's pipe after its
//! confirmation, the bootstrap responder's after its transport-parameters
//! record was written and the peer's parameters were processed. While it
//! runs the engine reads and writes nothing on that carrier, the pipe is not
//! sendable, and the session's close does not wait for it; the carrier
//! closes after the hook returns. [`InboundJoinHook`] reports every Join
//! that passed host authorization exactly once.

use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::handle::{Driver, JoinError, Shared};
use crate::proto::Decision;
use crate::proto::admission::AdmittedValue;
use crate::proto::session::{PipeId, SessionId};

/// Default `HooksConfig::before_active_timeout`.
pub const DEFAULT_BEFORE_ACTIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// A host error returned by an activation hook.
pub type ActivationError = Box<dyn std::error::Error + Send + Sync>;

/// Signals that an activation hook should return: the session ended, or
/// `HooksConfig::before_active_timeout`
/// passed. The engine still waits for the hook's return and writes nothing
/// before it.
#[derive(Debug, Clone)]
pub struct ActiveCancel(tokio::sync::watch::Receiver<bool>);

impl ActiveCancel {
    /// Whether the hook should return now.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves once the hook should return.
    pub async fn cancelled(&self) {
        let mut signal = self.0.clone();
        let _ = signal.wait_for(|cancelled| *cancelled).await;
    }
}

/// A pipe that is attached and has no engine I/O released yet.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ActivePoint {
    /// The local session.
    pub session: SessionId,
    /// The pipe.
    pub pipe: PipeId,
    /// The bootstrap pipe of a new session (responder), not a Join.
    pub bootstrap: bool,
    /// The carrier's admitted value, the same object the pipe reports
    /// (split carrier: the upstream half).
    pub admitted: Option<AdmittedValue>,
    /// Cancellation of this call.
    pub cancel: ActiveCancel,
}

type ActivateFn = dyn Fn(ActivePoint) -> Decision<Result<(), ActivationError>> + Send + Sync;

/// The host's activation hook (`HooksConfig::before_active`).
///
/// It writes the host's own bytes below the carrier the engine sees and
/// returns; it must not wait for this session's sends. Returning an error
/// retires the Join pipe (reported as [`JoinError::Refused`]) or aborts a
/// bootstrap session, with no active record written. A panic is an error.
#[derive(Clone)]
pub struct BeforeActive(Arc<ActivateFn>);

impl BeforeActive {
    /// A hook answering when it returns. It runs on the Join callback
    /// executor.
    pub fn new(
        f: impl Fn(&ActivePoint) -> Result<(), ActivationError> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(move |point| Decision::Now(f(&point))))
    }

    /// A hook answering when its future completes.
    pub fn new_async<F>(f: impl Fn(ActivePoint) -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = Result<(), ActivationError>> + Send + 'static,
    {
        Self(Arc::new(move |point| Decision::later(f(point))))
    }
}

impl fmt::Debug for BeforeActive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BeforeActive(..)")
    }
}

/// The terminal result of one inbound Join that passed host authorization.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct InboundJoin {
    /// The Hello's pipe.
    pub pipe: PipeId,
    /// The carrier's admitted value, the object the authorization saw.
    pub admitted: Option<AdmittedValue>,
    /// Attached and released, or why it ended.
    pub result: Result<(), JoinError>,
}

/// Receives one [`InboundJoin`] per authorized inbound Join
/// (`HooksConfig::inbound_join`). Called outside
/// the session's locks, after the release for a success.
#[derive(Clone)]
pub struct InboundJoinHook(Arc<dyn Fn(InboundJoin) + Send + Sync>);

impl InboundJoinHook {
    /// The report `f`.
    pub fn new(f: impl Fn(InboundJoin) + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }
}

impl fmt::Debug for InboundJoinHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InboundJoinHook(..)")
    }
}

/// The exactly-once report of one inbound Join, armed at the moment the
/// host authorization answers yes: delivered on [`Self::finish`], or as a
/// failure when the last handle goes while armed.
#[derive(Clone)]
pub(crate) struct InboundReport(Arc<ReportState>);

struct ReportState {
    hook: InboundJoinHook,
    pipe: PipeId,
    admitted: Option<AdmittedValue>,
    armed: std::sync::Mutex<bool>,
}

impl InboundReport {
    pub(crate) fn new(
        hook: InboundJoinHook,
        pipe: PipeId,
        admitted: Option<AdmittedValue>,
    ) -> Self {
        Self(Arc::new(ReportState {
            hook,
            pipe,
            admitted,
            armed: std::sync::Mutex::new(false),
        }))
    }

    /// The host authorized the Join: a report is owed.
    pub(crate) fn arm(&self) {
        *self
            .0
            .armed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
    }

    pub(crate) fn is_armed(&self) -> bool {
        *self
            .0
            .armed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Delivers the report if one is owed, once.
    pub(crate) fn finish(&self, result: Result<(), JoinError>) {
        let owed = std::mem::take(
            &mut *self
                .0
                .armed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if owed {
            self.0.deliver(result);
        }
    }
}

impl ReportState {
    fn deliver(&self, result: Result<(), JoinError>) {
        let report = InboundJoin {
            pipe: self.pipe,
            admitted: self.admitted.clone(),
            result,
        };
        let InboundJoinHook(notify) = &self.hook;
        let _ = Decision::<()>::catch(|| {
            notify(report);
            Decision::Now(())
        });
    }
}

impl Drop for ReportState {
    fn drop(&mut self) {
        if *self
            .armed
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            self.deliver(Err(JoinError::Refused));
        }
    }
}

fn panicked() -> ActivationError {
    "activation hook panicked".into()
}

/// Runs the session's activation hook for `pipe` on the Join callback
/// executor and waits for its return; `Ok` at once without a hook. Its
/// cancellation fires when the session ends or the configured bound
/// passes; neither stops the wait.
pub(crate) fn activate<D: Driver>(
    session: Arc<Shared<D>>,
    pipe: PipeId,
    bootstrap: bool,
    admitted: Option<AdmittedValue>,
) -> std::pin::Pin<Box<dyn Future<Output = Result<(), ActivationError>> + Send>> {
    let (hook, timeout, clock, id) = {
        let st = session.lock();
        let config = st.core.config();
        (
            config.hooks.before_active.clone(),
            config.hooks.before_active_timeout,
            config.runtime.clock_domain.clone(),
            st.session_id(),
        )
    };
    let Some(BeforeActive(activate)) = hook else {
        return Box::pin(std::future::ready(Ok(())));
    };
    let (cancel, signal) = tokio::sync::watch::channel(false);
    let point = ActivePoint {
        session: id,
        pipe,
        bootstrap,
        admitted,
        cancel: ActiveCancel(signal),
    };
    let deadline: Option<Instant> = timeout.and_then(|t| clock.now().checked_add(t));
    // Boxed apart from the block that awaits it: the oldest supported compiler
    // does not prove a block `Send` that has the callback's type in it.
    let decided: std::pin::Pin<Box<dyn Future<Output = _> + Send>> =
        Box::pin(D::join_callback(move || activate(point)));
    let work: std::pin::Pin<Box<dyn Future<Output = Result<(), ActivationError>> + Send>> =
        Box::pin(async move {
            match decided.await {
                Some(decision) => decision.settle().await.unwrap_or_else(|| Err(panicked())),
                None => Err(panicked()),
            }
        });
    Box::pin(async move {
        let fire = async {
            {
                let ended = super::handle::session_ended_wait(&session);
                if timeout.is_some() {
                    let expired = super::deadline::sleep::<D>(&clock, deadline);
                    super::hooks::first(ended, expired).await;
                } else {
                    ended.await;
                }
            }
            let _ = cancel.send(true);
            std::future::pending::<()>().await;
        };
        super::hooks::first(fire, work)
            .await
            .expect("the cancellation never completes")
    })
}

/// Ends the hold of `pipe`: its reads and writes may start.
pub(crate) fn release<D: Driver>(session: &Shared<D>, pipe: PipeId) {
    let mut st = session.lock();
    let now = st.now();
    // `after_command` kicks the driver, which takes the pipe's work again.
    st.core.release_active(pipe, now);
    st.after_command();
}
