//! What a session and its pipes show of themselves. Each call takes the
//! session lock once, sends nothing and starts no measurement.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::controller::RecoveryDemand;
use super::handle::{ControlState, Driver, Membership, Pipe, Session, State};
use super::wait::{List, Wait};
use crate::proto::session::{EvidenceBinding, PipeHalf, PipeLast, PipeLinks, SessionCore};
use crate::{
    CapacitySnapshot, CarrierSample, PipeDiagnostics, PipeError, PipeId, PipeLanes,
    PipeShapingStats, PipeStats, SessionDiagnostics, SessionStats,
};

/// Everything the other state calls report about a session, taken at one
/// moment.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct SessionSnapshot {
    /// When the snapshot was taken.
    pub at: Instant,
    /// The session itself.
    pub session: SessionStats,
    /// Its limits and its members.
    pub capacity: CapacitySnapshot,
    /// Its pipes, in order of their IDs. A pipe that was removed is not here:
    /// its `Pipe` still has its last state.
    pub pipes: Vec<PipeStats>,
    /// The latest sample of every connection under the pipes that has one.
    /// Pipes that share a connection share its sample.
    pub carriers: Vec<CarrierSample>,
}

/// What the readings of each pipe are evidence of under the control of a
/// session, for sending and for receiving.
#[derive(Default)]
pub(super) struct Bindings(BTreeMap<PipeId, [Option<Arc<EvidenceBinding>>; 2]>);

impl Bindings {
    /// Those of `pipe`, kept for as long as their content stays.
    fn current(
        &mut self,
        core: &SessionCore,
        control: (crate::SessionId, u64),
        pipe: PipeId,
    ) -> &[Option<Arc<EvidenceBinding>>; 2] {
        let kept = self.0.entry(pipe).or_default();
        for (slot, half) in kept.iter_mut().zip([PipeHalf::Outbound, PipeHalf::Inbound]) {
            let content = core.evidence_binding(control, pipe, half);
            if slot.as_deref() != content.as_ref() {
                *slot = content.map(Arc::new);
            }
        }
        kept
    }

    pub(super) fn forget(&mut self, pipe: PipeId) {
        self.0.remove(&pipe);
    }
}

/// The state of a pipe the session holds. Under a session controller its
/// readings are evidence.
fn pipe_stats(
    core: &SessionCore,
    control: Option<&mut ControlState>,
    session: crate::SessionId,
    pipe: PipeId,
    now: Instant,
) -> Option<PipeStats> {
    let window = performance_window(control.as_deref());
    let control = control.and_then(|c| Some((c.changes.controller?.0, &mut c.evidence)));
    let Some((generation, evidence)) = control.filter(|_| core.member_for_pipe(pipe).is_some())
    else {
        return core.pipe_stats_at(pipe, now, &PipeLinks::default());
    };
    let [send, receive] = evidence.current(core, (session, generation), pipe);
    let links = PipeLinks {
        send: send.as_ref(),
        receive: receive.as_ref(),
        window,
    };
    core.pipe_stats_at(pipe, now, &links)
}

/// How long loss and peer reports stay evidence.
fn performance_window(control: Option<&ControlState>) -> Duration {
    control
        .and_then(|control| control.demand.as_ref())
        .map_or_else(
            || PipeLinks::default().window,
            RecoveryDemand::performance_window,
        )
}

impl<D: Driver> State<D> {
    /// Whether `reference` can still support a decision of the control
    /// `control` at `now`.
    pub(super) fn reference_stands(
        &self,
        control: u64,
        reference: &crate::QualityReference,
        now: Instant,
    ) -> bool {
        let binding = reference.binding();
        binding.session == self.session_id()
            && binding.control == control
            && now < reference.valid_until()
            && self.core.evidence_stands(reference)
    }

    fn session_stats(&self, now: Instant) -> SessionStats {
        let mut stats = self.core.stats_at(now);
        stats.carrier = self.chosen_carrier();
        stats
    }

    /// A snapshot in the memory of an earlier one.
    fn session_snapshot(
        &mut self,
        mut members: Vec<crate::MemberSnapshot>,
        mut pipes: Vec<PipeStats>,
        mut carriers: Vec<CarrierSample>,
    ) -> SessionSnapshot {
        let now = self.now();
        self.core.members_into(&mut members);
        pipes.clear();
        let (session, core) = (self.session_id(), &self.core);
        let mut control = self.control.as_deref_mut();
        for pipe in core.listed_ids() {
            pipes.extend(pipe_stats(core, control.as_deref_mut(), session, pipe, now));
        }
        carriers.clear();
        self.core.carrier_samples(now, &mut carriers);
        SessionSnapshot {
            at: self.core.snapshot_time(now),
            session: self.session_stats(now),
            capacity: self.snapshot(members),
            pipes,
            carriers,
        }
    }
}

impl<D: Driver> Session<D> {
    /// The state of the session with its pipes, its capacity and the
    /// connections under it, all of the same moment.
    ///
    /// It sends nothing and starts no measurement. It takes time in proportion
    /// to the pipes, and the session waits for it: with hundreds of them take
    /// one when it is needed, not for every packet or write. [`Pipe::stats`]
    /// reads a single pipe.
    #[must_use]
    pub fn snapshot(&self) -> SessionSnapshot {
        self.conn
            .lock()
            .session_snapshot(Vec::new(), Vec::new(), Vec::new())
    }

    /// Takes a [`snapshot`](Self::snapshot) in the memory of an earlier one of
    /// any session, which it overwrites. Snapshots taken over and over this way
    /// do not allocate. Clone what has to outlast the next one.
    pub fn snapshot_into(&self, snapshot: &mut SessionSnapshot) {
        let members = std::mem::take(&mut snapshot.capacity.members);
        let pipes = std::mem::take(&mut snapshot.pipes);
        let carriers = std::mem::take(&mut snapshot.carriers);
        *snapshot = self.conn.lock().session_snapshot(members, pipes, carriers);
    }

    /// The state of the session without its pipes.
    #[must_use]
    pub fn stats(&self) -> SessionStats {
        let st = self.conn.lock();
        st.session_stats(st.now())
    }

    /// Details for finding out why the session behaves as it does.
    #[must_use]
    pub fn diagnostics(&self) -> SessionDiagnostics {
        let st = self.conn.lock();
        let mut diagnostics = st.core.diagnostics_at(st.now());
        diagnostics.log_lines_dropped = st.log_dropped.load(Ordering::Relaxed);
        diagnostics
    }
}

impl<D: Driver> Pipe<D> {
    /// The state of the pipe. After it was removed this is its last state,
    /// marked with [`ended_at`](PipeStats::ended_at).
    #[must_use]
    pub fn stats(&self) -> PipeStats {
        self.read(
            |st, now| {
                let session = st.session_id();
                pipe_stats(&st.core, st.control.as_deref_mut(), session, self.id, now)
            },
            |last| &last.stats,
        )
    }

    /// The lanes of the pipe, its last ones after it was removed.
    #[must_use]
    pub fn lanes(&self) -> PipeLanes {
        self.read(
            |st, now| st.core.pipe_lanes_at(self.id, now),
            |last| &last.lanes,
        )
    }

    /// The history and the settings behind [`stats`](Self::stats), the last
    /// ones after the pipe was removed.
    #[must_use]
    pub fn diagnostics(&self) -> PipeDiagnostics {
        self.read(
            |st, now| {
                let window = performance_window(st.control.as_deref());
                st.core.pipe_diagnostics_at(self.id, now, window)
            },
            |last| &last.diagnostics,
        )
    }

    /// What traffic shaping did on the pipe.
    #[must_use]
    pub fn shaping_stats(&self) -> PipeShapingStats {
        self.read(
            |st, now| st.core.pipe_shaping_stats_at(self.id, now),
            |last| &last.shaping,
        )
    }

    /// What `live` reads while the session holds the pipe, then what it kept.
    fn read<T: Clone>(
        &self,
        live: impl FnOnce(&mut State<D>, Instant) -> Option<T>,
        kept: impl Fn(&PipeLast) -> &T,
    ) -> T {
        let mut st = self.conn.lock();
        let now = st.now();
        live(&mut st, now).unwrap_or_else(|| match self.last.get() {
            Some(end) => kept(&end.last).clone(),
            None => kept(&PipeLast::forgotten(self.id, now)).clone(),
        })
    }

    pub(super) async fn ping_op(&self) -> Result<Duration, PipeError> {
        let id = self.id;
        let ticket = self.conn.command(|st| st.core.ping_pipe(id))?;
        Wait::new(&self.conn.inner, List::Ping, move |st: &mut State<D>| {
            if let Some(rtt) = st.core.pipe_ping_rtt(id, ticket) {
                return Some(Ok(rtt));
            }
            if let Some(error) = st.core.error() {
                return Some(Err(PipeError::SessionLost(error.clone())));
            }
            (!st.core.pipe_answers(id)).then_some(Err(PipeError::UnknownPipe))
        })
        .await
    }
}

impl<D: Driver> Membership<'_, D> {
    /// Resolves at the first change after this call. The future does not keep
    /// the session open.
    pub(super) fn changed_op(self) -> impl Future<Output = ()> + use<D> {
        let shared = Arc::clone(self.0.shared());
        let (observed, mut released) = {
            let mut st = shared.lock();
            (st.capacity_observed(), st.observe_carrier_release())
        };
        async move {
            let changed = Wait::new(&shared.inner, List::Pipes, move |st: &mut State<D>| {
                (st.capacity_observed() != observed || st.core.ended_at().is_some()).then_some(())
            });
            tokio::select! {
                () = changed => {}
                _ = released.changed() => {}
            }
        }
    }
}
