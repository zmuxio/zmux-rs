//! The deadlines and the outcome of an inbound carrier's setup, the same
//! for every driver: one clock that knows the step in force and one
//! decision that ends it.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::proto::listener::{HandleError, ListenerLimits, RefusalError};
use crate::proto::{TransportErrorCode, VarInt};

/// The step of a setup that the current deadline bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The outer handshake.
    Arrival,
    /// The admission reads and decides.
    #[cfg(feature = "tokio")]
    Admission,
    /// An ordinary transform, then the first record.
    First,
    /// A handshake inside the carrier that a transform runs.
    Handshake,
    /// The host commits an authenticated client: only its own work bounds it.
    Committing,
    /// A split half waits for its partner.
    #[cfg(feature = "tokio")]
    Pairing,
    /// A new session is known; its configuration is selected and it starts.
    Select,
    /// An authenticated new session waits for its first record.
    Authenticated,
    /// A Join, until it is confirmed or refused.
    Join,
}

/// The limit that set a deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bound {
    /// Arrival plus the handshake timeout.
    Carrier,
    /// The admission's peek timeout.
    #[cfg(feature = "tokio")]
    Peek,
    /// The first-record timeout.
    First,
    /// A split half's wait, from its arrival.
    #[cfg(feature = "tokio")]
    Pairing,
    /// The session handshake: the end of the carrier's own handshake plus
    /// the handshake timeout.
    Handshake,
    /// The join timeout in force.
    Join,
}

/// The end of an interval that started; `None` never comes.
#[cfg(feature = "tokio")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Until(pub(crate) Option<Instant>);

type Moved = Box<dyn Fn(Option<Instant>, bool) + Send>;

struct Times {
    phase: Phase,
    handshake: Option<Duration>,
    first: Duration,
    pending_join: Duration,
    arrived: Instant,
    /// `None` is unbounded, here and below.
    carrier: Option<Instant>,
    #[cfg(feature = "tokio")]
    peek: Option<Until>,
    /// The end of the carrier's last handshake.
    exchange: Option<Instant>,
    first_at: Option<Instant>,
    join: Option<Instant>,
    /// The end of the writes of the close, once the setup began to end.
    close: Option<Instant>,
    /// The end of the reads behind the close, once it is written.
    linger: Option<Instant>,
    /// Told of every move of the deadline in force.
    moved: Option<Moved>,
}

impl Times {
    fn at(&self, bound: Bound) -> Option<Instant> {
        match bound {
            Bound::Carrier => self.carrier,
            #[cfg(feature = "tokio")]
            Bound::Peek => self.peek.and_then(|peek| peek.0),
            Bound::First => self
                .first_at
                .unwrap_or(self.arrived)
                .checked_add(self.first),
            #[cfg(feature = "tokio")]
            Bound::Pairing => self.handshake_end(),
            Bound::Handshake => self.handshake_end(),
            Bound::Join => self.join,
        }
    }

    fn handshake_end(&self) -> Option<Instant> {
        self.exchange
            .unwrap_or(self.arrived)
            .checked_add(self.handshake?)
    }

    /// The limits in force; on a tie the first one counts.
    fn bounds(&self) -> &'static [Bound] {
        match self.phase {
            #[cfg(feature = "tokio")]
            Phase::Arrival if self.peek.is_some() => &[Bound::Peek, Bound::Carrier],
            Phase::Arrival | Phase::Handshake => &[Bound::Carrier],
            #[cfg(feature = "tokio")]
            Phase::Admission => &[Bound::Peek],
            Phase::First => &[Bound::First],
            Phase::Committing => &[],
            #[cfg(feature = "tokio")]
            Phase::Pairing => &[Bound::Pairing],
            Phase::Select => &[Bound::Handshake],
            Phase::Authenticated => &[Bound::Handshake, Bound::First],
            Phase::Join => &[Bound::Join],
        }
    }

    fn deadline(&self) -> Option<Instant> {
        self.bounds().iter().filter_map(|&b| self.at(b)).min()
    }

    fn enter(&mut self, phase: Phase) {
        self.phase = phase;
        // Once the setup ends, only the bounds of its close are in force.
        if self.close.is_none()
            && let Some(moved) = &self.moved
        {
            moved(self.deadline(), false);
        }
    }

    /// A step of the close began, which ends at `at`.
    fn closes(&self, at: Option<Instant>) {
        if let Some(moved) = &self.moved {
            moved(at, true);
        }
    }

    fn restart(&mut self, now: Instant) {
        self.exchange = Some(now);
        self.first_at = Some(now);
        self.enter(Phase::First);
    }
}

/// The one source of an inbound carrier's setup deadlines. The listener
/// limits are fixed on arrival; every step starts at one origin, and
/// everything that waits asks for the deadline in force.
#[derive(Clone)]
pub(crate) struct SetupClock(Arc<Mutex<Times>>);

impl std::fmt::Debug for SetupClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let t = self.lock();
        f.debug_struct("SetupClock")
            .field("phase", &t.phase)
            .field("deadline", &t.deadline())
            .finish()
    }
}

impl SetupClock {
    pub(crate) fn new(arrived: Instant, limits: &ListenerLimits) -> Self {
        Self(Arc::new(Mutex::new(Times {
            phase: Phase::Arrival,
            handshake: limits.handshake_timeout,
            first: limits.first_record_timeout,
            pending_join: limits.pending_join_timeout,
            arrived,
            carrier: limits
                .handshake_timeout
                .and_then(|t| arrived.checked_add(t)),
            #[cfg(feature = "tokio")]
            peek: None,
            exchange: None,
            first_at: None,
            join: None,
            close: None,
            linger: None,
            moved: None,
        })))
    }

    fn lock(&self) -> MutexGuard<'_, Times> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The deadline of the step in force.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.lock().deadline()
    }

    /// The limit of the step in force that has passed at `now`.
    pub(crate) fn expired(&self, now: Instant) -> Option<Bound> {
        let t = self.lock();
        t.bounds()
            .iter()
            .copied()
            .find(|&b| t.at(b).is_some_and(|at| now >= at))
    }

    /// Calls `moved` with the deadline in force at every step, and whether it
    /// is one of the close, for a driver whose blocked calls an alarm ends.
    #[cfg(any(feature = "blocking", test))]
    pub(crate) fn on_move(&self, moved: impl Fn(Option<Instant>, bool) + Send + 'static) {
        self.lock().moved = Some(Box::new(moved));
    }

    /// Arrival plus the handshake timeout.
    #[cfg(feature = "tokio")]
    pub(crate) fn carrier_deadline(&self) -> Option<Instant> {
        self.lock().carrier
    }

    /// The deadline of the session handshake.
    pub(crate) fn handshake_deadline(&self) -> Option<Instant> {
        self.lock().at(Bound::Handshake)
    }

    /// The carrier's own handshake completed at `now`.
    #[cfg(feature = "tokio")]
    pub(crate) fn outer_complete(&self, now: Instant) {
        let mut t = self.lock();
        if t.phase == Phase::Arrival {
            t.exchange = Some(now);
        }
    }

    /// The admission's deadline, its interval started at the first call.
    #[cfg(feature = "tokio")]
    pub(crate) fn admission(&self, now: Instant, timeout: Option<Duration>) -> Option<Instant> {
        let mut t = self.lock();
        let at = t
            .peek
            .get_or_insert_with(|| Until(timeout.and_then(|limit| now.checked_add(limit))))
            .0;
        if t.phase == Phase::Arrival {
            t.exchange.get_or_insert(now);
            t.enter(Phase::Admission);
        }
        at
    }

    /// The admission's deadline, once it started.
    #[cfg(feature = "tokio")]
    pub(crate) fn admission_deadline(&self) -> Option<Until> {
        self.lock().peek
    }

    /// The first record's interval starts at `now`, unless it runs already.
    pub(crate) fn begin_first(&self, now: Instant) {
        let mut t = self.lock();
        let next = match t.phase {
            Phase::Arrival => true,
            #[cfg(feature = "tokio")]
            Phase::Admission => true,
            _ => false,
        };
        if next {
            t.exchange.get_or_insert(now);
            t.first_at = Some(now);
            t.enter(Phase::First);
        }
    }

    /// The first record's deadline, once its interval started.
    #[cfg(feature = "tokio")]
    pub(crate) fn first_deadline(&self) -> Option<Until> {
        let t = self.lock();
        t.first_at.is_some().then(|| Until(t.at(Bound::First)))
    }

    /// A handshake ended at `now`: the session handshake and the first
    /// record start there.
    pub(crate) fn restart(&self, now: Instant) {
        self.lock().restart(now);
    }

    /// A transform runs a handshake on the carrier. A step that has expired
    /// already stays.
    pub(crate) fn begin_handshake(&self, now: Instant) {
        let mut t = self.lock();
        if t.deadline().is_none_or(|at| now < at) {
            t.enter(Phase::Handshake);
        }
    }

    /// The host's commit starts, unless the handshake has expired.
    pub(crate) fn begin_commit(&self, now: Instant) -> bool {
        let mut t = self.lock();
        let in_time = t.deadline().is_none_or(|at| now < at);
        if in_time {
            t.enter(Phase::Committing);
        }
        in_time
    }

    /// Whether the host's commit runs, which no deadline of the setup bounds.
    pub(crate) fn committing(&self) -> bool {
        self.lock().phase == Phase::Committing
    }

    /// A split half waits for its partner from `now`.
    #[cfg(feature = "tokio")]
    pub(crate) fn await_partner(&self, now: Instant) {
        let mut t = self.lock();
        t.exchange = Some(now);
        t.enter(Phase::Pairing);
    }

    /// Two halves are one carrier at `now`: the earlier arrival bounds it.
    #[cfg(feature = "tokio")]
    pub(crate) fn pair(&self, other: &Self, now: Instant) {
        let carrier = other.lock().carrier;
        let mut t = self.lock();
        t.carrier = t.carrier.into_iter().chain(carrier).min();
        t.restart(now);
    }

    /// The carrier starts a new session.
    pub(crate) fn identify(&self) {
        self.lock().enter(Phase::Select);
    }

    /// An authenticated new session's first record is read.
    pub(crate) fn await_first(&self) {
        self.lock().enter(Phase::Authenticated);
    }

    /// The first record is a Join. Locator lookup selects the applicable
    /// Join timeout before the driver can block on I/O again.
    pub(crate) fn await_locator(&self) {
        self.lock().enter(Phase::Join);
    }

    /// A Join looks its session up at `now`: `published` is the join timeout
    /// of the session it found, `None` while its Locator is only pending.
    pub(crate) fn begin_join(&self, now: Instant, published: Option<Duration>) -> Option<Instant> {
        let mut t = self.lock();
        t.join = now.checked_add(published.unwrap_or(t.pending_join));
        t.enter(Phase::Join);
        t.join
    }

    /// The setup ends at `now`: the end of everything it still writes, fixed
    /// by the first call.
    pub(crate) fn close_deadline(&self, now: Instant) -> Option<Instant> {
        let most = crate::proto::session::CLOSE_HANDOFF_LIMIT;
        let mut t = self.lock();
        let limit = t.handshake.map_or(most, |t| t.min(most));
        if t.close.is_none() {
            t.close = now.checked_add(limit);
            t.closes(t.close);
        }
        t.close
    }

    /// The close is out at `now`: the end of the reads behind it, fixed by the
    /// first call.
    pub(crate) fn linger_deadline(&self, now: Instant) -> Option<Instant> {
        let limit = crate::proto::session::linger_after(crate::proto::session::INITIAL_RTT);
        let mut t = self.lock();
        if t.linger.is_none() {
            t.linger = now.checked_add(limit);
            t.closes(t.linger);
        }
        t.linger
    }
}

/// The close a peer that holds this endpoint's parameters is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Close {
    Transport(TransportErrorCode, bytes::Bytes),
    /// The host refused the peer with its own code and reason.
    Application(VarInt, Vec<u8>),
}

impl Close {
    pub(crate) const NO_ERROR: Self =
        Self::Transport(TransportErrorCode::NO_ERROR, bytes::Bytes::new());
    pub(crate) const REFUSED: Self =
        Self::Transport(TransportErrorCode::CONNECTION_REFUSED, bytes::Bytes::new());
    pub(crate) const INTERNAL: Self =
        Self::Transport(TransportErrorCode::INTERNAL_ERROR, bytes::Bytes::new());
    pub(crate) const PROTOCOL: Self =
        Self::Transport(TransportErrorCode::PROTOCOL_VIOLATION, bytes::Bytes::new());

    /// What `refusal` tells the peer.
    fn of(refusal: &RefusalError) -> Self {
        match refusal {
            RefusalError::Application { code, reason } => {
                Self::Application(*code, reason.clone().into_bytes())
            }
            RefusalError::Refused(_) => Self::REFUSED,
            RefusalError::Failed(_) => Self::INTERNAL,
        }
    }
}

/// The one decision that ends a carrier's setup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ending {
    /// The session took its place in the accept queue.
    Published,
    /// A Join or a lane took the carrier and counts its own result.
    HandedOff,
    /// Nothing more is written.
    Silent(HandleError),
    /// The peer is owed this endpoint's parameters, then the close.
    Refused(Close, HandleError),
    /// The close, behind parameters that were written; silent without any.
    Closed(Close, HandleError),
}

impl Ending {
    /// The setup outlasted `bound`.
    pub(crate) fn lapsed(bound: Bound) -> Self {
        match bound {
            Bound::First => Self::Closed(Close::NO_ERROR, HandleError::TimedOut),
            _ => Self::Silent(HandleError::TimedOut),
        }
    }

    /// The listener closed or the carrier's caller gave up.
    pub(crate) const fn stopped() -> Self {
        Self::Closed(Close::NO_ERROR, HandleError::Refused)
    }

    /// The new session was not accepted.
    pub(crate) const fn rejected() -> Self {
        Self::Closed(Close::REFUSED, HandleError::Rejected)
    }

    /// The host refused the new session. Its own code and reason reach the
    /// peer in any case; any other refusal only follows parameters.
    pub(crate) fn host_refused(refusal: RefusalError) -> Self {
        let close = Close::of(&refusal);
        let told = matches!(refusal, RefusalError::Application { .. });
        let why = HandleError::HostRefused(Box::new(refusal));
        if told {
            Self::Refused(close, why)
        } else {
            Self::Closed(close, why)
        }
    }

    /// Whether a close may be written.
    pub(crate) const fn closes(&self) -> bool {
        matches!(self, Self::Refused(..) | Self::Closed(..))
    }

    /// The host's own code failed, as `why` says.
    pub(crate) fn host_failed(why: &str) -> Self {
        Self::host_refused(RefusalError::failed(why))
    }

    /// What the listener reports and counts.
    pub(crate) fn result(&self) -> Result<(), HandleError> {
        match self {
            Self::Published | Self::HandedOff => Ok(()),
            Self::Silent(e) | Self::Refused(_, e) | Self::Closed(_, e) => Err(e.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    fn clock(handshake: Option<Duration>) -> (SetupClock, Instant) {
        let now = Instant::now();
        let limits = ListenerLimits {
            handshake_timeout: handshake,
            first_record_timeout: 2 * S,
            pending_join_timeout: 7 * S,
            ..ListenerLimits::default()
        };
        (SetupClock::new(now, &limits), now)
    }

    #[test]
    fn each_step_has_its_own_origin() {
        let (c, t) = clock(Some(10 * S));
        assert_eq!(c.deadline(), Some(t + 10 * S));
        c.begin_first(t + S);
        assert_eq!(c.deadline(), Some(t + 3 * S));
        c.begin_first(t + 2 * S);
        assert_eq!(c.deadline(), Some(t + 3 * S));
        // A handshake inside the carrier outlasts the first-record bound.
        c.begin_handshake(t + 2 * S);
        assert_eq!(c.deadline(), Some(t + 10 * S));
        assert!(c.begin_commit(t + 9 * S));
        assert_eq!(c.deadline(), None);
        assert_eq!(c.expired(t + 90 * S), None);
        c.restart(t + 20 * S);
        assert_eq!(c.deadline(), Some(t + 22 * S));
        c.await_first();
        assert_eq!(c.expired(t + 22 * S), Some(Bound::First));
        c.identify();
        assert_eq!(c.deadline(), Some(t + 30 * S));
        c.begin_join(t + 21 * S, None);
        assert_eq!(c.deadline(), Some(t + 28 * S));
        c.begin_join(t + 21 * S, Some(S));
        assert_eq!(c.deadline(), Some(t + 22 * S));
    }

    #[test]
    fn the_session_handshake_wins_a_tie() {
        let (c, t) = clock(Some(2 * S));
        c.restart(t);
        c.await_first();
        assert_eq!(c.expired(t + 2 * S), Some(Bound::Handshake));
        assert_eq!(
            Ending::lapsed(Bound::Handshake),
            Ending::Silent(HandleError::TimedOut)
        );
    }

    #[test]
    fn an_expired_step_starts_no_other() {
        let (c, t) = clock(Some(10 * S));
        c.begin_first(t);
        c.begin_handshake(t + 2 * S);
        assert_eq!(c.deadline(), Some(t + 2 * S));
        assert!(!c.begin_commit(t + 2 * S));
    }

    #[test]
    fn the_writes_of_a_close_and_the_reads_behind_it_are_bounded_once_each() {
        let (c, t) = clock(Some(10 * S));
        let moves = Arc::new(Mutex::new(Vec::new()));
        let told = moves.clone();
        c.on_move(move |at, closing| told.lock().unwrap().push((at.unwrap(), closing)));
        assert_eq!(c.close_deadline(t + S), Some(t + 2 * S));
        assert_eq!(c.close_deadline(t + 2 * S), Some(t + 2 * S));
        let written = t + 2 * S;
        let linger = written + Duration::from_millis(999);
        assert_eq!(c.linger_deadline(written), Some(linger));
        assert_eq!(c.linger_deadline(written + S), Some(linger));
        assert_eq!(c.close_deadline(written + S), Some(t + 2 * S));
        c.begin_first(written);
        assert_eq!(*moves.lock().unwrap(), [(t + 2 * S, true), (linger, true)]);
    }

    #[test]
    fn no_handshake_timeout_leaves_the_first_record_bounded() {
        let (c, t) = clock(None);
        assert_eq!(c.deadline(), None);
        c.restart(t);
        assert_eq!(c.deadline(), Some(t + 2 * S));
        c.identify();
        assert_eq!(c.deadline(), None);
    }
}
