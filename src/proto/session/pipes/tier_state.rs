//! An attachment's tier settings: the local settings of its outbound
//! direction, the request for the peer's, the peer's request, and the
//! `PIPE_STATUS` frames owed.

use std::collections::VecDeque;
use std::time::Duration;

use crate::proto::session::SettingSource;

/// The Status of a request for the peer's outbound direction: the values of
/// `PIPE_STATUS` and of the join pipe item, held included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestStatus {
    Available,
    Standby,
    Held,
}

impl From<crate::proto::frame::PipeStatusValue> for RequestStatus {
    fn from(v: crate::proto::frame::PipeStatusValue) -> Self {
        match v {
            crate::proto::frame::PipeStatusValue::Available => Self::Available,
            crate::proto::frame::PipeStatusValue::Standby => Self::Standby,
        }
    }
}
use crate::proto::session::{Cap, Inherit};

/// A probation setting: the session's, or the pipe's own (`None`: off).
pub(crate) type Probation = Inherit<Option<Cap<Duration>>>;

/// An attachment's tier settings.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent flags of the request state: standby, takeover and the two holds"
)]
pub(crate) struct TierState {
    /// Local settings of the outbound direction; `None` follows the peer's
    /// request, else the default.
    send_priority: Option<u64>,
    send_standby: Option<bool>,
    /// The request for the peer's outbound direction.
    receive_priority: u64,
    receive_standby: bool,
    /// A standby takeover is announced: the request says "available" until
    /// a non-standby pipe is usable again.
    takeover: bool,
    /// The peer's latest request (standby, priority) and its sequence.
    peer: Option<(bool, u64)>,
    peer_seq: u64,
    /// The last `PIPE_STATUS` sequence number assigned, and the requests
    /// owed: each change is one frame with the next number, and a lost
    /// frame is sent again only if it is the latest.
    seq: u64,
    owed: VecDeque<(u64, RequestStatus, u64)>,
    /// The local host holds the attachment.
    hold_local: bool,
    /// The peer's latest request holds it.
    hold_peer: bool,
    /// The outbound direction's weight (local).
    weight: u64,
    /// The base of the outbound direction's probation; `None` for the
    /// session default.
    probation: Probation,
}

/// A pipe's tier settings: own send tier and standby, requested receive
/// tier and standby, weight and probation base.
pub(crate) type TierSettings = (Option<u64>, Option<bool>, u64, bool, u64, Probation);

impl Default for TierState {
    fn default() -> Self {
        Self::new()
    }
}

impl TierState {
    /// Unsent requests kept: a newer request supersedes older ones, so
    /// the oldest are dropped first (each frame states the whole request).
    const OWED: usize = 8;

    pub(super) const fn new() -> Self {
        Self {
            send_priority: None,
            send_standby: None,
            receive_priority: 0,
            receive_standby: false,
            takeover: false,
            peer: None,
            peer_seq: 0,
            seq: 0,
            owed: VecDeque::new(),
            hold_local: false,
            hold_peer: false,
            weight: 1,
            probation: Inherit::Session,
        }
    }

    /// Heap bytes held.
    pub(super) fn heap_bytes(&self) -> usize {
        self.owed.capacity() * size_of::<(u64, RequestStatus, u64)>()
    }

    // ---- reading -------------------------------------------------------------------

    /// The effective priority of the outbound direction and its source.
    #[inline]
    pub(crate) fn send_priority(&self) -> (u64, SettingSource) {
        match (self.send_priority, self.peer) {
            (Some(p), _) => (p, SettingSource::Local),
            (None, Some((_, p))) => (p, SettingSource::Peer),
            (None, None) => (0, SettingSource::Default),
        }
    }

    /// The effective standby flag of the outbound direction and its
    /// source.
    #[inline]
    pub(crate) fn standby(&self) -> (bool, SettingSource) {
        match (self.send_standby, self.peer) {
            (Some(s), _) => (s, SettingSource::Local),
            (None, Some((s, _))) => (s, SettingSource::Peer),
            (None, None) => (false, SettingSource::Default),
        }
    }

    /// The priority requested for the peer's outbound direction.
    #[inline]
    pub(crate) fn receive_priority(&self) -> u64 {
        self.receive_priority
    }

    /// Whether the peer is asked to use its outbound direction only on
    /// failover (the configured request, whatever a takeover announces).
    #[inline]
    pub(crate) fn receive_standby(&self) -> bool {
        self.receive_standby
    }

    /// A standby takeover is announced.
    #[inline]
    pub(crate) fn takeover(&self) -> bool {
        self.takeover
    }

    /// The peer's latest request: standby and priority.
    pub(crate) fn peer_request(&self) -> Option<(bool, u64)> {
        self.peer
    }

    /// The last `PIPE_STATUS` sequence number assigned.
    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }

    /// The local settings: send priority and standby (`None`: follow the
    /// peer), the receive request, weight and probation base.
    pub(crate) fn settings(&self) -> TierSettings {
        (
            self.send_priority,
            self.send_standby,
            self.receive_priority,
            self.receive_standby,
            self.weight,
            self.probation,
        )
    }

    /// The outbound direction's weight.
    #[inline]
    pub(crate) fn weight(&self) -> u64 {
        self.weight
    }

    /// The outbound direction's probation base; `None` for the session
    /// default.
    #[inline]
    pub(crate) fn probation(&self) -> Probation {
        self.probation
    }

    /// The oldest `PIPE_STATUS` owed: sequence, status, priority.
    #[inline]
    pub(crate) fn owed(&self) -> Option<(u64, RequestStatus, u64)> {
        self.owed.front().copied()
    }

    /// A `PIPE_STATUS` is owed.
    #[inline]
    pub(crate) fn status_owed(&self) -> bool {
        !self.owed.is_empty()
    }

    // ---- changing -------------------------------------------------------------------

    /// The settings of a new attachment's options; the initial request
    /// travels in the Hello.
    pub(crate) fn configure(
        &mut self,
        send_priority: Option<u64>,
        send_standby: Option<bool>,
        receive_priority: u64,
        receive_standby: bool,
        weight: u64,
        probation: Probation,
    ) {
        self.send_priority = send_priority;
        self.send_standby = send_standby;
        self.receive_priority = receive_priority;
        self.receive_standby = receive_standby;
        self.weight = weight;
        self.probation = probation;
    }

    /// The local priority of the outbound direction; `None` follows the
    /// peer's request.
    pub(crate) fn set_send_priority(&mut self, priority: Option<u64>) {
        self.send_priority = priority;
    }

    /// The local standby flag of the outbound direction; `None` follows
    /// the peer's request.
    pub(crate) fn set_send_standby(&mut self, standby: Option<bool>) {
        self.send_standby = standby;
    }

    /// The request for the peer's outbound direction: its standby flag
    /// and priority, each when given.
    pub(crate) fn set_receive(&mut self, standby: Option<bool>, priority: Option<u64>) {
        if let Some(s) = standby {
            self.receive_standby = s;
        }
        if let Some(p) = priority {
            self.receive_priority = p;
        }
    }

    pub(crate) fn set_weight(&mut self, weight: u64) {
        self.weight = weight;
    }

    pub(crate) fn set_probation(&mut self, probation: Probation) {
        self.probation = probation;
    }

    /// Whether the attachment is held, in both directions: either end
    /// holds it.
    #[inline]
    pub(crate) fn held(&self) -> bool {
        self.hold_local || self.hold_peer
    }

    /// Who holds the attachment: the local host, the peer.
    #[inline]
    pub(crate) fn hold_sources(&self) -> (bool, bool) {
        (self.hold_local, self.hold_peer)
    }

    /// Sets or clears the local hold; `false` when it is unchanged.
    pub(crate) fn set_hold_local(&mut self, hold: bool) -> bool {
        let changed = self.hold_local != hold;
        self.hold_local = hold;
        changed
    }

    /// The joiner's initial request for our outbound direction, carried
    /// by its Hello with sequence number 0: Status 2 holds the attachment
    /// and leaves the underlying request at its default.
    pub(crate) fn join_request(&mut self, status: RequestStatus, priority: u64) {
        match status {
            RequestStatus::Held => self.hold_peer = true,
            s => self.peer = Some((s == RequestStatus::Standby, priority)),
        }
    }

    /// Whether a `PIPE_STATUS` with sequence number `seq` is newer than the
    /// last one taken.
    pub(crate) fn newer(&self, seq: u64) -> bool {
        seq > self.peer_seq
    }

    /// The peer's `PIPE_STATUS` request with sequence number `seq`:
    /// Status 2 holds the attachment and keeps the underlying request
    /// (its Priority is ignored); Status 0 or 1 releases the peer's hold
    /// and states the request.
    pub(crate) fn peer_status(&mut self, seq: u64, status: RequestStatus, priority: u64) {
        self.peer_seq = seq;
        if status == RequestStatus::Held {
            self.hold_peer = true;
        } else {
            self.hold_peer = false;
            self.peer = Some((status == RequestStatus::Standby, priority));
        }
    }

    /// Announces or ends a standby takeover.
    pub(crate) fn set_takeover(&mut self, takeover: bool) {
        self.takeover = takeover;
    }

    /// The Status the request carries now: held while the local host
    /// holds the attachment, else the configured standby flag, except
    /// during a takeover.
    pub(crate) fn requested_status(&self) -> RequestStatus {
        if self.hold_local {
            RequestStatus::Held
        } else if self.receive_standby && !self.takeover {
            RequestStatus::Standby
        } else {
            RequestStatus::Available
        }
    }

    /// The current request as a new `PIPE_STATUS` with the next sequence
    /// number.
    pub(crate) fn request(&mut self) {
        self.seq += 1;
        if self.owed.len() >= Self::OWED {
            self.owed.pop_front();
        }
        self.owed
            .push_back((self.seq, self.requested_status(), self.receive_priority));
    }

    /// The latest request again, after its frame was lost.
    pub(crate) fn request_again(&mut self, seq: u64) {
        if seq == self.seq && !self.owed.iter().any(|e| e.0 == seq) {
            self.owed
                .push_back((seq, self.requested_status(), self.receive_priority));
        }
    }

    pub(crate) fn cancel_repeat(&mut self, seq: u64) {
        self.owed.retain(|e| e.0 != seq);
    }

    /// Only the latest request owed stays (a join was confirmed).
    pub(super) fn keep_latest_request(&mut self) {
        while self.owed.len() > 1 {
            self.owed.pop_front();
        }
    }

    /// The oldest `PIPE_STATUS` owed was written.
    pub(crate) fn status_written(&mut self) {
        self.owed.pop_front();
    }
}
