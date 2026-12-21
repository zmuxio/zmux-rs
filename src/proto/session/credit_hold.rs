//! Which pipes the peer's stream credit holds back.
//!
//! A stream direction that holds data its own stream credit keeps back is
//! counted while it does: on the pipe an affinity binding names, else on the
//! session, which stands for every pipe. A write opportunity that ends with
//! such a count on its pipe is the peer's moment, not the application's;
//! session credit is read from the session's flow directly.

use super::stream::{SendPart, SendState};
use super::{Scheduler, SessionCore, State, StreamKey};

/// Where a stream's count is kept: nowhere, on the session, or on the pipe
/// its multipath state names.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Hold {
    #[default]
    None,
    Session,
    Pipe,
}

/// The place of a count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Session,
    Pipe(u64),
}

impl SendPart {
    fn credit_counted(&self) -> Option<Place> {
        match self.waits.credit {
            Hold::None => None,
            Hold::Session => Some(Place::Session),
            Hold::Pipe => Some(Place::Pipe(self.mp().credit_pipe)),
        }
    }

    fn set_credit_counted(&mut self, place: Option<Place>) {
        self.waits.credit = match place {
            None => Hold::None,
            Some(Place::Session) => Hold::Session,
            Some(Place::Pipe(id)) => {
                self.mp_mut().credit_pipe = id;
                Hold::Pipe
            }
        };
    }
}

impl SessionCore {
    /// Whether stream `key` holds unsent data that its own stream credit
    /// keeps back. The limit on the number of streams holds no data back: a
    /// stream without an identifier does not exist until it has one.
    fn awaits_credit(&self, key: StreamKey) -> bool {
        self.state != State::Closed
            && self.streams.send(key).is_some_and(|send| {
                !matches!(send.state, SendState::DataRecvd | SendState::ResetRecvd)
                    && send.cold().reset.is_none()
                    && send.credit_blocked()
            })
    }

    /// Where a count of `key` belongs now: the pipe an affinity binding
    /// names, else the session.
    fn credit_place(&self, key: StreamKey) -> Place {
        if self.mp.is_some()
            && matches!(self.policy_for(key), Scheduler::Affinity)
            && let Some(binding) = self.streams.send(key).and_then(|send| send.mp().bound)
        {
            return Place::Pipe(binding.move_to.unwrap_or(binding.pipe));
        }
        Place::Session
    }

    /// Follows every change of what `key` awaits: of its credit, its
    /// unsent bytes, its reset and its binding. Counting starts and ends
    /// here, and moves with the binding.
    pub(super) fn sync_credit(&mut self, key: StreamKey) {
        let want = self.awaits_credit(key).then(|| self.credit_place(key));
        let Some(send) = self.streams.send_mut(key) else {
            return;
        };
        let have = send.credit_counted();
        if want == have {
            return;
        }
        send.set_credit_counted(want);
        if let Some(place) = have {
            self.credit_count(place, false);
        }
        if let Some(place) = want {
            self.credit_count(place, true);
        }
    }

    /// Ends the count of a stream that is going away.
    pub(super) fn release_credit(&mut self, key: StreamKey) {
        let Some(send) = self.streams.send_mut(key) else {
            return;
        };
        let have = send.credit_counted();
        send.set_credit_counted(None);
        if let Some(place) = have {
            self.credit_count(place, false);
        }
    }

    fn credit_count(&mut self, place: Place, up: bool) {
        let count = match place {
            Place::Session => Some(&mut self.credit_held),
            // A pipe that is gone took its count with it.
            Place::Pipe(id) => self.out_mut(id).map(super::pipes::OutPipe::credit_held_mut),
        };
        if let Some(count) = count {
            *count = if up {
                count.saturating_add(1)
            } else {
                count.saturating_sub(1)
            };
        }
    }

    /// Whether the session's credit holds back data that may go on any
    /// pipe.
    pub(super) fn conn_credit_holds(&self) -> bool {
        let flow = self.streams.send_flow();
        flow.exhausted() && flow.buffered > 0
    }

    /// Whether the peer's credit holds back data that may go on pipe `id`:
    /// the session's, a stream's that may go on any pipe, or one bound to
    /// it.
    pub(super) fn credit_holds(&self, id: u64) -> bool {
        self.credit_held != 0
            || self.conn_credit_holds()
            || self.out_ref(id).is_some_and(|out| out.credit_held() != 0)
    }
}

#[cfg(test)]
mod tests;
