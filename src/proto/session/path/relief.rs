//! When a suspect pipe that still brings input is no longer needed.
//!
//! Input keeps a pipe that does not deliver, for it may be the only one that
//! brings any. With an alternative it goes once a *relief* completes that
//! began late enough: an ack-eliciting record arrives on another pipe, this
//! end acknowledges it, and the peer acknowledges that in turn. The peer then
//! knows that the other pipe delivers, and does not give that one up for the
//! suspect at the same time, however long the records of both ends take to
//! cross.

use std::time::Instant;

use crate::proto::frame::PipeAckEntry;
use crate::proto::session::pipes::{Attachment, InState, OutPipe, OutState};
use crate::proto::session::{Directions, SessionCore};

/// Exists while a suspect pipe can be let go.
#[derive(Debug)]
pub(crate) struct Relief {
    /// The earliest [`SessionCore::relieved_from`] of the suspects, as last
    /// reviewed. An acknowledgement on one can have moved it since.
    from: Instant,
    exchange: Option<Exchange>,
}

#[derive(Debug)]
struct Exchange {
    /// The pipe and lane that brought the record, and the position after it.
    by: (u64, u64, u64),
    at: Instant,
    answer: Answer,
}

/// The `PIPE_ACK` of the record that began the exchange.
#[derive(Debug)]
enum Answer {
    Owed,
    /// It is in the batch being written.
    Written,
    /// It went on this pipe and lane, which had sent this much with it.
    Sent(u64, u64, u64),
}

impl SessionCore {
    /// When input stops keeping the suspect pipe of `a`, which has an
    /// alternative: a relief that begins later fails it. `None` for any other
    /// pipe.
    fn relieved_from(&self, a: &Attachment) -> Option<Instant> {
        a.inp().filter(|p| p.state() == InState::Open)?;
        let o = a.out()?;
        let heard = o.awaits_relief()?;
        let (floor, setting) = o.held_detection();
        let cost = o.stall_cost(self.mp().peer_mad(), self.now);
        let dead = self.dead_limit(cost, floor, setting)?;
        heard.checked_add(dead.max(Self::fail_limit(cost, floor)))
    }

    /// Whether input on `a` shows that the session can do without the input
    /// of a suspect pipe.
    fn relieves(&self, a: &Attachment) -> bool {
        a.out().is_none_or(|o| o.state() == OutState::Active)
            && !a.held()
            && self.attachment_coverage(a).0.contains(Directions::RECEIVE)
    }

    fn takes_relief(a: &Attachment) -> bool {
        Self::available(a) && a.out().is_some_and(|o| o.state() == OutState::Active)
    }

    /// Ends an exchange whose pipes stopped serving, and finds when the next
    /// one may begin.
    pub(super) fn review_relief(&mut self) {
        let from = self.atts.iter().filter_map(|a| self.relieved_from(a)).min();
        let Some(from) = from else {
            if self.mp().relief.is_some() {
                self.mp_mut().relief = None;
            }
            return;
        };
        let exchange = self.mp_mut().relief.take().and_then(|r| r.exchange);
        let exchange = exchange.filter(|x| {
            self.att(x.by.0).is_some_and(|a| self.relieves(a))
                && match x.answer {
                    Answer::Sent(via, ..) => self.att(via).is_some_and(Self::takes_relief),
                    Answer::Owed | Answer::Written => true,
                }
        });
        self.mp_mut().relief = Some(Box::new(Relief { from, exchange }));
    }

    /// An ack-eliciting record arrived on lane `lane` of pipe `id`, which
    /// reached `position` with it.
    pub(super) fn start_relief(&mut self, id: u64, lane: u64, position: u64, now: Instant) {
        let waits = self.mp().relief.as_deref();
        if !waits.is_some_and(|r| r.exchange.is_none() && now > r.from)
            || !self.att(id).is_some_and(|a| self.relieves(a))
        {
            return;
        }
        if let Some(relief) = self.mp_mut().relief.as_deref_mut() {
            relief.exchange = Some(Exchange {
                by: (id, lane, position),
                at: now,
                answer: Answer::Owed,
            });
        }
    }

    /// `entries` went into the batch being written.
    pub(super) fn relief_written(&mut self, entries: &[PipeAckEntry]) {
        if let Some(x) = self.exchange_mut()
            && matches!(x.answer, Answer::Owed)
            && entries
                .iter()
                .any(|e| (e.pipe_id, e.lane) == (x.by.0, x.by.1) && e.position >= x.by.2)
        {
            x.answer = Answer::Written;
        }
    }

    /// A batch went on lane `lane` of pipe `id`. Behind the `PIPE_ACK` of the
    /// exchange a probe asks for the peer's acknowledgement.
    pub(super) fn relief_sent(&mut self, id: u64, lane: u64, now: Instant) {
        if !self
            .exchange_mut()
            .is_some_and(|x| matches!(x.answer, Answer::Written))
        {
            return;
        }
        let end = self
            .att(id)
            .filter(|a| Self::takes_relief(a))
            .and_then(Attachment::out)
            .map(|o| o.sent_on(lane));
        if let Some(x) = self.exchange_mut() {
            x.answer = end.map_or(Answer::Owed, |end| Answer::Sent(id, lane, end));
        }
        if end.is_some()
            && let Some(o) = self.out_mut(id)
        {
            o.want_ping(now);
        }
    }

    /// The peer acknowledged lane `lane` of pipe `id` up to `position`. With
    /// the `PIPE_ACK` of the exchange this fails the suspects that input no
    /// longer kept when it began, unless their alternative was interrupted or
    /// they delivered since.
    pub(super) fn relief_acked(&mut self, id: u64, lane: u64, position: u64, now: Instant) {
        let Some(x) = self.exchange_mut() else {
            return;
        };
        if !matches!(x.answer, Answer::Sent(via, on, end) if (via, on) == (id, lane) && position >= end)
        {
            return;
        }
        let (by, at) = (x.by.0, x.at);
        for i in 0..self.atts.len() {
            let a = self.atts.at(i);
            if a.id() != by
                && self.relieved_from(a).is_some_and(|from| from < at)
                && a.out()
                    .and_then(OutPipe::alternative)
                    .is_some_and(|since| since <= at)
                && let Some(o) = self.atts.at_mut(i).out_mut()
            {
                o.relieve(now);
            }
        }
        if let Some(relief) = self.mp_mut().relief.as_deref_mut() {
            relief.exchange = None;
        }
        self.review_relief();
    }

    #[cfg(test)]
    pub(super) fn relief_begun(&self) -> bool {
        let relief = self.mp().relief.as_deref();
        relief.is_some_and(|r| r.exchange.is_some())
    }

    fn exchange_mut(&mut self) -> Option<&mut Exchange> {
        self.mp
            .as_deref_mut()?
            .relief
            .as_deref_mut()?
            .exchange
            .as_mut()
    }
}
