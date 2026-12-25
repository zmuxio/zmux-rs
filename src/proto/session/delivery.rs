//! Delivery windows: the evidence of how fast a pipe's peer takes what the
//! pipe sends, read from the advances of the pipe's cumulative
//! acknowledgement point.
//!
//! A window opens at one advance of the point and closes at a later one,
//! after a whole round trip of the rate estimator's count and at least
//! `F`, the peer's maximum ACK delay, or at the first advance past 1 s
//! when the round trip is longer. No time bounds a window: where the
//! position advances more rarely, the next advance closes it. The closing
//! advance opens the next window, so consecutive windows share their
//! boundary. An idle pipe, a change of the session's attachments or of
//! the pipe's send direction, a pipe that is not ACTIVE, a batch the
//! sample state could not keep apart and a withdrawal discard the open
//! window: a window never spans a gap or a stall.
//! A session with a single pipe has no stall state, so a pause of its
//! carrier stays within the window and lowers its rate.

use std::time::{Duration, Instant};

use super::estimator::AckSample;
use super::{AckDelivery, DeliveryLoad, SessionCore};
use crate::util::{f64_of, u64_sat};

/// When a window closes without waiting for a whole round trip, and the
/// longest span a report merges from several windows. It bounds no window:
/// a window that closes later is reported whole.
pub(crate) const WINDOW_TARGET: Duration = Duration::from_secs(1);

/// What keeps the bytes of a batch from proving a backlog: an
/// application-limited moment or a block by peer credit still in flight
/// when it was sent, or stream data whose share of the pipe is not proven.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Limits(u8);

impl Limits {
    pub(crate) const NONE: Self = Self(0);
    pub(crate) const BUBBLE: Self = Self(1);
    pub(crate) const RESTRICTED: Self = Self(2);
    pub(crate) const CREDIT: Self = Self(4);

    pub(crate) const fn has(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    pub(crate) const fn is_none(self) -> bool {
        self.0 == 0
    }
}

impl std::ops::BitOr for Limits {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl std::ops::BitOrAssign for Limits {
    fn bitor_assign(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

/// What the session knows of a batch when it hands it to the carrier,
/// besides the pipe's own state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Marks {
    /// The batch carries stream data.
    pub(crate) stream: bool,
    /// Its stream data does not prove the pipe's share: a direction that
    /// may move, a scheduling quota or a custom policy placed it. Redundant
    /// copies are neither stream data nor a restriction.
    pub(crate) restricted: bool,
    /// The batch carries what the limiter paces: stream data, copies
    /// included, or datagrams.
    pub(crate) paced: bool,
}

/// What an advance of the acknowledged position reached: the limits and
/// stream data of every batch it covers, a partly covered one included.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Reached {
    pub(crate) limits: Limits,
    pub(crate) carried: bool,
    /// A coarse record of batches, which hides what the window covers.
    pub(crate) coarse: bool,
}

/// An advance examined for the window of its pipe.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Advance {
    /// When the acknowledgement arrived.
    pub(crate) now: Instant,
    /// The peer's receipt of the acknowledged bytes: the arrival less the
    /// ACK Delay.
    pub(crate) receipt: Instant,
    /// The receipt on the peer's own clock in microseconds, when the
    /// acknowledgement carries ACK Time.
    pub(crate) peer: Option<u64>,
    /// The cumulative acknowledged position.
    pub(crate) cum: u64,
    /// The rate estimator's round count.
    pub(crate) round: u64,
    /// The advance ended a round trip of the rate estimator.
    pub(crate) round_end: bool,
    /// `F`.
    pub(crate) floor: Duration,
    /// The session's topology and the pipe's send direction generation.
    pub(crate) topology: u64,
    pub(crate) generation: u64,
}

/// A window an advance closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Closed {
    pub(crate) start: Instant,
    pub(crate) end: Instant,
    pub(crate) interval: Duration,
    pub(crate) bytes: u64,
    pub(crate) limits: Limits,
    pub(crate) carried: bool,
    /// It starts where the previous window of the pipe ended.
    pub(crate) chained: bool,
}

#[derive(Debug, Clone, Copy)]
struct Open {
    /// Receipt of the opening advance, on the local clock.
    start: Instant,
    /// Arrival of the opening advance.
    opened: Instant,
    /// Receipt of the opening advance on the peer's clock, when timed.
    peer: Option<u64>,
    /// The cumulative point at the opening advance.
    cum: u64,
    /// The round count the window must pass: the round of a window opened
    /// at a round end and the next one otherwise, so that a whole round
    /// trip lies within it.
    round: u64,
    topology: u64,
    generation: u64,
    chained: bool,
}

/// The delivery window of one outbound pipe.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Window {
    /// The first advance at or after it is examined, as is every advance
    /// that ends a round trip. `None` while no window is open.
    due: Option<Instant>,
    open: Option<Open>,
    /// The limits of the batches acknowledged since the opening advance.
    limits: Limits,
    /// One of them carried stream data.
    carried: bool,
}

impl Window {
    pub(crate) fn discard(&mut self) {
        *self = Self::default();
    }

    #[cfg(test)]
    pub(crate) fn is_open(&self) -> bool {
        self.open.is_some()
    }

    #[cfg(test)]
    pub(crate) fn limits(&self) -> Limits {
        self.limits
    }

    /// Takes what an advance reached into the window; a coarse record
    /// discards it.
    pub(crate) fn reach(&mut self, reached: Reached) {
        if reached.coarse {
            self.discard();
        } else {
            self.limits |= reached.limits;
            self.carried |= reached.carried;
        }
    }

    /// Whether the advance is examined at `now` when it ends no round trip.
    pub(crate) fn due(&self, now: Instant) -> bool {
        self.due.is_none_or(|due| now >= due)
    }

    /// Examines an advance: it opens a window, closes the open one, or
    /// discards it and opens a new one.
    pub(crate) fn advance(&mut self, a: &Advance) -> Option<Closed> {
        // The floor keeps a window clear of the peer's acknowledgement
        // batching.
        let Some(open) = self.open else {
            self.reopen(a, false);
            return None;
        };
        // The duration is measured on the peer's clock when both advances
        // carry it; the local receipt times only place the window, so
        // consecutive windows stay contiguous on the local clock.
        let mut d = a.receipt.saturating_duration_since(open.start);
        if let (Some(now), Some(then)) = (a.peer, open.peer)
            && now > then
        {
            d = Duration::from_micros(now - then);
        }
        if open.topology != a.topology || open.generation != a.generation {
            self.reopen(a, false);
            return None;
        }
        let whole_round = a.round > open.round;
        if d >= a.floor.max(Duration::from_micros(1)) && (whole_round || d >= WINDOW_TARGET) {
            let closed = Closed {
                start: open.start,
                end: a.receipt,
                interval: d,
                bytes: a.cum - open.cum,
                limits: self.limits,
                carried: self.carried,
                chained: open.chained,
            };
            self.reopen(a, true);
            return Some(closed);
        }
        self.due = Some(if whole_round {
            a.now + a.floor.saturating_sub(d)
        } else {
            open.opened + WINDOW_TARGET.max(a.floor)
        });
        None
    }

    fn reopen(&mut self, a: &Advance, chained: bool) {
        *self = Self {
            due: Some(a.now + WINDOW_TARGET),
            open: Some(Open {
                start: a.receipt,
                opened: a.now,
                peer: a.peer,
                cum: a.cum,
                round: if a.round_end { a.round } else { a.round + 1 },
                topology: a.topology,
                generation: a.generation,
                chained,
            }),
            limits: Limits::NONE,
            carried: false,
        };
    }
}

/// A pipe's latest delivery sample as the pipe keeps it: what follows from
/// the rest is left out.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Latest {
    start: Instant,
    end: Instant,
    interval: Duration,
    delivered: u64,
    load: DeliveryLoad,
}

impl Latest {
    /// The sample of a closed window.
    pub(crate) fn new(closed: &Closed, load: DeliveryLoad) -> Self {
        Self {
            start: closed.start,
            end: closed.end,
            interval: closed.interval,
            delivered: closed.bytes,
            load,
        }
    }

    pub(crate) fn sample(self) -> AckDelivery {
        AckDelivery {
            start: self.start,
            end: self.end,
            interval: self.interval,
            delivered: self.delivered,
            bytes_per_second: u64_sat(f64_of(self.delivered) / self.interval.as_secs_f64()),
            load: self.load,
            valid_for: super::estimator::RATE_WINDOW,
        }
    }
}

/// The positions of a pipe's last write opportunity the application ended
/// and of the last that peer credit ended, each until the acknowledged
/// position passes it. The later of the two is the pipe's last
/// application-limited moment.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Bubbles {
    latest: u64,
    /// Of the other kind than the latest.
    earlier: u64,
    /// The latest is in flight, and whether credit ended it.
    credit: Option<bool>,
    /// The earlier one is in flight too.
    both: bool,
}

impl Bubbles {
    /// A write opportunity ended at `sent`.
    pub(crate) fn end(&mut self, sent: u64, credit: bool) {
        if self.credit == Some(!credit) {
            self.earlier = self.latest;
            self.both = true;
        }
        self.latest = sent;
        self.credit = Some(credit);
    }

    /// The acknowledged position reached `pos`.
    pub(crate) fn acked(&mut self, pos: u64) {
        if pos >= self.latest {
            *self = Self {
                latest: self.latest,
                ..Self::default()
            };
        } else if pos >= self.earlier {
            self.both = false;
        }
    }

    /// Whether what is sent while `acked` is acknowledged is application
    /// limited: that has not passed the last moment. Bytes sent just when it
    /// is reached follow an idle time, which their sample spans. A new pipe
    /// starts with a moment at position 0.
    pub(crate) fn hold(&self, acked: u64) -> bool {
        acked <= self.latest
    }

    /// The limits of a batch sent now.
    pub(crate) fn limits(&self) -> Limits {
        match self.credit {
            None => Limits::NONE,
            Some(_) if self.both => Limits::BUBBLE | Limits::CREDIT,
            Some(true) => Limits::CREDIT,
            Some(false) => Limits::BUBBLE,
        }
    }
}

impl SessionCore {
    /// The session's topology: it moves with every change of the pipes
    /// (state, hold, attachment), which a window must not span.
    fn delivery_topology(&self) -> u64 {
        self.mp.as_deref().map_or(0, |mp| mp.topology)
    }

    /// Examines an advance of pipe `id`'s acknowledged position for its
    /// delivery window, after the estimators took the sample. Only the
    /// advances that end a round trip of the rate estimator and the first
    /// one after the window's due time are examined; the others have
    /// already moved the position the window reads.
    pub(super) fn delivery_advance(&mut self, id: u64, sample: &AckSample, now: Instant) {
        let multipath = self.mp.is_some();
        if !multipath && !self.features.peer_quality {
            return;
        }
        let Some(out) = self.out_ref(id) else { return };
        if !(sample.round_end || out.est().window_due(now)) {
            return;
        }
        if multipath && out.public_state() != crate::OutboundState::Active {
            // One open when the pipe turned suspect spans the stall, and the
            // advance that recovers the pipe is examined before the recovery.
            self.out_mut(id).expect("present").discard_window();
            return;
        }
        let (topology, generation) = (self.delivery_topology(), self.send_generation(id));
        let out = self.out_mut(id).expect("present");
        let advance = Advance {
            now,
            receipt: now.checked_sub(sample.held).unwrap_or(now),
            peer: sample.peer,
            cum: out.acked(),
            round: out.est().round,
            round_end: sample.round_end,
            floor: sample.peer_mad,
            topology,
            generation,
        };
        if let Some(closed) = out.window_mut().advance(&advance) {
            self.publish_delivery(id, closed, now);
        }
    }

    /// Publishes a closed window: the pipe's latest delivery, the peer
    /// report and the capacity observer.
    pub(super) fn publish_delivery(&mut self, id: u64, closed: Closed, now: Instant) {
        let load = self.delivery_load(id, closed.limits, closed.carried);
        let latest = Latest::new(&closed, load);
        let sample = latest.sample();
        self.out_mut(id).expect("present").delivered(latest);
        if self.features.peer_quality {
            self.observe_delivery(id, sample, closed.chained);
        }
        if self.mp.is_some() {
            self.publish_capacity(id, now);
        }
    }

    /// Publishes a delivery window of pipe `id` from `start` to `now` as an
    /// advance would when it closes it, with no batch limits and no stream
    /// data: its load is what the session's credit and local limits make it.
    /// Only for fixtures that script windows no real advance spans.
    #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
    pub(crate) fn fixture_ack_delivery(
        &mut self,
        id: super::PipeId,
        start: Instant,
        delivered: u64,
        now: Instant,
    ) {
        self.tick(now);
        let interval = now.saturating_duration_since(start);
        if interval.is_zero() || self.out_ref(id.0).is_none() {
            return;
        }
        let closed = Closed {
            start,
            end: now,
            interval,
            bytes: delivered,
            limits: Limits::NONE,
            carried: false,
            chained: false,
        };
        self.publish_delivery(id.0, closed, now);
        self.views_changed();
    }

    /// The load of a closing window: peer credit and local limits blocking
    /// at its end, else Backlogged when it acknowledges stream data and no
    /// batch it acknowledges was limited, `CreditLimited` when one was sent
    /// behind a credit block, and `ApplicationLimited` when one was sent in a
    /// bubble and nothing waits now.
    fn delivery_load(&self, id: u64, limits: Limits, carried: bool) -> DeliveryLoad {
        let local = self.shape_instance(id).is_some()
            || self
                .out_ref(id)
                .is_some_and(|out| out.est().rate_lo().is_some() || self.paced(out));
        if self.conn_credit_holds() {
            DeliveryLoad::CreditLimited
        } else if local {
            DeliveryLoad::LocallyLimited
        } else if limits.is_none() && carried {
            DeliveryLoad::Backlogged
        } else if limits.has(Limits::CREDIT) {
            DeliveryLoad::CreditLimited
        } else if limits.has(Limits::BUBBLE) && self.streams.send_flow().buffered == 0 {
            DeliveryLoad::ApplicationLimited
        } else {
            DeliveryLoad::Unknown
        }
    }
}

#[cfg(test)]
mod tests;
