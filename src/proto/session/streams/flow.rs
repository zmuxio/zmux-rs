//! Credit of the stream layer: stream counts per type and session flow control.
//!
//! The types are read through [`Streams`] and changed only by it:
//! their fields are visible to the session for reading, and no mutable
//! reference to them leaves the stream layer.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::super::stream::{RecvState, StreamKey};
use super::super::tuner::LazyTuner;
use super::Streams;
use crate::proto::memory::Funds;

use super::super::tuner::regular_delta;

/// The regular-update and blocked-liveness rules: whether released credit `unsent`
/// (C - L > 0) must be sent now, given the window, the peer's remaining
/// credit and whether it reported BLOCKED at the current limit.
fn credit_due(unsent: u64, window: u64, remaining: u64, blocked_reported: bool) -> bool {
    let quarter = window / 4;
    // Regular update, sent as early as allowed: min(W/4,
    // max(W/16, 256 KiB)) released. Blocked liveness:
    // a blocked peer gets any credit at once; a nearly blocked one from a
    // minimum increment on.
    unsent >= regular_delta(window)
        || remaining == 0
        || blocked_reported
        || (remaining < quarter && unsent >= quarter.min(32 * 1024))
}

/// State of one stream type for streams this endpoint opens.
#[derive(Debug, Default)]
pub(in super::super) struct LocalDir {
    /// Identifiers allocated (next stream index).
    pub(in super::super) next_index: u64,
    /// Streams opened by the application, with or without an identifier.
    pub(in super::super) reserved: u64,
    /// The peer's `MAX_STREAMS`.
    pub(in super::super) peer_max: u64,
    /// `STREAMS_BLOCKED` limit already reported.
    pub(in super::super) blocked_reported: Option<u64>,
    /// `STREAMS_BLOCKED` to send.
    pub(in super::super) blocked_pending: bool,
    /// Whether an opener waits for credit.
    pub(in super::super) waiting: bool,
    /// `STREAMS_BLOCKED` was lost with a pipe and is still true.
    pub(in super::super) blocked_resend: bool,
    /// Minimum GOAWAY watermark received.
    pub(in super::super) goaway: Option<u64>,
}

impl LocalDir {
    /// Takes stream credit for a new stream: `false`, with the opener
    /// noted as waiting and `STREAMS_BLOCKED` owed, when an established
    /// session has none left.
    pub(super) fn reserve(&mut self, established: bool) -> bool {
        if established && self.reserved >= self.peer_max {
            self.waiting = true;
            self.report_blocked();
            return false;
        }
        self.reserved += 1;
        true
    }

    /// Owes `STREAMS_BLOCKED` at the current limit, unless it was reported.
    pub(super) fn report_blocked(&mut self) {
        if self.blocked_reported != Some(self.peer_max) {
            self.blocked_pending = true;
        }
    }

    /// `MAX_STREAMS` raised the limit to `max`; `false` when it did not.
    pub(super) fn raise(&mut self, max: u64) -> bool {
        if max <= self.peer_max {
            return false;
        }
        self.peer_max = max;
        self.blocked_pending = false;
        self.blocked_resend = false;
        true
    }

    /// `STREAMS_BLOCKED` was written at `limit`.
    pub(super) fn blocked_written(&mut self, limit: u64) {
        self.blocked_reported = Some(limit);
        self.blocked_pending = false;
    }

    /// `STREAMS_BLOCKED` is no longer owed.
    pub(super) fn blocked_settled(&mut self) {
        self.blocked_pending = false;
        self.blocked_resend = false;
    }

    /// `STREAMS_BLOCKED` was lost with a pipe: sent again while still true.
    pub(super) fn blocked_lost(&mut self) {
        if self.blocked_reported == Some(self.peer_max) && self.reserved >= self.peer_max {
            self.blocked_resend = true;
        }
    }

    /// A GOAWAY watermark: `true` when it lowered the minimum.
    pub(super) fn goaway(&mut self, watermark: u64) -> bool {
        if self.goaway.is_none_or(|c| watermark < c) {
            self.goaway = Some(watermark);
            return true;
        }
        false
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) enum RemoteStage {
    #[default]
    Active,
    WaitingForAccept,
    Funding,
}

/// State of one stream type for streams the peer opens.
#[derive(Debug, Default)]
pub(in super::super) struct RemoteDir {
    /// Streams opened so far (highest index + 1).
    pub(in super::super) opened: u64,
    /// Concurrent stream slots funded for this type.
    pub(in super::super) initial: u64,
    /// Desired concurrency, including credit still waiting for backing.
    pub(in super::super) target: u64,
    /// Small funded batch to keep when a managed direction drains.
    pub(in super::super) floor: u64,
    /// The limit written in `MAX_STREAMS` (or the initial one).
    pub(in super::super) limit_sent: u64,
    /// Streams discarded so far.
    pub(in super::super) discarded: u64,
    /// `MAX_STREAMS` to send.
    pub(in super::super) update_pending: bool,
    /// Streams ready for accept, in identifier order.
    pub(in super::super) accept: VecDeque<StreamKey>,
    /// Highest index offered to the application, plus one.
    pub(in super::super) offered: u64,
    /// Largest `STREAMS_BLOCKED` limit reported (NE-4).
    pub(in super::super) blocked_seen: Option<u64>,
    /// Lowest GOAWAY watermark sent.
    pub(in super::super) goaway_sent: Option<u64>,
    /// Unidirectional credit waits for the first accept before funding.
    pub(super) stage: RemoteStage,
    /// `MAX_STREAMS` was lost with a pipe: send the current limit again.
    pub(in super::super) resend: bool,
}

impl RemoteDir {
    /// A stream type whose initial limit is `limit`.
    pub(super) fn new(limit: u64) -> Self {
        Self {
            initial: limit,
            target: limit,
            floor: limit,
            limit_sent: limit,
            ..Self::default()
        }
    }

    pub(in super::super) fn staged(&self) -> bool {
        self.stage == RemoteStage::WaitingForAccept
    }

    pub(in super::super) fn activating(&self) -> bool {
        self.stage == RemoteStage::Funding
    }

    pub(in super::super) fn needs_batch(&self) -> bool {
        !self.staged()
            && !self.update_pending
            && self.goaway_sent.is_none()
            && self.initial < self.target
            && self.limit_sent < super::config::MAX_STREAM_CREDIT
            && (self.activating()
                || self.limit_sent.saturating_sub(self.opened) <= self.initial / 2)
    }

    /// The limit `MAX_STREAMS` would carry now: the initial one plus the
    /// streams discarded, within the encodable count.
    pub(in super::super) fn limit_due(&self, max_count: u64) -> u64 {
        (self.initial + self.discarded).min(max_count)
    }

    /// A stream at index `index` would open beyond a GOAWAY watermark
    /// sent.
    pub(super) fn above_goaway(&self, index: u64) -> bool {
        self.goaway_sent.is_some_and(|w| index >= w)
    }

    /// `MAX_STREAMS` was written with `value`: whether the peer was blocked
    /// at the previous limit (a bottleneck, copied in a multipath session).
    pub(super) fn update_written(&mut self, value: u64) -> bool {
        let bottleneck = self.blocked_seen == Some(self.limit_sent);
        self.limit_sent = value;
        bottleneck
    }

    /// `MAX_STREAMS` is no longer owed.
    pub(super) fn update_settled(&mut self) {
        self.update_pending = false;
        self.resend = false;
    }
}

/// Session-level receive flow control.
#[derive(Debug)]
pub(in super::super) struct RecvFlow {
    /// The `MAX_DATA` value last written (or the initial one): L.
    pub(in super::super) limit_sent: u64,
    /// The session window W (auto-tuned).
    pub(in super::super) window: u64,
    pub(in super::super) initial_window: u64,
    /// Sum over streams of max(received, final size).
    pub(in super::super) used: u64,
    /// Bytes consumed or known to be unable to occupy receive storage.
    settled: u64,
    /// Arrived and discarded offsets whose presence still bounds a missing
    /// interval after STOP. Their evidence retains the original promise.
    protected_history: u64,
    /// Credit released.
    pub(in super::super) released: u64,
    /// Unread bytes still awaiting replacement funding or cap room.
    pub(in super::super) held: u64,
    /// The buffer cap was reached; window growth stops until the buffered
    /// bytes fall below half of it.
    pub(in super::super) at_cap: bool,
    pub(in super::super) tuner: LazyTuner,
    pub(in super::super) update_pending: bool,
    /// Largest `DATA_BLOCKED` limit reported (NE-4).
    pub(in super::super) blocked_seen: Option<u64>,
    /// Unread bytes buffered in streams.
    pub(in super::super) buffered: u64,
    /// `MAX_DATA` was lost with a pipe: send the current limit again.
    pub(in super::super) resend: bool,
}

impl RecvFlow {
    /// The session receive window `window`, all of it advertised.
    pub(super) fn new(window: u64) -> Self {
        Self {
            limit_sent: window,
            window,
            initial_window: window,
            used: 0,
            settled: 0,
            protected_history: 0,
            released: 0,
            held: 0,
            at_cap: false,
            tuner: LazyTuner::default(),
            update_pending: false,
            blocked_seen: None,
            buffered: 0,
            resend: false,
        }
    }

    /// The credit `MAX_DATA` would carry now (C).
    #[inline]
    pub(in super::super) fn credit(&self) -> u64 {
        self.released + self.window
    }

    /// Positions that can still be resident at this limit, including bytes
    /// already buffered. Gaps consume no more than their original promise.
    pub(in super::super) fn unsettled(&self, limit: u64) -> u64 {
        limit.saturating_sub(self.settled) + self.protected_history
    }

    fn replace_protected_history(&mut self, previous: u64, current: u64) {
        self.protected_history = self.protected_history - previous + current;
    }

    pub(in super::super) fn has_protected_history(&self) -> bool {
        self.protected_history != 0
    }

    /// Advertised positions that may still require backing. Highest stream
    /// offsets include gaps, so the sum of those offsets cannot be used here.
    pub(in super::super) fn unbacked_credit(&self) -> u64 {
        self.unsettled(self.limit_sent)
            .saturating_sub(self.buffered)
    }

    /// Whether `increase` more bytes counted against the session stay
    /// within the advertised limit.
    #[inline]
    pub(in super::super) fn admits(&self, increase: u64) -> bool {
        self.used + increase <= self.limit_sent
    }

    /// Bytes received on streams, `cap` the session receive buffer cap.
    /// `buffered` bytes went into stream buffers; of the bytes whose credit
    /// was not handled before, `fresh_buffered` were buffered and
    /// `fresh_consumed` will never be.
    pub(super) fn received(
        &mut self,
        cap: u64,
        buffered: u64,
        fresh_buffered: u64,
        fresh_consumed: u64,
    ) {
        self.held += fresh_buffered;
        self.buffered += buffered;
        self.refresh_cap(cap);
        self.released += fresh_consumed;
        self.settled += fresh_consumed;
        self.check_credit();
    }

    /// `n` bytes left stream buffers; under memory `pressure` held credit
    /// is released only as it is consumed.
    pub(super) fn consumed(&mut self, cap: u64, n: u64, pressure: bool) {
        let funded = self.credit();
        self.buffered -= n;
        self.settled += n;
        let from_held = n.min(self.held);
        self.held -= from_held;
        self.released += from_held;
        if pressure && self.window > self.initial_window {
            self.window = self
                .initial_window
                .max(funded.saturating_sub(self.released));
        }
        self.refresh_cap(cap);
        self.check_credit();
    }

    fn refresh_cap(&mut self, cap: u64) {
        if self.buffered >= cap {
            self.at_cap = true;
        } else if self.buffered < cap.div_ceil(2) {
            self.at_cap = false;
        }
    }

    fn release_held(&mut self, funded: u64) {
        self.held -= funded;
        self.released += funded;
        self.check_credit();
    }

    /// Decides whether `MAX_DATA` is due.
    pub(super) fn check_credit(&mut self) {
        let c = self.credit();
        if c <= self.limit_sent {
            self.update_pending = false;
            return;
        }
        let remaining = self.limit_sent.saturating_sub(self.used);
        if credit_due(
            c - self.limit_sent,
            self.window,
            remaining,
            self.blocked_seen == Some(self.limit_sent),
        ) {
            self.update_pending = true;
        }
    }

    /// `MAX_DATA` was written with `value`: the credit loop's entry when it
    /// raised the limit, and whether the peer was (nearly) blocked at the
    /// previous limit (a bottleneck, copied in a multipath session).
    pub(super) fn update_written(
        &mut self,
        value: u64,
        now: Instant,
        domain: Option<&std::sync::Arc<crate::proto::memory::Ledger>>,
    ) -> bool {
        let remaining = self.limit_sent.saturating_sub(self.used);
        let bottleneck = remaining < self.window / 4 || self.blocked_seen == Some(self.limit_sent);
        let old = self.limit_sent;
        self.limit_sent = value;
        if value > old {
            self.tuner.window(self.window, old, now);
            self.tuner
                .sent(old, self.used, self.blocked_seen, now, domain);
        }
        bottleneck
    }

    /// A batch handled the resend and any publishable increase.
    pub(super) fn update_settled(&mut self, waiting: bool) {
        self.update_pending = waiting;
        self.resend = false;
    }

    /// The session data arrived up to `used`: the rate and credit-loop
    /// sample of the session.
    pub(super) fn on_data(
        &mut self,
        now: Instant,
        rtt: Option<Duration>,
        pipe_rtt: Option<Duration>,
    ) -> Option<Duration> {
        let used = self.used;
        self.tuner.window(self.window, self.limit_sent, now);
        self.tuner.on_data(used, now, rtt, pipe_rtt)
    }
}

/// Session-level send flow control.
#[derive(Debug, Default)]
pub(in super::super) struct SendFlow {
    pub(in super::super) preamble_unsent: u64,
    pub(in super::super) flight: (u64, u64),
    pub(in super::super) reserved: u64,

    /// The peer's `MAX_DATA`.
    pub(in super::super) max: u64,
    /// Bytes counted against it.
    pub(in super::super) used: u64,
    /// `DATA_BLOCKED` limit already reported.
    pub(in super::super) blocked_reported: Option<u64>,
    pub(in super::super) blocked_pending: bool,
    /// `DATA_BLOCKED` was lost with a pipe and is still true.
    pub(in super::super) blocked_resend: bool,
    /// Bytes written by the application and not yet sent.
    pub(in super::super) buffered: u64,
    /// When `MAX_DATA` last raised the limit after the session was stalled
    /// on it (the age test).
    pub(in super::super) credit_at: Option<Instant>,
}

impl SendFlow {
    /// Session credit left.
    #[inline]
    pub(in super::super) fn room(&self) -> u64 {
        self.max.saturating_sub(self.used)
    }

    /// No session credit is left.
    #[inline]
    pub(in super::super) fn exhausted(&self) -> bool {
        self.used >= self.max
    }

    /// `MAX_DATA` raised the limit to `max` (`stalled`: data waited for it,
    /// dated `now`); `false` when it did not.
    pub(super) fn raise(&mut self, max: u64, stalled: bool, now: Instant) -> bool {
        if max <= self.max {
            return false;
        }
        if stalled || self.exhausted() {
            self.credit_at = Some(now);
        }
        self.max = max;
        self.blocked_pending = false;
        self.blocked_resend = false;
        true
    }

    /// The limit to report in `DATA_BLOCKED` when it was not reported yet
    /// (it is then owed).
    pub(super) fn report_blocked(&mut self) -> Option<u64> {
        if self.blocked_reported == Some(self.max) {
            return None;
        }
        self.blocked_pending = true;
        Some(self.max)
    }

    /// `DATA_BLOCKED` was written at `limit`.
    pub(super) fn blocked_written(&mut self, limit: u64) {
        self.blocked_reported = Some(limit);
        self.blocked_pending = false;
    }

    /// `DATA_BLOCKED` is no longer owed.
    pub(super) fn blocked_settled(&mut self) {
        self.blocked_pending = false;
        self.blocked_resend = false;
    }

    /// `DATA_BLOCKED` was lost with a pipe: sent again while still true.
    pub(super) fn blocked_lost(&mut self) {
        if self.blocked_reported == Some(self.max) {
            self.blocked_resend = true;
        }
    }
}

/// What [`Streams::stop_recv`] did to a receiving part.
pub(in super::super) struct Stopped {
    /// The stream is a local one.
    pub(in super::super) local: bool,
    /// Buffered bytes dropped (consumed).
    pub(in super::super) dropped: u64,
    /// `STOP_SENDING` is owed.
    pub(in super::super) stop_pending: bool,
}

impl Streams {
    // ---- credit frames -------------------------------------------------------

    /// `MAX_DATA` was written with `value` at `now`: whether the limit it
    /// raised was a bottleneck.
    pub(in super::super) fn max_data_written(&mut self, value: u64, now: Instant) -> bool {
        let old = self.recv_flow.unbacked_credit();
        let blocked = self
            .recv_flow
            .update_written(value, now, self.chunks.domain.as_ref());
        self.sync_received(old, 0, 0);
        blocked
    }

    /// The outstanding part of a limited increase waits for a new grant.
    pub(in super::super) fn max_data_settled(&mut self, waiting: bool) {
        self.recv_flow.update_settled(waiting);
    }

    // A surviving copy cancels only the repeat of the same limit.
    pub(in super::super) fn cancel_limit_repeat(
        &mut self,
        dir: Option<usize>,
        value: u64,
        blocked: bool,
    ) {
        match (dir, blocked) {
            (None, false) if self.recv_flow.limit_sent == value => self.recv_flow.resend = false,
            (Some(d), false) if self.remote_dirs[d].limit_sent == value => {
                self.remote_dirs[d].resend = false;
            }
            (None, true) if self.send_flow.max == value => self.send_flow.blocked_resend = false,
            (Some(d), true) if self.local_dirs[d].peer_max == value => {
                self.local_dirs[d].blocked_resend = false;
            }
            _ => {}
        }
    }

    /// `MAX_DATA` was lost with a pipe.
    pub(in super::super) fn max_data_lost(&mut self) {
        self.recv_flow.resend = true;
    }

    /// `MAX_STREAMS` of type `d` was written with `value`: whether the limit
    /// it raised was a bottleneck.
    pub(in super::super) fn max_streams_written(&mut self, d: usize, value: u64) -> bool {
        self.remote_dirs[d].update_written(value)
    }

    /// `MAX_STREAMS` of type `d` is no longer owed.
    pub(in super::super) fn max_streams_settled(&mut self, d: usize) {
        self.remote_dirs[d].update_settled();
    }

    /// `MAX_STREAMS` of type `d` was lost with a pipe.
    pub(in super::super) fn max_streams_lost(&mut self, d: usize) {
        self.remote_dirs[d].resend = true;
    }

    /// The limit to report in `DATA_BLOCKED` when it was not reported yet
    /// (it is then owed).
    pub(in super::super) fn report_data_blocked(&mut self) -> Option<u64> {
        self.send_flow.report_blocked()
    }

    /// `DATA_BLOCKED` was written at `limit`.
    pub(in super::super) fn data_blocked_written(&mut self, limit: u64) {
        self.send_flow.blocked_written(limit);
    }

    /// `DATA_BLOCKED` is no longer owed.
    pub(in super::super) fn data_blocked_settled(&mut self) {
        self.send_flow.blocked_settled();
    }

    /// `DATA_BLOCKED` was lost with a pipe.
    pub(in super::super) fn data_blocked_lost(&mut self) {
        self.send_flow.blocked_lost();
    }

    /// `STREAMS_BLOCKED` of type `d` was written at `limit`.
    pub(in super::super) fn streams_blocked_written(&mut self, d: usize, limit: u64) {
        self.local_dirs[d].blocked_written(limit);
    }

    /// `STREAMS_BLOCKED` of type `d` is no longer owed.
    pub(in super::super) fn streams_blocked_settled(&mut self, d: usize) {
        self.local_dirs[d].blocked_settled();
    }

    /// `STREAMS_BLOCKED` of type `d` was lost with a pipe.
    pub(in super::super) fn streams_blocked_lost(&mut self, d: usize) {
        self.local_dirs[d].blocked_lost();
    }

    /// Sets a stream's `MAX_STREAM_DATA` update as owed or not, counting the
    /// owed ones.
    pub(in super::super) fn mark_stream_update(&mut self, key: StreamKey, on: bool) {
        let Some(r) = self.recv_mut(key) else {
            return;
        };
        if r.update_pending != on {
            r.update_pending = on;
            if on {
                self.stream_updates += 1;
            } else {
                self.stream_updates -= 1;
            }
        }
    }

    // ---- session flow control ------------------------------------------------

    pub(in super::super) fn release_held(&mut self, funded: u64) {
        self.recv_flow.release_held(funded);
    }

    /// Bytes received on streams (see [`RecvFlow::received`]), `cap` the
    /// session receive buffer cap.
    pub(in super::super) fn credit_received(
        &mut self,
        cap: u64,
        buffered: u64,
        fresh_buffered: u64,
        fresh_consumed: u64,
    ) {
        let old = self.recv_flow.unbacked_credit();
        self.recv_flow
            .received(cap, buffered, fresh_buffered, fresh_consumed);
        self.sync_received(old, buffered, 0);
    }

    /// `n` bytes left stream buffers (read, or discarded by a stop or
    /// release), `cap` the session receive buffer cap.
    pub(in super::super) fn credit_consumed(&mut self, cap: u64, n: u64) {
        let pressure = self.memory_pressure;
        let old = self.recv_flow.unbacked_credit();
        self.recv_flow.consumed(cap, n, pressure);
        self.sync_received(old, 0, n);
    }

    pub(in super::super) fn replace_protected_history(&mut self, previous: u64, current: u64) {
        if previous == current {
            return;
        }
        let old = self.recv_flow.unbacked_credit();
        self.recv_flow.replace_protected_history(previous, current);
        self.sync_received(old, 0, 0);
    }

    fn sync_received(&mut self, old: u64, added: u64, removed: u64) {
        if let Some(domain) = &self.chunks.domain {
            domain.update_flow(|g| {
                g.recv_buffered = g.recv_buffered - removed + added;
                g.outstanding_credit =
                    g.outstanding_credit - old + self.recv_flow.unbacked_credit();
            });
        }
    }

    pub(in super::super) fn refresh_receive_cap(&mut self, cap: u64) {
        self.recv_flow.refresh_cap(cap);
    }

    /// Decides whether `MAX_DATA` is due.
    pub(in super::super) fn check_session_credit(&mut self) {
        self.recv_flow.check_credit();
    }

    /// The session receive window becomes `window`.
    pub(in super::super) fn set_session_window(&mut self, window: u64) {
        self.recv_flow.window = window;
        self.check_session_credit();
    }

    pub(in super::super) fn session_proposal(
        &mut self,
        rtt: Option<Duration>,
        b: Duration,
        paused: bool,
    ) -> Option<u64> {
        self.recv_flow
            .tuner
            .proposal(rtt, b, self.recv_flow.window, paused)
    }

    /// Whether auto-tuning is paused: at the buffer cap until the buffered
    /// bytes fall below half of it, or under
    /// the listener's memory pressure.
    pub(in super::super) fn growth_paused(&self) -> bool {
        self.recv_flow.at_cap || self.memory_pressure
    }

    /// `increase` more bytes count against the session's receive credit.
    #[inline]
    pub(in super::super) fn count_received(&mut self, increase: u64) {
        self.recv_flow.used += increase;
    }

    /// `DATA_BLOCKED` from the peer at `limit`, new: credit may be due.
    pub(in super::super) fn data_blocked_received(&mut self, limit: u64) {
        self.recv_flow.blocked_seen = Some(limit);
        if limit == self.recv_flow.limit_sent {
            self.check_session_credit();
        }
    }

    /// Stream data arrived on `key` (its highest received offset `off`):
    /// the arrival rates and credit-loop samples of the stream and of the
    /// session, with their RTT inputs and the receiving pipe's.
    pub(in super::super) fn autotune_data(
        &mut self,
        key: StreamKey,
        off: u64,
        now: Instant,
        rtts: (Option<Duration>, Option<Duration>),
        pipe_rtt: Option<Duration>,
    ) -> [Option<Duration>; 2] {
        let mut samples = [None, None];
        if let Some(r) = self.slab.get_mut(key).and_then(|s| s.recv.as_mut()) {
            if r.tuner.is_empty() && r.first_arrival.is_none() && pipe_rtt.is_none() {
                r.first_arrival = Some((now, off));
            } else {
                r.ensure_tuner(|| self.index.get_or_insert_default().spare.tuner());
                r.tuner.window(r.window, r.limit, now);
                samples[0] = r.tuner.on_data(off, now, rtts.0, pipe_rtt);
            }
        }
        samples[1] = self.recv_flow.on_data(now, rtts.1, pipe_rtt);
        samples
    }

    /// New bytes below the high-water mark update only the RTT of the
    /// carrying pipes, in both scopes. Duplicates supply no evidence.
    pub(in super::super) fn activate_class(&mut self, key: StreamKey, generation: u64) {
        if let Some(r) = self.slab.get_mut(key).and_then(|s| s.recv.as_mut()) {
            r.ensure_tuner(|| self.index.get_or_insert_default().spare.tuner());
            r.tuner.class_generation(generation);
        }
        self.recv_flow.tuner.class_generation(generation);
    }

    pub(in super::super) fn autotune_gap(&mut self, key: StreamKey, rtt: Duration, now: Instant) {
        if let Some(r) = self.slab.get_mut(key).and_then(|s| s.recv.as_mut()) {
            r.ensure_tuner(|| self.index.get_or_insert_default().spare.tuner());
            r.tuner.observe_pipe(rtt, now);
        }
        self.recv_flow.tuner.observe_pipe(rtt, now);
    }

    /// A stream's credit-loop entry for an update that raised its limit.
    pub(in super::super) fn autotune_sent_stream(
        &mut self,
        key: StreamKey,
        old: u64,
        now: Instant,
    ) {
        if let Some(r) = self.slab.get_mut(key).and_then(|s| s.recv.as_mut()) {
            r.ensure_tuner(|| self.index.get_or_insert_default().spare.tuner());
            r.tuner.window(r.window, old, now);
            r.tuner.sent(
                old,
                r.received,
                r.cold().blocked_seen,
                now,
                self.chunks.domain.as_ref(),
            );
        }
    }

    /// Decides whether `MAX_STREAM_DATA` is due for a stream and queues it.
    pub(in super::super) fn check_stream_credit(&mut self, key: StreamKey) {
        let Some(r) = self.recv_mut(key) else {
            return;
        };
        if r.state != RecvState::Recv || r.cold().stopped.is_some() || r.update_pending {
            return;
        }
        let c = r.read_offset + r.window;
        if c <= r.limit {
            return;
        }
        let remaining = r.limit.saturating_sub(r.received);
        if credit_due(
            c - r.limit,
            r.window,
            remaining,
            r.cold().blocked_seen == Some(r.limit),
        ) {
            self.mark_stream_update(key, true);
            self.queue_ctrl(key);
        }
    }

    /// `STOP_SENDING` on the local receiving part: data still buffered is
    /// discarded and counts as consumed, and an owed update is owed no
    /// more. `None` when the part is gone, stopped or terminal already.
    pub(in super::super) fn stop_recv(
        &mut self,
        key: StreamKey,
        code: u64,
        store: &mut super::super::recv_store::ReceiveStore,
    ) -> Option<Stopped> {
        let s = self.slab.get_mut(key)?;
        let local = s.local;
        let r = s.recv.as_mut()?;
        if r.cold().stopped.is_some() || r.state.is_terminal() {
            return None;
        }
        r.cold_mut().stopped = Some(code);
        let dropped = r.drop_all(store);
        r.discard_arrival_data();
        let history = r.protected_history();
        r.read_offset = r.received.max(r.read_offset);
        r.contig = r.contig.max(r.read_offset);
        let was = std::mem::replace(&mut r.update_pending, false);
        match r.state {
            RecvState::DataRecvd => r.state = RecvState::DataRead,
            RecvState::ResetRecvd => r.state = RecvState::ResetRead,
            // The peer sent everything already or will reset: STOP_SENDING
            // is useful only while it may still send (RFC 9000 3.5).
            _ => r.stop_pending = true,
        }
        let stop_pending = r.stop_pending;
        self.replace_protected_history(0, history);
        if was {
            self.stream_updates -= 1;
        }
        Some(Stopped {
            local,
            dropped,
            stop_pending,
        })
    }

    /// `MAX_DATA` from the peer raised the limit to `max` at `now`; `false`
    /// when it did not. Streams waiting for session credit (and pinned
    /// openings) may send again.
    pub(in super::super) fn max_data_received(&mut self, max: u64, now: Instant) -> bool {
        if !self.send_flow.raise(max, self.session_stalled, now) {
            return false;
        }
        self.session_stalled = false;
        true
    }

    /// `n` bytes counted against the peer's session credit.
    #[inline]
    pub(in super::super) fn spend(&mut self, n: u64) {
        self.send_flow.used += n;
    }

    /// `n` bytes of stream data were sent, `app` of them written by the
    /// application (the rest a preamble).
    #[inline]
    pub(in super::super) fn sent(&mut self, n: u64, app: u64) {
        self.send_flow.used += n;
        self.sync_unsent(0, app);
    }

    /// Sole transfer point for application bytes entering or leaving the queue.
    pub(in super::super) fn sync_unsent(&mut self, added: u64, removed: u64) {
        self.send_flow.buffered = self.send_flow.buffered - removed + added;
        if let Some(domain) = &self.chunks.domain {
            domain.update_flow(|g| g.send_buffered = g.send_buffered - removed + added);
        }
    }

    /// Writes `data` to a stream's sending part, copied into its buffer.
    #[inline]
    pub(in super::super) fn write_slice(
        &mut self,
        key: StreamKey,
        data: &[u8],
        source: Funds,
    ) -> Option<usize> {
        let send = self.slab.get_mut(key)?.send.as_mut()?;
        let n = send.buf.push_slice(data, &mut self.chunks, source);
        send.written += n as u64;
        self.sync_unsent(n as u64, 0);
        Some(n)
    }

    /// Writes `data` to a stream's sending part without copying it.
    #[inline]
    pub(in super::super) fn write_bytes(
        &mut self,
        key: StreamKey,
        data: &mut super::super::Chunk,
        source: Funds,
    ) -> Option<bool> {
        let n = data.len() as u64;
        let accepted = self.stage_bytes(key, data, source)?;
        if accepted {
            self.sync_unsent(n, 0);
        }
        Some(accepted)
    }

    /// Install the bytes before publishing the ordinary write or the
    /// transfer from an existing reservation.
    pub(in super::super) fn stage_bytes(
        &mut self,
        key: StreamKey,
        data: &mut super::super::Chunk,
        source: Funds,
    ) -> Option<bool> {
        let n = data.len() as u64;
        let send = self.slab.get_mut(key)?.send.as_mut()?;
        if !send.buf.push_bytes(data, &self.chunks, source) {
            return Some(false);
        }
        send.written += n;
        Some(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_updates_at_a_sixteenth_of_large_windows() {
        let w = 64 << 20;
        assert!(!credit_due(3 << 20, w, w, false));
        assert!(credit_due(4 << 20, w, w, false));
        // Small windows keep the quarter.
        assert!(!credit_due(63 << 10, 256 << 10, 256 << 10, false));
        assert!(credit_due(64 << 10, 256 << 10, 256 << 10, false));
    }
    #[test]
    fn offsets_with_a_one_byte_fragment_leave_the_holes_committed() {
        let window = 16 << 10;
        let mut flow = RecvFlow::new(window);
        // The only frame ends at the last advertised offset.
        flow.used = window;
        flow.received(window, 1, 1, 0);
        assert_eq!(flow.unbacked_credit(), window - 1);
        // Discarding that byte settles it. The remaining holes stay live.
        flow.consumed(window, 1, false);
        assert_eq!(flow.unbacked_credit(), window - 1);
        // A terminal reset can now settle the previously fillable holes.
        flow.received(window, 0, 0, window - 1);
        assert_eq!(flow.unbacked_credit(), 0);
    }

    /// While the unread buffered bytes stay
    /// below the cap, a byte's session credit is released when it is
    /// buffered, so data a stream leaves unread holds back nothing; bytes
    /// buffered at the cap are held until consumed (under memory pressure,
    /// only as they are consumed), never longer.
    #[test]
    fn credit_is_released_at_buffering_below_the_cap_and_held_at_it() {
        const CAP: u64 = 1000;
        let mut f = RecvFlow::new(4000);
        // Below the cap: released at once, whether read or not.
        f.received(CAP, 600, 600, 0);
        f.release_held(600);
        assert_eq!((f.released, f.held, f.at_cap), (600, 0, false));
        // Only the funded prefix fits below the cap.
        f.received(CAP, 500, 500, 0);
        f.release_held(400);
        assert_eq!(
            (f.released, f.held, f.buffered, f.at_cap),
            (1000, 100, 1100, true)
        );
        // At the cap: held.
        f.received(CAP, 300, 300, 0);
        assert_eq!((f.released, f.held), (1000, 400));
        // Reading releases what was held, in order, as it is consumed...
        f.consumed(CAP, 50, true);
        assert_eq!((f.released, f.held), (1050, 350));
        // ... and, without memory pressure, all of it once below the cap.
        f.consumed(CAP, 450, false);
        assert_eq!((f.buffered, f.released, f.held), (900, 1400, 0));
        // Bytes that will never be buffered release their credit at once.
        f.received(CAP, 0, 0, 40);
        assert_eq!(f.released, 1440);
    }
}
