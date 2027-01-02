//! The carrier queue limiter.
//!
//! What a carrier holds in front of an urgent frame is queue. A carrier that
//! neither reports its unsent bytes nor has a low-water mark (a TLS or
//! WebSocket library with its own buffer, an in-process pipe, a user adapter)
//! accepts bytes until its own buffer is full: on such a pipe the sender paces
//! itself in the manner of BBR from what the peer acknowledges. Any other
//! carrier bounds its own queue, but not that of the hops behind it: there the
//! limiter keeps the window alone and does not pace.
//!
//! What is known of the path is the pipe's [`PathState`]. The limiter holds the
//! send credit, the phase it is in and what it tests. It takes one call per
//! acknowledgement that advances the pipe's position
//! ([`super::SessionCore::pace_ack`] with an [`AckEvent`]) and one per batch handed to
//! the carrier ([`Limiter::on_sent`]). Everything is constant work per event
//! (amortised).

use std::cell::LazyCell;
use std::time::{Duration, Instant};

use super::estimator::{AckSample, INITIAL_RTT};
use super::path_state::PathState;
use super::rate::{FULL_GROWTH, INITIAL_RATE, served, time_at};
use super::service::PACKET;
use crate::util::{f64_of, saturating_deadline, u64_sat};

/// The timer granularity G the drivers honour: they never arm a timer
/// earlier than 1 ms from now, so a paced pipe wakes at most 1000 times a
/// second, and each wake-up releases a quantum of gain x `R_p` x G.
pub(crate) const GRANULARITY: Duration = Duration::from_millis(1);
/// The start-up gain 2 / ln 2, and the drain gain its inverse.
const STARTUP_GAIN: f64 = 2.885;
/// The gains of the cycle after the drain, each for `max(RTT_base`, 1 ms),
/// but the 0.75 phase ([`DOWN`]).
const CYCLE: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
/// The 0.75 phase lasts until the bytes in flight are at most `R_p` x
/// `RTT_base_p` + A, and at most this many phase durations (BBR v2's
/// `ProbeBW_DOWN`).
const DOWN: usize = 1;
const DOWN_PHASES: u32 = 4;
/// The pacing bucket holds up to this many quanta.
const BUCKET_QUANTA: f64 = 2.0;
/// Start-up ends once `R_p` has not grown by [`FULL_GROWTH`] over three round
/// trips.
const FULL_ROUNDS: u8 = 3;
/// A probe follows 10 s without a sample near the base: within B + A / `R_p`
/// + `RTT_base_p` / 8 of it.
const BASE_SPAN: Duration = Duration::from_secs(10);
const BASE_TOLERANCE: u32 = 8;
/// ... or max(1 s, 8 x `RTT_base`) without one the in-flight cap explains.
pub(super) const EXPLAINED_SPAN: Duration = Duration::from_secs(1);
const EXPLAINED_BASES: u32 = 8;
/// A probe lasts at least max(200 ms, `smoothed_rtt`).
const PROBE_MIN: Duration = Duration::from_millis(200);
/// A base that samples stay away from for three of those spans may have risen,
/// even where the window explains them.
const RISING_SPANS: u32 = 3;
/// A rate bound that no later probe set again lapses after 10 s.
const RATE_BOUND_LIFE: Duration = Duration::from_secs(10);

/// What a pipe may have in flight before the first report where the carrier
/// shows its own queue: a start must not be slower than that of the hops behind
/// it.
const START_WINDOW: u64 = 1 << 20;
/// A window without pacing goes in at least this many handoffs: the peer may
/// collect two of them into one report.
const HANDOFFS: u64 = 4;

/// The session's values the limiter uses.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Params {
    /// The latency budget B.
    pub(crate) budget: Duration,
    /// The peer's `zmux_ack_threshold`.
    pub(crate) threshold: u64,
    /// The peer's `zmux_max_ack_delay`.
    pub(crate) max_ack_delay: Duration,
    /// `spread_chunk`.
    pub(crate) chunk: u64,
}

impl Params {
    /// A = min(the peer's threshold, `R_p` x its `max_ack_delay`) +
    /// `spread_chunk`: what the peer may leave unacknowledged.
    fn slack(&self, rate: f64) -> u64 {
        let delayed = u64_sat(rate * self.max_ack_delay.as_secs_f64());
        self.threshold.min(delayed).saturating_add(self.chunk)
    }

    /// A / `R_p`.
    fn slack_time(&self, rate: f64) -> Duration {
        time_at(self.slack(rate), rate)
    }
}

/// One acknowledgement that advanced a pipe's position: the samples the
/// estimator took, and the positions after it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AckEvent<'a> {
    pub(crate) sample: &'a AckSample,
    /// The acknowledged position.
    pub(crate) acked: u64,
    /// The position after the last ack-eliciting batch (or the
    /// acknowledged one, when that is further): the in-flight cap and a
    /// probe's drain count up to it, since nothing makes the peer
    /// acknowledge records that elicit nothing (RFC 9002 Section 2).
    pub(crate) sent: u64,
    /// The bytes in flight after it.
    pub(crate) in_flight: u64,
    /// Another pipe of the session lets its queue drain. Two at a time would
    /// cost the session more than one.
    pub(crate) others_probe: bool,
}

/// The limiter's phase.
#[derive(Debug, Clone, Copy)]
enum Mode {
    /// Gain 2.885 until `R_p` stops growing.
    Startup(Growth),
    /// Gain 1 / 2.885 until the queue start-up built is gone.
    Drain,
    /// The cycle of 1.25, 0.75 and six times 1.
    Cruise(Cycle),
    /// The window is A while the base is measured again.
    Probe(Probe),
    /// A short check whether the own queue holds the base up.
    Check(Check),
    /// Gain 1.25 while the rate grows round by round after the base rose from
    /// `before`.
    Rise { growth: Growth, before: Duration },
    /// Gain 1.25 while the path shows that it takes more.
    Climb {
        since: Instant,
        /// What stood when it began.
        queue: Duration,
        /// The last round did not grow.
        flat: bool,
    },
}

/// The last growth step of `R_p` and the round trips since without 25 % more.
#[derive(Debug, Clone, Copy, Default)]
struct Growth {
    full: f64,
    flat: u8,
}

enum Step {
    Grew,
    Flat,
    Full,
}

impl Growth {
    fn round(&mut self, rate: f64) -> Step {
        if rate >= self.full * FULL_GROWTH {
            *self = Self {
                full: rate,
                flat: 0,
            };
            return Step::Grew;
        }
        self.flat += 1;
        if self.flat >= FULL_ROUNDS {
            Step::Full
        } else {
            Step::Flat
        }
    }
}

/// A phase of the gain cycle and when it began.
#[derive(Debug, Clone, Copy)]
struct Cycle {
    phase: usize,
    since: Instant,
}

impl Cycle {
    fn start(now: Instant) -> Self {
        Self {
            phase: 0,
            since: now,
        }
    }

    /// The cycle from its 0.75 phase on, after a time at a higher gain.
    fn down(now: Instant) -> Self {
        Self {
            phase: DOWN,
            since: now,
        }
    }

    /// Nanoseconds as an `f64`; a span below 2^53 ns (104 days) is exact.
    #[allow(
        clippy::cast_precision_loss,
        reason = "a gain integral; rounding beyond 2^53 ns is immaterial"
    )]
    fn nanos(n: u128) -> f64 {
        n as f64
    }

    /// The cycle at `t` as it runs on from `self` with phases of `unit`,
    /// the 0.75 phase over at once when `down_done` (the bytes in flight
    /// are low enough) and lasting [`DOWN_PHASES`] units otherwise; and
    /// the integral of the gain from `self.since` to `t`, in seconds. The
    /// bytes in flight and the unit change only with the limiter's events,
    /// which settle the cycle first, so between two events they are
    /// constant: whole cycles are skipped in one step.
    fn walk(self, t: Instant, unit: Duration, down_done: bool) -> (Self, f64) {
        let unit = unit.as_nanos().max(1);
        let len = |k: usize| match k {
            DOWN if down_done => 0,
            DOWN => unit * u128::from(DOWN_PHASES),
            _ => unit,
        };
        let mut left = t.saturating_duration_since(self.since).as_nanos();
        let mut k = self.phase;
        let mut start = 0u128;
        let mut gain = 0.0;
        let whole = |k: usize, start: &mut u128, left: &mut u128, gain: &mut f64| {
            let l = len(k);
            if *left < l {
                return false;
            }
            *gain += CYCLE[k] * Self::nanos(l);
            *start += l;
            *left -= l;
            true
        };
        if whole(k, &mut start, &mut left, &mut gain) {
            k = (k + 1) % CYCLE.len();
            let period: u128 = (0..CYCLE.len()).map(len).sum();
            let n = left / period;
            gain += Self::nanos(n)
                * (0..CYCLE.len())
                    .map(|i| CYCLE[i] * Self::nanos(len(i)))
                    .sum::<f64>();
            start += n * period;
            left -= n * period;
            // Within one period: at most a phase of each.
            while whole(k, &mut start, &mut left, &mut gain) {
                k = (k + 1) % CYCLE.len();
            }
        }
        gain += CYCLE[k] * Self::nanos(left);
        let since = u64::try_from(start)
            .ok()
            .and_then(|n| self.since.checked_add(Duration::from_nanos(n)))
            .unwrap_or(t);
        (Self { phase: k, since }, gain / 1e9)
    }
}

/// A base refresh in progress.
#[derive(Debug, Clone, Copy)]
struct Probe {
    since: Instant,
    /// max(200 ms, `smoothed_rtt`) at its start.
    length: Duration,
    /// The send position at its start: the old queue is gone once the
    /// acknowledged position reaches it.
    start_sent: u64,
    /// When the old queue was gone.
    drained_at: Option<Instant>,
    /// The base before the probe.
    old_base: Duration,
    /// The delay that asked for it, and the rate it was met at.
    delay: Duration,
    rate: f64,
    /// The minimum u of bytes sent after the old queue was gone: the base
    /// the probe measures (the samples of the bytes in flight when it began
    /// carry the queue it is there to drain).
    after_drain: Option<Duration>,
    /// The forward delay sample of the sample that set `after_drain`.
    after_fwd: Option<i64>,
    /// The largest recent bottleneck rate sample at its start.
    r_q: Option<f64>,
}

/// A check at half the base, which is enough to see one that is too long.
#[derive(Debug, Clone, Copy)]
struct Check {
    since: Instant,
    /// The smoothed round trip at its start, and the base.
    length: Duration,
    base: Duration,
    /// When the flight was down to that, and the send position then.
    drained: Option<(Instant, u64)>,
    /// A write has left at that flight, so the rest may follow: later writes
    /// cannot delay that one.
    met: bool,
}

impl Check {
    fn new(now: Instant, base: Duration, est: &PathState) -> Self {
        Self {
            since: now,
            length: est.srtt,
            base,
            drained: None,
            met: false,
        }
    }
}

/// The carrier queue limiter of one outbound pipe.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts, in any combination"
)]
pub(crate) struct Limiter {
    mode: Mode,
    /// The last sample within B + A / `R_p` + `RTT_base_p` / 8 of the base.
    near_at: Instant,
    /// The last sample within 2 x (`RTT_base` + B) + A / `R_p` of it.
    explained_at: Instant,
    /// The last one that showed no rise of the base: none since a pause that
    /// outlived the rate.
    low_at: Option<Instant>,
    /// The last one that our own queue could not have made.
    clear_at: Instant,
    /// A longer round trip that a probe explained.
    tested: Duration,
    /// How long a delay must last to ask for a probe.
    doubt: Duration,
    /// Our bytes that queued in the delay that became the base.
    own: u64,
    /// `D_p` at the last acknowledgement: the reverse delay the in-flight
    /// cap covers.
    rev_d: Duration,
    /// Its part measured from the forward delay samples (the drain exit
    /// covers this one only).
    rev_only: Duration,
    /// The current round trip gave a bottleneck sample, and its largest.
    round_max: f64,
    /// When the last round ended, and the rate then.
    round: Option<(Instant, f64)>,
    /// The token bucket: bytes that may leave now, at the last refill
    /// (`None` at the start: a full quantum).
    tokens: Option<f64>,
    /// Paced data went out: only from then on can a wake-up be late, for
    /// which a second quantum accrues.
    started: bool,
    refilled: Instant,
    /// The bytes in flight at the last event: the unacknowledged ones up to
    /// the end of the last ack-eliciting byte (RFC 9002 Section 2).
    in_flight: u64,
    /// The last byte sent before the start began to drain.
    startup_end: Option<u64>,
    /// Whether the limiter currently holds the pipe back.
    held: bool,
    /// Whether only an acknowledgement ends the hold.
    full: bool,
    /// When the current hold began.
    held_at: Instant,
    /// The carrier shows its own queue: the window alone holds.
    unpaced: bool,
    /// The rate is from before a pause.
    resumed: bool,
}

impl Limiter {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            mode: Mode::Startup(Growth::default()),
            near_at: now,
            explained_at: now,
            low_at: Some(now),
            clear_at: now,
            tested: Duration::ZERO,
            doubt: Duration::ZERO,
            own: 0,
            rev_d: Duration::ZERO,
            rev_only: Duration::ZERO,
            round_max: 0.0,
            round: None,
            tokens: None,
            started: false,
            refilled: now,
            in_flight: 0,
            startup_end: None,
            held: false,
            full: false,
            held_at: now,
            unpaced: false,
            resumed: false,
        }
    }

    /// Whether the limiter holds the pipe back (it is not writable for the
    /// scheduler).
    pub(crate) fn held(&self) -> bool {
        self.held
    }

    /// The carrier shows its own queue, or no longer does.
    pub(crate) fn set_unpaced(&mut self, unpaced: bool) {
        self.unpaced = unpaced;
    }

    /// Holds the pipe back, with no release time (tests).
    #[cfg(test)]
    pub(crate) fn hold(&mut self) {
        self.held = true;
    }

    /// Past start-up, cruising (tests).
    #[cfg(test)]
    pub(crate) fn cruise(&mut self, now: Instant) {
        self.mode = Mode::Cruise(Cycle::start(now));
    }

    /// The queue drains to measure the base again.
    pub(crate) fn probing(&self) -> bool {
        matches!(self.mode, Mode::Probe(_) | Mode::Check(_))
    }

    /// The window holds the pipe back over a standing queue: the path is busy
    /// throughout, and its rate shows.
    pub(crate) fn fills(&self, now: Instant, est: &PathState, p: &Params) -> bool {
        self.held
            && !self.probing()
            && (self.unpaced || self.tokens(now, est, p) >= 1.0)
            && est.standing() > p.budget.saturating_add(est.error())
    }

    /// A check of the base waits for its write.
    fn draining(&self) -> bool {
        matches!(self.mode, Mode::Check(Check { met: false, .. }))
    }

    /// Every round trip of late was sent behind enough of our own bytes to hold
    /// up a base that is too long.
    pub(crate) fn check_due(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.clear_at) >= BASE_SPAN
    }

    /// The pipe has sent up to `sent`.
    pub(crate) fn note_sent(&mut self, sent: u64) {
        if let Mode::Check(check) = &mut self.mode
            && check.drained.is_some_and(|(_, from)| sent > from)
        {
            check.met = true;
        }
    }

    /// When the probe in progress is over at the earliest.
    pub(crate) fn probe_end(&self) -> Option<Instant> {
        match &self.mode {
            Mode::Probe(probe) => Some(saturating_deadline(probe.since, probe.length)),
            Mode::Check(check) => Some(saturating_deadline(check.since, check.length)),
            _ => None,
        }
    }

    /// The unit of the gain cycle: `max(RTT_base_p`, 1 ms).
    fn unit(est: &PathState) -> Duration {
        est.base_or_smoothed().max(GRANULARITY)
    }

    /// The 0.75 phase is over: at most `R_p` x (`RTT_base_p` + the reverse
    /// excess) + A in flight.
    fn down_done(&self, est: &PathState, p: &Params) -> bool {
        let bdp = served(est.peak(), est.base_or_smoothed() + self.rev_only);
        self.in_flight <= bdp.saturating_add(p.slack(est.peak()))
    }

    /// The pacing gain at `now`.
    fn gain(&self, now: Instant, est: &PathState, p: &Params) -> f64 {
        match self.mode {
            Mode::Startup(_) => STARTUP_GAIN,
            Mode::Drain => 1.0 / STARTUP_GAIN,
            Mode::Cruise(c) => {
                let (c, _) = c.walk(now, Self::unit(est), self.down_done(est, p));
                CYCLE[c.phase]
            }
            Mode::Rise { .. } | Mode::Climb { .. } => CYCLE[0],
            Mode::Probe(_) | Mode::Check(_) => 1.0,
        }
    }

    /// The pacing rate and quantum: gain x `R_p`, and max(2 x `spread_chunk`,
    /// gain x `R_p` x G).
    fn pace(&self, now: Instant, est: &PathState, p: &Params) -> (f64, f64) {
        let rate = self.gain(now, est, p) * est.peak().max(1.0);
        let quantum = f64_of(2 * p.chunk);
        (rate, quantum.max(rate * GRANULARITY.as_secs_f64()))
    }

    /// The integral of the pacing gain over `[from, to]`, in seconds: each
    /// phase of the cycle counts with its own gain. Charging a whole
    /// refill interval at the gain of its end would favour the phase a
    /// held pipe wakes up in, and overrun `R_p` (by about 0.2 % with
    /// chunk-sized sends, a queue that grows by milliseconds a second).
    fn gain_time(&self, from: Instant, to: Instant, est: &PathState, p: &Params) -> f64 {
        let Mode::Cruise(c) = self.mode else {
            return self.gain(to, est, p) * to.saturating_duration_since(from).as_secs_f64();
        };
        let (unit, done) = (Self::unit(est), self.down_done(est, p));
        (c.walk(to, unit, done).1 - c.walk(from, unit, done).1).max(0.0)
    }

    /// The bucket at `now`: it fills with the time that elapsed at the
    /// pacing rate, up to two quanta, or one before the first data.
    fn tokens(&self, now: Instant, est: &PathState, p: &Params) -> f64 {
        let (_, quantum) = self.pace(now, est, p);
        let Some(tokens) = self.tokens else {
            return quantum;
        };
        let credit = est.peak().max(1.0) * self.gain_time(self.refilled, now, est, p);
        let most = if self.started { BUCKET_QUANTA } else { 1.0 };
        (tokens + credit).min(most * quantum)
    }

    fn refill(&mut self, now: Instant, est: &PathState, p: &Params) -> &mut f64 {
        let available = self.tokens(now, est, p);
        self.refilled = now;
        self.tokens.insert(available)
    }

    /// Brings the bucket and the gain cycle to `now`, as they ran with the
    /// bytes in flight of the last event; then takes `in_flight` as the
    /// bytes in flight from now on, which may end the 0.75 phase.
    fn advance(&mut self, now: Instant, in_flight: u64, est: &PathState, p: &Params) {
        self.refill(now, est, p);
        if let Mode::Cruise(c) = self.mode {
            let (c, _) = c.walk(now, Self::unit(est), self.down_done(est, p));
            self.mode = Mode::Cruise(c);
        }
        self.in_flight = in_flight;
        let done = self.down_done(est, p);
        if let Mode::Cruise(c) = &mut self.mode
            && c.phase == DOWN
            && done
        {
            *c = Cycle {
                phase: DOWN + 1,
                since: now,
            };
        }
    }

    /// The window: `R_p` x (2 x (`RTT_base_p` + B) + `D_p`) + A, or A during a
    /// probe.
    pub(crate) fn window(&self, est: &PathState, p: &Params) -> u64 {
        let (rate, base) = (est.peak(), est.base_or_smoothed());
        let a = p.slack(rate);
        if self.draining() {
            return PACKET.max(served(rate, base) / 2);
        }
        if self.startup_end.is_some() || matches!(self.mode, Mode::Probe(_)) {
            return a;
        }
        if self.resumed {
            // A flight that leaves no queue at the old rate, until the path
            // has shown the present one.
            return served(rate, base).saturating_add(a);
        }
        let span = (base + p.budget) * 2 + self.rev_d;
        let window = served(rate, span).saturating_add(a);
        if self.unpaced && est.proven_rate().is_none() {
            window.max(START_WINDOW)
        } else {
            window
        }
    }

    /// Bytes of stream data the pipe may take now: none while the bucket is
    /// empty or the window full, else what the bucket holds
    /// within the room in the window, rounded up to whole chunks. The
    /// pipe so takes full chunks, never a fragment of what refilled since
    /// the last batch, and a frame that starts within the room goes whole
    /// (the writer never cuts one at the room): the bucket and the window may
    /// be overrun by less than a chunk or a frame, a debt the bucket pays
    /// before the pipe is let go again.
    pub(crate) fn room(&self, now: Instant, in_flight: u64, est: &PathState, p: &Params) -> u64 {
        let window = self.window(est, p);
        if in_flight >= window {
            return 0;
        }
        let left = window - in_flight;
        if self.unpaced {
            // Less than a packet waits for the next acknowledgement: only
            // bytes in flight leave so little. Separate handoffs expose the
            // service, and few enough of them leave the writer and the peer's
            // reports alone.
            if left < PACKET && in_flight > 0 {
                return 0;
            }
            return left.min(PACKET.max(window / HANDOFFS));
        }
        let tokens = self.tokens(now, est, p);
        if tokens < 1.0 {
            return 0;
        }
        let room = u64_sat(tokens).min(left).max(1);
        if self.draining() {
            // A whole chunk may take longer than the base.
            return room;
        }
        let chunk = p.chunk.max(1);
        room.div_ceil(chunk).saturating_mul(chunk)
    }

    /// Re-evaluates whether the pipe is held back, and until when, with
    /// `in_flight` bytes in flight: an empty bucket refills by itself,
    /// which the session's timer deadline wakes up for, a full cap only
    /// with an acknowledgement.
    ///
    /// The drivers arm a timer no earlier than G from now and it fires on
    /// a tick of their clock, so a pipe the bucket held is let go up to 2 x
    /// G after its release time, later still on a busy host. The bucket
    /// holds what accrued meanwhile, up to two quanta: cut at one, the
    /// lateness of every wake-up would be lost to the pacing rate (a third
    /// of it at quantum = `R_p` x G with wake-ups 1 to 2 ms apart), more than
    /// the cycle's probing gain makes up, and `R_p` would fall round by round
    /// while the RTT stays at the base.
    pub(crate) fn refresh(
        &mut self,
        now: Instant,
        in_flight: u64,
        est: &PathState,
        p: &Params,
    ) -> Option<Instant> {
        self.advance(now, in_flight, est, p);
        let was = self.held;
        self.held = self.room(now, in_flight, est, p) == 0;
        if self.held && !was {
            self.held_at = now;
        }
        self.full = self.held && self.unpaced;
        if !self.held || self.unpaced {
            return None;
        }
        let tokens = self.tokens(now, est, p);
        self.full = tokens >= 1.0;
        if tokens < 1.0 {
            let (rate, _) = self.pace(now, est, p);
            // Rounded up, so that the bucket holds a byte then.
            let wait = (1.0 - tokens) / rate + 1e-6;
            // An absolute time, no earlier than G after the hold began and
            // kept until the next decision: taken as G from the current
            // time whenever it is read, it would move on with every event.
            let minimum = self.held_at.checked_add(GRANULARITY)?;
            return now
                .checked_add(Duration::try_from_secs_f64(wait).ok()?)
                .map(|at| at.max(minimum));
        }
        None
    }

    /// Only data admitted by the pacer may borrow future credit. ACKs and
    /// window updates spend surplus, but cannot take the last byte needed
    /// for admission or keep a previous overrun from being repaid.
    pub(crate) fn on_sent(
        &mut self,
        now: Instant,
        bytes: u64,
        paced: impl FnOnce() -> u64,
        est: &PathState,
        p: &Params,
    ) {
        let paced = LazyCell::new(paced);
        let started = self.started || *paced > 0;
        let balance = self.refill(now, est, p);
        let left = *balance - f64_of(bytes);
        *balance = if left >= 1.0 || bytes == 0 {
            left
        } else {
            (*balance - f64_of(*paced)).min(1.0)
        };
        self.started = started;
    }

    /// Drains a start that queues, before the delay can widen the window. The
    /// first report may already have waited behind the peer's data, so the
    /// initial round trip is the measure even where a base is known.
    fn check_startup(&mut self, ev: &AckEvent<'_>, est: &mut PathState) {
        if let Some(end) = self.startup_end {
            if ev.acked > end {
                // The new flight measures its own way back.
                self.startup_end = None;
                est.forget_reverse_excess();
            }
            return;
        }
        let Some(rtt) = ev.sample.rtt.as_ref().map(|s| s.adjusted) else {
            return;
        };
        if !matches!(self.mode, Mode::Startup(_)) {
            return;
        }
        // The whole flight has its time at the assumed rate. Where the carrier
        // shows its queue, a late report alone widens the window, even after
        // the first rate sample.
        let flight = INITIAL_RTT + time_at(self.in_flight, INITIAL_RATE);
        let queued = est.proven_rate().is_none() && self.full && rtt > flight;
        if queued || self.unpaced && self.rev_only > INITIAL_RTT {
            self.startup_end = Some(ev.sent);
        }
    }

    /// An acknowledgement advanced the pipe's position: its samples, the
    /// round trip it ended, the phase changes it brings and the rate bound
    /// `R_lo`, which it sets in `est`.
    pub(crate) fn on_ack(
        &mut self,
        now: Instant,
        ev: &AckEvent<'_>,
        est: &mut PathState,
        p: &Params,
    ) -> Option<Instant> {
        self.check_startup(ev, est);
        // The bucket and the cycle are settled at the gain, mode and bytes
        // in flight that applied so far.
        self.advance(now, self.in_flight, est, p);
        // The probe rules judge the samples before this one, as if checked
        // continuously: a probe that came due since the last
        // acknowledgement starts now, not only if this one's samples, too,
        // stay away from the base.
        if matches!(
            self.mode,
            Mode::Drain | Mode::Cruise(_) | Mode::Climb { .. }
        ) {
            self.maybe_probe(now, ev, est);
        }
        let a_time = p.slack_time(est.peak());
        // D_p: the reverse excess of the last loop, or the smoothed RTT
        // above the recent raw minimum (and the base) less A / R_p, at most
        // RTT_base: that term grows with a growing forward queue too, and
        // unbounded it widened the cap that let the queue grow. Only with
        // ACK Time samples; without them D_p is 0.
        self.rev_only = est.reverse_excess(now);
        self.rev_d = self.rev_only;
        if let Some(m) = est.recent_raw() {
            let base = est.base_or_smoothed();
            let above = est.srtt.saturating_sub(m.max(base));
            self.rev_d = self.rev_d.max(above.saturating_sub(a_time).min(base));
        }
        if let Some(s) = &ev.sample.rtt {
            let u = est.delay_sample(s.adjusted, s.fwd, false, now);
            if let Mode::Probe(probe) = &mut self.mode
                && probe.drained_at.is_some_and(|d| s.sent_at >= d)
                && probe.after_drain.is_none_or(|m| u < m)
            {
                (probe.after_drain, probe.after_fwd) = (Some(u), s.fwd);
                self.own = s.queued;
            }
            self.judge_base(u, s.adjusted, Some(s.own), a_time, now, est, p);
        }
        if let Some(rate) = ev.sample.bottleneck {
            self.round_max = self.round_max.max(rate);
            self.resumed = false;
            est.note_bottleneck(rate, now);
        }
        if ev.sample.round_end {
            self.round_ended(now, est, p, a_time);
        }
        if let Some(rate) = est.rate_mut() {
            rate.lapse_limit(now, RATE_BOUND_LIFE);
        }
        match &mut self.mode {
            Mode::Startup(_) | Mode::Cruise(_) | Mode::Rise { .. } => {}
            Mode::Climb { since, queue, .. } => {
                // A busy path or a growing queue takes no more.
                if est.busy_at().is_some_and(|at| at >= *since)
                    || est.standing()
                        > queue.saturating_add(est.arrival_error().unwrap_or_default())
                {
                    self.mode = Mode::Cruise(Cycle::down(now));
                }
            }
            Mode::Drain => {
                // The queue is gone, or at most max(R_p x RTT_base_p, A)
                // is in flight: the A bytes the peer may leave
                // unacknowledged stay in flight however empty the queue,
                // so on a path whose BDP is below A (a LAN) the bytes in
                // flight never fall to the BDP, and where timers jitter by
                // more than B, S_p <= B may never hold either. Not the BDP
                // plus A: that leaves up to A standing in the queue of
                // every pipe, which then needs a probe.
                // The reverse excess is no queue of the pipe's: the
                // acknowledgements of an empty queue arrive that much later.
                let bdp = served(est.peak(), est.base_or_smoothed() + self.rev_only);
                let exit = bdp.max(p.slack(est.peak()));
                if est.standing() <= p.budget || ev.in_flight <= exit {
                    self.mode = Mode::Cruise(Cycle::start(now));
                }
            }
            Mode::Check(check) => {
                let check = *check;
                self.check_base(now, check, ev, est, p);
            }
            Mode::Probe(probe) => {
                if probe.drained_at.is_none() && ev.acked >= probe.start_sent {
                    probe.drained_at = Some(now);
                }
                // At least max(200 ms, smoothed_rtt), then until the old
                // queue is gone and a byte sent after it was measured (or
                // nothing is in flight): a probe that ended as the old
                // queue drained, without such a sample, would have
                // measured nothing, and missed the rate drop it was there
                // to find.
                let end = saturating_deadline(probe.since, probe.length);
                let measured = probe.after_drain.is_some() || ev.acked >= ev.sent;
                let over = now >= end && measured && probe.drained_at.is_some();
                if over {
                    let probe = *probe;
                    self.end_probe(now, &probe, est, p);
                }
            }
        }
        self.refresh(now, ev.in_flight, est, p)
    }

    /// A round trip of the pipe measured outside `PIPE_ACK`: the response to
    /// the `QX_PING` request of a single pipe's first record, which waited
    /// behind nothing and was answered at once, unlike the first `PIPE_ACK`,
    /// which may wait the peer's `zmux_max_ack_delay`.
    pub(crate) fn ping_sample(
        &mut self,
        now: Instant,
        rtt: Duration,
        est: &mut PathState,
        p: &Params,
    ) {
        let a_time = p.slack_time(est.peak());
        let u = est.delay_sample(rtt, None, true, now);
        self.judge_base(u, rtt, None, a_time, now, est, p);
    }

    /// Judges the base by a round trip `rtt`, which the pipe's own queue sees
    /// as `u`. Of it, `own` bytes were this end's; none for a ping.
    #[allow(
        clippy::too_many_arguments,
        reason = "one measurement and the state it is judged by"
    )]
    fn judge_base(
        &mut self,
        u: Duration,
        rtt: Duration,
        own: Option<u64>,
        a_time: Duration,
        now: Instant,
        est: &mut PathState,
        p: &Params,
    ) {
        let base = est.base_or_smoothed();
        let explained = u <= (base + p.budget) * 2 + a_time;
        if explained {
            self.explained_at = now;
        }
        // Where the window holds the rate down, A / R grows as fast as the delay
        // and explains any rise of the base. Judge the round trip without it. A
        // delay that a probe found to be a queue needs no second one, until it
        // falls or meets a packet that went alone. A rise and a probe change the
        // flight, and a fall in them says nothing.
        if own.is_some_and(|own| own <= served(est.peak(), base) / 2) {
            self.clear_at = now;
        }
        let low = base + p.budget + (base / BASE_TOLERANCE).max(GRANULARITY);
        let settled = !matches!(
            self.mode,
            Mode::Rise { .. } | Mode::Probe(_) | Mode::Check(_)
        );
        if u <= low && settled || u > low && own.is_some_and(|own| own <= PACKET) {
            self.tested = Duration::ZERO;
        }
        if u <= low.max(self.tested + self.tested / BASE_TOLERANCE) {
            self.low_at = Some(now);
        }
        // Without pacing the window itself keeps up to its second half
        // standing, so that delay does not question the reference.
        if u <= base + p.budget + a_time + base / BASE_TOLERANCE || self.unpaced && explained {
            self.near_at = now;
            est.renew_base(rtt, now);
        }
    }

    /// A round trip ended: the growth of the rate, and the rate bound
    /// follows a path that recovered.
    fn round_ended(&mut self, now: Instant, est: &mut PathState, p: &Params, a_time: Duration) {
        let sampled = std::mem::take(&mut self.round_max);
        let quiet = est.standing() <= p.budget + a_time;
        if let Mode::Rise { before, .. } = self.mode
            && !quiet
        {
            // The queue grows: the path carries no more.
            self.end_rise(before, now, est);
        }
        // As in BBR, rounds without a bottleneck sample (limited by the
        // application) say nothing of the path.
        if sampled > 0.0 {
            match &mut self.mode {
                Mode::Startup(growth) => {
                    if matches!(growth.round(est.peak()), Step::Full) {
                        self.mode = Mode::Drain;
                    }
                }
                Mode::Rise { growth, before } => {
                    let (before, known) = (*before, growth.full > 0.0);
                    match growth.round(est.peak()) {
                        Step::Grew if known => (self.doubt, self.own) = (Duration::ZERO, 0),
                        Step::Full => self.end_rise(before, now, est),
                        Step::Grew | Step::Flat => {}
                    }
                }
                _ => {}
            }
        }
        self.climb(now, est);
        if quiet
            && let Some(rate) = est.rate_mut()
            && rate.limit().is_some()
        {
            rate.raise_limit(sampled);
        }
    }

    /// Follows a path that became faster: a round whose rate grew while the
    /// path had room asks for more at once, and not a gain cycle later. What a
    /// round sends shows in the next one, so the second without growth ends it.
    fn climb(&mut self, now: Instant, est: &PathState) {
        let rate = est.peak();
        let Some((at, before)) = self.round.replace((now, rate)) else {
            return;
        };
        let since = |t: Option<Instant>| t.is_some_and(|t| t >= at);
        let grew = rate > before && since(est.open_at());
        match &mut self.mode {
            Mode::Cruise(_) if grew && !since(est.busy_at()) => {
                self.mode = Mode::Climb {
                    since: now,
                    queue: est.standing(),
                    flat: false,
                };
            }
            Mode::Climb { flat: true, .. } if !grew => {
                self.mode = Mode::Cruise(Cycle::down(now));
            }
            Mode::Climb { flat, .. } => *flat = !grew,
            _ => {}
        }
    }

    /// Returns to the cruise. Where the rate did not grow, it was the path's,
    /// and the time of our own bytes at that rate is no propagation.
    fn end_rise(&mut self, before: Duration, now: Instant, est: &mut PathState) {
        self.mode = Mode::Cruise(Cycle::down(now));
        if self.own > 0 {
            est.lower_base(time_at(self.own, est.peak()), before, now);
        }
    }

    /// Leaves `d`, a time until `now` with nothing in flight, out of the
    /// spans a probe waits for. It took no sample, so it does not show that
    /// the base rose, and a probe would hold the first data after it to a
    /// fraction of the rate. After a pause that outlived the rate the next
    /// sample decides.
    pub(crate) fn idle(&mut self, now: Instant, d: Duration, est: &mut PathState) {
        for at in [
            Some(&mut self.near_at),
            self.low_at.as_mut(),
            Some(&mut self.explained_at),
            Some(&mut self.clear_at),
        ]
        .into_iter()
        .flatten()
        {
            *at = now.min(saturating_deadline(*at, d));
        }
        if let Some(rate) = est.rate_mut().filter(|rate| rate.outlived(now)) {
            rate.forget_samples();
            self.resumed = true;
            // The base is as old as the rate. Unless a round trip shows that
            // it still holds, the cruise starts with a probe.
            self.low_at = None;
            (self.doubt, self.tested) = (Duration::ZERO, Duration::ZERO);
            self.mode = Mode::Startup(Growth::default());
        }
    }

    /// Starts a probe when no sample was near the base for 10 s, none
    /// within what the window can queue for max(1 s, 8 x `RTT_base`), or none
    /// that denies a rise of the base for three times that. A base that only our
    /// own queue may hold up is checked instead.
    fn maybe_probe(&mut self, now: Instant, ev: &AckEvent<'_>, est: &PathState) {
        let base = est.base_or_smoothed();
        let mut span = Self::explained_span(base);
        if self.unpaced {
            // A window without pacing waits for the reports to return.
            span = span.max(self.rev_only.saturating_mul(EXPLAINED_BASES));
        }
        let past = |at: Instant| now.saturating_duration_since(at);
        let far = past(self.near_at) >= BASE_SPAN
            || self
                .low_at
                .is_none_or(|at| past(at) >= self.doubt.max(span * RISING_SPANS));
        if !far && past(self.explained_at) < span {
            if self.check_due(now) && !ev.others_probe && est.reference().is_some() {
                self.mode = Mode::Check(Check::new(now, base, est));
            }
            return;
        }
        self.mode = Mode::Probe(Probe {
            since: now,
            length: PROBE_MIN.max(est.srtt),
            start_sent: ev.sent,
            drained_at: (ev.acked >= ev.sent).then_some(now),
            old_base: base,
            delay: base + est.standing(),
            rate: est.peak(),
            after_drain: None,
            after_fwd: None,
            r_q: est.recent_rate(now),
        });
    }

    fn explained_span(base: Duration) -> Duration {
        EXPLAINED_SPAN.max(base.saturating_mul(EXPLAINED_BASES))
    }

    /// Ends a check of the base once the round trip of its write is back. A
    /// shorter one has become the base, and can still be too long.
    fn check_base(
        &mut self,
        now: Instant,
        mut check: Check,
        ev: &AckEvent<'_>,
        est: &PathState,
        p: &Params,
    ) {
        let measured = check.drained.is_some_and(|(at, _)| {
            let rtt = ev.sample.rtt.as_ref();
            rtt.is_some_and(|rtt| rtt.sent_at >= at)
        });
        if measured || ev.acked >= ev.sent {
            let base = est.base_or_smoothed();
            let error = (check.base / BASE_TOLERANCE).max(GRANULARITY);
            if base.saturating_add(error) >= check.base {
                self.clear_at = now;
                self.mode = Mode::Cruise(Cycle::start(now));
                return;
            }
            check = Check::new(now, base, est);
        }
        self.mode = Mode::Check(check);
        if check.drained.is_none() && ev.in_flight <= self.window(est, p) {
            check.drained = Some((now, ev.sent));
            self.mode = Mode::Check(check);
        }
    }

    /// The probe is over: the base is measured again, unless a byte sent
    /// after the old queue was gone came back near the old base, which
    /// shows the queue was the sender's and the path slower: then the
    /// old base stays and `R_lo` = `r_q`.
    fn end_probe(&mut self, now: Instant, probe: &Probe, est: &mut PathState, p: &Params) {
        let old = probe.old_base;
        // A rate that did not fall leaves the delay to the path: an old base
        // holds the rate down until A / R explains any delay.
        let slower = probe.r_q.filter(|&r_q| {
            r_q * FULL_GROWTH < probe.rate
                && probe
                    .after_drain
                    .is_some_and(|u| u <= old + p.budget + p.slack_time(r_q))
        });
        // Each probe costs a round trip. Until one leads to a faster rate, the
        // delay is not that of the base, and the next one waits twice as long.
        let waited = self.doubt.max(Self::explained_span(old) * RISING_SPANS);
        self.doubt = BASE_SPAN.min(waited * 2);
        (self.near_at, self.explained_at, self.low_at) = (now, now, Some(now));
        self.clear_at = now;
        self.tested = probe.delay;
        self.mode = Mode::Cruise(Cycle::start(now));
        if let Some(r_q) = slower {
            if let Some(rate) = est.rate_mut() {
                rate.set_limit(r_q, now);
            }
            est.set_base(old, now);
        } else if let Some(u) = probe.after_drain {
            est.probed_base(u, probe.after_fwd, now);
            if u > old {
                // The old base held the rate down. Its window grows with what
                // the path delivers, and only while that leaves no queue.
                self.mode = Mode::Rise {
                    growth: Growth::default(),
                    before: old,
                };
            }
        }
    }
}

#[cfg(test)]
mod tests;
