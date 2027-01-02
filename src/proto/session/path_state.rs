//! What is known of the path under an outbound pipe: its round trips, the
//! round trip without the pipe's own queue, its rate and how far its arrivals
//! stray. Everything that asks about a path reads it here. A change of the
//! path retires it as a whole.

use std::time::{Duration, Instant};

use super::estimator::INITIAL_RTT;
use super::filter::{MinFilter, SlidingMax, smooth_rtt};
use super::limiter::GRANULARITY;
use super::rate::{Rate, ServiceReading, Validity, per_second, time_at};
use super::service::PACKET;
use crate::util::{f64_of, saturating_deadline, u64_sat};

/// Bottleneck rate samples are kept for max(500 ms, 4 x the base).
const RQ_SPAN: Duration = Duration::from_millis(500);
const RQ_BASES: u32 = 4;

/// Four RMS deviations bound a residual without assuming a Gaussian clock.
/// After enough samples for a standard error of one quarter of the RMS, one
/// round of them has an influence of two RMS deviations at most.
const CLOCK_SIGMA: f64 = 4.0;
const CLIP_SIGMA: f64 = 2.0;
const CONFIDENCE: u32 = 16;

fn signed(d: Duration) -> i64 {
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

fn nanos(d: Duration) -> f64 {
    f64_of(u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// The time between two trials that cost `cost` each, when the service has
/// held for `held`: it balances that cost against the mean delay of finding a
/// change. `cost` is also the earliest time a trial can report its outcome.
pub(super) fn trial_interval(cost: Duration, held: Duration) -> Duration {
    let mean = (2.0 * cost.as_secs_f64() * held.as_secs_f64()).sqrt();
    cost.max(Duration::try_from_secs_f64(mean).unwrap_or(Duration::MAX))
}

/// The least round trip while it is current.
#[derive(Debug, Clone, Copy)]
struct Least {
    rtt: Duration,
    valid: Validity,
    /// The least sample since the minimum was last seen. It takes over when
    /// the minimum expires, once it includes a write after the first report.
    next: Option<Next>,
}

#[derive(Debug, Clone, Copy)]
struct Next {
    rtt: Duration,
    at: Instant,
    since: Instant,
    independent: bool,
}

impl Least {
    /// Samples within `error` agree, and the next one is due within `term`.
    fn sample(&mut self, rtt: Duration, now: Instant, error: Duration, term: Duration) {
        if rtt <= self.rtt {
            let same = self.rtt.abs_diff(rtt) <= error;
            let since = if same { self.valid.changed } else { now };
            (self.rtt, self.next) = (rtt, None);
            self.valid.adopt(now, since, term);
            return;
        }
        if rtt.abs_diff(self.rtt) <= error {
            self.next = None;
            self.valid.renew(now, term);
            return;
        }
        let holds = self.valid.holds(now);
        let mut next = match self.next {
            Some(x) if !(x.independent && holds && now.saturating_duration_since(x.at) >= term) => {
                x
            }
            _ => Next {
                rtt,
                at: now,
                since: now,
                independent: false,
            },
        };
        if rtt <= next.rtt.saturating_add(error) {
            (next.rtt, next.at) = (next.rtt.min(rtt), now);
        }
        next.independent |= now.saturating_duration_since(next.since) >= rtt;
        self.next = Some(next);
        if next.independent && !holds {
            (self.rtt, self.next) = (next.rtt, None);
            self.valid.adopt(now, next.since, term);
        }
    }
}

/// The write whose arrival the next one is compared with.
#[derive(Debug, Clone, Copy)]
pub(super) struct DeliveryPoint {
    pos: u64,
    size: u64,
    sent: Instant,
    /// See [`Arrival::stamp`].
    stamp: u64,
    timed: bool,
    rtt: Duration,
    clear: bool,
}

/// An acknowledged write on the arrival clock.
#[derive(Debug, Clone, Copy)]
pub(super) struct Arrival {
    /// Its end and its size in send order.
    pub(super) pos: u64,
    pub(super) size: u64,
    pub(super) sent: Instant,
    /// When the peer received it, in microseconds on its own clock.
    pub(super) peer: Option<u64>,
    /// The same on the local clock, less what the peer waited.
    pub(super) local: Instant,
    /// The bytes unacknowledged ahead of it when it was sent, and what the
    /// service needed for those of a burst.
    pub(super) backlog: u64,
    pub(super) ahead: Duration,
    /// The last completed delivery when it was sent.
    pub(super) origin: Option<DeliveryPoint>,
    /// It went into an empty pipe.
    pub(super) clear: bool,
    /// The application or the peer's credit limited what was sent.
    pub(super) limited: bool,
}

impl Arrival {
    fn rtt(&self) -> Duration {
        self.local.saturating_duration_since(self.sent)
    }
}

/// How a lane's arrivals lie beyond the reference, by its last one.
#[derive(Debug, Clone, Copy)]
pub(super) struct LaneOffset {
    lag: i64,
    valid: Validity,
}

/// The round trip without the pipe's own queue.
#[derive(Debug, Clone, Copy)]
struct Base {
    rtt: Duration,
    /// What it was when the path last changed.
    from: Duration,
    valid: Validity,
    /// A ping gave it, which has no forward delay.
    ping: bool,
}

/// The propagation of a path, for the one-way delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Propagation {
    pub(super) rtt: Duration,
    /// The forward delay in nanoseconds with the offset of the peer's clock,
    /// which all paths share.
    pub(super) forward: Option<i64>,
}

/// The first delivery that ended the last stall, as long as no other has shown
/// the service since.
#[derive(Debug, Clone, Copy, Default)]
struct LateDelivery {
    /// Counts the suspicions of the pipe.
    stall: u64,
    /// 0 for none.
    rate: f64,
    /// When such deliveries last lowered the proven service.
    lowered: Option<Instant>,
}

/// What only a pipe that carries data has to know: allocated with the first.
#[derive(Debug, Clone)]
struct Flow {
    rate: Rate,
    base: Option<Base>,
    /// The smallest forward delay, an unknown clock offset included, kept as
    /// the base is.
    forward: Option<i64>,
    /// The forward view of the round trip, and the round trip itself, over
    /// max(half the smoothed one, the time since the last sample).
    recent: MinFilter,
    recent_raw: MinFilter,
    last_sample: Option<Instant>,
    /// The excess of the round trip over its forward view, in nanoseconds,
    /// over the last loop.
    reverse: SlidingMax,
    bottleneck: SlidingMax,
    /// The least rate shown last. Idle time ends a reading, not the service.
    proven: f64,
    late: LateDelivery,
    /// When stream data was last acknowledged.
    carried_at: Option<Instant>,

    // The arrival clock.
    /// What local stamps count from.
    epoch: Instant,
    last: Option<DeliveryPoint>,
    /// The one before it.
    previous: Option<DeliveryPoint>,
    /// When an interval last showed a busy path, and one that takes more.
    busy_at: Option<Instant>,
    open_at: Option<Instant>,
    /// Until when the service needs for what was sent.
    busy_until: Instant,
    /// How far the arrivals of this round lie beyond the reference.
    lag: Option<(i64, i64)>,
    error: Duration,
    jitter: Duration,
    deviations: u32,
    /// Sends from here on form the next round of residuals.
    round_from: Instant,
    squares: f64,
    count: u32,
    /// The last round exceeded the error.
    beyond: bool,
}

impl Flow {
    fn new(now: Instant) -> Self {
        Self {
            rate: Rate::new(),
            base: None,
            forward: None,
            recent: MinFilter::default(),
            recent_raw: MinFilter::default(),
            last_sample: None,
            reverse: SlidingMax::default(),
            bottleneck: SlidingMax::default(),
            proven: 0.0,
            late: LateDelivery::default(),
            carried_at: None,
            epoch: now,
            last: None,
            previous: None,
            busy_at: None,
            open_at: None,
            busy_until: now,
            lag: None,
            error: Duration::ZERO,
            jitter: Duration::ZERO,
            deviations: 0,
            round_from: now,
            squares: 0.0,
            count: 0,
            beyond: false,
        }
    }

    fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.rate.heap_bytes()
            + self.recent.heap_bytes()
            + self.recent_raw.heap_bytes()
            + self.reverse.memory()
            + self.bottleneck.memory()
    }

    /// Adds a residual of a write `sent` then. A round trip of residuals is
    /// one observation, judged by the estimate before it.
    fn variation(&mut self, now: Instant, sent: Instant, delta: Duration, resolution: Duration) {
        let square = nanos(delta) * nanos(delta);
        if self.deviations == 0 {
            (self.squares, self.count, self.round_from) = (square, 1, now);
            self.close_round(resolution);
            return;
        }
        if sent >= self.round_from {
            if self.count > 0 {
                self.close_round(resolution);
            }
            self.round_from = now;
        }
        self.squares += square;
        self.count = self.count.saturating_add(1);
    }

    /// Closes a round. One large round may be an outlier and has limited
    /// influence, a second in a row is the error of the path.
    fn close_round(&mut self, resolution: Duration) {
        let error = nanos(self.error);
        let clip = error * CLIP_SIGMA / CLOCK_SIGMA;
        let mut rms = (self.squares / f64::from(self.count)).sqrt();
        let beyond = self.deviations >= CONFIDENCE && rms > clip;
        if beyond && !self.beyond {
            rms = clip;
        }
        self.beyond = beyond;
        let total = self.deviations.saturating_add(self.count);
        let weight = f64::from(self.count) / f64::from(total);
        self.deviations = total.min(CONFIDENCE);
        let bound = CLOCK_SIGMA * rms;
        let variance = (1.0 - weight) * error * error + weight * bound * bound;
        self.error = resolution.max(Duration::from_nanos(u64_sat(variance.sqrt())));
        (self.squares, self.count) = (0.0, 0);
    }

    /// Whether a propagation of `rtt` is still that of the path as it was last
    /// seen to change. Any packet that slips in ahead of ours delays it by its
    /// own service, so less than that shows no other path.
    fn same_path(&self, rtt: Duration) -> bool {
        let own = self.rate.proven().map(|rate| time_at(PACKET, rate));
        let slack = self.error.saturating_add(own.unwrap_or_default());
        self.base.is_some_and(|b| rtt.abs_diff(b.from) <= slack)
    }

    fn stamp(&self, a: &Arrival) -> u64 {
        let local = || a.local.saturating_duration_since(self.epoch).as_nanos();
        a.peer
            .unwrap_or_else(|| u64::try_from(local()).unwrap_or(u64::MAX))
    }

    /// The time between the arrivals of `b` and `a`, 0 on different clocks.
    fn interval(&self, a: &Arrival, b: &DeliveryPoint) -> Duration {
        if a.peer.is_some() != b.timed {
            return Duration::ZERO;
        }
        let n = self.stamp(a).saturating_sub(b.stamp);
        if b.timed {
            Duration::from_micros(n)
        } else {
            Duration::from_nanos(n)
        }
    }

    /// The common quantum of the delivery and the send interval. ACK Delay has
    /// microsecond resolution, and the driver tick bounds what scheduling adds.
    fn resolution(&self, a: &Arrival, b: Option<DeliveryPoint>) -> Duration {
        let tick = |a: Duration, b: Duration| {
            let (mut a, mut b) = (a.as_nanos(), b.as_nanos());
            while b != 0 {
                (a, b) = (b, a % b);
            }
            Duration::from_nanos(u64::try_from(a).unwrap_or(u64::MAX))
        };
        let micro = Duration::from_micros(1);
        match b.filter(|b| a.peer.is_some() == b.timed) {
            None => micro,
            Some(b) => {
                let sent = span(a.sent, b.sent);
                tick(tick(GRANULARITY, self.interval(a, &b)), sent).max(micro)
            }
        }
    }

    fn dispersion(&mut self, now: Instant, a: &Arrival, prev: &DeliveryPoint, lane: bool) {
        let resolution = self.resolution(a, Some(*prev));
        let step = self.interval(a, prev);
        let gap = a.sent.saturating_duration_since(prev.sent);
        if !lane && (a.sent < prev.sent || gap >= prev.rtt) {
            return;
        }
        // Without a rate a growing queue looks like an error. Arrivals closer
        // than their handoffs still show one.
        let Some(rate) = self.rate.proven() else {
            if !lane && step <= gap {
                self.variation(now, a.sent, gap.saturating_sub(step), resolution);
            }
            return;
        };
        let mut error = step.abs_diff(time_at(a.pos - prev.pos, rate));
        if !lane {
            let sizes = signed(time_at(prev.size, rate)) - signed(time_at(a.size, rate));
            let off = signed(step).saturating_sub(signed(gap));
            let least = off
                .unsigned_abs()
                .min(off.saturating_add(sizes).unsigned_abs());
            error = error.min(Duration::from_nanos(least));
        }
        self.variation(now, a.sent, error, resolution);
    }
}

/// The time between two instants in either order.
fn span(a: Instant, b: Instant) -> Duration {
    a.saturating_duration_since(b)
        .max(b.saturating_duration_since(a))
}

/// The state of the path under an outbound pipe.
#[derive(Debug, Clone)]
pub(crate) struct PathState {
    pub(crate) srtt: Duration,
    pub(crate) rttvar: Duration,
    pub(crate) latest: Option<Duration>,
    /// Whether a round trip was measured (else the initial values apply).
    pub(crate) sampled: bool,
    pub(crate) last_sample: Option<Instant>,
    least: Option<Least>,
    /// The peer's maximum ACK delay.
    peer_delay: Duration,
    flow: Option<Box<Flow>>,
    /// Round trips: one ends when a byte sent after it began is acknowledged.
    pub(crate) round: u64,
    pub(crate) round_end: u64,
    pub(crate) delivered_time: Instant,
    pub(crate) first_sent_time: Instant,
    pub(super) delivery_version: u64,
    /// Until this position is acknowledged, a window spans a hold of this
    /// endpoint while data waited.
    held_until: u64,
    pub(super) delivered: Option<super::delivery::Latest>,
    /// The delivery window, allocated with the first one opened and given
    /// back by an idle pipe. Only a multipath session and one that reports
    /// pipe quality open any.
    pub(super) window: Option<Box<super::delivery::Window>>,
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fixture: Option<Box<super::estimator::FixtureEstimates>>,
}

impl PathState {
    pub(super) const RATE_COST: usize = Rate::COST;

    pub(crate) fn new(initial_rtt: Duration, now: Instant) -> Self {
        Self {
            srtt: initial_rtt,
            rttvar: initial_rtt / 2,
            latest: None,
            sampled: false,
            last_sample: None,
            least: None,
            peer_delay: Duration::from_millis(crate::proto::params::DEFAULT_MAX_ACK_DELAY_MS),
            flow: None,
            round: 0,
            round_end: 0,
            delivered_time: now,
            first_sent_time: now,
            delivery_version: 0,
            held_until: 0,
            delivered: None,
            window: None,
            #[cfg(any(test, feature = "test-hooks"))]
            fixture: None,
        }
    }

    /// Nothing is known about the path any more; the round up to `sent`
    /// still measures the former one.
    pub(super) fn restart(&mut self, initial_rtt: Duration, sent: u64, now: Instant) {
        let old = std::mem::replace(self, Self::new(initial_rtt, now));
        #[cfg(any(test, feature = "test-hooks"))]
        {
            self.fixture = old.fixture;
        }
        self.delivery_version = old.delivery_version + 1;
        self.round = old.round;
        self.round_end = sent;
        self.peer_delay = old.peer_delay;
        self.held_until = old.held_until;
        if old.flow.is_some() {
            self.carry_data(now);
        }
        // An open window would span both paths.
        self.window = old.window;
        self.discard_window();
    }

    /// The pipe carries data: from now on its rate and arrivals are measured.
    pub(super) fn carry_data(&mut self, now: Instant) {
        self.flow.get_or_insert_with(|| Box::new(Flow::new(now)));
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.flow.as_deref().map_or(0, Flow::heap_bytes)
    }

    #[cfg(feature = "test-hooks")]
    pub(super) fn rate_bytes(&self) -> usize {
        self.flow.as_deref().map_or(0, |f| f.rate.heap_bytes())
    }

    pub(crate) fn release_idle(&mut self, now: Instant) {
        let (rates, excess) = (self.recent_rate_span(), self.loop_span());
        if let Some(f) = self.flow.as_deref_mut() {
            f.rate.release_idle();
            f.bottleneck.release(now, rates);
            f.reverse.release(now, excess);
        }
    }

    // ---- delivery windows ----------------------------------------------------------

    /// The latest delivery sample.
    pub(super) fn ack_delivery(&self) -> Option<super::AckDelivery> {
        self.delivered.map(super::delivery::Latest::sample)
    }

    /// Whether the delivery window examines an advance at `now` that ends no
    /// round trip.
    pub(super) fn window_due(&self, now: Instant) -> bool {
        self.window.as_ref().is_none_or(|w| w.due(now))
    }

    pub(super) fn discard_window(&mut self) {
        if let Some(w) = &mut self.window {
            w.discard();
        }
    }

    /// Whether what is acknowledged up to `cum` was sent before or while this
    /// endpoint held data back.
    pub(super) fn held_at(&self, cum: u64) -> bool {
        cum < self.held_until
    }

    /// Data waits, after the bytes up to `sent`, for this endpoint's limiter or
    /// shaper: no window shows a rate until bytes sent after the hold arrive.
    /// A probe of the limiter must not end the last rate shown, which lives on
    /// until a window can confirm it: through the probe, the round trip that
    /// brings the gap back with the window it falls in, and the next window.
    /// Whether it does.
    pub(super) fn hold_delivery(
        &mut self,
        sent: u64,
        probe_end: Option<Instant>,
        now: Instant,
    ) -> bool {
        self.held_until = sent + 1;
        if let Some(w) = &mut self.window {
            w.hold();
        }
        let (Some(end), Some(last)) = (probe_end, self.ack_delivery()) else {
            return false;
        };
        if last.load != super::DeliveryLoad::Backlogged || !last.current(now, None) {
            return false;
        }
        let term = self.term(last.delivered, f64_of(last.bytes_per_second), now);
        let until = saturating_deadline(end, last.interval.saturating_add(term));
        self.delivered.as_mut().is_some_and(|d| d.prolong(until))
    }

    /// Stream data was acknowledged.
    pub(super) fn note_carried(&mut self, now: Instant) {
        if let Some(f) = self.flow_mut() {
            f.carried_at = Some(now);
        }
    }

    pub(super) fn carried_at(&self) -> Option<Instant> {
        self.flow.as_deref()?.carried_at
    }

    // ---- round trips ---------------------------------------------------------------

    /// An RTT sample (RFC 9002 Section 5.3) with the peer's ACK Delay,
    /// already capped; returns the adjusted RTT. A `quiet` sample (taken
    /// while a multipath session is quiet) enters the minimum only while it
    /// has no value.
    pub(crate) fn rtt_sample(
        &mut self,
        latest: Duration,
        ack_delay: Duration,
        quiet: bool,
        now: Instant,
    ) -> Duration {
        let (error, term) = (self.error(), self.report_term(latest));
        self.latest = Some(latest);
        self.last_sample = Some(now);
        #[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
        if let Some(fixture) = &mut self.fixture {
            fixture.fixture_rtt_validity = None;
        }
        let least = if let Some(least) = &mut self.least {
            if !quiet {
                least.sample(latest, now, error, term);
            }
            least.rtt
        } else {
            self.least = Some(Least {
                rtt: latest,
                valid: Validity::new(now, term),
                next: None,
            });
            latest
        };
        let adjusted = latest
            .checked_sub(ack_delay)
            .filter(|&rtt| rtt >= least)
            .unwrap_or(latest);
        let prev = self.sampled.then_some((self.srtt, self.rttvar));
        (self.srtt, self.rttvar) =
            smooth_rtt(prev.map(|p| p.0), prev.map(|p| p.1), adjusted, latest);
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(replay) = self.replay() {
            self.srtt = replay.srtt;
            self.rttvar = replay.rttvar;
        }
        self.sampled = true;
        adjusted
    }

    /// The least round trip, whatever its age.
    pub(crate) fn min_rtt(&self) -> Option<Duration> {
        self.least.map(|l| l.rtt)
    }

    pub(crate) fn inflated(&self) -> bool {
        self.min_rtt()
            .is_some_and(|m| !m.is_zero() && self.srtt.saturating_sub(m) >= m.saturating_mul(4))
    }

    /// How long the report of what arrived may take, frozen at STREAM handoff:
    /// half a round trip, its variation, of which a `known` service explains no
    /// more than that, and the peer's delay.
    pub(super) fn confirmation_return(&self, known: bool, peer_mad: Duration) -> Duration {
        let half_rtt = self.srtt / 2;
        let deviation = self.rttvar;
        #[cfg(any(test, feature = "test-hooks"))]
        let deviation = self.replay().map_or(deviation, |replay| replay.deviation);
        half_rtt
            .saturating_add(if known {
                deviation.min(half_rtt)
            } else {
                deviation
            })
            .saturating_add(peer_mad)
    }

    /// The PTO (RFC 9002 Section 6.2.1).
    pub(crate) fn pto(&self, peer_max_ack_delay: Duration) -> Duration {
        super::estimator::pto(self.srtt, self.rttvar, peer_max_ack_delay)
    }

    // ---- readings ------------------------------------------------------------------

    /// How far off the estimate of an arrival may be, 0 before the first.
    pub(super) fn error(&self) -> Duration {
        #[cfg(any(test, feature = "test-hooks"))]
        if self.replay().is_some() {
            return Duration::ZERO;
        }
        self.flow.as_deref().map_or(Duration::ZERO, |f| f.error)
    }

    fn jitter(&self) -> Duration {
        #[cfg(any(test, feature = "test-hooks"))]
        if self.replay().is_some() {
            return Duration::ZERO;
        }
        self.flow.as_deref().map_or(Duration::ZERO, |f| f.jitter)
    }

    /// The error shared by all users of the arrival clock. A path needs at
    /// least one independent residual to qualify an estimate.
    pub(super) fn arrival_error(&self) -> Option<Duration> {
        #[cfg(any(test, feature = "test-hooks"))]
        if self.replay().is_some() {
            return Some(Duration::ZERO);
        }
        let f = self.flow.as_deref()?;
        (f.deviations > 0).then_some(f.error)
    }

    /// The round trip without the pipe's own queue while it holds.
    fn base(&self, now: Instant) -> Option<Duration> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(replay) = self.replay() {
            return Some(replay.base);
        }
        let base = self.flow.as_deref()?.base?;
        base.valid.holds(now).then_some(base.rtt)
    }

    /// The path without a queue while that is known, and since and until when.
    pub(super) fn propagation(&self, now: Instant) -> Option<(Propagation, Validity)> {
        let (rtt, valid) = self.base_reading().filter(|(_, v)| v.holds(now))?;
        let forward = self.flow.as_deref()?.forward;
        Some((Propagation { rtt, forward }, valid))
    }

    /// What the one-way delay follows at `now`.
    pub(super) fn delays(&self, now: Instant) -> (Option<Duration>, Option<Propagation>) {
        (self.min_rtt(), self.propagation(now).map(|(path, _)| path))
    }

    /// The base when it was last confirmed, and how long it stands.
    pub(super) fn base_reading(&self) -> Option<(Duration, Validity)> {
        self.flow.as_deref()?.base.map(|b| (b.rtt, b.valid))
    }

    /// The base, or the smoothed round trip before there is one.
    pub(super) fn base_or_smoothed(&self) -> Duration {
        self.reference().unwrap_or(self.srtt)
    }

    /// The base whatever its age.
    pub(super) fn reference(&self) -> Option<Duration> {
        self.flow.as_deref()?.base.map(|b| b.rtt)
    }

    /// The propagation of the path or what includes it: the round trip of its
    /// shortest write, else of the last one with the queue it met.
    pub(super) fn transit(&self, now: Instant) -> Option<Duration> {
        self.base(now)
            .or_else(|| {
                let least = self.least.filter(|l| l.valid.holds(now))?;
                Some(least.rtt)
            })
            .or(self.latest)
    }

    /// The time until `n` bytes sent at `rate` are reported.
    pub(super) fn confirmation_at(&self, n: u64, rate: f64, now: Instant) -> Duration {
        let served = if n == 0 {
            Duration::ZERO
        } else {
            time_at(n, rate)
        };
        self.base(now)
            .unwrap_or(3 * INITIAL_RTT)
            .saturating_add(served)
            .saturating_add(self.reported_within())
    }

    /// How long a receipt may stay unreported.
    pub(super) fn reported_within(&self) -> Duration {
        self.peer_delay.saturating_add(self.jitter())
    }

    /// The same by the service proven. Without one only a packet has a bound.
    /// The bytes include what is outstanding ahead of them.
    pub(super) fn confirmation(&self, n: u64, now: Instant) -> Option<Duration> {
        let low = self.service(now).low;
        if low > 0.0 {
            Some(self.confirmation_at(n, low, now))
        } else {
            (n <= PACKET).then(|| self.confirmation_at(0, 1.0, now))
        }
    }

    /// The least life of evidence over `n` bytes: the next delivery of its size
    /// has to be able to confirm it.
    pub(super) fn term(&self, n: u64, rate: f64, now: Instant) -> Duration {
        self.confirmation_at(n, rate, now)
            .saturating_add(self.error())
    }

    /// The same for a round trip, which includes its own service.
    fn report_term(&self, rtt: Duration) -> Duration {
        rtt.saturating_add(self.peer_delay)
            .saturating_add(self.jitter())
            .saturating_add(self.error())
    }

    /// What deliveries have shown about the service.
    pub(super) fn service(&self, now: Instant) -> ServiceReading {
        #[cfg(any(test, feature = "test-hooks"))]
        if self.replay().is_some() {
            // The script gives the whole time; the service takes none.
            return ServiceReading {
                known: true,
                rate: 1e15,
                low: 1e15,
                high: 1e15,
                valid: Some(Validity::new(now, super::estimator::RATE_WINDOW)),
                ..ServiceReading::UNKNOWN
            };
        }
        self.flow
            .as_deref()
            .map_or(ServiceReading::UNKNOWN, |f| f.rate.service(now))
    }

    /// How long the service has held.
    pub(super) fn service_held(&self) -> Duration {
        self.flow
            .as_deref()
            .map_or(Duration::ZERO, |f| f.rate.stable())
    }

    /// How long the round trip of the path takes an acknowledgement. The round
    /// trips since the least one was last seen count as well: the path may have
    /// become longer.
    pub(super) fn own_round(&self, now: Instant) -> Option<Duration> {
        #[cfg(any(test, feature = "test-hooks"))]
        if self.replay().is_some() {
            // The script gives no round trip of the path alone.
            return None;
        }
        let transit = self.transit(now)?;
        let next = self.least.and_then(|l| l.next).map(|next| next.rtt);
        Some(self.report_term(transit.max(next.unwrap_or_default())))
    }

    /// The least rate shown last, whatever its age: 0 for none.
    pub(super) fn proven_low(&self, now: Instant) -> f64 {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(rate) = self.fixture.as_ref().and_then(|f| f.proven) {
            return rate;
        }
        self.shown_low(now)
            .unwrap_or_else(|| self.flow.as_deref().map_or(0.0, |f| f.proven))
    }

    /// The delivery rate as a measurement of the path: none before a
    /// bottleneck sample.
    pub(super) fn capacity(&self, now: Instant) -> super::reading::Reading<u64> {
        let rate = self.flow.as_deref().map(|f| &f.rate);
        rate.and_then(|r| r.measured().map(|v| (r, v)))
            .map(|(r, v)| {
                let value = u64_sat(r.value());
                super::reading::Reading::new(value, v.at, v.expires, Duration::ZERO, now).rate()
            })
            .unwrap_or_default()
    }

    /// `R_p` in bytes per second, the initial 1 MB/s before any sample.
    pub(crate) fn rate(&self) -> u64 {
        u64_sat(self.peak()).max(1)
    }

    pub(super) fn peak(&self) -> f64 {
        self.flow
            .as_deref()
            .map_or(super::rate::INITIAL_RATE, |f| f.rate.value())
    }

    /// `R_p` once a sample gave it.
    pub(super) fn proven_rate(&self) -> Option<f64> {
        self.flow.as_deref()?.rate.proven()
    }

    // ---- the rate ------------------------------------------------------------------

    fn flow_mut(&mut self) -> Option<&mut Flow> {
        self.flow.as_deref_mut()
    }

    /// The rate that the limiter bounds and takes up again.
    pub(super) fn rate_mut(&mut self) -> Option<&mut Rate> {
        self.flow_mut().map(|f| &mut f.rate)
    }

    /// A delivery-rate sample of `n` bytes. Whether it is a bottleneck sample.
    pub(crate) fn rate_sample(
        &mut self,
        rate: f64,
        n: u64,
        sent: Instant,
        bottleneck: bool,
        now: Instant,
    ) -> bool {
        let (error, term) = (self.error(), self.term(n, rate, now));
        let turn = self.base_or_smoothed().saturating_add(self.peer_delay);
        let Some(f) = self.flow_mut() else {
            return false;
        };
        f.rate.delivered(rate, n, now, error, term);
        f.rate.sample(rate, n, (sent, now), bottleneck, turn, term)
    }

    /// A probe or an idle bubble cannot renew a stale peak. Only a qualifying
    /// data ACK can disprove it. This is never a limiter sample. `data` has the
    /// delay of that ACK, and the part of it that data queued ahead does not
    /// explain.
    pub(crate) fn reject_inflated(
        &mut self,
        rate: f64,
        data: Option<(Duration, Duration)>,
    ) -> bool {
        let Some(minimum) = self.min_rtt().filter(|_| self.inflated()) else {
            return false;
        };
        if let Some((delay, unexplained)) = data
            && unexplained.saturating_sub(minimum) >= minimum.saturating_mul(4)
            && let Some(f) = self.flow_mut()
        {
            f.rate.reject(rate, delay);
        }
        true
    }

    /// The path showed `rate` at least (tests).
    #[cfg(any(test, feature = "test-hooks"))]
    pub(super) fn show_rate(&mut self, rate: f64) {
        self.fixture.get_or_insert_default().proven = Some(rate);
    }

    /// The least rate that the present reading proves, unless late deliveries
    /// have disproved it since.
    fn shown_low(&self, now: Instant) -> Option<f64> {
        let service = self.service(now);
        let lowered = self.flow.as_deref().and_then(|f| f.late.lowered);
        service.proven().filter(|_| service.at() > lowered)
    }

    /// Notes the least rate proven. Each acknowledgement calls it, so that no
    /// reading is missed.
    pub(super) fn note_proven(&mut self, now: Instant) {
        let low = self.shown_low(now);
        if let (Some(f), Some(low)) = (self.flow_mut(), low) {
            f.proven = low;
        }
    }

    /// Takes `n` bytes delivered at `rate` that were sent before the suspicion
    /// numbered `stall`. One such delivery may measure an outage. When the next
    /// stall ends in the same way, the path has become slower: the faster of the
    /// two is proven.
    pub(super) fn delivered_late(&mut self, stall: u64, n: u64, rate: f64, now: Instant) {
        let Some(f) = self.flow_mut() else {
            return;
        };
        if n <= PACKET || f.late.stall == stall {
            return;
        }
        let faster = f.late.rate.max(rate);
        if f.late.rate > 0.0 && faster < f.proven {
            f.proven = faster;
            f.late.lowered = Some(now);
        }
        (f.late.stall, f.late.rate) = (stall, rate);
    }

    /// Takes `n` bytes delivered of which no stall held any.
    pub(super) fn delivered_in_time(&mut self, n: u64) {
        if let Some(f) = self.flow_mut().filter(|_| n > PACKET) {
            f.late.rate = 0.0;
        }
    }

    /// Opportunistic reinjection: the repair freezes eligibility and supplies
    /// no sample of the service.
    pub(crate) fn penalize(&mut self) {
        if let Some(f) = self.flow_mut() {
            (f.last, f.previous) = (None, None);
        }
    }

    /// Fixes the rate as one that has been measured for long enough, by data
    /// that also showed the path without a queue.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn serve(&mut self, rate: u64, now: Instant) {
        self.carry_data(now);
        if let Some(rtt) = self.min_rtt().filter(|_| self.reference().is_none()) {
            self.set_base(rtt, now);
        }
        let term = self
            .term(0, f64_of(rate), now)
            .max(super::estimator::RATE_WINDOW);
        if let Some(f) = self.flow_mut() {
            f.rate.serve(f64_of(rate), now, term);
        }
    }

    // ---- the arrival clock ---------------------------------------------------------

    /// A write of `n` bytes goes with `backlog` bytes unacknowledged ahead of
    /// it, into an empty pipe if `drained`: what the service needs for the
    /// bytes sent ahead of it in a burst, and the last completed delivery.
    pub(super) fn sent(
        &mut self,
        n: u64,
        backlog: u64,
        drained: bool,
        now: Instant,
    ) -> (Duration, Option<DeliveryPoint>) {
        let Some(f) = self.flow_mut() else {
            return (Duration::ZERO, None);
        };
        if drained {
            (f.last, f.previous) = (None, None);
            f.busy_until = now;
        }
        let Some(rate) = f.rate.proven() else {
            f.busy_until = now;
            return (Duration::ZERO, f.last);
        };
        let ahead = f
            .busy_until
            .saturating_duration_since(now)
            .min(time_at(backlog, rate));
        f.busy_until = saturating_deadline(now, ahead.saturating_add(time_at(n, rate)));
        (ahead, f.last)
    }

    /// How many bytes the rate measured now serves in `time`, if it is fresh.
    pub(super) fn served_in(&self, time: Duration, now: Instant) -> Option<u64> {
        let rate = &self.flow.as_deref()?.rate;
        rate.fresh(now)
            .then(|| u64_sat(rate.value() * time.as_secs_f64()))
    }

    /// Takes the arrival of one acknowledged write: how far it strays from the
    /// service, which bounds every other reading of time. The write is that
    /// of a `lane` whose reports come on their own. Without `data` it only
    /// shows the peer's delay.
    pub(super) fn observe(
        &mut self,
        now: Instant,
        a: &Arrival,
        lane: Option<&mut Option<LaneOffset>>,
        data: bool,
    ) {
        if a.rtt().is_zero() || a.size == 0 {
            return;
        }
        let Some(f) = self.flow_mut() else { return };
        f.error = f.error.max(Duration::from_micros(1));
        if !data {
            return;
        }
        self.slope(now, a, lane.is_some());
        let Some(f) = self.flow_mut() else { return };
        let prev = f.last.filter(|_| !a.clear);
        let resolution = f.resolution(a, prev);
        let timed = a.peer.is_some();
        let stamp = f.stamp(a);
        let newer = prev.filter(|p| p.timed == timed);
        if newer.is_none_or(|p| stamp > p.stamp) {
            if let Some(p) = newer.filter(|p| p.pos < a.pos) {
                f.dispersion(now, a, &p, lane.is_some());
            }
            f.last = Some(DeliveryPoint {
                pos: a.pos,
                size: a.size,
                sent: a.sent,
                stamp,
                timed,
                rtt: a.rtt(),
                clear: a.clear,
            });
        }
        if let Some(rate) = self.proven_rate() {
            self.lateness(now, a, lane, rate, resolution);
        }
    }

    /// The service as the slope between two delivery points. The peer's clock
    /// has to time them: the local one adds what the reports met on their way
    /// back. An arrival is measured against the point its write was sent from,
    /// or against the last one where the first flight has no point of its own.
    fn slope(&mut self, now: Instant, a: &Arrival, lane: bool) {
        let Some(f) = self.flow.as_deref().filter(|_| a.peer.is_some()) else {
            return;
        };
        let (prev, previous) = (f.last, f.previous);
        let mut from = a.origin.or_else(|| {
            previous
                .filter(|h| prev.is_none_or(|p| !p.clear) && h.sent <= a.sent)
                .or(prev)
        });
        if a.clear {
            from = None;
        }
        // Where the clocks cannot resolve a slope, keep the earlier point over
        // the reports of one flight.
        let resolved = |f: &Flow, b: &DeliveryPoint| {
            f.interval(a, b)
                .max(a.sent.saturating_duration_since(b.sent))
                > f.error
        };
        let one_flight = prev.is_some_and(|p| a.sent.saturating_duration_since(p.sent) < p.rtt);
        let unresolved = !a.limited && one_flight && from.is_some_and(|b| !resolved(f, &b));
        if unresolved
            && let (Some(h), Some(b)) = (previous, from)
            && h.pos < b.pos
            && h.sent <= b.sent.min(a.sent)
        {
            from = previous;
        }
        let fit = from.is_some_and(|b| self.measure(now, a, &b, lane));
        let Some(f) = self.flow_mut() else { return };
        if prev.is_none_or(|p| f.stamp(a) > p.stamp) {
            f.previous = if unresolved && !fit && from.is_some_and(|b| !resolved(f, &b)) {
                from
            } else {
                prev.filter(|_| !a.clear)
            };
        }
    }

    /// Takes separate clocks for sending and delivery. Their uncertainty tests
    /// saturation, it does not extend the span of the delivery. Whether the
    /// path was busy for the interval, which then gives the service.
    fn measure(&mut self, now: Instant, a: &Arrival, b: &DeliveryPoint, lane: bool) -> bool {
        let Some(f) = self.flow.as_deref() else {
            return false;
        };
        if b.pos >= a.pos {
            return false;
        }
        let (n, error) = (a.pos - b.pos, f.error);
        let took = f.interval(a, b);
        let send = a.sent.saturating_duration_since(b.sent);
        let mut span = took.max(send);
        if took.is_zero() || span <= error {
            return false;
        }
        if a.limited && a.origin.is_none() {
            span = span.max(a.rtt());
        }
        let (rate, old, known) = (per_second(n, span), f.rate.value(), f.rate.fresh(now));
        let busy = took > send.saturating_add(error)
            && (lane || send < time_at((n + b.size).saturating_sub(a.size.min(n)), rate));
        let middle = f.last;
        let split = middle.is_some_and(|m| b.pos < m.pos && m.pos < a.pos);
        let last = middle.map_or(Duration::ZERO, |m| f.interval(a, &m));
        let tail = a.pos.saturating_sub(middle.map_or(0, |m| m.pos));
        let consistent =
            a.origin.is_none() || !split || last.abs_diff(time_at(tail, rate)) <= error;
        if a.limited || !busy || !known && !consistent {
            self.take(rate, n, a.sent, false, now);
            if let Some(f) = self.flow_mut()
                && !a.limited
                && !busy
            {
                f.open_at = Some(now);
            }
            return false;
        }
        if time_at(a.size, rate) > a.rtt().saturating_add(error)
            || time_at(b.size, rate) > b.rtt.saturating_add(error)
        {
            return false;
        }
        if known && took > time_at(n, old).saturating_add(error) {
            // Another handoff size changes the serialization on an empty link
            // too. Both halves of the interval must support a drop.
            let growth = signed(time_at(a.size, old)) - signed(time_at(b.size, old));
            let excess = signed(took.saturating_sub(send));
            if excess <= signed(error).saturating_add(growth)
                || !split
                || !consistent
                || last <= time_at(tail, old)
                || took.saturating_sub(last) <= time_at(n.saturating_sub(tail), old)
            {
                return false;
            }
        }
        if let Some(f) = self.flow_mut() {
            f.busy_at = Some(now);
            f.rate.refute(per_second(n, took.saturating_sub(error)));
        }
        self.take(rate, n, a.sent, true, now);
        true
    }

    /// Keeps a slope with the other readings of the rate. What raises `R_p` also
    /// counts for the recent rate, or a probe would take it for one that fell.
    fn take(&mut self, rate: f64, n: u64, sent: Instant, busy: bool, now: Instant) {
        if busy || rate > self.peak() {
            self.note_bottleneck(rate, now);
        }
        self.rate_sample(rate, n, sent, busy, now);
    }

    fn recent_rate_span(&self) -> Duration {
        RQ_SPAN.max(self.base_or_smoothed().saturating_mul(RQ_BASES))
    }

    pub(super) fn note_bottleneck(&mut self, rate: f64, now: Instant) {
        let span = self.recent_rate_span();
        if let Some(f) = self.flow_mut() {
            f.bottleneck.update(now, u64_sat(rate), span);
        }
    }

    /// `r_q`, the largest recent bottleneck sample.
    pub(super) fn recent_rate(&self, now: Instant) -> Option<f64> {
        let span = self.recent_rate_span();
        self.flow
            .as_deref()?
            .bottleneck
            .within(now, span)
            .map(f64_of)
    }

    /// How far the arrivals of a round spread beyond the reference and our own
    /// queue.
    fn lateness(
        &mut self,
        now: Instant,
        a: &Arrival,
        lane: Option<&mut Option<LaneOffset>>,
        rate: f64,
        resolution: Duration,
    ) {
        let Some(base) = self.base(now) else { return };
        let term = self.report_term(a.rtt());
        let Some(f) = self.flow_mut() else { return };
        // Our own queue is what was sent ahead in a burst, or what the
        // outstanding bytes need beyond the propagation.
        let own = a.ahead.min(time_at(a.backlog, rate).saturating_sub(base));
        let served = time_at(a.size, rate);
        let mut lag = signed(a.rtt()) - signed(served.saturating_add(base).saturating_add(own));
        let on_lane = lane.is_some();
        if let Some(offset) = lane {
            let residual = offset
                .filter(|o| o.valid.holds(now))
                .map_or(0, |o| lag.saturating_sub(o.lag));
            let since = f.base.map_or(now, |b| b.valid.changed);
            let mut valid = offset.map(|o| o.valid);
            Validity::adopt_in(&mut valid, now, since, term);
            *offset = valid.map(|valid| LaneOffset { lag, valid });
            lag = residual;
        }
        let (low, high) = f
            .lag
            .map_or((lag, lag), |(low, high)| (low.min(lag), high.max(lag)));
        f.lag = Some((low, high));
        let spread = Duration::from_nanos(if on_lane {
            high.unsigned_abs().max(low.unsigned_abs())
        } else {
            high.abs_diff(low)
        });
        f.jitter = f.jitter.max(spread.saturating_sub(resolution).min(f.error));
    }

    /// Forgets a part of the jitter at the end of a round of `n` bytes, the
    /// less the longer the service has held.
    pub(super) fn settle_jitter(&mut self, n: u64, now: Instant) {
        let transit = self.transit(now).unwrap_or_default();
        let (peer_delay, jitter) = (self.peer_delay, self.jitter());
        let (confirmed, held) = (self.confirmation(n, now), self.service_held());
        let Some(f) = self.flow_mut() else { return };
        f.lag = None;
        let Some(rate) = f.rate.proven() else { return };
        let cycle = transit
            .saturating_add(peer_delay)
            .saturating_add(jitter)
            .max(time_at(n, rate))
            .max(GRANULARITY);
        let period = confirmed.map_or(cycle, |c| cycle.max(trial_interval(c, held)));
        let part = cycle.as_secs_f64() / (period.as_secs_f64() + cycle.as_secs_f64());
        f.jitter = jitter.saturating_sub(jitter.mul_f64(part.min(1.0)));
    }

    /// When an interval last showed a busy path, and one that takes more.
    pub(super) fn busy_at(&self) -> Option<Instant> {
        self.flow.as_deref()?.busy_at
    }

    pub(super) fn open_at(&self) -> Option<Instant> {
        self.flow.as_deref()?.open_at
    }

    pub(super) fn peer_delay(&mut self, delay: Duration) {
        self.peer_delay = delay;
    }

    // ---- the reference of the limiter ----------------------------------------------

    /// Takes one round trip, with its forward delay if that is known, and
    /// returns it as the pipe's own queue sees it. The reference takes every
    /// smaller one. Only a probe of the limiter raises it.
    pub(super) fn delay_sample(
        &mut self,
        rtt: Duration,
        forward: Option<i64>,
        ping: bool,
        now: Instant,
    ) -> Duration {
        let srtt = self.srtt;
        let own = self.forward_view(rtt, forward, now);
        let Some(f) = self.flow_mut() else { return own };
        let gap = f
            .last_sample
            .map_or(Duration::ZERO, |at| now.saturating_duration_since(at));
        let span = (srtt / 2).max(gap);
        f.recent.sample(now, own, span);
        f.recent_raw.sample(now, rtt, span);
        f.last_sample = Some(now);
        // A ping has no forward delay, so the way back would take all that it
        // missed. The first sample with both replaces it.
        if f.base
            .is_none_or(|b| rtt < b.rtt || b.ping && forward.is_some())
        {
            self.set_base(rtt, now);
            if let Some(b) = self.flow_mut().and_then(|f| f.base.as_mut()) {
                b.ping = ping;
            }
        }
        own
    }

    /// The base plus the forward delay above its minimum, or the sample itself
    /// without a forward delay or a base that had one. The rest, the reverse
    /// excess, is kept for the window.
    fn forward_view(&mut self, rtt: Duration, forward: Option<i64>, now: Instant) -> Duration {
        let span = self.loop_span();
        let (Some(f), Some(forward)) = (self.flow_mut(), forward) else {
            return rtt;
        };
        let least = f.forward.map_or(forward, |m| m.min(forward));
        f.forward = Some(least);
        let base = f.base.filter(|b| !b.ping).map_or(rtt, |b| b.rtt.min(rtt));
        let above = Duration::from_nanos(forward.abs_diff(least));
        let own = base.saturating_add(above).min(rtt);
        let excess = u64::try_from(rtt.saturating_sub(own).as_nanos()).unwrap_or(u64::MAX);
        f.reverse.update(now, excess, span);
        own
    }

    fn loop_span(&self) -> Duration {
        self.srtt.max(self.base_or_smoothed()).max(GRANULARITY)
    }

    /// The reverse excess that the window covers: the largest of the last loop.
    pub(super) fn reverse_excess(&self, now: Instant) -> Duration {
        let span = self.loop_span();
        self.flow
            .as_deref()
            .and_then(|f| f.reverse.within(now, span))
            .map_or(Duration::ZERO, Duration::from_nanos)
    }

    /// What comes back from now on measures the reverse excess anew.
    pub(super) fn forget_reverse_excess(&mut self) {
        if let Some(f) = self.flow_mut() {
            f.reverse.clear();
        }
    }

    /// The least recent round trip, where forward delays are known.
    pub(super) fn recent_raw(&self) -> Option<Duration> {
        let f = self.flow.as_deref()?;
        f.forward.and_then(|_| f.recent_raw.get())
    }

    /// The standing queue.
    pub(super) fn standing(&self) -> Duration {
        self.flow
            .as_deref()
            .and_then(|f| f.recent.get())
            .map_or(Duration::ZERO, |u| {
                u.saturating_sub(self.base_or_smoothed())
            })
    }

    /// A sample near the base confirms it.
    pub(super) fn renew_base(&mut self, rtt: Duration, now: Instant) {
        let term = self.report_term(rtt);
        if let Some(b) = self.flow_mut().and_then(|f| f.base.as_mut()) {
            b.valid.renew(now, term);
        }
    }

    pub(super) fn set_base(&mut self, rtt: Duration, now: Instant) {
        let (error, term) = (self.error(), self.report_term(rtt));
        let Some(f) = self.flow.as_deref_mut() else {
            return;
        };
        let old = f.base;
        let same = f.same_path(rtt);
        let since = match old {
            Some(old) if same => old.valid.changed,
            _ => now,
        };
        if let Some(least) = &mut self.least
            && old.is_some_and(|old| rtt > old.rtt)
            && least.rtt.saturating_add(error) < rtt
        {
            (least.rtt, least.next) = (rtt, None);
            least.valid.adopt(now, since, term);
        }
        let mut valid = old.map(|old| old.valid);
        Validity::adopt_in(&mut valid, now, since, term);
        f.base = valid.map(|valid| Base {
            rtt,
            from: old.filter(|_| same).map_or(rtt, |old| old.from),
            valid,
            ping: false,
        });
    }

    /// Takes what a probe measured as the base, `forward` being the forward
    /// delay of that sample.
    pub(super) fn probed_base(&mut self, rtt: Duration, forward: Option<i64>, now: Instant) {
        if let Some(f) = self.flow_mut()
            && f.base.is_some_and(|b| rtt > b.rtt)
            && f.forward.is_some()
            && forward.is_some()
        {
            f.forward = forward;
        }
        self.set_base(rtt, now);
    }

    /// Takes `own`, the time of this end's bytes, out of a base that has taken
    /// the place of `before`.
    pub(super) fn lower_base(&mut self, own: Duration, before: Duration, now: Instant) {
        let Some(raised) = self.reference().filter(|&b| b > before && !own.is_zero()) else {
            return;
        };
        let base = raised.saturating_sub(own).max(before);
        if let Some(forward) = self.flow_mut().and_then(|f| f.forward.as_mut()) {
            *forward = forward.saturating_sub(signed(raised.saturating_sub(base)));
        }
        if let Some(least) = &mut self.least {
            least.rtt = least.rtt.min(base);
        }
        self.set_base(base, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn path(now: Instant) -> PathState {
        let mut x = PathState::new(INITIAL_RTT, now);
        x.carry_data(now);
        x
    }

    /// Writes of 20 kB that left together and arrive `at` then.
    fn train(x: &mut PathState, sent: Instant, timed: bool, at: &[u32]) {
        for (i, ms) in at.iter().enumerate() {
            let now = sent + MS * *ms;
            let i = u64::try_from(i).unwrap();
            let a = Arrival {
                pos: (i + 1) * 20_000,
                size: 20_000,
                sent,
                peer: timed.then_some(u64::from(*ms) * 1000),
                local: now,
                backlog: 0,
                ahead: Duration::ZERO,
                origin: None,
                clear: i == 0,
                limited: false,
            };
            x.observe(now, &a, None, true);
        }
    }

    /// The peer's clock times the arrivals. The local one includes the way
    /// back.
    #[test]
    fn timed_arrivals_show_the_service() {
        for timed in [true, false] {
            let t0 = Instant::now();
            let mut x = path(t0);
            train(&mut x, t0, timed, &[30, 40, 50, 60]);
            let service = x.service(t0 + 60 * MS);
            assert_eq!(service.known, timed);
            if timed {
                let error = time_at(20_000, service.rate).abs_diff(10 * MS);
                assert!(error <= Duration::from_micros(1), "{service:?}");
            }
        }
    }

    /// A time alone moves the minimum up only once two separate round trips
    /// say so; a smaller sample counts at once.
    #[test]
    fn the_minimum_rises_with_independent_samples() {
        let t0 = Instant::now();
        let mut x = PathState::new(INITIAL_RTT, t0);
        let mut sample = |rtt, now| {
            x.rtt_sample(rtt, Duration::ZERO, false, now);
            x.min_rtt().unwrap()
        };
        assert_eq!(sample(10 * MS, t0), 10 * MS);
        let later = t0 + Duration::from_secs(60);
        assert_eq!(sample(100 * MS, later), 10 * MS);
        assert_eq!(sample(80 * MS, later + MS), 10 * MS);
        assert_eq!(sample(110 * MS, later + 120 * MS), 80 * MS);
        assert_eq!(sample(5 * MS, later + 121 * MS), 5 * MS);
    }

    /// Quiet samples: a sample taken while the session is quiet enters the
    /// minimum only while it has none; `smoothed_rtt` takes it.
    #[test]
    fn quiet_samples_keep_out_of_min_rtt() {
        let t0 = Instant::now();
        let mut x = PathState::new(INITIAL_RTT, t0);
        x.rtt_sample(40 * MS, Duration::ZERO, true, t0);
        assert_eq!(x.min_rtt(), Some(40 * MS));
        x.rtt_sample(20 * MS, Duration::ZERO, true, t0 + 10 * MS);
        assert_eq!(x.min_rtt(), Some(40 * MS));
        assert!(x.srtt < 40 * MS, "{:?}", x.srtt);
        x.rtt_sample(30 * MS, Duration::ZERO, false, t0 + 20 * MS);
        assert_eq!(x.min_rtt(), Some(30 * MS));
    }

    /// The reference takes every smaller sample. Only the forward delay above
    /// its minimum is the pipe's own queue, and the rest the way back's.
    #[test]
    fn the_forward_delay_splits_the_queue_from_the_reverse_excess() {
        let t0 = Instant::now();
        let read = |fwd: [Option<i64>; 2]| {
            let mut x = path(t0);
            x.srtt = 300 * MS;
            x.set_base(100 * MS, t0);
            for (i, f) in (1..).zip(fwd) {
                x.delay_sample(300 * MS, f, false, t0 + 10 * MS * i);
            }
            assert_eq!(x.reference(), Some(100 * MS));
            let now = t0 + 20 * MS;
            (x.standing(), x.reverse_excess(now))
        };
        let clock = 7_000_000_000;
        assert_eq!(read([Some(clock); 2]), (Duration::ZERO, 200 * MS));
        assert_eq!(read([None; 2]), (200 * MS, Duration::ZERO));
        // 50 ms more in the forward direction: the window keeps the first.
        let queued = read([Some(clock), Some(clock + 50_000_000)]);
        assert_eq!(queued, (Duration::ZERO, 200 * MS));
    }

    /// Another path retires everything but the counts.
    #[test]
    fn a_restart_forgets_the_path() {
        let t0 = Instant::now();
        let mut x = path(t0);
        x.rtt_sample(10 * MS, Duration::ZERO, false, t0);
        train(&mut x, t0, true, &[30, 40, 50, 60]);
        x.restart(INITIAL_RTT, 80_000, t0 + 70 * MS);
        let now = t0 + 70 * MS;
        assert_eq!(
            (x.min_rtt(), x.reference(), x.arrival_error()),
            (None, None, None)
        );
        assert!(!x.service(now).known && x.transit(now).is_none());
        assert_eq!(x.round_end, 80_000);
    }
}
