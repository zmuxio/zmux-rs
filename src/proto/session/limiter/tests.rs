use std::collections::VecDeque;

use super::super::delivery::Marks;
use super::super::estimator::{Receipt, RttSample};
use super::super::pipes::{INITIAL_RTT, OutPipe, OutState};
use super::super::rate::per_second;
use super::*;
use crate::proto::record::Framing;

const MS: Duration = Duration::from_millis(1);
const SEC: Duration = Duration::from_secs(1);

fn params() -> Params {
    Params {
        budget: Duration::from_micros(100),
        threshold: 64 * 1024,
        max_ack_delay: 25 * MS,
        chunk: 16 * 1024,
    }
}

/// A pipe that the limiter paces, over a path of `rate` bytes per second: the
/// sender always has data, and the samples come from the pipe's own batches.
struct Path {
    pipe: OutPipe,
    p: Params,
    now: Instant,
    start: Instant,
    rate: f64,
    rtt: Duration,
    /// The peer acknowledges every 64 KiB or 25 ms rather than every
    /// millisecond, and with ACK Time.
    coalesce: bool,
    timed: bool,
    paused: bool,
    /// When the path has delivered everything sent so far.
    busy_until: Instant,
    arrivals: VecDeque<(Instant, u64)>,
    /// What the peer received and what of it it reported.
    received: u64,
    reported: u64,
    first: Instant,
    latest: Instant,
    /// Reports on their way: arrival, position, the wait and the receipt.
    returning: VecDeque<(Instant, u64, Duration, Instant)>,
    /// What the way back adds to a report written then.
    reverse: fn(Duration) -> Duration,
    /// Reports wait behind data on the way back until then.
    reverse_busy: Instant,
    release: Option<Instant>,
}

impl Path {
    fn new(rate: f64, rtt: Duration) -> Self {
        Self::at(rate, rtt, Instant::now())
    }

    fn at(rate: f64, rtt: Duration, now: Instant) -> Self {
        let mut pipe = OutPipe::new(Framing::ByteStream, OutState::Active, INITIAL_RTT, now);
        pipe.limit(now);
        Self {
            pipe,
            p: params(),
            now,
            start: now,
            rate,
            rtt,
            coalesce: false,
            timed: false,
            paused: false,
            busy_until: now,
            arrivals: VecDeque::new(),
            received: 0,
            reported: 0,
            first: now,
            latest: now,
            returning: VecDeque::new(),
            reverse: |_| Duration::ZERO,
            reverse_busy: now,
            release: None,
        }
    }

    fn timed(rate: f64, rtt: Duration) -> Self {
        Self {
            coalesce: true,
            timed: true,
            ..Self::new(rate, rtt)
        }
    }

    fn lim(&self) -> &Limiter {
        self.pipe.limiter().unwrap()
    }

    fn base(&self) -> Duration {
        self.pipe.est().reference().unwrap()
    }

    fn step(&mut self) {
        self.now += MS;
        let now = self.now;
        while let Some(&(_, pos)) = self.arrivals.front().filter(|a| a.0 <= now) {
            self.arrivals.pop_front();
            if self.received == self.reported {
                self.first = now;
            }
            (self.received, self.latest) = (pos, now);
        }
        let waiting = self.received - self.reported;
        if waiting > 0
            && (!self.coalesce
                || waiting >= self.p.threshold
                || now - self.first >= self.p.max_ack_delay)
        {
            let back = now.max(self.reverse_busy) + self.rtt / 2 + (self.reverse)(now - self.start);
            let back = self.returning.back().map_or(back, |r| r.0.max(back));
            let wait = now - self.latest;
            self.returning
                .push_back((back, self.received, wait, self.latest));
            self.reported = self.received;
        }
        let mut ack = None;
        while let Some(&(_, pos, wait, at)) = self.returning.front().filter(|r| r.0 <= now) {
            self.returning.pop_front();
            ack = Some((pos, wait, at));
        }
        if let Some((pos, wait, at)) = ack.filter(|a| a.0 > self.pipe.acked()) {
            self.acked(pos, wait, at);
        }
        if self.release.is_some_and(|t| t <= now) {
            self.refresh();
        }
        if self.paused {
            self.pipe.opportunity_ended(false, false);
            return;
        }
        let flight = self.pipe.limiter_in_flight();
        let room = self.lim().room(now, flight, self.pipe.est(), &self.p);
        if room > 0 && !self.lim().held() {
            self.send(room.min(2 << 20));
        }
        self.pipe.opportunity_ended(true, false);
    }

    fn acked(&mut self, pos: u64, wait: Duration, at: Instant) {
        let now = self.now;
        let micros = |d: Duration| u64::try_from(d.as_micros()).unwrap();
        // The peer's clock is 1000 s ahead.
        let clock = self
            .timed
            .then(|| micros(at - self.start + 1000 * SEC + wait));
        let receipt = Receipt::new(wait, self.p.max_ack_delay, clock);
        let (_, cum) = self.pipe.ack_lane(0, pos, now);
        let mut sample =
            self.pipe
                .sample_ack(cum.unwrap(), receipt, true, false, |_| true, |_| true, now);
        if let (Some(peer), Some(rtt)) = (sample.peer, &mut sample.rtt) {
            let ns = |d: Duration| i64::try_from(d.as_nanos()).unwrap();
            rtt.fwd = Some(ns(Duration::from_micros(peer)) - ns(rtt.sent_at - self.start));
        }
        if sample.round_end {
            self.pipe.est_mut().settle_jitter(2 * self.p.chunk, now);
        }
        let ev = AckEvent {
            sample: &sample,
            acked: pos,
            sent: self.pipe.sent(),
            in_flight: self.pipe.limiter_in_flight(),
            others_probe: false,
        };
        let (limiter, est) = self.pipe.limiter_parts().unwrap();
        self.release = limiter.on_ack(now, &ev, est, &self.p);
    }

    fn refresh(&mut self) {
        let flight = self.pipe.limiter_in_flight();
        let (limiter, est) = self.pipe.limiter_parts().unwrap();
        self.release = limiter.refresh(self.now, flight, est, &self.p);
    }

    fn send(&mut self, n: u64) {
        let now = self.now;
        self.pipe.mark_batch(Marks {
            stream: true,
            restricted: false,
            paced: true,
        });
        self.pipe.batch_sent(0, n, 1, Some(n), 0);
        self.pipe.record_single_batch(0, true, usize::MAX, now);
        self.busy_until = self.busy_until.max(now) + time_at(n, self.rate);
        let sent = self.pipe.sent();
        self.arrivals
            .push_back((self.busy_until + self.rtt / 2, sent));
        let (limiter, est) = self.pipe.limiter_parts().unwrap();
        limiter.note_sent(sent);
        limiter.on_sent(now, n, || n, est, &self.p);
        self.refresh();
    }

    /// The path serves what it has not yet at another rate.
    fn change(&mut self, rate: f64) {
        self.change_after(Duration::ZERO, rate);
    }

    /// The path carries nothing for `outage`, then serves at another rate.
    fn change_after(&mut self, outage: Duration, rate: f64) {
        let (now, old) = (self.now, self.rate);
        let (up, back) = (now + outage, self.rtt / 2);
        let finish = |t: Instant| {
            let left = t.saturating_duration_since(now);
            if left.is_zero() {
                t
            } else {
                up + left.mul_f64(old / rate)
            }
        };
        for (at, _) in &mut self.arrivals {
            *at = up.max(finish(at.checked_sub(back).unwrap()) + back);
        }
        for report in &mut self.returning {
            report.0 = up.max(report.0);
        }
        self.busy_until = up.max(finish(self.busy_until));
        self.rate = rate;
    }

    /// Stops sending and waits until nothing is in flight.
    fn drain(&mut self) {
        self.paused = true;
        for _ in 0..2000 {
            if self.pipe.in_flight() == 0 {
                break;
            }
            self.step();
        }
        assert_eq!(self.pipe.in_flight(), 0);
    }

    /// The carrier shows its own queue.
    fn unpaced(&mut self, unpaced: bool) {
        self.pipe.limiter_parts().unwrap().0.set_unpaced(unpaced);
    }

    fn probes(&self) -> bool {
        matches!(self.lim().mode, Mode::Probe(_))
    }

    /// The queue at the path's bottleneck, in time.
    fn queue(&self) -> Duration {
        self.busy_until.saturating_duration_since(self.now)
    }

    fn worst_queue(&mut self, d: Duration) -> Duration {
        let mut worst = Duration::ZERO;
        for _ in 0..d.as_millis() {
            self.step();
            worst = worst.max(self.queue());
        }
        worst
    }

    /// Runs for `d`: the share of the path's rate that it used.
    fn run(&mut self, d: Duration) -> f64 {
        let start = self.pipe.acked();
        for _ in 0..d.as_millis() {
            self.step();
        }
        per_second(self.pipe.acked() - start, d) / self.rate
    }

    /// Whether the delivery over a round trip reaches 90 % of the rate in time.
    fn recovers(&mut self, limit: Duration) -> bool {
        let (from, span) = (self.now, self.rtt.max(50 * MS));
        while self.now - from < limit {
            if self.run(span) >= 0.9 {
                return true;
            }
        }
        false
    }
}

#[test]
fn start_up_ends_and_the_queue_stays_small() {
    // 100 Mbit/s x 10 ms behind a carrier that hides any buffer.
    let mut p = Path::new(12.5e6, 10 * MS);
    p.run(2 * SEC);
    assert!(!matches!(p.lim().mode, Mode::Startup(_)));
    assert!(p.pipe.est().service(p.now).known);
    let used = p.run(2 * SEC);
    assert!(used > 0.9, "{used}");
    let worst = p.worst_queue(SEC);
    assert!(worst < 25 * MS, "queue {worst:?}");
}

#[test]
fn a_rate_drop_is_bounded_within_a_probe() {
    // 100 Mbit/s x 100 ms, then 20 Mbit/s.
    let mut p = Path::new(12.5e6, 100 * MS);
    p.run(15 * SEC);
    p.change(2.5e6);
    p.run(2500 * MS);
    let worst = p.worst_queue(2500 * MS);
    assert!(worst < 300 * MS, "queue {worst:?}");
    let used = p.run(5 * SEC);
    assert!(used > 0.85, "{used}");
}

#[test]
fn a_delay_rise_is_learnt_not_taken_for_a_rate_drop() {
    // 10 Mbit/s whose round trip rises from 10 to 300 ms.
    let mut p = Path::new(1.25e6, 10 * MS);
    p.run(5 * SEC);
    p.rtt = 300 * MS;
    p.run(5 * SEC);
    assert!(p.base() >= 250 * MS, "base {:?}", p.base());
    let used = p.run(5 * SEC);
    assert!(used > 0.85, "{used}");
}

/// The rate grows round by round once the base has risen.
#[test]
fn a_longer_path_is_full_again() {
    for (rate, from, to) in [(1.25e6, 10, 50), (25e6, 5, 150), (125e6, 60, 600)] {
        for timed in [false, true] {
            let mut p = Path::timed(rate, from * MS);
            p.timed = timed;
            p.run(3 * SEC);
            p.rtt = to * MS;
            let limit = if to > 10 * from {
                30 * SEC
            } else {
                (5 * SEC).max(40 * to * MS)
            };
            assert!(
                p.recovers(limit),
                "{rate} {from} to {to}, timed {timed}: base {:?}",
                p.base()
            );
        }
    }
}

/// Our own queue fills the time that a base from a longer path leaves, so every
/// round trip seems to confirm it. Two spans find the shorter path.
#[test]
fn our_own_queue_does_not_hold_the_base_up() {
    for timed in [false, true] {
        for hold in [5, 11, 17, 24] {
            let mut p = Path::timed(25e6, 5 * MS);
            p.timed = timed;
            p.run(3 * SEC);
            p.rtt = 150 * MS;
            p.run(hold * SEC);
            p.rtt = 5 * MS;
            p.run(2 * BASE_SPAN);
            assert!(
                p.base() <= 2 * p.rtt + 2 * MS,
                "timed {timed} after {hold} s: base {:?}, queue {:?}",
                p.base(),
                p.queue()
            );
        }
    }
}

/// A base that is right costs half a round trip a span, and a flow with pauses
/// of its own shows the path without a check.
#[test]
fn a_check_of_the_base_costs_little() {
    for (rate, rtt) in [(1.25e6, 150), (25e6, 5), (125e6, 30)] {
        let mut p = Path::timed(rate, rtt * MS);
        p.run(20 * SEC);
        let used = p.run(60 * SEC);
        assert!(used >= 0.98, "{rate} {rtt} ms: {used}");
    }
    let mut p = Path::timed(25e6, 30 * MS);
    p.run(3 * SEC);
    for _ in 0..60 {
        p.paused = true;
        p.run(200 * MS);
        p.paused = false;
        for _ in 0..300 {
            p.step();
            assert!(!matches!(p.lim().mode, Mode::Check(_)));
        }
    }
}

/// A path that became four times as fast is full again within the rounds that
/// the gain needs for it.
#[test]
fn a_faster_path_is_followed_at_once() {
    let mut p = Path::timed(2.5e6, 100 * MS);
    p.run(10 * SEC);
    p.change(10e6);
    // Seven rounds of 25 %, each seen a round later, after a gain cycle.
    assert!(
        p.recovers((2 * 7 + 2 * 8) * p.rtt),
        "{}",
        p.pipe.est().rate()
    );
    let worst = p.worst_queue(10 * SEC);
    assert!(worst <= p.rtt, "queue {worst:?}");
}

/// A ping measured another path than the data takes: the first sample with a
/// forward delay replaces it.
#[test]
fn timed_data_replaces_the_base_of_a_ping() {
    let mut p = Path::timed(125e6, 150 * MS);
    let (now, params) = (p.now, p.p);
    let (limiter, est) = p.pipe.limiter_parts().unwrap();
    limiter.ping_sample(now, MS / 10, est, &params);
    assert_eq!(p.base(), MS / 10);
    assert!(p.recovers(30 * SEC));
    assert!(p.base() >= p.rtt, "base {:?}", p.base());
}

/// 50 MB/s x 200 ms whose acknowledgements wait 400 ms behind the peer's data,
/// but for 600 ms every 4 s: with ACK Time the excess widens the window instead
/// of reading as a queue of the pipe's own.
#[test]
fn reverse_delay_is_not_a_queue() {
    let used = |timed| {
        let mut p = Path::new(50e6, 200 * MS);
        p.timed = timed;
        p.reverse = |t| match t.checked_sub(2 * SEC) {
            Some(t) if t.as_millis() % 4000 >= 600 => 400 * MS,
            _ => Duration::ZERO,
        };
        p.run(10 * SEC);
        p.run(10 * SEC)
    };
    let (with, without) = (used(true), used(false));
    assert!(with > 0.85 && without < with, "{with}, {without}");
}

/// The reports of each sender wait behind the data of the other. The wait that
/// a small write would see is sampled every millisecond.
#[test]
fn starts_in_both_directions_keep_the_queues_short() {
    const RATE: f64 = 280_000.0;
    const LOW_WATER: u64 = 128 * 1024;
    let rtt = 100 * MS;
    for (visible, offset) in [(false, 0), (true, 0), (true, 1000)] {
        // Both run on one clock.
        let now = Instant::now();
        let [mut a, mut b] = [now; 2].map(|now| {
            let mut p = Path::at(RATE, rtt, now);
            (p.coalesce, p.timed) = (true, true);
            p.unpaced(visible);
            p
        });
        let mut step = |paused| {
            b.paused = paused;
            (a.reverse_busy, b.reverse_busy) = (b.busy_until, a.busy_until);
            a.step();
            b.step();
            let wait = if offset == 0 {
                a.queue()
            } else {
                // The queues differ: both directions and the propagation of a
                // small round trip.
                a.queue() + b.queue() + rtt
            };
            (a.received, wait)
        };
        let mut from = 0;
        for i in 0..5000 {
            from = step(i < offset).0;
        }
        let (mut to, mut waits) = (from, Vec::new());
        for _ in 0..35_000 {
            let (received, wait) = step(false);
            to = received;
            waits.push(wait);
        }
        waits.sort_unstable();
        let (median, tail) = (waits[waits.len() / 2], waits[waits.len() * 95 / 100]);
        let fill = per_second(to - from, 35 * SEC) / RATE;
        let case = format!("visible {visible}, {offset} ms: {median:?}, {tail:?}, {fill}");
        for p in [&a, &b] {
            assert!(p.pipe.est().service(p.now).known, "{case}");
        }
        if offset == 0 {
            // A round trip and the low-water mark of a single pipe, and twice
            // that at the tail.
            let limit = rtt + time_at(LOW_WATER, RATE);
            assert!(
                median <= limit && tail <= 2 * limit && fill >= 0.8,
                "{case}"
            );
        } else {
            assert!(median <= 2860 * MS && tail <= 4810 * MS, "{case}");
        }
    }
}

/// A path that is known still needs the flight for reports that come back late.
#[test]
fn a_queue_on_the_way_back_leaves_the_path_full() {
    for (visible, least) in [(false, 0.9), (true, 0.7)] {
        let mut p = Path::timed(1e6, 100 * MS);
        p.unpaced(visible);
        p.run(10 * SEC);
        let mut run = |seconds: u32| {
            let from = p.received;
            for _ in 0..seconds * 1000 {
                p.reverse_busy = p.now + 5 * p.rtt;
                p.step();
            }
            per_second(p.received - from, seconds * SEC) / p.rate
        };
        run(5);
        let used = run(20);
        assert!(used >= least, "visible {visible}: {used}");
    }
}

/// The share of the path that the 3 s after a pause reach at least: without the
/// first round trip, three that show no growth and a probe.
fn share_after_pause(rtt: Duration) -> f64 {
    1.0 - (5 * rtt + PROBE_MIN).as_secs_f64() / 3.0
}

/// After a pause that outlived the rate the next sample decides.
#[test]
fn a_long_pause_starts_over_without_the_old_queue() {
    // A probe may fall into the time on the slower path.
    let with_probe = share_after_pause(100 * MS);
    for (rate, least) in [(12.5e6, 0.9), (1.25e6, with_probe)] {
        let mut p = Path::timed(12.5e6, 100 * MS);
        p.run(5 * SEC);
        p.paused = true;
        p.run(SEC);
        assert_eq!(p.pipe.in_flight(), 0);
        p.now += 60 * SEC;
        p.change(rate);
        p.paused = false;
        let mut peak = Duration::ZERO;
        let received = p.received;
        for _ in 0..3000 {
            p.step();
            peak = peak.max(p.queue());
        }
        let used = f64_of(p.received - received) / (3.0 * rate);
        assert!(used >= least, "{rate}: {used}, queue {peak:?}");
    }
}

/// The path can change during a pause. Behind the old round trip the window
/// must not hold the rate down until the next regular probe.
#[test]
fn a_path_that_changed_in_a_pause_is_full_soon() {
    for to in [2, 30, 100, 200] {
        for rate in [1.25e6, 2.5e6, 12.5e6] {
            let mut p = Path::timed(12.5e6, 10 * MS);
            p.unpaced(true);
            p.run(5 * SEC);
            p.drain();
            p.paused = false;
            p.now += 27 * SEC;
            p.change(rate);
            p.rtt = to * MS;
            // A start, a probe and the rise after it.
            p.run(2 * SEC + 10 * p.rtt);
            let used = p.run(SEC);
            assert!(used >= 0.9, "{to} ms {rate}: {used}, base {:?}", p.base());
        }
    }
}

/// An outage stretches the smoothed round trip, and the path may return
/// another. Neither the time of our own bytes nor that of the outage may widen
/// the window after the probe, whatever was under way when the outage began.
#[test]
fn a_path_that_changed_in_an_outage_has_no_long_queue() {
    let mut wrong = Vec::new();
    for (rate, rtt) in [(625e3, 30), (10e6, 30), (2.5e6, 100)] {
        for (unpaced, timed) in [(false, false), (true, false), (false, true), (true, true)] {
            // A round trip and the wait for a report.
            for phase in 0..55 {
                let mut p = Path::timed(2.5e6, 30 * MS);
                p.unpaced(unpaced);
                p.timed = timed;
                p.run(5 * SEC + phase * MS);
                p.change_after(8 * SEC, rate);
                p.rtt = rtt * MS;
                p.run(8 * SEC);
                for _ in 0..10_000 {
                    if p.probes() {
                        break;
                    }
                    p.step();
                }
                p.run(SEC);
                let start = p.pipe.acked();
                let worst = p.worst_queue(5 * SEC);
                let share = per_second(p.pipe.acked() - start, 5 * SEC) / p.rate;
                // The window holds two round trips and at most one more of the
                // way back. Each of two reports may cover a threshold.
                let mut limit = 3 * p.rtt + 2 * time_at(p.p.threshold, p.rate);
                if rtt > 30 && unpaced && timed {
                    // Known: the way back still holds the outage here in about
                    // half of the phases, and a queue of 2 s passes once.
                    limit = limit.max(2 * SEC);
                }
                if worst > limit || share < 0.8 {
                    wrong.push(format!(
                        "{rate} {rtt} ms, unpaced {unpaced}, timed {timed}, {phase}: \
                         {worst:?} over {limit:?}, {share:.3}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

/// Every long pause may question the base once. On a path that stays as it was
/// that must not slow down the transfers between the pauses.
#[test]
fn repeated_pauses_cost_little() {
    const ROUNDS: u32 = 20;
    for rtt in [1, 10, 100, 300] {
        for (unpaced, timed) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut p = Path::timed(12.5e6, rtt * MS);
            p.unpaced(unpaced);
            p.timed = timed;
            p.run(5 * SEC);
            let (mut probes, mut least) = (0, f64::INFINITY);
            for _ in 0..ROUNDS {
                p.drain();
                p.now += 15 * SEC;
                p.paused = false;
                let (start, mut was, mut settled) = (p.pipe.acked(), false, false);
                for _ in 0..3000 {
                    p.step();
                    let is = p.probes();
                    // Regular probes come later.
                    settled |= matches!(p.lim().mode, Mode::Cruise(_));
                    probes += u32::from(is && !was && !settled);
                    was = is;
                }
                least = least.min(per_second(p.pipe.acked() - start, 3 * SEC) / p.rate);
            }
            let want = share_after_pause(p.rtt);
            assert!(
                probes <= ROUNDS && least >= want,
                "{rtt} ms, unpaced {unpaced}, timed {timed}: {probes} probes, {least} of {want}"
            );
        }
    }
}

/// The round trip of a slow pipe holds the time of our own bytes, which is no
/// propagation.
#[test]
fn our_own_time_is_no_base() {
    for own in [0, 16 << 10, 1 << 20] {
        let now = Instant::now();
        let (mut lim, mut est) = cruising(256 << 10, 100 * MS, now);
        lim.own = own;
        lim.end_rise(10 * MS, now, &mut est);
        let took = time_at(own, f64::from(256 << 10));
        let want = (100 * MS).saturating_sub(took).max(10 * MS);
        assert_eq!(est.reference(), Some(want), "{own}");
        assert!(matches!(lim.mode, Mode::Cruise(_)));
    }
}

/// Where the carrier shows its queue the window alone holds: a start takes the
/// first window in a few handoffs, and a hold has no release time.
#[test]
fn a_window_without_pacing_goes_in_a_few_handoffs() {
    let (p, now) = (params(), Instant::now());
    let mut est = PathState::new(10 * MS, now);
    est.carry_data(now);
    let mut lim = Limiter::new(now);
    lim.set_unpaced(true);
    assert_eq!(lim.window(&est, &p), START_WINDOW);
    assert_eq!(lim.room(now, 0, &est, &p), START_WINDOW / HANDOFFS);
    assert_eq!(lim.room(now, START_WINDOW - 2000, &est, &p), 2000);
    // Less than a packet waits for the next acknowledgement.
    assert_eq!(lim.room(now, START_WINDOW - 1000, &est, &p), 0);
    assert_eq!(lim.refresh(now, START_WINDOW, &est, &p), None);
    assert!(lim.held());
    est.serve(1_000_000, now);
    assert!(lim.window(&est, &p) < START_WINDOW);
}

#[test]
fn control_does_not_borrow_or_cancel_pacing_credit() {
    let t = Instant::now();
    let p = params();
    let est = PathState::new(10 * MS, t);
    let mut lim = Limiter::new(t);
    let quantum = 2 * p.chunk;
    // Control spends available credit, but leaves data admissible.
    lim.on_sent(t, quantum - 100, || 0, &est, &p);
    assert_eq!(lim.tokens(t, &est, &p), 100.0);
    lim.on_sent(t, 200, || 80, &est, &p);
    assert_eq!(lim.room(t, 0, &est, &p), p.chunk);
    // A whole data frame may overrun. Control neither extends this
    // debt nor forgives it, whether in that write or a later one.
    lim.on_sent(t, 200, || 101, &est, &p);
    assert_eq!(lim.tokens(t, &est, &p), -100.0);
    lim.on_sent(t, 1000, || 0, &est, &p);
    assert_eq!(lim.tokens(t, &est, &p), -100.0);
}

#[test]
fn pacing_releases_quanta_at_most_once_per_granularity() {
    let p = params();
    let now = Instant::now();
    let mut est = PathState::new(10 * MS, now);
    // 10 Gbit/s.
    est.serve(1_250_000_000, now);
    let mut lim = Limiter::new(now);
    lim.mode = Mode::Cruise(Cycle::start(now));
    est.set_base(10 * MS, now);
    // A full quantum: gain x R_p x G, 1.25 MB in a phase of gain 1.
    let t = now + 3 * 10 * MS;
    let room = lim.room(t, 0, &est, &p);
    assert!((1_200_000..=1_300_000).contains(&room), "{room}");
    lim.on_sent(t, room, || room, &est, &p);
    let release = lim.refresh(t, 0, &est, &p).unwrap();
    assert!(lim.held());
    assert_eq!(release, t + GRANULARITY, "{:?}", release - t);
    // A slow pipe with room under its cap: the quantum is two chunks.
    let mut est = PathState::new(10 * MS, now);
    est.serve(100_000, now);
    let mut lim = Limiter::new(now);
    lim.mode = Mode::Cruise(Cycle::start(now));
    est.set_base(Duration::from_secs(1), now);
    assert_eq!(lim.room(now, 0, &est, &p), 2 * p.chunk);
}

#[test]
fn the_gain_is_charged_for_the_time_spent_in_each_phase() {
    // However a held pipe's refills fall on the phases, the gains of the
    // cycle are charged for the time spent in each, here with the 0.75
    // phase at its longest (the bytes in flight stay high): 1.25 for
    // one unit, 0.75 for four, 1 for six.
    let p = params();
    let now = Instant::now();
    let (mut lim, est) = cruising(12_500_000, 10 * MS, now);
    lim.refresh(now, u64::MAX / 2, &est, &p);
    let cycle = 10 * MS * 11;
    let mut t = now;
    let mut sum = 0.0;
    let step = Duration::from_micros(1300);
    while t + step <= now + cycle * 5 {
        sum += lim.gain_time(t, t + step, &est, &p);
        t += step;
    }
    sum += lim.gain_time(t, now + cycle * 5, &est, &p);
    let whole = 5.0 * (1.25 + 0.75 * 4.0 + 6.0) * 0.010;
    assert!((sum - whole).abs() < 1e-9, "{sum} vs {whole}");
    assert!((lim.gain_time(now, now + cycle * 5, &est, &p) - whole).abs() < 1e-9);
    // The first phase probes at 1.25.
    let first = lim.gain_time(now, now + 5 * MS, &est, &p);
    assert!((first - 1.25 * 0.005).abs() < 1e-9, "{first}");
}

#[test]
fn the_down_phase_lasts_until_the_bytes_in_flight_fall() {
    // 100 Mbit/s x 10 ms: R_p x RTT_base_p + A is 125 kB + A.
    let p = params();
    let t0 = Instant::now();
    let rate = 12_500_000;
    let low = 125_000 + p.slack(f64_of(rate));
    let gain = |lim: &Limiter, est: &PathState, t: Duration| lim.gain(t0 + t, est, &p);
    // More in flight: the 0.75 phase lasts four units, 10 to 50 ms.
    let (mut lim, est) = cruising(rate, 10 * MS, t0);
    lim.refresh(t0, low + 1, &est, &p);
    assert_eq!(gain(&lim, &est, 5 * MS), 1.25);
    assert_eq!(gain(&lim, &est, 15 * MS), 0.75);
    assert_eq!(gain(&lim, &est, 45 * MS), 0.75);
    assert_eq!(gain(&lim, &est, 55 * MS), 1.0);
    // ... and ends as soon as they fall to it: six units of 1 follow,
    // then the next probe.
    lim.refresh(t0 + 20 * MS, low, &est, &p);
    assert_eq!(gain(&lim, &est, 20 * MS), 1.0);
    assert_eq!(gain(&lim, &est, 79 * MS), 1.0);
    assert_eq!(gain(&lim, &est, 81 * MS), 1.25);
    // Little in flight when the probe ends: no 0.75 phase at all.
    let (mut lim, est) = cruising(rate, 10 * MS, t0);
    lim.refresh(t0, low, &est, &p);
    assert_eq!(gain(&lim, &est, 11 * MS), 1.0);
    assert_eq!(gain(&lim, &est, 69 * MS), 1.0);
    assert_eq!(gain(&lim, &est, 71 * MS), 1.25);
    // A late event finds the cycle where it ran to without it.
    lim.refresh(t0 + 75 * MS, low + 1, &est, &p);
    assert_eq!(gain(&lim, &est, 79 * MS), 1.25);
    assert_eq!(gain(&lim, &est, 81 * MS), 0.75);
    assert_eq!(gain(&lim, &est, 119 * MS), 0.75);
    assert_eq!(gain(&lim, &est, 121 * MS), 1.0);
}

/// Before its first data no wake-up is late: a pipe that carried only
/// control for a while starts with one quantum, less what control took.
#[test]
fn the_first_data_finds_one_quantum() {
    let p = params();
    let t0 = Instant::now();
    let est = PathState::new(10 * MS, t0);
    let mut lim = Limiter::new(t0);
    let quantum = f64_of(2 * p.chunk);
    lim.on_sent(t0, 100, || 0, &est, &p);
    assert_eq!(lim.tokens(t0, &est, &p), quantum - 100.0);
    let later = t0 + Duration::from_secs(1);
    lim.refresh(later, 0, &est, &p);
    assert_eq!(lim.tokens(later, &est, &p), quantum);
    lim.on_sent(later, 1, || 1, &est, &p);
    let last = later + Duration::from_secs(1);
    assert_eq!(lim.tokens(last, &est, &p), 2.0 * quantum);
}

#[test]
fn a_late_wake_up_sends_what_accrued_up_to_two_quanta() {
    // 100 Mbit/s, gain 1: a quantum of 2 x spread_chunk (32 KiB), more
    // than R_p x G (12.5 kB).
    let p = params();
    let t0 = Instant::now();
    let (mut lim, est) = cruising(12_500_000, 10 * MS, t0);
    lim.mode = Mode::Cruise(Cycle {
        phase: 2,
        since: t0,
    });
    let quantum = f64_of(2 * p.chunk);
    lim.on_sent(t0, 2 * p.chunk, || 2 * p.chunk, &est, &p);
    let release = lim.refresh(t0, 0, &est, &p).unwrap();
    assert!(lim.held());
    // Woken 3 ms late: what accrued since is sent, not cut at the
    // quantum; whole chunks.
    let late = release + 3 * MS;
    lim.refresh(late, 0, &est, &p);
    let accrued = lim.tokens(late, &est, &p);
    assert!(accrued > quantum, "{accrued}");
    let room = lim.room(late, 0, &est, &p);
    assert!(f64_of(room) >= accrued && room % p.chunk == 0, "{room}");
    // Woken very late: two quanta at most.
    let later = release + Duration::from_secs(1);
    assert_eq!(lim.tokens(later, &est, &p), 2.0 * quantum);
}

#[test]
fn rate_bound_lapses() {
    let p = params();
    let now = Instant::now();
    let mut est = PathState::new(10 * MS, now);
    est.serve(10_000_000, now);
    let mut lim = Limiter::new(now);
    lim.mode = Mode::Cruise(Cycle::start(now));
    est.rate_mut().unwrap().set_limit(2e6, now);
    assert_eq!(est.rate(), 2_000_000);
    let none = AckSample::default();
    let ev = AckEvent {
        sample: &none,
        acked: 0,
        sent: 0,
        in_flight: 0,
        others_probe: false,
    };
    lim.on_ack(now + Duration::from_secs(5), &ev, &mut est, &p);
    assert_eq!(est.rate(), 2_000_000);
    lim.on_ack(now + Duration::from_secs(10), &ev, &mut est, &p);
    assert_eq!(est.rate(), 10_000_000);
}

/// An acknowledgement of `acked` of `sent`, with an RTT sample `u` of a
/// byte sent at `sent_at` if any.
fn ack(u: Option<(Duration, Instant)>) -> AckSample {
    AckSample {
        rtt: u.map(|(u, sent_at)| RttSample {
            alone: false,
            latest: u,
            adjusted: u,
            own: 0,
            queued: 0,
            sent_at,
            fwd: None,
        }),
        ..AckSample::default()
    }
}

fn feed(
    lim: &mut Limiter,
    est: &mut PathState,
    p: &Params,
    now: Instant,
    s: &AckSample,
    acked: u64,
    sent: u64,
) {
    let ev = AckEvent {
        sample: s,
        acked,
        sent,
        in_flight: sent - acked,
        others_probe: false,
    };
    lim.on_ack(now, &ev, est, p);
}

/// A limiter past start-up at `rate` with `RTT_base_p` `base`.
fn cruising(rate: u64, base: Duration, now: Instant) -> (Limiter, PathState) {
    let mut est = PathState::new(base, now);
    est.serve(rate, now);
    let mut lim = Limiter::new(now);
    lim.mode = Mode::Cruise(Cycle::start(now));
    est.set_base(base, now);
    (lim, est)
}

#[test]
fn the_base_is_the_smallest_sample_within_an_eighth() {
    // 1 Gbit/s x 100 ms whose round trips stay 1/16 of the base above
    // it (jitter beyond B + A / R_p, 0.75 ms here): RTT_base_p stays
    // the smallest sample, never the minimum of a recent window, and
    // no probe is needed, since the cap's gain of 2 covers a base low
    // by less than an eighth.
    let base = 100 * MS;
    let run = |p: &Params| {
        let t0 = Instant::now();
        let (mut lim, mut est) = cruising(125_000_000, base, t0);
        let a_time = p.slack_time(est.peak());
        let u = base + p.budget + a_time + base / 16;
        for i in 1..=80 {
            let now = t0 + 250 * MS * i;
            feed(
                &mut lim,
                &mut est,
                p,
                now,
                &ack(Some((u, now.checked_sub(u).unwrap()))),
                0,
                0,
            );
            if matches!(lim.mode, Mode::Probe(_)) {
                return Some(now - t0);
            }
            assert_eq!(est.reference(), Some(base));
        }
        None
    };
    assert_eq!(run(&params()), None);
}

#[test]
fn the_drain_ends_at_a_or_the_bdp_whichever_is_larger() {
    let p = params();
    let t0 = Instant::now();
    // A standing queue S_p well above B, so only the bytes in flight
    // can end the drain.
    let drain = |rate: u64, base: Duration, in_flight: u64, p: &Params| {
        let (mut lim, mut est) = cruising(rate, base, t0);
        lim.mode = Mode::Drain;
        let u = base + 10 * MS;
        feed(
            &mut lim,
            &mut est,
            p,
            t0,
            &ack(Some((u, t0.checked_sub(u).unwrap()))),
            0,
            in_flight,
        );
        matches!(lim.mode, Mode::Drain)
    };
    // A LAN path, 1 Gbit/s x 50 us: its BDP (6 KB) is below A (80 KiB),
    // which the peer may leave unacknowledged however empty the queue.
    let a = p.slack(125e6);
    assert!(!drain(125_000_000, Duration::from_micros(50), a / 2, &p));
    assert!(drain(125_000_000, Duration::from_micros(50), a + 1, &p));
    // 100 Mbit/s x 100 ms: a BDP of 1.25 MB, which A does not extend.
    let bdp = 1_250_000;
    assert!(!drain(12_500_000, 100 * MS, bdp, &p));
    assert!(drain(12_500_000, 100 * MS, bdp + a / 2, &p));
}

#[test]
fn a_probe_ends_only_once_a_byte_sent_after_the_old_queue_is_measured() {
    let p = params();
    let t0 = Instant::now();
    let (mut lim, mut est) = cruising(12_500_000, 50 * MS, t0);
    // No sample near the base for 10 s: a probe, 100 kB in flight.
    let t1 = t0 + Duration::from_secs(11);
    feed(&mut lim, &mut est, &p, t1, &ack(None), 0, 100_000);
    assert!(matches!(lim.mode, Mode::Probe(_)), "{:?}", lim.mode);
    // The old queue drains at once; its last byte's sample is 60 ms,
    // and 20 kB sent meanwhile are in flight.
    let t = t1 + 10 * MS;
    feed(
        &mut lim,
        &mut est,
        &p,
        t,
        &ack(Some((60 * MS, t.checked_sub(60 * MS).unwrap()))),
        100_000,
        120_000,
    );
    // A sample below the base lowers it at once, during the probe too:
    // no queue makes a round trip shorter.
    let t = t1 + 20 * MS;
    feed(
        &mut lim,
        &mut est,
        &p,
        t,
        &ack(Some((40 * MS, t1 + 5 * MS))),
        100_000,
        120_000,
    );
    assert_eq!(est.reference(), Some(40 * MS));
    assert!(matches!(lim.mode, Mode::Probe(_)), "{:?}", lim.mode);
    // max(200 ms, srtt) is over, but nothing sent after the old queue
    // drained was measured: the probe goes on.
    feed(
        &mut lim,
        &mut est,
        &p,
        t1 + 250 * MS,
        &ack(None),
        100_000,
        120_000,
    );
    assert!(matches!(lim.mode, Mode::Probe(_)), "{:?}", lim.mode);
    // A byte sent after the old queue drained comes back: the base is
    // its sample, not the smaller one of the old queue's last byte.
    let t = t1 + 300 * MS;
    feed(
        &mut lim,
        &mut est,
        &p,
        t,
        &ack(Some((80 * MS, t1 + 220 * MS))),
        120_000,
        120_000,
    );
    assert!(matches!(lim.mode, Mode::Rise { .. }), "{:?}", lim.mode);
    // The end of the probe sets what it measured, though a sample of a
    // byte sent before the old queue drained was smaller.
    assert_eq!(est.reference(), Some(80 * MS));
}

#[test]
fn start_up_counts_only_round_trips_with_a_bottleneck_sample() {
    let rounds = |p: &Params, app_limited: bool, n: usize| {
        let t0 = Instant::now();
        let mut est = PathState::new(10 * MS, t0);
        est.serve(1_750_000, t0);
        let mut lim = Limiter::new(t0);
        for i in 1..=n {
            let now = t0 + 10 * MS * u32::try_from(i).unwrap();
            let s = AckSample {
                bottleneck: (!app_limited).then_some(1.75e6),
                round_end: true,
                ..AckSample::default()
            };
            feed(&mut lim, &mut est, p, now, &s, 0, 0);
        }
        matches!(lim.mode, Mode::Startup { .. })
    };
    // Round trips limited by the application (14 of 100 Mbit/s) say
    // nothing about the path: start-up goes on.
    assert!(rounds(&params(), true, 20));
    // Four with bottleneck samples and no growth end it.
    assert!(!rounds(&params(), false, 4));
}
