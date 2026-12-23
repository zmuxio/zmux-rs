//! The delivery window against flows on a controllable clock: a rig plays
//! sends and acknowledgements of one pipe through the window the way the
//! acknowledgement path does, and collects the windows and reports.

use std::time::{Duration, Instant};

use super::*;
use crate::proto::session::DeliveryLoad;
use crate::proto::session::peer_quality::Unreported;
use crate::util::f64_of;

const MS: Duration = Duration::from_millis(1);
const US: Duration = Duration::from_micros(1);
/// The peer's maximum ACK delay of the rig.
const MAD: Duration = Duration::from_millis(25);
/// The flows run at 768 KiB/s, acknowledged every 16 KiB.
const RATE: f64 = 786_432.0;
const BATCH: u64 = 16 << 10;

/// The time n bytes take at the flows' rate.
fn transmit(n: u64) -> Duration {
    Duration::from_secs_f64(f64_of(n) / RATE)
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap()
}

/// `d` less `less`, which it is not below.
fn minus(d: Duration, less: Duration) -> Duration {
    d.checked_sub(less).unwrap()
}

/// `k` times `d`.
fn times(d: Duration, k: impl TryInto<u32>) -> Duration {
    d * k.try_into().ok().unwrap()
}

fn ceil_to(t: Duration, g: Duration) -> Duration {
    if g.is_zero() {
        return t;
    }
    Duration::from_nanos(u64::try_from(t.as_nanos().div_ceil(g.as_nanos()) * g.as_nanos()).unwrap())
}

/// Whether `bytes` over `d` is within the rate x (1 ± slack/d).
fn within(bytes: u64, d: Duration, slack: Duration) -> bool {
    let got = f64_of(bytes) / d.as_secs_f64();
    (got / RATE - 1.0).abs() <= slack.as_secs_f64() / d.as_secs_f64() + 1e-9
}

/// A send or an acknowledgement of a flow, `at` after the rig's start.
#[derive(Clone, Copy)]
struct Event {
    at: Duration,
    ack: bool,
    pos: u64,
    delay: Duration,
    /// The receipt on the peer's clock in microseconds, when timed.
    peer: Option<u64>,
}

/// How an acknowledgement arrives: its time, ACK Delay and ACK Time, from
/// its true receipt at the peer.
type Arrive<'a> = &'a dyn Fn(usize, Duration) -> (Duration, Duration, Option<u64>);

/// A flow at the constant rate acknowledged every batch, `rtt` after its
/// sends.
fn flow(length: Duration, rtt: Duration, arrive: Arrive<'_>) -> Vec<Event> {
    flow_from(Duration::from_secs(1), 0, length, rtt, arrive)
}

/// The flow starting at `start` with `pos` bytes already acknowledged.
fn flow_from(
    start: Duration,
    pos0: u64,
    length: Duration,
    rtt: Duration,
    arrive: Arrive<'_>,
) -> Vec<Event> {
    let step = transmit(BATCH);
    let mut events = Vec::new();
    let mut k = 0;
    while step * k < length {
        let sent = start + step * k;
        let pos = pos0 + (u64::from(k) + 1) * BATCH;
        events.push(Event {
            at: sent,
            ack: false,
            pos,
            delay: Duration::ZERO,
            peer: None,
        });
        let (at, delay, peer) = arrive(k as usize, sent + rtt);
        events.push(Event {
            at,
            ack: true,
            pos,
            delay,
            peer,
        });
        k += 1;
    }
    // An acknowledgement goes before a send at the same time.
    events.sort_by_key(|e| (e.at, !e.ack));
    events
}

struct Rig {
    t0: Instant,
    window: Window,
    /// The rate estimator's round count and end, as `sample_ack` keeps them.
    round: u64,
    round_end: u64,
    sent: u64,
    in_flight: bool,
    topology: u64,
    generation: u64,
    limits: Limits,
    windows: Vec<Closed>,
    unreported: Unreported,
}

impl Rig {
    fn new() -> Self {
        Self {
            t0: Instant::now(),
            window: Window::default(),
            round: 0,
            round_end: 0,
            sent: 0,
            in_flight: false,
            topology: 0,
            generation: 0,
            limits: Limits::NONE,
            windows: Vec::new(),
            unreported: Unreported::default(),
        }
    }

    fn send(&mut self, n: u64) {
        if !self.in_flight {
            // The pipe was idle: a window never spans the gap.
            self.window.discard();
        }
        self.in_flight = true;
        self.sent += n;
    }

    /// An acknowledgement at `at` with the entry's ACK Delay and the
    /// frame's ACK Time `peer` in microseconds.
    fn ack(&mut self, pos: u64, at: Duration, delay: Duration, peer: Option<u64>) {
        let now = self.t0 + at;
        let peer = peer.and_then(|t| t.checked_sub(micros(delay)));
        let round_end = pos >= self.round_end;
        if round_end {
            self.round += 1;
            self.round_end = self.sent;
        }
        self.in_flight = pos < self.sent;
        self.window.reach(Reached {
            limits: self.limits,
            carried: true,
            coarse: false,
        });
        if !(round_end || self.window.due(now)) {
            return;
        }
        let advance = Advance {
            now,
            receipt: minus_instant(now, delay.min(MAD)),
            peer,
            cum: pos,
            round: self.round,
            round_end,
            floor: MAD,
            topology: self.topology,
            generation: self.generation,
        };
        if let Some(closed) = self.window.advance(&advance) {
            self.windows.push(closed);
            let sample = AckDelivery {
                start: closed.start,
                end: closed.end,
                interval: closed.interval,
                delivered: closed.bytes,
                bytes_per_second: 0,
                load: DeliveryLoad::Unknown,
                valid_for: Duration::from_secs(10),
            };
            self.unreported.add(sample, closed.chained);
        }
    }

    /// The span the next report carries.
    fn report(&mut self) -> Option<AckDelivery> {
        let span = self.unreported.report()?;
        self.unreported.reported();
        Some(span)
    }

    /// Plays the events, taking a report every `spacing` from 2 s; `before`
    /// runs ahead of each event.
    fn run(
        &mut self,
        events: &[Event],
        spacing: Duration,
        mut before: impl FnMut(&mut Self, &Event),
    ) -> Vec<AckDelivery> {
        let mut reports = Vec::new();
        let mut next = Duration::from_secs(2);
        let mut acked = 0;
        for e in events {
            if e.at >= next {
                reports.extend(self.report());
                next += spacing;
            }
            before(self, e);
            if !e.ack {
                self.send(BATCH);
            } else if e.pos > acked {
                acked = e.pos;
                self.ack(e.pos, e.at, e.delay, e.peer);
            }
        }
        reports
    }

    fn since_start(&self, t: Instant) -> Duration {
        t - self.t0
    }
}

fn minus_instant(t: Instant, d: Duration) -> Instant {
    t.checked_sub(d).unwrap()
}

fn untimed(receipt: Duration) -> (Duration, Duration, Option<u64>) {
    (receipt, Duration::ZERO, None)
}

/// A flow read on a clock of granularity g: every window and every report
/// is the rate within 2g over its duration, and the reports cover about a
/// second each.
#[test]
fn windows_follow_the_rate_on_coarse_clocks() {
    for g in [MS, 5 * MS, 10 * MS] {
        let mut r = Rig::new();
        let events = flow(Duration::from_secs(5), 50 * MS, &|_, receipt| {
            (ceil_to(receipt, g), Duration::ZERO, None)
        });
        let reports = r.run(&events, Duration::from_secs(1), |_, _| {});
        assert!(
            r.windows.len() >= 20,
            "g {g:?}: {} windows",
            r.windows.len()
        );
        for w in &r.windows {
            assert!(
                w.interval >= MAD
                    && w.interval <= WINDOW_TARGET
                    && within(w.bytes, w.interval, 2 * g),
                "g {g:?}: window {w:?} outside the rate x (1 ± 2g/W)"
            );
        }
        assert!(reports.len() >= 3, "g {g:?}: {} reports", reports.len());
        for q in &reports[1..] {
            assert!(
                q.interval >= 900 * MS
                    && q.interval <= WINDOW_TARGET
                    && within(q.delivered, q.interval, 2 * g),
                "g {g:?}: report {q:?} outside the rate x (1 ± 2g/W)"
            );
        }
    }
}

/// Acknowledgements arriving in clusters (four at once, as after ACK
/// compression) move a window's ends by at most the cluster's spread.
#[test]
fn ack_clusters_move_a_window_by_at_most_their_spread() {
    const CLUSTER: usize = 4;
    let spread = transmit((CLUSTER as u64 - 1) * BATCH);
    let mut r = Rig::new();
    let last = std::cell::Cell::new(Duration::ZERO);
    let events = flow(Duration::from_secs(5), 50 * MS, &|k, receipt| {
        if k % CLUSTER == 0 {
            last.set(receipt + spread);
        }
        (last.get(), Duration::ZERO, None)
    });
    let reports = r.run(&events, Duration::from_secs(1), |_, _| {});
    assert!(r.windows.len() >= 10 && reports.len() >= 3);
    for w in &r.windows {
        assert!(within(w.bytes, w.interval, 2 * spread), "window {w:?}");
    }
    for q in &reports {
        assert!(within(q.delivered, q.interval, 2 * spread), "report {q:?}");
    }
}

/// The peer holds each acknowledgement up to its maximum ACK delay and
/// reports the delay: the windows remove it. With ACK Time, the peer's
/// clock also removes the return-trip jitter of the acknowledgements, and
/// consecutive windows stay contiguous on the local clock.
#[test]
fn ack_delay_and_ack_time_are_removed_from_the_window() {
    let jitter = |k: usize, limit: Duration| limit * u32::try_from(k * 7919 % 23).unwrap() / 23;
    for timed in [false, true] {
        let mut r = Rig::new();
        let events = flow(Duration::from_secs(5), 50 * MS, &|k, receipt| {
            let delay = jitter(k, MAD);
            if !timed {
                return (receipt + delay, delay, None);
            }
            // The return trip varies by up to 20 ms; the peer's clock is
            // 3 s ahead of ours.
            let peer = micros(receipt + delay + Duration::from_secs(3));
            (receipt + delay + jitter(k + 5, 20 * MS), delay, Some(peer))
        });
        r.run(&events, Duration::from_secs(1), |_, _| {});
        assert!(
            r.windows.len() >= 20,
            "timed {timed}: {} windows",
            r.windows.len()
        );
        for pair in r.windows.windows(2) {
            // Only the ACK Delay's microsecond truncation remains.
            assert!(
                within(pair[1].bytes, pair[1].interval, 2 * US),
                "{:?}",
                pair[1]
            );
            assert_eq!(pair[1].start, pair[0].end, "windows are contiguous");
        }
    }
    // Without the correction the same acknowledgements are off by the
    // delays.
    let mut r = Rig::new();
    let events = flow(Duration::from_secs(5), 50 * MS, &|k, receipt| {
        (receipt + jitter(k, MAD), Duration::ZERO, None)
    });
    r.run(&events, Duration::from_secs(1), |_, _| {});
    assert!(
        r.windows
            .iter()
            .any(|w| !within(w.bytes, w.interval, 2 * US))
    );
}

/// After an idle pipe resumes, the first window starts after the pause; a
/// burst shorter than the minimum window is no evidence.
#[test]
fn a_window_never_spans_an_idle_gap() {
    let mut r = Rig::new();
    let first = flow(Duration::from_secs(1), 50 * MS, &|_, receipt| {
        untimed(receipt)
    });
    r.run(&first, Duration::from_secs(1), |_, _| {});
    let published = r.windows.len();
    assert!(published > 0);
    // Three batches acknowledged within 10 ms of each other, after a pause.
    let resume = Duration::from_secs(5);
    let mut pos = r.sent;
    for _ in 0..3 {
        r.send(BATCH);
    }
    for i in 0..3u32 {
        pos += BATCH;
        r.ack(pos, resume + 50 * MS + 5 * MS * i, Duration::ZERO, None);
    }
    assert_eq!(
        r.windows.len(),
        published,
        "a burst after the pause published"
    );
    // A second flow after another pause: its first window starts after it.
    let second = Duration::from_secs(8);
    let events = flow_from(
        second,
        pos,
        Duration::from_secs(2),
        50 * MS,
        &|_, receipt| untimed(receipt),
    );
    r.run(&events, Duration::from_secs(1), |_, _| {});
    let w = r
        .windows
        .get(published)
        .expect("a window after the second resumption");
    assert!(r.since_start(w.start) >= second, "{w:?} spans the pause");
    assert!(within(w.bytes, w.interval, US), "{w:?} is not the rate");
}

/// A window opened between round ends waits for a whole round trip: with a
/// 300 ms round trip, a window reopened mid-round after a withdrawal is no
/// shorter than the round trip less one batch.
#[test]
fn a_window_spans_a_whole_round_trip() {
    const RTT: Duration = Duration::from_millis(300);
    let mut r = Rig::new();
    let events = flow(Duration::from_secs(5), RTT, &|_, receipt| untimed(receipt));
    let mut withdrawn = false;
    r.run(&events, Duration::from_secs(1), |r, e| {
        if !withdrawn && e.ack && e.at >= Duration::from_millis(3100) {
            withdrawn = true;
            r.window.discard();
        }
    });
    assert!(r.windows.len() >= 8, "{} windows", r.windows.len());
    // Past the last send (at 6 s) the tail of the acknowledgements ends the
    // rounds at once: the windows that open there are not measured.
    for w in r
        .windows
        .iter()
        .filter(|w| r.since_start(w.start) < Duration::from_secs(6))
    {
        assert!(
            w.interval >= minus(RTT, transmit(BATCH)),
            "window {w:?} shorter than the round trip"
        );
    }
}

/// A round trip longer than a second closes the window at the first
/// advance past 1 s.
#[test]
fn a_long_round_trip_closes_after_a_second() {
    const RTT: Duration = Duration::from_millis(1500);
    let mut r = Rig::new();
    let events = flow(Duration::from_secs(8), RTT, &|_, receipt| untimed(receipt));
    r.run(&events, Duration::from_secs(1), |_, _| {});
    assert!(r.windows.len() >= 3);
    // Past the last send (at 9 s) the tail of the acknowledgements ends the
    // rounds at once: the windows that open there are not measured.
    for w in r
        .windows
        .iter()
        .filter(|w| r.since_start(w.start) < Duration::from_secs(9))
    {
        assert!(
            w.interval >= WINDOW_TARGET && w.interval <= WINDOW_TARGET + transmit(BATCH),
            "window {w:?}"
        );
    }
}

/// A change of the session's topology or of the pipe's send direction, and
/// a pipe that is not active, discard the open window: the advance that
/// meets it opens the next one instead of closing the old.
#[test]
fn a_window_does_not_span_a_change() {
    for change in ["topology", "generation", "discard"] {
        let mut r = Rig::new();
        let events = flow(Duration::from_secs(5), 50 * MS, &|_, receipt| {
            untimed(receipt)
        });
        let mut done = false;
        let mut at_change = None;
        r.run(&events, Duration::from_secs(1), |r, e| {
            if !done && e.ack && e.at >= Duration::from_millis(2500) {
                done = true;
                at_change = Some(e.at);
                match change {
                    "topology" => r.topology += 1,
                    "generation" => r.generation += 1,
                    _ => r.window.discard(),
                }
            }
        });
        let at = r.t0 + at_change.unwrap();
        assert!(done && r.windows.len() >= 8);
        // None spans the change; the first after it opens at the first
        // advance that finds it.
        for w in &r.windows {
            assert!(
                w.end < at || w.start >= at,
                "{change}: {w:?} spans the change"
            );
        }
    }
}

/// What a window covers decides its load: the closing advance's own
/// batches count, the opening advance's do not.
#[test]
fn limits_belong_to_the_window_that_acknowledges_them() {
    let cases = [
        ("no limits", Limits::NONE),
        ("a bubble", Limits::BUBBLE),
        ("a credit block", Limits::CREDIT),
        ("a restricted share", Limits::RESTRICTED),
    ];
    for (name, limits) in cases {
        let mut r = Rig::new();
        let events = flow(Duration::from_secs(2), 50 * MS, &|_, receipt| {
            untimed(receipt)
        });
        let mut limited_end = 0;
        let mut acked = 0;
        let mut limited = Vec::new();
        for e in &events {
            if !e.ack {
                r.send(BATCH);
                continue;
            }
            if e.pos > acked {
                acked = e.pos;
                // The tenth batch carries the limit.
                r.limits = if e.pos == 10 * BATCH {
                    limits
                } else {
                    Limits::NONE
                };
                let before = r.windows.len();
                r.ack(e.pos, e.at, e.delay, e.peer);
                if r.windows.len() > before {
                    let w = r.windows.last().unwrap();
                    limited.push((w.limits, w.carried, w.bytes, e.pos));
                }
                limited_end = e.pos;
            }
        }
        assert!(limited_end > 10 * BATCH && limited.len() >= 4, "{name}");
        let marked: Vec<_> = limited.iter().filter(|w| w.0 != Limits::NONE).collect();
        if limits == Limits::NONE {
            assert!(marked.is_empty(), "{name}: {marked:?}");
        } else {
            // Exactly the window that closes at or past the tenth batch and
            // opened before it carries the limit.
            assert_eq!(marked.len(), 1, "{name}: {limited:?}");
            let (l, _, bytes, end) = *marked[0];
            assert_eq!(l, limits);
            assert!(end - bytes < 10 * BATCH && 10 * BATCH <= end, "{name}");
        }
        assert!(
            limited.iter().all(|w| w.1),
            "{name}: stream data was acknowledged"
        );
    }
}

/// A coarse record of batches discards the window and the advance opens a
/// new one; limits and stream data of the batches an advance reaches are
/// kept until it closes.
#[test]
fn a_coarse_advance_discards_the_open_window() {
    let mut w = Window::default();
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let advance = |ms: u64, cum: u64, round: u64, round_end: bool| Advance {
        now: at(ms),
        receipt: at(ms),
        peer: None,
        cum,
        round,
        round_end,
        floor: MAD,
        topology: 0,
        generation: 0,
    };
    assert!(w.advance(&advance(0, 100, 1, true)).is_none());
    assert!(w.is_open());
    w.reach(Reached {
        limits: Limits::BUBBLE,
        carried: true,
        coarse: false,
    });
    assert_eq!(w.limits(), Limits::BUBBLE);
    w.reach(Reached {
        limits: Limits::NONE,
        carried: false,
        coarse: true,
    });
    assert!(!w.is_open() && w.limits().is_none());
    // Examined at once: no window is open, so no due time.
    assert!(w.due(at(1)));
    assert!(w.advance(&advance(1, 200, 1, false)).is_none() && w.is_open());
    // The end of the round it opened in is not a whole round trip; the end
    // of the next closes it, and the closing advance opens the next,
    // chained to it.
    assert!(w.advance(&advance(100, 300, 2, true)).is_none());
    let closed = w.advance(&advance(300, 500, 3, true)).expect("closed");
    assert_eq!(
        (closed.bytes, closed.interval, closed.chained),
        (300, 299 * MS, false)
    );
    let next = w.advance(&advance(400, 600, 4, true)).expect("closed");
    assert_eq!((next.start, next.chained), (closed.end, true));
}

/// Reports further apart than a second: each report is the newest span of at
/// most 1 s, spans never overlap, and a span completed while an earlier one
/// waits replaces it.
#[test]
fn reports_are_the_newest_span_and_never_overlap() {
    let mut r = Rig::new();
    let events = flow(Duration::from_secs(9), 50 * MS, &|_, receipt| {
        untimed(receipt)
    });
    let spacing = Duration::from_millis(1300);
    let reports = r.run(&events, spacing, |_, _| {});
    assert!(reports.len() >= 5, "{} reports", reports.len());
    for (i, q) in reports.iter().enumerate() {
        let taken = Duration::from_secs(2) + times(spacing, i);
        assert!(
            q.interval <= WINDOW_TARGET && within(q.delivered, q.interval, US),
            "report {i} {q:?}"
        );
        // The span ends within a second and a window of the report.
        assert!(
            r.since_start(q.end) + WINDOW_TARGET + 100 * MS >= taken,
            "report {i} at {taken:?} carries a stale span {q:?}"
        );
        if i > 0 {
            assert!(
                q.start >= reports[i - 1].end,
                "report {i} overlaps the previous one"
            );
        }
    }
}

/// Windows chain into one span while it stays within a second; the weakest
/// load is taken; a window that does not continue the span, or would take it
/// past a second, completes it.
#[test]
fn chained_windows_merge_up_to_one_entry() {
    let t0 = Instant::now();
    let span = |from: u64, to: u64, bytes: u64, load| AckDelivery {
        start: t0 + Duration::from_millis(from),
        end: t0 + Duration::from_millis(to),
        interval: Duration::from_millis(to - from),
        delivered: bytes,
        bytes_per_second: 0,
        load,
        valid_for: Duration::from_secs(10),
    };
    let mut u = Unreported::default();
    u.add(span(0, 250, 12_000, DeliveryLoad::Unknown), false);
    u.add(span(250, 500, 18_000, DeliveryLoad::CreditLimited), true);
    let merged = u.report().unwrap();
    assert_eq!(merged.interval, 500 * MS);
    assert_eq!(merged.delivered, 30_000);
    assert_eq!(merged.load, DeliveryLoad::Unknown, "the weakest load");
    assert_eq!(merged.bytes_per_second, 60_000);
    // Past the bound: the first completes and waits, the second is pending.
    u.add(span(500, 1100, 6_000, DeliveryLoad::Backlogged), true);
    assert_eq!(u.report().unwrap().interval, 500 * MS);
    u.reported();
    assert_eq!(u.report().unwrap().interval, 600 * MS);
    // A span completed while another waits replaces it.
    u.add(span(2000, 2100, 1, DeliveryLoad::Backlogged), false);
    u.add(span(3000, 3100, 2, DeliveryLoad::Backlogged), false);
    assert_eq!(u.report().unwrap().delivered, 1);
    u.reported();
    assert_eq!(u.report().unwrap().delivered, 2);
    u.reported();
    assert!(u.is_empty());
}

/// Where the position advances less than once a second, as on a slow carrier
/// acknowledged in large units, each window closes at the next advance and a
/// report carries it whole; none is dropped for its length.
#[test]
fn sparse_advances_give_windows_longer_than_a_second() {
    const GAP: Duration = Duration::from_millis(1333);
    for rtt in [50 * MS, Duration::from_secs(3)] {
        let mut r = Rig::new();
        let mut events = flow(Duration::from_secs(20), rtt, &|_, receipt| {
            (ceil_to(receipt, GAP), Duration::ZERO, None)
        });
        // One acknowledgement per gap: the last of those arriving together.
        let mut last = std::collections::HashMap::new();
        for e in events.iter().filter(|e| e.ack) {
            let at = last.entry(e.at).or_insert(0);
            *at = (*at).max(e.pos);
        }
        events.retain(|e| !e.ack || e.pos == last[&e.at]);
        let reports = r.run(&events, Duration::from_secs(1), |_, _| {});
        let mut covered = Duration::ZERO;
        for w in &r.windows {
            if r.since_start(w.end) > Duration::from_secs(21) {
                break; // the flow ended within it
            }
            assert!(
                w.interval >= GAP && within(w.bytes, w.interval, 2 * transmit(BATCH)),
                "rtt {rtt:?}: window {w:?}"
            );
            covered += w.interval;
        }
        assert!(
            covered >= Duration::from_secs(14) && reports.len() >= 5,
            "rtt {rtt:?}: {} windows cover {covered:?}, {} reports",
            r.windows.len(),
            reports.len()
        );
        assert!(reports.iter().any(|q| q.interval >= GAP), "rtt {rtt:?}");
    }
}

mod session {
    use std::sync::Arc;
    use std::time::Duration;

    use super::{MAD, MS, times};
    use crate::proto::session::delivery::{Limits, Marks};
    use crate::proto::session::policy::Binding;
    use crate::proto::session::sched::tests::two_pipes;
    use crate::proto::session::{DeliveryLoad, Scheduler, SessionCore};
    use crate::util::f64_of;

    fn rig() -> SessionCore {
        let (mut s, _) = two_pipes(Scheduler::Affinity, None, 4096);
        Arc::make_mut(&mut s.config).test_hooks.unpaced = true;
        s
    }

    /// What closes a window: its limits, whether it acknowledged stream
    /// data, and what the session's credit and local limits make of them.
    #[test]
    fn the_load_of_a_closing_window() {
        use DeliveryLoad::{ApplicationLimited, Backlogged, CreditLimited, Unknown};
        let mut s = rig();
        let waiting = s.streams.send_flow().buffered;
        assert!(waiting > 0, "the fixture's stream has data written");
        // Data waits: a bubble is no application limit.
        let waits = [
            (Limits::NONE, true, Backlogged),
            (Limits::NONE, false, Unknown),
            (Limits::RESTRICTED, true, Unknown),
            (Limits::CREDIT, true, CreditLimited),
            (Limits::BUBBLE, true, Unknown),
            (Limits::BUBBLE | Limits::CREDIT, true, CreditLimited),
        ];
        for (limits, carried, want) in waits {
            assert_eq!(
                s.delivery_load(0, limits, carried),
                want,
                "{limits:?} {carried}"
            );
        }
        // Nothing waits: the bubble counts.
        s.streams.send_flow_mut().buffered = 0;
        assert_eq!(s.delivery_load(0, Limits::BUBBLE, true), ApplicationLimited);
        assert_eq!(
            s.delivery_load(0, Limits::BUBBLE | Limits::CREDIT, true),
            CreditLimited
        );
        // Exhausted session credit with data waiting outranks the limits.
        s.streams.send_flow_mut().buffered = waiting;
        let flow = s.streams.send_flow_mut();
        flow.used = flow.max;
        assert_eq!(s.delivery_load(0, Limits::NONE, true), CreditLimited);
        s.streams.send_flow_mut().used = 0;
        // The pipe's own rate bound is a local limit, so is pacing.
        s.out_mut(0).unwrap().est_mut().rate_lo = Some(1000);
        assert_eq!(
            s.delivery_load(0, Limits::NONE, true),
            DeliveryLoad::LocallyLimited
        );
        s.out_mut(0).unwrap().est_mut().rate_lo = None;
        Arc::make_mut(&mut s.config).test_hooks.unpaced = false;
        assert!(s.paced(s.out_ref(0).unwrap()));
        assert_eq!(
            s.delivery_load(0, Limits::NONE, true),
            DeliveryLoad::LocallyLimited
        );
    }

    /// Redundant copies neither prove nor disprove a backlog: the frames of a
    /// batch that are copies restrict nothing, other frames of streams not
    /// held to the pipe still do.
    #[test]
    fn copies_leave_the_batch_unrestricted() {
        let (mut s, key) = two_pipes(Scheduler::Affinity, None, 4096);
        assert!(
            !s.unrestricted_delivery_stream(0, key),
            "the stream is not bound to pipe 0"
        );
        let frame = |off, copy| crate::proto::session::pipes::SentFrame::Stream {
            key,
            off,
            len: 100,
            fin: false,
            copy,
        };
        let log = s.mp_mut().batch_mut();
        log.txlog.push((0, frame(0, false)));
        assert!(s.batch_restricted(0), "data of a movable stream restricts");
        let log = s.mp_mut().batch_mut();
        log.txlog[0].1 = frame(0, true);
        assert!(!s.batch_restricted(0), "a copy does not");
        let log = s.mp_mut().batch_mut();
        log.txlog.push((0, frame(100, false)));
        assert!(s.batch_restricted(0), "the data beside it does");
    }

    /// Plays a 200 KB/s flow of 1000 byte batches on pipe 0 through the
    /// session's acknowledgement path, 10 ms round trips; `moment` runs
    /// before each send.
    fn play(s: &mut SessionCore, steps: u64, mut moment: impl FnMut(&mut SessionCore, u64)) {
        let t0 = s.now;
        for step in 0..steps {
            let at = t0 + times(MS * 5, step);
            s.tick(at);
            if step >= 2 {
                // The batch sent two steps ago arrives.
                s.process_ack(0, 0, (step - 1) * 1000, Duration::ZERO, None, at);
            }
            moment(s, step);
            let out = s.out_mut(0).unwrap();
            out.mark_batch(Marks {
                stream: true,
                restricted: false,
                paced: true,
            });
            out.batch_sent(0, 1000, 1, Some(1000), 0);
            out.mp_batch_sent(0, true, None, at);
        }
    }

    /// A flow on a pipe of a multipath session through the real
    /// acknowledgement path publishes windows at least the peer's ACK delay
    /// long: Backlogged and at the flow's rate when nothing limits it, and
    /// limited by what the pipe's write opportunities ended behind: the
    /// application's, or the peer's credit.
    #[test]
    fn the_acknowledgement_path_publishes_windows() {
        let mut s = rig();
        play(&mut s, 80, |_, _| {});
        let sample = s
            .out_ref(0)
            .unwrap()
            .est()
            .ack_delivery()
            .expect("a window");
        assert!(sample.interval >= MAD, "{sample:?}");
        assert_eq!(sample.end - sample.start, sample.interval);
        let rate = f64_of(sample.bytes_per_second);
        assert!((rate / 200_000.0 - 1.0).abs() < 0.15, "{sample:?}");
        assert_eq!(sample.load, DeliveryLoad::Backlogged);
        assert!(s.out_ref(2).unwrap().est().ack_delivery().is_none());

        // Each write opportunity ends with nothing waiting for the pipe.
        let mut s = rig();
        s.streams.send_flow_mut().buffered = 0;
        play(&mut s, 80, |s, _| {
            let credit = s.credit_holds(0);
            s.out_mut(0).unwrap().opportunity_ended(false, credit);
        });
        let sample = s
            .out_ref(0)
            .unwrap()
            .est()
            .ack_delivery()
            .expect("a window");
        assert_eq!(sample.load, DeliveryLoad::ApplicationLimited);

        // The same, while a stream bound to the pipe awaits its credit.
        let (mut s, key) = two_pipes(Scheduler::Affinity, None, 4096);
        Arc::make_mut(&mut s.config).test_hooks.unpaced = true;
        s.streams.send_flow_mut().buffered = 0;
        let send = s.streams.send_mut(key).unwrap();
        send.max_data = 0;
        send.mp_mut().bound = Some(Binding {
            pipe: 0,
            provisional: false,
            epoch: 0,
            move_to: None,
        });
        s.sync_credit(key);
        assert!(s.credit_holds(0));
        play(&mut s, 80, |s, _| {
            let credit = s.credit_holds(0);
            s.out_mut(0).unwrap().opportunity_ended(false, credit);
        });
        let sample = s
            .out_ref(0)
            .unwrap()
            .est()
            .ack_delivery()
            .expect("a window");
        assert_eq!(sample.load, DeliveryLoad::CreditLimited);
    }

    /// Windows are not published while the pipe is not ACTIVE, and the one
    /// open when it turned suspect does not survive the stall: the first
    /// window after the recovery starts at an advance after it.
    #[test]
    fn a_suspect_pipe_publishes_no_window() {
        let mut s = rig();
        play(&mut s, 40, |_, _| {});
        let before = s
            .out_ref(0)
            .unwrap()
            .est()
            .ack_delivery()
            .expect("a window");
        let now = s.now;
        assert!(s.out_mut(0).unwrap().suspect(now));
        let mut recovered = None;
        for k in 1..80u64 {
            let at = now + times(MS * 5, k);
            s.tick(at);
            let out = s.out_mut(0).unwrap();
            out.batch_sent(0, 1000, 1, Some(1000), 0);
            out.mp_batch_sent(0, true, None, at);
            let pos = (out.acked() + 1000).min(out.sent_on(0));
            let active = out.public_state() == crate::OutboundState::Active;
            s.process_ack(0, 0, pos, Duration::ZERO, None, at);
            let sample = s
                .out_ref(0)
                .unwrap()
                .est()
                .ack_delivery()
                .expect("a window");
            if !active {
                assert_eq!(
                    sample, before,
                    "a window closed while the pipe was not active"
                );
            } else if recovered.is_none() {
                recovered = Some(at);
            }
        }
        let recovered = recovered.expect("the pipe recovered");
        let after = s.out_ref(0).unwrap().est().ack_delivery().unwrap();
        assert!(
            after != before && after.start >= recovered,
            "{after:?} spans the stall"
        );
    }
}

/// The two moments a pipe keeps are those of two separate positions, in any
/// order of ends and acknowledgements.
#[test]
fn bubbles_keep_the_last_moment_of_each_kind() {
    const STEPS: u32 = 7;
    // Each digit of `run` is a step: an end of either kind, or an
    // acknowledgement of everything or of all but the newest bytes.
    for run in 0..4_u32.pow(STEPS) {
        let mut bubbles = Bubbles::default();
        let (mut app, mut credit) = (None, None);
        let (mut sent, mut left) = (0_u64, run);
        for _ in 0..STEPS {
            match left % 4 {
                kind @ (0 | 1) => {
                    *if kind == 1 { &mut credit } else { &mut app } = Some(sent);
                    bubbles.end(sent, kind == 1);
                    sent += 10;
                }
                behind => {
                    let pos = sent.saturating_sub((behind - 2).into());
                    let pos = pos.saturating_sub(u64::from(behind == 3) * 14);
                    app = app.filter(|&at| pos < at);
                    credit = credit.filter(|&at| pos < at);
                    bubbles.acked(pos);
                }
            }
            left /= 4;
            let mut limits = Limits::NONE;
            if app.is_some() {
                limits |= Limits::BUBBLE;
            }
            if credit.is_some() {
                limits |= Limits::CREDIT;
            }
            assert_eq!(bubbles.limits(), limits, "run {run}");
            assert_eq!(bubbles.any(), !limits.is_none());
        }
    }
}
