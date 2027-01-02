//! Windows over random and moving paths, on a virtual clock of milliseconds.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    reason = "the virtual quantities are small and bounded"
)]

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::proto::session::pipes::splitmix;
use crate::proto::session::{Config, Dir, Role, SessionCore, StreamKey};

const WINDOW: u64 = 256 << 10;

struct Random(u64);

impl Random {
    fn unit(&mut self) -> f64 {
        (splitmix(&mut self.0) >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Below `n`.
    fn int(&mut self, n: u64) -> u64 {
        splitmix(&mut self.0) % n
    }
}

/// Consumes what a virtual link delivers before it updates credit in both
/// scopes.
struct Receiver {
    core: SessionCore,
    key: StreamKey,
    start: Instant,
    /// The last limit sent, whichever scope set it.
    limit: u64,
    read: u64,
}

impl Receiver {
    fn new(rtt: u64) -> Self {
        let mut config = Config::default();
        config.windows.initial_connection_receive_window = WINDOW;
        config.windows.initial_stream_receive_window = WINDOW;
        config.memory_budget = Some(crate::MemoryBudget::new(None));
        let start = Instant::now();
        let mut core = SessionCore::new(config, Role::Client, None, start).unwrap();
        core.set_carrier_rtt(Some(Duration::from_millis(rtt)));
        let key = core.open(Dir::Bidi).unwrap();
        Self {
            core,
            key,
            start,
            limit: WINDOW,
            read: 0,
        }
    }

    /// The limit to send, if an update is due.
    fn receive(&mut self, ms: u64, n: u64, blocked: bool) -> Option<u64> {
        let s = &mut self.core;
        s.now = self.start + Duration::from_millis(ms);
        self.read += n;
        s.streams.count_received(n);
        s.credit_received(n, n, 0);
        if blocked {
            s.streams.session_use().ran_out();
        }
        let r = s.streams.recv_mut(self.key).unwrap();
        (r.received, r.contig, r.read_offset) = (self.read, self.read, self.read);
        if blocked {
            r.usage.ran_out();
        }
        s.credit_consumed(n);
        s.tune_read(self.key, n);
        let wanted = s.session_credit_value();
        let session = s.reserve_receive_credit(wanted);
        s.streams.max_data_written(session);
        let r = s.streams.recv(self.key).unwrap();
        let limit = session.min(r.read_offset + r.window);
        let window = r.window.min(s.streams.recv_flow().window);
        let due = limit - self.limit >= crate::proto::session::streams::regular_delta(window)
            || blocked && limit != self.limit;
        due.then(|| {
            self.limit = limit;
            limit
        })
    }
}

/// Bytes that arrive at a time, sent with the last credit or not.
struct Flight {
    at: u64,
    bytes: u64,
    blocked: bool,
}

fn arrived(flight: &mut VecDeque<Flight>, ms: u64) -> Option<Flight> {
    (flight.front()?.at <= ms).then(|| flight.pop_front())?
}

/// Offers service at fixed times, whatever the grants. At a millisecond
/// tick a saturated sender fills a finite queue, then the token bucket
/// drains it. Times are in milliseconds, the rate in bytes per one.
#[derive(Clone, Copy)]
struct Link {
    rtt: u64,
    forward: u64,
    burst: u64,
    depth: u64,
    rate: u64,
    tail: f64,
}

impl Link {
    fn random(g: &mut Random) -> Self {
        let rtt = 1 + g.int(600);
        Self {
            rtt,
            forward: g.int(rtt + 1),
            burst: 1 + g.int(rtt),
            depth: 1 + g.int(4 * rtt),
            rate: (12.5 * 1e4f64.powf(g.unit())).round() as u64,
            tail: g.unit() * rtt as f64 / 4.,
        }
    }

    /// A Pareto tail with finite mean, clipped to keep a rare outlier
    /// within the virtual run.
    fn spread(&self, g: &mut Random) -> u64 {
        (self.tail * (1. / (1. - g.unit()).sqrt() - 1.)).min(2000.) as u64
    }
}

/// The share of the offered service that the sender used over 24 s, with
/// another link from some point on.
fn random_run(seed: u64) -> f64 {
    let mut g = Random(seed);
    let mut link = Link::random(&mut g);
    let floor = link.rtt;
    let change = 3000 + g.int(6000);
    let (mut period, mut next, mut loss_end, mut repair) = (link.burst, 0, 0, 0);
    let mut r = Receiver::new(floor);
    let mut credit = r.limit;
    let mut flight = VecDeque::new();
    let mut updates = VecDeque::new();
    let (mut bucket, mut offered, mut sent, mut placed, mut capacity) = (0, 0, 0, 0, 0);
    let (mut last, mut back) = (0, 0);
    for ms in 0..24000 {
        if ms == change {
            link = Link::random(&mut g);
            // The minimum stays behind when the path became longer.
            let rtt = Duration::from_millis(floor.min(link.rtt));
            r.core.set_carrier_rtt(Some(rtt));
            (period, next) = (link.burst, ms);
        }
        while let Some(&(at, limit)) = updates.front()
            && at <= ms
        {
            credit = limit;
            updates.pop_front();
        }
        let queue = link.depth * link.rate;
        placed = placed.max(credit.min(sent + queue));
        if ms == next {
            bucket = period * link.rate;
            offered = bucket;
            next += period;
        }
        let service = offered.min(queue);
        offered -= service;
        capacity += service;
        if ms >= loss_end && g.int(2000) == 0 {
            loss_end = ms + 2 + g.int(12);
            repair = loss_end + link.rtt;
        }
        let mut delay = link.spread(&mut g);
        let reverse = link.rtt - link.forward + link.spread(&mut g) * link.forward / link.rtt;
        if ms < loss_end {
            delay += repair - ms;
        }
        let bytes = (placed - sent).min(bucket).min(queue);
        if bytes != 0 {
            bucket -= bytes;
            sent += bytes;
            last = last.max(ms + link.forward + delay);
            flight.push_back(Flight {
                at: last,
                bytes,
                blocked: sent == credit,
            });
        }
        while let Some(f) = arrived(&mut flight, ms) {
            if let Some(limit) = r.receive(ms, f.bytes, f.blocked) {
                back = back.max(ms + reverse);
                updates.push_back((back, limit));
            }
        }
    }
    assert!(sent > 0 && sent <= capacity, "seed {seed}");
    100. * sent as f64 / capacity as f64
}

/// The first round trips at the initial window account for most of what is
/// missing. The means of groups of 256 paths differ by three points, so the
/// sample is larger.
#[test]
fn random_paths_stay_used() {
    let mut used: Vec<f64> = (0..1024).map(random_run).collect();
    used.sort_by(f64::total_cmp);
    let mean = used.iter().sum::<f64>() / used.len() as f64;
    let low = used[used.len() / 20];
    eprintln!("mean {mean:.2} p5 {low:.2} min {:.2}", used[0]);
    assert!(mean >= 90. && low >= 50., "mean {mean:.2} p5 {low:.2}");
}

/// A moving receiver: every second or two the round trip and the rate
/// change, arrivals spread over 200 ms, and the path fails for 2 s in 20.
#[test]
fn a_moving_receiver_keeps_its_rate() {
    for seed in 1..=3 {
        let mut g = Random(seed);
        let mut r = Receiver::new(60);
        let mut credit = r.limit;
        let mut flight = VecDeque::new();
        let mut updates = VecDeque::new();
        let (mut sent, mut available) = (0, 0);
        let (mut change, mut rtt, mut rate, mut last) = (0, 60, 40, 0);
        for ms in 0..60000 {
            if ms == change {
                change = ms + 1000 + g.int(1001);
                rtt = 60 + g.int(191);
                rate = 2 + g.int(39);
            }
            let spread = g.int(201);
            if ms >= 20000 && ms % 20000 < 2000 {
                continue;
            }
            while let Some(&(at, limit)) = updates.front()
                && at <= ms
            {
                credit = limit;
                updates.pop_front();
            }
            let capacity = rate * 125;
            available += capacity;
            let bytes = (credit - sent).min(capacity);
            if bytes != 0 {
                sent += bytes;
                last = last.max(ms + rtt / 2 + spread);
                flight.push_back(Flight {
                    at: last,
                    bytes,
                    blocked: sent == credit,
                });
            }
            while let Some(f) = arrived(&mut flight, ms) {
                if let Some(limit) = r.receive(ms, f.bytes, f.blocked) {
                    updates.push_back((ms + rtt.div_ceil(2), limit));
                }
            }
        }
        let share = 100. * sent as f64 / available as f64;
        eprintln!("seed {seed}: {share:.2} %");
        assert!(share >= 98., "seed {seed}: {share:.2} %");
    }
}
