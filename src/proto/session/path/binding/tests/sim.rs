//! Two cores joined by pipes with a rate and a delay each, stepped from event
//! to event: every time in it is exact and none is the host's.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::proto::frame::Dir;
use crate::proto::listener::{ListenerConfig, ListenerCore};
use crate::proto::record::Framing;
use crate::proto::seal::RecordMode;
use crate::proto::session::pipes::{OutPipe, OutState, SentFrame};
use crate::proto::session::sched::tests::{config, join};
use crate::proto::session::{
    Config, CoreEvent, PipeHalf, PipeHealthChange, PipeId, PipeOptions, Role, Scheduler,
    SessionCore, State, StreamKey, TransmitBuf,
};
use crate::util::f64_of;

pub(super) const KIB: usize = 1 << 10;
pub(super) const MIB: usize = 1 << 20;

/// Bytes per second at a time after the start.
pub(super) type Rate = Box<dyn Fn(Duration) -> f64>;

pub(super) const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

pub(super) fn steady(rate: f64) -> Rate {
    Box::new(move |_| rate)
}

pub(super) fn drops(at: Duration, before: f64, after: f64) -> Rate {
    Box::new(move |t| if t < at { before } else { after })
}

/// Collects what is not as wanted, so that a run shows all of it.
#[derive(Default)]
pub(super) struct Wrong(Vec<String>);

impl Wrong {
    pub(super) fn unless(&mut self, wanted: bool, seen: impl FnOnce() -> String) {
        if !wanted {
            self.0.push(seen());
        }
    }

    pub(super) fn check(self) {
        assert!(self.0.is_empty(), "{:#?}", self.0);
    }
}

pub(super) fn payload(n: usize) -> Vec<u8> {
    (0..251_u8).cycle().take(n).collect()
}

/// Lets a burst pass at once and then a steady rate, as a relay with a
/// traffic allowance does.
pub(super) struct Allowance {
    pub(super) rate: f64,
    pub(super) burst: f64,
    pub(super) tokens: f64,
    pub(super) at: Instant,
}

impl Allowance {
    /// When `n` bytes offered at `now` may go.
    fn take(&mut self, now: Instant, n: f64) -> Instant {
        let filled = self.tokens + self.rate * (now - self.at).as_secs_f64();
        self.tokens = filled.min(self.burst) - n;
        self.at = now;
        now + Duration::from_secs_f64((-self.tokens / self.rate).max(0.0))
    }
}

/// A time after the start in which a pipe carries nothing, and loses nothing.
pub(super) struct Outage {
    pub(super) pipe: usize,
    pub(super) from: Duration,
    pub(super) to: Duration,
}

/// Longer than any test runs.
const NEVER: Duration = Duration::from_secs(1 << 20);

type Link = VecDeque<(Instant, Vec<u8>)>;

/// A pipe; its rate limits what the first end sends.
pub(super) struct Lane {
    pub(super) id: PipeId,
    rate: Rate,
    pub(super) delay: Duration,
    pub(super) allowance: Option<Allowance>,
    busy: Instant,
    pub(super) links: [Link; 2],
    pub(super) dead: bool,
    /// What either end sends stays on the way until it is released.
    pub(super) silent: [bool; 2],
    /// The states of its outbound half at the first end, and since when.
    states: Vec<(Instant, OutState)>,
}

pub(super) struct Sim {
    pub(super) end: [SessionCore; 2],
    pub(super) pipes: Vec<Lane>,
    pub(super) now: Instant,
    /// Unset while the pipes are set up: their rates do not count.
    start: Option<Instant>,
    pub(super) outages: Vec<Outage>,
    /// Lets the `PIPE_PING` of each suspicion of the first pipe leave 100 ms
    /// after it, as behind a carrier that takes nothing sooner, and arrive
    /// together with what was under way before it. Counts these arrivals.
    pub(super) joint: Option<usize>,
    /// How often each KiB of the first end's streams was sent, and on which
    /// pipes.
    placed: HashMap<(StreamKey, u64), Vec<PipeId>>,
    pub(super) places: bool,
    pub(super) stream: Option<StreamKey>,
    peer: Option<StreamKey>,
    /// What the first stream was given and brought.
    pub(super) written: usize,
    pub(super) received: usize,
    out: TransmitBuf,
    listener: ListenerCore,
    /// What the first end told of the health of its outbound halves.
    pub(super) health: Vec<PipeHealthChange>,
    /// Turns in a row in which timers fired to no effect, and the last turn.
    idle: u32,
    turned: Instant,
}

impl Sim {
    pub(super) fn new(delay: Duration, policy: &Scheduler, rates: Vec<Rate>) -> Self {
        Self::configured(delay, policy, rates, |_| ())
    }

    pub(super) fn configured(
        delay: Duration,
        policy: &Scheduler,
        rates: Vec<Rate>,
        set: impl Fn(&mut Config),
    ) -> Self {
        let bytes = Framing::ByteStream;
        let now = Instant::now();
        let mut end = [Role::Client, Role::Server].map(|role| {
            let mut cfg = config(policy.clone());
            cfg.test_hooks.probe_seed = Some(15);
            cfg.timeouts = crate::TimeoutsConfig::default();
            cfg.max_incoming_streams = 1000;
            set(&mut cfg);
            if role == Role::Server {
                cfg.locator = b"server".to_vec();
            }
            let mut core = SessionCore::new(cfg, role, None, now).unwrap();
            core.attach_pipe(PipeId(0), bytes, now);
            core
        });
        end[0].now = now;
        let mut x = Self {
            end,
            pipes: Vec::new(),
            now,
            start: None,
            outages: Vec::new(),
            joint: None,
            placed: HashMap::new(),
            places: false,
            health: Vec::new(),
            stream: None,
            peer: None,
            written: 0,
            received: 0,
            out: TransmitBuf::default(),
            listener: ListenerCore::new(ListenerConfig::default()),
            idle: 0,
            turned: now,
        };
        // The pipes are measured from the first stream on.
        x.stream = Some(x.end[0].open(Dir::Bidi).unwrap());
        for (i, rate) in rates.into_iter().enumerate() {
            if i > 0 {
                x.join(rate, delay);
            } else {
                x.lane(PipeId(0), rate, delay);
            }
            x.run(ms(500));
        }
        // The first idle probe proves the pipes: only one that delivers shows
        // that another is slower.
        x.run(Duration::from_secs(16));
        for pipe in &x.pipes {
            assert!(x.end[0].pipe_health(pipe.id).unwrap().send.settled);
        }
        x.start = Some(x.now);
        x
    }

    fn lane(&mut self, id: PipeId, rate: Rate, delay: Duration) {
        self.pipes.push(Lane {
            id,
            rate,
            delay,
            allowance: None,
            busy: self.now,
            links: Default::default(),
            dead: false,
            silent: [false; 2],
            states: vec![(self.now, OutState::Active)],
        });
    }

    pub(super) fn add_pipe(&mut self) -> PipeId {
        let bytes = Some(Framing::ByteStream);
        let options = PipeOptions::default();
        self.end[0]
            .add_pipe(bytes, bytes, &options, RecordMode::Trusted, None, self.now)
            .unwrap()
    }

    /// The first end joins one more pipe.
    pub(super) fn join(&mut self, rate: Rate, delay: Duration) -> usize {
        let id = self.add_pipe();
        let [a, b] = &mut self.end;
        join(a, b, &mut self.listener, id, self.now);
        self.lane(id, rate, delay);
        self.pipes.len() - 1
    }

    /// The pipes run over other paths with these delays, and both ends know it.
    pub(super) fn reroute(&mut self, delays: impl IntoIterator<Item = Duration>) {
        for (pipe, delay) in self.pipes.iter_mut().zip(delays) {
            pipe.delay = delay;
            for core in &mut self.end {
                core.path_migrated(pipe.id, self.now);
            }
        }
    }

    /// Both directions of pipe `k` carry nothing, and lose nothing.
    pub(super) fn cut(&mut self, k: usize) {
        self.pipes[k].silent = [true; 2];
    }

    /// The first `n` parts that end `i` sent on pipe `k` move on.
    pub(super) fn release(&mut self, k: usize, i: usize, n: usize) {
        let pipe = &mut self.pipes[k];
        for (at, _) in pipe.links[i].iter_mut().take(n) {
            *at = self.now + pipe.delay;
        }
    }

    pub(super) fn restore(&mut self, k: usize) {
        self.pipes[k].silent = [false; 2];
        for i in 0..2 {
            self.release(k, i, usize::MAX);
        }
    }

    pub(super) fn start(&self) -> Instant {
        self.start.expect("set up")
    }

    /// Hands what arrived to end `i`.
    fn deliver(&mut self, i: usize) {
        for pipe in &mut self.pipes {
            let link = &mut pipe.links[1 - i];
            while link.front().is_some_and(|&(at, _)| at <= self.now) {
                let (_, data) = link.pop_front().expect("present");
                self.end[i].receive(pipe.id, &data, self.now);
            }
        }
    }

    /// Writes all that end `i` wants to write now.
    fn flush(&mut self, i: usize) -> bool {
        let mut sent = false;
        for k in 0..self.pipes.len() {
            let id = self.pipes[k].id;
            let mut batches = 0;
            while self.end[i].wants_write(id) {
                batches += 1;
                assert!(batches < 1000, "the writer spins");
                let before = self.end[i].out_ref(id.get()).map_or(0, OutPipe::sent);
                self.end[i].poll_transmit(id, self.now, &mut self.out);
                let mut data = Vec::new();
                self.out.copy_to_vec(&mut data);
                if data.is_empty() {
                    break;
                }
                self.end[i].pipe_written(id, data.len() as u64, self.now);
                if i == 0 && self.places {
                    self.note(id, before);
                }
                self.carry(i, k, &data);
                sent = true;
            }
        }
        sent
    }

    fn carry(&mut self, i: usize, k: usize, data: &[u8]) {
        let (now, start) = (self.now, self.start);
        let pipe = &mut self.pipes[k];
        if pipe.dead {
            return;
        }
        let mut from = 0;
        for record in self.out.records() {
            let end = usize::try_from(record.end).unwrap();
            let part = data[from..end].to_vec();
            from = end;
            let mut at = now;
            if let Some(start) = start.filter(|_| i == 0) {
                at = at.max(pipe.busy);
                for o in self.outages.iter().filter(|o| o.pipe == k) {
                    if at >= start + o.from && at < start + o.to {
                        at = start + o.to;
                    }
                }
                let (n, rate) = (f64_of(part.len() as u64), (pipe.rate)(at - start));
                if let Some(a) = &mut pipe.allowance {
                    at = a.take(at, n);
                }
                at += Duration::from_secs_f64(n / rate);
                pipe.busy = at;
            }
            let held = if pipe.silent[i] {
                NEVER
            } else {
                Duration::ZERO
            };
            pipe.links[i].push_back((at + pipe.delay + held, part));
        }
        assert_eq!(from, data.len());
    }

    /// No byte is sent three times, nor twice on one pipe.
    fn note(&mut self, id: PipeId, before: u64) {
        const BLOCK: u64 = KIB as u64;
        let o = self.end[0].out_ref(id.get()).expect("written");
        for frame in o.frames_after(before) {
            // Nothing counts on a measurement copy.
            let SentFrame::Stream {
                key,
                off,
                len,
                trial: false,
                ..
            } = frame
            else {
                continue;
            };
            for block in off.div_ceil(BLOCK)..(off + len).div_ceil(BLOCK) {
                let on = self.placed.entry((key, block)).or_default();
                assert!(!on.contains(&id), "{key:?} {block} KiB twice on {id:?}");
                on.push(id);
            }
        }
    }

    /// The most pipes a KiB was sent on.
    pub(super) fn most_sent(&self) -> usize {
        self.placed.values().map(Vec::len).max().unwrap_or(0)
    }

    /// Until when the first end cannot write, with `joint`.
    fn held(&self) -> Option<Instant> {
        self.joint?;
        let o = self.end[0].out_ref(self.pipes[0].id.get())?;
        let due = o.suspected_at()? + ms(100);
        (o.state() == OutState::Suspect && self.now < due).then_some(due)
    }

    fn arrive_together(&mut self) {
        if self.joint.is_none() || self.state(0) != OutState::Suspect {
            return;
        }
        let link = &mut self.pipes[0].links[0];
        let Some(&(last, _)) = link.back() else {
            return;
        };
        if link[0].0 != last {
            for (at, _) in link.iter_mut() {
                *at = last;
            }
            *self.joint.as_mut().unwrap() += 1;
        }
    }

    fn turn(&mut self) {
        self.arrive_together();
        let due = |l: &Link| l.front().is_some_and(|&(at, _)| at <= self.now);
        let arrived = self.pipes.iter().any(|p| p.links.iter().any(due));
        let mut fired = false;
        for i in 0..2 {
            self.deliver(i);
            if self.end[i].poll_timeout().is_some_and(|at| at <= self.now) {
                self.end[i].handle_timeout(self.now);
                fired = true;
            }
            if i == 0 && self.held().is_some() {
                // Nothing leaves.
            } else if !self.flush(i) {
                self.end[i].assert_future_timeout(self.now);
            }
            while let Some(event) = self.end[i].poll_event() {
                match event {
                    CoreEvent::OpenLane { .. } => panic!("no lanes here"),
                    CoreEvent::PipeHealthChanged(change)
                        if i == 0 && change.half == PipeHalf::Outbound =>
                    {
                        self.health.push(*change);
                    }
                    _ => {}
                }
            }
        }
        for k in 0..self.pipes.len() {
            let state = self.state(k);
            let states = &mut self.pipes[k].states;
            if states.last().is_none_or(|&(_, last)| last != state) {
                states.push((self.now, state));
            }
        }
        // A timer that is due again as soon as it fired, while nothing
        // arrives, keeps the driver of a real session busy for nothing.
        let step = Duration::from_micros(1);
        self.idle = if fired && !arrived && self.now <= self.turned + step {
            self.idle + 1
        } else {
            0
        };
        self.turned = self.now;
        assert!(self.idle <= 100, "timers fire to no effect");
    }

    /// Runs `step` before each turn, until it says that it is done or `limit`
    /// has passed. It may name the time of its next change.
    pub(super) fn until(
        &mut self,
        limit: Duration,
        mut step: impl FnMut(&mut Self) -> (bool, Option<Instant>),
    ) -> bool {
        let end = self.now + limit;
        loop {
            let (done, wake) = step(self);
            if done {
                return true;
            }
            self.turn();
            if self.now >= end {
                return step(self).0;
            }
            let timers = self.end.iter().filter_map(SessionCore::poll_timeout);
            let links = self.pipes.iter().flat_map(|p| &p.links);
            let arrivals = links.filter_map(|l| l.front().map(|&(at, _)| at));
            let next = timers.chain(arrivals).chain(wake).chain(self.held()).min();
            let next = next.map_or(end, |next| next.min(end));
            self.now = next.max(self.now + Duration::from_micros(1));
        }
    }

    pub(super) fn run(&mut self, d: Duration) {
        self.until(d, |x| {
            x.read();
            (false, None)
        });
    }

    /// Reads what the first stream brought.
    pub(super) fn read(&mut self) -> usize {
        if self.stream.is_none() {
            return 0;
        }
        if self.peer.is_none() {
            self.peer = self.end[1].accept(Dir::Bidi).ok().flatten();
        }
        let n = self.peer.map_or(0, |peer| drain(&mut self.end[1], peer).0);
        self.received += n;
        n
    }

    /// Writes `n` more bytes on the first stream and runs until the peer has
    /// read them.
    pub(super) fn send(&mut self, n: usize, limit: Duration) {
        let (data, key) = (payload(n), self.stream.unwrap());
        self.written += n;
        let mut sent = 0;
        let done = self.until(limit, |x| {
            sent += x.end[0].write(key, &data[sent..]).unwrap();
            x.read();
            (x.received == x.written, None)
        });
        assert!(done, "read {} of {}", self.received, self.written);
    }

    pub(super) fn suspicions(&self) -> u64 {
        self.end[0].mp.as_deref().map_or(0, |mp| mp.suspects)
    }

    pub(super) fn lost_pipes(&self) -> bool {
        (0..self.pipes.len()).any(|k| self.state(k) == OutState::Failed)
    }

    pub(super) fn state(&self, k: usize) -> OutState {
        // The session ends with its last pipe.
        let live = self.end[0].state < State::Closing;
        let o = self.end[0].out_ref(self.pipes[k].id.get());
        o.filter(|_| live).map_or(OutState::Failed, OutPipe::state)
    }

    /// Writes `n` bytes, for `before` lets them go, then silences the pipe
    /// with the most bytes in flight. How long it took from then on to turn
    /// suspect and to fail.
    pub(super) fn kill(&mut self, n: usize, before: Duration) -> (Duration, Duration) {
        let (data, key) = (payload(n), self.stream.unwrap());
        let mut sent = 0;
        let mut go = |x: &mut Self| {
            // The session ends with its last pipe.
            sent += x.end[0].write(key, &data[sent..]).unwrap_or(0);
            x.read();
        };
        self.until(before, |x| {
            go(x);
            (false, None)
        });
        let flight = |x: &Self, k: usize| {
            let o = x.end[0].out_ref(x.pipes[k].id.get());
            o.map_or(0, OutPipe::in_flight)
        };
        let k = (0..self.pipes.len())
            .max_by_key(|&k| (flight(self, k), std::cmp::Reverse(k)))
            .unwrap();
        assert!(flight(self, k) > 0, "nothing in flight");
        assert_eq!(self.state(k), OutState::Active);
        self.pipes[k].dead = true;
        self.pipes[k].links = Default::default();
        let (at, known) = (self.now, self.pipes[k].states.len());
        let left = |s: OutState| !matches!(s, OutState::Active | OutState::Suspect);
        let failed = self.until(Duration::from_secs(60), |x| {
            go(x);
            (left(x.state(k)), None)
        });
        assert!(failed, "a dead pipe is kept");
        let states = &self.pipes[k].states[known..];
        let gone = states.iter().find(|&&(_, s)| left(s)).unwrap();
        (states[0].0 - at, gone.0 - at)
    }

    /// Sends `size` bytes on each of `n` streams: when all were read, and how
    /// often a direction changed its pipe.
    pub(super) fn many(&mut self, n: usize, size: usize) -> (Duration, usize) {
        let data = payload(size);
        let mut keys = vec![self.stream.take().unwrap()];
        keys.resize_with(n, || self.end[0].open(Dir::Bidi).unwrap());
        let mut left = vec![0; n];
        let (mut peers, mut bound, mut moves) = (Vec::new(), vec![None; n], 0);
        let begin = self.now;
        let done = self.until(Duration::from_secs(120), |x| {
            for (i, &key) in keys.iter().enumerate() {
                left[i] += x.end[0].write(key, &data[left[i]..]).unwrap();
                let to = x.end[0].streams.send(key).and_then(|s| s.mp().bound);
                if to.is_some() {
                    moves += usize::from(bound[i].is_some() && bound[i] != to);
                    bound[i] = to;
                }
            }
            while let Some(peer) = x.end[1].accept(Dir::Bidi).unwrap() {
                peers.push((peer, 0));
            }
            for (peer, read) in &mut peers {
                *read += drain(&mut x.end[1], *peer).0;
            }
            let all = peers.len() == n && peers.iter().all(|&(_, read)| read == size);
            (all, None)
        });
        assert!(done, "read {peers:?} of {size} each");
        (self.now - begin, moves)
    }
}

/// Reads all there is on `key`: the bytes, and whether the end was reached.
pub(super) fn drain(core: &mut SessionCore, key: StreamKey) -> (usize, bool) {
    let mut buf = vec![0; 64 * KIB];
    let mut total = 0;
    loop {
        match core.read(key, &mut buf) {
            Ok(Some((n, fin))) => {
                total += n;
                if fin {
                    return (total, true);
                }
                if n == 0 {
                    return (total, false);
                }
            }
            // Nothing now, or the session was lost.
            Ok(None) | Err(_) => return (total, false),
        }
    }
}
