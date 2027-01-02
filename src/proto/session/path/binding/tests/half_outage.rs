//! Pipes that deliver in one direction only, and how they come back: with
//! lanes, full carriers and round trips that change.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use super::sim::{drain, ms, payload};
use crate::proto::frame::Dir;
use crate::proto::listener::{ListenerConfig, ListenerCore};
use crate::proto::record::Framing;
use crate::proto::seal::RecordMode;
use crate::proto::session::pipes::{Attachment, OutPipe, OutState};
use crate::proto::session::sched::tests::{config, join};
use crate::proto::session::{
    CoreEvent, LaneAccept, PipeId, PipeOptions, Role, Scheduler, SessionCore, State, StreamKey,
    TransmitBuf,
};

const SECOND: Duration = Duration::from_secs(1);
const BYTES: Framing = Framing::ByteStream;

/// The writes of one end on one lane of a pipe.
#[derive(Default)]
struct Link {
    /// Instead of that of the pair.
    delay: Option<Duration>,
    sent: VecDeque<(Instant, Vec<u8>)>,
    accepted: bool,
    /// It delivers nothing, and loses nothing.
    silent: bool,
    /// The carrier is full: it keeps the next write.
    blocked: bool,
    held: Option<(Vec<u8>, u64)>,
    /// The least time between deliveries, and when the next may be.
    pace: Duration,
    next: Option<Instant>,
}

/// The sending end, the pipe and the lane.
type Way = (usize, u64, u64);

struct Pair {
    end: [SessionCore; 2],
    now: Instant,
    delay: Duration,
    links: BTreeMap<Way, Link>,
    listener: ListenerCore,
    /// The second pipe.
    other: u64,
}

impl Pair {
    fn new(resume: bool, lanes: u64) -> Self {
        let now = Instant::now();
        let end = [Role::Client, Role::Server].map(|role| {
            let mut cfg = config(Scheduler::Affinity);
            cfg.timeouts = crate::TimeoutsConfig::default();
            cfg.scheduling.liveness.probe_interval = Some(crate::Cap::Fixed(SECOND));
            cfg.multipath.max_lanes = lanes.try_into().unwrap();
            cfg.multipath.resume_timeout = resume.then_some(30 * SECOND);
            if role == Role::Server {
                cfg.locator = b"server".to_vec();
            }
            let mut core = SessionCore::new(cfg, role, None, now).unwrap();
            core.attach_pipe(PipeId(0), BYTES, now);
            core.set_pipe_lanes(PipeId(0), lanes > 1);
            core
        });
        let mut x = Self {
            end,
            now,
            delay: ms(5),
            links: BTreeMap::new(),
            listener: ListenerCore::new(ListenerConfig::default()),
            other: 0,
        };
        x.run(SECOND);
        x.other = x.join();
        for core in &mut x.end {
            core.set_pipe_lanes(PipeId(x.other), lanes > 1);
        }
        x.run(3 * SECOND);
        x
    }

    fn join(&mut self) -> u64 {
        let options = PipeOptions::default();
        let id = self.end[0]
            .add_pipe(
                Some(BYTES),
                Some(BYTES),
                &options,
                RecordMode::Trusted,
                None,
                self.now,
            )
            .unwrap();
        let [a, b] = &mut self.end;
        join(a, b, &mut self.listener, id, self.now);
        id.0
    }

    fn link(&mut self, way: Way) -> &mut Link {
        self.links.entry(way).or_default()
    }

    fn silence(&mut self, way: Way, silent: bool) {
        self.link(way).silent = silent;
    }

    fn pipes(&self, i: usize) -> Vec<u64> {
        let live = self.end[i].atts.iter();
        let live = live.filter(|a| a.out_live() || a.in_live());
        live.map(Attachment::id).collect()
    }

    /// The end has a pipe and goes on.
    fn lives(&self, i: usize) -> bool {
        !self.pipes(i).is_empty() && self.end[i].state == State::Active
    }

    fn deliver(&mut self, i: usize) {
        let now = self.now;
        for (&(from, pipe, lane), link) in &mut self.links {
            if from == i || link.silent {
                continue;
            }
            while link.sent.front().is_some_and(|&(at, _)| at <= now)
                && link.next.is_none_or(|next| next <= now)
            {
                let (_, data) = link.sent.pop_front().expect("present");
                link.next = Some(now + link.pace);
                let at = PipeId(pipe).lane(lane);
                if lane != 0 && !link.accepted {
                    link.accepted = true;
                    if self.end[i].accept_lane(at, BYTES, now) != LaneAccept::Accepted {
                        return;
                    }
                }
                self.end[i].receive(at, &data, now);
            }
        }
    }

    fn flush(&mut self, i: usize) {
        let now = self.now;
        while let Some(event) = self.end[i].poll_event() {
            if let CoreEvent::OpenLane(lane) = event {
                self.end[i].lane_opened(lane, BYTES, now);
            }
        }
        let outs = self.end[i].atts.iter();
        let outs = outs.filter_map(|a| Some((a.id(), a.out()?.lane_count())));
        let lanes: Vec<_> = outs
            .flat_map(|(id, lanes)| (0..lanes).map(move |lane| (id, lane)))
            .collect();
        let mut out = TransmitBuf::default();
        for (pipe, lane) in lanes {
            let at = PipeId(pipe).lane(lane);
            let delay = self.delay;
            let link = self.links.entry((i, pipe, lane)).or_default();
            let arrives = now + link.delay.unwrap_or(delay);
            if !link.blocked
                && let Some((data, bytes)) = link.held.take()
            {
                link.sent.push_back((arrives, data));
                self.end[i].pipe_written(at, bytes, now);
            }
            let mut writes = 0;
            while link.held.is_none() && self.end[i].wants_write(at) {
                writes += 1;
                assert!(writes < 1000, "the writer spins");
                self.end[i].poll_transmit(at, now, &mut out);
                let mut data = Vec::new();
                out.copy_to_vec(&mut data);
                if data.is_empty() {
                    break;
                }
                if link.blocked {
                    link.held = Some((data, out.stream_len()));
                } else {
                    link.sent.push_back((arrives, data));
                    self.end[i].pipe_written(at, out.stream_len(), now);
                }
            }
        }
    }

    fn turn(&mut self) {
        for i in 0..2 {
            self.deliver(i);
            if self.end[i].poll_timeout().is_some_and(|at| at <= self.now) {
                self.end[i].handle_timeout(self.now);
            }
            self.flush(i);
        }
    }

    /// Runs `each` before every turn, which names the time of its next
    /// change, until it says that it is done or `limit` has passed.
    fn until(
        &mut self,
        limit: Duration,
        mut each: impl FnMut(&mut Self) -> (bool, Option<Instant>),
    ) -> bool {
        let end = self.now + limit;
        loop {
            let (done, wake) = each(self);
            if done {
                return true;
            }
            self.turn();
            if self.now >= end {
                return each(self).0;
            }
            let timers = self.end.iter().filter_map(SessionCore::poll_timeout);
            let links = self.links.values().filter(|l| !l.silent);
            let arrivals = links.filter_map(|l| Some(l.sent.front()?.0.max(l.next?)));
            let first = self
                .links
                .values()
                .filter(|l| !l.silent && l.next.is_none());
            let first = first.filter_map(|l| Some(l.sent.front()?.0));
            let next = timers.chain(arrivals).chain(first).chain(wake).min();
            // The network moves in steps of a millisecond.
            self.now = next.map_or(end, |at| at.min(end)).max(self.now + ms(1));
        }
    }

    fn run(&mut self, d: Duration) {
        self.until(d, |_| (false, None));
    }
}

/// Streams both ways that always have a little to send.
struct Chatter {
    out: [Vec<StreamKey>; 2],
    peer: [Vec<StreamKey>; 2],
    next: Instant,
    every: Duration,
}

impl Chatter {
    fn new(x: &mut Pair, streams: u64, every: Duration) -> Self {
        let out = [0, 1].map(|i| {
            (0..streams)
                .map(|_| x.end[i].open(Dir::Bidi).unwrap())
                .collect()
        });
        Self {
            out,
            peer: Default::default(),
            next: x.now,
            every,
        }
    }

    /// Writes and reads when it is time, and says when it is next.
    fn talk(&mut self, x: &mut Pair) -> Instant {
        if x.now >= self.next {
            self.next = x.now + self.every;
            for i in 0..2 {
                for &key in &self.out[i] {
                    let _ = x.end[i].write(key, &[0; 300]);
                }
                while let Ok(Some(key)) = x.end[i].accept(Dir::Bidi) {
                    self.peer[i].push(key);
                }
                for &key in &self.peer[i] {
                    drain(&mut x.end[i], key);
                }
            }
        }
        self.next
    }
}

/// Two pipes that stopped delivering from end `dead`, while the other way
/// goes on, and a third one that joined 3 s later. It and when this began.
fn half_dead(dead: usize) -> (Pair, u64, Instant) {
    let mut x = Pair::new(true, 1);
    for core in &mut x.end {
        let limits = &mut std::sync::Arc::make_mut(&mut core.config).multipath;
        (limits.steady_attachments, limits.join_headroom) = (2, 1);
    }
    let at = x.now;
    for pipe in [0, x.other] {
        x.silence((dead, pipe, 0), true);
    }
    x.run(3 * SECOND);
    let id = x.join();
    (x, id, at)
}

/// What still arrives on a pipe that delivers nothing keeps it only while
/// nothing else brings it: once another pipe works both ways the dead ones go
/// `T_dead`, and the time to the next probe and its answers, after the new one
/// brought the last acknowledgements, at both ends, and leave their places.
#[test]
fn half_dead_pipes_retire() {
    for dead in 0..2 {
        let (mut x, id, at) = half_dead(dead);
        let gone = x.until(30 * SECOND, |x| {
            (x.pipes(0).len() == 1 && x.pipes(1).len() == 1, None)
        });
        assert!(gone, "{dead}: {:?} {:?}", x.pipes(0), x.pipes(1));
        let took = x.now - at;
        assert!(
            15 * SECOND <= took && took <= 19 * SECOND + ms(100),
            "{took:?}"
        );
        for i in 0..2 {
            assert!(x.pipes(i) == [id] && x.lives(i));
        }
        x.join();
    }
}

/// Two pipes that each deliver one way make one session together: both stay,
/// whenever each of them broke.
#[test]
fn split_pipes_stay() {
    for later in [0, 300, 1000, 3000, 10_000] {
        for first in 0..2 {
            let mut x = Pair::new(true, 1);
            x.silence((first, 0, 0), true);
            x.run(ms(later));
            x.silence((1 - first, x.other, 0), true);
            x.run(60 * SECOND);
            for i in 0..2 {
                assert!(x.pipes(i).len() == 2 && x.lives(i), "{later} ms, {first}");
            }
        }
    }
}

/// An outage of one way that ends, and acknowledgements that take long, retire
/// no pipe.
#[test]
fn a_half_outage_keeps_its_pipe() {
    // How long the outage is, the delay of the first pipe's way back and of
    // both ways out, the sending end, and whether it has data.
    for (outage, back, out, side, traffic) in [
        (1000, 0, 0, 1, true),
        (2500, 0, 0, 1, true),
        (5000, 0, 0, 1, true),
        (5000, 0, 0, 1, false),
        (5000, 0, 0, 0, true),
        (0, 900, 0, 1, true),
        (5000, 900, 0, 1, true),
        (0, 0, 1500, 1, true),
        (5000, 0, 1500, 1, true),
    ] {
        let mut x = Pair::new(true, 1);
        let other = x.other;
        if back != 0 {
            x.link((1 - side, 0, 0)).delay = Some(ms(back));
        }
        if out != 0 {
            for pipe in [0, other] {
                x.link((side, pipe, 0)).delay = Some(ms(out));
            }
        }
        let key = x.end[side].open(Dir::Bidi).unwrap();
        let (mut peer, mut sent, mut got) = (None, 0, 0);
        let mut read = |x: &mut Pair| {
            let core = &mut x.end[1 - side];
            peer = peer.or_else(|| core.accept(Dir::Bidi).unwrap());
            got += peer.map_or(0, |key| drain(core, key).0);
            got
        };
        for step in 0..400 {
            let at = ms(step * 100);
            x.silence(
                (side, other, 0),
                at >= 5 * SECOND && at < 5 * SECOND + ms(outage),
            );
            if traffic {
                sent += x.end[side].write(key, &payload(2 << 10)).unwrap();
            }
            x.run(ms(100));
            read(&mut x);
            for i in 0..2 {
                assert_eq!(x.pipes(i).len(), 2, "{outage} {back} {out} {at:?}");
            }
        }
        x.until(5 * SECOND, |x| (read(x) == sent, None));
        assert_eq!(read(&mut x), sent);
    }
}

/// A path whose round trip grows to several seconds still works, whether the
/// other pipe stays fast or not: no pipe goes.
#[test]
fn a_lengthening_path_keeps_its_pipes() {
    for (rtt, over) in [(6, 30), (6, 120), (9, 30), (9, 120)] {
        for (both, busy) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut x = Pair::new(true, 1);
            let every = if busy { ms(50) } else { 1000 * SECOND };
            let mut talk = Chatter::new(&mut x, 4, every);
            talk.next = x.now + every;
            let (other, start) = (x.other, x.now);
            x.until(SECOND * (over + 60), |x| {
                let grown = (x.now - start).as_secs_f64() / f64::from(over);
                let delay = ms(5) + (SECOND * rtt / 2).mul_f64(grown.min(1.0));
                for pipe in [other, 0].into_iter().take(1 + usize::from(both)) {
                    for i in 0..2 {
                        x.link((i, pipe, 0)).delay = Some(delay);
                    }
                }
                let wake = talk.talk(x);
                for i in 0..2 {
                    let after = x.now - start;
                    assert!(
                        x.pipes(i).len() == 2 && x.lives(i),
                        "{rtt} s over {over} s, both {both}, busy {busy}, {after:?}"
                    );
                }
                (false, Some(wake))
            });
        }
    }
}

/// A close does not wait for records on a suspect pipe that carry nothing, or
/// only what went again on a working one.
#[test]
fn a_close_does_not_wait_for_half_dead_pipes() {
    for data in [0, 8 << 10] {
        for dead in 0..2 {
            let mut x = Pair::new(true, 1);
            for pipe in [0, x.other] {
                x.silence((dead, pipe, 0), true);
            }
            if data > 0 {
                let key = x.end[dead].open(Dir::Bidi).unwrap();
                assert_eq!(x.end[dead].write(key, &payload(data)).unwrap(), data);
                x.end[dead].finish(key).unwrap();
            }
            x.run(3 * SECOND);
            x.join();
            x.run(2 * SECOND);
            let state = x.end[dead].out_ref(0).map(OutPipe::state);
            assert_eq!(state, Some(OutState::Suspect));
            let now = x.now;
            x.end[dead].close(crate::VarInt::from_u32(0), &[], now);
            let (mut peer, mut got) = (None, 0);
            let closed = x.until(SECOND + ms(10), |x| {
                let core = &mut x.end[1 - dead];
                peer = peer.or_else(|| core.accept(Dir::Bidi).ok().flatten());
                got += peer.map_or(0, |key| drain(core, key).0);
                (core.state != State::Active, None)
            });
            assert!(closed, "{data} bytes, {dead}");
            assert_eq!(got, data);
        }
    }
}

/// Two pipes that each delivered one way come back together. Each end then
/// hears the pipe it can spare the other for, and both must not act on it.
#[test]
fn split_pipes_return_together() {
    for resume in [false, true] {
        for rtt in [2, 50, 600] {
            // In halves of a one-way delay.
            for half in -2_i32..=2 {
                // The path can also come back slower than either end knew.
                for slower in [1, 20] {
                    let name = format!("resume {resume}, {rtt} ms, {half}, x{slower}");
                    let mut x = Pair::new(resume, 1);
                    x.delay = ms(rtt / 2);
                    x.run(10 * SECOND);
                    let ways = [(0, 0, 0), (1, x.other, 0)];
                    for way in ways {
                        x.silence(way, true);
                    }
                    x.run(40 * SECOND);
                    assert_eq!([x.pipes(0).len(), x.pipes(1).len()], [2, 2], "{name}");
                    x.delay *= slower;
                    let lag = x.delay * half.unsigned_abs() / 2;
                    let first = usize::from(half < 0);
                    x.silence(ways[first], false);
                    for d in [lag, 40 * SECOND] {
                        x.until(d, |x| {
                            assert!(x.lives(0) && x.lives(1), "{name}");
                            (false, None)
                        });
                        x.silence(ways[1 - first], false);
                    }
                    assert_eq!(x.pipes(0), x.pipes(1), "{name}");
                }
            }
        }
    }
}

/// One direction of a pipe: what its lanes do in an outage and how they come
/// back.
struct Course {
    way: (usize, u64),
    /// When each lane delivers again.
    back: Vec<Option<Instant>>,
    /// When the carrier takes no more writes, and when it takes them again.
    full: Option<Instant>,
    clear: Option<Instant>,
    /// Since when all lanes deliver and take writes.
    open: Option<Instant>,
}

impl Course {
    fn new(x: &Pair, way: (usize, u64), lanes: u64) -> Self {
        Self {
            way,
            back: (0..lanes).map(|_| None).collect(),
            full: None,
            clear: None,
            open: Some(x.now),
        }
    }

    fn links<'a>(&self, x: &'a mut Pair) -> Vec<&'a mut Link> {
        let (from, pipe) = self.way;
        for lane in 0..self.back.len() as u64 {
            x.link((from, pipe, lane));
        }
        let ways = x.links.range_mut((from, pipe, 0)..(from, pipe + 1, 0));
        ways.map(|(_, link)| link).collect()
    }

    /// Ends delivery. At `full` the carrier's buffer is full as well.
    fn stop(&mut self, x: &mut Pair, full: Option<Instant>) {
        (self.open, self.full, self.clear) = (None, full, None);
        self.back.fill(None);
        for link in self.links(x) {
            link.silent = true;
        }
    }

    /// Ends the outage: a lane delivers after its `lag`, a write every `pace`
    /// until the carrier takes writes again after `clear`.
    fn start(
        &mut self,
        x: &mut Pair,
        clear: Duration,
        pace: Duration,
        mut lag: impl FnMut(usize) -> Duration,
    ) {
        let now = x.now;
        self.full = self.full.filter(|&full| full <= now);
        self.clear = Some(now + clear);
        for (i, link) in self.links(x).into_iter().enumerate() {
            self.back[i] = Some(now + lag(i));
            (link.pace, link.next) = (pace, Some(now + pace));
        }
    }

    /// Does what is due and says when more is.
    fn step(&mut self, x: &mut Pair) -> Option<Instant> {
        if self.open.is_some() {
            return None;
        }
        let now = x.now;
        let clear = self.clear.is_some_and(|at| at <= now);
        let full = !clear && self.full.is_some_and(|at| at <= now);
        let mut all = clear;
        for (link, back) in self.links(x).into_iter().zip(&self.back) {
            link.silent &= back.is_none_or(|at| at > now);
            link.blocked = full;
            if clear {
                (link.pace, link.next) = (Duration::ZERO, None);
            }
            all &= !link.silent;
        }
        if all {
            self.open = Some(now);
        }
        let times = self.back.iter().chain([&self.full, &self.clear]);
        times.copied().flatten().filter(|&at| at > now).min()
    }
}

struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % n
    }

    fn time(&mut self, most: Duration) -> Duration {
        Duration::from_micros(self.below(u64::try_from(most.as_micros()).unwrap() + 1))
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[usize::try_from(self.below(of.len() as u64)).unwrap()]
    }
}

/// Random outages of the four ways of two pipes.
struct Storm {
    random: Random,
    rtt: Duration,
    lanes: u64,
    /// By pipe and sender.
    courses: [[Course; 2]; 2],
    next: Instant,
    /// When an end gave the pipe up.
    gone: [Option<Instant>; 2],
}

impl Storm {
    fn stop(&mut self, x: &mut Pair, [pipe, from]: [usize; 2]) {
        let full = (self.random.below(2) == 0).then(|| x.now + self.random.time(10 * SECOND));
        self.courses[pipe][from].stop(x, full);
    }

    /// Ways that come back together do it alike: at once, or with some lanes
    /// behind the others.
    fn start(&mut self, x: &mut Pair, ways: &[[usize; 2]]) {
        let most = self.random.pick(&[ms(0), 2 * self.rtt, 5 * SECOND]);
        let (clear, pace) = (self.random.time(most), self.random.time(SECOND));
        let late = self.random.below(1 << self.lanes);
        for &[pipe, from] in ways {
            let (course, random) = (&mut self.courses[pipe][from], &mut self.random);
            if course.open.is_none() && course.clear.is_none() {
                course.start(x, clear, pace, |i| match (late >> i) & 1 {
                    0 => Duration::ZERO,
                    _ => random.time(most),
                });
            }
        }
    }

    fn change(&mut self, x: &mut Pair) {
        if self.random.below(3) == 0 {
            // One cause ends for all.
            self.start(x, &[[0, 0], [0, 1], [1, 0], [1, 1]]);
        } else {
            let way = [0; 2].map(|_: u8| self.random.pick(&[0, 1]));
            if self.courses[way[0]][way[1]].open.is_some() {
                self.stop(x, way);
            } else {
                self.start(x, &[way]);
            }
        }
        let most = self.random.pick(&[ms(50), 3 * SECOND, 30 * SECOND]);
        self.next = x.now + self.random.time(most);
    }

    /// Moves the ways on. Which directions some pipe has served for `held`,
    /// and when something changes next. A pipe that was given up counts while
    /// what the other end did at that time can still be under way.
    fn step(&mut self, x: &mut Pair, held: Duration) -> ([bool; 2], Instant) {
        if x.now >= self.next {
            self.change(x);
        }
        let (mut served, mut wake) = ([false; 2], self.next);
        for (pipe, id) in [0, x.other].into_iter().enumerate() {
            if !(0..2).all(|i| x.pipes(i).contains(&id)) {
                self.gone[pipe].get_or_insert(x.now);
            }
            let until = self.gone[pipe].unwrap_or(x.now);
            for from in 0..2 {
                let course = &mut self.courses[pipe][from];
                wake = course.step(x).map_or(wake, |at| wake.min(at));
                served[from] |= x.now - until <= 2 * self.rtt
                    && course
                        .open
                        .is_some_and(|open| until.saturating_duration_since(open) > held);
            }
        }
        (served, wake)
    }
}

/// Whatever two pipes do, two ways that each worked on some pipe for `T_dead`
/// and a PTO keep the session from ending for want of pipes.
#[test]
fn random_half_outages_keep_a_session_that_works() {
    const HELD: Duration = Duration::from_secs(17);
    let seeds = if cfg!(debug_assertions) { 30 } else { 1000 };
    for seed in 0..seeds {
        let lanes = [1, 2, 4][usize::try_from(seed / 3 % 3).unwrap()];
        let rtt = ms([2, 50, 600][usize::try_from(seed % 3).unwrap()]);
        let mut x = Pair::new(seed % 2 == 1, lanes);
        x.delay = rtt / 2;
        let mut talk = Chatter::new(&mut x, lanes, ms(200));
        x.until(10 * SECOND, |x| (false, Some(talk.talk(x))));
        let count = |id| x.end[0].out_ref(id).unwrap().lane_count();
        assert!(
            lanes == 1 || count(0) + count(x.other) >= 3,
            "no data lanes"
        );
        let ids = [0, x.other];
        let courses = ids.map(|id| [0, 1].map(|from| Course::new(&x, (from, id), lanes)));
        let mut storm = Storm {
            random: Random(seed),
            rtt,
            lanes,
            courses,
            next: x.now,
            gone: [None; 2],
        };
        if storm.random.below(2) == 0 {
            // Begin with one way each.
            let i = storm.random.pick(&[0, 1]);
            storm.stop(&mut x, [0, i]);
            storm.stop(&mut x, [1, 1 - i]);
            storm.next = x.now + storm.random.time(40 * SECOND);
        }
        x.until(120 * SECOND, |x| {
            let (served, wake) = storm.step(x, HELD);
            if x.lives(0) && x.lives(1) {
                return (false, Some(wake.min(talk.talk(x))));
            }
            assert_ne!(served, [true; 2], "seed {seed}: {:?}", x.end[0].state);
            (true, None)
        });
    }
}

/// A pipe's carrier that is still full, or a lane that is still missing, keeps
/// a pipe suspect although the peer hears it again. Neither end may then give
/// up its pipe for the other.
#[test]
fn split_pipes_return_in_part() {
    for (lanes, full) in [(1, true), (2, false), (4, false), (2, true)] {
        for rtt in [2, 50, 600].map(ms) {
            let name = format!("{lanes} lanes, full {full}, {rtt:?}");
            let mut x = Pair::new(false, lanes);
            x.delay = rtt / 2;
            let mut talk = Chatter::new(&mut x, lanes, ms(200));
            x.until(10 * SECOND, |x| (false, Some(talk.talk(x))));
            let mut ways = [(0, 0), (1, x.other)].map(|way| Course::new(&x, way, lanes));
            let filled = full.then(|| x.now + 5 * SECOND);
            for way in &mut ways {
                way.stop(&mut x, filled);
            }
            let mut step = |x: &mut Pair, ways: &mut [Course; 2]| {
                let wakes = ways.each_mut().map(|way| way.step(x));
                let wake = wakes.into_iter().flatten().chain([talk.talk(x)]).min();
                (false, wake)
            };
            x.until(40 * SECOND, |x| step(x, &mut ways));
            assert_eq!([x.pipes(0).len(), x.pipes(1).len()], [2, 2], "{name}");
            let (clear, pace) = if full {
                (10 * SECOND, ms(400) + 2 * rtt)
            } else {
                Default::default()
            };
            for way in &mut ways {
                way.start(&mut x, clear, pace, |i| match i {
                    0 if lanes > 1 => 10 * SECOND,
                    _ => Duration::ZERO,
                });
            }
            let back = x.now;
            x.until(40 * SECOND, |x| {
                let after = x.now - back;
                assert!(x.lives(0) && x.lives(1), "{name} after {after:?}");
                step(x, &mut ways)
            });
        }
    }
}

/// Evidence from before the alternative failed retires nothing afterwards.
#[test]
fn a_relief_needs_a_lasting_alternative() {
    let (mut x, id, _) = half_dead(1);
    let begun = x.until(30 * SECOND, |x| (x.end[1].relief_begun(), None));
    assert!(begun);
    x.silence((1, id, 0), true);
    x.silence((0, id, 0), true);
    x.run(SECOND);
    let old = x.end[1].out_ref(0).unwrap();
    assert_eq!(old.state(), OutState::Suspect);
    assert!(old.alternative().is_none() && old.relieved().is_none());
    assert!(!x.end[1].relief_begun());
}
