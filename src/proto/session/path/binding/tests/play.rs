//! Flows of streams over the pipes of a [`Sim`], and changes of the sender's
//! settings meanwhile.

use std::time::{Duration, Instant};

use super::sim::{MIB, Sim, drain, ms};
use crate::proto::frame::Dir;
use crate::proto::session::StreamKey;
use crate::{Change, PipeUpdate};

/// `n` streams that send the same: one body of `size` bytes, or `count`
/// messages of `size` bytes, one after each `every`.
#[derive(Clone, Copy, Default)]
pub(super) struct Flow {
    /// After the start, or after the end of the flow `after`.
    pub(super) at: Duration,
    pub(super) after: Option<usize>,
    pub(super) n: usize,
    pub(super) size: usize,
    pub(super) messages: Option<(Duration, usize)>,
    pub(super) fin: bool,
}

impl Flow {
    /// The bytes of each stream.
    fn total(&self) -> usize {
        self.size * self.messages.map_or(1, |(_, count)| count)
    }
}

/// What the sender's side changes on a pipe.
#[derive(Clone, Copy)]
pub(super) enum Setting {
    Priority { tier: u64, standby: bool },
    Drain,
}

/// A change at a time after the start, of the pipe with that number.
pub(super) type PipeChange = (Duration, usize, Setting);

struct Stream {
    flow: usize,
    key: StreamKey,
    peer: Option<StreamKey>,
    written: usize,
    /// Bytes that may be written by now, and when there are more.
    ready: usize,
    next: Instant,
    finished: bool,
    read: usize,
    ended: bool,
}

struct Play<'a> {
    flows: &'a [Flow],
    changes: Vec<PipeChange>,
    streams: Vec<Stream>,
    unopened: Vec<usize>,
    begun: Vec<Option<Instant>>,
    took: Vec<Option<Duration>>,
    zero: Vec<u8>,
}

impl Play<'_> {
    /// Does what is due, and names the time of what is not.
    fn write(&mut self, x: &mut Sim) -> Option<Instant> {
        let (now, start) = (x.now, x.start());
        let mut wake: Option<Instant> = None;
        let mut due = |at: Instant| {
            if now < at {
                wake = Some(wake.map_or(at, |wake| wake.min(at)));
            }
            now >= at
        };
        self.changes.retain(|&(at, pipe, setting)| {
            if !due(start + at) {
                return true;
            }
            let id = x.pipes[pipe].id;
            match setting {
                Setting::Priority { tier, standby } => {
                    let update = PipeUpdate {
                        send_priority: Change::Set(tier),
                        send_standby: Change::Set(standby),
                        ..PipeUpdate::default()
                    };
                    x.end[0].update_pipe(id, &update).unwrap();
                }
                Setting::Drain => x.end[0].remove_pipe(id, true, now).unwrap(),
            }
            false
        });
        for (i, f) in self.flows.iter().enumerate() {
            let from = match f.after {
                None => Some(start),
                Some(k) => self.begun[k].zip(self.took[k]).map(|(at, took)| at + took),
            };
            if self.begun[i].is_some() || !from.is_some_and(|from| due(from + f.at)) {
                continue;
            }
            self.begun[i] = Some(now);
            self.unopened[i] = f.n;
        }
        for (flow, left) in self.unopened.iter_mut().enumerate() {
            while *left > 0
                // The peer grants streams as they are used.
                && let Ok(key) = x.end[0].open(Dir::Bidi)
            {
                *left -= 1;
                self.streams.push(Stream {
                    flow,
                    key,
                    peer: None,
                    written: 0,
                    ready: 0,
                    next: now,
                    finished: false,
                    read: 0,
                    ended: false,
                });
            }
        }
        for z in &mut self.streams {
            let f = &self.flows[z.flow];
            while z.ready < f.total() && due(z.next) {
                z.ready += f.size;
                z.next += f.messages.map_or(Duration::ZERO, |(every, _)| every);
            }
            if z.written < z.ready {
                let part = &self.zero[..self.zero.len().min(z.ready - z.written)];
                z.written += x.end[0].write(z.key, part).unwrap();
            }
            if f.fin && !z.finished && z.written == f.total() {
                x.end[0].finish(z.key).unwrap();
                z.finished = true;
            }
        }
        wake
    }

    /// Reads all that arrived. Whether all flows have ended.
    fn read(&mut self, x: &mut Sim) -> bool {
        while let Some(peer) = x.end[1].accept(Dir::Bidi).unwrap() {
            let id = x.end[1].stream_id(peer).unwrap();
            let of = |z: &&mut Stream| x.end[0].streams.key_of(id) == Some(z.key);
            let z = self.streams.iter_mut().find(of).expect("a known stream");
            z.peer = Some(peer);
        }
        let mut open: Vec<bool> = self.unopened.iter().map(|&n| n > 0).collect();
        for z in &mut self.streams {
            let f = &self.flows[z.flow];
            if let Some(peer) = z.peer.filter(|_| !z.ended) {
                let (n, end) = drain(&mut x.end[1], peer);
                z.read += n;
                z.ended = end;
            }
            open[z.flow] |= z.read != f.total() || f.fin && !z.ended;
        }
        for (i, begun) in self.begun.iter().enumerate() {
            if let Some(at) = begun.filter(|_| !open[i] && self.took[i].is_none()) {
                self.took[i] = Some(x.now - at);
            }
        }
        self.took.iter().all(Option::is_some)
    }
}

/// Runs the flows until the peer has read them all, for at most `limit`: how
/// long each took, `None` if longer.
pub(super) fn play(
    x: &mut Sim,
    limit: Duration,
    changes: &[PipeChange],
    flows: &[Flow],
) -> Vec<Option<Duration>> {
    x.places = true;
    // The other direction of the measuring helpers carries nothing here.
    x.stream = None;
    let mut play = Play {
        flows,
        changes: changes.to_vec(),
        streams: Vec::new(),
        unopened: vec![0; flows.len()],
        begun: vec![None; flows.len()],
        took: vec![None; flows.len()],
        zero: vec![0; 48 * MIB],
    };
    x.until(limit, |x| {
        let done = play.read(x);
        // What waited for the end of a flow begins right away.
        (done, play.write(x))
    });
    play.took
}

/// One body on one stream.
pub(super) fn body(size: usize) -> Flow {
    Flow {
        n: 1,
        size,
        ..Flow::default()
    }
}

/// `flow` from `pause` ms after the first one's end.
pub(super) fn then(pause: u64, flow: Flow) -> Flow {
    Flow {
        at: ms(pause),
        after: Some(0),
        ..flow
    }
}
