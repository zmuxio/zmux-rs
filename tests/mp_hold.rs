//! Held attachments sans IO: two cores joined by
//! in-memory pipes on a paused clock, every frame each end puts on each
//! pipe decoded at the carrier exit and counted by type.

#![allow(
    clippy::cast_possible_truncation,
    reason = "test values are small and bounded"
)]

use std::time::Duration;

#[path = "common/mp_net.rs"]
mod mp_net;

use mp_net::{A, B, MpNet, Observe};
use zmux::__private::frame::{Dir, Frame, Gates};
use zmux::__private::record::{Event as Rec, RecordReader};
use zmux::__private::session::{
    Config, CoreEvent, PipeAuth, PipeError, PipeId, PipeOptions, PipeUpdate, Scheduler, State,
    StreamKey,
};

/// What one end put on one pipe.
#[derive(Default, Debug)]
struct Counts {
    stream: usize,
    pings: usize,
    acks: usize,
    close: usize,
    /// `PIPE_STATUS`: (pipe, held).
    statuses: Vec<(u64, bool)>,
    /// `PIPE_ABANDON` pipes.
    abandons: Vec<u64>,
    /// Every other frame type, padding excluded.
    other: Vec<u64>,
}

impl Counts {
    fn add(&mut self, f: &Frame<'_>) {
        match f {
            Frame::Stream(_) => self.stream += 1,
            Frame::PipePing => self.pings += 1,
            Frame::PipeAck(_) => self.acks += 1,
            Frame::ConnectionClose(_) => self.close += 1,
            Frame::PipeStatus(s) => self.statuses.push((s.pipe_id, false)),
            Frame::PipeHold(s) => self.statuses.push((s.pipe_id, true)),
            Frame::PipeAbandon(a) => self.abandons.push(a.pipe_id),
            Frame::Padding(_) => {}
            other => self.other.push(other.frame_type().0),
        }
    }

    /// Only what a held direction of attachment `pipe` carries.
    fn only_keepalive(&self, pipe: u64) -> bool {
        self.stream == 0
            && self.other.is_empty()
            && self.statuses.iter().all(|s| s.0 == pipe)
            && self.abandons.iter().all(|&p| p == pipe)
    }
}

struct Seen {
    a_reader: RecordReader,
    b_reader: RecordReader,
    a: Counts,
    b: Counts,
}

impl Default for Seen {
    fn default() -> Self {
        Self {
            a_reader: RecordReader::new(1 << 20),
            b_reader: RecordReader::new(1 << 20),
            a: Counts::default(),
            b: Counts::default(),
        }
    }
}

impl Observe for Seen {
    fn a_batch(&mut self, mut input: &[u8]) {
        while let Ok(Some(ev)) = self.a_reader.read(&mut input, &Gates::ALL) {
            if let Rec::Frame(f) = ev {
                self.a.add(&f);
            }
        }
    }

    fn b_batch(&mut self, mut input: &[u8]) {
        while let Ok(Some(ev)) = self.b_reader.read(&mut input, &Gates::ALL) {
            if let Rec::Frame(f) = ev {
                self.b.add(&f);
            }
        }
    }
}

type Net = MpNet<Seen, Vec<StreamKey>>;

fn config(edit: &impl Fn(&mut Config)) -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 16;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"0123456789abcdef0123456789abcdef")),
        end_to_end: true,
        ..Default::default()
    };
    c.scheduling.scheduler = Scheduler::SpreadRoundRobin;
    c.timeouts.max_idle_timeout = Some(Duration::from_secs(120));
    c.windows.initial_stream_receive_window = 16 << 20;
    c.windows.initial_connection_receive_window = 24 << 20;
    c.windows.send_buffer = 64 << 20;
    c.scheduling.probation = None;
    c.scheduling.liveness.probe_jitter = 0.0;
    c.scheduling.liveness.keep_alive_period = None;
    edit(&mut c);
    c
}

fn net(edit: impl Fn(&mut Config)) -> Net {
    let mut b_cfg = config(&edit);
    b_cfg.test_hooks().locator = b"server".to_vec();
    let mut n = Net::new(config(&edit), b_cfg, Vec::new());
    n.strict_joins = true;
    for _ in 0..8 {
        n.step(usize::MAX);
    }
    assert!(n.ends[A].is_multipath() && n.ends[B].is_multipath());
    n
}

impl Net {
    fn read_b(&mut self) {
        while let Ok(Some(k)) = self.ends[B].accept(Dir::Bidi) {
            self.s.push(k);
        }
        let mut buf = vec![0u8; 1 << 16];
        for &k in &self.s {
            while let Ok(Some((n, _))) = self.ends[B].read(k, &mut buf) {
                if n == 0 {
                    break;
                }
            }
        }
    }

    fn run_for(&mut self, ms: u64) {
        for _ in 0..ms / 5 {
            self.step(usize::MAX);
            self.read_b();
            self.advance(5);
        }
        self.step(usize::MAX);
        self.read_b();
    }

    fn reset_counts(&mut self) {
        for l in self.links.values_mut() {
            l.x.a = Counts::default();
            l.x.b = Counts::default();
        }
    }

    /// Two-way traffic: A writes `len` bytes on a new stream, B echoes
    /// `len` bytes back on it.
    fn traffic(&mut self, len: usize) {
        let k = self.ends[A].open(Dir::Bidi).unwrap();
        let data = vec![0x5au8; len];
        assert_eq!(self.ends[A].write(k, &data).unwrap(), len);
        self.run_for(20);
        let b = *self.s.last().expect("B accepted the stream");
        assert_eq!(self.ends[B].write(b, &data).unwrap(), len);
        self.run_for(300);
    }

    fn hold(&mut self, side: usize, pipe: u64, hold: bool) -> Result<(), PipeError> {
        self.ends[side].update_pipe(
            PipeId::new(pipe),
            &PipeUpdate {
                hold: zmux::Change::Set(hold),
                ..Default::default()
            },
        )
    }

    fn held(&self, side: usize, pipe: u64) -> (bool, bool, bool) {
        let i = self.ends[side].pipe_stats(PipeId::new(pipe)).unwrap();
        (i.held_by.any(), i.held_by.local, i.held_by.peer)
    }
}

/// Pipe 0 and pipe 2, both joined and carrying traffic.
fn two_pipes(edit: impl Fn(&mut Config)) -> Net {
    let mut n = net(edit);
    assert_eq!(n.add_pipe(&PipeOptions::default()), Some(2));
    n.run_for(200);
    n.traffic(64 * 1024);
    assert!(
        n.links[&2].a.stream > 0,
        "pipe 2 carries data before the hold"
    );
    n
}

#[test]
fn a_held_attachment_carries_only_keepalive_frames_both_ways() {
    let mut n = two_pipes(|_| {});
    n.hold(A, 2, true).unwrap();
    n.run_for(50);
    assert_eq!(n.held(A, 2), (true, true, false));
    assert_eq!(n.held(B, 2), (true, false, true), "the peer's hold binds B");
    // The hold went out as PIPE_STATUS Status 2 for pipe 2.
    let sent: Vec<_> = n
        .links
        .values()
        .flat_map(|l| l.a.statuses.clone())
        .collect();
    assert!(sent.contains(&(2, true)), "{sent:?}");
    // B's own settings never override the peer's hold.
    n.ends[B]
        .update_pipe(
            PipeId::new(2),
            &PipeUpdate {
                send_priority: zmux::Change::Set(0),
                send_standby: zmux::Change::Set(false),
                weight: zmux::Change::Set(8),
                ..PipeUpdate::default()
            },
        )
        .unwrap();
    n.run_for(20);
    n.reset_counts();
    n.traffic(256 * 1024);
    let l2 = &n.links[&2];
    assert!(l2.a.only_keepalive(2), "A on held pipe 2: {:?}", l2.a);
    assert!(l2.b.only_keepalive(2), "B on held pipe 2: {:?}", l2.b);
    assert!(n.links[&0].a.stream > 0 && n.links[&0].b.stream > 0);
    // The held member covers no direction and is listed apart.
    let m = n.ends[A]
        .members()
        .into_iter()
        .find(|m| m.pipes.contains(&PipeId::new(2)))
        .unwrap();
    assert_eq!(m.held, vec![PipeId::new(2)]);
    assert_eq!(m.covered, zmux::__private::session::Directions::NONE);
    assert!(n.events[A].iter().any(|e| matches!(
        e,
        CoreEvent::PipeHold { pipe, held: true, .. } if *pipe == PipeId::new(2)
    )));
}

#[test]
fn a_held_pipe_is_probed_while_the_session_is_idle() {
    // Idle probes every 30 s; standby probing off: a held pipe is still
    // probed at the default standby_probe cadence.
    let mut n = two_pipes(|c| {
        c.scheduling.liveness.probe_interval = Some(zmux::Cap::Fixed(Duration::from_secs(30)));
        c.scheduling.liveness.standby_probe = None;
    });
    n.hold(A, 2, true).unwrap();
    n.run_for(50);
    n.reset_counts();
    n.run_for(5_000);
    let l2 = &n.links[&2];
    assert!(l2.a.pings >= 3, "A probes the held pipe: {:?}", l2.a);
    assert!(l2.b.pings >= 3, "B probes the held pipe: {:?}", l2.b);
    assert!(l2.a.only_keepalive(2) && l2.b.only_keepalive(2));
    // Each PIPE_ACK on the held pipe answers a PIPE_PING on it.
    assert!(l2.b.acks <= l2.a.pings && l2.a.acks <= l2.b.pings);
    assert!(n.alive());
}

#[test]
fn only_the_holder_releases_and_release_restores_the_pipe() {
    let mut n = two_pipes(|_| {});
    n.hold(A, 2, true).unwrap();
    n.run_for(50);
    // B cannot release A's hold: its own hold is already clear.
    n.hold(B, 2, false).unwrap();
    n.run_for(50);
    assert_eq!(n.held(B, 2), (true, false, true));
    // Both hold: A's release leaves B's hold in force.
    n.hold(B, 2, true).unwrap();
    n.run_for(50);
    n.hold(A, 2, false).unwrap();
    n.run_for(50);
    assert_eq!(n.held(A, 2), (true, false, true));
    assert_eq!(n.held(B, 2), (true, true, false));
    n.hold(B, 2, false).unwrap();
    n.run_for(50);
    assert_eq!(n.held(A, 2), (false, false, false));
    assert_eq!(n.held(B, 2), (false, false, false));
    // Repeating the current value sends nothing.
    n.reset_counts();
    n.hold(A, 2, false).unwrap();
    n.run_for(50);
    assert!(n.links.values().all(|l| l.a.statuses.is_empty()));
    n.traffic(256 * 1024);
    assert!(n.links[&2].a.stream > 0, "released pipe 2 takes data again");
}

#[test]
fn ordinary_join_observation_follows_its_original_writer() {
    let mut n = two_pipes(|_| {});
    n.hold(A, 2, true).unwrap();
    n.run_for(50);
    let pipe = PipeId::new(0);
    let core = &mut n.ends[A];
    let stream = core.open(Dir::Bidi).unwrap();
    core.write(stream, b"ordinary output on the bootstrap pipe")
        .unwrap();
    let mut out = zmux::__private::session::TransmitBuf::default();
    core.poll_transmit(pipe, n.now, &mut out);
    let bytes = out.stream_len();
    assert!(bytes > 2);
    let before = core.shaping_meters().wire_out;
    core.transmit_progress(pipe.into(), &mut out, 1, false, n.now);
    assert_eq!(core.shaping_meters().wire_out, before + 1);
    // Import the observation into full policy state while this batch is in flight.
    core.set_shaping_limits(zmux::shaping::Limits::default())
        .unwrap();
    core.transmit_progress(pipe.into(), &mut out, 2, false, n.now);
    assert_eq!(core.shaping_meters().wire_out, before + 2);
    // Replacing the policy keeps the attachment's `wire_out`: the rest of the batch the
    // carrier proves afterwards counts as well.
    core.set_shaper(None).unwrap();
    assert_eq!(core.shaping_meters().wire_out, before + 2);
    core.transmit_progress(pipe.into(), &mut out, bytes, true, n.now);
    core.pipe_written(pipe, bytes, n.now);
    assert_eq!(core.shaping_meters().wire_out, before + bytes);
}

#[test]
fn holding_the_last_serving_pipe_suspends_and_release_resumes() {
    let mut n = net(|c| c.multipath.resume_timeout = Some(Duration::from_secs(30)));
    let pipe = PipeId::new(0);
    let core = &mut n.ends[A];
    core.set_shaper(Some(std::sync::Arc::new(
        |_: &zmux::shaping::ShapedPipe| None,
    )))
    .unwrap();
    let stream = core.open(Dir::Bidi).unwrap();
    core.write(stream, b"before suspend").unwrap();
    let mut out = zmux::__private::session::TransmitBuf::default();
    core.poll_transmit(pipe, n.now, &mut out);
    let bytes = out.stream_len();
    assert!(bytes > 0);
    core.transmit_progress(pipe.into(), &mut out, bytes, true, n.now);
    core.pipe_written(pipe, bytes, n.now);
    let mut wire = Vec::new();
    out.copy_to_vec(&mut wire);
    n.feed(0, B, &wire);
    assert_eq!(n.ends[A].shaping_meters().wire_out, bytes);

    n.hold(A, 0, true).unwrap();
    n.run_for(50);
    assert_eq!(n.ends[A].state(), State::Suspended);
    assert_eq!(
        n.ends[B].state(),
        State::Suspended,
        "the peer's hold suspends B"
    );
    assert!(n.events[A].contains(&CoreEvent::Suspended));
    n.reset_counts();
    n.run_for(3_000);
    // Suspended and held: probes go on, nothing else.
    let l0 = &n.links[&0];
    assert!(l0.a.pings > 0 && l0.a.only_keepalive(0), "{:?}", l0.a);
    n.hold(A, 0, false).unwrap();
    n.run_for(100);
    assert_eq!(n.ends[A].state(), State::Active);
    assert_eq!(n.ends[B].state(), State::Active);
    assert!(n.events[A].contains(&CoreEvent::Resumed));
    assert_eq!(n.ends[A].shaping_meters().wire_out, bytes);
}

#[test]
fn holding_the_last_serving_pipe_without_resume_closes_with_no_viable_path() {
    let mut n = net(|_| {});
    n.reset_counts();
    n.hold(A, 0, true).unwrap();
    assert!(n.ends[A].state() >= State::Closing);
    n.run_for(50);
    // CONNECTION_CLOSE goes on the held pipe.
    assert_eq!(n.links[&0].a.close, 1);
    assert!(n.links[&0].a.only_keepalive(0), "{:?}", n.links[&0].a);
}

#[test]
fn a_held_join_has_status_2_and_no_first_batch() {
    let mut n = net(|_| {});
    // Data waits while the join goes: a first batch would carry it.
    let k = n.ends[A].open(Dir::Bidi).unwrap();
    n.ends[A].write(k, &[7u8; 4096]).unwrap();
    let id = n.add_pipe(&PipeOptions::default().with_hold(true)).unwrap();
    n.run_for(200);
    assert_eq!(n.held(A, id), (true, true, false));
    assert_eq!(
        n.held(B, id),
        (true, false, true),
        "the Hello's Status 2 holds it"
    );
    let l = &n.links[&id];
    assert!(l.a.only_keepalive(id), "{:?}", l.a);
    assert!(l.b.only_keepalive(id), "{:?}", l.b);
    assert_eq!(n.ends[B].diagnostics().joins.frames_dropped, 0);
}

#[test]
fn frames_in_flight_when_the_hold_takes_effect_are_processed_and_counted() {
    let mut n = two_pipes(|_| {});
    // B's next batches on pipe 2 are in flight for 100 ms.
    n.links.get_mut(&2).unwrap().flows[B].delay = Duration::from_millis(100);
    n.reset_counts();
    let b = *n.s.last().unwrap();
    n.ends[B].write(b, &vec![1u8; 128 * 1024]).unwrap();
    n.step(usize::MAX);
    assert!(n.links[&2].b.stream > 0, "B put data on pipe 2");
    n.hold(A, 2, true).unwrap();
    n.run_for(300);
    assert!(n.ends[A].diagnostics().frames_on_held_pipes > 0);
    assert!(n.alive());
}

#[test]
fn hold_needs_multipath() {
    // Without pipe authentication the session is not multipath.
    let mut c = Config::default();
    c.multipath.pipe_auth = PipeAuth::default();
    let mut n = Net::new(c.clone(), c, Vec::new());
    for _ in 0..8 {
        n.step(usize::MAX);
    }
    assert!(!n.ends[A].is_multipath());
    assert!(matches!(
        n.ends[A].update_pipe(
            PipeId::new(0),
            &PipeUpdate {
                hold: zmux::Change::Set(true),
                ..Default::default()
            }
        ),
        Err(PipeError::NotNegotiated)
    ));
}

impl Net {
    fn settled(&self, side: usize, pipe: u64) -> Result<bool, PipeError> {
        self.ends[side]
            .hold_settled(PipeId::new(pipe), 0)
            .map(|(_, settled)| settled)
    }

    fn settled_events(&self, side: usize, pipe: u64) -> usize {
        self.events[side]
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    CoreEvent::PipeHoldSettled { pipe: p, held_by }
                        if *p == PipeId::new(pipe) && held_by.local
                )
            })
            .count()
    }
}

#[test]
fn a_hold_settles_once_the_peer_applied_it() {
    let mut n = two_pipes(|_| {});
    assert!(matches!(n.settled(A, 2), Err(PipeError::NotHeld)));
    n.hold(A, 2, true).unwrap();
    n.run_for(300);
    assert!(n.settled(A, 2).unwrap());
    assert_eq!(n.settled_events(A, 2), 1);
    assert!(
        n.ends[A]
            .pipe_diagnostics(PipeId::new(2))
            .unwrap()
            .hold_settled
    );
    // Only the local hold settles: B holds nothing of its own.
    assert!(matches!(n.settled(B, 2), Err(PipeError::NotHeld)));
    assert!(
        !n.ends[B]
            .pipe_diagnostics(PipeId::new(2))
            .unwrap()
            .hold_settled
    );
}

#[test]
fn a_pipe_reports_its_latest_rtt_sample_and_its_age() {
    let mut n = two_pipes(|_| {});
    let info = n.ends[A].pipe_stats(PipeId::new(2)).unwrap();
    assert!(
        info.rtt.latest.get().is_some(),
        "pipe 2 carried acknowledged data"
    );
    let measured = info.rtt.latest.at();
    assert!(measured.is_some_and(|at| at <= info.at));
    assert_eq!(info.member, n.ends[A].member_for_pipe(PipeId::new(2)));
    // The age is on the session clock: a quiet second later it is older.
    n.hold(A, 2, true).unwrap();
    n.run_for(50);
    let later = n.ends[A].pipe_stats(PipeId::new(2)).unwrap();
    assert!(later.rtt.latest.get().is_some());
    assert!(later.rtt.latest.at() >= measured);
}

#[test]
fn a_hold_waits_for_the_data_in_flight_to_be_acknowledged() {
    let mut n = two_pipes(|_| {});
    // A's batches on pipe 2 take 200 ms to arrive, so that what it sent
    // there before the hold is unacknowledged when the hold is set.
    n.links.get_mut(&2).unwrap().flows[A].delay = Duration::from_millis(200);
    let k = n.ends[A].open(Dir::Bidi).unwrap();
    n.ends[A].write(k, &vec![3u8; 128 * 1024]).unwrap();
    n.step(usize::MAX);
    assert!(n.links[&2].a.stream > 0, "A put data on pipe 2");
    n.hold(A, 2, true).unwrap();
    n.run_for(5);
    assert!(!n.settled(A, 2).unwrap(), "data in flight");
    assert_eq!(n.settled_events(A, 2), 0);
    n.run_for(2_000);
    assert!(n.settled(A, 2).unwrap());
    assert_eq!(n.settled_events(A, 2), 1);
}

#[test]
fn a_held_join_settles_when_it_is_confirmed() {
    let mut n = net(|_| {});
    let id = n.add_pipe(&PipeOptions::default().with_hold(true)).unwrap();
    n.run_for(300);
    assert!(n.settled(A, id).unwrap());
    assert_eq!(n.settled_events(A, id), 1);
}

#[test]
fn a_release_ends_the_wait_even_if_the_pipe_is_held_again() {
    let mut n = two_pipes(|_| {});
    n.hold(A, 2, true).unwrap();
    n.run_for(300);
    let (generation, settled) = n.ends[A].hold_settled(PipeId::new(2), 0).unwrap();
    assert!(settled);
    n.hold(A, 2, false).unwrap();
    assert!(matches!(n.settled(A, 2), Err(PipeError::NotHeld)));
    n.hold(A, 2, true).unwrap();
    // A wait that began with the first hold ends; a new one sees the new
    // hold, which is not settled before the peer applied it.
    assert!(matches!(
        n.ends[A].hold_settled(PipeId::new(2), generation),
        Err(PipeError::NotHeld)
    ));
    assert!(!n.settled(A, 2).unwrap());
    n.run_for(300);
    assert!(n.settled(A, 2).unwrap());
    assert!(n.settled_events(A, 2) >= 2);
}

#[test]
fn a_hold_does_not_settle_on_a_pipe_that_goes_away() {
    let mut n = two_pipes(|_| {});
    n.links.get_mut(&2).unwrap().flows[A].delay = Duration::from_millis(500);
    let k = n.ends[A].open(Dir::Bidi).unwrap();
    n.ends[A].write(k, &vec![3u8; 128 * 1024]).unwrap();
    n.step(usize::MAX);
    n.hold(A, 2, true).unwrap();
    n.run_for(5);
    assert!(!n.settled(A, 2).unwrap());
    n.fail(2);
    n.run_for(100);
    assert!(matches!(
        n.settled(A, 2),
        Err(PipeError::Failed(_) | PipeError::UnknownPipe)
    ));
    assert_eq!(n.settled_events(A, 2), 0);
}

#[test]
fn a_hold_is_confirmed_again_after_a_suspension() {
    let mut n = two_pipes(|c| c.multipath.resume_timeout = Some(Duration::from_secs(30)));
    n.hold(A, 2, true).unwrap();
    n.run_for(300);
    assert!(n.settled(A, 2).unwrap());
    assert_eq!(n.settled_events(A, 2), 1);
    // Holding the last serving pipe suspends the session; the hold of pipe 2
    // survives, but what settled before the suspension is not carried over.
    n.hold(A, 0, true).unwrap();
    n.run_for(50);
    assert_eq!(n.ends[A].state(), State::Suspended);
    n.hold(A, 0, false).unwrap();
    n.run_for(300);
    assert_eq!(n.ends[A].state(), State::Active);
    assert!(n.settled(A, 2).unwrap());
    assert_eq!(n.settled_events(A, 2), 2, "settled again after resuming");
}
