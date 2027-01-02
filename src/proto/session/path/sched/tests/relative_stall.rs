use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{BS, MS, config, join, pump};
use crate::proto::frame::Dir;
use crate::proto::listener::{ListenerConfig, ListenerCore};
use crate::proto::seal::RecordMode;
use crate::proto::session::pipes::{DirectionState, OutPipe};
use crate::proto::session::{
    CoreEvent, OutboundState, PipeEnd, PipeHalf, PipeHealthReason, PipeId, PipeOptions, PipeWrite,
    Role, Scheduler, SessionCore, StreamKey, TransmitBuf,
};
use std::time::{Duration, Instant};

fn us(value: &Value) -> Duration {
    Duration::from_micros(value.as_u64().expect("microseconds"))
}

struct Replay {
    core: SessionCore,
    start: Instant,
    now: Instant,
    ids: BTreeMap<String, PipeId>,
    positions: BTreeMap<String, (PipeId, u64)>,
    prefix: Option<StreamKey>,
    events: Vec<Value>,
    member_faults: BTreeMap<PipeId, u64>,
    base_probes: BTreeMap<PipeId, u64>,
    base_suspects: BTreeMap<PipeId, u64>,
}

impl Replay {
    fn new(setup: &Value) -> Self {
        let resume = setup["resume"].as_bool().unwrap_or(true);
        let idle = setup
            .get("idle_timeout_us")
            .map_or(Duration::from_secs(30), us);
        let pipes = setup["pipes"].as_array().unwrap();
        let mut cfg = config(Scheduler::Affinity);
        cfg.scheduling.liveness.probe_interval = None;
        cfg.scheduling.liveness.standby_probe = None;
        cfg.scheduling.liveness.keep_alive_period = None;
        cfg.scheduling.redundancy = crate::Redundancy::Off;
        cfg.scheduling.probation = Some(crate::Cap::Fixed(Duration::from_secs(2)));
        cfg.timeouts.max_idle_timeout = Some(idle);
        cfg.multipath.resume_timeout = resume.then_some(Duration::from_secs(30));
        cfg.test_hooks.unpaced = true;
        cfg.test_hooks.no_first_ping = true;
        cfg.test_hooks.probe_seed = Some(0);
        cfg.test_hooks.session_nonce = Some([1; 16]);
        cfg.test_hooks.role_nonce = Some(1);
        cfg.test_hooks.ping_seq_start = Some(1);
        cfg.test_hooks.grease_tlv = Some((0x21, Vec::new()));
        let start = Instant::now();
        let mut core = SessionCore::new(cfg.clone(), Role::Client, None, start).unwrap();
        cfg.locator = b"server".to_vec();
        cfg.test_hooks.session_nonce = Some([2; 16]);
        cfg.test_hooks.role_nonce = Some(2);
        let mut peer = SessionCore::new(cfg, Role::Server, None, start).unwrap();
        let mut listener = ListenerCore::new(ListenerConfig::default());
        core.attach_pipe(PipeId(0), BS, start);
        // Replay writers are immediately writable even with bytes ahead of
        // the batch. They report that queue without the core-side backlog
        // gate used by carriers that have no low-water signal.
        core.set_pipe_low_water(PipeId(0), true);
        peer.attach_pipe(PipeId(0), BS, start);
        pump(&mut core, &mut peer, &[0], start);
        let mut ids = BTreeMap::from([("p".into(), PipeId(0))]);
        for pipe in &pipes[1..] {
            let id = core
                .add_pipe(
                    Some(BS),
                    Some(BS),
                    &PipeOptions::default(),
                    RecordMode::Trusted,
                    None,
                    start,
                )
                .unwrap();
            core.set_pipe_low_water(id, true);
            join(&mut core, &mut peer, &mut listener, id, start);
            ids.insert(pipe["id"].as_str().unwrap().into(), id);
        }
        let pipe_ids: Vec<_> = ids.values().map(|id| id.get()).collect();
        // Drive real confirmation and probe ACKs until both directions
        // finish initial probation and Settle.
        for tick in 0..=240 {
            let now = start + 25 * MS * tick;
            if tick == 10 {
                for &id in &pipe_ids {
                    core.out_mut(id).unwrap().want_ping(now);
                }
            }
            core.handle_timeout(now);
            peer.handle_timeout(now);
            pump(&mut core, &mut peer, &pipe_ids, now);
        }
        let start = start + Duration::from_secs(6);
        let mut replay = Self {
            core,
            start,
            now: start,
            ids,
            positions: BTreeMap::new(),
            prefix: None,
            events: Vec::new(),
            member_faults: BTreeMap::new(),
            base_probes: BTreeMap::new(),
            base_suspects: BTreeMap::new(),
        };
        assert_eq!(
            replay.core.mp().peer_mad(),
            us(&setup["peer_max_ack_delay_us"])
        );
        for pipe in pipes {
            let id = replay.id(&pipe["id"]);
            assert!(
                replay.core.pipe_health(id).unwrap().send.settled,
                "{:?}",
                replay.core.pipe_health(id)
            );
            replay
                .base_probes
                .insert(id, replay.core.out_ref(id.get()).unwrap().pings_sent());
            replay
                .base_suspects
                .insert(id, replay.core.pipe_diagnostics(id).unwrap().suspect_count);
            replay.estimates(id, pipe);
        }
        replay
    }

    fn id(&self, name: &Value) -> PipeId {
        self.ids[name.as_str().unwrap()]
    }

    fn estimates(&mut self, id: PipeId, args: &Value) {
        let srtt = us(&args["srtt_us"]);
        let jitter = us(&args["rttvar_us"]);
        let eta = us(&args["eta_us"]);
        let deviation = args.get("deviation_us").map(us);
        self.core
            .fixture_replay_estimates(id, srtt, jitter, eta, deviation);
    }

    fn collect_health(&mut self) {
        let mut reason = BTreeMap::new();
        while let Some(ev) = self.core.poll_event() {
            match ev {
                CoreEvent::PipeHealthChanged(change) if change.half == PipeHalf::Outbound => {
                    if change.reason.is_fault() && !change.before.reason.is_fault() {
                        *self.member_faults.entry(change.pipe).or_default() += 1;
                    }
                    reason.insert(change.pipe, change.reason);
                }
                CoreEvent::PipeState {
                    pipe,
                    state: DirectionState::Outbound(state),
                    previous,
                } if previous != Some(state) => {
                    let name = match (state, previous) {
                        (OutboundState::Suspect, _) => "PipeSuspect",
                        (OutboundState::Failed, _) => "PipeFailed",
                        (OutboundState::Active, Some(OutboundState::Suspect)) => "PipeRecovered",
                        _ => continue,
                    };
                    let label = self.ids.iter().find(|(_, id)| **id == pipe).unwrap().0;
                    let mut event = json!({"name":name, "pipe":label, "at_us":self.now.duration_since(self.start).as_micros()});
                    if name != "PipeRecovered" {
                        event["reason"] = json!(match reason[&pipe] {
                            PipeHealthReason::AckStall => "ack_stalled",
                            PipeHealthReason::WriteStall => "write_stalled",
                            PipeHealthReason::UnexpectedEof => "unexpected_eof",
                            other => panic!("unexpected reason {other:?}"),
                        });
                    }
                    self.events.push(event);
                }
                _ => {}
            }
        }
    }

    fn handoff(&mut self, id: PipeId) -> bool {
        let mut tx = TransmitBuf::default();
        let opt = self.core.mp().counters.bytes_opportunistic;
        let prior = self.core.out_ref(id.get()).map_or(0, OutPipe::sent);
        self.core.poll_transmit(id, self.now, &mut tx);
        self.core.pipe_written(id, tx.stream_len(), self.now);
        let new = self.core.out_ref(id.get()).map_or(0, OutPipe::sent);
        if let Some(key) = self.prefix
            && self.positions.contains_key("s")
            && let Some(copy) = self.core.streams.send(key).unwrap().mp().copies.back()
            && copy.pipe == id.get()
            && copy.pos > prior
            && copy.pos <= new
        {
            let source = self.positions["s"].0;
            let mode = if self.core.mp().counters.bytes_opportunistic > opt {
                "opportunistic"
            } else if self.core.pipe_state(source, PipeHalf::Outbound)
                == Some(DirectionState::Outbound(OutboundState::Suspect))
            {
                "suspect_reinjection"
            } else {
                "failure_reinjection"
            };
            let label = self.ids.iter().find(|(_, pipe)| **pipe == id).unwrap().0;
            self.events.push(json!({
                "name":"PrefixDispatched", "stream":"s", "pipe":label,
                "at_us":self.now.duration_since(self.start).as_micros(),
                "length":copy.end-copy.off, "mode":mode,
            }));
            self.positions.insert("copy".into(), (id, copy.pos));
        }
        new > prior
    }

    fn quiesce(&mut self) {
        self.core.handle_timeout(self.now);
        self.collect_health();
        for _ in 0..32 {
            let mut progressed = false;
            for id in self.ids.values().copied().collect::<Vec<_>>() {
                if self.core.wants_write(id) {
                    progressed |= self.handoff(id);
                    self.collect_health();
                }
            }
            if !progressed {
                return;
            }
        }
        panic!("replay did not quiesce");
    }

    fn advance(&mut self, to: Instant) {
        while let Some(t) = self.core.poll_timeout().filter(|&t| t < to) {
            assert!(t >= self.now, "timer reverted: {t:?} < {:?}", self.now);
            self.now = t;
            self.quiesce();
            assert_ne!(
                self.core.poll_timeout(),
                Some(t),
                "timer did not consume deadline"
            );
        }
        self.now = to;
        self.core.tick(to);
    }

    fn ack(&mut self, id: PipeId, record: &str) {
        let (pipe, pos) = self.positions[record];
        assert_eq!(pipe, id);
        self.core.rx = id.get();
        self.core
            .process_ack(id.get(), 0, pos, Duration::ZERO, None, self.now);
    }

    fn others_standby(&mut self, source: PipeId, send_standby: crate::Change<bool>) {
        let update = crate::PipeUpdate {
            send_standby,
            ..Default::default()
        };
        for &backup in self.ids.values().filter(|&&pipe| pipe != source) {
            self.core.update_pipe(backup, &update).unwrap();
        }
    }

    /// Hands `len` bytes that open a stream to `source` alone.
    fn open_prefix(&mut self, source: PipeId, len: u64) {
        let preamble = crate::Preamble::new().with_info(bytes::Bytes::from_static(b"open"));
        let key = self.core.open_with(Dir::Bidi, &preamble).unwrap();
        self.core.set_redundant(key, Some(false)).unwrap();
        let app = usize::try_from(len).unwrap() - self.core.preamble_len(key);
        assert_eq!(self.core.write(key, &vec![42; app]).unwrap(), app);
        self.others_standby(source, crate::Change::Set(true));
        assert!(self.handoff(source));
        self.others_standby(source, crate::Change::Clear);
        self.prefix = Some(key);
        let sent = self.core.out_ref(source.get()).unwrap().sent();
        self.positions.insert("s".into(), (source, sent));
        assert_eq!(self.core.streams.send(key).unwrap().offset, len);
    }
}

fn slow_prefix_setup() -> Value {
    json!({
        "peer_max_ack_delay_us": 25_000,
        "pipes": [
            {"id":"p", "srtt_us":6_000_000, "rttvar_us":118_750, "eta_us":3_100_000},
            {"id":"q", "srtt_us":80_000, "rttvar_us":3_750, "eta_us":55_000}
        ],
    })
}

fn three_paths() -> Value {
    let mut setup = slow_prefix_setup();
    setup["pipes"].as_array_mut().unwrap().push(json!({
        "id":"r", "srtt_us":100_000, "rttvar_us":6_250, "eta_us":35_000
    }));
    setup
}

fn open_prefix(replay: &mut Replay) {
    replay.open_prefix(replay.ids["p"], 16);
}

fn probe(replay: &mut Replay, pipe: &str, record: &str) {
    let id = replay.ids[pipe];
    replay.core.out_mut(id.get()).unwrap().want_ping(replay.now);
    assert!(replay.handoff(id));
    let sent = replay.core.out_ref(id.get()).unwrap().sent();
    replay.positions.insert(record.into(), (id, sent));
}

#[test]
fn relative_stall_and_repair_rank_different_paths() {
    let mut setup = three_paths();
    setup["pipes"][2]["eta_us"] = json!(50_000);
    let mut replay = Replay::new(&setup);
    let p = replay.ids["p"];
    let q = replay.ids["q"];
    let r = replay.ids["r"];
    open_prefix(&mut replay);
    probe(&mut replay, "q", "q1");
    probe(&mut replay, "r", "r1");
    replay.advance(replay.start + MS * 80);
    replay.ack(q, "q1");
    replay.ack(r, "r1");
    let out = replay.core.out_ref(p.get()).unwrap();
    assert_eq!(
        replay.core.suspect_deadline(p.get(), out, true, replay.now),
        Some((replay.start + MS * 360, PipeHealthReason::AckStall))
    );
    replay.quiesce();
    replay.advance(replay.start + MS * 125);
    replay.quiesce();
    assert_eq!(replay.events[0]["pipe"], "r");
    assert_eq!(replay.events[0]["mode"], "opportunistic");
}

/// The lowest data of a stream goes out again when it is late, also past the
/// first frame and while credit leaves room; only a pipe that credit waits
/// for pays for it.
#[test]
fn late_data_is_repaired_whether_or_not_credit_stops_the_stream() {
    for stopped in [false, true] {
        let mut replay = Replay::new(&slow_prefix_setup());
        let (p, q) = (replay.ids["p"], replay.ids["q"]);
        open_prefix(&mut replay);
        replay.ack(p, "s");
        let key = replay.prefix.unwrap();
        let send = replay.core.streams.send_mut(key).unwrap();
        assert_eq!((send.first_unacked(0), send.offset), (16, 16));
        if stopped {
            send.max_data = 32;
        }
        replay.core.write(key, &[42; 16]).unwrap();
        replay.others_standby(p, crate::Change::Set(true));
        assert!(replay.handoff(p));
        replay.others_standby(p, crate::Change::Clear);
        if stopped {
            replay.core.write(key, &[42; 16]).unwrap();
        }
        probe(&mut replay, "q", "q1");
        replay.advance(replay.start + MS * 80);
        replay.ack(q, "q1");
        replay.quiesce();
        assert_eq!(replay.events, Vec::<Value>::new());
        assert_eq!(
            replay.core.opp_deadline(),
            Some(replay.start + MS * 120),
            "stopped {stopped}"
        );
        replay.advance(replay.start + MS * 120);
        replay.quiesce();
        let counters = &replay.core.mp().counters;
        assert_eq!(counters.bytes_opportunistic, 16);
        assert_eq!(counters.penalties, u64::from(stopped));
    }
}

/// Between looks a batch examines no stream in flight, also when their data
/// is late and has no pipe to go on.
#[test]
fn batches_do_not_examine_the_streams_in_flight() {
    const STREAMS: u64 = 100;
    let mut replay = Replay::new(&slow_prefix_setup());
    let (p, q) = (replay.ids["p"], replay.ids["q"]);
    for _ in 0..STREAMS {
        open_prefix(&mut replay);
    }
    let batches = |replay: &mut Replay| {
        replay.others_standby(p, crate::Change::Set(true));
        replay.quiesce();
        replay.core.poll_timeout();
        let before = replay.core.mp().repairs().examined();
        for _ in 0..50 {
            replay.core.write(replay.prefix.unwrap(), &[42]).unwrap();
            assert!(replay.core.wants_write(p) && replay.handoff(p));
            replay.core.poll_timeout();
        }
        let examined = replay.core.mp().repairs().examined() - before;
        replay.others_standby(p, crate::Change::Clear);
        examined
    };
    replay.advance(replay.start + MS * 10);
    assert_eq!(batches(&mut replay), 0, "nothing is late");
    replay.advance(replay.start + MS * 60);
    replay.quiesce();
    assert_eq!(batches(&mut replay), 0, "no pipe takes the late data");

    probe(&mut replay, "q", "q1");
    replay.advance(replay.start + MS * 80);
    replay.ack(q, "q1");
    replay.quiesce();
    let before = replay.core.mp().repairs().examined();
    replay.advance(replay.start + MS * 120);
    replay.core.handle_timeout(replay.now);
    while replay.core.wants_write(q) {
        assert!(replay.handoff(q));
    }
    let examined = replay.core.mp().repairs().examined() - before;
    assert_eq!(replay.core.mp().counters.bytes_opportunistic, 16 * STREAMS);
    assert!(examined <= 5 * STREAMS, "examined {examined}");
}

/// However fast the reference is, the pipe's bytes take the time they are
/// known to.
#[test]
fn relative_stall_leaves_the_bytes_the_time_they_take() {
    let mut replay = Replay::new(&slow_prefix_setup());
    let (p, q) = (replay.ids["p"], replay.ids["q"]);
    open_prefix(&mut replay);
    probe(&mut replay, "q", "q1");
    replay.advance(replay.start + MS * 80);
    replay.ack(q, "q1");
    for (takes, due) in [(100, 360), (300, 600)] {
        let out = replay.core.out_mut(p.get()).unwrap();
        out.show_pace(out.next_ack_bytes(), MS * takes);
        let out = replay.core.out_ref(p.get()).unwrap();
        assert_eq!(
            replay.core.suspect_deadline(p.get(), out, true, replay.now),
            Some((replay.start + MS * due, PipeHealthReason::AckStall))
        );
    }
}

/// Only a pipe with a lower cost, or the same and a lower ID, shortens the
/// deadline.
#[test]
fn relative_stall_needs_a_cheaper_reference() {
    let pipe = |id, ms: u64| json!({"id":id, "srtt_us":ms * 1000, "rttvar_us":3_750, "eta_us":0});
    for reference in [20, 40, 80] {
        let mut replay = Replay::new(&json!({
            "peer_max_ack_delay_us": 25_000,
            "pipes": [pipe("p", 40), pipe("q", reference)],
        }));
        let (p, q) = (replay.ids["p"], replay.ids["q"]);
        replay.open_prefix(p, 16 << 10);
        probe(&mut replay, "q", "q1");
        replay.advance(replay.start + MS * 10);
        replay.ack(q, "q1");
        // It has not proven a rate yet, so the bytes may take long.
        replay.core.out_mut(p.get()).unwrap().show_pace(0, MS);
        let out = replay.core.out_ref(p.get()).unwrap();
        let absolute = replay.core.absolute_stall_limit(out);
        assert!(absolute > MS * 250);
        let limit = if reference < 40 || reference == 40 && q < p {
            MS * 250
        } else {
            absolute
        };
        assert_eq!(
            replay.core.suspect_deadline(p.get(), out, true, replay.now),
            Some((replay.start + limit, PipeHealthReason::AckStall)),
            "reference {reference} ms"
        );
    }
}

#[test]
fn relative_stall_drops_a_reference_with_a_same_cut_write_stall() {
    let mut replay = Replay::new(&slow_prefix_setup());
    let (p, q) = (replay.ids["p"], replay.ids["q"]);
    open_prefix(&mut replay);
    probe(&mut replay, "q", "q1");
    replay.advance(replay.start + MS * 80);
    replay.ack(q, "q1");
    replay.quiesce();
    replay.advance(replay.start + MS * 110);
    replay
        .core
        .pipe_write(q, PipeWrite::started(replay.now, 0), replay.now);
    replay.quiesce();
    // A recent proof keeps q in the window at p's 360 ms deadline.
    replay.advance(replay.start + MS * 200);
    probe(&mut replay, "q", "q2");
    replay.advance(replay.start + MS * 280);
    replay.ack(q, "q2");
    replay.quiesce();
    replay.advance(replay.start + MS * 360);
    replay.quiesce();
    let q = replay.core.pipe_health(q).unwrap();
    assert_eq!(q.send.reason, PipeHealthReason::WriteStall);
    assert_eq!(
        replay.core.pipe_state(p, PipeHalf::Outbound),
        Some(DirectionState::Outbound(OutboundState::Active))
    );
}

#[test]
fn relative_stall_repair_is_reused_until_its_own_destination_fails() {
    let mut replay = Replay::new(&three_paths());
    let (p, q, r) = (replay.ids["p"], replay.ids["q"], replay.ids["r"]);
    open_prefix(&mut replay);
    probe(&mut replay, "q", "q1");
    replay.advance(replay.start + MS * 80);
    replay.ack(q, "q1");
    replay.quiesce();
    replay.advance(replay.start + MS * 120);
    replay.quiesce();
    assert_eq!(replay.positions["copy"].0, q);
    replay.advance(replay.start + MS * 150);
    replay.core.pipe_ended(p, PipeEnd::Eof, replay.now);
    replay.quiesce();
    assert_eq!(
        replay.events.len(),
        2,
        "source failure must reuse the outstanding copy"
    );
    replay.advance(replay.start + MS * 180);
    replay.core.pipe_ended(q, PipeEnd::Eof, replay.now);
    replay.quiesce();
    assert_eq!(replay.positions["copy"].0, r);
    assert_eq!(replay.events.len(), 4);
    assert_eq!(replay.events[3]["mode"], "failure_reinjection");
}

#[test]
fn relative_stall_requires_a_live_ack_return_and_uses_the_local_write_limit() {
    let mut replay = Replay::new(&slow_prefix_setup());
    let p = replay.ids["p"];
    open_prefix(&mut replay);
    let o = replay.core.out_ref(p.get()).unwrap();
    assert_eq!(
        replay.core.suspect_deadline(p.get(), o, false, replay.now),
        None
    );
    replay
        .core
        .pipe_write(p, PipeWrite::started(replay.now, 0), replay.now);
    let o = replay.core.out_ref(p.get()).unwrap();
    let due = replay.start + Duration::from_secs(13);
    assert_eq!(
        replay.core.suspect_deadline(p.get(), o, false, replay.now),
        Some((due, PipeHealthReason::WriteStall))
    );
    assert_eq!(
        replay.core.suspect_deadline(p.get(), o, true, replay.now),
        Some((due, PipeHealthReason::AckStall))
    );
}

#[test]
fn relative_stall_prefix_waits_for_copy_budget_and_keeps_its_cap() {
    let mut replay = Replay::new(&slow_prefix_setup());
    let q = replay.ids["q"];
    let reserved = replay.core.open(Dir::Bidi).unwrap();
    let budget = replay.core.copy_bound();
    replay
        .core
        .streams
        .send_mut(reserved)
        .unwrap()
        .mp_mut()
        .copy(0, budget);
    open_prefix(&mut replay);
    probe(&mut replay, "q", "q1");
    replay.advance(replay.start + MS * 80);
    replay.ack(q, "q1");
    replay.quiesce();
    assert_eq!(replay.core.opp_deadline(), Some(replay.start + MS * 120));
    replay.advance(replay.start + MS * 120);
    replay.quiesce();
    assert!(
        replay.events.is_empty(),
        "unexpected events: {:?}",
        replay.events
    );
    assert_eq!(replay.core.opp_deadline(), None);
    replay.advance(replay.start + MS * 150);
    replay
        .core
        .streams
        .send_mut(reserved)
        .unwrap()
        .mp_mut()
        .uncopy(0, budget);
    replay.quiesce();
    assert_eq!(replay.events.len(), 1);
    assert_eq!(replay.events[0]["at_us"], 150_000);
}

#[test]
fn relative_stall_scheduling_penalty_preserves_health_and_stable_coverage() {
    let mut replay = Replay::new(&slow_prefix_setup());
    let p = replay.ids["p"];
    open_prefix(&mut replay);
    let placeable = |core: &SessionCore| core.pipe_stats(p).unwrap().send.unwrap().accepts_new_data;
    assert!(placeable(&replay.core));
    let before = replay.core.pipe_health(p).unwrap();
    let covered = replay.core.coverage_except(&[]);
    replay.core.out_mut(p.get()).unwrap().penalize().unwrap();
    replay.core.views_changed();
    replay.core.sync_pipe_health(p.get());
    let after = replay.core.pipe_health(p).unwrap();
    assert_eq!(before.send, after.send);
    assert!(!placeable(&replay.core));
    assert_eq!(replay.core.coverage_except(&[]), covered);
    replay.collect_health();
    assert!(
        replay.events.is_empty(),
        "unexpected events: {:?}",
        replay.events
    );
    assert!(replay.member_faults.is_empty());
}

/// A copy waits for what the delay of the acknowledgements may hide, and no
/// estimate of the source made later moves that.
#[test]
fn relative_stall_repair_allows_for_delayed_acknowledgements() {
    let mut setup = slow_prefix_setup();
    setup["pipes"][1] = json!({
        "id":"q", "srtt_us":10_000, "rttvar_us":500, "eta_us":5_000
    });
    let mut replay = Replay::new(&setup);
    let (p, q) = (replay.ids["p"], replay.ids["q"]);
    open_prefix(&mut replay);
    probe(&mut replay, "q", "q1");
    replay.advance(replay.start + MS * 20);
    let mut slow = setup["pipes"][0].clone();
    slow["srtt_us"] = json!(12_000_000);
    replay.estimates(p, &slow);
    replay.ack(q, "q1");
    replay.quiesce();
    replay.advance(replay.start + MS * 54);
    replay.quiesce();
    assert!(replay.events.is_empty(), "{:?}", replay.events);
    replay.advance(replay.start + MS * 55);
    replay.quiesce();
    assert_eq!(replay.events[0]["mode"], "opportunistic");
    assert_eq!(replay.events[0]["at_us"], 55_000);
}

// Hand the recovery probe to the writer but let each test control when
// the write returns and when the ACK comes back on the backup.
fn recovery_probe() -> (Replay, PipeId, u64) {
    let mut replay = Replay::new(&slow_prefix_setup());
    let (p, q) = (replay.ids["p"], replay.ids["q"]);
    open_prefix(&mut replay);
    probe(&mut replay, "q", "q1");
    replay.advance(replay.start + MS * 80);
    replay.ack(q, "q1");
    replay.quiesce();
    replay.advance(replay.start + MS * 200);
    probe(&mut replay, "q", "q2");
    replay.advance(replay.start + MS * 280);
    replay.ack(q, "q2");
    replay.quiesce();
    replay.advance(replay.start + MS * 360);
    let now = replay.now;
    replay.core.handle_timeout(now);
    assert_eq!(
        replay.core.pipe_health(p).unwrap().send.reason,
        PipeHealthReason::AckStall
    );
    let prior = replay.core.out_ref(p.get()).unwrap().pings_sent();
    let mut tx = TransmitBuf::default();
    replay.core.poll_transmit(p, now, &mut tx);
    let out = replay.core.out_ref(p.get()).unwrap();
    assert_eq!(out.pings_sent(), prior + 1);
    assert!(out.acked() < out.sent());
    replay.positions.insert("probe".into(), (p, out.sent()));
    (replay, p, tx.stream_len())
}

impl Replay {
    fn ack_probe_on_backup(&mut self) {
        let (p, end) = self.positions["probe"];
        self.core.rx = self.ids["q"].get();
        self.core
            .process_ack(p.get(), 0, end, Duration::ZERO, None, self.now);
        assert_eq!(self.core.out_ref(p.get()).unwrap().acked(), end);
    }

    fn writer_ready(&mut self, p: PipeId, ready: bool) {
        self.core.pipe_write(
            p,
            PipeWrite::returned(self.now, self.now, 0, !ready),
            self.now,
        );
    }

    fn expect_outbound(&self, p: PipeId, state: OutboundState) {
        assert_eq!(
            self.core.pipe_state(p, PipeHalf::Outbound),
            Some(DirectionState::Outbound(state))
        );
    }
}

#[test]
fn recovery_probe_ack_before_write_completion() {
    let (mut replay, p, bytes) = recovery_probe();
    let now = replay.now;
    replay
        .core
        .pipe_write(p, PipeWrite::started(now, bytes), now);
    replay.ack_probe_on_backup();
    replay.expect_outbound(p, OutboundState::Suspect);
    replay
        .core
        .pipe_write(p, PipeWrite::returned(now, now, bytes, false), now);
    replay.core.pipe_written(p, bytes, now);
    replay.expect_outbound(p, OutboundState::Active);
}

#[test]
fn recovery_probe_ack_before_writer_release() {
    let (mut replay, p, bytes) = recovery_probe();
    replay.core.pipe_written(p, bytes, replay.now);
    assert!(!replay.core.bytes_wait_for(p.get()));
    replay.writer_ready(p, false);
    replay.ack_probe_on_backup();
    let out = replay.core.out_ref(p.get()).unwrap();
    assert!(out.write_idle());
    assert_eq!(out.write_stall(|| None), None);
    assert!(!replay.core.pipe_health(p).unwrap().send.can_carry);
    replay.expect_outbound(p, OutboundState::Suspect);
    replay.writer_ready(p, true);
    replay.expect_outbound(p, OutboundState::Active);
}

#[test]
fn recovery_writer_release_before_probe_ack() {
    let (mut replay, p, bytes) = recovery_probe();
    replay.core.pipe_written(p, bytes, replay.now);
    replay.writer_ready(p, false);
    replay.writer_ready(p, true);
    replay.expect_outbound(p, OutboundState::Suspect);
    replay.ack_probe_on_backup();
    replay.expect_outbound(p, OutboundState::Active);
}

#[test]
fn recovery_duplicate_ack_cannot_restore_a_new_suspicion() {
    let (mut replay, p, bytes) = recovery_probe();
    replay.core.pipe_written(p, bytes, replay.now);
    replay.ack_probe_on_backup();
    replay.expect_outbound(p, OutboundState::Active);

    // Re-enter at the same instant. Neither the old progress nor the
    // repeated ACK counts toward the new suspicion.
    replay.core.suspect(p.get(), replay.now);
    replay.writer_ready(p, false);
    replay.ack_probe_on_backup();
    replay.writer_ready(p, true);
    replay.expect_outbound(p, OutboundState::Suspect);
}
