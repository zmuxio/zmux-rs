//! Tier gating, standby takeover, probation and acknowledgement snapshots
//! sans IO: two cores joined by
//! in-memory pipes, with the harness deciding when each of A's carriers
//! takes bytes, and counting what A puts on each pipe.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    reason = "test and bench values are small and bounded; checked conversions would only add noise"
)]

use std::time::Duration;

#[path = "common/mp_net.rs"]
mod mp_net;

use mp_net::{A, B, MpNet, Observe};
use zmux::__private::frame::{Dir, Frame, Gates};
use zmux::__private::record::{Event as Rec, RecordReader};
use zmux::__private::session::{
    Config, CoreEvent, PipeAuth, PipeId, PipeOptions, PipeWrite, Scheduler, StreamKey,
};

/// What a link's batches showed.
struct Seen {
    a_reader: RecordReader,
    b_reader: RecordReader,
    /// Stream payload bytes A wrote on the pipe.
    stream_bytes: u64,
    /// `PIPE_STATUS` frames A wrote: (pipe, seq, standby, priority).
    statuses: Vec<(u64, u64, bool, u64)>,
    /// `PIPE_ACK` frames B wrote: the number of entries of each.
    b_acks: Vec<usize>,
    /// For each batch of B's that holds a `PIPE_ACK`: whether it also holds
    /// a `PIPE_PING`.
    b_ack_pings: Vec<bool>,
    /// `DATA_BLOCKED` frames A wrote.
    a_data_blocked: usize,
    /// `PIPE_PING` frames A wrote.
    a_pings: usize,
}

impl Default for Seen {
    fn default() -> Self {
        Self {
            a_reader: RecordReader::new(1 << 20),
            b_reader: RecordReader::new(1 << 20),
            stream_bytes: 0,
            statuses: Vec::new(),
            b_acks: Vec::new(),
            b_ack_pings: Vec::new(),
            a_data_blocked: 0,
            a_pings: 0,
        }
    }
}

impl Observe for Seen {
    fn a_batch(&mut self, mut input: &[u8]) {
        while let Ok(Some(ev)) = self.a_reader.read(&mut input, &Gates::ALL) {
            match ev {
                Rec::Frame(Frame::Stream(f)) => self.stream_bytes += f.data.len() as u64,
                Rec::Frame(Frame::PipeStatus(f)) => self.statuses.push((
                    f.pipe_id,
                    f.sequence,
                    f.status == zmux::__private::frame::PipeStatusValue::Standby,
                    f.priority,
                )),
                Rec::Frame(Frame::DataBlocked(_)) => self.a_data_blocked += 1,
                Rec::Frame(Frame::PipePing) => self.a_pings += 1,
                _ => {}
            }
        }
    }

    fn b_batch(&mut self, mut input: &[u8]) {
        let (mut ack, mut ping) = (false, false);
        while let Ok(Some(ev)) = self.b_reader.read(&mut input, &Gates::ALL) {
            match ev {
                Rec::Frame(Frame::PipeAck(f)) => {
                    self.b_acks.push(f.entries().count());
                    ack = true;
                }
                Rec::Frame(Frame::PipePing) => ping = true,
                _ => {}
            }
        }
        if ack {
            self.b_ack_pings.push(ping);
        }
    }
}

/// The pair, with B's accepted streams.
type Net = MpNet<Seen, Vec<StreamKey>>;

fn config(edit: impl Fn(&mut Config)) -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 16;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"0123456789abcdef0123456789abcdef")),
        end_to_end: true,
        ..Default::default()
    };
    c.scheduling.scheduler = Scheduler::SpreadEta;
    c.timeouts.max_idle_timeout = Some(Duration::from_secs(120));
    // Credit never limits the backlog here.
    c.windows.initial_stream_receive_window = 16 << 20;
    c.windows.max_stream_receive_window = zmux::Cap::Fixed(16 << 20);
    c.windows.initial_connection_receive_window = 24 << 20;
    c.windows.max_connection_receive_window = zmux::Cap::Fixed(24 << 20);
    c.windows.send_buffer = 64 << 20;
    c.scheduling.probation = None;
    // Without probe jitter the probe times are deterministic.
    c.scheduling.liveness.probe_jitter = 0.0;
    // Keep-alive would put a QX_PING on the control pipe every 15 s.
    c.scheduling.liveness.keep_alive_period = None;
    edit(&mut c);
    c
}

/// A multipath pair on pipe 0, established, both configurations changed by
/// `edit`.
fn net(edit: impl Fn(&mut Config)) -> Net {
    let mut b_cfg = config(&edit);
    b_cfg.test_hooks().locator = b"server".to_vec();
    let mut n = Net::new(config(&edit), b_cfg, Vec::new());
    n.strict_joins = true;
    n.pump(8);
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

    /// Rounds of traffic, every byte delivered, B reading.
    fn pump(&mut self, rounds: usize) {
        for _ in 0..rounds {
            self.step(usize::MAX);
            self.read_b();
        }
    }

    /// Time passes in small steps with traffic in between.
    fn run_for(&mut self, ms: u64) {
        for _ in 0..ms / 5 {
            self.pump(2);
            self.advance(5);
        }
        self.pump(2);
    }

    fn write(&mut self, len: usize) -> StreamKey {
        let k = self.ends[A].open(Dir::Bidi).unwrap();
        let data = vec![0x5au8; len];
        assert_eq!(self.ends[A].write(k, &data).unwrap(), len);
        k
    }

    fn stream_bytes(&self, id: u64) -> u64 {
        self.links[&id].stream_bytes
    }
}

/// A preferred tier (pipe 0, priority 0) and a fallback tier (pipe 1,
/// priority 5), both joined and usable.
fn two_tiers(edit: impl Fn(&mut Config)) -> Net {
    let mut n = net(edit);
    let mut opts = PipeOptions::default();
    opts.send_priority = zmux::Change::Set(5);
    let id = n.add_pipe(&opts).unwrap();
    assert_eq!(id, 2);
    n.run_for(200);
    n
}

#[test]
fn a_burst_that_drains_within_the_overflow_delay_stays_in_its_tier() {
    let mut n = two_tiers(|c| {
        c.scheduling.overflow_delay = Duration::from_millis(100);
        c.scheduling.liveness.suspect_floor = Duration::from_secs(5);
    });
    // Pipe 0 refuses bytes for a while (a full carrier): a burst it can
    // drain within D waits for it.
    n.links.get_mut(&0).unwrap().flows[A].takes = false;
    let now = n.now;
    n.ends[A].pipe_write(PipeId::new(0), PipeWrite::returned(now, now, 0, true), now);
    let before = n.stream_bytes(2);
    n.write(32 * 1024);
    n.run_for(60);
    assert_eq!(n.stream_bytes(2), before, "a short burst overflowed");
    // Data that waits longer than D overflows while pipe 0 still cannot
    // take it.
    n.run_for(100);
    assert!(n.stream_bytes(2) > before, "a long wait did not overflow");
}

#[test]
fn sustained_overload_overflows_only_the_excess() {
    let d = Duration::from_secs(5);
    let mut n = two_tiers(|c| c.scheduling.overflow_delay = d);
    // Only a pipe whose rate is known tells what it cannot drain.
    let rtt = Duration::from_millis(50);
    zmux::__private::test_hooks::sample_scheduler_path(
        &mut n.ends[A],
        PipeId::new(0),
        Some(rtt),
        Some(1_000_000),
    );
    n.run_for(300);
    n.links.get_mut(&0).unwrap().flows[A].takes = false;
    let r0 = zmux::__private::test_hooks::delivery_rate(&n.ends[A], PipeId::new(0)).unwrap();
    // More than the preferred tier drains within D: the excess, and only
    // the excess, goes to the fallback tier (before the wait reaches D).
    let len = 12u64 << 20;
    n.write(len as usize);
    n.run_for(2000);
    let excess = len - (r0 as f64 * d.as_secs_f64()) as u64;
    let got = n.stream_bytes(2);
    let slack = 64 * 1024;
    assert!(
        got + slack >= excess && got <= excess + slack,
        "fallback carried {got}, the excess is {excess} (rate {r0})"
    );
    // The rest waits for the preferred tier.
    assert_eq!(n.stream_bytes(0), 0);
    assert!(
        n.events[A].contains(&CoreEvent::TierSaturation {
            priority: 0,
            saturated: true
        }),
        "no saturation event"
    );
}

#[test]
fn a_standby_takeover_is_announced_and_withdrawn() {
    let mut n = net(|c| c.multipath.resume_timeout = Some(Duration::from_secs(30)));
    let mut opts = PipeOptions::default();
    opts.send_standby = zmux::Change::Set(true);
    opts.receive_standby = zmux::Change::Set(true);
    let standby = n.add_pipe(&opts).unwrap();
    n.run_for(200);
    let req = |n: &Net| {
        n.ends[B]
            .pipe_diagnostics(PipeId::new(standby))
            .unwrap()
            .peer_request
            .unwrap()
    };
    assert!(req(&n).standby);
    n.write(4096);
    n.run_for(50);
    assert_eq!(n.stream_bytes(standby), 0);
    // The only non-standby pipe fails: the standby pipe takes over, and
    // the peer is asked to follow with its configured priority.
    n.fail(0);
    n.write(4096);
    n.run_for(50);
    assert!(n.stream_bytes(standby) >= 4096);
    assert!(!req(&n).standby, "takeover not announced");
    // A new pipe becomes usable: the takeover is withdrawn.
    let fresh = n.add_pipe(&PipeOptions::default()).unwrap();
    n.run_for(200);
    assert!(req(&n).standby, "takeover not withdrawn");
    let before = n.stream_bytes(standby);
    n.write(4096);
    n.run_for(50);
    assert_eq!(n.stream_bytes(standby), before);
    assert!(n.stream_bytes(fresh) >= 4096);
    let seqs: Vec<u64> = n.links[&standby]
        .statuses
        .iter()
        .chain(&n.links[&0].statuses)
        .chain(&n.links[&fresh].statuses)
        .map(|s| s.1)
        .collect();
    // The initial request went in the Hello (sequence 0): the takeover
    // is 1, its withdrawal 2.
    assert!(seqs.contains(&2), "requests {seqs:?}");
}

/// Changing a pending request for a down attachment: it has no outbound direction, so
/// a request changed while JOINING goes on another pipe, and only once the attachment's
/// first record arrived; until then nothing, since the acceptor may not have it yet.
#[test]
fn a_down_attachment_states_its_request_on_another_pipe_after_its_first_record() {
    let mut n = net(|_| {});
    let mut opts = PipeOptions::default();
    opts.direction = zmux::PipeDirection::In;
    opts.receive_priority = zmux::Change::Set(6);
    let down = n.add_pipe_directed(true, false, &opts).unwrap();
    let pipe = PipeId::new(down);
    n.ends[A]
        .update_pipe(
            pipe,
            &zmux::PipeUpdate {
                receive_priority: zmux::Change::Set(3),
                ..Default::default()
            },
        )
        .unwrap();
    let on_any = |n: &Net| -> Vec<(u64, u64, bool, u64)> {
        n.links.values().flat_map(|l| l.statuses.clone()).collect()
    };
    // Once B attached it, B's way on the new pipe is held: nothing arrives on it.
    for _ in 0..200 {
        n.step(1 << 20);
        if n.links[&down].attached() {
            break;
        }
        n.advance(1);
    }
    assert!(n.links[&down].attached());
    n.links.get_mut(&down).unwrap().flows[B].stalled = true;
    n.run_for(100);
    assert!(on_any(&n).is_empty(), "before the first record");
    n.links.get_mut(&down).unwrap().flows[B].stalled = false;
    n.run_for(200);
    assert!(n.links[&down].statuses.is_empty(), "A writes nothing on it");
    assert_eq!(n.links[&0].statuses, [(down, 1, false, 3)], "on pipe 0");
    assert_eq!(
        n.ends[B]
            .pipe_diagnostics(pipe)
            .unwrap()
            .peer_request
            .unwrap()
            .priority,
        3
    );
    // Once it runs, a change goes at once, on another pipe.
    n.ends[A]
        .update_pipe(
            pipe,
            &zmux::PipeUpdate {
                receive_standby: zmux::Change::Set(true),
                ..Default::default()
            },
        )
        .unwrap();
    n.run_for(50);
    assert_eq!(n.links[&0].statuses.last(), Some(&(down, 2, true, 3)));
    assert!(
        n.ends[B]
            .pipe_diagnostics(pipe)
            .unwrap()
            .peer_request
            .unwrap()
            .standby
    );
    // An up attachment has no inbound direction to ask about: no PIPE_STATUS ever.
    let mut opts = PipeOptions::default();
    opts.direction = zmux::PipeDirection::Out;
    let up = n.add_pipe_directed(false, true, &opts).unwrap();
    n.run_for(100);
    let before = on_any(&n).len();
    let _ = n.ends[A].update_pipe(
        PipeId::new(up),
        &zmux::PipeUpdate {
            receive_priority: zmux::Change::Set(4),
            ..Default::default()
        },
    );
    n.run_for(100);
    assert_eq!(on_any(&n).len(), before);
}

/// The bidi counterpart: the first request after JOINING goes on the attachment itself.
#[test]
fn a_bidi_attachment_states_its_request_on_itself() {
    let mut n = net(|_| {});
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    n.ends[A]
        .update_pipe(
            PipeId::new(id),
            &zmux::PipeUpdate {
                receive_priority: zmux::Change::Set(3),
                ..Default::default()
            },
        )
        .unwrap();
    n.run_for(100);
    assert_eq!(n.links[&id].statuses, [(id, 1, false, 3)]);
    assert_eq!(n.links[&0].statuses, [] as [(u64, u64, bool, u64); 0]);
}

#[test]
fn a_fate_group_keeps_the_probation_backoff_across_rejoins() {
    let base = Duration::from_secs(1);
    let probation = |n: &Net, id: u64| {
        let info = n.ends[A].pipe_diagnostics(PipeId::new(id)).unwrap();
        info.probation_until
            .map(|u| u.saturating_duration_since(n.now))
    };
    for (group, factor) in [(0, 1), (7, 2)] {
        let mut n = net(|c| {
            c.scheduling.probation = Some(zmux::Cap::Fixed(base));
            c.multipath.resume_timeout = Some(Duration::from_secs(30));
        });
        let mut opts = PipeOptions::default();
        opts.fate_group = group;
        let first = n.add_pipe(&opts).unwrap();
        n.run_for(100);
        assert!(probation(&n, first).is_some());
        // The path fails during the probation, and a pipe rejoins on it.
        n.fail(first);
        n.run_for(20);
        let again = n.add_pipe(&opts).unwrap();
        n.pump(4);
        let left = probation(&n, again).expect("in probation");
        let want = base * factor;
        assert!(
            left <= want && left + Duration::from_millis(100) >= want,
            "group {group}: probation {left:?}, expected about {want:?}"
        );
    }
}

#[test]
fn large_acknowledgement_snapshots_omit_unchanged_pipes() {
    let mut n = net(|c| c.scheduling.scheduler = Scheduler::Affinity);
    let ids: Vec<u64> = (0..10)
        .map(|_| {
            let id = n.add_pipe(&PipeOptions::default()).unwrap();
            n.run_for(50);
            id
        })
        .collect();
    n.run_for(500);
    // Every inbound pipe of B has a position; then traffic on few pipes.
    for l in n.links.values_mut() {
        l.b_acks.clear();
    }
    for _ in 0..40 {
        n.write(2048);
        n.run_for(20);
    }
    let acks: Vec<usize> = n.links.values().flat_map(|l| l.b_acks.clone()).collect();
    let full = ids.len() + 1;
    assert!(acks.iter().any(|&e| e < full), "never partial: {acks:?}");
    assert!(acks.iter().any(|&e| e >= full), "never complete: {acks:?}");
}

/// BUG (reinjection hold): a new pipe may reinject one chunk until the first
/// `PIPE_ACK`; a stream with nothing but reinjected data was still chosen for
/// it after that chunk, found no new data and reported the session window
/// as the bottleneck (a false `DATA_BLOCKED`, which also masked a later real
/// one).
#[test]
fn a_reinjection_hold_reports_no_false_blocked() {
    let mut n = net(|c| c.multipath.resume_timeout = Some(Duration::from_secs(30)));
    // Bytes in flight on pipe 0 that B never acknowledges.
    n.links.get_mut(&0).unwrap().stall(true);
    n.write(64 * 1024);
    n.run_for(20);
    // A new pipe, ACTIVE and not acknowledged yet, carries the reinjection, one chunk at
    // first.
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    while n.ends[A]
        .pipes()
        .iter()
        .find(|p| p.pipe.get() == id)
        .and_then(|p| p.send.as_ref().map(|s| s.state))
        != Some(zmux::__private::session::OutboundState::Active)
    {
        n.run_for(1);
    }
    n.links.get_mut(&id).unwrap().stall(true);
    n.fail(0);
    n.run_for(100);
    let l = &n.links[&id];
    assert!(
        l.stream_bytes > 0 && l.stream_bytes <= 16 * 1024,
        "{}",
        l.stream_bytes
    );
    assert_eq!(l.a_data_blocked, 0);
}

/// The newest pipe, whatever its state.
struct Newest;

impl zmux::__private::session::Pick for Newest {
    fn pick(
        &self,
        reqs: &[zmux::__private::session::FrameInfo],
        pipes: &[zmux::__private::session::PipeSnapshot],
        out: &mut [zmux::__private::session::PickAnswer],
    ) {
        let newest = pipes
            .iter()
            .enumerate()
            .max_by_key(|(_, p)| p.pipe.get())
            .map(|(i, _)| i);
        for a in out.iter_mut().take(reqs.len()) {
            if let Some(index) = newest {
                *a = zmux::__private::session::PickAnswer::Pipe { index, bytes: 0 };
            }
        }
    }
}

/// Whatever a custom policy answers, a JOINING pipe gets no new data while
/// another pipe is usable.
#[test]
fn a_custom_policy_never_puts_new_data_on_a_joining_pipe() {
    let mut n = net(|c| {
        c.multipath.resume_timeout = Some(Duration::from_secs(30));
        c.scheduling.scheduler = Scheduler::Custom(std::sync::Arc::new(Newest));
    });
    let id = n.add_pipe(&PipeOptions::default()).unwrap();
    // The join never reaches B: the pipe stays JOINING.
    n.links.get_mut(&id).unwrap().stall(true);
    n.write(64 * 1024);
    n.run_for(50);
    assert_eq!(n.stream_bytes(id), 0);
    assert!(n.stream_bytes(0) >= 64 * 1024);
}

/// Holds every direction (`Wait`), and counts its calls.
struct Waits(zmux::__private::atomic::AtomicU64);

impl zmux::__private::session::Pick for Waits {
    fn pick(
        &self,
        reqs: &[zmux::__private::session::FrameInfo],
        _pipes: &[zmux::__private::session::PipeSnapshot],
        out: &mut [zmux::__private::session::PickAnswer],
    ) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        for a in out.iter_mut().take(reqs.len()) {
            *a = zmux::__private::session::PickAnswer::Wait;
        }
    }
}

/// `scheduler_answers` counts the answers that named a pipe and were
/// applied: `Wait` answers are neither answers nor
/// fallbacks.
#[test]
fn wait_answers_are_not_counted() {
    let waits = std::sync::Arc::new(Waits(zmux::__private::atomic::AtomicU64::new(0)));
    let policy = waits.clone();
    let mut n = net(move |c| {
        c.multipath.resume_timeout = Some(Duration::from_secs(30));
        c.scheduling.scheduler = Scheduler::Custom(policy.clone());
    });
    n.add_pipe(&PipeOptions::default()).unwrap();
    n.write(64 * 1024);
    n.run_for(50);
    assert!(
        waits.0.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "asked"
    );
    let st = n.ends[A].diagnostics();
    assert_eq!((st.scheduler_answers, st.scheduler_fallbacks), (0, 0));
}

/// BUG (probation settings): disabling probation while a pipe is in it left
/// the pipe in probation for ever, and a huge probation base overflowed the
/// time arithmetic.
#[test]
fn probation_settings_take_effect_safely() {
    let mut n = net(|c| c.multipath.resume_timeout = Some(Duration::from_secs(30)));
    let mut opts = PipeOptions::default();
    opts.probation = zmux::Change::Set(Some(zmux::Cap::Fixed(Duration::from_secs(10))));
    let id = n.add_pipe(&opts).unwrap();
    n.run_for(200);
    assert!(
        n.ends[A]
            .pipe_stats(PipeId::new(id))
            .unwrap()
            .send
            .as_ref()
            .unwrap()
            .on_probation
    );
    n.ends[A]
        .update_pipe(
            PipeId::new(id),
            &zmux::PipeUpdate {
                probation: zmux::Change::Set(None),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(
        !n.ends[A]
            .pipe_stats(PipeId::new(id))
            .unwrap()
            .send
            .as_ref()
            .unwrap()
            .on_probation
    );
    // A huge base: in probation, without overflow, for as long as it runs.
    let other = n.add_pipe(&PipeOptions::default()).unwrap();
    n.ends[A]
        .update_pipe(
            PipeId::new(other),
            &zmux::PipeUpdate {
                probation: zmux::Change::Set(Some(zmux::Cap::Fixed(Duration::MAX))),
                ..Default::default()
            },
        )
        .unwrap();
    n.run_for(500);
    let info = n.ends[A].pipe_stats(PipeId::new(other)).unwrap();
    assert!(
        n.ends[A]
            .pipe_diagnostics(info.pipe)
            .unwrap()
            .probation_until
            .is_none()
            || info.send.as_ref().unwrap().on_probation
    );
}

/// `pipe_options` reads back every runtime setting as the pipe holds it:
/// the ones added with, and after an update exactly what it set or cleared,
/// the liveness and the quality band included.
#[test]
fn pipe_options_read_back_every_held_setting() {
    use zmux::{Change, Inherit, PipeLiveness, PipeUpdate, QualityBand};
    let mut n = net(|_| {});
    let band = QualityBand::new(Some(Duration::from_millis(5)), Some(1.5));
    let live = PipeLiveness {
        probe_interval: Inherit::Set(Some(Duration::from_secs(3))),
        ..Default::default()
    };
    let opts = PipeOptions::new()
        .with_label("x")
        .with_weight(4)
        .with_liveness(live)
        .with_quality_band(band);
    let id = PipeId::new(n.add_pipe(&opts).unwrap());
    let held = n.ends[A].pipe_options(id).unwrap();
    assert_eq!(held.liveness, Change::Set(live));
    assert_eq!(held.quality_band, Change::Set(band));
    assert_eq!(held.weight, Change::Set(4));
    assert_eq!(held.label.as_deref(), Some("x"));

    // An update sets some and clears others: the read-back is exactly it.
    let band2 = QualityBand::new(Some(Duration::from_millis(9)), None);
    let live2 = PipeLiveness {
        dead_timeout: Inherit::Set(zmux::DeadTimeout::After(Duration::from_secs(20))),
        ..Default::default()
    };
    n.ends[A]
        .update_pipe(
            id,
            &PipeUpdate {
                liveness: Change::Set(live2),
                quality_band: Change::Set(QualityBand::default()),
                weight: Change::Clear,
                send_priority: Change::Set(3),
                ..Default::default()
            },
        )
        .unwrap();
    let held = n.ends[A].pipe_options(id).unwrap();
    assert_eq!(held.liveness, Change::Set(live2));
    assert_eq!(held.quality_band, Change::Set(QualityBand::default()));
    assert_eq!(held.weight, Change::Keep);
    assert_eq!(held.send_priority, Change::Set(3));
    assert_eq!(held.label.as_deref(), Some("x"));

    n.ends[A]
        .update_pipe(
            id,
            &PipeUpdate {
                quality_band: Change::Set(band2),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        n.ends[A].pipe_options(id).unwrap().quality_band,
        Change::Set(band2)
    );
    n.ends[A]
        .update_pipe(
            id,
            &PipeUpdate {
                liveness: Change::Clear,
                quality_band: Change::Clear,
                send_priority: Change::Clear,
                ..Default::default()
            },
        )
        .unwrap();
    let held = n.ends[A].pipe_options(id).unwrap();
    assert_eq!(held.liveness, Change::Keep, "follows the session");
    assert_eq!(held.quality_band, Change::Keep);
    assert_eq!(held.send_priority, Change::Keep);
}

/// A pipe's options read back the values the join fixed as they are, whoever
/// chose them: the adding side reads what it asked for resolved (the record
/// mode and the key group); the side the peer
/// joined reads the direction from its own view, the mode and group of the
/// join, and the defaults elsewhere.
#[test]
fn a_joined_pipe_reads_the_values_the_join_fixed() {
    use zmux::{Change, Inherit, PipeDirection};
    let mut n = net(|_| {});
    let opts = PipeOptions::new().with_label("mine");
    let id = n.add_pipe_directed(false, true, &opts).unwrap();
    n.run_for(1000);
    let id = PipeId::new(id);
    let a = n.ends[A].pipe_options(id).unwrap();
    assert_eq!(a.direction, PipeDirection::Out);
    assert_eq!(a.record_mode, Inherit::Set(zmux::RecordMode::Trusted));
    assert_eq!(a.key_group, Inherit::Set(1));
    assert_eq!(a.label.as_deref(), Some("mine"));
    let b = n.ends[B].pipe_options(id).unwrap();
    assert_eq!(b.direction, PipeDirection::In);
    assert_eq!(b.record_mode, Inherit::Set(zmux::RecordMode::Trusted));
    assert_eq!(b.key_group, Inherit::Set(1));
    assert_eq!(b.label, None);
    assert_eq!(b.weight, Change::Keep);
    assert_eq!(b.send_priority, Change::Keep);
    assert_eq!(b.liveness, Change::Keep);
}

/// The core hands a pipe's options to the slot a handle holds as it retires
/// the pipe, so that the handle reads the last options after the core no
/// longer knows the pipe; a pipe nobody asked a slot for is retired without
/// the options being read.
#[test]
fn a_retired_pipe_hands_its_last_options_to_its_slot() {
    use zmux::{Change, PipeUpdate};
    let mut n = net(|_| {});
    let id = PipeId::new(
        n.add_pipe(&PipeOptions::new().with_label("kept").with_weight(4))
            .unwrap(),
    );
    n.run_for(1000);
    let slot = n.ends[A].pipe_final(id).unwrap();
    assert!(slot.get().is_none(), "empty while the pipe lives");
    n.ends[A]
        .update_pipe(
            id,
            &PipeUpdate {
                send_priority: Change::Set(2),
                ..Default::default()
            },
        )
        .unwrap();
    n.ends[A].remove_pipe(id, true, n.now).unwrap();
    // Simulated time: bounded by the loop, not by the clock.
    for _ in 0..200 {
        if n.ends[A].pipe_options(id).is_none() {
            break;
        }
        n.run_for(100);
    }
    assert!(n.ends[A].pipe_options(id).is_none(), "the pipe retired");
    let fin = slot.get().expect("set as the pipe retired");
    assert!(fin.closed.is_ok(), "a graceful removal ends cleanly");
    let last = &fin.options;
    assert_eq!(last.label.as_deref(), Some("kept"));
    assert_eq!(last.weight, Change::Set(4));
    assert_eq!(last.send_priority, Change::Set(2), "the update applied");
    assert!(n.ends[A].pipe_final(id).is_none());
}

/// A `PIPE_ACK` on a pipe that has carried nothing ack-eliciting for more
/// than max(1 s, `T_suspect`) brings a `PIPE_PING` in the same record
/// also when it is the answer to a `PIPE_PING`
/// on that pipe pair rather than the primary acknowledgement: the peer's
/// return path is probed while it is in use.
#[test]
fn a_ping_answer_on_a_quiet_pipe_carries_a_liveness_ping() {
    let mut n = two_tiers(|c| {
        c.scheduling.liveness.standby_probe = None;
        c.scheduling.redundancy = zmux::Redundancy::Off;
    });
    n.run_for(3000);
    let before = n.links[&2].b_ack_pings.len();
    n.ends[A].revalidate_pipe(PipeId::new(2), n.now).unwrap();
    n.run_for(100);
    let answer = n.links[&2].b_ack_pings.get(before).copied();
    assert_eq!(
        answer,
        Some(true),
        "the answer on the quiet pipe came without a PIPE_PING"
    );
}

/// A quiet session
/// (no traffic frame for the 15 s busy window) probes its less-preferred
/// pipe at the probe interval, not every `standby_probe`; `probe_interval`
/// sets that interval for pipe pairs, and 0 turns those probes off.
#[test]
fn quiet_sessions_probe_at_the_probe_interval() {
    let quiet_minute = |n: &mut Net| {
        // Past the busy window of establishment, then one quiet minute.
        for _ in 0..400 {
            n.pump(2);
            n.advance(50);
        }
        let before = [n.links[&0].a_pings, n.links[&2].a_pings];
        for _ in 0..1200 {
            n.pump(2);
            n.advance(50);
        }
        [
            n.links[&0].a_pings - before[0],
            n.links[&2].a_pings - before[1],
        ]
    };
    let every = |s| Some(zmux::Cap::Fixed(Duration::from_secs(s)));
    // 15 s: about four probes a minute on each pipe, never the sixty of the
    // busy rule on the less-preferred one.
    let mut n = two_tiers(|c| c.scheduling.liveness.probe_interval = every(15));
    for pings in quiet_minute(&mut n) {
        assert!((3..=5).contains(&pings), "{pings} probes");
    }
    let mut n = two_tiers(|c| c.scheduling.liveness.probe_interval = every(60));
    for pings in quiet_minute(&mut n) {
        assert!((1..=2).contains(&pings), "{pings} probes");
    }
    let mut n = two_tiers(|c| c.scheduling.liveness.probe_interval = None);
    assert_eq!(quiet_minute(&mut n), [0, 0]);
    // Traffic resumes: the less-preferred pipe is probed at once.
    let before = n.links[&2].a_pings;
    n.write(100);
    n.pump(2);
    assert_eq!(n.links[&2].a_pings, before + 1);
}

/// A session busy with a message every 10 s keeps the 15 s probe interval
/// of the pipe carrying them, not a `PIPE_PING` after each message, with the
/// default probe jitter.
#[test]
fn intermittent_traffic_does_not_bring_probes_forward() {
    let mut n = two_tiers(|c| {
        c.scheduling.scheduler = Scheduler::Affinity;
        c.scheduling.redundancy = zmux::Redundancy::Off;
        c.scheduling.liveness.standby_probe = None;
        c.scheduling.liveness.probe_interval = Some(zmux::Cap::Fixed(Duration::from_secs(15)));
        c.scheduling.liveness.probe_jitter = 0.25;
    });
    let message = |n: &mut Net| {
        n.write(100);
        for _ in 0..200 {
            n.pump(2);
            n.advance(50);
        }
    };
    // Past the first probe, which the bootstrap pipe draws from the whole
    // interval.
    for _ in 0..3 {
        message(&mut n);
    }
    let before = n.links[&0].a_pings;
    for _ in 0..12 {
        message(&mut n);
    }
    let pings = n.links[&0].a_pings - before;
    assert!(pings <= 2, "{pings} probes in two minutes of messages");
}

/// Config durations take any value: a deadline beyond the clock's range
/// never comes, instead of overflowing `Instant` in the core.
#[test]
fn huge_timer_settings_never_overflow_the_clock() {
    let huge = Duration::MAX;
    let settings: [&dyn Fn(&mut Config); 4] = [
        &|c| {
            c.scheduling.liveness.probe_interval = Some(zmux::Cap::Fixed(huge));
            c.scheduling.liveness.standby_probe = Some(huge);
        },
        &|c| {
            c.scheduling.liveness.probe_interval = Some(zmux::Cap::Fixed(
                huge.checked_sub(Duration::from_secs(1)).unwrap(),
            ));
            c.scheduling.liveness.standby_probe =
                Some(huge.checked_sub(Duration::from_secs(1)).unwrap());
            c.scheduling.liveness.probe_jitter = 0.99;
        },
        &|c| {
            c.timeouts.handshake_timeout = Some(huge);
            c.timeouts.max_idle_timeout = None;
            c.scheduling.liveness.keep_alive_period = Some(huge);
            c.scheduling.overflow_delay = huge;
        },
        &|c| {
            c.scheduling.liveness.suspect_floor = huge;
            c.scheduling.liveness.dead_timeout = zmux::DeadTimeout::After(huge);
            c.scheduling.probation = Some(zmux::Cap::Fixed(huge));
        },
    ];
    for edit in settings {
        let mut n = two_tiers(edit);
        n.write(64 * 1024);
        n.run_for(500);
        // Quiet, then busy again.
        for _ in 0..400 {
            n.pump(2);
            n.advance(50);
        }
        n.write(100);
        n.run_for(500);
        n.fail(2);
        n.run_for(500);
    }
}
