//! Choices of the spreading policies between two pipes whose estimates a
//! test sets (5 and 6): two cores joined by
//! in-memory pipes, then the estimates of A's outbound pipes replaced.

use std::time::{Duration, Instant};

use crate::proto::frame::{Dir, Priority};
use crate::proto::listener::{Classified, ListenerConfig, ListenerCore};
use crate::proto::record::Framing;
use crate::proto::seal::RecordMode;
use crate::proto::seal::join::JoinHello;
use crate::proto::session::pipes::{Estimator, INITIAL_RTT, OutPipe};
use crate::proto::session::{
    ClaimedHello, Config, ConfirmedJoin, JoinStep, OpenedHello, PeerCarrier, PipeAuth, PipeId,
    PipeOptions, Role, Scheduler, SessionCore, StreamKey, TransmitBuf,
};
use crate::util::f64_of;

mod relative_stall;

const BS: Framing = Framing::ByteStream;
const MS: Duration = Duration::from_millis(1);
/// 100 Mbit/s.
pub(in crate::proto::session) const FAST: u64 = 12_500_000;

#[test]
fn eta_at_the_carrier_queue_limit_stays_large() {
    let eta = super::Eta {
        queued: u64::MAX,
        rate: 1,
        estimate: 1,
        owd: 0.0,
    };
    assert_eq!(
        eta.of(128).total_cmp(&f64_of(u64::MAX)),
        std::cmp::Ordering::Equal,
    );
}

fn config(policy: Scheduler) -> Config {
    let mut c = Config {
        session_policy: crate::SessionPolicy::with_steady_attachments(4),
        pipe_auth: PipeAuth::psk(*b"0123456789abcdef0123456789abcdef").with_end_to_end(),
        scheduler: policy,
        max_idle_timeout: Some(Duration::from_secs(600)),
        probation: None,
        ..Config::default()
    };
    c.liveness.probe_jitter = 0.0;
    c
}

/// Runs a pipe handshake on in-memory bytes: Hello through B's listener, Reply,
/// Confirm. Records on it start after that.
fn join(a: &mut SessionCore, b: &mut SessionCore, l: &mut ListenerCore, id: PipeId, now: Instant) {
    a.join_prepare(id, now).unwrap().expect("not deferred");
    let plan = crate::shaping::UnitPlan::default();
    let hello = a.join_hello(id, (BS, 0), &plan, now).unwrap();
    let c = l.open(None, BS, now);
    let Classified::Join { hello, .. } = l.data(c, &hello, now) else {
        panic!("not a Hello");
    };
    let parsed = JoinHello::parse(BS, &hello).unwrap();
    let OpenedHello::Verified(mut peer) = b.open_hello(&parsed, &[], now) else {
        panic!("Hello not verified");
    };
    let carrier = PeerCarrier {
        setup: None,
        sources: crate::CarrierHalfSources::default(),
        inbound: Some(BS),
        outbound: Some(BS),
        looped: false,
        overhead: 0,
        received: 0,
    };
    let ClaimedHello::Accept { reply, .. } = b.claim_hello(&mut peer, &carrier, &plan, now) else {
        panic!("Hello not accepted");
    };
    let JoinStep::Verified { .. } = a.verify_reply(id, &reply, now) else {
        panic!("Reply not verified");
    };
    let confirm = a.join_finish(id, &plan, now).unwrap().confirm;
    assert!(peer.read_confirm(&confirm).unwrap().is_some());
    let confirmed = b.confirm_join(*peer, &carrier, now);
    assert!(matches!(confirmed, ConfirmedJoin::Attached { pipe, .. } if pipe == id));
    l.done(c);
}

/// Moves every byte both ways until nothing is left.
fn pump(a: &mut SessionCore, b: &mut SessionCore, ids: &[u64], now: Instant) {
    let mut out = TransmitBuf::default();
    for _ in 0..64 {
        let mut moved = false;
        for &id in ids {
            while a.wants_write(PipeId(id)) {
                a.poll_transmit(PipeId(id), now, &mut out);
                let mut v = Vec::new();
                out.copy_to_vec(&mut v);
                if v.is_empty() {
                    break;
                }
                a.pipe_written(PipeId(id), v.len() as u64, now);
                moved = true;
                b.receive(PipeId(id), &v, now);
            }
            while b.wants_write(PipeId(id)) {
                b.poll_transmit(PipeId(id), now, &mut out);
                let mut v = Vec::new();
                out.copy_to_vec(&mut v);
                if v.is_empty() {
                    break;
                }
                b.pipe_written(PipeId(id), v.len() as u64, now);
                moved = true;
                a.receive(PipeId(id), &v, now);
            }
        }
        while a.poll_event().is_some() {}
        while b.poll_event().is_some() {}
        if !moved {
            break;
        }
    }
}

/// A multipath session with pipes 0 and 2 usable; pipe 0 has measured
/// 100 Mbit/s, pipe 2 (`second`) only what `second` says, both 10 ms
/// round trips; and a stream of A with `ready` bytes written.
pub(in crate::proto::session) fn two_pipes(
    policy: Scheduler,
    second: Option<u64>,
    ready: usize,
) -> (SessionCore, StreamKey) {
    let mut now = Instant::now();
    let mut a = SessionCore::new(config(policy.clone()), Role::Client, None, now).unwrap();
    let mut b_cfg = config(policy);
    b_cfg.locator = b"server".to_vec();
    let mut b = SessionCore::new(b_cfg, Role::Server, None, now).unwrap();
    let mut l = ListenerCore::new(ListenerConfig::default());
    a.attach_pipe(PipeId(0), BS, now);
    b.attach_pipe(PipeId(0), BS, now);
    pump(&mut a, &mut b, &[0], now);
    let id = a
        .add_pipe(
            Some(BS),
            Some(BS),
            &PipeOptions::default(),
            RecordMode::Trusted,
            None,
            now,
        )
        .unwrap();
    assert_eq!(id, PipeId(2));
    join(&mut a, &mut b, &mut l, id, now);
    for _ in 0..20 {
        pump(&mut a, &mut b, &[0, 2], now);
        now += 5 * MS;
        a.handle_timeout(now);
        b.handle_timeout(now);
    }
    for i in 0..a.atts.len() {
        let att = a.atts.at_mut(i);
        let id = att.id();
        let est = att.out_mut().unwrap().est_mut();
        *est = Estimator::new(INITIAL_RTT, now);
        est.rtt_sample(10 * MS, Duration::ZERO, false, now);
        match (id, second) {
            (0, _) => est.rate_sample(FAST, false, now),
            (_, Some(rate)) => est.rate_sample(rate, false, now),
            (_, None) => {}
        }
    }
    a.views_changed();
    let k = a.open(Dir::Bidi).unwrap();
    assert_eq!(a.write(k, &vec![7; ready]).unwrap(), ready);
    (a, k)
}

/// Whether the next chunk of `k` goes on pipe `id` at a write
/// opportunity there.
fn takes(a: &SessionCore, id: u64, k: StreamKey) -> bool {
    let d = a.decision(id, a.gate());
    a.stream_on_pipe(&d, k)
}

#[test]
fn a_joined_pipe_is_placed_as_fast_as_its_tier_for_four_round_trips() {
    // Pipe 2 has no bottleneck sample, its rate the initial 1 MB/s, and
    // the same one-way delay as pipe 0: without the placement rate BLEST
    // refuses it the bulk stream (the reorder budget is one chunk).
    let (mut a, k) = two_pipes(Scheduler::SpreadEta, None, 1 << 20);
    assert!(takes(&a, 0, k));
    assert!(takes(&a, 2, k));
    let i = a.att_index(2).unwrap();
    let round = a.atts.at(i).out().unwrap().est().round;
    assert_eq!(
        a.atts.at(i).out().unwrap().est().placed_from.get(),
        Some(round)
    );
    std::sync::Arc::make_mut(&mut a.config)
        .hooks
        .no_placement_rate = true;
    assert!(!takes(&a, 2, k));
    std::sync::Arc::make_mut(&mut a.config)
        .hooks
        .no_placement_rate = false;
    // Three of its round trips later it still counts as fast, after the
    // fourth no longer.
    a.atts.at_mut(i).out_mut().unwrap().est_mut().round += 3;
    assert!(takes(&a, 2, k));
    a.atts.at_mut(i).out_mut().unwrap().est_mut().round += 1;
    assert!(!takes(&a, 2, k));

    // Its first bottleneck sample ends it at once.
    let (mut a, k) = two_pipes(Scheduler::SpreadEta, None, 1 << 20);
    let now = a.now;
    let i = a.att_index(2).unwrap();
    a.atts
        .at_mut(i)
        .out_mut()
        .unwrap()
        .est_mut()
        .rate_sample(1_000_000, false, now);
    assert!(!takes(&a, 2, k));

    // So does a penalty.
    let (mut a, k) = two_pipes(Scheduler::SpreadEta, None, 1 << 20);
    a.atts.at_mut(i).out_mut().unwrap().est_mut().penalize();
    assert!(!takes(&a, 2, k));

    // In probation the pipe is not usable: its round trips do not count
    // yet.
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, None, 1 << 20);
    a.atts
        .at_mut(i)
        .out_mut()
        .unwrap()
        .start_probation(0, true, false, now);
    a.views_changed();
    let (att, o) = (a.atts.at(i), a.atts.at(i).out().unwrap());
    assert_eq!(a.placement_rate(att, o), 1_000_000);
    assert_eq!(o.est().placed_from.get(), None);
}

#[test]
fn rate_weights_use_the_placement_rate() {
    let (a, k) = two_pipes(Scheduler::SpreadRateWeighted, None, 1 << 20);
    let gate = a.gate().unwrap();
    let w: Vec<(u64, f64)> = a.rr_weights(k, &gate, 0).collect();
    assert_eq!(w, [(0, f64_of(FAST)), (2, f64_of(FAST))]);
}

#[test]
fn an_eta_tie_goes_to_the_pipe_with_the_write_opportunity() {
    // Equal pipes and a small write: pipe 0, the first of the tie, is f,
    // and pipe 2 sends the bytes itself rather than leave them for pipe
    // 0's next opportunity.
    let (a, k) = two_pipes(Scheduler::SpreadEta, Some(FAST), 512);
    assert!(takes(&a, 2, k));
    assert!(takes(&a, 0, k));
}

/// Gives pipe 2 of [`two_pipes`] a measured `rate` and a round trip of
/// `rtt`.
fn slow_second(a: &mut SessionCore, rate: u64, rtt: Duration) {
    let now = a.now;
    let i = a.att_index(2).unwrap();
    let est = a.atts.at_mut(i).out_mut().unwrap().est_mut();
    *est = Estimator::new(INITIAL_RTT, now);
    est.rtt_sample(rtt, Duration::ZERO, false, now);
    est.rate_sample(rate, false, now);
    a.views_changed();
}

/// Opens `n` more streams of A with `ready` bytes written each.
fn more_streams(a: &mut SessionCore, n: usize, ready: usize) -> Vec<StreamKey> {
    (0..n)
        .map(|_| {
            let k = a.open(Dir::Bidi).unwrap();
            assert_eq!(a.write(k, &vec![7; ready]).unwrap(), ready);
            k
        })
        .collect()
}

fn hooks(a: &mut SessionCore) -> &mut crate::proto::session::config::TestHooks {
    &mut std::sync::Arc::make_mut(&mut a.config).hooks
}

/// ECF's backlog for an incremental direction is what the round robin of
/// its level serves before its last ready byte: a
/// short stream beside long ones of its level waits for its share of them,
/// not for all of them, and stays off a slower pipe that a long one takes.
#[test]
fn ecf_counts_the_round_robins_share_of_the_level() {
    let setup = || {
        let (mut a, short) = two_pipes(Scheduler::SpreadEta, Some(FAST), 20_000);
        slow_second(&mut a, FAST / 4, 40 * MS);
        let long = more_streams(&mut a, 4, 200_000);
        (a, short, long)
    };
    let (mut a, short, long) = setup();
    assert!(!takes(&a, 2, short));
    assert!(takes(&a, 2, long[0]));
    assert!(takes(&a, 0, short));
    // The whole level (`no_ecf_share`).
    hooks(&mut a).no_ecf_share = true;
    assert!(takes(&a, 2, short));
    assert!(takes(&a, 2, long[0]));
    // Non-incremental directions of the level are served before the round
    // robin's turns and count in full (N_u); the short stream is then the
    // only sharer of f, so it gets credit for all of F.
    let (mut a, short, long) = setup();
    for k in long {
        a.set_priority(k, Priority::new(3, false).unwrap()).unwrap();
    }
    let s = a.streams.send_mut(short).unwrap();
    s.max_data = s.offset + (1 << 20);
    assert!(takes(&a, 2, short));
    // A non-incremental direction, served first come, takes the whole
    // level too (with credit for all of F, since it does not share f).
    let (mut a, short, _) = setup();
    a.set_priority(short, Priority::new(3, false).unwrap())
        .unwrap();
    let s = a.streams.send_mut(short).unwrap();
    s.max_data = s.offset + (1 << 20);
    assert!(takes(&a, 2, short));
    hooks(&mut a).no_ecf_share = true;
    assert!(takes(&a, 2, short));
}

/// BLEST's stream term takes F / n, the direction's share of the fast pipe
/// among the incremental directions of its level with data ready; the session's
/// credit and the reorder budget take all of F.
#[test]
fn blest_checks_the_streams_share_of_f_against_its_credit() {
    // F is about 440 KB: more than one stream's 256 KiB of credit, less
    // than a fifth of it times five.
    let (mut a, k) = two_pipes(Scheduler::SpreadEta, Some(FAST), 200_000);
    slow_second(&mut a, FAST / 4, 40 * MS);
    assert!(!takes(&a, 2, k));
    more_streams(&mut a, 4, 200_000);
    assert!(takes(&a, 2, k));
    // All of F against the stream's credit (`no_blest_share`).
    hooks(&mut a).no_blest_share = true;
    assert!(!takes(&a, 2, k));
    hooks(&mut a).no_blest_share = false;
    // A non-incremental direction does not share f: n = 1.
    a.set_priority(k, Priority::new(3, false).unwrap()).unwrap();
    assert!(!takes(&a, 2, k));
}

#[test]
fn bytes_wait_only_for_the_one_pipe_neither_suspect_nor_penalized() {
    // With two pipes that may carry the ready data neither is waited
    // for; a penalized pipe neither counts as a carrier nor is waited
    // for itself.
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 1 << 20);
    assert!(!a.bytes_wait_for(0) && !a.bytes_wait_for(2));
    let mut out = TransmitBuf::default();
    let now = a.now;
    a.poll_transmit(PipeId(2), now, &mut out);
    assert!(!out.is_empty(), "pipe 2 took stream data");
    let i = a.att_index(2).unwrap();
    assert!(a.atts.at_mut(i).out_mut().unwrap().penalize().is_some());
    assert!(a.bytes_wait_for(0), "the only pipe that may carry the data");
    assert!(!a.bytes_wait_for(2), "a penalized pipe is not waited for");
}

#[test]
fn bytes_the_limiter_holds_back_do_not_wait_for_the_carrier() {
    // The same setup as above, with the only pipe that may carry the data
    // held by its rate limiter: nothing waits for its carrier.
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 1 << 20);
    let mut out = TransmitBuf::default();
    let now = a.now;
    a.poll_transmit(PipeId(2), now, &mut out);
    let i = a.att_index(2).unwrap();
    assert!(a.atts.at_mut(i).out_mut().unwrap().penalize().is_some());
    assert!(a.bytes_wait_for(0));
    let o = a.out_mut(0).unwrap();
    o.set_paced(true, now);
    o.limiter_parts().unwrap().0.hold();
    assert!(a.out_ref(0).unwrap().limiter_held());
    assert!(!a.bytes_wait_for(0), "held by the limiter");
}

/// `T_suspect` includes `queue_p` on a carrier that reports no unsent count:
/// the oldest ack-eliciting batch went out behind a batch whose write call
/// on another lane had not returned.
#[test]
fn t_suspect_includes_the_write_calls_in_progress_ahead() {
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(100_000), 0);
    let now = Instant::now();
    let mad = a.mp().peer_mad();
    let o = a.out_mut(2).unwrap();
    assert!(o.oldest_eliciting_batch().is_none());
    assert_eq!(o.request_lane(), 1);
    assert!(o.lane_attached(1, BS));
    o.lanes_mut().unwrap().wrote_first(1, 23);
    o.batch_sent(0, 50_000, 1, None);
    o.mp_batch_sent(0, false, None, now);
    o.batch_sent(1, 1000, 1, Some(1000));
    o.mp_batch_sent(1, true, None, now);
    let o = a.out_ref(2).unwrap();
    assert_eq!(o.oldest_eliciting_batch().unwrap().unsent_ahead, 50_000);
    let queue =
        Duration::from_secs_f64(50_000.0 / f64_of(o.est().rate)).min(Duration::from_secs(1));
    assert!(queue >= 100 * MS, "{queue:?}");
    let pto = o.est().pto(mad);
    let floor = o.detection().0;
    let t_suspect = a.absolute_stall_limit(o);
    assert_eq!(t_suspect, floor.max((pto + queue) * 2));
    assert!(t_suspect > floor.max(pto * 2));
}

/// `spread-round-robin` shares bytes by chunks of `spread_chunk`, not by
/// write calls: a pipe whose writes stream credit cuts short keeps the turn
/// until its chunk is full, instead of giving it up after a few bytes while
/// the other pipe fills whole chunks.
#[test]
fn round_robin_turns_are_whole_chunks_however_short_the_writes() {
    let (mut a, k) = two_pipes(Scheduler::SpreadRoundRobin, Some(FAST), 1 << 20);
    let chunk = a.config.spread_chunk as u64;
    let mut out = TransmitBuf::default();
    let mut sent = [0u64; 2];
    // Credit comes as a chunk while pipe 0 has a write opportunity, then a
    // bit while pipe 2 has one: per write call, pipe 2 would get a bit
    // for each chunk of pipe 0.
    let s = a.streams.send_mut(k).unwrap();
    s.max_data = s.offset;
    for (i, (id, grant)) in [(0u64, chunk), (2, 1024)].repeat(5).into_iter().enumerate() {
        let s = a.streams.send_mut(k).unwrap();
        s.max_data += grant;
        a.schedule(k);
        let before = a.streams.send(k).unwrap().offset;
        let now = a.now;
        a.poll_transmit(PipeId(id), now, &mut out);
        let n = out.len() as u64;
        if n > 0 {
            a.pipe_written(PipeId(id), n, now);
        }
        out.clear();
        sent[i % 2] += a.streams.send(k).unwrap().offset - before;
        // The two pipes never differ by more than the chunk in turn: a
        // write past the chunk boundary would be lost to the pipe's share.
        assert!(
            sent[0].abs_diff(sent[1]) <= chunk,
            "round {i}: pipes drift apart by more than a chunk: {sent:?}"
        );
    }
    let total = sent[0] + sent[1];
    assert!(total > 4 * chunk, "credit-bound run: {sent:?}");
    for s in sent {
        assert!(s * 5 >= total * 2, "round-robin shares by bytes: {sent:?}");
    }
}

/// The current value of a pipe that is eligible but not writable is neither
/// increased nor reset: a pipe the limiter holds
/// back keeps the claim it had, and a pipe that is full never builds up one
/// it would redeem in a burst later.
#[test]
fn round_robin_keeps_the_current_value_of_a_pipe_that_is_not_writable() {
    let (mut a, k) = two_pipes(Scheduler::SpreadRoundRobin, Some(FAST), 1 << 20);
    let chunk = a.config.spread_chunk as u64;
    let mut out = TransmitBuf::default();
    let now = a.now;
    let s = a.streams.send_mut(k).unwrap();
    s.max_data = s.offset;
    // One chunk of credit at a time, so each write is one chunk.
    let mut write = |a: &mut SessionCore, id: u64| {
        a.streams.send_mut(k).unwrap().max_data += chunk;
        a.schedule(k);
        a.poll_transmit(PipeId(id), now, &mut out);
        let n = out.len() as u64;
        assert!(n > 0, "pipe {id} took a chunk");
        a.pipe_written(PipeId(id), n, now);
        out.clear();
    };
    write(&mut a, 0);
    let before = a.out_ref(0).unwrap().rr_current();
    assert!(
        before < 0.0,
        "the pipe that took the chunk paid for it: {before}"
    );
    let o = a.out_mut(0).unwrap();
    o.set_paced(true, now);
    o.limiter_parts().unwrap().0.hold();
    assert!(a.out_ref(0).unwrap().limiter_held());
    for _ in 0..4 {
        write(&mut a, 2);
    }
    assert!(
        (a.out_ref(0).unwrap().rr_current() - before).abs() < f64::EPSILON,
        "a held pipe keeps its value, neither reset nor increased"
    );
}

/// The scope of the carrier queue limiter: a pipe whose carrier has a
/// low-water mark is never paced and never bound by the core, whether or
/// not it also reports its unsent bytes, in a multipath session and on the
/// single pipe with pipe acknowledgement.
#[test]
fn a_low_water_carrier_is_never_paced() {
    for multipath in [true, false] {
        for unsent in [None, Some(1000), Some(u64::MAX >> 4)] {
            let (mut a, now) = if multipath {
                let (a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
                let now = a.now;
                (a, now)
            } else {
                let now = Instant::now();
                let mut a = SessionCore::new(Config::default(), Role::Client, None, now).unwrap();
                let mut b = SessionCore::new(Config::default(), Role::Server, None, now).unwrap();
                a.attach_pipe(PipeId(0), BS, now);
                b.attach_pipe(PipeId(0), BS, now);
                pump(&mut a, &mut b, &[0], now);
                assert!(a.pipe_ack.is_some(), "pipe acknowledgement in use");
                (a, now)
            };
            let at = format!("multipath {multipath}, unsent {unsent:?}");
            assert!(a.acknowledged(), "{at}");
            assert!(
                a.out_ref(0).is_some_and(|o| a.paced(o)),
                "{at}: starts paced"
            );
            a.set_pipe_low_water(PipeId(0), true);
            if let Some(n) = unsent {
                a.set_pipe_unsent(PipeId(0), n, now);
            }
            let o = a.out_ref(0).unwrap();
            assert!(!a.paced(o), "{at}: paced");
            assert!(!o.limiter_held(), "{at}: held");
            assert_eq!(a.pacing_room(0, now), None, "{at}: pacing room");
            assert_eq!(a.backlog_room(0, now), None, "{at}: backlog room");
            let o = a.out_ref(0).unwrap();
            assert!(o.limiter().is_none() && !o.limiter_held(), "{at}: limiter");
        }
    }
}

/// The carrier capability contract: a low-water mark lets the carrier bound
/// its own unsent bytes; a carrier that only reports them is bounded by the
/// core as the mark would bound it. Neither is paced by the limiter.
#[test]
fn backlog_bound_carriers_are_held_at_the_mark() {
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
    let now = a.now;
    let paced = |a: &SessionCore, id: u64| a.out_ref(id).is_some_and(|o| a.paced(o));
    let held = |a: &SessionCore, id: u64| a.out_ref(id).is_some_and(OutPipe::limiter_held);
    assert!(
        paced(&a, 0) && paced(&a, 2),
        "acknowledged pipes start paced"
    );
    a.set_pipe_low_water(PipeId(0), true);
    assert!(!paced(&a, 0), "a low-water mark left the pipe paced");
    assert_eq!(
        a.backlog_room(0, now),
        None,
        "a low-water carrier bounds itself"
    );

    a.set_pipe_unsent(PipeId(2), 1000, now);
    assert!(!paced(&a, 2), "a backlog-bound carrier is paced");
    let mark = a.notsent_lowat(PipeId(2));
    let queued = a.out_ref(2).unwrap().queued();
    assert_eq!(a.backlog_room(2, now), Some(mark - queued));
    a.set_pipe_unsent(PipeId(2), mark + 1, now);
    assert_eq!(a.backlog_room(2, now), Some(0));
    assert!(held(&a, 2), "a full carrier is not held");
    let at = a.pacing_deadline().expect("a re-check");
    assert!(
        at >= now + MS && at <= now + 20 * MS,
        "re-check {:?} after",
        at - now
    );
    // A lower count lifts the bound before the re-check.
    a.set_pipe_unsent(PipeId(2), 0, now);
    assert!(!held(&a, 2), "a drained carrier stays held");
}

/// The replacement room is the free steady slots plus the steady slots the
/// drained local attachments return, within the unretired cap: a member the
/// peer joined returns none.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[test]
fn replacement_room_counts_the_steady_slots_the_drained_members_return() {
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, None, 0);
    let now = a.now;
    // One steady slot, which the live local joins fill; two more may
    // coexist beyond it.
    let limits = &mut std::sync::Arc::make_mut(&mut a.config)
        .session_policy
        .limits;
    limits.steady_attachments = 1;
    limits.join_headroom = 2;
    let own = a.member_for_pipe(PipeId(2)).unwrap();
    assert!(a.att(2).unwrap().joiner_local());
    assert_eq!(
        a.replacement_join_room(now, &[], 0),
        0,
        "no free steady slot"
    );
    assert_eq!(a.replacement_join_room(now, &[own], 0), 1);
    // Unknown members return nothing.
    assert_eq!(
        a.replacement_join_room(now, &[crate::MemberId(1 << 40)], 0),
        0
    );
    // What a batch in progress holds is not available.
    assert_eq!(a.replacement_join_room(now, &[own], 1), 0);
    // A drained member that the peer joined returns no steady slot.
    let theirs = a.member_for_pipe(PipeId(0)).unwrap();
    let returned = usize::from(a.att(0).unwrap().joiner_local());
    assert_eq!(a.replacement_join_room(now, &[theirs], 0), returned);
    // Without headroom the cap leaves nothing beyond the steady target.
    std::sync::Arc::make_mut(&mut a.config)
        .session_policy
        .limits
        .join_headroom = 0;
    assert_eq!(a.replacement_join_room(now, &[own], 0), 0);
}

/// A drained member's failed local attachment already left the steady
/// count, so retiring it returns no further slot.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[test]
fn replacement_room_skips_failed_drained_attachments() {
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, None, 0);
    let now = a.now;
    let limits = &mut std::sync::Arc::make_mut(&mut a.config)
        .session_policy
        .limits;
    limits.steady_attachments = 2;
    limits.join_headroom = 2;
    assert!(a.att(0).unwrap().joiner_local() && a.att(2).unwrap().joiner_local());
    let failed = a.member_for_pipe(PipeId(2)).unwrap();
    assert!(a.att_mut(2).unwrap().fail());
    assert_eq!(
        a.replacement_join_room(now, &[failed], 0),
        1,
        "a failed attachment returns no steady slot"
    );
}
