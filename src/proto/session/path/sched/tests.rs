//! Choices of the spreading policies between two pipes whose estimates a
//! test sets (5 and 6): two cores joined by
//! in-memory pipes, then the estimates of A's outbound pipes replaced.

use std::time::{Duration, Instant};

use crate::proto::frame::{Dir, Priority};
use crate::proto::listener::{Classified, ListenerConfig, ListenerCore};
use crate::proto::record::Framing;
use crate::proto::seal::RecordMode;
use crate::proto::seal::join::JoinHello;
use crate::proto::session::pipes::{Estimator, INITIAL_RTT, OutPipe, SentFrame};
use crate::proto::session::{
    ClaimedHello, Config, ConfirmedJoin, JoinStep, OpenedHello, PeerCarrier, PipeAuth,
    PipeHealthReason, PipeId, PipeOptions, PipeWrite, Role, Scheduler, SessionCore, StreamKey,
    TransmitBuf,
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
        excess_delay: 0.0,
    };
    assert_eq!(
        eta.of(128).total_cmp(&f64_of(u64::MAX)),
        std::cmp::Ordering::Equal,
    );
}

pub(in crate::proto::session) fn config(policy: Scheduler) -> Config {
    let mut c = Config {
        multipath: crate::MultipathConfig {
            steady_attachments: 4,
            pipe_auth: PipeAuth {
                psk: Some(crate::JoinSecret::new(*b"0123456789abcdef0123456789abcdef")),
                end_to_end: true,
                ..Default::default()
            },
            ..Default::default()
        },
        scheduling: crate::SchedulingConfig {
            scheduler: policy,
            probation: None,
            ..Default::default()
        },
        timeouts: crate::TimeoutsConfig {
            max_idle_timeout: Some(Duration::from_secs(600)),
            ..Default::default()
        },
        ..Config::default()
    };
    c.scheduling.liveness.probe_jitter = 0.0;
    c
}

/// Runs a pipe handshake on in-memory bytes: Hello through B's listener, Reply,
/// Confirm. Records on it start after that.
pub(in crate::proto::session) fn join(
    a: &mut SessionCore,
    b: &mut SessionCore,
    l: &mut ListenerCore,
    id: PipeId,
    now: Instant,
) {
    a.join_prepare(id, now).unwrap().expect("not deferred");
    let plan = crate::shaping::UnitPlan::default();
    let hello = a.join_hello(id, (BS, 0), &plan, now).unwrap();
    let c = l.open(None, BS);
    let Classified::Join { hello, .. } = l.data(c, &hello, now) else {
        panic!("not a Hello");
    };
    let parsed = JoinHello::parse(BS, &hello).unwrap();
    let OpenedHello::Verified(mut peer) = b.open_hello(&parsed, &[], now) else {
        panic!("Hello not verified");
    };
    let carrier = PeerCarrier {
        setup: None,
        sources: crate::adapter::CarrierHalfSources::default(),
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
    let confirmed = b.confirm_join(
        *peer,
        &carrier,
        &crate::proto::session::CarrierPayment::default(),
        now,
    );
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
    setup_paths(policy, second, ready, false).0
}

fn setup_paths(
    policy: Scheduler,
    second: Option<u64>,
    ready: usize,
    third: bool,
) -> ((SessionCore, StreamKey), SessionCore) {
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
    if third {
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
        assert_eq!(id, PipeId(4));
        join(&mut a, &mut b, &mut l, id, now);
    }
    for _ in 0..20 {
        pump(
            &mut a,
            &mut b,
            if third { &[0, 2, 4] } else { &[0, 2] },
            now,
        );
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
    ((a, k), b)
}

/// Whether the next chunk of `k` goes on pipe `id` at a write
/// opportunity there.
fn takes(a: &SessionCore, id: u64, k: StreamKey) -> bool {
    let d = a.decision(id, Some(0), a.gate());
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
        a.atts.at(i).out().unwrap().est().placed_until.get(),
        std::num::NonZeroU64::new(round + 4)
    );
    std::sync::Arc::make_mut(&mut a.config)
        .test_hooks
        .no_placement_rate = true;
    assert!(!takes(&a, 2, k));
    std::sync::Arc::make_mut(&mut a.config)
        .test_hooks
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
    assert_eq!(o.est().placed_until.get(), None);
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
    &mut std::sync::Arc::make_mut(&mut a.config).test_hooks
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
/// credit takes all of F.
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

/// The stall limits count the time the pipe's own bytes take: those the next
/// acknowledgement waits for, and those of a write call in progress.
#[test]
fn stall_limits_include_the_time_the_bytes_take() {
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(100_000), 0);
    let now = a.now + 1000 * MS;
    a.tick(now);
    let mad = a.mp().peer_mad();
    let o = a.out_mut(2).unwrap();
    o.est_mut().srtt = 20 * MS;
    o.est_mut().rttvar = MS;
    o.show_pace(16_000, 250 * MS);
    let (pto, floor) = (o.est().pto(mad), o.detection().0);
    assert_eq!(a.absolute_stall_limit(a.out_ref(2).unwrap()), floor);
    let o = a.out_mut(2).unwrap();
    o.batch_sent(0, 32_000, 1, Some(32_000), 0);
    o.mp_batch_sent(0, true, None, now);
    let o = a.out_ref(2).unwrap();
    assert_eq!(a.absolute_stall_limit(o), (pto + 500 * MS) * 2);
    assert_eq!(o.proven_cost(mad), pto + 500 * MS);
    let suspect = |a: &SessionCore| {
        let (due, reason) = a
            .suspect_deadline(2, a.out_ref(2).unwrap(), true, now)
            .unwrap();
        (due - now, reason)
    };
    assert_eq!(
        suspect(&a),
        ((pto + 500 * MS) * 2, PipeHealthReason::AckStall)
    );
    // Many more bytes than shown may still take as long as before the first
    // sample, which ranks no pipe.
    let o = a.out_mut(2).unwrap();
    o.show_pace(8000, MS);
    let initial = crate::proto::session::estimator::initial_pto(mad);
    assert_eq!(o.stall_cost(mad), initial);
    assert_eq!(o.proven_cost(mad), pto + 4 * MS);
    // A write call in progress has the time its bytes take.
    o.show_pace(16_000, 250 * MS);
    let ack = o.eliciting_end();
    a.process_ack(2, 0, ack, Duration::ZERO, None, now);
    a.out_mut(2).unwrap().show_pace(16_000, 250 * MS);
    let pto = a.out_ref(2).unwrap().est().pto(mad);
    a.pipe_write(PipeId(2), PipeWrite::started(now, 32_000), now);
    assert_eq!(
        suspect(&a),
        ((pto + 500 * MS) * 2, PipeHealthReason::WriteStall)
    );
}

/// Arriving data postpones the failure of a suspect pipe, never its
/// suspicion, and not beyond the limit of the last pipe.
#[test]
fn arriving_data_postpones_a_failure() {
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(100_000), 0);
    let now = a.now + 1000 * MS;
    a.tick(now);
    let o = a.out_mut(2).unwrap();
    o.batch_sent(0, 1000, 1, Some(1000), 0);
    o.mp_batch_sent(0, true, None, now);
    let suspected = |a: &SessionCore| a.suspect_deadline(2, a.out_ref(2).unwrap(), true, now);
    let before = suspected(&a);
    a.out_mut(2).unwrap().data_arrived(now + 1000 * MS);
    assert_eq!(suspected(&a), before);
    assert!(a.out_mut(2).unwrap().suspect(now));
    let after = |a: &mut SessionCore, data: Duration| {
        a.out_mut(2).unwrap().data_arrived(now + data);
        a.failure_due(2, a.out_ref(2).unwrap(), true).unwrap() - now
    };
    let fail = after(&mut a, Duration::ZERO);
    let most = after(&mut a, Duration::from_secs(3600));
    assert!(most > fail + 1000 * MS);
    assert_eq!(after(&mut a, 1000 * MS), fail + 1000 * MS);
    // The last pipe has no further bound.
    assert!(a.out_mut(0).unwrap().suspect(now));
    assert_eq!(after(&mut a, 1000 * MS), most + 1000 * MS);
}

/// `spread-round-robin` shares bytes by chunks of `spread_chunk`, not by
/// write calls: a pipe whose writes stream credit cuts short keeps the turn
/// until its chunk is full, instead of giving it up after a few bytes while
/// the other pipe fills whole chunks.
#[test]
fn round_robin_turns_are_whole_chunks_however_short_the_writes() {
    let (mut a, k) = two_pipes(Scheduler::SpreadRoundRobin, Some(FAST), 1 << 20);
    let chunk = a.config.scheduling.spread_chunk as u64;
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
fn round_robin_shares_only_the_chunks_for_which_both_pipes_are_writable() {
    let (mut a, k) = two_pipes(Scheduler::SpreadRoundRobin, Some(FAST), 1 << 20);
    let chunk = a.config.scheduling.spread_chunk as u64;
    let burst = |a: &mut SessionCore| {
        let mut carried = [0; 2];
        for _ in 0..512 {
            let gate = a.gate().unwrap();
            let pipe = a.round_robin_pick(k, &gate, 0).unwrap();
            carried[usize::from(pipe == 2)] += chunk;
            a.round_robin_sent(pipe, k, &gate, chunk);
        }
        carried
    };
    assert_eq!(burst(&mut a), [256 * chunk; 2]);

    // Delay the carrier's completion of one write across a whole burst.
    // Before and after, both pipes are writable and have equal weight.
    a.out_mut(2).unwrap().batch_sent(0, chunk, 1, None, chunk);
    assert_eq!(burst(&mut a), [512 * chunk, 0]);
    a.out_mut(2).unwrap().written(0, chunk);
    assert_eq!(burst(&mut a), [256 * chunk; 2]);
}

#[test]
fn round_robin_keeps_the_current_value_of_a_pipe_that_is_not_writable() {
    let (mut a, k) = two_pipes(Scheduler::SpreadRoundRobin, Some(FAST), 1 << 20);
    let chunk = a.config.scheduling.spread_chunk as u64;
    let mut out = TransmitBuf::default();
    let now = a.now;
    let s = a.streams.send_mut(k).unwrap();
    s.max_data = s.offset;
    // One chunk of credit at a time, so each write is one chunk, and time for
    // the limiter to allow it.
    let mut write = |a: &mut SessionCore, id: u64| {
        let now = a.now + 10 * MS;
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
    let limits = &mut std::sync::Arc::make_mut(&mut a.config).multipath;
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
        .multipath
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
    let limits = &mut std::sync::Arc::make_mut(&mut a.config).multipath;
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

#[test]
fn z19_class_activates_both_scopes_on_fast_arrival() {
    let (mut a, k) = two_pipes(Scheduler::SpreadEta, Some(FAST), 1);
    a.rx = 0;
    slow_second(&mut a, FAST, 110 * MS);
    assert_eq!(a.autotune_rtt(Some(k)), None);
    let high = a.streams.recv_flow().window / 4;
    a.streams.count_received(high);
    a.autotune_data(k, high, high, true, a.now);
    for scope in [None, Some(k)] {
        assert_eq!(a.autotune_rtt(scope), Some(110 * MS));
    }
    a.update_pipe(
        PipeId(2),
        &crate::PipeUpdate {
            receive_priority: crate::Change::Set(5),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(a.autotune_rtt(None), None);
    // Only a gap fill has sampled the new class. A duplicate cannot
    // renew it, even though no rate interval has started yet.
    a.rx = 2;
    a.autotune_data(k, high, 1, false, a.now);
    for scope in [None, Some(k)] {
        assert_eq!(a.autotune_rtt(scope), Some(110 * MS));
    }
    a.autotune_data(k, high, 0, false, a.now + 1000 * MS);
    a.rx = 0;
    a.streams.count_received(1);
    a.autotune_data(k, high + 1, 1, true, a.now + 1001 * MS);
    for scope in [None, Some(k)] {
        assert_eq!(a.autotune_rtt(scope), Some(10 * MS));
    }
    a.now += 1001 * MS;
    a.update_pipe(
        PipeId(2),
        &crate::PipeUpdate {
            receive_standby: crate::Change::Set(true),
            receive_priority: crate::Change::Set(0),
            ..Default::default()
        },
    )
    .unwrap();
    a.set_pipe_carrier_rtt(PipeId(0), Some(Duration::ZERO));
    a.autotune_data(k, high, 1, false, a.now);
    assert_eq!(a.autotune_rtt(None), Some(Duration::ZERO));
    assert_eq!(a.class_rtt(2), Some(110 * MS));
    a.update_pipe(
        PipeId(2),
        &crate::PipeUpdate {
            receive_standby: crate::Change::Set(false),
            ..Default::default()
        },
    )
    .unwrap();
    a.set_pipe_carrier_rtt(PipeId(2), Some(60 * MS));
    a.autotune_data(k, high, 1, false, a.now);
    assert_eq!(a.autotune_rtt(None), Some(60 * MS));
    assert_eq!(a.autotune_rtt(Some(k)), Some(60 * MS));
}

#[test]
fn z19_s5_auto_reverse_probes_without_carrier_samples() {
    let (mut receiver, key) = two_pipes(Scheduler::SpreadEta, None, 0);
    let start = receiver.now;
    // Eliminate the fixture's estimates. Only the receiver's outbound
    // probe acknowledgements can supply either minimum.
    for (id, delay) in [(0, 10 * MS), (2, 110 * MS)] {
        receiver.set_pipe_carrier_rtt(PipeId(id), None);
        let out = receiver.out_mut(id).unwrap();
        *out.est_mut() = Estimator::new(INITIAL_RTT, start);
        assert_eq!(out.min_rtt(), None);
        out.ping_written();
        out.batch_sent(0, 10, 1, Some(10), 0);
        out.mp_batch_sent(0, true, None, start);
        let end = out.sent_on(0);
        receiver.rx = id;
        receiver.process_ack(id, 0, end, Duration::ZERO, None, start + delay);
        assert_eq!(receiver.pipe_min_rtt(id), Some(delay));
    }
    assert_eq!(receiver.autotune_rtt(None), None);
    assert_eq!(receiver.autotune_rtt(Some(key)), None);
    receiver.rx = 0;
    let high = receiver.streams.recv_flow().window / 4;
    receiver.streams.count_received(high);
    receiver.autotune_data(key, high, high, true, start + 111 * MS);
    for scope in [None, Some(key)] {
        assert_eq!(receiver.autotune_rtt(scope), Some(110 * MS));
    }
}

#[test]
fn z19_residual_does_not_count_visible_wait_twice() {
    let eta = super::Eta {
        queued: 0,
        rate: 2_000_000,
        estimate: 2_000_000,
        owd: 0.1565,
        excess_delay: 0.0,
    };
    let min = Some(295 * MS);
    for (smoothed, age) in [(2770 * MS, Duration::ZERO), (295 * MS, 2770 * MS)] {
        for (queue, wanted) in [(0, 2.6315), (2_000_000, 2.6315), (6_000_000, 3.1565)] {
            let e = super::Eta {
                queued: queue,
                ..eta
            }
            .residual(min, smoothed, age);
            assert!((e.of(0) - wanted).abs() < 1e-10);
        }
    }
}

#[test]
fn z19_degraded_rate_recovery_and_placement() {
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, None, 1);
    let now = a.now;
    let place = |s: &SessionCore| s.eta_of(2).unwrap().rate;
    let initial = a.out_ref(2).unwrap().est().rate;
    assert_eq!(place(&a), FAST);
    a.out_mut(2).unwrap().est_mut().srtt = 50 * MS;
    assert_eq!(place(&a), initial);
    a.out_mut(2).unwrap().est_mut().srtt = 10 * MS;
    let est = a.out_mut(0).unwrap().est_mut();
    est.srtt = 50 * MS;
    assert!(est.reject_inflated(12, None));
    assert_eq!(est.rate, FAST);
    assert!(est.reject_inflated(12, Some((60 * MS, 49 * MS))));
    assert_eq!(est.rate, FAST);
    assert_eq!(place(&a), initial);
    let est = a.out_mut(0).unwrap().est_mut();
    assert!(est.reject_inflated(12, Some((64 * MS, 50 * MS))));
    // 16 KiB per delay, whatever the size of the range.
    assert_eq!(est.rate, 256_000);
    est.srtt = 10 * MS;
    assert!(!est.reject_inflated(6, Some((60 * MS, 60 * MS))));
    est.rate_sample(FAST, true, now);
    est.rate_sample(1, true, now);
    assert_eq!(est.rate, FAST);
}

#[test]
fn z19_eta_short_prefixes_avoid_impaired_and_high_delay_pipes() {
    let mut gaps = 0;
    let mut rtts = Vec::new();
    for k in 0..100 {
        let payload = 256 + 64 * (k / 16);
        let ((mut a, key), mut b) = setup_paths(Scheduler::SpreadEta, Some(FAST), payload, true);
        let start = a.now;
        for (id, minimum, smoothed) in [(0, 277, 277), (2, 970, 970), (4, 295, 2770)] {
            let est = a.out_mut(id).unwrap().est_mut();
            *est = Estimator::new(INITIAL_RTT, start);
            est.rtt_sample(minimum * MS, Duration::ZERO, false, start);
            est.srtt = smoothed * MS;
            est.rate_sample(2_000_000, false, start);
        }
        a.views_changed();
        assert!((a.eta_of(4).unwrap().delay() - 2.6315).abs() < 1e-8);
        let mut out = TransmitBuf::default();
        if k % 16 == 15 {
            for id in [2, 4] {
                let before = a.stats().send_buffered;
                a.poll_transmit(PipeId(id), start, &mut out);
                if a.stats().send_buffered < before {
                    gaps += 1;
                }
            }
        }
        assert_eq!(a.write(key, &[7; 32]).unwrap(), 32);
        a.poll_transmit(PipeId(0), start + MS, &mut out);
        let mut wire = Vec::new();
        out.copy_to_vec(&mut wire);
        let half = Duration::from_micros(138_500);
        let serialization = |n: usize| Duration::from_nanos(n as u64 * 500);
        let arrived = start + MS + half + serialization(wire.len());
        b.receive(PipeId(0), &wire, arrived);
        let peer = b.accept(Dir::Bidi).unwrap().unwrap();
        let mut data = vec![0; payload + 32];
        assert_eq!(b.read(peer, &mut data).unwrap().unwrap().0, data.len());
        assert_eq!(b.write(peer, &data).unwrap(), data.len());
        b.poll_transmit(PipeId(0), arrived, &mut out);
        wire.clear();
        out.copy_to_vec(&mut wire);
        let end = arrived + half + serialization(wire.len());
        a.receive(PipeId(0), &wire, end);
        assert_eq!(a.read(key, &mut data).unwrap().unwrap().0, data.len());
        rtts.push(end.duration_since(start));
    }
    rtts.sort_unstable();
    eprintln!("S-ETA gaps={gaps} p99={:?}", rtts[98]);
    assert_eq!(gaps, 0);
    assert!(rtts[98] <= Duration::from_millis(279));
}

#[test]
fn z19_outstanding_age_ignores_control_and_individual_lane_acks() {
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 1);
    let start = a.now;
    let proof = crate::proto::session::estimator::Confirmation {
        eta: a.eta_of(0).unwrap(),
        return_flight: 5 * MS,
    };
    let o = a.out_mut(0).unwrap();
    assert_eq!(o.request_lane(), 1);
    assert!(o.lane_attached(1, BS));
    o.lanes_mut().unwrap().wrote_first(1, 23);
    o.ack_lane(1, 23, start);
    o.batch_sent(0, 10, 1, Some(10), 0);
    o.mp_batch_sent(0, true, None, start);
    assert_eq!(o.outstanding_age(start + MS), Duration::ZERO);
    o.batch_sent(1, 50, 1, Some(50), 0);
    o.mp_batch_sent(1, true, Some(proof), start + MS);
    let now = start + 50 * MS;
    assert_eq!(o.outstanding_age(now), 49 * MS);
    assert!(o.ack_lane(1, 73, now).1.is_none());
    assert_eq!(o.outstanding_age(now), Duration::ZERO);
}

/// A real pair of cores on four independent serial links. Only propagation
/// and the 125 MB/s wire clock are simulated. No estimates are seeded.
#[test]
fn z19_s5_auto() {
    use std::collections::VecDeque;
    const STEP: Duration = Duration::from_micros(100);
    const START: u32 = 30_000;
    const JOIN: u32 = 5_000;
    let start = Instant::now();
    let mut a = SessionCore::new(config(Scheduler::SpreadEta), Role::Client, None, start).unwrap();
    let mut cfg = config(Scheduler::SpreadEta);
    cfg.locator = b"server".to_vec();
    let mut b = SessionCore::new(cfg, Role::Server, None, start).unwrap();
    let mut listener = ListenerCore::new(ListenerConfig::default());
    for core in [&mut a, &mut b] {
        core.attach_pipe(PipeId(0), BS, start);
        core.set_pipe_carrier_rtt(PipeId(0), Some(10 * MS));
    }
    let mut flight = [(); 4].map(|()| VecDeque::<(Instant, Vec<u8>, u64)>::new());
    let mut ready = [start; 4];
    let mut service = [0u64; 2];
    let mut received = 0u64;
    let mut out = TransmitBuf::default();
    let mut data = vec![0; 65536];
    let mut key = None;
    let mut peer = None;
    let mut first = false;
    let mut rejects = [0u64; 2];
    let mut evidence = None;
    for tick in 0..200_000 {
        let now = start + STEP * tick;
        if tick == JOIN {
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
            join(&mut a, &mut b, &mut listener, id, now);
            for core in [&mut a, &mut b] {
                core.set_pipe_carrier_rtt(id, Some(110 * MS));
            }
        }
        let links = if tick >= JOIN { 4 } else { 2 };
        for (i, q) in flight.iter_mut().enumerate().take(links) {
            while q.front().is_some_and(|(at, _, _)| *at <= now) {
                let (_, wire, n) = q.pop_front().unwrap();
                let dst = if i % 2 == 0 { &mut b } else { &mut a };
                dst.receive(PipeId((i & 2) as u64), &wire, now);
                if tick >= START {
                    service[i / 2] += n;
                }
            }
        }
        for core in [&mut a, &mut b] {
            if core.poll_timeout().is_some_and(|t| t <= now) {
                core.handle_timeout(now);
            }
            while core.poll_event().is_some() {}
        }
        if peer.is_none() {
            peer = b.accept(Dir::Bidi).unwrap();
        }
        if let Some(k) = peer {
            while let Some((n, _)) = b.read(k, &mut data).unwrap() {
                if n == 0 {
                    break;
                }
                if tick >= START {
                    received += n as u64;
                }
            }
            if tick >= JOIN && !first {
                evidence = Some((
                    b.autotune_rtt(None),
                    b.autotune_rtt(Some(k)),
                    b.streams.recv_flow().window,
                    b.streams.recv(k).unwrap().window,
                ));
            }
        }
        if key.is_none() {
            key = a.open(Dir::Bidi).ok();
        }
        if let Some(k) = key {
            while a.write(k, &data).unwrap() == data.len() {}
        }
        for i in 0..links {
            let id = (i & 2) as u64;
            let pipe = PipeId(id);
            let src = if i % 2 == 0 { &mut a } else { &mut b };
            if ready[i] + STEP <= now {
                ready[i] = now;
            }
            while ready[i] <= now && src.wants_write(pipe) {
                let offset = |s: &SessionCore| {
                    if i % 2 == 0 {
                        key.and_then(|k| s.streams.send(k)).map_or(0, |s| s.offset)
                    } else {
                        0
                    }
                };
                let before = offset(src);
                if i == 2
                    && let Some(k) = key
                {
                    let d = src.decision(id, Some(0), src.gate());
                    let send = src.streams.send(k).unwrap();
                    if let (Some(p), Some(f)) = src.decision_etas(&d) {
                        let chunk = src.config.scheduling.spread_chunk as u64;
                        let room = send.max_data.saturating_sub(send.offset);
                        let (backlog, beta) = src.ecf_backlog(
                            &d,
                            send.priority.urgency(),
                            Some(send.demand().min(room)),
                            chunk,
                        );
                        let need = f64_of(f.estimate) * (p.of(chunk) - f.owd).max(0.);
                        if p.of(chunk) > (1. + beta) * f.of(backlog + chunk) {
                            rejects[0] += 1;
                        } else if !src.blest_ok(&d, f, p.of(chunk), room, 1) {
                            rejects[1] += 1;
                        } else if !first && !send.buf.is_empty() {
                            eprintln!(
                                "slow opportunity {tick} ECF={} <= {} backlog={backlog} BLEST={need} room={room}/{}",
                                p.of(chunk),
                                (1. + beta) * f.of(backlog + chunk),
                                src.reorder_budget(d.gate).budget
                            );
                        }
                    }
                }
                src.poll_transmit(pipe, now, &mut out);
                let mut wire = Vec::new();
                out.copy_to_vec(&mut wire);
                if wire.is_empty() {
                    break;
                }
                let n = offset(src) - before;
                if i == 2 && n > 0 && !first {
                    eprintln!(
                        "first slow at {:?} rtt and windows {evidence:?}",
                        now - start
                    );
                    let (session, stream, _, _) = evidence.unwrap();
                    assert_eq!((session, stream), (Some(110 * MS), Some(110 * MS)));
                    first = true;
                }
                src.pipe_written(pipe, wire.len() as u64, now);
                ready[i] += Duration::from_nanos(wire.len() as u64 * 8);
                flight[i].push_back((ready[i] + if id == 0 { 5 * MS } else { 55 * MS }, wire, n));
            }
        }
    }
    eprintln!(
        "S-5-auto service={service:?} ordered={received} ({:.3} Mbit/s) ECF/BLEST rejected={rejects:?} evidence={evidence:?}",
        f64_of(received) * 8. / 17e6
    );
    assert!(first && service[1] > 0);
    assert!(received >= 17 * 247_500_000);
}

#[test]
fn z19_zero_room_reinjection_and_control() {
    let ((mut a, k), mut b) = setup_paths(Scheduler::SpreadEta, Some(FAST), 4096, false);
    let now = a.now;
    let domain = a.write_domain().unwrap().clone();
    let used = domain.snapshot().used;
    domain.set_limit(Some(used));
    let mut out = TransmitBuf::default();
    a.poll_transmit(PipeId(0), now, &mut out);
    let mut lost = Vec::new();
    out.copy_to_vec(&mut lost);
    assert!(lost.len() > 4096);
    a.pipe_written(PipeId(0), lost.len() as u64, now);
    a.write_failed(PipeId(0), std::io::ErrorKind::BrokenPipe, now);
    let ticket = a.ping().unwrap();
    for step in 1..=12 {
        let t = now + step * MS;
        pump(&mut a, &mut b, &[2], t);
        a.handle_timeout(t);
        b.handle_timeout(t);
    }
    let peer = b.accept(Dir::Bidi).unwrap().unwrap();
    let mut data = vec![0; 4096];
    assert_eq!(b.read(peer, &mut data).unwrap(), Some((4096, false)));
    assert_eq!(data, [7; 4096]);
    assert!(a.ping_rtt(ticket).is_some());
    assert_eq!(a.streams.send(k).unwrap().mp().resent, 4096);
    assert!(domain.snapshot().used <= used);
}

fn measured_path(core: &mut SessionCore, id: u64, minimum: Duration, extra: Duration, rate: u64) {
    let now = core.now;
    let est = core.out_mut(id).unwrap().est_mut();
    *est = Estimator::new(INITIAL_RTT, now);
    est.rtt_sample(minimum, Duration::ZERO, false, now);
    est.srtt = minimum + extra;
    est.rate_sample(rate, false, now);
    core.views_changed();
}

fn common_residual_paths(third: bool) -> (SessionCore, StreamKey) {
    const CREDIT: u64 = 8 << 20;
    const RATE: u64 = 125_000_000;
    let ((mut core, key), _) = setup_paths(Scheduler::SpreadEta, Some(RATE), 16_384, third);
    core.streams.send_flow_mut().max = CREDIT;
    core.streams.send_mut(key).unwrap().max_data = CREDIT;
    measured_path(&mut core, 0, 2 * MS, 14 * MS, RATE);
    measured_path(&mut core, 2, 5 * MS, 14 * MS, RATE);
    (core, key)
}

fn check_blest(core: &SessionCore, key: StreamKey, expected: bool, case: &str) {
    let decision = core.decision(2, Some(0), core.gate());
    assert_eq!(core.stream_on_pipe(&decision, key), expected, "{case}");
    assert!(decision.reorder.get().is_some(), "ECF rejected {case}");
    let probe = core.decision(2, Some(0), core.gate());
    assert_eq!(core.any_stream_on(&probe, true), expected, "probe {case}");
}

#[test]
fn blest_common_residual() {
    let (mut core, key) = common_residual_paths(false);
    let check = |core: &SessionCore, expected, case| check_blest(core, key, expected, case);
    let budget = core.reorder_budget(core.gate());
    assert!((budget.budget - 1_516_384.0).abs() < 1e-6);
    assert_eq!(Duration::from_secs_f64(budget.common), 14 * MS);
    // The full ETA passes ECF even with only the final chunk ready.
    check(&core, true, "tail");
    let more = (4 << 20) - 16_384;
    assert_eq!(core.write(key, &vec![1; more]).unwrap(), more);
    // F = 2,141,384 B, only 391,384 B can overtake.
    check(&core, true, "14 ms common");
    let credit = core.streams.send_flow().max;
    core.streams.send_flow_mut().max = 2_000_000;
    check(&core, false, "session credit");
    core.streams.send_flow_mut().max = credit;
    core.streams.send_mut(key).unwrap().max_data = 2_000_000;
    check(&core, false, "stream credit");
    core.streams.send_mut(key).unwrap().max_data = credit;
    core.set_pipe_unsent(PipeId(2), 250_000, core.now);
    check(&core, false, "2 ms visible leaves 12 ms common");
    core.set_pipe_unsent(PipeId(2), 0, core.now);
    measured_path(&mut core, 0, 2 * MS, 5 * MS, 125_000_000);
    measured_path(
        &mut core,
        2,
        5 * MS,
        Duration::from_micros(2500),
        125_000_000,
    );
    check(&core, false, "only 2.5 ms cancels");
    let empty = core.reorder_budget(None);
    assert_eq!(empty.common.to_bits(), 0);
    assert_eq!(
        empty.budget.to_bits(),
        f64_of(core.config.scheduling.spread_chunk as u64).to_bits()
    );
}

#[test]
fn blest_includes_ineligible_tiers_but_excludes_standby_and_penalized() {
    let (mut core, key) = common_residual_paths(true);
    let check = |core: &SessionCore, expected, case| check_blest(core, key, expected, case);
    std::sync::Arc::make_mut(&mut core.config)
        .scheduling
        .overflow_delay = Duration::from_secs(1);
    core.update_pipe(
        PipeId(4),
        &crate::PipeUpdate {
            send_priority: crate::Change::Set(1),
            ..Default::default()
        },
    )
    .unwrap();
    measured_path(&mut core, 4, 17 * MS, Duration::ZERO, 1_000_000);
    let more = (4 << 20) - 16_384;
    assert_eq!(core.write(key, &vec![1; more]).unwrap(), more);
    assert_eq!(core.gate().unwrap().last(), 0);
    check(&core, false, "another tier has zero residual");
    core.update_pipe(
        PipeId(4),
        &crate::PipeUpdate {
            send_standby: crate::Change::Set(true),
            ..Default::default()
        },
    )
    .unwrap();
    check(&core, true, "standby");
    core.update_pipe(
        PipeId(4),
        &crate::PipeUpdate {
            send_standby: crate::Change::Set(false),
            ..Default::default()
        },
    )
    .unwrap();
    core.out_mut(4).unwrap().batch_sent(0, 1, 1, None, 0);
    assert!(core.out_mut(4).unwrap().penalize().is_some());
    core.views_changed();
    check(&core, true, "penalized");
}

#[test]
fn spread_eta_refresh_after_rejection() {
    for probe in [false, true] {
        let (mut core, key) = two_pipes(Scheduler::SpreadEta, Some(FAST), 16_384);
        measured_path(&mut core, 0, 70 * MS, Duration::ZERO, 80_000_000);
        measured_path(&mut core, 2, 90 * MS, Duration::ZERO, 35_000_000);
        core.streams.send_flow_mut().max = 8 << 20;
        core.streams.send_mut(key).unwrap().max_data = 4 << 20;
        let allowed = |core: &SessionCore| {
            let decision = core.decision(2, Some(0), core.gate());
            if probe {
                core.any_stream_on(&decision, true)
            } else {
                core.stream_on_pipe(&decision, key)
            }
        };
        assert!(!allowed(&core), "ECF, one chunk");
        let more = (1 << 20) - 16_384;
        assert_eq!(core.write(key, &vec![1; more]).unwrap(), more);
        assert!(allowed(&core), "ECF, refill");
        core.streams.send_mut(key).unwrap().max_data = 1 << 20;
        assert!(!allowed(&core), "BLEST, one stream");
        let other = more_streams(&mut core, 1, 1 << 20)[0];
        core.streams.send_mut(other).unwrap().max_data = 1 << 20;
        assert!(allowed(&core), "BLEST, two streams");
        core.reset(other, crate::VarInt::ZERO).unwrap();
        assert!(!allowed(&core), "BLEST, departed sharer");
    }
}

fn confirm_data_lane(core: &mut SessionCore, id: u64) {
    let out = core.out_mut(id).unwrap();
    assert_eq!(out.request_lane(), 1);
    assert!(out.lane_attached(1, BS));
    let lanes = out.lanes_mut().unwrap();
    lanes.wrote_first(1, 8);
    assert!(lanes.ack(1, 8));
}

#[test]
fn data_lane_writes_while_lane_zero_acknowledges() {
    let (mut core, key) = two_pipes(Scheduler::SpreadRoundRobin, Some(FAST), 128);
    let now = core.now;
    let pipe = PipeId(0);
    core.pipe_write(PipeId(2), PipeWrite::returned(now, now, 0, true), now);
    confirm_data_lane(&mut core, 0);
    core.out_mut(0).unwrap().answer_ping();
    let mut ack = TransmitBuf::default();
    core.poll_transmit(pipe, now, &mut ack);
    assert!(!ack.is_empty());
    assert_eq!(ack.eliciting_end(), None);
    core.pipe_write(pipe, PipeWrite::started(now, ack.stream_len()), now);
    assert!(
        core.wants_write(pipe.lane(1)),
        "the data lane needs a write opportunity"
    );
    let mut data = TransmitBuf::default();
    core.poll_transmit(pipe.lane(1), now, &mut data);
    assert!(!data.is_empty());
    assert_eq!(core.lane_bindings(pipe), [(1, key)]);
}

#[test]
fn a_refused_lane_zero_leaves_the_data_writer_ready() {
    let (mut core, key) = two_pipes(Scheduler::SpreadEta, Some(FAST), 128);
    let now = core.now;
    let pipe = PipeId(0);
    confirm_data_lane(&mut core, 0);
    for id in [pipe, PipeId(2)] {
        core.pipe_write(id, PipeWrite::returned(now, now, 0, true), now);
        assert!(!core.wants_write(id));
    }
    assert!(core.wants_write_any());
    assert!(core.wants_write(pipe.lane(1)));
    let mut data = TransmitBuf::default();
    core.poll_transmit(pipe.lane(1), now, &mut data);
    assert!(!data.is_empty());
    assert_eq!(core.lane_bindings(pipe), [(1, key)]);
    let out = core.out_ref(0).unwrap();
    assert_eq!(SessionCore::placement_queue(out), out.queued());
    core.pipe_write(pipe.lane(1), PipeWrite::returned(now, now, 0, true), now);
    assert_eq!(
        SessionCore::placement_queue(core.out_ref(0).unwrap()),
        super::NOTSENT_LOWAT
    );
}

#[test]
fn aged_tier_waits_until_the_preferred_data_lane_is_busy() {
    let (mut core, _) = two_pipes(Scheduler::SpreadRoundRobin, Some(FAST), 128);
    core.update_pipe(
        PipeId(2),
        &crate::PipeUpdate {
            send_priority: crate::Change::Set(1),
            ..Default::default()
        },
    )
    .unwrap();
    confirm_data_lane(&mut core, 0);
    let now = core.now + core.config.scheduling.overflow_delay;
    core.pipe_write(PipeId(0), PipeWrite::returned(now, now, 0, true), now);
    let gate = core.gate().unwrap();
    let lower_takes = |core: &SessionCore| core.takes(&gate, core.att(2).unwrap());
    assert!(gate.admits(core.att(2).unwrap()));
    assert!(!lower_takes(&core), "the preferred data lane is idle");
    let high = core.out_mut(0).unwrap();
    high.batch_sent(1, 16, 1, None, 0);
    assert!(lower_takes(&core), "the preferred data lane is writing");
    core.pipe_written(PipeId(0).lane(1), 16, now);
    assert!(!lower_takes(&core));
    core.pipe_write(
        PipeId(0).lane(1),
        PipeWrite::returned(now, now, 0, true),
        now,
    );
    assert!(lower_takes(&core), "both lanes refused");
}

#[test]
fn queue_floor_only_models_explicit_refusal() {
    use crate::proto::session::PipeWrite;
    let (mut core, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
    let now = core.now;
    let pipe = core.out_mut(2).unwrap();
    pipe.set_paced(true, now);
    pipe.limiter_parts().unwrap().0.hold();
    assert_eq!(SessionCore::placement_queue(pipe), 0);
    pipe.batch_sent(0, 1024, 1, None, 0);
    pipe.write_progress(&PipeWrite::started(now, 1024), false, false, now);
    assert_eq!(SessionCore::placement_queue(pipe), 1024);
    pipe.write_progress(&PipeWrite::returned(now, now, 0, true), false, false, now);
    assert_eq!(SessionCore::placement_queue(pipe), super::NOTSENT_LOWAT);
    pipe.set_unsent(50_000, now);
    assert_eq!(SessionCore::placement_queue(pipe), 51_024);
}

#[test]
fn write_refusal_changes_placement_until_recovery_without_changing_tier_load() {
    use crate::proto::session::PipeWrite;

    // With no unsent report, Q consists entirely of the outstanding batch.
    // At 1 MB/s, an RTT of 524288 us also exercises a 64 KiB low-water mark.
    for (batch, unsent, low_water) in [
        (1024, None, false),
        (0, None, false),
        (0, Some(1024), false),
        (1024, None, true),
        (1024, Some(65_536), false),
    ] {
        let (mut core, key) = two_pipes(Scheduler::Affinity, Some(1_000_000), 0);
        let now = core.now;
        let id = PipeId(2);
        core.update_pipe(
            PipeId(0),
            &crate::PipeUpdate {
                send_priority: crate::Change::Set(1),
                ..Default::default()
            },
        )
        .unwrap();
        std::sync::Arc::make_mut(&mut core.config)
            .scheduling
            .overflow_delay = 10 * MS;
        if low_water {
            slow_second(&mut core, 1_000_000, Duration::from_micros(524_288));
            core.set_pipe_low_water(id, true);
            assert_eq!(core.notsent_lowat(id), 65_536);
        }
        if let Some(n) = unsent {
            core.set_pipe_unsent(id, n, now);
        }
        if batch > 0 {
            core.out_mut(2).unwrap().batch_sent(0, batch, 1, None, 0);
        }
        let actual = batch + unsent.unwrap_or(0);
        let tiers = |core: &SessionCore| {
            let mut rows = Vec::new();
            core.for_each_tier(core.waiting_data(), |tier| {
                rows.push(tier);
                true
            });
            rows
        };
        let before = tiers(&core);
        assert_eq!(before[0].queued, actual);
        assert_eq!(before[0].saturated, actual > 10_000);
        let check = |core: &SessionCore, visible: u64| {
            let eta = core.eta_of(2).unwrap();
            let wait = |n| Duration::from_secs_f64(eta.of(n) - eta.owd);
            // ECF compares the current chunk to the other path's backlog plus chunk.
            assert_eq!(wait(0), Duration::from_micros(visible));
            assert_eq!(wait(500), Duration::from_micros(visible + 500));
            assert_eq!(wait(2500), Duration::from_micros(visible + 2500));
            let residual = eta.residual(Some(10 * MS), 30 * MS, Duration::ZERO);
            assert_eq!(
                Duration::from_secs_f64(residual.excess_delay),
                Duration::from_micros(20_000_u64.saturating_sub(visible))
            );
            let room = visible <= 10_000;
            assert_eq!(core.binding_choice(key), Some(if room { 2 } else { 0 }));
            assert_eq!(core.pipe_info(id).unwrap().queued_bytes, unsent);
            assert_eq!(tiers(core), before);
        };
        check(&core, actual);
        if batch != 0 {
            core.pipe_write(id, PipeWrite::started(now, batch), now);
            check(&core, actual);
            core.pipe_write(id, PipeWrite::returned(now, now, 0, false), now);
        }
        if !low_water && unsent.is_none() {
            let pipe = core.out_mut(2).unwrap();
            pipe.set_paced(true, now);
            pipe.limiter_parts().unwrap().0.hold();
            check(&core, actual);
        }
        for accepted in [0, 1] {
            core.pipe_write(id, PipeWrite::returned(now, now, 0, true), now);
            check(&core, actual.max(32_768));
            core.pipe_write(id, PipeWrite::returned(now, now, accepted, false), now);
            check(&core, actual);
        }
    }
}

#[test]
fn a_binding_avoids_a_refusing_pipe_until_the_first_writable_report() {
    use crate::proto::session::PipeWrite;

    let (mut core, key) = two_pipes(Scheduler::Affinity, Some(FAST), 1 << 20);
    let now = core.now;
    for (refused, preferred) in [(false, 0), (true, 2), (false, 0)] {
        core.pipe_write(PipeId(0), PipeWrite::returned(now, now, 0, refused), now);
        assert_eq!(core.binding_choice(key), Some(preferred));
    }
}

#[test]
fn retained_on_recovery_then_failure() {
    for partial in [false, true] {
        let ((mut a, k), mut b) = setup_paths(Scheduler::SpreadEta, Some(FAST), 0, false);
        let now = a.now;
        let transmit = |a: &mut SessionCore, id, cap| {
            let mut buf = TransmitBuf::with_capacity(cap);
            a.poll_transmit(PipeId(id), now, &mut buf);
            let mut bytes = Vec::new();
            buf.copy_to_vec(&mut bytes);
            assert!(!bytes.is_empty(), "the pipe had nothing to send");
            a.pipe_written(PipeId(id), bytes.len() as u64, now);
            bytes
        };
        let body: Vec<_> = (0..8192).map(|i| u8::try_from(i % 251).unwrap()).collect();
        a.set_redundant(k, Some(false)).unwrap();
        a.out_mut(0).unwrap().want_ping(now);
        b.receive(PipeId(0), &transmit(&mut a, 0, 16384), now);
        let ack = a.out_ref(0).unwrap().sent();
        assert_eq!(a.write(k, &body).unwrap(), 8192);
        a.finish(k).unwrap();
        let _original = transmit(&mut a, 0, 16384);
        let original_end = a.streams.send(k).unwrap().offset;
        assert!(a.streams.send(k).unwrap().fin_sent);
        a.suspect(0, now);
        let copy = partial.then(|| transmit(&mut a, 2, 1024));
        if partial {
            assert!((1..8192).contains(&a.stats().bytes_reinjected));
        }
        a.process_ack(0, 0, ack, Duration::ZERO, None, now);
        assert!(!a.streams.send(k).unwrap().has_lost());
        if partial {
            a.suspect(0, now);
        }
        a.write_failed(PipeId(0), std::io::ErrorKind::BrokenPipe, now);
        if let Some(bytes) = copy {
            b.receive(PipeId(2), &bytes, now);
        }
        for i in 1..=100 {
            let t = now + i * MS;
            a.handle_timeout(t);
            b.handle_timeout(t);
            pump(&mut a, &mut b, &[2], t);
        }
        let peer = b.accept(Dir::Bidi).unwrap().unwrap();
        let mut got = vec![0; body.len()];
        assert_eq!(b.read(peer, &mut got).unwrap(), Some((body.len(), true)));
        assert_eq!(got, body);
        assert_eq!(a.stats().retained, 0);
        assert_eq!(a.stats().bytes_reinjected, original_end);
        assert_eq!(a.stream_stats(k).unwrap().bytes_sent, 16384);
    }
}

#[test]
fn retained_on_recovery_reset_waits_for_another_pipe() {
    let (mut a, k) = two_pipes(Scheduler::SpreadEta, Some(FAST), 1);
    let now = a.now;
    let exclude = |a: &mut SessionCore, send| {
        a.set_pipe_topology_exclusion(
            PipeId(2),
            crate::DirectionExclusion {
                send,
                receive: false,
            },
            now,
        );
    };
    let flush = |a: &mut SessionCore, id| {
        let mut buf = TransmitBuf::with_capacity(16384);
        a.poll_transmit(PipeId(id), now, &mut buf);
        let mut bytes = Vec::new();
        buf.copy_to_vec(&mut bytes);
        if !bytes.is_empty() {
            a.pipe_written(PipeId(id), bytes.len() as u64, now);
        }
    };
    let resets = |a: &SessionCore, id| {
        a.out_ref(id)
            .unwrap()
            .retained_frames()
            .filter(|(_, f)| matches!(f, SentFrame::Reset { key } if *key == k))
            .count()
    };
    exclude(&mut a, true);
    flush(&mut a, 0);
    a.reset(k, crate::VarInt::ZERO).unwrap();
    flush(&mut a, 0);
    assert_eq!(resets(&a, 0), 1);
    a.suspect(0, now);
    flush(&mut a, 0);
    assert_eq!(resets(&a, 0), 1);
    exclude(&mut a, false);
    flush(&mut a, 2);
    assert_eq!(resets(&a, 2), 1);
}

/// What a pipe's failure leaves to send again goes at the turn of its own
/// stream, before new data of that. It needs no credit and no room in the
/// retransmit budget, so it does not wait for a stream that does.
#[test]
fn lost_data_goes_at_its_streams_turn() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Short {
        Nothing,
        Credit,
        Budget,
    }
    /// The streams' bytes written on a pipe, in order: from where to where.
    fn transmit(a: &mut SessionCore, id: u64) -> Vec<(StreamKey, u64, u64)> {
        let (now, before) = (a.now, a.out_ref(id).unwrap().sent());
        let mut buf = TransmitBuf::default();
        while a.wants_write(PipeId(id)) {
            a.poll_transmit(PipeId(id), now, &mut buf);
            a.pipe_written(PipeId(id), buf.stream_len(), now);
        }
        let mut parts: Vec<(StreamKey, u64, u64)> = Vec::new();
        for frame in a.out_ref(id).unwrap().frames_after(before) {
            let SentFrame::Stream { key, off, len, .. } = frame else {
                continue;
            };
            match parts.last_mut() {
                Some((last, _, end)) if *last == key && *end == off => *end += len,
                _ => parts.push((key, off, off + len)),
            }
        }
        parts
    }
    for (urgency, short) in [
        (0, Short::Nothing),
        (3, Short::Nothing),
        (7, Short::Nothing),
        (0, Short::Credit),
        (0, Short::Budget),
    ] {
        let size = if short == Short::Budget {
            1 << 20
        } else {
            4096
        };
        let ((mut a, bulk), _b) = setup_paths(Scheduler::Affinity, Some(1_000_000), 0, false);
        hooks(&mut a).unpaced = true;
        a.streams.send_flow_mut().max = 8 << 20;
        a.streams.send_mut(bulk).unwrap().max_data = 8 << 20;
        assert_eq!(a.write(bulk, &vec![7; size]).unwrap(), size);
        let sent = transmit(&mut a, 0);
        let end = a.streams.send(bulk).unwrap().offset;
        assert_eq!(sent, [(bulk, 0, end)]);
        let other = more_streams(&mut a, 1, 100)[0];
        a.set_priority(other, Priority::new(urgency, true).unwrap())
            .unwrap();
        let now = a.now;
        a.write_failed(PipeId(0), std::io::ErrorKind::BrokenPipe, now);
        assert!(a.streams.send(bulk).unwrap().has_lost());
        assert_eq!(a.write(bulk, &[7; 100]).unwrap(), 100);
        if short == Short::Credit {
            let flow = a.streams.send_flow_mut();
            flow.max -= flow.room();
        }
        let sent = transmit(&mut a, 2);
        let message = (other, 0, a.streams.send(other).unwrap().offset);
        let case = format!("urgency {urgency}, short of {short:?}: {sent:?}");
        match (short, urgency) {
            (Short::Nothing, 7) => assert_eq!(sent, [(bulk, 0, end + 100), message], "{case}"),
            (Short::Nothing, _) => assert_eq!(sent, [message, (bulk, 0, end + 100)], "{case}"),
            (Short::Credit, _) => assert_eq!(sent, [(bulk, 0, end)], "{case}"),
            (Short::Budget, _) => {
                // As much as the reinjection hold lets go now.
                let [(key, 0, to)] = sent[..] else {
                    panic!("{case}");
                };
                assert!(key == bulk && to <= end, "{case}");
            }
        }
    }
}
