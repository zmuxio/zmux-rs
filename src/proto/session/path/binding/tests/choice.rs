//! Single decisions, on pipes whose rates are given.

use std::time::Duration;

use super::sim::{KIB, MIB, ms};
use crate::proto::session::path_state::PathState;
use crate::proto::session::pipes::INITIAL_RTT;
use crate::proto::session::pipes::SentFrame;
use crate::proto::session::sched::tests::two_pipes;
use crate::proto::session::{PipeEnd, PipeId, Scheduler, SessionCore, StreamKey, TransmitBuf};
use crate::{Change, PipeUpdate};

const SLOW: u64 = 1_000_000;
const QUICK: u64 = 100_000_000;

/// Two pipes with nothing in flight, round trips of 10 ms and no known rate
/// but that of pipe 2, if `second` gives it, and a direction with credit.
fn idle(policy: Scheduler, second: Option<u64>) -> (SessionCore, StreamKey) {
    let (mut core, key) = two_pipes(policy, second, 0);
    let now = core.now;
    for id in [0, 2] {
        while !transmit(&mut core, id).is_empty() {}
        let o = core.out_ref(id).unwrap();
        let (est, sent) = (o.est().clone(), o.sent());
        core.process_ack(id, 0, sent, Duration::ZERO, None, now);
        *core.out_mut(id).unwrap().est_mut() = est;
    }
    let est = core.out_mut(0).unwrap().est_mut();
    *est = PathState::new(INITIAL_RTT, now);
    est.rtt_sample(ms(10), Duration::ZERO, false, now);
    core.streams.send_flow_mut().max = 8 << 20;
    core.streams.send_mut(key).unwrap().max_data = 8 << 20;
    (core, key)
}

/// A direction with `size` bytes to send, bound to pipe 0, whose known rate
/// is `SLOW`; that of pipe 2 is `second`.
fn bound(policy: Scheduler, second: u64, size: usize) -> (SessionCore, StreamKey) {
    let (mut core, key) = idle(policy, Some(second));
    sample(&mut core, 0, SLOW);
    later(&mut core, Duration::from_secs(1));
    assert_eq!(core.write(key, &vec![7; size]).unwrap(), size);
    core.bind(key, 0);
    (core, key)
}

/// Pipe `id` showed `rate` for long enough to be known by it.
fn sample(core: &mut SessionCore, id: u64, rate: u64) {
    let now = core.now;
    core.out_mut(id).unwrap().est_mut().serve(rate, now);
    core.views_changed();
}

fn later(core: &mut SessionCore, time: Duration) {
    let now = core.now + time;
    core.tick(now);
}

/// The pipe the direction is bound to after a judgement.
fn judged(core: &mut SessionCore, key: StreamKey) -> u64 {
    core.judge_bindings();
    core.streams.send(key).unwrap().mp().bound.unwrap()
}

fn update(core: &mut SessionCore, id: u64, priority: u64) {
    let update = PipeUpdate {
        send_priority: Change::Set(priority),
        ..Default::default()
    };
    core.update_pipe(PipeId(id), &update).unwrap();
}

/// Writes one batch on pipe `id` and returns the stream frames in it.
fn transmit(core: &mut SessionCore, id: u64) -> Vec<(u64, u64, bool)> {
    let (now, before) = (core.now, core.out_ref(id).unwrap().sent());
    let mut tx = TransmitBuf::default();
    core.poll_transmit(PipeId(id), now, &mut tx);
    core.pipe_written(PipeId(id), tx.stream_len(), now);
    let frames = core.out_ref(id).unwrap().frames_after(before);
    frames
        .filter_map(|f| match f {
            SentFrame::Stream { off, len, fin, .. } => Some((off, off + len, fin)),
            _ => None,
        })
        .collect()
}

/// A direction moves when the other pipe delivers it earlier at the least
/// than its own does at the most.
#[test]
fn a_direction_moves_for_a_proven_gain() {
    type Setup = fn(&mut SessionCore);
    let cases: [(&str, u64, usize, Setup, bool); 7] = [
        ("bulk", QUICK, 4 * MIB, |_| {}, true),
        ("small", QUICK, KIB, |_| {}, true),
        ("the same rate", SLOW, 4 * MIB, |_| {}, false),
        ("twice the rate", SLOW * 2, 4 * MIB, |_| {}, true),
        (
            "behind the bytes of others",
            SLOW,
            32 * KIB,
            |core| core.set_pipe_unsent(PipeId(0), 1 << 20, core.now),
            true,
        ),
        (
            "unusable pipe",
            QUICK,
            KIB,
            |core| core.remove_pipe(PipeId(0), true, core.now).unwrap(),
            true,
        ),
        (
            "other tier",
            QUICK,
            4 * MIB,
            |core| {
                std::sync::Arc::make_mut(&mut core.config)
                    .scheduling
                    .overflow_delay = Duration::from_secs(10);
                update(core, 2, 200);
            },
            false,
        ),
    ];
    for (name, second, size, setup, moves) in cases {
        let (mut core, key) = bound(Scheduler::Affinity, second, size);
        sample(&mut core, 0, SLOW);
        sample(&mut core, 2, second);
        setup(&mut core);
        assert_eq!(judged(&mut core, key), if moves { 2 } else { 0 }, "{name}");
    }
}

/// Silence alone can prove a pipe slower than another, at a time known
/// before.
#[test]
fn a_direction_leaves_a_silent_pipe_in_time() {
    let (mut core, key) = bound(Scheduler::Affinity, SLOW, MIB);
    core.set_redundant(key, Some(false)).unwrap();
    while !transmit(&mut core, 0).is_empty() {}
    sample(&mut core, 0, SLOW * 2);
    sample(&mut core, 2, SLOW);
    assert_eq!(judged(&mut core, key), 0);
    for _ in 0..1000 {
        let at = core.look_deadline().expect("more to look at");
        core.tick(at);
        core.look_timeout(at);
        if core.streams.send(key).unwrap().mp().bound == Some(2) {
            return;
        }
    }
    panic!("still bound to the silent pipe");
}

/// Copies of its data measure a pipe of unknown service for a direction that
/// waits for its own; the direction stays meanwhile.
#[test]
fn copies_measure_a_pipe_of_unknown_service() {
    let cases = [
        ("unknown", false, 4 * MIB, 50, true),
        ("known", true, 4 * MIB, 50, false),
        ("little under way and to send", false, 2 * KIB, 50, false),
        ("no copies allowed", false, 4 * MIB, 0, false),
    ];
    for (name, known, size, percent, tries) in cases {
        let (mut core, key) = idle(Scheduler::Affinity, None);
        std::sync::Arc::make_mut(&mut core.config)
            .datagram
            .copy_budget_percent = percent;
        sample(&mut core, 0, SLOW);
        if known {
            sample(&mut core, 2, SLOW);
        }
        core.set_redundant(key, Some(false)).unwrap();
        assert_eq!(core.write(key, &vec![7; size]).unwrap(), size);
        core.bind(key, 0);
        assert_ne!(transmit(&mut core, 0).len(), 0);
        let offset = core.streams.send(key).unwrap().offset;
        later(&mut core, super::super::JUDGE_EVERY);
        assert_eq!(judged(&mut core, key), 0, "{name}");
        assert_eq!(core.trial_ready(2, 0), tries, "{name}");
        if !tries {
            continue;
        }
        assert!(core.wants_write(PipeId(2)));
        let train = transmit(&mut core, 2);
        assert!(!train.is_empty() && train.iter().all(|&(_, end, _)| end <= offset));
        assert_eq!(core.streams.send(key).unwrap().offset, offset);
        let bytes: u64 = train.iter().map(|(from, to, _)| to - from).sum();
        let o = core.out_ref(2).unwrap();
        assert_eq!(o.evidence().unwrap().trial_flight, bytes);
        // The copies answer for nothing.
        assert_eq!(o.answered_frames().count(), 0);
        let now = core.now;
        core.pipe_ended(PipeId(0), PipeEnd::Eof, now);
        let lost = &core.streams.send(key).unwrap().mp().lost;
        assert!(lost.contains(0, offset), "{lost:?} of {offset}");
    }
}

/// A direction left its first data on another pipe. Copies measure the one
/// it is bound to, unless new data does.
#[test]
fn copies_measure_the_bound_pipe_when_no_new_data_can_go() {
    for credit in [false, true] {
        let (mut core, key) = idle(Scheduler::Affinity, None);
        std::sync::Arc::make_mut(&mut core.config)
            .test_hooks
            .unpaced = true;
        sample(&mut core, 0, SLOW);
        core.set_redundant(key, Some(false)).unwrap();
        let first = MIB / 32;
        assert_eq!(core.write(key, &vec![7; first]).unwrap(), first);
        core.bind(key, 0);
        while !transmit(&mut core, 0).is_empty() {}
        assert_eq!(core.streams.send(key).unwrap().demand(), 0);
        core.bind(key, 2);
        if !credit {
            let send = core.streams.send_mut(key).unwrap();
            send.max_data = send.offset;
        }
        core.write(key, &vec![7; MIB]).unwrap();
        later(&mut core, super::super::JUDGE_EVERY);
        assert_eq!(judged(&mut core, key), 2);
        assert_eq!(core.trial_ready(2, 0), !credit, "credit {credit}");
    }
}

/// The pipe a direction moves to may have nothing else to send.
#[test]
fn a_move_gives_the_pipe_a_write_opportunity() {
    let (mut core, key) = bound(Scheduler::Affinity, QUICK, 4 * MIB);
    assert!(!core.wants_write(PipeId(2)));
    assert_eq!(judged(&mut core, key), 2);
    assert!(core.wants_write(PipeId(2)));
}

/// A better tier takes a direction once it has room, looked at again in
/// a moment.
#[test]
fn a_better_tier_takes_what_it_has_room_for() {
    let (mut core, key) = bound(Scheduler::Affinity, SLOW, MIB);
    sample(&mut core, 0, QUICK);
    update(&mut core, 0, 200);
    std::sync::Arc::make_mut(&mut core.config)
        .scheduling
        .overflow_delay = ms(1500);
    let load = core.open(crate::proto::frame::Dir::Bidi).unwrap();
    core.streams.send_mut(load).unwrap().max_data = 8 << 20;
    let bytes = vec![7; 2 * MIB];
    assert_eq!(core.write(load, &bytes).unwrap(), bytes.len());
    core.bind(load, 2);
    assert_eq!(judged(&mut core, key), 0, "moved to a full tier");
    core.streams.send_mut(load).unwrap().mp_mut().bound = None;
    core.sync_credit(load);
    assert_eq!(judged(&mut core, key), 0, "judged again too soon");
    later(&mut core, super::super::JUDGE_EVERY);
    assert_eq!(judged(&mut core, key), 2, "the better tier has room");
}

/// Nothing is looked at while nothing is in flight.
#[test]
fn an_acknowledgement_of_everything_stops_the_looks() {
    let (mut core, key) = bound(Scheduler::Affinity, SLOW, 256);
    core.set_redundant(key, Some(false)).unwrap();
    assert_eq!(transmit(&mut core, 0).len(), 1);
    assert!(core.look_deadline().is_some());
    let sent = core.out_ref(0).unwrap().sent();
    core.process_ack(0, 0, sent, Duration::ZERO, None, core.now);
    assert_eq!(core.look_deadline(), None);
}

/// What a much slower pipe holds goes out once more, with the FIN, unless
/// it arrives earlier anyway or the direction has something else to do.
#[test]
fn a_direction_leaves_a_slow_pipe() {
    struct Case {
        policy: Scheduler,
        usable: bool,
        /// New data, and the credit for it.
        new: (usize, u64),
        near: Duration,
        leaves: bool,
    }
    let case = |policy, usable, new, near, leaves| Case {
        policy,
        usable,
        new,
        near: Duration::from_secs(near),
        leaves,
    };
    let (affinity, spread) = (Scheduler::Affinity, Scheduler::SpreadEta);
    for (i, c) in [
        case(affinity.clone(), true, (0, 0), 0, true),
        // The slow pipe delivers first.
        case(affinity.clone(), true, (0, 0), 100, false),
        case(affinity, false, (0, 0), 0, false),
        case(spread.clone(), true, (0, 0), 0, true),
        case(spread.clone(), true, (100, 100), 0, false),
        case(spread.clone(), true, (100, 99), 0, true),
        case(spread.clone(), true, (MIB, 16 << 10), 0, false),
        case(spread, true, (MIB, (16 << 10) - 1), 0, true),
    ]
    .into_iter()
    .enumerate()
    {
        let (mut core, key) = bound(c.policy, QUICK, 8 * KIB);
        std::sync::Arc::make_mut(&mut core.config)
            .scheduling
            .spread_chunk = 16 << 10;
        update(&mut core, 2, 200);
        core.set_redundant(key, Some(false)).unwrap();
        let mut sent = transmit(&mut core, 0);
        let end = sent.last().expect("sent on pipe 0").1;
        let (new, credit) = c.new;
        if new == 0 {
            core.finish(key).unwrap();
            sent = transmit(&mut core, 0);
            assert_eq!(sent, [(end, end, true)], "a FIN of its own");
        } else {
            core.streams.send_mut(key).unwrap().max_data = end + credit;
            core.write(key, &vec![7; new]).unwrap();
        }
        update(&mut core, 2, 0);
        update(&mut core, 0, 0);
        core.bind(key, 2);
        if !c.usable {
            let now = core.now;
            core.suspect(2, now);
        }
        sample(&mut core, 0, 1600);
        let now = core.now;
        let est = core.out_mut(2).unwrap().est_mut();
        let (srtt, rttvar, rate) = (est.srtt, est.rttvar, est.rate());
        *est = PathState::new(INITIAL_RTT, now);
        est.rtt_sample(c.near, Duration::ZERO, false, now);
        (est.srtt, est.rttvar) = (srtt, rttvar);
        est.serve(rate, now);
        core.views_changed();
        core.leave_slow(key);
        let run = core.streams.send(key).unwrap().mp().leaving;
        let run = run.map(|r| (r.target, r.start, r.end));
        assert_eq!(run, c.leaves.then_some((2, 0, end)), "case {i}");
        if !c.leaves {
            continue;
        }
        if i % 2 == 0 {
            let copies = transmit(&mut core, 2);
            assert_eq!(copies.first(), Some(&(0, end, new == 0)), "case {i}");
            continue;
        }
        // Lost with the slow pipe before the copies went: all goes again.
        let now = core.now;
        core.pipe_ended(PipeId(0), PipeEnd::Eof, now);
        let m = core.streams.send(key).unwrap().mp();
        assert!(m.leaving.is_none() && m.lost.contains(0, end), "case {i}");
    }
}

#[test]
fn bound_copy_and_spreading_stop_waiting_at_the_same_deadline() {
    for bound_copy in [false, true] {
        let policy = if bound_copy {
            Scheduler::SpreadRoundRobin
        } else {
            Scheduler::SpreadEta
        };
        let (mut core, key) = two_pipes(policy, Some(SLOW), 256);
        let now = core.now;
        let mad = core.mp().peer_mad();
        let fast = core.out_mut(0).unwrap();
        fast.batch_sent(0, 512, 1, Some(512), 0);
        fast.written(0, 512);
        fast.mp_batch_sent(0, true, None, now, &[]);
        fast.limit(now);
        fast.limiter_parts().unwrap().0.hold();
        let due = now + fast.stall_cost(mad, now);
        if bound_copy {
            let send = core.streams.send_mut(key).unwrap();
            send.mp_mut().leaving = Some(super::super::Leaving {
                target: 0,
                urgency: 3,
                start: 0,
                end: 512,
            });
        }
        let est = core.out_mut(2).unwrap().est_mut();
        est.srtt = ms(200);
        core.views_changed();
        let allowed = |c: &SessionCore| c.stream_on_pipe(&c.decision(2, Some(0), c.gate()), key);
        core.tick(due.checked_sub(ms(1)).unwrap());
        assert!(!allowed(&core), "before deadline, bound copy {bound_copy}");
        core.tick(due);
        assert!(allowed(&core), "at deadline, bound copy {bound_copy}");
    }
}

#[test]
fn retiring_a_stream_removes_its_pending_move() {
    let (mut core, key) = bound(Scheduler::Affinity, QUICK, 8 * KIB);
    update(&mut core, 2, 200);
    core.set_redundant(key, Some(false)).unwrap();
    assert_eq!(transmit(&mut core, 0).first().map(|f| f.0), Some(0));
    update(&mut core, 2, 0);
    core.bind(key, 2);
    sample(&mut core, 0, 1600);
    core.leave_slow(key);
    assert_eq!(core.next_leaving(2, 0).map(|(_, k)| k), Some(key));
    core.retire_stream(key);
    assert!(core.next_leaving(2, 0).is_none());
}
