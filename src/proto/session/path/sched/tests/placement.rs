use super::{FAST, MS, confirm_data_lane, setup_paths, takes, two_pipes};
#[cfg(all(feature = "tokio", not(loom)))]
use crate::driver::engine::{Calls, Outbound};
use crate::proto::frame::Dir;
#[cfg(all(feature = "tokio", not(loom)))]
use crate::proto::session::Framing;
use crate::proto::session::lanes::LanePlace;
use crate::proto::session::policy::{FrameInfo, Pick, PickAnswer, PickRequest, PipeSnapshot};
use crate::proto::session::{PipeId, PipeWrite, Scheduler, SessionCore, StreamKey, TransmitBuf};

struct Miss;

impl Pick for Miss {
    fn pick(&self, _: &[FrameInfo], _: &[PipeSnapshot], out: &mut [PickAnswer]) {
        out.fill(PickAnswer::Pipe {
            index: usize::MAX,
            bytes: 0,
        });
    }
}

fn blocked(core: &mut SessionCore, key: StreamKey) {
    confirm_data_lane(core, 0);
    let lanes = core.out_mut(0).unwrap().lanes_mut().unwrap();
    lanes.note(key);
    lanes.bind_batch(1, 10);
    core.streams.touch(key);
    let now = core.now;
    core.pipe_write(
        PipeId(0).lane(1),
        PipeWrite::returned(now, now, 0, true),
        now,
    );
}

fn lower(core: &mut SessionCore, id: u64) {
    core.update_pipe(
        PipeId(id),
        &crate::PipeUpdate {
            send_priority: crate::Change::Set(1),
            ..Default::default()
        },
    )
    .unwrap();
}

#[test]
fn blocked_direction_allows_a_peer_then_age_overflow() {
    for policy in [
        Scheduler::SpreadEta,
        Scheduler::Affinity,
        Scheduler::SessionAffinity,
        Scheduler::SpreadRateWeighted,
        Scheduler::SpreadRoundRobin,
    ] {
        let (mut c, k) = two_pipes(policy.clone(), Some(FAST / 10), 128);
        blocked(&mut c, k);
        assert!(!takes(&c, 0, k), "{policy:?}");
        assert!(takes(&c, 2, k), "{policy:?}");
        lower(&mut c, 2);
        assert!(!takes(&c, 2, k), "{policy:?}");
        c.tick(c.now + c.config.scheduling.overflow_delay);
        assert!(takes(&c, 2, k), "{policy:?}");
    }
}

#[test]
fn only_writable_directions_earn_shares() {
    for policy in [Scheduler::SpreadRateWeighted, Scheduler::SpreadRoundRobin] {
        let ((mut c, k), _) = setup_paths(policy, Some(FAST), 128, true);
        blocked(&mut c, k);
        let gate = c.gate().unwrap();
        c.round_robin_commit(2, k, &gate);
        assert_eq!(c.out_ref(0).unwrap().rr_current().to_bits(), 0f64.to_bits());
        assert_eq!(
            c.out_ref(2).unwrap().rr_current().to_bits(),
            (-0.5f64).to_bits()
        );
    }
}

#[test]
fn mixed_demand_reserves_active_room_once() {
    let ((mut c, k), _) = setup_paths(Scheduler::SpreadEta, Some(FAST), 32000, true);
    lower(&mut c, 4);
    std::sync::Arc::make_mut(&mut c.config)
        .scheduling
        .overflow_delay = 2 * MS;
    c.set_stream_scheduler(k, Some(Scheduler::SessionAffinity))
        .unwrap();
    let other = c.open(Dir::Bidi).unwrap();
    c.write(other, &[7; 100]).unwrap();
    assert!(takes(&c, 4, k));
    assert!(!takes(&c, 4, other));

    // Credit only reaches the first, now flexible, direction.
    c.set_stream_scheduler(k, None).unwrap();
    c.set_stream_scheduler(other, Some(Scheduler::SessionAffinity))
        .unwrap();
    c.write(other, &vec![7; 32_000]).unwrap();
    c.streams.send_flow_mut().max = 32_000;
    assert!(!takes(&c, 4, other));
}

#[test]
fn a_refused_idle_lane_has_no_stall() {
    let (mut c, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
    confirm_data_lane(&mut c, 0);
    let now = c.now;
    c.pipe_write(
        PipeId(0).lane(1),
        PipeWrite::returned(now, now, 0, true),
        now,
    );
    c.refresh_waiting();
    assert!(c.out_ref(0).unwrap().write_stall(|| None).is_none());
}

#[test]
fn session_affinity_returns_the_copy_lane_at_handoff() {
    let (mut c, k) = two_pipes(Scheduler::SessionAffinity, Some(FAST), 128);
    let p = PipeId(0);
    c.set_pipe_lanes(p, true);
    confirm_data_lane(&mut c, 0);
    c.set_redundant(k, Some(true)).unwrap();
    let mut b = TransmitBuf::default();
    c.poll_transmit(p, c.now, &mut b);
    assert!(!b.is_empty());
    assert_eq!(c.copy_lane(p), Some(1));
    assert!(!c.copies_queued(2, 0));
    c.poll_transmit(p.lane(1), c.now, &mut b);
    assert!(!b.is_empty());
    assert_eq!(c.copy_lane(p), None);
    assert!(c.ledger().unwrap().copies() >= 128);
}

/// A copy only borrows the data lane. A direction on lane 0 that went on there
/// meanwhile would never leave it.
#[test]
fn a_direction_leaves_lane_zero_while_a_copy_borrows_the_data_lane() {
    let (mut c, k) = two_pipes(Scheduler::SessionAffinity, Some(FAST), 128);
    let p = PipeId(0);
    confirm_data_lane(&mut c, 0);
    let lanes = c.out_mut(0).unwrap().lanes_mut().unwrap();
    lanes.note(k);
    lanes.bind_batch(0, 10);
    let waits =
        |c: &SessionCore| c.lane_place(c.out_ref(0).unwrap(), k) == LanePlace::Wait { open: false };
    assert_eq!(c.lane_bindings(p), [(0, k)]);
    assert!(waits(&c));
    let lanes = c.out_mut(0).unwrap().lanes_mut().unwrap();
    assert_eq!(lanes.find_copy_lane(), Some(1));
    assert!(waits(&c), "the copies have the only data lane");
}

/// Later work waits behind a whole batch. Before a rate is known it is short on
/// every driver, but for a carrier with lanes that bounds its own queue: there
/// a short one would leave packets partly filled.
#[cfg(all(feature = "tokio", not(loom)))]
#[test]
fn the_first_batch_is_short_where_later_work_waits_behind_it() {
    const SIZE: usize = 12 << 10;
    for (name, calls, [low_water, lanes], rate, whole) in [
        ("tokio tcp", Calls::NonBlocking, [true, false], None, false),
        ("blocking tcp", Calls::Blocking, [true, false], None, false),
        (
            "no low water",
            Calls::NonBlocking,
            [false, true],
            None,
            false,
        ),
        (
            "one bounded stream",
            Calls::Bounded,
            [true, false],
            None,
            false,
        ),
        ("bounded lanes", Calls::Bounded, [true, true], None, true),
        (
            "slow lanes",
            Calls::Bounded,
            [true, true],
            Some(1000),
            false,
        ),
        (
            "fast tcp",
            Calls::NonBlocking,
            [true, false],
            Some(FAST),
            true,
        ),
    ] {
        let (mut c, k) = two_pipes(Scheduler::SpreadRoundRobin, Some(FAST), SIZE);
        let (p, now) = (PipeId(0), c.now);
        c.set_pipe_low_water(p, low_water);
        c.set_pipe_lanes(p, lanes);
        // The other pipe takes nothing.
        c.pipe_write(PipeId(2), PipeWrite::returned(now, now, 0, true), now);
        let est = c.out_mut(0).unwrap().est_mut();
        *est = super::PathState::new(super::INITIAL_RTT, now);
        est.rtt_sample(10 * MS, super::Duration::ZERO, false, now);
        if let Some(rate) = rate {
            est.serve(rate, now);
        }
        c.views_changed();
        let shown = c.out_ref(0).unwrap().est().service(now).sure() > 0.0;
        assert_eq!(shown, rate.is_some(), "{name}");
        let mut out = Outbound::new(Framing::ByteStream, calls);
        assert!(out.take_batch(&mut c, p, now, false), "{name}");
        let (sent, left) = {
            let send = c.streams.send(k).unwrap();
            (send.offset, send.buf.len())
        };
        if whole {
            assert_eq!(left, 0, "{name}");
        } else {
            let batch = out.left();
            assert!(sent > 0 && batch <= 4 << 10, "{name}: {batch}, {sent}");
        }
    }
}

#[test]
fn primary_ack_unlinks_the_queued_copy() {
    let (mut c, k) = two_pipes(Scheduler::SpreadEta, Some(FAST), 128);
    c.set_redundant(k, Some(true)).unwrap();
    let mut b = TransmitBuf::default();
    c.poll_transmit(PipeId(0), c.now, &mut b);
    assert!(c.copies_queued(2, 0));
    let end = c.out_ref(0).unwrap().sent();
    c.process_ack(0, 0, end, MS, None, c.now + MS);
    assert!(!c.copies_queued(2, 0));
    assert_eq!(c.ledger().unwrap().copies(), 0);
}

#[test]
fn reinjection_uses_a_writable_lane() {
    let (mut c, k) = two_pipes(Scheduler::SpreadEta, Some(FAST / 10), 128);
    blocked(&mut c, k);
    c.streams.send_mut(k).unwrap().mp_mut().lost.insert(0, 128);
    c.sync_credit(k);
    assert!(takes(&c, 2, k));
}

#[test]
fn grant_is_applied_before_encoding() {
    struct One;
    impl Pick for One {
        fn pick(&self, _: &[FrameInfo], _: &[PipeSnapshot], out: &mut [PickAnswer]) {
            out.fill(PickAnswer::Pipe { index: 0, bytes: 1 });
        }
    }
    let (mut c, k) = two_pipes(Scheduler::Custom(std::sync::Arc::new(One)), Some(FAST), 128);
    c.features.preamble = false;
    assert!(!takes(&c, 0, k));
    let mut req = PickRequest::default();
    assert!(c.take_pick(&mut req));
    req.run();
    c.answer_pick(&req);
    let mut b = TransmitBuf::default();
    c.poll_transmit(PipeId(0), c.now, &mut b);
    assert_eq!(c.streams.send(k).unwrap().offset, 1);
}

#[test]
fn ack_limited_reinjection_waits_only_while_healthy() {
    let (mut c, k) = two_pipes(Scheduler::SpreadEta, Some(FAST), 512);
    super::slow_second(&mut c, FAST, 200 * MS);
    let now = c.now;
    let mad = c.mp().peer_mad();
    let o = c.out_mut(0).unwrap();
    o.batch_sent(0, 512, 1, Some(512), 0);
    o.written(0, 512);
    o.mp_batch_sent(0, true, None, now, &[]);
    o.limit(now);
    o.limiter_parts().unwrap().0.hold();
    let due = now + o.stall_cost(mad, now);
    c.streams.send_mut(k).unwrap().mp_mut().lost.insert(0, 512);
    c.sync_credit(k);
    assert!(!takes(&c, 2, k));
    c.tick(due.checked_sub(MS).unwrap());
    assert!(!takes(&c, 2, k));
    c.tick(due);
    assert!(takes(&c, 2, k));
}

#[test]
fn blocked_carrier_does_not_wait_for_ack() {
    let (mut c, k) = two_pipes(Scheduler::SpreadEta, Some(FAST), 512);
    super::slow_second(&mut c, FAST, 200 * MS);
    let now = c.now;
    let o = c.out_mut(0).unwrap();
    o.batch_sent(0, 512, 1, Some(512), 0);
    o.written(0, 512);
    o.mp_batch_sent(0, true, None, now, &[]);
    o.limit(now);
    o.limiter_parts().unwrap().0.hold();
    c.pipe_write(PipeId(0), PipeWrite::returned(now, now, 0, true), now);
    c.streams.send_mut(k).unwrap().mp_mut().lost.insert(0, 512);
    c.sync_credit(k);
    assert!(takes(&c, 2, k));
}

#[test]
fn copy_turn_cannot_be_spent_on_fresh_data() {
    let (mut c, k) = two_pipes(Scheduler::SessionAffinity, Some(FAST), 128);
    let p = PipeId(0);
    c.set_pipe_lanes(p, true);
    confirm_data_lane(&mut c, 0);
    c.out_mut(0).unwrap().set_low_water(true);
    c.set_redundant(k, Some(true)).unwrap();
    let mut b = TransmitBuf::default();
    c.poll_transmit(p, c.now, &mut b);
    assert_eq!(c.copy_lane(p), Some(1));
    let other = c.open(Dir::Bidi).unwrap();
    c.write(other, &[5; 128]).unwrap();
    c.poll_transmit(p.lane(1), c.now, &mut b);
    assert!(!b.is_empty());
    assert_eq!(c.streams.send(other).unwrap().offset, 0);
    c.pipe_written(p.lane(1), b.stream_len(), c.now);
    c.poll_transmit(p.lane(1), c.now, &mut b);
    assert!(c.streams.send(other).unwrap().offset > 0);
}

#[test]
fn probe_is_covered_at_its_record_boundary() {
    use crate::proto::session::transmit::RecordWrite;
    let (mut c, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
    let now = c.now;
    let o = c.out_mut(0).unwrap();
    let base = o.sent();
    let mut records = [RecordWrite::default(); 2];
    records[0].end = 4;
    records[1].end = 100;
    o.ping_written(0);
    o.batch_sent(0, 100, 2, Some(100), 0);
    o.mp_batch_sent(0, true, None, now, &records);
    assert_eq!(
        o.pings_acked(0, base + 4, true, None).0,
        Some(o.pings_sent())
    );
}

#[test]
fn acknowledgement_only_lifts_the_advancing_pipes_hold() {
    use crate::proto::frame::{PipeAck, PipeAckEntry};
    let (mut c, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
    let now = c.now;
    for id in [0, 2] {
        let o = c.out_mut(id).unwrap();
        o.join_proven(now);
        o.batch_sent(0, 64, 1, Some(64), 0);
        o.mp_batch_sent(0, true, None, now, &[]);
    }
    for id in [0, 2] {
        let position = c.out_ref(id).unwrap().sent();
        let entry = PipeAckEntry {
            pipe_id: id,
            lane: 0,
            position,
            ack_delay: 0,
        };
        c.on_pipe_ack(&PipeAck::new(&[entry]), now).unwrap();
        assert!(c.out_ref(id).unwrap().reinject_hold_after(now).is_none());
        if id == 0 {
            assert!(c.out_ref(2).unwrap().reinject_hold_after(now).is_some());
        }
    }
}

#[test]
fn copy_lane_has_its_own_reported_queue_room() {
    let (mut c, k) = two_pipes(Scheduler::SessionAffinity, Some(FAST), 128);
    let p = PipeId(0);
    c.set_pipe_lanes(p, true);
    confirm_data_lane(&mut c, 0);
    c.set_redundant(k, Some(true)).unwrap();
    let mut b = TransmitBuf::default();
    c.poll_transmit(p, c.now, &mut b);
    c.pipe_written(p, b.stream_len(), c.now);
    c.set_pipe_unsent(p, c.notsent_lowat(p), c.now);
    c.set_pipe_unsent(p.lane(1), 0, c.now);
    assert_eq!(c.pacing_room(0, c.now), Some(0));
    assert!(c.wants_write(p.lane(1)));
    c.poll_transmit(p.lane(1), c.now, &mut b);
    assert!(!b.is_empty());
    assert_eq!(c.copy_lane(p), None);
    assert!(c.out_ref(0).unwrap().limiter_held());
}

#[test]
fn a_write_call_on_a_data_lane_tracks_pipe_progress() {
    let (mut c, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
    let p = PipeId(0);
    let now = c.now;
    confirm_data_lane(&mut c, 0);
    c.pipe_write(p.lane(1), PipeWrite::started(now, 123), now);
    c.pipe_write(
        PipeId(2),
        PipeWrite::returned(now, now + MS, 1, false),
        now + MS,
    );
    let stall = |c: &SessionCore| {
        c.out_ref(0)
            .unwrap()
            .write_stall(|| None)
            .map(|s| (s.from, s.bytes))
    };
    assert_eq!(stall(&c), Some((now, 123)));
    c.pipe_write(
        p,
        PipeWrite::returned(now, now + 2 * MS, 1, false),
        now + 2 * MS,
    );
    assert_eq!(stall(&c), Some((now + 2 * MS, 123)));
    c.pipe_write(
        p.lane(1),
        PipeWrite::returned(now, now + 3 * MS, 123, false),
        now + 3 * MS,
    );
    assert_eq!(stall(&c), None);
}

#[test]
fn only_the_selected_writer_opens_a_lane() {
    let mut cfg = super::config(Scheduler::SessionAffinity);
    cfg.multipath.max_lanes = 4u64.try_into().unwrap();
    let ((mut c, k), _) = super::setup_configured_paths(cfg, Some(FAST), 128, false);
    let p = PipeId(0);
    for id in [p, PipeId(2)] {
        c.set_pipe_lanes(id, true);
    }
    let mut b = TransmitBuf::default();
    c.poll_transmit(PipeId(2), c.now, &mut b);
    assert!(c.out_ref(2).unwrap().lanes().is_none());
    confirm_data_lane(&mut c, 0);
    let other = c.open(Dir::Bidi).unwrap();
    let lanes = c.out_mut(0).unwrap().lanes_mut().unwrap();
    lanes.note(other);
    lanes.bind_batch(1, 1);
    c.pipe_write(PipeId(2), PipeWrite::returned(c.now, c.now, 0, true), c.now);
    assert!(c.wants_write(p));
    assert!(
        c.out_ref(0)
            .unwrap()
            .lanes()
            .unwrap()
            .unconfirmed()
            .is_none()
    );
    c.poll_transmit(p, c.now, &mut b);
    assert_eq!(
        c.out_ref(0).unwrap().lanes().unwrap().unconfirmed(),
        Some(2)
    );
    assert_eq!(c.streams.send(k).unwrap().offset, 0);
}

#[test]
fn a_custom_miss_spends_one_chunk_across_records() {
    let (mut c, k) = two_pipes(
        Scheduler::Custom(std::sync::Arc::new(Miss)),
        Some(FAST),
        64 * 1024,
    );
    let chunk = c.config.scheduling.spread_chunk as u64;
    assert!(!takes(&c, 0, k));
    let mut req = PickRequest::default();
    assert!(c.take_pick(&mut req));
    req.run();
    c.answer_pick(&req);
    let target = PipeId(c.binding_choice(k).unwrap());
    c.set_pipe_low_water(target, true);
    c.out_mut(target.0).unwrap().set_max_record(1024);
    let mut b = TransmitBuf::default();
    c.poll_transmit(target, c.now, &mut b);
    assert!(b.records().len() > 1);
    assert_eq!(c.streams.send(k).unwrap().offset, chunk);
    assert!(c.wants_pick());
}

#[test]
fn delivered_lanes_leave_the_placement_snapshot() {
    let (mut c, k) = two_pipes(
        Scheduler::Custom(std::sync::Arc::new(Miss)),
        Some(FAST),
        128,
    );
    confirm_data_lane(&mut c, 0);
    let now = c.now;
    let o = c.out_mut(0).unwrap();
    let base = o.sent();
    for (lane, bytes) in [(1, 1024), (0, 1 << 20)] {
        o.batch_sent(lane, bytes, 1, Some(bytes), 0);
        o.written(lane, bytes);
        o.mp_batch_sent(lane, true, None, now, &[]);
    }
    c.process_ack(0, 0, base + (1 << 20), MS, None, now + MS);
    assert!(!takes(&c, 0, k));
    let mut req = PickRequest::default();
    assert!(c.take_pick(&mut req));
    let p = req.pipes.iter().find(|p| p.pipe == PipeId(0)).unwrap();
    assert_eq!(p.bytes_in_flight, 1024);
    assert_eq!(p.bytes_ahead, 0);
}

#[test]
fn partial_ack_rearms_a_waiting_writer() {
    let (mut c, k) = two_pipes(Scheduler::SpreadEta, Some(FAST), 512);
    super::slow_second(&mut c, FAST, 200 * MS);
    let now = c.now;
    let o = c.out_mut(0).unwrap();
    let base = o.sent();
    o.batch_sent(0, 512, 1, Some(512), 0);
    o.written(0, 512);
    o.mp_batch_sent(0, true, None, now, &[]);
    o.limit(now);
    o.limiter_parts().unwrap().0.hold();
    c.streams.send_mut(k).unwrap().mp_mut().lost.insert(0, 512);
    c.sync_credit(k);
    assert!(!takes(&c, 2, k));
    assert!(!c.out_ref(0).unwrap().placement_wait().get());
    let mut b = TransmitBuf::default();
    c.poll_transmit(PipeId(2), now, &mut b);
    assert!(c.out_ref(0).unwrap().placement_wait().get());
    let advanced = now + 6 * MS;
    c.tick(advanced);
    c.process_ack(0, 0, base + 1, MS, None, advanced);
    let mad = c.mp().peer_mad();
    let o = c.out_mut(0).unwrap();
    o.limiter_parts().unwrap().0.hold();
    let due = advanced + o.stall_cost(mad, now);
    assert!(o.placement_wait().get());
    assert_eq!(c.mp_deadline(), Some(due));
    c.process_ack(0, 0, base + 512, MS, None, advanced + MS);
    assert!(!c.out_ref(0).unwrap().placement_wait().get());
}

#[test]
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
fn take_batch_arms_the_only_waiting_direction() {
    use crate::driver::engine::{Calls, Outbound};
    let (mut c, key) = two_pipes(Scheduler::SpreadEta, Some(FAST), 512);
    super::slow_second(&mut c, FAST, 200 * MS);
    let now = c.now;
    let mad = c.mp().peer_mad();
    let fast = c.out_mut(0).unwrap();
    fast.batch_sent(0, 512, 1, Some(512), 0);
    fast.written(0, 512);
    fast.mp_batch_sent(0, true, None, now, &[]);
    fast.limit(now);
    fast.limiter_parts().unwrap().0.hold();
    let due = now + fast.stall_cost(mad, now);
    let mut out = Outbound::new(super::BS, Calls::Blocking);
    assert!(!out.take_batch(&mut c, PipeId(2), now, false));
    assert_eq!(c.mp_deadline(), Some(due));
    // Losing the reverse direction suspends failure detection, but
    // cannot suspend the decision to use the slower writer.
    for inbound in c.atts.inps_mut() {
        inbound.end();
    }
    assert!(!c.atts.any_in_live());
    assert_eq!(c.mp_deadline(), Some(due));
    c.handle_timeout(due);
    assert!(out.take_batch(&mut c, PipeId(2), due, false));
    assert!(c.streams.send(key).unwrap().offset > 0);
}

#[test]
fn short_preamble_grant_is_a_single_miss() {
    use crate::proto::session::Preamble;
    for assigned in [false, true] {
        let (mut c, _) = two_pipes(Scheduler::Custom(std::sync::Arc::new(Miss)), Some(FAST), 0);
        let key = c
            .open_with(Dir::Bidi, &Preamble::new().with_info(vec![4; 16]))
            .unwrap();
        c.write(key, &[7; 128]).unwrap();
        if assigned {
            c.assign_id(key);
        }
        assert!(!takes(&c, 0, key));
        let mut req = PickRequest::default();
        assert!(c.take_pick(&mut req));
        req.run();
        req.answers.fill(PickAnswer::Pipe { index: 0, bytes: 1 });
        c.answer_pick(&req);
        assert_eq!(c.mp().picks().counts(), (1, 0));
        let p = PipeId(c.binding_choice(key).unwrap());
        c.poll_transmit(p, c.now, &mut TransmitBuf::default());
        assert!(c.streams.send(key).unwrap().offset > 1);
        assert_eq!(c.mp().picks().counts(), (1, 0));
    }
}

#[test]
fn paced_placement_uses_one_representative() {
    let mut visits = Vec::new();
    for count in [1, 100, 1000] {
        let mut cfg = super::config(Scheduler::SessionAffinity);
        cfg.max_incoming_streams = 1000;
        let ((mut c, _), _) = super::setup_configured_paths(cfg, Some(FAST), 128, false);
        c.streams.peer_limits(8 << 20, [1000; 2]);
        super::more_streams(&mut c, count - 1, 128);
        let now = c.now;
        let o = c.out_mut(0).unwrap();
        o.limit(now);
        o.limiter_parts().unwrap().0.hold();
        let d = c.decision(2, Some(0), c.gate());
        super::PLACEMENTS.set(0);
        assert!(!c.any_stream_on(&d, true));
        visits.push(super::PLACEMENTS.get());
        confirm_data_lane(&mut c, 2);
        lower(&mut c, 2);
        let d = c.decision(2, Some(1), c.gate()).for_writer();
        super::PLACEMENTS.set(0);
        assert!(!c.any_stream_on(&d, true));
        assert_eq!(super::PLACEMENTS.get(), 1);
    }
    assert_eq!(visits, [1, 1, 1]);
}

#[test]
fn copy_ack_visits_only_its_own_queue_entries() {
    let mut visits = Vec::new();
    for count in [1, 100, 1000] {
        let mut cfg = super::config(Scheduler::SpreadEta);
        cfg.max_incoming_streams = 1000;
        let ((mut c, key), _) = super::setup_configured_paths(cfg, Some(FAST), 1, false);
        c.streams.peer_limits(8 << 20, [1000; 2]);
        let rest = super::more_streams(&mut c, count - 1, 1);
        let gate = c.gate();
        let middle = rest.get(count / 2).copied().unwrap_or(key);
        for k in std::iter::once(key).chain(rest) {
            c.set_redundant(k, Some(true)).unwrap();
            c.streams.send_mut(k).unwrap().offset = 1;
            c.copy_chunk(0, k, (0, 1, false), gate.as_ref());
        }
        assert_eq!(c.ledger().unwrap().copies(), count as u64);
        c.streams.send_mut(middle).unwrap().mp_mut().ack(0, 1);
        super::COPY_VISITS.set(0);
        c.prune_copies(middle);
        visits.push(super::COPY_VISITS.get());
        assert_eq!(c.copies_queued(2, 0), count > 1);
        c.unsettle(2);
        assert!(!c.copies_queued(2, 0));
    }
    assert_eq!(visits, [1, 1, 1]);
}

#[test]
fn growing_preamble_invalidates_a_short_grant() {
    use crate::proto::session::Preamble;
    let (mut c, _) = two_pipes(Scheduler::Custom(std::sync::Arc::new(Miss)), Some(FAST), 0);
    let key = c
        .open_with(Dir::Bidi, &Preamble::new().with_info(vec![4; 16]))
        .unwrap();
    c.write(key, &[7; 128]).unwrap();
    let bytes = c.preamble_len(key) as u64;
    assert!(!takes(&c, 0, key));
    let mut req = PickRequest::default();
    assert!(c.take_pick(&mut req));
    req.run();
    req.answers.fill(PickAnswer::Pipe { index: 0, bytes });
    c.answer_pick(&req);
    assert_eq!(c.mp().picks().counts(), (0, 1));
    c.set_peer_priority(key, crate::Priority::new(5, true).unwrap())
        .unwrap();
    assert!(c.preamble_len(key) as u64 > bytes);
    assert_eq!(c.mp().picks().counts(), (1, 1));
    let expected = c.preamble_len(key);
    c.assign_id(key);
    assert_eq!(c.streams.send(key).unwrap().preamble_left, expected);
}

#[test]
fn a_carrier_that_shows_its_queue_keeps_the_limiter() {
    let (mut c, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 128);
    let now = c.now;
    let o = c.out_mut(0).unwrap();
    o.limit(now);
    let saved = std::ptr::from_ref(o.limiter().unwrap());
    for on in [true, false] {
        c.set_pipe_low_water(PipeId(0), on);
        let o = c.out_ref(0).unwrap();
        assert_eq!(std::ptr::from_ref(o.limiter().unwrap()), saved);
        assert!(!o.limiter_held());
    }
}

#[test]
fn cancelling_the_tail_preserves_a_sent_copy_prefix() {
    let (mut c, k) = two_pipes(Scheduler::SpreadEta, Some(FAST), 512);
    c.set_redundant(k, Some(true)).unwrap();
    c.poll_transmit(PipeId(0), c.now, &mut TransmitBuf::default());
    let before = c.ledger().unwrap().copies();
    c.poll_transmit(PipeId(2), c.now, &mut TransmitBuf::with_capacity(128));
    let sent = c.mp().counters.bytes_redundant;
    assert!(sent > 0 && sent < before);
    assert!(c.copies_queued(2, 0));
    c.unsettle(2);
    assert!(!c.copies_queued(2, 0));
    assert_eq!(c.ledger().unwrap().copies(), sent);
    let end = c.out_ref(2).unwrap().sent();
    c.process_ack(2, 0, end, MS, None, c.now + MS);
    assert_eq!(c.ledger().unwrap().copies(), 0);
}

fn with_queued_copy(reset: bool) -> (SessionCore, StreamKey, SessionCore, u64) {
    let ((mut c, _), peer) = setup_paths(Scheduler::SpreadEta, Some(FAST), 0, reset);
    if reset {
        let mut tp = peer.local_parameters();
        tp.reset_stream_at = false;
        assert!(tp.validate().is_err());
        tp.zmux_preamble = None;
        tp.validate().unwrap();
        c.features = crate::proto::params::Features::negotiate(&c.local_parameters(), &tp);
        assert!(c.features.multipath && !c.features.preamble);
        c.peer_tp = Some(crate::proto::session::tp::TpValues::of(&tp));
    }
    let k = c.open(Dir::Uni).unwrap();
    c.set_redundant(k, Some(true)).unwrap();
    c.write(k, &[1; 128]).unwrap();
    let (source, target) = (0, 2);
    let mut batch = TransmitBuf::default();
    c.poll_transmit(PipeId(source), c.now, &mut batch);
    c.pipe_written(PipeId(source), batch.stream_len(), c.now);
    assert!(c.copies_queued(target, 0));
    (c, k, peer, target)
}

fn plain_reset_with_pending_copy(c: &mut SessionCore, k: StreamKey) {
    let now = c.now;
    // The reset can be acknowledged independently of the original data.
    c.set_reliable_boundary(k).unwrap();
    c.reset(k, crate::VarInt::ZERO).unwrap();
    lower(c, 0);
    lower(c, 2);
    let mut batch = TransmitBuf::default();
    c.poll_transmit(PipeId(4), now, &mut batch);
    c.pipe_written(PipeId(4), batch.stream_len(), now);
    let send = c.streams.send(k).unwrap();
    assert!(send.cold().reset.unwrap().written);
    assert_eq!(send.mp().reliable_sent, None);
}

#[test]
fn plain_reset_stops_owing_previously_reliable_bytes() {
    let (mut c, k, _, target) = with_queued_copy(true);
    plain_reset_with_pending_copy(&mut c, k);
    assert_eq!(c.streams.send(k).unwrap().owed_end(), 0);
    assert!(!c.copies_queued(target, 0));
    assert_eq!(c.ledger().unwrap().copies(), 0);
}

fn retire_with_copy(reset: bool, graceful: Option<bool>) {
    let (mut c, k, mut peer, target) = with_queued_copy(reset);
    let now = c.now;
    if reset {
        plain_reset_with_pending_copy(&mut c, k);
        let end = c.out_ref(4).unwrap().sent();
        c.process_ack(4, 0, end, MS, None, now + MS);
    } else {
        peer.goaway_mut().pending = Some((0, 0, 0));
        let mut batch = TransmitBuf::default();
        peer.poll_transmit(PipeId(0), now, &mut batch);
        let mut bytes = Vec::new();
        batch.copy_to_vec(&mut bytes);
        c.receive(PipeId(0), &bytes, now + MS);
    }
    assert!(c.streams.get(k).is_none());
    let pipe = PipeId(target);
    let queued = c.copies_queued(target, 0);
    if let Some(drain) = graceful {
        c.remove_pipe(pipe, drain, now + 2 * MS).unwrap();
    } else {
        c.poll_transmit(pipe, now + 2 * MS, &mut TransmitBuf::default());
    }
    assert!(!queued, "retirement left a dangling copy");
    assert!(!c.out_ref(target).is_some_and(|o| o.copies_queued(0)));
    assert_eq!(c.ledger().unwrap().copies(), 0);
    assert!(c.error().is_none());
}

#[test]
fn goaway_before_copy_write() {
    retire_with_copy(false, None);
}
#[test]
fn goaway_before_copy_failure() {
    retire_with_copy(false, Some(false));
}
#[test]
fn goaway_before_copy_drain() {
    retire_with_copy(false, Some(true));
}
#[test]
fn reset_ack_before_copy_write() {
    retire_with_copy(true, None);
}
#[test]
fn reset_ack_before_copy_failure() {
    retire_with_copy(true, Some(false));
}
#[test]
fn reset_ack_before_copy_drain() {
    retire_with_copy(true, Some(true));
}

#[test]
fn bound_lanes_skip_unrelated_writers() {
    let mut visits = Vec::new();
    for count in [1, 100, 1000] {
        let mut cfg = super::config(Scheduler::SessionAffinity);
        cfg.max_incoming_streams = 1000;
        let ((mut c, key), _) = super::setup_configured_paths(cfg, Some(FAST), 128, false);
        c.streams.peer_limits(8 << 20, [1000; 2]);
        let rest = super::more_streams(&mut c, count - 1, 128);
        confirm_data_lane(&mut c, 0);
        let lanes = c.out_mut(0).unwrap().lanes_mut().unwrap();
        for k in std::iter::once(key).chain(rest.iter().copied()) {
            lanes.note(k);
        }
        lanes.bind_batch(1, 100);
        for k in std::iter::once(key).chain(rest) {
            c.streams.touch(k);
        }
        let d = c.decision(0, Some(0), c.gate()).for_writer();
        super::PLACEMENTS.set(0);
        assert!(!c.any_stream_on(&d, true));
        visits.push(super::PLACEMENTS.get());
        let d = c.decision(0, Some(1), c.gate()).for_writer();
        assert!(c.any_stream_on(&d, true));
    }
    assert_eq!(visits, [0, 0, 0]);
}

#[test]
fn lane_groups_follow_ack_and_failure() {
    for fail in [false, true] {
        let (mut c, key) = two_pipes(Scheduler::SessionAffinity, Some(FAST), 128);
        confirm_data_lane(&mut c, 0);
        let pipe = PipeId(0);
        let mut b = TransmitBuf::default();
        c.poll_transmit(pipe.lane(1), c.now, &mut b);
        assert!(!b.is_empty());
        c.pipe_written(pipe.lane(1), b.stream_len(), c.now);
        c.write(key, &[7; 128]).unwrap();
        let indexed_lane = |c: &SessionCore| {
            c.ledger()
                .unwrap()
                .tags()
                .find(|(_, set)| set.contains(&key))
                .map(|((_, lane), _)| lane)
        };
        assert_eq!(indexed_lane(&c), Some(Some(pipe.lane(1))));
        if fail {
            c.remove_pipe(pipe, false, c.now + MS).unwrap();
        } else {
            c.process_ack(0, 1, c.sent_on(0, 1), MS, None, c.now + MS);
        }
        assert_eq!(indexed_lane(&c), Some(None));
    }
}
