use super::*;
use crate::proto::session::{
    CoreEvent, QualityBand,
    pipes::{History, InPipe, InState},
};

#[test]
fn weighted_turns_rebalance_after_equal_slowdown() {
    for own in [false, true] {
        let (mut a, k) = two_pipes(Scheduler::SpreadRateWeighted, Some(FAST), 1 << 20);
        if own {
            a.set_stream_scheduler(k, Some(Scheduler::SpreadRateWeighted))
                .unwrap();
        }
        let gate = a.gate().unwrap();
        let pick = |a: &SessionCore| a.round_robin_pick(k, &gate, 0).unwrap();
        let first = pick(&a);
        a.round_robin_commit(first, k, &gate);
        a.now += 110 * MS;
        let at = a.now;
        for id in [0, 2] {
            let e = a.out_mut(id).unwrap().est_mut();
            e.round += 11;
            e.serve(FAST / 100, at);
        }
        let mut run = 0;
        for _ in 0..120 {
            let id = pick(&a);
            if id == first {
                break;
            }
            a.round_robin_commit(id, k, &gate);
            run += 1;
        }
        assert_eq!(run, 1);
        for _ in 0..5 {
            a.round_robin_commit(first, k, &gate);
        }
        for id in [0, 2] {
            assert!(a.rr_current(k, own, id).abs() <= 1.0);
        }
    }
}

#[test]
fn record_gap_forgets_idle_interval() {
    let now = Instant::now();
    let mut p = InPipe::new(BS, 1 << 20, InState::Open, now);
    let lane = p.add_lane(1, BS, 1 << 20, now, None).unwrap();
    p.mp_record(0, 100, 65536, 25 * MS, now);
    let idle = Duration::from_secs(10);
    for i in 0..=1000 {
        p.mp_record(
            if i % 2 == 0 { lane } else { 0 },
            100,
            65536,
            25 * MS,
            now + idle + i * 10 * MS,
        );
        if i < 1000 {
            assert_eq!(p.gap(), idle);
        }
    }
    assert_eq!(p.gap(), 10 * MS);
}

#[test]
fn old_uptime_stops_dominating_repeated_short_recoveries() {
    let mut h = History::default();
    let mut now = Instant::now();
    h.trouble_at(false, None, now);
    let long = Duration::from_secs(600);
    h.trouble_at(true, Some(now), now + long);
    now += long;
    for expected in [long, 100 * MS] {
        h.begin(now);
        h.probation_ended(now, 1000 * MS);
        h.trouble_at(false, Some(now), now + 100 * MS);
        assert_eq!(h.u_max(), Some(expected));
        now += 1000 * MS;
    }
    h.begin(now);
    h.probation_ended(now, 1000 * MS);
    h.decay(true, now + 11000 * MS);
    assert_eq!(h, History::default());
}

#[test]
fn repeated_penalty_keeps_original_ack_boundary() {
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 1 << 20);
    let now = a.now;
    let o = a.out_mut(0).unwrap();
    o.batch_sent(0, 1000, 1, Some(1000), 1000);
    let end = o.sent();
    assert_eq!(o.penalize(), Some(true));
    o.batch_sent(0, 100, 1, Some(100), 0);
    assert_eq!(o.penalize(), Some(false));
    assert!(
        o.mp_acked(end, AT_ONCE, false, |_| true, now + 100 * MS)
            .unpenalized
    );
}

#[test]
fn quality_band_recentres_on_permanent_delay_change() {
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 1 << 20);
    a.set_quality_band(Some(QualityBand::new(Some(200 * MS), None)))
        .unwrap();
    a.observe_quality(true);
    let mut events = Vec::new();
    for i in 0..=100 {
        a.now += 600 * MS;
        for id in [0, 2] {
            let at = a.now;
            let est = a.out_mut(id).unwrap().est_mut();
            est.last_sample = Some(at);
            est.srtt = if i == 0 || id == 2 {
                100 * MS
            } else {
                600 * MS
            };
            a.quality_sample(id, a.now);
        }
        a.quality_timeout(a.now);
        events.extend(
            std::iter::from_fn(|| a.poll_event()).filter_map(|e| match e {
                CoreEvent::PipeQualityChanged { pipe } => Some((i, pipe.0)),
                _ => None,
            }),
        );
    }
    // What there was at the start, and the lasting change once the interval
    // between two reports has passed.
    assert_eq!(events, [(0, 0), (0, 2), (1, 0)]);
}

#[test]
fn healthy_service_forgets_trouble_even_with_probation_disabled() {
    use crate::proto::session::Cap;
    for disable_during in [false, true] {
        let (mut a, _) = two_pipes(Scheduler::SpreadEta, None, 0);
        let update = |a: &mut SessionCore, base| {
            a.update_pipe(
                PipeId(2),
                &crate::PipeUpdate {
                    probation: crate::Change::Set(base),
                    ..Default::default()
                },
            )
            .unwrap();
        };
        if disable_during {
            update(&mut a, Some(Cap::Auto));
        }
        a.probation_suspect(2, a.now);
        a.probation_recovered(2, a.now);
        a.views_changed();
        if disable_during {
            assert_eq!(a.probation_end(a.att(2).unwrap()), Some(a.now + 2000 * MS));
            update(&mut a, None);
        }
        a.now += Duration::from_secs(11);
        update(&mut a, Some(Cap::Auto));
        a.start_probation(2, a.now);
        assert_eq!(a.probation_end(a.att(2).unwrap()), Some(a.now + 40 * MS));
    }
}

#[test]
fn three_paths_keep_independent_measurements_and_turns() {
    for policy in [
        Scheduler::Affinity,
        Scheduler::SessionAffinity,
        Scheduler::SpreadEta,
        Scheduler::SpreadRoundRobin,
        Scheduler::SpreadRateWeighted,
    ] {
        let ((mut a, k), _) = setup_paths(policy, Some(FAST / 4), 1 << 20, true);
        measured_path(&mut a, 4, 50 * MS, Duration::ZERO, FAST / 16);
        if matches!(
            a.policy_for(k),
            Scheduler::SpreadRoundRobin | Scheduler::SpreadRateWeighted
        ) {
            let gate = a.gate().unwrap();
            let winner = a.round_robin_pick(k, &gate, 0).unwrap();
            a.round_robin_commit(winner, k, &gate);
        }
        let ids = [0, 2, 4];
        let state = |a: &SessionCore, id| {
            let o = a.out_ref(id).unwrap();
            (
                o.est().rate(),
                o.est().srtt,
                o.est().round,
                o.rr_current().to_bits(),
                o.usable(false),
            )
        };
        for changed in ids {
            let before = ids.map(|id| state(&a, id));
            let now = a.now;
            let e = a.out_mut(changed).unwrap().est_mut();
            e.round += 11;
            e.serve(e.rate() / 10, now);
            e.rtt_sample(120 * MS, Duration::ZERO, false, now);
            a.views_changed();
            assert!(ids.into_iter().any(|id| takes(&a, id, k)));
            for (id, old) in ids.into_iter().zip(before) {
                if id == changed {
                    assert_eq!(state(&a, id).0, old.0 / 10);
                } else {
                    assert_eq!(state(&a, id), old);
                }
            }
        }
    }
}

#[test]
fn two_multilane_pipes_clear_penalties_at_independent_cumulative_points() {
    let (mut a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST / 2), 0);
    let now = a.now;
    let ids = [0, 2];
    let evidence =
        |a: &SessionCore| ids.map(|id| a.pipe_health(PipeId(id)).unwrap().send.generation);
    let generations = evidence(&a);
    for id in ids {
        let o = a.out_mut(id).unwrap();
        let sent = o.sent();
        if sent > o.acked() {
            let _ = o.mp_acked(sent, AT_ONCE, false, |_| true, now);
        }
        assert_eq!(o.request_lane(), 1);
        assert!(o.lane_attached(1, BS));
        o.lanes_mut().unwrap().wrote_first(1, 23);
        assert_eq!(o.ack_lane(1, 23, now), (true, None));
        o.limit(now);
        for (lane, len) in [(1, 1000), (0, 64000)] {
            o.batch_sent(lane, len, 1, Some(len), len);
            o.mp_batch_sent(lane, true, None, now, &[]);
            o.written(lane, len);
        }
        assert_eq!(o.penalize(), Some(true));
        let round = o.est().round;
        assert_eq!(o.ack_lane(0, o.sent_on(0), now + 10 * MS), (true, None));
        assert_eq!(o.est().round, round);
        assert_eq!(o.acked(), sent);
        assert_eq!(o.queued(), 0);
        assert_eq!(o.limiter_in_flight(), 1000);
    }
    for id in ids {
        let o = a.out_mut(id).unwrap();
        assert!(!o.usable(false));
        let end = o.sent();
        let prior = o.est().rate();
        let at = now + 100 * MS;
        assert_eq!(o.ack_lane(1, 1023, at), (true, Some(end)));
        assert!(o.mp_acked(end, AT_ONCE, false, |_| true, at).unpenalized);
        assert!(o.usable(false));
        assert_eq!(o.limiter_in_flight(), 0);
        assert!(o.est().rate() <= prior);
        assert_eq!(o.request_lane(), 2);
        assert!(o.lane_attached(2, BS));
        o.lanes_mut().unwrap().wrote_first(2, 23);
        assert!(o.refuse_lane(2));
        assert_eq!(o.ack_lane(2, 23, at), (false, None));
        a.sync_pipe_health(id);
    }
    assert_eq!(evidence(&a), generations);
}
