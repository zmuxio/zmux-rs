use super::*;
use crate::proto::frame::{DatagramAck, DatagramChannelKind};

const RECORD: DatagramChannelKind = DatagramChannelKind::Record;

fn observe(a: &mut SessionCore, id: u64, seq: u64, delay: Duration) {
    a.note_datagram_dispatch((id, RECORD), seq);
    a.tick(a.now + delay);
    a.on_datagram_ack(DatagramAck::new(id, RECORD, 0, seq, 0, &[]).unwrap());
}

#[test]
fn changes_stay_on_one_of_three_paths() {
    for policy in [
        Scheduler::SpreadEta,
        Scheduler::Affinity,
        Scheduler::SpreadRoundRobin,
        Scheduler::SpreadRateWeighted,
        Scheduler::SessionAffinity,
    ] {
        let mut cfg = config(policy);
        cfg.enable_datagrams = true;
        let ((mut a, _), _) = setup_configured_paths(cfg, Some(FAST), 0, true);
        a.set_pipe_channel(PipeId(2), Some(2), 1400, 1100);
        a.set_pipe_channel(PipeId(4), Some(4), 1500, 1450);
        for (id, delay, rate) in [(0, 10, FAST), (2, 40, FAST / 4), (4, 90, FAST / 10)] {
            measured_path(&mut a, id, delay * MS, Duration::ZERO, rate);
            a.set_pipe_unsent(PipeId(id), 0, a.now);
            observe(&mut a, id, id, delay * MS);
        }
        let standby = |a: &mut SessionCore, value| {
            a.update_pipe(
                PipeId(4),
                &crate::PipeUpdate {
                    send_standby: crate::Change::Set(value),
                    ..Default::default()
                },
            )
            .unwrap();
        };
        let all = a.datagram_path();
        standby(&mut a, true);
        let active = a.datagram_path();
        assert!(active.native_room.unwrap() < 1100);
        assert!(active.native_room.unwrap() > 900);
        assert!(active.native_payload < all.native_payload);
        a.set_pipe_channel(PipeId(2), Some(2), 1400, 0);
        assert!(a.datagram_path().native_room.unwrap() < 900);
        a.set_pipe_channel(PipeId(2), Some(2), 1400, 1350);
        assert!(a.datagram_path().native_room > active.native_room);
        assert_eq!(a.datagram_path().native_payload, active.native_payload);
        check_isolation(&mut a);
        standby(&mut a, false);
        assert_eq!(a.datagram_path().native_room, all.native_room);
        a.tick(a.now + Duration::from_secs(60));
        for id in [0, 2, 4] {
            let pipe = PipeId(id);
            assert_eq!(
                a.pipe_diagnostics(pipe)
                    .unwrap()
                    .datagrams_in_records
                    .unwrap()
                    .round_trip
                    .get(),
                None
            );
            for seq in 0..3 {
                observe(&mut a, id, 12 + id * 3 + seq, 15 * MS);
            }
            let q = a
                .pipe_diagnostics(pipe)
                .unwrap()
                .datagrams_in_records
                .unwrap();
            assert_eq!((q.samples, q.round_trip.get()), (3, Some(15 * MS)));
        }
    }
}

fn check_isolation(a: &mut SessionCore) {
    let state = |a: &SessionCore, id| {
        let o = a.out_ref(id).unwrap();
        let q = a
            .pipe_diagnostics(PipeId(id))
            .unwrap()
            .datagrams_in_records
            .unwrap();
        (
            a.att(id).unwrap().path_generation(),
            o.est().rate(),
            o.est().srtt,
            o.reported_unsent(),
            o.carrier_signals_queue(),
            q.samples,
            q.round_trip.get(),
            q.variation.get(),
        )
    };
    for id in [0, 2, 4] {
        let siblings = [(id + 2) % 6, (id + 4) % 6];
        let before = siblings.map(|p| state(a, p));
        let pipe = PipeId(id);
        let now = a.now;
        a.out_mut(id).unwrap().est_mut().serve(FAST * 2, now);
        a.views_changed();
        assert_eq!(a.out_ref(id).unwrap().est().rate(), FAST * 2);
        observe(a, id, 6 + id, 400 * MS);
        assert_eq!(
            a.pipe_diagnostics(pipe)
                .unwrap()
                .datagrams_in_records
                .unwrap()
                .round_trip
                .get(),
            Some(400 * MS)
        );
        a.set_pipe_unsent(pipe, 4 << 20, a.now);
        assert_eq!(a.backlog_room(id, a.now), Some(0));
        for p in siblings {
            assert!(a.backlog_room(p, a.now).unwrap() > 0);
        }
        a.set_pipe_unsent(pipe, None, a.now);
        assert!(a.pacing_room(id, a.now).is_some());
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        {
            use crate::proto::session::CarrierConnId;
            use std::sync::Arc;
            a.set_pipe_connection(pipe, &CarrierConnId::new(&Arc::new(())));
            a.set_pipe_connection(pipe, &CarrierConnId::new(&Arc::new(())));
            assert_eq!(a.att(id).unwrap().path_generation(), 1);
            assert_eq!(
                a.pipe_diagnostics(pipe)
                    .unwrap()
                    .datagrams_in_records
                    .unwrap()
                    .samples,
                0
            );
            observe(a, id, 9 + id, 40 * MS);
        }
        assert_eq!(siblings.map(|p| state(a, p)), before);
        a.set_pipe_unsent(pipe, 0, a.now);
    }
}

fn exercise_lanes(mut a: SessionCore, pipes: &[u64]) {
    let now = a.now;
    let mp = pipes.len() > 1;
    for &id in pipes {
        let pipe = PipeId(id);
        a.set_pipe_unsent(pipe, 100, now);
        let lane = pipe.lane(a.out_mut(id).unwrap().request_lane());
        assert!(a.lane_opened(lane, BS, now));
        a.cancel_lane_open(lane);
        let o = a.out_mut(id).unwrap();
        assert!(!o.carrier_signals_queue());
        o.lanes_mut().unwrap().wrote_first(1, 23);
        assert_eq!(o.ack_lane(1, 23, now), (true, None));
        a.set_pipe_unsent(lane, 200, now);
        let o = a.out_mut(id).unwrap();
        assert!(o.carrier_signals_queue());
        assert_eq!(o.reported_unsent(), Some(300));
        for (n, bytes) in [(1, 1000), (0, 64_000)] {
            o.batch_sent(n, bytes, 1, Some(bytes), 0);
            if mp {
                o.mp_batch_sent(n, true, None, now, &[]);
            } else {
                o.record_single_batch(n, true, 64, now);
            }
            o.written(n, bytes);
        }
        assert_eq!(o.ack_lane(0, o.sent_on(0), now + 10 * MS), (true, None));
        assert_eq!(o.held_bytes(), 64_000);
    }
    for &id in pipes {
        let pipe = PipeId(id);
        let at = now + 20 * MS;
        a.set_pipe_unsent(pipe.lane(1), None, at);
        for &other in pipes {
            let o = a.out_ref(other).unwrap();
            assert_eq!(!o.carrier_signals_queue(), id == other);
        }
        let o = a.out_mut(id).unwrap();
        assert_eq!(o.limiter_in_flight(), 1000);
        a.set_pipe_unsent(pipe.lane(1), 0, at);
    }
    let end = now + 200 * MS;
    for &id in pipes {
        let pipe = PipeId(id);
        a.set_pipe_unsent(pipe.lane(1), None, end);
        let o = a.out_mut(id).unwrap();
        assert_eq!(o.ack_lane(1, 1023, end), (true, Some(o.sent())));
        let sample = o.sample_ack(o.sent(), AT_ONCE, true, false, |_| true, |_| true, end);
        assert!(
            sample.bottleneck.is_none_or(|rate| rate <= 325e3),
            "{:?}",
            sample.bottleneck
        );
        assert_eq!(o.limiter_in_flight(), 0);
        o.release_idle();
        a.set_pipe_unsent(pipe.lane(1), 0, end);
        let rejected = pipe.lane(a.out_mut(id).unwrap().request_lane());
        assert!(a.lane_opened(rejected, BS, end));
    }
    a.lanes_timeouts(a.lanes_deadline().unwrap());
    for &id in pipes {
        let o = a.out_ref(id).unwrap();
        assert!(o.carrier_signals_queue());
        assert_eq!(a.att(id).unwrap().path_generation(), 0);
    }
}

#[test]
fn single_pipe_lane_gap() {
    let now = Instant::now();
    let mut a = SessionCore::new(Config::default(), Role::Client, None, now).unwrap();
    let mut b = SessionCore::new(Config::default(), Role::Server, None, now).unwrap();
    a.attach_pipe(PipeId(0), BS, now);
    b.attach_pipe(PipeId(0), BS, now);
    pump(&mut a, &mut b, &[0], now);
    assert!(a.pipe_ack.is_some());
    // Settle the handshake before creating a gap in the data.
    let o = a.out_mut(0).unwrap();
    if let (_, Some(pos)) = o.ack_lane(0, o.sent(), now) {
        o.sample_ack(pos, AT_ONCE, false, false, |_| true, |_| true, now);
    }
    exercise_lanes(a, &[0]);
}

#[test]
fn independent_lane_gaps_on_two_pipes() {
    let (a, _) = two_pipes(Scheduler::SpreadEta, Some(FAST), 0);
    exercise_lanes(a, &[0, 2]);
}
