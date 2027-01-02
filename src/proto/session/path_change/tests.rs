use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::driver::carrier_stats::TestCarrier;
use crate::proto::record::Framing;
use crate::proto::session::rate::INITIAL_RATE;
use crate::proto::session::sched::tests::two_pipes;
use crate::proto::session::{
    CarrierConnId, CarrierSource, Config, INITIAL_RTT, PipeId, Role, Scheduler, SessionCore,
    TransmitBuf,
};
use crate::util::u64_sat;

const MS: Duration = Duration::from_millis(1);
const PIPE: PipeId = PipeId(0);
const OTHER: PipeId = PipeId(2);

/// A change of path by either trigger.
fn change(core: &mut SessionCore, carrier: bool) {
    if carrier {
        core.set_pipe_connection(PIPE, &CarrierConnId::new(&Arc::new(())));
    } else {
        core.path_migrated(PIPE, core.now);
    }
}

fn known() -> SessionCore {
    let mut core = two_pipes(Scheduler::SpreadEta, None, 0).0;
    core.set_pipe_connection(PIPE, &CarrierConnId::new(&Arc::new(())));
    core
}

fn send(core: &mut SessionCore, n: u64) -> u64 {
    let now = core.now;
    let out = core.out_mut(0).unwrap();
    out.batch_sent(0, n, 1, Some(n), 0);
    out.mp_batch_sent(0, true, None, now, &[]);
    core.sent_on(0, 0)
}

fn acknowledge(core: &mut SessionCore, pos: u64, after: Duration) {
    core.now += after;
    core.rx = 0;
    core.process_ack(0, 0, pos, Duration::ZERO, None, core.now);
}

fn generation(core: &SessionCore) -> u64 {
    core.att(0).unwrap().path_generation()
}

/// The samples of a carrier go with it.
#[test]
fn another_carrier_has_samples_of_its_own() {
    let mut core = known();
    let former = TestCarrier::new(CarrierSource::Quinn);
    former.publish(0, 0, core.now);
    core.set_pipe_counters(PIPE, former.cache());
    let samples = |core: &SessionCore| {
        let mut samples = Vec::new();
        core.carrier_samples(core.now, &mut samples);
        samples.len()
    };
    assert_eq!(samples(&core), 1);
    let next = CarrierConnId::new(&Arc::new(()));
    core.set_pipe_connection(PIPE, &next);
    assert_eq!(samples(&core), 0);
    assert_eq!(core.att(0).unwrap().carrier_id(), Some(&next));
}

/// What the former path still delivers says nothing about the new one.
#[test]
fn the_old_flight_measures_nothing() {
    for carrier in [true, false] {
        let mut core = known();
        for _ in 0..20 {
            let end = send(&mut core, 64 << 10);
            acknowledge(&mut core, end, 10 * MS);
        }
        let before = core.out_ref(0).unwrap().est().clone();
        assert!(
            before.sampled && before.service(core.now).known,
            "{before:?}"
        );
        let old = send(&mut core, 64 << 10);
        let limited = core.out_ref(0).unwrap().limiter().is_some();
        change(&mut core, carrier);
        assert_eq!(generation(&core), 1);
        let new = send(&mut core, 1000);
        acknowledge(&mut core, old, 10 * MS);
        let out = core.out_ref(0).unwrap();
        assert_eq!(out.limiter().is_some(), limited);
        assert_eq!(out.acked(), out.sent() - 1000);
        assert!(!out.est().sampled, "{:?}", out.est());
        assert_eq!(out.est().rate(), u64_sat(INITIAL_RATE));
        assert_eq!(out.est().srtt, INITIAL_RTT);
        assert_eq!(out.min_rtt(), None);
        acknowledge(&mut core, new, 30 * MS);
        let est = core.out_ref(0).unwrap().est();
        assert!(est.sampled);
        assert_eq!(est.srtt, 40 * MS);
        assert_eq!(core.out_ref(0).unwrap().min_rtt(), Some(40 * MS));
    }
}

/// One report covers the old flight and a write on the new path: only the
/// round trip of the new write counts, and no rate.
#[test]
fn a_report_about_both_paths_gives_no_rate() {
    let mut core = known();
    send(&mut core, 1 << 20);
    core.now += 5 * MS;
    change(&mut core, false);
    let end = send(&mut core, 1000);
    acknowledge(&mut core, end, 20 * MS);
    let est = core.out_ref(0).unwrap().est();
    assert_eq!((est.srtt, est.rate()), (20 * MS, u64_sat(INITIAL_RATE)));
}

/// Repeated changes do not postpone the verdict about a silent pipe, and
/// nothing sent is forgotten.
#[test]
fn a_change_keeps_the_stall_and_the_flight() {
    let mut core = known();
    send(&mut core, 1000);
    let seen = |core: &SessionCore| {
        let out = core.out_ref(0).unwrap();
        (out.last_advance(), out.sent(), out.acked())
    };
    let before = seen(&core);
    for _ in 0..5 {
        core.now += Duration::from_secs(1);
        change(&mut core, false);
    }
    assert_eq!(seen(&core), before);
    assert_eq!(generation(&core), 5);
}

/// The kernel keeps its minimum for the connection: after a change of
/// network it describes the former one until it takes another value.
#[test]
fn a_kernel_minimum_of_the_former_path_does_not_count() {
    let mut core = known();
    let report = |core: &mut SessionCore, rtt| {
        core.set_pipe_carrier_rtt(PIPE, Some(rtt));
        core.out_ref(0).unwrap().carrier_rtt()
    };
    assert_eq!(report(&mut core, 10 * MS), Some(10 * MS));
    for _ in 0..2 {
        change(&mut core, false);
        assert_eq!(report(&mut core, 10 * MS), None);
    }
    for _ in 0..2 {
        assert_eq!(report(&mut core, 40 * MS), Some(40 * MS));
    }
    change(&mut core, true);
    assert_eq!(report(&mut core, 40 * MS), Some(40 * MS));
}

/// A carrier that reports its backlog is asked again at once, not when the
/// former path would have drained it.
#[test]
fn a_change_opens_the_gate() {
    let mut core = known();
    core.set_pipe_unsent(PIPE, 64 << 20, core.now);
    assert_eq!(core.pacing_room(0, core.now), Some(0));
    assert!(core.out_ref(0).unwrap().gated());
    change(&mut core, false);
    assert!(!core.out_ref(0).unwrap().gated());
}

/// Every pipe follows its carrier, which moves once for all of them. A move
/// that the application announced is not counted again.
#[test]
fn a_move_counts_once() {
    let mut core = known();
    let carrier = TestCarrier::new(CarrierSource::Quinn).movable();
    core.set_pipe_route(PIPE, carrier.cache());
    core.follow_carrier(PIPE, core.now);
    assert_eq!(generation(&core), 0);
    carrier.moves();
    for _ in 0..3 {
        core.follow_carrier(PIPE, core.now);
        assert_eq!(generation(&core), 1);
    }
    assert!(!core.out_ref(0).unwrap().revalidating());
    carrier.moves();
    core.network_changed(None, core.now);
    core.follow_carrier(PIPE, core.now);
    assert_eq!(generation(&core), 2);
    // Another session on the connection follows it on its own.
    let mut second = known();
    second.set_pipe_route(PIPE, carrier.cache());
    second.follow_carrier(PIPE, second.now);
    assert_eq!(generation(&second), 0);
    // A carrier that cannot move is not followed.
    let fixed = TestCarrier::new(CarrierSource::Quinn);
    second.set_pipe_route(PIPE, fixed.cache());
    assert!(
        second
            .att(0)
            .unwrap()
            .route()
            .is_some_and(crate::driver::carrier_stats::Cache::can_move)
    );
}

/// A changed network checks the pipes again: those already under check too,
/// for their probe went out before, and a suspect one at once.
#[test]
fn a_changed_network_checks_every_pipe() {
    let mut core = known();
    core.revalidate_pipe(PIPE, core.now).unwrap();
    core.out_mut(0).unwrap().ping_written(0);
    let end = send(&mut core, 100);
    core.suspect(2, core.now);
    core.out_mut(2).unwrap().ping_written(0);
    core.now += MS;
    core.network_changed(None, core.now);
    for id in [0, 2] {
        let out = core.out_ref(id).unwrap();
        assert_eq!(out.ping_wanted(), Some(core.now), "{id}");
        assert_eq!(core.att(id).unwrap().path_generation(), 1);
    }
    acknowledge(&mut core, end, MS);
    assert!(core.out_ref(0).unwrap().revalidating(), "the old probe");
    core.out_mut(0).unwrap().ping_written(0);
    let end = send(&mut core, 100);
    acknowledge(&mut core, end, MS);
    assert!(!core.out_ref(0).unwrap().revalidating());

    core.network_changed(Some(OTHER), core.now);
    assert!(!core.out_ref(0).unwrap().revalidating());
    assert_eq!(generation(&core), 1);
    assert_eq!(core.att(2).unwrap().path_generation(), 2);
}

/// The answer of a request that went out on the former path measures nothing.
#[test]
fn a_session_ping_is_sent_again() {
    let mut config = Config::default();
    config.multipath.steady_attachments = 1;
    let now = Instant::now();
    let mut core = SessionCore::new(config.clone(), Role::Client, None, now).unwrap();
    let mut peer = SessionCore::new(config, Role::Server, None, now).unwrap();
    core.attach_pipe(PIPE, Framing::ByteStream, now);
    peer.attach_pipe(PIPE, Framing::ByteStream, now);
    let mut wire = [Vec::new(), Vec::new()];
    let step = |core: &mut SessionCore, wire: &mut Vec<u8>, now| {
        let mut out = TransmitBuf::default();
        while core.wants_write(PIPE) {
            core.poll_transmit(PIPE, now, &mut out);
            if out.is_empty() {
                break;
            }
            core.pipe_written(PIPE, out.stream_len(), now);
            out.copy_to_vec(wire);
        }
    };
    let mut at = now;
    for _ in 0..8 {
        let [there, back] = &mut wire;
        step(&mut core, there, at);
        step(&mut peer, back, at);
        at += 5 * MS;
        peer.receive(PIPE, &std::mem::take(there), at);
        core.receive(PIPE, &std::mem::take(back), at);
    }
    assert!(core.is_established() && !core.is_multipath());
    assert!(core.rtt().is_some());
    core.set_carrier_rtt(Some(5 * MS));

    let ticket = core.ping().unwrap();
    step(&mut core, &mut wire[0], at);
    core.network_changed(None, at);
    assert_eq!((core.rtt(), core.session_rtt_min()), (None, None));
    at += 500 * MS;
    peer.receive(PIPE, &std::mem::take(&mut wire[0]), at);
    step(&mut peer, &mut wire[1], at);
    core.receive(PIPE, &std::mem::take(&mut wire[1]), at);
    assert_eq!((core.ping_rtt(ticket), core.rtt()), (None, None));
    step(&mut core, &mut wire[0], at);
    at += 30 * MS;
    peer.receive(PIPE, &std::mem::take(&mut wire[0]), at);
    step(&mut peer, &mut wire[1], at);
    core.receive(PIPE, &std::mem::take(&mut wire[1]), at);
    assert_eq!(core.ping_rtt(ticket), Some(30 * MS));
    assert_eq!(core.rtt(), Some(30 * MS));
}
