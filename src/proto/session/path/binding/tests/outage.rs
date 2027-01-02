//! Outages that pipes share, ones a single pipe has, and the attachments
//! joins replace meanwhile.

use std::time::Duration;

use super::FAST;
use super::sim::{KIB, Rate, Sim, ms, payload, steady};
use crate::DeadTimeout;
use crate::proto::frame::Dir;
use crate::proto::record::Framing;
use crate::proto::session::pipes::{Attachment, InPipe, InState, OutPipe, OutState};
use crate::proto::session::{Config, Directions, PipeFailure, Scheduler, SessionCore, State};

const SECOND: Duration = Duration::from_secs(1);

fn sim(pipes: usize, set: impl Fn(&mut Config)) -> Sim {
    let rates: Vec<Rate> = (0..pipes).map(|_| steady(FAST)).collect();
    Sim::configured(ms(5), &Scheduler::Affinity, rates, set)
}

fn resuming(cfg: &mut Config) {
    cfg.multipath.resume_timeout = Some(30 * SECOND);
}

fn out(x: &Sim, k: usize) -> &OutPipe {
    x.end[0].out_ref(x.pipes[k].id.0).expect("attached")
}

fn attached(x: &Sim, k: usize) -> bool {
    x.end[0].att(x.pipes[k].id.0).is_some()
}

fn covered(x: &Sim) -> Directions {
    x.end[0].coverage_of(|_| true).0
}

/// Makes the first end send something on pipe `k` that wants an answer.
fn ping(x: &mut Sim, k: usize) {
    let (id, now) = (x.pipes[k].id.0, x.now);
    x.end[0].out_mut(id).unwrap().want_ping(now);
}

/// Holds the attachments to `n`, which leaves joins no free slot.
fn cap(x: &mut Sim, n: u32) {
    for core in &mut x.end {
        let limits = &mut std::sync::Arc::make_mut(&mut core.config).multipath;
        limits.steady_attachments = n;
        limits.join_headroom = 0;
    }
}

/// A pipe stalls: the other ones, idle, may share the outage, and none fails
/// before its dead timeout. All recover.
#[test]
fn a_common_outage_costs_no_pipe() {
    for (gap, resume) in [(500, true), (2000, true), (5000, true), (5000, false)] {
        let mut x = sim(2, |cfg| {
            if resume {
                resuming(cfg);
            }
        });
        x.cut(0);
        x.cut(1);
        let key = x.stream.unwrap();
        assert_eq!(x.end[0].write(key, &payload(512)).unwrap(), 512);
        x.run(ms(gap));
        assert!(!covered(&x).contains(Directions::SEND), "{gap}");
        for k in 0..2 {
            assert_eq!(x.state(k), OutState::Suspect, "{gap}, {resume}, pipe {k}");
            x.restore(k);
        }
        x.run(3 * SECOND);
        for (k, core) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
            let o = x.end[core].out_ref(x.pipes[k].id.0).expect("kept");
            assert_eq!(o.state(), OutState::Active, "{gap}, {resume}, pipe {k}");
            assert!(!o.awaiting_proof());
        }
        assert_eq!(covered(&x), Directions::BOTH);
        for core in &x.end {
            assert_eq!(core.state, State::Active);
            assert_eq!(core.stats().send.bytes_retained, 0);
        }
    }
}

/// Once one pipe is back the other has half as long again as the outage
/// lasted.
#[test]
fn a_pipe_has_time_to_follow_the_first_that_recovers() {
    let mut x = sim(2, resuming);
    x.cut(0);
    x.cut(1);
    ping(&mut x, 0);
    ping(&mut x, 1);
    x.run(5 * SECOND);
    x.restore(0);
    x.run(7 * SECOND);
    assert_eq!(x.state(0), OutState::Active);
    assert_eq!(x.state(1), OutState::Suspect);
    x.run(SECOND);
    assert_eq!(x.state(1), OutState::Failed);
    assert_eq!(x.end[0].state, State::Active);
}

/// The statistics say when an answer is due, which is before the pipe is
/// suspected, and by when a silent pipe fails at the latest.
#[test]
fn a_silent_pipe_names_its_deadlines() {
    let mut x = sim(2, |_| ());
    x.cut(0);
    ping(&mut x, 0);
    x.run(ms(1));
    let id = x.pipes[0].id;
    let (mut due, mut fails) = (None, None);
    for state in [OutState::Active, OutState::Suspect] {
        while x.state(0) == state {
            let details = x.end[0].pipe_diagnostics(id).expect("attached");
            fails = Some(details.fails_at.expect("bytes wait"));
            if state == OutState::Active {
                due = details.ack_due_at.or(due);
            }
            x.run(ms(1));
        }
        match state {
            OutState::Active => assert!(due.expect("named") <= x.now),
            _ => assert!(fails.unwrap() + ms(1) >= x.now),
        }
    }
    assert_eq!(x.state(0), OutState::Failed);
}

/// The allowance counts from the start of the stall, not from the
/// suspicion, and ends with the dead timeout.
#[test]
fn another_pipe_bounds_the_allowance() {
    for (proof, want) in [
        (300, 2300),
        (1200, 3200),
        (3010, 7525),
        (6000, 15_000),
        (8000, 15_000),
    ] {
        let mut x = sim(2, |_| ());
        x.cut(0);
        x.cut(1);
        ping(&mut x, 1);
        let start = x.now;
        let id = x.pipes[1].id.0;
        x.run(ms(proof.max(1000)));
        let core = &mut x.end[0];
        assert_eq!(core.out_ref(id).unwrap().stall_start(), Some(start));
        let o = core.out_mut(id).unwrap();
        o.set_alternative(false, start);
        o.set_alternative(true, start + ms(proof));
        let a = core.att(id).unwrap();
        let due = core.failure_due(a, a.out().unwrap(), true).unwrap() - start;
        assert_eq!(due, ms(want), "proof after {proof} ms");
    }
}

/// Until `T_dead` has passed, input keeps a pipe from failing, not from
/// turning suspect: the acknowledgement may wait behind a download. The pipe
/// then goes, and the download continues on the other one.
#[test]
fn a_download_keeps_a_stalled_pipe() {
    const CHUNK: usize = 8 * KIB;
    let mut x = sim(2, |_| ());
    x.pipes[0].silent = [true, false];
    ping(&mut x, 0);
    let data = payload(80 * CHUNK);
    let key = x.end[1].open(Dir::Bidi).unwrap();
    let (mut peer, mut got, mut gone) = (None, Vec::new(), None);
    for (i, chunk) in (0..).zip(data.chunks(CHUNK)) {
        assert_eq!(x.end[1].write(key, chunk).unwrap(), CHUNK);
        let now = x.now;
        if let Some(o) = x.end[1].out_mut(0) {
            o.want_ping(now);
        }
        x.run(ms(500));
        let core = &mut x.end[0];
        peer = peer.or_else(|| core.accept(Dir::Bidi).unwrap());
        let mut part = vec![0; 2 * CHUNK];
        while let Some((n @ 1.., _)) = core.read(peer.unwrap(), &mut part).unwrap() {
            got.extend_from_slice(&part[..n]);
        }
        assert_eq!(got, data[..(i + 1) * CHUNK], "after {i} rounds");
        assert_eq!(x.state(1), OutState::Active);
        match x.state(0) {
            OutState::Failed => gone = gone.or(Some(i)),
            state => assert_eq!((state, gone), (OutState::Suspect, None), "{i} rounds"),
        }
    }
    let gone = gone.expect("the pipe stays");
    assert!((29..40).contains(&gone), "gone after {gone} rounds");
}

/// An end that only receives has nothing that is unanswered when the way in
/// breaks: its idle probe finds that, and the pipe turns suspect.
#[test]
fn a_probe_finds_a_broken_download() {
    for after in [0, 3, 7, 12].map(|n| ms(n * 1000)) {
        let mut x = sim(1, |_| ());
        let key = x.end[1].open(Dir::Bidi).unwrap();
        assert_eq!(x.end[1].write(key, &payload(8 * KIB)).unwrap(), 8 * KIB);
        x.run(after + ms(100));
        x.pipes[0].silent = [false, true];
        assert_eq!(x.end[1].write(key, &payload(8 * KIB)).unwrap(), 8 * KIB);
        let from = x.now;
        let found = x.until(20 * SECOND, |x| (x.state(0) == OutState::Suspect, None));
        assert!(
            found && x.now - from <= 17 * SECOND,
            "{after:?}: {:?}",
            x.now - from
        );
    }
}

/// Acknowledges all that pipe `k` sent, on pipe `on`.
fn acknowledge(x: &mut Sim, k: usize, on: usize) {
    let (id, now) = (x.pipes[k].id.0, x.now);
    let position = out(x, k).sent();
    let core = &mut x.end[0];
    core.rx = x.pipes[on].id.0;
    if on == k {
        core.receive_progress(id, now);
    }
    core.process_ack(id, 0, position, Duration::ZERO, None, now);
}

/// Only a pipe that kept receiving shows that its acknowledgements come
/// late. After an outage the next stall is as suspicious as the first.
#[test]
fn an_outage_is_no_late_acknowledgement() {
    // When input ends and when it comes back, and whether the lag counts.
    for (quiet, resumes, late) in [(0, 3000, false), (200, 2000, false), (3000, 3000, true)] {
        let mut x = sim(2, |_| ());
        x.cut(0);
        x.pipes[1].silent[0] = true;
        ping(&mut x, 0);
        let start = x.now;
        while x.now < start + ms(3000) {
            let at = x.now - start;
            if at < ms(quiet) || at >= ms(resumes) {
                let now = x.now;
                x.end[0].receive_progress(0, now);
            }
            x.run(ms(20));
        }
        acknowledge(&mut x, 0, 0);
        assert_eq!(x.state(0), OutState::Active);
        assert_eq!(out(&x, 0).ack_lag().is_some(), late, "{quiet} {resumes}");
    }
}

/// Acknowledgements on another pipe show that a pipe sends again, not that it
/// receives.
#[test]
fn a_recovered_pipe_has_to_receive() {
    let mut x = sim(1, resuming);
    x.cut(0);
    ping(&mut x, 0);
    x.run(SECOND);
    let other = x.join(steady(FAST), ms(5));
    x.pipes[other].silent = [false, true];
    x.end[0].rx = x.pipes[other].id.0;
    let (now, position) = (x.now, out(&x, 0).sent());
    x.end[0].process_ack(0, 0, position, Duration::ZERO, None, now);
    assert_eq!(x.state(0), OutState::Active);
    assert!(out(&x, 0).unheard());
    let a = x.end[0].att(0).unwrap();
    assert_eq!(x.end[0].attachment_coverage(a).0, Directions::SEND);
    x.restore(0);
    x.run(SECOND);
    assert!(!out(&x, 0).unheard());
    assert_eq!(covered(&x), Directions::BOTH);
}

/// At the limit a join replaces a pipe that stalls. That one stays until the
/// peer uses the new one, and its last state names that one.
#[test]
fn a_join_replaces_a_stalled_pipe() {
    let mut x = sim(1, |_| ());
    cap(&mut x, 1);
    let old = x.pipes[0].id;
    let ended = x.end[0].pipe_final(old).unwrap();
    assert!(!x.end[0].join_ready(x.now), "no free slot");
    x.cut(0);
    ping(&mut x, 0);
    x.run(ms(500));
    assert!(x.end[0].join_ready(x.now));
    let new = x.join(steady(FAST), ms(5));
    assert!(attached(&x, 0), "retired without evidence of the peer");
    assert_eq!(x.end[0].occupied_slots(true), 1);
    assert!(!x.end[0].join_ready(x.now), "the slot is taken");
    x.run(ms(200));
    assert!(!attached(&x, 0));
    assert!(x.end[1].att(0).is_none());
    assert_eq!(x.state(new), OutState::Active);
    let last = &ended.get().unwrap().last.diagnostics;
    assert_eq!(last.replaced_by, Some(x.pipes[new].id));
    assert_eq!(covered(&x), Directions::BOTH);
}

/// A join that fails leaves the pipe it was to replace as it was.
#[test]
fn a_failed_join_replaces_nothing() {
    let mut x = sim(1, resuming);
    cap(&mut x, 1);
    x.cut(0);
    ping(&mut x, 0);
    x.run(ms(500));
    let id = x.add_pipe();
    let now = x.now;
    assert!(x.end[0].join_prepare(id, now).unwrap().is_some());
    assert_eq!(x.end[0].att(id.0).unwrap().replaces(), Some(0));
    // A second one waits for the slot.
    let next = x.add_pipe();
    assert!(x.end[0].join_prepare(next, now).unwrap().is_none());
    x.end[0].fail_attachment(id.0, PipeFailure::JoinFailed, now);
    assert!(x.end[0].att(id.0).is_none(), "kept for an abandonment");
    x.end[0].fail_attachment(next.0, PipeFailure::JoinFailed, now);
    x.restore(0);
    x.run(SECOND);
    assert_eq!(x.state(0), OutState::Active);
    assert_eq!(x.end[0].state, State::Active);
}

/// A pipe that still downloads is given up only when nothing covers
/// sending, and not before the stall lasted `T_fail`.
#[test]
fn a_receiving_pipe_is_replaced_late() {
    for other in [false, true] {
        let mut x = sim(1 + usize::from(other), |_| ());
        cap(&mut x, 1 + u32::from(other));
        x.pipes[0].silent = [true, false];
        ping(&mut x, 0);
        let start = x.now;
        let ready = x.until(5 * SECOND, |x| {
            x.read();
            let now = x.now;
            x.end[0].receive_progress(0, now);
            (x.end[0].join_ready(now), Some(now + ms(50)))
        });
        assert_eq!(ready, !other);
        if ready {
            let stalled = x.now - start;
            assert!((ms(2000)..ms(2100)).contains(&stalled), "{stalled:?}");
        }
    }
}

/// The acceptor gives up a live attachment only when the join names it.
#[test]
fn a_peer_slot_needs_a_name() {
    let mut x = sim(2, |_| ());
    cap(&mut x, 2);
    let second = x.pipes[1].id.0;
    let slot = |x: &Sim, named| x.end[1].peer_slot(named).ok();
    assert_eq!(slot(&x, None), None);
    assert_eq!(slot(&x, Some(42)), None);
    assert_eq!(slot(&x, Some(second)), Some(Some(second)));
    // A failed one goes first.
    let now = x.now;
    x.end[1].fail_attachment(0, PipeFailure::Aborted, now);
    assert_eq!(slot(&x, Some(second)), Some(Some(0)));
    assert_eq!(slot(&x, None), Some(Some(0)));
    cap(&mut x, 3);
    assert_eq!(slot(&x, None), Some(None));
}

/// Leaves 64 KiB without an acknowledgement on one of two pipes and takes
/// the other one away: the pipe that is left.
fn backlog(x: &mut Sim) -> usize {
    x.cut(0);
    x.cut(1);
    let key = x.stream.unwrap();
    assert_eq!(x.end[0].write(key, &payload(64 * KIB)).unwrap(), 64 * KIB);
    x.written += 64 * KIB;
    x.run(ms(20));
    let bound = x.end[0].streams.send(key).unwrap().mp().bound;
    let old = x.pipes.iter().position(|p| Some(p.id.0) == bound).unwrap();
    assert!(out(x, old).in_flight() > 8 << 10 && x.pipes[old].links[0].len() > 2);
    x.run(3 * SECOND);
    let now = x.now;
    for core in &mut x.end {
        core.fail_attachment(x.pipes[1 - old].id.0, PipeFailure::Aborted, now);
        core.after_pipe_change(now);
    }
    x.pipes[1 - old].dead = true;
    assert_eq!(x.state(old), OutState::Suspect);
    old
}

/// Lets the oldest record through and holds the rest back, as a carrier does
/// that repeats it after the outage.
fn trickle(x: &mut Sim, old: usize) {
    x.release(old, 0, 1);
    x.pipes[old].silent[1] = false;
    x.release(old, 1, usize::MAX);
    let back = x.until(ms(100), |x| {
        x.read();
        (x.state(old) == OutState::Active, None)
    });
    assert!(back, "the pipe did not return");
}

/// An acknowledgement of the oldest bytes ends the suspicion, but the rest
/// may be stuck. Another pipe carries the stream meanwhile, and what the
/// first one still holds.
#[test]
fn a_returned_pipe_first_delivers_what_it_holds() {
    for join_first in [true, false] {
        let mut x = sim(2, resuming);
        let old = backlog(&mut x);
        let new = if join_first {
            let new = x.join(steady(FAST), ms(5));
            x.run(ms(50));
            trickle(&mut x, old);
            new
        } else {
            trickle(&mut x, old);
            x.join(steady(FAST), ms(5))
        };
        x.run(ms(50));
        assert!(out(&x, old).returning() && out(&x, old).awaiting_proof());
        let sent = out(&x, old).sent();
        x.send(192 * KIB, ms(150));
        assert!(out(&x, old).sent() - sent <= 1 << 10, "{join_first}");
        assert_eq!(x.state(new), OutState::Active);
        // All it held has arrived: it serves again.
        x.restore(old);
        x.run(ms(100));
        let a = x.end[0].att(x.pipes[old].id.0).unwrap();
        assert!(SessionCore::delivers(a), "{join_first}");
    }
}

/// Without another pipe the returned one is the best there is.
#[test]
fn a_returned_pipe_alone_serves() {
    let mut x = sim(2, resuming);
    let old = backlog(&mut x);
    trickle(&mut x, old);
    assert!(SessionCore::delivers(
        x.end[0].att(x.pipes[old].id.0).unwrap()
    ));
    x.restore(old);
    x.send(192 * KIB, SECOND);
}

/// The keep-alive goes once more, on a pipe that delivers, when its own
/// turns suspect.
#[test]
fn a_keep_alive_is_repeated_once() {
    let mut x = sim(2, |_| ());
    std::sync::Arc::make_mut(&mut x.end[0].config)
        .scheduling
        .liveness
        .keep_alive_period = Some(5 * SECOND);
    let pipe = x.end[0].control_pipe(None).unwrap();
    let k = x.pipes.iter().position(|p| p.id.0 == pipe).unwrap();
    let (now, before) = (x.now, x.end[0].ping.next_seq);
    x.end[0].restart_idle(now);
    x.cut(k);
    x.run(9 * SECOND);
    assert_eq!(x.end[0].ping.next_seq, before + 2);
    assert!(x.end[0].ping.outstanding.is_none(), "not answered");
}

/// A timer that runs after the time to fail only then asks the pipe for an
/// answer, and waits for it.
#[test]
fn a_late_timer_waits_for_its_probe() {
    for pipes in [1, 2] {
        let mut x = sim(pipes, |cfg| {
            cfg.scheduling.liveness.dead_timeout = DeadTimeout::After(6 * SECOND);
        });
        x.cut(0);
        ping(&mut x, 0);
        x.run(ms(10));
        let late = x.now + 20 * SECOND;
        let id = x.pipes[0].id.0;
        let core = &mut x.end[0];
        core.handle_timeout(late);
        let a = core.att(id).unwrap();
        let o = a.out().unwrap();
        assert_eq!(o.state(), OutState::Suspect, "{pipes}");
        let due = core.failure_due(a, o, true).unwrap();
        assert!(
            due >= late + o.stall_cost(core.mp().peer_mad(), late),
            "{pipes}"
        );
        core.handle_timeout(due);
        let state = core.att(id).and_then(Attachment::out).map(OutPipe::state);
        assert_ne!(state, Some(OutState::Suspect), "{pipes}");
    }
}

/// A timer that runs after the idle timeout sends the keep-alive that was due
/// before, and the session ends only without an answer to it.
#[test]
fn a_late_timer_sends_the_keep_alive_first() {
    let mut x = sim(1, |_| ());
    let liveness = &mut std::sync::Arc::make_mut(&mut x.end[0].config)
        .scheduling
        .liveness;
    liveness.probe_jitter = 0.0;
    liveness.keep_alive_period = Some(5 * SECOND);
    let now = x.now;
    let core = &mut x.end[0];
    core.restart_idle(now);
    let idle = core.idle_timeout().unwrap();
    let answer = idle.checked_sub(5 * SECOND).unwrap();
    let late = now + idle + 10 * SECOND;
    core.handle_timeout(late);
    assert_eq!(core.state, State::Active);
    assert!(core.ping.request_pending);
    let end = late + answer;
    assert_eq!(core.idle_deadline, Some(end));
    core.handle_timeout(end);
    assert_ne!(core.state, State::Active);
}

/// The last pipe keeps its time whether or not the session can resume: a
/// replacement is dialed from the suspicion on, and the pipe may yet answer.
#[test]
fn the_last_pipe_keeps_its_time() {
    let auto = DeadTimeout::Auto;
    let six = DeadTimeout::After(6 * SECOND);
    for (resume, dead, want) in [
        (true, auto, 15_000),
        (false, auto, 15_000),
        (true, six, 6000),
        (false, six, 6000),
    ] {
        let mut x = sim(1, |cfg| {
            if resume {
                resuming(cfg);
            }
            cfg.scheduling.liveness.dead_timeout = dead;
        });
        x.cut(0);
        ping(&mut x, 0);
        x.run(ms(want - 100));
        let case = format!("{resume} {dead:?}");
        assert_eq!(x.state(0), OutState::Suspect, "{case}");
        x.run(ms(200));
        assert_ne!(x.end[0].state, State::Active, "{case}");
        // The other end sent nothing that is unanswered.
        assert_eq!(x.end[1].state, State::Active, "{case}");
    }
}

/// A closing session takes no new pipe, so its last one keeps its time.
#[test]
fn a_closing_session_keeps_its_last_pipe() {
    let mut x = sim(1, resuming);
    x.cut(0);
    let key = x.stream.unwrap();
    assert_eq!(x.end[0].write(key, &payload(512)).unwrap(), 512);
    x.run(ms(10));
    let now = x.now;
    x.end[0].close(crate::VarInt::from_u32(0x10), b"", now);
    x.run(ms(2100));
    let out = x.end[0].out_ref(0).unwrap();
    assert_ne!(out.state(), OutState::Failed);
    x.restore(0);
    x.run(2 * SECOND);
    assert_eq!(x.received, 512);
}

/// The idle timeout suspends a session whose pipes all stall, unless they
/// have a dead timeout of their own.
#[test]
fn idle_during_an_outage_suspends() {
    for (dead, state) in [
        (DeadTimeout::Auto, State::Suspended),
        (DeadTimeout::After(60 * SECOND), State::Closed),
    ] {
        let mut x = sim(2, |cfg| {
            resuming(cfg);
            cfg.timeouts.max_idle_timeout = Some(30 * SECOND);
            cfg.scheduling.liveness.dead_timeout = dead;
        });
        x.cut(0);
        x.cut(1);
        x.run(31 * SECOND);
        for core in &x.end {
            assert_eq!(core.state, state, "{dead:?}");
        }
    }
}

/// The silence of a pipe that only receives is its own once another one
/// received for longer than a whole probe interval after it.
#[test]
fn silent_receivers_prove_nothing_about_each_other() {
    let mut x = sim(1, |cfg| {
        cfg.scheduling.liveness.dead_timeout = DeadTimeout::After(30 * SECOND);
    });
    let now = x.now;
    let core = &mut x.end[0];
    for id in [101, 103] {
        let receiver = InPipe::new(Framing::ByteStream, 65_535, InState::Open, now);
        core.atts
            .insert(Attachment::accepted(id, 0, 0).with_inp(receiver));
    }
    let later = now + 21 * SECOND;
    core.review_service(later);
    let record = |core: &mut SessionCore, id, at| {
        core.rx = id;
        core.mp_record_end(5, at);
    };
    let isolated = |core: &SessionCore, id| core.att(id).unwrap().isolated();
    assert_eq!((isolated(core, 101), isolated(core, 103)), (None, None));
    record(core, 101, later);
    assert_eq!(isolated(core, 101), None);
    assert_eq!(isolated(core, 103), Some(later));
    // Later records do not extend the allowance.
    record(core, 101, later + SECOND);
    assert_eq!(isolated(core, 103), Some(later));
    let due = core.silence_due(core.att(103).unwrap()).unwrap();
    assert!(due > later && due < later + 9 * SECOND, "{:?}", due - later);
    record(core, 103, later + SECOND);
    assert_eq!(isolated(core, 103), None);
}

/// A pipe that awaits proof against a stalled one serves once that one is
/// gone, and the suspension ends with it.
#[test]
fn a_suspension_ends_with_the_stalled_pipe() {
    let mut x = sim(2, resuming);
    let (old, start) = (x.pipes[0].id.0, x.now);
    let now = start + SECOND;
    let core = &mut x.end[0];
    core.out_mut(old).unwrap().suspect(start, now);
    core.suspend(now);
    core.review_service(now);
    core.check_resume(now);
    assert_eq!(core.state, State::Suspended);
    core.fail_attachment(old, PipeFailure::Aborted, now);
    core.after_pipe_change(now);
    assert!(out(&x, 1).takes_new_data() && !out(&x, 1).awaiting_proof());
    assert_eq!(x.end[0].state, State::Active);
}

/// Replay protection under limit changes, against a model that remembers
/// every used ID: none is ever forgotten, and an unused one is refused only
/// below the highest floor the window ever had.
#[test]
fn limit_changes_forget_no_used_id() {
    use crate::proto::session::pipes::splitmix;
    for end in 0..2 {
        for seed in 0..8u64 {
            let mut state = seed;
            let mut below = |n: u64| splitmix(&mut state) % n;
            let mut x = sim(1, |_| ());
            let now = x.now;
            let core = &mut x.end[end];
            let parity = u64::from(core.mp().is_local(0));
            let mut used = std::collections::BTreeSet::new();
            let (mut high, mut floor) = (0, 0);
            for step in 0..1500 {
                let width = (2 * core.cap() as u64).max(64);
                let n: u64 = match below(12) {
                    0 => high + below(width),
                    1 => high + width + below(3),
                    2 | 3 => floor + below(4),
                    4 | 5 => high.max(3 * width) - below(3 * width),
                    _ => high + below(6),
                };
                // 0 is the bootstrap pair of the initiator, which is open.
                let n = n.max(1);
                let id = 2 * n + parity;
                let seen = used.contains(&n);
                match below(10) {
                    0..7 => {
                        let case = format!("end {end}, seed {seed}, step {step}, {n}");
                        assert_eq!(core.is_retired(id), seen || n < floor, "{case}");
                        if !seen && n >= floor {
                            core.use_peer_id(id, true);
                            used.insert(n);
                            if n > high {
                                high = n;
                                floor = floor.max(high.saturating_sub(width));
                            }
                        }
                    }
                    7 => {
                        core.on_pipe_abandon(id, 1, now).unwrap();
                        if n >= floor && n <= high + width {
                            used.insert(n);
                        }
                    }
                    _ => {
                        let mut policy = core.session_policy();
                        policy.revision += 1;
                        let most = 1 << below(9);
                        policy.limits.steady_attachments = 1 + u32::try_from(below(most)).unwrap();
                        policy.limits.join_headroom = u32::try_from(below(9)).unwrap();
                        core.set_session_policy(policy, now).unwrap();
                    }
                }
            }
            assert!(used.iter().all(|n| core.is_retired(2 * n + parity)));
        }
    }
}

/// How often and how long pipe `k` stalled.
fn stalls(x: &Sim, k: usize) -> (u64, Duration) {
    let window = Duration::from_secs(10);
    let details = x.end[0].pipe_diagnostics_at(x.pipes[k].id, x.now, window);
    let details = details.expect("attached");
    (details.stall_count, details.stall_time)
}

/// Pipe 0 falls silent with bytes under way, which are overdue by `late`.
fn overdue(x: &mut Sim, late: Duration) {
    x.cut(0);
    ping(x, 0);
    x.run(ms(1));
    let details = x.end[0].pipe_diagnostics(x.pipes[0].id).expect("attached");
    let due = details.ack_due_at.expect("bytes wait");
    x.run(due - x.now);
    assert_eq!(stalls(x, 0), (0, Duration::ZERO));
    x.run(late);
}

/// A stall lasts from the time the answer is due to the progress that ends
/// it, whether or not anyone looks meanwhile.
#[test]
fn stalls_are_counted_until_progress() {
    let run = |read: bool| {
        let mut x = sim(1, |_| ());
        let mut all = Vec::new();
        for (n, late) in [(1, 100), (2, 30)] {
            let before = stalls(&x, 0).1;
            x.cut(0);
            ping(&mut x, 0);
            x.run(ms(1));
            let details = x.end[0].pipe_diagnostics(x.pipes[0].id).unwrap();
            let due = details.ack_due_at.expect("bytes wait");
            for part in [due - x.now, ms(late)] {
                x.run(part);
                if read {
                    let (count, time) = stalls(&x, 0);
                    let now = x.now - due;
                    assert_eq!((count, time), (n - u64::from(now.is_zero()), before + now));
                }
            }
            x.restore(0);
            x.run(SECOND);
            let (count, time) = stalls(&x, 0);
            assert_eq!(count, n);
            // The answer took one more round trip at most.
            assert!(time > before + ms(late) && time < before + ms(late + 12));
            x.run(60 * SECOND);
            assert_eq!(stalls(&x, 0), (count, time), "idle");
            all.push(time);
        }
        all
    };
    assert_eq!(run(false), run(true));
}

/// What ends the wait or the knowledge of when it should end stops the count,
/// and the same wait is one stall however often that happens.
#[test]
fn an_interrupted_stall_counts_once() {
    use crate::proto::session::DirectionExclusion;
    for what in ["network", "closed", "excluded"] {
        // Without another pipe the session would be suspended meanwhile.
        let mut x = sim(2, |_| ());
        overdue(&mut x, ms(100));
        let (id, now) = (x.pipes[0].id, x.now);
        let excluded = DirectionExclusion {
            send: true,
            receive: false,
        };
        match what {
            "network" => x.end[0].network_changed(None, now),
            "closed" => {
                x.end[0].tick(now);
                x.end[0].closed_now();
            }
            _ => x.end[0].set_pipe_topology_exclusion(id, excluded, now),
        }
        assert_eq!(stalls(&x, 0), (1, ms(100)), "{what}");
        x.now += 2 * SECOND;
        let now = x.now;
        x.end[0].tick(now);
        assert_eq!(stalls(&x, 0), (1, ms(100)), "{what}");
        if what == "excluded" {
            x.end[0].set_pipe_topology_exclusion(id, DirectionExclusion::default(), now);
            x.now += ms(50);
            let now = x.now;
            x.end[0].tick(now);
            assert_eq!(stalls(&x, 0), (1, ms(150)));
        }
    }
}

/// What was under way when the host reports another network is sent again after
/// a wait in proportion to the round trip of the former one.
#[test]
fn a_network_change_has_lost_data_sent_in_time() {
    for rtt in [20, 80, 300].map(ms) {
        for bulk in [false, true] {
            let rates = vec![steady(12.5e6)];
            let mut x = Sim::configured(rtt / 2, &Scheduler::Affinity, rates, resuming);
            let (mut next, mut last, mut longest) = (x.now, x.now, Duration::ZERO);
            let mut run = |x: &mut Sim, time: Duration| {
                x.until(time, |x| {
                    let key = x.stream.unwrap();
                    if bulk {
                        x.end[0].write(key, &payload(64 * KIB)).unwrap();
                    } else if x.now >= next {
                        x.end[0].write(key, &payload(1000)).unwrap();
                        next = x.now + ms(50);
                    }
                    if x.read() > 0 {
                        longest = longest.max(x.now - last);
                        last = x.now;
                    }
                    (false, Some(next).filter(|&at| at > x.now))
                });
            };
            run(&mut x, 10 * SECOND);
            let round = out(&x, 0).path_rtt();
            x.cut(0);
            run(&mut x, ms(50));
            let now = x.now;
            x.end[0].network_changed(None, now);
            run(&mut x, ms(20));
            // A system reports one change in parts.
            let now = x.now;
            x.end[0].network_changed(None, now);
            // The handshake of the new connection.
            run(&mut x, rtt);
            x.join(steady(12.5e6), rtt / 2);
            run(&mut x, 5 * SECOND);
            // The least suspicion, or two waits for an answer that the peer may
            // hold back, and the way there.
            let most = ms(300) + 4 * round;
            assert!(longest <= most, "{rtt:?}, {bulk}: {longest:?}, {round:?}");
        }
    }
}
