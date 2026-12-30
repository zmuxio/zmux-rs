use super::{Records, Role, SessionCore, StreamKey, TransmitBuf};
use crate::MemoryBudget;
use crate::proto::frame::Stream;
use crate::proto::session::{Config, Dir, WindowIncrease, config::Cap, recv_store::ReceiveStore};
use std::time::{Duration, Instant};

const W: u64 = 16 << 10;

fn session(stream: u64, conn: u64, predicate: bool) -> SessionCore {
    let mut cfg = Config::default();
    cfg.windows.initial_stream_receive_window = stream;
    cfg.windows.initial_connection_receive_window = conn;
    cfg.memory_budget = Some(MemoryBudget::new(None));
    if predicate {
        cfg.hooks.allow_connection_window_increase = Some(WindowIncrease::new(|_| true));
    }
    SessionCore::new(cfg, Role::Server, None, Instant::now()).unwrap()
}

fn arrive(s: &mut SessionCore, id: u64, data: &[u8]) -> StreamKey {
    let offset = s
        .streams
        .key_of(id)
        .and_then(|k| s.streams.recv(k))
        .map_or(0, |r| r.received);
    s.on_stream(
        Stream {
            stream_id: id,
            offset,
            data,
            fin: data.is_empty(),
            explicit_len: true,
            explicit_offset: true,
        },
        8,
        s.now,
        None,
    )
    .unwrap();
    s.streams.key_of(id).unwrap()
}

fn feed(s: &mut SessionCore, id: u64, n: u64, ms: u64) -> StreamKey {
    s.tick(s.now + Duration::from_millis(ms));
    let mut buf = vec![42; usize::try_from(n).unwrap()];
    let k = arrive(s, id, &buf);
    assert_eq!(s.read(k, &mut buf).unwrap().unwrap().0, buf.len());
    k
}

fn publish(s: &mut SessionCore) -> u64 {
    let mut out = TransmitBuf::default();
    let mut w = Records::new(&mut out, 8192);
    s.write_control(&mut w, s.now);
    s.write_stream_controls(&mut w, s.now);
    w.finish()
}

fn rounds(s: &mut SessionCore, id: u64, count: usize, n: u64, ms: u64) -> StreamKey {
    for _ in 0..count {
        feed(s, id, n, ms);
        publish(s);
    }
    s.streams.key_of(id).unwrap()
}

fn start(s: &mut SessionCore) -> StreamKey {
    rounds(s, 0, 3, W, 100)
}

fn windows(s: &SessionCore, k: StreamKey, stream: u64, conn: u64) {
    assert_eq!(
        (
            s.streams.recv(k).unwrap().window,
            s.streams.recv_flow().window,
            s.funded_window()
        ),
        (stream, conn, conn)
    );
}

#[test]
fn undo_preserves_earned_credit_and_repair() {
    for (stream, conn) in [(8 * W, W), (W, 8 * W), (W, W)] {
        let mut s = session(stream, conn, false);
        let k = start(&mut s);
        windows(&s, k, stream.max(2 * W), conn.max(2 * W));
        rounds(&mut s, 0, 8, W / 2, 50);
        feed(&mut s, 0, W / 2, 50);
        let r = s.streams.recv(k).unwrap();
        let due = r.read_offset + r.window;
        let conn_due = s.streams.recv_flow().credit();
        if stream == W {
            assert!(due > r.limit);
        }
        publish(&mut s);
        if conn == W {
            assert!(s.streams.recv_flow().limit_sent >= conn_due);
        }
        if stream == W {
            let r = s.streams.recv_mut(k).unwrap();
            assert!(r.limit >= due);
            let limit = r.limit;
            r.resend = true;
            s.streams.queue_ctrl(k);
            assert!(publish(&mut s) > 0);
            assert_eq!(s.streams.recv(k).unwrap().limit, limit);
        }
        rounds(&mut s, 0, 10, W / 2, 50);
        windows(&s, k, stream, conn);
    }
}

#[test]
fn successive_and_simultaneous_trials() {
    let mut s = session(W, W, false);
    for id in [0, 4, 8, 12] {
        rounds(&mut s, id, 3, W, 100);
        let k = rounds(&mut s, id, 15, W / 2, 50);
        windows(&s, k, W, W);
    }
    let mut s = session(W, 2 * W, false);
    for (count, n, ms, window) in [(3, W, 50, 2 * W), (17, W / 2, 25, W)] {
        for _ in 0..count {
            feed(&mut s, 0, n, ms);
            feed(&mut s, 4, n, ms);
            publish(&mut s);
        }
        for id in [0, 4] {
            windows(&s, s.streams.key_of(id).unwrap(), window, 2 * window);
        }
    }
}

#[test]
fn late_approval_cannot_enlarge_the_delta() {
    for stream in [8 * W, W] {
        let mut s = session(stream, W, true);
        if stream > W {
            s.set_carrier_rtt(Some(Duration::from_millis(10)));
        }
        start(&mut s);
        let (token, delta) = s.take_window_increase().unwrap();
        assert_eq!(delta, W);
        s.answer_window_increase(token, true);
        publish(&mut s);
        assert_eq!(s.window_growth(), W);
        if stream > W {
            rounds(&mut s, 0, 1, 3 * W / 4, 10);
        } else {
            rounds(&mut s, 0, 1, W, 100);
        }
        let offer = s.take_window_increase();
        rounds(&mut s, 0, 12, W / 2, 50);
        assert_eq!(s.window_growth(), 0);
        if let Some((token, delta)) = offer {
            assert_eq!(delta, W);
            s.answer_window_increase(token, true);
            assert_eq!(s.window_growth(), 0);
        }
    }
}

#[test]
fn expired_approval_and_memory_wait() {
    for room in [None, Some(0), Some(W / 2)] {
        let mut s = session(8 * W, W, true);
        let k = start(&mut s);
        let (token, _) = s.take_window_increase().unwrap();
        let b = s.config.memory_budget.clone().unwrap();
        if let Some(room) = room {
            b.set_limit(Some(
                b.used() - ReceiveStore::cost(s.receive_credit.as_ref().unwrap().positions())
                    + ReceiveStore::DIRECTION_COST
                    + ReceiveStore::cost(W + s.local_tp().max_record_size() + room)
                    + 1,
            ));
        } else {
            s.set_carrier_rtt(Some(Duration::from_millis(100)));
        }
        s.answer_window_increase(token, true);
        if let Some(room) = room {
            assert_eq!(s.window_growth(), room);
            assert_eq!(s.growth_wait().is_some(), room == 0);
            publish(&mut s);
            rounds(&mut s, 0, 10, W / 2, 50);
            b.set_limit(None);
            assert!(!s.retry_growth());
        }
        assert!(s.growth_wait().is_none());
        windows(&s, k, 8 * W, W);
    }
}

#[test]
fn stream_request_expires_on_validation_or_end() {
    for conn in [W, 2 * W] {
        let mut s = session(W, conn, true);
        rounds(&mut s, 0, 2, W, 100);
        let k = feed(&mut s, 0, W, 100);
        // Select the stream update first, so it owns the pending request.
        s.stream_credit_value(k, s.now);
        let offer = s.take_window_increase();
        publish(&mut s);
        if conn == W {
            assert!(offer.is_some());
            arrive(&mut s, 0, &[]);
        } else {
            rounds(&mut s, 0, 12, W / 2, 50);
        }
        if let Some((token, delta)) = offer {
            assert_eq!(delta, W);
            s.answer_window_increase(token, true);
        }
        windows(&s, k, W, conn);
    }
}

#[test]
fn fin_and_stop_prevent_queued_growth() {
    for fin in [true, false] {
        let mut s = session(W, 2 * W, false);
        rounds(&mut s, 0, 2, W, 100);
        let k = feed(&mut s, 0, W, 100);
        let r = s.streams.recv(k).unwrap();
        assert!(r.update_pending);
        let limit = r.limit;
        if fin {
            arrive(&mut s, 0, &[]);
        } else {
            s.stop(k, 0u32.into()).unwrap();
        }
        publish(&mut s);
        let r = s.streams.recv(k).unwrap();
        assert!(r.tuner.is_empty());
        assert_eq!(r.limit, limit);
        windows(&s, k, W, 2 * W);
    }
}

#[test]
fn rejection_needs_new_input() {
    for reserved in [false, true] {
        let mut s = session(W, W, true);
        if !reserved {
            s.receive_credit = None;
        }
        let k = start(&mut s);
        for i in 0..5 {
            let offer = s.take_window_increase();
            if i == 0 {
                assert!(offer.is_some());
            }
            if let Some((token, _)) = offer {
                s.answer_window_increase(token, false);
            }
            windows(&s, k, W, W);
            for _ in 0..3 {
                publish(&mut s);
                assert!(s.take_window_increase().is_none());
            }
            rounds(&mut s, 0, 1, W / 4, 25);
        }
    }
}

#[test]
fn path_change_before_output_and_one_byte_trial() {
    for capped in [false, true] {
        let mut s = session(W, 8 * W, false);
        if capped {
            std::sync::Arc::make_mut(&mut s.config)
                .windows
                .max_stream_receive_window = Cap::Fixed(W + 1);
        }
        s.set_carrier_rtt(Some(Duration::from_millis(1)));
        let k = start(&mut s);
        windows(&s, k, if capped { W + 1 } else { 2 * W }, 8 * W);
        if capped {
            rounds(&mut s, 0, 1024, W / 4, 25);
            assert!(s.streams.recv(k).unwrap().tuner.idle());
        } else {
            feed(&mut s, 0, W / 2, 50);
            s.set_carrier_rtt(Some(Duration::from_millis(2)));
            publish(&mut s);
            assert!(!s.streams.recv(k).unwrap().tuner.validating());
            rounds(&mut s, 0, 3, W / 2, 50);
        }
        windows(&s, k, W, 8 * W);
    }
}

#[test]
fn local_window_accounting_follows_reversion() {
    let mut s = session(W, 8 * W, false);
    let k = s.open(Dir::Bidi).unwrap();
    s.streams.assign_id(k, false).unwrap();
    assert_eq!(s.streams.local_recv_window(), W);
    rounds(&mut s, 1, 3, W, 100);
    assert_eq!(s.streams.local_recv_window(), 2 * W);
    rounds(&mut s, 1, 12, W / 2, 50);
    assert_eq!(s.streams.local_recv_window(), W);
    arrive(&mut s, 1, &[]);
    assert_eq!(s.read(k, &mut [0]).unwrap(), Some((0, true)));
    assert_eq!(s.streams.local_recv_window(), 0);
}

#[test]
fn unread_byte_does_not_pin_a_trial_and_pressure_keeps_promises() {
    const LARGE: u64 = 4 << 20;
    for (w, unread) in [(W, true), (LARGE, true), (LARGE, false)] {
        let mut s = session(8 * w, w, false);
        let b = s.config.memory_budget.clone().unwrap();
        let other = unread.then(|| arrive(&mut s, 4, &[42]));
        let mut left = w - u64::from(unread);
        for _ in 0..3 {
            s.tick(s.now + Duration::from_millis(100));
            while left != 0 {
                let n = left.min(W);
                feed(&mut s, 0, n, 0);
                left -= n;
            }
            publish(&mut s);
            left = w;
        }
        assert_eq!(s.window_growth(), w);
        let peak = b.used();
        let limit = s.streams.recv_flow().limit_sent;
        if !unread {
            b.set_limit(Some(peak));
            s.tick(s.now);
            assert_eq!(s.streams.recv_flow().limit_sent, limit);
            assert!(
                s.receive_credit.as_ref().unwrap().positions()
                    >= s.streams.recv_flow().unsettled(limit)
            );
            b.set_limit(None);
        }
        if w == W {
            rounds(&mut s, 0, 99, W / 2, 50);
        } else {
            rounds(&mut s, 0, if unread { 1536 } else { 512 }, W, 1);
            if unread {
                b.set_limit(Some(peak));
                rounds(&mut s, 0, 256, W, 1);
                assert!(!b.pressure());
            }
        }
        s.reclaim_receive_space(true);
        assert_eq!(s.streams.recv_flow().buffered, u64::from(unread));
        assert_eq!(s.window_growth(), 0);
        assert_eq!(
            s.receive_credit.as_ref().unwrap().positions(),
            w + u64::from(unread)
        );
        if let Some(k) = other {
            let mut byte = [0];
            s.read(k, &mut byte).unwrap().unwrap();
            assert_eq!(byte, [42]);
            s.reclaim_receive_space(true);
            assert_eq!(s.receive_credit.as_ref().unwrap().positions(), w);
        }
    }
}

#[test]
fn repeated_resume_interrupts_both_trials() {
    let (mut s, k) =
        crate::proto::session::sched::tests::two_pipes(crate::sched::Scheduler::SpreadEta, None, 1);
    let conn = s.streams.recv_flow().window;
    let stream = s.streams.recv(k).unwrap().window;
    for _ in 0..3 {
        let path = s.tuning_path;
        {
            let t = &mut s.streams.recv_mut(k).unwrap().tuner;
            let w = stream;
            t.prepare_trial(w, s.now);
            t.refresh(path);
            t.grew(w, 2 * w, true);
        }
        s.streams.set_stream_window(k, 2 * stream);
        let t = s.streams.session_tuner();
        t.prepare_trial(conn, s.now);
        t.refresh(path);
        t.grew(conn, 2 * conn, true);
        s.streams.set_session_window(2 * conn);
        s.suspend(s.now);
        s.check_resume(s.now);
        assert!(s.suspended_since().is_none());
        for _ in 0..2 {
            s.session_credit_value(s.now);
            s.stream_credit_value(k, s.now);
            s.credit_received(0, 0, conn);
            s.streams.recv_mut(k).unwrap().read_offset += stream;
        }
        assert_eq!(s.streams.recv_flow().window, conn);
        assert_eq!(s.streams.recv(k).unwrap().window, stream);
    }
}
