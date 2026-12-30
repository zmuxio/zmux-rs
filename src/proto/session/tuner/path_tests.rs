//! One bulk stream on a virtual clock. Model serialization and propagation
//! separately so a deep carrier can queue the entire advertised window.
use super::super::{Config, Dir, Role, SessionCore};
use crate::util::f64_of;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[derive(Default)]
struct Path {
    window: u64,
    first: u64,
    later: u64,
    change: u64,
    rate: u64,
    slower: u64,
    read: u64,
    write: u64,
    deep: bool,
}

const SECOND: u64 = 1_000_000;
const TICK: u64 = 50;
const MIB: u64 = 1 << 20;

impl Path {
    // Time in microseconds, link speed in bytes/s, application budgets in bytes/ms.
    fn simulate(&self, seconds: u64) -> (f64, u64, f64) {
        let mut cfg = Config::default();
        cfg.windows.initial_stream_receive_window = self.window;
        cfg.windows.initial_connection_receive_window = MIB.max(self.window);
        let start = Instant::now();
        let mut s = SessionCore::new(cfg, Role::Client, None, start).unwrap();
        s.set_carrier_rtt(Some(Duration::from_micros(self.first)));
        let key = s.open(Dir::Bidi).unwrap();
        let mut stream = self.window;
        let mut conn = s.streams.recv_flow().limit_sent;
        let (mut sent, mut got, mut read, mut before) = (0u64, 0u64, 0u64, 0);
        let mut free = 0u64;
        let mut data = VecDeque::new();
        let mut credit = VecDeque::new();
        let mut peak = 0;
        let mut trials = 0u64;
        for tick in 0..seconds * SECOND / TICK {
            let us = tick * TICK;
            let now = start + Duration::from_micros(us);
            s.now = now;
            if us == (seconds - 2) * SECOND {
                before = read;
            }
            let delay = if us < self.change {
                self.first
            } else {
                self.later
            } / 2;
            let rate = if self.slower != 0 && us / (SECOND / 2) % 2 == 1 {
                self.slower
            } else {
                self.rate
            };
            let budget = |n| {
                if n == 0 {
                    u64::MAX
                } else {
                    n * (us / 1000 + 1)
                }
            };
            while let Some((_, a, b)) = credit.pop_front_if(|&mut (at, _, _)| at <= us) {
                stream = a;
                conn = b;
            }
            let limit = stream.min(conn).min(budget(self.write));
            while sent < limit && (self.deep || free.saturating_sub(us) * rate / SECOND < 128 << 10)
            {
                let n = (limit - sent).min(16 << 10);
                sent += n;
                free = free.max(us) + (n * SECOND).div_ceil(rate);
                data.push_back((free + delay, n, sent == stream, sent == conn));
            }
            while let Some((_, n, sb, cb)) = data.pop_front_if(|&mut (at, _, _, _)| at <= us) {
                got += n;
                s.streams.count_received(n);
                s.streams.recv_mut(key).unwrap().received = got;
                s.credit_received(n, n, 0);
                s.autotune_data(key, got, n, true, now);
                if sb {
                    let r = s.streams.recv_mut(key).unwrap();
                    r.cold_mut().blocked_seen = Some(got);
                    r.tuner.out_of_credit(got);
                }
                if cb {
                    s.streams.data_blocked_received(got);
                }
            }
            let next = got.min(budget(self.read));
            if next > read {
                s.credit_consumed(next - read);
                read = next;
                s.streams.recv_mut(key).unwrap().read_offset = read;
            }
            s.streams.check_stream_credit(key);
            let mut changed = false;
            if s.streams.recv_flow().update_pending {
                let wanted = s.session_credit_value(now);
                let value = s.reserve_receive_credit(wanted);
                s.streams.max_data_written(value);
                s.streams.max_data_settled(false);
                changed = true;
            }
            if s.streams.recv(key).unwrap().update_pending {
                let value = s.stream_credit_value(key, now).unwrap();
                let r = s.streams.recv_mut(key).unwrap();
                let old = r.limit;
                if value > old {
                    r.limit = value;
                    r.tuner.sent(old, value, r.received == old);
                    changed = true;
                }
                s.streams.mark_stream_update(key, false);
            }
            let r = s.streams.recv(key).unwrap();
            if changed {
                credit.push_back((us + delay, r.limit, s.streams.recv_flow().limit_sent));
            }
            peak = peak.max(r.window);
            trials += u64::from(r.tuner.validating());
        }
        let mbps = f64_of(read - before) * 8. / 2e6;
        let share = f64_of(trials * TICK) / f64_of(seconds * SECOND);
        eprintln!(
            "{mbps:.2} Mbit/s, peak {} KiB, trial share {share:.4}",
            peak >> 10
        );
        (mbps, peak, share)
    }
}

#[test]
fn longer_path() {
    let mut failures = Vec::new();
    for (name, window, first, later, change, rate, want) in [
        ("unchanged", 32768, 10000, 10000, 0, 12_500_000, 99.),
        ("short", 32768, 100, 100, 0, 125_000_000, 990.),
        ("before-bulk", 32768, 100, 100_000, 0, 12_500_000, 99.),
        ("10ms", 32768, 100, 10000, 2, 12_500_000, 99.),
        ("100ms", 32768, 100, 100_000, 2, 12_500_000, 99.),
        ("both-scopes", MIB, 100, 100_000, 2, 12_500_000, 99.),
        ("10x", 32768, 10000, 100_000, 2, 12_500_000, 99.),
        ("fast", MIB, 100, 100_000, 2, 125_000_000, 990.),
    ] {
        eprint!("{name} ");
        let (rate, _, _) = Path {
            window,
            first,
            later,
            change: change * SECOND,
            rate,
            ..Path::default()
        }
        .simulate(10);
        if rate < want {
            failures.push(name);
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn window_stays() {
    for (name, read, write, deep, slower) in [
        ("slow-reader", 1600, 0, false, 0),
        ("slow-writer", 0, 4000, false, 0),
        ("queued-path", 0, 0, true, 0),
        ("varying-path", 0, 0, true, 4_000_000),
    ] {
        eprint!("{name} ");
        let (_, peak, share) = Path {
            window: MIB,
            first: 10000,
            later: 10000,
            read,
            write,
            deep,
            slower,
            rate: 12_500_000,
            ..Path::default()
        }
        .simulate(60);
        assert!(peak <= 2 * MIB && share <= 0.1, "{name}");
    }
}
