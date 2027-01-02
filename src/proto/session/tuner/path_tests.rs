//! One bulk stream over a path that changes, on a virtual clock.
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
    read: u64,
    write: u64,
    /// The reader only comes this often, if set.
    every: u64,
}

const SECOND: u64 = 1_000_000;
const TICK: u64 = 50;
const MIB: u64 = 1 << 20;

impl Path {
    // Time in microseconds, link speed in bytes/s, application budgets in bytes/ms.
    /// The rate over the last two seconds and the most unread data.
    fn simulate(&self, seconds: u64) -> (f64, u64) {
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
        let mut data = VecDeque::<(u64, u64, bool, bool)>::new();
        let mut credit = VecDeque::<(u64, u64, u64)>::new();
        let (mut peak, mut unread) = (0, 0);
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
            let rate = self.rate;
            let budget = |n| {
                if n == 0 {
                    u64::MAX
                } else {
                    n * (us / 1000 + 1)
                }
            };
            while credit.front().is_some_and(|c| c.0 <= us)
                && let Some((_, a, b)) = credit.pop_front()
            {
                stream = a;
                conn = b;
            }
            let limit = stream.min(conn).min(budget(self.write));
            while sent < limit && free.saturating_sub(us) * rate / SECOND < 128 << 10 {
                let n = (limit - sent).min(16 << 10);
                sent += n;
                free = free.max(us) + (n * SECOND).div_ceil(rate);
                data.push_back((free + delay, n, sent == stream, sent == conn));
            }
            while data.front().is_some_and(|d| d.0 <= us)
                && let Some((_, n, sb, cb)) = data.pop_front()
            {
                got += n;
                s.streams.count_received(n);
                s.streams.recv_mut(key).unwrap().received = got;
                s.credit_received(n, n, 0);
                let r = s.streams.recv_mut(key).unwrap();
                r.contig = got;
                if sb {
                    r.cold_mut().blocked_seen = Some(got);
                    r.usage.ran_out();
                }
                if cb {
                    s.streams.data_blocked_received(got);
                }
            }
            unread = unread.max(got - read);
            let next = if self.every != 0 && !us.is_multiple_of(self.every) {
                read
            } else {
                got.min(budget(self.read))
            };
            if next > read {
                let n = next - read;
                read = next;
                s.streams.recv_mut(key).unwrap().read_offset = read;
                s.credit_consumed(n);
                s.tune_read(key, n);
            }
            s.streams.check_stream_credit(key);
            let mut changed = false;
            if s.streams.recv_flow().update_pending {
                let wanted = s.session_credit_value();
                let value = s.reserve_receive_credit(wanted);
                s.streams.max_data_written(value);
                s.streams.max_data_settled(false);
                changed = true;
            }
            if s.streams.recv(key).unwrap().update_pending {
                let value = s.stream_credit_value(key).unwrap();
                let r = s.streams.recv_mut(key).unwrap();
                if value > r.limit {
                    r.limit = value;
                    changed = true;
                }
                s.streams.mark_stream_update(key, false);
            }
            let r = s.streams.recv(key).unwrap();
            if changed {
                credit.push_back((us + delay, r.limit, s.streams.recv_flow().limit_sent));
            }
            peak = peak.max(r.window);
        }
        let mbps = f64_of(read - before) * 8. / 2e6;
        eprintln!(
            "{mbps:.2} Mbit/s, window {} KiB, unread {} KiB",
            peak >> 10,
            unread >> 10
        );
        (mbps, unread)
    }
}

/// A path that became longer gets its throughput back, whatever the initial
/// window and however long ago the change was.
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
        ("5s", 262_144, 5_000_000, 5_000_000, 0, 12_500_000, 99.),
    ] {
        eprint!("{name} ");
        let (rate, _) = Path {
            window,
            first,
            later,
            change: change * SECOND,
            rate,
            ..Path::default()
        }
        .simulate(if first < SECOND { 10 } else { 90 });
        if rate < want {
            failures.push(name);
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

/// Large windows cost no memory with a reader that keeps up. One that is
/// slower than the path keeps the window it has.
#[test]
fn unread_data() {
    const INITIAL: u64 = 256 << 10;
    for (name, read, write, every, want, most) in [
        ("fast-reader", 0, 0, 0, 99., 128 << 10),
        ("slow-reader", 1600, 0, 0, 12.7, INITIAL),
        ("slow-writer", 0, 4000, 0, 31.9, 128 << 10),
        // What arrives between two visits, and a tenth.
        ("bursts", 0, 0, SECOND / 5, 99., 12_500_000 * 22 / 100),
    ] {
        eprint!("{name} ");
        let (rate, unread) = Path {
            window: INITIAL,
            first: 10000,
            later: 10000,
            read,
            write,
            every,
            rate: 12_500_000,
            ..Path::default()
        }
        .simulate(20);
        assert!(rate >= want && unread <= most, "{name}");
    }
}
