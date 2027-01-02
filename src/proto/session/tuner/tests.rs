use std::time::{Duration, Instant};

use super::TRIPS;
use crate::proto::frame::Stream;
use crate::proto::session::{
    Cap, Config, Dir, Role, Scheduler, SessionCore, StreamKey, TransmitBuf, UniCredit,
    WindowIncrease, output::Records, sched::tests::two_pipes,
};

const MS: Duration = Duration::from_millis(1);
const PAUSE: Duration = Duration::from_secs(60);
/// The default initial windows.
const STREAM: u64 = 256 << 10;
const SESSION: u64 = 1 << 20;
/// The frame type handed to the handlers (only error details use it).
const TY: u64 = 0x08;

struct Receiver(SessionCore);

impl Receiver {
    fn new(config: Config) -> Self {
        Self(SessionCore::new(config, Role::Server, None, Instant::now()).unwrap())
    }

    fn at(&mut self, id: u64, offset: u64, n: u64, fin: bool) -> StreamKey {
        let data = vec![42; usize::try_from(n).unwrap()];
        let frame = Stream {
            stream_id: id,
            offset,
            data: &data,
            fin,
            explicit_offset: true,
            explicit_len: true,
        };
        self.0.on_stream(frame, TY, self.0.now, None).unwrap();
        self.0.streams.key_of(id).unwrap()
    }

    fn feed(&mut self, id: u64, n: u64, fin: bool) -> StreamKey {
        let received = self.0.streams.key_of(id);
        let received = received.and_then(|k| self.0.streams.recv(k));
        self.at(id, received.map_or(0, |r| r.received), n, fin)
    }

    fn take(&mut self, key: StreamKey, n: u64) {
        let mut left = vec![0; usize::try_from(n).unwrap()];
        while !left.is_empty() {
            let (got, _) = self.0.read(key, &mut left).unwrap().unwrap();
            assert_ne!(got, 0);
            left.truncate(left.len() - got);
        }
        self.publish();
    }

    fn publish(&mut self) {
        let mut out = TransmitBuf::default();
        let mut w = Records::new(&mut out, 8192);
        self.0.write_control(&mut w, 0, self.0.now);
        self.0.write_stream_controls(&mut w);
        w.finish();
    }

    fn pass(&mut self, id: u64, n: u64) -> StreamKey {
        let key = self.feed(id, n, false);
        self.take(key, n);
        key
    }

    fn wait(&mut self, time: Duration) {
        self.0.now += time;
    }

    fn windows(&self, key: StreamKey) -> (u64, u64) {
        let stream = self.0.streams.recv(key).unwrap().window;
        (stream, self.0.streams.recv_flow().window)
    }
}

#[test]
fn a_quarter_read_doubles_a_window() {
    let mut r = Receiver::new(Config::default());
    let k = r.feed(0, STREAM / 4, false);
    r.take(k, STREAM / 4 - 1);
    assert_eq!(r.windows(k), (STREAM, SESSION));
    r.take(k, 1);
    assert_eq!(r.windows(k), (2 * STREAM, SESSION));
    r.feed(0, STREAM / 2, false);
    r.take(k, STREAM / 2 - 1);
    assert_eq!(r.windows(k), (2 * STREAM, SESSION));
    r.take(k, 1);
    assert_eq!(r.windows(k), (4 * STREAM, SESSION));
    for _ in 0..4 {
        r.pass(0, STREAM / 4);
    }
    assert_eq!(r.windows(k), (8 * STREAM, 2 * SESSION));
}

#[test]
fn a_reader_that_is_behind_keeps_its_window() {
    let mut r = Receiver::new(Config::default());
    let k = r.feed(0, STREAM / 2 + 1, false);
    r.take(k, STREAM / 2);
    for _ in 0..20 {
        r.pass(0, STREAM / 2);
    }
    assert_eq!(r.windows(k), (STREAM, SESSION));
    r.take(k, 1);
    assert_eq!(r.windows(k), (2 * STREAM, 2 * SESSION));
}

/// The round trip is the one known when the period begins. A pause does not
/// count: the first quarter after it is in time.
#[test]
fn a_slow_quarter_does_not_grow_a_window() {
    let mut r = Receiver::new(Config::default());
    let eighths = |r: &mut Receiver, n, step| {
        let mut key = None;
        for _ in 0..n {
            r.wait(step);
            key = Some(r.pass(0, STREAM / 8));
        }
        key.unwrap()
    };
    for rtt in [MS, 100 * MS, 10 * MS] {
        r.0.set_carrier_rtt(Some(rtt));
        r.wait(PAUSE);
        let k = eighths(&mut r, 100, rtt * TRIPS + Duration::from_nanos(1));
        assert_eq!(r.windows(k), (STREAM, SESSION), "{rtt:?}");
    }
    r.wait(PAUSE);
    let k = eighths(&mut r, 2, 10 * MS);
    assert_eq!(r.windows(k), (2 * STREAM, SESSION));
}

/// The peer's report that it ran out of credit, also of an older limit,
/// lets a window grow at any pace, once.
#[test]
fn a_blocked_report_allows_one_growth() {
    let mut r = Receiver::new(Config::default());
    let k = r.pass(0, 1);
    let old = r.0.streams.recv(k).unwrap().limit;
    let slow = |r: &mut Receiver| {
        for _ in 0..16 {
            r.wait(1000 * MS);
            r.pass(0, STREAM / 8);
        }
    };
    slow(&mut r);
    assert_eq!(r.windows(k), (STREAM, SESSION));
    for w in [STREAM, 2 * STREAM] {
        r.0.on_stream_data_blocked(0, old + w, TY).unwrap();
        slow(&mut r);
        assert_eq!(r.windows(k), (2 * w, SESSION));
    }
}

#[test]
fn growth_ends_at_the_caps_and_with_the_stream() {
    let mut config = Config::default();
    config.windows.max_stream_receive_window = Cap::Fixed(3 * STREAM);
    config.windows.max_connection_receive_window = Cap::Fixed(SESSION + 1);
    let mut r = Receiver::new(config);
    let (a, b) = (r.pass(0, 1), r.pass(4, 1));
    r.0.set_receive_window(b, STREAM, 0).unwrap();
    for _ in 0..40 {
        r.pass(0, STREAM / 4);
        r.pass(4, STREAM / 4);
    }
    assert_eq!(r.windows(a), (3 * STREAM, SESSION + 1));
    // Its own setting has no cap.
    assert_eq!(r.windows(b), (SESSION + 1, SESSION + 1));
    let c = r.feed(8, STREAM, true);
    r.take(c, STREAM / 2);
    assert_eq!(r.windows(c).0, STREAM);
    r.take(c, STREAM / 2);
}

#[test]
fn an_unread_stream_holds_back_neither_the_others_nor_the_session() {
    let mut r = Receiver::new(Config::default());
    let idle = r.feed(0, STREAM, false);
    let k = r.pass(4, 1);
    for _ in 0..64 {
        r.pass(4, STREAM / 4);
    }
    assert_eq!(r.windows(idle).0, STREAM);
    let (stream, session) = r.windows(k);
    assert!(
        stream >= 32 * STREAM && session >= 8 * SESSION,
        "{stream} {session}"
    );
}

/// Short streams fit their windows. Together they need a larger session
/// window only once the peer runs out of it.
#[test]
fn short_streams_leave_the_session_window() {
    const SIZE: u64 = 4 << 10;
    let config = Config {
        max_incoming_streams: 1 << 12,
        ..Config::default()
    };
    let mut r = Receiver::new(config);
    let mut id = 0;
    let mut quarter = |r: &mut Receiver| {
        for _ in 0..SESSION / 4 / SIZE {
            let k = r.feed(id, SIZE, true);
            r.take(k, SIZE);
            id += 4;
        }
    };
    for _ in 0..4 {
        quarter(&mut r);
    }
    assert_eq!(r.0.window_growth(), 0);
    for _ in 0..2 {
        let flow = r.0.streams.recv_flow();
        let (window, limit) = (flow.window, flow.limit_sent);
        r.0.streams.data_blocked_received(limit);
        quarter(&mut r);
        quarter(&mut r);
        assert_eq!(r.0.streams.recv_flow().window, 2 * window);
    }
}

/// Several pipes deliver out of order. What lies behind a gap cannot be
/// read, so it says nothing about the reader.
#[test]
fn data_behind_a_gap_is_not_unread() {
    let mut r = Receiver(two_pipes(Scheduler::SpreadEta, None, 0).0);
    r.0.features.preamble = false;
    let k = r.feed(1, STREAM / 4, false);
    r.at(1, STREAM / 2, STREAM / 4, false);
    r.take(k, STREAM / 4);
    assert_eq!(r.windows(k), (2 * STREAM, SESSION));
}

#[test]
fn growth_pauses_from_the_buffer_cap_to_half_of_it() {
    let mut config = Config {
        max_incoming_streams: 8,
        max_incoming_uni_streams: UniCredit::Limit(0),
        ..Config::default()
    };
    config.windows.max_connection_receive_window = Cap::Fixed(2 << 20);
    let mut r = Receiver::new(config).0;
    let half = r.buffer_cap() / 2;
    r.credit_received(2 * half, 2 * half, 0);
    assert!(!r.may_grow());
    r.credit_consumed(half);
    assert!(!r.may_grow());
    r.credit_consumed(1);
    assert!(r.may_grow());
    r.credit_received(half, half, 0);
    assert!(r.may_grow());
}

/// After a refusal the next progress asks again.
#[test]
fn a_refused_growth_is_proposed_again() {
    let mut config = Config::default();
    config.hooks.allow_connection_window_increase = Some(WindowIncrease::new(|_| true));
    let mut r = Receiver::new(config);
    for grant in [false, false, true] {
        let proposed = (0..4).find_map(|_| {
            r.pass(0, STREAM / 4);
            r.0.take_window_increase()
        });
        let (token, delta) = proposed.expect("a quarter of the session window was read");
        assert_eq!(delta, SESSION);
        r.0.answer_window_increase(token, grant);
    }
    assert_eq!(r.0.window_growth(), SESSION);
}

/// The sum of the local streams' windows follows their growth.
#[test]
fn local_windows_count_until_the_stream_ends() {
    let mut r = Receiver::new(Config::default());
    let k = r.0.open(Dir::Bidi).unwrap();
    r.0.streams.assign_id(k, false).unwrap();
    assert_eq!(r.0.streams.local_recv_window(), STREAM);
    r.pass(1, STREAM / 4);
    assert_eq!(r.0.streams.local_recv_window(), 2 * STREAM);
    r.feed(1, 0, true);
    assert_eq!(r.0.read(k, &mut [0]).unwrap(), Some((0, true)));
    assert_eq!(r.0.streams.local_recv_window(), 0);
}

/// A listener's sessions keep what they were granted. Sessions that come
/// later still get in.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
#[test]
fn growth_leaves_a_quarter_of_a_listeners_budget() {
    use crate::atomic::AtomicI64;
    use std::sync::Arc;
    const LIMIT: u64 = 64 << 20;
    let budget = crate::MemoryBudget::new(Some(LIMIT));
    let session = || {
        let config = Config {
            memory_budget: Some(budget.clone()),
            ..Config::default()
        };
        let mut r = Receiver::new(config);
        // Negative: no bound of its own on a session's growth.
        r.0.link_growth(Arc::new(AtomicI64::new(-1)));
        r
    };
    let mut all: Vec<_> = (0..6).map(|_| session()).collect();
    let before = budget.used();
    for r in &mut all {
        for _ in 0..512 {
            r.pass(0, STREAM / 4);
        }
    }
    // The turnover of a record per session may come on top.
    let record = all[0].0.local_tp().max_record_size();
    let turnover = 6 * super::super::recv_store::ReceiveStore::cost(record);
    let used = budget.used();
    assert!(
        used > before && used <= LIMIT * 3 / 4 + turnover,
        "{before} {used}"
    );
    assert!(!budget.pressure());
    session();
}
