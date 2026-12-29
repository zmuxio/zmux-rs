//! Regression tests from the review of the session core: two cores
//! connected in memory.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    reason = "test and bench values are small and bounded; checked conversions would only add noise"
)]
#![allow(
    clippy::large_stack_arrays,
    reason = "scenario code: buffers and futures stay on the stack on purpose, long scripted scenarios read top to bottom"
)]

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zmux::__private::frame::Dir;
use zmux::__private::record::Framing;
use zmux::__private::session::{
    Cap, Config, OpenError, Preamble, Role, SessionCore, State, StreamKey, TransmitBuf,
};
use zmux::VarInt;

#[path = "common/core_pair.rs"]
mod core_pair;

use core_pair::{CorePair as Pair, P0};

fn take(s: &mut SessionCore, out: &mut TransmitBuf, now: Instant) -> Vec<u8> {
    let mut wire = Vec::new();
    let mut n = 0;
    while s.wants_write(P0) {
        s.poll_transmit(P0, now, out);
        if out.is_empty() {
            break;
        }
        s.pipe_written(P0, out.stream_len(), now);
        out.copy_to_vec(&mut wire);
        n += 1;
        assert!(n < 10_000, "runaway");
    }
    wire
}

#[test]
fn receive_window_set_before_first_frame_is_advertised() {
    let mut p = Pair::new(Config::default(), Config::default());
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.set_receive_window(k, 1 << 20, 16 << 20).unwrap();
    p.a.write(k, b"req").unwrap();
    p.a.finish(k).unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().unwrap();
    let total = 600 * 1024;
    let data = vec![7u8; total];
    let mut written = 0;
    let mut got = 0;
    let mut buf = vec![0u8; 64 * 1024];
    for _ in 0..200 {
        while written < total {
            match p.b.write(s, &data[written..]).unwrap() {
                0 => break,
                n => written += n,
            }
        }
        p.pump();
        while let Some((n, _)) = p.a.read(k, &mut buf).unwrap() {
            got += n;
            if n == 0 {
                break;
            }
        }
        p.pump();
    }
    assert_eq!(
        got, total,
        "peer stalled after {got} bytes (written {written})"
    );
}

#[test]
fn session_credit_stall_does_not_spin() {
    let mut a_cfg = Config::default();
    a_cfg.test_hooks().grease_tlv = Some((0x21, Vec::new()));
    let mut b_cfg = Config::default();
    b_cfg.windows.initial_stream_receive_window = 65_436;
    b_cfg.windows.initial_connection_receive_window = 65_536;
    b_cfg.max_incoming_uni_streams = zmux::UniCredit::Limit(4);
    let mut p = Pair::new(a_cfg, b_cfg);
    let k1 = p.a.open(Dir::Uni).unwrap();
    let data = vec![1u8; 70_000];
    let mut written = 0;
    while written < data.len() {
        match p.a.write(k1, &data[written..]).unwrap() {
            0 => break,
            n => written += n,
        }
    }
    // Everything A may send goes out; B's credit is not delivered (its
    // application does not read and B is at its buffer cap).
    let _ = take(&mut p.a, &mut p.out, p.now);
    let k2 =
        p.a.open_with(Dir::Uni, &Preamble::new().with_info(vec![b'x'; 200]))
            .unwrap();
    p.a.write(k2, b"y").unwrap();
    // At most one empty poll, then `wants_write` turns false until MAX_DATA
    // arrives: a driver never spins.
    let mut empty = 0;
    for _ in 0..10 {
        if !p.a.wants_write(P0) {
            break;
        }
        p.a.poll_transmit(P0, p.now, &mut p.out);
        if p.out.is_empty() {
            empty += 1;
        }
    }
    assert!(
        empty <= 1,
        "{empty} empty polls while wants_write() was true"
    );
    assert!(!p.a.wants_write(P0));
}

#[test]
fn small_send_records_still_carry_stream_data() {
    let mut a_cfg = Config::default();
    a_cfg.windows.max_send_record = 8192; // accepted by Config::validate
    let mut b_cfg = Config::default();
    b_cfg.max_incoming_uni_streams = zmux::UniCredit::Limit(4);
    let mut p = Pair::new(a_cfg, b_cfg);
    let k = p.a.open(Dir::Uni).unwrap();
    p.a.write(k, &[5u8; 5000]).unwrap();
    p.pump();
    let wants = p.a.wants_write(P0);
    p.a.poll_transmit(P0, p.now, &mut p.out);
    let s = p.b.accept(Dir::Uni).unwrap();
    assert!(
        s.is_some(),
        "stream never sent; wants_write={wants}, batch empty={}",
        p.out.is_empty()
    );
}

#[test]
fn reserved_stream_is_offered_under_pressure_without_preamble() {
    let now = Instant::now();
    let tp = {
        let s = SessionCore::new(Config::default(), Role::Client, None, now).unwrap();
        let mut tp = s.local_parameters();
        tp.zmux_preamble = None;
        tp
    };
    let mut a_cfg = Config::default();
    a_cfg.test_hooks().transport_parameters = Some(tp);
    let budget = zmux::MemoryBudget::default();
    let mut cfg = Config::default();
    cfg.memory_budget = Some(budget.clone());
    let mut p = Pair::new(a_cfg, cfg);
    assert!(!p.b.features().preamble);
    budget.set_limit(Some(budget.used()));
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"request").unwrap();
    p.send(true);
    assert!(p.b.accept(Dir::Bidi).unwrap().is_some());
}

#[test]
fn shutdown_completed_by_release_still_writes_close() {
    shutdown_completed_by_stream_fin_still_writes_close(true);
}

#[test]
fn shutdown_completed_with_a_live_handle_still_writes_close() {
    shutdown_completed_by_stream_fin_still_writes_close(false);
}

fn shutdown_completed_by_stream_fin_still_writes_close(release: bool) {
    let mut p = Pair::new(Config::default(), Config::default());
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"x").unwrap();
    p.a.finish(k).unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().unwrap();
    p.now += Duration::from_secs(10);
    p.a.handle_timeout(p.now);
    p.b.handle_timeout(p.now);
    p.b.shutdown(VarInt::ZERO, b"bye", p.now);
    p.pump();
    assert_eq!(p.b.state(), State::Draining);
    let mut buf = [0u8; 16];
    loop {
        match p.b.read(s, &mut buf).unwrap() {
            Some((_, true)) => break,
            Some(_) => {}
            None => panic!("no data"),
        }
    }
    p.b.finish(s).unwrap();
    if release {
        p.b.release(s);
    }
    // Once FIN goes out, the stream is drained and shutdown can close.
    p.b.poll_transmit(P0, p.now, &mut p.out);
    assert_eq!(p.b.state(), State::Closing);
    // The std driver runs due timers before it transmits.
    p.b.handle_timeout(p.now);
    assert_eq!(p.b.state(), State::Closing, "the close is still written");
    let wire = take(&mut p.b, &mut p.out, p.now);
    assert_ne!(wire, b"");
    assert!(p.b.poll_timeout().unwrap() > p.now, "lingers from now");
}

#[test]
fn shutdown_completes_when_a_live_stream_discards_its_final_bytes() {
    let mut p = Pair::new(Config::default(), Config::default());
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"unread").unwrap();
    p.a.finish(k).unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().unwrap();
    p.b.finish(s).unwrap();
    p.pump();

    p.b.shutdown(VarInt::ZERO, b"", p.now);
    p.pump();
    assert_eq!(p.b.state(), State::Draining);
    // The peer already sent FIN, so there is no STOP_SENDING to write.
    p.b.stop(s, VarInt::ZERO).unwrap();
    assert_eq!(p.b.state(), State::Closing);
}

/// B shuts down while A's stream 0 is open; returns B's final GOAWAY
/// (watermark 1) without delivering it.
fn goaway_setup() -> (Pair, Vec<u8>) {
    let mut p = Pair::new(Config::default(), Config::default());
    let k0 = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k0, b"first").unwrap();
    p.pump();
    let _s0 = p.b.accept(Dir::Bidi).unwrap().unwrap();
    p.b.shutdown(VarInt::ZERO, b"", p.now);
    let w = take(&mut p.b, &mut p.out, p.now);
    p.a.receive(P0, &w, p.now);
    let w = take(&mut p.a, &mut p.out, p.now);
    p.b.receive(P0, &w, p.now);
    let held = take(&mut p.b, &mut p.out, p.now);
    assert_ne!(held, b"");
    (p, held)
}

#[test]
fn no_stream_opens_after_a_goaway() {
    // A has the peer's first GOAWAY: nothing new opens, whatever the
    // watermarks.
    let (mut p, held) = goaway_setup();
    assert!(matches!(p.a.open(Dir::Bidi), Err(OpenError::GoingAway)));
    p.a.receive(P0, &held, p.now);
    p.pump();
    assert!(matches!(p.a.open(Dir::Uni), Err(OpenError::GoingAway)));
    assert_eq!(p.b.stats().streams_opened_remote, 1);
}

/// Unread stream datagrams stay within each stream's own byte bound
/// (`datagram_stream_bytes`, 512 KiB by default); all streams also share the session
/// receive budget.
#[test]
fn stream_datagrams_stay_within_their_stream_bound() {
    let mut cfg = Config::default();
    cfg.enable_datagrams = true;
    cfg.datagram.stream_queue = Some(64);
    let mut p = Pair::new(cfg.clone(), cfg);
    let mut keys = Vec::new();
    for _ in 0..4 {
        let k = p.a.open(Dir::Bidi).unwrap();
        p.a.write(k, b"o").unwrap();
        keys.push(k);
    }
    p.pump();
    let mut peer = Vec::new();
    while let Some(s) = p.b.accept(Dir::Bidi).unwrap() {
        peer.push(s);
    }
    assert_eq!(peer.len(), 4);
    let payload = Bytes::from(vec![9u8; 16_000]);
    for &k in &keys {
        for _ in 0..64 {
            p.a.try_send_stream_datagram(
                k,
                0,
                payload.clone(),
                zmux::DatagramSendOptions::default(),
                true,
                p.now,
            )
            .unwrap();
            p.pump();
        }
    }
    let mut total = 0usize;
    for &s in &peer {
        let mut held = 0usize;
        while let Ok(Some((_, d))) = p.b.recv_stream_datagram(s, p.now) {
            held += d.len();
        }
        // 65 packets fit globally. The longest queue gives up its
        // oldest first, with the arrival's queue losing a tie.
        assert!([16 * 16_000, 17 * 16_000].contains(&held));
        total += held;
    }
    assert_eq!(total, 65 * 16_000);
}

fn shutdown_with_unwritten_close(linger: Duration) -> Pair {
    let mut config = Config::default();
    config.test_hooks().close_handoff_limit = Some(Duration::from_secs(1));
    config.test_hooks().linger_timeout = Some(linger);
    let mut p = Pair::new(Config::default(), config);
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"x").unwrap();
    p.a.finish(k).unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().unwrap();
    p.b.shutdown(VarInt::ZERO, b"bye", p.now);
    p.b.finish(s).unwrap();
    p.pump();
    let mut buf = [0u8; 16];
    while let Some((_, fin)) = p.b.read(s, &mut buf).unwrap() {
        if fin {
            break;
        }
    }
    p.b.release(s);
    assert_eq!(p.b.state(), State::Closing);
    assert!(!p.b.close_handed_off());
    p
}

#[test]
fn stale_clock_linger_still_writes_close() {
    for linger in [Duration::from_millis(250), Duration::from_secs(2)] {
        let mut p = shutdown_with_unwritten_close(linger);
        // The application released the last stream without a clock sample.
        // The next timer poll sees both of the old deadlines expired.
        p.now += Duration::from_secs(10);
        p.b.handle_timeout(p.now);
        assert_eq!(p.b.state(), State::Closing);
        assert!(p.b.close_returned());
        assert_eq!(p.b.poll_timeout(), Some(p.now + linger));
        assert!(p.send(false) > 0);
        assert!(p.b.close_handed_off());
        assert_eq!(p.a.state(), State::Closing);
    }
}

#[test]
fn stale_clock_linger_extends_only_once() {
    let linger = Duration::from_millis(250);
    let mut p = shutdown_with_unwritten_close(linger);
    p.now += Duration::from_secs(10);
    p.b.handle_timeout(p.now);
    assert_eq!(p.b.state(), State::Closing);
    p.now += linger;
    p.b.handle_timeout(p.now);
    assert_eq!(p.b.state(), State::Closed);
}

#[test]
fn shutdown_handoff_still_expires_after_an_on_time_linger_poll() {
    let linger = Duration::from_millis(250);
    let mut p = shutdown_with_unwritten_close(linger);
    p.b.handle_timeout(p.now + linger);
    assert_eq!(p.b.state(), State::Closing);
    assert!(!p.b.close_returned());
    p.b.handle_timeout(p.now + Duration::from_secs(1));
    assert_eq!(p.b.state(), State::Closed);
}

#[test]
fn stop_before_first_frame_is_sent_with_it() {
    let mut p = Pair::new(Config::default(), Config::default());
    let k = p.a.open(Dir::Bidi).unwrap();
    // `let (mut send, _) = session.open_bi(None)` drops the receiving half here.
    p.a.release_recv(k);
    p.a.write(k, b"req").unwrap();
    p.a.finish(k).unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().unwrap();
    let data = vec![1u8; 600 * 1024];
    let mut written = 0;
    let mut result = Ok(0);
    for _ in 0..50 {
        result = p.b.write(s, &data[written..]);
        if let Ok(n) = result {
            written += n;
        } else {
            break;
        }
        p.pump();
    }
    assert!(
        result.is_err(),
        "peer never learns of the stop: wrote {written} bytes, last write {result:?}"
    );
}

#[test]
fn config_out_of_varint_range_is_rejected() {
    let now = Instant::now();
    let mut cfg = Config::default();
    cfg.windows.max_connection_receive_window = Cap::Fixed(1 << 62);
    assert!(SessionCore::new(cfg, Role::Client, None, now).is_err());
    let mut cfg = Config::default();
    cfg.windows.send_buffer = 0;
    assert!(SessionCore::new(cfg, Role::Client, None, now).is_err());
}

#[test]
fn pinned_openings_go_out_in_identifier_order() {
    // A peer advertising less than the floor (scripted, as a plain peer
    // may): 250 bytes of session credit.
    let mut b_cfg = Config::default();
    b_cfg.test_hooks().transport_parameters = Some(zmux::__private::params::TransportParameters {
        initial_max_data: Some(250),
        initial_max_streams_bidi: Some(16),
        initial_max_stream_data_bidi_remote: Some(65536),
        initial_max_stream_data_bidi_local: Some(65536),
        initial_max_stream_data_uni: Some(65536),
        zmux_family: true,
        zmux_preamble: Some(4096),
        reset_stream_at: true,
        zmux_pipe_ack: true,
        ..Default::default()
    });
    let mut p = Pair::new(Config::default(), b_cfg);
    let s1 =
        p.a.open_with(Dir::Bidi, &Preamble::new().with_info(vec![b'x'; 300]))
            .unwrap();
    let s2 = p.a.open(Dir::Bidi).unwrap();
    assert_eq!(p.a.stream_id(s1), Ok(0));
    assert_eq!(p.a.stream_id(s2), Ok(4));
    // The first opening does not fit in the session credit; the second
    // would, but must not precede it.
    p.send(true);
    assert_eq!(p.b.stats().streams_opened_remote, 0);
    assert!(!p.a.wants_write(P0), "no spinning while blocked");
}

/// An application close reason is cut to 1024 bytes at a character boundary,
/// whichever way the session closes: the peer reads valid UTF-8 of at most
/// 1024 bytes, a prefix of what was given.
#[test]
fn application_close_reasons_are_cut_at_a_character_boundary() {
    // 3-byte characters: 1024 is not a multiple of 3, so the cut backs up to 1023.
    let long = "\u{20ac}".repeat(5000 / 3);
    // 4-byte characters after one ASCII byte: the cut backs up to 1021.
    let skewed = format!("a{}", "\u{1f600}".repeat(1250));
    for reason in [long, skewed] {
        for how in 0..3 {
            let mut p = Pair::attached(Config::default(), Config::default());
            let code = VarInt::from_u32(9);
            match how {
                0 => p.a.close(code, reason.as_bytes(), p.now),
                1 => p.a.abort(code, reason.as_bytes(), p.now),
                _ => p.a.shutdown(code, reason.as_bytes(), p.now),
            }
            for _ in 0..50 {
                p.pump();
                p.now += Duration::from_millis(10);
                p.a.handle_timeout(p.now);
                p.b.handle_timeout(p.now);
            }
            let Some(zmux::SessionError::ApplicationClosed {
                reason: got,
                remote: true,
                ..
            }) = p.b.error()
            else {
                panic!("how {how}: {:?}", p.b.error());
            };
            let got = std::str::from_utf8(got).expect("valid UTF-8");
            assert!(got.len() <= 1024 && got.len() > 1024 - 4, "{}", got.len());
            assert!(reason.starts_with(got));
        }
    }
}

#[test]
fn shutdown_before_establishment_drains_after_it() {
    let mut p = Pair::attached(Config::default(), Config::default());
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"x").unwrap();
    p.a.shutdown(VarInt::from_u32(4), b"bye", p.now);
    p.pump();
    assert_eq!(p.a.state(), State::Draining);
    let s = p.b.accept(Dir::Bidi).unwrap().unwrap();
    p.b.finish(s).unwrap();
    p.b.release(s);
    p.a.finish(k).unwrap();
    p.a.release(k);
    p.pump();
    assert!(p.a.state() >= State::Closing, "{:?}", p.a.state());
    assert!(matches!(
        p.b.error(),
        Some(zmux::SessionError::ApplicationClosed { remote: true, .. })
    ));
}

/// A preamble is bounded by the carrier record floor, not by the pipes there are: at the
/// floor a preamble of the largest size opens and arrives, whatever Maximum Preamble Size
/// the peer announces, and one beyond the bound fails at the open, nothing sent.
#[test]
fn a_preamble_fits_the_record_floor() {
    let probe = Pair::attached(Config::default(), Config::default());
    let mut big = probe.b.local_parameters();
    big.zmux_preamble = Some(8160);
    let mut b_cfg = Config::default();
    b_cfg.test_hooks().transport_parameters = Some(big);
    let mut p = Pair::attached(Config::default(), b_cfg);
    p.a.set_pipe_max_record(P0, 8192).unwrap();
    p.b.set_pipe_max_record(P0, 8192).unwrap();
    p.pump();
    // Beyond the local limit of 4096 whatever the peer allows.
    assert_eq!(
        p.a.open_with(Dir::Bidi, &Preamble::new().with_info(vec![b'x'; 5000]))
            .err(),
        Some(OpenError::PreambleTooLarge { max: 4096 })
    );
    let len = 4000;
    let k =
        p.a.open_with(Dir::Bidi, &Preamble::new().with_info(vec![b'x'; len]))
            .unwrap();
    p.a.write(k, b"data").unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().expect("arrived");
    assert_eq!(p.b.preamble(s).info().map(Bytes::len), Some(len));
    assert!(p.a.state() < State::Closing, "{:?}", p.a.error());
}

/// With pipe acknowledgement on a single pipe, the sender's sample state is
/// bounded: past its limit a batch joins the latest entry. An endpoint
/// that only acknowledges for a long time fills it with batches nobody
/// acknowledges (`PIPE_ACK` alone elicits nothing); its next data must not
/// inherit their old send time, which made an RTT sample of seconds: after 120 s of receiving only,
/// every sample of a 1 MiB write and the smoothed RTT stay within one
/// acknowledgement delay (25 ms) and one 30 ms step.
#[test]
fn pipe_ack_samples_after_a_long_receive_only_period_stay_fresh() {
    let mut p = Pair::new(Config::default(), Config::default());
    let k = p.b.open(Dir::Uni).unwrap();
    let mut sink = vec![0u8; 64 * 1024];
    let mut recv = None;
    let step = Duration::from_millis(30);
    for _ in 0..4000 {
        p.b.write(k, &[1u8; 200]).unwrap();
        p.pump();
        let r = *recv.get_or_insert_with(|| p.a.accept(Dir::Uni).unwrap().expect("stream"));
        while let Some((n, _)) = p.a.read(r, &mut sink).unwrap() {
            if n == 0 {
                break;
            }
        }
        p.now += step;
        p.a.handle_timeout(p.now);
        p.b.handle_timeout(p.now);
        p.pump();
    }
    let s = p.a.open(Dir::Uni).unwrap();
    let mut left = 1usize << 20;
    let mut peer = None;
    let mut samples = 0;
    let bound = Duration::from_millis(60);
    for _ in 0..10_000 {
        if left > 0 {
            left -= p.a.write(s, &vec![2u8; left.min(64 * 1024)]).unwrap();
        }
        p.pump();
        let r = *peer.get_or_insert_with(|| p.b.accept(Dir::Uni).unwrap().expect("stream"));
        while let Some((n, _)) = p.b.read(r, &mut sink).unwrap() {
            if n == 0 {
                break;
            }
        }
        p.now += step;
        p.a.handle_timeout(p.now);
        p.b.handle_timeout(p.now);
        p.pump();
        let st = p.a.stats();
        if let Some(latest) = st.latest_rtt {
            samples += 1;
            assert!(latest <= bound, "RTT sample {latest:?}");
            let srtt = st.smoothed_rtt.expect("a smoothed RTT");
            assert!(srtt <= bound, "smoothed RTT {srtt:?}");
        }
        if left == 0 && p.a.stream_stats(s).is_none_or(|x| x.send_buffered == 0) {
            break;
        }
    }
    assert_eq!(left, 0, "the 1 MiB was not written");
    assert!(samples > 0, "no RTT sample");
}

/// One endpoint of a [`Line`]: its core, its timer, the stream it keeps
/// full while `bulk`, and the bytes its application read.
struct End {
    s: SessionCore,
    timer: Option<Instant>,
    bulk: bool,
    send: Option<StreamKey>,
    recv: Vec<StreamKey>,
    read: u64,
    /// Batches on their way to the other end: arrival time and bytes.
    line: VecDeque<(Instant, Vec<u8>)>,
    /// When the bottleneck towards the other end has sent what it holds.
    busy: Instant,
}

/// A single pipe with pipe acknowledgement over a carrier that reports
/// nothing, so the carrier queue limiter paces it, behind a delay line like the
/// `shaped` carrier of the session
/// benchmark: a bottleneck of `rate` bytes per second in each direction,
/// then `owd` of propagation, read 64 KiB at a time and delivered on whole
/// milliseconds. The endpoints are driven as the tokio driver drives them:
/// every batch the core offers is written at once and received bytes are
/// processed on arrival; the timer is armed no earlier than 1 ms from now,
/// moved only to an earlier deadline or once it passed, and fires on a
/// whole millisecond, then `late` later, as a host that is not idle wakes.
struct Line {
    ends: [End; 2],
    out: TransmitBuf,
    start: Instant,
    now: Instant,
    rate: f64,
    owd: Duration,
    late: Duration,
    chunk: zmux::Chunk,
}

impl Line {
    fn new(rate_bps: f64, owd: Duration, late: Duration, config: impl Fn() -> Config) -> Self {
        let now = Instant::now();
        let end = |role| {
            let mut s = SessionCore::new(config(), role, None, now).unwrap();
            s.attach_pipe(P0, Framing::ByteStream, now);
            End {
                s,
                timer: None,
                bulk: false,
                send: None,
                recv: Vec::new(),
                read: 0,
                line: VecDeque::new(),
                busy: now,
            }
        };
        let mut l = Self {
            ends: [end(Role::Client), end(Role::Server)],
            out: TransmitBuf::default(),
            start: now,
            now,
            rate: rate_bps / 8.0,
            owd,
            late,
            chunk: zmux::Chunk::from(vec![7u8; 64 * 1024]),
        };
        l.react();
        l
    }

    /// The first whole millisecond at or after `t`.
    fn ms(&self, t: Instant) -> Instant {
        let ms = t
            .saturating_duration_since(self.start)
            .as_nanos()
            .div_ceil(1_000_000);
        self.start + Duration::from_millis(u64::try_from(ms).unwrap())
    }

    /// The applications and the writers after an event: a bulk sender
    /// keeps its stream's send buffer full, everything received is read,
    /// and both ends write what their cores offer.
    fn react(&mut self) {
        let now = self.now;
        for i in 0..2 {
            let e = &mut self.ends[i];
            while e.s.poll_event().is_some() {}
            if e.bulk && e.s.is_established() {
                let k = *e.send.get_or_insert_with(|| e.s.open(Dir::Uni).unwrap());
                while e.s.write_chunk(k, self.chunk.clone()).unwrap() > 0 {}
            }
            while let Some(k) = e.s.accept(Dir::Uni).unwrap() {
                e.recv.push(k);
            }
            let mut buf = [0u8; 64 * 1024];
            for &k in &e.recv {
                while let Ok(Some((n, _))) = e.s.read(k, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    e.read += n as u64;
                }
            }
            let mut n = 0;
            while e.s.wants_write(P0) {
                e.s.poll_transmit(P0, now, &mut self.out);
                if self.out.is_empty() {
                    break;
                }
                let mut v = Vec::new();
                self.out.copy_to_vec(&mut v);
                e.s.pipe_written(P0, v.len() as u64, now);
                for piece in v.chunks(64 * 1024) {
                    e.busy =
                        e.busy.max(now) + Duration::from_secs_f64(piece.len() as f64 / self.rate);
                    let ms = (e.busy + self.owd).saturating_duration_since(self.start);
                    let at = self.start
                        + Duration::from_millis(
                            u64::try_from(ms.as_nanos().div_ceil(1_000_000)).unwrap(),
                        );
                    e.line.push_back((at, piece.to_vec()));
                }
                n += 1;
                assert!(n < 100_000, "runaway");
            }
            while e.s.poll_event().is_some() {}
        }
        for i in 0..2 {
            let due = self.ends[i]
                .s
                .poll_timeout()
                .map(|t| t.max(now + Duration::from_millis(1)));
            let armed = self.ends[i].timer;
            let passed = armed.is_some_and(|t| self.fires(t) <= now);
            self.ends[i].timer = match due {
                Some(d) if passed || armed.is_none_or(|t| d < t) => Some(d),
                _ if passed => None,
                _ => armed,
            };
        }
    }

    /// When a timer armed for `t` fires.
    fn fires(&self, t: Instant) -> Instant {
        self.ms(t) + self.late
    }

    /// Runs until `until`, event by event.
    fn run(&mut self, until: Instant) {
        loop {
            let next = self
                .ends
                .iter()
                .flat_map(|e| [e.line.front().map(|x| x.0), e.timer.map(|t| self.fires(t))])
                .flatten()
                .min();
            let Some(t) = next.filter(|&t| t <= until) else {
                self.now = until;
                return;
            };
            self.now = self.now.max(t);
            let now = self.now;
            for i in 0..2 {
                while let Some((_, v)) = self.ends[i].line.pop_front_if(|x| x.0 <= now) {
                    self.ends[1 - i].s.receive(P0, &v, now);
                }
            }
            for i in 0..2 {
                let fired = self.ends[i].timer.is_some_and(|t| self.fires(t) <= now);
                let e = &mut self.ends[i];
                if fired && e.s.poll_timeout().is_some_and(|t| t <= now) {
                    e.s.handle_timeout(now);
                }
            }
            self.react();
        }
    }

    /// What end `i`'s application read each second over `secs` seconds,
    /// in bits per second.
    fn per_second(&mut self, i: usize, secs: u64) -> Vec<f64> {
        let mut v = Vec::new();
        for _ in 0..secs {
            let before = self.ends[i].read;
            self.run(self.now + Duration::from_secs(1));
            v.push((self.ends[i].read - before) as f64 * 8.0);
        }
        v
    }
}

/// A single paced pipe on a long fat path keeps its rate. The drivers'
/// timers let a pipe that the limiter's bucket holds back go later than its
/// release time; when that lateness was lost to the bucket's depth, the
/// pipe sent below its pacing rate, its bottleneck samples fell below `R_p`,
/// and `R_p` decayed round by round to a fraction of the path while the RTT
/// stayed at the base (100 Mbit/s x 100 ms: 33 Mbit/s after 12 s, with a
/// timer half a millisecond late). Timers 0.5 and
/// 2 ms late.
#[test]
fn paced_single_pipe_keeps_the_rate_of_a_long_fat_path() {
    let rate = 100e6;
    // A quantum of R_p x G, not of two chunks, at this rate (spread_chunk
    // 4 KiB), or the default one of two chunks (2.6 ms at this rate, which
    // the bucket's two quanta cover with timers 2 ms late).
    for (late, chunk) in [
        (Duration::from_micros(500), Some(4096)),
        (Duration::from_millis(2), None),
    ] {
        let mut l = Line::new(rate, Duration::from_millis(50), late, || {
            let mut c = Config::default();
            if let Some(chunk) = chunk {
                c.scheduling.spread_chunk = chunk;
            }
            c
        });
        l.ends[0].bulk = true;
        let per_s = l.per_second(1, 12);
        let last = per_s[7..].iter().sum::<f64>() / 5.0;
        assert!(
            last >= 0.9 * rate,
            "{late:?} late, chunk {chunk:?}: {:?} Mbit/s",
            per_s.iter().map(|r| (r / 1e6) as u64).collect::<Vec<_>>()
        );
    }
}

/// The in-flight cap of the carrier queue limiter counts what the peer
/// acknowledges. An endpoint that only receives sends records of `PIPE_ACK`
/// alone, which elicit no acknowledgement; counted in flight, they filled
/// the cap after a few seconds of receiving at 1 Gbit/s (the rate estimate
/// of a pipe that sent nothing is the initial 1 MB/s), and the pipe was
/// held back for good: the data written then never left (RFC 9002 Section 2).
#[test]
fn paced_pipe_of_a_receiving_endpoint_is_not_held_by_its_acknowledgements() {
    let mut l = Line::new(1e9, Duration::from_millis(1), Duration::ZERO, || {
        let mut c = Config::default();
        c.scheduling.spread_chunk = 1024;
        // No credit update, which would elicit an acknowledgement, within
        // the test.
        let w = 16 << 30;
        // Disable admission accounting for the deliberately oversized windows.
        c.memory_budget = Some(zmux::MemoryBudget::new(None));
        c.windows.initial_stream_receive_window = w;
        c.windows.max_stream_receive_window = Cap::Fixed(w);
        c.windows.initial_connection_receive_window = w;
        c.windows.max_connection_receive_window = Cap::Fixed(w);
        c
    });
    l.ends[1].bulk = true;
    l.run(l.now + Duration::from_secs(4));
    l.ends[1].bulk = false;
    l.run(l.now + Duration::from_millis(100));
    assert!(
        l.ends[0].read >= 1 << 28,
        "the receiver must first sustain bulk traffic"
    );
    let a = &mut l.ends[0].s;
    let k = a.open(Dir::Uni).unwrap();
    assert_eq!(a.write(k, &[1u8; 4096]).unwrap(), 4096);
    a.finish(k).unwrap();
    l.react();
    l.run(l.now + Duration::from_secs(1));
    assert_eq!(l.ends[1].read, 4096);
}

/// BUG (`mpath.rs` `set_pipe_unsent`): a carrier's unsent count reported on
/// a single-pipe session reached the multipath state of the pipe, which a
/// single-pipe session does not have, and panicked.
#[test]
fn unsent_counts_on_a_single_pipe_are_taken() {
    let mut p = Pair::new(Config::default(), Config::default());
    let now = p.now;
    p.a.set_pipe_unsent(P0, 1000, now);
    p.a.set_pipe_unsent(P0, 0, now);
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"x").unwrap();
    p.pump();
    assert!(p.b.accept(Dir::Bidi).unwrap().is_some());
}

/// Carrier early data that the carrier rejects:
/// nothing reached the peer, so a unidirectional stream finished and
/// released meanwhile, a bidirectional one with its FIN and one reset with
/// a reliable prefix all go again once the peer's parameters arrive, with
/// none of them failed or lost.
#[test]
fn rejected_carrier_early_data_is_sent_again_whole() {
    let mut a_cfg = Config::default();
    a_cfg.security.early_data = zmux::EarlyData::default().with_carrier_early_data(true);
    let remembered = zmux::__private::params::TransportParameters {
        initial_max_data: Some(1 << 20),
        initial_max_streams_bidi: Some(8),
        initial_max_streams_uni: Some(8),
        initial_max_stream_data_bidi_remote: Some(1 << 16),
        initial_max_stream_data_uni: Some(1 << 16),
        reset_stream_at: true,
        ..Default::default()
    };
    let mut b_cfg = Config::default();
    b_cfg.test_hooks().transport_parameters = Some(remembered.clone());
    let mut p = Pair::attached(a_cfg, b_cfg);
    assert!(p.a.assume_remembered(&remembered));
    let uni = p.a.open(Dir::Uni).unwrap();
    p.a.write(uni, b"uni data").unwrap();
    p.a.finish(uni).unwrap();
    p.a.release(uni);
    let bi = p.a.open(Dir::Bidi).unwrap();
    p.a.write(bi, b"bidi data").unwrap();
    p.a.finish(bi).unwrap();
    let rs = p.a.open(Dir::Bidi).unwrap();
    p.a.write(rs, b"reliable").unwrap();
    p.a.set_reliable_boundary(rs).unwrap();
    p.a.write(rs, b" and more").unwrap();
    p.a.reset(rs, VarInt::from_u32(9)).unwrap();
    // Everything goes out as early data, and the carrier drops it.
    while p.a.wants_write(P0) {
        p.a.poll_transmit(P0, p.now, &mut p.out);
        if p.out.is_empty() {
            break;
        }
    }
    p.a.carrier_early_data_settled(false, p.now);
    p.pump();
    assert_eq!(p.a.state(), State::Active);
    let mut got = Vec::new();
    for dir in [Dir::Uni, Dir::Bidi, Dir::Bidi] {
        let k = p.b.accept(dir).unwrap().expect("the stream arrived");
        let mut buf = [0u8; 64];
        let mut data = Vec::new();
        let end = loop {
            match p.b.read(k, &mut buf) {
                Ok(Some((n, fin))) => {
                    data.extend_from_slice(&buf[..n]);
                    if fin {
                        break "fin".to_owned();
                    }
                }
                Ok(None) => break "pending".to_owned(),
                Err(e) => break format!("{e:?}"),
            }
        };
        got.push((data, end));
    }
    assert_eq!(got[0], (b"uni data".to_vec(), "fin".to_owned()));
    assert_eq!(got[1], (b"bidi data".to_vec(), "fin".to_owned()));
    assert_eq!(got[2].0, b"reliable".to_vec());
    assert!(got[2].1.contains("Reset"), "{:?}", got[2].1);
}

/// A preamble is checked when it is set, against the local limit, and again
/// when the stream's identifier is due: once the peer's smaller limit
/// arrived, only that stream fails, nothing of it is sent, and the
/// session goes on.
#[test]
fn a_preamble_beyond_the_peer_limit_fails_only_its_stream() {
    // The peer announces a limit smaller than the local one.
    let remembered = Pair::attached(Config::default(), Config::default())
        .b
        .local_parameters();
    assert_eq!(remembered.zmux_preamble, Some(4096));
    let mut b_cfg = Config::default();
    let mut smaller = remembered.clone();
    smaller.zmux_preamble = Some(1500);
    b_cfg.test_hooks().transport_parameters = Some(smaller);
    let mut p = Pair::attached(Config::default(), b_cfg);
    let big = Preamble::new().with_info(vec![b'x'; 2000]);
    assert_eq!(
        p.a.open_with(Dir::Bidi, &big).err(),
        Some(OpenError::NotEstablished)
    );
    // The peer's parameters arrive before the stream's first frame.
    p.pump();
    assert!(p.a.is_established());
    assert!(p.b.accept(Dir::Bidi).unwrap().is_none(), "nothing was sent");
    // Now the peer's limit applies at once.
    assert_eq!(
        p.a.open_with(Dir::Bidi, &big).err(),
        Some(OpenError::PreambleTooLarge { max: 1500 })
    );
    let ok =
        p.a.open_with(Dir::Bidi, &Preamble::new().with_info("small"))
            .unwrap();
    p.a.write(ok, b"x").unwrap();
    p.pump();
    assert_eq!(p.a.state(), State::Active);
    assert!(p.b.accept(Dir::Bidi).unwrap().is_some());
}

/// A pinned stream's reset goes even though its opening frame was not sent,
/// and its identifier reaches the peer.
#[test]
fn a_reset_of_a_pinned_stream_does_not_wait_for_the_opening_frame() {
    let mut pair = Pair::attached(Config::default(), Config::default());
    pair.pump();
    let key = pair.a.open(Dir::Bidi).unwrap();
    let id = pair.a.stream_id(key).unwrap();
    pair.a.reset(key, VarInt::from_u32(9)).unwrap();
    pair.pump();
    let at_peer = pair
        .b
        .stream_key(id)
        .expect("the identifier reached the peer");
    assert!(pair.b.received_reset(at_peer).is_ok());
}

/// A carrier that takes `CONNECTION_CLOSE` later than two linger periods
/// after it was queued, within the hand-off limit: the session stays
/// CLOSING until the delivery and lingers a whole period from it.
#[test]
fn a_slow_close_delivery_keeps_its_linger() {
    let mut p = Pair::new(Config::default(), Config::default());
    p.pump();
    p.a.close(VarInt::ZERO, b"", p.now);
    p.a.poll_transmit(P0, p.now, &mut p.out);
    assert!(!p.out.is_empty(), "CONNECTION_CLOSE queued for the carrier");
    let len = p.out.len() as u64;
    assert!(!p.a.close_handed_off());
    // The carrier is still writing it, 600 ms on (the linger is 250 ms).
    for _ in 0..60 {
        p.now += Duration::from_millis(10);
        p.a.handle_timeout(p.now);
    }
    assert_eq!(p.a.state(), State::Closing, "ended before the delivery");
    p.a.pipe_written(P0, len, p.now);
    assert!(p.a.close_handed_off());
    let delivered = p.now;
    while p.a.state() != State::Closed {
        p.now += Duration::from_millis(1);
        p.a.handle_timeout(p.now);
        assert!(p.now - delivered < Duration::from_secs(3), "never closed");
    }
    assert!(
        p.now - delivered >= Duration::from_millis(250),
        "the linger ended {:?} after the delivery",
        p.now - delivered
    );
}

/// Rewrites the byte-stream records of `bytes`, the peer's parameters
/// without `zmux_pipe_ack`: a peer that does not acknowledge pipes.
fn without_pipe_ack(bytes: &[u8]) -> Vec<u8> {
    use zmux::__private::frame::{Frame, Gates, QxTransportParameters};
    use zmux::__private::params::TransportParameters;
    use zmux::__private::varint;
    let mut out = Vec::new();
    let mut rest = bytes;
    while let Some((len, width)) = varint::decode(rest) {
        let end = width + usize::try_from(len).unwrap();
        let mut body = &rest[width..end];
        let mut rec = Vec::new();
        while !body.is_empty() {
            let (f, n) = Frame::decode(body, &Gates::ALL).unwrap();
            let mut buf = vec![0u8; 4096];
            let m = match f {
                Frame::TransportParameters(t) => {
                    let mut tp = TransportParameters::decode(t.block).unwrap();
                    tp.zmux_pipe_ack = false;
                    tp.zmux_ack_threshold = None;
                    tp.zmux_max_ack_delay = None;
                    tp.zmux_max_lanes = None;
                    let mut block = vec![0u8; 4096];
                    let k = tp.encode(None, &mut block).unwrap();
                    Frame::TransportParameters(QxTransportParameters::from_block(&block[..k]))
                        .encode(&mut buf)
                        .unwrap()
                }
                other => other.encode(&mut buf).unwrap(),
            };
            rec.extend_from_slice(&buf[..m]);
            body = &body[n..];
        }
        let mut head = [0u8; 8];
        let w = varint::encode(rec.len() as u64, &mut head).unwrap();
        out.extend_from_slice(&head[..w]);
        out.extend_from_slice(&rec);
        rest = &rest[end..];
    }
    out
}

/// A peer that ends its carrier without a close (a plain peer's idle end,
/// `IdleTimeout { remote: true }` like a processed idle close) gives no read
/// drain: unread data of an unfinished stream fails with the session's
/// error at once. Only a processed `CONNECTION_CLOSE` keeps it readable.
#[test]
fn a_peer_s_idle_end_drains_nothing() {
    let mut p = Pair::attached(Config::default(), Config::default());
    let mut first = Vec::new();
    while p.a.wants_write(P0) {
        p.a.poll_transmit(P0, p.now, &mut p.out);
        if p.out.is_empty() {
            break;
        }
        let mut wire = Vec::new();
        p.out.copy_to_vec(&mut wire);
        p.a.pipe_written(P0, wire.len() as u64, p.now);
        first.extend_from_slice(&wire);
    }
    let wire = without_pipe_ack(&first);
    assert_eq!(p.b.receive_in_place(P0, &wire, p.now), wire.len());
    // The plain peer on both sides: its own first record reaches B without
    // `zmux_pipe_ack`, and B's reaches it the same way, so that it never
    // sends a PIPE_ACK either.
    let mut reply = Vec::new();
    while p.b.wants_write(P0) {
        p.b.poll_transmit(P0, p.now, &mut p.out);
        if p.out.is_empty() {
            break;
        }
        let mut wire = Vec::new();
        p.out.copy_to_vec(&mut wire);
        p.b.pipe_written(P0, wire.len() as u64, p.now);
        reply.extend_from_slice(&wire);
    }
    let reply = without_pipe_ack(&reply);
    assert_eq!(p.a.receive_in_place(P0, &reply, p.now), reply.len());
    p.pump();
    assert!(p.b.is_established());
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"unread").unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().expect("opened");
    let now = p.now;
    p.b.pipe_ended(P0, zmux::__private::session::PipeEnd::Eof, now);
    let e = p.b.error().cloned().expect("ended");
    assert!(
        matches!(e, zmux::SessionError::IdleTimeout { remote: true }),
        "{e:?}"
    );
    let mut buf = [0u8; 16];
    assert!(
        matches!(
            p.b.read(s, &mut buf),
            Err(zmux::StreamError::SessionLost(_))
        ),
        "{e:?}"
    );
}

/// A pair in which B finished (or reset, with `reset`) its stream without a
/// byte, then closed; A processed the close and both carriers ended, with A
/// not having read the stream.
fn end_before_the_close(reset: bool) -> (Pair, StreamKey) {
    let mut p = Pair::new(Config::default(), Config::default());
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"x").unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().expect("opened");
    // The end alone: A's stream never receives a byte.
    if reset {
        p.b.reset(s, VarInt::from_u32(9)).unwrap();
    } else {
        p.b.finish(s).unwrap();
    }
    p.pump();
    p.b.close(VarInt::from_u32(0x2a), b"bye", p.now);
    p.pump();
    p.a.pipe_ended(P0, zmux::__private::session::PipeEnd::Eof, p.now);
    (p, k)
}

/// The read drain keeps a stream's end, not only its bytes:
/// a finish or a reset received before the peer's close holds the
/// closing session until the application reads it, though every carrier has
/// ended, and the read reports the end, not the session's error.
#[test]
fn a_received_end_stays_readable_after_the_peer_s_close() {
    for reset in [false, true] {
        let (mut p, k) = end_before_the_close(reset);
        assert_eq!(
            p.a.state(),
            State::Closing,
            "reset={reset}: the unread end holds the session"
        );
        let mut buf = [0u8; 16];
        let r = p.a.read(k, &mut buf);
        if reset {
            assert!(
                matches!(r, Err(zmux::StreamError::Reset { .. })),
                "reset: {r:?}"
            );
        } else {
            assert!(matches!(r, Ok(Some((0, true)))), "fin: {r:?}");
        }
        assert_eq!(
            p.a.state(),
            State::Closed,
            "reset={reset}: the read ends the session"
        );
    }
}

/// An unread end waits no longer than the linger timeout.
#[test]
fn an_unread_end_after_the_peer_s_close_ends_at_the_linger() {
    for reset in [false, true] {
        let (mut p, _) = end_before_the_close(reset);
        assert_eq!(p.a.state(), State::Closing);
        p.now += Duration::from_secs(3);
        p.a.handle_timeout(p.now);
        assert_eq!(p.a.state(), State::Closed, "reset={reset}");
    }
}

/// A stream reset just before a close holds the close's flush until its
/// `RESET_STREAM` is written: the peer reads the reset, not the session's
/// error, during its read drain.
#[test]
fn a_reset_just_before_the_close_reaches_the_peer() {
    let mut p = Pair::new(Config::default(), Config::default());
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"x").unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().expect("opened");
    p.b.reset(s, VarInt::from_u32(9)).unwrap();
    p.b.close(VarInt::from_u32(0x2a), b"bye", p.now);
    p.pump();
    assert!(p.a.state() >= State::Closing, "A read the close");
    let mut buf = [0u8; 16];
    let r = p.a.read(k, &mut buf);
    assert!(matches!(r, Err(zmux::StreamError::Reset { .. })), "{r:?}");
}

#[test]
fn lane_zero_write_failure_waits_for_pending_peer_close() {
    let mut p = Pair::new(Config::default(), Config::default());
    let code = VarInt::from_u32(9);
    p.b.close(code, b"peer close", p.now);
    let close = take(&mut p.b, &mut p.out, p.now);
    assert_ne!(close, b"");

    p.a.write_failed(P0, std::io::ErrorKind::BrokenPipe, p.now);
    assert!(p.a.error().is_none(), "{:?}", p.a.error());
    assert_eq!(p.a.receive_in_place(P0, &close, p.now), close.len());
    assert!(matches!(
        p.a.error(),
        Some(zmux::SessionError::ApplicationClosed { code: received, remote: true, .. })
            if *received == code
    ));
}

#[test]
fn lane_zero_write_failure_times_out_with_the_original_error() {
    let linger = Duration::from_millis(250);
    let mut config = Config::default();
    config.test_hooks().linger_timeout = Some(linger);
    let mut p = Pair::new(config, Config::default());
    p.a.write_failed(P0, std::io::ErrorKind::BrokenPipe, p.now);
    let deadline = p.now + linger;
    assert_eq!(p.a.poll_timeout(), Some(deadline));
    p.a.handle_timeout(p.now + Duration::from_millis(249));
    assert!(p.a.error().is_none());
    p.a.handle_timeout(deadline);
    assert_eq!(p.a.state(), State::Closed);
    assert!(matches!(
        p.a.error(),
        Some(zmux::SessionError::PipesLost {
            last: Some(zmux::PipeFailure::Carrier(e)),
        }) if e.kind() == std::io::ErrorKind::BrokenPipe
    ));
}

#[test]
fn read_progress_survives_carrier_linger() {
    let mut p = Pair::new(Config::default(), Config::default());
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"x").unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().unwrap();
    p.b.write(s, b"unread").unwrap();
    p.pump();
    p.b.close(VarInt::from_u32(16), b"", p.now);
    p.pump();
    p.a.pipe_ended(P0, zmux::__private::session::PipeEnd::Eof, p.now);
    for &b in b"unread" {
        p.now += Duration::from_millis(1100);
        p.a.handle_timeout(p.now);
        let mut buf = [0];
        assert_eq!(p.a.read(k, &mut buf).unwrap(), Some((1, false)));
        assert_eq!(buf, [b]);
    }
    assert_eq!(p.a.state(), State::Closed);
}

fn queued_before_close() -> Pair {
    let mut cfg = Config::default();
    cfg.timeouts.max_idle_timeout = Some(Duration::from_secs(3));
    let mut p = Pair::new(Config::default(), cfg);
    for n in 1..=3 {
        let k = p.a.open(Dir::Bidi).unwrap();
        p.a.write(k, &[n]).unwrap();
        p.a.finish(k).unwrap();
        p.pump();
    }
    let k = p.a.open(Dir::Uni).unwrap();
    p.a.write(k, b"discard").unwrap();
    p.pump();
    p.a.reset(k, VarInt::from_u32(9)).unwrap();
    p.pump();
    p.a.close(VarInt::from_u32(42), b"bye", p.now);
    p.pump();
    p.b.pipe_ended(P0, zmux::__private::session::PipeEnd::Eof, p.now);
    p
}

#[test]
fn queued_close_delivers_streams_and_ends() {
    let mut p = queued_before_close();
    let err = p.b.error().unwrap().clone();
    assert!(p.b.open(Dir::Uni).is_err());
    for n in 1..=3 {
        let k = p.b.accept(Dir::Bidi).unwrap().unwrap();
        assert!(matches!(p.b.write(k, b"x"), Err(zmux::StreamError::SessionLost(e)) if e == err));
        let mut buf = [0];
        assert_eq!(p.b.read(k, &mut buf).unwrap(), Some((1, true)));
        assert_eq!(buf, [n]);
    }
    assert_eq!(p.b.accept(Dir::Bidi), Err(err.clone()));
    let k = p.b.accept(Dir::Uni).unwrap().unwrap();
    assert!(matches!(
        p.b.read(k, &mut [0]),
        Err(zmux::StreamError::Reset { .. })
    ));
    assert_eq!(p.b.accept(Dir::Uni), Err(err));
    assert_eq!(p.b.state(), State::Closed);
}

#[test]
fn queued_close_deadlines_and_local_release() {
    for mode in 0..4 {
        let mut p = queued_before_close();
        assert_eq!(p.b.state(), State::Closing);
        assert_eq!(p.b.stats().recv_buffered, 3);
        assert_eq!(p.b.stats().streams_active, 4);
        let start = p.now;
        match mode {
            0 => {
                let end = start + Duration::from_secs(2);
                p.b.handle_timeout(end.checked_sub(Duration::from_nanos(1)).unwrap());
                assert_eq!(p.b.state(), State::Closing);
                assert_eq!(p.b.stats().streams_active, 4);
                p.b.handle_timeout(end);
            }
            1 => {
                for ms in [1500, 2500] {
                    p.b.handle_timeout(start + Duration::from_millis(ms));
                    p.b.accept(Dir::Bidi).unwrap().unwrap();
                }
                let end = start + Duration::from_secs(3);
                p.b.handle_timeout(end.checked_sub(Duration::from_nanos(1)).unwrap());
                assert_eq!(p.b.state(), State::Closing);
                assert!(p.b.stats().streams_active > 0);
                p.b.handle_timeout(end);
            }
            2 => p.b.close(VarInt::ZERO, b"", start),
            _ => p.b.abort(VarInt::ZERO, b"", start),
        }
        assert_eq!(p.b.state(), State::Closed);
        assert!(p.b.accept(Dir::Bidi).is_err());
        assert_eq!(p.b.stats().recv_buffered, 0);
        assert_eq!(p.b.stats().streams_active, 0);
    }
}

#[test]
fn local_abort_abandons_offers_but_preserves_an_accepted_read() {
    let mut p = queued_before_close();
    let k = p.b.accept(Dir::Bidi).unwrap().unwrap();
    p.b.abort(VarInt::ZERO, b"", p.now);
    assert!(p.b.accept(Dir::Bidi).is_err());
    assert!(p.b.accept(Dir::Uni).is_err());
    assert_eq!(p.b.stats().recv_buffered, 1);
    assert_eq!(p.b.read(k, &mut [0]).unwrap(), Some((1, true)));
    assert_eq!(p.b.state(), State::Closed);
}

#[test]
fn stopping_a_queued_stream_does_not_consume_its_offer() {
    let mut p = queued_before_close();
    let key = p.b.stream_key(0).unwrap();
    for _ in 0..4 {
        assert!(p.b.stop(key, VarInt::ZERO).is_err());
        assert_eq!(p.b.state(), State::Closing);
    }
    assert_eq!(p.b.accept(Dir::Bidi).unwrap(), Some(key));
    p.b.release(key);
    assert_eq!(p.b.stats().recv_buffered, 2);
    for n in 2..=3 {
        let next = p.b.accept(Dir::Bidi).unwrap().unwrap();
        let mut buf = [0];
        assert_eq!(p.b.read(next, &mut buf).unwrap(), Some((1, true)));
        assert_eq!(buf, [n]);
    }
    assert_eq!(p.b.state(), State::Closing);
    p.b.abort(VarInt::ZERO, b"", p.now);
    assert_eq!(p.b.state(), State::Closed);
}

#[test]
fn releasing_a_queued_stream_then_closing_counts_it_once() {
    let mut p = queued_before_close();
    let key = p.b.stream_key(0).unwrap();
    p.b.release_recv(key);
    p.b.release_recv(key);
    p.b.abort(VarInt::ZERO, b"", p.now);
    assert_eq!(p.b.state(), State::Closed);
    assert_eq!(p.b.stats().recv_buffered, 0);
}

#[test]
fn retiring_a_queued_reset_releases_its_hold_only_once() {
    let mut p = queued_before_close();
    let key = p.b.stream_key(2).unwrap();
    p.b.release(key);
    p.b.release(key);
    assert!(p.b.stream_key(2).is_none());
    assert!(p.b.accept(Dir::Uni).is_err());
    for _ in 0..3 {
        let next = p.b.accept(Dir::Bidi).unwrap().unwrap();
        assert_eq!(p.b.read(next, &mut [0]).unwrap(), Some((1, true)));
    }
    assert_eq!(p.b.state(), State::Closed);
}
