//! Datagrams on a carrier's datagram channel,
//! in the sans-IO core: the per-frame choice between the channel and a
//! record, what a receiver does with channel datagrams, and the datagrams
//! held for streams that have not opened yet, in records and on channels.

use std::time::Duration;

use bytes::Bytes;
use zmux::__private::frame::{Dir, channel};
use zmux::__private::session::shaping::{
    Caps, DatagramPlan, DatagramView, Effects, Event, EventKind, Shaper,
};
use zmux::__private::session::{Config, NativeDatagramResult, PipeId, SessionCore, State};
use zmux::TransportErrorCode;

#[path = "common/budgets.rs"]
mod budgets;
#[path = "common/core_pair.rs"]
mod core_pair;

use core_pair::{CorePair as Pair, P0};

/// The Pipe Stream IDs of the two ends' channels (a QUIC stream's ID).
const ID: u64 = 4;
const MAX: usize = 1200;

fn dgram_config() -> Config {
    let mut c = Config::default();
    c.enable_datagrams = true;
    c
}

/// A pair whose ends' carriers have channels as given (`None`: no
/// channel), established.
fn pair(a: Option<usize>, b: Option<usize>) -> Pair {
    let mut p = Pair::attached(dgram_config(), dgram_config());
    if let Some(max) = a {
        p.a.set_pipe_channel(P0, Some(ID), max, max);
    }
    if let Some(max) = b {
        p.b.set_pipe_channel(P0, Some(ID), max, max);
    }
    p.pump();
    assert!(p.a.is_established() && p.b.is_established());
    p
}

/// Takes `from`'s channel datagrams and hands each to `to` as its carrier
/// would, the Pipe Stream ID removed; returns how many moved.
fn move_channel(from: &mut SessionCore, to: &mut SessionCore, now: std::time::Instant) -> usize {
    let mut out = Vec::new();
    assert!(from.poll_channel(P0, &mut out, now), "channel live");
    let count = out.len();
    for d in out {
        let (id, frame) = channel::split(&d.bytes).expect("Pipe Stream ID");
        assert_eq!(id, ID);
        to.receive_channel_datagram(P0, frame, now);
        from.channel_done(P0, d.outcome, NativeDatagramResult::Accepted, now);
    }
    count
}

#[test]
fn negotiated_datagrams_go_on_the_channel() {
    let mut p = pair(Some(MAX), Some(MAX));
    assert!(p.a.features().carrier_datagrams && p.b.features().carrier_datagrams);
    assert!(p.a.local_parameters().zmux_carrier_datagrams);
    let records = p.a.diagnostics().records_sent;
    p.a.try_send_datagram(
        Bytes::from_static(b"hello"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    // Not in a record: the pipe has nothing to write for it.
    assert!(!p.a.wants_write(P0));
    let now = p.now;
    let before = p.b.diagnostics().records_received;
    assert_eq!(move_channel(&mut p.a, &mut p.b, now), 1);
    assert_eq!(
        p.b.recv_datagram(p.now).unwrap().as_deref(),
        Some(&b"hello"[..])
    );
    p.pump();
    assert_eq!(p.a.diagnostics().records_sent, records, "no record");
    assert_eq!(p.b.diagnostics().records_received, before);
    let (sa, sb) = (p.a.stats(), p.b.stats());
    assert_eq!((sa.datagrams.sent, sb.datagrams.received), (1, 1));
    assert_eq!(p.a.datagram_stats().native.originals_accepted, 1);
    assert_eq!(p.b.diagnostics().datagrams.received_natively, 1);
}

#[test]
fn a_channel_datagram_can_overtake_its_senders_parameters() {
    let mut p = Pair::attached(dgram_config(), dgram_config());
    p.a.set_pipe_channel(P0, Some(ID), MAX, MAX);
    p.b.set_pipe_channel(P0, Some(ID), MAX, MAX);

    // The dialer sees the listener's parameters. Hold the dialer's own
    // first reliable batch while the independent datagram channel runs.
    assert!(p.send(false) > 0);
    p.a.poll_transmit(P0, p.now, &mut p.out);
    p.wire.clear();
    p.out.copy_to_vec(&mut p.wire);
    let len = p.out.stream_len();
    assert!(len > 0);
    p.a.transmit_progress(P0.into(), &mut p.out, len, true, p.now);
    p.a.pipe_written(P0, len, p.now);
    assert!(p.a.is_established() && !p.b.is_established());

    let before = p.b.stats().datagrams.dropped_receiving;
    p.a.try_send_datagram(
        Bytes::from_static(b"too early"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    assert_eq!(move_channel(&mut p.a, &mut p.b, p.now), 1);
    assert_eq!(p.b.stats().datagrams.dropped_receiving, before + 1);
    assert_eq!(p.b.diagnostics().datagrams.received_natively, 0);

    assert_eq!(p.b.receive_in_place(P0, &p.wire, p.now), p.wire.len());
    p.a.ping().unwrap();
    p.pump();
    assert!(p.b.is_established());
    p.a.try_send_datagram(
        Bytes::from_static(b"ready"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    assert_eq!(move_channel(&mut p.a, &mut p.b, p.now), 1);
    assert_eq!(
        p.b.recv_datagram(p.now).unwrap().as_deref(),
        Some(&b"ready"[..])
    );
}

#[test]
fn records_without_a_negotiated_channel() {
    // The peer's carrier has no channel: it does not send the parameter.
    let mut p = pair(Some(MAX), None);
    assert!(!p.b.local_parameters().zmux_carrier_datagrams);
    assert!(!p.a.features().carrier_datagrams);
    p.a.try_send_datagram(
        Bytes::from_static(b"x"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    let mut out = Vec::new();
    assert!(
        !p.a.poll_channel(P0, &mut out, p.now),
        "the channel's task ends"
    );
    assert!(out.is_empty());
    p.pump();
    assert_eq!(
        p.b.recv_datagram(p.now).unwrap().as_deref(),
        Some(&b"x"[..])
    );
    assert_eq!(p.a.diagnostics().datagrams.sent_natively, 0);
    // No channel at all on this end.
    let mut p = pair(None, Some(MAX));
    assert!(!p.b.features().carrier_datagrams);
    p.b.try_send_datagram(
        Bytes::from_static(b"y"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    p.pump();
    assert_eq!(
        p.a.recv_datagram(p.now).unwrap().as_deref(),
        Some(&b"y"[..])
    );
    // Without datagrams the parameter is never sent.
    let mut p = Pair::attached(Config::default(), Config::default());
    p.a.set_pipe_channel(P0, Some(ID), MAX, MAX);
    assert!(!p.a.local_parameters().zmux_carrier_datagrams);
}

#[test]
fn the_choice_is_per_frame() {
    let mut p = pair(Some(100), Some(100));
    // One byte each for Pipe Stream ID, type, Sequence and Flow.
    p.a.try_send_datagram(
        Bytes::from(vec![1u8; 96]),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    p.a.try_send_datagram(
        Bytes::from(vec![2u8; 97]),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    let now = p.now;
    assert_eq!(move_channel(&mut p.a, &mut p.b, now), 1);
    assert!(p.a.wants_write(P0), "the larger one goes in a record");
    p.pump();
    let mut got = Vec::new();
    while let Some(d) = p.b.recv_datagram(p.now).unwrap() {
        got.push(d.len());
    }
    got.sort_unstable();
    assert_eq!(got, [96, 97]);
    assert_eq!(p.a.diagnostics().datagrams.sent_natively, 1);
    assert_eq!(p.a.stats().datagrams.sent, 2);
    // A channel that takes nothing now (0): records.
    p.a.set_pipe_channel(P0, Some(ID), 0, 0);
    p.a.try_send_datagram(
        Bytes::from_static(b"z"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    assert!(p.a.wants_write(P0));
    p.pump();
    assert_eq!(
        p.b.recv_datagram(p.now).unwrap().as_deref(),
        Some(&b"z"[..])
    );
}

struct NativeShaper(std::sync::Arc<std::sync::Mutex<Vec<Event>>>);

impl Shaper for NativeShaper {
    fn capabilities(&self) -> Caps {
        Caps::DATAGRAM_PLAN | Caps::OUTBOUND
    }

    fn plan_datagram(&mut self, _: &DatagramView, plan: &mut DatagramPlan) {
        plan.unit.pad_to = 10;
        plan.unit.delay = Duration::from_micros(20);
    }

    fn on_event(&mut self, event: &Event, _: &mut Effects) {
        self.0.lock().unwrap().push(event.clone());
    }
}

#[test]
fn native_shaping_waits_trims_and_reports_at_completion() {
    let mut p = pair(Some(MAX), Some(MAX));
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    assert!(p.a.set_pipe_shaper(P0, Some(Box::new(NativeShaper(events.clone())))));
    p.a.try_send_datagram(
        Bytes::from_static(b"a\0"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    let initial_limit = p.a.datagram_path().native_payload;
    let mut out = Vec::new();
    assert!(p.a.poll_channel(P0, &mut out, p.now));
    assert!(out.is_empty());
    let release = p.now + Duration::from_micros(20);
    p.a.set_pipe_channel(P0, Some(ID), MAX, 8);
    assert_eq!(p.a.datagram_path().native_payload, initial_limit);
    assert!(p.a.poll_channel(
        P0,
        &mut out,
        release.checked_sub(Duration::from_micros(1)).unwrap()
    ));
    assert!(out.is_empty());
    p.a.handle_timeout(release);
    assert!(p.a.poll_channel(P0, &mut out, release));
    let d = out.pop().unwrap();
    assert_eq!(d.bytes[..], [4, 0, 0, 0x30, 0, 0, b'a', 0]);
    assert_eq!(p.a.diagnostics().datagrams.sent_natively, 0);
    assert!(
        !events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.kind == EventKind::Outbound)
    );
    let (_, frame) = channel::split(&d.bytes).unwrap();
    p.b.receive_channel_datagram(P0, frame, release);
    assert_eq!(
        p.b.recv_datagram(release).unwrap().as_deref(),
        Some(&b"a\0"[..])
    );
    p.a.channel_done(P0, d.outcome, NativeDatagramResult::Accepted, release);
    assert_eq!(p.a.diagnostics().datagrams.sent_natively, 1);
    let events = events.lock().unwrap();
    let [outbound]: [&Event; 1] = events
        .iter()
        .filter(|e| e.kind == EventKind::Outbound)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    assert_eq!(outbound.len, 8);
    assert!(outbound.data);
}

#[test]
fn temporary_channel_room_waits_without_record_fallback() {
    let mut p = pair(Some(MAX), Some(MAX));
    p.a.set_pipe_channel(P0, Some(ID), MAX, 0);
    p.a.try_send_datagram(
        Bytes::from_static(b"native"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    assert!(!p.a.wants_write(P0));
    let now = p.now;
    assert_eq!(move_channel(&mut p.a, &mut p.b, now), 0);
    p.a.set_pipe_channel(P0, Some(ID), MAX, MAX);
    assert_eq!(move_channel(&mut p.a, &mut p.b, now), 1);
}

#[test]
fn failed_channel_sends_count_as_dropped() {
    let mut p = pair(Some(MAX), Some(MAX));
    for _ in 0..3 {
        p.a.try_send_datagram(
            Bytes::from_static(b"d"),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
    }
    let mut out = Vec::new();
    assert!(p.a.poll_channel(P0, &mut out, p.now));
    assert_eq!(out.len(), 3);
    // Give the matched ACK a positive RTT; dispatch and delivery are synchronous in this fixture.
    p.now += Duration::from_millis(1);
    for d in &out {
        let (_, frame) = channel::split(&d.bytes).unwrap();
        p.b.receive_channel_datagram(P0, frame, p.now);
    }
    // The return path can deliver its report before the local send completes.
    p.send(false);
    assert_eq!(p.a.pipe_diagnostics(P0).unwrap().datagrams_native, None);
    for (i, d) in out.into_iter().enumerate() {
        let result = if i == 2 {
            NativeDatagramResult::Accepted
        } else {
            NativeDatagramResult::Rejected
        };
        p.a.channel_done(P0, d.outcome, result, p.now);
    }
    let s = p.a.stats();
    assert_eq!(s.datagrams.sent, 1);
    assert_eq!(p.a.diagnostics().datagrams.sent_natively, 1);
    assert_eq!(s.datagrams.dropped_sending, 2);
    let detailed = p.a.datagram_stats();
    assert_eq!(detailed.drops.carrier, 2);
    assert_eq!(
        detailed.replica_degradation,
        zmux::DatagramReplicaDegradation::default()
    );
    assert_eq!(detailed.native.originals, 3);
    assert_eq!(detailed.native.originals_accepted, 1);
    assert_eq!(detailed.native.originals_failed, 2);
    assert_eq!(detailed.native.original_bytes_accepted, 1);
    let receive = p.b.pipe_stats(P0).unwrap().receive.unwrap();
    assert_eq!(receive.datagram_bytes_received, 3);
    let evidence = p.a.pipe_diagnostics(P0).unwrap().datagrams_native.unwrap();
    assert_eq!(
        (evidence.tracking, evidence.arrived, evidence.samples),
        (1, 1, 1)
    );
}

#[test]
fn received_channel_datagrams_that_name_no_pipe_or_session_are_dropped() {
    let mut p = pair(Some(MAX), Some(MAX));
    let now = p.now;
    let frame = channel::encode(None, &[0, b'x']);
    p.b.receive_channel_datagram(PipeId::new(7), &frame, now);
    assert_eq!(p.b.stats().datagrams.dropped_receiving, 1);
    assert_eq!(p.b.diagnostics().datagrams.received_natively, 0);
    // A session that did not negotiate the channel drops what arrives.
    let mut q = pair(None, Some(MAX));
    q.b.receive_channel_datagram(P0, &frame, now);
    assert_eq!(q.b.stats().datagrams.dropped_receiving, 1);
    assert_eq!(q.b.recv_datagram(q.now).unwrap(), None);
    assert_eq!(q.b.state(), State::Active);
}

#[test]
fn malformed_channel_datagrams_are_a_protocol_violation() {
    for bad in [
        &[0x31, 0x02, 0, b'x'][..],
        &[0x00, 0x30, 0][..],
        &[][..],
        &[0x30][..],
    ] {
        let mut p = pair(Some(MAX), Some(MAX));
        let now = p.now;
        p.b.receive_channel_datagram(P0, bad, now);
        assert_eq!(p.b.state(), State::Closing, "{bad:x?}");
        match p.b.error() {
            Some(zmux::SessionError::TransportClosed { code, remote, .. }) => {
                assert!(!remote);
                // An empty Flow is the flow prefix's violation; the others
                // the channel's.
                assert_eq!(*code, TransportErrorCode::PROTOCOL_VIOLATION, "{bad:x?}");
            }
            e => panic!("{bad:x?}: {e:?}"),
        }
    }
}

#[test]
fn channel_datagrams_are_not_records() {
    let mut cfg = dgram_config();
    cfg.timeouts.max_idle_timeout = Some(Duration::from_secs(5));
    let mut p = Pair::attached(cfg.clone(), cfg);
    p.a.set_pipe_channel(P0, Some(ID), MAX, MAX);
    p.b.set_pipe_channel(P0, Some(ID), MAX, MAX);
    p.pump();
    let start = p.now;
    // Channel datagrams alone for longer than the idle timeout: the
    // receiver's idle timer is not restarted by them.
    for i in 1..=6 {
        p.now = start + Duration::from_secs(i);
        let now = p.now;
        p.a.handle_timeout(now);
        p.b.handle_timeout(now);
        if p.a
            .try_send_datagram(
                Bytes::from_static(b"tick"),
                zmux::DatagramSendOptions::default(),
                true,
                p.now,
            )
            .is_err()
        {
            // The sender timed out first: neither do its own channel
            // datagrams count as activity.
            break;
        }
        move_channel(&mut p.a, &mut p.b, now);
        assert_eq!(
            p.b.recv_datagram(p.now).unwrap().as_deref(),
            Some(&b"tick"[..])
        );
    }
    p.b.handle_timeout(start + Duration::from_secs(6));
    assert!(matches!(
        p.b.error(),
        Some(zmux::SessionError::IdleTimeout { remote: false })
    ));
}

#[test]
fn a_stream_datagram_that_overtakes_the_opening_frame_is_held_until_it_opens() {
    let mut p = pair(Some(MAX), Some(MAX));
    for i in 0..5u8 {
        let k = p.a.open(Dir::Bidi).unwrap();
        p.a.write(k, &[i]).unwrap();
        p.a.try_send_stream_datagram(
            k,
            0,
            Bytes::from(vec![i]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
        p.a.try_send_stream_datagram(
            k,
            2,
            Bytes::from(vec![i, i]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
        // The channel first: the opening frame is still to be written.
        let now = p.now;
        assert_eq!(move_channel(&mut p.a, &mut p.b, now), 2);
        assert_eq!(p.b.accept(Dir::Bidi).unwrap(), None);
        p.pump();
        let s = p.b.accept(Dir::Bidi).unwrap().expect("opened");
        assert_eq!(
            p.b.recv_stream_datagram(s, p.now).unwrap(),
            Some((0, Bytes::from(vec![i])))
        );
        assert_eq!(
            p.b.recv_stream_datagram(s, p.now).unwrap(),
            Some((2, Bytes::from(vec![i, i]))),
            "in arrival order"
        );
    }
    let st = p.b.stats();
    assert_eq!(st.datagrams.dropped_receiving, 0);
    assert_eq!(p.b.diagnostics().datagrams.received_natively, 10);
    assert!(st.datagrams.received >= 10);
}

#[test]
fn held_datagrams_expire_after_one_smoothed_rtt() {
    let mut p = pair(Some(MAX), Some(MAX));
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"o").unwrap();
    p.a.try_send_stream_datagram(
        k,
        0,
        Bytes::from_static(b"late"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    let now = p.now;
    move_channel(&mut p.a, &mut p.b, now);
    let due = now + Duration::from_millis(333);
    p.now = due;
    p.b.handle_timeout(due);
    assert_eq!(p.b.stats().datagrams.dropped_receiving, 1);
    // Dropped only: a held datagram counts as received once delivered.
    assert_eq!(p.b.stats().datagrams.received, 0);
    assert_eq!(p.b.diagnostics().datagrams.received_natively, 0);
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().expect("opened");
    assert_eq!(p.b.recv_stream_datagram(s, p.now).unwrap(), None);
}

#[test]
fn held_datagrams_count_in_the_session_bytes_and_go_first() {
    let mut cfg = dgram_config();
    cfg.max_incoming_streams = 1000;
    let mut p = Pair::attached(dgram_config(), cfg);
    p.a.set_pipe_channel(P0, Some(ID), 70_000, 70_000);
    p.b.set_pipe_channel(P0, Some(ID), 70_000, 70_000);
    p.pump();
    let now = p.now;
    // 40 streams not opened at B, 60000 bytes each: more than the 1 MiB
    // of the session's datagram bytes.
    let mut keys = Vec::new();
    for _ in 0..40 {
        let k = p.a.open(Dir::Bidi).unwrap();
        p.a.write(k, b"o").unwrap();
        p.a.try_send_stream_datagram(
            k,
            0,
            Bytes::from(vec![7u8; 60_000]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
        move_channel(&mut p.a, &mut p.b, now);
        keys.push(k);
    }
    let dropped = p.b.stats().datagrams.dropped_receiving;
    assert_eq!(dropped, 40 - (1024 * 1024 / 60_064), "the oldest made room");
    p.pump();
    let mut delivered = 0;
    while let Some(s) = p.b.accept(Dir::Bidi).unwrap() {
        if p.b.recv_stream_datagram(s, p.now).unwrap().is_some() {
            delivered += 1;
        }
    }
    assert_eq!(delivered, 40 - dropped);
}

#[test]
fn held_datagrams_for_streams_in_records_too() {
    // A datagram in a record for a peer stream within the limit that is not
    // opened yet (possible in multipath sessions) is held as well.
    let mut p = Pair::new(dgram_config(), dgram_config());
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"o").unwrap();
    p.a.try_send_stream_datagram(
        k,
        0,
        Bytes::from_static(b"d"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    p.pump();
    let s = p.b.accept(Dir::Bidi).unwrap().expect("opened");
    assert_eq!(
        p.b.recv_stream_datagram(s, p.now).unwrap(),
        Some((0, Bytes::from_static(b"d")))
    );
    assert_eq!(p.b.stats().datagrams.dropped_receiving, 0);
}

#[test]
fn tiny_held_datagrams_are_bounded_by_their_entry_cost() {
    let mut p = Pair::attached(dgram_config(), dgram_config());
    p.a.set_pipe_channel(P0, Some(ID), MAX, MAX);
    p.b.set_pipe_channel(P0, Some(ID), MAX, MAX);
    p.pump();
    let now = p.now;
    // Before open, each empty datagram still costs the destination's bytes
    // one entry.
    let k = p.a.open(Dir::Bidi).unwrap();
    p.a.write(k, b"o").unwrap();
    for _ in 0..20_000 {
        p.a.try_send_stream_datagram(
            k,
            0,
            Bytes::new(),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
        move_channel(&mut p.a, &mut p.b, now);
    }
    let stats = p.b.stats();
    let fit = 512 * 1024 / SessionCore::DATAGRAM_COSTS.1 as u64;
    assert_eq!(stats.datagrams.dropped_receiving, 20_000 - fit);
    let memory = p.b.diagnostics().memory;
    assert_eq!(memory.datagram_receive_entries, fit);
    assert_eq!(memory.datagram_receive_bytes, 0);
}

#[test]
fn held_datagrams_expire_in_arrival_order() {
    let mut p = pair(Some(MAX), Some(MAX));
    let now = p.now;
    for i in 0..3u8 {
        let k = p.a.open(Dir::Bidi).unwrap();
        p.a.write(k, b"o").unwrap();
        p.a.try_send_stream_datagram(
            k,
            0,
            Bytes::from(vec![i]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
        move_channel(&mut p.a, &mut p.b, now);
    }
    // One deadline, the oldest's; at it every one due expires.
    p.b.handle_timeout(now + Duration::from_millis(333));
    assert_eq!(p.b.stats().datagrams.dropped_receiving, 3);
}

/// `datagram_path` is what fits one channel datagram: a datagram of
/// it goes on the channel, one the channel cannot hold in a record; a smaller
/// channel lowers it and `DatagramPathChanged` reports it.
#[test]
fn the_path_datagram_size_fits_one_channel_datagram() {
    use zmux::__private::session::CoreEvent;
    let mut p = pair(Some(MAX), Some(MAX));
    let max = p.a.max_datagram_payload().expect("datagrams");
    let path =
        p.a.datagram_path()
            .native_payload
            .expect("native datagrams");
    assert_eq!(p.a.datagram_path().path_payload, Some(max));
    // Pipe Stream ID, type and Flow take one byte each, the widest Sequence 8.
    assert_eq!(path, MAX - 11);
    assert!(path < max);
    p.a.try_send_datagram(
        Bytes::from(vec![1u8; path]),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    let now = p.now;
    assert_eq!(move_channel(&mut p.a, &mut p.b, now), 1, "on the channel");
    p.a.try_send_datagram(
        Bytes::from(vec![2u8; path + 8]),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    assert_eq!(move_channel(&mut p.a, &mut p.b, now), 0, "in a record");
    p.pump();
    assert_eq!(p.a.diagnostics().datagrams.sent_natively, 1);
    p.a.set_pipe_channel(P0, Some(ID), MAX - 400, MAX - 400);
    let events: Vec<_> = std::iter::from_fn(|| p.a.poll_event()).collect();
    assert!(
        events.contains(&CoreEvent::DatagramPathChanged {
            path: zmux::DatagramPath {
                max_payload: Some(max),
                path_payload: Some(max),
                native: true,
                native_payload: Some(path - 400),
                native_room: Some(path - 400),
            }
        }),
        "{events:?}"
    );
    assert_eq!(p.a.datagram_path().native_payload, Some(path - 400));
    // A session without a channel: the records' bound.
    let q = pair(None, None);
    assert_eq!(q.a.datagram_path().path_payload, q.a.max_datagram_payload());
}

/// The sizes an application takes as its MTU do not move as the sequence
/// grows, and a datagram of that size goes out at every width.
#[test]
fn the_datagram_maximum_stays_as_the_sequence_grows() {
    let mut p = pair(Some(MAX), Some(MAX));
    let path = p.a.datagram_path();
    let max = p.a.max_datagram_payload();
    let size = path.native_payload.expect("native datagrams");
    let now = p.now;
    for next in [63, 64, (1 << 14) - 1, 1 << 14, (1 << 30) - 1, 1 << 30] {
        p.a.seed_datagram_sequence(next);
        for _ in 0..2 {
            assert_eq!(p.a.datagram_path(), path, "sequence {next}");
            assert_eq!(p.a.max_datagram_payload(), max, "sequence {next}");
            p.a.try_send_datagram(
                Bytes::from(vec![1u8; size]),
                zmux::DatagramSendOptions::default(),
                true,
                now,
            )
            .unwrap();
            assert_eq!(move_channel(&mut p.a, &mut p.b, now), 1, "sequence {next}");
        }
    }
}

#[test]
fn carrier_routing_prefix_is_outside_native_shaping_length() {
    let mut p = pair(Some(MAX), Some(MAX));
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    assert!(p.a.set_pipe_shaper(P0, Some(Box::new(NativeShaper(events.clone())))));
    p.a.set_pipe_channel(P0, channel::Prefix::Carrier(64), MAX, MAX);
    p.a.try_send_datagram(
        Bytes::from_static(b"a\0"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    let mut out = Vec::new();
    assert!(p.a.poll_channel(P0, &mut out, p.now));
    assert!(out.is_empty());

    let release = p.now + Duration::from_micros(20);
    p.a.handle_timeout(release);
    assert!(p.a.poll_channel(P0, &mut out, release));
    let d = out.pop().unwrap();
    let (quarter_stream, frame) = channel::split(&d.bytes).unwrap();
    assert_eq!(quarter_stream, 64);
    assert_eq!(frame.len(), 10);
    assert_eq!(frame, [0, 0, 0, 0, 0, 0x30, 0, 0, b'a', 0]);
    p.a.channel_done(P0, d.outcome, NativeDatagramResult::Accepted, release);
    let events = events.lock().unwrap();
    let outbound = events
        .iter()
        .find(|e| e.kind == EventKind::Outbound)
        .unwrap();
    assert_eq!(outbound.len, frame.len());
}

#[test]
fn a_native_hold_spends_the_next_units_delay_on_the_same_flow() {
    let mut p = pair(Some(MAX), Some(MAX));
    let delay = Duration::from_micros(20);
    let mut limits = p.a.shaping_limits();
    limits.max_added_delay = Some(delay);
    budgets::local_window(&mut limits, 10, 0, 540);
    p.a.set_shaping_limits(limits).unwrap();
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    assert!(p.a.set_pipe_shaper(P0, Some(Box::new(NativeShaper(events)))));
    for data in [Bytes::from_static(b"a"), Bytes::from_static(b"b")] {
        p.a.try_send_datagram(data, zmux::DatagramSendOptions::default(), true, p.now)
            .unwrap();
    }
    let mut out = Vec::new();
    p.a.poll_channel(P0, &mut out, p.now);
    assert!(out.is_empty());
    let release = p.now + delay;
    p.a.poll_channel(P0, &mut out, release);
    assert_eq!(out.len(), 1);
    p.a.poll_channel(P0, &mut out, release);
    assert_eq!(
        out.len(),
        2,
        "the successor spent its delay on the held head"
    );
    for unit in out {
        p.a.channel_done(P0, unit.outcome, NativeDatagramResult::Accepted, release);
    }
    let stats = p.a.shaping_stats();
    assert_eq!(stats.max_added_delay, delay);
    assert_eq!(stats.stall_spent, 2 * delay);
    assert!(budgets::consumed(&stats, "ongoing") > 0, "{stats:?}");
    assert_eq!(budgets::consumed(&stats, "cover"), 0, "{stats:?}");
}

struct FlowDelay;

impl Shaper for FlowDelay {
    fn capabilities(&self) -> Caps {
        Caps::PLAN | Caps::DATAGRAM_PLAN
    }

    fn sample_record(&mut self, _: &zmux::shaping::RecordView) -> zmux::shaping::RecordPlan {
        let mut plan = zmux::shaping::RecordPlan::default();
        plan.delay = Duration::from_millis(2);
        plan
    }

    fn plan_datagram(&mut self, _: &DatagramView, plan: &mut DatagramPlan) {
        plan.unit.delay = Duration::from_millis(2);
    }
}

#[test]
fn g4_reliable_successors_share_the_flow_delay_budget() {
    let mut p = pair(None, None);
    p.a.set_pipe_shaper(P0, Some(Box::new(FlowDelay)));
    // These two frames fit only in separate records.
    let data = Bytes::from(vec![42; 40_000]);
    p.a.try_send_datagram(
        data.clone(),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    assert_eq!(p.send(true), 0);
    p.now += Duration::from_micros(100);
    p.a.try_send_datagram(
        data.clone(),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    p.now += Duration::from_micros(100);
    p.a.try_send_datagram(data, zmux::DatagramSendOptions::default(), true, p.now)
        .unwrap();
    p.now += Duration::from_micros(1800);
    p.a.handle_timeout(p.now);
    assert!(p.send(true) > 0);
    assert_eq!(p.b.stats().datagrams.received, 1);
    p.now += Duration::from_micros(99);
    p.a.handle_timeout(p.now);
    assert_eq!(p.send(true), 0);
    p.now += Duration::from_micros(1);
    p.a.handle_timeout(p.now);
    assert!(p.send(true) > 0);
    assert_eq!(p.b.stats().datagrams.received, 2);
    p.now += Duration::from_micros(100);
    p.a.handle_timeout(p.now);
    assert!(p.send(true) > 0);
    assert_eq!(p.b.stats().datagrams.received, 3);
    let stats = p.a.shaping_stats();
    assert_eq!(stats.max_added_delay, Duration::from_millis(2));
    assert_eq!(stats.stall_spent, Duration::from_millis(6));
}

#[test]
fn g4_native_fallback_keeps_its_flow_delay_budget() {
    let mut p = pair(Some(MAX), Some(MAX));
    p.a.set_pipe_shaper(P0, Some(Box::new(FlowDelay)));
    p.a.try_send_datagram(
        Bytes::from_static(b"fallback"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    let mut native = Vec::new();
    p.a.poll_channel(P0, &mut native, p.now);
    assert!(native.is_empty());
    p.now += Duration::from_micros(1500);
    p.a.handle_timeout(p.now);
    p.a.set_pipe_channel(P0, Some(ID), 0, 0);
    assert_eq!(p.send(true), 0);
    p.now += Duration::from_micros(499);
    p.a.handle_timeout(p.now);
    assert_eq!(p.send(true), 0);
    p.now += Duration::from_micros(1);
    p.a.handle_timeout(p.now);
    assert!(p.send(true) > 0);
    assert_eq!(
        p.b.recv_datagram(p.now).unwrap().as_deref(),
        Some(&b"fallback"[..])
    );
    let stats = p.a.shaping_stats();
    assert_eq!(stats.stall_spent, Duration::from_millis(2));
    assert_eq!(stats.max_added_delay, Duration::from_millis(2));
}

#[test]
fn g4_native_receipts_share_the_queue_limit_across_shaper_replacement() {
    use zmux::__private::session::{DatagramDrop, DatagramError};

    let limit = 64;
    let mut config = dgram_config();
    config.datagram.send_queue = std::num::NonZeroUsize::new(limit);
    let mut p = Pair::attached(config, dgram_config());
    p.a.set_pipe_channel(P0, Some(ID), MAX, MAX);
    p.b.set_pipe_channel(P0, Some(ID), MAX, MAX);
    p.pump();
    let mut out = Vec::new();
    for _ in 0..limit {
        p.a.try_send_datagram(
            Bytes::from_static(b"x"),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
        p.a.poll_channel(P0, &mut out, p.now);
    }
    assert_eq!(out.len(), limit);
    assert!(p.a.datagram_queue_full());
    p.a.set_pipe_shaper(P0, Some(Box::new(FlowDelay)));
    assert!(matches!(
        p.a.try_send_datagram(
            Bytes::from_static(b"extra"),
            zmux::DatagramSendOptions::default(),
            true,
            p.now
        ),
        Err(DatagramError::Dropped(DatagramDrop::QueueOverflow))
    ));
    p.a.poll_channel(P0, &mut out, p.now);
    assert_eq!(out.len(), limit);
    let completed = out.pop().unwrap();
    p.a.channel_done(P0, completed.outcome, NativeDatagramResult::Accepted, p.now);
    assert!(!p.a.datagram_queue_full());
    p.a.try_send_datagram(
        Bytes::from_static(b"new"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    assert!(p.a.datagram_queue_full());
}

#[test]
fn g4_native_batch_stops_after_the_last_valid_sequence() {
    use zmux::__private::frame::{Frame, Gates};
    use zmux::__private::session::DatagramError;
    use zmux::__private::varint;

    let mut p = pair(Some(MAX), Some(MAX));
    p.a.try_send_datagram(
        Bytes::from_static(b"last"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    p.a.try_send_datagram(
        Bytes::from_static(b"overflow"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    p.a.seed_datagram_sequence(varint::MAX);
    let mut out = Vec::new();
    p.a.poll_channel(P0, &mut out, p.now);
    assert_eq!(out.len(), 1);
    let unit = out.pop().unwrap();
    let (_, body) = channel::split(&unit.bytes).unwrap();
    let (Frame::Datagram(frame), _) = Frame::decode(body, &Gates::ALL).unwrap() else {
        panic!("expected a DATAGRAM");
    };
    assert_eq!(frame.sequenced().unwrap().0, varint::MAX);
    p.a.channel_done(P0, unit.outcome, NativeDatagramResult::Accepted, p.now);
    assert_eq!(p.a.datagram_stats().drops.sequence_exhausted, 1);
    assert!(matches!(
        p.a.try_send_datagram(
            Bytes::from_static(b"x"),
            zmux::DatagramSendOptions::default(),
            true,
            p.now
        ),
        Err(DatagramError::SequenceExhausted)
    ));
}

#[test]
fn g4_native_rekey_expires_the_old_native_loss_source() {
    use zmux::__private::frame::DatagramChannelKind::{Native, Record};
    use zmux::__private::session::{DatagramLossSample, DatagramLossSourceExpired};

    let mut p = pair(Some(MAX), Some(MAX));
    let sample = |now| DatagramLossSample {
        observed_at: now,
        source_generation: 1,
        finalized: 100,
        lost: 5,
    };
    for channel in [Native, Record] {
        assert_eq!(
            p.a.report_datagram_loss(P0, channel, sample(p.now), p.now),
            Ok(true)
        );
    }
    p.a.set_pipe_channel(P0, Some(64), MAX, MAX);
    p.now += Duration::from_micros(100);
    assert_eq!(
        p.a.report_datagram_loss(P0, Native, sample(p.now), p.now),
        Err(DatagramLossSourceExpired {
            source_generation: 1
        })
    );
    assert_eq!(
        p.a.report_datagram_loss(P0, Record, sample(p.now), p.now),
        Ok(true)
    );
}

#[test]
fn g4_native_original_keeps_session_and_flow_queue_charges() {
    use zmux::__private::session::{DatagramDrop, DatagramError};

    for (slots, flow_bytes, session_bytes, other_flow) in [
        (1, 4096, 4096, false),
        (64, 4, 4096, false),
        (64, 4096, 4, true),
    ] {
        let mut config = dgram_config();
        config.datagram.stream_queue = std::num::NonZeroUsize::new(slots);
        config.datagram.stream_receive_bytes = Some(flow_bytes);
        config.datagram.send_bytes = std::num::NonZeroUsize::new(session_bytes).unwrap();
        let mut p = Pair::attached(config, dgram_config());
        p.a.set_pipe_channel(P0, Some(ID), MAX, MAX);
        p.b.set_pipe_channel(P0, Some(ID), MAX, MAX);
        p.pump();

        let stream = p.a.open(Dir::Bidi).unwrap();
        p.a.write(stream, b"open").unwrap();
        p.pump();
        p.a.try_send_stream_datagram(
            stream,
            0,
            Bytes::from_static(b"four"),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();

        let mut out = Vec::new();
        assert!(p.a.poll_channel(P0, &mut out, p.now));
        assert_eq!(out.len(), 1);
        assert_eq!(p.a.datagram_queue_full(), other_flow, "the session's bound");
        let send = |p: &mut Pair| {
            if other_flow {
                p.a.try_send_datagram(
                    Bytes::from_static(b"x"),
                    zmux::DatagramSendOptions::default(),
                    true,
                    p.now,
                )
            } else {
                p.a.try_send_stream_datagram(
                    stream,
                    1,
                    Bytes::from_static(b"x"),
                    zmux::DatagramSendOptions::default(),
                    true,
                    p.now,
                )
            }
        };
        // Protected native submissions count at both scopes. Only
        // PacketStream originals may exceed a fully protected budget.
        assert!(matches!(
            send(&mut p),
            Err(DatagramError::Dropped(DatagramDrop::QueueOverflow))
        ));
        let receipt = out.pop().unwrap().outcome;
        p.a.channel_done(P0, receipt, NativeDatagramResult::Rejected, p.now);
        send(&mut p).unwrap();
    }
}

#[test]
fn g4_native_delay_suspends_when_the_channel_has_no_room() {
    let mut p = pair(Some(MAX), Some(MAX));
    p.a.set_pipe_shaper(P0, Some(Box::new(FlowDelay)));
    p.a.try_send_datagram(
        Bytes::from_static(b"wait for room"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    let mut out = Vec::new();
    p.a.poll_channel(P0, &mut out, p.now);
    assert!(out.is_empty());

    p.now += Duration::from_micros(500);
    p.a.handle_timeout(p.now);
    p.a.set_pipe_channel(P0, Some(ID), MAX, 0);
    p.now += Duration::from_millis(10);
    p.a.handle_timeout(p.now);
    p.a.poll_channel(P0, &mut out, p.now);
    assert!(out.is_empty());
    assert_eq!(p.a.shaping_stats().stall_spent, Duration::from_micros(500));

    p.a.set_pipe_channel(P0, Some(ID), MAX, MAX);
    p.a.poll_channel(P0, &mut out, p.now);
    assert!(out.is_empty());
    p.now += Duration::from_micros(1499);
    p.a.poll_channel(P0, &mut out, p.now);
    assert!(out.is_empty());
    p.now += Duration::from_micros(1);
    p.a.poll_channel(P0, &mut out, p.now);
    assert_eq!(out.len(), 1);
    let unit = out.pop().unwrap();
    p.a.channel_done(P0, unit.outcome, NativeDatagramResult::Accepted, p.now);
    assert_eq!(p.a.shaping_stats().stall_spent, Duration::from_millis(2));
}

/// An original that expires while it holds a native plan withdraws the
/// plan at once, recorded as `ApplicationExpired`, and frees the channel
/// for the next datagram.
#[test]
fn an_expired_original_withdraws_its_native_plan() {
    use zmux::__private::session::shaping::RuntimeReason;

    let mut p = pair(Some(MAX), Some(MAX));
    p.a.set_pipe_shaper(P0, Some(Box::new(FlowDelay)));
    let options = zmux::DatagramSendOptions {
        deadline: Some(zmux::DatagramDeadline::At(p.now + Duration::from_millis(1))),
        ..Default::default()
    };
    p.a.try_send_datagram(Bytes::from_static(b"late"), options, true, p.now)
        .unwrap();
    let mut out = Vec::new();
    p.a.poll_channel(P0, &mut out, p.now);
    assert!(out.is_empty());

    p.now += Duration::from_millis(1);
    p.a.handle_timeout(p.now);
    p.a.try_send_datagram(
        Bytes::from_static(b"next"),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    p.a.poll_channel(P0, &mut out, p.now);
    let expired = RuntimeReason::ApplicationExpired as usize;
    assert_eq!(p.a.shaping_stats().runtime_reasons[expired], 1);
    // The next datagram's own 2 ms plan, not the withdrawn one's end.
    p.now += Duration::from_micros(1999);
    p.a.poll_channel(P0, &mut out, p.now);
    assert!(out.is_empty());
    p.now += Duration::from_micros(1);
    p.a.poll_channel(P0, &mut out, p.now);
    assert_eq!(out.len(), 1);
}

/// A datagram larger than the send byte bound, beside an unsettled native
/// submission that leaves too little room, is refused at once as a queue
/// overflow; no queued original is dropped for it.
#[test]
fn an_oversized_datagram_beside_a_native_submission_evicts_nothing() {
    use zmux::__private::session::{DatagramDrop, DatagramError};

    let mut config = dgram_config();
    config.datagram.send_bytes =
        std::num::NonZeroUsize::new(100 + 2 * SessionCore::DATAGRAM_COSTS.0).unwrap();
    let mut p = Pair::attached(config, dgram_config());
    p.a.set_pipe_channel(P0, Some(ID), MAX, MAX);
    p.b.set_pipe_channel(P0, Some(ID), MAX, MAX);
    p.pump();
    p.a.try_send_datagram(
        Bytes::from(vec![1; 50]),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    let mut out = Vec::new();
    assert!(p.a.poll_channel(P0, &mut out, p.now));
    assert_eq!(out.len(), 1);
    p.a.try_send_datagram(
        Bytes::from(vec![2; 40]),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    assert_eq!(
        p.a.try_send_datagram(
            Bytes::from(vec![3; 120 + SessionCore::DATAGRAM_COSTS.0]),
            zmux::DatagramSendOptions::default(),
            true,
            p.now
        ),
        Err(DatagramError::Dropped(DatagramDrop::QueueOverflow))
    );
    assert_eq!(p.a.datagram_stats().drops.queue_overflow, 1);
    assert!(p.a.poll_channel(P0, &mut out, p.now));
    assert_eq!(out.len(), 2);
    assert!(out[1].bytes.ends_with(&[2; 40]));
}

struct OpeningUnits(Option<zmux::shaping::ChargeId>);

impl Shaper for OpeningUnits {
    fn capabilities(&self) -> Caps {
        Caps::DATAGRAM_PLAN
    }

    fn plan_datagram(&mut self, _: &DatagramView, plan: &mut DatagramPlan) {
        plan.unit.pad = 40;
        plan.unit.delay = Duration::from_micros(20);
        plan.unit.charge = self.0;
    }
}

/// A held native unit keeps its padding reserved in the pipe's account
/// `head`; a withdrawn selection returns it, and a release pays what the
/// balance covers while the window admits nothing.
#[test]
fn a_native_unit_reserves_and_returns_its_head_padding() {
    use zmux::shaping::{Balance, ShapedPipe};

    let mut p = pair(Some(MAX), Some(MAX));
    let budget = budgets::with_head(
        budgets::window(10, 0, 0, Duration::from_millis(1)),
        Balance::new(64, 64),
    );
    let head = budget.charge("head");
    p.a.set_shaper_budgeted(
        Some(std::sync::Arc::new(move |_: &ShapedPipe| {
            Some(Box::new(OpeningUnits(head)) as Box<dyn Shaper>)
        })),
        budget,
    )
    .unwrap();
    let opening = |p: &Pair| {
        let pipe = p.a.pipe_shaping_stats(P0).unwrap();
        let head = budgets::reading_of(&pipe.accounts, "head");
        (head.left, head.reserved_bytes, head.consumed_bytes)
    };
    assert_eq!(opening(&p), (Some(64), 0, 0));

    let mut out = Vec::new();
    let hold = |p: &mut Pair, out: &mut Vec<_>| {
        p.a.try_send_datagram(
            Bytes::from_static(b"unit"),
            zmux::DatagramSendOptions::default(),
            true,
            p.now,
        )
        .unwrap();
        assert!(p.a.poll_channel(P0, out, p.now));
        assert!(out.is_empty());
    };
    hold(&mut p, &mut out);
    assert_eq!(opening(&p), (Some(24), 40, 0));
    // The channel goes away: the selection is withdrawn.
    p.a.set_pipe_channel(P0, None, 0, 0);
    assert_eq!(opening(&p), (Some(64), 0, 0));
    p.a.set_pipe_channel(P0, Some(ID), MAX, MAX);
    p.pump();

    for (left, clipped) in [(24, 0), (0, 16)] {
        hold(&mut p, &mut out);
        p.now += Duration::from_micros(20);
        p.a.handle_timeout(p.now);
        assert!(p.a.poll_channel(P0, &mut out, p.now));
        let d = out.pop().expect("released");
        p.a.channel_done(P0, d.outcome, NativeDatagramResult::Accepted, p.now);
        assert_eq!(opening(&p), (Some(left), 0, 64 - left));
        let st = p.a.shaping_stats();
        assert_eq!(st.clipped_bytes, clipped, "{st:?}");
        assert_eq!(
            budgets::reading(&st, "ongoing").window_bytes,
            Some(0),
            "{st:?}"
        );
    }
}

#[test]
fn a_pause_of_a_channel_without_a_hard_limit_keeps_its_datagrams() {
    let mut p = pair(Some(MAX), Some(MAX));
    p.a.set_pipe_channel(P0, Some(ID), None, 900);
    let initial = p.a.datagram_path();
    assert!(initial.native_payload.unwrap() > 1350);
    assert!(initial.native_room.unwrap() < 900);
    p.a.set_pipe_channel(P0, Some(ID), None, 0);
    let empty = p.a.datagram_path();
    assert_eq!(empty.native_room, None);
    assert_eq!(empty.native_payload, initial.native_payload);
    assert_eq!(empty.max_payload, initial.max_payload);
    p.a.try_send_datagram(
        Bytes::from(vec![7; 1250]),
        zmux::DatagramSendOptions::default(),
        true,
        p.now,
    )
    .unwrap();
    assert!(!p.a.wants_write(P0));
    assert_eq!(move_channel(&mut p.a, &mut p.b, p.now), 0);
    p.a.set_pipe_channel(P0, Some(ID), None, 1350);
    assert_eq!(move_channel(&mut p.a, &mut p.b, p.now), 1);
}
