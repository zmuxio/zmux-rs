//! Datagrams whose size some of the paths do not take.

use super::*;
use crate::proto::session::pipes::splitmix;
use crate::proto::session::{
    DatagramCarrier, DatagramDrops, DatagramError, DatagramSendOptions, NativeDatagram,
    NativeDatagramResult, State,
};
use bytes::Bytes;

const NATIVE: PipeId = PipeId(2);

/// A session of a pipe with records only, and of a pipe whose channel has a
/// hard limit of 1415 bytes and takes 1243 now.
fn size_paths() -> (SessionCore, SessionCore) {
    let mut cfg = config(Scheduler::SpreadEta);
    cfg.enable_datagrams = true;
    let ((mut a, _), b) = setup_configured_paths(cfg, Some(FAST), 0, false);
    a.stop_pipe_channel(PipeId(0));
    assert!(set_room(&mut a, NATIVE, 1243).is_empty());
    while a.poll_event().is_some() {}
    (a, b)
}

fn set_room(a: &mut SessionCore, pipe: PipeId, room: usize) -> Vec<NativeDatagram> {
    a.set_pipe_channel(pipe, Some(pipe.0), 1415, room);
    let mut out = Vec::new();
    a.poll_channel(pipe, &mut out, a.now);
    out
}

fn send(a: &mut SessionCore, len: usize, carrier: DatagramCarrier) -> Result<(), DatagramError> {
    let options = DatagramSendOptions {
        carrier: Some(carrier),
        ..Default::default()
    };
    a.try_send_datagram(Bytes::from(vec![0; len]), options, true, a.now)
}

/// How many datagrams the record writers of the pipes send.
fn written(a: &mut SessionCore, b: &mut SessionCore) -> u64 {
    let before = a.dgram().stats.record.originals;
    let now = a.now;
    pump(a, b, &[0, 2], now);
    a.dgram().stats.record.originals - before
}

/// Queued datagrams and those at the carrier.
fn queued(a: &SessionCore) -> u64 {
    a.dgram().firm_charge().items as u64
}

fn too_large(result: Result<(), DatagramError>) -> usize {
    match result {
        Err(DatagramError::TooLarge { max }) => max,
        other => panic!("{other:?}"),
    }
}

use DatagramCarrier::{PreferNative, RequireNative};

#[test]
fn a_datagram_above_the_room_goes_in_a_record() {
    let (mut a, mut b) = size_paths();
    send(&mut a, 1280, PreferNative).unwrap();
    assert!(set_room(&mut a, NATIVE, 1243).is_empty());
    assert_eq!((written(&mut a, &mut b), queued(&a)), (1, 0));

    let max = too_large(send(&mut a, 1280, RequireNative));
    assert!(max < 1243, "{max}");
    send(&mut a, max, RequireNative).unwrap();
    assert_eq!(set_room(&mut a, NATIVE, 1243).len(), 1);
}

/// The reported size holds at every width of the sequence. A datagram that
/// fits with the sequence it gets is sent.
#[test]
fn a_datagram_that_fits_with_its_own_sequence_is_sent() {
    let (mut a, _) = size_paths();
    let max = too_large(send(&mut a, 1280, RequireNative));
    assert_eq!(a.dgram().next_sequence, 0);
    let fits = max + 7;
    assert_eq!(too_large(send(&mut a, fits + 1, RequireNative)), max);
    send(&mut a, fits, RequireNative).unwrap();
    let out = set_room(&mut a, NATIVE, 1243);
    assert_eq!(sizes(&out), [fits]);
}

/// The larger channel of two takes what the smaller one does not.
#[test]
fn a_datagram_selects_its_channel_by_size() {
    let (mut a, mut b) = size_paths();
    let (small, large) = (PipeId(0), NATIVE);
    set_room(&mut a, small, 1000);
    set_room(&mut a, large, 1300);
    send(&mut a, 1200, PreferNative).unwrap();
    assert!(set_room(&mut a, small, 1000).is_empty());
    assert_eq!(written(&mut a, &mut b), 0);
    assert_eq!(set_room(&mut a, large, 1300).len(), 1);
    let max = too_large(send(&mut a, 1350, RequireNative));
    assert!((1201..1300).contains(&max), "{max}");
}

/// Queued datagrams follow a smaller channel and the loss of its pipe: into
/// records if they may, otherwise out of the queue under a reason.
#[test]
fn queued_datagrams_outgrow_their_path() {
    for lost in [false, true] {
        let (mut a, mut b) = size_paths();
        set_room(&mut a, NATIVE, 0);
        for carrier in [RequireNative, PreferNative, RequireNative, PreferNative] {
            send(&mut a, 1200, carrier).unwrap();
        }
        assert_eq!((written(&mut a, &mut b), queued(&a)), (0, 4));
        if lost {
            a.write_failed(NATIVE, std::io::ErrorKind::ConnectionReset, a.now);
        } else {
            assert!(set_room(&mut a, NATIVE, 900).is_empty());
        }
        assert_eq!((written(&mut a, &mut b), queued(&a)), (2, 0));
        let drops = a.dgram().stats.drops;
        let counted = if lost {
            drops.no_native_path
        } else {
            drops.too_large
        };
        assert_eq!((counted, drops.total()), (2, 2), "{drops:?}");
    }
}

/// The room can stay below the last one in use after a pause of the channel.
#[test]
fn the_room_of_a_channel_returns_smaller() {
    let (mut a, mut b) = size_paths();
    send(&mut a, 1200, PreferNative).unwrap();
    assert!(set_room(&mut a, NATIVE, 0).is_empty());
    assert_eq!(written(&mut a, &mut b), 0);
    assert!(set_room(&mut a, NATIVE, 900).is_empty());
    assert_eq!(written(&mut a, &mut b), 1);
}

/// Every datagram given to the session is queued, sent or dropped under a
/// reason, whatever becomes of its paths.
#[test]
fn every_datagram_is_accounted_for() {
    let mut all = DatagramDrops::default();
    for seed in 0..60 {
        let mut random = seed;
        let mut below = move |n: u64| splitmix(&mut random) % n;
        let (mut a, mut b) = size_paths();
        let datagram = &mut std::sync::Arc::make_mut(&mut a.config).datagram;
        datagram.send_queue = std::num::NonZeroUsize::new(8);
        datagram.queue_delay = (below(2) == 0).then_some(MS);
        let mut given = 0;
        let mut flying: Vec<(PipeId, NativeDatagram)> = Vec::new();
        let check = |a: &SessionCore, given: u64, op: &str| {
            let (stats, drops) = (a.stats(), a.dgram().stats.drops);
            assert_eq!(
                stats.datagrams.sent + drops.total() + queued(a),
                given,
                "seed {seed}, {op}: {drops:?}"
            );
        };
        let mut lost = false;
        for _ in 0..300 {
            let op = below(20);
            match op {
                0..9 => {
                    let options = DatagramSendOptions {
                        carrier: Some([PreferNative, RequireNative][usize::from(below(2) == 0)]),
                        deadline: (below(3) == 0).then(|| {
                            let ttl = Duration::from_micros(1 + below(3000));
                            crate::DatagramDeadline::After(ttl)
                        }),
                        ..Default::default()
                    };
                    let data = Bytes::from(vec![0; usize::try_from(below(2000)).unwrap()]);
                    match a.try_send_datagram(data, options, true, a.now) {
                        Ok(()) | Err(DatagramError::Dropped(_)) => given += 1,
                        Err(DatagramError::TooLarge { .. }) => {}
                        Err(e) => panic!("{e:?}"),
                    }
                }
                9..14 => {
                    for (pipe, datagram) in flying.drain(..) {
                        let result = match below(8) {
                            0 => NativeDatagramResult::Rejected,
                            1 => NativeDatagramResult::TooLarge,
                            _ => NativeDatagramResult::Accepted,
                        };
                        a.channel_done(pipe, datagram.outcome, result, a.now);
                    }
                    if !lost {
                        let room = [0, 500, 900, 1243, 1415][usize::try_from(below(5)).unwrap()];
                        let sent = set_room(&mut a, NATIVE, room);
                        flying.extend(sent.into_iter().map(|d| (NATIVE, d)));
                    }
                }
                14..17 => {
                    written(&mut a, &mut b);
                }
                17..19 => a.handle_timeout(a.now + Duration::from_micros(below(1000))),
                _ if below(20) == 0 && !lost => {
                    lost = true;
                    a.write_failed(NATIVE, std::io::ErrorKind::ConnectionReset, a.now);
                }
                _ => {}
            }
            check(&a, given, &op.to_string());
        }
        a.abort(crate::VarInt::from_u32(0), b"", a.now);
        check(&a, given, "close");
        for (pipe, datagram) in flying {
            a.channel_done(
                pipe,
                datagram.outcome,
                NativeDatagramResult::Accepted,
                a.now,
            );
        }
        check(&a, given, "carrier completion after close");
        assert!(a.state >= State::Closing);
        assert_eq!(queued(&a), 0);
        let drops = a.dgram().stats.drops;
        for (sum, n) in [
            (&mut all.too_large, drops.too_large),
            (&mut all.no_native_path, drops.no_native_path),
            (&mut all.carrier, drops.carrier),
            (&mut all.deadline, drops.deadline),
            (&mut all.flow_closed, drops.flow_closed),
            (&mut all.queue_overflow, drops.queue_overflow),
        ] {
            *sum += n;
        }
    }
    let reached = [
        all.too_large,
        all.no_native_path,
        all.carrier,
        all.deadline,
        all.flow_closed,
        all.queue_overflow,
    ];
    assert!(reached.iter().all(|&n| n > 0), "{all:?}");
}

/// Ends the channel sends as too large for a room that shrank meanwhile.
fn refuse(a: &mut SessionCore, out: Vec<NativeDatagram>) {
    for datagram in out {
        a.channel_done(
            NATIVE,
            datagram.outcome,
            NativeDatagramResult::TooLarge,
            a.now,
        );
    }
}

/// Makes the record writers of both pipes busy or idle.
fn set_busy(a: &mut SessionCore, busy: bool) {
    for id in [0, NATIVE.0] {
        a.out_mut(id).unwrap().set_writing(u64::from(busy));
    }
}

fn sizes(out: &[NativeDatagram]) -> Vec<usize> {
    // The Pipe Stream ID, the frame type, the Sequence and the Flow.
    out.iter().map(|d| d.bytes.len() - 4).collect()
}

/// The sizes of the queued datagrams in order.
fn queued_sizes(a: &mut SessionCore) -> Vec<usize> {
    let slot = crate::proto::session::datagram::SendSlot::head(0);
    std::iter::from_fn(|| a.dgram_mut().send.remove(slot))
        .map(|packet| packet.data.len())
        .collect()
}

/// A datagram that the channel refuses for its size leaves in a record, under
/// the Sequence it has and once. One that needs the channel is dropped, and
/// so is one whose time has passed.
#[test]
fn a_refused_datagram_uses_a_record() {
    let (mut a, mut b) = size_paths();
    send(&mut a, 20, PreferNative).unwrap();
    send(&mut a, 20, RequireNative).unwrap();
    let options = DatagramSendOptions {
        deadline: Some(crate::DatagramDeadline::After(200 * MS)),
        ..Default::default()
    };
    a.try_send_datagram(Bytes::from_static(b"late"), options, true, a.now)
        .unwrap();
    let out = set_room(&mut a, NATIVE, 1415);
    assert_eq!(out.len(), 3);
    let sequence = a.dgram().next_sequence;
    a.tick(a.now + 200 * MS);
    refuse(&mut a, out);
    let drops = a.dgram().stats.drops;
    assert_eq!((drops.too_large, drops.deadline, drops.total()), (1, 1, 2));
    assert_eq!(queued(&a), 1);
    assert!(set_room(&mut a, NATIVE, 1415).is_empty(), "offered again");
    let received = b.stats().datagrams.received;
    assert_eq!((written(&mut a, &mut b), queued(&a)), (1, 0));
    assert_eq!(a.dgram().next_sequence, sequence);
    assert_eq!(a.stats().datagrams.sent, 1);
    assert_eq!(b.stats().datagrams.received, received + 1);
}

/// Refused datagrams return ahead of those admitted after them.
#[test]
fn a_refused_datagram_keeps_its_place() {
    let (mut a, _b) = size_paths();
    for n in 1..=3 {
        send(&mut a, n, PreferNative).unwrap();
    }
    let out = set_room(&mut a, NATIVE, 1415);
    set_busy(&mut a, true);
    send(&mut a, 1300, PreferNative).unwrap();
    refuse(&mut a, out);
    assert_eq!(queued_sizes(&mut a), [1, 2, 3, 1300]);
}

/// While a large datagram waits for a busy writer, those the channel takes
/// leave. It keeps its place for the writer.
#[test]
fn datagrams_pass_a_head_that_waits() {
    let (mut a, mut b) = size_paths();
    set_busy(&mut a, true);
    for n in [1300, 1350, 100, 1390, 200] {
        send(&mut a, n, PreferNative).unwrap();
    }
    let out = set_room(&mut a, NATIVE, 1243);
    assert_eq!(sizes(&out), [100, 200]);
    set_busy(&mut a, false);
    assert_eq!(written(&mut a, &mut b), 3);
}

/// A writer that becomes busy wakes the channel for what may pass.
#[test]
fn a_busy_writer_lets_others_pass() {
    let (mut a, _b) = size_paths();
    let datagram = &mut std::sync::Arc::make_mut(&mut a.config).datagram;
    datagram.send_bytes = std::num::NonZeroUsize::MAX;
    // More than one batch takes.
    for i in 0..200 {
        let len = if i % 10 == 9 { 100 } else { 1300 };
        send(&mut a, len, PreferNative).unwrap();
    }
    assert!(set_room(&mut a, NATIVE, 1243).is_empty());
    a.out_mut(NATIVE.0).unwrap().set_writing(1);
    let generation = a.channel_generation();
    let mut out = TransmitBuf::default();
    a.poll_transmit(PipeId(0), a.now, &mut out);
    assert!(!a.out_ref(0).unwrap().write_idle() && queued(&a) > 0);
    assert_ne!(a.channel_generation(), generation);
    let out = set_room(&mut a, NATIVE, 1243);
    assert!(!out.is_empty());
    assert!(sizes(&out).iter().all(|&len| len == 100));
}

/// A search ends after a fixed number of entries.
#[test]
fn a_pass_reaches_a_bounded_number() {
    let (mut a, _b) = size_paths();
    set_busy(&mut a, true);
    for _ in 0..16 {
        send(&mut a, 1300, PreferNative).unwrap();
    }
    send(&mut a, 100, PreferNative).unwrap();
    assert!(set_room(&mut a, NATIVE, 1243).is_empty());
}

/// The room moves between two sizes, before and during the send. Every
/// datagram is delivered or dropped under a reason.
#[test]
fn datagrams_survive_a_moving_room() {
    for carrier in [PreferNative, RequireNative] {
        let (mut a, mut b) = size_paths();
        std::sync::Arc::make_mut(&mut a.config).datagram.queue_delay = None;
        let mut state = 7;
        let mut below = move |n: u64| splitmix(&mut state) % n;
        let mut given = 0;
        for i in 0..2000 {
            for _ in 0..below(4) {
                let len = usize::try_from(1150 + below(240)).unwrap();
                match send(&mut a, len, carrier) {
                    Ok(()) => given += 1,
                    Err(DatagramError::TooLarge { .. }) if carrier == RequireNative => {}
                    Err(e) => panic!("{e:?}"),
                }
            }
            let out = set_room(&mut a, NATIVE, [1200, 1415][i % 2]);
            let room = [1200, 1415][usize::from(below(2) == 0)];
            for datagram in out {
                let result = if datagram.bytes.len() > room {
                    NativeDatagramResult::TooLarge
                } else {
                    NativeDatagramResult::Accepted
                };
                a.channel_done(NATIVE, datagram.outcome, result, a.now);
            }
            if i % 3 == 0 {
                written(&mut a, &mut b);
                let now = a.now + 5 * MS;
                a.handle_timeout(now);
                b.handle_timeout(now);
            }
        }
        for _ in 0..50 {
            written(&mut a, &mut b);
            let now = a.now + 5 * MS;
            a.handle_timeout(now);
            b.handle_timeout(now);
        }
        for datagram in set_room(&mut a, NATIVE, 1415) {
            a.channel_done(
                NATIVE,
                datagram.outcome,
                NativeDatagramResult::Accepted,
                a.now,
            );
        }
        let (sent, drops) = (a.stats().datagrams.sent, a.dgram().stats.drops);
        assert_eq!(queued(&a), 0);
        assert_eq!(sent + drops.too_large, given, "{drops:?}");
        assert_eq!(carrier == PreferNative, drops.too_large == 0, "{drops:?}");
    }
}
