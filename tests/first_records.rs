//! What each side writes on pipe 0 before it processed the peer's
//! parameters, every carrier write recorded and decoded: only its first
//! record, which starts with `QX_TRANSPORT_PARAMETERS`, and no active
//! record after it.

#[path = "common/core_pair.rs"]
mod core_pair;

use core_pair::{CorePair, P0};
use zmux::proto::frame::{Dir, Frame, Gates};
use zmux::proto::record::{Event, RecordReader};
use zmux::proto::session::Config;

/// The frame names of each record of `bytes`.
fn records(bytes: &[u8]) -> Vec<Vec<&'static str>> {
    let mut r = RecordReader::new(65_535);
    let mut input = bytes;
    let mut out = vec![Vec::new()];
    while let Ok(Some(e)) = r.read(&mut input, &Gates::ALL) {
        match e {
            Event::Frame(f) => out.last_mut().unwrap().push(match f {
                Frame::TransportParameters(_) => "TP",
                Frame::QxPing(_) => "QX_PING",
                Frame::Stream(_) => "STREAM",
                Frame::Padding(_) => "PADDING",
                _ => "OTHER",
            }),
            Event::RecordEnd { .. } => out.push(Vec::new()),
        }
    }
    out.pop();
    out
}

/// Every batch side A (`a_side`) or B writes now, delivered, with whether
/// the writer had processed the peer's parameters when it wrote it.
fn writes(p: &mut CorePair, a_side: bool) -> Vec<(bool, Vec<u8>)> {
    let mut out = Vec::new();
    loop {
        let (from, to) = if a_side {
            (&mut p.a, &mut p.b)
        } else {
            (&mut p.b, &mut p.a)
        };
        if !from.wants_write(P0) {
            break;
        }
        let established = from.is_established();
        from.poll_transmit(P0, p.now, &mut p.out);
        if p.out.is_empty() {
            break;
        }
        let mut wire = Vec::new();
        p.out.copy_to_vec(&mut wire);
        let len = wire.len() as u64;
        from.transmit_progress(P0.into(), &mut p.out, len, true, p.now);
        from.pipe_written(P0, len, p.now);
        to.receive_in_place(P0, &wire, p.now);
        out.push((established, wire));
    }
    out
}

/// Before the peer's parameters only the first record goes, and it opens
/// with the parameters.
fn check_before(ws: &[(bool, Vec<u8>)]) {
    let before: Vec<Vec<&str>> = ws
        .iter()
        .filter(|(established, _)| !*established)
        .flat_map(|(_, w)| records(w))
        .collect();
    assert!(
        before.len() <= 1,
        "records before the peer's parameters: {before:?}"
    );
    if let Some(first) = before.first() {
        assert_eq!(first[0], "TP", "{before:?}");
    }
}

#[test]
fn no_active_record_goes_before_the_peer_parameters_are_processed() {
    for multipath in [false, true] {
        let cfg = || {
            if multipath {
                let mut c = Config::multipath(zmux::PipeAuth::psk([7; 32]));
                c.session_policy.limits.steady_attachments = 4;
                c
            } else {
                Config::default()
            }
        };
        let mut p = CorePair::attached(cfg(), cfg());
        // The client has a stream to open at once.
        let k = p.a.open(Dir::Bidi).unwrap();
        p.a.write(k, b"request").unwrap();
        // The client writes first; the server answers having read it.
        let a = writes(&mut p, true);
        check_before(&a);
        let b = writes(&mut p, false);
        check_before(&b);
        assert!(
            b.iter().all(|(established, _)| *established),
            "server wrote before reading"
        );
        let a = writes(&mut p, true);
        assert!(a.iter().all(|(established, _)| *established));
        p.pump();
        assert!(p.a.is_established() && p.b.is_established());
    }
}
