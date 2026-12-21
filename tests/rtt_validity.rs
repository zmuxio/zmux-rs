//! A pipe's protocol RTT evidence lasts 30 s from its sample, the
//! same-source minimum 300 s; at its expiry it is absent.

use std::time::Duration;

#[path = "common/mp_net.rs"]
mod mp_net;

use mp_net::{A, B, MpNet};
use zmux::__private::frame::Dir;
use zmux::__private::session::{Config, PipeAuth, PipeId};

type Net = MpNet<(), ()>;

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"0123456789abcdef0123456789abcdef")),
        end_to_end: true,
        ..Default::default()
    };
    c.timeouts.max_idle_timeout = None;
    c
}

#[test]
fn rtt_evidence_lasts_30_s_and_the_minimum_300_s() {
    assert_rtt_evidence_expiry(config(), 30, 300);
}

#[test]
fn rtt_evidence_uses_configured_validity() {
    let mut c = config();
    c.scheduling.rtt_evidence_validity = Some(Duration::from_secs(2));
    c.scheduling.min_rtt_evidence_validity = Some(Duration::from_secs(4));
    assert_rtt_evidence_expiry(c, 2, 4);
}

fn assert_rtt_evidence_expiry(c: Config, current: u64, minimum: u64) {
    let mut b = config();
    b.test_hooks().locator = b"server".to_vec();
    let mut n = Net::new(c, b, ());
    let k = n.ends[A].open(Dir::Bidi).unwrap();
    n.ends[A].write(k, &vec![7; 20_000]).unwrap();
    for _ in 0..50 {
        n.step(usize::MAX);
        n.advance(1);
        while let Ok(Some(s)) = n.ends[B].accept(Dir::Bidi) {
            let _ = s;
        }
    }
    let pipe = PipeId::new(0);
    let info = n.ends[A].pipe_info(pipe).unwrap();
    assert!(n.ends[A].is_multipath(), "{info:?}");
    let (rtt_at, _, rtt_valid) = info.protocol_rtt.expect("an RTT sample");
    let (min_at, _, min_valid) = info.protocol_min_rtt.expect("a minimum RTT sample");
    assert_eq!(rtt_valid, Duration::from_secs(current));
    assert_eq!(min_valid, Duration::from_secs(minimum));
    // Time passes on A alone: nothing moves, so no new sample arrives.
    let at = |end: std::time::Instant, n: &mut Net| n.ends[A].handle_timeout(end);
    let one = Duration::from_nanos(1);
    at((rtt_at + rtt_valid).checked_sub(one).unwrap(), &mut n);
    let info = n.ends[A].pipe_info(pipe).unwrap();
    assert_eq!(info.protocol_rtt.map(|r| r.0), Some(rtt_at));
    at(rtt_at + rtt_valid, &mut n);
    let info = n.ends[A].pipe_info(pipe).unwrap();
    assert!(info.protocol_rtt.is_none(), "{:?}", info.protocol_rtt);
    assert_eq!(info.protocol_min_rtt.map(|r| r.0), Some(min_at));
    at((min_at + min_valid).checked_sub(one).unwrap(), &mut n);
    let info = n.ends[A].pipe_info(pipe).unwrap();
    assert_eq!(info.protocol_min_rtt.map(|r| r.0), Some(min_at));
    at(min_at + min_valid, &mut n);
    let info = n.ends[A].pipe_info(pipe).unwrap();
    assert!(
        info.protocol_min_rtt.is_none(),
        "{:?}",
        info.protocol_min_rtt
    );
}
