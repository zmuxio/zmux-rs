//! A pipe's protocol RTT evidence lasts 30 s from its sample. Its base is
//! what the limiter verified while that holds, then the least round trip for
//! 90 s from its sample; at its expiry it is absent.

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
fn rtt_evidence_lasts_30_s_and_the_base_90_s() {
    let mut b = config();
    b.test_hooks().locator = b"server".to_vec();
    let mut n = Net::new(config(), b, ());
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
    let info = n.ends[A].pipe_stats(pipe).unwrap();
    assert!(n.ends[A].is_multipath(), "{info:?}");
    let (smoothed, base) = (info.rtt.smoothed, info.rtt.base);
    let rtt_at = smoothed.at().unwrap();
    let rtt_valid = smoothed.valid_until().unwrap() - rtt_at;
    assert_eq!(rtt_valid, Duration::from_secs(30));
    // Time passes on A alone: nothing moves, so no new sample arrives.
    let at = |end: std::time::Instant, n: &mut Net| n.ends[A].handle_timeout(end);
    at(base.valid_until().unwrap(), &mut n);
    let least = n.ends[A].pipe_stats(pipe).unwrap().rtt.base;
    assert_eq!(least.get(), base.get(), "the least round trip stands in");
    let min_at = least.at().unwrap();
    let min_valid = least.valid_until().unwrap() - min_at;
    assert_eq!(min_valid, Duration::from_secs(90));
    let one = Duration::from_nanos(1);
    at((rtt_at + rtt_valid).checked_sub(one).unwrap(), &mut n);
    let rtt = |n: &Net| n.ends[A].pipe_stats(pipe).unwrap().rtt;
    assert!(rtt(&n).smoothed.get().is_some());
    at(rtt_at + rtt_valid, &mut n);
    let expired = rtt(&n);
    assert_eq!(expired.smoothed.get(), None, "{expired:?}");
    assert_eq!(expired.smoothed.at(), Some(rtt_at), "what it was remains");
    assert_eq!(expired.base.at(), Some(min_at));
    at((min_at + min_valid).checked_sub(one).unwrap(), &mut n);
    assert!(rtt(&n).base.get().is_some());
    at(min_at + min_valid, &mut n);
    let expired = rtt(&n);
    assert_eq!(expired.base.get(), None, "{expired:?}");
}
