//! Datagram copies, deduplication and arrival evidence at high packet rates,
//! on several pipes.

use std::num::NonZeroU8;
use std::time::Duration;

use bytes::Bytes;
use zmux::__private::frame::Dir;
use zmux::__private::session::{Config, PipeId};
use zmux::{DatagramCopyPolicy, DatagramSendOptions, EpochPolicy, PipeAuth, PipeOptions};

#[path = "common/mp_net.rs"]
mod mp_net;

use mp_net::{A, B};

/// The bytes that A wrote on a link.
#[derive(Default)]
struct Sent(u64);

impl mp_net::Observe for Sent {
    fn a_batch(&mut self, bytes: &[u8]) {
        self.0 += bytes.len() as u64;
    }
}

type Net = mp_net::MpNet<Sent, ()>;

fn config() -> Config {
    let mut config = Config::multipath(PipeAuth {
        psk: Some(zmux::JoinSecret::new([7; 32])),
        end_to_end: true,
        ..Default::default()
    });
    config.enable_datagrams = true;
    config.multipath.steady_attachments = 4;
    config.scheduling.probation = None;
    config.security.epoch_policy = EpochPolicy::MANUAL;
    config
}

fn delay(net: &mut Net, pipe: u64, ms: u64) {
    for flow in &mut net.links.get_mut(&pipe).unwrap().flows {
        flow.delay = Duration::from_millis(ms);
    }
}

/// Lets handshakes finish and the ends learn the delays.
fn settle(net: &mut Net) {
    for _ in 0..3000 {
        net.step(usize::MAX);
        net.advance(1);
    }
}

/// A session of one pipe for each one-way delay in milliseconds.
fn net(a: Config, b: Config, delays: &[u64]) -> (Net, Vec<u64>) {
    let mut net = Net::new(a, b, ());
    for (end, locator) in [(A, b"a"), (B, b"b")] {
        net.ends[end].set_locator(locator).unwrap();
    }
    net.strict_joins = true;
    let mut pipes = vec![0];
    delay(&mut net, 0, delays[0]);
    settle(&mut net);
    for ms in &delays[1..] {
        let pipe = net.add_pipe(&PipeOptions::new()).unwrap();
        delay(&mut net, pipe, *ms);
        pipes.push(pipe);
    }
    settle(&mut net);
    assert!(net.links.values().all(mp_net::Link::attached));
    (net, pipes)
}

fn duplicate(copies: u8) -> DatagramSendOptions {
    DatagramSendOptions {
        copies: Some(DatagramCopyPolicy::Duplicate(
            NonZeroU8::new(copies).unwrap(),
        )),
        ..Default::default()
    }
}

/// Sends `count` small datagrams at 100,000 per second and returns what
/// arrived, until `tail` milliseconds after the last one.
fn run(net: &mut Net, count: u32, options: DatagramSendOptions, tail: u64) -> Vec<u32> {
    let mut got = Vec::new();
    for ms in 0..u64::from(count / 100) + tail {
        let first = u32::try_from(ms).unwrap() * 100;
        for i in first..(first + 100).min(count) {
            let data = Bytes::copy_from_slice(&i.to_be_bytes());
            net.ends[A]
                .try_send_datagram(data, options, true, net.now)
                .unwrap();
        }
        net.step(usize::MAX);
        net.step(usize::MAX);
        while let Some(data) = net.ends[B].recv_datagram(net.now).unwrap() {
            got.push(u32::from_be_bytes(data[..].try_into().unwrap()));
        }
        net.advance(1);
    }
    got
}

/// The window is as wide as the traffic between the first and the last copy.
#[test]
fn late_copies_of_fast_traffic_are_duplicates() {
    const COUNT: u32 = 30_000;
    let (mut net, _) = net(config(), config(), &[1, 51]);
    let mut got = run(&mut net, COUNT, duplicate(2), 100);
    got.sort_unstable();
    assert_eq!(got, (0..COUNT).collect::<Vec<_>>());
    assert_eq!(
        net.ends[A].datagram_stats().record.replicas,
        u64::from(COUNT)
    );
    let stats = net.ends[B].datagram_stats();
    assert_eq!(stats.duplicates_dropped, u64::from(COUNT));
    assert_eq!(stats.stale_dropped, 0);
}

/// Copies the application asked for go out on every pipe, up to the
/// configured limit, and take nothing from the budget for other copies.
#[test]
fn requested_copies_use_every_pipe() {
    for (limit, want) in [(None, 2), (NonZeroU8::new(2), 1)] {
        let mut sender = config();
        sender.datagram.copy_limit = limit;
        let (mut net, _) = net(sender, config(), &[1, 1, 1]);
        let got = run(&mut net, 20_000, duplicate(3), 10);
        assert_eq!(got.len(), 20_000);
        let stats = net.ends[A].datagram_stats();
        assert_eq!(stats.record.replicas, 20_000 * want);
        assert_eq!(stats.replica_degradation.budget, 0);
        assert_eq!(stats.drops, zmux::DatagramDrops::default());
    }
}

/// A pipe that takes no more writes costs its copies, not the originals.
#[test]
fn a_slow_pipe_only_loses_its_copies() {
    let (mut net, pipes) = net(config(), config(), &[1, 1, 1]);
    let slow = net.links.get_mut(&pipes[2]).unwrap();
    slow.cap = 1; // one batch at a time
    // The next write has to wait until after the run.
    slow.flows[A].delay = Duration::from_millis(300);
    let got = run(&mut net, 20_000, duplicate(3), 10);
    assert_eq!(got.len(), 20_000);
    let stats = net.ends[A].datagram_stats();
    assert_eq!(stats.record.originals, 20_000);
    let degraded = stats.replica_degradation;
    assert!(stats.record.replicas >= 20_000, "{stats:?}");
    let lost = degraded.budget + degraded.deadline + degraded.no_eligible_pipe;
    assert!(lost > 0, "{stats:?}");
    assert_eq!(stats.drops, zmux::DatagramDrops::default());
}

/// The history of dispatches covers a round trip of any length at any rate.
#[test]
fn every_report_of_fast_traffic_finds_its_dispatch() {
    let (mut net, pipes) = net(config(), config(), &[125]);
    // The peer reports at most twice a second.
    let got = run(&mut net, 60_000, DatagramSendOptions::default(), 1500);
    assert_eq!(got.len(), 60_000);
    let feedback = net.ends[A]
        .pipe_diagnostics(PipeId::new(pipes[0]))
        .unwrap()
        .datagrams_in_records
        .unwrap();
    assert!(!feedback.incomplete);
    assert_eq!(feedback.tracking, 60_000);
    assert_eq!(feedback.arrived + feedback.expired, 60_000, "{feedback:?}");
    let rtt = feedback.round_trip.get().unwrap();
    assert!((250..260).contains(&rtt.as_millis()), "{rtt:?}");
}

/// Originals and copies that arrive faster than both pipes send them leave
/// every other turn to a stream of the same urgency.
#[test]
fn copies_share_the_pipes_with_a_stream() {
    const TURNS: usize = 200;
    let (mut net, pipes) = net(config(), config(), &[0, 0]);
    let stream = net.ends[A].open(Dir::Bidi).unwrap();
    let mut peer = None;
    let mut buffer = vec![0; 1 << 20];
    let data = Bytes::from(vec![1; 1000]);
    for link in net.links.values_mut() {
        link.cap = 1; // one batch at a time
        link.x.0 = 0;
    }
    for _ in 0..TURNS {
        while net.ends[A].write(stream, &buffer).unwrap() != 0 {}
        for _ in 0..200 {
            net.ends[A]
                .try_send_datagram(data.clone(), duplicate(2), true, net.now)
                .unwrap();
        }
        net.step(usize::MAX);
        peer = peer.or_else(|| net.ends[B].accept(Dir::Bidi).unwrap());
        while net.ends[B]
            .read(peer.expect("opened"), &mut buffer)
            .unwrap()
            .is_some_and(|(n, _)| n != 0)
        {}
        while net.ends[B].recv_datagram(net.now).unwrap().is_some() {}
        net.advance(1);
    }
    let record = net.ends[A].datagram_stats().record;
    assert!(record.replicas > 0);
    let datagrams = record.original_bytes + record.replica_bytes;
    let sent: u64 = pipes.iter().map(|pipe| net.links[pipe].x.0).sum();
    let streams = sent - datagrams;
    assert!(
        streams > datagrams / 2 && datagrams > streams / 50,
        "{streams} stream bytes beside {datagrams}"
    );
}
