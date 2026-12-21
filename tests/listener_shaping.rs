//! A shaped session's early parameters: the listener presents them while it
//! reads the carrier's first record, before the peer sent a byte, as the
//! first record its shaping plan made (padded as planned).

use std::sync::{Arc, Mutex};
use std::time::Duration;

#[path = "common/budgets.rs"]
mod budgets;
#[path = "common/clock.rs"]
#[allow(dead_code, reason = "the clock stands still here: never advanced")]
mod clock;

use clock::ManualClock;
use zmux::{ClockDomain, MonotonicClock};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zmux::shaping::{Factory, RecordPlan, RecordView, RuntimeReason, ShapedPipe, Shaper};
use zmux::{Config, Listener, ListenerConfig, PipeIo, Session};

const LIMIT: Duration = Duration::from_secs(10);
const PADDED: usize = 600;
/// A padding budget the first record's padding to `pad_to` exceeds.
const CUT: usize = 300;

/// Pads the first record of a pipe to [`PADDED`] bytes; records the
/// sequence numbers it planned.
struct FirstPadded(Arc<Mutex<Vec<u64>>>, Vec<u64>);

impl Shaper for FirstPadded {
    fn capabilities(&self) -> zmux::shaping::Caps {
        zmux::shaping::Caps::PLAN
    }
    fn sample_record(&mut self, v: &RecordView) -> RecordPlan {
        let mut plan = RecordPlan::default();
        self.1.push(v.seq);

        if v.seq == 0 {
            plan.pad_to = PADDED;
        }
        plan
    }
    fn finish_records(&mut self, accepted: usize) {
        self.0
            .lock()
            .unwrap()
            .extend(self.1.drain(..).take(accepted));
    }
}

/// The first record's wire length and the server session's count of
/// padding the overhead budget cut, with a budget of `floor` bytes on a
/// session clock that stands still.
async fn first_record(floor: u64) -> (usize, usize, u64) {
    let planned = Arc::new(Mutex::new(Vec::new()));
    let seen = planned.clone();
    let factory: Arc<dyn Factory> = Arc::new(move |_: &ShapedPipe| {
        Some(Box::new(FirstPadded(seen.clone(), Vec::new())) as Box<dyn Shaper>)
    });
    let (_clock, domain) = ManualClock::domain(Duration::from_secs(120));
    let mut config = Config::default();
    config.runtime.clock_domain = domain;
    config.shaping.shaper = Some(factory);
    // The budget's deployment limits, which the local ones allow.
    let mut limits = zmux::shaping::Limits::default();
    budgets::local_window(&mut limits, 10, 50_000, floor);
    config.shaping.limits = Some(Box::new(limits));
    config.shaping.budget = Some(zmux::shaping::ShapingBudget::new(move || {
        budgets::window(10, 50_000, floor, Duration::from_micros(2000))
    }));
    let listener = Listener::new(config, ListenerConfig::default()).unwrap();
    let (mut ours, theirs) = tokio::io::duplex(1 << 16);
    let serving = listener.clone();
    let handled = tokio::spawn(async move {
        serving
            .handle_pipe(PipeIo::new(theirs), zmux::PipeHint::default())
            .await
    });
    // Nothing written yet: the parameters come first, as the plan's first
    // record. A byte-stream record: a two-byte varint length, then its frames.
    let mut head = [0; 2];
    ours.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0] >> 6, 1, "a two-byte length");
    let len = (usize::from(head[0] & 0x3f) << 8) | usize::from(head[1]);
    let mut body = vec![0; len];
    ours.read_exact(&mut body).await.unwrap();
    // QX_TRANSPORT_PARAMETERS (0x3f5153300d0a0d0a) opens it.
    assert_eq!(
        &body[..8],
        &[0xff, 0x51, 0x53, 0x30, 0x0d, 0x0a, 0x0d, 0x0a]
    );
    assert_eq!(planned.lock().unwrap().first(), Some(&0));
    let mut first = head.to_vec();
    first.extend_from_slice(&body);
    // The rest of a client's handshake: the session starts on them.
    let (near, mut far) = tokio::io::duplex(1 << 16);
    let connecting = tokio::spawn(Session::start(
        PipeIo::new(near),
        zmux::Role::Client,
        Config::default(),
    ));
    let mut hello = vec![0; 4096];
    let n = far.read(&mut hello).await.unwrap();
    ours.write_all(&hello[..n]).await.unwrap();
    far.write_all(&first).await.unwrap();
    let (mut client_side, mut server_side) = (far, ours);
    let relay = tokio::spawn(async move {
        let _ = tokio::io::copy_bidirectional(&mut client_side, &mut server_side).await;
    });
    let client = connecting.await.unwrap().unwrap();
    let server = listener.accept().await.unwrap();
    handled.await.unwrap().unwrap();
    let stats = server.shaping().stats();
    let cut = stats.runtime_reasons[RuntimeReason::OverheadLimit as usize];
    // The padding the plan added, as the overhead ledger consumed it once
    // the carrier took the record.
    let padding = stats
        .account("ongoing")
        .and_then(|w| w.window_bytes)
        .map_or(0, |w| usize::try_from(w).unwrap());
    drop(server);
    drop(client);
    relay.abort();
    (2 + len, padding, cut)
}

/// `pad_to` is the record's whole wire length: with padding the built-in
/// budget covers, the first record is exactly `pad_to` long.
#[tokio::test]
async fn the_first_record_fills_its_planned_wire_length() {
    let (wire, _, cut) = tokio::time::timeout(LIMIT, first_record(100_000))
        .await
        .expect("in time");
    assert_eq!((wire, cut), (PADDED, 0));
}

/// Local limits below the padding cut it, as the overhead limit, to what
/// they allow: exactly that, on a clock that stands still.
#[tokio::test]
async fn the_shaping_limits_cut_the_first_record() {
    let (wire, padding, cut) = tokio::time::timeout(LIMIT, first_record(CUT as u64))
        .await
        .expect("in time");
    // All that is allowed, and no more: short of `pad_to`, the overhead limit.
    assert_eq!((padding, cut), (CUT, 1));
    assert!(wire < PADDED);
}
