//! A carrier whose first bytes start a session and then stall: the
//! listener's handshake timeout ends it, and so does its close, whatever the
//! session configuration's own handshake timeout (none here).

#[path = "common/clock.rs"]
mod clock;

use std::time::Duration;

use clock::ManualClock;
use zmux::{ClockDomain, MonotonicClock};

use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use zmux::{Config, HandleError, Listener, ListenerConfig, PipeHint, PipeIo, Session};

const LIMIT: Duration = Duration::from_secs(10);

/// The first bytes a client sends: the start of its first record.
async fn first_bytes() -> Vec<u8> {
    let (a, mut b) = duplex(1 << 16);
    let client = tokio::spawn(Session::start(
        PipeIo::new(a),
        zmux::Role::Client,
        Config::default(),
    ));
    let mut buf = vec![0; 1 << 16];
    let n = tokio::time::timeout(LIMIT, b.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    client.abort();
    buf.truncate(n);
    // Half of it: the classifier accepts the record's start.
    buf.truncate((n / 2).max(4));
    buf
}

fn listener(handshake: Duration) -> Listener {
    let mut limits = ListenerConfig::default();
    limits.limits.handshake_timeout = Some(handshake);
    Listener::new(Config::default(), limits).expect("valid listener configuration")
}

#[tokio::test]
async fn a_valid_first_record_that_stalls_times_out() {
    tokio::time::timeout(LIMIT, async {
        let first = first_bytes().await;
        let wait = Duration::from_secs(90);
        let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
        let mut timers = clock.registrations();
        let deadline = domain.now() + wait;
        let mut config = Config::default();
        config.runtime.clock_domain = domain;
        let mut limits = ListenerConfig::default();
        limits.limits.handshake_timeout = Some(wait);
        let l = Listener::new(config, limits).unwrap();
        let (mut near, far) = duplex(1 << 16);
        near.write_all(&first).await.unwrap();
        let accepting = l.clone();
        let handled = tokio::spawn(async move {
            accepting
                .handle_pipe(PipeIo::new(far), PipeHint::default())
                .await
        });
        while timers.recv().await.unwrap() != deadline {}
        clock.advance(wait);
        assert_eq!(handled.await.unwrap(), Err(HandleError::TimedOut));
        assert_eq!(l.stats().timed_out, 1);
        l.close();
    })
    .await
    .expect("listener establishment timeout test watchdog");
}

#[tokio::test]
async fn the_listeners_close_ends_a_stalled_establishment() {
    let first = first_bytes().await;
    let l = listener(Duration::from_secs(3600));
    let (mut near, far) = duplex(1 << 16);
    near.write_all(&first).await.unwrap();
    let ll = l.clone();
    let handled =
        tokio::spawn(async move { ll.handle_pipe(PipeIo::new(far), PipeHint::default()).await });
    // The listener's own first record shows the establishment began.
    let mut answer = [0u8; 1];
    tokio::time::timeout(LIMIT, near.read(&mut answer))
        .await
        .unwrap()
        .unwrap();
    l.close();
    let r = tokio::time::timeout(LIMIT, handled).await.unwrap().unwrap();
    assert!(r.is_err(), "{r:?}");
    drop(near);
}

/// How long a refused carrier is stalled here, a Join and any other alike.
const STALL: Duration = Duration::from_secs(5);

/// A listener whose reject policy stalls, taking two seconds of `clock` to
/// say so.
fn slow_to_refuse(clock: &ManualClock, domain: ClockDomain) -> (Config, ListenerConfig) {
    let mut config = Config::default();
    config.runtime.clock_domain = domain;
    config.timeouts.join_timeout = STALL;
    let mut limits = ListenerConfig::default();
    limits.limits.handshake_timeout = Some(STALL);
    let clock = clock.clone();
    limits.on_reject = Some(zmux::OnReject::new(move |_| {
        clock.advance(Duration::from_secs(2));
        zmux::RejectAction::Stall
    }));
    (config, limits)
}

/// A Join by its first byte that is no Hello.
const BAD_HELLO: [u8; 3] = [2, 0x40, 0x01];

/// The stall of a refused carrier ends at a time fixed by the refusal,
/// however long the reject policy takes: for a Join as for a carrier the
/// transform refuses.
#[tokio::test]
async fn a_slow_reject_policy_does_not_extend_the_stall() {
    for join in [true, false] {
        tokio::time::timeout(LIMIT, async {
            let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
            let mut timers = clock.registrations();
            let end = domain.now() + STALL;
            let (config, mut limits) = slow_to_refuse(&clock, domain.clone());
            if !join {
                limits.inbound_transform = Some(zmux::InboundTransform::new(|pipe, _| async {
                    let error = zmux::RejectError::new(Some(1), None, "auth");
                    Err(zmux::__private::listener::Refused::error(error, pipe))
                }));
            }
            let l = Listener::new(config, limits).unwrap();
            let (mut near, far) = duplex(1 << 16);
            near.write_all(&BAD_HELLO).await.unwrap();
            let handled = l.handle_pipe(PipeIo::new(far), PipeHint::default()).await;
            assert_eq!(handled, Err(HandleError::Rejected), "join {join}");
            assert_eq!(domain.now() + Duration::from_secs(3), end, "the policy ran");
            while timers.recv().await.unwrap() != end {}
            clock.advance(Duration::from_secs(3));
            near.read_to_end(&mut Vec::new()).await.unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("join {join}: closed at its time"));
    }
}

/// So for a blocking listener.
#[cfg(feature = "blocking")]
#[tokio::test]
async fn a_slow_reject_policy_does_not_extend_the_blocking_stall() {
    use std::io::Read;
    use zmux::blocking as b;
    for join in [true, false] {
        tokio::time::timeout(LIMIT, async {
            let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
            let mut timers = clock.registrations();
            let end = domain.now() + STALL;
            let (config, limits) = slow_to_refuse(&clock, domain.clone());
            let transform = (!join).then(|| {
                b::InboundTransform::new(|pipe, _| {
                    let error = zmux::RejectError::new(Some(1), None, "auth");
                    Err(zmux::__private::listener::Refused::error(error, pipe))
                })
            });
            let hooks = transform.map_or_else(b::ListenerHooks::default, Into::into);
            let l = b::Listener::new(config, limits, hooks).unwrap();
            let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let mut near = std::net::TcpStream::connect(socket.local_addr().unwrap()).unwrap();
            near.set_read_timeout(Some(LIMIT)).unwrap();
            let far = socket.accept().unwrap().0;
            let handled = std::thread::spawn(move || {
                use std::io::Write;
                if join {
                    (&near).write_all(&BAD_HELLO).unwrap();
                }
                let pipe = b::PipeIo::from_tcp(far);
                (
                    l.handle_pipe(pipe, b::adapter::PipeHint::default()),
                    near,
                    l,
                )
            });
            let (handled, client, _l) = handled.join().unwrap();
            near = client;
            assert_eq!(handled, Err(HandleError::Rejected), "join {join}");
            assert_eq!(domain.now() + Duration::from_secs(3), end, "the policy ran");
            while timers.recv().await.unwrap() != end {}
            clock.advance(Duration::from_secs(3));
            near.read_to_end(&mut Vec::new()).unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("join {join}: closed at its time"));
    }
}
