use super::*;
use serde::Deserialize;
use std::future::{pending, poll_fn};
use std::task::{Poll, Waker};

#[derive(Deserialize)]
struct Cases {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    members: Vec<TestMember>,
    dialing: u64,
    decision: Decision,
    expect: Expected,
}

#[derive(Deserialize)]
struct TestMember {
    key: NonZeroU64,
    age: u64,
    idle: u64,
    pipes: usize,
}

#[derive(Deserialize)]
struct Decision {
    count: NonZeroUsize,
    retire: Vec<NonZeroU64>,
}

#[derive(Deserialize)]
struct Expected {
    close: Vec<NonZeroU64>,
    cancel_dials: Vec<u64>,
}

#[test]
fn pool_shrink_contract() {
    let file =
        std::env::var_os("ZMUX_HOST_FIXTURE").map(|path| std::fs::read_to_string(path).unwrap());
    let selector = std::env::var("ZMUX_HOST_SELECTOR").ok();
    assert_eq!(file.is_some(), selector.is_some());
    let source = file
        .as_deref()
        .unwrap_or(include_str!("../../../testdata/pool-shrink/vectors.json"));
    let cases: Cases = serde_json::from_str(source).unwrap();
    let mut matched = 0;
    for case in cases.cases {
        if selector.as_ref().is_some_and(|id| *id != case.name) {
            continue;
        }
        matched += 1;
        let members = case.members.into_iter().map(|member| ConnectionMember {
            fate_group: member.key,
            age: Duration::from_micros(member.age),
            idle: Duration::from_micros(member.idle),
            pipes: member.pipes,
            usable: true,
        });
        let mut dials = BTreeMap::new();
        for id in 0..case.dialing {
            let (stop, _) = oneshot::channel();
            dials.insert(id, Dial { stop, growth: true });
        }
        let decision = ConnectionDecision {
            count: Some(case.decision.count),
            retire_connections: case.decision.retire,
            ..ConnectionDecision::default()
        };
        let plan = ShrinkPlan::new(members, &dials, &decision);
        assert_eq!(plan.cancel, case.expect.cancel_dials, "{}", case.name);
        assert_eq!(plan.retire, case.expect.close, "{}", case.name);
    }
    assert_ne!(matched, 0, "unknown pool vector {selector:?}");
}

fn count(count: usize) -> ConnectionDecision {
    ConnectionDecision {
        count: NonZeroUsize::new(count),
        ..ConnectionDecision::default()
    }
}

#[tokio::test]
async fn shrink_cancels_growth_and_preserves_demand_and_existing_pipes() {
    let dials = Arc::new(AtomicU64::new(0));
    let closed = Arc::new(Mutex::new(Vec::new()));
    let pool = CarrierPool::new(
        PoolLimits {
            concurrent_pipes: NonZeroUsize::new(2).unwrap(),
            ..PoolLimits::default()
        },
        {
            let dials = dials.clone();
            move || {
                let dial = dials.fetch_add(1, Ordering::Relaxed);
                async move {
                    if dial == 1 || dial == 2 {
                        pending().await
                    } else {
                        Ok(dial)
                    }
                }
            }
        },
        {
            let closed = closed.clone();
            move |conn| closed.lock().unwrap().push(*conn)
        },
    );
    let first = pool.get().await.unwrap();
    let inner = &pool.0.pool;
    inner.lock().apply(count(2), Instant::now(), inner.limits);
    let mut growth = std::pin::pin!(pool.get());
    let mut cx = std::task::Context::from_waker(Waker::noop());
    assert!(growth.as_mut().poll(&mut cx).is_pending());
    assert_eq!(pool.view().dialing, 1);

    let second = pool.get().await.unwrap();
    assert_eq!(first.fate_group(), second.fate_group());
    let mut demand = std::pin::pin!(pool.get());
    assert!(demand.as_mut().poll(&mut cx).is_pending());
    assert_eq!(pool.view().dialing, 1);
    let (cancelled, _) = inner.lock().apply(count(1), Instant::now(), inner.limits);
    assert_eq!(cancelled.len(), 1);
    for dial in cancelled {
        dial.stop.send(()).unwrap();
    }
    assert_eq!(pool.view().dialing, 0);
    assert!(demand.as_mut().poll(&mut cx).is_pending());

    // The cancelled request may fall back to an available connection.
    drop(second);
    let replacement = poll_fn(|cx| match growth.as_mut().poll(cx) {
        Poll::Pending => panic!("growth did not fall back after being cancelled"),
        Poll::Ready(result) => Poll::Ready(result.unwrap()),
    })
    .await;
    assert_eq!(first.fate_group(), replacement.fate_group());
    first.retire();
    assert!(closed.lock().unwrap().is_empty());
    drop(first);
    assert!(closed.lock().unwrap().is_empty());
    let io = replacement.bind(PipeIo::new(tokio::io::duplex(64).0));
    assert!(closed.lock().unwrap().is_empty());
    drop(io);
    assert_eq!(*closed.lock().unwrap(), [0]);
    pool.shutdown();
    assert_eq!(demand.await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn leases_bind_bootstrap_and_join_pipes_across_sessions() {
    use crate::{
        Config, Listener, ListenerConfig, PipeAuth, PipeHint, PipeId, PipeOptions, Session,
    };

    fn open(lease: CarrierLease<Listener>) -> PipeIo {
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let listener = lease.connection().clone();
        tokio::spawn(async move {
            listener
                .handle_pipe(PipeIo::new(peer), PipeHint::default())
                .await
                .unwrap();
        });
        lease.bind(PipeIo::new(client))
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        let config = Config::multipath(PipeAuth {
            psk: Some(crate::JoinSecret::new([9; 32])),
            end_to_end: true,
            ..Default::default()
        });
        let listener = Listener::new(config.clone(), ListenerConfig::default()).unwrap();
        let (finished, done) = oneshot::channel();
        let finished = Mutex::new(Some(finished));
        let pool = CarrierPool::new(
            PoolLimits::default(),
            {
                let listener = listener.clone();
                move || std::future::ready(Ok(listener.clone()))
            },
            move |_| {
                finished.lock().unwrap().take().unwrap().send(()).unwrap();
            },
        );
        let liveness = PipeLiveness {
            suspect_floor: crate::Inherit::Set(Duration::from_millis(75)),
            ..PipeLiveness::default()
        };
        pool.0.pool.lock().apply(
            ConnectionDecision {
                liveness,
                ..ConnectionDecision::default()
            },
            Instant::now(),
            pool.0.pool.limits,
        );
        let lease = pool.get().await.unwrap();
        let group = lease.fate_group().get();
        let first = Session::start(open(lease), crate::Role::Client, config.clone())
            .await
            .unwrap();
        let first_peer = listener.accept().await.unwrap();
        let second = Session::start(open(pool.get().await.unwrap()), crate::Role::Client, config)
            .await
            .unwrap();
        let second_peer = listener.accept().await.unwrap();
        let joined = first
            .add_pipe(open(pool.get().await.unwrap()), PipeOptions::new())
            .await
            .unwrap();
        joined.wait_joined().await.unwrap();
        loop {
            let capacity = first_peer.membership().capacity();
            if capacity.peer_attachments >= 2 {
                break;
            }
            first_peer
                .membership()
                .capacity_changed(capacity.observed)
                .await;
        }

        for pipe in [
            first.pipe(PipeId::new(0)).unwrap(),
            second.pipe(PipeId::new(0)).unwrap(),
            joined,
        ] {
            assert_eq!(pipe.stats().unwrap().fate_group, group);
            assert_eq!(pipe.options().own_liveness(), liveness);
        }
        assert_eq!(pool.view().members.len(), 1);
        assert_eq!(pool.view().members[0].pipes, 3);
        pool.shutdown();
        assert!(!pool.view().members[0].usable);
        for session in [first, second, first_peer, second_peer] {
            session.abort(VarInt::ZERO, b"");
        }
        done.await.unwrap();
        assert!(pool.view().members.is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_held_policy_leaves_leases_free_and_rechecks_on_release() {
    let (looking, look) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let (closed, done) = oneshot::channel();
    let mut looking = Some(looking);
    let closed = Mutex::new(Some(closed));
    let pool = CarrierPool::with_policy(
        PoolLimits::default(),
        || std::future::ready(Ok(())),
        move |()| {
            closed.lock().unwrap().take().unwrap().send(()).unwrap();
        },
        move |view| {
            if let Some(started) = looking.take() {
                started.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            let retire_connections = view
                .members
                .iter()
                .filter(|member| member.pipes == 0)
                .map(|member| member.fate_group)
                .collect();
            Ok(ConnectionDecision {
                retire_connections,
                ..ConnectionDecision::default()
            })
        },
        None,
        None,
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        look.await.unwrap();
        let lease = pool.get().await.unwrap();
        assert_eq!(pool.view().members[0].pipes, 1);
        drop(lease);
        release.send(()).unwrap();
        done.await.unwrap();
        assert!(pool.view().members.is_empty());
    })
    .await
    .unwrap();
}
