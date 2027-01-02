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
            dials.insert(
                id,
                Dial::<()> {
                    work: pending().boxed().shared(),
                    waiters: BTreeMap::new(),
                    growth: true,
                },
            );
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
    drop(cancelled);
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
            let changed = first_peer.membership().changed();
            let capacity = first_peer.snapshot().capacity;
            if capacity.peer_attachments >= 2 {
                break;
            }
            changed.await;
        }

        for pipe in [
            first.pipe(PipeId::new(0)).unwrap(),
            second.pipe(PipeId::new(0)).unwrap(),
            joined,
        ] {
            assert_eq!(pipe.diagnostics().fate_group, group);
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

type DialResults<T> = tokio::sync::mpsc::UnboundedReceiver<oneshot::Sender<io::Result<T>>>;

fn held_dials<T: PoolConnection>(limits: PoolLimits) -> (CarrierPool<T>, DialResults<T>) {
    let (started, dials) = tokio::sync::mpsc::unbounded_channel();
    let pool = CarrierPool::new(
        limits,
        move || {
            let (send, recv) = oneshot::channel();
            started.send(send).unwrap();
            async move { recv.await.unwrap() }
        },
        |_| {},
    );
    (pool, dials)
}

#[tokio::test(start_paused = true)]
async fn cold_demand_reserves_only_available_slots() {
    for (requests, lifetime, target, expected) in [
        (8, None, None, 1),
        (9, None, None, 2),
        (24, None, None, 3),
        (8, Some(3), None, 3),
        (8, None, Some(2), 2),
    ] {
        let (pool, mut dials) = held_dials(PoolLimits {
            lifetime_pipes: lifetime.and_then(NonZeroUsize::new),
            ..PoolLimits::default()
        });
        if let Some(target) = target {
            pool.0.pool.lock().decision = count(target);
        }
        let mut gets: Vec<_> = (0..requests).map(|_| Box::pin(pool.get())).collect();
        for get in &mut gets {
            assert!(
                get.as_mut()
                    .poll(&mut std::task::Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        assert_eq!(dials.len(), expected);
        for id in 0..expected {
            dials.try_recv().unwrap().send(Ok(id)).unwrap();
        }
        let mut leases = Vec::new();
        for get in gets {
            leases.push(get.await.unwrap());
        }
        let members = pool.view().members;
        assert_eq!(members.len(), expected);
        for member in &members {
            assert_eq!(
                member.pipes,
                leases
                    .iter()
                    .filter(|l| l.fate_group() == member.fate_group)
                    .count()
            );
        }
        assert!(dials.is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn shared_demand_survives_one_timeout_and_stops_on_last_drop_or_shutdown() {
    let (pool, mut dials) = held_dials::<()>(PoolLimits::default());
    let mut cx = std::task::Context::from_waker(Waker::noop());
    let mut first = Box::pin(tokio::time::timeout(Duration::from_millis(10), pool.get()));
    let mut second = Box::pin(tokio::time::timeout(Duration::from_secs(1), pool.get()));
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert!(second.as_mut().poll(&mut cx).is_pending());
    let dial = dials.try_recv().unwrap();
    assert!(first.await.is_err());
    dial.send(Ok(())).unwrap();
    let lease = second.await.unwrap().unwrap();
    assert!(dials.is_empty());
    lease.retire();
    drop(lease);
    for shutdown in [false, true] {
        let mut a = Box::pin(pool.get());
        let mut b = Box::pin(pool.get());
        assert!(a.as_mut().poll(&mut cx).is_pending());
        assert!(b.as_mut().poll(&mut cx).is_pending());
        let dial = dials.try_recv().unwrap();
        drop(b);
        assert!(!dial.is_closed());
        if shutdown {
            pool.shutdown();
            assert_eq!(a.await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        } else {
            drop(a);
        }
        assert!(dial.is_closed());
        assert!(pool.0.pool.lock().dials.is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn failed_demand_releases_every_reservation() {
    let (pool, mut dials) = held_dials::<()>(PoolLimits::default());
    let mut cx = std::task::Context::from_waker(Waker::noop());
    let mut a = Box::pin(pool.get());
    let mut b = Box::pin(pool.get());
    assert!(a.as_mut().poll(&mut cx).is_pending());
    assert!(b.as_mut().poll(&mut cx).is_pending());
    assert_eq!(dials.len(), 1);
    dials
        .try_recv()
        .unwrap()
        .send(Err(io::ErrorKind::ConnectionRefused.into()))
        .unwrap();
    for waiter in [a, b] {
        assert_eq!(
            waiter.await.unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );
    }
    let mut retry = Box::pin(pool.get());
    assert!(retry.as_mut().poll(&mut cx).is_pending());
    dials.try_recv().unwrap().send(Ok(())).unwrap();
    retry.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cancellation_reopens_one_pending_slot_and_unclaimed_leases_drain() {
    let (pool, mut dials) = held_dials::<()>(PoolLimits::default());
    let mut cx = std::task::Context::from_waker(Waker::noop());
    let mut gets = Vec::new();
    for i in 0..9 {
        if i == 8 {
            drop(gets.remove(0));
        }
        let mut get = Box::pin(pool.get());
        assert!(get.as_mut().poll(&mut cx).is_pending());
        gets.push(get);
    }
    assert_eq!(dials.len(), 1);
    dials.try_recv().unwrap().send(Ok(())).unwrap();
    let lease = gets.pop().unwrap().await.unwrap();
    assert_eq!(pool.view().members[0].pipes, 8);
    pool.shutdown();
    drop(gets);
    assert_eq!(pool.view().members[0].pipes, 1);
    drop(lease);
    assert!(pool.view().members.is_empty());
}

struct Physical {
    end: tokio::sync::watch::Sender<bool>,
    observed: tokio::sync::Notify,
}

impl Physical {
    fn new(closed: bool) -> Self {
        Self {
            end: tokio::sync::watch::channel(closed).0,
            observed: tokio::sync::Notify::new(),
        }
    }
}

impl PoolConnection for Physical {
    fn is_closed(&self) -> bool {
        *self.end.borrow()
    }

    async fn unavailable(&self) {
        let _ = self.end.subscribe().wait_for(|ended| *ended).await;
        self.observed.notify_one();
    }
}

#[tokio::test(start_paused = true)]
async fn ended_before_publication_gets_no_lease() {
    let pool = CarrierPool::new(
        PoolLimits::default(),
        || async { Ok(Physical::new(true)) },
        |_| {},
    );
    assert_eq!(
        pool.get().await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert!(pool.view().members.is_empty());
}

#[tokio::test(start_paused = true)]
async fn ended_members_leave_the_view_and_wake_policy_before_release() {
    let pool = CarrierPool::new(
        PoolLimits::default(),
        || async { Ok(Physical::new(false)) },
        |_| {},
    );
    let first = pool.get().await.unwrap();
    pool.0.pool.lock().look = false;
    first.connection().end.send_replace(true);
    assert!(pool.view().members.is_empty());
    first.connection().observed.notified().await;
    assert!(pool.0.pool.lock().look);
    let second = pool.get().await.unwrap();
    assert_ne!(first.fate_group(), second.fate_group());
    assert_eq!(pool.view().members.len(), 1);
}

macro_rules! inert_connection {
    ($connection:ty) => {
        impl PoolConnection for $connection {
            fn is_closed(&self) -> bool {
                false
            }
            async fn unavailable(&self) {
                pending().await
            }
        }
    };
}
inert_connection!(());
inert_connection!(usize);
inert_connection!(u64);

impl PoolConnection for crate::Listener {
    fn is_closed(&self) -> bool {
        self.adapter().is_closed()
    }
    async fn unavailable(&self) {
        self.adapter().closed().await;
    }
}

#[tokio::test(start_paused = true)]
async fn full_members_can_share_an_outstanding_growth_dial() {
    let (pool, mut dials) = held_dials::<()>(PoolLimits {
        concurrent_pipes: NonZeroUsize::new(2).unwrap(),
        ..PoolLimits::default()
    });
    let mut cx = std::task::Context::from_waker(Waker::noop());
    let mut first = Box::pin(pool.get());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    dials.try_recv().unwrap().send(Ok(())).unwrap();
    let first = first.await.unwrap();
    pool.0.pool.lock().decision = count(2);
    let mut growth = Box::pin(pool.get());
    assert!(growth.as_mut().poll(&mut cx).is_pending());
    let second = pool.get().await.unwrap();
    assert_eq!(first.fate_group(), second.fate_group());
    let mut demand = Box::pin(pool.get());
    assert!(demand.as_mut().poll(&mut cx).is_pending());
    assert_eq!(dials.len(), 1);
    dials.try_recv().unwrap().send(Ok(())).unwrap();
    let growth = growth.await.unwrap();
    let demand = demand.await.unwrap();
    assert_eq!(growth.fate_group(), demand.fate_group());
}

#[tokio::test(start_paused = true)]
async fn shrink_considers_all_reserved_leases_before_delivery() {
    let (pool, mut dials) = held_dials::<()>(PoolLimits {
        concurrent_pipes: NonZeroUsize::new(2).unwrap(),
        ..PoolLimits::default()
    });
    let mut cx = std::task::Context::from_waker(Waker::noop());
    let mut gets: Vec<_> = (0..4).map(|_| Box::pin(pool.get())).collect();
    for get in &mut gets {
        assert!(get.as_mut().poll(&mut cx).is_pending());
    }
    dials.try_recv().unwrap().send(Ok(())).unwrap();
    let first = gets.remove(0).await.unwrap();
    drop(gets.remove(0).await.unwrap());
    pool.0.pool.lock().decision = count(1);
    dials.try_recv().unwrap().send(Ok(())).unwrap();
    let second = gets.remove(0).await.unwrap();
    assert_eq!(
        pool.view()
            .members
            .iter()
            .find(|m| m.fate_group == second.fate_group())
            .unwrap()
            .pipes,
        2
    );
    assert!(
        !pool
            .view()
            .members
            .iter()
            .find(|m| m.fate_group == first.fate_group())
            .unwrap()
            .usable
    );
    assert_eq!(
        gets.remove(0).await.unwrap().fate_group(),
        second.fate_group()
    );
    drop(first);
    assert_eq!(pool.view().members.len(), 1);
}
