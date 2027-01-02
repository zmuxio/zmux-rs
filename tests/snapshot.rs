//! What a session shows of itself: snapshots, the change signal, the ping of
//! one pipe and readings as evidence. Real sessions over in-memory carriers;
//! the clock is paused and moves only while everything waits.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use zmux::control::{
    Candidate, ControllerError, ControllerOptions, GroupTarget, MemberClaim, MemberQuota,
    ReplaceIntent, RotationPolicy, SessionController, SessionTarget, TargetCandidate,
};
use zmux::{
    CarrierKind, CarrierOpener, Config, Directions, Listener, ListenerConfig, OpenedCarriers,
    PipeAuth, PipeError, PipeHint, PipeId, PipeIo, PipeOptions, Session, SessionEvent,
};

const ZERO: PipeId = PipeId::new(0);

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 8;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"session-snapshot-psk-0123456789a")),
        end_to_end: true,
        ..Default::default()
    };
    c.timeouts.max_idle_timeout = None;
    c
}

fn carrier(listener: &Listener) -> PipeIo {
    let (near, far) = tokio::io::duplex(256 * 1024);
    let l = listener.clone();
    tokio::spawn(async move {
        let far = PipeIo::new(far).with_carrier(CarrierKind::Streaming);
        let _ = l.handle_pipe(far, PipeHint::default()).await;
    });
    PipeIo::new(near).with_carrier(CarrierKind::Streaming)
}

struct Net {
    listener: Listener,
    client: Session,
    server: Session,
}

impl Net {
    async fn new(pipes: usize) -> Self {
        let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
        let client = Session::start(carrier(&listener), zmux::Role::Client, config())
            .await
            .unwrap();
        let server = listener.accept().await.unwrap();
        let net = Self {
            listener,
            client,
            server,
        };
        for _ in 1..pipes {
            net.add().await;
        }
        net
    }

    async fn add(&self) -> zmux::Pipe {
        let options = PipeOptions::new().with_label("added");
        let carrier = carrier(&self.listener);
        self.client.add_pipe(carrier, options).await.unwrap()
    }

    async fn transfer(&self, bytes: usize) {
        let mut send = self.client.open_uni(None).await.unwrap();
        let data = vec![7; bytes];
        let (written, read) = tokio::join!(
            async {
                send.write_all(&data).await?;
                send.finish()
            },
            async {
                let mut recv = self.server.accept_uni().await.unwrap();
                recv.read_to_end(bytes).await.unwrap().len()
            }
        );
        written.unwrap();
        assert_eq!(read, bytes);
    }

    /// Lets writes and acknowledgements under way finish.
    async fn quiet(&self) {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// A snapshot holds what the single calls return, all of one moment, and is
/// complete after the end.
#[tokio::test(start_paused = true)]
async fn a_snapshot_is_the_single_calls_at_one_moment() {
    let net = Net::new(2).await;
    net.transfer(50_000).await;
    net.quiet().await;
    let now = net.client.snapshot();
    assert_eq!((now.pipes.len(), now.capacity.members.len()), (2, 2));
    assert_eq!(now.session, net.client.stats());
    assert_eq!(now.session.at, now.at);
    for shown in &now.pipes {
        assert_eq!(*shown, net.client.pipe(shown.pipe).unwrap().stats());
        assert_eq!(shown.at, now.at);
        assert_eq!(shown.ended_at, None);
    }
    assert_eq!(now.pipes[1].label.as_deref(), Some("added"));
    let sent: u64 = now
        .pipes
        .iter()
        .map(|p| p.send.as_ref().unwrap().bytes_sent)
        .sum();
    assert!(sent >= 50_000);

    let _ = net.client.close(zmux::VarInt::ZERO, b"").await;
    net.client.closed().await;
    let end = net.client.snapshot();
    assert!(end.session.ended_at.is_some());
    assert_eq!(end.session.send.bytes_written, 50_000);
    tokio::time::sleep(Duration::from_secs(60)).await;
    let later = net.client.stats();
    assert_eq!(later.ended_at, end.session.ended_at);
}

/// What was measured before anyone looked shows in the first snapshots, taken
/// by several threads at once.
#[tokio::test(start_paused = true)]
async fn the_first_readers_get_what_was_measured_before() {
    let net = Net::new(1).await;
    net.transfer(50_000).await;
    net.quiet().await;
    let runtime = tokio::runtime::Handle::current();
    let read = || {
        let _clock = runtime.enter();
        net.client.snapshot()
    };
    let first = std::thread::scope(|s| {
        let readers: Vec<_> = (0..4).map(|_| s.spawn(read)).collect();
        readers
            .into_iter()
            .map(|r| r.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert!(first[0].pipes[0].rtt.base.at().is_some());
    assert!(first[0].pipes[0].last_traffic_at.is_some());
    for other in &first[1..] {
        assert_eq!(*other, first[0]);
    }
}

/// A removed pipe leaves the snapshot and its handle keeps the last state.
/// One snapshot taken in the memory of another leaves all others as they are.
#[tokio::test(start_paused = true)]
async fn a_reused_snapshot_leaves_the_others_alone() {
    let net = Net::new(1).await;
    let pipe = net.add().await;
    let mut reused = net.client.snapshot();
    let kept = net.client.snapshot();
    let copy = kept.clone();
    net.transfer(50_000).await;
    pipe.abort().unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    net.client.snapshot_into(&mut reused);
    assert_eq!((reused.pipes.len(), reused.capacity.members.len()), (1, 1));
    assert_eq!(reused.pipes, net.client.snapshot().pipes);
    assert_eq!(kept, copy);

    let last = pipe.stats();
    assert!(last.ended_at.is_some_and(|at| at < reused.at));
    assert_eq!(
        (last.pipe, last.label.as_deref()),
        (pipe.id(), Some("added"))
    );
    assert!(!last.health.can_carry());
    assert_eq!(last, pipe.stats(), "nothing moves after the end");
    assert_eq!(pipe.lanes().ended_at, last.ended_at);
    assert_eq!(pipe.diagnostics().ended_at, last.ended_at);
    assert_eq!(pipe.shaping_stats().ended_at, last.ended_at);
}

/// A change after the call is never missed, and what follows a session ends
/// with it.
#[tokio::test(start_paused = true)]
async fn following_the_changes_misses_none_and_ends() {
    let net = Net::new(1).await;
    // The change falls between the call and its first poll.
    let changed = net.client.membership().changed();
    let pipe = net.add().await;
    tokio::time::timeout(Duration::from_secs(1), changed)
        .await
        .expect("the added pipe is a change");
    net.quiet().await;
    let none = net.client.membership().changed();
    let traffic = async {
        net.transfer(50_000).await;
        net.quiet().await;
    };
    tokio::select! {
        biased;
        () = none => panic!("stream data is no change of the members"),
        () = traffic => {}
    }

    let rounds = AtomicUsize::new(0);
    let follow = async {
        let mut now = net.client.snapshot();
        loop {
            let changed = net.client.membership().changed();
            net.client.snapshot_into(&mut now);
            if now.session.ended_at.is_some() {
                return;
            }
            changed.await;
            rounds.fetch_add(1, Ordering::Relaxed);
        }
    };
    let close = async {
        pipe.abort().unwrap();
        net.quiet().await;
        let _ = net.client.close(zmux::VarInt::ZERO, b"").await;
    };
    tokio::time::timeout(Duration::from_secs(600), async {
        tokio::join!(follow, close)
    })
    .await
    .expect("the follower ends with the session");
    assert!(rounds.load(Ordering::Relaxed) >= 2);
    // A later follower does not wait for ever, and a task can take the watch.
    tokio::spawn(net.client.membership().changed())
        .await
        .unwrap();
}

/// A ping measures one pipe and leaves all else as it was.
#[tokio::test(start_paused = true)]
async fn a_ping_measures_its_pipe_alone() {
    let net = Net::new(1).await;
    let pipe = net.add().await;
    // An answer is also the proof that a probe of zmux's own would give.
    pipe.ping().await.unwrap();
    tokio::time::sleep(Duration::from_secs(10)).await;
    let other = net.client.pipe(ZERO).unwrap();
    let (before, beside) = (pipe.stats(), other.stats());
    let asked = tokio::time::Instant::now().into_std();
    let sent = pipe.diagnostics().pings_sent;
    let answers = tokio::join!(pipe.ping(), pipe.ping(), pipe.ping());
    assert!(answers.0.is_ok() && answers.1.is_ok() && answers.2.is_ok());
    assert!((1..=3).contains(&(pipe.diagnostics().pings_sent - sent)));
    let there = other.stats();
    // The other pipe carries acknowledgements and may prove itself meanwhile.
    assert!(there.health.can_carry());
    assert_eq!(
        there.health.send.stable_since,
        beside.health.send.stable_since
    );
    assert_eq!(there.generation, beside.generation);
    let after = pipe.stats();
    assert!(after.rtt.latest.at() >= Some(asked));
    assert_eq!(after.health, before.health);
    assert_eq!(after.generation, before.generation);
    assert!(after.send.as_ref().unwrap().accepts_new_data);

    pipe.abort().unwrap();
    assert!(matches!(pipe.ping().await, Err(PipeError::UnknownPipe)));
}

fn candidate(id: &str, listener: &Listener) -> Candidate {
    let listener = listener.clone();
    let opener = CarrierOpener::new(move |request| {
        let carriers = request.layout.iter().map(|_| carrier(&listener)).collect();
        std::future::ready(OpenedCarriers::ready(carriers))
    });
    Candidate::new(id, CarrierKind::Streaming, opener)
}

fn target(revision: u64) -> SessionTarget {
    SessionTarget {
        revision,
        groups: vec![GroupTarget {
            max_replace_batch: None,
            id: "main".into(),
            quotas: vec![MemberQuota {
                affinity: None,
                primary_percent: 0,
                id: "q".into(),
                count: 1,
                directions: Directions::BOTH,
                candidates: vec![TargetCandidate {
                    id: "a".into(),
                    send: None,
                    receive: None,
                }],
            }],
            rotation: RotationPolicy::default(),
        }],
        ..SessionTarget::default()
    }
}

/// Readings are evidence only under a controller, for as long as the pipe and
/// its network path are the ones measured. A target that relies on an outdated
/// one is refused, and the error says which.
#[tokio::test(start_paused = true)]
async fn a_stale_reference_is_named_where_it_was_given() {
    let net = Net::new(1).await;
    let pipe = net.client.pipe(ZERO).unwrap();
    pipe.ping().await.unwrap();
    assert!(pipe.stats().rtt.smoothed.get().is_some());
    assert!(pipe.stats().rtt.smoothed.reference().is_none());

    let options = ControllerOptions::new("evidence", vec![candidate("a", &net.listener)]);
    let controller = SessionController::new(options).unwrap();
    let claim = MemberClaim::new("a", [ZERO]);
    let control = controller.manage(&net.client, target(1), &[claim]).unwrap();
    net.transfer(50_000).await;
    pipe.ping().await.unwrap();
    let smoothed = || net.client.snapshot().pipes[0].rtt.smoothed.clone();
    let old = smoothed().reference().expect("under a controller");
    assert!(old.valid_until() >= smoothed().valid_until().unwrap());
    assert_eq!(old, smoothed().reference().unwrap(), "the same measurement");

    let generation = pipe.stats().generation;
    net.client.network_changed();
    net.quiet().await;
    assert!(pipe.stats().generation > generation);
    pipe.ping().await.unwrap();
    let new = smoothed().reference().expect("measured on the new path");
    assert_ne!(new, old);

    let member = net.client.snapshot().capacity.members[0].id;
    let relying = |revision, observations| {
        let mut target = target(revision);
        target.replace = vec![ReplaceIntent {
            id: "replace".into(),
            members: vec![member],
            min_epoch: 0,
            observations,
            avoid: Vec::new(),
        }];
        target
    };
    match control.set_target(relying(2, vec![new.clone(), old.clone()])) {
        Err(ControllerError::StaleReference(stale)) => {
            assert_eq!(stale.field, "replace[0].observations[1]");
            assert_eq!(stale.reference, Some(old));
        }
        other => panic!("{other:?}"),
    }
    control.set_target(relying(2, vec![new])).unwrap();
}

/// A reader of the events learns of each pipe that has measurements once, and
/// then of new ones.
#[tokio::test(start_paused = true)]
async fn quality_events_start_with_what_there_is() {
    let net = Net::new(2).await;
    net.transfer(50_000).await;
    for pipe in net.client.pipes() {
        pipe.ping().await.unwrap();
    }
    let changed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (seen, client) = (changed.clone(), net.client.clone());
    let reader = tokio::spawn(async move {
        while let Some(event) = client.next_event().await {
            if let SessionEvent::PipeQualityChanged { pipe, .. } = event {
                seen.lock().unwrap().push(pipe);
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut first = std::mem::take(&mut *changed.lock().unwrap());
    first.sort_unstable();
    let pipes: Vec<_> = net.client.pipes().iter().map(zmux::Pipe::id).collect();
    assert_eq!(first, pipes);
    net.quiet().await;
    changed.lock().unwrap().clear();
    net.client.pipe(pipes[1]).unwrap().ping().await.unwrap();
    net.quiet().await;
    assert!(changed.lock().unwrap().contains(&pipes[1]));
    reader.abort();
}
