//! A planned move asks for the evidence it waits for. Nothing probes the
//! idle pipes of these sessions, and the service of the pipes starts anew
//! without a request once the controller has them, so that a member settles
//! only when a move asks for it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use super::Binding;
use crate::control::{
    CacheOutcome, Candidate, CarrierCache, CarrierObservation, ChoicePolicy, ControllerOptions,
    GroupTarget, MemberClaim, MemberQuota, QuotaAffinity, ReturnHold, RotationPolicy,
    SessionControl, SessionController, SessionTarget, TargetCandidate,
};
use crate::{
    AttachmentSpec, CandidateId, CarrierKind, CarrierOpener, Config, DeadTimeout, Directions,
    Listener, ListenerConfig, MemberSnapshot, PipeAuth, PipeHint, PipeId, PipeIo, PipeOptions,
    Role, Session,
};

/// A controller domain of its own for every test.
fn domain() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("settle-managed-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

const SETTLED: Duration = Duration::from_secs(60);

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 6;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(crate::JoinSecret::new(*b"settle-moves-psk-0123456789abcde")),
        end_to_end: true,
        ..Default::default()
    };
    c.timeouts.max_idle_timeout = None;
    let liveness = &mut c.scheduling.liveness;
    liveness.probe_interval = None;
    liveness.keep_alive_period = None;
    liveness.standby_probe = None;
    liveness.dead_timeout = DeadTimeout::Off;
    c
}

/// Joins a new carrier to `listener`. Once `muted`, it loses what the
/// near end sends.
fn carrier(listener: &Listener, muted: &Arc<AtomicBool>) -> PipeIo {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (near, relay) = tokio::io::duplex(256 * 1024);
    let (relayed, far) = tokio::io::duplex(256 * 1024);
    let (mut near_read, mut near_write) = tokio::io::split(relay);
    let (mut far_read, mut far_write) = tokio::io::split(relayed);
    let muted = muted.clone();
    tokio::spawn(async move {
        let mut buf = [0; 4096];
        while let Ok(n @ 1..) = near_read.read(&mut buf).await {
            if !muted.load(Ordering::Relaxed) && far_write.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = far_write.shutdown().await;
    });
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut far_read, &mut near_write).await;
        let _ = near_write.shutdown().await;
    });
    let listener = listener.clone();
    tokio::spawn(async move {
        let _ = listener
            .handle_pipe(PipeIo::new(far), PipeHint::default())
            .await;
    });
    PipeIo::new(near).with_carrier(CarrierKind::Streaming)
}

struct Env {
    listener: Listener,
    session: Session,
    _peer: Session,
    opens: Arc<AtomicUsize>,
    muted: Arc<AtomicBool>,
}

impl Env {
    async fn new() -> Self {
        let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
        let muted = Arc::new(AtomicBool::new(false));
        let session = Session::start(carrier(&listener, &muted), Role::Client, config())
            .await
            .unwrap();
        let peer = listener.accept().await.unwrap();
        Self {
            listener,
            session,
            _peer: peer,
            opens: Arc::default(),
            muted,
        }
    }

    async fn add(&self) -> PipeId {
        let io = carrier(&self.listener, &Arc::default());
        let pipe = self.session.add_pipe(io, PipeOptions::new()).await.unwrap();
        pipe.id()
    }

    fn candidate(&self, id: &str) -> Candidate {
        let (listener, opens) = (self.listener.clone(), self.opens.clone());
        Candidate::new(
            id,
            CarrierKind::Streaming,
            CarrierOpener::single(move |_| {
                opens.fetch_add(1, Ordering::Relaxed);
                std::future::ready(Ok(carrier(&listener, &Arc::default())))
            }),
        )
        .with_cache_key(id)
        .with_layout(vec![AttachmentSpec::new(
            Directions::BOTH,
            PipeOptions::new(),
        )])
    }

    fn manage(&self, ids: &[&str], target: SessionTarget, claims: &[MemberClaim]) -> Managed {
        let candidates = ids.iter().map(|id| self.candidate(id)).collect();
        self.manage_with(ControllerOptions::new(domain(), candidates), target, claims)
    }

    fn manage_with(
        &self,
        options: ControllerOptions,
        target: SessionTarget,
        claims: &[MemberClaim],
    ) -> Managed {
        let controller = SessionController::new(options).unwrap();
        let control = controller.manage(&self.session, target, claims).unwrap();
        Managed {
            _controller: controller,
            control,
        }
    }

    /// Makes `pipes` unsettled, with no request for their evidence.
    fn unsettle(&self, pipes: &[PipeId]) {
        self.session.command(|state| {
            let at = state.now();
            for &pipe in pipes {
                state.core.restart_unproved(pipe, at);
            }
        });
    }

    fn members(&self) -> Vec<MemberSnapshot> {
        self.session.membership().capacity().members
    }

    /// Checks that waiting alone settles none of `pipes`.
    async fn stays_unsettled(&self, pipes: &[PipeId]) {
        tokio::time::sleep(Duration::from_secs(3600)).await;
        for member in self.members() {
            if member.pipes.iter().any(|pipe| pipes.contains(pipe)) {
                assert_eq!(member.stable, Directions::NONE, "{member:?}");
            }
        }
    }

    /// The first pipes of the members of `candidate` that stay.
    fn serving(&self, candidate: &str) -> Vec<PipeId> {
        let id = CandidateId::from(candidate);
        self.members()
            .iter()
            .filter(|m| m.candidate.as_ref() == Some(&id) && !m.draining)
            .map(|m| m.pipes[0])
            .collect()
    }

    fn opens(&self) -> usize {
        self.opens.load(Ordering::Relaxed)
    }

    fn pings(&self, pipe: PipeId) -> u64 {
        self.session.pipe(pipe).unwrap().diagnostics().pings_sent
    }
}

struct Managed {
    _controller: SessionController,
    control: SessionControl,
}

impl Managed {
    fn binding(&self) -> &Binding<crate::driver::tokio::Tokio> {
        &self.control.0
    }
}

fn target(revision: u64, count: usize, ids: &[&str]) -> SessionTarget {
    SessionTarget {
        credential: None,
        revision,
        groups: vec![GroupTarget {
            max_replace_batch: None,
            id: "g".into(),
            quotas: vec![MemberQuota {
                affinity: None,
                primary_percent: 0,
                id: "q".into(),
                count,
                directions: Directions::BOTH,
                candidates: ids
                    .iter()
                    .map(|&id| TargetCandidate {
                        id: id.into(),
                        send: None,
                        receive: None,
                    })
                    .collect(),
            }],
            rotation: RotationPolicy::default(),
        }],
        replace: Vec::new(),
    }
}

fn affine(mut target: SessionTarget, hold: ReturnHold) -> SessionTarget {
    target.groups[0].quotas[0].affinity = Some(QuotaAffinity {
        return_hold: Some(hold),
    });
    target
}

const AT_ONCE: ReturnHold = ReturnHold::After(Duration::ZERO);

#[tokio::test(start_paused = true)]
async fn a_return_asks_for_the_evidence_of_the_anchor() {
    let env = Env::new().await;
    let first = PipeId(0);
    let managed = env.manage(
        &["x", "y"],
        affine(target(1, 1, &["y"]), AT_ONCE),
        &[MemberClaim::new("y", [first])],
    );
    tokio::time::sleep(SETTLED).await;
    env.unsettle(&[first]);
    env.stays_unsettled(&[first]).await;
    managed
        .control
        .set_target(affine(target(2, 1, &["x", "y"]), AT_ONCE))
        .unwrap();
    tokio::time::sleep(SETTLED).await;
    assert_eq!(env.opens(), 1);
    assert_eq!(env.serving("x").len(), 1, "{:?}", env.members());
    assert!(env.serving("y").is_empty(), "{:?}", env.members());
}

/// A kept member settles the anchor; the return does not wait for the member
/// it replaces.
#[tokio::test(start_paused = true)]
async fn a_return_replaces_an_unsettled_member() {
    let env = Env::new().await;
    let (kept, replaced) = (PipeId(0), env.add().await);
    let managed = env.manage(
        &["x", "y"],
        affine(target(1, 2, &["y"]), AT_ONCE),
        &[
            MemberClaim::new("y", [kept]).with_keep(true),
            MemberClaim::new("y", [replaced]),
        ],
    );
    tokio::time::sleep(SETTLED).await;
    env.unsettle(&[replaced]);
    env.stays_unsettled(&[replaced]).await;
    let asked = env.pings(replaced);
    managed
        .control
        .set_target(affine(target(2, 2, &["x", "y"]), AT_ONCE))
        .unwrap();
    while env.opens() == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(env.pings(replaced), asked, "the replaced member was asked");
    tokio::time::sleep(SETTLED).await;
    assert_eq!(env.opens(), 1);
    assert_eq!(env.serving("y"), [kept]);
    assert_eq!(env.serving("x").len(), 1, "{:?}", env.members());
}

#[tokio::test(start_paused = true)]
async fn a_mixed_member_replacement_asks_for_the_evidence_of_the_anchor() {
    let env = Env::new().await;
    let (anchor, mixed) = (PipeId(0), env.add().await);
    let managed = env.manage(
        &["x", "y"],
        affine(target(1, 1, &["x", "y"]), ReturnHold::Never),
        &[MemberClaim::new("y", [anchor])],
    );
    tokio::time::sleep(SETTLED).await;
    env.unsettle(&[anchor]);
    env.stays_unsettled(&[anchor]).await;
    managed
        .control
        .claim(&MemberClaim::new("x", [mixed]))
        .unwrap();
    managed
        .control
        .set_target(affine(target(2, 2, &["x", "y"]), ReturnHold::Never))
        .unwrap();
    tokio::time::sleep(SETTLED).await;
    assert_eq!(env.opens(), 1);
    assert_eq!(env.serving("y").len(), 2, "{:?}", env.members());
    assert!(env.serving("x").is_empty(), "{:?}", env.members());
}

/// The candidate of a member was registered differently when the member got it.
#[tokio::test(start_paused = true)]
async fn a_claim_of_another_registration_is_a_stale_decision() {
    let env = Env::new().await;
    let claim = MemberClaim::new("x", [PipeId(0)]);
    let claims = std::slice::from_ref(&claim);
    let managed = env.manage(&["x"], target(1, 1, &["x"]), claims);
    managed.control.claim(&claim).unwrap();
    env.session.command(|state| {
        let origins = &mut state.control.as_mut().unwrap().origins;
        for origin in origins.values_mut() {
            origin.target = Some("elsewhere".into());
        }
    });
    assert!(matches!(
        managed.control.claim(&claim),
        Err(crate::control::ControllerError::StaleDecision)
    ));
}

/// A due return goes before a mixed member, which then moves only once.
#[tokio::test(start_paused = true)]
async fn a_return_goes_before_a_mixed_member() {
    let env = Env::new().await;
    let (anchor, mixed) = (PipeId(0), env.add().await);
    let managed = env.manage(
        &["x", "y", "z"],
        affine(target(1, 1, &["y", "z"]), AT_ONCE),
        &[MemberClaim::new("y", [anchor])],
    );
    tokio::time::sleep(SETTLED).await;
    managed
        .control
        .claim(&MemberClaim::new("z", [mixed]))
        .unwrap();
    managed
        .control
        .set_target(affine(target(2, 2, &["x", "y", "z"]), AT_ONCE))
        .unwrap();
    tokio::time::sleep(SETTLED).await;
    assert_eq!(env.serving("x").len(), 2, "{:?}", env.members());
    assert_eq!(env.opens(), 2);
}

/// Ranks the candidates by the scores in the returned cache; without any,
/// `y` goes before `x`.
fn scored(env: &Env) -> (ControllerOptions, CarrierCache) {
    let cache = CarrierCache::default();
    let candidates = vec![env.candidate("y"), env.candidate("x")];
    let mut options = ControllerOptions::new(domain(), candidates);
    options.choice = ChoicePolicy::D160;
    // The member in service scores well too.
    options.upgrade_ratio = 1.05;
    options.cache = Some(cache.clone());
    (options, cache)
}

/// Scores `x` above `y`.
fn prefer_x(cache: &CarrierCache) {
    for _ in 0..16 {
        cache
            .report(
                "x",
                CarrierKind::Streaming,
                "",
                CacheOutcome::Usable,
                CarrierObservation::default(),
            )
            .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn an_upgrade_asks_for_the_evidence_of_the_member() {
    let env = Env::new().await;
    let first = PipeId(0);
    let (options, cache) = scored(&env);
    let managed = env.manage_with(
        options,
        target(1, 1, &["y"]),
        &[MemberClaim::new("y", [first])],
    );
    tokio::time::sleep(SETTLED).await;
    env.unsettle(&[first]);
    env.stays_unsettled(&[first]).await;
    prefer_x(&cache);
    managed
        .control
        .set_target(target(2, 1, &["x", "y"]))
        .unwrap();
    tokio::time::sleep(SETTLED).await;
    assert_eq!(env.opens(), 1);
    assert_eq!(env.serving("x").len(), 1, "{:?}", env.members());
    assert!(env.serving("y").is_empty(), "{:?}", env.members());
}

#[tokio::test(start_paused = true)]
async fn a_primary_role_asks_for_the_evidence_of_the_standby() {
    let env = Env::new().await;
    let (worse, better) = (PipeId(0), env.add().await);
    let half = |revision| {
        let mut target = target(revision, 2, &["x", "y"]);
        target.groups[0].quotas[0].primary_percent = 50;
        target
    };
    let (options, cache) = scored(&env);
    let managed = env.manage_with(
        options,
        half(1),
        &[
            // Kept members change roles, but are not upgraded.
            MemberClaim::new("y", [worse]).with_keep(true),
            MemberClaim::new("x", [better]).with_keep(true),
        ],
    );
    tokio::time::sleep(SETTLED).await;
    let primary = || managed.control.snapshot().roles[0].primary.clone();
    let member = |pipe| {
        let members = env.members();
        members.iter().find(|m| m.pipes.contains(&pipe)).unwrap().id
    };
    assert_eq!(primary(), [member(worse)]);
    env.unsettle(&[better]);
    env.stays_unsettled(&[better]).await;
    prefer_x(&cache);
    managed.control.set_target(half(2)).unwrap();
    tokio::time::sleep(SETTLED).await;
    assert_eq!(primary(), [member(better)]);
    assert_eq!(env.opens(), 0);
}

/// One request stays outstanding however often the controller plans, also on
/// a pipe that never answers it.
#[tokio::test(start_paused = true)]
async fn repeated_planning_keeps_one_request() {
    let env = Env::new().await;
    let first = PipeId(0);
    let (options, cache) = scored(&env);
    let managed = env.manage_with(
        options,
        target(1, 1, &["y"]),
        &[MemberClaim::new("y", [first])],
    );
    tokio::time::sleep(SETTLED).await;
    env.unsettle(&[first]);
    env.stays_unsettled(&[first]).await;
    prefer_x(&cache);
    env.muted.store(true, Ordering::Relaxed);
    let before = env.pings(first);
    let passes = || managed.binding().passes.load(Ordering::Relaxed);
    let planned = passes();
    for revision in 2..200 {
        managed
            .control
            .set_target(target(revision, 1, &["x", "y"]))
            .unwrap();
        while managed.control.snapshot().revision != revision {
            tokio::task::yield_now().await;
        }
    }
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(passes() > planned + 100);
    assert_eq!(env.pings(first), before + 1);
    assert_eq!(env.opens(), 0);
}

#[tokio::test(start_paused = true)]
async fn surplus_frees_the_slot_for_an_overdue_rotation() {
    let env = Env::new().await;
    let extra = env.add().await;
    let mut policy = env.session.membership().session_policy();
    policy.revision += 1;
    policy.limits.steady_attachments = 2;
    policy.limits.join_headroom = 0;
    env.session.membership().set_session_policy(policy).unwrap();
    tokio::time::sleep(SETTLED).await;
    let mut desired = target(1, 1, &["x"]);
    desired.groups[0].rotation.max_age = Some(SETTLED);
    let _managed = env.manage(
        &["x", "extra"],
        desired,
        &[
            MemberClaim::new("x", [PipeId(0)]),
            MemberClaim::new("extra", [extra]),
        ],
    );
    tokio::time::sleep(SETTLED / 2).await;
    assert!(env.serving("extra").is_empty(), "{:?}", env.members());
    assert_eq!(env.opens(), 1);
    assert_ne!(env.serving("x"), [PipeId(0)]);
}
