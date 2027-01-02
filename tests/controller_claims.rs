//! Claims: pipes the controller did not open become members of its
//! candidates. Real sessions over in-memory carriers; the clock is paused and
//! moves only while everything waits.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;
use zmux::control::{
    CacheOutcome, Candidate, CarrierCache, CarrierObservation, ChoicePolicy, ControllerBlock,
    ControllerError, ControllerOptions, GroupTarget, MemberClaim, MemberQuota, QuotaAffinity,
    ReplaceIntent, ReturnHold, RotationPolicy, SessionControl, SessionController, SessionTarget,
    TargetCandidate,
};
use zmux::{
    AttachmentSpec, AttemptReason, CarrierKind, CarrierOpener, Change, ChangeError, ChangeRequest,
    Config, DeadTimeout, DirectionExclusion, Directions, Inherit, Listener, ListenerConfig,
    MemberId, MemberSnapshot, MemberSpec, OpenedCarriers, PipeAuth, PipeDirection, PipeError,
    PipeHint, PipeId, PipeIo, PipeLiveness, PipeOptions, PipeUpdate, Session,
};

const NONE: [&str; 0] = [];
const ZERO: PipeId = PipeId::new(0);
/// Longer than any hold, cooldown or retry a plan waits for here.
const SETTLED: Duration = Duration::from_secs(60);

type Dials = Arc<Mutex<Vec<(&'static str, Instant)>>>;

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 8;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"controller-claims-psk-0123456789")),
        end_to_end: true,
        ..Default::default()
    };
    c.timeouts.max_idle_timeout = None;
    c.multipath.resume_timeout = Some(Duration::from_secs(3600));
    c
}

fn carrier(listener: &Listener) -> PipeIo {
    let (near, far) = tokio::io::duplex(256 * 1024);
    let l = listener.clone();
    tokio::spawn(async move {
        let hint = PipeHint::from_peer(([127, 0, 0, 1], 0).into());
        let _ = l
            .handle_pipe(PipeIo::new(far).with_carrier(CarrierKind::Streaming), hint)
            .await;
    });
    PipeIo::new(near).with_carrier(CarrierKind::Streaming)
}

struct Net {
    listener: Listener,
    client: Session,
    server: Session,
    dials: Dials,
}

impl Net {
    async fn new() -> Self {
        let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
        let client = Session::start(carrier(&listener), zmux::Role::Client, config())
            .await
            .unwrap();
        let server = listener.accept().await.unwrap();
        Self {
            listener,
            client,
            server,
            dials: Dials::default(),
        }
    }

    async fn add(&self, direction: PipeDirection) -> PipeId {
        self.add_carrier(carrier(&self.listener), direction).await
    }

    async fn add_carrier(&self, carrier: PipeIo, direction: PipeDirection) -> PipeId {
        let mut options = PipeOptions::new();
        options.direction = direction;
        self.client.add_pipe(carrier, options).await.unwrap().id()
    }

    /// A candidate whose dials are recorded and succeed.
    fn candidate(&self, id: &'static str, layout: &[Directions]) -> Candidate {
        let (listener, dials) = (self.listener.clone(), self.dials.clone());
        let opener = CarrierOpener::new(move |request| {
            dials.lock().unwrap().push((id, Instant::now()));
            let carriers = request.layout.iter().map(|_| carrier(&listener)).collect();
            std::future::ready(OpenedCarriers::ready(carriers))
        });
        Candidate::new(id, CarrierKind::Streaming, opener).with_layout(
            layout
                .iter()
                .map(|&directions| AttachmentSpec::new(directions, PipeOptions::new()))
                .collect(),
        )
    }

    /// Controls "a" and "b" of one attachment and "split" of one per
    /// direction.
    fn controller(&self, domain: &str) -> SessionController {
        controller(domain, self.candidates())
    }

    fn candidates(&self) -> Vec<Candidate> {
        vec![
            self.candidate("a", &[Directions::BOTH]),
            self.candidate("b", &[Directions::BOTH]),
            self.candidate("split", &[Directions::SEND, Directions::RECEIVE]),
        ]
    }

    fn members(&self) -> Vec<MemberSnapshot> {
        self.client.snapshot().capacity.members
    }

    fn member_of(&self, pipe: PipeId) -> MemberSnapshot {
        let mut members = self.members().into_iter();
        members.find(|m| m.pipes.contains(&pipe)).unwrap()
    }

    fn dialed(&self) -> Vec<&'static str> {
        self.dials.lock().unwrap().iter().map(|d| d.0).collect()
    }

    /// The pipes with their candidates, once nothing is left to do.
    async fn settled(&self) -> Vec<(Vec<PipeId>, Option<String>)> {
        tokio::time::sleep(SETTLED).await;
        self.members()
            .into_iter()
            .map(|m| (m.pipes, m.candidate.map(|id| id.0.to_string())))
            .collect()
    }
}

fn controller(domain: &str, candidates: Vec<Candidate>) -> SessionController {
    SessionController::new(ControllerOptions::new(domain, candidates)).unwrap()
}

/// `count` members of `candidate`.
fn target(revision: u64, candidate: &str, count: usize) -> SessionTarget {
    either(revision, &[candidate], count)
}

/// `count` members of any of `candidates`.
fn either(revision: u64, candidates: &[&str], count: usize) -> SessionTarget {
    SessionTarget {
        revision,
        groups: vec![GroupTarget {
            max_replace_batch: None,
            id: "main".into(),
            quotas: vec![MemberQuota {
                affinity: None,
                primary_percent: 0,
                id: "q".into(),
                count,
                directions: Directions::BOTH,
                candidates: candidates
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
        ..SessionTarget::default()
    }
}

fn claim(candidate: &str, pipes: &[PipeId]) -> MemberClaim {
    MemberClaim::new(candidate, pipes.iter().copied())
}

fn keep(candidate: &str, pipes: &[PipeId]) -> MemberClaim {
    claim(candidate, pipes).with_keep(true)
}

fn replace(members: Vec<MemberId>) -> Vec<ReplaceIntent> {
    vec![ReplaceIntent {
        id: "replace".into(),
        members,
        min_epoch: 0,
        observations: Vec::new(),
        avoid: Vec::new(),
    }]
}

/// Dials that never finish.
fn hanging(id: &str) -> Candidate {
    let opener = CarrierOpener::new(|_| std::future::pending::<OpenedCarriers>());
    Candidate::new(id, CarrierKind::Streaming, opener)
}

fn owned(pipes: &[PipeId], candidate: &str) -> (Vec<PipeId>, Option<String>) {
    (pipes.to_vec(), Some(candidate.to_owned()))
}

#[track_caller]
fn refused<T>(result: Result<T, ControllerError>, expected: &ControllerError) {
    let error = result.err().expect("the claim held");
    assert_eq!(format!("{error:?}"), format!("{expected:?}"));
}

const UNKNOWN: ControllerError = ControllerError::Pipe(PipeError::UnknownPipe);
const PENDING: ControllerError = ControllerError::Change(ChangeError::Capacity);
const KIND: ControllerError = ControllerError::Invalid("claimed pipe has another carrier");
const LAYOUT: ControllerError =
    ControllerError::Invalid("claimed pipes do not match the candidate layout");
const TWICE: ControllerError = ControllerError::Invalid("claims name a pipe twice");
const EMPTY: ControllerError = ControllerError::Invalid("claim names no pipe");
const UNAVAILABLE: ControllerError =
    ControllerError::Invalid("claimed member is not confirmed and available");
const PEER: ControllerError = ControllerError::Invalid("claimed pipe was joined by the peer");
const PART: ControllerError = ControllerError::Invalid("claim names only a part of a member");
const DRAINING: ControllerError = ControllerError::Invalid("member is draining");
const OTHER: ControllerError =
    ControllerError::Invalid("claimed pipe belongs to another candidate");

#[tokio::test(start_paused = true)]
async fn claims_at_binding_fill_the_quota_and_drain_with_it() {
    let net = Net::new().await;
    let added = net.add(PipeDirection::Bidi).await;
    let control = net
        .controller("claims-at-binding")
        .manage(
            &net.client,
            target(1, "a", 2),
            &[claim("a", &[ZERO]), claim("a", &[added])],
        )
        .unwrap();
    assert_eq!(
        net.settled().await,
        [owned(&[ZERO], "a"), owned(&[added], "a")]
    );
    assert_eq!(control.snapshot().deficits, []);
    control.set_target(target(2, "a", 1)).unwrap();
    assert_eq!(net.settled().await.len(), 1);
    assert_eq!(net.dialed(), NONE);
}

#[tokio::test(start_paused = true)]
async fn a_live_claim_counts_and_drains_with_its_candidate() {
    let net = Net::new().await;
    let control = net
        .controller("claims-live")
        .manage(&net.client, target(1, "a", 1), &[claim("a", &[ZERO])])
        .unwrap();
    let added = net.add(PipeDirection::Bidi).await;
    control.claim(&claim("a", &[added])).unwrap();
    control.set_target(target(2, "a", 2)).unwrap();
    assert_eq!(
        net.settled().await,
        [owned(&[ZERO], "a"), owned(&[added], "a")]
    );
    assert_eq!(net.dialed(), NONE);
    control.set_target(target(3, "b", 1)).unwrap();
    let left = net.settled().await;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].1.as_deref(), Some("b"));
    assert_eq!(net.dialed(), ["b"]);
}

/// The claim itself wakes the planner: a surplus member drains without any
/// other change.
#[tokio::test(start_paused = true)]
async fn a_claim_beyond_the_quota_drains_one_member() {
    let net = Net::new().await;
    let control = net
        .controller("claims-surplus")
        .manage(&net.client, target(1, "a", 1), &[claim("a", &[ZERO])])
        .unwrap();
    let added = net.add(PipeDirection::Bidi).await;
    assert_eq!(net.settled().await.len(), 2);
    control.claim(&claim("a", &[added])).unwrap();
    assert_eq!(net.settled().await.len(), 1);
    assert_eq!(net.dialed(), NONE);
}

#[tokio::test(start_paused = true)]
async fn an_unclaimed_pipe_stays_with_the_host() {
    let net = Net::new().await;
    let added = net.add(PipeDirection::Bidi).await;
    let control = net
        .controller("claims-none")
        .manage(&net.client, target(1, "a", 2), &[claim("a", &[ZERO])])
        .unwrap();
    // It does not count: the controller dials the second member.
    assert_eq!(net.settled().await.len(), 3);
    assert_eq!(net.dialed(), ["a"]);
    for (revision, candidate, count) in [(2, "a", 1), (3, "b", 1), (4, "b", 0)] {
        control
            .set_target(target(revision, candidate, count))
            .unwrap();
        let left = net.settled().await;
        assert_eq!(left.len(), 1 + count, "revision {revision}");
        assert!(left.contains(&(vec![added], None)), "revision {revision}");
    }
}

fn hold(net: &Net, pipe: PipeId, held: bool) {
    let update = PipeUpdate {
        hold: Change::Set(held),
        ..PipeUpdate::default()
    };
    net.client.pipe(pipe).unwrap().update(&update).unwrap();
}

/// A held pipe is confirmed, so it can be claimed. It keeps its slot, whether
/// the host holds it before or after the claim: nothing is dialed for it.
#[tokio::test(start_paused = true)]
async fn a_held_member_keeps_its_slot() {
    let net = Net::new().await;
    let added = net.add(PipeDirection::Bidi).await;
    hold(&net, added, true);
    let control = net
        .controller("claims-held")
        .manage(
            &net.client,
            target(1, "a", 2),
            &[claim("a", &[ZERO]), claim("a", &[added])],
        )
        .unwrap();
    for held in [true, false, true] {
        hold(&net, added, held);
        assert_eq!(net.settled().await.len(), 2);
        assert_eq!(net.member_of(added).held.len(), usize::from(held));
        assert_eq!(control.snapshot().deficits, []);
    }
    assert_eq!(net.dialed(), NONE);
    // Beyond the quota it drains like any other.
    control.set_target(target(2, "a", 0)).unwrap();
    tokio::time::sleep(SETTLED).await;
    assert!(net.client.pipe(added).is_none());
}

#[tokio::test(start_paused = true)]
async fn two_pipes_become_one_member_with_the_earliest_identity() {
    let net = Net::new().await;
    let start = Instant::now();
    let out = net.add(PipeDirection::Out).await;
    let joined = Instant::now();
    assert_eq!(joined, start);
    tokio::time::sleep(Duration::from_secs(100)).await;
    let inward = net.add(PipeDirection::In).await;
    let (first, second) = (net.member_of(out).id, net.member_of(inward).id);
    assert!(first < second);
    let mut options = ControllerOptions::new("claims-merge", net.candidates());
    let cache = CarrierCache::default();
    options.cache = Some(cache.clone());
    let control = SessionController::new(options)
        .unwrap()
        .manage(&net.client, target(1, "split", 1), &[])
        .unwrap();
    // The order of the pipes does not matter.
    control.claim(&claim("split", &[inward, out])).unwrap();
    let member = net.member_of(out);
    assert_eq!(member, net.member_of(inward));
    assert_eq!(member.id, first);
    assert_eq!(member.expected, Directions::BOTH);
    assert!(member.complete);
    assert_eq!(net.settled().await.len(), 2);
    assert_eq!(net.dialed(), NONE);

    // The older pipe decides the age of the member.
    let mut aged = target(2, "split", 1);
    aged.groups[0].rotation.max_age = Some(Duration::from_secs(300));
    control.set_target(aged).unwrap();
    tokio::time::sleep_until(joined + Duration::from_secs(290)).await;
    assert_eq!(net.dialed(), NONE);
    tokio::time::sleep_until(joined + Duration::from_secs(301)).await;
    assert_eq!(net.dialed(), ["split"]);

    // Both pipes drain together, and nothing counts as a fault.
    tokio::time::sleep(SETTLED).await;
    assert!(net.client.pipe(out).is_none() && net.client.pipe(inward).is_none());
    assert_eq!(net.members().len(), 2);
    let metrics = cache.retry_metrics("split", CarrierKind::Streaming, "");
    assert_eq!(metrics.faults, 0);
}

/// Every refusal, at the binding and on a live handle, leaves the members as
/// they were.
#[tokio::test(start_paused = true)]
async fn a_claim_that_does_not_hold_changes_nothing() {
    let net = Net::new().await;
    let plain = net.add(PipeDirection::Bidi).await;
    let out = net.add(PipeDirection::Out).await;
    let inward = net.add(PipeDirection::In).await;
    let other_kind = carrier(&net.listener).with_carrier(CarrierKind::WebSocket);
    let other_kind = net.add_carrier(other_kind, PipeDirection::Bidi).await;
    let other_variant = carrier(&net.listener).with_variant("tls");
    let other_variant = net.add_carrier(other_variant, PipeDirection::Bidi).await;

    // The far end of this carrier never answers the join.
    let (near, _silent) = tokio::io::duplex(256 * 1024);
    let near = PipeIo::new(near).with_carrier(CarrierKind::Streaming);
    let client = net.client.clone();
    tokio::spawn(async move { client.add_pipe(near, PipeOptions::new()).await });
    tokio::time::sleep(Duration::from_millis(1)).await;
    let joining = net.members().pop().unwrap();
    assert!(!joining.complete);
    let pending = joining.pipes[0];

    let unknown = PipeId::new(1 << 20);
    let rows = [
        (
            claim("none", &[plain]),
            ControllerError::NoEligibleCandidate,
        ),
        (claim("a", &[]), EMPTY),
        (claim("a", &[unknown]), UNKNOWN),
        (claim("a", &[pending]), UNAVAILABLE),
        (claim("a", &[other_kind]), KIND),
        (claim("a", &[other_variant]), KIND),
        (claim("a", &[out]), LAYOUT),
        (claim("a", &[plain, ZERO]), LAYOUT),
        (claim("split", &[out]), LAYOUT),
        (claim("split", &[plain, out]), LAYOUT),
        (claim("split", &[out, out]), TWICE),
    ];
    let before = net.members();
    let ctl = net.controller("claims-refused");
    for (row, reason) in &rows {
        // A valid claim first: it must not take effect either.
        let claims = [claim("b", &[ZERO]), row.clone()];
        let claims = if row.pipes.contains(&ZERO) {
            &claims[1..]
        } else {
            &claims[..]
        };
        refused(
            ctl.manage(&net.client, SessionTarget::default(), claims),
            reason,
        );
        assert_eq!(net.members(), before, "{reason:?}");
    }
    refused(
        ctl.manage(
            &net.client,
            SessionTarget::default(),
            &[claim("a", &[plain]), claim("b", &[plain])],
        ),
        &TWICE,
    );
    assert_eq!(net.members(), before);

    // The session can still be bound.
    let control = ctl
        .manage(
            &net.client,
            SessionTarget::default(),
            &[claim("a", &[plain])],
        )
        .unwrap();
    let before = net.members();
    for (row, reason) in &rows {
        refused(control.claim(row), reason);
        assert_eq!(net.members(), before, "{reason:?}");
    }
    refused(control.claim(&claim("b", &[plain])), &OTHER);
    assert_eq!(net.members(), before);
    control.claim(&claim("split", &[inward, out])).unwrap();
    refused(control.claim(&claim("split", &[out])), &LAYOUT);

    net.client.pipe(other_kind).unwrap().close().unwrap();
    for pipe in [plain, ZERO] {
        net.client.pipe(pipe).unwrap().close().unwrap();
        assert!(net.member_of(pipe).draining);
    }
    refused(control.claim(&claim("a", &[ZERO])), &UNAVAILABLE);
    // A claim in force holds in any state.
    let before = net.members();
    control.claim(&claim("a", &[plain])).unwrap();
    assert_eq!(net.members(), before);
}

/// The peer's pipes belong to its controller; the first pipe is claimable at
/// both ends.
#[tokio::test(start_paused = true)]
async fn only_the_first_pipe_is_claimable_at_both_ends() {
    let net = Net::new().await;
    let added = net.add(PipeDirection::Bidi).await;
    let accepted = Candidate::new(
        "a",
        CarrierKind::Streaming,
        CarrierOpener::single(|_| async { unreachable!("nothing is missing") }),
    );
    let control = controller("claims-server", vec![accepted])
        .manage(&net.server, SessionTarget::default(), &[])
        .unwrap();
    refused(control.claim(&claim("a", &[added])), &PEER);
    control.claim(&claim("a", &[ZERO])).unwrap();
}

/// Adds a member of `layout` through a change of the host and leaves the
/// change uncommitted.
async fn begin(net: &Net, layout: &[Directions], drain: Vec<MemberId>) -> zmux::CapacityChange {
    begin_as(net, None, layout, drain).await
}

async fn begin_as(
    net: &Net,
    candidate: Option<&str>,
    layout: &[Directions],
    drain: Vec<MemberId>,
) -> zmux::CapacityChange {
    let mut request = ChangeRequest::new(&net.client.snapshot().capacity, Duration::from_secs(30));
    request.add.push(MemberSpec {
        candidate: candidate.map(Into::into),
        attachments: layout
            .iter()
            .map(|&d| AttachmentSpec::new(d, PipeOptions::new()))
            .collect(),
    });
    request.drain = drain;
    let change = net.client.membership().begin_change(request).unwrap();
    let carriers = layout.iter().map(|_| carrier(&net.listener)).collect();
    let attempt = change
        .start_member(0, CarrierOpener::prepared(carriers))
        .unwrap();
    assert_eq!(attempt.wait().await.reason, AttemptReason::Confirmed);
    change
}

#[tokio::test(start_paused = true)]
async fn a_part_of_a_member_cannot_be_claimed() {
    let net = Net::new().await;
    let change = begin(&net, &[Directions::BOTH; 2], Vec::new()).await;
    change.commit().unwrap();
    let member = net.members().pop().unwrap();
    assert_eq!(member.pipes.len(), 2);
    let wide = net.candidate("wide", &[Directions::BOTH; 2]);
    let ctl = controller(
        "claims-part",
        vec![net.candidate("a", &[Directions::BOTH]), wide],
    );
    let control = ctl
        .manage(&net.client, SessionTarget::default(), &[])
        .unwrap();
    let (one, other) = (member.pipes[0], member.pipes[1]);
    for claims in [claim("a", &[one]), claim("wide", &[one, ZERO])] {
        refused(control.claim(&claims), &PART);
    }
    assert_eq!(net.member_of(one), member);
    control.claim(&claim("a", &[ZERO])).unwrap();
    let added = net.add(PipeDirection::Bidi).await;
    refused(control.claim(&claim("wide", &[added, ZERO])), &OTHER);
    control.claim(&claim("wide", &[other, one])).unwrap();
    assert_eq!(net.member_of(one).id, member.id);
    assert!(net.member_of(one).complete);

    // A member that lost a pipe takes no other one in its place.
    net.client.pipe(other).unwrap().abort().unwrap();
    tokio::time::sleep(SETTLED).await;
    assert_eq!(net.member_of(one).pipes, [one]);
    refused(
        control.claim(&claim("wide", &[one, added])),
        &ControllerError::Invalid("claim extends a member that has its candidate"),
    );
    assert_eq!(net.member_of(added).candidate, None);
}

/// An uncommitted change keeps the members it drains and the ones it added,
/// which it may roll back.
#[tokio::test(start_paused = true)]
async fn an_unfinished_change_keeps_its_members() {
    let net = Net::new().await;
    let ctl = net.controller("claims-changes");
    let base = net.member_of(ZERO).id;
    let change = begin(&net, &[Directions::BOTH], vec![base]).await;
    let before = net.members();
    let added = before.last().unwrap().pipes[0];
    for pipe in [ZERO, added] {
        let claims = [claim("a", &[pipe])];
        refused(
            ctl.manage(&net.client, SessionTarget::default(), &claims),
            &PENDING,
        );
    }
    let control = ctl
        .manage(&net.client, SessionTarget::default(), &[])
        .unwrap();
    for pipe in [ZERO, added] {
        refused(control.claim(&claim("a", &[pipe])), &PENDING);
    }
    // A change of the host is not withdrawn by a takeover.
    let successor = net.controller("claims-changes-next");
    for pipe in [ZERO, added] {
        let claims = [claim("a", &[pipe])];
        refused(
            successor.take_over(&control, SessionTarget::default(), &claims),
            &PENDING,
        );
    }
    assert_eq!(net.members(), before);
    change.cancel();
    control.claim(&claim("a", &[ZERO])).unwrap();

    // A claim in force changes nothing, so no change is in its way.
    let change = begin(&net, &[Directions::BOTH], vec![base]).await;
    control.claim(&claim("a", &[ZERO])).unwrap();
    let added = net.members().last().unwrap().pipes[0];
    // The replacement settles before the change may drain the old member.
    tokio::time::sleep(Duration::from_secs(15)).await;
    change.commit().unwrap();
    control.claim(&claim("a", &[added])).unwrap();
}

/// A claim leaves the attempt for the same quota running; the member it adds
/// beyond the quota drains.
#[tokio::test(start_paused = true)]
async fn a_claim_leaves_a_running_attempt_alone() {
    let net = Net::new().await;
    let added = net.add(PipeDirection::Bidi).await;
    let (listener, dials) = (net.listener.clone(), net.dials.clone());
    let slow = Candidate::new(
        "a",
        CarrierKind::Streaming,
        CarrierOpener::single(move |_| {
            dials.lock().unwrap().push(("a", Instant::now()));
            let near = carrier(&listener);
            async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(near)
            }
        }),
    );
    let control = controller("claims-attempt", vec![slow])
        .manage(&net.client, target(1, "a", 2), &[claim("a", &[ZERO])])
        .unwrap();
    let mut view = control.subscribe();
    view.wait_for(|s| !s.attempts.is_empty()).await.unwrap();
    control.claim(&claim("a", &[added])).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(control.snapshot().attempts.len(), 1);
    assert_eq!(net.settled().await.len(), 2);
    assert_eq!(net.dialed(), ["a"]);
}

/// The directions the topology takes from the candidate stop serving on every
/// claimed pipe.
#[tokio::test(start_paused = true)]
async fn a_claimed_pipe_follows_the_topology_of_its_candidate() {
    let net = Net::new().await;
    let out = net.add(PipeDirection::Out).await;
    let inward = net.add(PipeDirection::In).await;
    let mut policy = net.client.membership().session_policy();
    policy.revision += 1;
    let excluded = DirectionExclusion {
        send: true,
        receive: false,
    };
    policy.candidate_exclusions = Some(Arc::new([("split".into(), excluded)].into()));
    net.client.membership().set_session_policy(policy).unwrap();
    let control = net
        .controller("claims-topology")
        .manage(&net.client, SessionTarget::default(), &[])
        .unwrap();
    control.claim(&claim("split", &[out, inward])).unwrap();
    let member = net.member_of(out);
    assert_eq!(member.expected, Directions::BOTH);
    assert_eq!(member.covered, Directions::RECEIVE);
}

/// A target may go as far as the limits in force, also past those the session
/// started with.
#[tokio::test(start_paused = true)]
async fn a_controller_grows_past_the_opening_limits() {
    let net = Net::new().await;
    let control = net
        .controller("claims-growth")
        .manage(&net.client, SessionTarget::default(), &[])
        .unwrap();
    let limit = net
        .client
        .membership()
        .session_policy()
        .limits
        .attachment_limit();
    refused(
        control.set_target(target(1, "a", limit + 4)),
        &ControllerError::Invalid("quotas exceed the attachment limit"),
    );
    for session in [&net.server, &net.client] {
        let mut policy = session.membership().session_policy();
        policy.revision += 1;
        policy.limits.steady_attachments = u32::try_from(limit).unwrap() + 5;
        session.membership().set_session_policy(policy).unwrap();
    }
    control.set_target(target(1, "a", limit + 4)).unwrap();
    // The bootstrap member belongs to no candidate.
    assert_eq!(net.settled().await.len(), limit + 5);
    assert_eq!(net.dialed().len(), limit + 4);
}

#[tokio::test(start_paused = true)]
async fn takeover_applies_its_claims_or_keeps_the_binding() {
    let net = Net::new().await;
    let added = net.add(PipeDirection::Bidi).await;
    // The first controller dials the replacement of the added pipe, and never
    // gets there.
    let mut replacing = target(1, "a", 2);
    replacing.replace = replace(vec![net.member_of(added).id]);
    let old = controller("claims-takeover-old", vec![hanging("a")])
        .manage(&net.client, replacing, &[claim("a", &[ZERO])])
        .unwrap();
    let drains = |control: &SessionControl| {
        matches!(
            control.claim(&claim("a", &[added])),
            Err(ControllerError::Change(ChangeError::Capacity))
        )
    };
    old.subscribe()
        .wait_for(|s| !s.attempts.is_empty())
        .await
        .unwrap();
    assert!(drains(&old), "the replacement holds the added pipe");

    let successor = net.controller("claims-takeover-next");
    let before = net.members();
    refused(
        successor.take_over(
            &old,
            target(2, "a", 2),
            &[claim("a", &[added]), claim("none", &[ZERO])],
        ),
        &ControllerError::NoEligibleCandidate,
    );
    assert_eq!(net.members(), before);
    assert!(drains(&old), "the old binding goes on with its change");

    // The takeover withdraws that change, so the claim holds.
    let new = successor
        .take_over(&old, target(2, "a", 2), &[claim("a", &[added])])
        .unwrap();
    assert_eq!(
        net.settled().await,
        [owned(&[ZERO], "a"), owned(&[added], "a")]
    );
    assert_eq!(net.dialed(), NONE);
    assert!(matches!(
        old.claim(&claim("a", &[added])),
        Err(ControllerError::StaleBinding)
    ));
    assert_eq!(new.snapshot().deficits, []);
}

#[tokio::test(start_paused = true)]
async fn repeating_a_claim_changes_nothing_and_a_released_handle_is_stale() {
    let net = Net::new().await;
    let added = net.add(PipeDirection::Bidi).await;
    let ctl = net.controller("claims-repeated");
    let control = ctl
        .manage(&net.client, SessionTarget::default(), &[])
        .unwrap();
    let claims = claim("a", &[added]);
    control.claim(&claims).unwrap();
    tokio::time::sleep(SETTLED).await;
    let before = net.client.snapshot().capacity;
    control.claim(&claims).unwrap();
    assert_eq!(net.client.snapshot().capacity, before);
    control.release().unwrap();
    assert!(matches!(
        control.claim(&claims),
        Err(ControllerError::StaleBinding)
    ));
    // A new binding may repeat it too.
    ctl.manage(&net.client, SessionTarget::default(), &[claims])
        .unwrap();
    assert_eq!(net.members(), before.members);
}

/// A surplus drains managed members, and a kept one stays whatever the
/// target wants.
#[tokio::test(start_paused = true)]
async fn a_kept_member_counts_and_is_never_surplus() {
    let net = Net::new().await;
    let second = net.add(PipeDirection::Bidi).await;
    let last = net.add(PipeDirection::Bidi).await;
    let claims = [
        claim("a", &[ZERO]),
        claim("a", &[second]),
        keep("a", &[last]),
    ];
    let control = net
        .controller("keep-surplus")
        .manage(&net.client, target(1, "a", 3), &claims)
        .unwrap();
    assert!(net.member_of(last).kept && !net.member_of(second).kept);
    assert_eq!(net.settled().await.len(), 3);
    control.set_target(target(2, "a", 2)).unwrap();
    let left = net.settled().await;
    assert_eq!(left.len(), 2);
    assert!(left.contains(&owned(&[last], "a")));

    let other = left.iter().find(|m| m.0 != [last]).unwrap().0[0];
    control.claim(&keep("a", &[other])).unwrap();
    for (revision, candidate, count) in [(3, "a", 1), (4, "a", 0), (5, "b", 0)] {
        control
            .set_target(target(revision, candidate, count))
            .unwrap();
        assert_eq!(net.settled().await, left, "revision {revision}");
    }
    assert_eq!(net.dialed(), NONE);
    // The controller drains it again once it may.
    control.claim(&claim("a", &[last])).unwrap();
    assert_eq!(net.settled().await, [owned(&[other], "a")]);
}

#[tokio::test(start_paused = true)]
async fn rotation_leaves_a_kept_member() {
    let net = Net::new().await;
    let mut aged = target(1, "a", 1);
    aged.groups[0].rotation.max_age = Some(Duration::from_secs(100));
    let control = net
        .controller("keep-rotation")
        .manage(&net.client, aged, &[keep("a", &[ZERO])])
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1000)).await;
    assert_eq!(net.settled().await, [owned(&[ZERO], "a")]);
    assert_eq!(net.dialed(), NONE);
    control.claim(&claim("a", &[ZERO])).unwrap();
    let left = net.settled().await;
    assert_eq!(net.dialed(), ["a"]);
    assert!(left.len() == 1 && left[0].0 != [ZERO]);
}

/// Candidates of which "a" is proven better than "b".
fn upgradable(options: &mut ControllerOptions, net: &Net) {
    let cache = CarrierCache::default();
    for (id, outcome) in [("a", CacheOutcome::Usable), ("b", CacheOutcome::Failed)] {
        let source = cache.register_report_source(id, CarrierKind::Streaming, "");
        for sequence in 1..=30 {
            let seen = CarrierObservation::default();
            cache.report_from(&source, sequence, outcome, seen).unwrap();
        }
    }
    options.candidates = vec![
        net.candidate("a", &[Directions::BOTH]),
        net.candidate("b", &[Directions::BOTH]).with_tier(1),
    ];
    options.cache = Some(cache);
    options.choice = ChoicePolicy::D160;
}

/// A candidate proven better replaces a member only once it is not kept.
#[tokio::test(start_paused = true)]
async fn an_upgrade_leaves_a_kept_member() {
    let net = Net::new().await;
    let mut options = ControllerOptions::new("keep-upgrade", Vec::new());
    upgradable(&mut options, &net);
    let control = SessionController::new(options)
        .unwrap()
        .manage(
            &net.client,
            either(1, &["a", "b"], 1),
            &[keep("b", &[ZERO])],
        )
        .unwrap();
    assert_eq!(net.settled().await, [owned(&[ZERO], "b")]);
    assert_eq!(net.dialed(), NONE);
    control.claim(&claim("b", &[ZERO])).unwrap();
    assert_eq!(net.settled().await[0].1.as_deref(), Some("a"));
    assert_eq!(net.dialed(), ["a"]);
}

/// Neither the return to a better candidate nor the convergence on the
/// anchor replaces a kept member.
#[tokio::test(start_paused = true)]
async fn affinity_leaves_a_kept_member() {
    let affine = |revision, count| {
        let mut target = either(revision, &["a", "b"], count);
        target.groups[0].quotas[0].affinity = Some(QuotaAffinity {
            return_hold: Some(ReturnHold::After(Duration::ZERO)),
        });
        target
    };
    let net = Net::new().await;
    let control = net
        .controller("keep-return")
        .manage(&net.client, affine(1, 1), &[keep("b", &[ZERO])])
        .unwrap();
    assert_eq!(net.settled().await, [owned(&[ZERO], "b")]);
    assert_eq!(net.dialed(), NONE);
    control.claim(&claim("b", &[ZERO])).unwrap();
    let left = net.settled().await;
    assert_eq!(left[0].1.as_deref(), Some("a"));
    assert_eq!((left.len(), net.dialed()), (1, vec!["a"]));

    let net = Net::new().await;
    let second = net.add(PipeDirection::Bidi).await;
    let foreign = net.add(PipeDirection::Bidi).await;
    let claims = [
        claim("a", &[ZERO]),
        claim("a", &[second]),
        keep("b", &[foreign]),
    ];
    let control = net
        .controller("keep-converge")
        .manage(&net.client, affine(1, 3), &claims)
        .unwrap();
    assert_eq!(net.settled().await.len(), 3);
    assert_eq!(net.dialed(), NONE);
    control.claim(&claim("b", &[foreign])).unwrap();
    let left = net.settled().await;
    assert!(left.len() == 3 && left.iter().all(|m| m.1.as_deref() == Some("a")));
    assert_eq!(net.dialed(), ["a"]);
}

/// Only the host retires a kept member: its loss is made good, and an intent
/// that names it replaces it before it closes.
#[tokio::test(start_paused = true)]
async fn the_host_retires_a_kept_member() {
    let net = Net::new().await;
    let kept = net.add(PipeDirection::Bidi).await;
    let claims = [claim("a", &[ZERO]), keep("a", &[kept])];
    let control = net
        .controller("keep-retire")
        .manage(&net.client, target(1, "a", 2), &claims)
        .unwrap();
    net.client.pipe(kept).unwrap().abort().unwrap();
    let left = net.settled().await;
    assert_eq!((left.len(), net.dialed()), (2, vec!["a"]));

    control.claim(&keep("a", &[ZERO])).unwrap();
    let mut replacing = target(2, "a", 2);
    replacing.replace = replace(vec![net.member_of(ZERO).id]);
    control.set_target(replacing).unwrap();
    let mut view = control.subscribe();
    view.wait_for(|_| net.members().len() == 3).await.unwrap();
    assert!(!net.member_of(ZERO).draining);
    assert_eq!(net.settled().await.len(), 2);
    assert!(net.client.pipe(ZERO).is_none());
    assert_eq!(net.dialed(), ["a", "a"]);
}

#[tokio::test(start_paused = true)]
async fn an_unclaimed_member_returns_to_the_host() {
    let net = Net::new().await;
    let added = net.add(PipeDirection::Bidi).await;
    let mut options = ControllerOptions::new("unclaim", net.candidates());
    let cache = CarrierCache::default();
    options.cache = Some(cache.clone());
    let claims = [claim("a", &[ZERO]), keep("a", &[added])];
    let control = SessionController::new(options)
        .unwrap()
        .manage(&net.client, target(1, "a", 2), &claims)
        .unwrap();
    assert_eq!(net.settled().await.len(), 2);
    let before = net.member_of(added);
    let options = net.client.pipe(added).unwrap().options();
    control.unclaim(before.id).unwrap();
    let after = net.member_of(added);
    let mut expected = before.clone();
    (expected.candidate, expected.kept) = (None, false);
    assert_eq!(after, expected);
    // The quota is filled again, and the pipe is out of the controller's reach.
    assert_eq!(net.settled().await.len(), 3);
    assert_eq!(net.dialed(), ["a"]);
    assert_eq!(net.member_of(added), after);
    let now = net.client.pipe(added).unwrap().options();
    assert_eq!(format!("{now:?}"), format!("{options:?}"));

    // The host's already.
    let state = net.client.snapshot().capacity;
    control.unclaim(before.id).unwrap();
    assert_eq!(net.client.snapshot().capacity, state);

    // Its fate is no longer the candidate's.
    control.claim(&claim("a", &[added])).unwrap();
    assert_eq!(net.member_of(added).id, before.id);
    control.unclaim(before.id).unwrap();
    net.client.pipe(added).unwrap().abort().unwrap();
    tokio::time::sleep(SETTLED).await;
    let metrics = cache.retry_metrics("a", CarrierKind::Streaming, "");
    assert_eq!(metrics.faults, 0);

    refused(
        control.unclaim(before.id),
        &ControllerError::Change(ChangeError::UnknownMember(before.id)),
    );
    let first = net.member_of(ZERO).id;
    net.client.pipe(ZERO).unwrap().close().unwrap();
    refused(control.unclaim(first), &DRAINING);
    refused(control.claim(&keep("a", &[ZERO])), &DRAINING);
    control.claim(&claim("a", &[ZERO])).unwrap();
    control.release().unwrap();
    refused(control.unclaim(first), &ControllerError::StaleBinding);
}

/// The controller withdraws its own unfinished replacement of a member that
/// the host keeps or takes back.
#[tokio::test(start_paused = true)]
async fn keeping_and_unclaiming_withdraw_the_replacement() {
    for unclaim in [false, true] {
        let net = Net::new().await;
        let added = net.add(PipeDirection::Bidi).await;
        let mut aged = target(1, "a", 2);
        aged.groups[0].rotation.max_age = Some(Duration::from_secs(100));
        let claims = [claim("a", &[ZERO]), keep("a", &[added])];
        let control = controller(&format!("withdraw-{unclaim}"), vec![hanging("a")])
            .manage(&net.client, aged, &claims)
            .unwrap();
        let mut view = control.subscribe();
        view.wait_for(|s| !s.attempts.is_empty()).await.unwrap();
        let member = net.member_of(ZERO).id;
        if unclaim {
            control.unclaim(member).unwrap();
        } else {
            control.claim(&keep("a", &[ZERO])).unwrap();
        }
        let ended = |s: &zmux::control::ControllerSnapshot| s.last_attempt.is_some();
        let last = view.wait_for(ended).await.unwrap().last_attempt.clone();
        assert_eq!(last.unwrap().reason, AttemptReason::Cancelled);
        tokio::time::sleep(SETTLED).await;
        assert_eq!(net.member_of(ZERO).id, member);
        assert!(!net.member_of(ZERO).draining);
        // Only the open slot of the unclaimed member is dialed for.
        assert_eq!(control.snapshot().deficits.len(), usize::from(unclaim));
    }
}

/// A change of the host stays the host's: it refuses the calls that would
/// need it withdrawn, and outlives targets and bindings.
#[tokio::test(start_paused = true)]
async fn a_change_of_the_host_stays() {
    let net = Net::new().await;
    let control = net
        .controller("host-change")
        .manage(&net.client, SessionTarget::default(), &[keep("a", &[ZERO])])
        .unwrap();
    let base = net.member_of(ZERO).id;
    let change = begin_as(&net, Some("a"), &[Directions::BOTH], vec![base]).await;
    let added = net.members().pop().unwrap();
    refused(control.claim(&claim("a", &[ZERO])), &PENDING);
    refused(control.claim(&keep("a", &added.pipes)), &PENDING);
    for member in [base, added.id] {
        refused(control.unclaim(member), &PENDING);
    }
    // The same `keep` needs nothing withdrawn.
    control.claim(&keep("a", &[ZERO])).unwrap();

    control.set_target(either(3, &["a", "b"], 2)).unwrap();
    let successor = net
        .controller("host-change-next")
        .take_over(&control, target(4, "a", 2), &[])
        .unwrap();
    tokio::time::sleep(Duration::from_secs(20)).await;
    change.commit().unwrap();
    assert!(net.member_of(ZERO).draining);
    successor.unclaim(added.id).unwrap();
}

#[tokio::test(start_paused = true)]
async fn keep_outlives_the_binding() {
    let net = Net::new().await;
    let ctl = net.controller("keep-binding");
    let control = ctl
        .manage(&net.client, target(1, "a", 1), &[keep("a", &[ZERO])])
        .unwrap();
    control.release().unwrap();
    assert!(net.member_of(ZERO).kept);
    let control = ctl.manage(&net.client, target(2, "b", 0), &[]).unwrap();
    assert_eq!(net.settled().await, [owned(&[ZERO], "a")]);
    let control = net
        .controller("keep-binding-next")
        .take_over(&control, target(3, "b", 0), &[])
        .unwrap();
    assert_eq!(net.settled().await, [owned(&[ZERO], "a")]);
    // A binding can set it in the same step.
    let control = ctl
        .take_over(&control, target(4, "b", 0), &[claim("a", &[ZERO])])
        .unwrap();
    assert!(!net.member_of(ZERO).kept);
    control.claim(&keep("a", &[ZERO])).unwrap();
    let before = net.client.snapshot().capacity;
    control.claim(&keep("a", &[ZERO])).unwrap();
    assert_eq!(net.client.snapshot().capacity, before);
}

/// A claim-only candidate is filled by claims and never dialed: not for a
/// quota, not off an anchor, not to establish or recover a session.
#[tokio::test(start_paused = true)]
async fn a_claim_only_candidate_is_never_dialed() {
    let net = Net::new().await;
    let only = || Candidate::claim_only("only", CarrierKind::Streaming);
    assert!(only().opener().is_none());
    for affinity in [None, Some(QuotaAffinity::default())] {
        let added = net.add(PipeDirection::Bidi).await;
        let mut wanted = either(1, &["only", "a"], 1);
        wanted.groups[0].quotas[0].affinity = affinity;
        let candidates = vec![only(), net.candidate("a", &[Directions::BOTH])];
        let control = controller("claim-only", candidates)
            .manage(&net.client, wanted, &[claim("only", &[added])])
            .unwrap();
        tokio::time::sleep(SETTLED).await;
        assert_eq!(net.dialed(), NONE);
        net.client.pipe(added).unwrap().abort().unwrap();
        tokio::time::sleep(SETTLED).await;
        assert_eq!(net.dialed(), ["a"]);
        assert_eq!(control.snapshot().deficits, []);
        control.set_target(either(2, &["a"], 0)).unwrap();
        tokio::time::sleep(SETTLED).await;
        control.release().unwrap();
        control.done().await;
        net.dials.lock().unwrap().clear();
    }

    let lone = controller("claim-only-lone", vec![only()]);
    assert!(lone.open(config(), target(1, "only", 1)).await.is_err());
    let control = lone
        .manage(&net.client, target(1, "only", 2), &[claim("only", &[ZERO])])
        .unwrap();
    let blocked = |s: &zmux::control::ControllerSnapshot| {
        s.blocked == Some(ControllerBlock::NoEligibleCandidate) && s.next_retry.is_none()
    };
    let mut view = control.subscribe();
    view.wait_for(|s| s.deficits.len() == 1 && blocked(s))
        .await
        .unwrap();
    // The same in recovery. Nothing wakes the planner meanwhile.
    net.client.pipe(ZERO).unwrap().abort().unwrap();
    tokio::time::sleep(SETTLED).await;
    assert!(blocked(&view.borrow_and_update()));
    tokio::time::sleep(SETTLED).await;
    assert!(!view.has_changed().unwrap());
}

/// While a host replaces a member itself, its newcomer is beyond the quota:
/// nothing but the change of the host drains until it commits.
#[tokio::test(start_paused = true)]
async fn a_replacement_by_the_host_keeps_its_newcomer() {
    let net = Net::new().await;
    let second = net.add(PipeDirection::Bidi).await;
    let _control = net
        .controller("host-replaces")
        .manage(
            &net.client,
            target(1, "a", 2),
            &[claim("a", &[ZERO]), claim("a", &[second])],
        )
        .unwrap();
    let old = net.member_of(second).id;
    let change = begin_as(&net, Some("a"), &[Directions::BOTH], vec![old]).await;
    let newcomer = net.members().pop().unwrap().pipes;
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(net.members().len(), 3);
    assert!(net.members().iter().all(|m| !m.draining));
    change.commit().unwrap();
    let left = [owned(&[ZERO], "a"), owned(&newcomer, "a")];
    assert_eq!(net.settled().await, left);
    assert_eq!(net.dialed(), NONE);
}

/// A change that only drains holds the surplus of a lowered target too, and
/// its rollback alone lets the controller go on. An intent still applies.
#[tokio::test(start_paused = true)]
async fn a_drain_by_the_host_holds_the_surplus_until_it_ends() {
    for intent in [false, true] {
        let net = Net::new().await;
        let second = net.add(PipeDirection::Bidi).await;
        let third = net.add(PipeDirection::Bidi).await;
        let claims = [ZERO, second, third].map(|pipe| claim("a", &[pipe]));
        let control = net
            .controller("host-drains")
            .manage(&net.client, target(1, "a", 3), &claims)
            .unwrap();
        let capacity = net.client.snapshot().capacity;
        let mut request = ChangeRequest::new(&capacity, Duration::from_secs(60));
        request.drain = vec![net.member_of(third).id];
        let change = net.client.membership().begin_change(request).unwrap();
        let mut lowered = target(2, "a", 1);
        if intent {
            lowered.replace = replace(vec![net.member_of(second).id]);
        }
        control.set_target(lowered).unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
        let serving = net.members().iter().filter(|m| !m.draining).count();
        assert_eq!(serving, if intent { 2 } else { 3 });
        change.cancel();
        assert_eq!(net.settled().await.len(), 1);
        assert_eq!(net.dialed(), NONE);
    }
}

/// Rotation, an upgrade and affinity begin nothing during a host's change.
#[tokio::test(start_paused = true)]
async fn a_change_of_the_host_holds_replacements() {
    for case in ["rotation", "return", "upgrade"] {
        let net = Net::new().await;
        let mut options = ControllerOptions::new(case, net.candidates());
        let mut wanted = either(1, &["a", "b"], 1);
        let from = if case == "rotation" { "a" } else { "b" };
        match case {
            "rotation" => wanted.groups[0].rotation.max_age = Some(Duration::from_secs(100)),
            "return" => {
                wanted.groups[0].quotas[0].affinity = Some(QuotaAffinity {
                    return_hold: Some(ReturnHold::After(Duration::ZERO)),
                });
            }
            _ => upgradable(&mut options, &net),
        }
        tokio::time::sleep(Duration::from_secs(100)).await;
        let change = begin(&net, &[Directions::BOTH], Vec::new()).await;
        let _control = SessionController::new(options)
            .unwrap()
            .manage(&net.client, wanted, &[claim(from, &[ZERO])])
            .unwrap();
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(net.dialed(), NONE, "{case}");
        assert!(!net.member_of(ZERO).draining, "{case}");
        change.cancel();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(net.dialed(), ["a"], "{case}");

        // A replacement already under way goes on, and so does the host.
        let change = begin(&net, &[Directions::BOTH], Vec::new()).await;
        let added = net.members().pop().unwrap().id;
        tokio::time::sleep(Duration::from_secs(7)).await;
        assert!(net.members().iter().all(|m| m.pipes != [ZERO]), "{case}");
        change.commit().unwrap();
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert!(net.members().iter().any(|m| m.id == added), "{case}");
        assert_eq!(net.members().len(), 2, "{case}");
        assert_eq!(net.dialed(), ["a"], "{case}");
    }
}

/// A member that is suspect when it is bound is observed from the binding
/// on: a fault after its recovery counts, with nothing attached or claimed
/// in between.
#[tokio::test(start_paused = true)]
async fn a_member_suspect_at_the_binding_is_observed() {
    let net = Net::new().await;
    // The relay stops reading while `open` is false and breaks when it drops.
    let (open, gate) = tokio::sync::watch::channel(true);
    let (near, mut inner) = tokio::io::duplex(256 * 1024);
    let (mut outer, far) = tokio::io::duplex(256 * 1024);
    let listener = net.listener.clone();
    tokio::spawn(async move {
        let hint = PipeHint::from_peer(([127, 0, 0, 1], 0).into());
        let far = PipeIo::new(far).with_carrier(CarrierKind::Streaming);
        let _ = listener.handle_pipe(far, hint).await;
    });
    tokio::spawn(async move {
        let mut gate = gate;
        loop {
            if gate.wait_for(|&open| open).await.is_err() {
                return;
            }
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut inner, &mut outer) => return,
                changed = gate.changed() => if changed.is_err() { return },
            }
        }
    });
    // Neither end may give the stalled pipe up: the first probe of either can come first.
    let liveness = PipeLiveness {
        dead_timeout: Inherit::Set(DeadTimeout::Off),
        ..PipeLiveness::default()
    };
    let options = PipeOptions::new().with_liveness(liveness);
    let near = PipeIo::new(near).with_carrier(CarrierKind::Streaming);
    let pipe = net.client.add_pipe(near, options).await.unwrap().id();
    let update = PipeUpdate {
        liveness: Change::Set(liveness),
        ..PipeUpdate::default()
    };
    net.server.pipe(pipe).unwrap().update(&update).unwrap();

    let cache = CarrierCache::default();
    let mut options = ControllerOptions::new("suspect", net.candidates());
    options.cache = Some(cache.clone());
    let ctl = SessionController::new(options).unwrap();
    ctl.manage(
        &net.client,
        SessionTarget::default(),
        &[claim("a", &[pipe])],
    )
    .unwrap()
    .release()
    .unwrap();
    open.send_replace(false);
    while net.member_of(pipe).complete {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let _control = ctl
        .manage(&net.client, SessionTarget::default(), &[])
        .unwrap();
    open.send_replace(true);
    tokio::time::sleep(SETTLED).await;
    assert!(net.member_of(pipe).complete);
    let faults = || cache.retry_metrics("a", CarrierKind::Streaming, "").faults;
    assert_eq!(faults(), 0);
    drop(open);
    tokio::time::sleep(SETTLED).await;
    assert_eq!(faults(), 1);
}
