//! Dials that nobody answers, as on a network that is gone: a session whose
//! pipes are lost keeps dialing beside them, sparsely, and returns soon after
//! the network does. The clock is paused.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;
use zmux::control::{
    Candidate, CarrierCache, CarrierCacheConfig, ControllerOptions, GroupTarget, MemberQuota,
    RotationPolicy, SessionController, SessionTarget, TargetCandidate,
};
use zmux::{
    AttachmentSpec, CarrierKind, CarrierOpener, Config, Directions, Listener, ListenerConfig,
    PipeAuth, PipeHint, PipeIo, PipeOptions, Session,
};

const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn config(grace: Duration) -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 6;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"silent-dials-psk-0123456789abcde")),
        end_to_end: true,
        ..Default::default()
    };
    c.timeouts.max_idle_timeout = None;
    c.multipath.resume_timeout = Some(grace);
    c
}

/// A network whose dials are not answered when they begin while it is dark:
/// they stay silent, as a connection attempt whose packets are dropped does.
#[derive(Clone)]
struct Net {
    listener: Listener,
    state: Arc<Mutex<NetState>>,
    /// A silent dial ends this much later whether it is needed or not, with
    /// a pipe.
    deaf: Option<Duration>,
}

#[derive(Default)]
struct NetState {
    dark: bool,
    takes: Duration,
    dials: Vec<Instant>,
    open: usize,
    most: usize,
    late: Vec<tokio::io::DuplexStream>,
}

struct Running(Arc<Mutex<NetState>>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.lock().unwrap().open -= 1;
    }
}

impl Net {
    fn new(listener: &Listener, dark: bool, takes: Duration) -> Self {
        Self {
            listener: listener.clone(),
            state: Arc::new(Mutex::new(NetState {
                dark,
                takes,
                ..NetState::default()
            })),
            deaf: None,
        }
    }

    fn set(&self, dark: bool, takes: Duration) {
        let mut s = self.state.lock().unwrap();
        (s.dark, s.takes) = (dark, takes);
    }

    fn dials(&self) -> Vec<Instant> {
        self.state.lock().unwrap().dials.clone()
    }

    fn most(&self) -> usize {
        self.state.lock().unwrap().most
    }

    fn carrier(&self) -> PipeIo {
        let (near, far) = tokio::io::duplex(256 * 1024);
        let listener = self.listener.clone();
        tokio::spawn(async move {
            let hint = PipeHint::from_peer(([127, 0, 0, 1], 0).into());
            let _ = listener.handle_pipe(PipeIo::new(far), hint).await;
        });
        PipeIo::new(near)
    }

    fn opener(&self) -> CarrierOpener {
        let net = self.clone();
        let opener = CarrierOpener::new(move |_| {
            let net = net.clone();
            let (dark, takes) = {
                let mut s = net.state.lock().unwrap();
                s.dials.push(Instant::now());
                s.open += 1;
                (s.dark, s.takes)
            };
            let running = Running(net.state.clone());
            async move {
                let _running = running;
                let state = net.state.clone();
                tokio::spawn(async move {
                    // The one it takes the place of has ended.
                    tokio::time::sleep(ms(1)).await;
                    let mut s = state.lock().unwrap();
                    s.most = s.most.max(s.open);
                });
                if !dark {
                    tokio::time::sleep(takes).await;
                    return zmux::OpenedCarriers::ready(vec![net.carrier()]);
                }
                let Some(deaf) = net.deaf else {
                    return std::future::pending().await;
                };
                tokio::time::sleep(deaf).await;
                let (near, far) = tokio::io::duplex(1024);
                net.state.lock().unwrap().late.push(far);
                zmux::OpenedCarriers::ready(vec![PipeIo::new(near)])
            }
        });
        if self.deaf.is_some() {
            opener.until_return()
        } else {
            opener
        }
    }

    fn candidate(&self, id: &str) -> Candidate {
        Candidate::new(id, CarrierKind::Streaming, self.opener())
            .with_cache_key(id)
            .with_layout(vec![AttachmentSpec::new(
                Directions::BOTH,
                PipeOptions::new(),
            )])
    }
}

fn listener(grace: Duration) -> Listener {
    Listener::new(config(grace), ListenerConfig::default()).unwrap()
}

fn cache() -> CarrierCache {
    CarrierCache::new(CarrierCacheConfig::default()).unwrap()
}

/// A name no other controller of the process has.
fn name(prefix: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("{prefix}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

fn controller(cache: &CarrierCache, candidates: Vec<Candidate>) -> SessionController {
    let mut options = ControllerOptions::new(name("silent-dials"), candidates);
    options.cache = Some(cache.clone());
    SessionController::new(options).unwrap()
}

/// A client whose first pipe does not come from a candidate, and its server.
async fn connect(net: &Net, grace: Duration) -> (Session, Session) {
    let client = Session::start(net.carrier(), zmux::Role::Client, config(grace))
        .await
        .unwrap();
    let server = net.listener.accept().await.unwrap();
    (client, server)
}

struct Rig {
    client: Session,
    server: Session,
    cache: CarrierCache,
    controller: SessionController,
    _control: zmux::control::SessionControl,
}

/// A session whose only candidate "a" dials `net`.
async fn rig(net: &Net, grace: Duration) -> Rig {
    let (client, server) = connect(net, grace).await;
    let cache = cache();
    let controller = controller(&cache, vec![net.candidate("a")]);
    let control = controller
        .manage(&client, SessionTarget::default(), &[])
        .unwrap();
    Rig {
        client,
        server,
        cache,
        controller,
        _control: control,
    }
}

async fn settle() {
    tokio::time::sleep(Duration::from_micros(1)).await;
}

async fn drop_pipes(server: &Session) {
    for pipe in server.pipes() {
        let _ = pipe.abort();
    }
    settle().await;
}

/// How long the session takes to get a pipe, at most `limit`.
async fn wait_pipe(client: &Session, limit: Duration) -> Duration {
    let start = Instant::now();
    while client.info().suspended {
        assert!(
            start.elapsed() <= limit && client.close_reason().is_none(),
            "no pipe after {:?}: {:?}",
            start.elapsed(),
            client.close_reason()
        );
        tokio::time::sleep(ms(5)).await;
    }
    assert!(client.close_reason().is_none());
    start.elapsed()
}

fn tell(rekey: bool, cache: &CarrierCache, controller: &SessionController) {
    if rekey {
        controller
            .rekey_candidates([("a".into(), "two".to_owned())].into())
            .unwrap();
    } else {
        cache.network_changed();
    }
}

async fn returned_at_once(net: &Net, took: Duration) {
    use tokio::io::AsyncReadExt as _;
    assert!(took <= ms(60), "a pipe after {took:?}");
    tokio::time::sleep(secs(60)).await;
    assert_eq!(net.state.lock().unwrap().open, 0, "openers still run");
    let late = std::mem::take(&mut net.state.lock().unwrap().late);
    for mut far in late {
        let mut rest = Vec::new();
        tokio::time::timeout(secs(1), far.read_to_end(&mut rest))
            .await
            .expect("a late pipe is closed")
            .unwrap();
    }
}

/// A host that names a new network has the candidate dialed there at once:
/// the silent dial on the old one is stopped, does not hold the candidate
/// even if its opener goes on, and a pipe it still returns is closed.
#[tokio::test(start_paused = true)]
async fn a_new_network_redials_at_once() {
    for rekey in [false, true] {
        for deaf in [None, Some(secs(30))] {
            let listener = listener(secs(60));
            let mut net = Net::new(&listener, true, ms(50));
            net.deaf = deaf;
            let r = rig(&net, secs(60)).await;
            drop_pipes(&r.server).await;
            tokio::time::sleep(ms(100)).await;
            net.set(false, ms(50));
            tell(rekey, &r.cache, &r.controller);
            let took = wait_pipe(&r.client, secs(20)).await;
            returned_at_once(&net, took).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_open_redials_at_once_on_a_new_network() {
    for rekey in [false, true] {
        for deaf in [None, Some(secs(30))] {
            let listener = listener(secs(60));
            let mut net = Net::new(&listener, true, ms(50));
            net.deaf = deaf;
            let cache = cache();
            let controller = controller(&cache, vec![net.candidate("a")]);
            let opening = {
                let controller = controller.clone();
                tokio::spawn(async move {
                    controller
                        .open(config(secs(60)), SessionTarget::default())
                        .await
                        .map(|opened| (opened, Instant::now()))
                })
            };
            tokio::time::sleep(ms(100)).await;
            net.set(false, ms(50));
            let told = Instant::now();
            tell(rekey, &cache, &controller);
            let (_session, at) = opening.await.unwrap().unwrap();
            returned_at_once(&net, at - told).await;
        }
    }
}

/// A session survives an outage that ends shortly before its grace does,
/// when its dials are silent: one begins after the peer's return and early
/// enough.
#[tokio::test(start_paused = true)]
async fn a_silent_outage_shorter_than_the_grace_is_survived() {
    for measured in [false, true] {
        let left = if measured { ms(1500) } else { secs(3) };
        for i in 0..12 {
            let outage = secs(45).saturating_sub(left + ms(250) * i);
            let listener = listener(secs(45));
            let net = Net::new(&listener, false, ms(90));
            let r = rig(&net, secs(45)).await;
            if measured {
                drop_pipes(&r.server).await;
                wait_pipe(&r.client, secs(1)).await;
                tokio::time::sleep(secs(61)).await;
            }
            net.set(true, ms(90));
            drop_pipes(&r.server).await;
            tokio::time::sleep(outage).await;
            net.set(false, ms(90));
            wait_pipe(&r.client, secs(45)).await;
            assert!(net.most() <= 2, "{} dials at once", net.most());
        }
    }
}

/// The dials of a session that nears its end become denser, but do not
/// bunch: they keep the least distance, except for the one that leaves the
/// session just the time that a dial needs.
#[tokio::test(start_paused = true)]
async fn dials_before_the_end_of_the_grace_keep_apart() {
    for run in 0..20 {
        let listener = listener(secs(45));
        let net = Net::new(&listener, false, ms(50));
        let r = rig(&net, secs(45)).await;
        drop_pipes(&r.server).await;
        wait_pipe(&r.client, secs(60)).await; // a measured dial
        net.set(true, ms(50));
        let before = net.dials().len();
        drop_pipes(&r.server).await;
        r.client.closed().await;
        let dials = net.dials().split_off(before);
        let near = dials.windows(2).filter(|d| d[1] - d[0] < ms(499)).count();
        assert!(
            near <= 1 && dials.len() <= 24,
            "run {run}: {} dials, {near} of them too close",
            dials.len()
        );
    }
}

/// Silent dials neither pile up nor become frequent in a long outage.
#[tokio::test(start_paused = true)]
async fn silent_dials_stay_sparse() {
    let listener = listener(secs(7200));
    let net = Net::new(&listener, false, ms(50));
    let r = rig(&net, secs(7200)).await;
    drop_pipes(&r.server).await;
    wait_pipe(&r.client, secs(1)).await;
    tokio::time::sleep(secs(120)).await;
    net.set(true, ms(50));
    drop_pipes(&r.server).await;
    tokio::time::sleep(secs(600)).await;
    let early = net.dials().len();
    tokio::time::sleep(secs(3000)).await;
    let per_hour = (net.dials().len() - early) * 60 / 50;
    assert!(
        net.most() <= 2 && per_hour <= 120,
        "{per_hour} dials an hour, up to {} at once",
        net.most()
    );
    net.set(false, ms(50));
    let took = wait_pipe(&r.client, secs(120)).await;
    assert!(took <= secs(62), "a pipe {took:?} after the outage");
}

/// When dials take far longer than they used to, the first one is not given
/// up for a later one.
#[tokio::test(start_paused = true)]
async fn a_slow_dial_is_kept() {
    let listener = listener(secs(60));
    let net = Net::new(&listener, false, ms(50));
    let r = rig(&net, secs(60)).await;
    drop_pipes(&r.server).await;
    wait_pipe(&r.client, secs(1)).await;
    tokio::time::sleep(secs(120)).await;
    net.set(false, secs(6));
    drop_pipes(&r.server).await;
    let took = wait_pipe(&r.client, secs(20)).await;
    assert!(took <= ms(6100), "a pipe after {took:?}");
}

/// Silent dials give their permits to starts that lack them: candidates that
/// never answer hold up the one that does for their usual time only.
#[tokio::test(start_paused = true)]
async fn silent_dials_yield_their_permits() {
    for (openers, cleanup, within) in [(4, 8, secs(4)), (1, 8, secs(14)), (4, 1, secs(14))] {
        let listener = listener(secs(60));
        let good = Net::new(&listener, false, ms(50));
        let bad = Net::new(&listener, true, ms(50));
        let (client, server) = connect(&good, secs(60)).await;
        let candidates = (0..12)
            .map(|i| if i == 11 { &good } else { &bad }.candidate(&i.to_string()))
            .collect();
        let mut options = ControllerOptions::new(name("permits"), candidates);
        options.cache = Some(cache());
        options.limits.concurrent_openers = NonZeroUsize::new(openers).unwrap();
        options.limits.cleanup_attachments = NonZeroUsize::new(cleanup).unwrap();
        options.limits.attempt_timeout = secs(2);
        let controller = SessionController::new(options).unwrap();
        let _control = controller
            .manage(&client, SessionTarget::default(), &[])
            .unwrap();
        drop_pipes(&server).await;
        let took = wait_pipe(&client, secs(60)).await;
        assert!(took <= within, "{openers}/{cleanup}: a pipe after {took:?}");
    }
}

/// Waits for a session, or for a pipe of one, while `change` runs every
/// `every`.
async fn connected(
    done: impl Fn() -> bool,
    every: Duration,
    limit: Duration,
    change: impl Fn(),
) -> Duration {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() <= limit, "no session in {limit:?}");
        if start
            .elapsed()
            .as_millis()
            .is_multiple_of(every.as_millis())
        {
            change();
        }
        tokio::time::sleep(ms(10)).await;
    }
    start.elapsed()
}

type Done = Box<dyn Fn() -> bool>;

/// A session without pipes, or an open, that dials `net`; whether it has one.
async fn dialing(net: &Net, open: bool) -> (Done, CarrierCache, Option<Rig>) {
    if !open {
        let r = rig(net, secs(120)).await;
        drop_pipes(&r.server).await;
        let client = r.client.clone();
        return (
            Box::new(move || !client.info().suspended),
            r.cache.clone(),
            Some(r),
        );
    }
    let cache = cache();
    let controller = controller(&cache, vec![net.candidate("a")]);
    let opening = tokio::spawn(async move {
        let opened = controller
            .open(config(secs(120)), SessionTarget::default())
            .await;
        opened.unwrap().0.abort(zmux::VarInt::ZERO, b"");
    });
    settle().await;
    (Box::new(move || opening.is_finished()), cache, None)
}

/// The network changes again and again while a dial needs longer than the
/// time between two changes. One dial always gets that time, and the others
/// keep the least distance however often the change is reported.
#[tokio::test(start_paused = true)]
async fn repeated_network_changes_leave_one_dial_its_time() {
    let takes = ms(600);
    for open in [false, true] {
        for every in [ms(20), ms(200), secs(2)] {
            let listener = listener(secs(120));
            let net = Net::new(&listener, true, takes);
            let (done, cache, _rig) = dialing(&net, open).await;
            tokio::time::sleep(secs(3)).await; // a dial of the old network is silent
            net.set(false, takes);
            let before = net.dials().len();
            let took = connected(done, every, secs(3), || cache.network_changed()).await;
            let dials = net.dials().len() - before;
            // At once, then half a second apart at the least.
            let limit = 1 + usize::try_from(took.as_millis() / 500).unwrap();
            assert!(
                took <= takes + ms(50) && dials <= limit && net.most() <= 2,
                "open {open}, every {every:?}: {dials} dials, {} at once, in {took:?}",
                net.most()
            );
        }
    }
}

/// A host leaves one network for another and comes back while nothing
/// answers on one of them: it connects through the one that works.
#[tokio::test(start_paused = true)]
async fn a_host_that_changes_networks_connects_through_the_one_that_works() {
    let takes = ms(600);
    for open in [false, true] {
        for first in [false, true] {
            let listener = listener(secs(120));
            let net = Net::new(&listener, true, takes);
            let (done, cache, _rig) = dialing(&net, open).await;
            tokio::time::sleep(secs(3)).await;
            for i in 0..3 {
                net.set((i % 2 == 0) != first, takes);
                cache.network_changed();
                tokio::time::sleep(ms(300)).await;
            }
            if !first {
                net.set(false, takes);
                cache.network_changed();
            }
            connected(done, secs(3600), secs(2), || {}).await;
        }
    }
}

/// A long series of reports in an outage does not add dials without bound.
#[tokio::test(start_paused = true)]
async fn reports_in_an_outage_add_a_bounded_number_of_dials() {
    let listener = listener(secs(120));
    let net = Net::new(&listener, true, ms(600));
    let (_done, cache, _rig) = dialing(&net, false).await;
    for _ in 0..600 {
        tokio::time::sleep(ms(100)).await;
        cache.network_changed();
    }
    let dials = net.dials().len();
    assert!(
        dials <= 122 && net.most() <= 2,
        "{dials} dials in a minute, {} at once",
        net.most()
    );
}

/// A session without pipes dials its equal paths at once, so the time without
/// one is that of the path that works, whichever ranks first. A standby and a
/// lower tier start once the others had their time.
#[tokio::test(start_paused = true)]
async fn recovery_dials_equal_paths_together() {
    for (name, set, want) in [
        ("equal", (|c| c) as fn(Candidate) -> Candidate, ms(50)),
        ("standby", |c| c.with_standby(true), ms(300)),
        ("tier", |c| c.with_tier(1), ms(300)),
    ] {
        let listener = listener(secs(120));
        let good = Net::new(&listener, false, ms(50));
        let bad = Net::new(&listener, true, ms(50));
        let (client, server) = connect(&good, secs(120)).await;
        let controller = controller(&cache(), vec![bad.candidate("a"), set(good.candidate("b"))]);
        let _control = controller
            .manage(&client, SessionTarget::default(), &[])
            .unwrap();
        drop_pipes(&server).await;
        let took = wait_pipe(&client, secs(20)).await;
        assert!(
            took >= want && took <= want + ms(10),
            "{name}: a pipe after {took:?}"
        );
    }
}

/// The grace counts from the abort, not from the session's last activity.
#[tokio::test(start_paused = true)]
async fn an_abort_starts_the_grace_now() {
    let listener = listener(secs(45));
    let net = Net::new(&listener, false, ms(50));
    let (client, server) = connect(&net, secs(45)).await;
    tokio::time::sleep(secs(61)).await;
    let start = Instant::now();
    server.pipe(zmux::PipeId::new(0)).unwrap().abort().unwrap();
    server.closed().await;
    let took = start.elapsed();
    assert!(
        took >= secs(45) && took <= secs(45) + ms(2),
        "the session ended after {took:?}"
    );
    client.closed().await;
}

/// Pipes that one connection took with it are one fault, also when the
/// peer's notices of their ends are handled before the connection's failure.
#[tokio::test(start_paused = true)]
async fn the_notices_of_the_peer_and_the_failure_behind_them_are_one_fault() {
    for failed in [true, false] {
        let listener = listener(secs(60));
        let net = Net::new(&listener, false, ms(50));
        let (client, server) = connect(&net, secs(60)).await;
        let connection = zmux::CarrierConnId::multiplexed();
        let open = Arc::new(AtomicUsize::new(0));
        let opener = {
            let (net, connection) = (net.clone(), connection.clone());
            CarrierOpener::new(move |_| {
                let first = open.fetch_add(1, Ordering::Relaxed) < 2;
                let (net, connection) = (net.clone(), connection.clone());
                async move {
                    if !first {
                        return std::future::pending().await;
                    }
                    let carrier = net.carrier().with_carrier_conn(connection);
                    zmux::OpenedCarriers::ready(vec![carrier])
                }
            })
        };
        let candidate = Candidate::new("shared", CarrierKind::Streaming, opener)
            .with_cache_key("shared")
            .with_layout(vec![AttachmentSpec::new(
                Directions::BOTH,
                PipeOptions::new(),
            )]);
        let cache = cache();
        let controller = controller(&cache, vec![candidate]);
        let target = SessionTarget {
            credential: None,
            revision: 1,
            groups: vec![GroupTarget {
                max_replace_batch: None,
                id: "main".into(),
                quotas: vec![MemberQuota {
                    affinity: None,
                    primary_percent: 0,
                    id: "two".into(),
                    count: 2,
                    directions: Directions::BOTH,
                    candidates: vec![TargetCandidate {
                        id: "shared".into(),
                        send: None,
                        receive: None,
                    }],
                }],
                rotation: RotationPolicy::default(),
            }],
            replace: Vec::new(),
        };
        let _control = controller.manage(&client, target, &[]).unwrap();
        tokio::time::sleep(secs(20)).await;
        let members: Vec<_> = server
            .pipes()
            .into_iter()
            .filter(|pipe| pipe.id() != zmux::PipeId::new(0))
            .collect();
        assert_eq!(members.len(), 2);
        for pipe in members {
            pipe.abort().unwrap();
        }
        if failed {
            connection.connection_failed(std::io::ErrorKind::ConnectionReset);
        }
        settle().await;
        let metrics = cache.retry_metrics("shared", CarrierKind::Streaming, "");
        assert_eq!(metrics.faults, if failed { 1 } else { 2 });
    }
}
