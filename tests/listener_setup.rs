//! An inbound carrier's setup as the host sees it: the parameters offered
//! once, one session selected once, one outcome told once, and the peer's
//! view of how it ended.

#![cfg(all(feature = "tokio", feature = "blocking", feature = "test-hooks"))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zmux::shaping::{
    Budget, Caps, Factory, RecordPlan, RecordView, ShapedPipe, Shaper, ShapingBudget,
};
use zmux::{
    AbandonFn, ClockDomain, Config, ConfigAnswer, ConnectError, HandleError, Listener,
    ListenerConfig, MonotonicClock, OfferConfigFn, PipeAuth, PipeHint, PipeIo, PipeOptions,
    RefusalError, Session, SessionConfigFn, SessionError, SessionRequest, TransportErrorCode,
};

#[path = "common/clock.rs"]
mod clock;
use clock::ManualClock;

const LIMIT: Duration = Duration::from_secs(30);

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"listener-setup-psk-0123456789abc")),
        end_to_end: true,
        ..Default::default()
    };
    c
}

/// What the host's hooks were told.
#[derive(Default)]
struct Calls {
    offers: AtomicUsize,
    sessions: AtomicUsize,
    budgets: AtomicUsize,
    abandoned: Mutex<Vec<HandleError>>,
}

impl Calls {
    /// Offers, sessions and budgets drawn.
    fn counts(&self) -> (usize, usize, usize) {
        (
            self.offers.load(Ordering::SeqCst),
            self.sessions.load(Ordering::SeqCst),
            self.budgets.load(Ordering::SeqCst),
        )
    }

    fn abandoned(&self) -> Vec<HandleError> {
        self.abandoned.lock().unwrap().clone()
    }
}

/// What makes a listener on `domain` whose hooks and budget count, `answer`
/// deciding about each new session.
fn counting(
    domain: ClockDomain,
    answer: impl Fn(&SessionRequest) -> ConfigAnswer + Send + Sync + 'static,
) -> (Config, ListenerConfig, Arc<Calls>) {
    let calls = Arc::new(Calls::default());
    let mut limits = ListenerConfig::default();
    let c = calls.clone();
    limits.offer_config = Some(OfferConfigFn::new(move |_| {
        c.offers.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }));
    let c = calls.clone();
    limits.session_config = Some(SessionConfigFn::new(move |request| {
        c.sessions.fetch_add(1, Ordering::SeqCst);
        answer(request)
    }));
    let c = calls.clone();
    limits.on_abandon = Some(AbandonFn::new(move |_, why| {
        c.abandoned.lock().unwrap().push(why.clone());
    }));
    let mut config = config();
    config.runtime.clock_domain = domain;
    let unshaped: Arc<dyn Factory> = Arc::new(|_: &ShapedPipe| None);
    config.shaping.shaper = Some(unshaped);
    let c = calls.clone();
    config.shaping.budget = Some(ShapingBudget::new(move || {
        c.budgets.fetch_add(1, Ordering::SeqCst);
        Budget::lightweight()
    }));
    (config, limits, calls)
}

fn listener(
    domain: ClockDomain,
    answer: impl Fn(&SessionRequest) -> ConfigAnswer + Send + Sync + 'static,
) -> (Listener, Arc<Calls>) {
    let (config, limits, calls) = counting(domain, answer);
    let listener = Listener::new(config, limits).expect("valid listener configuration");
    (listener, calls)
}

/// A carrier to `listener`, and what its handler returns.
fn carrier(listener: &Listener) -> (PipeIo, tokio::task::JoinHandle<Result<(), HandleError>>) {
    let (near, far) = tokio::io::duplex(1 << 16);
    let l = listener.clone();
    let handled =
        tokio::spawn(async move { l.handle_pipe(PipeIo::new(far), PipeHint::default()).await });
    (PipeIo::new(near), handled)
}

/// The close a peer is told: a transport code, or an application's code and
/// reason.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Told {
    Transport(TransportErrorCode),
    Application(zmux::VarInt, Vec<u8>),
}

impl Told {
    /// What the peer closed with, if it told anything.
    fn remote(error: SessionError) -> Option<Self> {
        match error {
            SessionError::TransportClosed {
                code, remote: true, ..
            } => Some(Self::Transport(code)),
            SessionError::ApplicationClosed {
                code,
                reason,
                remote: true,
            } => Some(Self::Application(code, reason.to_vec())),
            _ => None,
        }
    }
}

/// What a client on `listener` is told, if it is, and the handler's result.
async fn outcome(listener: &Listener) -> (Option<Told>, Result<(), HandleError>) {
    let (pipe, handled) = carrier(listener);
    let error = match Session::start(pipe, zmux::Role::Client, config()).await {
        Ok(session) => session.closing().await,
        Err(ConnectError::SessionLost(e)) => e,
        Err(e) => panic!("{e:?}"),
    };
    (Told::remote(error), handled.await.unwrap())
}

/// The same of a client that is told.
async fn refused(listener: &Listener) -> (Told, HandleError) {
    let (told, result) = outcome(listener).await;
    (told.expect("told"), result.unwrap_err())
}

/// One offer a carrier, one selection and one budget a session, none of
/// either for a join.
#[tokio::test]
async fn a_session_is_selected_once_and_a_join_never() {
    tokio::time::timeout(LIMIT, async {
        let (listener, calls) = listener(ClockDomain::default(), |request| {
            assert!(request.offered.is_some());
            Ok(None)
        });
        assert_eq!(calls.counts(), (0, 0, 0));
        let (pipe, handled) = carrier(&listener);
        let client = Session::start(pipe, zmux::Role::Client, config())
            .await
            .unwrap();
        handled.await.unwrap().unwrap();
        let server = listener.accept().await.unwrap();
        assert_eq!(calls.counts(), (1, 1, 1));
        let (pipe, handled) = carrier(&listener);
        let joined = client.test_begin_join(pipe, &PipeOptions::new()).unwrap();
        joined.wait_attached().await.unwrap();
        handled.await.unwrap().unwrap();
        assert_eq!(calls.counts(), (2, 1, 1));
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
        drop(server);
        listener.close();
        assert_eq!(calls.abandoned(), []);
    })
    .await
    .expect("in time");
}

/// The blocking listener asks as often.
#[test]
fn a_blocking_session_is_selected_once_and_a_join_never() {
    use std::net::{TcpListener, TcpStream};
    use zmux::blocking as b;

    let (config, limits, calls) = counting(ClockDomain::default(), |request| {
        assert!(request.offered.is_some());
        Ok(None)
    });
    let listener = b::Listener::new(config, limits, b::ListenerHooks::default())
        .expect("valid listener configuration");
    assert_eq!(calls.counts(), (0, 0, 0));
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let carrier = || {
        let near = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        let (far, _) = tcp.accept().unwrap();
        let l = listener.clone();
        let handled = std::thread::spawn(move || {
            l.handle_pipe(b::PipeIo::from_tcp(far), b::adapter::PipeHint::default())
        });
        (b::PipeIo::from_tcp(near), handled)
    };
    let mut sessions = Vec::new();
    for n in 1..=2 {
        let (pipe, handled) = carrier();
        let client = b::Session::start(pipe, zmux::Role::Client, self::config()).unwrap();
        handled.join().unwrap().unwrap();
        let server = listener.accept_timeout(LIMIT).unwrap().unwrap();
        // One more offer for the session before's join.
        assert_eq!(calls.counts(), (2 * n - 1, n, n));
        let (pipe, handled) = carrier();
        let joined = client.test_begin_join(pipe, &PipeOptions::new()).unwrap();
        handled.join().unwrap().unwrap();
        assert_eq!(calls.counts(), (2 * n, n, n));
        sessions.push((client, joined, server));
    }
    assert_eq!(listener.stats().joins, 2);
    listener.close();
    assert_eq!(calls.abandoned(), []);
}

type Answer = fn(&SessionRequest) -> ConfigAnswer;

/// An answer that selects no session, the close its client is told and what
/// the host is.
type Unselected = (&'static str, Answer, Told, HandleError);

fn unselected() -> [Unselected; 7] {
    fn template_error(config: Config) -> HandleError {
        let Err(ConnectError::InvalidConfig(error)) =
            Listener::new(config, ListenerConfig::default())
        else {
            panic!("accepted invalid listener template")
        };
        HandleError::InvalidConfig(error)
    }
    let host = |refusal| HandleError::HostRefused(Box::new(refusal));
    let code = zmux::VarInt::from_u32(42);
    [
        (
            "an application close",
            |_| {
                Err(RefusalError::application(
                    zmux::VarInt::from_u32(42),
                    "full",
                ))
            },
            Told::Application(code, b"full".to_vec()),
            host(RefusalError::application(code, "full")),
        ),
        (
            "a refusal",
            |_| Err(RefusalError::refused("no such peer")),
            Told::Transport(TransportErrorCode::CONNECTION_REFUSED),
            host(RefusalError::refused("no such peer")),
        ),
        (
            "a failure",
            |_| Err(RefusalError::failed("the store is gone")),
            Told::Transport(TransportErrorCode::INTERNAL_ERROR),
            host(RefusalError::failed("the store is gone")),
        ),
        (
            "a panic",
            |_| panic!("the host's"),
            Told::Transport(TransportErrorCode::INTERNAL_ERROR),
            host(RefusalError::failed("session_config panicked")),
        ),
        (
            "a setup bound",
            |request| {
                let mut config = request.offered.clone().unwrap();
                config.timeouts.handshake_timeout = Some(Duration::from_secs(1));
                Ok(Some(config))
            },
            Told::Transport(TransportErrorCode::CONNECTION_REFUSED),
            template_error({
                let mut c = config();
                c.timeouts.handshake_timeout = Some(Duration::from_secs(1));
                c
            }),
        ),
        (
            "private budget on a listener",
            |request| {
                let mut config = request.offered.clone().unwrap();
                config.memory_budget = Some(zmux::MemoryBudget::new(None));
                Ok(Some(config))
            },
            Told::Transport(TransportErrorCode::CONNECTION_REFUSED),
            template_error({
                let mut c = config();
                c.memory_budget = Some(zmux::MemoryBudget::new(None));
                c
            }),
        ),
        (
            "other parameters than offered",
            |request| {
                let mut config = request.offered.clone().unwrap();
                config.multipath.steady_attachments = 1;
                Ok(Some(config))
            },
            Told::Transport(TransportErrorCode::CONNECTION_REFUSED),
            HandleError::Rejected,
        ),
    ]
}

/// What becomes of a session the host does not select: the peer holds the
/// parameters and is told, the host once.
#[tokio::test]
async fn an_unselected_session_is_told_why_and_abandoned_once() {
    for (case, answer, close, why) in unselected() {
        tokio::time::timeout(LIMIT, async {
            let (listener, calls) = listener(ClockDomain::default(), answer);
            let told = refused(&listener).await;
            assert_eq!(told, (close, why.clone()), "{case}");
            assert_eq!(calls.abandoned(), [why], "{case}");
            assert_eq!(calls.counts(), (1, 1, 0), "{case}");
            assert_eq!(listener.stats().rejected, 1, "{case}");
        })
        .await
        .expect(case);
    }
}

/// What the client of a carrier is told on threads, if it is, and the
/// handler's result.
fn refused_on_threads(
    listener: &zmux::blocking::Listener,
) -> (Option<Told>, Result<(), HandleError>) {
    use zmux::blocking;
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let near = std::net::TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
    let (far, _) = tcp.accept().unwrap();
    for side in [&near, &far] {
        side.set_read_timeout(Some(LIMIT)).unwrap();
    }
    let l = listener.clone();
    let handled = std::thread::spawn(move || {
        l.handle_pipe(
            blocking::PipeIo::from_tcp(far),
            blocking::adapter::PipeHint::default(),
        )
    });
    let connected = blocking::Session::start(
        blocking::PipeIo::from_tcp(near),
        zmux::Role::Client,
        config(),
    );
    let error = match connected {
        Ok(session) => session.closed().unwrap(),
        Err(blocking::WaitError::Failed(ConnectError::SessionLost(e))) => e,
        Err(e) => panic!("{e:?}"),
    };
    (Told::remote(error), handled.join().unwrap())
}

/// Too little for a session, so that no parameters go out early.
const NO_OFFER: u64 = 64 << 10;

/// Without parameters on the carrier, only the host's own code and reason
/// reach the peer, behind parameters that take nothing from the budget.
#[tokio::test]
async fn an_application_refusal_needs_no_offer() {
    for (case, answer, close, why) in unselected() {
        if matches!(why, HandleError::InvalidConfig(_) | HandleError::Rejected) {
            continue; // Those answers change an offer.
        }
        let told = matches!(close, Told::Application(..)).then_some(close);
        let limited = || {
            let (config, mut limits, calls) =
                counting(ClockDomain::default(), move |request: &SessionRequest| {
                    assert!(request.offered.is_none());
                    answer(request)
                });
            let budget = zmux::MemoryBudget::new(Some(NO_OFFER));
            limits.memory_budget = Some(budget.clone());
            (config, limits, calls, budget)
        };
        let (config_, limits, calls, budget) = limited();
        let listener = Listener::new(config_, limits).unwrap();
        tokio::time::timeout(LIMIT, async {
            let ended = outcome(&listener).await;
            assert_eq!(ended, (told.clone(), Err(why.clone())), "{case}");
        })
        .await
        .expect(case);
        assert_eq!(calls.abandoned(), std::slice::from_ref(&why), "{case}");
        assert_eq!(budget.used(), 0, "{case}");

        let (config_, limits, calls, budget) = limited();
        let listener = zmux::blocking::Listener::new(
            config_,
            limits,
            zmux::blocking::ListenerHooks::default(),
        )
        .unwrap();
        let result = std::thread::spawn(move || {
            let result = refused_on_threads(&listener);
            listener.close();
            result
        });
        assert_eq!(result.join().unwrap(), (told, Err(why.clone())), "{case}");
        assert_eq!(calls.abandoned(), [why], "{case}");
        assert_eq!(budget.used(), 0, "{case}");
    }
}

/// Holds the first record back.
struct Late;

impl Shaper for Late {
    fn capabilities(&self) -> Caps {
        Caps::PLAN
    }
    fn sample_record(&mut self, record: &RecordView) -> RecordPlan {
        let mut plan = RecordPlan::default();
        if record.seq == 0 {
            plan.delay = Duration::from_millis(50);
        }
        plan
    }
}

/// Parameters that still wait for their turn go out before the refusal.
#[tokio::test]
async fn an_application_refusal_follows_a_delayed_offer() {
    let code = zmux::VarInt::from_u32(42);
    let delayed = || {
        let (mut config, limits, calls) = counting(ClockDomain::default(), move |request| {
            assert!(request.offered.is_some());
            Err(RefusalError::application(code, "full"))
        });
        let late: Arc<dyn Factory> =
            Arc::new(|_: &ShapedPipe| Some(Box::new(Late) as Box<dyn Shaper>));
        config.shaping.shaper = Some(late);
        (config, limits, calls)
    };
    let told = Told::Application(code, b"full".to_vec());
    let (config_, limits, calls) = delayed();
    let listener = Listener::new(config_, limits).unwrap();
    let (got, _) = tokio::time::timeout(LIMIT, refused(&listener))
        .await
        .expect("in time");
    assert_eq!(got, told);
    assert_eq!(calls.counts().0, 1);

    let (config_, limits, calls) = delayed();
    let listener =
        zmux::blocking::Listener::new(config_, limits, zmux::blocking::ListenerHooks::default())
            .unwrap();
    let (got, _) = std::thread::spawn(move || refused_on_threads(&listener))
        .join()
        .unwrap();
    assert_eq!(got, Some(told));
    assert_eq!(calls.counts().0, 1);
}

/// Parameters a transform planned and never sent hold nothing once the
/// session it authenticated is refused, told or not.
#[tokio::test]
async fn a_refusal_returns_what_an_unsent_offer_holds() {
    for (case, answer, close, why) in unselected() {
        let (config_, mut limits, calls) = counting(ClockDomain::default(), answer);
        let budget = zmux::MemoryBudget::default();
        limits.memory_budget = Some(budget.clone());
        let held = budget.clone();
        limits.inbound_transform = Some(zmux::InboundTransform::new(move |pipe, hint| {
            let setup = hint.setup().expect("a listener's carrier");
            let held = held.clone();
            async move {
                let units = pipe.offer_parameters(&setup, None).unwrap();
                assert!(units.is_some() && held.used() > 0);
                assert!(setup.begin_commit());
                let value: zmux::AdmittedValue = Arc::new("client 1");
                setup.authenticated(&value);
                Ok(pipe)
            }
        }));
        let listener = Listener::new(config_, limits).unwrap();
        let told = matches!(close, Told::Application(..)).then_some(close);
        tokio::time::timeout(LIMIT, async {
            let ended = outcome(&listener).await;
            assert_eq!(ended, (told.clone(), Err(why.clone())), "{case}");
        })
        .await
        .expect(case);
        assert_eq!(calls.abandoned(), [why], "{case}");
        assert_eq!(budget.used(), 0, "{case}");
    }
}

/// The same on threads.
#[test]
fn an_unselected_session_on_threads_is_told_why_and_abandoned_once() {
    use zmux::blocking;
    for (case, answer, close, why) in unselected() {
        let (config_, limits, calls) = counting(ClockDomain::default(), answer);
        let listener = blocking::Listener::new(config_, limits, blocking::ListenerHooks::default())
            .expect("valid configuration");
        let result = refused_on_threads(&listener);
        assert_eq!(result, (Some(close), Err(why.clone())), "{case}");
        assert_eq!(calls.abandoned(), [why], "{case}");
        assert_eq!(listener.stats().rejected, 1, "{case}");
        listener.close();
    }
}

/// A refusal before any parameters went out writes nothing, but for the
/// host's own code and reason about a session.
#[tokio::test]
async fn a_refusal_before_the_parameters_tells_only_the_hosts_code() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let refusals = [
        RefusalError::application(zmux::VarInt::from_u32(42), "full"),
        RefusalError::refused("no"),
        RefusalError::failed("down"),
    ];
    for refusal in refusals {
        for offering in [false, true] {
            tokio::time::timeout(LIMIT, async {
                let calls = Arc::new(Calls::default());
                let mut limits = ListenerConfig::default();
                let answer = refusal.clone();
                if offering {
                    limits.offer_config = Some(OfferConfigFn::new(move |_| Err(answer.clone())));
                } else {
                    // The client is known before the parameters are sent.
                    let release = Arc::new(tokio::sync::Notify::new());
                    release.notify_one();
                    limits.inbound_transform =
                        Some(committing(Arc::default(), release, |pipe| pipe));
                    limits.session_config =
                        Some(SessionConfigFn::new(move |_| Err(answer.clone())));
                }
                let c = calls.clone();
                limits.on_abandon = Some(AbandonFn::new(move |_, why| {
                    c.abandoned.lock().unwrap().push(why.clone());
                }));
                let listener =
                    Listener::new(config(), limits).expect("valid listener configuration");
                let (mut near, far) = tokio::io::duplex(1 << 16);
                let handled = listener.handle_pipe(PipeIo::new(far), PipeHint::default());
                let why = HandleError::HostRefused(Box::new(refusal.clone()));
                near.shutdown().await.unwrap();
                assert_eq!(handled.await, Err(why.clone()));
                let mut read = Vec::new();
                near.read_to_end(&mut read).await.unwrap();
                let application = matches!(refusal, RefusalError::Application { .. });
                assert_eq!(!read.is_empty(), application && !offering);
                let told = if offering { vec![] } else { vec![why] };
                assert_eq!(calls.abandoned(), told);
                assert_eq!(listener.stats().rejected, 1);
            })
            .await
            .expect("in time");
        }
    }
}

/// The value given along with an offered configuration comes back with it.
#[tokio::test]
async fn the_value_of_an_offer_is_returned_for_its_session() {
    tokio::time::timeout(LIMIT, async {
        let mut limits = ListenerConfig::default();
        limits.offer_config = Some(OfferConfigFn::with_value(|_| {
            let mut offered = config();
            offered.max_incoming_streams = 7;
            Ok(Some((offered, Arc::new("tenant 1"))))
        }));
        limits.session_config = Some(SessionConfigFn::new(|request| {
            assert_eq!(request.offered.as_ref().unwrap().max_incoming_streams, 7);
            let value = request.offer_value.as_ref().unwrap();
            assert_eq!(value.downcast_ref::<&str>(), Some(&"tenant 1"));
            Ok(None)
        }));
        let listener = Listener::new(config(), limits).expect("valid listener configuration");
        let (pipe, handled) = carrier(&listener);
        let client = Session::start(pipe, zmux::Role::Client, config())
            .await
            .unwrap();
        handled.await.unwrap().unwrap();
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
    })
    .await
    .expect("in time");
}

/// A larger stream limit than offered is a target the session raises to.
#[tokio::test]
async fn a_selected_session_may_raise_the_offered_stream_limit() {
    tokio::time::timeout(LIMIT, async {
        let (listener, calls) = listener(ClockDomain::default(), |request| {
            let mut config = request.offered.clone().unwrap();
            config.max_incoming_streams *= 2;
            Ok(Some(config))
        });
        let (pipe, handled) = carrier(&listener);
        let client = Session::start(pipe, zmux::Role::Client, config())
            .await
            .unwrap();
        handled.await.unwrap().unwrap();
        let server = listener.accept().await.unwrap();
        assert_eq!(calls.abandoned(), []);
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
        drop(server);
    })
    .await
    .expect("in time");
}

/// A session nobody accepted is abandoned when the listener closes, an
/// accepted one is the host's.
#[tokio::test]
async fn a_queued_session_is_abandoned_once_by_close() {
    tokio::time::timeout(LIMIT, async {
        let (listener, calls) = listener(ClockDomain::default(), |_| Ok(None));
        let (pipe, handled) = carrier(&listener);
        let first = Session::start(pipe, zmux::Role::Client, config())
            .await
            .unwrap();
        handled.await.unwrap().unwrap();
        let accepted = listener.accept().await.unwrap();
        let (pipe, handled) = carrier(&listener);
        let second = Session::start(pipe, zmux::Role::Client, config())
            .await
            .unwrap();
        handled.await.unwrap().unwrap();
        assert_eq!(calls.abandoned(), []);
        listener.close();
        second.closing().await;
        assert_eq!(calls.abandoned(), [HandleError::Refused]);
        drop((first, accepted, listener));
        assert_eq!(calls.abandoned().len(), 1);
    })
    .await
    .expect("in time");
}

/// A carrier that never says what it is asks for no session: the close
/// behind its parameters is bounded too, when the peer never ends.
#[tokio::test]
async fn a_silent_carrier_is_no_session_and_its_close_is_bounded() {
    tokio::time::timeout(LIMIT, async {
        let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
        let mut timers = clock.registrations();
        let first = zmux::DEFAULT_FIRST_RECORD_TIMEOUT;
        let expected = domain.now() + first;
        let (listener, calls) = listener(domain.clone(), |_| Ok(None));
        // The peer keeps its end open and silent.
        let (_peer, handled) = carrier(&listener);
        while timers.recv().await.unwrap() != expected {}
        clock.advance(first);
        // The close is out at once, and the carrier is read on for the linger.
        let linger = Duration::from_millis(999);
        let bound = domain.now() + linger;
        while timers.recv().await.unwrap() != bound {}
        // Counted with the decision, whatever the peer does with the close.
        assert_eq!(listener.stats().timed_out, 1);
        assert!(!handled.is_finished());
        clock.advance(linger);
        assert_eq!(handled.await.unwrap(), Err(HandleError::TimedOut));
        assert_eq!(calls.counts(), (1, 0, 0));
        assert_eq!(calls.abandoned(), []);
        assert_eq!(listener.stats().timed_out, 1);
    })
    .await
    .expect("in time");
}

/// The listener's limits bound what it takes in, not its sessions'
/// configuration.
#[tokio::test]
async fn a_handshake_timeout_of_the_sessions_is_invalid() {
    let mut config = config();
    config.timeouts.handshake_timeout = Some(Duration::from_secs(1));
    assert!(matches!(
        Listener::new(config, ListenerConfig::default()),
        Err(ConnectError::InvalidConfig(e)) if e.field() == "timeouts.handshake_timeout"
    ));
}

/// A transform that commits the client of its carrier, as a secure carrier
/// does: it says it began, waits for `release`, and passes the carrier on
/// through `after`.
fn committing(
    began: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    after: fn(PipeIo) -> PipeIo,
) -> zmux::InboundTransform {
    zmux::InboundTransform::new(move |pipe, hint| {
        let setup = hint.setup().expect("a listener's carrier");
        let (began, release) = (began.clone(), release.clone());
        async move {
            assert!(setup.begin_commit());
            began.notify_one();
            release.notified().await;
            let value: zmux::AdmittedValue = Arc::new("client 1");
            setup.authenticated(&value);
            Ok(after(pipe))
        }
    })
}

/// A client the host committed whose session is not made is the host's to
/// release: told once, with the value it committed.
#[tokio::test]
async fn a_committed_client_without_a_session_is_abandoned_once() {
    type After = fn(PipeIo) -> PipeIo;
    let split: After = |pipe| {
        let (other, _) = tokio::io::duplex(1);
        PipeIo::split_bootstrap(pipe, PipeIo::new(other))
    };
    let cases: [(&str, bool, After, HandleError); 2] = [
        (
            "closed in the commit",
            true,
            |pipe| pipe,
            HandleError::Refused,
        ),
        ("other halves", false, split, HandleError::SetupFailed),
    ];
    for (case, close, after, why) in cases {
        tokio::time::timeout(LIMIT, async {
            let (began, release) =
                <(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>::default();
            let told = Arc::new(Mutex::new(Vec::new()));
            let mut limits = ListenerConfig::default();
            limits.inbound_transform = Some(committing(began.clone(), release.clone(), after));
            let t = told.clone();
            limits.on_abandon = Some(AbandonFn::new(move |carrier, why| {
                let value = carrier
                    .admitted
                    .as_ref()
                    .and_then(|v| v.downcast_ref::<&str>());
                t.lock().unwrap().push((value.copied(), why.clone()));
            }));
            let listener = Listener::new(config(), limits).expect("valid listener configuration");
            let (peer, handled) = carrier(&listener);
            began.notified().await;
            if close {
                listener.close();
                tokio::task::yield_now().await;
                assert!(told.lock().unwrap().is_empty(), "{case}");
            }
            release.notify_one();
            drop(peer);
            assert_eq!(handled.await.unwrap(), Err(why.clone()), "{case}");
            assert_eq!(*told.lock().unwrap(), [(Some("client 1"), why)], "{case}");
        })
        .await
        .expect(case);
    }
}

/// The close bound ends a commit that does not answer; a client it never
/// accepted is nobody's to release.
#[tokio::test]
async fn a_commit_without_an_answer_ends_with_the_close_bound() {
    tokio::time::timeout(LIMIT, async {
        let (clock, domain) = ManualClock::domain(Duration::from_secs(120));
        let mut timers = clock.registrations();
        let began = Arc::new(tokio::sync::Notify::new());
        let told = Arc::new(AtomicUsize::new(0));
        let mut limits = ListenerConfig::default();
        limits.inbound_transform = Some(committing(began.clone(), Arc::default(), |pipe| pipe));
        let t = told.clone();
        limits.on_abandon = Some(AbandonFn::new(move |_, _| {
            t.fetch_add(1, Ordering::SeqCst);
        }));
        let mut config = config();
        config.runtime.clock_domain = domain.clone();
        let listener = Listener::new(config, limits).expect("valid listener configuration");
        let (_peer, handled) = carrier(&listener);
        began.notified().await;
        listener.close();
        let bound = domain.now() + Duration::from_secs(1);
        while timers.recv().await.unwrap() != bound {}
        clock.advance(Duration::from_secs(1));
        assert_eq!(handled.await.unwrap(), Err(HandleError::Refused));
        assert_eq!(told.load(Ordering::SeqCst), 0);
    })
    .await
    .expect("in time");
}

/// Pads every record.
struct Pad;

impl Shaper for Pad {
    fn capabilities(&self) -> Caps {
        Caps::PLAN
    }
    fn sample_record(&mut self, _: &RecordView) -> RecordPlan {
        let mut plan = RecordPlan::default();
        plan.pad = 100;
        plan
    }
}

/// A session whose budget has no account for the padding its parameters went
/// out with is not started: its client, which holds them, is told.
#[tokio::test]
async fn a_session_that_refuses_the_paid_padding_tells_its_client() {
    tokio::time::timeout(LIMIT, async {
        let (mut config, limits, calls) = counting(ClockDomain::default(), |request| {
            let mut config = request.offered.clone().unwrap();
            config.shaping.budget = Some(ShapingBudget::new(|| Budget::new(Duration::ZERO)));
            Ok(Some(config))
        });
        let pad: Arc<dyn Factory> =
            Arc::new(|_: &ShapedPipe| Some(Box::new(Pad) as Box<dyn Shaper>));
        config.shaping.shaper = Some(pad);
        let listener = Listener::new(config, limits).expect("valid listener configuration");
        let told = refused(&listener).await;
        assert_eq!(
            told,
            (
                Told::Transport(TransportErrorCode::CONNECTION_REFUSED),
                HandleError::Rejected
            )
        );
        assert_eq!(calls.abandoned(), [HandleError::Rejected]);
        assert_eq!(listener.stats().rejected, 1);
    })
    .await
    .expect("in time");
}
