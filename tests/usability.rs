//! The configuration rules of the usability revision: secret sources, bounds, join
//! timeout, and the warning of a resume nothing redials.

#![allow(
    clippy::many_single_char_names,
    reason = "short conventional names in scenario code"
)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{connect, duplex};
use zmux::{
    Config, ConnectError, Listener, ListenerConfig, LogLevel, Logger, PipeAuth, PipeIo, Session,
    SessionEvent,
};

const PSK: [u8; 32] = *b"a pre-shared key of 32 bytes....";

fn invalid(r: Result<Session, ConnectError>) -> String {
    match r {
        Err(ConnectError::InvalidConfig(why)) => why.to_string(),
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("a session"),
    }
}

async fn connect_alone(pipe: PipeIo, mut c: Config) -> Result<Session, ConnectError> {
    c.timeouts.handshake_timeout = Some(Duration::from_millis(300));
    tokio::time::timeout(
        Duration::from_secs(5),
        Session::start(pipe, zmux::Role::Client, c),
    )
    .await
    .expect("in time")
}

/// Multipath or resume without a secret source fails before a byte; `EndToEnd` is no source.
#[tokio::test]
async fn no_secret_source_is_a_configuration_error() {
    for auth in [
        PipeAuth::default(),
        PipeAuth {
            end_to_end: true,
            ..Default::default()
        },
    ] {
        let mut c = Config::multipath(auth.clone());
        let ((a, _), _b) = duplex(1 << 16);
        assert!(invalid(connect_alone(a, c.clone()).await).contains("secret source"));
        c.multipath.steady_attachments = 1;
        c.multipath.resume_timeout = Some(Duration::from_secs(5));
        let ((a, _), _b) = duplex(1 << 16);
        assert!(invalid(connect_alone(a, c).await).contains("secret source"));
    }
}

/// Out of range is an error, never corrected.
#[tokio::test]
async fn bounds_are_errors() {
    type Case = (&'static str, fn(&mut Config));
    let cases: [Case; 4] = [
        ("join_timeout", |c| c.timeouts.join_timeout = Duration::ZERO),
        ("redial_backoff", |c| {
            c.multipath.redial_backoff.min =
                c.multipath.redial_backoff.max + Duration::from_secs(1);
        }),
        ("resume_timeout", |c| {
            c.multipath.pipe_auth = PipeAuth {
                psk: Some(zmux::JoinSecret::new(PSK)),
                ..Default::default()
            };
            c.multipath.resume_timeout = Some(Duration::ZERO);
        }),
        ("steady_attachments", |c| {
            c.multipath.steady_attachments = 0;
        }),
    ];
    for (name, f) in cases {
        let mut c = Config::default();
        f(&mut c);
        let ((a, _), _b) = duplex(1 << 16);
        assert!(
            invalid(connect_alone(a, c.clone()).await).contains(name),
            "{name}"
        );
        assert!(
            Listener::new(c, ListenerConfig::default()).is_err(),
            "{name}"
        );
    }
    let mut limits = ListenerConfig::default();
    limits.instance_id = vec![0; 9];
    assert!(Listener::new(Config::default(), limits).is_err());
}

/// Without a listener, an accepting or symmetric session cannot resume.
#[tokio::test]
async fn resume_needs_a_listener_to_accept() {
    let mut c = Config::default();
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(PSK)),
        ..Default::default()
    };
    c.multipath.resume_timeout = Some(Duration::from_secs(5));
    let ((a, _), (b, _)) = duplex(1 << 16);
    invalid(Session::start(a, zmux::Role::Server, c.clone()).await);
    invalid(Session::start(b, zmux::Role::Auto, c).await);
}

type Logs = Arc<Mutex<Vec<(LogLevel, String)>>>;

fn logged() -> (Logs, Logger) {
    let logs: Logs = Arc::default();
    let l = logs.clone();
    (
        logs,
        Logger::new(move |level, m| l.lock().unwrap().push((level, m.to_owned()))),
    )
}

/// A suspension that nothing will redial is reported and logged; with a redial hook it is
/// not, and the hook's carrier resumes the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_without_a_redial_source_is_reported() {
    for hooked in [false, true] {
        // The warning, as the logger is told it.
        let warned = Arc::new(tokio::sync::Notify::new());
        let logs: Logs = Arc::default();
        let logger = {
            let (logs, warned) = (logs.clone(), warned.clone());
            Logger::new(move |level, m| {
                logs.lock().unwrap().push((level, m.to_owned()));
                if level == LogLevel::Warn && m.contains("redial") {
                    warned.notify_one();
                }
            })
        };
        let mut server = Config::default();
        server.multipath.pipe_auth = PipeAuth {
            psk: Some(zmux::JoinSecret::new(PSK)),
            end_to_end: true,
            ..Default::default()
        };
        server.multipath.resume_timeout = Some(Duration::from_secs(10));
        let listener = Listener::new(server, ListenerConfig::default()).unwrap();
        let mut client = Config::default();
        client.multipath.pipe_auth = PipeAuth {
            psk: Some(zmux::JoinSecret::new(PSK)),
            end_to_end: true,
            ..Default::default()
        };
        client.multipath.resume_timeout = Some(Duration::from_secs(10));
        client.hooks.logger = Some(logger);
        let ((a, ca), (b, _cb)) = duplex(1 << 16);
        let l = listener.clone();
        tokio::spawn(async move { l.handle_pipe(b, zmux::PipeHint::default()).await });
        let c = Session::start(a, zmux::Role::Client, client).await.unwrap();
        let _s = listener.accept().await.unwrap();
        let controller = if hooked {
            let l = listener.clone();
            let carrier = zmux::control::Candidate::new(
                "recovery",
                zmux::CarrierKind::Streaming,
                zmux::CarrierOpener::single(move |_| {
                    let l = l.clone();
                    async move {
                        let ((a, _), (b, _)) = duplex(1 << 16);
                        tokio::spawn(
                            async move { l.handle_pipe(b, zmux::PipeHint::default()).await },
                        );
                        Ok(a)
                    }
                }),
            )
            .with_cache_key("recovery");
            let options =
                zmux::control::ControllerOptions::new("usability-recovery", vec![carrier]);
            let controller = zmux::control::SessionController::new(options).unwrap();
            Some(
                controller
                    .manage(&c, zmux::control::SessionTarget::default(), &[])
                    .unwrap(),
            )
        } else {
            None
        };
        ca.fail();
        let mut seen = Vec::new();
        let r = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(e) = c.next_event().await {
                let done = matches!(
                    e,
                    SessionEvent::ResumeUnattended | SessionEvent::SessionResumed
                );
                seen.push(e);
                if done {
                    break;
                }
            }
        })
        .await;
        assert!(r.is_ok(), "{seen:?}");
        let unattended = seen
            .iter()
            .any(|e| matches!(e, SessionEvent::ResumeUnattended));
        assert_eq!(unattended, !hooked, "{seen:?}");
        // Unread events coalesce: with a controller the resumption may
        // replace the suspension before it is read; the counter keeps it.
        assert_eq!(c.stats().suspensions, 1, "{seen:?}");
        assert!(
            seen.iter().any(|e| matches!(
                e,
                SessionEvent::SessionSuspended | SessionEvent::SessionResumed
            )),
            "{seen:?}"
        );
        if !hooked {
            assert!(
                seen.iter()
                    .any(|e| matches!(e, SessionEvent::SessionSuspended)),
                "{seen:?}"
            );
            // The logger runs after the session's lock, so it may follow
            // the event.
            tokio::time::timeout(Duration::from_secs(10), warned.notified())
                .await
                .expect("the warning is logged");
        }
        let warns = logs
            .lock()
            .unwrap()
            .iter()
            .filter(|(l, m)| *l == LogLevel::Warn && m.contains("redial"))
            .count();
        assert_eq!(warns, usize::from(!hooked));
        let _ = c.close(zmux::VarInt::ZERO, b"").await;
        if let Some(control) = controller {
            control.done().await;
        }
        listener.close();
    }
}

/// Removing the last pipe while streams are open is logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_the_last_pipe_with_open_streams_is_logged() {
    let (logs, logger) = logged();
    let mut c = Config::multipath(PipeAuth {
        psk: Some(zmux::JoinSecret::new(PSK)),
        ..Default::default()
    });
    c.hooks.logger = Some(logger);
    let ((a, _), (b, _)) = duplex(1 << 16);
    let (client, _server) = connect(a, b, c.clone(), c).await;
    let (_s, _r) = client.open_bi(None).await.unwrap();
    client.pipes()[0].abort().unwrap();
    assert!(
        logs.lock()
            .unwrap()
            .iter()
            .any(|(l, m)| *l == LogLevel::Warn && m.contains("streams are open"))
    );
}

#[test]
fn session_views_are_copyable_borrows() {
    fn check<V: Copy>() {
        assert_eq!(size_of::<V>(), size_of::<&Session>());
    }
    check::<zmux::Membership<'_>>();
    check::<zmux::Observation<'_>>();
    check::<zmux::Security<'_>>();
    check::<zmux::Shaping<'_>>();
    check::<zmux::Tuning<'_>>();
    check::<zmux::adapter::SessionAdapter<'_>>();
    check::<zmux::adapter::PipeAdapter<'_>>();
    #[cfg(feature = "blocking")]
    {
        check::<zmux::blocking::Membership<'_>>();
        check::<zmux::blocking::Observation<'_>>();
        check::<zmux::blocking::Security<'_>>();
        check::<zmux::blocking::Shaping<'_>>();
        check::<zmux::blocking::Tuning<'_>>();
        check::<zmux::blocking::adapter::SessionAdapter<'_>>();
        check::<zmux::blocking::adapter::PipeAdapter<'_>>();
    }
}
