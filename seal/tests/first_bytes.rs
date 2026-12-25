//! The server's zmux parameters in message 2: in
//! Profiles 1 and 3 the client has the parameters, and its session,
//! while its message 3 has not reached the server; in Profiles 4 and 5 they follow the
//! handshake. A Locator they carry is not usable for a join before message 3 verifies.
//!
//! A relay between the ends holds what the client writes once the server answered: its
//! message 3 and anything after it, until the test releases them. The runtime's clock is
//! paused, so a watchdog that fires means nothing could progress.

#![allow(
    clippy::many_single_char_names,
    reason = "l, c, s, a and b name the listener, sessions and duplex ends throughout"
)]

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::duplex;
use zmux::__private::seal::RecordMode;
use zmux::{AdmittedValue, Config, Listener, ListenerConfig, PipeAuth, PipeIo, PipeOptions};
use zmux_seal::*;

#[path = "common/handshake.rs"]
mod handshake;
use handshake::{NODE, Relay, TestGate, bounded, client, keys, relayed_handler};

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth::default();
    c
}

fn listener(profiles: Vec<u64>) -> Listener {
    listener_with_gate(profiles, None)
}

fn listener_with_gate(profiles: Vec<u64>, refusal: Option<zmux::RefusalError>) -> Listener {
    listener_with(profiles, refusal, ListenerConfig::default())
}

fn listener_with(
    profiles: Vec<u64>,
    refusal: Option<zmux::RefusalError>,
    mut lc: ListenerConfig,
) -> Listener {
    let server = ServerConfig::new(
        Arc::new(TestGate {
            commits: Arc::default(),
            psk: keys().psk.to_vec(),
            refusal,
        }),
        StaticKey::from_scalar(NODE),
        ServerOptions {
            accepted_profiles: profiles,
            ..Default::default()
        },
    )
    .expect("valid server configuration");
    lc.inbound_transform = Some(server.transform());
    Listener::new(config(), lc).expect("valid listener configuration")
}

/// A client end on `l` through a relay: the server's bytes pass at once, counted in
/// byte-stream units; the client's pass until the server first wrote, and are held after
/// that until [`Relay::release`].
fn relayed(l: &Listener) -> (PipeIo, Arc<Relay>) {
    let (pipe, relay, _) = relayed_handler(l);
    (pipe, relay)
}

/// Profiles 1 and 3: message 2 carries the parameters, so the client's session starts
/// while its message 3 is held; the server's session starts once message 3 arrives.
#[tokio::test(start_paused = true)]
async fn profiles_with_a_key_carry_the_parameters_in_message_2() {
    for profile in [1, 3] {
        let l = listener(vec![1, 3]);
        let (p, relay) = relayed(&l);
        let (p, _) = bounded(establish(p, &client(profile))).await.unwrap();
        let c = bounded(Box::pin(zmux::Session::start(
            p,
            zmux::Role::Client,
            config(),
        )))
        .await
        .unwrap();
        // Message 2 alone reached the client, and nothing of it reached the listener.
        assert_eq!(relay.units.load(Ordering::SeqCst), 1);
        assert_eq!(l.stats().sessions, 0);
        relay.release();
        let s = bounded(l.accept()).await.unwrap();
        bounded(c.established()).await.unwrap();
        let echo = tokio::spawn(async move {
            let (mut send, mut recv) = s.accept_bi().await.unwrap();
            let data = recv.read_to_end(1 << 16).await.unwrap();
            send.write_all(&data).await.unwrap();
            send.finish().unwrap();
            s
        });
        let (mut send, mut recv) = c.open_bi(None).await.unwrap();
        send.write_all(b"first bytes").await.unwrap();
        send.finish().unwrap();
        assert_eq!(
            bounded(recv.read_to_end(1 << 16)).await.unwrap(),
            b"first bytes"
        );
        drop(bounded(echo).await.unwrap());
        c.close(zmux::VarInt::ZERO, b"").await;
    }
}

/// A listener for Profiles 1 and 3 whose message 2 carries `len` bytes of application data.
fn listener_with_app_data(len: usize) -> Listener {
    app_data_listener(len, None, ListenerConfig::default())
}

fn app_data_listener(
    len: usize,
    refusal: Option<zmux::RefusalError>,
    mut lc: ListenerConfig,
) -> Listener {
    let server = ServerConfig::new(
        Arc::new(TestGate {
            commits: Arc::default(),
            psk: keys().psk.to_vec(),
            refusal,
        }),
        StaticKey::from_scalar(NODE),
        ServerOptions {
            accepted_profiles: vec![1, 3],
            max_app_data: None,
            app_data: Some(Arc::new(move |_: &AppDataRequest<'_>| {
                Box::pin(async move { Ok(vec![0xa5_u8; len]) }) as BoxFuture<'static, _>
            }) as AppDataSource),
            ..Default::default()
        },
    )
    .expect("valid server configuration");
    lc.inbound_transform = Some(server.transform());
    Listener::new(config(), lc).expect("valid listener configuration")
}

fn unbounded_client(profile: u64) -> ClientConfig {
    let mut cfg = client(profile);
    cfg.max_app_data = None;
    cfg
}

/// The largest application data of message 2 the handshake accepts, measured: message 2 is
/// then exactly at the handshake message floor, so no first bytes fit beside it.
async fn largest_app_data(profile: u64) -> usize {
    let (mut fits, mut over) = (0, zmux::__private::seal::HANDSHAKE_MESSAGE_FLOOR + 1);
    while over - fits > 1 {
        let mid = usize::midpoint(fits, over);
        let (p, _) = relayed(&listener_with_app_data(mid));
        if bounded(establish(p, &unbounded_client(profile)))
            .await
            .is_ok()
        {
            fits = mid;
        } else {
            over = mid;
        }
    }
    fits
}

/// Profiles 1 and 3 where the first bytes do not fit in message 2: the server's
/// application data fills the message to the floor, so the parameters follow the
/// handshake as the carrier's first record and the client's session waits for its
/// message 3 to verify, then both ends exchange data.
#[tokio::test(start_paused = true)]
async fn profiles_with_a_key_send_the_parameters_after_the_handshake_when_they_do_not_fit() {
    for profile in [1, 3] {
        let l = listener_with_app_data(largest_app_data(profile).await);
        let (p, relay) = relayed(&l);
        let (p, _) = bounded(establish(p, &unbounded_client(profile)))
            .await
            .unwrap();
        let mut connect = Box::pin(zmux::Session::start(p, zmux::Role::Client, config()));
        // Message 2 held no parameters: the client cannot start before message 3 verifies.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut connect)
                .await
                .is_err()
        );
        // Nothing but message 2 was written: the server embedded no first bytes, and the
        // parameters follow as a unit of their own once message 3 is released.
        assert_eq!(relay.units.load(Ordering::SeqCst), 1);
        relay.release();
        let c = bounded(connect).await.unwrap();
        let s = bounded(l.accept()).await.unwrap();
        bounded(c.established()).await.unwrap();
        assert!(relay.units.load(Ordering::SeqCst) >= 2);
        let echo = tokio::spawn(async move {
            let (mut send, mut recv) = s.accept_bi().await.unwrap();
            let data = recv.read_to_end(1 << 16).await.unwrap();
            send.write_all(&data).await.unwrap();
            send.finish().unwrap();
            s
        });
        let (mut send, mut recv) = c.open_bi(None).await.unwrap();
        send.write_all(b"after handshake").await.unwrap();
        send.finish().unwrap();
        assert_eq!(
            bounded(recv.read_to_end(1 << 16)).await.unwrap(),
            b"after handshake"
        );
        drop(bounded(echo).await.unwrap());
        c.close(zmux::VarInt::ZERO, b"").await;
    }
}

/// A commit that does not take its client tells it why, behind the parameters of
/// message 2; its handler returns the same refusal.
#[tokio::test(start_paused = true)]
async fn commit_refusal_closes_the_session_presented_in_message_2() {
    let app = zmux::VarInt::from_u32(0x123);
    let reason = format!("{}é", "x".repeat(1023));
    for (refusal, transport) in [
        (zmux::RefusalError::application(app, reason.clone()), None),
        (
            zmux::RefusalError::refused("over quota"),
            Some(zmux::TransportErrorCode::CONNECTION_REFUSED),
        ),
        (
            zmux::RefusalError::failed("the store is gone"),
            Some(zmux::TransportErrorCode::INTERNAL_ERROR),
        ),
    ] {
        let l = listener_with_gate(vec![1], Some(refusal.clone()));
        let (p, relay, handled) = relayed_handler(&l);
        let (p, _) = bounded(establish(p, &client(1))).await.unwrap();
        let c = bounded(Box::pin(zmux::Session::start(
            p,
            zmux::Role::Client,
            config(),
        )))
        .await
        .unwrap();
        bounded(c.established()).await.unwrap();
        assert_eq!(relay.units.load(Ordering::SeqCst), 1);
        relay.release();
        let error = bounded(c.closed()).await;
        assert!(!error.is_retryable());
        match (error, transport) {
            (
                zmux::SessionError::ApplicationClosed {
                    remote: true,
                    code,
                    reason: got,
                },
                None,
            ) => {
                assert_eq!(code, app);
                assert_eq!(got, reason.as_bytes()[..1023]);
            }
            (
                zmux::SessionError::TransportClosed {
                    remote: true,
                    code,
                    reason,
                    ..
                },
                Some(want),
            ) => {
                assert_eq!(code, want);
                assert!(reason.is_empty());
            }
            other => panic!("unexpected close: {other:?}"),
        }
        assert_eq!(l.stats().sessions, 0);
        assert_eq!(l.stats().rejected, 1);
        assert_eq!(relay.units.load(Ordering::SeqCst), 2);
        c.close(zmux::VarInt::ZERO, b"").await;
        assert_eq!(
            bounded(handled).await.unwrap(),
            Err(zmux::HandleError::HostRefused(Box::new(refusal)))
        );
    }
}

/// Without room for the parameters in message 2, the host's own code and reason still
/// reach the client; any other refusal ends the carrier without a byte.
#[tokio::test(start_paused = true)]
async fn commit_refusal_needs_no_parameters_in_message_2() {
    let code = zmux::VarInt::from_u32(7);
    for (refusal, told) in [
        (zmux::RefusalError::application(code, "policy"), true),
        (zmux::RefusalError::refused("over quota"), false),
        (zmux::RefusalError::failed("the store is gone"), false),
    ] {
        for profile in [1, 4] {
            let budget = zmux::MemoryBudget::new(Some(64 << 10));
            let mut limits = ListenerConfig::default();
            limits.memory_budget = Some(budget.clone());
            let l = listener_with(vec![profile], Some(refusal.clone()), limits);
            let (p, relay, handled) = relayed_handler(&l);
            let (p, _) = bounded(establish(p, &client(profile))).await.unwrap();
            assert_eq!(relay.units.load(Ordering::SeqCst), 1);
            relay.release();
            let session = Box::pin(zmux::Session::start(p, zmux::Role::Client, config()));
            let error = match bounded(session).await {
                Ok(c) => bounded(c.closing()).await,
                Err(zmux::ConnectError::SessionLost(e)) => e,
                Err(e) => panic!("{e:?}"),
            };
            match error {
                zmux::SessionError::ApplicationClosed {
                    code: got,
                    reason,
                    remote: true,
                } => assert_eq!((told, got, &reason[..]), (true, code, &b"policy"[..])),
                error => assert!(!told, "{error:?}"),
            }
            assert_eq!(relay.post_reply.load(Ordering::SeqCst) != 0, told);
            let refused = zmux::HandleError::HostRefused(Box::new(refusal.clone()));
            assert_eq!(bounded(handled).await.unwrap(), Err(refused));
            assert_eq!(budget.used(), 0);
        }
    }
}

/// Parameters planned for message 2 that do not fit there give their memory back before
/// the commit refuses the client.
#[tokio::test(start_paused = true)]
async fn commit_refusal_after_an_unsent_offer_leaves_nothing() {
    let code = zmux::VarInt::from_u32(7);
    let len = largest_app_data(1).await;
    for (refusal, told) in [
        (zmux::RefusalError::application(code, "policy"), true),
        (zmux::RefusalError::refused("over quota"), false),
    ] {
        let budget = zmux::MemoryBudget::default();
        let planned = Arc::new(Mutex::new(0));
        let mut limits = ListenerConfig::default();
        limits.memory_budget = Some(budget.clone());
        let asked = planned.clone();
        limits.offer_config = Some(zmux::OfferConfigFn::new(move |_| {
            *asked.lock().unwrap() += 1;
            Ok(None)
        }));
        let l = app_data_listener(len, Some(refusal), limits);
        let (p, relay, handled) = relayed_handler(&l);
        let (p, _) = bounded(establish(p, &unbounded_client(1))).await.unwrap();
        assert_eq!(*planned.lock().unwrap(), 1);
        assert_eq!(budget.used(), 0);
        relay.release();
        let session = Box::pin(zmux::Session::start(p, zmux::Role::Client, config()));
        let error = match bounded(session).await {
            Ok(c) => bounded(c.closing()).await,
            Err(zmux::ConnectError::SessionLost(e)) => e,
            Err(e) => panic!("{e:?}"),
        };
        let application = matches!(
            error,
            zmux::SessionError::ApplicationClosed { code: got, remote: true, .. } if got == code
        );
        assert_eq!(application, told, "{error:?}");
        assert!(bounded(handled).await.unwrap().is_err());
        assert_eq!(budget.used(), 0);
    }
}

/// Clients that stop before message 3 hold offers: the next client still authenticates
/// and gets its session.
#[tokio::test(start_paused = true)]
async fn unfinished_handshakes_leave_room() {
    const STOPPED: usize = 200;
    let budget = zmux::MemoryBudget::new(Some(32 << 20));
    let mut limits = ListenerConfig::default();
    limits.memory_budget = Some(budget.clone());
    limits.limits.max_pending_per_source = STOPPED + 2;
    let l = listener_with(vec![1], None, limits);
    let mut stopped = Vec::new();
    for _ in 0..STOPPED {
        let (p, relay, handled) = relayed_handler(&l);
        let (p, _) = bounded(establish(p, &client(1))).await.unwrap();
        stopped.push((p, relay, handled));
    }
    let held = budget.used();
    // The five offers fill the half they may take; beside them each of their
    // carriers holds some 232 bytes.
    let beside = 5 << 8;
    assert!(held > 0 && held <= (16 << 20) + beside, "hold {held}");
    assert!(!budget.pressure());

    let (p, relay, handled) = relayed_handler(&l);
    let (p, _) = bounded(establish(p, &client(1))).await.unwrap();
    relay.release();
    let c = bounded(Box::pin(zmux::Session::start(
        p,
        zmux::Role::Client,
        config(),
    )))
    .await
    .unwrap();
    let s = bounded(l.accept()).await.unwrap();
    bounded(handled).await.unwrap().unwrap();
    assert!(budget.used() > held);
    c.close(zmux::VarInt::ZERO, b"").await;
    bounded(s.closed()).await;
    drop((c, s));
    for (p, relay, handled) in stopped {
        drop((p, relay));
        assert!(bounded(handled).await.unwrap().is_err());
    }
    for _ in 0..1000 {
        if budget.used() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{:?}", budget.snapshot());
}

/// Profiles 4 and 5: message 2 does not know carrier first bytes; the parameters follow
/// the handshake, so the client's session waits for its message 3 to be verified.
#[tokio::test(start_paused = true)]
async fn profiles_without_a_key_send_the_parameters_at_completion() {
    for profile in [4, 5] {
        let l = listener(vec![4, 5]);
        let (p, relay) = relayed(&l);
        let (p, _) = bounded(establish(p, &client(profile))).await.unwrap();
        let mut connect = Box::pin(zmux::Session::start(p, zmux::Role::Client, config()));
        // Nothing can progress while message 3 is held: the client has no parameters.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut connect)
                .await
                .is_err()
        );
        assert_eq!(relay.units.load(Ordering::SeqCst), 1);
        relay.release();
        let c = bounded(connect).await.unwrap();
        let s = bounded(l.accept()).await.unwrap();
        bounded(c.established()).await.unwrap();
        // The parameters came as a unit of their own, after message 2.
        assert!(relay.units.load(Ordering::SeqCst) >= 2);
        drop(s);
        c.close(zmux::VarInt::ZERO, b"").await;
    }
}

/// A Locator in message 2 names no session before message 3 verifies:
/// a join that names it is held, admitted to no session, until message 3 verified and the
/// session registered; then it joins.
#[tokio::test(start_paused = true)]
async fn a_locator_from_message_2_is_unusable_before_message_3() {
    let l = listener(vec![1, 3]);
    let (p, relay) = relayed(&l);
    let (p, _) = bounded(establish(p, &client(1))).await.unwrap();
    let c = bounded(Box::pin(zmux::Session::start(
        p,
        zmux::Role::Client,
        config(),
    )))
    .await
    .unwrap();
    let (a, b) = duplex(1 << 20);
    let handling = l.clone();
    tokio::spawn(async move {
        handling
            .handle_pipe(PipeIo::new(b), zmux::PipeHint::default())
            .await
    });
    let early = c
        .test_begin_join(
            PipeIo::new(a),
            &PipeOptions::new().with_record_mode(RecordMode::Sealed),
        )
        .unwrap();
    tokio::select! {
        biased;
        () = l.joins_waiting(1) => {}
        r = early.wait_joined() => panic!("the join ended before message 3 verified: {r:?}"),
    }
    assert_eq!((l.stats().sessions, l.stats().joins), (0, 0));
    relay.release();
    let s = bounded(l.accept()).await.unwrap();
    bounded(early.wait_joined()).await.unwrap();
    assert_eq!(l.stats().joins, 1);
    drop(s);
    c.close(zmux::VarInt::ZERO, b"").await;
}

/// A gate that knows two Handles.
struct TwoGate {
    keys: [HandlePsk; 2],
}

impl Gate for TwoGate {
    fn resolve<'a>(
        &'a self,
        handle: &'a [u8],
        _: Option<SocketAddr>,
    ) -> BoxFuture<'a, Result<Resolution, VerifyError>> {
        let psk = self
            .keys
            .iter()
            .find(|k| k.handle == handle)
            .map(|k| k.psk.to_vec())
            .unwrap_or_default();
        Box::pin(async move { Ok(psk.into()) })
    }
    fn credential<'a>(
        &'a self,
        _: &'a [u8],
        _profile: Profile,
        _: &'a [u8],
        _: Option<SocketAddr>,
        _: KeyId,
    ) -> BoxFuture<'a, Result<Option<Credential>, VerifyError>> {
        Box::pin(async { Ok(None) })
    }
    fn commit<'a>(
        &'a self,
        _: Admission<'a>,
        _: Option<SocketAddr>,
    ) -> BoxFuture<'a, Result<AdmittedValue, zmux::RefusalError>> {
        Box::pin(async { Ok(Arc::new("client") as AdmittedValue) })
    }
}

fn two_keys() -> [HandlePsk; 2] {
    [
        derive_handle_psk(&[1; 32], b"tests", b"").unwrap(),
        derive_handle_psk(&[2; 32], b"tests", b"").unwrap(),
    ]
}

/// An offered configuration that selects by the Handle: the parameters in
/// message 2 are the chosen configuration's (the second Handle's session offers no
/// multipath), and they still reach the client before its message 3 reaches the server.
/// Message 1's application data, carrier input, plays no part.
#[tokio::test(start_paused = true)]
async fn the_parameters_follow_the_configuration_chosen_by_handle() {
    let second = two_keys()[1].handle.clone();
    let server = ServerConfig::new(
        Arc::new(TwoGate { keys: two_keys() }),
        StaticKey::from_scalar(NODE),
        ServerOptions::default(),
    )
    .expect("valid server configuration");
    let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let mut lc = ListenerConfig::default();
    lc.inbound_transform = Some(server.transform());
    let s = seen.clone();
    lc.offer_config = Some(zmux::OfferConfigFn::new(move |request| {
        let layer = request.layer.as_ref().expect("a secure handshake");
        s.lock().unwrap().push(layer.handle.clone());
        Ok((layer.handle == second).then(|| {
            let mut single = config();
            single.multipath.steady_attachments = 1;
            single
        }))
    }));
    let l = Listener::new(config(), lc).expect("valid listener configuration");
    for (i, key) in two_keys().into_iter().enumerate() {
        let (p, relay) = relayed(&l);
        let node = StaticKey::from_scalar(NODE).public_key().to_vec();
        let cfg = ClientConfig {
            verifier: Some(Arc::new(PinVerifier::new(key_id(1, &node)))),
            handle: key.handle.clone(),
            psk: key.psk,
            app_data: Some(Arc::new(move |r: &AppDataRequest<'_>| {
                let data = if r.message == 1 {
                    vec![u8::try_from(i).unwrap(); 8]
                } else {
                    Vec::new()
                };
                Box::pin(async move { Ok(data) }) as BoxFuture<'static, _>
            }) as AppDataSource),
            ..Default::default()
        };
        let (p, _) = bounded(establish(p, &cfg)).await.unwrap();
        let c = bounded(Box::pin(zmux::Session::start(
            p,
            zmux::Role::Client,
            config(),
        )))
        .await
        .unwrap();
        // Message 3 still held: the parameters came in message 2.
        assert_eq!(relay.units.load(Ordering::SeqCst), 1);
        relay.release();
        let s = bounded(l.accept()).await.unwrap();
        bounded(c.established()).await.unwrap();
        let expected = if i == 0 {
            zmux::Multipath::InUse
        } else {
            zmux::Multipath::PeerDeclined
        };
        assert_eq!(c.info().multipath, expected);
        assert_eq!(
            seen.lock().unwrap().last().cloned(),
            Some(key.handle.clone())
        );
        drop(s);
        c.close(zmux::VarInt::ZERO, b"").await;
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
}
