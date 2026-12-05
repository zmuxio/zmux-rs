//! The server's zmux parameters in message 2 (secure-carrier/SPEC.md Section 6.3): in
//! Profiles 1 and 3 a client that offers to receive first bytes has the parameters, and its session,
//! while its message 3 has not reached the server; in Profiles 4 and 5 they follow the
//! handshake. A Locator they carry is not usable for a join before message 3 verifies
//! (Section 5 rule 4).
//!
//! A relay between the ends holds what the client writes once the server answered: its
//! message 3 and anything after it, until the test releases them. The runtime's clock is
//! paused, so a watchdog that fires means nothing could progress.

#![allow(
    clippy::many_single_char_names,
    reason = "l, c, s, a and b name the listener, sessions and duplex ends throughout"
)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::sync::Notify;
use zmux::proto::seal::{Framing, RecordMode, cut_unit};
use zmux::{AdmittedValue, Config, Listener, ListenerConfig, PipeAuth, PipeIo, PipeOptions};
use zmux_seal::*;

const NODE: [u8; 32] = [0x11; 32];

struct TestGate {
    psk: Vec<u8>,
    refusal: Option<VerifyError>,
}

impl Gate for TestGate {
    fn resolve<'a>(
        &'a self,
        _: &'a [u8],
        _: Option<SocketAddr>,
    ) -> BoxFuture<'a, Result<Resolution, VerifyError>> {
        Box::pin(async { Ok(self.psk.clone().into()) })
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
    ) -> BoxFuture<'a, Result<AdmittedValue, VerifyError>> {
        Box::pin(async {
            match self.refusal.clone() {
                Some(error) => Err(error),
                None => Ok(Arc::new("client 1") as AdmittedValue),
            }
        })
    }
}

fn keys() -> HandlePsk {
    derive_handle_psk(&[9; 32], b"tests", b"").unwrap()
}

fn config() -> Config {
    let mut c = Config::default();
    c.session_policy.limits.steady_attachments = 4;
    c.pipe_auth = PipeAuth::none();
    c
}

fn listener(profiles: Vec<u64>) -> Listener {
    listener_with_gate(profiles, None)
}

fn listener_with_gate(profiles: Vec<u64>, refusal: Option<VerifyError>) -> Listener {
    let server = ServerConfig::new(
        Arc::new(TestGate {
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
    let mut lc = ListenerConfig::default();
    lc.inbound_transform = Some(server.transform());
    Listener::new(config(), lc).expect("valid listener configuration")
}

fn client(profile: u64) -> ClientConfig {
    let node = StaticKey::from_scalar(NODE).public_key().to_vec();
    let k = keys();
    let mut cfg = ClientConfig {
        verifier: Some(Arc::new(PinVerifier::new(key_id(1, &node)))),
        ..Default::default()
    };
    if profile == 1 || profile == 3 {
        cfg.handle = k.handle;
        cfg.psk = k.psk;
    }
    cfg.allowed_profiles = vec![profile];
    cfg
}

/// The relay's state: whether the server wrote, the units it wrote, and the
/// release of what the client wrote after that.
#[derive(Default)]
struct Relay {
    answered: AtomicBool,
    released: AtomicBool,
    release: Notify,
    units: AtomicUsize,
    held: Mutex<Vec<u8>>,
}

impl Relay {
    fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.release.notify_one();
    }
}

/// A client end on `l` through a relay: the server's bytes pass at once, counted in
/// byte-stream units; the client's pass until the server first wrote, and are held after
/// that until [`Relay::release`].
fn relayed(l: &Listener) -> (PipeIo, Arc<Relay>) {
    let (client, near) = duplex(1 << 20);
    let (far, server) = duplex(1 << 20);
    let relay = Arc::new(Relay::default());
    let l = l.clone();
    tokio::spawn(async move {
        l.handle_pipe(PipeIo::new(server), zmux::PipeHint::default())
            .await
    });
    let (mut near_r, mut near_w) = tokio::io::split(near);
    let (mut far_r, mut far_w) = tokio::io::split(far);
    let r = relay.clone();
    tokio::spawn(async move {
        let mut buf = vec![0; 1 << 16];
        let mut pending = Vec::new();
        loop {
            let n = match far_r.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            r.answered.store(true, Ordering::SeqCst);
            pending.extend_from_slice(&buf[..n]);
            while let Ok((_, used)) = cut_unit(Framing::ByteStream, &pending) {
                pending.drain(..used);
                r.units.fetch_add(1, Ordering::SeqCst);
            }
            if near_w.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    });
    let r = relay.clone();
    tokio::spawn(async move {
        let mut buf = vec![0; 1 << 16];
        let forward = async |far_w: &mut tokio::io::WriteHalf<DuplexStream>, bytes: &[u8]| {
            far_w.write_all(bytes).await.is_ok()
        };
        loop {
            tokio::select! {
                read = near_r.read(&mut buf) => {
                    let n = match read {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    if r.answered.load(Ordering::SeqCst) && !r.released.load(Ordering::SeqCst) {
                        r.held.lock().unwrap().extend_from_slice(&buf[..n]);
                    } else if !forward(&mut far_w, &buf[..n]).await {
                        return;
                    }
                }
                () = r.release.notified() => {
                    let held = std::mem::take(&mut *r.held.lock().unwrap());
                    if !forward(&mut far_w, &held).await {
                        return;
                    }
                }
            }
        }
    });
    (PipeIo::new(client), relay)
}

/// Bounds a step that must end; with the clock paused it fires only once nothing can
/// progress.
async fn bounded<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), f)
        .await
        .expect("watchdog")
}

/// Profiles 1 and 3: message 2 carries the parameters, so the client's session starts
/// while its message 3 is held; the server's session starts once message 3 arrives.
#[tokio::test(start_paused = true)]
async fn profiles_with_a_key_carry_the_parameters_in_message_2() {
    for profile in [1, 3] {
        let l = listener(vec![1, 3]);
        let (p, relay) = relayed(&l);
        let (p, _) = bounded(establish(p, &client(profile))).await.unwrap();
        let c = bounded(Box::pin(zmux::Session::connect(p, config())))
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
        let (mut send, mut recv) = c.open_bi().await.unwrap();
        send.write_all(b"first bytes").await.unwrap();
        send.finish().unwrap();
        assert_eq!(
            bounded(recv.read_to_end(1 << 16)).await.unwrap(),
            b"first bytes"
        );
        drop(bounded(echo).await.unwrap());
        c.close().await;
    }
}

#[tokio::test(start_paused = true)]
async fn commit_refusal_closes_the_session_presented_in_message_2() {
    let code = zmux::VarInt::from_u32(0x123);
    let reason = format!("{}é", "x".repeat(1023));
    for app in [false, true] {
        let refusal = if app {
            VerifyError::Refused(RefusalError {
                code,
                reason: reason.clone(),
            })
        } else {
            VerifyError::rejected("over quota")
        };
        let l = listener_with_gate(vec![1], Some(refusal));
        let (p, relay) = relayed(&l);
        let (p, _) = bounded(establish(p, &client(1))).await.unwrap();
        let c = bounded(Box::pin(zmux::Session::connect(p, config())))
            .await
            .unwrap();
        bounded(c.established()).await.unwrap();
        assert_eq!(relay.units.load(Ordering::SeqCst), 1);
        relay.release();
        let error = bounded(c.closed()).await;
        assert!(!error.is_retryable());
        match error {
            zmux::SessionError::ApplicationClosed {
                remote: true,
                code: got,
                reason: got_reason,
            } if app => {
                assert_eq!(got, code);
                assert_eq!(got_reason, reason.as_bytes()[..1023]);
            }
            zmux::SessionError::TransportClosed {
                remote: true,
                code,
                reason,
                ..
            } if !app => {
                assert_eq!(code, zmux::TransportErrorCode::CONNECTION_REFUSED);
                assert!(reason.is_empty());
            }
            other => panic!("unexpected close: {other:?}"),
        }
        assert_eq!(l.stats().sessions, 0);
        assert_eq!(relay.units.load(Ordering::SeqCst), 2);
    }
}

/// A PSK client with an empty Hello payload gets the parameters as a separate record.
#[tokio::test(start_paused = true)]
async fn first_bytes_are_not_sent_to_legacy_client() {
    use zmux_seal_proto::{Initiator, InitiatorConfig};

    bounded(Box::pin(async {
        let l = listener(vec![1, 3]);
        let (mut client, server) = duplex(1 << 20);
        let listener = l.clone();
        tokio::spawn(async move {
            listener
                .handle_pipe(PipeIo::new(server), zmux::PipeHint::default())
                .await
        });
        let key = keys();
        let mode = RecordMode::Sealed;
        let init = Initiator::new(InitiatorConfig {
            profile: Profile::from_value(1).unwrap(),
            mode,
            framing: Framing::ByteStream,
            handle: &key.handle,
            psk: &key.psk,
            static_key: &[0x23; 32],
            binding: &[],
            max_app_data: Some(DEFAULT_MAX_APP_DATA),
        })
        .unwrap();
        let (hello, wait) = init.write_hello(&[]).unwrap();
        client.write_all(&hello).await.unwrap();

        let length = client.read_u16().await.unwrap();
        let mut reply = vec![0; usize::from(length)];
        client.read_exact(&mut reply).await.unwrap();
        let verified = wait.read_reply(&reply).unwrap();
        assert_eq!(
            verified.peer_static(),
            StaticKey::from_scalar(NODE).public_key()
        );
        assert!(verified.payload().first_bytes().is_none());
        let (finish, complete) = verified.accept().write_finish(&[]).unwrap();
        client.write_all(&finish).await.unwrap();

        let exporter = complete.exporter_only();
        let (sealer, opener) = complete.into_records().unwrap();
        let pipe = PipeIo::new(client)
            .seal_records(sealer, opener)
            .with_secure_first_pipe(mode)
            .with_handshake_exporter(move |label, context, output| {
                match exporter.export(label.as_bytes(), context, output.len()) {
                    Ok(bytes) => {
                        output.copy_from_slice(&bytes);
                        true
                    }
                    Err(_) => false,
                }
            });
        let client = zmux::Session::connect(pipe, config()).await.unwrap();
        let server = l.accept().await.unwrap();
        client.established().await.unwrap();
        let (mut send, _) = client.open_bi().await.unwrap();
        send.write_all(b"legacy client").await.unwrap();
        send.finish().unwrap();
        let (_, mut recv) = server.accept_bi().await.unwrap();
        assert_eq!(recv.read_to_end(64).await.unwrap(), b"legacy client");
        client.close().await;
    }))
    .await;
}

/// Profiles 4 and 5: message 2 does not know carrier first bytes; the parameters follow
/// the handshake, so the client's session waits for its message 3 to be verified.
#[tokio::test(start_paused = true)]
async fn profiles_without_a_key_send_the_parameters_at_completion() {
    for profile in [4, 5] {
        let l = listener(vec![4, 5]);
        let (p, relay) = relayed(&l);
        let (p, _) = bounded(establish(p, &client(profile))).await.unwrap();
        let mut connect = Box::pin(zmux::Session::connect(p, config()));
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
        c.close().await;
    }
}

/// A Locator in message 2 names no session before message 3 verifies (Section 5 rule 4):
/// a join that names it is held, admitted to no session, until message 3 verified and the
/// session registered; then it joins.
#[tokio::test(start_paused = true)]
async fn a_locator_from_message_2_is_unusable_before_message_3() {
    let l = listener(vec![1, 3]);
    let (p, relay) = relayed(&l);
    let (p, _) = bounded(establish(p, &client(1))).await.unwrap();
    let c = bounded(Box::pin(zmux::Session::connect(p, config())))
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
            PipeOptions::new().with_record_mode(RecordMode::Sealed),
        )
        .unwrap();
    tokio::select! {
        biased;
        () = l.joins_waiting(1) => {}
        r = early.joined() => panic!("the join ended before message 3 verified: {r:?}"),
    }
    assert_eq!((l.stats().sessions, l.stats().joins), (0, 0));
    relay.release();
    let s = bounded(l.accept()).await.unwrap();
    bounded(early.joined()).await.unwrap();
    assert_eq!(l.stats().joins, 1);
    drop(s);
    c.close().await;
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
    ) -> BoxFuture<'a, Result<AdmittedValue, VerifyError>> {
        Box::pin(async { Ok(Arc::new("client") as AdmittedValue) })
    }
}

fn two_keys() -> [HandlePsk; 2] {
    [
        derive_handle_psk(&[1; 32], b"tests", b"").unwrap(),
        derive_handle_psk(&[2; 32], b"tests", b"").unwrap(),
    ]
}

/// A per-peer session configuration that selects by the PSK identity: the parameters in
/// message 2 are the chosen configuration's (the second Handle's session offers no
/// multipath), and they still reach the client before its message 3 reaches the server.
/// Message 1's application data, carrier input, plays no part.
#[tokio::test(start_paused = true)]
async fn the_parameters_follow_the_configuration_chosen_by_psk_identity() {
    let second = two_keys()[1].handle.clone();
    let server = ServerConfig::new(
        Arc::new(TwoGate { keys: two_keys() }),
        StaticKey::from_scalar(NODE),
        ServerOptions::default(),
    )
    .expect("valid server configuration");
    let seen: Arc<Mutex<Vec<Option<Vec<u8>>>>> = Arc::default();
    let mut lc = ListenerConfig::default();
    lc.inbound_transform = Some(server.transform());
    let s = seen.clone();
    lc.session_config = Some(zmux::SessionConfigFn::new(move |carrier| {
        s.lock().unwrap().push(carrier.psk_identity.clone());
        if carrier.psk_identity.as_deref() == Some(&second[..]) {
            let mut single = config();
            single.session_policy.limits.steady_attachments = 1;
            Ok(Some(single))
        } else {
            Ok(None)
        }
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
        let c = bounded(Box::pin(zmux::Session::connect(p, config())))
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
        assert_eq!(c.multipath(), expected);
        assert_eq!(
            seen.lock().unwrap().last().cloned().flatten(),
            Some(key.handle.clone())
        );
        drop(s);
        c.close().await;
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
}
