//! The server's static key chosen per Handle (`Gate::resolve`): two Handles on one
//! listener, each pinned to its own key, and the key's `KeyId` handed to the gate.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::duplex;
use zmux::{AdmittedValue, Config, Listener, ListenerConfig, PipeAuth, PipeIo};
use zmux_seal::*;

const DEFAULT: [u8; 32] = [0x11; 32];
const FIRST: [u8; 32] = [0x22; 32];
const SECOND: [u8; 32] = [0x33; 32];

fn key_of(scalar: [u8; 32]) -> StaticKey {
    StaticKey::from_scalar(scalar)
}

fn id_of(scalar: [u8; 32]) -> KeyId {
    static_key_id(&key_of(scalar).public_key())
}

fn handle(n: u8) -> HandlePsk {
    derive_handle_psk(&[9; 32], b"tests", &[n]).unwrap()
}

/// Handle 1 pins `FIRST`, handle 2 `SECOND`, handle 3 the default.
#[derive(Default)]
struct KeyedGate {
    credentials: Mutex<Vec<KeyId>>,
    commits: Mutex<Vec<Option<KeyId>>>,
}

impl Gate for KeyedGate {
    fn resolve<'a>(
        &'a self,
        wanted: &'a [u8],
        _: Option<SocketAddr>,
    ) -> BoxFuture<'a, Result<Resolution, VerifyError>> {
        let found = (1..=3).find(|&n| handle(n).handle == wanted);
        Box::pin(async move {
            let Some(n) = found else {
                return Err(VerifyError::rejected("unknown handle"));
            };
            let resolution = Resolution::new(handle(n).psk.to_vec());
            Ok(match n {
                1 => resolution.with_static_key(key_of(FIRST)),
                2 => resolution.with_static_key(key_of(SECOND)),
                _ => resolution,
            })
        })
    }

    fn credential<'a>(
        &'a self,
        _: &'a [u8],
        _: Profile,
        _: &'a [u8],
        _: Option<SocketAddr>,
        server_key_id: KeyId,
    ) -> BoxFuture<'a, Result<Option<Credential>, VerifyError>> {
        self.credentials.lock().unwrap().push(server_key_id);
        Box::pin(async { Ok(None) })
    }

    fn commit<'a>(
        &'a self,
        admission: Admission<'a>,
        _: Option<SocketAddr>,
    ) -> BoxFuture<'a, Result<AdmittedValue, zmux::RefusalError>> {
        self.commits
            .lock()
            .unwrap()
            .push(admission.peer.server_key_id);
        Box::pin(async { Ok(Arc::new(()) as AdmittedValue) })
    }
}

fn listener(gate: Arc<KeyedGate>, default: Option<StaticKey>) -> Listener {
    let server = ServerConfig::new(gate, default, ServerOptions::default()).unwrap();
    let mut lc = ListenerConfig::default();
    lc.inbound_transform = Some(server.transform());
    let mut c = Config::default();
    c.multipath.pipe_auth = PipeAuth::default();
    Listener::new(c, lc).unwrap()
}

async fn run(listener: &Listener, n: u8, pinned: [u8; 32]) -> std::io::Result<(PipeIo, Peer)> {
    let k = handle(n);
    let cfg = ClientConfig {
        verifier: Some(Arc::new(PinVerifier::new(id_of(pinned)))),
        handle: k.handle,
        psk: k.psk,
        reply_timeout: Some(Duration::from_millis(500)),
        ..Default::default()
    };
    let (near, far) = duplex(1 << 20);
    let listener = listener.clone();
    tokio::spawn(async move {
        listener
            .handle_pipe(PipeIo::new(far), zmux::PipeHint::default())
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), establish(PipeIo::new(near), &cfg))
        .await
        .expect("in time")
}

#[tokio::test]
async fn each_handle_is_served_under_its_own_key() {
    let gate = Arc::new(KeyedGate::default());
    let l = listener(gate.clone(), Some(key_of(DEFAULT)));
    for (n, key) in [(1, FIRST), (2, SECOND), (3, DEFAULT)] {
        let (_, peer) = run(&l, n, key).await.expect("the client pins the key");
        assert_eq!(peer.static_key, key_of(key).public_key());
    }
    // A client that pins another Handle's key does not get through.
    assert!(run(&l, 1, SECOND).await.is_err());
    assert!(run(&l, 2, DEFAULT).await.is_err());
    // The gate saw the key of each handshake in the credential request, and in
    // the commit of the three clients that passed.
    let expected = [id_of(FIRST), id_of(SECOND), id_of(DEFAULT)];
    assert_eq!(gate.commits.lock().unwrap().clone(), expected.map(Some));
    assert_eq!(gate.credentials.lock().unwrap()[..3], expected);
}

#[tokio::test]
async fn a_server_without_a_default_key_serves_the_handles_that_name_one() {
    let gate = Arc::new(KeyedGate::default());
    let l = listener(gate.clone(), None);
    run(&l, 1, FIRST).await.expect("handle 1 names its key");
    // Handle 3 names none and the server has no default: refused, unanswered.
    let e = run(&l, 3, DEFAULT).await.unwrap_err();
    assert!(
        e.get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<NoReply>),
        "{e}"
    );
    assert_eq!(gate.commits.lock().unwrap().len(), 1);
}

#[test]
fn a_profile_without_a_handle_needs_the_default_key() {
    let gate = Arc::new(KeyedGate::default());
    let options = ServerOptions {
        accepted_profiles: vec![1, 4],
        ..ServerOptions::default()
    };
    assert!(ServerConfig::new(gate.clone(), None, options.clone()).is_err());
    assert!(ServerConfig::new(gate.clone(), key_of(DEFAULT), options).is_ok());
    assert!(ServerConfig::new(gate, None, ServerOptions::default()).is_ok());
}
