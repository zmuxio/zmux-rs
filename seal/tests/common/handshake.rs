use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::sync::Notify;
use zmux::__private::seal::{Framing, cut_unit};
use zmux::{AdmittedValue, Listener, PipeIo};
use zmux_seal::*;

pub(super) const NODE: [u8; 32] = [0x11; 32];

pub(super) struct TestGate {
    pub(super) commits: Arc<AtomicUsize>,
    pub(super) psk: Vec<u8>,
    pub(super) refusal: Option<zmux::RefusalError>,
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
    ) -> BoxFuture<'a, Result<AdmittedValue, zmux::RefusalError>> {
        Box::pin(async {
            self.commits.fetch_add(1, Ordering::SeqCst);
            match self.refusal.clone() {
                Some(error) => Err(error),
                None => Ok(Arc::new("client 1") as AdmittedValue),
            }
        })
    }
}

pub(super) fn keys() -> HandlePsk {
    derive_handle_psk(&[9; 32], b"tests", b"").unwrap()
}

pub(super) fn client(profile: u64) -> ClientConfig {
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
pub(super) struct Relay {
    answered: AtomicBool,
    released: AtomicBool,
    release: Notify,
    pub(super) units: AtomicUsize,
    pub(super) post_reply: AtomicUsize,
    pub(super) finish: Notify,
    pub(super) held: Mutex<Vec<u8>>,
}

impl Relay {
    pub(super) fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.release.notify_one();
    }
}

type Handled = tokio::task::JoinHandle<Result<(), zmux::HandleError>>;

/// Forward Reply and hold Finish until the test releases it.
pub(super) fn relayed_handler(l: &Listener) -> (PipeIo, Arc<Relay>, Handled) {
    let (client, near) = duplex(1 << 20);
    let (far, server) = duplex(1 << 20);
    let relay = Arc::new(Relay::default());
    let l = l.clone();
    let handled = tokio::spawn(async move {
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
                Ok(0) | Err(_) => {
                    let _ = near_w.shutdown().await;
                    return;
                }
                Ok(n) => n,
            };
            r.answered.store(true, Ordering::SeqCst);
            if r.released.load(Ordering::SeqCst) {
                r.post_reply.fetch_add(n, Ordering::SeqCst);
            }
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
                        r.finish.notify_one();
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
    (PipeIo::new(client), relay, handled)
}

/// Bounds a step that must end; with the clock paused it fires only once nothing can
/// progress.
pub(super) async fn bounded<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), f)
        .await
        .expect("watchdog")
}
