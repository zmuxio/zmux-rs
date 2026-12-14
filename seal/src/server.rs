//! The server's Establish, as a listener's inbound transform.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use zmux::proto::listener::RejectError;
use zmux::proto::seal::{Dispatch, Framing, RecordMode, Secret, dispatch};
use zmux::proto::session::CLOSE_HANDOFF_LIMIT;
use zmux::shaping::{Budget, HandshakeShaper, Limits, message_len};
use zmux::{Decision, InboundTransform};
use zmux_seal_proto::{Error, Hello, Profile, Responder, ResponderKeys};

use crate::carrier::Carrier;
use crate::establish::{Peer, StaticKey, binding_of, plan_of, read_frame, shaped_payload};
use crate::profiles::{SERVER_DEFAULT, has_psk};
use crate::trust::{
    Admission, AppData, AppDataRequest, AppDataSource, ConfigError, Gate, Signer, Verifier,
    VerifyError, VerifyInput, ask_app_data, check_pq_auth, guarded, host_panicked, judge,
    signer_panicked,
};
use crate::{
    CredentialFailure, CredentialFailureReason as Reason, credential_value, message_items,
    proof_placeholder,
};

/// The check of [`ServerOptions::allow_record_mode`]: asked outside every
/// lock while the Hello is answered; a later answer is bounded as the
/// handshake is, and one that panics refuses.
#[derive(Clone)]
pub struct ModeCheck(Arc<ModeCheckFn>);

/// The callable behind a [`ModeCheck`].
pub type ModeCheckFn = dyn Fn(RecordMode, &Peer) -> Decision<bool> + Send + Sync;

impl ModeCheck {
    /// The check `f`.
    pub fn new(f: impl Fn(RecordMode, &Peer) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(move |m, p| Decision::Now(f(m, p))))
    }

    /// The check `f`, answering when its future completes; it is given its
    /// own copy of the peer.
    pub fn new_async<F>(f: impl Fn(RecordMode, Peer) -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = bool> + Send + 'static,
    {
        Self(Arc::new(move |m, p| Decision::later(f(m, p.clone()))))
    }

    /// Whether `mode` is allowed for `peer`; a panic refuses.
    async fn allows(&self, mode: RecordMode, peer: &Peer) -> bool {
        let f = &self.0;
        match Decision::catch(|| f(mode, peer)) {
            Some(d) => d.settle().await == Some(true),
            None => false,
        }
    }
}

impl std::fmt::Debug for ModeCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModeCheck(..)")
    }
}

/// Concurrent message 2 construction limits and counters.
/// Clone the same object into each configuration that shares a budget.
#[derive(Debug, Clone)]
pub struct HandshakeLimits {
    total: usize,
    anonymous: usize,
    active: Arc<Mutex<ActiveReplies>>,
}

impl HandshakeLimits {
    /// Sets the total and anonymous limits. A zero anonymous limit disables
    /// anonymous replies. At least one permit is reserved for PSK handshakes.
    ///
    /// # Errors
    ///
    /// The anonymous limit must be below the total limit.
    pub fn new(total: usize, anonymous: usize) -> Result<Self, ConfigError> {
        if anonymous >= total {
            return Err(ConfigError(
                "anonymous handshake limit must be below the total",
            ));
        }
        Ok(Self {
            total,
            anonymous,
            active: Arc::default(),
        })
    }
}

impl Default for HandshakeLimits {
    fn default() -> Self {
        let total = std::thread::available_parallelism().map_or(2, |n| n.get().max(2));
        Self {
            total,
            anonymous: total.div_ceil(2),
            active: Arc::default(),
        }
    }
}

#[derive(Debug, Default)]
struct ActiveReplies {
    total: usize,
    anonymous: usize,
}

struct ReplyPermit {
    active: Arc<Mutex<ActiveReplies>>,
    anonymous: bool,
}

impl Drop for ReplyPermit {
    fn drop(&mut self) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        active.total -= 1;
        active.anonymous -= usize::from(self.anonymous);
    }
}

/// The options of a [`ServerConfig`]; the default accepts Profiles 1 and 3.
#[derive(Clone)]
pub struct ServerOptions {
    /// The accepted Establish Profiles (default 1 and 3, which hold no Profile without a
    /// pre-shared key; an empty list is the configuration error). Listing 4 or 5 is the
    /// only way to accept a Profile without one, which sends the node's credentials to
    /// anonymous clients.
    pub accepted_profiles: Vec<u64>,
    /// Concurrent reply construction. Defaults to available parallelism
    /// (at least two), with half rounded up available to anonymous clients.
    /// Use clones of one limit object to share permits across configurations.
    pub handshake_limits: HandshakeLimits,
    /// The check of a Hello's mode; unset passes only Sealed. Joins have their own,
    /// `Config::allow_record_mode`.
    pub allow_record_mode: Option<ModeCheck>,
    /// Plans the handshake's messages; unset: the selected session's handshake shaper, if any.
    pub shaper: Option<HandshakeShaper>,
    /// The budget the handshake's optional bytes pay under; unset: the selected
    /// session's budget, or the built-in one without a session configuration.
    pub shaping_budget: Option<Budget>,
    /// Bounds each outbound handshake plan before it is written.
    pub shaping_limits: Option<Limits>,
    /// Verifies clients from message 3; unset: clients are not verified, and only
    /// [`Gate::commit`] admits them.
    pub client_verifier: Option<Arc<dyn Verifier>>,
    /// The local application's label of this listener, handed to the Gate and verifier.
    pub local_context: Vec<u8>,
    /// Requires the client's post-quantum authentication: a client verifier is then
    /// required, and not a pin of a static key alone.
    pub require_pq_auth: bool,
    /// Proves message 2 with this key, for clients whose verdict names it. It signs every
    /// Reply that passes message 1: rate-limit there what it costs.
    pub signer: Option<Arc<dyn Signer>>,
    /// Supplies the application data of message 2. Its request holds the PSK identity,
    /// the client's data of message 1 and the local context: the client's static key
    /// comes only with message 3.
    pub app_data: Option<AppDataSource>,
    /// The largest application data of a client's message, in bytes (default
    /// [`DEFAULT_MAX_APP_DATA`](crate::DEFAULT_MAX_APP_DATA), 256; `None`: no bound beyond
    /// the message): a local safety bound, not a protocol limit.
    pub max_app_data: Option<usize>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            accepted_profiles: SERVER_DEFAULT.to_vec(),
            handshake_limits: HandshakeLimits::default(),
            allow_record_mode: None,
            shaper: None,
            shaping_budget: None,
            shaping_limits: None,
            client_verifier: None,
            local_context: Vec::new(),
            require_pq_auth: false,
            signer: None,
            app_data: None,
            max_app_data: Some(crate::DEFAULT_MAX_APP_DATA),
        }
    }
}

impl ServerOptions {
    fn shaping(&self) -> crate::establish::Shaping<'_> {
        crate::establish::Shaping {
            budget: self.shaping_budget.as_ref(),
            limits: self.shaping_limits.as_ref(),
        }
    }

    /// Uses a preselected session configuration's shaping budget and limits for Reply,
    /// the local [`Self::shaping_limits`] tightening them.
    /// Use that configuration (or a clone) for sessions admitted by this transform.
    /// Select these limits before the reply, even if admission chooses other
    /// session settings after authenticating the client.
    ///
    /// # Errors
    ///
    /// The local limits or session budget cannot be resolved.
    pub fn use_session_shaping(
        &mut self,
        session: &mut zmux::Config,
    ) -> Result<(), zmux::InvalidConfig> {
        let (budget, limits) = crate::establish::session_shaping(
            session,
            zmux::Role::Server,
            self.shaping_limits.as_ref(),
        )?;
        self.shaping_budget = Some(budget);
        self.shaping_limits = Some(limits);
        Ok(())
    }
}

impl std::fmt::Debug for ServerOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerOptions")
            .field("accepted_profiles", &self.accepted_profiles)
            .field("handshake_limits", &self.handshake_limits)
            .field("allow_record_mode", &self.allow_record_mode.is_some())
            .field("shaper", &self.shaper.is_some())
            .field("shaping_budget", &self.shaping_budget)
            .field("shaping_limits", &self.shaping_limits.is_some())
            .field("client_verifier", &self.client_verifier.is_some())
            .field("local_context", &self.local_context)
            .field("require_pq_auth", &self.require_pq_auth)
            .field("signer", &self.signer.is_some())
            .field("app_data", &self.app_data.is_some())
            .field("max_app_data", &self.max_app_data)
            .finish()
    }
}

/// The server's side of Establish, validated when it is made ([`ServerConfig::new`]).
#[derive(Clone)]
pub struct ServerConfig {
    gate: Arc<dyn Gate>,
    static_key: Option<StaticKey>,
    accepted: Vec<u64>,
    options: ServerOptions,
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("accepted", &self.accepted)
            .finish_non_exhaustive()
    }
}

impl ServerConfig {
    /// A server with `gate`, its default static key and `options`. The default is the key
    /// of a Handle whose [`Resolution`](crate::Resolution) names none, and of the Profiles
    /// without a pre-shared key (4, 5), which require it; `None` leaves every Handle's
    /// resolution to name its key.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for an all-zero static key, no static key with a Profile without a
    /// pre-shared key accepted, an unknown or reserved Profile among the accepted ones,
    /// and `require_pq_auth` without a client verifier or with a pin of a static key
    /// alone.
    pub fn new(
        gate: Arc<dyn Gate>,
        static_key: impl Into<Option<StaticKey>>,
        options: ServerOptions,
    ) -> Result<Self, ConfigError> {
        let static_key = static_key.into();
        if static_key
            .as_ref()
            .is_some_and(|key| *key.scalar() == [0; 32])
        {
            return Err(ConfigError("ServerConfig without a static key"));
        }
        let listed = &options.accepted_profiles;
        if listed.is_empty() {
            return Err(ConfigError("accepted_profiles is empty"));
        }
        if listed.iter().any(|&v| Profile::from_value(v).is_none()) {
            return Err(ConfigError(
                "accepted_profiles holds an unknown or reserved Profile",
            ));
        }
        if static_key.is_none()
            && listed
                .iter()
                .any(|&v| Profile::from_value(v).is_some_and(|p| !has_psk(p)))
        {
            return Err(ConfigError(
                "ServerConfig without a static key accepts a Profile that has no Handle to resolve a key by",
            ));
        }
        check_pq_auth(options.require_pq_auth, options.client_verifier.as_ref())?;
        let accepted = listed.clone();
        Ok(Self {
            gate,
            static_key,
            accepted,
            options,
        })
    }

    /// The accepted Profiles.
    #[must_use]
    pub fn accepted_profiles(&self) -> &[u64] {
        &self.accepted
    }
}

/// The error class of a refusal, as the secure carrier names refusals.
#[must_use]
pub fn reject_reason(e: &Error) -> &'static str {
    e.class()
}

fn reject(profile: Option<u64>, mode: Option<RecordMode>, reason: &'static str) -> io::Error {
    io::Error::other(RejectError::establish(profile, mode, reason))
}

impl ServerConfig {
    /// The transform of a `ListenerConfig`: a carrier whose first byte is 02 is a Join and a
    /// carrier that begins a record a lane; they pass on untouched. Establish runs on the
    /// others, a split carrier's once its halves are paired.
    ///
    /// In Profiles 1 and 3, message 2 carries the parameters of the session the carrier
    /// would start as its carrier first bytes (secure-carrier/SPEC.md Section 6.3), when the
    /// listener would start one and they fit within the message's 8192 bytes; otherwise,
    /// and in Profiles 4 and 5, they follow once message 3 verified. The session is
    /// configured ([`zmux::ListenerConfig::session_config`]) before message 2, with what
    /// the carrier is known to be by then: its source, the admission's value, and the TLS
    /// below unless the records are Sealed, not the value the gate commits. Its Locator is
    /// registered, and the session started, only once message 3 verified. The reply
    /// uses the session's sampled shaping budget unless an explicit one was supplied.
    #[must_use]
    pub fn transform(self) -> InboundTransform {
        let this = Arc::new(self);
        InboundTransform::new(move |p, hint| {
            let this = this.clone();
            let source = hint.source.or(hint.peer);
            let clock = hint.clock_domain().clone();
            let deadline = hint.transform_deadline();
            let presenter = hint.presenter();
            async move { Box::pin(this.accept_presenting(p, source, &clock, deadline, presenter)).await }
        })
    }

    fn try_reply(&self, anonymous: bool) -> Option<ReplyPermit> {
        let limits = &self.options.handshake_limits;
        let mut active = limits
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if active.total >= limits.total || (anonymous && active.anonymous >= limits.anonymous) {
            return None;
        }
        active.total += 1;
        active.anonymous += usize::from(anonymous);
        Some(ReplyPermit {
            active: limits.active.clone(),
            anonymous,
        })
    }

    /// Establish on `p`: a refusal hands the carrier back with its [`RejectError`], so
    /// that the listener can stall it.
    #[cfg(any(feature = "blocking", test))]
    pub(crate) async fn accept<C: Carrier + 'static>(
        &self,
        p: C,
        source: Option<SocketAddr>,
        clock: &zmux::ClockDomain,
        deadline: Option<std::time::Instant>,
    ) -> io::Result<C> {
        let mut p = p;
        let presenter = p.take_presenter();
        self.accept_presenting(p, source, clock, deadline, presenter)
            .await
    }

    /// [`Self::accept`], with the listener's presenter of the session the carrier would
    /// start: in Profiles 1 and 3 its first flight is message 2's carrier first bytes.
    async fn accept_presenting<C: Carrier + 'static>(
        &self,
        p: C,
        source: Option<SocketAddr>,
        clock: &zmux::ClockDomain,
        deadline: Option<std::time::Instant>,
        presenter: Option<C::Presenter>,
    ) -> io::Result<C> {
        let mut slot = Some(p);
        // The handshake deadline bounds everything before `Gate::commit`; once
        // the commit runs only its own work bounds it, and a value it returns
        // accepts the carrier.
        let committing = AtomicBool::new(false);
        let expiry = async {
            clock.sleep_until(deadline).await;
            if committing.load(Ordering::Acquire) {
                std::future::pending::<()>().await;
            }
        };
        let result = tokio::select! {
            biased;
            result = self.accept_in(&mut slot, (source, &committing), clock, deadline, presenter) => result,
            () = expiry => Err(reject(None, None, "handshake_timeout")),
        };
        match result {
            Ok(p) => Ok(p),
            Err(e) => {
                let refusal = e
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<RejectError>())
                    .cloned();
                match (refusal, slot.take()) {
                    (Some(r), Some(p)) => Err(zmux::proto::listener::Refused::error(r, p)),
                    _ => Err(e),
                }
            }
        }
    }

    async fn accept_in<C: Carrier>(
        &self,
        slot: &mut Option<C>,
        (source, committing): (Option<SocketAddr>, &AtomicBool),
        clock: &zmux::ClockDomain,
        deadline: Option<std::time::Instant>,
        mut presenter: Option<C::Presenter>,
    ) -> io::Result<C> {
        let Some(p) = slot.as_mut() else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        let framing = p.framing();
        let mut buf = Vec::new();
        loop {
            match dispatch(framing, &buf) {
                Dispatch::Establish => break,
                Dispatch::Join => return Ok(take(slot)?.replay(buf)),
                Dispatch::Record if lane_first(&buf, framing) => {
                    return Ok(take(slot)?.replay(buf));
                }
                Dispatch::Other | Dispatch::Reserved | Dispatch::Record if !buf.is_empty() => {
                    return Err(reject(None, None, "unknown_profile"));
                }
                _ => {}
            }
            if framing == Framing::Records {
                buf.clear();
            }
            if p.read(&mut buf).await? == 0 {
                return Err(reject(None, None, "incomplete"));
            }
        }
        let hello = loop {
            match Hello::parse(framing, &buf) {
                Ok(_) => break buf,
                Err(Error::Incomplete { .. }) => {
                    if p.read(&mut buf).await? == 0 {
                        return Err(reject(None, None, "incomplete"));
                    }
                }
                Err(e) => return Err(reject(None, None, e.class())),
            }
        };
        let parsed = Hello::parse(framing, &hello).map_err(|e| reject(None, None, e.class()))?;
        let profile = parsed.profile();
        let mode = parsed.mode();
        let refuse = |reason: &'static str| reject(Some(profile.value()), Some(mode), reason);
        let gate_error = |reason: &'static str, e: VerifyError| {
            io::Error::other(
                RejectError::establish(Some(profile.value()), Some(mode), reason).with_source(e),
            )
        };
        let with_psk = has_psk(profile);
        if !self.accepted.contains(&profile.value()) {
            return Err(refuse("profile_disabled"));
        }
        if mode != RecordMode::Sealed && self.options.allow_record_mode.is_none() {
            return Err(refuse("record_mode"));
        }
        let handle = parsed.handle().to_vec();
        let (psk, chosen) = if with_psk {
            let resolution = guarded(|| self.gate.resolve(&handle, source), host_panicked)
                .await
                .map_err(|e| match e {
                    VerifyError::UnknownHandle => gate_error("unknown_handle", e),
                    e => gate_error("gate_error", e),
                })?;
            resolution.check(profile).map_err(|e| {
                io::Error::other(
                    RejectError::establish(Some(profile.value()), Some(mode), "gate_error")
                        .with_source(e),
                )
            })?;
            // Held as a Secret from here: cleared when the handshake ends.
            (Secret::from(resolution.psk), resolution.static_key)
        } else {
            (Secret::default(), None)
        };
        // Only a Handle can lack a key: `ServerConfig::new` requires the
        // default for the Profiles without a pre-shared key.
        let static_key = chosen
            .as_ref()
            .or(self.static_key.as_ref())
            .ok_or_else(|| refuse("no_static_key"))?;
        let server_key_id = crate::static_key_id(&static_key.public_key());
        // A Hello in Bound is never carrier early data. A carrier without the Bound contract
        // has no Binding to check it with.
        if mode == RecordMode::Bound && p.early_data_possible() {
            return Err(refuse("early_data"));
        }
        let binding =
            Secret::from(binding_of(&*p, mode).map_err(|_| refuse("binding_unavailable"))?);
        let (reply, first) = Responder::read_hello(
            &parsed,
            ResponderKeys {
                psk: &psk,
                static_key: static_key.scalar(),
                binding: &binding,
                max_app_data: self.options.max_app_data,
            },
        )
        .map_err(|e| refuse(e.class()))?;
        drop(psk);
        drop(binding);
        reply.check_reply_key().map_err(|e| refuse(e.class()))?;
        let permit = self
            .try_reply(!with_psk)
            .ok_or_else(|| refuse("handshake_capacity"))?;
        let permit = Arc::new(permit);
        let app_data: Vec<AppData> = AppData::of(1, first.app_data()).into_iter().collect();
        let known = VerifyInput {
            role: zmux::Role::Client,
            profile,
            peer_static: &[],
            psk_identity: with_psk.then_some(handle.as_slice()),
            credential: None,
            peer_app_data: &app_data,
            local_context: &self.options.local_context,
        };
        let own = ask_app_data(
            self.options.app_data.as_ref(),
            AppDataRequest {
                message: 2,
                peer: Some(&known),
                verdict: None,
            },
        )
        .await
        .map_err(|e| gate_error("app_data", e))?;
        let credential = guarded(
            || {
                self.gate.credential(
                    &handle,
                    profile,
                    &self.options.local_context,
                    source,
                    server_key_id,
                )
            },
            host_panicked,
        )
        .await
        .map_err(|e| gate_error("gate_error", e))?;
        let value = credential_value(credential.as_ref());
        let proof = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            proof_placeholder(self.options.signer.as_ref())
        }))
        .map_err(|_| refuse("signer_error"))?;
        if with_psk && let Some(presenting) = presenter.take() {
            presenter = Some(C::identify(presenting, handle.clone()));
        }
        // Profiles 1 and 3 carry the first bytes in message 2 when they fit (Section 6.3).
        let (payload, mut receipt, presented_parameters) = self
            .reply_payload(
                p,
                &mut presenter,
                clock,
                (profile, mode),
                with_psk,
                [&value, &own, &proof],
            )
            .await?;
        let (msg, wait) = match &self.options.signer {
            None => reply.write_reply(&payload).map_err(|e| refuse(e.class()))?,
            Some(signer) => {
                let pending = reply
                    .write_reply_signed(&payload)
                    .map_err(|e| refuse(e.class()))?;
                let sig = sign_reply(signer, pending.message(), permit.clone())
                    .await
                    .map_err(|e| {
                        io::Error::other(
                            RejectError::establish(
                                Some(profile.value()),
                                Some(mode),
                                "signer_error",
                            )
                            .with_source(e),
                        )
                    })?;
                pending.finish(&sig).map_err(|e| refuse(e.class()))?
            }
        };
        drop(permit);
        if deadline.is_some_and(|at| clock.now() >= at) {
            return Err(refuse("handshake_timeout"));
        }
        receipt.at = clock.now();
        debug_assert_eq!(msg.len() as u64, receipt.baseline + receipt.extra);
        p.write(&msg).await?;
        let mut rest = Vec::new();
        // Framing errors and an incomplete Finish use the same refusal
        // as a failed message 3 proof.
        let finish = read_frame(p, framing, &mut rest)
            .await
            .map_err(|e| framing_refusal(e).map_or_else(|e| e, refuse))?;
        let (complete, payload) = wait.read_finish(&finish).map_err(|e| refuse(e.class()))?;
        let peer = self
            .verify_finish(
                &complete,
                &payload,
                with_psk.then_some(&handle),
                (profile, mode),
                app_data,
                server_key_id,
            )
            .await?;
        let value = if let Some(allow) = &self.options.allow_record_mode
            && !allow.allows(mode, &peer).await
        {
            Err(("record_mode", None))
        } else {
            // Every check and the deadline before the commit: once it returns
            // a value, nothing refuses the carrier.
            if deadline.is_some_and(|at| clock.now() >= at) {
                return Err(refuse("handshake_timeout"));
            }
            committing.store(true, Ordering::Release);
            guarded(
                || {
                    self.gate.commit(
                        Admission {
                            handle: &handle,
                            peer: &peer,
                        },
                        source,
                    )
                },
                host_panicked,
            )
            .await
            .map_err(|e| ("commit", Some(e)))
        };
        let value = match value {
            Ok(value) => value,
            Err((reason, cause)) => {
                if presented_parameters {
                    let mut carrier = take(slot)?.finish(rest, complete, mode);
                    let app = match &cause {
                        Some(VerifyError::Refused(app)) => Some(app),
                        _ => None,
                    };
                    write_refusal(&mut carrier, presenter.as_mut(), app, clock).await;
                }
                return Err(cause.map_or_else(|| refuse(reason), |e| gate_error(reason, e)));
            }
        };
        // A Locator in the first bytes is registered with the session the listener
        // starts on this carrier, now that message 3 verified (Section 5 rule 4).
        Ok(take(slot)?
            .finish(rest, complete, mode)
            .with_establish_receipts([Some(receipt), None])
            .admitted(value)
            .psk_identity(with_psk.then_some(handle))
            .presented(presenter))
    }

    /// Selects the Reply shaping and builds the message 2 payload and receipt.
    /// The payload includes carrier first bytes when the presenter can supply them.
    async fn reply_payload<C: Carrier>(
        &self,
        p: &mut C,
        presenter: &mut Option<C::Presenter>,
        clock: &zmux::ClockDomain,
        (profile, mode): (Profile, RecordMode),
        carries_first_bytes: bool,
        [credential, app_data, proof]: [&[u8]; 3],
    ) -> io::Result<(Vec<u8>, zmux::shaping::EstablishReceipt, bool)> {
        let mut shaper = self.options.shaper.clone();
        let mut policy = None;
        if let Some(presenting) = presenter.as_mut()
            && let Some(session) = C::configure_establish(presenting, mode).await
        {
            if shaper.is_none() {
                shaper.clone_from(&session.handshake_shaper);
            }
            if self.options.shaping_budget.is_none() {
                policy = Some(
                    crate::establish::session_shaping(
                        session,
                        zmux::Role::Server,
                        self.options.shaping_limits.as_ref(),
                    )
                    .map_err(|e| {
                        io::Error::other(
                            RejectError::establish(
                                Some(profile.value()),
                                Some(mode),
                                Error::InvalidConfig.class(),
                            )
                            .with_source(e),
                        )
                    })?,
                );
            }
        }
        let shaping = policy.as_ref().map_or_else(
            || self.options.shaping(),
            |(budget, limits)| crate::establish::Shaping {
                budget: Some(budget),
                limits: Some(limits),
            },
        );
        let plan = plan_of::<C>(
            &p.wait(clock),
            p.kind(),
            (shaper.as_ref(), profile),
            shaping,
            "reply",
        )
        .await;
        let framing = p.framing();
        let stream = framing == Framing::ByteStream;
        let over = usize::from(p.overhead());
        let fits = |first: &[u8]| {
            let items = message_items(credential, app_data, first, proof);
            let noise =
                profile.empty_message_len(1) + zmux::proto::seal::encode_payload(&items).len();
            message_len(stream, noise, over).saturating_sub(over)
                <= zmux::proto::seal::HANDSHAKE_MESSAGE_FLOOR
        };
        let first = first_bytes(p, presenter, (carries_first_bytes, mode), fits).await;
        let (payload, receipt) = shaped_payload(
            &plan,
            (1, profile),
            &message_items(credential, app_data, &first, proof),
            (|noise| message_len(stream, noise, over), over),
            (shaping, &[]),
        )
        .map_err(|e| reject(Some(profile.value()), Some(mode), e.class()))?;
        Ok((payload, receipt, !first.is_empty()))
    }

    async fn verify_finish(
        &self,
        complete: &zmux_seal_proto::Complete,
        payload: &zmux_seal_proto::Payload,
        handle: Option<&[u8]>,
        (profile, mode): (Profile, RecordMode),
        mut app_data: Vec<AppData>,
        server_key_id: zmux_seal_proto::KeyId,
    ) -> io::Result<Peer> {
        let client = complete.peer_static().unwrap_or_default().to_vec();
        app_data.extend(AppData::of(3, payload.app_data()));
        let refuse_credentials = |error: CredentialFailure| {
            io::Error::other(
                RejectError::establish(Some(profile.value()), Some(mode), error.class().class())
                    .with_source(error),
            )
        };
        let verdict = match &self.options.client_verifier {
            None => None,
            Some(v) => {
                let credential = payload.credential();
                let input = VerifyInput {
                    role: zmux::Role::Client,
                    profile,
                    peer_static: &client,
                    psk_identity: handle,
                    credential: credential.map(|e| (e.kind, e.credential)),
                    peer_app_data: &app_data,
                    local_context: &self.options.local_context,
                };
                let verdict = judge(v.as_ref(), input).await.map_err(|e| {
                    let rejected = e.is_rejection();
                    let failure = CredentialFailure::new(Reason::Verifier).with_cause(e);
                    if rejected {
                        refuse_credentials(failure)
                    } else {
                        io::Error::other(failure)
                    }
                })?;
                Some(verdict)
            }
        };
        let pq_authenticated = crate::trust::verify_application_data(
            verdict.as_ref(),
            self.options.require_pq_auth,
            |key| complete.check_proof(key, false),
            &mut app_data,
        )
        .map_err(refuse_credentials)?;
        Ok(Peer {
            static_key: client,
            server_key_id: Some(server_key_id),
            credential: payload
                .credential()
                .map(|e| (e.kind, e.credential.to_vec())),
            verdict,
            profile: profile.value(),
            record_mode: mode,
            app_data,
            pq_confidential: profile.pq_confidentiality(),
            pq_authenticated,
        })
    }
}

/// The carrier first bytes of a message 2 in Profiles 1 and 3: the first flight of the
/// session the listener presents on the carrier (Section 6.3), whole, when it `fits` in the
/// message. Otherwise none, and the presenter keeps only the configuration: the listener
/// writes the parameters after the handshake. A carrier with Sealed records, or one of
/// messages, takes them as its first record.
async fn first_bytes<C: Carrier>(
    p: &mut C,
    presenter: &mut Option<C::Presenter>,
    (carries_first_bytes, mode): (bool, RecordMode),
    fits: impl Fn(&[u8]) -> bool,
) -> Vec<u8> {
    let Some(presenting) = presenter.as_mut().filter(|_| carries_first_bytes) else {
        return Vec::new();
    };
    let units = p.first_flight(presenting, mode).await;
    let mut units = units.into_iter();
    let first = units.next().unwrap_or_default();
    if units.next().is_some() || !fits(&first) {
        C::discard_first_flight(presenting);
        return Vec::new();
    }
    first
}

async fn sign_reply(
    signer: &Arc<dyn Signer>,
    message: &[u8],
    permit: Arc<ReplyPermit>,
) -> io::Result<Vec<u8>> {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return guarded(|| signer.sign_with_worker(message, permit), signer_panicked).await;
    };
    let signer = signer.clone();
    let message = message.to_vec();
    runtime
        .spawn(async move {
            guarded(
                || signer.sign_with_worker(&message, permit),
                signer_panicked,
            )
            .await
        })
        .await
        .map_err(io::Error::other)?
}

/// The class of a unit that does not frame (`Ok`), or the carrier's own error (`Err`).
fn framing_refusal(e: io::Error) -> Result<&'static str, io::Error> {
    if e.kind() != io::ErrorKind::InvalidData {
        return if e.kind() == io::ErrorKind::UnexpectedEof {
            Ok("incomplete")
        } else {
            Err(e)
        };
    }
    Ok(e.get_ref()
        .and_then(|e| e.downcast_ref::<Error>())
        .map_or("too_large", |e| e.class()))
}

/// The carrier out of its slot.
fn take<C>(slot: &mut Option<C>) -> io::Result<C> {
    slot.take()
        .ok_or_else(|| io::ErrorKind::NotConnected.into())
}

/// Whether a carrier's first bytes begin `PIPE_LANE`.
fn lane_first(buf: &[u8], framing: Framing) -> bool {
    let lane = zmux::proto::ident::LANE_PREFIX;
    match framing {
        Framing::Records => buf.starts_with(&lane),
        Framing::ByteStream => {
            let width = buf.first().map_or(1, |b| 1usize << (b >> 6));
            buf.get(width) == Some(&lane[0])
        }
    }
}

/// The unstarted session's close after a commit refusal, by the presented
/// session's core, within the close hand-off bound.
async fn write_refusal<C: Carrier>(
    carrier: &mut C,
    presenter: Option<&mut C::Presenter>,
    app: Option<&crate::RefusalError>,
    clock: &zmux::ClockDomain,
) {
    let units = presenter.map_or_else(Vec::new, |p| C::refusal(p, app));
    let write = async {
        for unit in &units {
            carrier.write(unit).await?;
        }
        carrier.shutdown_write().await;
        Ok::<(), io::Error>(())
    };
    let limit = clock.now().checked_add(CLOSE_HANDOFF_LIMIT);
    let _ = zmux::adapter::while_open(clock.sleep_until(limit), write).await;
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
    use zmux::proto::listener::Refused;
    use zmux::{AdmittedValue, CarrierKind};

    use super::*;
    use crate::establish::run_client;
    use crate::key_id;
    use crate::trust::{
        Admission, BoxFuture, Credential, InvalidResolution, PinVerifier, Resolution, Verifier,
        VerifyVerdict,
    };
    use crate::{ClientConfig, ServerOptions, derive_handle_psk};

    /// A message carrier over channels whose second write, the client's Finish, can be
    /// replaced by a unit over the message carriers' 65535-byte limit.
    struct Chan {
        tx: UnboundedSender<Vec<u8>>,
        rx: UnboundedReceiver<Vec<u8>>,
        writes: usize,
        oversize_finish: bool,
        framing: Framing,
        binding: Option<Vec<u8>>,
    }

    fn pair() -> (Chan, Chan) {
        let (a_tx, a_rx) = unbounded_channel();
        let (b_tx, b_rx) = unbounded_channel();
        let end = |tx, rx| Chan {
            tx,
            rx,
            writes: 0,
            oversize_finish: false,
            framing: Framing::Records,
            binding: None,
        };
        (end(a_tx, b_rx), end(b_tx, a_rx))
    }

    #[allow(
        clippy::unused_async_trait_impl,
        reason = "the trait is async; the channel completes writes in place"
    )]
    impl Carrier for Chan {
        fn framing(&self) -> Framing {
            self.framing
        }
        fn kind(&self) -> Option<CarrierKind> {
            None
        }
        fn overhead(&self) -> u16 {
            0
        }
        async fn read(&mut self, into: &mut Vec<u8>) -> io::Result<usize> {
            let Some(m) = self.rx.recv().await else {
                return Ok(0);
            };
            into.extend_from_slice(&m);
            Ok(m.len())
        }
        async fn write(&mut self, unit: &[u8]) -> io::Result<()> {
            self.writes += 1;
            let unit = if self.oversize_finish && self.writes == 2 {
                vec![0; u16::MAX as usize + 1]
            } else {
                unit.to_vec()
            };
            self.tx
                .send(unit)
                .map_err(|_| io::ErrorKind::BrokenPipe.into())
        }
        fn binding(&self) -> Option<Vec<u8>> {
            self.binding.clone()
        }
        fn early_data_possible(&self) -> bool {
            false
        }
        type Wait = zmux::ClockDomain;
        fn wait(&self, clock: &zmux::ClockDomain) -> Self::Wait {
            clock.clone()
        }
        async fn sleep(clock: &zmux::ClockDomain, d: Duration) {
            clock.sleep_until(clock.now().checked_add(d)).await;
        }
        fn finish(self, _: Vec<u8>, _: zmux_seal_proto::Complete, _: RecordMode) -> Self {
            self
        }
        fn admitted(self, _: AdmittedValue) -> Self {
            self
        }
        fn with_establish_receipts(self, _: zmux::shaping::EstablishReceipts) -> Self {
            self
        }
        fn replay(self, _: Vec<u8>) -> Self {
            self
        }
        type Presenter = ();
    }

    struct OneKey(Vec<u8>);

    impl Gate for OneKey {
        fn resolve<'a>(
            &'a self,
            _: &'a [u8],
            _: Option<SocketAddr>,
        ) -> BoxFuture<'a, Result<Resolution, VerifyError>> {
            Box::pin(async { Ok(Resolution::new(self.0.clone())) })
        }
        fn credential<'a>(
            &'a self,
            _: &'a [u8],
            _: Profile,
            _: &'a [u8],
            _: Option<SocketAddr>,
            _: zmux_seal_proto::KeyId,
        ) -> BoxFuture<'a, Result<Option<Credential>, VerifyError>> {
            Box::pin(async { Ok(None) })
        }
        fn commit<'a>(
            &'a self,
            _: Admission<'a>,
            _: Option<SocketAddr>,
        ) -> BoxFuture<'a, Result<AdmittedValue, VerifyError>> {
            Box::pin(async { Ok(Arc::new(()) as AdmittedValue) })
        }
    }

    struct UnavailableVerifier;

    impl Verifier for UnavailableVerifier {
        fn verify<'a>(
            &'a self,
            _: VerifyInput<'a>,
        ) -> BoxFuture<'a, Result<VerifyVerdict, VerifyError>> {
            Box::pin(async { Err(VerifyError::unavailable("verifier offline")) })
        }
    }

    fn hex(value: &serde_json::Value) -> Vec<u8> {
        value
            .as_str()
            .unwrap()
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn anonymous_hello(
        case: &serde_json::Value,
        vector: &serde_json::Value,
        framing: Framing,
    ) -> Vec<u8> {
        let first = &vector["messages"][0];
        let mut noise = hex(&first["noise"]);
        if let Some(n) = case["truncate_noise_msg1_to"].as_u64() {
            noise.truncate(usize::try_from(n).unwrap());
        }
        if case["append_to_noise_msg1_hex"].is_string() {
            noise.extend(hex(&case["append_to_noise_msg1_hex"]));
        }
        if let Some(q) = case["replace_first_kem_coefficient"].as_u64() {
            let [lo, hi] = u16::try_from(q).unwrap().to_le_bytes();
            noise[32] = lo;
            noise[33] = (noise[33] & 0xf0) | hi;
        }
        let mut wire = hex(&first["wire_message"])[..2].to_vec();
        zmux::proto::seal::frame(framing, &mut wire, &noise).unwrap();
        if case["append_to_hello_hex"].is_string() {
            wire.extend(hex(&case["append_to_hello_hex"]));
        }
        wire
    }

    #[tokio::test]
    async fn first_message_anonymous_vectors_observe_the_reply_boundary() {
        let cases: serde_json::Value = serde_json::from_str(include_str!(
            "../../testdata/spec/secure-carrier/vectors/first_message_cases.json"
        ))
        .unwrap();
        let handshakes: serde_json::Value = serde_json::from_str(include_str!(
            "../../testdata/spec/secure-carrier/vectors/handshake.json"
        ))
        .unwrap();
        for case in cases["anonymous"]["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let handshake = case["handshake"]
                .as_str()
                .unwrap_or("profile4-sealed-empty");
            let vector = handshakes
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["name"] == handshake)
                .unwrap();
            for framing in [Framing::Records, Framing::ByteStream] {
                if case["framing"] == "stream" && framing != Framing::ByteStream {
                    continue;
                }
                let accepted = case["accept_profile"].as_bool().unwrap_or(true);
                let capacity = usize::from(case["capacity_available"].as_bool().unwrap_or(true));
                let config = ServerConfig::new(
                    Arc::new(OneKey(Vec::new())),
                    StaticKey::from_scalar(hex(&vector["responder_static"]).try_into().unwrap()),
                    ServerOptions {
                        accepted_profiles: if accepted { vec![4, 5] } else { vec![1, 3] },
                        allow_record_mode: Some(ModeCheck::new(|_, _| true)),
                        handshake_limits: HandshakeLimits::new(2, capacity).unwrap(),
                        ..ServerOptions::default()
                    },
                )
                .unwrap();
                let (mut c, mut s) = pair();
                s.framing = framing;
                s.binding = Some(hex(&vector["binding"]));
                c.tx.send(anonymous_hello(case, vector, framing)).unwrap();
                drop(c.tx);
                let error = config
                    .accept(s, None, &zmux::ClockDomain::default(), None)
                    .await
                    .err()
                    .unwrap();
                let refused = error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<Refused<Chan>>()
                    .unwrap();
                let wants_reply = case["expect_flights"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f == "reply");
                assert_eq!(c.rx.try_recv().is_ok(), wants_reply, "{name}, {framing:?}");
                assert_eq!(
                    zmux::RejectAction::default_for(&zmux::RejectInfo::from_error(
                        refused.error.clone(),
                        None
                    )),
                    zmux::RejectAction::Stall
                );
            }
        }
    }

    #[tokio::test]
    async fn first_message_reply_permit_survives_cancelling_a_signer_wait() {
        use tokio::sync::oneshot;

        struct Sign {
            started: UnboundedSender<oneshot::Sender<()>>,
        }

        impl Signer for Sign {
            fn proof_key(&self) -> (u64, &[u8]) {
                (0, &[])
            }

            fn sign(&self, _: &[u8]) -> BoxFuture<'_, io::Result<Vec<u8>>> {
                let (finished, waiting) = oneshot::channel();
                self.started.send(finished).unwrap();
                Box::pin(async {
                    waiting.await.unwrap();
                    Ok(Vec::new())
                })
            }
        }

        let limits = HandshakeLimits::default();
        assert!(limits.total >= 2);
        assert_eq!(limits.anonymous, limits.total.div_ceil(2));
        assert!(HandshakeLimits::new(2, 2).is_err());
        let limits = HandshakeLimits::new(2, 1).unwrap();
        let make_config = || {
            ServerConfig::new(
                Arc::new(OneKey(Vec::new())),
                StaticKey::from_scalar([7; 32]),
                ServerOptions {
                    handshake_limits: limits.clone(),
                    ..ServerOptions::default()
                },
            )
            .unwrap()
        };
        let config = make_config();
        let another = make_config();
        let permit = Arc::new(config.try_reply(true).unwrap());
        let weak = Arc::downgrade(&permit);
        let (started, mut signers) = unbounded_channel();
        let signer: Arc<dyn Signer> = Arc::new(Sign { started });
        let wait = tokio::spawn(async move { sign_reply(&signer, b"transcript", permit).await });
        let finished = signers.recv().await.unwrap();
        assert!(another.try_reply(true).is_none());
        let psk = another.try_reply(false).unwrap();
        assert!(config.try_reply(true).is_none());
        assert!(another.try_reply(false).is_none());
        wait.abort();
        assert!(wait.await.unwrap_err().is_cancelled());
        assert!(weak.upgrade().is_some());
        assert!(config.try_reply(true).is_none());
        drop(psk);
        assert!(config.try_reply(false).is_some());
        finished.send(()).unwrap();
        while weak.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
        assert!(config.try_reply(true).is_some());
    }

    /// A Finish that does not frame is the client's protocol error: refused, so that the
    /// listener's reject policy applies, rather than closed at once.
    #[tokio::test]
    async fn an_unframed_finish_is_refused() {
        let node = [0x11; 32];
        let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(node));
        let k = derive_handle_psk(&[9; 32], b"tests", b"").unwrap();
        let server = ServerConfig::new(
            Arc::new(OneKey(k.psk.to_vec())),
            StaticKey::from_scalar(node),
            ServerOptions::default(),
        )
        .unwrap();
        let cfg = ClientConfig {
            verifier: Some(Arc::new(PinVerifier::new(key_id(1, public.as_bytes())))),
            handle: k.handle,
            psk: k.psk,
            ..Default::default()
        };
        let (mut c, s) = pair();
        c.oversize_finish = true;
        let client = tokio::spawn(async move { run_client(c, &cfg).await.map(|_| ()) });
        let e = tokio::time::timeout(
            Duration::from_secs(5),
            server.accept(s, None, &zmux::ClockDomain::default(), None),
        )
        .await
        .expect("in time")
        .err()
        .expect("refused");
        let refused = e
            .get_ref()
            .and_then(|e| e.downcast_ref::<Refused<Chan>>())
            .expect("a refusal, not a close");
        assert_eq!(refused.error.reason, "too_large");
        client.abort();
    }

    #[tokio::test]
    async fn unavailable_client_verifier_closes_the_carrier() {
        let node = StaticKey::from_scalar([0x11; 32]);
        let verify = Arc::new(PinVerifier::new(key_id(1, &node.public_key())));
        let k = derive_handle_psk(&[9; 32], b"tests", b"").unwrap();
        let server = ServerConfig::new(
            Arc::new(OneKey(k.psk.to_vec())),
            node,
            ServerOptions {
                client_verifier: Some(Arc::new(UnavailableVerifier)),
                ..ServerOptions::default()
            },
        )
        .unwrap();
        let cfg = ClientConfig {
            verifier: Some(verify),
            handle: k.handle,
            psk: k.psk,
            ..Default::default()
        };
        let (c, s) = pair();
        let client = async {
            let (mut carrier, _) = run_client(c, &cfg).await.unwrap();
            assert_eq!(carrier.read(&mut Vec::new()).await.unwrap(), 0);
        };
        let server = async {
            let error = server
                .accept(s, None, &zmux::ClockDomain::default(), None)
                .await
                .err()
                .expect("verification failed");
            let failure = error
                .get_ref()
                .and_then(|e| e.downcast_ref::<CredentialFailure>())
                .expect("a credential failure without a carrier refusal");
            assert_eq!(failure.class(), Error::CredentialsFailed);
            assert_eq!(failure.reason, Reason::Verifier);
            assert_eq!(
                std::error::Error::source(failure).and_then(|e| e.downcast_ref::<VerifyError>()),
                Some(&VerifyError::unavailable("verifier offline"))
            );
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(client, server);
        })
        .await
        .expect("handshake completes");
    }

    /// A Gate whose `resolve` returns the given outcome.
    struct ScriptedResolve(Result<Resolution, VerifyError>);

    impl Gate for ScriptedResolve {
        fn resolve<'a>(
            &'a self,
            _: &'a [u8],
            _: Option<SocketAddr>,
        ) -> BoxFuture<'a, Result<Resolution, VerifyError>> {
            let outcome = self.0.clone();
            Box::pin(async move { outcome })
        }
        fn credential<'a>(
            &'a self,
            _: &'a [u8],
            _: Profile,
            _: &'a [u8],
            _: Option<SocketAddr>,
            _: zmux_seal_proto::KeyId,
        ) -> BoxFuture<'a, Result<Option<Credential>, VerifyError>> {
            Box::pin(async { Ok(None) })
        }
        fn commit<'a>(
            &'a self,
            _: Admission<'a>,
            _: Option<SocketAddr>,
        ) -> BoxFuture<'a, Result<AdmittedValue, VerifyError>> {
            Box::pin(async { Ok(Arc::new(()) as AdmittedValue) })
        }
    }

    /// `Gate.Resolve`: only `UnknownHandle` is `unknown_handle`; any
    /// other error of `resolve` is `gate_error`.
    #[tokio::test]
    async fn resolve_errors_are_classified() {
        for (error, reason) in [
            (VerifyError::UnknownHandle, "unknown_handle"),
            (VerifyError::unavailable("store offline"), "gate_error"),
            (VerifyError::rejected("no"), "gate_error"),
        ] {
            let refused = refused_by_resolve(Err(error)).await;
            assert_eq!(refused.reason, reason);
        }
    }

    /// A resolved pre-shared key of the wrong length and an all-zero static
    /// key are each `gate_error`, keeping a cause that tells them apart.
    #[tokio::test]
    async fn an_unusable_resolution_is_a_gate_error_with_its_cause() {
        let psk = derive_handle_psk(&[9; 32], b"tests", b"").unwrap().psk;
        for (resolution, cause) in [
            (
                Resolution::new(vec![7; 31]),
                InvalidResolution::PskLength {
                    expected: 32,
                    actual: 31,
                },
            ),
            (
                Resolution::new(psk.to_vec()).with_static_key(StaticKey::from_scalar([0; 32])),
                InvalidResolution::ZeroStaticKey,
            ),
        ] {
            let refused = refused_by_resolve(Ok(resolution)).await;
            assert_eq!(refused.reason, "gate_error");
            assert_eq!(
                std::error::Error::source(&refused)
                    .and_then(|e| e.downcast_ref::<InvalidResolution>()),
                Some(&cause)
            );
        }
    }

    /// The refusal of a server whose Gate resolves to `outcome`.
    async fn refused_by_resolve(outcome: Result<Resolution, VerifyError>) -> RejectError {
        {
            let node = StaticKey::from_scalar([0x11; 32]);
            let k = derive_handle_psk(&[9; 32], b"tests", b"").unwrap();
            let cfg = ClientConfig {
                verifier: Some(Arc::new(PinVerifier::new(key_id(1, &node.public_key())))),
                handle: k.handle,
                psk: k.psk,
                ..Default::default()
            };
            let server = ServerConfig::new(
                Arc::new(ScriptedResolve(outcome)),
                node,
                ServerOptions::default(),
            )
            .unwrap();
            let (c, s) = pair();
            let client = tokio::spawn(async move { run_client(c, &cfg).await.map(|_| ()) });
            let e = tokio::time::timeout(
                Duration::from_secs(5),
                server.accept(s, None, &zmux::ClockDomain::default(), None),
            )
            .await
            .expect("in time")
            .err()
            .expect("refused");
            let refused = e
                .get_ref()
                .and_then(|e| e.downcast_ref::<Refused<Chan>>())
                .expect("a refusal");
            client.abort();
            refused.error.clone()
        }
    }

    /// A clock the test moves.
    #[derive(Clone, Default)]
    struct ManualClock(Arc<ManualInner>);

    #[derive(Default)]
    struct ManualInner {
        offset: std::sync::atomic::AtomicU64,
        moved: tokio::sync::Notify,
        base: std::sync::OnceLock<std::time::Instant>,
    }

    impl std::ops::Deref for ManualClock {
        type Target = ManualInner;
        fn deref(&self) -> &ManualInner {
            &self.0
        }
    }

    impl ManualClock {
        fn advance(&self, by: Duration) {
            self.offset
                .fetch_add(u64::try_from(by.as_nanos()).unwrap(), Ordering::SeqCst);
            self.moved.notify_waiters();
        }
    }

    impl zmux::MonotonicClock for ManualClock {
        fn now(&self) -> std::time::Instant {
            *self.base.get_or_init(std::time::Instant::now)
                + Duration::from_nanos(self.offset.load(Ordering::SeqCst))
        }
        fn sleep_until(
            &self,
            deadline: std::time::Instant,
        ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async move {
                loop {
                    let moved = self.moved.notified();
                    if self.now() >= deadline {
                        return;
                    }
                    moved.await;
                }
            })
        }
    }

    /// A Gate whose `commit` returns only once released.
    struct SlowCommit {
        key: Vec<u8>,
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    impl Gate for Arc<SlowCommit> {
        fn resolve<'a>(
            &'a self,
            _: &'a [u8],
            _: Option<SocketAddr>,
        ) -> BoxFuture<'a, Result<Resolution, VerifyError>> {
            Box::pin(async { Ok(Resolution::new(self.key.clone())) })
        }
        fn credential<'a>(
            &'a self,
            _: &'a [u8],
            _: Profile,
            _: &'a [u8],
            _: Option<SocketAddr>,
            _: zmux_seal_proto::KeyId,
        ) -> BoxFuture<'a, Result<Option<Credential>, VerifyError>> {
            Box::pin(async { Ok(None) })
        }
        fn commit<'a>(
            &'a self,
            _: Admission<'a>,
            _: Option<SocketAddr>,
        ) -> BoxFuture<'a, Result<AdmittedValue, VerifyError>> {
            Box::pin(async {
                let released = self.release.notified();
                self.entered.notify_one();
                released.await;
                Ok(Arc::new(()) as AdmittedValue)
            })
        }
    }

    /// `Gate.Commit`: the handshake deadline is judged before the
    /// commit; one that passes while it runs does not refuse the carrier it
    /// accepts.
    #[tokio::test]
    async fn a_commit_that_outlives_the_deadline_accepts() {
        let node = StaticKey::from_scalar([0x11; 32]);
        let k = derive_handle_psk(&[9; 32], b"tests", b"").unwrap();
        let gate = Arc::new(SlowCommit {
            key: k.psk.to_vec(),
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let cfg = ClientConfig {
            verifier: Some(Arc::new(PinVerifier::new(key_id(1, &node.public_key())))),
            handle: k.handle,
            psk: k.psk,
            ..Default::default()
        };
        let server =
            ServerConfig::new(Arc::new(gate.clone()), node, ServerOptions::default()).unwrap();
        let manual = ManualClock::default();
        let clock = zmux::ClockDomain::with_source(manual.clone());
        let deadline = clock.now().checked_add(Duration::from_secs(10));
        let (c, s) = pair();
        let client = tokio::spawn(async move { run_client(c, &cfg).await.map(|_| ()) });
        let accept = server.accept(s, None, &clock, deadline);
        let drive = async {
            gate.entered.notified().await;
            // The deadline passes while the commit runs.
            manual.advance(Duration::from_secs(60));
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            gate.release.notify_one();
        };
        let (accepted, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(accept, drive)
        })
        .await
        .expect("in time");
        assert!(
            accepted.is_ok(),
            "refused after its commit: {:?}",
            accepted.err()
        );
        client.abort();
    }
}
