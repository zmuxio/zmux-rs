//! The client's Establish.

use std::sync::{Arc, OnceLock};
use std::{fmt, io};

use zmux::__private::seal::{Framing, RecordMode, cut_unit};
use zmux::shaping::{
    AccountId, Budget, HandshakePayer, HandshakeShaper, HandshakeView, Limits, PlanAnswer,
    UnitPlan, ask_handshake, establish_hello_len, fit_item, item_size, message_len,
};
use zmux::{CarrierKind, PipeIo};
use zmux_seal_proto::{Error, Initiator, InitiatorConfig, KeyId, Profile};

use crate::carrier::Carrier;
use crate::profiles::{client_default, has_psk};
use crate::trust::{
    AppData, AppDataRequest, AppDataSource, ConfigError, Credential, Signer, Verifier, VerifyError,
    VerifyInput, VerifyVerdict, ask_app_data, check_pq_auth, judge,
};
use crate::{
    CredentialFailure, CredentialFailureReason as Reason, MAX_FRAME, credential_value,
    handshake_payload, message_items, proof_placeholder,
};

/// The shaping an Establish writes under: the selected session's budget, the built-in one
/// when none was selected, and the local limits.
#[derive(Clone, Copy)]
pub(crate) struct Shaping<'a> {
    pub(crate) budget: Option<&'a Budget>,
    pub(crate) limits: Option<&'a Limits>,
}

impl Shaping<'_> {
    fn with<T>(self, f: impl FnOnce(&Budget, &Limits) -> T) -> T {
        let budget = self.budget.map_or_else(
            || std::borrow::Cow::Owned(Budget::lightweight()),
            std::borrow::Cow::Borrowed,
        );
        let none = Limits::default();
        f(&budget, self.limits.unwrap_or(&none))
    }

    /// The accounts that pay the messages of one Establish.
    pub(crate) fn payer(self) -> HandshakePayer {
        self.with(|_, limits| HandshakePayer::new(self.budget, limits))
    }
}

/// Asks the hook about a message and waits as it says.
/// Each handshake family has its own name: a plan made for the lengths of one is never
/// applied to another.
pub(crate) async fn plan_of<C: Carrier>(
    wait: &C::Wait,
    (kind, variant): (Option<CarrierKind>, Option<Arc<str>>),
    (shaper, profile): (Option<&HandshakeShaper>, Profile),
    shaping: Shaping<'_>,
    message: &'static str,
) -> UnitPlan {
    let Some(shaper) = shaper else {
        return UnitPlan::default();
    };
    let view = HandshakeView::new(kind, variant, profile.handshake_name(), message);
    let rules = shaping.with(|budget, limits| limits.rules_under(budget));
    let PlanAnswer::Plan(plan) = ask_handshake(shaper, &view, &rules) else {
        return UnitPlan::default();
    };
    if !plan.delay.is_zero() {
        C::sleep(wait, plan.delay).await;
    }
    plan
}

/// Resolves the selected session's budget and its local limits, tightened by `local`.
pub(crate) fn session_shaping(
    session: &mut zmux::Config,
    role: zmux::Role,
    local: Option<&Limits>,
) -> Result<(Budget, Limits), zmux::InvalidConfig> {
    if let Some(local) = local {
        local.validate()?;
    }
    let (budget, mut limits) = session.prepare_establish_shaping(role)?;
    if let Some(local) = local {
        limits.no_padding |= local.no_padding;
        limits.no_pause |= local.no_pause;
        limits.no_injection |= local.no_injection;
        limits.max_added_delay = match (limits.max_added_delay, local.max_added_delay) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        // The local accounts follow the session's, their requirements with them.
        let base = u8::try_from(limits.accounts.len()).unwrap_or(u8::MAX);
        limits.accounts.extend(local.accounts.iter().cloned());
        limits.require.extend(local.require.iter().map(|r| {
            let mut r = *r;
            r.account = AccountId(base.saturating_add(r.account.0));
            r
        }));
        limits.validate()?;
        budget.validate_under(&limits)?;
    }
    Ok((budget, limits))
}

/// The outgoing payload of this unit's chosen layout, its padding paid by `payer`.
pub(crate) fn shaped_payload(
    plan: &UnitPlan,
    (seq, profile): (usize, Profile),
    items: &[(u64, &[u8])],
    (head, over): (impl Fn(usize) -> usize, usize),
    payer: &mut HandshakePayer,
) -> Result<Vec<u8>, Error> {
    let noise = profile.empty_message_len(seq) + zmux::__private::seal::encode_payload(items).len();
    let baseline = head(noise).saturating_sub(over);
    let room = zmux::__private::seal::MAX_UNIT
        .saturating_sub(noise)
        .min(zmux::__private::seal::HANDSHAKE_MESSAGE_FLOOR.saturating_sub(baseline));
    let admitted = payer.allowance(plan.charge);
    let allowance = plan
        .handshake_room(baseline + over, room)
        .min(usize::try_from(admitted).unwrap_or(usize::MAX));
    let value = fit_item(allowance);
    let random = seq == 0 && !has_psk(profile);
    let payload = handshake_payload(value, items, random)?;
    let extra = value.map_or(0, |v| item_size(v) as u64);
    if !payer.pay(plan.charge, baseline as u64, extra, plan.delay) {
        return Err(Error::InvalidConfig);
    }
    Ok(payload)
}

/// What an Establish learned of the other end.
#[derive(Clone)]
#[non_exhaustive]
pub struct Peer {
    /// The peer's static key.
    pub static_key: Vec<u8>,
    /// The `KeyId` of the static public key this server used in the handshake: the one
    /// [`Gate::resolve`](crate::Gate::resolve) chose, or the configured default (server
    /// side); `None` on a client.
    pub server_key_id: Option<KeyId>,
    /// The peer's credential, when its message carried one: (type, bytes).
    pub credential: Option<Credential>,
    /// The verifier's verdict on the peer, when it was verified.
    pub verdict: Option<VerifyVerdict>,
    /// The Profile of the handshake.
    pub profile: u64,
    /// The record mode.
    pub record_mode: RecordMode,
    /// The application data the peer sent, in message order.
    pub app_data: Vec<AppData>,
    /// The handshake's confidentiality resists a passive quantum adversary.
    pub pq_confidential: bool,
    /// The peer's authentication resists an active quantum adversary: the verdict named a
    /// proof key, the proof verified, and its `KeyAlg` is post-quantum.
    pub pq_authenticated: bool,
}

impl fmt::Debug for Peer {
    /// Of the credential only its type and length.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer")
            .field("static_key", &self.static_key)
            .field("server_key_id", &self.server_key_id)
            .field(
                "credential",
                &self
                    .credential
                    .as_ref()
                    .map(|(kind, bytes)| (kind, bytes.len())),
            )
            .field("verdict", &self.verdict)
            .field("profile", &self.profile)
            .field("record_mode", &self.record_mode)
            .field("app_data", &self.app_data)
            .field("pq_confidential", &self.pq_confidential)
            .field("pq_authenticated", &self.pq_authenticated)
            .finish()
    }
}

impl Peer {
    /// A peer for a host's test (a [`Gate`](crate::Gate) given an
    /// [`Admission`](crate::Admission)): its static key, the handshake's Profile and
    /// the record mode, with no credential, no verdict, no application data and no
    /// post-quantum property, each a public field to set on the result.
    #[must_use]
    pub fn new(static_key: Vec<u8>, profile: u64, record_mode: RecordMode) -> Self {
        Self {
            static_key,
            server_key_id: None,
            credential: None,
            verdict: None,
            profile,
            record_mode,
            app_data: Vec::new(),
            pq_confidential: false,
            pq_authenticated: false,
        }
    }
}

/// The carrier ended, or the reply timeout passed, before the server's message 2. A server
/// says nothing about a failed handshake: this is the client's own reading of the silence.
/// It wraps the end of stream or the timeout.
#[derive(Debug)]
pub struct NoReply(pub io::Error);

impl fmt::Display for NoReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "no reply from the server ({}): the Profile is not accepted, the Handle is unknown, \
             the pre-shared key is wrong, or the record mode is not allowed",
            self.0
        )
    }
}

impl std::error::Error for NoReply {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Where a client's static key comes from.
#[derive(Clone, Default)]
pub enum StaticKeySource {
    /// A key generated once per process and shared by its clients.
    #[default]
    Process,
    /// This key.
    Given(StaticKey),
}

/// A node's X25519 static private key: its scalar is overwritten when it
/// is dropped, and its `Debug` shows none of it.
#[derive(Clone)]
pub struct StaticKey([u8; 32]);

impl StaticKey {
    /// A new random key, from the operating system's random source.
    ///
    /// # Errors
    ///
    /// [`Error::RandomFailed`] (`random_failed`) when the random source
    /// fails (early boot, a sandbox without it); there is no fallback.
    pub fn generate() -> Result<Self, Error> {
        let mut k = Self([0; 32]);
        zmux::__private::seal::fill_random(&mut k.0)?;
        Ok(k)
    }

    /// The key of this X25519 private scalar.
    #[must_use]
    pub fn from_scalar(scalar: [u8; 32]) -> Self {
        Self(scalar)
    }

    /// The X25519 public key, for the peer's pin
    /// ([`static_key_id`](crate::static_key_id)).
    ///
    /// # Panics
    ///
    /// Never: X25519 maps every 32-byte scalar to a 32-byte public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        zmux::__private::seal::kex::x25519_public(&self.0)
            .ok()
            .and_then(|k| k.try_into().ok())
            .expect("a 32-byte X25519 scalar has a 32-byte public key")
    }

    /// The private scalar.
    #[must_use]
    pub fn scalar(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for StaticKey {
    fn drop(&mut self) {
        zmux::__private::seal::wipe(&mut self.0);
    }
}

impl fmt::Debug for StaticKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StaticKey(..)")
    }
}

impl fmt::Debug for StaticKeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Process => f.write_str("Process"),
            Self::Given(_) => f.write_str("Given(..)"),
        }
    }
}

/// The default of [`ClientConfig::reply_timeout`].
pub const DEFAULT_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The client's side of [`establish`].
#[derive(Clone)]
pub struct ClientConfig {
    /// Judges the server; required unless `allow_psk_only`.
    pub verifier: Option<Arc<dyn Verifier>>,
    /// Accepts any server that knows the pre-shared key: an explicit bootstrap that must
    /// not override trust the host already holds.
    pub allow_psk_only: bool,
    /// The Handle, with `psk`, selects a Profile with a pre-shared key; both empty select
    /// one without.
    pub handle: Vec<u8>,
    /// The pre-shared key (cleared when dropped).
    pub psk: zmux::__private::seal::Secret,
    /// The client's static key (default [`StaticKeySource::Process`]).
    pub static_key: StaticKeySource,
    /// The Profiles this client may use, the first that fits the pre-shared key being
    /// used (default: both ciphers, the one with hardware support first; an empty list
    /// is the configuration error). A refusal never makes a client choose another
    /// Profile.
    pub allowed_profiles: Vec<u64>,
    /// The record mode; the default is Sealed.
    pub record_mode: RecordMode,
    /// The credential sent in message 3, (type, bytes), if any.
    pub credential: Option<Credential>,
    /// The local application's label of this dial, handed to the verifier.
    pub local_context: Vec<u8>,
    /// Supplies the application data of message 1 (Profiles 1 and 3) and message 3.
    pub app_data: Option<AppDataSource>,
    /// The largest application data of the server's message, in bytes (default
    /// [`DEFAULT_MAX_APP_DATA`](crate::DEFAULT_MAX_APP_DATA), 256; `None`: no bound beyond
    /// the message): a local safety bound, not a protocol limit.
    pub max_app_data: Option<usize>,
    /// Requires the server's post-quantum authentication: a verifier is then required, and
    /// not a pin of a static key alone.
    pub require_pq_auth: bool,
    /// Proves message 3 with this key, for a server whose verdict names it.
    pub signer: Option<Arc<dyn Signer>>,
    /// Plans the handshake's messages; unset: none.
    pub shaper: Option<HandshakeShaper>,
    /// The budget the handshake's optional bytes pay under; unset: the built-in one.
    pub shaping_budget: Option<Budget>,
    /// Bounds each outbound handshake plan before it is written.
    pub shaping_limits: Option<Limits>,
    /// How long the client waits for message 2 before it fails with [`NoReply`] (default
    /// [`DEFAULT_REPLY_TIMEOUT`], 10 s; `None`: no limit). A server that stalls a refused
    /// carrier leaves the client waiting this long.
    pub reply_timeout: Option<std::time::Duration>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            verifier: None,
            allow_psk_only: false,
            handle: Vec::new(),
            psk: zmux::__private::seal::Secret::default(),
            static_key: StaticKeySource::Process,
            allowed_profiles: client_default().to_vec(),
            record_mode: RecordMode::Sealed,
            credential: None,
            local_context: Vec::new(),
            app_data: None,
            max_app_data: Some(crate::DEFAULT_MAX_APP_DATA),
            require_pq_auth: false,
            signer: None,
            shaper: None,
            shaping_budget: None,
            shaping_limits: None,
            reply_timeout: Some(DEFAULT_REPLY_TIMEOUT),
        }
    }
}

impl ClientConfig {
    /// Uses the selected session's shaping budget and limits for Hello and Finish, the
    /// local [`Self::shaping_limits`] tightening them. Use the same session configuration
    /// when attaching the established carrier.
    ///
    /// # Errors
    ///
    /// The local limits or session budget cannot be resolved.
    pub fn use_session_shaping(
        &mut self,
        session: &mut zmux::Config,
    ) -> Result<(), zmux::InvalidConfig> {
        let (budget, limits) =
            session_shaping(session, zmux::Role::Client, self.shaping_limits.as_ref())?;
        self.shaping_budget = Some(budget);
        self.shaping_limits = Some(limits);
        Ok(())
    }
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("handle", &self.handle)
            .field("allow_psk_only", &self.allow_psk_only)
            .field("record_mode", &self.record_mode)
            .finish_non_exhaustive()
    }
}

fn process_key() -> Result<[u8; 32], Error> {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    if let Some(k) = KEY.get() {
        return Ok(*k);
    }
    let mut k = [0; 32];
    zmux::__private::seal::fill_random(&mut k)?;
    Ok(*KEY.get_or_init(|| k))
}

impl ClientConfig {
    /// The Profile this client uses: the first allowed one that fits whether it has a
    /// pre-shared key. Every listed Profile must be a known Establish Profile.
    fn profile(&self) -> Result<Profile, ConfigError> {
        if !self.handle.is_empty() && self.psk.is_empty() {
            return Err(ConfigError("Handle set without a pre-shared key"));
        }
        if self.handle.is_empty() && !self.psk.is_empty() {
            return Err(ConfigError("pre-shared key set without a Handle"));
        }
        if self
            .allowed_profiles
            .iter()
            .any(|&v| Profile::from_value(v).is_none())
        {
            return Err(ConfigError(
                "allowed_profiles holds an unknown or reserved Profile",
            ));
        }
        if self.allowed_profiles.is_empty() {
            return Err(ConfigError("allowed_profiles is empty"));
        }
        let with_psk = !self.psk.is_empty();
        self.allowed_profiles
            .iter()
            .filter_map(|&v| Profile::from_value(v))
            .find(|&p| has_psk(p) == with_psk)
            .ok_or(ConfigError(if with_psk {
                "allowed_profiles holds no Profile with a pre-shared key"
            } else {
                "allowed_profiles holds no Profile without a pre-shared key"
            }))
    }

    /// Runs the verifier on the server, if any.
    async fn judge(&self, input: VerifyInput<'_>) -> Result<Option<VerifyVerdict>, VerifyError> {
        match &self.verifier {
            None => Ok(None),
            Some(verifier) => judge(verifier.as_ref(), input).await.map(Some),
        }
    }
}

/// Reads one unit from the carrier; `rest` keeps what is beyond it.
pub(crate) async fn read_frame<C: Carrier>(
    p: &mut C,
    framing: Framing,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>, io::Error> {
    loop {
        if !buf.is_empty() || framing == Framing::Records {
            match cut_unit(framing, buf) {
                Ok((unit, used)) if framing == Framing::ByteStream || !unit.is_empty() => {
                    let out = unit.to_vec();
                    buf.drain(..used);
                    return Ok(out);
                }
                Ok(_) | Err(Error::Incomplete { .. }) => {}
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            }
        }
        if buf.len() > MAX_FRAME {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if p.read(buf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}

pub(crate) fn binding_of<C: Carrier>(p: &C, mode: RecordMode) -> Result<Vec<u8>, Error> {
    if mode != RecordMode::Bound {
        return Ok(Vec::new());
    }
    p.binding().ok_or(Error::InvalidConfig)
}

/// Runs the client's handshake on `p` and returns the carrier for `Session::start`, with
/// what it learned of the server. On a failure the carrier is dropped, and nothing is
/// retried: a different choice is a new carrier. A caller bounds it with a timeout.
///
/// # Errors
///
/// `InvalidInput` for a configuration that does not suit the carrier or
/// Profile; `PermissionDenied` when the server fails authentication or the
/// verifier rejects it, `Other` when the verifier fails otherwise;
/// `InvalidData` for a malformed reply; `UnexpectedEof` and the carrier's
/// own errors (wrapped in [`NoReply`] while no reply was read).
pub async fn establish(p: PipeIo, cfg: &ClientConfig) -> Result<(PipeIo, Peer), io::Error> {
    run_client(p, cfg).await
}

/// The client's handshake, on either driver's carrier.
pub(crate) async fn run_client<C: Carrier>(
    mut p: C,
    cfg: &ClientConfig,
) -> Result<(C, Peer), io::Error> {
    let invalid = |e: Error| io::Error::new(io::ErrorKind::InvalidInput, e);
    let misconfigured = |e: ConfigError| io::Error::new(io::ErrorKind::InvalidInput, e);
    if cfg.verifier.is_none() && !cfg.allow_psk_only {
        return Err(misconfigured(ConfigError(
            "no verifier: set one, or allow_psk_only with a pre-shared key",
        )));
    }
    let profile = cfg.profile().map_err(misconfigured)?;
    check_pq_auth(cfg.require_pq_auth, cfg.verifier.as_ref()).map_err(misconfigured)?;
    if cfg.allow_psk_only && !has_psk(profile) {
        return Err(misconfigured(ConfigError(
            "allow_psk_only without a pre-shared key",
        )));
    }
    // A copy cleared when this call ends.
    let key = match &cfg.static_key {
        StaticKeySource::Given(k) => k.clone(),
        StaticKeySource::Process => StaticKey(process_key().map_err(invalid)?),
    };
    let mode = cfg.record_mode;
    let binding = binding_of(&p, mode).map_err(invalid)?;
    let framing = p.framing();
    let init = Initiator::new(InitiatorConfig {
        profile,
        mode,
        framing,
        handle: &cfg.handle,
        psk: &cfg.psk,
        static_key: &key.0,
        binding: &binding,
        max_app_data: cfg.max_app_data,
    })
    .map_err(invalid)?;
    let psk = has_psk(profile);
    let refused = |e: VerifyError| {
        let kind = if e.is_rejection() {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::Other
        };
        io::Error::new(kind, e)
    };
    // Message 1 carries data only under a pre-shared key, which encrypts it.
    let early = if psk {
        ask_app_data(
            cfg.app_data.as_ref(),
            AppDataRequest {
                message: 1,
                peer: None,
                verdict: None,
            },
        )
        .await
        .map_err(refused)?
    } else {
        Vec::new()
    };
    let shaper = (cfg.shaper.as_ref(), profile);
    let shaping = Shaping {
        budget: cfg.shaping_budget.as_ref(),
        limits: cfg.shaping_limits.as_ref(),
    };
    let mut payer = shaping.payer();
    let stream = framing == Framing::ByteStream;
    let over = usize::from(p.overhead());
    let clock = zmux::ClockDomain::default();
    let plan = plan_of::<C>(
        &p.wait(&clock),
        (p.kind(), p.variant()),
        shaper,
        shaping,
        "hello",
    )
    .await;
    let handle = psk;
    let items = message_items(&[], &early, &[], &[]);
    let payload = shaped_payload(
        &plan,
        (0, profile),
        &items,
        (
            |noise| establish_hello_len(profile.value(), handle, stream, noise, over),
            over,
        ),
        &mut payer,
    )
    .map_err(invalid)?;
    let (hello, wait) = init.write_hello(&payload).map_err(invalid)?;
    payer.dispatched();
    debug_assert_eq!(hello.len() as u64, payer.message_len());
    p.write(&hello).await?;
    let mut buf = Vec::new();
    let reply = {
        let r = match cfg.reply_timeout {
            None => read_frame(&mut p, framing, &mut buf).await,
            Some(t) => p.read_unit_within(&clock, framing, &mut buf, t).await,
        };
        // The server's silence: an end, a failure or a timeout before message 2.
        r.map_err(|e| match e.kind() {
            io::ErrorKind::InvalidData => e,
            kind => io::Error::new(kind, NoReply(e)),
        })?
    };
    let auth = |e: Error| io::Error::new(io::ErrorKind::PermissionDenied, e);
    let verify = wait.read_reply(&reply).map_err(auth)?;
    let peer_key = verify.peer_static().to_vec();
    // The start of the server's zmux bytes (Profiles 1 and 3), handed to zmux once the
    // server is verified below, after the handshake.
    let first = verify
        .payload()
        .first_bytes()
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    let credential = verify
        .payload()
        .credential()
        .map(|e| (e.kind, e.credential.to_vec()));
    let app_data: Vec<AppData> = AppData::of(2, verify.payload().app_data())
        .into_iter()
        .collect();
    // The server is judged before anything of this client is written.
    let input = VerifyInput {
        role: zmux::Role::Server,
        profile,
        peer_static: &peer_key,
        psk_identity: psk.then_some(cfg.handle.as_slice()),
        credential: credential.as_ref().map(|(k, c)| (*k, c.as_slice())),
        peer_app_data: &app_data,
        local_context: &cfg.local_context,
    };
    let verdict = cfg.judge(input).await.map_err(|e| {
        let kind = if e.is_rejection() {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::Other
        };
        io::Error::new(kind, CredentialFailure::new(Reason::Verifier).with_cause(e))
    })?;
    let mut judged = app_data.clone();
    let pq_authenticated = crate::trust::verify_application_data(
        verdict.as_ref(),
        cfg.require_pq_auth,
        |key| verify.check_proof(key, false),
        &mut judged,
    )
    .map_err(|error| {
        let error = if matches!(error.reason, Reason::PqAuthRequired) {
            error.with_cause(Error::CredentialsFailed)
        } else {
            error
        };
        io::Error::new(io::ErrorKind::PermissionDenied, error)
    })?;
    let late = ask_app_data(
        cfg.app_data.as_ref(),
        AppDataRequest {
            message: 3,
            peer: Some(&input),
            verdict: verdict.as_ref(),
        },
    )
    .await
    .map_err(refused)?;
    let value = credential_value(cfg.credential.as_ref());
    let proof = proof_placeholder(cfg.signer.as_ref());
    let plan = plan_of::<C>(
        &p.wait(&clock),
        (p.kind(), p.variant()),
        shaper,
        shaping,
        "finish",
    )
    .await;
    let payload = shaped_payload(
        &plan,
        (2, profile),
        &message_items(&value, &late, &[], &proof),
        (|noise| message_len(stream, noise, over), over),
        &mut payer,
    )
    .map_err(invalid)?;
    let finish = verify.accept();
    let (finish, complete) = match &cfg.signer {
        None => finish.write_finish(&payload).map_err(invalid)?,
        Some(signer) => {
            let pending = finish.write_finish_signed(&payload).map_err(invalid)?;
            let sig = crate::trust::guarded(
                || signer.sign(pending.message()),
                crate::trust::signer_panicked,
            )
            .await?;
            pending.finish(&sig).map_err(invalid)?
        }
    };
    payer.dispatched();
    debug_assert_eq!(finish.len() as u64, payer.message_len());
    p.write(&finish).await?;
    let peer = Peer {
        static_key: peer_key,
        server_key_id: None,
        credential,
        verdict,
        profile: profile.value(),
        record_mode: mode,
        app_data: judged,
        pq_confidential: profile.pq_confidentiality(),
        pq_authenticated,
    };
    let pipe = p
        .finish(buf, complete, mode)
        .first_bytes(first)
        .with_establish_receipts(payer.into_receipts());
    Ok((pipe, peer))
}
