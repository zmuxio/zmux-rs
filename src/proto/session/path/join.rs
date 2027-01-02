//! The Join handshake at the session layer: the session's join keys, the joiner's and
//! the acceptor's steps. The protocol itself is [`seal::join`]; this
//! module decides what a verified message does to the session. A driver runs the
//! bytes: it writes what these calls return on the carrier, and starts the pipe's
//! records once a call says so.

use std::time::Instant;

use crate::proto::frame::{Frame, Frames, Gates, JoinDirection, Stream};
use crate::proto::ident::{Classifier, FirstRecord, Verdict};
use crate::proto::record::Framing;
use crate::proto::seal::join::{
    Acceptor, AcceptorKeys, AwaitConfirm, Finished, HelloSent, JoinConfig, JoinHello, Joiner,
    Proven, Unconfirmed, key_share_item_len,
};
use crate::proto::seal::{
    self, Group, HANDSHAKE_MESSAGE_FLOOR, JoinPipe, JoinRole, Opener, Payload, RecordMode, Sealer,
    Secret, Suite, derive_join_psk, encode_payload,
};
use crate::proto::session::pipes::RequestStatus;
use crate::proto::session::pipes::{
    Attachment, InPipe, InState, OutPipe, OutState, PipeHalf, SentFrame,
};
use crate::proto::session::shaping::{
    JoinUnit, PlanAnswer, UnitPlan, first_batch_limit, fit_item, join_hello_len, join_reply_len,
    message_len, reply_room, varint_len,
};
use crate::proto::session::stream::SendState;
use crate::proto::session::{
    CarrierError, CarrierPayment, CoreEvent, InvalidConfig, JoinFirstBatch, PipeDirection,
    PipeError, PipeFailure, PipeId, PipeOptions, SessionCore, State, check_record_limit,
};
use crate::proto::{Error, TransportErrorCode as T, keys};

/// What a joiner reads before a verified Reply: one transport parameters record and a
/// Reply of the largest unit, never `max_record_size`.
pub const JOIN_READ_BOUND: usize = 2 * 65_535 + 64;

const JOIN_PIPE_ITEM: u64 = 5;
const FRAMES_ITEM: u64 = 6;
const JOIN_DECISION_ITEM: u64 = 7;
const REPLACES_ITEM: u64 = 10;

/// The join keys of one usable Suite in one epoch.
pub(in crate::proto::session) struct SuiteKeys {
    suite: &'static Suite,
    initiator: Secret,
    responder: Secret,
}

/// The secret of one epoch and the join keys derived from it.
pub(in crate::proto::session) struct EpochKeys {
    pub(in crate::proto::session) epoch: u64,
    pub(in crate::proto::session) secret: Secret,
    suites: Vec<SuiteKeys>,
}

impl EpochKeys {
    /// Derives both `join_psk` values of each usable Suite from the secret of `epoch`.
    pub(in crate::proto::session) fn derive(
        epoch: u64,
        secret: Secret,
        usable: &[&'static Suite],
        session_crypto: &[u8],
    ) -> Self {
        let suites = usable
            .iter()
            .filter_map(|&suite| {
                let k = |role| derive_join_psk(suite, &secret, role, session_crypto).ok();
                Some(SuiteKeys {
                    suite,
                    initiator: k(JoinRole::Initiator)?.into(),
                    responder: k(JoinRole::Responder)?.into(),
                })
            })
            .collect();
        Self {
            epoch,
            secret,
            suites,
        }
    }

    /// `join_psk` of a joiner's role for a usable Suite.
    pub(in crate::proto::session) fn psk(&self, suite: u64, initiator: bool) -> Option<&[u8]> {
        let k = self.suites.iter().find(|k| k.suite.value() == suite)?;
        Some(if initiator {
            &k.initiator
        } else {
            &k.responder
        })
    }
}

/// The session's join keys once derived: `session_crypto`, the usable Suites and Groups,
/// and the epochs whose secrets the session holds (at most two, adjacent).
pub(in crate::proto::session) struct ReadyKeys {
    pub(in crate::proto::session) session_crypto: Vec<u8>,
    pub(in crate::proto::session) suites: Vec<&'static Suite>,
    pub(in crate::proto::session) groups: Vec<&'static Group>,
    pub(in crate::proto::session) psk: bool,
    /// Ascending; the epochs this end accepts are among them.
    pub(in crate::proto::session) epochs: Vec<EpochKeys>,
}

impl ReadyKeys {
    pub(in crate::proto::session) fn epoch(&self, e: u64) -> Option<&EpochKeys> {
        self.epochs.iter().find(|k| k.epoch == e)
    }

    /// The usable Group values, ascending.
    pub(in crate::proto::session) fn group_values(&self) -> Vec<u64> {
        self.groups.iter().map(|g| g.value()).collect()
    }

    /// The Group of a local join: `wanted` when usable, `None` when it is not; without a
    /// wish Group 1 when usable, else the usable Group of highest priority.
    pub(in crate::proto::session) fn join_group(
        &self,
        wanted: Option<u64>,
    ) -> Option<&'static Group> {
        match wanted {
            Some(v) => self.groups.iter().copied().find(|g| g.value() == v),
            None => self
                .groups
                .iter()
                .copied()
                .find(|g| g.value() == seal::group::GROUP_X25519)
                .or_else(|| Group::highest(&self.group_values())),
        }
    }

    /// The Suite a joiner uses: by local preference, an end without AES hardware
    /// leaving Suite 1 for when nothing else is usable.
    fn preferred(&self) -> Option<&'static Suite> {
        prefer(&self.suites, seal::has_aes_hardware())
    }
}

/// The session's join keys, or what deriving them waits for.
pub(in crate::proto::session) enum JoinKeys {
    /// Derived.
    Ready(ReadyKeys),
    /// Join pending: the inputs held until a deferred key or a declaration arrives.
    Pending {
        i_nonce: [u8; 16],
        r_nonce: [u8; 16],
        exporter: Vec<u8>,
        psk: bool,
        session_crypto: Vec<u8>,
        usable: Vec<&'static Suite>,
        groups: Vec<&'static Group>,
    },
}

impl std::fmt::Debug for JoinKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JoinKeys(..)")
    }
}

impl JoinKeys {
    /// Derives the keys of epoch 0 now when `psk_key` and the declaration allow it. A
    /// session secret from empty input keying material does not exist: the source holds a
    /// real input.
    pub(in crate::proto::session) fn advance(&mut self, psk_key: Option<&[u8]>, declared: bool) {
        let Self::Pending {
            i_nonce,
            r_nonce,
            exporter,
            psk,
            session_crypto,
            usable,
            groups,
        } = self
        else {
            return;
        };
        let key: &[u8] = match (*psk, psk_key) {
            (true, None) => return,
            (true, Some(k)) => k,
            (false, _) => &[],
        };
        if !declared {
            return;
        }
        let secret = keys::session_secret(i_nonce, r_nonce, exporter, key);
        exporter.fill(0);
        let epoch0 = EpochKeys::derive(0, secret, usable, session_crypto);
        *self = Self::Ready(ReadyKeys {
            session_crypto: std::mem::take(session_crypto),
            suites: std::mem::take(usable),
            groups: std::mem::take(groups),
            psk: *psk,
            epochs: vec![epoch0],
        });
    }

    /// Overwrites the exporter value held for keys that never came.
    pub(in crate::proto::session) fn wipe(&mut self) {
        if let Self::Pending { exporter, .. } = self {
            exporter.fill(0);
            exporter.clear();
        }
    }

    pub(in crate::proto::session) fn uses_psk(&self) -> bool {
        match self {
            Self::Ready(r) => r.psk,
            Self::Pending { psk, .. } => *psk,
        }
    }

    pub(in crate::proto::session) fn pending(&self) -> bool {
        matches!(self, Self::Pending { .. })
    }

    pub(in crate::proto::session) fn ready(&self) -> Option<&ReadyKeys> {
        match self {
            Self::Ready(r) => Some(r),
            Self::Pending { .. } => None,
        }
    }

    pub(in crate::proto::session) fn ready_mut(&mut self) -> Option<&mut ReadyKeys> {
        match self {
            Self::Ready(r) => Some(r),
            Self::Pending { .. } => None,
        }
    }
}

/// The Suite for a Hello and its first batch, and for its Sealed records, among the usable
/// ones: suite 1 (AES-256-GCM) only with AES hardware or when nothing else is usable.
fn prefer(usable: &[&'static Suite], aes_hardware: bool) -> Option<&'static Suite> {
    let first = usable.iter().copied().find(|s| s.value() == 1);
    if aes_hardware {
        return first.or_else(|| usable.first().copied());
    }
    usable.iter().copied().find(|s| s.value() != 1).or(first)
}

#[cfg(all(test, feature = "seal-chacha"))]
mod suite_tests {
    use super::*;

    #[test]
    fn suite_1_only_with_hardware_or_when_nothing_else_is_usable() {
        let both: Vec<_> = Suite::all().collect();
        let one: Vec<_> = Suite::all().filter(|s| s.value() == 1).collect();
        assert_eq!(prefer(&both, true).unwrap().value(), 1);
        assert_eq!(prefer(&both, false).unwrap().value(), 2);
        assert_eq!(prefer(&one, false).unwrap().value(), 1);
        assert_eq!(prefer(&one, true).unwrap().value(), 1);
        assert!(prefer(&[], true).is_none());
    }
}

/// The handshake of a local join.
#[derive(Default)]
pub(in crate::proto::session) struct LocalJoin {
    pub(in crate::proto::session) id: u64,
    pub(in crate::proto::session) mode: Option<RecordMode>,
    pub(in crate::proto::session) binding: Vec<u8>,
    /// The Group the host asked for; `None` is the local preference.
    pub(in crate::proto::session) group: Option<u64>,
    /// The epoch of the Hello's key, once written: the join is in flight with it.
    pub(in crate::proto::session) epoch: Option<u64>,
    framing: Option<Framing>,
    overhead: u16,
    suite: Option<&'static Suite>,
    verifier: Option<ReplyVerifier>,
    /// The Reply verified: what Confirm is made from.
    proven: Option<Box<Proven>>,
    work: Option<super::memory::JoinWork>,
}

impl std::fmt::Debug for LocalJoin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalJoin")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl LocalJoin {
    pub(in crate::proto::session) fn new(
        id: u64,
        mode: RecordMode,
        binding: Vec<u8>,
        group: Option<u64>,
        work: Option<super::memory::JoinWork>,
    ) -> Self {
        Self {
            id,
            mode: Some(mode),
            binding,
            group,
            work,
            ..Self::default()
        }
    }
}

/// Verifies the Reply independently of the session's attachment lifetime.
pub(crate) struct ReplyVerifier {
    framing: Framing,
    sent: Option<HelloSent>,
    leading_seen: bool,
}

pub(crate) enum CheckedReply {
    More {
        consumed: usize,
        need: usize,
    },
    Authenticated {
        consumed: usize,
        proven: Box<Proven>,
    },
    Failed,
}

impl CheckedReply {
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn accepted(&self) -> bool {
        matches!(self, Self::Authenticated { proven, .. }
            if proven.payload().join_accepted() != Some(false))
    }
}

impl ReplyVerifier {
    pub(crate) fn read(&mut self, input: &[u8]) -> CheckedReply {
        if input.len() > JOIN_READ_BOUND {
            return CheckedReply::Failed;
        }
        let mut skip = 0;
        let mut bytes = input;
        if bytes.first().is_some_and(|&x| x != seal::join::REPLY_TYPE) {
            if self.leading_seen {
                return CheckedReply::Failed;
            }
            match leading_record(bytes, self.framing) {
                Ok(None) => {
                    return CheckedReply::More {
                        consumed: 0,
                        need: input.len() + 1,
                    };
                }
                Ok(Some(n)) => {
                    self.leading_seen = true;
                    skip = n;
                    bytes = &bytes[n..];
                    if self.framing == Framing::Records {
                        return CheckedReply::More {
                            consumed: skip,
                            need: 1,
                        };
                    }
                }
                Err(()) => return CheckedReply::Failed,
            }
        }
        let Some(sent) = &self.sent else {
            return CheckedReply::Failed;
        };
        match sent.ready(bytes) {
            Ok(()) => {}
            Err(seal::Error::Incomplete { need }) => {
                return CheckedReply::More {
                    consumed: skip,
                    need,
                };
            }
            Err(_) => return CheckedReply::Failed,
        }
        let sent = self.sent.take().expect("Reply parsed for this Hello");
        match sent.read_reply(bytes) {
            Ok((proven, used)) => CheckedReply::Authenticated {
                consumed: skip + used,
                proven: Box::new(proven),
            },
            Err(_) => CheckedReply::Failed,
        }
    }
}

/// A finished handshake's record directions, past Confirm, in Sealed; `None` otherwise.
pub type JoinRecords = Option<(Sealer, Opener)>;

/// Type 0 of a handshake payload: padding.
const PADDING_ITEM: u64 = 0;

/// What [`SessionCore::join_finish`] made.
#[non_exhaustive]
pub struct JoinFinished {
    /// The confirmation, possibly empty.
    pub confirm: JoinUnit,
    /// The record directions in Sealed.
    pub records: JoinRecords,
    /// The handshake's exporter.
    pub finished: Box<Finished>,
    // Retains the grant until the caller has finished writing Confirm.
    _work: Option<super::memory::JoinWork>,
}

impl std::fmt::Debug for JoinFinished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JoinFinished")
    }
}

const fn item_size(v: usize) -> usize {
    1 + varint_len(v as u64) + v
}

/// What [`SessionCore::verify_reply`] concluded from the bytes of a JOINING carrier.
pub enum JoinStep {
    /// More bytes are wanted. `consumed` bytes are done with, and progress needs `need`
    /// bytes in all from there.
    More {
        /// Bytes to drop from the input.
        consumed: usize,
        /// The total length that can progress.
        need: usize,
    },
    /// The Reply verified with decision 0: the attachment is still joining. Plan the
    /// confirmation and call [`SessionCore::join_finish`]; the records begin after
    /// `consumed` bytes of the input.
    Verified {
        /// Bytes of the input the handshake took.
        consumed: usize,
        /// The record mode: Bound has no confirmation.
        mode: RecordMode,
    },
    /// The Reply verified with decision 1: the attachment is retired, close the carrier.
    Declined,
    /// The attachment failed: close the carrier.
    Failed,
}

impl std::fmt::Debug for JoinStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::More { consumed, need } => f
                .debug_struct("More")
                .field("consumed", consumed)
                .field("need", need)
                .finish(),
            Self::Verified { consumed, mode } => f
                .debug_struct("Verified")
                .field("consumed", consumed)
                .field("mode", mode)
                .finish(),
            Self::Declined => f.write_str("Declined"),
            Self::Failed => f.write_str("Failed"),
        }
    }
}

/// A Hello the session verified: no session state, and an Unconfirmed carrier once
/// claimed.
pub struct PeerJoin {
    pipe: JoinPipe,
    mode: RecordMode,
    /// The Group of the Hello's key share.
    key_group: u64,
    /// The epoch of the Hello's key.
    epoch: u64,
    auth_generation: u64,
    deadline: Option<Instant>,
    pending: Option<std::sync::Arc<()>>,
    locator: Vec<u8>,
    suite: &'static Suite,
    payload: Payload,
    state: PeerJoinState,
    _work: Option<super::memory::JoinWork>,
}

enum PeerJoinState {
    Opened(Unconfirmed),
    AwaitConfirm(AwaitConfirm),
    Confirmed(Box<Finished>),
    Gone,
}

impl std::fmt::Debug for PeerJoin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerJoin")
            .field("pipe", &self.pipe)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl PeerJoin {
    /// The policy generation when the Hello was authenticated.
    #[must_use]
    pub const fn auth_generation(&self) -> u64 {
        self.auth_generation
    }

    /// The epoch whose keys authenticated this Hello.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The Hello's join pipe item.
    #[must_use]
    pub fn pipe(&self) -> &JoinPipe {
        &self.pipe
    }

    /// The Mode the joiner chose.
    #[must_use]
    pub fn mode(&self) -> RecordMode {
        self.mode
    }

    /// Structure of the authenticated first batch.
    #[must_use]
    pub fn first_batch(&self) -> JoinFirstBatch {
        JoinFirstBatch::parse(self.payload.frames().unwrap_or_default())
    }

    /// Direction of the requested attachment at the acceptor.
    #[must_use]
    pub fn direction(&self) -> PipeDirection {
        match self.pipe.direction {
            0 => PipeDirection::In,
            1 => PipeDirection::Out,
            _ => PipeDirection::Bidi,
        }
    }

    /// Whether the session claimed the Hello and wrote its Reply.
    const fn claimed(&self) -> bool {
        !matches!(self.state, PeerJoinState::Opened(_))
    }

    /// Whether this attachment needs an inbound half and an outbound half.
    pub(crate) fn halves(&self) -> (bool, bool) {
        let direction = self.direction();
        (
            direction != PipeDirection::Out,
            direction != PipeDirection::In,
        )
    }

    /// Reads the joiner's confirmation at the start of `input`: `Ok(Some(consumed))` once
    /// it is Confirmed, `Ok(None)` while it wants more bytes. In Bound there is none. A
    /// failure is permanent for the carrier.
    pub fn read_confirm(&mut self, input: &[u8]) -> Result<Option<usize>, seal::Error> {
        let PeerJoinState::AwaitConfirm(wait) = &self.state else {
            return match self.state {
                PeerJoinState::Confirmed(_) => Ok(Some(0)),
                _ => Err(seal::Error::InvalidConfig),
            };
        };
        match wait.ready(input) {
            Ok(()) => {}
            Err(seal::Error::Incomplete { .. }) => return Ok(None),
            Err(e) => return Err(e),
        }
        let PeerJoinState::AwaitConfirm(wait) =
            std::mem::replace(&mut self.state, PeerJoinState::Gone)
        else {
            return Err(seal::Error::InvalidConfig);
        };
        let (done, consumed) = wait.read_confirm(input)?;
        self.state = PeerJoinState::Confirmed(Box::new(done));
        Ok(Some(consumed))
    }

    /// The finished handshake of a Confirmed carrier, for its exporter.
    #[must_use]
    pub fn finished(&self) -> Option<&Finished> {
        match &self.state {
            PeerJoinState::Confirmed(d) => Some(d),
            _ => None,
        }
    }
}

/// What [`SessionCore::open_hello`] made of a Hello.
#[derive(Debug)]
pub enum OpenedHello {
    /// The session is not established yet: offer the Hello again afterwards, or close at
    /// the handshake timeout.
    Hold,
    /// Join pending: hold the carrier without session state until
    /// [`CoreEvent::JoinKeysReady`], or close it at the handshake timeout.
    KeyWait,
    /// The Hello's Suite is outside the session's: an unauthenticated rejection, given
    /// the listener's reject policy like an unknown Locator. Nothing is written.
    UnknownSuite,
    /// The Hello's Locator is not one the session accepts now (an epoch deleted it): an
    /// unknown Locator, given the listener's reject policy. Nothing is written.
    UnknownLocator,
    /// This session could not reserve memory to open and process the Hello.
    MemoryBudget,
    /// Close the carrier and write nothing: a replay, a session that cannot take joins.
    Close,
    /// The Hello did not verify: close the carrier. Reported as
    /// [`CoreEvent::JoinAuthFailed`].
    AuthFailed,
    /// The session is closing for what the Hello said: close the carrier.
    Fatal,
    /// Authenticated: apply the Mode and authorization policy, then
    /// [`SessionCore::claim_hello`].
    Verified(Box<PeerJoin>),
}

/// What [`SessionCore::claim_hello`] did.
#[derive(Debug)]
pub enum ClaimedHello {
    /// Write the Reply and wait for confirmation where required.
    Accept {
        /// The successful Reply.
        reply: JoinUnit,
        /// Setup carriers whose pending confirmations this Claim evicted.
        evicted: Vec<crate::proto::listener::CarrierId>,
    },
    /// Write this Reply and close the carrier: decision 1.
    Refuse(JoinUnit),
    /// The session changed the authorization generation before the claim.
    AuthorizationChanged,
    /// The current policy requires a known local carrier source.
    UnknownSource,
    /// Close the carrier and write nothing.
    Close,
}

/// What [`SessionCore::confirm_join`] did.
pub enum ConfirmedJoin {
    /// Attached: the records on the carrier are the pipe's.
    Attached {
        /// The new pipe.
        pipe: PipeId,
        /// The record directions in Sealed.
        records: JoinRecords,
    },
    /// The cap no longer allows it: close the carrier. `PIPE_ABANDON` goes on another pipe.
    Refused,
    /// The shaping in force does not cover what the carrier wrote before: as [`Self::Refused`].
    Unfunded(InvalidConfig),
    /// The session changed the authorization generation after the Reply.
    AuthorizationChanged,
    /// A newer authenticated Join evicted this pending confirmation.
    Evicted,
    /// The current policy requires a known local carrier source.
    UnknownSource,
    /// Close the carrier: the session is ending.
    Close,
}

impl std::fmt::Debug for ConfirmedJoin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Attached { pipe, .. } => f.debug_tuple("Attached").field(pipe).finish(),
            Self::Refused => f.write_str("Refused"),
            Self::Unfunded(e) => f.debug_tuple("Unfunded").field(e).finish(),
            Self::AuthorizationChanged => f.write_str("AuthorizationChanged"),
            Self::Evicted => f.write_str("Evicted"),
            Self::UnknownSource => f.write_str("UnknownSource"),
            Self::Close => f.write_str("Close"),
        }
    }
}

/// What the acceptor's carrier provides and how it stands to the session.
#[derive(Debug, Clone)]
pub struct PeerCarrier {
    /// The listener's setup identity, when a listener owns this carrier.
    pub setup: Option<crate::proto::listener::CarrierId>,
    /// The adapter's verified routes for the carrier halves.
    pub sources: super::CarrierHalfSources,
    /// The acceptor can read it.
    pub inbound: Option<Framing>,
    /// The acceptor can write it.
    pub outbound: Option<Framing>,
    /// It runs over this session.
    pub looped: bool,
    /// The carrier's write overhead.
    pub overhead: u16,
    /// The bytes received on it: at least what the Hello consumed.
    pub received: usize,
}

/// Pending confirmation identity under the session owner. The handshake
/// holds the strong reference so dropping it gives up its slot.
#[derive(Debug)]
struct PendingPeer {
    token: std::sync::Weak<()>,
    setup: Option<crate::proto::listener::CarrierId>,
}

#[derive(Debug, Default)]
pub(super) struct PendingPeers(std::collections::VecDeque<PendingPeer>);

impl PendingPeers {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Whether bytes in `b` begin as one leading transport parameters record: its length, or
/// `None` while undecided, `Err` when they cannot.
fn leading_record(b: &[u8], framing: Framing) -> Result<Option<usize>, ()> {
    if framing == Framing::Records {
        let mut c = Classifier::bootstrap(65_535);
        return match c.message(b) {
            Verdict::Accept(FirstRecord::Session) => Ok(Some(b.len())),
            _ => Err(()),
        };
    }
    let mut c = Classifier::bootstrap(65_535);
    match c.push(b) {
        Verdict::NeedMore => Ok(None),
        Verdict::Accept(FirstRecord::Session) => {
            let Some((size, width)) = crate::proto::varint::decode(b) else {
                return Ok(None);
            };
            let total = width + usize::try_from(size).map_err(|_| ())?;
            Ok((b.len() >= total).then_some(total))
        }
        _ => Err(()),
    }
}

/// The room a handshake message of wire length `w` leaves under the handshake message
/// floor. The floor counts the message as written, without the carrier's own framing
/// (`overhead` bytes); `w` includes it, for the shaping lengths.
fn floor_room(w: usize, overhead: usize) -> usize {
    HANDSHAKE_MESSAGE_FLOOR.saturating_sub(w.saturating_sub(overhead))
}

impl SessionCore {
    // ---- joiner ---------------------------------------------------------------------

    /// Whether a local join may go: the name of its Hello, `hello_early` when the session has no
    /// other usable outbound pipe and first batches are on, whatever is queued, and `Ok(None)`
    /// while the cap or the refusal backoff defers it.
    pub fn join_prepare(
        &mut self,
        pipe: PipeId,
        now: Instant,
    ) -> Result<Option<&'static str>, PipeError> {
        self.tick(now);
        if self.join_deferred(pipe) {
            return Ok(None);
        }
        let initiator = self.is_initiator();
        let mp = self.mp.as_deref().ok_or(PipeError::NotNegotiated)?;
        if !mp.local_joins.iter().any(|j| j.id == pipe.0) {
            return Err(PipeError::UnknownPipe);
        }
        let pending = || self.join_pending_error();
        let keys = mp.keys.ready().ok_or_else(pending)?;
        let suite = keys.preferred().ok_or_else(pending)?;
        let (epoch, _) = self.join_epoch();
        keys.epoch(epoch)
            .and_then(|k| k.psk(suite.value(), initiator))
            .ok_or_else(pending)?;
        let wanted = mp
            .local_joins
            .iter()
            .find(|j| j.id == pipe.0)
            .and_then(|j| j.group);
        keys.join_group(wanted).ok_or(PipeError::InvalidArgument)?;
        let early = self.config.multipath.join_early_hello.unwrap_or(0);
        Ok(Some(if early > 0 && !self.other_usable(pipe.0) {
            "hello_early"
        } else {
            "hello"
        }))
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn local_join_work(&self, pipe: PipeId) -> Option<super::memory::JoinWork> {
        self.mp
            .as_deref()?
            .local_joins
            .iter()
            .find(|j| j.id == pipe.0)?
            .work
            .clone()
    }

    fn other_usable(&self, id: u64) -> bool {
        self.atts
            .iter()
            .any(|a| a.id() != id && Self::delivers(a) && a.out().is_some_and(OutPipe::may_carry))
    }

    /// Writes the Hello of a prepared local join under `plan`, with a first batch while no
    /// other outbound pipe is usable; one write. `overhead` is the carrier's write overhead.
    pub fn join_hello(
        &mut self,
        pipe: PipeId,
        (framing, overhead): (Framing, u16),
        plan: &UnitPlan,
        now: Instant,
    ) -> Result<JoinUnit, PipeError> {
        self.tick(now);
        if self.state >= State::Closing {
            return Err(PipeError::NotEstablished);
        }
        let id = pipe.0;
        let initiator = self.is_initiator();
        let mp = self.mp.as_deref().ok_or(PipeError::NotNegotiated)?;
        let i = mp.local_joins.iter().position(|j| j.id == id);
        let i = i.ok_or(PipeError::UnknownPipe)?;
        let pending = || self.join_pending_error();
        let keys = mp.keys.ready().ok_or_else(pending)?;
        let suite = keys.preferred().ok_or_else(pending)?;
        let (epoch, locator) = self.join_epoch();
        let locator = locator.clone();
        let psk = keys
            .epoch(epoch)
            .and_then(|k| k.psk(suite.value(), initiator))
            .ok_or_else(pending)?;
        let j = &mp.local_joins[i];
        let group = keys.join_group(j.group).ok_or(PipeError::InvalidArgument)?;
        let joiner = Joiner::new(JoinConfig {
            suite,
            group,
            mode: j.mode.unwrap_or(RecordMode::Sealed),
            phase: (epoch & 1) as u8,
            framing,
            locator: locator.as_bytes(),
            psk,
            binding: &j.binding,
        })
        .map_err(|_| PipeError::InvalidArgument)?;
        let a = self.att(id).ok_or(PipeError::UnknownPipe)?;
        let up = a.inp().is_none();
        let direction = match (a.inp().is_some(), a.out().is_some()) {
            (true, true) => JoinDirection::Bidi,
            (false, _) => JoinDirection::Up,
            (true, false) => JoinDirection::Down,
        };
        let item = JoinPipe {
            id,
            direction: direction.to_bits(),
            fate_group: a.fate_group(),
            // The acceptor has no outbound direction on an up attachment.
            priority: if up { 0 } else { a.tier().receive_priority() },
            standby: !up && a.tier().receive_standby(),
        };
        // A held join carries Status 2 and an empty first batch.
        let held = !up && a.tier().hold_sources().0;
        let item = if held {
            item.encode_held()
        } else {
            item.encode()
        };
        let mut replaces = Vec::new();
        if let Some(old) = a.replaces() {
            seal::put_varint(&mut replaces, old);
        }
        // The unit without its frames and padding: the join pipe, the key share and the
        // attachment it replaces.
        let item_len = item_size(item.len())
            + key_share_item_len(group, true)
            + if replaces.is_empty() {
                0
            } else {
                item_size(replaces.len())
            };
        let stream = framing == Framing::ByteStream;
        let unit = |plain: usize| {
            join_hello_len(
                suite.value(),
                locator.as_bytes().len(),
                suite.r_len(),
                stream,
                plain + suite.tag_len(),
                usize::from(overhead),
            )
        };
        let early = self.config.multipath.join_early_hello.unwrap_or(0);
        let limit = first_batch_limit(early, plan.pad_to, unit(item_len));
        // The Hello stays within the handshake message floor.
        let limit =
            fit_item(floor_room(unit(item_len), usize::from(overhead))).map_or(0, |v| v.min(limit));
        // The frames item stays within what the Hello's ciphertext holds.
        let hello_room = (u16::MAX as usize).saturating_sub(item_len + suite.tag_len());
        let limit = fit_item(hello_room).map_or(0, |v| v.min(limit));
        let limit = if held { 0 } else { limit };
        #[cfg(all(feature = "tokio", not(loom)))]
        let mut handoffs = Vec::new();
        let batch = self.first_batch(
            id,
            limit,
            #[cfg(all(feature = "tokio", not(loom)))]
            &mut handoffs,
        );
        let plain_len = item_len
            + if batch.is_empty() {
                0
            } else {
                item_size(batch.len())
            };
        let w = unit(plain_len);
        // The padding stays within the Hello's ciphertext and its message floor.
        let room = (u16::MAX as usize)
            .saturating_sub(plain_len + suite.tag_len())
            .min(floor_room(w, usize::from(overhead)));
        let padding = self.join_padding_item(id, plan, w, room);
        let zeros = vec![0; padding.unwrap_or(0)];
        let mut items: Vec<(u64, &[u8])> = Vec::with_capacity(4);
        if padding.is_some() {
            items.push((PADDING_ITEM, &zeros));
        }
        items.push((JOIN_PIPE_ITEM, &item));
        if !batch.is_empty() {
            items.push((FRAMES_ITEM, &batch));
        }
        if !replaces.is_empty() {
            items.push((REPLACES_ITEM, &replaces));
        }
        let payload = encode_payload(&items);
        let extra = padding.map_or(0, item_size);
        let offset = w - usize::from(overhead) - plain_len - suite.tag_len();
        let (wire, sent) = self
            .seal_shaped_join(
                id,
                usize::from(overhead),
                (offset, extra),
                plan.charge,
                || joiner.write_hello(&payload),
            )
            .map_err(|_| PipeError::InvalidArgument)?;
        #[cfg(all(feature = "tokio", not(loom)))]
        let wire = {
            let mut wire = wire;
            wire.handoffs = handoffs;
            wire
        };
        let j = &mut self.mp_mut().local_joins[i];
        j.framing = Some(framing);
        j.overhead = overhead;
        j.suite = Some(suite);
        j.verifier = Some(ReplyVerifier {
            framing,
            sent: Some(sent),
            leading_seen: false,
        });
        j.epoch = Some(epoch);
        j.binding = Vec::new();
        if let Some(a) = self.att_mut(id) {
            a.set_key_group(group.value());
        }
        self.epoch_note_join();
        Ok(wire)
    }

    /// The padding item of a Join message of `pipe`: its plan's request within `room` and
    /// what the plan's charge admits.
    fn join_padding_item(
        &mut self,
        pipe: u64,
        plan: &UnitPlan,
        baseline: usize,
        room: usize,
    ) -> Option<usize> {
        if self.shaping_rules().no_padding {
            return None;
        }
        let admitted = self.shape_handshake_room(pipe, plan.charge);
        let allowance = plan
            .handshake_room(baseline, room)
            .min(crate::util::usize_sat(admitted));
        fit_item(allowance)
    }

    /// The handshake shaper that plans the messages of a Join: the configured one, none while
    /// shaping is disabled.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn join_shaper(&self) -> Option<crate::shaping::HandshakeShaper> {
        self.config
            .shaping
            .handshake_shaper
            .as_ref()
            .filter(|_| self.shaping_enabled())
            .cloned()
    }

    /// Counts a handshake shaper's answer about a message of a Join.
    pub fn note_join_plan(&mut self, answer: PlanAnswer) -> UnitPlan {
        if !self.shaping_enabled() {
            return UnitPlan::default();
        }
        match answer {
            PlanAnswer::Plan(mut plan) => {
                plan.apply_rules(&self.shaping_rules());
                self.note_join_delay(plan.delay);
                return plan;
            }
            PlanAnswer::Unplanned => self.join_shaping.unplanned += 1,
            PlanAnswer::Fault => self.join_shaping.faults += 1,
        }
        UnitPlan::default()
    }

    /// Feeds bytes read from a JOINING carrier; nothing of them reaches the session before
    /// they verify, and at most one leading transport parameters record is consumed
    /// unprocessed. Anything else fails only the attachment.
    pub fn verify_reply(&mut self, pipe: PipeId, input: &[u8], now: Instant) -> JoinStep {
        self.tick(now);
        if self.expire_join(pipe.0, now).is_some() {
            return JoinStep::Failed;
        }
        let Some(verifier) = self
            .mp
            .as_deref_mut()
            .and_then(|mp| mp.local_joins.iter_mut().find(|join| join.id == pipe.0))
            .and_then(|join| join.verifier.as_mut())
        else {
            return JoinStep::Failed;
        };
        let checked = verifier.read(input);
        self.commit_reply(pipe, checked, now)
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn take_reply_verifier(&mut self, pipe: PipeId) -> Option<ReplyVerifier> {
        self.mp
            .as_deref_mut()?
            .local_joins
            .iter_mut()
            .find(|join| join.id == pipe.0)?
            .verifier
            .take()
    }

    pub(crate) fn commit_reply(
        &mut self,
        pipe: PipeId,
        checked: CheckedReply,
        now: Instant,
    ) -> JoinStep {
        self.tick(now);
        if self.expire_join(pipe.0, now).is_some() {
            return JoinStep::Failed;
        }
        let id = pipe.0;
        let Some(i) = self
            .mp
            .as_deref()
            .and_then(|mp| mp.local_joins.iter().position(|join| join.id == id))
        else {
            return JoinStep::Failed;
        };
        match checked {
            CheckedReply::More { consumed, need } => JoinStep::More { consumed, need },
            CheckedReply::Failed => self.join_failed(id, now),
            CheckedReply::Authenticated { consumed, proven } => {
                self.mp_mut().counters.join_failures = 0;
                if proven.payload().join_accepted() == Some(false) {
                    self.mp_mut().end_local_join(id);
                    self.join_declined(id, now);
                    return JoinStep::Declined;
                }
                let mode = proven.mode();
                self.mp_mut().local_joins[i].proven = Some(proven);
                JoinStep::Verified { consumed, mode }
            }
        }
    }

    /// Makes the confirmation of a verified Reply under `plan`: the attachment becomes
    /// ACTIVE and the Reply's frames apply. Write the confirmation before any record.
    pub fn join_finish(
        &mut self,
        pipe: PipeId,
        plan: &UnitPlan,
        now: Instant,
    ) -> Result<JoinFinished, PipeError> {
        self.tick(now);
        if let Some(cause) = self.expire_join(pipe.0, now) {
            return Err(PipeError::Failed(cause));
        }
        let id = pipe.0;
        if self.state >= State::Closing {
            return Err(PipeError::NotEstablished);
        }
        let mp = self.mp.as_deref().ok_or(PipeError::NotNegotiated)?;
        let i = mp.local_joins.iter().position(|j| j.id == id);
        let i = i.ok_or(PipeError::UnknownPipe)?;
        let j = &mut self.mp_mut().local_joins[i];
        let (framing, overhead) = (j.framing, usize::from(j.overhead));
        let (Some(framing), Some(suite), Some(proven)) = (framing, j.suite, j.proven.take()) else {
            return Err(PipeError::UnknownPipe);
        };
        let frames = proven.payload().frames().map(<[u8]>::to_vec);
        let mode = proven.mode();
        let epoch = self.mp().local_joins[i].epoch.unwrap_or(0);
        let (body, room) = match mode {
            RecordMode::Sealed => (suite.tag_len(), u16::MAX as usize - suite.tag_len()),
            RecordMode::Trusted => (suite.hash_len(), u16::MAX as usize - suite.hash_len()),
            RecordMode::Bound | RecordMode::Unmanaged => (0, 0),
        };
        let w = message_len(framing == Framing::ByteStream, body, overhead);
        let room = room.min(floor_room(w, overhead));
        let zeros = if self.shaping_rules().no_padding {
            0
        } else {
            let admitted = self.shape_handshake_room(id, plan.charge);
            plan.handshake_room(w, room)
                .min(crate::util::usize_sat(admitted))
        };
        let head = usize::from(framing == Framing::ByteStream && body != 0) * 2;
        let offset = if mode == RecordMode::Trusted {
            head + body
        } else {
            head
        };
        let Ok((confirm, finished)) =
            self.seal_shaped_join(id, overhead, (offset, zeros), plan.charge, || {
                proven.write_confirm(zeros)
            })
        else {
            self.join_failed(id, now);
            return Err(PipeError::Failed(PipeFailure::JoinFailed));
        };
        let mut finished = Box::new(finished);
        let records = finished.take_records();
        let work = self.mp_mut().local_joins[i].work.take();
        self.mp_mut().end_local_join(id);
        self.epoch_attached(id, epoch, now);
        self.join_proven(id, mode, now);
        if let Some(frames) = frames {
            self.apply_batch(&frames, now);
        }
        Ok(JoinFinished {
            confirm,
            records,
            finished,
            _work: work,
        })
    }

    fn join_failed(&mut self, id: u64, now: Instant) -> JoinStep {
        self.fail_attachment(id, PipeFailure::JoinFailed, now);
        self.after_pipe_change(now);
        JoinStep::Failed
    }

    /// A verified Reply with decision 0: Proven, and the attachment ACTIVE. Stall clocks
    /// start here.
    fn join_proven(&mut self, id: u64, mode: RecordMode, now: Instant) {
        let sealed = mode == RecordMode::Sealed;
        if mode != RecordMode::Trusted {
            self.epoch_first_pipe();
        }
        self.join_confirmed(id);
        let max = self.local_tp().max_record_size();
        if let Some(a) = self.att_mut(id) {
            a.set_mode(mode);
        }
        self.settle_stalls();
        if let Some(p) = self.inp_mut(id) {
            if sealed {
                p.set_framing(Framing::Records, max, now);
            }
            p.join_proven(now);
        }
        let out = self.out_mut(id).map(|o| {
            if sealed {
                o.set_framing(Framing::Records);
            }
            o.join_proven(now);
        });
        if out.is_some() {
            self.start_probation(id, now);
        }
        self.pipe_attached_now(id, now);
    }

    /// The one ending of a pipe attaching, our join's or the peer's: its
    /// events, the views, deferred joins, standby, resumption and the pipe
    /// set's consequences (`after_pipe_change`, which keeps the inbound
    /// state).
    fn pipe_attached_now(&mut self, id: u64, now: Instant) {
        for half in [PipeHalf::Inbound, PipeHalf::Outbound] {
            self.pipe_event(id, half);
        }
        self.views_changed();
        self.release_deferred_joins(now);
        self.check_standby_takeover();
        if self.state == State::Suspended {
            self.check_resume(now);
        }
        self.after_pipe_change(now);
    }

    // ---- acceptor -------------------------------------------------------------------

    /// A Hello in Bound on a carrier without a Binding: an authentication failure, refused
    /// before it is opened.
    pub fn hello_without_binding(&mut self) {
        self.stats.join_auth_failures += 1;
        self.push_event(CoreEvent::JoinAuthFailed { reason: "auth" });
    }

    /// Steps 3 to 6 for a Hello that named this session's locator: a Suite outside the
    /// session's is refused before the AEAD, and the key is that of the joiner's role in
    /// the session, never inferred from the Pipe ID. `binding` is the carrier's Binding
    /// when the Hello's Mode is Bound and empty otherwise: the secure
    /// carrier mixes what it is given, as the vectors define (the drivers
    /// decide this in one place, the join step machine).
    pub fn open_hello(
        &mut self,
        hello: &JoinHello<'_>,
        binding: &[u8],
        now: Instant,
    ) -> OpenedHello {
        self.tick(now);
        match self.state {
            State::Establishing => return OpenedHello::Hold,
            State::Closing | State::Closed => return OpenedHello::Close,
            _ => {}
        }
        let Some(mp) = self.mp.as_deref() else {
            return OpenedHello::Close;
        };
        if mp.keys.pending() {
            self.mp_mut().counters.join_pending += 1;
            return OpenedHello::KeyWait;
        }
        if !self.accepts_locator(hello.locator()) {
            return OpenedHello::UnknownLocator;
        }
        // Step 5: the join key of the peer's role, of the accepted epoch the key phase
        // selects.
        let peer_initiator = !self.is_initiator();
        let Some(keys) = mp.keys.ready() else {
            return OpenedHello::KeyWait;
        };
        if !keys
            .suites
            .iter()
            .any(|s| s.value() == hello.suite().value())
        {
            return OpenedHello::UnknownSuite; // without opening the Hello
        }
        let groups = keys.group_values();
        let epoch = self
            .accepted_epochs()
            .into_iter()
            .find(|e| e & 1 == u64::from(hello.phase()) && self.accepts_join_epoch(*e));
        let psk = epoch.and_then(|e| keys.epoch(e)?.psk(hello.suite().value(), peer_initiator));
        // No accepted epoch of this phase: a key no joiner has, so that the Hello fails
        // as any wrong key does.
        // Without randomness there is no such key, and the Hello fails as auth unopened.
        let Some(psk) = psk.or_else(|| unknown_phase_key(hello.suite().hash_len())) else {
            self.stats.join_auth_failures += 1;
            self.push_event(CoreEvent::JoinAuthFailed { reason: "auth" });
            return OpenedHello::AuthFailed;
        };
        let Ok(work) = self.reserve_join_work() else {
            return OpenedHello::MemoryBudget;
        };
        let opened = Acceptor::open(
            hello,
            AcceptorKeys {
                psk,
                binding,
                groups: &groups,
            },
        );
        let epoch = epoch.unwrap_or(0);
        let (opened, payload) = match opened {
            Ok(v) => v,
            Err(e) => {
                let reason = match e {
                    seal::Error::MissingField
                    | seal::Error::BadField
                    | seal::Error::TlvNonMinimal
                    | seal::Error::TlvTruncated
                    | seal::Error::TlvOrder
                    | seal::Error::TlvUnknownCritical => e.class(),
                    _ => "auth",
                };
                self.stats.join_auth_failures += 1;
                self.push_event(CoreEvent::JoinAuthFailed { reason });
                return OpenedHello::AuthFailed;
            }
        };
        let Some(pipe) = payload.join_pipe() else {
            return OpenedHello::Close;
        };
        let id = pipe.id;
        let mp = self.mp();
        if !mp.is_local(id) && (self.att_index(id).is_some() || self.is_retired(id)) {
            // Step 6: a replay, or too late.
            self.mp_mut().counters.join_replays += 1;
            return OpenedHello::Close;
        }
        if mp.is_local(id) {
            self.protocol_error(
                Error::new(T::PROTOCOL_VIOLATION, 0, "join with the acceptor's parity"),
                now,
            );
            return OpenedHello::Fatal;
        }
        OpenedHello::Verified(Box::new(PeerJoin {
            pipe,
            epoch,
            auth_generation: self.auth_generation(),
            deadline: self.now.checked_add(self.config.join_wait()),
            pending: None,
            locator: hello.locator().to_vec(),
            mode: hello.mode(),
            key_group: opened.group().value(),
            suite: hello.suite(),
            payload,
            state: PeerJoinState::Opened(opened),
            _work: work,
        }))
    }

    /// The rest of step 7, after local authorization. Rechecks the authenticated
    /// Hello against the live session, sets the replay bit and prepares the Reply.
    /// The epoch and the first batch are committed after key exchange succeeds.
    /// Before Confirmed, a Reply in Sealed or Bound keeps within three times the
    /// bytes received, padding included.
    pub fn claim_hello(
        &mut self,
        join: &mut PeerJoin,
        carrier: &PeerCarrier,
        plan: &UnitPlan,
        now: Instant,
    ) -> ClaimedHello {
        self.tick(now);
        if join.auth_generation != self.auth_generation() {
            return ClaimedHello::AuthorizationChanged;
        }
        if self.state >= State::Closing
            || self.mp.is_none()
            || join.deadline.is_some_and(|limit| self.now >= limit)
        {
            return ClaimedHello::Close;
        }
        if !self
            .session_policy()
            .permits_join_sources(Some(&carrier.sources), join.halves())
        {
            return ClaimedHello::UnknownSource;
        }
        let id = join.pipe.id;
        let replayed = self.att_index(id).is_some() || self.is_retired(id);
        if replayed {
            self.mp_mut().counters.join_replays += 1;
            return ClaimedHello::Close;
        }
        // Authorization and the reply plan can run while another carrier advances
        // the epoch. The opened Hello still holds its cryptographic state, so test
        // the epoch and locator here before claiming its ID.
        if !self.accepts_locator(&join.locator) || !self.accepts_join_epoch(join.epoch) {
            return ClaimedHello::Close;
        }
        let PeerJoinState::Opened(opened) = std::mem::replace(&mut join.state, PeerJoinState::Gone)
        else {
            return ClaimedHello::Close;
        };
        self.use_peer_id(id, true);
        let (want_in, want_out) = join.halves();
        let refuse = (want_in && carrier.inbound.is_none())
            || (want_out && carrier.outbound.is_none())
            || carrier.looped
            || self.peer_slot(join.payload.replaces()).is_err();
        let decision = [u8::from(refuse)];
        let framing = carrier
            .outbound
            .or(carrier.inbound)
            .unwrap_or(Framing::ByteStream);
        let plain_len = item_size(decision.len()) + key_share_item_len(opened.group(), false);
        let w = join_reply_len(
            join.suite.r_len(),
            framing == Framing::ByteStream,
            plain_len + join.suite.tag_len(),
            usize::from(carrier.overhead),
        );
        let mut room = (u16::MAX as usize).saturating_sub(plain_len + join.suite.tag_len());
        room = room.min(floor_room(w, usize::from(carrier.overhead)));
        if join.mode != RecordMode::Trusted {
            room = room.min(reply_room(carrier.received, w, 0).1);
        }
        let padding = self.join_padding_item(id, plan, w, room);
        let zeros = vec![0; padding.unwrap_or(0)];
        let mut items: Vec<(u64, &[u8])> = Vec::with_capacity(2);
        if padding.is_some() {
            items.push((PADDING_ITEM, &zeros));
        }
        items.push((JOIN_DECISION_ITEM, &decision));
        let payload = encode_payload(&items);
        // The key exchange runs only now, with the Pipe ID's bit set: a replayed Hello costs
        // at most its AEAD. A refused share closes the carrier and leaves the bit set.
        let extra = padding.map_or(0, item_size);
        let offset = w - usize::from(carrier.overhead) - plain_len - join.suite.tag_len();
        let (reply, wait) = match self.seal_shaped_join(
            id,
            usize::from(carrier.overhead),
            (offset, extra),
            plan.charge,
            || opened.write_reply(&payload),
        ) {
            Ok(v) => v,
            Err(seal::Error::Kex) => {
                self.stats.join_auth_failures += 1;
                self.push_event(CoreEvent::JoinAuthFailed { reason: "kex" });
                return ClaimedHello::Close;
            }
            Err(_) => return ClaimedHello::Close,
        };
        self.epoch_peer_joined(join.epoch, now);
        if let Some(frames) = join.payload.frames() {
            self.apply_batch(frames, now);
        }
        if refuse {
            return ClaimedHello::Refuse(reply);
        }
        join.state = PeerJoinState::AwaitConfirm(wait);
        let evicted = if join.mode == RecordMode::Bound {
            // A Bound carrier is Confirmed by the Hello having passed.
            let _ = join.read_confirm(&[]);
            Vec::new()
        } else {
            self.hold_peer_join(join, carrier.setup)
        };
        ClaimedHello::Accept { reply, evicted }
    }

    fn hold_peer_join(
        &mut self,
        join: &mut PeerJoin,
        setup: Option<crate::proto::listener::CarrierId>,
    ) -> Vec<crate::proto::listener::CarrierId> {
        let limit = self.config.multipath.limits().peer_join_limit();
        let pending = &mut self.mp_mut().join_control.get_or_insert_default().pending.0;
        pending.retain(|p| p.token.strong_count() != 0);
        let evict = (pending.len() + 1).saturating_sub(limit);
        let evicted = pending.drain(..evict).filter_map(|p| p.setup).collect();
        let token = std::sync::Arc::new(());
        pending.push_back(PendingPeer {
            token: std::sync::Arc::downgrade(&token),
            setup,
        });
        join.pending = Some(token);
        evicted
    }

    fn release_peer_join(&mut self, join: &PeerJoin) -> bool {
        if join.mode == RecordMode::Bound {
            return true;
        }
        let (Some(token), Some(mp)) = (&join.pending, self.mp.as_mut()) else {
            return false;
        };
        let token = std::sync::Arc::downgrade(token);
        let Some(control) = &mut mp.join_control else {
            return false;
        };
        let mut found = false;
        control.pending.0.retain(|p| {
            let matches = p.token.ptr_eq(&token);
            found |= matches;
            !matches && p.token.strong_count() != 0
        });
        if control.idle() {
            mp.join_control = None;
        }
        found
    }

    /// Releases the session's protocol slot for a peer Join whose carrier
    /// has exited before confirmation.
    pub fn cancel_peer_join(&mut self, join: &PeerJoin) {
        self.release_peer_join(join);
        if join.claimed() {
            self.end_join_accounts(join.pipe.id);
        }
    }

    /// Number of peer Joins holding a protocol confirmation slot.
    #[must_use]
    pub fn pending_peer_joins(&self) -> usize {
        self.mp
            .as_ref()
            .and_then(|mp| mp.join_control.as_ref())
            .map_or(0, |control| {
                control
                    .pending
                    .0
                    .iter()
                    .filter(|p| p.token.strong_count() != 0)
                    .count()
            })
    }

    /// Step 8: the only place where a peer join moves a pipe, the cap or a suspension.
    /// The attachment takes over what the carrier's `payment` records.
    pub fn confirm_join(
        &mut self,
        join: PeerJoin,
        carrier: &PeerCarrier,
        payment: &CarrierPayment,
        now: Instant,
    ) -> ConfirmedJoin {
        let (id, claimed) = (join.pipe.id, join.claimed());
        let sends = join.halves().1;
        let confirmed = self.attach_peer_join(join, carrier, payment, now);
        // The accounts its Reply started end unless an outbound attachment has them.
        if claimed && !(sends && matches!(confirmed, ConfirmedJoin::Attached { .. })) {
            self.end_join_accounts(id);
        }
        confirmed
    }

    fn attach_peer_join(
        &mut self,
        join: PeerJoin,
        carrier: &PeerCarrier,
        payment: &CarrierPayment,
        now: Instant,
    ) -> ConfirmedJoin {
        self.tick(now);
        if !self.release_peer_join(&join) {
            return if join.pending.is_some() {
                ConfirmedJoin::Evicted
            } else {
                ConfirmedJoin::Close
            };
        }
        if join.auth_generation != self.auth_generation() {
            return ConfirmedJoin::AuthorizationChanged;
        }
        if !self
            .session_policy()
            .permits_join_sources(Some(&carrier.sources), join.halves())
        {
            return ConfirmedJoin::UnknownSource;
        }
        if self.state >= State::Closing
            || join.deadline.is_some_and(|limit| self.now >= limit)
            || !self.accepts_locator(&join.locator)
            || !self.accepts_join_epoch(join.epoch)
        {
            return ConfirmedJoin::Close;
        }
        let direction = join.direction();
        let (want_in, want_out) = join.halves();
        let PeerJoinState::Confirmed(mut finished) = join.state else {
            return ConfirmedJoin::Close;
        };
        let j = join.pipe;
        let id = j.id;
        let funding = self.reserve_work(Attachment::CONTROL as u64);
        if funding.is_err()
            || (want_in && carrier.inbound.is_none())
            || (want_out && carrier.outbound.is_none())
            || carrier.looped
        {
            return self.refuse_confirmed(id, ConfirmedJoin::Refused, now);
        }
        // The slots may have changed since the Reply.
        let Ok(replaces) = self.peer_slot(join.payload.replaces()) else {
            return self.refuse_confirmed(id, ConfirmedJoin::Refused, now);
        };
        if let Err(e) = self.admit_join_carrier(id, payment) {
            return self.refuse_confirmed(id, ConfirmedJoin::Unfunded(e), now);
        }
        let seq = self.next_att_seq();
        let mut att = Attachment::accepted(id, j.fate_group, seq);
        if let Some(old) = replaces {
            att.replace(old);
        }
        att.fund(funding.unwrap());
        if carrier.sources.send.route.is_some() || carrier.sources.receive.route.is_some() {
            self.mp_mut()
                .join_control
                .get_or_insert_default()
                .peer_sources
                .insert(id, carrier.sources.clone());
        }
        att.set_mode(join.mode);
        att.set_key_group(join.key_group);
        att.set_options(&PipeOptions::new().with_direction(direction));
        let sealed = join.mode == RecordMode::Sealed;
        let framed = |f: Framing| if sealed { Framing::Records } else { f };
        let max = self.local_tp().max_record_size();
        if want_in && let Some(framing) = carrier.inbound {
            att = att.with_inp(InPipe::new(framed(framing), max, InState::Open, now));
        }
        if want_out && let Some(framing) = carrier.outbound {
            let rtt = self.initial_rtt(id);
            // The first record carries a complete snapshot and PIPE_PING (step 8).
            let o = OutPipe::new(framed(framing), OutState::Active, rtt, now)
                .with_mp(self.detection(id, None), now)
                .accepted(now);
            att = att.with_out(o);
            att.tier_mut().join_request(
                if join.payload.join_pipe_held() {
                    RequestStatus::Held
                } else if j.standby {
                    RequestStatus::Standby
                } else {
                    RequestStatus::Available
                },
                j.priority,
            );
        }
        self.insert_attachment(att);
        // Until the activation hook returns the pipe serves nothing, not
        // even the end of a suspension.
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        let activating = self.config.hooks.before_active.is_some();
        #[cfg(any(not(any(feature = "tokio", feature = "blocking")), loom))]
        let activating = false;
        #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
        if activating && let Some(o) = self.out_mut(id) {
            o.hold_active();
        }
        // A Hello with Status 2: the hold is reported once the pipe is
        // active, at the activation release when the host holds it for
        // activation (a Join refused there reports none).
        if !activating {
            self.report_hold(id);
        }
        self.stats.pipes_added += 1;
        self.epoch_note_join();
        self.epoch_attached(id, join.epoch, now);
        if join.mode != RecordMode::Trusted {
            self.epoch_first_pipe();
        }
        if want_out {
            self.start_probation(id, now);
        }
        self.pipe_attached_now(id, now);
        self.epoch_progress(now);
        ConfirmedJoin::Attached {
            pipe: PipeId(id),
            records: finished.take_records(),
        }
    }

    /// A confirmed join this endpoint does not attach: `PIPE_ABANDON` goes on another pipe.
    fn refuse_confirmed(&mut self, id: u64, why: ConfirmedJoin, now: Instant) -> ConfirmedJoin {
        self.add_unattached(id, T::ZMUX_PIPE_RESOURCE_LIMIT.0, None);
        self.after_pipe_change(now);
        why
    }

    /// The carrier of our confirmed join of `pipe` is ready: the attachment takes over what
    /// its `payment` records.
    ///
    /// # Errors
    ///
    /// The shaping in force does not cover it: the pipe alone is abandoned.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn fund_join(
        &mut self,
        pipe: PipeId,
        payment: &CarrierPayment,
        now: Instant,
    ) -> Result<(), InvalidConfig> {
        self.tick(now);
        if self.att(pipe.0).is_none_or(Attachment::failed) {
            return Ok(());
        }
        self.admit_join_carrier(pipe.0, payment).inspect_err(|_| {
            if let Some(a) = self.att_mut(pipe.0) {
                a.abandon(T::ZMUX_PIPE_RESOURCE_LIMIT.0);
            }
            let cause = PipeFailure::Carrier(std::io::ErrorKind::InvalidInput.into());
            self.fail_attachment(pipe.0, cause, now);
            self.after_pipe_change(now);
        })
    }

    /// Applies frames of a verified Hello or Reply: STREAM without FIN only. A frame in
    /// error is dropped and counted and never closes the session, because a batch can be
    /// a replay; it counts in no position and acknowledges nothing.
    fn apply_batch(&mut self, bytes: &[u8], now: Instant) {
        for frame in batch_streams(bytes) {
            if frame.is_none_or(|stream| self.batch_stream(stream, now).is_err()) {
                self.mp_mut().counters.join_batch_dropped += 1;
            }
        }
    }
}

fn batch_streams(bytes: &[u8]) -> impl Iterator<Item = Option<Stream<'_>>> {
    // This checks the batch grammar. Negotiated gates for normal records do
    // not change which frames can be skipped in a first batch.
    Frames::new(bytes, Gates::ALL).map(|frame| match frame {
        Ok(Frame::Stream(stream)) if !stream.fin => Some(stream),
        _ => None,
    })
}

impl JoinFirstBatch {
    fn parse(bytes: &[u8]) -> Self {
        let mut summary = Self {
            encoded_bytes: bytes.len(),
            ..Self::default()
        };
        for frame in batch_streams(bytes) {
            if let Some(stream) = frame {
                summary.stream_frames += 1;
                summary.stream_bytes += stream.data.len();
            } else {
                summary.malformed = true;
            }
        }
        summary
    }
}

/// The process's key for a Hello whose key phase matches no accepted epoch: random, drawn
/// once, and never a join key. `None` while the random source fails: nothing is cached
/// then, so a later Hello draws again. Never a constant, which anyone could compute.
fn unknown_phase_key(len: usize) -> Option<&'static [u8]> {
    static KEY: std::sync::OnceLock<[u8; 64]> = std::sync::OnceLock::new();
    unknown_phase_key_in(&KEY, len, |k| seal::fill_random(k).is_ok())
}

fn unknown_phase_key_in(
    cell: &'static std::sync::OnceLock<[u8; 64]>,
    len: usize,
    fill: impl FnOnce(&mut [u8; 64]) -> bool,
) -> Option<&'static [u8]> {
    let key = if let Some(k) = cell.get() {
        k
    } else {
        let mut k = [0; 64];
        if !fill(&mut k) {
            return None;
        }
        cell.get_or_init(|| k)
    };
    Some(&key[..len.min(64)])
}

impl SessionCore {
    /// The first batch of `id`'s Hello: unacknowledged and unsent stream data, as STREAM
    /// frames without FIN, while no other outbound pipe is usable. New bytes count as sent
    /// here, against session credit and the retransmit budget, as the acceptor counts them;
    /// since the batch counts in no position, all it carries goes again as reinjected
    /// information and the receiver deduplicates. A new stream's ID is allocated here and
    /// not cancelled afterwards.
    fn first_batch(
        &mut self,
        id: u64,
        limit: usize,
        #[cfg(all(feature = "tokio", not(loom)))] handoffs: &mut Vec<
            super::splice_handoff::HandoffSpan,
        >,
    ) -> Vec<u8> {
        if limit == 0
            || self.other_usable(id)
            || self.atts.get(id).is_none_or(|a| a.out().is_none())
        {
            return Vec::new();
        }
        let keys: Vec<_> = self.streams.keys().collect();
        for &key in &keys {
            self.first_batch_open(key);
        }
        let now = self.now;
        let mut out = Vec::new();
        for key in keys {
            let left = limit.saturating_sub(out.len());
            if left == 0 {
                break;
            }
            let room = self.streams.send_flow().room().min(self.retained_room(id));
            let Some((stream, frame, new, first)) = self
                .streams
                .get(key)
                .and_then(|s| Some((s.id?, s.send.as_ref()?)))
                .and_then(|(id, send)| {
                    let (frame, new) = send.first_batch_frame(id, left, room)?;
                    #[cfg(all(feature = "tokio", not(loom)))]
                    {
                        let app_start = frame.off.max(send.base);
                        let payload =
                            frame.data.len() - crate::util::usize_sat(app_start - frame.off);
                        send.buf.visit_handoffs(
                            app_start - send.mp().buf_floor,
                            payload,
                            |_, part| {
                                handoffs.push(part);
                            },
                        );
                    }
                    Some((id, frame, new, send.state == SendState::Ready))
                })
            else {
                continue;
            };
            frame.write(stream, &mut out);
            if new > 0 {
                let (s, chunks) = self.streams.stream_and_chunks(key).expect("stream present");
                let (new, app) = s
                    .send
                    .as_mut()
                    .expect("sending part")
                    .batch_sent(new, chunks);
                self.streams.sent(new, app);
                self.preamble_change(0, new - app);
                self.flight_change((0, 0), (new, app));
                if first {
                    self.end_stream_cover(stream);
                }
                self.after_send_progress(key);
            }
            self.reinject_frame(
                SentFrame::Stream {
                    key,
                    off: frame.off,
                    len: frame.data.len() as u64,
                    fin: false,
                    copy: false,
                    trial: false,
                },
                now,
            );
        }
        out
    }

    /// A stream with data that has no identifier takes one when nothing else holds it back,
    /// as its first frame would.
    fn first_batch_open(&mut self, key: crate::proto::session::StreamKey) {
        let Some(s) = self.streams.get(key) else {
            return;
        };
        if s.id.is_some()
            || s.goaway.is_some()
            || s.send.as_ref().is_none_or(|send| send.buf.is_empty())
        {
            return;
        }
        let d = super::di(s.dir);
        let ld = self.streams.local_dir(d);
        if ld.goaway.is_some()
            || !self.streams.pinned(d).is_empty()
            || ld.next_index >= ld.peer_max
            || self.preamble_len(key) as u64 > self.preamble_limit()
        {
            return;
        }
        self.assign_id(key);
    }

    fn is_initiator(&self) -> bool {
        self.role == crate::proto::params::Role::Client
    }

    fn batch_stream(&mut self, frame: Stream<'_>, now: Instant) -> Result<(), Error> {
        let ty = Frame::Stream(frame).frame_type().0;
        self.on_stream(frame, ty, now, None)
    }

    /// The carrier of a JOINING attachment failed.
    pub fn join_carrier_failed(
        &mut self,
        pipe: PipeId,
        error: impl Into<CarrierError>,
        now: Instant,
    ) {
        let now = self.join_clock(now);
        if self.expire_join(pipe.0, now).is_none() {
            let error = error.into();
            #[cfg(all(feature = "tokio", not(loom)))]
            if self.terminal_failure(pipe, Some(&error), now) {
                return;
            }
            self.fail_attachment(pipe.0, PipeFailure::Carrier(error), now);
            self.after_pipe_change(now);
        }
    }

    /// The largest record plaintext of a pipe, local and applied beside the peer's
    /// `max_record_size`. Below the carrier record floor (8192) it is refused and nothing
    /// changes: every frame that cannot be split must fit a record.
    ///
    /// # Errors
    ///
    /// [`InvalidConfig`] when `max` is below the record floor.
    pub fn set_pipe_max_record(&mut self, pipe: PipeId, max: usize) -> Result<(), InvalidConfig> {
        check_record_limit(max)?;
        if let Some(o) = self.out_mut(pipe.0) {
            o.set_max_record(max);
        }
        Ok(())
    }

    /// Whether the attachment reads and writes.
    pub fn pipe_directions(&self, pipe: PipeId) -> (bool, bool) {
        self.att(pipe.0)
            .map_or((false, false), |a| (a.inp().is_some(), a.out().is_some()))
    }
}

#[cfg(test)]
mod tests {
    use super::{JoinFirstBatch, unknown_phase_key_in};
    use std::sync::OnceLock;

    #[test]
    fn first_batch_summary_counts_only_non_fin_stream_data() {
        // STREAM with length and three bytes, PADDING, STREAM with FIN
        // and one byte, another valid STREAM, then a truncated frame.
        let batch = b"\x0a\x00\x03abc\x00\x0b\x00\x01d\x0a\x04\x01e\x0a";
        let summary = JoinFirstBatch::parse(batch);
        assert_eq!(summary.encoded_bytes, batch.len());
        assert_eq!(summary.stream_frames, 2);
        assert_eq!(summary.stream_bytes, 4);
        assert!(summary.malformed);
        assert!(!JoinFirstBatch::parse(&batch[..6]).malformed);
    }

    #[test]
    fn unknown_phase_key_never_falls_back_to_a_constant() {
        static CELL: OnceLock<[u8; 64]> = OnceLock::new();
        // A failing random source yields no key and caches nothing.
        assert!(unknown_phase_key_in(&CELL, 32, |_| false).is_none());
        assert!(CELL.get().is_none());
        // The next Hello draws again; the drawn key is then kept.
        let k = unknown_phase_key_in(&CELL, 32, |k| {
            k.fill(7);
            true
        })
        .unwrap();
        assert_eq!(k, &[7; 32][..]);
        let again = unknown_phase_key_in(&CELL, 48, |_| false).unwrap();
        assert_eq!(again, &[7; 48][..]);
    }
}
