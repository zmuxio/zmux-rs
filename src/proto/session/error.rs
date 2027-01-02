//! Errors of the session: one type per kind of operation, shared by the sans-IO core and the
//! drivers, which return them unchanged.
//!
//! | type | returned by |
//! |---|---|
//! | [`SessionError`] | why a session ended; session-wide waits (accept, datagram receive, `closed`, `shutdown`) |
//! | [`StreamError`] | every operation on a stream's sending or receiving part |
//! | [`OpenError`] | opening a stream |
//! | [`DatagramError`] | sending a datagram |
//! | [`PipeError`] | adding, reserving and changing pipes |
//!
//! Every type is `#[non_exhaustive]`, tells whether the operation may be
//! retried ([`StreamError::is_retryable`] and its siblings) and converts
//! into an [`io::Error`] of a matching [`io::ErrorKind`] that wraps it.
//!
//! `is_retryable` means one thing on every type: the peer did not act on
//! the operation, so repeating it cannot duplicate anything. Where it must
//! be repeated depends on the error: on the same session (credit,
//! `ZMUX_REJECTED`, a pipe operation before establishment) or on another
//! one (GOAWAY). A session that ended is not retryable: the peer may have
//! processed some of its data.
//!
//! Through [`io::Error`], every session end but a lost or failed
//! resumption is [`io::ErrorKind::ConnectionAborted`], the timeouts that
//! end a session included (never [`io::ErrorKind::TimedOut`]: that is a
//! blocking call's own bound); [`SessionError::in_io`] finds the session
//! error inside an [`io::Error`] made from any of these types.
//!
//! The error a carrier failed with stays reachable from every one of them:
//! following [`source`](std::error::Error::source) ends at the carrier's own
//! error, to be downcast to its type. [`CarrierError`] holds it.
//!
//! A blocking call's timeout and its refusal on a thread that drives
//! sessions are not variants of these types: the std driver's
//! `blocking::WaitError` wraps the error of the call. A few variants are
//! produced by the drivers only:
//! [`PipeError::Io`] (the std driver could not start a pipe's threads),
//! [`PipeError::CarrierLoop`] (a stream carrier that runs over the session
//! it is for) and [`PipeError::Failed`] (a pipe's join failed).

use std::fmt;
use std::io;
use std::sync::Arc;

use bytes::Bytes;

use crate::proto::{DetailKey, TransportErrorCode, VarInt};

// Only public numeric settings may be copied into diagnostics. Never
// capture configuration objects, keys, protocol lists or callback data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SettingValue {
    Unspecified,
    Count(u64),
    Float(u64),
    Duration(std::time::Duration),
}

/// A setting that cannot work as given: a value outside its range, a
/// combination that is excluded, or a feature enabled without what it
/// needs. It names the setting ([`InvalidConfig::field`]) and says why
/// ([`InvalidConfig::reason`]); nothing was changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct InvalidConfig {
    value: SettingValue,
    field: &'static str,
    reason: &'static str,
}

impl InvalidConfig {
    /// The error for the setting `field`, invalid for `reason`. Carrier
    /// adapters and helpers report their own options with it.
    #[must_use]
    pub const fn new(field: &'static str, reason: &'static str) -> Self {
        Self {
            field,
            reason,
            value: SettingValue::Unspecified,
        }
    }

    pub(crate) const fn with_value(mut self, value: u64) -> Self {
        self.value = SettingValue::Count(value);
        self
    }

    pub(crate) fn with_duration(mut self, value: std::time::Duration) -> Self {
        self.value = SettingValue::Duration(value);
        self
    }
    pub(crate) fn with_float(mut self, value: f64) -> Self {
        self.value = SettingValue::Float(value.to_bits());
        self
    }
    pub(crate) fn at(mut self, field: &'static str) -> Self {
        self.field = field;
        self
    }

    /// The setting, by its field or option name (`multipath.steady_attachments`,
    /// `ListenerConfig::instance_id`, ...).
    #[must_use]
    pub const fn field(&self) -> &'static str {
        self.field
    }

    /// Why the value cannot be used.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for InvalidConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid {}", self.field)?;
        match self.value {
            SettingValue::Unspecified => {}
            SettingValue::Count(value) => write!(f, "={value}")?,
            SettingValue::Float(bits) => write!(f, "={}", f64::from_bits(bits))?,
            SettingValue::Duration(value) => write!(f, "={value:?}")?,
        }
        write!(f, ": {}", self.reason)
    }
}

impl std::error::Error for InvalidConfig {}

impl From<InvalidConfig> for io::Error {
    fn from(e: InvalidConfig) -> Self {
        io::Error::new(io::ErrorKind::InvalidInput, e)
    }
}

/// Why a carrier failed: the error its I/O returned, shared by the clones,
/// or only a kind where no call returned one (an unexpected end, or a
/// carrier this endpoint could not use).
///
/// [`source`](std::error::Error::source) is the carrier's own error, taken
/// out of the [`io::Error`] that wraps it, so that it can be downcast to its
/// type; an [`io::Error`] that wraps nothing (one of the operating system)
/// is the source itself.
///
/// Two are equal when their kinds are equal; the errors held are not compared.
///
/// `Display` and `Debug` show the kind alone: the error held may quote the
/// peer, and is shown only by who asks for it.
///
/// One pointer wide, allocated when a carrier fails.
#[derive(Clone)]
pub struct CarrierError(Arc<io::Error>);

/// Sessions and pipes hold these for their whole life, mostly without one.
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<Option<CarrierError>>() == 8);
    assert!(size_of::<Option<PipeFailure>>() == 16);
    assert!(size_of::<Option<SessionError>>() == 80);
};

/// Collected at the adapter boundary. Never walk a transport error's
/// source chain while the session lock is held.
#[cfg(all(feature = "tokio", not(loom)))]
#[derive(Debug, Clone)]
pub(super) struct ConnectionError {
    pub(super) cause: CarrierError,
    pub(super) retry_after: Option<std::time::Duration>,
}

#[cfg(all(feature = "tokio", not(loom)))]
impl ConnectionError {
    pub(super) fn new(cause: CarrierError) -> Self {
        Self {
            retry_after: crate::control::CarrierRetryAfter::find(&cause),
            cause,
        }
    }
}

#[cfg(all(feature = "tokio", not(loom)))]
impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.cause.0.fmt(f)
    }
}

#[cfg(all(feature = "tokio", not(loom)))]
impl std::error::Error for ConnectionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause.source()
    }
}

#[cfg(all(feature = "tokio", not(loom)))]
impl CarrierError {
    /// Tags a typed transport failure observed on a multiplexed stream.
    /// A reset of just that stream must remain untagged.
    #[must_use]
    pub fn connection(error: io::Error) -> Self {
        io::Error::new(error.kind(), ConnectionError::new(error.into())).into()
    }

    pub(super) fn connection_error(&self) -> Option<&ConnectionError> {
        io_cause(&self.0).downcast_ref()
    }
}

impl CarrierError {
    /// The kind of the failure.
    #[must_use]
    pub fn kind(&self) -> io::ErrorKind {
        self.0.kind()
    }

    /// The error the carrier's I/O returned; `None` when it says no more
    /// than the kind.
    #[must_use]
    pub fn io_error(&self) -> Option<&io::Error> {
        let e = &*self.0;
        (e.get_ref().is_some() || e.raw_os_error().is_some()).then_some(e)
    }
}

impl From<io::ErrorKind> for CarrierError {
    fn from(kind: io::ErrorKind) -> Self {
        Self(Arc::new(kind.into()))
    }
}

impl From<io::Error> for CarrierError {
    /// Shares the error; one made from a [`CarrierError`] gives that back.
    fn from(e: io::Error) -> Self {
        Self(shared(&e).unwrap_or_else(|| Arc::new(e)))
    }
}

impl From<Arc<io::Error>> for CarrierError {
    fn from(e: Arc<io::Error>) -> Self {
        Self(shared(&e).unwrap_or(e))
    }
}

impl From<CarrierError> for io::Error {
    /// The carrier's error, with its kind, message and source, or its code
    /// when it is one of the operating system.
    fn from(e: CarrierError) -> Self {
        match e.io_error().map(Self::raw_os_error) {
            None => e.kind().into(),
            Some(Some(code)) => Self::from_raw_os_error(code),
            Some(None) => Self::new(e.kind(), SharedError(e.0)),
        }
    }
}

/// The error that `e` shares, if it was made from a [`CarrierError`].
fn shared(e: &io::Error) -> Option<Arc<io::Error>> {
    let inner = e.get_ref()?.downcast_ref::<SharedError>()?;
    Some(inner.0.clone())
}

/// A shared [`io::Error`] as the payload of another one.
struct SharedError(Arc<io::Error>);

impl fmt::Debug for SharedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for SharedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for SharedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(io_cause(&self.0))
    }
}

impl PartialEq for CarrierError {
    fn eq(&self, other: &Self) -> bool {
        self.kind() == other.kind()
    }
}

impl Eq for CarrierError {}

impl fmt::Debug for CarrierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind().fmt(f)
    }
}

impl fmt::Display for CarrierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.kind(), f)
    }
}

impl std::error::Error for CarrierError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.io_error().map(io_cause)
    }
}

/// The error inside `e` and any [`io::Error`] nested in it, or the innermost
/// [`io::Error`] when it wraps none. The standard `source` of an
/// [`io::Error`] passes over the error it wraps.
pub(crate) fn io_cause(mut e: &io::Error) -> &(dyn std::error::Error + 'static) {
    loop {
        let Some(inner) = e.get_ref() else { return e };
        let nested = inner
            .downcast_ref::<io::Error>()
            .or_else(|| inner.downcast_ref::<Arc<io::Error>>().map(|e| &**e))
            .or_else(|| inner.downcast_ref::<SharedError>().map(|e| &*e.0));
        match nested {
            Some(nested) => e = nested,
            None => return inner,
        }
    }
}

/// A close or shutdown that left output of the streams behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DrainError {
    /// The stream data the application wrote and no carrier took. 0 when
    /// only the end of a stream was not sent, a stream was left open at a
    /// shutdown, or a carrier failed while taking data.
    pub unsent_bytes: u64,
}

impl fmt::Display for DrainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "session drain incomplete: {} bytes of stream data were not sent",
            self.unsent_bytes
        )
    }
}

impl std::error::Error for DrainError {}

/// Why a session ended. The first failure wins through termination.
///
/// A session ending due to an idle, handshake or resume timeout maps to
/// its terminal I/O error kind, distinct from a timeout on an individual
/// operation. Inspect [`std::error::Error::source`] for the last pipe
/// failure on [`Self::PipesLost`] or [`Self::ResumeTimeout`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionError {
    /// Reliable output was abandoned or its handoff was not confirmed.
    DrainIncomplete(DrainError),
    /// A terminal error accompanied by an incomplete or unconfirmed drain.
    /// The original terminal error is also available through the error source.
    WithDrainIncomplete(Box<Self>, DrainError),
    /// `CONNECTION_CLOSE` type 0x1d, sent by either application.
    ApplicationClosed {
        /// The application error code.
        code: VarInt,
        /// The reason phrase.
        reason: Bytes,
        /// Whether the peer closed.
        remote: bool,
    },
    /// `CONNECTION_CLOSE` type 0x1c: a protocol error found by either side.
    TransportClosed {
        /// The transport error code.
        code: TransportErrorCode,
        /// The Frame Type field.
        frame_type: u64,
        /// The reason phrase; when it ends with a diagnostic line, the text
        /// before that line.
        reason: Bytes,
        /// The defined `key=value` pairs of the diagnostic line, in order;
        /// empty without one. Unknown keys are left out.
        details: Vec<(DetailKey, u64)>,
        /// Whether the peer detected the error.
        remote: bool,
    },
    /// The idle timer expired; `remote` when the peer ended the session by
    /// shutting down its pipe without `CONNECTION_CLOSE`.
    IdleTimeout {
        /// Caused by the peer.
        remote: bool,
    },
    /// The handshake did not complete within
    /// `TimeoutsConfig::handshake_timeout`: the
    /// peer's parameters were not processed, or pipe 0's carrier did not
    /// take the record with the local ones. In the second case
    /// [`CoreEvent::Established`](super::CoreEvent::Established) was already
    /// emitted: the session ends with this error after it.
    HandshakeTimeout,
    /// The carrier's own handshake (TLS, QUIC, an Establish) failed before
    /// it completed: no session existed, nothing of the peer's early input
    /// was processed, and no `CONNECTION_CLOSE` was sent. It holds what the
    /// carrier's read reported.
    HandshakeFailed(CarrierError),
    /// The resume grace period expired while the session was suspended, or a listener limit ended
    /// the suspended session: `CONNECTION_CLOSE(ZMUX_RESUME_TIMEOUT)` when a pipe remains.
    /// A peer's `ZMUX_RESUME_TIMEOUT` is [`SessionError::TransportClosed`].
    ResumeTimeout {
        /// The most recent pipe failure of the session, when a pipe failed.
        last: Option<PipeFailure>,
    },
    /// Every pipe in a direction was lost without resume, or the single
    /// carrier failed or ended inside a record.
    PipesLost {
        /// The most recent pipe failure of the session, when a pipe failed
        /// (`None` when none did: the last pipe was removed gracefully).
        last: Option<PipeFailure>,
    },
    /// Resume could not continue safely: the two endpoints' states
    /// diverged, so the data in flight is in an unknown state
    /// (`CONNECTION_CLOSE` with `ZMUX_RESUME_FAILED`, sent or received).
    ResumeFailed {
        /// The reason phrase.
        reason: Bytes,
        /// Whether the peer detected it.
        remote: bool,
    },
}

/// Why a pipe failed: reported with the session's
/// end ([`SessionError::PipesLost`], [`SessionError::ResumeTimeout`]) and
/// by a pipe's statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PipeFailure {
    /// The carrier failed: its read or write error, or
    /// [`io::ErrorKind::UnexpectedEof`] for an end where the pipe may not
    /// end (inside a record, or without its removal).
    Carrier(CarrierError),
    /// No acknowledgement, write progress or input in time, or a drain
    /// that did not complete.
    Stalled,
    /// The join was not confirmed within `join_timeout`: the peer
    /// refused it or never saw it.
    JoinTimedOut,
    /// The explicit deadline of the caller that submitted the carrier elapsed.
    CallerDeadline,
    /// The peer abandoned the pipe with this error code (`PIPE_ABANDON`).
    Abandoned(VarInt),
    #[cfg_attr(
        feature = "tokio",
        doc = " This endpoint removed it abruptly: [`Pipe::abort`](crate::Pipe#method.abort), a resource"
    )]
    #[cfg_attr(
        not(feature = "tokio"),
        doc = " This endpoint removed it abruptly: `Pipe::abort`, a resource"
    )]
    /// limit, or room for a new join.
    Aborted,
    /// The carrier broke the protocol for its state.
    Protocol,
    /// The acceptor closed the carrier of this endpoint's join before
    /// confirming it (with `CONNECTION_CLOSE` `ZMUX_RESUME_FAILED` when it
    /// has no session for the locator).
    JoinFailed,
    /// The peer refused the join in its Reply.
    JoinRefused,
}

impl fmt::Display for PipeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Carrier(e) => write!(f, "carrier failed: {e}"),
            Self::Stalled => f.write_str("pipe stalled"),
            Self::JoinTimedOut => f.write_str("join not confirmed in time"),
            Self::CallerDeadline => f.write_str("caller deadline elapsed"),
            Self::Abandoned(code) => write!(f, "abandoned by the peer with code {code}"),
            Self::Aborted => f.write_str("aborted locally"),
            Self::Protocol => f.write_str("protocol violation on the carrier"),
            Self::JoinFailed => f.write_str("join failed"),
            Self::JoinRefused => f.write_str("join refused"),
        }
    }
}

impl SessionError {
    pub(crate) fn clean_shutdown(&self) -> bool {
        match self {
            Self::ApplicationClosed { remote, code, .. } => !*remote || *code == VarInt::ZERO,
            Self::TransportClosed {
                remote: true, code, ..
            } => *code == TransportErrorCode::NO_ERROR,
            _ => false,
        }
    }

    /// Whether the peer caused the termination.
    pub fn is_remote(&self) -> bool {
        match self {
            Self::ApplicationClosed { remote, .. }
            | Self::TransportClosed { remote, .. }
            | Self::IdleTimeout { remote }
            | Self::ResumeFailed { remote, .. } => *remote,
            Self::WithDrainIncomplete(cause, _) => cause.is_remote(),
            Self::DrainIncomplete(_)
            | Self::HandshakeTimeout
            | Self::HandshakeFailed(_)
            | Self::ResumeTimeout { .. }
            | Self::PipesLost { .. } => false,
        }
    }

    /// Whether what was in flight may be repeated: never, since after any
    /// end of a session the peer may have processed some of it.
    pub const fn is_retryable(&self) -> bool {
        false
    }

    /// The session error inside an [`io::Error`] converted from a
    /// [`SessionError`], [`StreamError`], [`OpenError`], [`DatagramError`],
    /// [`PipeError`] or [`ConnectError`](crate::ConnectError), when it holds
    /// one: how a caller that only sees [`io::Error`]s tells how the session
    /// ended.
    #[must_use]
    pub fn in_io(e: &io::Error) -> Option<&SessionError> {
        let inner = e.get_ref()?;
        if let Some(s) = inner.downcast_ref::<SessionError>() {
            return Some(s);
        }
        if let Some(StreamError::SessionLost(s)) = inner.downcast_ref() {
            return Some(s);
        }
        if let Some(OpenError::SessionLost(s)) = inner.downcast_ref() {
            return Some(s);
        }
        if let Some(DatagramError::SessionLost(s)) = inner.downcast_ref() {
            return Some(s);
        }
        if let Some(PipeError::SessionLost(s)) = inner.downcast_ref() {
            return Some(s);
        }
        if let Some(crate::ConnectError::SessionLost(s)) = inner.downcast_ref() {
            return Some(s);
        }
        None
    }

    /// The [`io::ErrorKind`] of the termination.
    fn kind(&self) -> io::ErrorKind {
        match self {
            Self::WithDrainIncomplete(cause, _) => cause.kind(),
            Self::TransportClosed {
                code: TransportErrorCode::CONNECTION_REFUSED,
                ..
            } => io::ErrorKind::ConnectionRefused,
            Self::DrainIncomplete(_)
            | Self::ApplicationClosed { .. }
            | Self::TransportClosed { .. }
            | Self::IdleTimeout { .. }
            | Self::HandshakeTimeout
            | Self::HandshakeFailed(_)
            | Self::ResumeTimeout { .. } => io::ErrorKind::ConnectionAborted,
            Self::PipesLost { .. } | Self::ResumeFailed { .. } => io::ErrorKind::ConnectionReset,
        }
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let side = |remote: bool| if remote { "peer" } else { "local" };
        match self {
            Self::ApplicationClosed {
                code,
                reason,
                remote,
            } => write!(
                f,
                "closed by {} application with code {code} ({})",
                side(*remote),
                String::from_utf8_lossy(reason)
            ),
            Self::TransportClosed {
                code,
                reason,
                details,
                remote,
                ..
            } => {
                write!(
                    f,
                    "{} protocol error {code:?} ({}",
                    side(*remote),
                    String::from_utf8_lossy(reason)
                )?;
                for (k, v) in details {
                    write!(f, " {}={v}", k.name())?;
                }
                f.write_str(")")
            }
            Self::IdleTimeout { remote } => write!(f, "idle timeout ({})", side(*remote)),
            Self::WithDrainIncomplete(cause, drain) => write!(f, "{cause} ({drain})"),
            Self::DrainIncomplete(drain) => drain.fmt(f),
            Self::HandshakeTimeout => f.write_str("handshake timeout"),
            Self::HandshakeFailed(_) => f.write_str("carrier handshake failed"),
            Self::ResumeTimeout { last } => {
                f.write_str("resume timeout")?;
                last.as_ref()
                    .map_or(Ok(()), |l| write!(f, " (last pipe: {l})"))
            }
            Self::PipesLost { last } => {
                f.write_str("pipes lost")?;
                last.as_ref()
                    .map_or(Ok(()), |l| write!(f, " (last pipe: {l})"))
            }
            Self::ResumeFailed { reason, remote } => write!(
                f,
                "resume failed ({}: {}): the data in flight is in an unknown state",
                side(*remote),
                String::from_utf8_lossy(reason)
            ),
        }
    }
}

impl std::error::Error for SessionError {
    /// The last pipe failure of [`SessionError::ResumeTimeout`] and
    /// [`SessionError::PipesLost`], and the carrier's error of
    /// [`SessionError::HandshakeFailed`].
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::WithDrainIncomplete(cause, _) => Some(cause.as_ref()),
            Self::ResumeTimeout { last: Some(l) } | Self::PipesLost { last: Some(l) } => Some(l),
            Self::HandshakeFailed(e) => e.source(),
            _ => None,
        }
    }
}

impl std::error::Error for PipeFailure {
    /// The carrier's own error of [`PipeFailure::Carrier`].
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Carrier(e) => e.source(),
            _ => None,
        }
    }
}

/// The most `key=value` pairs kept from a received diagnostic line: one
/// of each key, whatever the peer sends.
const MAX_DETAILS: usize = 8;

/// Splits a transport Reason Phrase into its text and the defined pairs of
/// its diagnostic line: a last line of space-separated
/// `key=value` pairs, keys lower-case ASCII, values decimal or `0x`
/// hexadecimal. A last line that does not parse leaves the phrase plain
/// text; unknown keys are ignored. Only reported, never acted upon.
pub(crate) fn split_reason(phrase: Bytes) -> (Bytes, Vec<(DetailKey, u64)>) {
    let Some(nl) = phrase.iter().rposition(|&b| b == b'\n') else {
        return (phrase, Vec::new());
    };
    let mut details = Vec::new();
    for pair in phrase[nl + 1..].split(|&b| b == b' ') {
        let Some((key, value)) = parse_pair(pair) else {
            return (phrase, Vec::new());
        };
        if let Some(key) = std::str::from_utf8(key).ok().and_then(DetailKey::from_name)
            && details.len() < MAX_DETAILS
        {
            details.push((key, value));
        }
    }
    (phrase.slice(..nl), details)
}

/// One `key=value` pair of a diagnostic line.
fn parse_pair(pair: &[u8]) -> Option<(&[u8], u64)> {
    let eq = pair.iter().position(|&b| b == b'=')?;
    let (key, value) = (&pair[..eq], &pair[eq + 1..]);
    if key.is_empty()
        || !key
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return None;
    }
    let (digits, radix) = match value.strip_prefix(b"0x") {
        Some(hex) => (hex, 16),
        None => (value, 10),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let value = u64::from_str_radix(std::str::from_utf8(digits).ok()?, radix).ok()?;
    Some((key, value))
}

impl From<SessionError> for io::Error {
    fn from(e: SessionError) -> Self {
        io::Error::new(e.kind(), e)
    }
}

/// Why an operation on a stream's sending or receiving part failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamError {
    /// The peer reset its sending part (reads): its code and the Reliable
    /// Size in application bytes (0 for `RESET_STREAM`). Data below it was
    /// delivered first; a reset stream never reads as complete.
    Reset {
        /// The application error code.
        code: VarInt,
        /// Application bytes delivered before the reset took effect.
        reliable_size: u64,
    },
    /// The peer sent `STOP_SENDING` (writes).
    Stopped(VarInt),
    /// The stream was not processed by the peer and may be retried: the peer
    /// rejected it, or it is above a GOAWAY watermark.
    Rejected,
    /// The peer sent GOAWAY before the stream emitted its first frame: it
    /// never opened and may be retried on another session.
    GoingAway,
    /// The stream's preamble did not fit the peer's Maximum Preamble Size
    /// known when its identifier was due (the peer's parameters arrived
    /// after the open, below the limit assumed then): nothing was sent and
    /// the stream never opened; the session is unaffected.
    PreambleTooLarge {
        /// The largest preamble the stream may carry: the peer's Maximum Preamble Size, at
        /// most [`Config::max_preamble`](crate::Config::max_preamble).
        max: u64,
    },
    /// This direction was already closed locally (finished, reset or
    /// stopped).
    ClosedLocally,
    /// A setting's argument is not valid (a receive window of 0, or
    /// whose nonzero maximum is below its initial window); nothing was
    /// changed.
    InvalidArgument,
    /// The operation needs a feature the peer did not negotiate (for
    /// example peer priorities with a plain QMux peer).
    NotNegotiated,
    /// The session is not established yet, so the stream has no
    /// identifier.
    NotEstablished,
    /// The stream was opened before establishment beyond the peer's stream
    /// limit; its identifier follows a `MAX_STREAMS`.
    Blocked,
    /// An external read lease could not be reserved. No bytes were consumed.
    BorrowLimit,
    /// A write could not obtain its physical grant.
    MemoryBudget {
        /// No independent release can fund even the minimum unit.
        permanent: bool,
    },
    /// The session ended.
    SessionLost(SessionError),
}

impl StreamError {
    /// Whether the stream may be opened again, its data unprocessed by the
    /// peer: `ZMUX_REJECTED` or a GOAWAY (on another session).
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Rejected | Self::GoingAway)
    }

    fn kind(&self) -> io::ErrorKind {
        match self {
            Self::Reset { .. } | Self::Stopped(_) => io::ErrorKind::ConnectionReset,
            Self::Rejected | Self::GoingAway => io::ErrorKind::ConnectionRefused,
            Self::ClosedLocally | Self::NotEstablished => io::ErrorKind::NotConnected,
            Self::NotNegotiated => io::ErrorKind::Unsupported,
            Self::MemoryBudget { .. } => io::ErrorKind::OutOfMemory,
            Self::PreambleTooLarge { .. } | Self::InvalidArgument => io::ErrorKind::InvalidInput,
            Self::Blocked | Self::BorrowLimit => io::ErrorKind::WouldBlock,
            Self::SessionLost(e) => e.kind(),
        }
    }
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reset { code, .. } => write!(f, "stream reset by peer with code {code}"),
            Self::Stopped(code) => write!(f, "stream stopped by peer with code {code}"),
            Self::Rejected => f.write_str("stream rejected; retryable"),
            Self::GoingAway => f.write_str("the peer is going away; retryable"),
            Self::PreambleTooLarge { max } => write!(f, "preamble above the {max}-byte limit"),
            Self::ClosedLocally => f.write_str("stream direction closed locally"),
            Self::InvalidArgument => f.write_str("setting not valid for this stream"),
            Self::NotNegotiated => f.write_str("not negotiated with the peer"),
            Self::NotEstablished => f.write_str("session not established"),
            Self::Blocked => f.write_str("waiting for stream credit"),
            Self::BorrowLimit => f.write_str("stream read lease limit reached"),
            Self::MemoryBudget { .. } => f.write_str("insufficient stream write memory"),
            Self::SessionLost(e) => write!(f, "session lost: {e}"),
        }
    }
}

impl std::error::Error for StreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SessionLost(e) => Some(e),
            _ => None,
        }
    }
}

impl From<StreamError> for io::Error {
    fn from(e: StreamError) -> Self {
        io::Error::new(e.kind(), e)
    }
}

/// Why opening a stream failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenError {
    /// No stream credit now; wait for [`super::CoreEvent::StreamsAvailable`]
    /// (the drivers' waiting opens do), or try later.
    Blocked,
    /// The budget cannot admit the receiving half of a bidirectional stream
    /// now. Waiting opens wait for the budget's next release instead.
    MemoryBudget,
    /// The peer sent GOAWAY, or the session is shutting down; the stream
    /// may be opened on another session.
    GoingAway,
    /// The session is not established yet.
    NotEstablished,
    /// The preamble needs the peer's `zmux_preamble`, which a plain QMux
    /// peer does not send.
    NotNegotiated,
    /// The preamble, with room for a PRIORITY and a GREASE TLV, is larger
    /// than the limit known now: the peer's Maximum Preamble Size (before
    /// its parameters, the remembered one or the 1024-byte floor), at most
    /// [`Config::max_preamble`](crate::Config::max_preamble).
    PreambleTooLarge {
        /// The largest preamble the session takes now.
        max: u64,
    },
    /// The preamble is not valid for the stream: a TLV type outside the
    /// application range (0x1000 to 0x3fff) or a GREASE value, or
    /// `PIPE_CARRIER` on a unidirectional stream.
    InvalidArgument,
    /// The session ended.
    SessionLost(SessionError),
}

impl OpenError {
    /// Whether opening may succeed later (credit) or on another session
    /// (GOAWAY).
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Blocked | Self::GoingAway)
    }
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked => f.write_str("no stream credit"),
            Self::MemoryBudget => f.write_str("stream receive memory budget exhausted"),
            Self::GoingAway => f.write_str("the peer is going away; retryable"),
            Self::NotEstablished => f.write_str("session not established"),
            Self::NotNegotiated => f.write_str("preambles not negotiated with the peer"),
            Self::PreambleTooLarge { max } => write!(f, "preamble above the {max}-byte limit"),
            Self::InvalidArgument => f.write_str("preamble not valid for this stream"),
            Self::SessionLost(e) => write!(f, "session lost: {e}"),
        }
    }
}

impl std::error::Error for OpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SessionLost(e) => Some(e),
            _ => None,
        }
    }
}

impl From<OpenError> for io::Error {
    fn from(e: OpenError) -> Self {
        let kind = match &e {
            OpenError::Blocked => io::ErrorKind::WouldBlock,
            OpenError::MemoryBudget => io::ErrorKind::OutOfMemory,
            OpenError::GoingAway => io::ErrorKind::ConnectionRefused,
            OpenError::NotEstablished => io::ErrorKind::NotConnected,
            OpenError::NotNegotiated => io::ErrorKind::Unsupported,
            OpenError::PreambleTooLarge { .. } | OpenError::InvalidArgument => {
                io::ErrorKind::InvalidInput
            }
            OpenError::SessionLost(s) => s.kind(),
        };
        io::Error::new(kind, e)
    }
}

/// Why sending a datagram failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DatagramError {
    /// No physical grant was available. No queued packet was evicted.
    ResourceExhausted,
    /// The effective options are incompatible.
    InvalidOptions(InvalidConfig),
    /// Local admission dropped the original for this reason.
    Dropped(super::DatagramDrop),
    /// The peer does not accept datagrams, or datagram flows are not in use
    /// for a stream datagram.
    NotNegotiated,
    /// The send direction has used its last Datagram sequence.
    SequenceExhausted,
    /// The datagram does not fit in one DATAGRAM frame; `max` is the largest
    /// payload that does.
    TooLarge {
        /// The largest payload.
        max: usize,
    },
    /// The stream cannot carry datagrams (unidirectional or closed).
    ClosedStream,
    /// The stream has no identifier yet and the peer's stream limit allows
    /// none now: its datagram is refused, the stream stays unopened.
    Blocked,
    /// The session ended.
    SessionLost(SessionError),
}

impl DatagramError {
    /// Whether sending may succeed if retried: never (the queue drops the
    /// oldest datagram instead of refusing a new one, and a session that
    /// ended is not retryable).
    pub const fn is_retryable(&self) -> bool {
        false
    }
}

impl fmt::Display for DatagramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOptions(e) => e.fmt(f),
            Self::ResourceExhausted => f.write_str("insufficient datagram memory"),
            Self::Dropped(reason) => write!(f, "datagram dropped: {reason:?}"),
            Self::NotNegotiated => f.write_str("datagrams not negotiated with the peer"),
            Self::SequenceExhausted => f.write_str("datagram sequence space exhausted"),
            Self::TooLarge { max } => write!(f, "datagram larger than {max} bytes"),
            Self::ClosedStream => f.write_str("stream cannot carry datagrams"),
            Self::Blocked => f.write_str("stream not opened yet: the peer's stream limit"),
            Self::SessionLost(e) => write!(f, "session lost: {e}"),
        }
    }
}

impl std::error::Error for DatagramError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidOptions(e) => Some(e),
            Self::SessionLost(e) => Some(e),
            _ => None,
        }
    }
}

impl From<DatagramError> for io::Error {
    fn from(e: DatagramError) -> Self {
        let kind = match &e {
            DatagramError::ResourceExhausted => io::ErrorKind::OutOfMemory,
            DatagramError::NotNegotiated => io::ErrorKind::Unsupported,
            DatagramError::Dropped(reason) => match reason {
                super::DatagramDrop::Deadline => io::ErrorKind::TimedOut,
                super::DatagramDrop::NoNativePath => io::ErrorKind::Unsupported,
                _ => io::ErrorKind::WouldBlock,
            },
            DatagramError::SequenceExhausted => io::ErrorKind::Other,
            DatagramError::TooLarge { .. } | DatagramError::InvalidOptions(_) => {
                io::ErrorKind::InvalidInput
            }
            DatagramError::ClosedStream => io::ErrorKind::NotConnected,
            DatagramError::Blocked => io::ErrorKind::WouldBlock,
            DatagramError::SessionLost(s) => s.kind(),
        };
        io::Error::new(kind, e)
    }
}

/// What a join-pending session still waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JoinMissing {
    /// The end-to-end declaration (`declare_end_to_end`, or
    /// [`PipeAuth#structfield.end_to_end`](crate::PipeAuth#structfield.end_to_end)).
    EndToEnd,
    /// The deferred pre-shared key (`set_join_secret`).
    DeferredPsk,
    /// Both.
    Both,
}

impl fmt::Display for JoinMissing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EndToEnd => {
                "the end-to-end declaration of pipe 0 is missing (declare_end_to_end)"
            }
            Self::DeferredPsk => "the deferred pre-shared key is missing (set_join_secret)",
            Self::Both => {
                "the end-to-end declaration of pipe 0 and the deferred pre-shared key are missing"
            }
        })
    }
}

/// Why a pipe operation failed. It holds an [`io::Error`] and so does not
/// compare: match it (`matches!`).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum PipeError {
    /// The join was withdrawn. A caller that supplies its own error retains it.
    CallerCancelled(Option<Arc<io::Error>>),
    /// Every wire pipe ID of the local endpoint's parity has been used.
    IdExhausted,
    /// The feature required by this operation is not in use in this session.
    NotNegotiated,
    /// The session is not established yet.
    NotEstablished,
    /// The endpoint may not join now: it has reached its limit of unretired
    /// attachments of its own, or a join was refused recently; retry later.
    Deferred,
    /// No such pipe (it was retired).
    UnknownPipe,
    /// This endpoint does not hold the pipe, or released its hold while a
    /// wait for it settled was in progress.
    NotHeld,
    /// The attachment has no sending direction.
    WrongDirection,
    /// A planned drain would leave the session without a required direction.
    NoDirectionCoverage,
    /// The memory budget could not reserve this carrier's working space.
    MemoryBudget,
    /// The carrier cannot be used so: a join needs both of its directions, and Bound a
    /// `Secure` declaration and an exporter on one connection.
    InvalidArgument,
    /// The [`PipeOptions`](crate::PipeOptions) are not valid: an idle-probe
    /// interval above 0 and below 1 s or a jitter outside \[0, 1); or a
    /// [`QualityBand`](crate::QualityBand) or
    /// [`CapacityFloor`](crate::CapacityFloor) is not valid.
    InvalidOptions(InvalidConfig),
    #[cfg_attr(
        feature = "tokio",
        doc = " The pipe failed ([`Pipe::wait_joined`](crate::Pipe#method.wait_joined))."
    )]
    #[cfg_attr(
        not(feature = "tokio"),
        doc = " The pipe failed (`Pipe::wait_joined`)."
    )]
    Failed(PipeFailure),
    /// The session is join pending: it has no join keys until what this
    /// names is in place.
    JoinPending(JoinMissing),
    /// The deferred pre-shared key was given already.
    JoinSecretSet,
    /// The session ended.
    SessionLost(SessionError),
    /// Dialling or starting the pipe's I/O failed (drivers only): the
    /// carrier's dial, or the std driver's threads; the pipe failed.
    Io(Arc<io::Error>),
    /// The carrier is a stream of a session that runs, directly or through
    /// other sessions of the process, over a pipe of this session
    /// (drivers only).
    CarrierLoop,
}

impl PipeError {
    /// Whether the pipe no longer exists, including an explicit local abort.
    #[must_use]
    pub const fn is_gone(&self) -> bool {
        matches!(self, Self::UnknownPipe | Self::Failed(PipeFailure::Aborted))
    }

    /// Whether the operation may succeed if retried: once the session is
    /// established ([`PipeError::NotEstablished`]), after the join backoff
    /// ([`PipeError::Deferred`]), once the join keys are in place
    /// ([`PipeError::JoinPending`]).
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::NotEstablished
                | Self::Deferred
                | Self::JoinPending(_)
                | Self::NoDirectionCoverage
        )
    }
}

impl fmt::Display for PipeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CallerCancelled(Some(error)) => error.fmt(f),
            Self::CallerCancelled(None) => f.write_str("join cancelled"),
            Self::IdExhausted => f.write_str("pipe ID space exhausted"),
            Self::NotNegotiated => f.write_str("feature not in use"),
            Self::JoinPending(m) => write!(f, "join pending: {m}"),
            Self::JoinSecretSet => f.write_str("join secret already set"),
            Self::NotEstablished => f.write_str("session not established"),
            Self::Deferred => f.write_str("joining is deferred"),
            Self::UnknownPipe => f.write_str("unknown pipe"),
            Self::NotHeld => f.write_str("pipe not held"),
            Self::WrongDirection => f.write_str("pipe has no sending direction"),
            Self::NoDirectionCoverage => {
                f.write_str("planned drain would leave a direction uncovered")
            }
            Self::MemoryBudget => f.write_str("carrier memory budget exhausted"),
            Self::InvalidArgument => f.write_str("carrier not usable as this pipe"),
            Self::InvalidOptions(e) => write!(f, "pipe options not valid: {e}"),
            Self::Failed(e) => write!(f, "pipe failed: {e}"),
            Self::SessionLost(e) => write!(f, "session lost: {e}"),
            Self::Io(e) => write!(f, "the pipe's I/O failed: {e}"),
            Self::CarrierLoop => f.write_str("the carrier runs over this session"),
        }
    }
}

impl std::error::Error for PipeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SessionLost(e) => Some(e),
            Self::InvalidOptions(e) => Some(e),
            Self::Failed(e) => Some(e),
            Self::Io(e) | Self::CallerCancelled(Some(e)) => Some(io_cause(e)),
            _ => None,
        }
    }
}

impl From<PipeError> for io::Error {
    fn from(e: PipeError) -> Self {
        let kind = match &e {
            PipeError::CallerCancelled(None) => io::ErrorKind::Interrupted,
            PipeError::Failed(PipeFailure::CallerDeadline | PipeFailure::JoinTimedOut) => {
                io::ErrorKind::TimedOut
            }
            PipeError::IdExhausted => io::ErrorKind::QuotaExceeded,
            PipeError::MemoryBudget => io::ErrorKind::OutOfMemory,
            PipeError::NotNegotiated => io::ErrorKind::Unsupported,
            PipeError::NotEstablished => io::ErrorKind::NotConnected,
            PipeError::Deferred | PipeError::JoinPending(_) | PipeError::NoDirectionCoverage => {
                io::ErrorKind::WouldBlock
            }
            PipeError::JoinSecretSet => io::ErrorKind::AlreadyExists,
            PipeError::UnknownPipe => io::ErrorKind::NotFound,
            PipeError::WrongDirection | PipeError::NotHeld => io::ErrorKind::InvalidInput,
            PipeError::InvalidArgument | PipeError::InvalidOptions(_) | PipeError::CarrierLoop => {
                io::ErrorKind::InvalidInput
            }
            PipeError::Failed(PipeFailure::JoinRefused) => io::ErrorKind::ConnectionRefused,
            PipeError::Failed(_) => io::ErrorKind::ConnectionReset,
            PipeError::SessionLost(s) => s.kind(),
            PipeError::Io(e) | PipeError::CallerCancelled(Some(e)) => e.kind(),
        };
        io::Error::new(kind, e)
    }
}

/// Why a packet operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PacketError {
    /// Protected entries prevent logical admission.
    QueueOverflow,
    /// The physical commitment would exceed the live budget.
    ResourceExhausted,
    /// The stream or session is closed.
    Closed,
    /// The payload is larger than `max`: the stream's packet bound, or for
    /// [`super::SendPolicy::DatagramOnly`] the stream's largest datagram now.
    TooLarge {
        /// The largest payload.
        max: usize,
    },
    /// The Context ID is not below 2^62.
    InvalidContext,
    /// [`super::SendPolicy::DatagramOnly`] without datagrams on the session.
    NotNegotiated,
    /// The peer's bytes were malformed (a capsule above the bound, or the
    /// stream ended inside one): the stream was reset and stopped with
    /// `ZMUX_PACKET_ERROR`.
    Malformed,
    /// The stream failed.
    Stream(StreamError),
    /// The stream's datagram could not be sent.
    Datagram(DatagramError),
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QueueOverflow => f.write_str("datagram queue full"),
            Self::ResourceExhausted => f.write_str("insufficient packet memory"),
            Self::Closed => f.write_str("packet stream closed"),
            Self::TooLarge { max } => write!(f, "packet larger than {max} bytes"),
            Self::InvalidContext => f.write_str("context ID out of range"),
            Self::NotNegotiated => f.write_str("datagrams not in use on the session"),
            Self::Malformed => f.write_str("malformed packet stream"),
            Self::Stream(e) => write!(f, "stream: {e}"),
            Self::Datagram(e) => write!(f, "datagram: {e}"),
        }
    }
}

impl std::error::Error for PacketError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Stream(e) => Some(e),
            Self::Datagram(e) => Some(e),
            _ => None,
        }
    }
}

impl From<StreamError> for PacketError {
    fn from(e: StreamError) -> Self {
        Self::Stream(e)
    }
}

impl From<PacketError> for io::Error {
    fn from(e: PacketError) -> Self {
        match e {
            PacketError::Stream(s) => s.into(),
            PacketError::Datagram(d) => d.into(),
            PacketError::ResourceExhausted => Self::new(io::ErrorKind::OutOfMemory, e),
            PacketError::Closed => Self::new(io::ErrorKind::NotConnected, e),
            PacketError::QueueOverflow => Self::new(io::ErrorKind::WouldBlock, e),
            PacketError::Malformed => Self::new(io::ErrorKind::InvalidData, e),
            PacketError::NotNegotiated => Self::new(io::ErrorKind::Unsupported, e),
            _ => Self::new(io::ErrorKind::InvalidInput, e),
        }
    }
}

impl From<DatagramError> for PacketError {
    fn from(e: DatagramError) -> Self {
        match e {
            DatagramError::ResourceExhausted => Self::ResourceExhausted,
            DatagramError::Dropped(super::DatagramDrop::QueueOverflow) => Self::QueueOverflow,
            DatagramError::ClosedStream | DatagramError::SessionLost(_) => Self::Closed,
            DatagramError::TooLarge { max } => Self::TooLarge { max },
            DatagramError::NotNegotiated => Self::NotNegotiated,
            other => Self::Datagram(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Error;

    /// A Reason Phrase's diagnostic line is split off when it parses;
    /// unknown keys are ignored, and a last line that does not parse leaves
    /// the phrase plain text.
    #[test]
    fn reason_phrase_details() {
        let split = |s: &'static str| split_reason(Bytes::from_static(s.as_bytes()));
        let (reason, details) =
            split("data beyond the limit\nstream=4 offset=0x800 x_y=7 limit=2048");
        assert_eq!(&reason[..], b"data beyond the limit");
        assert_eq!(
            details,
            [
                (DetailKey::Stream, 4),
                (DetailKey::Offset, 2048),
                (DetailKey::Limit, 2048)
            ]
        );
        for plain in [
            "no line",
            "text\nstream=0 offset=2048 x=",
            "text\nStream=1",
            "text\nstream=0x",
            "text\nstream=1  pos=2",
            "text\n",
        ] {
            let (reason, details) = split(plain);
            assert_eq!(&reason[..], plain.as_bytes());
            assert!(details.is_empty(), "{plain:?}");
        }
        // The sender's side: the reason, a line feed and the pairs.
        let e = Error::protocol_violation(0x08, "out of order")
            .detail(DetailKey::Stream, 4)
            .detail(DetailKey::Offset, 7);
        assert_eq!(e.reason_phrase(), "out of order\nstream=4 offset=7");
        let (reason, details) = split_reason(Bytes::from(e.reason_phrase()));
        assert_eq!(&reason[..], b"out of order");
        assert_eq!(details, e.details().collect::<Vec<_>>());
    }
}
