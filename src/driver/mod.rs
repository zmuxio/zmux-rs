//! Drivers: the sans-IO core behind one mutex, with the pipe I/O outside
//! it.
//!
//! | | tokio driver | std driver |
//! |---|---|---|
//! | execution | one task per session owns the pipes | a reader and a writer thread per pipe, a timer thread per session |
//! | waiting | the shared futures, awaited | the shared futures, run on the calling thread, which parks between polls |
//!
//! The application's handles are one generic layer for both drivers
//! (`handle`): each operation locks the core for one command, wakes whoever
//! the command's events concern, and wakes the driver when the command
//! produced output; an operation that must wait is a future that registers
//! its waker under the lock.
//!
//! The rules both drivers keep, by construction where possible:
//!
//! - one lock per session guards the core ([`wake::Locked`]); the pipes'
//!   read and write sides are only ever tried, never waited for, under it
//!   or by the session task ([`through`]), so there is no lock cycle and
//!   the session task is never stalled by an application's fast path;
//! - nothing performs I/O, waits or calls into the application under the
//!   core lock;
//! - wake-ups (tasks and threads alike) are decided under the lock and
//!   delivered after it was released ([`wake`]);
//! - every wait resolves: a wait that is cancelled or times out leaves its
//!   list, and closing the session wakes every wait ([`wait`]);
//! - queues are bounded or drained by the session task, and a peer can
//!   never make a driver panic.
//!
//! The synchronization units are model-checked with loom (`loom.rs`), the
//! std driver's thread protocol with shuttle (`shuttle.rs`).

// Without a driver only the shared types are used (and the units the
// drivers' interface makes public are unreachable).
#![cfg_attr(
    any(not(any(feature = "tokio", feature = "blocking")), loom),
    allow(dead_code, unused_imports, unreachable_pub)
)]

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
mod accept;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
mod account;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod accounting;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod activation;
#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) mod admission;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
mod attachment;
#[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
pub(crate) use attachment::attachment_footprint;
#[cfg(all(feature = "blocking", not(loom)))]
pub(crate) mod blocking;
#[cfg(all(feature = "blocking", not(loom)))]
pub(crate) mod blocking_listen;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod cache;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod capacity_change;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod carrier_stats;
#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) mod channel;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod choice;
#[cfg(all(feature = "test-hooks", feature = "tokio", not(loom)))]
pub(crate) mod conformance;
#[cfg(all(feature = "blocking", not(loom)))]
mod context;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod controller;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
mod deadline;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
mod engine;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod events;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod handle;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
mod hooks;
#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) mod lanes;
#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) mod listen;
#[cfg(all(test, loom))]
mod loom;
#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) mod packet;
#[cfg(all(feature = "tokio", not(loom)))]
mod precise;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod present;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod resources;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod retry;
#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) mod sealed;
#[cfg(all(feature = "blocking", not(loom)))]
mod session_timer;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod setup;
#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) mod setup_read;
#[cfg(all(test, shuttle, feature = "blocking", not(loom)))]
mod shuttle;
#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) mod splice;
#[cfg(all(feature = "tokio", not(loom)))]
mod stream_pipe;
mod sync;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
mod tcp;
#[cfg(any(feature = "tokio", all(test, loom)))]
mod through;
#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) mod tokio;
#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) mod transform;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
mod unsent;
mod wait;
mod wake;

/// The initial `TCP_NOTSENT_LOWAT` of a TCP carrier on a single pipe, the
/// floor of the dynamic value, which
/// [`tcp::Probe`] keeps up to date.
#[cfg(any(feature = "tokio", feature = "blocking"))]
pub(crate) const NOTSENT_LOWAT_SINGLE: u64 = 128 * 1024;

/// The initial `TCP_NOTSENT_LOWAT` of a TCP carrier added to a multipath
/// session, the per-pipe floor: unsent bytes in
/// a carrier can no longer move to another pipe.
#[cfg(any(feature = "tokio", feature = "blocking"))]
pub(crate) const NOTSENT_LOWAT_MULTIPATH: u64 = 32 * 1024;

use std::fmt;

use crate::proto::frame::Dir;
use crate::proto::params::Role;
pub(crate) use crate::proto::session::{GoAway, SessionEvent as Event};

/// The read buffer of a pipe: at least `max_record_size + 4` (65539).
/// A byte-stream buffer fits a complete record even with its length prefix.
pub(crate) const READ_BUFFER: usize = crate::proto::receive::MAX_CLASS;

/// A whole message plus one byte, so a carrier can expose an oversized record.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
const MESSAGE_READ: usize = {
    assert!(crate::proto::params::ZMUX_MAX_RECORD_SIZE == u16::MAX as u64);
    u16::MAX as usize + 1
};

/// A pipe idle this long frees its buffers.
#[cfg(any(feature = "tokio", feature = "blocking"))]
pub(crate) const IDLE_RELEASE: std::time::Duration = std::time::Duration::from_secs(1);

/// Read buffers of idle pipes, shared by every session of the process: an idle
/// pipe gives its buffer back and
/// the next read after idleness takes one, so quiet sessions neither hold
/// a read buffer nor allocate and zero a read buffer for each record. At most
/// 8 MiB of receive storage is kept across byte and message buffers.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) mod read_pool {
    use bytes::BytesMut;

    use crate::proto::receive;
    use crate::proto::session::Backing;

    /// An empty read buffer of [`super::READ_BUFFER`] bytes' capacity, and
    /// its identity.
    pub(crate) fn take() -> (BytesMut, Backing) {
        let buf = receive::take_streaming(super::READ_BUFFER);
        let backing = Backing::new(buf.capacity());
        (buf, backing)
    }

    /// A read buffer of [`super::READ_BUFFER`] initialized bytes, for
    /// readers that need initialized memory (`std::io::Read`).
    #[cfg(feature = "blocking")]
    pub(crate) fn take_initialized() -> BytesMut {
        let (mut buf, _) = take();
        buf.resize(super::READ_BUFFER, 0);
        buf
    }

    /// Gives a buffer back, ready to reuse once received data releases it.
    pub(crate) fn give(buf: BytesMut, capacity: usize) {
        receive::give_streaming(buf, capacity);
    }

    /// A fresh identity for `buf`, a buffer that was reclaimed or grown
    /// in place.
    #[cfg(feature = "tokio")]
    pub(crate) fn renew(buf: &BytesMut) -> Backing {
        Backing::new(buf.capacity())
    }
}

/// The stack buffer an idle pipe reads into before it allocates its read
/// buffer again.
#[cfg(any(feature = "tokio", feature = "blocking"))]
pub(crate) const IDLE_READ: usize = crate::proto::receive::MIN_CLASS;

/// Maximum cleanup time for a carrier after a completed setup decision.
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub(crate) const DRAIN_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
fn sealed_failure(f: crate::proto::seal::SealedFailure) -> std::io::Error {
    use crate::proto::seal::SealedFailure;
    match f {
        SealedFailure::Invalid => std::io::ErrorKind::InvalidData.into(),
        SealedFailure::Cut => std::io::ErrorKind::UnexpectedEof.into(),
    }
}

/// The end of listener setup, or no deadline when it exceeds the clock range.
#[cfg(all(feature = "tokio", not(loom)))]
#[doc(hidden)]
#[must_use]
pub fn handshake_deadline(
    start: std::time::Instant,
    limit: std::time::Duration,
) -> Option<std::time::Instant> {
    start.checked_add(limit)
}

/// Waits for a representable setup deadline.
#[cfg(all(feature = "tokio", not(loom)))]
#[doc(hidden)]
pub async fn wait_deadline(end: Option<::tokio::time::Instant>) {
    match end {
        Some(end) => ::tokio::time::sleep_until(end).await,
        None => std::future::pending().await,
    }
}

/// The room of one read of a handshake (a join's, a transform's) on either
/// driver: a whole unit of a message carrier fits, and on a byte stream a
/// length-prefixed unit with room to spare.
pub(crate) const HANDSHAKE_READ: usize = crate::proto::seal::MAX_UNIT + 64;

/// I/O slices per vectored write.
pub(crate) const MAX_SLICES: usize = 64;

/// A write call limit (the core's `write_call_limit`) reused by the calls
/// of a batch that follow within the session's latency budget, so that a
/// batch written in many short calls does not take the core lock for each:
/// a change of the latency-sensitive state the limit follows is seen one
/// budget later at most, as the bound itself allows.
#[cfg(any(feature = "tokio", feature = "blocking"))]
#[derive(Debug, Default)]
pub(crate) struct CallLimit {
    /// The bound below the bytes left when it was computed, if any.
    bound: Option<usize>,
    /// Computed with input pending.
    input: bool,
    /// Until when it holds; `None`: nothing cached.
    until: Option<std::time::Instant>,
}

#[cfg(any(feature = "tokio", feature = "blocking"))]
impl CallLimit {
    /// The limit for a call with `left` bytes left, while the cached one
    /// holds: not expired, and not computed without input when there is
    /// input now.
    pub(crate) fn get(&self, left: usize, input: bool, now: std::time::Instant) -> Option<usize> {
        let until = self.until?;
        (now < until && (self.input || !input)).then(|| self.bound.map_or(left, |b| b.min(left)))
    }

    /// Caches `limit`, computed under the core lock for `left` bytes at
    /// `now`, for `budget`; returns it.
    pub(crate) fn set(
        &mut self,
        left: usize,
        limit: usize,
        input: bool,
        now: std::time::Instant,
        budget: std::time::Duration,
    ) -> usize {
        self.bound = (limit < left).then_some(limit);
        self.input = input;
        self.until = now.checked_add(budget);
        limit
    }
}

/// A stream identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamId(pub(crate) u64);

impl StreamId {
    /// The identifier as an integer.
    #[must_use]
    pub fn into_inner(self) -> u64 {
        self.0
    }

    /// The stream index within its type and initiator.
    #[must_use]
    pub fn index(self) -> u64 {
        self.0 >> 2
    }

    /// The stream type.
    #[must_use]
    pub fn dir(self) -> Dir {
        if self.0 & 2 == 0 { Dir::Bidi } else { Dir::Uni }
    }

    /// Which role opened the stream.
    #[must_use]
    pub fn initiator(self) -> Role {
        if self.0 & 1 == 0 {
            Role::Client
        } else {
            Role::Server
        }
    }
}

impl From<StreamId> for u64 {
    fn from(id: StreamId) -> u64 {
        id.0
    }
}

impl fmt::Debug for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StreamId({})", self.0)
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

pub use crate::proto::session::PipeDirection;

/// What a dial is for: the halves the carrier provides. The argument of a
#[cfg_attr(feature = "tokio", doc = " [`Dial`](crate::Dial) function.")]
#[cfg_attr(not(feature = "tokio"), doc = " `Dial` function.")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DialRequest {
    /// The halves the carrier provides.
    pub direction: PipeDirection,
    /// Set when the dial was called through the session's redial hook.
    pub redial: Option<crate::RedialAttempt>,
}

impl DialRequest {
    /// A request for a carrier with both halves (a rejoin, a pool's dial).
    #[must_use]
    pub fn bidi() -> Self {
        Self::new(PipeDirection::Bidi)
    }

    /// A request for a carrier of `direction`.
    #[must_use]
    pub fn new(direction: PipeDirection) -> Self {
        Self {
            direction,
            redial: None,
        }
    }
}

/// A session with role auto: its role depends on the peer, so it cannot
/// send early data; without a listener it may become the accepting side,
/// which cannot resume.
pub(crate) fn check_peer(config: &crate::Config) -> Result<(), crate::ConnectError> {
    if config.resume_timeout.is_some() {
        return Err(crate::ConnectError::InvalidConfig(
            crate::InvalidConfig::new(
                "resume_timeout",
                "a symmetric session without a listener: the accepting side of a resume needs a Listener",
            ),
        ));
    }
    Ok(())
}

/// The marker of an empty message (see [`empty_message`]).
#[derive(Debug)]
struct EmptyMessage;

impl fmt::Display for EmptyMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an empty message")
    }
}

impl std::error::Error for EmptyMessage {}

#[cfg_attr(
    feature = "tokio",
    doc = " For message-framed carriers ([`PipeIo::records`](crate::PipeIo::records)):"
)]
#[cfg_attr(
    not(feature = "tokio"),
    doc = " For message-framed carriers (`PipeIo::records`):"
)]
/// the read result that reports an empty message. A read that returns nothing
/// is the end of the carrier, so a carrier's reader returns this error for a
/// message without bytes instead; the session takes it as an empty record, a
/// no-op that is not chargeable.
#[must_use]
pub fn empty_message() -> std::io::Error {
    std::io::Error::other(EmptyMessage)
}

/// Whether a read error is [`empty_message`].
#[allow(
    clippy::redundant_closure_for_method_calls,
    reason = "the path form is `<dyn Error + Send + Sync>::is`, harder to read"
)]
pub(crate) fn is_empty_message(e: &std::io::Error) -> bool {
    e.get_ref().is_some_and(|i| i.is::<EmptyMessage>())
}

/// The marker of a message too large for the read (see [`message_too_large`]).
#[cfg(all(feature = "tokio", not(loom)))]
#[derive(Debug)]
struct MessageTooLarge;

#[cfg(all(feature = "tokio", not(loom)))]
impl fmt::Display for MessageTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a message larger than the read buffer")
    }
}

#[cfg(all(feature = "tokio", not(loom)))]
impl std::error::Error for MessageTooLarge {}

/// For message-framed carriers ([`PipeIo::records`](crate::PipeIo::records)):
/// the read result that reports a message longer than the read's buffer,
/// which the reader has consumed and dropped. A carrier's reader never
/// splits a message: it returns this error instead, so that an admission
/// tells an over-long first message from a failed carrier and a stall goes
/// on discarding.
#[cfg(all(feature = "tokio", not(loom)))]
#[must_use]
pub fn message_too_large() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, MessageTooLarge)
}

/// Whether a read error is [`message_too_large`].
#[cfg(all(feature = "tokio", not(loom)))]
#[allow(
    clippy::redundant_closure_for_method_calls,
    reason = "the path form is `<dyn Error + Send + Sync>::is`, harder to read"
)]
pub(crate) fn is_message_too_large(e: &std::io::Error) -> bool {
    e.get_ref().is_some_and(|i| i.is::<MessageTooLarge>())
}

/// How long accepting pauses after an error that says nothing of the next connection.
pub(crate) const ACCEPT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(100);

/// Whether accepting pauses after `e`: not for an error of one connection. No error ends
/// the accepting, only closing the listener does.
pub(crate) fn accept_backs_off(e: &std::io::Error) -> bool {
    use std::io::ErrorKind as K;
    !matches!(
        e.kind(),
        K::ConnectionAborted | K::ConnectionReset | K::Interrupted | K::WouldBlock
    )
}

/// Refuses a configuration that offers multipath to a session without a
/// listener.
pub(crate) fn check_accept(config: &crate::Config) -> Result<(), crate::ConnectError> {
    if config.offers_multipath() {
        return Err(crate::ConnectError::InvalidConfig(
            crate::InvalidConfig::new(
                "session_policy.limits",
                "a session accepted without a listener cannot accept joins: multipath needs a Listener",
            ),
        ));
    }
    Ok(())
}
