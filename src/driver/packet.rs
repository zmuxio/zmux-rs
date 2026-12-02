//! Packet streams (EXTENSIONS.md Section 12): packets over a bidirectional
//! stream, each sent as a datagram associated with the stream or as an
//! RFC 9297 DATAGRAM capsule in the stream's bytes. A helper over the
//! stream and datagram operations: the session keeps no state for it.

use std::fmt;
use std::future::poll_fn;
use std::pin::pin;
use std::task::{Context, Poll};

use bytes::Bytes;

use crate::helpers::capsule::{Decoded, Decoder};
pub use crate::proto::session::SendPolicy;
use crate::proto::session::{CapsuleOutcome, PacketSendError, PacketSent, Preamble};
use crate::proto::{ApplicationErrorCode, VarInt, varint};
use crate::{DatagramError, OpenError, RecvStream, SendStream, Session, StreamError};

/// The default bound of a packet's payload: 65535 bytes.
pub const DEFAULT_MAX_PACKET: usize = 65535;

/// How a [`PacketStream`] runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PacketOptions {
    /// How packets are sent (default [`SendPolicy::PreferDatagram`]).
    pub policy: SendPolicy,
    /// The largest payload sent or accepted, Context ID excluded (default
    /// [`DEFAULT_MAX_PACKET`]). A received DATAGRAM capsule with a larger
    /// payload, or a capsule of any type whose Length exceeds it by more
    /// than 8 (the largest Context ID), ends the stream with
    /// `ZMUX_PACKET_ERROR`.
    pub max_packet: usize,
}

impl Default for PacketOptions {
    fn default() -> Self {
        Self {
            policy: SendPolicy::PreferDatagram,
            max_packet: DEFAULT_MAX_PACKET,
        }
    }
}

impl PacketOptions {
    /// The defaults with `policy`.
    #[must_use]
    pub fn with_policy(policy: SendPolicy) -> Self {
        Self {
            policy,
            ..Self::default()
        }
    }
}

/// A packet received: its Context ID and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Packet {
    /// The Context ID (0 unless the sender chose another).
    pub context: u64,
    /// The payload.
    pub payload: Bytes,
}

/// How a packet left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Sent {
    /// As a datagram associated with the stream.
    Datagram,
    /// As a DATAGRAM capsule committed whole to the stream's send buffer.
    Capsule,
    /// As a DATAGRAM capsule in the stream's capsule queue
    /// ([`PacketSender::try_send`]). It may still be dropped, oldest first
    /// to make room, at its deadline or when the stream's sending ends;
    /// such a drop is counted ([`PacketStats`]) and not reported.
    CapsuleQueued,
}

/// Why a packet operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PacketError {
    /// The payload is larger than `max`: the stream's packet bound, or for
    /// [`SendPolicy::DatagramOnly`] the stream's largest datagram now.
    TooLarge {
        /// The largest payload.
        max: usize,
    },
    /// The Context ID is not below 2^62.
    InvalidContext,
    /// [`SendPolicy::DatagramOnly`] without datagrams on the session.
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

impl From<PacketError> for std::io::Error {
    fn from(e: PacketError) -> Self {
        match e {
            PacketError::Stream(s) => s.into(),
            PacketError::Datagram(d) => d.into(),
            PacketError::Malformed => Self::new(std::io::ErrorKind::InvalidData, e),
            PacketError::NotNegotiated => Self::new(std::io::ErrorKind::Unsupported, e),
            _ => Self::new(std::io::ErrorKind::InvalidInput, e),
        }
    }
}

/// The counters of a packet stream or of one of its halves. The sending
/// counters are the session's, per stream; the receiving ones the
/// receiving half's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PacketStats {
    /// Packets admitted as datagrams.
    pub sent_datagrams: u64,
    /// Packets committed as capsules to the stream's send buffer, counted
    /// once, when committed.
    pub sent_capsules: u64,
    /// Packets not sent because they were too large, under any policy:
    /// above the largest datagram for [`SendPolicy::DatagramOnly`], or for
    /// [`SendPolicy::PreferDatagram`] within the negotiated structural
    /// limit but above the current path or record limit (a TLS record).
    pub dropped_too_large: u64,
    /// Packets not sent because a datagram limiter refused them.
    pub dropped_limited: u64,
    /// Packets that [`PacketSender::try_send`] queued as capsules
    /// ([`Sent::CapsuleQueued`]).
    pub queued_capsules: u64,
    /// Queued packets of either form evicted, oldest first, to fit the
    /// stream's budget (`DatagramConfig::stream_receive_bytes`). An evicted
    /// datagram also counts in the session's `queue_overflow` drops.
    pub dropped_overflow: u64,
    /// Queued capsules dropped at their deadline.
    pub dropped_deadline: u64,
    /// Queued capsules dropped because the stream's sending ended.
    pub dropped_closed: u64,
    /// Gauge: payload bytes of queued capsules and of committed capsules
    /// not yet sent.
    pub pending_capsule_bytes: u64,
    /// Packets received as datagrams.
    pub received_datagrams: u64,
    /// Packets received as capsules.
    pub received_capsules: u64,
    /// Capsules of unknown types skipped.
    pub skipped_capsules: u64,
}

impl PacketStats {
    fn merge(self, o: Self) -> Self {
        Self {
            sent_datagrams: self.sent_datagrams + o.sent_datagrams,
            sent_capsules: self.sent_capsules + o.sent_capsules,
            dropped_too_large: self.dropped_too_large + o.dropped_too_large,
            dropped_limited: self.dropped_limited + o.dropped_limited,
            queued_capsules: self.queued_capsules + o.queued_capsules,
            dropped_overflow: self.dropped_overflow + o.dropped_overflow,
            dropped_deadline: self.dropped_deadline + o.dropped_deadline,
            dropped_closed: self.dropped_closed + o.dropped_closed,
            pending_capsule_bytes: self.pending_capsule_bytes + o.pending_capsule_bytes,
            received_datagrams: self.received_datagrams + o.received_datagrams,
            received_capsules: self.received_capsules + o.received_capsules,
            skipped_capsules: self.skipped_capsules + o.skipped_capsules,
        }
    }
}

fn packet_error() -> VarInt {
    VarInt::from_u64(ApplicationErrorCode::ZMUX_PACKET_ERROR.0).unwrap_or(VarInt::ZERO)
}

/// A bidirectional stream that carries packets (EXTENSIONS.md Section 12):
/// each packet goes as a datagram associated with the stream or as a
/// DATAGRAM capsule in its bytes, as [`SendPolicy`] says. Packets are
/// never fragmented and not ordered relative to each other; those in
/// capsules arrive in order and reliably.
///
/// Both endpoints wrap the stream, the opener and the acceptor alike, once
/// their application agreed that it is a packet stream (for example by its
/// preamble). It has no byte access; [`split`](Self::split) gives a
/// sending and a receiving half for two tasks.
///
/// ```no_run
/// # async fn f(session: zmux::Session) -> Result<(), Box<dyn std::error::Error>> {
/// use zmux::helpers::{PacketOptions, PacketStream};
///
/// let (send, recv) = session.open_bi().await?;
/// let mut packets = PacketStream::new(send, recv);
/// packets.send(bytes::Bytes::from_static(b"ping")).await?;
/// if let Some(p) = packets.recv().await? {
///     println!("{} bytes", p.payload.len());
/// }
/// packets.close().await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct PacketStream {
    tx: PacketSender,
    rx: PacketReceiver,
}

impl PacketStream {
    /// Wraps a bidirectional stream with the default options.
    #[must_use]
    pub fn new(send: SendStream, recv: RecvStream) -> Self {
        Self::with_options(send, recv, PacketOptions::default())
    }

    /// Wraps a bidirectional stream.
    #[must_use]
    pub fn with_options(send: SendStream, recv: RecvStream, opts: PacketOptions) -> Self {
        Self {
            tx: PacketSender {
                send,
                policy: opts.policy,
                max: opts.max_packet,
            },
            rx: PacketReceiver {
                recv,
                decoder: Decoder::new(opts.max_packet),
                buf: Bytes::new(),
                datagram_first: true,
                datagrams_done: false,
                state: RecvState::Open,
                stats: PacketStats::default(),
            },
        }
    }

    /// Sends a packet with Context ID 0. See [`PacketSender::send`].
    ///
    /// # Errors
    ///
    /// As [`PacketSender::send_with_context`].
    pub async fn send(&mut self, payload: Bytes) -> Result<Sent, PacketError> {
        self.tx.send(payload).await
    }

    /// Sends a packet with Context ID `context`. See
    /// [`PacketSender::send_with_context`].
    ///
    /// # Errors
    ///
    /// As [`PacketSender::send_with_context`].
    pub async fn send_with_context(
        &mut self,
        context: u64,
        payload: Bytes,
    ) -> Result<Sent, PacketError> {
        self.tx.send_with_context(context, payload).await
    }

    /// Sends a packet using the same local options as a stream datagram.
    ///
    /// # Errors
    /// Returns the same errors as [`PacketSender::send_with_context`].
    pub async fn send_packet_with(
        &mut self,
        context: u64,
        payload: Bytes,
        options: crate::DatagramSendOptions,
    ) -> Result<Sent, PacketError> {
        self.tx.send_packet_with(context, payload, options).await
    }

    /// The next packet. See [`PacketReceiver::recv`].
    ///
    /// # Errors
    ///
    /// As [`PacketReceiver::recv`].
    pub async fn recv(&mut self) -> Result<Option<Packet>, PacketError> {
        self.rx.recv().await
    }

    /// Ends the sending direction. See [`PacketSender::close`].
    ///
    /// # Errors
    ///
    /// As [`PacketSender::close`].
    pub async fn close(&mut self) -> Result<(), PacketError> {
        self.tx.close().await
    }

    /// Sends a packet with Context ID `context` without waiting. See
    /// [`PacketSender::try_send`].
    ///
    /// # Errors
    ///
    /// As [`PacketSender::try_send`].
    pub fn try_send(&mut self, context: u64, payload: Bytes) -> Result<Sent, PacketError> {
        self.tx.try_send(context, payload)
    }

    /// [`PacketSender::try_send_with`].
    ///
    /// # Errors
    ///
    /// As [`PacketSender::try_send`].
    pub fn try_send_with(
        &mut self,
        context: u64,
        payload: Bytes,
        options: crate::DatagramSendOptions,
    ) -> Result<Sent, PacketError> {
        self.tx.try_send_with(context, payload, options)
    }

    /// Resets the sending direction. See [`PacketSender::reset`].
    ///
    /// # Errors
    ///
    /// As [`PacketSender::reset`].
    pub fn reset(&mut self, code: VarInt) -> Result<(), PacketError> {
        self.tx.reset(code)
    }

    /// Both directions' counters.
    pub fn stats(&self) -> PacketStats {
        self.tx.stats().merge(self.rx.stats)
    }

    /// The sending and the receiving half.
    pub fn split(self) -> (PacketSender, PacketReceiver) {
        (self.tx, self.rx)
    }
}

/// The sending half of a [`PacketStream`].
///
/// Capsules go through the stream's capsule queue in the session, in
/// order, whole: a blocking [`send`](Self::send) and a
/// [`try_send`](Self::try_send) share it, and with the stream's queued
/// datagrams its budget (`DatagramConfig::stream_receive_bytes`, per
/// stream and direction). A capsule enters the stream's send buffer when
/// the buffer holds nothing of the stream unsent, or when what is unsent
/// and the capsule together fit one largest capsule; the rest waits in the
/// queue, where try entries are evicted oldest first.
#[derive(Debug)]
pub struct PacketSender {
    send: SendStream,
    policy: SendPolicy,
    max: usize,
}

/// Withdraws a blocking write's queued capsule when its call is cancelled.
struct Withdraw<'a> {
    send: &'a SendStream,
    id: Option<u64>,
}

impl Drop for Withdraw<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.send.withdraw_capsule(id, false);
        }
    }
}

fn packet_error_of(e: PacketSendError) -> PacketError {
    match e {
        PacketSendError::Datagram(e) => PacketError::Datagram(e),
        PacketSendError::Stream(e) => PacketError::Stream(e),
    }
}

impl PacketSender {
    /// Sends a packet with Context ID 0.
    ///
    /// # Errors
    ///
    /// As [`send_with_context`](Self::send_with_context).
    pub async fn send(&mut self, payload: Bytes) -> Result<Sent, PacketError> {
        self.send_with_context(0, payload).await
    }

    /// Sends a packet with Context ID `context`, as the policy says. A
    /// datagram never waits; a capsule waits in the stream's capsule queue
    /// until it is committed whole to the stream's send buffer, ahead of
    /// try writes queued after it. Cancel-safe: a send cancelled before
    /// its commit is withdrawn and never sent, and the stream is not reset.
    ///
    /// # Errors
    ///
    /// [`PacketError::TooLarge`] above the packet bound (or, for
    /// [`SendPolicy::DatagramOnly`], above the largest datagram; for
    /// [`SendPolicy::PreferDatagram`], above the current path or record
    /// limit while within the negotiated structural limit);
    /// [`PacketError::InvalidContext`]; [`PacketError::NotNegotiated`];
    /// the stream's or the datagram's error, including the deadline's drop
    /// of a capsule not committed by then.
    pub async fn send_with_context(
        &mut self,
        context: u64,
        payload: Bytes,
    ) -> Result<Sent, PacketError> {
        self.send_packet_with(context, payload, crate::DatagramSendOptions::default())
            .await
    }

    /// Sends a packet using the same local options as a stream datagram.
    ///
    /// # Errors
    /// Returns the same errors as [`PacketSender::send_with_context`].
    pub async fn send_packet_with(
        &mut self,
        context: u64,
        payload: Bytes,
        options: crate::DatagramSendOptions,
    ) -> Result<Sent, PacketError> {
        let (id, deadline) = match self.admit(context, payload, options, true)? {
            PacketSent::Waiting { id, deadline } => (id, deadline),
            sent => return Ok(form(sent)),
        };
        let send = &self.send;
        let mut guard = Withdraw { send, id: Some(id) };
        let clock = deadline.map(|_| send.packet_clock());
        let mut expiry = pin!(async {
            if let Some(clock) = &clock {
                clock.sleep_until(deadline).await;
            }
        });
        let mut wait = send.wait_slot();
        let outcome = poll_fn(|cx: &mut Context<'_>| {
            if let Poll::Ready(outcome) = send.poll_capsule(cx.waker(), &mut wait.ticket, id) {
                return Poll::Ready(outcome);
            }
            if clock.is_some() && expiry.as_mut().poll(cx).is_ready() {
                if send.withdraw_capsule(id, true) {
                    return Poll::Ready(CapsuleOutcome::Removed(PacketSendError::Datagram(
                        DatagramError::Dropped(crate::DatagramDrop::Deadline),
                    )));
                }
                // It left the queue meanwhile: its outcome is there.
                return send.poll_capsule(cx.waker(), &mut wait.ticket, id);
            }
            Poll::Pending
        })
        .await;
        guard.id = None;
        match outcome {
            CapsuleOutcome::Committed => Ok(Sent::Capsule),
            CapsuleOutcome::Removed(e) => Err(packet_error_of(e)),
        }
    }

    /// Sends a packet with Context ID `context` as the policy says, without
    /// waiting: as a datagram, as a capsule committed to the stream's send
    /// buffer, or as a capsule queued behind earlier ones
    /// ([`Sent::CapsuleQueued`]). The oldest queued packets of the stream
    /// make room for it; one larger than the whole budget is taken alone.
    ///
    /// # Errors
    ///
    /// As [`send_with_context`](Self::send_with_context), at once: a later
    /// drop of a queued capsule is counted, not reported.
    pub fn try_send(&mut self, context: u64, payload: Bytes) -> Result<Sent, PacketError> {
        self.try_send_with(context, payload, crate::DatagramSendOptions::default())
    }

    /// [`try_send`](Self::try_send) with the same local options as a stream
    /// datagram.
    ///
    /// # Errors
    ///
    /// As [`try_send`](Self::try_send).
    pub fn try_send_with(
        &mut self,
        context: u64,
        payload: Bytes,
        options: crate::DatagramSendOptions,
    ) -> Result<Sent, PacketError> {
        self.admit(context, payload, options, false).map(form)
    }

    fn admit(
        &self,
        context: u64,
        payload: Bytes,
        options: crate::DatagramSendOptions,
        blocking: bool,
    ) -> Result<PacketSent, PacketError> {
        if context > varint::MAX {
            return Err(PacketError::InvalidContext);
        }
        if payload.len() > self.max {
            return Err(PacketError::TooLarge { max: self.max });
        }
        match self
            .send
            .send_packet(context, payload, options, self.policy, (self.max, blocking))
        {
            Ok(sent) => Ok(sent),
            Err(DatagramError::TooLarge { max }) => Err(PacketError::TooLarge { max }),
            Err(DatagramError::NotNegotiated) => Err(PacketError::NotNegotiated),
            Err(error) => Err(PacketError::Datagram(error)),
        }
    }

    /// Ends the sending direction cleanly: the peer's
    /// [`PacketReceiver::recv`] then returns `None` after the capsules
    /// already committed. Capsules still queued are dropped and counted in
    /// `dropped_closed`.
    ///
    /// # Errors
    ///
    /// The stream's error while finishing (a stream already finished or
    /// reset locally is not an error).
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "the closing call keeps its awaitable signature"
    )]
    pub async fn close(&mut self) -> Result<(), PacketError> {
        self.send.close_capsules();
        match self.send.finish() {
            Ok(()) | Err(StreamError::ClosedLocally) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Resets the sending direction with `code`, discarding what is
    /// buffered; queued capsules are dropped and counted in
    /// `dropped_closed`.
    ///
    /// # Errors
    ///
    /// The stream's error (a stream already reset is not an error).
    pub fn reset(&mut self, code: VarInt) -> Result<(), PacketError> {
        match self.send.reset(code) {
            Ok(()) | Err(StreamError::ClosedLocally) => {}
            Err(e) => return Err(e.into()),
        }
        self.send.close_capsules();
        Ok(())
    }

    /// The counters of the sending direction, kept by the session.
    #[must_use]
    pub fn stats(&self) -> PacketStats {
        let c = self.send.packet_send_counts();
        PacketStats {
            sent_datagrams: c.sent_datagrams,
            sent_capsules: c.sent_capsules,
            dropped_too_large: c.dropped_too_large,
            dropped_limited: c.dropped_limited,
            queued_capsules: c.queued_capsules,
            dropped_overflow: c.dropped_overflow,
            dropped_deadline: c.dropped_deadline,
            dropped_closed: c.dropped_closed,
            pending_capsule_bytes: c.pending_capsule_bytes,
            ..PacketStats::default()
        }
    }
}

fn form(sent: PacketSent) -> Sent {
    match sent {
        PacketSent::Datagram => Sent::Datagram,
        PacketSent::Capsule => Sent::Capsule,
        PacketSent::CapsuleQueued | PacketSent::Waiting { .. } => Sent::CapsuleQueued,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecvState {
    Open,
    /// The stream's bytes ended at a capsule boundary: the datagrams
    /// already queued for the stream are delivered before the end.
    Draining,
    Ended,
    Malformed,
}

/// The receiving half of a [`PacketStream`].
#[derive(Debug)]
pub struct PacketReceiver {
    recv: RecvStream,
    decoder: Decoder,
    /// Stream bytes read and not decoded yet.
    buf: Bytes,
    /// Which way is looked at first, alternating so that neither starves
    /// the other.
    datagram_first: bool,
    /// The stream can carry no more datagrams.
    datagrams_done: bool,
    state: RecvState,
    stats: PacketStats,
}

impl PacketReceiver {
    /// The next packet, whichever way it came; `None` once the peer closed
    /// its direction at a capsule boundary and the datagrams already
    /// queued for the stream were delivered. Datagrams arriving after that
    /// are dropped (EXTENSIONS.md Section 6.4). A payload is a slice of the
    /// received bytes where it arrived whole, without copying. Cancel-safe.
    ///
    /// # Errors
    ///
    /// [`PacketError::Malformed`] when the peer's bytes were malformed:
    /// the stream is then reset and stopped with `ZMUX_PACKET_ERROR`, and
    /// later calls fail the same way. The stream's error, for example its
    /// reset by the peer.
    pub async fn recv(&mut self) -> Result<Option<Packet>, PacketError> {
        match self.state {
            RecvState::Open | RecvState::Draining => {}
            RecvState::Ended => return Ok(None),
            RecvState::Malformed => return Err(PacketError::Malformed),
        }
        let Self {
            recv,
            decoder,
            buf,
            datagram_first,
            datagrams_done,
            state,
            stats,
        } = self;
        let recv: &RecvStream = recv;
        let mut wait = recv.wait_slot();
        let mut datagram = pin!(recv.read_datagram());
        poll_fn(|cx| {
            if *state == RecvState::Draining {
                return Poll::Ready(Ok(drain(
                    datagram.as_mut(),
                    cx,
                    datagrams_done,
                    state,
                    stats,
                )));
            }
            *datagram_first = !*datagram_first;
            let mut tried = false;
            loop {
                if *datagram_first && !tried && !*datagrams_done {
                    tried = true;
                    if let Some(packet) =
                        poll_datagram(datagram.as_mut(), cx, datagrams_done, stats)
                    {
                        return Poll::Ready(Ok(Some(packet)));
                    }
                }
                match decoder.decode(buf) {
                    Decoded::Packet { context, payload } => {
                        stats.received_capsules += 1;
                        return Poll::Ready(Ok(Some(Packet { context, payload })));
                    }
                    Decoded::Skipped => {
                        stats.skipped_capsules += 1;
                        continue;
                    }
                    Decoded::Malformed(_) => {
                        return Poll::Ready(Err(malformed(recv, state)));
                    }
                    Decoded::More => {}
                }
                match recv.poll_read_chunk(cx.waker(), &mut wait.ticket, decoder.want()) {
                    Poll::Ready(Ok(Some(chunk))) => {
                        *buf = chunk.into_bytes();
                        continue;
                    }
                    Poll::Ready(Ok(None)) if decoder.at_boundary() => {
                        *state = RecvState::Draining;
                        return Poll::Ready(Ok(drain(
                            datagram.as_mut(),
                            cx,
                            datagrams_done,
                            state,
                            stats,
                        )));
                    }
                    Poll::Ready(Ok(None)) => {
                        return Poll::Ready(Err(malformed(recv, state)));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                    Poll::Pending => {}
                }
                if !tried
                    && !*datagrams_done
                    && let Some(packet) =
                        poll_datagram(datagram.as_mut(), cx, datagrams_done, stats)
                {
                    return Poll::Ready(Ok(Some(packet)));
                }
                return Poll::Pending;
            }
        })
        .await
    }

    /// The counters of the receiving direction.
    pub fn stats(&self) -> PacketStats {
        self.stats
    }
}

/// A datagram already queued for the stream, without waiting; `None`, and
/// the end, once there is none.
fn drain<F>(
    next_datagram: std::pin::Pin<&mut F>,
    cx: &mut Context<'_>,
    datagrams_done: &mut bool,
    state: &mut RecvState,
    counts: &mut PacketStats,
) -> Option<Packet>
where
    F: Future<Output = Result<crate::StreamDatagram, StreamError>>,
{
    let packet = poll_datagram(next_datagram, cx, datagrams_done, counts);
    if packet.is_none() {
        *state = RecvState::Ended;
    }
    packet
}

fn poll_datagram<F>(
    next: std::pin::Pin<&mut F>,
    cx: &mut Context<'_>,
    done: &mut bool,
    counts: &mut PacketStats,
) -> Option<Packet>
where
    F: Future<Output = Result<crate::StreamDatagram, StreamError>>,
{
    if *done {
        return None;
    }
    match next.poll(cx) {
        Poll::Ready(Ok(d)) => {
            counts.received_datagrams += 1;
            Some(Packet {
                context: d.context,
                payload: d.payload,
            })
        }
        Poll::Ready(Err(_)) => {
            *done = true;
            None
        }
        Poll::Pending => None,
    }
}

fn malformed(recv: &RecvStream, state: &mut RecvState) -> PacketError {
    recv.fail_shared(packet_error());
    *state = RecvState::Malformed;
    PacketError::Malformed
}

impl Session {
    /// Opens a bidirectional stream with `preamble`, waiting for stream
    /// credit as [`Session::open_bi_with`](Session#method.open_bi_with) does, and wraps it as a
    /// [`PacketStream`].
    pub async fn open_packet_stream(
        &self,
        preamble: &Preamble,
        opts: PacketOptions,
    ) -> Result<PacketStream, OpenError> {
        let (send, recv) = self.open_bi_with(preamble).await?;
        Ok(PacketStream::with_options(send, recv, opts))
    }
}
