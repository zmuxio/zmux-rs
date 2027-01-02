//! Datagram channels of pipe carriers: the interface a carrier adapter
//! implements ([`DatagramChannel`]), the router of the channel datagrams of
//! a connection shared by several pipes ([`ChannelDemux`]), and the task of
//! each pipe with a channel.
//!
//! The task owns the channel's sending side: it polls the core for the
//! datagrams that go on the channel ([`SessionCore::poll_channel`]) and
//! sends them outside the lock, so that they never wait behind a batch of
//! the pipe; a failed send counts as a datagram dropped on send. What the
//! channel receives for the pipe goes to the core from the adapter's
//! receive loop ([`ChannelReceiver`]). The task ends with the pipe, the
//! session, or a peer that did not negotiate the channel.
//!
//! [`SessionCore::poll_channel`]: crate::proto::session::SessionCore::poll_channel

use crate::atomic::AtomicU64;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};

use bytes::Bytes;

use super::deadline::sleep;
use super::handle::{Shared, State};
use super::tokio::Tokio;
use super::wait::{List, Wait};
use crate::proto::frame::channel;
use crate::proto::session::{NativeDatagram, NativeDatagramOutcome, NativeDatagramResult, PipeId};

/// An unreliable datagram service alongside a pipe's reliable stream.
/// QUIC pipes share their connection's datagrams. WebTransport pipes share
/// their session's datagrams. Ordinary HTTP/3 requests use zmux records.
/// Attach a channel with [`crate::PipeIo::with_datagram_channel`].
/// When both endpoints negotiate the channel, a datagram that fits can
/// travel independently of stream retransmissions.
///
/// A channel datagram is the varint [`DatagramChannel::channel_prefix`], when
/// the channel has one, then one DATAGRAM frame without its Length field
/// (the [`channel`] frame module).
pub trait DatagramChannel: Send + Sync + 'static {
    /// The encoded routing prefix, if the carrier requires one. A carrier-owned
    /// prefix is outside zmux's shaping measurements.
    fn channel_prefix(&self) -> channel::Prefix;

    /// Returns the structural capacity and current room, including the pipe ID.
    /// `None` means no known hard limit. `Some(0)` disables the service.
    /// The room is the largest channel datagram the path takes now. A larger
    /// one goes in a record, or is refused when it requires the channel. A
    /// room of 0 means that the channel takes none for the moment, and the
    /// datagrams within its capacity wait for it.
    /// Called outside the session lock and must not wait.
    fn datagram_capacity(&self) -> (Option<usize>, usize);

    /// A carrier notification that its most recent capacity snapshot may have changed.
    /// If provided, the subscription must also observe changes that race with the read.
    fn capacity_changed(&self) -> Option<Pin<Box<dyn Future<Output = ()> + Send + '_>>> {
        None
    }

    /// Sends one channel datagram. Several submissions can be pending,
    /// polled first in dispatch order. An error drops that datagram.
    /// Dropping a pending future cancels its submission.
    fn send(&self, datagram: Bytes) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>>;

    /// Starts handing the channel datagrams received for the pipe,
    /// [`DatagramChannel::channel_prefix`] removed, to `receiver`, until the
    /// registration returned is dropped.
    fn receive(&self, receiver: ChannelReceiver) -> ChannelRegistration;
}

type Deliver = dyn Fn(Bytes) + Send + Sync;

/// Where a carrier hands the channel datagrams it received for a pipe
/// ([`DatagramChannel::receive`]): the pipe's session. Cheap to clone.
#[derive(Clone)]
pub struct ChannelReceiver(Arc<Deliver>);

impl fmt::Debug for ChannelReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelReceiver(..)")
    }
}

impl ChannelReceiver {
    /// A receiver that calls `deliver` (for tests and wrappers).
    pub fn new(deliver: impl Fn(Bytes) + Send + Sync + 'static) -> Self {
        Self(Arc::new(deliver))
    }

    /// Delivers one received channel datagram, its
    /// [`DatagramChannel::channel_prefix`] removed: the DATAGRAM frame. It
    /// never waits: the session takes it from a bounded queue of the pipe,
    /// which drops (and counts) what does not fit.
    pub fn deliver(&self, frame: Bytes) {
        let handler = &self.0;
        handler(frame);
    }
}

/// A registration of [`DatagramChannel::receive`]: datagrams reach the
/// receiver until it is dropped.
#[must_use = "the receiver is unregistered when the registration is dropped"]
pub struct ChannelRegistration(Option<Box<dyn FnOnce() + Send>>);

impl fmt::Debug for ChannelRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelRegistration(..)")
    }
}

impl ChannelRegistration {
    /// A registration that runs `stop` when dropped.
    pub fn new(stop: impl FnOnce() + Send + 'static) -> Self {
        Self(Some(Box::new(stop)))
    }

    /// A registration with nothing to stop (a channel that receives
    /// nothing).
    pub fn none() -> Self {
        Self(None)
    }
}

impl Drop for ChannelRegistration {
    fn drop(&mut self) {
        if let Some(stop) = self.0.take() {
            // Host cleanup must allow the other carrier resources to drop,
            // including when this registration is itself dropped during unwind.
            drop(std::panic::catch_unwind(std::panic::AssertUnwindSafe(stop)));
        }
    }
}

/// Routes the channel datagrams of one carrier connection shared by several
/// pipes, such as a QUIC connection or a WebTransport session, to those
/// pipes by the varint they start with ([`DatagramChannel::channel_prefix`]).
/// An adapter runs one receive loop per connection that passes every
/// datagram to [`ChannelDemux::deliver`], and its pipes'
/// [`DatagramChannel::receive`] register with [`ChannelDemux::register`].
/// The pipes may belong to several sessions. Cheap to clone.
#[derive(Clone, Default)]
pub struct ChannelDemux {
    inner: Arc<Demux>,
}

#[derive(Default)]
struct Demux {
    /// By channel ID: the registration's token and its receiver.
    routes: Mutex<HashMap<u64, (u64, ChannelReceiver)>>,
    tokens: AtomicU64,
    dropped: AtomicU64,
}

impl Demux {
    fn routes(&self) -> std::sync::MutexGuard<'_, HashMap<u64, (u64, ChannelReceiver)>> {
        self.routes.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for ChannelDemux {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelDemux")
            .field("routes", &self.inner.routes().len())
            .field("dropped", &self.dropped())
            .finish()
    }
}

impl ChannelDemux {
    /// An empty router.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Hands the datagrams that start with `id` to `receiver` until the
    /// registration is dropped; a later registration of the same ID
    /// replaces it.
    pub fn register(&self, id: u64, receiver: ChannelReceiver) -> ChannelRegistration {
        let token = self.inner.tokens.fetch_add(1, Ordering::Relaxed);
        self.inner.routes().insert(id, (token, receiver));
        let inner = Arc::downgrade(&self.inner);
        ChannelRegistration::new(move || {
            if let Some(d) = inner.upgrade() {
                d.routes().retain(|_, (t, _)| *t != token);
            }
        })
    }

    /// Routes the datagrams that start with `from` to the receiver
    /// registered for it from now on by `to` (a pipe whose stream was
    /// replaced).
    pub fn rekey(&self, from: u64, to: u64) {
        let mut routes = self.inner.routes();
        if let Some(r) = routes.remove(&from) {
            routes.insert(to, r);
        }
    }

    /// Routes one channel datagram to the pipe it names, its ID removed;
    /// one that names no registered pipe (unknown, not yet attached, or
    /// closed) or whose ID is truncated is dropped and counted
    /// ([`ChannelDemux::dropped`]). Returns whether it was routed.
    /// The frame handed on is a slice of `datagram`, not a copy.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "public API: the routed frame is a slice sharing the datagram's buffer"
    )]
    pub fn deliver(&self, datagram: Bytes) -> bool {
        let route = channel::split(&datagram).and_then(|(id, frame)| {
            let at = datagram.len() - frame.len();
            let r = self.inner.routes().get(&id).map(|(_, r)| r.clone());
            r.map(|r| (r, at))
        });
        let route = route.map(|(r, at)| (r, datagram.slice(at..)));
        if let Some((r, frame)) = route {
            r.deliver(frame);
            true
        } else {
            self.inner.dropped.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// The datagrams [`ChannelDemux::deliver`] dropped because they named
    /// no registered pipe.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }
}

/// The receiving side of a pipe's datagram channel, registered with the
/// carrier before the session can announce the channel: a peer may send
/// on it as soon as it reads the parameters, and what reaches a carrier
/// before the registration names no pipe and is dropped.
pub(crate) struct Receiving {
    _registration: ChannelRegistration,
    _task: AbortOnDrop,
    lease: Option<Arc<super::attachment::Attachment>>,
}

/// Registers the receiver of pipe `pipe`'s channel. Dropped (a pipe the
/// session refused), it unregisters.
pub(crate) fn attach(
    shared: &Arc<Shared<Tokio>>,
    pipe: PipeId,
    ch: &Arc<dyn DatagramChannel>,
    lease: Option<Arc<super::attachment::Attachment>>,
) -> Receiving {
    // The carrier's receive loop, which may serve several sessions, never
    // waits for this session's lock: it queues, and a task of the pipe
    // hands the queue to the session.
    let inbox = Arc::new(Inbox::default());
    let task = tokio::spawn(super::attachment::Attachment::during(
        lease.clone(),
        receive(Arc::downgrade(shared), pipe, inbox.clone()),
    ));
    let task = AbortOnDrop(task.abort_handle());
    let registration = ch.receive(ChannelReceiver::new(move |frame| inbox.push(frame)));
    Receiving {
        _registration: registration,
        _task: task,
        lease,
    }
}

/// Starts the task of the datagram channel of pipe `pipe` (a session with
/// datagrams enabled whose carrier has one), whose receiver `receiving`
/// registered.
pub(crate) fn start(
    shared: &Arc<Shared<Tokio>>,
    pipe: PipeId,
    ch: Arc<dyn DatagramChannel>,
    receiving: Receiving,
) {
    tokio::spawn(super::attachment::Attachment::during(
        receiving.lease.clone(),
        run(shared.clone(), pipe, ch, receiving),
    ));
}

/// The task of a pipe's datagram channel: sends what the core puts on the
/// channel, until the channel may no longer be used; what the channel
/// receives goes to the session while it runs. It ends on the session's
/// close, which wakes every wait.
async fn run(
    shared: Arc<Shared<Tokio>>,
    pipe: PipeId,
    ch: Arc<dyn DatagramChannel>,
    _receiving: Receiving,
) {
    let clock = shared.lock().core.config().runtime.clock_domain.clone();
    let mut writes = ChannelWrites {
        shared: &shared,
        pipe,
        staged: Vec::new(),
        pending: Vec::new(),
    };
    loop {
        // Subscribe before reading the current capacity.
        let changed = ch.capacity_changed();
        let prefix = ch.channel_prefix();
        let (capacity, room) = ch.datagram_capacity();
        let (generation, retry) = {
            let mut st = shared.lock();
            let time = st.now();
            st.core.tick(time);
            st.core.set_pipe_channel(pipe, prefix, capacity, room);
            let live = st.core.poll_channel(pipe, &mut writes.staged, time);
            let generation = st.core.channel_generation();
            st.after_command();
            if !live {
                return;
            }
            // A path MTU increase need not produce a carrier notification.
            let retry = if changed.is_none()
                && capacity.is_none_or(|limit| room < limit)
                && st.core.datagrams_pending()
            {
                time.checked_add(std::time::Duration::from_millis(250))
            } else {
                None
            };
            (generation, retry)
        };
        let dispatched = !writes.staged.is_empty();
        for NativeDatagram { bytes, outcome } in writes.staged.drain(..) {
            writes.pending.push(PendingSend {
                io: Some(Box::pin(try_send_datagram(
                    ch.as_ref(),
                    bytes,
                    &clock,
                    outcome.expiry,
                ))),
                outcome: Some(outcome),
                result: None,
                polling: false,
            });
        }
        let wake = Wait::new(&shared.inner, List::Channel, |st: &mut State<Tokio>| {
            (st.core.channel_generation() != generation || !st.core.channel_live(pipe))
                .then_some(())
        });
        tokio::select! {
            biased;
            () = wake => {}
            () = poll_fn(|cx| writes.poll(cx, dispatched)) => {}
            () = async {
                match changed {
                    Some(changed) => changed.await,
                    None => sleep::<Tokio>(&clock, retry).await,
                }
            } => {}
        }
    }
}

type SendFuture<'a> = Pin<Box<dyn Future<Output = NativeDatagramResult> + Send + 'a>>;

struct PendingSend<'a> {
    io: Option<SendFuture<'a>>,
    outcome: Option<NativeDatagramOutcome>,
    result: Option<NativeDatagramResult>,
    polling: bool,
}

/// The channel task owns all its receipts. Drop also runs on abort and on
/// unwind from a host callback, without a follow-up task on the runtime.
struct ChannelWrites<'a> {
    shared: &'a Shared<Tokio>,
    pipe: PipeId,
    staged: Vec<NativeDatagram>,
    pending: Vec<PendingSend<'a>>,
}

impl ChannelWrites<'_> {
    fn poll(&mut self, cx: &mut Context<'_>, dispatched: bool) -> Poll<()> {
        let mut completed = false;
        for send in &mut self.pending {
            // If the adapter panics in this poll, it may have already
            // transferred ownership. Keep the structural reservation.
            send.polling = true;
            if let Poll::Ready(result) = send.io.as_mut().expect("pending send").as_mut().poll(cx) {
                send.result = Some(result);
                completed = true;
            }
            send.polling = false;
        }
        if completed {
            let mut st = self.shared.lock();
            let now = st.now();
            for send in &mut self.pending {
                if let Some(result) = send.result
                    && let Some(outcome) = send.outcome.take()
                {
                    st.core.channel_done(self.pipe, outcome, result, now);
                }
            }
            st.after_command();
            drop(st);
            self.pending.retain(|send| send.outcome.is_some());
        }
        if completed || dispatched {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Drop for ChannelWrites<'_> {
    fn drop(&mut self) {
        // Cancel carrier futures before releasing their slots, outside the session lock.
        for send in &mut self.pending {
            let io = send.io.take();
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(io))).is_err()
                && send.result.is_none()
            {
                send.polling = true;
            }
        }
        let mut st = self.shared.lock();
        let now = st.now();
        for send in &mut self.pending {
            let result = send.result.unwrap_or(if send.polling {
                NativeDatagramResult::Unresolved
            } else {
                NativeDatagramResult::Cancelled
            });
            if let Some(outcome) = send.outcome.take() {
                st.core.channel_done(self.pipe, outcome, result, now);
            }
        }
        for datagram in self.staged.drain(..) {
            st.core.channel_done(
                self.pipe,
                datagram.outcome,
                NativeDatagramResult::Cancelled,
                now,
            );
        }
        st.core.tick(now);
        st.core.stop_pipe_channel(self.pipe);
        st.after_command();
    }
}

async fn try_send_datagram(
    channel: &dyn DatagramChannel,
    bytes: Bytes,
    clock: &crate::ClockDomain,
    expiry: Option<std::time::Instant>,
) -> NativeDatagramResult {
    if expiry.is_some_and(|at| clock.now() >= at) {
        return NativeDatagramResult::Expired;
    }
    let len = bytes.len();
    let send = channel.send(bytes);
    let accepted = if expiry.is_some() {
        let Some(result) = super::sealed::until(sleep::<Tokio>(clock, expiry), send).await else {
            return NativeDatagramResult::Expired;
        };
        result
    } else {
        send.await
    };
    if accepted.is_ok() {
        NativeDatagramResult::Accepted
    } else if matches!(channel.datagram_capacity().1, room if room > 0 && len > room) {
        NativeDatagramResult::TooLarge
    } else {
        NativeDatagramResult::Rejected
    }
}

/// The channel datagrams received for a pipe, waiting for its session.
#[derive(Default)]
struct Inbox {
    queue: Mutex<(VecDeque<Bytes>, u64)>,
    ready: tokio::sync::Notify,
}

/// The datagrams an inbox holds at most: beyond, the newest is dropped and
/// counted as a received datagram dropped.
const INBOX: usize = 256;

impl Inbox {
    fn push(&self, frame: Bytes) {
        {
            let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            if q.0.len() >= INBOX {
                q.1 += 1;
                return;
            }
            q.0.push_back(frame);
        }
        self.ready.notify_one();
    }

    /// Everything queued, and the count dropped since the last take.
    fn take(&self, into: &mut VecDeque<Bytes>) -> u64 {
        let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::swap(into, &mut q.0);
        std::mem::take(&mut q.1)
    }
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Hands what the pipe's channel received to its session, a batch per
/// critical section.
async fn receive(shared: Weak<Shared<Tokio>>, pipe: PipeId, inbox: Arc<Inbox>) {
    let mut batch = VecDeque::new();
    loop {
        inbox.ready.notified().await;
        let dropped = inbox.take(&mut batch);
        let Some(s) = shared.upgrade() else {
            return;
        };
        s.receive_channel(pipe, &mut batch, dropped);
    }
}

impl Shared<Tokio> {
    /// Channel datagrams received for pipe `pipe`, and `dropped` more that
    /// did not fit its queue.
    fn receive_channel(&self, pipe: PipeId, batch: &mut VecDeque<Bytes>, dropped: u64) {
        let mut st = self.lock();
        let now = st.now();
        st.core.channel_dropped(dropped);
        for frame in batch.drain(..) {
            st.core.receive_channel_datagram(pipe, &frame, now);
        }
        let (mut st, _) = self.police_datagrams(st);
        st.after_command();
    }
}
