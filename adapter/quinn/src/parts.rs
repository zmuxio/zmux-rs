//! The parts every carrier over QUIC streams shares, whether it runs on
//! quinn's streams directly or on a layer over them (WebTransport): the
//! streams as a pipe's halves and as lanes, the queue of the pipes the
//! peer opened, and the connection's datagrams as the pipes' datagram
//! channels. An adapter provides how its streams are opened and accepted
//! ([`SendPart`], [`RecvPart`], [`DatagramConn`]) and its close codes.
//!
//! Stability: this module is plumbing for adapter authors, tied to
//! [`zmux::adapter`]. It changes whenever that interface does, without
//! the guarantees of the carrier API; an adapter built on it pins the
//! exact `zmux-quinn` version it was built against.

use std::any::Any;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, oneshot, watch};
use zmux::adapter::{
    AdmitIo, Admitted, ChannelDemux, ChannelReceiver, ChannelRegistration, ChunkWrite, DRAIN_LIMIT,
    DatagramChannel, DatagramChannelPrefix, Entry, Lane,
};
use zmux::{CarrierInfo, Listener, PipeHint, PipeIo};

pub use crate::window::{ReceiveWindow, WindowCharge};

/// All simultaneous bindings of one Quinn connection share this observer.
/// The registry keeps only weak references. Pending reports retain the
/// identity independently of the driver and its connection handle.
pub struct Physical {
    key: usize,
    id: zmux::CarrierConnId,
    watcher: tokio::task::AbortHandle,
}

static PHYSICAL: std::sync::LazyLock<
    Mutex<std::collections::HashMap<usize, std::sync::Weak<Physical>>>,
> = std::sync::LazyLock::new(Mutex::default);

impl Physical {
    /// Observes the connection, including loss while data streams are idle.
    #[must_use]
    pub fn of(conn: &quinn::Connection) -> Arc<Self> {
        let conn = conn.clone();
        Self::observe(conn.stable_id(), async move { conn.closed().await })
    }

    fn observe(
        key: usize,
        closed: impl Future<Output = quinn::ConnectionError> + Send + 'static,
    ) -> Arc<Self> {
        let mut bindings = PHYSICAL.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(binding) = bindings.get(&key).and_then(std::sync::Weak::upgrade) {
            return binding;
        }
        let id = zmux::CarrierConnId::multiplexed();
        let control = id.clone();
        let watcher = tokio::spawn(async move {
            control.connection_failed(io::Error::from(closed.await));
        })
        .abort_handle();
        let binding = Arc::new(Self { key, id, watcher });
        bindings.insert(key, Arc::downgrade(&binding));
        binding
    }

    /// The physical identity, independent of a WebTransport session's lane scope.
    #[must_use]
    pub fn id(&self) -> zmux::CarrierConnId {
        self.id.clone()
    }
}

impl Drop for Physical {
    fn drop(&mut self) {
        self.watcher.abort();
        let mut bindings = PHYSICAL.lock().unwrap_or_else(PoisonError::into_inner);
        if bindings
            .get(&self.key)
            .is_some_and(|binding| std::ptr::eq(binding.as_ptr(), self))
        {
            bindings.remove(&self.key);
        }
    }
}

/// Quinn reports connection loss on a stream before the close waiter
/// necessarily runs. Error kinds alone also match single-stream failures.
fn connection_error(error: io::Error) -> io::Error {
    let Some(cause) = error.get_ref() else {
        return error;
    };
    if cause.is::<quinn::ConnectionError>()
        || matches!(
            cause.downcast_ref(),
            Some(quinn::ReadError::ConnectionLost(_))
        )
        || matches!(
            cause.downcast_ref(),
            Some(quinn::WriteError::ConnectionLost(_))
        )
    {
        return zmux::CarrierError::connection(error).into();
    }
    error
}

/// The connection state a carrier's streams keep alive.
pub type Keep = Arc<dyn Any + Send + Sync>;

/// A QUIC stream's sending part as the adapter's layer has it.
pub trait SendPart: Unpin + Send + 'static {
    /// Writes borrowed bytes during admission fallback.
    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>>;

    /// Takes bytes from the front of `chunks` without copying, as
    /// [`ChunkWrite::poll_write_chunks`]: a call that returns `Pending`
    /// took nothing and registered the waker.
    fn poll_send_bytes(
        &mut self,
        cx: &mut Context<'_>,
        chunks: &mut [Bytes],
    ) -> Poll<io::Result<usize>>;

    /// Flushes, as `AsyncWrite::poll_flush`.
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Ends the stream gracefully (FIN).
    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Resets the stream with `ZMUX_CARRIER_FAILED`.
    fn reset(&mut self);

    /// Resolves once the peer acknowledged all of the stream, stopped it,
    /// or the connection ended; holds nothing of the stream.
    fn stopped(&self) -> impl Future<Output = ()> + Send + 'static;
}

/// A QUIC stream's receiving part as the adapter's layer has it.
pub trait RecvPart: Unpin + Send + 'static {
    /// Reads, as `AsyncRead::poll_read`.
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>>;

    /// Stops the stream with `ZMUX_CARRIER_FAILED`.
    fn stop(&mut self);
}

type Stopped = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A stream's sending part as a carrier's: ended gracefully by
/// `poll_shutdown` (FIN), reset with `ZMUX_CARRIER_FAILED` when dropped
/// otherwise. A sender registered by [`pipe`] or [`lane`] keeps the connection until the peer
/// acknowledged all of it, within [`DRAIN_LIMIT`]: QUIC closes a
/// connection whose last handle is dropped, and discards the data still in
/// flight, so a carrier's last records (a `CONNECTION_CLOSE`) would be lost
/// with it. A pipe's does so as the pipe's drain ([`pipe`]), a lane's
/// as the lane's drain.
pub struct QuicSend<S: SendPart> {
    staged: Vec<Bytes>,
    stream: S,
    finished: bool,
    keep: Option<Keep>,
    /// The pipe's drain, which takes the wait once the stream finished.
    drain: Option<oneshot::Sender<Stopped>>,
}

impl<S: SendPart> QuicSend<S> {
    /// `stream`, wrapped as soon as it is opened or accepted: dropped from
    /// now on, it is reset unless it ended gracefully.
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            staged: Vec::new(),
            finished: false,
            keep: None,
            drain: None,
        }
    }

    /// Both a pipe and each of its lanes register this wait with the driver.
    fn drain(&mut self, keep: Keep) -> impl Future<Output = ()> + Send + 'static + use<S> {
        let (drain, stopped) = oneshot::channel::<Stopped>();
        self.keep = Some(keep.clone());
        self.drain = Some(drain);
        async move {
            if let Ok(stopped) = stopped.await {
                stopped.await;
            }
            drop(keep);
        }
    }

    /// The stream.
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// The stream, mutably.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }
}

impl<S: SendPart> std::fmt::Debug for QuicSend<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicSend")
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

/// Owned buffers go to the stream as they are: payloads without copying.
impl<S: SendPart> ChunkWrite for QuicSend<S> {
    fn poll_write_chunks(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        chunks: &mut [zmux::Chunk],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        // Staged from this call's chunks every time: a call that returned
        // `Pending` took nothing, and the next one may offer other chunks
        // (a different limit, say), of which the stream must take only these.
        this.staged.clear();
        this.staged
            .extend(chunks.iter().cloned().map(zmux::Chunk::into_bytes));
        let result = std::task::ready!(this.stream.poll_send_bytes(cx, &mut this.staged));
        this.staged.clear();
        let taken = result.map_err(connection_error)?;
        let mut remaining = taken;
        for chunk in chunks {
            let n = remaining.min(chunk.len());
            bytes::Buf::advance(chunk, n);
            remaining -= n;
            if remaining == 0 {
                break;
            }
        }
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_flush(cx).map_err(connection_error)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = self.stream.poll_finish(cx).map_err(connection_error);
        // Only a finish that succeeded is the graceful end; a failed one
        // leaves the stream to be reset when dropped.
        if matches!(r, Poll::Ready(Ok(()))) {
            self.finished = true;
        }
        r
    }
}

impl<S: SendPart> AsyncWrite for QuicSend<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.stream.poll_write(cx, bytes).map_err(connection_error)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ChunkWrite::poll_flush(self, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ChunkWrite::poll_shutdown(self, cx)
    }
}

impl<S: SendPart> Drop for QuicSend<S> {
    fn drop(&mut self) {
        if !self.finished {
            // quinn ends a dropped stream gracefully: a failure is a reset.
            self.stream.reset();
            return;
        }
        if let Some(drain) = self.drain.take() {
            let _ = drain.send(Box::pin(self.stream.stopped()));
        }
    }
}

/// A stream's receiving part as a carrier's: stopped with
/// `ZMUX_CARRIER_FAILED` when dropped (a no-op after its end).
pub struct QuicRecv<R: RecvPart> {
    stream: R,
    window: Option<Arc<ReceiveWindow>>,
    keep: Option<Keep>,
}

impl<R: RecvPart> QuicRecv<R> {
    /// `stream`, wrapped as soon as it is opened or accepted.
    pub fn new(stream: R) -> Self {
        Self {
            stream,
            window: None,
            keep: None,
        }
    }

    /// The stream.
    pub fn get_ref(&self) -> &R {
        &self.stream
    }

    /// The stream, mutably.
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.stream
    }
}

impl<R: RecvPart> std::fmt::Debug for QuicRecv<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicRecv").finish_non_exhaustive()
    }
}

impl<R: RecvPart> Drop for QuicRecv<R> {
    fn drop(&mut self) {
        self.stream.stop();
    }
}

impl<R: RecvPart> AsyncRead for QuicRecv<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = self.stream.poll_read(cx, buf).map_err(connection_error);
        if let Some(window) = &self.window {
            let read = buf.filled().len() - before;
            if read != 0 {
                window.consumed(read);
            }
        }
        polled
    }
}

/// The pipe carrier of a bidirectional stream: both halves keep `keep`
/// (the connection's state) while they live, and once the session is done
/// with a pipe whose sending half ended gracefully, its drain keeps it
/// until the peer acknowledged the stream, within [`DRAIN_LIMIT`]
/// ([`PipeIo::with_drain`]). What it reads counts for the connection's
/// `window`, which its session is charged for.
pub fn pipe<S: SendPart, R: RecvPart>(
    mut send: QuicSend<S>,
    mut recv: QuicRecv<R>,
    window: &Arc<ReceiveWindow>,
    keep: Keep,
) -> PipeIo {
    recv.window = Some(window.clone());
    recv.keep = Some(keep.clone());
    let drain = send.drain(keep);
    window
        .charge(PipeIo::from_chunk_halves(recv, send))
        .with_drain(drain, DRAIN_LIMIT)
}

/// A lane on the unidirectional stream `send`, which keeps `keep` while it
/// lives and, once finished, until the peer acknowledged it, within
/// [`DRAIN_LIMIT`].
pub fn lane<S: SendPart>(send: S, keep: Keep) -> Lane {
    let mut send = QuicSend::new(send);
    let drain = send.drain(keep);
    Lane::from_chunks(send).with_drain(drain, DRAIN_LIMIT)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Admission {
    Fresh,
    Writing,
    Ready,
    Failed,
}

/// Orders the first credential write before subsequent opens.
pub struct FirstPrefix(watch::Sender<Admission>);

impl Default for FirstPrefix {
    fn default() -> Self {
        Self(watch::channel(Admission::Fresh).0)
    }
}

impl FirstPrefix {
    /// Waits without occupying a transport stream.
    ///
    /// # Errors
    /// Returns `NotConnected` after a failed initial credential write.
    pub async fn begin(&self) -> io::Result<Submission<'_>> {
        let mut state = self.0.subscribe();
        loop {
            let current = *state.borrow_and_update();
            match current {
                Admission::Failed => return Err(io::ErrorKind::NotConnected.into()),
                Admission::Ready => return Ok(Submission(None)),
                Admission::Writing => {
                    let _ = state.changed().await;
                }
                Admission::Fresh => {
                    if self.0.send_if_modified(|value| {
                        if *value != Admission::Fresh {
                            return false;
                        }
                        *value = Admission::Writing;
                        true
                    }) {
                        return Ok(Submission(Some(self)));
                    }
                }
            }
        }
    }

    /// Completes only on failure of the initial credential write.
    pub async fn failed(&self) {
        let _ = self
            .0
            .subscribe()
            .wait_for(|value| *value == Admission::Failed)
            .await;
    }
}

/// Dropping a cancelled open allows another caller to lead.
#[must_use]
pub struct Submission<'a>(Option<&'a FirstPrefix>);

impl Submission<'_> {
    /// Publishes the write result to all waiters.
    ///
    /// # Errors
    /// Propagates the credential write error.
    pub fn finish(mut self, result: io::Result<()>) -> io::Result<()> {
        if let Some(first) = self.0.take() {
            first.0.send_replace(if result.is_ok() {
                Admission::Ready
            } else {
                Admission::Failed
            });
        }
        result
    }
}

impl Drop for Submission<'_> {
    fn drop(&mut self) {
        if let Some(first) = self.0.take() {
            first.0.send_replace(Admission::Fresh);
        }
    }
}

/// The pipes the peer opened that nobody took yet, on a carrier without a
/// listener, until the connection closes.
pub struct AcceptQueue<T> {
    st: Mutex<(VecDeque<T>, bool)>,
    notify: Notify,
}

impl<T> Default for AcceptQueue<T> {
    fn default() -> Self {
        Self {
            st: Mutex::new((VecDeque::new(), false)),
            notify: Notify::new(),
        }
    }
}

impl<T> std::fmt::Debug for AcceptQueue<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptQueue").finish_non_exhaustive()
    }
}

impl<T> AcceptQueue<T> {
    fn lock(&self) -> std::sync::MutexGuard<'_, (VecDeque<T>, bool)> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues `pipe`, the peer's.
    pub fn push(&self, pipe: T) {
        let mut st = self.lock();
        if st.1 {
            return;
        }
        st.0.push_back(pipe);
        drop(st);
        self.notify.notify_waiters();
    }

    /// The connection closed: no pipe comes any more, and those queued are
    /// dropped (outside the lock).
    pub fn close(&self) {
        let pipes = {
            let mut st = self.lock();
            st.1 = true;
            std::mem::take(&mut st.0)
        };
        self.notify.notify_waiters();
        drop(pipes);
    }

    /// The next pipe; `None` once the connection is closed and none is
    /// left. Cancel safe.
    pub async fn pop(&self) -> Option<T> {
        loop {
            let mut notified = pin!(self.notify.notified());
            notified.as_mut().enable();
            {
                let mut st = self.lock();
                if let Some(p) = st.0.pop_front() {
                    return Some(p);
                }
                if st.1 {
                    return None;
                }
            }
            notified.await;
        }
    }
}

/// A connection with independently accepted pipe and lane streams.
pub trait StreamConn: Send + Sync + 'static {
    /// Its streams' sending part.
    type Send: SendPart;
    /// Its streams' receiving part.
    type Recv: RecvPart;

    /// The default hint for a newly received stream without an admitted source.
    fn hints(&self, listener: Option<&Listener>) -> impl Fn() -> PipeHint + Send + Sync;

    /// Accepts one pipe stream. Cancel safe.
    fn accept_bi(&self) -> impl Future<Output = Option<(Self::Send, Self::Recv)>> + Send;

    /// Accepts one lane stream. Cancel safe.
    fn accept_uni(&self) -> impl Future<Output = Option<Self::Recv>> + Send;
}

/// A carrier's state as the receivers need it: how a bidirectional
/// stream becomes a pipe, the connection's identity and carrier kind, and
/// the queue of the pipes nobody took.
pub trait CarrierState<S: SendPart, R: RecvPart>: Send + Sync + 'static {
    /// The pipe carrier of a stream the peer opened.
    fn pipe(self: &Arc<Self>, send: QuicSend<S>, recv: QuicRecv<R>) -> PipeIo;
    /// Builds a lane reader with the same connection handshake gate as a pipe.
    fn lane_reader(&self, recv: QuicRecv<R>) -> PipeIo {
        PipeIo::reader(recv).with_carrier_transport(self.kind(), self.conn_id())
    }
    /// The connection's receive window.
    fn window(&self) -> &Arc<ReceiveWindow>;
    /// The connection's identity.
    fn conn_id(&self) -> zmux::CarrierConnId;
    /// The carrier's close responsibility.
    fn close(&self) -> &ConnectionClose;
    /// The carrier kind of its lanes.
    fn kind(&self) -> zmux::CarrierKind;
    /// The pipes the peer opened that nobody took (without a listener).
    fn accepted(&self) -> &AcceptQueue<(QuicSend<S>, QuicRecv<R>)>;
}

/// Starts receivers for a carrier whose caller owns its lifetime.
pub fn start_receivers<C, I>(conn: C, state: &Arc<I>, listener: Option<Listener>)
where
    C: StreamConn,
    I: CarrierState<C::Send, C::Recv>,
{
    state.close().claim();
    let state = Arc::downgrade(state);
    tokio::spawn(async move {
        let hint = conn.hints(listener.as_ref());
        tokio::join!(
            accept_pipes(
                &conn,
                &state,
                listener.as_ref(),
                &hint,
                None,
                admission_end(listener.as_ref())
            ),
            accept_lanes(
                &conn,
                &state,
                listener.as_ref(),
                &hint,
                std::future::pending()
            ),
        );
    });
}

async fn admission_end(listener: Option<&Listener>) {
    match listener {
        Some(listener) => listener.adapter().closed().await,
        None => std::future::pending().await,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stop {
    Running,
    Admission,
    All,
}

/// Controls pipe setup and lane reception for an adopted connection.
/// Dropping it stops setup; transferred pipes retain lane reception.
pub struct ConnectionService {
    stop: watch::Sender<Stop>,
    admission: watch::Receiver<()>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ConnectionService {
    /// Starts an adapter's admission and delivery task.
    pub fn start<F>(run: impl FnOnce(Delivery) -> F) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (stop, stopped) = watch::channel(Stop::Running);
        let (admission_done, admission) = watch::channel(());
        let task = tokio::spawn(run(Delivery {
            stopped,
            admission_done,
        }));
        Self {
            stop,
            admission,
            task: Some(task),
        }
    }

    /// Stops new pipe admission and cancels pending setup.
    pub fn stop_admission(&self) {
        self.stop_at(Stop::Admission);
    }

    /// Stops both receivers, leaving transferred pipes with their owners.
    pub fn stop(&self) {
        self.stop_at(Stop::All);
    }

    fn stop_at(&self, target: Stop) {
        self.stop.send_if_modified(|stop| {
            if *stop >= target {
                return false;
            }
            *stop = target;
            true
        });
    }

    /// Waits until the admission receiver and its pending setups have stopped.
    pub async fn admission_stopped(&self) {
        let _ = self.admission.clone().changed().await;
    }

    /// Waits until both receivers have finished.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the connection service task failed.
    pub async fn wait(&mut self) -> io::Result<()> {
        if let Some(task) = &mut self.task {
            let result = task.await.map_err(io::Error::other);
            self.task = None;
            result?;
        }
        Ok(())
    }
}

impl Drop for ConnectionService {
    fn drop(&mut self) {
        self.stop_admission();
    }
}

async fn stopping(mut state: watch::Receiver<Stop>, target: Stop) {
    if state.wait_for(|state| *state >= target).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Owns pending setup and the carrier until pipe admission stops.
pub struct Delivery {
    stopped: watch::Receiver<Stop>,
    admission_done: watch::Sender<()>,
}

/// Stages the carrier made from the first stream, until the listener accepts it.
pub struct FirstStream<C, I> {
    staged: oneshot::Sender<(C, Arc<I>)>,
}

impl<C, I> FirstStream<C, I>
where
    C: StreamConn,
    I: CarrierState<C::Send, C::Recv>,
{
    /// Gives the first stream to admission. The transport adds its fallback
    /// connection metadata and creates carrier state on conversion.
    pub fn prepare(
        self,
        send: C::Send,
        recv: C::Recv,
        make: impl FnOnce() -> (C, Arc<I>) + Send + 'static,
    ) -> AdmitIo {
        let streams = tokio::io::join(QuicRecv::new(recv), QuicSend::new(send));
        AdmitIo::stream(streams, move |streams| {
            let (recv, send) = streams.into_inner();
            let (conn, state) = make();
            let pipe = state.pipe(send, recv);
            let _ = self.staged.send((conn, state));
            pipe
        })
    }
}

impl Delivery {
    /// Runs first-stream admission and starts delivery only after it succeeds.
    /// If fallback is running when admission is cancelled, its return guard
    /// or the detached host retains close responsibility.
    pub async fn admit<C, I, F>(
        self,
        listener: Listener,
        mut entry: Entry,
        first: impl FnOnce(FirstStream<C, I>) -> F,
        close_unclaimed: impl FnOnce(),
    ) where
        C: StreamConn,
        I: CarrierState<C::Send, C::Recv>,
        F: Future<Output = io::Result<(CarrierInfo, AdmitIo)>>,
    {
        let (staged, mut state) = oneshot::channel();
        let mut stream_open = false;
        let first = async {
            let io = first(FirstStream { staged }).await?;
            stream_open = true;
            Ok(io)
        };
        let Some(accepted) = zmux::__private::while_open(
            stopping(self.stopped.clone(), Stop::Admission),
            entry.admit_first_with_info(first),
        )
        .await
        else {
            // Before the first stream exists, nobody else can own the close.
            // Once it enters admission, a running fallback may already have it.
            if !stream_open {
                entry.end_unclaimed_connection(close_unclaimed);
            }
            return;
        };
        let (Some(pipe), Ok((conn, state))) = (accepted, state.try_recv()) else {
            entry.end_unclaimed_connection(close_unclaimed);
            return;
        };
        let admitted = entry.admitted();
        let first = (pipe, PipeHint::from_entry(entry));
        self.serve(conn, state, listener, admitted, Some(first))
            .await;
    }

    /// Delivers subsequent streams after a first-stream or head handoff.
    pub async fn serve<C, I>(
        self,
        conn: C,
        state: Arc<I>,
        listener: Listener,
        admitted: Option<Admitted>,
        first: Option<(PipeIo, PipeHint)>,
    ) where
        C: StreamConn,
        I: CarrierState<C::Send, C::Recv>,
    {
        state.close().claim();
        // Once admission stopped, the transferred pipes own the lane
        // receiver: it stops with the last of them.
        let released = state.close().released();
        let weak = Arc::downgrade(&state);
        let default_hint = conn.hints(Some(&listener));
        let hint = || match &admitted {
            Some(admitted) => PipeHint::from_admitted(admitted.clone()),
            None => default_hint(),
        };
        let stop = async {
            tokio::select! {
                () = stopping(self.stopped.clone(), Stop::Admission) => {},
                () = admission_end(Some(&listener)) => {},
            }
        };
        let pipes = async {
            accept_pipes(&conn, &weak, Some(&listener), &hint, first, stop).await;
            drop(state);
            drop(self.admission_done);
        };
        tokio::join!(
            pipes,
            accept_lanes(&conn, &weak, Some(&listener), &hint, async {
                tokio::select! {
                    () = stopping(self.stopped.clone(), Stop::All) => {},
                    () = released => {},
                }
            }),
        );
    }
}

/// Accepts pipes and owns all untransferred setup futures until admission stops.
async fn accept_pipes<C, I>(
    conn: &C,
    state: &std::sync::Weak<I>,
    listener: Option<&Listener>,
    hint: &(impl Fn() -> PipeHint + Sync),
    first: Option<(PipeIo, PipeHint)>,
    stop: impl Future<Output = ()>,
) where
    C: StreamConn,
    I: CarrierState<C::Send, C::Recv>,
{
    let mut setups = tokio::task::JoinSet::new();
    let mut stop = pin!(stop);
    if let (Some((pipe, hint)), Some(listener)) = (first, listener) {
        setups.spawn(listener.handle_pipe(pipe, hint));
    }
    loop {
        tokio::select! {
            biased;
            () = &mut stop => break,
            joined = setups.join_next(), if !setups.is_empty() => { drop(joined); }
            stream = conn.accept_bi() => {
                let Some((send, recv)) = stream else { break };
                let (send, recv) = (QuicSend::new(send), QuicRecv::new(recv));
                let Some(state) = state.upgrade() else { break };
                if let Some(listener) = listener {
                    setups.spawn(listener.handle_pipe(state.pipe(send, recv), hint()));
                } else {
                    state.accepted().push((send, recv));
                }
            }
        }
    }
    setups.shutdown().await;
    if let Some(state) = state.upgrade() {
        state.accepted().close();
    }
}

/// Accepts lane streams independently of pipe admission. QUIC stream credit
/// bounds the number of reads awaiting a lane header on this connection.
pub(crate) async fn accept_lanes<C, I>(
    conn: &C,
    state: &std::sync::Weak<I>,
    listener: Option<&Listener>,
    hint: &(impl Fn() -> PipeHint + Sync),
    stop: impl Future<Output = ()>,
) where
    C: StreamConn,
    I: CarrierState<C::Send, C::Recv>,
{
    let mut setups = tokio::task::JoinSet::new();
    let mut stop = pin!(stop);
    loop {
        tokio::select! {
            biased;
            () = &mut stop => break,
            joined = setups.join_next(), if !setups.is_empty() => { drop(joined); }
            stream = conn.accept_uni() => {
                let Some(recv) = stream else { break };
                let mut recv = QuicRecv::new(recv);
                let Some(state) = state.upgrade() else { break };
                recv.window = Some(state.window().clone());
                let io = state.lane_reader(recv);
                if let Some(listener) = listener {
                    setups.spawn(listener.handle_pipe(io, hint()));
                } else {
                    setups.spawn(zmux::adapter::handle_lane(io));
                }
            }
        }
    }
    setups.shutdown().await;
}

/// The transport close responsibility and the last pipe's close code.
#[derive(Default)]
pub struct ConnectionClose {
    owned: std::sync::atomic::AtomicBool,
    host: std::sync::atomic::AtomicBool,
    code: zmux::__private::atomic::AtomicU64,
    /// Dropped with the carrier state, which its pipes and lanes keep:
    /// its receivers learn that the last of them is gone.
    released: watch::Sender<()>,
}

impl ConnectionClose {
    /// Resolves once the carrier state that holds this is gone.
    fn released(&self) -> impl Future<Output = ()> + Send + 'static + use<> {
        let mut released = self.released.subscribe();
        async move {
            let _ = released.changed().await;
        }
    }

    /// Claims the connection once admission transferred it to zmux.
    fn claim(&self) {
        if !self.host.load(std::sync::atomic::Ordering::Relaxed) {
            self.owned.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Leaves the connection to the host that handed it over: zmux never
    /// closes it, whatever claims it afterwards.
    pub fn leave_to_host(&self) {
        self.host.store(true, std::sync::atomic::Ordering::Relaxed);
        self.owned
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }

    /// Remembers the application code of the last pipe to finish.
    pub fn set_code(&self, code: u64) {
        self.code.store(code, std::sync::atomic::Ordering::Relaxed);
    }

    /// Closes the transport with the last recorded code if zmux owns it.
    pub fn close(&self, close: impl FnOnce(u64)) {
        if self.owned.load(std::sync::atomic::Ordering::Relaxed) {
            close(self.code.load(std::sync::atomic::Ordering::Relaxed));
        }
    }
}

/// QUIC application payload ceiling of a connection whose UDP payloads are
/// at most `max_udp_payload` bytes ([`LaneWindows::max_udp_payload`](crate::LaneWindows::max_udp_payload)),
/// before any HTTP/3 routing prefix.
#[must_use]
pub fn quic_datagram_limit(conn: &quinn::Connection, max_udp_payload: u16) -> usize {
    // Host endpoints may expose only Quinn's combined path reading.
    conn.handshake_data()
        .and_then(|data| {
            data.downcast_ref::<crate::ServerHandshake>()
                .map(|server| server.datagrams)
                .or_else(|| {
                    data.downcast_ref::<crate::ClientHandshake>()
                        .map(|client| client.datagrams)
                })
        })
        .unwrap_or_default()
        .payload(max_udp_payload)
}

/// A connection's datagrams as the adapter's layer has them.
pub trait DatagramConn: Send + Sync + 'static {
    /// The transport ceiling, independent of MTU observations.
    fn datagram_limit(&self) -> Option<usize>;

    /// Current room, including zero. `None` means datagrams are disabled.
    fn max_datagram_size(&self) -> Option<usize>;

    /// Sends `datagram`, waiting for room.
    fn send_datagram(&self, datagram: Bytes) -> impl Future<Output = io::Result<()>> + Send + '_;

    /// Hands every datagram the connection receives to `demux` until it
    /// closes.
    fn deliver(&self, demux: ChannelDemux) -> impl Future<Output = ()> + Send + 'static;
}

/// The datagrams of a connection as the datagram channels of its stream
/// pipes: each starts with a varint that names the pipe, its QUIC stream
/// ID. One receive loop routes the connection's datagrams to
/// its pipes, which may belong to several sessions; it starts with the
/// first pipe that receives and stops when this state is gone. Its
/// datagrams belong to zmux.
pub struct Datagrams<C: DatagramConn> {
    conn: C,
    demux: ChannelDemux,
    receiving: OnceLock<tokio::task::AbortHandle>,
    limit: Option<usize>,
}

impl<C: DatagramConn> std::fmt::Debug for Datagrams<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Datagrams")
            .field("demux", &self.demux)
            .finish_non_exhaustive()
    }
}

impl<C: DatagramConn> Drop for Datagrams<C> {
    fn drop(&mut self) {
        if let Some(t) = self.receiving.get() {
            t.abort();
        }
    }
}

impl<C: DatagramConn> Datagrams<C> {
    /// The datagrams of `conn`. Make one per connection: its receive loop
    /// takes every datagram of the connection.
    pub fn with(conn: C) -> Arc<Self> {
        Arc::new(Self {
            limit: conn.datagram_limit(),
            conn,
            demux: ChannelDemux::new(),
            receiving: OnceLock::new(),
        })
    }

    /// The connection.
    pub fn conn(&self) -> &C {
        &self.conn
    }

    /// The datagram channel of the pipe whose datagrams start with `id`
    /// (its QUIC stream ID): a [`DatagramChannel`] for
    /// [`PipeIo::with_datagram_channel`].
    pub fn channel(self: &Arc<Self>, id: u64) -> Arc<QuicChannel<C>> {
        Arc::new(QuicChannel {
            datagrams: self.clone(),
            id: zmux::__private::atomic::AtomicU64::new(id),
        })
    }

    /// The datagrams received that named no pipe attached to a session (an
    /// unknown, not yet attached or closed one), or whose ID was truncated.
    pub fn dropped(&self) -> u64 {
        self.demux.dropped()
    }

    /// Starts the receive loop, inside a tokio runtime.
    fn receive(&self) {
        self.receiving
            .get_or_init(|| tokio::spawn(self.conn.deliver(self.demux.clone())).abort_handle());
    }
}

/// The datagram channel of one pipe of a connection
/// ([`Datagrams::channel`]).
pub struct QuicChannel<C: DatagramConn> {
    datagrams: Arc<Datagrams<C>>,
    id: zmux::__private::atomic::AtomicU64,
}

impl<C: DatagramConn> std::fmt::Debug for QuicChannel<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicChannel")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

impl<C: DatagramConn> QuicChannel<C> {
    fn id(&self) -> u64 {
        self.id.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The pipe moved to the stream `id`: its datagrams start with it from
    /// now on, both ways.
    pub fn rekey(&self, id: u64) {
        let old = self.id.swap(id, std::sync::atomic::Ordering::Relaxed);
        self.datagrams.demux.rekey(old, id);
    }
}

impl<C: DatagramConn> DatagramChannel for QuicChannel<C> {
    fn channel_prefix(&self) -> DatagramChannelPrefix {
        DatagramChannelPrefix::Pipe(self.id())
    }

    fn datagram_capacity(&self) -> (Option<usize>, usize) {
        let Some(room) = self.datagrams.conn.max_datagram_size() else {
            return (Some(0), 0);
        };
        // A host can configure a larger discovery range. Only the
        // current path can show that larger packets fit.
        (self.datagrams.limit.map(|limit| limit.max(room)), room)
    }

    fn send(&self, datagram: Bytes) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(self.datagrams.conn.send_datagram(datagram))
    }

    fn receive(&self, receiver: ChannelReceiver) -> ChannelRegistration {
        let r = self.datagrams.demux.register(self.id(), receiver);
        self.datagrams.receive();
        r
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn cancelled_unopened_stream_leaves_the_first_prefix_uncommitted() {
    let gate = FirstPrefix::default();
    drop(gate.begin().await.unwrap());
    let first = gate.begin().await.unwrap();
    let mut next = Box::pin(gate.begin());
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(next.as_mut().poll(&mut cx).is_pending());
    first.finish(Ok(())).unwrap();
    next.await.unwrap().finish(Ok(())).unwrap();
}

#[test]
fn quinn_terminal_causes_exclude_stream_resets_and_stops() {
    use quinn::{ConnectionError, ReadError, WriteError};
    let code = quinn::VarInt::from_u32(1);
    for (error, terminal) in [
        (
            io::Error::from(ReadError::ConnectionLost(ConnectionError::Reset)),
            true,
        ),
        (
            io::Error::from(WriteError::ConnectionLost(ConnectionError::TimedOut)),
            true,
        ),
        (io::Error::from(ReadError::Reset(code)), false),
        (io::Error::from(WriteError::Stopped(code)), false),
        (io::Error::from(io::ErrorKind::ConnectionReset), false),
    ] {
        let id = zmux::CarrierConnId::multiplexed();
        assert_eq!(
            id.failure_report(Some(&connection_error(error).into()))
                .is_some(),
            terminal
        );
    }
}

#[tokio::test]
async fn control_and_stream_reports_share_identity_until_reconnect() {
    let (tx, rx) = oneshot::channel();
    let key = std::ptr::from_ref(&tx) as usize;
    let (published, ready) = oneshot::channel();
    let first = Physical::observe(key, async move {
        let cause = rx.await.unwrap();
        // The current-thread watcher publishes before yielding back.
        let _ = published.send(());
        cause
    });
    let second = Physical::observe(key, std::future::pending());
    let stream =
        connection_error(quinn::WriteError::ConnectionLost(quinn::ConnectionError::Reset).into());
    let early = first.id().failure_report(Some(&stream.into())).unwrap();
    tx.send(quinn::ConnectionError::Reset).unwrap();
    ready.await.unwrap();
    let control = second.id().failure_report(None).unwrap();
    assert_eq!(early.connection, control.connection);
    assert_eq!(early.round, control.round);
    drop((first, second));
    let replacement = Physical::observe(key, std::future::pending());
    assert_ne!(early.connection, replacement.id());
    assert!(replacement.id().failure_report(None).is_none());
}
