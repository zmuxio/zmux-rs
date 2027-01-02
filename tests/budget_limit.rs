//! A memory budget whose limit is lowered below what is committed.

#![cfg(feature = "tokio")]

use std::sync::{Arc, atomic::Ordering};
use std::time::Duration;

#[cfg(feature = "test-hooks")]
mod common;

use zmux::__private::atomic::AtomicU64;
use zmux::{Config, MemoryBudget, PipeIo, RecvStream, Role, SendStream, Session, WriteOptions};

const LEN: usize = 8 << 20;

async fn pair(client: Config) -> (Session, Session) {
    pair_with(client, Config::default()).await
}

async fn pair_with(client: Config, server: Config) -> (Session, Session) {
    let (a, b) = tokio::io::duplex(256 * 1024);
    let (client, server) = tokio::join!(
        Session::start(PipeIo::new(a), Role::Client, client),
        Session::start(PipeIo::new(b), Role::Server, server),
    );
    (client.unwrap(), server.unwrap())
}

fn limited() -> (MemoryBudget, Config) {
    let budget = MemoryBudget::new(None);
    let mut config = Config::default();
    config.memory_budget = Some(budget.clone());
    (budget, config)
}

/// An open stream both sides know, as its four parts.
async fn stream(a: &Session, b: &Session) -> [(SendStream, RecvStream); 2] {
    let (mut send_a, mut recv_a) = a.open_bi(None).await.unwrap();
    send(&mut send_a, 1).await;
    let (mut send_b, mut recv_b) = b.accept_bi().await.unwrap();
    receive(&mut recv_b, 1).await;
    send(&mut send_b, 1).await;
    receive(&mut recv_a, 1).await;
    [(send_a, recv_a), (send_b, recv_b)]
}

async fn send(stream: &mut SendStream, len: usize) {
    let data = vec![7; 100_000];
    let mut left = len;
    while left != 0 {
        let n = left.min(data.len());
        stream.write_all(&data[..n]).await.expect("write");
        left -= n;
    }
}

async fn receive(stream: &mut RecvStream, len: usize) {
    let mut data = vec![0; 100_000];
    let mut left = len;
    while left != 0 {
        let n = left.min(data.len());
        stream.read_exact(&mut data[..n]).await.expect("read");
        left -= n;
    }
}

/// `len` bytes each way on every stream at once.
async fn transfer(streams: Vec<[(SendStream, RecvStream); 2]>, len: usize) {
    let mut work = tokio::task::JoinSet::new();
    for (mut tx, mut rx) in streams.into_iter().flatten() {
        work.spawn(async move {
            tokio::join!(send(&mut tx, len), receive(&mut rx, len));
            (tx, rx)
        });
    }
    // A dropped sender resets its stream: all stay until the last is done.
    let mut done = Vec::new();
    while let Some(halves) = work.join_next().await {
        done.push(halves.unwrap());
    }
}

async fn settle(budget: &MemoryBudget) {
    for _ in 0..1000 {
        if budget.used() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{:?}", budget.snapshot());
}

#[tokio::test(start_paused = true)]
async fn open_streams_transfer_with_the_limit_below_use() {
    for (limit, count) in [(0, 1), (1, 1), (1 << 20, 1), (0, 8)] {
        let (budget, config) = limited();
        let (a, b) = pair(config).await;
        let mut streams = Vec::new();
        for _ in 0..count {
            streams.push(stream(&a, &b).await);
        }

        budget.set_limit(Some(limit));
        let before = budget.snapshot();
        assert!(before.pressure && before.committed > limit, "{before:?}");
        let work = transfer(streams, LEN / count);
        tokio::time::timeout(Duration::from_secs(600), work)
            .await
            .unwrap_or_else(|_| panic!("stalled at {limit}: {:?}", budget.snapshot()));
        let after = budget.snapshot();
        assert!(after.committed <= before.committed, "{before:?} {after:?}");
        assert_eq!(after.sequence, before.sequence);
        let _ = a.close(0u32.into(), b"").await;
        drop((a, b));
        settle(&budget).await;
    }
}

/// The stream window of a peer whose unread streams have to stop early.
const WINDOW: u64 = 64 << 10;
/// What is left of it after an empty preamble and a first byte.
const CREDIT: u64 = WINDOW - 2;
/// The largest block of the send space.
#[cfg(feature = "blocking")]
const BLOCK: u64 = 32 << 10;

/// How a writer hands its pieces over.
#[derive(Clone, Copy, Debug)]
enum Style {
    Copy,
    Chunk,
    Reserve,
}

/// Writes `piece` bytes at a time to a stream nobody reads, until that ends.
async fn fill(mut stream: SendStream, piece: usize, style: Style, taken: Arc<AtomicU64>) {
    let data = vec![7; piece];
    loop {
        let n = match style {
            Style::Copy => match stream.write(&data).await {
                Ok(n) => n,
                Err(_) => return,
            },
            Style::Chunk => {
                let mut chunks = [zmux::Chunk::from(data.clone())];
                match stream.write_chunks(&mut chunks).await {
                    Ok(n) => n.bytes,
                    Err(_) => return,
                }
            }
            Style::Reserve => {
                let options = WriteOptions::default();
                let core = zmux::Attribution::Core;
                match stream.reserve(piece, 0, core, &options).await {
                    Ok(lease) => lease.commit_copy(&data),
                    Err(_) => return,
                }
            }
        };
        taken.fetch_add(n as u64, Ordering::Relaxed);
    }
}

/// Streams nobody reads, each with its writer, and what those got rid of.
struct Unread {
    readers: Vec<RecvStream>,
    taken: Vec<Arc<AtomicU64>>,
    work: tokio::task::JoinSet<()>,
}

impl Unread {
    async fn start(a: &Session, b: &Session, count: usize) -> (Self, Vec<SendStream>) {
        let (mut readers, mut writers) = (Vec::new(), Vec::new());
        for _ in 0..count {
            let mut send = a.open_uni(None).await.unwrap();
            send.write_all(&[7]).await.unwrap();
            let mut recv = b.accept_uni().await.unwrap();
            recv.read_exact(&mut [0]).await.unwrap();
            writers.push(send);
            readers.push(recv);
        }
        let taken = vec![(); count];
        let taken = taken.into_iter().map(|()| Arc::default()).collect();
        let work = tokio::task::JoinSet::new();
        let unread = Self {
            readers,
            taken,
            work,
        };
        (unread, writers)
    }

    fn write(&mut self, writers: Vec<SendStream>, piece: usize, style: Style) {
        for (stream, taken) in writers.into_iter().zip(&self.taken) {
            self.work.spawn(fill(stream, piece, style, taken.clone()));
        }
    }

    fn total(&self) -> u64 {
        self.taken.iter().map(|n| n.load(Ordering::Relaxed)).sum()
    }

    /// Waits until the writers got as far as they can.
    async fn stop(&self) {
        tokio::time::sleep(Duration::from_secs(20)).await;
        let before = self.total();
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(self.total(), before, "still writing");
    }
}

async fn proceeds(budget: &MemoryBudget, work: impl Future<Output = ()>, case: &str) {
    tokio::time::timeout(Duration::from_secs(600), work)
        .await
        .unwrap_or_else(|_| panic!("stalled at {case}: {:?}", budget.snapshot()));
}

/// Streams nobody reads stop, and leave the others what they need.
async fn others_proceed(
    (budget, a, b): (&MemoryBudget, &Session, &Session),
    limit: Option<u64>,
    count: usize,
    (piece, style): (usize, Style),
    backlog: bool,
) {
    let case = format!("limit {limit:?}, {count} of {piece} {style:?}, backlog {backlog}");
    let busy = stream(a, b).await;
    let (mut unread, writers) = Unread::start(a, b, count).await;
    let lower = || budget.set_limit(Some(limit.unwrap_or_else(|| budget.used())));
    if backlog {
        unread.write(writers, piece, style);
        unread.stop().await;
        lower();
    } else {
        lower();
        unread.write(writers, piece, style);
    }
    unread.stop().await;
    let credit = CREDIT * count as u64;
    if backlog {
        assert!(unread.total() > credit, "{case}: {}", unread.total());
    } else if limit.is_some() && !matches!(style, Style::Reserve) {
        // All the credit is used, and nothing is taken beyond it.
        assert_eq!(unread.total(), credit, "{case}");
    }
    proceeds(budget, transfer(vec![busy], 1 << 20), &case).await;
    drop(unread);
}

/// The limit, unread streams, how they are written, and whether before the
/// limit was lowered.
type Case = (Option<u64>, usize, (usize, Style), bool);

/// Every limit below use, against each way to write.
fn unread_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for limit in [Some(0), Some(1), None] {
        for count in [1, 8] {
            for backlog in [false, true] {
                for piece in [100, 1000, 4096, 16384, 60000] {
                    cases.push((limit, count, (piece, Style::Copy), backlog));
                }
                for style in [Style::Chunk, Style::Reserve] {
                    cases.push((limit, count, (4096, style), backlog));
                }
            }
        }
    }
    cases
}

#[tokio::test(start_paused = true)]
async fn unread_streams_leave_the_send_space_to_others() {
    for (limit, count, writes, backlog) in unread_cases() {
        let (budget, config) = limited();
        let mut peer = Config::default();
        peer.windows.initial_stream_receive_window = WINDOW;
        let (a, b) = pair_with(config, peer).await;
        others_proceed((&budget, &a, &b), limit, count, writes, backlog).await;
        let _ = a.close(0u32.into(), b"").await;
        drop((a, b));
        settle(&budget).await;
    }
}

#[tokio::test(start_paused = true)]
async fn urgent_streams_leave_the_send_space_to_others() {
    let urgent = zmux::Priority::new(0, false).unwrap();
    for urgent_unread in [true, false] {
        let (budget, config) = limited();
        let mut peer = Config::default();
        peer.windows.initial_stream_receive_window = WINDOW;
        let (a, b) = pair_with(config, peer).await;
        let busy = stream(&a, &b).await;
        let (mut unread, writers) = Unread::start(&a, &b, 8).await;
        budget.set_limit(Some(0));
        if urgent_unread {
            for writer in &writers {
                writer.set_priority(urgent).unwrap();
            }
        } else {
            busy[0].0.set_priority(urgent).unwrap();
        }
        unread.write(writers, 4096, Style::Copy);
        unread.stop().await;
        assert_eq!(unread.total(), 8 * CREDIT);
        let case = format!("urgent unread {urgent_unread}");
        proceeds(&budget, transfer(vec![busy], 1 << 20), &case).await;
    }
}

/// Unread streams that used up the credit of the session stop all others,
/// until one side gives them up.
#[tokio::test(start_paused = true)]
async fn streams_given_up_let_the_waiting_ones_go_on() {
    for reset in [true, false] {
        let (budget, config) = limited();
        let (peer_budget, mut peer) = limited();
        peer.windows.initial_stream_receive_window = WINDOW;
        peer.windows.initial_connection_receive_window = 4 * WINDOW;
        let (a, b) = pair_with(config, peer).await;
        let busy = stream(&a, &b).await;
        let (mut unread, writers) = Unread::start(&a, &b, 8).await;
        budget.set_limit(Some(0));
        // The peer grants no more credit while it holds unread data.
        peer_budget.set_limit(Some(0));
        unread.write(writers, 4096, Style::Copy);
        unread.stop().await;
        assert!(unread.total() < 8 * CREDIT);
        let work = tokio::spawn(transfer(vec![busy], 1 << 20));
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert!(!work.is_finished());
        if reset {
            unread.work.shutdown().await;
        } else {
            unread.readers.clear();
        }
        let work = async { work.await.unwrap() };
        proceeds(&budget, work, &format!("reset {reset}")).await;
    }
}

/// What open streams keep between their writes is not send space.
#[tokio::test(start_paused = true)]
async fn idle_streams_leave_the_send_space_to_others() {
    for spare in [None, Some(64)] {
        let (budget, config) = limited();
        let (a, b) = pair(config).await;
        let busy = stream(&a, &b).await;
        let mut idle = Vec::new();
        for _ in 0..100 {
            idle.push(stream(&a, &b).await);
        }
        budget.set_limit(Some(spare.map_or(0, |n| budget.used() + n)));
        for [(send_a, _), (_, recv_b)] in &mut idle {
            proceeds(&budget, send(send_a, 1), "idle").await;
            receive(recv_b, 1).await;
        }
        let case = format!("spare {spare:?}");
        proceeds(&budget, transfer(vec![busy], 1 << 20), &case).await;
    }
}

/// Views the application keeps of one stream use up what a full budget
/// lends. Every other reader copies.
#[tokio::test(start_paused = true)]
async fn held_views_do_not_stop_other_readers() {
    use zmux::helpers::{PacketOptions, PacketStream, SendPolicy, SpliceOptions, splice};
    let (budget, config) = limited();
    let (a, b) = pair_with(Config::default(), config).await;
    let [(mut feed, _feed_back), (_held_send, mut held)] = stream(&a, &b).await;
    let [(tx, rx), (far_tx, far_rx)] = stream(&a, &b).await;
    let [near, inbound] = stream(&a, &b).await;
    let [outbound, back] = stream(&b, &a).await;

    budget.set_limit(Some(0));
    let feeding = tokio::spawn(async move {
        send(&mut feed, 1 << 20).await;
        feed
    });
    let mut views = Vec::new();
    let mut left = 1 << 20;
    loop {
        match held.read_chunk(left).await {
            Ok(Some(view)) => {
                left -= view.len();
                views.push(view);
            }
            Err(zmux::StreamError::BorrowLimit) => break,
            other => panic!("{other:?}"),
        }
    }
    assert_ne!(views, [] as [zmux::Chunk; 0]);

    let options = PacketOptions::with_policy(SendPolicy::StreamOnly);
    let mut packets = PacketStream::wrap(tx, rx, options);
    let mut far = PacketStream::wrap(far_tx, far_rx, options);
    let work = async {
        tokio::join!(
            async {
                for _ in 0..200 {
                    let packet = vec![7; 1000].into();
                    let options = zmux::DatagramSendOptions::default();
                    packets.send_packet(0, packet, options).await.unwrap();
                }
            },
            async {
                for _ in 0..200 {
                    let packet = far.receive_packet().await.unwrap().unwrap();
                    assert_eq!(packet.payload.len(), 1000);
                }
            },
        );
    };
    proceeds(&budget, work, "packets").await;

    let relay = tokio::spawn(splice(inbound, outbound, SpliceOptions::default()));
    let work = transfer(vec![[(near.0, back.1), (back.0, near.1)]], 1 << 20);
    proceeds(&budget, work, "splice").await;
    drop(relay);

    // Even of the same stream, a copy goes on.
    proceeds(&budget, receive(&mut held, left), "copy").await;
    drop((feeding.await.unwrap(), views));
}

/// A packet that waits for memory is not refused, one that cannot wait is.
#[tokio::test(start_paused = true)]
async fn packets_that_wait_for_memory_are_not_refused() {
    use zmux::helpers::{PacketOptions, PacketStream, SendPolicy};
    for policy in [SendPolicy::DatagramOnly, SendPolicy::StreamOnly] {
        let (budget, mut config) = limited();
        config.enable_datagrams = true;
        let (a, _b) = pair_with(config.clone(), config).await;
        let (tx, rx) = a.open_bi(None).await.unwrap();
        tx.pin_id().unwrap();
        let options = zmux::DatagramSendOptions::default();
        // What the reservation holds can come back, so waiting makes sense.
        let _held = tx.try_reserve_datagram(0, 8192, options).unwrap();
        let mut packets = PacketStream::wrap(tx, rx, PacketOptions::with_policy(policy));
        let refused = || a.diagnostics().datagrams.refused_for_memory;
        let packet = || bytes::Bytes::from(vec![7; 1000]);
        budget.set_limit(Some(budget.used()));

        let mut waiting = Box::pin(packets.send_packet(0, packet(), options));
        let polled =
            std::future::poll_fn(|cx| std::task::Poll::Ready(waiting.as_mut().poll(cx))).await;
        assert!(polled.is_pending(), "{policy:?}: {polled:?}");
        drop(waiting);
        assert_eq!(refused(), 0, "{policy:?}");
        assert!(matches!(
            packets.try_send_packet(0, packet(), options),
            Err(zmux::PacketError::ResourceExhausted)
        ));
        assert_eq!(refused(), 1, "{policy:?}");
    }
}

/// A session of two pipes, over a listener.
#[cfg(feature = "test-hooks")]
struct Joinable {
    budget: MemoryBudget,
    listener: zmux::Listener,
    a: Session,
    b: Session,
    /// The controls of its carriers.
    controls: std::sync::Mutex<Vec<Arc<common::Ctl>>>,
}

#[cfg(feature = "test-hooks")]
impl Joinable {
    async fn new() -> Self {
        let mut config = Config::default();
        config.multipath.steady_attachments = 4;
        config.multipath.pipe_auth = zmux::PipeAuth {
            psk: Some(zmux::JoinSecret::new(*b"budget-test-psk-0123456789abcdef")),
            end_to_end: true,
            ..Default::default()
        };
        config.scheduling.scheduler = zmux::sched::Scheduler::SpreadRoundRobin;
        config.windows.initial_stream_receive_window = WINDOW;
        let listener = zmux::Listener::new(config.clone(), zmux::ListenerConfig::default());
        let listener = listener.unwrap();
        let budget = MemoryBudget::new(None);
        config.memory_budget = Some(budget.clone());
        let (io, control) = carrier(&listener);
        let a = Session::start(io, Role::Client, config);
        let a = a.await.unwrap();
        let b = listener.accept().await.unwrap();
        Self {
            budget,
            listener,
            a,
            b,
            controls: vec![control].into(),
        }
    }

    async fn join(&self) -> Result<zmux::Pipe, zmux::PipeError> {
        let (io, control) = carrier(&self.listener);
        self.controls.lock().unwrap().push(control);
        let pipe = self.a.test_begin_join(io, &zmux::PipeOptions::new())?;
        pipe.wait_joined().await?;
        Ok(pipe)
    }
}

#[cfg(feature = "test-hooks")]
fn carrier(listener: &zmux::Listener) -> (PipeIo, Arc<common::Ctl>) {
    let (near, far) = tokio::io::duplex(256 * 1024);
    tokio::spawn(listener.handle_pipe(PipeIo::new(far), zmux::PipeHint::default()));
    let (near, control) = common::Carrier::new(near);
    (PipeIo::new(near), control)
}

#[cfg(feature = "test-hooks")]
#[tokio::test(start_paused = true)]
async fn several_pipes_transfer_with_the_limit_below_use() {
    let session = Joinable::new().await;
    let (budget, a, b) = (&session.budget, &session.a, &session.b);
    let pipe = session.join().await.unwrap();
    let streams = vec![stream(a, b).await, stream(a, b).await];
    budget.set_limit(Some(0));
    let before = budget.snapshot();
    tokio::time::timeout(Duration::from_secs(600), transfer(streams, LEN / 2))
        .await
        .unwrap_or_else(|_| panic!("stalled: {:?}", budget.snapshot()));
    assert!(pipe.stats().send.as_ref().unwrap().bytes_sent > 1 << 20);
    let after = budget.snapshot();
    assert!(after.committed <= before.committed, "{before:?} {after:?}");
    assert_eq!(after.sequence, before.sequence);
}

#[cfg(feature = "test-hooks")]
#[tokio::test(start_paused = true)]
async fn unread_streams_leave_the_send_space_on_several_pipes() {
    let ends = |case: &(_, _, (usize, _), _)| matches!(case.2.0, 100 | 60000);
    for (limit, count, writes, backlog) in unread_cases().into_iter().filter(ends) {
        let session = Joinable::new().await;
        let _pipe = session.join().await.unwrap();
        let ends = (&session.budget, &session.a, &session.b);
        others_proceed(ends, limit, count, writes, backlog).await;
    }
}

/// Carriers that take nothing, or fail with what they took, give back the
/// send space it holds.
#[cfg(feature = "test-hooks")]
#[tokio::test(start_paused = true)]
async fn stuck_carriers_return_the_send_space() {
    #[derive(Clone, Copy, Debug)]
    enum Fault {
        OneStalls,
        OneFails,
        AllStall,
    }
    for fault in [Fault::OneStalls, Fault::OneFails, Fault::AllStall] {
        let session = Joinable::new().await;
        let _pipe = session.join().await.unwrap();
        let (budget, a, b) = (&session.budget, &session.a, &session.b);
        let busy = stream(a, b).await;
        let (mut unread, writers) = Unread::start(a, b, 8).await;
        budget.set_limit(Some(0));
        unread.write(writers, 4096, Style::Copy);
        unread.stop().await;
        let controls = session.controls.lock().unwrap().clone();
        controls[1].stall(true);
        if matches!(fault, Fault::AllStall) {
            controls[0].stall(true);
        }
        let work = tokio::spawn(transfer(vec![busy], 1 << 20));
        tokio::time::sleep(Duration::from_millis(200)).await;
        match fault {
            Fault::OneStalls => {}
            Fault::OneFails => controls[1].fail(),
            Fault::AllStall => {
                assert!(!work.is_finished());
                for control in &controls {
                    control.stall(false);
                }
            }
        }
        let work = async { work.await.unwrap() };
        proceeds(budget, work, &format!("{fault:?}")).await;
    }
}

/// A join is refused alike.
#[cfg(feature = "test-hooks")]
#[tokio::test(start_paused = true)]
async fn a_join_meets_the_same_answer_below_use_as_at_use() {
    let mut answers = Vec::new();
    for below in [false, true] {
        let session = Joinable::new().await;
        let used = session.budget.used();
        session.budget.set_limit(Some(if below { 1 } else { used }));
        let refused = session.join().await.map(|_| ());
        assert!(
            matches!(refused, Err(zmux::PipeError::MemoryBudget)),
            "{refused:?}"
        );
        answers.push(session.budget.used() - used);
        session.budget.set_limit(Some(used + (8 << 20)));
        session.join().await.unwrap();
    }
    assert_eq!(answers, [0, 0]);
}

/// New work meets a limit below use as it meets one equal to it, and goes
/// on once the limit is raised.
#[tokio::test(start_paused = true)]
async fn new_streams_meet_the_same_answer_below_use_as_at_use() {
    let mut answers = Vec::new();
    for below in [false, true] {
        let (budget, config) = limited();
        let (a, _b) = pair(config).await;
        let used = budget.used();
        budget.set_limit(Some(if below { 1 } else { used }));
        let refused = tokio::time::timeout(Duration::from_secs(60), a.open_bi(None)).await;
        assert!(!matches!(refused, Ok(Ok(_))));
        answers.push(format!("{:?}", refused.map(|open| open.map(|_| ()))));
        assert_eq!(budget.used(), used);
        budget.set_limit(Some(used + (1 << 20)));
        let (mut send, _) = a.open_bi(None).await.unwrap();
        send.write_all(b"x").await.unwrap();
    }
    assert_eq!(answers[0], answers[1]);
}

/// The limit falls against a grant in either order: the grant is whole or
/// refused, and nothing stays charged.
#[test]
fn a_falling_limit_meets_a_concurrent_grant() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        for lower_first in [false, true] {
            let (budget, config) = limited();
            let (a, _b) = pair(config).await;
            let (send, _recv) = a.open_bi(None).await.unwrap();
            let options = WriteOptions::default();
            // More than a session may write on a full budget.
            let reserve = || send.try_reserve(1 << 18, 0, zmux::Attribution::Core, &options);
            let base = budget.used();
            let lower = || budget.set_limit(Some(0));
            let grant = std::thread::scope(|scope| {
                if lower_first {
                    scope.spawn(lower).join().unwrap();
                    reserve()
                } else {
                    let grant = reserve();
                    scope.spawn(lower).join().unwrap();
                    grant
                }
            });
            assert_eq!(grant.is_err(), lower_first);
            assert_eq!(budget.used() > base, !lower_first);
            assert!(budget.pressure());
            drop(grant);
            assert_eq!(budget.used(), base);
        }
    });
}

#[cfg(feature = "blocking")]
#[test]
fn threads_transfer_with_the_limit_below_use() {
    use std::net::{TcpListener, TcpStream};
    use zmux::blocking;

    const LIMIT: Duration = Duration::from_secs(60);
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let near = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
    let (far, _) = tcp.accept().unwrap();
    let accepting = std::thread::spawn(move || {
        let io = blocking::PipeIo::from_tcp(far);
        blocking::Session::start(io, Role::Server, Config::default()).unwrap()
    });
    let (budget, config) = limited();
    let io = blocking::PipeIo::from_tcp(near);
    let a = blocking::Session::start(io, Role::Client, config).unwrap();
    let b = accepting.join().unwrap();
    let (mut send_a, recv_a) = a.open_bi(None).unwrap();
    send_a.write_all(&[7]).unwrap();
    let (send_b, mut recv_b) = b.accept_bi().unwrap();
    recv_b.read_exact(&mut [0]).unwrap();

    budget.set_limit(Some(0));
    let before = budget.snapshot();
    let (done, finished) = std::sync::mpsc::channel();
    let mut halves = Vec::new();
    for mut send in [send_a, send_b] {
        let done = done.clone();
        halves.push(std::thread::spawn(move || {
            for _ in 0..LEN / 8192 {
                send.write_all(&[7; 8192]).unwrap();
            }
            send.finish().unwrap();
            done.send(()).unwrap();
        }));
    }
    for mut recv in [recv_a, recv_b] {
        let done = done.clone();
        halves.push(std::thread::spawn(move || {
            assert_eq!(
                std::io::copy(&mut recv, &mut std::io::sink()).unwrap(),
                LEN as u64
            );
            done.send(()).unwrap();
        }));
    }
    for _ in 0..halves.len() {
        finished.recv_timeout(LIMIT).expect("in time");
    }
    for half in halves {
        half.join().unwrap();
    }
    let after = budget.snapshot();
    assert!(after.committed <= before.committed, "{before:?} {after:?}");
    assert_eq!(after.sequence, before.sequence);
}

#[cfg(feature = "blocking")]
#[test]
fn threads_leave_the_send_space_of_unread_streams() {
    use std::net::{TcpListener, TcpStream};
    use zmux::blocking;

    const LIMIT: Duration = Duration::from_secs(60);
    for (count, piece) in [(1, 100), (8, 4096), (8, 60000)] {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let near = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        let (far, _) = tcp.accept().unwrap();
        let accepting = std::thread::spawn(move || {
            let mut config = Config::default();
            config.windows.initial_stream_receive_window = WINDOW;
            let io = blocking::PipeIo::from_tcp(far);
            blocking::Session::start(io, Role::Server, config).unwrap()
        });
        let (budget, config) = limited();
        let io = blocking::PipeIo::from_tcp(near);
        let a = blocking::Session::start(io, Role::Client, config).unwrap();
        let b = accepting.join().unwrap();
        let mut streams = Vec::new();
        for _ in 0..=count {
            let mut send = a.open_uni(None).unwrap();
            send.write_all(&[7]).unwrap();
            let mut recv = b.accept_uni().unwrap();
            recv.read_exact(&mut [0]).unwrap();
            streams.push((send, recv));
        }
        // The first preamble of a session has a random length.
        let (mut busy, mut reader) = streams.remove(0);
        budget.set_limit(Some(0));
        let before = budget.snapshot();

        // Each writer reports the piece that uses up the credit, and counts
        // what is taken after that too.
        let (full, filled) = std::sync::mpsc::channel();
        let mut writers = Vec::new();
        let mut unread = Vec::new();
        for (send, recv) in streams {
            unread.push(recv);
            let full = full.clone();
            writers.push(std::thread::spawn(move || {
                let data = vec![7; piece];
                let mut taken = 0;
                while let Ok(n) = send.write(&data) {
                    let before = taken;
                    taken += n as u64;
                    if before < CREDIT && taken >= CREDIT {
                        full.send(()).unwrap();
                    }
                }
                taken
            }));
        }
        for _ in 0..count {
            filled.recv_timeout(LIMIT).expect("the credit is used up");
        }

        let (done, finished) = std::sync::mpsc::channel();
        let sent = done.clone();
        let sender = std::thread::spawn(move || {
            for _ in 0..256 {
                busy.write_all(&[7; 4096]).unwrap();
            }
            busy.finish().unwrap();
            sent.send(()).unwrap();
        });
        let receiver = std::thread::spawn(move || {
            let n = std::io::copy(&mut reader, &mut std::io::sink()).unwrap();
            assert_eq!(n, 1 << 20);
            done.send(()).unwrap();
        });
        for _ in 0..2 {
            finished
                .recv_timeout(LIMIT)
                .unwrap_or_else(|_| panic!("stalled at {count} of {piece}"));
        }
        sender.join().unwrap();
        receiver.join().unwrap();
        let after = budget.snapshot();
        assert!(after.committed <= before.committed, "{before:?} {after:?}");
        a.abort(0u32.into(), b"");
        for writer in writers {
            // While nothing of the send space is drawn, a writer may fill
            // the block it already holds, but gets no other.
            let beyond = writer.join().unwrap() - CREDIT;
            assert!(beyond < BLOCK, "{count} of {piece}: {beyond}");
        }
        drop(unread);
    }
}
