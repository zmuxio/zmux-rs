//! Attachment wait semantics with a paused clock and a peer that releases
//! each ACK explicitly.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use zmux::__private::frame::Gates;
use zmux::__private::frame::{Frame, PipeAck, PipeAckEntry, QxPing, QxTransportParameters, Stream};
use zmux::__private::varint;
use zmux::{
    Config, Listener, ListenerConfig, OnPipeAttached, Pipe, PipeAuth, PipeDirection, PipeError,
    PipeFailure, PipeHint, PipeId, PipeIo, PipeOptions, Session, TransportParameters,
};

const FIRST_SAMPLE_AT: Duration = Duration::from_millis(50);
const CANCEL_AT: Duration = Duration::from_millis(20);
const CARRIER_RTT: Duration = Duration::from_millis(20);

#[cfg(zmux_dev_checkout)]
include!("first_rtt/contract.rs");

fn config() -> Config {
    let mut config = Config::default();
    config.timeouts.max_idle_timeout = None;
    config
}

fn multipath() -> Config {
    let mut config = config();
    config.multipath.steady_attachments = 4;
    config.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"first-rtt------0123456789abcdef")),
        end_to_end: true,
        ..Default::default()
    };
    config
}

async fn pending(future: Pin<&mut impl Future>) {
    let mut future = future;
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

async fn send_record(peer: &mut DuplexStream, frames: &[Frame<'_>]) {
    let len: usize = frames.iter().map(Frame::encoded_len).sum();
    let width = varint::len(len as u64);
    let mut record = vec![0; width + len];
    varint::encode(len as u64, &mut record).unwrap();
    let mut at = width;
    for frame in frames {
        at += frame.encode(&mut record[at..]).unwrap();
    }
    peer.write_all(&record).await.unwrap();
}

async fn read_record(peer: &mut DuplexStream) -> (Vec<u8>, u64) {
    let mut size = [0; 8];
    size[0] = peer.read_u8().await.unwrap();
    let width = 1 << (size[0] >> 6);
    peer.read_exact(&mut size[1..width]).await.unwrap();
    let (len, _) = varint::decode(&size[..width]).unwrap();
    let mut body = vec![0; usize::try_from(len).unwrap()];
    peer.read_exact(&mut body).await.unwrap();
    (body, len + width as u64)
}

async fn bootstrap() -> (Session, Pipe, DuplexStream, u64, u64) {
    let (client, mut peer) = tokio::io::duplex(8192);
    let connect = Session::start(PipeIo::new(client), zmux::Role::Client, config());
    let exchange = async {
        send_parameters(&mut peer).await;
        let (body, sent) = read_record(&mut peer).await;
        let ping = zmux::__private::frame::Frames::new(&body, Gates::ALL)
            .map(Result::unwrap)
            .find_map(|frame| match frame {
                Frame::QxPing(ping) => Some(ping.sequence),
                _ => None,
            })
            .expect("bootstrap QX_PING");
        (sent, ping)
    };
    let (session, (sent, ping)) = tokio::join!(connect, exchange);
    let session = session.unwrap();
    let pipe = session.pipe(PipeId::new(0)).unwrap();
    (session, pipe, peer, sent, ping)
}

async fn send_parameters(peer: &mut DuplexStream) {
    let tp = TransportParameters {
        zmux_family: true,
        zmux_pipe_ack: true,
        initial_max_data: Some(16384),
        initial_max_stream_data_bidi_remote: Some(4096),
        initial_max_streams_bidi: Some(4),
        ..TransportParameters::default()
    };
    let mut block = vec![0; tp.encoded_len(None)];
    tp.encode(None, &mut block).unwrap();
    send_record(
        peer,
        &[Frame::TransportParameters(
            QxTransportParameters::from_block(&block),
        )],
    )
    .await;
}

async fn ack(peer: &mut DuplexStream, position: u64) {
    send_record(
        peer,
        &[Frame::PipeAck(PipeAck::new(&[PipeAckEntry {
            pipe_id: 0,
            lane: 0,
            position,
            ack_delay: 0,
        }]))],
    )
    .await;
}

async fn write_eliciting(session: &Session, peer: &mut DuplexStream, sent: &mut u64) {
    let (mut writer, _reader) = session.open_bi(None).await.unwrap();
    writer.write_all(b"first RTT").await.unwrap();
    loop {
        let (body, len) = read_record(peer).await;
        *sent += len;
        let gates = Gates {
            ack_time: false,
            ..Gates::ALL
        };
        if zmux::__private::frame::Frames::new(&body, gates)
            .map(Result::unwrap)
            .any(|frame| matches!(frame, Frame::Stream(_)))
        {
            return;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn first_sample_success() {
    #[cfg(zmux_dev_checkout)]
    {
        let fixture = case("first-sample-success");
        assert_eq!(advance_at(&fixture), [FIRST_SAMPLE_AT]);
        assert_eq!(carrier_rtt(&fixture), CARRIER_RTT);
    }
    let (session, pipe, mut peer, mut sent, ping) = bootstrap().await;
    let mut a = std::pin::pin!(pipe.wait_first_rtt());
    let mut b = std::pin::pin!(pipe.wait_first_rtt());
    pending(a.as_mut()).await;
    pending(b.as_mut()).await;
    zmux::__private::test_hooks::publish_session_baseline_rtt(
        &session,
        pipe.id(),
        CARRIER_RTT,
        tokio::time::Instant::now().into_std() + Duration::from_secs(1),
    );
    send_record(
        &mut peer,
        &[
            Frame::QxPing(QxPing {
                response: true,
                sequence: ping,
            }),
            Frame::Stream(Stream::new(1, 0, b"incoming", true)),
        ],
    )
    .await;
    let _peer_stream = session.accept_bi().await.unwrap();
    pending(a.as_mut()).await;
    pending(b.as_mut()).await;
    write_eliciting(&session, &mut peer, &mut sent).await;
    tokio::time::advance(FIRST_SAMPLE_AT).await;
    ack(&mut peer, sent).await;
    let (a, b) = tokio::join!(a.as_mut(), b.as_mut());
    assert!(a.is_ok() && b.is_ok());
}

#[tokio::test(start_paused = true)]
async fn cancel_only_this_wait_and_keep_the_committed_result() {
    #[cfg(zmux_dev_checkout)]
    assert_eq!(
        advance_at(&case("cancel-only-this-wait")),
        [CANCEL_AT, FIRST_SAMPLE_AT]
    );
    let (session, pipe, mut peer, mut sent, _) = bootstrap().await;
    let mut cancelled = Box::pin(pipe.wait_first_rtt());
    let mut survivor = std::pin::pin!(pipe.wait_first_rtt());
    pending(cancelled.as_mut()).await;
    pending(survivor.as_mut()).await;
    drop(cancelled);
    assert!(
        tokio::time::timeout(CANCEL_AT, pipe.wait_first_rtt())
            .await
            .is_err()
    );
    pending(survivor.as_mut()).await;
    write_eliciting(&session, &mut peer, &mut sent).await;
    tokio::time::advance(FIRST_SAMPLE_AT.checked_sub(CANCEL_AT).unwrap()).await;
    ack(&mut peer, sent).await;
    survivor.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::ZERO, pipe.wait_first_rtt())
            .await
            .unwrap()
            .is_ok()
    );
    #[cfg(zmux_dev_checkout)]
    assert_eq!(
        advance_at(&case("wait-after-sample-and-close")),
        [FIRST_SAMPLE_AT]
    );
    drop(peer);
    let _ = session.closing().await;
    pipe.wait_first_rtt().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn committed_sample_precedes_cancellation() {
    #[cfg(zmux_dev_checkout)]
    assert_eq!(
        advance_at(&case("committed-sample-precedes-cancellation")),
        [FIRST_SAMPLE_AT]
    );
    let (session, pipe, mut peer, mut sent, _) = bootstrap().await;
    let mut waiter = std::pin::pin!(pipe.wait_first_rtt());
    pending(waiter.as_mut()).await;
    write_eliciting(&session, &mut peer, &mut sent).await;
    tokio::time::advance(FIRST_SAMPLE_AT).await;
    ack(&mut peer, sent).await;
    // Fence the session commit without polling the original waiter.
    pipe.wait_first_rtt().await.unwrap();
    // A deadline is Rust's cancellation boundary for this wait. Both the
    // committed result and the elapsed deadline are ready at the first poll.
    let deadline = tokio::time::Instant::now();
    let wait = tokio::time::timeout_at(deadline, waiter.as_mut());
    tokio::time::advance(Duration::from_millis(1)).await;
    wait.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn listener_handle_pipe_callback() {
    #[cfg(zmux_dev_checkout)]
    assert_eq!(
        advance_at(&case("listener-handle-pipe-callback")),
        [FIRST_SAMPLE_AT]
    );
    let (attached, mut observed) = tokio::sync::mpsc::unbounded_channel();
    let mut options = ListenerConfig::default();
    options.on_pipe_attached = Some(OnPipeAttached::new(move |session, pipe| {
        attached.send((session, pipe)).unwrap();
    }));
    let listener = Listener::new(config(), options).unwrap();
    let (io, mut peer) = tokio::io::duplex(8192);
    send_parameters(&mut peer).await;
    listener
        .handle_pipe(PipeIo::new(io), PipeHint::default())
        .await
        .unwrap();
    let session = listener.accept().await.unwrap();
    let (from_callback, pipe) = observed.recv().await.unwrap();
    assert_eq!(from_callback.id(), session.id());
    assert_eq!(session.pipe(pipe.id()).unwrap().id(), PipeId::new(0));
    let (_, mut sent) = read_record(&mut peer).await;
    let mut waiter = std::pin::pin!(pipe.wait_first_rtt());
    pending(waiter.as_mut()).await;
    write_eliciting(&session, &mut peer, &mut sent).await;
    tokio::time::advance(FIRST_SAMPLE_AT).await;
    ack(&mut peer, sent).await;
    waiter.await.unwrap();
    assert!(observed.try_recv().is_err());
}

async fn listener_sessions(
    options: ListenerConfig,
    passive: Config,
) -> (Listener, Session, Session) {
    let listener = Listener::new(passive, options).unwrap();
    let (client, server) = tokio::io::duplex(1 << 16);
    let (client, admitted) = tokio::join!(
        Session::start(PipeIo::new(client), zmux::Role::Client, multipath()),
        listener.handle_pipe(PipeIo::new(server), PipeHint::default()),
    );
    admitted.unwrap();
    let server = listener.accept().await.unwrap();
    (listener, client.unwrap(), server)
}

#[tokio::test(start_paused = true)]
async fn listener_callback_is_shared_and_receive_only_is_a_direction_error() {
    #[cfg(zmux_dev_checkout)]
    let _ = case("receive-only-direction-error");
    let (attached, mut observed) = tokio::sync::mpsc::unbounded_channel();
    let mut options = ListenerConfig::default();
    options.on_pipe_attached = Some(OnPipeAttached::new(move |session, pipe| {
        attached.send((session, pipe)).unwrap();
    }));
    let (listener, client, server) = listener_sessions(options, multipath()).await;
    let (from_callback, bootstrap) = observed.recv().await.unwrap();
    assert_eq!(from_callback.id(), server.id());
    assert_eq!(bootstrap.id(), PipeId::new(0));
    let (a, b) = tokio::io::duplex(1 << 16);
    let options = PipeOptions::default().with_direction(PipeDirection::Out);
    let outgoing = client.test_begin_join(PipeIo::new(a), &options).unwrap();
    let mut cross_pipe_rtt = std::pin::pin!(outgoing.wait_first_rtt());
    pending(cross_pipe_rtt.as_mut()).await;
    listener
        .handle_pipe(PipeIo::new(b), PipeHint::default())
        .await
        .unwrap();
    let (from_callback, inbound) = observed.recv().await.unwrap();
    assert_eq!(from_callback.id(), server.id());
    assert_eq!(outgoing.id(), inbound.id());
    assert!(matches!(
        inbound.wait_first_rtt().await,
        Err(PipeError::WrongDirection)
    ));
    assert!(matches!(
        server.pipe(inbound.id()).unwrap().wait_first_rtt().await,
        Err(PipeError::WrongDirection)
    ));
    assert!(observed.try_recv().is_err());
    // This attachment has no inbound carrier half. Its ACK can only return
    // through pipe 0.
    #[cfg(zmux_dev_checkout)]
    let _ = case("ack-returned-on-another-pipe");
    cross_pipe_rtt.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn refused_join_keeps_the_result_for_provisional_handles() {
    #[cfg(zmux_dev_checkout)]
    let _ = case("refused-before-sample");
    let mut passive = multipath();
    passive.multipath.steady_attachments = 2;
    passive.multipath.join_headroom = 0;
    let (listener, client, _server) = listener_sessions(ListenerConfig::default(), passive).await;
    let (a, b) = tokio::io::duplex(1 << 16);
    let (first, installed) = tokio::join!(
        client.add_pipe(PipeIo::new(a), PipeOptions::default()),
        listener.handle_pipe(PipeIo::new(b), PipeHint::default()),
    );
    installed.unwrap();
    let _first = first.unwrap();
    let (a, b) = tokio::io::duplex(1 << 16);
    let pipe = client
        .test_begin_join(PipeIo::new(a), &PipeOptions::default())
        .unwrap();
    let mut waiter = std::pin::pin!(pipe.wait_first_rtt());
    pending(waiter.as_mut()).await;
    assert!(
        listener
            .handle_pipe(PipeIo::new(b), PipeHint::default())
            .await
            .is_err()
    );
    assert!(matches!(
        waiter.await,
        Err(PipeError::Failed(PipeFailure::JoinRefused))
    ));
    assert!(matches!(
        pipe.wait_first_rtt().await,
        Err(PipeError::Failed(PipeFailure::JoinRefused))
    ));
    // A refusal holds the next join in backoff. Closing that attachment
    // before it sends anything is an orderly pipe end.
    #[cfg(zmux_dev_checkout)]
    let _ = case("orderly-close-before-sample");
    let (a, _b) = tokio::io::duplex(1 << 16);
    let deferred = client
        .test_begin_join(PipeIo::new(a), &PipeOptions::default())
        .unwrap();
    let mut before_close = std::pin::pin!(deferred.wait_first_rtt());
    pending(before_close.as_mut()).await;
    deferred.close().unwrap();
    assert!(matches!(before_close.await, Err(PipeError::UnknownPipe)));
    assert!(matches!(
        deferred.wait_first_rtt().await,
        Err(PipeError::UnknownPipe)
    ));
}
