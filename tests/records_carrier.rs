//! A message-framed carrier with the tokio driver: the
//! application's write-through writes whole messages, which may pass its
//! byte budget (a regression: the budget arithmetic underflowed).

#![allow(
    clippy::cast_possible_truncation,
    reason = "test and bench values are small and bounded; checked conversions would only add noise"
)]

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[path = "common/budgets.rs"]
mod budgets;
use zmux::{Config, PipeIo, Session};

/// One direction of an in-memory message pipe.
#[derive(Default)]
struct Queue {
    messages: VecDeque<Vec<u8>>,
    reader: Option<Waker>,
    closed: bool,
}

/// One end: writes become messages of the peer's queue; reads return one
/// whole message each.
struct End {
    rx: Arc<Mutex<Queue>>,
    tx: Arc<Mutex<Queue>>,
}

fn pair() -> (End, End) {
    let a = Arc::new(Mutex::new(Queue::default()));
    let b = Arc::new(Mutex::new(Queue::default()));
    (
        End {
            rx: a.clone(),
            tx: b.clone(),
        },
        End { rx: b, tx: a },
    )
}

impl AsyncRead for End {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut q = self.rx.lock().unwrap();
        match q.messages.pop_front() {
            Some(m) => {
                assert!(m.len() <= buf.remaining(), "a message must fit");
                buf.put_slice(&m);
                Poll::Ready(Ok(()))
            }
            None if q.closed => Poll::Ready(Ok(())),
            None => {
                q.reader = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for End {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut q = self.tx.lock().unwrap();
        q.messages.push_back(buf.to_vec());
        if let Some(w) = q.reader.take() {
            w.wake();
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut q = self.tx.lock().unwrap();
        q.closed = true;
        if let Some(w) = q.reader.take() {
            w.wake();
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn write_through_on_a_message_carrier() {
    let (a, b) = pair();
    let server = tokio::spawn(async move {
        Session::start(
            PipeIo::new(b).records(),
            zmux::Role::Server,
            Config::default(),
        )
        .await
    });
    let client = Session::start(
        PipeIo::new(a).records(),
        zmux::Role::Client,
        Config::default(),
    )
    .await
    .unwrap();
    let server = server.await.unwrap().unwrap();
    let data: Vec<u8> = (0..4 << 20).map(|i: u32| (i * 7) as u8).collect();
    let expect = data.clone();
    let writer = tokio::spawn(async move {
        let (mut send, _r) = client.open_bi(None).await.unwrap();
        // Writes of many records each: every write-through takes whole
        // messages past its budget.
        for c in data.chunks(256 * 1024) {
            send.write_all(c).await.unwrap();
        }
        send.finish().unwrap();
        client
    });
    let (_s, mut recv) = server.accept_bi().await.unwrap();
    let got = recv.read_to_end(8 << 20).await.unwrap();
    assert_eq!(got, expect);
    let _ = writer.await.unwrap().close(zmux::VarInt::ZERO, b"").await;
}

/// A writer that takes batches of messages, counting its calls.
struct BatchWriter {
    tx: Arc<Mutex<Queue>>,
    calls: Arc<Mutex<Vec<usize>>>,
}

impl zmux::adapter::ChunkWrite for BatchWriter {
    fn poll_write_chunks(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        chunks: &mut [zmux::Chunk],
    ) -> Poll<io::Result<usize>> {
        // A committed cover gets its own identified message receipt.
        let mut bytes = Vec::new();
        for chunk in chunks {
            bytes.extend_from_slice(chunk);
            chunk.clear();
        }
        self.poll_write_message_batch(cx, &mut [zmux::Chunk::from(bytes)])
    }

    fn takes_message_batches(&self) -> bool {
        true
    }

    fn poll_write_message_batch(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        messages: &mut [zmux::Chunk],
    ) -> Poll<io::Result<usize>> {
        self.calls.lock().unwrap().push(messages.len());
        let mut q = self.tx.lock().unwrap();
        let mut n = 0;
        for m in messages.iter_mut() {
            n += m.len();
            q.messages.push_back(m.to_vec());
            m.clear();
        }
        if let Some(w) = q.reader.take() {
            w.wake();
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// An output batch of several records is one call on a carrier that takes
/// batches, and arrives as those messages.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_of_messages_is_one_write_call() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let (a, b) = pair();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let writer = BatchWriter {
            tx: a.tx.clone(),
            calls: calls.clone(),
        };
        let io = PipeIo::from_chunk_halves(a, writer).records();
        let server = tokio::spawn(async move {
            Session::start(
                PipeIo::new(b).records(),
                zmux::Role::Server,
                Config::default(),
            )
            .await
        });
        let client = Session::start(io, zmux::Role::Client, Config::default())
            .await
            .unwrap();
        let server = server.await.unwrap().unwrap();
        let data = vec![9u8; 1 << 20];
        let (mut send, _r) = client.open_bi(None).await.unwrap();
        let expect = data.clone();
        let w = tokio::spawn(async move {
            send.write_all(&data).await.unwrap();
            send.finish().unwrap();
        });
        let (_s, mut recv) = server.accept_bi().await.unwrap();
        assert_eq!(recv.read_to_end(2 << 20).await.unwrap(), expect);
        w.await.unwrap();
        {
            // Released before the close: the carrier's writes take it.
            let calls = calls.lock().unwrap();
            assert!(!calls.is_empty());
            assert!(
                calls.iter().any(|&n| n > 1),
                "no call held several messages: {calls:?}"
            );
        }
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn split_stream_messages_settle_from_the_carrier_batch_receipt() {
    use zmux::shaping::{Caps, RecordPlan, RecordView, ShapedPipe, Shaper};
    struct Cut;
    impl Shaper for Cut {
        fn capabilities(&self) -> Caps {
            Caps::PLAN
        }
        fn sample_record(&mut self, v: &RecordView) -> RecordPlan {
            let mut p = RecordPlan::default();
            if v.seq == 0 {
                p.max_len = 100;
                p.flush = true;
            }
            p
        }
    }
    let (a, b) = pair();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let writer = BatchWriter {
        tx: a.tx.clone(),
        calls: calls.clone(),
    };
    let io = PipeIo::from_chunk_halves(a, writer)
        .records()
        .with_write_overhead(7);
    let (client, server) = tokio::join!(
        Session::start(io, zmux::Role::Client, Config::default()),
        Session::start(
            PipeIo::new(b).records(),
            zmux::Role::Server,
            Config::default()
        )
    );
    let (client, server) = (client.unwrap(), server.unwrap());
    let (mut send, _recv) = client.open_bi(None).await.unwrap();
    send.write_all(b"x").await.unwrap();
    let (_send, mut recv) = server.accept_bi().await.unwrap();
    assert_eq!(recv.read(&mut [0; 1]).await.unwrap(), Some(1));
    calls.lock().unwrap().clear();
    client
        .shaping()
        .set_shaper(
            Some(Arc::new(|_: &ShapedPipe| {
                Some(Box::new(Cut) as Box<dyn Shaper>)
            })),
            None,
        )
        .unwrap();
    let data = vec![9; 6000];
    send.write_all(&data).await.unwrap();
    let mut got = vec![0; 6000];
    recv.read_exact(&mut got).await.unwrap();
    assert_eq!(got, data);
    let stats = client.shaping().stats();
    let messages = calls.lock().unwrap().clone();
    assert_eq!(messages, [2]);
    assert_eq!(stats.record_splits, 1);
    assert_eq!(budgets::consumed(&stats, "ongoing"), 6 + 7); // continuation header and message envelope
}

#[tokio::test]
async fn frozen_message_cover_after_the_carrier_takes_the_prefix() {
    use std::time::Duration;
    use zmux::shaping::{
        Balance, Caps, Injection, InjectionAmount, Placement, RecordPlan, RecordView, ShapedPipe,
        Shaper, ShapingBudget,
    };
    struct Delayed;
    impl Shaper for Delayed {
        fn capabilities(&self) -> Caps {
            Caps::PLAN
        }
        fn sample_record(&mut self, view: &RecordView) -> RecordPlan {
            let mut p = RecordPlan::default();
            match view.seq {
                0 => p.max_len = 100,
                1 => {
                    p.delay = Duration::from_secs(3600);
                    p.effects.inject = Some(Some(Injection::new(
                        1,
                        view.now,
                        InjectionAmount::Len(10),
                        Placement::Standalone,
                    )));
                }
                _ => {}
            }
            p
        }
    }
    for (replace, sealed) in [(true, false), (false, false), (true, true), (false, true)] {
        let (a, b) = pair();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let writer = BatchWriter {
            tx: a.tx.clone(),
            calls: calls.clone(),
        };
        let mut client_io = PipeIo::from_chunk_halves(a, writer).records();
        let mut server_io = PipeIo::new(b).records();
        if sealed {
            use zmux::__private::seal::{Opener, Sealer, aes_256_gcm};
            let protect = |io: PipeIo, send: u8, recv: u8| {
                io.seal_records(
                    Sealer::new(aes_256_gcm(), vec![send; 32]),
                    Opener::new(aes_256_gcm(), vec![recv; 32]),
                )
            };
            client_io = protect(client_io, 1, 2);
            server_io = protect(server_io, 2, 1);
        }
        let (client, server) = tokio::join!(
            Session::start(client_io, zmux::Role::Client, Config::default()),
            Session::start(server_io, zmux::Role::Server, Config::default())
        );
        let (client, server) = (client.unwrap(), server.unwrap());
        let (mut send, _r) = client.open_bi(None).await.unwrap();
        send.write_all(b"x").await.unwrap();
        let (_s, mut recv) = server.accept_bi().await.unwrap();
        recv.read_exact(&mut [0; 1]).await.unwrap();
        calls.lock().unwrap().clear();
        client
            .shaping()
            .set_shaper(
                Some(Arc::new(|_: &ShapedPipe| {
                    Some(Box::new(Delayed) as Box<dyn Shaper>)
                })),
                Some(ShapingBudget::new(move || {
                    budgets::window_with_cover(
                        (10, 0, 100, Duration::from_secs(3600)),
                        Balance::new(100, 100),
                    )
                })),
            )
            .unwrap();
        send.write_all(&[9; 200]).await.unwrap();
        let mut got = [0; 200];
        let n = recv.read(&mut got).await.unwrap().unwrap();
        assert!(n > 0 && n < got.len());
        assert_eq!(*calls.lock().unwrap(), [1]);
        let frozen = client.shaping().stats();
        assert_eq!(
            (
                budgets::consumed(&frozen, "cover"),
                frozen.injection_accepted_bytes
            ),
            (0, 0)
        );
        assert!(budgets::reading(&frozen, "ongoing").reserved_bytes >= 10);
        if replace {
            client.shaping().set_shaper(None, None).unwrap();
        } else {
            let mut limits = client.shaping().limits();
            limits.max_added_delay = Some(Duration::ZERO);
            budgets::local_window(&mut limits, 10, 0, 100);
            client.shaping().set_limits(limits).unwrap();
        }
        recv.read_exact(&mut got[n..]).await.unwrap();
        assert_eq!(got, [9; 200]);
        assert_eq!(
            &*calls.lock().unwrap(),
            if replace { &[1, 1][..] } else { &[1, 1, 1][..] }
        );
        let final_stats = client.shaping().stats();
        assert_eq!(
            (
                budgets::consumed(&final_stats, "cover"),
                final_stats.injection_sent_bytes
            ),
            if replace {
                (0, 0)
            } else {
                (10 + u64::from(sealed) * 16, 10)
            }
        );
        if sealed {
            send.write_all(b"next").await.unwrap();
            let mut next = [0; 4];
            recv.read_exact(&mut next).await.unwrap();
            assert_eq!(&next, b"next");
        }
    }
}
