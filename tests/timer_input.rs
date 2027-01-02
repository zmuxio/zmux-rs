//! Input that becomes ready between the read poll and the timer verdict.
#[path = "common/clock.rs"]
mod clock;

use clock::ManualClock;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncRead, BufReader, DuplexStream, ReadBuf, ReadHalf};
use zmux::{ClockDomain, Config, MonotonicClock, PipeIo, Session};

struct Paused {
    reader: BufReader<ReadHalf<DuplexStream>>,
    armed: Arc<AtomicBool>,
    clock: ManualClock,
}

impl AsyncRead for Paused {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.armed.load(Ordering::Relaxed) {
            std::task::ready!(Pin::new(&mut self.reader).poll_fill_buf(cx))?;
            // The last poll saw no input. The reply arrives during a pause
            // before the driver takes the core lock.
            self.armed.store(false, Ordering::Relaxed);
            self.clock.advance(Duration::from_secs(3600));
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

#[tokio::test]
async fn timer_reads_reply_after_pause() {
    let (clock, domain) = ManualClock::domain(Duration::ZERO);
    let (a, b) = tokio::io::duplex(4096);
    let (r, w) = tokio::io::split(a);
    let armed = Arc::new(AtomicBool::new(false));
    let reader = Paused {
        reader: BufReader::new(r),
        armed: armed.clone(),
        clock,
    };
    let mut config = Config::default();
    config.runtime.clock_domain = domain;
    let (client, server) = tokio::join!(
        Session::start(PipeIo::from_halves(reader, w), zmux::Role::Client, config),
        Session::start(PipeIo::new(b), zmux::Role::Server, Config::default())
    );
    let (client, server) = (client.unwrap(), server.unwrap());
    client.observation().ping().await.unwrap();
    armed.store(true, Ordering::Relaxed);
    client.observation().ping().await.unwrap();
    assert!(!armed.load(Ordering::Relaxed));
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    let _ = server.close(zmux::VarInt::ZERO, b"").await;
}
