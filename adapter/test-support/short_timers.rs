//! Service short data-path timers without turning scheduler pauses into
//! idle or stall events on loopback.

use std::pin::Pin;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use zmux::{ClockDomain, MonotonicClock};

pub(crate) fn domain() -> ClockDomain {
    ClockDomain::with_source(TransferClock(watch::Sender::new(Instant::now())))
}

struct TransferClock(watch::Sender<Instant>);

impl MonotonicClock for TransferClock {
    fn now(&self) -> Instant {
        *self.0.borrow()
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let mut time = self.0.subscribe();
        Box::pin(async move {
            let _ = time.wait_for(|&now| now >= deadline).await;
        })
    }

    fn timer_registered(&self, deadline: Instant) {
        // Pacing, coalescing and delayed ACKs through the maximum ACK delay.
        // Advance atomically at registration so simultaneous timers cannot
        // skip a wakeup or charge the same interval twice.
        self.0.send_if_modified(|now| {
            let step = deadline.saturating_duration_since(*now);
            if step.is_zero() || step > Duration::from_millis(25) {
                return false;
            }
            *now = deadline;
            true
        });
    }
}
