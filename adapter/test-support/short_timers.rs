//! Service short data-path timers without turning scheduler pauses into
//! idle or stall events on loopback.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use zmux::{ClockDomain, MonotonicClock};

/// Pacing, coalescing and delayed ACKs through the maximum ACK delay.
const SHORT: Duration = Duration::from_millis(25);

pub(crate) fn domain() -> ClockDomain {
    ClockDomain::with_source(TransferClock {
        now: watch::Sender::new(Instant::now()),
        waits: Arc::default(),
    })
}

/// The deadlines waited for, each with the number of its waits.
type Waits = Arc<Mutex<BTreeMap<Instant, usize>>>;

struct TransferClock {
    now: watch::Sender<Instant>,
    waits: Waits,
}

struct Wait {
    waits: Waits,
    deadline: Instant,
}

impl Drop for Wait {
    fn drop(&mut self) {
        let mut waits = self.waits.lock().unwrap();
        let n = waits.get_mut(&self.deadline).unwrap();
        *n -= 1;
        if *n == 0 {
            waits.remove(&self.deadline);
        }
    }
}

impl MonotonicClock for TransferClock {
    fn now(&self) -> Instant {
        *self.now.borrow()
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let mut time = self.now.subscribe();
        *self.waits.lock().unwrap().entry(deadline).or_default() += 1;
        let wait = Wait {
            waits: self.waits.clone(),
            deadline,
        };
        Box::pin(async move {
            let _wait = wait;
            let _ = time.wait_for(|&now| now >= deadline).await;
        })
    }

    fn timer_registered(&self, _: Instant) {
        // Advance atomically at registration so simultaneous timers cannot
        // skip a wakeup or charge the same interval twice. A step can bring
        // a wait that was long when it was registered within reach, and its
        // session need not register again: look at every wait each time.
        let waits = self.waits.lock().unwrap();
        self.now.send_if_modified(|now| {
            let before = *now;
            for &deadline in waits.keys() {
                if deadline.saturating_duration_since(*now) > SHORT {
                    break;
                }
                *now = deadline.max(*now);
            }
            *now != before
        });
    }
}
