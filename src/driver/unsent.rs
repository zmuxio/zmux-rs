//! The carrier's unsent count: an optional query of the sending half of
//! each lane, which the drivers call without the core lock and hand to
//! the core under it. The core's `Q_p` is the bytes of the write calls in
//! progress plus this count.

use std::task::Poll;
use std::time::Instant;

use crate::proto::session::{LaneId, SessionCore as Core};

use super::tcp::PROBE_INTERVAL;

/// The query: bytes a write call took that the carrier has not transmitted
/// yet, `None` while it has no count.
pub(crate) type Unsent = Box<dyn Fn() -> Option<u64> + Send + Sync>;

/// A lane's unsent query, called at most every [`PROBE_INTERVAL`] in two
/// steps: [`UnsentQuery::query`] without the core lock, and
/// [`UnsentQuery::feed`] under it.
pub(crate) struct UnsentQuery {
    query: Unsent,
    /// When the next query is due.
    next: Instant,
    /// A completed query, including withdrawal.
    pending: Poll<Option<u64>>,
}

impl UnsentQuery {
    /// The first query is due at once.
    pub(crate) fn new(query: Unsent, now: Instant) -> Self {
        Self {
            query,
            next: now,
            pending: Poll::Pending,
        }
    }

    /// Step 1, without any lock: queries the carrier when due; whether it
    /// did.
    pub(crate) fn query(&mut self, now: Instant) -> bool {
        if now < self.next {
            return false;
        }
        self.next = now + PROBE_INTERVAL;
        self.pending = Poll::Ready((self.query)());
        true
    }

    /// Step 2, under the core lock: a count goes to the core.
    pub(crate) fn feed(&mut self, core: &mut Core, at: LaneId, now: Instant) {
        if let Poll::Ready(n) = std::mem::replace(&mut self.pending, Poll::Pending) {
            core.set_pipe_unsent(at, n, now);
        }
    }

    /// When the next query is due.
    #[cfg(feature = "tokio")]
    pub(crate) fn next_query(&self) -> Instant {
        self.next
    }
}

impl std::fmt::Debug for UnsentQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnsentQuery")
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

#[test]
fn skipped_probe_keeps_count_but_failed_probe_withdraws_it() {
    use crate::proto::session::{Config, PipeId, Role};
    use std::sync::atomic::{AtomicBool, Ordering};
    let now = Instant::now();
    let mut core = Core::new(Config::default(), Role::Client, None, now).unwrap();
    let id = PipeId(0);
    core.attach_pipe(id, crate::proto::record::Framing::ByteStream, now);
    let first = AtomicBool::new(true);
    let mut q = UnsentQuery::new(
        Box::new(move || first.swap(false, Ordering::Relaxed).then_some(42)),
        now,
    );
    assert!(q.query(now));
    q.feed(&mut core, id.into(), now);
    assert!(!q.query(now));
    q.feed(&mut core, id.into(), now);
    assert_eq!(
        core.pipe_stats(id)
            .unwrap()
            .send
            .as_ref()
            .unwrap()
            .bytes_queued
            .get(),
        Some(42)
    );
    let next = now + PROBE_INTERVAL;
    assert!(q.query(next));
    q.feed(&mut core, id.into(), next);
    assert_eq!(
        core.pipe_stats(id)
            .unwrap()
            .send
            .as_ref()
            .unwrap()
            .bytes_queued
            .get(),
        None
    );
}
