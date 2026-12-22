//! Completion progress of a splice direction: one accumulator per
//! direction, the only source of the result's `bytes` and
//! `datagram_bytes`, and the optional observer it notifies.

use crate::atomic::AtomicU64;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use super::SpliceRoute;

/// A cumulative completion snapshot of one splice direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpliceProgress {
    /// The direction.
    pub route: SpliceRoute,
    /// Reliable payload completed, in the units of
    /// [`SpliceDirection::bytes`](super::SpliceDirection::bytes).
    pub bytes: u64,
    /// Datagram payload completed, in the units of
    /// [`SpliceDirection::datagram_bytes`](super::SpliceDirection::datagram_bytes).
    pub datagram_bytes: u64,
    /// The direction's one last notification: its values are the result's.
    pub is_final: bool,
}

/// Receives the completion progress of both directions of a splice
/// ([`SpliceOptions::progress`](super::SpliceOptions::progress)).
///
/// The observer runs synchronously on the task driving the splice, outside
/// session locks, after each completion with a nonzero increment and once
/// more with [`SpliceProgress::is_final`] at the direction's end. Calls of
/// one direction are in order and monotonic; the static splice drives both
/// directions in one task, so a blocking observer delays both. It should
/// only update local counters. A panic detaches it from that direction:
/// that call and all later ones, the final one included, are skipped.
#[derive(Clone)]
pub struct SpliceProgressSink(Arc<dyn Fn(SpliceProgress) + Send + Sync>);

impl SpliceProgressSink {
    /// Registers a short synchronous observer.
    pub fn new(observe: impl Fn(SpliceProgress) + Send + Sync + 'static) -> Self {
        Self(Arc::new(observe))
    }
}

impl fmt::Debug for SpliceProgressSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpliceProgressSink").finish_non_exhaustive()
    }
}

/// Counts made after a direction's final notification (a defect; test
/// builds panic instead).
static LATE: AtomicU64 = AtomicU64::new(0);

/// A direction's completion accumulator. It lives with the direction's
/// single owner task, where the reliable and datagram paths of the static
/// splice share it by reference: each field has one writer and the task
/// serializes every access, so relaxed loads and stores (plain moves) keep
/// the future `Send` without a lock or a read-modify-write.
pub(super) struct Progress<'a> {
    sink: Option<&'a SpliceProgressSink>,
    route: SpliceRoute,
    bytes: AtomicU64,
    datagram_bytes: AtomicU64,
    detached: AtomicBool,
    sealed: AtomicBool,
}

impl<'a> Progress<'a> {
    pub(super) fn new(route: SpliceRoute, sink: Option<&'a SpliceProgressSink>) -> Self {
        Self {
            sink,
            route,
            bytes: AtomicU64::new(0),
            datagram_bytes: AtomicU64::new(0),
            detached: AtomicBool::new(false),
            sealed: AtomicBool::new(false),
        }
    }

    pub(super) fn bytes(&self) -> u64 {
        self.bytes.load(Relaxed)
    }

    pub(super) fn datagram_bytes(&self) -> u64 {
        self.datagram_bytes.load(Relaxed)
    }

    /// Counts `n` completed reliable payload bytes.
    pub(super) fn add_bytes(&self, n: u64) {
        if n == 0 || self.late() {
            return;
        }
        self.bytes.store(self.bytes.load(Relaxed) + n, Relaxed);
        if self.sink.is_some() {
            self.notify(false);
        }
    }

    /// Counts a completed datagram of `n` payload bytes.
    pub(super) fn add_datagram(&self, n: u64) {
        if n == 0 || self.late() {
            return;
        }
        self.datagram_bytes
            .store(self.datagram_bytes.load(Relaxed) + n, Relaxed);
        if self.sink.is_some() {
            self.notify(false);
        }
    }

    /// Issues the final notification once and seals the accumulator.
    pub(super) fn finish(&self) {
        if self.sealed.load(Relaxed) {
            return;
        }
        self.sealed.store(true, Relaxed);
        if self.sink.is_some() {
            self.notify(true);
        }
    }

    fn late(&self) -> bool {
        let sealed = self.sealed.load(Relaxed);
        #[cfg(any(test, debug_assertions))]
        assert!(
            !sealed,
            "splice progress counted after its final notification"
        );
        if sealed {
            LATE.fetch_add(1, Relaxed);
        }
        sealed
    }

    fn notify(&self, is_final: bool) {
        let Some(SpliceProgressSink(observe)) = self.sink else {
            return;
        };
        if self.detached.load(Relaxed) {
            return;
        }
        let progress = SpliceProgress {
            route: self.route,
            bytes: self.bytes.load(Relaxed),
            datagram_bytes: self.datagram_bytes.load(Relaxed),
            is_final,
        };
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observe(progress))).is_err() {
            self.detached.store(true, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "after its final notification")]
    fn a_count_after_the_final_notification_fails_a_test_build() {
        let p = Progress::new(SpliceRoute::AtoB, None);
        p.add_bytes(1);
        p.finish();
        p.add_bytes(1);
    }

    #[test]
    fn the_final_notification_is_issued_once_without_an_increment() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = calls.clone();
        let sink = SpliceProgressSink::new(move |p| seen.lock().unwrap().push(p));
        let p = Progress::new(SpliceRoute::BtoA, Some(&sink));
        p.add_bytes(0);
        p.add_datagram(0);
        p.finish();
        p.finish();
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].is_final && calls[0].bytes == 0);
    }
}
