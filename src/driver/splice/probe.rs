//! Observation points of one splice direction for the host-contract fixtures.
//!
//! Without `test-hooks` every method is empty and [`Probe`] is zero-sized, so
//! the relay calls them unconditionally. With it, the relay records what the
//! fixtures assert (counters, peaks and gauges refreshed when the relay idles)
//! and [`SpliceFixtureView`] reads it back.

#[cfg(feature = "test-hooks")]
mod on {
    use crate::atomic::AtomicU64;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    use std::sync::{Arc, OnceLock};

    use tokio::sync::Semaphore;

    /// Gauges the relay refreshes each time it idles.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(in crate::driver::splice) struct Gauges {
        pub(in crate::driver::splice) delayed_items: usize,
        pub(in crate::driver::splice) fallback_groups: usize,
        pub(in crate::driver::splice) queued_root_bytes: usize,
        pub(in crate::driver::splice) live_group_roots: usize,
        pub(in crate::driver::splice) reserved_bytes: u64,
        pub(in crate::driver::splice) dropped_expired: u64,
        pub(in crate::driver::splice) capsule_count: u64,
    }

    #[derive(Debug, Default)]
    struct State {
        source_batches: AtomicU64,
        control_reads: AtomicU64,
        queue_full: AtomicU64,
        refused: AtomicU64,
        hook_calls: AtomicU64,
        timers_armed: AtomicU64,
        mirror_misses: AtomicU64,
        group_peak_root_bytes: AtomicUsize,
        output_payload_descriptors: AtomicUsize,
        delayed_items: AtomicUsize,
        fallback_groups: AtomicUsize,
        queued_root_bytes: AtomicUsize,
        live_group_roots: AtomicUsize,
        reserved_bytes: AtomicU64,
        dropped_expired: AtomicU64,
        capsule_count: AtomicU64,
        hold_injections: AtomicBool,
        held_injections: AtomicUsize,
        datagram_slots: OnceLock<(Arc<Semaphore>, usize)>,
    }

    /// Bytes the limiter granted that no one has adopted yet: published by a
    /// worker and still waiting for the relay.
    #[derive(Clone, Debug, Default)]
    pub(in crate::driver::splice) struct Inflight(Arc<AtomicU64>);

    impl Inflight {
        #[cfg(test)]
        pub(in crate::driver::splice) fn new() -> Self {
            Self::default()
        }

        pub(in crate::driver::splice) fn add(&self, bytes: u64) {
            self.0.fetch_add(bytes, Relaxed);
        }

        pub(in crate::driver::splice) fn sub(&self, bytes: u64) {
            self.0.fetch_sub(bytes, Relaxed);
        }
    }

    #[derive(Clone, Debug, Default)]
    pub(in crate::driver::splice) struct Probe(Arc<State>, Inflight);

    impl Probe {
        pub(in crate::driver::splice) fn new() -> Self {
            Self::default()
        }

        pub(in crate::driver::splice) fn source_batch(&self) {
            self.0.source_batches.fetch_add(1, Relaxed);
            self.0.control_reads.fetch_add(1, Relaxed);
        }

        pub(in crate::driver::splice) fn queue_full(&self) {
            self.0.queue_full.fetch_add(1, Relaxed);
        }

        pub(in crate::driver::splice) fn limiter_refused(&self) {
            self.0.refused.fetch_add(1, Relaxed);
        }

        pub(in crate::driver::splice) fn hook_called(&self) {
            self.0.hook_calls.fetch_add(1, Relaxed);
        }

        pub(in crate::driver::splice) fn timer_armed(&self) {
            self.0.timers_armed.fetch_add(1, Relaxed);
        }

        pub(in crate::driver::splice) fn mirror_missed(&self) {
            self.0.mirror_misses.fetch_add(1, Relaxed);
        }

        /// Distinct root bytes a hook step held, input and output together.
        pub(in crate::driver::splice) fn group_roots(&self, bytes: usize) {
            self.0.group_peak_root_bytes.fetch_max(bytes, Relaxed);
        }

        /// Payload descriptors of the last group a chain produced.
        pub(in crate::driver::splice) fn descriptors(&self, count: usize) {
            self.0.output_payload_descriptors.store(count, Relaxed);
        }

        pub(in crate::driver::splice) fn gauges(&self, gauges: Gauges) {
            self.0.delayed_items.store(gauges.delayed_items, Relaxed);
            self.0
                .fallback_groups
                .store(gauges.fallback_groups, Relaxed);
            self.0
                .queued_root_bytes
                .store(gauges.queued_root_bytes, Relaxed);
            self.0
                .live_group_roots
                .store(gauges.live_group_roots, Relaxed);
            self.0.reserved_bytes.store(gauges.reserved_bytes, Relaxed);
            self.0
                .dropped_expired
                .store(gauges.dropped_expired, Relaxed);
            self.0.capsule_count.store(gauges.capsule_count, Relaxed);
        }

        pub(in crate::driver::splice) fn watch_datagram_slots(
            &self,
            slots: &Arc<Semaphore>,
            total: usize,
        ) {
            let _ = self.0.datagram_slots.set((slots.clone(), total));
        }

        pub(in crate::driver::splice) fn holding_injections(&self) -> bool {
            self.0.hold_injections.load(Relaxed)
        }

        pub(in crate::driver::splice) fn set_holding_injections(&self, hold: bool) {
            self.0.hold_injections.store(hold, Relaxed);
        }

        pub(in crate::driver::splice) fn held_injections(&self, count: usize) {
            self.0.held_injections.store(count, Relaxed);
        }

        pub(in crate::driver::splice) fn inflight(&self) -> Inflight {
            self.1.clone()
        }

        pub(in crate::driver::splice) fn view(&self) -> super::SpliceFixtureView {
            let s = &*self.0;
            super::SpliceFixtureView {
                source_read_batches: s.source_batches.load(Relaxed),
                boundary_control_reads: s.control_reads.load(Relaxed),
                dropped_queue_full: s.queue_full.load(Relaxed),
                dropped_limiter: s.refused.load(Relaxed),
                hook_calls: s.hook_calls.load(Relaxed),
                hook_timers_armed: s.timers_armed.load(Relaxed),
                mirror_misses: s.mirror_misses.load(Relaxed),
                group_peak_root_bytes: s.group_peak_root_bytes.load(Relaxed),
                output_payload_descriptors: s.output_payload_descriptors.load(Relaxed),
                delayed_items: s.delayed_items.load(Relaxed),
                fallback_fifo_groups: s.fallback_groups.load(Relaxed),
                queued_root_bytes: s.queued_root_bytes.load(Relaxed),
                live_group_roots: s.live_group_roots.load(Relaxed),
                dropped_expired: s.dropped_expired.load(Relaxed),
                capsule_count: s.capsule_count.load(Relaxed),
                reserved_bytes: s.reserved_bytes.load(Relaxed) + self.1.0.load(Relaxed),
                held_injection_commands: s.held_injections.load(Relaxed),
                datagram_cleanup_slots_in_use: s
                    .datagram_slots
                    .get()
                    .map_or(0, |(slots, total)| total - slots.available_permits()),
            }
        }
    }
}

#[cfg(not(feature = "test-hooks"))]
mod on {
    #[derive(Clone, Debug, Default)]
    pub(in crate::driver::splice) struct Inflight;

    #[allow(
        clippy::unused_self,
        reason = "the twin of the test-hooks type, which reads its state"
    )]
    impl Inflight {
        #[cfg(test)]
        pub(in crate::driver::splice) fn new() -> Self {
            Self
        }

        pub(in crate::driver::splice) fn add(&self, _: u64) {}
        pub(in crate::driver::splice) fn sub(&self, _: u64) {}
    }

    #[derive(Clone, Debug, Default)]
    pub(in crate::driver::splice) struct Probe;

    #[allow(
        clippy::unused_self,
        reason = "the twin of the test-hooks type, which reads its state"
    )]
    impl Probe {
        pub(in crate::driver::splice) fn new() -> Self {
            Self
        }

        pub(in crate::driver::splice) fn inflight(&self) -> Inflight {
            Inflight
        }

        pub(in crate::driver::splice) fn source_batch(&self) {}
        pub(in crate::driver::splice) fn queue_full(&self) {}
        pub(in crate::driver::splice) fn limiter_refused(&self) {}
        pub(in crate::driver::splice) fn hook_called(&self) {}
        pub(in crate::driver::splice) fn timer_armed(&self) {}
        pub(in crate::driver::splice) fn mirror_missed(&self) {}
        pub(in crate::driver::splice) fn descriptors(&self, _: usize) {}
    }
}

#[cfg(feature = "test-hooks")]
pub(super) use on::Gauges;
pub(super) use on::{Inflight, Probe};

/// What a fixture can read of one direction while it runs.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpliceFixtureView {
    /// Source read batches started.
    pub source_read_batches: u64,
    /// Atomic reads of the control generation, one per batch.
    pub boundary_control_reads: u64,
    /// Datagram groups discarded because the queue was full.
    pub dropped_queue_full: u64,
    /// Datagram groups discarded by the limiter.
    pub dropped_limiter: u64,
    /// Hook invocations, counting each step of a chain.
    pub hook_calls: u64,
    /// Clock waits armed for readiness or expiry.
    pub hook_timers_armed: u64,
    /// Samples the mirror could not take.
    pub mirror_misses: u64,
    /// The most distinct root bytes one hook step held.
    pub group_peak_root_bytes: usize,
    /// Payload descriptors of the last group a chain produced.
    pub output_payload_descriptors: usize,
    /// Datagram groups waiting in the delayed queue.
    pub delayed_items: usize,
    /// Reliable groups that are datagrams carried as capsules.
    pub fallback_fifo_groups: usize,
    /// Distinct root bytes charged to the queue bound.
    pub queued_root_bytes: usize,
    /// Distinct roots held by any group.
    pub live_group_roots: usize,
    /// Datagram groups that expired before publication.
    pub dropped_expired: u64,
    /// Complete capsules the target stream accepted.
    pub capsule_count: u64,
    /// Limiter grants held by groups and the writer, not yet handed to the
    /// carrier; the fixture's `reserved_bytes` adds the handoffs still pending.
    pub reserved_bytes: u64,
    /// Injection commands parked before admission.
    pub held_injection_commands: usize,
    /// Datagram cleanup slots held by in-flight limiter requests.
    pub datagram_cleanup_slots_in_use: usize,
}
