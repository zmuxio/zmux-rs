use super::*;

/// A limiter that only declares its burst; any use of it is a failure, and
/// `calls` counts the uses (`acquire`, `try_acquire`) before it panics.
struct DeclaredLimiter(Option<u64>, AtomicU64);

impl DeclaredLimiter {
    fn new(burst: Option<u64>) -> Self {
        Self(burst, AtomicU64::new(0))
    }
}

impl Limiter for DeclaredLimiter {
    fn max_burst_bytes(&self) -> Option<u64> {
        self.0
    }

    fn poll_acquire(
        &self,
        _: &mut Context<'_>,
        _: u64,
        _: u64,
    ) -> Poll<Result<u64, zmux::LimitError>> {
        self.1.fetch_add(1, Ordering::Relaxed);
        panic!("invalid installation invoked acquire")
    }

    fn try_acquire(&self, _: u64, _: u64) -> u64 {
        self.1.fetch_add(1, Ordering::Relaxed);
        panic!("invalid installation invoked try_acquire")
    }

    fn refund(&self, _: u64) {
        panic!("invalid installation invoked refund")
    }
}

#[test]
fn installation_requires_a_declared_burst() {
    common::paused(async {
        let hop = Hop::default().await;
        let (_a, ra, rb, _b) = prepared_hop(&hop).await;
        let mut options = ControlledSpliceOptions::default();
        options.forwarding.a_to_b = Some(Arc::new(DeclaredLimiter::new(None)));
        assert_eq!(
            zmux::helpers::start_splice(ra, rb, options).err(),
            Some(SpliceError::InvalidOptions)
        );
    });
}

/// A limiter whose first calls wait for the test, one hold per call in
/// order; later calls grant at once. `pending` lists the requests waiting.
struct HeldDatagramGrant {
    calls: AtomicU64,
    entered: tokio::sync::Notify,
    release: Mutex<std::collections::VecDeque<tokio::sync::oneshot::Receiver<()>>>,
    pending: Mutex<Vec<u64>>,
    affected: AtomicU64,
    refunded: tokio::sync::Notify,
}

impl HeldDatagramGrant {
    fn new(hold: tokio::sync::oneshot::Receiver<()>) -> Self {
        Self::holding([hold])
    }

    fn holding(holds: impl IntoIterator<Item = tokio::sync::oneshot::Receiver<()>>) -> Self {
        Self {
            calls: AtomicU64::new(0),
            entered: tokio::sync::Notify::new(),
            release: Mutex::new(holds.into_iter().collect()),
            pending: Mutex::new(Vec::new()),
            affected: AtomicU64::new(0),
            refunded: tokio::sync::Notify::new(),
        }
    }

    #[cfg(zmux_dev_checkout)]
    fn pending_requests(&self) -> Vec<u64> {
        self.pending.lock().unwrap().clone()
    }
}

impl Limiter for HeldDatagramGrant {
    fn max_burst_bytes(&self) -> Option<u64> {
        Some(u64::MAX)
    }

    fn poll_acquire(
        &self,
        _: &mut Context<'_>,
        _: u64,
        _: u64,
    ) -> Poll<Result<u64, zmux::LimitError>> {
        panic!("a datagram group requested a blocking grant")
    }

    fn try_acquire(&self, min: u64, max: u64) -> u64 {
        assert_eq!(min, max);
        self.calls.fetch_add(1, Ordering::Relaxed);
        let hold = self.release.lock().unwrap().pop_front();
        if hold.is_some() {
            self.pending.lock().unwrap().push(max);
        }
        self.entered.notify_one();
        if let Some(release) = hold {
            let _ = release.blocking_recv();
            self.pending.lock().unwrap().pop();
        }
        max
    }

    fn refund(&self, bytes: u64) {
        self.affected.fetch_add(bytes, Ordering::Relaxed);
        self.refunded.notify_one();
    }
}

#[test]
fn late_grant_refunds_after_owner_exit() {
    use zmux::helpers::{SpliceInjection, SpliceInjectionStatus, SpliceKind};

    multi_thread(async {
        let hop = Hop::default().await;
        let (release, hold) = tokio::sync::oneshot::channel();
        let limiter = Arc::new(HeldDatagramGrant::new(hold));
        let mut options = ControlledSpliceOptions::default();
        options.forwarding.a_to_b = Some(limiter.clone());
        let (control, relay, _a, _b) = controlled_hop(&hop, options, false).await;
        let receipt = control
            .a_to_b
            .inject(SpliceInjection {
                kind: SpliceKind::Datagram {
                    context: VarInt::ZERO,
                },
                payload: zmux::Chunk::from_static(b"abc"),
            })
            .await
            .unwrap();
        watchdog(10, "limiter entered", limiter.entered.notified()).await;
        control.abort(VarInt::ZERO);
        let disposition = watchdog(10, "cancelled receipt", receipt.disposition())
            .await
            .unwrap();
        assert_eq!(
            disposition.status,
            SpliceInjectionStatus::DirectionEnded(SpliceEnd::Cancelled(VarInt::ZERO))
        );
        let direction = watchdog(10, "splice ends while limiter is held", relay)
            .await
            .unwrap()
            .a_to_b;
        assert_eq!(direction.enqueued_items, 0);
        assert_eq!(limiter.affected.load(Ordering::Relaxed), 0);
        release.send(()).unwrap();
        watchdog(10, "late grant returned", limiter.refunded.notified()).await;
        assert_eq!(limiter.calls.load(Ordering::Relaxed), 1);
        assert_eq!(limiter.affected.load(Ordering::Relaxed), 3);
        assert_eq!(control.a_to_b.pre_admission_refunded_bytes(), 3);
    });
}

#[test]
fn mirror_copy_and_lease_limits_leave_forwarding_independent() {
    use zmux::helpers::{SpliceMirror, SpliceMirrorMode};

    common::paused(async {
        for mode in [SpliceMirrorMode::Copy, SpliceMirrorMode::Lease] {
            let hop = Hop::default().await;
            let (mirror, mut samples) = SpliceMirror::bounded(1, 1, 1, mode).unwrap();
            let mut options = ControlledSpliceOptions::default();
            options.a_to_b_mirror = Some(mirror);
            options.forwarding.chunk = 1;
            let (control, relay, (mut a, _reverse_a), (_b, mut read)) =
                controlled_hop(&hop, options, false).await;
            a.write_all(b"ab").await.unwrap();
            assert_eq!(
                watchdog(10, "mirror-independent output", read_n(&mut read, 2)).await,
                b"ab"
            );
            let copying = matches!(mode, SpliceMirrorMode::Copy);
            if copying {
                let sample = watchdog(10, "one sampled byte", samples.recv())
                    .await
                    .unwrap();
                assert_eq!(&*sample.prefix, b"a");
            }
            control.abort(VarInt::ZERO);
            let result = watchdog(10, "splice result", relay).await.unwrap().a_to_b;
            assert_eq!(result.mirror_misses, if copying { 1 } else { 2 });
            assert_eq!(result.mirror_copy_bytes, u64::from(copying));
            assert!(samples.recv().await.is_none());
        }
    });
}

#[test]
fn injected_reliable_group_rechecks_direction_capacity_after_expansion() {
    use zmux::helpers::{
        SpliceBudget, SpliceDecision, SpliceInjection, SpliceInjectionStatus, SpliceKind,
        SpliceWait,
    };

    common::paused(async {
        let hop = Hop::default().await;
        let mut options = ControlledSpliceOptions::default();
        options.limits.queue_items = 1;
        options.a_to_b_hooks.stream.push(Arc::new(|unit| {
            unit.write(1, |out| out[0] = b'a')?;
            unit.write(1, |out| out[0] = b'b')?;
            Ok(SpliceDecision::Replace(SpliceWait::default()))
        }));
        let (control, relay, _a, (_b, mut read)) = controlled_hop(&hop, options, false).await;
        let receipt = control
            .a_to_b
            .inject(SpliceInjection {
                kind: SpliceKind::Stream,
                payload: zmux::Chunk::from_static(b"z"),
            })
            .await
            .unwrap();
        let outcome = watchdog(10, "injected group disposition", receipt.disposition())
            .await
            .unwrap();
        assert_eq!(
            outcome.status,
            SpliceInjectionStatus::DirectionEnded(SpliceEnd::HookFailed)
        );
        assert_eq!(outcome.accepted_bytes, 0);
        assert_eq!(read_until_end(&mut read).await.0, [] as [u8; 0]);
        control.abort(VarInt::ZERO);
        let result = watchdog(10, "splice result", relay).await.unwrap().a_to_b;
        assert_eq!(result.cause, Some(SpliceBudget));
        assert_eq!(result.enqueued_items, 0);
    });
}

#[cfg(zmux_dev_checkout)]
include!("../splice_contract/vectors.rs");

mod contract_cases {
    use super::*;

    #[test]
    fn splice_record_datagrams_count_the_first_logical_handoff() {
        common::paused(async {
            let hop = Hop::default().await;
            let limiter = Arc::new(Count::default());
            let mut opts = ControlledSpliceOptions::default();
            opts.forwarding.a_to_b = Some(limiter.clone());
            let (control, relay, (source, _source_recv), (_destination_send, destination)) =
                controlled_hop(&hop, opts, true).await;
            for payload in [Bytes::from_static(b"ab"), Bytes::from_static(b"cde")] {
                source
                    .try_send_datagram(0, payload.clone(), zmux::DatagramSendOptions::default())
                    .unwrap();
                assert_eq!(
                    watchdog(10, "record datagram", destination.receive_datagram())
                        .await
                        .unwrap()
                        .payload,
                    payload
                );
            }
            let tally = control.a_to_b.handoffs();
            eventually(10, "record settlement", || tally.get().record_count == 2).await;
            let settled = tally.get();
            assert_eq!(settled.accepted_bytes, 5);
            assert_eq!(settled.first_carrier_bytes, 5);
            assert_eq!(settled.pending_bytes, 0);
            assert_eq!(settled.native_count, 0);
            assert_eq!(
                hop.rb
                    .observation()
                    .datagram_stats()
                    .record
                    .replicas_accepted,
                0
            );
            assert_eq!(limiter.0.load(Ordering::Relaxed), 5);
            control.abort(VarInt::ZERO);
            watchdog(10, "splice result", relay).await.unwrap();
        });
    }

    #[cfg(zmux_dev_checkout)]
    include!("../splice_contract/cases.rs");
}
