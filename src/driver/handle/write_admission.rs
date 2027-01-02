//! Replay the host-supplied block and descriptor prices against the write
//! ledger. The current-thread runtime holds dispatch during each script.

use super::WriteReservation;
use crate::driver::fixture;
use crate::proto::memory::{BudgetWait, OwnUse};
use crate::proto::memory::{CopyBlocks, Ledger, Reservation};
use crate::proto::session::WriteInput;
use crate::{Attribution, Chunk, Config, MemoryBudget, PipeIo, SendStream, Session, WriteOptions};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Wake, Waker};

#[derive(Default)]
struct Signal(AtomicBool);
impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

struct Operation {
    signal: Arc<Signal>,
    ticket: Option<Arc<BudgetWait>>,
    whole: Option<u64>,
    epoch: u64,
}

impl Operation {
    fn poll(&mut self, writer: &mut Writer<'_>, ceiling: u64) -> Value {
        let domain = &writer.domain.clone();
        let need = writer.blocks.cost(self.whole.unwrap_or(1));
        let waker = Waker::from(self.signal.clone());
        loop {
            self.epoch = domain.release_epoch();
            if let Some(n) = self.whole {
                if let Some(grant) =
                    BudgetWait::attempt(self.ticket.as_deref(), || writer.reserve(n, n))
                {
                    return json!({"written":grant.commit_copy(&vec![1;usize::try_from(n).unwrap()])});
                }
            } else {
                let room = writer.room();
                if room > 0 {
                    return json!({"room":room});
                }
                if ceiling < need {
                    return json!({"outcome":"impossible"});
                }
            }
            if !domain.watch(
                self.epoch,
                need,
                &mut self.ticket,
                &waker,
                self.whole.is_none(),
                OwnUse::Claim,
            ) {
                return json!({"pending":true});
            }
        }
    }
}

struct Writer<'a> {
    send: &'a SendStream,
    domain: Arc<Ledger>,
    blocks: CopyBlocks,
    hold: Reservation,
    prepaid: Option<Reservation>,
    root: Option<Chunk>,
    descriptor: u64,
    descriptors: Vec<Reservation>,
    pending: Option<(String, usize)>,
    results: HashMap<String, Value>,
    grant: Option<WriteReservation>,
    calls: usize,
}

impl<'a> Writer<'a> {
    fn new(send: &'a SendStream, setup: &Value) -> Self {
        let domain = send.conn.lock().core.write_domain().unwrap().clone();
        // The script prices the room of the budget alone.
        domain.set_own_size(0);
        let block = setup["copy_block_bytes"].as_u64().unwrap_or(1);
        let tail = setup["tail_bytes"].as_u64().unwrap_or_default();
        let root = setup["funded_capacity_bytes"].as_u64().map(|size| {
            // Prepay the native directory. Only the supplied per-view price
            // remains outstanding on this carrier.
            send.conn.lock().core.prepay_write_index(send.key);
            let input = Chunk::from(vec![7; usize::try_from(size).unwrap()]);
            domain
                .write_funding()
                .issue(0, Some(&input), Attribution::Core, 0)
                .unwrap()
                .1
                .unwrap()
        });
        let prepaid = (setup["other_costs"] == "prepaid" && root.is_none()).then(|| {
            let plan = send
                .conn
                .lock()
                .core
                .lease_peak(
                    send.key,
                    1,
                    0,
                    Attribution::Core,
                    1,
                    domain.write_funding().quote(None),
                )
                .unwrap();
            domain.reserve(plan.peak - 1 + tail).unwrap()
        });
        let hold = domain
            .reserve(setup["releasable_hold_bytes"].as_u64().unwrap_or_default())
            .unwrap();
        Self {
            send,
            domain,
            blocks: CopyBlocks {
                tail,
                block,
                price: block,
            },
            hold,
            prepaid,
            root,
            descriptor: setup["descriptor_bytes"].as_u64().unwrap_or_default(),
            descriptors: Vec::new(),
            pending: None,
            results: HashMap::new(),
            grant: None,
            calls: 0,
        }
    }

    fn room(&self) -> u64 {
        let st = self.send.conn.lock();
        let max = st.core.write_observation(self.send.key).2;
        self.blocks.room(self.domain.write_funding().room(), max)
    }

    fn reserve(&mut self, max: u64, min: u64) -> Option<WriteReservation> {
        let mut st = self.send.conn.lock();
        let key = self.send.key;
        self.calls += 1;
        let mut request = WriteInput {
            plan: crate::proto::memory::WritePlan::default(),
            view: None,
            block: self.blocks.block,
            prepaid: self.prepaid.as_mut(),
        };
        let paid = match st.core.reserve_write(
            key,
            usize::try_from(min).unwrap()..=usize::try_from(max).unwrap(),
            0,
            Attribution::Core,
            1,
            &mut request,
        ) {
            Ok(grant) => grant,
            Err(crate::ReserveError::Exhausted) => return None,
            Err(error) => panic!("unexpected reservation failure: {error}"),
        };
        drop(st);
        Some(WriteReservation::from_grant(
            &self.send.conn.0,
            key,
            0,
            Attribution::Core,
            1,
            paid,
        ))
    }

    fn quiesce(&mut self) {
        let Some((id, n)) = self.pending.take() else {
            return;
        };
        let view = self.root.as_ref().unwrap().slice(..n);
        let Some((descriptor, paid)) =
            self.domain
                .write_funding()
                .issue(self.descriptor, Some(&view), Attribution::Core, 0)
        else {
            self.results.insert(id.clone(), json!({"pending": true}));
            self.pending = Some((id, n));
            return;
        };
        self.descriptors.push(descriptor);
        let grant = self
            .send
            .try_reserve_chunk(
                &paid.unwrap(),
                0,
                Attribution::Core,
                &WriteOptions::default(),
            )
            .unwrap();
        self.results
            .insert(id, json!({"written":grant.commit_chunk(view)}));
    }

    fn call(&mut self, step: &fixture::Step) -> fixture::Result {
        let args = &step.args;
        let id = || args["id"].as_str().unwrap().to_owned();
        let bytes = || usize::try_from(args["bytes"].as_u64().unwrap()).unwrap();
        match step.action() {
            "try_write_copy" => {
                let n = self
                    .reserve(args["bytes"].as_u64().unwrap(), 1)
                    .map_or(0, |grant| grant.commit_copy(&vec![0; bytes()]));
                self.results.insert(id(), json!({"written":n}));
            }
            "write_shared" => self.pending = Some((id(), bytes())),
            "release_hold" => assert!(
                self.hold
                    .resize(self.hold.bytes() - args["bytes"].as_u64().unwrap())
            ),
            "reserve_prefix" => {
                let before = self.calls;
                self.grant =
                    self.reserve(args["max"].as_u64().unwrap(), args["min"].as_u64().unwrap());
                let result = self.grant.as_ref().map_or_else(
                    || json!({"outcome":"temporarily_short","core_calls":self.calls - before}),
                    |g| json!({"length":g.len(),"core_calls":self.calls - before}),
                );
                self.results.insert(id(), result);
            }
            "commit" => {
                assert_eq!(
                    self.grant.take().unwrap().commit_copy(&vec![1; bytes()]),
                    bytes()
                );
            }
            "start_write" => {
                self.grant = Some(
                    self.send
                        .try_reserve_prefix(
                            bytes(),
                            1,
                            0,
                            Attribution::Core,
                            &WriteOptions { segments: 2 },
                        )
                        .unwrap(),
                );
            }
            // Both binding-side transitions leave the native grant outstanding.
            "accept" | "start_flush" => assert!(self.grant.is_some()),
            "admit_prefix" => {
                let n = usize::try_from(args["max"].as_u64().unwrap()).unwrap();
                let piece = self.grant.as_mut().unwrap().split_to(n);
                assert_eq!(piece.commit_copy(&vec![1; n]), n);
            }
            "resume_flush" => {
                let rest = self.grant.take().unwrap();
                let n = rest.len();
                assert_eq!(rest.commit_copy(&vec![1; n]), n);
            }
            _ => return Err(step.unsupported()),
        }
        Ok(())
    }
}

/// The Python writer partitions outstanding bytes across three stages.
/// Rust holds one grant until each prefix is committed to the core.
fn expect_memory(step: &fixture::Step, python: bool, actual: &Value) -> fixture::Result {
    if !python {
        return step.expect(actual);
    }
    let mut expected = step.values()?.clone();
    let fields = expected.as_object_mut().expect("memory fields");
    let mut outstanding = 0_u64;
    for key in ["reserved_uncommitted", "asyncio_queued", "asyncio_flushing"] {
        let bytes = fields
            .remove(key)
            .and_then(|v| v.as_u64())
            .ok_or_else(|| fixture::error(format!("missing or invalid {key}")))?;
        outstanding = outstanding.checked_add(bytes).expect("outstanding bytes");
    }
    fields.insert("reserved_uncommitted".into(), json!(outstanding));
    if !fixture::matches(&expected, actual) {
        return Err(fixture::error(format!(
            "memory: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

async fn run(case: &fixture::Case) -> fixture::Result {
    let python = case.id == "python-convenience-handoff";
    assert_eq!(
        case.setup.get("binding").and_then(Value::as_str),
        python.then_some("python")
    );
    let budget = MemoryBudget::new(None);
    let mut config = Config {
        memory_budget: Some(budget.clone()),
        ..Config::default()
    };
    if let Some(n) = case.setup["session_buffer_bytes"].as_u64() {
        config.windows.send_buffer = n;
    }
    config.test_hooks().disable_write_through = true;
    let (a, b) = tokio::io::duplex(65_536);
    let (client, peer) = tokio::join!(
        Session::start(PipeIo::new(a), crate::Role::Client, config),
        Session::start(PipeIo::new(b), crate::Role::Server, Config::default())
    );
    let (client, _peer) = (client.unwrap(), peer.unwrap());
    let (send, _read) = client.open_bi(None).await.unwrap();
    let mut writer = Writer::new(&send, &case.setup);
    let other = if case.setup["streams"].is_array() {
        Some(client.open_bi(None).await.unwrap())
    } else {
        None
    };
    let mut second = other.as_ref().map(|(s, _)| {
        let mut setup = case.setup.clone();
        setup["releasable_hold_bytes"] = json!(0);
        Writer::new(s, &setup)
    });
    let mut waits = std::collections::BTreeMap::<String, (bool, Operation)>::new();
    let before = budget.used();
    let fixed = before - writer.hold.bytes();
    let ceiling = || budget.limit().unwrap_or(u64::MAX) - fixed;
    if let Some(free) = case.setup["free_bytes"].as_u64() {
        budget.set_limit(Some(before + free));
    }
    for step in &case.steps {
        match step.op.as_str() {
            "call" => {
                let id = step.args["id"].as_str().unwrap_or_default().to_owned();
                let other = step.target() == "t";
                let target = if other {
                    second.as_mut().unwrap()
                } else {
                    &mut writer
                };
                match step.action() {
                    "write_whole" | "wait_writable" | "check_writable" => {
                        let mut op = Operation {
                            signal: Arc::default(),
                            ticket: None,
                            whole: step.args["bytes"].as_u64(),
                            epoch: target.domain.release_epoch(),
                        };
                        if step.action() == "check_writable" {
                            assert_eq!(target.room(), 0);
                            waits.insert(id, (other, op));
                        } else {
                            let result = op.poll(target, ceiling());
                            if result["pending"] == true {
                                waits.insert(id.clone(), (other, op));
                            }
                            writer.results.insert(id, result);
                        }
                    }
                    "register" => {
                        let (_, op) = waits.get_mut(step.target()).unwrap();
                        assert!(writer.domain.watch(
                            op.epoch,
                            writer.blocks.block,
                            &mut op.ticket,
                            &Waker::from(op.signal.clone()),
                            true,
                            OwnUse::Claim
                        ));
                        op.signal.0.store(true, Ordering::Release);
                    }
                    "cancel" => {
                        waits.remove(step.target());
                    }
                    "set_limit" => {
                        budget.set_limit(Some(fixed + step.args["bytes"].as_u64().unwrap()));
                    }
                    _ => {
                        target.call(step)?;
                        if other {
                            writer
                                .results
                                .extend(second.as_mut().unwrap().results.drain());
                        }
                    }
                }
            }
            "barrier" if step.action() == "quiesce" => {
                writer.quiesce();
                waits.retain(|id, (other, op)| {
                    if !op.signal.0.swap(false, Ordering::AcqRel) {
                        return true;
                    }
                    let result = op.poll(
                        if *other {
                            second.as_mut().unwrap()
                        } else {
                            &mut writer
                        },
                        ceiling(),
                    );
                    let pending = result["pending"] == true;
                    writer.results.insert(id.clone(), result);
                    pending
                });
            }
            "expect" if step.target() == "memory" => {
                let m = budget.snapshot();
                let (direction, session, _, demand) =
                    send.conn.lock().core.write_observation(send.key);
                assert_eq!(demand, direction - m.reserved_uncommitted);
                let outstanding = m.reserved_uncommitted;
                assert_eq!(session, outstanding + m.send_buffered);
                expect_memory(
                    step,
                    python,
                    &json!({
                        "direction_held":direction, "session_held":session,
                        "reserved_uncommitted":m.reserved_uncommitted, "send_buffered":m.send_buffered,
                        "committed_delta":i128::from(m.committed)-i128::from(before),
                        "root_charges":writer.domain.write_root_count(),
                        "waiting_consumers":m.waiting_consumers,"waiting_observers":m.waiting_observers,
                        "offered_bytes":m.offered_bytes,"protected_bytes":m.protected_bytes
                    }),
                )?;
            }
            "expect" if step.target() == "s" => {
                step.expect(
                    &json!({"bytes_written":send.handle().stats().send.unwrap().bytes_written}),
                )?;
            }
            "expect" => step.expect(&writer.results[step.target()])?,
            _ => return Err(step.unsupported()),
        }
    }
    Ok(())
}

#[test]
fn write_admission_contract() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    fixture::Suite::run_fixture(host_contract!("write-admission"), &[], |case| {
        rt.block_on(run(case))
    });
}

#[tokio::test(start_paused = true)]
async fn admission_writer_turn_survives_reverse_poll_and_cancellation() {
    use std::task::{Context, Poll};
    let budget = MemoryBudget::new(None);
    let mut config = Config {
        memory_budget: Some(budget.clone()),
        ..Config::default()
    };
    config.test_hooks().disable_write_through = true;
    let (a, b) = tokio::io::duplex(65536);
    let (client, peer) = tokio::join!(
        Session::start(PipeIo::new(a), crate::Role::Client, config),
        Session::start(PipeIo::new(b), crate::Role::Server, Config::default())
    );
    let (client, _peer) = (client.unwrap(), peer.unwrap());
    let (send, _read) = client.open_bi(None).await.unwrap();
    let domain = send.conn.lock().core.write_domain().unwrap().clone();
    domain.set_own_size(0);
    let hold = domain.reserve(65536).unwrap();
    budget.set_limit(Some(budget.used()));
    let mut first = std::pin::pin!(send.write(b"a"));
    let mut middle = Box::pin(send.write(b"b"));
    let mut last = std::pin::pin!(send.write(b"c"));
    let mut observer = std::pin::pin!(send.wait_writable());
    let signal = Arc::<Signal>::default();
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert!(middle.as_mut().poll(&mut cx).is_pending());
    assert!(last.as_mut().poll(&mut cx).is_pending());
    assert!(observer.as_mut().poll(&mut cx).is_pending());
    assert_eq!(budget.snapshot().waiting_consumers, 1);
    drop(middle);
    drop(hold);
    assert!(signal.0.swap(false, Ordering::AcqRel));
    assert!(budget.snapshot().offered_bytes > 0);
    assert!(last.as_mut().poll(&mut cx).is_pending());
    assert!(observer.as_mut().poll(&mut cx).is_pending());
    assert_eq!(first.as_mut().poll(&mut cx), Poll::Ready(Ok(1)));
    assert!(signal.0.swap(false, Ordering::AcqRel));
    assert_eq!(last.as_mut().poll(&mut cx), Poll::Ready(Ok(1)));
    assert!(matches!(
        observer.as_mut().poll(&mut cx),
        Poll::Ready(Ok(1..))
    ));
    assert_eq!(budget.snapshot().offered_bytes, 0);
    assert_eq!(send.handle().stats().send.unwrap().bytes_written, 2);
}

#[test]
fn admission_cancel_during_delivery_preserves_other_session() {
    let budget = MemoryBudget::new(Some(10));
    let left = budget.0.session();
    let right = budget.0.session();
    let mut hold = left.reserve(10).unwrap();
    let (mut a, mut b, mut c) = (None, None, None);
    let signal = Arc::<Signal>::default();
    let waker = Waker::from(signal.clone());
    assert!(!left.watch(
        hold.release_epoch(),
        6,
        &mut a,
        &waker,
        false,
        OwnUse::Claim
    ));
    assert!(!right.watch(
        hold.release_epoch(),
        2,
        &mut b,
        &waker,
        false,
        OwnUse::Claim
    ));
    assert!(!right.watch(
        hold.release_epoch(),
        4,
        &mut c,
        &waker,
        false,
        OwnUse::Claim
    ));
    let scope = crate::lock_scope::ReceiptScope::new();
    assert!(hold.resize(5));
    let cut = budget.snapshot();
    assert_eq!((cut.offered_bytes, cut.protected_bytes), (2, 3));
    assert!(right.reserve(1).is_none());
    assert!(!signal.0.load(Ordering::Acquire));
    left.close_waits();
    assert_eq!(budget.snapshot().waiting_consumers, 1);
    drop((a, left, hold));
    assert_eq!(budget.snapshot().offered_bytes, 6);
    drop(scope);
    assert!(signal.0.load(Ordering::Acquire));
    let first = BudgetWait::attempt(b.as_deref(), || right.reserve(2)).unwrap();
    let second = BudgetWait::attempt(c.as_deref(), || right.reserve(4)).unwrap();
    assert_eq!(budget.snapshot().offered_bytes, 0);
    drop((first, second));
    assert_eq!(budget.used(), 0);
}

#[tokio::test(start_paused = true)]
async fn admission_logical_share_allows_one_bypass_and_independent_floors() {
    use Attribution::Core;
    const K: usize = 1024;
    let config = Config {
        windows: crate::WindowsConfig {
            send_buffer: 512 * 1024,
            ..Default::default()
        },
        ..Config::default()
    };
    let (a, b) = tokio::io::duplex(65536);
    let (client, peer) = tokio::join!(
        Session::start(PipeIo::new(a), crate::Role::Client, config),
        Session::start(PipeIo::new(b), crate::Role::Server, Config::default())
    );
    let (client, _peer) = (client.unwrap(), peer.unwrap());
    let bulk = client.open_uni(None).await.unwrap();
    let first = client.open_uni(None).await.unwrap();
    let younger = client.open_uni(None).await.unwrap();
    let last = client.open_uni(None).await.unwrap();
    let hold = bulk
        .try_reserve(320 * K, 0, Core, &WriteOptions::default())
        .unwrap();
    let options = WriteOptions::default();
    let mut oldest = std::pin::pin!(first.reserve(256 * K, 0, Core, &options));
    let signal = Arc::<Signal>::default();
    let waker = Waker::from(signal.clone());
    let mut cx = std::task::Context::from_waker(&waker);
    assert!(oldest.as_mut().poll(&mut cx).is_pending());
    let pass = younger
        .try_reserve(80 * K, 0, Core, &WriteOptions::default())
        .unwrap();
    assert!(matches!(
        last.try_reserve(70 * K, 0, Core, &WriteOptions::default()),
        Err(crate::ReserveError::Exhausted)
    ));
    let floor = last
        .try_reserve(64 * K, 0, Core, &WriteOptions::default())
        .unwrap();
    drop((hold, pass, floor));
    assert!(signal.0.load(Ordering::Acquire));
    assert!(matches!(
        oldest.as_mut().poll(&mut cx),
        std::task::Poll::Ready(Ok(_))
    ));
}

#[test]
fn admission_fixed_window_and_multi_allocation_turn() {
    let budget = MemoryBudget::new(Some(100));
    let ledger = budget.0.session();
    let (_boot, window, ()) = ledger.reserve_receive(None, |_| Some((0, 50, ()))).unwrap();
    let mut hold = ledger.reserve(50).unwrap();
    let mut head = None;
    assert!(!ledger.watch(
        hold.release_epoch(),
        60,
        &mut head,
        Waker::noop(),
        false,
        OwnUse::Claim
    ));
    assert!(hold.resize(30));
    let directory = ledger.reserve(5).unwrap();
    assert_eq!(budget.snapshot().protected_bytes, 0);
    let root = ledger.reserve(15).unwrap();
    drop(window);
    assert_eq!(budget.snapshot().protected_bytes, 50);
    assert!(ledger.reserve(1).is_none());
    drop((head, directory, root));
    assert!(hold.resize(100));
    let mut head = None;
    assert!(!ledger.watch(
        hold.release_epoch(),
        60,
        &mut head,
        Waker::noop(),
        false,
        OwnUse::Claim
    ));
    assert!(hold.resize(80));
    let turn = ledger.write_turn().unwrap();
    let directory = ledger.reserve(5).unwrap();
    let root = ledger.reserve(10).unwrap();
    drop(turn);
    assert_eq!(budget.snapshot().protected_bytes, 5);
    assert!(ledger.reserve(1).is_none());
    drop((head, directory, root, hold));
    assert_eq!(budget.used(), 0);
}

#[test]
fn admission_closed_domain_refunds_an_unpolled_offer() {
    let budget = MemoryBudget::new(Some(12));
    let left = budget.0.session();
    let right = budget.0.session();
    let hold = left.reserve(12).unwrap();
    let (mut a, mut b, mut c) = (None, None, None);
    let epoch = hold.release_epoch();
    assert!(!left.watch(epoch, 8, &mut a, Waker::noop(), false, OwnUse::Claim));
    assert!(!right.watch(epoch, 4, &mut b, Waker::noop(), false, OwnUse::Claim));
    assert!(!right.watch(epoch, 7, &mut c, Waker::noop(), false, OwnUse::Claim));
    drop(hold);
    assert_eq!(budget.snapshot().offered_bytes, 12);
    left.close_waits();
    assert_eq!(budget.snapshot().offered_bytes, 11);
    drop(a);
    let first = BudgetWait::attempt(b.as_deref(), || right.reserve(4)).unwrap();
    let second = BudgetWait::attempt(c.as_deref(), || right.reserve(7)).unwrap();
    drop((first, second));
    assert_eq!(budget.used(), 0);
}
