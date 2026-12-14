//! Replay the host-supplied block and descriptor prices against the write
//! ledger. The current-thread runtime holds dispatch during each script.

use super::WriteReservation;
use crate::driver::fixture;
use crate::proto::memory::{CopyBlocks, Ledger, Reservation};
use crate::proto::session::WriteInput;
use crate::{Attribution, Chunk, Config, MemoryBudget, PipeIo, SendStream, Session, WriteOptions};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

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
        let block = setup["copy_block_bytes"].as_u64().unwrap_or(1);
        let tail = setup["tail_bytes"].as_u64().unwrap_or_default();
        let root = setup["funded_capacity_bytes"].as_u64().map(|size| {
            // Prepay the native directory. Only the supplied per-view price
            // remains outstanding on this carrier.
            send.conn.lock().core.prepay_write_index(send.key);
            let input = Chunk::from(vec![7; usize::try_from(size).unwrap()]);
            domain
                .reserve_input(0, Some(&input), Attribution::Core)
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
        self.blocks.room(self.domain.write_room().0, max)
    }

    fn reserve(&mut self, max: u64, min: u64) -> Option<WriteReservation> {
        let mut st = self.send.conn.lock();
        let key = self.send.key;
        self.calls += 1;
        let request = WriteInput {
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
            request,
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
                .reserve_input(self.descriptor, Some(&view), Attribution::Core)
        else {
            self.results.insert(id.clone(), json!({"pending": true}));
            self.pending = Some((id, n));
            return;
        };
        self.descriptors.push(descriptor);
        let grant = self
            .send
            .try_reserve_chunk(&paid.unwrap(), 0, Attribution::Core)
            .unwrap();
        self.results
            .insert(id, json!({"written":grant.commit_chunk(view)}));
    }

    fn call(&mut self, step: &fixture::Step) -> fixture::Result {
        let args = &step.args;
        let id = || args["id"].as_str().unwrap().to_owned();
        let bytes = || usize::try_from(args["bytes"].as_u64().unwrap()).unwrap();
        match step.action() {
            "wait_writable" => {
                self.results.insert(id(), json!({"room": self.room()}));
            }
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
                        .try_reserve_prefix_with(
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
    config.test_hooks().disable_write_through = true;
    let (a, b) = tokio::io::duplex(65_536);
    let (client, peer) = tokio::join!(
        Session::connect(PipeIo::new(a), config),
        Session::accept(PipeIo::new(b), Config::default())
    );
    let (client, _peer) = (client.unwrap(), peer.unwrap());
    let (send, _read) = client.open_bi().await.unwrap();
    let mut writer = Writer::new(&send, &case.setup);
    let before = budget.used();
    if let Some(free) = case.setup["free_bytes"].as_u64() {
        budget.set_limit(Some(before + free)).unwrap();
    }
    for step in &case.steps {
        match step.op.as_str() {
            "call" => writer.call(step)?,
            "barrier" if step.action() == "quiesce" => writer.quiesce(),
            "expect" if step.target() == "memory" => {
                let m = budget.snapshot();
                let (direction, session, _, demand) =
                    send.conn.lock().core.write_observation(send.key);
                assert_eq!(demand, m.send_buffered);
                let outstanding = m.reserved_uncommitted;
                assert_eq!(direction, outstanding + m.send_buffered);
                assert_eq!(session, direction);
                expect_memory(
                    step,
                    python,
                    &json!({
                        "direction_held":direction, "session_held":session,
                        "reserved_uncommitted":m.reserved_uncommitted, "send_buffered":m.send_buffered,
                        "committed_delta":i128::from(m.committed)-i128::from(before),
                        "root_charges":writer.domain.write_root_count()
                    }),
                )?;
            }
            "expect" if step.target() == "s" => {
                step.expect(&json!({"bytes_written":send.handle().stats().bytes_written}))?;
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
