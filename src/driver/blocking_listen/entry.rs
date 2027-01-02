//! What runs on a carrier before its first record: the adapter's own
//! handshake and the listener's admission. The decisions are the shared ones
//! (`proto::admission`, `setup::AdmissionCounts`); the waits park the
//! carrier's thread, a read that may outlast them runs on a thread of its
//! own ([`ReadAhead`]).

use std::io::{self, Read};
use std::net::{Shutdown, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Instant;

use tokio::sync::mpsc;

use super::{Alarm, CarrierSetup, Inner, Pending, PipeHint};
use crate::driver::account::MemoryCharge;
use crate::driver::blocking::{
    Blocking, Closer, PipeIo, Reader, RecordRead, Watchdog, run, wait_in_domain,
};
use crate::driver::setup::{Admit, Authority, Interrupt, Outcome, Setup, Transfer};
use crate::driver::{hooks, is_message_too_large, message_too_large};
use crate::proto::admission::{Round, Step, step};
use crate::proto::decision::host;
use crate::proto::listener::{FallbackError, HandleError, Slot};
use crate::proto::record::Framing;
use crate::proto::setup::Ending;
use crate::{
    Admission, AdmissionStage, AdmissionVerdict, AdmittedValue, CarrierInfo, PrefixRejection,
};

/// The read size of an admission and of a stall's discarding.
const CHUNK: usize = 1024;

type FallbackFn = dyn Fn(Takeover) -> io::Result<()> + Send + Sync;

/// A blocking listener's fallback
/// ([`ListenerHooks::fallback`](super::ListenerHooks::fallback)): a handler
/// given every carrier the admission hands back, as a [`Takeover`], on the
/// carrier's thread, which waits for it. A handler that panics closes that
/// carrier. Cheap to clone.
#[derive(Clone)]
pub struct Fallback(Arc<FallbackFn>);

impl std::fmt::Debug for Fallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Fallback(..)")
    }
}

impl Fallback {
    /// The handler `f`.
    pub fn new(f: impl Fn(Takeover) + Send + Sync + 'static) -> Self {
        Self::try_new(move |t| {
            f(t);
            Ok(())
        })
    }

    /// A fallible handler, whose error is [`HandleError::Fallback`].
    pub fn try_new(f: impl Fn(Takeover) -> io::Result<()> + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }
}

/// A carrier the admission of a blocking listener hands to the host
/// ([`Fallback`]), which owns it from then on: the listener's close and its
/// deadlines no longer end it, and dropping it closes it.
pub struct Takeover {
    info: CarrierInfo,
    replay: Vec<u8>,
    value: Option<AdmittedValue>,
    pipe: PipeIo,
}

impl std::fmt::Debug for Takeover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Takeover")
            .field("info", &self.info)
            .field("replayed", &self.replay.len())
            .field("value", &self.value.is_some())
            .finish_non_exhaustive()
    }
}

impl Takeover {
    /// The carrier's metadata, as the decision saw it.
    #[must_use]
    pub fn info(&self) -> &CarrierInfo {
        &self.info
    }

    /// The carrier's framing: [`Framing::Records`] for a message-framed
    /// carrier, whose replay is its first message.
    #[must_use]
    pub fn framing(&self) -> Framing {
        self.info.framing
    }

    /// What the admission read, replayed in front of the carrier.
    #[must_use]
    pub fn replayed(&self) -> &[u8] {
        &self.replay
    }

    /// The host's value of the verdict that handed the carrier over
    /// ([`AdmissionVerdict::with_value`]).
    #[must_use]
    pub fn value(&self) -> Option<&AdmittedValue> {
        self.value.as_ref()
    }

    /// The carrier, what was read replayed first: take its halves with
    /// [`PipeIo::into_halves`].
    #[must_use]
    pub fn into_pipe(self) -> PipeIo {
        self.pipe.with_prefix(self.replay)
    }
}

/// How a wait of the setup ended.
enum Waited<T> {
    Done(T),
    /// The peek timeout passed.
    Late,
    /// The listener closed or a new carrier displaced this one.
    Closed,
}

/// Whether an entry's admission was counted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Settled {
    No,
    Counted,
    /// Refused: another carrier took its slot.
    GaveWay,
}

/// A carrier in the hands of an accept loop's own handshake
/// ([`ListenerAdapter::handle_with`](super::ListenerAdapter::handle_with)):
/// it holds its slot, and its blocked reads and writes end at the listener's
/// `handshake_timeout`, when the listener closes and when a new carrier
/// displaces it.
pub struct Entry<'a> {
    inner: &'a Arc<Inner>,
    carrier: &'a CarrierSetup,
    alarm: &'a Alarm,
    interrupt: &'a Arc<Interrupt>,
    pending: &'a Arc<Pending>,
    held: &'a mut Authority<Inner>,
    source: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    /// What the handshake said of the carrier ([`Entry::describe`]).
    info: CarrierInfo,
    /// The admission started: the outer handshake is over.
    started: bool,
    settled: Settled,
    admitted: bool,
    /// The head's metadata, when it deferred the decision to the carrier.
    deferred: Option<CarrierInfo>,
    /// A verdict that hands the carrier over, until that happens.
    handover: Option<(CarrierInfo, Option<AdmittedValue>, Outcome)>,
    variant: Option<Arc<str>>,
    value: Option<AdmittedValue>,
    bound_prefix: Option<[u8; 16]>,
    /// How the fallback that took the carrier ended.
    served: Option<Result<(), HandleError>>,
}

impl std::fmt::Debug for Entry<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("source", &self.source)
            .field("peer", &self.peer)
            .field("admitted", &self.admitted)
            .finish_non_exhaustive()
    }
}

/// An accept loop's own handshake on a carrier ([`Entry`]).
pub(super) type Outer<'f> =
    Box<dyn FnOnce(&mut Entry<'_>, PipeIo) -> io::Result<Option<PipeIo>> + 'f>;

/// What the stage knows of a carrier it let pass.
pub(super) struct Passed {
    pub(super) source: Option<SocketAddr>,
    pub(super) bound_prefix: Option<[u8; 16]>,
}

/// A carrier that did not go on.
pub(super) enum Stopped {
    /// The fallback served it.
    Served,
    Failed(HandleError),
}

impl From<HandleError> for Stopped {
    fn from(e: HandleError) -> Self {
        Self::Failed(e)
    }
}

impl<'a> Entry<'a> {
    pub(super) fn new(
        (inner, pending): (&'a Arc<Inner>, &'a Arc<Pending>),
        (carrier, alarm, interrupt): (&'a CarrierSetup, &'a Alarm, &'a Arc<Interrupt>),
        held: &'a mut Authority<Inner>,
        hint: PipeHint,
    ) -> Self {
        Self {
            inner,
            carrier,
            alarm,
            interrupt,
            pending,
            held,
            source: hint.source,
            peer: hint.source,
            info: CarrierInfo::new(),
            started: false,
            settled: Settled::No,
            admitted: false,
            deferred: None,
            handover: None,
            variant: None,
            value: None,
            bound_prefix: None,
            served: None,
        }
    }

    /// The carrier's source: the peer, or the client an intermediary
    /// reported.
    #[must_use]
    pub fn source(&self) -> Option<SocketAddr> {
        self.source
    }

    /// Whether the listener has a fallback
    /// ([`ListenerHooks::fallback`](super::ListenerHooks::fallback)).
    #[must_use]
    pub fn has_fallback(&self) -> bool {
        self.inner.fallback.is_some()
    }

    /// The intermediaries the listener trusts to report a carrier's client
    /// ([`ListenerConfig::trusted_proxies`](crate::ListenerConfig::trusted_proxies)).
    #[must_use]
    pub fn trusted_proxies(&self) -> &crate::TrustedProxies {
        &self.inner.trusted
    }

    /// Moves the slot to `source`, the client a trusted intermediary
    /// reported: `false` when a new carrier displaced this one meanwhile.
    pub fn set_source(&mut self, source: SocketAddr) -> bool {
        let moved = {
            let mut st = self.inner.lock();
            let key = st.core.config().limits.source_key(source.ip());
            self.held
                .slot()
                .is_some_and(|slot| st.core.move_slot(slot, key))
        };
        if moved {
            self.source = Some(source);
            self.carrier.describe(|c| {
                c.info = std::mem::take(&mut c.info).with_source(source);
            });
        }
        moved
    }

    /// Says what the handshake learned of the carrier (its TLS exporter,
    /// ALPN identifier and server name), for the admission and the session's
    /// configuration. Source and peer stay the entry's.
    pub fn describe(&mut self, info: CarrierInfo) {
        self.info = info;
        let info = self.stage_info(self.info.clone(), AdmissionStage::Carrier);
        self.carrier.describe(|c| c.info = info);
    }

    fn stage_info(&self, mut info: CarrierInfo, stage: AdmissionStage) -> CarrierInfo {
        info.source = self.source;
        info.peer = self.peer;
        info.with_stage(stage).with_framing(Framing::ByteStream)
    }

    /// Reads the PROXY protocol header of `pipe`, when its peer is an
    /// intermediary the listener trusts to send one, and takes the client it
    /// reports as the source.
    ///
    /// # Errors
    ///
    /// `InvalidData` for a trusted intermediary without a valid header, or
    /// the read's error.
    pub fn read_proxy_header(&mut self, pipe: &mut PipeIo) -> io::Result<()> {
        use crate::proto::trusted::{ProxyHeader, parse_proxy_header};
        let trusted = &self.inner.trusted;
        if !trusted.proxy_protocol() || !self.peer.is_some_and(|p| trusted.trusts(p.ip())) {
            return Ok(());
        }
        let mut reader = pipe.take_reader().ok_or(io::ErrorKind::UnexpectedEof)?;
        let mut buf = Vec::with_capacity(crate::proto::trusted::PROXY_V1_MAX);
        let source = loop {
            match parse_proxy_header(&buf) {
                ProxyHeader::Complete { source, .. } => break source,
                ProxyHeader::Invalid => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "no valid PROXY protocol header from a trusted intermediary",
                    ));
                }
                ProxyHeader::Incomplete(need) => {
                    let have = buf.len();
                    buf.resize(need, 0);
                    reader.read_exact(&mut buf[have..])?;
                }
            }
        };
        pipe.put_reader(reader);
        if let Some(source) = source
            && !self.set_source(source)
        {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }

    /// Reserves `bytes` for the carrier's buffers in the listener's memory
    /// budget ([`ListenerConfig::memory_budget`](crate::ListenerConfig::memory_budget)),
    /// held until the charge is dropped. Without the room the listener
    /// refused the carrier at a limit, and it counts as such
    /// ([`ListenerStats::refused`](crate::ListenerStats::refused)) and nowhere else.
    ///
    /// # Errors
    ///
    /// The budget has insufficient room: the handshake is to fail.
    pub fn reserve_memory(&mut self, bytes: u64) -> io::Result<MemoryCharge> {
        let charge = self.inner.account.reserve(bytes);
        if charge.is_err() {
            self.carrier.count(&HandleError::Refused);
            self.settled = Settled::Counted;
        }
        charge
    }

    /// The listener's decision on the head of an HTTP upgrade (WebSocket),
    /// before anything is answered: `info` carries the request head (its
    /// source and peer the entry's; its stage [`AdmissionStage::Head`] and
    /// [`CarrierInfo::upgrade`] are set here). [`Admit::Defer`] defers the
    /// decision to the carrier, which the listener decides on once the
    /// handshake returned it, with the same metadata at
    /// [`AdmissionStage::Carrier`]. Without an admission it accepts at once.
    pub fn decide_upgrade(&mut self, info: CarrierInfo) -> Admit {
        let info = self.stage_info(info, AdmissionStage::Head).with_upgrade();
        let Some(adm) = self.inner.admission.clone() else {
            self.carrier.describe(|c| c.info = info);
            self.accept_outer();
            return Admit::Accept(Vec::new());
        };
        let deadline = self.start(&adm);
        let admit = self.decide_on((&adm, deadline), &info, Vec::new(), None);
        if admit == Admit::Defer {
            self.deferred = Some(info.with_stage(AdmissionStage::Carrier));
            // The upgrade's answer is written within the peek timeout.
            self.alarm
                .watchdog
                .reset_at(&self.inner.config.runtime.clock_domain, deadline);
        }
        admit
    }

    /// Hands the carrier to the listener's fallback ([`Fallback`]),
    /// `replay` in front, and returns once it has served it: a request the
    /// admission sent there ([`Admit::Fallback`], [`Admit::TakeOver`]), or
    /// one that is no carrier of the adapter's, which counts as a failed
    /// handshake. The carrier back when the listener has no fallback: the
    /// adapter answers it.
    pub fn fall_back(&mut self, pipe: PipeIo, replay: Vec<u8>) -> Option<PipeIo> {
        let handover = self.handover.take();
        if handover.is_none() && self.settled == Settled::No && !self.admitted {
            self.fail_handshake(None);
        }
        if !self.has_fallback() {
            if handover.is_some() {
                self.settle(Outcome::Stalled);
            }
            return Some(pipe);
        }
        let (info, value, outcome) = match handover {
            Some((info, value, outcome)) => (info, value, Some(outcome)),
            None => (
                self.stage_info(self.info.clone(), AdmissionStage::Carrier),
                None,
                None,
            ),
        };
        self.serve(info, value, replay, pipe, outcome);
        None
    }

    /// Stalls a carrier the admission decided to stall ([`Admit::Stall`]),
    /// on a thread of its own: what arrives is read and discarded until the
    /// carrier ends, a duration in the admission's stall interval has
    /// passed, the listener closes or a new carrier displaces it.
    pub fn stall(&mut self, pipe: PipeIo) {
        let Some(admission) = self.inner.admission.as_ref() else {
            return;
        };
        let key = self.source.map_or(0, |a| {
            let limits = self.inner.lock().core.config().limits;
            limits.source_key(a.ip())
        });
        let clock = self.inner.config.runtime.clock_domain.clone();
        let until = self
            .carrier
            .now()
            .checked_add(crate::driver::setup::stall_duration(
                admission,
                &self.inner.stall_key,
                key,
            ));
        let Some(mut stall) = self.held.stalled(pipe) else {
            return;
        };
        self.alarm.watchdog.disarm();
        let (pending, closer) = (self.pending.clone(), self.alarm.closer.clone());
        let _ = thread::Builder::new()
            .name("zmux-stall".into())
            .spawn(move || {
                // Without its watchdog the stall ends here.
                if let Ok(_watch) = Watchdog::new(closer, &clock, until, || false) {
                    discard(stall.carrier_mut());
                }
                drop(stall);
                drop(pending);
            });
    }

    /// Runs `outer`, if any, and the admission on `pipe`.
    pub(super) fn run(
        &mut self,
        mut pipe: PipeIo,
        outer: Option<Outer<'_>>,
    ) -> Result<(PipeIo, Passed), Stopped> {
        if let Some(outer) = outer {
            pipe = match host(|| outer(self, pipe)) {
                Some(Ok(Some(pipe))) => self.adopt(pipe)?,
                Some(Ok(None) | Err(_)) | None => return Err(self.ended()),
            };
            if (!self.started || self.admitted)
                && let Err(ending) = self.alarm.check()
            {
                return Err(self.fail_handshake(Some(ending)).into());
            }
            self.carrier.clock.outer_complete(self.carrier.now());
        }
        if !self.admitted {
            if let Some(adm) = self.inner.admission.clone() {
                pipe = self.admit(pipe, &adm)?;
            } else {
                self.accept_outer();
            }
        }
        if let Some(value) = self.value.take() {
            self.carrier.describe(|c| c.entry = Some(value.clone()));
            pipe = pipe.with_admitted(value);
        }
        if let Some(variant) = self.variant.take()
            && pipe.variant().is_none()
        {
            pipe = pipe.with_variant(variant);
        }
        Ok((
            pipe,
            Passed {
                source: self.source,
                bound_prefix: self.bound_prefix,
            },
        ))
    }

    /// The setup follows the carrier the handshake made.
    fn adopt(&self, mut pipe: PipeIo) -> Result<PipeIo, HandleError> {
        self.interrupt
            .replace(pipe.shared_closer().ok_or(HandleError::SetupFailed)?)?;
        self.alarm.follow(&pipe);
        Ok(pipe)
    }

    /// Whether another carrier took this one's slot before its outcome.
    pub(super) fn gave_way(&self) -> bool {
        self.settled == Settled::GaveWay
    }

    /// Why a handshake that gave no carrier ended.
    fn ended(&mut self) -> Stopped {
        if let Some(served) = self.served.take() {
            return match served {
                Ok(()) => Stopped::Served,
                Err(e) => Stopped::Failed(e),
            };
        }
        if self.settled != Settled::No && !self.admitted {
            return HandleError::NotAdmitted.into();
        }
        if self.started && !self.admitted {
            let late = self
                .carrier
                .clock
                .admission_deadline()
                .is_some_and(|peek| self.elapsed(peek.0));
            self.settle(if late {
                Outcome::PeekTimedOut
            } else {
                Outcome::Closed
            });
            return HandleError::NotAdmitted.into();
        }
        let ending = self.alarm.check().err();
        self.fail_handshake(ending).into()
    }

    /// The handshake gave no carrier, the setup having ended as `ending`:
    /// counted by the admission, if there is one that did not accept it.
    fn fail_handshake(&mut self, ending: Option<Ending>) -> HandleError {
        if self.inner.admission.is_some() && !self.admitted {
            let stopped = self.held.checkpoint().is_err();
            self.settle(if stopped {
                Outcome::Closed
            } else {
                Outcome::HandshakeFailed
            });
            return HandleError::NotAdmitted;
        }
        let why = ending
            .and_then(|ending| self.carrier.finish(ending, None).result.err())
            .unwrap_or(HandleError::SetupFailed);
        self.carrier.count(&why);
        why
    }

    /// The outer handshake is over, without an admission: the first record
    /// is next.
    fn accept_outer(&mut self) {
        self.admitted = true;
        self.carrier.clock.begin_first(self.carrier.now());
    }

    fn elapsed(&self, deadline: Option<Instant>) -> bool {
        deadline.is_some_and(|at| self.carrier.now() >= at)
    }

    fn settle(&mut self, outcome: Outcome) {
        if self.settled == Settled::No {
            self.settled = Settled::Counted;
            let held = |slot| self.inner.lock().core.holds_slot(slot);
            if self.held.slot().is_some_and(|slot| !held(slot)) {
                self.settled = Settled::GaveWay;
                self.carrier.count(&HandleError::Refused);
                return;
            }
            let variant = self.variant.clone();
            self.inner.counts.admission.count(outcome, variant.as_ref());
            // What the admission did not accept counts there only.
            if outcome != Outcome::Accepted {
                self.carrier.settle();
            }
        }
    }

    /// The admission's deadline, which starts at the first call. Its waits
    /// keep it themselves: the carrier stays open past it, for the verdict
    /// of a late one.
    fn start(&mut self, adm: &Admission) -> Option<Instant> {
        self.started = true;
        let now = self.carrier.now();
        let deadline = self.carrier.clock.admission(now, adm.peek_timeout());
        self.alarm
            .watchdog
            .reset_at(&self.inner.config.runtime.clock_domain, None);
        deadline
    }

    /// Waits for `work` until `deadline`, or the carrier's end in the
    /// listener.
    fn wait<T>(&self, deadline: Option<Instant>, work: impl Future<Output = T>) -> Waited<T> {
        let stopped = self.inner.stopped(Some(self.pending.id));
        let clock = &self.inner.config.runtime.clock_domain;
        match wait_in_domain(clock, deadline, hooks::first(stopped, work)) {
            Some(Some(value)) => Waited::Done(value),
            Some(None) => Waited::Closed,
            None => Waited::Late,
        }
    }

    /// Reads on `pipe` into `into`. `Done(true)` at the carrier's end.
    fn read(
        &self,
        pipe: &mut PipeIo,
        want: Want,
        into: &mut Vec<u8>,
        deadline: Option<Instant>,
    ) -> Waited<io::Result<bool>> {
        let Some(reader) = pipe.take_reader() else {
            return Waited::Done(Ok(true));
        };
        let Ok(mut ahead) = ReadAhead::start(reader, want, self.alarm.closer.clone()) else {
            return Waited::Closed;
        };
        let got = self.wait(deadline, ahead.collect(into));
        pipe.put_reader(ahead.into_reader(pipe.handshake_framing()));
        got
    }

    /// The admission's decision on a carrier that is there.
    fn admit(&mut self, mut pipe: PipeIo, adm: &Admission) -> Result<PipeIo, Stopped> {
        let deadline = self.start(adm);
        let framing = pipe.handshake_framing();
        let records = framing == Framing::Records;
        let deferred = self.deferred.take();
        let head_deferred = deferred.is_some();
        let info = deferred
            .unwrap_or_else(|| self.stage_info(self.info.clone(), AdmissionStage::Carrier))
            .with_framing(framing);
        let ticket = adm.ticket_verifier().map(|(_, reject)| reject);
        let mut prefix = Vec::new();
        if records && (adm.peek() > 0 || head_deferred) {
            let oversized = if head_deferred {
                Outcome::TooLarge
            } else {
                Outcome::Closed
            };
            // A rejection that hands the carrier on or stalls it takes any
            // message a carrier may have.
            let most = if ticket.is_some_and(|reject| reject != PrefixRejection::Close) {
                crate::MAX_ADMISSION_MESSAGE
            } else {
                adm.max_message()
            };
            match self.read(&mut pipe, Want::Message(most), &mut prefix, deadline) {
                Waited::Done(Ok(_)) if !prefix.is_empty() => {}
                Waited::Done(Err(e)) if is_message_too_large(&e) => {
                    let stall = match ticket {
                        Some(reject) if reject != PrefixRejection::Close => {
                            self.reserve_stall() == Admit::Stall
                        }
                        _ => {
                            self.settle(oversized);
                            false
                        }
                    };
                    if stall {
                        self.stall(pipe);
                    }
                    return Err(HandleError::NotAdmitted.into());
                }
                Waited::Late => {
                    let verdict = self.reject_late(adm, &info, prefix, true);
                    return self.conclude(verdict, pipe);
                }
                Waited::Done(_) | Waited::Closed => {
                    self.settle(Outcome::Closed);
                    return Err(HandleError::NotAdmitted.into());
                }
            }
            if prefix.len() > adm.max_message() {
                let Some(reject) = ticket else {
                    self.settle(oversized);
                    return Err(HandleError::NotAdmitted.into());
                };
                let verdict = self.finish(reject.verdict(), &info, prefix);
                return self.conclude(verdict, pipe);
            }
        } else if !records && adm.peek() > 0 {
            match self.read(&mut pipe, Want::Bytes(adm.peek()), &mut prefix, deadline) {
                Waited::Done(_) => {}
                Waited::Late => {
                    let verdict = self.reject_late(adm, &info, prefix, head_deferred);
                    return self.conclude(verdict, pipe);
                }
                Waited::Closed => {
                    self.settle(Outcome::Closed);
                    return Err(HandleError::NotAdmitted.into());
                }
            }
        }
        let reader = (!records).then_some(&mut pipe);
        let verdict = self.decide_on((adm, deadline), &info, prefix, reader);
        self.conclude(verdict, pipe)
    }

    /// Carries a final verdict on the carrier out.
    fn conclude(&mut self, verdict: Admit, pipe: PipeIo) -> Result<PipeIo, Stopped> {
        match verdict {
            Admit::Accept(rest) => return Ok(pipe.with_prefix(rest)),
            Admit::Fallback(replay) | Admit::TakeOver(replay) => {
                if self.fall_back(pipe, replay).is_none() {
                    return Err(self.ended());
                }
            }
            Admit::Stall => self.stall(pipe),
            Admit::Close | Admit::Defer => {}
        }
        Err(HandleError::NotAdmitted.into())
    }

    /// The decision on `prefix` at `info`'s stage, again on a longer one
    /// read from `pipe` after each [`AdmissionVerdict::More`], within the
    /// peek timeout, counted once it is final.
    fn decide_on(
        &mut self,
        (adm, deadline): (&Admission, Option<Instant>),
        info: &CarrierInfo,
        mut prefix: Vec<u8>,
        mut pipe: Option<&mut PipeIo>,
    ) -> Admit {
        let ticket = adm.ticket_verifier();
        if let Some((_, reject)) = ticket
            && info.is_early_data()
        {
            return self.finish(reject.verdict(), info, prefix);
        }
        if info.is_head() && info.upgrade && adm.defers_ticket_upgrade() {
            return Admit::Defer;
        }
        // A decision reads the exporter's values synchronously.
        if let Some(e) = info.exporter().filter(|e| !e.is_resolved()) {
            match self.wait(deadline, e.resolve()) {
                Waited::Done(()) => {}
                Waited::Late => {
                    let suppress = info.upgrade || info.framing == Framing::Records;
                    return self.reject_late(adm, info, prefix, suppress);
                }
                Waited::Closed => return self.close(Outcome::Closed),
            }
        }
        if let Some((verifier, reject)) = ticket {
            let clock = self.inner.config.runtime.clock_domain.clone();
            let attempt = crate::PrefixDeadline::new(clock, deadline);
            let worker = self.held.admission_worker();
            let work = crate::proto::decision::host_future(|| {
                verifier.redeem::<Blocking>(info, &prefix, attempt, worker)
            });
            let verdict = match self.wait(deadline, work) {
                Waited::Done(Some(Some((skip, principal)))) if !self.elapsed(deadline) => {
                    self.bound_prefix = principal;
                    AdmissionVerdict::accept(skip)
                }
                Waited::Closed => return self.close(Outcome::Closed),
                _ => reject.verdict(),
            };
            return self.finish(verdict, info, prefix);
        }
        let mut short = false;
        loop {
            let held = &mut *self.held;
            let decision = crate::Decision::catch(|| {
                adm.decider()
                    .expect("host admission decider")
                    .decide_with_worker(info.clone(), &prefix, &mut || held.admission_worker())
            });
            let decision = match decision {
                None => return self.close(Outcome::Closed),
                Some(crate::Decision::Now(decision)) => decision,
                Some(later @ crate::Decision::Later(_)) => {
                    match self.wait(deadline, later.settle()) {
                        Waited::Done(Some(decision)) => decision,
                        Waited::Late => return self.close(Outcome::PeekTimedOut),
                        // Panicked, or cancelled with the listener.
                        Waited::Done(None) | Waited::Closed => return self.close(Outcome::Closed),
                    }
                }
            };
            if self.elapsed(deadline) {
                return self.close(Outcome::PeekTimedOut);
            }
            let crate::AdmissionDecision { verdict, variant } = decision;
            self.variant = variant;
            let round = Round {
                stage: info.stage,
                framing: info.framing,
                upgrade: info.upgrade,
                len: prefix.len(),
                can_read: pipe.as_ref().is_some_and(|p| p.has_reader()),
                short,
                max_peek: adm.max_peek(),
            };
            match step(verdict, &round) {
                Step::Defer => return Admit::Defer,
                Step::Final(verdict) => return self.finish(verdict, info, prefix),
                Step::Read(need) => {
                    let Some(pipe) = pipe.as_deref_mut() else {
                        unreachable!("a read without a reader");
                    };
                    let more = Want::Bytes(need - prefix.len());
                    match self.read(pipe, more, &mut prefix, deadline) {
                        Waited::Done(_) => short = prefix.len() < need,
                        Waited::Late => return self.reject_late(adm, info, prefix, info.upgrade),
                        Waited::Closed => return self.close(Outcome::Closed),
                    }
                }
            }
        }
    }

    fn close(&mut self, outcome: Outcome) -> Admit {
        self.settle(outcome);
        Admit::Close
    }

    /// The peek timeout passed before the decision had its bytes: a ticket
    /// is refused, an ordinary byte stream may go to the fallback.
    fn reject_late(
        &mut self,
        adm: &Admission,
        info: &CarrierInfo,
        prefix: Vec<u8>,
        suppress_fallback: bool,
    ) -> Admit {
        if let Some((_, reject)) = adm.ticket_verifier() {
            self.finish(reject.verdict(), info, prefix)
        } else if adm.fallback_on_peek_timeout() && !suppress_fallback {
            self.finish(AdmissionVerdict::Fallback { value: None }, info, prefix)
        } else {
            self.close(Outcome::PeekTimedOut)
        }
    }

    /// Counts a final verdict, or keeps what its handover needs.
    fn finish(
        &mut self,
        verdict: AdmissionVerdict,
        info: &CarrierInfo,
        mut prefix: Vec<u8>,
    ) -> Admit {
        let (value, outcome) = match verdict {
            AdmissionVerdict::Accept { skip, value } => {
                self.carrier.clock.begin_first(self.carrier.now());
                self.settle(Outcome::Accepted);
                self.admitted = true;
                self.carrier.describe(|c| c.info = info.clone());
                self.value = value;
                prefix.drain(..skip);
                return Admit::Accept(prefix);
            }
            AdmissionVerdict::Fallback { value } => (value, Outcome::Fallback),
            AdmissionVerdict::Takeover { value } => (value, Outcome::Takeover),
            AdmissionVerdict::Stall => return self.reserve_stall(),
            _ => return self.close(Outcome::Closed),
        };
        // A request's fallback may be its adapter's answer.
        if !self.has_fallback() && (outcome == Outcome::Takeover || !info.is_head()) {
            return self.reserve_stall();
        }
        self.handover = Some((info.clone(), value, outcome));
        if outcome == Outcome::Takeover {
            Admit::TakeOver(prefix)
        } else {
            Admit::Fallback(prefix)
        }
    }

    /// Counts the carrier as stalled, or closes it when the listener closed
    /// or a new carrier took the slot.
    fn reserve_stall(&mut self) -> Admit {
        let stalls = {
            let mut st = self.inner.lock();
            let slot: Option<Slot> = self.held.slot();
            !st.closed && slot.is_some_and(|slot| st.core.stall(slot))
        };
        if stalls && self.held.stall().is_ok() {
            self.settle(Outcome::Stalled);
            Admit::Stall
        } else {
            self.close(Outcome::Closed)
        }
    }

    /// Gives the carrier and its slot up to the fallback and waits for it.
    fn serve(
        &mut self,
        info: CarrierInfo,
        value: Option<AdmittedValue>,
        replay: Vec<u8>,
        pipe: PipeIo,
        outcome: Option<Outcome>,
    ) {
        let Some(fallback) = self.inner.fallback.clone() else {
            return;
        };
        let pipe = match Setup::new(&mut *self.held, pipe).claim(Transfer::Fallback) {
            Ok(pipe) => pipe,
            Err(e) => {
                self.served = Some(Err(e.into()));
                return;
            }
        };
        self.alarm.watchdog.disarm();
        if let Some(outcome) = outcome {
            self.settle(outcome);
        }
        let takeover = Takeover {
            info: info.with_framing(pipe.handshake_framing()),
            replay,
            value,
            pipe,
        };
        let result = host(|| fallback.0(takeover))
            .unwrap_or_else(|| Err(io::Error::other("the fallback panicked")));
        self.served = Some(result.map_err(|e| {
            if let Some(l) = &self.inner.host.logger {
                l.log(
                    crate::LogLevel::Error,
                    "zmux: the listener's fallback failed",
                );
            }
            HandleError::Fallback(FallbackError(Arc::new(e)))
        }));
    }
}

/// Reads and discards what arrives until the carrier ends or is shut down.
fn discard(pipe: &mut PipeIo) {
    let Some(mut reader) = pipe.take_reader() else {
        return;
    };
    let mut buf = vec![0; CHUNK];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return,
            Ok(_) => {}
            Err(e) if is_message_too_large(&e) || crate::driver::is_empty_message(&e) => {}
            Err(_) => return,
        }
    }
}

/// What a [`ReadAhead`] reads.
enum Want {
    /// This many bytes.
    Bytes(usize),
    /// One message, of at most this length.
    Message(usize),
}

enum Chunk {
    Data(Vec<u8>),
    /// The reader back, after `true` its end.
    Done(Reader, io::Result<bool>),
}

/// A read on a thread of its own, so that who waits for it can stop waiting
/// and the carrier still be read later: what arrives meanwhile is kept.
/// Dropped before the reader came back, it ends the carrier, which the
/// thread would hold otherwise.
struct ReadAhead {
    chunks: mpsc::UnboundedReceiver<Chunk>,
    stop: Arc<AtomicBool>,
    closer: Arc<Closer>,
    reader: Option<Reader>,
    /// The reader came back: the thread is over.
    returned: bool,
    /// What was read and not yet taken.
    data: Option<Vec<u8>>,
}

impl ReadAhead {
    fn start(mut reader: Reader, want: Want, closer: Arc<Closer>) -> io::Result<Self> {
        let (send, chunks) = mpsc::unbounded_channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        thread::Builder::new()
            .name("zmux-admission-read".into())
            .spawn(move || {
                let result = match want {
                    Want::Bytes(need) => read_bytes(&mut reader, need, &stopped, &send),
                    Want::Message(most) => read_first_message(&mut reader, most, &send),
                };
                let _ = send.send(Chunk::Done(reader, result));
            })?;
        Ok(Self {
            chunks,
            stop,
            closer,
            reader: None,
            returned: false,
            data: None,
        })
    }

    /// What is read until the reader is back; `true` at the carrier's end.
    async fn collect(&mut self, into: &mut Vec<u8>) -> io::Result<bool> {
        loop {
            match self.chunks.recv().await {
                Some(Chunk::Data(data)) => into.extend_from_slice(&data),
                Some(Chunk::Done(reader, result)) => {
                    self.reader = Some(reader);
                    self.returned = true;
                    return result;
                }
                // The carrier's reader panicked.
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
    }

    /// The carrier's reader, what the thread still reads first.
    fn into_reader(mut self, framing: Framing) -> Reader {
        if let Some(reader) = self.reader.take() {
            return reader;
        }
        self.stop.store(true, Ordering::Relaxed);
        if framing == Framing::Records {
            Reader::Messages(Box::new(MessagesAhead(self)))
        } else {
            Reader::Io(Box::new(self))
        }
    }

    /// Waits until there is data or the reader is back; `false` at the end.
    fn fill(&mut self) -> io::Result<bool> {
        while self.data.is_none() && self.reader.is_none() {
            match run(self.chunks.recv(), None).flatten() {
                Some(Chunk::Data(data)) => self.data = Some(data),
                Some(Chunk::Done(reader, result)) => {
                    self.reader = Some(reader);
                    self.returned = true;
                    if !matches!(result, Ok(false)) {
                        return result.map(|_| false);
                    }
                }
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
        Ok(true)
    }
}

impl Drop for ReadAhead {
    fn drop(&mut self) {
        while let Ok(chunk) = self.chunks.try_recv() {
            self.returned |= matches!(chunk, Chunk::Done(..));
        }
        if !self.returned {
            (self.closer)(Shutdown::Both);
        }
    }
}

impl Read for ReadAhead {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if !self.fill()? {
            return Ok(0);
        }
        let Some(mut data) = self.data.take() else {
            let reader = self.reader.as_mut().expect("filled");
            return reader.read(out);
        };
        let n = data.len().min(out.len());
        out[..n].copy_from_slice(&data[..n]);
        if n < data.len() {
            data.drain(..n);
            self.data = Some(data);
        }
        Ok(n)
    }
}

/// [`ReadAhead`] of a message carrier.
struct MessagesAhead(ReadAhead);

impl Read for MessagesAhead {
    /// The payload of the message [`RecordRead::next_len`] announced.
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.0.data.is_some() {
            return self.0.read(out);
        }
        match &mut self.0.reader {
            Some(Reader::Messages(reader)) => reader.read(out),
            _ => Ok(0),
        }
    }
}

impl RecordRead for MessagesAhead {
    fn next_len(&mut self, header: &mut [u8; 16]) -> io::Result<Option<usize>> {
        if !self.0.fill()? {
            return Ok(None);
        }
        if let Some(data) = &self.0.data {
            return Ok(Some(data.len()));
        }
        match &mut self.0.reader {
            Some(Reader::Messages(reader)) => reader.next_len(header),
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }
}

fn read_bytes(
    reader: &mut Reader,
    need: usize,
    stop: &AtomicBool,
    send: &mpsc::UnboundedSender<Chunk>,
) -> io::Result<bool> {
    let mut buf = [0; CHUNK];
    let mut left = need;
    while left > 0 && !stop.load(Ordering::Relaxed) {
        match reader.read(&mut buf[..left.min(CHUNK)]) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                left -= n;
                let _ = send.send(Chunk::Data(buf[..n].to_vec()));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

fn read_first_message(
    reader: &mut Reader,
    most: usize,
    send: &mpsc::UnboundedSender<Chunk>,
) -> io::Result<bool> {
    let data = match reader {
        Reader::Messages(reader) => {
            let Some(len) = reader.next_len(&mut [0; 16])? else {
                return Ok(true);
            };
            if len > most {
                io::copy(&mut reader.take(len as u64), &mut io::sink())?;
                return Err(message_too_large());
            }
            let mut data = vec![0; len];
            reader.read_exact(&mut data)?;
            data
        }
        Reader::Prefix(prefix @ Some(_), _) => prefix.take().unwrap_or_default(),
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let _ = send.send(Chunk::Data(data));
    Ok(false)
}
