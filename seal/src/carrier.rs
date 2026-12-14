//! What Establish needs of a carrier, so that one implementation runs on both drivers. On
//! the std driver a call simply blocks in its first poll.

use std::future::Future;
use std::io;
use std::time::Duration;

use zmux::proto::seal::{Framing, RecordMode};
use zmux::{AdmittedValue, CarrierKind, ClockDomain};

use crate::establish::read_frame;
use crate::exporter_of;

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "reply timeout passed")
}

pub(crate) trait Carrier: Sized + Send {
    fn framing(&self) -> Framing;
    fn kind(&self) -> Option<CarrierKind>;
    /// The carrier's own write overhead.
    fn overhead(&self) -> u16;
    fn read(&mut self, into: &mut Vec<u8>) -> impl Future<Output = io::Result<usize>> + Send;
    fn write(&mut self, unit: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    /// Ends the sending half after a final record.
    fn shutdown_write(&mut self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
    /// The Binding: `None` without the Bound contract or an exporter on a half.
    fn binding(&self) -> Option<Vec<u8>>;
    fn early_data_possible(&self) -> bool;
    /// What a wait of the handshake ends with: the carrier's shutdown on the std driver.
    type Wait: Send + Sync;
    fn wait(&self, clock: &ClockDomain) -> Self::Wait;
    /// Waits as a shaper said.
    fn sleep(wait: &Self::Wait, d: Duration) -> impl Future<Output = ()> + Send;
    /// Reads one unit, failing with `TimedOut` once `limit` passes. The std driver's reads
    /// block, so there the carrier is shut down at the limit, which needs a closer; without
    /// one the read is not bounded.
    fn read_unit_within(
        &mut self,
        clock: &ClockDomain,
        framing: Framing,
        buf: &mut Vec<u8>,
        limit: Duration,
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send {
        async move {
            let deadline = clock.now().checked_add(limit);
            zmux::adapter::while_open(clock.sleep_until(deadline), read_frame(self, framing, buf))
                .await
                .unwrap_or_else(|| Err(timed_out()))
        }
    }
    /// The carrier of a finished handshake; `rest` is what was read beyond it.
    fn finish(self, rest: Vec<u8>, complete: zmux_seal_proto::Complete, mode: RecordMode) -> Self;
    fn admitted(self, value: AdmittedValue) -> Self;
    /// With the padding bytes the handshake added.
    fn with_establish_receipts(self, receipts: zmux::shaping::EstablishReceipts) -> Self;
    /// The carrier with what was read of it first.
    fn replay(self, read: Vec<u8>) -> Self;
    /// The finished carrier with the peer's carrier first bytes in front of what it
    /// delivers next.
    fn first_bytes(self, first: Vec<u8>) -> Self {
        if first.is_empty() {
            self
        } else {
            self.replay(first)
        }
    }
    /// The listener's presenter of the session a carrier would start, for the
    /// carrier first bytes of message 2.
    type Presenter: Send;
    /// The presenter the listener gave the carrier itself (the std driver's), taken out.
    #[cfg(any(feature = "blocking", test))]
    fn take_presenter(&mut self) -> Option<Self::Presenter> {
        None
    }
    /// The presenter with the PSK identity of the Establish's message 1.
    fn identify(presenter: Self::Presenter, identity: Vec<u8>) -> Self::Presenter {
        let _ = identity;
        presenter
    }
    /// The configuration selected for the Establish, retained by the presenter.
    fn configure_establish(
        presenter: &mut Self::Presenter,
        mode: RecordMode,
    ) -> impl Future<Output = Option<&mut zmux::Config>> + Send {
        let _ = (presenter, mode);
        std::future::ready(None)
    }
    /// The first flight of the session the listener presents on this carrier, for the
    /// carrier its Establish in `mode` gives: one unit per carrier write, empty when none is
    /// presented.
    fn first_flight<'a>(
        &self,
        presenter: &'a mut Self::Presenter,
        mode: RecordMode,
    ) -> impl Future<Output = Vec<Vec<u8>>> + Send + 'a {
        let _ = (presenter, mode);
        std::future::ready(Vec::new())
    }
    /// Drops the first flight without dropping its configuration if it cannot be embedded.
    fn discard_first_flight(presenter: &mut Self::Presenter) {
        let _ = presenter;
    }
    /// The finished carrier with the PSK identity of its Establish, if any.
    fn psk_identity(self, identity: Option<Vec<u8>>) -> Self {
        let _ = identity;
        self
    }
    /// The close of the session `presenter` presented, refused by the gate after its
    /// parameters went out: written by the session core (Section 4.4), never a record
    /// Establish assembles; empty when no session was presented.
    fn refusal(
        presenter: &mut Self::Presenter,
        refusal: Option<&crate::RefusalError>,
    ) -> Vec<Vec<u8>> {
        let _ = (presenter, refusal);
        Vec::new()
    }
    /// The finished carrier with the session presented on it, if any.
    fn presented(self, presenter: Option<Self::Presenter>) -> Self {
        let _ = presenter;
        self
    }
}

impl Carrier for zmux::PipeIo {
    fn framing(&self) -> Framing {
        self.handshake_framing()
    }
    fn kind(&self) -> Option<CarrierKind> {
        self.carrier()
    }
    fn overhead(&self) -> u16 {
        self.write_overhead()
    }
    async fn read(&mut self, into: &mut Vec<u8>) -> io::Result<usize> {
        self.read_handshake(into).await
    }
    async fn write(&mut self, unit: &[u8]) -> io::Result<()> {
        self.write_handshake(unit).await
    }
    async fn shutdown_write(&mut self) {
        let _ = zmux::PipeIo::shutdown_write(self).await;
    }
    fn binding(&self) -> Option<Vec<u8>> {
        self.bound_exporter()
    }
    fn early_data_possible(&self) -> bool {
        zmux::PipeIo::early_data_possible(self)
    }
    type Wait = ClockDomain;
    fn wait(&self, clock: &ClockDomain) -> ClockDomain {
        clock.clone()
    }
    async fn sleep(clock: &ClockDomain, d: Duration) {
        clock.sleep_until(clock.now().checked_add(d)).await;
    }
    fn finish(self, rest: Vec<u8>, complete: zmux_seal_proto::Complete, mode: RecordMode) -> Self {
        let keep = complete.exporter_only();
        let p = self.with_prefix(rest);
        let p = match complete.into_records() {
            Some((sealer, opener)) => p.seal_records(sealer, opener),
            None => p,
        };
        p.with_secure_first_pipe(mode)
            .with_handshake_exporter(exporter_of(keep))
    }
    fn admitted(self, value: AdmittedValue) -> Self {
        self.with_admitted(value)
    }
    fn with_establish_receipts(self, receipts: zmux::shaping::EstablishReceipts) -> Self {
        self.with_establish_receipts(receipts)
    }
    fn replay(self, read: Vec<u8>) -> Self {
        self.with_prefix(read)
    }
    type Presenter = zmux::adapter::Presenter;
    fn identify(presenter: Self::Presenter, identity: Vec<u8>) -> Self::Presenter {
        presenter.with_psk_identity(identity)
    }
    async fn configure_establish(
        presenter: &mut Self::Presenter,
        mode: RecordMode,
    ) -> Option<&mut zmux::Config> {
        presenter.configure_establish(mode).await
    }
    fn first_flight<'a>(
        &self,
        presenter: &'a mut Self::Presenter,
        mode: RecordMode,
    ) -> impl Future<Output = Vec<Vec<u8>>> + Send + 'a {
        std::future::ready(presenter.configured_establish_flight(self, mode).to_vec())
    }
    fn discard_first_flight(presenter: &mut Self::Presenter) {
        presenter.discard_establish_flight();
    }
    fn psk_identity(self, identity: Option<Vec<u8>>) -> Self {
        match identity {
            Some(id) => self.with_psk_identity(id),
            None => self,
        }
    }
    fn refusal(
        presenter: &mut Self::Presenter,
        refusal: Option<&crate::RefusalError>,
    ) -> Vec<Vec<u8>> {
        presenter.refusal(refusal.map(|r| (r.code, r.reason.as_bytes())))
    }
    fn presented(self, presenter: Option<Self::Presenter>) -> Self {
        match presenter {
            Some(p) => self.with_presenter(p),
            None => self,
        }
    }
}

#[cfg(feature = "blocking")]
#[allow(
    clippy::unused_async_trait_impl,
    reason = "the trait is async; the blocking pipe completes each call in place"
)]
impl Carrier for zmux::blocking::PipeIo {
    fn framing(&self) -> Framing {
        self.handshake_framing()
    }
    fn kind(&self) -> Option<CarrierKind> {
        self.carrier()
    }
    fn overhead(&self) -> u16 {
        self.write_overhead()
    }
    async fn read(&mut self, into: &mut Vec<u8>) -> io::Result<usize> {
        self.read_handshake(into)
    }
    async fn write(&mut self, unit: &[u8]) -> io::Result<()> {
        self.write_handshake(unit)
    }
    async fn shutdown_write(&mut self) {
        zmux::blocking::PipeIo::shutdown_write(self);
    }
    fn binding(&self) -> Option<Vec<u8>> {
        self.bound_exporter()
    }
    fn early_data_possible(&self) -> bool {
        false
    }
    type Wait = zmux::blocking::HandshakeWait;
    fn wait(&self, _: &ClockDomain) -> Self::Wait {
        self.handshake_wait()
    }
    async fn sleep(wait: &Self::Wait, d: Duration) {
        wait.sleep(d);
    }
    async fn read_unit_within(
        &mut self,
        _: &ClockDomain,
        framing: Framing,
        buf: &mut Vec<u8>,
        limit: Duration,
    ) -> io::Result<Vec<u8>> {
        // Disarmed when dropped, at the end of this read.
        let watchdog = self.watchdog(limit)?;
        let r = read_frame(self, framing, buf).await;
        if watchdog.is_some_and(|w| w.fired()) {
            return Err(timed_out());
        }
        r
    }
    fn finish(self, rest: Vec<u8>, complete: zmux_seal_proto::Complete, mode: RecordMode) -> Self {
        let keep = complete.exporter_only();
        let p = self.with_prefix(rest);
        let p = match complete.into_records() {
            Some((sealer, opener)) => p.seal_records(sealer, opener),
            None => p,
        };
        p.with_secure_first_pipe(mode)
            .with_exporter(exporter_of(keep))
    }
    fn admitted(self, value: AdmittedValue) -> Self {
        self.with_admitted(value)
    }
    fn with_establish_receipts(self, receipts: zmux::shaping::EstablishReceipts) -> Self {
        self.with_establish_receipts(receipts)
    }
    fn replay(self, read: Vec<u8>) -> Self {
        self.with_prefix(read)
    }
    type Presenter = zmux::blocking::Presenter;
    fn take_presenter(&mut self) -> Option<Self::Presenter> {
        zmux::blocking::PipeIo::take_presenter(self)
    }
    fn identify(presenter: Self::Presenter, identity: Vec<u8>) -> Self::Presenter {
        presenter.with_psk_identity(identity)
    }
    async fn configure_establish(
        presenter: &mut Self::Presenter,
        _: RecordMode,
    ) -> Option<&mut zmux::Config> {
        presenter.configure_establish()
    }
    fn first_flight<'a>(
        &self,
        presenter: &'a mut Self::Presenter,
        mode: RecordMode,
    ) -> impl Future<Output = Vec<Vec<u8>>> + Send + 'a {
        std::future::ready(presenter.configured_establish_flight(self, mode).to_vec())
    }
    fn discard_first_flight(presenter: &mut Self::Presenter) {
        presenter.discard_establish_flight();
    }
    fn psk_identity(self, identity: Option<Vec<u8>>) -> Self {
        match identity {
            Some(id) => self.with_psk_identity(id),
            None => self,
        }
    }
    fn refusal(
        presenter: &mut Self::Presenter,
        refusal: Option<&crate::RefusalError>,
    ) -> Vec<Vec<u8>> {
        presenter.refusal(refusal.map(|r| (r.code, r.reason.as_bytes())))
    }
    fn presented(self, presenter: Option<Self::Presenter>) -> Self {
        match presenter {
            Some(p) => self.with_presenter(p),
            None => self,
        }
    }
}
