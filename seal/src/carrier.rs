//! What Establish needs of a carrier, so that one implementation runs on both drivers. On
//! the std driver a call simply blocks in its first poll.

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use zmux::__private::CarrierSetup;
use zmux::__private::seal::{Framing, RecordMode};
use zmux::{AdmittedValue, CarrierKind, ClockDomain, HandleError, SecureLayer};

use crate::establish::read_frame;
use crate::exporter_of;

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "reply timeout passed")
}

pub(crate) trait Carrier: Sized + Send {
    fn framing(&self) -> Framing;
    fn kind(&self) -> Option<CarrierKind>;
    fn variant(&self) -> Option<Arc<str>>;
    /// The carrier's own write overhead.
    fn overhead(&self) -> u16;
    fn read(&mut self, into: &mut Vec<u8>) -> impl Future<Output = io::Result<usize>> + Send;
    fn write(&mut self, unit: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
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
            zmux::__private::while_open(clock.sleep_until(deadline), read_frame(self, framing, buf))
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
    /// The setup the listener gave the carrier itself (the std driver's), taken out.
    #[cfg(any(feature = "blocking", test))]
    fn take_setup(&mut self) -> Option<CarrierSetup> {
        None
    }
    /// The parameters the listener offers for the carrier this one becomes in `layer`, one
    /// unit per carrier write; an error refuses the client.
    fn offer_parameters(
        &self,
        setup: &CarrierSetup,
        layer: SecureLayer,
    ) -> Result<Option<Vec<Vec<u8>>>, HandleError>;
}

impl Carrier for zmux::PipeIo {
    fn framing(&self) -> Framing {
        self.handshake_framing()
    }
    fn kind(&self) -> Option<CarrierKind> {
        self.carrier()
    }
    fn variant(&self) -> Option<Arc<str>> {
        self.variant().cloned()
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
    fn offer_parameters(
        &self,
        setup: &CarrierSetup,
        layer: SecureLayer,
    ) -> Result<Option<Vec<Vec<u8>>>, HandleError> {
        self.offer_parameters(setup, Some(layer))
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
    fn variant(&self) -> Option<Arc<str>> {
        self.variant().cloned()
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
    fn binding(&self) -> Option<Vec<u8>> {
        self.bound_exporter()
    }
    fn early_data_possible(&self) -> bool {
        false
    }
    type Wait = zmux::blocking::adapter::HandshakeWait;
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
    fn take_setup(&mut self) -> Option<CarrierSetup> {
        zmux::blocking::PipeIo::take_setup(self)
    }
    fn offer_parameters(
        &self,
        setup: &CarrierSetup,
        layer: SecureLayer,
    ) -> Result<Option<Vec<Vec<u8>>>, HandleError> {
        self.offer_parameters(setup, Some(layer))
    }
}
