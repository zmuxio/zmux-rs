//! Activation holds: a pipe attached on the accepting side waits for the
//! host's activation hook before any further engine I/O on its carrier.
//!
//! A Join pipe is held from its confirmation: it is not sendable for data,
//! reinjection, control or `CONNECTION_CLOSE`, and writes nothing. The
//! responder's bootstrap pipe writes its transport-parameters record (and
//! nothing else in that batch) first; once that write has returned and the
//! peer's parameters are processed the driver takes the activation point,
//! and the pipe's reads and writes wait for the release. A held pipe is not
//! waited for by the session's close; a pending `CONNECTION_CLOSE` is
//! written on the bootstrap pipe after its parameters, whatever the hook
//! does.

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
use std::time::Instant;

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
use super::PipeId;
use super::SessionCore;
#[cfg(all(feature = "tokio", not(loom)))]
use crate::VarInt;
#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
use crate::proto::session::LaneId;

/// The bootstrap pipe's progress towards its activation point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BootHold {
    /// The transport-parameters record is still to be built.
    Armed,
    /// The batch with the record was built and is being written.
    Built,
    /// That write returned.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    Written,
    /// The driver runs the hook.
    #[cfg(all(feature = "tokio", not(loom)))]
    Held,
    /// The hook failed: the session aborts without writing on the pipe.
    #[cfg(all(feature = "tokio", not(loom)))]
    Failed,
}

impl SessionCore {
    /// The responder's bootstrap pipe stops after its transport parameters
    /// until [`Self::release_active`]. Before any I/O.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn arm_bootstrap_hold(&mut self) {
        self.boot_hold = Some(BootHold::Armed);
    }

    /// The confirmed Join pipe waits for [`Self::release_active`].
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn hold_active(&mut self, pipe: PipeId, now: Instant) {
        if let Some(o) = self.out_mut(pipe.0) {
            o.hold_active();
            self.views_changed();
            self.after_pipe_change(now);
        }
    }

    /// Whether the pipe writes nothing for an activation hold. The
    /// bootstrap pipe's hold gives way to a `CONNECTION_CLOSE` that goes
    /// next: it follows the transport parameters without waiting for the
    /// hook.
    pub(crate) fn holds_active(&self, pipe: u64) -> bool {
        #[cfg(all(feature = "tokio", not(loom)))]
        let failed = self.boot_hold == Some(BootHold::Failed);
        #[cfg(not(all(feature = "tokio", not(loom))))]
        let failed = false;
        (pipe == 0
            && self.boot_hold.is_some_and(|state| state != BootHold::Armed)
            && (!self.close_now() || failed))
            || self
                .out_ref(pipe)
                .is_some_and(super::pipes::OutPipe::active_held)
    }

    /// A `CONNECTION_CLOSE` goes before any further output: built, or its
    /// graceful flush is over.
    fn close_now(&self) -> bool {
        self.close.as_ref().is_some_and(|c| c.wait.is_none())
            || self.close_flush.is_some() && self.close_flushed()
    }

    /// Whether the driver must not read the pipe's carrier.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn reads_held(&self, pipe: u64) -> bool {
        pipe == 0 && matches!(self.boot_hold, Some(BootHold::Held | BootHold::Failed))
    }

    /// The hook failed: the session aborts, and the pipe writes nothing
    /// more, `CONNECTION_CLOSE` included.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn fail_active(&mut self, code: VarInt, reason: &[u8], now: Instant) {
        self.boot_hold = Some(BootHold::Failed);
        self.abort(code, reason, now);
    }

    /// The batch being built carries the bootstrap transport parameters
    /// and must end with their record.
    pub(super) fn boot_tp_only(&self, pipe: u64) -> bool {
        pipe == 0 && self.boot_hold == Some(BootHold::Armed)
    }

    pub(super) fn boot_tp_built(&mut self) {
        self.boot_hold = Some(BootHold::Built);
    }

    /// A batch of `lane` was written completely.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn batch_written(&mut self, lane: LaneId) {
        if lane.pipe.0 == 0 && lane.lane.0 == 0 && self.boot_hold == Some(BootHold::Built) {
            self.boot_hold = Some(BootHold::Written);
        }
    }

    /// The bootstrap activation point, once: the local parameters were
    /// written and the peer's processed. From now on the pipe's reads wait too.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn take_active_point(&mut self) -> bool {
        if self.boot_hold == Some(BootHold::Written) && self.established {
            self.boot_hold = Some(BootHold::Held);
            return true;
        }
        false
    }

    /// Ends the hold of `pipe`; returns whether it was held.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn release_active(&mut self, pipe: PipeId, now: Instant) -> bool {
        if pipe.0 == 0 && self.boot_hold.is_some() {
            self.boot_hold = None;
            return true;
        }
        let Some(o) = self.out_mut(pipe.0).filter(|o| o.active_held()) else {
            return false;
        };
        o.release_active(now);
        self.views_changed();
        self.report_hold(pipe.0);
        self.after_pipe_change(now);
        true
    }
}
