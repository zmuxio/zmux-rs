//! Activation holds: a pipe attached on the accepting side waits for the
//! host's activation hook before any further engine I/O on its carrier.
//!
//! A Join pipe is held from its confirmation: it is not sendable for data,
//! reinjection, control or `CONNECTION_CLOSE`, and writes nothing. The
//! responder's bootstrap pipe writes its transport-parameters record (and
//! nothing else in that batch) first; once that write has returned and the
//! peer's parameters are processed the driver takes the activation point,
//! and the pipe's reads and writes wait for the release. A held pipe is not
//! waited for by the session's close. A `CONNECTION_CLOSE` that becomes
//! pending before the activation point follows the parameters; one that
//! becomes pending while the hook runs waits for its return: written after
//! a release, never after a failure.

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
    /// until [`Self::release_active`]. Before any I/O, or behind parameters
    /// that were written already.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn arm_bootstrap_hold(&mut self) {
        self.boot_hold = Some(if self.params_written {
            BootHold::Written
        } else {
            BootHold::Armed
        });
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

    /// Whether the pipe writes nothing for an activation hold: the single
    /// "may this pipe write" predicate of the hold states. While the
    /// bootstrap pipe presents its transport parameters (`Built`,
    /// `Written`) a `CONNECTION_CLOSE` that goes next still follows them;
    /// once the hook runs (`Held`) nothing is written, the close stays
    /// pending until the release, and after a failure (`Failed`) nothing is
    /// written ever.
    pub(crate) fn holds_active(&self, pipe: u64) -> bool {
        (pipe == 0
            && self.boot_hold.is_some_and(|state| match state {
                BootHold::Armed => false,
                BootHold::Built => !self.close_now(),
                #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
                BootHold::Written => !self.close_now(),
                #[cfg(all(feature = "tokio", not(loom)))]
                BootHold::Held | BootHold::Failed => true,
            }))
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
    ///
    /// One core transition, refused once a close is pending or the session
    /// is closing: the pipe then stays presenting, and the close follows its
    /// parameters without the hook.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn take_active_point(&mut self) -> bool {
        if self.boot_hold == Some(BootHold::Written)
            && self.established
            && self.state() < super::State::Closing
            && self.close.is_none()
            && self.close_flush.is_none()
        {
            self.boot_hold = Some(BootHold::Held);
            return true;
        }
        false
    }

    /// Ends the hold of `pipe`; returns whether it was held.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn release_active(&mut self, pipe: PipeId, now: Instant) -> bool {
        if pipe.0 == 0 && self.boot_hold.is_some() {
            // Released: a close that became pending while the hook ran goes
            // out through the ordinary close path (bounded by the close
            // linger) while the session is Closing; a Closed session writes
            // nothing more.
            self.boot_hold = None;
            return true;
        }
        // A Join pipe is released only while the session is open: one whose
        // session started closing during its hook is never written on.
        if self.state() >= super::State::Closing {
            return false;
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

#[cfg(all(test, feature = "tokio", not(loom)))]
mod tests {
    use std::time::Instant;

    use super::super::{Config, PipeId, Role, SessionCore, SessionError, State, TransmitBuf};
    use crate::VarInt;
    use crate::proto::record::Framing;

    /// Writes what `from` has for pipe 0 into `to`, reporting it written.
    fn carry(from: &mut SessionCore, to: &mut SessionCore, now: Instant) -> bool {
        let mut out = TransmitBuf::default();
        let mut wire = Vec::new();
        let mut any = false;
        while from.wants_write(PipeId(0)) {
            from.poll_transmit(PipeId(0), now, &mut out);
            if out.is_empty() {
                break;
            }
            wire.clear();
            out.copy_to_vec(&mut wire);
            to.receive(PipeId(0), &wire, now);
            from.pipe_written(PipeId(0), wire.len() as u64, now);
            from.batch_written(PipeId(0).lane(0));
            any = true;
        }
        any
    }

    /// The responder with its parameters written and the client's
    /// processed: one step before its activation point.
    fn presented() -> (SessionCore, SessionCore, Instant) {
        let now = Instant::now();
        let mut client = SessionCore::new(Config::default(), Role::Client, None, now).unwrap();
        let mut server = SessionCore::new(Config::default(), Role::Server, None, now).unwrap();
        client.attach_pipe(PipeId(0), Framing::ByteStream, now);
        server.attach_pipe(PipeId(0), Framing::ByteStream, now);
        server.arm_bootstrap_hold();
        assert!(carry(&mut server, &mut client, now));
        carry(&mut client, &mut server, now);
        (client, server, now)
    }

    #[test]
    fn the_activation_point_is_taken_while_the_session_is_open() {
        let (_, mut server, _) = presented();
        assert!(server.take_active_point());
        assert!(server.holds_active(0));
    }

    /// Entering Activating fails once a close is pending; the close then
    /// follows the parameters and the hook is never called.
    #[test]
    fn a_pending_close_refuses_the_activation_point() {
        let (_, mut server, now) = presented();
        server.close(VarInt::from_u32(7), b"bye", now);
        assert!(!server.take_active_point());
        assert!(!server.holds_active(0));
        let mut out = TransmitBuf::default();
        server.poll_transmit(PipeId(0), now, &mut out);
        assert!(!out.is_empty(), "the close follows the parameters");
    }

    /// The session is established once the local parameters were written
    /// and the peer's processed, and the handshake timeout runs until then:
    /// the peer's parameters alone let output go, and end nothing.
    #[test]
    fn establishment_waits_for_the_local_parameters_to_be_written() {
        use std::time::Duration;

        let wait = Duration::from_secs(5);
        let config = Config {
            timeouts: crate::TimeoutsConfig {
                handshake_timeout: Some(wait),
                ..Default::default()
            },
            ..Config::default()
        };
        for written in [false, true] {
            let (mut client, batch, now) = half_open(config.clone());
            assert!(!client.was_established() && client.peer_ready());
            assert_eq!(client.session_binding(), None);
            if written {
                client.pipe_written(PipeId(0), batch, now);
                assert!(client.was_established());
            }
            client.handle_timeout(now + wait + Duration::from_millis(1));
            if written {
                assert!(client.error().is_none());
            } else {
                assert!(matches!(
                    client.error(),
                    Some(SessionError::HandshakeTimeout)
                ));
            }
        }
    }

    /// A write that completes at the deadline establishes nothing.
    #[test]
    fn the_handshake_deadline_wins_over_completion() {
        let config = Config {
            timeouts: crate::TimeoutsConfig {
                handshake_timeout: Some(std::time::Duration::from_secs(5)),
                ..Default::default()
            },
            ..Config::default()
        };
        let (mut client, batch, now) = half_open(config);
        client.pipe_written(PipeId(0), batch, now + std::time::Duration::from_secs(5));
        assert!(!client.was_established());
        assert!(matches!(
            client.error(),
            Some(SessionError::HandshakeTimeout)
        ));
    }

    /// A session whose only carrier fails before establishment ends: it has
    /// nothing to suspend.
    #[test]
    fn a_carrier_lost_before_establishment_ends_a_resumable_session() {
        let mut config = Config::multipath(crate::proto::session::PipeAuth {
            psk: Some(crate::JoinSecret::new([7; 32])),
            ..Default::default()
        });
        config.multipath.resume_timeout = Some(std::time::Duration::from_secs(60));
        let (mut client, _, now) = half_open(config);
        client.write_failed(PipeId(0), std::io::ErrorKind::BrokenPipe, now);
        assert_eq!(client.state(), State::Closed);
        assert!(matches!(
            client.error(),
            Some(SessionError::PipesLost { .. })
        ));
    }

    /// A client that processed the server's parameters while its carrier
    /// took none of its own batch, whose length it returns.
    fn half_open(config: Config) -> (SessionCore, u64, Instant) {
        let now = Instant::now();
        let mut client = SessionCore::new(config.clone(), Role::Client, None, now).unwrap();
        let mut server = SessionCore::new(config, Role::Server, None, now).unwrap();
        client.attach_pipe(PipeId(0), Framing::ByteStream, now);
        server.attach_pipe(PipeId(0), Framing::ByteStream, now);
        let mut out = TransmitBuf::default();
        server.poll_transmit(PipeId(0), now, &mut out);
        let mut wire = Vec::new();
        out.copy_to_vec(&mut wire);
        let mut mine = TransmitBuf::default();
        client.poll_transmit(PipeId(0), now, &mut mine);
        let batch = mine.len() as u64;
        assert!(batch > 0);
        client.receive(PipeId(0), &wire, now);
        (client, batch, now)
    }
}
