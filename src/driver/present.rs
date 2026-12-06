//! The session a listener presents on a carrier before it classifies it, for
//! both drivers (SPEC.md Section 6.1, carrier handshake completion, rule 4,
//! and Section 13.2 rule 7): whether the listener presents one, its core made
//! from a snapshot of the carrier, its first flight, and the close that ends
//! a carrier dropped after its parameters.

use std::sync::Arc;
use std::time::Instant;

use super::handle::{BootstrapShape, Driver, State};
use crate::error::ConnectError;
use crate::proto::listener::ListenerCore;
use crate::proto::record::Framing;
use crate::proto::session::{Config, PipeId, Role, SessionCore, TransmitBuf};

/// What of a bootstrap carrier the core of a session on it takes, read
/// without holding the carrier (each driver's `PipeIo::bootstrap_pipe`).
pub(crate) struct BootstrapPipe {
    pub(crate) shape: BootstrapShape,
    pub(crate) kind: Option<crate::CarrierKind>,
    pub(crate) variant: Option<Arc<str>>,
    pub(crate) write_overhead: u16,
    pub(crate) reports_failure: bool,
    pub(crate) admitted: Option<crate::AdmittedValue>,
    pub(crate) low_water: bool,
    pub(crate) lanes: bool,
    #[cfg(feature = "tokio")]
    pub(crate) channel: Option<Arc<dyn super::channel::DatagramChannel>>,
}

impl BootstrapPipe {
    /// The carrier this one becomes once an Establish finished on it in
    /// `mode` (its secure first pipe, its handshake exporter, and in Sealed
    /// its Sealed records), its receipts aside: what a transform presents a
    /// session for before the handshake ends. The listener checks it against
    /// the carrier it is handed ([`Self::same_shape`]).
    /// `workspace` is what the driver's Sealed writer holds for the session.
    pub(crate) fn established(
        mut self,
        mode: crate::proto::seal::RecordMode,
        workspace: u64,
    ) -> Self {
        let shape = &mut self.shape;
        shape.exporter = true;
        shape.first_mode = Some(mode);
        if mode == crate::proto::seal::RecordMode::Sealed {
            let lower = shape
                .outbound
                .or(shape.inbound)
                .unwrap_or(Framing::ByteStream);
            let overhead = super::handle::sealed_overhead(lower);
            self.write_overhead = self.write_overhead.saturating_add(overhead);
            shape.max_record = Some(super::handle::sealed_max_record(shape.max_record, overhead));
            shape.inbound = shape.inbound.map(|_| Framing::Records);
            shape.outbound = shape.outbound.map(|_| Framing::Records);
            // A Sealed writer works in its workspace; it hides the connection.
            shape.memory = Some(if shape.outbound.is_some() {
                workspace
            } else {
                0
            });
            self.lanes = false;
            #[cfg(feature = "tokio")]
            {
                self.channel = None;
            }
        }
        self
    }

    /// Whether a core made for `self` suits the carrier `other` describes:
    /// the same shape, the Establish receipts aside (a presented core takes
    /// them once the Establish ended).
    pub(crate) fn same_shape(&self, other: &Self) -> bool {
        let (a, b) = (&self.shape, &other.shape);
        a.exporter == b.exporter
            && a.max_record == b.max_record
            && a.memory == b.memory
            && a.first_mode == b.first_mode
            && a.inbound == b.inbound
            && a.outbound == b.outbound
            && self.write_overhead == other.write_overhead
            && self.lanes == other.lanes
    }

    /// The Establish receipts of the carrier.
    pub(crate) fn establish_receipts(&self) -> crate::shaping::EstablishReceipts {
        self.shape.establish_receipts
    }
}

/// The core of a server session on the carrier `pipe` describes, with what
/// the carrier offers that its parameters announce, and before any I/O: a
/// listener writes its first flight ([`first_flight`]) while it classifies
/// the carrier, and starts the session on it.
pub(crate) fn bootstrap_core<D: Driver>(
    pipe: &BootstrapPipe,
    config: Arc<Config>,
    (role, transport): (Role, Option<Role>),
    locator: Option<&[u8]>,
    listener_budget: Option<Arc<crate::proto::memory::Ledger>>,
) -> Result<SessionCore, ConnectError> {
    let mut core = State::<D>::bootstrap_core(
        config,
        role,
        transport,
        locator,
        pipe.shape,
        listener_budget,
    )?;
    // As `CarrierInfo::describe` will: the first flight is shaped and sized
    // by these.
    core.set_pipe_carrier(PipeId(0), pipe.kind);
    core.set_pipe_variant(PipeId(0), pipe.variant.clone());
    core.set_pipe_write_overhead(PipeId(0), pipe.write_overhead);
    core.set_pipe_reports_failure(PipeId(0), pipe.reports_failure);
    if let Some(max) = pipe.shape.max_record {
        let _ = core.set_pipe_max_record(PipeId(0), max);
    }
    core.set_pipe_admitted(PipeId(0), pipe.admitted.clone());
    core.set_pipe_low_water(PipeId(0), pipe.low_water);
    core.set_pipe_lanes(PipeId(0), pipe.lanes);
    #[cfg(feature = "tokio")]
    if let Some(ch) = pipe
        .channel
        .as_ref()
        .filter(|_| core.config().enable_datagrams)
    {
        let (capacity, room) = ch.datagram_capacity();
        core.set_pipe_channel(PipeId(0), ch.channel_prefix(), capacity, room);
    }
    Ok(core)
}

/// The first flight of a bootstrap core ([`bootstrap_core`]): the units its
/// bootstrap pipe writes first (its parameters), grouped by carrier
/// message or shaped write boundary, empty when the core holds them,
/// and the batch they came in, which [`first_flight_written`] reports on.
pub(crate) fn first_flight(core: &mut SessionCore, now: Instant) -> (Vec<Vec<u8>>, TransmitBuf) {
    let mut out = TransmitBuf::default();
    if core.wants_write(PipeId(0)) {
        core.poll_transmit(PipeId(0), now, &mut out);
    }
    (batch_units(&out), out)
}

/// The units of a batch of pipe 0: grouped by carrier message or shaped
/// write boundary.
pub(crate) fn batch_units(out: &TransmitBuf) -> Vec<Vec<u8>> {
    let mut bytes = Vec::new();
    out.copy_to_vec(&mut bytes);
    let lens = out.message_lens();
    if lens.is_empty() {
        let units = if !out.write_boundaries().is_empty() {
            let mut start = 0;
            out.write_boundaries()
                .iter()
                .copied()
                .chain([bytes.len()])
                .map(|end| {
                    let unit = bytes[start..end].to_vec();
                    start = end;
                    unit
                })
                .collect()
        } else if bytes.is_empty() {
            Vec::new()
        } else {
            vec![bytes]
        };
        return units;
    }
    let mut at = 0;
    lens.iter()
        .map(|&n| {
            let unit = bytes[at..at + n].to_vec();
            at += n;
            unit
        })
        .collect()
}

/// The carrier took the first flight of `presented`, `bytes` of it: reported
/// as a driver reports a batch it wrote (its accepted prefix, which settles
/// the shaping ledger, then the bytes written and the batch's end).
pub(crate) fn first_flight_written(presented: &mut Presented, bytes: u64, now: Instant) {
    let (Some(core), Some(out)) = (presented.core.as_mut(), presented.flight.as_mut()) else {
        return;
    };
    let lane = PipeId(0).lane(0);
    let accepted = if out.is_records() {
        out.records().last().map_or(0, |r| r.end)
    } else {
        bytes
    };
    core.transmit_progress(lane, out, accepted, true, now);
    core.pipe_written(PipeId(0), bytes, now);
    core.batch_written(lane);
    presented.flight = None;
}

/// The session a listener's carrier would start, presented before the
/// listener classified the carrier.
pub(crate) struct Presented {
    /// `None` when nothing was presented.
    pub(crate) core: Option<SessionCore>,
    pub(crate) config: Arc<Config>,
    pub(crate) locator: Option<Vec<u8>>,
    /// The listener's memory pressure before the core took its memory.
    pub(crate) pressure: bool,
    /// The batch of the core's first flight, until it is reported written.
    pub(crate) flight: Option<TransmitBuf>,
    /// The hold on the core's Locator, whose joins wait for the session's
    /// registration (dropped once it is registered, or with this).
    pub(crate) pending: Option<super::handle::PendingLocator>,
}

/// Whether a listener in this state would start a new session now, and so
/// presents one: one that refuses writes its refusal instead, once the
/// carrier is classified.
pub(crate) fn presents(core: &ListenerCore, closed: bool, pressure: bool, queued: usize) -> bool {
    // A full queue can drain before publication. Leave the first flight
    // to the session driver so it can send parameters and a refusal together.
    !closed
        && !core.shutting_down()
        && core.bootstrap_refusal().is_none()
        && !pressure
        && !core.accept_queue_full(queued)
}

/// Each session of a listener has its own locator unless one is configured.
pub(crate) fn own_locator(config: &Config, instance_id: &[u8]) -> Option<Vec<u8>> {
    (config.offers_multipath() && config.own_locator().is_empty())
        .then(|| crate::proto::listener::random_locator(instance_id))
}

/// Makes the core of `presented` for the carrier `bootstrap` describes and
/// takes its first flight, not marked written. `None`, and no core, when a
/// hook holds the first flight (`before_active`) or the core cannot be had
/// now: the session then writes its parameters itself once the carrier is
/// classified.
pub(crate) fn present_core<D: Driver>(
    presented: &mut Presented,
    bootstrap: &BootstrapPipe,
    (ledger, pending): (
        Arc<crate::proto::memory::Ledger>,
        &Arc<super::handle::PendingLocators>,
    ),
    pressure: bool,
    now: Instant,
) -> Option<Vec<Vec<u8>>> {
    presented.core = None;
    presented.flight = None;
    presented.pending = None;
    if presented.config.before_active.is_some() {
        return None;
    }
    presented.pressure = pressure;
    let mut core = bootstrap_core::<D>(
        bootstrap,
        presented.config.clone(),
        (Role::Server, Some(Role::Server)),
        presented.locator.as_deref(),
        Some(ledger),
    )
    .ok()?;
    let (units, flight) = first_flight(&mut core, now);
    // Its parameters may reach the peer before the listener registers the
    // session: joins naming its Locator wait for that.
    let locator = core.local_locator();
    if !locator.is_empty() {
        presented.pending = Some(pending.hold(locator.to_vec()));
    }
    presented.core = Some(core);
    presented.flight = Some(flight);
    Some(units)
}

/// The close of a session that never started, written after the
/// parameters its core presented: the core's own `CONNECTION_CLOSE`,
/// encoded with the carrier's shaping plan as any close of a session that
/// never started. `application` is a host refusal's application close;
/// without one the transport error `transport` (`NO_ERROR` for a carrier
/// the listener drops, `CONNECTION_REFUSED` for a refusal). The units to
/// write, as [`batch_units`] groups them.
pub(crate) fn unstarted_close(
    core: &mut SessionCore,
    transport: crate::proto::TransportErrorCode,
    application: Option<(crate::VarInt, &[u8])>,
    now: Instant,
) -> Vec<Vec<u8>> {
    core.close_unstarted(transport, application, now);
    let mut out = TransmitBuf::default();
    core.poll_transmit(PipeId(0), now, &mut out);
    batch_units(&out)
}
