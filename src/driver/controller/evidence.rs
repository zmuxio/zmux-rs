use std::borrow::Borrow;
use std::time::{Duration, Instant};

use super::{ChangeError, ControllerSnapshot, MemberId, MemberSnapshot, PipeId, SessionTarget};
use crate::driver::handle::{Driver, State};
use crate::{
    CapacitySnapshot, CarrierConnId, PipeHalf, PipeStats, QualitySource, ReceiveQuality, SessionId,
};

/// A source measurement used to authorize a replacement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QualityMeasurement {
    /// Directional health advisory alone.
    Health,
    /// Current outgoing protocol RTT.
    CurrentRtt,
    /// Same-source protocol baseline.
    BaselineRtt,
    /// Outgoing delivery window.
    Delivery,
    /// An outgoing physical interval on this connection and counter epoch.
    Loss(CarrierConnId, u64),
    /// Inbound load reported by the peer.
    Load,
    /// Local queue delay for an inbound lane.
    QueueDelay(u64),
    /// Peer-reported physical interval on this carrier.
    PeerLoss(Option<CarrierConnId>),
}

/// An immutable reference to evidence from a controller snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualityReference {
    session: SessionId,
    binding: u64,
    revision: u64,
    policy: (u64, u64),
    pub(super) member: MemberId,
    pipe: PipeId,
    direction: PipeHalf,
    generation: u64,
    measurement: QualityMeasurement,
    version: u64,
    sampled_at: Instant,
    valid_until: Option<Instant>,
}

impl ControllerSnapshot {
    /// Captures the identity and original expiry of currently projected evidence.
    #[must_use]
    pub fn quality_reference(
        &self,
        pipe: PipeId,
        direction: PipeHalf,
        measurement: impl Borrow<QualityMeasurement>,
    ) -> Option<QualityReference> {
        let measurement = measurement.borrow();
        self.evidence
            .iter()
            .find(|input| {
                input.pipe == pipe
                    && input.direction == direction
                    && &input.measurement == measurement
            })
            .cloned()
    }
}

pub(super) fn capture(
    session: SessionId,
    (binding, revision): (u64, u64),
    capacity: CapacitySnapshot<()>,
    members: &[MemberSnapshot],
    paths: &[PipeStats],
) -> std::sync::Arc<[QualityReference]> {
    let mut inputs = Vec::new();
    for member in members {
        for pipe in &member.pipes {
            let Some(path) = paths.iter().find(|p| p.pipe == *pipe) else {
                continue;
            };
            for (direction, evidence) in [
                (PipeHalf::Outbound, path.health.send.evidence),
                (PipeHalf::Inbound, path.health.receive.evidence),
            ] {
                let generation = evidence.map_or(0, |e| e.generation);
                if direction == PipeHalf::Outbound && evidence.is_none() {
                    continue;
                }
                let mut add = |measurement, version, sampled_at, valid_until| {
                    inputs.push(QualityReference {
                        session,
                        binding,
                        revision,
                        policy: policy_stamp(capacity),
                        member: member.id,
                        pipe: *pipe,
                        direction,
                        generation,
                        measurement,
                        version,
                        sampled_at,
                        valid_until,
                    });
                };
                if let Some(evidence) = evidence {
                    add(QualityMeasurement::Health, 0, evidence.since, None);
                }
                if direction == PipeHalf::Outbound {
                    let loss = path.carrier_loss.as_ref().map(|loss| {
                        QualityMeasurement::Loss(loss.connection.clone(), loss.generation)
                    });
                    for measurement in [
                        QualityMeasurement::CurrentRtt,
                        QualityMeasurement::BaselineRtt,
                        QualityMeasurement::Delivery,
                    ]
                    .into_iter()
                    .chain(loss)
                    {
                        if let Some((at, valid_for, version)) = measurement.sample(path)
                            && let Some(until) = at.checked_add(valid_for)
                        {
                            add(measurement, version, at, Some(until));
                        }
                    }
                } else if let Some(receive) = &path.receive_quality {
                    let loss = receive
                        .physical_loss
                        .as_ref()
                        .map(|loss| QualityMeasurement::PeerLoss(loss.value.connection.clone()));
                    for measurement in [
                        QualityMeasurement::CurrentRtt,
                        QualityMeasurement::Delivery,
                        QualityMeasurement::Load,
                    ]
                    .into_iter()
                    .chain(loss)
                    .chain(
                        receive
                            .queue_delay
                            .iter()
                            .map(|delay| QualityMeasurement::QueueDelay(delay.value.lane)),
                    ) {
                        if let Some((at, until, version)) = measurement.receive_sample(receive) {
                            add(measurement, version, at, until);
                        }
                    }
                }
            }
        }
    }
    inputs.into()
}

impl QualityMeasurement {
    fn sample(&self, path: &PipeStats) -> Option<(Instant, Duration, u64)> {
        match self {
            Self::Health | Self::Load | Self::QueueDelay(_) | Self::PeerLoss(_) => None,
            Self::CurrentRtt => path.protocol_rtt.map(|(at, _, age)| (at, age, 0)),
            Self::BaselineRtt => path.protocol_min_rtt.map(|(at, _, age)| (at, age, 0)),
            Self::Delivery => path
                .ack_delivery
                .map(|s| (s.end, s.valid_for, path.delivery_version)),
            Self::Loss(connection, generation) => path
                .carrier_loss
                .as_ref()
                .filter(|loss| &loss.connection == connection && loss.generation == *generation)
                .map(|loss| {
                    (
                        loss.at,
                        super::super::carrier_stats::LOSS_VALIDITY,
                        loss.version,
                    )
                }),
        }
    }

    fn receive_sample(&self, quality: &ReceiveQuality) -> Option<(Instant, Option<Instant>, u64)> {
        match self {
            Self::CurrentRtt => quality.rtt.as_ref().map(|s| (s.at, s.valid_until, 0)),
            Self::Delivery => quality
                .delivery
                .as_ref()
                .map(|s| (s.at, s.valid_until, quality.last_accepted_batch_sequence)),
            Self::Load => quality
                .load
                .as_ref()
                .map(|s| (s.at, s.valid_until, quality.last_accepted_batch_sequence)),
            Self::QueueDelay(lane) => quality
                .queue_delay
                .iter()
                .find(|s| s.value.lane == *lane)
                .map(|s| (s.at, s.valid_until, s.value.generation)),
            Self::PeerLoss(connection) => quality
                .physical_loss
                .as_ref()
                .filter(|s| &s.value.connection == connection)
                .map(|s| (s.at, s.valid_until, s.value.batch_sequence)),
            Self::Health | Self::BaselineRtt | Self::Loss(_, _) => None,
        }
    }
}

fn policy_stamp(capacity: CapacitySnapshot<()>) -> (u64, u64) {
    (capacity.policy_revision, capacity.auth_generation)
}

impl QualityReference {
    /// Original observation time, or the start of the referenced health evidence.
    #[must_use]
    pub const fn sampled_at(&self) -> Instant {
        self.sampled_at
    }

    /// Exclusive end of validity, if referencing a timed measurement.
    #[must_use]
    pub const fn valid_until(&self) -> Option<Instant> {
        self.valid_until
    }

    /// The field referenced by this observation.
    #[must_use]
    pub const fn measurement(&self) -> &QualityMeasurement {
        &self.measurement
    }

    /// The direction of the referenced observation.
    #[must_use]
    pub const fn direction(&self) -> PipeHalf {
        self.direction
    }

    /// Whether the observation originated with the peer or the local endpoint.
    #[must_use]
    pub const fn source(&self) -> QualitySource {
        match (&self.measurement, self.direction) {
            (
                QualityMeasurement::Delivery
                | QualityMeasurement::Load
                | QualityMeasurement::PeerLoss(_),
                PipeHalf::Inbound,
            ) => QualitySource::Peer,
            _ => QualitySource::Local,
        }
    }

    pub(super) fn valid(
        &self,
        session: SessionId,
        capacity: CapacitySnapshot<()>,
        members: &[MemberSnapshot],
        paths: &[PipeStats],
        now: Instant,
    ) -> bool {
        if self.session != session
            || self.policy != policy_stamp(capacity)
            || now < self.sampled_at
            || self.valid_until.is_some_and(|until| now >= until)
            || !members
                .iter()
                .any(|m| m.id == self.member && m.pipes.contains(&self.pipe))
        {
            return false;
        }
        let Some(path) = paths.iter().find(|p| p.pipe == self.pipe) else {
            return false;
        };
        if self.direction == PipeHalf::Inbound && self.measurement != QualityMeasurement::Health {
            // Pipe IDs identify attachments for the life of this session. New samples
            // leave earlier references valid through their original deadlines.
            return path
                .receive_quality
                .as_ref()
                .is_some_and(|receive| match &self.measurement {
                    QualityMeasurement::QueueDelay(lane) => {
                        receive.timing_generations.contains(&(*lane, self.version))
                    }
                    QualityMeasurement::PeerLoss(connection) => receive.connection == *connection,
                    _ => true,
                });
        }
        let direction = match self.direction {
            PipeHalf::Outbound => path.health.send,
            PipeHalf::Inbound => path.health.receive,
        };
        direction
            .evidence
            .is_some_and(|e| e.generation == self.generation)
            && (self.measurement == QualityMeasurement::Health
                || self
                    .measurement
                    .sample(path)
                    .is_some_and(|(_, _, version)| version == self.version))
    }
}

impl SessionTarget {
    pub(super) fn accepts_evidence<D: Driver>(
        &self,
        state: &State<D>,
        binding: u64,
        revision: u64,
    ) -> bool {
        self.replace
            .iter()
            .flat_map(|intent| &intent.observations)
            .all(|input| input.binding == binding && input.revision == revision)
            && self.check_evidence(state, None).is_ok()
    }

    pub(super) fn check_evidence<D: Driver>(
        &self,
        state: &State<D>,
        drain: Option<&[MemberId]>,
    ) -> Result<(), ChangeError> {
        let mut inputs = self
            .replace
            .iter()
            .flat_map(|intent| &intent.observations)
            .filter(|input| drain.is_none_or(|members| members.contains(&input.member)));
        if inputs.clone().next().is_none() {
            return Ok(());
        }
        let members = state.core.members();
        let paths = state.control_paths();
        let now = state.now();
        let capacity = state.capacity();
        if inputs.all(|input| input.valid(state.session_id(), capacity, &members, &paths, now)) {
            Ok(())
        } else {
            Err(ChangeError::StaleDecision)
        }
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use crate::proto::record::Framing;
    use crate::proto::session::{Config, Role, SessionCore};
    use crate::{PeerDelivery, QualityObservation, ReceiveQueueDelay};

    #[test]
    fn receive_references_survive_new_samples_and_end_with_their_support() {
        let at = Instant::now();
        let session = SessionId::from_raw(1).unwrap();
        let mut core = SessionCore::new(Config::default(), Role::Client, None, at).unwrap();
        let pipe = PipeId::new(0);
        core.attach_pipe(pipe, Framing::ByteStream, at);
        let mut paths = core.pipes();
        let receive = paths[0].receive_quality.as_mut().unwrap();
        let expires = at + Duration::from_secs(60);
        receive.delivery = Some(QualityObservation {
            source: QualitySource::Peer,
            at,
            valid_until: Some(expires),
            value: PeerDelivery {
                start: at,
                interval: Duration::from_millis(250),
                bytes: 30_000,
                bytes_per_second: 120_000,
            },
        });
        receive.last_accepted_batch_sequence = 2;
        receive.queue_delay.push(QualityObservation {
            source: QualitySource::Local,
            at,
            valid_until: Some(at + Duration::from_secs(30)),
            value: ReceiveQueueDelay {
                lane: 0,
                delay: Duration::ZERO,
                downlink: None,
                generation: 1,
            },
        });
        receive.timing_generations.push((0, 1));
        let members = core.members();
        let capacity = core.capacity_snapshot(0, 1, ());
        let references = capture(session, (1, 1), capacity, &members, &paths);
        let get = |field| references.iter().find(|r| r.measurement == field).unwrap();
        let delivery = get(QualityMeasurement::Delivery);
        let queue = get(QualityMeasurement::QueueDelay(0));
        assert_eq!(delivery.source(), QualitySource::Peer);
        assert_eq!(queue.source(), QualitySource::Local);

        let later = at + Duration::from_secs(2);
        let receive = paths[0].receive_quality.as_mut().unwrap();
        receive.last_accepted_batch_sequence = 3;
        receive.delivery.as_mut().unwrap().at = later;
        receive.timing_generations[0].1 += 1;
        assert!(delivery.valid(session, capacity, &members, &paths, later));
        assert!(!queue.valid(session, capacity, &members, &paths, later));
        assert!(!delivery.valid(session, capacity, &members, &paths, expires));
        assert!(!delivery.valid(session, capacity, &members, &[], later));
    }
}
