//! A pipe whose carrier takes another path: nothing measured before says
//! anything about it.

use std::time::Instant;

use super::{PipeId, SessionCore};

#[cfg(all(test, feature = "tokio", not(loom)))]
mod tests;

impl SessionCore {
    /// Starts pipe `id` on a path about which nothing is known: another
    /// carrier, or another network under the same one. Everything measured
    /// on the former path goes, and what is under way on it measures
    /// nothing. Streams, positions, credit, the datagram channel and the time
    /// since which the pipe has been silent stay.
    fn path_changed(&mut self, id: u64, now: Instant) {
        self.settle_stall(id);
        let initial_rtt = self.initial_rtt(id);
        self.reset_trials(id);
        let Some(attachment) = self.att_mut(id) else {
            return;
        };
        attachment.next_path(now);
        if let Some(out) = attachment.out_mut() {
            out.path_changed(initial_rtt, now);
        }
        if self.mp.is_none() {
            self.session_path_changed();
        }
        if self.ping.outstanding.is_some() && self.ping.pipe == id {
            // Its answer would time the path the pipe left.
            self.ping_expired();
        }
        self.peer_quality_path_changed(id);
        self.quality_dropped(id);
        self.expire_datagram_path(id);
        // The limiter starts anew, and a gated writer reads the carrier's
        // count again.
        self.refresh_carrier_bound(id, now);
        self.advance_pick_generation();
        self.push_event(super::CoreEvent::CapacityChanged);
    }

    /// The measurements that a session without multipath keeps for its one
    /// pipe.
    fn session_path_changed(&mut self) {
        if let Some(carrier) = self.carrier_rtt.as_deref_mut() {
            carrier.path_changed();
        }
        self.independent_min = None;
        self.srtt = configured!(None, self.config.test_hooks.rtt);
        self.ping.rttvar = None;
        self.ping.latest_at = None;
        self.send_rate = super::filter::IntervalRate::default();
    }

    /// Pipe `id` continues on another carrier.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(super) fn carrier_replaced(&mut self, id: u64) {
        let now = self.now;
        self.path_changed(id, now);
        if let Some(attachment) = self.att_mut(id) {
            attachment.set_replica_domain(None);
            attachment.forget_samples();
            if let Some(out) = attachment.out_mut() {
                out.forget_carrier_rtt();
            }
        }
        if self.mp.is_none() {
            self.carrier_rtt = None;
        }
    }

    /// The carrier of pipe `id` moved to another network path by itself. It
    /// still reaches the peer: nothing is validated again.
    pub fn path_migrated(&mut self, id: PipeId, now: Instant) {
        if self.lost().is_none() {
            self.tick(now);
            self.path_changed(id.0, now);
        }
    }

    /// Follows the carrier of pipe `id`, which can move to another path.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn set_pipe_route(
        &mut self,
        id: PipeId,
        cache: &std::sync::Arc<crate::driver::carrier_stats::Cache>,
    ) {
        if let Some(attachment) = self.att_mut(id.0).filter(|_| cache.can_move()) {
            attachment.set_route(cache);
        }
    }

    /// Applies a move of the carrier that was found outside the session lock.
    /// Precedes what arrives on the pipe and what is sent on it.
    #[cfg(all(feature = "tokio", not(loom)))]
    #[inline]
    pub(crate) fn follow_carrier(&mut self, id: PipeId, now: Instant) {
        if self
            .att_mut(id.0)
            .is_some_and(super::pipes::Attachment::moved)
        {
            self.path_migrated(id, now);
        }
    }

    /// Whether the carrier of pipe `id` is to be asked first where it goes.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn carrier_route_due(&self, id: PipeId) -> bool {
        self.att(id.0)
            .and_then(super::pipes::Attachment::route)
            .is_some_and(crate::driver::carrier_stats::Cache::route_due)
    }

    /// The network under every pipe, or under `pipe`, changed: each starts on
    /// another path and is checked at once. Nothing waits for the answers.
    pub fn network_changed(&mut self, pipe: Option<PipeId>, now: Instant) {
        if self.lost().is_some() {
            return;
        }
        self.tick(now);
        let pipes: Vec<u64> = self
            .atts
            .iter()
            .map(super::pipes::Attachment::id)
            .filter(|&id| pipe.is_none_or(|only| only.0 == id))
            .collect();
        for &id in &pipes {
            // The application was first: a move found already is this one.
            #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
            if let Some(attachment) = self.att_mut(id) {
                attachment.moved();
            }
            // What is under way can be lost with the former network: whether it
            // is overdue goes by what that one had shown.
            let left = self.mp.as_deref().and_then(|mp| {
                let mad = mp.peer_mad();
                self.atts.get_mut(id)?.out_mut()?.leaving(mad, now)
            });
            self.path_changed(id, now);
            if let Some(out) = self.out_mut(id).filter(|_| left.is_some()) {
                out.set_left_behind(left);
            }
        }
        if self.mp.is_none() {
            if !pipes.is_empty() && self.is_established() {
                let _ = self.ping();
            }
            return;
        }
        for id in pipes {
            if self.out_mut(id).is_some_and(|out| out.check_network(now)) {
                self.revalidation_started(id);
            }
        }
    }
}
