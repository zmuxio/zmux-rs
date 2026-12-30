//! Minimum RTT inputs for receive-window tuning and carrier scheduling.

use std::time::Duration;

use super::SessionCore;
use crate::util::{f64_of, u64_sat};

/// How often auto-tuning asks for a `QX_PING` sample, at most.
pub(super) const RTT_PROBE_GAP: Duration = Duration::from_secs(1);

/// The smallest limit of one write call (and the limit before the first
/// rate measurement).
pub(crate) const WRITE_CALL_MIN: usize = 16 * 1024;
/// The largest limit of one write call.
pub(super) const WRITE_CALL_MAX: u64 = 64 * 1024;
/// The floor of a batch taken while input is pending.
const BATCH_UNDER_INPUT_MIN: u64 = 64 * 1024;
/// The floor of a multipath write call.
pub(super) const MP_WRITE_CALL_MIN: u64 = 4 * 1024;
/// The time a multipath write call is bounded by at the pipe's rate.
pub(super) const MP_WRITE_CALL_SPAN: Duration = Duration::from_millis(50);

impl SessionCore {
    /// Gives the core the carrier's own RTT estimate (for example the
    /// kernel's from `TCP_INFO`), which receive-window auto-tuning prefers to
    /// `QX_PING` samples; `None` when unknown. A reported zero is a sample:
    /// the adapter maps a platform's no-sample value to `None`.
    pub fn set_carrier_rtt(&mut self, rtt: Option<Duration>) {
        if self.mp.is_none() && self.carrier_rtt.is_some() && self.carrier_rtt != rtt {
            self.tuning_path_changed();
        }
        self.carrier_rtt = rtt;
        self.session_rtt_sampled(self.now);
    }

    /// Gives the core a pipe's carrier RTT estimate (for example the
    /// kernel's from `TCP_INFO`); in a multipath session auto-tuning prefers
    /// it to the pipe's own samples. `None` when unknown.
    pub fn set_pipe_carrier_rtt(&mut self, pipe: super::PipeId, rtt: Option<Duration>) {
        if let Some(o) = self.out_mut(pipe.0) {
            o.set_carrier_rtt(rtt);
            self.quality_sample(pipe.0, self.now);
        }
    }

    /// Local measurements only. A one-way attachment can use a live
    /// return partner in its joiner's fate group, never an unrelated RTT.
    pub(super) fn pipe_min_rtt(&self, id: u64) -> Option<Duration> {
        let a = self.att(id)?;
        if let Some(out) = a.out() {
            return out.min_rtt();
        }
        if a.fate_group() == 0 {
            return None;
        }
        self.atts
            .iter()
            .filter(|b| b.id() != id && b.fate() == a.fate())
            .filter_map(|b| b.out().filter(|o| o.is_live())?.min_rtt())
            .max()
    }

    /// A first arrival on any available member activates its inbound class.
    pub(super) fn class_rtt(&self, id: u64) -> Option<Duration> {
        let a = self.att(id)?;
        a.inp().filter(|i| i.is_live())?;
        let available = |a: &super::pipes::Attachment| {
            a.tier().requested_status() == super::pipes::RequestStatus::Available
                && !a.tier().receive_standby()
        };
        let own = self.pipe_min_rtt(id);
        if !available(a) {
            return own;
        }
        let tier = a.tier().receive_priority();
        self.atts
            .iter()
            .filter(|b| {
                b.id() != id
                    && b.inp().is_some_and(super::pipes::InPipe::is_live)
                    && available(b)
                    && b.tier().receive_priority() == tier
            })
            .filter_map(|b| self.pipe_min_rtt(b.id()))
            .max()
            .max(own)
    }

    pub(super) fn independent_sample(&mut self, now: std::time::Instant, sample: Duration) {
        let previous = self.independent_min;
        if previous.is_none_or(|(at, best)| {
            sample <= best || now.saturating_duration_since(at) > super::MIN_RTT_WINDOW
        }) {
            self.independent_min = Some((now, sample));
            if self.mp.is_none()
                && self.carrier_rtt.is_none()
                && previous.is_some_and(|(_, r)| r != sample)
            {
                self.tuning_path_changed();
            }
        }
    }

    pub(super) fn tuning_path_changed(&mut self) {
        self.tuning_path = self.tuning_path.wrapping_add(1);
        self.cancel_growth();
    }
}

impl SessionCore {
    /// The configured latency budget: how long a driver may reuse a
    /// [`SessionCore::write_call_limit`] for the calls of a batch that follow.
    #[cfg(any(feature = "tokio", feature = "blocking"))]
    pub(crate) fn latency_budget(&self) -> Duration {
        self.config.windows.latency_budget
    }

    /// The size of a new batch for a pipe: `full`, or while input is
    /// pending min(full, max(64 KiB, R x B)), so that a large batch does not
    /// hold the reads back when the carrier is fast enough to take it in
    /// smaller ones.
    pub fn batch_limit(&self, pipe: super::PipeId, full: usize, input_pending: bool) -> usize {
        if !input_pending {
            return full;
        }
        let rate = self.pipe_send_rate(pipe);
        let r_b = u64_sat(f64_of(rate) * self.config.windows.latency_budget.as_secs_f64());
        usize::try_from(r_b.max(BATCH_UNDER_INPUT_MIN))
            .unwrap_or(usize::MAX)
            .min(full)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn a_zero_smoothed_rtt_replaces_the_initial_estimate() {
        let mut session = SessionCore::new(
            super::super::Config::default(),
            super::super::Role::Client,
            None,
            Instant::now(),
        )
        .unwrap();
        assert_eq!(session.rtt_or_default(), Duration::from_millis(333));
        session.srtt = Some(Duration::ZERO);
        assert_eq!(session.rtt_or_default(), Duration::ZERO);
    }

    #[test]
    fn write_calls_are_bounded_only_while_latency_sensitive_work_waits() {
        let now = Instant::now();
        let config = super::super::Config::default();
        let role = super::super::Role::Client;
        let mut s = SessionCore::new(config, role, None, now).unwrap();
        let pipe = super::super::PipeId(0);
        let batch = 256 * 1024;
        // Bulk alone: the whole batch in one call.
        assert_eq!(s.write_call_limit(pipe, batch, false, false, now), batch);
        // Input waiting for the core: the 16 KiB floor until a rate is known.
        assert_eq!(
            s.write_call_limit(pipe, batch, false, true, now),
            WRITE_CALL_MIN
        );
        // An exchange just happened: bounded for max(10 x B, RTT_min).
        s.exchange_at = Some(now);
        let soon = now + Duration::from_micros(900);
        assert_eq!(
            s.write_call_limit(pipe, batch, false, false, soon),
            WRITE_CALL_MIN
        );
        let later = now + Duration::from_millis(1);
        assert_eq!(s.write_call_limit(pipe, batch, false, false, later), batch);
        // A queued credit update goes ahead of bulk data.
        let window = s.streams.recv_flow().window;
        s.streams.set_session_window(window * 2);
        assert!(s.streams.recv_flow().update_pending);
        assert_eq!(
            s.write_call_limit(pipe, batch, false, false, later),
            WRITE_CALL_MIN
        );
    }
}
