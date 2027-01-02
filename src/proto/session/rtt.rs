//! Minimum RTT inputs for receive-window tuning and carrier scheduling.

use std::time::{Duration, Instant};

use super::SessionCore;
use crate::util::{f64_of, u64_sat};

/// The smallest limit of one write call (and the limit before the first
/// rate measurement).
pub(crate) const WRITE_CALL_MIN: usize = 16 * 1024;
/// The largest limit of one write call.
pub(super) const WRITE_CALL_MAX: u64 = 64 * 1024;
/// The floor of a batch taken while input is pending.
const BATCH_UNDER_INPUT_MIN: u64 = 64 * 1024;
/// The most a batch with stream data holds before its pipe has shown a rate: a
/// third of a second at 0.1 Mbit/s.
pub(super) const UNMEASURED_BATCH: usize = 4 * 1024;

/// The minimum RTT a carrier reports. It keeps one for the connection,
/// whatever paths that took: after a change of path the former value counts
/// again only once it changed.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CarrierMin {
    value: Option<Duration>,
    former: Option<Duration>,
    /// When it was reported.
    #[cfg_attr(
        not(all(any(feature = "tokio", feature = "blocking"), not(loom))),
        allow(dead_code)
    )]
    at: Option<Instant>,
}

impl CarrierMin {
    pub(crate) fn get(self) -> Option<Duration> {
        self.value
    }

    /// The value with its time, as the operating system saw it.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(super) fn reading(self, now: Instant) -> super::reading::Reading<Duration> {
        self.value
            .zip(self.at)
            .map(|(rtt, at)| {
                let until = super::reading::after(at, super::MIN_RTT_WINDOW);
                super::reading::Reading::new(rtt, at, until, Duration::ZERO, now)
            })
            .unwrap_or_default()
    }

    /// Keeps what a carrier reports: nothing for one that never had a value.
    pub(crate) fn report(kept: &mut Option<Box<Self>>, rtt: Option<Duration>, now: Instant) {
        if rtt.is_none() && kept.is_none() {
            return;
        }
        let kept = kept.get_or_insert_default();
        if rtt.is_some() && rtt == kept.former {
            return;
        }
        **kept = Self {
            value: rtt,
            former: None,
            at: Some(now),
        };
    }

    pub(super) fn path_changed(&mut self) {
        self.former = self.value.take().or(self.former);
    }
}

impl SessionCore {
    /// Gives the core the carrier's own RTT estimate (for example the
    /// kernel's from `TCP_INFO`), whose minimum receive-window auto-tuning
    /// prefers to `QX_PING` samples; `None` when unknown. A reported zero is a sample:
    /// the adapter maps a platform's no-sample value to `None`.
    pub fn set_carrier_rtt(&mut self, rtt: Option<Duration>) {
        CarrierMin::report(&mut self.carrier_rtt, rtt, self.now);
        self.session_rtt_sampled(self.now);
    }

    pub(crate) fn carrier_rtt(&self) -> Option<Duration> {
        self.carrier_rtt.as_deref()?.get()
    }

    /// Gives the core a pipe's carrier RTT estimate (for example the
    /// kernel's from `TCP_INFO`); in a multipath session auto-tuning prefers
    /// it to the pipe's own samples. `None` when unknown.
    pub fn set_pipe_carrier_rtt(&mut self, pipe: super::PipeId, rtt: Option<Duration>) {
        let now = self.now;
        if let Some(o) = self.out_mut(pipe.0) {
            o.set_carrier_rtt(rtt, now);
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

    pub(super) fn independent_sample(&mut self, now: Instant, sample: Duration) {
        let previous = self.independent_min;
        if previous.is_none_or(|(at, best)| {
            sample <= best || now.saturating_duration_since(at) > super::MIN_RTT_WINDOW
        }) {
            self.independent_min = Some((now, sample));
        }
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

    /// Zero is a minimum; only `None` means that the carrier reports none.
    #[test]
    fn a_carrier_minimum_rtt_of_zero_is_a_sample() {
        let mut session = SessionCore::new(
            super::super::Config::default(),
            super::super::Role::Client,
            None,
            Instant::now(),
        )
        .unwrap();
        for rtt in [Some(Duration::ZERO), Some(Duration::from_millis(7)), None] {
            session.set_carrier_rtt(rtt);
            assert_eq!(session.carrier_rtt(), rtt);
        }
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
        assert_eq!(s.write_call_limit(pipe, batch, false, now), batch);
        // Input waiting for the core: the 16 KiB floor until a rate is known.
        assert_eq!(s.write_call_limit(pipe, batch, true, now), WRITE_CALL_MIN);
        // An exchange just happened: bounded for max(10 x B, RTT_min).
        s.exchange_at = Some(now);
        let soon = now + Duration::from_micros(900);
        assert_eq!(s.write_call_limit(pipe, batch, false, soon), WRITE_CALL_MIN);
        let later = now + Duration::from_millis(1);
        assert_eq!(s.write_call_limit(pipe, batch, false, later), batch);
        // A queued credit update goes ahead of bulk data.
        let window = s.streams.recv_flow().window;
        s.streams.set_session_window(window * 2);
        assert!(s.streams.recv_flow().update_pending);
        assert_eq!(
            s.write_call_limit(pipe, batch, false, later),
            WRITE_CALL_MIN
        );
    }
}
