//! Receive-side flow control: releasing and issuing credit and window auto-tuning.

use std::time::Instant;

use super::SessionCore;
use super::config::{Cap, STREAM_WINDOW_FLOOR};
use super::stream::StreamKey;

/// The largest window an automatic cap lets grow: what keeps every limit
/// (released bytes plus the window) encodable as a variable-length integer.
const MAX_WINDOW: u64 = crate::proto::varint::MAX / 2;

#[derive(Debug, Clone, Copy)]
pub(super) enum TrialOwner {
    Session,
    Stream(StreamKey),
}

#[derive(Debug, Clone, Copy)]
struct Growth {
    target: u64,
    owner: Option<TrialOwner>,
}

#[derive(Debug, Clone, Copy)]
enum Pending {
    Predicate { offered: bool },
    Memory { epoch: u64 },
}

#[derive(Debug, Default)]
pub(super) struct IncreaseState {
    // The public predicate token distinguishes replacements of equal size.
    token: u64,
    request: Option<(Growth, Pending)>,
}

impl SessionCore {
    /// The session receive buffer cap.
    pub(super) fn buffer_cap(&self) -> u64 {
        let [_, remote, uni] = self.config.local_stream_windows();
        // The stream counts the peer may have open (constant once granted;
        // unidirectional credit may be granted lazily).
        let s = self
            .streams
            .remote_dir(super::BIDI)
            .initial
            .saturating_mul(remote)
            .saturating_add(
                self.streams
                    .remote_dir(super::UNI)
                    .initial
                    .saturating_mul(uni),
            )
            .saturating_add(self.streams.local_recv_window());
        let window = match self.config.windows.max_connection_receive_window {
            Cap::Fixed(cap) => cap,
            Cap::Auto => self
                .streams
                .recv_flow()
                .window
                .max(STREAM_WINDOW_FLOOR * 3 / 2),
        };
        s.max(window)
    }

    /// Bytes received on streams. `buffered` bytes went into stream
    /// buffers; of the bytes whose credit was not handled before,
    /// `fresh_buffered` were buffered and `fresh_consumed` will never be
    /// (discarded data, preamble bytes, final sizes beyond the data).
    pub(super) fn credit_received(
        &mut self,
        buffered: u64,
        fresh_buffered: u64,
        fresh_consumed: u64,
    ) {
        let cap = self.buffer_cap();
        self.streams
            .credit_received(cap, buffered, fresh_buffered, fresh_consumed);
        self.settle_with_cap(cap);
    }

    /// Bytes left stream buffers (read, or discarded by a stop or release).
    pub(super) fn credit_consumed(&mut self, n: u64) {
        if self.recv_refs.consumed(n) {
            // What is left may keep old read buffers alive beyond the
            // bound now.
            self.settle_recv_refs();
        }
        let cap = self.buffer_cap();
        self.streams.credit_consumed(cap, n);
        if self.streams.memory_pressure() {
            // Consumption under pressure may shrink the window and cap.
            self.settle_receive();
            self.reclaim_receive_space(false);
        } else {
            self.settle_with_cap(cap);
        }
    }

    /// The `MAX_DATA` value to send now, after auto-tuning.
    pub(super) fn session_credit_value(&mut self, now: Instant) -> u64 {
        self.refresh_pressure();
        let path = self.tuning_path;
        let old = self.streams.recv_flow().window;
        let released = self.streams.recv_flow().released;
        let tuner = self.streams.session_tuner();
        tuner.refresh(path);
        let w = tuner.revert(released, old);
        if w != old {
            self.cancel_growth();
            self.streams.set_session_window(w);
            self.return_surplus();
        }
        let rtt = self.autotune_rtt(None);
        let span = super::tuner::horizon(rtt, self.config.windows.latency_budget);
        let ceiling = self.session_candidate(u64::MAX);
        let tuner = &self.streams.recv_flow().tuner;
        if !self.streams.growth_paused() && !tuner.is_empty() {
            if let Some((target, trial)) = tuner.proposal(span, w, ceiling) {
                self.grow_session_window(target, trial.then_some(TrialOwner::Session));
            }
            if rtt.is_none() {
                self.probe_rtt(now);
            }
        }
        self.streams.recv_flow().credit()
    }

    /// The largest receive window that could be backed at this instant.
    fn session_allowance(&self) -> u64 {
        self.receive_credit
            .as_ref()
            .map_or(u64::MAX, |c| c.possible(self.window_plan()))
    }

    fn session_candidate(&self, target: u64) -> u64 {
        let cap = match self.config.windows.max_connection_receive_window {
            Cap::Fixed(value) => value,
            Cap::Auto => MAX_WINDOW,
        };
        target
            .min(self.streams.recv_flow().window.saturating_mul(2))
            .min(cap)
            .min(super::recv_store::ReceiveStore::MAX_POSITIONS)
    }

    pub(super) fn cancel_growth(&mut self) {
        if let Some(state) = &mut self.window_increase {
            state.request = None;
        }
    }
    fn pending_growth(&self) -> Option<(Growth, Pending)> {
        self.window_increase.as_ref()?.request
    }

    fn current_growth(&self, growth: Growth) -> bool {
        let (scope, tuner) = match growth.owner {
            None => return true,
            Some(TrialOwner::Session) => (None, &self.streams.recv_flow().tuner),
            Some(TrialOwner::Stream(key)) => {
                let Some(r) = self.streams.recv(key).filter(|r| r.can_receive_credit()) else {
                    return false;
                };
                (Some(key), &r.tuner)
            }
        };
        tuner.ready(super::tuner::horizon(
            self.autotune_rtt(scope),
            self.config.windows.latency_budget,
        ))
    }

    pub(super) fn check_trial_request(&mut self) {
        if self
            .pending_growth()
            .is_some_and(|(g, _)| !self.current_growth(g))
        {
            self.cancel_growth();
        }
    }

    pub(super) fn end_tuning(&mut self, key: StreamKey) {
        if matches!(self.pending_growth(),Some((Growth{owner:Some(TrialOwner::Stream(k)),..},_)) if k==key)
        {
            self.cancel_growth();
        }
        self.streams.drop_tuner(key);
    }

    fn growth_permitted(&mut self, growth: Growth) -> bool {
        self.settle_receive();
        !self.streams.growth_paused()
            && !self.memory_opener
            && self.error.is_none()
            && self.state < super::State::Closing
            && self.current_growth(growth)
            && growth.target > self.streams.recv_flow().window
            && self.session_candidate(growth.target) == growth.target
    }

    /// Quote complete steps. A larger request supersedes an outstanding one.
    pub(super) fn grow_session_window(&mut self, target: u64, owner: Option<TrialOwner>) {
        self.refresh_pressure();
        let target = self.session_candidate(target);
        let growth = Growth { target, owner };
        self.check_trial_request();
        if target <= self.streams.recv_flow().window
            || !self.growth_permitted(growth)
            || self.streams.recv_flow().held != 0
            || target > self.session_allowance()
            || self
                .pending_growth()
                .is_some_and(|(g, _)| g.target >= target)
        {
            return;
        }
        self.cancel_growth();
        if self.config.hooks.allow_connection_window_increase.is_some() {
            let w = self.window_increase.get_or_insert_with(Box::default);
            w.token += 1;
            w.request = Some((growth, Pending::Predicate { offered: false }));
            self.events.push_back(super::CoreEvent::WindowIncrease);
        } else {
            self.fund_session_window(growth);
        }
    }

    /// Only a committed grant starts a measurement at the new window.
    fn fund_session_window(&mut self, growth: Growth) {
        if !self.growth_permitted(growth) {
            return;
        }
        let plan = self.window_plan();
        let epoch = self.current_budget_epoch();
        let target = growth.target;
        let old = self.streams.recv_flow().window;
        let funded = if self.streams.recv_flow().held != 0 {
            old
        } else {
            self.receive_credit
                .as_mut()
                .map_or(target, |c| c.grow(plan, target).unwrap_or(old))
        };
        if funded > old {
            let tuner = self.streams.session_tuner();
            tuner.refresh(self.tuning_path);
            tuner.grew(old, funded, growth.owner.is_some());
            self.streams.set_session_window(funded);
        }
        if funded < target
            && let Some(epoch) = epoch
            && self.current_growth(growth)
        {
            self.window_increase
                .get_or_insert_with(Box::default)
                .request = Some((growth, Pending::Memory { epoch }));
        }
    }

    #[cfg(any(test, all(any(feature = "tokio", feature = "blocking"), not(loom))))]
    pub(super) fn growth_wait(&self) -> Option<u64> {
        match self.pending_growth()? {
            (_, Pending::Memory { epoch }) => Some(epoch),
            _ => None,
        }
    }

    pub(super) fn retry_growth(&mut self) -> bool {
        if let Some((growth, Pending::Memory { epoch })) = self.pending_growth()
            && Some(epoch) != self.current_budget_epoch()
        {
            let before = self.streams.recv_flow().window;
            self.cancel_growth();
            self.fund_session_window(growth);
            return self.streams.recv_flow().window > before;
        }
        false
    }

    /// Returns the token and increase to put to the application, once.
    pub fn take_window_increase(&mut self) -> Option<(u64, u64)> {
        self.refresh_pressure();
        let (g, Pending::Predicate { offered: false }) = self.pending_growth()? else {
            return None;
        };
        if !self.growth_permitted(g)
            || self.streams.recv_flow().held != 0
            || g.target > self.session_allowance()
        {
            self.cancel_growth();
            return None;
        }
        let w = self.window_increase.as_mut()?;
        w.request = Some((g, Pending::Predicate { offered: true }));
        Some((w.token, g.target - self.streams.recv_flow().window))
    }

    /// Apply the answer only to the proposal the driver received.
    pub fn answer_window_increase(&mut self, generation: u64, approved: bool) {
        self.refresh_pressure();
        let Some(w) = &mut self.window_increase else {
            return;
        };
        if generation != w.token {
            return;
        }
        let Some((growth, Pending::Predicate { offered: true })) = w.request else {
            return;
        };
        w.request = None;
        if approved {
            self.fund_session_window(growth);
        }
    }

    /// How far the tuned session window grew from the advertised initial window.
    pub fn window_growth(&self) -> u64 {
        let flow = self.streams.recv_flow();
        flow.window.saturating_sub(flow.initial_window)
    }

    /// The `MAX_STREAM_DATA` value to send now for a stream, after
    /// auto-tuning; a grown stream window raises the session
    /// window to 1.5 times it.
    pub(super) fn stream_credit_value(&mut self, key: StreamKey, now: Instant) -> Option<u64> {
        self.refresh_pressure();
        self.settle_receive();
        let path = self.tuning_path;
        let rtt = self.autotune_rtt(Some(key));
        let span = super::tuner::horizon(rtt, self.config.windows.latency_budget);
        let paused = self.streams.growth_paused() || self.memory_opener;
        let r = self.streams.recv_mut(key)?;
        if !r.can_receive_credit() {
            return None;
        }
        r.tuner.refresh(path);
        let w = r.tuner.revert(r.read_offset, r.window);
        if w != r.window {
            self.streams.set_stream_window(key, w);
        }
        let r = self.streams.recv(key)?;
        if !paused && !r.tuner.is_empty() {
            if let Some((target, trial)) = r.tuner.proposal(span, w, r.max_window) {
                self.streams.session_tuner().refresh(path);
                if !trial || !self.streams.recv_flow().tuner.validating() {
                    self.grow_session_window(
                        target.saturating_add(target / 2),
                        trial.then_some(TrialOwner::Stream(key)),
                    );
                }
                self.settle_receive();
                let funded = target.min(self.funded_window());
                if funded > w {
                    self.streams.recv_mut(key)?.tuner.grew(w, funded, trial);
                    self.streams.set_stream_window(key, funded);
                    self.check_trial_request();
                }
            }
            if rtt.is_none() {
                self.probe_rtt(now);
            }
        }
        let r = self.streams.recv(key)?;
        Some((r.read_offset + r.window).max(r.limit))
    }

    /// `MAX_STREAMS` for a discarded peer stream.
    pub(super) fn stream_count_credit(&mut self, d: usize) {
        // An endpoint that sent GOAWAY raises MAX_STREAMS no more.
        let raise = !self.goaway_announced();
        self.streams.count_discarded(d, raise);
        self.release_peer_receive(d);
    }
}

#[cfg(test)]
mod tests {
    use super::super::stream::RecvPart;
    use super::*;
    use crate::StreamError;

    /// Every reset releases the session credit of
    /// the bytes in [Reliable Size, final size) that never arrived, each
    /// byte once, also after a FIN and when the Reliable Size is lowered;
    /// late copies release nothing, and bytes below the Reliable Size are
    /// released on arrival or when the part is discarded.
    #[test]
    fn resets_release_lost_bytes_once() {
        let mut store = super::super::recv_store::ReceiveStore::default();
        let part = || RecvPart::new(2048, 2048);
        // 2 bytes arrived; RESET_STREAM_AT(1500) then RESET_STREAM.
        let mut r = part();
        assert_eq!(r.arrive(&mut store, 0, 2), 2);
        r.final_size = Some(2048);
        assert_eq!(r.credit_reset(1500, 2048), 548);
        assert_eq!(r.credit_reset(1500, 2048), 0, "a repeat releases nothing");
        // Bytes below the Reliable Size still arrive and release on arrival;
        // a late copy at or above it releases nothing.
        assert_eq!(r.arrive(&mut store, 2, 1000), 998);
        assert_eq!(r.arrive(&mut store, 1000, 2048), 500);
        assert_eq!(r.arrive(&mut store, 0, 2048), 0);
        assert_eq!(r.credit_owed(), 0);
        // Lowering to 0 releases what lies between, once.
        let mut r = part();
        assert_eq!(r.arrive(&mut store, 0, 2), 2);
        r.final_size = Some(2048);
        assert_eq!(r.credit_reset(1500, 2048), 548);
        assert_eq!(r.credit_reset(0, 2048), 1498);
        assert_eq!(r.credit_reset(0, 2048), 0);
        assert_eq!(
            r.arrive(&mut store, 0, 2048),
            0,
            "late copies release nothing"
        );
        // After a FIN every byte arrived.
        let mut r = part();
        assert_eq!(r.arrive(&mut store, 0, 2048), 2048);
        r.final_size = Some(2048);
        assert_eq!(r.credit_reset(0, 2048), 0);
        // Discarding a part owes the bytes below the Reliable Size that
        // never arrived.
        let mut r = part();
        r.final_size = Some(2048);
        assert_eq!(r.credit_reset(1500, 2048), 548);
        assert_eq!(r.credit_owed(), 1500);
    }

    /// Bytes beyond a gap (multipath) release credit
    /// when they arrive, never before; the gap releases its own bytes when
    /// they arrive, and a reset releases the gap's bytes at or above the
    /// Reliable Size that never arrived.
    #[test]
    fn gaps_release_credit_on_arrival_only() {
        let mut store = super::super::recv_store::ReceiveStore::default();
        let mut r = RecvPart::new(4096, 4096);
        assert_eq!(
            r.arrive(&mut store, 1000, 1100),
            100,
            "only the frame's own bytes"
        );
        assert_eq!(r.arrive(&mut store, 1050, 1200), 100);
        assert_eq!(r.arrive(&mut store, 0, 500), 500);
        assert_eq!(r.arrived_in(0, 4096), 700);
        assert_eq!(
            r.arrive(&mut store, 400, 1000),
            500,
            "the gap's bytes, once"
        );
        assert_eq!(r.arrived_to, 1200);
        assert_eq!(r.arrived_in(0, u64::MAX), r.arrived_to);
        // A gap at a reset: [1300, 1400) arrived, the rest of [1200, 2000)
        // did not; RESET_STREAM releases those 700 bytes.
        assert_eq!(r.arrive(&mut store, 1300, 1400), 100);
        r.final_size = Some(2000);
        assert_eq!(r.credit_reset(0, 2000), 700);
        assert_eq!(r.arrive(&mut store, 1200, 2000), 0);
        assert_eq!(r.credit_owed(), 0);
    }

    #[test]
    fn discard_keeps_only_missing_offsets_and_reset_preserves_statistics() {
        let mut store = super::super::recv_store::ReceiveStore::default();

        let mut r = RecvPart::new(8192, 8192);
        for offset in (1..8192).step_by(2) {
            assert_eq!(r.arrive(&mut store, offset, offset + 1), 1);
        }
        assert_eq!(r.arrive(&mut store, 2, 8192), 4095);
        r.received = 8192;
        assert!(r.memory() >= 1024);
        r.discard_arrival_data();
        assert!(r.memory() < 256);
        assert_eq!(r.arrived_from(0), 8191);
        assert_eq!(r.arrive(&mut store, 0, 3), 1);
        assert_eq!(r.arrived_from(0), 8192);

        let mut r = RecvPart::new(8192, 8192);
        assert_eq!(r.arrive(&mut store, 16, 64), 48);
        assert_eq!(r.credit_reset(32, 128), 64);
        assert_eq!(r.credit_reset(8, 128), 8);
        assert_eq!(r.arrived_from(0), 48);
        assert_eq!(r.arrive(&mut store, 0, 128), 8);
        assert_eq!(r.arrived_from(0), 56);
    }

    #[test]
    fn stop_then_out_of_order_arrival_extends_the_known_extent_without_filling_holes() {
        let mut store = super::super::recv_store::ReceiveStore::default();

        let mut r = RecvPart::new(8192, 8192);
        assert_eq!(r.arrive(&mut store, 0, 10), 10);
        assert_eq!(r.arrive(&mut store, 20, 30), 10);
        r.received = 30;
        r.cold_mut().stopped = Some(0);
        r.discard_arrival_data();
        assert_eq!(r.arrive(&mut store, 40, 50), 10);
        assert_eq!(r.arrived_to, 10);
        assert_eq!(r.arrived_in(10, 20), 0);
        assert_eq!(r.arrived_in(30, 40), 0);
        assert_eq!(r.arrive(&mut store, 40, 50), 0);
        assert_eq!(r.arrive(&mut store, 35, 45), 5);
        assert_eq!(r.arrive(&mut store, 10, 35), 15);
        assert_eq!(r.arrived_to, 50);
        assert_eq!(r.arrived_from(0), 50);
    }

    #[test]
    fn stop_and_reliable_reset_settle_only_their_own_offsets() {
        let mut store = super::super::recv_store::ReceiveStore::default();

        for stop_first in [false, true] {
            let mut r = RecvPart::new(8192, 8192);
            assert_eq!(r.arrive(&mut store, 0, 10), 10);
            assert_eq!(r.arrive(&mut store, 25, 30), 5);
            r.received = 30;
            r.final_size = Some(60);
            let stop = |r: &mut RecvPart| {
                r.cold_mut().stopped = Some(0);
                r.discard_arrival_data();
            };
            if stop_first {
                stop(&mut r);
            }
            assert_eq!(r.credit_reset(40, 60), 20);
            if !stop_first {
                stop(&mut r);
            }
            assert_eq!(r.arrive(&mut store, 35, 50), 5);
            assert_eq!(r.credit_owed(), 20);
            assert_eq!(r.credit_reset(20, 60), 10);
            assert_eq!(r.arrived_from(0), 20);
            assert_eq!(r.credit_owed(), 10);
            assert_eq!(r.arrive(&mut store, 10, 60), 10);
            assert_eq!(r.credit_owed(), 0);
        }
    }

    fn session(c: super::super::Config) -> SessionCore {
        let role = super::super::Role::Client;
        SessionCore::new(c, role, None, Instant::now()).unwrap()
    }

    #[test]
    fn path_change_replaces_an_equal_proposal() {
        let mut core = session(super::super::Config {
            hooks: crate::HooksConfig {
                allow_connection_window_increase: Some(super::super::WindowIncrease::new(|_| true)),
                ..Default::default()
            },
            ..Default::default()
        });
        let initial = core.streams.recv_flow().window;
        core.set_carrier_rtt(Some(std::time::Duration::from_millis(1)));
        core.grow_session_window(initial * 2, None);
        let (old, _) = core.take_window_increase().unwrap();
        core.set_carrier_rtt(Some(std::time::Duration::from_millis(2)));
        core.grow_session_window(initial * 2, None);
        core.answer_window_increase(old, true);
        assert_eq!(core.window_growth(), 0);
        let (new, delta) = core.take_window_increase().unwrap();
        core.answer_window_increase(new, true);
        assert_eq!(core.window_growth(), delta);
    }

    #[test]
    fn delayed_approval_spends_before_publication() {
        let budget = crate::MemoryBudget::new(Some(24 << 20));
        let mut core = session(super::super::Config {
            hooks: crate::HooksConfig {
                allow_connection_window_increase: Some(super::super::WindowIncrease::new(|_| true)),
                ..Default::default()
            },
            memory_budget: Some(budget.clone()),
            ..Default::default()
        });
        let initial = core.streams.recv_flow().window;
        let before = budget.used();
        core.grow_session_window(initial * 2, None);
        let (current, _) = core.take_window_increase().unwrap();
        core.tick(core.now + std::time::Duration::from_millis(500));
        assert_eq!(budget.used(), before);
        core.answer_window_increase(current, true);
        assert_eq!(core.window_growth(), initial);
        let funded = budget.used();
        assert_eq!(
            funded - before,
            super::super::recv_store::ReceiveStore::cost(initial)
        );
        budget.set_limit(Some(funded));
        assert_eq!(core.reserve_receive_credit(initial * 2), initial * 2);
        assert_eq!(budget.used(), funded);
    }

    #[test]
    fn automatic_connection_window_cannot_exceed_its_committable_positions() {
        const MIB: u64 = 1 << 20;
        let mut config = super::super::Config {
            memory_budget: Some(crate::MemoryBudget::new(Some(256 * MIB))),
            ..Default::default()
        };
        let mut core = session(config.clone());
        let affordable = core.session_allowance();
        assert!(affordable >= 8 * MIB, "{affordable} bytes can be committed");
        let initial = core.streams.recv_flow().window;
        core.grow_session_window(1 << 40, None);
        assert_eq!(core.streams.recv_flow().window, initial * 2);
        for _ in 0..8 {
            core.grow_session_window(1 << 40, None);
        }
        let whole = core.streams.recv_flow().window;
        assert!(whole < affordable && 2 * whole > affordable);
        core.grow_session_window(affordable, None);
        assert_eq!(core.streams.recv_flow().window, affordable);
        assert!(core.buffer_cap() >= affordable);
        config.memory_budget = Some(crate::MemoryBudget::new(None));
        config.windows.max_connection_receive_window = Cap::Fixed(8 * MIB);
        config.windows.send_buffer = 2 * MIB;
        let mut core = session(config);
        for _ in 0..4 {
            core.grow_session_window(1 << 40, None);
        }
        assert_eq!(core.streams.recv_flow().window, 8 * MIB);
    }

    #[test]
    fn stream_growth_first_funds_the_session() {
        let mut core = session(super::super::Config::default());
        let key = core.open(super::super::Dir::Bidi).unwrap();
        let window = core.streams.recv_flow().window;
        let initial = window * 3 / 4;
        core.set_receive_window(key, initial, 0).unwrap();
        let now = core.now;
        core.autotune_data(key, window / 4, window / 4, true, now);
        let later = now + std::time::Duration::from_millis(2);
        core.autotune_data(key, 1 << 30, (1 << 30) - window / 4, true, later);
        assert_eq!(core.stream_credit_value(key, later), Some(2 * initial));
        assert_eq!(core.streams.recv_flow().window, 2 * window);
    }

    #[test]
    fn automatic_stream_growth_stays_within_the_funded_session() {
        let mut core = session(super::super::Config::default());
        let key = core.open(super::super::Dir::Bidi).unwrap();
        let window = core.streams.recv_flow().window;
        core.set_receive_window(key, window, 0).unwrap();
        let now = core.now;
        core.autotune_data(key, window / 4, window / 4, true, now);
        let later = now + std::time::Duration::from_millis(2);
        core.autotune_data(key, 1 << 30, (1 << 30) - window / 4, true, later);
        assert_eq!(core.stream_credit_value(key, later), Some(2 * window));
        assert_eq!(core.window_growth(), window);
    }

    #[test]
    fn receive_window_getter_reads_the_setting_not_the_tuned_window() {
        let c = super::super::Config::default();
        let initial = c.windows.initial_stream_receive_window;
        let mut s = session(c);
        let k = s.open(super::super::Dir::Bidi).unwrap();
        // The session's initial window; the automatic cap reads 0.
        assert_eq!(s.receive_window(k), Some((initial, 0)));
        // What auto-tuning does to a stream: the window grows.
        let r = s.streams.recv_mut(k).unwrap();
        r.window = 8 * initial;
        assert_eq!(s.streams.recv(k).unwrap().window, 8 * initial);
        assert_eq!(s.receive_window(k), Some((initial, 0)));
        // A raised initial window and a cap read as set, and tuning does
        // not move them either.
        s.set_receive_window(k, 2 * initial, 16 * initial).unwrap();
        assert_eq!(s.receive_window(k), Some((2 * initial, 16 * initial)));
        s.streams.recv_mut(k).unwrap().window = 12 * initial;
        assert_eq!(s.receive_window(k), Some((2 * initial, 16 * initial)));
        assert_eq!(
            s.stream_settings(k).unwrap().receive_window,
            (2 * initial, 16 * initial)
        );
        // A fixed cap in the configuration reads as configured.
        let c = super::super::Config {
            windows: crate::WindowsConfig {
                max_stream_receive_window: Cap::Fixed(4 * initial),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut s = session(c);
        let k = s.open(super::super::Dir::Bidi).unwrap();
        assert_eq!(s.receive_window(k), Some((initial, 4 * initial)));
    }

    #[test]
    fn set_receive_window_zero_max_is_automatic() {
        let initial = super::super::Config::default()
            .windows
            .initial_stream_receive_window;
        let c = super::super::Config {
            windows: crate::WindowsConfig {
                max_stream_receive_window: Cap::Fixed(4 * initial),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut s = session(c);
        let k = s.open(super::super::Dir::Bidi).unwrap();
        assert_eq!(s.receive_window(k), Some((initial, 4 * initial)));
        // A fixed cap above the session's, as set.
        s.set_receive_window(k, initial, 8 * initial).unwrap();
        assert_eq!(s.receive_window(k), Some((initial, 8 * initial)));
        // 0 is the automatic cap: not the previous cap, not the initial
        // window, not the session's fixed cap.
        s.set_receive_window(k, initial, 0).unwrap();
        assert_eq!(s.receive_window(k), Some((initial, 0)));
        assert_eq!(
            s.streams.recv(k).unwrap().max_window,
            crate::proto::varint::MAX
        );
        // A cap equal to initial is valid.
        s.set_receive_window(k, 2 * initial, 2 * initial).unwrap();
        assert_eq!(s.receive_window(k), Some((2 * initial, 2 * initial)));
    }

    /// A window above the largest varint is refused, not cut to it.
    #[test]
    fn set_receive_window_rejects_values_above_the_largest_varint() {
        let initial = super::super::Config::default()
            .windows
            .initial_stream_receive_window;
        let mut s = session(super::super::Config::default());
        let k = s.open(super::super::Dir::Bidi).unwrap();
        let big = crate::proto::varint::MAX + 1;
        for (i, m) in [(big, 0), (initial, big), (big, big)] {
            assert_eq!(
                s.set_receive_window(k, i, m),
                Err(StreamError::InvalidArgument)
            );
        }
        assert_eq!(s.receive_window(k), Some((initial, 0)));
        // The largest varint itself is accepted and reads back as set (as
        // a cap it is the automatic one).
        let max = crate::proto::varint::MAX;
        s.set_receive_window(k, max, max - 1).unwrap_err();
        s.set_receive_window(k, max - 1, max).unwrap();
        assert_eq!(s.receive_window(k), Some((max - 1, 0)));
    }

    #[test]
    fn set_receive_window_rejects_a_max_below_initial() {
        let initial = super::super::Config::default()
            .windows
            .initial_stream_receive_window;
        let mut s = session(super::super::Config::default());
        let k = s.open(super::super::Dir::Bidi).unwrap();
        s.set_receive_window(k, 2 * initial, 4 * initial).unwrap();
        let window = s.streams.recv(k).unwrap().window;
        for (i, m) in [
            (8 * initial, 4 * initial),
            (1 << 20, 1),
            (3 * initial, 2 * initial),
        ] {
            assert_eq!(
                s.set_receive_window(k, i, m),
                Err(StreamError::InvalidArgument)
            );
        }
        // Nothing changed: the setting, the cap and the window in force.
        assert_eq!(s.receive_window(k), Some((2 * initial, 4 * initial)));
        assert_eq!(s.streams.recv(k).unwrap().window, window);
    }

    #[test]
    fn set_receive_window_never_withdraws_credit() {
        let initial = super::super::Config::default()
            .windows
            .initial_stream_receive_window;
        let mut s = session(super::super::Config::default());
        let k = s.open(super::super::Dir::Bidi).unwrap();
        // Above the window in force: raised at once.
        s.set_receive_window(k, 8 * initial, 0).unwrap();
        assert_eq!(s.streams.recv(k).unwrap().window, 8 * initial);
        // Below it: only the setting read back changes.
        s.set_receive_window(k, 2 * initial, 4 * initial).unwrap();
        assert_eq!(s.streams.recv(k).unwrap().window, 8 * initial);
        assert_eq!(s.receive_window(k), Some((2 * initial, 4 * initial)));
        s.set_receive_window(k, 4096, 0).unwrap();
        assert_eq!(s.streams.recv(k).unwrap().window, 8 * initial);
        assert_eq!(s.receive_window(k), Some((4096, 0)));
    }

    #[test]
    fn set_receive_window_rejects_a_zero_initial() {
        let initial = super::super::Config::default()
            .windows
            .initial_stream_receive_window;
        let mut s = session(super::super::Config::default());
        let k = s.open(super::super::Dir::Bidi).unwrap();
        s.set_receive_window(k, 2 * initial, 4 * initial).unwrap();
        let window = s.streams.recv(k).unwrap().window;
        assert_eq!(
            s.set_receive_window(k, 0, 0),
            Err(StreamError::InvalidArgument)
        );
        assert_eq!(s.receive_window(k), Some((2 * initial, 4 * initial)));
        assert_eq!(s.streams.recv(k).unwrap().window, window);
        s.set_receive_window(k, 1, 0).unwrap();
        assert_eq!(s.receive_window(k), Some((1, 0)));
        s.set_receive_window(k, 1, 1).unwrap();
        assert_eq!(s.receive_window(k), Some((1, 1)));
    }
}
