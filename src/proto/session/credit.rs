//! Receive-side flow control: releasing and issuing credit and window auto-tuning.

use std::time::Instant;

use super::SessionCore;
use super::config::{Cap, STREAM_WINDOW_FLOOR};
use super::stream::StreamKey;

/// The largest window an automatic cap lets grow: what keeps every limit
/// (released bytes plus the window) encodable as a variable-length integer.
const MAX_WINDOW: u64 = crate::proto::varint::MAX / 2;

/// The `allow_connection_window_increase` proposal state: at most one proposal outstanding;
/// growth meanwhile only raises the wanted window.
#[derive(Debug, Default)]
pub(super) struct IncreaseState {
    /// The outstanding proposal: generation and increase.
    pub(super) proposal: Option<(u64, u64)>,
    evidence: (u64, u64),
    class: u64,
    base: Option<std::time::Duration>,
    submitted: Option<Instant>,
    /// Handed to the driver.
    pub(super) offered: bool,
    pub(super) generation: u64,
    /// The window auto-tuning wants meanwhile.
    pub(super) wanted: u64,
    /// Refused proposals (refusals and panics).
    pub(super) refused: u64,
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
        let paused = self.streams.growth_paused();
        let rtt = self.autotune_rtt(None);
        if let Some(target) =
            self.streams
                .session_proposal(rtt, self.config.windows.latency_budget, paused)
        {
            self.grow_session_window(target);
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
        growth_step(target, self.streams.recv_flow().window)
            .min(cap)
            .min(super::recv_store::ReceiveStore::MAX_POSITIONS)
    }

    // Optional growth takes a whole step or waits for new evidence. Repeated
    // partial steps can consume all the room needed for sends and ACKs.
    fn can_propose(&mut self, target: u64) -> bool {
        self.settle_receive();
        !self.streams.growth_paused()
            && !self.memory_opener
            && self.streams.recv_flow().held == 0
            && target > self.streams.recv_flow().window
            && target <= self.session_allowance()
    }

    /// Raises the session window toward `target`, within its cap and the
    /// memory allowance; through `allow_connection_window_increase` when
    /// set (one proposal outstanding at a time).
    pub(super) fn grow_session_window(&mut self, target: u64) {
        let target = self.session_candidate(target);
        if !self.can_propose(target) {
            return;
        }
        if self.config.hooks.allow_connection_window_increase.is_some() {
            let class = self.inbound_generation();
            let base = self.autotune_rtt(None);
            let w = self.window_increase.get_or_insert_with(Box::default);
            w.wanted = w.wanted.max(target);
            if w.proposal.is_none() {
                let delta = target - self.streams.recv_flow().window;
                w.class = class;
                w.base = base;
                w.evidence = self.streams.recv_flow().tuner.evidence();
                w.submitted = Some(self.now);
                w.generation += 1;
                w.proposal = Some((w.generation, delta));
                w.offered = false;
                self.events.push_back(super::CoreEvent::WindowIncrease);
            }
            return;
        }
        self.fund_session_window(target);
    }

    /// Reserve the actual unsettled positions before publishing a larger W.
    /// Held data and outstanding holes compete for the same grant.
    fn fund_session_window(&mut self, target: u64) {
        if self.streams.growth_paused() || self.memory_opener {
            return;
        }
        let plan = self.window_plan();
        if let Some(window) = self
            .receive_credit
            .as_mut()
            .map_or(Some(target), |c| c.grow(plan, target))
        {
            self.streams.set_session_window(window);
        }
    }

    /// The proposed session window increase the driver should put to
    /// `allow_connection_window_increase` (outside every lock): its
    /// generation and the increase. Each proposal is handed out once.
    pub fn take_window_increase(&mut self) -> Option<(u64, u64)> {
        let w = self.window_increase.as_deref()?;
        let p = w.proposal.filter(|_| !w.offered)?;
        let target = self.streams.recv_flow().window + p.1;
        let eligible = self.can_propose(target);
        let w = self.window_increase.as_deref_mut()?;
        if !eligible {
            w.proposal = None;
            w.wanted = 0;
            return None;
        }
        w.offered = true;
        Some(p)
    }

    /// Applies the predicate's answer for `generation`. An approval permits
    /// growth only while the session is open, the tuning evidence is current
    /// and the increase still fits the caps and memory allowance. Crossing a
    /// previous credit limit can invalidate an approval even on the same tick.
    /// A refusal leaves the window until the next growth decision.
    pub fn answer_window_increase(&mut self, generation: u64, approved: bool) {
        let class = self.inbound_generation();
        let base = self.autotune_rtt(None);
        let Some(w) = self.window_increase.as_deref_mut() else {
            return;
        };
        let Some((g, delta)) = w.proposal else {
            return;
        };
        if g != generation {
            return;
        }
        w.proposal = None;
        w.offered = false;
        if !approved {
            w.wanted = 0;
            w.refused += 1;
            return;
        }
        if self.error.is_some() {
            return;
        }
        let wanted = std::mem::take(&mut w.wanted);
        let (evidence, interval) = self.streams.recv_flow().tuner.evidence();
        let lifetime = base
            .unwrap_or_default()
            .max(std::time::Duration::from_millis(1))
            .saturating_mul(4);
        if w.class != class
            || w.base != base
            || w.evidence.0 != evidence
            || interval.wrapping_sub(w.evidence.1) >= 4
            || w.submitted
                .is_none_or(|at| self.now.saturating_duration_since(at) >= lifetime)
            || self.streams.growth_paused()
        {
            return;
        }
        self.settle_receive();
        if self.streams.recv_flow().held != 0 {
            return;
        }
        let target = self.streams.recv_flow().window + delta;
        if target == self.session_candidate(target) {
            self.fund_session_window(target);
        }
        if wanted > self.streams.recv_flow().window {
            self.grow_session_window(wanted);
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
        self.settle_receive();
        let paused = self.streams.growth_paused() || self.memory_opener;
        let rtt = self.autotune_rtt(Some(key));
        let b = self.config.windows.latency_budget;
        // Stream positions are shared within the already funded session.
        // Only the accompanying session proposal can buy more positions.
        let allowance = self.streams.recv_flow().window;
        let r = self.streams.recv_mut(key)?;
        let mut grew = None;
        let mut no_rtt = false;
        if let Some(target) = r.tuner.proposal(rtt, b, r.window, paused) {
            no_rtt = rtt.is_none();
            if target > r.window {
                // The stream uses already funded positions. Truncating
                // its step to that allowance would manufacture a new
                // session proposal of 1.5 times the current session window.
                // Decline a partial step here as well as at session grant.
                let w = growth_step(target, r.window).min(r.max_window);
                if w > r.window && w <= allowance {
                    grew = Some(w);
                }
            }
        }
        let value = r.read_offset + grew.unwrap_or(r.window);
        if no_rtt {
            self.probe_rtt(now);
        }
        if let Some(w) = grew {
            self.streams.grow_stream_window(key, w);
            self.grow_session_window(w.saturating_add(w / 2));
        }
        Some(value)
    }

    /// `MAX_STREAMS` for a discarded peer stream.
    pub(super) fn stream_count_credit(&mut self, d: usize) {
        // An endpoint that sent GOAWAY raises MAX_STREAMS no more.
        let raise = !self.goaway_announced();
        self.streams.count_discarded(d, raise);
        self.release_peer_receive(d);
    }
}

/// The window a target allows in one update: at most double the current
/// one. One sample that is not a round trip of the path (a credit loop that
/// waited on a stalled sender) then moves the window one step, not to the
/// budget, while a path that grew longer still reaches its BDP in a few
/// round trips.
fn growth_step(target: u64, window: u64) -> u64 {
    target.min(window.saturating_mul(2))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A blocked credit loop that waited 30 s on a stalled sender is not a
    /// round trip of the path: the window it targets is far beyond the
    /// path's BDP, and a window moves only one doubling towards it per
    /// update (a relay whose downstream stalled grew a session window from
    /// 8 MB to nearly its whole 1 GiB budget in one step).
    #[test]
    fn a_stalled_loop_grows_a_window_one_step() {
        use super::super::tuner::Tuner;
        let ms = std::time::Duration::from_millis;
        let t0 = Instant::now();
        let mut t = Tuner::default();
        let window = 8 << 20;
        let base = Some(ms(10));
        let b = std::time::Duration::from_micros(100);
        t.window(window, 0, t0);
        for i in 0..=10 {
            t.on_data(i << 20, t0 + ms(i * 10), base, None);
        }
        t.sent(10 << 20, 10 << 20, None, t0 + ms(100));
        let stalled = t0 + ms(30100);
        assert!(t.on_data((10 << 20) + 1, stalled, base, None).is_some());
        let target = t.proposal(base, b, window, false).unwrap();
        assert!(target > 100 * window);
        assert_eq!(growth_step(target, window), 2 * window);
        assert!(t.proposal(base, b, window, false).unwrap() < window);
        assert_eq!(growth_step(window + 1, window), window + 1);
    }
    use super::super::stream::RecvPart;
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
    fn crossing_a_credit_limit_invalidates_an_approval_on_the_same_tick() {
        let mut core = session(super::super::Config {
            hooks: crate::HooksConfig {
                allow_connection_window_increase: Some(super::super::WindowIncrease::new(|_| true)),
                ..Default::default()
            },
            ..Default::default()
        });
        let key = core.open(super::super::Dir::Bidi).unwrap();
        let initial = core.streams.recv_flow().window;
        let now = core.now;
        core.streams.count_received(initial);
        core.credit_received(0, 0, initial);
        core.streams.max_data_written(2 * initial, now);
        core.grow_session_window(2 * initial);
        let (stale, _) = core.take_window_increase().unwrap();

        // The first byte beyond the old MAX_DATA replaces the evidence.
        core.streams.count_received(1);
        core.autotune_data(key, 1, now);
        core.answer_window_increase(stale, true);
        assert_eq!(core.window_growth(), 0);

        core.grow_session_window(2 * initial);
        let (fresh, delta) = core.take_window_increase().unwrap();
        core.answer_window_increase(fresh, true);
        assert_eq!(core.window_growth(), delta);
    }

    #[test]
    fn z19_window_approval_expires_and_growth_spends_before_publication() {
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
        core.grow_session_window(initial * 2);
        let (stale, _) = core.take_window_increase().unwrap();
        core.tick(core.now + std::time::Duration::from_millis(5));
        core.answer_window_increase(stale, true);
        assert_eq!(core.window_growth(), 0);
        assert_eq!(budget.used(), before);
        core.grow_session_window(initial * 2);
        let (current, _) = core.take_window_increase().unwrap();
        core.answer_window_increase(current, true);
        assert_eq!(core.window_growth(), initial);
        let funded = budget.used();
        assert_eq!(
            funded - before,
            super::super::recv_store::ReceiveStore::cost(initial)
        );
        budget.set_limit(Some(funded)).unwrap();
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
        core.grow_session_window(1 << 40);
        assert_eq!(core.streams.recv_flow().window, initial * 2);
        for _ in 0..8 {
            core.grow_session_window(1 << 40);
        }
        let whole = core.streams.recv_flow().window;
        assert!(whole < affordable && 2 * whole > affordable);
        core.grow_session_window(affordable);
        assert_eq!(core.streams.recv_flow().window, affordable);
        assert!(core.buffer_cap() >= affordable);
        config.memory_budget = Some(crate::MemoryBudget::new(None));
        config.windows.max_connection_receive_window = Cap::Fixed(8 * MIB);
        config.windows.send_buffer = 2 * MIB;
        let mut core = session(config);
        for _ in 0..4 {
            core.grow_session_window(1 << 40);
        }
        assert_eq!(core.streams.recv_flow().window, 8 * MIB);
    }

    #[test]
    fn partial_stream_step_cannot_trigger_a_session_increase() {
        let mut core = session(super::super::Config::default());
        let key = core.open(super::super::Dir::Bidi).unwrap();
        let window = core.streams.recv_flow().window;
        let initial = window * 3 / 4;
        core.set_receive_window(key, initial, 0).unwrap();
        let now = core.now;
        core.autotune_data(key, 1, now);
        let later = now + std::time::Duration::from_millis(2);
        core.autotune_data(key, 1 << 30, later);
        assert_eq!(core.stream_credit_value(key, later), Some(initial));
        assert_eq!(core.window_growth(), 0);
        // Once the session can fund the full step, apply both increases.
        core.grow_session_window(2 * window);
        assert_eq!(core.stream_credit_value(key, later), Some(2 * initial));
        assert_eq!(core.streams.recv_flow().window, 3 * initial);
    }

    #[test]
    fn automatic_stream_growth_stays_within_the_funded_session() {
        let mut core = session(super::super::Config::default());
        let key = core.open(super::super::Dir::Bidi).unwrap();
        let window = core.streams.recv_flow().window;
        core.set_receive_window(key, window, 0).unwrap();
        let now = core.now;
        core.autotune_data(key, 1, now);
        let later = now + std::time::Duration::from_millis(2);
        core.autotune_data(key, 1 << 30, later);
        assert_eq!(core.stream_credit_value(key, later), Some(window));
        assert_eq!(core.window_growth(), 0);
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
