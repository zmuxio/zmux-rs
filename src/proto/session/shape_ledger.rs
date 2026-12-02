//! The send owner attributes proved bytes to the original dispatch second.

use std::collections::{BTreeMap, VecDeque};

use super::shaping::{CostPrecision, GrantStats, LedgerStats, Limits, ProfileLimits, WindowStats};

#[derive(Debug, Default)]
struct Bin {
    second: u64,
    baseline: u64,
    provisional: u64,
    consumed: u64,
    unresolved: Option<u64>,
}

#[derive(Debug)]
struct Grant {
    pipe: u64,
    expires: u64,
    available: u64,
    reserved: u64,
}

#[derive(Debug, Default)]
pub(super) struct Grants {
    next: u64,
    entries: BTreeMap<u64, Grant>,
    pipes: BTreeMap<u64, GrantStats>,
    pub(super) stats: GrantStats,
}

impl Grants {
    pub(super) fn issue(&mut self, pipe: u64, expires: u64, available: u64) {
        if available == 0 {
            return;
        }
        self.next += 1;
        self.entries.insert(
            self.next,
            Grant {
                pipe,
                expires,
                available,
                reserved: 0,
            },
        );
        self.pipes.entry(pipe).or_default();
        self.count(pipe, |s| &mut s.granted_bytes, available);
    }

    pub(super) fn expire(&mut self, now: u64) {
        let (total, pipes) = (&mut self.stats, &mut self.pipes);
        self.entries.retain(|_, g| {
            if now >= g.expires {
                let expired = std::mem::take(&mut g.available);
                total.granted_expired_bytes = total.granted_expired_bytes.saturating_add(expired);
                if let Some(stats) = pipes.get_mut(&g.pipe) {
                    stats.granted_expired_bytes =
                        stats.granted_expired_bytes.saturating_add(expired);
                }
            }
            g.available != 0 || g.reserved != 0
        });
    }

    pub(super) fn room(&self, now: u64) -> u64 {
        self.entries
            .values()
            .filter(|g| now < g.expires)
            .map(|g| g.available)
            .fold(0, u64::saturating_add)
    }

    pub(super) fn reserve(&mut self, pipe: u64, now: u64, extra: u64) -> Reservation {
        self.expire(now);
        let mut r = Reservation {
            pipe,
            window: extra,
            ..Reservation::default()
        };
        if extra != 0 {
            self.pipes.entry(pipe).or_default();
        }
        for (&id, g) in &mut self.entries {
            if r.window == 0 {
                break;
            }
            let n = r.window.min(g.available);
            if n != 0 {
                r.window -= n;
                g.available -= n;
                g.reserved += n;
                r.parts.push_back((id, n));
            }
        }
        r
    }

    fn count(&mut self, pipe: u64, field: impl Fn(&mut GrantStats) -> &mut u64, n: u64) {
        let total = field(&mut self.stats);
        *total = total.saturating_add(n);
        if let Some(stats) = self.pipes.get_mut(&pipe) {
            let local = field(stats);
            *local = local.saturating_add(n);
        }
    }

    pub(super) fn progress(&mut self, r: &mut Reservation, extra: u64) -> u64 {
        let mut window = extra;
        while let Some((id, n)) = r.parts.front_mut().filter(|_| window != 0) {
            let used = window.min(*n);
            window -= used;
            *n -= used;
            let grant = self.entries.get_mut(id).expect("reserved grant");
            grant.reserved -= used;
            if *n == 0 {
                r.parts.pop_front();
            }
        }
        self.count(r.pipe, |s| &mut s.granted_used_bytes, extra - window);
        self.count(r.pipe, |s| &mut s.ongoing_used_bytes, window);
        window
    }

    pub(super) fn release(&mut self, r: Reservation, now: u64, unknown: bool) {
        for (id, n) in r.parts.into_iter().rev() {
            let g = self.entries.get_mut(&id).expect("reserved grant");
            g.reserved -= n;
            if !unknown {
                if now < g.expires {
                    g.available += n;
                } else {
                    let pipe = g.pipe;
                    self.count(pipe, |s| &mut s.granted_expired_bytes, n);
                }
            }
        }
        self.expire(now);
    }

    pub(super) fn pipe_stats(&self, pipe: u64, now: u64) -> GrantStats {
        let mut stats = self.pipes.get(&pipe).copied().unwrap_or_default();
        stats.granted_expired_bytes = stats
            .granted_expired_bytes
            .saturating_add(self.expired(now, Some(pipe)));
        stats
    }

    pub(super) fn stats(&self, now: u64) -> GrantStats {
        let mut stats = self.stats;
        stats.granted_expired_bytes = stats
            .granted_expired_bytes
            .saturating_add(self.expired(now, None));
        stats
    }

    fn expired(&self, now: u64, pipe: Option<u64>) -> u64 {
        self.entries
            .values()
            .filter(|g| now >= g.expires && pipe.is_none_or(|pipe| pipe == g.pipe))
            .map(|g| g.available)
            .fold(0, u64::saturating_add)
    }

    pub(super) fn retire(&mut self, pipe: u64) {
        self.pipes.remove(&pipe);
    }
}

#[derive(Debug, Default)]
pub(super) struct Reservation {
    pipe: u64,
    pub(super) window: u64,
    parts: VecDeque<(u64, u64)>,
}

impl Reservation {
    pub(super) fn bytes(&self) -> u64 {
        self.window + self.parts.iter().map(|(_, bytes)| bytes).sum::<u64>()
    }

    /// Gives an independently settled prefix its original grant parts.
    pub(super) fn take_prefix(&mut self, mut extra: u64) -> Self {
        let mut prefix = Reservation {
            pipe: self.pipe,
            ..Reservation::default()
        };
        while extra > 0
            && let Some((id, available)) = self.parts.front_mut()
        {
            let n = extra.min(*available);
            prefix.parts.push_back((*id, n));
            extra -= n;
            *available -= n;
            if *available == 0 {
                self.parts.pop_front();
            }
        }
        self.window -= extra;
        prefix.window = extra;
        prefix
    }

    pub(super) fn append(&mut self, mut other: Self) {
        self.pipe = other.pipe;
        self.window += other.window;
        self.parts.append(&mut other.parts);
    }
}

/// A reservation belongs to exactly one handoff and survives policy changes.
#[derive(Debug)]
pub(super) struct Dispatch {
    second: u64,
    pub(super) reservation: Reservation,
}

impl Dispatch {
    pub(super) fn take_prefix(&mut self, extra: u64) -> Self {
        Self {
            second: self.second,
            reservation: self.reservation.take_prefix(extra),
        }
    }

    pub(super) fn bind(&mut self, second: u64) {
        self.second = second;
    }
}

#[derive(Debug, Default)]
pub(super) struct Ledger {
    bins: VecDeque<Bin>,
    reserved: u64,
    measured: u64,
    baseline: u64,
    provisional: u64,
    discarded_until: u64,
}

impl Ledger {
    pub(super) fn prune(&mut self, second: u64, limits: Limits) -> u64 {
        let longest = limits
            .profiles()
            .map(|profile| u64::from(profile.window_seconds))
            .max()
            .unwrap_or(u64::from(ProfileLimits::LIGHTWEIGHT.window_seconds));
        let first = second.saturating_sub(longest);
        while self.bins.front().is_some_and(|bin| bin.second < first) {
            let bin = self.bins.pop_front().expect("expired bin");
            if bin.consumed != 0 || bin.unresolved.is_some() {
                self.discarded_until = self.discarded_until.max(bin.second + 1);
            }
        }
        first
    }

    fn bin(&mut self, second: u64) -> &mut Bin {
        let index = self.bins.partition_point(|bin| bin.second < second);
        if self.bins.get(index).is_none_or(|bin| bin.second != second) {
            // Setup and otherwise idle sessions normally use one observation bin.
            if self.bins.capacity() == 0 {
                self.bins.reserve_exact(1);
            }
            self.bins.insert(
                index,
                Bin {
                    second,
                    ..Bin::default()
                },
            );
        }
        &mut self.bins[index]
    }

    fn window(&self, second: u64, profile: ProfileLimits) -> WindowStats {
        let first = second.checked_sub(u64::from(profile.window_seconds));
        let mut stats = WindowStats {
            profile,
            history_complete: first
                .map_or(self.discarded_until == 0, |s| s >= self.discarded_until),
            baseline_bytes: 0,
            consumed_bytes: 0,
            reserved_bytes: self.reserved,
            allowance_bytes: 0,
        };
        for bin in self.bins.iter().rev() {
            if first.is_some_and(|s| bin.second < s) {
                break;
            }
            if first != Some(bin.second) {
                stats.baseline_bytes = stats.baseline_bytes.saturating_add(bin.baseline);
            }
            stats.consumed_bytes = stats.consumed_bytes.saturating_add(bin.consumed);
            stats.reserved_bytes = stats
                .reserved_bytes
                .saturating_add(bin.unresolved.unwrap_or(0));
        }
        stats.allowance_bytes = profile.allowance(stats.baseline_bytes);
        stats
    }

    fn precision(&self, second: u64, limits: Limits) -> CostPrecision {
        let longest = limits
            .profiles()
            .map(|p| p.window_seconds)
            .max()
            .unwrap_or(0);
        if self
            .bins
            .iter()
            .rev()
            .take_while(|bin| second.saturating_sub(bin.second) <= u64::from(longest))
            .any(|bin| bin.unresolved.is_some())
        {
            CostPrecision::Unavailable
        } else {
            CostPrecision::Exact
        }
    }

    /// No shaping increment can be admitted while the cost is unavailable.
    pub(super) fn room(&self, second: u64, limits: Limits) -> Option<u64> {
        if self.precision(second, limits) == CostPrecision::Unavailable {
            return None;
        }
        Some(
            limits
                .profiles()
                .map(|profile| {
                    let window = self.window(second, profile);
                    if window.history_complete {
                        window
                            .allowance_bytes
                            .saturating_sub(window.consumed_bytes)
                            .saturating_sub(window.reserved_bytes)
                    } else {
                        0
                    }
                })
                .min()
                .unwrap_or(0),
        )
    }

    pub(super) fn reserve(&mut self, extra: u64) {
        self.reserved = self
            .reserved
            .checked_add(extra)
            .expect("bounded live reservations");
    }

    pub(super) fn release(&mut self, extra: u64) {
        self.reserved -= extra;
    }

    pub(super) fn commit(
        &mut self,
        second: u64,
        limits: Limits,
        reservation: Reservation,
    ) -> Dispatch {
        let extra = reservation.window;
        self.prune(second, limits);
        // Layout and immediate submission run in the same owner turn.
        debug_assert!(extra == 0 || extra <= self.room(second, limits).unwrap_or(0));
        self.reserve(extra);
        Dispatch {
            second,
            reservation,
        }
    }

    pub(super) fn progress(
        &mut self,
        dispatch: &mut Dispatch,
        now: (u64, Limits),
        baseline: u64,
        (extra, window): (u64, u64),
        provisional: bool,
    ) {
        dispatch.reservation.window -= window;
        self.reserved -= window;
        self.measured = self.measured.saturating_add(extra);
        let credit = if provisional {
            &mut self.provisional
        } else {
            &mut self.baseline
        };
        *credit = credit.saturating_add(baseline);
        if dispatch.second < self.prune(now.0, now.1) {
            if window != 0 {
                self.discarded_until = self.discarded_until.max(dispatch.second + 1);
            }
        } else if baseline != 0 || window != 0 {
            let bin = self.bin(dispatch.second);
            let credit = if provisional {
                &mut bin.provisional
            } else {
                &mut bin.baseline
            };
            *credit = credit.saturating_add(baseline);
            bin.consumed = bin.consumed.saturating_add(window);
        }
    }

    pub(super) fn finish(&mut self, dispatch: &Dispatch, now: (u64, Limits), unknown: bool) {
        let second = dispatch.second;
        let remaining = dispatch.reservation.window;
        self.reserved -= remaining;
        if unknown && second >= self.prune(now.0, now.1) {
            let unresolved = self.bin(second).unresolved.get_or_insert(0);
            *unresolved = unresolved.saturating_add(remaining);
        }
    }

    pub(super) fn prove_baseline(&mut self, at: u64, now: (u64, Limits), baseline: u64) {
        self.prove_plain(at, now, baseline, false);
    }

    pub(super) fn prove_plain(
        &mut self,
        at: u64,
        now: (u64, Limits),
        bytes: u64,
        provisional: bool,
    ) {
        let total = if provisional {
            &mut self.provisional
        } else {
            &mut self.baseline
        };
        *total = total.saturating_add(bytes);
        if bytes != 0 && at >= self.prune(now.0, now.1) {
            let bin = self.bin(at);
            let credit = if provisional {
                &mut bin.provisional
            } else {
                &mut bin.baseline
            };
            *credit = credit.saturating_add(bytes);
        }
    }

    pub(super) fn unknown_plain(&mut self, at: u64, now: (u64, Limits)) {
        if at >= self.prune(now.0, now.1) {
            self.bin(at).unresolved.get_or_insert(0);
        }
    }

    pub(super) fn early_verdict(&mut self, accepted: bool) {
        let provisional = std::mem::take(&mut self.provisional);
        if accepted {
            self.baseline = self.baseline.saturating_add(provisional);
        }
        for bin in &mut self.bins {
            let baseline = std::mem::take(&mut bin.provisional);
            if accepted {
                bin.baseline = bin.baseline.saturating_add(baseline);
            }
        }
    }

    pub(super) fn stats(&self, second: u64, limits: Limits) -> LedgerStats {
        LedgerStats {
            boundary: super::shaping::ObservationBoundary::ZmuxHandoff,
            precision: self.precision(second, limits),
            policy: limits.profile.map(|p| self.window(second, p)),
            local: limits.local_profile.map(|p| self.window(second, p)),
            measured_bytes: self.measured,
            baseline_bytes: self.baseline,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shaping::Budget;
    use std::time::Duration;

    fn limits(window: u32, ppm: u32, floor: u64) -> Limits {
        Limits::default().under(&Budget::new(
            None,
            Some(ProfileLimits::new(window, ppm, floor, Duration::ZERO)),
            false,
        ))
    }

    #[test]
    fn grants_settle_oldest_first_and_release_against_the_original_expiry() {
        let limits = limits(10, 0, 10);
        let mut ledger = Ledger::default();
        let mut grants = Grants::default();
        grants.issue(1, 10_000_000, 8);
        grants.issue(2, 11_000_000, 6);

        let held = grants.reserve(3, 1_000_000, 9);
        assert_eq!(held.window, 0);
        assert_eq!(grants.room(1_000_000), 5);
        let next = grants.reserve(4, 1_000_000, 8);
        let mut dispatch = ledger.commit(1, limits, next);
        assert_eq!(ledger.room(1, limits), Some(7));

        let window = grants.progress(&mut dispatch.reservation, 6);
        assert_eq!(window, 1);
        ledger.progress(&mut dispatch, (2, limits), 100, (6, window), false);
        ledger.finish(&dispatch, (2, limits), false);
        grants.release(dispatch.reservation, 2_000_000, false);
        assert_eq!(ledger.room(2, limits), Some(9));
        assert_eq!(ledger.stats(2, limits).measured_bytes, 6);
        assert_eq!(grants.pipe_stats(4, 2_000_000).granted_used_bytes, 5);
        assert_eq!(grants.pipe_stats(4, 2_000_000).ongoing_used_bytes, 1);

        grants.release(held, 10_000_000, false);
        assert_eq!(grants.pipe_stats(1, 10_000_000).granted_expired_bytes, 8);
        assert_eq!(grants.room(10_000_000), 1);
        assert_eq!(grants.room(11_000_000), 0);
        assert_eq!(grants.stats(11_000_000).granted_expired_bytes, 9);
    }

    #[test]
    fn a_held_increment_cannot_reuse_expired_baseline() {
        let mut ledger = Ledger::default();
        let policy = limits(10, 50_000, 0);
        ledger.prove_baseline(0, (0, policy), 100);
        assert_eq!(ledger.room(9, policy), Some(5));
        ledger.reserve(5);
        assert_eq!(ledger.stats(9, policy).policy.unwrap().reserved_bytes, 5);
        ledger.release(5);
        assert_eq!(ledger.room(10, policy), Some(0));
        assert_eq!(ledger.stats(10, policy).policy.unwrap().baseline_bytes, 0);
    }

    #[test]
    fn a_longer_window_waits_for_discarded_charges_and_late_unknown_keeps_its_bin() {
        let mut ledger = Ledger::default();
        let original = limits(3, 0, 8);
        let mut done = ledger.commit(
            0,
            original,
            Reservation {
                window: 8,
                ..Reservation::default()
            },
        );
        ledger.progress(&mut done, (0, original), 0, (8, 8), false);
        ledger.finish(&done, (0, original), false);
        let old = ledger.commit(0, original, Reservation::default());
        ledger.finish(&old, (4, original), true);
        let longer = limits(10, 0, 8);
        let stats = ledger.stats(4, longer);
        assert_eq!(stats.precision, CostPrecision::Exact);
        assert!(!stats.policy.unwrap().history_complete);
        assert_eq!(ledger.room(4, longer), Some(0));
        assert_eq!(ledger.room(11, longer), Some(8));
        assert_eq!(ledger.stats(11, longer).measured_bytes, 8);
    }
}
