//! Small primitives zmux uses: HMAC-SHA256 with a prepared key, a
//! random `u64` and the wipe of key material.
// The public items are re-exported to the adapters with the tokio driver
// only (not under loom).
#![cfg_attr(
    not(all(feature = "tokio", not(loom))),
    expect(unreachable_pub, reason = "re-exported only with the tokio driver")
)]

use std::hash::Hasher;
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// For APIs requiring a concrete instant, keep an unrepresentable wait
/// blocked through the clock range. Optional timers use `checked_add` directly.
pub(crate) fn saturating_deadline(now: Instant, delay: Duration) -> Instant {
    if let Some(at) = now.checked_add(delay) {
        return at;
    }
    let mut lower = Duration::ZERO;
    let mut upper = delay;
    while upper.saturating_sub(lower) > Duration::from_nanos(1) {
        let midpoint = lower + upper.saturating_sub(lower) / 2;
        if now.checked_add(midpoint).is_some() {
            lower = midpoint;
        } else {
            upper = midpoint;
        }
    }
    now + lower
}

/// One reusable page of scratch entries across adjacent ACK or write rounds.
pub(crate) const SCRATCH_PAGE: usize = 4096;

/// Keep small allocations warm. A quarter-full container can give back
/// half its capacity and still double its occupancy before it grows again.
pub(crate) fn spare_target(mut capacity: usize, len: usize) -> usize {
    while capacity > 8 && len <= capacity / 4 {
        capacity = (capacity / 2).max(8);
    }
    capacity
}

pub(crate) trait Reclaim {
    fn reclaim(&mut self);
}

macro_rules! reclaim {
    ($ty:ty) => {
        impl<T> Reclaim for $ty {
            fn reclaim(&mut self) {
                let target = spare_target(self.capacity(), self.len());
                if target < self.capacity() {
                    self.shrink_to(target);
                }
            }
        }
    };
}

reclaim!(Vec<T>);
reclaim!(std::collections::VecDeque<T>);

impl<K: Eq + std::hash::Hash, V, S: std::hash::BuildHasher> Reclaim
    for std::collections::HashMap<K, V, S>
{
    fn reclaim(&mut self) {
        let target = spare_target(self.capacity(), self.len());
        if target < self.capacity() {
            self.shrink_to(target);
        }
    }
}

/// A multiplicative hasher for integer identifiers.
#[derive(Default, Clone, Copy)]
pub(crate) struct IdHasher(u64);

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(8) ^ u64::from(b)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
    }

    fn write_u64(&mut self, n: u64) {
        self.0 = (n ^ (n >> 29)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

/// Bounded storage for empty containers, indexed by their capacity.
pub(crate) struct CapacityPool<T> {
    entries: Vec<(usize, T)>,
    weight: usize,
    limit: usize,
    pressured: bool,
}

impl<T> CapacityPool<T> {
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            entries: Vec::new(),
            weight: 0,
            limit,
            pressured: false,
        }
    }

    /// Flush idle storage on the first pressure edge. The limit stays
    /// local to its pool and is available again after the last domain exits.
    pub(crate) fn pressure(pool: &std::sync::Mutex<Self>, active: bool) {
        let mut pool = pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pool.pressured = active;
        if active {
            pool.clear();
        }
    }

    /// Drop idle allocations without changing the shared pressure gate.
    pub(crate) fn clear(&mut self) {
        self.entries = Vec::new();
        self.weight = 0;
    }

    /// Fixed-size pages have a bounded directory. Reserve it on the first
    /// rent, so even a late burst of returns cannot grow it during an ACK.
    pub(crate) fn take_page(&mut self, bytes: usize) -> Option<T> {
        self.prepare_pages(bytes);
        self.take(bytes..=bytes)
    }

    /// Variable-size directories also need at most one slot per page.
    /// Reserve the slots at rent time even when the directory sizes vary.
    pub(crate) fn prepare_pages(&mut self, page_bytes: usize) {
        if !self.pressured && self.entries.capacity() == 0 {
            self.entries.reserve_exact(self.limit / page_bytes);
        }
    }

    pub(crate) fn take(&mut self, range: std::ops::RangeInclusive<usize>) -> Option<T> {
        let at = self
            .entries
            .iter()
            .rposition(|(weight, _)| range.contains(weight))?;
        let (weight, value) = self.entries.swap_remove(at);
        self.weight -= weight;
        Some(value)
    }

    /// A pressure flush can retire the directory while pages are on loan.
    /// Leave rebuilding it to the next rent, never the returning ACK.
    pub(crate) fn give_page(&mut self, bytes: usize, page: T) {
        if self.entries.len() < self.entries.capacity() {
            self.give(bytes, page);
        }
    }

    pub(crate) fn give(&mut self, weight: usize, value: T) {
        if !self.pressured && weight != 0 && weight <= self.limit - self.weight {
            self.weight += weight;
            self.entries.push((weight, value));
        }
    }
}

/// HMAC-SHA256 under one key, prepared once: each MAC starts from the
/// keyed state. Cheap to clone.
#[derive(Clone)]
pub struct HmacSha256(Hmac<Sha256>);

impl std::fmt::Debug for HmacSha256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HmacSha256(..)")
    }
}

impl HmacSha256 {
    /// The key `key` (any length).
    ///
    /// # Panics
    ///
    /// Never: HMAC takes a key of any length.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        Self(Hmac::new_from_slice(key).expect("HMAC takes any key length"))
    }

    fn update(&self, parts: &[&[u8]]) -> Hmac<Sha256> {
        let mut mac = self.0.clone();
        for p in parts {
            mac.update(p);
        }
        mac
    }

    /// The MAC of the concatenation of `parts`.
    #[must_use]
    pub fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        self.update(parts).finalize().into_bytes().into()
    }

    /// Whether `tag` is the MAC of the concatenation of `parts`, or its
    /// first `tag.len()` bytes (1 to 32), compared in constant time.
    #[must_use]
    #[cfg(all(feature = "tokio", not(loom)))]
    pub fn verify(&self, parts: &[&[u8]], tag: &[u8]) -> bool {
        self.update(parts).verify_truncated_left(tag).is_ok()
    }
}

/// `secs` seconds as a [`Duration`], saturating: a negative or NaN value is
/// zero, one beyond the range of `Duration` is `Duration::MAX`. The
/// panic-free form of `Duration::from_secs_f64` for computed inputs.
pub(crate) fn saturating_secs(secs: f64) -> Duration {
    if secs.is_nan() || secs <= 0.0 {
        return Duration::ZERO;
    }
    Duration::try_from_secs_f64(secs).unwrap_or(Duration::MAX)
}

/// The time `bytes` take at `rate` bytes per second (a rate of 0 counts
/// as 1), saturating at `Duration::MAX`.
pub(crate) fn drain_time(bytes: u64, rate: u64) -> Duration {
    saturating_secs(f64_of(bytes) / f64_of(rate.max(1)))
}

/// Fills `out` from the system's random source; should that fail, from a
/// process-local randomly seeded one. The one fallback, for values that
/// need to differ but guard nothing (jitter, Locators; joins are
/// authenticated): key material never uses it.
pub(crate) fn fill_random_or_fallback(out: &mut [u8]) {
    if getrandom::fill(out).is_err() {
        use std::hash::BuildHasher;
        let s = std::collections::hash_map::RandomState::new();
        for (i, c) in out.chunks_mut(8).enumerate() {
            let t = s.hash_one((0x5a4d_u64, i));
            c.copy_from_slice(&t.to_le_bytes()[..c.len()]);
        }
    }
}

/// A random `u64` from the system's source; should that fail, from a
/// process-local randomly seeded one: for values that need to differ but
/// guard nothing (key material uses `zmux::__private::seal::fill_random`).
#[must_use]
pub fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    fill_random_or_fallback(&mut b);
    u64::from_le_bytes(b)
}

/// `v` as a `usize`, saturating at `usize::MAX` on targets where `usize` is
/// narrower than 64 bits; the identity (no code) on 64-bit targets. For
/// counts and lengths that index or size memory, where a value beyond the
/// address space can only mean "more than fits".
#[inline]
pub(crate) fn usize_sat(v: u64) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

/// `v` as an `f64`, rounded to the nearest representable value. For rates,
/// ratios and estimates, where 53 bits of mantissa are more precision than
/// the inputs carry.
#[inline]
#[allow(
    clippy::cast_precision_loss,
    reason = "estimates only; values above 2^53 round to the nearest f64"
)]
pub(crate) fn f64_of(v: u64) -> f64 {
    v as f64
}

/// `v` as a `u64`, truncated toward zero and saturating: a negative or NaN
/// value is 0, one at or above 2^64 is `u64::MAX`. The clamp an estimate
/// converted back to bytes or nanoseconds wants.
#[inline]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "`as` from f64 saturates and maps NaN to 0, which is the intended clamp"
)]
pub(crate) fn u64_sat(v: f64) -> u64 {
    v as u64
}

/// Overwrites `bytes` with zeros through volatile writes the compiler may
/// not remove, then fences, so the zeros are written even when `bytes` is
/// about to be freed. Copies made elsewhere are out of its reach.
#[allow(unsafe_code, reason = "the one volatile write; std has no safe form")]
pub fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusive reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_returns_after_pressure_do_not_rebuild_the_directory() {
        let pool = std::sync::Mutex::new(CapacityPool::new(64));
        assert!(pool.lock().unwrap().take_page(8).is_none());
        CapacityPool::pressure(&pool, true);
        CapacityPool::pressure(&pool, false);
        let mut pool = pool.lock().unwrap();
        pool.give_page(8, 1);
        assert_eq!(pool.entries.capacity(), 0);
        assert!(pool.take_page(8).is_none());
        let capacity = pool.entries.capacity();
        for i in 0..8 {
            pool.give_page(8, i);
        }
        assert_eq!(pool.weight, 64);
        assert_eq!(pool.entries.capacity(), capacity);
        assert_eq!(pool.take_page(8), Some(7));
    }

    #[test]
    fn pressure_empties_capacity_pools_and_prevents_refill() {
        let pool = std::sync::Mutex::new(CapacityPool::new(7));
        pool.lock().unwrap().give(7, 1);
        CapacityPool::pressure(&pool, true);
        pool.lock().unwrap().give(7, 2);
        CapacityPool::pressure(&pool, false);
        let mut pool = pool.lock().unwrap();
        assert!(pool.take(7..=7).is_none());
        pool.give(7, 3);
        assert_eq!(pool.take(7..=7), Some(3));
    }

    #[test]
    fn wipe_zeroes_every_byte() {
        let mut key = [0xa5u8; 33];
        wipe(&mut key);
        assert_eq!(key, [0; 33]);
        wipe(&mut []);
    }

    #[test]
    fn durations_from_computed_seconds_saturate() {
        assert_eq!(saturating_secs(f64::NAN), Duration::ZERO);
        assert_eq!(saturating_secs(-1.0), Duration::ZERO);
        assert_eq!(saturating_secs(f64::INFINITY), Duration::MAX);
        assert_eq!(saturating_secs(1e300), Duration::MAX);
        assert_eq!(saturating_secs(1.5), Duration::from_millis(1500));
        assert_eq!(drain_time(100, 0), Duration::from_secs(100));
        assert!(drain_time(u64::MAX, 1) > Duration::from_secs(1 << 40));
    }
}
