//! The 64-bit atomics of the crate and its adapters: std's where the target
//! has them, and `portable-atomic`'s where it does not (32-bit MIPS and older Arm).
//! Byte counts and identifiers stay 64 bits wide on every target.

#[cfg(any(feature = "tokio", feature = "blocking"))]
use std::sync::atomic::Ordering;

#[cfg(not(target_has_atomic = "64"))]
pub use portable_atomic::{AtomicI64, AtomicU64};
#[cfg(target_has_atomic = "64")]
pub use std::sync::atomic::{AtomicI64, AtomicU64};

/// Replaces the value by `next` of it until no other write intervenes, or
/// leaves it when `next` declines; the value before, in either case.
#[cfg(any(feature = "tokio", feature = "blocking"))]
pub(crate) fn try_update(
    value: &AtomicU64,
    set: Ordering,
    fetch: Ordering,
    mut next: impl FnMut(u64) -> Option<u64>,
) -> Result<u64, u64> {
    let mut current = value.load(fetch);
    while let Some(new) = next(current) {
        match value.compare_exchange_weak(current, new, set, fetch) {
            Ok(previous) => return Ok(previous),
            Err(observed) => current = observed,
        }
    }
    Err(current)
}
