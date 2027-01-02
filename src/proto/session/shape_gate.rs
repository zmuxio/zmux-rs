//! The token bucket of a gate, in the integer arithmetic of balances.

use super::shape_accounts::refill;
use super::shaping::MIN_MAX_LEN;

/// The integer gate of a pipe: bytes, in microseconds of the session clock.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct TokenBucket {
    pub(super) rate: u64,
    rem: u64,
    filled: u64,
    pub(super) burst: i64,
    pub(super) tokens: i64,
}

impl TokenBucket {
    pub(super) const fn reset(&mut self, us: u64) {
        self.tokens = self.burst;
        self.rem = 0;
        self.filled = us;
    }

    pub(super) fn fill(&mut self, us: u64) {
        if us <= self.filled {
            return;
        }
        let add = refill(us - self.filled, self.rate, &mut self.rem);
        self.filled = us;
        let level = i128::from(self.tokens) + i128::from(add);
        if level >= i128::from(self.burst) {
            self.tokens = self.burst;
            self.rem = 0;
        } else {
            self.tokens = i64::try_from(level).unwrap_or(i64::MIN);
        }
    }

    /// Takes `bytes` sent, also those that the rate did not admit. The debt
    /// is at most one burst.
    pub(super) fn take(&mut self, bytes: u64) {
        let bytes = i64::try_from(bytes).unwrap_or(i64::MAX);
        self.tokens = self.tokens.saturating_sub(bytes).max(-self.burst);
    }

    #[allow(
        clippy::cast_possible_wrap,
        reason = "rate x 1000 / 10^6 is below 2^54, MIN_MAX_LEN a small constant"
    )]
    pub(super) fn quantum(&self) -> i64 {
        ((self.rate.saturating_mul(1000) / 1_000_000) as i64)
            .min(self.burst)
            .max(MIN_MAX_LEN as i64)
    }

    pub(super) fn held(&self) -> bool {
        self.tokens < self.quantum()
    }

    /// The microsecond a held bucket reaches its quantum; `None` beyond any clock.
    pub(super) fn release(&self) -> Option<u64> {
        let need = u128::from((self.quantum() - self.tokens).cast_unsigned());
        let wait = (need * 1_000_000 - u128::from(self.rem)).div_ceil(u128::from(self.rate));
        u64::try_from(wait).ok()?.checked_add(self.filled)
    }
}

#[cfg(all(test, zmux_dev_checkout))]
#[rustfmt::skip]
pub(super) mod tests;
