//! Receive-window auto-tuning. A window bounds the memory unread data can
//! take. An application that reads everything that arrived leaves none, so
//! its windows double until they exceed what the sender can use, or the
//! budget or a configured cap ends the growth. A reader that falls behind
//! keeps its window.

use std::time::{Duration, Instant};

use super::SessionCore;
use super::stream::StreamKey;

#[cfg(test)]
mod path_tests;
#[cfg(test)]
mod random_tests;
#[cfg(test)]
mod tests;

/// A window doubles once a quarter of it was read, the share at which
/// credit goes out. What a sender may have sent then at least triples per
/// round trip, ahead of any startup growth.
const SHARE: u64 = 4;
/// A quarter read within this many round trips lets the window grow. It
/// ends at eight to sixteen round trips of the reader's rate, so that a
/// path whose round trip rises has the credit already.
const TRIPS: u32 = 2;

#[derive(Debug, Clone, Copy, Default)]
enum End {
    #[default]
    Over,
    At(Instant),
    /// The peer used up the window, maybe an older limit of it: the period
    /// lasts until the window grows.
    Growth,
}

/// The progress of one window towards its next growth: the bytes read when
/// the period began, and when it ends.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WindowUse {
    from: u64,
    end: End,
}

impl WindowUse {
    /// The peer reported that it ran out of credit.
    pub(super) fn ran_out(&mut self) {
        self.end = End::Growth;
    }

    fn open(&self) -> bool {
        matches!(self.end, End::Growth)
    }

    /// Before the first round trip sample a period covers one instant.
    fn start(&mut self, read: u64, now: Instant, rtt: Duration) {
        self.from = read;
        self.end = now
            .checked_add(rtt.saturating_mul(TRIPS))
            .map_or(End::Growth, End::At);
    }

    /// Precedes a read. A period that is over, as after a pause, tells
    /// nothing about the present pace.
    fn advance(&mut self, read: u64, now: Instant, rtt: Duration) {
        if match self.end {
            End::Over => true,
            End::At(end) => now > end,
            End::Growth => false,
        } {
            self.start(read, now, rtt);
        }
    }

    fn due(&self, read: u64, window: u64) -> bool {
        read - self.from >= window.div_ceil(SHARE)
    }
}

/// The session's use of its window.
#[derive(Debug, Default)]
pub(super) struct SessionUse {
    period: WindowUse,
    /// The bytes read, as far as they count for the session window.
    taken: u64,
}

impl SessionUse {
    /// The peer reported that it ran out of session credit.
    pub(super) fn ran_out(&mut self) {
        self.period.ran_out();
    }

    /// Short streams count only while the peer reports that the session
    /// holds it back: they fit their own windows, and their sum says
    /// nothing about how many are under way at once.
    /// Returns whether `window` is due to grow.
    fn read(&mut self, n: u64, long: bool, window: u64, now: Instant, rtt: Duration) -> bool {
        if self.period.open() || long {
            self.period.advance(self.taken, now, rtt);
            self.taken += n;
        }
        self.period.due(self.taken, window)
    }

    fn grows(&mut self, now: Instant, rtt: Duration) {
        self.period.start(self.taken, now, rtt);
    }
}

impl SessionCore {
    /// The longest of the pipes' minimum round trips, zero while none is
    /// known. A minimum leaves out the queue, which a larger window
    /// lengthens; one left behind by a longer path only delays growth until
    /// the peer runs out of credit.
    pub(super) fn tuning_rtt(&self) -> Duration {
        #[cfg(feature = "test-hooks")]
        if let Some(rtt) = self.config.test_hooks.rtt {
            return rtt;
        }
        if self.mp.is_none() {
            return self.session_rtt_min().unwrap_or_default();
        }
        self.atts
            .iter()
            .filter_map(|a| a.out()?.min_rtt())
            .max()
            .or_else(|| self.session_rtt_min())
            .unwrap_or_default()
    }

    /// Follows a read of `n` bytes from a stream. Windows only grow when it
    /// leaves no data waiting, whatever other streams leave unread.
    pub(super) fn tune_read(&mut self, key: StreamKey, n: u64) {
        let (now, rtt) = (self.now, self.tuning_rtt());
        let Some(r) = self.streams.recv_mut(key) else {
            return;
        };
        let read = r.read_offset;
        r.usage.advance(read - n, now, rtt);
        let behind = read < r.contig;
        let window = r.window;
        let target = window.saturating_mul(2).min(r.max_window);
        let stream = r.can_receive_credit() && r.usage.due(read, window);
        let long = read >= r.initial_window / SHARE;
        let whole = self.streams.recv_flow().window;
        let due = self.streams.session_use().read(n, long, whole, now, rtt);
        // Session credit returns on receipt, so a session seldom runs out
        // of it, even if its window is all that holds back the stream's.
        let session = due || stream && target > whole;
        if behind || !session && !stream {
            return;
        }
        self.refresh_pressure();
        if !self.may_grow() {
            return;
        }
        // The session window goes first: it backs what the stream may take.
        if session {
            self.streams.session_use().grows(now, rtt);
            self.grow_session_window(whole.saturating_mul(2));
        }
        if stream {
            self.settle_receive();
            let granted = target.min(self.funded_window());
            let r = self.streams.recv_mut(key).expect("checked above");
            r.usage.start(read, now, rtt);
            if granted > r.window {
                self.streams.set_stream_window(key, granted);
            }
        }
    }
}
