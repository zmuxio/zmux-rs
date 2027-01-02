//! A connection's receive window while it carries pipes.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use quinn::VarInt;
use zmux::__private::atomic::AtomicU64;
use zmux::adapter::{ConnectionMemory, MemoryCharge};

use crate::LaneWindows;

/// What pays for a connection's receive window.
#[derive(Debug)]
pub enum WindowCharge {
    /// The listener the connection was accepted for.
    Listener(MemoryCharge),
    /// The sessions whose pipes the connection carries.
    Sessions,
}

#[derive(Debug)]
enum Payer {
    Listener(MemoryCharge),
    Sessions(ConnectionMemory),
}

/// The receive window of a connection that carries pipes, charged to a
/// memory budget. It starts at [`LaneWindows::receive_window`]. While the
/// pipes' reads use up half of it in less than two round trips, the window
/// and not the path may limit the peer: it then doubles, up to
/// [`LaneWindows::max_receive_window`], once the budget took the increase.
/// A budget without room to spare leaves it as it is.
#[derive(Debug)]
pub struct ReceiveWindow {
    conn: quinn::Connection,
    max: u64,
    memory: Option<ConnectionMemory>,
    read: AtomicU64,
    /// The bytes read at which the window is looked at again.
    due: AtomicU64,
    state: Mutex<Size>,
}

#[derive(Debug)]
struct Size {
    window: u64,
    since: Instant,
    payer: Payer,
}

impl ReceiveWindow {
    /// The window of `conn`, `window` bytes and already charged to
    /// `charge`'s listener, or to be charged to the sessions of its pipes.
    /// It grows as `windows` allow.
    #[must_use]
    pub fn new(
        conn: &quinn::Connection,
        windows: &LaneWindows,
        window: u64,
        charge: WindowCharge,
    ) -> Arc<Self> {
        Self::with_max(conn, window, windows.max_receive_window(), charge)
    }

    /// A window that stays at `window` bytes, of a connection whose flow
    /// control is not this carrier's alone.
    #[must_use]
    pub fn fixed(conn: &quinn::Connection, window: u64, charge: WindowCharge) -> Arc<Self> {
        Self::with_max(conn, window, window, charge)
    }

    fn with_max(
        conn: &quinn::Connection,
        window: u64,
        max: u64,
        charge: WindowCharge,
    ) -> Arc<Self> {
        let (payer, memory) = match charge {
            WindowCharge::Listener(charge) => (Payer::Listener(charge), None),
            WindowCharge::Sessions => {
                let memory = ConnectionMemory::new(window);
                (Payer::Sessions(memory.clone()), Some(memory))
            }
        };
        Arc::new(Self {
            conn: conn.clone(),
            max,
            memory,
            read: AtomicU64::new(0),
            due: AtomicU64::new(if window < max { window / 2 } else { u64::MAX }),
            state: Mutex::new(Size {
                window,
                since: Instant::now(),
                payer,
            }),
        })
    }

    /// Declares the window on a pipe of the connection, which charges the
    /// pipe's session when no listener pays
    /// ([`PipeIo::with_connection_memory`](zmux::PipeIo::with_connection_memory)).
    #[must_use]
    pub fn charge(&self, io: zmux::PipeIo) -> zmux::PipeIo {
        match &self.memory {
            Some(memory) => io.with_connection_memory(memory.clone()),
            None => io,
        }
    }

    /// The window now.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .window
    }

    /// A pipe or lane read `bytes`.
    pub fn consumed(&self, bytes: usize) {
        let read = self.read.fetch_add(bytes as u64, Ordering::Relaxed) + bytes as u64;
        if read < self.due.load(Ordering::Relaxed) {
            return;
        }
        // Another read is looking at it.
        let Ok(mut size) = self.state.try_lock() else {
            return;
        };
        if read < self.due.load(Ordering::Relaxed) {
            return;
        }
        let now = Instant::now();
        if limits_the_peer(now.saturating_duration_since(size.since), self.conn.rtt()) {
            let next = size.window.saturating_mul(2).min(self.max);
            let charged = match &mut size.payer {
                Payer::Listener(charge) => charge.grow(next),
                Payer::Sessions(memory) => memory.grow(next),
            };
            if charged {
                size.window = next;
                self.conn
                    .set_receive_window(VarInt::from_u64(next).unwrap_or(VarInt::MAX));
            }
        }
        size.since = now;
        let due = if size.window < self.max {
            read.saturating_add(size.window / 2)
        } else {
            u64::MAX
        };
        self.due.store(due, Ordering::Relaxed);
    }
}

/// Whether half a window read within `elapsed` means that the peer could
/// send more than the window allows: a window sustains one window per round
/// trip at most, so half of it in less than two is above half that rate.
fn limits_the_peer(elapsed: Duration, rtt: Duration) -> bool {
    elapsed < rtt.saturating_mul(2)
}
