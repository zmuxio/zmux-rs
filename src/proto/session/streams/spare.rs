//! Buffers of discarded streams, reused by the next ones.

use super::super::stream::SendBuf;

/// Buffers of discarded streams, kept for the next streams so that a
/// stream per request does not allocate them each time.
#[derive(Debug, Default)]
pub(in super::super) struct Spare {
    send: Vec<SendBuf>,
}

impl Spare {
    /// Buffers kept, at most.
    const COUNT: usize = 8;
    /// The largest buffer kept, in bytes.
    const CAPACITY: usize = 4096;

    pub(super) fn put_send(&mut self, mut buf: SendBuf) {
        let cap = buf.capacity();
        if cap > 0 && cap <= Self::CAPACITY && self.send.len() < Self::COUNT {
            buf.clear();
            self.send.push(buf);
        }
    }

    pub(super) fn release_send(&mut self) {
        self.send = Vec::new();
    }

    pub(super) fn send(&mut self) -> SendBuf {
        self.send.pop().unwrap_or_default()
    }

    /// Heap bytes held.
    pub(super) fn heap_bytes(&self) -> usize {
        self.send.iter().map(SendBuf::capacity).sum::<usize>()
            + self.send.capacity() * size_of::<SendBuf>()
    }
}
