//! A codec between a blocking carrier's two halves (TLS, a WebSocket), used by
//! the reading and the writing thread at once.

use std::io::{self, Write};
use std::net::Shutdown;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use super::blocking::PipeIo;

/// What a [`Layer`] encodes with.
pub trait LayerCodec: Send + 'static {
    /// Whether output waits that the codec made itself (an answer to what
    /// was read).
    fn pending(&self) -> bool;

    /// Moves every waiting output to `out`.
    ///
    /// # Errors
    ///
    /// The codec's error.
    fn drain(&mut self, out: &mut Vec<u8>) -> io::Result<()>;

    /// Queues the graceful end of the outbound direction.
    fn end(&mut self);
}

/// The codec and the writing half under it. A blocked call of the carrier
/// below never holds the codec, so that a side that waits to write still
/// reads.
#[derive(Debug)]
pub struct Layer<C> {
    codec: Mutex<C>,
    /// Locked before `codec`.
    lower: Mutex<Lower>,
    /// The graceful end that is due: who has `lower` next writes it.
    ending: Mutex<Option<Ending>>,
}

/// What ends the carrier below after the codec's own end.
struct Ending(Option<Arc<Closer>>);

type Closer = dyn Fn(Shutdown) + Send + Sync;

impl std::fmt::Debug for Ending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ending")
    }
}

struct Lower {
    /// None once it ended or failed.
    writer: Option<Box<dyn Write + Send>>,
    /// Encoded, on its way out.
    out: Vec<u8>,
}

impl std::fmt::Debug for Lower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lower")
            .field("open", &self.writer.is_some())
            .finish_non_exhaustive()
    }
}

fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<C: LayerCodec> Layer<C> {
    /// `codec` above `writer`.
    pub fn new(codec: C, writer: Box<dyn Write + Send>) -> Arc<Self> {
        Arc::new(Self {
            codec: Mutex::new(codec),
            lower: Mutex::new(Lower {
                writer: Some(writer),
                out: Vec::new(),
            }),
            ending: Mutex::new(None),
        })
    }

    /// The codec: never block while holding it.
    pub fn codec(&self) -> MutexGuard<'_, C> {
        lock(&self.codec)
    }

    /// Encodes with `fill` and writes the output to the carrier below.
    ///
    /// # Errors
    ///
    /// The error of `fill` or of the write; `BrokenPipe` after the end.
    pub fn write<T>(&self, fill: impl FnOnce(&mut C) -> io::Result<T>) -> io::Result<T> {
        let written = self.send(&mut lock(&self.lower), fill);
        // What the reader left while this thread had the writer.
        self.answer();
        written
    }

    /// Writes the codec's own pending output and the end that is due, unless
    /// a write is under way, which then does.
    pub fn answer(&self) {
        loop {
            let due = lock(&self.ending).is_some();
            if !due && !self.codec().pending() {
                return;
            }
            let mut lower = match self.lower.try_lock() {
                Ok(lower) => lower,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                Err(TryLockError::WouldBlock) => return,
            };
            if let Some(Ending(closer)) = lock(&self.ending).take() {
                self.end(&mut lower);
                if let Some(closer) = closer {
                    closer(Shutdown::Write);
                }
                continue;
            }
            // A failure is the next write's, or the reader's.
            if self.send(&mut lower, |_| Ok(())).is_err() {
                return;
            }
        }
    }

    fn send<T>(
        &self,
        lower: &mut Lower,
        fill: impl FnOnce(&mut C) -> io::Result<T>,
    ) -> io::Result<T> {
        let Lower { writer, out } = lower;
        let open = writer.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        let value = {
            let mut codec = self.codec();
            let value = fill(&mut codec)?;
            codec.drain(out)?;
            value
        };
        let written = open.write_all(out);
        out.clear();
        if let Err(e) = written {
            // Nothing can follow a part of the output.
            *writer = None;
            return Err(e);
        }
        Ok(value)
    }

    /// Flushes the carrier below.
    ///
    /// # Errors
    ///
    /// Its error.
    pub fn flush(&self) -> io::Result<()> {
        self.write(|_| Ok(()))?;
        let flushed = lock(&self.lower)
            .writer
            .as_mut()
            .map_or(Ok(()), Write::flush);
        self.answer();
        flushed
    }

    /// Writes the graceful end and drops the writing half below.
    fn end(&self, lower: &mut Lower) {
        let sent = self.send(lower, |codec| {
            codec.end();
            Ok(())
        });
        if sent.is_ok()
            && let Some(writer) = &mut lower.writer
        {
            let _ = writer.flush();
        }
        lower.writer = None;
    }

    /// `pipe`, a carrier above this layer, with the closer that ends the
    /// outbound direction gracefully and then the carrier below with
    /// `closer`. Where a write of the other half is under way, both follow
    /// it.
    pub fn close_with(self: &Arc<Self>, pipe: PipeIo, closer: Option<Arc<Closer>>) -> PipeIo {
        let layer = Arc::downgrade(self);
        pipe.with_closer(move |how| {
            if how == Shutdown::Write
                && let Some(layer) = layer.upgrade()
            {
                *lock(&layer.ending) = Some(Ending(closer.clone()));
                layer.answer();
                return;
            }
            if let Some(closer) = &closer {
                closer(how);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::thread;

    use super::*;

    /// Output is the bytes queued; its end is `E`.
    #[derive(Default)]
    struct Queue(Vec<u8>);

    impl LayerCodec for Queue {
        fn pending(&self) -> bool {
            !self.0.is_empty()
        }

        fn drain(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
            out.append(&mut self.0);
            Ok(())
        }

        fn end(&mut self) {
            self.0.push(b'E');
        }
    }

    /// Says what a write got and returns once it is let go.
    struct Gate(Sender<Vec<u8>>, Receiver<()>);

    impl Write for Gate {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.send(data.to_vec()).unwrap();
            self.1.recv().map_err(io::Error::other)?;
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// An end that falls into the reader's answer follows it, and only then
    /// is the carrier below shut down.
    #[test]
    fn an_end_during_an_answer_follows_it() {
        let (wrote, writes) = channel();
        let (go, gate) = channel();
        let layer = Layer::new(Queue(b"A".to_vec()), Box::new(Gate(wrote.clone(), gate)));
        let closer = move |how| {
            assert_eq!(how, Shutdown::Write);
            wrote.send(b"shut".to_vec()).unwrap();
        };
        let pipe = PipeIo::from_halves(io::empty(), io::sink());
        let mut pipe = layer.close_with(pipe, Some(Arc::new(closer)));
        let reader = {
            let layer = layer.clone();
            thread::spawn(move || layer.answer())
        };
        assert_eq!(writes.recv().unwrap(), b"A");
        pipe.shutdown_write();
        go.send(()).unwrap();
        go.send(()).unwrap();
        reader.join().unwrap();
        assert_eq!(writes.recv().unwrap(), b"E");
        assert_eq!(writes.recv().unwrap(), b"shut");
    }
}
