use super::{Fail, FrameType};
use crate::proto::codec::{Cursor, Writer};
use crate::proto::error::{EncodeError, Error};
use crate::proto::varint::len as vlen;

/// Maximum encoded size of a `PIPE_QUALITY` frame, including Type.
pub const MAX_PIPE_QUALITY_SIZE: usize = 8192;

/// One outbound pipe's delivery observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipeQualityEntry {
    /// The reporting endpoint's outbound pipe ID.
    pub pipe_id: u64,
    /// Duration of the observation in microseconds.
    pub interval: u64,
    /// Microseconds from the end of the observation to record commitment.
    pub report_delay: u64,
    /// Increase in the pipe's cumulative acknowledged byte position.
    pub delivered: u64,
    /// Load evidence as encoded on the wire.
    pub load: u64,
    /// Physical carrier counters (sent, lost), when present.
    pub loss: Option<(u64, u64)>,
}

impl PipeQualityEntry {
    fn read(c: &mut Cursor<'_>) -> Result<Self, Fail> {
        let mut entry = Self {
            pipe_id: c.varint()?,
            interval: c.varint()?,
            report_delay: c.varint()?,
            delivered: c.varint()?,
            load: c.varint()?,
            loss: None,
        };
        let flags = c.varint()?;
        if !(1..=1_000_000).contains(&entry.interval) || flags > 1 {
            return Err(invalid("invalid PIPE_QUALITY interval or flags"));
        }
        if flags == 1 {
            entry.loss = Some((c.varint()?, c.varint()?));
        }
        Ok(entry)
    }

    fn fields(self) -> impl Iterator<Item = u64> {
        [
            self.pipe_id,
            self.interval,
            self.report_delay,
            self.delivered,
            self.load,
            u64::from(self.loss.is_some()),
        ]
        .into_iter()
        .chain(self.loss.into_iter().flat_map(|(sent, lost)| [sent, lost]))
    }

    pub(crate) fn encoded_len(self) -> usize {
        self.fields().map(vlen).sum()
    }
}

fn invalid(reason: &'static str) -> Fail {
    Error::frame_encoding(FrameType::PIPE_QUALITY.0, reason).into()
}

#[derive(Debug, Clone, Copy)]
enum Entries<'a> {
    Wire { count: usize, bytes: &'a [u8] },
    List(&'a [PipeQualityEntry]),
}

/// A `PIPE_QUALITY` batch. Decoding borrows the validated entry list.
#[derive(Debug, Clone, Copy)]
pub struct PipeQuality<'a> {
    sequence: u64,
    entries: Entries<'a>,
}

impl PartialEq for PipeQuality<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.sequence == other.sequence && self.entries().eq(other.entries())
    }
}

impl Eq for PipeQuality<'_> {}

impl<'a> PipeQuality<'a> {
    /// A new batch with a positive sequence and entries in increasing pipe ID order.
    #[must_use]
    pub const fn new(sequence: u64, entries: &'a [PipeQualityEntry]) -> Self {
        Self {
            sequence,
            entries: Entries::List(entries),
        }
    }

    /// Sequence in the reporting endpoint's session sending direction.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The observations in the batch.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = PipeQualityEntry> + use<'a> {
        let entries = self.entries;
        let mut cursor = match entries {
            Entries::Wire { bytes, .. } => Cursor::new(bytes),
            Entries::List(_) => Cursor::new(&[]),
        };
        (0..self.count()).map(move |index| match entries {
            Entries::List(list) => list[index],
            Entries::Wire { .. } => PipeQualityEntry::read(&mut cursor)
                .unwrap_or_else(|_| unreachable!("validated entries")),
        })
    }

    fn count(&self) -> usize {
        match self.entries {
            Entries::Wire { count, .. } => count,
            Entries::List(list) => list.len(),
        }
    }

    /// Encoded length including the frame type.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        vlen(FrameType::PIPE_QUALITY.0)
            + vlen(self.sequence)
            + vlen(self.count() as u64)
            + match self.entries {
                Entries::Wire { bytes, .. } => bytes.len(),
                Entries::List(list) => list.iter().map(|entry| entry.encoded_len()).sum(),
            }
    }

    pub(super) fn write(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.sequence == 0 || self.count() == 0 || self.encoded_len() > MAX_PIPE_QUALITY_SIZE {
            return Err(EncodeError::ValueOutOfRange);
        }
        w.varint(FrameType::PIPE_QUALITY.0)?;
        w.varint(self.sequence)?;
        w.varint(self.count() as u64)?;
        match self.entries {
            Entries::Wire { bytes, .. } => w.bytes(bytes),
            Entries::List(list) => {
                let mut previous = None;
                for entry in list {
                    if !(1..=1_000_000).contains(&entry.interval)
                        || previous.is_some_and(|id| id >= entry.pipe_id)
                    {
                        return Err(EncodeError::ValueOutOfRange);
                    }
                    previous = Some(entry.pipe_id);
                    for value in entry.fields() {
                        w.varint(value)?;
                    }
                }
                Ok(())
            }
        }
    }

    pub(super) fn read(c: &mut Cursor<'a>) -> Result<Self, Fail> {
        let sequence = c.varint()?;
        let count = c.varint()?;
        if sequence == 0 || count == 0 {
            return Err(invalid("zero PIPE_QUALITY sequence or entry count"));
        }
        let mut body = *c;
        let mut previous = None;
        let mut parsed = 0;
        for _ in 0..count {
            let entry = PipeQualityEntry::read(c)?;
            if previous.is_some_and(|id| id >= entry.pipe_id) || c.pos() > MAX_PIPE_QUALITY_SIZE {
                return Err(invalid("PIPE_QUALITY entry order or size"));
            }
            previous = Some(entry.pipe_id);
            parsed += 1;
        }
        let bytes = body.bytes((c.pos() - body.pos()) as u64)?;
        Ok(Self {
            sequence,
            entries: Entries::Wire {
                count: parsed,
                bytes,
            },
        })
    }
}
