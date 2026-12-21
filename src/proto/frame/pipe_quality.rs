use super::{Fail, FrameType};
use crate::proto::codec::{Cursor, Writer};
use crate::proto::error::{EncodeError, Error};
use crate::proto::varint::len as vlen;

/// Maximum encoded size of a `PIPE_QUALITY` frame, including Type.
pub const MAX_PIPE_QUALITY_SIZE: usize = 8192;

/// A delivery observation of one outbound pipe.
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
}

/// What the counters of a physical carrier gained between two samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipeQualityLoss {
    /// An outbound pipe of the reporting endpoint on the carrier.
    pub pipe_id: u64,
    /// Microseconds between the two samples.
    pub interval: u64,
    /// Microseconds from the later sample to record commitment.
    pub delay: u64,
    /// Physical units sent.
    pub sent: u64,
    /// Physical units lost.
    pub lost: u64,
}

/// An entry of either table: five integers, the first two a pipe ID that
/// increases from entry to entry and a positive interval.
trait Row: Copy {
    fn from_fields(fields: [u64; 5]) -> Self;
    fn fields(self) -> [u64; 5];
}

impl Row for PipeQualityEntry {
    fn from_fields([pipe_id, interval, report_delay, delivered, load]: [u64; 5]) -> Self {
        Self {
            pipe_id,
            interval,
            report_delay,
            delivered,
            load,
        }
    }

    fn fields(self) -> [u64; 5] {
        [
            self.pipe_id,
            self.interval,
            self.report_delay,
            self.delivered,
            self.load,
        ]
    }
}

impl Row for PipeQualityLoss {
    fn from_fields([pipe_id, interval, delay, sent, lost]: [u64; 5]) -> Self {
        Self {
            pipe_id,
            interval,
            delay,
            sent,
            lost,
        }
    }

    fn fields(self) -> [u64; 5] {
        [
            self.pipe_id,
            self.interval,
            self.delay,
            self.sent,
            self.lost,
        ]
    }
}

impl PipeQualityEntry {
    pub(crate) fn encoded_len(&self) -> usize {
        row_len(*self)
    }
}

impl PipeQualityLoss {
    pub(crate) fn encoded_len(&self) -> usize {
        row_len(*self)
    }
}

fn row_len(row: impl Row) -> usize {
    row.fields().into_iter().map(vlen).sum()
}

fn read_fields(c: &mut Cursor<'_>) -> Result<[u64; 5], Fail> {
    let mut fields = [0; 5];
    for field in &mut fields {
        *field = c.varint()?;
    }
    Ok(fields)
}

fn invalid(reason: &'static str) -> Fail {
    Error::frame_encoding(FrameType::PIPE_QUALITY.0, reason).into()
}

/// The entries of one table; those of a decoded frame were validated.
#[derive(Debug, Clone, Copy)]
enum Table<'a, T> {
    Wire { count: usize, bytes: &'a [u8] },
    List(&'a [T]),
}

impl<'a, T: Row> Table<'a, T> {
    fn count(&self) -> usize {
        match self {
            Self::Wire { count, .. } => *count,
            Self::List(list) => list.len(),
        }
    }

    fn rows(self) -> impl ExactSizeIterator<Item = T> + use<'a, T> {
        let mut cursor = match self {
            Self::Wire { bytes, .. } => Cursor::new(bytes),
            Self::List(_) => Cursor::new(&[]),
        };
        (0..self.count()).map(move |index| match self {
            Self::List(list) => list[index],
            Self::Wire { .. } => T::from_fields(
                read_fields(&mut cursor).unwrap_or_else(|_| unreachable!("validated entries")),
            ),
        })
    }

    fn encoded_len(&self) -> usize {
        vlen(self.count() as u64)
            + match self {
                Self::Wire { bytes, .. } => bytes.len(),
                Self::List(list) => list.iter().map(|row| row_len(*row)).sum(),
            }
    }

    fn write(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.varint(self.count() as u64)?;
        let list = match self {
            Self::Wire { bytes, .. } => return w.bytes(bytes),
            Self::List(list) => list,
        };
        let mut previous = None;
        for row in *list {
            let fields = row.fields();
            if fields[1] == 0 || previous.is_some_and(|id| id >= fields[0]) {
                return Err(EncodeError::ValueOutOfRange);
            }
            previous = Some(fields[0]);
            for value in fields {
                w.varint(value)?;
            }
        }
        Ok(())
    }

    fn read(c: &mut Cursor<'a>) -> Result<Self, Fail> {
        let declared = c.varint()?;
        let mut body = *c;
        let mut previous = None;
        let mut count = 0;
        for _ in 0..declared {
            let [pipe_id, interval, ..] = read_fields(c)?;
            if interval == 0 || previous.is_some_and(|id| id >= pipe_id) {
                return Err(invalid("PIPE_QUALITY entry order or zero interval"));
            }
            if c.pos() > MAX_PIPE_QUALITY_SIZE {
                return Err(invalid("PIPE_QUALITY above its size bound"));
            }
            previous = Some(pipe_id);
            count += 1;
        }
        let bytes = body.bytes((c.pos() - body.pos()) as u64)?;
        Ok(Self::Wire { count, bytes })
    }
}

/// A `PIPE_QUALITY` batch: a table of deliveries and one of losses, of which
/// one can be empty. Decoding borrows the validated entries.
#[derive(Debug, Clone, Copy)]
pub struct PipeQuality<'a> {
    sequence: u64,
    entries: Table<'a, PipeQualityEntry>,
    losses: Table<'a, PipeQualityLoss>,
}

impl PartialEq for PipeQuality<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.sequence == other.sequence
            && self.entries().eq(other.entries())
            && self.losses().eq(other.losses())
    }
}

impl Eq for PipeQuality<'_> {}

impl<'a> PipeQuality<'a> {
    /// A new batch with a positive sequence, each table in increasing pipe ID
    /// order.
    #[must_use]
    pub const fn new(
        sequence: u64,
        entries: &'a [PipeQualityEntry],
        losses: &'a [PipeQualityLoss],
    ) -> Self {
        Self {
            sequence,
            entries: Table::List(entries),
            losses: Table::List(losses),
        }
    }

    /// Sequence in the reporting endpoint's session sending direction.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The delivery observations in the batch.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = PipeQualityEntry> + use<'a> {
        self.entries.rows()
    }

    /// The losses in the batch, one for each physical carrier.
    pub fn losses(&self) -> impl ExactSizeIterator<Item = PipeQualityLoss> + use<'a> {
        self.losses.rows()
    }

    fn is_empty(&self) -> bool {
        self.entries.count() == 0 && self.losses.count() == 0
    }

    /// Encoded length including the frame type.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        vlen(FrameType::PIPE_QUALITY.0)
            + vlen(self.sequence)
            + self.entries.encoded_len()
            + self.losses.encoded_len()
    }

    pub(super) fn write(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.sequence == 0 || self.is_empty() || self.encoded_len() > MAX_PIPE_QUALITY_SIZE {
            return Err(EncodeError::ValueOutOfRange);
        }
        w.varint(FrameType::PIPE_QUALITY.0)?;
        w.varint(self.sequence)?;
        self.entries.write(w)?;
        self.losses.write(w)
    }

    pub(super) fn read(c: &mut Cursor<'a>) -> Result<Self, Fail> {
        let report = Self {
            sequence: c.varint()?,
            entries: Table::read(c)?,
            losses: Table::read(c)?,
        };
        if report.sequence == 0 || report.is_empty() {
            return Err(invalid("zero PIPE_QUALITY sequence or no entry"));
        }
        if c.pos() > MAX_PIPE_QUALITY_SIZE {
            return Err(invalid("PIPE_QUALITY above its size bound"));
        }
        Ok(report)
    }
}
