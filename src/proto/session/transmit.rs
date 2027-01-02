//! The batch that `poll_transmit` fills: records whose frame headers and
//! small payloads are copied into one reusable buffer, interleaved with
//! larger payloads that are referenced without copying.

use std::collections::VecDeque;
use std::io::IoSlice;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use crate::util::CapacityPool;

use super::Chunk;
#[cfg(all(feature = "tokio", not(loom)))]
use super::ChunkBuffer;

use crate::proto::codec::Writer;
use crate::proto::error::EncodeError;
use crate::proto::frame::Frame;
use crate::proto::record::Framing;
use crate::proto::varint;

/// Payloads shorter than this are copied into the batch; longer ones are
/// referenced.
pub(crate) const COPY_THRESHOLD: usize = 4096;

/// The default batch limit.
pub(crate) const DEFAULT_BATCH: usize = 256 * 1024;

#[derive(Debug, Clone)]
enum Part {
    /// Bytes of `buf`.
    Copied { start: usize, end: usize },
    /// A referenced payload.
    Shared(Chunk),
}

impl Part {
    fn len(&self) -> usize {
        match self {
            Self::Copied { start, end } => end - start,
            Self::Shared(bytes) => bytes.len(),
        }
    }

    fn slice(&self, start: usize, len: usize) -> Self {
        match self {
            Self::Copied { start: at, .. } => Self::Copied {
                start: at + start,
                end: at + start + len,
            },
            Self::Shared(bytes) => Self::Shared(bytes.slice(start..start + len)),
        }
    }
}

pub(super) struct RecordBody(VecDeque<Part>);

impl RecordBody {
    pub(super) fn transfer(&mut self, mut len: usize, mut out: Option<&mut TransmitBuf>) {
        while len > 0 {
            let mut part = self.0.pop_front().expect("selected frame bytes");
            let n = part.len().min(len);
            if n < part.len() {
                self.0.push_front(part.slice(n, part.len() - n));
                part = part.slice(0, n);
            }
            if let Some(dst) = out.as_deref_mut() {
                dst.len += n;
                dst.push_part(part);
            }
            len -= n;
        }
    }
}

/// A piece of a batch for a carrier that takes owned buffers
/// ([`TransmitBuf::take_pieces`]).
#[derive(Debug)]
pub enum Piece<'a> {
    /// Bytes built into the batch (record headers, frame headers, small
    /// payloads).
    Copied(&'a [u8]),
    /// A payload the batch references, shared without copying.
    Shared(Chunk),
}

/// Where a walk of a batch by [`TransmitBuf::take_pieces`] ended, so that
/// the next one resumes there instead of walking the batch from its start:
/// a batch written in many calls is walked once. A cursor belongs to one
/// [`TransmitBuf`]; it holds for the batch as it was, and once the batch
/// changed (a new `poll_transmit`, a [`TransmitBuf::clear`]) the walk
/// starts over.
#[derive(Debug, Clone, Copy, Default)]
pub struct PieceCursor {
    /// The batch's version.
    version: u64,
    /// A part, and the batch offset of its first byte.
    part: usize,
    at: usize,
}

/// The first allocation of the copied bytes of a batch.
const FIRST_COPY: usize = 1024;

/// Frame properties accumulated for each record after layout.
#[derive(Debug, Clone, Copy, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "A mixed record can have any combination of frame properties"
)]
pub(super) struct RecordFlags {
    /// Encoded data frames, including copies. Control bypasses pacing.
    pub(super) paced: u32,
    pub(super) data: bool,
    pub(super) control: bool,
    pub(super) eliciting: bool,
    pub(super) reliable: bool,
}

impl RecordFlags {
    pub(super) fn include(&mut self, other: Self) {
        self.paced += other.paced;
        self.data |= other.data;
        self.control |= other.control;
        self.eliciting |= other.eliciting;
        self.reliable |= other.reliable;
    }
}

/// Carrier progress at one immutable record boundary, using byte-stream offsets.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RecordWrite {
    pub(crate) end: u64,
    pub(super) own: u32,
    pub(super) flags: RecordFlags,
    pub(super) body: u32,
    extra_start: u32,
    extra_len: u32,
    pub(super) split_framing: u64,
    pub(super) split_write: bool,
    stream_header_extra: (u32, u32),
}

impl RecordWrite {
    pub(super) fn extra(self, messages: bool) -> u64 {
        u64::from(self.extra_len)
            + self.extra_header(messages)
            + u64::from(self.stream_header_extra.1)
    }

    fn extra_header(self, messages: bool) -> u64 {
        if messages {
            return 0;
        }
        if self.extra_len == 0 {
            return self.split_framing;
        }
        let base = self.body - self.extra_len;
        let base_size = if base == 0 {
            0
        } else {
            varint::len(u64::from(base))
        };
        (varint::len(u64::from(self.body)) - base_size) as u64 + self.split_framing
    }

    pub(super) fn progress(self, messages: bool, before: u64, after: u64) -> (u64, u64) {
        let head = varint::len(u64::from(self.body)) as u64;
        let extra_head = self.extra_header(messages);
        let pad_at = head + u64::from(self.extra_start);
        let count = |prefix: u64| {
            let growth = prefix.min(extra_head);
            let (start, len) = self.stream_header_extra;
            let stream = prefix
                .saturating_sub(head + u64::from(start))
                .min(u64::from(len));
            prefix.saturating_sub(pad_at).min(u64::from(self.extra_len)) + growth + stream
        };
        let extra = count(after) - count(before);
        let synthetic = if messages {
            after.min(head) - before.min(head)
        } else {
            0
        };
        (after - before - synthetic - extra, extra)
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CoverWrite {
    pub(super) start: u64,
    pub(super) len: usize,
    pub(super) request_id: u64,
    pub(super) owner: u32,
}

/// Cover may grow the header of a record that also has a record-plan payment.
/// Its receipt follows its own byte positions, independently of that payment.
#[derive(Debug)]
pub(super) struct CoverPayment {
    pub(super) write: CoverWrite,
    pub(super) payment: super::shape_accounts::Payment,
    pub(super) record_start: u64,
    pub(super) header_extra: u64,
    pub(super) envelope: u64,
}

impl CoverPayment {
    pub(super) fn proved(&self, prefix: u64) -> u64 {
        let header = prefix
            .saturating_sub(self.record_start)
            .min(self.header_extra);
        let padding = prefix
            .saturating_sub(self.write.start)
            .min(self.write.len as u64);
        let envelope = if padding == self.write.len as u64 {
            self.envelope
        } else {
            0
        };
        header + padding + envelope
    }
}

#[derive(Debug)]
pub(super) struct ShapeWrite {
    pub(super) generation: Option<u64>,
    pub(super) covers: Vec<CoverPayment>,
    pub(super) provisional: Option<u32>,
    pub(super) payment: super::shape_accounts::Payment,
    pub(super) observation: Option<super::shape::ObservationDispatch>,
    pub(super) overhead: u64,
}

impl ShapeWrite {
    pub(super) fn commit(&mut self, accounts: &mut super::shape_accounts::Accounts, second: u64) {
        accounts.commit(&mut self.payment, second);
        for cover in &mut self.covers {
            accounts.commit(&mut cover.payment, second);
        }
    }
}

/// Ordinary output only needs its original dispatch time and framing attribution.
#[derive(Clone, Copy, Debug)]
pub(super) struct PlainWrite {
    pub(super) observe_join: bool,
    pub(super) second: u64,
    pub(super) overhead: u16,
    pub(super) provisional: Option<u32>,
}

/// Storage retained by a writer that has used shaping, until its idle release.
#[derive(Debug, Default)]
struct BatchShaping {
    write: Option<ShapeWrite>,
    write_boundaries: Vec<usize>,
    releases: Vec<(usize, Instant)>,
}

/// The storage of a small batch (a quiet pipe's record or two): its copied
/// bytes, parts and record ends.
type SmallStorage = (Vec<u8>, Vec<Part>, Vec<RecordWrite>);

/// Small batch storages a thread keeps for the next small batches: a quiet
/// pipe frees its storage once its batch is written (no pipe holds one while
/// idle), and the next small batch of any pipe takes one back instead of
/// allocating.
const SMALL_SPARE: usize = 8;

/// Small batch storages kept for every thread, beyond a thread's own: a
/// thread that only frees them (a pipe's writes end on it) passes them to
/// a thread that only takes them (the pipe's next batch starts there), so
/// that an exchange between tasks on different threads allocates nothing.
const SMALL_SHARED: usize = 64;

static SHARED_SMALL: Mutex<Vec<SmallStorage>> = Mutex::new(Vec::new());

/// The most parts a small batch's storage has room for.
const SMALL_PARTS: usize = 16;

thread_local! {
    static SMALL: std::cell::RefCell<Vec<SmallStorage>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(all(feature = "tokio", not(loom)))]
#[derive(Debug)]
struct RecordHandoff {
    record: usize,
    offset: usize,
    span: super::splice_handoff::HandoffSpan,
    medium: super::splice_handoff::Medium,
}

#[cfg(all(feature = "tokio", not(loom)))]
pub(super) struct SelectedHandoffs {
    index: usize,
    entries: VecDeque<RecordHandoff>,
}

#[cfg(all(feature = "tokio", not(loom)))]
impl SelectedHandoffs {
    pub(super) fn transfer(&mut self, dst: &mut TransmitBuf, end_index: usize, end_offset: usize) {
        while self.index < end_index {
            let entry = self.entries.front_mut().expect("selected handoff");
            if entry.offset >= end_offset {
                break;
            }
            let bytes = end_offset - entry.offset;
            let record = dst.records.len();
            if bytes < entry.span.len() {
                dst.handoffs.push_back(RecordHandoff {
                    record,
                    offset: 0,
                    span: entry.span.slice(0, bytes),
                    medium: entry.medium,
                });
                entry.span = entry.span.slice(bytes, entry.span.len() - bytes);
                entry.offset += bytes;
                break;
            }
            let mut entry = self.entries.pop_front().expect("selected handoff");
            entry.record = record;
            dst.handoffs.push_back(entry);
            self.index += 1;
        }
    }
}

/// One `poll_transmit` batch. Write it completely with
/// [`TransmitBuf::io_slices`] (or [`TransmitBuf::copy_to_vec`]) before the
/// next `poll_transmit` on the same pipe; `poll_transmit` clears it.
#[derive(Debug)]
pub struct TransmitBuf {
    buf: Vec<u8>,
    parts: Vec<Part>,
    len: usize,
    max_len: usize,
    /// The largest message of a message-framed pipe.
    max_message: usize,
    /// The open record: index of its first part, where its Size slot
    /// starts in `buf`, the slot width and the batch length at its start.
    record: Option<(usize, usize, usize, usize)>,
    /// The framing of the pipe the batch is for.
    framing: Framing,
    /// Message lengths, for a message-framed pipe.
    messages: Vec<usize>,
    shaping: Option<Box<BatchShaping>>,
    pub(super) plain_write: Option<PlainWrite>,
    /// The batch's length in byte-stream form at the end of each record
    /// (positions count messages in that form).
    #[cfg(all(feature = "tokio", not(loom)))]
    handoffs: VecDeque<RecordHandoff>,
    records: Vec<RecordWrite>,
    /// Previously reported byte-stream prefix.
    pub(super) reported: u64,
    pub(super) finalized: bool,
    stream_len: u64,
    /// Changes with every change of the parts, for [`PieceCursor`]
    /// (starts at 1: a default cursor is never current).
    version: u64,
}

// Larger batches return only their empty descriptor array here. Small
// batches continue to reuse their complete storage together.
static PART_STORAGE: Mutex<CapacityPool<Vec<Part>>> = Mutex::new(CapacityPool::new(DEFAULT_BATCH));

pub(super) fn storage_pressure(active: bool) {
    CapacityPool::pressure(&PART_STORAGE, active);
}

fn give_parts(mut parts: Vec<Part>) {
    parts.clear();
    let bytes = parts.capacity() * size_of::<Part>();
    PART_STORAGE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .give(bytes, parts);
}

impl Drop for TransmitBuf {
    fn drop(&mut self) {
        give_parts(std::mem::take(&mut self.parts));
    }
}

impl Default for TransmitBuf {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_BATCH)
    }
}

impl TransmitBuf {
    /// A batch of at most `max_len` bytes. Buffers grow on demand and are
    /// reused; [`TransmitBuf::shrink`] returns them.
    #[must_use]
    pub fn with_capacity(max_len: usize) -> Self {
        Self {
            buf: Vec::new(),
            parts: Vec::new(),
            len: 0,
            max_len,
            max_message: usize::MAX,
            record: None,
            framing: Framing::ByteStream,
            messages: Vec::new(),
            shaping: None,
            plain_write: None,
            records: Vec::new(),
            #[cfg(all(feature = "tokio", not(loom)))]
            handoffs: VecDeque::new(),
            reported: 0,
            finalized: false,
            stream_len: 0,
            version: 1,
        }
    }

    /// Total bytes in the batch.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the batch is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The batch limit.
    #[must_use]
    pub fn max_len(&self) -> usize {
        self.max_len
    }

    /// Sets the batch limit for the next `poll_transmit`, for example to
    /// the room a carrier reports.
    pub fn set_max_len(&mut self, max_len: usize) {
        self.max_len = max_len;
    }

    /// Sets the largest message of the next batches for a message-framed
    /// pipe, where one write call carries one
    /// message: the write-call bound
    /// ([`SessionCore::write_call_limit`](super::SessionCore::write_call_limit)),
    /// within which the records are then built. A
    /// frame that cannot be split may still exceed it. No limit by default;
    /// the record size limit always applies.
    pub fn set_max_message(&mut self, max_message: usize) {
        self.max_message = max_message;
    }

    /// The largest message of a message-framed pipe.
    pub(crate) fn max_message(&self) -> usize {
        self.max_message
    }

    /// Bytes still allowed in this batch.
    pub(crate) fn room(&self) -> usize {
        self.max_len.saturating_sub(self.len)
    }

    /// Empties the batch, releasing referenced payloads.
    pub fn clear(&mut self) {
        self.clear_io();
        self.records.clear();
        #[cfg(all(feature = "tokio", not(loom)))]
        self.handoffs.clear();
        self.plain_write = None;
        if let Some(shaping) = &mut self.shaping {
            shaping.write = None;
        }
        self.stream_len = 0;
        self.reported = 0;
        self.finalized = false;
    }

    pub(crate) fn clear_io(&mut self) {
        self.version += 1;
        self.buf.clear();
        self.parts.clear();
        self.messages.clear();
        if let Some(shaping) = &mut self.shaping {
            shaping.write_boundaries.clear();
            shaping.releases.clear();
        }
        self.len = 0;
        self.record = None;
    }

    /// The batch's length in byte-stream form (a message counts as its
    /// record with a shortest Size field).
    #[must_use]
    pub fn stream_len(&self) -> u64 {
        self.stream_len
    }

    /// The batch for another session's accounts: its bytes and records, not
    /// the settlement of their shaping.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(super) fn copy(&self) -> Self {
        Self {
            buf: self.buf.clone(),
            parts: self.parts.clone(),
            messages: self.messages.clone(),
            records: self.records.clone(),
            shaping: self.shaping.as_deref().map(|s| {
                Box::new(BatchShaping {
                    write: None,
                    write_boundaries: s.write_boundaries.clone(),
                    releases: s.releases.clone(),
                })
            }),
            plain_write: None,
            #[cfg(all(feature = "tokio", not(loom)))]
            handoffs: VecDeque::new(),
            ..*self
        }
    }

    /// The batch as the carrier takes it, one write each: its messages, or
    /// its bytes split at the write boundaries.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn units(&self) -> Vec<Vec<u8>> {
        let mut bytes = Vec::new();
        self.copy_to_vec(&mut bytes);
        let mut rest = bytes.as_slice();
        let mut units = Vec::new();
        if self.message_lens().is_empty() {
            let mut start = 0;
            for &end in self.write_boundaries() {
                let (unit, tail) = rest.split_at(end - start);
                units.push(unit.to_vec());
                (rest, start) = (tail, end);
            }
            if !rest.is_empty() {
                units.push(rest.to_vec());
            }
        } else {
            for &len in self.message_lens() {
                let (unit, tail) = rest.split_at(len);
                units.push(unit.to_vec());
                rest = tail;
            }
        }
        units
    }

    /// Carrier-bound volume of the closed records.
    pub(super) fn wire_volume(&self, overhead: usize) -> u64 {
        if self.is_records() {
            self.messages.iter().map(|&n| (n + overhead) as u64).sum()
        } else {
            self.stream_len
                + overhead as u64
                    * (u64::from(self.records.first().is_some_and(|r| !r.split_write))
                        + self.records.iter().filter(|r| r.split_write).count() as u64)
        }
    }

    fn shaping_mut(&mut self) -> &mut BatchShaping {
        self.shaping.get_or_insert_with(Box::default)
    }

    pub(super) fn shape_write(&self) -> Option<&ShapeWrite> {
        self.shaping.as_deref()?.write.as_ref()
    }

    pub(super) fn shape_write_mut(&mut self) -> Option<&mut ShapeWrite> {
        self.shaping.as_deref_mut()?.write.as_mut()
    }

    pub(super) fn take_shape_write(&mut self) -> Option<ShapeWrite> {
        self.shaping.as_deref_mut()?.write.take()
    }

    pub(super) fn set_shape_write(&mut self, write: ShapeWrite) {
        self.shaping_mut().write = Some(write);
    }

    /// Newly accepted baseline and extra bytes at this batch's original
    /// framing and dispatch overhead. Message Size fields are synthetic.
    pub(super) fn wire_progress(&self, accepted: u64) -> (u64, u64) {
        let framed = self.is_records();
        if self.plain_write.is_some_and(|w| !framed && w.overhead == 0) {
            return (accepted - self.reported, 0);
        }
        let (overhead, extra_overhead) = self.plain_write.map_or_else(
            || {
                self.shape_write().map_or((0, 0), |w| {
                    (w.overhead, w.covers.last().map_or(0, |c| c.envelope))
                })
            },
            |w| (u64::from(w.overhead), 0),
        );
        let first = self.records.partition_point(|r| r.end <= self.reported);
        let mut start = first.checked_sub(1).map_or(0, |i| self.records[i].end);
        let (mut baseline, mut extra) = (0, 0);
        for record in &self.records[first..] {
            let before = self.reported.saturating_sub(start);
            let after = accepted.min(record.end) - start;
            let step = record.progress(framed, before, after);
            baseline += step.0;
            extra += step.1;
            if record.end <= accepted {
                if record.end == self.stream_len && extra_overhead != 0 {
                    extra += extra_overhead;
                } else if framed || start == 0 || record.split_write {
                    if record.split_write {
                        extra += overhead;
                    } else {
                        baseline += overhead;
                    }
                }
            }
            if record.end >= accepted {
                break;
            }
            start = record.end;
        }
        (baseline, extra)
    }

    pub(super) fn defer_record(&mut self, until: Instant) {
        let index = self.records.len();
        self.shaping_mut().releases.push((index, until));
    }

    pub(super) fn has_deferred_records(&self) -> bool {
        self.shaping
            .as_ref()
            .is_some_and(|s| !s.releases.is_empty())
    }

    /// Divides the ordinary plaintext batch into independently receipted delivery times.
    /// Only arena bytes are copied. Chunk views and handoffs move with their record.
    pub(super) fn deliveries(
        &mut self,
        now: Instant,
        accounts: &mut super::shape_accounts::Accounts,
    ) -> VecDeque<(Instant, Self)> {
        let mut deliveries = VecDeque::new();
        let mut at = now;
        let mut records = std::mem::take(&mut self.records).into_iter();
        let mut messages = std::mem::take(&mut self.messages).into_iter();
        let mut bounds = std::mem::take(&mut self.shaping_mut().write_boundaries)
            .into_iter()
            .peekable();
        let mut parts = std::mem::take(&mut self.parts).into_iter().peekable();
        let mut covers = std::mem::take(&mut self.shape_write_mut().expect("shaped batch").covers)
            .into_iter()
            .peekable();
        let mut from = 0;
        let mut wire = 0;
        let mut stream = 0;
        let mut release = std::mem::take(&mut self.shaping_mut().releases);
        release.push((records.len(), now));
        for (to, next) in release {
            let mut dst = Self::with_capacity(self.max_len);
            dst.max_message = self.max_message;
            dst.framing = self.framing;
            for mut record in records.by_ref().take(to - from) {
                record.end -= stream;
                dst.records.push(record);
            }
            dst.stream_len = dst.records.last().expect("nonempty delivery").end;
            let bytes = if self.is_records() {
                dst.messages.extend(messages.by_ref().take(to - from));
                dst.messages.iter().sum()
            } else {
                crate::util::usize_sat(dst.stream_len)
            };
            while dst.len < bytes {
                let part = parts.peek_mut().expect("selected bytes");
                let n = part.len().min(bytes - dst.len);
                match part {
                    Part::Copied { start, .. } => dst.push_bytes(&self.buf[*start..*start + n]),
                    Part::Shared(payload) => dst.push_shared(payload.slice(..n)),
                }
                if n == part.len() {
                    parts.next();
                } else {
                    *part = part.slice(n, part.len() - n);
                }
            }
            while let Some(bound) = bounds.next_if(|&x| x <= wire + bytes) {
                if bound < wire + bytes {
                    dst.shaping_mut().write_boundaries.push(bound - wire);
                }
            }
            #[cfg(all(feature = "tokio", not(loom)))]
            while self.handoffs.front().is_some_and(|e| e.record < to)
                && let Some(mut entry) = self.handoffs.pop_front()
            {
                entry.record -= from;
                dst.handoffs.push_back(entry);
            }
            let original = self.shape_write_mut().expect("shaped batch");
            let mut selected = Vec::new();
            while let Some(mut cover) = covers.next_if(|c| c.write.start < stream + dst.stream_len)
            {
                cover.write.start -= stream;
                cover.record_start -= stream;
                selected.push(cover);
            }
            let extra = dst
                .records
                .iter()
                .map(|r| r.extra(dst.is_records()) + u64::from(r.split_write) * original.overhead)
                .sum::<u64>()
                - selected
                    .iter()
                    .map(|c| c.header_extra + c.write.len as u64)
                    .sum::<u64>();
            dst.set_shape_write(ShapeWrite {
                generation: original.generation,
                covers: selected,
                provisional: original.provisional,
                payment: accounts.take_prefix(&mut original.payment, extra),
                observation: None,
                overhead: original.overhead,
            });
            stream += dst.stream_len;
            wire += bytes;
            from = to;
            deliveries.push_back((at, dst));
            at = next;
        }
        deliveries
    }

    /// Materializes an admitted cover in ordinary plaintext immediately before
    /// handoff. Shared STREAM pieces and record-relative handoffs stay in place.
    pub(super) fn insert_cover(&mut self, index: usize, insert: usize, pad: usize) -> (u64, u64) {
        if index == self.records.len() {
            let record_start = self.stream_len;
            let start = record_start + varint::len(pad as u64) as u64;
            self.begin_record(pad);
            self.grow(pad).fill(0);
            self.end_record();
            self.attribute_record(0, RecordFlags::default(), pad, 0, pad);
            return (record_start, start);
        }
        let old = self.records[index];
        let before = old.body as usize;
        let body = before + pad;
        let start = index.checked_sub(1).map_or(0, |i| self.records[i].end);
        let offset = if self.is_records() {
            self.messages[..index].iter().sum()
        } else {
            crate::util::usize_sat(start)
        };
        let head = self.size_width(body);
        let old_head = self.size_width(before);
        let mut pieces = RecordBody(std::mem::take(&mut self.parts).into());
        let tail = self.len - offset - old_head - insert;
        self.len = 0;
        pieces.transfer(offset, Some(self));
        pieces.transfer(old_head, None);
        if head > 0 {
            let _ = varint::encode(body as u64, self.grow(head));
        } else {
            self.messages[index] = body;
        }
        pieces.transfer(insert, Some(self));
        self.grow(pad).fill(0);
        pieces.transfer(tail, Some(self));

        let added = pad + head - old_head;
        for bound in self
            .shaping_mut()
            .write_boundaries
            .iter_mut()
            .filter(|b| **b > offset)
        {
            *bound += added;
        }
        let record = &mut self.records[index];
        record.body = u32::try_from(body).expect("bounded record");
        if record.extra_len == 0 {
            record.extra_start = u32::try_from(insert).expect("bounded record");
        }
        record.extra_len += u32::try_from(pad).expect("bounded padding");
        let size = varint::len(body as u64);
        let growth = (pad + size - varint::len(before as u64)) as u64;
        for record in &mut self.records[index..] {
            record.end += growth;
        }
        self.stream_len += growth;
        (start, start + (size + insert) as u64)
    }

    /// Record boundaries and protocol-owned byte attribution.
    pub(crate) fn records(&self) -> &[RecordWrite] {
        &self.records
    }

    /// Whether a record holds what the limiter paces.
    pub(super) fn carries_paced(&self) -> bool {
        self.records.iter().any(|r| r.flags.paced != 0)
    }

    /// Data frames and the framing of their records after splitting.
    pub(super) fn paced_bytes(&self) -> u64 {
        self.records
            .iter()
            .filter(|r| r.flags.paced != 0)
            .map(|r| u64::from(r.flags.paced) + self.size_width(r.body as usize) as u64)
            .sum()
    }

    /// End of the last record carrying stream output, after layout and splitting.
    pub(super) fn reliable_end(&self) -> u64 {
        self.records
            .iter()
            .rfind(|r| r.flags.reliable)
            .map_or(0, |r| r.end)
    }

    /// The last ack-eliciting record in this handoff, after any splits.
    pub(super) fn eliciting_end(&self) -> Option<u64> {
        self.records
            .iter()
            .rfind(|r| r.flags.eliciting)
            .map(|r| r.end)
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn has_committed_cover(&self) -> bool {
        self.shape_write().is_some_and(|s| !s.covers.is_empty())
    }

    /// Interior byte offsets where shaping ends a carrier write. Each
    /// offset measures wire bytes in the batch's framing, like [`Self::len`].
    #[must_use]
    pub fn write_boundaries(&self) -> &[usize] {
        self.shaping
            .as_deref()
            .map_or(&[], |s| s.write_boundaries.as_slice())
    }

    pub(super) fn mark_write_boundary(&mut self) {
        let start = self.record.map_or(self.len, |(_, _, _, at)| at);
        self.shaping_mut().write_boundaries.push(start);
    }

    /// On a message-framed pipe, the length of each
    /// message of the batch, in order: each is one record's Frames field,
    /// sent without its Size. Empty on a byte-stream pipe.
    #[must_use]
    pub fn message_lens(&self) -> &[usize] {
        &self.messages
    }

    /// Whether the batch is built for a carrier with message framing.
    pub(crate) fn is_records(&self) -> bool {
        self.framing == Framing::Records
    }

    /// The framing the batch is built for.
    pub(crate) fn set_framing(&mut self, framing: Framing) {
        self.framing = framing;
    }

    /// The width of a record's Size field in this batch (none for
    /// message framing).
    pub(crate) fn size_width(&self, max_body: usize) -> usize {
        match self.framing {
            Framing::ByteStream => varint::len(max_body as u64),
            Framing::Records => 0,
        }
    }

    /// Heap bytes held by the batch's buffers.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.capacity()
            + self.parts.capacity() * size_of::<Part>()
            + self.messages.capacity() * size_of::<usize>()
            + self.shaping.as_deref().map_or(0, |s| {
                size_of::<BatchShaping>()
                    + s.write_boundaries.capacity() * size_of::<usize>()
                    + s.releases.capacity() * size_of::<(usize, Instant)>()
            })
            + self.records.capacity() * size_of::<RecordWrite>()
    }

    /// Whether the batch's storage is that of a small batch, which
    /// [`TransmitBuf::shrink`] keeps for reuse by the thread.
    #[must_use]
    pub fn is_small(&self) -> bool {
        // A zero-copy batch copies little but has many parts.
        self.buf.capacity() <= FIRST_COPY && self.parts.capacity() <= SMALL_PARTS
    }

    /// Frees the buffers (for idle sessions); small ones go to the
    /// thread's spare storages.
    pub fn shrink(&mut self) {
        self.clear();
        let buf = std::mem::take(&mut self.buf);
        let parts = std::mem::take(&mut self.parts);
        let ends = std::mem::take(&mut self.records);
        self.messages = Vec::new();
        self.shaping = None;
        if buf.capacity() > 0 && buf.capacity() <= FIRST_COPY && parts.capacity() <= SMALL_PARTS {
            // The thread's own first, then the shared ones; a thread being
            // torn down keeps nothing.
            let mut spare = Some((buf, parts, ends));
            let _ = SMALL.try_with(|c| {
                if let Ok(mut c) = c.try_borrow_mut()
                    && c.len() < SMALL_SPARE
                {
                    c.extend(spare.take());
                }
            });
            if let Some(spare) = spare
                && let Ok(mut shared) = SHARED_SMALL.lock()
                && shared.len() < SMALL_SHARED
            {
                shared.push(spare);
            }
        } else {
            give_parts(parts);
        }
    }

    /// Room for `total` copied bytes: a small first allocation (a spare
    /// storage of the thread when it has one) while the batch is small,
    /// else once to the batch size, so that a steady transfer never
    /// reallocates.
    fn reserve(&mut self, total: usize) {
        if self.buf.capacity() >= total {
            return;
        }
        if self.buf.capacity() == 0 && total <= FIRST_COPY {
            let spare = SMALL
                .try_with(|c| c.try_borrow_mut().ok().and_then(|mut c| c.pop()))
                .ok()
                .flatten()
                .or_else(|| SHARED_SMALL.lock().ok().and_then(|mut s| s.pop()));
            if let Some((buf, parts, ends)) = spare {
                debug_assert!(buf.is_empty() && parts.is_empty() && ends.is_empty());
                self.buf = buf;
                if self.parts.capacity() == 0 {
                    self.parts = parts;
                }
                if self.records.capacity() == 0 {
                    self.records = ends;
                }
                if self.buf.capacity() >= total {
                    return;
                }
            }
        }
        let want = if total <= FIRST_COPY {
            FIRST_COPY
        } else if total <= DEFAULT_BATCH / 8 {
            // Leave room for descriptors within the fixed record allowance.
            total.max(COPY_THRESHOLD).next_power_of_two()
        } else {
            // Grown as the batch needs, never reserved up to a large limit
            // at once.
            self.max_len.min(DEFAULT_BATCH).max(total)
        };
        self.buf.reserve_exact(want - self.buf.len());
    }

    /// The batch as I/O slices for a vectored write.
    pub fn io_slices<'a>(&'a self, out: &mut Vec<IoSlice<'a>>) {
        out.clear();
        for p in &self.parts {
            let s: &[u8] = match p {
                Part::Copied { start, end } => &self.buf[*start..*end],
                Part::Shared(b) => b,
            };
            if !s.is_empty() {
                out.push(IoSlice::new(s));
            }
        }
    }

    /// At most `max` bytes of the batch from byte `offset` on as I/O
    /// slices, as many as fit in `out`; returns how many were filled. For
    /// one bounded call of a vectored write, without allocating.
    pub fn io_slices_from<'a>(
        &'a self,
        offset: usize,
        max: usize,
        out: &mut [IoSlice<'a>],
    ) -> usize {
        let mut skip = offset;
        let mut left = max;
        let mut n = 0;
        for p in &self.parts {
            if n == out.len() || left == 0 {
                break;
            }
            let s: &[u8] = match p {
                Part::Copied { start, end } => &self.buf[*start..*end],
                Part::Shared(b) => b,
            };
            if skip >= s.len() {
                skip -= s.len();
                continue;
            }
            let take = (s.len() - skip).min(left);
            out[n] = IoSlice::new(&s[skip..skip + take]);
            left -= take;
            skip = 0;
            n += 1;
        }
        n
    }

    /// Hands at most `max` bytes of the batch from byte `offset` on to
    /// `take`, piece by piece: built bytes as slices, referenced payloads
    /// as shared [`Chunk`] without copying (for a carrier that takes owned
    /// buffers, such as a stream of another session). `take` returns the
    /// bytes of the piece it took; a piece taken in part ends the walk.
    /// Returns the bytes taken. The walk starts where `cursor` says the
    /// last one ended, when that is at or before `offset` in this batch,
    /// and leaves `cursor` where it ended.
    pub fn take_pieces<'a>(
        &'a self,
        cursor: &mut PieceCursor,
        offset: usize,
        max: usize,
        mut take: impl FnMut(Piece<'a>) -> usize,
    ) -> usize {
        self.walk(cursor, offset, max, |i, skip, n| {
            let p = &self.parts[i];
            take(match p {
                Part::Copied { start, .. } => {
                    Piece::Copied(&self.buf[start + skip..start + skip + n])
                }
                Part::Shared(b) => Piece::Shared(b.slice(skip..skip + n)),
            })
        })
    }

    /// Copy directly into the carrier's funded record workspace.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn copy_range(
        &self,
        cursor: &mut PieceCursor,
        offset: usize,
        len: usize,
        dst: &mut bytes::BytesMut,
    ) {
        let copied = self.walk(cursor, offset, len, |i, skip, n| {
            dst.extend_from_slice(&self.part_bytes(&self.parts[i])[skip..skip + n]);
            n
        });
        debug_assert_eq!(copied, len);
    }

    /// The `len` bytes from byte `offset` on as one slice: borrowed when
    /// one part holds them (a message of a single piece), else copied into
    /// `scratch`. `cursor` as for [`TransmitBuf::take_pieces`].
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn contiguous<'a>(
        &'a self,
        cursor: &mut PieceCursor,
        offset: usize,
        len: usize,
        scratch: &'a mut Vec<u8>,
    ) -> &'a [u8] {
        let mut single: Option<&'a [u8]> = None;
        scratch.clear();
        self.walk(cursor, offset, len, |i, skip, n| {
            let p = &self.parts[i];
            let s = &self.part_bytes(p)[skip..skip + n];
            if n == len {
                single = Some(s);
            } else {
                if scratch.capacity() < len {
                    scratch.reserve_exact(
                        len.next_power_of_two()
                            .min(crate::proto::receive::FRAMED_RECORD),
                    );
                }
                scratch.extend_from_slice(s);
            }
            n
        });
        match single {
            Some(s) => s,
            None => scratch,
        }
    }

    /// At most `max` bytes of the batch from byte `offset` on as owned
    /// buffers appended to `out`, `whole`: as one buffer, else piece by
    /// piece. A referenced payload is shared without copying; built bytes,
    /// and a whole range of more than one piece, are copied into `scratch`
    /// and split off it, so that buffers released by the carrier make room
    /// in it again. `cursor` as for [`TransmitBuf::take_pieces`]. Returns
    /// the bytes appended.
    #[cfg(all(feature = "tokio", not(loom)))]
    pub(crate) fn owned_pieces(
        &self,
        cursor: &mut PieceCursor,
        offset: usize,
        max: usize,
        whole: bool,
        out: &mut Vec<Chunk>,
        scratch: &mut ChunkBuffer,
    ) -> Option<usize> {
        // The bytes this call copies, reserved at once: the buffer's own
        // room when what the carriers took from it was released, else one
        // allocation of just that size, so that a carrier holding buffers
        // (until acknowledged) holds no more than the bytes it was given.
        let start = *cursor;
        let mut probe = start;
        let (mut copied, mut pieces, mut single) = (0, 0, None);
        let n = self.walk(&mut probe, offset, max, |i, skip, n| {
            let p = &self.parts[i];
            pieces += 1;
            match p {
                // A message of one referenced payload is shared.
                Part::Shared(b) if whole && n == max => single = Some(b.slice(skip..skip + n)),
                Part::Shared(_) if !whole => {}
                _ => copied += n,
            }
            n
        });
        if let Some(b) = single.filter(|_| pieces == 1) {
            *cursor = probe;
            out.push(b);
            return Some(n);
        }
        if whole {
            copied = n;
        }
        if !scratch.prepare(copied) {
            return None;
        }
        *cursor = start;
        debug_assert!(scratch.bytes.is_empty());
        let n = self.walk(cursor, offset, max, |i, skip, n| {
            let p = &self.parts[i];
            match p {
                Part::Shared(b) if !whole => out.push(b.slice(skip..skip + n)),
                _ => {
                    scratch
                        .bytes
                        .extend_from_slice(&self.part_bytes(p)[skip..skip + n]);
                    if !whole {
                        out.push(scratch.publish());
                    }
                }
            }
            n
        });
        if whole && !scratch.bytes.is_empty() {
            out.push(scratch.publish());
        }
        Some(n)
    }

    /// The bytes of part `p`.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    fn part_bytes<'a>(&'a self, p: &'a Part) -> &'a [u8] {
        match p {
            Part::Copied { start, end } => &self.buf[*start..*end],
            Part::Shared(b) => b,
        }
    }

    /// Walks at most `max` bytes from byte `offset` on, handing `f` the index
    /// of each part with the offset and length of its bytes in range; `f` returns
    /// the bytes it took, and taking less ends the walk. Starts at
    /// `cursor` when it is current and at or before `offset`, and leaves
    /// it where the walk ended.
    fn walk(
        &self,
        cursor: &mut PieceCursor,
        offset: usize,
        max: usize,
        mut f: impl FnMut(usize, usize, usize) -> usize,
    ) -> usize {
        let (first, mut at) = if cursor.version == self.version && cursor.at <= offset {
            (cursor.part, cursor.at)
        } else {
            (0, 0)
        };
        let mut left = max;
        let mut taken = 0;
        let mut part = first;
        for (i, p) in self.parts.iter().enumerate().skip(first) {
            let len = match p {
                Part::Copied { start, end } => end - start,
                Part::Shared(b) => b.len(),
            };
            if left == 0 {
                break;
            }
            let pos = offset + taken;
            if at + len <= pos {
                at += len;
                part += 1;
                continue;
            }
            let skip = pos - at;
            let n = (len - skip).min(left);
            let t = f(i, skip, n).min(n);
            taken += t;
            left -= t;
            if t < n {
                break;
            }
            if skip + t == len {
                at += len;
                part += 1;
            }
        }
        *cursor = PieceCursor {
            version: self.version,
            part,
            at,
        };
        taken
    }

    /// The batch's slices in order.
    pub fn chunks(&self) -> impl Iterator<Item = &[u8]> {
        self.parts.iter().map(|p| match p {
            Part::Copied { start, end } => &self.buf[*start..*end],
            Part::Shared(b) => &b[..],
        })
    }

    /// Appends the batch to `dst`.
    pub fn copy_to_vec(&self, dst: &mut Vec<u8>) {
        dst.reserve(self.len);
        for c in self.chunks() {
            dst.extend_from_slice(c);
        }
    }

    /// Number of separate slices (an estimate of the iovec count).
    #[must_use]
    pub fn slice_count(&self) -> usize {
        self.parts.len()
    }

    // ---- record building ----------------------------------------------

    /// Whether a record is open.
    pub(crate) fn in_record(&self) -> bool {
        self.record.is_some()
    }

    /// Bytes of frames in the open record.
    pub(crate) fn record_len(&self) -> usize {
        match self.record {
            Some((_, _, width, at)) => self.len - at - width,
            None => 0,
        }
    }

    /// Opens a record whose Frames field will hold at most `max_body`
    /// bytes, reserving room for its Size.
    pub(crate) fn begin_record(&mut self, max_body: usize) {
        debug_assert!(self.record.is_none());
        self.version += 1;
        let width = self.size_width(max_body);
        let start = self.buf.len();
        let at = self.len;
        if width == 0 {
            self.record = Some((self.parts.len(), start, 0, at));
            return;
        }
        self.reserve(start + width);
        self.buf.resize(start + width, 0);
        self.push_part(Part::Copied {
            start,
            end: start + width,
        });
        self.len += width;
        self.record = Some((self.parts.len() - 1, start, width, at));
    }

    /// Closes the open record, writing its shortest Size. An empty record
    /// is removed. Returns whether a record was completed.
    pub(crate) fn end_record(&mut self) -> bool {
        let Some((part, slot, width, at)) = self.record.take() else {
            return false;
        };
        self.version += 1;
        let body = self.len - at - width;
        if body == 0 {
            self.parts.truncate(part);
            self.buf.truncate(slot);
            self.len = at;
            return false;
        }
        let size_len = varint::len(body as u64);
        self.stream_len += (size_len + body) as u64;
        self.records.push(RecordWrite {
            end: self.stream_len,
            ..RecordWrite::default()
        });
        if width == 0 {
            self.messages.push(body);
            return true;
        }
        let first = slot + width - size_len;
        // Cannot fail: the slot was sized for the largest body.
        let _ = varint::encode(body as u64, &mut self.buf[first..slot + width]);
        if let Some(Part::Copied { start, .. }) = self.parts.get_mut(part) {
            *start = first;
        }
        self.len -= width - size_len;
        true
    }

    /// Detaches the open body for a selected re-encoding. Copied ranges keep
    /// referring to the existing arena and shared chunks retain their backing.
    pub(super) fn take_body(&mut self) -> RecordBody {
        let (_, _, width, at) = self.record.take().expect("open record");
        let mut body = VecDeque::new();
        let mut left = self.len - at - width;
        while left > 0 {
            let mut part = self.parts.pop().expect("record body");
            if let Part::Copied { start, end } = &mut part
                && *end - *start > left
            {
                let cut = *end - left;
                self.parts.push(Part::Copied {
                    start: *start,
                    end: cut,
                });
                *start = cut;
            }
            left -= part.len();
            body.push_front(part);
        }
        if width != 0 {
            self.parts.pop();
        }
        self.len = at;
        RecordBody(body)
    }

    pub(super) fn attribute_layout(&mut self, framing: usize, write: bool, stream: (u32, u32)) {
        let record = self.records.last_mut().expect("closed record");
        record.split_framing = framing as u64;
        record.split_write = write;
        record.stream_header_extra = stream;
    }

    pub(super) fn attribute_record(
        &mut self,
        own: u32,
        flags: RecordFlags,
        body: usize,
        extra_start: usize,
        extra_len: usize,
    ) {
        let record = self.records.last_mut().expect("closed record");
        record.own = own;
        record.flags = flags;
        record.body = u32::try_from(body).expect("bounded record");
        record.extra_start = u32::try_from(extra_start).expect("bounded record");
        record.extra_len = u32::try_from(extra_len).expect("bounded record");
    }

    /// Extends the last copied part, or starts one, and returns the slice
    /// to fill.
    #[inline]
    fn grow(&mut self, n: usize) -> &mut [u8] {
        self.version += 1;
        let start = self.buf.len();
        self.reserve(start + n);
        self.buf.resize(start + n, 0);
        match self.parts.last_mut() {
            Some(Part::Copied { end, .. }) if *end == start => *end = start + n,
            _ => self.push_part(Part::Copied {
                start,
                end: start + n,
            }),
        }
        self.len += n;
        &mut self.buf[start..start + n]
    }

    /// Appends an encoded frame to the open record.
    pub(crate) fn push_frame(&mut self, frame: &Frame<'_>) -> Result<(), EncodeError> {
        let n = frame.encoded_len();
        let dst = self.grow(n);
        let mut w = Writer::new(dst);
        frame.write(&mut w)
    }

    /// Appends raw bytes (frame headers, copied payloads).
    pub(crate) fn push_bytes(&mut self, src: &[u8]) {
        self.grow(src.len()).copy_from_slice(src);
    }

    /// Appends `n` bytes produced by `fill` directly in the buffer.
    pub(crate) fn push_with(&mut self, n: usize, fill: impl FnOnce(&mut [u8]) -> usize) {
        let dst = self.grow(n);
        let written = fill(dst);
        debug_assert_eq!(written, n);
    }

    #[inline]
    fn push_part(&mut self, part: Part) {
        if self.parts.len() == self.parts.capacity() {
            self.grow_parts();
        }
        self.parts.push(part);
    }

    #[cold]
    fn grow_parts(&mut self) {
        let capacity = self.parts.capacity().saturating_mul(2).max(4);
        let bytes = capacity * size_of::<Part>();
        let saved = PART_STORAGE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(bytes..=bytes);
        let mut parts = saved.unwrap_or_else(|| Vec::with_capacity(capacity));
        parts.append(&mut self.parts);
        give_parts(std::mem::replace(&mut self.parts, parts));
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(super) fn handoff_count(&self) -> usize {
        self.handoffs.len()
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(super) fn take_handoffs(&mut self, index: usize) -> SelectedHandoffs {
        SelectedHandoffs {
            index,
            entries: self.handoffs.split_off(index),
        }
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(super) fn track_handoff(
        &mut self,
        handoff: super::splice_handoff::HandoffSpan,
        medium: super::splice_handoff::Medium,
    ) {
        self.track_handoff_at(0, handoff, medium);
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(super) fn track_handoff_at(
        &mut self,
        skip: usize,
        handoff: super::splice_handoff::HandoffSpan,
        medium: super::splice_handoff::Medium,
    ) {
        debug_assert!(self.record.is_some());
        self.handoffs.push_back(RecordHandoff {
            record: self.records.len(),
            offset: self.record_len() + skip,
            span: handoff,
            medium,
        });
    }

    #[cfg(all(feature = "tokio", not(loom)))]
    pub(super) fn settle_handoffs(&mut self, accepted: u64, final_result: bool) {
        while self.handoffs.front().is_some_and(|e| {
            self.records
                .get(e.record)
                .is_some_and(|record| record.end <= accepted)
        }) {
            let entry = self.handoffs.pop_front().expect("proved handoff");
            entry.span.handed_off(entry.medium);
        }
        if final_result {
            self.handoffs.clear();
        }
    }

    /// Appends a referenced payload.
    pub(crate) fn push_shared(&mut self, payload: Chunk) {
        #[cfg(all(feature = "tokio", not(loom)))]
        let mut payload = payload;
        #[cfg(all(feature = "tokio", not(loom)))]
        if let Some(handoff) = payload.handoff.take() {
            self.track_handoff(handoff, super::splice_handoff::Medium::Stream);
        }
        self.version += 1;
        self.len += payload.len();
        self.push_part(Part::Shared(payload));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch(seed: u8) -> TransmitBuf {
        let mut b = TransmitBuf::default();
        for i in 0..20u8 {
            b.push_bytes(&[seed ^ i; 7]);
            b.push_shared(Chunk::from(vec![seed.wrapping_add(i); 5000]));
        }
        b
    }

    /// Walks the batch in calls of at most `step` bytes, a piece taken in
    /// part every other call, with one cursor or a fresh one each time.
    fn walk(b: &TransmitBuf, cursor: &mut PieceCursor, fresh: bool, step: usize) -> Vec<u8> {
        let mut got = Vec::new();
        let mut partial = false;
        while got.len() < b.len() {
            if fresh {
                *cursor = PieceCursor::default();
            }
            let from = got.len();
            let n = b.take_pieces(cursor, from, step, |piece| {
                let s: &[u8] = match &piece {
                    Piece::Copied(s) => s,
                    Piece::Shared(x) => x,
                };
                partial = !partial;
                let t = if partial {
                    s.len().div_ceil(2)
                } else {
                    s.len()
                };
                got.extend_from_slice(&s[..t]);
                t
            });
            assert!(n > 0);
            assert_eq!(got.len(), from + n);
        }
        got
    }

    #[test]
    fn take_pieces_resumes_at_its_cursor_and_restarts_on_a_new_batch() {
        let a = batch(1);
        let mut want = Vec::new();
        a.copy_to_vec(&mut want);
        let mut cursor = PieceCursor::default();
        for step in [1, 7, 4096, 5003, usize::MAX] {
            assert_eq!(walk(&a, &mut cursor, false, step), want, "step {step}");
            assert_eq!(walk(&a, &mut cursor, true, step), want, "step {step}");
        }
        // The cursor of the batch before it changed is not used.
        let mut b = batch(9);
        let mut cursor = PieceCursor::default();
        let mut want_b = Vec::new();
        b.copy_to_vec(&mut want_b);
        assert_eq!(walk(&b, &mut cursor, false, 3000), want_b);
        b.clear();
        b.push_bytes(&[5; 9]);
        let mut got = Vec::new();
        b.take_pieces(&mut cursor, 0, 100, |piece| match piece {
            Piece::Copied(s) => {
                got.extend_from_slice(s);
                s.len()
            }
            Piece::Shared(x) => {
                got.extend_from_slice(&x);
                x.len()
            }
        });
        assert_eq!(got, [5; 9]);
    }
}
