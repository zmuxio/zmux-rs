//! Optional boundaries within one ordinary scheduler record.

use super::{RecordFlags, Records, StreamHeader};
use crate::shaping::{RecordPlan, RecordWire};
use crate::util::usize_sat;

#[derive(Default)]
pub(super) struct SelectedFrame {
    start: usize,
    len: usize,
    pub(super) stream: Option<(StreamHeader, usize)>,
    own: u32,
    flags: RecordFlags,
    cover: bool,
    #[cfg(all(feature = "tokio", not(loom)))]
    handoffs: std::ops::Range<usize>,
}

struct Piece {
    frame: usize,
    // A replacement STREAM header and the offset within the selected payload.
    stream: Option<(StreamHeader, usize)>,
}

#[derive(Default)]
struct Record {
    plan: Option<RecordPlan>,
    pieces: Vec<Piece>,
    body: usize,
    size_extra: usize,
    release: Option<std::time::Duration>,
    write: bool,
}

#[derive(Default)]
struct Position {
    frame: usize,
    offset: usize,
}

impl Record {
    fn pack(&mut self, frames: &[SelectedFrame], pos: &mut Position, cap: usize, flush: bool) {
        while let Some(frame) = frames.get(pos.frame) {
            let mut len = frame.len;
            let mut piece = Piece {
                frame: pos.frame,
                stream: None,
            };
            if let Some((mut h, preamble)) = frame.stream {
                let original = h;
                h.offset += pos.offset as u64;
                h.len -= pos.offset as u64;
                len = h.encoded_len() + usize_sat(h.len);
                // Independent frames stay whole when they fit an empty record.
                if self.body != 0 && self.body + len > cap {
                    break;
                }
                if len > cap && h.len != 0 {
                    let mut lo = if pos.offset == 0 { preamble.max(1) } else { 1 };
                    let mut hi = usize_sat(h.len).min(cap).max(lo);
                    while lo < hi {
                        let mid = lo + (hi - lo).div_ceil(2);
                        h.len = mid as u64;
                        if mid + h.encoded_len() <= cap {
                            lo = mid;
                        } else {
                            hi = mid - 1;
                        }
                    }
                    h.len = lo as u64;
                    h.fin = original.fin && pos.offset + lo == usize_sat(original.len);
                    len = lo + h.encoded_len();
                }
                piece.stream = Some((h, pos.offset));
                pos.offset += usize_sat(h.len);
                if pos.offset == usize_sat(original.len) {
                    pos.frame += 1;
                    pos.offset = 0;
                }
            } else {
                if self.body != 0 && self.body + len > cap {
                    break;
                }
                pos.frame += 1;
            }
            self.body += len;
            self.pieces.push(piece);
            if flush || self.body >= cap {
                break;
            }
        }
    }
}

impl Records<'_> {
    pub(in crate::proto::session) fn log_index(&self) -> u32 {
        if self.group.is_empty() && self.mapped.is_empty() {
            return self.record_index();
        }
        if self.mapped_open {
            return u32::try_from(self.mapped.len() - 1).expect("mapped frame");
        }
        let base = if self.mapped.is_empty() {
            self.record_index() as usize
        } else {
            self.mapped.len()
        };
        u32::try_from(base + self.group.len().saturating_sub(1)).expect("bounded batch")
    }

    pub(in crate::proto::session) fn has_log_map(&self) -> bool {
        !self.mapped.is_empty()
    }

    pub(in crate::proto::session) fn frame_records(&self, index: u32) -> (u32, u32) {
        self.mapped.get(index as usize).copied().unwrap_or_else(|| {
            let actual = if self.mapped.is_empty() {
                index
            } else {
                self.record_index()
            };
            (actual, actual)
        })
    }

    pub(super) fn begin_frame(&mut self, cap: usize) {
        self.out.begin_record(cap);
        self.start_frame();
    }

    pub(super) fn commit_preceding_flush(&mut self) {
        if let Some(accept) = self.preceding_flush.take()
            && let Some(t) = &mut self.shape
        {
            self.pending_flush = false;
            if t.account_splits(1, t.split_write_overhead(), accept, false) {
                self.out.mark_write_boundary();
                self.split_write = true;
            }
        }
    }

    pub(super) fn start_frame(&mut self) {
        if !self
            .shape
            .as_ref()
            .is_some_and(super::super::shape::ShapeTx::splitting)
        {
            return;
        }
        let start = self.out.record_len();
        self.capture_frame(start);
        self.group.push(SelectedFrame {
            start,
            #[cfg(all(feature = "tokio", not(loom)))]
            handoffs: self.out.handoff_count()..self.out.handoff_count(),
            ..SelectedFrame::default()
        });
    }

    fn capture_frame(&mut self, end: usize) {
        if let Some(frame) = self.group.last_mut() {
            frame.len = end - frame.start;
            frame.own = std::mem::take(&mut self.record_own);
            frame.flags = std::mem::take(&mut self.record_flags);
            frame.cover = std::mem::take(&mut self.record_cover_candidate);
            #[cfg(all(feature = "tokio", not(loom)))]
            {
                frame.handoffs.end = self.out.handoff_count();
            }
            if frame.len == 0 {
                self.group.pop();
            }
        }
    }

    pub(super) fn layout_group(&mut self, tail: usize) {
        if self.group.is_empty() {
            return;
        }
        let body_len = self.out.record_len() + tail;
        self.capture_frame(body_len);
        let frames = std::mem::take(&mut self.group);
        if frames.is_empty() {
            return;
        }
        let first_index = self.record_index();
        if self.mapped.is_empty() {
            self.mapped.extend((0..first_index).map(|i| (i, i)));
        }
        let base = self.mapped.len();
        self.mapped
            .resize(base + frames.len(), (first_index, first_index));
        self.mapped_open = true;
        let limit = self.max_record;
        let size_field = !self.out.is_records();
        let baseline_size = self.out.size_width(body_len);
        let physical_room =
            self.out.room().saturating_sub(tail) + self.size_width().saturating_sub(baseline_size);
        let mut layout = Vec::new();
        let mut price = 0;
        let mut accepted = false;
        let t = self.shape.as_mut().expect("record selection");
        let ok = t.record_selection(
            limit,
            |first, mut view, overhead, allowance, delay_left, sample| {
                let mut pos = Position::default();
                let (mut cap, mut flush, mut stop) = (first.max_len, first.flush, first.stop);
                let mut record = Record::default();
                let mut size_credit = baseline_size;
                let mut encoded = 0;
                let mut envelopes = 0;
                let mut samples = 0;
                let mut release = std::time::Duration::ZERO;
                loop {
                    record.pack(
                        &frames,
                        &mut pos,
                        if cap == 0 { limit } else { cap.min(limit) },
                        flush,
                    );
                    let size = if size_field {
                        crate::proto::varint::len(record.body as u64)
                    } else {
                        0
                    };
                    record.size_extra = size.saturating_sub(size_credit);
                    size_credit = size_credit.saturating_sub(size);
                    encoded += size + record.body;
                    layout.push(record);
                    if pos.frame == frames.len() {
                        break;
                    }
                    view.seq += 1;
                    view.write_start = !size_field || flush;
                    let plan = if stop {
                        RecordPlan::default()
                    } else {
                        samples += 1;
                        sample(&view)
                    };
                    let delay = plan.delay.min(delay_left);
                    let write = view.write_start || delay > release;
                    let later = (delay > release).then_some(delay);
                    release = release.max(delay);
                    envelopes += usize::from(write) * overhead;
                    let wire = RecordWire {
                        size_field,
                        overhead: usize::from(write) * overhead,
                    };
                    cap = wire.frames_max(&mut plan.clone()).0;
                    flush = plan.flush;
                    stop |= plan.stop || plan.effects.stop;
                    record = Record {
                        release: later,
                        plan: Some(plan),
                        write,
                        ..Record::default()
                    };
                }
                let growth = encoded.saturating_sub(body_len + baseline_size);
                price = growth + envelopes;
                accepted = growth <= physical_room && price as u64 <= allowance;
                if accepted { samples } else { 0 }
            },
        );
        let splits = layout.len().saturating_sub(1);
        if ok && splits > 0 {
            accepted = t.account_splits(splits, price, accepted, true);
        }
        if !ok || !accepted || splits == 0 {
            for f in &frames {
                self.record_own += f.own;
                self.record_flags.include(f.flags);
                self.record_cover_candidate |= f.cover;
            }
            return;
        }
        // Resolve positions before any cover request inspects a selected record.
        for (i, record) in layout.iter().enumerate() {
            for piece in &record.pieces {
                let index = first_index + u32::try_from(i).expect("bounded layout");
                let positions = &mut self.mapped[base + piece.frame];
                if piece.stream.is_none_or(|(_, off)| off == 0) {
                    positions.0 = index;
                }
                positions.1 = index;
            }
        }
        #[cfg(all(feature = "tokio", not(loom)))]
        let mut handoffs = self.out.take_handoffs(frames[0].handoffs.start);
        let mut body = self.out.take_body();
        let max_batch = self.out.max_len();
        let mut remaining: usize = layout
            .iter()
            .map(|r| r.body + self.out.size_width(r.body))
            .sum();
        let mut header_credit = 0;
        for (i, record) in layout.into_iter().enumerate() {
            self.mapped_open = true;

            if let Some(plan) = record.plan {
                self.pending_flush = false;
                if record.write && size_field {
                    self.out.mark_write_boundary();
                }
                self.split_write = record.write;
                let t = self.shape.as_mut().expect("selected layout");
                if let Some(delay) = record.release {
                    self.out.defer_record(t.release_at(delay));
                }
                let wire = t.wire(record.write, size_field);
                t.install_plan(limit, wire, plan);
            }
            self.split_framing = record.size_extra;
            self.out.begin_record(limit.max(record.body));
            remaining -= record.body + self.out.size_width(record.body);
            for piece in record.pieces {
                let frame = &frames[piece.frame];

                #[cfg(all(feature = "tokio", not(loom)))]
                {
                    let end = piece.stream.map_or(usize::MAX, |(h, off)| {
                        frame.start
                            + frame.stream.expect("selected stream").0.encoded_len()
                            + off
                            + usize_sat(h.len)
                    });
                    handoffs.transfer(self.out, frame.handoffs.end, end);
                }
                let mut flags = frame.flags;
                self.record_cover_candidate |= frame.cover;
                if let Some((h, offset)) = piece.stream {
                    let (original, preamble) = frame.stream.expect("stream piece");
                    if offset == 0 {
                        header_credit = original.encoded_len();
                        body.transfer(header_credit, None);
                    }
                    let header = h.encoded_len();
                    let extra = header.saturating_sub(header_credit);
                    if extra != 0 {
                        self.stream_extra = (
                            u32::try_from(self.out.record_len()).unwrap(),
                            u32::try_from(extra).unwrap(),
                        );
                    }
                    header_credit = header_credit.saturating_sub(header);
                    self.out
                        .push_with(header, |dst| h.encode(dst).expect("selected range"));
                    let bytes = usize_sat(h.len);
                    if flags.paced != 0 {
                        flags.paced = u32::try_from(header + bytes).expect("bounded frame");
                    }
                    body.transfer(bytes, Some(self.out));
                    let own = bytes.saturating_sub(preamble.saturating_sub(offset));
                    if flags.data {
                        flags.data = own > 0;
                        self.record_own += u32::try_from(own).expect("bounded range");
                    } else if offset == 0 {
                        self.record_own += frame.own;
                    }
                } else {
                    self.record_own += frame.own;
                    let absent = if piece.frame + 1 == frames.len() {
                        tail
                    } else {
                        0
                    };
                    body.transfer(frame.len - absent, Some(self.out));
                }
                self.record_flags.include(flags);
            }
            if i != splits {
                self.out.set_max_len(max_batch.saturating_sub(remaining));
                self.finish_plan(0);
                self.merge_cover(0);
                self.end_plain();
                self.out.set_max_len(max_batch);
            }
        }
    }
}
