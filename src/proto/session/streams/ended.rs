//! Application state that can outlive a stream's protocol slot.
use super::super::stream::{GoAwayFail, SendOutcome, Stream, StreamExtra};
use super::super::{Dir, StreamFinal, StreamSettings, StreamView};
use super::stream::StreamDatagrams;
use super::{StreamKey, Streams};
use crate::proto::memory::Reservation;
use crate::proto::meter::Meter;
use std::collections::HashMap;
use std::sync::{Arc, Weak};

#[derive(Debug)]
pub(in super::super) struct Ended {
    pub id: Option<u64>,
    pub dir: Dir,
    pub local: bool,
    pub replayable: bool,
    pub send: SendEnd,
    pub goaway: Option<GoAwayFail>,
    pub reset: Option<(u64, u64)>,
    pub stopped: bool,
    pub released: Released,
    pub last: StreamFinal,
    pub extra: Option<Box<StreamExtra>>,
    pub meter: Option<Arc<Meter>>,
    pub view: Option<Weak<StreamView>>,
    pub datagrams: Option<Box<StreamDatagrams>>,
}

#[derive(Debug)]
pub(in super::super) struct SendEnd {
    pub outcome: Option<SendOutcome>,
    pub fin_sent: bool,
    pub sent_before_stop: bool,
}

#[derive(Debug)]
pub(in super::super) struct Released {
    pub send: bool,
    pub recv: bool,
}

impl Ended {
    fn new(s: &mut Stream, last: StreamFinal, sent_before_stop: bool) -> Self {
        Self {
            id: s.id,
            dir: s.dir,
            local: s.local,
            replayable: s.replayable,

            goaway: s.goaway,
            reset: s.recv.as_ref().and_then(|r| {
                r.cold()
                    .reset
                    .map(|(code, n)| (code, n.saturating_sub(r.preamble_size().unwrap_or(0))))
            }),
            stopped: s.rejected || s.recv.as_ref().is_none_or(|r| r.cold().stopped.is_some()),
            send: SendEnd {
                outcome: s.send.as_ref().and_then(|x| x.outcome),
                fin_sent: s.send.as_ref().is_some_and(|x| x.fin_sent),
                sent_before_stop,
            },
            released: Released {
                send: s.send.is_none() || s.send_released,
                recv: s.recv.is_none() || s.recv_released,
            },
            last,
            extra: s.extra.take(),
            meter: s.meter.take(),
            view: s.final_snapshot.take(),
            datagrams: s.datagrams.take(),
        }
    }

    pub(in super::super) fn stats(&self) -> super::super::StreamStats {
        let mut s = self.last.stats.clone();
        if let Some(d) = &self.datagrams {
            s.datagrams_dropped_recv = d.counts.dropped_recv;
            s.datagrams_expired_recv = d.counts.expired_recv;
            s.datagram_bytes_received = d.counts.bytes_received;
        }
        s
    }
    pub(in super::super) fn flush(
        &self,
        lost: Option<super::super::SessionError>,
    ) -> Result<(), super::super::StreamError> {
        if !self.has_send()
            || self.goaway.is_some()
            || matches!(self.send.outcome, Some(SendOutcome::Stopped(_)))
                && (!self.send.sent_before_stop || lost.is_some())
        {
            return Err(self.write_error());
        }
        lost.map_or(Ok(()), |e| Err(super::super::StreamError::SessionLost(e)))
    }

    pub(in super::super) fn write_error(&self) -> super::super::StreamError {
        if let Some(f) = self.goaway {
            return f.error();
        }
        if let Some(SendOutcome::Stopped(code)) = self.send.outcome {
            return super::super::api::stopped_error(code);
        }
        super::super::StreamError::ClosedLocally
    }
    pub(in super::super) fn has_send(&self) -> bool {
        self.local || self.dir == Dir::Bidi
    }
    pub(in super::super) fn has_recv(&self) -> bool {
        !self.local || self.dir == Dir::Bidi
    }
}

#[derive(Default, Debug)]
pub(super) struct Handles {
    // A sequential open/finish loop never needs a table allocation.
    inline: Option<(StreamKey, Ended)>,
    entries: HashMap<StreamKey, Ended>,
    grant: Option<Reservation>,
    blocked_at: Option<u64>,
}

const BUCKET: usize = size_of::<(StreamKey, Ended)>() + 1;

impl Handles {
    pub(super) fn heap_bytes(&self) -> usize {
        self.entries.capacity() * BUCKET
    }

    fn get_mut(&mut self, key: StreamKey) -> Option<&mut Ended> {
        if let Some((k, e)) = &mut self.inline
            && *k == key
        {
            return Some(e);
        }
        self.entries.get_mut(&key)
    }

    // Charge the whole bucket allocation, including slack, before growing.
    fn insert(
        &mut self,
        key: StreamKey,
        s: &mut Stream,
        last: StreamFinal,
        sent: bool,
        credit: Option<&super::super::memory::ReceiveCredit>,
    ) -> bool {
        if self.inline.is_none() {
            self.inline = Some((key, Ended::new(s, last, sent)));
            return true;
        }
        let n = self.entries.len();
        if n == self.entries.capacity()
            && let Some(c) = credit
        {
            let buckets = ((n + 1) * 8).div_ceil(7).next_power_of_two().max(4);
            if let Err(epoch) = c.fund_handles(&mut self.grant, (buckets * BUCKET) as u64) {
                self.blocked_at = Some(epoch);
                return false;
            }
        }
        self.entries.insert(key, Ended::new(s, last, sent));
        true
    }

    fn remove(&mut self, key: StreamKey) -> Ended {
        if self.inline.as_ref().is_some_and(|(k, _)| *k == key) {
            return self.inline.take().expect("held stream").1;
        }
        let e = self.entries.remove(&key).expect("held stream");
        let n = self.entries.len();
        if n == 0 {
            self.entries = HashMap::new();
            self.grant = None;
        } else if n <= self.entries.capacity() / 4 {
            self.entries.shrink_to(2 * n);
            let buckets = (self.entries.capacity() + 1).next_power_of_two();
            if let Some(g) = &mut self.grant {
                assert!(g.resize((buckets * BUCKET) as u64));
            }
        }
        e
    }
}

impl Streams {
    pub(in super::super) fn handles_blocked_at(&self) -> Option<u64> {
        self.index.as_ref()?.retirement.as_ref()?.ended.blocked_at
    }

    pub(in super::super) fn resume_handles(&mut self) {
        self.index
            .as_mut()
            .and_then(|i| i.retirement.as_mut())
            .expect("held stream")
            .ended
            .blocked_at = None;
    }

    // Datagram queues have their own budget and lifetime. Entries already
    // delivered before FIN remain readable until the receiver is released.
    pub(in super::super) fn datagrams(&self, key: StreamKey) -> Option<&StreamDatagrams> {
        match self.get(key) {
            Some(s) => s.datagrams.as_deref(),
            None => self.ended(key)?.datagrams.as_deref(),
        }
    }
    pub(in super::super) fn datagram_slot(
        &mut self,
        key: StreamKey,
    ) -> Option<&mut Option<Box<StreamDatagrams>>> {
        match self.slab.get_mut(key) {
            Some(s) => Some(&mut s.datagrams),
            None => Some(
                &mut self
                    .index
                    .as_mut()?
                    .retirement
                    .as_mut()?
                    .ended
                    .get_mut(key)?
                    .datagrams,
            ),
        }
    }
    pub(in super::super) fn count_datagram_read(&self, key: StreamKey, len: u64) {
        let meter = match self.get(key) {
            Some(s) => s.meter.as_ref(),
            None => self.ended(key).and_then(|e| e.meter.as_ref()),
        };
        if let Some(m) = meter {
            m.add(crate::proto::meter::Count::DatagramReceived, len);
        }
    }

    pub(in super::super) fn ended(&self, key: StreamKey) -> Option<&Ended> {
        let h = &self.index.as_ref()?.retirement.as_ref()?.ended;
        if let Some((k, e)) = &h.inline
            && *k == key
        {
            return Some(e);
        }
        h.entries.get(&key)
    }
    pub(in super::super) fn ended_mut(&mut self, key: StreamKey) -> Option<&mut Ended> {
        self.index.as_mut()?.retirement.as_mut()?.ended.get_mut(key)
    }
    /// The settings a held handle keeps for a part of an ended stream:
    /// whether a setting succeeds never depends on when the peer's
    /// acknowledgement ended the stream.
    pub(in super::super) fn ended_settings(
        &mut self,
        key: StreamKey,
        send: bool,
    ) -> Option<&mut StreamSettings> {
        let e = self.ended_mut(key)?;
        let has = if send { e.has_send() } else { e.has_recv() };
        has.then_some(&mut e.last.settings)
    }

    pub(in super::super) fn save_ended(
        &mut self,
        key: StreamKey,
        last: StreamFinal,
        sent: bool,
        credit: Option<&super::super::memory::ReceiveCredit>,
    ) -> bool {
        let s = self.slab.get_mut(key).expect("terminal stream");
        self.index
            .get_or_insert_default()
            .retirement
            .get_or_insert_default()
            .ended
            .insert(key, s, last, sent, credit)
    }

    pub(in super::super) fn forget_ended(&mut self, key: StreamKey) {
        let mut e = self
            .index
            .as_mut()
            .and_then(|i| i.retirement.as_mut())
            .expect("held stream")
            .ended
            .remove(key);
        if let Some(view) = e.view.take().and_then(|v| v.upgrade()) {
            e.last.stats = e.stats();
            let _ = view.last.set(Box::new(e.last));
        }
    }
}
